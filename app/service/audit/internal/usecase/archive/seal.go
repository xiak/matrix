package archive

import (
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	audit "github.com/xiak/matrix/api/audit/v1"
	"github.com/xiak/matrix/app/service/audit/internal/authority"
	d "github.com/xiak/matrix/app/service/audit/internal/domain/archive"
)

// Store cannot release a hold, delete objects, or read an unspecified version.
// An immutable data version and its manifest may be read concurrently.
type Store interface {
	Target() string
	Versions(context.Context, string) ([]string, error)
	Read(context.Context, d.Version) ([]byte, d.Proof, error)
}

type Manifest struct {
	Format     string
	Plan       d.WindowPlan
	Compressed int
	Data       d.Version
}
type Repair struct {
	Format   string
	Batch    Manifest
	Manifest d.Version
}
type Receipt struct {
	Format                 string
	Batch                  Manifest
	Manifest, Supplemental d.Version
	After                  d.Head
	Verified               time.Time
}
type Pending struct {
	Permit                 *Signed
	Batch                  Manifest
	Manifest, Supplemental d.Version
	Next                   []byte
	Candidates             []string
	HighHash               string
}
type State struct {
	Generation int64
	Head       d.Head
	Request    d.Request
	Pending    *Pending
	Previous   *Signed
	Existing   *Signed
	Now        time.Time
}

// Claim fences the previous worker and invokes the callback inside the
// reservation. A new intent prepared there must commit with the generation.
// Any publication wait happens only after commit. No store I/O in the callback.
// Commit records the checkpoint and advances coverage in the same transaction.
type Journal interface {
	Claim(context.Context, string, d.Binding, func(*State) error) (State, error)
	ObservedAt(context.Context) (time.Time, error)
	Records(context.Context, uint64, int) ([]audit.AuditRecord, error)
	Save(context.Context, *State, *Signed) error
}

type Worker struct {
	Binding    d.Binding
	Chain      authority.ChainID
	Keys       Custody
	History    []Generation
	Objects    Store
	Journal    Journal
	compressor *gzip.Writer
}

// Limit the work under the reservation lock. Large batches and clock
// catch-up use the separately fenced reservation before doing any packing.
const (
	inlineRecords = 16
	inlineBytes   = 128 << 10
)

func (w Worker) reserve(ctx context.Context, operation string, s *State) error {
	b := w.Binding
	if s.Request.ID != operation || d.CheckClock(time.Now(), s.Now) != nil {
		return d.ErrDenied
	}
	if s.Existing != nil {
		var r Receipt
		if !w.Keys.authentic(*s.Existing, &r) || r.Batch.Plan.Request.ID != operation || r.Batch.Plan.Binding != b {
			return d.ErrConflict
		}
		return nil
	}
	if s.Head.Number > 0 || s.Previous != nil {
		if s.Previous == nil {
			return d.ErrConflict
		}
		last, _, err := w.signedReceipt(*s.Previous, false)
		if err != nil || !b.Follows(last.Batch.Plan.Binding) {
			return d.ErrConflict
		}
		previous := last.After
		previous.Link = d.Digest(encode(s.Previous))
		if !slices.Equal(encode(s.Head), encode(previous)) {
			return d.ErrConflict
		}
	} else if s.Head.High != 0 || s.Head.Link != "" || len(s.Head.Gaps) != 0 {
		return d.ErrConflict
	}
	if err := s.Request.Validate(s.Head); err != nil {
		return err
	}

	if s.Pending != nil || s.Now.Before(s.Head.Closed) || s.Request.Limit > inlineRecords {
		return nil
	}
	return w.prepare(ctx, s, true)
}

func (w Worker) prepare(ctx context.Context, s *State, inline bool) error {
	b := w.Binding
	first := s.Head.High + 1
	if s.Request.Kind == "recovery" {
		first = s.Request.Repair
	}
	done := Track(ctx, ReadRecords)
	rows, err := w.Journal.Records(ctx, first, s.Request.Limit)
	done()
	if err != nil {
		return err
	}
	defer Track(ctx, Pack)()
	rows, err = d.Cut(rows)
	if err != nil {
		return err
	}
	p, body, err := d.Seal(w.Chain, b, s.Head, s.Request, s.Now, rows)
	if err != nil {
		return err
	}
	// Keep compression, encryption and the intent write for oversized
	// payloads outside the reservation lock. The fenced read is repeated.
	if inline && len(body) > inlineBytes {
		return nil
	}
	packed, n, err := w.Keys.pack(p, body, w.compressor)
	if err != nil {
		return err
	}
	s.Pending = &Pending{Batch: Manifest{Format: "matrix.audit.jsonl.gzip.aes256gcm.v1", Plan: p, Compressed: n}, HighHash: rows[len(rows)-1].RecordHash}
	s.Pending.prepare(w.Keys, &s.Pending.Batch.Data, packed, "jsonl.gz.enc")
	return nil
}

func (w Worker) Run(ctx context.Context, operation string) (_ Signed, err error) {
	ctx, complete := beginAttempt(ctx, "sign")
	defer func() { complete(err == nil) }()
	var empty Signed
	b := w.Binding
	if !b.Valid() || !w.Keys.Valid(b, true) || w.Objects.Target() != b.Target {
		return empty, d.ErrDenied
	}
	s, err := w.Journal.Claim(ctx, operation, b, func(s *State) error { return w.reserve(ctx, operation, s) })
	if err != nil {
		return empty, err
	}
	if s.Existing != nil {
		return *s.Existing, nil
	}
	// If the new synchronous primary trails the last committed timestamp,
	// wait within the existing skew budget. Never fabricate an event time.
	if s.Pending == nil && s.Now.Before(s.Head.Closed) {
		s.Now, err = w.observe(ctx, s.Head.Closed)
		if err != nil {
			return empty, err
		}
	}
	if s.Pending == nil {
		if err = w.prepare(ctx, &s, false); err != nil {
			return empty, err
		}
		if err = w.Journal.Save(ctx, &s, nil); err != nil {
			return empty, err
		}
	}
	pend := s.Pending
	p := pend.Batch.Plan
	if p.Binding != b || p.Previous != s.Head.Link || p.Number != s.Head.Number+1 || !slices.Equal(encode(p.Request), encode(s.Request)) || !time.Now().Before(p.RetainUntil) {
		return empty, d.ErrConflict
	}
	freshManifest := pend.Manifest.Key == ""
	if err = w.resolveVersion(ctx, &s, &pend.Batch.Data, freshManifest, nil); err != nil {
		return empty, err
	}
	if freshManifest {
		pend.prepare(w.Keys, &pend.Manifest, encode(w.Keys.sign(pend.Batch)), "manifest")
		if err = w.Journal.Save(ctx, &s, nil); err != nil {
			return empty, err
		}
	}
	freshRepair := p.Restores != nil && pend.Supplemental.Key == ""
	var final *freshManifestProof
	if freshManifest && p.Restores == nil {
		final = &freshManifestProof{}
	}
	if err = w.resolveVersion(ctx, &s, &pend.Manifest, freshRepair, final); err != nil {
		return empty, err
	}
	if p.Restores != nil {
		if freshRepair {
			pend.prepare(w.Keys, &pend.Supplemental, encode(w.Keys.sign(Repair{"matrix.audit.repair.v1", pend.Batch, pend.Manifest})), "repair")
			if err = w.Journal.Save(ctx, &s, nil); err != nil {
				return empty, err
			}
		}
		if err = w.resolveVersion(ctx, &s, &pend.Supplemental, false, nil); err != nil {
			return empty, err
		}
	}
	after := d.Head{Number: p.Number, High: max(s.Head.High, p.Last), Prefix: p.Prefix, Gaps: p.Missing, Closed: p.SealedAt, Hash: pend.HighHash}
	if p.Restores != nil {
		after.Hash = s.Head.Hash
	}
	r := Receipt{"matrix.audit.checkpoint.v1", pend.Batch, pend.Manifest, pend.Supplemental, after, time.Time{}}
	// Verify the terminal object once, together with every prerequisite.
	// A durable ID, a publisher notification or an earlier data check alone
	// cannot advance the head, even when resuming a partially sealed order.
	raw, err := w.read(ctx, r, final)
	if err != nil {
		return empty, err
	}
	// The signer and the database run on different clocks. Sealing and
	// verification must both be timed by the fenced database session.
	r.Verified, err = w.observe(ctx, p.SealedAt)
	if err != nil {
		return empty, err
	}
	verified := Track(ctx, VerifyBatch)
	err = w.verifyRecords(s.Head, r, raw)
	verified()
	if err != nil {
		return empty, err
	}
	result := w.Keys.sign(r)
	s.Head = after
	s.Head.Link = d.Digest(encode(result))
	if err = w.Journal.Save(ctx, &s, &result); err != nil {
		return empty, err
	}
	return result, nil
}

func (w Worker) observe(ctx context.Context, floor time.Time) (time.Time, error) {
	for attempt := 0; attempt < 2; attempt++ {
		at, err := w.Journal.ObservedAt(ctx)
		if err != nil {
			return time.Time{}, err
		}
		if d.CheckClock(time.Now(), at) != nil {
			return time.Time{}, d.ErrUnproven
		}
		if !at.Before(floor) {
			return at.UTC(), nil
		}
		if attempt != 0 || d.CheckClock(at, floor) != nil {
			return time.Time{}, d.ErrUnproven
		}
		select {
		case <-ctx.Done():
			return time.Time{}, ctx.Err()
		case <-time.After(floor.Sub(at)):
		}
	}
	return time.Time{}, d.ErrUnproven
}

func (p *Pending) prepare(k Custody, v *d.Version, body []byte, kind string) {
	plan := p.Batch.Plan
	v.Key = fmt.Sprintf("%s/event-day=%s/%s/%020d-%s.%s", plan.Binding.Alias, plan.Day, plan.Request.Kind, plan.Number, plan.Request.ID, kind)
	v.Size = len(body)
	v.SHA256 = d.Digest(body)
	p.Next, p.Candidates = body, nil
	authorization := k.sign(permit(plan, *v))
	p.Permit = &authorization
}

// The write intent (including the original random ciphertext) is durable
// before any call. An ambiguous response is reconciled before another PUT.
// Before signing a successor permit the signer must independently prove
// the prerequisite. This proof never replaces the final read at checkpoint.
func (w Worker) resolveVersion(ctx context.Context, s *State, v *d.Version, prerequisite bool, final *freshManifestProof) error {
	p := s.Pending
	prove := func() error {
		if !prerequisite {
			return nil
		}
		defer Track(ctx, ProveVersion)()
		_, err := readVersion(ctx, w.Objects, *v, p.Batch.Plan.RetainUntil)
		return err
	}
	if v.ID != "" {
		return prove()
	}
	if len(p.Next) != v.Size || d.Digest(p.Next) != v.SHA256 {
		return d.ErrConflict
	}
	if len(p.Candidates) > 0 {
		return d.ErrUnproven
	}
	if p.Permit == nil {
		// A pre-upgrade reservation may already have its exact ciphertext.
		grant := w.Keys.sign(permit(p.Batch.Plan, *v))
		p.Permit = &grant
		if err := w.Journal.Save(ctx, s, nil); err != nil {
			return err
		}
	}
	var ids []string
	var err error
	pair, paired := w.Objects.(*Mirror)
	if paired && final != nil {
		stop := Track(ctx, DiscoverVersion)
		ids, err = final.discover(ctx, pair, w.Keys, p.Batch, *v)
		stop()
	} else if paired && prerequisite {
		// Charge the parallel join once. A missing peer invalidates this
		// attempt's proof, even if the other peer has already been read.
		stop := Track(ctx, ProveVersion)
		ids, err = pair.discover(ctx, v.Key, func(call context.Context, _ int, site Vault, id string) error {
			local := *v
			local.ID = id
			_, e := readVersion(call, site, local, p.Batch.Plan.RetainUntil)
			return e
		})
		stop()
		if err == nil && len(ids) == 1 {
			v.ID = ids[0]
			p.Next, p.Permit = nil, nil
			return nil
		}
	} else {
		stop := Track(ctx, DiscoverVersion)
		ids, err = w.Objects.Versions(ctx, v.Key)
		stop()
	}
	if err == nil && len(ids) == 0 {
		stop := Track(ctx, DiscoverVersion)
		ids, err = w.waitVersion(ctx, v.Key, p.Permit)
		stop()
	}
	if err != nil {
		return err
	}
	if len(ids) > 1 {
		p.Candidates = ids
		if err = w.Journal.Save(ctx, s, nil); err != nil {
			return err
		}
		return d.ErrUnproven
	}
	if len(ids) != 1 {
		return d.ErrUnproven
	}
	v.ID = ids[0]
	p.Next, p.Permit = nil, nil
	return prove()
}

func readVersion(ctx context.Context, store Store, v d.Version, until time.Time) ([]byte, error) {
	if v.ID == "" || v.ID == "null" || v.Size <= 0 || v.Size > d.MaxBytes+(1<<20) {
		return nil, d.ErrConflict
	}
	body, proof, err := store.Read(ctx, v)
	if err != nil {
		return nil, err
	}
	if err = v.Check(body, proof, until); err != nil {
		return nil, err
	}
	return body, nil
}

// Follow consumes only independently approved orders. The journal stores
// the signed result atomically, including when the leader dies before output.
func (w Worker) Follow(ctx context.Context, orders interface {
	Next(context.Context) (string, error)
}, emit func(Signed) error) error {
	// One sequential signing stream owns the deflate workspace. The value
	// receiver isolates concurrent followers, bindings and key rotations.
	w.compressor = gzip.NewWriter(io.Discard)
	for {
		id, err := orders.Next(ctx)
		if err != nil {
			return err
		}
		receipt, err := w.Run(ctx, id)
		if errors.Is(err, d.ErrOffline) {
			select {
			case <-time.After(time.Second):
				continue
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		if err != nil {
			return err
		}
		if err = emit(receipt); err != nil {
			return err
		}
	}
}
