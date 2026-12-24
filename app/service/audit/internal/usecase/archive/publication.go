package archive

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"time"

	d "github.com/xiak/matrix/app/service/audit/internal/domain/archive"
)

// A publication permits one ciphertext or signed manifest at one name. It
// cannot be used as a general-purpose signature or to change existing locks.
type Publication struct {
	Format   string
	Binding  d.Binding
	Order    string
	Sequence uint64
	Version  d.Version
	Until    time.Time
}

func permit(p d.WindowPlan, v d.Version) Publication {
	return Publication{"matrix.audit.create.v1", p.Binding, p.Request.ID, p.Number, v, p.RetainUntil}
}

type Destination interface {
	Store
	// FindOrCreate reconciles an immutable name before conditional creation.
	// All callers must verify the returned candidate against their own proof.
	FindOrCreate(context.Context, string, []byte, time.Time) (string, error)
}

type Publisher struct {
	Binding d.Binding
	Public  ed25519.PublicKey
	Objects Destination
}

// Publish is executed under the storage login. There is no decryption key,
// signing key, source record access, or control of the archive cursor here.
func (p Publisher) Publish(ctx context.Context, order string, pending Pending) error {
	var allowed Publication
	k := Custody{Public: p.Public}
	if len(pending.Candidates) > 0 {
		return d.ErrUnproven
	}
	if !p.Binding.Valid() || p.Objects.Target() != p.Binding.Target || pending.Permit == nil || !k.authentic(*pending.Permit, &allowed) {
		return d.ErrDenied
	}
	plan := pending.Batch.Plan
	v := allowed.Version
	if allowed != permit(plan, v) || allowed.Binding != p.Binding || allowed.Order != order || order == "" ||
		!time.Now().Before(allowed.Until) || v.ID != "" || v.Size < 1 || len(pending.Next) != v.Size ||
		d.Digest(pending.Next) != v.SHA256 || v.Size > d.MaxBytes+(1<<20) {
		return d.ErrConflict
	}
	if v != pending.Batch.Data && v != pending.Manifest && v != pending.Supplemental {
		return d.ErrConflict
	}
	// Each site performs its own reconciliation and exact read-back. The
	// signer still discovers versions and checks the evidence independently.
	if pair, ok := p.Objects.(*Mirror); ok {
		_, err := pair.place(ctx, v, pending.Next, allowed.Until)
		return err
	}
	_, err := place(ctx, p.Objects, v, pending.Next, allowed.Until)
	return err
}

func place(ctx context.Context, dst Destination, v d.Version, raw []byte, until time.Time) (string, error) {
	id, err := dst.FindOrCreate(ctx, v.Key, raw, until)
	if err != nil {
		return "", err
	}
	v.ID = id
	if _, err = readVersion(ctx, dst, v, until); err != nil {
		return "", err
	}
	return id, nil
}

// Previous public keys suffice for continuity checks by a new signer.
// Only a recovery reader also receives historical decryption keys.
type Generation struct {
	Epoch  uint64
	Public ed25519.PublicKey
	Data   []byte
}

func (w Worker) historical(b d.Binding, decrypt bool) (Custody, error) {
	if !b.Valid() || !w.Binding.SamePartition(b) || b.Epoch > w.Binding.Epoch {
		return Custody{}, d.ErrDenied
	}
	if b == w.Binding {
		return w.Keys, nil
	}
	var k Custody
	for _, g := range w.History {
		if g.Epoch != b.Epoch {
			continue
		}
		if k.Public != nil || b.Epoch == w.Binding.Epoch || len(g.Public) != ed25519.PublicKeySize {
			return Custody{}, d.ErrDenied
		}
		k = Custody{Public: g.Public, Data: g.Data}
	}
	if k.Public == nil || decrypt && !k.Valid(b, false) {
		return Custody{}, d.ErrDenied
	}
	return k, nil
}

func (w Worker) signedReceipt(s Signed, decrypt bool) (Receipt, Worker, error) {
	var r Receipt
	if json.Unmarshal(s.Document, &r) != nil {
		return r, Worker{}, d.ErrConflict
	}
	b := r.Batch.Plan.Binding
	keys, err := w.historical(b, decrypt)
	if err != nil || !keys.authentic(s, &r) {
		return r, Worker{}, d.ErrConflict
	}
	w.Binding, w.Keys = b, keys
	return r, w, nil
}

// A journal can interrupt a discovery delay once for this specific permit.
// The notification supplies neither version IDs nor evidence.
type publicationSignal interface {
	WaitForPublication(context.Context, *Signed, time.Duration) (bool, error)
}

func (w Worker) waitVersion(ctx context.Context, key string, permit *Signed) ([]string, error) {
	// The journal already waited for the publisher's notification and the
	// first independent lookup was empty. Count in-flight reads in the budget.
	wait, cancel := context.WithTimeoutCause(ctx, 20*time.Second, d.ErrUnproven)
	defer cancel()
	signal, _ := w.Journal.(publicationSignal)
	for delay := 15 * time.Millisecond; ; delay = min(2*delay, 500*time.Millisecond) {
		if signal != nil && permit != nil {
			seen, err := signal.WaitForPublication(wait, permit, delay)
			if wait.Err() != nil {
				return nil, context.Cause(wait)
			}
			if err != nil {
				return nil, err
			}
			if seen {
				signal = nil
			} // duplicate hints cannot turn into a tight loop
		} else {
			select {
			case <-wait.Done():
				return nil, context.Cause(wait)
			case <-time.After(delay):
			}
		}
		ids, err := w.Objects.Versions(wait, key)
		if wait.Err() != nil {
			return nil, context.Cause(wait)
		}
		if err != nil || len(ids) != 0 {
			return ids, err
		}
	}
}

type ExtensionStore interface {
	Protection(context.Context, d.Version) (d.Proof, error)
	Store
	Extend(context.Context, d.Version, time.Time) error
}

type Queue interface {
	Published(context.Context, *Signed) error
	Publication(context.Context, bool) (string, Pending, error)
	Retained(context.Context, uint64) (*Signed, error)
}

type RenewalReport struct{ Checkpoints, Verified, Extended uint64 }

// The signed journal is the durable source. A restart can rebuild this
// cursor from sequence one without trusting a mutable bucket listing.
type verifiedPrefix struct {
	count uint64
	link  string
	prior d.Binding
}

func (c verifiedPrefix) next(ctx context.Context, w Worker, q Queue) (*Receipt, verifiedPrefix, error) {
	signed, err := q.Retained(ctx, c.count)
	if err != nil || signed == nil {
		return nil, c, err
	}
	r, _, err := w.signedReceipt(*signed, false)
	plan := r.Batch.Plan
	if err != nil || r.Format != "matrix.audit.checkpoint.v1" || plan.Previous != c.link || plan.Number != c.count+1 || c.count != 0 && !plan.Binding.Follows(c.prior) {
		return nil, c, d.ErrConflict
	}
	return &r, verifiedPrefix{plan.Number, d.Digest(encode(signed)), plan.Binding}, nil
}

// Maintain traverses signed receipts, never a bucket listing. Only immutable
// versions that still prove the original protection may be extended.
func (p Publisher) Maintain(ctx context.Context, store ExtensionStore, q Queue, history []Generation) (RenewalReport, error) {
	var report RenewalReport
	if store.Target() != p.Binding.Target || !p.Binding.Valid() {
		return report, d.ErrDenied
	}
	w := Worker{Binding: p.Binding, Keys: Custody{Public: p.Public}, History: history, Objects: store}
	var cursor verifiedPrefix
	for {
		r, next, err := cursor.next(ctx, w, q)
		if err != nil || r == nil {
			return report, err
		}
		plan := r.Batch.Plan
		for _, v := range r.Versions() {
			proof, err := store.Protection(ctx, v)
			if err != nil {
				return report, err
			}
			if !proof.Protects(plan.RetainUntil) {
				return report, d.ErrUnproven
			}
			if until, due := d.Renewal(time.Now(), proof.Until, plan.Binding.RetainSeconds); due {
				if _, err = readVersion(ctx, w.Objects, v, plan.RetainUntil); err != nil {
					return report, err
				}
				if err = store.Extend(ctx, v, until); err != nil {
					return report, err
				}
				if _, err = readVersion(ctx, w.Objects, v, until); err != nil {
					return report, err
				}
				report.Extended++
			}
			report.Verified++
		}
		cursor = next
		report.Checkpoints++
	}
}
func (r Receipt) Versions() []d.Version {
	items := []d.Version{r.Batch.Data, r.Manifest}
	if r.Batch.Plan.Restores != nil {
		items = append(items, r.Supplemental)
	}
	return items
}

// A stopped process can restart from the signed reservation. Storage never
// acknowledges a checkpoint. Only the signing process can advance coverage.
func (p Publisher) Serve(ctx context.Context, q Queue, maintenance, replicate func(context.Context) error) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	faults := make(chan error, 2)
	if replicate != nil {
		go func() { faults <- replicate(ctx) }()
	}
	go func() {
		interval := min(time.Hour, time.Duration(p.Binding.RetainSeconds)*time.Second/5)
		tick := time.NewTicker(interval)
		defer tick.Stop()
		for {
			if err := maintenance(ctx); err != nil {
				if errors.Is(err, d.ErrOffline) {
					select {
					case <-ctx.Done():
						return
					case <-time.After(2 * time.Second):
						continue
					}
				}
				faults <- err
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
		}
	}()
	var last string
	var completed time.Time
	for wait := false; ; wait = true {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-faults:
			return err
		default:
		}
		order, pending, err := q.Publication(ctx, wait)
		if err != nil {
			return err
		}
		if order == "" {
			continue
		}
		id := d.Digest(encode(pending.Permit))
		if last == id && time.Since(completed) < time.Second {
			continue
		}
		attempt, finish := beginAttempt(ctx, "publish")
		placed := Track(attempt, PlaceCopies)
		// Time the join only. Concurrent site reads belong to the publisher,
		// not to a signer proof or two concurrent updates of the same sample.
		err = p.Publish(ctx, order, pending)
		placed()
		if err != nil {
			finish(false)
			if errors.Is(err, d.ErrOffline) {
				continue
			}
			return err
		}
		notified := Track(attempt, NotifySigner)
		err = q.Published(ctx, pending.Permit)
		notified()
		finish(err == nil)
		if err != nil {
			return err
		}
		completed = time.Now()
		last = id
	}
}
