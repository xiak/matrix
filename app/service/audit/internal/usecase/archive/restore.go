package archive

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"time"

	audit "github.com/xiak/matrix/api/audit/v1"
	"github.com/xiak/matrix/app/service/audit/internal/authority"
	d "github.com/xiak/matrix/app/service/audit/internal/domain/archive"
)

func (k Custody) verifyDocument(ctx context.Context, store Store, v d.Version, until time.Time, want any) error {
	b, err := readVersion(ctx, store, v, until)
	if err != nil {
		return err
	}
	var s Signed
	var got json.RawMessage
	if json.Unmarshal(b, &s) != nil || !bytes.Equal(encode(s), b) || !k.authentic(s, &got) || !bytes.Equal(got, encode(want)) {
		return d.ErrConflict
	}
	return nil
}

// Only a signer that just verified the data and authorized an ordinary
// manifest may overlap their final reads. Keep the original, signed pair
// of version IDs in the document even when the reads use local IDs.
type freshManifestProof struct{ packed []byte }

func (k Custody) readFresh(ctx context.Context, store Store, batch Manifest, data, manifest d.Version) ([]byte, error) {
	var group sync.WaitGroup
	var packed []byte
	var dataErr error
	group.Go(func() { packed, dataErr = readVersion(ctx, store, data, batch.Plan.RetainUntil) })
	docErr := k.verifyDocument(ctx, store, manifest, batch.Plan.RetainUntil, batch)
	group.Wait()
	// Never downgrade a proof failure because its sibling timed out.
	siteTimeout := ctx.Err() != nil && errors.Is(docErr, context.DeadlineExceeded)
	if docErr != nil && !errors.Is(docErr, d.ErrOffline) && !siteTimeout {
		return nil, docErr
	}
	if dataErr != nil {
		return nil, dataErr
	}
	if docErr != nil {
		return nil, docErr
	}
	return packed, nil
}

func (p *freshManifestProof) discover(ctx context.Context, pair *Mirror, keys Custody, batch Manifest, manifest d.Version) ([]string, error) {
	p.packed = nil
	loc, err := d.ParseLocations(batch.Data.ID)
	if err != nil {
		return nil, err
	}
	if loc[0] == "" || loc[1] == "" {
		return pair.Versions(ctx, manifest.Key)
	}
	var sealed [2][]byte
	ids, err := pair.discover(ctx, manifest.Key, func(ctx context.Context, i int, site Vault, id string) error {
		data, doc := batch.Data, manifest
		data.ID, doc.ID = loc[i], id
		var err error
		sealed[i], err = keys.readFresh(ctx, site, batch, data, doc)
		return err
	})
	// No provisional bytes survive an absent listing or degraded join.
	// A subsequent resolution must prove the selected versions anew.
	if err == nil && len(ids) == 1 && sealed[0] != nil && sealed[1] != nil {
		p.packed = sealed[0]
	}
	return ids, err
}

func (w Worker) read(ctx context.Context, r Receipt, fresh *freshManifestProof) ([]byte, error) {
	defer Track(ctx, ProveVersion)()
	p := r.Batch.Plan
	if p.Binding != w.Binding || r.Format != "matrix.audit.checkpoint.v1" || r.Batch.Format != "matrix.audit.jsonl.gzip.aes256gcm.v1" {
		return nil, d.ErrConflict
	}
	if (p.Request.Kind == "recovery") != (p.Restores != nil) || p.Restores == nil && r.Supplemental != (d.Version{}) {
		return nil, d.ErrConflict
	}
	var packed []byte
	var err error
	if fresh != nil && p.Restores == nil {
		packed = fresh.packed
		if packed == nil {
			packed, err = w.Keys.readFresh(ctx, w.Objects, r.Batch, r.Batch.Data, r.Manifest)
		}
	} else {
		// Resumes, supplements and detached restores authenticate every
		// signed document before reading data.
		if err = w.Keys.verifyDocument(ctx, w.Objects, r.Manifest, p.RetainUntil, r.Batch); err != nil {
			return nil, err
		}
		if p.Restores != nil {
			if err = w.Keys.verifyDocument(ctx, w.Objects, r.Supplemental, p.RetainUntil, Repair{"matrix.audit.repair.v1", r.Batch, r.Manifest}); err != nil {
				return nil, err
			}
		}
		packed, err = readVersion(ctx, w.Objects, r.Batch.Data, p.RetainUntil)
	}
	if err != nil {
		return nil, err
	}
	return w.Keys.unpack(p, packed, r.Batch.Compressed)
}

// Recompute the native chain through each disclosed record. The missing
// hashes remain explicit anchors until the corresponding preimages arrive.
func (w Worker) verifyRecords(h d.Head, r Receipt, body []byte) error {
	p := r.Batch.Plan
	if p.Previous != h.Link || p.Number != h.Number+1 || p.Request.Validate(h) != nil || p.SealedAt.Before(h.Closed) || r.Verified.Before(p.SealedAt) ||
		p.Last < p.First || p.Last-p.First >= uint64(p.Request.Limit) || p.Count < 1 || !bytes.HasSuffix(body, []byte{'\n'}) {
		return d.ErrConflict
	}
	gaps := slices.Clone(h.Gaps)
	start := authority.Checkpoint{ChainID: w.Chain, Sequence: h.High, RecordHash: h.Hash}
	if start.Sequence == 0 {
		start.RecordHash = authority.GenesisHash
	}
	if g := p.Restores; g != nil {
		i := slices.Index(gaps, *g)
		if i < 0 || p.Last != p.First || g.Sequence != p.First || g.Sequence != p.Request.Repair {
			return d.ErrConflict
		}
		gaps = slices.Delete(gaps, i, i+1)
		start.Sequence, start.RecordHash = g.Sequence-1, g.Previous
	}
	if p.First != start.Sequence+1 {
		return d.ErrConflict
	}
	for _, gap := range p.Missing {
		if gap.Original == p.Number {
			gaps = append(gaps, gap)
		}
	}
	if !slices.Equal(gaps, p.Missing) {
		return d.ErrConflict
	}
	n := 0
	for pos := p.First; pos <= p.Last; pos++ {
		if slices.Contains(p.Request.Withhold, pos) {
			i := slices.IndexFunc(gaps, func(g d.Gap) bool { return g.Sequence == pos })
			if i < 0 || gaps[i].Previous != start.RecordHash || gaps[i].Original != p.Number {
				return d.ErrConflict
			}
			start.Sequence, start.RecordHash = pos, gaps[i].Hash
			continue
		}
		line, rest, ok := bytes.Cut(body, []byte{'\n'})
		var row audit.AuditRecord
		if !ok || json.Unmarshal(line, &row) != nil || !bytes.Equal(encode(row), line) {
			return d.ErrConflict
		}
		next, err := authority.VerifyChain(start, []audit.AuditRecord{row})
		if err != nil {
			return d.ErrConflict
		}
		n++
		start, body = next, rest
	}
	if len(body) != 0 || n != p.Count {
		return d.ErrConflict
	}
	if p.Restores != nil {
		if start.RecordHash != p.Restores.Hash {
			return d.ErrConflict
		}
		start.Sequence, start.RecordHash = h.High, h.Hash
	}
	prefix := start.Sequence
	if len(gaps) > 0 {
		prefix = gaps[0].Sequence - 1
	}
	if prefix != p.Prefix || !bytes.Equal(encode(r.After), encode(d.Head{Number: p.Number, High: start.Sequence, Prefix: prefix, Hash: start.RecordHash, Closed: p.SealedAt, Gaps: gaps})) {
		return d.ErrConflict
	}
	return nil
}

// Restore has no database or publisher dependency. The caller supplies an
// independently retained checkpoint digest to detect rollback/truncation,
// and must keep output private until the final anchor has been checked.
func (w Worker) Restore(ctx context.Context, records []Signed, anchor string, stage func([]byte) error) (d.Head, error) {
	var h d.Head
	if !w.Binding.Valid() || !w.Keys.Valid(w.Binding, false) || w.Binding.Target != w.Objects.Target() || len(records) == 0 ||
		d.Digest(encode(records[len(records)-1])) != anchor {
		return h, d.ErrDenied
	}
	var prior d.Binding
	for i, s := range records {
		r, reader, err := w.signedReceipt(s, true)
		if err != nil || i > 0 && !reader.Binding.Follows(prior) || r.Batch.Plan.Previous != h.Link {
			return d.Head{}, d.ErrConflict
		}
		prior = reader.Binding
		b, err := reader.read(ctx, r, nil)
		if err != nil {
			return d.Head{}, err
		}
		if err = w.verifyRecords(h, r, b); err != nil {
			return d.Head{}, err
		}
		if stage != nil {
			if err = stage(b); err != nil {
				return d.Head{}, err
			}
		}
		h = r.After
		h.Link = d.Digest(encode(s))
	}
	return h, nil
}
