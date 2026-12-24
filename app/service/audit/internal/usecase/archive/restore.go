package archive

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"sync"

	audit "github.com/xiak/matrix/api/audit/v1"
	"github.com/xiak/matrix/app/service/audit/internal/authority"
	d "github.com/xiak/matrix/app/service/audit/internal/domain/archive"
)

func (w Worker) read(ctx context.Context, r Receipt, freshManifest bool) ([]byte, error) {
	defer Track(ctx, ProveVersion)()
	p := r.Batch.Plan
	if p.Binding != w.Binding || r.Format != "matrix.audit.checkpoint.v1" || r.Batch.Format != "matrix.audit.jsonl.gzip.aes256gcm.v1" {
		return nil, d.ErrConflict
	}
	verify := func(v d.Version, want any) error {
		b, err := readVersion(ctx, w.Objects, v, p.RetainUntil)
		if err != nil {
			return err
		}
		var s Signed
		var got json.RawMessage
		if json.Unmarshal(b, &s) != nil || !bytes.Equal(encode(s), b) || !w.Keys.authentic(s, &got) || !bytes.Equal(got, encode(want)) {
			return d.ErrConflict
		}
		return nil
	}
	if (p.Request.Kind == "recovery") != (p.Restores != nil) || p.Restores == nil && r.Supplemental != (d.Version{}) {
		return nil, d.ErrConflict
	}
	// Only the signer that just proved these exact data bytes and authorized
	// this manifest can overlap the two final reads. Resumes, supplements
	// and detached restores must authenticate the documents first.
	var packed []byte
	var err error
	readData := func() { packed, err = readVersion(ctx, w.Objects, r.Batch.Data, p.RetainUntil) }
	var group sync.WaitGroup
	parallel := freshManifest && p.Restores == nil
	if parallel {
		group.Go(readData)
	}
	manifestErr := verify(r.Manifest, r.Batch)
	group.Wait()
	if manifestErr != nil {
		return nil, manifestErr
	}
	if p.Restores != nil {
		if err := verify(r.Supplemental, Repair{"matrix.audit.repair.v1", r.Batch, r.Manifest}); err != nil {
			return nil, err
		}
	}
	if !parallel {
		readData()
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
		b, err := reader.read(ctx, r, false)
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
