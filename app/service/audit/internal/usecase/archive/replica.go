package archive

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"time"

	d "github.com/xiak/matrix/app/service/audit/internal/domain/archive"
)

// This is a transfer of sealed versions, not a copy of database credentials,
// secret keys, the source bucket or an authority to append to the live chain.
const packageMagic = "MATRIX-AUDIT-1\n"
const maxHeader = 16 << 20

type ReplicaIndex struct {
	Target   string
	Receipts []Signed
	Versions []Placement
}
type Placement struct {
	Source d.Version
	Local  string
	Until  time.Time
}

func (w Worker) Backup(ctx context.Context, chain []Signed, anchor string, out io.Writer) (string, error) {
	if _, err := w.Restore(ctx, chain, anchor, nil); err != nil {
		return "", err
	}
	h := sha256.New()
	stream := io.MultiWriter(out, h)
	header := encode(chain)
	if len(header) > maxHeader {
		return "", d.ErrConflict
	}
	if _, err := io.WriteString(stream, packageMagic); err != nil {
		return "", err
	}
	if err := binary.Write(stream, binary.BigEndian, uint32(len(header))); err != nil {
		return "", err
	}
	if _, err := stream.Write(header); err != nil {
		return "", err
	}
	for _, entry := range chain {
		r, _, err := w.signedReceipt(entry, false)
		if err != nil {
			return "", err
		}
		for _, v := range r.Versions() {
			raw, proof, err := w.Objects.Read(ctx, v)
			if err != nil {
				return "", err
			}
			if err = v.Check(raw, proof, r.Batch.Plan.RetainUntil); err != nil {
				return "", err
			}
			if err = binary.Write(stream, binary.BigEndian, proof.Until.UnixNano()); err != nil {
				return "", err
			}
			if _, err = stream.Write(raw); err != nil {
				return "", err
			}
		}
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Validate the external package digest and every signed reference before
// admitting a byte to a different site. A retry reconciles the existing key.
// Peak payload memory is bounded by one object, independent of chain length.
func (w Worker) Import(ctx context.Context, dst Destination, target string, src io.ReadSeeker, expected, anchor string) (ReplicaIndex, error) {
	var index ReplicaIndex
	if !w.Binding.Valid() || target == w.Binding.Target || target != dst.Target() || len(expected) != 64 {
		return index, d.ErrDenied
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, src); err != nil {
		return index, err
	}
	if hex.EncodeToString(hash.Sum(nil)) != expected {
		return index, d.ErrConflict
	}
	if _, err := src.Seek(0, io.SeekStart); err != nil {
		return index, err
	}
	hash.Reset()
	stream := io.TeeReader(src, hash)
	magic := make([]byte, len(packageMagic))
	var n uint32
	if _, err := io.ReadFull(stream, magic); err != nil || string(magic) != packageMagic || binary.Read(stream, binary.BigEndian, &n) != nil || n == 0 || n > maxHeader {
		return index, d.ErrConflict
	}
	header := make([]byte, n)
	if _, err := io.ReadFull(stream, header); err != nil || json.Unmarshal(header, &index.Receipts) != nil || !bytes.Equal(encode(index.Receipts), header) || len(index.Receipts) == 0 {
		return index, d.ErrConflict
	}
	var link string
	var prior d.Binding
	var versions []d.Version
	var limits []time.Time
	seen := map[string]bool{}
	for i, s := range index.Receipts {
		r, _, err := w.signedReceipt(s, false)
		plan := r.Batch.Plan
		if err != nil || r.Format != "matrix.audit.checkpoint.v1" || plan.Previous != link || i > 0 && !plan.Binding.Follows(prior) || plan.Number != uint64(i+1) {
			return ReplicaIndex{}, d.ErrConflict
		}
		for _, v := range r.Versions() {
			if v.ID == "" || v.ID == "null" || v.Size <= 0 || v.Size > d.MaxBytes+1<<20 || seen[v.Key] {
				return ReplicaIndex{}, d.ErrConflict
			}
			seen[v.Key] = true
			versions = append(versions, v)
			limits = append(limits, plan.RetainUntil)
		}
		link, prior = d.Digest(encode(s)), plan.Binding
	}
	if link != anchor {
		return ReplicaIndex{}, d.ErrConflict
	}
	index.Target = target
	for i, v := range versions {
		var stamp int64
		if binary.Read(stream, binary.BigEndian, &stamp) != nil {
			return ReplicaIndex{}, d.ErrConflict
		}
		until := time.Unix(0, stamp).UTC()
		raw := make([]byte, v.Size)
		if _, err := io.ReadFull(stream, raw); err != nil || d.Digest(raw) != v.SHA256 || until.Before(limits[i]) {
			return ReplicaIndex{}, d.ErrConflict
		}
		ids, err := dst.Versions(ctx, v.Key)
		if err != nil {
			return ReplicaIndex{}, err
		}
		if len(ids) > 1 {
			return ReplicaIndex{}, d.ErrUnproven
		}
		local := v
		if len(ids) == 0 {
			if fresh := time.Now().UTC().Truncate(time.Second).Add(time.Duration(w.Binding.RetainSeconds+1) * time.Second); fresh.After(until) {
				until = fresh
			}
			local.ID, err = dst.Create(ctx, v.Key, raw, until)
			if err != nil {
				return ReplicaIndex{}, err
			}
		} else {
			local.ID = ids[0]
		}
		body, proof, err := dst.Read(ctx, local)
		if err != nil {
			return ReplicaIndex{}, err
		}
		if local.Check(body, proof, until) != nil || proof.Until.Before(time.Now()) {
			return ReplicaIndex{}, d.ErrUnproven
		}
		index.Versions = append(index.Versions, Placement{v, local.ID, proof.Until})
	}
	if _, err := io.ReadFull(stream, make([]byte, 1)); err != io.EOF || hex.EncodeToString(hash.Sum(nil)) != expected {
		return ReplicaIndex{}, d.ErrConflict
	}
	return index, nil
}

type mappedReplica struct {
	origin    string
	storage   Store
	locations map[d.Version]Placement
}

func (m mappedReplica) Target() string                                     { return m.origin }
func (m mappedReplica) Versions(context.Context, string) ([]string, error) { return nil, d.ErrDenied }
func (m mappedReplica) Read(ctx context.Context, v d.Version) ([]byte, d.Proof, error) {
	loc, ok := m.locations[v]
	if !ok {
		return nil, d.Proof{}, d.ErrConflict
	}
	v.ID = loc.Local
	body, proof, err := m.storage.Read(ctx, v)
	if err == nil {
		err = v.Check(body, proof, loc.Until)
	}
	return body, proof, err
}

func (w Worker) RestoreReplica(ctx context.Context, index ReplicaIndex, target, anchor string, stage func([]byte) error) (d.Head, error) {
	if index.Target != target || target != w.Objects.Target() || target == w.Binding.Target {
		return d.Head{}, d.ErrDenied
	}
	m := mappedReplica{w.Binding.Target, w.Objects, map[d.Version]Placement{}}
	for _, v := range index.Versions {
		if _, exists := m.locations[v.Source]; exists || v.Local == "" || v.Local == "null" {
			return d.Head{}, d.ErrConflict
		}
		m.locations[v.Source] = v
	}
	w.Objects = m
	return w.Restore(ctx, index.Receipts, anchor, stage)
}
