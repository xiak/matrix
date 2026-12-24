package archive

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	d "github.com/xiak/matrix/app/service/audit/internal/domain/archive"
)

// A pair is one registered placement, not two independent archive heads.
// PostgreSQL fences the single signed order. Both hosts store exactly the
// same bytes; no host is allowed to manufacture an alternate checkpoint.
type Vault interface {
	Destination
	ExtensionStore
}

type Mirror struct {
	sites [2]Vault
	retry [2]atomic.Pointer[time.Time]
}

func NewMirror(a, b Vault) *Mirror { return &Mirror{sites: [2]Vault{a, b}} }

func (m *Mirror) Target() string { return d.PairedTarget(m.sites[0].Target(), m.sites[1].Target()) }

// Only transport loss is survivable. Credentials, retention evidence,
// clock and content errors on either side take precedence over availability.
func (m *Mirror) visit(ctx context.Context, fn func(context.Context, int, Vault) error) error {
	if m.Target() == "" {
		return d.ErrDenied
	}
	// A single transient connection reset on the survivor must not cause
	// simultaneous exclusion of both sites. Disregard the cooldown once.
	// All mutation closures reconcile an exact version before another write.
	err := m.attempt(ctx, fn, false)
	if !errors.Is(err, d.ErrOffline) {
		return err
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(150 * time.Millisecond):
	}
	return m.attempt(ctx, fn, true)
}

func (m *Mirror) attempt(ctx context.Context, fn func(context.Context, int, Vault) error, probe bool) error {
	var errs [2]error
	var group sync.WaitGroup
	for i, site := range m.sites {
		// Do not multiply a transport timeout by every object and evidence
		// check in a batch. Each partition probes again after a bounded pause.
		if until := m.retry[i].Load(); !probe && until != nil && time.Now().Before(*until) {
			errs[i] = d.ErrOffline
			continue
		}
		group.Go(func() {
			limit := 8 * time.Second
			if probe {
				limit = 2 * time.Second
			}
			call, cancel := context.WithTimeout(ctx, limit)
			defer cancel()
			errs[i] = fn(call, i, site)
			if errors.Is(errs[i], context.DeadlineExceeded) && call.Err() != nil {
				errs[i] = d.ErrOffline
			}
			if errors.Is(errs[i], d.ErrOffline) {
				until := time.Now().Add(3 * time.Second)
				m.retry[i].Store(&until)
			} else if errs[i] == nil {
				m.retry[i].Store(nil)
			}
		})
	}
	group.Wait()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var healthy bool
	for _, err := range errs {
		if err == nil {
			healthy = true
			continue
		}
		if !errors.Is(err, d.ErrOffline) {
			return err
		}
	}
	if !healthy {
		return d.ErrOffline
	}
	return nil
}

func candidate(ctx context.Context, site Store, key string) (string, error) {
	ids, err := site.Versions(ctx, key)
	if err != nil {
		return "", err
	}
	return d.SoleVersion(ids)
}

func (m *Mirror) Versions(ctx context.Context, key string) ([]string, error) {
	return m.discover(ctx, key, nil)
}

// Each site can start its own exact read as soon as its listing is unique.
// No proof crosses sites or survives this discovery attempt.
func (m *Mirror) discover(ctx context.Context, key string, prove func(context.Context, Vault, string) error) ([]string, error) {
	var ids d.Locations
	var absent [2]bool
	err := m.visit(ctx, func(ctx context.Context, i int, site Vault) error {
		id, err := candidate(ctx, site, key)
		absent[i] = err == nil && id == ""
		if err == nil && id != "" && prove != nil {
			err = prove(ctx, site, id)
		}
		// A listing alone cannot occupy a position after a lost read.
		ids[i] = ""
		if err == nil {
			ids[i] = id
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	// While both sites are reachable the signer must wait for both.
	if absent[0] || absent[1] {
		return nil, nil
	}
	return []string{ids.ID()}, nil
}

func (m *Mirror) FindOrCreate(ctx context.Context, key string, raw []byte, until time.Time) (string, error) {
	return m.place(ctx, d.Version{Key: key, Size: len(raw), SHA256: d.Digest(raw)}, raw, until)
}

// A fast host can verify its PUT while its peer is still admitting the
// bucket. Only the completed per-site proofs cross the join.
func (m *Mirror) place(ctx context.Context, v d.Version, raw []byte, until time.Time) (string, error) {
	var ids d.Locations
	err := m.visit(ctx, func(ctx context.Context, i int, site Vault) error {
		id, err := place(ctx, site, v, raw, until)
		ids[i] = id
		return err
	})
	return ids.ID(), err
}

// The occupied positions in a receipt never change. A host that was offline
// may subsequently hold one repair copy. Only that vacant position permits
// discovery, always bound to the signed key, size and content digest.
func (m *Mirror) inspect(ctx context.Context, v d.Version, body bool) ([]byte, d.Proof, error) {
	ids, err := d.ParseLocations(v.ID)
	if err != nil {
		return nil, d.Proof{}, err
	}
	var bytes [2][]byte
	var proofs [2]d.Proof
	err = m.visit(ctx, func(ctx context.Context, i int, site Vault) error {
		local := v
		local.ID = ids[i]
		if local.ID == "" {
			id, err := candidate(ctx, site, v.Key)
			if err != nil || id == "" {
				return err
			}
			local.ID = id
		}
		if !body && ids[i] != "" {
			proof, err := site.Protection(ctx, local)
			if err != nil {
				return err
			}
			if !proof.Protects(proof.Until) {
				return d.ErrUnproven
			}
			proofs[i] = proof
			return nil
		}
		raw, proof, err := site.Read(ctx, local)
		if err != nil {
			return err
		}
		if len(raw) != v.Size || d.Digest(raw) != v.SHA256 {
			return d.ErrConflict
		}
		if !proof.Protects(proof.Until) {
			return d.ErrUnproven
		}
		bytes[i], proofs[i] = raw, proof
		return nil
	})
	if err != nil {
		return nil, d.Proof{}, err
	}
	var result d.Proof
	var raw []byte
	for i, proof := range proofs {
		if proof.Until.IsZero() {
			continue
		}
		if result.Until.IsZero() || proof.Until.Before(result.Until) {
			result = proof
			raw = bytes[i]
		}
	}
	if result.Until.IsZero() {
		return nil, d.Proof{}, d.ErrUnproven
	}
	return raw, result, nil
}

func (m *Mirror) Read(ctx context.Context, v d.Version) ([]byte, d.Proof, error) {
	return m.inspect(ctx, v, true)
}
func (m *Mirror) Protection(ctx context.Context, v d.Version) (d.Proof, error) {
	_, proof, err := m.inspect(ctx, v, false)
	return proof, err
}
func (m *Mirror) Extend(ctx context.Context, v d.Version, until time.Time) error {
	ids, err := d.ParseLocations(v.ID)
	if err != nil {
		return err
	}
	return m.visit(ctx, func(ctx context.Context, i int, site Vault) error {
		local := v
		local.ID = ids[i]
		if local.ID == "" {
			id, err := candidate(ctx, site, local.Key)
			if err != nil || id == "" {
				return err
			}
			local.ID = id
		}
		p, err := site.Protection(ctx, local)
		if err != nil {
			return err
		}
		if !p.Protects(p.Until) {
			return d.ErrUnproven
		}
		if !until.After(p.Until) {
			return nil
		}
		return site.Extend(ctx, local, until)
	})
}

// Fill a single vacant position using the surviving exact version. A retry
// after a lost PUT response reconciles the candidate instead of rewriting it.
func (m *Mirror) repair(ctx context.Context, v d.Version, until time.Time, retry bool) error {
	ids, err := d.ParseLocations(v.ID)
	if err != nil {
		return err
	}
	if ids[0] != "" && ids[1] != "" {
		return nil
	}
	dst := 0
	if ids[0] != "" {
		dst = 1
	}
	// A failed destination must not force a large source GET every second.
	// After a transport loss probe the gap before reading the survivor.
	// An empty probe never authorizes a PUT.
	v.ID = ""
	if retry {
		v.ID, err = candidate(ctx, m.sites[dst], v.Key)
		if err != nil {
			return err
		}
	}
	src := v
	src.ID = ids[1-dst]
	raw, proof, err := m.sites[1-dst].Read(ctx, src)
	if err != nil {
		return err
	}
	if err = src.Check(raw, proof, until); err != nil {
		return err
	}
	// FindOrCreate already reconciles a unique version before a conditional
	// PUT. After expiry only an already protected copy can be adopted.
	if v.ID == "" {
		if time.Now().Before(proof.Until) {
			v.ID, err = m.sites[dst].FindOrCreate(ctx, v.Key, raw, proof.Until)
		} else if !retry {
			v.ID, err = candidate(ctx, m.sites[dst], v.Key)
		}
	}
	if err != nil {
		return err
	}
	if v.ID == "" || v.ID == "null" {
		return d.ErrUnproven
	}
	copied, lock, err := m.sites[dst].Read(ctx, v)
	if err != nil {
		return err
	}
	if err = v.Check(copied, lock, until); err != nil {
		return err
	}
	if !lock.Until.Before(proof.Until) {
		return nil
	}
	if err = m.sites[dst].Extend(ctx, v, proof.Until); err != nil {
		return err
	}
	copied, lock, err = m.sites[dst].Read(ctx, v)
	if err != nil {
		return err
	}
	return v.Check(copied, lock, proof.Until)
}

// Replicate follows committed receipts independently of renewal. Only the
// first unconfirmed sequence is retried during a partition. A new process
// rechecks the immutable journal and adopts any completed repair.
func (p Publisher) Replicate(ctx context.Context, q Queue, history []Generation, sites *Mirror) error {
	if !p.Binding.Valid() || p.Binding.Target != sites.Target() {
		return d.ErrDenied
	}
	worker := Worker{Binding: p.Binding, Keys: Custody{Public: p.Public}, History: history}
	var cursor verifiedPrefix
	var retry bool
	for {
		r, next, err := cursor.next(ctx, worker, q)
		if err != nil {
			return err
		}
		if r != nil {
			for _, v := range r.Versions() {
				if err = sites.repair(ctx, v, r.Batch.Plan.RetainUntil, retry); err != nil {
					break
				}
			}
			retry = errors.Is(err, d.ErrOffline)
			if err == nil {
				cursor = next
				continue
			}
			if !retry {
				return err
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
}
