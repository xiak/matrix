package usecase

import (
	"context"
	"maps"
	"slices"
	"time"

	"github.com/xiak/matrix/app/service/commerce/internal/domain/cost"
	"github.com/xiak/matrix/app/service/commerce/internal/domain/quote"
)

func (w SearchCapacity) pools() []string { return append([]string{w.AuditTariff}, w.Elastic...) }

// The stable reference belongs to the private estimate. Older receipts
// were all issued against the primary. List order is only a tie breaker.
func (v *PoolEstimate) matches(w *SearchCapacity, id string) bool {
	if v == nil || v.Reference == "" {
		return id == w.AuditTariff
	}
	return v.Reference == digest(id)
}

func (p Policy) validFleet(w *SearchCapacity) bool {
	if len(w.Elastic) == 0 {
		return w.IdleSeconds == 0
	}
	primary := p.Studies[w.AuditTariff]
	if len(w.Elastic) > 15 || w.IdleSeconds < 30 || w.IdleSeconds > 86400 || primary.Capacity == nil {
		return false
	}
	// Every physical meter belongs to at most one pool. Reusing another
	// study's resource through a differently named rate is also forbidden.
	owners := map[[2]string]string{}
	ids := w.pools()
	for key, d := range p.Studies {
		for _, r := range d.Scope.Resources {
			m := p.Book.Meters[r.CPU]
			k := [2]string{m.Account, m.Resource}
			if old, ok := owners[k]; ok && (slices.Contains(ids, old) || slices.Contains(ids, key)) {
				return false
			}
			owners[k] = key
		}
	}
	for i, id := range ids {
		d := p.Studies[id]
		if slices.Contains(ids[:i], id) || d.Capacity == nil || d.Capacity.MaxMembers != primary.Capacity.MaxMembers ||
			!maps.Equal(d.Capacity.Limits, primary.Capacity.Limits) || d.Scope.Seconds != primary.Scope.Seconds ||
			d.Scope.Environment != "sandbox" || len(d.Scope.Resources) != 5 {
			return false
		}
		seen := map[string]bool{}
		for _, r := range d.Scope.Resources {
			if seen[r.Service] || !slices.Contains([]string{"elasticsearch", "logstash", "kibana", "postgres", "web"}, r.Service) || (r.Storage != "") != (r.Service == "postgres") {
				return false
			}
			seen[r.Service] = true
		}
	}
	return true
}

func (p PoolSnapshot) ready() bool { return p.Phase == "" || p.Phase == cost.Ready }

func (p Policy) bound(s PoolSnapshot) bool {
	if s.ID == p.Workbench.ELK.AuditTariff {
		return s.Phase == "" && s.Binding == ""
	}
	return s.Version == 0 || s.Binding == p.binding(s.ID) && s.Phase != ""
}

func (p Policy) binding(id string) string {
	d := p.Studies[id]
	resources := map[string][2]string{}
	for _, r := range d.Scope.Resources {
		m := p.Book.Meters[r.CPU]
		resources[r.Service] = [2]string{m.Account, m.Resource}
	}
	return digest([]any{id, d.Scope.Center, resources})
}

// The signed product parameters are not an instruction to provision an
// unhealthy stack, even when the commercial reservation already exists.
func (s Service) deliveryReady(ctx context.Context, buyer, receipt string) error {
	for _, id := range s.Policy.Workbench.ELK.pools() {
		p, err := s.DB.PoolState(ctx, id, 0)
		if err != nil {
			return err
		}
		if p.contains(buyer, receipt) {
			if !s.Policy.bound(p) || !p.ready() {
				return cost.Conflict
			}
			return nil
		}
	}
	return quote.Stale
}

// PoolDriver runs only on an explicitly authorized resource host.
// An incomplete step is retried from observed state, including after a crash.
type PoolDriver interface {
	Step(ctx context.Context, online bool) (converged bool, err error)
}

// Fence executes one bounded driver step under the same policy and version
// locks as admission. State transitions commit separately from engine I/O.
type PoolStore interface {
	PoolState(context.Context, string, int64) (PoolSnapshot, error)
	ChangePool(context.Context, PoolSnapshot, string) error
	Fence(context.Context, string, int64, func() error) error
}

func (p Policy) Reconcile(ctx context.Context, db PoolStore, driver PoolDriver, id string, now time.Time) error {
	if p.Workbench == nil || p.Workbench.ELK == nil || !slices.Contains(p.Workbench.ELK.Elastic, id) {
		return Denied
	}
	v, err := db.PoolState(ctx, id, 0)
	if err != nil {
		return err
	}
	if v.ID != id || !p.bound(v) {
		return cost.Conflict
	}
	const actor = "pool-worker"
	if v.Version == 0 {
		// The first action on an opted-in standby is to park it. The
		// scheduler cannot sell this slot until parking is verified.
		v.Binding = p.binding(id)
		v.Phase = cost.Stopping
	} else {
		next, operate, err := v.Phase.Next(len(v.Members), now.Sub(v.Changed), time.Duration(p.Workbench.ELK.IdleSeconds)*time.Second)
		if err != nil || next == v.Phase {
			return err
		}
		if operate {
			done := false
			err = db.Fence(ctx, id, v.Version, func() error {
				var e error
				done, e = driver.Step(ctx, next == cost.Ready)
				return e
			})
			if err != nil || !done {
				return err
			}
		}
		v.Phase = next
	}
	v.Version++
	return db.ChangePool(ctx, v, actor)
}
