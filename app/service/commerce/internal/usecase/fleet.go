package usecase

import (
	"context"
	"maps"
	"math"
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
		return w.IdleSeconds == 0 && w.Prediction == nil
	}
	primary := p.Studies[w.AuditTariff]
	if w.Prediction != nil && !w.Prediction.Valid() {
		return false
	}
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
			for _, k := range r.Keys() {
				if p.Book.Meters[k].Rate == nil {
					return false
				}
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
	if v.Transfer != nil {
		return nil
	}
	rules := p.Workbench.ELK.Prediction
	if v.Phase == cost.Parked && rules != nil {
		return p.preheat(ctx, db, v, now)
	}
	if v.Version == 0 {
		// The first action on an opted-in standby is to park it. The
		// scheduler cannot sell this slot until parking is verified.
		v.Binding = p.binding(id)
		v.Phase = cost.Stopping
	} else {
		grace := time.Duration(p.Workbench.ELK.IdleSeconds) * time.Second
		if v.Phase == cost.Warm && rules != nil {
			grace = time.Duration(rules.WarmSeconds) * time.Second
		}
		next, operate, err := v.Phase.Next(len(v.Members), now.Sub(v.Changed), grace)
		if err != nil || next == v.Phase {
			return err
		}
		if operate {
			done := false
			err = db.Fence(ctx, id, v.Version, func() error {
				var e error
				done, e = driver.Step(ctx, next == cost.Warm || next == cost.Ready || next == cost.Maintenance)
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

func retainedRevision(id string, version int64) string {
	return digest([]any{"parked-ledger-v1", id, version})
}

type FleetStatement struct {
	cost.Comparison
	Active       int              `json:"active"`
	RetainedNano int64            `json:"retainedNano"`
	Versions     map[string]int64 `json:"versions"`
}

// Finance only. Rebuild the whole roster at a single consistent cut.
// No estimate or missing meter is permitted to replace an actual cost.
func (s Service) FleetMargin(ctx context.Context, g Grant, primary string) (FleetStatement, error) {
	var empty FleetStatement
	if !g.Finance {
		return empty, Denied
	}
	w := s.Policy.Workbench
	if w == nil || w.ELK == nil || w.ELK.AuditTariff != primary || len(w.ELK.Elastic) == 0 {
		return empty, Missing
	}
	o, err := s.Policy.product("business-audit")
	if err != nil {
		return empty, err
	}
	out := FleetStatement{Versions: map[string]int64{}}
	var margins []cost.Margin
	var forecast int64
	// The primary is visited first. Store evidence at the home tariff,
	// including when its engines have been parked or reused.
	homeStorage := map[string]int64{}
	for _, id := range w.ELK.pools() {
		d, v, err := s.studyAt(ctx, id, 0)
		if err != nil {
			return empty, err
		}
		statement, err := s.MarginAt(ctx, g, id, v.Version)
		if err != nil {
			return empty, err
		}
		out.Versions[id] = v.Version
		margins = append(margins, statement.Margin)
		if d.retained {
			if v.Phase == cost.Warm {
				out.Active++
			}
			if statement.CostNano > math.MaxInt64-out.RetainedNano {
				return empty, cost.Overflow
			}
			out.RetainedNano += statement.CostNano
		} else {
			out.Active++
		}
		storage, hosted := homeStorage[id]
		if v.Hosting != hosted {
			return empty, cost.Conflict
		}
		delete(homeStorage, id)
		var mix []string
		for _, m := range v.Members {
			profile := o.Profile(m.Profile)
			_, size, err := reserved(profile)
			if err != nil || profile.Placement != "shared" || size > math.MaxInt64-storage {
				return empty, quote.Stale
			}
			if m.Home != "" {
				if _, ok := homeStorage[m.Home]; ok || id != primary {
					return empty, cost.Conflict
				}
				homeStorage[m.Home] = size
			} else {
				storage += size
			}
			mix = append(mix, m.Profile)
		}
		resources, _ := v.Sample.Apply(d.forecastBase(w.ELK.Shared), s.Policy.sampleBasis(id, mix), statement.From)
		line, err := d.Scope.Forecast(s.Policy.Book, resources, 1, storage, statement.From)
		if err != nil {
			return empty, err
		}
		if line.TotalNano > math.MaxInt64-forecast {
			return empty, cost.Overflow
		}
		forecast += line.TotalNano
	}
	if len(homeStorage) > 0 {
		return empty, cost.Conflict
	}
	for id, version := range out.Versions {
		v, err := s.DB.PoolState(ctx, id, 0)
		if err != nil {
			return empty, err
		}
		if v.Version != version {
			return empty, cost.Conflict
		}
	}
	out.Comparison, err = cost.ComparePools(margins, forecast, w.TargetBPS)
	if err != nil {
		return empty, err
	}
	return out, nil
}

func (d Study) forecastBase(all map[string]cost.Reservation) map[string]cost.Reservation {
	if !d.retained {
		return all
	}
	m := map[string]cost.Reservation{}
	for _, r := range d.Scope.Resources {
		m[r.Service] = all[r.Service]
	}
	return m
}

// A moved subscriber keeps its original API and evidence ledger online.
func standbyScope(scope cost.Scope, p PoolSnapshot) cost.Scope {
	kept := []cost.ResourceMeters{}
	for _, r := range scope.Resources {
		if r.Service == "postgres" || r.Service == "web" && p.Hosting || p.Phase == cost.Warm && r.Service != "web" {
			kept = append(kept, r)
		}
	}
	scope.Resources = kept
	return scope
}

// Quote the post-admission state. The chosen stack is already costed
// in full. Divide other vacant reservations over live committed units.
// A pinned renewal neither gains nor loses its original weight.
func (p Policy) withStandby(chosen string, line cost.Forecast, now time.Time) (cost.Forecast, error) {
	v := p.placement
	occupied := v.occupied
	if v.renewal == "" {
		if line.Weight > math.MaxInt64-occupied {
			return cost.Forecast{}, cost.Overflow
		}
		occupied += line.Weight
	}
	for _, slot := range v.vacant {
		id := slot.ID
		if id == chosen {
			continue
		}
		scope := p.Studies[id].Scope
		if id != p.Workbench.ELK.AuditTariff {
			scope = standbyScope(scope, slot)
		}
		idle, err := scope.Forecast(p.Book, p.Workbench.ELK.Shared, 1, 0, now)
		if err != nil {
			return cost.Forecast{}, err
		}
		line, err = line.IncludeStandby(idle, occupied)
		if err != nil {
			return cost.Forecast{}, err
		}
	}
	return line, nil
}

type MaintenanceRequest struct {
	Version int64  `json:"version"`
	Action  string `json:"action"`
}

// Maintenance changes availability, never data ownership or retention.
// Actual retirement still requires the product owner's own authorization.
func (s Service) MaintainPool(ctx context.Context, g Grant, id string, in MaintenanceRequest) error {
	if !slices.Contains(g.MaintainPools, id) || g.Center != s.Policy.Studies[id].Scope.Center ||
		s.Policy.Workbench == nil || s.Policy.Workbench.ELK == nil || !slices.Contains(s.Policy.Workbench.ELK.Elastic, id) {
		return Denied
	}
	if in.Version < 1 || (in.Action != "enter" && in.Action != "leave") {
		return cost.Invalid
	}
	p, err := s.DB.PoolState(ctx, id, 0)
	if err != nil {
		return err
	}
	if p.Version != in.Version || !s.Policy.bound(p) || p.Transfer != nil || p.Hosting {
		return cost.Conflict
	}
	p.Phase, err = p.Phase.PrepareMaintenance(len(p.Members), in.Action)
	if err != nil {
		return err
	}
	p.Version++
	return s.DB.ChangePool(ctx, p, g.Principal)
}
