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

// A purchase owns one reservation. Provider-side statistics never expose
// buyer, quote or meter identities to the adviser or the customer.
type PoolMember struct {
	Arrival *time.Time `json:"arrival,omitempty"`
	Home    string     `json:"home,omitempty"`
	Purchase
	Profile string           `json:"profile"`
	Units   map[string]int64 `json:"units"`
}

type PoolSnapshot struct {
	Signal   string            `json:"signal,omitempty"`
	Transfer *Transfer         `json:"transfer,omitempty"`
	Hosting  bool              `json:"hosting,omitempty"`
	LastMove string            `json:"lastMove,omitempty"`
	Expected map[string]int64  `json:"-"`
	Phase    cost.Phase        `json:"phase,omitempty"`
	Binding  string            `json:"binding,omitempty"`
	ID       string            `json:"id"`
	Version  int64             `json:"version"`
	Changed  time.Time         `json:"changed"`
	Members  []PoolMember      `json:"members"`
	Sample   *cost.Calibration `json:"sample,omitempty"`
}

func (p PoolSnapshot) contains(buyer, receipt string) bool {
	return slices.ContainsFunc(p.Members, func(m PoolMember) bool { return m.Buyer == buyer && m.Quote == receipt })
}

type PoolEstimate struct {
	study        string
	sample       *cost.Calibration
	Reference    string               `json:"reference,omitempty"`
	Ordinal      int                  `json:"ordinal,omitempty"`
	ScaleOut     bool                 `json:"scaleOut,omitempty"`
	FleetVersion string               `json:"fleetVersion,omitempty"`
	Version      int64                `json:"version"`
	Capacity     cost.Capacity        `json:"capacity"`
	Current      cost.ReservationLoad `json:"current"`
	Proposed     cost.ReservationLoad `json:"proposed"`
	Calibrated   bool                 `json:"calibrated"`
	SampleEnd    *time.Time           `json:"sampleEnd,omitempty"`
}

type poolPlacement struct {
	vacant   []PoolSnapshot
	occupied int64
	at       time.Time
	views    []poolView
	versions map[string]int64
	renewal  string
}

type poolView struct {
	slot          int
	snapshot      PoolSnapshot
	keep          []PoolMember
	current, base cost.ReservationLoad
}

func (d Study) validSearchCapacity(config *SearchCapacity) bool {
	l := d.Capacity.Limits
	return len(config.SharedProfiles) == 0 && d.Scope.Product == "business-audit" && d.Dimension == "eventsPerDay" &&
		l[d.Dimension] > 0 && l["eventsPerSecond"] > 0 && l["concurrentQueries"] > 0 && len(l) == 3
}
func (p Policy) managed(o quote.Offer) bool {
	w := p.Workbench
	return w != nil && w.ELK != nil && o.Product == "business-audit" && p.Studies[w.ELK.AuditTariff].Capacity != nil
}

func (d Study) load(ms []PoolMember) (cost.ReservationLoad, error) {
	var load cost.ReservationLoad
	for _, m := range ms {
		var err error
		load, err = d.Capacity.Reserve(load, m.Units)
		if err != nil {
			return load, err
		}
	}
	return load, nil
}

func (s Service) forPlacement(ctx context.Context, buyer, renew string, now time.Time) (Service, error) {
	w := s.Policy.Workbench
	if w == nil || w.ELK == nil || s.Policy.Studies[w.ELK.AuditTariff].Capacity == nil {
		if renew != "" {
			return Service{}, quote.Invalid
		}
		return s, nil
	}
	if renew != "" && !quote.ValidSolutionID(renew) {
		return Service{}, quote.Invalid
	}
	v := &poolPlacement{at: now, versions: map[string]int64{}}
	for i, id := range w.ELK.pools() {
		d := s.Policy.Studies[id]
		snap, err := s.DB.PoolState(ctx, id, 0)
		if err != nil {
			return Service{}, err
		}
		if snap.ID != id || !s.Policy.bound(snap) {
			return Service{}, cost.Conflict
		}
		v.versions[id] = snap.Version
		view := poolView{slot: i + 1, snapshot: snap, keep: snap.Members}
		view.current, err = d.load(view.keep)
		if err != nil {
			return Service{}, err
		}
		n := view.current.Used[d.Dimension]
		if n > math.MaxInt64-v.occupied {
			return Service{}, cost.Overflow
		}
		v.occupied += n
		if view.current.Members == 0 {
			v.vacant = append(v.vacant, snap)
		}
		view.base = view.current
		if renew != "" {
			j := slices.IndexFunc(view.keep, func(m PoolMember) bool { return m.Buyer == buyer && m.Quote == renew+"-business-audit" })
			if j < 0 {
				continue
			}
			if v.renewal != "" || !snap.ready() || snap.Transfer != nil {
				return Service{}, cost.Conflict
			}
			v.renewal = view.keep[j].Profile
			view.keep = slices.Delete(slices.Clone(view.keep), j, j+1)
			view.base, err = d.load(view.keep)
			if err != nil {
				return Service{}, err
			}
		}
		v.views = append(v.views, view)
	}
	if len(v.views) == 0 {
		return Service{}, Missing
	}
	s.Policy.placement = v
	return s, nil
}

func (p Policy) sampleBasis(id string, mix []string) string {
	w := p.Workbench.ELK
	return digest([]any{"pool-observation-v1", p.Book, p.Studies[id], w.Shared, p.Offers, cost.Mix(mix)})
}

func poolUnits(profile quote.Profile, limits map[string]int64) map[string]int64 {
	units := map[string]int64{}
	for key := range limits {
		units[key] = profile.Limits[key].Preset
	}
	return units
}

// Always plan the post-admission mix. A renewal replaces exactly one
// existing receipt of the same tier. Spare capacity does not pay a share.
func (p Policy) candidate(o quote.Offer, profile quote.Profile, now time.Time) ([]string, map[string]cost.Reservation, *PoolEstimate, error) {
	w := p.Workbench.ELK
	v := p.placement
	if v == nil {
		mix := w.SharedProfiles
		if !slices.Contains(mix, profile.ID) {
			mix = []string{profile.ID}
		}
		return mix, w.Shared, nil, nil
	}
	if v.renewal != "" && v.renewal != profile.ID {
		return nil, nil, nil, quote.Outside
	}
	d := p.Studies[w.AuditTariff]
	cap := d.Capacity
	view := v.views[0]
	if profile.Placement != "shared" {
		return nil, nil, &PoolEstimate{Version: view.snapshot.Version, Capacity: *cap, Current: view.current, Proposed: view.current}, nil
	}
	slots := make([]cost.Slot, len(v.views))
	for i, x := range v.views {
		phase := x.snapshot.Phase
		if x.slot == 1 {
			phase = cost.Ready
		}
		if x.snapshot.Transfer != nil {
			phase = cost.Stopping
		}
		slots[i] = cost.Slot{Phase: phase, Load: x.base}
	}
	i, proposed, err := cap.Place(slots, poolUnits(profile, cap.Limits), d.Dimension)
	if err != nil {
		return nil, nil, nil, err
	}
	view = v.views[i]
	snap := view.snapshot
	report := &PoolEstimate{study: snap.ID, sample: snap.Sample, Version: snap.Version, Capacity: *cap, Current: view.current, Proposed: proposed}
	if len(w.Elastic) > 0 {
		report.Reference = digest(snap.ID)
		report.Ordinal = view.slot
		report.ScaleOut = snap.Phase == cost.Parked
		report.FleetVersion = digest(v.versions)
	}
	mix := []string{profile.ID}
	for _, x := range view.keep {
		slot := o.Profile(x.Profile)
		if slot.Placement != "shared" || !maps.Equal(x.Units, poolUnits(slot, cap.Limits)) {
			return nil, nil, nil, quote.Stale
		}
		mix = append(mix, x.Profile)
	}
	sample := snap.Sample
	resources, ok := sample.Apply(w.Shared, p.sampleBasis(snap.ID, mix), now)
	if ok {
		report.Calibrated = true
		report.SampleEnd = &sample.Until
	}
	return mix, resources, report, nil
}

func (s Service) admission(v Solution) (*PoolSnapshot, error) {
	fleet := s.Policy.placement
	if fleet == nil || v.Sheet.Plan.Items[1].Placement != "shared" {
		return nil, nil
	}
	item := v.Sheet.Plan.Items[1].Selected
	index := slices.IndexFunc(fleet.views, func(x poolView) bool { return v.Estimate.Pool.matches(s.Policy.Workbench.ELK, x.snapshot.ID) })
	if index < 0 {
		return nil, quote.Stale
	}
	view := fleet.views[index]
	snap := view.snapshot
	if len(fleet.versions) > 1 {
		snap.Expected = fleet.versions
	}
	if snap.Transfer != nil {
		return nil, cost.Conflict
	}
	if view.slot > 1 {
		phase, err := snap.Phase.Admit()
		if err != nil {
			return nil, err
		}
		snap.Phase = phase
	}
	d := s.Policy.Studies[snap.ID]
	units := map[string]int64{}
	for k := range d.Capacity.Limits {
		units[k] = item.Selection[k]
	}
	if _, err := d.Capacity.Reserve(view.base, units); err != nil {
		return nil, err
	}
	receipt := v.Sheet.ID + "-business-audit"
	for _, fixed := range s.Policy.Studies {
		if fixed.Capacity != nil || fixed.Scope.Product != "business-audit" {
			continue
		}
		for _, bound := range fixed.purchases() {
			if bound.Buyer == v.Buyer && bound.Quote == receipt {
				return nil, cost.Conflict
			}
		}
	}
	key := digest([]string{v.Buyer, receipt})
	member := PoolMember{Purchase: Purchase{ID: key, Buyer: v.Buyer, Quote: receipt}, Profile: item.Profile, Units: units}
	if fleet.renewal != "" {
		for _, old := range snap.Members {
			if old.Buyer == v.Buyer && old.Quote == v.Sheet.Plan.Brief.Renew+"-business-audit" {
				member.Home = old.Home
			}
		}
	} else if s.Policy.Workbench.ELK.Prediction != nil {
		member.Arrival = &fleet.at
	}
	snap.Members = append(slices.Clone(view.keep), member)
	if fleet.renewal == "" {
		snap.Sample = nil
	}
	snap.Version++
	return &snap, nil
}

// Bind actual costs to the receipts occupying the pool at this version.
// Previous versions remain available after a release or renewal.
func (s Service) studyAt(ctx context.Context, id string, version int64) (Study, PoolSnapshot, error) {
	d, ok := s.Policy.Studies[id]
	if !ok {
		return Study{}, PoolSnapshot{}, Missing
	}
	if d.Capacity == nil {
		if version != 0 {
			return d, PoolSnapshot{}, Missing
		}
		return d, PoolSnapshot{}, nil
	}
	p, err := s.DB.PoolState(ctx, id, version)
	if err != nil {
		return d, p, err
	}
	if p.Phase != "" && !s.Policy.bound(p) {
		return d, p, cost.Conflict
	}
	if p.Transfer != nil {
		return d, p, cost.Conflict
	}
	if (p.Phase == cost.Parked || p.Phase == cost.Warm) && len(p.Members) == 0 {
		d.Scope = standbyScope(d.Scope, p)
		d.revision, d.retained = p.Version, true
		return d, p, nil
	}
	if len(p.Members) == 0 || !p.ready() {
		return d, p, cost.Incomplete
	}
	d.revision = p.Version
	for _, m := range p.Members {
		d.Pool = append(d.Pool, m.Purchase)
	}
	return d, p, nil
}

func (s Service) Capacity(ctx context.Context, g Grant, id string) (any, error) {
	if !g.Finance {
		return nil, Denied
	}
	d := s.Policy.Studies[id]
	if d.Capacity == nil {
		return nil, Missing
	}
	p, err := s.DB.PoolState(ctx, id, 0)
	if err != nil {
		return nil, err
	}
	load, err := d.load(p.Members)
	if err != nil {
		return nil, err
	}
	keys := map[string]string{}
	var mix []string
	for _, m := range p.Members {
		keys[m.ID] = m.Profile
		mix = append(mix, m.Profile)
	}
	if p.Hosting && p.Phase == cost.Parked {
		d.Scope = standbyScope(d.Scope, p)
		d.retained = true
	}
	_, calibrated := p.Sample.Apply(d.forecastBase(s.Policy.Workbench.ELK.Shared), s.Policy.sampleBasis(id, mix), s.Now())
	result := map[string]any{"capacity": d.Capacity, "version": p.Version, "current": load, "reservations": keys, "calibrated": calibrated}
	if p.Transfer != nil {
		result["moving"] = true
	}
	if p.LastMove != "" {
		result["lastMove"] = p.LastMove
	}
	if p.Hosting {
		result["hosting"] = true
	}
	if p.Phase == cost.Parked || p.Phase == cost.Warm {
		result["retainedRevision"] = retainedRevision(id, p.Version)
	}
	if p.Phase != "" {
		result["phase"] = p.Phase
		result["changed"] = p.Changed
	}
	return result, nil
}

type ReleaseReservation struct {
	Version     int64  `json:"version"`
	Reservation string `json:"reservation"`
}

func (s Service) Release(ctx context.Context, g Grant, id string, in ReleaseReservation) error {
	if !slices.Contains(g.ReleasePools, id) || g.Center != s.Policy.Studies[id].Scope.Center {
		return Denied
	}
	if s.Policy.Studies[id].Capacity == nil {
		return Missing
	}
	p, err := s.DB.PoolState(ctx, id, 0)
	if err != nil {
		return err
	}
	if p.Version != in.Version || !s.Policy.bound(p) || p.Transfer != nil {
		return cost.Conflict
	}
	i := slices.IndexFunc(p.Members, func(m PoolMember) bool { return m.ID == in.Reservation })
	if i < 0 {
		return Missing
	}
	home := p.Members[i].Home
	p.Members = slices.Delete(slices.Clone(p.Members), i, i+1)
	if p.Phase != "" && len(p.Members) == 0 {
		p.Phase, err = p.Phase.Empty()
		if err != nil {
			return err
		}
	}
	p.Sample = nil
	p.Version++
	if home != "" {
		h, err := s.DB.PoolState(ctx, home, 0)
		if err != nil {
			return err
		}
		if !h.Hosting || !s.Policy.bound(h) || h.Transfer != nil {
			return cost.Conflict
		}
		h.Hosting = false
		h.Sample = nil
		h.Version++
		return s.DB.ChangePair(ctx, p, h, g.Principal)
	}
	return s.DB.ChangePool(ctx, p, g.Principal)
}
