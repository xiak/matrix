package usecase

import (
	"context"
	"maps"
	"slices"
	"time"

	"github.com/xiak/matrix/app/service/commerce/internal/domain/cost"
	"github.com/xiak/matrix/app/service/commerce/internal/domain/quote"
)

// A purchase owns one reservation. Provider-side statistics never expose
// buyer, quote or meter identities to the adviser or the customer.
type PoolMember struct {
	Purchase
	Profile string           `json:"profile"`
	Units   map[string]int64 `json:"units"`
}

type PoolSnapshot struct {
	ID      string            `json:"id"`
	Version int64             `json:"version"`
	Changed time.Time         `json:"changed"`
	Members []PoolMember      `json:"members"`
	Sample  *cost.Calibration `json:"sample,omitempty"`
}

func (p PoolSnapshot) contains(buyer, receipt string) bool {
	return slices.ContainsFunc(p.Members, func(m PoolMember) bool { return m.Buyer == buyer && m.Quote == receipt })
}

type PoolEstimate struct {
	Version    int64                `json:"version"`
	Capacity   cost.Capacity        `json:"capacity"`
	Current    cost.ReservationLoad `json:"current"`
	Proposed   cost.ReservationLoad `json:"proposed"`
	Calibrated bool                 `json:"calibrated"`
	SampleEnd  *time.Time           `json:"sampleEnd,omitempty"`
}

type poolPlacement struct {
	at            time.Time
	snapshot      PoolSnapshot
	keep          []PoolMember
	current, base cost.ReservationLoad
	renewal       string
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
	id := w.ELK.AuditTariff
	d := s.Policy.Studies[id]
	snap, err := s.DB.PoolState(ctx, id, 0)
	if err != nil {
		return Service{}, err
	}
	v := &poolPlacement{at: now, snapshot: snap, keep: snap.Members}
	v.current, err = d.load(v.keep)
	if err != nil {
		return Service{}, err
	}
	v.base = v.current
	if renew != "" {
		if !quote.ValidSolutionID(renew) {
			return Service{}, quote.Invalid
		}
		i := slices.IndexFunc(v.keep, func(m PoolMember) bool { return m.Buyer == buyer && m.Quote == renew+"-business-audit" })
		if i < 0 {
			return Service{}, Missing
		}
		v.renewal = v.keep[i].Profile
		v.keep = slices.Delete(slices.Clone(v.keep), i, i+1)
		v.base, err = d.load(v.keep)
		if err != nil {
			return Service{}, err
		}
	}
	s.Policy.placement = v
	return s, nil
}

func (p Policy) sampleBasis(mix []string) string {
	w := p.Workbench.ELK
	return digest([]any{"pool-observation-v1", p.Book, p.Studies[w.AuditTariff], w.Shared, p.Offers, cost.Mix(mix)})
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
	report := &PoolEstimate{Version: v.snapshot.Version, Capacity: *cap, Current: v.current, Proposed: v.current}
	if profile.Placement != "shared" {
		return nil, nil, report, nil
	}
	proposed, err := cap.Reserve(v.base, poolUnits(profile, cap.Limits))
	if err != nil {
		return nil, nil, nil, err
	}
	report.Proposed = proposed
	mix := []string{profile.ID}
	for _, x := range v.keep {
		slot := o.Profile(x.Profile)
		if slot.Placement != "shared" || !maps.Equal(x.Units, poolUnits(slot, cap.Limits)) {
			return nil, nil, nil, quote.Stale
		}
		mix = append(mix, x.Profile)
	}
	sample := v.snapshot.Sample
	resources, ok := sample.Apply(w.Shared, p.sampleBasis(mix), now)
	if ok {
		report.Calibrated = true
		report.SampleEnd = &sample.Until
	}
	return mix, resources, report, nil
}

func (s Service) admission(v Solution) (*PoolSnapshot, error) {
	view := s.Policy.placement
	if view == nil || v.Sheet.Plan.Items[1].Placement != "shared" {
		return nil, nil
	}
	item := v.Sheet.Plan.Items[1].Selected
	snap := view.snapshot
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
	snap.Members = append(slices.Clone(view.keep), PoolMember{Purchase: Purchase{ID: key, Buyer: v.Buyer, Quote: receipt}, Profile: item.Profile, Units: units})
	if view.renewal == "" {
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
	if len(p.Members) == 0 {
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
	_, calibrated := p.Sample.Apply(s.Policy.Workbench.ELK.Shared, s.Policy.sampleBasis(mix), s.Now())
	return map[string]any{"capacity": d.Capacity, "version": p.Version, "current": load, "reservations": keys, "calibrated": calibrated}, nil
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
	if p.Version != in.Version {
		return cost.Conflict
	}
	i := slices.IndexFunc(p.Members, func(m PoolMember) bool { return m.ID == in.Reservation })
	if i < 0 {
		return Missing
	}
	p.Members = slices.Delete(slices.Clone(p.Members), i, i+1)
	p.Sample = nil
	p.Version++
	return s.DB.ChangePool(ctx, p, g.Principal)
}
