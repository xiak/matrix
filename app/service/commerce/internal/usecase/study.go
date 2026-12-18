package usecase

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"slices"
	"time"

	"github.com/xiak/matrix/app/service/commerce/internal/domain/cost"
	"github.com/xiak/matrix/app/service/commerce/internal/domain/quote"
)

// A dedicated study names one confirmed quote. A shared study names every
// beneficiary and the approved reservation dimension on those quotes.
type Purchase struct {
	ID    string `json:"id"`
	Buyer string `json:"buyer"`
	Quote string `json:"quote"`
}
type Study struct {
	retained  bool
	revision  int64
	Capacity  *cost.Capacity `json:"capacity,omitempty"`
	Buyer     string         `json:"buyer,omitempty"`
	Quote     string         `json:"quote,omitempty"`
	Scope     cost.Scope     `json:"scope"`
	Pool      []Purchase     `json:"pool,omitempty"`
	Dimension string         `json:"dimension,omitempty"`
}

func (d Study) purchases() []Purchase {
	if len(d.Pool) > 0 {
		return d.Pool
	}
	return []Purchase{{"direct", d.Buyer, d.Quote}}
}
func (d Study) valid(bound map[[2]string]bool) bool {
	if d.Capacity != nil {
		return d.Capacity.Valid() && d.Capacity.Limits[d.Dimension] > 0 && len(d.Pool) == 0 && d.Quote == "" && d.Buyer == "" && d.Scope.Seconds >= 300
	}
	if len(d.Pool) == 0 {
		if d.Dimension != "" {
			return false
		}
	} else if len(d.Pool) > 64 || d.Buyer != "" || d.Quote != "" || d.Dimension == "" {
		return false
	}
	ids := map[string]bool{}
	for _, v := range d.purchases() {
		k := [2]string{v.Buyer, v.Quote}
		if v.ID == "" || ids[v.ID] || v.Buyer == "" || v.Quote == "" || bound[k] {
			return false
		}
		ids[v.ID], bound[k] = true, true
	}
	return true
}

type commitment struct {
	key, revision   string
	records         []Record
	weights, prices map[string]int64
	monthly         int64
}

func digest(v any) string {
	raw, _ := json.Marshal(v)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func (s Service) confirmed(ctx context.Context, id string, d Study) (commitment, error) {
	c := commitment{weights: map[string]int64{}, prices: map[string]int64{}}
	if d.retained {
		c.revision = retainedRevision(id, d.revision)
		c.key = digest([]any{c.revision, d.Scope})
		return c, nil
	}
	var fingerprints []string
	var receipts []time.Time
	for _, member := range d.purchases() {
		r, err := s.DB.Lookup(ctx, member.Buyer, member.Quote)
		if err != nil {
			return commitment{}, err
		}
		t := r.Trial
		if r.Confirmed == nil || t.Basis.Product != d.Scope.Product || t.Basis.Currency != s.Policy.Book.Currency || t.Buyer != member.Buyer || t.ID != member.Quote || t.Result.TotalMinor == nil {
			return commitment{}, quote.Stale
		}
		profile := t.Basis.Profile(t.Result.Profile)
		if profile.ID == "" || (profile.Placement == "shared") != (len(d.Pool) > 0) {
			return commitment{}, quote.Stale
		}
		qty := int64(1)
		if len(d.Pool) > 0 {
			qty = t.Result.Selection[d.Dimension]
		}
		price := *t.Result.TotalMinor
		if qty <= 0 || price < 0 || price > math.MaxInt64-c.monthly {
			return commitment{}, cost.Invalid
		}
		c.prices[member.ID], c.weights[member.ID] = price, qty
		c.monthly += price
		c.records = append(c.records, r)
		receipts = append(receipts, t.Issued.UTC(), r.Confirmed.UTC())
		fingerprints = append(fingerprints, t.Result.Fingerprint)
	}
	if len(d.Pool) == 0 {
		c.revision = fingerprints[0]
		c.key = digest([]any{id, d, receipts[0], receipts[1]})
	} else {
		// A shared pool with just its first or last subscriber is still a
		// pool. Do not accept an individual contract as the pool revision.
		c.revision = digest(fingerprints)
		c.key = digest([]any{id, d, receipts})
	}
	if rules := s.Policy.Pricing[d.Scope.Product]; len(rules) > 0 {
		c.key = digest([]any{c.key, rules})
	}
	if d.Capacity != nil {
		c.key = digest([]any{c.key, d.revision})
	}
	return c, nil
}

func (s Service) Observe(ctx context.Context, g Grant, id string, o cost.Observation) error {
	return s.record(ctx, g, id, o, false)
}
func (s Service) Calibrate(ctx context.Context, g Grant, id string, o cost.Observation) error {
	return s.record(ctx, g, id, o, true)
}
func (s Service) record(ctx context.Context, g Grant, id string, o cost.Observation, calibrate bool) error {
	study, ok := s.Policy.Studies[id]
	if !ok {
		return Denied
	}
	for _, r := range study.Scope.Resources {
		for _, k := range r.Keys() {
			if !slices.Contains(g.Collect, k) {
				return Denied
			}
		}
	}
	if calibrate && study.Capacity == nil {
		return cost.Invalid
	}
	study, pool, err := s.studyAt(ctx, id, 0)
	if err != nil {
		return err
	}
	if study.Capacity != nil {
		if study.retained && calibrate && (!pool.Hosting || pool.Phase != cost.Parked) {
			return cost.Invalid
		}
		if calibrate && pool.Sample != nil && digest(o) == digest(pool.Sample.Observation) {
			return nil
		}
		if o.Start.Before(pool.Changed) || (pool.Sample != nil && o.Start.Before(pool.Sample.Until)) {
			return cost.Conflict
		}
	}
	c, err := s.confirmed(ctx, id, study)
	if err != nil {
		return err
	}
	if o.Revision != c.revision {
		return quote.Stale
	}
	now := s.Now()
	offer, err := s.Policy.product(study.Scope.Product)
	if err != nil {
		return err
	}
	for _, r := range c.records {
		if o.Start.Before(*r.Confirmed) {
			return quote.Stale
		}
		approved := offer
		if study.Capacity != nil {
			if offer.Revision != r.Trial.Basis.Revision || offer.PricingVersion != r.Trial.Basis.PricingVersion {
				return quote.Stale
			}
			approved = r.Trial.Basis
		}
		if err = r.Trial.Verify(approved, r.Trial.Buyer, r.Trial.Result.Fingerprint, now); err != nil {
			return err
		}
	}
	facts, err := study.Scope.Facts(s.Policy.Book, c.key, o, now)
	if err != nil {
		return err
	}
	// Confirm that the entire pool can be priced and allocated before
	// committing even the first meter. A malformed weight cannot strand a bill.
	bill, err := study.Scope.Margin(s.Policy.Book, c.key, c.revision, c.monthly, facts, now)
	if err != nil {
		return err
	}
	if study.retained && !calibrate {
		return s.DB.AppendPool(ctx, id, pool.Version, s.Policy.Book, facts, g.Principal)
	}
	if !study.retained {
		if _, err = bill.Allocate(c.weights, c.prices); err != nil {
			return err
		}
	}
	if calibrate {
		cpu, err := bill.Calibrate(1000)
		if err != nil {
			return err
		}
		var mix []string
		for _, m := range pool.Members {
			mix = append(mix, m.Profile)
		}
		basis := s.Policy.sampleBasis(id, mix)
		prior, _ := pool.Sample.Apply(study.forecastBase(s.Policy.Workbench.ELK.Shared), basis, bill.Until)
		pool.Sample = &cost.Calibration{From: bill.From, Until: bill.Until, Basis: basis, Observation: o, MilliCPU: cpu, Prior: prior}
		pool.Version++
		return s.DB.ChangePool(ctx, pool, g.Principal)
	}
	if study.Capacity != nil {
		return s.DB.AppendPool(ctx, id, pool.Version, s.Policy.Book, facts, g.Principal)
	}
	return s.DB.Append(ctx, s.Policy.Book, facts, g.Principal)
}

type Portion struct {
	Profile      string            `json:"profile"`
	Weight       int64             `json:"weight"`
	MonthlyMinor int64             `json:"monthlyMinor"`
	ChargesNano  map[string]int64  `json:"chargesNano"`
	CostNano     int64             `json:"costNano"`
	RevenueNano  int64             `json:"revenueNano"`
	GrossNano    int64             `json:"grossNano"`
	GrossBPS     *int64            `json:"grossBps,omitempty"`
	Pricing      *quote.Assessment `json:"pricing,omitempty"`
}
type Statement struct {
	cost.Margin
	Dimension string             `json:"dimension,omitempty"`
	Portions  map[string]Portion `json:"portions"`
}

func (s Service) Margin(ctx context.Context, g Grant, id string) (Statement, error) {
	return s.MarginAt(ctx, g, id, 0)
}
func (s Service) MarginAt(ctx context.Context, g Grant, id string, version int64) (Statement, error) {
	if !g.Finance {
		return Statement{}, Denied
	}
	d, _, err := s.studyAt(ctx, id, version)
	if err != nil {
		return Statement{}, err
	}
	c, err := s.confirmed(ctx, id, d)
	if err != nil {
		return Statement{}, err
	}
	facts, _, err := s.DB.Facts(ctx, s.Policy.Book)
	if err != nil {
		return Statement{}, err
	}
	m, err := d.Scope.Margin(s.Policy.Book, c.key, c.revision, c.monthly, facts, s.Now())
	if err != nil {
		return Statement{}, err
	}
	m.Study = id
	if d.retained {
		return Statement{Margin: m}, nil
	}
	parts, err := m.Allocate(c.weights, c.prices)
	if err != nil {
		return Statement{}, err
	}
	out := Statement{Margin: m, Dimension: d.Dimension, Portions: map[string]Portion{}}
	for i, v := range d.purchases() {
		r := c.records[i]
		if m.From.Before(*r.Confirmed) || m.Until.After(r.Trial.Expires) {
			return Statement{}, quote.Stale
		}
		x := parts[v.ID]
		p := Portion{Profile: r.Trial.Result.Profile, Weight: c.weights[v.ID], MonthlyMinor: x.MonthlyMinor, CostNano: x.CostNano, RevenueNano: x.RevenueNano, GrossNano: x.GrossNano, GrossBPS: x.GrossBPS, ChargesNano: map[string]int64{}}
		for _, charge := range x.Charges {
			p.ChargesNano[charge.Meter] = charge.Nano
		}
		if r.Trial.Basis.PricingVersion != "" {
			o, err := s.Policy.product(m.Product)
			if err != nil || o.PricingVersion != r.Trial.Basis.PricingVersion {
				return Statement{}, quote.Stale
			}
			rule, ok := s.Policy.Pricing[m.Product][p.Profile]
			if !ok {
				return Statement{}, quote.Unavailable
			}
			check, err := rule.Assess(x.MonthlyMinor, x.CostNano, d.Scope.Seconds, x.MonthSeconds)
			if err != nil {
				return Statement{}, err
			}
			// A capacity reservation can raise the published floor above
			// the catalogue baseline. Keep the floor the buyer accepted.
			check.ApprovedMinimumMinor = r.Trial.Basis.Profile(p.Profile).MinimumMinor
			p.Pricing = &check
		}
		out.Portions[v.ID] = p
	}
	return out, nil
}
