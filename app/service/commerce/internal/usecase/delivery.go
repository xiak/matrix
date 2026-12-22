package usecase

import (
	"context"
	"math"
	"slices"
	"time"

	notification "github.com/xiak/matrix/api/notification/v1"
	"github.com/xiak/matrix/app/service/commerce/internal/domain/cost"
	"github.com/xiak/matrix/app/service/commerce/internal/domain/publication"
	"github.com/xiak/matrix/app/service/commerce/internal/domain/quote"
)

// A dedicated deployment has one accountable center. Cost readers can
// request an internal quote but cannot certify their own measured usage.
type DeliveryPolicy struct {
	Pool     *NotificationPool          `json:"pool,omitempty"`
	Center   string                     `json:"center"`
	Tariff   cost.DeliveryTariff        `json:"tariff"`
	Profiles map[string]DeliveryProfile `json:"profiles"`
}
type DeliveryProfile struct {
	Channel      string             `json:"channel"`
	TargetBPS    int64              `json:"targetBps"`
	BudgetMinor  int64              `json:"budgetMinor"`
	MinimumMinor int64              `json:"minimumMinor"`
	Forecast     cost.DeliveryUsage `json:"forecast"`
}
type DeliveryOrder struct {
	ID      string `json:"id"`
	Release string `json:"release"`
	Binding string `json:"binding"`
	Profile string `json:"profile"`
}
type DeliveryQuote struct {
	Pool       *PoolBooking         `json:"pool,omitempty"`
	Order      DeliveryOrder        `json:"order"`
	Account    string               `json:"account"`
	Center     string               `json:"center"`
	Channel    string               `json:"channel"`
	Contract   publication.Manifest `json:"manifest"`
	Issued     time.Time            `json:"issued"`
	Terms      BundleTerms          `json:"terms"`
	Forecast   cost.DeliveryUsage   `json:"forecast"`
	Estimated  cost.DeliveryExpense `json:"estimated"`
	PriceMinor int64                `json:"priceMinor"`
}

// One continuous target meter, cut once at the end of preheating.
// Sending and receiving are observed by the router on the same socket.
type StandbySamples struct {
	Before  cost.Snapshot `json:"before"`
	Ready   cost.Snapshot `json:"ready"`
	Drained cost.Snapshot `json:"drained"`
}
type DeliveryReceipt struct {
	Standby        *StandbySamples      `json:"standby,omitempty"`
	Start          notification.Reading `json:"start"`
	End            notification.Reading `json:"end"`
	Before         cost.Snapshot        `json:"before"`
	Drained        cost.Snapshot        `json:"drained"`
	AfterIdle      cost.Snapshot        `json:"afterIdle,omitempty"`
	InterventionMS int64                `json:"interventionMs"`
}
type DeliveryBill struct {
	Allocations map[string]DeliveryAllocation `json:"allocations,omitempty"`
	From        time.Time                     `json:"from"`
	Until       time.Time                     `json:"until"`
	Usage       cost.DeliveryUsage            `json:"usage"`
	Expense     cost.DeliveryExpense          `json:"expense"`
	Margin      BundleMargin                  `json:"margin"`
}
type DeliveryRecord struct {
	Quote DeliveryQuote `json:"quote"`
	Bill  *DeliveryBill `json:"bill,omitempty"`
}

type BundleOption struct {
	Commitment          *quote.CapacityPricing `json:"commitment,omitempty"`
	ForecastRevenueNano int64                  `json:"forecastRevenueNano,omitempty"`
	ReservedMS          int64                  `json:"reservedMs,omitempty"`
	Release             string                 `json:"release"`
	Binding             string                 `json:"binding"`
	Profile             string                 `json:"profile"`
	Channel             string                 `json:"channel"`
	PriceMinor          int64                  `json:"priceMinor"`
}

func (p *Publishing) bundleOptions(r publication.Registry, g Grant, now time.Time) []BundleOption {
	var out []BundleOption
	for key, d := range p.Delivery {
		if d.Pool == nil || g.Center != d.Center || !r.Available(p.Inventory, key, now) || p.Builds[key].Provider != g.Account {
			continue
		}
		for profile := range d.Profiles {
			q, e := d.poolQuote(r, DeliveryOrder{Release: key, Profile: profile}, now)
			if e == nil {
				option := BundleOption{Release: key, Profile: profile, Channel: q.Channel, PriceMinor: q.PriceMinor}
				if q.Pool.Commitment != nil {
					option.Commitment = q.Pool.Commitment
					option.ForecastRevenueNano = q.Pool.ForecastRevenueNano
					option.ReservedMS = q.Forecast.ReservedMS
				}
				out = append(out, option)
			}
		}
	}
	for binding, sub := range r.Subscriptions {
		key := sub.Release
		d, ok := p.Delivery[key]
		if !ok || d.Pool != nil || g.Center != d.Center || !r.Available(p.Inventory, key, now) {
			continue
		}
		contract, e := r.Access(p.Inventory, key, binding, now)
		if e != nil || contract.Provider != g.Account {
			continue
		}
		for profile := range d.Profiles {
			q, e := d.price(r.Releases[key].Manifest, DeliveryOrder{Profile: profile}, now)
			if e == nil {
				out = append(out, BundleOption{Release: key, Binding: binding, Profile: profile, Channel: q.Channel, PriceMinor: q.PriceMinor})
			}
		}
	}
	return out
}

func (d DeliveryPolicy) price(m publication.Manifest, order DeliveryOrder, now time.Time) (DeliveryQuote, error) {
	var q DeliveryQuote
	p, ok := d.Profiles[order.Profile]
	if !ok || m.Bundle != 10000 || m.Unit != "message" || p.Forecast.Delivered != m.Bundle || p.TargetBPS < 3000 || p.TargetBPS >= 10000 || p.MinimumMinor < 0 || m.PriceMinor <= 0 {
		return q, cost.Invalid
	}
	if p.Forecast.Transit != nil && (d.Pool == nil || d.Pool.Dispatch == nil || p.Forecast.Transit.Sent <= 0 || p.Forecast.Transit.Received <= 0) {
		return q, cost.Invalid
	}
	est, err := d.Tariff.Expense(p.Channel, p.Forecast)
	if err != nil {
		return q, err
	}
	terms := BundleTerms{Tariff: d.Tariff, Pricing: quote.Pricing{TargetBPS: p.TargetBPS, BudgetMinor: p.BudgetMinor, MinimumMinor: max(m.PriceMinor, p.MinimumMinor), ForecastMinor: max(1, (est.TotalNano-1)/10000000+1)}}
	if !terms.covers(m) {
		return q, cost.Incomplete
	}
	guard, err := terms.Pricing.AssessVolume(m.PriceMinor, est.TotalNano, m.Bundle, m.Bundle)
	if err != nil {
		return q, err
	}
	// Use the original sub-cent estimate. Rounding up before applying
	// the target would add a second rounding premium to small bundles.
	price := guard.RecommendedMinimumMinor
	if price > math.MaxInt64/10000000 {
		return q, cost.Overflow
	}
	return DeliveryQuote{Order: order, Account: m.Provider, Center: d.Center, Channel: p.Channel, Contract: m, Issued: now.UTC(), Terms: terms, Forecast: p.Forecast, Estimated: est, PriceMinor: price}, nil
}

func (p Policy) validDelivery() bool {
	if p.Publishing == nil {
		return true
	}
	pools := map[string]bool{}
	for k, d := range p.Publishing.Delivery {
		m, ok := p.Publishing.Builds[k]
		if !ok || p.Book.Currency != "CNY" || d.Center == "" || p.Book.Centers[d.Center].Account != m.Provider || len(d.Profiles) == 0 {
			return false
		}
		if d.Pool != nil {
			if pools[d.Pool.ID] || !d.Pool.valid(p.Publishing.Inventory, m) {
				return false
			}
			pools[d.Pool.ID] = true
		}
		for id := range d.Profiles {
			if !quote.ValidSolutionID(id) {
				return false
			}
			if _, e := d.price(m, DeliveryOrder{Profile: id}, m.From); e != nil {
				return false
			}
		}
	}
	return true
}
func (s Service) QuoteDelivery(ctx context.Context, g Grant, order DeliveryOrder) (DeliveryRecord, error) {
	var out DeliveryRecord
	p := s.Policy.Publishing
	if p == nil || g.Center == "" || p.Delivery[order.Release].Center != g.Center || !quote.ValidSolutionID(order.ID) {
		return out, Denied
	}
	d := p.Delivery[order.Release]
	now := s.Now()
	state, err := s.DB.Registry(ctx)
	if err != nil {
		return out, err
	}
	if d.Pool != nil {
		if !state.Available(p.Inventory, order.Release, now) || p.Builds[order.Release].Provider != g.Account {
			return out, Denied
		}
		if err := p.CheckReservations(state); err != nil {
			return out, err
		}
		q, e := d.poolQuote(state, order, now)
		if e != nil {
			return out, e
		}
		return s.DB.LockDelivery(ctx, q, g.Principal, state.Revision)
	}
	contract, err := state.Access(p.Inventory, order.Release, order.Binding, now)
	if err != nil || contract.Provider != g.Account || !state.Available(p.Inventory, order.Release, now) {
		return out, Denied
	}
	q, err := d.price(state.Releases[order.Release].Manifest, order, now)
	if err != nil {
		return out, err
	}
	return s.DB.LockDelivery(ctx, q, g.Principal, state.Revision)
}
func (s Service) Delivery(ctx context.Context, g Grant, id string) (DeliveryRecord, error) {
	if g.Center == "" || !quote.ValidSolutionID(id) {
		return DeliveryRecord{}, Denied
	}
	v, e := s.DB.Delivery(ctx, g.Account, id)
	if e != nil {
		return DeliveryRecord{}, e
	}
	if v.Quote.Center != g.Center {
		return DeliveryRecord{}, Missing
	}
	return v, nil
}
func (s Service) SettleDelivery(ctx context.Context, g Grant, id string, r DeliveryReceipt) error {
	if len(g.DeliveryMeters) == 0 || !quote.ValidSolutionID(id) {
		return Denied
	}
	rec, e := s.DB.Delivery(ctx, g.Account, id)
	if e != nil {
		return e
	}
	q := rec.Quote
	if !slices.Contains(g.DeliveryMeters, q.Order.Release) || s.Policy.Publishing == nil {
		return Denied
	}
	b, e := q.settle(r, s.Now())
	if e != nil {
		return e
	}
	return s.DB.SettleDelivery(ctx, q, r, b, g.Principal)
}

// Read the same cumulative counters on both sides of a drained interval.
// A provider handoff without its local receipt cannot be priced as success.
func (q DeliveryQuote) settle(r DeliveryReceipt, now time.Time) (DeliveryBill, error) {
	var zero, v DeliveryBill
	a, z := r.Start, r.End
	if !quote.ValidSolutionID(a.Instance) || a.Instance != z.Instance || a.Binding != q.Order.Binding || z.Binding != a.Binding ||
		a.Release != q.Order.Release || z.Release != a.Release || a.Channel != q.Channel || z.Channel != a.Channel ||
		a.Unresolved != 0 || z.Unresolved != 0 || a.Attempts < a.Delivered || a.Accepted < 0 || a.Accepted > a.Attempts || a.Delivered < 0 || a.SentBytes < 0 ||
		z.Attempts < a.Attempts || z.Delivered < a.Delivered || z.Accepted < a.Accepted || z.SentBytes < a.SentBytes ||
		!a.At.Before(z.At) || q.Pool == nil && (z.Delivered-a.Delivered != q.Contract.Bundle || len(a.Members)+len(z.Members) > 0) || len(r.Before) != len(q.Terms.Tariff.Running) ||
		len(r.Drained) != len(r.Before) || r.AfterIdle != nil && len(r.AfterIdle) != len(r.Before) {
		return zero, cost.Incomplete
	}
	if q.Channel == "inbox" && (a.SentBytes != 0 || a.Accepted != 0) || q.Channel != "inbox" && a.Accepted != a.Delivered {
		return zero, cost.Conflict
	}
	u := cost.DeliveryUsage{Attempts: z.Attempts - a.Attempts, Accepted: z.Accepted - a.Accepted, SentBytes: z.SentBytes - a.SentBytes, Delivered: z.Delivered - a.Delivered, InterventionMS: r.InterventionMS, Active: map[string]cost.Effort{}}
	if r.AfterIdle != nil {
		u.Idle = map[string]cost.Effort{}
	}
	v.From = a.At
	v.Until = z.At
	seen := map[string]bool{}
	for service := range q.Terms.Tariff.Running {
		first, last := r.Before[service], r.Drained[service]
		ref := q.Contract.Bindings[service]
		if service == q.Contract.Application {
			ref = q.Contract.Artifact
		}
		if seen[first.Identity] || first.Identity == "" || first.Resource != ref || first.Account != q.Account {
			return zero, cost.Conflict
		}
		seen[first.Identity] = true
		if first.At.Before(v.From) {
			v.From = first.At
		}
		var err error
		u.Active[service], err = interval(first, last)
		if err != nil {
			return zero, err
		}
		if r.AfterIdle != nil {
			u.Idle[service], err = interval(last, r.AfterIdle[service])
			if err != nil {
				return zero, err
			}
			last = r.AfterIdle[service]
		}
		if last.At.After(v.Until) {
			v.Until = last.At
		}
		// Clocks are sampled by the collector and router independently.
		if first.At.Sub(a.At).Abs() > 30*time.Second || last.At.Sub(z.At).Abs() > 30*time.Second {
			return zero, cost.Incomplete
		}
	}
	if plan := q.Forecast.Transit; plan != nil {
		first, last := a.Transit, z.Transit
		s := r.Standby
		if q.Pool == nil || first == nil || last == nil || s == nil || first.Site != plan.Site || last.Site != plan.Site ||
			first.Sent < 0 || first.Received < 0 || first.Returned < 0 || last.Sent < first.Sent || last.Received < first.Received || last.Returned < first.Returned ||
			len(s.Before) != len(plan.Warm) || len(s.Ready) != len(plan.Warm) || len(s.Drained) != len(plan.Warm) {
			return zero, cost.Incomplete
		}
		p := &cost.PoolTransit{Site: plan.Site, Warm: map[string]cost.Effort{}, Migration: map[string]cost.Effort{},
			Sent: last.Sent - first.Sent, Received: last.Received - first.Received, Returned: last.Returned - first.Returned}
		for service := range plan.Warm {
			x, y, w := s.Before[service], s.Ready[service], s.Drained[service]
			if x.Identity == "" || seen[x.Identity] || x.Resource != plan.Site+"/"+service || x.Account != q.Account || x.At.Sub(a.At).Abs() > 30*time.Second || w.At.Sub(z.At).Abs() > 30*time.Second {
				return zero, cost.Conflict
			}
			seen[x.Identity] = true
			var err error
			if p.Warm[service], err = interval(x, y); err != nil {
				return zero, err
			}
			if p.Migration[service], err = interval(y, w); err != nil {
				return zero, err
			}
			if x.At.Before(v.From) {
				v.From = x.At
			}
			if w.At.After(v.Until) {
				v.Until = w.At
			}
		}
		u.Transit = p
	} else if r.Standby != nil {
		return zero, cost.Conflict
	} else if a.Transit != nil || z.Transit != nil {
		// An existing pool may acquire a meter before its original order
		// settles. Accept only a continuous, inactive link at those terms.
		if q.Pool == nil || a.Transit == nil || z.Transit == nil || *a.Transit != *z.Transit ||
			a.Transit.Site == "" || a.Transit.Sent < 0 || a.Transit.Received < 0 || a.Transit.Returned < 0 {
			return zero, cost.Conflict
		}
	}
	if v.From.Before(q.Issued) || v.Until.After(now.Add(30*time.Second)) || v.Until.After(q.Contract.Until) || v.Until.Sub(v.From) > 24*time.Hour {
		return zero, cost.Conflict
	}
	u.ReservedMS = v.Until.Sub(v.From).Milliseconds()
	v.Usage = u
	if q.Pool != nil {
		return q.allocate(r, v)
	}
	var err error
	v.Expense, err = q.Terms.Tariff.Expense(q.Channel, u)
	if err != nil {
		return zero, err
	}
	v.Margin, err = q.Terms.margin(q.PriceMinor, v.Expense.TotalNano, u.Delivered)
	if err != nil {
		return zero, err
	}
	// The locked bundle floor uses the exact estimate, whereas the
	// generic monthly forecast is stored at whole-fen precision.
	v.Margin.Assessment.ApprovedMinimumMinor = q.PriceMinor
	return v, nil
}
func interval(a, b cost.Reading) (cost.Effort, error) {
	if a.Identity != b.Identity || a.Resource != b.Resource || a.Account != b.Account || a.CPU == nil || b.CPU == nil || *a.CPU < 0 || *b.CPU < *a.CPU || a.Bytes != nil || b.Bytes != nil || a.At.IsZero() || b.At.Sub(a.At) < time.Millisecond {
		return cost.Effort{}, cost.Incomplete
	}
	return cost.Effort{CPU: *b.CPU - *a.CPU, Running: b.At.Sub(a.At).Milliseconds()}, nil
}
