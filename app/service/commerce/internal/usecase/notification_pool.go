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

const throughput = "messages-per-minute"

// Reservations describe eligible subscriptions, not acquired capacity.
// Publication history is the authority for who actually holds a slot.
type NotificationPool struct {
	Dispatch     *DispatchPolicy        `json:"dispatch,omitempty"`
	Commitment   *quote.CapacityPricing `json:"commitment,omitempty"`
	ID           string                 `json:"id"`
	Capacity     cost.Capacity          `json:"capacity"`
	Reservations map[string]int64       `json:"reservations"`
}

// Dispatch capacity limits a group of live consumers within the
// deployment. Global release and specification limits still apply.
type DispatchPolicy struct {
	LeadMillis     int64         `json:"leadMillis,omitempty"`
	BurstPerSecond int64         `json:"burstPerSecond,omitempty"`
	PerPool        cost.Capacity `json:"perPool"`
	MaxPools       int           `json:"maxPools"`
	IdleSeconds    int64         `json:"idleSeconds"`
}
type PoolOccupancy struct {
	Dispatch     *DispatchPolicy        `json:"dispatch,omitempty"`
	Reservations []cost.ReservationLoad `json:"reservations,omitempty"`
	ID           string                 `json:"id"`
	Release      string                 `json:"release"`
	Capacity     cost.Capacity          `json:"capacity"`
	Load         cost.ReservationLoad   `json:"load"`
}
type DeliveryReservation struct {
	DispatchPool        int                    `json:"dispatchPool,omitempty"`
	Rate                *quote.ReservationRate `json:"rate,omitempty"`
	ForecastRevenueNano int64                  `json:"forecastRevenueNano,omitempty"`
	Subscription        publication.Binding    `json:"subscription"`
	Active              bool                   `json:"active"`
	PerMinute           int64                  `json:"perMinute"`
	PriceMinor          int64                  `json:"priceMinor"`
	Estimated           cost.DeliveryExpense   `json:"estimated"`
}
type PoolBooking struct {
	Commitment          *quote.CapacityPricing         `json:"commitment,omitempty"`
	ForecastRevenueNano int64                          `json:"forecastRevenueNano,omitempty"`
	Occupancy           PoolOccupancy                  `json:"occupancy"`
	Revision            int64                          `json:"revision"`
	Members             map[string]DeliveryReservation `json:"members"`
}
type DeliveryAllocation struct {
	Charge  *quote.ReservationCharge `json:"charge,omitempty"`
	Load    cost.DeliveryLoad        `json:"load"`
	Expense cost.DeliveryExpense     `json:"expense"`
	Margin  BundleMargin             `json:"margin"`
}
type DeliveryStatement struct {
	Rate                *quote.ReservationRate `json:"rate,omitempty"`
	ForecastRevenueNano int64                  `json:"forecastRevenueNano,omitempty"`
	ID                  string                 `json:"id"`
	Binding             string                 `json:"binding"`
	Active              bool                   `json:"active"`
	PerMinute           int64                  `json:"perMinute"`
	Channel             string                 `json:"channel"`
	Profile             string                 `json:"profile"`
	PriceMinor          int64                  `json:"priceMinor"`
	Estimated           cost.DeliveryExpense   `json:"estimated"`
	From                time.Time              `json:"from"`
	Until               time.Time              `json:"until"`
	Allocation          DeliveryAllocation     `json:"allocation"`
}

func (p NotificationPool) valid(i publication.Inventory, m publication.Manifest) bool {
	if p.Commitment != nil && !p.Commitment.Valid() {
		return false
	}
	if !quote.ValidSolutionID(p.ID) || len(p.Reservations) == 0 || !p.Capacity.Valid() || len(p.Capacity.Limits) != 1 || p.Capacity.Limits[throughput] > m.PerMinute {
		return false
	}
	if d := p.Dispatch; d != nil {
		if (d.LeadMillis != 0 || d.BurstPerSecond != 0) && (d.LeadMillis < 800 || d.LeadMillis > 60000 || d.BurstPerSecond < 1 || d.BurstPerSecond > 1000000) {
			return false
		}
		if d.MaxPools < 1 || d.MaxPools > 64 || d.IdleSeconds < 1 || d.IdleSeconds > 86400 || !d.PerPool.Valid() || len(d.PerPool.Limits) != 1 || d.PerPool.Limits[throughput] < 1 || d.PerPool.Limits[throughput] > p.Capacity.Limits[throughput] {
			return false
		}
	}
	for id, q := range p.Reservations {
		if p.Dispatch != nil && q > p.Dispatch.PerPool.Limits[throughput] {
			return false
		}
		b, ok := i.Bindings[id]
		if !ok || b.Provider != m.Provider || b.Product != m.Product || b.Environment != m.Environment || q < 1 || q > p.Capacity.Limits[throughput] {
			return false
		}
	}
	return true
}

func (p NotificationPool) booking(release string, r publication.Registry) (PoolBooking, error) {
	if v, ok := r.Releases[release]; ok && v.Spec.Quota > 0 {
		p.Capacity.Limits = map[string]int64{throughput: min(v.Spec.Quota, p.Capacity.Limits[throughput])}
	}
	b := PoolBooking{Revision: r.Revision, Members: map[string]DeliveryReservation{}, Occupancy: PoolOccupancy{ID: p.ID, Release: release, Capacity: p.Capacity}}
	for id, s := range r.Subscriptions {
		if s.State == "cancelled" || s.Release != release && s.Previous != release {
			continue
		}
		n := p.Reservations[id]
		if n <= 0 {
			return PoolBooking{}, cost.Exhausted
		}
		if r.Releases[release].Spec.Quota < n {
			return PoolBooking{}, cost.Exhausted
		}
		load, err := p.Capacity.Reserve(b.Occupancy.Load, map[string]int64{throughput: n})
		if err != nil {
			return PoolBooking{}, err
		}
		b.Occupancy.Load = load
		b.Members[id] = DeliveryReservation{Subscription: s.Binding, Active: (s.State == "active" || s.State == "draining") && s.Release == release, PerMinute: n}
	}
	if d := p.Dispatch; d != nil {
		quotas := make(map[string]int64, len(b.Members))
		for id, m := range b.Members {
			quotas[id] = m.PerMinute
		}
		placement, loads, err := d.PerPool.Pack(d.MaxPools, quotas, throughput)
		if err != nil {
			return PoolBooking{}, err
		}
		b.Occupancy.Dispatch = d
		b.Occupancy.Reservations = loads
		for id, m := range b.Members {
			m.DispatchPool = placement[id]
			b.Members[id] = m
		}
	}
	return b, nil
}

// Check the projected registry before the compare-and-swap and when replacing
// an approved deployment policy. Paused and rollback slots remain reserved.
func (p *Publishing) CheckReservations(r publication.Registry) error {
	for _, s := range r.Subscriptions {
		if s.State == "draining" {
			if p == nil {
				return cost.Conflict
			}
			pool := p.Delivery[s.Release].Pool
			if pool == nil || pool.Dispatch == nil {
				return cost.Conflict
			}
		}
	}
	if p == nil {
		return nil
	}
	for release, d := range p.Delivery {
		if d.Pool == nil {
			continue
		}
		b, e := d.Pool.booking(release, r)
		if e != nil {
			return e
		}
		for id, res := range b.Members {
			if res.Subscription != p.Bindings[id] {
				return cost.Conflict
			}
		}
	}
	return nil
}
func (p *Publishing) publicLimit(key, id string, c publication.Contract) publication.Contract {
	if pool := p.Delivery[key].Pool; pool != nil {
		c.PerMinute = min(c.PerMinute, pool.Reservations[id])
	}
	return c
}

func (d DeliveryPolicy) poolQuote(r publication.Registry, order DeliveryOrder, now time.Time) (DeliveryQuote, error) {
	var empty DeliveryQuote
	if order.Binding != "" {
		return empty, cost.Invalid
	}
	b, e := d.Pool.booking(order.Release, r)
	if e != nil {
		return empty, e
	}
	q, e := d.price(r.Releases[order.Release].Manifest, order, now)
	if e != nil {
		return empty, e
	}
	f := q.Forecast
	weights := map[string]cost.DeliveryLoad{}
	var active int64
	for id, member := range b.Members {
		v := cost.DeliveryLoad{Reserved: member.PerMinute}
		if member.Active {
			active++
			v.Attempts = f.Attempts
			v.Accepted = f.Accepted
			v.SentBytes = f.SentBytes
			v.Delivered = f.Delivered
		}
		weights[id] = v
	}
	if len(b.Members) == 0 || active == 0 && d.Pool.Commitment == nil {
		return empty, cost.Incomplete
	}
	// A profile describes one bundle per active member. CPU and handoffs
	// scale with volume. Wall time, idle reservation and roster are shared.
	f.Active = make(map[string]cost.Effort, len(q.Forecast.Active))
	for k, effort := range q.Forecast.Active {
		if active > 0 && effort.CPU > math.MaxInt64/active {
			return empty, cost.Overflow
		}
		effort.CPU *= active
		f.Active[k] = effort
	}
	if active > 0 && (f.Attempts > math.MaxInt64/active || f.SentBytes > math.MaxInt64/active) {
		return empty, cost.Overflow
	}
	f.Attempts *= active
	f.Accepted *= active
	f.SentBytes *= active
	f.Delivered *= active
	total, parts, e := d.Tariff.AllocateDelivery(q.Channel, f, weights)
	if e != nil {
		return empty, e
	}
	q.Forecast = f
	q.Estimated = total
	q.Terms.Pricing.ForecastMinor = max(1, (total.TotalNano-1)/10000000+1)
	q.PriceMinor = 0
	for id, member := range b.Members {
		member.Estimated = parts[id]
		if member.Active {
			assessment, e := q.Terms.Pricing.AssessBundle(q.Contract.PriceMinor, member.Estimated.TotalNano, 1, 1)
			if e != nil {
				return empty, e
			}
			member.PriceMinor = assessment.RecommendedMinimumMinor
			if member.PriceMinor > math.MaxInt64/10000000-q.PriceMinor {
				return empty, cost.Overflow
			}
			q.PriceMinor += member.PriceMinor
		}
		b.Members[id] = member
	}
	q.Pool = &b
	if policy := d.Pool.Commitment; policy != nil {
		if err := q.lockCommitment(*policy, weights, active); err != nil {
			return empty, err
		}
	}
	return q, nil
}

func (q *DeliveryQuote) lockCommitment(policy quote.CapacityPricing, weights map[string]cost.DeliveryLoad, active int64) error {
	variable, err := q.Terms.Tariff.VariableDelivery(q.Forecast, q.Estimated)
	if err != nil {
		return err
	}
	period := q.Forecast.ReservedMS
	pricing := q.Terms.Pricing
	hourly, increment, err := policy.Lock(pricing, q.Estimated.TotalNano-variable, variable, period, active)
	if err != nil {
		return err
	}
	shares, err := cost.ReservedShares(hourly, weights)
	if err != nil {
		return err
	}
	var total int64
	for id, m := range q.Pool.Members {
		rate := quote.ReservationRate{CapacityHourlyNano: shares[id]}
		if m.Active {
			rate.MinimumHourlyMinor = policy.MinimumHourlyMinor
			rate.VariableMinor = increment
		}
		_, revenue, a, e := pricing.SettleReservation(rate, m.PriceMinor, m.Estimated.TotalNano, weights[id].Delivered, q.Contract.Bundle, period)
		if e != nil {
			return e
		}
		if a.BelowTarget {
			return cost.Incomplete
		}
		if revenue > math.MaxInt64-total {
			return cost.Overflow
		}
		total += revenue
		m.Rate = &rate
		m.ForecastRevenueNano = revenue
		q.Pool.Members[id] = m
	}
	policy.PoolHourlyMinor = hourly / 10000000
	q.Pool.Commitment = &policy
	q.Pool.ForecastRevenueNano = total
	return nil
}
func reconciled(r notification.Reading) bool {
	for _, m := range r.Members {
		if m.Delivered < 0 || m.Attempts < m.Delivered || m.Accepted < 0 || m.SentBytes < 0 ||
			m.Delivered > r.Delivered || m.Attempts > r.Attempts || m.Accepted > r.Accepted || m.SentBytes > r.SentBytes {
			return false
		}
		if r.Channel == "inbox" {
			if m.Delivered != m.Attempts || m.Accepted != 0 || m.SentBytes != 0 {
				return false
			}
		} else if m.Accepted != m.Delivered {
			return false
		}
		r.Delivered -= m.Delivered
		r.Attempts -= m.Attempts
		r.Accepted -= m.Accepted
		r.SentBytes -= m.SentBytes
	}
	return r.Delivered == 0 && r.Attempts == 0 && r.Accepted == 0 && r.SentBytes == 0
}
func memberLoad(before, after notification.Counters, res DeliveryReservation) (cost.DeliveryLoad, error) {
	if after.Attempts < before.Attempts || after.Delivered < before.Delivered || after.Accepted < before.Accepted || after.SentBytes < before.SentBytes {
		return cost.DeliveryLoad{}, cost.Incomplete
	}
	if !res.Active && before != after {
		return cost.DeliveryLoad{}, cost.Conflict
	}
	return cost.DeliveryLoad{Reserved: res.PerMinute, Attempts: after.Attempts - before.Attempts, Accepted: after.Accepted - before.Accepted, Delivered: after.Delivered - before.Delivered, SentBytes: after.SentBytes - before.SentBytes}, nil
}
func (q DeliveryQuote) allocate(r DeliveryReceipt, b DeliveryBill) (DeliveryBill, error) {
	var zero DeliveryBill
	if !reconciled(r.Start) || !reconciled(r.End) {
		return zero, cost.Incomplete
	}
	weights := map[string]cost.DeliveryLoad{}
	// A cancelled binding can still have cumulative history. Only a zero
	// delta is permitted for it. Dropped counters are never inferred.
	for id := range r.Start.Members {
		if _, ok := r.End.Members[id]; !ok {
			return zero, cost.Incomplete
		}
	}
	for id, end := range r.End.Members {
		if _, ok := q.Pool.Members[id]; !ok && r.Start.Members[id] != end {
			return zero, cost.Conflict
		}
	}
	for id, res := range q.Pool.Members {
		if res.Rate == nil && b.Usage.Delivered == 0 {
			return zero, cost.Incomplete
		}
		u, e := memberLoad(r.Start.Members[id], r.End.Members[id], res)
		if e != nil {
			return zero, e
		}
		weights[id] = u
	}
	pool, parts, e := q.Terms.Tariff.AllocateDelivery(q.Channel, b.Usage, weights)
	if e != nil {
		return zero, e
	}
	b.Expense = pool
	b.Allocations = map[string]DeliveryAllocation{}
	b.Margin.CostNano = pool.TotalNano
	a := &b.Margin.Assessment
	a.TargetBPS = q.Terms.Pricing.TargetBPS
	if pool.TotalNano > 0 {
		a.EstimatedMonthlyCostMinor = (pool.TotalNano-1)/10000000 + 1
	}
	a.ApprovedMinimumMinor = q.PriceMinor
	for id, res := range q.Pool.Members {
		u := weights[id]
		m := BundleMargin{CostNano: parts[id].TotalNano}
		var charge *quote.ReservationCharge
		if res.Rate == nil {
			m.RevenueNano, m.Assessment, e = q.Terms.Pricing.SettleBundle(res.PriceMinor, m.CostNano, u.Delivered, q.Contract.Bundle)
		} else {
			charge = &quote.ReservationCharge{}
			*charge, m.RevenueNano, m.Assessment, e = q.Terms.Pricing.SettleReservation(*res.Rate, res.PriceMinor, m.CostNano, u.Delivered, q.Contract.Bundle, b.Usage.ReservedMS)
		}
		if e != nil {
			return zero, e
		}
		m.GrossNano = m.RevenueNano - m.CostNano
		if m.RevenueNano > math.MaxInt64-b.Margin.RevenueNano || m.Assessment.BudgetMinor > math.MaxInt64-a.BudgetMinor || m.Assessment.RecommendedMinimumMinor > math.MaxInt64-a.RecommendedMinimumMinor {
			return zero, cost.Overflow
		}
		b.Margin.RevenueNano += m.RevenueNano
		a.BudgetMinor += m.Assessment.BudgetMinor
		a.RecommendedMinimumMinor += m.Assessment.RecommendedMinimumMinor
		a.BelowTarget = a.BelowTarget || m.Assessment.BelowTarget
		a.OverBudget = a.OverBudget || m.Assessment.OverBudget
		b.Allocations[id] = DeliveryAllocation{Load: u, Expense: parts[id], Margin: m, Charge: charge}
	}
	b.Margin.GrossNano = b.Margin.RevenueNano - pool.TotalNano
	return b, nil
}

// A team accountant receives only its binding's statement. It cannot
// retrieve the provider's tariff, inventory, pool roster or aggregate.
func (s Service) DeliveryStatement(ctx context.Context, g Grant, id, binding string) (DeliveryStatement, error) {
	var zero DeliveryStatement
	p := s.Policy.Publishing
	if p == nil || !slices.Contains(g.DeliveryStatements, binding) || !quote.ValidSolutionID(id) {
		return zero, Denied
	}
	account := p.Bindings[binding]
	rec, e := s.DB.Delivery(ctx, account.Provider, id)
	if e != nil {
		return zero, e
	}
	q, b := rec.Quote, rec.Bill
	if q.Pool == nil || b == nil {
		return zero, Missing
	}
	holder, ok := q.Pool.Members[binding]
	if !ok || holder.Subscription != account || account.Account != g.Account {
		return zero, Missing
	}
	return DeliveryStatement{
		Rate: holder.Rate, ForecastRevenueNano: holder.ForecastRevenueNano,
		ID: id, Binding: binding, Active: holder.Active, PerMinute: holder.PerMinute,
		Channel: q.Channel, Profile: q.Order.Profile, PriceMinor: holder.PriceMinor,
		Estimated: holder.Estimated, From: b.From, Until: b.Until, Allocation: b.Allocations[binding],
	}, nil
}

// NotificationDispatch is scoped to the release credential. The public
// product contract contains neither topology nor other subscribers.
func (s Service) NotificationDispatch(ctx context.Context, key string, q notification.DispatchRequest) (notification.DispatchPlan, error) {
	var out notification.DispatchPlan
	p := s.Policy.Publishing
	if !p.runtimeCredential(key, q.Release) {
		return out, Denied
	}
	pool := p.Delivery[q.Release].Pool
	if pool == nil || pool.Dispatch == nil {
		return out, Denied
	}
	r, err := s.DB.Registry(ctx)
	if err != nil {
		return out, err
	}
	if q.Drained != "" {
		c, err := r.CompleteDrain(q.Release, q.Drained, q.Revision)
		if err != nil {
			return out, err
		}
		if err = p.CheckReservations(r); err != nil {
			return out, err
		}
		if err = s.DB.RecordRelease(ctx, r, c, p.Builds[q.Release].Provider, "notification-runtime"); err != nil {
			return out, err
		}
	}
	b, err := pool.booking(q.Release, r)
	if err != nil {
		return out, err
	}
	out = notification.DispatchPlan{Release: q.Release, Revision: r.Revision, IdleSeconds: pool.Dispatch.IdleSeconds, Assignments: map[string]notification.Assignment{}}
	if d := pool.Dispatch; d.LeadMillis > 0 {
		out.Forecast = &notification.Forecast{LeadMillis: d.LeadMillis, BurstPerSecond: d.BurstPerSecond, ReservedPools: len(b.Occupancy.Reservations), MaxPools: d.MaxPools}
	}
	for id, m := range b.Members {
		if !m.Active {
			continue
		}
		out.Assignments[id] = notification.Assignment{Pool: m.DispatchPool, Tenant: m.Subscription.Tenant, Consumer: m.Subscription.Consumer, Draining: r.Subscriptions[id].State == "draining"}
	}
	return out, nil
}
