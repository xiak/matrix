package usecase

import (
	"testing"
	"time"

	notification "github.com/xiak/matrix/api/notification/v1"
	"github.com/xiak/matrix/app/service/commerce/internal/domain/cost"
	"github.com/xiak/matrix/app/service/commerce/internal/domain/publication"
	"github.com/xiak/matrix/app/service/commerce/internal/domain/quote"
)

func TestLockedBundlePrice(t *testing.T) {
	r := cost.Rate{Version: "trial", Minor: 1, Block: 1}
	terms := BundleTerms{Tariff: cost.DeliveryTariff{CPU: r, Running: map[string]cost.Rate{"router": r, "queue": r}}, Pricing: quote.Pricing{TargetBPS: 3000, BudgetMinor: 7, ForecastMinor: 7}}
	m := publication.Manifest{Application: "router", Bindings: map[string]string{"queue": "ref"}, Contract: publication.Contract{Bundle: 10000, PriceMinor: 10}}
	usage := map[string]cost.Effort{"router": {Running: 3, CPU: 1}, "queue": {Running: 3}}
	for _, q := range []int64{0, 9999, 10001} {
		if _, e := terms.Assess(m, q, usage); e != cost.Incomplete {
			t.Fatal("wrong denominator")
		}
	}
	actual, e := terms.Assess(m, 10000, usage)
	if e != nil || actual.GrossNano != 30000000 || actual.Assessment.OverBudget || actual.Assessment.BelowTarget {
		t.Fatal(actual, e)
	}
	usage["queue"] = cost.Effort{Running: 3, CPU: 1}
	actual, e = terms.Assess(m, 10000, usage)
	if e != nil || !actual.Assessment.OverBudget || !actual.Assessment.BelowTarget || actual.Assessment.RecommendedMinimumMinor != 12 || actual.RevenueNano != 100000000 {
		t.Fatal(actual, e)
	}
	delete(usage, "router")
	if _, e = terms.Assess(m, 10000, usage); e != cost.Incomplete {
		t.Fatal("unmetered service")
	}
}

func TestBundleWindowAndPriceProtection(t *testing.T) {
	at := time.Unix(100, 0).UTC()
	rate := cost.Rate{Version: "trial", Minor: 1, Block: 1000}
	tariff := cost.DeliveryTariff{CPU: rate, Running: map[string]cost.Rate{"router": rate}, Labor: rate, LaborBPS: 1000, Webhook: rate, Email: rate, Egress: rate}
	profile := DeliveryProfile{Channel: "inbox", TargetBPS: 3000, BudgetMinor: 3, Forecast: cost.DeliveryUsage{Active: map[string]cost.Effort{"router": {Running: 1000}}, ReservedMS: 1000, Attempts: 10000, Delivered: 10000}}
	p := DeliveryPolicy{Center: "team", Tariff: tariff, Profiles: map[string]DeliveryProfile{"low": profile}}
	m := publication.Manifest{Contract: publication.Contract{Unit: "message", Provider: "team", Bundle: 10000, PriceMinor: 1, Until: at.Add(time.Hour)}, Application: "router", Artifact: "digest"}
	order := DeliveryOrder{ID: "first", Profile: "low", Binding: "audit", Release: "v1"}
	q, err := p.price(m, order, at)
	if err != nil || q.PriceMinor != 2 || q.Estimated.TotalNano != 11000000 {
		t.Fatal(q.PriceMinor, err)
	}
	profile.TargetBPS = 2999
	p.Profiles["low"] = profile
	if _, err = p.price(m, order, at); err == nil {
		t.Fatal("below margin floor")
	}
	now := at.Add(4 * time.Second)
	sample := func(offset time.Duration, cpu int64) cost.Snapshot {
		return cost.Snapshot{"router": {Account: "team", Resource: "digest", Identity: "gen1", At: at.Add(offset), CPU: &cpu}}
	}
	window := func() DeliveryReceipt {
		a := notification.Reading{Instance: "worker", Binding: "audit", Channel: "inbox", Release: "v1", At: at, Delivered: 50, Attempts: 50}
		z := a
		z.At = now
		z.Delivered += 10000
		z.Attempts += 10000
		return DeliveryReceipt{Start: a, End: z, Before: sample(0, 3), Drained: sample(time.Second, 3), AfterIdle: sample(4*time.Second, 3)}
	}
	b, e := q.settle(window(), now)
	if e != nil || !b.Margin.Assessment.OverBudget || !b.Margin.Assessment.BelowTarget || b.Margin.Assessment.RecommendedMinimumMinor != 7 || b.Margin.RevenueNano != 20000000 || b.Expense.IdleNano != 30000000 || b.Expense.LaborMS != 400 {
		t.Fatal(b, e)
	}
	for name, change := range map[string]func(*DeliveryReceipt){
		"process restart":     func(v *DeliveryReceipt) { v.End.Instance = "new" },
		"another tenant":      func(v *DeliveryReceipt) { v.End.Binding = "other" },
		"another channel":     func(v *DeliveryReceipt) { v.Start.Channel = "email" },
		"another release":     func(v *DeliveryReceipt) { v.Start.Release = "v2" },
		"pending handoff":     func(v *DeliveryReceipt) { v.End.Unresolved = 1 },
		"missing message":     func(v *DeliveryReceipt) { v.End.Delivered-- },
		"forged attempts":     func(v *DeliveryReceipt) { v.Start.Attempts = 0 },
		"window before quote": func(v *DeliveryReceipt) { v.Start.At = at.Add(-time.Second) },
		"wrong resource":      func(v *DeliveryReceipt) { s := v.Before["router"]; s.Resource = "old"; v.Before["router"] = s },
		"clock drift":         func(v *DeliveryReceipt) { v.End.At = v.End.At.Add(time.Minute) },
		"container rollover":  func(v *DeliveryReceipt) { s := v.Drained["router"]; s.Identity = "new"; v.Drained["router"] = s },
		"counter reset":       func(v *DeliveryReceipt) { v.AfterIdle = sample(4*time.Second, 2) },
		"missing snapshot":    func(v *DeliveryReceipt) { delete(v.Before, "router") },
	} {
		v := window()
		change(&v)
		if _, e := q.settle(v, now); e == nil {
			t.Error("accepted", name)
		}
	}
}

func TestPoolBookingReservesRollbackAndPausedCapacity(t *testing.T) {
	pool := NotificationPool{ID: "messages", Capacity: cost.Capacity{MaxMembers: 3, Limits: map[string]int64{throughput: 10}}, Reservations: map[string]int64{"audit": 6, "tenancy": 4, "extra": 1}}
	r := publication.Registry{Revision: 3, Subscriptions: map[string]publication.Subscription{
		"audit":   {State: "active", Release: "new", Previous: "old"},
		"tenancy": {State: "paused", Release: "old"},
	}, Releases: map[string]publication.Release{"old": {Spec: publication.Specification{Quota: 10}}, "new": {Spec: publication.Specification{Quota: 10}}}}
	b, e := pool.booking("old", r)
	if e != nil || b.Members["audit"].Active || b.Members["tenancy"].Active || b.Occupancy.Load.Used[throughput] != 10 {
		t.Fatal(b, e)
	}
	r.Subscriptions["extra"] = publication.Subscription{Release: "old", State: "active"}
	if _, e = pool.booking("old", r); e != cost.Exhausted {
		t.Fatal("rate overcommit", e)
	}
	r.Subscriptions["audit"] = publication.Subscription{State: "active", Release: "new"}
	b, e = pool.booking("old", r)
	if e != nil || b.Occupancy.Load.Members != 2 || b.Occupancy.Load.Used[throughput] != 5 {
		t.Fatal("rollback release", b, e)
	}
	r.Releases["old"] = publication.Release{Spec: publication.Specification{Quota: 4}}
	if _, e = pool.booking("old", r); e != cost.Exhausted {
		t.Fatal("approved lower quota ignored", e)
	}
	r.Subscriptions["tenancy"] = publication.Subscription{Release: "old", State: "cancelled"}
	if b, e = pool.booking("old", r); e != nil || b.Occupancy.Load.Used[throughput] != 1 {
		t.Fatal("cancelled slot leaked")
	}
}
func TestSharedWindowRejectsTamperingAndChargesEachAccount(t *testing.T) {
	at := time.Unix(100, 0).UTC()
	rate := cost.Rate{Version: "trial", Minor: 1, Block: 1000}
	tariff := cost.DeliveryTariff{CPU: rate, Running: map[string]cost.Rate{"router": rate}, Labor: rate, LaborBPS: 1000, Webhook: rate, Email: rate, Egress: rate}
	profile := DeliveryProfile{Channel: "inbox", TargetBPS: 3000, BudgetMinor: 10, Forecast: cost.DeliveryUsage{Active: map[string]cost.Effort{"router": {Running: 1000, CPU: 100}}, ReservedMS: 1000, Attempts: 10000, Delivered: 10000}}
	pool := NotificationPool{ID: "pool", Capacity: cost.Capacity{MaxMembers: 2, Limits: map[string]int64{throughput: 10}}, Reservations: map[string]int64{"audit": 6, "tenancy": 4}}
	d := DeliveryPolicy{Center: "team", Tariff: tariff, Pool: &pool, Profiles: map[string]DeliveryProfile{"low": profile}}
	m := publication.Manifest{Contract: publication.Contract{Unit: "message", Provider: "team", Bundle: 10000, PriceMinor: 1, Until: at.Add(time.Hour)}, Application: "router", Artifact: "digest"}
	r := publication.Registry{Revision: 5, Releases: map[string]publication.Release{"v1": {Manifest: m, Spec: publication.Specification{Quota: 10}}}, Subscriptions: map[string]publication.Subscription{"audit": {State: "active", Release: "v1"}, "tenancy": {State: "active", Release: "v1"}}}
	order := DeliveryOrder{ID: "example", Profile: "low", Release: "v1"}
	q, e := d.poolQuote(r, order, at)
	if e != nil || q.Pool.Members["audit"].PriceMinor != 2 || q.Pool.Members["tenancy"].PriceMinor != 1 || q.Estimated.TotalNano != 13000000 {
		t.Fatal(q, e)
	}
	order.Binding = "audit"
	if _, e = d.poolQuote(r, order, at); e == nil {
		t.Fatal("single subscriber charged full shared window")
	}
	first, last := int64(0), int64(200)
	start := notification.Reading{Instance: "pool", Channel: "inbox", Release: "v1", At: at}
	end := start
	end.At = at.Add(time.Second)
	end.Attempts = 20000
	end.Delivered = 20000
	end.Members = map[string]notification.Counters{"audit": {Attempts: 10000, Delivered: 10000}, "tenancy": {Attempts: 10000, Delivered: 10000}}
	receipt := DeliveryReceipt{Start: start, End: end, Before: cost.Snapshot{"router": {Account: "team", Resource: "digest", Identity: "g", CPU: &first, At: at}}, Drained: cost.Snapshot{"router": {Account: "team", Resource: "digest", Identity: "g", CPU: &last, At: end.At}}}
	b, e := q.settle(receipt, end.At)
	if e != nil || b.Margin.Assessment.BelowTarget || b.Margin.RevenueNano != 30000000 || b.Allocations["audit"].Expense.TotalNano != 7600000 || b.Allocations["tenancy"].Expense.TotalNano != 5400000 {
		t.Fatal(b, e)
	}
	t.Run("original pool order on a newly metered but unused site", func(t *testing.T) {
		old := receipt
		old.Start.Transit = &notification.Transit{Site: "east", Sent: 75, Received: 120}
		old.End.Transit = &notification.Transit{Site: "east", Sent: 75, Received: 120}
		settled, err := q.settle(old, end.At)
		if err != nil || settled.Expense != b.Expense || settled.Margin.RevenueNano != b.Margin.RevenueNano {
			t.Fatal("meter changed old quote", err)
		}
		old.End.Transit.Received++
		if _, err = q.settle(old, end.At); err == nil {
			t.Fatal("transport charged to an unrelated order")
		}
	})
	delete(end.Members, "tenancy")
	if _, e = q.settle(receipt, end.At); e == nil {
		t.Fatal("missing spend")
	}
	end.Members["unknown"] = notification.Counters{Attempts: 10000, Delivered: 10000}
	if _, e = q.settle(receipt, end.At); e == nil {
		t.Fatal("unknown subscriber")
	}
	delete(end.Members, "unknown")
	end.Members["audit"] = notification.Counters{Attempts: 20000, Delivered: 20000}
	b, e = q.settle(receipt, end.At)
	if e != nil || b.Allocations["tenancy"].Margin.RevenueNano != 0 || !b.Allocations["tenancy"].Margin.Assessment.BelowTarget || b.Allocations["audit"].Margin.RevenueNano != 40000000 {
		t.Fatal("standby or multi-bundle revenue", b, e)
	}
	t.Run("only new quotes pay for reserved idle time", func(t *testing.T) {
		idle := receipt
		idle.End = start
		idle.End.At = end.At
		if _, e := q.settle(idle, end.At); e == nil {
			t.Fatal("legacy zero-sales bill")
		}
		order.Binding = ""
		pool.Commitment = &quote.CapacityPricing{MinimumHourlyMinor: 75, PoolHourlyMinor: 155}
		locked, err := d.poolQuote(r, order, at)
		if err != nil {
			t.Fatal(err)
		}
		if locked.Pool.Members["audit"].Rate.CapacityHourlyNano+locked.Pool.Members["tenancy"].Rate.CapacityHourlyNano != 56_580_000_000 {
			t.Fatal("missing forecast uplift")
		}
		pool.Commitment.MinimumHourlyMinor = 9000
		pool.Commitment.PoolHourlyMinor = 20000
		if _, err := q.settle(idle, end.At); err == nil {
			t.Fatal("legacy became billable")
		}
		original, err := locked.settle(idle, end.At)
		if err != nil || original.Margin.RevenueNano != 15_716_667 || !original.Margin.Assessment.BelowTarget {
			t.Fatal("actual processing overhead must warn without repricing", original, err)
		}
		for _, v := range original.Allocations {
			if v.Charge == nil || v.Charge.UsageNano != 0 || v.Charge.VariableNano != 0 || v.Charge.MinimumTopUpNano != 0 || v.Expense.ActiveNano != 0 {
				t.Fatal(v)
			}
		}
		for id := range r.Subscriptions {
			r.Subscriptions[id] = publication.Subscription{Release: "v1", State: "paused"}
		}
		held, err := d.poolQuote(r, order, at)
		if err != nil || held.PriceMinor != 0 || held.Pool.Members["audit"].Rate.MinimumHourlyMinor != 0 {
			t.Fatal(held, err)
		}
		if _, err := held.settle(receipt, end.At); err == nil {
			t.Fatal("new work on paused reservations")
		}
		for id := range r.Subscriptions {
			delete(r.Subscriptions, id)
		}
		if _, err := d.poolQuote(r, order, at); err == nil {
			t.Fatal("empty roster charged capacity")
		}
	})
}

func TestElasticDispatchRetainsNonServingReservations(t *testing.T) {
	pool := NotificationPool{ID: "shared", Capacity: cost.Capacity{MaxMembers: 4, Limits: map[string]int64{throughput: 20}}, Reservations: map[string]int64{"audit": 6, "tenancy": 4, "app": 4}, Dispatch: &DispatchPolicy{MaxPools: 2, IdleSeconds: 4, PerPool: cost.Capacity{MaxMembers: 2, Limits: map[string]int64{throughput: 6}}}}
	r := publication.Registry{Subscriptions: map[string]publication.Subscription{"audit": {State: "active", Release: "next", Previous: "old"}, "tenancy": {State: "paused", Release: "old"}}}
	r.Releases = map[string]publication.Release{"old": {Spec: publication.Specification{Quota: 20}}}
	b, e := pool.booking("old", r)
	if e != nil || b.Members["audit"].Active || b.Members["tenancy"].Active || len(b.Occupancy.Reservations) != 2 {
		t.Fatal("missing reservation", b, e)
	}
	r.Subscriptions["app"] = publication.Subscription{Release: "old", State: "active"}
	if _, e := pool.booking("old", r); e != cost.Exhausted {
		t.Fatal("per-pool boundary bypassed", e)
	}
	r.Subscriptions["audit"] = publication.Subscription{State: "active", Release: "next"}
	b, e = pool.booking("old", r)
	if e != nil || len(b.Occupancy.Reservations) != 2 {
		t.Fatal("failed to reclaim")
	}
	r.Subscriptions["tenancy"] = publication.Subscription{Release: "old", State: "draining"}
	pub := Publishing{Delivery: map[string]DeliveryPolicy{"old": {Pool: &pool}}}
	if e = pub.CheckReservations(r); e != nil {
		t.Fatal(e)
	}
	pool.Dispatch = nil
	if e = pub.CheckReservations(r); e != cost.Conflict {
		t.Fatal("disabled dispatch mid-drain")
	}
	if e = (*Publishing)(nil).CheckReservations(r); e != cost.Conflict {
		t.Fatal("removed all publishing mid-drain")
	}
	if e = (*Publishing)(nil).CheckReservations(publication.Registry{}); e != nil {
		t.Fatal("unchanged nonpublishing installation", e)
	}
}

func TestForecastNeedsBoundedLeadAndBurstTogether(t *testing.T) {
	p := NotificationPool{ID: "alerts", Capacity: cost.Capacity{MaxMembers: 2, Limits: map[string]int64{throughput: 30}}, Reservations: map[string]int64{"audit": 10}}
	m := publication.Manifest{Contract: publication.Contract{Product: "notify", PerMinute: 30}}
	i := publication.Inventory{Bindings: map[string]publication.Binding{"audit": {Product: "notify"}}}
	for _, tt := range []struct {
		lead, burst int64
		valid       bool
	}{{0, 0, true}, {800, 1, true}, {2400, 12, true}, {60000, 1000000, true}, {0, 1, false}, {800, 0, false}, {-1, 1, false}, {799, 12, false}, {60001, 5, false}, {1000, 1000001, false}} {
		p.Dispatch = &DispatchPolicy{PerPool: p.Capacity, MaxPools: 2, IdleSeconds: 3, LeadMillis: tt.lead, BurstPerSecond: tt.burst}
		if p.valid(i, m) != tt.valid {
			t.Fatal("unsafe forecast policy", tt)
		}
	}
}
