package quote

import (
	"math"
	"testing"
	"time"
)

func sample() Offer {
	price, extra := int64(11), int64(45)
	return Offer{Product: "archive", Seller: "store", Revision: "v1", Region: "r1", Isolation: "solo", Terms: "trial", Approval: "A1", RateVersion: "C1", Currency: "CNY", From: time.Unix(10, 0), Until: time.Unix(10000, 0), DiscountBPS: 1000,
		Dimensions: []Dimension{{"hot", "day", &price}, {"keep", "day", &extra}},
		Profiles: []Profile{
			{ID: "slow", Evidence: "e1", Limits: map[string]Limit{"hot": {1, 3, 1, 2}, "keep": {10, 40, 10, 20}}},
			{ID: "fast", Evidence: "e2", Limits: map[string]Limit{"hot": {2, 10, 2, 4}, "keep": {4, 12, 4, 8}}}},
		Orders: []Order{{"hot", "keep"}}, Estimates: []Estimate{{"weight", []string{"hot", "keep"}, "score"}}}
}
func request() Request {
	return Request{Product: "archive", Revision: "v1", Region: "r1", Isolation: "solo", Currency: "CNY", Mode: "recommend", Needs: Values{"hot": 2, "keep": 3}}
}

var now = time.Unix(20, 0)

func TestBundleSettlementUsesConfirmedUnitsAndExactThresholds(t *testing.T) {
	p := Pricing{TargetBPS: 3000, ForecastMinor: 7, BudgetMinor: 7}
	for _, n := range []int64{5000, 10000, 20000} {
		revenue, a, err := p.SettleBundle(10, 7000*n, n, 10000)
		if err != nil || revenue != 10000*n || a.BelowTarget || a.OverBudget || a.RecommendedMinimumMinor != 10 {
			t.Fatal(n, revenue, a, err)
		}
		if _, a, err = p.SettleBundle(10, 7000*n+1, n, 10000); err != nil || !a.BelowTarget || !a.OverBudget || a.RecommendedMinimumMinor != 11 {
			t.Fatal(n, a, err)
		}
	}
	if revenue, a, err := p.SettleBundle(10, 1, 0, 10000); err != nil || revenue != 0 || !a.BelowTarget || a.RecommendedMinimumMinor != 0 {
		t.Fatal(revenue, a, err)
	}
	if _, _, err := p.SettleBundle(math.MaxInt64, 1, 10000, 10000); err != Overflow {
		t.Fatal(err)
	}
	if _, _, err := p.SettleBundle(1, 1, 1, 3); err != Invalid {
		t.Fatal(err)
	}
	if _, err := p.AssessVolume(10, 7000, 10001, 10000); err != Invalid {
		t.Fatal("monthly allowance was bypassed", err)
	}
}

func TestReservationCreditsUsageBeforeBothFloors(t *testing.T) {
	p := Pricing{TargetBPS: 3000, ForecastMinor: 7, BudgetMinor: 70}
	cfg := CapacityPricing{MinimumHourlyMinor: 75, PoolHourlyMinor: 155}
	hourly, inc, e := cfg.Lock(p, 1_008_000_000, 140_000_000, hourMS, 2)
	if e != nil || hourly != 1_550_000_000 || inc != 10 {
		t.Fatal(hourly, inc, e)
	}
	// Two hours of projected overhead cannot be covered by a one-hour rate.
	if rate, _, err := cfg.Lock(p, 2_100_000_000, 0, hourMS, 0); err != nil || rate != 3_000_000_000 {
		t.Fatal(rate, err)
	}
	rate := ReservationRate{CapacityHourlyNano: 620_000_000, MinimumHourlyMinor: 75, VariableMinor: 10}
	for _, v := range []struct{ n, ms, usage, variable, capacity, minimum, topUp, minTopUp, revenue int64 }{
		{0, 3600000, 0, 0, 620_000_000, 750_000_000, 620_000_000, 130_000_000, 750_000_000},
		{1000, 1800000, 100_000_000, 10_000_000, 310_000_000, 375_000_000, 220_000_000, 55_000_000, 375_000_000},
		{20000, 3600000, 2_000_000_000, 200_000_000, 620_000_000, 750_000_000, 0, 0, 2_000_000_000},
		{0, 1, 0, 0, 173, 209, 173, 36, 209},
	} {
		charge, revenue, _, e := p.SettleReservation(rate, 100, 0, v.n, 10000, v.ms)
		want := ReservationCharge{ReservedMS: v.ms, UsageNano: v.usage, VariableNano: v.variable, CapacityNano: v.capacity, MinimumNano: v.minimum, CapacityTopUpNano: v.topUp, MinimumTopUpNano: v.minTopUp}
		if e != nil || charge != want || revenue != v.revenue || revenue != charge.UsageNano+charge.CapacityTopUpNano+charge.MinimumTopUpNano {
			t.Fatal(v, charge, revenue, e)
		}
	}
	// An expensive channel must keep its handoff allowance while paying only
	// the uncovered portion of capacity. The actual cost cannot reprice it.
	mail := ReservationRate{CapacityHourlyNano: 930_000_000, MinimumHourlyMinor: 75, VariableMinor: 1440}
	for _, delta := range []int64{0, 1} {
		charge, revenue, a, e := p.SettleReservation(mail, 1460, 1_659_000_000+delta, 1000, 10000, hourMS)
		if e != nil || charge.CapacityTopUpNano != 910_000_000 || charge.MinimumTopUpNano != 0 || revenue != 2_370_000_000 || a.BelowTarget != (delta > 0) || !a.OverBudget {
			t.Fatal(delta, charge, revenue, a, e)
		}
	}
	held := ReservationRate{CapacityHourlyNano: 930_000_000}
	charge, revenue, a, e := p.SettleReservation(held, 0, 651_000_000, 0, 10000, hourMS)
	if e != nil || a.BelowTarget || revenue != held.CapacityHourlyNano || charge.UsageNano+charge.MinimumNano != 0 {
		t.Fatal(charge, revenue, a, e)
	}
}

func TestCommitmentRejectsInvalidRatesAndOverflow(t *testing.T) {
	p := Pricing{TargetBPS: 3000, ForecastMinor: 7, BudgetMinor: 70}
	for _, cfg := range []CapacityPricing{{}, {MinimumHourlyMinor: -1, PoolHourlyMinor: 1}, {MinimumHourlyMinor: 1, PoolHourlyMinor: math.MaxInt64}} {
		if _, _, e := cfg.Lock(p, 100, 100, hourMS, 1); e == nil {
			t.Fatal(cfg)
		}
	}
	rate := ReservationRate{CapacityHourlyNano: 1, MinimumHourlyMinor: 1, VariableMinor: 1}
	for _, ms := range []int64{-1, 0, hourMS*24 + 1} {
		if _, _, _, e := p.SettleReservation(rate, 2, 1, 1, 10000, ms); e == nil {
			t.Fatal(ms)
		}
	}
	for _, v := range []ReservationRate{{}, {CapacityHourlyNano: 1, VariableMinor: 1}, {CapacityHourlyNano: 1, MinimumHourlyMinor: 1, VariableMinor: 3}, {CapacityHourlyNano: math.MaxInt64, MinimumHourlyMinor: 1}} {
		if _, _, _, e := p.SettleReservation(v, 2, 1, 1, 10000, 24*hourMS); e == nil {
			t.Fatal(v)
		}
	}
	if _, _, _, e := p.SettleReservation(ReservationRate{CapacityHourlyNano: 1}, 0, 0, 1, 10000, hourMS); e == nil {
		t.Fatal("paused holder earned usage")
	}
	if _, _, e := (CapacityPricing{MinimumHourlyMinor: 75, PoolHourlyMinor: 155}).Lock(p, math.MaxInt64, 0, 1, 0); e != Overflow {
		t.Fatal(e)
	}
}

func TestRecommendAndSelect(t *testing.T) {
	o, r := sample(), request()
	b := int64(100)
	r.BudgetMinor = &b
	cs, err := o.Evaluate(r, now)
	if err != nil || len(cs) != 2 || cs[0].Profile != "fast" || *cs[0].TotalMinor != 182 || *cs[0].BudgetDeltaMinor != 82 || cs[0].Estimates["weight"] != 8 {
		t.Fatal(cs, err)
	}
	r.Mode, r.Profile = "preset", "slow"
	if cs, err = o.Evaluate(r, now); err != nil || cs[0].Selection["keep"] != 20 {
		t.Fatal(cs, err)
	}
	r.Mode, r.Selection = "custom", Values{"hot": 3, "keep": 10}
	if cs, err = o.Evaluate(r, now); err != nil || *cs[0].TotalMinor != 435 {
		t.Fatal(cs, err)
	}
	r.Selection["keep"] = 11
	if _, err = o.Evaluate(r, now); err != Outside {
		t.Fatal("rounded a custom input")
	}
	r = request()
	r.Needs = Values{"hot": 10, "keep": 40}
	if _, err = o.Evaluate(r, now); err != Outside {
		t.Fatal("combined peaks")
	}
	r.Needs = Values{"hot": 3, "keep": 2}
	if _, err = o.Evaluate(r, now); err != Invalid {
		t.Fatal("impossible order")
	}
	r.Needs = Values{"hot": 2, "other": 1}
	if _, err = o.Evaluate(r, now); err != Invalid {
		t.Fatal("undeclared")
	}
}

func TestApprovedTermsOnly(t *testing.T) {
	o, r := sample(), request()
	o.Dimensions[0].PriceMinor = nil
	c, err := o.Evaluate(r, now)
	if err != nil || c[0].TotalMinor != nil || c[0].Fingerprint != "" || c[0].Blocker != "missing_price" {
		t.Fatal(c, err)
	}
	if _, err = o.Issue(Selection{r, "", "id"}, "a", "b", now); err == nil {
		t.Fatal("unpriced quote")
	}
	p := int64(math.MaxInt64)
	o.Dimensions[0].PriceMinor = &p
	if _, err = o.Evaluate(r, now); err != Overflow {
		t.Fatal("overflow")
	}
	o = sample()
	o.Profiles[0].Evidence = ""
	if _, err = o.Evaluate(r, now); err != Unavailable {
		t.Fatal("evidence")
	}
	o = sample()
	r.Currency = "USD"
	if _, err = o.Evaluate(r, now); err != Unavailable {
		t.Fatal("currency mismatch")
	}
	o.Currency = "USD"
	o.DiscountBPS = 5000
	r.Mode, r.Profile, r.Selection = "custom", "slow", Values{"hot": 3, "keep": 10}
	c, err = o.Evaluate(r, now)
	if err != nil || c[0].Lines[0].DiscountMinor != 17 {
		t.Fatal(c, err)
	}
	q, err := o.Issue(Selection{r, c[0].Fingerprint, "id"}, "a", "b", now)
	if err != nil || q.Verify(o, "a", c[0].Fingerprint, now) != nil || q.Verify(o, "other", c[0].Fingerprint, now) == nil || q.Verify(o, "a", c[0].Fingerprint, o.Until) == nil {
		t.Fatal("scope", err)
	}
	o.RateVersion = "v2"
	if q.Verify(o, "a", c[0].Fingerprint, now) == nil {
		t.Fatal("price drift")
	}
	o.RateVersion = "C1"
	*q.Result.TotalMinor = 0
	if q.Verify(o, "a", c[0].Fingerprint, now) == nil {
		t.Fatal("tampering")
	}
}

func TestProtectedPricingForAnotherProduct(t *testing.T) {
	o, r := sample(), request()
	o.PricingVersion = "protected"
	o.DiscountBPS = 9000
	rules := map[string]Pricing{"fast": {TargetBPS: 3000, MinimumMinor: 1, BudgetMinor: 100, ForecastMinor: 100}, "slow": {TargetBPS: 3000, MinimumMinor: 120, BudgetMinor: 50, ForecastMinor: 50}}
	focused, err := o.WithPricing(rules)
	if err != nil {
		t.Fatal(err)
	}
	list, err := focused.Evaluate(r, now)
	// 100 / .70 rounds up to 143. Apply the floor after discounts, then
	// sort on the amount a buyer can actually confirm.
	if err != nil || len(list) != 2 || list[0].Profile != "slow" || *list[0].TotalMinor != 120 || *list[1].TotalMinor != 143 || list[1].AdjustmentMinor == 0 || o.Profiles[0].MinimumMinor != 0 {
		t.Fatal("floor did not protect net price", list, err)
	}
	issued, err := focused.Issue(Selection{r, list[1].Fingerprint, "example"}, "buyer", "user", now)
	if err != nil {
		t.Fatal(err)
	}
	rules["fast"] = Pricing{TargetBPS: 3000, MinimumMinor: 1, BudgetMinor: 100, ForecastMinor: 101}
	changed, err := o.WithPricing(rules)
	if err != nil || issued.Verify(changed, "buyer", list[1].Fingerprint, now) != Stale || *issued.Result.TotalMinor != 143 {
		t.Fatal("replaced accepted price")
	}
	o.Profiles[0].MinimumMinor = 999
	if _, err = o.WithPricing(rules); err != Unavailable {
		t.Fatal("two conflicting floors for one protected profile")
	}
	o.Profiles[0].MinimumMinor = 0
	delete(rules, "fast")
	if _, err = o.WithPricing(rules); err == nil {
		t.Fatal("missing approval")
	}
}

func TestIndependentWarningsAndFractionalBoundary(t *testing.T) {
	for _, tc := range []struct {
		price, cost, budget, floor int64
		over, low                  bool
	}{
		{100, 700000000, 70, 100, false, false},
		{100, 700000001, 70, 101, true, true},
		{200, 710000000, 70, 102, true, false},
		{90, 700000000, 90, 100, false, true},
	} {
		p := Pricing{TargetBPS: 3000, BudgetMinor: tc.budget, ForecastMinor: 70}
		v, err := p.Assess(tc.price, tc.cost, 30, 30)
		if err != nil || v.OverBudget != tc.over || v.BelowTarget != tc.low || v.RecommendedMinimumMinor != tc.floor {
			t.Fatal(tc, v, err)
		}
	}
	for _, target := range []int64{-1, 10000, 10001} {
		if _, err := (Pricing{TargetBPS: target, BudgetMinor: 1, ForecastMinor: 1}).Assess(1, 1, 30, 30); err == nil {
			t.Fatal("impossible margin")
		}
	}
	if _, err := (Pricing{TargetBPS: 9999, BudgetMinor: 1, ForecastMinor: 1}).Assess(1, math.MaxInt64, 1, 2678400); err != Overflow {
		t.Fatal("overflow")
	}
}

func TestSolutionRecommendationKeepsJointEvidenceAndAmounts(t *testing.T) {
	offer := func(name string, keys ...string) Offer {
		o := sample()
		o.Product = name
		o.DiscountBPS = 0
		o.Terms = "monthly-trial-no-payment"
		o.Orders = nil
		o.Estimates = nil
		o.Dimensions = nil
		limits := map[string]Limit{}
		one := int64(1)
		for _, key := range keys {
			o.Dimensions = append(o.Dimensions, Dimension{key, "units", &one})
			limits[key] = Limit{1, 4096, 1, 5}
		}
		o.Profiles = []Profile{{ID: "trial", Evidence: "tested", Limits: limits}}
		return o
	}
	tenant := offer("tenancy", "enterprises", "retentionHours")
	audit := offer("business-audit", "eventsPerDay", "maxEventBytes", "eventsPerSecond", "retentionDays", "concurrentQueries", "maxExport", "maxPending")
	template := Template{"trial", "r1", "solo", "", []Qualification{{"trial", "trial", "reviewed", 10, 30}}}
	b := Brief{"", "trial", "r1", "solo", "sandbox", "best-effort", Values{"enterprises": 2, "retentionHours": 24, "eventsPerDay": 3, "maxEventBytes": 1000, "typicalBytes": 100, "eventsPerSecond": 1, "peakSeconds": 2, "retentionDays": 30, "onlineDays": 7, "concurrentQueries": 1, "maxExport": 0}, "", 2000}
	opt := Option{Choice{Mode: "recommend"}, Choice{Mode: "recommend"}, "application"}
	get := func() (Recommendation, error) {
		all, err := template.Candidates(b, opt, tenant, audit, now)
		if err != nil {
			return Recommendation{}, err
		}
		return all[0], nil
	}
	a, err := get()
	if err != nil || a.RawBytes["daily"] != 300 || a.RawBytes["online"] != 2100 || a.RawBytes["retained"] != 9000 || a.MonthlyMinor != 1065 {
		t.Fatal(err, a)
	}
	opt.Identity = "enterprise"
	if z, err := get(); err != nil || a.Fingerprint == z.Fingerprint || a.MonthlyMinor != z.MonthlyMinor {
		t.Fatal("identity source not bound")
	}
	weaker := tenant
	weaker.Isolation = "pooled"
	if _, err := template.Candidates(b, opt, weaker, audit, now); err != Unavailable {
		t.Fatal("accepted a different onboarding isolation contract")
	}
	t.Run("hard placement versus cheapest eligible tier", func(t *testing.T) {
		tpl, demand, tiers := template, b, audit
		tpl.AuditIsolation, tiers.Isolation = "workspace", "workspace"
		shared := audit.Profiles[0]
		shared.Placement = "shared"
		dedicated := shared
		dedicated.ID, dedicated.Placement, dedicated.MinimumMinor = "isolated", "dedicated", 5000
		tiers.Profiles = []Profile{shared, dedicated}
		tpl.Pairs = []Qualification{{"trial", "isolated", "solo", 10, 30}, {"trial", "trial", "pool", 10, 30}}
		for _, placement := range []string{"auto", "shared", "dedicated"} {
			demand.Placement = placement
			plans, err := tpl.Candidates(demand, opt, tenant, tiers, now)
			if err != nil || len(plans) == 0 || (len(plans) > 1) != (placement == "auto") {
				t.Fatal(placement, err)
			}
			first := plans[0]
			if (first.Items[1].Placement == "dedicated") != (placement == "dedicated") || first.Requests[1].Isolation != "workspace" || first.Requests[0].Isolation != "solo" {
				t.Fatal("placement or product authority")
			}
			if placement == "dedicated" && first.BudgetDeltaMinor <= 0 {
				t.Fatal("downgraded to fit budget")
			}
		}
		demand.Placement = "shared"
		locked := opt
		locked.Audit = Choice{Mode: "preset", Profile: "isolated"}
		if _, err := tpl.Candidates(demand, locked, tenant, tiers, now); err != Outside {
			t.Fatal("preset bypassed customer isolation")
		}
		demand.Placement = "unknown"
		if _, err := tpl.Candidates(demand, opt, tenant, tiers, now); err != Invalid {
			t.Fatal("unknown placement")
		}
	})
	template.Pairs[0].Audit = "other"
	if _, err := get(); err != Outside {
		t.Fatal("independent capacity evidence was combined")
	}
	template.Pairs[0].Audit = "trial"
	b.Needs["eventsPerDay"] = math.MaxInt64
	if _, err := get(); err != Overflow {
		t.Fatal("overflow")
	}
	b.Needs["eventsPerDay"] = 3
	audit.Dimensions[0].PriceMinor = nil
	if _, err := get(); err != Unavailable {
		t.Fatal("missing price")
	}
	audit.Until = now
	if _, err := get(); err != Unavailable {
		t.Fatal("expired")
	}
}
