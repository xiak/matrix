package usecase

import (
	"context"
	"testing"
	"time"

	"github.com/xiak/matrix/app/service/commerce/internal/domain/cost"
	"github.com/xiak/matrix/app/service/commerce/internal/domain/quote"
)

type studyReceipts struct {
	Storage
	byBuyer map[string]Record
	bundle  Solution
	pool    PoolSnapshot
}

func (db studyReceipts) PoolState(_ context.Context, id string, version int64) (PoolSnapshot, error) {
	if id != db.pool.ID || (version != 0 && version != db.pool.Version) {
		return PoolSnapshot{}, Missing
	}
	return db.pool, nil
}

func (db studyReceipts) Lookup(_ context.Context, buyer, id string) (Record, error) {
	r, ok := db.byBuyer[buyer]
	if !ok || r.Trial.ID != id {
		return Record{}, Missing
	}
	return r, nil
}

func (db studyReceipts) Solution(_ context.Context, buyer, id string) (Solution, error) {
	if db.bundle.Buyer != buyer || db.bundle.Sheet.ID != id {
		return Solution{}, Missing
	}
	return db.bundle, nil
}

func TestSolutionRequiresTheSameBuyerAndConfirmation(t *testing.T) {
	now := time.Unix(1777777777, 0).UTC()
	price := int64(1800)
	line := quote.Candidate{Fingerprint: "agreed", TotalMinor: &price}
	plan := quote.Blueprint{Fingerprint: "proposal", Items: []quote.LineItem{{Product: "tenancy", Selected: line}, {Product: "business-audit"}}}
	order := Solution{Buyer: "a", Sheet: Sheet{ID: "trial", Plan: plan}, Estimate: Estimate{
		Period: "2026-05", Plan: plan, Resources: []ResourceCost{{Product: "tenancy"}, {Product: "business-audit"}},
	}}
	db := &studyReceipts{bundle: order, byBuyer: map[string]Record{}}
	service := Service{DB: db, Policy: Policy{Book: cost.Book{Period: order.Estimate.Period}, Studies: map[string]Study{
		"a": {Buyer: "a", Quote: "trial-tenancy", Scope: cost.Scope{Product: "tenancy"}},
		"b": {Buyer: "b", Quote: "trial-tenancy", Scope: cost.Scope{Product: "tenancy"}},
	}}}
	finance := Grant{Finance: true}
	check := func(g Grant, center string, want error) {
		t.Helper()
		if _, err := service.SolutionMargin(t.Context(), g, center); err != want {
			t.Fatalf("expected %v, got %v", want, err)
		}
	}
	check(Grant{Advises: "a"}, "a", Denied)
	check(finance, "b", Missing)
	check(finance, "a", quote.Stale)
	db.bundle.Confirmed = &now
	check(finance, "a", Missing)
	later := now.Add(time.Microsecond)
	receipt := Record{Trial: quote.Trial{ID: "trial-tenancy", Result: line}, Confirmed: &later}
	db.byBuyer["a"] = receipt
	check(finance, "a", quote.Stale)
	receipt.Confirmed, receipt.Trial.Result.Fingerprint = &now, "another"
	db.byBuyer["a"] = receipt
	check(finance, "a", quote.Stale)
}

func TestPoolBindsEachConfirmedReservationOnce(t *testing.T) {
	first := Purchase{ID: "small", Buyer: "a", Quote: "order"}
	second := Purchase{ID: "large", Buyer: "b", Quote: "order"}
	d := Study{Pool: []Purchase{first, second}, Dimension: "storage", Scope: cost.Scope{Product: "archive"}}
	bound := map[[2]string]bool{}
	if !d.valid(bound) || d.valid(bound) {
		t.Fatal("the same purchase was chargeable twice")
	}
	for _, other := range []Purchase{first, {ID: "third", Buyer: first.Buyer, Quote: first.Quote}, {ID: first.ID, Buyer: second.Buyer, Quote: second.Quote}} {
		bad := d
		bad.Pool = []Purchase{first, other}
		if bad.valid(map[[2]string]bool{}) {
			t.Fatal("duplicate purchase or allocation ID")
		}
	}
	now := time.Unix(1777777777, 0).UTC()
	record := func(buyer, placement string, quantity, price int64) Record {
		return Record{Confirmed: &now, Trial: quote.Trial{
			Buyer: buyer, ID: "order", Issued: now.Add(-time.Minute),
			Basis:  quote.Offer{Product: "archive", Currency: "CNY", Profiles: []quote.Profile{{ID: "plan", Placement: placement}}},
			Result: quote.Candidate{Profile: "plan", Selection: quote.Values{"storage": quantity}, TotalMinor: &price, Fingerprint: buyer},
		}}
	}
	db := studyReceipts{byBuyer: map[string]Record{"a": record("a", "shared", 1, 100), "b": record("b", "shared", 4, 250)}}
	s := Service{Policy: Policy{Book: cost.Book{Currency: "CNY"}}, DB: db}
	c, err := s.confirmed(t.Context(), "test", d)
	if err != nil || c.weights["small"] != 1 || c.weights["large"] != 4 || c.monthly != 350 {
		t.Fatal("reservation weights must come from the accepted plan, independently of price", err)
	}
	single := d
	single.Pool = []Purchase{first}
	one, err := s.confirmed(t.Context(), "test", single)
	if err != nil || !single.valid(map[[2]string]bool{}) || one.monthly != 100 || one.revision == c.revision || one.revision == "a" || one.key == c.key {
		t.Fatal("the last tenant needs its own pool snapshot", err)
	}
	// No direct or unconfirmed purchase may be billed against the pool.
	unconfirmed := db.byBuyer["b"]
	unconfirmed.Confirmed = nil
	for _, bad := range []Record{unconfirmed, record("b", "dedicated", 4, 250), record("b", "shared", 0, 250), record("a", "shared", 4, 250)} {
		db.byBuyer["b"] = bad
		if _, err = s.confirmed(t.Context(), "test", d); err == nil {
			t.Fatal("unapproved pool member")
		}
	}
}

func TestLowOccupancyAlertsWithoutRepricing(t *testing.T) {
	// A single shared subscriber bears every charge in the pool. Use
	// one minute of a 30-day month and the same revenue and expense window.
	m := cost.Margin{MonthSeconds: 2592000, MonthlyMinor: 4320, RevenueNano: 1000000, CostNano: 900000,
		Charges: []cost.Charge{{Meter: "compute", Nano: 700000}, {Meter: "storage", Nano: 200000}}}
	parts, err := m.Allocate(map[string]int64{"remaining": 8}, map[string]int64{"remaining": m.MonthlyMinor})
	if err != nil {
		t.Fatal(err)
	}
	row := parts["remaining"]
	rule := quote.Pricing{TargetBPS: 3000, BudgetMinor: 3024, ForecastMinor: 3024}
	a, err := rule.Assess(row.MonthlyMinor, row.CostNano, 60, row.MonthSeconds)
	if err != nil || row.CostNano != m.CostNano || row.GrossBPS == nil || *row.GrossBPS != 1000 ||
		!a.OverBudget || !a.BelowTarget || a.ApprovedMinimumMinor != m.MonthlyMinor || a.RecommendedMinimumMinor != 5555 || row.MonthlyMinor != 4320 {
		t.Fatal("low occupancy must alert finance and preserve the confirmed price", row, a, err)
	}
}

func TestTieredSearchCostsFollowOccupiedReservations(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	b := cost.Book{Period: "2026-12", Version: "trial", Currency: "CNY", Centers: map[string]cost.Center{"audit": {Account: "provider", Payer: "company"}}, Meters: map[string]cost.Meter{}}
	scope := cost.Scope{Center: "audit", Product: "business-audit", Environment: "sandbox", Seconds: 300}
	capacity := SearchCapacity{AuditTariff: "published", SharedProfiles: []string{"base", "pro"}, Shared: map[string]cost.Reservation{}, Dedicated: map[string]cost.Reservation{}}
	for _, name := range []string{"web", "postgres", "elasticsearch", "logstash", "kibana"} {
		add := func(unit string, block int64) string {
			id := name + "-" + unit
			b.Meters[id] = cost.Meter{Source: cost.RuntimeSource, Account: "provider", Resource: name, Product: scope.Product, Environment: "sandbox", Unit: unit, Rate: &cost.Rate{Version: "one", Block: block, Minor: 1}}
			return id
		}
		m := cost.ResourceMeters{Service: name, CPU: add("cpu-nanosecond", time.Hour.Nanoseconds()), Running: add("instance-millisecond", time.Hour.Milliseconds())}
		if name == "postgres" {
			m.Storage = add("byte-millisecond", 1000000000000)
		}
		scope.Resources = append(scope.Resources, m)
		capacity.Shared[name] = cost.Reservation{MilliCPU: 10}
		capacity.Dedicated[name] = cost.Reservation{MilliCPU: 5}
	}
	o := quote.Offer{Product: scope.Product, Isolation: "workspace", PricingVersion: "approved", Currency: b.Currency}
	rules := map[string]quote.Pricing{}
	fixed := func(v int64) quote.Limit { return quote.Limit{Min: v, Max: v, Step: 1, Preset: v} }
	for i, id := range []string{"base", "pro", "enterprise"} {
		place := "shared"
		if i == 2 {
			place = "dedicated"
		}
		o.Profiles = append(o.Profiles, quote.Profile{ID: id, Placement: place, Limits: map[string]quote.Limit{
			"eventsPerDay": fixed(8 << i), "eventsPerSecond": fixed(2 << i), "concurrentQueries": fixed(1 << i), "maxEventBytes": fixed(1024), "retentionDays": fixed(30),
		}})
		rules[id] = quote.Pricing{TargetBPS: 3000, MinimumMinor: 100, BudgetMinor: 10000, ForecastMinor: 1}
	}
	p := Policy{Book: b, Workbench: &Workbench{TargetBPS: 3000, Template: quote.Template{AuditIsolation: "workspace"}, ELK: &capacity}, Studies: map[string]Study{"published": {Scope: scope}}, Pricing: map[string]map[string]quote.Pricing{o.Product: rules}}
	projected := func(i int) cost.Forecast {
		t.Helper()
		result, err := p.searchForecast(o, o.Profiles[i], now)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	base, pro, solo := projected(0), projected(1), projected(2)
	if base.Capacity != 24 || base.Weight != 8 || pro.Weight != 16 || base.TotalNano+pro.TotalNano != base.PoolNano || pro.PoolNano != base.PoolNano || solo.PoolNano != 0 {
		t.Fatal("wrong occupancy")
	}
	approved, err := p.approved(o)
	if err != nil {
		t.Fatal(err)
	}
	for i, f := range []cost.Forecast{base, pro, solo} {
		price := approved.Profiles[i].MinimumMinor
		if price <= 100 || price*7000000 < f.TotalNano || o.Profiles[i].MinimumMinor != 0 {
			t.Fatal("forecast failed to protect price", i)
		}
	}
	capacity.SharedProfiles = nil
	only := projected(0)
	next, err := p.approved(o)
	if err != nil || only.TotalNano != only.PoolNano || only.Capacity != 8 || next.Profiles[0].MinimumMinor <= approved.Profiles[0].MinimumMinor || projected(2).TotalNano != solo.TotalNano {
		t.Fatal("empty pool subsidized by absent customers")
	}
	minimum := next.Profiles[0].MinimumMinor
	item := quote.LineItem{Product: o.Product, Selected: quote.Candidate{Profile: "base", TotalMinor: &minimum}}
	line, err := p.projectedLine("buyer", item, next, now)
	if err != nil || line.Assessment.ApprovedMinimumMinor != minimum || line.Assessment.BelowTarget || line.Forecast.TotalNano != only.TotalNano {
		t.Fatal("adviser's estimate diverged from the protected price", err)
	}
	capacity.SharedProfiles = []string{"enterprise"}
	if _, err = p.approved(o); err == nil {
		t.Fatal("dedicated subscriber counted in the shared pool")
	}
	capacity.SharedProfiles = nil
	// The only allowed replacement is the buyer's own live slot. A new
	// member (even of the same tier) changes the mix and must be costed cold.
	d := p.Studies["published"]
	d.Capacity = &cost.Capacity{MaxMembers: 2, Limits: map[string]int64{"eventsPerDay": 24, "eventsPerSecond": 6, "concurrentQueries": 3}}
	d.Dimension = "eventsPerDay"
	p.Studies["published"] = d
	slot := PoolMember{Purchase: Purchase{ID: "one", Buyer: "a", Quote: "order-business-audit"}, Profile: "base", Units: poolUnits(o.Profiles[0], d.Capacity.Limits)}
	sample := &cost.Calibration{From: now.Add(-5 * time.Minute), Until: now, Basis: p.sampleBasis("published", []string{"base"}), Prior: capacity.Shared, MilliCPU: map[string]int64{}}
	for k := range capacity.Shared {
		sample.MilliCPU[k] = 1
	}
	db := studyReceipts{pool: PoolSnapshot{ID: "published", Version: 2, Members: []PoolMember{slot}, Sample: sample}}
	source := Service{DB: db, Policy: p}
	if _, err = source.forPlacement(t.Context(), "b", "order", now); err != Missing {
		t.Fatal("foreign renewal", err)
	}
	renew, err := source.forPlacement(t.Context(), "a", "order", now)
	if err != nil {
		t.Fatal(err)
	}
	calibrated, err := renew.Policy.searchForecast(o, o.Profiles[0], now)
	if err != nil || calibrated.TotalNano >= only.TotalNano || calibrated.Capacity != 8 || calibrated.PricingBasisNano != only.TotalNano-(only.TotalNano-calibrated.TotalNano)/2 {
		t.Fatal("valid calibration not used", err)
	}
	repriced, err := renew.Policy.approved(o)
	if err != nil || repriced.Profiles[0].MinimumMinor >= minimum || repriced.Profiles[0].MinimumMinor*7000000 < calibrated.PricingBasisNano {
		t.Fatal("renewal floor", err)
	}
	if _, err = renew.Policy.searchForecast(o, o.Profiles[1], now); err != quote.Outside {
		t.Fatal("renewal changed tier")
	}
	other, err := source.forPlacement(t.Context(), "b", "", now)
	if err != nil {
		t.Fatal(err)
	}
	two, err := other.Policy.searchForecast(o, o.Profiles[1], now)
	if err != nil || two.TotalNano != pro.TotalNano || two.Capacity != 24 {
		t.Fatal("applied mismatched mix", err)
	}
	for _, change := range []string{"expiration", "tariff"} {
		when := now.Add(24 * time.Hour)
		if change == "tariff" {
			when = now
			renew.Policy.Book.Version = "new"
		}
		actual, err := renew.Policy.searchForecast(o, o.Profiles[0], when)
		if err != nil || actual.TotalNano != only.TotalNano {
			t.Fatal(change, err)
		}
	}
	t.Run("validate independent capacity and price the selected provider", func(t *testing.T) {
		fleet := capacity
		fleet.Elastic = []string{"backup"}
		fleet.IdleSeconds = 30
		bad := p
		bad.Studies = map[string]Study{"published": d, "backup": d}
		if bad.validFleet(&fleet) {
			t.Fatal("two pools refer to one stack")
		}
		standby := d
		standby.Scope.Resources = nil
		standby.Scope.Center = "separate"
		b.Centers["separate"] = cost.Center{Account: "another", Payer: "company"}
		replace := func(key string) string {
			if key == "" {
				return ""
			}
			meter := b.Meters[key]
			meter.Account = "another"
			rate := *meter.Rate
			rate.Minor *= 2
			meter.Rate = &rate
			b.Meters["external-"+key] = meter
			return "external-" + key
		}
		for _, r := range d.Scope.Resources {
			r.CPU, r.Running, r.Storage = replace(r.CPU), replace(r.Running), replace(r.Storage)
			standby.Scope.Resources = append(standby.Scope.Resources, r)
		}
		work := *p.Workbench
		work.ELK = &fleet
		multi := Policy{Book: b, Workbench: &work, Studies: map[string]Study{"published": d, "backup": standby}, Pricing: p.Pricing}
		if !multi.validFleet(&fleet) {
			t.Fatal("independent standby")
		}
		invalid := fleet
		invalid.Elastic = []string{"backup", "backup"}
		if multi.validFleet(&invalid) {
			t.Fatal("duplicate pool")
		}
		invalid = fleet
		invalid.IdleSeconds = 0
		if multi.validFleet(&invalid) {
			t.Fatal("no hysteresis")
		}
		config := scaleStore{values: map[string]PoolSnapshot{
			"backup": {ID: "backup", Version: 2, Phase: cost.Parked, Binding: multi.binding("backup")},
		}}
		buy := Service{Policy: multi, DB: config}
		current, e := buy.forPlacement(t.Context(), "buyer", "", now)
		if e != nil {
			t.Fatal(e)
		}
		solo, e := current.Policy.searchForecast(o, o.Profiles[0], now)
		if e != nil || solo.StandbyNano <= 0 || solo.TotalNano != only.TotalNano+solo.StandbyNano {
			t.Fatal("omitted standby", e)
		}
		config.values["published"] = PoolSnapshot{ID: "published", Version: 2, Members: []PoolMember{slot, slot}}
		overflow, e := buy.forPlacement(t.Context(), "buyer", "", now)
		if e != nil {
			t.Fatal(e)
		}
		spill, e := overflow.Policy.searchForecast(o, o.Profiles[0], now)
		if e != nil || spill.StandbyNano != 0 || spill.TotalNano < only.TotalNano*2-5 || spill.TotalNano > only.TotalNano*2+5 {
			t.Fatal("wrong price book or standby counted twice", e)
		}
	})
	delete(capacity.Dedicated, "kibana")
	if _, err = p.approved(o); err == nil {
		t.Fatal("incomplete ELK estimate")
	}
}

type scaleStore struct {
	Storage
	values map[string]PoolSnapshot
}

func (db scaleStore) PoolState(_ context.Context, id string, _ int64) (PoolSnapshot, error) {
	v, ok := db.values[id]
	if !ok {
		return PoolSnapshot{ID: id}, nil
	}
	return v, nil
}

func (db scaleStore) ChangePool(_ context.Context, p PoolSnapshot, _ string) error {
	if current := db.values[p.ID]; p.Version != current.Version+1 {
		return cost.Conflict
	}
	db.values[p.ID] = p
	return nil
}

func (db scaleStore) Fence(_ context.Context, id string, v int64, step func() error) error {
	if db.values[id].Version != v {
		return cost.Conflict
	}
	return step()
}

type scaleProbe struct {
	online, done bool
	calls        int
	err          error
}

func (d *scaleProbe) Step(_ context.Context, online bool) (bool, error) {
	d.online = online
	d.calls++
	return d.done, d.err
}

func TestElasticPurchaseAndSafeScaleIn(t *testing.T) {
	ctx := t.Context()
	now := time.Now()
	db := scaleStore{values: map[string]PoolSnapshot{}}
	w := &SearchCapacity{AuditTariff: "primary", Elastic: []string{"spare"}, IdleSeconds: 60}
	c := cost.Capacity{MaxMembers: 1, Limits: map[string]int64{"daily": 8}}
	p := Policy{Workbench: &Workbench{ELK: w}, Studies: map[string]Study{"primary": {Capacity: &c, Dimension: "daily"}, "spare": {Capacity: &c, Dimension: "daily", Scope: cost.Scope{Center: "team"}}}}
	s := Service{DB: db, Policy: p}
	driver := &scaleProbe{done: true}
	if err := p.Reconcile(ctx, db, driver, "primary", now); err != Denied {
		t.Fatal("primary shrink", err)
	}
	tick := func(want cost.Phase, expected error) {
		t.Helper()
		if err := p.Reconcile(ctx, db, driver, "spare", now); err != expected || db.values["spare"].Phase != want {
			t.Fatal("reconcile", err, db.values["spare"].Phase)
		}
	}
	tick(cost.Stopping, nil)
	tick(cost.Parked, nil)
	units := map[string]int64{"daily": 8}
	db.values["primary"] = PoolSnapshot{ID: "primary", Version: 1, Members: []PoolMember{{Purchase: Purchase{ID: "old", Buyer: "first", Quote: "original-business-audit"}, Profile: "base", Units: units}}}
	o := quote.Offer{Profiles: []quote.Profile{{ID: "base", Placement: "shared", Limits: map[string]quote.Limit{"daily": {Preset: 8}}}}}
	request := func(renew string) (Service, *PoolEstimate) {
		t.Helper()
		service, err := s.forPlacement(ctx, "new", renew, now)
		if err != nil {
			t.Fatal(err)
		}
		_, _, report, err := service.Policy.candidate(o, o.Profiles[0], now)
		if err != nil {
			t.Fatal(err)
		}
		return service, report
	}
	service, report := request("")
	if report.Ordinal != 2 || !report.ScaleOut || report.Proposed.Members != 1 || driver.calls != 1 || driver.online {
		t.Fatal("standby plan")
	}
	order := Solution{Estimate: Estimate{Pool: report}, Buyer: "new", Sheet: Sheet{ID: "order", Plan: quote.Blueprint{Items: []quote.LineItem{{}, {Placement: "shared", Selected: quote.Candidate{Profile: "base", Selection: units}}}}}}
	next, err := service.admission(order)
	if err != nil || next.ID != "spare" || next.Phase != cost.Starting || len(next.Expected) != 2 || db.ChangePool(ctx, *next, "customer") != nil {
		t.Fatal("admission", err)
	}
	driver.err = cost.Incomplete
	tick(cost.Starting, cost.Incomplete)
	if err = s.deliveryReady(ctx, "new", "order-business-audit"); err != cost.Conflict {
		t.Fatal("early handoff", err)
	}
	driver.done, driver.err = false, nil
	tick(cost.Starting, nil)
	driver.done = true
	tick(cost.Ready, nil)
	if !driver.online || s.deliveryReady(ctx, "new", "order-business-audit") != nil {
		t.Fatal("failed to recover")
	}
	delete(db.values, "primary")
	_, pinned := request("order")
	if pinned.Ordinal != 2 || pinned.ScaleOut || pinned.Reference != report.Reference {
		t.Fatal("renewal migrated")
	}
	grant := Grant{Center: "team", ReleasePools: []string{"spare"}}
	current := db.values["spare"]
	if e := s.Release(ctx, grant, "spare", ReleaseReservation{Version: current.Version, Reservation: current.Members[0].ID}); e != nil {
		t.Fatal(e)
	}
	since := db.values["spare"]
	since.Changed = now
	db.values["spare"] = since
	calls := driver.calls
	now = now.Add(59 * time.Second)
	tick(cost.Cooling, nil)
	if driver.calls != calls {
		t.Fatal("early stop")
	}
	now = now.Add(time.Second)
	tick(cost.Stopping, nil)
	if driver.calls != calls {
		t.Fatal("decision and effect not fenced")
	}
	tick(cost.Parked, nil)
	tick(cost.Parked, nil)
	if driver.online || driver.calls != calls+1 || s.deliveryReady(ctx, "new", "order-business-audit") != quote.Stale {
		t.Fatal("release replay")
	}
	maintenance := MaintenanceRequest{Version: db.values["spare"].Version, Action: "enter"}
	if err := s.MaintainPool(ctx, grant, "spare", maintenance); err != Denied {
		t.Fatal("release alone granted maintenance")
	}
	grant.MaintainPools = []string{"spare"}
	if err := s.MaintainPool(ctx, grant, "spare", maintenance); err != nil {
		t.Fatal("recovery", err)
	}
	if err := s.MaintainPool(ctx, grant, "spare", maintenance); err != cost.Conflict {
		t.Fatal("stale maintenance", err)
	}
	tick(cost.Maintenance, nil)
	if !driver.online || db.values["spare"].ready() {
		t.Fatal("maintenance became sellable")
	}
	maintenance = MaintenanceRequest{Version: db.values["spare"].Version, Action: "leave"}
	if err := s.MaintainPool(ctx, grant, "spare", maintenance); err != nil {
		t.Fatal("returning standby", err)
	}
	tick(cost.Parked, nil)
	p.Studies["spare"] = p.Studies["primary"]
	tick(cost.Parked, cost.Conflict)
}

func TestForecastConsumesBurstOnlyOnce(t *testing.T) {
	ctx := t.Context()
	now := time.Now().UTC()
	units := map[string]int64{"daily": 8}
	c := cost.Capacity{MaxMembers: 2, Limits: map[string]int64{"daily": 24}}
	w := &SearchCapacity{AuditTariff: "main", Elastic: []string{"first", "second"}, IdleSeconds: 30, Prediction: &cost.Prediction{LeadSeconds: 120, WarmSeconds: 45}}
	study := Study{Capacity: &c, Dimension: "daily"}
	p := Policy{Workbench: &Workbench{ELK: w}, Studies: map[string]Study{"main": study, "first": study, "second": study}}
	db := scaleStore{values: map[string]PoolSnapshot{}}
	for _, name := range w.Elastic {
		db.values[name] = PoolSnapshot{ID: name, Version: 2, Phase: cost.Parked, Binding: p.binding(name)}
	}
	driver := &scaleProbe{done: true}
	tick := func(key string, want cost.Phase) {
		t.Helper()
		if err := p.Reconcile(ctx, db, driver, key, now); err != nil || db.values[key].Phase != want {
			t.Fatal(key, want, db.values[key].Phase, err)
		}
	}
	older := now.Add(-time.Minute)
	last := now
	main := PoolSnapshot{ID: "main", Version: 1, Members: []PoolMember{{Arrival: &older, Units: units}}}
	db.values["main"] = main
	tick("first", cost.Parked)
	main.Version++
	main.Members = append(main.Members, PoolMember{Arrival: &last, Units: units})
	db.values["main"] = main
	tick("second", cost.Parked)
	tick("first", cost.Warming)
	if db.values["first"].Expected["main"] != 2 || driver.calls != 0 {
		t.Fatal("unfenced warm decision")
	}
	tick("second", cost.Parked)
	tick("first", cost.Warm)
	if !driver.online || len(db.values["first"].Members) != 0 {
		t.Fatal("speculative seat")
	}
	now = now.Add(time.Minute)
	tick("first", cost.Stopping)
	tick("first", cost.Parked)
	tick("first", cost.Parked)
	tick("second", cost.Parked)
	if driver.online || driver.calls != 2 {
		t.Fatal("warm loop")
	}
}

type transferFixture struct {
	scaleStore
	receipt Record
}

func (f transferFixture) Lookup(context.Context, string, string) (Record, error) {
	return f.receipt, nil
}
func (f transferFixture) ChangePair(_ context.Context, a, b PoolSnapshot, _ string) error {
	if a.Version != f.values[a.ID].Version+1 || b.Version != f.values[b.ID].Version+1 {
		return cost.Conflict
	}
	a.Expected, b.Expected = nil, nil
	f.values[a.ID], f.values[b.ID] = a, b
	return nil
}

func TestMoveKeepsOnePurchaseAcrossUnknownOutcomeAndReplay(t *testing.T) {
	t.Run("local", func(t *testing.T) { checkMove(t, nil) })
	t.Run("regional", func(t *testing.T) { terms := migrationExample(); checkMove(t, &terms) })
}

func checkMove(t *testing.T, terms *MigrationTerms) {
	ctx := t.Context()
	now := time.Now()
	units := map[string]int64{"daily": 8}
	w := &SearchCapacity{AuditTariff: "main", Elastic: []string{"spare"}, IdleSeconds: 30, Prediction: &cost.Prediction{LeadSeconds: 120, WarmSeconds: 45, MergeBPS: 8000}}
	study := Study{Capacity: &cost.Capacity{MaxMembers: 2, Limits: map[string]int64{"daily": 24}}, Dimension: "daily"}
	p := Policy{Workbench: &Workbench{ELK: w}, Studies: map[string]Study{"main": study, "spare": study}}
	if terms != nil {
		p.Book.Currency = terms.Currency
		p.Workbench.TargetBPS = terms.TargetBPS
	}
	member := PoolMember{Purchase: Purchase{ID: digest("seat"), Buyer: "moving", Quote: "paid"}, Profile: "basic", Units: units}
	db := transferFixture{scaleStore: scaleStore{values: map[string]PoolSnapshot{
		"main":  {ID: "main", Version: 1, Members: []PoolMember{{Units: units}}},
		"spare": {ID: "spare", Phase: cost.Ready, Binding: p.binding("spare"), Version: 3, Members: []PoolMember{member}, Changed: now},
	}}}
	db.receipt.Confirmed = &now
	db.receipt.Trial.Result.Profile = "basic"
	db.receipt.Trial.Result.Fingerprint = digest("revision")
	s := Service{Policy: p, DB: db}
	var requests []Transfer
	call := func(moved bool, unknown error) {
		t.Helper()
		err := p.Consolidate(ctx, db, "spare", "main", member.ID, now, func(_ context.Context, req Transfer) (bool, error) {
			requests = append(requests, req)
			return moved, unknown
		}, terms)
		if err != unknown {
			t.Fatal(err)
		}
	}
	call(false, nil)
	if db.values["main"].Transfer != nil {
		t.Fatal("no cooldown")
	}
	now = now.Add(time.Minute)
	call(false, nil)
	if len(requests) != 0 || db.values["main"].Transfer == nil {
		t.Fatal("no durable hold")
	}
	if e := s.Release(ctx, Grant{ReleasePools: []string{"spare"}}, "spare", ReleaseReservation{Version: 4, Reservation: member.ID}); e != cost.Conflict {
		t.Fatal("released moving seat", e)
	}
	if terms != nil {
		before := *db.values["main"].Transfer
		if before.Route != terms.Route || before.Basis != digest(*terms) {
			t.Fatal("terms not pinned")
		}
		terms.MinimumMinor++
		call(false, cost.Conflict)
		terms.MinimumMinor--
		terms.TargetBPS--
		call(false, Denied)
		terms.TargetBPS++
		if len(requests) != 0 || *db.values["main"].Transfer != before {
			t.Fatal("changed terms reached product")
		}
	}
	call(false, context.DeadlineExceeded)
	if db.values["spare"].Transfer == nil || s.deliveryReady(ctx, "moving", "paid") != nil {
		t.Fatal("lost service on timeout")
	}
	call(false, nil)
	if db.values["main"].Transfer != nil || len(db.values["main"].Members) != 1 || db.values["spare"].LastMove != "aborted" || requests[0] != requests[1] {
		t.Fatal("unconfirmed rollback")
	}
	call(false, nil)
	call(true, nil)
	if len(requests) != 3 || requests[2].Epoch <= requests[0].Epoch || len(db.values["spare"].Members) != 0 || !db.values["spare"].Hosting || db.values["spare"].Phase != cost.Cooling || s.deliveryReady(ctx, "moving", "paid") != nil {
		t.Fatal("cutover")
	}
	if e := s.Release(ctx, Grant{ReleasePools: []string{"main"}}, "main", ReleaseReservation{Version: db.values["main"].Version, Reservation: member.ID}); e != nil || db.values["spare"].Hosting {
		t.Fatal("unreleased retained application", e)
	}
}

func migrationExample() MigrationTerms {
	r := cost.Rate{Version: "test", Minor: 1, Block: 100}
	terms := MigrationTerms{Route: digest("authorized"), Currency: "CNY", TargetBPS: 3000, BudgetMinor: 50, Tariff: cost.MigrationTariff{CPU: r, Egress: r, Storage: r, Running: map[string]cost.Rate{"engine": r}}}
	unit := map[string]cost.Effort{"engine": {CPU: 100, Running: 100, Storage: 100}}
	terms.Plan = []cost.SiteUsage{{Route: terms.Route, Side: "source", Sent: 100, Active: unit}, {Route: terms.Route, Side: "target", Sent: 100, Warm: unit, Active: unit}}
	return terms
}
func TestMigrationPricingPinsBasisAndIncludesBothDirections(t *testing.T) {
	terms := migrationExample()
	offer, e := terms.Account(nil)
	if e != nil || offer.QuoteMinor != 16 || offer.Estimate.Total != 110000000 || offer.GrossBPS < 3000 {
		t.Fatal("unprotected quote", offer, e)
	}
	usage := MigrationReceipt{Basis: offer.Basis, Sites: append([]cost.SiteUsage{}, terms.Plan...)}
	usage.Sites[1].Sent = 5100
	actual, e := terms.Account(&usage)
	if e != nil || actual.QuoteMinor != offer.QuoteMinor || actual.Actual.Network != 520000000 || !actual.OverBudget || !actual.BelowTarget || actual.GrossNano >= 0 {
		t.Fatal("hidden retry cost", actual, e)
	}
	terms.TargetBPS++
	if _, e = terms.Account(&usage); e != cost.Conflict {
		t.Fatal("changed tariff accepted", e)
	}
	terms.TargetBPS--
	usage.Sites[1].Warm = nil
	if _, e = terms.Account(&usage); e != cost.Incomplete {
		t.Fatal("missing warm meter")
	}
	usage.Sites[1] = usage.Sites[0]
	if _, e = terms.Account(&usage); e != cost.Incomplete {
		t.Fatal("repeated source")
	}
}

func TestProtectedWindowCountsStandbyAndAllTrafficOnce(t *testing.T) {
	terms := migrationExample()
	r := terms.Tariff.CPU
	terms.Tariff.Protection = true
	terms.Tariff.Running = map[string]cost.Rate{"web": r, "postgres": r, "index": r}
	unit := cost.Effort{CPU: 100, Running: 100, Storage: 100}
	terms.Plan = nil
	for _, role := range []string{"primary", "standby", "edge"} {
		s := cost.SiteUsage{Side: role, Route: terms.Route, Sent: 100, Active: map[string]cost.Effort{"web": unit, "postgres": unit}, Warm: map[string]cost.Effort{"postgres": unit}}
		if role != "edge" {
			s.Active["index"] = unit
			s.Warm["index"] = unit
		}
		terms.Plan = append(terms.Plan, s)
	}
	offer, e := terms.Account(nil)
	if e != nil || offer.Estimate.Total != 420000000 || offer.Estimate.Warm != 150000000 || offer.Estimate.Active != 240000000 || offer.Estimate.Network != 30000000 || offer.Estimate.Resilience != 270000000 || offer.QuoteMinor != 60 || offer.GrossBPS != 3000 {
		t.Fatal("price", e, offer)
	}
	input := MigrationReceipt{Basis: offer.Basis, Sites: terms.Plan[:2]}
	if _, e = terms.Account(&input); e != cost.Conflict {
		t.Fatal("missing witness", e)
	}
	input.Sites = append([]cost.SiteUsage{}, terms.Plan...)
	input.Sites[1].Sent = 2100
	actual, e := terms.Account(&input)
	if e != nil || actual.Actual.Resilience != 470000000 || actual.QuoteMinor != 60 || !actual.OverBudget || !actual.BelowTarget {
		t.Fatal("unaccounted replay", e, actual)
	}
	input.Sites[1].Side = "primary"
	if _, e = terms.Account(&input); e != cost.Incomplete {
		t.Fatal("duplicate primary")
	}
	input.Sites[1] = terms.Plan[1]
	input.Sites[2].Warm = nil
	if _, e = terms.Account(&input); e != cost.Incomplete {
		t.Fatal("missing witness warm-up")
	}
}
