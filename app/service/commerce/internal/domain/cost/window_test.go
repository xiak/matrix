package cost

import (
	"math"
	"slices"
	"strings"
	"testing"
	"time"
)

func measured() (Book, Scope, Observation) {
	b := Book{Period: "2026-12", Currency: "CNY", Version: "observed", Centers: map[string]Center{"team": {Account: "account", Payer: "company"}}, Meters: map[string]Meter{}}
	scope := Scope{Center: "team", Product: "p", Environment: "dev", Seconds: 30, Resources: []ResourceMeters{{Service: "db", CPU: "cpu", Running: "host", Storage: "size"}}}
	for _, m := range []struct {
		k, unit string
		block   int64
	}{{"cpu", "cpu-nanosecond", 1000000000}, {"host", "instance-millisecond", 300000}, {"size", "byte-millisecond", 300000}} {
		b.Meters[m.k] = Meter{RuntimeSource, "account", "pg", "p", "dev", m.unit, &Rate{"r1", m.block, 1}}
		b.Assignments = append(b.Assignments, Assignment{m.k, start, end, map[string]int64{"team": 1}})
	}
	stamp := start.Add(time.Hour)
	a, c, d, e := int64(100), int64(3100000100), int64(1), int64(3)
	first := Reading{strings.Repeat("a", 64), "account", "pg", stamp.Add(-time.Second), &a, &d}
	last := Reading{first.Identity, "account", "pg", stamp.Add(30 * time.Second), &c, &e}
	o := Observation{strings.Repeat("1", 64), stamp, Snapshot{"pg": first}, Snapshot{"pg": last}}
	return b, scope, o
}

func TestWindowMarginUsesCommonDuration(t *testing.T) {
	b, s, o := measured()
	facts, err := s.Facts(b, "run", o, end)
	if err != nil || len(facts) != 3 {
		t.Fatal(err)
	}
	// 3.1 CPU seconds over 31s => 3s in 30s. Mean storage is 2 bytes.
	m, err := s.Margin(b, "run", o.Revision, 89280, facts, end)
	if err != nil || m.MonthSeconds != 2678400 || m.RevenueNano != 10000000 || m.CostNano != 33000000 || m.GrossNano != -23000000 || m.GrossBPS == nil || *m.GrossBPS != -23000 {
		t.Fatal(m, err)
	}
	free, err := s.Margin(b, "run", o.Revision, 0, facts, end)
	if err != nil || free.GrossBPS != nil || free.GrossNano != -33000000 {
		t.Fatal("undefined percentage")
	}
	if _, err = s.Margin(b, "run", o.Revision, 1, facts[:2], end); err == nil {
		t.Fatal("partial expenses")
	}
	if _, err = s.Margin(b, "run", o.Revision, 1, append(facts, facts[0]), end); err == nil {
		t.Fatal("duplicate expense")
	}
	other := strings.Repeat("2", 64)
	if _, err = s.Margin(b, "run", other, 1, facts, end); err == nil {
		t.Fatal("different plan")
	}
	facts[0].Quantity++
	if _, err = s.Margin(b, "run", o.Revision, 1, facts, end); err == nil {
		t.Fatal("unverifiable amount")
	}
	if _, err = s.Margin(b, "run", o.Revision, 1, nil, end); err == nil {
		t.Fatal("missing observation")
	}
}

func TestPackBoundedReservations(t *testing.T) {
	c := Capacity{MaxMembers: 2, Limits: map[string]int64{"rate": 10}}
	assignments, loads, e := c.Pack(2, map[string]int64{"h": 4, "a": 6, "b": 6, "c": 4}, "rate")
	if e != nil || assignments["a"] != 1 || assignments["b"] != 2 || assignments["c"] != 1 || assignments["h"] != 2 || len(loads) != 2 || loads[1].Used["rate"] != 10 {
		t.Fatal(assignments, loads, e)
	}
	for _, input := range []map[string]int64{{"a": 6, "b": 6, "c": 6}, {"a": 9, "b": 8, "c": 1, "d": 1, "e": 1}, {"a": 11}} {
		if ids, loads, e := c.Pack(2, input, "rate"); e != Exhausted || len(ids) != 0 || len(loads) != 0 {
			t.Fatal("partial capacity admitted", ids, loads, e)
		}
	}
	if _, _, e := c.Pack(65, nil, "rate"); e != Invalid {
		t.Fatal("unbounded fleet")
	}
	if _, _, e := c.Pack(2, map[string]int64{"a": 0}, "rate"); e != Invalid {
		t.Fatal("zero capacity")
	}
	if _, _, e := c.Pack(2, nil, "other"); e != Invalid {
		t.Fatal("invalid dimension")
	}
}

func TestCounterGapsBlockWindow(t *testing.T) {
	for _, alter := range []func(*Reading){
		func(r *Reading) { r.Resource = "other" }, func(r *Reading) { r.Account = "other" }, func(r *Reading) { r.Identity = strings.Repeat("c", 64) },
		func(r *Reading) { r.At = r.At.Add(-time.Microsecond) }, func(r *Reading) { r.At = r.At.Add(2 * time.Second) },
		func(r *Reading) { r.CPU = nil }, func(r *Reading) { *r.CPU = 1 }, func(r *Reading) { r.Bytes = nil }, func(r *Reading) { *r.Bytes = math.MaxInt64 },
	} {
		b, s, o := measured()
		r := o.After["pg"]
		alter(&r)
		o.After["pg"] = r
		if _, err := s.Facts(b, "run", o, end); err == nil {
			t.Fatal("invalid reading")
		}
	}
	b, s, o := measured()
	m := b.Meters["cpu"]
	m.Rate = nil
	b.Meters["cpu"] = m
	if _, err := s.Facts(b, "run", o, end); err != Incomplete {
		t.Fatal("missing rate")
	}
	b, s, o = measured()
	b.Assignments[0].Weights = nil
	if _, err := s.Facts(b, "run", o, end); err != Incomplete {
		t.Fatal("missing assignment")
	}
	if _, err := (Rate{"high", 1, math.MaxInt64}).Nano(1); err != Overflow {
		t.Fatal("overflow")
	}
}

func TestOneRuntimeCannotBeChargedAsTwoResources(t *testing.T) {
	b, s, o := measured()
	s.Resources = append(s.Resources, ResourceMeters{Service: "app", CPU: "web-cpu", Running: "web-time"})
	for original, name := range map[string]string{"cpu": "web-cpu", "host": "web-time"} {
		m := b.Meters[original]
		m.Resource = "web"
		b.Meters[name] = m
		b.Assignments = append(b.Assignments, Assignment{name, start, end, map[string]int64{"team": 1}})
	}
	for _, readings := range []Snapshot{o.Before, o.After} {
		p := readings["pg"]
		p.Resource, p.Bytes = "web", nil
		readings["web"] = p
	}
	if _, err := s.Facts(b, "run", o, end); err != Incomplete {
		t.Fatal("resource aliases duplicated the CPU counter", err)
	}
	for _, readings := range []Snapshot{o.Before, o.After} {
		p := readings["web"]
		p.Identity = strings.Repeat("b", 64)
		readings["web"] = p
	}
	if f, err := s.Facts(b, "run", o, end); err != nil || len(f) != 5 {
		t.Fatal("different resources with the same quantity", err)
	}
}

func TestFractionsAccumulateOnTheCenterBudget(t *testing.T) {
	b, s, o := measured()
	var ledger []Fact
	for i := range 6 {
		r := o.After["pg"]
		r.CPU = o.Before["pg"].CPU
		o.After["pg"] = r
		f, err := s.Facts(b, "batch"+string(rune('a'+i)), o, end)
		if err != nil {
			t.Fatal(err)
		}
		ledger = append(ledger, f...)
		o.Start = o.Start.Add(time.Minute)
		for _, v := range []Snapshot{o.Before, o.After} {
			p := v["pg"]
			p.At = p.At.Add(time.Minute)
			v["pg"] = p
		}
	}
	r, err := b.Compute(ledger, end)
	if err != nil {
		t.Fatal(err)
	}
	if r.Centers["team"].RuntimeNano != 18000000 || r.Centers["team"].Net != 2 || r.Priced != 2 {
		t.Fatal("fractional costs lost")
	}
	slices.Reverse(ledger)
	duplicate := ledger[0]
	sample := *duplicate.Basis
	duplicate.Basis = &sample
	replayed, err := b.Compute(append(ledger, duplicate), end)
	if err != nil || len(replayed.Entries) != len(ledger) || *replayed.Centers["team"] != *r.Centers["team"] || replayed.Priced != r.Priced {
		t.Fatal("late or repeated reading changed the budget", err)
	}
	sample.Last.At = sample.Last.At.Add(time.Millisecond)
	if _, err = b.Compute(append(ledger, duplicate), end); err != Conflict {
		t.Fatal("different counter evidence under the same identity", err)
	}
}

func TestPoolCostAndRevenueConservation(t *testing.T) {
	m := Margin{MonthlyMinor: 100, RevenueNano: 101, CostNano: 103, MonthSeconds: 2678400, Charges: []Charge{{Meter: "cpu", Nano: 101}, {Meter: "host", Nano: 2}}}
	weights := map[string]int64{"large": 2, "small": 1, "free": 1}
	prices := map[string]int64{"large": 50, "small": 50, "free": 0}
	parts, err := m.Allocate(weights, prices)
	if err != nil || parts["free"].RevenueNano != 0 || parts["free"].GrossBPS != nil || parts["large"].RevenueNano != 51 || parts["large"].CostNano != 52 {
		t.Fatal(parts, err)
	}
	var cost, revenue, gross int64
	for _, p := range parts {
		cost += p.CostNano
		revenue += p.RevenueNano
		gross += p.GrossNano
	}
	if cost != 103 || revenue != 101 || gross != -2 || m.Charges[0].Nano != 101 {
		t.Fatal("pool was duplicated or mutated")
	}
	for _, w := range []int64{0, -1, math.MaxInt64} {
		weights["large"] = w
		if _, err := m.Allocate(weights, prices); err == nil {
			t.Fatal("invalid weight")
		}
	}
}

func TestPredictionNeedsFreshDemandAndHeadroom(t *testing.T) {
	p := Prediction{LeadSeconds: 60, WarmSeconds: 90, MergeBPS: 8000}
	last := time.Now()
	prev := last.Add(-80 * time.Second)
	if p.Due(last, prev, last) || p.Due(last.Add(time.Minute+time.Second), prev, last) || p.Due(last, time.Time{}, last) || p.Due(last, last, last) || p.Due(last.Add(-time.Second), prev, last) || !p.Due(last.Add(20*time.Second), prev, last) {
		t.Fatal("lead horizon")
	}
	c := Capacity{MaxMembers: 3, Limits: map[string]int64{"daily": 100, "query": 4}}
	load := ReservationLoad{Members: 1, Used: map[string]int64{"daily": 50, "query": 2}}
	for _, v := range []struct {
		daily, q int64
		ok       bool
	}{{30, 2, true}, {31, 2, false}, {20, 3, false}, {1, 0, false}} {
		if p.CanFold(c, load, map[string]int64{"daily": v.daily, "query": v.q}, "daily") != v.ok {
			t.Fatalf("merge %+v", v)
		}
	}
	if got, e := Warming.Admit(); got != Starting || e != nil {
		t.Fatal("warming passed as ready")
	}
	if got, e := Warm.Admit(); got != Ready || e != nil {
		t.Fatal("warm did not activate")
	}
	if phase, effect, e := Warm.Next(0, 89*time.Second, 90*time.Second); phase != Warm || effect || e != nil {
		t.Fatal("early expiry")
	}
	if phase, effect, e := Warm.Next(0, 90*time.Second, 90*time.Second); phase != Stopping || effect || e != nil {
		t.Fatal("standby leaked")
	}
}

func TestFleetAccountingIncludesUnallocatedLedger(t *testing.T) {
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	m := Margin{Study: "base", Product: "audit", Currency: "CNY", BookVersion: "v1", From: start, Until: start.Add(time.Minute), MonthSeconds: 2678400, MonthlyMinor: 4464, RevenueNano: 1000000, CostNano: 600000}
	idle := m
	idle.Study, idle.CostNano, idle.MonthlyMinor, idle.RevenueNano = "spare", 100000, 0, 0
	report, err := ComparePools([]Margin{m, idle}, 31248000000, 3000)
	if err != nil || report.CostNano != 700000 || report.GrossBPS != 3000 || report.BelowTarget || report.MonthlyMinor != 4464 {
		t.Fatal("parked cost missing", err)
	}
	idle.CostNano++
	if v, e := ComparePools([]Margin{m, idle}, 31248000000, 3000); e != nil || !v.BelowTarget {
		t.Fatal("hidden shortfall")
	}
	for _, change := range []func(*Margin){
		func(x *Margin) { x.Study = m.Study },
		func(x *Margin) { x.Product = "foreign" },
		func(x *Margin) { x.From = x.From.Add(time.Microsecond) },
		func(x *Margin) { x.BookVersion = "v2" },
		func(x *Margin) { x.CostNano = math.MaxInt64 },
	} {
		other := idle
		change(&other)
		if _, e := ComparePools([]Margin{m, other}, 31248000000, 3000); e == nil {
			t.Fatal("unreconciled charge")
		}
	}
	if _, e := CompareWindow([]Margin{m, idle}, 4464, 31248000000, 3000); e == nil {
		t.Fatal("duplicate product on accepted solution")
	}
	line := Forecast{TotalNano: 30, Weight: 8, Capacity: 24, PricingBasisNano: 40}
	carry := Forecast{Items: []Projection{{Service: "postgres", Nano: 12}}, TotalNano: 12}
	r, e := line.IncludeStandby(carry, 32)
	if e != nil || r.TotalNano != 33 || r.PricingBasisNano != 43 || r.StandbyNano != 3 || line.TotalNano != 30 {
		t.Fatal("standby price protection", e)
	}
	if _, e = line.IncludeStandby(carry, 0); e == nil {
		t.Fatal("unreserved allowance")
	}
}

func TestPackBeforeWakingAndNeverEvict(t *testing.T) {
	c := Capacity{MaxMembers: 2, Limits: map[string]int64{"daily": 24, "peak": 6}}
	request := map[string]int64{"daily": 8, "peak": 2}
	active := func(d, p int64) Slot {
		return Slot{Phase: Ready, Load: ReservationLoad{Members: 1, Used: map[string]int64{"daily": d, "peak": p}}}
	}
	for _, tc := range []struct {
		name  string
		slots []Slot
		want  int
	}{
		{"densest live fit", []Slot{active(8, 2), {Phase: Parked}, active(16, 4)}, 2},
		{"stable equal fit", []Slot{active(8, 2), active(8, 2)}, 0},
		{"peak binds independently", []Slot{active(8, 5), {Phase: Parked}}, 1},
		{"cancel empty timer", []Slot{{Phase: Parked}, {Phase: Cooling}}, 1},
		{"share pending activation", []Slot{{Phase: Parked}, {Phase: Starting, Load: active(8, 2).Load}}, 1},
		{"shutdown fenced", []Slot{active(17, 4), {Phase: Stopping}, {}}, -1},
	} {
		i, load, err := c.Place(tc.slots, request, "daily")
		if i != tc.want || i < 0 && err != Exhausted || i >= 0 && (err != nil || load.Members != tc.slots[i].Load.Members+1) {
			t.Fatal(tc.name, i, err)
		}
	}
	for _, phase := range []Phase{"", Stopping, Restoring, Maintenance, "unknown"} {
		if _, err := phase.Admit(); err != Exhausted {
			t.Fatal("unavailable capacity sold", phase)
		}
	}
	if _, e := Ready.PrepareMaintenance(1, "enter"); e != Conflict {
		t.Fatal("occupied maintenance")
	}
	if _, e := Parked.PrepareMaintenance(1, "enter"); e != Conflict {
		t.Fatal("inconsistent state")
	}
	if phase, err := Cooling.Admit(); err != nil || phase != Ready {
		t.Fatal("failed to cancel idle timer")
	}
	if phase, err := Starting.Empty(); err != nil || phase != Stopping {
		t.Fatal("cancel during incomplete start must fence stale readiness")
	}
	for _, phase := range []Phase{Stopping, Cooling, Parked} {
		if _, io, err := phase.Next(1, time.Hour, time.Minute); io || err != Conflict {
			t.Fatal("occupied shutdown", phase)
		}
	}
}

func TestPoolReservationsAreAllOrNothing(t *testing.T) {
	c := Capacity{MaxMembers: 2, Limits: map[string]int64{"daily": 24, "peak": 6, "queries": 3}}
	low := map[string]int64{"daily": 8, "peak": 2, "queries": 1}
	load, err := c.Reserve(ReservationLoad{}, low)
	if err != nil || load.Members != 1 {
		t.Fatal(err)
	}
	for _, request := range []map[string]int64{
		{"daily": 17, "peak": 4, "queries": 2},
		{"daily": 16, "peak": 5, "queries": 2},
		{"daily": 16, "peak": 4, "queries": 3},
		{"daily": 16, "peak": 4},
		{"daily": 16, "peak": 4, "queries": 2, "unapproved": 1},
		{"daily": math.MaxInt64, "peak": 1, "queries": 1},
	} {
		if _, err := c.Reserve(load, request); err == nil {
			t.Fatal("capacity ignored", request)
		}
	}
	full, err := c.Reserve(load, map[string]int64{"daily": 16, "peak": 4, "queries": 2})
	if err != nil || full.Used["daily"] != 24 || load.Used["daily"] != 8 {
		t.Fatal("failed reservation modified the pool")
	}
	if _, err := c.Reserve(full, low); err != Exhausted {
		t.Fatal("member ceiling")
	}
}

func TestCalibrateIndependentOfTariffAndOccupancyChanges(t *testing.T) {
	m := Margin{From: start, Until: start.Add(300 * time.Second), Charges: []Charge{
		{Service: "index", Unit: "cpu-nanosecond", Quantity: 3000000001},
		{Service: "index", Unit: "instance-millisecond", Quantity: 300000},
	}}
	sample, err := m.Calibrate(1000)
	if err != nil || sample["index"] != 12 {
		t.Fatal("expected ceil of 10.000000003 millicores plus 10%", sample, err)
	}
	cal := Calibration{From: start, Until: m.Until, Basis: "pool-a", MilliCPU: sample}
	base := map[string]Reservation{"index": {MilliCPU: 80, BaseBytes: 1024}}
	projected, ok := cal.Apply(base, "pool-a", m.Until)
	if !ok || projected["index"].MilliCPU != 12 || projected["index"].BaseBytes != 1024 || base["index"].MilliCPU != 80 {
		t.Fatal("mutated baseline")
	}
	for _, tc := range []struct {
		basis string
		at    time.Time
	}{{"pool-b", m.Until}, {"pool-a", start}, {"pool-a", m.Until.Add(24 * time.Hour)}} {
		if res, ok := cal.Apply(base, tc.basis, tc.at); ok || res["index"].MilliCPU != 80 {
			t.Fatal("invalid evidence reused")
		}
	}
	m.Until = m.Until.Add(-time.Second)
	if _, err := m.Calibrate(1000); err == nil {
		t.Fatal("accepted short measurement")
	}
	m.Until = m.Until.Add(time.Second)
	m.Charges[0].Quantity = math.MaxInt64
	if _, err := m.Calibrate(1000); err == nil {
		t.Fatal("overflow")
	}
}

func TestPricingConfirmsDecreasesWithoutHidingTheEstimate(t *testing.T) {
	// With the observed first 8/24 window, pricing directly at 30% on
	// 27.71 would have missed the target on the subsequent 28.14 cost.
	cold := Forecast{TotalNano: 33199290345, Capacity: 8, Weight: 8}
	fresh := Forecast{TotalNano: 27708570345, Capacity: 8, Weight: 8}
	guarded, err := fresh.ProtectPrice(cold)
	if err != nil || guarded.TotalNano != fresh.TotalNano || guarded.PricingBasisNano != 30453930345 {
		t.Fatal(guarded, err)
	}
	if confirmed, err := fresh.ProtectPrice(fresh); err != nil || confirmed.PricingBasisNano != fresh.TotalNano {
		t.Fatal("did not release prior allowance", err)
	}
	if rise, err := cold.ProtectPrice(fresh); err != nil || rise.PricingBasisNano != cold.TotalNano {
		t.Fatal("deferred cost increase", err)
	}
	cold.TotalNano = math.MaxInt64
	fresh.TotalNano = math.MaxInt64 - 3
	if rounded, err := fresh.ProtectPrice(cold); err != nil || rounded.PricingBasisNano != math.MaxInt64-1 {
		t.Fatal("overflow or rounded down", err)
	}
	fresh.Weight = 4
	if _, err := fresh.ProtectPrice(cold); err == nil {
		t.Fatal("different shares")
	}
}

func TestProjectionUsesTheSameMetersWithoutPostingFacts(t *testing.T) {
	b, s, o := measured()
	a := map[string]Reservation{"db": {MilliCPU: 1, BaseBytes: 5}}
	f, err := s.Forecast(b, a, 2, 7, o.Start)
	if err != nil || len(f.Items) != 3 || f.Items[0].Quantity != 5356800000000 || f.Items[1].Quantity != 2678400000 || f.Items[2].Quantity != 32140800000 || f.TotalNano != f.Items[0].Nano+f.Items[1].Nano+f.Items[2].Nano {
		t.Fatal(f, err)
	}
	if _, err := s.Forecast(b, a, math.MaxInt64, 7, o.Start); err != Overflow {
		t.Fatal(err)
	}
	if _, err := s.Forecast(b, a, 1, 7, o.Start.AddDate(0, 1, 0)); err != Invalid {
		t.Fatal("wrong rate period")
	}
	if _, err := s.Forecast(b, nil, 1, 7, o.Start); err != Invalid {
		t.Fatal("missing reservation")
	}
}

func TestSolutionWindowComparisonRequiresMatchingEvidence(t *testing.T) {
	first := Margin{Product: "tenancy", Currency: "CNY", BookVersion: "v1", From: start, Until: start.Add(300 * time.Second), MonthSeconds: 2678400, MonthlyMinor: 100, CostNano: 5000, RevenueNano: 11201}
	other := first
	other.Product = "business-audit"
	other.MonthlyMinor, other.CostNano, other.RevenueNano = 900, 73445, 100863
	data := []Margin{first, other}
	report, err := CompareWindow(data, 1000, 6250000000, 3000)
	if err != nil || report.MonthlyEquivalentNano != 78445*8928 || report.DeltaNano != 78445-report.ForecastNano || report.GrossNano != 33619 || report.ForecastGrossNano != 112064-report.ForecastNano || report.GrossBPS != 3000 || !report.BelowTarget {
		t.Fatal("unrounded threshold or aggregation", report, err)
	}
	for _, change := range []func(*Margin){
		func(m *Margin) { m.Until = m.Until.Add(time.Microsecond) },
		func(m *Margin) { m.From = m.From.Add(time.Second) },
		func(m *Margin) { m.Product = "tenancy" },
		func(m *Margin) { m.BookVersion = "v2" },
		func(m *Margin) { m.Currency = "USD" },
		func(m *Margin) { m.CostNano = math.MaxInt64 },
		func(m *Margin) { m.MonthlyMinor++ },
	} {
		m := other
		change(&m)
		if _, err := CompareWindow([]Margin{first, m}, 1000, 6250000000, 3000); err == nil {
			t.Fatal("invalid reconciliation")
		}
	}
}

func TestForecastAllocationDoesNotMutateThePool(t *testing.T) {
	f := Forecast{Items: []Projection{{Quantity: 11, Nano: 11}, {Quantity: 8, Nano: 8}}, TotalNano: 19}
	one, err := f.Portion(8, 24)
	if err != nil || one.TotalNano != 7 || f.TotalNano != 19 || f.Items[0].Nano != 11 {
		t.Fatal("incorrect pool share", one, err)
	}
	if _, err = one.Portion(1, 2); err == nil {
		t.Fatal("allocated twice")
	}
	for _, w := range []int64{-1, 0, 25} {
		if _, err = f.Portion(w, 24); err == nil {
			t.Fatal("invalid reservation")
		}
	}
}
