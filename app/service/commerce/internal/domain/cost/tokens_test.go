package cost

import (
	"math"
	"testing"
	"time"
)

func TestTokenCostsCountCachedInputOnceAndPreserveFractions(t *testing.T) {
	b := Book{Period: "2026-12", Currency: "EUR", Version: "approved", Centers: map[string]Center{"team": {Account: "a", Payer: "group"}}, Meters: map[string]Meter{}}
	rates := TokenRates{Provider: "vendor", Model: "text", Center: "team", Input: "in", Output: "out", Cached: "cache"}
	for i, k := range rates.Keys() {
		b.Meters[k] = Meter{TokenSource, "a", "text", "service", "lab", []string{"input-token", "output-token", "cached-input-token"}[i], &Rate{"r1", 1000000, []int64{10, 40, 2}[i]}}
		b.Assignments = append(b.Assignments, Assignment{k, start, end, map[string]int64{"team": 1}})
	}
	if !b.Valid() || !rates.Valid(b, "service", "r1") || rates.Valid(b, "service", "old") {
		t.Fatal("unbound price version")
	}
	n := Tokens{Input: 100, Cached: 90, Output: 10}
	lines, total, err := rates.Price(b, n)
	if err != nil || len(lines) != 3 || total != 6800 || lines[0].Quantity != 10 {
		t.Fatal("double charged", lines, total, err)
	}
	if forecast, err := rates.ForecastMinor(b, n, 100001); err != nil || forecast != 69 {
		t.Fatal("premature rounding", forecast, err)
	}
	flat := rates
	flat.Cached = ""
	if _, price, err := flat.Price(b, n); err != nil || price != 14000 {
		t.Fatal("flat input rate", price)
	}
	for _, bad := range []Tokens{{Input: 1, Cached: 2}, {Input: 1, Output: -1}, {Input: math.MaxInt64}, {Input: 0}} {
		if _, _, err := rates.Price(b, bad); err != Invalid {
			t.Fatal("impossible counts")
		}
	}
	stamp := start.Add(time.Minute)
	e := TokenEstimate{Call: "a", Model: "text", Provider: "vendor", At: stamp, Limit: 12, EstimatedNano: 5000, Currency: "EUR"}
	u := TokenUsage{Call: "a", Model: "text", Provider: "vendor", Receipt: "receipt", Usage: n, Total: 110}
	facts, charge, err := rates.Measure(b, e, u, stamp.Add(time.Second))
	if err != nil || charge != 6800 {
		t.Fatal("measurement", err)
	}
	row, err := CompareTokens(e, u, charge)
	if err != nil || row.DeltaNano != 1800 || row.DeltaBPS != 3600 {
		t.Fatal("variance", row, err)
	}
	u.Total++
	if _, _, err = rates.Measure(b, e, u, stamp.Add(time.Second)); err != Invalid {
		t.Fatal("bad total")
	}
	u.Total--
	u.Receipt = "other"
	more, _, err := rates.Measure(b, e, u, stamp.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	report, err := b.Compute(append(append(facts, more...), facts...), end)
	if err != nil || report.Incomplete || len(report.Entries) != 6 || report.Centers["team"].TokenNano != 13600 || report.Priced != 0 {
		t.Fatal("concurrent usage or replay", err)
	}
	if _, _, err = rates.Measure(b, e, u, end.Add(time.Second)); err == nil {
		t.Fatal("spans months")
	}
	b.Meters["in"].Rate.Minor = math.MaxInt64
	if _, _, err = rates.Price(b, n); err != Overflow {
		t.Fatal("overflow")
	}
}

func TestTokenRevenueTracksSettledVolume(t *testing.T) {
	m, err := TokenMargin(138, 100000, 3, 50000)
	if err != nil || m.RevenueNano != 41400 || m.GrossNano != -8600 || m.GrossBPS == nil || *m.GrossBPS != -2077 {
		t.Fatal(m, err)
	}
	if _, err = TokenMargin(1, 2, 3, 0); err != Invalid {
		t.Fatal("excess allowance")
	}
}
