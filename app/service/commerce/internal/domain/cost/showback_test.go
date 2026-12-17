package cost

import (
	"math"
	"testing"
	"time"
)

var start = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
var end = start.AddDate(0, 1, 0)

func example() (Book, []Fact) {
	b := Book{Period: "2026-12", Currency: "CNY", Version: "v1", Centers: map[string]Center{"audit": {"a", "company", 750000}, "tenancy": {"t", "company", 250000}}, Meters: map[string]Meter{},
		Transfers: []Transfer{{"approved", "tenancy", "audit", 100000}}}
	var facts []Fact
	for i, resource := range []string{"hosting", "store", "elk", "identity"} {
		c := "audit"
		if i == 3 {
			c = "tenancy"
		}
		b.Meters[resource] = Meter{"cloud", b.Centers[c].Account, resource, c, "prod", "hours", &Rate{"r1", 1, 100}}
		b.Assignments = append(b.Assignments, Assignment{resource, start, end, map[string]int64{c: 1}})
		facts = append(facts, Fact{nil, b.Centers[c].Account, resource, "cloud", resource, resource, "hours", start, start.Add(time.Hour), []int64{2000, 1000, 4000, 3000}[i]})
	}
	return b, facts
}
func TestCompanyTotal(t *testing.T) {
	b, f := example()
	r, err := b.Compute(append(f, f[0]), end.Add(time.Hour))
	if err != nil || r.Priced != 1000000 || r.Unallocated != 0 || r.Incomplete || r.Centers["audit"].Net != 800000 || r.Centers["tenancy"].Net != 200000 || r.Centers["audit"].Variance != 50000 || r.Centers["tenancy"].Variance != -50000 {
		t.Fatal(r, err)
	}
	conflict := f[0]
	conflict.Quantity++
	if _, err = b.Compute(append(f, conflict), end); err != Conflict {
		t.Fatal(err)
	}
	conflict.ID = "alias"
	if _, err = b.Compute(append(f, conflict), end); err != Conflict {
		t.Fatal("overlap")
	}
	conflict.Until = end.Add(time.Second)
	if b.Check(conflict, end.Add(time.Hour)) == nil {
		t.Fatal("cross period")
	}
	b.Transfers = append(b.Transfers, b.Transfers[0])
	if b.Valid() {
		t.Fatal("duplicate transfer")
	}
}
func TestBoundariesGapsAndWeights(t *testing.T) {
	b, f := example()
	b.Transfers = nil
	b.Assignments[0].Until = start.Add(time.Minute)
	b.Assignments = append(b.Assignments, Assignment{"hosting", start.Add(time.Minute), end, map[string]int64{"tenancy": 1}})
	b.Assignments[1].Weights = map[string]int64{"audit": 1, "tenancy": 1}
	b.Meters["store"].Rate.Minor = 1
	f[1].Quantity = 101
	b.Assignments[2].Weights["audit"] = 0
	r, err := b.Compute(f[:3], end)
	if err != nil || !r.Incomplete || len(r.Missing) != 1 || r.Unallocated != 600000 || r.Centers["audit"].Shared != 51 || r.Centers["tenancy"].Shared != 50 || r.Priced != r.Unallocated+101 {
		t.Fatal(r, err)
	}
	first, second := f[0], f[0]
	first.Until, second.From = b.Assignments[0].Until, b.Assignments[0].Until
	first.Quantity, second.Quantity, second.ID = 10, 1990, "after"
	m := b.Meters["store"]
	m.Rate = nil
	b.Meters["store"] = m
	r, err = b.Compute([]Fact{second, f[1], first}, end)
	if err != nil || r.Centers["audit"].Direct != 1000 || r.Centers["tenancy"].Direct != 199000 || r.Entries[2].Minor != nil || r.Entries[2].Gap != "missing_rate" {
		t.Fatal("historical basis", r, err)
	}
	f[0].Quantity = math.MaxInt64
	if _, err = b.Compute(f, end); err != Overflow {
		t.Fatal("overflow", err)
	}
}

func TestShowbackBeforeAllMeasurementsArrive(t *testing.T) {
	b, f := example()
	early, err := b.Compute(f[:1], end)
	if err != nil || !early.TransfersPending || !early.Incomplete || early.Centers["audit"].Net != 200000 || early.Centers["tenancy"].Net != 0 || !b.Project(early, "tenancy").TransfersPending {
		t.Fatal("unbalanced transfer", err)
	}
	ready, err := b.Compute(f, end)
	if err != nil || ready.Incomplete || ready.TransfersPending || ready.Centers["audit"].Net != 800000 {
		t.Fatal("transfer did not settle", err)
	}
	b.Transfers = nil
	b.Centers["sibling"] = b.Centers["tenancy"]
	b.Assignments[0].Weights = map[string]int64{"audit": 1, "tenancy": 2}
	b.Assignments[1].Weights = nil
	r, err := b.Compute(f, end)
	if err != nil || r.Unallocated != 100000 || !r.Incomplete {
		t.Fatal("unassigned", err)
	}
	if t1 := b.Project(r, "sibling"); len(t1.Items) > 0 {
		t.Fatal("account alone disclosed another center")
	}
	view := b.Project(r, "tenancy")
	if len(view.Items) != 2 {
		t.Fatal("wrong shares")
	}
	for _, item := range view.Items {
		if item.Product == "audit" && (item.Resource != "" || item.Measurement != nil || item.Rate != nil || item.ShareMinor == nil) {
			t.Fatal("shared meter leaked")
		}
	}
}
