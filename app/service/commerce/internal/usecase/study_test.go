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
}

func (db studyReceipts) Lookup(_ context.Context, buyer, id string) (Record, error) {
	r, ok := db.byBuyer[buyer]
	if !ok || r.Trial.ID != id {
		return Record{}, Missing
	}
	return r, nil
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
