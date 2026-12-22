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
