package usecase

import (
	"github.com/xiak/matrix/app/service/commerce/internal/domain/cost"
	"github.com/xiak/matrix/app/service/commerce/internal/domain/publication"
	"github.com/xiak/matrix/app/service/commerce/internal/domain/quote"
	"testing"
)

func TestLockedBundlePrice(t *testing.T) {
	r := cost.Rate{Version: "trial", Minor: 1, Block: 1}
	terms := BundleTerms{CPU: r, Running: map[string]cost.Rate{"router": r, "queue": r}, Pricing: quote.Pricing{TargetBPS: 3000, BudgetMinor: 7, ForecastMinor: 7}}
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
