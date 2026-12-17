package authorityprocess

import (
	"bytes"
	"context"
	"encoding/json"
	"net/url"
	"os"
	"testing"
	"time"
)

func placementTrial() bool {
	return os.Getenv("MATRIX_SOLUTION_STUDY") == "1" && auditExperiment() != ""
}

type placementPlan struct {
	Profile, Revision string
	Parameters        json.RawMessage
	Price             int
}

func (c *commercialTrial) acceptPlacements(t *testing.T, first, second trialParty) {
	type doc = map[string]any
	c.plans = map[string]placementPlan{}
	c.solution = map[string]json.RawMessage{}
	order := func(level int, sa, buyer, other trialParty, center string) {
		size := 8 << level
		expected := []string{"basic", "professional", "enterprise"}[level]
		placement := []string{"shared", "shared", "dedicated"}[level]
		budget := []int{3600, 7000, 11500}[level]
		needs := doc{"enterprises": min(2, level+1), "retentionHours": 24, "eventsPerDay": size, "typicalBytes": 192, "maxEventBytes": 1024, "eventsPerSecond": 2 << level, "peakSeconds": 1, "onlineDays": 7, "retentionDays": (level + 1) * 30, "concurrentQueries": 1 << level, "maxExport": 0}
		brief := doc{"template": "retail-search-v1", "environment": "sandbox", "region": "local-primary", "isolation": "dedicated-db", "placement": "auto", "recovery": "best-effort", "needs": needs, "budgetMinor": budget}
		option := doc{"identity": "application", "tenancy": doc{"mode": "recommend"}, "audit": doc{"mode": "recommend"}}
		type item struct {
			Product, Placement string
			Selected           struct {
				TotalMinor           int
				Profile, Fingerprint string
			}
		}
		type proposal struct {
			Plan struct {
				MonthlyMinor, BudgetDeltaMinor int
				Items                          []item
			}
			Resources []struct {
				Forecast   struct{ TotalNano, PoolNano, Weight, Capacity int64 }
				Assessment struct {
					BelowTarget bool
					TargetBps   int
				}
			}
			CostNano, GrossNano int64
			Digest              string
			BudgetBlocked       bool
		}
		compare := func(want int) proposal {
			raw := c.api.call(t, sa.key, "workbench/compare", doc{"brief": brief, "options": []doc{option}}, want)
			var out []proposal
			if want != 200 {
				return proposal{}
			}
			if json.Unmarshal(raw, &out) != nil || len(out) != 1 || len(out[0].Plan.Items) != 2 || len(out[0].Resources) != 2 {
				t.Fatal("selection")
			}
			return out[0]
		}
		c.api.call(t, buyer.key, "workbench", nil, 403)
		c.api.call(t, sa.key, "workbench", nil, 200)
		brief["placement"] = "shared"
		if level == 2 {
			compare(422)
		} else if compare(200).Plan.Items[1].Placement != "shared" {
			t.Fatal("shared required")
		}
		brief["placement"] = "dedicated"
		if d := compare(200); d.Plan.Items[1].Selected.Profile != "enterprise" || d.Plan.Items[1].Placement != "dedicated" || d.BudgetBlocked != (level < 2) {
			t.Fatal("isolation or budget weakened")
		}
		brief["placement"] = "auto"
		result := compare(200)
		b := result.Plan
		item0, item1 := b.Items[0], b.Items[1]
		f0, f1 := result.Resources[0].Forecast, result.Resources[1].Forecast
		if item1.Placement != placement || item1.Selected.Profile != expected || result.BudgetBlocked || b.MonthlyMinor != []int{3520, 6720, 11220}[level] || b.BudgetDeltaMinor != b.MonthlyMinor-budget || result.CostNano != f0.TotalNano+f1.TotalNano || result.GrossNano != int64(b.MonthlyMinor)*10000000-result.CostNano || result.GrossNano*10 < int64(b.MonthlyMinor)*30000000 {
			t.Fatal("selection or gross margin", expected, b.MonthlyMinor, result.CostNano)
		}
		for _, line := range result.Resources {
			if line.Assessment.BelowTarget || line.Assessment.TargetBps != 3000 || line.Forecast.TotalNano <= 0 {
				t.Fatal("target")
			}
		}
		if level < 2 && (f1.Capacity != 24 || f1.Weight != int64(size) || f1.PoolNano <= f1.TotalNano) || level == 2 && f1.PoolNano != 0 {
			t.Fatal("forecast placement")
		}
		submit := doc{"id": "trial", "brief": brief, "option": option}
		brief["budgetMinor"] = b.MonthlyMinor - 1
		blocked := compare(200)
		if !blocked.BudgetBlocked || blocked.Plan.BudgetDeltaMinor != 1 {
			t.Fatal("one cent short")
		}
		submit["digest"] = blocked.Digest
		c.api.call(t, sa.key, "solutions", submit, 422)
		c.api.call(t, buyer.key, "solutions/trial", nil, 404)
		brief["budgetMinor"] = budget
		c.api.call(t, sa.key, "solutions", submit, 409)
		submit["digest"] = result.Digest
		sheet := c.api.call(t, sa.key, "solutions", submit, 200)
		if !bytes.Equal(sheet, c.api.call(t, buyer.key, "solutions/trial", nil, 200)) {
			t.Fatal("buyer view")
		}
		for _, s := range []string{"poolNano", "targetBps", "costNano", "grossNano", "forecast", "synthetic-window", other.account, sa.account, buyer.account, "sharedProfiles", "assessment"} {
			if bytes.Contains(sheet, []byte(s)) {
				t.Fatal("internal facts in public quote")
			}
		}
		var signed struct{ Fingerprint string }
		if json.Unmarshal(sheet, &signed) != nil || len(signed.Fingerprint) != 64 {
			t.Fatal("missing customer fingerprint")
		}
		action := doc{"fingerprint": signed.Fingerprint}
		c.api.call(t, sa.key, "solutions/trial/accept", action, 403)
		otherStatus := 404
		if level == 1 {
			otherStatus = 409
		}
		c.api.call(t, other.key, "solutions/trial/accept", action, otherStatus)
		for range 2 {
			c.api.call(t, buyer.key, "solutions/trial/accept", action, 200)
		}
		for _, v := range b.Items {
			var ack struct{ Parameters json.RawMessage }
			raw := c.api.call(t, buyer.key, "quotes/trial-"+v.Product+"/confirm", doc{"fingerprint": v.Selected.Fingerprint}, 200)
			var plan struct {
				Revision, Tier            string
				EventsPerDay, Enterprises int
			}
			if json.Unmarshal(raw, &ack) != nil || json.Unmarshal(ack.Parameters, &plan) != nil || plan.Revision != v.Selected.Fingerprint {
				t.Fatal("receipt handoff")
			}
			if v.Product == "tenancy" {
				if plan.Enterprises != min(level+1, 2) {
					t.Fatal("enterprise count")
				}
				c.solution[center] = ack.Parameters
			} else {
				if plan.Tier != expected || plan.EventsPerDay != size {
					t.Fatal("audit handoff")
				}
				c.plans[expected] = placementPlan{plan.Tier, plan.Revision, ack.Parameters, v.Selected.TotalMinor}
			}
		}
		t.Logf("SA tier=%s placement=%s budgetFen=%d priceFen=%d tenantPriceFen=%d auditPriceFen=%d forecastNano=%d tenantNano=%d auditNano=%d grossNano=%d", expected, placement, budget, b.MonthlyMinor, item0.Selected.TotalMinor, item1.Selected.TotalMinor, result.CostNano, f0.TotalNano, f1.TotalNano, result.GrossNano)
	}
	if auditExperiment() == "shared" {
		order(0, first, c.buyer, c.other, "tenancy")
		order(1, second, c.other, c.buyer, "tenancy-pro")
	} else {
		order(2, first, c.buyer, c.other, "tenancy")
	}
}

type tenantHost struct {
	team          serviceTeam
	api           trialAPI
	key, revision string
	count         int
	collect       func() json.RawMessage
}

// Keep each purchased onboarding instance live while measuring the
// corresponding customers' actual activity on the same audit stack.
func exercisePlacement(t *testing.T, ctx context.Context, root, dir string, teams []serviceTeam, auditDB url.URL, c *commercialTrial, paas string, runtime managedProductRuntime) []string {
	var keys []string
	var start func(int)
	start = func(i int) {
		if i == 1 {
			i++
		}
		if i == len(teams) {
			more := exerciseAuditTiers(t, ctx, root, dir, teams[1], auditDB, c, paas, runtime)
			keys = append(keys, more...)
			return
		}
		team := teams[i]
		db := url.URL{Scheme: "postgresql", Host: *team.installation.Endpoint, Path: "/service", RawQuery: "sslmode=disable", User: url.UserPassword("matrix_service", string(team.password))}
		more := hostedTrial(t, ctx, root, t.TempDir(), team, teams[1], db, c, paas, runtime, func() { start(i + 1) })
		keys = append(keys, more...)
	}
	start(0)
	return keys
}

func (c *commercialTrial) verifyPlacement(t *testing.T, h tenantHost, tier string, start time.Time) {
	t.Helper()
	path := "studies/" + h.team.center()
	for _, key := range []string{c.buyer.key, c.other.key, h.team.credential, c.collector.key} {
		c.api.call(t, key, path+"/solution-margin", nil, 403)
	}
	raw := c.api.call(t, c.finance.key, path+"/solution-margin", nil, 200)
	if !bytes.Equal(raw, c.api.call(t, c.finance.key, path+"/solution-margin", nil, 200)) {
		t.Fatal("unstable outcome")
	}
	var r struct {
		From, Until                                                                  time.Time
		MonthlyMinor, MonthlyForecastNano, MonthlyEquivalentNano, MonthSeconds       int64
		RevenueNano, CostNano, GrossNano, ForecastNano, ForecastGrossNano, DeltaNano int64
		GrossBps, ForecastBps, TargetBps                                             int64
		BelowTarget                                                                  bool
	}
	if json.Unmarshal(raw, &r) != nil || r.MonthSeconds <= 0 || !r.From.Equal(start) || !r.Until.Equal(start.Add(steadySeconds*time.Second)) {
		t.Fatal("window drift")
	}
	totals := struct{ Cost, Revenue, Monthly int64 }{}
	for _, entry := range [][2]string{{h.team.center(), "direct"}, {"business-audit", map[bool]string{true: tier, false: "direct"}[auditExperiment() == "shared"]}} {
		var bill struct {
			Portions map[string]struct{ CostNano, RevenueNano, MonthlyMinor int64 }
		}
		if json.Unmarshal(c.api.call(t, c.finance.key, "studies/"+entry[0]+"/margin", nil, 200), &bill) != nil {
			t.Fatal("source bill")
		}
		line, ok := bill.Portions[entry[1]]
		if !ok {
			t.Fatal("missing line")
		}
		totals.Cost += line.CostNano
		totals.Revenue += line.RevenueNano
		totals.Monthly += line.MonthlyMinor
	}
	if r.MonthlyMinor != totals.Monthly || r.RevenueNano != totals.Revenue || r.CostNano != totals.Cost || r.ForecastNano != (r.MonthlyForecastNano*steadySeconds+r.MonthSeconds/2)/r.MonthSeconds || r.MonthlyEquivalentNano != (r.CostNano*r.MonthSeconds+steadySeconds/2)/steadySeconds || r.DeltaNano != r.CostNano-r.ForecastNano || r.GrossNano != r.RevenueNano-r.CostNano || r.ForecastGrossNano != r.RevenueNano-r.ForecastNano || r.TargetBps != 3000 || r.BelowTarget != (r.GrossNano*10 < r.RevenueNano*3) {
		t.Fatal("solution reconciliation")
	}
	t.Logf("COMBINED tier=%s priceFen=%d projectedMonthlyNano=%d observedMonthlyNano=%d revenueNano=%d forecastNano=%d actualNano=%d deltaNano=%d grossNano=%d forecastBPS=%d actualBPS=%d below=%t", tier, r.MonthlyMinor, r.MonthlyForecastNano, r.MonthlyEquivalentNano, r.RevenueNano, r.ForecastNano, r.CostNano, r.DeltaNano, r.GrossNano, r.ForecastBps, r.GrossBps, r.BelowTarget)
}
