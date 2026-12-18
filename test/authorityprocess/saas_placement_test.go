package authorityprocess

import (
	"bytes"
	"context"
	"encoding/json"
	"net/url"
	"os"
	"strconv"
	"testing"
	"time"
)

func poolTrial() string { return os.Getenv("MATRIX_POOL_OCCUPANCY") }
func twoSharedBuyers() bool {
	return auditExperiment() == "shared" && (poolTrial() == "" || poolTrial() == "both" || elasticTrial())
}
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
		wanted := []int{3520, 6720, 11220}[level]
		occupied := 24
		if poolTrial() != "" {
			if level == 0 {
				budget, wanted, occupied = 6000, 5763, 8
			}
			if elasticTrial() && level == 0 {
				budget, wanted = 7000, 6442
			}
			if poolTrial() == "professional" {
				occupied = 16
			}
		}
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
			Pool struct {
				Version    int
				Calibrated bool
				Proposed   struct{ Used map[string]int }
			}
			Plan struct {
				MonthlyMinor, BudgetDeltaMinor int
				Items                          []item
			}
			Resources []struct {
				Forecast   struct{ TotalNano, PoolNano, Weight, Capacity, PricingBasisNano, StandbyNano int64 }
				Assessment struct {
					BelowTarget bool
					TargetBps   int
				}
			}
			CostNano, GrossNano int64
			Digest              string
			BudgetBlocked       bool
		}
		compare := func(t *testing.T, want int) proposal {
			t.Helper()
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
			compare(t, 422)
		} else if compare(t, 200).Plan.Items[1].Placement != "shared" {
			t.Fatal("shared required")
		}
		brief["placement"] = "dedicated"
		if d := compare(t, 200); d.Plan.Items[1].Selected.Profile != "enterprise" || d.Plan.Items[1].Placement != "dedicated" || d.BudgetBlocked != (level < 2) {
			t.Fatal("isolation or budget weakened")
		}
		brief["placement"] = "auto"
		result := compare(t, 200)
		b := result.Plan
		item0, item1 := b.Items[0], b.Items[1]
		f0, f1 := result.Resources[0].Forecast, result.Resources[1].Forecast
		if item1.Placement != placement || item1.Selected.Profile != expected || result.BudgetBlocked || b.MonthlyMinor != wanted || b.BudgetDeltaMinor != b.MonthlyMinor-budget || result.CostNano != f0.TotalNano+f1.TotalNano || result.GrossNano != int64(b.MonthlyMinor)*10000000-result.CostNano || result.GrossNano*10 < int64(b.MonthlyMinor)*30000000 {
			t.Fatal("selection or gross margin", expected, b.MonthlyMinor, result.CostNano)
		}
		for _, line := range result.Resources {
			if line.Assessment.BelowTarget || line.Assessment.TargetBps != 3000 || line.Forecast.TotalNano <= 0 {
				t.Fatal("target")
			}
		}
		if level < 2 && (f1.Capacity != int64(occupied) || f1.Weight != int64(size) || f1.PoolNano < f1.TotalNano-f1.StandbyNano || (f1.PoolNano == f1.TotalNano-f1.StandbyNano) != (occupied == size)) || level == 2 && f1.PoolNano != 0 {
			t.Fatal("forecast placement")
		}
		submit := doc{"id": "trial", "brief": brief, "option": option}
		brief["budgetMinor"] = b.MonthlyMinor - 1
		blocked := compare(t, 200)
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
		if level == 1 && twoSharedBuyers() {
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
		if poolTrial() != "" {
			if result.Pool.Proposed.Used["eventsPerDay"] != occupied || result.Pool.Calibrated {
				t.Fatal("reservation")
			}
			var previous string
			var priorCost int64
			c.renewals = append(c.renewals, func(t *testing.T, after bool) {
				t.Helper()
				if poolTrial() == "both" {
					fallback := compare(t, 200)
					if fallback.Plan.Items[1].Placement != "dedicated" || !fallback.BudgetBlocked {
						t.Fatal("full pool was oversold")
					}
					brief["placement"] = "shared"
					compare(t, 422)
					brief["placement"] = "auto"
				}
				brief["renew"] = "trial"
				defer delete(brief, "renew")
				r := compare(t, 200)
				if r.Pool.Calibrated != after || r.Plan.Items[1].Selected.Profile != expected || r.BudgetBlocked || r.GrossNano*10 < int64(r.Plan.MonthlyMinor)*30000000 {
					t.Fatal("renewal comparison", after, r.Pool)
				}
				line := r.Resources[1].Forecast
				if after {
					want := line.TotalNano
					if priorCost > want {
						want = priorCost - (priorCost-want)/2
					}
					if line.PricingBasisNano != want || int64(r.Plan.Items[1].Selected.TotalMinor)*7000000 < want {
						t.Fatal("unguarded lower price", line.PricingBasisNano, want)
					}
				} else {
					priorCost = line.TotalNano
				}
				req := doc{"id": "before", "brief": brief, "option": option, "digest": r.Digest}
				if after {
					c.api.call(t, buyer.key, "solutions/before/accept", doc{"fingerprint": previous}, 409)
					req["id"] = "after"
				}
				raw := c.api.call(t, sa.key, "solutions", req, 200)
				var sheet struct {
					Fingerprint string
					Plan        struct{ MonthlyMinor int }
				}
				if json.Unmarshal(raw, &sheet) != nil || sheet.Plan.MonthlyMinor != r.Plan.MonthlyMinor || len(sheet.Fingerprint) != 64 || bytes.Contains(raw, []byte("calibrat")) || bytes.Contains(raw, []byte("capacity")) {
					t.Fatal("renewal quote")
				}
				previous = sheet.Fingerprint
				c.api.call(t, buyer.key, "solutions/trial/accept", action, 200)
				t.Logf("RENEW tier=%s calibrated=%t version=%d occupied=%d priceFen=%d auditFen=%d estimateNano=%d auditNano=%d pricingBasisNano=%d grossNano=%d", expected, after, r.Pool.Version, r.Pool.Proposed.Used["eventsPerDay"], r.Plan.MonthlyMinor, r.Plan.Items[1].Selected.TotalMinor, r.CostNano, r.Resources[1].Forecast.TotalNano, line.PricingBasisNano, r.GrossNano)
			})
		}
		t.Logf("SA tier=%s placement=%s budgetFen=%d priceFen=%d tenantPriceFen=%d auditPriceFen=%d forecastNano=%d tenantNano=%d auditNano=%d grossNano=%d", expected, placement, budget, b.MonthlyMinor, item0.Selected.TotalMinor, item1.Selected.TotalMinor, result.CostNano, f0.TotalNano, f1.TotalNano, result.GrossNano)
	}
	if poolTrial() != "" && (auditExperiment() != "shared" || (poolTrial() != "basic" && poolTrial() != "professional" && poolTrial() != "both" && !elasticTrial())) {
		t.Fatal("unknown occupancy")
	}
	if auditExperiment() == "shared" {
		if poolTrial() == "professional" {
			order(1, first, c.buyer, c.other, "tenancy")
		} else {
			order(0, first, c.buyer, c.other, "tenancy")
			if twoSharedBuyers() {
				order(1, second, c.other, c.buyer, "tenancy-pro")
			}
		}
		if poolTrial() != "" {
			c.readCapacity(t, false)
			for _, renew := range c.renewals {
				renew(t, false)
			}
		}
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
	for _, entry := range [][2]string{{h.team.center(), "direct"}, {"business-audit", c.shareKey(tier)}} {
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

const poolPath = "studies/business-audit/"

func (c *commercialTrial) shareKey(tier string) string {
	if poolTrial() != "" {
		return c.poolMembers[tier]
	}
	if auditExperiment() == "shared" {
		return tier
	}
	return "direct"
}
func (c *commercialTrial) readCapacity(t *testing.T, calibrated bool) int {
	t.Helper()
	var info struct {
		Version int
		Current struct {
			Members int
			Used    map[string]int
		}
		Capacity     struct{ Limits map[string]int }
		Reservations map[string]string
		Calibrated   bool
	}
	for _, key := range []string{c.collector.key, c.buyer.key, c.other.key} {
		c.api.call(t, key, poolPath+"capacity", nil, 403)
	}
	raw := c.api.call(t, c.finance.key, poolPath+"capacity", nil, 200)
	n := map[string]int{"basic": 8, "professional": 16, "both": 24, "elastic": 24, "reactive": 24, "predictive": 24}[poolTrial()]
	if json.Unmarshal(raw, &info) != nil || info.Capacity.Limits["eventsPerDay"] != 24 || info.Current.Used["eventsPerDay"] != n || info.Current.Members != len(c.plans) || info.Calibrated != calibrated || len(info.Reservations) != len(c.plans) {
		t.Fatal("pool occupancy", info.Version, info.Current.Members, info.Calibrated)
	}
	c.poolMembers = map[string]string{}
	for id, tier := range info.Reservations {
		c.poolMembers[tier] = id
	}
	return info.Version
}

func (c *commercialTrial) learn(t *testing.T, tenants []auditSubscriber, start time.Time, before, after json.RawMessage) {
	t.Helper()
	path := poolPath + "calibrations"
	body := map[string]any{"start": start, "revision": auditRevision(t, tenants), "before": before, "after": after}
	for _, k := range []string{c.buyer.key, c.finance.key} {
		c.api.call(t, k, path, body, 403)
	}
	body["after"] = map[string]any{}
	c.api.call(t, c.collector.key, path, body, 422)
	body["after"] = after
	for range 2 {
		c.api.call(t, c.collector.key, path, body, 204)
	}
	c.api.call(t, c.collector.key, poolPath+"observations", body, 409)
	c.api.call(t, c.finance.key, poolPath+"margin", nil, 422)
	if c.readCapacity(t, true) != len(tenants)+1 {
		t.Fatal("duplicate sample")
	}
	for _, renew := range c.renewals {
		renew(t, true)
	}
	if c.browser != nil {
		c.browser(t, true)
	}
}

func (c *commercialTrial) releasePool(t *testing.T, tenants []auditSubscriber, operator string) {
	t.Helper()
	v := c.readCapacity(t, true)
	old := c.api.call(t, c.finance.key, poolPath+"margin", nil, 200)
	solution := "studies/tenancy/solution-margin"
	original := c.api.call(t, c.finance.key, solution, nil, 200)
	// Accept a real renewal, then release that replacement. The other
	// buyer, the measured bill and the original receipts must not change.
	priorKey := c.shareKey(tenants[0].tier)
	var renewed struct {
		Fingerprint string
		Plan        struct {
			Items []struct{ Selected struct{ Fingerprint string } }
		}
	}
	if json.Unmarshal(c.api.call(t, c.buyer.key, "solutions/after", nil, 200), &renewed) != nil || renewed.Fingerprint == "" || len(renewed.Plan.Items) != 2 {
		t.Fatal("renewal unavailable")
	}
	for range 2 {
		c.api.call(t, c.buyer.key, "solutions/after/accept", map[string]any{"fingerprint": renewed.Fingerprint}, 200)
	}
	next := c.readCapacity(t, true)
	newKey := c.shareKey(tenants[0].tier)
	if next != v+1 || newKey == "" || priorKey == newKey {
		t.Fatal("renewal did not replace exactly one reservation")
	}
	c.api.call(t, c.buyer.key, "quotes/trial-business-audit/confirm", map[string]any{"fingerprint": tenants[0].revision}, 409)
	handoff := map[string]any{"fingerprint": renewed.Plan.Items[1].Selected.Fingerprint}
	c.api.call(t, c.buyer.key, "quotes/after-business-audit/confirm", handoff, 200)
	req := map[string]any{"version": next, "reservation": newKey}
	c.api.call(t, c.buyer.key, poolPath+"releases", req, 403)
	c.api.call(t, c.finance.key, poolPath+"releases", req, 403)
	c.api.call(t, operator, poolPath+"releases", req, 204)
	c.api.call(t, operator, poolPath+"releases", req, 409)
	c.api.call(t, c.buyer.key, "quotes/after-business-audit/confirm", handoff, 409)
	var remaining struct {
		Current    struct{ Members int }
		Calibrated bool
	}
	if json.Unmarshal(c.api.call(t, c.finance.key, poolPath+"capacity", nil, 200), &remaining) != nil || remaining.Current.Members != len(tenants)-1 || remaining.Calibrated {
		t.Fatal("released capacity")
	}
	if !bytes.Equal(old, c.api.call(t, c.finance.key, poolPath+"margin/"+strconv.Itoa(v), nil, 200)) {
		t.Fatal("changed previously billed usage")
	}
	if !bytes.Equal(original, c.api.call(t, c.finance.key, solution+"/"+strconv.Itoa(v), nil, 200)) {
		t.Fatal("changed previously billed solution")
	}
	t.Logf("POOL used=%d max=24 historicalVersion=%d remainingMembers=%d", map[string]int{"basic": 8, "professional": 16, "both": 24}[poolTrial()], v, remaining.Current.Members)
}
