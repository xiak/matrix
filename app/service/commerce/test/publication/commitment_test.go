package publication_test

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/xiak/matrix/app/service/commerce/internal/data/postgres"
	"github.com/xiak/matrix/app/service/commerce/internal/domain/cost"
	"github.com/xiak/matrix/app/service/commerce/internal/domain/quote"
	"github.com/xiak/matrix/app/service/commerce/internal/usecase"
)

// Compare two isolated ledgers with one real resource window. Both sides
// must be priced before traffic. The shadow database never produces sales.
func TestNotificationCommitments(t *testing.T) {
	if os.Getenv("MATRIX_PUBLICATION_BIN") == "" || os.Getenv("MATRIX_POOL_COSTS") != "commitment" {
		t.Skip("requires an isolated notification trial")
	}
	ran := false
	for _, channel := range []string{"inbox", "webhook", "email"} {
		if filter := os.Getenv("MATRIX_COST_CHANNEL"); filter != "" && channel != filter {
			continue
		}
		ran = true
		t.Run(channel, func(t *testing.T) { compareCommitments(t, channel) })
	}
	if !ran {
		t.Fatal("unknown commitment channel")
	}
}

func compareCommitments(t *testing.T, channel string) {
	plan := comparisonPlan()
	plan.Pool = &usecase.NotificationPool{
		ID: "messages", Capacity: cost.Capacity{MaxMembers: 2, Limits: map[string]int64{"messages-per-minute": 50000}},
		Reservations: map[string]int64{"audit": 30000, "tenancy": 20000},
		Commitment:   &quote.CapacityPricing{MinimumHourlyMinor: 75, PoolHourlyMinor: 155},
	}
	c, pw, image := trialCenter(t, plan)
	ctx := t.Context()
	_, e := c.admin.Exec(ctx, "CREATE DATABASE usage_only")
	check(t, e)
	shadow := func(db *pgxpool.Pool) *pgxpool.Pool {
		cfg := db.Config()
		cfg.ConnConfig.Database = "usage_only"
		other, e := pgxpool.NewWithConfig(ctx, cfg)
		check(t, e)
		t.Cleanup(other.Close)
		return other
	}
	prior := plan
	pool := *plan.Pool
	pool.Commitment = nil
	prior.Pool = &pool
	old := c.trial.registry(shadow(c.admin), shadow(c.runtime), []string{image}, &prior)
	old.change("dev", "draft", 0, 204)
	old.change("dev", "submit", 0, 204)
	old.change("reviewer", "approve", 0, 204)
	a, b := newSubscriber(c.trial, "audit"), newSubscriber(c.trial, "tenancy")
	g := notificationTrial{center: c, collector: secret(), subscribers: []subscriber{a}}
	move := func(holder, action string) {
		for _, center := range []*center{old, c} {
			center.change(holder, action, 0, 204)
		}
	}
	move("audit", "subscribe")
	g.url = c.meteredRouter(0, image, pw, a.sinks, map[string]doc{"audit": a.route(), "tenancy": b.route()}, g.collector)
	measure := func(id, load string, audit, tenancy int) {
		g.measureCommitment(old, a.sinks, channel, id, load, map[string]int{"audit": audit, "tenancy": tenancy})
	}
	measure("solo-a", "low", 3, 0)
	measure("steady-a", "medium", 1000, 0)
	move("tenancy", "subscribe")
	g.subscribers = []subscriber{a, b}
	g.sourceProbe(channel)
	measure("empty", "low", 0, 0)
	measure("sparse", "low", 3, 2)
	measure("skew", "medium", 1000, 0)
	if channel == "inbox" {
		g.portals(doc{"pool": true, "commitment": true, "accountant": g.identities["accountant"], "finance": g.identities["audit-finance"], "id": "sparse"})
	}
	move("audit", "pause")
	measure("paused", "low", 0, 2)
	move("tenancy", "pause")
	measure("held", "low", 0, 0)
	move("tenancy", "resume")
	move("audit", "resume")
	measure("busy", "peak", 10000, 10000)
	move("audit", "cancel")
	g.subscribers = []subscriber{b}
	g.call(g.url, a.key, "messages", nil, 403)
	measure("solo-b", "low", 0, 2)
	measure("steady-b", "medium", 0, 1000)
	// An existing usage-only installation must retain its signed-off pricing
	// snapshot, its historical bill and its still-open original order.
	g.verifyPriorTerms(old, b)
}

func (g notificationTrial) measureCommitment(old *center, smtp *sandbox, channel, id, load string, counts map[string]int) {
	t := g.t
	profile := load + "-" + channel
	shadow := notificationTrial{center: old, subscribers: g.subscribers}
	var base usecase.DeliveryQuote
	if id != "held" {
		base = shadow.openQuote(id, profile)
	} else {
		old.call(old.endpoint, old.identities["accountant"], quotesPath, usecase.DeliveryOrder{ID: id, Release: old.builds[0].Key(), Profile: profile}, 422)
	}
	var view usecase.Studio
	check(t, json.Unmarshal(g.call(g.endpoint, g.identities["accountant"], "products", nil, 200), &view))
	var preview usecase.BundleOption
	for _, option := range view.Bundles {
		if option.Release == g.builds[0].Key() && option.Profile == profile {
			preview = option
		}
	}
	q := g.openQuote(id, profile)
	var forecast int64
	for _, m := range q.Pool.Members {
		forecast += m.ForecastRevenueNano
	}
	if q.Pool.Commitment == nil || q.Pool.Commitment.PoolHourlyMinor != 155 || q.Pool.ForecastRevenueNano != forecast || preview.Commitment == nil || *preview.Commitment != *q.Pool.Commitment || preview.ForecastRevenueNano != forecast || preview.ReservedMS != q.Forecast.ReservedMS || preview.PriceMinor != q.PriceMinor {
		t.Fatal("incomplete pricing preview")
	}
	if id != "held" && (base.Estimated != q.Estimated || base.PriceMinor != q.PriceMinor) {
		t.Fatal("baseline changed")
	}
	var batch schedule
	for _, v := range schedules {
		if v.name == load {
			batch = v
		}
	}
	// Each SMTP handoff opens a fresh TLS socket through the host bridge.
	// Pace the two test clients within its ephemeral port budget, keeping
	// the actual handoff count, concurrency, pricing and clocks unchanged.
	if channel == "email" {
		switch load {
		case "peak":
			batch.perSecond = 24
		case "medium":
			batch.perSecond = 15
		}
	}
	receiver := func(m subscriber) *sandbox {
		if channel == "email" {
			return smtp
		}
		return m.sinks
	}
	total := 0
	for _, m := range g.subscribers {
		n := counts[m.binding]
		total += n
		expectCount(receiver(m), m.binding, id, channel, n)
		if q.Pool.Members[m.binding].Rate == nil {
			t.Fatal("missing locked rate")
		}
	}
	order := quotesPath + "/" + id + "/receipt"
	if id == "empty" {
		g.openQuote("overlap", profile)
	}
	t.Log("locked", id, profile, total, "target/s per subscriber", batch.perSecond)
	r := usecase.DeliveryReceipt{Before: g.snapshot(), Start: g.reading(channel)}
	start := time.Now()
	done := make(chan error, len(g.subscribers))
	for _, m := range g.subscribers {
		go func() { done <- g.submitCount(g.url, m.key, m.binding, id, channel, batch, start, counts[m.binding]) }()
	}
	for range g.subscribers {
		check(t, <-done)
	}
	for {
		v := g.reading(channel)
		if v.Delivered-r.Start.Delivered == int64(total) && v.Unresolved == 0 {
			break
		}
		if time.Since(start) > drainTimeout(q) {
			t.Fatal("undrained commitment", v.Delivered-r.Start.Delivered, total)
		}
		time.Sleep(300 * time.Millisecond)
	}
	elapsed := time.Since(start)
	g.finishHandoffs(channel)
	r.Drained = g.snapshot()
	if load == "low" {
		time.Sleep(10 * time.Second)
		r.AfterIdle = g.snapshot()
	}
	r.End = g.reading(channel)
	for _, m := range g.subscribers {
		g.verifyCount(receiver(m), m.binding, id, channel, counts[m.binding])
	}
	var original *usecase.DeliveryBill
	if total > 0 {
		bill := shadow.settle(base, r)
		original = &bill
	} else if id != "held" {
		old.call(old.endpoint, old.identities["collector"], order, r, 422)
	}
	bill := g.settle(q, r)
	if original != nil && original.Expense != bill.Expense {
		t.Fatal("pricing changed physical expense")
	}
	if id == "empty" {
		g.call(g.endpoint, g.identities["collector"], quotesPath+"/overlap/receipt", r, 409)
		changed := r
		changed.InterventionMS++
		g.call(g.endpoint, g.identities["collector"], order, changed, 409)
	}
	for binding, v := range bill.Allocations {
		part := v.Charge
		if part == nil || v.Load.Delivered != int64(counts[binding]) || v.Margin.RevenueNano != part.UsageNano+part.CapacityTopUpNano+part.MinimumTopUpNano || v.Margin.RevenueNano != max(part.UsageNano, part.CapacityNano+part.VariableNano, part.MinimumNano) {
			t.Fatal("inconsistent commitment", id, binding, v)
		}
		if original != nil {
			prior := original.Allocations[binding]
			if prior.Margin.RevenueNano != part.UsageNano || prior.Expense != v.Expense || prior.Load != v.Load {
				t.Fatal("paired ledger drift")
			}
		}
		if !q.Pool.Members[binding].Active && (part.UsageNano != 0 || part.MinimumNano != 0 || v.Margin.RevenueNano != part.CapacityNano) {
			t.Fatal("charged suspended usage")
		}
		if id == "empty" && binding == "tenancy" && part.MinimumTopUpNano <= 0 {
			t.Fatal("minimum spend was not applied after capacity credit")
		}
		if id == "sparse" && binding == "audit" && part.CapacityTopUpNano <= 0 {
			t.Fatal("capacity commitment absent for sparse workload")
		}
		if v.Margin.Assessment.BelowTarget {
			t.Error("below target", id, binding, v.Margin)
		}
	}
	t.Logf("RESULT %s", raw(doc{"scenario": id, "channel": channel, "profile": profile, "perSecond": batch.perSecond, "elapsedMs": elapsed.Milliseconds(), "occupancy": q.Pool.Occupancy.Load, "reservations": q.Pool.Members, "priceMinor": q.PriceMinor, "preview": preview, "bill": bill, "before": original}))
}

func (g notificationTrial) verifyPriorTerms(old *center, b subscriber) {
	t, ctx := g.t, g.t.Context()
	prior := notificationTrial{center: old, subscribers: g.subscribers}
	pending := prior.openQuote("original", "low-inbox")
	key := pending.Order.Release
	before := old.call(old.endpoint, old.identities["accountant"], quotesPath+"/sparse", nil, 200)
	var upgraded usecase.Policy
	check(t, json.Unmarshal(raw(old.policy), &upgraded))
	upgraded.Publishing.Delivery[key].Pool.Commitment = g.policy.Publishing.Delivery[key].Pool.Commitment
	owner, e := postgres.New(old.admin, upgraded)
	check(t, e)
	check(t, owner.Provision(ctx))
	runtime, e := postgres.New(old.runtime, upgraded)
	check(t, e)
	svc := usecase.Service{Policy: upgraded, DB: runtime, Now: time.Now}
	accountant, e := upgraded.Authorize("team", "accountant", time.Now())
	check(t, e)
	history, e := svc.Delivery(ctx, accountant, "sparse")
	check(t, e)
	if !bytes.Equal(bytes.TrimSpace(before), raw(history)) {
		t.Fatal("previously settled bill changed on upgrade")
	}
	locked, e := svc.QuoteDelivery(ctx, accountant, pending.Order)
	check(t, e)
	if locked.Quote.Pool.Members[b.binding].Rate != nil || !locked.Quote.Issued.Equal(pending.Issued) {
		t.Fatal("existing quotation repriced")
	}
	r := usecase.DeliveryReceipt{Before: g.snapshot(), Start: g.reading("inbox")}
	g.call(g.url, b.key, "messages", doc{"id": "retained", "kind": kind(b.binding), "channel": "inbox"}, 200)
	g.waitFor(g.url, b.key, "messages/retained", "delivered")
	r.Drained = g.snapshot()
	r.End = g.reading("inbox")
	collector, e := upgraded.Authorize("team", "collector", time.Now())
	check(t, e)
	check(t, svc.SettleDelivery(ctx, collector, "original", r))
	retained, e := svc.Delivery(ctx, accountant, "original")
	check(t, e)
	if retained.Bill == nil || retained.Bill.Allocations[b.binding].Charge != nil || retained.Bill.Margin.RevenueNano != pending.PriceMinor*1000 {
		t.Fatal("existing order settled with new terms")
	}
	t.Log("prior usage-only bill retained and open order settled at its original rate")
}
