package postgres

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/xiak/matrix/app/service/commerce/internal/domain/cost"
	"github.com/xiak/matrix/app/service/commerce/internal/domain/quote"
	"github.com/xiak/matrix/app/service/commerce/internal/usecase"
)

func TestTrialPersistence(t *testing.T) {
	if os.Getenv("MATRIX_COMMERCE_TEST_ADMIN_DSN") == "" {
		t.Skip("requires an isolated commercial database")
	}
	ctx := t.Context()
	open := func(name string) *pgxpool.Pool {
		pool, err := pgxpool.New(ctx, os.Getenv(name))
		if err != nil {
			t.Fatal("test connection")
		}
		t.Cleanup(pool.Close)
		return pool
	}
	admin := open("MATRIX_COMMERCE_TEST_ADMIN_DSN")
	runtime := open("MATRIX_COMMERCE_TEST_RUNTIME_DSN")
	now := time.Now().UTC()
	price := int64(10)
	o := quote.Offer{Product: "p", Seller: "s", Revision: "v1", Region: "r", Isolation: "dedicated", Terms: "trial", Approval: "a", RateVersion: "p1", Currency: "CNY", From: now.Add(-time.Hour), Until: now.Add(time.Hour),
		Dimensions: []quote.Dimension{{ID: "slots", Unit: "each", PriceMinor: &price}}, Profiles: []quote.Profile{{ID: "plan", Evidence: "e1", Limits: map[string]quote.Limit{"slots": {Min: 1, Max: 2, Step: 1, Preset: 1}}}}}
	b := cost.Book{Period: "2026-01", Currency: "CNY", Version: "b1", Centers: map[string]cost.Center{"one": {Account: "one", Payer: "group"}}, Meters: map[string]cost.Meter{"testing": {Source: "test", Account: "one", Resource: "pg", Product: "p", Environment: "dev", Unit: "byte"}}}
	p := usecase.Policy{Offers: []quote.Offer{o}, Book: b, Grants: []usecase.Grant{{Account: "a", Principal: "u", Until: o.Until, Products: []string{"p"}}}}
	makeDB := func(pool *pgxpool.Pool) Database {
		db, err := New(pool, p)
		if err != nil {
			t.Fatal(err)
		}
		return db
	}
	owner, db := makeDB(admin), makeDB(runtime)
	for range 2 {
		if err := owner.Provision(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Check(ctx); err != nil {
		t.Fatal("runtime", err)
	}
	if owner.Check(ctx) == nil {
		t.Fatal("owner can serve")
	}
	for _, sql := range []string{"DELETE FROM commerce.quotes", "TRUNCATE commerce.meter_facts", "UPDATE commerce.active SET period='2026-02'", "DELETE FROM commerce.solution_offers", "TRUNCATE commerce.solution_acceptances", "DELETE FROM commerce.pool_history", "DELETE FROM commerce.delivery_quotes", "TRUNCATE commerce.delivery_bills"} {
		if _, err := runtime.Exec(ctx, sql); err == nil {
			t.Fatal("mutable history")
		}
	}
	r := quote.Request{Product: "p", Revision: "v1", Currency: "CNY", Region: "r", Isolation: "dedicated", Needs: quote.Values{"slots": 1}, Mode: "recommend"}
	options, err := o.Evaluate(r, now)
	if err != nil {
		t.Fatal(err)
	}
	q, err := o.Issue(quote.Selection{Request: r, ID: "request", Fingerprint: options[0].Fingerprint}, "a", "u", now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Issue(ctx, q); err != nil {
		t.Fatal(err)
	}
	if _, err = db.Lookup(ctx, "other", q.ID); err != usecase.Missing {
		t.Fatal("buyer boundary")
	}
	found, err := db.Lookup(ctx, "a", q.ID)
	if err != nil || found.Trial.Verify(o, "a", q.Result.Fingerprint, now) != nil {
		t.Fatal("snapshot", err)
	}
	timestamps := make(chan time.Time, 4)
	for range 4 {
		go func(ctx context.Context) {
			stamp, err := db.Confirm(ctx, q, "u")
			if err != nil {
				t.Error(err)
			}
			timestamps <- stamp
		}(ctx)
	}
	first := <-timestamps
	for range 3 {
		if next := <-timestamps; next.IsZero() || !next.Equal(first) {
			t.Fatal("duplicate acknowledgement")
		}
	}
	// A collision on the second receipt must roll back the first receipt
	// and the bundle acknowledgement, without replacing the older quote.
	left, right := q, q
	left.ID, right.ID = "bundle-left", "bundle-right"
	plan := quote.Blueprint{Brief: quote.Brief{Needs: r.Needs}, RawBytes: quote.Values{"daily": 1}}
	bundle := usecase.Solution{Buyer: "a", Adviser: "sa/u", Estimate: usecase.Estimate{Digest: "d", Plan: plan},
		Sheet: usecase.Sheet{ID: "bundle", Expires: q.Expires, Plan: plan}, Trials: []quote.Trial{left, q}}
	v, err := db.PublishSolution(ctx, bundle)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.AcceptSolution(ctx, v, "u"); !errors.Is(err, quote.Stale) {
		t.Fatal("accepted duplicate receipt", err)
	}
	if pending, err := db.Solution(ctx, "a", "bundle"); err != nil || pending.Confirmed != nil {
		t.Fatal("a failed purchase became chargeable", err)
	}
	if _, err := db.Lookup(ctx, "a", left.ID); !errors.Is(err, usecase.Missing) {
		t.Fatal("partial quote")
	}
	var count int
	if err := runtime.QueryRow(ctx, "SELECT count(*) FROM commerce.solution_acceptances WHERE buyer=$1 AND id=$2", "a", "bundle").Scan(&count); err != nil || count != 0 {
		t.Fatal("partial acceptance", err)
	}
	bundle.Sheet.ID, bundle.Trials[1] = "corrected", right
	v, err = db.PublishSolution(ctx, bundle)
	if err != nil {
		t.Fatal(err)
	}
	for range 4 {
		go func() {
			stamp, err := db.AcceptSolution(ctx, v, "u")
			if err != nil {
				t.Error(err)
			}
			timestamps <- stamp
		}()
	}
	at := <-timestamps
	for range 3 {
		if next := <-timestamps; next.IsZero() || !next.Equal(at) {
			t.Fatal("duplicate bundle acknowledgement")
		}
	}
	if err := owner.Provision(ctx); err != nil {
		t.Fatal("reapply commerce schema", err)
	}
	accepted, err := db.Solution(ctx, "a", "corrected")
	if err != nil || accepted.Confirmed == nil || !at.Equal(*accepted.Confirmed) || accepted.Estimate.Digest != bundle.Estimate.Digest {
		t.Fatal("lost original approval or forecast", err)
	}
	if _, err := db.Solution(ctx, "other", "corrected"); err != usecase.Missing {
		t.Fatal("another buyer saw an accepted solution")
	}
	for _, line := range v.Trials {
		got, err := db.Lookup(ctx, "a", line.ID)
		if err != nil || got.Confirmed == nil || !got.Confirmed.Equal(at) {
			t.Fatal("inconsistent bundle receipt", err)
		}
	}
	// Two proposals observe the same final seat. Only the winning
	// acceptance and its two receipts may survive the commit.
	candidates := make([]usecase.Solution, 2)
	for i, name := range []string{"one", "two"} {
		copy := bundle
		copy.Sheet.ID = name
		copy.Trials = []quote.Trial{left, right}
		for k := range copy.Trials {
			copy.Trials[k].ID = name + "-" + copy.Trials[k].ID
		}
		candidates[i], err = db.PublishSolution(ctx, copy)
		if err != nil {
			t.Fatal(err)
		}
		candidates[i].Admission = &usecase.PoolSnapshot{ID: "shared", Version: 1, Members: []usecase.PoolMember{{Purchase: usecase.Purchase{ID: name, Buyer: copy.Buyer, Quote: copy.Trials[1].ID}}}}
	}
	outcomes := make(chan error, 2)
	for _, candidate := range candidates {
		go func() { _, err := db.AcceptSolution(ctx, candidate, "u"); outcomes <- err }()
	}
	won, conflicts := 0, 0
	for range 2 {
		switch e := <-outcomes; e {
		case nil:
			won++
		case cost.Conflict:
			conflicts++
		default:
			t.Fatal(e)
		}
	}
	pool, err := db.PoolState(ctx, "shared", 0)
	if err != nil || won != 1 || conflicts != 1 || pool.Version != 1 || len(pool.Members) != 1 {
		t.Fatal("oversubscribed", err)
	}
	for _, candidate := range candidates {
		winner := pool.Members[0].ID == candidate.Sheet.ID
		stored, e := db.Solution(ctx, candidate.Buyer, candidate.Sheet.ID)
		if e != nil || (stored.Confirmed != nil) != winner {
			t.Fatal("partial purchase", e)
		}
		for _, trial := range candidate.Trials {
			record, e := db.Lookup(ctx, candidate.Buyer, trial.ID)
			if winner && (e != nil || record.Confirmed == nil) || !winner && e != usecase.Missing {
				t.Fatal("orphan receipt", e)
			}
		}
	}
	if err = db.ChangePool(ctx, pool, "u"); err != cost.Conflict {
		t.Fatal("stale write", err)
	}
	if err = db.ChangePool(ctx, usecase.PoolSnapshot{ID: "shared", Version: 2}, "u"); err != nil {
		t.Fatal(err)
	}
	// The losing quote targets a different, unchanged pool. A newer
	// primary version must still roll back the whole proposed purchase.
	for _, candidate := range candidates {
		if candidate.Sheet.ID == pool.Members[0].ID {
			continue
		}
		candidate.Admission.ID = "reserve"
		candidate.Admission.Expected = map[string]int64{"shared": 1, "reserve": 0}
		if _, e := db.AcceptSolution(ctx, candidate, "u"); e != cost.Conflict {
			t.Fatal("accepted changed fleet", e)
		}
		if s, e := db.PoolState(ctx, "reserve", 0); e != nil || s.Version != 0 {
			t.Fatal("partial reserve write", e)
		}
		candidate.Admission.Expected["shared"] = 2
		if _, e := db.AcceptSolution(ctx, candidate, "u"); e != nil {
			t.Fatal("fresh multi-pool snapshot", e)
		}
		if s, e := db.PoolState(ctx, "reserve", 0); e != nil || s.Version != 1 || len(s.Members) != 1 || len(s.Expected) > 0 {
			t.Fatal("missing committed reservation", e)
		}
		called := false
		fn := func() error { called = true; return nil }
		if err := db.Fence(ctx, "reserve", 0, fn); err != cost.Conflict || called {
			t.Fatal("stale effect escaped fence", err)
		}
		if err := db.Fence(ctx, "reserve", 1, fn); err != nil || !called {
			t.Fatal("current effect rejected", err)
		}
	}
	t.Run("pair revisions commit together", func(t *testing.T) {
		src, e := db.PoolState(ctx, "reserve", 0)
		if e != nil {
			t.Fatal(e)
		}
		dst, e := db.PoolState(ctx, "shared", 0)
		if e != nil {
			t.Fatal(e)
		}
		src.Version++
		dst.Members, src.Members = src.Members, nil
		if e = db.ChangePair(ctx, src, dst, "u"); e != cost.Conflict {
			t.Fatal("stale destination", e)
		}
		if got, e := db.PoolState(ctx, "reserve", 0); e != nil || len(got.Members) != 1 || got.Version != 1 {
			t.Fatal("partial move", e)
		}
		dst.Version++
		if e = db.ChangePair(ctx, src, dst, "u"); e != nil {
			t.Fatal(e)
		}
		if e = db.ChangePair(ctx, dst, src, "u"); e != cost.Conflict {
			t.Fatal("stale pair replay", e)
		}
		for _, pool := range []usecase.PoolSnapshot{src, dst} {
			got, e := db.PoolState(ctx, pool.ID, 0)
			if e != nil || len(got.Members) != len(pool.Members) || got.Version != pool.Version {
				t.Fatal("lost move", e)
			}
		}
	})
	if err = db.AppendPool(ctx, "shared", 1, b, nil, "u"); err != cost.Conflict {
		t.Fatal("outdated sample")
	}
	if err = owner.Provision(ctx); err != nil {
		t.Fatal(err)
	}
	prior, e := db.PoolState(ctx, "shared", 1)
	if e != nil || len(prior.Members) != 1 || prior.Changed.IsZero() || prior.Members[0].ID != pool.Members[0].ID {
		t.Fatal("historical reservation lost", e)
	}
	f := cost.Fact{Account: "one", Resource: "pg", Source: "test", ID: "obs", Meter: "testing", Unit: "byte", From: time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC), Until: time.Date(2026, 1, 2, 1, 0, 0, 0, time.UTC), Quantity: 32}
	for range 2 {
		if err = db.Append(ctx, b, []cost.Fact{f}, "u"); err != nil {
			t.Fatal(err)
		}
	}
	if facts, _, err := db.Facts(ctx, b); err != nil || len(facts) != 1 || facts[0] != f {
		t.Fatal("lost measurement", err)
	}
	// If the second line conflicts, no part of the new window is visible.
	later := f
	later.ID, later.From, later.Until = "later", f.Until, f.Until.Add(time.Hour)
	collision := f
	collision.Quantity++
	if err := db.Append(ctx, b, []cost.Fact{later, collision}, "u"); !errors.Is(err, cost.Conflict) {
		t.Fatal("conflicting observation", err)
	}
	if facts, _, err := db.Facts(ctx, b); err != nil || len(facts) != 1 || facts[0] != f {
		t.Fatal("partial window survived rollback", err)
	}
	p.Book.Version = "edited"
	if err = makeDB(admin).Provision(ctx); !errors.Is(err, cost.Closed) {
		t.Fatal("retroactive costs", err)
	}
	p.Book.Period = "2026-02"
	if err = makeDB(admin).Provision(ctx); err != nil {
		t.Fatal(err)
	}
	svc := usecase.Service{Policy: p, Now: time.Now, DB: makeDB(runtime)}
	g := usecase.Grant{Account: "one", Center: "one"}
	old, err := svc.Costs(ctx, g, "2026-01")
	if err != nil {
		t.Fatal("historical report", err)
	}
	if v := old.(cost.Team); v.Version != "b1" || len(v.Items) != 1 || v.Items[0].Measurement == nil || v.Items[0].Measurement.Quantity != 32 || v.Items[0].Gap != "missing_rate" {
		t.Fatal("historical rules")
	}
	g.Account = "other"
	if _, err := svc.Costs(ctx, g, "2026-01"); err != usecase.Missing {
		t.Fatal("misattributed historical cost")
	}
	if owner.Provision(ctx) != cost.Closed || db.Check(ctx) == nil || db.Append(ctx, b, []cost.Fact{f}, "u") == nil {
		t.Fatal("reopened period")
	}
	verifyProviderMeter(t, admin, runtime)
}

func verifyProviderMeter(t *testing.T, admin, runtime *pgxpool.Pool) {
	t.Helper()
	ctx := t.Context()
	now := time.Now().UTC().Truncate(time.Microsecond)
	start := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	b := cost.Book{Period: start.Format("2006-01"), Currency: "EUR", Version: "v2", Centers: map[string]cost.Center{"ai": {Account: "team", Payer: "group"}}, Meters: map[string]cost.Meter{}}
	rates := cost.TokenRates{Center: "ai", Model: "model", Provider: "provider", Input: "in", Output: "out"}
	for i, k := range rates.Keys() {
		b.Meters[k] = cost.Meter{Source: cost.TokenSource, Account: "team", Product: "text", Resource: "one", Environment: "lab", Unit: []string{"input-token", "output-token"}[i], Rate: &cost.Rate{Version: "price", Block: 1000000, Minor: 10}}
		b.Assignments = append(b.Assignments, cost.Assignment{Meter: k, From: start, Until: start.AddDate(0, 1, 0), Weights: map[string]int64{"ai": 1}})
	}
	profile := quote.Profile{ID: "model", Evidence: "qualified", Limits: map[string]quote.Limit{}}
	o := quote.Offer{Product: "text", Seller: "team", Revision: "v", RateVersion: "price", PricingVersion: "internal", Region: "eu", Isolation: "account", Terms: "trial", Approval: "ok", Currency: "EUR", From: now.Add(-time.Hour), Until: now.Add(time.Hour)}
	needs := quote.Values{"calls": 2, "inputTokens": 1000, "outputTokens": 50, "maxOutputTokens": 100}
	zero := int64(0)
	for _, name := range []string{"calls", "inputTokens", "outputTokens", "maxOutputTokens"} {
		n := needs[name]
		profile.Limits[name] = quote.Limit{Min: n, Preset: n, Max: n, Step: 1}
		o.Dimensions = append(o.Dimensions, quote.Dimension{ID: name, Unit: "each", PriceMinor: &zero})
	}
	o.Profiles = []quote.Profile{profile}
	buyer := usecase.Grant{Account: "buyer", Principal: "finance", Finance: true, Products: []string{"text"}, Until: o.Until}
	g := usecase.Grant{Account: "team", Principal: "collector", Collect: rates.Keys(), Until: o.Until}
	policy := usecase.Policy{Book: b, Offers: []quote.Offer{o}, Grants: []usecase.Grant{buyer, g}, Pricing: map[string]map[string]quote.Pricing{"text": {"model": {TargetBPS: 3000, BudgetMinor: 1}}}, Tokens: map[string]usecase.TokenStudy{"text": {Product: "text", Buyer: buyer.Account, Quote: "trial", Rates: rates}}}
	owner, err := New(admin, policy)
	if err != nil || owner.Provision(ctx) != nil {
		t.Fatal("provider policy", err)
	}
	db, err := New(runtime, policy)
	if err != nil {
		t.Fatal(err)
	}
	svc := usecase.Service{DB: db, Policy: policy, Now: time.Now}
	req := quote.Request{Product: "text", Revision: "v", Region: "eu", Isolation: "account", Currency: "EUR", Mode: "preset", Profile: "model", Needs: needs}
	options, err := svc.Evaluate(buyer, req)
	if err != nil || len(options) != 1 || *options[0].TotalMinor != 2 {
		t.Fatal("model cost protection", err)
	}
	fp := options[0].Fingerprint
	if _, err = svc.Issue(ctx, buyer, quote.Selection{Request: req, ID: "trial", Fingerprint: fp}); err != nil {
		t.Fatal(err)
	}
	if _, err = svc.Confirm(ctx, buyer, "trial", fp); err != nil {
		t.Fatal(err)
	}
	v := usecase.TokenRequest{Call: "one", Revision: fp, Provider: "provider", Model: "model", Input: 30}
	results := make(chan error, 4)
	for range 4 {
		go func(r usecase.TokenRequest) { _, err := svc.EstimateTokens(ctx, g, "text", r); results <- err }(v)
	}
	wins := 0
	for range 4 {
		if err := <-results; err == nil {
			wins++
		} else if err != cost.Conflict {
			t.Fatal(err)
		}
	}
	if wins != 1 {
		t.Fatal("duplicate dispatch", wins)
	}
	v.Call = "two"
	if _, err := svc.EstimateTokens(ctx, g, "text", v); err != nil {
		t.Fatal(err)
	}
	v.Call = "third"
	if _, err := svc.EstimateTokens(ctx, g, "text", v); err != cost.Conflict {
		t.Fatal("pending not reserved", err)
	}
	u := cost.TokenUsage{Call: "one", Provider: "provider", Model: "model", Receipt: "receipt", Usage: cost.Tokens{Input: 15, Output: 25}, Total: 40}
	wrong := g
	wrong.Principal = "other"
	if err := svc.RecordTokens(ctx, wrong, "text", u); err != usecase.Denied {
		t.Fatal("cross actor")
	}
	for range 2 {
		if err := svc.RecordTokens(ctx, g, "text", u); err != nil {
			t.Fatal(err)
		}
	}
	u.Call = "two"
	if err = svc.RecordTokens(ctx, g, "text", u); err != cost.Conflict {
		t.Fatal("receipt attributed twice", err)
	}
	report, err := svc.TokenMargin(ctx, buyer, "text")
	if err != nil || report.Pricing != nil || report.GrossBPS != nil || len(report.Pending) != 1 || report.Pending[0].EstimatedNano != 8000 {
		t.Fatal("pending was silently priced", report, err)
	}
	if facts, pending, err := db.Facts(ctx, b); err != nil || len(facts) != 2 || pending["ai"] != 1 {
		t.Fatal("non-atomic settlement", err)
	}
	if err := db.Append(ctx, b, []cost.Fact{{Source: cost.TokenSource}}, "bypass"); err != usecase.Denied {
		t.Fatal("direct write", err)
	}
	u.Receipt = "receipt2"
	if err := svc.RecordTokens(ctx, g, "text", u); err != nil {
		t.Fatal(err)
	}
	if facts, pending, err := db.Facts(ctx, b); err != nil || len(facts) != 4 || len(pending) != 0 {
		t.Fatal("settled charges still pending", err)
	}
	report, err = svc.TokenMargin(ctx, buyer, "text")
	if err != nil || len(report.Pending) != 0 || len(report.Calls) != 2 || report.CostNano != 8000 || report.Pricing == nil || report.Pricing.BelowTarget {
		t.Fatal("settlement", report, err)
	}
}
