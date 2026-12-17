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
	for _, sql := range []string{"DELETE FROM commerce.quotes", "TRUNCATE commerce.meter_facts", "UPDATE commerce.active SET period='2026-02'"} {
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
	f := cost.Fact{Account: "one", Resource: "pg", Source: "test", ID: "obs", Meter: "testing", Unit: "byte", From: time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC), Until: time.Date(2026, 1, 2, 1, 0, 0, 0, time.UTC), Quantity: 32}
	for range 2 {
		if err = db.Append(ctx, b, []cost.Fact{f}, "u"); err != nil {
			t.Fatal(err)
		}
	}
	if facts, err := db.Facts(ctx, b); err != nil || len(facts) != 1 || facts[0] != f {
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
	if facts, err := db.Facts(ctx, b); err != nil || len(facts) != 1 || facts[0] != f {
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
}
