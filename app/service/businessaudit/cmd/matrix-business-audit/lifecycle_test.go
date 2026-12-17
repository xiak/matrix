package main

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/xiak/matrix/app/service/businessaudit/internal/data/elk"
	"github.com/xiak/matrix/app/service/businessaudit/internal/data/postgres"
	"github.com/xiak/matrix/app/service/businessaudit/internal/domain"
	"github.com/xiak/matrix/app/service/businessaudit/internal/usecase"
)

// Take an actual same-cluster copy with its grants and pre-close evidence.
// The policy volume must stay outside the evidence backup.
func (p *products) snapshot(t *testing.T, tn *tenantFixture) (postgres.Ledger, *pgxpool.Pool) {
	t.Helper()
	connect := func(pool *pgxpool.Pool, name string) *pgxpool.Pool {
		cfg := pool.Config()
		cfg.ConnConfig.Database = name
		copy, err := pgxpool.NewWithConfig(t.Context(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(copy.Close)
		return copy
	}
	ops := connect(p.admin, "postgres")
	p.admin.Reset()
	tn.ledger.Pool.Reset()
	if _, err := ops.Exec(t.Context(), "CREATE DATABASE audit_snapshot TEMPLATE service"); err != nil {
		t.Fatal(err)
	}
	restored := tn.ledger
	restored.Pool = connect(tn.ledger.Pool, "audit_snapshot")
	return restored, connect(p.admin, "audit_snapshot")
}

func TestManagedLifecycle(t *testing.T) {
	p := provisionProducts(t)
	ctx := t.Context()
	app := customer(t)
	a := p.tenant(t, "beta", app.binding("beta").ID())
	user := app.issue(a.id, "reader")
	rev, proof, key := a.reviewer(t, app.binding(a.id))
	defer clear(key)
	q := usecase.Query{Limit: 20, Filter: domain.Filter{Source: "approval"}}
	first := a.receive(t, 42)
	a.drain(t, 1)
	storage := func() int64 {
		var size int64
		if err := p.admin.QueryRow(ctx, `SELECT coalesce(sum(pg_total_relation_size(c.oid)),0) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE left(nspname,6)='audit_' AND c.relkind='r'`).Scan(&size); err != nil {
			t.Fatal(err)
		}
		return size
	}
	before := storage()
	status, err := a.ledger.Active(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	op := postgres.Operator{Admin: p.admin, Authority: a.ledger.Authority}
	now := time.Now().UTC()
	step := func(action string, plan *domain.Plan, want error) domain.Change {
		t.Helper()
		cmd := domain.Change{Reference: fixtureKey(), Space: a.id, Action: action, Expected: status.Generation, Terms: plan}
		changed, err := usecase.ChangeSubscription(ctx, op, cmd, func() time.Time { return now }, nil)
		if !errors.Is(err, want) {
			t.Fatalf("%s: %v, want %v", action, err, want)
		}
		if err == nil {
			status = changed
		}
		return cmd
	}
	next := status.Terms
	next.Revision = "pilot-v2"
	next.MaxPending = 32
	next.EventsPerSecond = 17
	next.RetentionDays = 45
	step("resize", &next, nil)
	start := time.Now()
	var wg sync.WaitGroup
	for n := range 16 {
		wg.Go(func() {
			e := first.Event
			e.ID = fmt.Sprintf("extra-%02d", n)
			if r, err := a.intake.Receive(ctx, e); err != nil || r.Plan != "pilot-v2" {
				t.Errorf("peak intake %v", err)
			}
		})
	}
	wg.Wait()
	elapsed := time.Since(start)
	retry, err := a.intake.Receive(ctx, first.Event)
	if err != nil || retry != first.Receipt {
		t.Fatal("changed historical terms", err)
	}
	bad := next
	bad.Revision = "incompatible"
	bad.MaxPending = 1
	step("resize", &bad, domain.Backlog)
	bad.MaxPending = 32
	bad.RetentionDays = 30
	step("resize", &bad, domain.Denied)
	usage, err := a.intake.Usage(ctx)
	if err != nil || usage.Plan != next || usage.Accepted != 17 {
		t.Fatal("failed resize changed subscription", err)
	}
	t.Logf("16 concurrent submissions in %s, canonical bytes=%d/17, postgres bytes=%d -> %d", elapsed, usage.Bytes, before, storage())
	start = time.Now()
	a.drain(t, 17)
	a.native(t, "POST", "/"+a.cfg.Index+"/_refresh", a.admin, nil, 200)
	stats := a.native(t, "GET", "/"+a.cfg.Index+"/_stats/store?filter_path=_all.primaries.store.size_in_bytes", a.admin, nil, 200)
	t.Logf("16 pending confirmed in %s, index %s", time.Since(start), stats)
	records, err := a.ledger.Records(ctx, q.Filter.Source)
	if err != nil || proof.Seal(a.id, q.Filter.Source, records, key) != nil {
		t.Fatal("checkpoint")
	}
	start = time.Now()
	for range 2 {
		wg.Go(func() {
			page, err := rev.Search(ctx, user, q)
			if err != nil || page.Verified != 17 || page.Visible != 17 {
				t.Errorf("search %d %v", page.Visible, err)
			}
		})
	}
	wg.Wait()
	t.Logf("two concurrent complete signed queries in %s", time.Since(start))
	restored, standby := p.snapshot(t, a)
	if rows, err := restored.Records(ctx, "approval"); err != nil || len(rows) != 17 {
		t.Fatal("snapshot not readable", err)
	}
	step("pause", nil, nil)
	if _, err := rev.Search(ctx, user, q); err != domain.Denied {
		t.Fatal("paused read", err)
	}
	step("resume", nil, nil)
	if page, err := rev.Search(ctx, user, q); err != nil || page.Visible != 17 {
		t.Fatal("resumed", err)
	}
	step("freeze", nil, nil)
	closeRequest := step("close", nil, nil)
	if s, err := op.Apply(ctx, closeRequest, time.Now); err != nil || s != status {
		t.Fatal("close replay", err)
	}
	if _, err := rev.Search(ctx, user, q); err != domain.Denied {
		t.Fatal("read after close", err)
	}
	if _, err := a.intake.Receive(ctx, first.Event); err != domain.Denied {
		t.Fatal("write after close", err)
	}
	if _, err := a.delivery.Advance(ctx); err != domain.Denied {
		t.Fatal("delivery after close", err)
	}
	if _, err := restored.Records(ctx, "approval"); err != domain.Denied {
		t.Fatal("restored prior access", err)
	}
	now = status.RetainUntil.Add(time.Hour)
	step("purge", nil, domain.Denied)
	anchor, err := proof.Read(a.id, "approval")
	if err != nil {
		t.Fatal(err)
	}
	if verified, err := domain.Inspect(a.id, "approval", records, anchor); err != nil || verified != 17 {
		t.Fatal("frozen evidence", err)
	}
	step("unfreeze", nil, nil)
	step("resume", nil, domain.Denied)
	if err := p.runtime.Stop(ctx, a.runtime); err != nil {
		t.Fatal(err)
	}
	remove := elk.Access{Username: "delete-beta", Password: fixtureKey()}
	a.native(t, "PUT", "/_security/role/"+remove.Username, a.admin, map[string]any{"indices": []any{map[string]any{"names": []string{a.cfg.Index}, "privileges": []string{"delete_index", "view_index_metadata"}}}}, 200)
	a.native(t, "PUT", "/_security/user/"+remove.Username, a.admin, map[string]any{"roles": []string{remove.Username}, "password": remove.Password}, 200)
	a.native(t, "GET", "/"+a.cfg.Index+"/_search", remove, nil, 403)
	erase := func(ctx context.Context, index string) error { return a.projection.Erase(ctx, index, remove) }
	if err := erase(ctx, "other"); err != domain.Denied {
		t.Fatal("erased another target")
	}
	purge := step("purge", nil, domain.Denied) // No eraser. The durable intent must be resumable.
	for _, db := range []*pgxpool.Pool{p.admin, standby} {
		op.Admin = db
		result, err := usecase.ChangeSubscription(ctx, op, purge, func() time.Time { return now }, erase)
		if err != nil || result.State != "purged" {
			t.Fatal("purge", err, result.State)
		}
		var table string
		if err := db.QueryRow(ctx, `SELECT quote_ident(schemaname)||'.evidence' FROM pg_tables WHERE left(schemaname,6)='audit_' AND tablename='evidence'`).Scan(&table); err != nil {
			t.Fatal(err)
		}
		var n int
		if err := db.QueryRow(ctx, "SELECT count(*) FROM "+table).Scan(&n); err != nil || n != 0 {
			t.Fatal("retained rows", n, err)
		}
	}
	a.native(t, "HEAD", "/"+a.cfg.Index, a.admin, nil, 404)
	if _, err := restored.Records(ctx, "approval"); err != domain.Denied {
		t.Fatal("recovered after deletion")
	}
	t.Log("stop, legal hold, separate deletion authority, lost response and recovery of pre-close copy verified")
}

func TestApprovedTerms(t *testing.T) {
	p := domain.Plan{Revision: "pilot", MaxPending: 10, EventsPerSecond: 4, EventsPerDay: 40, RetentionDays: 30, MaxExport: 10, ConcurrentQueries: 2, MaxEventBytes: 512}
	approved := p
	approved.Revision = "v2"
	approved.EventsPerDay = 80
	w := workspace{Plan: p, Approved: []domain.Plan{approved}}
	if !w.permits(p) || !w.permits(approved) {
		t.Fatal("missing approved option")
	}
	changed := approved
	changed.MaxExport++
	if w.permits(changed) {
		t.Fatal("unverified combination")
	}
	w.Approved = append(w.Approved, changed)
	if w.permits(approved) {
		t.Fatal("ambiguous revision")
	}
}
