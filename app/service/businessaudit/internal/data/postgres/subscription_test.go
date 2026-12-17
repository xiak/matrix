package postgres

import (
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/xiak/matrix/app/service/businessaudit/internal/domain"
	"github.com/xiak/matrix/app/service/businessaudit/internal/usecase"
)

func TestSubscriptionGuards(t *testing.T) {
	ctx := t.Context()
	plan := domain.Plan{RetentionDays: 7, EventsPerSecond: 2, ConcurrentQueries: 2, MaxExport: 1, Revision: "first", EventsPerDay: 20, MaxEventBytes: 512, MaxPending: 10}
	l, admin := openWorkspace(t, plan)
	now := time.Date(2026, 12, 17, 1, 1, 1, 0, time.UTC)
	clock := func() time.Time { return now }
	intake := usecase.Intake{Store: l, Now: clock, Source: domain.Source{Space: l.Space, ID: "app", Actions: []string{"approved"}}}
	input := domain.Event{ID: "first", Actor: "account", Action: "approved", OccurredAt: now.Format(time.RFC3339), Target: "quote", Outcome: "success", Correlation: "trace"}
	accepted, err := intake.Receive(ctx, input)
	if err != nil {
		t.Fatal(err)
	}
	errs := make(chan error, 8)
	for i := range 8 {
		e := input
		e.ID = fmt.Sprintf("new-%d", i)
		go func() { _, err := intake.Receive(ctx, e); errs <- err }()
	}
	count := 0
	for range 8 {
		e := <-errs
		var limit *usecase.PeakLimit
		if e == nil {
			count++
		} else if !errors.As(e, &limit) || !limit.RetryAt.Equal(now.Add(time.Second)) {
			t.Fatal("retry", e)
		}
	}
	if count != 1 {
		t.Fatal("peak overbooked", count)
	}
	if result, err := intake.Receive(ctx, input); err != nil || result != accepted {
		t.Fatal("retry at limit", err)
	}
	now = now.Add(time.Second)
	if _, err := intake.Receive(ctx, domain.Event{ID: "after", Actor: "account", Action: "approved", OccurredAt: now.Format(time.RFC3339), Target: "quote", Outcome: "success", Correlation: "trace"}); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Pool.Exec(ctx, "UPDATE "+namespace(l.Space)+".workspace SET closed_at=now()"); err == nil {
		t.Fatal("runtime altered admission")
	}
	op := Operator{Admin: admin, Authority: l.Authority}
	closeRequest := domain.Change{Action: "close", Reference: "approval-42", Expected: 1, Space: l.Space}
	if _, err := (Operator{Admin: l.Pool, Authority: l.Authority}).Apply(ctx, closeRequest, clock); err != domain.Denied {
		t.Fatal("runtime closed service", err)
	}
	closed, err := op.Apply(ctx, closeRequest, clock)
	if err != nil || closed.RetainUntil != now.AddDate(0, 0, 7) {
		t.Fatal("wrong agreed retention", err)
	}
	cmd := domain.Change{Action: "purge", Reference: "clear-41", Expected: 1, Space: l.Space}
	if _, err := op.Apply(ctx, cmd, clock); err != domain.Conflict {
		t.Fatal("stale request", err)
	}
	cmd.Expected++
	now = closed.RetainUntil.Add(-time.Nanosecond)
	if _, err := op.Apply(ctx, cmd, clock); err != domain.Denied {
		t.Fatal("early delete", err)
	}
	now = closed.RetainUntil
	if result, err := usecase.ChangeSubscription(ctx, op, cmd, clock, nil); err != nil || result.State != "purged" {
		t.Fatal("approved purge", err)
	}
	if _, err := l.Records(ctx, "app"); err != domain.Denied {
		t.Fatal("accessible after purge", err)
	}
	if err := Provision(ctx, admin, l.Space, closed.Account, plan, l.Authority); err != domain.Conflict {
		t.Fatal("resurrected retired name", err)
	}
	path, err := l.Authority.file(l.Space)
	if err != nil || os.Remove(path) != nil {
		t.Fatal("fixture authority")
	}
	if err := Provision(ctx, admin, l.Space, closed.Account, plan, l.Authority); err != domain.Denied {
		t.Fatal("missing fence allowed reprovision", err)
	}
	if _, err := intake.Receive(ctx, input); err != domain.Denied {
		t.Fatal("missing fence allowed access", err)
	}
}

func TestStaleMountedPolicyAndLostCommit(t *testing.T) {
	ctx := t.Context()
	p := domain.Plan{Revision: "baseline", EventsPerDay: 20, EventsPerSecond: 10, MaxEventBytes: 512, MaxPending: 10, RetentionDays: 7, ConcurrentQueries: 1}
	ledger, admin := openWorkspace(t, p)
	initial, err := ledger.Active(ctx)
	if err != nil {
		t.Fatal(err)
	}
	stale := ledger
	stale.Authority.Directory = t.TempDir()
	if err := stale.Authority.save(initial); err != nil {
		t.Fatal(err)
	}
	op := Operator{Admin: admin, Authority: ledger.Authority}
	p.Revision = "next"
	p.MaxPending = 14
	resize := domain.Change{Space: ledger.Space, Action: "resize", Expected: 1, Reference: "capacity-approved", Terms: &p}
	changed, err := op.Apply(ctx, resize, time.Now)
	if err != nil || changed.Generation != 2 {
		t.Fatal("resize", err)
	}
	if _, err := stale.Active(ctx); err != domain.Denied {
		t.Fatal("read via stale mount", err)
	}
	if _, err := stale.Records(ctx, "client"); err != domain.Denied {
		t.Fatal("snapshot via stale mount", err)
	}
	if _, err := ledger.Pool.Exec(ctx, "UPDATE "+namespace(ledger.Space)+".workspace SET admission_generation=1"); err == nil {
		t.Fatal("runtime reset the generation")
	}
	if _, err := (Operator{Admin: admin, Authority: stale.Authority}).Apply(ctx, domain.Change{Space: ledger.Space, Expected: 1, Reference: "superseded", Action: "pause"}, time.Now); err != domain.Denied {
		t.Fatal("older operator overwrote a newer version", err)
	}
	// Simulate a failed database commit after publication on the separate volume.
	if _, err := admin.Exec(ctx, "UPDATE "+namespace(ledger.Space)+".workspace SET admission_generation=1"); err != nil {
		t.Fatal(err)
	}
	if err := op.Upgrade(ctx, ledger.Space, initial.Account); err != domain.Conflict {
		t.Fatal("upgrade overrode recovery fence", err)
	}
	if _, err := ledger.Active(ctx); err != domain.Denied {
		t.Fatal("stale database accepted")
	}
	recovered, err := op.Apply(ctx, resize, time.Now)
	if err != nil || recovered != changed {
		t.Fatal("recovery failed", err)
	}
	if current, err := ledger.Active(ctx); err != nil || current != changed {
		t.Fatal("fenced after recovery", err)
	}
}

func TestInterruptedMappingCommit(t *testing.T) {
	ctx := t.Context()
	l, admin := openWorkspace(t, domain.Plan{Revision: "initial", EventsPerDay: 10, EventsPerSecond: 1, MaxPending: 10, MaxEventBytes: 256, RetentionDays: 30, ConcurrentQueries: 1})
	s, err := l.Active(ctx)
	if err != nil {
		t.Fatal(err)
	}
	s.Identity = "primary"
	s.Association = "first"
	if err := l.Authority.save(s); err != nil {
		t.Fatal(err)
	}
	m := domain.Mapping{Space: l.Space, Expected: 1, Prior: "primary", Target: "second", Reference: "approved"}
	before := domain.Principal{Issuer: "one", Subject: "owner", Enterprise: l.Space, Binding: "first"}
	after := domain.Principal{Issuer: "two", Subject: "owner", Enterprise: l.Space, Binding: "next"}
	published, err := s.Relink(m, before, after)
	if err != nil || l.Authority.save(published) != nil {
		t.Fatal("publish", err)
	}
	if _, err := l.Active(ctx); err != domain.Denied {
		t.Fatal("admitted before commit", err)
	}
	op := Operator{Admin: admin, Authority: l.Authority}
	changed := m
	changed.Reference = "changed"
	if _, err := op.RecoverMapping(ctx, changed); err != domain.Denied {
		t.Fatal("unapproved repair")
	}
	if _, err := op.RecoverMapping(ctx, m); err != nil {
		t.Fatal(err)
	}
	if final, err := l.Active(ctx); err != nil || final != published {
		t.Fatal("could not resume", err)
	}
}
