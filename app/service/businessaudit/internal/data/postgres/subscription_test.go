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
