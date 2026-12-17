package usecase

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/xiak/matrix/app/service/businessaudit/internal/domain"
)

type reviewFixture struct {
	records   []domain.Record
	trusted   *domain.Checkpoint
	visible   int
	checks    int
	denyAfter int
}

func (f *reviewFixture) Authorize(_ context.Context, token string, action domain.Permission) (domain.Principal, error) {
	f.checks++
	if (f.denyAfter > 0 && f.checks > f.denyAfter) || token == "" {
		return domain.Principal{}, domain.Denied
	}
	return domain.Principal{Issuer: "idp", Enterprise: "beta", Subject: token, Binding: "one"}, nil
}
func (f *reviewFixture) Active(context.Context) (domain.Subscription, error) {
	return domain.Subscription{Terms: domain.Plan{ConcurrentQueries: 2}}, nil
}
func (f *reviewFixture) Records(context.Context, string) ([]domain.Record, error) {
	return f.records, nil
}
func (f *reviewFixture) Visible(_ context.Context, records []domain.Record) (int, error) {
	return min(f.visible, len(records)), nil
}
func (f *reviewFixture) Read(string, string) (*domain.Checkpoint, error) { return f.trusted, nil }

func reviewExample(t *testing.T) (*reviewFixture, Reviewer, Query) {
	t.Helper()
	f := &reviewFixture{visible: 3}
	src := domain.Source{Space: "beta", ID: "app", Actions: []string{"contract.approved"}}
	plan := domain.Plan{RetentionDays: 30, EventsPerSecond: 50, ConcurrentQueries: 2, MaxExport: 10, Revision: "v1", EventsPerDay: 10, MaxPending: 10, MaxEventBytes: 1024}
	var h domain.Head
	for _, id := range []string{"one", "two", "three"} {
		e := domain.Event{ID: id, OccurredAt: "2026-12-17T00:00:00Z", Actor: "staff", Action: "contract.approved", Target: "policy", Outcome: "success", Correlation: "request"}
		r, err := domain.Accept(src, plan, h, nil, e, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		h.Previous = r.Digest
		h.Sequence++
		f.records = append(f.records, domain.Record{Receipt: r, Event: e})
	}
	f.trusted = &domain.Checkpoint{Space: "beta", Source: "app", Through: 3, Digest: h.Previous, Issued: time.Now()}
	r := Reviewer{Slots: new(QuerySlots), Space: "beta", Sources: []string{"app"}, Store: f, Index: f, Identity: f, Witness: f, CursorKey: make([]byte, 32)}
	return f, r, Query{Filter: domain.Filter{Source: "app"}, Limit: 2}
}

func TestBoundSnapshotAndLiveAuthorization(t *testing.T) {
	f, r, q := reviewExample(t)
	ctx := t.Context()
	p, err := r.Search(ctx, "alice", q)
	if err != nil || p.Next == "" || p.Matched != 3 || p.Verified != 3 {
		t.Fatal("first page", err)
	}
	q.Cursor = p.Next
	if _, err := r.Search(ctx, "bob", q); !errors.Is(err, domain.Denied) {
		t.Fatal("cursor not bound to actor", err)
	}
	bad := q
	bad.Filter.Actor = "other"
	if _, err := r.Search(ctx, "alice", bad); err != domain.Denied {
		t.Fatal("query changed")
	}
	last, err := r.Search(ctx, "alice", q)
	if err != nil || last.Next != "" || len(last.Rows) != 1 || last.Rows[0].Event.ID != "three" {
		t.Fatal("cursor", err)
	}
	f.visible = 1
	q.Cursor = ""
	partial, err := r.Search(ctx, "alice", q)
	if err != nil || partial.Visible != 1 || partial.Through != 3 || partial.Matched != 1 || partial.Verified != 3 {
		t.Fatal("lag", err)
	}
	f.denyAfter = f.checks + 1
	if result, err := r.Search(ctx, "alice", q); err != domain.Denied || len(result.Rows) != 0 {
		t.Fatal("revoked while querying")
	}
}

func TestConcurrentReviewBudget(t *testing.T) {
	_, r, q := reviewExample(t)
	r.Slots.running.Store(2)
	if _, err := r.Search(t.Context(), "alice", q); err != QueryBusy {
		t.Fatal("oversubscribed", err)
	}
	r.Slots.running.Add(-1)
	if _, err := r.Search(t.Context(), "alice", q); err != nil {
		t.Fatal("capacity not released", err)
	}
}
