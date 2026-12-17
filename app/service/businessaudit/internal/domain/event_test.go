package domain

import (
	"errors"
	"testing"
	"time"
)

func example() Event {
	return Event{ID: "evt-42", OccurredAt: "2026-12-17T01:02:03Z", Actor: "staff-07", Action: "contract.approved", Target: "contract-31", Outcome: "success", Correlation: "approval-8"}
}

func TestReceiptBeforeQuotaAndCollision(t *testing.T) {
	now := time.Date(2026, 12, 17, 1, 2, 4, 0, time.UTC)
	src := Source{Space: "beta", ID: "approvals", Actions: []string{"contract.approved"}}
	limits := Plan{RetentionDays: 30, EventsPerSecond: 50, ConcurrentQueries: 2, MaxExport: 10, Revision: "pilot-v1", EventsPerDay: 2, MaxEventBytes: 1024, MaxPending: 4}
	head := Head{Used: 1}
	e := example()
	first, err := Accept(src, limits, head, nil, e, now)
	if err != nil || first.Sequence != 1 || first.Space != "beta" || first.EventID != e.ID || first.Plan != "pilot-v1" {
		t.Fatalf("first receipt %+v %v", first, err)
	}
	full := Head{Sequence: 1, Previous: first.Digest, Used: 2, Pending: 4}
	replay, err := Accept(src, limits, full, &first, e, now.Add(time.Hour))
	if err != nil || replay != first {
		t.Fatalf("wrong replay %+v %v", replay, err)
	}
	altered := e
	altered.Target = "other"
	if _, err = Accept(src, limits, full, &first, altered, now); !errors.Is(err, Conflict) {
		t.Fatal("collision")
	}
	e.ID = "next"
	if _, err = Accept(src, limits, full, nil, e, now); !errors.Is(err, Exhausted) {
		t.Fatal("daily limit")
	}
	full.Used = 0
	if _, err = Accept(src, limits, full, nil, e, now); !errors.Is(err, Backlog) {
		t.Fatal("pending limit")
	}
	full.Pending = 0
	next, err := Accept(src, limits, full, nil, e, now)
	if err != nil || next.Previous != first.Digest || next.Sequence != 2 || next.Digest == first.Digest {
		t.Fatal("chain")
	}
	src.Space = "gamma"
	if _, err = Accept(src, limits, full, &first, example(), now); !errors.Is(err, Conflict) {
		t.Fatal("receipt crossed enterprise scope")
	}
	other, err := Accept(src, limits, head, nil, example(), now)
	if err != nil || other.Digest == first.Digest {
		t.Fatal("chain missing space identity")
	}
}

func TestInvalidAuditRecords(t *testing.T) {
	src := Source{Space: "beta", ID: "approvals", Actions: []string{"contract.approved"}}
	p := Plan{RetentionDays: 30, EventsPerSecond: 50, ConcurrentQueries: 2, MaxExport: 10, Revision: "v1", EventsPerDay: 1, MaxEventBytes: 1024, MaxPending: 1}
	for _, change := range []func(*Event){
		func(e *Event) { e.ID = "" },
		func(e *Event) { e.Actor = "a\nextraneous" },
		func(e *Event) { e.Target = "a b" },
		func(e *Event) { e.Action = "access.granted" },
		func(e *Event) { e.Outcome = "unspecified" },
		func(e *Event) { e.OccurredAt = "yesterday" },
		func(e *Event) { e.Correlation = "" },
	} {
		e := example()
		change(&e)
		if _, err := Accept(src, p, Head{}, nil, e, time.Now()); err == nil {
			t.Fatal("invalid record accepted")
		}
	}
}

func TestTierCannotChangeItsSearchBoundary(t *testing.T) {
	for _, tier := range []string{"basic", "professional", "enterprise"} {
		p := Plan{Tier: tier, Revision: "tier-1", EventsPerDay: 4, MaxEventBytes: 1024, MaxPending: 4, EventsPerSecond: 1, RetentionDays: 30, ConcurrentQueries: 1}
		if !p.Valid() || p.PermitsSearch(false, false) || !p.PermitsSearch(true, tier != "enterprise") || p.PermitsSearch(true, tier == "enterprise") {
			t.Fatal("isolation mismatch", tier)
		}
		other := p
		other.Revision = "moved"
		other.Tier = "enterprise"
		if tier == "enterprise" {
			other.Tier = "basic"
		}
		s := Subscription{State: "active", Generation: 1, Space: "one", Account: "team", Terms: p}
		if _, err := s.Change(Change{Action: "resize", Terms: &other, Expected: 1, Reference: "resize", Space: s.Space}, time.Now()); err != Denied {
			t.Fatal("in-place migration")
		}
	}
	if (Plan{Tier: "unknown"}).PermitsSearch(true, true) {
		t.Fatal("unknown placement")
	}
}
