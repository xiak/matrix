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

func TestAutomaticSiteDecisionsRequireCoveredAndFreshProofs(t *testing.T) {
	now := time.Now()
	p := RecoveryPolicy{SilenceSeconds: 10, StabilitySeconds: 25}
	state := Recovery{Term: 1, Through: 42}
	var sites [2]Observation
	since := now.Add(-time.Minute)
	sites[1] = Observation{At: now, Term: 1, Through: 41, Consecutive: 1}
	if p.Switch(state, sites, since, now) {
		t.Fatal("gap")
	}
	sites[1].Through = 42
	if !p.Switch(state, sites, since, now) {
		t.Fatal("no takeover despite verified standby")
	}
	sites[0] = Observation{At: now.Add(-9 * time.Second), Term: 1}
	if p.Switch(state, sites, since, now) {
		t.Fatal("isolated late reply promoted standby")
	}
	sites[0] = Observation{}
	if p.Switch(state, sites, since, now.Add(11*time.Second)) {
		t.Fatal("expired standby proof")
	}
	state.Term = 2
	sites[1] = Observation{At: now, Term: 2, Through: 44, Consecutive: 6}
	sites[0] = Observation{At: now, Term: 1, Through: 44, Consecutive: 2}
	if p.Switch(state, sites, since, now) {
		t.Fatal("earlier term recovered")
	}
	sites[0].Term = 2
	sites[0].Consecutive = 1
	if p.Switch(state, sites, since, now) {
		t.Fatal("unstable return")
	}
	sites[0].Consecutive = 2
	if p.Switch(state, sites, now.Add(-20*time.Second), now) {
		t.Fatal("dwell time skipped")
	}
	if !p.Switch(state, sites, since, now) {
		t.Fatal("stable preferred site never restored")
	}
	sites[0].At = now.Add(3 * time.Second)
	if p.Switch(state, sites, since, now) {
		t.Fatal("future proof")
	}
}

func TestConditionalSegmentExtendsPastPilotWithoutBypassingEntitlements(t *testing.T) {
	src := Source{Space: "shop", ID: "stream", Actions: []string{"contract.approved"}}
	p := Plan{Tier: "professional", RetentionDays: 30, EventsPerSecond: 1000, ConcurrentQueries: 1, Revision: "stream", EventsPerDay: 10000, MaxEventBytes: 1024, MaxPending: 256, Segmented: true}
	prev := sum([]byte("retained"))
	h := Head{Sequence: 4096, Previous: prev}
	at := time.Now().UTC().Truncate(time.Microsecond)
	e := example()
	r, err := Accept(src, p, h, nil, e, at)
	if err != nil || r.Sequence != 4097 {
		t.Fatal("segment split", err)
	}
	b := Segment{Through: h.Sequence, Previous: prev, Digest: r.Digest, Events: []Event{e}, At: at}
	rows, err := b.Replay(src, p, h)
	if err != nil || len(rows) != 1 || rows[0].Receipt != r {
		t.Fatal("changed receipt", err)
	}
	if !b.ConfirmedBy(Recovery{Through: r.Sequence, Digest: r.Digest}) ||
		b.ConfirmedBy(Recovery{Through: r.Sequence, Digest: prev}) ||
		b.ConfirmedBy(Recovery{Through: h.Sequence, Digest: r.Digest}) ||
		b.ConfirmedBy(Recovery{Through: r.Sequence + 1, Digest: r.Digest}) ||
		(Segment{}).ConfirmedBy(Recovery{}) {
		t.Fatal("only the exact verified segment end can confirm its receipts")
	}
	h.Include(r)
	if rows, e := b.Replay(src, p, h); e != nil || len(rows) > 0 {
		t.Fatal("lost conditional race")
	}
	h.Sequence--
	h.Previous = prev
	b.Events[0].Target = "other"
	if _, e := b.Replay(src, p, h); e != Corrupt {
		t.Fatal("divergent segment")
	}
	b.Events = make([]Event, SegmentLimit+1)
	if _, e := b.Replay(src, p, h); e != Corrupt {
		t.Fatal("unbounded segment")
	}
	h.Used = p.EventsPerDay
	if _, e := Accept(src, p, h, nil, e, at); e != Exhausted {
		t.Fatal("daily allowance ignored")
	}
	h.Used = 0
	p.Segmented = false
	p.EventsPerDay = 4096
	if _, e := Accept(src, p, h, nil, e, at); e != Backlog {
		t.Fatal("legacy reader exceeded its inspection budget")
	}
}

func TestSegmentWindowIsExplicitAndFitsPendingAllowance(t *testing.T) {
	p := Plan{RetentionDays: 30, EventsPerSecond: 10, ConcurrentQueries: 1, Revision: "r", EventsPerDay: 4000, MaxEventBytes: 1024, MaxPending: 1024, Tier: "professional"}
	if !p.Valid() {
		t.Fatal("legacy plan")
	}
	p.EventsPerSegment = 1024
	if p.Valid() {
		t.Fatal("not segmented")
	}
	p.Segmented = true
	for _, n := range []int{0, 256, 512, 1024} {
		p.EventsPerSegment = n
		if !p.Valid() {
			t.Fatal("window", n)
		}
	}
	for _, c := range []struct{ segment, pending, window int }{{0, 4096, 256}, {512, 600, 600}, {384, 1024, 768}, {512, 4096, 1024}, {1024, 4096, 1024}} {
		p.EventsPerSegment, p.MaxPending = c.segment, int64(c.pending)
		if !p.Valid() || p.AdmissionWindow() != c.window {
			t.Fatal("intake crossed a quota or projection boundary", c)
		}
	}
	for _, n := range []int{-1, 1, 255, 1025} {
		p.EventsPerSegment = n
		if p.Valid() {
			t.Fatal("unbounded", n)
		}
	}
	p.EventsPerSegment = 1024
	p.MaxPending = 512
	if p.Valid() {
		t.Fatal("cannot back full window")
	}
}
