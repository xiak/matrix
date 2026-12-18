package domain

import (
	"testing"
	"time"
)

func TestInspectIncludesHiddenAndMissingEvidence(t *testing.T) {
	now := time.Now().UTC()
	src := Source{Space: "beta", ID: "app", Actions: []string{"contract.approved"}}
	plan := Plan{RetentionDays: 30, EventsPerSecond: 50, ConcurrentQueries: 2, MaxExport: 10, Revision: "v1", EventsPerDay: 10, MaxPending: 10, MaxEventBytes: 1024}
	var rows []Record
	h := Head{}
	for _, id := range []string{"a", "b", "c"} {
		e := example()
		e.ID = id
		e.Target = id
		r, err := Accept(src, plan, h, nil, e, now)
		if err != nil {
			t.Fatal(err)
		}
		rows = append(rows, Record{Receipt: r, Event: e})
		h.Previous = r.Digest
		h.Sequence++
	}
	anchor := Checkpoint{src.Space, src.ID, 3, h.Previous, now}
	inspect := func(input []Record, a *Checkpoint) (int64, error) { return Inspect(src.Space, src.ID, input, a) }
	if n, err := inspect(rows, nil); err != nil || n != 0 {
		t.Fatal("unwitnessed")
	}
	if n, err := inspect(rows, &anchor); err != nil || n != 3 {
		t.Fatal("signed prefix", err)
	}
	partial := anchor
	partial.Through = 2
	partial.Digest = rows[1].Receipt.Digest
	if n, err := inspect(rows, &partial); err != nil || n != 2 {
		t.Fatal("prefix", err)
	}
	other := anchor
	other.Space = "foreign"
	if _, err := inspect(rows, &other); err != Corrupt {
		t.Fatal("foreign checkpoint")
	}
	for _, input := range [][]Record{nil, rows[1:], rows[:2], {rows[0], rows[2]}, {rows[0], rows[2], rows[1]}, {rows[0], rows[0], rows[2]}} {
		if _, err := inspect(input, &anchor); err != Corrupt {
			t.Fatal("invalid order accepted")
		}
	}
	filter := Filter{Source: src.ID, Target: "c"}
	if !filter.Valid() || !filter.Matches(rows[2]) || filter.Matches(rows[1]) {
		t.Fatal("filter scope")
	}
	rows[0].Event.Actor = "substitution"
	if _, err := inspect(rows, &anchor); err != Corrupt {
		t.Fatal("forged filtered record")
	}
}

func TestRouteFencesStaleOrUnverifiedEvidence(t *testing.T) {
	now := time.Now()
	r := Route{State: "copying", Epoch: 9, Generation: 3, Deadline: now.Add(time.Minute)}
	sub := Subscription{Generation: 3, State: "active"}
	proof := ProjectionReply{Epoch: 9, Count: 12}
	if r.Decide(now, sub, proof, 12) != "committed" || r.Decide(now, sub, proof, 13) != "copying" || r.Decide(now, sub, proof, 11) != "aborted" || r.Decide(r.Deadline, sub, proof, 12) != "aborted" {
		t.Fatal("evidence fence")
	}
	proof.Epoch = 8
	if r.Decide(now, sub, proof, 12) != "copying" {
		t.Fatal("stale decision")
	}
	sub.Generation++
	if r.Decide(now, sub, proof, 12) != "aborted" {
		t.Fatal("subscription changed")
	}
}
