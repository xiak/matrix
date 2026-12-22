package domain

import (
	"testing"
	"time"
)

func TestTemplateAndReplay(t *testing.T) {
	now := time.Now().UTC()
	m := Message{"ref", "tenant.invitation", "webhook"}
	for _, bad := range []Message{{"a:b", m.Kind, m.Channel}, {m.ID, "unknown", m.Channel}, {m.ID, m.Kind, "http://target"}} {
		if _, err := bad.Accept(now); err != Invalid {
			t.Fatal("unsafe message")
		}
	}
	r, err := m.Accept(now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = r.Replay(); err != Conflict {
		t.Fatal("early replay")
	}
	for i, want := range []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 0} {
		var delay time.Duration
		r, delay, err = r.Finish(now, false)
		if err != nil || delay != want || r.Attempts != i+1 {
			t.Fatalf("retry %d", i)
		}
	}
	if r.State != "dead" {
		t.Fatal("unbounded retry")
	}
	r, err = r.Replay()
	if err != nil {
		t.Fatal(err)
	}
	r, _, err = r.Finish(now, true)
	if err != nil || r.Message != m || r.State != "delivered" || r.Replays != 1 || r.Attempts != 5 || !r.Accepted.Equal(now) {
		t.Fatal(r)
	}
	if _, _, err = r.Finish(now, true); err != Conflict {
		t.Fatal("duplicate delivery")
	}
	if _, err = r.Replay(); err != Conflict {
		t.Fatal("replaying success")
	}
}

func TestBurstForecastRequiresFreshRecurrence(t *testing.T) {
	now := time.Unix(17000, 0)
	const lead = 2 * time.Second
	var h BurstHistory
	var accepted int64
	add := func(n int64) {
		now = now.Add(time.Second)
		accepted += n
		h = h.Observe(now, accepted, 12, 3*time.Second, lead)
	}
	add(10000)
	if short := h.Observe(now.Add(time.Millisecond), accepted+1, 12, 3*time.Second, lead); short != h {
		t.Fatal("short wake created a false peak")
	}
	if h.Busy(now, 3*time.Second) {
		t.Fatal("old receipts counted as demand")
	}
	for i := range 3 {
		add(20)
		if i < 2 && !h.Next.IsZero() {
			t.Fatal("premature forecast")
		}
		for range 9 {
			add(1)
		}
	}
	if !h.Preheat(now, lead) || h.Busy(now, 3*time.Second) {
		t.Fatal("expected preheat during quiet interval", h)
	}
	for _, bad := range []BurstHistory{h.Observe(now.Add(4*time.Second), accepted, 12, 3*time.Second, lead), h.Observe(now.Add(time.Second), 0, 12, 3*time.Second, lead), h.Observe(now.Add(-time.Second), accepted, 12, 3*time.Second, lead)} {
		if !bad.Next.IsZero() {
			t.Fatal("retained stale prediction")
		}
	}
	for range 5 {
		add(0)
	}
	if !h.Next.IsZero() {
		t.Fatal("missed burst kept connection awake")
	}
	for i := range 3 {
		add(30)
		for j := 0; j < 9+i*4; j++ {
			add(0)
		}
	}
	if !h.Next.IsZero() {
		t.Fatal("unstable cadence was predicted")
	}
}

func TestBurstPlacementCannotBorrowReservedSlots(t *testing.T) {
	homes := map[string]int{"audit": 1, "tenancy": 1, "x": 2, "y": 2}
	busy := map[string]bool{"tenancy": true, "y": true}
	order := []string{"audit", "tenancy", "x", "y"}
	p := SplitBursts(order, homes, busy, 3, 4)
	if p["tenancy"] != 4 || p["y"] != 2 || p["audit"] != 1 || p["x"] != 2 {
		t.Fatal("overbooked spillover", p)
	}
	for id, n := range SplitBursts(order, homes, busy, 3, 3) {
		if homes[id] != n {
			t.Fatal("displaced reservation", id)
		}
	}
}

func TestContinuousQuietWindow(t *testing.T) {
	at := time.Unix(100, 0)
	wait := 5 * time.Second
	w := DispatchWindow{}.Observe(at, wait, 0)
	if w.Observe(at.Add(wait-1), wait, 0).Parked || !w.Observe(at.Add(wait), wait, 0).Parked {
		t.Fatal("wrong threshold")
	}
	if w.Observe(at.Add(wait), wait, 1).Parked {
		t.Fatal("parked a retry")
	}
	for _, v := range []DispatchWindow{w.Observe(at.Add(wait), wait, -1), w.Observe(at.Add(wait), wait, 2), w.Observe(at.Add(-time.Second), wait, 0)} {
		if v.Parked || v.QuietSince == at {
			t.Fatal("used discontinuous history", v)
		}
	}
	w = w.Observe(at.Add(wait), wait, 0)
	if !w.Observe(at, wait, 0).Parked || w.Observe(at, wait, 1).Parked {
		t.Fatal("unexpected wake or stranded work")
	}
}

func TestRecoveryOwnershipFencesLateVotesAndOldWriters(t *testing.T) {
	state := Ownership{Owner: 1, Epoch: 1, Pulse: 10}
	late := Election{Site: 2, Epoch: 1, LastPulse: 10}
	state, e := state.Apply(Election{Site: 1, Epoch: 1}, 11)
	if e != nil {
		t.Fatal(e)
	}
	for _, v := range []Election{late, {Site: 3, Epoch: 1, LastPulse: 11}, {Site: 2, Epoch: 1, Return: true}} {
		if next, e := state.Apply(v, 12); e != Conflict || next != state {
			t.Fatalf("invalid takeover %+v", v)
		}
	}
	away, e := state.Apply(Election{Site: 2, Epoch: 1, LastPulse: 11}, 13)
	if e != nil || away.Allows(1, 1) || !away.Allows(2, 13) {
		t.Fatal("takeover did not fence previous owner")
	}
	draining, e := away.Apply(Election{Site: 1, Epoch: 13, Return: true}, 16)
	if e != nil || draining.Owner != 2 || draining.Drain != 16 {
		t.Fatal("cutover before drain")
	}
	expired := draining
	for i := uint64(17); i <= 48; i++ {
		expired, e = expired.Apply(Election{Site: 2, Epoch: 13}, i)
		if e != nil {
			t.Fatal(e)
		}
	}
	if expired.Drain != 0 || expired.Owner != 2 {
		t.Fatal("abandoned return did not resume dispatch")
	}
	if _, e = expired.Apply(Election{Site: 1, Epoch: 13, Return: true, Drain: 16}, 49); e != Conflict {
		t.Fatal("stale drain approved")
	}
	if _, e := draining.Apply(Election{Site: 1, Epoch: 13, Return: true, Drain: 16}, 17); e != Conflict {
		t.Fatal("no serving-site acknowledgement")
	}
	if _, e := draining.Apply(Election{Site: 2, Epoch: 13, Drain: 15}, 17); e != Conflict {
		t.Fatal("late release")
	}
	drained, e := draining.Apply(Election{Site: 2, Epoch: 13, Drain: 16}, 17)
	if e != nil || !drained.Released {
		t.Fatal("missing release")
	}
	back, e := drained.Apply(Election{Site: 1, Epoch: 13, Return: true, Drain: 16}, 18)
	if e != nil || back.Allows(1, 1) || back.Allows(2, 13) || !back.Allows(1, 18) {
		t.Fatal("previous generation usable after return")
	}
	for _, v := range []Election{{Site: 1, Epoch: 13, Return: true}, {Site: 2, Epoch: 18, LastPulse: 11}} {
		if next, e := back.Apply(v, 19); e != Conflict || next != back {
			t.Fatal("replayed operation changed ownership")
		}
	}
}
