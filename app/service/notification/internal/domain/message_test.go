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
