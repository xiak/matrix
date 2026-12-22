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
