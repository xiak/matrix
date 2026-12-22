package usecase

import (
	"context"
	"github.com/xiak/matrix/app/service/notification/internal/domain"
	"sync"
	"testing"
)

func TestMeterCountsCommittedDeliveryOnly(t *testing.T) {
	u := NewUsage("team/notify/lab/1.0.0")
	var wg sync.WaitGroup
	for range 100 {
		wg.Go(func() {
			for attempt := range 5 {
				finish := u.begin("audit", "webhook")
				u.Sent("audit", "webhook", 10)
				finish(attempt == 4, true)
			}
		})
	}
	wg.Wait()
	v := u.Read("audit", "webhook")
	if v.Unresolved != 0 || v.Delivered != 100 || v.Attempts != 500 || v.Accepted != 100 || v.SentBytes != 5000 {
		t.Fatal(v)
	}
	if u.Read("audit", "email").Attempts != 0 || u.Read("other", "webhook").SentBytes != 0 {
		t.Fatal("scope leak")
	}
	if v.Instance == "" {
		t.Fatal("no generation for an exclusive interval")
	}
	done := u.begin("other", "email")
	if u.Read("audit", "webhook").Instance != "" {
		t.Fatal("other subscription in progress")
	}
	done(true, true)
	if u.Read("audit", "webhook").Instance == v.Instance {
		t.Fatal("mixed usage charged to a single subscription")
	}
	u.begin("audit", "inbox")(true, true)
	if v := u.Read("audit", "inbox"); v.Accepted != 0 || v.Delivered != 1 {
		t.Fatal(v)
	}
	u.begin("audit", "email")(true, false)
	failed := u.Read("audit", "email")
	if failed.Accepted != 1 || failed.Delivered != 0 || failed.Unresolved != 1 {
		t.Fatal(failed)
	}
	if NewUsage(v.Release).Read("audit", "webhook").Instance == v.Instance {
		t.Fatal("instance reused on restart")
	}
}

func TestPoolSnapshotIsAtomicAndSeparatedFromDedicatedWindows(t *testing.T) {
	u := NewUsage("team/notify/isolated/1.0.0")
	start := u.ReadPool("webhook")
	finish := u.begin("audit", "webhook")
	u.begin("tenancy", "webhook")(false, true)
	u.Sent("tenancy", "webhook", 120)
	in := u.ReadPool("webhook")
	if in.Unresolved != 1 || in.Attempts != 2 || in.Members["tenancy"].SentBytes != 120 {
		t.Fatal(in)
	}
	u.Sent("audit", "webhook", 50)
	finish(true, true)
	end := u.ReadPool("webhook")
	if end.Instance != start.Instance || end.Unresolved != 0 || end.Delivered != 1 || end.Accepted != 1 || end.SentBytes != 170 || end.Members["audit"].SentBytes != 50 {
		t.Fatal(end)
	}
	scoped := u.Read("audit", "webhook")
	if scoped.Members != nil || scoped.Instance == end.Instance || scoped.SentBytes != 50 {
		t.Fatal("meter scopes crossed")
	}
	u.begin("tenancy", "inbox")(true, true)
	if u.ReadPool("webhook").Instance == end.Instance {
		t.Fatal("mixed channels in a single cost window")
	}
}

type flushProbe func()

func (p flushProbe) CloseIdleWebhooks() { p() }
func (p flushProbe) Deliver(context.Context, string, domain.Receipt) error {
	panic("unexpected delivery")
}
func TestFlushRejectsRacingHandoffs(t *testing.T) {
	u := NewUsage("test")
	called := false
	r := Router{Usage: u, Channel: flushProbe(func() { called = true })}
	finish := u.begin("a", "webhook")
	if r.FlushWebhooks() != domain.Conflict || called {
		t.Fatal("flushed unresolved delivery")
	}
	finish(true, true)
	if r.FlushWebhooks() != nil || !called {
		t.Fatal("did not flush drained window")
	}
	for _, ch := range []string{"email", "webhook"} {
		r.Channel = flushProbe(func() { u.begin("a", ch)(true, true) })
		if r.FlushWebhooks() != domain.Conflict {
			t.Fatal("overlap missed", ch)
		}
	}
}
func TestPrivateLinkAccountingStaysWithThePool(t *testing.T) {
	u := NewUsage("team/notify/lab/1.0.0")
	u.RecordTransit("east", 14, 23, 0)
	a := u.ReadPool("webhook")
	u.RecordTransit("east", 34, 17, 8)
	if a.Transit == nil || a.Transit.Received != 23 || a.Transit.Sent != 14 || a.Transit.Returned != 0 {
		t.Fatal("rewrote a prior network reading")
	}
	b := u.ReadPool("webhook")
	if b.Transit.Site != "east" || b.Transit.Sent != 48 || b.Transit.Received != 40 || b.Transit.Returned != 8 || b.SentBytes != 0 || a.Instance != b.Instance {
		t.Fatal("wrong direction or duplicate egress")
	}
	if u.Read("audit", "webhook").Transit != nil {
		t.Fatal("link topology exposed")
	}
}
