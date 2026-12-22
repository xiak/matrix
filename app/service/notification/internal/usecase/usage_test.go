package usecase

import (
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
