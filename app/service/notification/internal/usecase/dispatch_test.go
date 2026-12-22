package usecase

import (
	"context"
	"errors"
	"testing"
	"time"

	notification "github.com/xiak/matrix/api/notification/v1"
)

type dispatchTrial struct {
	plan              notification.DispatchPlan
	pending, accepted int64
	failure           error
	sealed, drained   bool
	acknowledged      string
	revision          int64
}

func (x *dispatchTrial) Plan(_ context.Context, drained string, revision int64) (notification.DispatchPlan, error) {
	if drained != "" {
		x.acknowledged, x.revision = drained, revision
	}
	return x.plan, nil
}
func (x *dispatchTrial) Backlog(_ context.Context, _ string, seal bool) (int64, int64, error) {
	x.sealed = seal
	return x.pending, x.accepted, x.failure
}
func (x *dispatchTrial) Drained(context.Context, string) (bool, error) { return x.drained, nil }

func TestDispatchReconcilesObservedCapacity(t *testing.T) {
	now := time.Unix(100, 0)
	x := &dispatchTrial{plan: notification.DispatchPlan{Revision: 2, IdleSeconds: 4, Assignments: map[string]notification.Assignment{"audit": {Pool: 1}}}}
	ready := make(chan func(bool), 1)
	ended := make(chan string, 2)
	d := &Dispatcher{Store: x, Source: x, Now: func() time.Time { return now }, RunPool: func(ctx context.Context, ids []string, report func(bool)) {
		ready <- report
		<-ctx.Done()
		ended <- ids[0]
	}}
	step := func(seconds int, want string, healthy bool) {
		t.Helper()
		now = now.Add(time.Duration(seconds) * time.Second)
		d.refresh(t.Context())
		if v := d.Status(); v.Healthy != healthy || v.Pools[1].State != want {
			t.Fatalf("state %s healthy %v got %+v", want, healthy, v)
		}
	}
	t.Cleanup(func() {
		for _, p := range d.pools {
			d.stop(p)
		}
	})
	step(0, "starting", true)
	online := <-ready
	step(15, "starting", true)
	online(true)
	step(0, "ready", true)
	// This batch arrived and drained entirely between samples.
	x.accepted = 5
	step(4, "ready", true)
	x.failure = errors.New("unavailable")
	step(4, "ready", false)
	x.failure = nil
	step(30, "ready", true)
	step(4, "parked", true)
	if <-ended != "audit" {
		t.Fatal("wrong pool retired")
	}
	x.plan.Revision = 1
	step(1, "parked", false)
	x.plan.Revision = 3
	x.pending = 1
	step(0, "starting", true)
	(<-ready)(true)
	step(30, "ready", true)
	x.plan.Assignments["audit"] = notification.Assignment{Pool: 1, Draining: true}
	step(1, "ready", true)
	if !x.sealed || x.acknowledged != "" {
		t.Fatal("drain bypassed pending work")
	}
	x.pending = 0
	step(1, "ready", true)
	if x.acknowledged != "" {
		t.Fatal("released dead letter")
	}
	x.drained = true
	step(1, "ready", true)
	if x.acknowledged != "audit" || x.revision != 3 {
		t.Fatal("missing fenced release")
	}
	x.plan.Revision++
	delete(x.plan.Assignments, "audit")
	d.refresh(t.Context())
	if v := d.Status(); len(v.Pools) != 0 || v.Starts != 2 || v.Stops != 2 {
		t.Fatal(v)
	}
}
