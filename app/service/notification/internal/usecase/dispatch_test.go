package usecase

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	notification "github.com/xiak/matrix/api/notification/v1"
	"github.com/xiak/matrix/app/service/notification/internal/domain"
)

type dispatchTrial struct {
	reclaimErr        error
	plan              notification.DispatchPlan
	pending, accepted int64
	failure           error
	sealed, drained   bool
	acknowledged      string
	revision          int64
}

func (x *dispatchTrial) RequeueUnclaimed(context.Context, string) error { return x.reclaimErr }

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
	b := &testBroker{offline: true}
	d := &Dispatcher{Store: x, Source: x, Now: func() time.Time { return now }, Connect: b.connect}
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

	step(15, "starting", true)
	b.offline = false
	step(0, "ready", true)
	// This batch arrived and drained entirely between samples.
	x.accepted = 5
	step(4, "ready", true)
	x.failure = errors.New("unavailable")
	step(4, "ready", false)
	x.failure = nil
	step(30, "ready", true)
	step(4, "parked", true)
	if b.active["audit"] != 0 {
		t.Fatal("wrong pool retired")
	}
	x.plan.Revision = 1
	step(1, "parked", false)
	x.plan.Revision = 3
	x.pending = 1
	step(0, "ready", true)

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

// The broker records concurrent ownership, including the instant of the
// switch. A prepared member cannot dispatch until the previous owner stops.
type testBroker struct {
	offline, failActivation, failPrepare bool
	opened                               int
	active                               map[string]int
	onPrepare                            func()
}
type testConnection struct {
	*testBroker
	id     int
	closed bool
}
type testConsumer struct {
	link    *testConnection
	id      string
	done    chan struct{}
	serving bool
}

func (b *testBroker) connect(context.Context) (DispatchConnection, error) {
	if b.offline {
		return nil, errors.New("offline")
	}
	if b.active == nil {
		b.active = map[string]int{}
	}
	b.opened++
	return &testConnection{testBroker: b, id: b.opened}, nil
}
func (c *testConnection) Close()         { c.closed = true }
func (c *testConnection) IsClosed() bool { return c.closed }
func (c *testConnection) Prepare(_ context.Context, id string) (PreparedMember, error) {
	if c.onPrepare != nil {
		c.onPrepare()
	}
	if c.failPrepare {
		return nil, errors.New("denied")
	}
	return &testConsumer{link: c, id: id, done: make(chan struct{})}, nil
}
func (m *testConsumer) Start() error {
	c := m.link
	if c.active[m.id] != 0 {
		panic("two active owners")
	}
	if c.failActivation && c.id != 1 {
		return errors.New("lost after prepare")
	}
	m.serving = true
	c.active[m.id] = c.id
	return nil
}
func (m *testConsumer) Done() <-chan struct{} { return m.done }
func (m *testConsumer) Stop() {
	if m.serving {
		delete(m.link.active, m.id)
	}
	close(m.done)
}

func TestOnlineHandoffRestoresSource(t *testing.T) {
	for _, cause := range []string{"stale", "activation", "prepare", "reclaim", "success"} {
		t.Run(cause, func(t *testing.T) {
			now := time.Unix(2500, 0)
			x := &dispatchTrial{plan: notification.DispatchPlan{Revision: 2, IdleSeconds: 3, Forecast: &notification.Forecast{LeadMillis: 2000, BurstPerSecond: 10, ReservedPools: 1, MaxPools: 2}, Assignments: map[string]notification.Assignment{"audit": {Pool: 1}, "tenancy": {Pool: 1}}}}
			b := &testBroker{}
			d := &Dispatcher{Source: x, Store: x, Now: func() time.Time { return now }, Connect: b.connect}
			step := func() { now = now.Add(time.Second); d.refresh(t.Context()) }
			step()
			if b.active["tenancy"] != 1 || b.active["audit"] != 1 {
				t.Fatal("home")
			}
			b.failActivation = cause == "activation"
			b.failPrepare = cause == "prepare"
			if cause == "reclaim" {
				x.reclaimErr = errors.New("lost journal")
			}
			if cause == "stale" {
				b.onPrepare = func() { x.plan.Revision++ }
			}
			x.accepted = 22
			step()
			v := d.Status()
			if b.active["audit"] != 1 {
				t.Fatal("unrelated tenant moved")
			}
			if cause == "stale" {
				if v.Healthy || b.active["tenancy"] != 1 || v.Migrations != 0 {
					t.Fatal("accepted a stale plan", v)
				}
				return
			}
			if cause != "success" {
				if v.Rollbacks != 1 || v.Migrations != 0 || b.active["tenancy"] != 1 || len(v.Pools) != 1 {
					t.Fatal("source not restored", v)
				}
				b.failActivation = false
				x.reclaimErr = nil
				b.failPrepare = false
				for range 3 {
					x.accepted += 30
					step()
				}
			}
			if b.active["tenancy"] <= 1 || d.Status().Migrations != 1 {
				t.Fatal("no split", d.Status())
			}
			for range 3 {
				x.accepted++
				step()
			}
			if b.active["tenancy"] != 1 || d.Status().Consolidations != 1 || len(d.Status().Pools) != 1 {
				t.Fatal("did not consolidate", d.Status())
			}
		})
	}
}

func TestColdWakeIsScopedCoalescedAndRevalidated(t *testing.T) {
	now := time.Unix(2000, 0)
	x := &dispatchTrial{plan: notification.DispatchPlan{Revision: 3, IdleSeconds: 3, Assignments: map[string]notification.Assignment{"audit": {Pool: 1}}}}
	b := &testBroker{}
	d := &Dispatcher{Source: x, Store: x, Connect: b.connect, Now: func() time.Time { return now }}
	sleep := func() {
		for range 6 {
			d.refresh(t.Context())
			now = now.Add(time.Second)
		}
		if d.Status().Pools[1].State != "parked" {
			t.Fatal("not idle")
		}
	}
	sleep()
	d.Wake("audit")
	if len(d.wake) != 0 {
		t.Fatal("changed reactive mode")
	}
	x.plan.Forecast = &notification.Forecast{LeadMillis: 2400, BurstPerSecond: 12, ReservedPools: 1, MaxPools: 2}
	sleep()
	d.Wake("tenancy")
	if len(d.wake) != 0 {
		t.Fatal("unknown binding")
	}
	var demand sync.WaitGroup
	for range 50 {
		demand.Go(func() { d.Wake("audit") })
	}
	demand.Wait()
	if len(d.wake) != 1 {
		t.Fatal("lost or unbounded signal")
	}
	<-d.wake
	x.failure = errors.New("not authorized")
	d.refresh(t.Context())
	if b.active["audit"] != 0 || d.Status().Healthy {
		t.Fatal("wake bypassed authorization")
	}
	x.failure = nil
	x.accepted, x.pending = 1, 1
	d.refresh(t.Context())
	if b.active["audit"] == 0 || d.Status().Pools[1].State != "ready" {
		t.Fatal("no recovery")
	}
	d.Wake("audit")
	if len(d.wake) != 0 {
		t.Fatal("hot delivery triggered polling")
	}
}
func TestRegionalFenceAndFailover(t *testing.T) {
	for _, mode := range []string{"prepare", "stale", "activation", "reclaim", "failover", "home-outage", "cancelled"} {
		t.Run(mode, func(t *testing.T) {
			now := time.Unix(100, 0)
			x := &dispatchTrial{pending: 1, accepted: 8, plan: notification.DispatchPlan{Revision: 4, IdleSeconds: 3, Assignments: map[string]notification.Assignment{"audit": {Pool: 1}, "tenancy": {Pool: 1}}}}
			home := &testBroker{active: map[string]int{}}
			remote := &testBroker{active: home.active, opened: 1}
			d := &Dispatcher{Source: x, Store: x, Connect: home.connect, Now: func() time.Time { return now }}
			if err := d.EnableStandby("west", remote.connect); err != nil {
				t.Fatal(err)
			}
			step := func() { now = now.Add(time.Second); d.refresh(t.Context()) }
			step()
			v := d.Status().Pools[1]
			if v.Generation == "" || v.Site != "home" {
				t.Fatal(v)
			}
			op := siteRequest{SiteTransfer: SiteTransfer{Pool: 1, Revision: 4, Generation: v.Generation, Destination: "west"}, ctx: t.Context()}
			if mode == "home-outage" {
				d.pools[1].link.Close()
				step()
				if d.Status().Pools[1].Site != "west" || d.Status().Failovers != 1 {
					t.Fatal(d.Status())
				}
				return
			}
			switch mode {
			case "prepare":
				remote.failPrepare = true
			case "activation":
				remote.failActivation = true
			case "stale":
				remote.onPrepare = func() { x.plan.Revision++ }
			case "reclaim":
				x.reclaimErr = errors.New("journal unavailable")
			case "cancelled":
				ctx, cancel := context.WithCancel(t.Context())
				cancel()
				op.ctx = ctx
			}
			err := d.transfer(t.Context(), op)
			step()
			if mode == "failover" {
				if err != nil || d.Status().Pools[1].Site != "west" || d.Status().Transfers != 1 {
					t.Fatal(d.Status(), err)
				}
				d.pools[1].link.Close()
				step()
				if d.Status().Failovers != 1 {
					t.Fatal(d.Status())
				}
			} else if err == nil || d.counters.Rollbacks != 1 {
				t.Fatal("unsafe commit", d.Status())
			}
			if mode == "reclaim" {
				if len(home.active) != 0 || d.Status().Healthy {
					t.Fatal("resumed without a fence")
				}
				x.reclaimErr = nil
				step()
			}
			v = d.Status().Pools[1]
			if v.Site != "home" || v.Generation == "" || len(home.active) != 2 || v.Generation == op.Generation {
				t.Fatal("ownership not restored", v)
			}
			if d.transfer(t.Context(), op) == nil {
				t.Fatal("replayed ownership change")
			}
		})
	}
}

type recoveryProof struct {
	owner     domain.Ownership
	index     uint64
	err       error
	elections int
}

func (p *recoveryProof) Sync(context.Context) error { return p.err }
func (p *recoveryProof) Elect(_ context.Context, e domain.Election) error {
	p.elections++
	v, err := p.owner.Apply(e, uint64(50+2*p.elections))
	if e.Return && e.Drain == 0 && err == nil {
		v, err = v.Apply(domain.Election{Site: 2, Epoch: v.Epoch, Drain: v.Drain}, 53)
	}
	p.owner = v
	return err
}
func (p *recoveryProof) Position() (domain.Ownership, uint64, uint64, int64) {
	return p.owner, p.index, 50, 0
}

func TestRecoveryRequiresFreshMajorityReplayedJournalAndPreparedConsumers(t *testing.T) {
	ctx := t.Context()
	p := &recoveryProof{owner: domain.Ownership{Owner: 2, Epoch: 19, Pulse: 45}, index: 49}
	d := &Dispatcher{}
	status := func(s string) {
		d.status.Store(&DispatchStatus{Healthy: true, Pools: map[int]DispatchPool{1: {State: s}}})
	}
	c := Continuity{Site: 1, Log: p, Dispatch: d}
	status("ready")
	if c.Ready(ctx) == nil || c.Failback(ctx, 19) == nil {
		t.Fatal("stale primary accepted work")
	}
	p.index = 50
	status("starting")
	if c.Failback(ctx, 19) == nil {
		t.Fatal("unprepared consumer")
	}
	status("ready")
	p.err = errors.New("no majority")
	if c.Failback(ctx, 18) != domain.Conflict || p.elections != 0 {
		t.Fatal("a committed higher epoch already fences this request")
	}
	if c.Failback(ctx, 19) != p.err {
		t.Fatal("lost proof")
	}
	p.err = nil
	if c.Failback(ctx, 18) == nil || p.elections != 0 {
		t.Fatal("unapproved election")
	}
	if c.Failback(ctx, 19) != nil || p.elections != 2 || c.Term() != 54 || c.Confirm(ctx, 19) == nil || c.Confirm(ctx, 54) != nil {
		t.Fatal("return fence")
	}
	p.err = errors.New("partition")
	if c.Confirm(ctx, 54) == nil || c.Ready(ctx) == nil {
		t.Fatal("minority serving")
	}
}

func TestFreezeSeparatesChannelWorkFromNewAdmission(t *testing.T) {
	p := &recoveryProof{owner: domain.Ownership{Owner: 2, Epoch: 33, Pulse: 51}, index: 51}
	c := &Continuity{Site: 2, Log: p}
	if c.beginDispatch() != 33 || c.inFlight.Load() != 1 {
		t.Fatal("job not registered")
	}
	p.owner.Drain = 52
	if c.beginDispatch() != 0 || c.inFlight.Load() != 1 {
		t.Fatal("claim crossed freeze")
	}
	if c.Confirm(t.Context(), 33) != nil || c.Term() != 33 {
		t.Fatal("aborted existing authorized dispatch")
	}
	c.inFlight.Add(-1)
	if c.beginDispatch() != 0 || c.inFlight.Load() != 0 {
		t.Fatal("new work during release")
	}
	p.owner = domain.Ownership{Owner: 1, Epoch: 54, Pulse: 54}
	if c.Confirm(t.Context(), 33) == nil || c.Term() != 0 {
		t.Fatal("retired owner served traffic")
	}
}
