package usecase

import (
	"context"
	"slices"
	"sync/atomic"
	"time"

	notification "github.com/xiak/matrix/api/notification/v1"
	"github.com/xiak/matrix/app/service/notification/internal/domain"
)

// Only the runtime credential can refresh or acknowledge the roster.
type DispatchAuthority interface {
	Plan(context.Context, string, int64) (notification.DispatchPlan, error)
}
type Outboxes interface {
	Backlog(context.Context, string, bool) (int64, int64, error)
	Drained(context.Context, string) (bool, error)
}
type DispatchStatus struct {
	Revision int64                `json:"revision"`
	Healthy  bool                 `json:"healthy"`
	Starts   int64                `json:"starts"`
	Stops    int64                `json:"stops"`
	Pools    map[int]DispatchPool `json:"pools"`
}
type DispatchPool struct {
	Members []string `json:"members"`
	Pending int64    `json:"pending"`
	State   string   `json:"state"`
}
type consumerPool struct {
	members  []string
	accepted int64
	window   domain.DispatchWindow
	ready    atomic.Bool
	cancel   context.CancelFunc
	done     chan struct{}
}

// The application owns one reconciler. Published snapshots are immutable.
// A missing authority or queue sample must never imply an empty pool.
type Dispatcher struct {
	Source                  DispatchAuthority
	Store                   Outboxes
	RunPool                 func(context.Context, []string, func(bool))
	Now                     func() time.Time
	status                  atomic.Pointer[DispatchStatus]
	pools                   map[int]*consumerPool
	revision, starts, stops int64
}

func (d *Dispatcher) Status() DispatchStatus {
	if v := d.status.Load(); v != nil {
		return *v
	}
	return DispatchStatus{}
}
func (d *Dispatcher) Run(ctx context.Context) error {
	defer func() {
		for _, p := range d.pools {
			d.stop(p)
		}
	}()
	tick := time.NewTicker(400 * time.Millisecond)
	defer tick.Stop()
	for ctx.Err() == nil {
		d.refresh(ctx)
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
	}
	return nil
}
func (d *Dispatcher) refresh(ctx context.Context) {
	if err := d.reconcile(ctx); err != nil {
		v := d.Status()
		v.Healthy = false
		d.status.Store(&v)
		for _, p := range d.pools {
			p.window = domain.DispatchWindow{Parked: p.window.Parked}
		}
	}
}
func (d *Dispatcher) stop(p *consumerPool) {
	if p.cancel != nil {
		p.cancel()
		<-p.done
		p.cancel = nil
		d.stops++
	}
}
func (d *Dispatcher) start(ctx context.Context, p *consumerPool) {
	child, stop := context.WithCancel(ctx)
	p.cancel = stop
	p.done = make(chan struct{})
	d.starts++
	go func() {
		defer close(p.done)
		defer p.ready.Store(false)
		d.RunPool(child, p.members, p.ready.Store)
	}()
}

func (d *Dispatcher) reconcile(ctx context.Context) error {
	plan, e := d.Source.Plan(ctx, "", d.revision)
	if e != nil {
		return e
	}
	if plan.Revision < d.revision || plan.Assignments == nil || plan.IdleSeconds < 1 || plan.IdleSeconds > 86400 {
		return domain.Invalid
	}
	desired := map[int]DispatchPool{}
	totals := map[int]int64{}
	var acknowledge string
	for id, a := range plan.Assignments {
		n, total, e := d.Store.Backlog(ctx, id, a.Draining)
		if e != nil {
			return e
		}
		if n < 0 || n > total {
			return domain.Invalid
		}
		totals[a.Pool] += total
		v := desired[a.Pool]
		v.Members = append(v.Members, id)
		v.Pending += n
		desired[a.Pool] = v
		if a.Draining && n == 0 && acknowledge == "" {
			drained, e := d.Store.Drained(ctx, id)
			if e != nil {
				return e
			}
			if drained {
				acknowledge = id
			}
		}
	}
	if d.pools == nil {
		d.pools = map[int]*consumerPool{}
	}
	for _, v := range desired {
		slices.Sort(v.Members)
	}
	// A moved binding can never be consumed by both generations. Jobs that
	// have already claimed an outbox ticket finish before the replacement.
	for i, p := range d.pools {
		if !slices.Equal(p.members, desired[i].Members) {
			d.stop(p)
			delete(d.pools, i)
		}
	}
	now := d.Now()
	for i, v := range desired {
		p := d.pools[i]
		if p == nil {
			p = &consumerPool{members: v.Members}
			d.pools[i] = p
		}
		// Even traffic fully drained between two samples resets the timer.
		if p.accepted != totals[i] {
			p.window = domain.DispatchWindow{}
			p.accepted = totals[i]
		}
		// Broker startup and reconnect time are not idle service time.
		// Give a new assignment the entire grace period after it is ready.
		if !p.window.Parked && !p.ready.Load() {
			p.window = domain.DispatchWindow{}
		} else {
			p.window = p.window.Observe(now, time.Duration(plan.IdleSeconds)*time.Second, v.Pending)
		}
		if p.window.Parked {
			d.stop(p)
			v.State = "parked"
		} else {
			if p.cancel == nil {
				d.start(ctx, p)
			}
			v.State = "starting"
			if p.ready.Load() {
				v.State = "ready"
			}
		}
		desired[i] = v
	}
	d.revision = plan.Revision
	d.status.Store(&DispatchStatus{Revision: d.revision, Healthy: true, Starts: d.starts, Stops: d.stops, Pools: desired})
	if acknowledge != "" {
		_, e = d.Source.Plan(ctx, acknowledge, plan.Revision)
	}
	return e
}
