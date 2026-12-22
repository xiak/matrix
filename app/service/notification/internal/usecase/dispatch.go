package usecase

import (
	"context"
	"crypto/rand"
	"maps"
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
	RequeueUnclaimed(context.Context, string) error
	Backlog(context.Context, string, bool) (int64, int64, error)
	Drained(context.Context, string) (bool, error)
}

// Prepare must not consume. Stop is a barrier for all claimed handoffs.
type DispatchConnection interface {
	Prepare(context.Context, string) (PreparedMember, error)
	IsClosed() bool
	Close()
}
type PreparedMember interface {
	Start() error
	Done() <-chan struct{}
	Stop()
}
type DispatchStatus struct {
	Restorations   int64 `json:"restorations,omitempty"`
	Transfers      int64 `json:"transfers,omitempty"`
	Failovers      int64 `json:"failovers,omitempty"`
	parked         map[string]bool
	Revision       int64                `json:"revision"`
	Healthy        bool                 `json:"healthy"`
	Starts         int64                `json:"starts"`
	Stops          int64                `json:"stops"`
	Prewarms       int64                `json:"prewarms"`
	Migrations     int64                `json:"migrations"`
	Consolidations int64                `json:"consolidations"`
	Rollbacks      int64                `json:"rollbacks"`
	Pools          map[int]DispatchPool `json:"pools"`
}
type DispatchPool struct {
	Site       string   `json:"site,omitempty"`
	Generation string   `json:"generation,omitempty"`
	Members    []string `json:"members"`
	Pending    int64    `json:"pending"`
	State      string   `json:"state"`
	Preheated  bool     `json:"preheated,omitempty"`
}
type consumerPool struct {
	away, recovering bool
	generation       string
	link             DispatchConnection
	live             map[string]PreparedMember
	members          []string
	accepted         int64
	window           domain.DispatchWindow
}

func (p *consumerPool) release(id string) {
	if m := p.live[id]; m != nil {
		m.Stop()
		delete(p.live, id)
		p.generation = ""
	}
}
func (p *consumerPool) activate(id string, m PreparedMember) error {
	if err := m.Start(); err != nil {
		m.Stop()
		return err
	}
	p.live[id] = m
	p.generation = ""
	return nil
}

// The application owns one reconciler. Published snapshots are immutable.
// Positions are disposable. The registry and durable journals remain authoritative.
type Dispatcher struct {
	regional  *regionalDelivery
	moves     chan siteRequest
	Source    DispatchAuthority
	Store     Outboxes
	Connect   func(context.Context) (DispatchConnection, error)
	Now       func() time.Time
	status    atomic.Pointer[DispatchStatus]
	wake      chan struct{}
	pools     map[int]*consumerPool
	history   map[string]domain.BurstHistory
	placement map[string]int
	retry     map[string]time.Time
	plan      notification.DispatchPlan
	counters  DispatchStatus
}

func (d *Dispatcher) Status() DispatchStatus {
	if v := d.status.Load(); v != nil {
		return *v
	}
	return DispatchStatus{}
}

// Wake only hints that a sleeping authorized subscription has new durable
// work. Concurrent submissions coalesce. The roster and outbox are always
// sampled again before a consumer is started.
func (d *Dispatcher) Wake(id string) {
	v := d.status.Load()
	if v == nil || !v.Healthy || !v.parked[id] {
		return
	}
	select {
	case d.wake <- struct{}{}:
	default:
	}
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
		case <-d.wake:
		case req := <-d.moves:
			err := d.transfer(ctx, req)
			d.refresh(ctx)
			req.result <- err
		}
	}
	return nil
}
func (d *Dispatcher) refresh(ctx context.Context) {
	if err := d.reconcile(ctx); err != nil {
		v := d.Status()
		v.Healthy = false
		d.status.Store(&v)
		clear(d.history)
		for _, p := range d.pools {
			p.window = domain.DispatchWindow{Parked: p.window.Parked}
		}
	}
}
func (d *Dispatcher) stop(p *consumerPool) {
	for id := range p.live {
		p.release(id)
	}
	if p.link != nil {
		p.link.Close()
		p.link = nil
		d.counters.Stops++
	}
}
func (d *Dispatcher) pool(i int) *consumerPool {
	if d.pools[i] == nil {
		d.pools[i] = &consumerPool{live: map[string]PreparedMember{}}
	}
	return d.pools[i]
}
func (d *Dispatcher) prepare(ctx context.Context, p *consumerPool, id string) (PreparedMember, error) {
	if p.link == nil {
		open := d.Connect
		if p.away {
			open = d.regional.connect
		}
		c, err := open(ctx)
		if err != nil {
			return nil, err
		}
		p.link = c
		d.counters.Starts++
	}
	return p.link.Prepare(ctx, id)
}
func sameRoster(a, b notification.DispatchPlan) bool {
	if a.Revision != b.Revision || a.Release != b.Release || a.IdleSeconds != b.IdleSeconds || !maps.Equal(a.Assignments, b.Assignments) {
		return false
	}
	if a.Forecast == nil || b.Forecast == nil {
		return a.Forecast == b.Forecast
	}
	return *a.Forecast == *b.Forecast
}

// A failed prepare leaves the source consuming. If broker activation fails
// after the fence, restore its previous channel before retrying the move.
func (d *Dispatcher) move(ctx context.Context, id string, from, to int, plan notification.DispatchPlan) (bool, error) {
	src, dst := d.pool(from), d.pool(to)
	m, e := d.prepare(ctx, dst, id)
	if e == nil {
		fresh, err := d.Source.Plan(ctx, "", plan.Revision)
		if err != nil || !sameRoster(plan, fresh) {
			m.Stop()
			if len(dst.live) == 0 {
				d.stop(dst)
			}
			return false, domain.Conflict
		}
		src.release(id)
		// No source worker or publisher remains. Invalidate old tickets
		// before handing off, including abandoned publications from a crash.
		reclaim, cancel := context.WithTimeout(ctx, 2*time.Second)
		e = d.Store.RequeueUnclaimed(reclaim, id)
		cancel()
		if e == nil {
			e = dst.activate(id, m)
		} else {
			m.Stop()
		}
	}
	if e != nil {
		d.counters.Rollbacks++
		if src.live[id] == nil {
			if old, err := d.prepare(ctx, src, id); err == nil {
				_ = src.activate(id, old)
			}
		}
		return false, nil
	}
	d.counters.Migrations++
	if to == plan.Assignments[id].Pool {
		d.counters.Consolidations++
	}
	return true, nil
}
func (d *Dispatcher) reconcile(ctx context.Context) error {
	plan, e := d.Source.Plan(ctx, "", d.plan.Revision)
	if e != nil {
		return e
	}
	if plan.Revision < d.plan.Revision || plan.Assignments == nil || plan.IdleSeconds < 1 || plan.IdleSeconds > 86400 {
		return domain.Invalid
	}
	if d.pools == nil {
		d.wake = make(chan struct{}, 1)
		d.pools = map[int]*consumerPool{}
		d.history = map[string]domain.BurstHistory{}
		d.retry = map[string]time.Time{}
	}
	homes := map[string]int{}
	totals, pending := map[string]int64{}, map[string]int64{}
	var ack string
	for id, a := range plan.Assignments {
		n, total, err := d.Store.Backlog(ctx, id, a.Draining)
		if err != nil {
			return err
		}
		if n < 0 || n > total {
			return domain.Invalid
		}
		homes[id], totals[id], pending[id] = a.Pool, total, n
		if a.Draining && n == 0 && ack == "" {
			drained, err := d.Store.Drained(ctx, id)
			if err != nil {
				return err
			}
			if drained {
				ack = id
			}
		}
	}
	if !sameRoster(d.plan, plan) {
		clear(d.history)
		clear(d.retry)
		for i, p := range d.pools {
			for id := range p.live {
				if homes[id] != i {
					p.release(id)
				}
			}
			if len(p.live) == 0 {
				d.stop(p)
			}
		}
		d.placement = maps.Clone(homes)
		d.plan = plan
	}
	for _, p := range d.pools {
		if d.regional != nil && p.link != nil && failed(p) {
			d.stop(p)
			p.away = !p.away
			p.recovering = true
		}
		if p.recovering {
			if err := d.reclaim(ctx, p.members); err != nil {
				return err
			}
		}
		if p.link != nil && p.link.IsClosed() {
			d.stop(p)
		}
		for id, m := range p.live {
			select {
			case <-m.Done():
				p.release(id)
			default:
			}
		}
	}
	now := d.Now()
	grace := time.Duration(plan.IdleSeconds) * time.Second
	spot := maps.Clone(homes)
	warm := map[string]bool{}
	if f := plan.Forecast; f != nil {
		busy := map[string]bool{}
		lead := time.Duration(f.LeadMillis) * time.Millisecond
		for id, total := range totals {
			if plan.Assignments[id].Draining {
				continue
			}
			h := d.history[id].Observe(now, total, f.BurstPerSecond, grace, lead)
			d.history[id] = h
			warm[id] = h.Preheat(now, lead)
			busy[id] = warm[id] || h.Busy(now, grace)
		}
		order := slices.Sorted(maps.Keys(homes))
		spot = domain.SplitBursts(order, homes, busy, f.ReservedPools, f.MaxPools)
		for _, id := range order {
			from, to := d.placement[id], spot[id]
			// Wake and recover in the approved home first. A spare that
			// cannot be opened must never strand a previously parked tenant.
			if d.pool(from).live[id] == nil {
				spot[id], d.placement[id] = homes[id], homes[id]
				continue
			}
			if from == to {
				continue
			}
			// A spare holds one binding. Never displace a tenant whose
			// consolidation is still in progress or has just rolled back.
			if now.Before(d.retry[id]) || to > f.ReservedPools && len(d.pool(to).live) > 0 {
				spot[id] = from
				continue
			}
			preheating := warm[id] && d.pool(to).link == nil
			moved, err := d.move(ctx, id, from, to, plan)
			if err != nil {
				return err
			}
			if !moved {
				spot[id] = from
				d.retry[id] = now.Add(grace)
				continue
			}
			if preheating {
				d.counters.Prewarms++
			}
			d.placement[id] = to
		}
	}
	desired := map[int]DispatchPool{}
	counts := map[int]int64{}
	for id, i := range spot {
		v := desired[i]
		v.Members = append(v.Members, id)
		v.Pending += pending[id]
		v.Preheated = v.Preheated || warm[id]
		desired[i] = v
		counts[i] += totals[id]
	}
	for i, p := range d.pools {
		if _, ok := desired[i]; !ok {
			d.stop(p)
			delete(d.pools, i)
		}
	}
	for i, v := range desired {
		slices.Sort(v.Members)
		p := d.pool(i)
		if !slices.Equal(p.members, v.Members) || p.accepted != counts[i] || v.Preheated {
			p.window = domain.DispatchWindow{}
			p.accepted, p.members = counts[i], v.Members
		}
		if !p.window.Parked && len(p.live) != len(v.Members) {
			p.window = domain.DispatchWindow{}
		} else {
			p.window = p.window.Observe(now, grace, v.Pending)
		}
		if p.window.Parked {
			d.stop(p)
			v.State = "parked"
		} else {
			cold := p.link == nil
			for _, id := range v.Members {
				if p.live[id] == nil {
					if m, err := d.prepare(ctx, p, id); err == nil {
						_ = p.activate(id, m)
					} else if p.link == nil {
						break
					}
				}
			}
			v.State = "starting"
			if len(p.live) == len(v.Members) {
				v.State = "ready"
				if p.recovering {
					d.counters.Failovers++
					p.recovering = false
				}
				if cold && v.Preheated {
					d.counters.Prewarms++
				}
			} else if d.regional != nil {
				// No partial ownership. Try the other approved site on the next tick.
				d.stop(p)
				p.away = !p.away
			}
		}
		if d.regional != nil && v.State == "ready" {
			if p.generation == "" {
				p.generation = rand.Text()
			}
			v.Generation, v.Site = p.generation, d.site(p.away)
		}
		desired[i] = v
	}
	status := d.counters
	status.Revision, status.Healthy, status.Pools = plan.Revision, true, desired
	if plan.Forecast != nil {
		status.parked = map[string]bool{}
		for id, i := range spot {
			if desired[i].State == "parked" {
				status.parked[id] = true
			}
		}
	}
	d.status.Store(&status)
	if ack != "" {
		_, e = d.Source.Plan(ctx, ack, plan.Revision)
	}
	return e
}
