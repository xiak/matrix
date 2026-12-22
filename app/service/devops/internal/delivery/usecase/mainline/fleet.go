package mainline

import (
	"context"
	"crypto/rand"
	"slices"
	"sort"
	"sync"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
)

// The durable delivery remains with the publisher. Losing a worker only
// invalidates a short-lived computation. No worker can advance the delivery
// state machine or reach a registry, repository or deployment credential.
const NodeLease = 18 * time.Second
const idleDelay = 15 * time.Second

type Fleet struct {
	mu        sync.Mutex
	slots     []*slot
	policy    domain.PoolPolicy
	verifying int
	waiting   []*compilation
	now       func() time.Time
}

type slot struct {
	node                  domain.PoolNode
	started, vacant, lost time.Time
	seen                  time.Time
	active                bool
	surplus               time.Time
	ticket                string
	build                 *compilation
}
type compilation struct {
	pkg      string
	snapshot []byte
	result   chan []byte
}
type Work struct {
	Ticket   string
	Package  string
	Snapshot []byte // empty for MR verification through the enrolled gateway
}

func NewFleet(roster []domain.PoolNode) *Fleet {
	f := &Fleet{now: time.Now}
	for _, n := range roster {
		f.slots = append(f.slots, &slot{node: n})
	}
	sort.Slice(f.slots, func(i, j int) bool { return f.slots[i].node.ID < f.slots[j].node.ID })
	return f
}

func (f *Fleet) Configure(policy domain.PoolPolicy, verifying int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.policy = policy
	f.verifying = verifying
	f.rebalance(f.now())
}

// Count live work once. A disconnected build returns to the queue before
// capacity is recomputed. The former ticket can never supply its result.
func (f *Fleet) rebalance(now time.Time) {
	eligible := make([]*slot, 0, len(f.slots))
	demand := len(f.waiting) + f.verifying
	for _, s := range f.slots {
		if s.seen.IsZero() || !now.Before(s.seen.Add(NodeLease)) {
			if s.build != nil {
				f.waiting = append(f.waiting, s.build)
				demand++
			}
			s.ticket = ""
			s.build = nil
			s.active = false
			s.node.State = "OFFLINE"
			continue
		}
		if s.build != nil {
			demand++
		}
		if devops.PoolAllows(f.policy.Nodes, s.node.ID) {
			eligible = append(eligible, s)
		} else {
			s.active = false
		}
	}
	// Keep busy slots first. A hot spare must not displace an in-flight lease.
	sort.SliceStable(eligible, func(i, j int) bool {
		x, y := eligible[i], eligible[j]
		if (x.ticket != "") != (y.ticket != "") {
			return x.ticket != ""
		}
		return x.active && !y.active
	})
	target := f.policy.Target(demand, len(eligible))
	for i, s := range eligible {
		switch {
		case i < target:
			s.active = true
			s.surplus = time.Time{}
		case f.policy.Paused || i >= f.policy.Parallelism:
			s.active = false
		case s.active && s.surplus.IsZero():
			s.surplus = now
		case !now.Before(s.surplus.Add(idleDelay)):
			s.active = false
		}
	}
	for _, s := range f.slots {
		if s.seen.IsZero() || !now.Before(s.seen.Add(NodeLease)) {
			continue
		}
		switch {
		case !s.active && s.ticket != "":
			s.node.State = "DRAINING"
		case !s.active:
			s.node.State = "STANDBY"
		case s.build != nil:
			s.node.State = "BUILDING"
		case s.ticket != "":
			s.node.State = "VERIFYING"
		default:
			s.node.State = "READY"
		}
	}
}
func (f *Fleet) Roster() []domain.PoolNode {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rebalance(f.now())
	nodes := make([]domain.PoolNode, 0, len(f.slots))
	for _, s := range f.slots {
		nodes = append(nodes, s.node)
	}
	return nodes
}

func (f *Fleet) find(id string) *slot {
	for _, s := range f.slots {
		if s.node.ID == id {
			return s
		}
	}
	return nil
}

func (f *Fleet) Poll(id string) (Work, error) { return f.PollMachine(id, "") }

func (f *Fleet) PollMachine(id, instance string) (Work, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := f.find(id)
	if s == nil || instance != s.node.InstanceID || (s.node.Power != "" && (instance == "" || (s.node.Power != "RUNNING" && s.node.Power != "STARTING"))) {
		return Work{}, domain.ErrPublicationDenied
	}
	now := f.now()
	f.rebalance(now)
	if s.ticket != "" {
		return Work{}, ErrStale
	}
	s.seen = now
	if s.node.Power != "" {
		s.node.Power = "RUNNING"
	}
	f.rebalance(now)
	if !s.active || f.policy.Paused {
		return Work{}, nil
	}
	taken, checks := 0, 0
	for _, n := range f.slots {
		if n.ticket != "" {
			taken++
			if n.build == nil {
				checks++
			}
		}
	}
	if taken >= f.policy.Parallelism {
		return Work{}, nil
	}
	if len(f.waiting) > 0 {
		b := f.waiting[0]
		f.waiting = f.waiting[1:]
		s.build = b
		s.vacant = time.Time{}
		s.ticket = rand.Text()
		return Work{Ticket: s.ticket, Package: b.pkg, Snapshot: slices.Clone(b.snapshot)}, nil
	}
	if checks >= f.verifying {
		return Work{}, nil
	}
	s.vacant = time.Time{}
	s.ticket = rand.Text()
	return Work{Ticket: s.ticket}, nil
}

func (f *Fleet) Touch(id, ticket string, done bool, output []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := f.now()
	f.rebalance(now)
	s := f.find(id)
	if s == nil || ticket == "" || s.ticket != ticket {
		return ErrStale
	}
	s.seen = now
	s.vacant = time.Time{}
	if done {
		if s.build != nil {
			s.build.result <- output
		}
		s.ticket = ""
		s.build = nil
	}
	return nil
}

func (f *Fleet) Build(ctx context.Context, pkg string, src []byte) ([]byte, error) {
	f.mu.Lock()
	b := &compilation{pkg: pkg, snapshot: src, result: make(chan []byte, 1)}
	f.waiting = append(f.waiting, b)
	f.mu.Unlock()
	select {
	case v := <-b.result:
		if len(v) == 0 {
			return nil, ErrBuild
		}
		return v, nil
	case <-ctx.Done():
		f.mu.Lock()
		f.waiting = slices.DeleteFunc(f.waiting, func(p *compilation) bool { return b == p })
		for _, s := range f.slots {
			if s.build == b {
				s.build = nil
				s.ticket = ""
			}
		}
		f.mu.Unlock()
		return nil, ctx.Err()
	}
}
