package mainline

import (
	"context"
	"crypto/rand"
	"slices"
	"sort"
	"strings"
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
	// Present only on an installed delegated agent. Neither ordinary
	// discovery nor a heartbeat on its own can issue an MR ticket.
	openRenewal    string
	pendingRenewal string
	renewalAt      time.Time
	renewalVersion uint64
	pollDeadline   time.Time
	pollsRemaining int
	mu             sync.Mutex
	slots          []*slot
	policy         domain.PoolPolicy
	verifying      int
	waiting        []*compilation
	now            func() time.Time
}

type slot struct {
	node                  domain.PoolNode
	started, vacant, lost time.Time
	seen                  time.Time
	connectedAt           time.Time
	authenticatedUntil    time.Time
	active                bool
	surplus               time.Time
	ticket                string
	build                 *compilation
}
type compilation struct {
	policyVersion uint64
	pkg           string
	snapshot      []byte
	result        chan []byte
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

// WitnessRenewal remembers only the most recent locally signed challenge.
// No network timestamp controls the lifetime, including after a clock step.
func (f *Fleet) WitnessRenewal(version uint64, signature string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.renewalAt, f.renewalVersion = f.now(), version
	f.pendingRenewal = domain.ContentDigest([]byte(signature))
}

// OpenVerification consumes the witness once, after the control plane
// committed it and re-read current assignments. A lost response may delay
// polling until the next renewal. Never end a running task on expiry.
func (f *Fleet) OpenVerification(w domain.PoolWorkload, v domain.VerificationWindow) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := f.now()
	if !v.ValidFor(w) || f.pendingRenewal != v.Renewal || f.renewalVersion != v.Policy.Version ||
		now.Before(f.renewalAt) || !now.Before(f.renewalAt.Add(8*time.Second)) ||
		v.Policy.Version < f.policy.Version || (v.Policy.Version == f.policy.Version && f.policy != v.Policy) {
		return domain.ErrPublicationDenied
	}
	for _, id := range strings.Split(v.Policy.Nodes, ",") {
		if f.find(id) == nil {
			return domain.ErrPublicationDenied
		}
	}
	f.pendingRenewal = ""
	f.openRenewal = v.Renewal
	f.pollDeadline = f.renewalAt.Add(24 * time.Second)
	f.policy, f.verifying = v.Policy, v.Pending
	f.rebalance(now)
	// Demand includes in-flight checks. An empty or rejected poll must not
	// multiply IAM requests until a fresh authoritative observation arrives.
	f.pollsRemaining = v.Pending
	for _, s := range f.slots {
		if s.ticket != "" && s.build == nil {
			f.pollsRemaining = max(0, f.pollsRemaining-1)
		}
	}
	return nil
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

// NodePeer is captured from the verified mTLS chain for each request, including
// a renewal on an existing HTTP connection. A replacement VM cannot renew the
// previous instance's ticket. Renewing the certificate preserves the node ID.
type NodePeer struct {
	ID         string
	Instance   string
	ValidUntil time.Time
}

func (s *slot) accepts(peer NodePeer, now time.Time) bool {
	return s != nil && now.Before(peer.ValidUntil) && peer.Instance == s.node.InstanceID &&
		(s.node.Power == "" || (peer.Instance != "" && (s.node.Power == "RUNNING" || s.node.Power == "STARTING")))
}

// Connections observes the enrolled roster without rebalancing it or touching
// a lease. A missing slot is a topology mismatch, never a zero count.
func (f *Fleet) Connections(w domain.PoolWorkload, q domain.NodeChallenge) (domain.NodeReport, error) {
	if !q.ValidFor(w) {
		return domain.NodeReport{}, domain.ErrPublicationDenied
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	now := f.now().UTC()
	report := domain.NodeReport{ObservedAt: now.Truncate(time.Microsecond)}
	for _, id := range strings.Split(q.Selected, ",") {
		s := f.find(id)
		if s == nil {
			return domain.NodeReport{}, ErrStale
		}
		if !s.connectedAt.IsZero() && !s.connectedAt.After(now) && now.Before(s.connectedAt.Add(NodeLease)) && now.Before(s.authenticatedUntil) &&
			(s.node.Power == "" || s.node.Power == "RUNNING" || s.node.Power == "STARTING") {
			report.Connected++
		}
	}
	return report, nil
}

// Presence proves transport reachability even when the sandbox is not ready.
// It can never renew a job, record ready capacity or advance VM startup.
func (f *Fleet) Presence(peer NodePeer) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := f.now()
	s := f.find(peer.ID)
	if !s.accepts(peer, now) {
		return domain.ErrPublicationDenied
	}
	s.connectedAt = now
	s.authenticatedUntil = peer.ValidUntil
	return nil
}

func (f *Fleet) Poll(peer NodePeer) (Work, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := f.find(peer.ID)
	now := f.now()
	if !s.accepts(peer, now) {
		return Work{}, domain.ErrPublicationDenied
	}
	f.rebalance(now)
	if s.ticket != "" {
		return Work{}, ErrStale
	}
	s.seen, s.connectedAt = now, now
	s.authenticatedUntil = peer.ValidUntil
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
	for len(f.waiting) > 0 && !f.pollDeadline.IsZero() && f.waiting[0].policyVersion != f.policy.Version {
		f.waiting[0].result <- nil
		f.waiting = f.waiting[1:]
	}
	if len(f.waiting) > 0 && (f.pollDeadline.IsZero() || now.Before(f.pollDeadline)) {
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
	if !f.pollDeadline.IsZero() {
		if !now.Before(f.pollDeadline) || f.pollsRemaining == 0 {
			return Work{}, nil
		}
		f.pollsRemaining--
	}
	s.vacant = time.Time{}
	s.ticket = rand.Text()
	return Work{Ticket: s.ticket}, nil
}

func (f *Fleet) Touch(peer NodePeer, ticket string, done bool, output []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := f.now()
	f.rebalance(now)
	s := f.find(peer.ID)
	if !s.accepts(peer, now) || ticket == "" || s.ticket != ticket {
		return ErrStale
	}
	s.seen, s.connectedAt = now, now
	s.authenticatedUntil = peer.ValidUntil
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
	return f.compile(ctx, pkg, src, 0)
}

// A signed task can enter only a live fleet with the very same pool policy.
// The ordinary Build method cannot spend a verification window.
func (f *Fleet) BuildClaim(ctx context.Context, route domain.DeliveryRoute, q domain.BuildRequest, src []byte) ([]byte, error) {
	if q.Claim == nil || !q.Valid(route, f.now()) || len(src) == 0 {
		return nil, domain.ErrPublicationDenied
	}
	return f.compile(ctx, route.Assignment.Enrollment.Destination.Package, src, q.PoolVersion)
}

func (f *Fleet) AcceptsBuild(renewal string, version uint64) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return renewal != "" && renewal == f.openRenewal && f.policy.Version == version && !f.policy.Paused && f.now().Before(f.pollDeadline)
}

func (f *Fleet) compile(ctx context.Context, pkg string, src []byte, v uint64) ([]byte, error) {
	f.mu.Lock()
	if (v == 0) != f.pollDeadline.IsZero() || v != 0 && (v != f.policy.Version || f.policy.Paused || !f.now().Before(f.pollDeadline)) {
		f.mu.Unlock()
		return nil, domain.ErrPublicationDenied
	}
	b := &compilation{policyVersion: v, pkg: pkg, snapshot: src, result: make(chan []byte, 1)}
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
