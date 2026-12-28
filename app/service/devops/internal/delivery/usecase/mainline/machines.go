package mainline

import (
	"context"
	"sort"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
)

// Machines only controls slots provisioned for this installation. The account's
// infrastructure, never a browser request, determines disk, network and seed.
type Machines interface {
	Observe(ctx context.Context, name, identity string) (instance string, err error)
	Create(ctx context.Context, name, identity string) (instance string, err error)
	Retire(ctx context.Context, name, identity, instance string) error
}

type powerChange struct{ name, id, instance string }

// Reconcile is called by the single publisher after reading the signed catalog.
// Discovery is also the restart path. Never infer that an unreachable VM was
// destroyed. Hypervisor calls cannot block renewals or result processing.
func (f *Fleet) Reconcile(ctx context.Context, infra Machines) error {
	nodes := f.Roster()
	live := make(map[string]string, len(nodes))
	for _, n := range nodes {
		instance, err := infra.Observe(ctx, n.Name, n.ID)
		if err != nil {
			f.mu.Lock()
			f.find(n.ID).node.Power = "UNAVAILABLE"
			f.mu.Unlock()
			return err
		}
		live[n.ID] = instance
	}
	changes := f.planPower(live)
	for _, c := range changes {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var next string
		var err error
		if c.instance == "" {
			next, err = infra.Create(ctx, c.name, c.id)
		} else {
			err = infra.Retire(ctx, c.name, c.id, c.instance)
		}
		f.mu.Lock()
		s := f.find(c.id)
		if err == nil {
			s.node.InstanceID = next
			s.seen = time.Time{}
			s.connectedAt = time.Time{}
			s.authenticatedUntil = time.Time{}
			s.vacant = time.Time{}
			s.node.Power = "COLD"
			if next != "" {
				s.started = f.now()
				s.node.Power = "STARTING"
			}
		} else {
			s.node.Power = "UNAVAILABLE"
			if c.instance == "" {
				// Re-observe before any further changes. A confirmed cold
				// but unbootable slot must not starve a healthy spare.
				s.lost = f.now()
			}
		}
		f.mu.Unlock()
		if err != nil {
			return err
		}
	}
	return nil
}

func (f *Fleet) planPower(live map[string]string) []powerChange {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := f.now()
	// An instance change invalidates the previous generation immediately. MR
	// leases remain on the durable gateway and retain their original deadline.
	for _, s := range f.slots {
		instance := live[s.node.ID]
		if s.node.InstanceID != instance {
			if s.node.InstanceID != "" && s.node.Power != "RETIRING" {
				s.lost = now
			}
			s.seen = time.Time{}
			s.connectedAt = time.Time{}
			s.authenticatedUntil = time.Time{}
			s.started = now
			s.vacant = time.Time{}
			s.node.InstanceID = instance
		}
		switch {
		case instance == "":
			s.node.Power = "COLD"
		case s.seen.IsZero() || !now.Before(s.seen.Add(NodeLease)):
			s.node.Power = "STARTING"
		default:
			s.node.Power = "RUNNING"
		}
	}
	f.rebalance(now)
	demand := len(f.waiting) + f.verifying
	var candidates []*slot
	keep := map[*slot]bool{}
	var changes []powerChange
	for _, s := range f.slots {
		if s.build != nil {
			demand++
		}
		if s.node.Power == "STARTING" && now.Sub(maxTime(s.started, s.seen)) >= 2*time.Minute {
			// A VM can be powered on but never reach the gateway. Fence it before
			// replacing it, and prefer a different failure domain.
			s.lost = now
			s.node.Power = "RETIRING"
			changes = append(changes, powerChange{s.node.Name, s.node.ID, s.node.InstanceID})
			continue
		}
		if f.policy.RecycleSeconds > 0 && devops.PoolAllows(f.policy.Nodes, s.node.ID) {
			candidates = append(candidates, s)
		}
	}
	// Prefer busy and healthy hosts, then a fresh spare over the failed slot.
	rank := func(s *slot) int {
		switch {
		case s.ticket != "":
			return 0
		case s.node.Power == "RUNNING":
			return 1
		case s.node.Power == "STARTING":
			return 2
		case !s.lost.IsZero():
			return 4
		default:
			return 3
		}
	}
	sort.SliceStable(candidates, func(i, j int) bool { return rank(candidates[i]) < rank(candidates[j]) })
	target := f.policy.Target(demand, len(candidates))
	for _, s := range candidates[:target] {
		keep[s] = true
		if s.node.InstanceID == "" && (s.lost.IsZero() || now.Sub(s.lost) >= NodeLease) {
			changes = append(changes, powerChange{s.node.Name, s.node.ID, ""})
		}
	}
	for _, s := range f.slots {
		if s.node.InstanceID == "" || s.node.Power == "RETIRING" {
			continue
		}
		if s.ticket != "" || keep[s] {
			s.vacant = time.Time{}
			continue
		}
		if s.vacant.IsZero() {
			s.vacant = now
		}
		if now.Sub(s.vacant) < time.Duration(f.policy.RecycleSeconds)*time.Second {
			continue
		}
		s.node.Power = "RETIRING"
		changes = append(changes, powerChange{s.node.Name, s.node.ID, s.node.InstanceID})
	}
	return changes
}

func maxTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}
