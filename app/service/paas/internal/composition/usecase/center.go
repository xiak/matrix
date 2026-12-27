package usecase

import (
	"context"
	"time"

	"github.com/xiak/matrix/app/service/paas/internal/composition/domain"
)

// Scope comes exclusively from the current IAM decision. Project and system
// names are local to this principal, never selectors for another account.
type Scope struct {
	Account, Principal, Decision string
}
type Command struct {
	Scope
	Action, Key, Digest string
}
type Record struct {
	Design domain.Design `json:"design"`
	Digest string        `json:"digest"`
}
type Environment struct {
	Record
	Rollout  *domain.Rollout  `json:"rollout,omitempty"`
	Live     domain.Snapshot  `json:"live"`
	Bindings []domain.Binding `json:"bindings"`
}
type System struct {
	Environments []Environment `json:"environments"`
	ObservedAt   time.Time     `json:"observedAt"`
}
type Store interface {
	AdvanceReceipt(context.Context, Command, bool) (*domain.Rollout, error)
	Journal(context.Context, Command, domain.Rollout) (domain.Rollout, error)
	Save(context.Context, Command, Record) (Record, error)
	Load(context.Context, Scope, string, string) ([]Environment, error)
	Acquire(context.Context, Command, domain.Claim) (domain.Binding, error)
	Release(context.Context, Command, domain.Release) (domain.Binding, error)
}
type Authority interface {
	InspectTarget(context.Context, domain.Node) (domain.ImpactTarget, error)
	Candidate(context.Context, domain.Node, domain.Step) error
	Fence(context.Context, domain.Node, domain.Step, bool) (uint64, error)
	Submit(context.Context, domain.Step, bool, string) (string, error)
	Observe(context.Context, domain.Node, domain.Step, bool) (string, error)
	Read(context.Context, domain.Design) (domain.Snapshot, error)
	Resource(context.Context, string) (domain.Instance, error)
	CanBindDeployment(context.Context, string) bool
}
type Center struct {
	Store     Store
	Scope     Scope
	Authority Authority
}
type Revision struct {
	Design         domain.Design `json:"design"`
	ExpectedDigest string        `json:"expectedDigest"`
}

func (c Center) Preflight(ctx context.Context, d domain.Design) (domain.Assessment, error) {
	normalized, err := d.Normalize()
	if err != nil {
		return domain.Assessment{}, err
	}
	snapshot, err := c.Authority.Read(ctx, normalized)
	if err != nil {
		return domain.Assessment{}, err
	}
	p, err := domain.Evaluate(normalized)
	if err != nil {
		return domain.Assessment{}, err
	}
	return p.Check(snapshot, time.Now()), nil
}

func (c Center) command(action, key string, value any) Command {
	return Command{Scope: c.Scope, Action: action, Key: key, Digest: domain.Digest(value)}
}

func (c Center) Revise(ctx context.Context, key string, r Revision) (Record, error) {
	a, err := c.Preflight(ctx, r.Design)
	if err != nil {
		return Record{}, err
	}
	if !a.Recordable || a.Digest != r.ExpectedDigest {
		return Record{}, domain.Replan
	}
	rec := Record{Design: a.Design, Digest: a.Digest}
	return c.Store.Save(ctx, c.command("REVISE", key, rec), rec)
}

func (c Center) Get(ctx context.Context, project, system string) (System, error) {
	if !domain.ID(project) || !domain.ID(system) {
		return System{}, domain.Invalid
	}
	envs, err := c.Store.Load(ctx, c.Scope, project, system)
	if err != nil {
		return System{}, err
	}
	for i := range envs {
		e := &envs[i]
		live, err := c.Authority.Read(ctx, e.Design)
		if err != nil {
			return System{}, err
		}
		// Resolved NEW identities are as sensitive as explicit REUSE references.
		for _, b := range e.Bindings {
			if b.State == "RELEASED" {
				continue
			}
			if _, ok := live.Instances[b.Node]; !ok {
				r, err := c.Authority.Resource(ctx, b.Resource)
				if err != nil {
					return System{}, err
				}
				live.Instances[b.Node] = r
			}
		}
		e.Live = live
	}
	return System{Environments: envs, ObservedAt: time.Now().UTC()}, nil
}

func (c Center) Acquire(ctx context.Context, key string, a domain.Acquire) (domain.Binding, error) {
	envs, err := c.Store.Load(ctx, c.Scope, a.Project, a.System)
	if err != nil {
		return domain.Binding{}, err
	}
	for _, e := range envs {
		if e.Design.Environment != a.Environment {
			continue
		}
		claim, err := e.Design.Claim(a)
		if err != nil {
			return domain.Binding{}, err
		}
		current, err := c.Authority.Resource(ctx, a.Resource)
		if err != nil {
			return domain.Binding{}, err
		}
		if !claim.Match(current) {
			return domain.Binding{}, domain.Replan
		}
		if h := claim.Consumer.Hosting; h != nil {
			if !c.Authority.CanBindDeployment(ctx, h.Deployment) {
				return domain.Binding{}, domain.Unavailable
			}
			facts, err := c.Authority.Read(ctx, domain.Design{Region: claim.Region, Nodes: []domain.Node{claim.Consumer}})
			if err != nil {
				return domain.Binding{}, err
			}
			v := facts.Deployments[claim.Consumer.Key]
			if v.Generation != h.Generation || v.Revision != h.Revision || v.Health != "HEALTHY" {
				return domain.Binding{}, domain.Replan
			}
		}
		return c.Store.Acquire(ctx, c.command("ACQUIRE", key, a), claim)
	}
	return domain.Binding{}, domain.Unavailable
}

func (c Center) Release(ctx context.Context, key string, r domain.Release) (domain.Binding, error) {
	if !domain.ID(r.ID) || r.ExpectedVersion < 1 {
		return domain.Binding{}, domain.Invalid
	}
	envs, err := c.Store.Load(ctx, c.Scope, r.Project, r.System)
	if err != nil {
		return domain.Binding{}, err
	}
	for _, e := range envs {
		for _, b := range e.Bindings {
			if b.ID != r.ID {
				continue
			}
			if _, err = c.Authority.Resource(ctx, b.Resource); err != nil {
				return domain.Binding{}, err
			}
			return c.Store.Release(ctx, c.command("RELEASE", key, r), r)
		}
	}
	return domain.Binding{}, domain.Unavailable
}
