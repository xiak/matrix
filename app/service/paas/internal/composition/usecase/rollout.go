package usecase

import (
	"context"
	"errors"
	"reflect"
	"sync"
	"time"

	"github.com/xiak/matrix/app/service/paas/internal/composition/domain"
)

type Approval struct {
	Proposal domain.Proposal `json:"proposal"`
	Digest   string          `json:"digest"`
}
type Advance struct {
	Project     string `json:"project"`
	System      string `json:"system"`
	Environment string `json:"environment"`
	ID          string `json:"id"`
	Version     int64  `json:"version"`
	Recover     bool   `json:"recover"`
}

func (c Center) environment(ctx context.Context, project, system, env string) (Environment, error) {
	if !domain.ID(project) || !domain.ID(system) || !domain.ID(env) {
		return Environment{}, domain.Invalid
	}
	envs, err := c.Store.Load(ctx, c.Scope, project, system)
	if err != nil {
		return Environment{}, err
	}
	for _, e := range envs {
		if e.Design.Environment == env {
			return e, nil
		}
	}
	return Environment{}, domain.Unavailable
}
func (c Center) verifyInputs(ctx context.Context, e Environment, r domain.Rollout) error {
	for _, l := range e.Design.Links {
		if l.Kind != "BINDS" {
			continue
		}
		source := e.Design.Node(l.From)
		if source.Source == "CUSTOMER" {
			continue
		}
		for _, s := range r.Steps {
			if s.Unit != l.To {
				continue
			}
			found := false
			for _, b := range e.Bindings {
				if b.Target.Unit != s.Unit || b.Target.Input != l.Input || b.State != "ACTIVE" {
					continue
				}
				live, err := c.Authority.Resource(ctx, b.Resource)
				if err != nil {
					return err
				}
				if live.Version != b.Version || !live.Ready || live.ID != b.Resource {
					return domain.Replan
				}
				found = true
			}
			if !found {
				return domain.Replan
			}
		}
	}
	return nil
}
func (c Center) proposal(e Environment, p domain.Proposal) (domain.Rollout, error) {
	if e.Rollout != nil && !e.Rollout.Terminal() {
		return domain.Rollout{}, domain.Conflict
	}
	r, err := e.Design.Preview(p)
	if err != nil {
		return domain.Rollout{}, err
	}
	r.Digest = domain.Digest([]string{c.Scope.Account, c.Scope.Principal, r.Digest})
	return r, nil
}

func (c Center) candidates(ctx context.Context, d domain.Design, r domain.Rollout) error {
	for _, s := range r.Steps {
		if err := c.Authority.Candidate(ctx, d.Node(s.Unit), s); err != nil {
			return err
		}
	}
	return nil
}

func (c Center) Preview(ctx context.Context, p domain.Proposal) (domain.Rollout, error) {
	e, err := c.environment(ctx, p.Project, p.System, p.Environment)
	if err != nil {
		return domain.Rollout{}, err
	}
	r, err := c.proposal(e, p)
	if err != nil {
		return domain.Rollout{}, err
	}
	if err = c.verifyInputs(ctx, e, r); err != nil {
		return domain.Rollout{}, err
	}
	if err = c.candidates(ctx, e.Design, r); err != nil {
		return domain.Rollout{}, err
	}
	return r, nil
}

// InspectImpact replays an authorized proposal against the same environment.
// It has no journal or deployment side effects. Sample external products
// without holding database locks, then check for concurrent edits or rebinding.
func (c Center) InspectImpact(ctx context.Context, a Approval) (domain.Impact, error) {
	var fail domain.Impact
	p := a.Proposal
	read := func() (domain.Design, domain.Rollout, domain.Impact, error) {
		var d domain.Design
		var r domain.Rollout
		e, err := c.environment(ctx, p.Project, p.System, p.Environment)
		if err != nil {
			return d, r, fail, err
		}
		d = e.Design
		r, err = c.proposal(e, p)
		if err != nil {
			return d, r, fail, err
		}
		if a.Digest != r.Digest {
			return d, r, fail, domain.Replan
		}
		scope, err := d.ImpactScope(c.Scope.Account, r, e.Bindings)
		return d, r, scope, err
	}
	d, r, scope, err := read()
	if err != nil {
		return fail, err
	}
	if err = c.candidates(ctx, d, r); err != nil {
		return fail, err
	}
	// Reused dependencies can feed many inputs. Read each exact resource once.
	resources := make(map[string]domain.Instance)
	for _, b := range scope.Bindings {
		if _, ok := resources[b.Resource]; ok {
			continue
		}
		v, err := c.Authority.Resource(ctx, b.Resource)
		if err != nil {
			return fail, err
		}
		resources[b.Resource] = v
	}
	targets := make([]domain.ImpactTarget, len(scope.Targets))
	failures := make([]error, len(targets))
	var group sync.WaitGroup
	for worker := range min(4, len(targets)) {
		group.Go(func() {
			for i := worker; i < len(targets); i += 4 {
				targets[i], failures[i] = c.Authority.InspectTarget(ctx, d.Node(scope.Targets[i].Unit))
				if failures[i] != nil {
					return
				}
			}
		})
	}
	group.Wait()
	for _, failure := range failures {
		if failure != nil {
			return fail, failure
		}
	}
	_, _, current, err := read()
	if err != nil {
		return fail, err
	}
	if !reflect.DeepEqual(scope, current) {
		return fail, domain.Replan
	}
	return d.VerifyImpact(scope, targets, resources, time.Now())
}

func (c Center) Approve(ctx context.Context, key string, a Approval) (domain.Rollout, error) {
	e, err := c.environment(ctx, a.Proposal.Project, a.Proposal.System, a.Proposal.Environment)
	if err != nil {
		return domain.Rollout{}, err
	}
	if e.Rollout != nil && e.Rollout.ID == key {
		if e.Rollout.Digest != a.Digest {
			return domain.Rollout{}, domain.ReplayConflict
		}
		return c.Store.Journal(ctx, c.command("APPROVE", key, a), *e.Rollout)
	}
	r, err := c.Preview(ctx, a.Proposal)
	if err != nil {
		return domain.Rollout{}, err
	}
	if r.Digest != a.Digest {
		return domain.Rollout{}, domain.Replan
	}
	r.ID = key
	r.Version = 1
	r.State = "RUNNING"
	return c.Store.Journal(ctx, c.command("APPROVE", key, a), r)
}

// Each call records at most one transition. Persist a fence before dispatch,
// retry a lost reply under the original provider key and wait for an exact
// generation and health observation before touching another deployment.
func (c Center) Advance(ctx context.Context, key string, a Advance) (domain.Rollout, error) {
	e, err := c.environment(ctx, a.Project, a.System, a.Environment)
	if err != nil {
		return domain.Rollout{}, err
	}
	if e.Rollout == nil || e.Rollout.ID != a.ID {
		return domain.Rollout{}, domain.Unavailable
	}
	r := *e.Rollout
	cmd := c.command("ADVANCE", key, a)
	s, p := r.Pending()
	stale := a.Version != r.Version || r.Terminal()
	dispatch := !stale && !a.Recover && p != nil && p.Version != 0 && p.Operation == ""
	// A lost response must replay the recorded transition. Claim the key
	// before contacting hosting, even if a different request reuses it.
	prior, err := c.Store.AdvanceReceipt(ctx, cmd, dispatch)
	if err != nil {
		return domain.Rollout{}, err
	}
	if prior != nil {
		return *prior, nil
	}
	if stale {
		return domain.Rollout{}, domain.Conflict
	}
	undo := r.State == "RECOVERING"
	switch {
	case a.Recover:
		if err = r.Recover(); err != nil {
			return domain.Rollout{}, err
		}
	case s == nil:
		return domain.Rollout{}, domain.Conflict
	case p.Version == 0:
		if !undo {
			if err = c.verifyInputs(ctx, e, r); err != nil {
				return domain.Rollout{}, err
			}
			for _, prev := range r.Steps {
				if prev.Apply.Result != "HEALTHY" {
					continue
				}
				state, err := c.Authority.Observe(ctx, e.Design.Node(prev.Unit), prev, false)
				if err != nil {
					return domain.Rollout{}, err
				}
				if state != "HEALTHY" {
					return domain.Rollout{}, domain.Replan
				}
			}
		}
		p.Version, err = c.Authority.Fence(ctx, e.Design.Node(s.Unit), *s, undo)
		if err != nil {
			return domain.Rollout{}, err
		}
	case p.Operation == "":
		token := "center-" + domain.Digest([]any{c.Scope.Account, c.Scope.Principal, r.ID, r.Digest, s.Deployment, undo})[7:]
		p.Operation, err = c.Authority.Submit(ctx, *s, undo, token)
		if errors.Is(err, domain.Replan) {
			r.Observe(p, "REJECTED")
		} else if err != nil {
			return domain.Rollout{}, err
		}
	default:
		state, err := c.Authority.Observe(ctx, e.Design.Node(s.Unit), *s, undo)
		if err != nil {
			return domain.Rollout{}, err
		}
		if state == "" {
			return r, nil
		}
		r.Observe(p, state)
	}
	r.Version++
	return c.Store.Journal(ctx, cmd, r)
}
