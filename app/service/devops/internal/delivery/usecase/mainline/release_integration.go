package mainline

import (
	"context"
	"slices"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
)

// Read one complete version with the project's current limits. Both reads
// use the same predicates. Never assemble a version by paging the console.
func integrationSet(ctx context.Context, tx Transaction, tenant devops.TenantID, project devops.ResourceID, release string) (domain.IntegrationSet, error) {
	set := domain.IntegrationSet{Scope: devops.ResourceScope{TenantID: tenant}, Project: project, Release: release}
	rec, err := tx.PlanPolicy(ctx, project, nil, "")
	if err != nil {
		return set, err
	}
	policy := rec.Revision
	if policy.Scope != set.Scope || policy.Project != project || !policy.ValidFor(tenant, project) {
		return set, domain.ErrPublicationDenied
	}
	set.Policy = policy.PlanPolicy
	set.Members, set.Decisions, err = tx.IntegrationMembers(ctx, release, set.Policy.Limits.MaxRequirements+1)
	if err != nil {
		return set, err
	}
	links, _, err := set.Selection()
	if err != nil || len(links) == 0 {
		return set, err
	}
	set.Inputs, err = tx.IntegrationInputs(ctx, links)
	if err != nil {
		return set, err
	}
	if len(set.Inputs) != len(links) {
		return set, domain.ErrRequirementConflict
	}
	for i, row := range set.Inputs {
		if row.Change != links[i] || row.Probe.Scope != set.Scope {
			return set, domain.ErrPublicationDenied
		}
	}
	return set, nil
}

func (l Ledger) ReleaseIntegration(ctx context.Context, project devops.ResourceID, release string, a port.Authorization, authorize ProjectAuthorization) (domain.ReleaseIntegration, error) {
	var none domain.ReleaseIntegration
	if !domain.ValidRequirementRelease(release) {
		return none, domain.ErrInvalidRequirement
	}
	access, err := requirementAccess(a, project, authorize)
	if err != nil {
		return none, err
	}
	var set domain.IntegrationSet
	var at time.Time
	err = l.Store.WithinMainline(ctx, a, func(tx Transaction, now time.Time) error {
		var e error
		at = now
		set, e = integrationSet(ctx, tx, a.TenantID, project, release)
		return e
	})
	if err != nil {
		return none, err
	}
	var ids integrationDecisions
	if err := ids.check(a, access, project, authorize, set.Inputs, nil); err != nil {
		return none, err
	}
	items, _ := l.observeIntegration(ctx, set.Inputs, true)
	if ctx.Err() != nil {
		return none, ctx.Err()
	}
	if len(set.Inputs) > 0 {
		if err := ids.check(a, access, project, authorize, set.Inputs, nil); err != nil {
			return none, err
		}
		err = l.Store.WithinMainline(ctx, a, func(tx Transaction, now time.Time) error {
			current, e := integrationSet(ctx, tx, a.TenantID, project, release)
			if e != nil {
				return e
			}
			if current.Policy != set.Policy || !slices.Equal(current.Inputs, set.Inputs) || !slices.Equal(current.Decisions, set.Decisions) ||
				!slices.EqualFunc(current.Members, set.Members, func(x, y domain.Requirement) bool {
					return x.RequirementSummary == y.RequirementSummary && x.Owner == y.Owner && slices.Equal(x.Changes, y.Changes)
				}) {
				return ErrStale
			}
			at = now
			return nil
		})
		if err != nil {
			return none, err
		}
	}
	return set.Assess(items, at)
}
