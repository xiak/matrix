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
	out, err := l.assessRelease(ctx, project, release, a, authorize, releaseRequest{})
	return out.report, err
}

func (l Ledger) ReconcileRelease(ctx context.Context, project devops.ResourceID, release, digest string, a port.Authorization, authorize ProjectAuthorization) (domain.ReleaseIntegration, error) {
	if devops.ValidateDigest("reconcile", digest) != nil {
		return domain.ReleaseIntegration{}, domain.ErrInvalidRequirement
	}
	out, err := l.assessRelease(ctx, project, release, a, authorize, releaseRequest{reconcile: digest})
	return out.report, err
}

func (l Ledger) StartJointCheck(ctx context.Context, project devops.ResourceID, a port.Authorization, authorize ProjectAuthorization, c domain.JointCommand, key string) (domain.ReleaseIntegration, error) {
	if key == "" || !c.Valid() {
		return domain.ReleaseIntegration{}, domain.ErrInvalidRequirement
	}
	if l.SalesClosed || a.Subject.Kind != devops.SubjectUser || devops.ValidateSubjectRef(a.Subject) != nil {
		return domain.ReleaseIntegration{}, domain.ErrPublicationDenied
	}
	out, err := l.assessRelease(ctx, project, c.Release, a, authorize, releaseRequest{joint: &c, key: domain.ContentDigest([]byte(key))})
	return out.report, err
}

type releaseRequest struct {
	joint                   *domain.JointCommand
	seal                    *domain.SealCommand
	key, request, reconcile string
}

type releaseResult struct {
	report   domain.ReleaseIntegration
	baseline domain.SourceBaseline
}

func (l Ledger) assessRelease(ctx context.Context, project devops.ResourceID, release string, a port.Authorization, authorize ProjectAuthorization, q releaseRequest) (releaseResult, error) {
	var none, out releaseResult
	c, key, reconcile := q.joint, q.key, q.reconcile
	if !domain.ValidRequirementRelease(release) {
		return none, domain.ErrInvalidRequirement
	}
	access, err := requirementAccess(a, project, authorize)
	if err != nil {
		return none, err
	}
	var set domain.IntegrationSet
	var at time.Time
	var rec BaselineRecord
	var duty domain.DutyDecision
	var ids, firstSeal integrationDecisions
	if q.seal != nil {
		if err := firstSeal.sealRights(a, project, authorize); err != nil {
			return none, err
		}
	}
	err = l.Store.WithinMainline(ctx, a, func(tx Transaction, now time.Time) error {
		at = now
		var e error
		if q.seal != nil {
			lane := domain.IntegrationSet{Scope: devops.ResourceScope{TenantID: a.TenantID}, Project: project, Release: release}
			rec, duty, e = q.sealContext(ctx, tx, lane, a.Subject)
			if e != nil || rec.KeyDigest != "" {
				return e
			}
		}
		set, e = integrationSet(ctx, tx, a.TenantID, project, release)
		return e
	})
	if err != nil {
		return none, err
	}
	if rec.KeyDigest != "" {
		if err := authorizeBaseline(rec.Baseline, a, access, authorize); err != nil {
			return none, err
		}
		return releaseResult{baseline: rec.Baseline}, nil
	}
	if err := ids.check(a, access, project, authorize, set.Inputs, nil, c != nil); err != nil {
		return none, err
	}
	if q.seal != nil {
		ids = append(ids, firstSeal...)
		if err := distinctDecisions(ids); err != nil {
			return none, err
		}
		if err := set.CheckSeal(*q.seal, rec.Baseline, duty, a.Subject, at); err != nil {
			return none, err
		}
	}
	if reconcile != "" && !slices.ContainsFunc(set.Inputs, func(v domain.IntegrationInput) bool { return v.Item().Status == "MERGED" }) {
		return none, ErrStale
	}
	items, observed, _ := l.observeIntegration(ctx, set.Inputs, true, reconcile != "")
	if ctx.Err() != nil {
		return none, ctx.Err()
	}
	if len(set.Inputs) == 0 {
		if c != nil {
			return none, ErrStale
		}
		out.report, err = set.Assess(items, at)
		return out, err
	}
	var report domain.ReleaseIntegration
	if err := ids.check(a, access, project, authorize, set.Inputs, nil, c != nil); err != nil {
		return none, err
	}
	if q.seal != nil {
		if err := ids.sealRights(a, project, authorize); err != nil {
			return none, err
		}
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
		report, e = current.Assess(items, now)
		if e != nil {
			return e
		}
		if reconcile != "" {
			if report.Digest != reconcile {
				return ErrStale
			}
			report.Reconciliation, e = current.Reconcile(report, observed)
			if e != nil {
				return e
			}
			if report.JointDigest() != "" {
				prior, e := tx.JointCheck(ctx, report, nil, "", ids)
				if e != nil {
					return e
				}
				report.CompareJoint(prior)
			}
			if q.seal != nil {
				out.baseline, e = q.sealReviewed(ctx, tx, current, a.Subject, report, ids)
			}
			return e
		}
		var plan *domain.JointPlan
		if c != nil {
			q, err := report.PlanJoint(*c)
			if err != nil {
				return err
			}
			plan = &q
		}
		if report.Status == "READY" && len(report.Items) >= 2 {
			report.Joint, e = tx.JointCheck(ctx, report, plan, key, ids)
		}
		return e
	})
	if err != nil {
		return none, err
	}
	out.report = report
	return out, nil
}
