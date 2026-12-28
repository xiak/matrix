package mainline

import (
	"context"
	"encoding/json"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
	iam "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
)

type PlanPolicyRevision struct {
	domain.PlanPolicy
	Scope        devops.ResourceScope `json:"scope"`
	Project      devops.ResourceID    `json:"projectId"`
	Source       string               `json:"source"`
	Platform     domain.PlanLimits    `json:"platformLimits"`
	ActivatedAt  time.Time            `json:"activatedAt,omitzero"`
	Reason       string               `json:"reason,omitempty"`
	RestoredFrom *uint64              `json:"restoredFrom,omitempty"`
}

type PlanPolicyRecord struct {
	Revision           PlanPolicyRevision
	KeyDigest          string
	RequestDigest      string
	ActivationDecision string
}

// Only an explicit project activation grant may change plan limits. Even a
// replay on an older release setup must satisfy the current two decisions.
func (l Ledger) PlanPolicy(ctx context.Context, project devops.ResourceID, a port.Authorization, version *uint64, cmd *domain.PlanPolicyCommand, key string, authorize ProjectAuthorization) (PlanPolicyRevision, error) {
	var out PlanPolicyRevision
	if a.Subject.Kind != devops.SubjectUser || port.ValidateAuthorizationForRequest(a, iam.ActionDevOpsProjectRead, iam.ResourceDevOpsProject, project) != nil {
		return out, domain.ErrPublicationDenied
	}
	var hash, request, decision string
	if cmd != nil {
		if version != nil || key == "" || cmd.Validate() != nil {
			return out, domain.ErrInvalidPlanPolicy
		}
		if l.SalesClosed || authorize == nil {
			return out, domain.ErrPublicationDenied
		}
		auth, err := authorize.require(a, iam.ActionDevOpsReleaseActivate, iam.ResourceDevOpsProject, project)
		if err != nil {
			return out, err
		}
		decision = auth.DecisionID
		raw, _ := json.Marshal(cmd)
		hash, request = domain.ContentDigest([]byte(key)), domain.ContentDigest(raw)
	} else if version != nil && *version > devops.MaximumContractInteger || key != "" {
		return out, domain.ErrInvalidPlanPolicy
	}
	err := l.Store.WithinMainline(ctx, a, func(tx Transaction, now time.Time) error {
		rec, err := tx.PlanPolicy(ctx, project, version, hash)
		if err != nil {
			return err
		}
		current := rec.Revision
		if current.Scope.TenantID != a.TenantID || current.Project != project || !current.ValidFor(a.TenantID, project) ||
			version != nil && current.Version != *version {
			return domain.ErrPublicationDenied
		}
		if cmd == nil || rec.KeyDigest != "" {
			if cmd != nil && (rec.KeyDigest != hash || rec.RequestDigest != request) {
				return domain.ErrPlanPolicyConflict
			}
			out = current
			return nil
		}
		if current.Version != *cmd.Expected || current.Digest != cmd.ExpectedDigest {
			return domain.ErrPlanPolicyConflict
		}
		var prior *domain.PlanPolicy
		if cmd.Restore != nil {
			saved, e := tx.PlanPolicy(ctx, project, cmd.Restore, "")
			if e != nil {
				return e
			}
			prior = &saved.Revision.PlanPolicy
		}
		revised, err := current.Revise(a.TenantID, project, *cmd, prior)
		if err != nil {
			return err
		}
		out = PlanPolicyRevision{PlanPolicy: revised, Scope: current.Scope, Project: project, Source: "PROJECT",
			Platform: domain.PlatformPlanLimits(), ActivatedAt: now.UTC(), Reason: cmd.Reason, RestoredFrom: cmd.Restore}
		return tx.SavePlanPolicy(ctx, PlanPolicyRecord{Revision: out, KeyDigest: hash, RequestDigest: request, ActivationDecision: decision})
	})
	if err != nil {
		return PlanPolicyRevision{}, err
	}
	return out, nil
}
