package postgres

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	devops "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/mainline"
)

// A missing head inherits platform limits only for an existing project.
// Reading version zero explicitly never follows the current pointer.
func (t mainlineTx) PlanPolicy(ctx context.Context, project devops.ResourceID, version *uint64, key string) (mainline.PlanPolicyRecord, error) {
	var rec mainline.PlanPolicyRecord
	r := &rec.Revision
	var raw []byte
	var found uint64
	err := t.tx.QueryRow(ctx, `SELECT h.document,coalesce(h.version,0),
        CASE WHEN h.key_digest=$5 AND h.actor_id=$4 THEN h.key_digest ELSE '' END,coalesce(h.request_digest,'')
      FROM delivery.projects p LEFT JOIN LATERAL (
        SELECT version,document,key_digest,actor_id,request_digest FROM delivery.plan_policy_revisions
        WHERE tenant_id=p.tenant_id AND project_id=p.id
          AND version=coalesce($3::bigint,
              (SELECT version FROM delivery.plan_policy_revisions WHERE tenant_id=p.tenant_id AND project_id=p.id AND actor_id=$4 AND key_digest=$5),
              (SELECT max(version) FROM delivery.plan_policy_revisions WHERE tenant_id=p.tenant_id AND project_id=p.id))
      ) h ON true WHERE p.tenant_id=$1 AND p.id=$2`, t.auth.TenantID, project, version, t.auth.Subject.ID, key).
		Scan(&raw, &found, &rec.KeyDigest, &rec.RequestDigest)
	if errors.Is(err, pgx.ErrNoRows) {
		return rec, domain.ErrPublicationDenied
	}
	if err != nil {
		return rec, err
	}
	if found == 0 {
		if version != nil && *version != 0 {
			return rec, domain.ErrPlanPolicyMissing
		}
		r.Scope.TenantID, r.Project, r.Source = t.auth.TenantID, project, "PLATFORM"
		r.Platform = domain.PlatformPlanLimits()
		r.PlanPolicy = domain.NewPlanPolicy(t.auth.TenantID, project, 0, r.Platform)
		return rec, nil
	}
	if decodeDocument("PlanPolicyRevision", raw, r) != nil || r.Version != found || r.Scope.TenantID != t.auth.TenantID || r.Project != project ||
		r.Source != "PROJECT" || r.Platform != domain.PlatformPlanLimits() || !r.ValidFor(t.auth.TenantID, project) || r.ActivatedAt.IsZero() ||
		r.Reason == "" || r.RestoredFrom != nil && *r.RestoredFrom >= r.Version {
		return mainline.PlanPolicyRecord{}, domain.ErrPublicationDenied
	}
	return rec, nil
}

func (t mainlineTx) SavePlanPolicy(ctx context.Context, rec mainline.PlanPolicyRecord) error {
	r := rec.Revision
	_, err := t.tx.Exec(ctx, `INSERT INTO delivery.plan_policy_revisions
        (tenant_id,project_id,version,actor_id,read_decision,activation_decision,request_id,key_digest,request_digest,document)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
		t.auth.TenantID, t.auth.Resource.ID, r.Version, t.auth.Subject.ID, t.auth.DecisionID, rec.ActivationDecision, t.auth.RequestID, rec.KeyDigest, rec.RequestDigest, r)
	return err
}
