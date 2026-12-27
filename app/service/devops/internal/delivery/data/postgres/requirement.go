package postgres

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	devops "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/mainline"
)

// A retry reads its own immutable receipt, even after later edits. A new
// command always uses the current head, never a caller-selected revision.
func (t mainlineTx) Requirement(ctx context.Context, id string, version uint64, key string) (mainline.RequirementRecord, error) {
	var out mainline.RequirementRecord
	var raw []byte
	var v uint64
	err := t.tx.QueryRow(ctx, `SELECT r.document,coalesce(r.version,0),coalesce(r.owner_decision,''),r.decision_ids,
 CASE WHEN r.key_digest=$6 AND r.actor_id=$5 THEN r.key_digest ELSE '' END,
 coalesce(r.request_digest,'')
 FROM delivery.projects p
 LEFT JOIN LATERAL (
   SELECT * FROM delivery.requirement_revisions
   WHERE tenant_id=p.tenant_id AND project_id=p.id AND requirement_id=$3
   AND version=COALESCE(
      (SELECT version FROM delivery.requirement_revisions WHERE tenant_id=p.tenant_id AND project_id=p.id AND requirement_id=$3 AND actor_id=$5 AND key_digest=$6),
      NULLIF($4::bigint,0),
      (SELECT max(version) FROM delivery.requirement_revisions WHERE tenant_id=p.tenant_id AND project_id=p.id AND requirement_id=$3))
 ) r ON true WHERE p.tenant_id=$1 AND p.id=$2`,
		t.auth.TenantID, t.auth.Resource.ID, id, version, t.auth.Subject.ID, key).Scan(&raw, &v, &out.OwnerDecision, &out.Decisions, &out.KeyDigest, &out.RequestDigest)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, domain.ErrPublicationDenied
	}
	if err != nil {
		return out, err
	}
	if v == 0 {
		out.Item = domain.Requirement{RequirementSummary: domain.RequirementSummary{ID: id}, Project: devops.ResourceID(t.auth.Resource.ID), Scope: devops.ResourceScope{TenantID: t.auth.TenantID}}
		return out, nil
	}
	r := &out.Item
	if decodeDocument("Requirement", raw, r) != nil || r.ID != id || r.Version != v || string(r.Project) != t.auth.Resource.ID || r.Scope.TenantID != t.auth.TenantID || len(out.Decisions) < 3 || r.Changes == nil || len(r.Changes) > 8 {
		return mainline.RequirementRecord{}, domain.ErrPublicationDenied
	}
	return out, nil
}

// Filtering by a name or link may never resurrect a superseded revision.
// The anti-join checks newer revisions regardless of their release name.
const currentRequirements = ` FROM delivery.requirement_revisions r
 WHERE tenant_id=$1 AND project_id=$2 AND requirement_id>$3
 AND NOT EXISTS (SELECT 1 FROM delivery.requirement_revisions newer
   WHERE newer.tenant_id=r.tenant_id AND newer.project_id=r.project_id
    AND newer.requirement_id=r.requirement_id AND newer.version>r.version)`

// The release gate needs immutable references and their schedule. Never
// transfer design notes, reasons or identities to a polling executor.
func (t mainlineTx) ReleaseRequirements(ctx context.Context, project devops.ResourceID, release string) ([]domain.Requirement, error) {
	rows, err := t.tx.Query(ctx, `SELECT tenant_id,project_id,requirement_id,version,document->>'release',
        document->>'state',document->>'plannedAt',document->'changes'`+currentRequirements+
		` AND document->>'release'=$4 ORDER BY requirement_id LIMIT $5`,
		t.auth.TenantID, project, "", release, domain.MaximumPlannedRequirements+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var heads []domain.Requirement
	for rows.Next() {
		var r domain.Requirement
		var at string
		var raw []byte
		if err := rows.Scan(&r.Scope.TenantID, &r.Project, &r.ID, &r.Version, &r.Release, &r.State, &at, &raw); err != nil {
			return nil, err
		}
		// PostgreSQL timestamptz rounds to microseconds. Preserve a planned
		// time just before the exclusive close when comparing boundaries.
		if r.PlannedAt.UnmarshalText([]byte(at)) != nil || decodeDocument("Requirement changes", raw, &r.Changes) != nil ||
			r.Changes == nil || len(r.Changes) > 8 {
			return nil, domain.ErrPublicationDenied
		}
		heads = append(heads, r)
	}
	return heads, rows.Err()
}

func (t mainlineTx) Requirements(ctx context.Context, after string, q mainline.RequirementFilter, limit int) ([]domain.RequirementSummary, error) {
	var exists bool
	if err := t.tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM delivery.projects WHERE tenant_id=$1 AND id=$2)`, t.auth.TenantID, t.auth.Resource.ID).Scan(&exists); err != nil {
		return nil, err
	}
	if !exists {
		return nil, domain.ErrPublicationDenied
	}
	rows, err := t.tx.Query(ctx, `SELECT requirement_id,version,document->>'title',document->>'release',
 document->>'plannedAt',document->>'state',recorded_at`+currentRequirements+
		` AND ($4::text='' OR document->>'release'=$4)
   AND ($5::text='' OR document->'changes' @> jsonb_build_array(jsonb_build_object('runId',$5::text,'pipelineId',$6::text)))
 ORDER BY requirement_id LIMIT $7`, t.auth.TenantID, t.auth.Resource.ID, after, q.Release, q.Run, q.Pipeline, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.RequirementSummary
	for rows.Next() {
		var item domain.RequirementSummary
		var at string
		if err := rows.Scan(&item.ID, &item.Version, &item.Title, &item.Release, &at, &item.State, &item.UpdatedAt); err != nil {
			return nil, err
		}
		if item.PlannedAt.UnmarshalText([]byte(at)) != nil {
			return nil, domain.ErrPublicationDenied
		}
		item.PlannedAt, item.UpdatedAt = item.PlannedAt.UTC(), item.UpdatedAt.UTC()
		out = append(out, item)
	}
	return out, rows.Err()
}

func (t mainlineTx) SaveRequirement(ctx context.Context, rec mainline.RequirementRecord) error {
	r := rec.Item
	_, err := t.tx.Exec(ctx, `INSERT INTO delivery.requirement_revisions(tenant_id,project_id,requirement_id,version,actor_id,action,authority,owner_decision,decision_ids,request_id,key_digest,request_digest,document,acceptance)
 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`,
		t.auth.TenantID, t.auth.Resource.ID, r.ID, r.Version, t.auth.Subject.ID, r.Action, mainline.RequirementPermission(r.Action), rec.OwnerDecision, rec.Decisions, t.auth.RequestID, rec.KeyDigest, rec.RequestDigest, r, rec.Acceptance)
	return err
}
