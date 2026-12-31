package postgres

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	devops "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/mainline"
)

// The immutable version and actor-specific retry receipt share one commit.
// Always read the latest version, even when the key belongs to an older edit.
func (t mainlineTx) ReleaseFlow(ctx context.Context, project devops.ResourceID, key string) (domain.ReleaseFlow, string, error) {
	f := domain.ReleaseFlow{Project: project, State: "EMPTY"}
	var raw []byte
	var prior string
	var enforced bool
	var review string
	var version uint64
	err := t.tx.QueryRow(ctx, `
 SELECT latest.document,COALESCE(latest.version,0),COALESCE(retry.request_digest,''),
    policy.project_id IS NOT NULL,
    COALESCE(CASE WHEN latest.action='APPROVE' AND latest.release_action='devops.release.review' THEN latest.decision_ids[2] END,'')
 FROM delivery.projects p LEFT JOIN LATERAL (
  SELECT version,document,action,release_action,decision_ids FROM delivery.release_flow_versions v
  WHERE v.tenant_id=p.tenant_id AND v.project_id=p.id ORDER BY version DESC LIMIT 1
 ) latest ON true
 LEFT JOIN delivery.release_permission_policies policy ON policy.tenant_id=p.tenant_id AND policy.project_id=p.id
 LEFT JOIN delivery.release_flow_versions retry ON retry.tenant_id=p.tenant_id AND retry.project_id=p.id
  AND retry.actor_id=$3 AND retry.key_digest=$4
 WHERE p.tenant_id=$1 AND p.id=$2`, t.auth.TenantID, project, t.auth.Subject.ID, key).Scan(&raw, &version, &prior, &enforced, &review)
	if errors.Is(err, pgx.ErrNoRows) {
		return f, "", domain.ErrPublicationDenied
	}
	if err != nil {
		return f, "", err
	}
	if version > 0 {
		if decodeDocument("ReleaseFlow", raw, &f) != nil || f.Project != project || f.Version != version ||
			f.Graph == nil || f.Graph.Validate(f.State != "DRAFT" || f.Template != nil) != nil ||
			f.Template != nil && !f.Template.ValidFor(t.auth.TenantID, project) || !f.ValidPlanChecks(t.auth.TenantID) || !f.ValidInventory() {
			return domain.ReleaseFlow{}, "", domain.ErrPublicationDenied
		}
	}
	f.Enforced, f.ReviewDecision = enforced, review
	return f, prior, nil
}

// Every command stores its project-read decision first. Use only the
// role-bearing command at or before the authorized version, even on retries.
func (t mainlineTx) ReleaseActorDecisions(ctx context.Context, view mainline.ReleaseView) (map[string]string, error) {
	rows, err := t.tx.Query(ctx, `
 SELECT DISTINCT ON (v.actor_id) v.actor_id,v.decision_ids[1]
 FROM (VALUES ('SAVE',$4::text),('ACTIVATE',$5),('START',$6),('APPROVE',$7)) AS role(action,id)
 JOIN LATERAL (
  SELECT actor_id,decision_ids,version FROM delivery.release_flow_versions
  WHERE tenant_id=$1 AND project_id=$2 AND version<=$3 AND actor_id=role.id AND action=role.action
  ORDER BY version DESC LIMIT 1
 ) v ON role.id<>''
 ORDER BY v.actor_id,v.version DESC`, t.auth.TenantID, view.Project, view.Version, view.Author, view.ActivatedBy, view.StartedBy, view.ApprovedBy)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	evidence := map[string]string{}
	for rows.Next() {
		var id, decision string
		if err := rows.Scan(&id, &decision); err != nil {
			return nil, err
		}
		evidence[id] = decision
	}
	return evidence, rows.Err()
}

// A pending rollback or an unresolved deployment must finish under the
// authority that admitted it. The serializable transaction also read the
// latest graph and policy, so concurrent legacy writes conflict.
func (t mainlineTx) EnforceRelease(ctx context.Context, project devops.ResourceID, version uint64, key string, decisions []string) error {
	tag, err := t.tx.Exec(ctx, `INSERT INTO delivery.release_permission_policies
   (tenant_id,project_id,version,actor_id,key_digest,request_id,decision_ids)
 SELECT $1,$2,$3,$4,$5,$6,$7 WHERE NOT EXISTS (
   SELECT FROM delivery.pipelines p
   JOIN delivery.mainline_history h ON h.tenant_id=p.tenant_id AND h.pipeline_id=p.id
   WHERE p.tenant_id=$1 AND p.project_id=$2
    AND (h.phase IN ('DEPLOYING','ROLLING_BACK') OR (
       h.phase IN ('DEPLOYED','DEPLOY_FAILED') AND EXISTS (
         SELECT FROM delivery.rollback_requests r WHERE r.tenant_id=h.tenant_id
           AND r.pipeline_id=h.pipeline_id AND r.run_id=h.run_id)))
    AND NOT EXISTS (SELECT FROM delivery.mainline_history newer
      WHERE newer.tenant_id=h.tenant_id AND newer.pipeline_id=h.pipeline_id
        AND newer.run_id=h.run_id AND newer.version>h.version))
 ON CONFLICT DO NOTHING`, t.auth.TenantID, project, version, t.auth.Subject.ID, key, t.auth.RequestID, decisions)
	if err != nil || tag.RowsAffected() == 1 {
		return err
	}
	var same bool
	err = t.tx.QueryRow(ctx, `SELECT EXISTS (SELECT FROM delivery.release_permission_policies
    WHERE tenant_id=$1 AND project_id=$2 AND version=$3 AND actor_id=$4 AND key_digest=$5)`,
		t.auth.TenantID, project, version, t.auth.Subject.ID, key).Scan(&same)
	if err == nil && !same {
		return mainline.ErrStale
	}
	return err
}

func (t mainlineTx) SaveRelease(ctx context.Context, f domain.ReleaseFlow, action, key, digest string, decisions []string) error {
	var permission string
	if f.Enforced {
		permission = string(mainline.ReleasePermissionFor(action))
	}
	_, err := t.tx.Exec(ctx, `INSERT INTO delivery.release_flow_versions
  (tenant_id,project_id,version,actor_id,action,key_digest,request_digest,request_id,decision_ids,document,release_action)
  VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,NULLIF($11,''))`, t.auth.TenantID, f.Project, f.Version, t.auth.Subject.ID, action, key, digest, t.auth.RequestID, decisions, f, permission)
	return err
}

func (t mainlineTx) ReleaseSource(ctx context.Context, project devops.ResourceID, read port.Authorization, released devops.ResourceID) (mainline.ReleaseSource, error) {
	var src mainline.ReleaseSource
	var origin, external string
	err := t.tx.QueryRow(ctx, `
 SELECT b.document#>>'{spec,repositoryPath}',c.document#>>'{spec,endpointOrigin}',b.external_repository_id
 FROM delivery.pipelines p
 JOIN delivery.repository_bindings b ON b.tenant_id=p.tenant_id AND b.id=p.repository_binding_id
 JOIN delivery.source_connections c ON c.tenant_id=b.tenant_id AND c.id=b.source_connection_id
 WHERE p.tenant_id=$1 AND p.project_id=$2 AND p.id=$3`, t.auth.TenantID, project, read.Resource.ID).Scan(&src.Repository, &origin, &external)
	if errors.Is(err, pgx.ErrNoRows) {
		return src, domain.ErrPublicationDenied
	}
	if err != nil {
		return src, err
	}
	src.SourceID = domain.ContentDigest([]byte(origin + "\x00" + external))
	t.auth = read
	src.Timeline, err = t.snapshot(ctx, true, "")
	if err != nil || len(src.Timeline.Deliveries) == 0 {
		return src, err
	}
	// Newer pushes must not erase completed deployments in an already
	// released batch. An overtaken, unpublished intent is never resurrected.
	run := src.Timeline.Deliveries[0].Candidate.RunID
	for i, d := range src.Timeline.Deliveries {
		if released == d.Candidate.RunID && d.Handoff != (domain.Handoff{}) {
			run = released
			src.Timeline.Deliveries = src.Timeline.Deliveries[i:]
			break
		}
	}
	src.Evidence, err = t.FlowEvidence(ctx, nil, []devops.ResourceID{run})
	return src, err
}

// RESET deliberately drops the plan from the live graph. Locate the latest
// recorded decision for this release independently of the current graph.
func (t mainlineTx) LastPlannedBatch(ctx context.Context, release string) (mainline.BatchRecord, error) {
	var b mainline.BatchRecord
	var raw []byte
	var version uint64
	err := t.tx.QueryRow(ctx, `SELECT r.version, r.document, r.recorded_at,
 EXISTS (SELECT 1 FROM delivery.release_flow_versions newer
   WHERE newer.tenant_id=r.tenant_id AND newer.project_id=r.project_id AND newer.version>r.version)
 FROM delivery.release_flow_versions r
 WHERE r.tenant_id=$1 AND r.project_id=$2 AND r.document#>>'{plan,release}'=$3
 ORDER BY r.version DESC LIMIT 1`, t.auth.TenantID, t.auth.Resource.ID, release).Scan(&version, &raw, &b.At, &b.Archived)
	if errors.Is(err, pgx.ErrNoRows) {
		return b, nil
	}
	if err != nil {
		return b, err
	}
	f := &b.Flow
	if decodeDocument("ReleaseFlow", raw, f) != nil || f.Version != version || string(f.Project) != t.auth.Resource.ID ||
		f.Plan == nil || f.Plan.Release != release || f.Graph == nil ||
		f.Template != nil && !f.Template.ValidFor(t.auth.TenantID, f.Project) || f.Graph.Validate(true) != nil || !f.ValidPlanChecks(t.auth.TenantID) || !f.ValidInventory() {
		return mainline.BatchRecord{}, domain.ErrPublicationDenied
	}
	return b, nil
}
