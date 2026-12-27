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
	var version uint64
	err := t.tx.QueryRow(ctx, `
 SELECT latest.document,COALESCE(latest.version,0),COALESCE(retry.request_digest,'')
 FROM delivery.projects p LEFT JOIN LATERAL (
  SELECT version,document FROM delivery.release_flow_versions v
  WHERE v.tenant_id=p.tenant_id AND v.project_id=p.id ORDER BY version DESC LIMIT 1
 ) latest ON true
 LEFT JOIN delivery.release_flow_versions retry ON retry.tenant_id=p.tenant_id AND retry.project_id=p.id
  AND retry.actor_id=$3 AND retry.key_digest=$4
 WHERE p.tenant_id=$1 AND p.id=$2`, t.auth.TenantID, project, t.auth.Subject.ID, key).Scan(&raw, &version, &prior)
	if errors.Is(err, pgx.ErrNoRows) {
		return f, "", domain.ErrPublicationDenied
	}
	if err != nil {
		return f, "", err
	}
	if version > 0 {
		if decodeDocument("ReleaseFlow", raw, &f) != nil || f.Project != project || f.Version != version || f.Graph == nil || f.Graph.Validate(f.State != "DRAFT") != nil {
			return domain.ReleaseFlow{}, "", domain.ErrPublicationDenied
		}
	}
	return f, prior, nil
}

func (t mainlineTx) SaveRelease(ctx context.Context, f domain.ReleaseFlow, action, key, digest string, decisions []string) error {
	_, err := t.tx.Exec(ctx, `INSERT INTO delivery.release_flow_versions
  (tenant_id,project_id,version,actor_id,action,key_digest,request_digest,request_id,decision_ids,document)
  VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, t.auth.TenantID, f.Project, f.Version, t.auth.Subject.ID, action, key, digest, t.auth.RequestID, decisions, f)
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
	src.Timeline, err = t.snapshot(ctx, true)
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
