package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	devops "github.com/xiak/matrix/api/devops/v1"
	iam "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/mainline"
)

func (t mainlineTx) SoftwareRelease(ctx context.Context, pipeline devops.ResourceID, tag, key string) (mainline.SoftwareReleaseRecord, error) {
	var out mainline.SoftwareReleaseRecord
	var raw []byte
	var version uint64
	err := t.tx.QueryRow(ctx, `SELECT r.document,coalesce(r.version,0),coalesce(r.author_decision,''),r.decision_ids,
 CASE WHEN r.actor_id=$5 AND r.key_digest=$6 THEN r.key_digest ELSE '' END,coalesce(r.request_digest,'')
 FROM delivery.pipelines p
 LEFT JOIN LATERAL (
   SELECT * FROM delivery.software_release_revisions
   WHERE tenant_id=p.tenant_id AND project_id=p.project_id AND pipeline_id=p.id AND tag=$4
     AND version=coalesce(
      (SELECT version FROM delivery.software_release_revisions WHERE tenant_id=$1 AND project_id=$2
         AND pipeline_id=$3 AND tag=$4 AND actor_id=$5 AND key_digest=$6),
      (SELECT max(version) FROM delivery.software_release_revisions WHERE tenant_id=$1 AND project_id=$2 AND pipeline_id=$3 AND tag=$4))
 ) r ON true WHERE p.tenant_id=$1 AND p.project_id=$2 AND p.id=$3`,
		t.auth.TenantID, t.auth.Resource.ID, pipeline, tag, t.auth.Subject.ID, key).Scan(&raw, &version, &out.AuthorDecision, &out.Decisions, &out.KeyDigest, &out.RequestDigest)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, domain.ErrPublicationDenied
	}
	if err != nil {
		return out, err
	}
	if version == 0 {
		out.Item = domain.SoftwareRelease{SoftwareReleaseSummary: domain.SoftwareReleaseSummary{Tag: tag}, Scope: devops.ResourceScope{TenantID: t.auth.TenantID}, Project: devops.ResourceID(t.auth.Resource.ID), Pipeline: pipeline}
		return out, nil
	}
	if decodeDocument("Software release", raw, &out.Item) != nil || out.Item.Version != version || len(out.Decisions) != 5 {
		return mainline.SoftwareReleaseRecord{}, domain.ErrPublicationDenied
	}
	return out, nil
}

// Seek through the immutable first revisions before reading the current
// summary. Do not hydrate notes or fetch the per-run history for a list.
func (t mainlineTx) SoftwareReleases(ctx context.Context, pipeline devops.ResourceID, anchor string, limit int) ([]domain.SoftwareReleaseSummary, error) {
	var cutoff *time.Time
	err := t.tx.QueryRow(ctx, `SELECT r.recorded_at FROM delivery.pipelines p
  LEFT JOIN delivery.software_release_revisions r ON r.tenant_id=p.tenant_id AND r.project_id=p.project_id
      AND r.pipeline_id=p.id AND r.tag=$4 AND r.version=1
  WHERE p.tenant_id=$1 AND p.project_id=$2 AND p.id=$3`,
		t.auth.TenantID, t.auth.Resource.ID, pipeline, anchor).Scan(&cutoff)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, domain.ErrPublicationDenied
	}
	if err != nil {
		return nil, err
	}
	if anchor != "" && cutoff == nil {
		return nil, mainline.ErrStale
	}
	rows, err := t.tx.Query(ctx, `SELECT head.tag,head.version,head.recorded_at,head.document->>'state',head.document->>'title',
   (head.document->>'prerelease')::boolean,head.document->>'manifestDigest'
 FROM (
   SELECT tag,recorded_at FROM delivery.software_release_revisions
   WHERE tenant_id=$1 AND project_id=$2 AND pipeline_id=$3 AND version=1
   AND (recorded_at,tag)<(coalesce($6::timestamptz,'infinity'::timestamptz),$4)
   ORDER BY recorded_at DESC,tag DESC LIMIT $5
 ) first
 CROSS JOIN LATERAL (
   SELECT tag,version,recorded_at,document FROM delivery.software_release_revisions
   WHERE tenant_id=$1 AND project_id=$2 AND pipeline_id=$3 AND tag=first.tag
   ORDER BY version DESC LIMIT 1
 ) head ORDER BY first.recorded_at DESC,first.tag DESC`, t.auth.TenantID, t.auth.Resource.ID, pipeline, anchor, limit, cutoff)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var items []domain.SoftwareReleaseSummary
	for rows.Next() {
		var item domain.SoftwareReleaseSummary
		if err := rows.Scan(&item.Tag, &item.Version, &item.UpdatedAt, &item.State, &item.Title, &item.Prerelease, &item.ManifestDigest); err != nil {
			return nil, err
		}
		item.UpdatedAt = item.UpdatedAt.UTC()
		items = append(items, item)
	}
	return items, rows.Err()
}

func (t mainlineTx) SaveSoftwareRelease(ctx context.Context, rec mainline.SoftwareReleaseRecord) error {
	r := rec.Item
	action := iam.ActionDevOpsDistributionEdit
	if r.State == "PUBLISHED" {
		action = iam.ActionDevOpsDistributionPublish
	}
	_, err := t.tx.Exec(ctx, `INSERT INTO delivery.software_release_revisions
 (tenant_id,project_id,pipeline_id,tag,version,artifact_id,actor_id,authority,author_decision,decision_ids,request_id,key_digest,request_digest,document)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`,
		t.auth.TenantID, t.auth.Resource.ID, r.Pipeline, r.Tag, r.Version, r.ArtifactID, t.auth.Subject.ID, action, rec.AuthorDecision, rec.Decisions, t.auth.RequestID, rec.KeyDigest, rec.RequestDigest, r)
	return err
}
