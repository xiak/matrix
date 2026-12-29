package postgres

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/mainline"
)

func (t mainlineTx) BaselineRecord(ctx context.Context, k domain.DutyKey, version uint64, key string) (mainline.BaselineRecord, error) {
	var out mainline.BaselineRecord
	var raw []byte
	var actual uint64
	var digest string
	err := t.tx.QueryRow(ctx, `SELECT document,version,digest,CASE WHEN actor_id=$6 AND key_digest=$7 THEN key_digest ELSE '' END,request_digest
 FROM delivery.source_baselines
 WHERE tenant_id=$1 AND project_id=$2 AND release_name=$3 AND channel=$4
 AND version=COALESCE(
  (SELECT version FROM delivery.source_baselines WHERE tenant_id=$1 AND project_id=$2 AND release_name=$3 AND channel=$4 AND actor_id=$6 AND key_digest=$7),
  NULLIF($5::bigint,0),
  (SELECT max(version) FROM delivery.source_baselines WHERE tenant_id=$1 AND project_id=$2 AND release_name=$3 AND channel=$4))`,
		t.auth.TenantID, t.auth.Resource.ID, k.Release, k.Channel, version, t.auth.Subject.ID, key).Scan(&raw, &actual, &digest, &out.KeyDigest, &out.RequestDigest)
	if errors.Is(err, pgx.ErrNoRows) {
		out.Baseline.DutyKey = k
		return out, nil
	}
	if err != nil {
		return out, err
	}
	b := &out.Baseline
	if decodeDocument("SourceBaseline", raw, b) != nil || b.DutyKey != k || b.Version != actual || b.Digest != digest || !b.Valid() {
		return mainline.BaselineRecord{}, domain.ErrPublicationDenied
	}
	return out, nil
}

func (t mainlineTx) SaveBaseline(ctx context.Context, rec mainline.BaselineRecord) error {
	b := rec.Baseline
	if b.Actor != t.auth.Subject.ID || !b.Valid() {
		return domain.ErrPublicationDenied
	}
	_, err := t.tx.Exec(ctx, `INSERT INTO delivery.source_baselines
 (tenant_id,project_id,release_name,channel,version,duty_version,actor_id,decision_ids,request_id,key_digest,request_digest,digest,document)
 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`,
		t.auth.TenantID, t.auth.Resource.ID, b.Release, b.Channel, b.Version, b.DutyVersion, t.auth.Subject.ID, rec.Decisions, t.auth.RequestID, rec.KeyDigest, rec.RequestDigest, b.Digest, b)
	return err
}
