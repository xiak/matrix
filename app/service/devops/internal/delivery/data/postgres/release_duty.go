package postgres

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/mainline"
)

func (t mainlineTx) DutyRecord(ctx context.Context, k domain.DutyKey, version uint64, key string) (mainline.DutyRecord, error) {
	var out mainline.DutyRecord
	var raw, basis []byte
	var actual uint64
	err := t.tx.QueryRow(ctx, `SELECT document,basis,version,CASE WHEN actor_id=$6 AND key_digest=$7 THEN key_digest ELSE '' END,request_digest
 FROM delivery.release_duty_decisions
 WHERE tenant_id=$1 AND project_id=$2 AND release_name=$3 AND channel=$4
 AND version=COALESCE(
  (SELECT version FROM delivery.release_duty_decisions WHERE tenant_id=$1 AND project_id=$2 AND release_name=$3 AND channel=$4 AND actor_id=$6 AND key_digest=$7),
  NULLIF($5::bigint,0),
  (SELECT max(version) FROM delivery.release_duty_decisions WHERE tenant_id=$1 AND project_id=$2 AND release_name=$3 AND channel=$4))`,
		t.auth.TenantID, t.auth.Resource.ID, k.Release, k.Channel, version, t.auth.Subject.ID, key).Scan(&raw, &basis, &actual, &out.KeyDigest, &out.RequestDigest)
	if errors.Is(err, pgx.ErrNoRows) {
		out.Decision.DutyKey = k
		return out, nil
	}
	if err != nil {
		return out, err
	}
	d := &out.Decision
	if decodeDocument("DutyDecision", raw, d) != nil || d.DutyKey != k || actual != d.Version || decodeDocument("DutyBasis", basis, &out.Basis) != nil {
		return mainline.DutyRecord{}, domain.ErrPublicationDenied
	}
	if key != "" {
		return out, nil
	}
	// Resolve only participants in this receipt, using project-read evidence
	// from the same release and no later than this decision.
	ids := []string{d.Actor}
	for _, term := range []*domain.DutyTerm{d.Active, d.Pending} {
		if term != nil {
			ids = append(ids, term.User, term.AssignedBy)
		}
	}
	rows, err := t.tx.Query(ctx, `SELECT DISTINCT ON (actor_id) actor_id,decision_ids[1]
 FROM delivery.release_duty_decisions
 WHERE tenant_id=$1 AND project_id=$2 AND release_name=$3 AND channel=$4 AND version<=$5 AND actor_id=ANY($6)
 ORDER BY actor_id,version DESC`, t.auth.TenantID, t.auth.Resource.ID, k.Release, k.Channel, actual, ids)
	if err != nil {
		return mainline.DutyRecord{}, err
	}
	defer rows.Close()
	out.Evidence = map[string]string{}
	for rows.Next() {
		var actor, id string
		if err := rows.Scan(&actor, &id); err != nil {
			return mainline.DutyRecord{}, err
		}
		out.Evidence[actor] = id
	}
	return out, rows.Err()
}

func (t mainlineTx) SaveDutyRecord(ctx context.Context, rec mainline.DutyRecord) error {
	d := rec.Decision
	_, err := t.tx.Exec(ctx, `INSERT INTO delivery.release_duty_decisions
 (tenant_id,project_id,release_name,channel,version,actor_id,action,authority,decision_ids,request_id,key_digest,request_digest,document,basis)
 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`, t.auth.TenantID, t.auth.Resource.ID, d.Release, d.Channel, d.Version, t.auth.Subject.ID, d.Action, mainline.DutyPermission(d.Action), rec.Decisions, t.auth.RequestID, rec.KeyDigest, rec.RequestDigest, d, rec.Basis)
	return err
}
