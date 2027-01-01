package postgres

import (
	"context"

	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/mainline"
)

func (t mainlineTx) RiskRecords(ctx context.Context, episode string) ([]mainline.RiskRecord, error) {
	rows, err := t.tx.Query(ctx, `SELECT document, version, actor_id, action, key_digest, request_digest
 FROM delivery.risk_follow_ups WHERE tenant_id=$1 AND project_id=$2 AND episode=$3 ORDER BY version`,
		t.auth.TenantID, t.auth.Resource.ID, episode)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []mainline.RiskRecord
	for rows.Next() {
		var rec mainline.RiskRecord
		var raw []byte
		var version uint64
		var actor, action string
		if err := rows.Scan(&raw, &version, &actor, &action, &rec.KeyDigest, &rec.RequestDigest); err != nil {
			return nil, err
		}
		if decodeDocument("RiskEvent", raw, &rec.Event) != nil || rec.Event.Version != version || rec.Event.Action != action ||
			rec.Event.Actor != actor || rec.Event.Risk.Episode() != episode {
			return nil, domain.ErrPublicationDenied
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

func (t mainlineTx) AppendRiskRecord(ctx context.Context, episode string, r mainline.RiskRecord) error {
	_, err := t.tx.Exec(ctx, `INSERT INTO delivery.risk_follow_ups
 (tenant_id,project_id,episode,version,actor_id,action,authority,decision_ids,request_id,key_digest,request_digest,document,recorded_at)
 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`, t.auth.TenantID, t.auth.Resource.ID, episode, r.Event.Version, t.auth.Subject.ID, r.Event.Action,
		mainline.RiskPermission(r.Event.Action), r.Decisions, t.auth.RequestID, r.KeyDigest, r.RequestDigest, r.Event, r.Event.RecordedAt)
	return err
}
