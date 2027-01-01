package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/mainline"
)

func (t mainlineTx) RiskRecords(ctx context.Context, episodes []string) (map[string][]mainline.RiskRecord, error) {
	rows, err := t.tx.Query(ctx, `SELECT episode, document, version, actor_id, action, key_digest, request_digest
 FROM delivery.risk_follow_ups WHERE tenant_id=$1 AND project_id=$2 AND episode=ANY($3) ORDER BY episode, version`,
		t.auth.TenantID, t.auth.Resource.ID, episodes)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string][]mainline.RiskRecord)
	for rows.Next() {
		var rec mainline.RiskRecord
		var raw []byte
		var version uint64
		var episode, actor, action string
		if err := rows.Scan(&episode, &raw, &version, &actor, &action, &rec.KeyDigest, &rec.RequestDigest); err != nil {
			return nil, err
		}
		if decodeDocument("RiskEvent", raw, &rec.Event) != nil || rec.Event.Version != version || rec.Event.Action != action ||
			rec.Event.Actor != actor || rec.Event.Risk.Episode() != episode {
			return nil, domain.ErrPublicationDenied
		}
		out[episode] = append(out[episode], rec)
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

func (t mainlineTx) RiskReceipts(ctx context.Context, ids []string) (map[string]bool, error) {
	rows, err := t.tx.Query(ctx, `SELECT reminder_id FROM delivery.risk_read_receipts
 WHERE tenant_id=$1 AND project_id=$2 AND viewer_id=$3 AND reminder_id=ANY($4)`,
		t.auth.TenantID, t.auth.Resource.ID, t.auth.Subject.ID, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}

func (t mainlineTx) ReadRiskReminder(ctx context.Context, id string, at time.Time) error {
	_, err := t.tx.Exec(ctx, `INSERT INTO delivery.risk_read_receipts
 (tenant_id,project_id,viewer_id,reminder_id,read_at,decision_id,request_id)
 VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT DO NOTHING`,
		t.auth.TenantID, t.auth.Resource.ID, t.auth.Subject.ID, id, at, t.auth.DecisionID, t.auth.RequestID)
	return err
}

func (t mainlineTx) RiskSubscriptions(ctx context.Context) (mainline.RiskSubscriptionRecord, error) {
	var record mainline.RiskSubscriptionRecord
	var raw []byte
	err := t.tx.QueryRow(ctx, `SELECT revision, items, key_digest, request_digest FROM delivery.risk_subscription_revisions
 WHERE tenant_id=$1 AND viewer_id=$2 ORDER BY revision DESC LIMIT 1`, t.auth.TenantID, t.auth.Subject.ID).
		Scan(&record.Revision, &raw, &record.KeyDigest, &record.RequestDigest)
	if errors.Is(err, pgx.ErrNoRows) {
		record.Items = []domain.RiskSubscription{}
		return record, nil
	}
	if err != nil {
		return record, err
	}
	err = decodeDocument("RiskSubscriptions", raw, &record.Items)
	return record, err
}

func (t mainlineTx) AppendRiskSubscriptions(ctx context.Context, r mainline.RiskSubscriptionRecord) error {
	if !t.auth.List {
		if err := t.requireProject(ctx); err != nil {
			return err
		}
	}
	_, err := t.tx.Exec(ctx, `INSERT INTO delivery.risk_subscription_revisions
 (tenant_id,viewer_id,revision,items,key_digest,request_digest,decision_id,request_id)
 VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`, t.auth.TenantID, t.auth.Subject.ID, r.Revision, r.Items, r.KeyDigest, r.RequestDigest, t.auth.DecisionID, t.auth.RequestID)
	return err
}
