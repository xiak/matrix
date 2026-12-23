package exchange

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	auditv1 "github.com/xiak/matrix/api/audit/v1"
	domain "github.com/xiak/matrix/app/service/audit/internal/domain/exchange"
)

// Every item is frozen at start. No live target, transport, checkpoint or
// receipt participates in a rebuild. Never follow rows arriving after start.
func rebuild(ctx context.Context, tx pgx.Tx, p domain.Principal, r auditv1.ExchangeRequest) (string, error) {
	name := domain.Name(r)
	id := r.ReplayID
	if r.Command == "startReplay" {
		var running bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM exchange.replays WHERE scope=`+current+` AND producer=$1
    AND subscription=$2 AND revision=$3 AND state='RUNNING' AND expires_at>clock_timestamp())`, r.Producer, name, int64(r.Revision)).Scan(&running); err != nil {
			return "", err
		}
		if running {
			return "", domain.ErrConflict
		}
		err := tx.QueryRow(ctx, `INSERT INTO exchange.replays(scope,producer,subscription,actor,revision)
    VALUES(`+current+`,$1,$2,$3,$4) RETURNING id::text`, r.Producer, name, p.User, int64(r.Revision)).Scan(&id)
		if err != nil {
			return "", err
		}
		tag, err := tx.Exec(ctx, `INSERT INTO exchange.replay_manifest(scope,replay_id,ordinal,event_id,digest)
    SELECT `+current+`,$3::uuid,row_number() OVER(ORDER BY enqueued_at,id),event_id,digest FROM (
      SELECT d.id,d.event_id,d.enqueued_at,a.digest FROM exchange.deliveries d
      JOIN exchange.accepted a USING(scope,producer,event_id)
      WHERE d.scope=`+current+` AND d.producer=$1 AND d.subscription=$2 AND d.state<>'QUARANTINED'
      ORDER BY d.enqueued_at DESC,d.id DESC LIMIT $4) selected`, r.Producer, name, id, r.ReplayLimit)
		if err != nil {
			return "", err
		}
		if tag.RowsAffected() == 0 {
			return "", domain.ErrConflict
		}
		return id, nil
	}
	var active bool
	err := tx.QueryRow(ctx, `SELECT state='RUNNING' AND expires_at>clock_timestamp() AND revision=$5
  FROM exchange.replays WHERE scope=`+current+` AND producer=$1 AND subscription=$2 AND actor=$3 AND id::text=$4 FOR UPDATE`,
		r.Producer, name, p.User, id, int64(r.Revision)).Scan(&active)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !active) {
		return "", domain.ErrConflict
	}
	if err != nil {
		return "", err
	}
	if r.Command == "cancelReplay" {
		_, err = tx.Exec(ctx, `UPDATE exchange.replays SET state='CANCELLED' WHERE scope=`+current+` AND id=$1::uuid`, id)
		return id, err
	}
	if err := budget(ctx, tx, r, true); err != nil {
		return "", err
	}
	var selected, written int
	err = tx.QueryRow(ctx, `WITH batch AS (
    SELECT m.* FROM exchange.replay_manifest m LEFT JOIN exchange.rebuilt b USING(scope,replay_id,ordinal)
    WHERE m.scope=`+current+` AND m.replay_id=$1::uuid AND b.ordinal IS NULL ORDER BY ordinal LIMIT $2
 ), copied AS (
    INSERT INTO exchange.rebuilt(scope,replay_id,ordinal,content)
    SELECT m.scope,m.replay_id,m.ordinal,a.content FROM batch m
    JOIN exchange.accepted a ON a.scope=m.scope AND a.producer=$3 AND a.event_id=m.event_id
    JOIN exchange.deliveries d ON d.scope=a.scope AND d.producer=a.producer AND d.event_id=a.event_id AND d.subscription=$4
    WHERE d.state<>'QUARANTINED' AND m.digest=a.digest AND a.digest=encode(sha256(a.content),'hex')
    RETURNING ordinal
 ) SELECT (SELECT count(*) FROM batch),count(*) FROM copied`, id, domain.ReplayBatch, r.Producer, name).Scan(&selected, &written)
	if err != nil {
		return "", err
	}
	if selected != written || selected == 0 {
		return "", domain.ErrConflict
	}
	_, err = tx.Exec(ctx, `UPDATE exchange.replays SET state='COMPLETE' WHERE scope=`+current+` AND id=$1::uuid AND NOT EXISTS(
    SELECT FROM exchange.replay_manifest m LEFT JOIN exchange.rebuilt b USING(scope,replay_id,ordinal)
    WHERE m.scope=`+current+` AND replay_id=$1::uuid AND (b.ordinal IS NULL OR encode(sha256(b.content),'hex')<>m.digest))`, id)
	return id, err
}

func replayStatus(ctx context.Context, tx pgx.Tx, p domain.Principal, r auditv1.ExchangeRequest, s domain.Subscription) (*auditv1.ExchangeReplay, error) {
	var v auditv1.ExchangeReplay
	err := tx.QueryRow(ctx, `WITH last_job AS (
   SELECT * FROM exchange.replays WHERE scope=`+current+` AND producer=$1 AND subscription=$2 AND actor=$3
   AND ($4='' OR id::text=$4) ORDER BY created_at DESC LIMIT 1)
   SELECT j.id::text,CASE WHEN j.state='RUNNING' AND j.revision<>$5 THEN 'INVALIDATED'
   WHEN j.state='RUNNING' AND j.expires_at<=clock_timestamp() THEN 'EXPIRED' ELSE j.state END,
   j.revision,j.expires_at,count(*),count(b.ordinal),
   CASE WHEN j.state='COMPLETE' THEN encode(sha256(convert_to(string_agg(encode(sha256(b.content),'hex'),'' ORDER BY m.ordinal),'UTF8')),'hex') ELSE '' END
   FROM last_job j JOIN exchange.replay_manifest m ON m.scope=j.scope AND m.replay_id=j.id
   LEFT JOIN exchange.rebuilt b ON (b.scope,b.replay_id,b.ordinal)=(m.scope,m.replay_id,m.ordinal)
   GROUP BY j.id,j.state,j.revision,j.expires_at`, r.Producer, domain.Name(r), p.User, r.ReplayID, int64(s.Revision)).
		Scan(&v.ID, &v.State, &v.Revision, &v.ExpiresAt, &v.Selected, &v.Completed, &v.Digest)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return &v, err
}
