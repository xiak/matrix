package exchange

import (
	"context"
	"errors"
	"math/rand/v2"
	"time"

	"github.com/jackc/pgx/v5"
	auditv1 "github.com/xiak/matrix/api/audit/v1"
	domain "github.com/xiak/matrix/app/service/audit/internal/domain/exchange"
)

// The pilot has exactly one destination. Its receipt and evidence are
// immutable for this runtime and its storage must enforce tenant isolation.
func verifyTarget(ctx context.Context, tx pgx.Tx) error {
	var ok bool
	err := tx.QueryRow(ctx, `SELECT relrowsecurity AND relforcerowsecurity
    AND has_table_privilege(current_user,oid,'SELECT')
    AND has_table_privilege(current_user,oid,'INSERT')
    AND NOT has_table_privilege(current_user,oid,'UPDATE,DELETE,TRUNCATE')
    FROM pg_class WHERE oid='exchange.projection'::regclass`).Scan(&ok)
	if err != nil {
		return err
	}
	if !ok {
		return domain.ErrForbidden
	}
	return nil
}

// Locking the original subscription and claim also serializes a concurrent
// pause/revocation or a negative receipt lookup. No lock spans an RPC.
func (l *Ledger) Receive(ctx context.Context, p domain.Principal, r auditv1.ExchangeRequest, generation uint64, route auditv1.ExchangeRoute) error {
	return l.within(ctx, p, r, func(tx pgx.Tx, _ domain.Grant) error {
		sub, err := load(ctx, tx, r, true)
		if err != nil {
			return err
		}
		if sub.Route != route || sub.State != "ACTIVE" || sub.Revision != r.Revision || generation == 0 {
			return domain.ErrConflict
		}
		if err = verifyTarget(ctx, tx); err != nil {
			return err
		}
		var id string
		var payload []byte
		err = tx.QueryRow(ctx, `SELECT d.event_id,CASE WHEN $5 THEN i.content ELSE a.content END FROM exchange.deliveries d
        JOIN exchange.accepted a USING(scope,producer,event_id)
        LEFT JOIN exchange.inbox i USING(scope,producer,subscription,event_id)
        WHERE d.subscription=$4 AND (NOT $5 OR i.content=a.content) AND d.scope=`+current+` AND d.producer=$1 AND d.id::text=$2 AND d.generation=$3 AND d.state='UNKNOWN'
        AND a.digest=encode(sha256(a.content),'hex') FOR UPDATE OF d`, r.Producer, r.DeliveryID, int64(generation), domain.Name(r), sub.Route.Durable).Scan(&id, &payload)
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.ErrConflict
		}
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO exchange.projection(scope,producer,event_id,content,subscription)
        VALUES(`+current+`,$1,$2,$3,$4) ON CONFLICT(scope,producer,subscription,event_id) DO NOTHING`, r.Producer, id, payload, domain.Name(r))
		return err
	})
}

func (l *Ledger) Confirm(ctx context.Context, p domain.Principal, r auditv1.ExchangeRequest, generation uint64) error {
	return l.within(ctx, p, r, func(tx pgx.Tx, _ domain.Grant) error {
		if generation == 0 {
			return domain.ErrInvalid
		}
		return resolve(ctx, tx, r, generation)
	})
}

// A missing receipt is conclusive only because this local destination shares
// the row lock. Bump the fence before making it eligible for a fresh send.
func resolve(ctx context.Context, tx pgx.Tx, r auditv1.ExchangeRequest, generation uint64) error {
	var state, id string
	var actual uint64
	var attempts int
	err := tx.QueryRow(ctx, `SELECT state,event_id,generation,attempts FROM exchange.deliveries
      WHERE scope=`+current+` AND producer=$1 AND id::text=$2 AND subscription=$3 FOR UPDATE`, r.Producer, r.DeliveryID, domain.Name(r)).Scan(&state, &id, &actual, &attempts)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.ErrConflict
	}
	if err != nil {
		return err
	}
	if generation != 0 && actual != generation {
		return domain.ErrConflict
	}
	if state == "CONFIRMED" {
		return nil
	}
	if state != "UNKNOWN" {
		return domain.ErrConflict
	}
	var receipt *string
	var same bool
	err = tx.QueryRow(ctx, `SELECT p.receipt::text,p.content=a.content AND a.digest=encode(sha256(a.content),'hex')
     FROM exchange.projection p JOIN exchange.accepted a USING(scope,producer,event_id)
     WHERE p.scope=`+current+` AND p.producer=$1 AND p.event_id=$2 AND p.subscription=$3`, r.Producer, id, domain.Name(r)).Scan(&receipt, &same)
	var delay time.Duration
	failure := ""
	switch {
	case errors.Is(err, pgx.ErrNoRows) && generation == 0:
		state, failure, delay = domain.MissingReceipt(attempts, time.Duration(rand.IntN(101))*time.Millisecond)
		actual++
	case err != nil:
		return err
	case !same:
		state = "QUARANTINED"
		failure = "CONTENT_MISMATCH"
		receipt = nil
	default:
		state = "CONFIRMED"
	}
	_, err = tx.Exec(ctx, `UPDATE exchange.deliveries SET state=$3,receipt=$4::uuid,generation=$5,failure=$7,
    retry_at=CASE WHEN $8::int>0 THEN clock_timestamp()+$8*interval '1 millisecond' END
    WHERE scope=`+current+` AND producer=$1 AND event_id=$2 AND subscription=$6`, r.Producer, id, state, receipt, int64(actual), domain.Name(r), failure, delay.Milliseconds())
	return err
}
