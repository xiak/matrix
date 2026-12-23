package exchange

import (
	"context"
	"errors"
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
func (l *Ledger) Receive(ctx context.Context, p domain.Principal, r auditv1.ExchangeRequest, generation uint64) error {
	return l.within(ctx, p, r, func(tx pgx.Tx, _ domain.Grant) error {
		sub, err := load(ctx, tx, r.Producer, true)
		if err != nil {
			return err
		}
		if sub.State != "ACTIVE" || sub.Revision != r.Revision || generation == 0 {
			return domain.ErrConflict
		}
		if err = verifyTarget(ctx, tx); err != nil {
			return err
		}
		var id string
		var payload []byte
		err = tx.QueryRow(ctx, `SELECT d.event_id,a.content FROM exchange.deliveries d
        JOIN exchange.accepted a USING(scope,producer,event_id)
        WHERE d.scope=`+current+` AND d.producer=$1 AND d.id::text=$2 AND d.generation=$3 AND d.state='UNKNOWN'
        AND a.digest=encode(sha256(a.content),'hex') FOR UPDATE OF d`, r.Producer, r.DeliveryID, int64(generation)).Scan(&id, &payload)
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.ErrConflict
		}
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO exchange.projection(scope,producer,event_id,content)
        VALUES(`+current+`,$1,$2,$3) ON CONFLICT(scope,producer,event_id) DO NOTHING`, r.Producer, id, payload)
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
	err := tx.QueryRow(ctx, `SELECT state,event_id,generation FROM exchange.deliveries
      WHERE scope=`+current+` AND producer=$1 AND id::text=$2 FOR UPDATE`, r.Producer, r.DeliveryID).Scan(&state, &id, &actual)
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
     WHERE p.scope=`+current+` AND p.producer=$1 AND p.event_id=$2`, r.Producer, id).Scan(&receipt, &same)
	switch {
	case errors.Is(err, pgx.ErrNoRows) && generation == 0:
		state = "PENDING"
		actual++
	case err != nil:
		return err
	case !same:
		state = "QUARANTINED"
		receipt = nil
	default:
		state = "CONFIRMED"
	}
	_, err = tx.Exec(ctx, `UPDATE exchange.deliveries SET state=$3,receipt=$4::uuid,generation=$5
    WHERE scope=`+current+` AND producer=$1 AND event_id=$2`, r.Producer, id, state, receipt, int64(actual))
	return err
}
