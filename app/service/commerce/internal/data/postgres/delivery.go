package postgres

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/xiak/matrix/app/service/commerce/internal/domain/cost"
	"github.com/xiak/matrix/app/service/commerce/internal/usecase"
)

func (db Database) LockDelivery(ctx context.Context, q usecase.DeliveryQuote, actor string, revision int64) (usecase.DeliveryRecord, error) {
	err := db.write(ctx, func(tx pgx.Tx) error {
		tag, e := tx.Exec(ctx, `INSERT INTO commerce.delivery_quotes(account,id,actor,snapshot)
 SELECT $1,$2,$3,$4 WHERE $5::bigint=(SELECT max(revision) FROM commerce.publication_history)
 ON CONFLICT DO NOTHING`, q.Account, q.Order.ID, actor, q, revision)
		if e != nil || tag.RowsAffected() == 1 {
			return e
		}
		var old usecase.DeliveryQuote
		e = tx.QueryRow(ctx, `SELECT snapshot FROM commerce.delivery_quotes WHERE account=$1 AND id=$2`, q.Account, q.Order.ID).Scan(&old)
		if errors.Is(e, pgx.ErrNoRows) || e == nil && (old.Order != q.Order || old.Center != q.Center) {
			return cost.Conflict
		}
		return e
	})
	if err != nil {
		return usecase.DeliveryRecord{}, err
	}
	return db.Delivery(ctx, q.Account, q.Order.ID)
}

func (db Database) Delivery(ctx context.Context, account, id string) (usecase.DeliveryRecord, error) {
	var v usecase.DeliveryRecord
	err := db.Pool.QueryRow(ctx, `SELECT q.snapshot,b.bill FROM commerce.delivery_quotes q
 LEFT JOIN commerce.delivery_bills b USING(account,id)
 JOIN commerce.active a ON a.fingerprint=$3 WHERE q.account=$1 AND q.id=$2`, account, id, db.fingerprint).Scan(&v.Quote, &v.Bill)
	if errors.Is(err, pgx.ErrNoRows) {
		err = usecase.Missing
	}
	return v, err
}

func (db Database) SettleDelivery(ctx context.Context, q usecase.DeliveryQuote, r usecase.DeliveryReceipt, b usecase.DeliveryBill, actor string) error {
	return db.write(ctx, func(tx pgx.Tx) error {
		// A resource may only be charged once for an interval, even
		// across simultaneous subscriptions. Also reject time-shifted replays.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(140304,hashtext($1))`, q.Account); err != nil {
			return err
		}
		var same bool
		err := tx.QueryRow(ctx, `SELECT receipt=$3::jsonb FROM commerce.delivery_bills WHERE account=$1 AND id=$2`, q.Account, q.Order.ID, r).Scan(&same)
		if err == nil {
			if !same {
				return cost.Conflict
			}
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		// Reject intervening joins, exits and paused or rollback reservations,
		// even when the roster returned to its initial state before sampling.
		if q.Pool != nil {
			if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock_shared(140305)`); err != nil {
				return err
			}
			var changed bool
			ids := make([]string, 0, len(q.Pool.Members))
			for id := range q.Pool.Members {
				ids = append(ids, id)
			}
			err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM commerce.publication_history
 WHERE revision>$1 AND (command->>'binding'=ANY($2::text[]) OR (command->>'key'=$3 AND command ? 'binding')))`, q.Pool.Revision, ids, q.Order.Release).Scan(&changed)
			if err != nil {
				return err
			}
			if changed {
				return cost.Conflict
			}
		}
		resources := make([]string, 0, len(r.Before)+len(q.Contract.Bindings))
		for _, sample := range r.Before {
			resources = append(resources, sample.Identity)
		}
		for _, ref := range q.Contract.Bindings {
			resources = append(resources, ref)
		}
		meter := r.Start.Instance + "/" + q.Order.Binding + "/" + q.Channel
		first, last := r.Start.Delivered, r.End.Delivered
		if first == last {
			// Keep the existing non-empty interval invariant. A reservation
			// with no sales has a duration, never a synthetic delivery.
			if r.Start.Attempts == r.End.Attempts {
				meter += "/reserved-ms"
				first, last = b.From.UnixMilli(), b.Until.UnixMilli()
			} else {
				meter += "/attempts"
				first, last = r.Start.Attempts, r.End.Attempts
			}
		}
		tag, err := tx.Exec(ctx, `INSERT INTO commerce.delivery_bills(account,id,actor,receipt,bill,starts,ends,resources,meter,first_count,last_count)
 SELECT $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11
 WHERE NOT EXISTS(SELECT FROM commerce.delivery_bills WHERE account=$1 AND
 ((starts<$7 AND ends>$6 AND resources && $8) OR (meter=$9 AND first_count<$11 AND last_count>$10)))`,
			q.Account, q.Order.ID, actor, r, b, b.From, b.Until, resources, meter, first, last)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return cost.Conflict
		}
		return nil
	})
}
