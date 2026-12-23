package postgres

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/xiak/matrix/app/service/commerce/internal/domain/cost"
	"github.com/xiak/matrix/app/service/commerce/internal/usecase"
)

func (db Database) Reserve(ctx context.Context, c usecase.TokenTrial, limit int64) error {
	e := c.Estimate
	return db.write(ctx, func(tx pgx.Tx) error {
		// A pending dispatch counts against capacity, including after a crash.
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(140303,hashtext($1))", e.Binding); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `WITH previous AS (
 SELECT ordinal,estimate->>'terms' AS terms FROM commerce.token_estimates
 WHERE binding=$1 ORDER BY ordinal DESC LIMIT 1
 )
 INSERT INTO commerce.token_estimates(binding,call_id,estimate,actor,ordinal)
 SELECT $1,$2,$3,$4,coalesce((SELECT ordinal FROM previous),0)+1
 WHERE coalesce((SELECT ordinal FROM previous),0)<$5
 AND NOT EXISTS (SELECT FROM previous WHERE terms IS DISTINCT FROM $6)
 ON CONFLICT DO NOTHING`, e.Binding, e.Call, e, c.Actor, limit, e.Terms)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return cost.Conflict
		}
		return nil
	})
}

// Both receipt and charge lines become visible together. A re-delivery of
// the same receipt does not change the settlement time or create new lines.
func (db Database) Settle(ctx context.Context, c usecase.TokenTrial, facts []cost.Fact) error {
	e, u := c.Estimate, c.Receipt
	if u == nil || len(facts) < 2 || e.Call != u.Call {
		return cost.Invalid
	}
	return db.write(ctx, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `INSERT INTO commerce.token_receipts(binding,call_id,provider,receipt_id,receipt,settled)
 SELECT binding,call_id,$3,$4,$5,$6 FROM commerce.token_estimates
 WHERE binding=$1 AND call_id=$2 AND actor=$7 AND estimate=$8::jsonb
 ON CONFLICT DO NOTHING`, e.Binding, e.Call, u.Provider, u.Receipt, u, c.Settled, c.Actor, e)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			var same bool
			err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM commerce.token_receipts r JOIN commerce.token_estimates e USING(binding,call_id)
 WHERE binding=$1 AND call_id=$2 AND r.receipt=$3::jsonb AND e.actor=$4 AND e.estimate=$5::jsonb)`, e.Binding, e.Call, u, c.Actor, e).Scan(&same)
			if err != nil {
				return err
			}
			if !same {
				return cost.Conflict
			}
			return nil
		}
		for _, f := range facts {
			if f.Source != cost.TokenSource {
				return cost.Invalid
			}
			if err = appendFact(ctx, tx, db.basis, f, c.Actor); err != nil {
				return err
			}
		}
		return nil
	})
}

func (db Database) TokenCalls(ctx context.Context, binding, call string) ([]usecase.TokenTrial, error) {
	p, lease, err := db.primary(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := p.Query(ctx, `SELECT e.estimate,e.actor,r.receipt,r.settled
 FROM commerce.token_estimates e LEFT JOIN commerce.token_receipts r USING(binding,call_id)
 WHERE binding=$1 AND ($2='' OR call_id=$2) ORDER BY call_id`, binding, call)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (usecase.TokenTrial, error) {
		var c usecase.TokenTrial
		err := row.Scan(&c.Estimate, &c.Actor, &c.Receipt, &c.Settled)
		return c, err
	})
	if err != nil {
		return nil, err
	}
	if err := db.confirm(ctx, lease); err != nil {
		return nil, err
	}
	return out, nil
}
