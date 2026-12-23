// Package postgres keeps approved accounting rules, measurements, quotes and
// acknowledgements append-only for the runtime role.
package postgres

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/xiak/matrix/app/service/commerce/internal/domain/cost"
	"github.com/xiak/matrix/app/service/commerce/internal/domain/publication"
	"github.com/xiak/matrix/app/service/commerce/internal/domain/quote"
	"github.com/xiak/matrix/app/service/commerce/internal/usecase"
)

//go:embed schema.sql
var schema string

type Database struct {
	writers     *Writers
	publishing  *usecase.Publishing
	Pool        *pgxpool.Pool
	fingerprint string
	basis       cost.Book
}

func New(pool *pgxpool.Pool, p usecase.Policy) (Database, error) {
	if !p.Valid() {
		return Database{}, cost.Invalid
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return Database{}, err
	}
	hash := sha256.Sum256(raw)
	return Database{Pool: pool, fingerprint: hex.EncodeToString(hash[:]), basis: p.Book, publishing: p.Publishing}, nil
}

// A new approved period seals earlier ones. Re-provisioning grants or
// prices is allowed, rewriting a period's allocation rules is not.
func (db Database) Provision(ctx context.Context) error {
	b := db.basis
	return db.transaction(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(140301)"); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, schema); err != nil {
			return err
		}
		// Removing the last delivery policy must also respect a pending drain.
		var registry publication.Registry
		if err := tx.QueryRow(ctx, `SELECT coalesce((SELECT snapshot FROM commerce.publication_history ORDER BY revision DESC LIMIT 1),'{}'::jsonb)`).Scan(&registry); err != nil {
			return err
		}
		if err := db.publishing.CheckReservations(registry); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "INSERT INTO commerce.periods(period,basis) VALUES($1,$2) ON CONFLICT DO NOTHING", b.Period, b); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `INSERT INTO commerce.active(period,fingerprint)
 SELECT period,$3 FROM commerce.periods WHERE period=$1 AND basis=$2::jsonb
 ON CONFLICT (singleton) DO UPDATE SET period=excluded.period,fingerprint=excluded.fingerprint
 WHERE commerce.active.period<=excluded.period
 AND (commerce.active.fingerprint=excluded.fingerprint OR NOT EXISTS (
    SELECT FROM (SELECT DISTINCT ON(pool) snapshot FROM commerce.pool_history ORDER BY pool,revision DESC) latest
    WHERE snapshot ? 'transfer'))`, b.Period, b, db.fingerprint)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return cost.Closed
		}
		return nil
	})
}

func (db Database) Check(ctx context.Context) error {
	var ok bool
	err := db.row(ctx, `SELECT current_user='commerce_runtime' AND fingerprint=$1
 AND NOT(rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls)
 AND NOT has_schema_privilege(current_user,'commerce','CREATE')
 AND NOT EXISTS(SELECT FROM pg_class t WHERE t.relnamespace='commerce'::regnamespace AND t.relkind='r'
 AND has_table_privilege(current_user,t.oid,'UPDATE,DELETE,TRUNCATE'))
 AND NOT has_table_privilege(current_user,'commerce.periods','INSERT')
 AND NOT has_table_privilege(current_user,'commerce.active','INSERT')
 FROM commerce.active,pg_roles WHERE rolname=current_user`, db.fingerprint).Scan(&ok)
	if err != nil {
		return err
	}
	if !ok {
		return usecase.Denied
	}
	return nil
}

func (db Database) Registry(ctx context.Context) (r publication.Registry, err error) {
	err = db.row(ctx, `SELECT coalesce((SELECT snapshot FROM commerce.publication_history ORDER BY revision DESC LIMIT 1),'{}'::jsonb)
 FROM commerce.active WHERE fingerprint=$1 AND NOT pg_is_in_recovery()`, db.fingerprint).Scan(&r)
	if err != nil {
		return publication.Registry{}, err
	}
	return
}
func (db Database) RecordRelease(ctx context.Context, r publication.Registry, c publication.Change, account, actor string) error {
	return db.write(ctx, func(tx pgx.Tx) error {
		if _, e := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(140305)`); e != nil {
			return e
		}
		tag, err := tx.Exec(ctx, `INSERT INTO commerce.publication_history(revision,snapshot,command,account,actor)
 SELECT $1,$2,$3,$4,$5 WHERE $1::bigint=coalesce((SELECT max(revision) FROM commerce.publication_history),0)+1
 ON CONFLICT DO NOTHING`, r.Revision, r, c, account, actor)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return publication.Conflict
		}
		return nil
	})
}

func (db Database) write(ctx context.Context, fn func(pgx.Tx) error) error {
	return db.transaction(ctx, func(tx pgx.Tx) error {
		// Provisioning and admissions use the same transaction lock. Recheck
		// the policy after waiting for a concurrent policy change.
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock_shared(140301)"); err != nil {
			return err
		}
		var valid bool
		if err := tx.QueryRow(ctx, "SELECT fingerprint=$1 FROM commerce.active", db.fingerprint).Scan(&valid); err != nil {
			return err
		}
		if !valid {
			return usecase.Denied
		}
		return fn(tx)
	})
}

func (db Database) Issue(ctx context.Context, q quote.Trial) (usecase.Record, error) {
	var r usecase.Record
	err := db.write(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO commerce.quotes(buyer,id,snapshot,expires)
 SELECT $1::text,$2::text,$3::jsonb,$4::timestamptz WHERE clock_timestamp()<$4
 ON CONFLICT DO NOTHING`, q.Buyer, q.ID, q, q.Expires); err != nil {
			return err
		}
		var err error
		r, err = read(tx.QueryRow(ctx, lookup, q.Buyer, q.ID))
		if err != nil {
			return err
		}
		if r.Trial.Result.Fingerprint != q.Result.Fingerprint || r.Trial.IssuedBy != q.IssuedBy {
			return quote.Stale
		}
		return nil
	})
	return r, err
}

const lookup = `SELECT q.snapshot,c.confirmed FROM commerce.quotes q
 LEFT JOIN commerce.confirmations c USING (buyer,id) WHERE q.buyer=$1 AND q.id=$2`

func read(row pgx.Row) (usecase.Record, error) {
	var r usecase.Record
	err := row.Scan(&r.Trial, &r.Confirmed)
	if errors.Is(err, pgx.ErrNoRows) {
		return r, usecase.Missing
	}
	return r, err
}
func (db Database) Lookup(ctx context.Context, buyer, id string) (usecase.Record, error) {
	return read(db.row(ctx, lookup, buyer, id))
}
func (db Database) Confirm(ctx context.Context, q quote.Trial, actor string) (at time.Time, err error) {
	err = db.write(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO commerce.confirmations(buyer,id,actor)
 SELECT buyer,id,$3 FROM commerce.quotes WHERE buyer=$1 AND id=$2 AND snapshot=$4::jsonb
 AND expires>clock_timestamp() ON CONFLICT DO NOTHING`, q.Buyer, q.ID, actor, q); err != nil {
			return err
		}
		err := tx.QueryRow(ctx, "SELECT confirmed FROM commerce.confirmations WHERE buyer=$1 AND id=$2", q.Buyer, q.ID).Scan(&at)
		if errors.Is(err, pgx.ErrNoRows) || !at.Before(q.Expires) && err == nil {
			return quote.Stale
		}
		return err
	})
	return
}

func (db Database) Append(ctx context.Context, b cost.Book, facts []cost.Fact, actor string) error {
	return db.AppendPool(ctx, "", 0, b, facts, actor)
}
func (db Database) AppendPool(ctx context.Context, id string, version int64, b cost.Book, facts []cost.Fact, actor string) error {
	if b.Period != db.basis.Period {
		return cost.Closed
	}
	return db.write(ctx, func(tx pgx.Tx) error {
		if id != "" {
			if err := lockPool(ctx, tx, id, version); err != nil {
				return err
			}
		}
		for _, f := range facts {
			if f.Source == cost.TokenSource {
				return usecase.Denied
			}
			if err := appendFact(ctx, tx, b, f, actor); err != nil {
				return err
			}
		}
		return nil
	})
}

func appendFact(ctx context.Context, tx pgx.Tx, b cost.Book, f cost.Fact, actor string) error {
	f.From, f.Until = f.From.UTC(), f.Until.UTC()

	if f.Source != cost.TokenSource {
		// Serialize competing aliases for the same resource, including events
		// with different source IDs that cover the same measurement window.
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(140302,hashtext($1))", f.Meter); err != nil {
			return err
		}
		var overlap bool
		err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT FROM commerce.meter_facts WHERE period=$1 AND meter=$2
 AND (source,id)<>($3,$4) AND (fact->>'from')::timestamptz<$6 AND (fact->>'until')::timestamptz>$5)`,
			b.Period, f.Meter, f.Source, f.ID, f.From, f.Until).Scan(&overlap)
		if err != nil {
			return err
		}
		if overlap {
			return cost.Conflict
		}
	}
	tag, err := tx.Exec(ctx, `INSERT INTO commerce.meter_facts(source,id,period,meter,fact,actor)
 VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING`, f.Source, f.ID, b.Period, f.Meter, f, actor)
	if err != nil || tag.RowsAffected() == 1 {
		return err
	}
	var same bool
	if err := tx.QueryRow(ctx, "SELECT fact=$3::jsonb AND period=$4 FROM commerce.meter_facts WHERE source=$1 AND id=$2", f.Source, f.ID, f, b.Period).Scan(&same); err != nil {
		return err
	}
	if !same {
		return cost.Conflict
	}
	return nil
}

// Read measured charges and pending requests at a single MVCC snapshot.
// A racing settlement must never appear as both pending and charged.
func (db Database) Facts(ctx context.Context, b cost.Book) ([]cost.Fact, map[string]int64, error) {
	query := "SELECT fact,''::text,0::bigint FROM commerce.meter_facts WHERE period=$1"
	for _, m := range b.Meters {
		if m.Source == cost.TokenSource {
			query += ` UNION ALL SELECT '{}'::jsonb,estimate->>'center',count(*) FROM commerce.token_estimates e
 LEFT JOIN commerce.token_receipts r USING (binding,call_id)
 WHERE estimate->>'period'=$1 AND r.receipt_id IS NULL GROUP BY 2`
			break
		}
	}
	p, lease, err := db.primary(ctx)
	if err != nil {
		return nil, nil, err
	}
	rows, err := p.Query(ctx, query, b.Period)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var facts []cost.Fact
	pending := map[string]int64{}
	for rows.Next() {
		var f cost.Fact
		var center string
		var count int64
		if err := rows.Scan(&f, &center, &count); err != nil {
			return nil, nil, err
		}
		if count > 0 {
			pending[center] = count
		} else {
			facts = append(facts, f)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	if err := db.confirm(ctx, lease); err != nil {
		return nil, nil, err
	}
	return facts, pending, nil
}

func (db Database) History(ctx context.Context, period string) (cost.Book, error) {
	var b cost.Book
	err := db.row(ctx, "SELECT basis FROM commerce.periods WHERE period=$1", period).Scan(&b)
	if errors.Is(err, pgx.ErrNoRows) {
		return b, usecase.Missing
	}
	return b, err
}

const solutionByBuyer = `SELECT snapshot FROM commerce.solution_offers WHERE buyer=$1 AND id=$2`

func (db Database) Solution(ctx context.Context, buyer, id string) (usecase.Solution, error) {
	var v usecase.Solution
	err := db.row(ctx, `SELECT o.snapshot,a.confirmed FROM commerce.solution_offers o
 LEFT JOIN commerce.solution_acceptances a USING(buyer,id) WHERE o.buyer=$1 AND o.id=$2`, buyer, id).Scan(&v, &v.Confirmed)
	if errors.Is(err, pgx.ErrNoRows) {
		return v, usecase.Missing
	}
	return v, err
}
func (db Database) PublishSolution(ctx context.Context, v usecase.Solution) (out usecase.Solution, err error) {
	err = db.write(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO commerce.solution_offers(buyer,id,snapshot,expires)
 SELECT $1::text,$2::text,$3::jsonb,$4::timestamptz WHERE clock_timestamp()<$4 ON CONFLICT DO NOTHING`, v.Buyer, v.Sheet.ID, v, v.Sheet.Expires); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, solutionByBuyer, v.Buyer, v.Sheet.ID).Scan(&out); err != nil {
			return err
		}
		if out.Estimate.Digest != v.Estimate.Digest || out.Adviser != v.Adviser {
			return quote.Stale
		}
		return nil
	})
	return
}
func (db Database) AcceptSolution(ctx context.Context, v usecase.Solution, actor string) (at time.Time, err error) {
	err = db.write(ctx, func(tx pgx.Tx) error {
		// A concurrently accepted bundle has already materialized both product
		// handoffs. Never adopt an unrelated individual quote under the same ID.
		e := tx.QueryRow(ctx, `INSERT INTO commerce.solution_acceptances(buyer,id,actor)
 SELECT buyer,id,$3 FROM commerce.solution_offers WHERE buyer=$1 AND id=$2 AND snapshot=$4::jsonb
 AND expires>clock_timestamp() ON CONFLICT DO NOTHING RETURNING confirmed`, v.Buyer, v.Sheet.ID, actor, v).Scan(&at)
		if errors.Is(e, pgx.ErrNoRows) {
			if err := tx.QueryRow(ctx, `SELECT confirmed FROM commerce.solution_acceptances WHERE buyer=$1 AND id=$2`, v.Buyer, v.Sheet.ID).Scan(&at); err != nil {
				return quote.Stale
			}
			return nil
		}
		if e != nil {
			return e
		}
		if !at.Before(v.Sheet.Expires) {
			return quote.Stale
		}
		if v.Admission != nil {
			if err := savePool(ctx, tx, *v.Admission, actor); err != nil {
				return err
			}
		}
		for _, q := range v.Trials {
			// Public product receipts identify the accepting buyer, not the adviser's
			// internal IAM subject. The original attribution stays in the offer.
			q.IssuedBy = actor
			tag, err := tx.Exec(ctx, `INSERT INTO commerce.quotes(buyer,id,snapshot,expires) VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING`, v.Buyer, q.ID, q, q.Expires)
			if err != nil {
				return err
			}
			if tag.RowsAffected() != 1 {
				return quote.Stale
			}
			if _, err := tx.Exec(ctx, `INSERT INTO commerce.confirmations(buyer,id,actor,confirmed) VALUES($1,$2,$3,$4)`, v.Buyer, q.ID, actor, at); err != nil {
				return err
			}
		}
		return nil
	})
	return
}

func (db Database) PoolState(ctx context.Context, id string, version int64) (usecase.PoolSnapshot, error) {
	var p usecase.PoolSnapshot
	var at time.Time
	err := db.row(ctx, `SELECT snapshot,changed FROM commerce.pool_history WHERE pool=$1 AND ($2::bigint=0 OR revision=$2) ORDER BY revision DESC LIMIT 1`, id, version).Scan(&p, &at)
	if errors.Is(err, pgx.ErrNoRows) {
		if version != 0 {
			return p, usecase.Missing
		}
		return usecase.PoolSnapshot{ID: id}, nil
	}
	p.Changed = at.UTC()
	return p, err
}

func lockPool(ctx context.Context, tx pgx.Tx, id string, expected int64) error {
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(140303,hashtext($1))", id); err != nil {
		return err
	}
	var current int64
	if err := tx.QueryRow(ctx, "SELECT coalesce(max(revision),0) FROM commerce.pool_history WHERE pool=$1", id).Scan(&current); err != nil {
		return err
	}
	if current != expected {
		return cost.Conflict
	}
	return nil
}

func (db Database) Fence(ctx context.Context, id string, version int64, step func() error) error {
	return db.write(ctx, func(tx pgx.Tx) error {
		if err := lockPool(ctx, tx, id, version); err != nil {
			return err
		}
		return step()
	})
}

func savePool(ctx context.Context, tx pgx.Tx, p usecase.PoolSnapshot, actor string) error {
	if len(p.Expected) > 0 {
		v, ok := p.Expected[p.ID]
		if !ok || v != p.Version-1 {
			return cost.Conflict
		}
		for _, key := range slices.Sorted(maps.Keys(p.Expected)) {
			if err := lockPool(ctx, tx, key, p.Expected[key]); err != nil {
				return err
			}
		}
	} else if err := lockPool(ctx, tx, p.ID, p.Version-1); err != nil {
		return err
	}
	if p.Sample != nil {
		// A calibration cannot consume the same runtime interval as a bill.
		var overlap bool
		var resources []string
		var account string
		for key, reading := range p.Sample.Observation.Before {
			account = reading.Account
			resources = append(resources, key)
		}
		err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM commerce.meter_facts WHERE source='runtime'
   AND fact->>'account'=$4 AND fact->>'resource'=ANY($1::text[]) AND (fact->>'from')::timestamptz<$2 AND (fact->>'until')::timestamptz>$3)`, resources, p.Sample.Until, p.Sample.From, account).Scan(&overlap)
		if err != nil {
			return err
		}
		if overlap {
			return cost.Conflict
		}
	}
	_, err := tx.Exec(ctx, "INSERT INTO commerce.pool_history(pool,revision,snapshot,actor) VALUES($1,$2,$3,$4)", p.ID, p.Version, p, actor)
	return err
}

func (db Database) ChangePool(ctx context.Context, p usecase.PoolSnapshot, actor string) error {
	return db.write(ctx, func(tx pgx.Tx) error { return savePool(ctx, tx, p, actor) })
}

// Append both sides under the same ordered locks used by solution approval.
func (db Database) ChangePair(ctx context.Context, a, b usecase.PoolSnapshot, actor string) error {
	if a.ID == b.ID {
		return cost.Conflict
	}
	if a.ID > b.ID {
		a, b = b, a
	}
	return db.write(ctx, func(tx pgx.Tx) error {
		if err := savePool(ctx, tx, a, actor); err != nil {
			return err
		}
		return savePool(ctx, tx, b, actor)
	})
}
