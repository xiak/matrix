// Package postgres stores authoritative records separately from delivery state.
package postgres

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/xiak/matrix/app/service/businessaudit/internal/domain"
	"github.com/xiak/matrix/app/service/businessaudit/internal/usecase"
	"time"
)

//go:embed schema.sql
var schema string

func namespace(space string) string {
	id := sha256.Sum256([]byte("business-audit/v1/" + space))
	return "audit_" + hex.EncodeToString(id[:12])
}

// Provision is an explicit operator action against a dedicated database.
// Runtime logins already exist and have no inherited roles or DDL privileges.
func Provision(ctx context.Context, admin *pgxpool.Pool, space, login string, plan domain.Plan, control Authority) error {
	if !domain.ValidID(space) || !domain.ValidID(login) || len(login) > 63 || !plan.Valid() || plan.Segmented && control.Recovery == "" {
		return domain.Invalid
	}
	return pgx.BeginFunc(ctx, admin, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(140002)"); err != nil {
			return err
		}
		n := pgx.Identifier{namespace(space)}.Sanitize()
		role := pgx.Identifier{login}.Sanitize()
		var valid bool
		if err := tx.QueryRow(ctx, `SELECT rolcanlogin AND NOT (rolsuper OR rolbypassrls OR rolcreatedb OR rolcreaterole OR rolreplication)
    AND NOT EXISTS (SELECT FROM pg_auth_members WHERE member=r.oid)
    AND NOT EXISTS (SELECT FROM pg_namespace ns WHERE left(nspname,6)='audit_' AND nspname<>$2 AND has_schema_privilege(r.oid,ns.oid,'USAGE'))
   FROM pg_roles r WHERE rolname=$1`, login, namespace(space)).Scan(&valid); err != nil {
			return err
		}
		if !valid {
			return domain.Denied
		}
		if _, err := tx.Exec(ctx, "CREATE SCHEMA IF NOT EXISTS "+n+"; REVOKE ALL ON SCHEMA "+n+" FROM PUBLIC; SET LOCAL search_path TO "+n+",pg_catalog,pg_temp"); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, schema); err != nil {
			return err
		}
		insert, err := tx.Exec(ctx, `INSERT INTO workspace(space,plan_revision,daily_limit,max_event_bytes,max_pending,runtime_login)
    VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING`, space, plan.Revision, plan.EventsPerDay, plan.MaxEventBytes, plan.MaxPending, login)
		if err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT space=$1 AND plan_revision=$2 AND daily_limit=$3 AND max_event_bytes=$4 AND max_pending=$5 AND closed_at IS NULL AND runtime_login=$6 FROM workspace`, space, plan.Revision, plan.EventsPerDay, plan.MaxEventBytes, plan.MaxPending, login).Scan(&valid); err != nil {
			return err
		}
		if !valid {
			return domain.Conflict
		}
		if err = control.open(space, login, plan, insert.RowsAffected() == 1); err != nil {
			return err
		}
		if control.Recovery != "" {
			if control.Route != "" {
				return domain.Invalid
			}
			if err := prepareRecovery(ctx, tx, role, control.Recovery, insert.RowsAffected() == 1); err != nil {
				return err
			}
		}
		if plan.Segmented {
			if err = prepareSegments(ctx, tx, role, insert.RowsAffected() == 1); err != nil {
				return err
			}
		}
		if control.Route != "" {
			if _, err := tx.Exec(ctx, "GRANT UPDATE(projection_reply) ON workspace TO "+role); err != nil {
				return err
			}
		}
		_, err = tx.Exec(ctx, "GRANT USAGE ON SCHEMA "+n+" TO "+role+"; REVOKE UPDATE(closed_at) ON workspace FROM "+role+"; GRANT SELECT, UPDATE(admission_lock) ON workspace TO "+role+
			"; GRANT SELECT, INSERT ON evidence,notification_receipts TO "+role+"; GRANT SELECT, INSERT, UPDATE ON consumption TO "+role+
			"; GRANT SELECT, INSERT, UPDATE(approver,approved_at,consumed_at,content_digest) ON exports TO "+role+"; GRANT SELECT, INSERT, UPDATE, DELETE ON rebuilds TO "+role+"; GRANT SELECT, INSERT, DELETE ON deliveries TO "+role)
		return err
	})
}

type Ledger struct {
	Authority Authority
	Pool      *pgxpool.Pool
	Space     string
}
type transaction struct {
	control Authority
	ctx     context.Context
	tx      pgx.Tx
}

func (l Ledger) within(ctx context.Context, fn func(pgx.Tx) error) error {
	return pgx.BeginFunc(ctx, l.Pool, func(tx pgx.Tx) error {
		n := pgx.Identifier{namespace(l.Space)}.Sanitize()
		if _, err := tx.Exec(ctx, "SET LOCAL search_path TO pg_catalog,"+n+",pg_temp"); err != nil {
			return err
		}
		return fn(tx)
	})
}

func (l Ledger) Check(ctx context.Context, plan domain.Plan) error {
	return l.within(ctx, func(tx pgx.Tx) error {
		var safe bool
		err := tx.QueryRow(ctx, `SELECT space=$1 AND plan_revision=$2 AND daily_limit=$3 AND max_event_bytes=$4 AND max_pending=$5
    AND runtime_login=current_user AND NOT (rolsuper OR rolbypassrls OR rolcreatedb OR rolcreaterole OR rolreplication)
    AND NOT EXISTS(SELECT FROM pg_auth_members WHERE member=r.oid)
    AND NOT EXISTS(SELECT FROM pg_namespace ns WHERE left(nspname,6)='audit_' AND nspname<>$6 AND has_schema_privilege(r.oid,ns.oid,'USAGE'))
    AND coalesce(to_jsonb(workspace)->'projection_move'->>'binding',$7::text)=$7
    AND coalesce(to_jsonb(workspace)->'site_state'->>'binding','')=$8
    AND NOT EXISTS(SELECT 1 FROM pg_attribute WHERE attrelid='workspace'::regclass AND attname='projection_move' AND has_column_privilege(attrelid,attnum,'UPDATE'))
    AND NOT has_schema_privilege($6::text,'CREATE')
    AND has_table_privilege('exports','SELECT') AND has_table_privilege('rebuilds','SELECT') AND has_table_privilege('rebuilds','UPDATE')
    AND NOT has_any_column_privilege('evidence','UPDATE') AND NOT has_table_privilege('evidence','DELETE,TRUNCATE') AND NOT has_column_privilege('workspace','closed_at','UPDATE') AND NOT has_column_privilege('workspace','admission_generation','UPDATE')
    FROM workspace,pg_roles r WHERE rolname=current_user`, l.Space, plan.Revision, plan.EventsPerDay, plan.MaxEventBytes, plan.MaxPending, namespace(l.Space), l.Authority.Route, l.Authority.Recovery).Scan(&safe)
		if err != nil {
			return err
		}
		s, readErr := l.Authority.Read(l.Space)
		if !safe || readErr != nil || s.Account != l.Pool.Config().ConnConfig.User {
			return domain.Denied
		}
		return nil
	})
}

func (l Ledger) Within(ctx context.Context, fn func(usecase.Transaction) error) error {
	return l.within(ctx, func(tx pgx.Tx) error { return fn(transaction{l.Authority, ctx, tx}) })
}

func (t transaction) LockSpace(space string) (domain.Plan, error) {
	s, err := t.lockSubscription(space)
	return s.Terms, err
}

func (t transaction) lockSubscription(space string) (domain.Subscription, error) {
	var account string
	var generation int64
	err := t.tx.QueryRow(t.ctx, `SELECT runtime_login,admission_generation FROM workspace WHERE space=$1 AND closed_at IS NULL AND runtime_login=current_user
   AND coalesce(to_jsonb(workspace)->'projection_move'->>'binding',$2::text)=$2 AND coalesce(to_jsonb(workspace)->'site_state'->>'binding','')=$3 FOR UPDATE`, space, t.control.Route, t.control.Recovery).Scan(&account, &generation)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			err = domain.Denied
		}
		return domain.Subscription{}, err
	}
	s, err := t.control.Read(space)
	if err != nil || s.Account != account || s.Generation != generation || s.State != "active" {
		return domain.Subscription{}, domain.Denied
	}
	return s, nil
}

func (t transaction) Prior(source, id string) (*domain.Receipt, error) {
	var r domain.Receipt
	var event domain.Event
	err := t.tx.QueryRow(t.ctx, "SELECT receipt,payload FROM evidence WHERE source=$1 AND event_id=$2", source, id).Scan(&r, &event)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if r.Source != source || r.EventID != id || !r.Matches(event) {
		return nil, domain.Corrupt
	}
	return &r, nil
}

func (t transaction) Head(source string, now time.Time) (domain.Head, error) {
	var h domain.Head
	err := t.tx.QueryRow(t.ctx, `SELECT coalesce(c.accepted,0),coalesce(c.event_bytes,0),(SELECT count(*) FROM deliveries),
 (SELECT count(*) FROM evidence WHERE received_at >= $3 AND received_at < $4),coalesce(head.seq,0),coalesce(head.digest,''),coalesce(least((SELECT min(seq)-1 FROM deliveries WHERE source=$1),(SELECT next_seq-1 FROM rebuilds WHERE source=$1)),head.seq,0) FROM (SELECT 1) q
 LEFT JOIN consumption c ON c.day=$2::text::date
 LEFT JOIN LATERAL (SELECT seq,digest FROM evidence WHERE source=$1 ORDER BY seq DESC LIMIT 1) head ON true`, source, now.UTC().Format(time.DateOnly), now.UTC().Truncate(time.Second), now.UTC().Truncate(time.Second).Add(time.Second)).Scan(&h.Used, &h.Bytes, &h.Pending, &h.ThisSecond, &h.Sequence, &h.Previous, &h.Confirmed)
	return h, err
}

func (t transaction) Append(e domain.Event, r domain.Receipt) error {
	event, err := json.Marshal(e)
	if err != nil {
		return err
	}
	receipt, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if _, err = t.tx.Exec(t.ctx, `INSERT INTO evidence(space,source,seq,event_id,received_at,payload,receipt,digest)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, r.Space, r.Source, r.Sequence, r.EventID, r.Received, event, receipt, r.Digest); err != nil {
		return err
	}
	if _, err = t.tx.Exec(t.ctx, `INSERT INTO consumption(day,accepted,event_bytes) VALUES($1::text::date,1,$2)
 ON CONFLICT(day) DO UPDATE SET accepted=consumption.accepted+1,event_bytes=consumption.event_bytes+excluded.event_bytes`, r.Received.UTC().Format(time.DateOnly), r.Bytes); err != nil {
		return err
	}
	_, err = t.tx.Exec(t.ctx, "INSERT INTO deliveries(source,seq) VALUES($1,$2)", r.Source, r.Sequence)
	return err
}

func (l Ledger) Active(ctx context.Context) (domain.Subscription, error) {
	var s domain.Subscription
	err := l.within(ctx, func(tx pgx.Tx) error {
		var err error
		s, err = (transaction{l.Authority, ctx, tx}).lockSubscription(l.Space)
		return err
	})
	if err != nil {
		return domain.Subscription{}, err
	}
	return s, nil
}
