// Package postgres implements the database boundary of one tenancy instance.
package postgres

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/xiak/matrix/app/service/tenancy/internal/domain"
	"github.com/xiak/matrix/app/service/tenancy/internal/usecase"
)

//go:embed schema.sql
var schema string

// Provision runs only with the deployer's database credential, before
// starting a workload. It can be retried but cannot reassign the database.
func Provision(ctx context.Context, pool *pgxpool.Pool, instance, audience string, plan domain.Plan) error {
	if !domain.ValidID(instance) || !domain.ValidID(audience) || plan != (domain.Plan{}) && !plan.Valid() {
		return domain.Invalid
	}
	return pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(140001)"); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, schema); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "INSERT INTO tenancy.installation(instance,audience,plan_revision,enterprise_limit,retention_hours) VALUES ($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING", instance, audience, plan.Revision, plan.Enterprises, plan.RetentionHours); err != nil {
			return err
		}
		var bound bool
		if err := tx.QueryRow(ctx, "SELECT instance=$1 AND audience=$2 AND closed_at IS NULL AND plan_revision=$3 AND enterprise_limit=$4 AND retention_hours=$5 FROM tenancy.installation", instance, audience, plan.Revision, plan.Enterprises, plan.RetentionHours).Scan(&bound); err != nil {
			return err
		}
		if !bound {
			return domain.Conflict
		}
		return nil
	})
}

type Database struct {
	Plan               domain.Plan
	Pool               *pgxpool.Pool
	Instance, Audience string
}

func (db Database) Check(ctx context.Context) error {
	var ok bool
	err := db.Pool.QueryRow(ctx, `SELECT instance=$1 AND audience=$2 AND plan_revision=$3 AND enterprise_limit=$4 AND retention_hours=$5 AND current_user='tenancy_runtime'
 AND NOT (rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls)
 AND NOT has_schema_privilege(current_user,'tenancy','CREATE')
 AND NOT has_table_privilege(current_user,'tenancy.installation','UPDATE')
 FROM tenancy.installation,pg_roles WHERE rolname=current_user`, db.Instance, db.Audience, db.Plan.Revision, db.Plan.Enterprises, db.Plan.RetentionHours).Scan(&ok)
	if err != nil {
		return err
	}
	if !ok {
		return domain.Denied
	}
	return nil
}

type transaction struct {
	ctx context.Context
	tx  pgx.Tx
}

func (db Database) Within(ctx context.Context, fn func(usecase.Tx) error) error {
	err := pgx.BeginFunc(ctx, db.Pool, func(tx pgx.Tx) error {
		// Serialize revocation against every authorized operation, including
		// in-flight logins. Never consult a cached grant on the data path.
		var active bool
		if err := tx.QueryRow(ctx, "SELECT closed_at IS NULL FROM tenancy.installation WHERE instance=$1 AND audience=$2 AND plan_revision=$3 AND enterprise_limit=$4 AND retention_hours=$5 FOR SHARE", db.Instance, db.Audience, db.Plan.Revision, db.Plan.Enterprises, db.Plan.RetentionHours).Scan(&active); err != nil {
			return err
		}
		if !active {
			return domain.Denied
		}
		return fn(transaction{ctx, tx})
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.Denied
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return domain.Conflict
	}
	return err
}

func (t transaction) exec(query string, args ...any) error {
	_, err := t.tx.Exec(t.ctx, query, args...)
	return err
}

func (t transaction) Create(e domain.Enterprise) error {
	// Serialize admissions before the insert. At READ COMMITTED the next
	// statement sees the last winner. Replays do not acquire a second slot.
	if err := t.exec("SELECT pg_advisory_xact_lock(140002)"); err != nil {
		return err
	}
	return t.exec("INSERT INTO tenancy.enterprises(id,name,state,version) VALUES($1,$2,$3,$4) ON CONFLICT(id) DO NOTHING", e.ID, e.Name, e.State, e.Version)
}

func (t transaction) Usage() (domain.Usage, error) {
	var u domain.Usage
	// Suspension and retention still occupy capacity until purge completes.
	err := t.tx.QueryRow(t.ctx, `SELECT plan_revision, enterprise_limit, retention_hours,
 (SELECT count(*) FROM tenancy.enterprises WHERE state <> 'purged') FROM tenancy.installation`).Scan(&u.Plan.Revision, &u.Plan.Enterprises, &u.Plan.RetentionHours, &u.Occupied)
	return u, err
}

func (t transaction) LockEnterprise(id string) (domain.Enterprise, error) {
	return read(t.tx.QueryRow(t.ctx, "SELECT id,name,state,version,retain_until FROM tenancy.enterprises WHERE id=$1 FOR UPDATE", id))
}

func (t transaction) ReadEnterprise(id string) (domain.Enterprise, error) {
	return read(t.tx.QueryRow(t.ctx, "SELECT id,name,state,version,retain_until FROM tenancy.enterprises WHERE id=$1 FOR SHARE", id))
}

func read(row pgx.Row) (domain.Enterprise, error) {
	var e domain.Enterprise
	var until *time.Time
	err := row.Scan(&e.ID, &e.Name, &e.State, &e.Version, &until)
	if until != nil {
		e.RetainUntil = until.UTC()
	}
	return e, err
}

func (t transaction) SaveEnterprise(e domain.Enterprise) error {
	var until *time.Time
	if !e.RetainUntil.IsZero() {
		until = &e.RetainUntil
	}
	if err := t.exec("UPDATE tenancy.enterprises SET name=$2,state=$3,version=$4,retain_until=$5 WHERE id=$1", e.ID, e.Name, e.State, e.Version, until); err != nil {
		return err
	}
	if err := t.exec("DELETE FROM tenancy.sessions WHERE enterprise=$1", e.ID); err != nil {
		return err
	}
	if err := t.exec("DELETE FROM tenancy.invitations WHERE enterprise=$1", e.ID); err != nil {
		return err
	}
	if e.State == domain.Purged {
		return t.exec("DELETE FROM tenancy.members WHERE enterprise=$1", e.ID)
	}
	return nil
}

func (t transaction) SaveInvitation(i domain.Invitation, key []byte) error {
	result, err := t.tx.Exec(t.ctx, `INSERT INTO tenancy.invitations(enterprise,subject,digest,version,expires)
 SELECT $1::text,$2::text,$3,$4,$5 WHERE NOT EXISTS(SELECT FROM tenancy.members WHERE enterprise=$1 AND subject=$2)
 ON CONFLICT (enterprise,subject) DO UPDATE SET digest=excluded.digest,version=excluded.version,expires=excluded.expires
 WHERE NOT invitations.consumed`, i.Enterprise, i.Subject, key, i.Version, i.Expires)
	if err == nil && result.RowsAffected() != 1 {
		return domain.Conflict
	}
	return err
}

func (t transaction) FindInvitation(key []byte) (domain.Invitation, error) {
	var i domain.Invitation
	err := t.tx.QueryRow(t.ctx, "SELECT enterprise,subject,version,expires,consumed FROM tenancy.invitations WHERE digest=$1", key).Scan(&i.Enterprise, &i.Subject, &i.Version, &i.Expires, &i.Consumed)
	return i, err
}

func (t transaction) Enroll(i domain.Invitation, key, hash []byte) error {
	tag, err := t.tx.Exec(t.ctx, `UPDATE tenancy.invitations SET consumed=true
 WHERE digest=$1 AND NOT consumed AND enterprise=$2 AND subject=$3 AND version=$4`, key, i.Enterprise, i.Subject, i.Version)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return domain.Denied
	}
	return t.exec("INSERT INTO tenancy.members(enterprise,subject,password_hash) VALUES($1,$2,$3)", i.Enterprise, i.Subject, hash)
}

func (t transaction) LockMember(id, subject string) (usecase.Credential, error) {
	var c usecase.Credential
	var retry *time.Time
	err := t.tx.QueryRow(t.ctx, `SELECT enterprise,subject,enabled,password_hash,failures,retry_after FROM tenancy.members
 WHERE enterprise=$1 AND subject=$2 FOR UPDATE`, id, subject).Scan(&c.Member.Enterprise, &c.Member.Subject, &c.Member.Enabled, &c.Hash, &c.Failures, &retry)
	if retry != nil {
		c.RetryAfter = *retry
	}
	return c, err
}

func (t transaction) SaveAttempts(id, subject string, n int, retry time.Time) error {
	return t.exec("UPDATE tenancy.members SET failures=$3,retry_after=$4 WHERE enterprise=$1 AND subject=$2", id, subject, n, retry)
}

func (t transaction) Disable(m domain.Member) error {
	tag, err := t.tx.Exec(t.ctx, "UPDATE tenancy.members SET enabled=false,password_hash=''::bytea WHERE enterprise=$1 AND subject=$2", m.Enterprise, m.Subject)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return domain.Denied
	}
	return t.exec("DELETE FROM tenancy.sessions WHERE enterprise=$1 AND subject=$2", m.Enterprise, m.Subject)
}

func (t transaction) SaveSession(s domain.Session, key []byte) error {
	if err := t.exec("DELETE FROM tenancy.sessions WHERE digest IN (SELECT digest FROM tenancy.sessions WHERE expires < statement_timestamp() ORDER BY expires LIMIT 64 FOR UPDATE SKIP LOCKED)"); err != nil {
		return err
	}
	return t.exec("INSERT INTO tenancy.sessions(digest,enterprise,subject,version,audience,expires) VALUES($1,$2,$3,$4,$5,$6)", key, s.Enterprise, s.Subject, s.Version, s.Audience, s.Expires)
}

func (t transaction) Session(key []byte) (domain.Session, error) {
	var s domain.Session
	err := t.tx.QueryRow(t.ctx, "SELECT enterprise,subject,version,audience,expires FROM tenancy.sessions WHERE digest=$1", key).Scan(&s.Enterprise, &s.Subject, &s.Version, &s.Audience, &s.Expires)
	return s, err
}

func (t transaction) ForgetSession(key []byte) error {
	return t.exec("DELETE FROM tenancy.sessions WHERE digest=$1", key)
}

func (t transaction) Record(id, action, subject string, version int64) error {
	h := sha256.Sum256([]byte(id + "\x00" + subject))
	return t.exec("INSERT INTO tenancy.receipts(enterprise,action,subject_digest,version) VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING", id, action, h[:], version)
}

func (db Database) CloseSubscription(ctx context.Context, instance, audience string) (time.Time, error) {
	var closed time.Time
	err := pgx.BeginFunc(ctx, db.Pool, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, "UPDATE tenancy.installation SET closed_at=COALESCE(closed_at,clock_timestamp()) WHERE instance=$1 AND audience=$2 RETURNING closed_at", instance, audience).Scan(&closed); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM tenancy.sessions"); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, "DELETE FROM tenancy.invitations")
		return err
	})
	return closed.UTC(), err
}
