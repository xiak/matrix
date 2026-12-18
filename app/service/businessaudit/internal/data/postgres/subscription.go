package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/xiak/matrix/api/contractjson"
	"github.com/xiak/matrix/app/service/businessaudit/internal/domain"
)

// Authority is a separate operator volume. Runtime receives a read-only
// mount. The workspace row serializes policy writes with admission, including
// when the evidence store is rolled back under a recovery fence.
type Authority struct {
	Recovery        string
	Basis           string
	Stream          string
	Route           string
	InitialIdentity string
	Directory       string
	Index           string
}

func (a Authority) file(space string) (string, error) {
	if !domain.ValidID(space) || !filepath.IsAbs(a.Directory) || (a.Index != "" && !domain.ValidID(a.Index)) {
		return "", domain.Invalid
	}
	return filepath.Join(a.Directory, namespace(space)+".json"), nil
}
func (a Authority) Read(space string) (domain.Subscription, error) {
	var s domain.Subscription
	path, err := a.file(space)
	if err != nil {
		return s, err
	}
	f, err := os.Open(path)
	if err != nil {
		return s, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 16385))
	if err != nil || contractjson.DecodeObjectBytes(raw, 16384, &s) != nil || !s.Valid() || s.Space != space || s.Index != a.Index {
		return domain.Subscription{}, domain.Denied
	}
	return s, nil
}
func (a Authority) save(s domain.Subscription) error {
	if !s.Valid() || s.Index != a.Index {
		return domain.Denied
	}
	path, err := a.file(s.Space)
	if err != nil {
		return err
	}
	data, err := json.Marshal(s)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(a.Directory, ".terms-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return err
	}
	if runtime.GOOS != "windows" {
		dir, err := os.Open(a.Directory)
		if err != nil {
			return err
		}
		defer dir.Close()
		return dir.Sync()
	}
	return nil
}

func (a Authority) open(space, account string, plan domain.Plan, fresh bool) error {
	old, err := a.Read(space)
	if err == nil {
		if old.Account != account || old.State != "active" || old.Terms != plan {
			return domain.Conflict
		}
		return nil
	}
	// A missing mount must never turn a restart into a new subscription.
	if !fresh || !errors.Is(err, os.ErrNotExist) {
		return domain.Denied
	}
	return a.save(domain.Subscription{Space: space, Account: account, Index: a.Index, Identity: a.InitialIdentity, Association: a.InitialIdentity, Generation: 1, State: "active", Terms: plan})
}

type Operator struct {
	Admin     *pgxpool.Pool
	Authority Authority
}

func (o Operator) locked(ctx context.Context, space string, fn func(pgx.Tx, domain.Subscription) error) error {
	if !domain.ValidID(space) {
		return domain.Invalid
	}
	return pgx.BeginFunc(ctx, o.Admin, func(tx pgx.Tx) error {
		n := pgx.Identifier{namespace(space)}.Sanitize()
		if _, err := tx.Exec(ctx, "SET LOCAL search_path TO pg_catalog,"+n+",pg_temp"); err != nil {
			return err
		}
		var account string
		var generation int64
		if err := tx.QueryRow(ctx, `SELECT runtime_login,admission_generation FROM workspace WHERE space=$1 AND coalesce(to_jsonb(workspace)->'projection_move'->>'binding',$2::text)=$2 AND coalesce(to_jsonb(workspace)->'site_state'->>'binding','')=$3 AND current_user=pg_get_userbyid((SELECT relowner FROM pg_class WHERE oid='workspace'::regclass)) FOR UPDATE`, space, o.Authority.Route, o.Authority.Recovery).Scan(&account, &generation); err != nil {
			return domain.Denied
		}
		s, err := o.Authority.Read(space)
		if err != nil || s.Account != account || s.Generation < generation {
			return domain.Denied
		}
		if err := fn(tx, s); err != nil {
			return err
		}
		// An atomic file replacement may not be visible inside an older
		// read-only deployment. New admissions require agreement between
		// independent copies. A replay repairs a missed database commit.
		current, err := o.Authority.Read(space)
		if err != nil || current.Generation < s.Generation || current.Account != account {
			return domain.Denied
		}
		if current.Generation != generation {
			_, err = tx.Exec(ctx, "UPDATE workspace SET admission_generation=$1", current.Generation)
		}
		return err
	})
}

func (o Operator) Apply(ctx context.Context, c domain.Change, now func() time.Time) (domain.Subscription, error) {
	var next domain.Subscription
	err := o.locked(ctx, c.Space, func(tx pgx.Tx, s domain.Subscription) error {
		var err error
		next, err = s.Change(c, now())
		if err != nil || s == next {
			return err
		}
		if c.Action == "resize" {
			var pending int64
			if err = tx.QueryRow(ctx, "SELECT count(*) FROM deliveries").Scan(&pending); err != nil {
				return err
			}
			if pending > next.Terms.MaxPending {
				return domain.Backlog
			}
		}
		return o.Authority.save(next)
	})
	return next, err
}

// Upgrade adds the admission fence only to an existing product workspace.
// It must run after old writers stop. It neither creates a subscription
// nor reconciles a restored database against a different policy version.
func (o Operator) Upgrade(ctx context.Context, space, account string) error {
	if !domain.ValidID(space) || !domain.ValidID(account) {
		return domain.Invalid
	}
	return pgx.BeginFunc(ctx, o.Admin, func(tx pgx.Tx) error {
		n := pgx.Identifier{namespace(space)}.Sanitize()
		if _, err := tx.Exec(ctx, "SET LOCAL search_path TO pg_catalog,"+n+",pg_temp; ALTER TABLE workspace ADD COLUMN IF NOT EXISTS admission_generation bigint CHECK(admission_generation>0)"); err != nil {
			return err
		}
		s, err := o.Authority.Read(space)
		if err != nil || s.Account != account {
			return domain.Denied
		}
		result, err := tx.Exec(ctx, `UPDATE workspace SET admission_generation=$1 WHERE space=$2 AND runtime_login=$3
   AND (admission_generation IS NULL OR admission_generation=$1)
   AND current_user=pg_get_userbyid((SELECT relowner FROM pg_class WHERE oid='workspace'::regclass))`, s.Generation, space, account)
		if err != nil {
			return err
		}
		if result.RowsAffected() != 1 {
			return domain.Conflict
		}
		_, err = tx.Exec(ctx, "ALTER TABLE workspace ALTER COLUMN admission_generation SET DEFAULT 1, ALTER COLUMN admission_generation SET NOT NULL")
		return err
	})
}

// RecoverMapping only synchronizes the database for the exact last
// approved change. Never consult a retired issuer during a command retry.
func (o Operator) RecoverMapping(ctx context.Context, m domain.Mapping) (domain.Subscription, error) {
	var result domain.Subscription
	err := o.locked(ctx, m.Space, func(_ pgx.Tx, s domain.Subscription) error {
		if s.State != "active" || s.Identity != m.Target || s.LastAction != "bind" || s.LastRequest != m.Digest() {
			return domain.Denied
		}
		result = s
		return nil
	})
	return result, err
}

// Disposition is repeatable after a crash or recovery of an older database.
// Never persist "purged" until the evidence deletion transaction has committed.
func (o Operator) Disposition(ctx context.Context, approved domain.Subscription) (domain.Subscription, error) {
	if approved.State != "purging" && approved.State != "purged" {
		return approved, domain.Denied
	}
	err := o.locked(ctx, approved.Space, func(tx pgx.Tx, s domain.Subscription) error {
		if s != approved {
			return domain.Conflict
		}
		_, err := tx.Exec(ctx, "DELETE FROM exports; DELETE FROM deliveries; DELETE FROM rebuilds; DELETE FROM consumption; DELETE FROM evidence")
		return err
	})
	if err != nil {
		return approved, err
	}
	final := approved
	err = o.locked(ctx, approved.Space, func(_ pgx.Tx, s domain.Subscription) error {
		if s.LastRequest != approved.LastRequest {
			return domain.Conflict
		}
		final.State = "purged"
		if s.State == "purged" {
			return nil
		}
		if s.State != "purging" {
			return domain.Denied
		}
		return o.Authority.save(final)
	})
	return final, err
}

func (o Operator) Relink(ctx context.Context, m domain.Mapping, before, after domain.Principal) (domain.Subscription, error) {
	var next domain.Subscription
	err := o.locked(ctx, m.Space, func(_ pgx.Tx, s domain.Subscription) error {
		var err error
		next, err = s.Relink(m, before, after)
		if err != nil || next == s {
			return err
		}
		return o.Authority.save(next)
	})
	return next, err
}
