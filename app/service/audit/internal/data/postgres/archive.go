package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	audit "github.com/xiak/matrix/api/audit/v1"
	"github.com/xiak/matrix/app/service/audit/internal/authority"
	d "github.com/xiak/matrix/app/service/audit/internal/domain/archive"
	flow "github.com/xiak/matrix/app/service/audit/internal/usecase/archive"
)

// Archive is a single worker session with its own installation login. It
// cannot use the Audit runtime role or choose a scope via SET.
type Archive struct {
	Conn    *pgx.Conn
	Chain   authority.ChainID
	Binding d.Binding
}

func (a *Archive) guard(ctx context.Context, tx pgx.Tx, op string) (d.Request, error) {
	var r d.Request
	body, err := json.Marshal(a.Binding)
	if err != nil {
		return r, err
	}
	var observed time.Time
	if err = tx.QueryRow(ctx, "SELECT archive.authorized($1,$2,$3,$4),clock_timestamp()", a.Binding.Alias, string(a.Chain), string(body), op).Scan(&r, &observed); err != nil {
		return r, err
	}
	if d.CheckClock(time.Now(), observed) != nil {
		return r, d.ErrUnproven
	}
	if r.ID != op {
		return r, d.ErrDenied
	}
	return r, nil
}

func (a *Archive) Claim(ctx context.Context, id string, b d.Binding) (flow.State, error) {
	var s flow.State
	if b != a.Binding {
		return s, d.ErrDenied
	}
	err := pgx.BeginFunc(ctx, a.Conn, func(tx pgx.Tx) error {
		var err error
		if s.Request, err = a.guard(ctx, tx, id); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, "INSERT INTO archive.progress(scope) VALUES($1) ON CONFLICT DO NOTHING", b.Alias); err != nil {
			return err
		}
		var head, pending, existing []byte
		var job string
		if err = tx.QueryRow(ctx, `SELECT generation,head,coalesce(job,''),pending,clock_timestamp() FROM archive.progress
  WHERE scope=$1 FOR UPDATE`, b.Alias).Scan(&s.Generation, &head, &job, &pending, &s.Now); err != nil {
			return err
		}
		if err = tx.QueryRow(ctx, "SELECT (SELECT receipt FROM archive.checkpoints WHERE scope=$1 AND id=$2)", b.Alias, id).Scan(&existing); err != nil {
			return err
		}
		if existing != nil {
			return json.Unmarshal(existing, &s.Existing)
		}
		var previous []byte
		if err = tx.QueryRow(ctx, "SELECT (SELECT receipt FROM archive.checkpoints WHERE scope=$1 ORDER BY sequence DESC LIMIT 1)", b.Alias).Scan(&previous); err != nil {
			return err
		}
		if previous != nil {
			if err = json.Unmarshal(previous, &s.Previous); err != nil {
				return err
			}
		}
		if pending != nil && job != id {
			return d.ErrConflict
		}
		if head != nil {
			if err = json.Unmarshal(head, &s.Head); err != nil {
				return err
			}
		}
		if pending != nil {
			if err = json.Unmarshal(pending, &s.Pending); err != nil {
				return err
			}
		}
		if err = s.Request.Validate(s.Head); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `UPDATE archive.progress SET job=$2,generation=generation+1 WHERE scope=$1 RETURNING generation`, b.Alias, id).Scan(&s.Generation)
	})
	return s, err
}

func (a *Archive) Records(ctx context.Context, first uint64, n int) ([]audit.AuditRecord, error) {
	rows, err := a.Conn.Query(ctx, `SELECT chain_id,sequence,source,event_id,event_document,canonical_document,
 content_digest,previous_hash,record_hash,ingested_at,retention FROM archive.records($1,$2) ORDER BY sequence`, first, n)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []audit.AuditRecord
	for rows.Next() {
		r, _, err := scanAuditRecord(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, r)
	}
	return result, rows.Err()
}

func (a *Archive) Save(ctx context.Context, s *flow.State, receipt *flow.Signed) error {
	var next []byte
	var err error
	if receipt == nil {
		next, err = json.Marshal(s.Pending)
		if err != nil {
			return err
		}
	}
	var head []byte
	if receipt != nil {
		head, err = json.Marshal(s.Head)
		if err != nil {
			return err
		}
	}
	scope, id := a.Binding.Alias, s.Request.ID
	return pgx.BeginFunc(ctx, a.Conn, func(tx pgx.Tx) error {
		if _, err := a.guard(ctx, tx, id); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE archive.progress SET pending=$4,head=coalesce($5,head),
   job=CASE WHEN $5::bytea IS NULL THEN job END
   WHERE scope=$1 AND generation=$2 AND job=$3`, scope, s.Generation, id, next, head)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return d.ErrConflict
		}
		if receipt == nil {
			if s.Pending != nil && len(s.Pending.Next) > 0 && len(s.Pending.Candidates) == 0 {
				// A hint is emitted only on commit. Neither alias nor event data
				// travels through LISTEN, and a wakeup confers no read/write right.
				_, err = tx.Exec(ctx, "SELECT pg_notify($1,'')", a.channel())
				return err
			}
			return nil
		}
		raw, err := json.Marshal(receipt)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "INSERT INTO archive.checkpoints(scope,id,sequence,receipt) VALUES($1,$2,$3,$4)", scope, id, s.Head.Number, raw)
		return err
	})
}

func (a *Archive) channel() string { return "archive_" + d.Digest([]byte(a.Binding.Keys))[:48] }

func (a *Archive) Publication(ctx context.Context, wait bool) (string, flow.Pending, error) {
	if !wait {
		if _, err := a.Conn.Exec(ctx, "LISTEN "+pgx.Identifier{a.channel()}.Sanitize()); err != nil {
			return "", flow.Pending{}, err
		}
	} else {
		// Subscribe before the initial read. A bounded reconciliation scan also
		// discovers reservations that predate the listener or a missed hint.
		wake, cancel := context.WithTimeout(ctx, 2*time.Second)
		_, err := a.Conn.WaitForNotification(wake)
		cancel()
		if err != nil && !errors.Is(err, context.DeadlineExceeded) {
			return "", flow.Pending{}, err
		}
	}
	var job string
	var work flow.Pending
	var data []byte
	var observed time.Time
	raw, err := json.Marshal(a.Binding)
	if err != nil {
		return "", work, err
	}
	err = a.Conn.QueryRow(ctx, "SELECT * FROM archive.publication($1,$2)", a.Binding.Alias, string(raw)).Scan(&job, &data, &observed)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", work, nil
	}
	if err != nil {
		return "", work, err
	}
	if err = d.CheckClock(time.Now(), observed); err != nil {
		return "", work, err
	}
	if err = json.Unmarshal(data, &work); err != nil {
		return "", work, err
	}
	if len(work.Next) == 0 || work.Permit == nil {
		return "", work, nil
	}
	return job, work, nil
}

func (a *Archive) Retained(ctx context.Context, after uint64) (*flow.Signed, error) {
	var data []byte
	var observed time.Time
	raw, err := json.Marshal(a.Binding)
	if err != nil {
		return nil, err
	}
	err = a.Conn.QueryRow(ctx, "SELECT * FROM archive.retained($1,$2,$3)", a.Binding.Alias, string(raw), after).Scan(&data, &observed)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if err = d.CheckClock(time.Now(), observed); err != nil {
		return nil, err
	}
	var result flow.Signed
	return &result, json.Unmarshal(data, &result)
}
