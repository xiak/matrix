package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	audit "github.com/xiak/matrix/api/audit/v1"
	"github.com/xiak/matrix/app/service/audit/internal/authority"
	d "github.com/xiak/matrix/app/service/audit/internal/domain/archive"
	flow "github.com/xiak/matrix/app/service/audit/internal/usecase/archive"
)

// Archive is a single worker session with its own installation login. It
// cannot use the Audit runtime role or choose a scope via SET.
type Archive struct {
	Conn      *pgx.Conn
	Chain     authority.ChainID
	Binding   d.Binding
	listening bool
}

func (a *Archive) Claim(ctx context.Context, id string, b d.Binding, reserve func(*flow.State) error) (flow.State, error) {
	var s flow.State
	if b != a.Binding {
		return s, d.ErrDenied
	}
	var dispatch bool
	var committed func()
	err := pgx.BeginFunc(ctx, a.Conn, func(tx pgx.Tx) error {
		read := flow.Track(ctx, flow.Claim)
		err := a.claim(ctx, tx, id, b, &s)
		read()
		if err != nil {
			return err
		}
		fresh := s.Pending == nil && s.Existing == nil
		if err = reserve(&s); err != nil {
			return err
		}
		if fresh && s.Pending != nil {
			dispatch = publishable(&s, nil)
			if !dispatch {
				return d.ErrConflict
			}
			// The reservation still holds the approved order, binding and
			// progress locks. Do not re-lock them to store the initial intent.
			if err = a.saveReserved(ctx, tx, &s); err != nil {
				return err
			}
		}
		committed = flow.Track(ctx, flow.ClaimCommit)
		return nil
	})
	if committed != nil {
		committed()
	}
	if err != nil {
		return flow.State{}, err
	}
	a.listening = true
	if dispatch {
		err = a.await(ctx, s.Pending.Permit)
	}
	return s, err
}

func (a *Archive) claim(ctx context.Context, tx pgx.Tx, id string, b d.Binding, s *flow.State) error {
	// Preserve statement order and the row lock across the fresh
	// checkpoint snapshot. Pipelining changes round trips, not isolation.
	profile, err := json.Marshal(b)
	if err != nil {
		return err
	}
	var head, pending, existing, previous []byte
	var job string
	var observed time.Time
	var batch pgx.Batch
	if !a.listening {
		batch.Queue("LISTEN " + pgx.Identifier{a.channel() + "_ready"}.Sanitize())
	}
	batch.Queue("SELECT archive.authorized($1,$2,$3,$4),clock_timestamp()", b.Alias, string(a.Chain), string(profile), id).QueryRow(func(row pgx.Row) error {
		return row.Scan(&s.Request, &observed)
	})
	batch.Queue("INSERT INTO archive.progress(scope) VALUES($1) ON CONFLICT DO NOTHING", b.Alias)
	batch.Queue(`SELECT generation,head,coalesce(job,''),pending,clock_timestamp() FROM archive.progress
   WHERE scope=$1 FOR UPDATE`, b.Alias).QueryRow(func(row pgx.Row) error {
		return row.Scan(&s.Generation, &head, &job, &pending, &s.Now)
	})
	batch.Queue(`SELECT (SELECT receipt FROM archive.checkpoints WHERE scope=$1 AND id=$2),
          (SELECT receipt FROM archive.checkpoints WHERE scope=$1 ORDER BY sequence DESC LIMIT 1)`, b.Alias, id).QueryRow(func(row pgx.Row) error {
		return row.Scan(&existing, &previous)
	})
	if err = tx.SendBatch(ctx, &batch).Close(); err != nil {
		return err
	}
	if d.CheckClock(time.Now(), observed) != nil {
		return d.ErrUnproven
	}
	if s.Request.ID != id {
		return d.ErrDenied
	}
	if existing != nil {
		return json.Unmarshal(existing, &s.Existing)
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
}

func (a *Archive) ObservedAt(ctx context.Context) (time.Time, error) {
	var at time.Time
	err := a.Conn.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&at)
	return at, err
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

func publishable(s *flow.State, receipt *flow.Signed) bool {
	return receipt == nil && s.Pending != nil && len(s.Pending.Next) > 0 && len(s.Pending.Candidates) == 0
}

// saveReserved is exclusive to the claim transaction. The worker has no
// permission to publish until that transaction returns from synchronous commit.
func (a *Archive) saveReserved(ctx context.Context, tx pgx.Tx, s *flow.State) error {
	defer flow.Track(ctx, flow.SaveIntent)()
	next, err := json.Marshal(s.Pending)
	if err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `UPDATE archive.progress SET pending=$1
		WHERE scope=$2 AND generation=$3 AND job=$4 AND pending IS NULL
		AND clock_timestamp() BETWEEN $5::timestamptz-interval '5 seconds' AND $5::timestamptz+interval '5 seconds'`,
		next, a.Binding.Alias, s.Generation, s.Request.ID, time.Now())
	if err == nil && tag.RowsAffected() != 1 {
		return d.ErrConflict
	}
	return err
}

func (a *Archive) Save(ctx context.Context, s *flow.State, receipt *flow.Signed) error {
	if err := a.persist(ctx, s, receipt); err != nil {
		return err
	}
	if !publishable(s, receipt) {
		return nil
	}
	return a.await(ctx, s.Pending.Permit)
}

func (a *Archive) persist(ctx context.Context, s *flow.State, receipt *flow.Signed) error {
	phase := flow.SaveIntent
	if receipt != nil {
		phase = flow.SaveCheckpoint
	}
	defer flow.Track(ctx, phase)()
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
	body, err := json.Marshal(a.Binding)
	if err != nil {
		return err
	}
	var raw []byte
	if receipt != nil {
		raw, err = json.Marshal(receipt)
		if err != nil {
			return err
		}
	}
	// One atomic statement fences the generation, rechecks the installation
	// and persists either the next intent or the checkpoint. No S3 wait occurs
	// under a database lock. A wake-up is sent only after commit returns.
	var changed int
	err = a.Conn.QueryRow(ctx, `WITH authorized AS MATERIALIZED (
 SELECT archive.authorized($1,$2,$3::jsonb,$4) AS request
 ), saved AS (
 UPDATE archive.progress SET pending=$6,head=coalesce($7,head),
   job=CASE WHEN $7::bytea IS NULL THEN job END
 FROM authorized WHERE scope=$1 AND generation=$5 AND job=$4 AND request->>'ID'=$4
 AND clock_timestamp() BETWEEN $8::timestamptz-interval '5 seconds' AND $8::timestamptz+interval '5 seconds'
 RETURNING scope
 ), checkpoint AS (
 INSERT INTO archive.checkpoints(scope,id,sequence,receipt)
 SELECT scope,$4,$9,$10 FROM saved WHERE $10::bytea IS NOT NULL
 )
 SELECT count(*)::int FROM saved`,
		scope, string(a.Chain), string(body), id, s.Generation, next, head, time.Now(), s.Head.Number, raw).Scan(&changed)
	if err == nil && changed != 1 {
		return d.ErrConflict
	}
	return err
}

func (a *Archive) await(ctx context.Context, permit *flow.Signed) error {
	// NOTIFY serializes queue writers through transaction end. Do not
	// hold that shared lock during a durable intent's synchronous commit.
	// If this connection dies here, the publisher scans the durable intent
	// on timeout. A hint never authorizes a write.
	notified := flow.Track(ctx, flow.NotifyPublisher)
	_, err := a.Conn.Exec(ctx, "SELECT pg_notify($1,'')", a.channel())
	notified()
	if err != nil {
		return err
	}
	defer flow.Track(ctx, flow.WaitPublication)()
	// No transaction is held here. A wake-up is only a hint to perform
	// independent version, bytes and lock checks. Timeout reconciles lost hints.
	_, err = a.WaitForPublication(ctx, permit, 200*time.Millisecond)
	return err
}

// WaitForPublication reuses the signer's existing LISTEN session. A late
// reply can wake discovery without writing another notification or intent.
func (a *Archive) WaitForPublication(ctx context.Context, permit *flow.Signed, limit time.Duration) (bool, error) {
	wake, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	channel, want := a.channel()+"_ready", ticket(permit)
	for {
		if wake.Err() != nil {
			return false, ctx.Err()
		}
		msg, err := a.Conn.WaitForNotification(wake)
		if errors.Is(err, context.DeadlineExceeded) && wake.Err() != nil {
			return false, ctx.Err()
		}
		if err != nil {
			return false, err
		}
		if msg.Channel == channel && msg.Payload == want {
			return true, nil
		}
	}
}
func ticket(permit *flow.Signed) string {
	raw, _ := json.Marshal(permit)
	return d.Digest(raw)
}
func (a *Archive) Published(ctx context.Context, permit *flow.Signed) error {
	_, err := a.Conn.Exec(ctx, "SELECT pg_notify($1,$2)", a.channel()+"_ready", ticket(permit))
	return err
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

// Own elects one consumer per installation, generation and responsibility.
// Session loss releases the lock. Progress CAS and conditional creates fence
// a delayed operation independently of the lifetime of this connection.
func (a *Archive) Own(ctx context.Context, duty string) error {
	if duty != "publish" && duty != "follow" {
		return d.ErrDenied
	}
	domain := "matrix.archive." + a.Binding.Alias + "." + a.Binding.Keys + "." + duty
	if _, err := a.Conn.Exec(ctx, "SELECT pg_advisory_lock(hashtextextended($1,0))", domain); err != nil {
		// A waiter may be disconnected before acquiring the lock. There
		// is no statement outcome to replay. Rejoin via a new session,
		// without converting a database rejection into a transport retry.
		var server *pgconn.PgError
		if a.Conn.IsClosed() && !errors.As(err, &server) {
			return pgconn.ErrConnClosed
		}
		return err
	}
	if duty == "follow" {
		_, err := a.Conn.Exec(ctx, "LISTEN "+pgx.Identifier{a.channel() + "_orders"}.Sanitize())
		return err
	}
	return nil
}

// Orders already in flight take priority over newer approvals. Never read
// or automatically approve other commands (including freezes and rotation).
func (a *Archive) Next(ctx context.Context) (string, error) {
	profile, err := json.Marshal(a.Binding)
	if err != nil {
		return "", err
	}
	for {
		var id string
		err = a.Conn.QueryRow(ctx, `SELECT o.id FROM archive.orders o
   JOIN archive.bindings b ON b.scope=o.scope AND b.profile=o.profile
   LEFT JOIN archive.progress p ON p.scope=o.scope
   WHERE o.scope=$1 AND b.profile=$2::jsonb AND b.enabled AND b.worker=session_user
   AND o.requested_by=b.proposer AND o.approved_by=b.reviewer AND b.chain=$3
   AND o.request->>'Kind' IN ('normal','late','recovery')
   AND NOT EXISTS(SELECT FROM archive.checkpoints c WHERE c.scope=o.scope AND c.id=o.id)
   ORDER BY (o.id=p.job) DESC NULLS LAST,o.approved_at,o.id LIMIT 1`, a.Binding.Alias, string(profile), string(a.Chain)).Scan(&id)
		if !errors.Is(err, pgx.ErrNoRows) {
			return id, err
		}
		wake, cancel := context.WithTimeout(ctx, 2*time.Second)
		_, err = a.Conn.WaitForNotification(wake)
		cancel()
		if err != nil && !errors.Is(err, context.DeadlineExceeded) {
			return "", err
		}
	}
}
