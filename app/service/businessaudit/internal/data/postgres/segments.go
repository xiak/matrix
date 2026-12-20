package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/xiak/matrix/app/service/businessaudit/internal/domain"
	"go.etcd.io/raft/v3"
	pb "go.etcd.io/raft/v3/raftpb"
	"google.golang.org/protobuf/proto"
)

// Keep voting state and the compressed, indexed journal in the same durable
// transaction. A witness is a full data replica. The shared search index
// never participates in voting.
func prepareSegments(ctx context.Context, tx pgx.Tx, role string, fresh bool) error {
	if fresh {
		_, err := tx.Exec(ctx, `CREATE TABLE ballot(singleton boolean PRIMARY KEY CHECK(singleton), term bigint NOT NULL, vote bigint NOT NULL, committed bigint NOT NULL, applied bigint NOT NULL CHECK(applied BETWEEN 0 AND committed));
 INSERT INTO ballot VALUES(true,0,0,0,0);
 CREATE TABLE segments(ordinal bigint PRIMARY KEY CHECK(ordinal>0), term bigint NOT NULL CHECK(term>0), payload bytea NOT NULL);
 `)
		if err != nil {
			return err
		}
	}
	_, err := tx.Exec(ctx, "GRANT SELECT, UPDATE(term,vote,committed,applied) ON ballot TO "+role+"; GRANT SELECT, INSERT, DELETE ON segments TO "+role)
	return err
}

// One dedicated session owns the durable vote. Losing that session must
// stop the voter rather than silently re-acquiring another connection.
type Journal struct {
	conn  *pgxpool.Conn
	ctx   context.Context
	last  uint64
	state *pb.HardState
}

func (l Ledger) OpenJournal(ctx context.Context) (*Journal, error) {
	if l.Authority.Recovery == "" {
		return nil, domain.Denied
	}
	c, e := l.Pool.Acquire(ctx)
	if e != nil {
		return nil, e
	}
	// Raft treats an interrupted storage read as corruption and panics.
	// Finish the current state transition on shutdown. The voting session
	// remains fenced until Close and each read has an independent deadline.
	j := &Journal{conn: c, ctx: context.WithoutCancel(ctx)}
	ok := false
	defer func() {
		if !ok {
			j.Close()
		}
	}()
	n := pgx.Identifier{namespace(l.Space)}.Sanitize()
	if _, e = c.Exec(ctx, "SET search_path TO pg_catalog,"+n+",pg_temp; SET synchronous_commit TO on"); e != nil {
		return nil, e
	}
	var lock bool
	var term, vote, committed, count uint64
	if e = c.QueryRow(ctx, `SELECT pg_try_advisory_lock(140003,hashtext(current_database()||$1)),term,vote,committed,(SELECT coalesce(max(ordinal),0) FROM segments),(SELECT count(*) FROM segments) FROM ballot,workspace WHERE site_state->>'binding'=$1 AND runtime_login=current_user`, l.Authority.Recovery).Scan(&lock, &term, &vote, &committed, &j.last, &count); e != nil {
		return nil, e
	}
	if !lock || committed > j.last || count != j.last || vote > 3 {
		return nil, domain.Conflict
	}
	j.state = &pb.HardState{Term: &term, Vote: &vote, Commit: &committed}
	ok = true
	return j, nil
}

func (j *Journal) Close() { _ = j.conn.Hijack().Close(context.Background()) }
func (j *Journal) InitialState() (*pb.HardState, *pb.ConfState, error) {
	return proto.CloneOf(j.state), &pb.ConfState{Voters: []uint64{1, 2, 3}}, nil
}
func (j *Journal) FirstIndex() (uint64, error) { return 1, nil }
func (j *Journal) LastIndex() (uint64, error)  { return j.last, nil }
func (j *Journal) Snapshot() (*pb.Snapshot, error) {
	return nil, raft.ErrSnapshotTemporarilyUnavailable
}
func (j *Journal) Term(i uint64) (uint64, error) {
	if i == 0 {
		return 0, nil
	}
	if i > j.last {
		return 0, raft.ErrUnavailable
	}
	var term uint64
	ctx, cancel := context.WithTimeout(j.ctx, 30*time.Second)
	defer cancel()
	e := j.conn.QueryRow(ctx, "SELECT term FROM segments WHERE ordinal=$1", i).Scan(&term)
	return term, e
}
func (j *Journal) Entries(lo, hi, size uint64) ([]*pb.Entry, error) {
	if lo < 1 || hi > j.last+1 || lo > hi {
		return nil, raft.ErrUnavailable
	}
	if lo == hi {
		return nil, nil
	}
	// Limit the read itself, including during catch-up from an empty replica.
	ctx, cancel := context.WithTimeout(j.ctx, 30*time.Second)
	defer cancel()
	rows, e := j.conn.Query(ctx, "SELECT ordinal,term,payload FROM segments WHERE ordinal >= $1 AND ordinal < $2 ORDER BY ordinal LIMIT 64", lo, hi)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	var n uint64
	var entries []*pb.Entry
	for rows.Next() {
		var i, t uint64
		var b []byte
		if e = rows.Scan(&i, &t, &b); e != nil {
			return nil, e
		}
		if i != lo+uint64(len(entries)) {
			return nil, domain.Corrupt
		}
		entry := &pb.Entry{Index: &i, Term: &t, Type: pb.EntryNormal.Enum(), Data: b}
		n += uint64(proto.Size(entry))
		if len(entries) > 0 && n > size {
			break
		}
		entries = append(entries, entry)
	}
	if e = rows.Err(); e != nil {
		return nil, e
	}
	if len(entries) == 0 {
		return nil, raft.ErrUnavailable
	}
	return entries, nil
}

func (j *Journal) Save(ctx context.Context, h *pb.HardState, entries []*pb.Entry) error {
	if raft.IsEmptyHardState(h) && len(entries) == 0 {
		return nil
	}
	last := j.last
	if raft.IsEmptyHardState(h) {
		h = j.state
	}
	e := pgx.BeginFunc(ctx, j.conn, func(tx pgx.Tx) error {
		if len(entries) > 0 {
			first := entries[0].GetIndex()
			if first <= j.state.GetCommit() || first > last+1 {
				return domain.Corrupt
			}
			if first <= last {
				if _, err := tx.Exec(ctx, "DELETE FROM segments WHERE ordinal >= $1", first); err != nil {
					return err
				}
			}
			last = first - 1
			for _, v := range entries {
				if v.GetIndex() != last+1 || v.GetType() != pb.EntryNormal {
					return domain.Corrupt
				}
				last++
				data := v.GetData()
				if data == nil {
					data = []byte{}
				}
				if _, err := tx.Exec(ctx, "INSERT INTO segments VALUES($1,$2,$3)", last, v.GetTerm(), data); err != nil {
					return err
				}
			}
		}
		if h.GetCommit() > last || h.GetCommit() < j.state.GetCommit() || h.GetTerm() < j.state.GetTerm() {
			return domain.Corrupt
		}
		if !proto.Equal(j.state, h) {
			tag, err := tx.Exec(ctx, "UPDATE ballot SET term=$1,vote=$2,committed=$3 WHERE term=$4 AND committed=$5", h.GetTerm(), h.GetVote(), h.GetCommit(), j.state.GetTerm(), j.state.GetCommit())
			if err != nil {
				return err
			}
			if tag.RowsAffected() != 1 {
				return domain.Conflict
			}
		}
		return nil
	})
	if e == nil {
		j.last = last
		j.state = proto.CloneOf(h)
	}
	return e
}

func (l Ledger) Committed(ctx context.Context, after uint64) ([]byte, error) {
	for {
		var data []byte
		e := l.within(ctx, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, "SELECT payload FROM segments,ballot WHERE ordinal=$1 AND ordinal<=committed AND applied=$2", after+1, after).Scan(&data)
		})
		if !errors.Is(e, pgx.ErrNoRows) {
			return data, e
		}
		// ReadIndex may reach a follower a moment before the commit notification.
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(15 * time.Millisecond):
		}
	}
}

func (l Ledger) ApplySegment(ctx context.Context, src domain.Source, index uint64, b *domain.Segment) error {
	return l.lockedRecovery(ctx, func(t transaction, p domain.Plan, s domain.Recovery) error {
		if !p.Segmented || src.Space != l.Space {
			return domain.Denied
		}
		tag, err := t.tx.Exec(ctx, "UPDATE ballot SET applied=$1 WHERE applied=$2 AND committed>=$1", index, index-1)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return domain.Conflict
		}
		if b == nil {
			return nil
		}
		h, err := t.Head(src.ID, b.At)
		if err != nil {
			return err
		}
		if s.Through != h.Confirmed || h.Sequence-s.Through != h.Pending || h.Pending == 0 && s.Digest != h.Previous {
			return domain.Corrupt
		}
		rows, err := b.Replay(src, p, h)
		if err != nil {
			return err
		}
		if len(rows) == 0 {
			return nil
		}
		payload, err := json.Marshal(rows)
		if err != nil {
			return err
		}
		// The domain has checked every link and quota. Record the whole
		// extension, including its delivery queue and charge, atomically.
		_, err = t.tx.Exec(ctx, `WITH written AS (
 INSERT INTO evidence(space,source,seq,event_id,received_at,payload,receipt,digest)
 SELECT $1,$2,(receipt->>'sequence')::bigint,receipt->>'eventId',$3,event,receipt,receipt->>'digest'
 FROM jsonb_to_recordset($4::jsonb) AS v(event jsonb,receipt jsonb)
 RETURNING source,seq,(receipt->>'eventBytes')::bigint AS bytes
), queued AS (
 INSERT INTO deliveries(source,seq) SELECT source,seq FROM written
)
INSERT INTO consumption(day,accepted,event_bytes)
 SELECT $5::text::date,count(*),sum(bytes) FROM written
 ON CONFLICT(day) DO UPDATE SET accepted=consumption.accepted+excluded.accepted,event_bytes=consumption.event_bytes+excluded.event_bytes`, src.Space, src.ID, b.At, payload, b.At.UTC().Format(time.DateOnly))
		return err
	})
}

// Page reads a bounded section of the installed evidence, never the entire
// stream. Returning the applied index and publication cursor from the same
// lock lets a restarted projector drain a committed but unconfirmed segment.
func (l Ledger) Page(ctx context.Context, src string, after int64) (index uint64, s domain.Recovery, out []domain.Record, e error) {
	e = l.lockedRecovery(ctx, func(t transaction, p domain.Plan, current domain.Recovery) error {
		if !p.Segmented {
			return domain.Denied
		}
		s = current
		// Recheck a returning site's retained tail in the same bounded
		// pages as publication. Keep the original small-workspace limit.
		limit := domain.SegmentLimit
		if after < 0 || p.AdmissionWindow() > domain.SegmentLimit {
			limit = domain.ProjectionLimit
		}
		if after < 0 {
			after = s.Through
		}
		if err := t.tx.QueryRow(ctx, "SELECT applied FROM ballot").Scan(&index); err != nil {
			return err
		}
		rows, err := t.tx.Query(ctx, "SELECT seq,space,source,event_id,received_at,digest,payload,receipt FROM evidence WHERE source=$1 AND seq>$2 ORDER BY seq LIMIT $3", src, after, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var n int64
			var space, stream, id, digest string
			var received time.Time
			var v domain.Record
			if err = rows.Scan(&n, &space, &stream, &id, &received, &digest, &v.Event, &v.Receipt); err != nil {
				return err
			}
			if n != after+1 || v.Receipt.Sequence != n || space != l.Space || stream != src || id != v.Event.ID || digest != v.Receipt.Digest || !received.Equal(v.Receipt.Received) {
				return domain.Corrupt
			}
			after = n
			out = append(out, v)
		}
		return rows.Err()
	})
	return
}

// Admission reads a single consistent head and all candidate identities.
// The conditional append still resolves competing entrances after this read.
func (l Ledger) Admission(ctx context.Context, src domain.Source, at time.Time, ids []string) (p domain.Plan, h domain.Head, prior map[string]domain.Receipt, err error) {
	if len(ids) > domain.ProjectionLimit || src.Space != l.Space {
		return p, h, nil, domain.Invalid
	}
	prior = make(map[string]domain.Receipt, len(ids))
	err = l.lockedRecovery(ctx, func(t transaction, plan domain.Plan, _ domain.Recovery) error {
		if !plan.Segmented {
			return domain.Denied
		}
		p = plan
		var e error
		if h, e = t.Head(src.ID, at); e != nil {
			return e
		}
		rows, e := t.tx.Query(ctx, "SELECT event_id,receipt,payload FROM evidence WHERE source=$1 AND event_id=ANY($2::text[])", src.ID, ids)
		if e != nil {
			return e
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			var r domain.Receipt
			var ev domain.Event
			if e = rows.Scan(&id, &r, &ev); e != nil {
				return e
			}
			if id != r.EventID || r.Source != src.ID || r.Space != src.Space || !r.Matches(ev) {
				return domain.Corrupt
			}
			prior[id] = r
		}
		return rows.Err()
	})
	return
}
