package postgres

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/xiak/matrix/app/service/businessaudit/internal/domain"
)

func (l Ledger) Route(ctx context.Context) (domain.Route, error) {
	var r domain.Route
	err := l.within(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT coalesce(projection_move,'{}'::jsonb) FROM workspace WHERE space=$1 AND runtime_login=current_user", l.Space).Scan(&r)
	})
	if err == nil && r.Binding != "" && r.Binding != l.Authority.Route {
		return domain.Route{}, domain.Denied
	}
	return r, err
}

func (l Ledger) Reply(ctx context.Context, r domain.Route, proof domain.ProjectionReply) error {
	return l.within(ctx, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "UPDATE workspace SET projection_reply=$1 WHERE space=$2 AND runtime_login=current_user AND projection_move=$3 AND (projection_reply IS NULL OR projection_reply->>'failed'='false')", proof, l.Space, r)
		if err == nil && tag.RowsAffected() != 1 {
			return domain.Conflict
		}
		return err
	})
}

// Poll once. Application traffic never waits on ELK while holding this lock.
// Replaying a lost terminal decision cannot reopen or reverse it.
func (o Operator) Relocate(ctx context.Context, space, revision string, epoch int64) (string, error) {
	var state string
	err := o.locked(ctx, space, func(tx pgx.Tx, s domain.Subscription) error {
		var route domain.Route
		var reply domain.ProjectionReply
		var now time.Time
		if err := tx.QueryRow(ctx, "SELECT coalesce(projection_move,'{}'::jsonb),coalesce(projection_reply,'{}'::jsonb),clock_timestamp() FROM workspace").Scan(&route, &reply, &now); err != nil {
			return err
		}
		if epoch <= 0 || epoch < route.Epoch || o.Authority.Route == "" || route.Binding != "" && route.Binding != o.Authority.Route {
			return domain.Denied
		}
		if epoch == route.Epoch && route.Basis != o.Authority.Basis {
			return domain.Denied
		}
		if route.Epoch != epoch {
			if route.State != "" && route.State != "aborted" {
				return domain.Conflict
			}
			state = "copying"
			if s.State != "active" || s.Terms.Revision != revision || s.Index != o.Authority.Index {
				state = "aborted"
			}
			route = domain.Route{Basis: o.Authority.Basis, Binding: o.Authority.Route, Epoch: epoch, Generation: s.Generation, Deadline: now.UTC().Add(3 * time.Minute), State: state, Stream: o.Authority.Stream}
			if route.Stream != "" {
				var others bool
				if err := tx.QueryRow(ctx, "SELECT count(*),coalesce(bool_or(source<>$1),false) FROM evidence", route.Stream).Scan(&route.Barrier, &others); err != nil {
					return err
				}
				if others || route.Barrier == 0 {
					state = "aborted"
					route.State = state
				}
			}
		} else {
			var rows int64
			if route.State == "copying" && reply.Epoch == epoch {
				if err := tx.QueryRow(ctx, "SELECT count(*) FROM evidence").Scan(&rows); err != nil {
					return err
				}
			}
			state = route.Decide(now, s, reply, rows)
			if state == route.State {
				return nil
			}
			if state == "committed" && route.Stream != "" {
				// A source delivery might already have acknowledged a row beyond the
				// target proof. Restore that suffix in the very same transaction.
				if !matchesHead(ctx, tx, route.Stream, reply) {
					state = "aborted"
				} else {
					if _, err := tx.Exec(ctx, "DELETE FROM rebuilds WHERE source=$1", route.Stream); err != nil {
						return err
					}
					if _, err := tx.Exec(ctx, "DELETE FROM deliveries WHERE source=$1 AND seq<=$2", route.Stream, reply.Count); err != nil {
						return err
					}
					if _, err := tx.Exec(ctx, "INSERT INTO deliveries(source,seq) SELECT source,seq FROM evidence WHERE source=$1 AND seq>$2 ON CONFLICT DO NOTHING", route.Stream, reply.Count); err != nil {
						return err
					}
					route.Through = reply.Count
				}
			}
			route.State = state
		}
		_, err := tx.Exec(ctx, "UPDATE workspace SET projection_move=$1,projection_reply=NULL", route)
		return err
	})
	return state, err
}

func matchesHead(ctx context.Context, tx pgx.Tx, source string, p domain.ProjectionReply) bool {
	var same bool
	return tx.QueryRow(ctx, "SELECT digest=$3 FROM evidence WHERE source=$1 AND seq=$2", source, p.Count, p.Digest).Scan(&same) == nil && same
}

// No old local delivery may acknowledge work owned by a regional worker.
func (l Ledger) local(ctx context.Context, tx pgx.Tx) error {
	if l.Authority.Stream == "" {
		return nil
	}
	var moved bool
	if err := tx.QueryRow(ctx, "SELECT coalesce(projection_move->>'state'='committed',false) FROM workspace").Scan(&moved); err != nil {
		return err
	}
	if moved {
		return domain.Conflict
	}
	return nil
}

func (l Ledger) Progress(ctx context.Context, r domain.Route) (head, seen int64, err error) {
	err = l.within(ctx, func(tx pgx.Tx) error {
		// Use only the last verified remote head. A rebuild forces a full check.
		return tx.QueryRow(ctx, `SELECT coalesce((SELECT max(seq) FROM evidence WHERE source=$1),0),
 CASE WHEN EXISTS(SELECT FROM rebuilds WHERE source=$1) THEN 0 ELSE greatest($2::bigint,coalesce((projection_reply->>'count')::bigint,0)) END
 FROM workspace WHERE projection_move=$3 AND runtime_login=current_user`, r.Stream, r.Through, r).Scan(&head, &seen)
	})
	return
}
func (l Ledger) AdvanceReplica(ctx context.Context, r domain.Route, reply domain.ProjectionReply) error {
	if r.State != "committed" || r.Stream == "" || r.Stream != l.Authority.Stream || r.Epoch != reply.Epoch || reply.Failed || reply.Count < r.Through {
		return domain.Conflict
	}
	return l.within(ctx, func(tx pgx.Tx) error {
		if _, err := (transaction{l.Authority, ctx, tx}).LockSpace(l.Space); err != nil {
			return err
		}
		if !matchesHead(ctx, tx, r.Stream, reply) {
			return domain.Corrupt
		}
		tag, err := tx.Exec(ctx, `UPDATE workspace SET projection_reply=$1 WHERE projection_move=$2 AND
 coalesce((projection_reply->>'count')::bigint,0)<=$3`, reply, r, reply.Count)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return domain.Conflict
		}
		if _, err := tx.Exec(ctx, "DELETE FROM rebuilds WHERE source=$1 AND through_seq<=$2", r.Stream, reply.Count); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "DELETE FROM deliveries WHERE source=$1 AND seq<=$2", r.Stream, reply.Count)
		return err
	})
}
