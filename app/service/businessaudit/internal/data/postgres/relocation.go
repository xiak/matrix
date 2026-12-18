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
		if route.Epoch != epoch {
			if route.State != "" && route.State != "aborted" {
				return domain.Conflict
			}
			state = "copying"
			if s.State != "active" || s.Terms.Revision != revision || s.Index != o.Authority.Index {
				state = "aborted"
			}
			route = domain.Route{Binding: o.Authority.Route, Epoch: epoch, Generation: s.Generation, Deadline: now.UTC().Add(3 * time.Minute), State: state}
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
			route.State = state
		}
		_, err := tx.Exec(ctx, "UPDATE workspace SET projection_move=$1,projection_reply=NULL", route)
		return err
	})
	return state, err
}
