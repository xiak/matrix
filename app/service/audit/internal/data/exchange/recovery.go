package exchange

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	auditv1 "github.com/xiak/matrix/api/audit/v1"
	domain "github.com/xiak/matrix/app/service/audit/internal/domain/exchange"
)

// The subscription row has already been locked. Every instance uses the
// database clock and the same budget. Recovery reads never consume send slots.
func budget(ctx context.Context, tx pgx.Tx, r auditv1.ExchangeRequest, replay bool) error {
	query := `UPDATE exchange.subscriptions SET next_send=clock_timestamp()+interval '1 second'/rate
 WHERE scope=` + current + ` AND producer=$1 AND subscription=$2 AND (next_send IS NULL OR next_send<=clock_timestamp())`
	if replay {
		query = `UPDATE exchange.subscriptions SET next_replay=clock_timestamp()+interval '250 milliseconds'
 WHERE scope=` + current + ` AND producer=$1 AND subscription=$2 AND (next_replay IS NULL OR next_replay<=clock_timestamp())`
	}
	tag, err := tx.Exec(ctx, query, r.Producer, domain.Name(r))
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return domain.ErrLimited
	}
	return nil
}

func claim(ctx context.Context, tx pgx.Tx, p domain.Principal, r auditv1.ExchangeRequest) (uint64, error) {
	name := domain.Name(r)
	var state, requester, reviewer string
	var missing, due bool
	err := tx.QueryRow(ctx, `SELECT d.state,
 CASE WHEN approved_revision=$4 AND approval_until>clock_timestamp() THEN requester ELSE '' END,
 CASE WHEN approved_revision=$4 AND approval_until>clock_timestamp() THEN approver ELSE '' END,
 NOT EXISTS(SELECT FROM exchange.projection x WHERE (x.scope,x.producer,x.subscription,x.event_id)=(d.scope,d.producer,d.subscription,d.event_id)),
 retry_at IS NULL OR retry_at<=clock_timestamp()
 FROM exchange.deliveries d WHERE d.scope=`+current+` AND d.producer=$1 AND d.subscription=$2 AND d.id::text=$3 FOR UPDATE`,
		r.Producer, name, r.DeliveryID, int64(r.Revision)).Scan(&state, &requester, &reviewer, &missing, &due)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, domain.ErrConflict
	}
	if err != nil {
		return 0, err
	}
	if r.Command == "send" {
		if state != "PENDING" || !missing {
			return 0, domain.ErrConflict
		}
		if !due {
			return 0, domain.ErrLimited
		}
	} else {
		if err = domain.Redrive(r.Command, p.User, requester, reviewer, state, missing); err != nil {
			return 0, err
		}
		switch r.Command {
		case "requestRedrive":
			_, err = tx.Exec(ctx, `UPDATE exchange.deliveries SET requester=$4,approver='',approved_revision=$5,approval_until=clock_timestamp()+interval '15 minutes'
   WHERE scope=`+current+` AND producer=$1 AND subscription=$2 AND id::text=$3`, r.Producer, name, r.DeliveryID, p.User, int64(r.Revision))
			return 0, err
		case "approveRedrive":
			_, err = tx.Exec(ctx, `UPDATE exchange.deliveries SET approver=$4 WHERE scope=`+current+` AND producer=$1 AND subscription=$2 AND id::text=$3`, r.Producer, name, r.DeliveryID, p.User)
			return 0, err
		case "redrive":
			var valid bool
			err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM exchange.grants WHERE scope=`+current+` AND principal=$1 AND approve)`, reviewer).Scan(&valid)
			if err != nil {
				return 0, err
			}
			if !valid {
				return 0, domain.ErrForbidden
			}
		}
	}
	if err = budget(ctx, tx, r, false); err != nil {
		return 0, err
	}
	var gen uint64
	err = tx.QueryRow(ctx, `UPDATE exchange.deliveries SET state='UNKNOWN',generation=generation+1,attempts=attempts+1,
  requester='',approver='',approval_until=NULL,approved_revision=NULL,retry_at=NULL,failure=''
  WHERE scope=`+current+` AND producer=$1 AND subscription=$2 AND id::text=$3 RETURNING generation`,
		r.Producer, name, r.DeliveryID).Scan(&gen)
	return gen, err
}
