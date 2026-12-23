package exchange

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/jackc/pgx/v5"
	auditv1 "github.com/xiak/matrix/api/audit/v1"
	domain "github.com/xiak/matrix/app/service/audit/internal/domain/exchange"
	usecase "github.com/xiak/matrix/app/service/audit/internal/usecase/exchange"
)

func (l *Ledger) Parcel(ctx context.Context, p domain.Principal, r auditv1.ExchangeRequest, gen uint64) (usecase.Parcel, error) {
	var parcel usecase.Parcel
	err := l.within(ctx, p, r, func(tx pgx.Tx, _ domain.Grant) error {
		var needed bool
		err := tx.QueryRow(ctx, `SELECT s.requires_inbox AND i.event_id IS NULL,
   s.transport,s.route_epoch,s.route_digest,s.requires_inbox,x.alias::text,a.event_id,CASE WHEN s.requires_inbox AND i.event_id IS NULL THEN a.content ELSE ''::bytea END
   FROM exchange.deliveries d JOIN exchange.subscriptions s USING(scope,producer,subscription)
   JOIN exchange.sources x USING(scope,producer)
   JOIN exchange.accepted a USING(scope,producer,event_id)
   LEFT JOIN exchange.inbox i USING(scope,producer,subscription,event_id)
   WHERE d.scope=`+current+` AND d.producer=$1 AND d.subscription=$2 AND d.id::text=$3 AND d.generation=$4 AND d.state='UNKNOWN'
    AND s.state='ACTIVE' AND s.revision=$5 AND encode(sha256(a.content),'hex')=a.digest AND (i.content IS NULL OR i.content=a.content)`,
			r.Producer, domain.Name(r), r.DeliveryID, int64(gen), int64(r.Revision)).Scan(&needed, &parcel.Route.ID, &parcel.Route.Epoch, &parcel.Route.Digest, &parcel.Route.Durable, &parcel.Source, &parcel.EventID, &parcel.Content)
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && needed && len(parcel.Content) == 0) {
			return domain.ErrConflict
		}
		return err
	})
	return parcel, err
}

// Consumer ACK is permitted only after this transaction commits. A duplicate
// can be drained after restart but cannot create an intent or a live receipt.
func (l *Ledger) Stage(ctx context.Context, p domain.Principal, r auditv1.ExchangeRequest, gen uint64, route auditv1.ExchangeRoute, content []byte) error {
	var event auditv1.ExchangeEvent
	if len(content) > 65536 || json.Unmarshal(content, &event) != nil {
		return domain.ErrConflict
	}
	return l.within(ctx, p, r, func(tx pgx.Tx, _ domain.Grant) error {
		sub, err := load(ctx, tx, r, true)
		if err != nil {
			return err
		}
		if sub.Revision != r.Revision || sub.Route != route || !sub.Route.Durable || !sub.Matches(event) {
			return domain.ErrConflict
		}
		var ok bool
		err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM exchange.deliveries
   WHERE scope=`+current+` AND producer=$1 AND subscription=$2 AND id::text=$3 AND generation=$4 AND state='UNKNOWN')`,
			r.Producer, domain.Name(r), r.DeliveryID, int64(gen)).Scan(&ok)
		if err != nil {
			return err
		}
		if !ok {
			return domain.ErrConflict
		}
		tag, err := tx.Exec(ctx, `INSERT INTO exchange.inbox(scope,producer,subscription,event_id,content)
    SELECT d.scope,d.producer,d.subscription,d.event_id,$4 FROM exchange.deliveries d JOIN exchange.accepted a USING(scope,producer,event_id)
    WHERE d.scope=`+current+` AND d.producer=$1 AND d.subscription=$2 AND d.event_id=$3 AND d.generation>0
     AND a.content=$4 AND a.digest=encode(sha256($4),'hex') ON CONFLICT DO NOTHING`, r.Producer, domain.Name(r), event.ID, content)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 1 {
			return nil
		}
		err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM exchange.inbox WHERE scope=`+current+` AND producer=$1 AND subscription=$2 AND event_id=$3 AND content=$4)`,
			r.Producer, domain.Name(r), event.ID, content).Scan(&ok)
		if err != nil {
			return err
		}
		if !ok {
			return domain.ErrConflict
		}
		return nil
	})
}

func (l *Ledger) Interrupted(ctx context.Context, p domain.Principal, r auditv1.ExchangeRequest, gen uint64, reason string) error {
	return l.within(ctx, p, r, func(tx pgx.Tx, _ domain.Grant) error {
		_, err := tx.Exec(ctx, `UPDATE exchange.deliveries SET failure=$5
   WHERE scope=`+current+` AND producer=$1 AND subscription=$2 AND id::text=$3 AND generation=$4 AND state='UNKNOWN'`,
			r.Producer, domain.Name(r), r.DeliveryID, int64(gen), reason)
		return err
	})
}
