package postgres

import (
	"context"
	"github.com/jackc/pgx/v5"
	notification "github.com/xiak/matrix/api/notification/v1"
	"github.com/xiak/matrix/app/service/businessaudit/internal/domain"
)

// Read the committed evidence of this workspace only. Publication never
// participates in the intake transaction or in ELK acknowledgements.
func (l Ledger) Pending(ctx context.Context, b notification.Binding) (out []notification.Fact, err error) {
	if b.Tenant != l.Space {
		return nil, domain.Denied
	}
	err = l.within(ctx, func(tx pgx.Tx) error {
		t := transaction{l.Authority, ctx, tx}
		if _, err := t.lockSubscription(l.Space); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT digest,payload->>'outcome' FROM evidence e
 WHERE space=$1 AND received_at>=$2 AND payload->>'outcome' IN ('failure','denied')
 AND NOT EXISTS(SELECT 1 FROM notification_receipts r WHERE r.binding=$3 AND r.reference=e.digest)
 ORDER BY received_at LIMIT 64`, l.Space, b.Since, b.Subscription)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var ref, kind string
			if err := rows.Scan(&ref, &kind); err != nil {
				return err
			}
			out = append(out, notification.Fact{Message: b.Message("audit."+kind, ref), Reference: ref})
		}
		return rows.Err()
	})
	return
}
func (l Ledger) Accepted(ctx context.Context, b notification.Binding, f notification.Fact) error {
	if b.Tenant != l.Space {
		return domain.Denied
	}
	return l.within(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO notification_receipts VALUES($1,$2,$3) ON CONFLICT DO NOTHING`, b.Subscription, f.Reference, f.Message.ID)
		return err
	})
}
