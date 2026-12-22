package postgres

import (
	"context"
	notification "github.com/xiak/matrix/api/notification/v1"
	"github.com/xiak/matrix/app/service/tenancy/internal/usecase"
)

// An invitation is actionable only until it is redeemed, superseded or
// expires. Neither the invitee nor the redemption token leaves this product.
func (db Database) Pending(ctx context.Context, b notification.Binding) (out []notification.Fact, err error) {
	err = db.Within(ctx, func(u usecase.Tx) error {
		t := u.(transaction)
		rows, err := t.tx.Query(ctx, `SELECT encode(sha256(i.digest),'hex') FROM tenancy.invitations i
 JOIN tenancy.enterprises e ON e.id=i.enterprise AND e.version=i.version
 WHERE e.id=$1 AND e.state='active' AND NOT i.consumed AND i.expires>clock_timestamp()
 AND i.expires-interval '1 hour'>=$2
 AND NOT EXISTS(SELECT 1 FROM tenancy.notification_receipts r WHERE r.binding=$3 AND r.reference=encode(sha256(i.digest),'hex'))
 ORDER BY i.expires LIMIT 64`, b.Tenant, b.Since, b.Subscription)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var ref string
			if err := rows.Scan(&ref); err != nil {
				return err
			}
			out = append(out, notification.Fact{Message: b.Message("tenant.invitation", ref), Reference: ref})
		}
		return rows.Err()
	})
	return
}
func (db Database) Accepted(ctx context.Context, b notification.Binding, f notification.Fact) error {
	return db.Within(ctx, func(u usecase.Tx) error {
		return u.(transaction).exec(`INSERT INTO tenancy.notification_receipts VALUES($1,$2,$3) ON CONFLICT DO NOTHING`, b.Subscription, f.Reference, f.Message.ID)
	})
}
