package postgres

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/xiak/matrix/app/service/paas/internal/apphosting/usecase/publishnotification"
)

type NotificationOutbox struct{ Pool *pgxpool.Pool }

func (o NotificationOutbox) Claim(ctx context.Context, tenant string) (publishnotification.Event, bool, error) {
	var e publishnotification.Event
	err := o.Pool.QueryRow(ctx, `SELECT event_id::text,deployment_id,fact,occurred_at,lease::text FROM paas.claim_notification($1)`, tenant).Scan(&e.ID, &e.Deployment, &e.Fact, &e.Occurred, &e.Lease)
	if errors.Is(err, pgx.ErrNoRows) {
		return e, false, nil
	}
	return e, err == nil, err
}

func (o NotificationOutbox) Finish(ctx context.Context, tenant string, e publishnotification.Event, outcome publishnotification.Outcome) error {
	var ok bool
	err := o.Pool.QueryRow(ctx, `SELECT paas.finish_notification($1,$2::text::uuid,$3::text::uuid,$4)`, tenant, e.ID, e.Lease, outcome).Scan(&ok)
	if err != nil || !ok {
		return errors.New("notification lease unavailable")
	}
	return nil
}
