package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	adapter "github.com/xiak/matrix/api/adapter/managedservice/v1"
	"github.com/xiak/matrix/app/service/paas/internal/composition/usecase"
)

func (s Store) ProcessConsumer(ctx context.Context, access adapter.ConsumerAccess) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback(context.Background())
	var c adapter.Consumer
	var key string
	var version int64
	err = tx.QueryRow(ctx, "SELECT * FROM managedservice.next_consumer()").Scan(&c.TenantID, &c.InstallationID, &c.OfferingID, &c.User, &c.Namespace, &key, &c.Revoke, &version)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	sealed, effect := usecase.Grant(ctx, access, c, key)
	var updated bool
	err = tx.QueryRow(ctx, "SELECT managedservice.finish_consumer($1,$2,$3,$4)", c.User, version, effect == nil, sealed).Scan(&updated)
	if err != nil || !updated {
		return true, errors.New("consumer version unavailable")
	}
	return true, tx.Commit(ctx)
}
