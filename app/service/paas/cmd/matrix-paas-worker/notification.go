package main

import (
	"context"
	"errors"
	"os"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	paasv1 "github.com/xiak/matrix/api/paas/v1"
	"github.com/xiak/matrix/app/service/internal/processconfig"
	"github.com/xiak/matrix/app/service/paas/internal/apphosting/data/notification"
	"github.com/xiak/matrix/app/service/paas/internal/apphosting/data/postgres"
	"github.com/xiak/matrix/app/service/paas/internal/apphosting/usecase/publishnotification"
)

// This mode has no node, Docker, user or SMTP credentials. Each process
// serves a single explicitly enrolled tenant with its own client identity.
func serveNotificationWorker(ctx context.Context) error {
	const prefix = "MATRIX_PAAS_NOTIFICATION_"
	tenant := os.Getenv(prefix + "TENANT")
	if paasv1.ValidateID("tenantId", tenant) != nil {
		return errors.New("invalid notification tenant")
	}
	read := func(name string, secret bool) ([]byte, error) {
		return processconfig.ReadFile(os.Getenv(prefix+name+"_FILE"), 128*1024, secret)
	}
	ca, err := read("CA", false)
	if err != nil {
		return err
	}
	cert, err := read("CERT", false)
	if err != nil {
		return err
	}
	key, err := read("KEY", true)
	if err != nil {
		return err
	}
	receiver, err := notification.New(os.Getenv(prefix+"ORIGIN"), ca, cert, key)
	clear(key)
	if err != nil {
		return err
	}
	dsn, err := processconfig.ReadText(os.Getenv(databaseDSNFileEnvironment), 16*1024, true)
	if err != nil {
		return err
	}
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return errors.New("invalid notification database")
	}
	cfg.MaxConns = 2
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return err
	}
	defer pool.Close()
	var allowed bool
	if err = pool.QueryRow(ctx, `SELECT pg_has_role(current_user,'matrix_paas_worker','MEMBER')
 AND NOT has_table_privilege(current_user,'paas.notification_outbox','INSERT,UPDATE,DELETE')
 AND NOT has_table_privilege(current_user,'paas.notification_sources','INSERT,UPDATE,DELETE')`).Scan(&allowed); err != nil || !allowed {
		return errors.New("invalid notification database authority")
	}
	outbox := postgres.NotificationOutbox{Pool: pool}
	for ctx.Err() == nil {
		found, err := publishnotification.ProcessNext(ctx, tenant, outbox, receiver)
		if ctx.Err() != nil {
			return nil
		}
		if err != nil {
			return err
		}
		if !found {
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(250 * time.Millisecond):
			}
		}
	}
	return nil
}
