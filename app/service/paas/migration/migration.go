// Package migration is Application PaaS's operational PostgreSQL migration
// boundary.
package migration

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"

	paasv1 "github.com/xiak/matrix/api/paas/v1"
	"github.com/xiak/matrix/app/service/internal/postgresmigration"
	paasmigrations "github.com/xiak/matrix/app/service/paas/internal/apphosting/data/postgres/migrations"
	managedservicemigrations "github.com/xiak/matrix/app/service/paas/internal/managedservice/data/postgres/migrations"
)

// ConfigureNotificationSource is an explicit operator opt-in. Withdrawal
// tombstones undelivered work, including leases left by a crash.
func ConfigureNotificationSource(ctx context.Context, dsn, tenant, deployment, action string) error {
	if paasv1.ValidateID("tenantId", tenant) != nil || paasv1.ValidateID("deploymentId", deployment) != nil || (action != "enable" && action != "disable") {
		return errors.New("invalid deployment notification source")
	}
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		return errors.New("notification source database unavailable")
	}
	defer conn.Close(ctx)
	return pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT set_config('matrix.tenant_id',$1,true)`, tenant); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO paas.notification_sources AS s(tenant_id,deployment_id,enabled)
 VALUES ($1,$2,$3) ON CONFLICT(tenant_id,deployment_id) DO UPDATE SET
 enabled=excluded.enabled,pressure='NORMAL',last_sample=NULL WHERE s.enabled<>excluded.enabled`, tenant, deployment, action == "enable"); err != nil {
			return err
		}
		if action == "disable" {
			_, err := tx.Exec(ctx, `UPDATE paas.notification_outbox SET status='CANCELLED',lease=NULL
 WHERE (tenant_id,deployment_id)=($1,$2) AND status='PENDING'`, tenant, deployment)
			return err
		}
		return nil
	})
}

func Up(ctx context.Context, executor postgresmigration.Executor) error {
	return postgresmigration.Up(ctx, executor, source())
}

func Verify(ctx context.Context, executor postgresmigration.Executor) error {
	return postgresmigration.Verify(ctx, executor, source())
}

func runtimeLogins(apiDSN, workerDSN string) []postgresmigration.Login {
	return []postgresmigration.Login{
		{Name: "matrix_paas_api_login", Group: "matrix_paas_api", DSN: apiDSN},
		{Name: "matrix_paas_worker_login", Group: "matrix_paas_worker", DSN: workerDSN},
	}
}
func Apply(ctx context.Context, adminDSN, apiDSN, workerDSN string) error {
	return postgresmigration.Apply(ctx, adminDSN, source(), runtimeLogins(apiDSN, workerDSN))
}
func VerifyInstalled(ctx context.Context, adminDSN, apiDSN, workerDSN string) error {
	return postgresmigration.VerifyInstalled(ctx, adminDSN, source(), runtimeLogins(apiDSN, workerDSN))
}
func ApplyManaged(ctx context.Context, adminDSN, apiDSN, workerDSN string) error {
	return postgresmigration.Apply(ctx, adminDSN, managedservicemigrations.Source(), runtimeLogins(apiDSN, workerDSN))
}
func VerifyManaged(ctx context.Context, adminDSN, apiDSN, workerDSN string) error {
	return postgresmigration.VerifyInstalled(ctx, adminDSN, managedservicemigrations.Source(), runtimeLogins(apiDSN, workerDSN))
}
func VerifyRetirement(ctx context.Context, adminDSN, serviceID string) error {
	return managedservicemigrations.VerifyRetirement(ctx, adminDSN, serviceID)
}

func source() postgresmigration.Source {
	apphosting := paasmigrations.Source()
	managedservice := managedservicemigrations.Source()
	return postgresmigration.Source{
		Context:   "paas",
		UpSQL:     apphosting.UpSQL + "\n" + managedservice.UpSQL,
		VerifySQL: apphosting.VerifySQL + "\n" + managedservice.VerifySQL,
	}
}

func VerifyApplicationRetirement(ctx context.Context, adminDSN string) error {
	return paasmigrations.VerifyRetirement(ctx, adminDSN)
}
