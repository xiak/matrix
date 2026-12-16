// Package migration is Application PaaS's operational PostgreSQL migration
// boundary.
package migration

import (
	"context"

	"github.com/xiak/matrix/app/service/internal/postgresmigration"
	paasmigrations "github.com/xiak/matrix/app/service/paas/internal/apphosting/data/postgres/migrations"
	managedservicemigrations "github.com/xiak/matrix/app/service/paas/internal/managedservice/data/postgres/migrations"
)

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
