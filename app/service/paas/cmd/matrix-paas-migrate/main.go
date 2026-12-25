package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	managedserviceadapterv1 "github.com/xiak/matrix/api/adapter/managedservice/v1"
	"github.com/xiak/matrix/app/service/internal/migrationprocess"
	"github.com/xiak/matrix/app/service/internal/processconfig"
	paasmigration "github.com/xiak/matrix/app/service/paas/migration"
)

var dsnFileEnvironments = []string{
	"MATRIX_MIGRATION_DATABASE_DSN_FILE",
	"MATRIX_MIGRATION_PAAS_API_DSN_FILE",
	"MATRIX_MIGRATION_PAAS_WORKER_DSN_FILE",
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "matrix PaaS migration failed")
		os.Exit(1)
	}
}

func run(ctx context.Context, arguments []string) error {
	managed, err := managedserviceadapterv1.ManagedProcess(os.Getenv(managedserviceadapterv1.ExecutionEnvironment))
	if err != nil {
		return err
	}
	apply, verify := paasmigration.Apply, paasmigration.VerifyInstalled
	if managed {
		apply, verify = paasmigration.ApplyManaged, paasmigration.VerifyManaged
		if len(arguments) == 2 && arguments[0] == "verify-retirement" {
			if _, ok := managedserviceadapterv1.Provider(arguments[1]); !ok {
				return errors.New("unknown product")
			}
			dsn, err := processconfig.ReadText(os.Getenv(dsnFileEnvironments[0]), 16*1024, true)
			if err != nil {
				return err
			}
			return paasmigration.VerifyRetirement(ctx, dsn, arguments[1])
		}
	}
	if !managed && len(arguments) == 4 && arguments[0] == "configure-notification-source" {
		dsn, err := processconfig.ReadText(os.Getenv(dsnFileEnvironments[0]), 16*1024, true)
		if err != nil {
			return err
		}
		return paasmigration.ConfigureNotificationSource(ctx, dsn, arguments[1], arguments[2], arguments[3])
	}
	if !managed && len(arguments) == 1 && arguments[0] == "verify-retirement" {
		dsn, err := processconfig.ReadText(os.Getenv(dsnFileEnvironments[0]), 16*1024, true)
		if err != nil {
			return err
		}
		return paasmigration.VerifyApplicationRetirement(ctx, dsn)
	}
	return migrationprocess.Run(ctx, arguments, migrationprocess.Configuration{
		DSNFileEnvironments: dsnFileEnvironments,
		Apply: func(ctx context.Context, values []string) error {
			return apply(ctx, values[0], values[1], values[2])
		},
		Verify: func(ctx context.Context, values []string) error {
			return verify(ctx, values[0], values[1], values[2])
		},
	})
}
