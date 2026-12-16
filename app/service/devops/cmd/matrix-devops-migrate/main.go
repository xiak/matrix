package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	devopsmigration "github.com/xiak/matrix/app/service/devops/migration"
	"github.com/xiak/matrix/app/service/internal/migrationprocess"
	"github.com/xiak/matrix/app/service/internal/processconfig"
)

var dsnFileEnvironments = []string{
	"MATRIX_MIGRATION_DATABASE_DSN_FILE",
	"MATRIX_MIGRATION_DEVOPS_API_DSN_FILE",
	"MATRIX_MIGRATION_DEVOPS_CHECK_REPORTER_DSN_FILE",
	"MATRIX_MIGRATION_DEVOPS_SOURCE_FETCHER_DSN_FILE",
	"MATRIX_MIGRATION_DEVOPS_SOURCE_OBSERVER_DSN_FILE",
	"MATRIX_MIGRATION_DEVOPS_WORKER_DSN_FILE",
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "matrix DevOps migration failed")
		os.Exit(1)
	}
}

func run(ctx context.Context, arguments []string) error {
	if len(arguments) == 1 && arguments[0] == "verify-retirement" {
		dsn, err := processconfig.ReadText(os.Getenv(dsnFileEnvironments[0]), 16*1024, true)
		if err != nil {
			return err
		}
		return devopsmigration.VerifyApplicationRetirement(ctx, dsn)
	}
	return migrationprocess.Run(ctx, arguments, migrationprocess.Configuration{
		DSNFileEnvironments: dsnFileEnvironments,
		Apply: func(ctx context.Context, values []string) error {
			return devopsmigration.Apply(
				ctx, values[0], values[1], values[2], values[3], values[4], values[5],
			)
		},
		Verify: func(ctx context.Context, values []string) error {
			return devopsmigration.VerifyInstalled(
				ctx, values[0], values[1], values[2], values[3], values[4], values[5],
			)
		},
	})
}
