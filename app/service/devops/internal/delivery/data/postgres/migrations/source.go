package migrations

import (
	"context"
	_ "embed"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"

	sourcev1 "github.com/xiak/matrix/api/adapter/devopssource/v1"
	devopsv1 "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/internal/postgresmigration"
)

var (
	//go:embed 000001_configuration_core/bootstrap.sql
	bootstrapSQL string
	//go:embed 000001_configuration_core/up.sql
	upSQL string
	//go:embed 000001_configuration_core/verify.sql
	verifySQL string
)

func Source() postgresmigration.Source {
	// Only the binary's reviewed status protocols can be written. The table
	// and the completion command must be upgraded together, even on a reapply.
	const placeholder = "__APPROVED_CHECK_ADAPTER_IDS__"
	ids := sourcev1.CheckReporterIDs()
	if len(ids) == 0 || strings.Count(upSQL, placeholder) != 2 {
		return postgresmigration.Source{Context: "devops"}
	}
	values := make([]string, 0, len(ids))
	for _, id := range ids {
		// Resource IDs exclude quotes, escapes and SQL delimiters.
		if devopsv1.ValidateID("reporter", string(id)) != nil {
			return postgresmigration.Source{Context: "devops"}
		}
		values = append(values, "'"+string(id)+"'")
	}
	up := strings.ReplaceAll(upSQL, placeholder, strings.Join(values, ", "))

	return postgresmigration.Source{
		Context: "devops", BootstrapSQL: bootstrapSQL, UpSQL: up,
		VerifySQL: verifySQL, ExecutionRole: "matrix_devops_migrator",
	}
}

// VerifyRetirement runs with the product's migration identity after its
// writers have stopped. A filtered or incomplete view cannot prove safety.
func VerifyRetirement(ctx context.Context, adminDSN string) error {
	conn, err := pgx.Connect(ctx, adminDSN)
	if err != nil {
		return errors.New("product authority is unavailable")
	}
	defer conn.Close(ctx)
	var safe bool
	err = conn.QueryRow(ctx, `
 SELECT NOT row_security_active('delivery.pipeline_runs')
 AND NOT row_security_active('delivery.pipeline_run_tasks')
 AND NOT row_security_active('delivery.source_observation_tasks')
 AND NOT row_security_active('delivery.audit_outbox')
 AND NOT EXISTS (SELECT 1 FROM delivery.pipeline_runs WHERE state NOT IN ('SUCCEEDED','FAILED','CANCELLED'))
 AND NOT EXISTS (SELECT 1 FROM delivery.pipeline_run_tasks WHERE lease_owner IS NOT NULL OR status <> 'COMPLETED')
 AND NOT EXISTS (SELECT 1 FROM delivery.source_observation_tasks WHERE lease_owner IS NOT NULL AND lease_expires_at > now())
 AND NOT EXISTS (SELECT 1 FROM delivery.audit_outbox WHERE status <> 'DELIVERED')`).Scan(&safe)
	if err != nil || !safe {
		return errors.New("product retirement has not been proved safe")
	}
	return nil
}
