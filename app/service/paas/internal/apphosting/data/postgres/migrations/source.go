package migrations

import (
	"context"
	_ "embed"
	"errors"

	"github.com/jackc/pgx/v5"

	"github.com/xiak/matrix/app/service/internal/postgresmigration"
)

var (
	//go:embed 000001_placement_core/up.sql
	upSQL string
	//go:embed 000001_placement_core/verify.sql
	verifySQL string
)

func Source() postgresmigration.Source {
	return postgresmigration.Source{
		Context: "paas", UpSQL: upSQL, VerifySQL: verifySQL,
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
 SELECT NOT row_security_active('paas.deployments')
 AND NOT row_security_active('paas.operations')
 AND NOT row_security_active('paas.capacity_claims')
 AND NOT row_security_active('paas.execution_targets')
 AND NOT row_security_active('paas.node_enrollments')
 AND NOT row_security_active('paas.terminal_sessions')
 AND NOT row_security_active('paas.audit_outbox')
 AND NOT row_security_active('paas.notification_outbox')
 AND NOT EXISTS (SELECT 1 FROM paas.notification_outbox WHERE status='PENDING')
 AND NOT EXISTS (SELECT 1 FROM paas.deployments WHERE document#>>'{spec,desiredState}' IS DISTINCT FROM 'STOPPED' OR document#>>'{status,phase}' IS DISTINCT FROM 'STOPPED')
 AND NOT EXISTS (SELECT 1 FROM paas.operations WHERE state NOT IN ('SUCCEEDED','CANCELLED','FAILED') OR lease_owner IS NOT NULL)
 AND NOT EXISTS (SELECT 1 FROM paas.capacity_claims WHERE state <> 'RELEASED')
 AND NOT EXISTS (SELECT 1 FROM paas.execution_targets WHERE id <> 'execution-target-local' AND document#>>'{spec,desiredState}' IS DISTINCT FROM 'REMOVED')
 AND NOT EXISTS (SELECT 1 FROM paas.node_enrollments WHERE state IN ('WAITING_INSTALL','VERIFYING'))
 AND NOT EXISTS (SELECT 1 FROM paas.terminal_sessions WHERE state<>'ENDED')
 AND NOT EXISTS (SELECT 1 FROM paas.audit_outbox WHERE status <> 'DELIVERED')`).Scan(&safe)
	if err != nil || !safe {
		return errors.New("product retirement has not been proved safe")
	}
	return nil
}
