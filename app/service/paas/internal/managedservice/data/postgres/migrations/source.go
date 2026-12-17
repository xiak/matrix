package migrations

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"github.com/jackc/pgx/v5"
	"strings"

	"github.com/xiak/matrix/app/service/internal/postgresmigration"
	"github.com/xiak/matrix/app/service/paas/internal/managedservice/domain"
)

var (
	//go:embed 000001_service_authority/up.sql
	upSQL string
	//go:embed 000002_consumers/up.sql
	consumersSQL string
	//go:embed 000001_service_authority/verify.sql
	verifySQL string
)

func Source() postgresmigration.Source {
	// Only the compiled, validated domain catalog supplies these expressions.
	// Product onboarding must not maintain a second list inside SQL.
	var quotas, engines []string
	for _, offering := range domain.SupportedCatalog().List() {
		shapes := make([]string, 0, len(offering.QuotaShapes))
		for _, shape := range offering.QuotaShapes {
			shapes = append(shapes, catalogLiteral(shape.ID))
		}
		quotas = append(quotas, fmt.Sprintf("(offering_id = %s AND quota_shape_id IN (%s))",
			catalogLiteral(offering.ID), strings.Join(shapes, ", ")))
		engines = append(engines, fmt.Sprintf("(offering_id = %s AND engine_version = %s)",
			catalogLiteral(offering.ID), catalogLiteral(offering.EngineVersion)))
	}
	rendered := strings.NewReplacer(
		"{{managedservice.consumers}}", consumersSQL,
		"{{managedservice.quota_catalog}}", strings.Join(quotas, " OR "),
		"{{managedservice.engine_catalog}}", strings.Join(engines, " OR "),
	).Replace(upSQL)
	return postgresmigration.Source{Context: "managedservice", UpSQL: rendered, VerifySQL: verifySQL}
}

// Catalog IDs and engine versions are validated identifiers, never SQL input.
func catalogLiteral(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "''") + "'"
}

// VerifyRetirement is called after fencing new requests and stopping writers.
// Read all tenants in one snapshot. RLS-filtered views cannot prove absence.
func VerifyRetirement(ctx context.Context, adminDSN, serviceID string) error {
	var offerings []string
	for _, o := range domain.SupportedCatalog().List() {
		if o.Service.ID == serviceID {
			offerings = append(offerings, o.ID)
		}
	}
	if len(offerings) == 0 {
		return errors.New("unknown service retirement")
	}
	connection, err := pgx.Connect(ctx, adminDSN)
	if err != nil {
		return errors.New("product authority is unavailable")
	}
	defer connection.Close(ctx)
	var safe bool
	err = connection.QueryRow(ctx, `
 SELECT NOT row_security_active('managedservice.service_installations')
 AND NOT row_security_active('managedservice.quota_entitlements')
 AND NOT row_security_active('managedservice.operations')
 AND NOT row_security_active('managedservice.audit_outbox')
 AND NOT EXISTS (SELECT 1 FROM managedservice.service_installations
   WHERE offering_id=ANY($1) AND phase NOT IN ('TERMINATED','FAILED'))
 AND NOT EXISTS (SELECT 1 FROM managedservice.quota_entitlements
   WHERE offering_id=ANY($1) AND (reserved_count<>0 OR consumed_count<>0))
 AND NOT EXISTS (SELECT 1 FROM managedservice.operations AS op
  JOIN managedservice.service_installations AS inst ON inst.id=op.installation_id AND inst.tenant_id=op.tenant_id
  WHERE inst.offering_id=ANY($1) AND (op.phase IN ('PENDING','PROVISIONING') OR op.lease_owner IS NOT NULL))
 AND NOT EXISTS (SELECT 1 FROM managedservice.audit_outbox WHERE status<>'DELIVERED')`, offerings).Scan(&safe)
	if err != nil || !safe {
		return errors.New("product retirement has not been proved safe")
	}
	return nil
}
