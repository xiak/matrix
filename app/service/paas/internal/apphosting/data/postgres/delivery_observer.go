package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	paas "github.com/xiak/matrix/api/paas/v1"
	"github.com/xiak/matrix/app/service/paas/internal/apphosting/usecase/applicationlifecycle"
)

var _ applicationlifecycle.DeliveryConsentStore = (*ApplicationRepository)(nil)

func readConsent(ctx context.Context, tx pgx.Tx, tenant paas.TenantID, binding string) (applicationlifecycle.DeliveryConsent, bool, error) {
	g := applicationlifecycle.DeliveryConsent{Tenant: tenant, BindingID: binding}
	err := tx.QueryRow(ctx, `SELECT deployment_id,role_id,template_digest,installation_id,source_id,project_id,
     generation,resource_version,expires_at,key_digest FROM paas.deployment_delivery_consents
     WHERE tenant_id=$1 AND binding_id=$2 AND approved_at<=clock_timestamp()`, tenant, binding).Scan(&g.Deployment, &g.RoleID, &g.TemplateDigest,
		&g.Installation, &g.Source, &g.Project, &g.Generation, &g.Version, &g.ExpiresAt, &g.KeyDigest)
	if errors.Is(err, pgx.ErrNoRows) {
		return applicationlifecycle.DeliveryConsent{}, false, nil
	}
	g.ExpiresAt = g.ExpiresAt.UTC()
	return g, err == nil, err
}

func (r *ApplicationRepository) DeliveryConsent(ctx context.Context, tenant paas.TenantID, binding string) (applicationlifecycle.DeliveryConsent, bool, error) {
	var g applicationlifecycle.DeliveryConsent
	var ok bool
	err := withinTenantTransaction(ctx, r.pool, tenant, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		var err error
		g, ok, err = readConsent(ctx, tx, tenant, binding)
		return err
	})
	return g, ok, mapApplicationTransactionError(err)
}

func (r *ApplicationRepository) RegisterDeliveryConsent(ctx context.Context, g applicationlifecycle.DeliveryConsent) error {
	g.ExpiresAt = g.ExpiresAt.In(time.UTC)
	err := withinTenantTransaction(ctx, r.pool, g.Tenant, pgx.TxOptions{IsoLevel: pgx.Serializable}, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO paas.deployment_delivery_consents
    (tenant_id,deployment_id,binding_id,role_id,template_digest,installation_id,source_id,
     project_id,generation,resource_version,expires_at,key_digest)
    SELECT tenant_id,id,$3,$4,$5,$6,$7,$8,generation,resource_version,$11,$12 FROM paas.deployments
    WHERE tenant_id=$1 AND id=$2 AND generation=$9 AND resource_version=$10
      AND $11::timestamptz > clock_timestamp()
    ON CONFLICT DO NOTHING`, g.Tenant, g.Deployment, g.BindingID, g.RoleID, g.TemplateDigest,
			g.Installation, g.Source, g.Project, g.Generation, g.Version, g.ExpiresAt, g.KeyDigest)
		if err != nil {
			return err
		}
		current, ok, err := readConsent(ctx, tx, g.Tenant, g.BindingID)
		if err != nil {
			return err
		}
		if !ok || current != g {
			return applicationlifecycle.ErrResourceVersionConflict
		}
		return nil
	})
	return mapApplicationTransactionError(err)
}
