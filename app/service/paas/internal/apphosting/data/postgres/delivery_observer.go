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

var _ applicationlifecycle.DeliveryPermitStore = (*ApplicationRepository)(nil)

func readDeliveryPermit(ctx context.Context, tx pgx.Tx, tenant paas.TenantID, binding string) (applicationlifecycle.DeliveryPermitRecord, bool, error) {
	g := applicationlifecycle.DeliveryPermitRecord{Tenant: tenant, BindingID: binding}
	err := tx.QueryRow(ctx, `SELECT deployment_id,role_id,template_digest,installation_id,key_digest,purpose,
   actor_id,decision_id,coalesce(revision_decision_id,''),scope FROM paas.deployment_delivery_permits
   WHERE tenant_id=$1 AND binding_id=$2 AND approved_at<=clock_timestamp()`, tenant, binding).Scan(&g.Deployment, &g.RoleID, &g.TemplateDigest, &g.Installation, &g.KeyDigest, &g.Purpose, &g.Actor, &g.Decision, &g.RevisionDecision, &g.Scope)
	if errors.Is(err, pgx.ErrNoRows) {
		return applicationlifecycle.DeliveryPermitRecord{}, false, nil
	}
	if err == nil && !g.Valid() {
		return applicationlifecycle.DeliveryPermitRecord{}, false, applicationlifecycle.ErrResourceVersionConflict
	}
	return g, err == nil, err
}

func (r *ApplicationRepository) Permit(ctx context.Context, tenant paas.TenantID, binding string) (applicationlifecycle.DeliveryPermitRecord, bool, error) {
	var g applicationlifecycle.DeliveryPermitRecord
	var found bool
	err := withinTenantTransaction(ctx, r.pool, tenant, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		var e error
		g, found, e = readDeliveryPermit(ctx, tx, tenant, binding)
		return e
	})
	return g, found, mapApplicationTransactionError(err)
}

func (r *ApplicationRepository) RegisterPermit(ctx context.Context, g applicationlifecycle.DeliveryPermitRecord) error {
	if !g.Valid() {
		return applicationlifecycle.ErrInvalidArgument
	}
	expiry, _ := time.Parse(time.RFC3339, g.Scope.ExpiresAt)
	err := withinTenantTransaction(ctx, r.pool, g.Tenant, pgx.TxOptions{IsoLevel: pgx.Serializable}, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO paas.deployment_delivery_permits
   (tenant_id,deployment_id,binding_id,role_id,template_digest,installation_id,key_digest,purpose,actor_id,
    decision_id,revision_decision_id,scope,generation,resource_version,revision_id,expires_at)
   SELECT tenant_id,id,$3,$4,$5,$6,$7,$8,$9,$10,NULLIF($11,''),$12,generation,resource_version,application_revision_id,$16
     FROM paas.deployments WHERE tenant_id=$1 AND id=$2 AND generation=$13 AND resource_version=$14
      AND application_revision_id=$15 AND $16::timestamptz>clock_timestamp()
   ON CONFLICT DO NOTHING`, g.Tenant, g.Deployment, g.BindingID, g.RoleID, g.TemplateDigest, g.Installation, g.KeyDigest, g.Purpose, g.Actor, g.Decision, g.RevisionDecision, g.Scope, g.Scope.Generation, g.Scope.ResourceVersion, g.Scope.RevisionID, expiry)
		if err != nil {
			return err
		}
		stored, ok, err := readDeliveryPermit(ctx, tx, g.Tenant, g.BindingID)
		if err != nil {
			return err
		}
		// Reauthorization on a replay has new decision IDs. Keep the first
		// decision pair and compare every other, immutable approval field.
		g.Decision, g.RevisionDecision = stored.Decision, stored.RevisionDecision
		if !ok || stored != g {
			return applicationlifecycle.ErrResourceVersionConflict
		}
		return nil
	})
	return mapApplicationTransactionError(err)
}

func (tx *applicationTransaction) ConfirmDelivery(ctx context.Context, g applicationlifecycle.DeliveryPermitRecord, observer string, until time.Time) error {
	if g.Tenant != tx.tenantID {
		return applicationlifecycle.ErrResourceVersionConflict
	}
	var live bool
	err := tx.tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM paas.deployment_delivery_permits w
 JOIN paas.deployment_delivery_consents r ON (r.tenant_id,r.deployment_id,r.installation_id,r.project_id) =
 (w.tenant_id,w.deployment_id,w.installation_id,w.scope->>'projectId')
 WHERE w.tenant_id=$1 AND w.binding_id=$2 AND r.binding_id=$3 AND w.key_digest=$4 AND w.deployment_id=$5
 AND r.source_id='service-devops' AND w.approved_at<=clock_timestamp() AND w.scope=$7 AND w.role_id=$8 AND w.purpose=$9
 AND clock_timestamp()<least(w.expires_at,r.expires_at,$6::timestamptz))`, tx.tenantID, g.BindingID, observer, g.KeyDigest, g.Deployment, until, g.Scope, g.RoleID, g.Purpose).Scan(&live)
	if err != nil {
		return err
	}
	if !live || !time.Now().Before(until) {
		return applicationlifecycle.ErrResourceVersionConflict
	}
	return ctx.Err()
}
