package postgres

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	iam "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/mainline"
)

// Keep only IAM's non-secret reference and revocation tombstone for each
// purpose. A late bind must not overwrite a revoke or a newer binding.
func (r *ControlPlaneRepository) RecordVerificationGrant(ctx context.Context, p domain.PoolWorkload, b iam.WorkloadRoleBinding, action iam.Action) error {
	id, err := p.ID()
	role, ok := port.PoolRole(action)
	if err != nil || !ok || !role.Recognizes(b.Template) || iam.ValidateWorkloadRoleBinding(b) != nil ||
		b.Workload != (iam.ResourceReference{Kind: iam.ResourceDevOpsExecutorPool, ID: id}) || string(b.AccountID) != string(p.Tenant) {
		return domain.ErrPublicationDenied
	}
	var column string
	switch action {
	case iam.ActionDevOpsExecutorPoolClaim:
		column = "mr_claim_binding"
	case iam.ActionDevOpsExecutorPoolReceipt:
		column = "mr_receipt_binding"
	default:
		return domain.ErrPublicationDenied
	}
	return r.withinTenantTransaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE delivery.executor_capacity c SET `+column+`=$6::jsonb
		    FROM delivery.executor_pools p
		    WHERE p.tenant_id=c.tenant_id AND p.connection_id=c.connection_id AND p.principal=c.principal
		      AND c.tenant_id=$1 AND c.connection_id=$2 AND c.principal=$3 AND c.public_key=$4 AND p.pool_id=$5
		      AND (c.`+column+` IS NULL OR (c.`+column+`->>'createdAt')::timestamptz < $7 OR
		           (c.`+column+`->>'id'=$8 AND (c.`+column+`->>'resourceVersion')::bigint <= $9))`,
			p.Tenant, p.Connection, p.Owner, p.Signer, p.Pool, b, b.CreatedAt, b.ID, b.ResourceVersion)
		if err == nil && tag.RowsAffected() != 1 && b.Status != iam.WorkloadRoleBindingRevoked {
			return mainline.ErrStale
		}
		return err
	})
}

func (r *ControlPlaneRepository) LiveVerification(ctx context.Context, v domain.VerificationAccess) (mainline.VerificationGrant, error) {
	var g mainline.VerificationGrant
	if !v.Valid() {
		return g, port.ErrPermissionDenied
	}
	g.Pool.Tenant = v.Tenant
	err := r.withinTenantTransaction(ctx, v.Tenant, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT connection_id,principal,pool_id,public_key,pool_version,assignment_version,worker_fence,cancelling,binding
			FROM delivery.live_verification($1,$2,$3,$4,$5,$6,$7) WHERE binding->>'status'='ACTIVE'`,
			v.Run, v.Command, v.Input, v.Source, v.Revision, v.Nodes, v.Effect).Scan(
			&g.Pool.Connection, &g.Pool.Owner, &g.Pool.Pool, &g.Pool.Signer, &g.PoolVersion, &g.AssignmentVersion, &g.WorkerFence, &g.Cancelling, &g.Binding)
		if errors.Is(err, pgx.ErrNoRows) {
			return port.ErrPermissionDenied
		}
		return err
	})
	return g, err
}
