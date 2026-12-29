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
	role, ok := port.WorkloadRole(action)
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

// Return only a capped demand signal for the exact committed heartbeat.
// Do not enumerate tasks, return run IDs or lock rows during network I/O.
func (r *ControlPlaneRepository) PendingVerifications(ctx context.Context, proof mainline.HeartbeatProof) (int, error) {
	p, policy := proof.Pool, proof.Claim.Policy
	var pending int
	err := r.withinTenantTransaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM (
            SELECT 1 FROM delivery.executor_capacity c
            JOIN delivery.executor_pools pool USING(tenant_id,connection_id,principal)
            JOIN delivery.executor_registrations r USING(tenant_id,connection_id,principal)
            JOIN delivery.executor_assignments a USING(tenant_id,executor_id)
            JOIN delivery.pipeline_runs v ON v.tenant_id=a.tenant_id AND v.pipeline_id=a.pipeline_id AND v.pipeline_revision_digest=a.revision_digest
            WHERE c.tenant_id=$1 AND c.connection_id=$2 AND c.principal=$3 AND c.public_key=$4
              AND pool.pool_id=$5 AND pool.version=$6 AND pool.runner_set=$7 AND NOT pool.paused
              AND c.heartbeat_decision=$8 AND c.heartbeat_version=pool.version AND c.heartbeat_binding=$9
              AND c.seen_at=$10 AND NOT c.heartbeat_blocked
              AND c.mr_claim_binding->>'status'='ACTIVE' AND c.mr_receipt_binding->>'status'='ACTIVE'
              AND v.state='VERIFYING' AND v.cancellation_requested_at IS NULL AND NOT a.paused
              AND NOT EXISTS (SELECT FROM delivery.executor_assignments x
                WHERE x.tenant_id=a.tenant_id AND x.pipeline_id=a.pipeline_id AND x.revision_digest=a.revision_digest AND x.version>a.version)
            UNION ALL
            SELECT 1 FROM delivery.joint_checks j JOIN delivery.executor_capacity c
              ON c.tenant_id=j.tenant_id AND c.connection_id=j.route->>'connection' AND c.principal=j.route->'owner'
            WHERE j.tenant_id=$1 AND c.connection_id=$2 AND c.principal=$3 AND c.public_key=$4
              AND j.route->>'pool'=$5 AND (j.route->>'version')::bigint=$6 AND j.route->>'nodes'=$7
              AND c.heartbeat_decision=$8 AND c.heartbeat_version=$6 AND c.heartbeat_binding=$9
              AND c.seen_at=$10 AND NOT c.heartbeat_blocked
              AND c.mr_claim_binding->>'status'='ACTIVE' AND c.mr_receipt_binding->>'status'='ACTIVE'
              AND j.completed_at IS NULL AND j.deadline_at>statement_timestamp()
            LIMIT $11
        ) demand`, p.Tenant, p.Connection, p.Owner, p.Signer, p.Pool, policy.Version, policy.Nodes, proof.Decision.ID, proof.Claim.Binding, proof.Report.ObservedAt, policy.Parallelism).Scan(&pending)
	})
	return pending, err
}

func (r *ControlPlaneRepository) LiveVerification(ctx context.Context, v domain.VerificationAccess) (mainline.VerificationGrant, error) {
	var g mainline.VerificationGrant
	if !v.Valid() {
		return g, port.ErrPermissionDenied
	}
	g.Pool.Tenant = v.Tenant
	err := r.withinTenantTransaction(ctx, v.Tenant, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT connection_id,principal,pool_id,public_key,pool_version,assignment_version,worker_fence,cancelling,binding,node
			FROM delivery.live_verification($1,$2,$3,$4,$5,$6,$7,$8) WHERE binding->>'status'='ACTIVE'`,
			v.Run, v.Command, v.Input, v.Source, v.Revision, v.Nodes, v.Effect, v.Request).Scan(
			&g.Pool.Connection, &g.Pool.Owner, &g.Pool.Pool, &g.Pool.Signer, &g.PoolVersion, &g.AssignmentVersion, &g.WorkerFence, &g.Cancelling, &g.Binding, &g.Node)
		if errors.Is(err, pgx.ErrNoRows) {
			return port.ErrPermissionDenied
		}
		return err
	})
	return g, err
}

func (r *ControlPlaneRepository) ApproveVerificationNode(ctx context.Context, v domain.VerificationAccess, g mainline.VerificationGrant) error {
	if !v.Valid() || !g.Node || v.Tenant != g.Pool.Tenant || (v.Effect != "RECEIPT" && v.Effect != "CANCELLED") {
		return port.ErrPermissionDenied
	}
	return r.withinTenantTransaction(ctx, v.Tenant, func(tx pgx.Tx) error {
		var ok bool
		if err := tx.QueryRow(ctx, `SELECT delivery.approve_verification_node($1,$2,$3,$4,$5)`,
			v, g.WorkerFence, g.PoolVersion, g.AssignmentVersion, g.Binding).Scan(&ok); err != nil {
			return err
		}
		if !ok {
			return port.ErrPermissionDenied
		}
		return nil
	})
}
