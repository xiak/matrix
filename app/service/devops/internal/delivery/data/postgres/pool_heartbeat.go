package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	sourcev1 "github.com/xiak/matrix/api/adapter/devopssource/v1"
	iam "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/mainline"
)

func (r *ControlPlaneRepository) HeartbeatStatus(ctx context.Context, p domain.PoolWorkload) (mainline.HeartbeatStatus, error) {
	var s mainline.HeartbeatStatus
	err := r.withinTenantTransaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		var seen *time.Time
		err := tx.QueryRow(ctx, `SELECT c.heartbeat_generation,coalesce(c.heartbeat_binding->>'id',''),c.heartbeat_blocked,
            coalesce(c.heartbeat_intent,''),p.paused,c.seen_at>transaction_timestamp()-interval '45 seconds',
            CASE WHEN c.heartbeat_decision IS NOT NULL AND c.heartbeat_version=p.version THEN c.seen_at END
            FROM delivery.executor_capacity c JOIN delivery.executor_pools p USING(tenant_id,connection_id,principal)
            WHERE c.tenant_id=$1 AND c.connection_id=$2 AND c.principal=$3 AND c.public_key=$4 AND p.pool_id=$5`,
			p.Tenant, p.Connection, p.Owner, p.Signer, p.Pool).Scan(&s.Generation, &s.Binding, &s.Blocked, &s.LastIntent, &s.Paused, &s.Current, &seen)
		if errors.Is(err, pgx.ErrNoRows) {
			return mainline.ErrStale
		}
		if seen != nil {
			s.ObservedAt = *seen
		}
		return err
	})
	return s, err
}

// Remember earlier human confirmations for the lifetime of this binding.
// A retry of the latest intent is acknowledged by the use case. An older
// one must not clear a later refusal. Automatic renewals append nothing.
func (r *ControlPlaneRepository) RegisterHeartbeat(ctx context.Context, p domain.PoolWorkload, b iam.WorkloadRoleBinding, before mainline.HeartbeatStatus, intent string) error {
	id, err := p.ID()
	spec, _ := port.WorkloadRole(iam.ActionDevOpsExecutorPoolHeartbeat)
	if err != nil || iam.ValidateWorkloadRoleBinding(b) != nil || !spec.Recognizes(b.Template) ||
		b.Workload != (iam.ResourceReference{Kind: iam.ResourceDevOpsExecutorPool, ID: id}) || string(b.AccountID) != string(p.Tenant) {
		return domain.ErrPublicationDenied
	}
	return r.withinTenantTransaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		revoke := b.Status == iam.WorkloadRoleBindingRevoked
		result, err := tx.Exec(ctx, `UPDATE delivery.executor_capacity c SET
            heartbeat_binding=CASE WHEN $6 THEN NULL ELSE $7::jsonb END,heartbeat_blocked=false,
            heartbeat_due_at=NULL,heartbeat_generation=c.heartbeat_generation+1,heartbeat_decision=NULL,
            heartbeat_version=NULL,heartbeat_intent=$8,
            heartbeat_prior_intents=CASE WHEN NOT $6 AND c.heartbeat_binding->>'id'=$9 AND c.heartbeat_intent IS NOT NULL
                THEN array_append(c.heartbeat_prior_intents,c.heartbeat_intent) ELSE '{}'::text[] END
            FROM delivery.executor_pools p
            WHERE p.tenant_id=c.tenant_id AND p.connection_id=c.connection_id AND p.principal=c.principal
            AND c.tenant_id=$1 AND c.connection_id=$2 AND c.principal=$3 AND c.public_key=$4 AND p.pool_id=$5
            AND CASE WHEN $6 THEN c.heartbeat_binding->>'id'=$9 ELSE c.heartbeat_generation=$10
                AND (c.heartbeat_binding->>'id' IS DISTINCT FROM $9 OR $8 <> ALL(c.heartbeat_prior_intents)) END`,
			p.Tenant, p.Connection, p.Owner, p.Signer, p.Pool, revoke, b, intent, b.ID, before.Generation)
		if err == nil && !revoke && result.RowsAffected() != 1 {
			return mainline.ErrStale
		}
		return err
	})
}

func (r *ControlPlaneRepository) ClaimHeartbeat(ctx context.Context, p domain.PoolWorkload, resumeVersion uint64) (mainline.HeartbeatClaim, bool, error) {
	var c mainline.HeartbeatClaim
	var due bool
	err := r.withinTenantTransaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		var b, raw []byte
		err := tx.QueryRow(ctx, `UPDATE delivery.executor_capacity c
            SET heartbeat_generation=c.heartbeat_generation+1,heartbeat_due_at=clock_timestamp()+interval '10 seconds'
            FROM delivery.executor_pools p
            WHERE c.tenant_id=p.tenant_id AND c.connection_id=p.connection_id AND c.principal=p.principal
            AND c.tenant_id=$1 AND c.connection_id=$2 AND c.principal=$3 AND c.public_key=$4 AND p.pool_id=$5
            AND (($6::bigint=0 AND NOT p.paused) OR (p.paused AND p.version=$6)) AND c.heartbeat_binding IS NOT NULL AND NOT c.heartbeat_blocked
            AND (c.heartbeat_due_at IS NULL OR c.heartbeat_due_at<=clock_timestamp())
            RETURNING c.heartbeat_generation,c.heartbeat_binding,c.document,p.pool_id,p.version,p.parallelism,p.runner_set,p.min_nodes,p.recycle_seconds`,
			p.Tenant, p.Connection, p.Owner, p.Signer, p.Pool, resumeVersion).Scan(&c.Generation, &b, &raw, &c.Policy.ID, &c.Policy.Version, &c.Policy.Parallelism,
			&c.Policy.Nodes, &c.Policy.MinNodes, &c.Policy.RecycleSeconds)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if decodeDocument("pool role binding", b, &c.Binding) != nil || decodeDocument("Capacity", raw, &c.Capacity) != nil {
			return domain.ErrPublicationDenied
		}
		c.Policy.Paused = resumeVersion != 0
		due = true
		return nil
	})
	return c, due && err == nil, err
}

func (r *ControlPlaneRepository) BlockHeartbeat(ctx context.Context, p domain.PoolWorkload, c mainline.HeartbeatClaim) error {
	return r.withinTenantTransaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE delivery.executor_capacity SET heartbeat_blocked=true,heartbeat_generation=heartbeat_generation+1
            WHERE tenant_id=$1 AND connection_id=$2 AND principal=$3 AND public_key=$4 AND heartbeat_binding=$5 AND heartbeat_generation=$6`,
			p.Tenant, p.Connection, p.Owner, p.Signer, c.Binding, c.Generation)
		return err
	})
}

// Verify the final decision and attestation again at the mutation boundary.
// No network request is made while the row locks are held.
func (r *ControlPlaneRepository) CommitHeartbeat(ctx context.Context, proof mainline.HeartbeatProof) error {
	if proof.Challenge.Resume {
		return domain.ErrPublicationDenied
	}
	return r.withinTenantTransaction(ctx, proof.Pool.Tenant, func(tx pgx.Tx) error { return persistHeartbeat(ctx, tx, proof) })
}

func persistHeartbeat(ctx context.Context, tx pgx.Tx, proof mainline.HeartbeatProof) error {
	p, c, q, report, d := proof.Pool, proof.Claim, proof.Challenge, proof.Report, proof.Decision
	b := c.Binding
	if iam.ValidateAuthorizationDecision(d) != nil || !d.Allowed || d.Subject == nil || d.Subject.Type != iam.SubjectRole ||
		d.Subject.RoleSession == nil || d.Subject.RoleSession.SourceServicePrincipalID != "service-devops" || d.Subject.ID != string(b.RoleID) ||
		d.Action != iam.ActionDevOpsExecutorPoolHeartbeat || d.ResourceMode != iam.AuthorizationResourceInstance ||
		d.Resource != (iam.ResourceReference{Kind: iam.ResourceDevOpsExecutorPool, ID: q.Workload}) || d.Resource != b.Workload ||
		string(d.TenantID) != string(p.Tenant) || d.TenantID != b.AccountID || q.BindingDigest != domain.ContentDigest([]byte(b.ID)) {
		return domain.ErrPublicationDenied
	}
	renewed, err := report.Renew(p, q, c.Capacity, c.Policy, time.Now(), sourcev1.ManagedRepository)
	if err != nil {
		return err
	}

	var version uint64
	err = tx.QueryRow(ctx, `SELECT version FROM delivery.executor_pools
            WHERE tenant_id=$1 AND connection_id=$2 AND principal=$3 AND pool_id=$4 AND paused=$5 FOR SHARE`,
		p.Tenant, p.Connection, p.Owner, p.Pool, q.Resume).Scan(&version)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && version != c.Policy.Version {
		return mainline.ErrStale
	}
	if err != nil {
		return err
	}
	effective := version
	if q.Resume {
		effective++
	}
	result, err := tx.Exec(ctx, `UPDATE delivery.executor_capacity
            SET document=$7,seen_at=$8,heartbeat_decision=$9,heartbeat_version=$10,heartbeat_generation=heartbeat_generation+1
            WHERE tenant_id=$1 AND connection_id=$2 AND principal=$3 AND public_key=$4 AND heartbeat_binding=$5
            AND heartbeat_generation=$6 AND NOT heartbeat_blocked AND heartbeat_due_at>clock_timestamp()
            AND seen_at<$8 AND $8 BETWEEN clock_timestamp()-interval '5 seconds' AND clock_timestamp()+interval '5 seconds'
            AND document=$11 AND $12::timestamptz BETWEEN clock_timestamp()-interval '5 seconds' AND clock_timestamp()+interval '5 seconds'`,
		p.Tenant, p.Connection, p.Owner, p.Signer, b, c.Generation, renewed, report.ObservedAt, d.ID, effective, c.Capacity, d.DecidedAt)
	if err == nil && result.RowsAffected() != 1 {
		return mainline.ErrStale
	}
	return err
}
