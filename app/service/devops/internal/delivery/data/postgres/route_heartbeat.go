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

func confirmRoute(ctx context.Context, tx pgx.Tx, r domain.DeliveryRoute) error {
	current, _, err := readDeliveryRoute(ctx, tx, r.Pool.Tenant, r.Pool.Owner, r.Assignment.Pipeline)
	if err != nil {
		return err
	}
	if current != r {
		return mainline.ErrStale
	}
	return nil
}

func (db *ControlPlaneRepository) RouteStatus(ctx context.Context, r domain.DeliveryRoute) (mainline.RouteHeartbeatStatus, error) {
	var status mainline.RouteHeartbeatStatus
	p := r.Pool
	err := db.withinTenantTransaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		if e := confirmRoute(ctx, tx, r); e != nil {
			return e
		}
		var seen *time.Time
		err := tx.QueryRow(ctx, `SELECT x.route_generation,COALESCE(x.route_binding->>'id',''),x.route_blocked,
   COALESCE(x.route_intent,''),p.paused,
   c.heartbeat_binding IS NULL OR c.heartbeat_blocked OR c.heartbeat_decision IS NULL OR
       c.heartbeat_version IS DISTINCT FROM p.version OR c.seen_at<=transaction_timestamp()-interval '45 seconds',
   CASE WHEN x.route_proof->>'assignmentDigest'=$5 AND x.route_proof->>'poolVersion'=p.version::text
        AND x.route_proof->>'poolBinding'=c.heartbeat_binding->>'id' THEN x.route_seen_at END,
   COALESCE(x.route_seen_at>transaction_timestamp()-interval '45 seconds',false)
   FROM delivery.delivery_executors x
   JOIN delivery.executor_capacity c USING(tenant_id,connection_id,principal)
   JOIN delivery.executor_pools p USING(tenant_id,connection_id,principal)
   WHERE x.tenant_id=$1 AND x.id=$2 AND x.connection_id=$3 AND x.principal=$4`,
			p.Tenant, r.Assignment.Command.ExecutorID, p.Connection, p.Owner, r.Assignment.Digest()).
			Scan(&status.Generation, &status.Binding, &status.Blocked, &status.LastIntent, &status.Paused, &status.WaitingPool, &seen, &status.Current)
		status.Paused = status.Paused || r.Assignment.Command.Paused
		if seen != nil {
			status.ObservedAt = seen.UTC()
		}
		return err
	})
	return status, err
}

func (db *ControlPlaneRepository) ConfigureReadiness(ctx context.Context, r domain.DeliveryRoute, b iam.WorkloadRoleBinding, before mainline.RouteHeartbeatStatus, intent string) error {
	p := r.Pool
	id, err := r.ID()
	role, _ := port.WorkloadRole(iam.ActionDevOpsRouteHeartbeat)
	if err != nil || iam.ValidateWorkloadRoleBinding(b) != nil || !role.Recognizes(b.Template) || b.AccountID != iam.AccountID(p.Tenant) ||
		b.Workload != (iam.ResourceReference{Kind: iam.ResourceDevOpsDeliveryRoute, ID: id}) {
		return domain.ErrPublicationDenied
	}
	return db.withinTenantTransaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		if e := confirmRoute(ctx, tx, r); e != nil {
			return e
		}
		revoke := b.Status == iam.WorkloadRoleBindingRevoked
		result, e := tx.Exec(ctx, `UPDATE delivery.delivery_executors SET
    route_binding=CASE WHEN $5 THEN NULL ELSE $6::jsonb END,route_generation=route_generation+1,
    route_intent=$7,route_blocked=false,route_seen_at=NULL,route_proof=NULL,
    route_prior_intents=CASE WHEN NOT $5 AND route_binding->>'id'=$8 AND route_intent IS NOT NULL
      THEN array_append(route_prior_intents,route_intent) ELSE '{}'::text[] END
    WHERE tenant_id=$1 AND id=$2 AND connection_id=$3 AND principal=$4
      AND CASE WHEN $5 THEN route_binding->>'id'=$8 ELSE route_generation=$9
        AND (route_binding->>'id' IS DISTINCT FROM $8 OR $7 <> ALL(route_prior_intents)) END`,
			p.Tenant, r.Assignment.Command.ExecutorID, p.Connection, p.Owner, revoke, b, intent, b.ID, before.Generation)
		if e == nil && !revoke && result.RowsAffected() != 1 {
			return mainline.ErrStale
		}
		return e
	})
}

// Resolve only opted-in assignments under the pool owner's RLS snapshot.
// No inventory call, credential or connection of another tenant is needed.
func (db *ControlPlaneRepository) PendingReadiness(ctx context.Context, proof mainline.HeartbeatProof) ([]mainline.RouteRenewal, error) {
	p, c := proof.Pool, proof.Claim
	if proof.Challenge.Resume || c.Generation < 1 {
		return nil, domain.ErrPublicationDenied
	}
	if _, err := proof.Report.Renew(p, proof.Challenge, c.Capacity, c.Policy, time.Now(), sourcev1.ManagedRepository); err != nil {
		return nil, err
	}
	var out []mainline.RouteRenewal
	err := db.withinTenantTransaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT a.pipeline_id,x.route_binding,x.route_generation,
   COALESCE(x.build_claim->>'status'='ACTIVE' AND x.build_receipt->>'status'='ACTIVE',false), COALESCE(x.publication_read->>'status'='ACTIVE',false),
   x.hosting_target IS NOT NULL AND x.hosting_due <= clock_timestamp() AND EXISTS (
       SELECT 1 FROM (
         SELECT v.id FROM delivery.artifact_versions v
         WHERE v.tenant_id=x.tenant_id AND v.pipeline_id=a.pipeline_id AND v.confirmed_at>=x.hosting_since
         ORDER BY v.confirmed_at DESC,v.id LIMIT 1
       ) recent
       WHERE NOT EXISTS (SELECT 1 FROM delivery.hosting_observations h
         WHERE h.tenant_id=x.tenant_id AND h.artifact_id=recent.id AND h.binding_id=x.hosting_binding->>'id')),
   x.hosting_target IS NOT NULL AND (x.hosting_release IS NOT NULL OR x.hosting_rollback IS NOT NULL)
   FROM delivery.delivery_executors x
   JOIN delivery.executor_capacity c USING(tenant_id,connection_id,principal)
   JOIN delivery.executor_pools p USING(tenant_id,connection_id,principal)
   JOIN LATERAL (SELECT pipeline_id,paused FROM delivery.executor_assignments
     WHERE tenant_id=x.tenant_id AND executor_id=x.id ORDER BY version DESC LIMIT 1) a ON NOT a.paused
   WHERE x.tenant_id=$1 AND x.connection_id=$2 AND x.principal=$3 AND c.public_key=$4
    AND c.heartbeat_binding=$5 AND c.heartbeat_generation=$6 AND c.heartbeat_decision=$7
    AND c.heartbeat_version=p.version AND NOT c.heartbeat_blocked AND p.pool_id=$8 AND NOT p.paused
    AND x.route_binding IS NOT NULL AND NOT x.route_blocked
   ORDER BY hashtextextended(x.id,$6) LIMIT $9`, p.Tenant, p.Connection, p.Owner, p.Signer, c.Binding, c.Generation+1, proof.Decision.ID, p.Pool, domain.MaxPoolRoutes+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			item := mainline.RouteRenewal{PoolGeneration: c.Generation + 1, PoolVersion: c.Policy.Version, Renewal: domain.ContentDigest([]byte(proof.Report.Signature))}
			var raw []byte
			if err := rows.Scan(&item.Route.Assignment.Pipeline, &raw, &item.Generation, &item.HasBuild, &item.HasPublication, &item.HasHosting, &item.HasEffect); err != nil {
				return err
			}
			if decodeDocument("route consent", raw, &item.Binding) == nil {
				out = append(out, item)
			}
		}
		if err := rows.Err(); err != nil {
			return err
		}
		valid := out[:0]
		for _, item := range out {
			route, _, e := readDeliveryRoute(ctx, tx, p.Tenant, p.Owner, item.Route.Assignment.Pipeline)
			if errors.Is(e, mainline.ErrStale) || errors.Is(e, domain.ErrPublicationDenied) {
				continue
			}
			if e != nil {
				return e
			}
			item.Route = route
			valid = append(valid, item)
		}
		out = valid
		return nil
	})
	return out, err
}

func (db *ControlPlaneRepository) BlockReadiness(ctx context.Context, c mainline.RouteRenewal) error {
	p := c.Route.Pool
	return db.withinTenantTransaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE delivery.delivery_executors SET route_blocked=true,route_generation=route_generation+1
    WHERE tenant_id=$1 AND id=$2 AND connection_id=$3 AND principal=$4 AND route_binding=$5 AND route_generation=$6`,
			p.Tenant, c.Route.Assignment.Command.ExecutorID, p.Connection, p.Owner, c.Binding, c.Generation)
		return err
	})
}

// The fresh post-attestation IAM decision and both generations fence late
// answers. No part of this update extends a user's execution authority.
func (db *ControlPlaneRepository) CommitReadiness(ctx context.Context, e mainline.ReadinessProof) error {
	if !e.Valid(time.Now()) {
		return domain.ErrPublicationDenied
	}
	c := e.Claim
	r := c.Route
	p := r.Pool
	return db.withinTenantTransaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		if err := confirmRoute(ctx, tx, r); err != nil {
			return err
		}
		result, err := tx.Exec(ctx, `UPDATE delivery.delivery_executors x SET route_seen_at=$7,
    route_proof=jsonb_build_object('assignmentDigest',$8::text,'poolVersion',p.version,
      'poolBinding',c.heartbeat_binding->>'id','challenge',$9::jsonb,'signature',$10::text,'decisionId',$11::text),
    route_generation=x.route_generation+1
   FROM delivery.executor_capacity c JOIN delivery.executor_pools p USING(tenant_id,connection_id,principal)
   WHERE x.tenant_id=$1 AND x.id=$2 AND x.connection_id=$3 AND x.principal=$4 AND x.route_binding=$5
   AND x.route_generation=$6 AND NOT x.route_blocked AND (x.route_seen_at IS NULL OR x.route_seen_at<$7)
   AND c.tenant_id=x.tenant_id AND c.connection_id=x.connection_id AND c.principal=x.principal
   AND c.public_key=$12 AND p.pool_id=$13 AND p.version=$14 AND NOT p.paused
   AND c.heartbeat_generation=$15 AND c.heartbeat_binding IS NOT NULL AND NOT c.heartbeat_blocked
   AND c.heartbeat_version=p.version AND c.heartbeat_decision IS NOT NULL
   AND c.seen_at>clock_timestamp()-interval '10 seconds'
   AND $7 BETWEEN clock_timestamp()-interval '5 seconds' AND clock_timestamp()+interval '5 seconds'
   AND $16::timestamptz BETWEEN clock_timestamp()-interval '5 seconds' AND clock_timestamp()+interval '5 seconds'`,
			p.Tenant, r.Assignment.Command.ExecutorID, p.Connection, p.Owner, c.Binding, c.Generation, e.Report.ObservedAt,
			r.Assignment.Digest(), e.Challenge, e.Report.Signature, e.Decision.ID, p.Signer, p.Pool, c.PoolVersion, c.PoolGeneration, e.Decision.DecidedAt)
		if err == nil && result.RowsAffected() != 1 {
			return mainline.ErrStale
		}
		return err
	})
}
