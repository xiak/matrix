package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	iam "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/mainline"
)

func effectColumn(a iam.Action) string {
	switch a {
	case iam.ActionDevOpsRouteHostingRelease:
		return "hosting_release"
	case iam.ActionDevOpsRouteHostingRollback:
		return "hosting_rollback"
	}
	return ""
}
func (db *ControlPlaneRepository) EffectPair(ctx context.Context, r domain.DeliveryRoute, a iam.Action, b iam.WorkloadRoleBinding) (mainline.HostingPermit, error) {
	var pair mainline.HostingPermit
	col := effectColumn(a)
	if col == "" {
		return pair, domain.ErrPublicationDenied
	}
	err := db.withinTenantTransaction(ctx, r.Pool.Tenant, func(tx pgx.Tx) error {
		if err := confirmRoute(ctx, tx, r); err != nil {
			return err
		}
		var raw []byte
		if err := tx.QueryRow(ctx, `SELECT `+col+` FROM delivery.delivery_executors WHERE tenant_id=$1 AND id=$2`, r.Pool.Tenant, r.Assignment.Command.ExecutorID).Scan(&raw); err != nil {
			return err
		}
		if len(raw) == 0 {
			return nil
		}
		var saved mainline.HostingPermit
		if decodeDocument("hosting permit", raw, &saved) != nil {
			return domain.ErrPublicationDenied
		}
		if saved.Binding == b && saved.Valid(r, a, time.Time{}) {
			pair = saved
		}
		return nil
	})
	return pair, err
}
func (db *ControlPlaneRepository) PairEffect(ctx context.Context, r domain.DeliveryRoute, a iam.Action, p mainline.HostingPermit) error {
	col := effectColumn(a)
	if col == "" || !p.Valid(r, a, time.Now()) {
		return domain.ErrPublicationDenied
	}
	b := p.Binding
	revoked := b.Status == iam.WorkloadRoleBindingRevoked
	return db.withinTenantTransaction(ctx, r.Pool.Tenant, func(tx pgx.Tx) error {
		if err := confirmRoute(ctx, tx, r); err != nil {
			return err
		}
		// Same-id consent is immutable, including the revision and deadline.
		// A late revoke is harmless and an earlier bind cannot revive it.
		res, err := tx.Exec(ctx, `UPDATE delivery.delivery_executors SET `+col+`=$3::jsonb
 WHERE tenant_id=$1 AND id=$2 AND
 (`+col+` IS NULL OR `+col+`=$3 OR
    (`+col+`#>>'{binding,id}'=$4 AND $6) OR
    (`+col+`#>>'{binding,id}'<>$4 AND (`+col+`#>>'{binding,createdAt}')::timestamptz < $5))`,
			r.Pool.Tenant, r.Assignment.Command.ExecutorID, p, b.ID, b.CreatedAt, revoked)
		if err == nil && !revoked && res.RowsAffected() != 1 {
			return mainline.ErrStale
		}
		return err
	})
}

func (db *ControlPlaneRepository) HostingPair(ctx context.Context, r domain.DeliveryRoute, b iam.WorkloadRoleBinding) (string, error) {
	var target string
	err := db.withinTenantTransaction(ctx, r.Pool.Tenant, func(tx pgx.Tx) error {
		if err := confirmRoute(ctx, tx, r); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `SELECT CASE WHEN hosting_binding=$3 THEN hosting_target ELSE '' END
 FROM delivery.delivery_executors WHERE tenant_id=$1 AND id=$2`, r.Pool.Tenant, r.Assignment.Command.ExecutorID, b).Scan(&target)
	})
	return target, err
}

// Replays may confirm the same pair but must not move its eligibility
// boundary, change the target or resurrect an old binding after revocation.
func (db *ControlPlaneRepository) PairHosting(ctx context.Context, r domain.DeliveryRoute, b iam.WorkloadRoleBinding, target string) error {
	role, _ := port.WorkloadRole(iam.ActionDevOpsRouteHostingObserve)
	id, err := r.ID()
	revoked := b.Status == iam.WorkloadRoleBindingRevoked
	if err != nil || !r.Assignment.Command.Deploy || iam.ValidateWorkloadRoleBinding(b) != nil || !role.Recognizes(b.Template) ||
		b.Workload != (iam.ResourceReference{Kind: iam.ResourceDevOpsDeliveryRoute, ID: id}) || b.AccountID != iam.AccountID(r.Pool.Tenant) ||
		!mainline.ValidHostingPair(b, target) {
		return domain.ErrPublicationDenied
	}
	return db.withinTenantTransaction(ctx, r.Pool.Tenant, func(tx pgx.Tx) error {
		if err := confirmRoute(ctx, tx, r); err != nil {
			return err
		}
		result, err := tx.Exec(ctx, `UPDATE delivery.delivery_executors
 SET hosting_binding=$3::jsonb,hosting_target=NULLIF($4,''),
     hosting_since=CASE WHEN hosting_binding=$3 THEN hosting_since ELSE clock_timestamp() END,
     hosting_due=CASE WHEN hosting_binding=$3 THEN hosting_due ELSE clock_timestamp() END
 WHERE tenant_id=$1 AND id=$2 AND
  (hosting_binding IS NULL OR (hosting_binding->>'id'<>$6 AND (hosting_binding->>'createdAt')::timestamptz < $5) OR
   (hosting_binding->>'id'=$6 AND ($7 OR (hosting_binding=$3 AND hosting_target=$4))))`,
			r.Pool.Tenant, r.Assignment.Command.ExecutorID, b, target, b.CreatedAt, b.ID, revoked)
		if err == nil && !revoked && result.RowsAffected() != 1 {
			return mainline.ErrStale
		}
		return err
	})
}

// Fetch the publication from the live, newest eligible merge. The same
// read is performed after the RPC. It includes the latest pool/route
// generations, active assignment, signed renewal and immutable registry fact.
func liveHosting(ctx context.Context, tx pgx.Tx, p mainline.ReadinessProof) (mainline.HostingOffer, error) {
	var empty mainline.HostingOffer
	grants, d, _, err := liveRouteTask(ctx, tx, p)
	if err != nil {
		return empty, err
	}
	if d.Phase != domain.Published || d.Artifact == nil {
		return empty, mainline.ErrNoHostingProbe
	}
	r := p.Claim.Route
	o := mainline.HostingOffer{Readiness: p}
	var grant, publication []byte
	err = tx.QueryRow(ctx, `SELECT x.hosting_binding,x.hosting_target,h.receipt FROM delivery.delivery_executors x
 JOIN delivery.artifact_versions v ON v.tenant_id=x.tenant_id AND v.confirmed_at>=x.hosting_since
 JOIN delivery.mainline_history h ON (h.tenant_id,h.pipeline_id,h.run_id,h.version)=(v.tenant_id,v.pipeline_id,v.run_id,v.version)
 WHERE x.tenant_id=$1 AND x.id=$2 AND v.pipeline_id=$3 AND v.run_id=$4 AND v.version=$5 AND v.id=$6
 AND h.phase='PUBLISHED' AND v.document=$7 AND x.hosting_target IS NOT NULL
 AND NOT EXISTS (SELECT FROM delivery.hosting_observations z WHERE z.tenant_id=v.tenant_id AND z.artifact_id=v.id AND z.binding_id=x.hosting_binding->>'id')`,
		r.Pool.Tenant, r.Assignment.Command.ExecutorID, r.Assignment.Pipeline, d.Candidate.RunID, d.Version, d.Artifact.ID, d.Artifact).Scan(&grant, &o.TargetBinding, &publication)
	if errors.Is(err, pgx.ErrNoRows) {
		return empty, mainline.ErrNoHostingProbe
	}
	if err != nil {
		return empty, err
	}
	if decodeDocument("hosting approval", grant, &o.Binding) != nil || decodeDocument("publication confirmation", publication, &o.Publication) != nil ||
		!o.Valid(grants.now) || o.Publication.Change.Expected+1 != d.Version || *o.Publication.Change.Artifact != *d.Artifact ||
		d.Artifact.InputDigest != d.Candidate.Input || d.Artifact.MergeCommit != d.Candidate.Commit {
		return empty, domain.ErrPublicationDenied
	}
	return o, nil
}

func (db *ControlPlaneRepository) ClaimHosting(ctx context.Context, p mainline.ReadinessProof) (mainline.HostingOffer, error) {
	var o mainline.HostingOffer
	err := db.withinTenantTransaction(ctx, p.Claim.Route.Pool.Tenant, func(tx pgx.Tx) error {
		var err error
		o, err = liveHosting(ctx, tx, p)
		if err != nil {
			return err
		}
		r := p.Claim.Route
		// Concurrent pollers and transient failures share the retry window. No
		// database transaction spans a call to IAM or to the hosting service.
		result, err := tx.Exec(ctx, `UPDATE delivery.delivery_executors SET hosting_due=clock_timestamp()+interval '30 seconds'
 WHERE tenant_id=$1 AND id=$2 AND hosting_binding=$3 AND hosting_target=$4 AND hosting_due<=clock_timestamp()`,
			r.Pool.Tenant, r.Assignment.Command.ExecutorID, o.Binding, o.TargetBinding)
		if err == nil && result.RowsAffected() != 1 {
			return mainline.ErrNoHostingProbe
		}
		return err
	})
	return o, err
}

func (db *ControlPlaneRepository) RecordHosting(ctx context.Context, o mainline.HostingOffer, e mainline.HostingEvidence) error {
	if !o.Accepts(e, time.Now()) {
		return domain.ErrPublicationDenied
	}
	r := o.Readiness.Claim.Route
	return db.withinTenantTransaction(ctx, r.Pool.Tenant, func(tx pgx.Tx) error {
		current, err := liveHosting(ctx, tx, o.Readiness)
		if err != nil {
			return err
		}
		var now time.Time
		if err = tx.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
			return err
		}
		if current.Publication.Signature != o.Publication.Signature || current.Binding != o.Binding || !current.Accepts(e, now) {
			return mainline.ErrStale
		}
		v := current.Publication.Change
		result, err := tx.Exec(ctx, `INSERT INTO delivery.hosting_observations
 (tenant_id,pipeline_id,run_id,version,artifact_id,binding_id,route_id,assignment_version,pool_generation,route_generation,renewal_signature,dispatch_id,commit_id,request,proof)
 SELECT $1::text,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15
 WHERE clock_timestamp() < LEAST($16::timestamptz,$17::timestamptz)`,
			r.Pool.Tenant, r.Assignment.Pipeline, v.RunID, v.Expected+1, v.Artifact.ID, o.Binding.ID, o.Binding.Workload.ID, r.Assignment.Version,
			o.Readiness.Claim.PoolGeneration, o.Readiness.Claim.Generation+1, o.Readiness.Report.Signature, e.Dispatch.ID, e.Commit.ID, e.Request, e.Proof, e.Request.Until, e.Proof.ExpiresAt)
		if err == nil && result.RowsAffected() != 1 {
			return mainline.ErrStale
		}
		return err
	})
}
