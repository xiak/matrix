package postgres

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	iam "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/mainline"
)

// Retain the newest IAM grant or revocation for each purpose. An older
// confirmation must neither resurrect a revoked grant nor remove a rebind.
func (db *ControlPlaneRepository) ConfigureRouteTask(ctx context.Context, r domain.DeliveryRoute, action iam.Action, b iam.WorkloadRoleBinding) error {
	role, known := port.WorkloadRole(action)
	id, err := r.ID()
	p := r.Pool
	var column string
	switch action {
	case iam.ActionDevOpsRouteBuildClaim:
		column = "build_claim"
	case iam.ActionDevOpsRouteBuildReceipt:
		column = "build_receipt"
	case iam.ActionDevOpsRoutePublicationRead:
		column = "publication_read"
	case iam.ActionDevOpsRoutePublicationWrite:
		column = "publication_write"
	default:
		return domain.ErrPublicationDenied
	}
	if err != nil || !known ||
		iam.ValidateWorkloadRoleBinding(b) != nil || !role.Recognizes(b.Template) || b.AccountID != iam.AccountID(p.Tenant) ||
		b.Workload != (iam.ResourceReference{Kind: iam.ResourceDevOpsDeliveryRoute, ID: id}) {
		return domain.ErrPublicationDenied
	}
	return db.withinTenantTransaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		if err := confirmRoute(ctx, tx, r); err != nil {
			return err
		}
		result, err := tx.Exec(ctx, `UPDATE delivery.delivery_executors x SET `+column+`=$5::jsonb
 WHERE x.tenant_id=$1 AND x.id=$2 AND x.connection_id=$3 AND x.principal=$4
 AND (x.`+column+` IS NULL OR (x.`+column+`->>'createdAt')::timestamptz < $6 OR
      (x.`+column+`->>'id'=$7 AND (x.`+column+`->>'resourceVersion')::bigint <= $8))`,
			p.Tenant, r.Assignment.Command.ExecutorID, p.Connection, p.Owner, b, b.CreatedAt, b.ID, b.ResourceVersion)
		if err == nil && b.Status != iam.WorkloadRoleBindingRevoked && result.RowsAffected() != 1 {
			return mainline.ErrStale
		}
		return err
	})
}

type taskGrants struct {
	claim, receipt, read, write []byte
	now                         time.Time
}

// Read the just-committed renewal, policy, active assignment, task grants and
// latest independently observed push + merge in ONE serializable snapshot.
// Repeat this selection on receipt. No lock is held across IAM or mTLS.
func liveRouteTask(ctx context.Context, tx pgx.Tx, proof mainline.ReadinessProof) (taskGrants, domain.Delivery, mainlineTx, error) {
	c := proof.Claim
	r := c.Route
	p := r.Pool
	t := mainlineTx{tx: tx, auth: port.Authorization{TenantID: p.Tenant, Resource: iam.ResourceReference{Kind: iam.ResourcePipeline, ID: string(r.Assignment.Pipeline)}}}
	var d domain.Delivery
	var o taskGrants
	if err := confirmRoute(ctx, tx, r); err != nil {
		return o, d, t, err
	}

	err := tx.QueryRow(ctx, `SELECT x.build_claim,x.build_receipt,x.publication_read, CASE WHEN x.publication_write->>'status'='ACTIVE' THEN x.publication_write END,clock_timestamp()
 FROM delivery.delivery_executors x
 JOIN delivery.executor_capacity c USING(tenant_id,connection_id,principal)
 JOIN delivery.executor_pools p USING(tenant_id,connection_id,principal)
 WHERE x.tenant_id=$1 AND x.id=$2 AND x.connection_id=$3 AND x.principal=$4
 AND x.route_binding=$5 AND NOT x.route_blocked AND x.route_generation=$6
 AND x.route_proof->>'signature'=$7 AND x.route_proof->>'poolBinding'=c.heartbeat_binding->>'id'
 AND x.route_seen_at>clock_timestamp()-interval '5 seconds'
 AND c.heartbeat_generation=$8 AND c.heartbeat_version=p.version AND NOT c.heartbeat_blocked
 AND c.public_key=$9 AND p.pool_id=$10 AND p.version=$11 AND NOT p.paused`,
		p.Tenant, r.Assignment.Command.ExecutorID, p.Connection, p.Owner, c.Binding, c.Generation+1, proof.Report.Signature, c.PoolGeneration, p.Signer, p.Pool, c.PoolVersion).Scan(&o.claim, &o.receipt, &o.read, &o.write, &o.now)
	if err != nil {
		return o, d, t, err
	}
	if !proof.Valid(o.now) {
		return o, d, t, domain.ErrPublicationDenied
	}
	state, err := t.snapshot(ctx, true, "")
	if err != nil {
		return o, d, t, err
	}
	if len(state.Deliveries) == 0 || state.Enrollment == nil || *state.Enrollment != r.Assignment.Enrollment {
		return o, d, t, mainline.ErrStale
	}
	d = state.Deliveries[0]
	return o, d, t, nil
}

func liveBuild(ctx context.Context, tx pgx.Tx, proof mainline.ReadinessProof) (mainline.BuildOffer, domain.Delivery, mainlineTx, error) {
	grants, d, t, err := liveRouteTask(ctx, tx, proof)
	o := mainline.BuildOffer{Readiness: proof}
	if err != nil {
		return o, d, t, err
	}
	c := proof.Claim
	r, p, now := c.Route, c.Route.Pool, grants.now
	if decodeDocument("build claim", grants.claim, &o.Claim) != nil || decodeDocument("build receipt", grants.receipt, &o.Receipt) != nil {
		return o, d, t, domain.ErrPublicationDenied
	}
	q := domain.BuildRequest{Challenge: proof.Challenge, Proof: proof.Report, PoolVersion: c.PoolVersion,
		ClaimDigest: domain.ContentDigest([]byte(o.Claim.ID)), ReceiptDigest: domain.ContentDigest([]byte(o.Receipt.ID)), Candidate: d.Candidate, Version: d.Version + 1}
	if d.Phase != domain.Pending {
		// Do not convert a human publisher's lease (even an expired one) or
		// drop a confirmed artifact. Only delegated builds may be resumed.
		if d.Phase != domain.Building && d.Phase != domain.BuildFailed {
			return o, d, t, mainline.ErrStale
		}
		var raw []byte
		var s domain.SignedTransition
		err = tx.QueryRow(ctx, `SELECT receipt FROM delivery.mainline_history WHERE tenant_id=$1 AND pipeline_id=$2 AND run_id=$3 AND version=$4`,
			p.Tenant, r.Assignment.Pipeline, d.Candidate.RunID, d.Version).Scan(&raw)
		if err != nil {
			return o, d, t, err
		}
		if decodeDocument("build lease", raw, &s) != nil || s.Change.Task == "" || s.Verify(r.Assignment.Enrollment) != nil || s.Change.Phase != d.Phase || s.Change.Expected+1 != d.Version {
			return o, d, t, domain.ErrPublicationDenied
		}
		if d.Phase == domain.Building && now.Before(d.LeaseUntil) {
			q.Version = d.Version
			q.Claim = &s
			q.Until = d.LeaseUntil
		}
	}
	if q.Claim == nil && !d.Claimable(now) {
		return o, d, t, mainline.ErrStale
	}
	q.Source, err = t.taskSource(ctx, q.Candidate)
	if err != nil {
		return o, d, t, err
	}
	o.Request = q
	if !o.Valid(now) {
		return o, d, t, mainline.ErrStale
	}
	return o, d, t, nil
}
func (t mainlineTx) taskSource(ctx context.Context, c domain.Candidate) (domain.MainlineSource, error) {
	var source domain.MainlineSource
	run := runControlTransaction{configurationTransaction{tx: t.tx, tenantID: t.auth.TenantID}}
	current, ok, err := run.LoadPipelineRun(ctx, c.RunID)
	if err != nil || !ok {
		return source, mainline.ErrStale
	}
	source.Run = current
	source.Pipeline, source.Binding, source.Connection, err = t.Configuration(ctx)
	return source, err
}
func (db *ControlPlaneRepository) PendingBuild(ctx context.Context, p mainline.ReadinessProof) (mainline.BuildOffer, error) {
	var o mainline.BuildOffer
	err := db.withinTenantTransaction(ctx, p.Claim.Route.Pool.Tenant, func(tx pgx.Tx) error {
		var err error
		o, _, _, err = liveBuild(ctx, tx, p)
		return err
	})
	return o, err
}
func (db *ControlPlaneRepository) CommitBuild(ctx context.Context, o mainline.BuildOffer, s domain.SignedTransition, a iam.AuthorizationDecision) error {
	if !o.Accepts(s, a, time.Now()) {
		return domain.ErrPublicationDenied
	}
	return db.withinTenantTransaction(ctx, o.Readiness.Claim.Route.Pool.Tenant, func(tx pgx.Tx) error {
		current, d, t, err := liveBuild(ctx, tx, o.Readiness)
		if err != nil {
			return err
		}
		var now time.Time
		if err := tx.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
			return err
		}
		if current.Claim != o.Claim || current.Receipt != o.Receipt || !current.Accepts(s, a, now) {
			return mainline.ErrStale
		}
		next, err := d.Advance(current.Request.Challenge.Assignment.Enrollment, s.Change, now)
		if err != nil {
			return err
		}
		t.auth.DecisionID = string(a.ID)
		t.auth.RequestID = a.RequestID
		return t.Append(ctx, next, s)
	})
}
