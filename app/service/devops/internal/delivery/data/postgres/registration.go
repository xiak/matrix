package postgres

import (
	"context"
	"errors"
	"github.com/jackc/pgx/v5"

	sourcev1 "github.com/xiak/matrix/api/adapter/devopssource/v1"
	devops "github.com/xiak/matrix/api/devops/v1"
	iam "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/mainline"
)

func (t mainlineTx) Advertise(ctx context.Context, h domain.CapacityObservation) error {
	result, err := t.tx.Exec(ctx, `INSERT INTO delivery.executor_capacity AS c(tenant_id,connection_id,principal,public_key,document,seen_at)
 VALUES($1,$2,$3,$4,$5,$6)
 ON CONFLICT (tenant_id,connection_id,principal) DO UPDATE SET seen_at=excluded.seen_at,document=excluded.document
 WHERE c.public_key=excluded.public_key AND c.seen_at<excluded.seen_at AND (c.heartbeat_binding IS NULL OR c.heartbeat_blocked)`, t.auth.TenantID, t.auth.Resource.ID, t.auth.Subject, h.Capacity.PublicKey, h.Capacity, h.ObservedAt)
	if err == nil && result.RowsAffected() != 1 {
		return mainline.ErrStale
	}
	return err
}
func (t mainlineTx) Catalog(ctx context.Context) (mainline.Catalog, error) {
	var c mainline.Catalog
	var raw []byte
	err := t.tx.QueryRow(ctx, `SELECT c.document,c.seen_at>transaction_timestamp()-interval '45 seconds',
 COALESCE(s.paused AND c.heartbeat_binding IS NOT NULL AND NOT c.heartbeat_blocked,false),
 COALESCE(s.pool_id,''),COALESCE(s.parallelism,0),COALESCE(s.paused,false),COALESCE(s.version,0),COALESCE(s.runner_set,''),COALESCE(s.min_nodes,0),COALESCE(s.recycle_seconds,0),
 (SELECT count(*) FROM delivery.executor_registrations r JOIN delivery.executor_assignments a USING(tenant_id,executor_id)
 JOIN delivery.pipeline_runs v ON v.tenant_id=a.tenant_id AND v.pipeline_id=a.pipeline_id AND v.pipeline_revision_digest=a.revision_digest
 WHERE r.tenant_id=c.tenant_id AND r.connection_id=c.connection_id AND r.principal=c.principal AND a.version=1 AND v.state='VERIFYING')
 FROM delivery.executor_capacity c LEFT JOIN delivery.executor_pools s USING(tenant_id,connection_id,principal)
 WHERE c.tenant_id=$1 AND c.connection_id=$2 AND c.principal=$3`, t.auth.TenantID, t.auth.Resource.ID, t.auth.Subject).Scan(&raw, &c.Online, &c.CanVerifyResume, &c.Policy.ID, &c.Policy.Parallelism, &c.Policy.Paused, &c.Policy.Version, &c.Policy.Nodes, &c.Policy.MinNodes, &c.Policy.RecycleSeconds, &c.Verifying)
	if errors.Is(err, pgx.ErrNoRows) {
		return c, mainline.ErrStale
	}
	if err != nil {
		return c, err
	}
	if decodeDocument("Capacity", raw, &c.Capacity) != nil || c.Capacity.Validate(sourcev1.ManagedRepository) != nil {
		return c, domain.ErrPublicationDenied
	}
	c.Digest = c.Capacity.Digest()
	rows, err := t.tx.Query(ctx, `SELECT document FROM delivery.executor_registrations
 WHERE tenant_id=$1 AND connection_id=$2 AND principal=$3 ORDER BY recorded_at, executor_id`, t.auth.TenantID, t.auth.Resource.ID, t.auth.Subject)
	if err != nil {
		return c, err
	}
	defer rows.Close()
	c.Members = []domain.ExecutorProfile{}
	for rows.Next() {
		var profile domain.ExecutorProfile
		if err = rows.Scan(&raw); err != nil {
			return c, err
		}
		if decodeDocument("ExecutorProfile", raw, &profile) != nil || profile.Validate(sourcev1.ManagedRepository) != nil || profile.PublicKey != c.Capacity.PublicKey ||
			profile.Scope != c.Capacity.Scope || profile.Binding.SourceConnectionID != c.Capacity.Connection || len(c.Members) >= domain.MaxPoolRoutes {
			return c, domain.ErrPublicationDenied
		}
		c.Members = append(c.Members, profile)
	}
	return c, rows.Err()
}

// ReadDelegatedPool never impersonates the pool owner or loads the private
// catalog, credentials, source bindings, worker keys or deployment targets.
func (r *ControlPlaneRepository) ReadDelegatedPool(ctx context.Context, pool domain.PoolWorkload, d iam.AuthorizationDecision) (mainline.PoolObservation, error) {
	var out mainline.PoolObservation
	id, err := pool.ID()
	if err != nil || iam.ValidateAuthorizationDecision(d) != nil || !d.Allowed || d.Subject == nil || d.Subject.Type != iam.SubjectRole ||
		d.Subject.RoleSession == nil || d.Subject.RoleSession.SourceServicePrincipalID != "service-devops" || string(d.TenantID) != string(pool.Tenant) ||
		d.Action != iam.ActionDevOpsExecutorPoolDiscover || d.ResourceMode != iam.AuthorizationResourceInstance ||
		d.Resource != (iam.ResourceReference{Kind: iam.ResourceDevOpsExecutorPool, ID: id}) {
		return out, domain.ErrPublicationDenied
	}
	err = r.withinTenantTransaction(ctx, pool.Tenant, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT p.pool_id,p.version,p.parallelism,p.paused,p.runner_set,c.seen_at>transaction_timestamp()-interval '45 seconds'
 FROM delivery.executor_pools p JOIN delivery.executor_capacity c USING (tenant_id,connection_id,principal)
 WHERE p.tenant_id=$1 AND p.connection_id=$2 AND p.principal=$3 AND p.pool_id=$4 AND c.public_key=$5`,
			pool.Tenant, pool.Connection, pool.Owner, pool.Pool, pool.Signer).Scan(&out.Pool, &out.Version, &out.Parallelism, &out.Paused, &out.SelectedIDs, &out.Online)
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.ErrPublicationDenied
		}
		return err
	})
	if err != nil {
		return mainline.PoolObservation{}, err
	}
	return out, nil
}

func (t mainlineTx) SavePool(ctx context.Context, p domain.PoolPolicy, proof *mainline.HeartbeatProof) error {
	if proof != nil {
		if !proof.Challenge.Resume || proof.Pool.Tenant != t.auth.TenantID || proof.Pool.Owner != t.auth.Subject ||
			string(proof.Pool.Connection) != t.auth.Resource.ID || !proof.Claim.Policy.ResumeOnly(p) || t.auth.Action != iam.ActionDevOpsSourceConnectionUpdate {
			return domain.ErrPublicationDenied
		}
		if err := persistHeartbeat(ctx, t.tx, *proof); err != nil {
			return err
		}
	}
	result, err := t.tx.Exec(ctx, `INSERT INTO delivery.executor_pools AS s
 (tenant_id,connection_id,principal,pool_id,parallelism,paused,version,decision_id,request_id,runner_set,min_nodes,recycle_seconds)
 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
 ON CONFLICT (tenant_id,connection_id,principal) DO UPDATE SET
 runner_set=excluded.runner_set,min_nodes=excluded.min_nodes,recycle_seconds=excluded.recycle_seconds,parallelism=excluded.parallelism, paused=excluded.paused,version=excluded.version,decision_id=excluded.decision_id,request_id=excluded.request_id
 WHERE s.pool_id=excluded.pool_id AND s.version+1=excluded.version AND (s.runner_set=excluded.runner_set OR NOT EXISTS (
 SELECT FROM delivery.executor_registrations r JOIN delivery.executor_assignments a USING(tenant_id,executor_id)
 JOIN delivery.pipeline_runs v ON v.tenant_id=a.tenant_id AND v.pipeline_id=a.pipeline_id AND v.pipeline_revision_digest=a.revision_digest
 WHERE r.tenant_id=s.tenant_id AND r.connection_id=s.connection_id AND r.principal=s.principal AND a.version=1 AND v.state='VERIFYING'))`,
		t.auth.TenantID, t.auth.Resource.ID, t.auth.Subject, p.ID, p.Parallelism, p.Paused, p.Version, t.auth.DecisionID, t.auth.RequestID, p.Nodes, p.MinNodes, p.RecycleSeconds)
	if err == nil && result.RowsAffected() != 1 {
		return mainline.ErrStale
	}
	return err
}

func (t mainlineTx) Register(ctx context.Context, p domain.ExecutorProfile) error {
	result, err := t.tx.Exec(ctx, `INSERT INTO delivery.executor_registrations(tenant_id,connection_id,principal,executor_id,document,decision_id,request_id)
 SELECT $1,$2,$3,$4,$5,$6,$7 WHERE NOT EXISTS(SELECT FROM delivery.delivery_executors WHERE tenant_id=$1 AND id=$4)`,
		t.auth.TenantID, t.auth.Resource.ID, t.auth.Subject, p.ID, p, t.auth.DecisionID, t.auth.RequestID)
	if err == nil && result.RowsAffected() != 1 {
		return mainline.ErrStale
	}
	return err
}

func (t mainlineTx) RollbackAuthority(ctx context.Context, id devops.ResourceID) (devops.ResourceID, bool, error) {
	var project devops.ResourceID
	var enforced bool
	err := t.tx.QueryRow(ctx, `SELECT p.project_id,e.project_id IS NOT NULL FROM delivery.pipelines p
  LEFT JOIN delivery.release_permission_policies e ON e.tenant_id=p.tenant_id AND e.project_id=p.project_id
  WHERE p.tenant_id=$1 AND p.id=$2`, t.auth.TenantID, id).Scan(&project, &enforced)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", false, domain.ErrPublicationDenied
	}
	return project, enforced, err
}

func (t mainlineTx) RequestRollback(ctx context.Context, r domain.RollbackRequest, decision string) error {
	result, err := t.tx.Exec(ctx, `INSERT INTO delivery.rollback_requests(tenant_id,pipeline_id,revision_digest,run_id,principal,document,decision_id,request_id,release_decision_id)
 SELECT a.tenant_id,a.pipeline_id,a.revision_digest,$3,$7,$4,$5,$6,NULLIF($8,'') FROM delivery.executor_assignments a
 JOIN delivery.delivery_executors x ON x.tenant_id=a.tenant_id AND x.id=a.executor_id
 JOIN delivery.pipelines p ON p.tenant_id=a.tenant_id AND p.id=a.pipeline_id AND p.active_revision_digest=a.revision_digest
 WHERE a.tenant_id=$1 AND a.pipeline_id=$2 AND (x.principal=$7 OR $8::text<>'') AND a.version=1`, t.auth.TenantID, t.auth.Resource.ID, r.RunID, r, t.auth.DecisionID, t.auth.RequestID, t.auth.Subject, decision)
	if err == nil && result.RowsAffected() != 1 {
		return domain.ErrPublicationDenied
	}
	return err
}

func (t mainlineTx) Resources(ctx context.Context, after devops.ResourceID, limit int) ([]devops.WorkspaceResource, error) {
	var rows pgx.Rows
	var err error
	switch t.auth.Action {
	case iam.ActionDevOpsProjectRead:
		rows, err = t.tx.Query(ctx, `SELECT id,document->'metadata'->>'name','' FROM delivery.projects WHERE tenant_id=$1 AND id>$2 ORDER BY id LIMIT $3`, t.auth.TenantID, after, limit)
	case iam.ActionDevOpsPipelineRead:
		rows, err = t.tx.Query(ctx, `SELECT id,document->'metadata'->>'name',project_id FROM delivery.pipelines WHERE tenant_id=$1 AND id>$2 ORDER BY id LIMIT $3`, t.auth.TenantID, after, limit)
	case iam.ActionDevOpsSourceConnectionRead:
		// An existing principal can also have a provisioned single executor
		// without an advertised pool. Both sources require the same owner.
		rows, err = t.tx.Query(ctx, `
   SELECT c.connection_id,COALESCE(p.pool_id,c.connection_id),''
   FROM (
     SELECT connection_id FROM delivery.executor_capacity
       WHERE tenant_id=$1 AND principal=$2 AND connection_id>$3
     UNION
     SELECT connection_id FROM delivery.delivery_executors
       WHERE tenant_id=$1 AND principal=$2 AND connection_id>$3
   ) c LEFT JOIN delivery.executor_pools p
     ON p.tenant_id=$1 AND p.principal=$2 AND p.connection_id=c.connection_id
   ORDER BY c.connection_id LIMIT $4`, t.auth.TenantID, t.auth.Subject, after, limit)
	default:
		return nil, domain.ErrPublicationDenied
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var items []devops.WorkspaceResource
	for rows.Next() {
		var item devops.WorkspaceResource
		if err := rows.Scan(&item.ID, &item.Name, &item.ProjectID); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}
