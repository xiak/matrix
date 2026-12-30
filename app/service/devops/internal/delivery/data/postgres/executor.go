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

func (t mainlineTx) Configuration(ctx context.Context) (devops.Pipeline, devops.RepositoryBinding, devops.SourceConnection, error) {
	tx := configurationTransaction{tx: t.tx, tenantID: t.auth.TenantID}
	var b devops.RepositoryBinding
	var s devops.SourceConnection
	p, ok, err := tx.LoadPipeline(ctx, devops.ResourceID(t.auth.Resource.ID))
	if !ok || err != nil || p.ActiveRevision == nil {
		return p, b, s, mainline.ErrStale
	}
	b, ok, err = tx.LoadRepositoryBinding(ctx, p.Draft.Spec.RepositoryBindingID)
	if !ok || err != nil {
		return p, b, s, mainline.ErrStale
	}
	s, ok, err = tx.LoadSourceConnection(ctx, b.Spec.SourceConnectionID)
	if !ok || err != nil {
		return p, b, s, mainline.ErrStale
	}
	return p, b, s, nil
}

func (t mainlineTx) LoadPipelineRevision(ctx context.Context, id devops.ResourceID) (devops.PipelineRevision, bool, error) {
	tx := configurationTransaction{tx: t.tx, tenantID: t.auth.TenantID}
	return tx.LoadPipelineRevision(ctx, id)
}

func (t mainlineTx) Observe(ctx context.Context, h domain.ExecutorHeartbeat) error {
	result, err := t.tx.Exec(ctx, `INSERT INTO delivery.delivery_executors AS x
 (tenant_id,id,connection_id,principal,profile,decision_id,seen_at,ready_for)
 SELECT $1,$2,$3,$4::jsonb,$5::jsonb,$6,$7,$8 WHERE NOT EXISTS(
 SELECT FROM delivery.executor_registrations r WHERE r.tenant_id=$1 AND r.executor_id=$2
 AND (r.principal<>$4 OR r.document<>$5))
 AND (NOT EXISTS(SELECT FROM delivery.executor_capacity WHERE tenant_id=$1 AND connection_id=$3 AND principal=$4)
 OR EXISTS(SELECT FROM delivery.executor_registrations WHERE tenant_id=$1 AND executor_id=$2 AND principal=$4 AND document=$5))
 ON CONFLICT (tenant_id,id) DO UPDATE SET seen_at=excluded.seen_at,ready_for=excluded.ready_for
 WHERE x.principal=excluded.principal AND x.profile=excluded.profile AND x.seen_at<excluded.seen_at`,
		t.auth.TenantID, h.Profile.ID, h.Profile.Binding.SourceConnectionID, t.auth.Subject, h.Profile, t.auth.DecisionID, h.ObservedAt, h.ReadyFor)
	if err == nil && result.RowsAffected() != 1 {
		return mainline.ErrStale
	}
	return err
}

func (t mainlineTx) SaveAssignment(ctx context.Context, a domain.Assignment) error {
	_, err := t.tx.Exec(ctx, `INSERT INTO delivery.executor_assignments(tenant_id,executor_id,pipeline_id,revision_digest,version,paused,document,decision_id,request_id)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`, t.auth.TenantID, a.Command.ExecutorID, a.Pipeline, a.Command.Revision, a.Version, a.Command.Paused, a, t.auth.DecisionID, t.auth.RequestID)
	return err
}

const executorSQL = `SELECT x.profile,x.seen_at,x.seen_at>transaction_timestamp()-interval '45 seconds',x.ready_for,a.document
 FROM delivery.delivery_executors x LEFT JOIN LATERAL
 (SELECT document,pipeline_id,revision_digest FROM delivery.executor_assignments
 WHERE tenant_id=x.tenant_id AND executor_id=x.id ORDER BY version DESC LIMIT 1) a ON true
 WHERE x.tenant_id=$1 `

func scanExecutor(row pgx.Row) (mainline.Executor, error) {
	var x mainline.Executor
	var profile, assignment []byte
	var ready string
	if err := row.Scan(&profile, &x.LastSeen, &x.Online, &ready, &assignment); err != nil {
		return x, err
	}
	if decodeDocument("ExecutorProfile", profile, &x.Profile) != nil || x.Profile.Validate(sourcev1.ManagedRepository) != nil {
		return x, domain.ErrPublicationDenied
	}
	x.Digest = x.Profile.Digest()
	x.LastSeen = x.LastSeen.UTC()
	if assignment != nil {
		var a domain.Assignment
		if decodeDocument("Assignment", assignment, &a) != nil || a.Enrollment.Validate() != nil || a.Command.ProfileDigest != x.Digest ||
			a.Command.ExecutorID != x.Profile.ID || a.Enrollment.PublicKey != x.Profile.PublicKey || a.Enrollment.Destination.Scope != x.Profile.Scope ||
			a.Command.Revision != a.Enrollment.Destination.RevisionDigest || a.Pipeline != a.Enrollment.Destination.PipelineID ||
			a.Version == 0 || a.Command.Expected+1 != a.Version {
			return x, domain.ErrPublicationDenied
		}
		x.Assignment = &a
		x.Ready = x.Online && !a.Command.Paused && ready == a.Digest()
	}
	return x, nil
}

func (t mainlineTx) Pool(ctx context.Context, connection, id devops.ResourceID) ([]mainline.Executor, error) {
	rows, err := t.tx.Query(ctx, executorSQL+`AND x.principal=$2::jsonb AND x.connection_id=$3 AND ($4::text='' OR x.id=$4) ORDER BY x.id LIMIT 64`, t.auth.TenantID, t.auth.Subject, connection, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []mainline.Executor{}
	for rows.Next() {
		x, err := scanExecutor(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

func (t mainlineTx) executorStatus(ctx context.Context, state mainline.Timeline) (*mainline.ExecutorStatus, error) {
	x, err := scanExecutor(t.tx.QueryRow(ctx, executorSQL+`AND a.pipeline_id=$2 AND a.revision_digest=$3`, t.auth.TenantID, state.PipelineID, state.Revision))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if state.Enrollment == nil || x.Assignment == nil || *state.Enrollment != x.Assignment.Enrollment {
		return nil, domain.ErrPublicationDenied
	}
	return x.Status(), nil
}

// Owner inspection and workload inspection share one consistent, bounded
// projection. Use the activated revision rather than a mutable draft.
// The newest assignment must still belong to this owner and installation.
func readDeliveryRoute(ctx context.Context, tx pgx.Tx, tenant devops.TenantID, owner devops.SubjectRef, pipeline devops.ResourceID) (domain.DeliveryRoute, mainline.RouteObservation, error) {
	var route domain.DeliveryRoute
	var observation mainline.RouteObservation
	var assignment, profile []byte
	var ready string
	var pausedPool bool
	route.Pool.Tenant, route.Pool.Owner = tenant, owner
	err := tx.QueryRow(ctx, `SELECT v.id,v.repository_binding_id,v.repository_binding_digest,c.connection_id,c.public_key,pool.pool_id,
		a.document,x.profile,pool.paused,a.paused,x.seen_at>transaction_timestamp()-interval '45 seconds',x.ready_for
	FROM delivery.pipelines p
	JOIN delivery.pipeline_revisions v ON v.tenant_id=p.tenant_id AND v.id=p.active_revision_id
		AND v.content_digest=p.active_revision_digest AND v.project_id=p.project_id AND v.pipeline_id=p.id
	JOIN delivery.repository_bindings b ON b.tenant_id=v.tenant_id AND b.id=v.repository_binding_id AND b.content_digest=v.repository_binding_digest
	JOIN delivery.source_connections s ON s.tenant_id=b.tenant_id AND s.id=b.source_connection_id
	JOIN delivery.mainline_enrollments e ON e.tenant_id=p.tenant_id AND e.pipeline_id=p.id AND e.revision_digest=v.content_digest
	JOIN LATERAL (SELECT * FROM delivery.executor_assignments
		WHERE tenant_id=p.tenant_id AND pipeline_id=p.id AND revision_digest=v.content_digest ORDER BY version DESC LIMIT 1) a ON true
	JOIN delivery.delivery_executors x ON x.tenant_id=a.tenant_id AND x.id=a.executor_id AND x.connection_id=s.id AND x.principal=$3
	JOIN delivery.executor_registrations r ON r.tenant_id=x.tenant_id AND r.executor_id=x.id AND r.principal=x.principal
		AND r.connection_id=x.connection_id AND r.document=x.profile
	JOIN delivery.executor_capacity c ON c.tenant_id=x.tenant_id AND c.connection_id=x.connection_id AND c.principal=x.principal
	JOIN delivery.executor_pools pool ON pool.tenant_id=c.tenant_id AND pool.connection_id=c.connection_id AND pool.principal=c.principal
	WHERE p.tenant_id=$1 AND p.id=$2 AND a.document->'enrollment'=e.document
		AND e.document#>>'{destination,projectId}'=p.project_id AND x.profile->'binding'=b.document->'spec' AND x.profile->'source'=s.document->'spec'
		AND NOT EXISTS(SELECT FROM delivery.executor_assignments newer
			WHERE newer.tenant_id=x.tenant_id AND newer.executor_id=x.id AND newer.version>a.version)`,
		tenant, pipeline, owner).Scan(&route.RevisionID, &route.BindingID, &route.BindingDigest, &route.Pool.Connection, &route.Pool.Signer, &route.Pool.Pool,
		&assignment, &profile, &pausedPool, &observation.Paused, &observation.Online, &ready)
	if errors.Is(err, pgx.ErrNoRows) {
		return route, observation, mainline.ErrStale
	}
	if err != nil {
		return route, observation, err
	}
	var p domain.ExecutorProfile
	a := &route.Assignment
	if decodeDocument("Assignment", assignment, a) != nil || decodeDocument("ExecutorProfile", profile, &p) != nil || p.Validate(sourcev1.ManagedRepository) != nil ||
		p.ID != a.Command.ExecutorID || p.Digest() != a.Command.ProfileDigest || p.PublicKey != route.Pool.Signer || p.Binding.SourceConnectionID != route.Pool.Connection ||
		p.Scope != a.Enrollment.Destination.Scope || p.RegistryPin != a.Enrollment.Destination.RegistryPin || p.Repository != a.Enrollment.Destination.Repository ||
		a.Pipeline != pipeline || a.Command.Paused != observation.Paused || a.Command.Deploy && p.Target != a.Enrollment.Target {
		return route, observation, domain.ErrPublicationDenied
	}
	if _, err = route.ID(); err != nil {
		return route, observation, err
	}
	observation.Version = a.Version
	// Assignment pause is shown independently of a pool-wide drain.
	observation.Ready = !pausedPool && observation.Online && !observation.Paused && ready == a.Digest()
	return route, observation, nil
}

func (t mainlineTx) DeliveryRoute(ctx context.Context) (domain.DeliveryRoute, error) {
	if t.auth.List || t.auth.Subject.Kind != devops.SubjectUser || t.auth.Action != iam.ActionDevOpsPipelineRead || t.auth.Resource.Kind != iam.ResourcePipeline {
		return domain.DeliveryRoute{}, domain.ErrPublicationDenied
	}
	route, _, err := readDeliveryRoute(ctx, t.tx, t.auth.TenantID, t.auth.Subject, devops.ResourceID(t.auth.Resource.ID))
	return route, err
}

// Only a service decision for the exact route can access this path. Never
// construct a user authorization from the role, or return the owner's profile.
func (r *ControlPlaneRepository) ReadDelegatedRoute(ctx context.Context, expected domain.DeliveryRoute, d iam.AuthorizationDecision) (mainline.RouteObservation, error) {
	var empty, out mainline.RouteObservation
	id, err := expected.ID()
	if err != nil || iam.ValidateAuthorizationDecision(d) != nil || !d.Allowed || d.Subject == nil || d.Subject.Type != iam.SubjectRole || d.Subject.RoleSession == nil ||
		d.Subject.RoleSession.SourceServicePrincipalID != "service-devops" || string(d.TenantID) != string(expected.Pool.Tenant) ||
		d.Action != iam.ActionDevOpsRouteDiscover || d.ResourceMode != iam.AuthorizationResourceInstance ||
		d.Resource != (iam.ResourceReference{Kind: iam.ResourceDevOpsDeliveryRoute, ID: id}) {
		return empty, domain.ErrPublicationDenied
	}
	err = r.withinTenantTransaction(ctx, expected.Pool.Tenant, func(tx pgx.Tx) error {
		actual, observed, e := readDeliveryRoute(ctx, tx, expected.Pool.Tenant, expected.Pool.Owner, expected.Assignment.Pipeline)
		if e != nil {
			return e
		}
		if actual != expected {
			return mainline.ErrStale
		}
		out = observed
		return nil
	})
	if err != nil {
		return empty, err
	}
	return out, nil
}
