package postgres

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	devops "github.com/xiak/matrix/api/devops/v1"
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
	if decodeDocument("ExecutorProfile", profile, &x.Profile) != nil || x.Profile.Validate() != nil {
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
