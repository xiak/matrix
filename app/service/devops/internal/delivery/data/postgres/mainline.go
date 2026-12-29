package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	devops "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/mainline"
)

type mainlineTx struct {
	tx   pgx.Tx
	auth port.Authorization
}

func (r *ControlPlaneRepository) WithinMainline(ctx context.Context, auth port.Authorization, fn func(mainline.Transaction, time.Time) error) error {
	if port.ValidateAuthorization(auth) != nil {
		return domain.ErrPublicationDenied
	}
	err := r.withinTenantTransaction(ctx, auth.TenantID, func(tx pgx.Tx) error {
		var now time.Time
		if err := tx.QueryRow(ctx, "SELECT transaction_timestamp()").Scan(&now); err != nil {
			return err
		}
		return fn(mainlineTx{tx, auth}, now.UTC())
	})
	var db *pgconn.PgError
	if errors.As(err, &db) && (db.Code == "40001" || db.Code == "23505" || db.Code == "40P01") {
		return mainline.ErrStale
	}
	return err
}

func (t mainlineTx) Activate(ctx context.Context, e domain.Enrollment) error {
	_, err := t.tx.Exec(ctx, `INSERT INTO delivery.mainline_enrollments(tenant_id,pipeline_id,revision_digest,document,decision_id)
   VALUES($1,$2,$3,$4,$5)`, t.auth.TenantID, t.auth.Resource.ID, e.Destination.RevisionDigest, e, t.auth.DecisionID)
	return err
}

func (t mainlineTx) Append(ctx context.Context, d domain.Delivery, s domain.SignedTransition) error {
	return t.appendHistory(ctx, d, s, nil)
}
func (t mainlineTx) appendHistory(ctx context.Context, d domain.Delivery, s domain.SignedTransition, hosting *effectRecord) error {
	_, err := t.tx.Exec(ctx, `INSERT INTO delivery.mainline_history(tenant_id,pipeline_id,revision_digest,run_id,version,phase,document,receipt,decision_id,request_id,hosting_evidence)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`, t.auth.TenantID, t.auth.Resource.ID, d.Candidate.Revision, d.Candidate.RunID, d.Version, d.Phase, d, s, t.auth.DecisionID, t.auth.RequestID, hosting)
	if err != nil {
		return err
	}
	if d.Phase == domain.Published {
		_, err = t.tx.Exec(ctx, `INSERT INTO delivery.artifact_versions(tenant_id,pipeline_id,run_id,version,id,document)
   VALUES ($1,$2,$3,$4,$5,$6)`, t.auth.TenantID, t.auth.Resource.ID, d.Candidate.RunID, d.Version, d.Artifact.ID, d.Artifact)
	}
	return err
}

// Select only an independently authenticated merge + push, never a default
// branch string or a mutable tag. Only the original, verified run is eligible.
// Availability gates new work. A confirmed artifact is immutable history:
// losing the provider network during reattachment must not hide its receipt.
const candidatesSQL = `
SELECT DISTINCT ON (push.commit_id) push.commit_id,push.prior_commit,merged.prior_commit,merged.change_number,
       push.delivery_id,merged.delivery_id,r.id,r.input_digest,r.repository_binding_digest,r.pipeline_revision_digest,
       coalesce(r.document#>>'{mergeTrial,archiveDigest}','') AS trial_digest,
       last.document,push.received_at
FROM delivery.pipelines p
JOIN delivery.mainline_enrollments a ON a.tenant_id=p.tenant_id AND a.pipeline_id=p.id AND a.revision_digest=p.active_revision_digest
JOIN delivery.repository_bindings b ON b.tenant_id=p.tenant_id AND b.id=p.repository_binding_id
JOIN delivery.source_connections c ON c.tenant_id=b.tenant_id AND c.id=b.source_connection_id
JOIN delivery.mainline_events push ON push.tenant_id=b.tenant_id AND push.connection_id=c.id AND push.repository_id=b.external_repository_id
 AND push.is_push AND push.branch=b.document#>>'{spec,trustedDefaultBranch}' AND push.received_at>=a.enrolled_at
JOIN delivery.mainline_events merged ON merged.tenant_id=push.tenant_id AND merged.connection_id=push.connection_id
 AND merged.repository_id=push.repository_id AND merged.branch=push.branch AND merged.commit_id=push.commit_id
 AND NOT merged.is_push AND merged.received_at>=a.enrolled_at
JOIN delivery.pipeline_runs r ON r.tenant_id=p.tenant_id AND r.pipeline_id=p.id AND r.state='SUCCEEDED'
 AND r.repository_binding_id=b.id AND r.repository_binding_digest=b.content_digest AND r.replay_of_run_id IS NULL
 AND r.pipeline_revision_id=p.active_revision_id AND r.pipeline_revision_digest=a.revision_digest
 AND r.document#>>'{input,change,headCommit}'=merged.prior_commit
 AND r.document#>>'{input,change,trustedBaseCommit}'=push.prior_commit
 AND r.document#>>'{input,change,number}'=merged.change_number::text
 AND r.completed_at<=push.received_at AND r.completed_at<=merged.received_at
LEFT JOIN LATERAL (SELECT document FROM delivery.mainline_history h
 WHERE h.tenant_id=r.tenant_id AND h.pipeline_id=r.pipeline_id AND h.run_id=r.id ORDER BY version DESC LIMIT 1) last ON true
WHERE p.tenant_id=$1 AND p.id=$2 AND (
 (b.document#>>'{status,health}'='READY' AND c.document#>>'{status,health}'='READY')
 OR EXISTS (SELECT FROM delivery.artifact_versions v
            WHERE v.tenant_id=r.tenant_id AND v.pipeline_id=r.pipeline_id AND v.run_id=r.id))
ORDER BY push.commit_id,r.completed_at,r.id`

func (t mainlineTx) Snapshot(ctx context.Context) (mainline.Timeline, error) {
	return t.snapshot(ctx, false, "")
}

// The selected run may predate the recent window. Its own immutable
// evidence is read separately. The head is needed only to decide whether
// current executor and approval hints still apply.
func (t mainlineTx) ChangeSnapshot(ctx context.Context, run devops.ResourceID) (mainline.Timeline, error) {
	return t.snapshot(ctx, false, run)
}

// A project-level join needs the candidates and target generations, but no
// unrelated check history, executor details or artifact browsing window.
func (t mainlineTx) snapshot(ctx context.Context, candidatesOnly bool, focus devops.ResourceID) (mainline.Timeline, error) {
	tenant, id := t.auth.TenantID, devops.ResourceID(t.auth.Resource.ID)
	state := mainline.Timeline{PipelineID: id, Checks: []mainline.Check{}, Deliveries: []domain.Delivery{}, Artifacts: []domain.ArtifactVersion{}}
	var raw []byte
	err := t.tx.QueryRow(ctx, `SELECT p.project_id,COALESCE(p.active_revision_digest,''),e.document
   FROM delivery.pipelines p LEFT JOIN delivery.mainline_enrollments e ON e.tenant_id=p.tenant_id AND e.pipeline_id=p.id
    AND e.revision_digest=p.active_revision_digest WHERE p.tenant_id=$1 AND p.id=$2`, tenant, id).Scan(&state.ProjectID, &state.Revision, &raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return state, domain.ErrPublicationDenied
	}
	if err != nil {
		return state, err
	}
	if raw != nil {
		var e domain.Enrollment
		if decodeDocument("Enrollment", raw, &e) != nil || e.Validate() != nil || e.Destination.Scope.TenantID != tenant || e.Destination.PipelineID != id || e.Destination.ProjectID != state.ProjectID || e.Destination.RevisionDigest != state.Revision {
			return state, domain.ErrPublicationDenied
		}
		state.Enrollment = &e
	}
	if !candidatesOnly && focus == "" {
		rows, err := t.tx.Query(ctx, `SELECT id,(document#>>'{input,change,number}')::bigint,document#>>'{input,change,headCommit}',state,updated_at
   FROM delivery.repository_checks WHERE tenant_id=$1 AND pipeline_id=$2 ORDER BY created_at DESC,id LIMIT 24`, tenant, id)
		if err != nil {
			return state, err
		}
		defer rows.Close()
		for rows.Next() {
			var run mainline.Check
			if err := rows.Scan(&run.RunID, &run.Number, &run.Head, &run.Phase, &run.UpdatedAt); err != nil {
				return state, err
			}
			run.UpdatedAt = run.UpdatedAt.UTC()
			state.Checks = append(state.Checks, run)
		}
		if err := rows.Err(); err != nil {
			return state, err
		}
	}
	query := "SELECT * FROM (" + candidatesSQL + ") candidates ORDER BY received_at DESC,commit_id LIMIT 24"
	args := []any{tenant, id}
	if focus != "" {
		// Select after resolving a unique successful check per merge. Filtering
		// inside candidatesSQL could assign the same merge to a different run.
		query = `WITH candidates AS MATERIALIZED (` + candidatesSQL + `)
    SELECT * FROM candidates WHERE id=$3 OR commit_id=(
       SELECT commit_id FROM candidates ORDER BY received_at DESC,commit_id LIMIT 1
    ) ORDER BY received_at DESC,commit_id LIMIT 3`
		args = append(args, focus)
	}
	rows, err := t.tx.Query(ctx, query, args...)
	if err != nil {
		return state, err
	}
	defer rows.Close()
	for rows.Next() {
		var c domain.Candidate
		var received time.Time
		if err := rows.Scan(&c.Commit, &c.Base, &c.Head, &c.Number, &c.PushID, &c.MergeID, &c.RunID, &c.Input, &c.Binding, &c.Revision, &c.TrialDigest, &raw, &received); err != nil {
			return state, err
		}
		d := domain.Delivery{Candidate: c, Phase: domain.Pending, ObservedAt: received.UTC()}
		if raw != nil {
			if decodeDocument("Delivery", raw, &d) != nil || d.Candidate != c {
				return state, domain.ErrPublicationDenied
			}
		}
		state.Deliveries = append(state.Deliveries, d)
	}
	if err := rows.Err(); err != nil {
		return state, err
	}
	if focus != "" && (len(state.Deliveries) == 0 || state.Deliveries[0].Candidate.RunID != focus) {
		return state, nil
	}
	// Project-level acceptance needs a pending rollback on a deployed
	// head, even when no other delivery details were requested.
	if len(state.Deliveries) > 0 && (!candidatesOnly || state.Deliveries[0].Phase == domain.Deployed) {
		err = t.tx.QueryRow(ctx, `SELECT document FROM delivery.rollback_requests WHERE tenant_id=$1 AND pipeline_id=$2 AND revision_digest=$3 AND run_id=$4`, tenant, id, state.Revision, state.Deliveries[0].Candidate.RunID).Scan(&raw)
		if err == nil {
			var r domain.RollbackRequest
			if decodeDocument("RollbackRequest", raw, &r) != nil || r.RunID != state.Deliveries[0].Candidate.RunID {
				return state, domain.ErrPublicationDenied
			}
			state.Rollback = &r
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return state, err
		}
	}
	if candidatesOnly {
		return state, nil
	}
	if focus == "" {
		rows, err = t.tx.Query(ctx, `SELECT document FROM delivery.artifact_versions WHERE tenant_id=$1 AND pipeline_id=$2 ORDER BY confirmed_at DESC,id LIMIT 24`, tenant, id)
		if err != nil {
			return state, err
		}
		defer rows.Close()
		for rows.Next() {
			var v domain.ArtifactVersion
			if err := rows.Scan(&raw); err != nil {
				return state, err
			}
			if err := decodeDocument("ArtifactVersion", raw, &v); err != nil {
				return state, err
			}
			key, err := v.CommandID()
			if err != nil || key != v.ID || v.Destination.Scope.TenantID != tenant || v.Destination.PipelineID != id || devops.ValidateDigest("manifest", v.ManifestDigest) != nil {
				return state, domain.ErrPublicationDenied
			}
			state.Artifacts = append(state.Artifacts, v)
		}
		if err := rows.Err(); err != nil {
			return state, err
		}
	}
	state.Executor, err = t.executorStatus(ctx, state)
	return state, err
}

func (t mainlineTx) CheckWindows(ctx context.Context, project, id devops.ResourceID) (devops.PipelineRun, devops.PipelineRevision, []domain.CheckTaskWindow, error) {
	return t.checkWindows(ctx, project, devops.ResourceID(t.auth.Resource.ID), id)
}

func (t mainlineTx) checkWindows(ctx context.Context, project, pipeline, id devops.ResourceID) (devops.PipelineRun, devops.PipelineRevision, []domain.CheckTaskWindow, error) {
	var r devops.PipelineRun
	var revision devops.PipelineRevision
	var run, spec, tasks []byte
	// Follow the admission reference in the same snapshot as the attempts.
	// A newer active revision may already have different edges.
	err := t.tx.QueryRow(ctx, `SELECT w.run_document, v.document, w.task_windows
		FROM delivery.read_check_windows($1,$2,$3,true) w
		JOIN delivery.pipeline_revisions v ON v.tenant_id = $4 AND v.project_id = $1 AND v.pipeline_id = $2
		 AND v.id = w.run_document#>>'{input,pipelineRevisionId}'
		 AND v.content_digest = w.run_document#>>'{input,pipelineRevisionDigest}'`,
		project, pipeline, id, t.auth.TenantID).Scan(&run, &spec, &tasks)
	if errors.Is(err, pgx.ErrNoRows) {
		return r, revision, nil, domain.ErrPublicationDenied
	}
	if err != nil {
		return r, revision, nil, err
	}
	if err := decodeDocument("PipelineRevision", spec, &revision); err != nil {
		return r, revision, nil, err
	}
	r, windows, err := decodeCheckEvidence(run, tasks)
	return r, revision, windows, err
}

func decodeCheckEvidence(run, tasks []byte) (devops.PipelineRun, []domain.CheckTaskWindow, error) {
	var r devops.PipelineRun
	if err := decodeDocument("PipelineRun", run, &r); err != nil {
		return devops.PipelineRun{}, nil, err
	}
	var records []struct {
		domain.CheckTaskWindow
		Origin *domain.CheckBuildOrigin `json:"origin"`
	}
	if err := decodeDocument("Check task windows", tasks, &records); err != nil {
		return devops.PipelineRun{}, nil, err
	}
	var windows []domain.CheckTaskWindow
	if records != nil {
		windows = make([]domain.CheckTaskWindow, len(records))
		for i, row := range records {
			windows[i] = row.CheckTaskWindow
			windows[i].Origin = row.Origin
		}
	}
	return r, windows, nil
}

// FlowEvidence retrieves the union of the two authorized windows in one trip.
// Only selected candidates participate in the history and artifact joins.
// One surplus row makes an overlong transition chain a hard failure.
func (t mainlineTx) FlowEvidence(ctx context.Context, checks, deliveries []devops.ResourceID) ([]mainline.RunEvidence, error) {
	rows, err := t.tx.Query(ctx, `
 SELECT r.document,
        (SELECT jsonb_agg(jsonb_build_object('delivery',step.document,'receipt',step.receipt) ORDER BY step.version)
           FROM (SELECT h.version,h.document,h.receipt FROM delivery.mainline_history h
                 WHERE h.tenant_id=r.tenant_id AND h.pipeline_id=r.pipeline_id AND h.run_id=r.id
                   AND r.id=ANY($4::text[]) ORDER BY h.version LIMIT $5) step),
        a.document
 FROM delivery.repository_checks r
 LEFT JOIN delivery.artifact_versions a ON a.tenant_id=r.tenant_id AND a.pipeline_id=r.pipeline_id
      AND a.run_id=r.id AND r.id=ANY($4::text[])
 WHERE r.tenant_id=$1 AND r.pipeline_id=$2 AND (r.id=ANY($3::text[]) OR r.id=ANY($4::text[]))`,
		t.auth.TenantID, t.auth.Resource.ID, checks, deliveries, mainline.MaxFlowSteps+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []mainline.RunEvidence
	for rows.Next() {
		var e mainline.RunEvidence
		var run, records, artifact []byte
		if err = rows.Scan(&run, &records, &artifact); err != nil {
			return nil, err
		}
		if err = decodeDocument("PipelineRun", run, &e.Run); err != nil {
			return nil, err
		}
		if records != nil {
			if err = decodeDocument("Delivery history", records, &e.Records); err != nil {
				return nil, err
			}
		}
		if artifact != nil {
			if err = decodeDocument("ArtifactVersion", artifact, &e.Artifact); err != nil {
				return nil, err
			}
		}
		result = append(result, e)
	}
	return result, rows.Err()
}
