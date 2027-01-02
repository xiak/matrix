package postgres

import (
	"context"
	"errors"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
	devops "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/mainline"
)

// Only the immutable creation key determines position. Applying OFFSET to
// changing runs would skip or repeat neighbors when a check completes.
func (t mainlineTx) ChangeRows(ctx context.Context, q mainline.ChangeFilter, anchor devops.ResourceID, after mainline.ProjectChange, limit int) ([]mainline.ProjectChange, error) {
	sql := `SELECT r.id,r.pipeline_id,r.created_at,r.state,r.document
	FROM delivery.repository_checks r WHERE r.tenant_id=$1 AND r.project_id=$2
	AND ($7='' OR r.repository_binding_id=$7)
	AND ($8='0' OR r.document#>>'{input,change,number}'=$8)
	AND ($9='' OR r.document#>>'{input,repositoryBindingDigest}'=$9)
	AND ($3='' OR r.pipeline_id=$3) AND ($4='' OR r.state=$4)
	AND ($5='' OR strpos(lower(r.pipeline_id),$5)>0 OR strpos(lower(r.repository_binding_id),$5)>0
		OR strpos(r.id,$5)>0 OR strpos(r.document#>>'{input,change,headCommit}',$5)>0
		OR strpos('mr #'||(r.document#>>'{input,change,number}'),$5)>0)`
	args := []any{t.auth.TenantID, t.auth.Resource.ID, q.Pipeline, q.Status, strings.ToLower(q.Query), limit, q.Binding, strconv.FormatUint(q.Number, 10), q.BindingDigest}
	if q.OwnReplays {
		if anchor != "" || t.auth.Subject.Kind != devops.SubjectUser {
			return nil, domain.ErrPublicationDenied
		}
		sql += " AND r.state IN ('FAILED','SUCCEEDED') AND r.document#>>'{replay,requestedBy,kind}'='USER' AND r.document#>>'{replay,requestedBy,id}'=$10"
		args = append(args, t.auth.Subject.ID)
	}
	if anchor != "" {
		sql += " AND r.id=$10"
		args = append(args, anchor)
	} else if after.RunID != "" {
		if q.OwnReplays {
			sql += " AND (r.created_at,r.id)<($11,$12)"
		} else {
			sql += " AND (r.created_at,r.id)<($10,$11)"
		}
		args = append(args, after.StartedAt, after.RunID)
	}
	rows, err := t.tx.Query(ctx, sql+" ORDER BY r.created_at DESC,r.id DESC LIMIT $6", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []mainline.ProjectChange
	for rows.Next() {
		var raw []byte
		var row mainline.ProjectChange
		if err := rows.Scan(&row.RunID, &row.PipelineID, &row.StartedAt, &row.CheckState, &raw); err != nil {
			return nil, err
		}
		var r devops.PipelineRun
		if decodeDocument("PipelineRun", raw, &r) != nil || devops.ValidatePipelineRun(r) != nil ||
			r.Scope.TenantID != t.auth.TenantID || string(r.ProjectID) != t.auth.Resource.ID || r.ID != row.RunID ||
			r.PipelineID != row.PipelineID || r.Status.State != row.CheckState || !r.CreatedAt.Equal(row.StartedAt) ||
			q.OwnReplays && (r.Replay == nil || r.Replay.RequestedBy != t.auth.Subject) {
			return nil, domain.ErrPublicationDenied
		}
		row.StartedAt, row.UpdatedAt = r.CreatedAt.UTC(), r.UpdatedAt.UTC()
		row.BindingDigest = r.Input.RepositoryBindingDigest
		row.BindingID, row.InputDigest = r.Input.RepositoryBindingID, r.InputDigest
		row.Number, row.Head, row.Revision = r.Input.Change.Number, r.Input.Change.HeadCommit, r.Input.PipelineRevisionDigest
		if r.Replay != nil {
			row.ReplayOf = r.Replay.SourceRunID
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

// Only rank immutable ledger keys here. The signed body is read under
// the exact pipeline grant, after authorizing the run.
func (t mainlineTx) PublicationIndex(ctx context.Context, anchor string, after mainline.PublicationKey, limit int) ([]mainline.PublicationKey, error) {
	sql := `SELECT v.id,v.pipeline_id,v.run_id,v.confirmed_at
 FROM delivery.artifact_versions v JOIN delivery.pipeline_runs r
 ON r.tenant_id=v.tenant_id AND r.pipeline_id=v.pipeline_id AND r.id=v.run_id
 WHERE v.tenant_id=$1 AND r.project_id=$2`
	args := []any{t.auth.TenantID, t.auth.Resource.ID, limit}
	if anchor != "" {
		sql += " AND v.id=$4"
		args = append(args, anchor)
	} else if after.ArtifactID != "" {
		sql += " AND (v.confirmed_at,v.id)<($4,$5)"
		args = append(args, after.ConfirmedAt, after.ArtifactID)
	}
	rows, err := t.tx.Query(ctx, sql+" ORDER BY v.confirmed_at DESC,v.id DESC LIMIT $3", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var keys []mainline.PublicationKey
	for rows.Next() {
		var k mainline.PublicationKey
		if err := rows.Scan(&k.ArtifactID, &k.PipelineID, &k.RunID, &k.ConfirmedAt); err != nil {
			return nil, err
		}
		keys = append(keys, k)
	}
	return keys, rows.Err()
}

func (t mainlineTx) CheckIndex(ctx context.Context, selection mainline.CheckSelection, after mainline.CheckKey, limit int) ([]mainline.CheckKey, error) {
	window := selection.Window
	sql := `SELECT project_id,pipeline_id,id,created_at FROM delivery.repository_checks
        WHERE tenant_id=$1 AND created_at >= $3 AND created_at < $4 AND ($5='' OR pipeline_id=$5)`
	args := []any{t.auth.TenantID, t.auth.Resource.ID, window.From, window.Until, window.PipelineID, limit}
	if len(selection.TerminalProjects) > 0 {
		sql += " AND project_id=ANY($2::text[]) AND completed_at IS NOT NULL"
		args[1] = selection.TerminalProjects
	} else {
		sql += " AND project_id=$2"
	}
	if after.RunID != "" {
		sql += " AND (created_at,id)<($7,$8)"
		args = append(args, after.StartedAt, after.RunID)
	}
	return collectCheckKeys(t.tx.Query(ctx, sql+" ORDER BY created_at DESC,id DESC LIMIT $6", args...))
}

func collectCheckKeys(rows pgx.Rows, err error) ([]mainline.CheckKey, error) {
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []mainline.CheckKey
	for rows.Next() {
		var k mainline.CheckKey
		if err := rows.Scan(&k.ProjectID, &k.PipelineID, &k.RunID, &k.StartedAt); err != nil {
			return nil, err
		}
		k.StartedAt = k.StartedAt.UTC()
		out = append(out, k)
	}
	return out, rows.Err()
}

func (t mainlineTx) CheckHistory(ctx context.Context, ids []devops.ResourceID) ([]mainline.CheckRecord, error) {
	rows, err := t.tx.Query(ctx, `SELECT * FROM delivery.read_check_history($1::text[])`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []mainline.CheckRecord
	for rows.Next() {
		var run, tasks []byte
		var receipt mainline.HistoryReceipt
		if err := rows.Scan(&run, &tasks, &receipt.EventID, &receipt.ReceivedAt, &receipt.ProcessedAt, &receipt.Conflict); err != nil {
			return nil, err
		}
		if receipt.Conflict {
			tasks = []byte("[]")
		}
		r, windows, err := decodeCheckEvidence(run, tasks)
		if err != nil {
			return nil, err
		}
		record := mainline.CheckRecord{Run: r, Tasks: windows}
		if receipt.EventID != "" {
			record.Receipt = &receipt
		}
		out = append(out, record)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, t.deliveryHistory(ctx, ids, out)
}

// Restrict both reads to instances already authorized by the use case. Read
// the original ledger and its projection in the check's serializable snapshot.
func (t mainlineTx) deliveryHistory(ctx context.Context, ids []devops.ResourceID, checks []mainline.CheckRecord) error {
	byID := make(map[devops.ResourceID]*mainline.CheckRecord, len(checks))
	for i := range checks {
		byID[checks[i].Run.ID] = &checks[i]
	}
	rows, err := t.tx.Query(ctx, `
	SELECT s.run_id,s.pipeline_id,s.source_digest,s.received_at,s.processed_at,s.conflict,
	       h.document,h.receipt,v.document
	FROM delivery.read_stage_history($2::text[]) s
	JOIN delivery.mainline_history h ON h.tenant_id=$1 AND h.pipeline_id=s.pipeline_id
	 AND h.run_id=s.run_id AND h.version=s.version
	LEFT JOIN delivery.artifact_versions v ON v.tenant_id=h.tenant_id AND v.pipeline_id=h.pipeline_id AND v.run_id=h.run_id AND v.version=h.version
	ORDER BY h.run_id,h.version`, t.auth.TenantID, ids)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var run, pipeline devops.ResourceID
		var step mainline.StageReceipt
		var raw, signed, artifact []byte
		if err := rows.Scan(&run, &pipeline, &step.SourceDigest, &step.ReceivedAt, &step.ProcessedAt, &step.Conflict, &raw, &signed, &artifact); err != nil {
			return err
		}
		r := byID[run]
		if r == nil || r.Run.PipelineID != pipeline || r.Run.Scope.TenantID != t.auth.TenantID {
			return domain.ErrPublicationDenied
		}
		if r.Delivery == nil {
			r.Delivery = &mainline.DeliveryEvidence{}
		}
		e := r.Delivery
		var entry mainline.RecordedTransition
		if len(e.Records) >= mainline.MaxFlowSteps || decodeDocument("Delivery", raw, &entry.Delivery) != nil || decodeDocument("SignedTransition", signed, &entry.Receipt) != nil {
			return domain.ErrPublicationDenied
		}
		if artifact != nil {
			var v domain.ArtifactVersion
			if e.Artifact != nil || decodeDocument("ArtifactVersion", artifact, &v) != nil {
				return domain.ErrPublicationDenied
			}
			e.Artifact = &v
		}
		e.Records = append(e.Records, entry)
		e.Stages = append(e.Stages, step)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	batch := &pgx.Batch{}
	for _, r := range checks {
		if d := r.Delivery; d != nil {
			batch.Queue(historicalSourceSQL, historicalSourceArgs(r.Run, d.Records[0].Delivery.Candidate)...)
		}
	}
	if batch.Len() == 0 {
		return nil
	}
	events := t.tx.SendBatch(ctx, batch)
	defer events.Close()
	for _, r := range checks {
		if r.Delivery == nil {
			continue
		}
		err := scanHistoricalSource(events.QueryRow(), r.Run, r.Delivery)
		if errors.Is(err, domain.ErrPublicationDenied) {
			// Missing enrollment or unmatched source events invalidate the chain.
			r.Delivery.Enrollment = domain.Enrollment{}
		} else if err != nil {
			return err
		}
	}
	return events.Close()
}

func (t mainlineTx) CheckEvidence(ctx context.Context, ids []devops.ResourceID) ([]mainline.CheckRecord, error) {
	rows, err := t.tx.Query(ctx, `SELECT e.run_document,e.task_windows
		FROM delivery.pipeline_runs r
		CROSS JOIN LATERAL delivery.read_check_windows(r.project_id,r.pipeline_id,r.id,false) e
		WHERE r.tenant_id=$1 AND r.project_id=$2 AND r.id=ANY($3::text[])
		ORDER BY r.created_at DESC,r.id DESC`, t.auth.TenantID, t.auth.Resource.ID, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]mainline.CheckRecord, 0, len(ids))
	for rows.Next() {
		var run, tasks []byte
		if err := rows.Scan(&run, &tasks); err != nil {
			return nil, err
		}
		r, windows, err := decodeCheckEvidence(run, tasks)
		if err != nil {
			return nil, err
		}
		out = append(out, mainline.CheckRecord{Run: r, Tasks: windows})
	}
	return out, rows.Err()
}

// Reattach historical evidence to the original binding, never to the
// current draft or branch. The two independent provider events must match
// the signed merge and must have followed both enrollment and the check.
const historicalSourceSQL = `SELECT a.document,merged.received_at,push.received_at
	FROM delivery.pipeline_runs r
	JOIN delivery.mainline_enrollments a ON a.tenant_id=r.tenant_id AND a.pipeline_id=r.pipeline_id
	 AND a.revision_digest=r.pipeline_revision_digest
	JOIN delivery.repository_binding_revisions b ON b.tenant_id=r.tenant_id AND b.binding_id=r.repository_binding_id
	 AND b.content_digest=r.repository_binding_digest AND b.project_id=r.project_id
	JOIN delivery.mainline_events push ON push.tenant_id=b.tenant_id AND push.connection_id=b.source_connection_id
	 AND push.repository_id=b.external_repository_id AND push.branch=b.document#>>'{spec,trustedDefaultBranch}'
	 AND push.is_push AND push.delivery_id=$5 AND push.commit_id=$6 AND push.prior_commit=$7
	JOIN delivery.mainline_events merged ON merged.tenant_id=push.tenant_id AND merged.connection_id=push.connection_id
	 AND merged.repository_id=push.repository_id AND merged.branch=push.branch AND merged.commit_id=push.commit_id
	 AND NOT merged.is_push AND merged.delivery_id=$8 AND merged.prior_commit=$9 AND merged.change_number=$10
	WHERE r.tenant_id=$1 AND r.pipeline_id=$2 AND r.project_id=$3 AND r.id=$4 AND r.state='SUCCEEDED'
	 AND r.replay_of_run_id IS NULL AND r.completed_at<=least(push.received_at,merged.received_at)
	 AND a.enrolled_at<=least(push.received_at,merged.received_at)`

func historicalSourceArgs(run devops.PipelineRun, c domain.Candidate) []any {
	return []any{run.Scope.TenantID, run.PipelineID, run.ProjectID, run.ID, c.PushID, c.Commit, c.Base, c.MergeID, c.Head, c.Number}
}

func scanHistoricalSource(row pgx.Row, run devops.PipelineRun, source *mainline.DeliveryEvidence) error {
	var raw []byte
	err := row.Scan(&raw, &source.MergeReceivedAt, &source.PushReceivedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.ErrPublicationDenied
	}
	if err != nil {
		return err
	}
	e := &source.Enrollment
	if decodeDocument("Enrollment", raw, e) != nil || e.Validate() != nil || e.Destination.ProjectID != run.ProjectID ||
		e.Destination.PipelineID != run.PipelineID || e.Destination.Scope != run.Scope || e.Destination.RevisionDigest != run.Input.PipelineRevisionDigest {
		return domain.ErrPublicationDenied
	}
	return nil
}

func (t mainlineTx) HistoricalEnrollment(ctx context.Context, run devops.PipelineRun, c domain.Candidate) (domain.Enrollment, error) {
	if run.Scope.TenantID != t.auth.TenantID || string(run.PipelineID) != t.auth.Resource.ID {
		return domain.Enrollment{}, domain.ErrPublicationDenied
	}
	var source mainline.DeliveryEvidence
	if err := scanHistoricalSource(t.tx.QueryRow(ctx, historicalSourceSQL, historicalSourceArgs(run, c)...), run, &source); err != nil {
		return domain.Enrollment{}, err
	}
	return source.Enrollment, nil
}

// Select only projects that can have personal activity. Neither a repository
// display name nor a commit email identifies a MATRIX principal.
func (t mainlineTx) WorkCandidates(ctx context.Context, after devops.ResourceID, limit int) ([]mainline.WorkCandidate, error) {
	if !t.auth.List || t.auth.Subject.Kind != devops.SubjectUser {
		return nil, domain.ErrPublicationDenied
	}
	rows, err := t.tx.Query(ctx, `
 SELECT id,waiting,participant,replays,tasks
 FROM (
  SELECT p.id,COALESCE(f.document->>'state'='WAITING_APPROVAL',false) AS waiting,
    COALESCE(f.document->>'startedBy'<>'' AND $3 IN (f.document->>'author', f.document->>'activatedBy',
       f.document->>'startedBy',f.document->>'approvedBy'),false) AS participant,
    EXISTS (SELECT 1 FROM delivery.repository_checks r WHERE r.tenant_id=p.tenant_id AND r.project_id=p.id
       AND r.state IN ('FAILED','SUCCEEDED') AND r.document#>>'{replay,requestedBy,kind}'='USER'
       AND r.document#>>'{replay,requestedBy,id}'=$3) AS replays,
    (EXISTS (SELECT 1 FROM delivery.development_tasks d WHERE d.tenant_id=p.tenant_id AND d.project_id=p.id AND d.owner_id=$3)
     OR EXISTS (SELECT 1 FROM delivery.development_tests v WHERE v.tenant_id=p.tenant_id AND v.project_id=p.id AND v.reviewer_id=$3)) AS tasks
  FROM delivery.projects p LEFT JOIN LATERAL (
    SELECT document FROM delivery.release_flow_versions v
    WHERE v.tenant_id=p.tenant_id AND v.project_id=p.id ORDER BY v.version DESC LIMIT 1
  ) f ON true
  WHERE p.tenant_id=$1 AND p.id>$2
 ) q WHERE waiting OR participant OR replays OR tasks ORDER BY id LIMIT $4`, t.auth.TenantID, after, t.auth.Subject.ID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []mainline.WorkCandidate
	for rows.Next() {
		var c mainline.WorkCandidate
		if err := rows.Scan(&c.Project, &c.Waiting, &c.Participant, &c.Replays, &c.Tasks); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}
