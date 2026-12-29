package postgres

import (
	"context"
	"errors"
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
	AND ($3='' OR r.pipeline_id=$3) AND ($4='' OR r.state=$4)
	AND ($5='' OR strpos(lower(r.pipeline_id),$5)>0 OR strpos(lower(r.repository_binding_id),$5)>0
		OR strpos(r.id,$5)>0 OR strpos(r.document#>>'{input,change,headCommit}',$5)>0
		OR strpos('mr #'||(r.document#>>'{input,change,number}'),$5)>0)`
	args := []any{t.auth.TenantID, t.auth.Resource.ID, q.Pipeline, q.Status, strings.ToLower(q.Query), limit}
	if q.OwnReplays {
		if anchor != "" || t.auth.Subject.Kind != devops.SubjectUser {
			return nil, domain.ErrPublicationDenied
		}
		sql += " AND r.state IN ('FAILED','SUCCEEDED') AND r.document#>>'{replay,requestedBy,kind}'='USER' AND r.document#>>'{replay,requestedBy,id}'=$7"
		args = append(args, t.auth.Subject.ID)
	}
	if anchor != "" {
		sql += " AND r.id=$7"
		args = append(args, anchor)
	} else if after.RunID != "" {
		if q.OwnReplays {
			sql += " AND (r.created_at,r.id)<($8,$9)"
		} else {
			sql += " AND (r.created_at,r.id)<($7,$8)"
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
	rows, err := t.tx.Query(ctx, sql+" ORDER BY created_at DESC,id DESC LIMIT $6", args...)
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
	return out, rows.Err()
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
func (t mainlineTx) HistoricalEnrollment(ctx context.Context, run devops.PipelineRun, c domain.Candidate) (domain.Enrollment, error) {
	var raw []byte
	err := t.tx.QueryRow(ctx, `SELECT a.document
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
	 AND a.enrolled_at<=least(push.received_at,merged.received_at)`, t.auth.TenantID, t.auth.Resource.ID, run.ProjectID, run.ID,
		c.PushID, c.Commit, c.Base, c.MergeID, c.Head, c.Number).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.Enrollment{}, domain.ErrPublicationDenied
	}
	if err != nil {
		return domain.Enrollment{}, err
	}
	var e domain.Enrollment
	if decodeDocument("Enrollment", raw, &e) != nil || e.Validate() != nil || e.Destination.ProjectID != run.ProjectID ||
		string(e.Destination.PipelineID) != t.auth.Resource.ID || e.Destination.Scope.TenantID != t.auth.TenantID || e.Destination.RevisionDigest != run.Input.PipelineRevisionDigest {
		return domain.Enrollment{}, domain.ErrPublicationDenied
	}
	return e, nil
}

// Select only projects that can have personal activity. Neither a repository
// display name nor a commit email identifies a MATRIX principal.
func (t mainlineTx) WorkCandidates(ctx context.Context, after devops.ResourceID, limit int) ([]mainline.WorkCandidate, error) {
	if !t.auth.List || t.auth.Subject.Kind != devops.SubjectUser {
		return nil, domain.ErrPublicationDenied
	}
	rows, err := t.tx.Query(ctx, `
 SELECT id,waiting,participant,replays
 FROM (
  SELECT p.id,COALESCE(f.document->>'state'='WAITING_APPROVAL',false) AS waiting,
    COALESCE(f.document->>'startedBy'<>'' AND $3 IN (f.document->>'author', f.document->>'activatedBy',
       f.document->>'startedBy',f.document->>'approvedBy'),false) AS participant,
    EXISTS (SELECT 1 FROM delivery.repository_checks r WHERE r.tenant_id=p.tenant_id AND r.project_id=p.id
       AND r.state IN ('FAILED','SUCCEEDED') AND r.document#>>'{replay,requestedBy,kind}'='USER'
       AND r.document#>>'{replay,requestedBy,id}'=$3) AS replays
  FROM delivery.projects p LEFT JOIN LATERAL (
    SELECT document FROM delivery.release_flow_versions v
    WHERE v.tenant_id=p.tenant_id AND v.project_id=p.id ORDER BY v.version DESC LIMIT 1
  ) f ON true
  WHERE p.tenant_id=$1 AND p.id>$2
 ) q WHERE waiting OR participant OR replays ORDER BY id LIMIT $4`, t.auth.TenantID, after, t.auth.Subject.ID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []mainline.WorkCandidate
	for rows.Next() {
		var c mainline.WorkCandidate
		if err := rows.Scan(&c.Project, &c.Waiting, &c.Participant, &c.Replays); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}
