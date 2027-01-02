package postgres

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	devops "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/mainline"
)

// Read only current activations with a live GitLab binding. Draft settings,
// source addresses, credential references and run data never enter the store.
func (t mainlineTx) InvocationTargets(ctx context.Context) ([]mainline.InvocationTarget, error) {
	rows, err := t.tx.Query(ctx, `SELECT p.id,p.document->'metadata'->>'name',r.id,r.revision,r.content_digest
        FROM delivery.pipelines p
        JOIN delivery.pipeline_revisions r ON r.tenant_id=p.tenant_id AND r.pipeline_id=p.id
            AND r.project_id=p.project_id AND r.id=p.active_revision_id
            AND r.revision=p.active_revision AND r.content_digest=p.active_revision_digest
        JOIN delivery.repository_bindings b ON b.tenant_id=r.tenant_id AND b.project_id=r.project_id
            AND b.id=r.repository_binding_id AND b.content_digest=r.repository_binding_digest
        JOIN delivery.source_connections s ON s.tenant_id=b.tenant_id AND s.id=b.source_connection_id
        WHERE p.tenant_id=$1 AND p.project_id=$2
          AND s.document#>>'{spec,adapterId}'=$3 AND COALESCE(s.document#>>'{spec,gitLabAccess}','')=''
          AND s.document#>>'{status,health}'='READY' AND b.document#>>'{status,health}'='READY'
        ORDER BY p.id COLLATE "C" LIMIT $4`, t.auth.TenantID, t.auth.Resource.ID, devops.GitLabAdapterID, mainline.MaxInvocationTargets+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []mainline.InvocationTarget{}
	for rows.Next() {
		var v mainline.InvocationTarget
		if err := rows.Scan(&v.Pipeline, &v.Name, &v.Revision.ID, &v.Revision.Revision, &v.Revision.ContentDigest); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// Select starts first, then restore the frozen definition and its journal
// together. A workflow can be blocked before a run exists or contain only Jira.
func (t mainlineTx) WorkflowInstances(ctx context.Context, s mainline.WorkflowSelection) ([]domain.WorkflowInstance, error) {
	project := devops.ResourceID(t.auth.Resource.ID)
	ids := []string{s.Instance}
	if s.Instance == "" {
		rows, err := t.tx.Query(ctx, `SELECT id FROM delivery.workflow_instances
 WHERE tenant_id=$1 AND project_id=$2 AND ($3::text='' OR (workflow_id=$3 AND revision=$4))
 ORDER BY (document->>'at')::timestamptz DESC,id DESC LIMIT $5`, t.auth.TenantID, project, s.Workflow, s.Revision, mainline.WorkflowWindow)
		if err != nil {
			return nil, err
		}
		ids, err = pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return nil, err
		}
	}
	reader := admissionTransaction{configurationTransaction{tx: t.tx, tenantID: t.auth.TenantID}}
	jobs, err := reader.LoadWorkflows(ctx, project, ids)
	if err != nil {
		return nil, err
	}
	result := make([]domain.WorkflowInstance, 0, len(ids))
	for _, id := range ids {
		job, ok := jobs[id]
		if !ok {
			return nil, domain.ErrPublicationDenied
		}
		result = append(result, job)
	}
	return result, nil
}

// The unique invocation receipt survives catalog changes and is independent
// of both the recent executions window and the task's source branch.
func (t mainlineTx) InvokingWorkflow(ctx context.Context, run devops.ResourceID) (mainline.RecordedInvocation, error) {
	project := devops.ResourceID(t.auth.Resource.ID)
	var instance, node string
	err := t.tx.QueryRow(ctx, `SELECT e.instance_id,e.node_id
 FROM delivery.workflow_node_events e JOIN delivery.pipeline_runs r
 ON r.tenant_id=e.tenant_id AND r.id=e.run_id AND r.input_digest=e.input_digest AND r.source_event_id=e.source_event_id
 WHERE e.tenant_id=$1 AND r.project_id=$2 AND e.run_id=$3 AND e.kind='PIPELINE_INVOKED' AND r.replay_of_run_id IS NULL`,
		t.auth.TenantID, project, run).Scan(&instance, &node)
	if errors.Is(err, pgx.ErrNoRows) {
		return mainline.RecordedInvocation{}, nil
	}
	if err != nil {
		return mainline.RecordedInvocation{}, err
	}
	reader := admissionTransaction{configurationTransaction{tx: t.tx, tenantID: t.auth.TenantID}}
	i, ok, err := reader.LoadWorkflow(ctx, project, instance)
	if err != nil || !ok {
		return mainline.RecordedInvocation{}, err
	}
	return mainline.RecordedInvocation{Instance: i, Node: node, Run: run}, nil
}

// Bound work before joining the append-only inbox. A replay is a new pipeline
// run, not a new invocation by the parent workflow.
func (t mainlineTx) RecentInvocations(ctx context.Context, target mainline.InvocationTarget) ([]mainline.RecordedInvocation, error) {
	rows, err := t.tx.Query(ctx, `WITH recent AS MATERIALIZED (
 SELECT id,tenant_id,project_id,pipeline_id,pipeline_revision_id,pipeline_revision_digest,input_digest,source_event_id,replay_of_run_id,created_at
 FROM delivery.pipeline_runs WHERE tenant_id=$1 AND project_id=$2
 ORDER BY created_at DESC,id DESC LIMIT 64
)
SELECT e.instance_id,e.node_id,e.run_id
 FROM recent r JOIN delivery.workflow_node_events e ON e.tenant_id=r.tenant_id AND e.run_id=r.id
 AND e.kind='PIPELINE_INVOKED' AND r.input_digest=e.input_digest AND r.source_event_id=e.source_event_id
 WHERE r.replay_of_run_id IS NULL AND r.pipeline_id=$3 AND r.pipeline_revision_id=$4 AND r.pipeline_revision_digest=$5
 ORDER BY r.created_at DESC,r.id DESC LIMIT 6`, t.auth.TenantID, t.auth.Resource.ID, target.Pipeline, target.Revision.ID, target.Revision.ContentDigest)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type key struct {
		instance, node string
		run            devops.ResourceID
	}
	var keys []key
	for rows.Next() {
		var k key
		if err := rows.Scan(&k.instance, &k.node, &k.run); err != nil {
			return nil, err
		}
		keys = append(keys, k)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	reader := admissionTransaction{configurationTransaction{tx: t.tx, tenantID: t.auth.TenantID}}
	var result []mainline.RecordedInvocation
	for _, k := range keys {
		i, ok, err := reader.LoadWorkflow(ctx, devops.ResourceID(t.auth.Resource.ID), k.instance)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, domain.ErrFlowConflict
		}
		result = append(result, mainline.RecordedInvocation{Instance: i, Node: k.node, Run: k.run})
	}
	return result, nil
}

// Walk at most one indexed head per name, including unactivated drafts. A
// missing project must not look like an empty directory.
func (t mainlineTx) WorkflowDefinitions(ctx context.Context, id string, revision uint64) ([]domain.WorkflowDefinition, error) {
	rows, err := t.tx.Query(ctx, `
 SELECT h.workflow_id,h.revision,h.document FROM delivery.projects p
 LEFT JOIN LATERAL (
   SELECT head.* FROM delivery.workflow_definitions root
   CROSS JOIN LATERAL (
     SELECT v.workflow_id,v.revision,v.document FROM delivery.workflow_definitions v
     WHERE v.tenant_id=root.tenant_id AND v.project_id=root.project_id AND v.workflow_id=root.workflow_id
       AND ($4::bigint=0 OR v.revision=$4)
     ORDER BY v.revision DESC LIMIT 1
   ) head
   WHERE root.tenant_id=p.tenant_id AND root.project_id=p.id AND root.revision=1 AND ($3::text='' OR root.workflow_id=$3)
 ) h ON true WHERE p.tenant_id=$1 AND p.id=$2 ORDER BY h.workflow_id`, t.auth.TenantID, t.auth.Resource.ID, id, revision)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.WorkflowDefinition
	found := false
	for rows.Next() {
		found = true
		var workflow *string
		var number *uint64
		var raw []byte
		if err := rows.Scan(&workflow, &number, &raw); err != nil {
			return nil, err
		}
		if workflow == nil {
			continue
		}
		var v domain.WorkflowDefinition
		if number == nil || decodeDocument("WorkflowDefinition", raw, &v) != nil || v.ID != *workflow || v.Revision != *number {
			return nil, domain.ErrPublicationDenied
		}
		out = append(out, v)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if !found {
		return nil, domain.ErrPublicationDenied
	}
	return out, nil
}

func (t mainlineTx) PriorWorkflow(ctx context.Context, key, request string) (*domain.WorkflowDefinition, error) {
	var prior string
	var raw []byte
	err := t.tx.QueryRow(ctx, `SELECT request_digest,document FROM delivery.workflow_definitions
 WHERE tenant_id=$1 AND project_id=$2 AND actor_id=$3 AND key_digest=$4`,
		t.auth.TenantID, t.auth.Resource.ID, t.auth.Subject.ID, key).Scan(&prior, &raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var v domain.WorkflowDefinition
	if prior != request {
		return nil, domain.ErrFlowConflict
	}
	if decodeDocument("WorkflowDefinition", raw, &v) != nil {
		return nil, domain.ErrPublicationDenied
	}
	return &v, nil
}

func (t mainlineTx) AppendWorkflow(ctx context.Context, v domain.WorkflowDefinition, key, request string, decisions []string) error {
	_, err := t.tx.Exec(ctx, `INSERT INTO delivery.workflow_definitions
 (tenant_id,project_id,workflow_id,name,revision,actor_id,key_digest,request_digest,request_id,decision_ids,document)
 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
		t.auth.TenantID, t.auth.Resource.ID, v.ID, v.Name, v.Revision, t.auth.Subject.ID, key, request, t.auth.RequestID, decisions, v)
	var problem *pgconn.PgError
	if errors.As(err, &problem) && problem.Code == "23503" {
		return domain.ErrPublicationDenied
	}
	return err
}
