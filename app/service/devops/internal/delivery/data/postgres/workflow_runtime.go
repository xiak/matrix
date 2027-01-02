package postgres

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	devops "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/runadmission"
)

func (t *admissionTransaction) ActiveWorkflow(ctx context.Context, project devops.ResourceID, id string) (domain.WorkflowDefinition, bool, error) {
	var d domain.WorkflowDefinition
	var raw []byte
	var revision uint64
	// A SAVE after activation changes the editor head, not the executable definition.
	err := t.tx.QueryRow(ctx, `SELECT revision,document FROM delivery.workflow_definitions
 WHERE tenant_id=$1 AND project_id=$2 AND workflow_id=$3 AND document->>'action'='ACTIVATE'
 ORDER BY revision DESC LIMIT 1`, t.tenantID, project, id).Scan(&revision, &raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return d, false, nil
	}
	if err != nil {
		return d, false, err
	}
	if decodeDocument("WorkflowDefinition", raw, &d) != nil || !d.ValidFor(t.tenantID, project) || d.ID != id || d.Revision != revision || d.Action != "ACTIVATE" {
		return d, false, domain.ErrInvalidFlow
	}
	return d, true, nil
}

func (t *admissionTransaction) InsertWorkflowStart(ctx context.Context, start domain.WorkflowStart) error {
	_, err := t.tx.Exec(ctx, `INSERT INTO delivery.workflow_instances
 (tenant_id,project_id,workflow_id,revision,id,document) VALUES ($1,$2,$3,$4,$5,$6)`,
		t.tenantID, start.Trigger.Project, start.Workflow, start.Revision, start.ID, start)
	return err
}

func (t *admissionTransaction) AppendNodeEvent(ctx context.Context, id string, e domain.WorkflowEvent) error {
	_, err := t.tx.Exec(ctx, `INSERT INTO delivery.workflow_node_events
 (tenant_id,instance_id,sequence,node_id,kind,run_id,source_event_id,input_digest,document)
 VALUES ($1,$2,$3,$4,$5,NULLIF($6,''),NULLIF($7,''),NULLIF($8,''),$9)`, t.tenantID, id, e.Sequence, e.Node, e.Kind, e.Run, e.Event, e.Input, e)
	return err
}

func (t *admissionTransaction) LoadWorkflow(ctx context.Context, project devops.ResourceID, id string) (domain.WorkflowInstance, bool, error) {
	items, err := t.LoadWorkflows(ctx, project, []string{id})
	i, ok := items[id]
	return i, ok, err
}

// Restore the exact revision and ordered journal for each visible instance in
// one read. Single-task details use the same integrity checks as the directory.
func (t *admissionTransaction) LoadWorkflows(ctx context.Context, project devops.ResourceID, ids []string) (map[string]domain.WorkflowInstance, error) {
	instances := make(map[string]domain.WorkflowInstance, len(ids))
	if len(ids) == 0 {
		return instances, nil
	}
	rows, err := t.tx.Query(ctx, `SELECT i.id,i.document,d.document,
 ARRAY(SELECT e.document FROM delivery.workflow_node_events e
       WHERE e.tenant_id=i.tenant_id AND e.instance_id=i.id ORDER BY e.sequence)
 FROM delivery.workflow_instances i JOIN delivery.workflow_definitions d
 ON d.tenant_id=i.tenant_id AND d.project_id=i.project_id
 AND d.workflow_id=i.workflow_id AND d.revision=i.revision
 WHERE i.tenant_id=$1 AND i.project_id=$2 AND i.id=ANY($3::text[])`, t.tenantID, project, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var raw, definition []byte
		var journal [][]byte
		if err := rows.Scan(&id, &raw, &definition, &journal); err != nil {
			return nil, err
		}
		var start domain.WorkflowStart
		var d domain.WorkflowDefinition
		if decodeDocument("WorkflowStart", raw, &start) != nil || start.ID != id || start.Trigger.Scope.TenantID != t.tenantID || start.Trigger.Project != project || decodeDocument("WorkflowDefinition", definition, &d) != nil {
			return nil, domain.ErrInvalidFlow
		}
		events := make([]domain.WorkflowEvent, len(journal))
		for k, doc := range journal {
			if decodeDocument("WorkflowEvent", doc, &events[k]) != nil || events[k].Sequence != k+1 {
				return nil, domain.ErrFlowConflict
			}
		}
		i, err := domain.RestoreWorkflow(d, start, events)
		if err != nil {
			return nil, err
		}
		instances[id] = i
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return instances, nil
}

// Pipeline completion itself is the durable inbox. The acknowledgment is an
// append in the same transaction as all newly eligible downstream commands.
// No timestamp cursor, destructive dequeue or in-memory callback to lose.
func (t *admissionTransaction) NextWorkflowResult(ctx context.Context, w runadmission.WorkflowSubscription) (string, domain.WorkflowEvent, error) {
	var instance string
	var e domain.WorkflowEvent
	var raw []byte
	err := t.tx.QueryRow(ctx, `SELECT i.id,e.document
 FROM delivery.workflow_instances i
 JOIN delivery.workflow_node_events e ON e.tenant_id=i.tenant_id AND e.instance_id=i.id AND e.kind='PIPELINE_INVOKED'
 JOIN delivery.pipeline_runs r ON r.tenant_id=e.tenant_id AND r.id=e.run_id AND r.project_id=i.project_id
   AND r.source_event_id=e.source_event_id AND r.input_digest=e.input_digest AND r.completed_at IS NOT NULL
 WHERE i.tenant_id=$1 AND i.project_id=$2 AND i.workflow_id=$3
   AND i.document#>>'{trigger,sourceConnectionId}'=$4 AND i.document#>>'{trigger,externalRepositoryId}'=$5
   AND i.document#>>'{trigger,sourceBranch}'=$6 AND i.document->>'digest'=$7
   AND coalesce(i.document#>>'{trigger,ticket,key}','')=$8
   AND coalesce(i.document#>>'{trigger,ticket,id}','')=$9
   AND coalesce(i.document#>>'{trigger,ticket,statusId}','')=$10 AND NOT EXISTS (
    SELECT FROM delivery.workflow_node_events ack WHERE ack.tenant_id=e.tenant_id AND ack.run_id=e.run_id AND ack.kind='PIPELINE_COMPLETED')
 ORDER BY r.completed_at,r.id LIMIT 1`, t.tenantID, w.Project, w.Workflow, w.Source, w.Repository, w.Branch, w.Digest, w.IssueKey, w.IssueID, w.StatusID).Scan(&instance, &raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", e, nil
	}
	if err != nil {
		return "", e, err
	}
	if decodeDocument("WorkflowEvent", raw, &e) != nil || e.Kind != domain.WorkflowInvoked {
		return "", e, domain.ErrFlowConflict
	}
	return instance, e, nil
}

func (t *admissionTransaction) ExpiredTransition(ctx context.Context, w runadmission.WorkflowSubscription) (string, error) {
	var id string
	err := t.tx.QueryRow(ctx, `SELECT i.id FROM delivery.workflow_instances i
 JOIN delivery.workflow_node_events e ON e.tenant_id=i.tenant_id AND e.instance_id=i.id AND e.kind='TRANSITION_CLAIMED'
 WHERE i.tenant_id=$1 AND i.project_id=$2 AND i.workflow_id=$3 AND i.document->>'digest'=$4
   AND i.document#>>'{trigger,ticket,key}'=$5 AND i.document#>>'{trigger,ticket,id}'=$6 AND i.document#>>'{trigger,ticket,statusId}'=$7
   AND i.document#>>'{trigger,sourceConnectionId}'=$8 AND i.document#>>'{trigger,externalRepositoryId}'=$9 AND i.document#>>'{trigger,sourceBranch}'=$10
   AND (e.document->>'recordedAt')::timestamptz < transaction_timestamp()-interval '2 minutes'
   AND NOT EXISTS (SELECT FROM delivery.workflow_node_events f WHERE f.tenant_id=e.tenant_id AND f.instance_id=e.instance_id AND f.sequence>e.sequence)
 ORDER BY i.id LIMIT 1`, t.tenantID, w.Project, w.Workflow, w.Digest, w.IssueKey, w.IssueID, w.StatusID, w.Source, w.Repository, w.Branch).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return id, err
}
