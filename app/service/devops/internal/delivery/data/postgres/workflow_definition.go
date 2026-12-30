package postgres

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
)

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
