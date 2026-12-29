package postgres

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	devops "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
)

// Index through version one, then seek to one immutable revision per
// template. A real empty project is distinct from an inaccessible project.
func (t mainlineTx) ReleaseTemplates(ctx context.Context, id devops.ResourceID, version uint64) ([]domain.ReleaseTemplate, error) {
	rows, err := t.tx.Query(ctx, `
 SELECT h.template_id,h.name,h.version,h.document FROM delivery.projects p
 LEFT JOIN LATERAL (
    SELECT v.template_id,v.name,v.version,v.document FROM delivery.release_template_revisions first
    CROSS JOIN LATERAL (
        SELECT template_id,name,version,document FROM delivery.release_template_revisions
        WHERE tenant_id=first.tenant_id AND project_id=first.project_id AND template_id=first.template_id
          AND ($4::bigint=0 OR version=$4) ORDER BY version DESC LIMIT 1
    ) v
    WHERE first.tenant_id=p.tenant_id AND first.project_id=p.id AND first.version=1
      AND ($3::text='' OR first.template_id=$3)
 ) h ON true
 WHERE p.tenant_id=$1 AND p.id=$2 ORDER BY h.template_id`, t.auth.TenantID, t.auth.Resource.ID, id, version)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.ReleaseTemplate
	found := false
	for rows.Next() {
		found = true
		var template, name *string
		var number *uint64
		var raw []byte
		if err := rows.Scan(&template, &name, &number, &raw); err != nil {
			return nil, err
		}
		if template == nil {
			continue
		}
		var r domain.ReleaseTemplate
		if name == nil || number == nil || decodeDocument("ReleaseTemplate", raw, &r) != nil ||
			string(r.ID) != *template || r.Name != *name || r.Version != *number {
			return nil, domain.ErrPublicationDenied
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if !found {
		return nil, domain.ErrPublicationDenied
	}
	return out, nil
}

func (t mainlineTx) PriorTemplate(ctx context.Context, key, request string) (*domain.ReleaseTemplate, error) {
	var prior string
	var raw []byte
	err := t.tx.QueryRow(ctx, `SELECT request_digest,document FROM delivery.release_template_revisions
        WHERE tenant_id=$1 AND project_id=$2 AND actor_id=$3 AND key_digest=$4`,
		t.auth.TenantID, t.auth.Resource.ID, t.auth.Subject.ID, key).Scan(&prior, &raw)
	if err == nil {
		if prior != request {
			return nil, domain.ErrFlowConflict
		}
		var saved domain.ReleaseTemplate
		if decodeDocument("ReleaseTemplate", raw, &saved) != nil {
			return nil, domain.ErrPublicationDenied
		}
		return &saved, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	return nil, nil
}

func (t mainlineTx) RecordTemplate(ctx context.Context, r domain.ReleaseTemplate, key, request string, decisions []string) (domain.ReleaseTemplate, error) {
	var zero domain.ReleaseTemplate
	_, err := t.tx.Exec(ctx, `INSERT INTO delivery.release_template_revisions
        (tenant_id,project_id,template_id,name,version,actor_id,key_digest,request_digest,request_id,decision_ids,document)
        VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
		t.auth.TenantID, t.auth.Resource.ID, r.ID, r.Name, r.Version, t.auth.Subject.ID, key, request, t.auth.RequestID, decisions, r)
	var problem *pgconn.PgError
	if errors.As(err, &problem) && problem.Code == "23503" {
		return zero, domain.ErrPublicationDenied
	}
	if err != nil {
		return zero, err
	}
	return r, nil
}
