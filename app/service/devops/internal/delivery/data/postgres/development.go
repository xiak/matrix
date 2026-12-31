package postgres

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/runadmission"
)

// Read the complete, bounded history of each task. A missing predecessor or
// an altered identity must not become a new remote command.
func (t *admissionTransaction) DevelopmentRecords(ctx context.Context, route domain.DevelopmentRoute, id string) ([]runadmission.DevelopmentRecord, error) {
	if route.Tenant != t.tenantID {
		return nil, domain.ErrPublicationDenied
	}
	rows, err := t.tx.Query(ctx, `SELECT task_id,version,key_digest,request_digest,document FROM delivery.development_tasks
 WHERE tenant_id=$1 AND project_id=$2 AND owner_id=$3 AND ($4='' OR task_id=$4)
 ORDER BY task_id,version`, t.tenantID, route.Project, route.Owner, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []runadmission.DevelopmentRecord
	for rows.Next() {
		var k string
		var v uint64
		var rec runadmission.DevelopmentRecord
		var raw []byte
		if err := rows.Scan(&k, &v, &rec.Key, &rec.Request, &raw); err != nil {
			return nil, err
		}
		d := &rec.Task
		if decodeDocument("DevelopmentTask", raw, d) != nil || !d.Valid() || d.ID != k || d.Version != v || d.Tenant != t.tenantID || d.Project != route.Project || d.Owner != route.Owner {
			return nil, domain.ErrFlowConflict
		}
		if v > 1 {
			if len(out) == 0 {
				return nil, domain.ErrFlowConflict
			}
			prior := out[len(out)-1]
			tip := d.Base
			if v >= 4 {
				tip = d.Head
			}
			next, err := prior.Task.Advance(tip, d.Base, d.MR, d.Updated)
			if err != nil || next != *d || (v == 3 || v == 5) && (rec.Key != prior.Key || rec.Request != prior.Request) {
				return nil, domain.ErrFlowConflict
			}
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}
func (t *admissionTransaction) AppendDevelopment(ctx context.Context, rec runadmission.DevelopmentRecord, decision string) error {
	d := rec.Task
	if !d.Valid() || d.Tenant != t.tenantID {
		return domain.ErrFlowConflict
	}
	_, err := t.tx.Exec(ctx, `INSERT INTO delivery.development_tasks (tenant_id,project_id,owner_id,task_id,version,binding_id,key_digest,request_digest,decision_id,document)
 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, t.tenantID, d.Project, d.Owner, d.ID, d.Version, d.Binding, rec.Key, rec.Request, decision, d)
	return err
}
func (t *admissionTransaction) DevelopmentRequirement(ctx context.Context, r domain.DevelopmentRoute, id string) (uint64, error) {
	if r.Tenant != t.tenantID || !domain.ValidRequirementID(id) {
		return 0, domain.ErrPublicationDenied
	}
	var v uint64
	var action string
	err := t.tx.QueryRow(ctx, `SELECT version,action FROM delivery.requirement_revisions
 WHERE tenant_id=$1 AND project_id=$2 AND requirement_id=$3 ORDER BY version DESC LIMIT 1`, t.tenantID, r.Project, id).Scan(&v, &action)
	if errors.Is(err, pgx.ErrNoRows) || action == "ACCEPT" || action == "DEFER" {
		return 0, domain.ErrFlowConflict
	}
	return v, err
}
