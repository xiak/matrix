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
	return t.taskRecords(ctx, route, id, false)
}
func (t *admissionTransaction) ReviewRecords(ctx context.Context, route domain.DevelopmentRoute, id string) ([]runadmission.DevelopmentRecord, error) {
	if !route.CanTest {
		return nil, domain.ErrPublicationDenied
	}
	return t.taskRecords(ctx, route, id, true)
}
func (t *admissionTransaction) taskRecords(ctx context.Context, route domain.DevelopmentRoute, id string, testing bool) ([]runadmission.DevelopmentRecord, error) {
	if route.Tenant != t.tenantID {
		return nil, domain.ErrPublicationDenied
	}
	rows, err := t.tx.Query(ctx, `SELECT d.task_id,d.version,d.key_digest,d.request_digest,d.document,m.evidence,coalesce(m.instance_id,''),
 coalesce(req.version=latest.version AND latest.action NOT IN ('ACCEPT','DEFER'),false),
 coalesce(req.document->>'criteria',''), history.events
 FROM delivery.development_tasks d LEFT JOIN delivery.development_merges m
 ON (d.tenant_id,d.project_id,d.owner_id,d.task_id,d.version)=(m.tenant_id,m.project_id,m.owner_id,m.task_id,m.task_version)
 LEFT JOIN delivery.requirement_revisions req
 ON (req.tenant_id,req.project_id,req.requirement_id,req.version)=(d.tenant_id,d.project_id,d.document->>'requirementId',(d.document->>'requirementVersion')::bigint)
 LEFT JOIN LATERAL (SELECT version,action FROM delivery.requirement_revisions l
   WHERE (l.tenant_id,l.project_id,l.requirement_id)=(req.tenant_id,req.project_id,req.requirement_id)
   ORDER BY version DESC LIMIT 1) latest ON true
 LEFT JOIN LATERAL (SELECT jsonb_agg(e.document ORDER BY e.version) events FROM delivery.development_tests e
   WHERE (e.tenant_id,e.project_id,e.owner_id,e.task_id)=(m.tenant_id,m.project_id,m.owner_id,m.task_id)) history ON true
 WHERE d.tenant_id=$1 AND d.project_id=$2 AND ($4='' OR d.task_id=$4)
 AND CASE WHEN $6 THEN $3=(SELECT e.reviewer_id FROM delivery.development_tests e
    WHERE (e.tenant_id,e.project_id,e.owner_id,e.task_id)=(d.tenant_id,d.project_id,d.owner_id,d.task_id)
    ORDER BY version DESC LIMIT 1)
 ELSE d.owner_id=$3 OR ($5 AND d.document->>'assignedBy'=$3) END
 ORDER BY d.task_id,d.version`, t.tenantID, route.Project, route.Owner, id, route.CanPlan, testing)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []runadmission.DevelopmentRecord
	for rows.Next() {
		var k string
		var v uint64
		var rec runadmission.DevelopmentRecord
		var raw, merge, events []byte
		var current bool
		var criteria string
		var instance string
		if err := rows.Scan(&k, &v, &rec.Key, &rec.Request, &raw, &merge, &instance, &current, &criteria, &events); err != nil {
			return nil, err
		}
		d := &rec.Task
		if decodeDocument("DevelopmentTask", raw, d) != nil || !d.Valid() || d.ID != k || d.Version != v || d.Tenant != t.tenantID || d.Project != route.Project || !testing && d.Owner != route.Owner && (!route.CanPlan || d.AssignedBy != route.Owner) {
			return nil, domain.ErrFlowConflict
		}
		rec.OutdatedRepair = d.Repair.ID != "" && !current
		if err := readTaskEvidence(&rec, merge, events, instance, current, criteria); err != nil {
			return nil, err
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
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// Only confirmed code failures need a forward lookup. Resolve all of
	// them in the same snapshot, without recursive queries or per-row reads.
	roots := map[string][]int{}
	var ids []string
	for i, row := range out {
		v := row.Tests
		if v == nil || len(v.Events) == 0 || v.Events[len(v.Events)-1].Severity == "" {
			continue
		}
		root := row.Task.Repair.ID
		if root == "" {
			root = row.Task.ID
		}
		if len(roots[root]) == 0 {
			ids = append(ids, root)
		}
		roots[root] = append(roots[root], i)
	}
	if len(ids) == 0 {
		return out, nil
	}
	return out, t.latestRepairs(ctx, route, ids, roots, out)
}

func readTaskEvidence(rec *runadmission.DevelopmentRecord, merge, events []byte, instance string, current bool, criteria string) error {
	d := &rec.Task
	if merge != nil {
		var m domain.TaskMerge
		if decodeDocument("TaskMerge", merge, &m) != nil || !d.ConfirmedBy(m) || instance != d.InstanceID() {
			return domain.ErrFlowConflict
		}
		rec.Merge = &m
		if d.Requirement != "" {
			if criteria == "" {
				return domain.ErrFlowConflict
			}
			v := &domain.TaskVerification{Current: true, Criteria: criteria, Events: []domain.TaskTestEvent{}}
			var history []domain.TaskTestEvent
			if events != nil && decodeDocument("TaskTestEvent", events, &history) != nil {
				return domain.ErrFlowConflict
			}
			for _, e := range history {
				if v.Record(*d, m, e) != nil {
					return domain.ErrFlowConflict
				}
			}
			v.Current = current
			rec.Tests = v
		}
	}

	return nil
}

func (t *admissionTransaction) latestRepairs(ctx context.Context, r domain.DevelopmentRoute, ids []string, roots map[string][]int, tasks []runadmission.DevelopmentRecord) error {
	rows, err := t.tx.Query(ctx, `SELECT root.id, f.document, m.evidence, coalesce(m.instance_id,''),
      (SELECT jsonb_agg(e.document ORDER BY e.version) FROM delivery.development_tests e
        WHERE (e.tenant_id,e.project_id,e.owner_id,e.task_id)=(m.tenant_id,m.project_id,m.owner_id,m.task_id))
    FROM unnest($3::text[]) root(id)
    JOIN LATERAL (SELECT * FROM delivery.development_tasks d
        WHERE d.tenant_id=$1 AND d.project_id=$2 AND d.document ? 'repair' AND d.document->'repair'->>'id'=root.id
        ORDER BY (d.document->'repair'->>'round')::int DESC, d.version DESC LIMIT 1) f ON true
    LEFT JOIN delivery.development_merges m ON
       (m.tenant_id,m.project_id,m.owner_id,m.task_id,m.task_version)=(f.tenant_id,f.project_id,f.owner_id,f.task_id,f.version)`,
		t.tenantID, r.Project, ids)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var root, instance string
		var raw, merge, events []byte
		if err := rows.Scan(&root, &raw, &merge, &instance, &events); err != nil {
			return err
		}
		var latest runadmission.DevelopmentRecord
		d := &latest.Task
		if decodeDocument("DevelopmentTask", raw, d) != nil || !d.Valid() || d.Repair.ID != root || len(roots[root]) == 0 {
			return domain.ErrFlowConflict
		}
		source := tasks[roots[root][0]].Tests
		if err = readTaskEvidence(&latest, merge, events, instance, source.Current, source.Criteria); err != nil {
			return err
		}
		for _, i := range roots[root] {
			prior := &tasks[i]
			v := prior.Tests
			last := v.Events[len(v.Events)-1]
			if !d.SameDelivery(prior.Task) || d.Repair.Reporter != last.Actor || d.Repair.Round < prior.Task.Repair.Round {
				return domain.ErrFlowConflict
			}
			if d.Repair.Round == prior.Task.Repair.Round {
				if prior.Task != *d {
					return domain.ErrFlowConflict
				}
				continue
			}
			if d.Repair.Round == prior.Task.Repair.Round+1 &&
				(d.Repair.Previous != prior.Task.ID || d.Repair.Version != uint64(len(v.Events)) || d.Repair.FailedCommit != last.Commit ||
					d.Repair.FailedMR != prior.Task.MR || d.Repair.FailedHead != prior.Task.Head || d.Repair.Severity != last.Severity || d.Repair.Note != last.Note) {
				return domain.ErrFlowConflict
			}
			prior.LatestRepair = &latest
		}
	}
	return rows.Err()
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
func (t *admissionTransaction) AppendTaskMerge(ctx context.Context, d domain.DevelopmentTask, m domain.TaskMerge) error {
	if d.Tenant != t.tenantID || !d.ConfirmedBy(m) {
		return domain.ErrFlowConflict
	}
	_, err := t.tx.Exec(ctx, `INSERT INTO delivery.development_merges(tenant_id,project_id,owner_id,task_id,instance_id,evidence) VALUES ($1,$2,$3,$4,$5,$6)`, t.tenantID, d.Project, d.Owner, d.ID, d.InstanceID(), m)
	return err
}

func (t *admissionTransaction) PlanEntries(ctx context.Context, r domain.DevelopmentRoute) ([]runadmission.PlanEntry, error) {
	if t.tenantID != r.Tenant {
		return nil, domain.ErrPublicationDenied
	}
	rows, err := t.tx.Query(ctx, `SELECT version,actor_id,key_digest,command FROM delivery.development_plans WHERE tenant_id=$1 AND project_id=$2 ORDER BY version`, t.tenantID, r.Project)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var entries []runadmission.PlanEntry
	for rows.Next() {
		var e runadmission.PlanEntry
		var raw []byte
		if err := rows.Scan(&e.Version, &e.Actor, &e.Key, &raw); err != nil {
			return nil, err
		}
		if decodeDocument("DevelopmentCommand", raw, &e.Command) != nil {
			return nil, domain.ErrFlowConflict
		}
		entries = append(entries, e)
	}
	return entries, rows.Err()
}
func (t *admissionTransaction) AppendPlan(ctx context.Context, r domain.DevelopmentRoute, e runadmission.PlanEntry, decision string) error {
	if t.tenantID != r.Tenant || !r.CanPlan || e.Actor != r.Owner || !e.Command.Planning() || !e.Command.Valid() {
		return domain.ErrPublicationDenied
	}
	_, err := t.tx.Exec(ctx, `INSERT INTO delivery.development_plans(tenant_id,project_id,version,actor_id,decision_id,key_digest,requirement_id,revision,command)
 VALUES($1,$2,$3,$4,$5,$6,nullif($7,''),nullif($8::bigint,0),$9)`, r.Tenant, r.Project, e.Version, e.Actor, decision, e.Key, e.Command.Requirement, e.Command.RequirementVersion, e.Command)
	return err
}

func (t *admissionTransaction) PreviousTaskTest(ctx context.Context, r domain.DevelopmentRoute, key string) (domain.TaskTestEvent, bool, error) {
	var event domain.TaskTestEvent
	if r.Tenant != t.tenantID {
		return event, false, domain.ErrPublicationDenied
	}
	var raw []byte
	err := t.tx.QueryRow(ctx, `SELECT document FROM delivery.development_tests
    WHERE tenant_id=$1 AND project_id=$2 AND actor_id=$3 AND key_digest=$4`, r.Tenant, r.Project, r.Owner, key).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return event, false, nil
	}
	if err != nil {
		return event, false, err
	}
	if decodeDocument("TaskTestEvent", raw, &event) != nil {
		return event, false, domain.ErrFlowConflict
	}
	return event, true, nil
}

func (t *admissionTransaction) AppendTaskTest(ctx context.Context, d domain.DevelopmentTask, e domain.TaskTestEvent, key, decision string) error {
	if d.Tenant != t.tenantID || d.ID != e.ID {
		return domain.ErrPublicationDenied
	}
	_, err := t.tx.Exec(ctx, `INSERT INTO delivery.development_tests(tenant_id,project_id,owner_id,task_id,version,reviewer_id,actor_id,decision_id,key_digest,document)
    VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, t.tenantID, d.Project, d.Owner, d.ID, e.Expected+1, e.Reviewer, e.Actor, decision, key, e)
	return err
}
