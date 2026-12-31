package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	devops "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/mainline"
)

// A retry reads its own immutable receipt, even after later edits. A new
// command always uses the current head, never a caller-selected revision.
func (t mainlineTx) Requirement(ctx context.Context, id string, version uint64, key string) (mainline.RequirementRecord, error) {
	var out mainline.RequirementRecord
	var raw, receipts []byte
	var v uint64
	err := t.tx.QueryRow(ctx, `SELECT r.document,coalesce(r.version,0),coalesce(r.owner_decision,''),r.decision_ids,
 CASE WHEN r.key_digest=$6 AND r.actor_id=$5 THEN r.key_digest ELSE '' END,
 coalesce(r.request_digest,''),r.acceptance
 FROM delivery.projects p
 LEFT JOIN LATERAL (
   SELECT * FROM delivery.requirement_revisions
   WHERE tenant_id=p.tenant_id AND project_id=p.id AND requirement_id=$3
   AND version=COALESCE(
      (SELECT version FROM delivery.requirement_revisions WHERE tenant_id=p.tenant_id AND project_id=p.id AND requirement_id=$3 AND actor_id=$5 AND key_digest=$6),
      NULLIF($4::bigint,0),
      (SELECT max(version) FROM delivery.requirement_revisions WHERE tenant_id=p.tenant_id AND project_id=p.id AND requirement_id=$3))
 ) r ON true WHERE p.tenant_id=$1 AND p.id=$2`,
		t.auth.TenantID, t.auth.Resource.ID, id, version, t.auth.Subject.ID, key).Scan(&raw, &v, &out.OwnerDecision, &out.Decisions, &out.KeyDigest, &out.RequestDigest, &receipts)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, domain.ErrPublicationDenied
	}
	if err != nil {
		return out, err
	}
	if v == 0 {
		out.Item = domain.Requirement{RequirementSummary: domain.RequirementSummary{ID: id}, Project: devops.ResourceID(t.auth.Resource.ID), Scope: devops.ResourceScope{TenantID: t.auth.TenantID}}
		return out, nil
	}
	if len(out.Decisions) < 3 {
		return mainline.RequirementRecord{}, domain.ErrPublicationDenied
	}
	return t.decodeRequirement(out, raw, receipts, id, v)
}

func (t mainlineTx) decodeRequirement(out mainline.RequirementRecord, raw, receipts []byte, id string, v uint64) (mainline.RequirementRecord, error) {
	r := &out.Item
	if decodeDocument("Requirement", raw, r) != nil || r.ID != id || r.Version != v || string(r.Project) != t.auth.Resource.ID || r.Scope.TenantID != t.auth.TenantID || r.Jira != (domain.TicketRevision{}) && !r.Jira.Valid() || r.Changes == nil || len(r.Changes) > 8 || r.TaskGate != nil && (r.Action != "ACCEPT" || !r.TaskGate.Allows(v-1)) {
		return mainline.RequirementRecord{}, domain.ErrPublicationDenied
	}
	if r.State == "ACCEPTED" {
		if r.Action != "ACCEPT" || decodeDocument("DeploymentReceipt", receipts, &out.Acceptance) != nil || len(out.Acceptance) == 0 || len(out.Acceptance) != len(r.Changes) {
			return mainline.RequirementRecord{}, domain.ErrPublicationDenied
		}
	} else if r.Action == "ACCEPT" || len(receipts) > 0 && string(receipts) != "null" {
		return mainline.RequirementRecord{}, domain.ErrPublicationDenied
	}
	return out, nil
}

// Filtering by a name or link may never resurrect a superseded revision.
// The anti-join checks newer revisions regardless of their release name.
const currentRequirements = ` FROM delivery.requirement_revisions r
 WHERE tenant_id=$1 AND project_id=$2 AND requirement_id>$3
 AND NOT EXISTS (SELECT 1 FROM delivery.requirement_revisions newer
   WHERE newer.tenant_id=r.tenant_id AND newer.project_id=r.project_id
    AND newer.requirement_id=r.requirement_id AND newer.version>r.version)`

// The release gate needs immutable references and their schedule. Never
// transfer design notes, reasons or identities to a polling executor.
func (t mainlineTx) ReleaseRequirements(ctx context.Context, project devops.ResourceID, release string) ([]domain.Requirement, error) {
	rows, err := t.tx.Query(ctx, `SELECT tenant_id,project_id,requirement_id,version,document->>'release',
        document->>'state',document->>'plannedAt',document->'changes',coalesce((document->>'taskStartVersion')::bigint,0)`+currentRequirements+
		` AND document->>'release'=$4 ORDER BY requirement_id LIMIT $5`,
		t.auth.TenantID, project, "", release, domain.MaximumPlannedRequirements+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var heads []domain.Requirement
	for rows.Next() {
		var r domain.Requirement
		var at string
		var raw []byte
		if err := rows.Scan(&r.Scope.TenantID, &r.Project, &r.ID, &r.Version, &r.Release, &r.State, &at, &raw, &r.TaskStartVersion); err != nil {
			return nil, err
		}
		// PostgreSQL timestamptz rounds to microseconds. Preserve a planned
		// time just before the exclusive close when comparing boundaries.
		if r.PlannedAt.UnmarshalText([]byte(at)) != nil || decodeDocument("Requirement changes", raw, &r.Changes) != nil ||
			r.Changes == nil || len(r.Changes) > 8 {
			return nil, domain.ErrPublicationDenied
		}
		heads = append(heads, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(heads) <= domain.MaximumPlannedRequirements {
		if err := t.AssessRequirementTasks(ctx, project, heads); err != nil {
			return nil, err
		}
	}
	return heads, nil
}

func (t mainlineTx) requireProject(ctx context.Context) error {
	var exists bool
	if err := t.tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM delivery.projects WHERE tenant_id=$1 AND id=$2)`, t.auth.TenantID, t.auth.Resource.ID).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return domain.ErrPublicationDenied
	}
	return nil
}

func (t mainlineTx) Requirements(ctx context.Context, after string, q mainline.RequirementFilter, limit int) ([]domain.RequirementSummary, error) {
	if err := t.requireProject(ctx); err != nil {
		return nil, err
	}
	rows, err := t.tx.Query(ctx, `SELECT requirement_id,version,document->>'title',document->>'release',
 document->>'plannedAt',document->>'state',recorded_at,coalesce((document->>'taskStartVersion')::bigint,0)`+currentRequirements+
		` AND ($4::text='' OR document->>'release'=$4)
   AND ($5::text='' OR document->'changes' @> jsonb_build_array(jsonb_build_object('runId',$5::text,'pipelineId',$6::text)))
 ORDER BY requirement_id LIMIT $7`, t.auth.TenantID, t.auth.Resource.ID, after, q.Release, q.Run, q.Pipeline, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.RequirementSummary
	for rows.Next() {
		var item domain.RequirementSummary
		var at string
		if err := rows.Scan(&item.ID, &item.Version, &item.Title, &item.Release, &at, &item.State, &item.UpdatedAt, &item.TaskStartVersion); err != nil {
			return nil, err
		}
		if item.PlannedAt.UnmarshalText([]byte(at)) != nil {
			return nil, domain.ErrPublicationDenied
		}
		item.PlannedAt, item.UpdatedAt = item.PlannedAt.UTC(), item.UpdatedAt.UTC()
		out = append(out, item)
	}
	return out, rows.Err()
}

func (t mainlineTx) SaveRequirement(ctx context.Context, rec mainline.RequirementRecord) error {
	r := rec.Item
	_, err := t.tx.Exec(ctx, `INSERT INTO delivery.requirement_revisions(tenant_id,project_id,requirement_id,version,actor_id,action,authority,owner_decision,decision_ids,request_id,key_digest,request_digest,document,acceptance)
 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`,
		t.auth.TenantID, t.auth.Resource.ID, r.ID, r.Version, t.auth.Subject.ID, r.Action, mainline.RequirementPermission(r.Action), rec.OwnerDecision, rec.Decisions, t.auth.RequestID, rec.KeyDigest, rec.RequestDigest, r, rec.Acceptance)
	return err
}

// Resolve latest membership before applying the release filter. Only the
// latest decision for that revision participates, including after a rename.
func (t mainlineTx) IntegrationMembers(ctx context.Context, release string, limit int) ([]domain.Requirement, []domain.IntegrationDecision, error) {
	rows, err := t.tx.Query(ctx, `SELECT m.requirement_id, m.version,m.document->>'title',m.document->>'state',m.document->>'owner',
 m.document->'changes',coalesce(d.version,0),d.document,d.provenance
 FROM (SELECT r.requirement_id,r.version,r.document`+currentRequirements+
		` AND r.document->>'release'=$4 ORDER BY r.requirement_id LIMIT $5) AS m
 LEFT JOIN LATERAL (SELECT version,document,`+submittedOrigin+` AS provenance FROM delivery.integration_decisions d
    WHERE tenant_id=$1 AND project_id=$2 AND requirement_id=m.requirement_id AND requirement_version=m.version
    ORDER BY version DESC LIMIT 1) AS d ON true
 ORDER BY m.requirement_id`, t.auth.TenantID, t.auth.Resource.ID, "", release, limit)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var members []domain.Requirement
	var decisions []domain.IntegrationDecision
	for rows.Next() {
		var r domain.Requirement
		var latest domain.IntegrationDecision
		var changes, record, proof []byte
		var seq uint64
		if err := rows.Scan(&r.ID, &r.Version, &r.Title, &r.State, &r.Owner, &changes, &seq, &record, &proof); err != nil {
			return nil, nil, err
		}
		r.Scope.TenantID, r.Project, r.Release = t.auth.TenantID, devops.ResourceID(t.auth.Resource.ID), release
		if decodeDocument("Requirement changes", changes, &r.Changes) != nil || r.Changes == nil || len(r.Changes) > 8 ||
			seq != 0 && (decodeDocument("IntegrationDecision", record, &latest) != nil || latest.Version != seq || !latest.Matches(r) || r.State != "REVIEWED") {
			return nil, nil, domain.ErrPublicationDenied
		}
		if _, err := readOrigin(proof, latest, r); err != nil {
			return nil, nil, err
		}
		members = append(members, r)
		decisions = append(decisions, latest)
	}
	return members, decisions, rows.Err()
}

// One bounded project read, in the order reviewed. Only an authenticated
// merge AND push for the exact original MR, branch and parents can count.
// Neither arrival order nor the latest run on another pipeline is authority.
func (t mainlineTx) IntegrationInputs(ctx context.Context, links []domain.RequirementChange) ([]domain.IntegrationInput, error) {
	ids := make([]string, len(links))
	for j, link := range links {
		ids[j] = string(link.Run)
	}
	rows, err := t.tx.Query(ctx, `SELECT r.document,b.document,c.document,live.document#>>'{status,health}'='READY',
 coalesce(p.active_revision_id=r.pipeline_revision_id AND p.active_revision_digest=r.pipeline_revision_digest
 AND p.repository_binding_id=live.id AND live.content_digest=r.repository_binding_digest,false),
 coalesce(merged.commit_id,''),merged.seen,merged.first_event,
 merged.commit_id IS NOT NULL AND EXISTS (
   SELECT FROM delivery.mainline_events e WHERE e.tenant_id=r.tenant_id AND e.connection_id=src.source_connection_id
     AND e.repository_id=src.external_repository_id AND e.branch=b.document#>>'{spec,trustedDefaultBranch}'
     AND e.is_push AND e.received_at>=src.received_at AND
       (e.prior_commit=merged.commit_id OR (e.prior_commit=r.document#>>'{input,change,trustedBaseCommit}' AND e.commit_id<>merged.commit_id))),
 EXISTS (SELECT FROM delivery.mainline_events e WHERE e.tenant_id=r.tenant_id AND e.connection_id=src.source_connection_id
     AND e.repository_id=src.external_repository_id AND e.branch=b.document#>>'{spec,trustedDefaultBranch}'
     AND e.is_push AND e.prior_commit=r.document#>>'{input,change,trustedBaseCommit}' AND e.received_at>=src.received_at)
 FROM unnest($3::text[]) WITH ORDINALITY selected(id,ord)
 JOIN delivery.repository_checks r ON r.tenant_id=$1 AND r.project_id=$2 AND r.id=selected.id
 JOIN delivery.pipelines p ON p.tenant_id=r.tenant_id AND p.project_id=r.project_id AND p.id=r.pipeline_id
 JOIN delivery.source_events src ON src.tenant_id=r.tenant_id AND src.project_id=r.project_id
   AND src.id=r.source_event_id AND src.content_digest=r.source_event_digest
 JOIN delivery.repository_binding_revisions b ON b.tenant_id=r.tenant_id AND b.binding_id=r.repository_binding_id AND b.project_id=r.project_id
    AND b.content_digest=r.repository_binding_digest AND b.source_connection_id=src.source_connection_id AND b.external_repository_id=src.external_repository_id
 JOIN delivery.repository_bindings live ON live.tenant_id=b.tenant_id AND live.id=b.binding_id AND live.project_id=b.project_id
 JOIN delivery.source_connections c ON c.tenant_id=b.tenant_id AND c.id=b.source_connection_id
 CROSS JOIN LATERAL (
    SELECT count(*)>0 AS seen, min(least(m.received_at,pushed.first_at)) AS first_event,
       CASE WHEN count(*)=1 AND bool_and(m.prior_commit=r.document#>>'{input,change,headCommit}'
         AND r.completed_at<=m.received_at AND pushed.first_at>=r.completed_at)
       THEN min(m.commit_id) END AS commit_id
    FROM delivery.mainline_events m
    CROSS JOIN LATERAL (
        SELECT min(push.received_at) AS first_at FROM delivery.mainline_events push
        WHERE push.tenant_id=m.tenant_id AND push.connection_id=m.connection_id AND push.repository_id=m.repository_id
          AND push.branch=m.branch AND push.commit_id=m.commit_id AND push.is_push
          AND push.prior_commit=r.document#>>'{input,change,trustedBaseCommit}'
    ) pushed
    WHERE m.tenant_id=r.tenant_id AND m.connection_id=src.source_connection_id AND m.repository_id=src.external_repository_id
       AND NOT m.is_push AND m.branch=b.document#>>'{spec,trustedDefaultBranch}' AND m.change_number=(r.document#>>'{input,change,number}')::bigint
 ) merged
 ORDER BY selected.ord`, t.auth.TenantID, t.auth.Resource.ID, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]domain.IntegrationInput, 0, len(links))
	for rows.Next() {
		var v domain.IntegrationInput
		var run, binding, connection []byte
		var event *time.Time
		if err := rows.Scan(&run, &binding, &connection, &v.Ready, &v.Current, &v.Commit, &v.MergeSeen, &event, &v.Diverged, &v.BaseMoved); err != nil {
			return nil, err
		}
		var r devops.PipelineRun
		var b devops.RepositoryBinding
		var c devops.SourceConnection
		if len(out) >= len(links) || decodeDocument("PipelineRun", run, &r) != nil || devops.ValidatePipelineRun(r) != nil ||
			decodeDocument("RepositoryBinding", binding, &b) != nil || devops.ValidateRepositoryBinding(b) != nil ||
			decodeDocument("SourceConnection", connection, &c) != nil || devops.ValidateSourceConnection(c) != nil ||
			r.Scope.TenantID != t.auth.TenantID || string(r.ProjectID) != t.auth.Resource.ID || r.Scope != b.Metadata.Scope || r.Scope != c.Metadata.Scope ||
			b.ProjectID != r.ProjectID || b.Metadata.ID != r.Input.RepositoryBindingID || c.Metadata.ID != b.Spec.SourceConnectionID {
			return nil, domain.ErrPublicationDenied
		}
		if r.MergeTrial != nil {
			v.Trial = *r.MergeTrial
		}
		if event != nil && v.Commit != "" {
			v.FirstMergeEvent = event.UTC()
		}
		v.Change = domain.RequirementChange{Pipeline: r.PipelineID, Run: r.ID, InputDigest: r.InputDigest}
		if v.Change != links[len(out)] {
			return nil, domain.ErrRequirementConflict
		}
		v.Binding, v.Check, v.Replay = b.Metadata.ID, r.Status.State, r.Replay != nil
		v.Head, v.Base = r.Input.Change.HeadCommit, r.Input.Change.TrustedBaseCommit
		v.SourceOrigin = string(c.Spec.AdapterID) + "\x00" + c.Spec.EndpointOrigin
		v.Probe = domain.MergeProbe{Scope: r.Scope, ConnectionDigest: domain.SourceSpecDigest(c.Spec), Binding: b.Spec, Number: r.Input.Change.Number}
		v.Ready = v.Ready && c.Status.Health == devops.SourceConnectionReady
		out = append(out, v)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	if len(out) != len(links) {
		return nil, domain.ErrPublicationDenied
	}
	return out, nil
}

func (t mainlineTx) ExecutionOrigin(ctx context.Context, link domain.RequirementChange) (domain.ExecutionOrigin, error) {
	project := devops.ResourceID(t.auth.Resource.ID)
	run, revision, tasks, err := t.checkWindows(ctx, project, link.Pipeline, link.Run)
	if err != nil {
		return domain.ExecutionOrigin{}, err
	}
	if run.Scope.TenantID != t.auth.TenantID || run.ProjectID != project || run.PipelineID != link.Pipeline || run.ID != link.Run {
		return domain.ExecutionOrigin{}, domain.ErrPublicationDenied
	}
	return domain.AssessExecutionOrigin(link, run, revision, tasks), nil
}

// Always follow the recorded entry, never the latest application. A
// historical idempotency key can point at a much earlier receipt.
const submittedOrigin = `(SELECT s.provenance FROM delivery.integration_decisions s
    WHERE s.tenant_id=d.tenant_id AND s.project_id=d.project_id AND s.requirement_id=d.requirement_id
      AND s.requirement_version=d.requirement_version AND s.version=(d.document->>'entry')::bigint AND s.action='SUBMIT')`

func readOrigin(data []byte, d domain.IntegrationDecision, r domain.Requirement) (*domain.ExecutionProvenance, error) {
	var p *domain.ExecutionProvenance
	if data != nil {
		p = &domain.ExecutionProvenance{}
		if decodeDocument("ExecutionProvenance", data, p) != nil {
			return nil, domain.ErrPublicationDenied
		}
	}
	if !p.Matches(d, r.Changes) {
		return nil, domain.ErrPublicationDenied
	}
	return p, nil
}

// The entry counter is local to a reviewed revision. Reusing a key with
// another revision cannot return its decision or create a second entry.
func (t mainlineTx) IntegrationRecord(ctx context.Context, r domain.Requirement, key string) (mainline.IntegrationRecord, error) {
	var out mainline.IntegrationRecord
	var raw, proof []byte
	var rev, seq uint64
	err := t.tx.QueryRow(ctx, `SELECT document,requirement_version,version,
   CASE WHEN actor_id=$5 AND key_digest=$6 THEN key_digest ELSE '' END,request_digest,`+submittedOrigin+`
   FROM delivery.integration_decisions d WHERE tenant_id=$1 AND project_id=$2 AND requirement_id=$3
    AND (requirement_version=$4 OR (actor_id=$5 AND key_digest=$6))
   ORDER BY (actor_id=$5 AND key_digest=$6) DESC,version DESC LIMIT 1`,
		t.auth.TenantID, t.auth.Resource.ID, r.ID, r.Version, t.auth.Subject.ID, key).Scan(&raw, &rev, &seq, &out.KeyDigest, &out.RequestDigest, &proof)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	if rev != r.Version {
		return mainline.IntegrationRecord{}, mainline.ErrStale
	}
	if decodeDocument("IntegrationDecision", raw, &out.Decision) != nil || out.Decision.Version != seq || !out.Decision.Matches(r) {
		return mainline.IntegrationRecord{}, domain.ErrPublicationDenied
	}
	out.Provenance, err = readOrigin(proof, out.Decision, r)
	return out, err
}

func (t mainlineTx) SaveIntegrationRecord(ctx context.Context, rec mainline.IntegrationRecord) error {
	d := rec.Decision
	var proof *domain.ExecutionProvenance
	if d.Action == "SUBMIT" {
		proof = rec.Provenance
	}
	_, err := t.tx.Exec(ctx, `INSERT INTO delivery.integration_decisions
  (tenant_id,project_id,requirement_id,requirement_version,version,actor_id,action,authority,decision_ids,request_id,key_digest,request_digest,document,evidence,provenance)
   VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)`,
		t.auth.TenantID, t.auth.Resource.ID, d.ID, d.RequirementVersion, d.Version, t.auth.Subject.ID, d.Action, mainline.IntegrationPermission(d.Action), rec.Decisions, t.auth.RequestID, rec.KeyDigest, rec.RequestDigest, d, rec.Evidence, proof)
	return err
}

// Group only current heads, including members beyond the first requirement page.
// The keyset filter is on the release name, never on historical membership.
func (t mainlineTx) ReleaseSchedules(ctx context.Context, after string, limit int) ([]domain.ReleaseSchedule, error) {
	if err := t.requireProject(ctx); err != nil {
		return nil, err
	}
	rows, err := t.tx.Query(ctx, `SELECT (r.document->>'release') COLLATE "C" AS label,
  min((r.document->>'plannedAt')::timestamptz), max((r.document->>'plannedAt')::timestamptz),
  count(*), count(*) FILTER (WHERE r.document->>'state'='REVIEWED'),
  count(*) FILTER (WHERE r.document->>'state'='ACCEPTED')`+currentRequirements+
		` AND (r.document->>'release') COLLATE "C">$4 GROUP BY label ORDER BY label LIMIT $5`, t.auth.TenantID, t.auth.Resource.ID, "", after, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var items []domain.ReleaseSchedule
	for rows.Next() {
		var s domain.ReleaseSchedule
		if err := rows.Scan(&s.Release, &s.First, &s.Last, &s.Total, &s.Reviewed, &s.Accepted); err != nil {
			return nil, err
		}
		s.First, s.Last = s.First.UTC(), s.Last.UTC()
		items = append(items, s)
	}
	return items, rows.Err()
}

func (t mainlineTx) ScheduledMembers(ctx context.Context, release string, limit int) ([]mainline.RequirementRecord, error) {
	rows, err := t.tx.Query(ctx, `SELECT r.requirement_id,r.version,r.document,r.acceptance`+currentRequirements+
		` AND r.document->>'release'=$4 ORDER BY r.requirement_id LIMIT $5`, t.auth.TenantID, t.auth.Resource.ID, "", release, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var items []mainline.RequirementRecord
	for rows.Next() {
		var id string
		var v uint64
		var raw, receipts []byte
		if err := rows.Scan(&id, &v, &raw, &receipts); err != nil {
			return nil, err
		}
		r, err := t.decodeRequirement(mainline.RequirementRecord{}, raw, receipts, id, v)
		if err != nil {
			return nil, err
		}
		items = append(items, r)
	}
	return items, rows.Err()
}
