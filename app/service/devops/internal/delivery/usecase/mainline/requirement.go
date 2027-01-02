package mainline

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
	iam "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
)

// Keep authorization and idempotency receipts off the wire. Acceptance
// records the exact immutable history version rather than a mutable tag.
type RequirementRecord struct {
	Item          domain.Requirement
	OwnerDecision string
	Decisions     []string
	KeyDigest     string
	RequestDigest string
	Acceptance    []domain.DeploymentReceipt
}
type RequirementView struct {
	domain.Requirement
	DeliveryCheck *domain.RequirementDelivery `json:"deliveryCheck,omitempty"`
	Actors        []port.ProjectActor         `json:"actors,omitempty"`
}

type RequirementFilter struct {
	Pipeline, Run  devops.ResourceID
	After, Release string
}
type RequirementPage struct {
	Scope   devops.ResourceScope        `json:"scope"`
	Project devops.ResourceID           `json:"projectId"`
	Items   []domain.RequirementSummary `json:"items"`
	Next    string                      `json:"nextAfter,omitempty"`
}

func (q RequirementFilter) cursor(a port.Authorization, id string) string {
	v := strings.Join([]string{"requirements-v1", string(a.TenantID), a.Subject.ID, a.Resource.ID, string(q.Pipeline), string(q.Run), id}, "\x00")
	if q.Release != "" {
		v += "\x00" + q.Release
	}
	return id + "." + strings.TrimPrefix(domain.ContentDigest([]byte(v)), "sha256:")
}

func requirementAccess(a port.Authorization, project devops.ResourceID, authorize ProjectAuthorization) (port.Authorization, error) {
	if authorize == nil || a.Subject.Kind != devops.SubjectUser || port.ValidateAuthorizationForRequest(a, iam.ActionDevOpsProjectRead, iam.ResourceDevOpsProject, project) != nil {
		return port.Authorization{}, domain.ErrPublicationDenied
	}
	return authorize.require(a, iam.ActionDevOpsRequirementRead, iam.ResourceDevOpsProject, project)
}

func (authorize ProjectAuthorization) require(a port.Authorization, action iam.Action, kind iam.ResourceKind, id devops.ResourceID) (port.Authorization, error) {
	d, ok, err := authorize.inspect(a, action, kind, id)
	if err != nil {
		return port.Authorization{}, err
	}
	if !ok || !sameReader(a, d) {
		return port.Authorization{}, domain.ErrPublicationDenied
	}
	if d.DecisionID == a.DecisionID {
		return port.Authorization{}, port.ErrAuthorizationUnavailable
	}
	return d, nil
}

func (l Ledger) Requirements(ctx context.Context, project devops.ResourceID, a port.Authorization, q RequirementFilter, authorize ProjectAuthorization) (RequirementPage, error) {
	if _, err := requirementAccess(a, project, authorize); err != nil {
		return RequirementPage{}, err
	}
	if q.Release != "" && !domain.ValidRequirementRelease(q.Release) {
		return RequirementPage{}, domain.ErrInvalidRequirement
	}
	var after string
	if q.After != "" {
		after, _, _ = strings.Cut(q.After, ".")
		if !domain.ValidRequirementID(after) || q.After != q.cursor(a, after) {
			return RequirementPage{}, domain.ErrInvalidRequirement
		}
	}
	if q.Run != "" || q.Pipeline != "" {
		if devops.ValidateID("pipelineId", string(q.Pipeline)) != nil || devops.ValidatePipelineRunID("runId", q.Run) != nil {
			return RequirementPage{}, domain.ErrInvalidRequirement
		}
		if _, err := authorize.require(a, iam.ActionDevOpsPipelineRead, iam.ResourcePipeline, q.Pipeline); err != nil {
			return RequirementPage{}, err
		}
		if _, err := authorize.require(a, iam.ActionDevOpsRunRead, iam.ResourcePipelineRun, q.Run); err != nil {
			return RequirementPage{}, err
		}
	}
	page := RequirementPage{Scope: devops.ResourceScope{TenantID: a.TenantID}, Project: project}
	const limit = 20
	err := l.Store.WithinMainline(ctx, a, func(tx Transaction, _ time.Time) error {
		if q.Run != "" {
			if err := checkRequirementLink(ctx, tx, domain.RequirementChange{Pipeline: q.Pipeline, Run: q.Run}); err != nil {
				return err
			}
		}
		rows, err := tx.Requirements(ctx, after, q, limit+1)
		if err != nil {
			return err
		}
		if len(rows) > limit {
			page.Next = q.cursor(a, rows[limit-1].ID)
			rows = rows[:limit]
		}
		page.Items = append([]domain.RequirementSummary{}, rows...)
		return nil
	})
	if err != nil {
		return RequirementPage{}, err
	}
	return page, nil
}

func distinctDecisions(decisions []string) error {
	seen := make(map[string]bool, len(decisions))
	for _, decision := range decisions {
		if seen[decision] {
			return port.ErrAuthorizationUnavailable
		}
		seen[decision] = true
	}
	return nil
}

func RequirementPermission(action string) iam.Action {
	switch action {
	case "SAVE", "DEFER":
		return iam.ActionDevOpsRequirementEdit
	case "APPROVE", "RETURN":
		return iam.ActionDevOpsRequirementReview
	case "ACCEPT", "REPORT_DEFECT":
		return iam.ActionDevOpsRequirementAccept
	}
	return ""
}

func checkRequirementLink(ctx context.Context, tx Transaction, link domain.RequirementChange) error {
	rows, err := tx.ChangeRows(ctx, ChangeFilter{Pipeline: link.Pipeline}, link.Run, ProjectChange{}, 1)
	if err != nil {
		return err
	}
	if len(rows) != 1 || rows[0].PipelineID != link.Pipeline || rows[0].RunID != link.Run {
		return domain.ErrPublicationDenied
	}
	if link.InputDigest != "" && rows[0].InputDigest != link.InputDigest {
		return domain.ErrRequirementConflict
	}
	return nil
}

// The same signed history check drives the preview and the serializable write.
// A mismatch is visible only on the selected link, never as another run's identity.
func checkDeployments(ctx context.Context, tx Transaction, r domain.Requirement, reads map[devops.ResourceID]port.Authorization) (*domain.RequirementDelivery, error) {
	return checkDeliverySnapshot(ctx, tx, r, reads, make(map[domain.RequirementChange]domain.CheckedChange))
}

func checkDeliverySnapshot(ctx context.Context, tx Transaction, r domain.Requirement, reads map[devops.ResourceID]port.Authorization, cache map[domain.RequirementChange]domain.CheckedChange) (*domain.RequirementDelivery, error) {
	items := make([]domain.CheckedChange, 0, len(r.Changes))
	for _, link := range r.Changes {
		if row, ok := cache[link]; ok {
			items = append(items, row)
			continue
		}
		src, err := tx.ReleaseSource(ctx, r.Project, reads[link.Pipeline], "")
		if err != nil {
			return nil, err
		}
		t := src.Timeline
		if t.ProjectID != r.Project || t.PipelineID != link.Pipeline {
			return nil, domain.ErrPublicationDenied
		}
		var current *domain.Delivery
		verified := false
		if len(t.Deliveries) > 0 {
			current = &t.Deliveries[0]
			if current.Candidate.RunID == link.Run && current.Candidate.Input == link.InputDigest && current.Phase == domain.Deployed && t.Rollback == nil && t.Enrollment != nil {
				_, err = verifyRelease(ctx, r.Scope.TenantID, []ReleaseSource{src})
				if err != nil && !errors.Is(err, errEvidence) {
					return nil, err
				}
				verified = err == nil
			}
		}
		cache[link] = link.CheckDeployment(current, t.Rollback != nil, verified)
		items = append(items, cache[link])
	}
	return r.CheckDelivery(items)
}

// Never read today's environment when displaying or retrying an acceptance.
func (rec RequirementRecord) acceptedDelivery() (*domain.RequirementDelivery, error) {
	if len(rec.Acceptance) != len(rec.Item.Changes) {
		return nil, domain.ErrRequirementConflict
	}
	items := make([]domain.CheckedChange, len(rec.Acceptance))
	for i, link := range rec.Item.Changes {
		items[i] = domain.CheckedChange{RequirementChange: link, Status: "DEPLOYED", Receipt: &rec.Acceptance[i]}
	}
	return rec.Item.CheckDelivery(items)
}

// Read the requested revision and collect independent IAM decisions before
// the serializable write. Re-read the version and retry receipt under that
// transaction so a concurrent edit cannot change the authorized references.
func (l Ledger) Requirement(ctx context.Context, credential string, project devops.ResourceID, id string, version uint64, a port.Authorization, c *domain.RequirementCommand, key string, authorize ProjectAuthorization) (RequirementView, error) {
	var empty RequirementView
	if !domain.ValidRequirementID(id) || version > devops.MaximumContractInteger {
		return empty, domain.ErrInvalidRequirement
	}
	plan, err := requirementAccess(a, project, authorize)
	if err != nil {
		return empty, err
	}
	decisions := []string{a.DecisionID, plan.DecisionID}
	var hash, request string
	if c != nil {
		if key == "" || version != 0 || c.Validate() != nil {
			return empty, domain.ErrInvalidRequirement
		}
		if l.SalesClosed {
			return empty, domain.ErrPublicationDenied
		}
		d, err := authorize.require(a, RequirementPermission(c.Action), iam.ResourceDevOpsProject, project)
		if err != nil {
			return empty, err
		}
		decisions = append(decisions, d.DecisionID)
		data, err := json.Marshal(c)
		if err != nil {
			return empty, domain.ErrInvalidRequirement
		}
		hash, request = domain.ContentDigest([]byte(key)), domain.ContentDigest(data)
	}
	var prior RequirementRecord
	err = l.Store.WithinMainline(ctx, a, func(tx Transaction, _ time.Time) error {
		var e error
		prior, e = tx.Requirement(ctx, id, version, hash)
		return e
	})
	if err != nil {
		return empty, err
	}
	r := prior.Item
	if r.Scope.TenantID != a.TenantID || r.Project != project || r.ID != id {
		return empty, domain.ErrPublicationDenied
	}
	if c == nil && r.Version == 0 {
		return empty, domain.ErrRequirementMissing
	}
	if prior.KeyDigest != "" && (prior.KeyDigest != hash || prior.RequestDigest != request) {
		return empty, ErrStale
	}

	links := append([]domain.RequirementChange{}, r.Changes...)
	if c != nil && prior.KeyDigest == "" {
		links = append(links, c.Changes...)
	}
	reads := map[devops.ResourceID]port.Authorization{}
	runs := map[devops.ResourceID]bool{}
	for _, link := range links {
		if _, ok := reads[link.Pipeline]; !ok {
			d, err := authorize.require(a, iam.ActionDevOpsPipelineRead, iam.ResourcePipeline, link.Pipeline)
			if err != nil {
				return empty, err
			}
			decisions = append(decisions, d.DecisionID)
			reads[link.Pipeline] = d
		}
		if !runs[link.Run] {
			d, err := authorize.require(a, iam.ActionDevOpsRunRead, iam.ResourcePipelineRun, link.Run)
			if err != nil {
				return empty, err
			}
			decisions = append(decisions, d.DecisionID)
			runs[link.Run] = true
		}
	}
	// Each permitted resource/action must be traceable to its own IAM
	// decision even when the same user holds all required permissions.
	if err := distinctDecisions(decisions); err != nil {
		return empty, err
	}
	// Replay of a committed command is independent of today's Jira state.
	if c != nil && prior.KeyDigest == "" && c.Jira != (domain.TicketRevision{}) {
		if l.Jira == nil {
			return empty, domain.ErrJiraDenied
		}
		issue, _, err := l.Jira.Issue(ctx, port.JiraPrincipal{Tenant: a.TenantID, Project: project, Member: a.Subject.ID}, c.Jira.Key, false)
		if err != nil {
			return empty, err
		}
		if !issue.Valid() || issue.Revision != c.Jira || c.Title != issue.Summary || issue.Description != "" && c.Design != issue.Description {
			return empty, domain.ErrJiraChanged
		}
	}
	var result RequirementRecord
	var delivery *domain.RequirementDelivery
	err = l.Store.WithinMainline(ctx, a, func(tx Transaction, now time.Time) error {
		current, e := tx.Requirement(ctx, id, version, hash)
		if e != nil {
			return e
		}
		if current.Item.Version != r.Version || current.KeyDigest != prior.KeyDigest || current.RequestDigest != prior.RequestDigest {
			return ErrStale
		}
		verified := map[domain.RequirementChange]bool{}
		for _, link := range links {
			if verified[link] {
				continue
			}
			if err := checkRequirementLink(ctx, tx, link); err != nil {
				return err
			}
			verified[link] = true
		}
		// Resolve the entire project, not the caller's personal task page. The
		// accepting write and the signed deployment check share this snapshot.
		assess := func(row *domain.Requirement) error {
			if row.State == "ACCEPTED" || row.State == "DEFERRED" || row.State == "RETURNED" {
				return nil
			}
			heads := []domain.Requirement{*row}
			if err := tx.AssessRequirementTasks(ctx, project, heads); err != nil {
				return err
			}
			row.TaskGate = heads[0].TaskGate
			return nil
		}
		view := func() error {
			if err := assess(&result.Item); err != nil {
				return err
			}
			if result.Item.State == "REVIEWED" && len(result.Item.Changes) > 0 {
				delivery, e = checkDeployments(ctx, tx, result.Item, reads)
				return e
			}
			return nil
		}
		if c == nil || prior.KeyDigest != "" {
			result = current
			if c == nil && version == 0 {
				return view()
			}
			return nil
		}
		if c.Action == "ACCEPT" {
			if err := assess(&current.Item); err != nil {
				return err
			}
		}
		next, e := current.Item.Apply(a.Subject, *c, now)
		if e != nil {
			return e
		}
		result = RequirementRecord{Item: next, KeyDigest: hash, RequestDigest: request, OwnerDecision: current.OwnerDecision, Decisions: decisions}
		if c.Action == "SAVE" {
			result.OwnerDecision = a.DecisionID
		}
		if c.Action == "ACCEPT" {
			check, err := checkDeployments(ctx, tx, current.Item, reads)
			if err != nil {
				return err
			}
			result.Acceptance, e = check.Confirm(c.DeliveryDigest)
			if e != nil {
				return e
			}
		}
		if err := tx.SaveRequirement(ctx, result); err != nil {
			return err
		}
		return view()
	})
	if err != nil {
		return empty, err
	}
	if result.Item.State == "ACCEPTED" {
		delivery, err = result.acceptedDelivery()
		if err != nil {
			return empty, err
		}
	}
	out := RequirementView{Requirement: result.Item, DeliveryCheck: delivery}
	if l.Actors != nil && len(result.Decisions) > 0 {
		ctx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
		defer cancel()
		evidence := map[string]string{out.Owner: result.OwnerDecision, out.Actor: result.Decisions[0]}
		out.Actors = a.ProjectActorNames(ctx, l.Actors, credential, evidence, out.Owner, out.Actor)
	}
	return out, nil
}
