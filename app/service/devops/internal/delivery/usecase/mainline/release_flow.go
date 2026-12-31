package mainline

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
	iam "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
)

// ReleaseSource is a bounded snapshot. No worker shares a database connection.
type ReleaseSource struct {
	Repository, SourceID string
	Timeline             Timeline
	Evidence             []RunEvidence
}

type ReleaseCandidate struct {
	Pipeline        devops.ResourceID `json:"pipelineId"`
	Repository      string            `json:"repository"`
	Run             devops.ResourceID `json:"runId,omitempty"`
	Commit          string            `json:"mergeCommit,omitempty"`
	Manifest        string            `json:"manifestDigest,omitempty"`
	Attempt         uint64            `json:"attempt,omitempty"`
	Phase           string            `json:"phase"`
	Application     devops.ResourceID `json:"applicationId,omitempty"`
	Deployment      devops.ResourceID `json:"deploymentId,omitempty"`
	Generation      uint64            `json:"generation,omitempty"`
	Component       string            `json:"component,omitempty"`
	ResourceVersion uint64            `json:"resourceVersion,omitempty"`
	Handoff         *domain.Handoff   `json:"handoff,omitempty"`
}

type ReleaseActor struct {
	ID       string `json:"id"`
	Username string `json:"username"`
}

type ReleaseView struct {
	InventoryCheck *domain.ReleaseInventoryCheck `json:"inventoryCheck,omitempty"`
	PlanChecks     []domain.ReleasePlanCheck     `json:"planChecks,omitempty"`
	Template       *domain.ReleaseTemplateOrigin `json:"template,omitempty"`

	PlanPolicy  *domain.PlanPolicy   `json:"planPolicy,omitempty"`
	Plan        *domain.ReleasePlan  `json:"plan,omitempty"`
	PlanStatus  string               `json:"planStatus,omitempty"`
	Actors      []ReleaseActor       `json:"actors,omitempty"`
	Project     devops.ResourceID    `json:"projectId"`
	Version     uint64               `json:"version"`
	State       string               `json:"state"`
	Graph       *domain.ReleaseGraph `json:"graph,omitempty"`
	Author      string               `json:"author,omitempty"`
	ActivatedBy string               `json:"activatedBy,omitempty"`
	StartedBy   string               `json:"startedBy,omitempty"`
	ApprovedBy  string               `json:"approvedBy,omitempty"`
	Reason      string               `json:"reason,omitempty"`
	Digest      string               `json:"digest,omitempty"`
	Expires     time.Time            `json:"expiresAt,omitzero"`
	Candidates  []ReleaseCandidate   `json:"candidates"`
	Steps       []domain.ReleaseStep `json:"steps"`
}

func releaseView(f domain.ReleaseFlow, current []domain.ReleaseMember, sources []ReleaseSource, now time.Time) ReleaseView {
	state := f.Current(now, current)
	v := ReleaseView{PlanPolicy: f.PlanPolicy, Plan: f.Plan, PlanStatus: f.PlanStatus(state, now), Project: f.Project, Version: f.Version, State: state, Graph: f.Graph, Author: f.Author, ActivatedBy: f.ActivatedBy, StartedBy: f.StartedBy, ApprovedBy: f.ApprovedBy, Reason: f.Reason, Digest: f.Digest, Expires: f.Expires, Steps: f.Steps(state), Candidates: []ReleaseCandidate{}}
	v.Template = f.Template
	v.PlanChecks = f.PlanChecks
	v.InventoryCheck = f.InventoryCheck()
	members := current
	if f.Digest != "" {
		members = f.Members
	}
	for i, m := range members {
		item := ReleaseCandidate{
			Pipeline: m.Pipeline, Repository: m.Repository, Run: m.Run, Commit: m.Commit, Manifest: m.Manifest,
			Attempt: m.Attempt, Phase: m.Phase, Application: m.Target.Application, Deployment: m.Target.Deployment,
			Generation: m.Target.Generation, Component: m.Target.Component, ResourceVersion: m.Target.Version,
		}
		// Only phase may advance after the batch is frozen. Receipts must belong
		// to the same source, artifact, revision, attempt and initial target.
		if i < len(current) && i < len(sources) {
			m.Phase = current[i].Phase
			if m == current[i] {
				item.Phase = m.Phase
				if deliveries := sources[i].Timeline.Deliveries; len(deliveries) > 0 {
					if h := deliveries[0].Handoff; h != (domain.Handoff{}) {
						item.Handoff = &h
					}
				}
			}
		}
		v.Candidates = append(v.Candidates, item)
	}
	return v
}

// One serializable read supplies all candidates. Verify the signed histories
// in parallel and join before recording any decision, even for a STOP branch.
func verifyRelease(ctx context.Context, tenant devops.TenantID, sources []ReleaseSource) ([]domain.ReleaseMember, error) {
	members := make([]domain.ReleaseMember, len(sources))
	failures := make([]error, len(sources))
	var wave sync.WaitGroup
	for i, src := range sources {
		wave.Go(func() {
			t := src.Timeline
			m := domain.ReleaseMember{Pipeline: t.PipelineID, Revision: t.Revision, SourceID: src.SourceID, Repository: src.Repository, Phase: "NONE"}
			if t.Enrollment != nil {
				m.Target = t.Enrollment.Target
			}
			if len(t.Deliveries) > 0 {
				d := t.Deliveries[0]
				m.Run, m.Commit, m.Phase, m.Attempt = d.Candidate.RunID, d.Candidate.Commit, string(d.Phase), d.Attempt
				if d.Artifact != nil {
					m.Manifest, m.ArtifactID = d.Artifact.ManifestDigest, string(d.Artifact.ID)
				}
				m.Target = releaseTarget(m.Target, t.Deliveries[1:])
				if h := d.Handoff; h != (domain.Handoff{}) && (d.Phase == domain.Deployed || d.Phase == domain.DeployFailed || d.Phase == domain.Deploying) {
					m.Target.Generation, m.Target.Version = h.SourceGeneration, h.Expected
				}
				t.Deliveries = t.Deliveries[:1]
			}
			t.Checks = nil
			_, failures[i] = t.project(ctx, tenant, src.Evidence)
			members[i] = m
		})
	}
	wave.Wait()
	for _, err := range failures {
		if err != nil {
			return nil, err
		}
	}
	return members, ctx.Err()
}

func releaseTarget(target domain.DeliveryTarget, prior []domain.Delivery) domain.DeliveryTarget {
	for _, other := range prior {
		if (other.Phase == domain.Deployed || other.Phase == domain.RolledBack) && other.Handoff.Generation > target.Generation {
			target.Generation, target.Version = other.Handoff.Generation, other.Handoff.Observed
		}
	}
	return target
}

// The caller supplies fresh IAM decisions outside of the database transaction.
// A concurrent graph edit invalidates the entire authorization set.
type ProjectAuthorization func(iam.Action, iam.ResourceKind, devops.ResourceID) (port.Authorization, error)

type ReleasePermission struct {
	Action  iam.Action `json:"action"`
	Granted bool       `json:"granted"`
}

type ReleasePermissionPreview struct {
	Project        devops.ResourceID   `json:"projectId"`
	Version        uint64              `json:"version"`
	Mode           string              `json:"mode"`
	PipelineCount  int                 `json:"pipelineCount"`
	CurrentAction  iam.Action          `json:"currentAction"`
	CurrentGranted bool                `json:"currentGranted"`
	Permissions    []ReleasePermission `json:"permissions"`
}

func releaseSources(ctx context.Context, tx Transaction, project devops.ResourceID, f domain.ReleaseFlow, graph *domain.ReleaseGraph, reads map[devops.ResourceID]port.Authorization) ([]ReleaseSource, error) {
	var sources []ReleaseSource
	if graph != nil {
		for _, id := range graph.Pipelines() {
			var released devops.ResourceID
			if f.State == "RELEASING" {
				for _, m := range f.Members {
					if m.Pipeline == id {
						released = m.Run
						break
					}
				}
			}
			source, err := tx.ReleaseSource(ctx, project, reads[id], released)
			if err != nil {
				return nil, err
			}
			if source.Timeline.PipelineID != id || source.Timeline.ProjectID != project {
				return nil, domain.ErrPublicationDenied
			}
			sources = append(sources, source)
		}
	}
	return sources, nil
}

// Enrich candidates only after the entire delivery history has verified.
// Graphs without these checks retain their original batch digest.
func verifyBatch(ctx context.Context, tenant devops.TenantID, sources []ReleaseSource, graph *domain.ReleaseGraph, planned bool) ([]domain.ReleaseMember, error) {
	members, err := verifyRelease(ctx, tenant, sources)
	if err != nil {
		return nil, err
	}
	inventory := graph.InventoryNode().ID != ""
	for i, src := range sources {
		if len(src.Timeline.Deliveries) == 0 {
			continue
		}
		m := &members[i]
		if planned {
			m.Input = src.Timeline.Deliveries[0].Candidate.Input
		}
		if !inventory || m.ArtifactID == "" {
			continue
		}
		if len(src.Evidence) != 1 || src.Evidence[0].Run.ID != m.Run {
			return nil, errEvidence
		}
		// project() verified one matching run, including every signed transition.
		// Hosting steps may follow publication, so the last receipt need not
		// carry the inventory.
		for _, r := range src.Evidence[0].Records {
			if r.Receipt.Change.Phase != domain.Published {
				continue
			}
			signature, err := hex.DecodeString(r.Receipt.Signature)
			if err != nil || m.SignatureDigest != "" {
				return nil, errEvidence
			}
			m.SignatureDigest = domain.ContentDigest(signature)
			if v := r.Receipt.Change.Inventory; v != nil {
				m.InventoryPresent = true
				for _, mod := range v.Modules {
					if mod.Local {
						m.LocalReplacements++
					}
				}
			}
		}
		if m.SignatureDigest == "" {
			return nil, errEvidence
		}
	}
	return members, nil
}

// Read all heads in the same serializable snapshot as the batch. Comparing
// just the pinned IDs would miss additions to the release after approval.
func currentRelease(ctx context.Context, tx Transaction, tenant devops.TenantID, project devops.ResourceID, key string) (domain.ReleaseFlow, string, error) {
	flow, prior, err := tx.ReleaseFlow(ctx, project, key)
	if err != nil || flow.Plan == nil {
		return flow, prior, err
	}
	heads, err := tx.ReleaseRequirements(ctx, project, flow.Plan.Release)
	if err != nil {
		return domain.ReleaseFlow{}, "", err
	}
	flow.PlanVerified = flow.TaskDigest == domain.PlanTaskDigest(heads) && flow.Plan.Current(tenant, project, heads, flow.PlanChecks...)
	return flow, prior, nil
}

func authorizePlan(a port.Authorization, f domain.ReleaseFlow, start *domain.ReleaseCommand, authorize ProjectAuthorization) ([]string, error) {
	if f.Plan == nil && (start == nil || start.Plan == nil) {
		return nil, nil
	}
	read, err := requirementAccess(a, f.Project, authorize)
	if err != nil {
		return nil, err
	}
	decisions := []string{read.DecisionID}
	runs := make([]devops.ResourceID, 0, len(f.Members))
	if f.Plan != nil {
		for _, m := range f.Members {
			runs = append(runs, m.Run)
		}
	} else {
		for _, in := range start.Inputs {
			runs = append(runs, in.Run)
		}
	}
	for _, run := range runs {
		d, err := authorize.require(a, iam.ActionDevOpsRunRead, iam.ResourcePipelineRun, run)
		if err != nil {
			return nil, err
		}
		decisions = append(decisions, d.DecisionID)
	}
	return decisions, nil
}

func (l Ledger) savedRelease(ctx context.Context, project devops.ResourceID, a port.Authorization, key string) (domain.ReleaseFlow, string, error) {
	var flow domain.ReleaseFlow
	var prior string
	err := l.Store.WithinMainline(ctx, a, func(tx Transaction, _ time.Time) error {
		var err error
		flow, prior, err = tx.ReleaseFlow(ctx, project, key)
		return err
	})
	if err == nil && flow.Project != project {
		err = domain.ErrPublicationDenied
	}
	return flow, prior, err
}

func (authorize ProjectAuthorization) inspect(a port.Authorization, action iam.Action, kind iam.ResourceKind, id devops.ResourceID) (port.Authorization, bool, error) {
	decision, err := authorize(action, kind, id)
	if errors.Is(err, port.ErrActionDenied) {
		return port.Authorization{}, false, nil
	}
	if err != nil {
		return port.Authorization{}, false, err
	}
	if decision.TenantID != a.TenantID || decision.Subject != a.Subject || decision.RequestID != a.RequestID ||
		port.ValidateAuthorizationForRequest(decision, action, kind, id) != nil {
		return port.Authorization{}, false, port.ErrAuthorizationUnavailable
	}
	return decision, true, nil
}

func releaseMode(flow domain.ReleaseFlow) string {
	if flow.Enforced {
		return "ENFORCED"
	}
	return "PREVIEW"
}

// ProjectReview is scoped to the one selected project. Only an actionable
// review carries the frozen batch. A read is never a reusable approval.
type ProjectReview struct {
	Project devops.ResourceID `json:"projectId"`
	Version uint64            `json:"version"`
	Mode    string            `json:"mode"`
	Status  string            `json:"status"`
	Flow    *ReleaseView      `json:"flow,omitempty"`
}

func (l Ledger) ProjectReview(ctx context.Context, project devops.ResourceID, a port.Authorization, authorize ProjectAuthorization) (ProjectReview, error) {
	var empty ProjectReview
	if a.Subject.Kind != devops.SubjectUser || port.ValidateAuthorizationForRequest(a, iam.ActionDevOpsProjectRead, iam.ResourceDevOpsProject, project) != nil {
		return empty, domain.ErrPublicationDenied
	}
	before, _, err := l.savedRelease(ctx, project, a, "")
	if err != nil {
		return empty, err
	}
	var ids []devops.ResourceID
	if before.Graph != nil {
		ids = before.Graph.Pipelines()
	}
	reads := make(map[devops.ResourceID]port.Authorization, len(ids))
	for _, id := range ids {
		d, ok, err := authorize.inspect(a, iam.ActionDevOpsPipelineRead, iam.ResourcePipeline, id)
		if err != nil {
			return empty, err
		}
		if !ok {
			return empty, domain.ErrPublicationDenied
		}
		reads[id] = d
	}
	allowed := false
	if before.State == "WAITING_APPROVAL" && !l.SalesClosed && before.IndependentReviewer(a.Subject) {
		if len(ids) == 0 {
			return empty, domain.ErrPublicationDenied
		}
		if before.Enforced {
			_, allowed, err = authorize.inspect(a, iam.ActionDevOpsReleaseReview, iam.ResourceDevOpsProject, project)
			if err != nil {
				return empty, err
			}
		} else {
			allowed = true
			for _, id := range ids {
				_, ok, err := authorize.inspect(a, iam.ActionDevOpsPipelineActivate, iam.ResourcePipeline, id)
				if err != nil {
					return empty, err
				}
				allowed = allowed && ok
			}
		}
	}
	if allowed {
		if _, err := authorizePlan(a, before, nil, authorize); err != nil {
			return empty, err
		}
		_, readable, err := authorize.inspect(a, iam.ActionDevOpsProjectRead, iam.ResourceDevOpsProject, project)
		if err != nil {
			return empty, err
		}
		if !readable {
			return empty, domain.ErrPublicationDenied
		}
	}
	out := ProjectReview{Project: project, Version: before.Version, Mode: releaseMode(before)}
	err = l.Store.WithinMainline(ctx, a, func(tx Transaction, now time.Time) error {
		flow, _, err := currentRelease(ctx, tx, a.TenantID, project, "")
		if err != nil {
			return err
		}
		if flow.Project != project || flow.Version != before.Version || flow.Enforced != before.Enforced {
			return ErrStale
		}
		switch {
		case flow.State == "BLOCKED":
			out.Status = "BLOCKED"
		case flow.State != "WAITING_APPROVAL":
			out.Status = "NONE"
		case !now.Before(flow.Expires):
			out.Status = "EXPIRED"
		case l.SalesClosed:
			out.Status = "CLOSED"
		case !flow.IndependentReviewer(a.Subject):
			out.Status = "SELF"
		case !allowed:
			out.Status = "DENIED"
		default:
			sources, err := releaseSources(ctx, tx, project, flow, flow.Graph, reads)
			if err != nil {
				return err
			}
			members, err := verifyBatch(ctx, a.TenantID, sources, flow.Graph, flow.Plan != nil)
			if err != nil {
				return err
			}
			view := releaseView(flow, members, sources, now)
			if view.State != "WAITING_APPROVAL" || !flow.FrozenBatchMatches(a.TenantID) {
				out.Status = "BLOCKED"
				return nil
			}
			out.Status, out.Flow = "READY", &view
		}
		return nil
	})
	if err != nil {
		return empty, err
	}
	return out, nil
}

// ReleasePermissions compares this viewer's IAM grants on a saved graph. It
// cannot authorize a subsequent command, disclose hidden members, or decide
// separation of duties, artifact eligibility or target-side permission.
func (l Ledger) ReleasePermissions(ctx context.Context, project devops.ResourceID, a port.Authorization, authorize ProjectAuthorization) (ReleasePermissionPreview, error) {
	var empty ReleasePermissionPreview
	if a.Subject.Kind != devops.SubjectUser || port.ValidateAuthorizationForRequest(a, iam.ActionDevOpsProjectRead, iam.ResourceDevOpsProject, project) != nil {
		return empty, domain.ErrPublicationDenied
	}
	flow, _, err := l.savedRelease(ctx, project, a, "")
	if err != nil {
		return empty, err
	}
	var ids []devops.ResourceID
	if flow.Graph != nil {
		ids = flow.Graph.Pipelines()
	}
	// Keep remote decisions outside both short database transactions.
	query := func(action iam.Action, kind iam.ResourceKind, id devops.ResourceID) (bool, error) {
		_, granted, err := authorize.inspect(a, action, kind, id)
		return granted, err
	}
	result := ReleasePermissionPreview{Project: project, Version: flow.Version, Mode: releaseMode(flow), PipelineCount: len(ids),
		CurrentAction: iam.ActionDevOpsPipelineActivate, CurrentGranted: true}
	for _, id := range ids {
		readable, err := query(iam.ActionDevOpsPipelineRead, iam.ResourcePipeline, id)
		if err != nil {
			return empty, err
		}
		if !readable {
			return empty, domain.ErrPublicationDenied
		}
		activate, err := query(result.CurrentAction, iam.ResourcePipeline, id)
		if err != nil {
			return empty, err
		}
		result.CurrentGranted = result.CurrentGranted && activate
	}
	if len(ids) == 0 {
		result.CurrentAction = iam.ActionDevOpsProjectCreate
		result.CurrentGranted, err = query(result.CurrentAction, iam.ResourceDevOpsProject, project)
		if err != nil {
			return empty, err
		}
	}
	for _, action := range []iam.Action{
		iam.ActionDevOpsReleaseEdit, iam.ActionDevOpsReleaseActivate, iam.ActionDevOpsReleaseStart, iam.ActionDevOpsReleaseReview,
		iam.ActionDevOpsReleaseExecute, iam.ActionDevOpsReleaseCancel, iam.ActionDevOpsReleaseReset, iam.ActionDevOpsReleaseRollback,
	} {
		granted, err := query(action, iam.ResourceDevOpsProject, project)
		if err != nil {
			return empty, err
		}
		result.Permissions = append(result.Permissions, ReleasePermission{Action: action, Granted: granted})
	}
	visible, err := query(iam.ActionDevOpsProjectRead, iam.ResourceDevOpsProject, project)
	if err != nil {
		return empty, err
	}
	if !visible {
		return empty, domain.ErrPublicationDenied
	}
	current, _, err := l.savedRelease(ctx, project, a, "")
	if err != nil {
		return empty, err
	}
	if current.Version != flow.Version || current.Enforced != flow.Enforced {
		return empty, ErrStale
	}
	return result, nil
}

// ReleasePermissionFor maps business commands, never client-supplied IAM actions.
func ReleasePermissionFor(command string) iam.Action {
	switch command {
	case "SAVE":
		return iam.ActionDevOpsReleaseEdit
	case "ACTIVATE", "DEACTIVATE", "REPIN":
		return iam.ActionDevOpsReleaseActivate
	case "START":
		return iam.ActionDevOpsReleaseStart
	case "APPROVE", "REJECT":
		return iam.ActionDevOpsReleaseReview
	case "RELEASE":
		return iam.ActionDevOpsReleaseExecute
	case "CANCEL":
		return iam.ActionDevOpsReleaseCancel
	case "RESET":
		return iam.ActionDevOpsReleaseReset
	}
	return ""
}

type EnforceReleasePermissions struct {
	Action   string            `json:"action"`
	Expected *uint64           `json:"expectedVersion"`
	Confirm  devops.ResourceID `json:"confirmProjectId"`
}

type ReleaseEnforcement struct {
	Project devops.ResourceID `json:"projectId"`
	Version uint64            `json:"version"`
	Mode    string            `json:"mode"`
}

func (l Ledger) EnforcePermissions(ctx context.Context, project devops.ResourceID, a port.Authorization, cmd EnforceReleasePermissions, key string, authorize ProjectAuthorization) (ReleaseEnforcement, error) {
	if cmd.Action != "ENFORCE" || cmd.Expected == nil || *cmd.Expected > devops.MaximumContractInteger || cmd.Confirm != project || key == "" {
		return ReleaseEnforcement{}, domain.ErrInvalidFlow
	}
	if l.SalesClosed || a.Subject.Kind != devops.SubjectUser {
		return ReleaseEnforcement{}, domain.ErrPublicationDenied
	}
	v, err := l.release(ctx, "", project, a, nil, cmd.Expected, key, authorize)
	if err != nil {
		return ReleaseEnforcement{}, err
	}
	return ReleaseEnforcement{Project: v.Project, Version: v.Version, Mode: "ENFORCED"}, nil
}

func (l Ledger) Release(ctx context.Context, credential string, project devops.ResourceID, a port.Authorization, cmd *domain.ReleaseCommand, key string, authorize ProjectAuthorization) (ReleaseView, error) {
	return l.release(ctx, credential, project, a, cmd, nil, key, authorize)
}

func (l Ledger) release(ctx context.Context, credential string, project devops.ResourceID, a port.Authorization, cmd *domain.ReleaseCommand, cutover *uint64, key string, authorize ProjectAuthorization) (ReleaseView, error) {
	var out ReleaseView
	if port.ValidateAuthorizationForRequest(a, iam.ActionDevOpsProjectRead, iam.ResourceDevOpsProject, project) != nil {
		return out, domain.ErrPublicationDenied
	}
	var requestDigest, keyDigest string
	if cmd != nil {
		if cmd.Validate() != nil || key == "" {
			return out, domain.ErrInvalidFlow
		}
		if a.Subject.Kind != devops.SubjectUser || l.SalesClosed && cmd.Action != "CANCEL" && cmd.Action != "RESET" && cmd.Action != "DEACTIVATE" {
			return out, domain.ErrPublicationDenied
		}
		raw, _ := json.Marshal(cmd)
		requestDigest, keyDigest = domain.ContentDigest(raw), domain.ContentDigest([]byte(key))
	}
	before, retry, err := l.savedRelease(ctx, project, a, keyDigest)
	if err != nil {
		return out, err
	}
	var ids []devops.ResourceID
	if before.Graph != nil {
		ids = before.Graph.Pipelines()
	}
	if cmd != nil && cmd.Graph != nil {
		ids = append(ids, cmd.Graph.Pipelines()...)
		slices.Sort(ids)
		ids = slices.Compact(ids)
	}
	reads := map[devops.ResourceID]port.Authorization{}
	decisions := []string{a.DecisionID}
	authorizeOne := func(action iam.Action, kind iam.ResourceKind, id devops.ResourceID) error {
		d, err := authorize(action, kind, id)
		if err != nil {
			return err
		}
		if a.TenantID != d.TenantID || a.Subject != d.Subject || a.RequestID != d.RequestID || port.ValidateAuthorizationForRequest(d, action, kind, id) != nil {
			return domain.ErrPublicationDenied
		}
		if action == iam.ActionDevOpsPipelineRead {
			reads[id] = d
		}
		decisions = append(decisions, d.DecisionID)
		return nil
	}
	// The first two references always identify the viewer and the exact
	// project action in enforced mode. Pipeline membership still requires
	// independent read permission on the old and proposed graphs.
	legacy := cutover != nil || cmd != nil && !before.Enforced
	repin := cmd != nil && cmd.Action == "REPIN"
	if cutover != nil || cmd != nil && before.Enforced || repin {
		action := iam.ActionDevOpsReleaseActivate
		if cmd != nil {
			action = ReleasePermissionFor(cmd.Action)
		}
		if action == "" {
			return out, domain.ErrPublicationDenied
		}
		if err := authorizeOne(action, iam.ResourceDevOpsProject, project); err != nil {
			return out, err
		}
		if decisions[1] == a.DecisionID {
			return out, domain.ErrPublicationDenied
		}
	}
	// Replacing an active predicate is both editing and activating, even
	// before permission cutover. Keep the legacy per-pipeline checks too.
	if repin {
		if err := authorizeOne(iam.ActionDevOpsReleaseEdit, iam.ResourceDevOpsProject, project); err != nil {
			return out, err
		}
		if decisions[2] == decisions[1] || decisions[2] == a.DecisionID {
			return out, domain.ErrPublicationDenied
		}
	}
	if len(ids) == 0 && legacy {
		if err := authorizeOne(iam.ActionDevOpsProjectCreate, iam.ResourceDevOpsProject, project); err != nil {
			return out, err
		}
	}
	for _, id := range ids {
		if err := authorizeOne(iam.ActionDevOpsPipelineRead, iam.ResourcePipeline, id); err != nil {
			return out, err
		}
		if legacy {
			if err := authorizeOne(iam.ActionDevOpsPipelineActivate, iam.ResourcePipeline, id); err != nil {
				return out, err
			}
		}
	}
	if cutover == nil {
		proof, err := authorizePlan(a, before, cmd, authorize)
		if err != nil {
			return out, err
		}
		decisions = append(decisions, proof...)
	}
	// Recheck the immutable APPROVE receipt using today's effective IAM
	// policy. Neither the browser nor the execute user chooses a reviewer.
	if cmd != nil && cmd.Action == "RELEASE" && before.Enforced && retry == "" && before.State == "APPROVED" {
		if *cmd.Expected != before.Version || cmd.Digest != before.Digest {
			return out, ErrStale
		}
		if before.ReviewDecision == "" || before.ApprovedBy == "" || l.Reviews == nil || credential == "" {
			return out, domain.ErrPublicationDenied
		}
		q := iam.VerifyProjectReviewRequest{ProjectID: string(project), ViewerDecisionID: a.DecisionID, ExecuteDecisionID: decisions[1], ReviewDecisionID: before.ReviewDecision}
		proof, err := l.Reviews.VerifyProjectReview(ctx, credential, q)
		if err != nil {
			return out, err
		}
		if !iam.MatchesProjectReview(q, string(a.TenantID), before.ApprovedBy, proof) {
			return out, domain.ErrPublicationDenied
		}
		decisions = append(decisions, before.ReviewDecision)
	}
	err = l.Store.WithinMainline(ctx, a, func(tx Transaction, now time.Time) error {
		f, prior, err := currentRelease(ctx, tx, a.TenantID, project, keyDigest)
		if err != nil {
			return err
		}
		if f.Project != project || f.Enforced != before.Enforced || f.Version != before.Version || prior != retry || prior != "" && prior != requestDigest {
			return ErrStale
		}
		if cutover != nil {
			if f.Version != *cutover || (f.State != "EMPTY" && f.State != "DRAFT") {
				return ErrStale
			}
			out.Project, out.Version = project, f.Version
			return tx.EnforceRelease(ctx, project, f.Version, domain.ContentDigest([]byte(key)), decisions)
		}
		graph := f.Graph
		if prior == "" && cmd != nil && cmd.Graph != nil {
			graph = cmd.Graph
		}
		sources, err := releaseSources(ctx, tx, project, f, graph, reads)
		if err != nil {
			return err
		}
		plannedStart := cmd != nil && prior == "" && cmd.Plan != nil
		members, err := verifyBatch(ctx, a.TenantID, sources, graph, f.Plan != nil || plannedStart)
		if err != nil {
			return err
		}
		if cmd != nil && prior == "" && (repin || cmd.Action == "RESET" || cmd.Action == "DEACTIVATE" || cmd.Action == "ACTIVATE" || cmd.Action == "START") {
			for _, src := range sources {
				for _, d := range src.Timeline.Deliveries {
					if d.Phase == domain.Deploying || d.Phase == domain.RollingBack {
						return ErrStale
					}
				}
			}
		}
		if cmd != nil && prior == "" {
			var heads []domain.Requirement
			if plannedStart {
				policy, e := tx.PlanPolicy(ctx, project, nil, "")
				if e != nil {
					return e
				}
				f.PlanPolicy = &policy.Revision.PlanPolicy
				heads, err = tx.ReleaseRequirements(ctx, project, cmd.Plan.Release)
				if err != nil {
					return err
				}
			}
			var revision *domain.ReleaseTemplate
			if ref := cmd.Template; ref != nil {
				// Resolve only after checking every pipeline on the submitted graph.
				// Missing and mismatched revisions disclose no other graph.
				rows, e := tx.ReleaseTemplates(ctx, ref.ID, ref.Version)
				if e != nil {
					return e
				}
				if len(rows) != 1 {
					return ErrStale
				}
				revision = &rows[0]
			}
			var refs []domain.TeamTaskRef
			switch cmd.Action {
			case "SAVE", "ACTIVATE", "START":
				if graph != nil {
					refs = graph.PlanTasks()
				}
			case "REPIN":
				refs = cmd.TeamTasks
			}
			tasks, err := resolveTeamTasks(ctx, tx, refs)
			if err != nil {
				return err
			}
			f, err = f.Apply(a.TenantID, a.Subject, *cmd, now, members, heads, revision, tasks...)
			if err != nil {
				return err
			}
			if err := tx.SaveRelease(ctx, f, cmd.Action, keyDigest, requestDigest, decisions); err != nil {
				return err
			}
		}
		out = releaseView(f, members, sources, now)
		return nil
	})
	return out, err
}

// ReleaseActors is an optional read projection after the release transaction.
// Missing names must not turn a committed approval into a failed command. No
// credential or name is written into the graph, request digest or audit facts.
func (l Ledger) ReleaseActors(ctx context.Context, credential string, a port.Authorization, view ReleaseView) []ReleaseActor {
	if l.Actors == nil || view.Version == 0 || a.Subject.Kind != devops.SubjectUser ||
		port.ValidateAuthorizationForRequest(a, iam.ActionDevOpsProjectRead, iam.ResourceDevOpsProject, view.Project) != nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()
	var evidence map[string]string
	err := l.Store.WithinMainline(ctx, a, func(tx Transaction, _ time.Time) error {
		var err error
		evidence, err = tx.ReleaseActorDecisions(ctx, view)
		return err
	})
	if err != nil {
		return nil
	}
	return l.projectActors(ctx, credential, a, evidence, view.Author, view.ActivatedBy, view.StartedBy, view.ApprovedBy)
}

func (l Ledger) projectActors(ctx context.Context, credential string, a port.Authorization, evidence map[string]string, participants ...string) []ReleaseActor {
	if l.Actors == nil {
		return nil
	}
	var ids []string
	q := iam.ResolveProjectActorsRequest{ProjectID: a.Resource.ID, ViewerDecisionID: a.DecisionID}
	for _, id := range participants {
		if id != "" && evidence[id] != "" && !slices.Contains(ids, id) {
			ids = append(ids, id)
			q.DecisionIDs = append(q.DecisionIDs, evidence[id])
		}
	}
	if iam.ValidateResolveProjectActorsRequest(q) != nil {
		return nil
	}
	result, err := l.Actors.ResolveProjectActors(ctx, credential, q)
	if err != nil || iam.CheckProjectActors(q, iam.AccountID(a.TenantID), result) != nil {
		return nil
	}
	var actors []ReleaseActor
	for _, id := range ids {
		for _, actor := range result.Actors {
			if actor.ID == id && actor.DecisionID == evidence[id] {
				actors = append(actors, ReleaseActor{ID: id, Username: actor.Username})
				break
			}
		}
	}
	return actors
}

func timelineWithGate(ctx context.Context, tx Transaction, now time.Time) (Timeline, error) {
	t, err := tx.Snapshot(ctx)
	if err != nil {
		return Timeline{}, err
	}
	return applyDeploymentGate(ctx, tx, now, t)
}

func applyDeploymentGate(ctx context.Context, tx Transaction, now time.Time, t Timeline) (Timeline, error) {
	if t.Enrollment == nil || t.Enrollment.Target == (domain.DeliveryTarget{}) || len(t.Deliveries) == 0 || t.Deliveries[0].Phase != domain.Published {
		return t, nil
	}
	f, _, err := currentRelease(ctx, tx, t.Enrollment.Destination.Scope.TenantID, t.ProjectID, "")
	if err != nil {
		return Timeline{}, err
	}
	t.DeploymentHeld = !f.AllowsDeployment(*t.Enrollment, t.Deliveries[0], domain.Handoff{}, now)
	return t, nil
}
