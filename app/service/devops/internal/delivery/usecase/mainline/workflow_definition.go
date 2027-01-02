package mainline

import (
	"context"
	"encoding/json"
	"slices"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
	iam "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
)

// A listing reads only the heads. Reading a historical graph always checks
// the grants for that revision, even when the latest graph is visible.
func (l Ledger) WorkflowDefinitions(ctx context.Context, project devops.ResourceID, a port.Authorization, id string, revision uint64, authorize ProjectAuthorization) ([]domain.WorkflowDefinition, error) {
	if authorize == nil || a.Subject.Kind != devops.SubjectUser || port.ValidateAuthorizationForRequest(a, iam.ActionDevOpsProjectRead, iam.ResourceDevOpsProject, project) != nil {
		return nil, domain.ErrPublicationDenied
	}
	if id == "" && revision != 0 || id != "" && (!domain.ValidWorkflowID(id) || revision == 0 || revision > devops.MaximumContractInteger) {
		return nil, domain.ErrInvalidFlow
	}
	var rows []domain.WorkflowDefinition
	err := l.Store.WithinMainline(ctx, a, func(tx Transaction, _ time.Time) error {
		var err error
		rows, err = tx.WorkflowDefinitions(ctx, id, revision)
		return err
	})
	if err != nil {
		return nil, err
	}
	if len(rows) > domain.MaximumWorkflowDefinitions || id != "" && len(rows) != 1 {
		return nil, domain.ErrPublicationDenied
	}
	visible := make([]domain.WorkflowDefinition, 0, len(rows))
	grants := map[devops.ResourceID]bool{}
	for i, d := range rows {
		if !d.ValidFor(a.TenantID, project) || id != "" && (d.ID != id || d.Revision != revision) || i > 0 && rows[i-1].ID >= d.ID {
			return nil, domain.ErrPublicationDenied
		}
		allowed := true
		for _, p := range d.Graph.Pipelines() {
			ok, known := grants[p]
			if !known {
				_, ok, err = authorize.inspect(a, iam.ActionDevOpsPipelineRead, iam.ResourcePipeline, p)
				if err != nil {
					return nil, err
				}
				grants[p] = ok
			}
			if !ok {
				allowed = false
				break
			}
		}
		if allowed {
			visible = append(visible, d)
		}
	}
	if id != "" && len(visible) == 0 {
		return nil, domain.ErrPublicationDenied
	}
	return visible, nil
}

type WorkflowComparison struct {
	Scope    devops.ResourceScope      `json:"scope"`
	Project  devops.ResourceID         `json:"projectId"`
	Basis    string                    `json:"basis"`
	Selected domain.WorkflowSummary    `json:"selected"`
	Baseline domain.WorkflowDefinition `json:"baseline"`
}

func workflowRevision(ctx context.Context, tx Transaction, tenant devops.TenantID, project devops.ResourceID, id string, revision uint64) (domain.WorkflowDefinition, error) {
	rows, err := tx.WorkflowDefinitions(ctx, id, revision)
	if err != nil {
		return domain.WorkflowDefinition{}, err
	}
	if len(rows) != 1 || !rows[0].ValidFor(tenant, project) || rows[0].ID != id || rows[0].Revision != revision {
		return domain.WorkflowDefinition{}, domain.ErrPublicationDenied
	}
	return rows[0], nil
}

// CompareWorkflow never scans history or resolves current pipeline heads.
// Check the union of the two graphs before releasing either side.
func (l Ledger) CompareWorkflow(ctx context.Context, project devops.ResourceID, a port.Authorization, id string, revision uint64, basis string, authorize ProjectAuthorization) (WorkflowComparison, error) {
	var zero WorkflowComparison
	if authorize == nil || a.Subject.Kind != devops.SubjectUser || port.ValidateAuthorizationForRequest(a, iam.ActionDevOpsProjectRead, iam.ResourceDevOpsProject, project) != nil {
		return zero, domain.ErrPublicationDenied
	}
	if !domain.ValidWorkflowID(id) || revision == 0 || revision > devops.MaximumContractInteger || basis != "previous" && basis != "active" {
		return zero, domain.ErrInvalidFlow
	}
	var selected, before domain.WorkflowDefinition
	err := l.Store.WithinMainline(ctx, a, func(tx Transaction, _ time.Time) error {
		var err error
		selected, err = workflowRevision(ctx, tx, a.TenantID, project, id, revision)
		if err != nil {
			return err
		}
		n, ok := selected.ComparisonRevision(basis)
		if !ok {
			return domain.ErrPublicationDenied
		}
		before, err = workflowRevision(ctx, tx, a.TenantID, project, id, n)
		if err != nil {
			return err
		}
		if !selected.MatchesBaseline(basis, before.WorkflowSummary) {
			return domain.ErrPublicationDenied
		}
		return nil
	})
	if err != nil {
		return zero, err
	}
	ids := append(selected.Graph.Pipelines(), before.Graph.Pipelines()...)
	slices.Sort(ids)
	for _, pipeline := range slices.Compact(ids) {
		if _, err := authorize.require(a, iam.ActionDevOpsPipelineRead, iam.ResourcePipeline, pipeline); err != nil {
			return zero, err
		}
	}
	return WorkflowComparison{Scope: selected.Scope, Project: project, Basis: basis, Selected: selected.WorkflowSummary, Baseline: before}, nil
}

func (l Ledger) ReviseWorkflow(ctx context.Context, project devops.ResourceID, a port.Authorization, c domain.WorkflowCommand, key string, authorize ProjectAuthorization) (domain.WorkflowDefinition, error) {
	var zero, previous, out domain.WorkflowDefinition
	if authorize == nil || a.Subject.Kind != devops.SubjectUser || l.SalesClosed ||
		port.ValidateAuthorizationForRequest(a, iam.ActionDevOpsProjectRead, iam.ResourceDevOpsProject, project) != nil {
		return zero, domain.ErrPublicationDenied
	}
	if !c.Valid() || key == "" {
		return zero, domain.ErrInvalidFlow
	}
	action := iam.ActionDevOpsReleaseEdit
	if c.Action == "ACTIVATE" {
		action = iam.ActionDevOpsReleaseActivate
	}
	grant, err := authorize.require(a, action, iam.ResourceDevOpsProject, project)
	if err != nil {
		return zero, err
	}
	decisions := []string{a.DecisionID, grant.DecisionID}
	// Read the immutable predecessor, not the head. Its successor may already
	// be this user's committed request with a lost response.
	if c.ID != "" {
		err = l.Store.WithinMainline(ctx, a, func(tx Transaction, _ time.Time) error {
			var err error
			previous, err = workflowRevision(ctx, tx, a.TenantID, project, c.ID, *c.Expected)
			return err
		})
		if err != nil {
			return zero, err
		}
	}
	ids := previous.Graph.Pipelines()
	if c.Graph != nil {
		ids = append(ids, c.Graph.Pipelines()...)
		slices.Sort(ids)
	}
	for _, id := range slices.Compact(ids) {
		read, err := authorize.require(a, iam.ActionDevOpsPipelineRead, iam.ResourcePipeline, id)
		if err != nil {
			return zero, err
		}
		decisions = append(decisions, read.DecisionID)
	}
	if err := distinctDecisions(decisions); err != nil {
		return zero, err
	}
	raw, _ := json.Marshal(c)
	hash, request := domain.ContentDigest([]byte(key)), domain.ContentDigest(raw)
	err = l.Store.WithinMainline(ctx, a, func(tx Transaction, now time.Time) error {
		prior, err := tx.PriorWorkflow(ctx, hash, request)
		if err != nil {
			return err
		}
		if prior != nil {
			now = prior.RecordedAt
		}
		next, err := previous.Apply(a.TenantID, project, a.Subject, c, now)
		if err != nil {
			return err
		}
		if prior != nil {
			if !prior.ValidFor(a.TenantID, project) || prior.ID != next.ID || prior.Revision != next.Revision || prior.Action != next.Action || prior.Digest != next.Digest || prior.Actor != next.Actor {
				return ErrStale
			}
		} else {
			if slices.ContainsFunc(next.Graph.Nodes, func(n domain.WorkflowNode) bool { return n.Revision != nil }) {
				targets, err := invocationTargets(ctx, tx)
				if err != nil {
					return err
				}
				for _, node := range next.Graph.Nodes {
					if node.Revision != nil && targets[node.Pipeline].Revision != *node.Revision {
						return ErrStale
					}
				}
			}
			if err = tx.AppendWorkflow(ctx, next, hash, request, decisions); err != nil {
				return err
			}
		}
		out = next
		return nil
	})
	if err != nil {
		return zero, err
	}
	return out, nil
}

const MaxInvocationTargets = 128

// InvocationTarget is a project-local reference. Sharing never grants the
// caller use of the connection credentials or bypasses execution checks.
type InvocationTarget struct {
	Pipeline devops.ResourceID                `json:"pipelineId"`
	Name     string                           `json:"name"`
	Revision devops.PipelineRevisionReference `json:"pipelineRevision"`
}

func invocationTargets(ctx context.Context, tx Transaction) (map[devops.ResourceID]InvocationTarget, error) {
	rows, err := tx.InvocationTargets(ctx)
	if err != nil {
		return nil, err
	}
	if len(rows) > MaxInvocationTargets {
		return nil, port.ErrAuthorizationUnavailable
	}
	byID := make(map[devops.ResourceID]InvocationTarget, len(rows))
	for _, v := range rows {
		if devops.ValidateID("pipelineId", string(v.Pipeline)) != nil || devops.ValidateID("name", v.Name) != nil || len(v.Name) > 63 || devops.ValidatePipelineRevisionReference(v.Revision) != nil || byID[v.Pipeline].Pipeline != "" {
			return nil, domain.ErrPublicationDenied
		}
		byID[v.Pipeline] = v
	}
	return byID, nil
}

// The directory is a recent activity window, not a count of all executions.
// Bound restoration and IAM fan-out even for readers who see no rows.
const WorkflowWindow = 20

type WorkflowSelection struct {
	Instance string
	Workflow string
	Revision uint64
}

func (s WorkflowSelection) Valid() bool {
	if s.Instance != "" {
		return domain.ValidWorkflowInstanceID(s.Instance) && s.Workflow == "" && s.Revision == 0
	}
	return s.Workflow == "" && s.Revision == 0 || domain.ValidWorkflowID(s.Workflow) && s.Revision > 0 && s.Revision <= devops.MaximumContractInteger
}

type ExecutionSummary struct {
	ID            string            `json:"instanceId"`
	Workflow      string            `json:"workflowId"`
	Name          string            `json:"name"`
	Version       uint64            `json:"version"`
	Revision      uint64            `json:"revision"`
	Digest        string            `json:"digest"`
	Origin        string            `json:"origin"`
	At            time.Time         `json:"startedAt"`
	State         string            `json:"state"`
	Events        int               `json:"eventCount"`
	Binding       devops.ResourceID `json:"repositoryBindingId,omitempty"`
	BindingDigest string            `json:"repositoryBindingDigest,omitempty"`
	MR            uint64            `json:"mergeRequest,omitempty"`
	Commit        string            `json:"headCommit,omitempty"`
	Base          string            `json:"trustedBaseCommit,omitempty"`
}

// This is an allowlist, not the stored event. In particular Jira snapshots,
// issue identities, external transitions and credential references stay private.
type ExecutionReceipt struct {
	Sequence int                     `json:"sequence"`
	Node     string                  `json:"nodeId"`
	At       time.Time               `json:"recordedAt"`
	Kind     string                  `json:"kind"`
	Reason   string                  `json:"reason,omitempty"`
	Run      devops.ResourceID       `json:"runId,omitempty"`
	Input    string                  `json:"inputDigest,omitempty"`
	Outcome  devops.PipelineRunState `json:"outcome,omitempty"`
}

type ExecutionPlayback struct {
	// An MR branch is a lookup hint, never an authorization or a public task link.
	TaskCandidate string                                                 `json:"-"`
	Instance      string                                                 `json:"instanceId"`
	Graph         domain.WorkflowGraph                                   `json:"graph"`
	Targets       map[devops.ResourceID]devops.PipelineRevisionReference `json:"targets"`
	Events        []ExecutionReceipt                                     `json:"events"`
}

type WorkflowHistory struct {
	Scope    devops.ResourceScope `json:"scope"`
	Project  devops.ResourceID    `json:"projectId"`
	Items    []ExecutionSummary   `json:"items"`
	Playback *ExecutionPlayback   `json:"playback,omitempty"`
	GitLab   *devops.GitLabWeb    `json:"gitLab,omitempty"`
}

type workflowRead func(iam.Action, iam.ResourceKind, devops.ResourceID) (bool, error)

func executionAccess(a port.Authorization, authorize ProjectAuthorization) workflowRead {
	// Reuse decisions only inside this exact user request. Never disclose a
	// partial graph or let a later, independently retried run grant access.
	type resource struct {
		action iam.Action
		kind   iam.ResourceKind
		id     devops.ResourceID
	}
	grants := map[resource]bool{}
	return func(action iam.Action, kind iam.ResourceKind, id devops.ResourceID) (bool, error) {
		key := resource{action, kind, id}
		if ok, known := grants[key]; known {
			return ok, nil
		}
		_, ok, err := authorize.inspect(a, action, kind, id)
		if err == nil {
			grants[key] = ok
		}
		return ok, err
	}
}

func (can workflowRead) playback(i domain.WorkflowInstance) (bool, error) {
	var err error
	trigger := i.Start.Trigger
	visible := true
	need := func(action iam.Action, kind iam.ResourceKind, id devops.ResourceID) {
		if visible && err == nil {
			visible, err = can(action, kind, id)
		}
	}
	if trigger.Ticket != (domain.TicketRevision{}) {
		need(iam.ActionDevOpsRequirementRead, iam.ResourceDevOpsProject, trigger.Project)
	}
	if trigger.Binding != "" {
		need(iam.ActionDevOpsRepositoryBindingRead, iam.ResourceRepositoryBinding, trigger.Binding)
	}
	for _, p := range i.ExecutionGraph().Pipelines() {
		need(iam.ActionDevOpsPipelineRead, iam.ResourcePipeline, p)
	}
	for _, e := range i.Events {
		if e.Kind == domain.WorkflowInvoked {
			need(iam.ActionDevOpsRunRead, iam.ResourcePipelineRun, e.Run)
		}
	}
	return visible && err == nil, err
}

func (l Ledger) WorkflowHistory(ctx context.Context, project devops.ResourceID, a port.Authorization, filter WorkflowSelection, authorize ProjectAuthorization) (WorkflowHistory, error) {
	var zero WorkflowHistory
	if authorize == nil || a.Subject.Kind != devops.SubjectUser || port.ValidateAuthorizationForRequest(a, iam.ActionDevOpsProjectRead, iam.ResourceDevOpsProject, project) != nil {
		return zero, domain.ErrPublicationDenied
	}
	if !filter.Valid() {
		return zero, domain.ErrInvalidFlow
	}
	var instances []domain.WorkflowInstance
	err := l.Store.WithinMainline(ctx, a, func(tx Transaction, _ time.Time) error {
		var err error
		instances, err = tx.WorkflowInstances(ctx, filter)
		return err
	})
	if err != nil {
		return zero, err
	}
	if len(instances) > WorkflowWindow || filter.Instance != "" && len(instances) != 1 {
		return zero, domain.ErrPublicationDenied
	}
	result := WorkflowHistory{Scope: devops.ResourceScope{TenantID: a.TenantID}, Project: project, Items: []ExecutionSummary{}}
	visibleToReader := executionAccess(a, authorize).playback
	seen := map[string]bool{}
	for _, i := range instances {
		start := i.Start
		trigger := start.Trigger
		if trigger.Scope != result.Scope || trigger.Project != project || seen[start.ID] ||
			filter.Instance != "" && start.ID != filter.Instance ||
			filter.Workflow != "" && (start.Workflow != filter.Workflow || start.Revision != filter.Revision) {
			return zero, domain.ErrPublicationDenied
		}
		seen[start.ID] = true
		origin := "MERGE_REQUEST"
		if trigger.Ticket != (domain.TicketRevision{}) {
			origin = "JIRA"
		}
		visible, err := visibleToReader(i)
		if err != nil {
			return zero, err
		}
		if !visible {
			if filter.Instance != "" {
				return zero, domain.ErrPublicationDenied
			}
			continue
		}
		result.Items = append(result.Items, ExecutionSummary{ID: start.ID, Workflow: start.Workflow, Name: i.Name, Version: i.Version, Revision: start.Revision, Digest: start.Digest,
			Origin: origin, At: start.At, State: i.State, Events: len(i.Events), Binding: trigger.Binding, BindingDigest: trigger.BindingDigest, MR: trigger.Change.Number, Commit: trigger.Change.HeadCommit, Base: trigger.Change.TrustedBaseCommit})
		if filter.Instance != "" {
			detail := &ExecutionPlayback{Instance: start.ID, Graph: i.ExecutionGraph(), Targets: start.Targets, Events: make([]ExecutionReceipt, 0, len(i.Events))}
			for _, e := range i.Events {
				detail.Events = append(detail.Events, ExecutionReceipt{Sequence: e.Sequence, Node: e.Node, At: e.At, Kind: e.Kind, Reason: e.Reason, Run: e.Run, Input: e.Input, Outcome: e.Outcome})
			}
			if origin == "MERGE_REQUEST" {
				detail.TaskCandidate = domain.CandidateTaskID(trigger.Branch)
			}
			result.Playback = detail
		}
	}
	return result, nil
}

type RecordedInvocation struct {
	Instance domain.WorkflowInstance
	Node     string
	Run      devops.ResourceID
}

type RunWorkflow struct {
	Instance      string            `json:"instanceId"`
	Node          string            `json:"nodeId"`
	Run           devops.ResourceID `json:"runId"`
	Input         string            `json:"inputDigest"`
	BindingDigest string            `json:"repositoryBindingDigest"`
}

// WorkflowForRun is optional enrichment of an already authorized change.
// A missing or unreadable parent must not hide the independently readable run.
func (l Ledger) WorkflowForRun(ctx context.Context, d ChangeDetail, a port.Authorization, authorize ProjectAuthorization) *RunWorkflow {
	flow := d.Flow
	if authorize == nil || a.Subject.Kind != devops.SubjectUser || d.Scope.TenantID != a.TenantID ||
		port.ValidateAuthorizationForRequest(a, iam.ActionDevOpsProjectRead, iam.ResourceDevOpsProject, d.ProjectID) != nil ||
		flow.ReplayOf != "" || devops.ValidatePipelineRunID("run", flow.RunID) != nil {
		return nil
	}
	var row RecordedInvocation
	if err := l.Store.WithinMainline(ctx, a, func(tx Transaction, _ time.Time) error {
		var err error
		row, err = tx.InvokingWorkflow(ctx, flow.RunID)
		return err
	}); err != nil || row.Run != flow.RunID {
		return nil
	}
	i := row.Instance
	trigger := i.Start.Trigger
	if trigger.Scope != d.Scope || trigger.Project != d.ProjectID || trigger.Binding != d.BindingID ||
		trigger.BindingDigest != d.BindingDigest || trigger.Change.Number != flow.Number || trigger.Change.HeadCommit != flow.Head ||
		i.Start.Targets[d.PipelineID].ContentDigest != flow.Revision || i.Steps[row.Node].Run != flow.RunID {
		return nil
	}
	_, event, ok := i.PipelineInvocation(row.Node, d.PipelineID, flow.RunID)
	if !ok || event.Input != d.InputDigest {
		return nil
	}
	if visible, err := executionAccess(a, authorize).playback(i); err != nil || !visible {
		return nil
	}
	return &RunWorkflow{Instance: i.Start.ID, Node: row.Node, Run: flow.RunID, Input: d.InputDigest, BindingDigest: trigger.BindingDigest}
}

// InvocationPlayback is only a reference. Reading the graph, the child run
// and its archived output still requires separate authorization.
type InvocationPlayback struct {
	WorkflowName  string            `json:"workflowName"`
	NodeName      string            `json:"nodeName"`
	Binding       devops.ResourceID `json:"repositoryBindingId"`
	BindingDigest string            `json:"repositoryBindingDigest"`
	Input         string            `json:"inputDigest"`
}

type NodeInvocation struct {
	Playback *InvocationPlayback `json:"playback,omitempty"`
	Instance string              `json:"instanceId"`
	Workflow string              `json:"workflowId"`
	Version  uint64              `json:"workflowVersion"`
	Node     string              `json:"nodeId"`
	Run      devops.ResourceID   `json:"runId"`
	State    string              `json:"state"`
	MR       uint64              `json:"mergeRequest"`
	Commit   string              `json:"headCommit"`
	At       time.Time           `json:"startedAt"`
}

type InvocationHistory struct {
	Scope   devops.ResourceScope `json:"scope"`
	Project devops.ResourceID    `json:"projectId"`
	Target  InvocationTarget     `json:"target"`
	Items   []NodeInvocation     `json:"items"`
}

// Project membership, a visible definition and read access to the exact
// execution are all required. Never project a ticket, other steps or logs.
func (l Ledger) RecentInvocations(ctx context.Context, project devops.DevOpsProject, a port.Authorization, id devops.ResourceID, authorize ProjectAuthorization) (InvocationHistory, error) {
	var zero InvocationHistory
	if authorize == nil || authorizeTaskRead(project, a) != nil || devops.ValidateID("pipelineId", string(id)) != nil {
		return zero, domain.ErrPublicationDenied
	}
	if _, err := authorize.require(a, iam.ActionDevOpsPipelineRead, iam.ResourcePipeline, id); err != nil {
		return zero, err
	}
	history := InvocationHistory{Scope: project.Metadata.Scope, Project: project.Metadata.ID, Items: []NodeInvocation{}}
	var rows []RecordedInvocation
	err := l.Store.WithinMainline(ctx, a, func(tx Transaction, _ time.Time) error {
		targets, err := invocationTargets(ctx, tx)
		if err != nil {
			return err
		}
		target, ok := targets[id]
		if !ok {
			return ErrStale
		}
		history.Target = target
		rows, err = tx.RecentInvocations(ctx, target)
		return err
	})
	if err != nil {
		return zero, err
	}
	if len(rows) > 6 {
		return zero, domain.ErrPublicationDenied
	}
	can := executionAccess(a, authorize)
	seen := map[devops.ResourceID]bool{}
	for _, row := range rows {
		i := row.Instance
		start := i.Start
		step := i.Steps[row.Node]
		if start.Trigger.Scope != history.Scope || start.Trigger.Project != history.Project || start.Targets[id] != history.Target.Revision || step.Run != row.Run || seen[row.Run] || devops.ValidatePipelineRunID("run", row.Run) != nil {
			return zero, domain.ErrPublicationDenied
		}
		seen[row.Run] = true
		node, event, called := i.PipelineInvocation(row.Node, id, row.Run)
		if !called || node.Revision == nil || *node.Revision != history.Target.Revision {
			continue
		}
		visible, err := can(iam.ActionDevOpsRunRead, iam.ResourcePipelineRun, row.Run)
		if err != nil {
			return zero, err
		}
		if !visible {
			continue
		}
		for p := range start.Targets {
			if p == id {
				continue // Required before reading the catalog.
			}
			if visible, err = can(iam.ActionDevOpsPipelineRead, iam.ResourcePipeline, p); err != nil {
				return zero, err
			}
			if !visible {
				break
			}
		}
		if !visible {
			continue
		}
		call := NodeInvocation{Instance: start.ID, Workflow: start.Workflow, Version: i.Version, Node: row.Node, Run: step.Run,
			State: step.State, MR: start.Trigger.Change.Number, Commit: start.Trigger.Change.HeadCommit, At: start.At}
		// A caller may read this run without permission to see a sibling,
		// the repository binding or the originating Jira requirement.
		if complete, err := can.playback(i); err == nil && complete {
			call.Playback = &InvocationPlayback{WorkflowName: i.Name, NodeName: node.Name, Binding: start.Trigger.Binding,
				BindingDigest: start.Trigger.BindingDigest, Input: event.Input}
		}
		history.Items = append(history.Items, call)
	}
	return history, nil
}

type WorkflowNodeCatalog struct {
	Pipelines []InvocationTarget        `json:"pipelines"`
	Scope     devops.ResourceScope      `json:"scope"`
	Project   devops.ResourceID         `json:"projectId"`
	Items     []domain.WorkflowNodeType `json:"items"`
}

func (l Ledger) WorkflowNodeTypes(ctx context.Context, project devops.DevOpsProject, a port.Authorization, authorize ProjectAuthorization) (WorkflowNodeCatalog, error) {
	if authorize == nil {
		return WorkflowNodeCatalog{}, domain.ErrPublicationDenied
	}
	if err := authorizeTaskRead(project, a); err != nil {
		return WorkflowNodeCatalog{}, err
	}
	var targets map[devops.ResourceID]InvocationTarget
	err := l.Store.WithinMainline(ctx, a, func(tx Transaction, _ time.Time) error {
		var err error
		targets, err = invocationTargets(ctx, tx)
		return err
	})
	if err != nil {
		return WorkflowNodeCatalog{}, err
	}
	result := WorkflowNodeCatalog{Scope: project.Metadata.Scope, Project: project.Metadata.ID, Items: domain.WorkflowNodeTypes(), Pipelines: []InvocationTarget{}}
	ids := make([]devops.ResourceID, 0, len(targets))
	for id := range targets {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		_, visible, err := authorize.inspect(a, iam.ActionDevOpsPipelineRead, iam.ResourcePipeline, id)
		if err != nil {
			return WorkflowNodeCatalog{}, err
		}
		if visible {
			result.Pipelines = append(result.Pipelines, targets[id])
		}
	}
	return result, nil
}
