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

type RecordedInvocation struct {
	Instance domain.WorkflowInstance
	Node     string
	Run      devops.ResourceID
}
type NodeInvocation struct {
	Instance string            `json:"instanceId"`
	Workflow string            `json:"workflowId"`
	Version  uint64            `json:"workflowVersion"`
	Node     string            `json:"nodeId"`
	Run      devops.ResourceID `json:"runId"`
	State    string            `json:"state"`
	MR       uint64            `json:"mergeRequest"`
	Commit   string            `json:"headCommit"`
	At       time.Time         `json:"startedAt"`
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
	grants := map[devops.ResourceID]bool{id: true}
	seen := map[devops.ResourceID]bool{}
	for _, row := range rows {
		i := row.Instance
		start := i.Start
		step := i.Steps[row.Node]
		if start.Trigger.Scope != history.Scope || start.Trigger.Project != history.Project || start.Targets[id] != history.Target.Revision || step.Run != row.Run || seen[row.Run] || devops.ValidatePipelineRunID("run", row.Run) != nil {
			return zero, domain.ErrPublicationDenied
		}
		seen[row.Run] = true
		if !i.PinnedInvocation(row.Node, id) {
			continue
		}
		_, visible, err := authorize.inspect(a, iam.ActionDevOpsRunRead, iam.ResourcePipelineRun, row.Run)
		if err != nil {
			return zero, err
		}
		if !visible {
			continue
		}
		for p := range start.Targets {
			ok, known := grants[p]
			if !known {
				_, ok, err = authorize.inspect(a, iam.ActionDevOpsPipelineRead, iam.ResourcePipeline, p)
				if err != nil {
					return zero, err
				}
				grants[p] = ok
			}
			if !ok {
				visible = false
				break
			}
		}
		if visible {
			history.Items = append(history.Items, NodeInvocation{Instance: start.ID, Workflow: start.Workflow, Version: i.Version, Node: row.Node, Run: step.Run, State: step.State, MR: start.Trigger.Change.Number, Commit: start.Trigger.Change.HeadCommit, At: start.At})
		}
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
