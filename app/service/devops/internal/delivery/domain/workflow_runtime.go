package domain

import (
	"encoding/json"
	"maps"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
)

// A verified change is a business fact. Neither the provider's delivery
// clock nor the worker's current access token is part of its identity.
type WorkflowChange struct {
	Scope         devops.ResourceScope  `json:"scope"`
	Project       devops.ResourceID     `json:"projectId"`
	Source        devops.ResourceID     `json:"sourceConnectionId"`
	Repository    devops.ResourceID     `json:"externalRepositoryId"`
	Binding       devops.ResourceID     `json:"repositoryBindingId"`
	BindingDigest string                `json:"repositoryBindingDigest"`
	Branch        string                `json:"sourceBranch"`
	Target        string                `json:"targetBranch"`
	Change        devops.ChangeIdentity `json:"change"`
}

func ValidWorkflowInstanceID(id string) bool {
	const prefix = "instance-"
	return len(id) == len(prefix)+64 && id[:len(prefix)] == prefix && devops.ValidateDigest("instance", "sha256:"+id[len(prefix):]) == nil
}

func (c WorkflowChange) InstanceID(workflow string) string {
	// Re-activating a definition is not itself a second observation of an MR.
	b, _ := json.Marshal([]any{"change-observed-v1", workflow, c})
	return "instance-" + ContentDigest(b)[7:]
}

// The start event freezes both the definition revision and its targets.
// Later transitions are replayed against this snapshot, never the catalog head.
type WorkflowStart struct {
	ID       string                                                 `json:"id"`
	Trigger  WorkflowChange                                         `json:"trigger"`
	Workflow string                                                 `json:"workflowId"`
	Revision uint64                                                 `json:"revision"`
	Digest   string                                                 `json:"digest"`
	Targets  map[devops.ResourceID]devops.PipelineRevisionReference `json:"targets"`
	At       time.Time                                              `json:"at"`
}

const (
	WorkflowInvoked   = "PIPELINE_INVOKED"
	WorkflowCompleted = "PIPELINE_COMPLETED"
	WorkflowBlocked   = "INVOCATION_BLOCKED"
)

type WorkflowEvent struct {
	Reason   string                  `json:"reason,omitempty"`
	Sequence int                     `json:"sequence"`
	Kind     string                  `json:"kind"`
	Node     string                  `json:"nodeId"`
	Run      devops.ResourceID       `json:"runId,omitempty"`
	Event    devops.ResourceID       `json:"sourceEventId,omitempty"`
	Input    string                  `json:"inputDigest,omitempty"`
	Outcome  devops.PipelineRunState `json:"outcome,omitempty"`
	At       time.Time               `json:"recordedAt"`
}

type WorkflowStep struct {
	Reason string            `json:"reason,omitempty"`
	State  string            `json:"state"`
	Run    devops.ResourceID `json:"runId,omitempty"`
}

type WorkflowInstance struct {
	Version     uint64                  `json:"version"`
	ActivatedBy string                  `json:"activatedBy"`
	Start       WorkflowStart           `json:"start"`
	Events      []WorkflowEvent         `json:"events"`
	Steps       map[string]WorkflowStep `json:"steps"`
	State       string                  `json:"state"`
	graph       WorkflowGraph
}

// RestoreWorkflow checks the whole executable vocabulary before the first
// side effect. A modeled-only gate can never be skipped as a successful node.
func RestoreWorkflow(d WorkflowDefinition, start WorkflowStart, events []WorkflowEvent) (WorkflowInstance, error) {
	c := start.Trigger
	var zero WorkflowInstance
	if !d.ValidFor(c.Scope.TenantID, c.Project) || d.Action != "ACTIVATE" || d.Subject != "CHANGE" ||
		d.ID != start.Workflow || d.Digest != start.Digest || d.Revision != start.Revision ||
		start.ID != c.InstanceID(d.ID) || start.At.Before(d.RecordedAt) || start.At.Location() != time.UTC ||
		devops.ValidateResourceScope(c.Scope) != nil || devops.ValidateID("projectId", string(c.Project)) != nil ||
		devops.ValidateID("source", string(c.Source)) != nil || devops.ValidateID("repository", string(c.Repository)) != nil ||
		devops.ValidateID("binding", string(c.Binding)) != nil || devops.ValidateDigest("bindingDigest", c.BindingDigest) != nil ||
		devops.ValidateTrustedDefaultBranch(c.Branch) != nil || devops.ValidateTrustedDefaultBranch(c.Target) != nil ||
		c.Branch == c.Target || devops.ValidateChangeIdentity(c.Change) != nil || c.Change.HeadCommit == c.Change.TrustedBaseCommit ||
		len(start.Targets) != len(d.Graph.Pipelines()) {
		return zero, ErrInvalidFlow
	}
	invocations := 0
	for _, n := range d.Graph.Nodes {
		if n.Kind == "JOIN" && n.KindVersion == 1 {
			continue
		}
		if n.KindVersion != 1 || n.Kind != "PIPELINE" || n.Mode != "INVOKE" || n.Pipeline == "" || devops.ValidatePipelineRevisionReference(start.Targets[n.Pipeline]) != nil {
			return zero, ErrInvalidFlow
		}
		invocations++
	}
	if invocations == 0 || invocations > 32 {
		return zero, ErrInvalidFlow
	}
	start.Targets = maps.Clone(start.Targets)
	i := WorkflowInstance{Version: d.Version, ActivatedBy: d.Actor, Start: start, graph: d.Graph.clone(), Steps: map[string]WorkflowStep{}, Events: []WorkflowEvent{}}
	i.advance()
	for _, e := range events {
		if err := i.Apply(e); err != nil {
			return zero, err
		}
	}
	return i, nil
}

// A stage is only an ordering bound. A sibling can continue while another
// fails. Only direct dependencies control readiness and failure propagation.
func (i *WorkflowInstance) advance() {
	live, failed := false, false
	for _, s := range i.graph.Stages {
		for _, n := range i.graph.Nodes {
			if n.Stage != s.ID {
				continue
			}
			step := i.Steps[n.ID]
			if step.State == "" || step.State == "WAITING" {
				step.State = "READY"
				for _, parent := range n.Needs {
					state := i.Steps[parent].State
					if state == "FAILED" || state == "CANCELLED" || state == "BLOCKED" || state == "SKIPPED" {
						step.State = "SKIPPED"
						break
					}
					if state != "SUCCEEDED" {
						step.State = "WAITING"
					}
				}
				if step.State == "READY" && n.Kind == "JOIN" {
					step.State = "SUCCEEDED"
				}
				i.Steps[n.ID] = step
			}
			switch step.State {
			case "READY", "WAITING", "RUNNING":
				live = true
			case "SUCCEEDED":
			default:
				failed = true
			}
		}
	}
	i.State = "SUCCEEDED"
	if live {
		i.State = "RUNNING"
	} else if failed {
		i.State = "FAILED"
	}
}

func (i WorkflowInstance) Ready() []WorkflowNode {
	var out []WorkflowNode
	for _, n := range i.graph.Nodes {
		if i.Steps[n.ID].State == "READY" {
			out = append(out, n)
		}
	}
	return out
}

// A distinct idempotency key per node, even for two invocations of one
// pipeline with the same commits. The actual admission still validates the
// current connection, binding, health, revision, usage and queue capacity.
func (i WorkflowInstance) Invocation(node string, version uint64) NormalizedChange {
	c := i.Start.Trigger
	b, _ := json.Marshal([]string{"workflow-invoke-v1", i.Start.ID, i.Start.Digest, node})
	id, digest := DeliveryFingerprint(b)
	return NormalizedChange{Scope: c.Scope, SourceConnectionID: c.Source, VerifiedSourceConnectionVersion: version,
		ExternalRepositoryID: c.Repository, TrustedBaseBranch: c.Target, DeliveryID: id, CanonicalPayloadDigest: digest, Change: c.Change}
}

func (i WorkflowInstance) expected(n WorkflowNode) (WorkflowEvent, error) {
	c := i.Start.Trigger
	cmd := i.Invocation(n.ID, 1)
	id, err := devops.SourceEventID(c.Scope, c.Source, cmd.DeliveryID)
	if err != nil {
		return WorkflowEvent{}, err
	}
	spec := cmd.eventSpec(c.Project, c.Binding, c.BindingDigest)
	r := i.Start.Targets[n.Pipeline]
	input := executionInput(devops.SourceEvent{ID: id, Spec: spec, ContentDigest: devops.SourceEventSpecDigest(spec)}, r.ID, r.ContentDigest)
	digest := devops.PipelineRunInputDigest(input)
	run, err := devops.PipelineRunID(c.Scope, id, r.ID, digest)
	return WorkflowEvent{Node: n.ID, Run: run, Event: id, Input: digest}, err
}

// Apply consumes ordered facts only. A redelivered fact is harmless, a
// different fact at the same position or a foreign receipt is a conflict.
func (i *WorkflowInstance) Apply(e WorkflowEvent) error {
	if e.Sequence > 0 && e.Sequence <= len(i.Events) && i.Events[e.Sequence-1] == e {
		return nil
	}
	step, ok := i.Steps[e.Node]
	if !ok || e.Sequence != len(i.Events)+1 || e.At.Location() != time.UTC || e.At.Before(i.Start.At) ||
		len(i.Events) > 0 && e.At.Before(i.Events[len(i.Events)-1].At) {
		return ErrFlowConflict
	}
	var node WorkflowNode
	for _, n := range i.graph.Nodes {
		if n.ID == e.Node {
			node = n
			break
		}
	}
	if node.Kind != "PIPELINE" {
		return ErrFlowConflict
	}
	if e.Kind == WorkflowBlocked {
		if step.State != "READY" || e.Run != "" || e.Input != "" || e.Event != "" || e.Outcome != "" {
			return ErrFlowConflict
		}
		switch e.Reason {
		case "CHANGE_SUPERSEDED", "WORKFLOW_CHANGED", "REVISION_CHANGED", "SALES_CLOSED":
			step.State, step.Reason = "BLOCKED", e.Reason
		default:
			return ErrFlowConflict
		}
	} else {
		want, err := i.expected(node)
		if err != nil || e.Reason != "" || e.Run != want.Run || e.Input != want.Input || e.Event != want.Event {
			return ErrFlowConflict
		}
		switch e.Kind {
		case WorkflowInvoked:
			if step.State != "READY" || e.Outcome != "" {
				return ErrFlowConflict
			}
			step.State, step.Run = "RUNNING", e.Run
		case WorkflowCompleted:
			if step.State != "RUNNING" || step.Run != e.Run || e.Outcome != devops.PipelineRunSucceeded && e.Outcome != devops.PipelineRunFailed && e.Outcome != devops.PipelineRunCancelled {
				return ErrFlowConflict
			}
			step.State = string(e.Outcome)
		default:
			return ErrFlowConflict
		}
	}
	i.Steps[e.Node] = step
	i.Events = append(i.Events, e)
	i.advance()
	return nil
}
