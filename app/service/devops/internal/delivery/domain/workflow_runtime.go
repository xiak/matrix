package domain

import (
	"encoding/json"
	"maps"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
)

// A verified trigger is a business fact. Neither the provider's delivery
// clock nor the worker's current access token is part of its identity.
type WorkflowTrigger struct {
	Ticket        TicketRevision        `json:"ticket,omitzero"`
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

func (c WorkflowTrigger) InstanceID(workflow string) string {
	// The issue update drives this instance. Neither a later MR head nor
	// reauthorizing the connector may replay the same external fact.
	if c.Ticket != (TicketRevision{}) {
		j := c.Ticket
		b, _ := json.Marshal([]any{"ticket-observed-v1", workflow, c.Scope, c.Project, j.Connection, j.ProjectID, j.ID, j.StatusID, j.Updated})
		return "instance-" + ContentDigest(b)[7:]
	}
	// Re-activating a definition is not itself a second observation of an MR.
	b, _ := json.Marshal([]any{"change-observed-v1", workflow, c})
	return "instance-" + ContentDigest(b)[7:]
}

// The start event freezes both the definition revision and its targets.
// Later transitions are replayed against this snapshot, never the catalog head.
type WorkflowStart struct {
	ID       string                                                 `json:"id"`
	Trigger  WorkflowTrigger                                        `json:"trigger"`
	Workflow string                                                 `json:"workflowId"`
	Revision uint64                                                 `json:"revision"`
	Digest   string                                                 `json:"digest"`
	Targets  map[devops.ResourceID]devops.PipelineRevisionReference `json:"targets"`
	At       time.Time                                              `json:"at"`
}

const (
	WorkflowSynced       = "ISSUE_SYNCED"
	WorkflowClaimed      = "TRANSITION_CLAIMED"
	WorkflowTransitioned = "ISSUE_TRANSITIONED"
	WorkflowUnconfirmed  = "TRANSITION_UNCONFIRMED"
	WorkflowInvoked      = "PIPELINE_INVOKED"
	WorkflowCompleted    = "PIPELINE_COMPLETED"
	WorkflowBlocked      = "INVOCATION_BLOCKED"
)

type WorkflowEvent struct {
	Snapshot JiraIssue               `json:"snapshot,omitzero"`
	Move     JiraMove                `json:"move,omitzero"`
	Receipt  TicketRevision          `json:"receipt,omitzero"`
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
	Name        string                  `json:"-"`
	Version     uint64                  `json:"version"`
	ActivatedBy string                  `json:"activatedBy"`
	Start       WorkflowStart           `json:"start"`
	Events      []WorkflowEvent         `json:"events"`
	Steps       map[string]WorkflowStep `json:"steps"`
	State       string                  `json:"state"`
	graph       WorkflowGraph
}

// A ticket workflow starts with one pull. The definition already requires
// a single sink, so no sibling can run after a remote status write.
func (c WorkflowTrigger) executable(d WorkflowDefinition, targets map[devops.ResourceID]devops.PipelineRevisionReference) bool {
	jira := c.Ticket != (TicketRevision{})
	if targets == nil || len(targets) != len(d.Graph.Pipelines()) || jira && (!c.Ticket.Valid() || d.Subject != "REQUIREMENT") || !jira && d.Subject != "CHANGE" {
		return false
	}
	if !d.executableNodes(jira, targets) {
		return false
	}
	if len(targets) == 0 {
		return jira && c == (WorkflowTrigger{Scope: c.Scope, Project: c.Project, Ticket: c.Ticket})
	}
	return devops.ValidateID("source", string(c.Source)) == nil && devops.ValidateID("repository", string(c.Repository)) == nil &&
		devops.ValidateID("binding", string(c.Binding)) == nil && devops.ValidateDigest("bindingDigest", c.BindingDigest) == nil &&
		devops.ValidateTrustedDefaultBranch(c.Branch) == nil && devops.ValidateTrustedDefaultBranch(c.Target) == nil &&
		c.Branch != c.Target && devops.ValidateChangeIdentity(c.Change) == nil && c.Change.HeadCommit != c.Change.TrustedBaseCommit
}

func (d WorkflowDefinition) SupportsChange(targets map[devops.ResourceID]devops.PipelineRevisionReference) bool {
	return d.Subject == "CHANGE" && d.Action == "ACTIVATE" && d.executableNodes(false, targets)
}

// Conditional means the event runtime has an implementation. It does not
// confer a grant or make a particular graph or subscription executable.
func eventNode(kind string) bool {
	switch kind {
	case "JIRA_SYNC", "JIRA_TRANSITION", "PIPELINE", "JOIN":
		return true
	}
	return false
}

func (d WorkflowDefinition) executableNodes(jira bool, targets map[devops.ResourceID]devops.PipelineRevisionReference) bool {
	pulls, invocations := 0, 0
	for _, n := range d.Graph.Nodes {
		if n.KindVersion != 1 || !eventNode(n.Kind) || jira && len(n.Needs) == 0 && n.Kind != "JIRA_SYNC" {
			return false
		}
		switch n.Kind {
		case "JIRA_SYNC":
			if !jira || n.Direction != "PULL" || len(n.Needs) != 0 {
				return false
			}
			pulls++
		case "JIRA_TRANSITION":
			if !jira || n.Stage != d.Graph.Stages[len(d.Graph.Stages)-1].ID {
				return false
			}
		case "PIPELINE":
			if n.Mode != "INVOKE" || n.Pipeline == "" || devops.ValidatePipelineRevisionReference(targets[n.Pipeline]) != nil || n.Revision != nil && *n.Revision != targets[n.Pipeline] {
				return false
			}
			invocations++
		case "JOIN":
		default:
			return false
		}
	}
	return invocations <= 32 && (jira && pulls == 1 || !jira && invocations > 0)
}

// RestoreWorkflow checks the whole executable vocabulary before the first
// side effect. A modeled-only gate can never be skipped as a successful node.
func RestoreWorkflow(d WorkflowDefinition, start WorkflowStart, events []WorkflowEvent) (WorkflowInstance, error) {
	c := start.Trigger
	var zero WorkflowInstance
	if !d.ValidFor(c.Scope.TenantID, c.Project) || d.Action != "ACTIVATE" ||
		d.ID != start.Workflow || d.Digest != start.Digest || d.Revision != start.Revision ||
		start.ID != c.InstanceID(d.ID) || start.At.Before(d.RecordedAt) || start.At.Location() != time.UTC ||
		devops.ValidateResourceScope(c.Scope) != nil || devops.ValidateID("projectId", string(c.Project)) != nil ||
		!c.executable(d, start.Targets) {
		return zero, ErrInvalidFlow
	}
	start.Targets = maps.Clone(start.Targets)
	i := WorkflowInstance{Name: d.Name, Version: d.Version, ActivatedBy: d.Actor, Start: start, graph: d.Graph.clone(), Steps: map[string]WorkflowStep{}, Events: []WorkflowEvent{}}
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

// ExecutionGraph returns the definition restored from this instance's
// activation, including joins that never issued a pipeline invocation.
func (i WorkflowInstance) ExecutionGraph() WorkflowGraph { return i.graph.clone() }

// FirstInterruption follows the durable event order. Parallel branches may
// still be running. Skipped descendants have no independent interruption.
func (i WorkflowInstance) FirstInterruption() (WorkflowNode, WorkflowEvent, int) {
	var first WorkflowEvent
	count := 0
	for _, e := range i.Events {
		if e.Kind != WorkflowBlocked && !(e.Kind == WorkflowCompleted && (e.Outcome == devops.PipelineRunFailed || e.Outcome == devops.PipelineRunCancelled)) {
			continue
		}
		if count == 0 {
			first = e
		}
		count++
	}
	if count > 0 {
		for _, node := range i.graph.Nodes {
			if node.ID == first.Node {
				return node, first, count
			}
		}
	}
	return WorkflowNode{}, first, count
}

// PipelineInvocation ties an actual invocation to its frozen node. A replay,
// a second call to the same pipeline or a later definition cannot stand in.
func (i WorkflowInstance) PipelineInvocation(node string, pipeline, run devops.ResourceID) (WorkflowNode, WorkflowEvent, bool) {
	if run != "" && i.Steps[node].Run == run {
		for _, n := range i.ExecutionGraph().Nodes {
			if n.ID != node || n.Kind != "PIPELINE" || n.Mode != "INVOKE" || n.Pipeline != pipeline {
				continue
			}
			for _, e := range i.Events {
				if e.Kind == WorkflowInvoked && e.Node == node && e.Run == run && e.Input != "" {
					return n, e, true
				}
			}
		}
	}
	return WorkflowNode{}, WorkflowEvent{}, false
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
	hasTicketData := e.Snapshot != (JiraIssue{}) || e.Move != (JiraMove{}) || e.Receipt != (TicketRevision{})
	if e.Kind == WorkflowBlocked && (node.Kind == "PIPELINE" || node.Kind == "JIRA_TRANSITION") {
		if hasTicketData {
			return ErrFlowConflict
		}
		if step.State != "READY" || e.Run != "" || e.Input != "" || e.Event != "" || e.Outcome != "" {
			return ErrFlowConflict
		}
		switch e.Reason {
		case "JIRA_MOVE_UNAVAILABLE":
			if node.Kind != "JIRA_TRANSITION" {
				return ErrFlowConflict
			}
			step.State, step.Reason = "BLOCKED", e.Reason
		case "CHANGE_SUPERSEDED", "WORKFLOW_CHANGED", "REVISION_CHANGED", "SALES_CLOSED":
			step.State, step.Reason = "BLOCKED", e.Reason
		default:
			return ErrFlowConflict
		}
	} else if node.Kind != "PIPELINE" {
		if !i.applyTicket(node, e, &step) {
			return ErrFlowConflict
		}
	} else {
		if hasTicketData {
			return ErrFlowConflict
		}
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

func (i WorkflowInstance) applyTicket(n WorkflowNode, e WorkflowEvent, s *WorkflowStep) bool {
	before := i.Start.Trigger.Ticket
	if e.Run != "" || e.Input != "" || e.Event != "" || e.Outcome != "" || e.Reason != "" || !before.Valid() {
		return false
	}
	if n.Kind == "JIRA_SYNC" {
		if s.State != "READY" || e.Kind != WorkflowSynced || !e.Snapshot.Valid() || e.Snapshot.Revision != before || e.Move != (JiraMove{}) || e.Receipt != (TicketRevision{}) {
			return false
		}
		s.State = "SUCCEEDED"
		return true
	}
	if n.Kind != "JIRA_TRANSITION" || e.Snapshot != (JiraIssue{}) {
		return false
	}
	if s.State == "READY" && e.Kind == WorkflowClaimed {
		if !e.Move.Valid() || e.Move.RequiresInput || e.Move.Target != n.TargetStatus || e.Move.TargetID == before.StatusID || e.Move.Target == before.Status || e.Receipt != (TicketRevision{}) {
			return false
		}
		s.State = "RUNNING"
		return true
	}
	if s.State != "RUNNING" || e.Move != (JiraMove{}) || len(i.Events) == 0 {
		return false
	}
	claim := i.Events[len(i.Events)-1]
	if claim.Node != n.ID || claim.Kind != WorkflowClaimed {
		return false
	}
	switch e.Kind {
	case WorkflowTransitioned:
		after := e.Receipt
		if !after.Valid() || !before.SameIssue(after) || after.StatusID != claim.Move.TargetID || after.Status != claim.Move.Target || after.Updated.Before(before.Updated) || after.Digest == before.Digest {
			return false
		}
		s.State = "SUCCEEDED"
	case WorkflowUnconfirmed:
		if e.Receipt != (TicketRevision{}) {
			return false
		}
		s.State, s.Reason = "BLOCKED", "VERIFY_JIRA"
	default:
		return false
	}
	return true
}
