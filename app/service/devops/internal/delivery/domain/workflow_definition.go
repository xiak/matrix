package domain

import (
	"encoding/json"
	"regexp"
	"slices"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
)

// A definition describes work, never the state or authority of an execution.
const MaximumWorkflowDefinitions = 16

var workflowID = regexp.MustCompile("^flow-[a-f0-9]{32}$")

func ValidWorkflowID(id string) bool { return workflowID.MatchString(id) }

// Positions use canvas units, independent of a reader's zoom and viewport.
// Stages are absolute. Cards are relative to their stage, even outside it.
type WorkflowPoint struct {
	X int `json:"x"`
	Y int `json:"y"`
}

type WorkflowLayout struct {
	Position *WorkflowPoint `json:"position,omitempty"`
	Width    int            `json:"width,omitempty"`
	Height   int            `json:"height,omitempty"`
}

func (l *WorkflowLayout) valid() bool {
	if l == nil {
		return true
	}
	if l.Width < 0 || l.Width > 16384 || l.Height < 0 || l.Height > 16384 {
		return false
	}
	if p := l.Position; p != nil {
		return p.X >= -100000 && p.X <= 100000 && p.Y >= -100000 && p.Y <= 100000
	}
	return l.Width > 0 || l.Height > 0
}

func (l *WorkflowLayout) clone() *WorkflowLayout {
	if l == nil {
		return nil
	}
	out := *l
	if l.Position != nil {
		point := *l.Position
		out.Position = &point
	}
	return &out
}

type WorkflowStage struct {
	ID     string          `json:"id"`
	Name   string          `json:"name"`
	Layout *WorkflowLayout `json:"layout,omitempty"`
}

type WorkflowNode struct {
	ID          string          `json:"id"`
	Name        string          `json:"name"`
	Stage       string          `json:"stageId"`
	Kind        string          `json:"kind"`
	KindVersion int             `json:"kindVersion"`
	Needs       []string        `json:"needs"`
	Layout      *WorkflowLayout `json:"layout,omitempty"`
	// Only settings declared by the selected node type may be bound.
	Direction    string            `json:"direction,omitempty"`
	TargetStatus string            `json:"targetStatus,omitempty"`
	Base         string            `json:"base,omitempty"`
	Mode         string            `json:"mode,omitempty"`
	Pipeline     devops.ResourceID `json:"pipelineId,omitempty"`
	// A shared invocation binds an immutable revision. An ordinary INVOKE may follow the active head.
	Revision       *devops.PipelineRevisionReference `json:"pipelineRevision,omitempty"`
	MinimumReviews int                               `json:"minimumReviews,omitempty"`
	TimeoutHours   int                               `json:"timeoutHours,omitempty"`
	ReportType     string                            `json:"reportType,omitempty"`
}

// Codes are permanent discovery identifiers. A saved graph binds the kind
// and version, so sorting or filtering the store cannot change its meaning.
type WorkflowNodeType struct {
	Code         string              `json:"code"`
	Kind         string              `json:"kind"`
	KindVersion  int                 `json:"kindVersion"`
	Category     string              `json:"category"`
	Availability string              `json:"availability"`
	Parameters   []WorkflowParameter `json:"parameters"`
}

type WorkflowParameter struct {
	Name      string   `json:"name"`
	Type      string   `json:"type"`
	Required  bool     `json:"required"`
	Options   []string `json:"options,omitempty"`
	Minimum   int      `json:"minimum,omitempty"`
	Maximum   int      `json:"maximum,omitempty"`
	MaxLength int      `json:"maxLength,omitempty"`
}

// WorkflowNodeTypes returns independent descriptors for the built-in library.
// No URLs, credentials, implementation code or execution grants are distributed.
func WorkflowNodeTypes() []WorkflowNodeType {
	kind := func(code, name, group string, fields ...WorkflowParameter) WorkflowNodeType {
		availability := "MODELING"
		if eventNode(name) {
			availability = "CONDITIONAL"
		}
		return WorkflowNodeType{Code: code, Kind: name, KindVersion: 1, Category: group, Availability: availability, Parameters: append([]WorkflowParameter{}, fields...)}
	}
	choice := func(name string, values ...string) WorkflowParameter {
		return WorkflowParameter{Name: name, Type: "ENUM", Required: true, Options: values}
	}
	integer := func(name string, limit int) WorkflowParameter {
		return WorkflowParameter{Name: name, Type: "INTEGER", Required: true, Minimum: 1, Maximum: limit}
	}
	return []WorkflowNodeType{
		kind("WF-001", "JIRA_SYNC", "INTEGRATION", choice("direction", "PULL", "PUSH")),
		kind("WF-002", "JIRA_TRANSITION", "INTEGRATION", WorkflowParameter{Name: "targetStatus", Type: "TEXT", Required: true, MaxLength: 64}),
		kind("WF-003", "SHADOW_BRANCH", "SOURCE", choice("base", "TARGET", "SOURCE")),
		kind("WF-004", "SOURCE_CHECK", "SOURCE"),
		kind("WF-005", "PIPELINE", "EXECUTION", choice("mode", "OBSERVE", "INVOKE"), WorkflowParameter{Name: "pipelineId", Type: "PIPELINE"}),
		kind("WF-006", "JOINT_TEST", "EXECUTION"),
		kind("WF-007", "CODE_REVIEW", "GATE", integer("minimumReviews", 8)),
		kind("WF-008", "SECURITY_CHECK", "GATE", choice("reportType", "STATIC_ANALYSIS", "DEPENDENCY_RISK")),
		kind("WF-009", "EXECUTION_ORIGIN", "GATE"),
		kind("WF-010", "APPROVAL", "GATE", integer("timeoutHours", 168)),
		kind("WF-011", "JOIN", "CONTROL"),
	}
}

func (n WorkflowNode) valid(types []WorkflowNodeType) bool {
	if !nodeName.MatchString(n.ID) || !validProjectText(n.Name, 64, false) || n.Needs == nil || len(n.Needs) > 8 || !n.Layout.valid() {
		return false
	}
	k := slices.IndexFunc(types, func(t WorkflowNodeType) bool { return n.Kind == t.Kind && n.KindVersion == t.KindVersion })
	if k < 0 {
		return false
	}
	if n.Revision != nil && (n.Kind != "PIPELINE" || n.Mode != "INVOKE" || n.Pipeline == "" || devops.ValidatePipelineRevisionReference(*n.Revision) != nil) {
		return false
	}
	// Consume only the declared fields on this local copy.
	for _, p := range types[k].Parameters {
		switch p.Name {
		case "direction":
			if !slices.Contains(p.Options, n.Direction) {
				return false
			}
			n.Direction = ""
		case "targetStatus":
			if !validProjectText(n.TargetStatus, p.MaxLength, false) {
				return false
			}
			n.TargetStatus = ""
		case "base":
			if !slices.Contains(p.Options, n.Base) {
				return false
			}
			n.Base = ""
		case "mode":
			if !slices.Contains(p.Options, n.Mode) {
				return false
			}
			n.Mode = ""
		case "pipelineId":
			if (p.Required || n.Pipeline != "") && devops.ValidateID("pipelineId", string(n.Pipeline)) != nil {
				return false
			}
			n.Pipeline = ""
		case "minimumReviews":
			if n.MinimumReviews < p.Minimum || n.MinimumReviews > p.Maximum {
				return false
			}
			n.MinimumReviews = 0
		case "timeoutHours":
			if n.TimeoutHours < p.Minimum || n.TimeoutHours > p.Maximum {
				return false
			}
			n.TimeoutHours = 0
		case "reportType":
			if !slices.Contains(p.Options, n.ReportType) {
				return false
			}
			n.ReportType = ""
		default:
			return false
		}
	}
	return n.Mode == "" && n.Pipeline == "" && n.Direction == "" && n.Base == "" && n.TargetStatus == "" && n.MinimumReviews == 0 && n.TimeoutHours == 0 && n.ReportType == ""
}

type WorkflowGraph struct {
	Stages []WorkflowStage `json:"stages"`
	Nodes  []WorkflowNode  `json:"nodes"`
}

func (g WorkflowGraph) clone() WorkflowGraph {
	g.Stages = slices.Clone(g.Stages)
	for i := range g.Stages {
		g.Stages[i].Layout = g.Stages[i].Layout.clone()
	}
	g.Nodes = slices.Clone(g.Nodes)
	for i := range g.Nodes {
		if g.Nodes[i].Revision != nil {
			pin := *g.Nodes[i].Revision
			g.Nodes[i].Revision = &pin
		}
		g.Nodes[i].Needs = slices.Clone(g.Nodes[i].Needs)
		g.Nodes[i].Layout = g.Nodes[i].Layout.clone()
	}
	return g
}

func (g WorkflowGraph) Pipelines() []devops.ResourceID {
	var ids []devops.ResourceID
	for _, n := range g.Nodes {
		if n.Pipeline != "" {
			ids = append(ids, n.Pipeline)
		}
	}
	slices.Sort(ids)
	return slices.Compact(ids)
}

// Stage order bounds the DAG. It never adds an implicit edge between two
// neighboring columns. With strict forward edges a single sink is reachable
// from every node, including parallel roots and branches of different depths.
func (g WorkflowGraph) Valid(activate bool) bool {
	if len(g.Stages) < 1 || len(g.Stages) > 12 || g.Nodes == nil || len(g.Nodes) > 48 {
		return false
	}
	stages, names := map[string]int{}, map[string]bool{}
	for i, s := range g.Stages {
		if !nodeName.MatchString(s.ID) || stages[s.ID] != 0 || names[s.Name] || !validProjectText(s.Name, 64, false) || !s.Layout.valid() {
			return false
		}
		stages[s.ID], names[s.Name] = i+1, true
	}
	rank, used, parents := map[string]int{}, map[string]bool{}, map[string]bool{}
	types := WorkflowNodeTypes()
	edges := 0
	pins := map[devops.ResourceID]devops.PipelineRevisionReference{}
	for _, n := range g.Nodes {
		if n.Revision != nil {
			if pin, exists := pins[n.Pipeline]; exists && pin != *n.Revision {
				return false
			}
			pins[n.Pipeline] = *n.Revision
		}
		if !n.valid(types) || stages[n.Stage] == 0 || rank[n.ID] != 0 {
			return false
		}
		rank[n.ID], used[n.Stage] = stages[n.Stage], true
		edges += len(n.Needs)
		if edges > 128 || activate && (rank[n.ID] > 1 && len(n.Needs) == 0 || n.Kind == "JOIN" && len(n.Needs) < 2) {
			return false
		}
	}
	for _, n := range g.Nodes {
		for i, id := range n.Needs {
			if rank[id] == 0 || rank[id] >= rank[n.ID] || slices.Contains(n.Needs[:i], id) {
				return false
			}
			parents[id] = true
		}
	}
	return !activate || len(used) == len(g.Stages) && len(rank)-len(parents) == 1
}

type WorkflowVersion struct {
	Version uint64 `json:"version"`
	Digest  string `json:"digest"`
}
type WorkflowSummary struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Subject  string `json:"subject"`
	Revision uint64 `json:"revision"`
	WorkflowVersion
	Active     *WorkflowVersion `json:"active,omitempty"`
	Action     string           `json:"action"`
	Actor      string           `json:"actorId"`
	RecordedAt time.Time        `json:"recordedAt"`
}
type WorkflowDefinition struct {
	Scope   devops.ResourceScope `json:"scope"`
	Project devops.ResourceID    `json:"projectId"`
	WorkflowSummary
	Graph WorkflowGraph `json:"graph"`
}
type WorkflowCommand struct {
	Action   string         `json:"action"`
	Expected *uint64        `json:"expectedRevision"`
	ID       string         `json:"id,omitempty"`
	Name     string         `json:"name,omitempty"`
	Subject  string         `json:"subject,omitempty"`
	Graph    *WorkflowGraph `json:"graph,omitempty"`
	Digest   string         `json:"digest,omitempty"`
}

func workflowSubject(s string) bool { return s == "CHANGE" || s == "REQUIREMENT" || s == "RELEASE" }

func (c WorkflowCommand) Valid() bool {
	if c.Expected == nil || *c.Expected >= devops.MaximumContractInteger {
		return false
	}
	switch c.Action {
	case "SAVE":
		return (*c.Expected == 0 && c.ID == "" || *c.Expected > 0 && ValidWorkflowID(c.ID)) &&
			validProjectText(c.Name, 64, false) && workflowSubject(c.Subject) && c.Graph != nil && c.Graph.Valid(false) && c.Digest == ""
	case "ACTIVATE":
		return *c.Expected > 0 && ValidWorkflowID(c.ID) && c.Name == "" && c.Subject == "" && c.Graph == nil && devops.ValidateDigest("digest", c.Digest) == nil
	}
	return false
}

func workflowIdentity(tenant devops.TenantID, project devops.ResourceID, name string) string {
	b, _ := json.Marshal([]string{string(tenant), string(project), name})
	return "flow-" + ContentDigest(b)[7:39]
}

func (d WorkflowDefinition) fingerprint() string {
	b, _ := json.Marshal([]any{d.Scope, d.Project, d.ID, d.Name, d.Subject, d.Version, d.Graph})
	return ContentDigest(b)
}

func (d WorkflowDefinition) ValidFor(tenant devops.TenantID, project devops.ResourceID) bool {
	if d.Scope.TenantID != tenant || d.Project != project || !validProjectText(d.Name, 64, false) ||
		d.ID != workflowIdentity(tenant, project, d.Name) || !workflowSubject(d.Subject) ||
		d.Version == 0 || d.Version > d.Revision || d.Revision > devops.MaximumContractInteger ||
		d.RecordedAt.IsZero() || d.RecordedAt.Location() != time.UTC ||
		devops.ValidateSubjectRef(devops.SubjectRef{Kind: devops.SubjectUser, ID: d.Actor}) != nil ||
		!d.Graph.Valid(d.Action == "ACTIVATE") || d.Digest != d.fingerprint() {
		return false
	}
	if d.Active == nil {
		return d.Action == "SAVE" && d.Revision == d.Version
	}
	if d.Active.Version == 0 || d.Revision <= d.Version || d.Revision-d.Version > d.Active.Version ||
		devops.ValidateDigest("digest", d.Active.Digest) != nil {
		return false
	}
	return d.Action == "ACTIVATE" && *d.Active == d.WorkflowVersion ||
		d.Action == "SAVE" && d.Active.Version < d.Version && d.Active.Digest != d.Digest
}

// ComparisonRevision addresses an immutable record, not the latest head.
// Saving increments both counters. Activation adds just one record to the
// same version, and all records after the last activation are saves.
func (d WorkflowSummary) ComparisonRevision(basis string) (uint64, bool) {
	if d.Version < 2 || d.Revision < d.Version {
		return 0, false
	}
	switch basis {
	case "previous":
		if d.Action == "ACTIVATE" && d.Revision > d.Version {
			return d.Revision - 2, true
		}
		if d.Action == "SAVE" {
			return d.Revision - 1, true
		}
	case "active":
		if d.Action == "SAVE" && d.Active != nil && d.Active.Version > 0 && d.Active.Version < d.Version && d.Revision > d.Version {
			return d.Revision - d.Version + d.Active.Version, true
		}
	}
	return 0, false
}

// MatchesBaseline checks the relation between two independently validated
// records. In particular a save cannot substitute for the activation receipt.
func (d WorkflowSummary) MatchesBaseline(basis string, base WorkflowSummary) bool {
	revision, ok := d.ComparisonRevision(basis)
	if !ok || base.Revision != revision || base.ID != d.ID || base.Name != d.Name || base.Subject != d.Subject || base.Digest == d.Digest {
		return false
	}
	if basis == "active" {
		return base.Action == "ACTIVATE" && base.WorkflowVersion == *d.Active
	}
	if base.Version != d.Version-1 {
		return false
	}
	// A save carries forward the exact activation of its predecessor.
	return d.Action == "ACTIVATE" || d.Active == nil && base.Active == nil ||
		d.Active != nil && base.Active != nil && *d.Active == *base.Active
}

// Apply appends a decision. Activation pins the selected version without
// creating a new definition or acquiring a pipeline execution grant.
func (d WorkflowDefinition) Apply(tenant devops.TenantID, project devops.ResourceID, actor devops.SubjectRef, c WorkflowCommand, at time.Time) (WorkflowDefinition, error) {
	var zero WorkflowDefinition
	if !c.Valid() || at.IsZero() {
		return zero, ErrInvalidFlow
	}
	if actor.Kind != devops.SubjectUser || devops.ValidateSubjectRef(actor) != nil {
		return zero, ErrPublicationDenied
	}
	if d.Revision != *c.Expected || d.ID != c.ID || d.Revision > 0 && !d.ValidFor(tenant, project) {
		return zero, ErrFlowConflict
	}
	if d.Revision == 0 {
		d = WorkflowDefinition{Scope: devops.ResourceScope{TenantID: tenant}, Project: project}
		d.ID, d.Name, d.Subject = workflowIdentity(tenant, project, c.Name), c.Name, c.Subject
	}
	if c.Action == "SAVE" {
		if c.Name != d.Name || c.Subject != d.Subject {
			return zero, ErrFlowConflict
		}
		d.Graph = c.Graph.clone()
		if d.Active != nil {
			active := *d.Active
			d.Active = &active
		}
		if d.Version > 0 && d.fingerprint() == d.Digest {
			return zero, ErrFlowConflict
		}
		d.Version++
		d.Digest = d.fingerprint()
	} else {
		if d.Action != "SAVE" || d.Digest != c.Digest {
			return zero, ErrFlowConflict
		}
		if !d.Graph.Valid(true) {
			return zero, ErrInvalidFlow
		}
		d.Graph = d.Graph.clone()
		active := d.WorkflowVersion
		d.Active = &active
	}
	d.Revision++
	d.Action, d.Actor, d.RecordedAt = c.Action, actor.ID, at.UTC()
	return d, nil
}
