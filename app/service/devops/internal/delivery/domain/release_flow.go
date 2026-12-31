package domain

import (
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	devops "github.com/xiak/matrix/api/devops/v1"
)

// ReleaseGraph is deliberately restricted. Evidence sources form one parallel
// wave. Every successful path joins the complete wave and crosses a human gate.
type ReleaseGraph struct {
	PlanRequired bool          `json:"planRequired,omitempty"`
	Nodes        []ReleaseNode `json:"nodes"`
	Edges        []ReleaseEdge `json:"edges"`
}
type ReleaseNode struct {
	ID              string            `json:"id"`
	Kind            string            `json:"kind"`
	X               int               `json:"x"`
	Y               int               `json:"y"`
	Pipeline        devops.ResourceID `json:"pipelineId,omitempty"`
	Condition       string            `json:"condition,omitempty"`
	Task            *TeamTaskRef      `json:"task,omitempty"`
	InventoryPolicy string            `json:"inventoryPolicy,omitempty"`
}
type ReleaseEdge struct {
	From string `json:"from"`
	To   string `json:"to"`
	On   string `json:"on,omitempty"`
}

var (
	ErrInvalidFlow  = errors.New("invalid release flow")
	ErrFlowConflict = errors.New("release evidence or version changed")
	nodeName        = regexp.MustCompile("^[a-zA-Z][a-zA-Z0-9_-]{0,31}$")
)

func (g ReleaseGraph) Pipelines() []devops.ResourceID {
	var ids []devops.ResourceID
	for _, n := range g.Nodes {
		if n.Pipeline != "" {
			ids = append(ids, n.Pipeline)
		}
	}
	slices.Sort(ids)
	return slices.Compact(ids)
}

const (
	requireInventory    = "REQUIRE_INVENTORY_V1"
	noLocalReplacements = "NO_LOCAL_REPLACEMENTS_V1"
)

// InventoryNode returns the single policy governing the whole batch.
func (g *ReleaseGraph) InventoryNode() ReleaseNode {
	if g != nil {
		for _, n := range g.Nodes {
			if n.Kind == "INVENTORY_CHECK" {
				return n
			}
		}
	}
	return ReleaseNode{}
}

func (g ReleaseGraph) clone() ReleaseGraph {
	g.Nodes = slices.Clone(g.Nodes)
	g.Edges = slices.Clone(g.Edges)
	for i, n := range g.Nodes {
		if n.Task != nil {
			ref := *n.Task
			g.Nodes[i].Task = &ref
		}
	}
	return g
}

// PlanTasks keeps graph order. It is also the evaluation and receipt order.
func (g ReleaseGraph) PlanTasks() []TeamTaskRef {
	var refs []TeamTaskRef
	for _, n := range g.Nodes {
		if n.Task != nil {
			refs = append(refs, *n.Task)
		}
	}
	return refs
}

// ValidateTasks is called within the same project snapshot as the write.
// A draft may still be missing one or more of the required repositories.
func (g ReleaseGraph) ValidateTasks(tenant devops.TenantID, project devops.ResourceID, tasks []TeamTask, complete bool) error {
	if err := checkActiveTasks(tenant, project, g.PlanTasks(), tasks); err != nil {
		return err
	}
	if complete && len(tasks) > 0 {
		count := len(g.Pipelines())
		for _, t := range tasks {
			if t.Active.MinimumPipelines > count {
				return ErrInvalidFlow
			}
		}
	}
	return nil
}

func (g ReleaseGraph) Validate(activate bool) error {
	if len(g.Nodes) == 0 || len(g.Nodes) > 17 || g.Edges == nil || len(g.Edges) > 32 {
		return ErrInvalidFlow
	}
	nodes := make(map[string]ReleaseNode)
	count := make(map[string]int)
	for _, n := range g.Nodes {
		if !nodeName.MatchString(n.ID) || nodes[n.ID].ID != "" || n.X < 0 || n.Y < 0 || n.X > 4096 || n.Y > 4096 {
			return ErrInvalidFlow
		}
		if n.Kind != "VERIFY" && n.Pipeline != "" || n.Kind != "CONDITION" && n.Condition != "" || (n.Kind == "PLAN_CHECK") != (n.Task != nil) ||
			n.Kind != "INVENTORY_CHECK" && n.InventoryPolicy != "" {
			return ErrInvalidFlow
		}
		switch n.Kind {
		case "INVENTORY_CHECK":
			if count[n.Kind] > 0 || n.InventoryPolicy != requireInventory && n.InventoryPolicy != noLocalReplacements {
				return ErrInvalidFlow
			}
		case "PLAN_CHECK":
			if !g.PlanRequired {
				return ErrInvalidFlow
			}
		case "VERIFY":
			if (activate || n.Pipeline != "") && devops.ValidateID("pipelineId", string(n.Pipeline)) != nil {
				return ErrInvalidFlow
			}
		case "CONDITION":
			if n.Condition != "HAS_RETRY" && n.Condition != "ALL_FIRST_PASS" {
				return ErrInvalidFlow
			}
		case "APPROVAL", "RELEASE", "STOP":
		default:
			return ErrInvalidFlow
		}
		count[n.Kind]++
		nodes[n.ID] = n
	}
	if !validTaskRefs(g.PlanTasks()) {
		return ErrInvalidFlow
	}
	next := make(map[string]map[string]string)
	incoming := make(map[string]int)
	for _, e := range g.Edges {
		a, b := nodes[e.From], nodes[e.To]
		if a.ID == "" || b.ID == "" || a.ID == b.ID || next[e.From][e.On] != "" {
			return ErrInvalidFlow
		}
		if a.Kind == "CONDITION" {
			if e.On != "TRUE" && e.On != "FALSE" {
				return ErrInvalidFlow
			}
		} else if e.On != "" {
			return ErrInvalidFlow
		}
		if next[e.From] == nil {
			next[e.From] = map[string]string{}
		}
		next[e.From][e.On] = e.To
		incoming[e.To]++
	}
	if !activate {
		return nil
	}
	roots := count["VERIFY"]
	if roots < 2 || roots > 8 || len(g.Pipelines()) != roots || count["CONDITION"] > 1 || count["RELEASE"] != 1 || count["APPROVAL"] < 1 {
		return ErrInvalidFlow
	}
	roots += count["PLAN_CHECK"] + count["INVENTORY_CHECK"]
	var join string
	for _, n := range g.Nodes {
		out, in := next[n.ID], incoming[n.ID]
		switch n.Kind {
		case "VERIFY", "PLAN_CHECK", "INVENTORY_CHECK":
			if in != 0 || len(out) != 1 || join != "" && join != out[""] {
				return ErrInvalidFlow
			}
			join = out[""]
		case "CONDITION":
			if in != roots || len(out) != 2 || out["TRUE"] == out["FALSE"] {
				return ErrInvalidFlow
			}
			for _, v := range out {
				if k := nodes[v].Kind; k != "APPROVAL" && k != "STOP" {
					return ErrInvalidFlow
				}
			}
		case "APPROVAL":
			if in == 0 || len(out) != 1 || nodes[out[""]].Kind != "RELEASE" {
				return ErrInvalidFlow
			}
		case "STOP", "RELEASE":
			if in == 0 || len(out) != 0 {
				return ErrInvalidFlow
			}
		}
	}
	if count["CONDITION"] == 0 && nodes[join].Kind != "APPROVAL" || count["CONDITION"] == 1 && nodes[join].Kind != "CONDITION" {
		return ErrInvalidFlow
	}
	return nil
}

// ReleasePlan pins the complete set of current requirements for one project
// release. Times are UTC and the close is exclusive.
type ReleasePlan struct {
	Release      string               `json:"release"`
	OpensAt      time.Time            `json:"opensAt"`
	ClosesAt     time.Time            `json:"closesAt"`
	Requirements []PlannedRequirement `json:"requirements"`
}

type PlannedRequirement struct {
	ID      string `json:"id"`
	Version uint64 `json:"version"`
}

const MaximumPlannedRequirements = 20
const MaximumReleaseInputs = 8

func validPlanTime(t time.Time) bool {
	return t.Location() == time.UTC && t.Nanosecond() == 0 && t.Year() >= 2000 && t.Year() <= 9999
}

func (p ReleasePlan) valid() bool {
	if !ValidRequirementRelease(p.Release) || !PlatformPlanLimits().Allows(len(p.Requirements), p.OpensAt, p.ClosesAt) {
		return false
	}
	if !validPlanTime(p.OpensAt) || !validPlanTime(p.ClosesAt) {
		return false
	}
	var last string
	for _, r := range p.Requirements {
		if !ValidRequirementID(r.ID) || r.ID <= last || r.Version == 0 || r.Version > devops.MaximumContractInteger {
			return false
		}
		last = r.ID
	}
	return true
}

// PlanTaskDigest seals the task evidence for every tracked member in the
// same order as the complete, version-pinned release plan.
func PlanTaskDigest(heads []Requirement) string {
	var receipts []string
	for _, r := range heads {
		if r.TaskGate != nil {
			receipts = append(receipts, r.TaskGate.Digest)
		}
	}
	if len(receipts) == 0 {
		return ""
	}
	b, _ := json.Marshal(receipts)
	return ContentDigest(b)
}

func (p ReleasePlan) Current(tenant devops.TenantID, project devops.ResourceID, heads []Requirement, checks ...ReleasePlanCheck) bool {
	if !p.valid() || len(p.Requirements) != len(heads) {
		return false
	}
	for i, r := range heads {
		if r.Scope.TenantID != tenant || r.Project != project || r.Release != p.Release || !p.meets(planReview, r) ||
			r.ID != p.Requirements[i].ID || r.Version != p.Requirements[i].Version || !r.TaskGate.Allows(r.Version) ||
			!p.meets(planWindow, r) || !p.meets(planChanges, r) {
			return false
		}
		// At later gates reproduce the exact per-requirement outcome from
		// the frozen predicate. Never look up a mutable version by name.
		if len(checks) > 0 {
			count := linkedPipelines(r)
			for _, check := range checks {
				if (count < check.MinimumPipelines) != slices.Contains(check.FailedIDs, r.ID) {
					return false
				}
			}
		}
	}
	return true
}

// Several requirements can share an input. No input outside the verified
// wave may ride along, and no repository may ship without a reviewed change.
func (p ReleasePlan) covers(heads []Requirement, members []ReleaseMember) bool {
	wanted := make(map[RequirementChange]bool, len(members))
	for _, m := range members {
		if devops.ValidateDigest("inputDigest", m.Input) != nil {
			return false
		}
		wanted[RequirementChange{Pipeline: m.Pipeline, Run: m.Run, InputDigest: m.Input}] = false
	}
	for _, r := range heads {
		for _, link := range r.Changes {
			if _, ok := wanted[link]; !ok {
				return false
			}
			wanted[link] = true
		}
	}
	for _, covered := range wanted {
		if !covered {
			return false
		}
	}
	return true
}

// A plan check is a completed, bounded predicate over the same requirement
// revisions as the batch. Never consult today's task catalog to explain it.
type ReleasePlanCheck struct {
	NodeID string `json:"nodeId"`
	PlanTaskResult
	Name             string `json:"name"`
	MinimumPipelines int    `json:"minimumPipelines"`
	InputDigest      string `json:"inputDigest"`
}

func (f *ReleaseFlow) runPlanChecks(tenant devops.TenantID, heads []Requirement, tasks []TeamTask) error {
	refs := f.Graph.PlanTasks()
	if len(refs) == 0 {
		return nil
	}
	p := f.Plan
	request := PlanCheckRequest{Release: p.Release, OpensAt: p.OpensAt, ClosesAt: p.ClosesAt, Tasks: PlanTaskVersions(), TeamTasks: refs}
	report, err := request.Check(tenant, f.Project, *f.PlanPolicy, heads, tasks...)
	if err != nil {
		return err
	}
	if report.Status != "PASSED" && report.Status != "BLOCKED" || !slices.Equal(report.Requirements, p.Requirements) {
		return ErrFlowConflict
	}
	for _, n := range f.Graph.Nodes {
		if n.Task == nil {
			continue
		}
		i := len(f.PlanChecks)
		check := report.Checks[len(request.Tasks)+i]
		f.PlanChecks = append(f.PlanChecks, ReleasePlanCheck{NodeID: n.ID, PlanTaskResult: check, Name: tasks[i].Name,
			MinimumPipelines: tasks[i].Active.MinimumPipelines, InputDigest: report.InputDigest})
		if check.Status == "BLOCKED" {
			f.State = "BLOCKED"
		}
	}
	return nil
}

// ValidPlanChecks verifies stored facts using the frozen policy, graph and
// requirement keys. A new catalog revision cannot rewrite an earlier decision.
func (f ReleaseFlow) ValidPlanChecks(tenant devops.TenantID) bool {
	if f.Graph == nil || f.Digest == "" {
		return f.PlanChecks == nil
	}
	refs := f.Graph.PlanTasks()
	if len(refs) == 0 {
		return f.PlanChecks == nil
	}
	if len(f.PlanChecks) != len(refs) || f.Plan == nil || !f.Plan.valid() || f.PlanPolicy == nil || !f.PlanPolicy.ValidFor(tenant, f.Project) {
		return false
	}
	expected := f.Plan.checkDigest(f.PlanPolicy.Digest, PlanTaskVersions(), refs, f.TaskDigest)
	count := len(f.Graph.Pipelines())
	idx := 0
	for _, n := range f.Graph.Nodes {
		if n.Task == nil {
			continue
		}
		c := f.PlanChecks[idx]
		idx++
		t := TeamTask{Scope: devops.ResourceScope{TenantID: tenant}, Project: f.Project}
		v := TeamTaskVersion{TeamTaskRef: *n.Task, MinimumPipelines: c.MinimumPipelines}
		if c.NodeID != n.ID || c.ID != v.ID || c.Version != v.Version || c.DefinitionDigest != v.DefinitionDigest ||
			c.InputDigest != expected || !validProjectText(c.Name, 64, false) || taskID(tenant, f.Project, c.Name) != c.ID ||
			c.MinimumPipelines < 1 || c.MinimumPipelines > count || t.definition(v) != v.DefinitionDigest || c.FailedIDs == nil {
			return false
		}
		if len(c.FailedIDs) == 0 {
			if c.Status != "PASSED" {
				return false
			}
			continue
		}
		if f.State != "BLOCKED" || c.Status != "BLOCKED" {
			return false
		}
		missing := c.FailedIDs
		for _, r := range f.Plan.Requirements {
			if len(missing) > 0 && r.ID == missing[0] {
				missing = missing[1:]
			}
		}
		if len(missing) > 0 {
			return false
		}
	}
	return true
}

func (f ReleaseFlow) PlanStatus(state string, now time.Time) string {
	switch {
	case f.Plan == nil:
		return ""
	case state == "SUCCEEDED":
		return "COMPLETED"
	case !now.Before(f.Expires) || !now.Before(f.Plan.ClosesAt):
		return "EXPIRED"
	case !f.PlanVerified:
		return "CHANGED"
	case now.Before(f.Plan.OpensAt):
		return "UPCOMING"
	default:
		return "OPEN"
	}
}

type ReleaseInput struct {
	Pipeline devops.ResourceID `json:"pipelineId"`
	Run      devops.ResourceID `json:"runId"`
}
type ReleaseCommand struct {
	TeamTasks []TeamTaskRef  `json:"teamTasks,omitempty"`
	Plan      *ReleasePlan   `json:"plan,omitempty"`
	Action    string         `json:"action"`
	Expected  *uint64        `json:"expectedVersion"`
	Graph     *ReleaseGraph  `json:"graph,omitempty"`
	Inputs    []ReleaseInput `json:"inputs,omitempty"`
	Digest    string         `json:"digest,omitempty"`
	Reason    string         `json:"reason,omitempty"`

	// SAVE only. The server resolves the name and verifies the whole graph.
	Template *ReleaseTemplateRef `json:"template,omitempty"`
}

func (c ReleaseCommand) Validate() error {
	if (c.Action == "REPIN") != (c.TeamTasks != nil) || !validTaskRefs(c.TeamTasks) {
		return ErrInvalidFlow
	}
	if c.Template != nil && (c.Action != "SAVE" || !c.Template.valid()) {
		return ErrInvalidFlow
	}
	if c.Plan != nil && (c.Action != "START" || !c.Plan.valid()) {
		return ErrInvalidFlow
	}
	if c.Expected == nil || *c.Expected >= devops.MaximumContractInteger || (c.Action == "SAVE") != (c.Graph != nil) || (c.Action == "START") != (c.Inputs != nil) {
		return ErrInvalidFlow
	}
	needDigest, needReason := false, false
	switch c.Action {
	case "SAVE":
		if err := c.Graph.Validate(c.Template != nil); err != nil {
			return err
		}
	case "REPIN":
		needReason = true
	case "ACTIVATE", "DEACTIVATE", "RESET":
	case "START":
		if len(c.Inputs) < 2 || len(c.Inputs) > MaximumReleaseInputs {
			return ErrInvalidFlow
		}
		for _, v := range c.Inputs {
			if devops.ValidateID("pipelineId", string(v.Pipeline)) != nil || devops.ValidateID("runId", string(v.Run)) != nil {
				return ErrInvalidFlow
			}
		}
	case "RELEASE":
		needDigest = true
	case "APPROVE", "REJECT", "CANCEL":
		needDigest, needReason = true, true
	default:
		return ErrInvalidFlow
	}
	if needDigest != (c.Digest != "") || needDigest && devops.ValidateDigest("digest", c.Digest) != nil || needReason != (c.Reason != "") ||
		c.Reason != strings.TrimSpace(c.Reason) || utf8.RuneCountInString(c.Reason) > 240 || strings.IndexFunc(c.Reason, unicode.IsControl) >= 0 {
		return ErrInvalidFlow
	}
	return nil
}

// ReleaseMember is the verified, immutable identity of one candidate. The
// execution target's preconditions are part of the approval, not UI input.
type ReleaseMember struct {
	Input      string            `json:"inputDigest,omitempty"`
	Pipeline   devops.ResourceID `json:"pipelineId"`
	Repository string            `json:"repository"`
	SourceID   string            `json:"sourceId"`
	Revision   string            `json:"revisionDigest"`
	Run        devops.ResourceID `json:"runId,omitempty"`
	Commit     string            `json:"mergeCommit,omitempty"`
	Manifest   string            `json:"manifestDigest,omitempty"`
	ArtifactID string            `json:"artifactId,omitempty"`
	Attempt    uint64            `json:"attempt,omitempty"`
	Phase      string            `json:"phase"`
	Target     DeliveryTarget    `json:"target"`
	// Only an inventory gate freezes publication evidence. Keep members
	// comparable so review and deployment check the same immutable facts.
	SignatureDigest   string `json:"signatureDigest,omitempty"`
	InventoryPresent  bool   `json:"inventoryPresent,omitempty"`
	LocalReplacements int    `json:"localReplacements,omitempty"`
}

type ReleaseFlow struct {
	TaskDigest string `json:"taskDigest,omitempty"`
	// Loaded from the append-only project policy and review receipt. Neither
	// belongs in the signed candidate set or a client-supplied document.
	Enforced       bool               `json:"-"`
	ReviewDecision string             `json:"-"`
	Project        devops.ResourceID  `json:"projectId"`
	Version        uint64             `json:"version"`
	State          string             `json:"state"`
	Graph          *ReleaseGraph      `json:"graph,omitempty"`
	Author         string             `json:"author,omitempty"`
	ActivatedBy    string             `json:"activatedBy,omitempty"`
	StartedBy      string             `json:"startedBy,omitempty"`
	ApprovedBy     string             `json:"approvedBy,omitempty"`
	Reason         string             `json:"reason,omitempty"`
	Digest         string             `json:"digest,omitempty"`
	Expires        time.Time          `json:"expiresAt,omitzero"`
	Members        []ReleaseMember    `json:"members,omitempty"`
	Plan           *ReleasePlan       `json:"plan,omitempty"`
	PlanPolicy     *PlanPolicy        `json:"planPolicy,omitempty"`
	PlanChecks     []ReleasePlanCheck `json:"planChecks,omitempty"`

	// Part of the frozen batch. Omission preserves the digest of prior batches.
	Template *ReleaseTemplateOrigin `json:"template,omitempty"`

	// Never persisted. A fresh snapshot must establish this at every gate.
	PlanVerified bool `json:"-"`
}

type ReleaseInventoryCheck struct {
	NodeID string                 `json:"nodeId"`
	Policy string                 `json:"policy"`
	Status string                 `json:"status"`
	Items  []ReleaseInventoryItem `json:"items"`
}

type ReleaseInventoryItem struct {
	Pipeline          devops.ResourceID `json:"pipelineId"`
	Run               devops.ResourceID `json:"runId"`
	Manifest          string            `json:"manifestDigest"`
	SignatureDigest   string            `json:"signatureDigest"`
	Status            string            `json:"status"`
	Reason            string            `json:"reason"`
	LocalReplacements *int              `json:"localReplacements,omitempty"`
}

// Derive the decision from the versioned policy and frozen evidence. Neither
// the current pipeline nor a second, independently writable report is needed.
func (m ReleaseMember) inventoryReason(policy string) string {
	if !m.InventoryPresent {
		return "NO_INVENTORY"
	}
	if policy == noLocalReplacements && m.LocalReplacements > 0 {
		return "LOCAL_REPLACEMENT"
	}
	return "VERIFIED"
}

func (f ReleaseFlow) InventoryCheck() *ReleaseInventoryCheck {
	n := f.Graph.InventoryNode()
	if n.ID == "" || f.Digest == "" {
		return nil
	}
	report := &ReleaseInventoryCheck{NodeID: n.ID, Policy: n.InventoryPolicy, Status: "PASSED"}
	for _, m := range f.Members {
		item := ReleaseInventoryItem{Pipeline: m.Pipeline, Run: m.Run, Manifest: m.Manifest, SignatureDigest: m.SignatureDigest,
			Reason: m.inventoryReason(report.Policy), Status: "PASSED"}
		if m.InventoryPresent {
			item.LocalReplacements = &m.LocalReplacements
		}
		if item.Reason != "VERIFIED" {
			item.Status, report.Status = "BLOCKED", "BLOCKED"
		}
		report.Items = append(report.Items, item)
	}
	return report
}

func (f ReleaseFlow) ValidInventory() bool {
	policy := f.Graph.InventoryNode().InventoryPolicy
	if policy != "" && f.Digest != "" && !f.Graph.accepts(f.Members) {
		return false
	}
	for _, m := range f.Members {
		if policy == "" {
			if m.SignatureDigest != "" || m.InventoryPresent || m.LocalReplacements != 0 {
				return false
			}
			continue
		}
		if f.Digest == "" || devops.ValidateDigest("signatureDigest", m.SignatureDigest) != nil ||
			m.LocalReplacements < 0 || m.LocalReplacements > MaxLinkedModules || !m.InventoryPresent && m.LocalReplacements != 0 ||
			m.inventoryReason(policy) != "VERIFIED" && f.State != "BLOCKED" {
			return false
		}
	}
	return true
}

// IndependentReviewer applies to both the task list and the write gate.
func (f ReleaseFlow) IndependentReviewer(actor devops.SubjectRef) bool {
	return actor.Kind == devops.SubjectUser && devops.ValidateSubjectRef(actor) == nil &&
		actor.ID != f.Author && actor.ID != f.ActivatedBy && actor.ID != f.StartedBy
}

func (f ReleaseFlow) Controls(id devops.ResourceID) bool {
	return f.State != "DRAFT" && f.Graph != nil && slices.Contains(f.Graph.Pipelines(), id)
}

func (f ReleaseFlow) branch() (string, bool) {
	var retry bool
	for _, m := range f.Members {
		retry = retry || m.Attempt > 1
	}
	for _, n := range f.Graph.Nodes {
		if n.Kind != "CONDITION" {
			continue
		}
		for _, e := range f.Graph.Edges {
			if e.From == n.ID && (e.On == "TRUE") == ((n.Condition == "HAS_RETRY") == retry) {
				for _, to := range f.Graph.Nodes {
					if to.ID == e.To {
						return e.To, to.Kind == "STOP"
					}
				}
			}
		}
	}
	return "", false
}

// Re-evaluate time and external delivery facts on every read. No timer
// process, browser or runner is trusted to mark the batch complete.
func (f ReleaseFlow) Current(now time.Time, current []ReleaseMember) string {
	switch f.State {
	case "WAITING_APPROVAL", "APPROVED":
		if !now.Before(f.Expires) {
			return "EXPIRED"
		}
		if f.Plan != nil && !f.PlanVerified || !slices.Equal(current, f.Members) {
			return "BLOCKED"
		}
	case "RELEASING":
		if len(f.Members) == 0 || len(f.Members) != len(current) {
			return "FAILED"
		}
		done := true
		for i, want := range f.Members {
			have := current[i]
			phase := have.Phase
			have.Phase = want.Phase
			if have != want {
				return "FAILED"
			}
			switch phase {
			case string(Deployed):
			case string(Published):
				if !now.Before(f.Expires) || f.Plan != nil && f.PlanStatus(f.State, now) != "OPEN" {
					return "FAILED"
				}
				done = false
			case string(Deploying):
				done = false
			default:
				return "FAILED"
			}
		}
		if done {
			return "SUCCEEDED"
		}
	}
	return f.State
}

func (f ReleaseFlow) checksum(tenant devops.TenantID) string {
	// Include version of the start command, actor, tenant and graph. The digest
	// remains fixed throughout review, even across separate browser sessions.
	data, _ := json.Marshal(struct {
		Tenant devops.TenantID
		Flow   ReleaseFlow
	}{tenant, f})
	return ContentDigest(data)
}

// FrozenBatchMatches reconstructs the start decision, not the later
// approval. Only the approval fields and one version increment are allowed
// between freezing the batch and submitting it for execution.
func (f ReleaseFlow) FrozenBatchMatches(tenant devops.TenantID) bool {
	if f.State == "RELEASING" {
		if f.Version < 3 {
			return false
		}
		f.State, f.Version = "APPROVED", f.Version-1
	}
	if f.State == "APPROVED" {
		if f.Version < 2 || !f.IndependentReviewer(devops.SubjectRef{Kind: devops.SubjectUser, ID: f.ApprovedBy}) {
			return false
		}
		f.State, f.Version, f.Reason, f.ApprovedBy = "WAITING_APPROVAL", f.Version-1, "", ""
	}
	if f.State != "WAITING_APPROVAL" || f.Version == 0 || f.Reason != "" || f.ApprovedBy != "" ||
		f.Author == "" || f.ActivatedBy == "" || f.StartedBy == "" || f.Expires.IsZero() ||
		f.Graph == nil || f.Graph.Validate(true) != nil || !f.Graph.accepts(f.Members) || !f.ValidPlanChecks(tenant) || !f.ValidInventory() ||
		f.Template != nil && !f.Template.ValidFor(tenant, f.Project) ||
		f.Graph.PlanRequired != (f.Plan != nil) || f.Plan != nil && (!f.Plan.valid() || !f.Expires.After(f.Plan.OpensAt) || f.Expires.After(f.Plan.ClosesAt)) {
		return false
	}
	// Existing signed batches without a project policy keep their original digest.
	if f.TaskDigest != "" && (f.Plan == nil || devops.ValidateDigest("taskDigest", f.TaskDigest) != nil) {
		return false
	}
	if f.PlanPolicy != nil && (f.Plan == nil || !f.PlanPolicy.ValidFor(tenant, f.Project) ||
		!f.PlanPolicy.Limits.Allows(len(f.Plan.Requirements), f.Plan.OpensAt, f.Plan.ClosesAt)) {
		return false
	}
	digest := f.Digest
	f.Digest = ""
	return digest == f.checksum(tenant)
}

func (g ReleaseGraph) accepts(members []ReleaseMember) bool {
	ids := g.Pipelines()
	if len(members) != len(ids) {
		return false
	}
	repos := map[string]bool{}
	targets := map[devops.ResourceID]bool{}
	for i, m := range members {
		if ids[i] != m.Pipeline || m.Repository == "" || m.SourceID == "" || repos[m.SourceID] || targets[m.Target.Deployment] ||
			m.Target.Deployment == "" || m.Target.Application == "" || m.Target.Generation == 0 || m.Target.Version == 0 || devops.ValidateDigest("revision", m.Revision) != nil {
			return false
		}
		repos[m.SourceID] = true
		targets[m.Target.Deployment] = true
	}
	return true
}

func (f ReleaseFlow) Apply(tenant devops.TenantID, actor devops.SubjectRef, c ReleaseCommand, now time.Time, current []ReleaseMember, heads []Requirement, revision *ReleaseTemplate, tasks ...TeamTask) (ReleaseFlow, error) {
	fail := func(err error) (ReleaseFlow, error) { return ReleaseFlow{}, err }
	if err := c.Validate(); err != nil {
		return fail(err)
	}
	if actor.Kind != devops.SubjectUser || devops.ValidateSubjectRef(actor) != nil {
		return fail(ErrPublicationDenied)
	}
	if *c.Expected != f.Version || c.Digest != "" && c.Digest != f.Digest || (c.Template != nil) != (revision != nil) {
		return fail(ErrFlowConflict)
	}
	if (c.Action == "APPROVE" || c.Action == "REJECT" || c.Action == "RELEASE") && !f.FrozenBatchMatches(tenant) {
		return fail(ErrFlowConflict)
	}
	state := f.Current(now, current)
	f.Version++
	switch c.Action {
	case "SAVE":
		if state != "EMPTY" && state != "DRAFT" {
			return fail(ErrFlowConflict)
		}
		f.Template = nil
		if revision != nil {
			if !revision.ValidFor(tenant, f.Project) || !revision.matches(*c.Template, *c.Graph) {
				return fail(ErrFlowConflict)
			}
			f.Template = &ReleaseTemplateOrigin{ReleaseTemplateRef: revision.Reference(), Name: revision.Name}
		}
		if err := c.Graph.ValidateTasks(tenant, f.Project, tasks, revision != nil); err != nil {
			return fail(err)
		}
		graph := c.Graph.clone()
		f.Author, f.Graph, f.State = actor.ID, &graph, "DRAFT"
	case "ACTIVATE", "REPIN":
		if f.Graph == nil || c.Action == "ACTIVATE" && state != "DRAFT" || c.Action == "REPIN" && state != "ARMED" {
			return fail(ErrFlowConflict)
		}
		if c.Action == "REPIN" {
			prior := f.Graph.PlanTasks()
			if len(prior) != len(c.TeamTasks) || slices.Equal(prior, c.TeamTasks) {
				return fail(ErrFlowConflict)
			}
			graph := f.Graph.clone()
			i := 0
			for _, n := range graph.Nodes {
				if n.Task == nil {
					continue
				}
				updated := c.TeamTasks[i]
				if updated.ID != n.Task.ID || updated != *n.Task && updated.Version <= n.Task.Version {
					return fail(ErrFlowConflict)
				}
				*n.Task = updated
				i++
			}
			f.Graph, f.Template, f.Reason = &graph, nil, c.Reason
		}
		if f.Graph.Validate(true) != nil || !f.Graph.accepts(current) {
			return fail(ErrInvalidFlow)
		}
		for _, m := range current {
			if m.Phase == string(Deploying) || m.Phase == string(RollingBack) {
				return fail(ErrFlowConflict)
			}
		}
		if err := f.Graph.ValidateTasks(tenant, f.Project, tasks, true); err != nil {
			return fail(err)
		}
		f.ActivatedBy, f.State = actor.ID, "ARMED"
	case "DEACTIVATE":
		if state != "ARMED" || !f.Graph.accepts(current) {
			return fail(ErrFlowConflict)
		}
		for _, m := range current {
			switch m.Phase {
			case "NONE", string(Deployed), string(RolledBack), string(Superseded):
			default:
				return fail(ErrFlowConflict)
			}
		}
		f.ActivatedBy, f.State, f.Reason = "", "DRAFT", ""
	case "START":
		if state != "ARMED" || f.Graph == nil || f.Graph.Validate(true) != nil || len(current) != len(c.Inputs) || !f.Graph.accepts(current) {
			return fail(ErrFlowConflict)
		}
		inputs := map[devops.ResourceID]devops.ResourceID{}
		for _, in := range c.Inputs {
			inputs[in.Pipeline] = in.Run
		}
		for _, m := range current {
			if inputs[m.Pipeline] != m.Run || m.Run == "" || m.Phase != string(Published) || m.Attempt < 1 || m.Attempt > 3 || m.ArtifactID == "" || !gitCommit.MatchString(m.Commit) || devops.ValidateDigest("manifest", m.Manifest) != nil {
				return fail(ErrFlowConflict)
			}
		}
		if f.Graph.PlanRequired != (c.Plan != nil) || c.Plan == nil && f.PlanPolicy != nil {
			return fail(ErrFlowConflict)
		}
		if err := f.Graph.ValidateTasks(tenant, f.Project, tasks, true); err != nil {
			return fail(err)
		}
		f.Reason = ""
		f.Members = slices.Clone(current)
		f.StartedBy, f.State = actor.ID, "WAITING_APPROVAL"
		f.Expires = now.UTC().Add(24 * time.Hour)
		if c.Plan != nil {
			p := *c.Plan
			if f.PlanPolicy == nil || !f.PlanPolicy.ValidFor(tenant, f.Project) ||
				!f.PlanPolicy.Limits.Allows(len(p.Requirements), p.OpensAt, p.ClosesAt) {
				return fail(ErrFlowConflict)
			}
			if !now.Before(p.ClosesAt) || !p.OpensAt.Before(f.Expires) || !p.Current(tenant, f.Project, heads) || !p.covers(heads, current) {
				return fail(ErrFlowConflict)
			}
			policy := *f.PlanPolicy
			f.PlanPolicy = &policy
			p.Requirements = slices.Clone(p.Requirements)
			f.Plan, f.PlanVerified = &p, true
			f.TaskDigest = PlanTaskDigest(heads)
			if err := f.runPlanChecks(tenant, heads, tasks); err != nil {
				return fail(err)
			}
			if p.ClosesAt.Before(f.Expires) {
				f.Expires = p.ClosesAt
			}
		}
		policy := f.Graph.InventoryNode().InventoryPolicy
		if _, stop := f.branch(); stop || policy != "" && slices.ContainsFunc(f.Members, func(m ReleaseMember) bool {
			return m.inventoryReason(policy) != "VERIFIED"
		}) {
			f.State = "BLOCKED"
		}
		f.Digest = f.checksum(tenant)
		if !f.ValidInventory() {
			return fail(ErrFlowConflict)
		}
	case "APPROVE", "REJECT":
		if state != "WAITING_APPROVAL" {
			return fail(ErrFlowConflict)
		}
		if !f.IndependentReviewer(actor) {
			return fail(ErrPublicationDenied)
		}
		f.Reason = c.Reason
		if c.Action == "REJECT" {
			f.State = "REJECTED"
		} else {
			f.ApprovedBy, f.State = actor.ID, "APPROVED"
		}
	case "RELEASE":
		if state != "APPROVED" || f.Plan != nil && f.PlanStatus(state, now) != "OPEN" || f.ApprovedBy == "" || f.ApprovedBy == f.StartedBy {
			return fail(ErrFlowConflict)
		}
		f.State = "RELEASING"
	case "CANCEL":
		if state != "APPROVED" && state != "WAITING_APPROVAL" {
			return fail(ErrFlowConflict)
		}
		f.Reason, f.State = c.Reason, "CANCELLED"
	case "RESET":
		switch state {
		case "REJECTED", "BLOCKED", "EXPIRED", "SUCCEEDED", "FAILED", "CANCELLED":
		default:
			return fail(ErrFlowConflict)
		}
		for _, m := range current {
			if m.Phase == string(Deploying) || m.Phase == string(RollingBack) {
				return fail(ErrFlowConflict)
			}
		}
		f = ReleaseFlow{Enforced: f.Enforced, Project: f.Project, Version: f.Version, Graph: f.Graph, Template: f.Template, Author: f.Author, ActivatedBy: f.ActivatedBy, State: "ARMED"}
	}
	return f, nil
}

// AllowsDeployment fences even a correctly signed task from an executor that
// read the timeline before the project switched to joint release.
func (f ReleaseFlow) AllowsDeployment(g Enrollment, d Delivery, h Handoff, now time.Time) bool {
	id := g.Destination.PipelineID
	if !f.Controls(id) {
		return true
	}
	if f.State != "RELEASING" || !now.Before(f.Expires) || f.ApprovedBy == "" || f.Project != g.Destination.ProjectID || d.Artifact == nil {
		return false
	}
	if (f.Graph.PlanRequired || f.Plan != nil) && f.PlanStatus(f.State, now) != "OPEN" {
		return false
	}
	if (f.Graph.PlanRequired || f.Plan != nil || f.Graph.InventoryNode().ID != "") && !f.FrozenBatchMatches(g.Destination.Scope.TenantID) {
		return false
	}
	for _, m := range f.Members {
		if m.Pipeline != id {
			continue
		}
		return (f.Plan == nil || m.Input == d.Candidate.Input) && m.Run == d.Candidate.RunID && m.Commit == d.Candidate.Commit && m.Revision == g.Destination.RevisionDigest &&
			m.ArtifactID == string(d.Artifact.ID) && m.Manifest == d.Artifact.ManifestDigest && m.Target.Deployment == g.Target.Deployment &&
			m.Target.Application == g.Target.Application && m.Target.Component == g.Target.Component &&
			(h == (Handoff{}) || h.Expected == m.Target.Version && h.SourceGeneration == m.Target.Generation)
	}
	return false
}

type ReleaseStep struct {
	ID    string `json:"nodeId"`
	State string `json:"state"`
}

func (f ReleaseFlow) Steps(state string) []ReleaseStep {
	steps := []ReleaseStep{}
	if f.Graph == nil {
		return steps
	}
	chosen, stop := f.branch()
	inventory := f.InventoryCheck()
	failed := inventory != nil && inventory.Status == "BLOCKED" || slices.ContainsFunc(f.PlanChecks, func(c ReleasePlanCheck) bool { return c.Status == "BLOCKED" })
	for _, n := range f.Graph.Nodes {
		status := "WAITING"
		if f.Digest != "" {
			switch {
			case n.Kind == "INVENTORY_CHECK":
				status = "BLOCKED"
				if inventory != nil && inventory.Status == "PASSED" {
					status = "SUCCEEDED"
				}
			case n.Kind == "PLAN_CHECK":
				status = "BLOCKED"
				for _, c := range f.PlanChecks {
					if c.NodeID == n.ID && c.Status == "PASSED" {
						status = "SUCCEEDED"
					}
				}
			case n.Kind == "VERIFY":
				status = "SUCCEEDED"
			case failed:
				status = "SKIPPED"
			case n.Kind == "CONDITION":
				status = "SUCCEEDED"
			case n.Kind == "STOP":
				if n.ID == chosen {
					status = "BLOCKED"
				} else {
					status = "SKIPPED"
				}
			case n.Kind == "APPROVAL":
				switch {
				case chosen != "" && n.ID != chosen:
					status = "SKIPPED"
				case state == "REJECTED":
					status = "REJECTED"
				case f.ApprovedBy != "":
					status = "SUCCEEDED"
				case state != "WAITING_APPROVAL":
					status = "BLOCKED"
				}
			case n.Kind == "RELEASE":
				switch {
				case stop:
					status = "SKIPPED"
				case state == "RELEASING":
					status = "RUNNING"
				case state == "SUCCEEDED" || state == "FAILED":
					status = state
				case state != "APPROVED":
					status = "BLOCKED"
				}
			}
		}
		steps = append(steps, ReleaseStep{n.ID, status})
	}
	return steps
}
