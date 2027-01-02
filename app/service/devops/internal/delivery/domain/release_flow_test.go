package domain

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
)

func releaseGraph() ReleaseGraph {
	return ReleaseGraph{
		Nodes: []ReleaseNode{{ID: "a", Kind: "VERIFY", Pipeline: "freight"}, {ID: "b", Kind: "VERIFY", Pipeline: "tax"}, {ID: "retry", Kind: "CONDITION", Condition: "HAS_RETRY"}, {ID: "human", Kind: "APPROVAL"}, {ID: "stop", Kind: "STOP"}, {ID: "launch", Kind: "RELEASE"}},
		Edges: []ReleaseEdge{{From: "a", To: "retry"}, {From: "b", To: "retry"}, {From: "retry", To: "human", On: "FALSE"}, {From: "retry", To: "stop", On: "TRUE"}, {From: "human", To: "launch"}},
	}
}

func TestTemplateRevisionFreezesAnExecutableGraphWithoutBatchAuthority(t *testing.T) {
	now := time.Date(2026, 12, 29, 6, 0, 0, 0, time.UTC)
	var zero uint64
	save := SaveTemplate{Name: "音视频 · 正式发布", Expected: &zero, Graph: releaseGraph()}
	r, err := save.Revision("one", "shop", now)
	if err != nil || !r.ValidFor("one", "shop") || r.Version != 1 || !ValidTemplateID(r.ID) {
		t.Fatal("initial", err)
	}
	for _, scope := range [][2]string{{"one", "checkout"}, {"two", "shop"}} {
		other, err := save.Revision(devops.TenantID(scope[0]), devops.ResourceID(scope[1]), now)
		if err != nil || other.ID == r.ID || other.Digest == r.Digest || r.ValidFor(other.Scope.TenantID, other.Project) {
			t.Fatal("scope", err)
		}
	}
	for _, name := range []string{"", " hidden", "name ", "false\nlabel", "t\u202eeam", strings.Repeat("修", 65)} {
		invalid := save
		invalid.Name = name
		if invalid.Valid() {
			t.Fatal("unsafe template name")
		}
	}
	save.ID = r.ID
	if save.Valid() {
		t.Fatal("client supplied a template id on creation")
	}
	save.Expected = &r.Version
	save.Graph.PlanRequired = true
	latest, err := save.Revision("one", "shop", now.Add(time.Minute))
	if err != nil || latest.Version != 2 || latest.ID != r.ID || latest.Digest == r.Digest || r.Graph.PlanRequired {
		t.Fatal("revision", err)
	}
	save.Graph.Nodes[0].X = 300
	if latest.Graph.Nodes[0].X != 0 || r.Graph.Nodes[0].X != 0 {
		t.Fatal("editor mutated saved templates")
	}
	save.Name = "紧急修复"
	if _, err := save.Revision("one", "shop", now); !errors.Is(err, ErrFlowConflict) {
		t.Fatal("renamed a revision", err)
	}
	latest.Graph.PlanRequired = false
	if latest.ValidFor("one", "shop") {
		t.Fatal("changed plan requirement without changing digest")
	}
	save.Graph = releaseGraph()
	save.Graph.Edges = nil
	if save.Valid() {
		t.Fatal("accepted a partial graph")
	}
}

func TestReleaseGraphRequiresEveryRepositoryAndReviewOnEveryPath(t *testing.T) {
	for label, mutate := range map[string]func(*ReleaseGraph){
		"cycle":             func(g *ReleaseGraph) { g.Edges = append(g.Edges, ReleaseEdge{From: "launch", To: "a"}) },
		"skip review":       func(g *ReleaseGraph) { g.Edges[3].To = "launch" },
		"skip join":         func(g *ReleaseGraph) { g.Edges[1].To = "human" },
		"missing predicate": func(g *ReleaseGraph) { g.Edges = slices.Delete(g.Edges, 3, 4) },
		"duplicate branch":  func(g *ReleaseGraph) { g.Edges[3].On = "FALSE" },
		"hidden root":       func(g *ReleaseGraph) { g.Nodes = append(g.Nodes, ReleaseNode{Kind: "APPROVAL", ID: "extra"}) },
		"missing root":      func(g *ReleaseGraph) { g.Nodes[0].Pipeline = "" },
		"same pipeline":     func(g *ReleaseGraph) { g.Nodes[0].Pipeline = "tax" },
		"arbitrary script":  func(g *ReleaseGraph) { g.Nodes[2].Condition = "shell" },
		"invalid position":  func(g *ReleaseGraph) { g.Nodes[2].X = 4097 },
		"duplicate node":    func(g *ReleaseGraph) { g.Nodes[2].ID = "b" },
		"dangling":          func(g *ReleaseGraph) { g.Edges[0].To = "unknown" },
	} {
		t.Run(label, func(t *testing.T) {
			g := releaseGraph()
			mutate(&g)
			if !errors.Is(g.Validate(true), ErrInvalidFlow) {
				t.Fatal("activated invalid graph")
			}
		})
	}
	g := releaseGraph()
	g.Edges = []ReleaseEdge{}
	if g.Validate(false) != nil || g.Validate(true) == nil {
		t.Fatal("draft and active requirements conflated")
	}
	g = releaseGraph()
	g.Nodes[4].Kind = "APPROVAL"
	g.Edges = append(g.Edges, ReleaseEdge{From: "stop", To: "launch"})
	if g.Validate(true) != nil {
		t.Fatal("separate conditional approvals rejected")
	}
	g.Nodes = []ReleaseNode{g.Nodes[0], g.Nodes[1], g.Nodes[3], g.Nodes[5]}
	g.Edges = []ReleaseEdge{{From: "a", To: "human"}, {From: "b", To: "human"}, {From: "human", To: "launch"}}
	if g.Validate(true) != nil {
		t.Fatal("unconditional human join rejected")
	}
}

func releaseWave(graph ReleaseGraph) ([]ReleaseMember, []ReleaseInput) {
	var members []ReleaseMember
	var inputs []ReleaseInput
	for _, id := range graph.Pipelines() {
		m := ReleaseMember{Pipeline: id, Repository: "team/" + string(id), SourceID: string(id), Revision: ContentDigest([]byte("revision")), Run: "run-" + id, Commit: strings.Repeat("a", 40), Manifest: ContentDigest([]byte(id)), ArtifactID: "artifact-" + string(id), Attempt: 1, Phase: "PUBLISHED", Target: DeliveryTarget{Application: "app-" + id, Deployment: "dep-" + id, Component: "web", Generation: 2, Version: 7}}
		inputs = append(inputs, ReleaseInput{Pipeline: id, Run: m.Run})
		members = append(members, m)
	}
	return members, inputs
}

func TestInventoryGateFreezesEachPublishedCandidateBeforeApproval(t *testing.T) {
	g := releaseGraph()
	gate := ReleaseNode{ID: "modules", Kind: "INVENTORY_CHECK", InventoryPolicy: noLocalReplacements}
	g.Nodes = append(g.Nodes, gate)
	g.Edges = append(g.Edges, ReleaseEdge{From: gate.ID, To: "retry"})
	if g.Validate(true) != nil {
		t.Fatal("inventory requires no scheduled plan")
	}
	for label, breakGraph := range map[string]func(*ReleaseGraph){
		"unknown":       func(x *ReleaseGraph) { x.Nodes[6].InventoryPolicy = "custom" },
		"unversioned":   func(x *ReleaseGraph) { x.Nodes[6].InventoryPolicy = "" },
		"misplaced":     func(x *ReleaseGraph) { x.Nodes[0].InventoryPolicy = requireInventory },
		"duplicate":     func(x *ReleaseGraph) { copy := gate; copy.ID = "dup"; x.Nodes = append(x.Nodes, copy) },
		"single source": func(x *ReleaseGraph) { x.Nodes[6].Pipeline = "freight" },
		"skipped join":  func(x *ReleaseGraph) { x.Edges[5].To = "human" },
		"downstream":    func(x *ReleaseGraph) { x.Edges[0].To = gate.ID },
	} {
		bad := g.clone()
		breakGraph(&bad)
		if bad.Validate(true) == nil {
			t.Fatal("accepted invalid inventory node", label)
		}
		if bad.Validate(false) == nil && label != "skipped join" && label != "downstream" {
			t.Fatal("untyped draft", label)
		}
	}
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	members, inputs := releaseWave(g)
	for i := range members {
		members[i].SignatureDigest = ContentDigest([]byte(members[i].Run))
	}
	members[0].InventoryPresent = true
	members[0].LocalReplacements = 1
	armed := ReleaseFlow{State: "ARMED", Project: "shop", Version: 2, Author: "editor", ActivatedBy: "owner", Graph: &g}
	apply := func(f ReleaseFlow, actor, action string) (ReleaseFlow, error) {
		cmd := ReleaseCommand{Action: action, Expected: &f.Version}
		switch action {
		case "START":
			cmd.Inputs = inputs
		case "APPROVE":
			cmd.Digest = f.Digest
			cmd.Reason = "inspected"
		case "RELEASE":
			cmd.Digest = f.Digest
		}
		return f.Apply("tenant", devops.SubjectRef{Kind: devops.SubjectUser, ID: actor}, cmd, now, members, nil, nil)
	}
	if armed.InventoryCheck() != nil {
		t.Fatal("reported before start")
	}
	blocked, err := apply(armed, "starter", "START")
	if err != nil || blocked.State != "BLOCKED" || !blocked.ValidInventory() {
		t.Fatal("missing block", err)
	}
	report := blocked.InventoryCheck()
	if report == nil || report.NodeID != gate.ID || report.Status != "BLOCKED" || len(report.Items) != 2 ||
		report.Items[0].Reason != "LOCAL_REPLACEMENT" || *report.Items[0].LocalReplacements != 1 ||
		report.Items[1].Reason != "NO_INVENTORY" || report.Items[1].LocalReplacements != nil {
		t.Fatal("incorrect evidence", report)
	}
	if _, err = apply(blocked, "reviewer", "APPROVE"); !errors.Is(err, ErrFlowConflict) {
		t.Fatal("blocked approval", err)
	}
	members[1].InventoryPresent = true
	if blocked.InventoryCheck().Items[1].Reason != "NO_INVENTORY" {
		t.Fatal("retroactive substitution")
	}
	strict, err := apply(armed, "starter", "START")
	if err != nil || strict.State != "BLOCKED" || *strict.InventoryCheck().Items[1].LocalReplacements != 0 {
		t.Fatal("local replacement alone must block", err)
	}
	relaxed := g.clone()
	relaxed.Nodes[6].InventoryPolicy = requireInventory
	armed.Graph = &relaxed
	approved, err := apply(armed, "starter", "START")
	if err != nil || approved.State != "WAITING_APPROVAL" || !approved.FrozenBatchMatches("tenant") || approved.InventoryCheck().Status != "PASSED" {
		t.Fatal("a valid empty list and a disclosed local replacement are present", err)
	}
	if _, err = apply(approved, "starter", "APPROVE"); !errors.Is(err, ErrPublicationDenied) {
		t.Fatal("self approval", err)
	}
	reviewed, err := apply(approved, "reviewer", "APPROVE")
	if err != nil {
		t.Fatal(err)
	}
	original := members[1].SignatureDigest
	members[1].SignatureDigest = members[0].SignatureDigest
	if _, err = apply(reviewed, "shipper", "RELEASE"); !errors.Is(err, ErrFlowConflict) {
		t.Fatal("replaced signature", err)
	}
	members[1].SignatureDigest = original
	released, err := apply(reviewed, "shipper", "RELEASE")
	if err != nil {
		t.Fatal(err)
	}
	m := members[0]
	e := Enrollment{Destination: Destination{Scope: devops.ResourceScope{TenantID: "tenant"}, ProjectID: "shop", PipelineID: m.Pipeline, RevisionDigest: m.Revision}, Target: m.Target}
	d := Delivery{Candidate: Candidate{RunID: m.Run, Commit: m.Commit}, Artifact: &ArtifactVersion{ID: m.ArtifactID, ManifestDigest: m.Manifest}}
	if !released.AllowsDeployment(e, d, Handoff{}, now) {
		t.Fatal("valid release refused")
	}
	released.Members[1].LocalReplacements = 1
	if released.AllowsDeployment(e, d, Handoff{}, now) {
		t.Fatal("other member changed after release")
	}
	members[0].SignatureDigest = ""
	if _, err = apply(armed, "starter", "START"); !errors.Is(err, ErrFlowConflict) {
		t.Fatal("missing signature accepted", err)
	}
}

func TestPlanPolicyRevisionsAreScopedAndBounded(t *testing.T) {
	p := NewPlanPolicy("tenant", "shop", 0, PlatformPlanLimits())
	if !p.ValidFor("tenant", "shop") || p.ValidFor("other", "shop") || p.ValidFor("tenant", "other") {
		t.Fatal("policy scope")
	}
	for _, limits := range []PlanLimits{{0, 1}, {21, 1}, {1, 0}, {1, 1441}} {
		if limits.Valid() {
			t.Errorf("unbounded limits: %+v", limits)
		}
	}
	c := PlanPolicyCommand{Action: "ACTIVATE", Expected: &p.Version, ExpectedDigest: p.Digest, Limits: &PlanLimits{1, 1}, Reason: "small window"}
	n, err := p.Revise("tenant", "shop", c, nil)
	if err != nil || n.Version != 1 || !n.ValidFor("tenant", "shop") {
		t.Fatalf("activate: %+v %v", n, err)
	}
	if _, err = n.Revise("tenant", "shop", c, nil); !errors.Is(err, ErrPlanPolicyConflict) {
		t.Fatal("stale activation", err)
	}
	for _, edit := range []func(*PlanPolicyCommand){
		func(c *PlanPolicyCommand) { c.Expected = nil },
		func(c *PlanPolicyCommand) { c.ExpectedDigest = "bad" },
		func(c *PlanPolicyCommand) { c.Reason = " " },
		func(c *PlanPolicyCommand) { c.Reason = "multi\nline" },
		func(c *PlanPolicyCommand) { c.Action = "IGNORE" },
		func(c *PlanPolicyCommand) { c.Limits = nil },
		func(c *PlanPolicyCommand) { c.Restore = &p.Version },
	} {
		bad := c
		edit(&bad)
		if !errors.Is(bad.Validate(), ErrInvalidPlanPolicy) {
			t.Errorf("accepted invalid command %+v", bad)
		}
	}
	c = PlanPolicyCommand{Action: "RESTORE", Expected: &n.Version, ExpectedDigest: n.Digest, Restore: &p.Version, Reason: "return to default"}
	other := NewPlanPolicy("tenant", "other", 0, PlatformPlanLimits())
	for _, source := range []*PlanPolicy{nil, &n, &other} {
		if _, err = n.Revise("tenant", "shop", c, source); !errors.Is(err, ErrPlanPolicyConflict) {
			t.Fatal("accepted foreign/wrong revision", err)
		}
	}
	if restored, err := n.Revise("tenant", "shop", c, &p); err != nil || restored.Version != 2 || restored.Limits != p.Limits || restored.Digest == p.Digest {
		t.Fatal("restore did not append", err)
	}
}

func TestProjectTaskPinsLatestProposalAndActiveDefinitionIndependently(t *testing.T) {
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	author := devops.SubjectRef{Kind: devops.SubjectUser, ID: "author"}
	reviewer := devops.SubjectRef{Kind: devops.SubjectUser, ID: "reviewer"}
	var task TeamTask
	apply := func(actor devops.SubjectRef, c TeamTaskCommand, want error) {
		t.Helper()
		next, err := task.Apply("tenant", "shop", actor, c, now)
		if !errors.Is(err, want) {
			t.Fatalf("%s: %v", c.Action, err)
		}
		if err == nil {
			if !next.ValidFor("tenant", "shop") || next.ValidFor("other", "shop") || next.ValidFor("tenant", "other") || next.Revision != task.Revision+1 {
				t.Fatalf("bad revision: %#v", next)
			}
			task = next
		}
	}
	submit := func(n int) TeamTaskCommand {
		v := task.Revision
		c := TeamTaskCommand{Action: "SUBMIT", ID: task.ID, Expected: &v, MinimumPipelines: n, Reason: "联调"}
		if v == 0 {
			c.Name = "税率核对"
		}
		return c
	}
	decide := func(action, digest string) TeamTaskCommand {
		v := task.Revision
		return TeamTaskCommand{ID: task.ID, Expected: &v, Action: action, Digest: digest, Reason: "逐项核实"}
	}
	for _, n := range []int{-1, 0, 9} {
		apply(author, submit(n), ErrInvalidTeamTask)
	}
	apply(author, submit(2), nil)
	apply(author, submit(3), ErrTeamTaskConflict)
	approve := decide("APPROVE", task.Latest.DefinitionDigest)
	apply(author, approve, ErrPublicationDenied)
	apply(author, decide("REJECT", task.Latest.DefinitionDigest), ErrPublicationDenied)
	apply(reviewer, decide("APPROVE", ContentDigest([]byte("different"))), ErrTeamTaskConflict)
	apply(reviewer, approve, nil)
	apply(reviewer, approve, ErrTeamTaskConflict)
	active := task
	q := PlanCheckRequest{Release: "spring", OpensAt: now, ClosesAt: now.Add(time.Hour), Tasks: []devops.TaskVersion{}, TeamTasks: []TeamTaskRef{task.Active.TeamTaskRef}}
	p := NewPlanPolicy("tenant", "shop", 0, PlatformPlanLimits())
	head := Requirement{Scope: task.Scope, Project: "shop", RequirementSummary: RequirementSummary{ID: "invoice", Version: 1, Release: q.Release, PlannedAt: now}, Changes: []RequirementChange{{Pipeline: "tax", Run: "one"}, {Pipeline: "tax", Run: "two"}}}
	run := func(want string) {
		t.Helper()
		result, err := q.Check("tenant", "shop", p, []Requirement{head}, task)
		if err != nil || result.Status != want || len(result.Checks) != 1 || result.Checks[0].DefinitionDigest != active.Latest.DefinitionDigest {
			t.Fatalf("run %s: %#v, %v", want, result, err)
		}
	}
	run("BLOCKED")
	head.Changes[1].Pipeline = "freight"
	run("PASSED")
	apply(author, submit(3), nil)
	run("PASSED")
	apply(reviewer, decide("REJECT", task.Latest.DefinitionDigest), nil)
	run("PASSED")
	apply(author, submit(4), nil)
	apply(reviewer, decide("REVOKE", task.Latest.DefinitionDigest), ErrTeamTaskConflict)
	apply(reviewer, decide("REVOKE", task.Active.DefinitionDigest), nil)
	if task.Active != nil || task.Latest.State != "PENDING" || active.Latest.State != "ACTIVE" || active.Active.State != "ACTIVE" {
		t.Fatal("revocation mutated a proposal or historical decision")
	}
	if _, err := q.Check("tenant", "shop", p, nil, task); !errors.Is(err, ErrTeamTaskConflict) {
		t.Fatal("empty preview reused a retired task")
	}
	apply(reviewer, decide("APPROVE", task.Latest.DefinitionDigest), nil)
	if _, err := q.Check("tenant", "shop", p, []Requirement{head}, task); !errors.Is(err, ErrTeamTaskConflict) {
		t.Fatal("newer version used without selection")
	}
	q.TeamTasks = []TeamTaskRef{task.Active.TeamTaskRef}
	corrupted := *task.Active
	corrupted.MinimumPipelines = 1
	changed := task
	changed.Active = &corrupted
	if _, err := q.Check("tenant", "shop", p, nil, changed); !errors.Is(err, ErrPublicationDenied) {
		t.Fatal("accepted mutated parameters")
	}
	q.TeamTasks = append(q.TeamTasks, active.Active.TeamTaskRef)
	if q.Valid() {
		t.Fatal("two versions of one task")
	}
}

func TestPlanTasksEvaluateOnlyTheirPinnedInputs(t *testing.T) {
	opens := time.Date(2027, 2, 14, 12, 0, 0, 0, time.UTC)
	q := PlanCheckRequest{Release: "spring", OpensAt: opens, ClosesAt: opens.Add(time.Hour), Tasks: PlanTaskVersions()}
	policy := NewPlanPolicy("tenant", "shop", 1, PlanLimits{MaxRequirements: 2, MaxWindowMinutes: 60})
	head := func(id string, at time.Time) Requirement {
		return Requirement{Scope: devops.ResourceScope{TenantID: "tenant"}, Project: "shop", RequirementSummary: RequirementSummary{
			ID: id, Version: 1, State: "DRAFT", Release: q.Release, PlannedAt: at}, Changes: []RequirementChange{}}
	}
	rows := []Requirement{head("cost", opens), head("tax", q.ClosesAt)}
	rows[1].State = "REVIEWED"
	rows[1].Changes = []RequirementChange{{Pipeline: "tax", Run: "run", InputDigest: ContentDigest([]byte("tax"))}}
	check := func(q PlanCheckRequest, p PlanPolicy, rs []Requirement, want string) PlanCheckResult {
		t.Helper()
		got, err := q.Check("tenant", "shop", p, rs)
		if err != nil || got.Status != want || got.Policy != p || got.Checks == nil || got.Requirements == nil {
			t.Fatalf("check: %s %v want %s", got.Status, err, want)
		}
		if want == "LIMIT" || want == "EMPTY" {
			if len(got.Checks) != 0 || len(got.Requirements) != 0 || got.InputDigest != "" {
				t.Fatal("partial check")
			}
		} else if devops.ValidateDigest("inputDigest", got.InputDigest) != nil || len(got.Checks) != len(q.Tasks) || len(got.Requirements) != len(rs) {
			t.Fatal("incomplete result")
		}
		return got
	}
	original := check(q, policy, rows, "BLOCKED")
	for i, id := range []string{"cost", "tax", "cost"} {
		task := original.Checks[i]
		if task.TaskVersion != q.Tasks[i] || task.Status != "BLOCKED" || !slices.Equal(task.FailedIDs, []string{id}) {
			t.Fatalf("wrong blocker %+v", task)
		}
	}
	if check(q, policy, rows, "BLOCKED").InputDigest != original.InputDigest {
		t.Fatal("unstable input")
	}
	reordered := q
	reordered.Tasks = []devops.TaskVersion{q.Tasks[1], q.Tasks[0], q.Tasks[2]}
	if x := check(reordered, policy, rows, "BLOCKED"); x.InputDigest == original.InputDigest || x.Checks[0].ID != "PLAN_WINDOW" {
		t.Fatal("ignored task order")
	}
	other := NewPlanPolicy("tenant", "shop", 2, policy.Limits)
	if check(q, other, rows, "BLOCKED").InputDigest == original.InputDigest {
		t.Fatal("ignored policy revision")
	}
	rows[1].PlannedAt = q.ClosesAt.Add(-time.Nanosecond)
	rows[1].Version++
	subset := q
	subset.Tasks = []devops.TaskVersion{{ID: "PLAN_WINDOW", Version: 1}}
	if x := check(subset, policy, rows, "PASSED"); x.Current("tenant", "shop", rows) || x.Checks[0].FailedIDs == nil || len(x.Checks[0].FailedIDs) != 0 {
		t.Fatal("subset bypassed release gate")
	}
	changed := check(q, policy, rows, "BLOCKED")
	if changed.InputDigest == original.InputDigest || changed.Requirements[1].Version != 2 {
		t.Fatal("lost revision")
	}
	rows[0].Changes = rows[1].Changes
	rows[0].State = "REVIEWED"
	rows[0].Version++
	if x := check(q, policy, rows, "PASSED"); !x.Current("tenant", "shop", rows) || changed.Current("tenant", "shop", rows) {
		t.Fatal("stale preview")
	}

	gate := &TaskGate{Revision: rows[0].Version, Total: 1, Status: "BLOCKED", Digest: ContentDigest([]byte("pending"))}
	rows[0].TaskGate = gate
	pending := check(subset, policy, rows, "BLOCKED")
	if len(pending.TaskBlockers) != 1 || pending.TaskBlockers[0] != rows[0].ID || pending.Current("tenant", "shop", rows) {
		t.Fatal("task admission bypassed", pending)
	}
	gate.Status, gate.Passed, gate.Merged, gate.Digest = "READY", 1, 1, ContentDigest([]byte("passed"))
	passed := check(subset, policy, rows, "PASSED")
	if len(passed.TaskBlockers) > 0 || pending.InputDigest == passed.InputDigest || !passed.Current("tenant", "shop", rows) {
		t.Fatal("missing task input", passed)
	}
	rows[0].TaskGate = nil
	check(q, policy, nil, "EMPTY")
	check(q, policy, append(rows, head("v", opens)), "LIMIT")
	longer := q
	longer.ClosesAt = longer.ClosesAt.Add(time.Second)
	check(longer, policy, nil, "LIMIT")
	for _, bad := range [][]Requirement{{rows[1], rows[0]}, {rows[0], rows[0]}, {{Project: "other"}}} {
		if _, err := q.Check("tenant", "shop", policy, bad); !errors.Is(err, ErrPublicationDenied) {
			t.Fatal("untrusted scope or order")
		}
	}
	if _, err := q.Check("other", "shop", policy, rows); !errors.Is(err, ErrPublicationDenied) {
		t.Fatal("cross-tenant policy")
	}
	for _, bad := range [][]devops.TaskVersion{nil, {{ID: "PLAN_REVIEW", Version: 2}}, {{ID: "GO_TEST", Version: 1}}, {{ID: "PLAN_WINDOW", Version: 1}, {ID: "PLAN_WINDOW", Version: 1}}} {
		subset.Tasks = bad
		if _, err := subset.Check("tenant", "shop", policy, rows); !errors.Is(err, ErrInvalidPlanCheck) {
			t.Fatal("unregistered selection")
		}
	}
}

func TestScheduledReleaseBindsProjectChecksToEveryApprovalPath(t *testing.T) {
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	user := func(id string) devops.SubjectRef { return devops.SubjectRef{Kind: devops.SubjectUser, ID: id} }
	publish := func(prior TeamTask, name string, minimum int) TeamTask {
		t.Helper()
		next, err := prior.Apply("tenant", "shop", user("builder"), TeamTaskCommand{Action: "SUBMIT", Expected: &prior.Revision, Name: name, ID: prior.ID, MinimumPipelines: minimum, Reason: "cross-service"}, now)
		if err != nil {
			t.Fatal(err)
		}
		active, err := next.Apply("tenant", "shop", user("auditor"), TeamTaskCommand{Action: "APPROVE", Expected: &next.Revision, ID: next.ID, Digest: next.Latest.DefinitionDigest, Reason: "checked"}, now)
		if err != nil {
			t.Fatal(err)
		}
		return active
	}
	required, linked := publish(TeamTask{}, "Both services", 2), publish(TeamTask{}, "Linked", 1)
	g := releaseGraph()
	g.PlanRequired = true
	for _, x := range []struct {
		id   string
		task TeamTask
	}{{"both", required}, {"linked", linked}} {
		g.Nodes = append(g.Nodes, ReleaseNode{ID: x.id, Kind: "PLAN_CHECK", Task: &x.task.Active.TeamTaskRef})
		g.Edges = append(g.Edges, ReleaseEdge{From: x.id, To: "retry"})
	}
	if err := g.Validate(true); err != nil {
		t.Fatal(err)
	}
	t.Run("template fits all supported roots with a conditional review", func(t *testing.T) {
		full := g.clone()
		attach := func(n ReleaseNode) {
			full.Nodes = append(full.Nodes, n)
			full.Edges = append(full.Edges, ReleaseEdge{From: n.ID, To: "retry"})
		}
		for _, id := range []string{"cart", "offer", "pay", "app", "order", "api"} {
			attach(ReleaseNode{ID: id, Kind: "VERIFY", Pipeline: devops.ResourceID(id)})
		}
		for _, name := range []string{"pair", "wave"} {
			task := publish(TeamTask{}, name, 2)
			attach(ReleaseNode{ID: name, Kind: "PLAN_CHECK", Task: &task.Active.TeamTaskRef})
		}
		attach(ReleaseNode{ID: "modules", Kind: "INVENTORY_CHECK", InventoryPolicy: noLocalReplacements})
		zero := uint64(0)
		template, err := (SaveTemplate{Expected: &zero, Name: "Full release", Graph: full}).Revision("tenant", "shop", now)
		if err != nil || !template.ValidFor("tenant", "shop") {
			t.Fatal("full template", err)
		}
		full.Nodes = append(full.Nodes, ReleaseNode{ID: "extra", Kind: "STOP"})
		if full.Validate(false) == nil {
			t.Fatal("overfull draft")
		}
	})
	for desc, breakGraph := range map[string]func(*ReleaseGraph){
		"without scheduled plan":   func(g *ReleaseGraph) { g.PlanRequired = false },
		"forged input":             func(g *ReleaseGraph) { g.Nodes[6].Pipeline = "tax" },
		"untyped pin":              func(g *ReleaseGraph) { g.Nodes[0].Task = g.Nodes[6].Task },
		"missing":                  func(g *ReleaseGraph) { g.Nodes[6].Task = nil },
		"duplicate version family": func(g *ReleaseGraph) { g.Nodes[7].Task = g.Nodes[6].Task },
		"invalid digest":           func(g *ReleaseGraph) { g.Nodes[6].Task.DefinitionDigest = "none" },
		"different join":           func(g *ReleaseGraph) { g.Edges[5].To = "human" },
		"bypass":                   func(g *ReleaseGraph) { g.Edges[6].To = "launch" },
		"detached":                 func(g *ReleaseGraph) { g.Edges = g.Edges[:6] },
	} {
		broken := g.clone()
		breakGraph(&broken)
		if broken.Validate(true) == nil {
			t.Fatal(desc)
		}
	}
	members, inputs := releaseWave(g)
	heads := []Requirement{}
	plan := ReleasePlan{Release: "checkout-1", OpensAt: now, ClosesAt: now.Add(time.Hour)}
	for i, m := range members {
		members[i].Input = ContentDigest([]byte(m.Run))
		r := Requirement{Scope: devops.ResourceScope{TenantID: "tenant"}, Project: "shop", RequirementSummary: RequirementSummary{ID: string(m.Pipeline), Version: 1, Release: plan.Release, PlannedAt: now, State: "REVIEWED"},
			Changes: []RequirementChange{{Pipeline: m.Pipeline, Run: m.Run, InputDigest: members[i].Input}}}
		heads = append(heads, r)
		plan.Requirements = append(plan.Requirements, PlannedRequirement{ID: r.ID, Version: 1})
	}
	heads[0].Changes = append(heads[0].Changes, heads[1].Changes...)
	armed := ReleaseFlow{Project: "shop", State: "ARMED", Author: "editor", ActivatedBy: "activator", Version: 2, Graph: &g}
	policy := NewPlanPolicy("tenant", "shop", 0, PlatformPlanLimits())
	start := func(f ReleaseFlow, a, b TeamTask) (ReleaseFlow, error) {
		f.PlanPolicy = &policy
		return f.Apply("tenant", user("starter"), ReleaseCommand{Action: "START", Expected: &f.Version, Inputs: inputs, Plan: &plan}, now, members, heads, nil, a, b)
	}
	t.Run("all checks settle before a blocked join", func(t *testing.T) {
		both := armed
		graph := g.clone()
		graph.Nodes = append(graph.Nodes, ReleaseNode{ID: "inventory", Kind: "INVENTORY_CHECK", InventoryPolicy: requireInventory})
		graph.Edges = append(graph.Edges, ReleaseEdge{From: "inventory", To: "retry"})
		both.Graph = &graph
		current := slices.Clone(members)
		for i := range current {
			current[i].SignatureDigest = ContentDigest([]byte(current[i].Run))
		}
		both.PlanPolicy = &policy
		frozen, err := both.Apply("tenant", user("starter"), ReleaseCommand{Action: "START", Expected: &both.Version, Inputs: inputs, Plan: &plan}, now, current, heads, nil, required, linked)
		if err != nil || frozen.State != "BLOCKED" || frozen.InventoryCheck().Status != "BLOCKED" || len(frozen.PlanChecks) != 2 {
			t.Fatal("incomplete join", err)
		}
		for _, s := range frozen.Steps(frozen.State) {
			want := "SKIPPED"
			switch s.ID {
			case "a", "b", "linked":
				want = "SUCCEEDED"
			case "inventory", "both":
				want = "BLOCKED"
			}
			if s.State != want {
				t.Fatal(s)
			}
		}
	})
	blocked, err := start(armed, required, linked)
	if err != nil || blocked.State != "BLOCKED" || !blocked.ValidPlanChecks("tenant") || len(blocked.PlanChecks) != 2 {
		t.Fatal("blocked batch", err)
	}
	if !slices.Equal(blocked.PlanChecks[0].FailedIDs, []string{"tax"}) || blocked.PlanChecks[1].Status != "PASSED" || blocked.FrozenBatchMatches("tenant") {
		t.Fatal("wrong blockers")
	}
	for _, step := range blocked.Steps(blocked.State) {
		expected := "SKIPPED"
		switch step.ID {
		case "a", "b", "linked":
			expected = "SUCCEEDED"
		case "both":
			expected = "BLOCKED"
		}
		if step.State != expected {
			t.Fatal(step)
		}
	}
	if _, err = blocked.Apply("tenant", user("reviewer"), ReleaseCommand{Action: "APPROVE", Expected: &blocked.Version, Digest: blocked.Digest, Reason: "go"}, now, members, nil, nil); !errors.Is(err, ErrFlowConflict) {
		t.Fatal("blocked approval", err)
	}
	if !plan.Current("tenant", "shop", heads, blocked.PlanChecks...) {
		t.Fatal("unchanged blockers")
	}
	heads[1].Changes, heads[0].Changes = heads[0].Changes, heads[1].Changes
	if plan.Current("tenant", "shop", heads, blocked.PlanChecks...) {
		t.Fatal("blocked requirement changed")
	}
	heads[1].Changes, heads[0].Changes = heads[0].Changes, heads[1].Changes
	update := publish(required, "", 1)
	if _, err = start(armed, update, linked); !errors.Is(err, ErrTeamTaskConflict) {
		t.Fatal("silent substitution", err)
	}
	if _, err = start(armed, linked, required); !errors.Is(err, ErrTeamTaskConflict) {
		t.Fatal("reordered tasks", err)
	}
	repin := func(f ReleaseFlow, a, b TeamTask) (ReleaseFlow, error) {
		return f.Apply("tenant", user("replacement"), ReleaseCommand{Action: "REPIN", Expected: &f.Version, TeamTasks: []TeamTaskRef{a.Active.TeamTaskRef, b.Active.TeamTaskRef}, Reason: "new policy"}, now, members, nil, nil, a, b)
	}
	if _, err = repin(armed, required, linked); !errors.Is(err, ErrFlowConflict) {
		t.Fatal("unchanged", err)
	}
	if _, err = repin(armed, linked, update); !errors.Is(err, ErrFlowConflict) {
		t.Fatal("changed task identity", err)
	}
	if _, err = repin(blocked, update, linked); !errors.Is(err, ErrFlowConflict) {
		t.Fatal("changed existing batch", err)
	}
	if _, err = repin(armed, publish(required, "", 3), linked); !errors.Is(err, ErrInvalidFlow) {
		t.Fatal("impossible gate", err)
	}
	changed, err := repin(armed, update, linked)
	if err != nil || changed.ActivatedBy != "replacement" || changed.Author != "editor" || changed.State != "ARMED" || g.Nodes[6].Task.Version != 1 {
		t.Fatal("bad task replacement", err)
	}
	pass, err := start(changed, update, linked)
	if err != nil || pass.State != "WAITING_APPROVAL" || pass.Reason != "" || !pass.FrozenBatchMatches("tenant") || pass.PlanChecks[0].InputDigest == blocked.PlanChecks[0].InputDigest {
		t.Fatal("batch evidence", err)
	}
	t.Run("batch provenance survives reset and acceptance but not a replan", func(t *testing.T) {
		p := ReleaseProgress{Project: pass.Project, Scope: heads[0].Scope, Release: plan.Release}
		for _, h := range heads {
			p.Members = append(p.Members, ReleaseProgressMember{RequirementSummary: h.RequirementSummary, Changes: h.Changes})
		}
		if err := p.CompareBatch(pass, now, false); err != nil || !p.Batch.Matches || p.Batch.Archived {
			t.Fatal("current batch", err)
		}
		p.Members[0].State = "ACCEPTED"
		p.Members[0].Version++
		if err := p.CompareBatch(pass, now, true); err != nil || !p.Batch.Matches || !p.Batch.Archived {
			t.Fatal("original batch", err)
		}
		p.Members[0].Version++
		if err := p.CompareBatch(pass, now, true); err != nil || p.Batch.Matches {
			t.Fatal("superseded revision", err)
		}
	})
	preview, err := (PlanCheckRequest{Release: plan.Release, OpensAt: now, ClosesAt: plan.ClosesAt, Tasks: PlanTaskVersions(), TeamTasks: changed.Graph.PlanTasks()}).Check("tenant", "shop", policy, heads, update, linked)
	if err != nil || preview.InputDigest != pass.PlanChecks[1].InputDigest {
		t.Fatal("preview and execution disagree", err)
	}
	for _, alter := range []func(*ReleaseFlow){
		func(f *ReleaseFlow) { f.PlanChecks = nil },
		func(f *ReleaseFlow) { f.PlanChecks[0].NodeID = "linked" },
		func(f *ReleaseFlow) { f.PlanChecks[0].MinimumPipelines++ },
		func(f *ReleaseFlow) { f.PlanChecks[0].InputDigest = blocked.PlanChecks[0].InputDigest },
		func(f *ReleaseFlow) { f.PlanChecks[0].Status = "BLOCKED" },
		func(f *ReleaseFlow) { f.PlanChecks[0].FailedIDs = []string{"tax"} },
	} {
		bad := pass
		bad.PlanChecks = slices.Clone(pass.PlanChecks)
		alter(&bad)
		bad.Digest = ""
		bad.Digest = bad.checksum("tenant")
		if bad.FrozenBatchMatches("tenant") {
			t.Fatal("inconsistent receipt despite recomputed checksum")
		}
	}
}

func TestReleasePlanPinsTheCompleteWaveAndAnExclusiveUTCWindow(t *testing.T) {
	opens := time.Date(2027, 1, 1, 13, 0, 0, 0, time.UTC)
	closes := opens.Add(time.Hour)
	now := opens.Add(-time.Hour)
	graph := releaseGraph()
	graph.PlanRequired = true
	members, inputs := releaseWave(graph)
	scope := devops.ResourceScope{TenantID: "tenant"}
	heads := []Requirement{
		{Scope: scope, Project: "shop", RequirementSummary: RequirementSummary{ID: "cost", Version: 2, State: "REVIEWED", Release: "结算 1.0", PlannedAt: opens}},
		{Scope: scope, Project: "shop", RequirementSummary: RequirementSummary{ID: "tax", Version: 3, State: "REVIEWED", Release: "结算 1.0", PlannedAt: closes.Add(-time.Second)}},
	}
	for i, m := range members {
		members[i].Input = ContentDigest([]byte(m.Run))
		heads[i].Changes = []RequirementChange{{Pipeline: m.Pipeline, Run: m.Run, InputDigest: members[i].Input}}
	}
	heads[0].Changes = append(heads[0].Changes, heads[1].Changes...)
	plan := ReleasePlan{Release: heads[0].Release, OpensAt: opens, ClosesAt: closes, Requirements: []PlannedRequirement{{ID: "cost", Version: 2}, {ID: "tax", Version: 3}}}
	f := ReleaseFlow{Project: "shop", Version: 2, State: "ARMED", Graph: &graph, Author: "author", ActivatedBy: "author"}
	apply := func(action string, p *ReleasePlan, want error) {
		t.Helper()
		user := "starter"
		cmd := ReleaseCommand{Action: action, Expected: &f.Version, Plan: p}
		switch action {
		case "START":
			cmd.Inputs = inputs
		case "APPROVE", "REJECT":
			user, cmd.Reason, cmd.Digest = "reviewer", "confirmed", f.Digest
		case "RELEASE":
			cmd.Digest = f.Digest
		}
		next, err := f.Apply(scope.TenantID, devops.SubjectRef{Kind: devops.SubjectUser, ID: user}, cmd, now, members, heads, nil)
		if !errors.Is(err, want) {
			t.Fatalf("%s at %s: %v want %v", action, now, err, want)
		}
		if err == nil {
			f = next
		}
	}
	for _, change := range []func(*ReleasePlan){
		func(p *ReleasePlan) { p.Release = " bad" },
		func(p *ReleasePlan) { p.ClosesAt = p.OpensAt },
		func(p *ReleasePlan) { p.OpensAt = p.OpensAt.Add(time.Nanosecond) },
		func(p *ReleasePlan) { p.ClosesAt = p.OpensAt.Add(24*time.Hour + time.Second) },
		func(p *ReleasePlan) { p.Requirements = nil },
		func(p *ReleasePlan) {
			p.Requirements = []PlannedRequirement{plan.Requirements[1], plan.Requirements[0]}
		},
		func(p *ReleasePlan) {
			p.Requirements = []PlannedRequirement{plan.Requirements[0], plan.Requirements[0]}
		},
		func(p *ReleasePlan) { p.Requirements = []PlannedRequirement{{ID: "bad id", Version: 1}} },
		func(p *ReleasePlan) { p.Requirements = []PlannedRequirement{{ID: "a", Version: 0}} },
		func(p *ReleasePlan) { p.Requirements = make([]PlannedRequirement, 21) },
	} {
		bad := plan
		change(&bad)
		apply("START", &bad, ErrInvalidFlow)
	}
	apply("START", &plan, ErrFlowConflict) // New planned starts require the current trusted policy.
	basePolicy := NewPlanPolicy(scope.TenantID, f.Project, 0, PlatformPlanLimits())
	f.PlanPolicy = &basePolicy
	apply("START", nil, ErrFlowConflict)
	graph.PlanRequired = false
	apply("START", &plan, ErrFlowConflict)
	graph.PlanRequired = true
	now = opens.Add(-24 * time.Hour)
	apply("START", &plan, ErrFlowConflict)
	now = closes
	apply("START", &plan, ErrFlowConflict)
	now = opens.Add(-time.Hour)
	for _, change := range []func(*Requirement){
		func(r *Requirement) { r.PlannedAt = closes },
		func(r *Requirement) { r.PlannedAt = opens.Add(-time.Second) },
		func(r *Requirement) { r.Project = "elsewhere" },
		func(r *Requirement) { r.State = "DEFERRED" },
		func(r *Requirement) { r.Changes = nil },
		func(r *Requirement) { r.Version++ },
	} {
		original := heads[1]
		change(&heads[1])
		apply("START", &plan, ErrFlowConflict)
		heads[1] = original
	}
	for _, limits := range []PlanLimits{{1, 60}, {2, 59}} {
		restricted := NewPlanPolicy(scope.TenantID, f.Project, 1, limits)
		f.PlanPolicy = &restricted
		apply("START", &plan, ErrFlowConflict)
	}
	approved := NewPlanPolicy(scope.TenantID, f.Project, 1, PlanLimits{2, 60})
	f.PlanPolicy = &approved
	apply("START", &plan, nil)
	plan.Requirements[0].Version++
	approved.Limits.MaxRequirements = 1
	changed := f
	changed.PlanPolicy = &basePolicy
	if changed.FrozenBatchMatches(scope.TenantID) {
		t.Fatal("new limits substituted for the policy at start")
	}
	changed.PlanPolicy = nil
	if changed.FrozenBatchMatches(scope.TenantID) {
		t.Fatal("stripping the frozen policy preserved approval")
	}
	changed.Digest = ""
	changed.Digest = changed.checksum(scope.TenantID)
	if !changed.FrozenBatchMatches(scope.TenantID) {
		t.Fatal("an existing batch without project limits lost its digest")
	}
	if !f.FrozenBatchMatches(scope.TenantID) || f.PlanStatus(f.State, now) != "UPCOMING" || !f.Expires.Equal(closes) {
		t.Fatal("window or immutable plan not frozen")
	}
	apply("APPROVE", &plan, ErrInvalidFlow)
	apply("APPROVE", nil, nil)
	apply("RELEASE", nil, ErrFlowConflict)
	now = opens
	f.Plan.Requirements[0].Version++
	apply("RELEASE", nil, ErrFlowConflict)
	f.Plan.Requirements[0].Version--
	f.PlanVerified = false
	if f.Current(now, members) != "BLOCKED" || f.PlanStatus(f.State, now) != "CHANGED" {
		t.Fatal("unverified plan remained eligible")
	}
	apply("RELEASE", nil, ErrFlowConflict)
	f.PlanVerified = true
	apply("RELEASE", nil, nil)
	if !f.FrozenBatchMatches(scope.TenantID) || f.PlanStatus(f.State, now) != "OPEN" {
		t.Fatal("release lost plan")
	}
	if f.Current(closes, members) != "FAILED" || f.PlanStatus(f.State, closes) != "EXPIRED" {
		t.Fatal("late deployment still eligible")
	}
	members[0].Phase, members[1].Phase = string(Deploying), string(Deployed)
	if f.Current(closes, members) != "RELEASING" {
		t.Fatal("lost in-flight receipt")
	}
	now = closes
	apply("RESET", nil, ErrFlowConflict)
	members[0].Phase = string(Deployed)
	f.PlanVerified = false
	if f.Current(now, members) != "SUCCEEDED" || f.PlanStatus("SUCCEEDED", now) != "COMPLETED" {
		t.Fatal("later acceptance changed deployment history")
	}
	apply("RESET", nil, nil)
	if f.Plan != nil || f.PlanPolicy != nil || f.Digest != "" || f.State != "ARMED" || !f.Graph.PlanRequired {
		t.Fatal("reset changed policy or retained batch")
	}
}

func TestReleaseDraftTracksOnlyExplicitUnchangedTemplateRevision(t *testing.T) {
	now := time.Date(2026, 12, 29, 6, 0, 0, 0, time.UTC)
	f := ReleaseFlow{Project: "shop", State: "EMPTY"}
	author := devops.SubjectRef{Kind: devops.SubjectUser, ID: "author"}
	save := SaveTemplate{Name: "Hotfix", Expected: &f.Version, Graph: releaseGraph()}
	r, err := save.Revision("one", f.Project, now)
	if err != nil {
		t.Fatal(err)
	}
	ref := r.Reference()
	cmd := ReleaseCommand{Action: "SAVE", Expected: &f.Version, Graph: &save.Graph, Template: &ref}
	draft, err := f.Apply("one", author, cmd, now, nil, nil, &r)
	if err != nil || draft.Template == nil || draft.Template.ReleaseTemplateRef != ref || draft.Template.Name != r.Name {
		t.Fatal("exact revision", err)
	}
	for _, mutate := range []func(*ReleaseGraph, *ReleaseTemplateRef){
		func(g *ReleaseGraph, _ *ReleaseTemplateRef) { g.PlanRequired = true },
		func(g *ReleaseGraph, _ *ReleaseTemplateRef) { g.Nodes[0].X++ },
		func(g *ReleaseGraph, _ *ReleaseTemplateRef) { g.Nodes[1].Pipeline = "different" },
		func(g *ReleaseGraph, _ *ReleaseTemplateRef) { g.Edges[0], g.Edges[1] = g.Edges[1], g.Edges[0] },
		func(_ *ReleaseGraph, v *ReleaseTemplateRef) { v.Version++ },
		func(_ *ReleaseGraph, v *ReleaseTemplateRef) { v.Digest = ContentDigest([]byte("other")) },
	} {
		g, v := releaseGraph(), ref
		mutate(&g, &v)
		changed := cmd
		changed.Graph, changed.Template = &g, &v
		if _, err := f.Apply("one", author, changed, now, nil, nil, &r); !errors.Is(err, ErrFlowConflict) {
			t.Fatal("accepted a changed graph or reference", err)
		}
	}
	if _, err = f.Apply("another", author, cmd, now, nil, nil, &r); !errors.Is(err, ErrFlowConflict) {
		t.Fatal("cross-tenant template", err)
	}
	if _, err = f.Apply("one", author, cmd, now, nil, nil, nil); !errors.Is(err, ErrFlowConflict) {
		t.Fatal("unresolved template", err)
	}
	cmd.Expected, cmd.Template = &draft.Version, nil
	custom, err := draft.Apply("one", author, cmd, now, nil, nil, nil)
	if err != nil || custom.Template != nil || draft.Template == nil {
		t.Fatal("attributed a custom copy by graph equality or mutated history", err)
	}
}

func TestReleaseRequiresFreshSignedCandidatesAndDistinctHumanApproval(t *testing.T) {
	f := ReleaseFlow{Project: "shop", State: "EMPTY"}
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	graph := releaseGraph()
	zero := uint64(0)
	original, err := (SaveTemplate{Name: "Official", Expected: &zero, Graph: graph}).Revision("tenant", f.Project, now)
	if err != nil {
		t.Fatal(err)
	}
	ref := original.Reference()
	members, inputs := releaseWave(graph)
	step := func(user, action string, want error) {
		t.Helper()
		cmd := ReleaseCommand{Action: action, Expected: &f.Version}
		var template *ReleaseTemplate
		switch action {
		case "SAVE":
			cmd.Graph = &graph
			cmd.Template, template = &ref, &original
		case "START":
			cmd.Inputs = inputs
		case "RELEASE":
			cmd.Digest = f.Digest
		case "APPROVE", "REJECT", "CANCEL":
			cmd.Digest, cmd.Reason = f.Digest, "reviewed"
		}
		next, err := f.Apply("tenant", devops.SubjectRef{ID: user, Kind: devops.SubjectUser}, cmd, now, members, nil, template)
		if !errors.Is(err, want) {
			t.Fatalf("%s as %s: %v, want %v", action, user, err, want)
		}
		if err == nil {
			f = next
			if f.Template == nil || f.Template.ReleaseTemplateRef != ref || f.Template.Name != original.Name {
				t.Fatalf("%s dropped the chosen revision", action)
			}
		}
	}
	step("editor", "SAVE", nil)
	members[0].SourceID = "tax"
	step("activator", "ACTIVATE", ErrInvalidFlow)
	members[0].SourceID = "freight"
	step("activator", "ACTIVATE", nil)
	step("editor", "DEACTIVATE", ErrFlowConflict)
	inputs[0].Run = "another"
	step("initiator", "START", ErrFlowConflict)
	inputs[0].Run = members[0].Run
	members[1].Attempt = 2
	step("initiator", "START", nil)
	if f.State != "BLOCKED" || f.Steps(f.State)[4].State != "BLOCKED" || f.Steps(f.State)[3].State != "SKIPPED" {
		t.Fatal("retried branch reached review")
	}
	step("reviewer", "APPROVE", ErrFlowConflict)
	step("initiator", "RESET", nil)
	members[1].Attempt = 1
	step("initiator", "START", nil)
	if f.State != "WAITING_APPROVAL" || f.Steps(f.State)[4].State != "SKIPPED" || f.Current(f.Expires, members) != "EXPIRED" {
		t.Fatal("review branch or timeout incorrect")
	}
	for _, id := range []string{"editor", "activator", "initiator"} {
		step(id, "APPROVE", ErrPublicationDenied)
	}
	step("reviewer", "REJECT", nil)
	step("initiator", "RELEASE", ErrFlowConflict)
	step("editor", "RESET", nil)
	step("initiator", "START", nil)
	oldDigest := f.Digest
	step("editor", "CANCEL", nil)
	step("editor", "RESET", nil)
	step("initiator", "START", nil)
	if f.Digest == oldDigest {
		t.Fatal("reused a cancelled approval")
	}
	step("reviewer", "APPROVE", nil)
	if !f.FrozenBatchMatches("tenant") || f.FrozenBatchMatches("foreign") {
		t.Fatal("approval does not bind tenant")
	}
	for _, mutate := range []func(*ReleaseFlow){
		func(g *ReleaseFlow) { g.StartedBy = "substitute" },
		func(g *ReleaseFlow) { g.Template = nil },
		func(g *ReleaseFlow) { copy := *g.Template; copy.Version++; g.Template = &copy },
		func(g *ReleaseFlow) { g.ApprovedBy = g.Author },
		func(g *ReleaseFlow) { g.Expires = g.Expires.Add(time.Hour) },
		func(g *ReleaseFlow) { g.Version++ },
		func(g *ReleaseFlow) { g.Digest = ContentDigest([]byte("another")) },
	} {
		changed := f
		mutate(&changed)
		if _, err := changed.Apply("tenant", devops.SubjectRef{Kind: devops.SubjectUser, ID: "publisher"}, ReleaseCommand{Action: "RELEASE", Expected: &changed.Version, Digest: changed.Digest}, now, members, nil, nil); !errors.Is(err, ErrFlowConflict) {
			t.Fatal("changed frozen facts reached release", err)
		}
	}

	members[0].Target.Generation++
	step("initiator", "RELEASE", ErrFlowConflict)
	if f.Current(now, members) != "BLOCKED" {
		t.Fatal("replaced target did not invalidate approval")
	}
	members[0].Target.Generation--
	m := members[0]
	g := Enrollment{Destination: Destination{ProjectID: "shop", PipelineID: m.Pipeline, RevisionDigest: m.Revision}, Target: m.Target}
	d := Delivery{Candidate: Candidate{RunID: m.Run, Commit: m.Commit}, Artifact: &ArtifactVersion{ManifestDigest: m.Manifest}}
	d.Artifact.ID = "artifact-freight"
	h := Handoff{SourceGeneration: 2, Expected: 7}
	if f.AllowsDeployment(g, d, h, now) {
		t.Fatal("review alone deployed")
	}
	step("initiator", "RELEASE", nil)
	if !f.AllowsDeployment(g, d, h, now) || f.AllowsDeployment(g, d, h, f.Expires) {
		t.Fatal("approved deployment window not enforced")
	}
	h.Expected++
	if f.AllowsDeployment(g, d, h, now) {
		t.Fatal("unapproved hosting version")
	}
	d.Artifact.ManifestDigest = members[1].Manifest
	if f.AllowsDeployment(g, d, Handoff{}, now) {
		t.Fatal("substituted manifest")
	}
	members[0].Phase = "DEPLOYED"
	if f.Current(now, members) != "RELEASING" || f.Current(f.Expires, members) != "FAILED" {
		t.Fatal("partial release reported success or waited forever")
	}
	members[1].Phase = "DEPLOY_FAILED"
	if f.Current(now, members) != "FAILED" {
		t.Fatal("failed receipt ignored")
	}
	members[1].Phase = "DEPLOYED"
	if f.Current(now, members) != "SUCCEEDED" {
		t.Fatal("verified rollouts not complete")
	}
	step("initiator", "RESET", nil)
	step("activator", "DEACTIVATE", nil)
	if f.Controls("tax") {
		t.Fatal("deactivated editor still controls deployment")
	}
}

func TestWorkflowVersionsBindSceneAndTypedDependencies(t *testing.T) {
	actor := devops.SubjectRef{Kind: devops.SubjectUser, ID: "editor"}
	now := time.Now().UTC()
	var empty WorkflowDefinition
	apply := func(current WorkflowDefinition, c WorkflowCommand) (WorkflowDefinition, error) {
		return current.Apply("one", "shop", actor, c, now)
	}
	graph := WorkflowGraph{
		Stages: []WorkflowStage{{ID: "source", Name: "Prepare"}, {ID: "verify", Name: "Verify"}, {ID: "gate", Name: "Gate"}, {ID: "done", Name: "Done"}},
		Nodes:  []WorkflowNode{},
	}
	save := WorkflowCommand{Action: "SAVE", Expected: &empty.Revision, Name: "Hotfix", Subject: "CHANGE", Graph: &graph}
	initial, err := apply(empty, save)
	if err != nil || !initial.ValidFor("one", "shop") || initial.ValidFor("two", "shop") || initial.ValidFor("one", "other") || initial.Active != nil {
		t.Fatal("draft identity", err)
	}
	activate := WorkflowCommand{Action: "ACTIVATE", Expected: &initial.Revision, ID: initial.ID, Digest: initial.Digest}
	if _, err := apply(initial, activate); !errors.Is(err, ErrInvalidFlow) {
		t.Fatal("activated empty draft", err)
	}
	save.Expected, save.ID = &initial.Revision, initial.ID
	if _, err := apply(initial, save); !errors.Is(err, ErrFlowConflict) {
		t.Fatal("identical edit", err)
	}
	graph.Nodes = []WorkflowNode{
		{ID: "jira", Name: "Fetch", Stage: "source", Kind: "JIRA_SYNC", KindVersion: 1, Needs: []string{}, Direction: "PULL"},
		{ID: "branch", Name: "Prepare", Stage: "source", Kind: "SHADOW_BRANCH", KindVersion: 1, Needs: []string{}, Base: "TARGET"},
		{ID: "ci", Name: "Verify", Stage: "verify", Kind: "PIPELINE", KindVersion: 1, Needs: []string{"branch"}, Mode: "INVOKE", Pipeline: "freight"},
		{ID: "review", Name: "Review", Stage: "verify", Kind: "CODE_REVIEW", KindVersion: 1, Needs: []string{"jira"}, MinimumReviews: 2},
		{ID: "join", Name: "Both", Stage: "gate", Kind: "JOIN", KindVersion: 1, Needs: []string{"ci", "review"}},
		{ID: "transition", Name: "Update", Stage: "done", Kind: "JIRA_TRANSITION", KindVersion: 1, Needs: []string{"join"}, TargetStatus: "Reviewed"},
	}
	saved, err := apply(initial, save)
	if err != nil || saved.Version != 2 || saved.Revision != 2 || !saved.ValidFor("one", "shop") || len(initial.Graph.Nodes) != 0 {
		t.Fatal("versioned edit", err)
	}
	if _, err := apply(saved, activate); !errors.Is(err, ErrFlowConflict) {
		t.Fatal("stale activation", err)
	}
	activate.Expected = &saved.Revision
	if _, err := apply(saved, activate); !errors.Is(err, ErrFlowConflict) {
		t.Fatal("foreign digest", err)
	}
	activate.Digest = saved.Digest
	active, err := apply(saved, activate)
	if err != nil || !active.ValidFor("one", "shop") || active.Active == nil || *active.Active != saved.WorkflowVersion || active.Revision != 3 || saved.Active != nil {
		t.Fatal("activation", err)
	}
	save.Expected = &active.Revision
	graph.Nodes[4].Needs[1] = "branch"
	newer, err := apply(active, save)
	if err != nil || newer.Digest == active.Digest || *newer.Active != active.WorkflowVersion || active.Graph.Nodes[4].Needs[1] != "review" || !newer.ValidFor("one", "shop") || newer.Graph.Valid(true) {
		t.Fatal("dangling branch or aliased draft", err)
	}
	for _, mutate := range []func(*WorkflowCommand){
		func(c *WorkflowCommand) { c.Name = "Other" }, func(c *WorkflowCommand) { c.Subject = "RELEASE" },
	} {
		changed := save
		mutate(&changed)
		if _, err := apply(active, changed); !errors.Is(err, ErrFlowConflict) {
			t.Fatal("changed identity", err)
		}
	}
	for _, needs := range [][]string{nil, {"ci", "ci"}, {"none"}, {"join"}, {"transition"}} {
		graph.Nodes[4].Needs = needs
		if graph.Valid(false) {
			t.Fatal("accepted invalid dependency", needs)
		}
	}
	graph.Nodes[4].Needs = []string{"ci"}
	if !graph.Valid(false) || graph.Valid(true) {
		t.Fatal("incomplete join")
	}
	active.Graph.Nodes[2].Mode = "OBSERVE"
	if active.ValidFor("one", "shop") || !saved.ValidFor("one", "shop") {
		t.Fatal("activation changed underlying draft or did not bind content")
	}
}

func TestWorkflowLayoutIsVersionedIndependentlyOfActivation(t *testing.T) {
	actor := devops.SubjectRef{Kind: devops.SubjectUser, ID: "editor"}
	now := time.Now().UTC()
	var empty WorkflowDefinition
	g := WorkflowGraph{
		Stages: []WorkflowStage{{ID: "one", Name: "CI"}},
		Nodes:  []WorkflowNode{{ID: "check", Name: "Check", Stage: "one", Kind: "SOURCE_CHECK", KindVersion: 1, Needs: []string{}}},
	}
	save := WorkflowCommand{Action: "SAVE", Name: "Verify", Subject: "CHANGE", Expected: &empty.Revision, Graph: &g}
	v1, err := empty.Apply("one", "shop", actor, save, now)
	if err != nil {
		t.Fatal(err)
	}
	active, err := v1.Apply("one", "shop", actor, WorkflowCommand{Action: "ACTIVATE", ID: v1.ID, Expected: &v1.Revision, Digest: v1.Digest}, now)
	if err != nil {
		t.Fatal(err)
	}
	save.ID, save.Expected = v1.ID, &active.Revision
	g.Stages[0].Layout = &WorkflowLayout{Position: &WorkflowPoint{X: -80, Y: 0}, Width: 500}
	g.Nodes[0].Layout = &WorkflowLayout{Position: &WorkflowPoint{X: 40, Y: -125}, Height: 168}
	v2, err := active.Apply("one", "shop", actor, save, now)
	if err != nil || v2.Version != 2 || !v2.ValidFor("one", "shop") || v2.Active == nil || *v2.Active != active.WorkflowVersion || active.Graph.Stages[0].Layout != nil {
		t.Fatal("layout-only edit did not preserve the live model", err)
	}
	save.Expected = &v2.Revision
	if _, err := v2.Apply("one", "shop", actor, save, now); !errors.Is(err, ErrFlowConflict) {
		t.Fatal("repeated layout", err)
	}
	g.Nodes[0].Layout.Position.Y++
	g.Stages[0].Layout.Width++
	if !v2.ValidFor("one", "shop") {
		t.Fatal("caller mutated the saved layout")
	}
	v2.Graph.Stages[0].Layout.Position.X++
	if v2.ValidFor("one", "shop") {
		t.Fatal("digest did not bind position")
	}
	for _, bad := range []WorkflowLayout{{}, {Width: -1}, {Height: 16385}, {Position: &WorkflowPoint{X: -100001}}, {Position: &WorkflowPoint{Y: 100001}}} {
		g.Nodes[0].Layout = &bad
		if g.Valid(false) {
			t.Fatal("invalid layout accepted", bad)
		}
	}
}

func TestWorkflowComparisonSeparatesActivationsAndSavedVersions(t *testing.T) {
	actor := devops.SubjectRef{Kind: devops.SubjectUser, ID: "author"}
	var current WorkflowDefinition
	advance := func(action string) WorkflowDefinition {
		c := WorkflowCommand{Action: action, Expected: &current.Revision, ID: current.ID, Digest: current.Digest}
		if action == "SAVE" {
			c.Name, c.Subject, c.Digest = "Review", "CHANGE", ""
			c.Graph = &WorkflowGraph{Stages: []WorkflowStage{{ID: "s", Name: "CI"}}, Nodes: []WorkflowNode{
				{ID: "n", Name: "Check", Stage: "s", Kind: "APPROVAL", KindVersion: 1, Needs: []string{}, TimeoutHours: int(current.Version) + 1},
			}}
		}
		next, err := current.Apply("one", "shop", actor, c, time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		current = next
		return next
	}
	save1 := advance("SAVE")
	save2 := advance("SAVE")
	active2 := advance("ACTIVATE")
	save3 := advance("SAVE")
	save4 := advance("SAVE")
	active4 := advance("ACTIVATE")
	for _, row := range []struct {
		from, to WorkflowDefinition
		basis    string
	}{
		{save1, save2, "previous"}, {save1, active2, "previous"}, {active2, save3, "active"}, {active2, save3, "previous"},
		{active2, save4, "active"}, {save3, save4, "previous"}, {save3, active4, "previous"},
	} {
		if !row.to.MatchesBaseline(row.basis, row.from.WorkflowSummary) {
			t.Fatalf("expected %s record %d for %d", row.basis, row.from.Revision, row.to.Revision)
		}
	}
	if save1.MatchesBaseline("previous", save1.WorkflowSummary) || save2.MatchesBaseline("active", save1.WorkflowSummary) ||
		active4.MatchesBaseline("active", active2.WorkflowSummary) || active4.MatchesBaseline("previous", save4.WorkflowSummary) ||
		save4.MatchesBaseline("active", save2.WorkflowSummary) || save4.MatchesBaseline("previous", active2.WorkflowSummary) ||
		save3.MatchesBaseline("latest", active2.WorkflowSummary) {
		t.Fatal("accepted the wrong comparison")
	}
	wrong := active2.WorkflowSummary
	wrong.Digest = save1.Digest
	if save4.MatchesBaseline("active", wrong) {
		t.Fatal("unverified active digest")
	}
	wrong = save3.WorkflowSummary
	wrong.ID = workflowIdentity("other", "shop", wrong.Name)
	if save4.MatchesBaseline("previous", wrong) {
		t.Fatal("unrelated definition")
	}
}

func TestWorkflowLibraryBindsOnlyRegisteredParameters(t *testing.T) {
	types := WorkflowNodeTypes()
	codes, kinds := map[string]bool{}, map[string]bool{}
	for _, def := range types {
		want := "MODELING"
		switch def.Kind {
		case "JIRA_SYNC", "JIRA_TRANSITION", "PIPELINE", "JOIN":
			want = "CONDITIONAL"
		}
		if codes[def.Code] || kinds[def.Kind] || def.Code == "" || def.KindVersion != 1 || def.Availability != want || def.Parameters == nil {
			t.Fatal(def)
		}
		codes[def.Code], kinds[def.Kind] = true, true
	}
	types[0].Parameters[0].Options[0] = "other"
	types = WorkflowNodeTypes()
	check := func(kind string, n WorkflowNode, want bool) {
		t.Helper()
		n.ID, n.Stage, n.Name, n.Kind, n.KindVersion, n.Needs = "first", "s", "Check", kind, 1, []string{}
		if n.valid(types) != want {
			t.Fatalf("%s %+v want %t", kind, n, want)
		}
		n.KindVersion = 2
		if n.valid(types) {
			t.Fatal("unknown version", kind)
		}
	}
	for _, kind := range []string{"SOURCE_CHECK", "EXECUTION_ORIGIN", "JOINT_TEST", "JOIN"} {
		check(kind, WorkflowNode{}, true)
		check(kind, WorkflowNode{Mode: "INVOKE"}, false)
	}
	check("UNKNOWN", WorkflowNode{}, false)
	check("PIPELINE", WorkflowNode{Mode: "OBSERVE"}, true)
	check("PIPELINE", WorkflowNode{Mode: "INVOKE", Pipeline: "bad/id"}, false)
	check("PIPELINE", WorkflowNode{Mode: "OBSERVE", Direction: "PUSH"}, false)
	check("JIRA_TRANSITION", WorkflowNode{TargetStatus: " Closed "}, false)
	check("JIRA_TRANSITION", WorkflowNode{TargetStatus: strings.Repeat("a", 65)}, false)
	check("JIRA_SYNC", WorkflowNode{Direction: "PULL"}, true)
	check("JIRA_SYNC", WorkflowNode{Direction: "other"}, false)
	check("SHADOW_BRANCH", WorkflowNode{Base: "main"}, false)
	check("SECURITY_CHECK", WorkflowNode{ReportType: "DEPENDENCY_RISK"}, true)
	check("SECURITY_CHECK", WorkflowNode{ReportType: "EXECUTION_ORIGIN"}, false)
	for _, value := range []int{0, 1, 8, 9, 168, 169} {
		check("APPROVAL", WorkflowNode{TimeoutHours: value}, value >= 1 && value <= 168)
		check("CODE_REVIEW", WorkflowNode{MinimumReviews: value}, value >= 1 && value <= 8)
	}
}

func TestWorkflowGraphLimits(t *testing.T) {
	// Every branch has a path to the last stage. Only the explicit parents
	// count toward the per-node and whole-definition edge limits.
	var g WorkflowGraph
	var last []string
	for i, size := range []int{8, 4, 4, 4, 4, 4, 4, 4, 4, 4, 3, 1} {
		stage := fmt.Sprintf("s%d", i)
		g.Stages = append(g.Stages, WorkflowStage{ID: stage, Name: stage})
		next := make([]string, size)
		for j := range next {
			needs := []string{}
			if len(last) > 0 {
				needs = last
				if j > 0 {
					needs = last[:1]
				}
			}
			next[j] = fmt.Sprintf("n%d", len(g.Nodes))
			g.Nodes = append(g.Nodes, WorkflowNode{ID: next[j], Name: next[j], Stage: stage, Kind: "SOURCE_CHECK", KindVersion: 1, Needs: needs})
		}
		last = next
	}
	if !g.Valid(true) {
		t.Fatal("cannot enable a connected 12-stage definition with 48 nodes")
	}
	extra := g.clone()
	extra.Stages = append(extra.Stages, WorkflowStage{ID: "extra", Name: "Extra"})
	if extra.Valid(false) {
		t.Fatal("accepted a thirteenth stage")
	}
	extra = g.clone()
	n := extra.Nodes[0]
	n.ID = "another"
	extra.Nodes = append(extra.Nodes, n)
	if extra.Valid(false) {
		t.Fatal("accepted a 49th node")
	}
	extra = g.clone()
	extra.Nodes[12].Needs = append(slices.Clone(g.Nodes[8].Needs), "n8")
	if extra.Valid(false) {
		t.Fatal("accepted a ninth parent")
	}

	// A draft may include two complete sets of 8 × 8 links.
	g.Nodes = g.Nodes[:24]
	for i := 8; i < 24; i++ {
		g.Nodes[i].Stage = g.Stages[i/8].ID
		g.Nodes[i].Needs = []string{}
		for j := 0; j < 8; j++ {
			g.Nodes[i].Needs = append(g.Nodes[i].Needs, g.Nodes[(i/8-1)*8+j].ID)
		}
	}
	if !g.Valid(false) {
		t.Fatal("rejected 128 distinct links")
	}
	g.Nodes = append(g.Nodes, WorkflowNode{ID: "more", Name: "More", Stage: "s3", Kind: "SOURCE_CHECK", KindVersion: 1, Needs: []string{"n23"}})
	if g.Valid(false) {
		t.Fatal("accepted 129 links")
	}
}

func TestWorkflowEventReplayFencesSiblingsAndKeepsDirectDependencies(t *testing.T) {
	now := time.Now().UTC()
	actor := devops.SubjectRef{Kind: devops.SubjectUser, ID: "editor"}
	job := func(id, stage string, parents ...string) WorkflowNode {
		return WorkflowNode{ID: id, Name: id, Stage: stage, Kind: "PIPELINE", KindVersion: 1, Mode: "INVOKE", Pipeline: "build", Needs: append([]string{}, parents...)}
	}
	a, b, c := job("a", "first"), job("b", "first"), job("c", "second", "b")
	join := WorkflowNode{ID: "join", Name: "Join", Stage: "end", Kind: "JOIN", KindVersion: 1, Needs: []string{"a", "c"}}
	graph := WorkflowGraph{Stages: []WorkflowStage{{ID: "first", Name: "Parallel"}, {ID: "second", Name: "Dependent"}, {ID: "end", Name: "Result"}}, Nodes: []WorkflowNode{join, c, a, b}}
	setup := func(g WorkflowGraph) (WorkflowDefinition, WorkflowStart) {
		t.Helper()
		zero := uint64(0)
		d, err := (WorkflowDefinition{}).Apply("org", "shop", actor, WorkflowCommand{Action: "SAVE", Expected: &zero, Name: "Review", Subject: "CHANGE", Graph: &g}, now)
		if err != nil {
			t.Fatal(err)
		}
		d, err = d.Apply("org", "shop", actor, WorkflowCommand{Action: "ACTIVATE", ID: d.ID, Digest: d.Digest, Expected: &d.Revision}, now.Add(time.Second))
		if err != nil {
			t.Fatal(err)
		}
		fact := WorkflowTrigger{Scope: d.Scope, Project: d.Project, Source: "git", Repository: "123", Binding: "binding", BindingDigest: ContentDigest([]byte("bound")), Branch: "topic", Target: "main", Change: normalizedChange().Change}
		return d, WorkflowStart{ID: fact.InstanceID(d.ID), Trigger: fact, Workflow: d.ID, Revision: d.Revision, Digest: d.Digest, At: now.Add(2 * time.Second), Targets: map[devops.ResourceID]devops.PipelineRevisionReference{"build": {ID: "pipeline-revision-" + devops.ResourceID(strings.Repeat("e", 48)), ContentDigest: ContentDigest([]byte("build")), Revision: 3}}}
	}
	d, start := setup(graph)
	t.Run("shared nodes preserve a single immutable revision until a new explicit selection", func(t *testing.T) {
		pinned := graph.clone()
		ref := start.Targets["build"]
		pinned.Nodes[1].Revision = &ref
		selected, attempt := setup(pinned)
		if selected.Digest == d.Digest {
			t.Fatal("selection missing from definition digest")
		}
		ref.Revision++
		if !selected.ValidFor("org", "shop") {
			t.Fatal("draft and saved snapshot alias each other")
		}
		if i, err := RestoreWorkflow(selected, attempt, nil); err != nil || len(i.Ready()) != 2 {
			t.Fatal("exact revision unavailable", err)
		}
		original := attempt.Targets["build"]
		for _, changed := range []devops.PipelineRevisionReference{
			ref, {ID: original.ID, Revision: original.Revision, ContentDigest: ContentDigest([]byte("other"))},
			{ID: "pipeline-revision-" + devops.ResourceID(strings.Repeat("f", 48)), Revision: original.Revision, ContentDigest: original.ContentDigest},
		} {
			attempt.Targets["build"] = changed
			if _, err := RestoreWorkflow(selected, attempt, nil); err == nil {
				t.Fatal("silently followed a different activation")
			}
		}
		pinned.Nodes[2].Revision = &original
		if pinned.Valid(false) {
			t.Fatal("inconsistent references to one pipeline")
		}
		pinned.Nodes[2].Revision = nil
		pinned.Nodes[1].Mode = "OBSERVE"
		if pinned.Valid(false) {
			t.Fatal("pin on observation")
		}
		pinned.Nodes[1].Revision = nil
		pinned.Nodes[0].Revision = &original
		if pinned.Valid(false) {
			t.Fatal("pin on join")
		}
	})
	t.Run("uninvoked nodes retain the first blocked decision", func(t *testing.T) {
		i, err := RestoreWorkflow(d, start, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, node := range []WorkflowNode{b, a} {
			if err := i.Apply(WorkflowEvent{Kind: WorkflowBlocked, Sequence: len(i.Events) + 1, Node: node.ID, At: start.At, Reason: "REVISION_CHANGED"}); err != nil {
				t.Fatal(err)
			}
		}
		if n, e, count := i.FirstInterruption(); count != 2 || n.ID != b.ID || e.Run != "" || e.Reason != "REVISION_CHANGED" || i.Steps["c"].State != "SKIPPED" {
			t.Fatal("lost first admission decision", n, e, count)
		}
	})
	for _, outcome := range []devops.PipelineRunState{devops.PipelineRunFailed, devops.PipelineRunCancelled, devops.PipelineRunSucceeded} {
		i, err := RestoreWorkflow(d, start, nil)
		if err != nil || len(i.Ready()) != 2 {
			t.Fatal(err, i.Steps)
		}
		event := func(n WorkflowNode, result devops.PipelineRunState) WorkflowEvent {
			e, err := i.expected(n)
			if err != nil {
				t.Fatal(err)
			}
			e.Sequence = len(i.Events) + 1
			e.Kind = WorkflowInvoked
			if result != "" {
				e.Kind = WorkflowCompleted
				e.Outcome = result
			}
			e.At = start.At.Add(time.Duration(e.Sequence) * time.Second)
			return e
		}
		apply := func(e WorkflowEvent) {
			t.Helper()
			if err := i.Apply(e); err != nil {
				t.Fatal(err)
			}
			if err := i.Apply(e); err != nil || len(i.Events) != e.Sequence {
				t.Fatal("redelivery", err)
			}
		}
		if i.Apply(event(c, "")) == nil || i.Apply(event(a, outcome)) == nil {
			t.Fatal("premature call or result")
		}
		apply(event(a, ""))
		apply(event(b, ""))
		if i.Steps["a"].Run == i.Steps["b"].Run {
			t.Fatal("invocation collision")
		}
		wrong := event(a, outcome)
		wrong.Node = "b"
		if i.Apply(wrong) == nil {
			t.Fatal("sibling result")
		}
		wrong = event(a, outcome)
		wrong.Sequence++
		if i.Apply(wrong) == nil {
			t.Fatal("gap")
		}
		apply(event(b, devops.PipelineRunSucceeded))
		if len(i.Ready()) != 1 || i.Ready()[0].ID != "c" {
			t.Fatal("unrelated branch blocked c")
		}
		apply(event(c, ""))
		apply(event(a, outcome))
		if i.State != "RUNNING" {
			t.Fatal("lost in-flight branch")
		}
		if n, e, count := i.FirstInterruption(); outcome == devops.PipelineRunSucceeded && count != 0 ||
			outcome != devops.PipelineRunSucceeded && (count != 1 || n.ID != a.ID || e.Outcome != outcome) {
			t.Fatal("in-flight interruption", n.ID, e, count)
		}
		apply(event(c, outcome))
		recovered, err := RestoreWorkflow(d, start, i.Events)
		if err != nil || recovered.State != i.State || len(recovered.Ready()) != 0 {
			t.Fatal("restore", err)
		}
		if outcome == devops.PipelineRunSucceeded {
			if recovered.State != "SUCCEEDED" || recovered.Steps["join"].State != "SUCCEEDED" {
				t.Fatal("join did not run")
			}
		} else if recovered.State != "FAILED" || recovered.Steps["join"].State != "SKIPPED" {
			t.Fatal("failure missing")
		}
		snapshot := recovered.ExecutionGraph()
		if !snapshot.Valid(true) || len(snapshot.Nodes) != len(d.Graph.Nodes) {
			t.Fatal("incomplete execution graph")
		}
		snapshot.Stages[0].Name = "edited"
		snapshot.Nodes[0].Name = "edited"
		for _, node := range snapshot.Nodes {
			if len(node.Needs) > 0 {
				node.Needs[0] = "edited"
			}
		}
		if again := recovered.ExecutionGraph(); !again.Valid(true) || again.Stages[0].Name != d.Graph.Stages[0].Name || again.Nodes[0].Name != d.Graph.Nodes[0].Name {
			t.Fatal("display mutated the restored graph")
		}
		if n, e, count := recovered.FirstInterruption(); outcome == devops.PipelineRunSucceeded && count != 0 ||
			outcome != devops.PipelineRunSucceeded && (count != 2 || n.ID != a.ID || e.Outcome != outcome || e.Run != i.Steps[a.ID].Run) {
			t.Fatal("interruption order or skipped descendant counted", n.ID, e, count)
		}
		different := start
		different.Trigger.Change.HeadCommit = strings.Repeat("c", 40)
		different.ID = different.Trigger.InstanceID(d.ID)
		if _, err := RestoreWorkflow(d, different, i.Events); err == nil {
			t.Fatal("foreign history")
		}
	}
	for _, n := range []WorkflowNode{
		{ID: "a", Name: "A", Kind: "APPROVAL", KindVersion: 1, Stage: "first", TimeoutHours: 1, Needs: []string{}},
		{ID: "a", Name: "A", Kind: "PIPELINE", KindVersion: 1, Stage: "first", Mode: "OBSERVE", Pipeline: "build", Needs: []string{}},
	} {
		graph.Nodes[2] = n
		def, fact := setup(graph)
		if _, err := RestoreWorkflow(def, fact, nil); !errors.Is(err, ErrInvalidFlow) {
			t.Fatal("unsupported node ran", n.Kind, err)
		}
	}
}

func TestTicketWorkflowBindsClaimReceiptAndObservedVersion(t *testing.T) {
	now := time.Now().UTC()
	actor := devops.SubjectRef{Kind: devops.SubjectUser, ID: "editor"}
	g := WorkflowGraph{Stages: []WorkflowStage{{ID: "first", Name: "Load"}, {ID: "last", Name: "Move"}}, Nodes: []WorkflowNode{
		{ID: "issue", Stage: "first", Name: "Issue", Kind: "JIRA_SYNC", KindVersion: 1, Direction: "PULL", Needs: []string{}},
		{ID: "advance", Stage: "last", Name: "Advance", Kind: "JIRA_TRANSITION", KindVersion: 1, TargetStatus: "Done", Needs: []string{"issue"}},
	}}
	var zero uint64
	d, err := (WorkflowDefinition{}).Apply("org", "shop", actor, WorkflowCommand{Action: "SAVE", Name: "Issue progress", Expected: &zero, Subject: "REQUIREMENT", Graph: &g}, now)
	if err != nil {
		t.Fatal(err)
	}
	d, err = d.Apply("org", "shop", actor, WorkflowCommand{Action: "ACTIVATE", ID: d.ID, Digest: d.Digest, Expected: &d.Revision}, now)
	if err != nil {
		t.Fatal(err)
	}
	issue := JiraIssue{Revision: TicketRevision{Connection: ContentDigest([]byte("route")), Grant: ContentDigest([]byte("first")), ProjectID: "1", ID: "2", Key: "OPS-2", StatusID: "5", Status: "Ready", Updated: now}, Summary: "Delivery"}
	issue.Revision.Digest = issue.Digest()
	c := WorkflowTrigger{Scope: d.Scope, Project: d.Project, Ticket: issue.Revision}
	start := WorkflowStart{ID: c.InstanceID(d.ID), Trigger: c, Workflow: d.ID, Revision: d.Revision, Digest: d.Digest, At: now, Targets: map[devops.ResourceID]devops.PipelineRevisionReference{}}
	reconnected := c
	reconnected.Ticket.Grant = ContentDigest([]byte("second"))
	if start.ID != reconnected.InstanceID(d.ID) {
		t.Fatal("reconnect replayed an observed ticket")
	}
	reconnected.Ticket.Updated = now.Add(time.Millisecond)
	if start.ID == reconnected.InstanceID(d.ID) {
		t.Fatal("distinct update suppressed")
	}
	move := JiraMove{ID: "23", Name: "Finish", TargetID: "7", Target: "Done"}
	withScreen := move
	withScreen.RequiresInput = true
	for _, moves := range [][]JiraMove{nil, {move, move}, {withScreen}} {
		if _, err := issue.Resolve(moves, move.Target); err == nil {
			t.Fatal("unavailable or ambiguous move")
		}
	}
	syncEvent := WorkflowEvent{Sequence: 1, At: now, Kind: WorkflowSynced, Node: "issue", Snapshot: issue}
	claim := WorkflowEvent{Sequence: 2, At: now, Kind: WorkflowClaimed, Node: "advance", Move: move}
	after := issue
	after.Revision.StatusID, after.Revision.Status = move.TargetID, move.Target
	after.Revision.Digest = after.Digest()
	receipt := WorkflowEvent{Sequence: 3, At: now, Kind: WorkflowTransitioned, Node: "advance", Receipt: after.Revision}
	replay := func(events ...WorkflowEvent) (WorkflowInstance, error) { return RestoreWorkflow(d, start, events) }
	wait, err := replay(syncEvent, claim)
	if err != nil || wait.State != "RUNNING" || len(wait.Ready()) != 0 {
		t.Fatal("claimed write became callable after restart", err)
	}
	for _, modify := range []func(*TicketRevision){
		func(r *TicketRevision) { r.ID = "99" },
		func(r *TicketRevision) { r.Grant = reconnected.Ticket.Grant },
		func(r *TicketRevision) { r.Connection = ContentDigest([]byte("other")) },
		func(r *TicketRevision) { r.StatusID = move.ID },
		func(r *TicketRevision) { r.Updated = now.Add(-time.Minute) },
	} {
		wrong := receipt
		modify(&wrong.Receipt)
		if _, err := replay(syncEvent, claim, wrong); err == nil {
			t.Fatal("foreign receipt accepted")
		}
	}
	premature := receipt
	premature.Sequence = 2
	if _, err := replay(syncEvent, premature); err == nil {
		t.Fatal("success before claim")
	}
	unconfirmed := WorkflowEvent{Sequence: 3, At: now.Add(2 * time.Minute), Kind: WorkflowUnconfirmed, Node: "advance"}
	review, err := replay(syncEvent, claim, unconfirmed)
	if err != nil || review.Steps["advance"].Reason != "VERIFY_JIRA" || review.State != "FAILED" {
		t.Fatal("missing verification state", err)
	}
	late := receipt
	late.At, late.Sequence = now.Add(3*time.Minute), 4
	if err := review.Apply(late); err == nil {
		t.Fatal("late receipt rewrote a terminal result")
	}
	done, err := replay(syncEvent, claim, receipt)
	if err != nil || done.State != "SUCCEEDED" {
		t.Fatal("matching receipt", err)
	}
}
