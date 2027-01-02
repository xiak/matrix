package domain

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
)

func TestRequirementDeliveryBindsEveryReviewedInputAndReceipt(t *testing.T) {
	input := ContentDigest([]byte("input"))
	r := Requirement{Scope: devops.ResourceScope{TenantID: "one"}, Project: "shop", RequirementSummary: RequirementSummary{ID: "quote", State: "REVIEWED", Version: 3},
		Changes: []RequirementChange{{Pipeline: "tax", Run: "pipeline-run-" + devops.ResourceID(strings.Repeat("a", 48)), InputDigest: input},
			{Pipeline: "shipping", Run: "pipeline-run-" + devops.ResourceID(strings.Repeat("b", 48)), InputDigest: input}}}
	deployed := func(i int) Delivery {
		return Delivery{Version: 6, Phase: Deployed, Candidate: Candidate{RunID: r.Changes[i].Run, Input: input}, Handoff: Handoff{Operation: "op", Observed: 2},
			Artifact: &ArtifactVersion{ManifestDigest: ContentDigest([]byte("manifest"))}}
	}
	first, second := deployed(0), deployed(1)
	tax, shipping := r.Changes[0].CheckDeployment(&first, false, true), r.Changes[1].CheckDeployment(&second, false, true)
	complete, err := r.CheckDelivery([]CheckedChange{tax, shipping})
	if err != nil || complete.Status != "READY" || complete.Digest == "" {
		t.Fatal(complete, err)
	}
	got, err := complete.Confirm(complete.Digest)
	if err != nil || len(got) != 2 || got[1].Run != second.Candidate.RunID {
		t.Fatal(got, err)
	}
	for _, items := range [][]CheckedChange{{tax}, {shipping, tax}, {tax, tax}} {
		if _, err = r.CheckDelivery(items); err == nil {
			t.Fatal("invalid receipt membership", items)
		}
	}
	for _, mutate := range []func(*Delivery){
		func(d *Delivery) { d.Version++ },
		func(d *Delivery) { d.Handoff.Operation = "later" },
		func(d *Delivery) { d.Artifact.ManifestDigest = ContentDigest([]byte("other")) },
	} {
		next := deployed(1)
		mutate(&next)
		check, e := r.CheckDelivery([]CheckedChange{tax, r.Changes[1].CheckDeployment(&next, false, true)})
		if e != nil || check.Status != "READY" {
			t.Fatal(check, e)
		}
		if _, e := check.Confirm(complete.Digest); e == nil {
			t.Fatal("accepted an unseen redeployment")
		}
	}
	checks := map[string]CheckedChange{"PENDING": r.Changes[1].CheckDeployment(nil, false, false),
		"SUPERSEDED":       r.Changes[1].CheckDeployment(&first, false, true),
		"ROLLBACK_PENDING": r.Changes[1].CheckDeployment(&second, true, true),
		"UNVERIFIED":       r.Changes[1].CheckDeployment(&second, false, false)}
	for phase, status := range map[DeliveryPhase]string{DeployFailed: "FAILED", RolledBack: "ROLLED_BACK", RollbackFailed: "ROLLBACK_FAILED"} {
		d := second
		d.Phase = phase
		checks[status] = r.Changes[1].CheckDeployment(&d, false, true)
	}
	for status, blocked := range checks {
		check, e := r.CheckDelivery([]CheckedChange{tax, blocked})
		if e != nil || check.Digest != "" || check.Status != "BLOCKED" || blocked.Status != status || blocked.Receipt != nil || blocked.Run != r.Changes[1].Run {
			t.Fatal(status, check, e)
		}
		if _, e := check.Confirm(complete.Digest); e == nil {
			t.Fatal("partial delivery", status)
		}
	}
	rec := r
	rec.State = "ACCEPTED"
	rec.Version++
	sealed, err := rec.CheckDelivery([]CheckedChange{tax, shipping})
	if err != nil || sealed.Status != "ACCEPTED" || sealed.Digest != complete.Digest {
		t.Fatal(sealed, err)
	}
	if _, err = sealed.Confirm(complete.Digest); err == nil {
		t.Fatal("historical receipt authorized a new write")
	}
	swapped := *shipping.Receipt
	swapped.Run = tax.Run
	shipping.Receipt = &swapped
	if _, err = rec.CheckDelivery([]CheckedChange{tax, shipping}); err == nil {
		t.Fatal("accepted a receipt for another run")
	}
}

func TestIterationMovesOnlyTheSelectedRequirementRevision(t *testing.T) {
	plan := NewDevelopmentPlan()
	first, second, third := uint64(0), uint64(1), uint64(2)
	create := DevelopmentCommand{Action: "CREATE_ITERATION", Title: "Delivery", Start: "2027-03-01", End: "2027-03-14", PlanVersion: &first}
	digest := ContentDigest([]byte("test"))
	for _, bad := range []string{"2027-02-29", "2027-02-28", "2028-03-01", "04-01", ""} {
		invalid := create
		invalid.End = bad
		if plan.Apply(invalid, digest) == nil || plan.Version != 0 {
			t.Fatal("invalid date", bad)
		}
	}
	if plan.Apply(create, digest) != nil || len(plan.Iterations) != 1 || plan.Version != 1 {
		t.Fatal(plan)
	}
	create.PlanVersion = &second
	create.Title = "delivery"
	if plan.Apply(create, ContentDigest([]byte("different"))) == nil {
		t.Fatal("duplicate iteration")
	}
	selectReq := DevelopmentCommand{Action: "SCHEDULE", Requirement: "checkout", RequirementVersion: 3, Iteration: plan.Iterations[0].ID, PlanVersion: &second}
	if plan.Apply(selectReq, digest) != nil || plan.Apply(selectReq, digest) == nil {
		t.Fatal("lost update", plan)
	}
	task := DevelopmentCommand{Action: "CREATE", Title: "Shipping", Requirement: "checkout", RequirementVersion: 3, PlanVersion: &third}
	if plan.CheckSelection(task, Requirement{RequirementSummary: RequirementSummary{Version: 3}}) != nil {
		t.Fatal("current placement")
	}
	task.RequirementVersion++
	if plan.CheckSelection(task, Requirement{RequirementSummary: RequirementSummary{Version: 4, State: "REVIEWED"}}) != nil || plan.CheckSelection(task, Requirement{RequirementSummary: RequirementSummary{Version: 4, State: "DRAFT"}}) == nil {
		t.Fatal("stale placement inherited")
	}
	selectReq.PlanVersion = &third
	selectReq.RequirementVersion = 4
	selectReq.Iteration = ""
	if plan.Apply(selectReq, digest) != nil || len(plan.Requirements) != 0 || plan.Version != 3 {
		t.Fatal("backlog", plan)
	}
	selectReq.Assignee = "another"
	if selectReq.Valid() {
		t.Fatal("combined assignment and plan")
	}
}

func TestTaskBranchAndReviewAreDistinctDurableSteps(t *testing.T) {
	now := time.Now().UTC()
	r := DevelopmentRoute{Tenant: "tenant", Project: "shop", Source: "external", Repository: "151", Owner: "alice", Workflow: "flow-" + strings.Repeat("a", 32), Digest: ContentDigest([]byte("flow"))}
	var b devops.RepositoryBinding
	b.ProjectID = r.Project
	b.Metadata.Scope.TenantID = r.Tenant
	b.Metadata.ID = "shop-repo"
	b.Spec = devops.RepositoryBindingSpec{SourceConnectionID: r.Source, ExternalRepositoryID: r.Repository, RepositoryPath: "shop/repo", TrustedDefaultBranch: "main"}
	b.ContentDigest = ContentDigest([]byte("binding"))
	var src devops.SourceConnection
	src.Metadata.ID = r.Source
	src.Metadata.Scope = b.Metadata.Scope
	src.Spec.AdapterID = devops.GitLabAdapterID
	src.Spec.EndpointOrigin = "https://git.example.test"
	cmd := DevelopmentCommand{Action: "CREATE", Title: "Shipping", Requirement: "shipping", RequirementVersion: 3}
	seed := ContentDigest([]byte("retry"))
	if _, err := NewDevelopmentTask(r, b, src, cmd, 4, seed, now); err == nil {
		t.Fatal("stale requirement")
	}
	d, err := NewDevelopmentTask(r, b, src, cmd, 3, seed, now)
	if err != nil || d.State != TaskTodo || d.Branch == "main" {
		t.Fatal(d, err)
	}
	src.Metadata.ResourceVersion++
	if !d.Matches(r, b, src) {
		t.Fatal("health observation detached the task")
	}
	src.Spec.EndpointOrigin = "https://other.example.test"
	if d.Matches(r, b, src) {
		t.Fatal("changed origin")
	}
	a, basis, head := strings.Repeat("a", 40), strings.Repeat("b", 40), strings.Repeat("f", 40)
	step := func(tip, base string, mr uint64, want string) {
		t.Helper()
		next, err := d.Advance(tip, base, mr, now)
		if want == "" {
			if err == nil {
				t.Fatal("accepted invalid transition", next)
			}
			return
		}
		if err != nil || next.State != want || next.Branch != d.Branch || next.Version != d.Version+1 {
			t.Fatal("invalid transition", next, err)
		}
		d = next
	}
	step(a, a, 12, "")
	step(a, a, 0, TaskBranchPending)
	step(basis, basis, 0, "")
	step(a, a, 0, TaskDeveloping)
	step(a, basis, 0, "")
	step(head, basis, 0, TaskMRPending)
	step(head, basis, 0, "")
	step(a, basis, 12, "")
	step(head, a, 12, "")
	step(head, basis, 12, TaskInReview)
	step(head, basis, 12, "")
	if d.Trigger().Change.TrustedBaseCommit != basis || d.Trigger().Change.HeadCommit != head || !ValidWorkflowInstanceID(d.InstanceID()) {
		t.Fatal("unbound result")
	}
	t.Run("only an independent reviewer can verify the frozen merge", func(t *testing.T) {
		m := TaskMerge{MR: d.MR, Head: d.Head, Commit: strings.Repeat("c", 40), MergedAt: now}
		d.AssignedBy = "planner"
		c := TaskTestCommand{ID: d.ID, Action: "REQUEST", Requirement: d.Requirement, Revision: d.RequirementVersion, Commit: m.Commit, Reviewer: "qa", Note: "Check both addresses"}
		v := TaskVerification{Current: true}
		record := func(c TaskTestCommand, actor string) error {
			return v.Record(d, m, TaskTestEvent{TaskTestCommand: c, Actor: actor, At: now})
		}
		for _, invalid := range []func(*TaskTestCommand){
			func(c *TaskTestCommand) { c.Note = " " }, func(c *TaskTestCommand) { c.Revision++ },
			func(c *TaskTestCommand) { c.Reviewer = d.Owner }, func(c *TaskTestCommand) { c.Reviewer = d.AssignedBy },
			func(c *TaskTestCommand) { c.Note = strings.Repeat("文", 601) }, func(c *TaskTestCommand) { c.Action = "PASS" },
		} {
			bad := c
			invalid(&bad)
			if record(bad, d.Owner) == nil {
				t.Fatal("accepted invalid request", bad)
			}
		}
		if record(c, d.Owner) != nil || v.Status() != "PENDING" {
			t.Fatal("no request")
		}
		reviewer, ok := d.WorkFor("qa", &m, &v)
		if !ok || reviewer.ID != d.ID || reviewer.State != "VERIFY" || reviewer.TestVersion != 1 || reviewer.MR != m.MR {
			t.Fatal("missing independent work", reviewer)
		}
		for _, actor := range []string{d.Owner, "planner", "another"} {
			if _, ok := d.WorkFor(actor, &m, &v); ok {
				t.Fatal("test claimed by", actor)
			}
		}
		stale := v
		stale.Current = false
		if _, ok := d.WorkFor("qa", &m, &stale); ok {
			t.Fatal("stale test reminder")
		}
		rejected := v
		bad := c
		bad.Expected, bad.Action, bad.Severity = 1, "PASS", "BLOCKER"
		if bad.Valid() {
			t.Fatal("passed defect")
		}
		bad.Action = "RETURN"
		if rejected.Record(d, m, TaskTestEvent{TaskTestCommand: bad, Actor: "qa", At: now}) != nil || rejected.Status() != "DEFECT" {
			t.Fatal("lost defect")
		}
		again := c
		again.Expected = 2
		if rejected.Record(d, m, TaskTestEvent{TaskTestCommand: again, Actor: d.Owner, At: now}) == nil {
			t.Fatal("defective merge resubmitted")
		}
		next := d
		next.ID = "task-" + strings.Repeat("9", 32)
		next.Branch = "feat/devops-candidates/" + next.ID
		next.State, next.Version, next.MR, next.Head, next.Base = TaskTodo, 1, 0, "", ""
		plan := uint64(3)
		fix := cmd
		fix.FixFor, fix.ReturnVersion, fix.FailedCommit, fix.PlanVersion = d.ID, 2, m.Commit, &plan
		for _, mutate := range []func(*DevelopmentCommand){
			func(x *DevelopmentCommand) { x.FailedCommit = d.Head }, func(x *DevelopmentCommand) { x.ReturnVersion++ },
			func(x *DevelopmentCommand) { x.FixFor = next.ID }, func(x *DevelopmentCommand) { x.RequirementVersion++ },
			func(x *DevelopmentCommand) { x.PlanVersion = nil }, func(x *DevelopmentCommand) { x.Action = "START" },
		} {
			other := fix
			mutate(&other)
			if next.LinkRepair(other, d, m, rejected) == nil {
				t.Fatal("accepted mismatched repair")
			}
		}
		if next.LinkRepair(fix, d, m, rejected) != nil || next.Repair.ID != d.ID || next.Repair.Reporter != "qa" {
			t.Fatal("missing defect context")
		}
		next.State, next.Version, next.MR, next.Head, next.Base = d.State, d.Version, d.MR, d.Head, d.Base
		if next.Valid() {
			t.Fatal("reused failed MR")
		}
		next.MR++
		if next.Valid() {
			t.Fatal("reused failed head")
		}
		next.Head = strings.Repeat("9", 40)
		if !next.Valid() || next.ConfirmedBy(TaskMerge{MR: next.MR, Head: next.Head, Commit: m.Commit, MergedAt: now}) {
			t.Fatal("reused failed merge")
		}

		c.Expected, c.Action = 1, "PASS"
		if record(c, "other") == nil || record(c, d.Owner) == nil || record(c, "qa") != nil || v.Status() != "PASSED" {
			t.Fatal("incorrect sign off")
		}
		c.Expected, c.Action = 2, "REQUEST"
		if record(c, d.Owner) == nil {
			t.Fatal("reopened pass")
		}

		t.Run("requirement counts a repair once and pins the independent retest", func(t *testing.T) {
			req := Requirement{RequirementSummary: RequirementSummary{ID: d.Requirement, Version: d.RequirementVersion + 1, State: "REVIEWED"}, Project: d.Project, Scope: devops.ResourceScope{TenantID: d.Tenant}, Owner: d.Owner, Changes: []RequirementChange{{Pipeline: "shop"}}}
			old := TaskEvidence{Task: d, Merge: &m, Events: rejected.Events}
			fixed := TaskMerge{MR: next.MR, Head: next.Head, Commit: strings.Repeat("e", 40), MergedAt: now}
			retest := TaskEvidence{Task: next, Merge: &fixed, Events: append([]TaskTestEvent(nil), v.Events...)}
			for i := range retest.Events {
				retest.Events[i].ID, retest.Events[i].Commit = next.ID, fixed.Commit
			}
			gate := func(rows ...TaskEvidence) *TaskGate {
				g, e := req.AssessTasks(rows, true)
				if e != nil {
					t.Fatal(e)
				}
				return g
			}
			if g := gate(old); g.OpenDefects != 1 || g.Passed != 0 || g.Merged != 1 {
				t.Fatal(g)
			}
			if g := gate(old, TaskEvidence{Task: next}); g.OpenDefects != 1 || g.Merged != 0 || g.Total != 1 {
				t.Fatal(g)
			}
			if g := gate(old, TaskEvidence{Task: next, Merge: &fixed, Events: retest.Events[:1]}); g.OpenDefects != 1 || g.Pending != 1 {
				t.Fatal(g)
			}
			if g := gate(); g.Status != "STALE" || g.Allows(req.Version) {
				t.Fatal(g)
			}
			if _, err := req.AssessTasks([]TaskEvidence{retest}, true); err == nil {
				t.Fatal("orphan repair")
			}
			foreign := old
			foreign.Task.Tenant = "another"
			if _, err := req.AssessTasks([]TaskEvidence{foreign}, true); err == nil {
				t.Fatal("tenant")
			}
			g := gate(old, retest)
			if !g.Allows(req.Version) || g.Total != 1 || g.OpenDefects != 0 || *gate(retest, old) != *g {
				t.Fatal(g)
			}
			if g.Digest == gate(TaskEvidence{Task: d, Merge: &m, Events: v.Events}).Digest {
				t.Fatal("different tests shared a digest")
			}
			req.TaskGate = g
			actor := devops.SubjectRef{Kind: devops.SubjectUser, ID: "business"}
			accept := RequirementCommand{Expected: &req.Version, Action: "ACCEPT", DeliveryDigest: ContentDigest([]byte("receipt")), Reason: "meets scope"}
			for _, digest := range []string{"", gate(old).Digest} {
				accept.TaskDigest = digest
				if _, err := req.Apply(actor, accept, now); err == nil {
					t.Fatal("stale acceptance")
				}
			}
			accept.TaskDigest = g.Digest
			if signed, err := req.Apply(actor, accept, now); err != nil || signed.State != "ACCEPTED" || *signed.TaskGate != *g {
				t.Fatal(signed, err)
			}
			other := d
			other.ID = "task-" + strings.Repeat("f", 32)
			other.Branch = "feat/devops-candidates/" + other.ID
			other.Owner = "bob"
			req.TaskGate = gate(old, retest, TaskEvidence{Task: other})
			if req.TaskGate.Total != 2 || req.TaskGate.Passed != 1 || req.TaskGate.Allows(req.Version) {
				t.Fatal(req.TaskGate)
			}
			accept.TaskDigest = req.TaskGate.Digest
			if _, err := req.Apply(actor, accept, now); err == nil {
				t.Fatal("ignored another owner's task")
			}
		})
		v.Current = false
		if v.Status() != "STALE" || len(v.Events) != 2 {
			t.Fatal("lost history")
		}
	})
}

func TestRequirementTracksDesignDeferralAndAcceptanceSeparately(t *testing.T) {
	now := time.Date(2026, 12, 20, 1, 2, 3, 0, time.UTC)
	editor := devops.SubjectRef{Kind: devops.SubjectUser, ID: "editor"}
	reviewer := devops.SubjectRef{Kind: devops.SubjectUser, ID: "reviewer"}
	r := Requirement{RequirementSummary: RequirementSummary{ID: "checkout"}, Project: "web", Scope: devops.ResourceScope{TenantID: "tenant"}}
	c := RequirementCommand{Action: "SAVE", Title: "运费", Release: "v1", PlannedAt: now, Criteria: "运费正确", Risk: "HIGH", Design: "阶梯计价", Changes: []RequirementChange{}}
	for i, name := range []string{"freight", "packing", "tax"} {
		c.Changes = append(c.Changes, RequirementChange{Pipeline: devops.ResourceID(name), Run: devops.ResourceID("pipeline-run-" + strings.Repeat(string(rune('a'+i)), 48)), InputDigest: ContentDigest([]byte(name))})
	}
	t.Run("only first links by the same author retain task scope", func(t *testing.T) {
		zero := uint64(0)
		initial := c
		initial.Expected, initial.Changes = &zero, []RequirementChange{}
		before, e := r.Apply(editor, initial, now)
		if e != nil {
			t.Fatal(e)
		}
		link := c
		link.Expected = &before.Version
		next, e := before.Apply(editor, link, now)
		if e != nil || next.FirstTaskRevision() != 1 || next.Version != 2 {
			t.Fatal("first linked changes", e)
		}
		for _, alter := range []func(*RequirementCommand){
			func(x *RequirementCommand) { x.Title += "+" }, func(x *RequirementCommand) { x.Criteria += "+" },
			func(x *RequirementCommand) { x.Risk = "LOW" }, func(x *RequirementCommand) { x.Design += "+" },
			func(x *RequirementCommand) { x.Release = "v2" }, func(x *RequirementCommand) { x.PlannedAt = now.Add(time.Hour) },
		} {
			changed := link
			alter(&changed)
			if got, e := before.Apply(editor, changed, now); e != nil || got.FirstTaskRevision() != 2 {
				t.Fatal("changed scope inherited evidence", e)
			}
		}
		if got, e := before.Apply(reviewer, link, now); e != nil || got.FirstTaskRevision() != 2 {
			t.Fatal("changed owner", e)
		}
		link.Expected = &next.Version
		link.Changes = link.Changes[:1]
		if got, e := next.Apply(editor, link, now); e != nil || got.FirstTaskRevision() != 3 {
			t.Fatal("changed links", e)
		}
	})
	apply := func(actor devops.SubjectRef, cmd RequirementCommand, state string) {
		t.Helper()
		version := r.Version
		cmd.Expected = &version
		next, err := r.Apply(actor, cmd, now)
		if err != nil || next.Version != version+1 || next.State != state || next.Actor != actor.ID || next.Owner != editor.ID || len(next.Changes) != 3 {
			t.Fatalf("%s -> %s: %v", cmd.Action, next.State, err)
		}
		r = next
	}
	decide := func(action string) RequirementCommand {
		cmd := RequirementCommand{Action: action, Reason: "explicit decision"}
		if action == "ACCEPT" {
			cmd.DeliveryDigest = ContentDigest([]byte("live"))
		}
		return cmd
	}
	apply(editor, c, "DRAFT")
	for _, action := range []string{"APPROVE", "RETURN", "ACCEPT", "REPORT_DEFECT"} {
		cmd := decide(action)
		cmd.Expected = &r.Version
		if _, err := r.Apply(editor, cmd, now); !errors.Is(err, ErrPublicationDenied) {
			t.Fatal("self approval", action, err)
		}
	}
	apply(reviewer, decide("RETURN"), "RETURNED")
	apply(editor, c, "DRAFT")
	apply(reviewer, decide("APPROVE"), "REVIEWED")
	apply(editor, decide("DEFER"), "DEFERRED")
	c.Release = "v2"
	apply(editor, c, "DRAFT")
	stale := decide("ACCEPT")
	stale.Expected = &r.Version
	if _, err := r.Apply(reviewer, stale, now); !errors.Is(err, ErrRequirementConflict) {
		t.Fatal("old design survived revision", err)
	}
	apply(reviewer, decide("APPROVE"), "REVIEWED")
	apply(reviewer, decide("ACCEPT"), "ACCEPTED")
	c.Expected = &r.Version
	if _, err := r.Apply(editor, c, now); !errors.Is(err, ErrRequirementConflict) {
		t.Fatal("accepted work silently changed", err)
	}
	apply(reviewer, decide("REPORT_DEFECT"), "DEFECT")
	apply(editor, c, "DRAFT")
	for name, change := range map[string]func(*RequirementCommand){
		"omitted references":  func(x *RequirementCommand) { x.Changes = nil },
		"same pipeline":       func(x *RequirementCommand) { x.Changes = append(x.Changes, x.Changes[0]) },
		"missing version":     func(x *RequirementCommand) { x.Expected = nil },
		"unbounded criteria":  func(x *RequirementCommand) { x.Criteria = strings.Repeat("额", 1501) },
		"line break in title": func(x *RequirementCommand) { x.Title = "cost\ntax" },
		"not UTC":             func(x *RequirementCommand) { x.PlannedAt = now.In(time.FixedZone("other", 7200)) },
		"overlong id":         func(x *RequirementCommand) { x.Release = strings.Repeat("a", 65) },
		"forged decision":     func(x *RequirementCommand) { x.Action = "APPROVE"; x.Reason = "yes" },
	} {
		other := c
		change(&other)
		if other.Validate() == nil {
			t.Error(name)
		}
	}
}

func TestRequirementIntegrationKeepsLiveAssessmentSeparateFromMergeHistory(t *testing.T) {
	at := time.Now()
	freight := RequirementChange{Pipeline: "freight", Run: "run-freight", InputDigest: ContentDigest([]byte("freight"))}
	packing := RequirementChange{Pipeline: "packing", Run: "run-packing", InputDigest: ContentDigest([]byte("packing"))}
	r := Requirement{RequirementSummary: RequirementSummary{ID: "cart", State: "REVIEWED", Version: 7}, Changes: []RequirementChange{freight, packing}}
	head, base, next := strings.Repeat("a", 40), strings.Repeat("b", 40), strings.Repeat("c", 40)
	yes, no := true, false
	v := IntegrationInput{Change: freight, Probe: MergeProbe{Number: 1}, Ready: true, Current: true, Check: devops.PipelineRunSucceeded, Head: head, Base: base}
	open := MergeObservation{Head: head, Base: base, State: "OPEN", Mergeable: &yes, ReviewsSatisfied: true}
	for _, tc := range []struct {
		want  string
		alter func(*IntegrationInput, *MergeObservation)
	}{
		{"CHECKED", func(*IntegrationInput, *MergeObservation) {}},
		{"HEAD_CHANGED", func(_ *IntegrationInput, o *MergeObservation) { o.Head = next }},
		{"BASE_CHANGED", func(_ *IntegrationInput, o *MergeObservation) { o.Base = next; o.Mergeable = &no }},
		{"BASE_CHANGED", func(i *IntegrationInput, _ *MergeObservation) { i.BaseMoved = true }},
		{"UNVERIFIED", func(_ *IntegrationInput, o *MergeObservation) { o.Base = strings.Repeat("0", 40) }},
		{"UNVERIFIED", func(_ *IntegrationInput, o *MergeObservation) { o.Mergeable = nil }},
		{"NOT_MERGEABLE", func(_ *IntegrationInput, o *MergeObservation) { o.Mergeable = &no }},
		{"REVIEW_REQUIRED", func(_ *IntegrationInput, o *MergeObservation) { o.ReviewsSatisfied = false }},
		{"CLOSED", func(_ *IntegrationInput, o *MergeObservation) { o.State = "CLOSED" }},
		{"MERGE_UNCONFIRMED", func(_ *IntegrationInput, o *MergeObservation) { o.State = "MERGED" }},
		{"CONFIG_CHANGED", func(i *IntegrationInput, _ *MergeObservation) { i.Current = false }},
		{"CHECK_INCOMPLETE", func(i *IntegrationInput, _ *MergeObservation) { i.Check = devops.PipelineRunFailed }},
		{"REPLAY", func(i *IntegrationInput, _ *MergeObservation) { i.Commit = next; i.Replay = true }},
	} {
		i, o := v, open
		tc.alter(&i, &o)
		got := i.Assess(o)
		if got.Status != tc.want || got.Commit != "" {
			t.Errorf("expected %s, got %+v", tc.want, got)
		}
	}
	b := v
	b.Change = packing
	review := func(want string) {
		t.Helper()
		got, err := r.Integration([]IntegrationItem{v.Assess(open), b.Assess(open)}, at)
		if err != nil || got.Status != want {
			t.Fatalf("want %s, got %+v %v", want, got, err)
		}
	}
	review("CHECKED")
	r.State = "DRAFT"
	review("BLOCKED")
	r.State = "REVIEWED"
	b.MergeSeen = true
	review("BLOCKED")
	v.Commit = next
	v.Current = false
	review("PARTIAL")
	b.Commit = next
	review("MERGED")
	if _, err := r.Integration([]IntegrationItem{b.Assess(open), v.Assess(open)}, at); !errors.Is(err, ErrRequirementConflict) {
		t.Fatal("accepted resequenced links")
	}
}

func TestAdmissionWorkflowJoinsAllEvidenceWithoutCreatingADecision(t *testing.T) {
	rows := make([]IntegrationItem, 8)
	for i := range rows {
		rows[i] = IntegrationItem{Status: "CHECKED", Check: devops.PipelineRunSucceeded}
	}
	v := IntegrationReview{Items: rows, Status: "CHECKED"}
	var digest string
	check := func(state, submit, approve, admission string) map[string]AdmissionNode {
		t.Helper()
		graph := v.AdmissionWorkflow(state)
		if graph.DefinitionID != "requirement-integration" || graph.DefinitionVersion != 2 || devops.ValidateDigest("definitionDigest", graph.DefinitionDigest) != nil {
			t.Fatal("invalid definition")
		}
		if digest != "" && digest != graph.DefinitionDigest {
			t.Fatal("observation changed definition")
		}
		digest = graph.DefinitionDigest
		seen := map[string]AdmissionNode{}
		for _, node := range graph.Nodes {
			if node.ID == "" || seen[node.ID].ID != "" || node.KindVersion != 1 || node.Needs == nil {
				t.Fatal("invalid node", node)
			}
			for _, dep := range node.Needs {
				if seen[dep].ID == "" {
					t.Fatal("unresolved dependency", node)
				}
			}
			seen[node.ID] = node
		}
		if seen["review"].State != state || seen["submit"].State != submit || seen["approve"].State != approve || seen["admission"].State != admission {
			t.Fatal("wrong material or decision", seen)
		}
		return seen
	}
	check("DRAFT", "REVIEW_NEEDED", "REVIEW_NEEDED", "NOT_STARTED")
	v.Status = "BLOCKED"
	rows[7].Status = "REVIEW_REQUIRED"
	v.Admission = &IntegrationStage{Status: "READY", CanSubmit: true}
	nodes := check("REVIEWED", "PASSED", "WAITING_PROVENANCE", "READY")
	if len(nodes["submit"].Needs) != 9 || !slices.Equal(append(slices.Clone(nodes["submit"].Needs), "origin"), nodes["approve"].Needs) ||
		!slices.Equal(nodes["origin"].Needs, []string{"submit"}) || nodes["origin"].State != "NOT_STARTED" ||
		!slices.Contains(nodes["submit"].Needs, "source-8") || !slices.Equal(nodes["source-8"].Needs, []string{"run-8"}) ||
		nodes["source-8"].ItemOrdinal != 8 || nodes["run-8"].ItemOrdinal != 8 || nodes["source-8"].State != "REVIEW_REQUIRED" ||
		nodes["run-8"].State != "SUCCEEDED" || !slices.Equal(nodes["admission"].Needs, []string{"submit", "approve"}) {
		t.Fatal("wrong run, join or decision dependency")
	}
	rows[0].Status = "HEAD_CHANGED"
	v.Admission = &IntegrationStage{Status: "CHANGED"}
	check("REVIEWED", "BLOCKED", "BLOCKED", "CHANGED")
	rows[0].Status, rows[7].Status = "CHECKED", "CHECKED"
	v.Status, v.Admission.Status = "CHECKED", "EXPIRED"
	v.Admission.Last = &IntegrationDecision{Definition: 2, Action: "SUBMIT", ProvenanceStatus: "PASSED", ExpiresAt: time.Now()}
	v.ObservedAt = v.Admission.Last.ExpiresAt
	if check("REVIEWED", "PASSED", "WAITING_PROVENANCE", "EXPIRED")["origin"].State != "EXPIRED" {
		t.Fatal("expired report reopened")
	}
	rows[7].Check, rows[7].Status = devops.PipelineRunFailed, "CHECK_INCOMPLETE"
	v.Status, v.Admission.Status = "BLOCKED", "BLOCKED"
	check("REVIEWED", "BLOCKED", "BLOCKED", "BLOCKED")
	rows[0].Status = "MERGED"
	v.Status, v.Admission.Status = "PARTIAL", "PARTIAL"
	check("REVIEWED", "PARTIAL", "PARTIAL", "PARTIAL")
	for i := range rows {
		rows[i].Check, rows[i].Status = devops.PipelineRunSucceeded, "MERGED"
	}
	v.Status, v.Admission.Status = "MERGED", "MERGED"
	check("REVIEWED", "MERGED", "MERGED", "MERGED")
	v.Items = rows[:1]
	if v.AdmissionWorkflow("REVIEWED").DefinitionDigest == digest {
		t.Fatal("distinct topology reused definition digest")
	}
}

func TestExecutionOriginCannotFillAReclaimedAttemptFromEarlierEvidence(t *testing.T) {
	at := time.Date(2026, 12, 29, 0, 0, 0, 0, time.UTC)
	var run devops.PipelineRun
	run.ID, run.PipelineID, run.InputDigest = "run-original", "packing", ContentDigest([]byte("input"))
	run.Status.State = devops.PipelineRunSucceeded
	link := RequirementChange{Pipeline: run.PipelineID, Run: run.ID, InputDigest: run.InputDigest}
	b := CheckBuildOrigin{Archive: ContentDigest([]byte("source")), Build: ContentDigest([]byte("build")), Check: ContentDigest([]byte("check")), Bound: true, Signed: true}
	fetch := CheckTaskWindow{Stage: "FETCH", Attempt: 1, CompletedAt: &at, Snapshot: &CheckSourceSnapshot{ArchiveDigest: b.Archive}}
	verify := CheckTaskWindow{Stage: "VERIFY", Attempt: 1, CompletedAt: &at, Origin: &b, Verification: &CheckVerification{Conclusion: "PASSED"}}
	report := CheckTaskWindow{Stage: "REPORT", Attempt: 1, CompletedAt: &at, ReportConfirmed: true}
	expect := func(reason string, records ...CheckTaskWindow) {
		t.Helper()
		got := AssessExecutionOrigin(link, run, devops.PipelineRevision{}, records)
		if got.Reason != reason || got.Evidence != "" || !got.valid() {
			t.Fatalf("expected %s without borrowed evidence, got %+v", reason, got)
		}
	}
	expect("NO_SOURCE", verify, report)
	expect("NO_BUILD", fetch, verify, CheckTaskWindow{Stage: "VERIFY", Attempt: 2}, report)
	expect("NO_REPORT", fetch, verify, report, CheckTaskWindow{Stage: "REPORT", Attempt: 2})
	b.Bound = false
	expect("MISMATCH", fetch, verify, report)
	b.Bound, b.Signed = true, false
	expect("NO_SIGNATURE", fetch, verify, report)
}

func TestIntegrationStageResumesOnlyItsReviewedInputs(t *testing.T) {
	at := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	r := Requirement{RequirementSummary: RequirementSummary{ID: "cart", Version: 2, Release: "2027.1", State: "REVIEWED"},
		Scope: devops.ResourceScope{TenantID: "shop"}, Project: "cart", Owner: "editor"}
	var inputs []IntegrationInput
	var live []MergeObservation
	yes := true
	for i, name := range []string{"packing", "freight", "tax"} {
		c := RequirementChange{Pipeline: devops.ResourceID(name), Run: devops.ResourceID("run-" + name), InputDigest: ContentDigest([]byte(name))}
		r.Changes = append(r.Changes, c)
		q := IntegrationInput{Change: c, Binding: c.Pipeline, Head: strings.Repeat("a", 40), Base: strings.Repeat("b", 40), Check: devops.PipelineRunSucceeded, Ready: true, Current: true,
			Probe: MergeProbe{Number: uint64(i + 1), ConnectionDigest: ContentDigest([]byte("connection"))}}
		inputs = append(inputs, q)
		live = append(live, MergeObservation{Head: q.Head, Base: q.Base, State: "OPEN", Mergeable: &yes, ReviewsSatisfied: i != 1})
	}
	facts := make([]ExecutionOrigin, len(r.Changes))
	for i, c := range r.Changes {
		facts[i] = ExecutionOrigin{RequirementChange: c, Status: "PASSED", Reason: "VERIFIED", Mode: "GRAPH", Revision: c.InputDigest, Archive: c.InputDigest, Build: c.InputDigest, Check: c.InputDigest, Evidence: c.InputDigest, Attempt: 1, Signed: 2}
	}
	reports := map[uint64]*ExecutionProvenance{}
	resume := func(last *IntegrationDecision, when time.Time, status string) IntegrationReview {
		t.Helper()
		var rows []IntegrationItem
		for i, q := range inputs {
			rows = append(rows, q.Assess(live[i]))
		}
		report, e := r.Integration(rows, when)
		if e != nil || report.Resume(r, inputs, last) != nil || report.Admission == nil || report.Admission.Status != status {
			t.Fatalf("resume %s: %+v %v", status, report.Admission, e)
		}
		if last != nil {
			report.Provenance = reports[last.Entry]
		}
		return report
	}
	decide := func(report IntegrationReview, action, by string, version uint64, want error) IntegrationDecision {
		t.Helper()
		basis := report.Admission.Basis
		if action != "SUBMIT" {
			basis = report.Admission.Last.Basis
		}
		var digest string
		if action == "SUBMIT" && report.Admission.CanSubmit {
			var err error
			report.Provenance, err = IssueProvenance(r.Changes, version+1, basis, report.ObservedAt, facts)
			if err != nil {
				t.Fatal(err)
			}
			reports[version+1] = report.Provenance
		}
		if action == "APPROVE" && report.Provenance != nil {
			digest = report.Provenance.Digest
		}
		receipt, err := report.Decide(r, devops.SubjectRef{Kind: devops.SubjectUser, ID: by}, IntegrationCommand{
			Action: action, Expected: &version, Basis: basis, RequirementVersion: 2, Reason: "核实三仓", ProvenanceDigest: digest})
		if !errors.Is(err, want) || want == nil && (receipt.Version != version+1 || receipt.Actor != by || receipt.Action != action) {
			t.Fatal(action, receipt, err)
		}
		return receipt
	}
	headOnly := resume(nil, at, "READY")
	inputs[0].Trial = devops.MergeTrial{Status: "PREPARED", MergeBase: inputs[0].Base, ArchiveDigest: ContentDigest([]byte("combined"))}
	combined := resume(nil, at, "READY")
	if combined.Admission.Basis == headOnly.Admission.Basis || combined.Items[0].Trial == nil || !combined.Items[0].Trial.Equal(&inputs[0].Trial) || headOnly.Resume(r, inputs, nil) == nil {
		t.Fatal("trial evidence not bound to application")
	}
	t.Run("report is ordered, bound to one entry and independent of external review", func(t *testing.T) {
		original := slices.Clone(facts)
		defer func() { facts = original; delete(reports, 1) }()
		if _, err := IssueProvenance(r.Changes, 1, combined.Admission.Basis, at, facts[:2]); err == nil {
			t.Fatal("accepted incomplete evidence")
		}
		facts[0], facts[1] = facts[1], facts[0]
		if _, err := IssueProvenance(r.Changes, 1, combined.Admission.Basis, at, facts); err == nil {
			t.Fatal("accepted reordered runs")
		}
		facts = slices.Clone(original)
		facts[0] = ExecutionOrigin{RequirementChange: r.Changes[0], Status: "MISSING", Reason: "NO_REPORT"}
		facts[1] = ExecutionOrigin{RequirementChange: r.Changes[1], Status: "MISMATCH", Reason: "MISMATCH"}
		submitted := decide(combined, "SUBMIT", "coordinator", 0, nil)
		if submitted.ProvenanceStatus != "MISMATCH" {
			t.Fatal("lost mismatch behind missing material")
		}
		facts[1] = original[1]
		pending := resume(&submitted, at, "PROVENANCE_BLOCKED")
		graph := pending.AdmissionWorkflow("REVIEWED")
		if !slices.ContainsFunc(graph.Nodes, func(n AdmissionNode) bool { return n.ID == "origin" && n.State == "MISMATCH" }) || !slices.ContainsFunc(graph.Nodes, func(n AdmissionNode) bool { return n.ID == "approve" && n.State == "BLOCKED" }) {
			t.Fatal("blocked application did not retain its independent verdict")
		}
		decide(pending, "APPROVE", "reviewer", 1, ErrRequirementConflict)
		ret := decide(pending, "RETURN", "reviewer", 1, nil)
		if resume(&ret, at, "RETURNED").originState() != "INVALIDATED" {
			t.Fatal("return left an active report")
		}
		copy := *pending.Provenance
		copy.Items = slices.Clone(copy.Items)
		copy.Items[2].Evidence = ContentDigest([]byte("different result"))
		if copy.Matches(submitted, r.Changes) {
			t.Fatal("accepted altered report")
		}
		copy = *pending.Provenance
		copy.ExpiresAt = copy.ExpiresAt.Add(time.Second)
		if copy.Matches(submitted, r.Changes) {
			t.Fatal("accepted extended lifetime")
		}
		if !pending.Provenance.Matches(submitted, r.Changes) {
			t.Fatal("historical receipt depended on current facts")
		}
	})
	first := decide(resume(nil, at, "READY"), "SUBMIT", "coordinator", 0, nil)
	blocked := resume(&first, at, "WAITING_EXTERNAL")
	decide(blocked, "APPROVE", "reviewer", 1, ErrRequirementConflict)
	live[1].ReviewsSatisfied = true
	t.Run("recorded version one keeps its original approval rules", func(t *testing.T) {
		last := first
		last.Definition, last.ProvenanceStatus, last.ProvenanceDigest = 1, "", ""
		old := resume(&last, at, "WAITING_REVIEW")
		old.Provenance = nil
		if old.originState() != "LEGACY" || !old.Provenance.Matches(last, r.Changes) {
			t.Fatal("invented a historical origin report")
		}
		d := decide(old, "APPROVE", "reviewer", 1, nil)
		if d.Definition != 1 || d.ProvenanceDigest != "" {
			t.Fatal("legacy receipt upgraded on approval")
		}
	})
	pending := resume(&first, at.Add(time.Second), "WAITING_REVIEW")
	for _, by := range []string{"editor", "coordinator"} {
		decide(pending, "APPROVE", by, 1, ErrPublicationDenied)
	}
	decide(pending, "CANCEL", "other", 1, ErrPublicationDenied)
	decide(pending, "SUBMIT", "coordinator", 1, ErrRequirementConflict)
	inputs[1].BaseMoved = true
	decide(resume(&first, at, "CHANGED"), "APPROVE", "reviewer", 1, ErrRequirementConflict)
	inputs[1].BaseMoved = false
	inputs[2].Probe.ConnectionDigest = ContentDigest([]byte("rotated"))
	decide(resume(&first, at, "CHANGED"), "APPROVE", "reviewer", 1, ErrRequirementConflict)
	inputs[2].Probe.ConnectionDigest = inputs[0].Probe.ConnectionDigest
	live[2].State = ""
	failed := resume(&first, at, "BLOCKED")
	decide(failed, "APPROVE", "reviewer", 1, ErrRequirementConflict)
	returned := decide(failed, "RETURN", "reviewer", 1, nil)
	live[2].State = "OPEN"
	second := decide(resume(&returned, at, "RETURNED"), "SUBMIT", "editor", 2, nil)
	if second.Entry != 3 || second.Basis != first.Basis {
		t.Fatal("entry not distinct from evidence")
	}
	fresh := resume(&second, at, "WAITING_REVIEW")
	if first.ProvenanceDigest == second.ProvenanceDigest {
		t.Fatal("same evidence crossed entries")
	}
	stale := fresh
	stale.Provenance = reports[1]
	decide(stale, "APPROVE", "reviewer", 3, ErrRequirementConflict)
	if !slices.ContainsFunc(blocked.AdmissionWorkflow("REVIEWED").Nodes, func(n AdmissionNode) bool { return n.ID == "origin" && n.State == "PASSED" }) {
		t.Fatal("waiting for the provider suppressed the independent check")
	}
	decide(fresh, "APPROVE", "reviewer", 1, ErrRequirementConflict)
	expired := resume(&second, second.ExpiresAt, "EXPIRED")
	decide(expired, "APPROVE", "reviewer", 3, ErrRequirementConflict)
	third := decide(expired, "SUBMIT", "editor", 3, nil)
	passed := decide(resume(&third, third.SubmittedAt, "WAITING_REVIEW"), "APPROVE", "reviewer", 4, nil)
	approved := resume(&passed, third.SubmittedAt, "APPROVED")
	decide(approved, "APPROVE", "reviewer", 5, ErrRequirementConflict)
	withdrawn := decide(approved, "CANCEL", "editor", 5, nil)
	resume(&withdrawn, third.SubmittedAt, "CANCELLED")
	inputs[0].Commit = strings.Repeat("c", 40)
	partial := resume(&passed, third.SubmittedAt, "PARTIAL")
	resume(nil, third.SubmittedAt, "PARTIAL")
	decide(partial, "CANCEL", "editor", 5, ErrRequirementConflict)
	if partial.Admission.CanSubmit || partial.Items[0].Commit != inputs[0].Commit {
		t.Fatal("lost completed branch")
	}
	inputs[1].Commit, inputs[2].Commit = inputs[0].Commit, inputs[0].Commit
	resume(&passed, third.SubmittedAt, "MERGED")
	r.Version++
	if approved.Resume(r, inputs, &passed) == nil {
		t.Fatal("obsolete approval reused")
	}
}

func TestReleaseIntegrationReconcilesSharedTrialsAndContestedTargets(t *testing.T) {
	at := time.Date(2026, 12, 11, 11, 12, 13, 0, time.UTC)
	set := IntegrationSet{Scope: devops.ResourceScope{TenantID: "shop"}, Project: "cart", Release: "spring",
		Policy: NewPlanPolicy("shop", "cart", 0, PlatformPlanLimits()), Decisions: make([]IntegrationDecision, 2)}
	yes := true
	var current []MergeObservation
	for i, n := range []string{"freight", "packing", "tax"} {
		link := RequirementChange{Pipeline: devops.ResourceID(n), Run: devops.ResourceID("pipeline-run-" + ContentDigest([]byte(n))[7:55]), InputDigest: ContentDigest([]byte(n))}
		q := IntegrationInput{SourceOrigin: "provider-" + n, Change: link, Binding: link.Pipeline, Head: strings.Repeat("a", 40), Base: strings.Repeat("b", 40), Check: devops.PipelineRunSucceeded, Ready: true, Current: true,
			Probe: MergeProbe{Number: uint64(i + 1), Scope: set.Scope, ConnectionDigest: ContentDigest([]byte(n)), Binding: devops.RepositoryBindingSpec{SourceConnectionID: link.Pipeline, ExternalRepositoryID: "1", TrustedDefaultBranch: "main"}},
			Trial: devops.MergeTrial{Status: "PREPARED", MergeBase: strings.Repeat("c", 40), ArchiveDigest: ContentDigest([]byte(n + " tree"))}}
		set.Inputs = append(set.Inputs, q)
		current = append(current, MergeObservation{Head: q.Head, Base: q.Base, State: "OPEN", Mergeable: &yes, ReviewsSatisfied: true})
	}
	for i, n := range []string{"checkout", "invoice"} {
		set.Members = append(set.Members, Requirement{Scope: set.Scope, Project: set.Project, Owner: "author",
			RequirementSummary: RequirementSummary{ID: n, Title: n, Release: set.Release, Version: 2, State: "REVIEWED"},
			Changes:            []RequirementChange{set.Inputs[i].Change, set.Inputs[i+1].Change}})
	}
	check := func(want string, when time.Time) ReleaseIntegration {
		t.Helper()
		var rows []IntegrationItem
		for i, q := range set.Inputs {
			rows = append(rows, q.Assess(current[i]))
		}
		report, err := set.Assess(rows, when)
		if err != nil || report.Status != want || report.Digest == "" || len(report.Items) != 3 || len(report.Members) != 2 || report.Members[0].Runs[1] != report.Members[1].Runs[0] {
			t.Fatalf("expected %s: %+v %v", want, report, err)
		}
		return report
	}
	t.Run("two requirements pin different runs of the same MR snapshot", func(t *testing.T) {
		s := set
		s.Members = slices.Clone(set.Members)
		s.Inputs = []IntegrationInput{set.Inputs[0], set.Inputs[0]}
		s.Inputs[1].Change.Run = devops.ResourceID("pipeline-run-" + ContentDigest([]byte("second run"))[7:55])
		for i := range s.Members {
			s.Members[i].Changes = []RequirementChange{s.Inputs[i].Change}
		}
		rows := []IntegrationItem{s.Inputs[0].Assess(current[0]), s.Inputs[1].Assess(current[0])}
		report, err := s.Assess(rows, at)
		if err != nil || len(report.Items) != 2 || len(report.Members) != 2 || len(report.Conflicts) != 0 {
			t.Fatalf("same change must retain two checks without competing: %+v %v", report, err)
		}
		for i, member := range report.Members {
			if !slices.Equal(member.Runs, []devops.ResourceID{s.Inputs[i].Change.Run}) || report.Items[i].Run != member.Runs[0] {
				t.Fatalf("wrong check for %s: %v", member.ID, member.Runs)
			}
		}
		rows[0], rows[1] = rows[1], rows[0]
		if _, err := s.Assess(rows, at); !errors.Is(err, ErrRequirementConflict) {
			t.Fatal("swapped evidence accepted for runs with identical inputs")
		}
	})
	ready := check("BLOCKED", at)
	for i, m := range ready.Members {
		if m.Admission != "READY" {
			t.Fatal(m)
		}
		set.Decisions[i] = IntegrationDecision{Scope: set.Scope, Project: set.Project, ID: m.ID, RequirementVersion: m.Version, Release: set.Release, Definition: 1,
			Entry: 1, Version: 2, Action: "APPROVE", Requester: "author", Actor: "reviewer", Reason: "checked", SubmittedAt: at, RecordedAt: at, ExpiresAt: at.Add(24 * time.Hour), Basis: m.Basis}
		if i == 0 {
			check("BLOCKED", at)
		}
	}
	baseline := check("READY", at)
	first := uint64(0)
	cmd := JointCommand{Release: set.Release, Digest: baseline.Digest, Host: baseline.Items[1].Run, Expected: &first}
	plan, err := baseline.PlanJoint(cmd)
	if err != nil || len(plan.Sources) != 3 || plan.Sources[0].Run != cmd.Host || plan.Sources[1].Run != baseline.Items[0].Run || plan.Sources[2].Digest != baseline.Items[2].Trial.ArchiveDigest {
		t.Fatalf("missing joint member: %+v %v", plan, err)
	}
	first = 1
	next, err := baseline.PlanJoint(cmd)
	if err != nil || plan.ExecutionID() == next.ExecutionID() {
		t.Fatal("joint retry shares execution")
	}
	for _, mutate := range []func(*ReleaseIntegration){
		func(v *ReleaseIntegration) { v.Items = v.Items[:1] },
		func(v *ReleaseIntegration) { v.Status = "BLOCKED" },
		func(v *ReleaseIntegration) { v.Digest = ContentDigest(nil) },
		func(v *ReleaseIntegration) { v.Items[1].Trial = nil },
		func(v *ReleaseIntegration) { v.Items[1].Binding = v.Items[0].Binding },
	} {
		invalid := baseline
		invalid.Items = append([]IntegrationItem(nil), baseline.Items...)
		mutate(&invalid)
		if _, err := invalid.PlanJoint(cmd); err == nil {
			t.Fatal("accepted incomplete, stale or overlapping joint plan")
		}
	}
	if check("READY", at.Add(time.Hour)).Digest != baseline.Digest || check("BLOCKED", at.Add(24*time.Hour)).Members[1].Admission != "EXPIRED" {
		t.Fatal("clock changed a stable digest or extended the approval")
	}
	t.Run("compare real merge to original joint inputs", func(t *testing.T) {
		s := set
		s.Inputs = append([]IntegrationInput(nil), set.Inputs...)
		s.Decisions = append([]IntegrationDecision(nil), set.Decisions...)
		observed := append([]MergeObservation(nil), current...)
		prior := JointCheck{Host: cmd.Host, Digest: baseline.Digest, Attempt: 2, Status: "PASSED", Test: "PASSED", Vet: "PASSED",
			RequestedAt: at.Add(time.Second), CompletedAt: at.Add(time.Minute), Archive: ContentDigest([]byte("test archive")), Receipt: ContentDigest([]byte("signed proof"))}
		merge := func(i int) {
			v := &s.Inputs[i]
			v.Commit = strings.Repeat("d", 40)
			v.MergeSeen, v.BaseMoved = true, true
			v.FirstMergeEvent = at.Add(time.Duration(i+2) * time.Minute)
			observed[i] = MergeObservation{Head: v.Head, Base: v.Base, State: "MERGED", Commit: v.Commit, Tip: v.Commit, ReviewsSatisfied: true, Archive: v.Trial.ArchiveDigest}
		}
		now := at.Add(10 * time.Minute)
		var assessment ReleaseIntegration
		compare := func(expected, reason string, proof *JointCheck) *ReleaseReconciliation {
			t.Helper()
			var items []IntegrationItem
			for i, v := range s.Inputs {
				items = append(items, v.Assess(observed[i]))
			}
			r, e := s.Assess(items, now)
			if e != nil {
				t.Fatal(e)
			}
			r.Reconciliation, e = s.Reconcile(r, observed)
			if e != nil {
				t.Fatal(e)
			}
			r.CompareJoint(proof)
			assessment = r
			out := r.Reconciliation
			if out.Status != expected || out.Reason != reason || r.Joint != nil || r.Status == "READY" || r.Items[0].Status != "MERGED" || r.Items[0].Commit == "" ||
				(out.Prior != nil) != (expected != "BLOCKED") {
				t.Fatalf("%s/%s: %+v", expected, reason, out)
			}
			return out
		}
		merge(0)
		v := compare("REMAINING", "", &prior)
		if v.Items[0].Status != "MATCHED" || v.Items[1].Status != "REMAINING" || v.Prior.Digest != baseline.Digest {
			t.Fatal(v)
		}
		compare("BLOCKED", "JOINT", nil)
		for _, bad := range []func(*JointCheck){
			func(j *JointCheck) { j.Digest = ContentDigest(nil) }, func(j *JointCheck) { j.CompletedAt = s.Inputs[0].FirstMergeEvent },
			func(j *JointCheck) { j.Host = "unrelated" }, func(j *JointCheck) { j.Receipt = "" }, func(j *JointCheck) { j.Test = "FAILED" },
			func(j *JointCheck) { j.Status = "UNAVAILABLE" }, func(j *JointCheck) { j.RequestedAt = at.Add(-time.Minute) },
		} {
			x := prior
			bad(&x)
			compare("BLOCKED", "JOINT", &x)
		}
		save := observed[0]
		for name, bad := range map[string]func(*MergeObservation){
			"DIFFERENT":  func(o *MergeObservation) { o.Archive = ContentDigest(nil) },
			"MOVED":      func(o *MergeObservation) { o.Tip = strings.Repeat("e", 40) },
			"UNVERIFIED": func(o *MergeObservation) { o.Base = o.Head },
		} {
			bad(&observed[0])
			if compare("BLOCKED", "SOURCE", &prior).Items[0].Status != name {
				t.Fatal(name)
			}
			observed[0] = save
		}
		s.Inputs[0].Ready = false
		if compare("BLOCKED", "SOURCE", &prior).Items[0].Status != "UNVERIFIED" {
			t.Fatal("lost the distinction between missing trial and unavailable source")
		}
		s.Inputs[0].Ready = true
		s.Inputs[0].Diverged = true
		compare("BLOCKED", "SOURCE", &prior)
		s.Inputs[0].Diverged = false
		s.Inputs[1].BaseMoved = true
		compare("BLOCKED", "SOURCE", &prior)
		s.Inputs[1].BaseMoved = false
		merge(1)
		merge(2)
		compare("MATCHED", "", &prior)
		t.Run("seal the reviewed commits in a separate lane", func(t *testing.T) {
			k := DutyKey{Scope: s.Scope, Project: s.Project, Release: s.Release, Channel: "NORMAL"}
			heads := []RequirementSummary{s.Members[0].RequirementSummary, s.Members[1].RequirementSummary}
			basis, err := k.Basis(heads, s.Policy.Limits.MaxRequirements)
			if err != nil {
				t.Fatal(err)
			}
			user := devops.SubjectRef{Kind: devops.SubjectUser, ID: "keeper"}
			c := SealCommand{Release: k.Release, Channel: k.Channel, Expected: new(uint64), DutyVersion: 3, Reason: "spring checkout", ReportDigest: assessment.Digest, Receipt: prior.Receipt}
			duty := DutyDecision{DutyKey: k, Version: 3, RecordedAt: at, Active: &DutyTerm{User: user.ID, AssignedBy: "coordinator", Digest: basis.Digest, ExpiresAt: now.Add(time.Minute)}}
			empty := SourceBaseline{DutyKey: k}
			b, e := s.Seal(c, empty, duty, user, assessment)
			if e != nil || b.Version != 1 || b.Previous != "" || !b.Valid() || b.Report.Reconciliation.Prior.Receipt != prior.Receipt || len(b.Connections) != 3 {
				t.Fatalf("sealed history %v %+v", e, b)
			}
			copy := b
			copy.Actor = "other"
			if copy.Valid() {
				t.Fatal("changed signer")
			}
			copy = b
			copy.Connections = append([]devops.ResourceID(nil), b.Connections...)
			copy.Connections[1] = "other"
			if copy.Valid() {
				t.Fatal("redirected history")
			}
			for _, mutate := range []func(*SealCommand){
				func(q *SealCommand) { q.Channel = "HOTFIX" }, func(q *SealCommand) { q.DutyVersion++ }, func(q *SealCommand) { q.Expected = nil },
				func(q *SealCommand) { q.Receipt = ContentDigest(nil) }, func(q *SealCommand) { q.ReportDigest = ContentDigest(nil) }, func(q *SealCommand) { q.Reason = "" }} {
				other := c
				mutate(&other)
				if _, err := s.Seal(other, empty, duty, user, assessment); err == nil {
					t.Fatal("accepted different intent")
				}
			}
			if _, err := s.Seal(c, empty, duty, devops.SubjectRef{Kind: devops.SubjectUser, ID: "coordinator"}, assessment); err == nil {
				t.Fatal("dispatch authority sealed")
			}
			handover := duty
			handover.Version++
			if _, err := s.Seal(c, empty, handover, user, assessment); err == nil {
				t.Fatal("handover not observed")
			}
			if s.CheckSeal(c, empty, duty, user, duty.Active.ExpiresAt) == nil {
				t.Fatal("sealed at expiry")
			}
			copySet := s
			copySet.Members = append([]Requirement(nil), s.Members...)
			copySet.Members[1].Version++
			if _, err := copySet.Seal(c, empty, duty, user, assessment); err == nil {
				t.Fatal("changed scope")
			}
			if _, err := s.Seal(c, b, duty, user, assessment); err == nil {
				t.Fatal("stale predecessor")
			}
			c.Expected = &b.Version
			if _, err := s.Seal(c, b, duty, user, assessment); err == nil {
				t.Fatal("duplicate baseline")
			}
		})
		s.Inputs[2].Probe.ConnectionDigest = ContentDigest(nil)
		compare("BLOCKED", "ADMISSION", &prior)
		s.Inputs[2].Probe.ConnectionDigest = set.Inputs[2].Probe.ConnectionDigest
		s.Decisions[0].RecordedAt = s.Inputs[0].FirstMergeEvent
		compare("BLOCKED", "ADMISSION", &prior)
		s.Decisions[0] = set.Decisions[0]
		now = at.Add(24 * time.Hour)
		compare("BLOCKED", "ADMISSION", &prior)
	})
	// Different installations can both assign repository 1. An alias for
	// the same installation and branch must not mask two different MRs.
	old := set.Inputs[1]
	set.Inputs[1].SourceOrigin = set.Inputs[0].SourceOrigin
	if c := check("BLOCKED", at).Conflicts; len(c) != 1 || c[0].First != set.Inputs[0].Change.Run || c[0].Second != old.Change.Run {
		t.Fatal(c)
	}
	set.Inputs[1].Probe.Binding.TrustedDefaultBranch = "different"
	check("READY", at)
	set.Inputs[1] = old
	current[1].Base = strings.Repeat("e", 40)
	stale := check("BLOCKED", at)
	if stale.Digest == baseline.Digest || stale.Members[0].Admission != "CHANGED" || stale.Members[1].Admission != "CHANGED" || stale.Items[2].Status != "CHECKED" {
		t.Fatal("base drift did not follow the shared input")
	}
	current[1].Base = old.Base
	set.Inputs[1].Trial = devops.MergeTrial{}
	headOnly := check("BLOCKED", at)
	for i, m := range headOnly.Members {
		set.Decisions[i].Basis = m.Basis
	}
	if check("BLOCKED", at).Members[0].Admission != "APPROVED" {
		t.Fatal("missing trial must block even after approval")
	}
	set.Inputs[1] = old
	for i := range set.Inputs {
		set.Inputs[i].Commit = strings.Repeat("d", 40)
		if i < 2 {
			check("PARTIAL", at)
		}
	}
	check("MERGED", at)
	set.Members[1].Changes = []RequirementChange{}
	set.Members[1].State = "DEFERRED"
	set.Decisions[1] = IntegrationDecision{}
	set.Inputs = set.Inputs[:2]
	r, e := set.Assess([]IntegrationItem{set.Inputs[0].Item(), set.Inputs[1].Item()}, at)
	if e != nil || r.Status != "PARTIAL" || r.Members[1].State != "DEFERRED" {
		t.Fatal("deferred member lost", r, e)
	}
}

func TestReleaseIntegrationNeverEvaluatesAPrefix(t *testing.T) {
	s := IntegrationSet{Scope: devops.ResourceScope{TenantID: "tenant"}, Project: "p", Release: "R", Policy: NewPlanPolicy("tenant", "p", 0, PlatformPlanLimits())}
	check := func(want string) {
		t.Helper()
		got, e := s.Assess(nil, time.Now())
		if e != nil || got.Status != want || got.Digest != "" || got.Items == nil || got.Members == nil || got.Conflicts == nil || len(got.Items)+len(got.Members)+len(got.Conflicts) != 0 {
			t.Fatal(want, got, e)
		}
	}
	check("EMPTY")
	for _, c := range "abcdefghi" {
		key := devops.ResourceID(string(c))
		s.Members = append(s.Members, Requirement{Scope: s.Scope, Project: s.Project, RequirementSummary: RequirementSummary{ID: string(c), Title: "cart", State: "DRAFT", Release: "R", Version: 1}, Changes: []RequirementChange{{Pipeline: key, Run: key}}})
	}
	check("LIMIT")
	s.Members = s.Members[:2]
	s.Members[1].Changes[0].Run = "a"
	if _, _, e := s.Selection(); !errors.Is(e, ErrRequirementConflict) {
		t.Fatal("contradictory links accepted")
	}
	s.Policy = NewPlanPolicy("tenant", "p", 3, PlanLimits{MaxRequirements: 1, MaxWindowMinutes: 15})
	check("LIMIT")
}

func TestIntegrationDutyRequiresIndependentAssignmentAndExplicitTakeover(t *testing.T) {
	now := time.Date(2026, 12, 29, 9, 0, 0, 0, time.UTC)
	key := DutyKey{Scope: devops.ResourceScope{TenantID: "tenant"}, Project: "web", Release: "R1", Channel: "NORMAL"}
	heads := []RequirementSummary{{ID: "a", Title: "Design", Release: "R1", Version: 1, State: "DRAFT"}, {ID: "b", Title: "Check", Release: "R1", Version: 2, State: "REVIEWED"}}
	b, err := key.Basis(heads, 2)
	if err != nil || b.Coverage != "CURRENT" || len(b.Members) != 2 {
		t.Fatal(b, err)
	}
	alt := key
	alt.Channel = "HOTFIX"
	other, _ := alt.Basis(heads, 2)
	limit, _ := key.Basis(heads, 1)
	empty, _ := key.Basis(nil, 2)
	if b.Digest == other.Digest || limit.Coverage != "LIMIT" || limit.Digest != "" || len(limit.Members) != 0 || empty.Coverage != "EMPTY" {
		t.Fatal("lane and limit separation lost")
	}
	if _, err := key.Basis([]RequirementSummary{heads[1], heads[0]}, 2); !errors.Is(err, ErrPublicationDenied) {
		t.Fatal(err)
	}
	d := DutyDecision{DutyKey: key}
	do := func(user, action string, scope DutyBasis, want error) {
		t.Helper()
		v := d.Version
		cmd := DutyCommand{Release: "R1", Channel: key.Channel, Action: action, Reason: "scheduled cover", Expected: &v}
		if cmd.NeedsBasis() {
			cmd.Digest = scope.Digest
		}
		if action == "REQUEST" {
			cmd.ExpiresAt = now.Add(time.Hour)
		}
		actor := devops.SubjectRef{Kind: devops.SubjectUser, ID: user}
		next, e := d.Apply(actor, cmd, scope, now)
		if !errors.Is(e, want) {
			t.Fatalf("%s %s: %v, want %v", user, action, e, want)
		}
		if e != nil {
			return
		}
		if _, e := next.Apply(actor, cmd, scope, now); !errors.Is(e, ErrRequirementConflict) {
			t.Fatalf("stale: %v", e)
		}
		if next.Version != d.Version+1 || next.Actor != user || next.Action != action {
			t.Fatalf("receipt %+v", next)
		}
		d = next
	}
	do("first", "REQUEST", b, nil)
	request := d
	do("second", "REQUEST", b, ErrRequirementConflict)
	do("first", "ASSIGN", b, ErrPublicationDenied)
	do("first", "ACCEPT", b, ErrRequirementConflict)
	do("lead", "ASSIGN", b, nil)
	if request.Pending.AssignedBy != "" {
		t.Fatal("request changed")
	}
	do("lead", "ACCEPT", b, ErrPublicationDenied)
	do("first", "ACCEPT", b, nil)
	do("second", "REQUEST", b, nil)
	do("lead", "WITHDRAW", b, ErrPublicationDenied)
	do("lead", "ASSIGN", b, nil)
	if a, p := d.Status(now, b); a != "ACTIVE" || p != "ASSIGNED" || d.Active.User != "first" {
		t.Fatal(a, p)
	}
	heads[0].Version++
	newer, _ := key.Basis(heads, 2)
	if a, p := d.Status(now, newer); a != "CHANGED" || p != "CHANGED" {
		t.Fatal(a, p)
	}
	do("second", "ACCEPT", newer, ErrRequirementConflict)
	do("second", "WITHDRAW", limit, nil)
	do("second", "REQUEST", newer, nil)
	do("lead", "ASSIGN", newer, nil)
	do("second", "ACCEPT", newer, nil)
	if d.Active.User != "second" || d.Pending != nil {
		t.Fatal("did not hand over")
	}
	do("third", "REQUEST", newer, nil)
	do("lead", "END", empty, nil)
	if d.Pending.User != "third" || d.Active != nil {
		t.Fatal("forced takeover")
	}
	do("lead", "CANCEL", empty, nil)
	do("second", "REQUEST", newer, nil)
	do("lead", "ASSIGN", newer, nil)
	do("second", "ACCEPT", newer, nil)
	do("third", "REQUEST", newer, nil)
	now = now.Add(time.Hour)
	if a, p := d.Status(now, newer); a != "EXPIRED" || p != "EXPIRED" {
		t.Fatal(a, p)
	}
	do("lead", "ASSIGN", newer, ErrRequirementConflict)
	do("second", "REQUEST", newer, nil)
	if d.Active != nil {
		t.Fatal("resurrected predecessor")
	}
}

func TestRequirementVerificationBindsRevisionAndReturnAddress(t *testing.T) {
	scope := devops.ResourceScope{TenantID: "tenant"}
	now := time.Now().UTC()
	r := Requirement{RequirementSummary: RequirementSummary{ID: "checkout", Version: 3, State: "REVIEWED"}, Scope: scope, Project: "shop", Changes: []RequirementChange{
		{Pipeline: "p", Run: "r", InputDigest: ContentDigest([]byte("input"))}, {Pipeline: "q", Run: "s", InputDigest: ContentDigest([]byte("other"))},
	}}
	source := devops.PipelineRun{Scope: scope, ProjectID: r.Project, PipelineID: "p", ID: "r", InputDigest: r.Changes[0].InputDigest, Input: devops.PipelineRunInput{PipelineRevisionID: "active", PipelineRevisionDigest: ContentDigest([]byte("revision")), RepositoryBindingID: "freight", Change: devops.ChangeIdentity{Number: 1, HeadCommit: strings.Repeat("f", 40), TrustedBaseCommit: strings.Repeat("e", 40)}}, Status: devops.PipelineRunStatus{State: "FAILED", CompletedAt: &now}}
	v, err := r.Verification(1, source, true)
	if err != nil || !v.Eligible || v.Entry != 0 || v.Node != "verify-1" || v.ReportTo != "WORKFLOW" {
		t.Fatal("first entry", err)
	}
	if _, err = r.Verification(2, source, true); err == nil {
		t.Fatal("sibling run accepted")
	}
	draft := r
	draft.State = "DRAFT"
	if stale, _ := draft.Verification(1, source, true); stale.Eligible {
		t.Fatal("launched before review")
	}
	if stale, _ := r.Verification(1, source, false); stale.Eligible || stale.Basis != v.Basis {
		t.Fatal("moved selection")
	}
	updated := r
	updated.Version++
	if next, _ := updated.Verification(1, source, true); next.Instance == v.Instance || next.Basis == v.Basis {
		t.Fatal("changed revision retained identity")
	}
	child := source
	child.ID = "child"
	child.Replay = &devops.PipelineRunReplay{SourceRunID: source.ID, CommandID: "operation"}
	if again, _ := r.Verification(1, child, true); again.Eligible {
		t.Fatal("recursive verification")
	}
	receipt := v.WorkflowReceipt
	receipt.Operation = "different"
	receipt.Entry = 1
	if v.ObserveChild(receipt, child) == nil {
		t.Fatal("substituted operation")
	}
	receipt.Operation = "operation"
	for _, mutate := range []func(*devops.PipelineRun){
		func(c *devops.PipelineRun) { c.Scope.TenantID = "alien" },
		func(c *devops.PipelineRun) { c.ProjectID = "elsewhere" },
		func(c *devops.PipelineRun) { c.Input.Change.TrustedBaseCommit = strings.Repeat("1", 40) },
		func(c *devops.PipelineRun) { c.Input.PipelineRevisionID = "changed" },
		func(c *devops.PipelineRun) { c.Replay = nil },
	} {
		other := child
		mutate(&other)
		if v.ObserveChild(receipt, other) == nil || v.Child != nil {
			t.Fatal("substituted child")
		}
	}
	child.Status = devops.PipelineRunStatus{State: "VERIFYING"}
	if err = v.ObserveChild(receipt, child); err != nil || v.Child.Run != child.ID || v.Eligible {
		t.Fatal("overlapping entry", err)
	}
}

func TestReleaseProgressReconcilesSharedReceipts(t *testing.T) {
	s := IntegrationSet{Scope: devops.ResourceScope{TenantID: "one"}, Project: "shop", Release: "April", Policy: NewPlanPolicy("one", "shop", 0, PlatformPlanLimits())}
	link := RequirementChange{Pipeline: "cart", Run: "pipeline-run-" + devops.ResourceID(strings.Repeat("a", 48)), InputDigest: ContentDigest([]byte("cart"))}
	for _, id := range []string{"coupon", "tax"} {
		s.Members = append(s.Members, Requirement{Scope: s.Scope, Project: s.Project, RequirementSummary: RequirementSummary{Release: s.Release, ID: id, State: "ACCEPTED", Version: 3}, Changes: []RequirementChange{link}})
	}
	signed := func(i int, op string) *RequirementDelivery {
		t.Helper()
		item := s.Members[i].Changes[0]
		check, e := s.Members[i].CheckDelivery([]CheckedChange{{RequirementChange: item, Status: "DEPLOYED", Receipt: &DeploymentReceipt{
			Run: item.Run, Version: 4, Operation: devops.ResourceID(op), Manifest: ContentDigest([]byte("manifest"))}}})
		if e != nil {
			t.Fatal(e)
		}
		return check
	}
	now := time.Now()
	checks := []*RequirementDelivery{signed(0, "one"), signed(1, "one")}
	got, e := s.Progress(checks, now)
	if e != nil || got.Status != "ACCEPTED" || got.AcceptanceDigest == "" {
		t.Fatal("matching receipts", got, e)
	}
	checks[1] = signed(1, "two")
	if val, e := s.Progress(checks, now); e != nil || val.Status != "CONFLICT" || val.AcceptanceDigest != "" {
		t.Fatal("conflicting operations", val, e)
	}
	checks[1] = signed(1, "one")
	s.Members[1].Version++
	if _, e := s.Progress(checks, now); !errors.Is(e, ErrRequirementConflict) {
		t.Fatal("stale receipt", e)
	}
	checks[1] = signed(1, "one")
	if val, e := s.Progress(checks, now); e != nil || val.AcceptanceDigest == got.AcceptanceDigest {
		t.Fatal("signature reused across revisions", e)
	}
	s.Members[1].Changes[0].Run = "pipeline-run-" + devops.ResourceID(strings.Repeat("b", 48))
	checks[1] = signed(1, "one")
	if val, e := s.Progress(checks, now); e != nil || val.Status != "CONFLICT" || val.AcceptanceDigest != "" {
		t.Fatal("multiple deployments of the same service", e)
	}
	s.Members[1].State = "DRAFT"
	checks[1] = nil
	if val, e := s.Progress(checks, now); e != nil || val.Status != "IN_PROGRESS" || val.AcceptanceDigest != "" {
		t.Fatal("draft in a signed release", e)
	}
}
