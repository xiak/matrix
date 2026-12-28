package domain

import (
	"errors"
	"strings"
	"testing"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
)

func TestRequirementTracksDesignDeferralAndAcceptanceSeparately(t *testing.T) {
	now := time.Date(2026, 12, 20, 1, 2, 3, 0, time.UTC)
	editor := devops.SubjectRef{Kind: devops.SubjectUser, ID: "editor"}
	reviewer := devops.SubjectRef{Kind: devops.SubjectUser, ID: "reviewer"}
	r := Requirement{RequirementSummary: RequirementSummary{ID: "checkout"}, Project: "web", Scope: devops.ResourceScope{TenantID: "tenant"}}
	c := RequirementCommand{Action: "SAVE", Title: "运费", Release: "v1", PlannedAt: now, Criteria: "运费正确", Risk: "HIGH", Design: "阶梯计价", Changes: []RequirementChange{}}
	for i, name := range []string{"freight", "packing", "tax"} {
		c.Changes = append(c.Changes, RequirementChange{Pipeline: devops.ResourceID(name), Run: devops.ResourceID("pipeline-run-" + strings.Repeat(string(rune('a'+i)), 48)), InputDigest: ContentDigest([]byte(name))})
	}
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
		return RequirementCommand{Action: action, Reason: "explicit decision"}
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
		return report
	}
	decide := func(report IntegrationReview, action, by string, version uint64, want error) IntegrationDecision {
		t.Helper()
		basis := report.Admission.Basis
		if action != "SUBMIT" {
			basis = report.Admission.Last.Basis
		}
		receipt, err := report.Decide(r, devops.SubjectRef{Kind: devops.SubjectUser, ID: by}, IntegrationCommand{
			Action: action, Expected: &version, Basis: basis, RequirementVersion: 2, Reason: "核实三仓"})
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
	first := decide(resume(nil, at, "READY"), "SUBMIT", "coordinator", 0, nil)
	blocked := resume(&first, at, "WAITING_EXTERNAL")
	decide(blocked, "APPROVE", "reviewer", 1, ErrRequirementConflict)
	live[1].ReviewsSatisfied = true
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
