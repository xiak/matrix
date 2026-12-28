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
