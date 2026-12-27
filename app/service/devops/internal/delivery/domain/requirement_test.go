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
