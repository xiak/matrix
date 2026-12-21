package gitea

import (
	"strings"
	"testing"
)

func TestProtectedMergeRequiresIndependentCurrentVotes(t *testing.T) {
	head := strings.Repeat("a", 40)
	push := false
	p := protection{Required: 1, DismissStale: true, Push: &push}
	approved := pullReview{User: userResponse{ID: 2}, State: "APPROVED", Commit: head, Official: true}
	if !p.permits(1, head, []pullReview{approved}) {
		t.Fatal("valid review denied")
	}
	for _, mutate := range []func(*pullReview){
		func(r *pullReview) { r.Commit = strings.Repeat("b", 40) },
		func(r *pullReview) { r.Stale = true },
		func(r *pullReview) { r.Dismissed = true },
		func(r *pullReview) { r.Official = false },
		func(r *pullReview) { r.User.ID = 1 },
		func(r *pullReview) { r.User.ID = 0 },
		func(r *pullReview) { r.State = "REQUEST_CHANGES" },
	} {
		changed := approved
		mutate(&changed)
		if p.permits(1, head, []pullReview{changed}) {
			t.Fatalf("accepted %+v", changed)
		}
	}
	objection := approved
	objection.State = "REQUEST_CHANGES"
	if p.permits(1, head, []pullReview{approved, objection}) {
		t.Fatal("unresolved objection ignored")
	}
	p.Required = 2
	if p.permits(1, head, []pullReview{approved, approved}) {
		t.Fatal("repeat approval counted twice")
	}
	second := approved
	second.User.ID = 3
	votes := []pullReview{approved, second}
	if !p.permits(1, head, votes) {
		t.Fatal("distinct approvers denied")
	}
	push = true
	if p.permits(1, head, votes) {
		t.Fatal("accepted direct push policy")
	}
	push = false
	p.DismissStale = false
	if p.permits(1, head, votes) {
		t.Fatal("accepted weak review policy")
	}
}
