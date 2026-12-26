package mainline

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
)

func TestWorkbenchSeparatesChecksReplaysAndDeploymentEvidence(t *testing.T) {
	a, s := approvedSource(t)
	r := s.Run
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	enrollment := domain.Enrollment{PublicKey: hex.EncodeToString(key.Public().(ed25519.PublicKey)), Destination: a.Destination,
		Target: domain.DeliveryTarget{Application: "shop", Deployment: "shop-web", Component: "api", Version: 8, Generation: 3}}
	head := r.Input.Change
	candidate := domain.Candidate{RunID: r.ID, Head: head.HeadCommit, Base: head.TrustedBaseCommit, Number: head.Number, Revision: r.Input.PipelineRevisionDigest,
		Input: r.InputDigest, Binding: r.Input.RepositoryBindingDigest, MergeID: "merge", PushID: "push", Commit: a.MergeCommit}
	d := domain.Delivery{Candidate: candidate, ObservedAt: r.UpdatedAt.Add(time.Second), Phase: domain.Pending}
	state := Timeline{PipelineID: r.PipelineID, ProjectID: r.ProjectID, Revision: candidate.Revision, Enrollment: &enrollment, Deliveries: []domain.Delivery{d}}
	evidence := RunEvidence{Run: r}
	project := func() ChangeFlow {
		t.Helper()
		out, err := state.project(t.Context(), r.Scope.TenantID, []RunEvidence{evidence})
		if err != nil || len(out.Flows) != 1 {
			t.Fatalf("project %s: %v", d.Phase, err)
		}
		return out.Flows[0]
	}
	// Original check has fallen out of the MR window but its delivery remains.
	if f := project(); f.Stages[mergeStage].State != "SUCCEEDED" || f.Stages[buildStage].State != "WAITING" || len(f.History) != 0 {
		t.Fatal(f)
	}
	state.Executor = &ExecutorStatus{Command: domain.ExecutorCommand{Paused: true}}
	if f := project(); f.Reason != "EXECUTOR_PAUSED" || f.Stages[buildStage].State != "BLOCKED" {
		t.Fatal(f)
	}
	state.Executor = nil
	step := func(phase domain.DeliveryPhase, h domain.Handoff, v *domain.ArtifactVersion) {
		t.Helper()
		change := domain.Transition{RunID: r.ID, Commit: candidate.Commit, Phase: phase, Expected: d.Version, Handoff: h, Artifact: v}
		sig := domain.SignedTransition{Change: change, Signature: hex.EncodeToString(ed25519.Sign(key, change.SigningBytes(enrollment)))}
		next, err := d.Advance(enrollment, change, d.ObservedAt.Add(time.Second))
		if err != nil {
			t.Fatal(phase, err)
		}
		d = next
		state.Deliveries[0] = next
		evidence.Records = append(evidence.Records, RecordedTransition{Delivery: next, Receipt: sig})
	}
	for _, p := range []domain.DeliveryPhase{domain.Building, domain.Publishing, domain.PublishFailed, domain.Building, domain.Publishing} {
		step(p, domain.Handoff{}, nil)
	}
	if f := project(); f.Reason != "" || f.Stages[publishStage].State != "RUNNING" || f.History[2].Phase != domain.PublishFailed || f.History[4].Attempt != 2 {
		t.Fatal(f)
	}
	v := domain.ArtifactVersion{MainlineInput: domain.MainlineInput{Destination: a.Destination, RunID: r.ID, InputDigest: candidate.Input, BindingDigest: candidate.Binding, MergeCommit: candidate.Commit, SourceDigest: domain.ContentDigest([]byte("source")), Toolchain: devops.Go126OfflineToolchainImageDigest}, ManifestDigest: domain.ContentDigest([]byte("manifest"))}
	id, err := v.CommandID()
	if err != nil {
		t.Fatal(err)
	}
	v.ID = id
	step(domain.Published, domain.Handoff{}, &v)
	evidence.Artifact = &v
	h := domain.Handoff{SourceGeneration: 3, Previous: "old", Expected: 8, Generation: 4}
	step(domain.Deploying, h, nil)
	h.Operation, h.Revision, h.Observed = "deploy", "new", 9
	step(domain.DeployFailed, h, nil)
	if f := project(); f.Reason != "DEPLOY_FAILED" || f.Stages[deployStage].State != "FAILED" {
		t.Fatal(f)
	}
	state.Rollback = &domain.RollbackRequest{RunID: r.ID, ArtifactID: devops.ResourceID(v.ID), Deployment: "shop-web", Generation: 4, Previous: "old", Version: d.Version}
	if f := project(); f.Reason != "ROLLBACK_REQUESTED" || f.Stages[rollbackStage].State != "WAITING" {
		t.Fatal(f)
	}
	h = domain.Handoff{SourceGeneration: 3, Previous: "old", Expected: 9, Generation: 5}
	step(domain.RollingBack, h, nil)
	h.Operation, h.Revision, h.Observed = "rollback", "old", 10
	step(domain.RolledBack, h, nil)
	if f := project(); f.Stages[deployStage].State != "FAILED" || f.Stages[rollbackStage].State != "SUCCEEDED" || len(f.History) != 10 || f.Reason != "" ||
		f.History[5].Handoff != nil || f.History[6].Handoff == nil || f.History[6].Handoff.Operation != "" ||
		f.History[7].Handoff == nil || f.History[7].Handoff.Operation != "deploy" || f.History[7].Handoff.Revision != "new" ||
		f.History[9].Handoff == nil || *f.History[9].Handoff != h {
		t.Fatal(f)
	}

	replay, err := domain.ReplayPipelineRun(r, devops.ResourceID("operation-"+strings.Repeat("9", 64)), devops.SubjectRef{Kind: devops.SubjectUser, ID: "approver"}, d.ObservedAt.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []devops.PipelineRunState{devops.PipelineRunFetching, devops.PipelineRunVerifying, devops.PipelineRunReporting, devops.PipelineRunSucceeded} {
		var reason devops.PipelineRunReason
		if p == devops.PipelineRunSucceeded {
			reason = devops.PipelineRunReasonCompleted
		}
		replay, err = domain.AdvancePipelineRun(replay, p, reason, replay.UpdatedAt.Add(time.Second))
		if err != nil {
			t.Fatal(err)
		}
	}
	state.Checks = []Check{{RunID: replay.ID, Head: head.HeadCommit, Number: head.Number, Phase: replay.Status.State, UpdatedAt: replay.UpdatedAt}}
	out, err := state.project(t.Context(), r.Scope.TenantID, []RunEvidence{evidence, {Run: replay}})
	if err != nil || len(out.Flows) != 2 || out.Flows[0].ReplayOf != r.ID || out.Flows[0].Reason != "REPLAY_ONLY" || len(out.Flows[0].History) != 0 || out.Flows[1].RunID != r.ID {
		t.Fatal("replay inherited deployment evidence", err)
	}
	state.Checks = nil
	for _, tc := range []struct {
		name   string
		change func(*RunEvidence)
	}{
		{"foreign tenant", func(e *RunEvidence) { e.Run.Scope.TenantID = "another" }},
		{"missing signed step", func(e *RunEvidence) { e.Records = e.Records[1:] }},
		{"bad signature", func(e *RunEvidence) { e.Records[1].Receipt.Signature = strings.Repeat("0", 128) }},
		{"unrelated receipt", func(e *RunEvidence) { e.Records[1] = e.Records[4] }},
		{"edited record", func(e *RunEvidence) { e.Records[0].Delivery.Attempt++ }},
		{"missing artifact", func(e *RunEvidence) { e.Artifact = nil }},
		{"different digest", func(e *RunEvidence) {
			other := v
			other.ManifestDigest = domain.ContentDigest([]byte("other"))
			e.Artifact = &other
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			broken := evidence
			broken.Records = append([]RecordedTransition(nil), evidence.Records...)
			tc.change(&broken)
			if out, err := state.project(t.Context(), r.Scope.TenantID, []RunEvidence{broken}); !errors.Is(err, errEvidence) || len(out.Flows) > 0 || len(out.Deliveries) > 0 {
				t.Fatal("unverified evidence exposed", err)
			}
		})
	}
}

func TestWorkbenchNeedsBothEventsAndCurrentRevision(t *testing.T) {
	a, s := approvedSource(t)
	r := s.Run
	check := Check{RunID: r.ID, Number: r.Input.Change.Number, Head: r.Input.Change.HeadCommit, Phase: r.Status.State, UpdatedAt: r.UpdatedAt}
	state := Timeline{ProjectID: r.ProjectID, PipelineID: r.PipelineID, Revision: a.Destination.RevisionDigest, Checks: []Check{check}}
	want := func(reason string) {
		t.Helper()
		result, err := state.project(t.Context(), r.Scope.TenantID, []RunEvidence{{Run: r}})
		if err != nil || len(result.Flows) != 1 || result.Flows[0].Reason != reason || result.Flows[0].Stages[mergeStage].State == "SUCCEEDED" {
			t.Fatal(reason, err)
		}
	}
	want("NOT_ENROLLED")
	state.Enrollment = &domain.Enrollment{Destination: a.Destination, PublicKey: strings.Repeat("a", 64)}
	want("AWAITING_MERGE")
	state.Enrollment = nil
	state.Revision = domain.ContentDigest([]byte("changed"))
	want("REVISION_CHANGED")
	for _, data := range [][]RunEvidence{nil, {{Run: r}, {Run: r}}} {
		if _, err := state.project(t.Context(), r.Scope.TenantID, data); !errors.Is(err, errEvidence) {
			t.Fatal("accepted missing or duplicate evidence")
		}
	}
}
