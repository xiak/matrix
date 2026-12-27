package mainline

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
	iam "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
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
	state.DeploymentHeld = true
	if f := project(); f.Reason != "JOINT_RELEASE_PENDING" || f.Stages[deployStage].State != "BLOCKED" {
		t.Fatal(f)
	}
	if err := ReconcileHosting(t.Context(), nil, enrollment, d, state, false, nil); err != nil {
		t.Fatal("waiting for approval must not issue a hosting request", err)
	}
	state.DeploymentHeld = false
	sources := []ReleaseSource{{Timeline: state, Evidence: []RunEvidence{evidence}, SourceID: "one", Repository: "team/one"}}
	members, err := verifyRelease(t.Context(), r.Scope.TenantID, sources)
	if err != nil || len(members) != 1 || members[0].Attempt != 2 || members[0].Manifest != v.ManifestDigest || members[0].Target != enrollment.Target {
		t.Fatal("invalid release projection", err)
	}
	invalid := evidence
	invalid.Artifact = nil
	if joined, err := verifyRelease(t.Context(), r.Scope.TenantID, append(sources, ReleaseSource{Timeline: state, Evidence: []RunEvidence{invalid}})); err == nil || joined != nil {
		t.Fatal("partial join on invalid artifact")
	}

	h := domain.Handoff{SourceGeneration: 3, Previous: "old", Expected: 8, Generation: 4}
	checkJointFence(t, state, members[0], key, h)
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

	t.Run("historical project detail uses the original signed deployment and rollback", func(t *testing.T) {
		now := Timeline{PipelineID: r.PipelineID, ProjectID: r.ProjectID, Revision: domain.ContentDigest([]byte("replacement"))}
		repo := &changeArchive{now: now, evidence: evidence, enrollment: enrollment}
		ledger := Ledger{Store: repo}
		decision := func(action iam.Action, kind iam.ResourceKind, id devops.ResourceID) port.Authorization {
			return port.Authorization{TenantID: r.Scope.TenantID, Subject: devops.SubjectRef{Kind: devops.SubjectUser, ID: "reviewer"}, DecisionID: "read", Action: action,
				Resource: iam.ResourceReference{Kind: kind, ID: string(id)}, RequestID: "request", CorrelationID: "correlation"}
		}
		load := func() (ChangeDetail, error) {
			return ledger.Change(t.Context(), r.ProjectID, r.PipelineID, r.ID,
				decision(iam.ActionDevOpsProjectRead, iam.ResourceDevOpsProject, r.ProjectID),
				decision(iam.ActionDevOpsPipelineRead, iam.ResourcePipeline, r.PipelineID),
				decision(iam.ActionDevOpsRunRead, iam.ResourcePipelineRun, r.ID))
		}
		detail, err := load()
		if err != nil || detail.Target == nil || *detail.Target != enrollment.Target || detail.Delivery == nil || detail.Delivery.Phase != domain.RolledBack ||
			detail.Flow.Revision != r.Input.PipelineRevisionDigest || len(detail.Flow.History) != 10 ||
			detail.Flow.History[7].Handoff.Operation != "deploy" || detail.Flow.History[9].Handoff.Operation != "rollback" {
			t.Fatalf("historical chain: %+v %v", detail, err)
		}
		repo.enrollment.Target.Generation++
		if got, e := load(); !errors.Is(e, errEvidence) || got.Delivery != nil || got.Target != nil {
			t.Fatal("accepted target substituted after delivery", e)
		}
		repo.enrollment = enrollment
		repo.evidence.Records = slices.Clone(evidence.Records)
		repo.evidence.Records[0].Receipt.Signature = strings.Repeat("0", 128)
		if got, e := load(); !errors.Is(e, errEvidence) || got.Flow.RunID != "" {
			t.Fatal("exposed partial chain with invalid signature", e)
		}
	})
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

// A stale runner can still have a valid signing key and an old snapshot.
// The server checks authority again at the commit of the first hosting intent.
type changeArchive struct {
	Transaction
	now        Timeline
	evidence   RunEvidence
	enrollment domain.Enrollment
}

func (r *changeArchive) WithinMainline(_ context.Context, _ port.Authorization, fn func(Transaction, time.Time) error) error {
	return fn(r, time.Now().UTC())
}
func (r *changeArchive) ChangeSnapshot(context.Context, devops.ResourceID) (Timeline, error) {
	return r.now, nil
}
func (r *changeArchive) FlowEvidence(context.Context, []devops.ResourceID, []devops.ResourceID) ([]RunEvidence, error) {
	return []RunEvidence{r.evidence}, nil
}
func (r *changeArchive) HistoricalEnrollment(context.Context, devops.PipelineRun, domain.Candidate) (domain.Enrollment, error) {
	return r.enrollment, nil
}

type releaseFence struct {
	Transaction
	state  Timeline
	gate   domain.ReleaseFlow
	writes int
}

func (r *releaseFence) WithinMainline(_ context.Context, _ port.Authorization, fn func(Transaction, time.Time) error) error {
	return fn(r, time.Now().UTC())
}
func (r *releaseFence) Snapshot(context.Context) (Timeline, error) { return r.state, nil }
func (r *releaseFence) ReleaseFlow(context.Context, devops.ResourceID, string) (domain.ReleaseFlow, string, error) {
	return r.gate, "", nil
}
func (r *releaseFence) Append(_ context.Context, d domain.Delivery, _ domain.SignedTransition) error {
	r.writes++
	r.state.Deliveries[0] = d
	return nil
}

func checkJointFence(t *testing.T, state Timeline, member domain.ReleaseMember, key ed25519.PrivateKey, h domain.Handoff) {
	t.Helper()
	state.Deliveries = []domain.Delivery{state.Deliveries[0]}
	f := domain.ReleaseFlow{Project: state.ProjectID, State: "ARMED", Graph: &domain.ReleaseGraph{Nodes: []domain.ReleaseNode{{Kind: "VERIFY", Pipeline: state.PipelineID}}}}
	repo := &releaseFence{state: state, gate: f}
	ledger := Ledger{Store: repo}
	write := port.Authorization{TenantID: state.Enrollment.Destination.Scope.TenantID, Subject: devops.SubjectRef{Kind: devops.SubjectUser, ID: "user"}, DecisionID: "decision", Action: iam.ActionDevOpsPipelineActivate, Resource: iam.ResourceReference{Kind: iam.ResourcePipeline, ID: string(state.PipelineID)}, RequestID: "request", CorrelationID: "correlation"}
	change := domain.Transition{RunID: member.Run, Commit: member.Commit, Phase: domain.Deploying, Expected: state.Deliveries[0].Version, Handoff: h}
	send := func(want error) {
		t.Helper()
		signed := domain.SignedTransition{Change: change, Signature: hex.EncodeToString(ed25519.Sign(key, change.SigningBytes(*state.Enrollment)))}
		if _, err := ledger.Report(t.Context(), write, state.PipelineID, signed); !errors.Is(err, want) {
			t.Fatalf("signed deployment got %v want %v", err, want)
		}
	}
	send(ErrStale)
	repo.gate.State = "RELEASING"
	repo.gate.Members = []domain.ReleaseMember{member}
	repo.gate.ApprovedBy = "other"
	repo.gate.Expires = time.Now().Add(time.Hour)
	change.Handoff.Expected++
	send(ErrStale)
	change.Handoff = h
	send(nil)
	send(nil)
	if repo.writes != 1 {
		t.Fatalf("intents %d", repo.writes)
	}
}
