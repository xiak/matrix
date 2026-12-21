package domain

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
)

func TestMainlineReceiptFencesConcurrentWorkAndBindsPublishedBytes(t *testing.T) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32))
	digest := ContentDigest([]byte("registry instance"))
	e := Enrollment{PublicKey: hex.EncodeToString(key.Public().(ed25519.PublicKey)), Destination: Destination{Scope: devops.ResourceScope{TenantID: "tenant-one"}, ProjectID: "orders", PipelineID: "pipeline-one", Repository: "team/orders", RegistryPin: digest, RevisionDigest: digest}}
	c := Candidate{RunID: devops.ResourceID("pipeline-run-" + strings.Repeat("2", 48)), Commit: strings.Repeat("c", 40), Head: strings.Repeat("b", 40), Base: strings.Repeat("a", 40), Revision: digest, Input: digest, Binding: digest, Number: 1}
	d := Delivery{Candidate: c, Phase: Pending}
	now := domainTime()
	v := ArtifactVersion{MainlineInput: MainlineInput{Destination: e.Destination, RunID: c.RunID, InputDigest: c.Input, BindingDigest: c.Binding, MergeCommit: c.Commit, SourceDigest: digest, Toolchain: devops.Go126OfflineToolchainImageDigest}, ManifestDigest: digest}
	v.ID, _ = v.CommandID()
	advance := func(phase DeliveryPhase, artifact *ArtifactVersion, accept bool) {
		t.Helper()
		cmd := Transition{RunID: c.RunID, Commit: c.Commit, Expected: d.Version, Phase: phase, Artifact: artifact}
		s := SignedTransition{Change: cmd, Signature: hex.EncodeToString(ed25519.Sign(key, cmd.SigningBytes(e)))}
		raw, _ := json.Marshal(s)
		var decoded SignedTransition
		if err := devops.Decode(bytes.NewReader(raw), &decoded); err != nil || decoded.Verify(e) != nil {
			t.Fatalf("wire roundtrip failed %v", err)
		}
		decoded.Change.Expected++
		if decoded.Verify(e) == nil {
			t.Fatal("changed receipt verified")
		}
		next, err := d.Advance(e, cmd, now)
		if accept != (err == nil) {
			t.Fatalf("%s -> %s want %v err %v", d.Phase, phase, accept, err)
		}
		if accept {
			d = next
		}
	}
	advance(Published, &v, false)
	advance(Building, nil, true)
	advance(Building, nil, false)
	now = d.LeaseUntil
	advance(Publishing, nil, false)
	advance(Building, nil, true)
	advance(Publishing, nil, true)
	advance(PublishFailed, nil, true)
	advance(Building, nil, true)
	advance(Publishing, nil, true)
	other := v
	other.MergeCommit = c.Head
	advance(Published, &other, false)
	advance(Published, &v, true)
	advance(Building, nil, false)
	if d.Attempt != 3 || d.Artifact == nil || *d.Artifact != v {
		t.Fatal("lost publication")
	}
	exhausted := Delivery{Phase: BuildFailed, Attempt: 3}
	if exhausted.Claimable(now) {
		t.Fatal("unbounded retries")
	}
}

func TestApplicationHandoffFreezesIntentAndRestoresOnlyThePriorRevision(t *testing.T) {
	digest := ContentDigest([]byte("registry"))
	e := Enrollment{PublicKey: strings.Repeat("ab", 32), Destination: Destination{Scope: devops.ResourceScope{TenantID: "tenant-one"}, ProjectID: "orders", PipelineID: "pipeline-one", Repository: "team/orders", RegistryPin: digest, RevisionDigest: digest}}
	d := Delivery{Candidate: Candidate{RunID: "run-1", Commit: strings.Repeat("a", 40), Revision: digest}, Phase: Published, Artifact: &ArtifactVersion{ManifestDigest: digest}}
	advance := func(p DeliveryPhase, h Handoff, allowed bool) {
		t.Helper()
		change := Transition{RunID: d.Candidate.RunID, Commit: d.Candidate.Commit, Expected: d.Version, Phase: p, Handoff: h}
		next, err := d.Advance(e, change, domainTime())
		if (err == nil) != allowed {
			t.Fatalf("%s -> %s %v expected %v: %v", d.Phase, p, h, allowed, err)
		}
		if allowed {
			if next.Artifact != d.Artifact || next.Handoff != h || next.Version != d.Version+1 {
				t.Fatal("receipt or artifact lost")
			}
			d = next
		}
	}
	h := Handoff{SourceGeneration: 2, Expected: 5, Previous: "baseline", Generation: 3}
	advance(Deploying, h, false)
	e.Target = DeliveryTarget{Application: "orders", Deployment: "api", Component: "web", Generation: 2, Version: 5}
	bad := h
	bad.Generation++
	advance(Deploying, bad, false)
	advance(Deploying, h, true)
	advance(Deployed, h, false)
	h.Operation, h.Revision, h.Observed = "operation-3", "updated", 8
	bad = h
	bad.Previous = "foreign"
	advance(Deployed, bad, false)
	advance(Deployed, h, true)
	restore := Handoff{SourceGeneration: 2, Expected: 7, Previous: "baseline", Generation: 4}
	advance(RollingBack, restore, false)
	restore.Expected = 8
	advance(RollingBack, restore, true)
	restore.Operation, restore.Revision, restore.Observed = "operation-4", "wrong", 11
	advance(RolledBack, restore, false)
	restore.Revision = "baseline"
	advance(RolledBack, restore, true)
	advance(RollingBack, restore, false)
}

func TestMainlineRequiresTheActiveRevisionAndExactMerge(t *testing.T) {
	pending := lifecycleRunAtState(t, devops.PipelineRunReporting)
	run, err := AdvancePipelineRun(pending, devops.PipelineRunSucceeded, devops.PipelineRunReasonCompleted, pending.UpdatedAt.Add(time.Microsecond))
	if err != nil {
		t.Fatal(err)
	}
	conn, binding := readySource(t)
	p := mustNewPipeline(t)
	activation, err := ActivatePipeline(p, p.Metadata.ResourceVersion, devops.SubjectRef{Kind: devops.SubjectUser, ID: "user-lifecycle"}, binding, domainTime().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	d := Destination{Scope: run.Scope, ProjectID: run.ProjectID, PipelineID: run.PipelineID, RevisionDigest: run.Input.PipelineRevisionDigest, RegistryPin: ContentDigest([]byte("registry")), Repository: "team/service"}
	if err := AuthorizeMainline(d, run, activation.Pipeline, binding, conn); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*Destination){
		func(v *Destination) { v.Scope.TenantID = "tenant-two" },
		func(v *Destination) { v.ProjectID = "another-project" },
		func(v *Destination) { v.RevisionDigest = ContentDigest([]byte("other")) },
		func(v *Destination) { v.Repository = "team/../secret" },
		func(v *Destination) { v.Repository = "team/service:latest" },
	} {
		v := d
		change(&v)
		if AuthorizeMainline(v, run, activation.Pipeline, binding, conn) == nil {
			t.Fatal("foreign or mutable destination accepted")
		}
	}
	if AuthorizeMainline(d, pending, activation.Pipeline, binding, conn) == nil {
		t.Fatal("unfinished run authorized")
	}
	parents := []string{run.Input.Change.TrustedBaseCommit, run.Input.Change.HeadCommit}
	merge := strings.Repeat("e", 40)
	if SelectMerge(run, merge, parents) != nil {
		t.Fatal("exact merge rejected")
	}
	for _, invalid := range [][]string{nil, parents[:1], {parents[1], parents[0]}, {merge, parents[1]}, {parents[0], merge}} {
		if SelectMerge(run, merge, invalid) == nil {
			t.Fatal("unrelated merge accepted")
		}
	}
}

func TestRollbackDecisionIsBoundToOneHostedGeneration(t *testing.T) {
	e := Enrollment{Destination: Destination{RevisionDigest: "revision"}, Target: DeliveryTarget{Deployment: "prod"}}
	d := Delivery{Candidate: Candidate{RunID: "run-one", Revision: "revision"}, Phase: Deployed, Version: 8, Artifact: &ArtifactVersion{ID: "artifact-one"}, Handoff: Handoff{Generation: 2, Observed: 6, Previous: "original"}}
	r := RollbackRequest{RunID: "run-one", Version: 8, ArtifactID: "artifact-one", Deployment: "prod", Generation: 2, Previous: "original"}
	if !r.Matches(e, d) {
		t.Fatal("current release denied")
	}
	for _, f := range []func(*RollbackRequest){
		func(v *RollbackRequest) { v.Generation++ }, func(v *RollbackRequest) { v.Previous = "foreign" },
		func(v *RollbackRequest) { v.ArtifactID = "another" }, func(v *RollbackRequest) { v.RunID = "another" },
		func(v *RollbackRequest) { v.Version-- }, func(v *RollbackRequest) { v.Deployment = "test" },
	} {
		v := r
		f(&v)
		if v.Matches(e, d) {
			t.Fatal("stale or redirected rollback")
		}
	}
	for _, phase := range []DeliveryPhase{RollingBack, RolledBack, Deploying, Published, Pending} {
		d.Phase = phase
		if r.Matches(e, d) {
			t.Errorf("unexpected rollback in %s", phase)
		}
	}
}
