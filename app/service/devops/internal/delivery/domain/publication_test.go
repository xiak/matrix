package domain

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	sourcev1 "github.com/xiak/matrix/api/adapter/devopssource/v1"
	devops "github.com/xiak/matrix/api/devops/v1"
)

func TestInventoryIsCanonicalAndBoundToPublishedTransition(t *testing.T) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize))
	digest := ContentDigest([]byte("fixture"))
	e := Enrollment{PublicKey: hex.EncodeToString(key.Public().(ed25519.PublicKey)), Destination: Destination{Scope: devops.ResourceScope{TenantID: "tenant-one"}, ProjectID: "checkout", PipelineID: "freight", Repository: "team/freight", RegistryPin: digest, RevisionDigest: digest}}
	inv := GoInventory{GoVersion: "go1.26.8", Module: "checkout/freight", BinaryDigest: digest, Modules: []LinkedModule{{Path: "example.org/fee", Version: "v1.2.3"}}}
	if err := inv.Validate(); err != nil {
		t.Fatal(err)
	}
	change := Transition{Phase: Published, Inventory: &inv}
	signed := SignedTransition{Change: change, Signature: hex.EncodeToString(ed25519.Sign(key, change.SigningBytes(e)))}
	if signed.Verify(e) != nil {
		t.Fatal("signature")
	}
	wire, err := json.Marshal(signed)
	var received SignedTransition
	if err != nil {
		t.Fatal(err)
	}
	if err = devops.Decode(bytes.NewReader(wire), &received); err != nil || received.Verify(e) != nil {
		t.Fatal("signed publication cannot cross the strict machine API", err)
	}
	inv.Modules[0].Version = "v1.3.0"
	if signed.Verify(e) == nil {
		t.Fatal("changed inventory validated")
	}
	signed.Change.Inventory = nil
	if signed.Verify(e) == nil {
		t.Fatal("stripped inventory validated")
	}
	m := inv.Modules[0]
	for _, invalid := range [][]LinkedModule{nil, {m, m},
		{{Path: "../local", Version: m.Version}},
		{{Path: m.Path, Version: "latest"}},
		{{Path: m.Path, Version: m.Version, Local: true, Replacement: &ModuleVersion{Path: "new.example/a", Version: "v0.2.0"}}},
		{{Path: m.Path, Version: m.Version, Replacement: &ModuleVersion{Path: "/tmp/private", Version: "v1.0.0"}}},
		{{Path: "z", Version: "v0.1.0"}, m}} {
		inv.Modules = invalid
		if inv.Validate() == nil {
			t.Fatal("invalid module list accepted", invalid)
		}
	}
	inv.Modules = make([]LinkedModule, MaxLinkedModules)
	for i := range inv.Modules {
		inv.Modules[i] = LinkedModule{Path: fmt.Sprintf("test.example.org/m%03d", i), Version: "v1.0.0"}
	}
	if inv.Validate() != nil {
		t.Fatal("full inventory should fit")
	}
	inv.Modules = append(inv.Modules, LinkedModule{Path: "z.example.org/lib", Version: "v1.0.0"})
	if inv.Validate() == nil {
		t.Fatal("oversized module count")
	}
	inv.Modules = inv.Modules[:MaxLinkedModules]
	for i := range inv.Modules {
		inv.Modules[i].Path += strings.Repeat("z", 215)
	}
	if inv.Validate() == nil {
		t.Fatal("oversized receipt")
	}
	inv.Modules = []LinkedModule{}
	if inv.Validate() != nil {
		t.Fatal("a verified empty module set is valid")
	}
	d := Delivery{Phase: Pending, Candidate: Candidate{RunID: "run", Commit: "commit", Revision: digest}}
	if _, err := d.Advance(e, Transition{Phase: Building, RunID: "run", Commit: "commit", Inventory: &inv}, domainTime()); err == nil {
		t.Fatal("inventory attached to the wrong phase")
	}
}

func TestSoftwareReleaseFreezesOneVerifiedBuild(t *testing.T) {
	d := ContentDigest([]byte("original"))
	scope := devops.ResourceScope{TenantID: "tenant-one"}
	v := ArtifactVersion{MainlineInput: MainlineInput{Destination: Destination{Scope: scope, ProjectID: "orders", PipelineID: "cart", Repository: "team/cart", RegistryPin: d, RevisionDigest: d},
		RunID: devops.ResourceID("pipeline-run-" + strings.Repeat("2", 48)), InputDigest: d, BindingDigest: d, MergeCommit: strings.Repeat("c", 40), SourceDigest: d, Toolchain: devops.Go126OfflineToolchainImageDigest}, ManifestDigest: d}
	v.ID, _ = v.CommandID()
	user := devops.SubjectRef{Kind: devops.SubjectUser, ID: "editor"}
	now := domainTime()
	var zero uint64
	pre := false
	c := SoftwareReleaseCommand{Action: "SAVE", Expected: &zero, ManifestDigest: d, Title: "订单", Notes: "运费\n支持免邮", Prerelease: &pre, Run: v.RunID, InputDigest: d}
	r := SoftwareRelease{SoftwareReleaseSummary: SoftwareReleaseSummary{Tag: "Cart-1.2.0"}, Scope: scope, Project: "orders", Pipeline: "cart"}
	for _, tag := range []string{"", ".", "..", "v..2", "v1.", "v/2", "v%2F2", "v 1", "v🧪", strings.Repeat("a", 65)} {
		if ValidReleaseTag(tag) {
			t.Fatalf("ambiguous label %q", tag)
		}
	}
	for _, notes := range []string{"", "notes ", "a\r\nb", "a\u202eb", strings.Repeat("文", 1501)} {
		bad := c
		bad.Notes = notes
		if bad.Validate() == nil {
			t.Fatal("ambiguous notes accepted")
		}
	}
	draft, err := r.Apply(user, c, v, "MISSING", now)
	if err != nil || draft.InventoryStatus != "MISSING" || draft.Version != 1 || draft.State != "DRAFT" {
		t.Fatal("legacy inventory must remain explicitly missing", err)
	}
	other := v
	other.RunID = devops.ResourceID("pipeline-run-" + strings.Repeat("3", 48))
	other.ID, _ = other.CommandID()
	c.Expected = &draft.Version
	c.Run = other.RunID
	if _, err = draft.Apply(user, c, other, "MISSING", now); err != ErrSoftwareReleaseConflict {
		t.Fatal("replaced run under identical manifest", err)
	}
	publish := SoftwareReleaseCommand{Action: "PUBLISH", Expected: &draft.Version, ManifestDigest: d}
	if _, err = draft.Apply(user, publish, v, "VERIFIED", now); err != ErrSoftwareReleaseConflict {
		t.Fatal("invented inventory", err)
	}
	if _, err = draft.Apply(user, publish, v, "MISSING", now.Add(-time.Second)); err != ErrSoftwareReleaseConflict {
		t.Fatal("time moved backwards", err)
	}
	publish.ManifestDigest = ContentDigest([]byte("other"))
	if _, err = draft.Apply(user, publish, v, "MISSING", now); err != ErrSoftwareReleaseConflict {
		t.Fatal("confirmation used the wrong manifest", err)
	}
	publish.ManifestDigest = d
	release, err := draft.Apply(user, publish, v, "MISSING", now)
	if err != nil || release.State != "PUBLISHED" || release.Version != 2 || release.Prerelease {
		t.Fatal("an immutable existing receipt can be described without a host", err)
	}
	publish.Expected = &release.Version
	if _, err = release.Apply(user, publish, v, "MISSING", now); err != ErrSoftwareReleaseConflict {
		t.Fatal("republished a frozen label", err)
	}
}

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

func deliveryRouteFixture(key string) DeliveryRoute {
	digest := ContentDigest([]byte("active"))
	target := DeliveryTarget{Application: "store", Deployment: "canary", Component: "freight", Generation: 4, Version: 11}
	d := Destination{Scope: devops.ResourceScope{TenantID: "tenant-one"}, ProjectID: "orders", PipelineID: "pipeline-one", Repository: "team/freight", RegistryPin: digest, RevisionDigest: digest}
	route := DeliveryRoute{Pool: PoolWorkload{Tenant: "tenant-one", Connection: "git", Owner: devops.SubjectRef{Kind: devops.SubjectUser, ID: "operator"}, Pool: "orders", Signer: key},
		RevisionID: "activated", BindingID: "freight-git", BindingDigest: digest, Assignment: Assignment{Pipeline: d.PipelineID, Version: 1,
			Command: ExecutorCommand{ExecutorID: "release", ProfileDigest: digest, Revision: digest, Deploy: true}, Enrollment: Enrollment{Destination: d, PublicKey: key, Target: target}}}
	return route
}

func TestDeliveryAttestationCannotMoveBetweenAssignmentsOrCapacityReports(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(nil)
	r := deliveryRouteFixture(hex.EncodeToString(pub))
	pool, _ := r.Pool.ID()
	id, _ := r.ID()
	now := time.Now().UTC().Truncate(time.Microsecond)
	q := RouteChallenge{PoolID: pool, Workload: id, RevisionID: r.RevisionID, BindingID: r.BindingID, BindingDigest: r.BindingDigest, Assignment: r.Assignment,
		Consent: ContentDigest([]byte("scope")), Renewal: ContentDigest([]byte("observation")), Nonce: ContentDigest([]byte("random"))}
	a := RouteAttestation{ObservedAt: now}
	a.Signature = hex.EncodeToString(ed25519.Sign(key, a.SigningBytes(q)))
	if a.Verify(r, q, now) != nil {
		t.Fatal("denied exact approval")
	}
	other := ContentDigest([]byte("other"))
	for i, change := range []func(*RouteChallenge){
		func(v *RouteChallenge) { v.Nonce = other },
		func(v *RouteChallenge) { v.Workload = "route-" + strings.Repeat("b", 64) },
		func(v *RouteChallenge) { v.PoolID = "pool-" + strings.Repeat("b", 64) },
		func(v *RouteChallenge) { v.Consent = other },
		func(v *RouteChallenge) { v.Renewal = other },
		func(v *RouteChallenge) { v.BindingID = "other" },
		func(v *RouteChallenge) { v.BindingDigest = other },
		func(v *RouteChallenge) { v.RevisionID = "other" },
		func(v *RouteChallenge) { v.Assignment.Command.Expected++; v.Assignment.Version++ },
		func(v *RouteChallenge) { v.Assignment.Enrollment.Destination.Repository = "team/other" },
		func(v *RouteChallenge) { v.Assignment.Enrollment.Target.Component = "other" },
	} {
		v := q
		change(&v)
		if a.Verify(r, v, now) == nil {
			t.Errorf("replayed changed input %d", i)
		}
	}
	for _, offset := range []time.Duration{-6 * time.Second, 6 * time.Second} {
		if a.Verify(r, q, now.Add(offset)) == nil {
			t.Fatal("accepted a stale or future observation")
		}
	}
	r.Assignment.Command.Paused = true
	q.Assignment = r.Assignment
	a.Signature = hex.EncodeToString(ed25519.Sign(key, a.SigningBytes(q)))
	if a.Verify(r, q, now) == nil {
		t.Fatal("valid signature over paused assignment")
	}
}

func TestDeliveryRouteConsentFollowsIdentityButNotSchedulingState(t *testing.T) {
	route := deliveryRouteFixture(strings.Repeat("ab", 32))
	id, err := route.ID()
	if err != nil || !strings.HasPrefix(id, "route-") || len(id) != 70 {
		t.Fatal("invalid route identity", err)
	}
	paused := route
	paused.Assignment.Version, paused.Assignment.Command.Expected, paused.Assignment.Command.Paused = 2, 1, true
	if next, err := paused.ID(); err != nil || next != id {
		t.Fatal("pause changed route scope")
	}
	other := ContentDigest([]byte("different"))
	for i, change := range []func(*DeliveryRoute){
		func(r *DeliveryRoute) {
			r.Pool.Tenant = "other"
			r.Assignment.Enrollment.Destination.Scope.TenantID = "other"
		},
		func(r *DeliveryRoute) { r.Pool.Owner.ID = "reviewer" },
		func(r *DeliveryRoute) { r.Pool.Connection = "another" },
		func(r *DeliveryRoute) { r.Pool.Pool = "other" },
		func(r *DeliveryRoute) {
			r.Pool.Signer = strings.Repeat("12", 32)
			r.Assignment.Enrollment.PublicKey = r.Pool.Signer
		},
		func(r *DeliveryRoute) { r.RevisionID = "other" },
		func(r *DeliveryRoute) { r.BindingID = "other" },
		func(r *DeliveryRoute) { r.BindingDigest = other },
		func(r *DeliveryRoute) { r.Assignment.Command.ExecutorID = "another" },
		func(r *DeliveryRoute) { r.Assignment.Command.ProfileDigest = other },
		func(r *DeliveryRoute) { r.Assignment.Enrollment.Destination.ProjectID = "other" },
		func(r *DeliveryRoute) {
			r.Assignment.Pipeline = "another"
			r.Assignment.Enrollment.Destination.PipelineID = "another"
		},
		func(r *DeliveryRoute) {
			r.Assignment.Command.Revision = other
			r.Assignment.Enrollment.Destination.RevisionDigest = other
		},
		func(r *DeliveryRoute) { r.Assignment.Enrollment.Destination.Repository = "team/packing" },
		func(r *DeliveryRoute) { r.Assignment.Enrollment.Destination.RegistryPin = other },
		func(r *DeliveryRoute) { r.Assignment.Enrollment.Target.Component = "orders" },
		func(r *DeliveryRoute) { r.Assignment.Enrollment.Target.Version++ },
		func(r *DeliveryRoute) { r.Assignment.Enrollment.Target.Generation++ },
		func(r *DeliveryRoute) {
			r.Assignment.Enrollment.Target = DeliveryTarget{}
			r.Assignment.Command.Deploy = false
		},
	} {
		r := route
		change(&r)
		if next, err := r.ID(); err != nil || next == id {
			t.Errorf("change %d did not get an independent scope: %v", i, err)
		}
	}
	for i, change := range []func(*DeliveryRoute){
		func(r *DeliveryRoute) { r.Pool.Tenant = "other" },
		func(r *DeliveryRoute) { r.Pool.Owner.Kind = devops.SubjectServiceAccount },
		func(r *DeliveryRoute) { r.Assignment.Command.Expected++ },
		func(r *DeliveryRoute) { r.Assignment.Command.Deploy = false },
		func(r *DeliveryRoute) { r.Assignment.Command.Revision = other },
		func(r *DeliveryRoute) { r.Assignment.Pipeline = "other" },
		func(r *DeliveryRoute) { r.Assignment.Command.Package = "other" },
		func(r *DeliveryRoute) { r.Assignment.Enrollment.PublicKey = strings.Repeat("12", 32) },
	} {
		r := route
		change(&r)
		if _, err := r.ID(); err == nil {
			t.Errorf("inconsistent consent accepted %d", i)
		}
	}
}

func TestNodeReportBindsPoolSelectionAndRead(t *testing.T) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32))
	pool := PoolWorkload{Tenant: "tenant-one", Owner: devops.SubjectRef{Kind: devops.SubjectUser, ID: "user"}, Connection: "git", Pool: "orders", Signer: hex.EncodeToString(key.Public().(ed25519.PublicKey))}
	id, err := pool.ID()
	if err != nil {
		t.Fatal(err)
	}
	node := devops.PoolRunnerPrefix(pool.Tenant) + strings.Repeat("1", 64)
	q := NodeChallenge{Workload: id, Version: 1, Selected: node, Nonce: ContentDigest([]byte("nonce"))}
	now := time.Now().UTC()
	sign := func(n int, at time.Time) NodeReport {
		r := NodeReport{Connected: n, ObservedAt: at}
		r.Signature = hex.EncodeToString(ed25519.Sign(key, r.SigningBytes(q)))
		return r
	}
	r := sign(1, now)
	if r.Verify(pool, q, now) != nil || sign(0, now).Verify(pool, q, now) != nil {
		t.Fatal("valid response rejected")
	}
	for _, change := range []func(*NodeChallenge){
		func(b *NodeChallenge) { b.Version++ }, func(b *NodeChallenge) { b.Nonce = ContentDigest([]byte("another read")) },
		func(b *NodeChallenge) { b.Selected = devops.PoolRunnerPrefix(pool.Tenant) + strings.Repeat("2", 64) },
		func(b *NodeChallenge) { b.Selected = devops.PoolRunnerPrefix("tenant-two") + strings.Repeat("1", 64) },
	} {
		other := q
		change(&other)
		if r.Verify(pool, other, now) == nil {
			t.Fatal("report reused outside challenge")
		}
	}
	for _, bad := range []NodeReport{sign(-1, now), sign(2, now), sign(1, now.Add(-6*time.Second)), sign(1, now.Add(6*time.Second)),
		{Connected: 0, ObservedAt: now, Signature: r.Signature}, {Connected: 1, ObservedAt: now.Add(time.Second), Signature: r.Signature}} {
		if bad.Verify(pool, q, now) == nil {
			t.Fatal("invalid count, time or changed report accepted")
		}
	}
	pool.Tenant = "tenant-two"
	if r.Verify(pool, q, now) == nil {
		t.Fatal("report crossed tenant")
	}
}

func TestManagedSourceAdmissionAtCapacityAndRegistration(t *testing.T) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{8}, ed25519.SeedSize))
	signer := hex.EncodeToString(key.Public().(ed25519.PublicKey))
	const adapter = "source-adapter-gitea-v1"
	for _, tc := range []struct {
		adapter, remote devops.ResourceID
		allowed         bool
	}{
		{adapter, "1", true},
		{adapter, "999999999999999999", true},
		{adapter, "1000000000000000000", false},
		{adapter, "0", false}, {adapter, "01", false}, {adapter, "repo-42", false},
		{adapter, "42.0", false}, {adapter, "1:2", false}, {adapter, "42 ", false},
		{"source-adapter-unknown-v1", "42", false}, {"source-adapter-gitea-v2", "42", false},
	} {
		t.Run(string(tc.adapter)+"/"+string(tc.remote), func(t *testing.T) {
			binding := devops.RepositoryBindingSpec{SourceConnectionID: "git", ExternalRepositoryID: tc.remote, RepositoryPath: "shop/orders", TrustedDefaultBranch: "main"}
			c := Capacity{Scope: devops.ResourceScope{TenantID: "shop"}, Connection: "git", PublicKey: signer,
				RegistryPin:  ContentDigest([]byte("registry")),
				Source:       devops.SourceConnectionSpec{AdapterID: tc.adapter, EndpointOrigin: "https://git.example.com", WebhookSecretRef: "hook", FetchCredentialRef: "fetch", ReportCredentialRef: "report"},
				Repositories: []devops.RepositoryBindingSpec{binding}}
			profile := ExecutorProfile{ID: "build", Scope: c.Scope, PublicKey: signer, Source: c.Source, Binding: binding, RegistryPin: c.RegistryPin, Repository: "team/orders"}
			if (c.Validate(sourcev1.ManagedRepository) == nil) != tc.allowed || (profile.Validate(sourcev1.ManagedRepository) == nil) != tc.allowed {
				t.Fatal("capacity and executor must apply the same source contract")
			}
			r := Registration{Executor: profile.ID, RepositoryID: tc.remote, Repository: profile.Repository, Authorized: true, CapacityDigest: c.Digest()}
			got, err := c.Register(r, sourcev1.ManagedRepository)
			if (err == nil) != tc.allowed || (tc.allowed && got != profile) {
				t.Fatalf("registration allowed=%t err=%v", tc.allowed, err)
			}
			if tc.allowed && (c.Validate(nil) == nil || profile.Validate(nil) == nil) {
				t.Fatal("no default source authority")
			}
			if tc.allowed {
				c.Repositories = append(c.Repositories, binding)
				c.Repositories[1].ExternalRepositoryID = "repo-2"
				r.CapacityDigest = c.Digest()
				if _, err := c.Register(r, sourcev1.ManagedRepository); err == nil {
					t.Fatal("an invalid sibling repository must invalidate the signed capacity")
				}
			}
		})
	}
}

func TestManagedRepositoryRuleDoesNotReplaceBindingOrConnectionChecks(t *testing.T) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{8}, ed25519.SeedSize))
	admit := func(adapter, remote devops.ResourceID) bool {
		return adapter == "other-v1" && remote == "project-orders"
	}
	binding := devops.RepositoryBindingSpec{SourceConnectionID: "git", ExternalRepositoryID: "project-orders", RepositoryPath: "shop/orders", TrustedDefaultBranch: "main"}
	c := Capacity{Scope: devops.ResourceScope{TenantID: "shop"}, Connection: "git", PublicKey: hex.EncodeToString(key.Public().(ed25519.PublicKey)),
		RegistryPin:  ContentDigest([]byte("registry")),
		Source:       devops.SourceConnectionSpec{AdapterID: "other-v1", EndpointOrigin: "https://git.example.com", WebhookSecretRef: "hook", FetchCredentialRef: "fetch", ReportCredentialRef: "report"},
		Repositories: []devops.RepositoryBindingSpec{binding}}
	r := Registration{Executor: "build", RepositoryID: binding.ExternalRepositoryID, Repository: "team/orders", Authorized: true, CapacityDigest: c.Digest()}
	got, err := c.Register(r, admit)
	if err != nil || got.Binding != binding || got.Source != c.Source || got.Validate(admit) != nil {
		t.Fatalf("admitted repository: %v", err)
	}
	if _, err := c.Register(r, sourcev1.ManagedRepository); err == nil {
		t.Fatal("an uninstalled protocol was admitted")
	}
	for _, change := range []func(*Capacity){
		func(v *Capacity) { v.Source.AdapterID = "other-v2" },
		func(v *Capacity) { v.Repositories[0].SourceConnectionID = "another" },
		func(v *Capacity) { v.Repositories[0].TrustedDefaultBranch = ".." },
		func(v *Capacity) { v.Repositories = append(v.Repositories, binding) },
	} {
		next := c
		next.Repositories = []devops.RepositoryBindingSpec{binding}
		change(&next)
		r.CapacityDigest = next.Digest()
		if _, err := next.Register(r, admit); err == nil {
			t.Fatal("provider rule replaced product checks")
		}
	}
}

func TestRenewalCanOnlyRefreshAnUnchangedAuthorizedRoster(t *testing.T) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{8}, 32))
	pool := PoolWorkload{Tenant: "tenant-one", Owner: devops.SubjectRef{Kind: devops.SubjectUser, ID: "operator"}, Connection: "git", Pool: "build", Signer: hex.EncodeToString(key.Public().(ed25519.PublicKey))}
	id, err := pool.ID()
	if err != nil {
		t.Fatal(err)
	}
	hash := func(s string) string { return ContentDigest([]byte(s)) }
	n := PoolNode{ID: devops.PoolRunnerPrefix(pool.Tenant) + strings.Repeat("1", 64), Name: "east", State: "OFFLINE"}
	original := Capacity{Scope: devops.ResourceScope{TenantID: pool.Tenant}, PublicKey: pool.Signer, Connection: pool.Connection,
		RegistryPin: hash("zot"), Nodes: []PoolNode{n},
		Source:       devops.SourceConnectionSpec{AdapterID: "source-adapter-gitea-v1", EndpointOrigin: "https://127.0.0.1:13306", WebhookSecretRef: "hook", FetchCredentialRef: "reader", ReportCredentialRef: "reports"},
		Repositories: []devops.RepositoryBindingSpec{{SourceConnectionID: pool.Connection, ExternalRepositoryID: "43", RepositoryPath: "owner/freight", TrustedDefaultBranch: "main"}}}
	if err := original.Validate(sourcev1.ManagedRepository); err != nil {
		t.Fatal(err)
	}
	policy := PoolPolicy{ID: pool.Pool, Version: 2, Nodes: n.ID, Parallelism: 1, MinNodes: 1}
	q := HeartbeatChallenge{Nonce: hash("fresh"), Workload: id, BindingDigest: hash("wrb"), CapacityDigest: original.Digest(), Version: policy.Version}
	now := time.Now().UTC()
	sign := func(q HeartbeatChallenge, n PoolNode, at time.Time) CapacityRenewal {
		r := CapacityRenewal{Nodes: []PoolNode{n}, ObservedAt: at}
		r.Signature = hex.EncodeToString(ed25519.Sign(key, r.SigningBytes(q)))
		return r
	}
	n.State = "STANDBY"
	report := sign(q, n, now)
	fresh, err := report.Renew(pool, q, original, policy, now, sourcev1.ManagedRepository)
	if err != nil || fresh.Nodes[0] != n || original.Nodes[0].State != "OFFLINE" || fresh.Digest() != original.Digest() {
		t.Fatal("renewal changed registration or lost live status", err)
	}
	for _, mutate := range []func(*HeartbeatChallenge){
		func(v *HeartbeatChallenge) { v.Workload = "pool-" + strings.Repeat("a", 64) },
		func(v *HeartbeatChallenge) { v.BindingDigest = hash("other binding") },
		func(v *HeartbeatChallenge) { v.Nonce = hash("replay") },
		func(v *HeartbeatChallenge) { v.CapacityDigest = hash("other catalog") },
		func(v *HeartbeatChallenge) { v.Version++ },
		func(v *HeartbeatChallenge) { v.Resume = true },
	} {
		changed := q
		mutate(&changed)
		if _, err = report.Renew(pool, changed, original, policy, now, sourcev1.ManagedRepository); err == nil {
			t.Fatal("accepted replayed challenge")
		}
	}
	other := n
	other.Name = "foreign"
	for _, invalid := range []CapacityRenewal{sign(q, other, now), sign(q, n, now.Add(-6*time.Second)), sign(q, n, now.Add(6*time.Second)), {Nodes: []PoolNode{n}, ObservedAt: now, Signature: "00"}} {
		if _, err = invalid.Renew(pool, q, original, policy, now, sourcev1.ManagedRepository); err == nil {
			t.Fatal("accepted altered roster, clock or signature")
		}
	}
	paused := policy
	paused.Paused = true
	if _, err = report.Renew(pool, q, original, paused, now, sourcev1.ManagedRepository); err == nil {
		t.Fatal("background report crossed pause")
	}
	q.Resume = true
	if _, err = sign(q, n, now).Renew(pool, q, original, paused, now, sourcev1.ManagedRepository); err != nil {
		t.Fatal("explicit resume proof rejected", err)
	}
	next := policy
	next.Version++
	if !paused.ResumeOnly(next) {
		t.Fatal("unchanged resume rejected")
	}
	next.Nodes = devops.PoolRunnerPrefix(pool.Tenant) + strings.Repeat("2", 64)
	if paused.ResumeOnly(next) {
		t.Fatal("resume silently changed the roster")
	}
}
