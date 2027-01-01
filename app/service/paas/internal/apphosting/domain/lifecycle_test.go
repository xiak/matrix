package domain

import (
	"strings"
	"testing"
	"time"

	paasv1 "github.com/xiak/matrix/api/paas/v1"
)

func TestDeliveryRollbackOnlyUndoesOneVerifiedArtifact(t *testing.T) {
	scope := paasv1.ResourceScope{Kind: paasv1.AuthorityTenant, TenantID: "tenant-orders"}
	prev := paasv1.ApplicationRevision{Metadata: paasv1.ResourceMetadata{ID: "orders-v1", Scope: scope}, Spec: paasv1.ApplicationRevisionSpec{
		ApplicationID: "orders", Components: []paasv1.ApplicationRevisionComponent{{Name: "api", Artifact: paasv1.ArtifactRef{Kind: paasv1.ArtifactOCIImage, Digest: DigestPayload([]byte("old"))}}, {Name: "metrics", Artifact: paasv1.ArtifactRef{Kind: paasv1.ArtifactOCIImage, Digest: DigestPayload([]byte("unchanged"))}}}}}
	prior := paasv1.DeploymentGeneration{Scope: scope, DeploymentID: "target", Generation: 3, Spec: paasv1.DeploymentSpec{ApplicationRevisionID: "orders-v1", PlacementPolicyID: "prod", DesiredState: paasv1.DeploymentDesiredRunning}}
	d := paasv1.Deployment{Metadata: paasv1.ResourceMetadata{Scope: scope, ID: "target", ResourceVersion: 9}, Spec: prior.Spec, Generation: 3,
		Status: paasv1.DeploymentStatus{Phase: paasv1.DeploymentReady, ObservedGeneration: 3, ObservedApplicationRevisionID: "orders-v1"}}
	op := paasv1.Operation{ID: "release-operation", Scope: scope, Target: paasv1.ResourceRef{Kind: "Deployment", ID: "target"}, Action: paasv1.OperationUpdate, IdempotencyFingerprint: DigestPayload([]byte("release"))}
	r := paasv1.ReleaseArtifactRequest{ApplicationID: "orders", Component: "api", ExpectedGeneration: 3, ArtifactID: paasv1.ResourceID("artifact-" + strings.Repeat("a", 64)), RegistryPin: DigestPayload([]byte("registry")), Repository: "team/orders", ManifestDigest: DigestPayload([]byte("new")), MergeCommit: strings.Repeat("a", 40)}
	req, err := DeriveRelease(d, prev, r, op.IdempotencyFingerprint)
	if err != nil {
		t.Fatal(err)
	}
	rev := paasv1.ApplicationRevision{Metadata: paasv1.ResourceMetadata{ID: req.ID, Scope: scope}, Spec: req.Spec}
	d.Generation = 4
	d.Spec.ApplicationRevisionID = req.ID
	d.Status.CurrentOperationID = op.ID
	permit := paasv1.DeliveryPermitScope{ProjectID: "checkout", PipelineID: "orders", ApplicationID: "orders", Component: r.Component, RegistryPin: r.RegistryPin, Repository: r.Repository, Generation: 4, RevisionID: req.ID, ResourceVersion: 9, SourceGeneration: 3, SourceRevisionID: "orders-v1", ExpiresAt: "2027-03-12T13:00:00Z"}
	for _, phase := range []paasv1.DeploymentPhase{paasv1.DeploymentFailed, paasv1.DeploymentReady} {
		d.Status.Phase = phase
		if phase == paasv1.DeploymentReady {
			d.Status.ObservedGeneration = 4
			d.Status.ObservedApplicationRevisionID = req.ID
		}
		if !ReversesRelease(d, rev, prev, prior, op, permit) {
			t.Fatalf("missing valid rollback for %s", phase)
		}
	}
	for _, fault := range []string{"sibling", "placement", "wrong-deployment", "tenant", "pin", "source", "operation", "unrelated", "active"} {
		c, old, dst, ancestor, operation, g := rev, prev, d, prior, op, permit
		c.Spec.Components = append([]paasv1.ApplicationRevisionComponent(nil), rev.Spec.Components...)
		switch fault {
		case "sibling":
			c.Spec.Components[1].Artifact.Digest = r.ManifestDigest
		case "placement":
			dst.Spec.PlacementPolicyID = "staging"
		case "wrong-deployment":
			ancestor.DeploymentID = "other"
		case "tenant":
			old.Metadata.Scope.TenantID = "other"
		case "pin":
			g.RegistryPin = DigestPayload([]byte("other"))
		case "source":
			ancestor.Generation--
		case "operation":
			operation.ID = "other"
		case "unrelated":
			operation.IdempotencyFingerprint = DigestPayload([]byte("other"))
		case "active":
			dst.Status.Phase = paasv1.DeploymentApplying
		}
		if ReversesRelease(dst, c, old, ancestor, operation, g) {
			t.Errorf("%s grant could undo unrelated changes", fault)
		}
	}
}

func TestDeploymentPressureNeedsPositiveRecoveryEvidence(t *testing.T) {
	instance := paasv1.DeploymentRuntimeInstance{ID: "web", State: paasv1.DeploymentInstanceRunning, Health: paasv1.DeploymentInstanceHealthHealthy}
	cpu := &paasv1.DeploymentInstanceCPUUsageValue{LimitCPUMillis: 500}
	mem := &paasv1.DeploymentInstanceMemoryUsageValue{LimitBytes: 1000}
	metric := paasv1.DeploymentResourceInstance{ID: "web",
		CPU:    paasv1.DeploymentInstanceCPUUsage{State: paasv1.MeasurementAvailable, Value: cpu},
		Memory: paasv1.DeploymentInstanceMemoryUsage{State: paasv1.MeasurementAvailable, Value: mem}}
	expect := func(want string) {
		t.Helper()
		got := DeploymentPressure(paasv1.DeploymentRuntimeObservation{Instances: []paasv1.DeploymentRuntimeInstance{instance}}, paasv1.DeploymentResourceObservation{Instances: []paasv1.DeploymentResourceInstance{metric}})
		if got != want {
			t.Fatalf("pressure = %q, want %q", got, want)
		}
	}
	for _, s := range []struct {
		usage int64
		state string
	}{{700, "NORMAL"}, {701, ""}, {799, ""}, {800, "WARNING"}, {899, "WARNING"}, {900, "CRITICAL"}} {
		mem.UsedBytes = s.usage
		expect(s.state)
	}
	mem.UsedBytes = 0
	cpu.UsedCores = .4
	expect("WARNING")
	cpu.UsedCores = .45
	expect("CRITICAL")
	cpu.UsedCores = 0
	metric.CPU.Value = nil
	expect("")
	instance.State = paasv1.DeploymentInstancePaused
	expect("WARNING")
	instance.Health = paasv1.DeploymentInstanceHealthUnhealthy
	expect("CRITICAL")
	instance.State = paasv1.DeploymentInstanceRunning
	instance.Health = paasv1.DeploymentInstanceHealthStarting
	metric.CPU.Value = cpu
	expect("")
	instance.Health = paasv1.DeploymentInstanceHealthNone
	metric.ID = "other"
	expect("")
}

func TestDeploymentWatchFollowsRollbackWithoutReusingProof(t *testing.T) {
	const rev = "orders-v2"
	d := paasv1.Deployment{Metadata: paasv1.ResourceMetadata{ID: "orders", ResourceVersion: 5, Scope: paasv1.ResourceScope{Kind: paasv1.AuthorityTenant, TenantID: "one"}}, Generation: 2,
		Spec:   paasv1.DeploymentSpec{ApplicationRevisionID: rev, DesiredState: paasv1.DeploymentDesiredRunning, Components: []paasv1.DeploymentComponent{{Name: "web", Replicas: 1}}},
		Status: paasv1.DeploymentStatus{Phase: paasv1.DeploymentReady, ObservedGeneration: 2, ObservedApplicationRevisionID: rev, CurrentOperationID: "deploy", PlacementDecisionID: "placement"}}
	now := time.Date(2026, 12, 31, 1, 0, 0, 0, time.UTC)
	var watch DeploymentWatch
	var snap paasv1.DeploymentRuntimeSnapshot
	step := func(health paasv1.DeploymentInstanceHealth, expected string) {
		t.Helper()
		now = now.Add(time.Second)
		rt := paasv1.DeploymentRuntimeValue{ValidUntil: now.Add(15 * time.Second), Observation: paasv1.DeploymentRuntimeObservation{
			DeploymentID: d.Metadata.ID, Generation: d.Generation, ApplicationRevisionID: d.Spec.ApplicationRevisionID, ExecutionTargetID: "node-1", ObservedAt: now,
			Instances: []paasv1.DeploymentRuntimeInstance{{ID: "instance-0123456789abcdef0123456789abcdef", ComponentName: "web", Health: health, State: paasv1.DeploymentInstanceRunning}}}}
		rs := paasv1.DeploymentResourceValue{ValidUntil: rt.ValidUntil, Observation: paasv1.DeploymentResourceObservation{
			DeploymentID: d.Metadata.ID, Generation: d.Generation, ApplicationRevisionID: d.Spec.ApplicationRevisionID, ExecutionTargetID: "node-1", ObservedAt: now}}
		snap = paasv1.DeploymentRuntimeSnapshot{Scope: d.Metadata.Scope, State: paasv1.MeasurementAvailable, Value: &rt, Resources: paasv1.DeploymentResourceSnapshot{State: paasv1.MeasurementAvailable, Value: &rs}}
		watch, _ = watch.Observe(d, rt, rs, now)
		replay, pressure := watch.Observe(d, rt, rs, now)
		if replay != watch || pressure != "" || watch.At(d, snap, now).State != expected {
			t.Fatalf("want %s, got %+v", expected, watch.Reading)
		}
	}
	step("UNHEALTHY", "ALERT")
	first := watch.Reading.Alert
	step("HEALTHY", "VERIFYING")
	d.Metadata.ResourceVersion++
	d.Generation++
	d.Spec.ApplicationRevisionID = "orders-v1"
	d.Status.ObservedGeneration, d.Status.ObservedApplicationRevisionID = d.Generation, d.Spec.ApplicationRevisionID
	d.Status.CurrentOperationID = "rollback"
	if watch.At(d, snap, now).State != "UNKNOWN" {
		t.Fatal("rollback reused original probe")
	}
	step("HEALTHY", "VERIFYING")
	step("NONE", "UNKNOWN")
	d.Spec.Components[0].Replicas = 2
	step("HEALTHY", "UNKNOWN")
	d.Spec.Components[0].Replicas = 1
	step("HEALTHY", "VERIFYING")
	now = now.Add(time.Minute)
	step("HEALTHY", "VERIFYING")
	if !watch.open() {
		t.Fatal("missing data closed alert")
	}
	step("HEALTHY", "STABLE")
	if watch.open() || watch.Reading.Alert.ID != first.ID || first.RecoveredAt != nil || watch.Reading.Alert.Generation != 2 ||
		watch.At(d, snap, *watch.Reading.ValidUntil).State != "UNKNOWN" {
		t.Fatal("lost incident or stale proof")
	}
	step("UNHEALTHY", "ALERT")
	if !watch.open() || watch.Reading.Alert.ID == first.ID {
		t.Fatal("new fault aliased recovered incident")
	}
}

func TestOperationTransitionsAreExact(t *testing.T) {
	allowed := map[paasv1.OperationState][]paasv1.OperationState{
		paasv1.OperationAccepted: {
			paasv1.OperationPlanning,
			paasv1.OperationFailed,
			paasv1.OperationCancelled,
		},
		paasv1.OperationPlanning: {
			paasv1.OperationQueued,
			paasv1.OperationFailed,
			paasv1.OperationCancelled,
		},
		paasv1.OperationQueued: {
			paasv1.OperationExecuting,
			paasv1.OperationFailed,
			paasv1.OperationCancelled,
		},
		paasv1.OperationExecuting: {
			paasv1.OperationVerifying,
			paasv1.OperationReconciling,
			paasv1.OperationFailed,
			paasv1.OperationCancelled,
		},
		paasv1.OperationVerifying: {
			paasv1.OperationSucceeded,
			paasv1.OperationReconciling,
			paasv1.OperationFailed,
		},
		paasv1.OperationReconciling: {
			paasv1.OperationExecuting,
			paasv1.OperationVerifying,
			paasv1.OperationFailed,
			paasv1.OperationCancelled,
			paasv1.OperationManualIntervention,
		},
	}

	for _, from := range paasv1.OperationStates() {
		for _, to := range paasv1.OperationStates() {
			want := containsOperationState(allowed[from], to)
			if got := CanTransitionOperation(from, to); got != want {
				t.Errorf("CanTransitionOperation(%q, %q) = %v, want %v", from, to, got, want)
			}
			err := ValidateOperationTransition(from, to)
			if (err == nil) != want {
				t.Errorf("ValidateOperationTransition(%q, %q) error = %v, want allowed %v", from, to, err, want)
			}
		}
	}
}

func TestOperationTerminalStatesAreExactAndImmutable(t *testing.T) {
	terminal := map[paasv1.OperationState]bool{
		paasv1.OperationSucceeded:          true,
		paasv1.OperationFailed:             true,
		paasv1.OperationCancelled:          true,
		paasv1.OperationManualIntervention: true,
	}
	for _, state := range paasv1.OperationStates() {
		if got := IsTerminalOperationState(state); got != terminal[state] {
			t.Errorf("IsTerminalOperationState(%q) = %v, want %v", state, got, terminal[state])
		}
		if !terminal[state] {
			continue
		}
		for _, next := range paasv1.OperationStates() {
			if CanTransitionOperation(state, next) {
				t.Errorf("terminal state %q unexpectedly transitions to %q", state, next)
			}
		}
	}
}

func TestOperationTransitionRejectsUnknownStates(t *testing.T) {
	unknown := paasv1.OperationState("FUTURE_STATE")
	if CanTransitionOperation(unknown, paasv1.OperationFailed) {
		t.Fatal("unknown source state must fail closed")
	}
	if err := ValidateOperationTransition(unknown, paasv1.OperationFailed); err == nil {
		t.Fatal("unknown source state must be rejected")
	}
	if err := ValidateOperationTransition(paasv1.OperationAccepted, unknown); err == nil {
		t.Fatal("unknown destination state must be rejected")
	}
}

func TestDeploymentTransitionsAreExact(t *testing.T) {
	allowed := map[paasv1.DeploymentPhase][]paasv1.DeploymentPhase{
		paasv1.DeploymentPending: {
			paasv1.DeploymentPlacing,
			paasv1.DeploymentStopping,
			paasv1.DeploymentFailed,
		},
		paasv1.DeploymentPlacing: {
			paasv1.DeploymentApplying,
			paasv1.DeploymentFailed,
		},
		paasv1.DeploymentApplying: {
			paasv1.DeploymentReady,
			paasv1.DeploymentDegraded,
			paasv1.DeploymentFailed,
		},
		paasv1.DeploymentReady: {
			paasv1.DeploymentDegraded,
			paasv1.DeploymentFailed,
			paasv1.DeploymentStopping,
		},
		paasv1.DeploymentDegraded: {
			paasv1.DeploymentReady,
			paasv1.DeploymentFailed,
			paasv1.DeploymentStopping,
		},
		paasv1.DeploymentStopping: {
			paasv1.DeploymentStopped,
			paasv1.DeploymentFailed,
		},
	}

	for _, from := range paasv1.DeploymentPhases() {
		for _, to := range paasv1.DeploymentPhases() {
			want := containsDeploymentPhase(allowed[from], to)
			if got := CanTransitionDeployment(from, to); got != want {
				t.Errorf("CanTransitionDeployment(%q, %q) = %v, want %v", from, to, got, want)
			}
			err := ValidateDeploymentTransition(from, to)
			if (err == nil) != want {
				t.Errorf("ValidateDeploymentTransition(%q, %q) error = %v, want allowed %v", from, to, err, want)
			}
		}
	}
}

func TestDeploymentTerminalPhasesAreExactAndImmutable(t *testing.T) {
	terminal := map[paasv1.DeploymentPhase]bool{
		paasv1.DeploymentFailed:  true,
		paasv1.DeploymentStopped: true,
	}
	for _, phase := range paasv1.DeploymentPhases() {
		if got := IsTerminalDeploymentPhase(phase); got != terminal[phase] {
			t.Errorf("IsTerminalDeploymentPhase(%q) = %v, want %v", phase, got, terminal[phase])
		}
		if !terminal[phase] {
			continue
		}
		for _, next := range paasv1.DeploymentPhases() {
			if CanTransitionDeployment(phase, next) {
				t.Errorf("terminal phase %q unexpectedly transitions to %q", phase, next)
			}
		}
	}
}

func TestDeploymentTransitionRejectsUnknownPhases(t *testing.T) {
	unknown := paasv1.DeploymentPhase("FUTURE_PHASE")
	if CanTransitionDeployment(unknown, paasv1.DeploymentFailed) {
		t.Fatal("unknown source phase must fail closed")
	}
	if err := ValidateDeploymentTransition(unknown, paasv1.DeploymentFailed); err == nil {
		t.Fatal("unknown source phase must be rejected")
	}
	if err := ValidateDeploymentTransition(paasv1.DeploymentPending, unknown); err == nil {
		t.Fatal("unknown destination phase must be rejected")
	}
}

func containsOperationState(values []paasv1.OperationState, target paasv1.OperationState) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func containsDeploymentPhase(values []paasv1.DeploymentPhase, target paasv1.DeploymentPhase) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}
