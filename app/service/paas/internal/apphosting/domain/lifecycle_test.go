package domain

import (
	"testing"
	"time"

	paasv1 "github.com/xiak/matrix/api/paas/v1"
)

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

func TestImpactRequiresFreshProofForEveryReplica(t *testing.T) {
	at := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	d := paasv1.Deployment{Metadata: paasv1.ResourceMetadata{ID: "orders"}, Generation: 3,
		Spec: paasv1.DeploymentSpec{ApplicationRevisionID: "r3", DesiredState: paasv1.DeploymentDesiredRunning,
			Components: []paasv1.DeploymentComponent{{Name: "api", Replicas: 2}}},
		Status: paasv1.DeploymentStatus{Phase: paasv1.DeploymentReady, ObservedGeneration: 3, ObservedApplicationRevisionID: "r3", ObservedAt: at.Add(-time.Minute)}}
	v := &paasv1.DeploymentRuntimeValue{ValidUntil: at.Add(time.Second), Observation: paasv1.DeploymentRuntimeObservation{
		DeploymentID: "orders", Generation: 3, ApplicationRevisionID: "r3", ExecutionTargetID: "worker", ObservedAt: at,
		Instances: []paasv1.DeploymentRuntimeInstance{{ID: "instance-0123456789abcdef0123456789abcdef", ComponentName: "api", State: paasv1.DeploymentInstanceRunning, Health: paasv1.DeploymentInstanceHealthHealthy}},
	}}
	rt := paasv1.DeploymentRuntimeSnapshot{State: paasv1.MeasurementAvailable, Value: v}
	expect := func(want string) {
		t.Helper()
		if got, _ := impactHealth(d, rt, at); got != want {
			t.Fatalf("health=%s want=%s", got, want)
		}
	}
	expect("UNKNOWN")
	o := &v.Observation
	o.Instances = append(o.Instances, o.Instances[0])
	expect("UNKNOWN")
	second := &o.Instances[1]
	second.ID = "instance-abcdef0123456789abcdef0123456789"
	expect("HEALTHY")
	second.Health = paasv1.DeploymentInstanceHealthUnhealthy
	expect("UNHEALTHY")
	second.Health = paasv1.DeploymentInstanceHealthHealthy
	second.ComponentName = "other"
	expect("UNKNOWN")
	second.ComponentName = "api"
	o.ObservedAt = at.Add(time.Second)
	expect("UNKNOWN")
	o.ObservedAt = at
	o.Generation = 2
	expect("UNKNOWN")
	o.Generation = 3
	d.Status.ObservedApplicationRevisionID = "r2"
	expect("UNKNOWN")
	d.Status.ObservedApplicationRevisionID = "r3"
	v.ValidUntil = at
	expect("UNKNOWN")
}
