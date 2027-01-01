package domain

import (
	"encoding/json"
	"time"

	paas "github.com/xiak/matrix/api/paas/v1"
)

// DeploymentWatch is advanced only by a new, fenced pair of node observations.
// There is one outstanding incident per tenant deployment, independent of UI
// sessions, subscription preferences, worker restarts and release attempts.
type DeploymentWatch struct {
	Generation          uint64
	Revision, Placement paas.ResourceID
	ResourceVersion     uint64
	ResourceAt          time.Time
	AwaitNormal         bool
	AwaitProbe          bool
	Reading             paas.DeploymentWatch
}

func (w DeploymentWatch) matches(d paas.Deployment) bool {
	return w.Generation == d.Generation && w.Revision == d.Spec.ApplicationRevisionID &&
		w.Placement == d.Status.PlacementDecisionID && w.ResourceVersion == d.Metadata.ResourceVersion &&
		w.Reading.OperationID == d.Status.CurrentOperationID
}

func (w DeploymentWatch) open() bool {
	return w.Reading.Alert != nil && w.Reading.Alert.RecoveredAt == nil
}

// Observe never converts a request timestamp, an accepted operation or a
// duplicate sample into recovery. Notifications retain their resource-specific
// hysteresis, while service recovery additionally requires explicit probes.
func (w DeploymentWatch) Observe(d paas.Deployment, rt paas.DeploymentRuntimeValue, metrics paas.DeploymentResourceValue, now time.Time) (DeploymentWatch, string) {
	o, r := rt.Observation, metrics.Observation
	prev := w.Reading
	if o.DeploymentID != d.Metadata.ID || o.Generation != d.Generation || o.ApplicationRevisionID != d.Spec.ApplicationRevisionID ||
		r.DeploymentID != o.DeploymentID || r.Generation != o.Generation || r.ApplicationRevisionID != o.ApplicationRevisionID ||
		r.ExecutionTargetID != o.ExecutionTargetID || r.ObservedAt.Before(w.ResourceAt) || prev.SampledAt != nil && (o.ObservedAt.Before(*prev.SampledAt) ||
		o.ObservedAt.Equal(*prev.SampledAt) && r.ObservedAt.Equal(w.ResourceAt)) {
		return w, ""
	}
	until := rt.ValidUntil
	if metrics.ValidUntil.Before(until) {
		until = metrics.ValidUntil
	}
	v := DeploymentWatch{Generation: d.Generation, Revision: d.Spec.ApplicationRevisionID, Placement: d.Status.PlacementDecisionID,
		ResourceVersion: d.Metadata.ResourceVersion, ResourceAt: r.ObservedAt, AwaitNormal: w.AwaitNormal, AwaitProbe: w.AwaitProbe,
		Reading: paas.DeploymentWatch{OperationID: d.Status.CurrentOperationID, State: "UNKNOWN", CheckedAt: now, Alert: prev.Alert,
			SampledAt: &o.ObservedAt, ValidUntil: &until}}
	if !now.Before(until) || now.Before(o.ObservedAt) || now.Before(r.ObservedAt) || !until.After(o.ObservedAt) ||
		d.Spec.DesiredState != paas.DeploymentDesiredRunning {
		return v, ""
	}

	health, _, complete := (paas.DeploymentRuntimeSnapshot{Scope: d.Metadata.Scope, State: paas.MeasurementAvailable, Value: &rt}).EvidenceFor(d, now)
	pressure := DeploymentPressure(o, r)
	reason, severity := "", pressure
	switch {
	case d.Status.Phase == paas.DeploymentFailed || d.Status.Phase == paas.DeploymentDegraded:
		reason, severity = "DEPLOYMENT", "CRITICAL"
	case health == "UNHEALTHY":
		reason, severity = "PROBE", "CRITICAL"
	default:
		for _, i := range o.Instances {
			switch {
			case i.Health == paas.DeploymentInstanceHealthUnhealthy:
				reason, severity = "PROBE", "CRITICAL"
			case i.State == paas.DeploymentInstanceExited || i.State == paas.DeploymentInstanceDead:
				reason, severity = "INSTANCE", "CRITICAL"
			case i.State == paas.DeploymentInstanceRestarting || i.State == paas.DeploymentInstancePaused:
				reason = "INSTANCE"
			}
		}
	}
	if reason == "" && (pressure == "WARNING" || pressure == "CRITICAL") {
		reason = "PRESSURE"
		v.AwaitNormal = true
	}
	if reason != "" {
		if reason == "PROBE" || reason == "DEPLOYMENT" {
			v.AwaitProbe = true
		}
		if severity != "WARNING" {
			severity = "CRITICAL"
		}
		alert := paas.DeploymentAlert{Generation: d.Generation, OpenedAt: o.ObservedAt}
		if w.open() {
			alert = *prev.Alert
		} else {
			identity, _ := json.Marshal([]any{"matrix.paas.deployment-alert.v1", d.Metadata.Scope.TenantID, d.Metadata.ID, d.Generation, o.ObservedAt, r.ObservedAt})
			alert.ID = DigestPayload(identity)
		}
		alert.LastSeenAt, alert.Severity, alert.Reason = o.ObservedAt, severity, reason
		v.Reading.State, v.Reading.Alert = "ALERT", &alert
		return v, severity
	}
	// A resource-only update can raise an alarm, never qualify as
	// another successful health probe or clear an outstanding alert.
	if prev.SampledAt != nil && !o.ObservedAt.After(*prev.SampledAt) {
		return v, ""
	}
	if !complete || health != "HEALTHY" || o.ObservedAt.Before(d.Status.ObservedAt) || v.AwaitNormal && pressure != "NORMAL" {
		// Low resource pressure cannot clear a failed service probe.
		if v.AwaitProbe {
			return v, ""
		}
		return v, pressure
	}
	v.Reading.State = "VERIFYING"
	if !w.matches(d) || prev.SampledAt == nil || prev.ValidUntil == nil ||
		!o.ObservedAt.Before(*prev.ValidUntil) || !now.Before(*prev.ValidUntil) || prev.State != "VERIFYING" && prev.State != "STABLE" {
		if w.open() {
			return v, ""
		}
		return v, pressure
	}
	v.Reading.State = "STABLE"
	v.Reading.PreviousHealthyAt = prev.SampledAt
	v.AwaitNormal, v.AwaitProbe = false, false
	if w.open() {
		alert := *prev.Alert
		alert.RecoveredAt = &o.ObservedAt
		v.Reading.Alert = &alert
	}
	return v, pressure
}

// A stale sample may still explain an incident. It cannot prove current health.
func (w DeploymentWatch) At(d paas.Deployment, runtime paas.DeploymentRuntimeSnapshot, at time.Time) paas.DeploymentWatch {
	v := w.Reading
	unknown := paas.DeploymentWatch{State: "UNKNOWN", OperationID: d.Status.CurrentOperationID, CheckedAt: at, Alert: v.Alert}
	if v.State == "UNKNOWN" || !w.matches(d) || runtime.Resources.Value == nil || !runtime.Resources.Value.Observation.ObservedAt.Equal(w.ResourceAt) ||
		runtime.Resources.State != paas.MeasurementAvailable || runtime.Value == nil || runtime.State != paas.MeasurementAvailable ||
		v.SampledAt == nil || v.ValidUntil == nil || !v.SampledAt.Equal(runtime.Value.Observation.ObservedAt) ||
		at.Before(*v.SampledAt) || !at.Before(*v.ValidUntil) || !at.Before(runtime.Value.ValidUntil) {
		return unknown
	}
	health, _, ok := runtime.EvidenceFor(d, at)
	if (v.State == "VERIFYING" || v.State == "STABLE") && (!ok || health != "HEALTHY") {
		return unknown
	}
	v.CheckedAt = at
	return v
}
