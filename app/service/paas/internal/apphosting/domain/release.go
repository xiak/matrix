package domain

import (
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"time"

	paas "github.com/xiak/matrix/api/paas/v1"
)

var errRelease = errors.New("invalid artifact release")

func ValidateRelease(r paas.ReleaseArtifactRequest) error {
	if !r.Valid() {
		return errRelease
	}
	return nil
}

// DeriveRelease replaces one component's immutable artifact. Only PaaS may
// derive the revision from an observed, ready generation. A locator contains
// registry identity and provenance, never a dial address or credential.
func DeriveRelease(d paas.Deployment, prev paas.ApplicationRevision, r paas.ReleaseArtifactRequest, command string) (paas.CreateApplicationRevisionRequest, error) {
	var none paas.CreateApplicationRevisionRequest
	if ValidateRelease(r) != nil || paas.ValidateDigest("command", command) != nil || d.Generation != r.ExpectedGeneration ||
		d.Status.Phase != paas.DeploymentReady || d.Status.ObservedGeneration != d.Generation || d.Spec.DesiredState != paas.DeploymentDesiredRunning ||
		prev.Metadata.Scope != d.Metadata.Scope || prev.Metadata.ID != d.Spec.ApplicationRevisionID || prev.Metadata.ID != d.Status.ObservedApplicationRevisionID ||
		prev.Spec.ApplicationID != r.ApplicationID {
		return none, errRelease
	}
	return deriveRevision(prev, r, command)
}

func deriveRevision(prev paas.ApplicationRevision, r paas.ReleaseArtifactRequest, command string) (paas.CreateApplicationRevisionRequest, error) {
	var none paas.CreateApplicationRevisionRequest
	spec := prev.Spec
	spec.Components = slices.Clone(spec.Components)
	matched := false
	for i, c := range spec.Components {
		if c.Name != r.Component {
			continue
		}
		if matched || c.Artifact.Kind != paas.ArtifactOCIImage || c.Artifact.Digest == r.ManifestDigest {
			return none, errRelease
		}
		matched = true
		spec.Components[i].Artifact = paas.ArtifactRef{Kind: paas.ArtifactOCIImage, Digest: r.ManifestDigest,
			Locator: "matrix-oci/" + r.RegistryPin[7:] + "/" + r.Repository + "/" + string(r.ArtifactID) + "/" + r.MergeCommit}
	}
	if !matched {
		return none, errRelease
	}
	key := "release-" + command[7:47]
	spec.Revision = key
	spec.ContentDigest = ""
	data, err := json.Marshal(spec)
	if err != nil {
		return none, errRelease
	}
	spec.ContentDigest = DigestPayload(data)
	return paas.CreateApplicationRevisionRequest{ID: paas.ResourceID(key), Name: key, Spec: spec}, nil
}

// ReversesRelease requires the actual release revision of this operation.
// Rebuilding it from the previous generation also rules out changes to
// placement, bindings, scaling or any other component in between.
func ReversesRelease(d paas.Deployment, current, previous paas.ApplicationRevision, prior paas.DeploymentGeneration, op paas.Operation, s paas.DeliveryPermitScope) bool {
	if !s.Valid(paas.DeliveryRollback) || d.Metadata.Scope != op.Scope || d.Metadata.ID != op.Target.ID || op.Target.Kind != "Deployment" ||
		d.Generation != s.Generation || d.Metadata.ResourceVersion != s.ResourceVersion || d.Spec.ApplicationRevisionID != s.RevisionID ||
		prior.DeploymentID != d.Metadata.ID || prior.Generation != s.SourceGeneration || prior.Spec.ApplicationRevisionID != s.SourceRevisionID ||
		prior.Scope != d.Metadata.Scope || current.Metadata.Scope != d.Metadata.Scope || previous.Metadata.Scope != d.Metadata.Scope ||
		op.Action != paas.OperationUpdate || op.ID != d.Status.CurrentOperationID || paas.ValidateDigest("fingerprint", op.IdempotencyFingerprint) != nil ||
		d.Status.Phase != paas.DeploymentReady && d.Status.Phase != paas.DeploymentFailed ||
		prior.Spec.DesiredState != paas.DeploymentDesiredRunning || current.Metadata.ID != s.RevisionID || previous.Metadata.ID != s.SourceRevisionID ||
		current.Spec.ApplicationID != s.ApplicationID || previous.Spec.ApplicationID != s.ApplicationID {
		return false
	}
	expected := prior.Spec
	expected.ApplicationRevisionID = s.RevisionID
	if paas.DeploymentSpecContentDigest(expected) != paas.DeploymentSpecContentDigest(d.Spec) {
		return false
	}
	prefix := "matrix-oci/" + s.RegistryPin[7:] + "/" + s.Repository + "/"
	for _, c := range current.Spec.Components {
		if c.Name != s.Component {
			continue
		}
		tail, ok := strings.CutPrefix(c.Artifact.Locator, prefix)
		id, commit, sep := strings.Cut(tail, "/")
		r := paas.ReleaseArtifactRequest{ApplicationID: s.ApplicationID, Component: s.Component, ExpectedGeneration: s.SourceGeneration, RegistryPin: s.RegistryPin, Repository: s.Repository, ArtifactID: paas.ResourceID(id), MergeCommit: commit, ManifestDigest: c.Artifact.Digest}
		if !ok || !sep || !r.Valid() {
			return false
		}
		rev, e := deriveRevision(previous, r, op.IdempotencyFingerprint)
		return e == nil && rev.ID == s.RevisionID && reflect.DeepEqual(rev.Spec, current.Spec)
	}
	return false
}

// ReleaseImpact describes an authorized, current target. Neither the artifact
// locator nor any secret binding or instance identifier leaves the aggregate.
func ReleaseImpact(d paas.Deployment, revision paas.ApplicationRevision, runtime paas.DeploymentRuntimeSnapshot, at time.Time) (paas.DeploymentReleaseImpact, error) {
	var out paas.DeploymentReleaseImpact
	if d.Metadata.Scope != revision.Metadata.Scope || d.Metadata.Scope != runtime.Scope ||
		paas.ValidateDeploymentAgainstRevision(d, revision) != nil {
		return out, errRelease
	}
	out = paas.DeploymentReleaseImpact{
		TenantID: d.Metadata.Scope.TenantID, ApplicationID: revision.Spec.ApplicationID,
		DeploymentID: d.Metadata.ID, ResourceVersion: d.Metadata.ResourceVersion, Generation: d.Generation,
		RevisionID: revision.Metadata.ID, PlacementPolicyID: d.Spec.PlacementPolicyID, DesiredState: d.Spec.DesiredState,
		Phase: d.Status.Phase, ObservedGeneration: d.Status.ObservedGeneration,
		ObservedRevisionID: d.Status.ObservedApplicationRevisionID,
	}
	artifacts := make(map[string]string, len(revision.Spec.Components))
	for _, component := range revision.Spec.Components {
		artifacts[component.Name] = component.Artifact.Digest
	}
	for _, component := range d.Spec.Components {
		ids := make([]paas.ResourceID, 0, len(component.Bindings))
		for _, binding := range component.Bindings {
			if binding.ConfigurationRevisionID != "" {
				ids = append(ids, binding.ConfigurationRevisionID)
			}
		}
		slices.Sort(ids)
		out.Components = append(out.Components, paas.ReleaseImpactComponent{
			Name: component.Name, Replicas: component.Replicas, ArtifactDigest: artifacts[component.Name],
			ConfigurationRevisionIDs: slices.Compact(ids),
		})
	}
	slices.SortFunc(out.Components, func(a, b paas.ReleaseImpactComponent) int { return strings.Compare(a.Name, b.Name) })
	health, observedAt, verified := runtime.EvidenceFor(d, at)
	if observedAt.IsZero() {
		observedAt = d.Status.ObservedAt
	}
	out.Health = health
	out.RuntimeVerified = verified
	// Bind the decision fields, not the clock of each new observation.
	evidence, err := json.Marshal(out)
	if err != nil {
		return paas.DeploymentReleaseImpact{}, err
	}
	out.Digest = DigestPayload(evidence)
	out.ObservedAt = observedAt.UTC()
	return out, nil
}
