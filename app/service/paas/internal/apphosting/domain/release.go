package domain

import (
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"

	paas "github.com/xiak/matrix/api/paas/v1"
)

var releaseRepo = regexp.MustCompile(`^team/[a-z0-9]+([._-][a-z0-9]+)*$`)
var releaseIdentity = regexp.MustCompile(`^artifact-[0-9a-f]{64}$`)
var releaseCommit = regexp.MustCompile(`^[0-9a-f]{40}$`)
var errRelease = errors.New("invalid artifact release")

func ValidateRelease(r paas.ReleaseArtifactRequest) error {
	if r.ExpectedGeneration == 0 || paas.ValidateID("applicationId", string(r.ApplicationID)) != nil ||
		!releaseIdentity.MatchString(string(r.ArtifactID)) || len(r.Repository) > 128 || !releaseRepo.MatchString(r.Repository) ||
		!releaseCommit.MatchString(r.MergeCommit) || paas.ValidateID("component", r.Component) != nil ||
		paas.ValidateDigest("registry", r.RegistryPin) != nil || paas.ValidateDigest("manifest", r.ManifestDigest) != nil {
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
	health, observedAt := impactHealth(d, runtime, at)
	out.Health = health
	// Bind the decision fields, not the clock of each new observation.
	evidence, err := json.Marshal(out)
	if err != nil {
		return paas.DeploymentReleaseImpact{}, err
	}
	out.Digest = DigestPayload(evidence)
	out.ObservedAt = observedAt.UTC()
	return out, nil
}

func impactHealth(d paas.Deployment, runtime paas.DeploymentRuntimeSnapshot, at time.Time) (string, time.Time) {
	if runtime.State != paas.MeasurementAvailable || runtime.Value == nil || !at.Before(runtime.Value.ValidUntil) ||
		d.Spec.DesiredState != paas.DeploymentDesiredRunning || d.Status.ObservedGeneration != d.Generation ||
		d.Status.ObservedApplicationRevisionID != d.Spec.ApplicationRevisionID {
		return "UNKNOWN", d.Status.ObservedAt
	}
	o := runtime.Value.Observation
	if o.DeploymentID != d.Metadata.ID || o.Generation != d.Generation || o.ApplicationRevisionID != d.Spec.ApplicationRevisionID ||
		o.ObservedAt.After(at) || paas.ValidateDeploymentRuntimeObservation(o) != nil {
		return "UNKNOWN", d.Status.ObservedAt
	}
	missing := make(map[string]uint32, len(d.Spec.Components))
	for _, c := range d.Spec.Components {
		missing[c.Name] = c.Replicas
	}
	health := "HEALTHY"
	for _, i := range o.Instances {
		if missing[i.ComponentName] == 0 {
			return "UNKNOWN", o.ObservedAt
		}
		missing[i.ComponentName]--
		if i.Health == paas.DeploymentInstanceHealthUnhealthy {
			health = "UNHEALTHY"
		} else if health != "UNHEALTHY" &&
			(i.State != paas.DeploymentInstanceRunning || i.Health != paas.DeploymentInstanceHealthHealthy) {
			health = "UNKNOWN"
		}
	}
	for _, n := range missing {
		if n != 0 {
			return "UNKNOWN", o.ObservedAt
		}
	}
	if health == "HEALTHY" && (len(o.Instances) == 0 || d.Status.Phase != paas.DeploymentReady) {
		return "UNKNOWN", o.ObservedAt
	}
	return health, o.ObservedAt
}
