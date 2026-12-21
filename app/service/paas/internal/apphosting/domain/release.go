package domain

import (
	"encoding/json"
	"errors"
	"regexp"
	"slices"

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
