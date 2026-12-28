package domain

import (
	"errors"
	"regexp"
	"strings"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
)

var (
	ErrInvalidSoftwareRelease  = errors.New("invalid software release")
	ErrSoftwareReleaseConflict = errors.New("software release or artifact changed")
	ErrSoftwareReleaseMissing  = errors.New("software release not found")
	releaseLabel               = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
)

// Tags are case-sensitive MATRIX distribution labels, never Git refs or
// mutable registry aliases. Multiple labels can refer to one immutable build.
func ValidReleaseTag(s string) bool {
	return releaseLabel.MatchString(s) && !strings.Contains(s, "..") && !strings.HasSuffix(s, ".")
}

type SoftwareReleaseSummary struct {
	Tag            string    `json:"tag"`
	Title          string    `json:"title"`
	Prerelease     bool      `json:"prerelease"`
	State          string    `json:"state"`
	Version        uint64    `json:"version"`
	UpdatedAt      time.Time `json:"updatedAt"`
	ManifestDigest string    `json:"manifestDigest"`
}

type SoftwareRelease struct {
	SoftwareReleaseSummary
	Scope           devops.ResourceScope `json:"scope"`
	Project         devops.ResourceID    `json:"projectId"`
	Pipeline        devops.ResourceID    `json:"pipelineId"`
	Notes           string               `json:"notes"`
	Run             devops.ResourceID    `json:"runId"`
	InputDigest     string               `json:"inputDigest"`
	ArtifactID      string               `json:"artifactId"`
	MergeCommit     string               `json:"mergeCommit"`
	Repository      string               `json:"repository"`
	InventoryStatus string               `json:"inventoryStatus"`
	Author          string               `json:"author"`
	Actor           string               `json:"actor"`
}

type SoftwareReleaseCommand struct {
	Action         string            `json:"action"`
	Expected       *uint64           `json:"expectedVersion"`
	ManifestDigest string            `json:"manifestDigest"`
	Title          string            `json:"title,omitempty"`
	Notes          string            `json:"notes,omitempty"`
	Prerelease     *bool             `json:"prerelease,omitempty"`
	Run            devops.ResourceID `json:"runId,omitempty"`
	InputDigest    string            `json:"inputDigest,omitempty"`
}

func (c SoftwareReleaseCommand) Validate() error {
	if c.Expected == nil || *c.Expected >= devops.MaximumContractInteger || devops.ValidateDigest("manifestDigest", c.ManifestDigest) != nil {
		return ErrInvalidSoftwareRelease
	}
	switch c.Action {
	case "SAVE":
		if !validProjectText(c.Title, 120, false) || !validProjectText(c.Notes, 1500, true) || c.Prerelease == nil ||
			devops.ValidatePipelineRunID("runId", c.Run) != nil || devops.ValidateDigest("inputDigest", c.InputDigest) != nil {
			return ErrInvalidSoftwareRelease
		}
	case "PUBLISH":
		if *c.Expected == 0 || c.Title != "" || c.Notes != "" || c.Prerelease != nil || c.Run != "" || c.InputDigest != "" {
			return ErrInvalidSoftwareRelease
		}
	default:
		return ErrInvalidSoftwareRelease
	}
	return nil
}

// Check against the attested ledger, including the exact source and run.
// A deployment, rollback or changed live tag cannot change a release.
func (r SoftwareRelease) VerifyArtifact(v ArtifactVersion, inventory string) error {
	id, err := v.CommandID()
	if err != nil || id != v.ID || v.Destination.Scope != r.Scope || v.Destination.ProjectID != r.Project || v.Destination.PipelineID != r.Pipeline ||
		v.ID != r.ArtifactID || v.ManifestDigest != r.ManifestDigest || v.RunID != r.Run || v.InputDigest != r.InputDigest ||
		v.MergeCommit != r.MergeCommit || v.Destination.Repository != r.Repository ||
		inventory != r.InventoryStatus || (inventory != "MISSING" && inventory != "VERIFIED") {
		return ErrSoftwareReleaseConflict
	}
	return nil
}

// Apply binds the artifact on the first save. Publishing consumes exactly
// one reviewed draft version and never requests an environment change.
func (r SoftwareRelease) Apply(actor devops.SubjectRef, c SoftwareReleaseCommand, v ArtifactVersion, inventory string, now time.Time) (SoftwareRelease, error) {
	if actor.Kind != devops.SubjectUser || devops.ValidateSubjectRef(actor) != nil {
		return SoftwareRelease{}, ErrPublicationDenied
	}
	if c.Validate() != nil || !ValidReleaseTag(r.Tag) || now.IsZero() {
		return SoftwareRelease{}, ErrInvalidSoftwareRelease
	}
	if r.Version != *c.Expected || (r.Version != 0 && r.State != "DRAFT") || now.Before(r.UpdatedAt) || c.ManifestDigest != v.ManifestDigest {
		return SoftwareRelease{}, ErrSoftwareReleaseConflict
	}
	if r.Version == 0 {
		r.Author = actor.ID
		r.Run, r.InputDigest, r.ArtifactID = v.RunID, v.InputDigest, v.ID
		r.ManifestDigest, r.MergeCommit, r.Repository, r.InventoryStatus = v.ManifestDigest, v.MergeCommit, v.Destination.Repository, inventory
	}
	if err := r.VerifyArtifact(v, inventory); err != nil {
		return SoftwareRelease{}, err
	}
	if c.Action == "SAVE" {
		if c.Run != r.Run || c.InputDigest != r.InputDigest {
			return SoftwareRelease{}, ErrSoftwareReleaseConflict
		}
		r.Title, r.Notes, r.Prerelease, r.State = c.Title, c.Notes, *c.Prerelease, "DRAFT"
	} else {
		r.State = "PUBLISHED"
	}
	r.Version++
	r.Actor, r.UpdatedAt = actor.ID, now.UTC()
	return r, nil
}
