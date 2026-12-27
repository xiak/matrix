package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"strings"

	devops "github.com/xiak/matrix/api/devops/v1"
)

var ErrPublicationDenied = errors.New("mainline publication is not authorized")

// Destination is an operator-approved grant for a single pipeline in one
// tenant. The pin identifies the registry instance, even if its port is reused.
type Destination struct {
	Scope          devops.ResourceScope `json:"scope"`
	ProjectID      devops.ResourceID    `json:"projectId"`
	PipelineID     devops.ResourceID    `json:"pipelineId"`
	RevisionDigest string               `json:"revisionDigest"`
	RegistryPin    string               `json:"registryPin"`
	Package        string               `json:"package,omitempty"`
	Repository     string               `json:"repository"`
}

var deliveryPath = regexp.MustCompile(`^team/[a-z0-9]+([._-][a-z0-9]+)*$`)
var gitCommit = regexp.MustCompile(`^[0-9a-f]{40}$`)

// A provider may deliver either fact first. A push proves the branch moved
// from Base to Commit. A merge identifies the reviewed head, never its base.
type MainlineSignal struct {
	Branch string
	Commit string
	Base   string
	Head   string
	Number uint64
}

func (signal MainlineSignal) Validate() error {
	const zero = "0000000000000000000000000000000000000000"
	if devops.ValidateTrustedDefaultBranch(signal.Branch) != nil || !gitCommit.MatchString(signal.Commit) || signal.Commit == zero {
		return ErrPublicationDenied
	}
	if signal.Number == 0 && signal.Head == "" && gitCommit.MatchString(signal.Base) && signal.Base != signal.Commit && signal.Base != zero {
		return nil
	}
	if signal.Base == "" && signal.Number > 0 && signal.Number <= devops.MaximumContractInteger && gitCommit.MatchString(signal.Head) && signal.Head != zero && signal.Head != signal.Commit {
		return nil
	}
	return ErrPublicationDenied
}

func (d Destination) Validate() error {
	if !devops.ValidMainPackage(d.Package) || devops.ValidateResourceScope(d.Scope) != nil || devops.ValidateID("projectId", string(d.ProjectID)) != nil ||
		devops.ValidateID("pipelineId", string(d.PipelineID)) != nil || devops.ValidateDigest("revision", d.RevisionDigest) != nil ||
		devops.ValidateDigest("registryPin", d.RegistryPin) != nil || len(d.Repository) > 128 || !deliveryPath.MatchString(d.Repository) {
		return ErrPublicationDenied
	}
	return nil
}

// MainlineInput records a verified two-parent merge. Squashes and rebases
// require different ancestry evidence and are deliberately ineligible.
type MainlineInput struct {
	Destination   Destination       `json:"destination"`
	RunID         devops.ResourceID `json:"runId"`
	InputDigest   string            `json:"inputDigest"`
	BindingDigest string            `json:"bindingDigest"`
	MergeCommit   string            `json:"mergeCommit"`
	SourceDigest  string            `json:"sourceDigest"`
	Toolchain     string            `json:"toolchain"`
}

type ArtifactVersion struct {
	ID             string `json:"id"`
	MainlineInput  `json:"input"`
	ManifestDigest string `json:"manifestDigest"`
}

// GoInventory is evidence from the packaged executable, not a claim about
// every module in the source tree. A local replacement must never disclose
// the builder's path or present the requested version as the one shipped.
type GoInventory struct {
	BinaryDigest string         `json:"binaryDigest"`
	GoVersion    string         `json:"goVersion"`
	Module       string         `json:"module"`
	Modules      []LinkedModule `json:"modules"`
}

type ModuleVersion struct {
	Path    string `json:"path"`
	Version string `json:"version"`
}

type LinkedModule struct {
	Path        string         `json:"path"`
	Version     string         `json:"version"`
	Replacement *ModuleVersion `json:"replacement,omitempty"`
	Local       bool           `json:"local,omitempty"`
}

const MaxLinkedModules = 256

var (
	goCompiler    = regexp.MustCompile(`^go1[.]26[.](0|[1-9][0-9]{0,3})$`)
	moduleName    = regexp.MustCompile(`^[a-zA-Z0-9_~-][a-zA-Z0-9_~.-]*(/[a-zA-Z0-9_~-][a-zA-Z0-9_~.-]*)*$`)
	moduleVersion = regexp.MustCompile(`^v(0|[1-9][0-9]*)[.](0|[1-9][0-9]*)[.](0|[1-9][0-9]*)(-[a-zA-Z0-9-]+([.][a-zA-Z0-9-]+)*)?([+]incompatible)?$`)
)

func validModulePath(path string) bool {
	return len(path) <= 256 && moduleName.MatchString(path) && !strings.Contains(path, "..") &&
		!strings.Contains(path, "./") && !strings.HasSuffix(path, ".")
}

func (m ModuleVersion) valid() bool {
	return validModulePath(m.Path) && len(m.Version) <= 96 && moduleVersion.MatchString(m.Version)
}

func (v GoInventory) Validate() error {
	if devops.ValidateDigest("binary", v.BinaryDigest) != nil || !goCompiler.MatchString(v.GoVersion) ||
		!validModulePath(v.Module) || v.Modules == nil || len(v.Modules) > MaxLinkedModules {
		return ErrPublicationDenied
	}
	last := ""
	for _, m := range v.Modules {
		requested := ModuleVersion{Path: m.Path, Version: m.Version}
		if !requested.valid() || m.Path <= last || m.Path == v.Module ||
			m.Replacement != nil && (m.Local || !m.Replacement.valid() || *m.Replacement == requested) {
			return ErrPublicationDenied
		}
		last = m.Path
	}
	// Keep the signed receipt below the request limit even for long paths.
	if raw, err := json.Marshal(v); err != nil || len(raw) > 64<<10 {
		return ErrPublicationDenied
	}
	return nil
}

func AuthorizeMainline(
	d Destination, run devops.PipelineRun, pipeline devops.Pipeline,
	binding devops.RepositoryBinding, connection devops.SourceConnection,
) error {
	if d.Validate() != nil || devops.ValidatePipelineRun(run) != nil || devops.ValidatePipeline(pipeline) != nil ||
		devops.ValidateRepositoryBinding(binding) != nil || devops.ValidateSourceConnection(connection) != nil {
		return ErrPublicationDenied
	}
	if run.Status.State != devops.PipelineRunSucceeded || run.Status.CancellationRequestedAt != nil ||
		run.ProjectID != d.ProjectID || run.Scope != d.Scope || run.PipelineID != d.PipelineID ||
		run.Input.PipelineRevisionDigest != d.RevisionDigest ||
		pipeline.Metadata.Scope != d.Scope || pipeline.Metadata.ID != d.PipelineID || pipeline.ProjectID != d.ProjectID ||
		pipeline.ActiveRevision == nil || pipeline.ActiveRevision.ID != run.Input.PipelineRevisionID ||
		pipeline.ActiveRevision.ContentDigest != d.RevisionDigest {
		return ErrPublicationDenied
	}
	if binding.Metadata.Scope != d.Scope || binding.ProjectID != d.ProjectID ||
		binding.Metadata.ID != run.Input.RepositoryBindingID ||
		binding.ContentDigest != run.Input.RepositoryBindingDigest || binding.Status.Health != devops.RepositoryBindingReady ||
		connection.Metadata.ID != binding.Spec.SourceConnectionID || connection.Metadata.Scope != d.Scope ||
		connection.Status.Health != devops.SourceConnectionReady {
		return ErrPublicationDenied
	}
	return nil
}

func SelectMerge(run devops.PipelineRun, commit string, parents []string) error {
	if devops.ValidatePipelineRun(run) != nil || run.Status.State != devops.PipelineRunSucceeded ||
		!gitCommit.MatchString(commit) || len(parents) != 2 || commit == parents[0] || commit == parents[1] ||
		parents[0] != run.Input.Change.TrustedBaseCommit || parents[1] != run.Input.Change.HeadCommit {
		return ErrPublicationDenied
	}
	return nil
}

func ContentDigest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func (i MainlineInput) CommandID() (string, error) {
	if i.Destination.Validate() != nil || devops.ValidatePipelineRunID("runId", i.RunID) != nil ||
		devops.ValidateDigest("inputDigest", i.InputDigest) != nil || devops.ValidateDigest("bindingDigest", i.BindingDigest) != nil ||
		devops.ValidateDigest("sourceDigest", i.SourceDigest) != nil || !gitCommit.MatchString(i.MergeCommit) || i.Toolchain != devops.Go126OfflineToolchainImageDigest {
		return "", ErrPublicationDenied
	}
	raw, err := json.Marshal(i)
	if err != nil {
		return "", ErrPublicationDenied
	}
	return "artifact-" + ContentDigest(raw)[7:], nil
}
