package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"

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

// Build grants may be withdrawn after compilation. The signer fixes the
// exact assignment and merge independently of the lifetime of those grants.
func buildScope(c RouteChallenge, v Candidate) string {
	raw, _ := json.Marshal([]any{"matrix.devops.built.scope.v1", c.Workload, c.Assignment.Digest(), v})
	return ContentDigest(raw)
}

// The first exchange only signs an intent. No registry access may precede
// the durable intent. Subsequent exchanges reconcile the original digest.
type PublicationRequest struct {
	Challenge   RouteChallenge    `json:"challenge"`
	Proof       RouteAttestation  `json:"proof"`
	PoolVersion uint64            `json:"poolVersion"`
	Source      MainlineSource    `json:"source"`
	Candidate   Candidate         `json:"candidate"`
	Built       SignedTransition  `json:"built"`
	Intent      *SignedTransition `json:"intent,omitempty"`
	Write       bool              `json:"write"`
}

func (q PublicationRequest) IntentStatement() Transition {
	b := q.Built.Change
	return Transition{RunID: q.Candidate.RunID, Commit: q.Candidate.Commit, Task: b.Task, Expected: b.Expected + 1, Phase: Publishing}
}
func (q PublicationRequest) Valid(r DeliveryRoute, now time.Time) bool {
	b, c, g := q.Built.Change, q.Candidate, r.Assignment.Enrollment
	if q.PoolVersion == 0 || q.Proof.Verify(r, q.Challenge, now) != nil || !c.matchesSource(q.Source, r) ||
		q.Built.Verify(g) != nil || b.BuildScope != buildScope(q.Challenge, c) || b.Build == nil || !b.Build.Valid() ||
		b.Phase != Built || b.Expected < 1 || b.Expected > 5 || b.RunID != c.RunID || b.Commit != c.Commit ||
		b.Inventory != nil || b.Artifact != nil || b.Handoff != (Handoff{}) || devops.ValidateDigest("task", b.Task) != nil {
		return false
	}
	if q.Intent == nil {
		return !q.Write
	}
	return q.Intent.Change == q.IntentStatement() && q.Intent.Verify(g) == nil
}

func (q PublicationRequest) Artifact() (ArtifactVersion, error) {
	b, c := q.Built.Change.Build, q.Candidate
	if b == nil || !b.Valid() || c.TrialDigest != "" && b.SourceDigest != c.TrialDigest {
		return ArtifactVersion{}, ErrPublicationDenied
	}
	m := MainlineInput{Destination: q.Challenge.Assignment.Enrollment.Destination, RunID: c.RunID, InputDigest: c.Input,
		BindingDigest: c.Binding, MergeCommit: c.Commit, SourceDigest: b.SourceDigest, Toolchain: b.Toolchain}
	id, err := m.CommandID()
	if err != nil {
		return ArtifactVersion{}, err
	}
	return ArtifactVersion{ID: id, MainlineInput: m, ManifestDigest: b.ManifestDigest}, nil
}
func (q PublicationRequest) Published(inventory *GoInventory) (Transition, error) {
	a, err := q.Artifact()
	if err != nil || inventory == nil || inventory.Validate() != nil || inventory.BinaryDigest != q.Built.Change.Build.BinaryDigest {
		return Transition{}, ErrPublicationDenied
	}
	t := q.IntentStatement()
	t.Expected++
	t.Phase = Published
	t.Inventory = inventory
	t.Artifact = &a
	return t, nil
}
func (q PublicationRequest) MatchesResult(t Transition) bool {
	want, err := q.Published(t.Inventory)
	if err != nil || t.Artifact == nil || *t.Artifact != *want.Artifact {
		return false
	}
	want.Artifact = t.Artifact
	return t == want
}
