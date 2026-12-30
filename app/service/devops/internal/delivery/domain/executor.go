package domain

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
)

// A delivery executor advertises an approved route, never a project, revision,
// command, Docker address or bearer. Only its author may assign it.
type ExecutorProfile struct {
	ID          devops.ResourceID            `json:"id"`
	Scope       devops.ResourceScope         `json:"scope"`
	PublicKey   string                       `json:"publicKey"`
	Source      devops.SourceConnectionSpec  `json:"source"`
	Binding     devops.RepositoryBindingSpec `json:"binding"`
	RegistryPin string                       `json:"registryPin"`
	Repository  string                       `json:"repository"`
	Target      DeliveryTarget               `json:"target,omitzero"`
}

func (p ExecutorProfile) Digest() string {
	raw, _ := json.Marshal(p)
	return ContentDigest(raw)
}

// ManagedRepository admits a stable remote ID for one reviewed adapter.
// The caller supplies the trusted protocol rule, never a field from the request.
type ManagedRepository func(adapter, remote devops.ResourceID) bool

func (p ExecutorProfile) Validate(admit ManagedRepository) error {
	if devops.ValidateID("executor", string(p.ID)) != nil || devops.ValidateResourceScope(p.Scope) != nil ||
		devops.ValidateSourceConnectionSpec(p.Source) != nil ||
		devops.ValidateRepositoryBindingSpec(p.Binding) != nil ||
		!devops.RepositoryMatchesSource(p.Source.AdapterID, p.Binding) ||
		admit == nil || !admit(p.Source.AdapterID, p.Binding.ExternalRepositoryID) ||
		devops.ValidateDigest("registryPin", p.RegistryPin) != nil || len(p.Repository) > 128 || !deliveryPath.MatchString(p.Repository) ||
		!validSignerAndTarget(p.PublicKey, p.Target) {
		return ErrPublicationDenied
	}
	return nil
}

type ExecutorHeartbeat struct {
	Profile    ExecutorProfile `json:"profile"`
	ObservedAt time.Time       `json:"observedAt"`
	// Readiness acknowledges a particular assignment, never an earlier grant.
	ReadyFor  string `json:"readyFor,omitempty"`
	Signature string `json:"signature"`
}

func (h ExecutorHeartbeat) SigningBytes() []byte {
	h.Signature = ""
	raw, _ := json.Marshal(h)
	return append([]byte("matrix.devops.executor.v1\n"), raw...)
}

func (h ExecutorHeartbeat) Verify(now time.Time, admit ManagedRepository) error {
	pub, _ := hex.DecodeString(h.Profile.PublicKey)
	sig, err := hex.DecodeString(h.Signature)
	if h.Profile.Validate(admit) != nil || err != nil || h.ObservedAt.Before(now.Add(-30*time.Second)) ||
		h.ObservedAt.After(now.Add(5*time.Second)) || (h.ReadyFor != "" && devops.ValidateDigest("assignment", h.ReadyFor) != nil) ||
		!ed25519.Verify(pub, h.SigningBytes(), sig) {
		return ErrPublicationDenied
	}
	return nil
}

var ErrStaleAssignment = errors.New("executor assignment changed")

// DeliveryRoute names one registered and assigned mainline path. Its
// consent survives a pause. Scheduling still checks the exact assignment
// version, including every pause or resumption, on each new observation.
type DeliveryRoute struct {
	Pool          PoolWorkload
	RevisionID    devops.ResourceID
	BindingID     devops.ResourceID
	BindingDigest string
	Assignment    Assignment
}

func (r DeliveryRoute) ID() (string, error) {
	pool, err := r.Pool.ID()
	a := r.Assignment
	c, e := a.Command, a.Enrollment
	d := e.Destination
	if err != nil || e.Validate() != nil || d.Scope.TenantID != r.Pool.Tenant || e.PublicKey != r.Pool.Signer ||
		devops.ValidateID("revision", string(r.RevisionID)) != nil || devops.ValidateID("binding", string(r.BindingID)) != nil ||
		devops.ValidateDigest("bindingDigest", r.BindingDigest) != nil || devops.ValidateID("executor", string(c.ExecutorID)) != nil ||
		devops.ValidateDigest("profile", c.ProfileDigest) != nil || a.Version == 0 || a.Version > devops.MaximumContractInteger || c.Expected+1 != a.Version ||
		d.PipelineID != a.Pipeline || d.RevisionDigest != c.Revision || d.Package != c.Package || c.Deploy != (e.Target != (DeliveryTarget{})) {
		return "", ErrPublicationDenied
	}
	// Enrollment binds project, revision, signing key, repository path,
	// registry pin, package, target component and deployment precondition.
	enrolled, _ := json.Marshal(e)
	raw, _ := json.Marshal([8]string{"matrix.devops.delivery-route.v1", pool, string(r.RevisionID), string(r.BindingID),
		r.BindingDigest, string(c.ExecutorID), c.ProfileDigest, ContentDigest(enrolled)})
	return "route-" + strings.TrimPrefix(ContentDigest(raw), "sha256:"), nil
}

// RouteChallenge binds the live pool observation to one existing local
// approval. The gateway never receives a configurable endpoint or credential.
type RouteChallenge struct {
	PoolID        string            `json:"poolWorkloadId"`
	Workload      string            `json:"workloadId"`
	RevisionID    devops.ResourceID `json:"revisionId"`
	BindingID     devops.ResourceID `json:"repositoryBindingId"`
	BindingDigest string            `json:"repositoryBindingDigest"`
	Assignment    Assignment        `json:"assignment"`
	Consent       string            `json:"consentDigest"`
	Renewal       string            `json:"renewalDigest"`
	Nonce         string            `json:"nonce"`
}

func (q RouteChallenge) Matches(r DeliveryRoute) bool {
	pool, err := r.Pool.ID()
	id, e := r.ID()
	return err == nil && e == nil && q.PoolID == pool && q.Workload == id && !q.Assignment.Command.Paused &&
		q.Assignment == r.Assignment && q.RevisionID == r.RevisionID && q.BindingID == r.BindingID && q.BindingDigest == r.BindingDigest &&
		devops.ValidateDigest("consent", q.Consent) == nil && devops.ValidateDigest("renewal", q.Renewal) == nil && devops.ValidateDigest("nonce", q.Nonce) == nil
}

type RouteAttestation struct {
	ObservedAt time.Time `json:"observedAt"`
	Signature  string    `json:"signature"`
}

func (a RouteAttestation) SigningBytes(q RouteChallenge) []byte {
	raw, _ := json.Marshal(struct {
		Challenge  RouteChallenge `json:"challenge"`
		ObservedAt time.Time      `json:"observedAt"`
	}{q, a.ObservedAt})
	return append([]byte("matrix.devops.delivery-route.heartbeat.v1\n"), raw...)
}

func (a RouteAttestation) Verify(r DeliveryRoute, q RouteChallenge, now time.Time) error {
	pub, e := hex.DecodeString(r.Pool.Signer)
	sig, err := hex.DecodeString(a.Signature)
	if !q.Matches(r) || err != nil || e != nil || len(pub) != ed25519.PublicKeySize || a.ObservedAt.IsZero() || a.ObservedAt.Location() != time.UTC ||
		!a.ObservedAt.Equal(a.ObservedAt.Truncate(time.Microsecond)) || a.ObservedAt.Before(now.Add(-5*time.Second)) || a.ObservedAt.After(now.Add(5*time.Second)) ||
		!ed25519.Verify(pub, a.SigningBytes(q), sig) {
		return ErrPublicationDenied
	}
	return nil
}

type ExecutorCommand struct {
	ExecutorID    devops.ResourceID `json:"executorId"`
	ProfileDigest string            `json:"profileDigest"`
	Revision      string            `json:"revisionDigest"`
	Package       string            `json:"package"`
	Deploy        bool              `json:"deploy"`
	Paused        bool              `json:"paused"`
	Expected      uint64            `json:"expectedVersion"`
}

type Assignment struct {
	Pipeline   devops.ResourceID `json:"pipelineId"`
	Version    uint64            `json:"version"`
	Command    ExecutorCommand   `json:"command"`
	Enrollment Enrollment        `json:"enrollment"`
}

func (a Assignment) Digest() string {
	raw, _ := json.Marshal(a)
	return ContentDigest(raw)
}

// Route, build input and deployment authority are immutable. Pause/resume
// drains new claims without losing the receipts of work already underway.
func (c ExecutorCommand) Assign(
	p ExecutorProfile, pipeline devops.Pipeline, revision devops.PipelineRevision,
	binding devops.RepositoryBinding, source devops.SourceConnection, prior *Assignment, admit ManagedRepository,
) (Assignment, error) {
	if p.Validate(admit) != nil || c.ExecutorID != p.ID || c.ProfileDigest != p.Digest() || !devops.ValidMainPackage(c.Package) ||
		c.Expected >= devops.MaximumContractInteger || (c.Deploy && p.Target == (DeliveryTarget{})) ||
		devops.ValidateActiveRevision(pipeline, revision) != nil || revision.ContentDigest != c.Revision ||
		pipeline.Metadata.Scope != p.Scope || pipeline.ProjectID != binding.ProjectID || binding.Metadata.Scope != p.Scope ||
		source.Metadata.Scope != p.Scope || source.Metadata.ID != p.Binding.SourceConnectionID || source.Spec != p.Source ||
		binding.Spec != p.Binding || devops.ValidateSourceConnection(source) != nil || devops.ValidateRepositoryBinding(binding) != nil ||
		pipeline.Draft.Spec.RepositoryBindingID != binding.Metadata.ID ||
		revision.Spec.RepositoryBindingID != binding.Metadata.ID || revision.Spec.RepositoryBindingDigest != binding.ContentDigest {
		return Assignment{}, ErrPublicationDenied
	}
	target := DeliveryTarget{}
	if c.Deploy {
		target = p.Target
	}
	enrollment := Enrollment{Target: target, PublicKey: p.PublicKey, Destination: Destination{
		Scope: p.Scope, ProjectID: pipeline.ProjectID, PipelineID: pipeline.Metadata.ID, RevisionDigest: c.Revision,
		RegistryPin: p.RegistryPin, Repository: p.Repository, Package: c.Package}}
	a := Assignment{Pipeline: pipeline.Metadata.ID, Version: c.Expected + 1, Command: c, Enrollment: enrollment}
	if prior == nil {
		if c.Expected != 0 || c.Paused {
			return Assignment{}, ErrStaleAssignment
		}
	} else {
		if *prior == a {
			return a, nil
		}
		if prior.Version != c.Expected || prior.Enrollment != enrollment || prior.Command.ProfileDigest != c.ProfileDigest ||
			prior.Command.Paused == c.Paused {
			return Assignment{}, ErrStaleAssignment
		}
	}
	if !c.Paused && (source.Status.Health != devops.SourceConnectionReady || binding.Status.Health != devops.RepositoryBindingReady) {
		return Assignment{}, ErrStaleAssignment
	}
	return a, enrollment.Validate()
}
