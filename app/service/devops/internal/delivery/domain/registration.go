package domain

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
)

// A signed account catalog describes capacity, never an executor or an
// authorization to use any of the listed repositories.
type Capacity struct {
	Scope        devops.ResourceScope           `json:"scope"`
	Connection   devops.ResourceID              `json:"sourceConnectionId"`
	PublicKey    string                         `json:"publicKey"`
	Source       devops.SourceConnectionSpec    `json:"source"`
	RegistryPin  string                         `json:"registryPin"`
	Repositories []devops.RepositoryBindingSpec `json:"repositories"`
	Starter      *ApplicationStarter            `json:"starter,omitempty"`
	Hosting      bool                           `json:"hosting"`
}

// Only non-secret installation template metadata is advertised. The browser
// creates the application under its own PaaS permissions.
type ApplicationStarter struct {
	Locator             string            `json:"locator"`
	Digest              string            `json:"digest"`
	Placement           devops.ResourceID `json:"placementPolicyId"`
	Credential          devops.ResourceID `json:"secretId"`
	Version             devops.ResourceID `json:"secretVersion"`
	Setting             string            `json:"setting"`
	ConfigurationDigest string            `json:"configurationDigest"`
}

type CapacityObservation struct {
	Capacity   Capacity  `json:"capacity"`
	ObservedAt time.Time `json:"observedAt"`
	Signature  string    `json:"signature"`
}

func (o CapacityObservation) SigningBytes() []byte {
	o.Signature = ""
	raw, _ := json.Marshal(o)
	return append([]byte("matrix.devops.capacity.v1\n"), raw...)
}
func (c Capacity) Digest() string { raw, _ := json.Marshal(c); return ContentDigest(raw) }

var starterLocator = regexp.MustCompile(`^offline\.matrix\.invalid/[a-z0-9]+([._-][a-z0-9]+)*$`)

func (c Capacity) Validate() error {
	if !validSignerAndTarget(c.PublicKey, DeliveryTarget{}) || devops.ValidateResourceScope(c.Scope) != nil ||
		devops.ValidateID("connection", string(c.Connection)) != nil || devops.ValidateSourceConnectionSpec(c.Source) != nil ||
		c.Source.AdapterID != "source-adapter-gitea-v1" || devops.ValidateDigest("pin", c.RegistryPin) != nil ||
		len(c.Repositories) == 0 || len(c.Repositories) > 64 {
		return ErrPublicationDenied
	}
	if s := c.Starter; s != nil && (!c.Hosting || !starterLocator.MatchString(s.Locator) || len(s.Locator) > 128 ||
		devops.ValidateDigest("application", s.Digest) != nil || devops.ValidateDigest("configuration", s.ConfigurationDigest) != nil ||
		devops.ValidateID("placement", string(s.Placement)) != nil || devops.ValidateID("secret", string(s.Credential)) != nil ||
		devops.ValidateID("version", string(s.Version)) != nil || s.Setting == "" || len(s.Setting) > 128) {
		return ErrPublicationDenied
	}
	seen := map[devops.ResourceID]bool{}
	for _, b := range c.Repositories {
		if b.SourceConnectionID != c.Connection || !repositoryNumber.MatchString(string(b.ExternalRepositoryID)) ||
			devops.ValidateRepositoryBindingSpec(b) != nil || seen[b.ExternalRepositoryID] {
			return ErrPublicationDenied
		}
		seen[b.ExternalRepositoryID] = true
	}
	return nil
}
func (o CapacityObservation) Verify(now time.Time) error {
	key, _ := hex.DecodeString(o.Capacity.PublicKey)
	sig, err := hex.DecodeString(o.Signature)
	if err != nil || o.Capacity.Validate() != nil || o.ObservedAt.Before(now.Add(-30*time.Second)) || o.ObservedAt.After(now.Add(5*time.Second)) ||
		!ed25519.Verify(key, o.SigningBytes(), sig) {
		return ErrPublicationDenied
	}
	return nil
}

// Neither a Git URL nor a capability (secret reference, key, registry
// endpoint or host path) is accepted from a registration form.
type Registration struct {
	CapacityDigest string            `json:"capacityDigest"`
	Executor       devops.ResourceID `json:"executorId"`
	RepositoryID   devops.ResourceID `json:"externalRepositoryId"`
	Authorized     bool              `json:"authorizeRepository"`
	Repository     string            `json:"repository"`
	Target         DeliveryTarget    `json:"target,omitzero"`
}

func (c Capacity) Register(r Registration) (ExecutorProfile, error) {
	if c.Validate() != nil || !r.Authorized || r.CapacityDigest != c.Digest() || (!c.Hosting && r.Target != (DeliveryTarget{})) {
		return ExecutorProfile{}, ErrPublicationDenied
	}
	for _, b := range c.Repositories {
		if b.ExternalRepositoryID == r.RepositoryID {
			p := ExecutorProfile{ID: r.Executor, Scope: c.Scope, PublicKey: c.PublicKey, Source: c.Source, Binding: b, Repository: r.Repository, RegistryPin: c.RegistryPin, Target: r.Target}
			if p.Validate() == nil {
				return p, nil
			}
		}
	}
	return ExecutorProfile{}, ErrPublicationDenied
}

// An approval cannot be reused for a newer rollout, including one that
// happens to publish the same artifact.
type RollbackRequest struct {
	RunID      devops.ResourceID `json:"runId"`
	Version    uint64            `json:"version"`
	ArtifactID devops.ResourceID `json:"artifactId"`
	Deployment devops.ResourceID `json:"deploymentId"`
	Generation uint64            `json:"generation"`
	Previous   devops.ResourceID `json:"previousRevisionId"`
}

func (r RollbackRequest) Matches(e Enrollment, d Delivery) bool {
	return (d.Phase == Deployed || d.Phase == DeployFailed) && d.Artifact != nil && d.Handoff.Observed > 0 &&
		e.Target != (DeliveryTarget{}) && e.Target.Deployment == r.Deployment && d.Candidate.Revision == e.Destination.RevisionDigest &&
		r.RunID == d.Candidate.RunID && r.Version == d.Version && string(r.ArtifactID) == string(d.Artifact.ID) &&
		r.Generation == d.Handoff.Generation && r.Previous == d.Handoff.Previous && r.Previous != ""
}
