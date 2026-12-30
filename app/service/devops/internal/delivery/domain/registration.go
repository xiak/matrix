package domain

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
)

// A signed account catalog describes capacity, never an executor or an
// authorization to use any of the listed repositories.
type Capacity struct {
	Nodes      []PoolNode                  `json:"nodes,omitempty"`
	Scope      devops.ResourceScope        `json:"scope"`
	Connection devops.ResourceID           `json:"sourceConnectionId"`
	PublicKey  string                      `json:"publicKey"`
	Source     devops.SourceConnectionSpec `json:"source"`
	// Older installations grant the entire team namespace. When provided,
	// the signed list narrows both discovery and registration to these paths.
	ArtifactRepositories []string                       `json:"artifactRepositories,omitempty"`
	RegistryPin          string                         `json:"registryPin"`
	Repositories         []devops.RepositoryBindingSpec `json:"repositories"`
	Starter              *ApplicationStarter            `json:"starter,omitempty"`
	Hosting              bool                           `json:"hosting"`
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

// A roster change invalidates pending registrations. Heartbeats and running
// work are signed observations but do not revoke an unchanged authorization.
func (c Capacity) Digest() string {
	c.Nodes = append([]PoolNode(nil), c.Nodes...)
	for i, n := range c.Nodes {
		c.Nodes[i] = PoolNode{ID: n.ID, Name: n.Name}
		if n.Power != "" {
			c.Nodes[i].Power = "COLD"
		}
	}
	raw, _ := json.Marshal(c)
	return ContentDigest(raw)
}

type PoolNode struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Power      string `json:"power,omitempty"`
	InstanceID string `json:"instanceId,omitempty"`
	State      string `json:"state"`
}

func (c Capacity) Supports(policy PoolPolicy) bool {
	if policy.Nodes == "" {
		return policy.RecycleSeconds == 0
	}
	if !devops.ValidPoolNodes(c.Scope.TenantID, policy.Nodes) {
		return false
	}
	seen := 0
	for _, n := range c.Nodes {
		if devops.PoolAllows(policy.Nodes, n.ID) {
			if (n.Power != "") != (policy.RecycleSeconds > 0) {
				return false
			}
			seen++
		}
	}
	return seen == strings.Count(policy.Nodes, ",")+1
}

var instancePattern = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$`)

func (c Capacity) validNodes() bool {
	if len(c.Nodes) > devops.MaxPoolNodes {
		return false
	}
	names := map[string]bool{}
	prior := ""
	for _, n := range c.Nodes {
		if n.ID <= prior || !devops.IsPoolRunner(n.ID) || !strings.HasPrefix(n.ID, devops.PoolRunnerPrefix(c.Scope.TenantID)) || devops.ValidateID("node", n.Name) != nil || names[n.Name] {
			return false
		}
		if (n.Power != "") != (c.Nodes[0].Power != "") {
			return false
		}
		switch n.Power {
		case "", "COLD":
			if n.InstanceID != "" {
				return false
			}
		case "STARTING", "RUNNING", "RETIRING":
			if !instancePattern.MatchString(n.InstanceID) {
				return false
			}
		case "UNAVAILABLE":
			if n.InstanceID != "" && !instancePattern.MatchString(n.InstanceID) {
				return false
			}
		default:
			return false
		}
		switch n.State {
		case "OFFLINE", "STANDBY", "READY", "VERIFYING", "BUILDING", "DRAINING":
		default:
			return false
		}
		prior = n.ID
		names[n.Name] = true
	}
	return true
}

var starterLocator = regexp.MustCompile(`^offline\.matrix\.invalid/[a-z0-9]+([._-][a-z0-9]+)*$`)

func (c Capacity) Validate(admit ManagedRepository) error {
	if !validSignerAndTarget(c.PublicKey, DeliveryTarget{}) || devops.ValidateResourceScope(c.Scope) != nil ||
		devops.ValidateID("connection", string(c.Connection)) != nil || devops.ValidateSourceConnectionSpec(c.Source) != nil ||
		admit == nil || devops.ValidateDigest("pin", c.RegistryPin) != nil ||
		len(c.Repositories) == 0 || len(c.Repositories) > 64 || !c.validNodes() {
		return ErrPublicationDenied
	}
	if s := c.Starter; s != nil && (!c.Hosting || !starterLocator.MatchString(s.Locator) || len(s.Locator) > 128 ||
		devops.ValidateDigest("application", s.Digest) != nil || devops.ValidateDigest("configuration", s.ConfigurationDigest) != nil ||
		devops.ValidateID("placement", string(s.Placement)) != nil || devops.ValidateID("secret", string(s.Credential)) != nil ||
		devops.ValidateID("version", string(s.Version)) != nil || s.Setting == "" || len(s.Setting) > 128) {
		return ErrPublicationDenied
	}
	if c.ArtifactRepositories != nil && (len(c.ArtifactRepositories) == 0 || len(c.ArtifactRepositories) > 64) {
		return ErrPublicationDenied
	}
	for i, path := range c.ArtifactRepositories {
		if len(path) > 128 || !deliveryPath.MatchString(path) || slices.Contains(c.ArtifactRepositories[:i], path) {
			return ErrPublicationDenied
		}
	}
	seen := map[devops.ResourceID]bool{}
	for _, b := range c.Repositories {
		if b.SourceConnectionID != c.Connection || devops.ValidateRepositoryBindingSpec(b) != nil ||
			!devops.RepositoryMatchesSource(c.Source.AdapterID, b) ||
			!admit(c.Source.AdapterID, b.ExternalRepositoryID) || seen[b.ExternalRepositoryID] {
			return ErrPublicationDenied
		}
		seen[b.ExternalRepositoryID] = true
	}
	return nil
}
func (o CapacityObservation) Verify(now time.Time, admit ManagedRepository) error {
	key, _ := hex.DecodeString(o.Capacity.PublicKey)
	sig, err := hex.DecodeString(o.Signature)
	if err != nil || o.Capacity.Validate(admit) != nil || o.ObservedAt.Before(now.Add(-30*time.Second)) || o.ObservedAt.After(now.Add(5*time.Second)) ||
		!ed25519.Verify(key, o.SigningBytes(), sig) {
		return ErrPublicationDenied
	}
	return nil
}

// Neither a Git URL nor a capability (secret reference, key, registry
// endpoint or host path) is accepted from a registration form.
type Registration struct {
	PoolID         devops.ResourceID `json:"poolId"`
	PoolVersion    uint64            `json:"poolVersion"`
	CapacityDigest string            `json:"capacityDigest"`
	Executor       devops.ResourceID `json:"executorId"`
	RepositoryID   devops.ResourceID `json:"externalRepositoryId"`
	Authorized     bool              `json:"authorizeRepository"`
	Repository     string            `json:"repository"`
	Target         DeliveryTarget    `json:"target,omitzero"`
}

func (c Capacity) Register(r Registration, admit ManagedRepository) (ExecutorProfile, error) {
	if c.Validate(admit) != nil || (c.ArtifactRepositories != nil && !slices.Contains(c.ArtifactRepositories, r.Repository)) || !r.Authorized || r.CapacityDigest != c.Digest() || (!c.Hosting && r.Target != (DeliveryTarget{})) {
		return ExecutorProfile{}, ErrPublicationDenied
	}
	for _, b := range c.Repositories {
		if b.ExternalRepositoryID == r.RepositoryID {
			p := ExecutorProfile{ID: r.Executor, Scope: c.Scope, PublicKey: c.PublicKey, Source: c.Source, Binding: b, Repository: r.Repository, RegistryPin: c.RegistryPin, Target: r.Target}
			if p.Validate(admit) == nil {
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

// A pool shares compute only. A route still requires its own immutable
// repository, publisher and optional hosting authorization.
const MaxPoolRoutes = 16

// PoolWorkload identifies a single capacity owner across service sessions.
// Pool names can repeat across connections and operators. Capacity changes
// and scaling preserve identity, while replacing the signing key does not.
type PoolWorkload struct {
	Tenant     devops.TenantID
	Connection devops.ResourceID
	Owner      devops.SubjectRef
	Pool       devops.ResourceID
	Signer     string
}

func (w PoolWorkload) ID() (string, error) {
	if devops.ValidateID("tenant", string(w.Tenant)) != nil || devops.ValidateID("connection", string(w.Connection)) != nil ||
		devops.ValidateSubjectRef(w.Owner) != nil || w.Owner.Kind != devops.SubjectUser ||
		devops.ValidateID("pool", string(w.Pool)) != nil || !validSignerAndTarget(w.Signer, DeliveryTarget{}) {
		return "", ErrPublicationDenied
	}
	key, _ := json.Marshal([6]string{"matrix.devops.executor-pool.v1", string(w.Tenant), string(w.Connection), w.Owner.ID, string(w.Pool), w.Signer})
	return "pool-" + strings.TrimPrefix(ContentDigest(key), "sha256:"), nil
}

// VerificationWindow permits a bounded number of empty MR polls on an
// installed roster. It grants no task, source, build or publication access.
// Renewal identifies a single signed observation made by this exact agent.
type VerificationWindow struct {
	Workload string     `json:"workloadId"`
	Renewal  string     `json:"renewalDigest"`
	Policy   PoolPolicy `json:"policy"`
	Pending  int        `json:"pending"`
}

func (v VerificationWindow) ValidFor(w PoolWorkload) bool {
	id, err := w.ID()
	return err == nil && v.Workload == id && devops.ValidateDigest("renewal", v.Renewal) == nil &&
		v.Policy.ID == w.Pool && !v.Policy.Paused && v.Policy.Nodes != "" && devops.ValidPoolNodes(w.Tenant, v.Policy.Nodes) &&
		v.Policy.Apply(v.Policy) == nil && v.Pending >= 0 && v.Pending <= v.Policy.Parallelism
}

// VerificationAccess describes exactly one operation on an authenticated
// MR slot. The gateway derives every field, including the key, from its
// durable request, current lease and TLS peer. It never supplies a pool,
// role, user credential or policy. The authority finds these independently.
type VerificationAccess struct {
	Preview  *devops.VerificationLogPreview `json:"preview,omitempty"`
	Tenant   devops.TenantID                `json:"tenantId"`
	Run      devops.ResourceID              `json:"runId"`
	Command  string                         `json:"commandId"`
	Input    string                         `json:"inputDigest"`
	Source   string                         `json:"sourceDigest"`
	Revision string                         `json:"revisionDigest"`
	Nodes    string                         `json:"runnerSet"`
	Runner   string                         `json:"runnerId"`
	Key      string                         `json:"runnerKeyDigest"`
	Fence    uint64                         `json:"fencingToken"`
	Request  string                         `json:"requestDigest"`
	Effect   string                         `json:"effect"`
	Evidence string                         `json:"evidenceDigest,omitempty"`
	Nonce    string                         `json:"nonce"`
}

func PreviewDigest(p devops.VerificationLogPreview) string {
	raw, _ := json.Marshal(p)
	return ContentDigest(append([]byte("matrix.devops.mr-log-preview.v1\x00"), raw...))
}

func (v VerificationAccess) Valid() bool {
	if p := v.Preview; p != nil {
		command := string(v.Run) + ":verify:" + strconv.FormatUint(uint64(p.Node.Attempt), 10) + ":" + string(p.Node.Task) + ":1"
		if p.Node.NodeID != "" {
			command += ":" + p.Node.NodeID
		}
		if v.Effect != "PREVIEW" || devops.ValidateVerificationLogPreview(*p) != nil ||
			v.Command != command ||
			v.Evidence != PreviewDigest(*p) {
			return false
		}
	}
	switch v.Effect {
	case "CLAIM", "RENEW":
		if v.Evidence != "" {
			return false
		}
	case "PREVIEW":
		if v.Preview == nil {
			return false
		}
	case "LOG", "RECEIPT", "CANCELLED":
		if devops.ValidateDigest("evidence", v.Evidence) != nil {
			return false
		}
	default:
		return false
	}
	return devops.ValidateID("tenant", string(v.Tenant)) == nil && devops.ValidatePipelineRunID("run", v.Run) == nil &&
		devops.ValidateID("command", v.Command) == nil && strings.HasPrefix(v.Command, string(v.Run)+":verify:") &&
		v.Nodes != "" && devops.ValidPoolNodes(v.Tenant, v.Nodes) && devops.PoolAllows(v.Nodes, v.Runner) &&
		v.Fence > 0 && v.Fence <= devops.MaximumContractInteger && devops.ValidateDigest("input", v.Input) == nil &&
		devops.ValidateDigest("source", v.Source) == nil && devops.ValidateDigest("revision", v.Revision) == nil &&
		devops.ValidateDigest("key", v.Key) == nil && devops.ValidateDigest("request", v.Request) == nil &&
		devops.ValidateDigest("nonce", v.Nonce) == nil
}

// The digest correlates one short-lived decision, never a bearer token.
func (v VerificationAccess) Digest() string {
	raw, _ := json.Marshal(v)
	return ContentDigest(append([]byte("matrix.devops.mr-slot.v1\x00"), raw...))
}

// NodeChallenge binds one read to the current selection. It carries no role,
// session, node secret, repository path or right to start work.
type NodeChallenge struct {
	Workload string `json:"workloadId"`
	Version  uint64 `json:"version"`
	Selected string `json:"nodeIds"`
	Nonce    string `json:"nonce"`
}

func (q NodeChallenge) ValidFor(w PoolWorkload) bool {
	id, err := w.ID()
	return err == nil && id == q.Workload && q.Version > 0 && q.Version <= devops.MaximumContractInteger &&
		q.Selected != "" && devops.ValidPoolNodes(w.Tenant, q.Selected) && devops.ValidateDigest("nonce", q.Nonce) == nil
}

// NodeReport attests only to the live connections in this challenge. A report
// cannot renew a lease or substitute for a signed capacity advertisement.
type NodeReport struct {
	Connected  int       `json:"connected"`
	ObservedAt time.Time `json:"observedAt"`
	Signature  string    `json:"signature"`
}

func (r NodeReport) SigningBytes(q NodeChallenge) []byte {
	raw, _ := json.Marshal(struct {
		Query NodeChallenge `json:"query"`
		Count int           `json:"count"`
		At    time.Time     `json:"at"`
	}{q, r.Connected, r.ObservedAt})
	return append([]byte("matrix.devops.pool-node-observation.v1\n"), raw...)
}

func (r NodeReport) Verify(w PoolWorkload, q NodeChallenge, now time.Time) error {
	if !q.ValidFor(w) || r.Connected < 0 || r.Connected > strings.Count(q.Selected, ",")+1 ||
		r.ObservedAt.IsZero() || r.ObservedAt.Before(now.Add(-5*time.Second)) || r.ObservedAt.After(now.Add(5*time.Second)) {
		return ErrPublicationDenied
	}
	key, err := hex.DecodeString(w.Signer)
	sig, sigErr := hex.DecodeString(r.Signature)
	if err != nil || len(key) != ed25519.PublicKeySize || sigErr != nil || !ed25519.Verify(key, r.SigningBytes(q), sig) {
		return ErrPublicationDenied
	}
	return nil
}

// A renewal cannot enroll a pool, edit its catalog or renew another grant.
// The signed answer only contains the transient state of the existing slots.
type HeartbeatChallenge struct {
	Resume         bool   `json:"resume,omitempty"`
	Workload       string `json:"workloadId"`
	BindingDigest  string `json:"bindingDigest"`
	CapacityDigest string `json:"capacityDigest"`
	Version        uint64 `json:"version"`
	Nonce          string `json:"nonce"`
}

func (q HeartbeatChallenge) ValidFor(w PoolWorkload) bool {
	id, err := w.ID()
	return err == nil && q.Workload == id && q.Version > 0 && q.Version <= devops.MaximumContractInteger &&
		devops.ValidateDigest("binding", q.BindingDigest) == nil && devops.ValidateDigest("capacity", q.CapacityDigest) == nil &&
		devops.ValidateDigest("nonce", q.Nonce) == nil
}

type CapacityRenewal struct {
	Nodes      []PoolNode `json:"nodes"`
	ObservedAt time.Time  `json:"observedAt"`
	Signature  string     `json:"signature"`
}

func (r CapacityRenewal) SigningBytes(q HeartbeatChallenge) []byte {
	r.Signature = ""
	raw, _ := json.Marshal(struct {
		Challenge HeartbeatChallenge `json:"challenge"`
		Answer    CapacityRenewal    `json:"answer"`
	}{q, r})
	return append([]byte("matrix.devops.pool-capacity-renewal.v1\n"), raw...)
}

func (r CapacityRenewal) Renew(w PoolWorkload, q HeartbeatChallenge, c Capacity, policy PoolPolicy, now time.Time, admit ManagedRepository) (Capacity, error) {
	if !q.ValidFor(w) || policy.ID != w.Pool || policy.Paused != q.Resume || policy.Version != q.Version || policy.Apply(policy) != nil ||
		c.Scope.TenantID != w.Tenant || c.Connection != w.Connection || c.PublicKey != w.Signer || c.Digest() != q.CapacityDigest ||
		r.ObservedAt.IsZero() || r.ObservedAt.Before(now.Add(-5*time.Second)) || r.ObservedAt.After(now.Add(5*time.Second)) {
		return Capacity{}, ErrPublicationDenied
	}
	key, err := hex.DecodeString(w.Signer)
	sig, sigErr := hex.DecodeString(r.Signature)
	c.Nodes = slices.Clone(r.Nodes)
	if err != nil || len(key) != ed25519.PublicKeySize || sigErr != nil || c.Validate(admit) != nil || c.Digest() != q.CapacityDigest ||
		!c.Supports(policy) || !ed25519.Verify(key, r.SigningBytes(q), sig) {
		return Capacity{}, ErrPublicationDenied
	}
	return c, nil
}

type PoolPolicy struct {
	ID             devops.ResourceID `json:"id"`
	Nodes          string            `json:"nodeIds,omitempty"`
	RecycleSeconds int               `json:"recycleSeconds,omitempty"`
	MinNodes       int               `json:"minNodes,omitempty"`
	Parallelism    int               `json:"parallelism"`
	Paused         bool              `json:"paused"`
	Version        uint64            `json:"version"`
}

func (p PoolPolicy) validSize() bool {
	if p.Nodes == "" {
		return p.RecycleSeconds == 0 && p.MinNodes == 0 && p.Parallelism >= 1 && p.Parallelism <= 2
	}
	minimum := 1
	switch p.RecycleSeconds {
	case 0:
	case 30, 120, 600:
		minimum = 0
	default:
		return false
	}
	return devops.ValidPoolNodes("", p.Nodes) && p.Parallelism > 0 && p.MinNodes >= minimum && p.MinNodes <= p.Parallelism && p.Parallelism <= strings.Count(p.Nodes, ",")+1
}

// Target returns the number of healthy slots to keep active. Busy slots
// outside a reduced limit drain, they are never cancelled by scaling.
func (p PoolPolicy) Target(demand, healthy int) int {
	if p.Nodes == "" || p.Paused || healthy <= 0 {
		return 0
	}
	return min(healthy, p.Parallelism, max(p.MinNodes, demand))
}

func (p PoolPolicy) ResumeOnly(next PoolPolicy) bool {
	if !p.Paused || next.Paused || p.Version == 0 || p.Apply(next) != nil {
		return false
	}
	p.Paused = false
	p.Version++
	return p == next
}

// The requested version is the successor, or an exact retry of the last
// decision. No version may change the identity of an existing pool.
func (p PoolPolicy) Apply(next PoolPolicy) error {
	if devops.ValidateID("poolId", string(next.ID)) != nil || next.Version == 0 || next.Version > devops.MaximumContractInteger ||
		!next.validSize() {
		return ErrPublicationDenied
	}
	if p == next {
		return nil
	}
	if (p.Version != 0 && p.ID != next.ID) || next.Version != p.Version+1 {
		return ErrStaleAssignment
	}
	return nil
}

func (p PoolPolicy) Admit(r Registration, profile ExecutorProfile, members []ExecutorProfile) (bool, error) {
	if p.Version == 0 || p.Version != r.PoolVersion || p.ID != r.PoolID {
		return false, ErrStaleAssignment
	}
	for _, m := range members {
		if m == profile {
			return false, nil
		}
		if m.ID == profile.ID || m.Repository == profile.Repository ||
			(profile.Target.Deployment != "" && profile.Target.Deployment == m.Target.Deployment) {
			return false, ErrStaleAssignment
		}
	}
	if len(members) >= MaxPoolRoutes {
		return false, ErrStaleAssignment
	}
	return true, nil
}
