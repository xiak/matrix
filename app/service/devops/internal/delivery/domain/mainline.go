package domain

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
)

type MainlineSource struct {
	Run        devops.PipelineRun
	Pipeline   devops.Pipeline
	Binding    devops.RepositoryBinding
	Connection devops.SourceConnection
}

// The installed gateway sees no IAM credential. Until there is a durable
// signed lease (Claim) it may sign an offer, but may not request source.
type BuildRequest struct {
	Challenge     RouteChallenge    `json:"challenge"`
	Proof         RouteAttestation  `json:"proof"`
	PoolVersion   uint64            `json:"poolVersion"`
	ClaimDigest   string            `json:"claimDigest"`
	ReceiptDigest string            `json:"receiptDigest"`
	Candidate     Candidate         `json:"candidate"`
	Version       uint64            `json:"version"`
	Source        MainlineSource    `json:"source"`
	Claim         *SignedTransition `json:"claim,omitempty"`
	Until         time.Time         `json:"until"`
}
type BuildReply struct {
	// Absent during compilation. A retry asks about the same signed lease.
	Transition *SignedTransition `json:"transition,omitempty"`
}

// A renewal grants only a short contact window. Its nonce must not change
// the identity of the build on later polls. The lease version, two grants,
// readiness consent, assignment and pool policy all fence replacement.
func (q BuildRequest) Task() string {
	raw, _ := json.Marshal([]any{"matrix.devops.build.v1", q.Challenge.Workload, q.Challenge.Assignment.Digest(), q.Challenge.Consent, q.PoolVersion, q.ClaimDigest, q.ReceiptDigest, q.Candidate, q.Version})
	return ContentDigest(raw)
}
func (q BuildRequest) change(phase DeliveryPhase) Transition {
	expected := q.Version
	if phase == Building {
		expected--
	}
	return Transition{RunID: q.Candidate.RunID, Commit: q.Candidate.Commit, Task: q.Task(), Expected: expected, Phase: phase}
}
func (q BuildRequest) ClaimStatement() Transition { return q.change(Building) }
func (q BuildRequest) Result(b *BuildEvidence) Transition {
	if b == nil {
		return q.change(BuildFailed)
	}
	c := q.change(Built)
	c.Build = b
	c.BuildScope = buildScope(q.Challenge, q.Candidate)
	return c
}
func (c Candidate) matchesSource(s MainlineSource, r DeliveryRoute) bool {
	if trial := s.Run.MergeTrial; trial != nil {
		if trial.Status != "PREPARED" || c.TrialDigest != trial.ArchiveDigest || devops.ValidateDigest("trialDigest", c.TrialDigest) != nil {
			return false
		}
	} else if c.TrialDigest != "" {
		return false
	}

	a := r.Assignment
	return !(c.RunID != s.Run.ID || c.Input != s.Run.InputDigest || c.Binding != r.BindingDigest || c.Binding != s.Binding.ContentDigest ||
		r.BindingID != s.Binding.Metadata.ID || r.RevisionID != s.Run.Input.PipelineRevisionID || r.Pool.Connection != s.Connection.Metadata.ID ||
		c.Revision != a.Command.Revision || c.Base != s.Run.Input.Change.TrustedBaseCommit || c.Head != s.Run.Input.Change.HeadCommit ||
		c.Number != s.Run.Input.Change.Number || s.Run.Replay != nil ||
		AuthorizeMainline(a.Enrollment.Destination, s.Run, s.Pipeline, s.Binding, s.Connection) != nil ||
		SelectMerge(s.Run, c.Commit, []string{c.Base, c.Head}) != nil)
}
func (q BuildRequest) Valid(r DeliveryRoute, now time.Time) bool {
	c, s := q.Candidate, q.Source
	a := r.Assignment
	if q.PoolVersion == 0 || q.Version < 1 || q.Version > 5 || q.Proof.Verify(r, q.Challenge, now) != nil ||
		devops.ValidateDigest("claim", q.ClaimDigest) != nil || devops.ValidateDigest("receipt", q.ReceiptDigest) != nil || q.ClaimDigest == q.ReceiptDigest ||
		!c.matchesSource(s, r) {
		return false
	}
	if q.Claim == nil {
		return q.Until.IsZero()
	}
	return q.Until.After(now) && !q.Until.After(now.Add(time.Second*time.Duration(devops.FixedRunTimeoutSeconds+35))) &&
		q.Claim.Change == q.ClaimStatement() && q.Claim.Verify(a.Enrollment) == nil
}

// Enrollment binds the operator's receipt signer and destination to one
// activated revision. Rotation requires a new revision, never a silent edit.
type Enrollment struct {
	Target      DeliveryTarget `json:"target,omitzero"`
	Destination Destination    `json:"destination"`
	PublicKey   string         `json:"publicKey"`
}

func (p Enrollment) Validate() error {
	if !validSignerAndTarget(p.PublicKey, p.Target) || p.Destination.Validate() != nil {
		return ErrPublicationDenied
	}
	return nil
}
func validSignerAndTarget(publicKey string, target DeliveryTarget) bool {
	if t := target; t != (DeliveryTarget{}) && (devops.ValidateID("deploymentId", string(t.Deployment)) != nil || devops.ValidateID("applicationId", string(t.Application)) != nil || devops.ValidateID("component", t.Component) != nil || t.Generation == 0 || t.Version == 0 || t.Version > devops.MaximumContractInteger || t.Generation >= devops.MaximumContractInteger) {
		return false
	}
	key, err := hex.DecodeString(publicKey)
	return err == nil && len(key) == ed25519.PublicKeySize && hex.EncodeToString(key) == publicKey
}

type DeliveryTarget struct {
	Application devops.ResourceID `json:"applicationId"`
	Deployment  devops.ResourceID `json:"deploymentId"`
	Component   string            `json:"component"`
	Generation  uint64            `json:"generation"`
	Version     uint64            `json:"resourceVersion"`
}

// A handoff freezes the exact precondition and rollback generation before
// any PaaS call. The observed version is recorded only on a terminal receipt.
type Handoff struct {
	SourceGeneration uint64            `json:"sourceGeneration"`
	Previous         devops.ResourceID `json:"previousRevisionId"`
	Expected         uint64            `json:"expectedResourceVersion"`
	Generation       uint64            `json:"generation"`
	Operation        devops.ResourceID `json:"operationId,omitempty"`
	Revision         devops.ResourceID `json:"applicationRevisionId,omitempty"`
	Observed         uint64            `json:"observedResourceVersion,omitempty"`
}

type DeliveryPhase string

const (
	Pending        DeliveryPhase = "PENDING"
	Building       DeliveryPhase = "BUILDING"
	Built          DeliveryPhase = "BUILT"
	Publishing     DeliveryPhase = "PUBLISHING"
	Published      DeliveryPhase = "PUBLISHED"
	BuildFailed    DeliveryPhase = "BUILD_FAILED"
	PublishFailed  DeliveryPhase = "PUBLISH_FAILED"
	Superseded     DeliveryPhase = "SUPERSEDED"
	Deploying      DeliveryPhase = "DEPLOYING"
	Deployed       DeliveryPhase = "DEPLOYED"
	DeployFailed   DeliveryPhase = "DEPLOY_FAILED"
	RollingBack    DeliveryPhase = "ROLLING_BACK"
	RolledBack     DeliveryPhase = "ROLLED_BACK"
	RollbackFailed DeliveryPhase = "ROLLBACK_FAILED"
)

// A candidate is eligible only when the two independent source events match
// the same successful run and the activated binding. No branch name or tag
// is used to resolve build input later.
type Candidate struct {
	TrialDigest string            `json:"trialDigest,omitempty"`
	RunID       devops.ResourceID `json:"runId"`
	Commit      string            `json:"mergeCommit"`
	Head        string            `json:"headCommit"`
	Base        string            `json:"baseCommit"`
	Number      uint64            `json:"changeNumber"`
	Revision    string            `json:"revisionDigest"`
	Input       string            `json:"inputDigest"`
	Binding     string            `json:"bindingDigest"`
	PushID      string            `json:"pushId"`
	MergeID     string            `json:"mergeId"`
}

// A build is a signed, isolated compilation result. No registry write has
// been authorized or confirmed. It must never enter the artifact ledger.
type BuildEvidence struct {
	SourceDigest   string `json:"sourceDigest"`
	BinaryDigest   string `json:"binaryDigest"`
	ManifestDigest string `json:"manifestDigest"`
	Toolchain      string `json:"toolchain"`
}

func (b BuildEvidence) Valid() bool {
	return devops.ValidateDigest("source", b.SourceDigest) == nil && devops.ValidateDigest("binary", b.BinaryDigest) == nil &&
		devops.ValidateDigest("manifest", b.ManifestDigest) == nil && b.Toolchain == devops.Go126OfflineToolchainImageDigest
}

type Delivery struct {
	Handoff    Handoff          `json:"handoff,omitzero"`
	Candidate  Candidate        `json:"candidate"`
	Phase      DeliveryPhase    `json:"phase"`
	Version    uint64           `json:"version"`
	Attempt    uint64           `json:"attempt"`
	ObservedAt time.Time        `json:"observedAt"`
	LeaseUntil time.Time        `json:"leaseUntil"`
	Artifact   *ArtifactVersion `json:"artifact,omitempty"`
	Build      *BuildEvidence   `json:"build,omitempty"`
}

type Transition struct {
	HostingIntent string            `json:"hostingIntent,omitempty"`
	Handoff       Handoff           `json:"handoff,omitzero"`
	RunID         devops.ResourceID `json:"runId"`
	Commit        string            `json:"mergeCommit"`
	Inventory     *GoInventory      `json:"inventory,omitempty"`
	Expected      uint64            `json:"expectedVersion"`
	Phase         DeliveryPhase     `json:"phase"`
	Artifact      *ArtifactVersion  `json:"artifact,omitempty"`
	BuildScope    string            `json:"buildScope,omitempty"`
	Task          string            `json:"buildTask,omitempty"`
	Build         *BuildEvidence    `json:"build,omitempty"`
}

// HostingSignature is a request to the registered signer, not to PaaS.
// The gateway cannot supply a deployment URL, bearer token or arbitrary
// bytes to sign. Both entry and completion descend from a signed publication.
type HostingSignature struct {
	Challenge   RouteChallenge    `json:"challenge"`
	Proof       RouteAttestation  `json:"proof"`
	PoolVersion uint64            `json:"poolVersion"`
	Candidate   Candidate         `json:"candidate"`
	Publication SignedTransition  `json:"publication"`
	Deployment  *SignedTransition `json:"deployment,omitempty"`
	Started     *SignedTransition `json:"started,omitempty"`
	Statement   Transition        `json:"statement"`
}

func (q HostingSignature) Valid(r DeliveryRoute, now time.Time) bool {
	c, e := q.Candidate, r.Assignment.Enrollment
	v, x := q.Publication.Change, q.Statement
	if q.PoolVersion == 0 || !r.Assignment.Command.Deploy || q.Proof.Verify(r, q.Challenge, now) != nil ||
		q.Publication.Verify(e) != nil || v.Phase != Published || v.Expected == 0 || v.Expected >= devops.MaximumContractInteger-4 ||
		v.RunID != c.RunID || v.Commit != c.Commit || v.Artifact == nil || v.Artifact.InputDigest != c.Input || v.Artifact.RunID != c.RunID ||
		v.Artifact.Destination != e.Destination || v.Artifact.MergeCommit != c.Commit || v.Artifact.BindingDigest != r.BindingDigest || c.Binding != r.BindingDigest ||
		c.Revision != e.Destination.RevisionDigest || v.Inventory == nil || v.Inventory.Validate() != nil || devops.ValidateDigest("task", v.Task) != nil ||
		v.Build != nil || v.BuildScope != "" || v.Handoff != (Handoff{}) || v.HostingIntent != "" || devops.ValidateDigest("manifest", v.Artifact.ManifestDigest) != nil ||
		x.Handoff == (Handoff{}) || devops.ValidateDigest("intent", x.HostingIntent) != nil {
		return false
	}
	if id, err := v.Artifact.CommandID(); err != nil || id != v.Artifact.ID {
		return false
	}
	d := Delivery{Phase: Published, Version: v.Expected + 1, Candidate: c, Artifact: v.Artifact}
	if q.Deployment != nil {
		prior := q.Deployment.Change
		if q.Deployment.Verify(e) != nil || prior.RunID != c.RunID || prior.Commit != c.Commit || prior.Expected != d.Version+1 ||
			(prior.Phase != Deployed && prior.Phase != DeployFailed) || prior.Handoff.Generation != prior.Handoff.SourceGeneration+1 ||
			prior.Handoff.Revision == "" || prior.Handoff.Observed <= prior.Handoff.Expected || prior.Handoff.Operation == "" ||
			devops.ValidateDigest("prior", prior.HostingIntent) != nil {
			return false
		}
		d.Version, d.Phase, d.Handoff = prior.Expected+1, prior.Phase, prior.Handoff
	}
	if q.Started != nil {
		if q.Started.Verify(e) != nil || q.Started.Change.HostingIntent != x.HostingIntent {
			return false
		}
		var err error
		d, err = d.Advance(e, q.Started.Change, now)
		if err != nil || d.Phase != Deploying && d.Phase != RollingBack {
			return false
		}
	}
	_, err := d.Advance(e, x, now)
	return err == nil
}

type SignedTransition struct {
	Change    Transition `json:"change"`
	Signature string     `json:"signature"`
}

func (c Transition) SigningBytes(enrollment Enrollment) []byte {
	b, _ := json.Marshal(struct {
		Purpose    string
		Enrollment Enrollment
		Change     Transition
	}{"matrix.devops.mainline.v1", enrollment, c})
	return b
}

func (s SignedTransition) Verify(e Enrollment) error {
	key, err := hex.DecodeString(e.PublicKey)
	signature, decodeErr := hex.DecodeString(s.Signature)
	if err != nil || decodeErr != nil || e.Validate() != nil || len(signature) != ed25519.SignatureSize ||
		!ed25519.Verify(key, s.Change.SigningBytes(e), signature) {
		return ErrPublicationDenied
	}
	return nil
}

func (d Delivery) Claimable(now time.Time) bool {
	if d.Attempt >= 3 {
		return false
	}
	switch d.Phase {
	case Pending, BuildFailed, PublishFailed:
		return true
	case Publishing, Building:
		return !d.LeaseUntil.IsZero() && !now.Before(d.LeaseUntil)
	default:
		return false
	}
}

func (d Delivery) Advance(e Enrollment, change Transition, now time.Time) (Delivery, error) {
	c := d.Candidate
	if e.Validate() != nil || c.Revision != e.Destination.RevisionDigest || now.IsZero() || now.Before(d.ObservedAt) ||
		change.RunID != c.RunID || change.Commit != c.Commit || change.Expected != d.Version ||
		change.HostingIntent != "" && (change.Handoff == (Handoff{}) || devops.ValidateDigest("hostingIntent", change.HostingIntent) != nil) ||
		(change.Artifact != nil) != (change.Phase == Published) ||
		change.BuildScope != "" && (change.Phase != Built || devops.ValidateDigest("scope", change.BuildScope) != nil) ||
		(change.Build != nil) != (change.Phase == Built) || change.Build != nil && (change.Task == "" || !change.Build.Valid()) ||
		change.Task != "" && (devops.ValidateDigest("buildTask", change.Task) != nil || change.Handoff != (Handoff{}) ||
			(change.Phase != Building && change.Phase != Built && change.Phase != BuildFailed && change.Phase != Superseded && change.Phase != Publishing && change.Phase != Published)) ||
		change.Inventory != nil && (change.Phase != Published || change.Inventory.Validate() != nil) {
		return Delivery{}, ErrPublicationDenied
	}
	next := d
	next.ObservedAt = now.UTC()
	next.Version++
	next.Phase = change.Phase
	if change.Handoff != (Handoff{}) {
		if d.Artifact == nil || e.Target == (DeliveryTarget{}) || !d.acceptHandoff(e, change) {
			return Delivery{}, ErrPublicationDenied
		}
		next.Handoff = change.Handoff
		return next, nil
	}
	if change.Phase == Building {
		if !d.Claimable(now) {
			return Delivery{}, ErrPublicationDenied
		}
		next.Attempt++
		next.LeaseUntil = now.UTC().Add(time.Duration(devops.FixedRunTimeoutSeconds+30) * time.Second)
		return next, nil
	}
	// A service publication is fenced by the committed intent, never by
	// an expired human lease. A timeout leaves only that intent recoverable.
	if d.Phase == Built {
		if change.Phase != Publishing || change.Task == "" || d.Build == nil || !d.Build.Valid() || !d.LeaseUntil.IsZero() {
			return Delivery{}, ErrPublicationDenied
		}
		next.Build = nil
		return next, nil
	}
	serviceIntent := d.Phase == Publishing && d.LeaseUntil.IsZero()
	if serviceIntent && (change.Phase != Published || change.Task == "" || change.Inventory == nil) ||
		!serviceIntent && change.Task != "" && (change.Phase == Publishing || change.Phase == Published) {
		return Delivery{}, ErrPublicationDenied
	}
	if !serviceIntent && !now.Before(d.LeaseUntil) {
		return Delivery{}, ErrPublicationDenied
	}
	switch change.Phase {
	case Built:
		if d.Phase != Building {
			return Delivery{}, ErrPublicationDenied
		}
		if c.TrialDigest != "" && change.Build.SourceDigest != c.TrialDigest {
			return Delivery{}, ErrPublicationDenied
		}
		b := *change.Build
		next.Build = &b
	case Publishing, BuildFailed, Superseded:
		if d.Phase != Building {
			return Delivery{}, ErrPublicationDenied
		}
	case PublishFailed:
		if d.Phase != Publishing {
			return Delivery{}, ErrPublicationDenied
		}
	case Published:
		v := *change.Artifact
		if c.TrialDigest != "" && v.SourceDigest != c.TrialDigest {
			return Delivery{}, ErrPublicationDenied
		}
		expected, err := v.CommandID()
		if d.Phase != Publishing || err != nil || expected != v.ID || v.Destination != e.Destination || v.RunID != c.RunID ||
			v.InputDigest != c.Input || v.BindingDigest != c.Binding || v.MergeCommit != c.Commit || devops.ValidateDigest("manifest", v.ManifestDigest) != nil {
			return Delivery{}, ErrPublicationDenied
		}
		next.Artifact = &v
	default:
		return Delivery{}, ErrPublicationDenied
	}
	if next.Phase != Publishing {
		next.LeaseUntil = time.Time{}
	}
	return next, nil
}

func (d Delivery) acceptHandoff(e Enrollment, t Transition) bool {
	h := t.Handoff
	empty := h.Operation == "" && h.Observed == 0 && h.Revision == ""
	if h.SourceGeneration < e.Target.Generation || h.Expected < e.Target.Version || h.Expected >= devops.MaximumContractInteger ||
		h.SourceGeneration >= devops.MaximumContractInteger || h.Generation > devops.MaximumContractInteger ||
		devops.ValidateID("previousRevisionId", string(h.Previous)) != nil {
		return false
	}
	switch t.Phase {
	case Deploying:
		return d.Phase == Published && empty && h.Generation == h.SourceGeneration+1
	case RollingBack:
		return (d.Phase == Deployed || d.Phase == DeployFailed) && empty && h.SourceGeneration == d.Handoff.SourceGeneration && h.Previous == d.Handoff.Previous && h.Generation == d.Handoff.Generation+1 && h.Expected == d.Handoff.Observed
	case Deployed, DeployFailed, RolledBack, RollbackFailed:
		if (d.Phase != Deploying && d.Phase != RollingBack) || (d.Phase == Deploying) != (t.Phase == Deployed || t.Phase == DeployFailed) || h.Observed <= h.Expected ||
			h.Observed > devops.MaximumContractInteger || devops.ValidateID("operation", string(h.Operation)) != nil || devops.ValidateID("revision", string(h.Revision)) != nil {
			return false
		}
		if (d.Phase == RollingBack) != (h.Revision == h.Previous) {
			return false
		}
		h.Operation = ""
		h.Revision = ""
		h.Observed = 0
		return h == d.Handoff
	}
	return false
}
