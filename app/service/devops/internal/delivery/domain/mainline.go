package domain

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
)

// Enrollment binds the operator's receipt signer and destination to one
// activated revision. Rotation requires a new revision, never a silent edit.
type Enrollment struct {
	Destination Destination `json:"destination"`
	PublicKey   string      `json:"publicKey"`
}

func (p Enrollment) Validate() error {
	key, err := hex.DecodeString(p.PublicKey)
	if err != nil || len(key) != ed25519.PublicKeySize || hex.EncodeToString(key) != p.PublicKey || p.Destination.Validate() != nil {
		return ErrPublicationDenied
	}
	return nil
}

type DeliveryPhase string

const (
	Pending       DeliveryPhase = "PENDING"
	Building      DeliveryPhase = "BUILDING"
	Publishing    DeliveryPhase = "PUBLISHING"
	Published     DeliveryPhase = "PUBLISHED"
	BuildFailed   DeliveryPhase = "BUILD_FAILED"
	PublishFailed DeliveryPhase = "PUBLISH_FAILED"
	Superseded    DeliveryPhase = "SUPERSEDED"
)

// A candidate is eligible only when the two independent source events match
// the same successful run and the activated binding. No branch name or tag
// is used to resolve build input later.
type Candidate struct {
	RunID    devops.ResourceID `json:"runId"`
	Commit   string            `json:"mergeCommit"`
	Head     string            `json:"headCommit"`
	Base     string            `json:"baseCommit"`
	Number   uint64            `json:"changeNumber"`
	Revision string            `json:"revisionDigest"`
	Input    string            `json:"inputDigest"`
	Binding  string            `json:"bindingDigest"`
	PushID   string            `json:"pushId"`
	MergeID  string            `json:"mergeId"`
}

type Delivery struct {
	Candidate  Candidate        `json:"candidate"`
	Phase      DeliveryPhase    `json:"phase"`
	Version    uint64           `json:"version"`
	Attempt    uint64           `json:"attempt"`
	ObservedAt time.Time        `json:"observedAt"`
	LeaseUntil time.Time        `json:"leaseUntil"`
	Artifact   *ArtifactVersion `json:"artifact,omitempty"`
}

type Transition struct {
	RunID    devops.ResourceID `json:"runId"`
	Commit   string            `json:"mergeCommit"`
	Expected uint64            `json:"expectedVersion"`
	Phase    DeliveryPhase     `json:"phase"`
	Artifact *ArtifactVersion  `json:"artifact,omitempty"`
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
		return !now.Before(d.LeaseUntil)
	default:
		return false
	}
}

func (d Delivery) Advance(e Enrollment, change Transition, now time.Time) (Delivery, error) {
	c := d.Candidate
	if e.Validate() != nil || c.Revision != e.Destination.RevisionDigest || now.IsZero() || now.Before(d.ObservedAt) ||
		change.RunID != c.RunID || change.Commit != c.Commit || change.Expected != d.Version ||
		(change.Artifact != nil) != (change.Phase == Published) {
		return Delivery{}, ErrPublicationDenied
	}
	next := d
	next.ObservedAt = now.UTC()
	next.Version++
	next.Phase = change.Phase
	if change.Phase == Building {
		if !d.Claimable(now) {
			return Delivery{}, ErrPublicationDenied
		}
		next.Attempt++
		next.LeaseUntil = now.UTC().Add(time.Duration(devops.FixedRunTimeoutSeconds+30) * time.Second)
		return next, nil
	}
	if !now.Before(d.LeaseUntil) {
		return Delivery{}, ErrPublicationDenied
	}
	switch change.Phase {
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
