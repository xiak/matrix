// Package site owns the authority and continuity of an externally observed
// file prefix. A sighting never establishes a MATRIX business outcome.
package site

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"time"

	auditv1 "github.com/xiak/matrix/api/audit/v1"
)

var (
	ErrInvalid   = errors.New("invalid site operation")
	ErrForbidden = errors.New("site access denied")
	ErrConflict  = errors.New("site state changed")
	ErrGap       = errors.New("unverified file prefix")
	name         = regexp.MustCompile("^[a-z][a-z0-9-]{0,31}$")
	id           = regexp.MustCompile("^[0-9a-f]{32}$")
	digest       = regexp.MustCompile("^[0-9a-f]{64}$")
)

const BatchSize = 64
const Capacity = 512

type Principal struct{ Installation, Tenant, User, Decision string }
type Grant struct{ Operate, Approve bool }
type Registration struct {
	State, Owner, Reviewer string
	Revision, Epoch        int64
}

func Check(r auditv1.SiteRequest) error {
	if !name.MatchString(r.Name) {
		return ErrInvalid
	}
	switch r.Command {
	case "verify", "status":
		if r.RequestID != "" || r.Revision != 0 {
			return ErrInvalid
		}
	case "request", "approve", "revoke":
		if auditv1.ValidateID("requestId", r.RequestID) != nil || r.Revision < 1 || r.Revision > 9007199254740991 {
			return ErrInvalid
		}
	default:
		return ErrInvalid
	}
	return nil
}

func (s Registration) Apply(actor string, g Grant, r auditv1.SiteRequest, available int64) (Registration, error) {
	if r.Command == "status" || r.Command == "verify" {
		return s, nil
	}
	if r.Command == "approve" && (!g.Approve || actor == s.Owner) || r.Command != "approve" && !g.Operate {
		return s, ErrForbidden
	}
	if r.Revision != s.Revision {
		return s, ErrConflict
	}
	switch r.Command {
	case "request":
		if (s.State != "REGISTERED" && s.State != "REVOKED") || available <= s.Epoch {
			return s, ErrConflict
		}
		s.State, s.Owner, s.Reviewer, s.Epoch = "REQUESTED", actor, "", available
	case "approve":
		if s.State != "REQUESTED" || s.Epoch != available {
			return s, ErrConflict
		}
		s.State, s.Reviewer = "ACTIVE", actor
	case "revoke":
		if s.State != "ACTIVE" && s.State != "REQUESTED" {
			return s, ErrConflict
		}
		s.State = "REVOKED"
	default:
		return s, ErrInvalid
	}
	s.Revision++
	return s, nil
}

func Hash(b []byte) string {
	d := sha256.Sum256(b)
	return hex.EncodeToString(d[:])
}

func ValidID(s string) bool { return id.MatchString(s) }

// Observation is the exact field allowlist, never a generic log body.
type Observation struct {
	File                 string
	Start, End           int64
	RawDigest, RequestID string
	At                   time.Time
	Method               string
	Status               int
}
type Checkpoint struct {
	Sequence      int64
	Receipt, File string
	Offset        int64
}

func (c Checkpoint) Append(source string, o Observation) (Checkpoint, error) {
	if !ValidID(source) || !ValidID(o.File) || !ValidID(o.RequestID) || !digest.MatchString(o.RawDigest) ||
		o.Start < 0 || o.End <= o.Start || o.End-o.Start > 4096 || o.At.IsZero() || o.Status < 100 || o.Status > 599 ||
		c.Sequence < 0 || c.Sequence >= 9007199254740991 {
		return c, ErrInvalid
	}
	switch o.Method {
	case "GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS":
	default:
		return c, ErrInvalid
	}
	if (c.File == o.File && o.Start != c.Offset) || (c.File != o.File && o.Start != 0) {
		return c, ErrGap
	}
	o.At = o.At.UTC()
	b, err := json.Marshal([]any{"linux.access.v1", source, c.Sequence + 1, c.Receipt, o})
	if err != nil {
		return c, ErrInvalid
	}
	return Checkpoint{Sequence: c.Sequence + 1, Receipt: Hash(b), File: o.File, Offset: o.End}, nil
}

// A probe carries no records. Every nonempty batch must quote the current
// authorization revision and the precise prefix returned by a fresh probe.
type Transfer struct {
	Source   string
	Sent     time.Time
	Revision int64
	After    Checkpoint
	Coverage string
	Items    []Observation
}
type Receipt struct {
	Revision int64
	Head     Checkpoint
}

func (r Transfer) Validate(now time.Time) error {
	if !ValidID(r.Source) || len(r.Items) > BatchSize || r.Sent.Before(now.Add(-30*time.Second)) || r.Sent.After(now.Add(30*time.Second)) {
		return ErrInvalid
	}
	if r.Revision == 0 {
		if len(r.Items) > 0 || r.After != (Checkpoint{}) || r.Coverage != "" {
			return ErrInvalid
		}
		return nil
	}
	if r.Revision < 0 {
		return ErrInvalid
	}
	switch r.Coverage {
	case "OBSERVING", "CATCHING_UP", "GAP", "UNAVAILABLE", "PARTIAL":
	default:
		return ErrInvalid
	}
	return nil
}
