package exchange

import (
	"errors"
	"regexp"
	"strings"
	"time"

	auditv1 "github.com/xiak/matrix/api/audit/v1"
)

const (
	Destination         = "timeline.v1"
	DefaultSubscription = "default"
	Postgres            = "postgres"
	JetStream           = "jetstream"
	DefaultRate         = 20
	MaxSubscriptions    = 16
	MaxAttempts         = 3
	ReplayBatch         = 25
)

var (
	ErrLimited  = errors.New("exchange budget exhausted")
	namePattern = regexp.MustCompile("^[a-z][a-z0-9-]{0,31}$")
)

func Name(r auditv1.ExchangeRequest) string {
	if r.Subscription == "" {
		return DefaultSubscription
	}
	return r.Subscription
}

type Principal struct {
	Installation, Tenant, User, Decision string
}
type Grant struct{ Operate, Approve, Replay bool }
type Subscription struct {
	Transport                string
	Rate                     int
	Alias                    string
	State                    string
	Revision                 uint64
	Owner, Reviewer          string
	EventType, SubjectPrefix string
	Position                 uint64
}

func Validate(r auditv1.ExchangeRequest) error {
	if !namePattern.MatchString(Name(r)) || r.Producer != auditv1.SourceDevOps && r.Producer != auditv1.SourcePaaS {
		return ErrInvalid
	}
	switch r.Command {
	case "status":
		if r.RequestID != "" || r.Revision != 0 {
			return ErrInvalid
		}
	case "register", "verify", "preview", "approve", "activate", "collect", "send", "reconcile", "pause", "resume", "revoke", "requestRedrive", "approveRedrive", "redrive", "startReplay", "advanceReplay", "cancelReplay":
		if auditv1.ValidateID("requestId", r.RequestID) != nil || r.Revision > 9007199254740991 || (r.Revision == 0) != (r.Command == "register") {
			return ErrInvalid
		}
	default:
		return ErrInvalid
	}
	if r.Command == "startReplay" {
		if r.ReplayLimit < 1 || r.ReplayLimit > 1000 {
			return ErrInvalid
		}
	} else if r.ReplayLimit != 0 {
		return ErrInvalid
	}
	if r.Command == "advanceReplay" || r.Command == "cancelReplay" {
		if !segment.MatchString(r.ReplayID) {
			return ErrInvalid
		}
	} else if r.ReplayID != "" && (r.Command != "status" || !segment.MatchString(r.ReplayID)) {
		return ErrInvalid
	}
	if r.Command == "preview" {
		if r.RatePerSecond < 0 || r.RatePerSecond > 100 || (r.Transport != "" && r.Transport != Postgres && r.Transport != JetStream) {
			return ErrInvalid
		}
		if Producer(r.EventType) != r.Producer || r.Destination != Destination || (r.SubjectPrefix != "" && !segment.MatchString(r.SubjectPrefix)) {
			return ErrInvalid
		}
	} else if r.RatePerSecond != 0 || r.Transport != "" || r.EventType != "" || r.SubjectPrefix != "" || r.Destination != "" {
		return ErrInvalid
	}
	if r.Command == "send" || r.Command == "reconcile" || r.Command == "requestRedrive" || r.Command == "approveRedrive" || r.Command == "redrive" {
		if !segment.MatchString(r.DeliveryID) {
			return ErrInvalid
		}
	} else if r.DeliveryID != "" && (r.Command != "status" || !segment.MatchString(r.DeliveryID)) {
		return ErrInvalid
	}
	return nil
}

func (g Grant) Allows(cmd string) bool {
	switch cmd {
	case "approve", "approveRedrive":
		return g.Approve
	case "startReplay", "advanceReplay", "cancelReplay":
		return g.Replay
	case "status":
		return g.Approve || g.Operate || g.Replay
	default:
		return g.Operate
	}
}

// Apply cannot change the target or move a published boundary. Publication
// starts after the verified prefix; pausing never drops the pending range.
func (s Subscription) Apply(user string, cmd auditv1.ExchangeRequest, head uint64) (Subscription, error) {
	if cmd.Revision != s.Revision {
		return s, ErrConflict
	}
	switch cmd.Command {
	case "register":
		if s.State != "UNREGISTERED" {
			return s, ErrConflict
		}
		s.State = "REGISTERED"
	case "verify":
		if s.State != "REGISTERED" {
			return s, ErrConflict
		}
		s.State = "VERIFIED"
	case "preview":
		if s.State != "VERIFIED" && s.State != "PREVIEWED" {
			return s, ErrConflict
		}
		s.EventType, s.SubjectPrefix, s.Owner = cmd.EventType, cmd.SubjectPrefix, user
		s.Rate, s.Transport = cmd.RatePerSecond, cmd.Transport
		if s.Rate == 0 {
			s.Rate = DefaultRate
		}
		if s.Transport == "" {
			s.Transport = Postgres
		}
		s.State = "PREVIEWED"
	case "approve":
		if s.Owner == user {
			return s, ErrForbidden
		}
		if s.State != "PREVIEWED" {
			return s, ErrConflict
		}
		s.Reviewer, s.State = user, "APPROVED"
	case "activate":
		if s.State != "APPROVED" {
			return s, ErrConflict
		}
		s.Position, s.State = head, "ACTIVE"
	case "pause":
		if s.State != "ACTIVE" {
			return s, ErrConflict
		}
		s.State = "PAUSED"
	case "resume":
		if s.State != "PAUSED" {
			return s, ErrConflict
		}
		s.State = "ACTIVE"
	case "revoke":
		if s.State == "REVOKED" || s.State == "UNREGISTERED" {
			return s, ErrConflict
		}
		s.State = "REVOKED"
	case "collect", "send", "requestRedrive", "approveRedrive", "redrive", "startReplay", "advanceReplay":
		if s.State != "ACTIVE" {
			return s, ErrConflict
		}
		return s, nil
	case "reconcile", "cancelReplay":
		if s.State != "ACTIVE" && s.State != "PAUSED" && s.State != "REVOKED" {
			return s, ErrConflict
		}
		return s, nil
	default:
		return s, ErrInvalid
	}
	s.Revision++
	return s, nil
}

func (s Subscription) Matches(e auditv1.ExchangeEvent) bool {
	_, id, ok := strings.Cut(e.Subject, "/")
	return ok && s.State == "ACTIVE" && e.Source == "urn:matrix:source:"+s.Alias && e.Type == s.EventType && strings.HasPrefix(id, s.SubjectPrefix)
}

// MissingReceipt is used only after a fenced lookup proves there is no
// committed effect. A transport failure on its own is never negative evidence.
func MissingReceipt(attempts int, jitter time.Duration) (state, failure string, wait time.Duration) {
	if attempts >= MaxAttempts {
		return "DEAD", "RETRY_EXHAUSTED", 0
	}
	wait = 200 * time.Millisecond << max(0, attempts-1)
	return "PENDING", "RECEIPT_MISSING", wait + min(100*time.Millisecond, max(0, jitter))
}

// A redrive authorizes one new attempt against the same immutable effect.
func Redrive(command, actor, requester, reviewer, state string, missing bool) error {
	if state != "DEAD" || !missing {
		return ErrConflict
	}
	switch command {
	case "requestRedrive":
		if requester != "" {
			return ErrConflict
		}
	case "approveRedrive":
		if actor == requester {
			return ErrForbidden
		}
		if requester == "" || reviewer != "" {
			return ErrConflict
		}
	case "redrive":
		if actor != requester {
			return ErrForbidden
		}
		if reviewer == "" || reviewer == requester {
			return ErrConflict
		}
	default:
		return ErrInvalid
	}
	return nil
}
