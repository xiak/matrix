package exchange

import (
	auditv1 "github.com/xiak/matrix/api/audit/v1"
	"strings"
)

const Destination = "timeline.v1"

type Principal struct {
	Installation, Tenant, User, Decision string
}
type Grant struct{ Operate, Approve bool }
type Subscription struct {
	Alias                    string
	State                    string
	Revision                 uint64
	Owner, Reviewer          string
	EventType, SubjectPrefix string
	Position                 uint64
}

func Validate(r auditv1.ExchangeRequest) error {
	if r.Producer != auditv1.SourceDevOps && r.Producer != auditv1.SourcePaaS {
		return ErrInvalid
	}
	switch r.Command {
	case "status":
		if r.RequestID != "" || r.Revision != 0 {
			return ErrInvalid
		}
	case "register", "verify", "preview", "approve", "activate", "collect", "send", "reconcile", "pause", "resume", "revoke":
		if auditv1.ValidateID("requestId", r.RequestID) != nil || r.Revision > 9007199254740991 || (r.Revision == 0) != (r.Command == "register") {
			return ErrInvalid
		}
	default:
		return ErrInvalid
	}
	if r.Command == "preview" {
		if Producer(r.EventType) != r.Producer || r.Destination != Destination || (r.SubjectPrefix != "" && !segment.MatchString(r.SubjectPrefix)) {
			return ErrInvalid
		}
	} else if r.EventType != "" || r.SubjectPrefix != "" || r.Destination != "" {
		return ErrInvalid
	}
	if r.Command == "send" || r.Command == "reconcile" {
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
	case "approve":
		return g.Approve
	case "status":
		return g.Approve || g.Operate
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
	case "collect", "send":
		if s.State != "ACTIVE" {
			return s, ErrConflict
		}
		return s, nil
	case "reconcile":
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
