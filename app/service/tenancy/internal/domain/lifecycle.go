// Package domain owns enterprise and membership decisions inside one provisioned service.
package domain

import (
	"errors"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

var (
	Invalid   = errors.New("invalid command")
	Denied    = errors.New("access denied")
	Conflict  = errors.New("conflicting state")
	idPattern = regexp.MustCompile("^[a-z0-9][a-z0-9._-]{0,63}$")
)

func ValidID(v string) bool { return idPattern.MatchString(v) }
func ValidName(v string) bool {
	return v != "" && len(v) <= 200 && utf8.ValidString(v) && strings.TrimSpace(v) == v && strings.IndexFunc(v, unicode.IsControl) < 0
}

type State string

const (
	Active    State = "active"
	Suspended State = "suspended"
	Retained  State = "retained"
	Purged    State = "purged"
)

type Action string

const (
	Pause  Action = "pause"
	Resume Action = "resume"
	Exit   Action = "exit"
	Purge  Action = "purge"
)

type Enterprise struct {
	ID          string
	Name        string
	State       State
	Version     int64
	RetainUntil time.Time
}

// Transition changes the access generation even on resume. Purge keeps a
// tombstone so a delayed creation request cannot acquire the old identity.
func (e Enterprise) Transition(action Action, expected int64, now time.Time, retention time.Duration) (Enterprise, error) {
	if expected < 1 || expected != e.Version || retention <= 0 {
		return Enterprise{}, Conflict
	}
	switch {
	case action == Pause && e.State == Active:
		e.State = Suspended
	case action == Resume && e.State == Suspended:
		e.State = Active
	case action == Exit && e.State == Suspended:
		e.State = Retained
		e.RetainUntil = now.Add(retention)
	case action == Purge && e.State == Retained && !e.RetainUntil.IsZero() && !now.Before(e.RetainUntil):
		e.State = Purged
		e.Name = ""
	default:
		return Enterprise{}, Conflict
	}
	e.Version++
	return e, nil
}

type Invitation struct {
	Enterprise, Subject string
	Version             int64
	Expires             time.Time
	Consumed            bool
}
type Member struct {
	Enterprise, Subject string
	Enabled             bool
}
type Session struct {
	Enterprise, Subject, Audience string
	Version                       int64
	Expires                       time.Time
}

func (e Enterprise) CanAccept(i Invitation, now time.Time) bool {
	return e.State == Active && e.ID == i.Enterprise && e.Version == i.Version &&
		!i.Consumed && now.Before(i.Expires) && ValidID(i.Subject)
}

func (e Enterprise) Permits(m Member, s Session, audience string, now time.Time) bool {
	return e.State == Active && e.ID == m.Enterprise && m.Enabled && m.Subject == s.Subject &&
		e.ID == s.Enterprise && e.Version == s.Version && s.Audience == audience && audience != "" && now.Before(s.Expires)
}
