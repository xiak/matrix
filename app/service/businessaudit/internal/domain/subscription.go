package domain

import (
	"encoding/json"
	"time"
)

// Subscription is the operator's authority, restored separately from the
// evidence database. A workspace has one retention cohort in the pilot.
type Subscription struct {
	Space         string    `json:"space"`
	Account       string    `json:"account"`
	Index         string    `json:"index"`
	Generation    int64     `json:"generation"`
	State         string    `json:"state"`
	Frozen        bool      `json:"frozen"`
	RetainUntil   time.Time `json:"retainUntil"`
	Terms         Plan      `json:"terms"`
	LastRequest   string    `json:"lastRequest"`
	LastAction    string    `json:"lastAction"`
	LastReference string    `json:"lastReference"`
}

type Change struct {
	Space     string `json:"space"`
	Expected  int64  `json:"expectedGeneration"`
	Reference string `json:"reference"`
	Action    string `json:"action"`
	Terms     *Plan  `json:"terms,omitempty"`
}

func (s Subscription) Valid() bool {
	if !ValidID(s.Space) || !ValidID(s.Account) || s.Generation < 1 || !s.Terms.Valid() {
		return false
	}
	switch s.State {
	case "active", "paused":
		return s.RetainUntil.IsZero()
	case "closed":
		return !s.RetainUntil.IsZero()
	case "purging", "purged":
		return !s.Frozen && !s.RetainUntil.IsZero()
	}
	return false
}

// A request can be replayed after a lost response, even for irreversible
// actions. Changing any field at the same generation is a conflict.
func (s Subscription) Change(c Change, now time.Time) (Subscription, error) {
	if !s.Valid() || c.Space != s.Space || !ValidID(c.Reference) || now.IsZero() {
		return s, Denied
	}
	raw, _ := json.Marshal(c)
	digest := sum(raw)
	if digest == s.LastRequest {
		return s, nil
	}
	if c.Expected != s.Generation || c.Reference == s.LastReference {
		return s, Conflict
	}
	if s.State == "purged" || s.State == "purging" || (c.Action == "resize") != (c.Terms != nil) {
		return s, Denied
	}
	switch c.Action {
	case "pause":
		if s.State != "active" {
			return s, Denied
		}
		s.State = "paused"
	case "resume":
		if s.State != "paused" {
			return s, Denied
		}
		s.State = "active"
	case "freeze", "unfreeze":
		if s.Frozen == (c.Action == "freeze") {
			return s, Conflict
		}
		s.Frozen = !s.Frozen
	case "close":
		if s.State == "closed" {
			return s, Denied
		}
		s.State = "closed"
		s.RetainUntil = now.UTC().AddDate(0, 0, s.Terms.RetentionDays)
	case "purge":
		if s.State != "closed" || s.Frozen || now.Before(s.RetainUntil) {
			return s, Denied
		}
		s.State = "purging"
	case "resize":
		if s.State != "active" || !c.Terms.Valid() || c.Terms.Revision == s.Terms.Revision || c.Terms.RetentionDays < s.Terms.RetentionDays {
			return s, Denied
		}
		s.Terms = *c.Terms
	default:
		return s, Invalid
	}
	s.Generation++
	s.LastRequest = digest
	s.LastAction = c.Action
	s.LastReference = c.Reference
	return s, nil
}
