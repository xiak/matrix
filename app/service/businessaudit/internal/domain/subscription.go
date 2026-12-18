package domain

import (
	"encoding/json"
	"time"
)

// Subscription is the operator's authority, restored separately from the
// evidence database. A workspace has one retention cohort in the pilot.
type Subscription struct {
	Identity      string    `json:"identity,omitempty"`
	Association   string    `json:"association,omitempty"`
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
	if (s.Identity == "") != (s.Association == "") || !ValidID(s.Space) || !ValidID(s.Account) || s.Generation < 1 || !s.Terms.Valid() {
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
	if s.Terms.Segmented || (c.Terms != nil && c.Terms.Segmented) || !s.Valid() || c.Space != s.Space || !ValidID(c.Reference) || now.IsZero() {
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
		if s.State != "active" || !c.Terms.Valid() || c.Terms.Tier != s.Terms.Tier || c.Terms.Revision == s.Terms.Revision || c.Terms.RetentionDays < s.Terms.RetentionDays {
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

// Mapping refers to approved provider revisions, never to a display name
// or a token. The prior and target principals are checked online.
type Mapping struct {
	Space     string `json:"space"`
	Expected  int64  `json:"expectedGeneration"`
	Reference string `json:"reference"`
	Prior     string `json:"prior"`
	Target    string `json:"target"`
}

func (m Mapping) Digest() string { b, _ := json.Marshal(m); return sum(b) }

func (s Subscription) Relink(m Mapping, previous, next Principal) (Subscription, error) {
	if !s.Valid() || s.State != "active" || m.Space != s.Space || !ValidID(m.Reference) ||
		m.Prior == m.Target || !ValidID(m.Prior) || !ValidID(m.Target) ||
		previous.Enterprise != s.Space || next.Enterprise != s.Space || !ValidID(previous.Subject) || !ValidID(next.Subject) ||
		previous.Issuer == "" || next.Issuer == "" || previous.Binding == next.Binding {
		return s, Denied
	}
	if s.LastRequest == m.Digest() {
		return s, nil
	}
	if s.Identity != m.Prior || m.Expected != s.Generation || m.Reference == s.LastReference {
		return s, Conflict
	}
	s.Generation++
	s.Identity = m.Target
	s.Association = m.Digest()
	s.LastRequest = s.Association
	s.LastReference = m.Reference
	s.LastAction = "bind"
	return s, nil
}

func (s Subscription) AllowsExport(p Principal, count int) bool {
	return s.State == "active" && count > 0 && count <= s.Terms.MaxExport && (s.Association == "" || (s.Association == p.Binding && s.Space == p.Enterprise))
}
