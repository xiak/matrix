package domain

import (
	"encoding/json"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
)

// A duty follows the work in one lane. It never confers a release permission.
type DutyKey struct {
	Scope   devops.ResourceScope `json:"scope"`
	Project devops.ResourceID    `json:"projectId"`
	Release string               `json:"release"`
	Channel string               `json:"channel"`
}

func (k DutyKey) Valid() bool {
	return devops.ValidateID("tenantId", string(k.Scope.TenantID)) == nil &&
		devops.ValidateID("projectId", string(k.Project)) == nil && ValidRequirementRelease(k.Release) && (k.Channel == "NORMAL" || k.Channel == "HOTFIX")
}

type DutyMember struct {
	PlannedRequirement
	Title string `json:"title"`
	State string `json:"state"`
}

type DutyBasis struct {
	Coverage string       `json:"coverage"`
	Members  []DutyMember `json:"members"`
	Digest   string       `json:"basisDigest,omitempty"`
}

// Only membership and immutable requirement revisions identify the work.
// A new repository observation must not silently change the assignee.
func (k DutyKey) Basis(heads []RequirementSummary, limit int) (DutyBasis, error) {
	b := DutyBasis{Coverage: "EMPTY", Members: []DutyMember{}}
	if !k.Valid() || limit < 1 || limit > MaximumPlannedRequirements {
		return DutyBasis{}, ErrPublicationDenied
	}
	if len(heads) > limit {
		b.Coverage = "LIMIT"
		return b, nil
	}
	if len(heads) == 0 {
		return b, nil
	}
	ids := make([]PlannedRequirement, 0, len(heads))
	for i, r := range heads {
		if r.Release != k.Release || !ValidRequirementID(r.ID) || r.Version == 0 || r.Version > devops.MaximumContractInteger || i > 0 && r.ID <= heads[i-1].ID || !validProjectText(r.Title, 120, false) {
			return DutyBasis{}, ErrPublicationDenied
		}
		id := PlannedRequirement{ID: r.ID, Version: r.Version}
		ids = append(ids, id)
		b.Members = append(b.Members, DutyMember{id, r.Title, r.State})
	}
	raw, _ := json.Marshal(struct {
		Schema       string
		Key          DutyKey
		Requirements []PlannedRequirement
	}{"integration-duty/v1", k, ids})
	b.Coverage, b.Digest = "CURRENT", ContentDigest(raw)
	return b, nil
}

type DutyCommand struct {
	Release   string    `json:"release"`
	Channel   string    `json:"channel"`
	Action    string    `json:"action"`
	Expected  *uint64   `json:"expectedVersion"`
	Reason    string    `json:"reason"`
	Digest    string    `json:"basisDigest,omitempty"`
	ExpiresAt time.Time `json:"expiresAt,omitzero"`
}

func (c DutyCommand) NeedsBasis() bool {
	return c.Action == "REQUEST" || c.Action == "ASSIGN" || c.Action == "ACCEPT"
}

func (c DutyCommand) Valid() bool {
	if !ValidRequirementRelease(c.Release) || (c.Channel != "NORMAL" && c.Channel != "HOTFIX") || c.Expected == nil || *c.Expected >= devops.MaximumContractInteger || !validProjectText(c.Reason, 240, false) {
		return false
	}
	if c.NeedsBasis() {
		if devops.ValidateDigest("basisDigest", c.Digest) != nil {
			return false
		}
	} else if c.Digest != "" {
		return false
	}
	switch c.Action {
	case "REQUEST":
		return c.ExpiresAt.Year() >= 2000 && c.ExpiresAt.Year() <= 9999 && c.ExpiresAt.Location() == time.UTC && c.ExpiresAt.Nanosecond() == 0
	case "ASSIGN", "ACCEPT", "WITHDRAW", "CANCEL", "END":
		return c.ExpiresAt.IsZero() && *c.Expected > 0
	}
	return false
}

type DutyTerm struct {
	User       string    `json:"user"`
	Requested  uint64    `json:"requestVersion"`
	Digest     string    `json:"basisDigest"`
	ExpiresAt  time.Time `json:"expiresAt"`
	AssignedBy string    `json:"assignedBy,omitempty"`
}

type DutyDecision struct {
	DutyKey
	Version    uint64    `json:"version"`
	Actor      string    `json:"actor"`
	Action     string    `json:"action"`
	Reason     string    `json:"reason"`
	RecordedAt time.Time `json:"recordedAt"`
	Active     *DutyTerm `json:"active,omitempty"`
	Pending    *DutyTerm `json:"pending,omitempty"`
}

func (t *DutyTerm) live(now time.Time) *DutyTerm {
	if t == nil || !now.Before(t.ExpiresAt) {
		return nil
	}
	copy := *t
	return &copy
}

// Expiry is evaluated at read/write time, including when the release no
// longer has any requirements. An expired predecessor never resumes.
func (d DutyDecision) Status(now time.Time, basis DutyBasis) (string, string) {
	active, pending := "VACANT", "NONE"
	if a := d.Active; a != nil {
		switch {
		case a.live(now) == nil:
			active = "EXPIRED"
		case a.Digest != basis.Digest:
			active = "CHANGED"
		default:
			active = "ACTIVE"
		}
	}
	if p := d.Pending; p != nil {
		switch {
		case p.live(now) == nil:
			pending = "EXPIRED"
		case p.Digest != basis.Digest:
			pending = "CHANGED"
		case p.AssignedBy != "":
			pending = "ASSIGNED"
		default:
			pending = "REQUESTED"
		}
	}
	return active, pending
}

func (d DutyDecision) Apply(actor devops.SubjectRef, c DutyCommand, basis DutyBasis, now time.Time) (DutyDecision, error) {
	var zero DutyDecision
	if actor.Kind != devops.SubjectUser || devops.ValidateSubjectRef(actor) != nil {
		return zero, ErrPublicationDenied
	}
	if !d.DutyKey.Valid() || !c.Valid() || d.Release != c.Release || d.Channel != c.Channel {
		return zero, ErrInvalidRequirement
	}
	if d.Version != *c.Expected || now.Before(d.RecordedAt) || c.NeedsBasis() && (basis.Coverage != "CURRENT" || basis.Digest != c.Digest) {
		return zero, ErrRequirementConflict
	}
	a, p := d.Active.live(now), d.Pending.live(now)
	switch c.Action {
	case "REQUEST":
		if p != nil || !now.Before(c.ExpiresAt) {
			return zero, ErrRequirementConflict
		}
		p = &DutyTerm{User: actor.ID, Requested: d.Version + 1, Digest: c.Digest, ExpiresAt: c.ExpiresAt}
	case "ASSIGN":
		if p == nil || p.AssignedBy != "" || p.Digest != c.Digest {
			return zero, ErrRequirementConflict
		}
		if actor.ID == p.User {
			return zero, ErrPublicationDenied
		}
		p.AssignedBy = actor.ID
	case "ACCEPT":
		if p == nil || p.AssignedBy == "" || p.AssignedBy == p.User || p.Digest != c.Digest {
			return zero, ErrRequirementConflict
		}
		if actor.ID != p.User {
			return zero, ErrPublicationDenied
		}
		a, p = p, nil
	case "WITHDRAW", "CANCEL":
		if p == nil {
			return zero, ErrRequirementConflict
		}
		if c.Action == "WITHDRAW" && actor.ID != p.User {
			return zero, ErrPublicationDenied
		}
		p = nil
	case "END":
		if a == nil {
			return zero, ErrRequirementConflict
		}
		a = nil
	}
	return DutyDecision{DutyKey: d.DutyKey, Version: d.Version + 1, Actor: actor.ID, Action: c.Action, Reason: c.Reason, RecordedAt: now.UTC(), Active: a, Pending: p}, nil
}
