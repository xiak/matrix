package domain

import (
	"encoding/json"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
)

// A schedule is grouped across the complete project, independently of the
// requirement directory's pagination. Counts are not a delivery decision.
type ReleaseSchedule struct {
	Release  string    `json:"release"`
	First    time.Time `json:"firstPlannedAt"`
	Last     time.Time `json:"lastPlannedAt"`
	Total    int       `json:"total"`
	Reviewed int       `json:"reviewed"`
	Accepted int       `json:"accepted"`
}

type ReleaseProgressMember struct {
	RequirementSummary
	Changes  []RequirementChange  `json:"changes"`
	TaskGate *TaskGate            `json:"taskGate,omitempty"`
	Delivery *RequirementDelivery `json:"deliveryCheck,omitempty"`
}

// The last recorded batch decision is deliberately separate from live
// deployment and business acceptance. A RELEASE never proves deployment.
type PlannedBatch struct {
	Version    uint64      `json:"version"`
	RecordedAt time.Time   `json:"recordedAt"`
	State      string      `json:"state"`
	Archived   bool        `json:"archived"`
	Digest     string      `json:"digest"`
	Plan       ReleasePlan `json:"plan"`
	ApprovedBy string      `json:"approvedBy,omitempty"`
	Matches    bool        `json:"matches"`
}

type ReleaseProgress struct {
	Scope            devops.ResourceScope    `json:"scope"`
	Project          devops.ResourceID       `json:"projectId"`
	Release          string                  `json:"release"`
	ObservedAt       time.Time               `json:"observedAt"`
	Status           string                  `json:"status"`
	Members          []ReleaseProgressMember `json:"members"`
	Batch            *PlannedBatch           `json:"batch,omitempty"`
	AcceptanceDigest string                  `json:"acceptanceDigest,omitempty"`
}

// Progress uses the same membership and limits as integration. It never
// promotes an accepted requirement back into the queue for a new release.
func (s IntegrationSet) Progress(checks []*RequirementDelivery, now time.Time) (ReleaseProgress, error) {
	empty := ReleaseProgress{}
	_, limit, err := s.Selection()
	if err != nil {
		return empty, err
	}
	result := ReleaseProgress{Scope: s.Scope, Project: s.Project, Release: s.Release, ObservedAt: now.UTC(), Members: []ReleaseProgressMember{}}
	if limit {
		result.Status = "LIMIT"
		return result, nil
	}
	if len(s.Members) == 0 {
		result.Status = "EMPTY"
		return result, nil
	}
	if len(checks) != len(s.Members) {
		return empty, ErrRequirementConflict
	}
	seen := map[devops.ResourceID]CheckedChange{}
	complete, ready, conflict := true, true, false
	type signoff struct {
		ID              string
		Version         uint64
		Delivery, Tasks string
	}
	var signed []signoff
	for i, r := range s.Members {
		check := checks[i]
		accepted := r.State == "ACCEPTED"
		if (accepted || r.State == "REVIEWED" && len(r.Changes) > 0) != (check != nil) {
			return empty, ErrRequirementConflict
		}
		if check != nil {
			verified, e := r.CheckDelivery(check.Items)
			if e != nil || verified.Revision != check.Revision || verified.Status != check.Status || verified.Digest != check.Digest {
				return empty, ErrRequirementConflict
			}
			for _, row := range check.Items {
				old, ok := seen[row.Pipeline]
				if ok && (old.RequirementChange != row.RequirementChange || old.Receipt != nil && row.Receipt != nil && *old.Receipt != *row.Receipt) {
					conflict = true
				}
				if !ok || row.Receipt != nil {
					seen[row.Pipeline] = row
				}
			}
		}
		if accepted {
			if !r.TaskGate.Allows(r.Version - 1) {
				return empty, ErrRequirementConflict
			}
			a := signoff{ID: r.ID, Version: r.Version, Delivery: check.Digest}
			if r.TaskGate != nil {
				a.Tasks = r.TaskGate.Digest
			}
			signed = append(signed, a)
		} else {
			complete = false
			if check == nil || check.Status != "READY" || !r.TaskGate.Allows(r.Version) {
				ready = false
			}
		}
		result.Members = append(result.Members, ReleaseProgressMember{RequirementSummary: r.RequirementSummary, Changes: r.Changes, TaskGate: r.TaskGate, Delivery: check})
	}
	switch {
	case conflict:
		result.Status = "CONFLICT"
	case complete:
		raw, e := json.Marshal([]any{"release-acceptance/v1", s.Scope.TenantID, s.Project, s.Release, signed})
		if e != nil {
			return empty, e
		}
		result.AcceptanceDigest = ContentDigest(raw)
		result.Status = "ACCEPTED"
	case ready:
		result.Status = "READY"
	default:
		result.Status = "IN_PROGRESS"
	}
	return result, nil
}

// Compare with the exact revisions frozen at START. Only an immediate ACCEPT
// successor can still describe that reviewed scope. This is informational and
// never weakens ReleasePlan.Current or permits another deployment.
func (p *ReleaseProgress) CompareBatch(f ReleaseFlow, at time.Time, archived bool) error {
	if f.Plan == nil || f.Project != p.Project || f.Plan.Release != p.Release || !f.Plan.valid() || f.Version == 0 || at.IsZero() ||
		devops.ValidateDigest("digest", f.Digest) != nil || f.Graph == nil || !f.Graph.PlanRequired || !f.Graph.accepts(f.Members) {
		return ErrRequirementConflict
	}
	switch f.State {
	case "WAITING_APPROVAL", "APPROVED", "RELEASING":
		if !f.FrozenBatchMatches(p.Scope.TenantID) {
			return ErrRequirementConflict
		}
	case "CANCELLED", "BLOCKED", "REJECTED":
	default:
		return ErrRequirementConflict
	}
	p.Batch = &PlannedBatch{Version: f.Version, RecordedAt: at.UTC(), State: f.State, Archived: archived, Digest: f.Digest, Plan: *f.Plan, ApprovedBy: f.ApprovedBy}
	if len(p.Members) != len(f.Plan.Requirements) || p.Status == "CONFLICT" {
		return nil
	}
	var heads []Requirement
	manifests := map[devops.ResourceID]string{}
	for _, m := range f.Members {
		manifests[m.Run] = m.Manifest
	}
	for i, row := range p.Members {
		r := Requirement{Scope: p.Scope, Project: p.Project, RequirementSummary: row.RequirementSummary, Changes: row.Changes, TaskGate: row.TaskGate}
		if row.State == "ACCEPTED" {
			r.Version--
			r.State = "REVIEWED"
		}
		if r.ID != f.Plan.Requirements[i].ID || r.Version != f.Plan.Requirements[i].Version {
			return nil
		}
		if row.Delivery != nil {
			for _, item := range row.Delivery.Items {
				if item.Receipt != nil && item.Receipt.Manifest != manifests[item.Run] {
					return nil
				}
			}
		}
		heads = append(heads, r)
	}
	p.Batch.Matches = f.Plan.Current(p.Scope.TenantID, p.Project, heads, f.PlanChecks...) && f.Plan.covers(heads, f.Members) && PlanTaskDigest(heads) == f.TaskDigest
	return nil
}
