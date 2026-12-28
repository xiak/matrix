package domain

import (
	"encoding/json"
	"errors"
	"slices"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
)

var ErrInvalidPlanCheck = errors.New("invalid release plan check")

const (
	planReview  = "PLAN_REVIEW"
	planWindow  = "PLAN_WINDOW"
	planChanges = "PLAN_CHANGES"
)

// Only registered predicates can be selected. The release gate always runs
// the complete original rule set, regardless of a viewer's preview choices.
func PlanTaskVersions() []devops.TaskVersion {
	return []devops.TaskVersion{{ID: planReview, Version: 1}, {ID: planWindow, Version: 1}, {ID: planChanges, Version: 1}}
}

func (p ReleasePlan) meets(task string, r Requirement) bool {
	switch task {
	case planReview:
		return r.State == "REVIEWED"
	case planWindow:
		return !r.PlannedAt.Before(p.OpensAt) && r.PlannedAt.Before(p.ClosesAt)
	case planChanges:
		return len(r.Changes) != 0
	default:
		return false
	}
}

type PlanCheckRequest struct {
	Release  string               `json:"release"`
	OpensAt  time.Time            `json:"opensAt"`
	ClosesAt time.Time            `json:"closesAt"`
	Tasks    []devops.TaskVersion `json:"tasks"`
}

func (q PlanCheckRequest) Valid() bool {
	tasks := PlanTaskVersions()
	if !ValidRequirementRelease(q.Release) || !validPlanTime(q.OpensAt) || !validPlanTime(q.ClosesAt) ||
		!q.OpensAt.Before(q.ClosesAt) || len(q.Tasks) == 0 || len(q.Tasks) > len(tasks) {
		return false
	}
	for i, choice := range q.Tasks {
		if !slices.Contains(tasks, choice) || slices.Contains(q.Tasks[:i], choice) {
			return false
		}
	}
	return true
}

type PlanTaskResult struct {
	devops.TaskVersion
	Status    string   `json:"status"`
	FailedIDs []string `json:"failedIds"`
}

type PlanCheckResult struct {
	Scope   devops.ResourceScope `json:"scope"`
	Project devops.ResourceID    `json:"projectId"`
	ReleasePlan
	Policy      PlanPolicy       `json:"policy"`
	Status      string           `json:"status"`
	Checks      []PlanTaskResult `json:"checks"`
	InputDigest string           `json:"inputDigest,omitempty"`
}

// Check evaluates one snapshot without granting release authority. An
// incomplete list must never be hashed or evaluated as the complete input.
func (q PlanCheckRequest) Check(tenant devops.TenantID, project devops.ResourceID, policy PlanPolicy, heads []Requirement) (PlanCheckResult, error) {
	if !q.Valid() {
		return PlanCheckResult{}, ErrInvalidPlanCheck
	}
	if !policy.ValidFor(tenant, project) {
		return PlanCheckResult{}, ErrPublicationDenied
	}
	out := PlanCheckResult{
		Scope: devops.ResourceScope{TenantID: tenant}, Project: project, Policy: policy,
		ReleasePlan: ReleasePlan{Release: q.Release, OpensAt: q.OpensAt, ClosesAt: q.ClosesAt, Requirements: []PlannedRequirement{}},
		Checks:      []PlanTaskResult{},
	}
	if len(heads) > policy.Limits.MaxRequirements || !policy.Limits.allowsWindow(q.OpensAt, q.ClosesAt) {
		out.Status = "LIMIT"
		return out, nil
	}
	if len(heads) == 0 {
		out.Status = "EMPTY"
		return out, nil
	}
	for _, r := range heads {
		if r.Scope != out.Scope || r.Project != project || r.Release != q.Release || r.PlannedAt.IsZero() {
			return PlanCheckResult{}, ErrPublicationDenied
		}
		out.Requirements = append(out.Requirements, PlannedRequirement{ID: r.ID, Version: r.Version})
	}
	if !out.ReleasePlan.valid() {
		return PlanCheckResult{}, ErrPublicationDenied
	}
	// Policy digest binds tenant, project, active revision and limits. The
	// ordered requirement revisions are immutable within that same scope.
	raw, _ := json.Marshal(struct {
		Schema string
		Policy string
		Plan   ReleasePlan
		Tasks  []devops.TaskVersion
	}{"release-plan-check/v1", policy.Digest, out.ReleasePlan, q.Tasks})
	out.InputDigest = ContentDigest(raw)
	out.Status = "PASSED"
	for _, task := range q.Tasks {
		check := PlanTaskResult{TaskVersion: task, Status: "PASSED", FailedIDs: []string{}}
		for _, r := range heads {
			if !out.ReleasePlan.meets(task.ID, r) {
				check.FailedIDs = append(check.FailedIDs, r.ID)
				check.Status = "BLOCKED"
				out.Status = "BLOCKED"
			}
		}
		out.Checks = append(out.Checks, check)
	}
	return out, nil
}
