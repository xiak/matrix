package domain

import (
	"regexp"
	"strings"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
)

var iterationID = regexp.MustCompile("^iteration-[0-9a-f]{32}$")

type Iteration struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	Start string `json:"startDate"`
	End   string `json:"endDate"`
}

type ScheduledRequirement struct {
	Requirement string `json:"requirementId"`
	Revision    uint64 `json:"requirementVersion"`
	Iteration   string `json:"iterationId"`
}

// A plan moves a requirement revision, never the task's immutable Git identity.
type DevelopmentPlan struct {
	Version      uint64                 `json:"version"`
	Iterations   []Iteration            `json:"iterations"`
	Requirements []ScheduledRequirement `json:"requirements"`
}

func NewDevelopmentPlan() DevelopmentPlan {
	return DevelopmentPlan{Iterations: []Iteration{}, Requirements: []ScheduledRequirement{}}
}
func (c DevelopmentCommand) Planning() bool {
	return c.Action == "CREATE_ITERATION" || c.Action == "SCHEDULE"
}
func (c DevelopmentCommand) validPlanChange() bool {
	if c.ID != "" || c.Expected != 0 || c.Assignee != "" || c.PlanVersion == nil {
		return false
	}
	if c.Action == "SCHEDULE" {
		return c.Title == "" && c.Start == "" && c.End == "" && ValidRequirementID(c.Requirement) && c.RequirementVersion > 0 && c.RequirementVersion <= devops.MaximumContractInteger && (c.Iteration == "" || iterationID.MatchString(c.Iteration))
	}
	start, e := time.Parse(time.DateOnly, c.Start)
	end, f := time.Parse(time.DateOnly, c.End)
	return e == nil && f == nil && start.Year() > 0 && !end.Before(start) && !end.After(start.AddDate(1, 0, -1)) && validProjectText(c.Title, 64, false) && c.Requirement == "" && c.RequirementVersion == 0 && c.Iteration == ""
}

// Apply is used both on append and while replaying the bounded project journal.
func (p *DevelopmentPlan) Apply(c DevelopmentCommand, keyDigest string) error {
	if !c.Planning() || !c.Valid() || devops.ValidateDigest("key", keyDigest) != nil {
		return ErrDevelopment
	}
	if *c.PlanVersion != p.Version || p.Version >= 4096 {
		return ErrFlowConflict
	}
	if c.Action == "CREATE_ITERATION" {
		id := "iteration-" + keyDigest[7:39]
		if len(p.Iterations) >= 64 {
			return ErrFlowConflict
		}
		for _, it := range p.Iterations {
			if it.ID == id || strings.EqualFold(it.Title, c.Title) {
				return ErrFlowConflict
			}
		}
		p.Iterations = append(p.Iterations, Iteration{id, c.Title, c.Start, c.End})
	} else {
		found := c.Iteration == ""
		for _, it := range p.Iterations {
			if it.ID == c.Iteration {
				found = true
				break
			}
		}
		if !found {
			return ErrFlowConflict
		}
		at := len(p.Requirements)
		for i, a := range p.Requirements {
			if a.Requirement != c.Requirement {
				continue
			}
			if a.Revision > c.RequirementVersion || a.Revision == c.RequirementVersion && a.Iteration == c.Iteration {
				return ErrFlowConflict
			}
			at = i
			break
		}
		link := ScheduledRequirement{c.Requirement, c.RequirementVersion, c.Iteration}
		if c.Iteration == "" {
			if at == len(p.Requirements) {
				return ErrFlowConflict
			}
			p.Requirements = append(p.Requirements[:at], p.Requirements[at+1:]...)
		} else if at < len(p.Requirements) {
			p.Requirements[at] = link
		} else {
			if len(p.Requirements) >= 500 {
				return ErrFlowConflict
			}
			p.Requirements = append(p.Requirements, link)
		}
	}
	p.Version++
	return nil
}

func (p DevelopmentPlan) CheckSelection(c DevelopmentCommand, head Requirement) error {
	if c.Requirement == "" {
		return nil
	}
	if !head.IncludesTaskRevision(c.RequirementVersion) || c.PlanVersion != nil && *c.PlanVersion != p.Version {
		return ErrFlowConflict
	}
	for _, a := range p.Requirements {
		if a.Requirement == c.Requirement && (!head.IncludesTaskRevision(a.Revision) || c.PlanVersion == nil) {
			return ErrFlowConflict
		}
	}
	return nil
}

// TaskMerge records GitLab's observation of the exact checked MR. The
// repository may delete its source branch as part of accepting the merge.
type TaskMerge struct {
	MR       uint64    `json:"mergeRequest"`
	Head     string    `json:"headCommit"`
	Commit   string    `json:"mergeCommit"`
	MergedAt time.Time `json:"mergedAt"`
}

func (d DevelopmentTask) ConfirmedBy(m TaskMerge) bool {
	return d.Valid() && m.Commit != d.Repair.FailedCommit && m.Commit != d.Repair.FailedHead && d.State == TaskInReview && m.MR == d.MR && m.Head == d.Head && validTip(m.Commit) && m.Commit != d.Base && !m.MergedAt.IsZero() && m.MergedAt.Location() == time.UTC
}

// TaskReview is a point-in-time observation, never an event in the task history.
// The checked head remains immutable even when someone pushes to the same MR.
type TaskReview struct {
	MR          uint64
	Head, State string
	MergeCheck  string
	CheckedAt   time.Time
	Merge       *TaskMerge
}

func (r TaskReview) StatusFor(d DevelopmentTask) (string, string, error) {
	if d.State != TaskInReview || !d.Valid() || r.MR != d.MR || !validTip(r.Head) || r.CheckedAt.IsZero() || r.CheckedAt.Location() != time.UTC {
		return "", "", ErrFlowConflict
	}
	switch r.State {
	case "OPEN", "DRAFT", "DRAFT_UNKNOWN", "CLOSED":
		if r.Merge != nil {
			return "", "", ErrFlowConflict
		}
	case "MERGED":
		if r.Merge == nil || r.Merge.MR != r.MR || r.Merge.Head != r.Head {
			return "", "", ErrFlowConflict
		}
	default:
		return "", "", ErrFlowConflict
	}
	if r.Head != d.Head {
		return "HEAD_CHANGED", "", nil
	}
	if r.Merge != nil && !d.ConfirmedBy(*r.Merge) {
		return "", "", ErrFlowConflict
	}
	// A merge check describes the observed revision only. It cannot
	// stand in for a merge receipt or approve the frozen workflow.
	switch r.State {
	case "CLOSED", "MERGED":
		return r.State, "", nil
	case "DRAFT_UNKNOWN":
		return r.State, "UNKNOWN", nil
	}
	switch r.MergeCheck {
	case "CONFLICT", "REBASE", "APPROVAL", "CHANGES_REQUESTED", "DISCUSSIONS",
		"CI_RUNNING", "CI_REQUIRED", "STATUS_CHECKS", "SECURITY", "DEPENDENCY",
		"ISSUE_LINK", "TITLE", "LOCKED", "SCHEDULE", "SOURCE":
		return r.State, r.MergeCheck, nil
	}
	if r.State == "DRAFT" {
		return r.State, "DRAFT", nil
	}
	if r.MergeCheck == "CHECKING" || r.MergeCheck == "NO_BLOCK_REPORTED" {
		return r.State, r.MergeCheck, nil
	}
	return r.State, "UNKNOWN", nil
}

// A new head is useful to the viewer but cannot advance the frozen task.
func (r TaskReview) ConfirmedMerge(d DevelopmentTask) (*TaskMerge, error) {
	state, _, err := r.StatusFor(d)
	if err != nil || state == "HEAD_CHANGED" {
		return nil, ErrFlowConflict
	}
	return r.Merge, nil
}
