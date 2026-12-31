package domain

import (
	"errors"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	devops "github.com/xiak/matrix/api/devops/v1"
)

var ErrInvalidRequirement = errors.New("invalid requirement")
var ErrRequirementMissing = errors.New("requirement not found")
var ErrRequirementConflict = errors.New("requirement or delivery changed")
var requirementID = regexp.MustCompile("^[a-z0-9][a-z0-9-]{0,47}$")

func ValidRequirementID(id string) bool { return requirementID.MatchString(id) }

// A reference is an exact input, never an MR number or the most recent run.
type RequirementChange struct {
	Pipeline    devops.ResourceID `json:"pipelineId"`
	Run         devops.ResourceID `json:"runId"`
	InputDigest string            `json:"inputDigest"`
}

type RequirementSummary struct {
	TaskStartVersion uint64    `json:"taskStartVersion,omitempty"`
	ID               string    `json:"id"`
	Title            string    `json:"title"`
	Release          string    `json:"release"`
	PlannedAt        time.Time `json:"plannedAt"`
	State            string    `json:"state"`
	Version          uint64    `json:"version"`
	UpdatedAt        time.Time `json:"updatedAt"`
}

type Requirement struct {
	TaskGate *TaskGate      `json:"taskGate,omitempty"`
	Jira     TicketRevision `json:"jira,omitzero"`
	RequirementSummary
	Scope    devops.ResourceScope `json:"scope"`
	Project  devops.ResourceID    `json:"projectId"`
	Design   string               `json:"design"`
	Criteria string               `json:"criteria"`
	Risk     string               `json:"risk"`
	Changes  []RequirementChange  `json:"changes"`
	Owner    string               `json:"owner"`
	Actor    string               `json:"actor"`
	Action   string               `json:"action"`
	Reason   string               `json:"reason,omitempty"`
}

type RequirementCommand struct {
	TaskDigest string              `json:"taskDigest,omitempty"`
	Jira       TicketRevision      `json:"jira,omitzero"`
	Action     string              `json:"action"`
	Expected   *uint64             `json:"expectedVersion"`
	Title      string              `json:"title,omitempty"`
	Release    string              `json:"release,omitempty"`
	PlannedAt  time.Time           `json:"plannedAt,omitzero"`
	Design     string              `json:"design,omitempty"`
	Criteria   string              `json:"criteria,omitempty"`
	Risk       string              `json:"risk,omitempty"`
	Changes    []RequirementChange `json:"changes,omitzero"`
	Reason     string              `json:"reason,omitempty"`
}

func validProjectText(s string, limit int, lines bool) bool {
	if s == "" || !utf8.ValidString(s) || strings.TrimSpace(s) != s || utf8.RuneCountInString(s) > limit {
		return false
	}
	for _, r := range s {
		if (unicode.IsControl(r) && !(lines && r == '\n')) || r == '\u2028' || r == '\u2029' || r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069 {
			return false
		}
	}
	return true
}

func ValidRequirementRelease(name string) bool { return validProjectText(name, 64, false) }

func (c RequirementCommand) Validate() error {
	if c.TaskDigest != "" && (c.Action != "ACCEPT" || devops.ValidateDigest("taskDigest", c.TaskDigest) != nil) {
		return ErrInvalidRequirement
	}
	if c.Jira != (TicketRevision{}) && (c.Action != "SAVE" || !c.Jira.Valid()) || c.Expected == nil || *c.Expected >= devops.MaximumContractInteger {
		return ErrInvalidRequirement
	}
	switch c.Action {
	case "SAVE":
		if !validProjectText(c.Title, 120, false) || !ValidRequirementRelease(c.Release) || !validProjectText(c.Design, 1500, true) || !validProjectText(c.Criteria, 1500, true) ||
			c.Reason != "" || c.PlannedAt.Location() != time.UTC || c.PlannedAt.Year() < 2000 || c.PlannedAt.Year() > 9999 ||
			c.Risk != "LOW" && c.Risk != "MEDIUM" && c.Risk != "HIGH" || c.Changes == nil || len(c.Changes) > 8 {
			return ErrInvalidRequirement
		}
		pipelines, runs := map[devops.ResourceID]bool{}, map[devops.ResourceID]bool{}
		for _, m := range c.Changes {
			if devops.ValidateID("pipelineId", string(m.Pipeline)) != nil || devops.ValidatePipelineRunID("runId", m.Run) != nil || devops.ValidateDigest("inputDigest", m.InputDigest) != nil ||
				pipelines[m.Pipeline] || runs[m.Run] {
				return ErrInvalidRequirement
			}
			pipelines[m.Pipeline], runs[m.Run] = true, true
		}
	case "APPROVE", "RETURN", "DEFER", "ACCEPT", "REPORT_DEFECT":
		if *c.Expected == 0 || !validProjectText(c.Reason, 240, false) || c.Title != "" || c.Release != "" || !c.PlannedAt.IsZero() || c.Design != "" || c.Criteria != "" || c.Risk != "" || c.Changes != nil {
			return ErrInvalidRequirement
		}
	default:
		return ErrInvalidRequirement
	}
	return nil
}

// Apply records an explicit decision on exactly one revision. No check,
// merge, publication, successful deployment or scheduler can accept work.
func (r Requirement) Apply(actor devops.SubjectRef, c RequirementCommand, now time.Time) (Requirement, error) {
	if actor.Kind != devops.SubjectUser || devops.ValidateSubjectRef(actor) != nil {
		return Requirement{}, ErrPublicationDenied
	}
	if c.Validate() != nil || !ValidRequirementID(r.ID) || devops.ValidateID("projectId", string(r.Project)) != nil || devops.ValidateID("tenantId", string(r.Scope.TenantID)) != nil || now.IsZero() {
		return Requirement{}, ErrInvalidRequirement
	}
	if *c.Expected != r.Version {
		return Requirement{}, ErrRequirementConflict
	}
	if c.Action != "SAVE" && c.Action != "DEFER" && r.Owner == actor.ID {
		return Requirement{}, ErrPublicationDenied
	}
	switch c.Action {
	case "SAVE":
		if r.State == "ACCEPTED" {
			return Requirement{}, ErrRequirementConflict
		}
		// Development can start before any run exists. Adding only the first
		// delivery references requires fresh review of the same tested scope.
		first := uint64(0)
		if (r.State == "DRAFT" || r.State == "REVIEWED") && len(r.Changes) == 0 && len(c.Changes) > 0 &&
			actor.ID == r.Owner && r.Title == c.Title && r.Design == c.Design && r.Criteria == c.Criteria &&
			r.Release == c.Release && r.PlannedAt.Equal(c.PlannedAt) && r.Risk == c.Risk && r.Jira == c.Jira {
			first = r.FirstTaskRevision()
		}
		r.TaskStartVersion = first
		r.Jira = c.Jira
		r.Title, r.Release, r.PlannedAt = c.Title, c.Release, c.PlannedAt.UTC()
		r.Risk, r.Design, r.Criteria = c.Risk, c.Design, c.Criteria
		r.Changes = append([]RequirementChange{}, c.Changes...)
		r.State, r.Owner = "DRAFT", actor.ID
	case "APPROVE", "RETURN":
		if r.State != "DRAFT" {
			return Requirement{}, ErrRequirementConflict
		}
		r.State = "REVIEWED"
		if c.Action == "RETURN" {
			r.State = "RETURNED"
		}
	case "DEFER":
		if r.State != "DRAFT" && r.State != "REVIEWED" {
			return Requirement{}, ErrRequirementConflict
		}
		r.State = "DEFERRED"
	case "ACCEPT":
		if r.State != "REVIEWED" || len(r.Changes) == 0 || !r.TaskGate.Allows(r.Version) ||
			(r.TaskGate == nil && c.TaskDigest != "") || (r.TaskGate != nil && c.TaskDigest != r.TaskGate.Digest) {
			return Requirement{}, ErrRequirementConflict
		}
		r.State = "ACCEPTED"
	case "REPORT_DEFECT":
		if r.State != "REVIEWED" && r.State != "ACCEPTED" {
			return Requirement{}, ErrRequirementConflict
		}
		r.State = "DEFECT"
	}
	if c.Action != "ACCEPT" {
		r.TaskGate = nil
	}
	r.Actor, r.Action, r.Reason, r.UpdatedAt = actor.ID, c.Action, c.Reason, now.UTC()
	r.Version++
	return r, nil
}
