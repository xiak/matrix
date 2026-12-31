package domain

import (
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
)

// TaskTestCommand identifies the exact requirement and merged candidate seen
// by the operator. It never accepts an execution result or an actor from the UI.
type TaskTestCommand struct {
	Action      string `json:"action"`
	ID          string `json:"id"`
	Requirement string `json:"requirementId"`
	Revision    uint64 `json:"requirementVersion"`
	Commit      string `json:"mergeCommit"`
	Reviewer    string `json:"reviewerId"`
	Expected    uint64 `json:"expectedVersion"`
	Note        string `json:"note"`
}

const MaxTaskTestEvents = 64

func (c TaskTestCommand) Valid() bool {
	return (c.Action == "REQUEST" || c.Action == "PASS" || c.Action == "RETURN") &&
		ValidDevelopmentID(c.ID) && ValidRequirementID(c.Requirement) &&
		c.Revision > 0 && c.Revision <= devops.MaximumContractInteger && validTip(c.Commit) &&
		validProjectText(c.Reviewer, 128, false) && validProjectText(c.Note, 600, true) &&
		c.Expected < MaxTaskTestEvents
}

type TaskTestEvent struct {
	TaskTestCommand
	Actor string    `json:"actorId"`
	At    time.Time `json:"recordedAt"`
}

// A verdict applies to one task and one merge. Even a PASS has no authority
// to accept the requirement or advance a release.
type TaskVerification struct {
	Current  bool            `json:"current"`
	Criteria string          `json:"criteria,omitempty"`
	Events   []TaskTestEvent `json:"events"`
}

// Record is used for both replay and new decisions. A RETURN permits an
// explicit retest of this commit. A code fix needs its own reviewed merge.
func (v *TaskVerification) Record(d DevelopmentTask, m TaskMerge, e TaskTestEvent) error {
	c := e.TaskTestCommand
	if !v.Current || !c.Valid() || !d.ConfirmedBy(m) || d.ID != c.ID || d.Requirement != c.Requirement || d.RequirementVersion != c.Revision ||
		m.Commit != c.Commit || e.Reviewer == d.Owner || e.Reviewer == d.AssignedBy || e.At.IsZero() || e.At.Location() != time.UTC ||
		uint64(len(v.Events)) != c.Expected {
		return ErrFlowConflict
	}
	var last TaskTestEvent
	if len(v.Events) > 0 {
		last = v.Events[len(v.Events)-1]
		if e.At.Before(last.At) {
			return ErrFlowConflict
		}
	}
	if c.Action == "REQUEST" {
		if e.Actor != d.Owner || (last.Action != "" && last.Action != "RETURN") {
			return ErrFlowConflict
		}
	} else if last.Action != "REQUEST" || last.Reviewer != c.Reviewer || e.Actor != c.Reviewer {
		return ErrFlowConflict
	}
	v.Events = append(v.Events, e)
	return nil
}

func (v TaskVerification) Status() string {
	if !v.Current {
		return "STALE"
	}
	if len(v.Events) == 0 {
		return "AVAILABLE"
	}
	switch v.Events[len(v.Events)-1].Action {
	case "REQUEST":
		return "PENDING"
	case "RETURN":
		return "RETURNED"
	case "PASS":
		return "PASSED"
	default:
		return "STALE"
	}
}
