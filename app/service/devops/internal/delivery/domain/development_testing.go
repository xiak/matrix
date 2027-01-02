package domain

import (
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
)

// TaskTestCommand identifies the exact requirement and merged candidate seen
// by the operator. It never accepts an execution result or an actor from the UI.
type TaskTestCommand struct {
	Severity    string `json:"severity,omitempty"`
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
	return (c.Severity == "" || c.Action == "RETURN" && validSeverity(c.Severity)) &&
		(c.Action == "REQUEST" || c.Action == "PASS" || c.Action == "RETURN") &&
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
		if e.Actor != d.Owner || last.Severity != "" || d.Repair.Reporter != "" && e.Reviewer != d.Repair.Reporter || (last.Action != "" && last.Action != "RETURN") {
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
		if v.Events[len(v.Events)-1].Severity != "" {
			return "DEFECT"
		}
		return "RETURNED"
	case "PASS":
		return "PASSED"
	default:
		return "STALE"
	}
}

// PersonalTask links an actor to current work, without copying a branch,
// source configuration, acceptance criteria, reviewer notes or run outputs.
type PersonalTask struct {
	ID            string    `json:"id"`
	Title         string    `json:"title"`
	State         string    `json:"state"`
	Updated       time.Time `json:"updatedAt"`
	MR            uint64    `json:"mergeRequest,omitempty"`
	WorkflowState string    `json:"workflowState,omitempty"`
	Instance      string    `json:"instanceId,omitempty"`
	Node          string    `json:"nodeId,omitempty"`
	TestVersion   int       `json:"testVersion,omitempty"`
}

// An author handles an unmerged change or a request to submit it for
// testing. Only the latest assigned reviewer sees a pending verification.
func (d DevelopmentTask) WorkFor(actor string, merged *TaskMerge, tests *TaskVerification) (PersonalTask, bool) {
	item := PersonalTask{ID: d.ID, Title: d.Title, State: d.State, Updated: d.Updated, MR: d.MR}
	if merged == nil {
		return item, actor == d.Owner
	}
	if tests == nil || !d.ConfirmedBy(*merged) || len(tests.Events) >= MaxTaskTestEvents {
		return PersonalTask{}, false
	}
	item.Updated = merged.MergedAt
	item.TestVersion = len(tests.Events)
	var reviewer string
	if item.TestVersion > 0 {
		last := tests.Events[item.TestVersion-1]
		item.Updated, reviewer = last.At, last.Reviewer
	}
	item.State = tests.Status()
	switch item.State {
	case "AVAILABLE", "RETURNED":
		return item, actor == d.Owner
	case "PENDING":
		item.State = "VERIFY"
		return item, actor == reviewer && actor != d.Owner && actor != d.AssignedBy
	}
	return PersonalTask{}, false
}

// A defect is the reviewer's recorded failure. A repair freezes that exact
// decision. Returning for clarification alone does not open a defect.
type TaskRepair struct {
	ID           string `json:"id"`
	Round        uint64 `json:"round"`
	Previous     string `json:"previousTaskId"`
	Version      uint64 `json:"returnVersion"`
	FailedMR     uint64 `json:"failedMR"`
	FailedHead   string `json:"failedHead"`
	FailedCommit string `json:"failedCommit"`
	Reporter     string `json:"reporterId"`
	Severity     string `json:"severity"`
	Note         string `json:"note"`
}

func validReturn(v uint64) bool   { return v > 0 && v <= MaxTaskTestEvents && v%2 == 0 }
func validSeverity(s string) bool { return s == "BLOCKER" || s == "MAJOR" || s == "MINOR" }

func (r TaskRepair) validFor(d DevelopmentTask) bool {
	if r == (TaskRepair{}) {
		return true
	}
	return d.Requirement != "" && ValidDevelopmentID(r.ID) && ValidDevelopmentID(r.Previous) &&
		r.ID != d.ID && r.Previous != d.ID && r.Round > 0 && r.Round <= MaxTaskTestEvents && (r.Round == 1) == (r.Previous == r.ID) &&
		validReturn(r.Version) && validSeverity(r.Severity) && validProjectText(r.Note, 600, true) &&
		validProjectText(r.Reporter, 128, false) && r.Reporter != d.Owner && r.Reporter != d.AssignedBy &&
		r.FailedMR > 0 && r.FailedMR <= devops.MaximumContractInteger && d.MR != r.FailedMR &&
		validTip(r.FailedHead) && validTip(r.FailedCommit) && d.Head != r.FailedHead && d.Head != r.FailedCommit
}

func (d DevelopmentTask) SameDelivery(other DevelopmentTask) bool {
	r := other.DevelopmentRoute
	r.Owner = d.Owner
	return d.DevelopmentRoute == r && d.Binding == other.Binding && d.BindingDigest == other.BindingDigest &&
		d.SourceDigest == other.SourceDigest && d.Path == other.Path && d.Target == other.Target &&
		d.Requirement == other.Requirement && d.RequirementVersion == other.RequirementVersion
}

// LinkRepair binds a new task to the failure, without modifying either the
// original merge or the QA event. Repeated failed fixes keep one defect ID.
func (d *DevelopmentTask) LinkRepair(cmd DevelopmentCommand, previous DevelopmentTask, m TaskMerge, v TaskVerification) error {
	if !cmd.Valid() || cmd.FixFor != previous.ID || cmd.ReturnVersion != uint64(len(v.Events)) || cmd.FailedCommit != m.Commit ||
		d.State != TaskTodo || d.Repair != (TaskRepair{}) || !d.SameDelivery(previous) || !previous.ConfirmedBy(m) ||
		v.Status() != "DEFECT" || cmd.Requirement != d.Requirement || cmd.RequirementVersion != d.RequirementVersion {
		return ErrFlowConflict
	}
	e := v.Events[len(v.Events)-1]
	if e.ID != previous.ID || e.Commit != m.Commit || e.At.After(d.Updated) || e.Actor != e.Reviewer ||
		e.Expected+1 != cmd.ReturnVersion || e.Requirement != d.Requirement || e.Revision != d.RequirementVersion {
		return ErrFlowConflict
	}
	root := previous.Repair.ID
	if root == "" {
		root = previous.ID
	}
	next := *d
	next.Repair = TaskRepair{ID: root, Round: previous.Repair.Round + 1, Previous: previous.ID, Version: cmd.ReturnVersion,
		FailedMR: m.MR, FailedHead: m.Head, FailedCommit: m.Commit, Reporter: e.Actor, Severity: e.Severity, Note: e.Note}
	if !next.Valid() {
		return ErrFlowConflict
	}
	*d = next
	return nil
}

// Defect status belongs to the latest repair, not the failed commit.
func (v *TaskVerification) DefectStatus() string {
	if v == nil {
		return "FIXING"
	}
	switch v.Status() {
	case "DEFECT":
		return "OPEN"
	case "AVAILABLE":
		return "READY"
	case "PENDING":
		return "RETEST"
	case "RETURNED":
		return "EVIDENCE"
	case "PASSED":
		return "CLOSED"
	default:
		return "STALE"
	}
}
