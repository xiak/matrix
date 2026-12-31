package domain

import (
	"encoding/json"
	"slices"
	"strings"

	devops "github.com/xiak/matrix/api/devops/v1"
)

// TaskEvidence stays inside the service. A requirement reader gets counts and
// an opaque commitment, never another member's task, MR or reproduction notes.
type TaskEvidence struct {
	Task   DevelopmentTask
	Events []TaskTestEvent
	status string
	Merge  *TaskMerge
}

// TaskGate counts a failed task and all its repairs once. OpenDefects overlaps
// the progress counters until independent testing passes the last repair.
type TaskGate struct {
	Revision    uint64 `json:"requirementVersion"`
	Status      string `json:"status"`
	Total       int    `json:"total"`
	Merged      int    `json:"merged"`
	Untested    int    `json:"untested"`
	Pending     int    `json:"pending"`
	Returned    int    `json:"returned"`
	Passed      int    `json:"passed"`
	OpenDefects int    `json:"openDefects"`
	Digest      string `json:"digest"`
}

// APPROVE records a design decision without changing the saved content.
// A first link-only save can also retain the original task scope.
func (r Requirement) FirstTaskRevision() uint64 {
	if r.TaskStartVersion != 0 && (r.State == "DRAFT" || r.State == "REVIEWED") {
		return r.TaskStartVersion
	}
	if r.State == "REVIEWED" && r.Version > 1 {
		return r.Version - 1
	}
	return r.Version
}

func (r Requirement) IncludesTaskRevision(v uint64) bool {
	return v > 0 && v >= r.FirstTaskRevision() && v <= r.Version
}

func (g *TaskGate) Allows(version uint64) bool {
	return g == nil || g.Revision == version && g.Status == "READY" && g.Total > 0 && g.Passed == g.Total && g.Merged == g.Total &&
		g.Untested == 0 && g.Pending == 0 && g.Returned == 0 && g.OpenDefects == 0 && devops.ValidateDigest("taskDigest", g.Digest) == nil
}

func (r Requirement) AssessTasks(rows []TaskEvidence, previouslyLinked bool) (*TaskGate, error) {
	if len(rows) == 0 && !previouslyLinked {
		return nil, nil
	}
	g := &TaskGate{Revision: r.Version, Status: "BLOCKED"}
	if len(rows) == 0 {
		g.Status = "STALE"
	}
	// A stable order makes the commitment independent of query order. Include
	// every round and its verdict, so equal counters cannot mask new work.
	rows = slices.Clone(rows)
	slices.SortFunc(rows, func(a, b TaskEvidence) int { return strings.Compare(a.Task.ID, b.Task.ID) })
	byID := make(map[string]*TaskEvidence, len(rows))
	for i := range rows {
		e := &rows[i]
		t := e.Task
		if !t.Valid() || t.Tenant != r.Scope.TenantID || t.Project != r.Project || t.Requirement != r.ID ||
			!r.IncludesTaskRevision(t.RequirementVersion) || byID[t.ID] != nil ||
			e.Merge == nil && len(e.Events) > 0 {
			return nil, ErrRequirementConflict
		}
		if e.Merge != nil {
			if !t.ConfirmedBy(*e.Merge) {
				return nil, ErrRequirementConflict
			}
			replay := TaskVerification{Current: true}
			for _, event := range e.Events {
				if replay.Record(t, *e.Merge, event) != nil {
					return nil, ErrRequirementConflict
				}
			}
			e.status = replay.Status()
		} else {
			e.status = ""
		}
		byID[t.ID] = e
	}
	superseded := make(map[string]bool)
	for _, e := range rows {
		t := e.Task
		fix := t.Repair
		if fix.ID == "" {
			continue
		}
		prev := byID[fix.Previous]
		if prev == nil || superseded[fix.Previous] || prev.status != "DEFECT" ||
			!t.SameDelivery(prev.Task) || fix.Round != prev.Task.Repair.Round+1 ||
			(fix.Round > 1 && fix.ID != prev.Task.Repair.ID) || fix.Version != uint64(len(prev.Events)) ||
			fix.FailedMR != prev.Merge.MR || fix.FailedHead != prev.Merge.Head || fix.FailedCommit != prev.Merge.Commit {
			return nil, ErrRequirementConflict
		}
		failure := prev.Events[fix.Version-1]
		if failure.Actor != fix.Reporter || failure.Severity != fix.Severity || failure.Note != fix.Note || failure.At.After(t.Updated) {
			return nil, ErrRequirementConflict
		}
		superseded[fix.Previous] = true
	}
	for _, e := range rows {
		if superseded[e.Task.ID] {
			continue
		}
		g.Total++
		if e.Merge != nil {
			g.Merged++
		}
		switch e.status {
		case "", "DEFECT":
		case "AVAILABLE":
			g.Untested++
		case "PENDING":
			g.Pending++
		case "RETURNED":
			g.Returned++
		case "PASSED":
			g.Passed++
			continue
		default:
			return nil, ErrRequirementConflict
		}
		if e.Task.Repair.ID != "" || e.status == "DEFECT" {
			g.OpenDefects++
		}
	}
	if g.Total > 0 && g.Total == g.Passed {
		g.Status = "READY"
	}
	raw, err := json.Marshal([]any{"requirement-tasks-v1", r.Scope.TenantID, r.Project, r.ID, r.Version, g.Status, rows})
	if err != nil {
		return nil, err
	}
	g.Digest = ContentDigest(raw)
	return g, nil
}
