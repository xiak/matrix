package domain

import (
	"encoding/json"
	"slices"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
)

// One exact release in one project. The same ordered links are reused for
// repository reads, per-requirement decisions and the joint assessment.
type IntegrationSet struct {
	Scope     devops.ResourceScope
	Project   devops.ResourceID
	Release   string
	Policy    PlanPolicy
	Members   []Requirement
	Decisions []IntegrationDecision
	Inputs    []IntegrationInput
}

type IntegrationMember struct {
	PlannedRequirement
	Title           string              `json:"title"`
	State           string              `json:"state"`
	Runs            []devops.ResourceID `json:"runIds"`
	Admission       string              `json:"admission,omitempty"`
	Basis           string              `json:"basisDigest,omitempty"`
	DecisionVersion uint64              `json:"decisionVersion,omitempty"`
}

type CompetingChanges struct {
	First  devops.ResourceID `json:"firstRunId"`
	Second devops.ResourceID `json:"secondRunId"`
}

type ReleaseIntegration struct {
	Reconciliation *ReleaseReconciliation `json:"reconciliation,omitempty"`
	Joint          *JointCheck            `json:"joint,omitempty"`
	Scope          devops.ResourceScope   `json:"scope"`
	Project        devops.ResourceID      `json:"projectId"`
	Release        string                 `json:"release"`
	Policy         PlanPolicy             `json:"policy"`
	Status         string                 `json:"status"`
	ObservedAt     time.Time              `json:"observedAt"`
	Members        []IntegrationMember    `json:"members"`
	Items          []IntegrationItem      `json:"items"`
	Conflicts      []CompetingChanges     `json:"conflicts"`
	Digest         string                 `json:"digest,omitempty"`
}

// A bounded read must never turn an oversized version into a favorable prefix.
func (s IntegrationSet) Selection() ([]RequirementChange, bool, error) {
	if !s.Policy.ValidFor(s.Scope.TenantID, s.Project) || !ValidRequirementRelease(s.Release) {
		return nil, false, ErrPublicationDenied
	}
	if len(s.Members) > s.Policy.Limits.MaxRequirements {
		return nil, true, nil
	}
	var links []RequirementChange
	var last string
	for _, r := range s.Members {
		if r.Scope != s.Scope || r.Project != s.Project || r.Release != s.Release || !ValidRequirementID(r.ID) ||
			r.ID <= last || r.Version == 0 || r.Version > devops.MaximumContractInteger || len(r.Changes) > 8 {
			return nil, false, ErrRequirementConflict
		}
		last = r.ID
		for i, c := range r.Changes {
			for _, earlier := range r.Changes[:i] {
				if earlier.Run == c.Run || earlier.Pipeline == c.Pipeline {
					return nil, false, ErrRequirementConflict
				}
			}
			n := slices.IndexFunc(links, func(v RequirementChange) bool { return v.Run == c.Run })
			if n < 0 {
				links = append(links, c)
				if len(links) > MaximumReleaseInputs {
					return nil, true, nil
				}
			} else if links[n] != c {
				return nil, false, ErrRequirementConflict
			}
		}
	}
	return links, false, nil
}

// Connection names and credentials can differ for the same installation.
// Separate pipelines checking the same MR snapshot do not add a second change.
func (a IntegrationInput) competes(b IntegrationInput) bool {
	left, right := a.Probe.Binding, b.Probe.Binding
	if a.SourceOrigin != b.SourceOrigin || left.ExternalRepositoryID != right.ExternalRepositoryID ||
		left.TrustedDefaultBranch != right.TrustedDefaultBranch {
		return false
	}
	return a.Probe.Number != b.Probe.Number || a.Head != b.Head || a.Base != b.Base || a.Trial != b.Trial
}

func (s IntegrationSet) Assess(items []IntegrationItem, at time.Time) (ReleaseIntegration, error) {
	var none ReleaseIntegration
	links, limit, err := s.Selection()
	if err != nil {
		return none, err
	}
	if at.IsZero() || len(items) != len(links) || len(s.Inputs) != len(links) {
		return none, ErrRequirementConflict
	}
	report := ReleaseIntegration{Scope: s.Scope, Project: s.Project, Release: s.Release, Policy: s.Policy, Status: "EMPTY",
		Members: []IntegrationMember{}, Items: []IntegrationItem{}, Conflicts: []CompetingChanges{}}
	if limit || len(s.Members) == 0 {
		if limit {
			report.Status = "LIMIT"
		}
		report.ObservedAt = at.UTC()
		return report, nil
	}
	if len(s.Decisions) != len(s.Members) {
		return none, ErrRequirementConflict
	}
	ready, covered := true, true
	merged := 0
	report.Items = append(report.Items, items...)
	for i, v := range s.Inputs {
		row := items[i]
		if v.Change != links[i] || row.RequirementChange != links[i] || v.SourceOrigin == "" ||
			v.Probe.Binding.ExternalRepositoryID == "" || v.Probe.Binding.TrustedDefaultBranch == "" {
			return none, ErrRequirementConflict
		}
		if row.Status == "MERGED" {
			merged++
			continue
		}
		if row.Check != devops.PipelineRunSucceeded || row.Status != "CHECKED" || row.Trial == nil || row.Trial.Status != "PREPARED" {
			ready = false
		}
		for j := 0; j < i; j++ {
			if items[j].Status != "MERGED" && v.competes(s.Inputs[j]) {
				report.Conflicts = append(report.Conflicts, CompetingChanges{First: items[j].Run, Second: row.Run})
			}
		}
	}
	for i, r := range s.Members {
		m := IntegrationMember{PlannedRequirement: PlannedRequirement{ID: r.ID, Version: r.Version}, Title: r.Title, State: r.State, Runs: []devops.ResourceID{}}
		var selected []IntegrationInput
		var rows []IntegrationItem
		for _, c := range r.Changes {
			n := slices.Index(links, c)
			selected = append(selected, s.Inputs[n])
			rows = append(rows, items[n])
			m.Runs = append(m.Runs, c.Run)
		}
		if len(rows) == 0 {
			covered = false
		} else if r.State == "REVIEWED" {
			view, err := r.Integration(rows, at)
			if err != nil {
				return none, err
			}
			var last *IntegrationDecision
			if s.Decisions[i].Version > 0 {
				last = &s.Decisions[i]
			}
			if err := view.Resume(r, selected, last); err != nil {
				return none, err
			}
			m.Admission, m.Basis = view.Admission.Status, view.Admission.Basis
			m.DecisionVersion = s.Decisions[i].Version
		}
		ready = ready && m.Admission == "APPROVED"
		report.Members = append(report.Members, m)
	}
	switch {
	case merged > 0 && merged == len(items) && covered:
		report.Status = "MERGED"
	case merged > 0:
		report.Status = "PARTIAL"
	case ready && len(report.Conflicts) == 0:
		report.Status = "READY"
	default:
		report.Status = "BLOCKED"
	}
	// Observing the same facts later does not change their identity. Expiry,
	// a different decision, a moved head or another member all change it.
	data, err := json.Marshal([]any{"release-integration/v1", report})
	if err != nil {
		return none, err
	}
	report.Digest = ContentDigest(data)
	report.ObservedAt = at.UTC()
	return report, nil
}

// ReleaseReconciliation compares the actual contents of confirmed merges
// to their trials. It never replaces the event history or grants a merge.
type ReleaseReconciliation struct {
	Status string            `json:"status"`
	Reason string            `json:"reason,omitempty"`
	Items  []MergeComparison `json:"items"`
	Prior  *JointCheck       `json:"prior,omitempty"`

	// Lookup only. A reconstructed digest cannot initiate an execution.
	basis                string
	approved, firstEvent time.Time
}

type MergeComparison struct {
	Run     devops.ResourceID `json:"runId"`
	Status  string            `json:"status"`
	Archive string            `json:"archiveDigest,omitempty"`
}

func (v IntegrationInput) compare(row IntegrationItem, observed MergeObservation) MergeComparison {
	m := MergeComparison{Run: row.Run, Status: "BLOCKED"}
	if !v.Current || v.Replay || row.Check != devops.PipelineRunSucceeded || row.Trial == nil || row.Trial.Status != "PREPARED" {
		return m
	}
	if row.Status == "CHECKED" && v.Ready {
		m.Status = "REMAINING"
		return m
	}
	if row.Status != "MERGED" {
		return m
	}
	switch {
	case v.Diverged:
		m.Status = "MOVED"
	case !v.Ready || v.FirstMergeEvent.IsZero() || observed.State != "MERGED" || observed.Commit == "" || observed.Tip == "":
		m.Status = "UNVERIFIED"
	case observed.Tip != row.Commit || observed.Commit != row.Commit:
		m.Status = "MOVED"
	case !observed.ReviewsSatisfied || observed.Head != row.Head || observed.Base != row.Base || devops.ValidateDigest("archive", observed.Archive) != nil:
		m.Status = "UNVERIFIED"
	default:
		m.Archive = observed.Archive
		m.Status = "MATCHED"
		if observed.Archive != row.Trial.ArchiveDigest {
			m.Status = "DIFFERENT"
		}
	}
	return m
}

// Reconstruct only the lookup key of the pre-merge candidate. Neither the
// original report nor an existing admission is rewritten. Assess recomputes
// all approval bases, expirations and conflicts, including merged targets.
func (s IntegrationSet) Reconcile(report ReleaseIntegration, observed []MergeObservation) (*ReleaseReconciliation, error) {
	if (report.Status != "PARTIAL" && report.Status != "MERGED") || report.Scope != s.Scope || report.Project != s.Project ||
		report.Release != s.Release || report.Policy != s.Policy || len(report.Items) == 0 ||
		len(report.Items) != len(s.Inputs) || len(observed) != len(s.Inputs) || len(s.Members) != len(s.Decisions) {
		return nil, ErrRequirementConflict
	}
	out := &ReleaseReconciliation{Status: "BLOCKED", Items: make([]MergeComparison, len(s.Inputs))}
	rows := slices.Clone(report.Items)
	for i, v := range s.Inputs {
		item := &rows[i]
		if item.RequirementChange != v.Change || item.Binding != v.Binding || item.Commit != v.Commit || !item.Trial.Equal(v.Item().Trial) {
			return nil, ErrRequirementConflict
		}
		m := v.compare(*item, observed[i])
		out.Items[i] = m
		switch m.Status {
		case "MATCHED":
			if out.firstEvent.IsZero() || v.FirstMergeEvent.Before(out.firstEvent) {
				out.firstEvent = v.FirstMergeEvent
			}
			item.Commit, item.Status = "", "CHECKED"
			item.CurrentHead, item.CurrentBase, item.Mergeable = item.Head, item.Base, new(true)
		case "REMAINING":
		default:
			out.Reason = "SOURCE"
		}
	}
	if out.Reason != "" {
		return out, nil
	}
	if out.firstEvent.IsZero() || out.firstEvent.After(report.ObservedAt) {
		return nil, ErrRequirementConflict
	}
	for _, d := range s.Decisions {
		if d.RecordedAt.After(out.approved) {
			out.approved = d.RecordedAt
		}
	}
	basis, err := s.Assess(rows, report.ObservedAt)
	if err != nil {
		return nil, err
	}
	if basis.Status != "READY" || !out.approved.Before(out.firstEvent) {
		out.Reason = "ADMISSION"
		return out, nil
	}
	if len(rows) == 1 {
		out.Status = "MATCHED"
		return out, nil
	}
	out.basis = basis.Digest
	out.Reason = "JOINT"
	return out, nil
}

// JointDigest never accepts a lookup key from the browser. A historical
// comparison can read the latest attempt but must not enqueue another.
func (r ReleaseIntegration) JointDigest() string {
	if r.Status == "READY" && r.Reconciliation == nil {
		return r.Digest
	}
	if r.Reconciliation != nil && (r.Status == "PARTIAL" || r.Status == "MERGED") {
		return r.Reconciliation.basis
	}
	return ""
}

func (r *ReleaseIntegration) CompareJoint(j *JointCheck) {
	v := r.Reconciliation
	if v == nil || v.basis == "" || v.Reason != "JOINT" || j == nil || j.Digest != v.basis || j.Attempt == 0 ||
		j.Status != "PASSED" || j.Test != "PASSED" || j.Vet != "PASSED" || j.RequestedAt.Before(v.approved) ||
		j.CompletedAt.Before(j.RequestedAt) || !j.CompletedAt.Before(v.firstEvent) ||
		devops.ValidateDigest("workspace", j.Archive) != nil || devops.ValidateDigest("receipt", j.Receipt) != nil ||
		!slices.ContainsFunc(r.Items, func(item IntegrationItem) bool { return item.Run == j.Host }) {
		return
	}
	v.Prior, v.Reason, v.Status = j, "", "MATCHED"
	if r.Status == "PARTIAL" {
		v.Status = "REMAINING"
	}
}
