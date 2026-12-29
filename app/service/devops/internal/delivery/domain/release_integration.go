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
	Joint      *JointCheck          `json:"joint,omitempty"`
	Scope      devops.ResourceScope `json:"scope"`
	Project    devops.ResourceID    `json:"projectId"`
	Release    string               `json:"release"`
	Policy     PlanPolicy           `json:"policy"`
	Status     string               `json:"status"`
	ObservedAt time.Time            `json:"observedAt"`
	Members    []IntegrationMember  `json:"members"`
	Items      []IntegrationItem    `json:"items"`
	Conflicts  []CompetingChanges   `json:"conflicts"`
	Digest     string               `json:"digest,omitempty"`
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
