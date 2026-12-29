package domain

import (
	"encoding/json"
	"slices"
	"strconv"

	devops "github.com/xiak/matrix/api/devops/v1"
)

// Repository and review facts are shared. Only approval also requires the
// evidence of the current entry. Neither material check grants an action.
func (v IntegrationReview) materials(requirementState string) (submit, approve string) {
	if v.Status == "MERGED" || v.Status == "PARTIAL" {
		return v.Status, v.Status
	}
	if requirementState != "REVIEWED" {
		return "REVIEW_NEEDED", "REVIEW_NEEDED"
	}
	if len(v.Items) == 0 {
		return "BLOCKED", "BLOCKED"
	}
	approve = "PASSED"
	for _, item := range v.Items {
		if item.Check != devops.PipelineRunSucceeded {
			return "BLOCKED", "BLOCKED"
		}
		switch item.Status {
		case "CHECKED":
		case "REVIEW_REQUIRED":
			approve = "WAITING_EXTERNAL"
		default:
			return "BLOCKED", "BLOCKED"
		}
	}
	return "PASSED", approve
}

// The graph belongs to one requirement revision. An ordinal addresses a
// member of the enclosing review, never a pipeline's latest run.
type AdmissionWorkflow struct {
	DefinitionID      string          `json:"definitionId"`
	DefinitionVersion int             `json:"definitionVersion"`
	DefinitionDigest  string          `json:"definitionDigest"`
	Nodes             []AdmissionNode `json:"nodes"`
}

type AdmissionNode struct {
	ID          string   `json:"id"`
	Kind        string   `json:"kind"`
	KindVersion int      `json:"kindVersion"`
	Needs       []string `json:"needs"`
	ItemOrdinal int      `json:"itemOrdinal,omitempty"`
	State       string   `json:"state"`
}

func (v IntegrationReview) originState() string {
	if v.Admission == nil || v.Admission.Last == nil {
		return "NOT_STARTED"
	}
	d := v.Admission.Last
	switch {
	case d.Action == "RETURN" || d.Action == "CANCEL":
		return "INVALIDATED"
	case !v.ObservedAt.Before(d.ExpiresAt):
		return "EXPIRED"
	case d.Definition == 1:
		return "LEGACY"
	default:
		return d.ProvenanceStatus
	}
}

// AdmissionWorkflow describes the dependencies actually checked by Resume.
// It never dispatches work, polls a provider or synthesizes an approval.
func (v IntegrationReview) AdmissionWorkflow(requirementState string) AdmissionWorkflow {
	flow := AdmissionWorkflow{DefinitionID: "requirement-integration", DefinitionVersion: 2}
	states := make([]string, 0, 5+2*len(v.Items))
	add := func(id, kind, state string, ordinal int, needs []string) {
		flow.Nodes = append(flow.Nodes, AdmissionNode{ID: id, Kind: kind, KindVersion: 1, ItemOrdinal: ordinal, Needs: needs})
		states = append(states, state)
	}
	add("review", "REQUIREMENT_REVIEW", requirementState, 0, []string{})
	sources := []string{"review"}
	for i, item := range v.Items {
		suffix := strconv.Itoa(i + 1)
		add("run-"+suffix, "RUN_RESULT", string(item.Check), i+1, []string{})
		add("source-"+suffix, "SOURCE_CHECK", item.Status, i+1, []string{"run-" + suffix})
		sources = append(sources, "source-"+suffix)
	}
	submit, approve := v.materials(requirementState)
	add("submit", "SUBMISSION_GATE", submit, 0, sources)
	origin := v.originState()
	add("origin", "EXECUTION_ORIGIN", origin, 0, []string{"submit"})
	if submit == "PASSED" {
		switch origin {
		case "NOT_STARTED", "INVALIDATED", "EXPIRED":
			approve = "WAITING_PROVENANCE"
		case "PASSED", "LEGACY":
		default:
			approve = "BLOCKED"
		}
	}
	add("approve", "APPROVAL_GATE", approve, 0, append(slices.Clone(sources), "origin"))
	stage := "NOT_STARTED"
	if v.Admission != nil {
		stage = v.Admission.Status
	}
	add("admission", "HUMAN_ADMISSION", stage, 0, []string{"submit", "approve"})

	// Hash only the typed topology. The evidence and the independent
	// decision basis keep their own identities across refreshed observations.
	data, _ := json.Marshal(flow)
	flow.DefinitionDigest = ContentDigest(data)
	for i, state := range states {
		flow.Nodes[i].State = state
	}
	return flow
}
