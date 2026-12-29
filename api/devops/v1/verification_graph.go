package devopsv1

import (
	"errors"
	"slices"
)

// TaskVersion identifies one published contract, not an executor grant.
type TaskVersion struct {
	ID      string `json:"id"`
	Version uint64 `json:"version"`
}

// CheckoutStep is the mandatory acquisition step preceding every verification
// wave. Both published Go profiles pin version 1. The event supplies the two
// commit IDs; neither an arbitrary ref nor credentials are task parameters.
type CheckoutStep struct {
	TaskVersion
	Mode string `json:"mode"`
}

const (
	CheckoutHead           = "HEAD"
	CheckoutMergeCandidate = "MERGE_CANDIDATE"
)

func ResolveCheckout(mergeCandidate bool) CheckoutStep {
	mode := CheckoutHead
	if mergeCandidate {
		mode = CheckoutMergeCandidate
	}
	return CheckoutStep{TaskVersion: TaskVersion{ID: "CHECKOUT", Version: 1}, Mode: mode}
}

func (s PipelineRevisionSpec) Checkout() CheckoutStep {
	return ResolveCheckout(s.VerificationGraph != nil && s.VerificationGraph.MergeCandidate)
}

// Each required source check occurs once. Needs names direct predecessors,
// never shell fragments or references to a different source snapshot.
type VerificationNode struct {
	Task  TaskVersion `json:"task"`
	Needs []string    `json:"needs"`
}

type VerificationGraph struct {
	// Omission retains the original admitted head as the source.
	MergeCandidate bool               `json:"mergeCandidate,omitempty"`
	Nodes          []VerificationNode `json:"nodes"`
}

type VerificationPlan struct {
	Checkout             CheckoutStep       `json:"checkout"`
	Graph                VerificationGraph  `json:"graph"`
	Waves                [][]string         `json:"waves"`
	ToolchainImageDigest string             `json:"toolchainImageDigest"`
	Limits               VerificationLimits `json:"limits"`
	PlanDigest           string             `json:"planDigest"`
}

// ValidGraphStepResults takes results in catalog order, even when vet is
// required first. Waves describe dependencies, never observed overlap.
func ValidGraphStepResults(waves [][]string, conclusion, test, vet string) bool {
	if conclusion != "PASSED" && conclusion != "FAILED" {
		return false
	}
	switch {
	case len(waves) == 1 && slices.Equal(waves[0], []string{"GO_TEST", "GO_VET"}):
		return (test == "PASSED" || test == "FAILED") && (vet == "PASSED" || vet == "FAILED") &&
			(conclusion == "PASSED") == (test == "PASSED" && vet == "PASSED")
	case len(waves) == 2 && len(waves[0]) == 1 && len(waves[1]) == 1:
		first, second := waves[0][0], waves[1][0]
		return first == "GO_TEST" && second == "GO_VET" && ValidFixedStepResults(conclusion, test, vet) ||
			first == "GO_VET" && second == "GO_TEST" && ValidFixedStepResults(conclusion, vet, test)
	default:
		return false
	}
}

func SourceTaskVersions() []TaskVersion {
	steps := FixedVerificationSteps()
	items := make([]TaskVersion, len(steps))
	for i, step := range steps {
		items[i] = TaskVersion{ID: string(step.Kind), Version: 1}
	}
	return items
}

// CompileVerificationGraph returns the canonical plan for the offline Go
// profile. A wave describes dependency readiness assuming all predecessors
// pass. It neither reserves capacity nor authorizes execution.
func CompileVerificationGraph(graph VerificationGraph) (VerificationPlan, error) {
	required := SourceTaskVersions()
	if len(graph.Nodes) != len(required) {
		return VerificationPlan{}, errors.New("all mandatory source tasks must occur exactly once")
	}
	nodes := make(map[string]VerificationNode, len(required))
	for _, n := range graph.Nodes {
		if !slices.Contains(required, n.Task) {
			return VerificationPlan{}, errors.New("unknown source task or version")
		}
		if _, duplicate := nodes[n.Task.ID]; duplicate {
			return VerificationPlan{}, errors.New("duplicate source task")
		}
		if n.Needs == nil || len(n.Needs) >= len(required) {
			return VerificationPlan{}, errors.New("expected a bounded list of dependencies")
		}
		nodes[n.Task.ID] = n
	}
	plan := VerificationPlan{ToolchainImageDigest: Go126OfflineToolchainImageDigest, Limits: FixedVerificationLimits()}
	plan.Graph.MergeCandidate = graph.MergeCandidate
	plan.Checkout = ResolveCheckout(graph.MergeCandidate)
	for _, task := range required {
		node := nodes[task.ID]
		node.Needs = slices.Clone(node.Needs)
		slices.Sort(node.Needs)
		for i, id := range node.Needs {
			if _, ok := nodes[id]; !ok || id == task.ID || (i > 0 && node.Needs[i-1] == id) {
				return VerificationPlan{}, errors.New("dependency must name a different task once")
			}
		}
		plan.Graph.Nodes = append(plan.Graph.Nodes, node)
	}
	for len(nodes) != 0 {
		var wave []string
		for _, n := range plan.Graph.Nodes {
			if _, waiting := nodes[n.Task.ID]; !waiting {
				continue
			}
			blocked := slices.ContainsFunc(n.Needs, func(id string) bool { _, pending := nodes[id]; return pending })
			if !blocked {
				wave = append(wave, n.Task.ID)
			}
		}
		if len(wave) == 0 {
			return VerificationPlan{}, errors.New("verification dependencies form a cycle")
		}
		plan.Waves = append(plan.Waves, wave)
		for _, id := range wave {
			delete(nodes, id)
		}
	}
	// New reservations and previews use the same explicit checkout identity.
	digest := newContractDigest("matrix-devops-verification-plan-v2")
	writeString(digest, plan.Checkout.ID)
	writeUint64(digest, plan.Checkout.Version)
	writeString(digest, plan.Checkout.Mode)
	plan.PlanDigest = plan.digest(digest)
	return plan, nil
}

// ReservationDigestV1 reconstructs the plan identity of an in-flight
// reservation made before checkout was explicit. The original profile pinned
// CHECKOUT@1 and encoded its mode through the graph's merge-candidate flag.
func (plan VerificationPlan) ReservationDigestV1() string {
	if plan.Checkout.TaskVersion != (TaskVersion{ID: "CHECKOUT", Version: 1}) ||
		plan.Checkout != ResolveCheckout(plan.Graph.MergeCandidate) {
		return ""
	}
	return plan.digest(newContractDigest("matrix-devops-verification-plan-v1"))
}

func (plan VerificationPlan) digest(digest *contractDigest) string {
	writeString(digest, string(VerificationGo126OfflineDAGV1))
	writeVerificationGraph(digest, plan.Graph)
	writeString(digest, plan.ToolchainImageDigest)
	writeVerificationLimits(digest, plan.Limits)
	return digest.sum()
}

func writeVerificationGraph(digest *contractDigest, graph VerificationGraph) {
	if graph.MergeCandidate {
		writeString(digest, "merge-candidate-v1")
	}
	writeUint64(digest, uint64(len(graph.Nodes)))
	for _, n := range graph.Nodes {
		writeString(digest, n.Task.ID)
		writeUint64(digest, n.Task.Version)
		writeUint64(digest, uint64(len(n.Needs)))
		for _, id := range n.Needs {
			writeString(digest, id)
		}
	}
}
