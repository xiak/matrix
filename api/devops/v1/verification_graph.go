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

// The reviewed program is shipped with the runner. The public definition
// pins its exact bytes, including the trailing newline, not executable text.
const (
	SourceFileSize       VerificationStepKind = "SOURCE_FILE_SIZE"
	FileSizeScriptDigest                      = "sha256:563d335264e7d02fb8146fb3553ac46154405daddce3b611db0f3d86a7ceffea"
	MaxFileKiB                                = MaximumSourceExpandedBytes / 1024
	MaxScriptNodes                            = 4
)

type FileSizeParameters struct {
	ScriptDigest string `json:"scriptDigest"`
	FileSet      string `json:"fileSet"`
	MaxFileKiB   int64  `json:"maxFileKiB"`
}

func (p FileSizeParameters) Valid() bool {
	return p.ScriptDigest == FileSizeScriptDigest && (p.FileSet == "ALL" || p.FileSet == "GO") && p.MaxFileKiB >= 1 && p.MaxFileKiB <= MaxFileKiB
}

func FileSizeTask() TaskVersion { return TaskVersion{ID: string(SourceFileSize), Version: 1} }

// Script slots are stable when a sibling is removed. The original mandatory
// checks each occur once and keep their published task IDs as node keys.
func ValidScriptNodeID(id string) bool {
	return len(id) == 8 && id[:7] == "script-" && id[7] >= '1' && id[7] <= '0'+MaxScriptNodes
}

const MaxVerificationNodes = 2 + MaxScriptNodes

// Step ordinals identify catalog operations, never positions in a DAG.
func VerificationStepForKey(key string) (VerificationStep, bool) {
	if ValidScriptNodeID(key) {
		return VerificationStep{Ordinal: 4, Kind: SourceFileSize}, true
	}
	for _, step := range FixedVerificationSteps() {
		if string(step.Kind) == key {
			return step, true
		}
	}
	return VerificationStep{}, false
}

type VerificationNode struct {
	NodeID string              `json:"nodeId,omitempty"`
	Task   TaskVersion         `json:"task"`
	Script *FileSizeParameters `json:"script,omitempty"`
	Needs  []string            `json:"needs"`
}

func (n VerificationNode) Key() string {
	if n.NodeID != "" {
		return n.NodeID
	}
	return n.Task.ID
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
	if len(graph.Nodes) < len(required) || len(graph.Nodes) > len(required)+MaxScriptNodes {
		return VerificationPlan{}, errors.New("two mandatory checks and at most four script instances required")
	}
	nodes := make(map[string]VerificationNode, len(graph.Nodes))
	var keys []string
	for _, n := range graph.Nodes {
		switch {
		case slices.Contains(required, n.Task):
			if n.NodeID != "" || n.Script != nil {
				return VerificationPlan{}, errors.New("mandatory check cannot be reconfigured")
			}
		case n.Task == FileSizeTask():
			if !ValidScriptNodeID(n.NodeID) || n.Script == nil || !n.Script.Valid() {
				return VerificationPlan{}, errors.New("invalid file size instance or script version")
			}
			params := *n.Script
			n.Script = &params
		default:
			return VerificationPlan{}, errors.New("unknown source task or version")
		}
		key := n.Key()
		if _, duplicate := nodes[key]; duplicate {
			return VerificationPlan{}, errors.New("duplicate check instance")
		}
		if n.Needs == nil || len(n.Needs) >= len(graph.Nodes) {
			return VerificationPlan{}, errors.New("expected a bounded list of dependencies")
		}
		keys = append(keys, key)
		nodes[key] = n
	}
	for _, task := range required {
		if _, ok := nodes[task.ID]; !ok {
			return VerificationPlan{}, errors.New("missing mandatory check")
		}
	}
	slices.Sort(keys)
	plan := VerificationPlan{ToolchainImageDigest: Go126OfflineToolchainImageDigest, Limits: FixedVerificationLimits()}
	plan.Graph.MergeCandidate = graph.MergeCandidate
	plan.Checkout = ResolveCheckout(graph.MergeCandidate)
	for _, key := range keys {
		node := nodes[key]
		node.Needs = slices.Clone(node.Needs)
		slices.Sort(node.Needs)
		for i, id := range node.Needs {
			if _, ok := nodes[id]; !ok || id == key || i > 0 && node.Needs[i-1] == id {
				return VerificationPlan{}, errors.New("dependency must name a different instance once")
			}
		}
		plan.Graph.Nodes = append(plan.Graph.Nodes, node)
	}
	for len(nodes) != 0 {
		var wave []string
		for _, n := range plan.Graph.Nodes {
			if _, waiting := nodes[n.Key()]; !waiting {
				continue
			}
			blocked := slices.ContainsFunc(n.Needs, func(id string) bool { _, pending := nodes[id]; return pending })
			if !blocked {
				wave = append(wave, n.Key())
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
	if len(plan.Graph.Nodes) != len(SourceTaskVersions()) || plan.Checkout.TaskVersion != (TaskVersion{ID: "CHECKOUT", Version: 1}) ||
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
		if n.Script != nil {
			writeString(digest, n.NodeID)
			writeString(digest, n.Script.ScriptDigest)
			writeString(digest, n.Script.FileSet)
			writeUint64(digest, uint64(n.Script.MaxFileKiB))
		}
		writeUint64(digest, uint64(len(n.Needs)))
		for _, id := range n.Needs {
			writeString(digest, id)
		}
	}
}
