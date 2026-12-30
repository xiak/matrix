package domain

import (
	"errors"
	"slices"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
)

// CheckVerification contains only the public step outcomes for one settled
// command. Failed reporting cannot change these outcomes.
type CheckVerification struct {
	Waves      [][]string  `json:"waves,omitempty"`
	Conclusion string      `json:"conclusion"`
	Steps      []CheckStep `json:"steps"`
}

type CheckStep struct {
	devops.VerificationStep
	NodeID     string `json:"nodeId,omitempty"`
	Conclusion string `json:"conclusion"`
}

func (s CheckStep) key() string {
	if s.NodeID != "" {
		return s.NodeID
	}
	return string(s.Kind)
}

// MatchesPlan validates the join against direct edges, not a barrier between
// diagram columns. An unrelated failure cannot excuse skipping a ready job.
func (v CheckVerification) MatchesPlan(plan devops.VerificationPlan) bool {
	if !slices.EqualFunc(v.Waves, plan.Waves, slices.Equal[[]string]) || len(v.Steps) != len(plan.Graph.Nodes) || !v.valid() {
		return false
	}
	results := make(map[string]string, len(v.Steps))
	for i, step := range v.Steps {
		if step.key() != plan.Graph.Nodes[i].Key() {
			return false
		}
		results[step.key()] = step.Conclusion
	}
	for _, node := range plan.Graph.Nodes {
		blocked := slices.ContainsFunc(node.Needs, func(id string) bool { return results[id] != "PASSED" })
		if blocked != (results[node.Key()] == "NOT_RUN") {
			return false
		}
	}
	return true
}

func (v CheckVerification) valid() bool {
	// The metrics projection has only the settled steps and waves. The
	// detailed view and reporter additionally verify the frozen edges.
	if len(v.Steps) > 2 {
		if len(v.Steps) > devops.MaxVerificationNodes || len(v.Waves) == 0 {
			return false
		}
		results := map[string]string{}
		for i, s := range v.Steps {
			key := s.key()
			step, ok := devops.VerificationStepForKey(key)
			if !ok || s.VerificationStep != step || (s.NodeID != "") != (s.Kind == devops.SourceFileSize) || i > 0 && v.Steps[i-1].key() >= key {
				return false
			}
			results[key] = s.Conclusion
		}
		if results["GO_TEST"] == "" || results["GO_VET"] == "" {
			return false
		}
		failed := false
		for _, wave := range v.Waves {
			if len(wave) == 0 || !slices.IsSorted(wave) {
				return false
			}
			previousFailed := failed
			for _, key := range wave {
				switch results[key] {
				case "PASSED":
				case "FAILED":
					failed = true
				case "NOT_RUN":
					if !previousFailed {
						return false
					}
				default:
					return false
				}
				delete(results, key)
			}
		}
		return len(results) == 0 && (failed && v.Conclusion == "FAILED" || !failed && v.Conclusion == "PASSED")
	}
	steps := devops.FixedVerificationSteps()
	if len(v.Steps) != 2 || v.Steps[0].NodeID != "" || v.Steps[1].NodeID != "" || v.Steps[0].VerificationStep != steps[0] || v.Steps[1].VerificationStep != steps[1] {
		return false
	}
	if v.Waves != nil {
		return devops.ValidGraphStepResults(v.Waves, v.Conclusion, v.Steps[0].Conclusion, v.Steps[1].Conclusion)
	}
	return devops.ValidFixedStepResults(v.Conclusion, v.Steps[0].Conclusion, v.Steps[1].Conclusion)
}

// CheckSourceSnapshot is the public part of a settled FETCH receipt. Never
// expose the command, archive location, fetch identity or credentials.
type CheckSourceSnapshot struct {
	HeadCommit        string `json:"headCommit"`
	TrustedBaseCommit string `json:"trustedBaseCommit"`
	MergeBase         string `json:"mergeBase,omitempty"`
	ArchiveDigest     string `json:"archiveDigest"`
	ArchiveBytes      int64  `json:"archiveBytes"`
	ExpandedBytes     int64  `json:"expandedBytes"`
	PathCount         uint64 `json:"pathCount"`
}

func (s CheckSourceSnapshot) matches(run devops.PipelineRun) bool {
	if s.HeadCommit != run.Input.Change.HeadCommit || s.TrustedBaseCommit != run.Input.Change.TrustedBaseCommit ||
		devops.ValidateDigest("snapshot.archiveDigest", s.ArchiveDigest) != nil ||
		s.ArchiveBytes < 1 || s.ArchiveBytes > devops.MaximumSourceArchiveBytes ||
		s.ExpandedBytes < 0 || s.ExpandedBytes > devops.MaximumSourceExpandedBytes || s.PathCount > devops.MaximumSourcePathCount {
		return false
	}
	trial := run.MergeTrial
	if trial == nil {
		return s.MergeBase == ""
	}
	return trial.Status == "PREPARED" && trial.MergeBase == s.MergeBase && trial.ArchiveDigest == s.ArchiveDigest
}

// CheckNodeTiming measures a reservation until durable settlement. It
// includes remote waits and can overlap other nodes of the same command.
type CheckNodeTiming struct {
	ReservedAt time.Time  `json:"reservedAt"`
	SettledAt  *time.Time `json:"settledAt,omitempty"`
	ElapsedUs  *int64     `json:"elapsedUs,omitempty"`
}

// CheckNodeReceipt is the public identity of an accepted node result. It
// never contains worker location, lease details or the attestation itself.
type CheckNodeReceipt struct {
	NodeID               string             `json:"nodeId,omitempty"`
	Task                 devops.TaskVersion `json:"task"`
	PlanDigest           string             `json:"planDigest"`
	ToolchainImageDigest string             `json:"toolchainImageDigest"`
	SourceArchiveDigest  string             `json:"sourceArchiveDigest"`
	ContentDigest        string             `json:"contentDigest"`
}

// CheckTaskWindow spans a durable command, from its first claim to the
// recorded result. Reclaiming a lease does not create a new attempt.
type CheckTaskWindow struct {
	Origin          *CheckBuildOrigin           `json:"-"`
	Stage           devops.PipelineRunStage     `json:"stage"`
	Attempt         int                         `json:"attempt"`
	StartedAt       time.Time                   `json:"startedAt"`
	CompletedAt     *time.Time                  `json:"completedAt,omitempty"`
	Reclaimed       bool                        `json:"reclaimed"`
	Snapshot        *CheckSourceSnapshot        `json:"snapshot,omitempty"`
	Verification    *CheckVerification          `json:"verification,omitempty"`
	NodeReceipts    map[string]CheckNodeReceipt `json:"nodeReceipts,omitempty"`
	NodeStates      map[string]string           `json:"nodeStates,omitempty"`
	ReportConfirmed bool                        `json:"reportConfirmed,omitempty"`
	NodeTimings     map[string]CheckNodeTiming  `json:"nodeTimings,omitempty"`
}

type CheckTaskTiming struct {
	CheckTaskWindow
	Checkout  *devops.CheckoutStep `json:"checkout,omitempty"`
	ElapsedUs *int64               `json:"elapsedUs,omitempty"`
}

// CheckExecution is the public part of the admitted graph. A draft, a
// catalog update or a later activation must never change this topology.
type CheckExecution struct {
	Revision       uint64                   `json:"revision"`
	RevisionDigest string                   `json:"revisionDigest"`
	Checkout       devops.CheckoutStep      `json:"checkout"`
	Graph          devops.VerificationGraph `json:"graph"`
}

type CheckTiming struct {
	SourceDirectory string                  `json:"sourceDirectory,omitempty"`
	Execution       *CheckExecution         `json:"execution,omitempty"`
	Scope           devops.ResourceScope    `json:"scope"`
	ProjectID       devops.ResourceID       `json:"projectId"`
	PipelineID      devops.ResourceID       `json:"pipelineId"`
	RunID           devops.ResourceID       `json:"runId"`
	InputDigest     string                  `json:"inputDigest"`
	CheckState      devops.PipelineRunState `json:"checkState"`
	StartedAt       time.Time               `json:"startedAt"`
	CompletedAt     *time.Time              `json:"completedAt,omitempty"`
	ElapsedUs       *int64                  `json:"elapsedUs,omitempty"`
	FirstClaimUs    *int64                  `json:"firstClaimUs,omitempty"`
	TaskUs          *int64                  `json:"taskUs,omitempty"`
	GapUs           *int64                  `json:"gapUs,omitempty"`
	Coverage        string                  `json:"coverage"`
	Tasks           []CheckTaskTiming       `json:"tasks"`
}

var errCheckClock = errors.New("inconsistent check timing evidence")

// ObserveCheck binds an individual run to its revision. Historical metrics
// only need MeasureCheck and never consult the current pipeline or catalog.
func ObserveCheck(run devops.PipelineRun, revision devops.PipelineRevision, windows []CheckTaskWindow) (CheckTiming, error) {
	in := run.Input
	if devops.ValidatePipelineRevision(revision) != nil || revision.Scope != run.Scope ||
		revision.ProjectID != run.ProjectID || revision.PipelineID != run.PipelineID ||
		revision.ID != in.PipelineRevisionID || revision.ContentDigest != in.PipelineRevisionDigest ||
		revision.Spec.RepositoryBindingID != in.RepositoryBindingID || revision.Spec.RepositoryBindingDigest != in.RepositoryBindingDigest ||
		revision.ActivatedAt.After(run.CreatedAt) {
		return CheckTiming{}, errCheckClock
	}
	out, err := MeasureCheck(run, windows)
	if err != nil {
		return CheckTiming{}, err
	}
	out.SourceDirectory = revision.Spec.SourceDirectory
	var plan devops.VerificationPlan
	if g := revision.Spec.VerificationGraph; g != nil {
		plan, err = devops.CompileVerificationGraph(*g)
		if err != nil || run.MergeTrial != nil && !g.MergeCandidate {
			return CheckTiming{}, errCheckClock
		}
		out.Execution = &CheckExecution{Revision: revision.Revision, RevisionDigest: revision.ContentDigest, Checkout: plan.Checkout, Graph: plan.Graph}
	}
	var archive string
	seen := make(map[string]bool)
	for i, t := range out.Tasks {
		if t.Snapshot != nil {
			archive = t.Snapshot.ArchiveDigest
		}
		if t.ReportConfirmed && (t.Stage != devops.PipelineRunStageReport || t.CompletedAt == nil || i != len(out.Tasks)-1) {
			return CheckTiming{}, errCheckClock
		}
		if out.Execution != nil && t.Checkout != nil && *t.Checkout != out.Execution.Checkout {
			return CheckTiming{}, errCheckClock
		}
		if !t.matchesPlan(plan) {
			return CheckTiming{}, errCheckClock
		}
		if t.NodeReceipts != nil && (t.Stage != devops.PipelineRunStageVerify || len(t.NodeReceipts) == 0) {
			return CheckTiming{}, errCheckClock
		}
		// Different attempts may span a plan encoding upgrade. Sibling
		// nodes, however, always belong to one and the same plan.
		var digest string
		for id, r := range t.NodeReceipts {
			state := t.NodeStates[id]
			if (state != "PASSED" && state != "FAILED") || !r.matchesNode(id, plan) ||
				(digest != "" && digest != r.PlanDigest) || (archive != "" && archive != r.SourceArchiveDigest) || seen[r.ContentDigest] {
				return CheckTiming{}, errCheckClock
			}
			digest, archive = r.PlanDigest, r.SourceArchiveDigest
			seen[r.ContentDigest] = true
		}
	}
	return out, nil
}

func (r CheckNodeReceipt) matchesNode(id string, plan devops.VerificationPlan) bool {
	return slices.ContainsFunc(plan.Graph.Nodes, func(n devops.VerificationNode) bool { return n.Key() == id && n.NodeID == r.NodeID && n.Task == r.Task }) &&
		r.ToolchainImageDigest == plan.ToolchainImageDigest && r.PlanDigest != "" &&
		(r.PlanDigest == plan.PlanDigest || r.PlanDigest == plan.ReservationDigestV1()) &&
		devops.ValidateDigest("sourceArchiveDigest", r.SourceArchiveDigest) == nil && devops.ValidateDigest("contentDigest", r.ContentDigest) == nil
}

func (t CheckTaskTiming) matchesPlan(plan devops.VerificationPlan) bool {
	v := t.Verification
	if plan.Waves == nil {
		return t.NodeStates == nil && t.NodeTimings == nil && (v == nil || v.Waves == nil)
	}
	if t.Stage != devops.PipelineRunStageVerify {
		return t.NodeStates == nil
	}
	if v != nil {
		if !v.MatchesPlan(plan) {
			return false
		}
		for _, step := range v.Steps {
			state, recorded := t.NodeStates[step.key()]
			if step.Conclusion == "NOT_RUN" && recorded || step.Conclusion != "NOT_RUN" && state != step.Conclusion {
				return false
			}
		}
	}
	for id, clock := range t.NodeTimings {
		state, ok := t.NodeStates[id]
		if !ok || (state == "RESERVED") != (clock.SettledAt == nil) {
			return false
		}
	}
	known := 0
	for _, node := range plan.Graph.Nodes {
		id := node.Key()
		state, ok := t.NodeStates[id]
		if !ok {
			continue
		}
		known++
		switch state {
		case "RESERVED", "PASSED", "FAILED", "CANCELLED":
		default:
			return false
		}
		next, timed := t.NodeTimings[id]
		if node.Script != nil {
			_, signed := t.NodeReceipts[id]
			if !timed || signed != (state == "PASSED" || state == "FAILED") {
				return false
			}
		}
		for _, need := range node.Needs {
			if t.NodeStates[need] != "PASSED" {
				return false
			}
			first, haveFirst := t.NodeTimings[need]
			if haveFirst && timed && first.SettledAt.After(next.ReservedAt) {
				return false
			}
		}
	}
	return known == len(t.NodeStates)
}

// MeasureCheck uses a single run snapshot. It never extrapolates from the
// current time, a replay, a later merge or deployment. Only a contiguous
// closed sequence can account for the full check. Command spans can include
// remote waits and are not a measure of occupied executor slots.
func MeasureCheck(run devops.PipelineRun, windows []CheckTaskWindow) (CheckTiming, error) {
	if devops.ValidatePipelineRun(run) != nil || len(windows) > 300 {
		return CheckTiming{}, errCheckClock
	}
	out := CheckTiming{Scope: run.Scope, ProjectID: run.ProjectID, PipelineID: run.PipelineID, RunID: run.ID, InputDigest: run.InputDigest,
		CheckState: run.Status.State, StartedAt: run.CreatedAt, CompletedAt: run.Status.CompletedAt, Coverage: "OPEN",
		Tasks: make([]CheckTaskTiming, 0, len(windows))}
	if out.CompletedAt != nil {
		us, ok := checkInterval(out.StartedAt, *out.CompletedAt)
		if !ok {
			return CheckTiming{}, errCheckClock
		}
		out.ElapsedUs = &us
		out.Coverage = "MISSING"
		if len(windows) > 0 {
			out.Coverage = "PARTIAL"
		}
	}
	stages := devops.PipelineRunStages()
	current := slices.Index(stages, run.Status.Stage)
	stage, attempt := 0, 0
	end := run.CreatedAt
	continuous := true
	var taskUs int64
	for i, window := range windows {
		next := slices.Index(stages, window.Stage)
		if next <= 0 || next > current || next < stage || window.Attempt < 1 || window.Attempt > 100 ||
			(next == stage && window.Attempt <= attempt) || window.StartedAt.Before(end) ||
			(out.CompletedAt != nil && window.StartedAt.After(*out.CompletedAt)) {
			return CheckTiming{}, errCheckClock
		}
		if v := window.Verification; v != nil {
			if window.Stage != devops.PipelineRunStageVerify || window.CompletedAt == nil ||
				(i+1 < len(windows) && windows[i+1].Stage == window.Stage) ||
				(run.Status.State == devops.PipelineRunSucceeded && v.Conclusion != "PASSED") ||
				(i+1 < len(windows) && v.Conclusion == "CANCELLED") || !v.valid() {
				return CheckTiming{}, errCheckClock
			}
		}
		sinceStart, ok := checkInterval(out.StartedAt, window.StartedAt)
		if !ok {
			return CheckTiming{}, errCheckClock
		}
		if i == 0 && window.Stage == devops.PipelineRunStageFetch && window.Attempt == 1 {
			out.FirstClaimUs = &sinceStart
		}
		if next != stage {
			if next != stage+1 {
				continuous = false
			}
			attempt = 0
		}
		if window.Attempt != attempt+1 || window.Reclaimed {
			continuous = false
		}
		stage, attempt = next, window.Attempt

		task := CheckTaskTiming{CheckTaskWindow: window}
		if !task.measureNodes(out.CompletedAt) {
			return CheckTiming{}, errCheckClock
		}
		if s := window.Snapshot; s != nil {
			if window.Stage != devops.PipelineRunStageFetch || run.Status.Stage == devops.PipelineRunStageFetch || window.CompletedAt == nil ||
				(i+1 < len(windows) && windows[i+1].Stage == window.Stage) || !s.matches(run) {
				return CheckTiming{}, errCheckClock
			}
			checkout := devops.ResolveCheckout(run.MergeTrial != nil)
			task.Checkout = &checkout
		}
		if window.CompletedAt != nil {
			end = *window.CompletedAt
			us, ok := checkInterval(window.StartedAt, end)
			if !ok || (out.CompletedAt != nil && end.After(*out.CompletedAt)) {
				return CheckTiming{}, errCheckClock
			}
			task.ElapsedUs = &us
			taskUs += us
		} else {
			if i != len(windows)-1 {
				return CheckTiming{}, errCheckClock
			}
			continuous = false
		}
		out.Tasks = append(out.Tasks, task)
	}
	if continuous && out.CompletedAt != nil && out.FirstClaimUs != nil && stage == current && end.Equal(*out.CompletedAt) {
		gap := *out.ElapsedUs - *out.FirstClaimUs - taskUs
		out.Coverage = "COMPLETE"
		out.TaskUs = &taskUs
		out.GapUs = &gap
	}
	return out, nil
}

// measureNodes runs after step and wave validation. Nodes never contribute
// a second time to the enclosing command's duration or coverage.
func (task *CheckTaskTiming) measureNodes(runEnd *time.Time) bool {
	nodes := task.NodeTimings
	if nodes == nil {
		return true
	}
	v := task.Verification
	if task.Stage != devops.PipelineRunStageVerify || len(nodes) == 0 || len(nodes) > devops.MaxVerificationNodes || (v != nil && v.Waves == nil) {
		return false
	}
	end := task.CompletedAt
	if end == nil {
		end = runEnd
	}
	task.NodeTimings = make(map[string]CheckNodeTiming, len(nodes))
	for kind, node := range nodes {
		if _, ok := devops.VerificationStepForKey(kind); !ok {
			return false
		}
		if _, ok := checkInterval(task.StartedAt, node.ReservedAt); !ok || (end != nil && node.ReservedAt.After(*end)) || node.ElapsedUs != nil {
			return false
		}
		if node.SettledAt != nil {
			us, ok := checkInterval(node.ReservedAt, *node.SettledAt)
			if !ok || (end != nil && node.SettledAt.After(*end)) {
				return false
			}
			node.ElapsedUs = &us
		}
		task.NodeTimings[kind] = node
	}
	if v == nil {
		return true
	}
	matched := 0
	for _, step := range v.Steps {
		if n, ok := nodes[step.key()]; ok {
			if n.SettledAt == nil || step.Conclusion == "NOT_RUN" {
				return false
			}
			matched++
		}
	}
	if matched != len(nodes) {
		return false
	}
	if len(v.Steps) == 2 && len(v.Waves) == 2 && len(nodes) == 2 {
		first := nodes[v.Waves[0][0]]
		second := nodes[v.Waves[1][0]]
		return !first.SettledAt.After(second.ReservedAt)
	}
	return true
}

func checkInterval(start, end time.Time) (int64, bool) {
	us := end.UnixMicro() - start.UnixMicro()
	return us, !end.IsZero() && end.Location() == time.UTC && end.Nanosecond()%1000 == 0 &&
		!end.Before(start) && us >= 0 && uint64(us) <= devops.MaximumContractInteger
}
