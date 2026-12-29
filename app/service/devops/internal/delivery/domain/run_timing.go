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
	Conclusion string `json:"conclusion"`
}

func (v CheckVerification) valid() bool {
	steps := devops.FixedVerificationSteps()
	if len(v.Steps) != 2 || len(steps) != 2 || v.Steps[0].VerificationStep != steps[0] || v.Steps[1].VerificationStep != steps[1] {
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
	Task                 devops.TaskVersion `json:"task"`
	PlanDigest           string             `json:"planDigest"`
	ToolchainImageDigest string             `json:"toolchainImageDigest"`
	SourceArchiveDigest  string             `json:"sourceArchiveDigest"`
	ContentDigest        string             `json:"contentDigest"`
}

// CheckTaskWindow spans a durable command, from its first claim to the
// recorded result. Reclaiming a lease does not create a new attempt.
type CheckTaskWindow struct {
	Stage           devops.PipelineRunStage                          `json:"stage"`
	Attempt         int                                              `json:"attempt"`
	StartedAt       time.Time                                        `json:"startedAt"`
	CompletedAt     *time.Time                                       `json:"completedAt,omitempty"`
	Reclaimed       bool                                             `json:"reclaimed"`
	Snapshot        *CheckSourceSnapshot                             `json:"snapshot,omitempty"`
	Verification    *CheckVerification                               `json:"verification,omitempty"`
	NodeReceipts    map[devops.VerificationStepKind]CheckNodeReceipt `json:"nodeReceipts,omitempty"`
	NodeStates      map[devops.VerificationStepKind]string           `json:"nodeStates,omitempty"`
	ReportConfirmed bool                                             `json:"reportConfirmed,omitempty"`
	NodeTimings     map[devops.VerificationStepKind]CheckNodeTiming  `json:"nodeTimings,omitempty"`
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
	Execution    *CheckExecution         `json:"execution,omitempty"`
	Scope        devops.ResourceScope    `json:"scope"`
	ProjectID    devops.ResourceID       `json:"projectId"`
	PipelineID   devops.ResourceID       `json:"pipelineId"`
	RunID        devops.ResourceID       `json:"runId"`
	InputDigest  string                  `json:"inputDigest"`
	CheckState   devops.PipelineRunState `json:"checkState"`
	StartedAt    time.Time               `json:"startedAt"`
	CompletedAt  *time.Time              `json:"completedAt,omitempty"`
	ElapsedUs    *int64                  `json:"elapsedUs,omitempty"`
	FirstClaimUs *int64                  `json:"firstClaimUs,omitempty"`
	TaskUs       *int64                  `json:"taskUs,omitempty"`
	GapUs        *int64                  `json:"gapUs,omitempty"`
	Coverage     string                  `json:"coverage"`
	Tasks        []CheckTaskTiming       `json:"tasks"`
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
		if !t.matchesWaves(plan.Waves) {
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

func (r CheckNodeReceipt) matchesNode(id devops.VerificationStepKind, plan devops.VerificationPlan) bool {
	return r.Task.ID == string(id) && slices.ContainsFunc(plan.Graph.Nodes, func(n devops.VerificationNode) bool { return n.Task == r.Task }) &&
		r.ToolchainImageDigest == plan.ToolchainImageDigest && r.PlanDigest != "" &&
		(r.PlanDigest == plan.PlanDigest || r.PlanDigest == plan.ReservationDigestV1()) &&
		devops.ValidateDigest("sourceArchiveDigest", r.SourceArchiveDigest) == nil && devops.ValidateDigest("contentDigest", r.ContentDigest) == nil
}

func (t CheckTaskTiming) matchesWaves(waves [][]string) bool {
	v := t.Verification
	if waves == nil {
		return t.NodeStates == nil && t.NodeTimings == nil && (v == nil || v.Waves == nil)
	}
	if t.Stage != devops.PipelineRunStageVerify {
		return t.NodeStates == nil
	}
	if v != nil {
		if !slices.EqualFunc(v.Waves, waves, slices.Equal[[]string]) {
			return false
		}
		for _, step := range v.Steps {
			state, recorded := t.NodeStates[step.Kind]
			if step.Conclusion == "NOT_RUN" && recorded || step.Conclusion != "NOT_RUN" && state != step.Conclusion {
				return false
			}
		}
	}
	for id, state := range t.NodeStates {
		if id != devops.VerificationStepGoTest && id != devops.VerificationStepGoVet {
			return false
		}
		switch state {
		case "RESERVED", "PASSED", "FAILED", "CANCELLED":
		default:
			return false
		}
	}
	for id, clock := range t.NodeTimings {
		state, ok := t.NodeStates[id]
		if !ok || (state == "RESERVED") != (clock.SettledAt == nil) {
			return false
		}
	}
	if len(waves) == 2 {
		before := devops.VerificationStepKind(waves[0][0])
		after := devops.VerificationStepKind(waves[1][0])
		if _, reserved := t.NodeStates[after]; reserved {
			if t.NodeStates[before] != "PASSED" {
				return false
			}
			first, haveFirst := t.NodeTimings[before]
			next, haveNext := t.NodeTimings[after]
			if haveFirst && haveNext && first.SettledAt.After(next.ReservedAt) {
				return false
			}
		}
	}
	return true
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
	if task.Stage != devops.PipelineRunStageVerify || len(nodes) == 0 || len(nodes) > 2 || (v != nil && v.Waves == nil) {
		return false
	}
	end := task.CompletedAt
	if end == nil {
		end = runEnd
	}
	task.NodeTimings = make(map[devops.VerificationStepKind]CheckNodeTiming, len(nodes))
	for kind, node := range nodes {
		if kind != devops.VerificationStepGoTest && kind != devops.VerificationStepGoVet {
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
	for _, step := range v.Steps {
		if n, ok := nodes[step.Kind]; ok && (n.SettledAt == nil || step.Conclusion == "NOT_RUN") {
			return false
		}
	}
	if len(v.Waves) == 2 && len(nodes) == 2 {
		first := nodes[devops.VerificationStepKind(v.Waves[0][0])]
		second := nodes[devops.VerificationStepKind(v.Waves[1][0])]
		return !first.SettledAt.After(second.ReservedAt)
	}
	return true
}

func checkInterval(start, end time.Time) (int64, bool) {
	us := end.UnixMicro() - start.UnixMicro()
	return us, !end.IsZero() && end.Location() == time.UTC && end.Nanosecond()%1000 == 0 &&
		!end.Before(start) && us >= 0 && uint64(us) <= devops.MaximumContractInteger
}
