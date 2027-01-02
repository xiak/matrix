package runadmission

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sort"
	"sync"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
	iam "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
)

type DevelopmentRecord struct {
	RequirementTitle         string
	LatestRequirementVersion uint64
	OutdatedRepair           bool
	LatestRepair             *DevelopmentRecord
	Task                     domain.DevelopmentTask
	Tests                    *domain.TaskVerification
	Merge                    *domain.TaskMerge
	Key, Request             string
}
type developmentTransaction interface {
	TaskInvocation(context.Context, devops.ResourceID, devops.ResourceID) (string, string, error)
	SelectedDevelopmentRecords(context.Context, domain.DevelopmentRoute, []string) ([]DevelopmentRecord, error)
	LoadWorkflows(context.Context, devops.ResourceID, []string) (map[string]domain.WorkflowInstance, error)
	DevelopmentChecks(context.Context, devops.ResourceID, []devops.ResourceID) ([]devops.PipelineRun, error)
	DevelopmentReplays(context.Context, devops.ResourceID, []devops.ResourceID) ([]devops.PipelineRun, error)
	WorkflowTransaction
	ReviewRecords(context.Context, domain.DevelopmentRoute, string) ([]DevelopmentRecord, error)
	PreviousTaskTest(context.Context, domain.DevelopmentRoute, string) (domain.TaskTestEvent, bool, error)
	AppendTaskTest(context.Context, domain.DevelopmentTask, domain.TaskTestEvent, string, string) error
	PlanEntries(context.Context, domain.DevelopmentRoute) ([]PlanEntry, error)
	AppendPlan(context.Context, domain.DevelopmentRoute, PlanEntry, string) error
	AppendTaskMerge(context.Context, domain.DevelopmentTask, domain.TaskMerge) error
	DevelopmentRecords(context.Context, domain.DevelopmentRoute, string) ([]DevelopmentRecord, error)
	AppendDevelopment(context.Context, DevelopmentRecord, string) error
	DevelopmentRequirement(context.Context, domain.DevelopmentRoute, string) (domain.Requirement, error)
}
type DevelopmentGit interface {
	Review(context.Context, devops.SourceConnection, domain.DevelopmentTask) (domain.TaskReview, error)
	Prepare(context.Context, devops.SourceConnection, domain.DevelopmentTask) (string, string, error)
	Apply(context.Context, devops.SourceConnection, domain.DevelopmentTask) (string, uint64, error)
}

// TaskRoute is private operator input. A project read receipt can identify a
// member before their first visit to this replica. It is never task content.
type TaskRoute struct {
	domain.DevelopmentRoute
	ProjectReadDecisionID string `json:"projectReadDecisionId,omitempty"`
}

type taskMember struct {
	tenant  devops.TenantID
	project devops.ResourceID
	owner   string
}

type Development struct {
	mu        sync.RWMutex
	receipts  map[taskMember]string
	admission *Usecase
	routes    []domain.DevelopmentRoute
	git       DevelopmentGit
	reader    MergeRequestReader
}

func NewDevelopment(u *Usecase, routes []TaskRoute, git DevelopmentGit, reader MergeRequestReader) (*Development, error) {
	if u == nil || git == nil || reader == nil || len(routes) == 0 || len(routes) > 256 {
		return nil, ErrInvalidArgument
	}
	s := &Development{admission: u, git: git, reader: reader, receipts: make(map[taskMember]string, len(routes))}
	for _, r := range routes {
		k := taskMember{r.Tenant, r.Project, r.Owner}
		if _, seen := s.receipts[k]; seen || !r.Valid() || r.ProjectReadDecisionID != "" && iam.ValidateID("decisionId", r.ProjectReadDecisionID) != nil {
			return nil, ErrInvalidArgument
		}
		s.receipts[k] = r.ProjectReadDecisionID
		s.routes = append(s.routes, r.DevelopmentRoute)
	}
	return s, nil
}

// The pipeline's actual state and its acknowledgment by the workflow are
// separate facts. A finished run can still be waiting for the workflow.
type DevelopmentCheck struct {
	version     uint64
	State       devops.PipelineRunState `json:"checkState"`
	Input       string                  `json:"inputDigest"`
	Revision    string                  `json:"revisionDigest"`
	StartedAt   time.Time               `json:"startedAt"`
	CompletedAt *time.Time              `json:"completedAt,omitempty"`
	Issue       *domain.CheckIssue      `json:"issue,omitempty"`
}

// RecentTaskReplays bounds both the query and additional run grants per
// invoked node. These observations never participate in workflow decisions.
const RecentTaskReplays = 3

type DevelopmentReplay struct {
	Run    devops.ResourceID `json:"runId"`
	Source devops.ResourceID `json:"replayOfRunId"`
	DevelopmentCheck
}

type DevelopmentRun struct {
	// A hint for If-Match only. Run control always reauthorizes the POST.
	ReplayVersion uint64              `json:"replayVersion,omitempty"`
	Replays       []DevelopmentReplay `json:"replays,omitempty"`
	Name          string              `json:"name"`
	Check         *DevelopmentCheck   `json:"check,omitempty"`
	Node          string              `json:"nodeId"`
	Pipeline      devops.ResourceID   `json:"pipelineId"`
	domain.WorkflowStep
}

// TaskWorkflowTrace is the MR-specific public projection. No ticket payload,
// authorization decision, external account or executor message is included.
type TaskWorkflowTrace struct {
	Version uint64                `json:"version"`
	Start   domain.WorkflowStart  `json:"start"`
	Graph   domain.WorkflowGraph  `json:"graph"`
	Events  []TaskWorkflowReceipt `json:"events"`
}
type TaskWorkflowReceipt struct {
	Sequence int                     `json:"sequence"`
	Kind     string                  `json:"kind"`
	Node     string                  `json:"nodeId"`
	At       time.Time               `json:"recordedAt"`
	Run      devops.ResourceID       `json:"runId,omitempty"`
	Input    string                  `json:"inputDigest,omitempty"`
	Outcome  devops.PipelineRunState `json:"outcome,omitempty"`
	Reason   string                  `json:"reason,omitempty"`
}

func taskTrace(i domain.WorkflowInstance) *TaskWorkflowTrace {
	h := &TaskWorkflowTrace{Version: i.Version, Start: i.Start, Graph: i.ExecutionGraph(), Events: make([]TaskWorkflowReceipt, len(i.Events))}
	for j, e := range i.Events {
		h.Events[j] = TaskWorkflowReceipt{
			Sequence: e.Sequence, Kind: e.Kind, Node: e.Node, At: e.At,
			Run: e.Run, Input: e.Input, Outcome: e.Outcome, Reason: e.Reason,
		}
	}
	return h
}

type DevelopmentView struct {
	Trace                    *TaskWorkflowTrace `json:"workflowTrace,omitempty"`
	RequirementTitle         string             `json:"requirementTitle,omitempty"`
	LatestRequirementVersion uint64             `json:"latestRequirementVersion,omitempty"`
	Defect                   *DefectProgress    `json:"defect,omitempty"`
	domain.DevelopmentTask
	TestStatus   string                   `json:"testStatus,omitempty"`
	TestReviewer string                   `json:"testReviewerId,omitempty"`
	TestedAt     time.Time                `json:"testUpdatedAt,omitzero"`
	Tests        *domain.TaskVerification `json:"tests,omitempty"`
	Merge        *domain.TaskMerge        `json:"merge,omitempty"`
	Instance     string                   `json:"instanceId,omitempty"`
	StateOfFlow  string                   `json:"workflowState,omitempty"`
	Runs         []DevelopmentRun         `json:"runs,omitempty"`
}
type DevelopmentPage struct {
	Actors         []port.ProjectActor    `json:"actors,omitempty"`
	GitLab         *devops.GitLabWeb      `json:"gitLab,omitempty"`
	Testing        bool                   `json:"testing,omitempty"`
	Reviewers      []string               `json:"reviewerIds,omitempty"`
	Plan           domain.DevelopmentPlan `json:"plan"`
	CanDevelop     bool                   `json:"canDevelop"`
	CanRequestTest bool                   `json:"canRequestTest"`
	CanPlan        bool                   `json:"canPlan"`
	Assignees      []string               `json:"assigneeIds"`
	Scope          devops.ResourceScope   `json:"scope"`
	Project        devops.ResourceID      `json:"projectId"`
	Owner          string                 `json:"ownerId"`
	Repository     string                 `json:"repositoryPath"`
	Target         string                 `json:"targetBranch"`
	Workflow       string                 `json:"workflowName"`
	Items          []DevelopmentView      `json:"items"`
}
type developmentAccess struct {
	route      domain.DevelopmentRoute
	connection devops.SourceConnection
	binding    devops.RepositoryBinding
	definition domain.WorkflowDefinition
	decision   string
}
type TaskAuthorization func(iam.Action, iam.ResourceKind, devops.ResourceID) (port.Authorization, error)

func grant(a port.Authorization, auth TaskAuthorization, action iam.Action, kind iam.ResourceKind, id devops.ResourceID) (string, error) {
	d, err := auth(action, kind, id)
	if errors.Is(err, port.ErrActionDenied) {
		return "", port.ErrPermissionDenied
	}
	if err != nil {
		return "", err
	}
	if d.Subject != a.Subject || d.RequestID != a.RequestID || d.TenantID != a.TenantID || d.CorrelationID != a.CorrelationID || d.TraceParent != a.TraceParent || d.DecisionID == a.DecisionID ||
		port.ValidateAuthorizationForRequest(d, action, kind, id) != nil {
		return "", port.ErrAuthorizationUnavailable
	}
	return d.DecisionID, nil
}

// The owner may request testing with edit alone. Branch creation,
// assignment and MR submission additionally require the start grant.
// Commands always obtain a fresh decision, never a hint from a prior read.
func developmentGrants(a port.Authorization, auth TaskAuthorization, project devops.ResourceID) (edit bool, startDecision string, err error) {
	if _, err := grant(a, auth, iam.ActionDevOpsRequirementEdit, iam.ResourceDevOpsProject, project); err != nil {
		return false, "", err
	}
	startDecision, err = grant(a, auth, iam.ActionDevOpsReleaseStart, iam.ResourceDevOpsProject, project)
	return true, startDecision, err
}

func (s *Development) access(ctx context.Context, p devops.ResourceID, a port.Authorization, auth TaskAuthorization, write bool) (x developmentAccess, err error) {
	if s == nil || auth == nil || a.Subject.Kind != devops.SubjectUser || port.ValidateAuthorizationForRequest(a, iam.ActionDevOpsProjectRead, iam.ResourceDevOpsProject, p) != nil {
		return x, port.ErrPermissionDenied
	}
	for _, r := range s.routes {
		if r.Owner == a.Subject.ID && r.Project == p && r.Tenant == a.TenantID {
			x.route = r
			break
		}
	}
	r := x.route
	if r.Owner == "" {
		return x, port.ErrPermissionDenied
	}
	if _, err = grant(a, auth, iam.ActionDevOpsRequirementRead, iam.ResourceDevOpsProject, p); err != nil {
		return x, err
	}
	if write {
		if s.admission.config.SalesClosed {
			return x, ErrPreconditionFailed
		}
		if _, x.decision, err = developmentGrants(a, auth, p); err != nil {
			return x, err
		}
	}
	err = s.admission.workflowTx(ctx, r.Tenant, func(t WorkflowTransaction, _ time.Time) error {
		c, b, err := loadGitLab(ctx, t, devops.ResourceScope{TenantID: r.Tenant}, p, r.Source, r.Repository)
		if err != nil {
			return err
		}
		d, ok, err := t.ActiveWorkflow(ctx, p, r.Workflow)
		if err != nil {
			return err
		}
		if !ok || d.Digest != r.Digest || c.Spec.GitLabAccess != "" || d.Subject != "CHANGE" {
			return ErrPreconditionFailed
		}
		x.connection, x.binding, x.definition = c, b, d
		return nil
	})
	if err != nil {
		return x, err
	}
	if _, err = grant(a, auth, iam.ActionDevOpsRepositoryBindingRead, iam.ResourceRepositoryBinding, x.binding.Metadata.ID); err != nil {
		return x, err
	}
	for _, id := range x.definition.Graph.Pipelines() {
		if _, err = grant(a, auth, iam.ActionDevOpsPipelineRead, iam.ResourcePipeline, id); err != nil {
			return x, err
		}
	}
	// Remember only the project read receipt of a configured member. IAM
	// rechecks it for each viewer. No names, grants or sessions are cached.
	s.mu.Lock()
	s.receipts[taskMember{r.Tenant, p, r.Owner}] = a.DecisionID
	s.mu.Unlock()
	return x, nil
}

// Recheck frozen authorities inside each serializable write. IAM and remote
// Git operations always happen outside the transaction retry loop.
func (x developmentAccess) verify(ctx context.Context, t WorkflowTransaction, write bool) error {
	r := x.route
	c, b, err := loadGitLab(ctx, t, x.connection.Metadata.Scope, r.Project, r.Source, r.Repository)
	if err != nil {
		return err
	}
	d, ok, err := t.ActiveWorkflow(ctx, r.Project, r.Workflow)
	if err != nil {
		return err
	}
	if !ok || d.Digest != r.Digest || domain.SourceSpecDigest(c.Spec) != domain.SourceSpecDigest(x.connection.Spec) || c.Spec.GitLabAccess != "" || b.Metadata.ID != x.binding.Metadata.ID || b.ContentDigest != x.binding.ContentDigest {
		return domain.ErrFlowConflict
	}
	if !write {
		return nil
	}
	acts, err := t.LoadMatchingActiveRevisions(ctx, b.Metadata.ID, b.ContentDigest)
	if err != nil {
		return err
	}
	targets := map[devops.ResourceID]devops.PipelineRevisionReference{}
	for _, a := range acts {
		if a.Pipeline.ActiveRevision != nil {
			targets[a.Pipeline.Metadata.ID] = *a.Pipeline.ActiveRevision
		}
	}
	if !d.SupportsChange(targets) {
		return ErrPreconditionFailed
	}
	return nil
}
func latestTasks(rows []DevelopmentRecord) []DevelopmentRecord {
	tasks := []DevelopmentRecord{}
	for j, r := range rows {
		if j+1 == len(rows) || r.Task.ID != rows[j+1].Task.ID {
			tasks = append(tasks, r)
		}
	}
	sort.SliceStable(tasks, func(i, j int) bool { return tasks[i].Task.Updated.After(tasks[j].Task.Updated) })
	return tasks
}

// RunTaskRequirement identifies the version assigned to the task. It is
// independent of the changes explicitly admitted to a requirement revision.
type RunTaskRequirement struct {
	ID            string `json:"id"`
	Version       uint64 `json:"version"`
	Title         string `json:"title"`
	LatestVersion uint64 `json:"latestVersion"`
}

// WorkflowTask is optional even when the caller can read the entire workflow.
type WorkflowTask struct {
	Requirement *RunTaskRequirement `json:"requirement,omitempty"`
	ID          string              `json:"id"`
	Title       string              `json:"title"`
	Instance    string              `json:"instanceId"`
}

type RunTask struct {
	WorkflowTask
	Node string `json:"nodeId"`
}

func (s *Development) TaskForRun(ctx context.Context, p devops.ResourceID, a port.Authorization, run, pipeline devops.ResourceID, input string, auth TaskAuthorization) *RunTask {
	if s == nil || port.ValidateAuthorizationForRequest(a, iam.ActionDevOpsProjectRead, iam.ResourceDevOpsProject, p) != nil ||
		devops.ValidatePipelineRunID("runId", run) != nil || auth == nil {
		return nil
	}
	var instance, id string
	err := s.admission.workflowTx(ctx, a.TenantID, func(tx WorkflowTransaction, _ time.Time) error {
		t, ok := tx.(developmentTransaction)
		if !ok {
			return ErrPreconditionFailed
		}
		var e error
		instance, id, e = t.TaskInvocation(ctx, p, run)
		return e
	})
	if err != nil {
		return nil
	}
	d := s.taskForExecution(ctx, p, a, instance, id, auth)
	if d == nil {
		return nil
	}
	for _, check := range d.Runs {
		if check.Run == run && check.Pipeline == pipeline && check.Check != nil && check.Check.Input == input {
			return &RunTask{WorkflowTask: d.workflowTask(), Node: check.Node}
		}
	}
	return nil
}

// TaskForInstance also works for a workflow blocked before its first invocation.
func (s *Development) TaskForInstance(ctx context.Context, p devops.ResourceID, a port.Authorization, instance, candidate, digest string, revision uint64, auth TaskAuthorization) *WorkflowTask {
	d := s.taskForExecution(ctx, p, a, instance, candidate, auth)
	if d == nil || d.Trace.Start.Digest != digest || d.Trace.Start.Revision != revision {
		return nil
	}
	link := d.workflowTask()
	return &link
}

func (s *Development) taskForExecution(ctx context.Context, p devops.ResourceID, a port.Authorization, instance, id string, auth TaskAuthorization) *DevelopmentView {
	if s == nil || !domain.ValidWorkflowInstanceID(instance) || !domain.ValidDevelopmentID(id) || auth == nil ||
		port.ValidateAuthorizationForRequest(a, iam.ActionDevOpsProjectRead, iam.ResourceDevOpsProject, p) != nil {
		return nil
	}
	// Reuse the task reader for assignment, the frozen trigger and graph,
	// and grants on every sibling run. Never probe the source provider.
	x, err := s.access(ctx, p, a, auth, false)
	if err != nil {
		return nil
	}
	page, err := s.read(ctx, x, a, id, auth, taskRead{})
	if err != nil || len(page.Items) != 1 {
		return nil
	}
	d := &page.Items[0]
	if d.ID != id || d.Instance != instance || d.Trace == nil || d.Trace.Start.ID != instance {
		return nil
	}
	if d.Requirement != "" {
		if !domain.ValidRequirementID(d.Requirement) || !domain.ValidRequirementTitle(d.RequirementTitle) ||
			d.RequirementVersion == 0 || d.LatestRequirementVersion < d.RequirementVersion ||
			d.LatestRequirementVersion > devops.MaximumContractInteger {
			return nil
		}
		if _, err := grant(a, auth, iam.ActionDevOpsRequirementRead, iam.ResourceDevOpsProject, p); err != nil {
			return nil
		}
	}
	return d
}

func (d *DevelopmentView) workflowTask() WorkflowTask {
	link := WorkflowTask{ID: d.ID, Title: d.Title, Instance: d.Instance}
	if d.Requirement != "" {
		link.Requirement = &RunTaskRequirement{ID: d.Requirement, Version: d.RequirementVersion, Title: d.RequirementTitle, LatestVersion: d.LatestRequirementVersion}
	}
	return link
}

func (s *Development) Read(ctx context.Context, p devops.ResourceID, a port.Authorization, id string, auth TaskAuthorization) (DevelopmentPage, error) {

	if id != "" && !domain.ValidDevelopmentID(id) {
		return DevelopmentPage{}, domain.ErrDevelopment
	}
	x, err := s.access(ctx, p, a, auth, false)
	if err != nil {
		return DevelopmentPage{}, err
	}
	page, err := s.read(ctx, x, a, id, auth, taskRead{withReplays: id != ""})
	if err != nil {
		return DevelopmentPage{}, err
	}
	// Planning eligibility also determines whose tasks are visible. Keep
	// list scope intact when a write grant has been withdrawn.
	if !s.admission.config.SalesClosed {
		edit, _, err := developmentGrants(a, auth, p)
		page.CanRequestTest, page.CanDevelop = edit, err == nil
		// Reading an invocation, editing a task and replaying that exact run
		// are independent grants. A failed optional probe leaves it read-only.
		if id != "" && page.Items[0].Merge == nil {
			for j := range page.Items[0].Runs {
				run := &page.Items[0].Runs[j]
				if run.Check == nil || run.Check.CompletedAt == nil || run.State != string(run.Check.State) {
					continue
				}
				if _, e := grant(a, auth, iam.ActionDevOpsRunReplay, iam.ResourcePipelineRun, run.Run); e == nil {
					run.ReplayVersion = run.Check.version
				}
			}
		}
	}
	if !page.CanRequestTest {
		page.Reviewers = nil
	}
	return page, nil
}

// TaskReviewStatus binds the provider observation to the viewer and the
// checked commit. No replacement SHA or unaccepted merge receipt is returned.
type TaskReviewStatus struct {
	Scope          devops.ResourceScope `json:"scope"`
	Project        devops.ResourceID    `json:"projectId"`
	Viewer         string               `json:"ownerId"`
	ID             string               `json:"id"`
	Binding        devops.ResourceID    `json:"bindingId"`
	BindingDigest  string               `json:"bindingDigest"`
	SourceDigest   string               `json:"sourceDigest"`
	WorkflowDigest string               `json:"workflowDigest"`
	MR             uint64               `json:"mergeRequest"`
	Head           string               `json:"headCommit"`
	State          string               `json:"state"`
	MergeCheck     string               `json:"mergeCheck,omitempty"`
	CheckedAt      time.Time            `json:"checkedAt"`
}

func (s *Development) Review(ctx context.Context, p devops.ResourceID, a port.Authorization, id string, auth TaskAuthorization) (TaskReviewStatus, error) {
	var zero TaskReviewStatus
	if !domain.ValidDevelopmentID(id) {
		return zero, domain.ErrDevelopment
	}
	// Reuse the task detail's visibility and per-run decisions. No network
	// request runs inside a retried transaction.
	load := func(viewer port.Authorization) (domain.DevelopmentTask, devops.SourceConnection, error) {
		x, err := s.access(ctx, p, viewer, auth, false)
		if err != nil {
			return domain.DevelopmentTask{}, devops.SourceConnection{}, err
		}
		if _, err := grant(viewer, auth, iam.ActionDevOpsSourceConnectionRead, iam.ResourceSourceConnection, x.route.Source); err != nil {
			return domain.DevelopmentTask{}, devops.SourceConnection{}, err
		}
		page, err := s.read(ctx, x, viewer, id, auth, taskRead{})
		if err != nil {
			return domain.DevelopmentTask{}, devops.SourceConnection{}, err
		}
		row := page.Items[0]
		if row.Merge != nil || row.State != domain.TaskInReview {
			return domain.DevelopmentTask{}, devops.SourceConnection{}, domain.ErrFlowConflict
		}
		return row.DevelopmentTask, x.connection, nil
	}
	d, c, err := load(a)
	if err != nil {
		return zero, err
	}
	observed, readErr := s.git.Review(ctx, c, d)
	if ctx.Err() != nil {
		return zero, ctx.Err()
	}
	viewer, err := auth(iam.ActionDevOpsProjectRead, iam.ResourceDevOpsProject, p)
	if err != nil {
		if errors.Is(err, port.ErrActionDenied) {
			return zero, port.ErrPermissionDenied
		}
		return zero, err
	}
	if viewer.TenantID != a.TenantID || viewer.Subject != a.Subject || viewer.RequestID != a.RequestID ||
		viewer.CorrelationID != a.CorrelationID || viewer.TraceParent != a.TraceParent {
		return zero, port.ErrAuthorizationUnavailable
	}
	current, connection, err := load(viewer)
	if err != nil {
		return zero, err
	}
	if current != d || connection.Metadata.ResourceVersion != c.Metadata.ResourceVersion {
		return zero, domain.ErrFlowConflict
	}
	if readErr != nil {
		// An unavailable GitLab observation does not revoke Matrix history.
		return zero, domain.ErrDevelopmentUnavailable
	}
	state, check, err := observed.StatusFor(d)
	if err != nil {
		return zero, err
	}
	return TaskReviewStatus{Scope: c.Metadata.Scope, Project: p, Viewer: a.Subject.ID, ID: d.ID, Binding: d.Binding,
		BindingDigest: d.BindingDigest, SourceDigest: d.SourceDigest, WorkflowDigest: d.Digest, MR: d.MR, Head: d.Head,
		State: state, MergeCheck: check, CheckedAt: observed.CheckedAt}, nil
}

// PageActors resolves only people already visible in the authorized response.
// Never call IAM while holding the route lock or a delivery transaction.
func (s *Development) PageActors(ctx context.Context, names port.ProjectActors, credential string, a port.Authorization, page DevelopmentPage) []port.ProjectActor {
	if s == nil || names == nil || page.Owner != a.Subject.ID || page.Scope.TenantID != a.TenantID ||
		port.ValidateAuthorizationForRequest(a, iam.ActionDevOpsProjectRead, iam.ResourceDevOpsProject, page.Project) != nil {
		return nil
	}
	allowed := make(map[string]bool)
	var ids []string
	add := func(id string) {
		if id != "" && !allowed[id] {
			allowed[id] = true
			ids = append(ids, id)
		}
	}
	for _, row := range page.Items {
		if row.Tenant != a.TenantID || row.Project != page.Project {
			return nil
		}
		add(row.Owner)
		add(row.AssignedBy)
		add(row.TestReviewer)
		add(row.Repair.Reporter)
		if row.Tests != nil {
			for _, e := range row.Tests.Events {
				add(e.Actor)
				add(e.Reviewer)
			}
		}
	}
	if page.CanRequestTest {
		for _, id := range page.Reviewers {
			add(id)
		}
	}
	if page.CanDevelop {
		for _, id := range page.Assignees {
			add(id)
		}
	}
	return s.actorNames(ctx, names, credential, a, ids)
}

// The project preview has no picker or test history. Resolve the owners of
// its open rows only, even if the viewer can also assign tasks.
func (s *Development) WorkActors(ctx context.Context, names port.ProjectActors, credential string, a port.Authorization, summary TaskOverview) []port.ProjectActor {
	if s == nil || names == nil || summary.Work == nil || summary.Owner != a.Subject.ID || summary.Scope.TenantID != a.TenantID ||
		port.ValidateAuthorizationForRequest(a, iam.ActionDevOpsProjectRead, iam.ResourceDevOpsProject, summary.Project) != nil {
		return nil
	}
	var ids []string
	for _, row := range summary.Work.Items {
		if row.Tenant != a.TenantID || row.Project != summary.Project {
			return nil
		}
		if !slices.Contains(ids, row.Owner) {
			ids = append(ids, row.Owner)
		}
	}
	return s.actorNames(ctx, names, credential, a, ids)
}

func (s *Development) actorNames(ctx context.Context, names port.ProjectActors, credential string, a port.Authorization, ids []string) []port.ProjectActor {
	evidence := make(map[string]string)
	var participants []string
	s.mu.RLock()
	for _, id := range ids {
		decision := s.receipts[taskMember{a.TenantID, devops.ResourceID(a.Resource.ID), id}]
		if decision != "" {
			evidence[id] = decision
			participants = append(participants, id)
		}
	}
	s.mu.RUnlock()
	ctx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()
	var actors []port.ProjectActor
	for batch := range slices.Chunk(participants, 4) {
		if ctx.Err() != nil {
			break
		}
		actors = append(actors, a.ProjectActorNames(ctx, names, credential, evidence, batch...)...)
	}
	return actors
}

// PersonalTasks reads only the actor's ongoing work. A project grant and
// a candidate index hit never imply assignment, even for a planner.
func (s *Development) PersonalTasks(ctx context.Context, a port.Authorization, auth TaskAuthorization) ([]domain.PersonalTask, error) {
	p := devops.ResourceID(a.Resource.ID)
	x, err := s.access(ctx, p, a, auth, false)
	if errors.Is(err, port.ErrPermissionDenied) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	r := x.route
	r.CanPlan = false
	review := false
	if r.CanTest {
		_, e := grant(a, auth, iam.ActionDevOpsRequirementReview, iam.ResourceDevOpsProject, p)
		if e != nil && !errors.Is(e, port.ErrPermissionDenied) {
			return nil, e
		}
		review = e == nil
	}
	type candidate struct {
		item domain.PersonalTask
		task domain.DevelopmentTask
	}
	var work []candidate
	var histories map[string]domain.WorkflowInstance
	err = s.admission.workflowTx(ctx, r.Tenant, func(tx WorkflowTransaction, _ time.Time) error {
		t, ok := tx.(developmentTransaction)
		if !ok {
			return ErrPreconditionFailed
		}
		if err := x.verify(ctx, t, false); err != nil {
			return err
		}
		work = nil
		var instances []string
		read := func(testing bool) error {
			fetch := t.DevelopmentRecords
			if testing {
				fetch = t.ReviewRecords
			}
			records, err := fetch(ctx, r, "")
			if err != nil {
				return err
			}
			for _, rec := range latestTasks(records) {
				d := rec.Task
				owner := r.Execution()
				owner.Owner = d.Owner
				if !d.Matches(owner, x.binding, x.connection) || !testing && d.Owner != r.Owner || testing && !assignedTest(rec, r.Owner) {
					continue
				}
				item, ok := d.WorkFor(r.Owner, rec.Merge, rec.Tests)
				if !ok || testing != (item.State == "VERIFY") {
					continue
				}
				if d.State == domain.TaskInReview {
					instances = append(instances, d.InstanceID())
				}
				work = append(work, candidate{item, d})
			}
			return nil
		}
		if err := read(false); err != nil {
			return err
		}
		if review {
			if err := read(true); err != nil {
				return err
			}
		}
		histories, err = t.LoadWorkflows(ctx, p, instances)
		return err
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(work, func(i, j int) bool {
		a, b := work[i].item, work[j].item
		if a.Updated.Equal(b.Updated) {
			return a.ID < b.ID
		}
		return a.Updated.After(b.Updated)
	})
	// Keep IAM calls outside the retryable transaction. A concrete denial
	// omits this task, without consuming one of the twenty visible slots.
	var result []domain.PersonalTask
	for _, c := range work {
		item, d := c.item, c.task
		if d.State == domain.TaskInReview {
			i, found := histories[d.InstanceID()]
			if item.State != domain.TaskInReview && (!found || i.State != "SUCCEEDED") {
				return nil, ErrReplayConflict
			}
			if found {
				if !taskWorkflow(d, i) {
					return nil, ErrReplayConflict
				}
				if err := checkTaskRuns(i, a, auth); errors.Is(err, port.ErrPermissionDenied) {
					continue
				} else if err != nil {
					return nil, err
				}
			}
			if item.State == domain.TaskInReview {
				item.WorkflowState = "PENDING"
				if found {
					item.Instance, item.WorkflowState = i.Start.ID, i.State
					if node, _, n := i.FirstInterruption(); n > 0 {
						if node.ID == "" || node.Kind != "PIPELINE" {
							return nil, ErrReplayConflict
						}
						item.Node = node.ID
					}
				}
			}
		}
		result = append(result, item)
		if len(result) == 20 {
			break
		}
	}
	return result, nil
}

func checkTaskRuns(i domain.WorkflowInstance, a port.Authorization, auth TaskAuthorization) error {
	for _, e := range i.Events {
		if e.Kind == domain.WorkflowInvoked {
			if _, err := grant(a, auth, iam.ActionDevOpsRunRead, iam.ResourcePipelineRun, e.Run); err != nil {
				return err
			}
		}
	}
	return nil
}

// TaskOverview is scoped to the current actor. Omission means there is
// no verified queue for this actor, which is distinct from an empty queue.
type TaskOverview struct {
	Scope        devops.ResourceScope `json:"scope"`
	Project      devops.ResourceID    `json:"projectId"`
	Owner        string               `json:"ownerId"`
	Work         *DevelopmentWork     `json:"work,omitempty"`
	PendingTests *int                 `json:"pendingTests,omitempty"`
}

type DevelopmentWork struct {
	Actors     []port.ProjectActor `json:"actors,omitempty"`
	GitLab     *devops.GitLabWeb   `json:"gitLab,omitempty"`
	CanPlan    bool                `json:"canPlan"`
	Todo       int                 `json:"todo"`
	Developing int                 `json:"developing"`
	InReview   int                 `json:"inReview"`
	Merged     int                 `json:"merged"`
	Passed     int                 `json:"passed"`
	Items      []DevelopmentView   `json:"items"`
}

// The directory is already restricted to the owner's tasks and eligible
// assignments, in descending update order. Limit previews to one check batch.
// A merge receipt closes development, never proof of testing or release.
func summarizeWork(page DevelopmentPage) *DevelopmentWork {
	w := &DevelopmentWork{CanPlan: page.CanPlan, Items: []DevelopmentView{}}
	for _, item := range page.Items {
		switch {
		case item.Merge != nil:
			w.Merged++
			if item.TestStatus == "PASSED" {
				w.Passed++
			}
			continue
		case item.State == domain.TaskTodo:
			w.Todo++
		case item.State == domain.TaskInReview:
			w.InReview++
		default:
			w.Developing++
		}
		if len(w.Items) < 10 {
			w.Items = append(w.Items, item)
		}
	}
	return w
}

func (s *Development) Overview(ctx context.Context, p devops.ResourceID, a port.Authorization, auth TaskAuthorization) (TaskOverview, error) {
	var zero TaskOverview
	if auth == nil || a.List || a.Subject.Kind != devops.SubjectUser || port.ValidateAuthorizationForRequest(a, iam.ActionDevOpsProjectRead, iam.ResourceDevOpsProject, p) != nil {
		return zero, port.ErrPermissionDenied
	}
	result := TaskOverview{Scope: devops.ResourceScope{TenantID: a.TenantID}, Project: p, Owner: a.Subject.ID}
	x, err := s.access(ctx, p, a, auth, false)
	// An absent route and a concrete denial MUST look alike. Do not
	// downgrade an unavailable or inconsistent authority to an empty queue.
	if errors.Is(err, port.ErrPermissionDenied) {
		return result, nil
	}
	if err != nil {
		return zero, err
	}
	page, err := s.read(ctx, x, a, "", auth, taskRead{})
	if err != nil {
		return zero, err
	}
	result.Work = summarizeWork(page)
	if x.route.CanTest {
		if _, err = grant(a, auth, iam.ActionDevOpsRequirementReview, iam.ResourceDevOpsProject, p); errors.Is(err, port.ErrPermissionDenied) {
			return result, nil
		}
		if err != nil {
			return zero, err
		}
		tests, err := s.read(ctx, x, a, "", auth, taskRead{testing: true})
		if err != nil {
			return zero, err
		}
		pending := 0
		for _, item := range tests.Items {
			if item.TestStatus == "PENDING" {
				pending++
			}
		}
		result.PendingTests = &pending
	}
	return result, nil
}

func visibleTask(r domain.DevelopmentRoute, assignees []string, d domain.DevelopmentTask) bool {
	return slices.Contains(assignees, d.Owner) && (d.Owner == r.Owner || r.CanPlan && d.AssignedBy == r.Owner)
}

func taskWorkflow(d domain.DevelopmentTask, i domain.WorkflowInstance) bool {
	return i.Start.ID == d.InstanceID() && i.Start.Trigger == d.Trigger() && i.Start.Digest == d.Digest && i.Start.Workflow == d.Workflow
}

type WorkflowAttention struct {
	Node   string             `json:"nodeId"`
	Name   string             `json:"name"`
	State  string             `json:"state"`
	Count  int                `json:"count"`
	Reason string             `json:"reason,omitempty"`
	Issue  *domain.CheckIssue `json:"issue,omitempty"`
}

type TaskWorkflowState struct {
	Instance      string             `json:"instanceId,omitempty"`
	Attention     *WorkflowAttention `json:"attention,omitempty"`
	ID            string             `json:"id"`
	Binding       devops.ResourceID  `json:"bindingId"`
	BindingDigest string             `json:"bindingDigest"`
	MR            uint64             `json:"mergeRequest"`
	Head          string             `json:"headCommit"`
	Digest        string             `json:"workflowDigest"`
	State         string             `json:"workflowState"`
}
type TaskWorkflowStates struct {
	Scope   devops.ResourceScope `json:"scope"`
	Project devops.ResourceID    `json:"projectId"`
	Owner   string               `json:"ownerId"`
	Items   []TaskWorkflowState  `json:"items"`
}

// Only report the workflow verdict for a page of open MRs. The task's review
// state and a child run finishing cannot stand in for workflow completion.
func (s *Development) WorkflowStates(ctx context.Context, p devops.ResourceID, a port.Authorization, ids []string, auth TaskAuthorization) (TaskWorkflowStates, error) {
	var zero TaskWorkflowStates
	if len(ids) < 1 || len(ids) > 10 {
		return zero, domain.ErrDevelopment
	}
	for n, id := range ids {
		if !domain.ValidDevelopmentID(id) || slices.Contains(ids[:n], id) {
			return zero, domain.ErrDevelopment
		}
	}
	x, err := s.access(ctx, p, a, auth, false)
	if err != nil {
		return zero, err
	}
	r := x.route
	assignees := s.eligible(r)
	var tasks []domain.DevelopmentTask
	var histories map[string]domain.WorkflowInstance
	var attention map[string]*WorkflowAttention
	err = s.admission.workflowTx(ctx, r.Tenant, func(tx WorkflowTransaction, _ time.Time) error {
		t, ok := tx.(developmentTransaction)
		if !ok {
			return ErrPreconditionFailed
		}
		if err := x.verify(ctx, t, false); err != nil {
			return err
		}
		records, err := t.SelectedDevelopmentRecords(ctx, r, ids)
		if err != nil {
			return err
		}
		tasks = nil
		var instances []string
		for _, record := range latestTasks(records) {
			d := record.Task
			owner := r.Execution()
			owner.Owner = d.Owner
			if record.Merge != nil || d.State != domain.TaskInReview || !visibleTask(r, assignees, d) || !d.Matches(owner, x.binding, x.connection) {
				continue
			}
			tasks = append(tasks, d)
			instances = append(instances, d.InstanceID())
		}
		histories, err = t.LoadWorkflows(ctx, p, instances)
		if err != nil {
			return err
		}
		attention, err = workflowAttention(ctx, t, p, tasks, histories)
		return err
	})
	if err != nil {
		return zero, err
	}
	page := TaskWorkflowStates{Scope: x.binding.Metadata.Scope, Project: p, Owner: r.Owner, Items: []TaskWorkflowState{}}
	// IAM is outside the serializable snapshot. Omit only the inaccessible
	// task on a concrete denial. Fail closed on an unverifiable decision.
	for _, d := range tasks {
		state, instance := "PENDING", ""
		if i, ok := histories[d.InstanceID()]; ok {
			if err := checkTaskRuns(i, a, auth); errors.Is(err, port.ErrPermissionDenied) {
				continue
			} else if err != nil {
				return zero, err
			}
			state, instance = i.State, i.Start.ID
		}
		page.Items = append(page.Items, TaskWorkflowState{
			ID: d.ID, Binding: d.Binding, BindingDigest: d.BindingDigest, MR: d.MR, Head: d.Head,
			Digest: d.Digest, State: state, Instance: instance, Attention: attention[d.ID],
		})
	}
	return page, nil
}

// Fetch only the first interrupted run per task, in one batch in the same
// snapshot as the workflow journals. Never expose a provider payload or log.
func workflowAttention(ctx context.Context, t developmentTransaction, p devops.ResourceID, tasks []domain.DevelopmentTask, histories map[string]domain.WorkflowInstance) (map[string]*WorkflowAttention, error) {
	out := make(map[string]*WorkflowAttention)
	var ids []devops.ResourceID
	type interruption struct {
		instance string
		node     domain.WorkflowNode
		event    domain.WorkflowEvent
		item     *WorkflowAttention
	}
	pending := make(map[devops.ResourceID]interruption)
	for _, d := range tasks {
		i, ok := histories[d.InstanceID()]
		if !ok {
			continue
		}
		if !taskWorkflow(d, i) {
			return nil, ErrReplayConflict
		}
		node, event, count := i.FirstInterruption()
		if count == 0 {
			continue
		}
		if node.ID == "" || node.Kind != "PIPELINE" {
			return nil, ErrReplayConflict
		}
		item := &WorkflowAttention{Node: node.ID, Name: node.Name, Count: count, State: i.Steps[node.ID].State, Reason: event.Reason}
		out[d.ID] = item
		if event.Kind == domain.WorkflowBlocked {
			continue
		}
		if _, duplicate := pending[event.Run]; duplicate {
			return nil, ErrReplayConflict
		}
		pending[event.Run] = interruption{d.InstanceID(), node, event, item}
		ids = append(ids, event.Run)
	}
	if len(ids) == 0 {
		return out, nil
	}
	runs, err := t.DevelopmentChecks(ctx, p, ids)
	if err != nil {
		return nil, err
	}
	for _, run := range runs {
		x, ok := pending[run.ID]
		if !ok {
			return nil, ErrReplayConflict
		}
		check, err := developmentCheck(histories[x.instance], x.event, x.node, run)
		if err != nil || check.Issue == nil {
			return nil, ErrReplayConflict
		}
		x.item.Issue = check.Issue
		delete(pending, run.ID)
	}
	if len(pending) != 0 {
		return nil, ErrReplayConflict
	}
	return out, nil
}

type taskRead struct {
	testing     bool
	withReplays bool
}

func (s *Development) read(ctx context.Context, x developmentAccess, a port.Authorization, id string, auth TaskAuthorization, options taskRead) (DevelopmentPage, error) {
	testing := options.testing
	var zero DevelopmentPage
	r, p := x.route, x.route.Project
	page := DevelopmentPage{Testing: testing, Plan: domain.NewDevelopmentPlan(), CanPlan: r.CanPlan, Assignees: s.eligible(r), Scope: x.binding.Metadata.Scope, Project: p, Owner: r.Owner, Repository: x.binding.Spec.RepositoryPath, Target: x.binding.Spec.TrustedDefaultBranch, Workflow: x.definition.Name}
	if testing {
		page.CanPlan = false
		page.Assignees = []string{r.Owner}
	}
	err := s.admission.workflowTx(ctx, r.Tenant, func(tx WorkflowTransaction, _ time.Time) error {
		t, ok := tx.(developmentTransaction)
		if !ok {
			return ErrPreconditionFailed
		}
		if err := x.verify(ctx, t, false); err != nil {
			return err
		}
		fetch := t.DevelopmentRecords
		if testing {
			fetch = t.ReviewRecords
		}
		rows, err := fetch(ctx, r, id)
		if err != nil {
			return err
		}
		page.Plan, _, err = readPlan(ctx, t, r)
		if err != nil {
			return err
		}
		page.Items = []DevelopmentView{}
		for _, record := range latestTasks(rows) {
			d := record.Task
			owner := r.Execution()
			owner.Owner = d.Owner
			if !d.Matches(owner, x.binding, x.connection) {
				continue
			}
			if testing {
				if !assignedTest(record, r.Owner) {
					return domain.ErrFlowConflict
				}
			} else if !visibleTask(r, page.Assignees, d) {
				continue
			}
			view := DevelopmentView{
				DevelopmentTask: d, Merge: record.Merge, Defect: defectProgress(record, r, testing, page.Assignees),
				RequirementTitle: record.RequirementTitle, LatestRequirementVersion: record.LatestRequirementVersion,
			}
			if id == "" {
				view.Repair.Note = ""
			}
			if v := record.Tests; v != nil {
				view.TestStatus = v.Status()
				if n := len(v.Events); n > 0 {
					view.TestReviewer = v.Events[n-1].Reviewer
					view.TestedAt = v.Events[n-1].At
				}
				if id != "" {
					view.Tests = v
					if !testing && r.Owner == d.Owner && (view.TestStatus == "AVAILABLE" || view.TestStatus == "RETURNED") && len(v.Events) < domain.MaxTaskTestEvents {
						page.Reviewers = s.testers(d)
					}
				}
			}
			if id != "" && d.State == domain.TaskInReview {
				i, found, err := t.LoadWorkflow(ctx, p, d.InstanceID())
				if err != nil {
					return err
				}
				view.StateOfFlow = "PENDING"
				if found {
					if !taskWorkflow(d, i) {
						return ErrReplayConflict
					}
					view.Instance = i.Start.ID
					view.StateOfFlow = i.State
					view.Trace = taskTrace(i)
					view.Runs, err = developmentRuns(ctx, t, i, view.Trace.Graph, options.withReplays)
					if err != nil {
						return err
					}
				}
			}
			if id != "" && view.Merge != nil && view.StateOfFlow != "SUCCEEDED" {
				return ErrReplayConflict
			}
			page.Items = append(page.Items, view)
		}
		if testing {
			sortTests(page.Items)
		}
		// The lookup is scoped to the viewer's visible set. Never distinguish
		// an unassigned or withdrawn task from an unknown ID.
		if id != "" && len(page.Items) == 0 {
			return port.ErrPermissionDenied
		}
		if id != "" && len(page.Items) != 1 {
			return ErrReplayConflict
		}
		return nil
	})
	if err != nil {
		return zero, err
	}
	for _, v := range page.Items {
		for _, run := range v.Runs {
			if run.Run != "" {
				if _, err := grant(a, auth, iam.ActionDevOpsRunRead, iam.ResourcePipelineRun, run.Run); err != nil {
					return zero, err
				}
			}
		}
	}
	// Keep the workflow available if a separate manual run is private.
	// Filter only after every original invocation has been authorized.
	for _, v := range page.Items {
		for j := range v.Runs {
			run := &v.Runs[j]
			visible := run.Replays[:0]
			for _, replay := range run.Replays {
				_, err := grant(a, auth, iam.ActionDevOpsRunRead, iam.ResourcePipelineRun, replay.Run)
				if errors.Is(err, port.ErrPermissionDenied) {
					continue
				}
				if err != nil {
					return zero, err
				}
				visible = append(visible, replay)
			}
			clear(run.Replays[len(visible):])
			run.Replays = visible
		}
	}
	return page, nil
}

func developmentCheck(i domain.WorkflowInstance, event domain.WorkflowEvent, n domain.WorkflowNode, r devops.PipelineRun) (*DevelopmentCheck, error) {
	trigger := i.Start.Trigger
	step := i.Steps[n.ID]
	pin, ok := i.Start.Targets[n.Pipeline]
	if !ok || pin.ID != r.Input.PipelineRevisionID || pin.ContentDigest != r.Input.PipelineRevisionDigest ||
		event.Run != r.ID || step.Run != r.ID || event.Node != n.ID || r.PipelineID != n.Pipeline ||
		r.Scope != trigger.Scope || r.ProjectID != trigger.Project || r.Replay != nil ||
		devops.ValidatePipelineRun(r) != nil || r.Input.SourceEventID != event.Event || r.InputDigest != event.Input ||
		step.State != "RUNNING" && step.State != string(r.Status.State) {
		return nil, ErrReplayConflict
	}
	return observedCheck(r)
}

func observedCheck(r devops.PipelineRun) (*DevelopmentCheck, error) {
	issue, err := domain.InspectCheck(r)
	if err != nil {
		return nil, ErrReplayConflict
	}
	return &DevelopmentCheck{version: r.Status.ResourceVersion, State: r.Status.State, Input: r.InputDigest, Revision: r.Input.PipelineRevisionDigest,
		StartedAt: r.CreatedAt, CompletedAt: r.Status.CompletedAt, Issue: issue}, nil
}

func developmentRuns(ctx context.Context, t developmentTransaction, i domain.WorkflowInstance, graph domain.WorkflowGraph, withReplays bool) ([]DevelopmentRun, error) {
	var ids []devops.ResourceID
	invocations := map[devops.ResourceID]domain.WorkflowEvent{}
	for _, event := range i.Events {
		if event.Kind == domain.WorkflowInvoked {
			ids = append(ids, event.Run)
			invocations[event.Run] = event
		}
	}
	byID := make(map[devops.ResourceID]devops.PipelineRun, len(ids))
	if len(ids) > 0 {
		trigger := i.Start.Trigger
		checks, err := t.DevelopmentChecks(ctx, trigger.Project, ids)
		if err != nil {
			return nil, err
		}
		if len(checks) != len(ids) {
			return nil, ErrReplayConflict
		}
		for _, r := range checks {
			if _, duplicate := byID[r.ID]; duplicate {
				return nil, ErrReplayConflict
			}
			byID[r.ID] = r
		}
	}
	var sources []devops.ResourceID
	type original struct {
		run      devops.PipelineRun
		position int
	}
	originals := make(map[devops.ResourceID]original)
	var out []DevelopmentRun
	for _, n := range graph.Nodes {
		if n.Kind != "PIPELINE" {
			continue
		}
		step := i.Steps[n.ID]
		entry := DevelopmentRun{Name: n.Name, Node: n.ID, Pipeline: n.Pipeline, WorkflowStep: step}
		if step.Run != "" {
			r, ok := byID[step.Run]
			if !ok {
				return nil, ErrReplayConflict
			}
			check, err := developmentCheck(i, invocations[step.Run], n, r)
			if err != nil {
				return nil, err
			}
			entry.Check = check
			if withReplays && check.CompletedAt != nil {
				sources = append(sources, step.Run)
				originals[step.Run] = original{r, len(out)}
			}
			delete(byID, step.Run)
		}
		out = append(out, entry)
	}
	if len(byID) != 0 {
		return nil, ErrReplayConflict
	}
	if len(sources) > 0 {
		rows, err := t.DevelopmentReplays(ctx, i.Start.Trigger.Project, sources)
		if err != nil {
			return nil, err
		}
		for _, r := range rows {
			if r.Replay == nil {
				return nil, ErrReplayConflict
			}
			id := r.Replay.SourceRunID
			parent, ok := originals[id]
			if !ok || !domain.DirectReplayOf(parent.run, r) {
				return nil, ErrReplayConflict
			}
			check, err := observedCheck(r)
			if err != nil {
				return nil, err
			}
			run := &out[parent.position]
			run.Replays = append(run.Replays, DevelopmentReplay{Run: r.ID, Source: id, DevelopmentCheck: *check})
		}
	}
	return out, nil
}

func (s *Development) Change(ctx context.Context, p devops.ResourceID, a port.Authorization, cmd domain.DevelopmentCommand, key string, auth TaskAuthorization) (domain.DevelopmentTask, error) {
	var zero domain.DevelopmentTask
	if key == "" || !cmd.Valid() || cmd.Planning() {
		return zero, domain.ErrDevelopment
	}
	x, err := s.access(ctx, p, a, auth, true)
	if err != nil {
		return zero, err
	}
	if cmd.Assignee != "" && (!slices.Contains(s.eligible(x.route), cmd.Assignee) || cmd.Assignee == x.route.Owner) {
		return zero, port.ErrPermissionDenied
	}
	if cmd.FixFor != "" {
		// The failed task must be independently readable, including its runs.
		prior, err := s.read(ctx, x, a, cmd.FixFor, auth, taskRead{})
		if err != nil {
			return zero, err
		}
		if prior.Items[0].Defect == nil || prior.Items[0].TestStatus != "DEFECT" || !slices.Contains(s.testers(prior.Items[0].DevelopmentTask), prior.Items[0].TestReviewer) {
			return zero, domain.ErrFlowConflict
		}
	}
	raw, _ := json.Marshal(cmd)
	rec := DevelopmentRecord{Key: domain.ContentDigest([]byte(key)), Request: domain.ContentDigest(raw)}
	result, err := s.transition(ctx, x, cmd, rec, "", "", 0)
	if err != nil {
		return zero, err
	}
	if cmd.Action == "CREATE" || result.Version == cmd.Expected+2 {
		return result, nil
	}
	if result.Version == cmd.Expected {
		tip, base, err := s.git.Prepare(ctx, x.connection, result)
		if err != nil {
			return zero, err
		}
		if tip == "" {
			return zero, domain.ErrDevelopmentUnavailable
		}
		rec.Task = result
		result, err = s.transition(ctx, x, cmd, rec, tip, base, 0)
		if err != nil {
			return zero, err
		}
	}
	if result.Version == cmd.Expected+2 {
		return result, nil
	}
	if result.Version != cmd.Expected+1 {
		return zero, domain.ErrFlowConflict
	}
	tip, iid, err := s.git.Apply(ctx, x.connection, result)
	if err != nil {
		return zero, err
	}
	if tip == "" {
		return zero, domain.ErrDevelopmentUnavailable
	}
	rec.Task = result
	return s.transition(ctx, x, cmd, rec, tip, result.Base, iid)
}

func (s *Development) transition(ctx context.Context, x developmentAccess, cmd domain.DevelopmentCommand, rec DevelopmentRecord, tip, base string, iid uint64) (domain.DevelopmentTask, error) {
	var out, zero domain.DevelopmentTask
	r := x.route
	err := s.admission.workflowTx(ctx, r.Tenant, func(tx WorkflowTransaction, at time.Time) error {
		t, ok := tx.(developmentTransaction)
		if !ok {
			return ErrPreconditionFailed
		}
		if err := x.verify(ctx, t, true); err != nil {
			return err
		}
		query := r.Execution()
		var alternate string
		if cmd.Action == "CREATE" {
			query = r
			// Assigned creations share a task owner with other issuers. Scope
			// their stored digest to the issuer, but reject a key reused to
			// change between assigning to a colleague and creating for self.
			buf, _ := json.Marshal([]string{"assigned", r.Owner, rec.Key})
			alternate = domain.ContentDigest(buf)
			if cmd.Assignee != "" {
				rec.Key, alternate = alternate, rec.Key
			}
		}
		rows, err := t.DevelopmentRecords(ctx, query, "")
		if err != nil {
			return err
		}
		var last, failure DevelopmentRecord
		draft := rec
		count, assigned := 0, 0
		for _, row := range rows {
			d := row.Task
			if d.Version == 1 {
				if d.Owner == r.Owner {
					count++
				} else {
					assigned++
				}
			}
			if cmd.FixFor != "" && d.ID == cmd.FixFor {
				failure = row
			}
			if d.ID == cmd.ID {
				last = row
			}
			if row.Key == alternate && (d.Owner == r.Owner && d.AssignedBy == "" || d.AssignedBy == r.Owner) {
				return domain.ErrFlowConflict
			}
			if row.Key == rec.Key {
				owner := r.Execution()
				if cmd.Assignee != "" {
					owner.Owner = cmd.Assignee
				}
				if rec.Request != row.Request || !d.Matches(owner, x.binding, x.connection) || d.Owner != r.Owner && d.AssignedBy != r.Owner {
					return domain.ErrFlowConflict
				}
				if d.Version == 1 || d.Version == cmd.Expected+2 {
					out = d
					return nil
				}
			}
		}
		if cmd.Action == "CREATE" {
			owner := r.Execution()
			if cmd.Assignee != "" {
				if assigned >= 100 {
					return ErrPreconditionFailed
				}
				owner.Owner = cmd.Assignee
				mine, e := t.DevelopmentRecords(ctx, owner, "")
				if e != nil {
					return e
				}
				count = len(latestTasks(mine))
			}
			if count >= 100 {
				return ErrPreconditionFailed
			}
			var revision uint64
			if cmd.Requirement != "" {
				plan, _, e := readPlan(ctx, t, r)
				if e != nil {
					return e
				}
				head, e := t.DevelopmentRequirement(ctx, r, cmd.Requirement)
				if e != nil {
					return e
				}
				if e = plan.CheckSelection(cmd, head); e != nil {
					return e
				}
				revision = head.Version
				if cmd.FixFor != "" && head.IncludesTaskRevision(failure.Task.RequirementVersion) {
					revision = failure.Task.RequirementVersion
				}
			}
			if cmd.RequirementVersion != revision {
				return domain.ErrFlowConflict
			}
			out, err = domain.NewDevelopmentTask(owner, x.binding, x.connection, cmd, revision, rec.Key, at)
			if cmd.Assignee != "" && err == nil {
				out.AssignedBy = r.Owner
			}
			if err == nil && cmd.FixFor != "" {
				if failure.Merge == nil || failure.Tests == nil || failure.LatestRepair != nil {
					return domain.ErrFlowConflict
				}
				if _, err = s.mergeSource(ctx, t, failure.Task); err != nil {
					return err
				}
				if err = out.LinkRepair(cmd, failure.Task, *failure.Merge, *failure.Tests); err != nil {
					return err
				}
				if !slices.Contains(s.testers(out), out.Repair.Reporter) {
					return port.ErrPermissionDenied
				}
			}
		} else {
			d := last.Task
			if !d.Matches(r, x.binding, x.connection) || d.Version < cmd.Expected || d.Version > cmd.Expected+2 {
				return domain.ErrFlowConflict
			}
			if d.Version > cmd.Expected {
				if last.Request != rec.Request {
					return domain.ErrFlowConflict
				}
				if d.Version == cmd.Expected+2 {
					out = d
					return nil
				}
				draft.Key = last.Key
			}
			if d.Requirement != "" && d.Version == cmd.Expected {
				rev, e := t.DevelopmentRequirement(ctx, r, d.Requirement)
				if e != nil {
					return e
				}
				if !rev.IncludesTaskRevision(d.RequirementVersion) {
					return domain.ErrFlowConflict
				}
			}
			if tip == "" || d.Version > rec.Task.Version {
				out = d
				return nil
			}
			if d != rec.Task {
				return domain.ErrFlowConflict
			}
			out, err = d.Advance(tip, base, iid, at)
		}
		if err != nil {
			return err
		}
		draft.Task = out
		return t.AppendDevelopment(ctx, draft, x.decision)
	})
	if err != nil {
		return zero, err
	}
	return out, nil
}

// Poll samples only the confirmed branch, MR and tips. The API cannot supply
// an event or completion. An old admitted run can still drain after a change.
func (s *Development) Poll(ctx context.Context) error {
	var problems []error
	for _, r := range s.routes {
		var pending []domain.DevelopmentTask
		var ready []domain.DevelopmentTask
		var connection devops.SourceConnection
		err := s.admission.workflowTx(ctx, r.Tenant, func(tx WorkflowTransaction, _ time.Time) error {
			t, ok := tx.(developmentTransaction)
			if !ok {
				return ErrPreconditionFailed
			}
			records, err := t.DevelopmentRecords(ctx, r.Execution(), "")
			if err != nil {
				return err
			}
			pending, ready = nil, nil
			for _, row := range latestTasks(records) {
				d := row.Task
				if row.Merge != nil || d.DevelopmentRoute != r.Execution() || d.State != domain.TaskInReview {
					continue
				}
				i, ok, err := t.LoadWorkflow(ctx, r.Project, d.InstanceID())
				if err != nil {
					return err
				}
				if !ok || i.State == "RUNNING" {
					pending = append(pending, d)
				} else if i.State == "SUCCEEDED" {
					c, e := s.mergeSource(ctx, t, d)
					if errors.Is(e, domain.ErrFlowConflict) {
						continue
					}
					if e != nil {
						return e
					}
					connection = c
					ready = append(ready, d)
				}
			}
			return nil
		})
		if err != nil {
			problems = append(problems, err)
			continue
		}
		for _, d := range pending {
			w := WorkflowSubscription{Tenant: r.Tenant, Project: r.Project, Source: r.Source, Repository: r.Repository, Branch: d.Branch, Workflow: r.Workflow, Digest: r.Digest}
			obs, err := s.admission.observeBranch(ctx, s.reader, w)
			if err == nil && (obs == nil || obs.sourceDigest != d.SourceDigest || obs.fact != d.Trigger()) {
				obs = &workflowObservation{}
				err = domain.ErrFlowConflict
			}
			if _, e := s.admission.driveWorkflow(ctx, w, obs, err); e != nil {
				problems = append(problems, e)
			}
		}
		for _, d := range ready {
			if err := s.reconcileMerge(ctx, d, connection); err != nil {
				problems = append(problems, err)
			}
		}
	}
	return errors.Join(problems...)
}
func (s *Development) Watch(ctx context.Context, interval time.Duration, report func(error)) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for ctx.Err() == nil {
		if err := s.Poll(ctx); err != nil && report != nil {
			report(err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
