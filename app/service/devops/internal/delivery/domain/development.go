package domain

import (
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
)

var ErrDevelopment = errors.New("invalid development task")
var ErrDevelopmentUnavailable = errors.New("task repository unavailable")
var ErrNoTaskCommit = errors.New("no new task commit")
var developmentID = regexp.MustCompile("^task-[a-f0-9]{32}$")
var developmentSHA = regexp.MustCompile("^[a-f0-9]{40}$")

// An operator grants a specific Matrix member a single project repository and
// an executable change workflow. No client-supplied URL, ref or commit.
type DevelopmentRoute struct {
	CanTest    bool              `json:"canTest,omitempty"`
	CanPlan    bool              `json:"canPlan,omitempty"`
	Tenant     devops.TenantID   `json:"tenantId"`
	Project    devops.ResourceID `json:"projectId"`
	Owner      string            `json:"ownerId"`
	Source     devops.ResourceID `json:"sourceConnectionId"`
	Repository devops.ResourceID `json:"externalRepositoryId"`
	Workflow   string            `json:"workflowId"`
	Digest     string            `json:"workflowDigest"`
}

// Operator capabilities are not part of a task's frozen execution identity.
func (r DevelopmentRoute) Execution() DevelopmentRoute { r.CanPlan, r.CanTest = false, false; return r }

func (r DevelopmentRoute) Valid() bool {
	return devops.ValidateResourceScope(devops.ResourceScope{TenantID: r.Tenant}) == nil && devops.ValidateID("project", string(r.Project)) == nil &&
		validProjectText(r.Owner, 128, false) && devops.ValidateID("source", string(r.Source)) == nil &&
		devops.RepositoryMatchesSource(devops.GitLabAdapterID, devops.RepositoryBindingSpec{ExternalRepositoryID: r.Repository}) &&
		ValidWorkflowID(r.Workflow) && devops.ValidateDigest("workflowDigest", r.Digest) == nil
}

type DevelopmentCommand struct {
	FixFor             string  `json:"fixFor,omitempty"`
	ReturnVersion      uint64  `json:"returnVersion,omitempty"`
	FailedCommit       string  `json:"failedCommit,omitempty"`
	Assignee           string  `json:"assigneeId,omitempty"`
	PlanVersion        *uint64 `json:"expectedPlanVersion,omitempty"`
	Iteration          string  `json:"iterationId,omitempty"`
	Start              string  `json:"startDate,omitempty"`
	End                string  `json:"endDate,omitempty"`
	Action             string  `json:"action"`
	ID                 string  `json:"id,omitempty"`
	Expected           uint64  `json:"expectedVersion,omitempty"`
	Title              string  `json:"title,omitempty"`
	Requirement        string  `json:"requirementId,omitempty"`
	RequirementVersion uint64  `json:"requirementVersion,omitempty"`
}

const taskBranchPrefix = "feat/devops-candidates/"

// A branch supplies a lookup hint only. The task, instance and invocation
// must still agree before a task can be associated with a run.
func CandidateTaskID(branch string) string {
	id, ok := strings.CutPrefix(branch, taskBranchPrefix)
	if !ok || !ValidDevelopmentID(id) {
		return ""
	}
	return id
}

func ValidDevelopmentID(id string) bool { return developmentID.MatchString(id) }
func (c DevelopmentCommand) Valid() bool {
	if c.FixFor != "" || c.ReturnVersion != 0 || c.FailedCommit != "" {
		if c.Action != "CREATE" || !ValidDevelopmentID(c.FixFor) || !validTip(c.FailedCommit) ||
			!validReturn(c.ReturnVersion) || c.Requirement == "" || c.PlanVersion == nil {
			return false
		}
	}
	if c.PlanVersion != nil && *c.PlanVersion > devops.MaximumContractInteger {
		return false
	}
	if c.Planning() {
		return c.validPlanChange()
	}
	if c.Iteration != "" || c.Start != "" || c.End != "" {
		return false
	}
	switch c.Action {
	case "CREATE":
		return (c.Assignee == "" || validProjectText(c.Assignee, 128, false)) && (c.PlanVersion == nil || c.Requirement != "") && c.ID == "" && c.Expected == 0 && validProjectText(c.Title, 120, false) && (c.Requirement == "" && c.RequirementVersion == 0 || ValidRequirementID(c.Requirement) && c.RequirementVersion > 0 && c.RequirementVersion <= devops.MaximumContractInteger)
	case "START", "SUBMIT":
		return c.Assignee == "" && c.PlanVersion == nil && developmentID.MatchString(c.ID) && c.Title == "" && c.Requirement == "" && c.RequirementVersion == 0 && (c.Action == "START" && c.Expected == 1 || c.Action == "SUBMIT" && c.Expected == 3)
	}
	return false
}

const (
	TaskTodo          = "TODO"
	TaskBranchPending = "BRANCH_PENDING"
	TaskDeveloping    = "DEVELOPING"
	TaskMRPending     = "MR_PENDING"
	TaskInReview      = "IN_REVIEW"
)

type DevelopmentTask struct {
	Repair     TaskRepair `json:"repair,omitzero"`
	AssignedBy string     `json:"assignedBy,omitempty"`
	DevelopmentRoute
	ID                 string            `json:"id"`
	Title              string            `json:"title"`
	Requirement        string            `json:"requirementId,omitempty"`
	RequirementVersion uint64            `json:"requirementVersion,omitempty"`
	Binding            devops.ResourceID `json:"bindingId"`
	BindingDigest      string            `json:"bindingDigest"`
	SourceDigest       string            `json:"sourceDigest"`
	Path               string            `json:"repositoryPath"`
	Target             string            `json:"targetBranch"`
	Branch             string            `json:"sourceBranch"`
	Base               string            `json:"baseCommit,omitempty"`
	Head               string            `json:"headCommit,omitempty"`
	MR                 uint64            `json:"mergeRequest,omitempty"`
	State              string            `json:"state"`
	Version            uint64            `json:"version"`
	Updated            time.Time         `json:"updatedAt"`
}

func NewDevelopmentTask(r DevelopmentRoute, b devops.RepositoryBinding, source devops.SourceConnection, c DevelopmentCommand, reqVersion uint64, key string, at time.Time) (DevelopmentTask, error) {
	body, _ := json.Marshal([]any{"task-v1", r.Tenant, r.Project, r.Owner, key})
	id := "task-" + ContentDigest(body)[7:39]
	d := DevelopmentTask{DevelopmentRoute: r.Execution(), ID: id, Title: c.Title, Requirement: c.Requirement, RequirementVersion: reqVersion,
		Binding: b.Metadata.ID, BindingDigest: b.ContentDigest, SourceDigest: SourceSpecDigest(source.Spec), Path: b.Spec.RepositoryPath, Target: b.Spec.TrustedDefaultBranch,
		Branch: taskBranchPrefix + id, State: TaskTodo, Version: 1, Updated: at}
	if c.Assignee != "" && c.Assignee != r.Owner || !c.Valid() || c.Action != "CREATE" || !d.Valid() || c.RequirementVersion != reqVersion || !d.Matches(r, b, source) || devops.ValidateDigest("key", key) != nil {
		return DevelopmentTask{}, ErrDevelopment
	}
	return d, nil
}
func (d DevelopmentTask) Matches(r DevelopmentRoute, b devops.RepositoryBinding, source devops.SourceConnection) bool {
	return d.DevelopmentRoute == r.Execution() && source.Metadata.Scope.TenantID == d.Tenant && source.Metadata.ID == d.Source && d.SourceDigest == SourceSpecDigest(source.Spec) && d.Binding == b.Metadata.ID && d.BindingDigest == b.ContentDigest &&
		b.Metadata.Scope.TenantID == r.Tenant && b.ProjectID == r.Project && b.Spec == d.Spec()
}
func (d DevelopmentTask) Spec() devops.RepositoryBindingSpec {
	return devops.RepositoryBindingSpec{SourceConnectionID: d.Source, ExternalRepositoryID: d.Repository, RepositoryPath: d.Path, TrustedDefaultBranch: d.Target}
}
func validTip(s string) bool { return developmentSHA.MatchString(s) && strings.Trim(s, "0") != "" }
func (d DevelopmentTask) Valid() bool {
	if !d.Repair.validFor(d) || d.CanTest || d.CanPlan || d.AssignedBy != "" && (d.AssignedBy == d.Owner || !validProjectText(d.AssignedBy, 128, false)) || !d.DevelopmentRoute.Valid() || !developmentID.MatchString(d.ID) || d.Updated.IsZero() || !validProjectText(d.Title, 120, false) ||
		(d.Requirement != "" && (!ValidRequirementID(d.Requirement) || d.RequirementVersion == 0)) || d.Requirement == "" && d.RequirementVersion != 0 ||
		devops.ValidateDigest("sourceDigest", d.SourceDigest) != nil || devops.ValidateID("binding", string(d.Binding)) != nil || devops.ValidateDigest("bindingDigest", d.BindingDigest) != nil ||
		devops.ValidateRepositoryBindingSpec(d.Spec()) != nil || d.Branch != taskBranchPrefix+d.ID || d.Branch == d.Target || devops.ValidateTrustedDefaultBranch(d.Target) != nil || devops.ValidateTrustedDefaultBranch(d.Branch) != nil {
		return false
	}
	states := [...]string{"", TaskTodo, TaskBranchPending, TaskDeveloping, TaskMRPending, TaskInReview}
	return d.Version > 0 && d.Version < uint64(len(states)) && states[d.Version] == d.State &&
		(d.Version == 1 && d.Base == "" || d.Version >= 2 && validTip(d.Base)) &&
		(d.Version <= 3 && d.Head == "" || d.Version >= 4 && validTip(d.Head) && d.Head != d.Base) &&
		(d.Version < 5 && d.MR == 0 || d.Version == 5 && d.MR > 0 && d.MR <= devops.MaximumContractInteger)
}

// A durable intent precedes each remote write. Confirmation may only fill the
// result of that intent, never replace the frozen task identity or tips.
func (d DevelopmentTask) Advance(tip, base string, iid uint64, at time.Time) (DevelopmentTask, error) {
	if !d.Valid() || !validTip(base) || at.Before(d.Updated) || d.State != TaskMRPending && iid != 0 {
		return DevelopmentTask{}, ErrDevelopment
	}
	switch d.State {
	case TaskTodo:
		if tip != base {
			return DevelopmentTask{}, ErrFlowConflict
		}
		d.State, d.Base = TaskBranchPending, tip
	case TaskBranchPending:
		if base != d.Base || tip != d.Base {
			return DevelopmentTask{}, ErrFlowConflict
		}
		d.State = TaskDeveloping
	case TaskDeveloping:
		if tip == d.Base {
			return DevelopmentTask{}, ErrFlowConflict
		}
		d.State, d.Head, d.Base = TaskMRPending, tip, base
	case TaskMRPending:
		if base != d.Base || tip != d.Head {
			return DevelopmentTask{}, ErrFlowConflict
		}
		d.State, d.MR = TaskInReview, iid
	default:
		return DevelopmentTask{}, ErrFlowConflict
	}
	d.Version++
	d.Updated = at
	if !d.Valid() {
		return DevelopmentTask{}, ErrFlowConflict
	}
	return d, nil
}
func (d DevelopmentTask) Trigger() WorkflowTrigger {
	return WorkflowTrigger{Scope: devops.ResourceScope{TenantID: d.Tenant}, Project: d.Project, Source: d.Source, Repository: d.Repository, Binding: d.Binding, BindingDigest: d.BindingDigest, Branch: d.Branch, Target: d.Target,
		Change: devops.ChangeIdentity{Number: d.MR, Action: devops.ChangeUpdated, HeadCommit: d.Head, TrustedBaseCommit: d.Base}}
}
func (d DevelopmentTask) InstanceID() string { return d.Trigger().InstanceID(d.Workflow) }
