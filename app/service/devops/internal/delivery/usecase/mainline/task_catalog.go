package mainline

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
	iam "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
)

type ScriptDefinition struct {
	Interpreter  string   `json:"interpreter"`
	ScriptDigest string   `json:"scriptDigest"`
	FileSets     []string `json:"fileSets"`
	MinKiB       int64    `json:"minKiB"`
	MaxKiB       int64    `json:"maxKiB"`
	Availability string   `json:"availability"`
}

type TaskDefinition struct {
	devops.TaskVersion
	DefinitionDigest string                     `json:"definitionDigest,omitempty"`
	Provider         string                     `json:"provider"`
	Input            string                     `json:"input"`
	Output           string                     `json:"output"`
	Execution        string                     `json:"execution"`
	Network          string                     `json:"network"`
	RequiredActions  []iam.Action               `json:"requiredActions"`
	Modes            []string                   `json:"modes,omitempty"`
	TimeoutSeconds   uint32                     `json:"timeoutSeconds,omitempty"`
	ToolchainDigest  string                     `json:"toolchainDigest,omitempty"`
	Limits           *devops.VerificationLimits `json:"limits,omitempty"`
	Script           *ScriptDefinition          `json:"script,omitempty"`
}

type TaskCatalog struct {
	Scope       devops.ResourceScope `json:"scope"`
	Project     devops.ResourceID    `json:"projectId"`
	Items       []TaskDefinition     `json:"items"`
	ScriptTasks []TaskDefinition     `json:"scriptTasks"`
}

// InputFrom names a data producer, not the last node in the previous wave.
// Each check consumes the same immutable checkout, in every order.
type ResolvedTask struct {
	NodeID     string         `json:"nodeId,omitempty"`
	Task       TaskDefinition `json:"task"`
	InputFrom  string         `json:"inputFrom"`
	Parameters struct {
		Mode       string `json:"mode,omitempty"`
		FileSet    string `json:"fileSet,omitempty"`
		MaxFileKiB int64  `json:"maxFileKiB,omitempty"`
	} `json:"parameters"`
}

type ProjectVerificationPlan struct {
	Scope   devops.ResourceScope `json:"scope"`
	Project devops.ResourceID    `json:"projectId"`
	devops.VerificationPlan
	ResolvedTasks []ResolvedTask `json:"resolvedTasks"`
	PreviewOnly   bool           `json:"previewOnly,omitempty"`
}

func authorizeTaskRead(project devops.DevOpsProject, a port.Authorization) error {
	id := project.Metadata.ID
	if a.Subject.Kind != devops.SubjectUser || project.Metadata.Scope.TenantID != a.TenantID ||
		port.ValidateAuthorizationForRequest(a, iam.ActionDevOpsProjectRead, iam.ResourceDevOpsProject, id) != nil ||
		devops.ValidateDevOpsProject(project) != nil {
		return domain.ErrPublicationDenied
	}
	return nil
}

// A preview is scoped to the requesting reader. It is never an activation
// token; writing a draft validates its own input and authorization.
func PreviewVerification(project devops.DevOpsProject, a port.Authorization, plan devops.VerificationPlan) (ProjectVerificationPlan, error) {
	catalog, err := OfficialTasks(project, a)
	if err != nil {
		return ProjectVerificationPlan{}, err
	}
	byVersion := make(map[devops.TaskVersion]TaskDefinition, len(catalog.Items)+len(catalog.ScriptTasks))
	for _, task := range slices.Concat(catalog.Items, catalog.ScriptTasks) {
		byVersion[task.TaskVersion] = task
	}
	source := byVersion[plan.Checkout.TaskVersion]
	if source.Input != "CHANGE" || source.Execution != "FETCH" || !slices.Contains(source.Modes, plan.Checkout.Mode) {
		return ProjectVerificationPlan{}, errors.New("unregistered checkout in compiled plan")
	}
	checkout := ResolvedTask{Task: source, InputFrom: "RUN_CHANGE"}
	checkout.Parameters.Mode = plan.Checkout.Mode
	resolved := []ResolvedTask{checkout}
	previewOnly := false
	for _, node := range plan.Graph.Nodes {
		task := byVersion[node.Task]
		if task.Input != source.Output || task.ToolchainDigest != plan.ToolchainImageDigest ||
			task.Limits == nil || *task.Limits != plan.Limits {
			return ProjectVerificationPlan{}, errors.New("compiled task does not match the registered source contract")
		}
		item := ResolvedTask{Task: task, InputFrom: source.ID}
		if params := node.Script; params != nil {
			if task.Execution != "REVIEWED_SCRIPT" || task.Script == nil || !params.Valid() || params.ScriptDigest != task.Script.ScriptDigest || !devops.ValidScriptNodeID(node.NodeID) {
				return ProjectVerificationPlan{}, errors.New("script definition does not match the registered version")
			}
			item.NodeID = node.NodeID
			item.Parameters.FileSet = params.FileSet
			item.Parameters.MaxFileKiB = params.MaxFileKiB
			previewOnly = true
		} else if task.Execution != "FIXED_PIPELINE" || node.NodeID != "" {
			return ProjectVerificationPlan{}, errors.New("unregistered source check")
		}
		resolved = append(resolved, item)
	}
	return ProjectVerificationPlan{Scope: catalog.Scope, Project: catalog.Project, VerificationPlan: plan, ResolvedTasks: resolved, PreviewOnly: previewOnly}, nil
}

// OfficialTasks lists registered source, plan and preview-only tasks.
// It does not probe credentials, runner availability or grants beyond
// this project's read decision.
func OfficialTasks(project devops.DevOpsProject, a port.Authorization) (TaskCatalog, error) {
	if err := authorizeTaskRead(project, a); err != nil {
		return TaskCatalog{}, err
	}
	id := project.Metadata.ID
	out := TaskCatalog{Scope: project.Metadata.Scope, Project: id}
	out.Items = append(out.Items, TaskDefinition{
		TaskVersion: devops.ResolveCheckout(false).TaskVersion, Provider: "MATRIX",
		Input: "CHANGE", Output: "SOURCE_SNAPSHOT", Execution: "FETCH", Network: "SOURCE_CONNECTION",
		RequiredActions: []iam.Action{iam.ActionDevOpsPipelineActivate},
		Modes:           []string{devops.CheckoutHead, devops.CheckoutMergeCandidate}, TimeoutSeconds: devops.CheckoutTimeoutSeconds,
	})
	for _, task := range devops.SourceTaskVersions() {
		var output string
		switch devops.VerificationStepKind(task.ID) {
		case devops.VerificationStepGoTest:
			output = "TEST_RESULT"
		case devops.VerificationStepGoVet:
			output = "VET_RESULT"
		default:
			continue
		}
		limits := devops.FixedVerificationLimits()
		out.Items = append(out.Items, TaskDefinition{
			TaskVersion: task, Provider: "MATRIX", Input: "SOURCE_SNAPSHOT",
			Output: output, Execution: "FIXED_PIPELINE", Network: "NONE", RequiredActions: []iam.Action{iam.ActionDevOpsPipelineActivate},
			ToolchainDigest: devops.Go126OfflineToolchainImageDigest, Limits: &limits,
		})
	}
	for _, task := range domain.PlanTaskVersions() {
		out.Items = append(out.Items, TaskDefinition{TaskVersion: task, Provider: "MATRIX", Input: "RELEASE_PLAN",
			Output: "REQUIREMENT_BLOCKERS", Execution: "READ_ONLY", Network: "NONE",
			RequiredActions: []iam.Action{iam.ActionDevOpsProjectRead, iam.ActionDevOpsRequirementRead},
		})
	}
	limits := devops.FixedVerificationLimits()
	out.ScriptTasks = []TaskDefinition{{
		TaskVersion: devops.FileSizeTask(), Provider: "MATRIX", Input: "SOURCE_SNAPSHOT", Output: "FILE_SIZE_RESULT",
		Execution: "REVIEWED_SCRIPT", Network: "NONE", RequiredActions: []iam.Action{iam.ActionDevOpsPipelineActivate},
		ToolchainDigest: devops.Go126OfflineToolchainImageDigest, Limits: &limits,
		Script: &ScriptDefinition{Interpreter: "/bin/sh", ScriptDigest: devops.FileSizeScriptDigest, FileSets: []string{"ALL", "GO"}, MinKiB: 1, MaxKiB: devops.MaxFileKiB, Availability: "PREVIEW_ONLY"},
	}}
	// The definition has no project, caller or plan parameters. Its digest
	// covers the published contract, not an execution grant or signature.
	for _, items := range [][]TaskDefinition{out.Items, out.ScriptTasks} {
		for i := range items {
			raw, err := json.Marshal(items[i])
			if err != nil {
				return TaskCatalog{}, err
			}
			items[i].DefinitionDigest = domain.ContentDigest(raw)
		}
	}
	return out, nil
}

func (l Ledger) CheckPlan(ctx context.Context, project devops.ResourceID, a port.Authorization, q domain.PlanCheckRequest, authorize ProjectAuthorization) (domain.PlanCheckResult, error) {
	if !q.Valid() {
		return domain.PlanCheckResult{}, domain.ErrInvalidPlanCheck
	}
	if _, err := requirementAccess(a, project, authorize); err != nil {
		return domain.PlanCheckResult{}, err
	}
	var out domain.PlanCheckResult
	// Read limits and all current requirement revisions in a single
	// serializable snapshot. A preview never enters the release workflow.
	err := l.Store.WithinMainline(ctx, a, func(tx Transaction, _ time.Time) error {
		record, err := tx.PlanPolicy(ctx, project, nil, "")
		if err != nil {
			return err
		}
		policy := record.Revision
		if policy.Scope.TenantID != a.TenantID || policy.Project != project || !policy.ValidFor(a.TenantID, project) {
			return domain.ErrPublicationDenied
		}
		resolved, err := resolveTeamTasks(ctx, tx, q.TeamTasks)
		if err != nil {
			return err
		}
		heads, err := tx.ReleaseRequirements(ctx, project, q.Release)
		if err != nil {
			return err
		}
		out, err = q.Check(a.TenantID, project, policy.PlanPolicy, heads, resolved...)
		return err
	})
	if err != nil {
		return domain.PlanCheckResult{}, err
	}
	return out, nil
}
