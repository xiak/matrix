package mainline

import (
	"context"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
	iam "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
)

type TaskDefinition struct {
	domain.TaskVersion
	Provider        string                     `json:"provider"`
	Input           string                     `json:"input"`
	Output          string                     `json:"output"`
	Execution       string                     `json:"execution"`
	Network         string                     `json:"network"`
	RequiredActions []iam.Action               `json:"requiredActions"`
	ToolchainDigest string                     `json:"toolchainDigest,omitempty"`
	Limits          *devops.VerificationLimits `json:"limits,omitempty"`
}

type TaskCatalog struct {
	Scope   devops.ResourceScope `json:"scope"`
	Project devops.ResourceID    `json:"projectId"`
	Items   []TaskDefinition     `json:"items"`
}

// OfficialTasks lists the fixed steps that activation actually resolves
// and the read-only checks selectable today. It does not probe credentials,
// runner availability or any grant beyond this project's read decision.
func OfficialTasks(project devops.DevOpsProject, a port.Authorization) (TaskCatalog, error) {
	id := project.Metadata.ID
	if a.Subject.Kind != devops.SubjectUser || project.Metadata.Scope.TenantID != a.TenantID ||
		port.ValidateAuthorizationForRequest(a, iam.ActionDevOpsProjectRead, iam.ResourceDevOpsProject, id) != nil ||
		devops.ValidateDevOpsProject(project) != nil {
		return TaskCatalog{}, domain.ErrPublicationDenied
	}
	out := TaskCatalog{Scope: project.Metadata.Scope, Project: id}
	for _, step := range devops.FixedVerificationSteps() {
		var output string
		switch step.Kind {
		case devops.VerificationStepGoTest:
			output = "TEST_RESULT"
		case devops.VerificationStepGoVet:
			output = "VET_RESULT"
		default:
			continue
		}
		limits := devops.FixedVerificationLimits()
		out.Items = append(out.Items, TaskDefinition{
			TaskVersion: domain.TaskVersion{ID: string(step.Kind), Version: 1}, Provider: "MATRIX", Input: "SOURCE_SNAPSHOT",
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
		heads, err := tx.ReleaseRequirements(ctx, project, q.Release)
		if err != nil {
			return err
		}
		out, err = q.Check(a.TenantID, project, policy.PlanPolicy, heads)
		return err
	})
	if err != nil {
		return domain.PlanCheckResult{}, err
	}
	return out, nil
}
