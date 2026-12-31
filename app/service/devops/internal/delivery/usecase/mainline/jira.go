package mainline

import (
	"context"

	devops "github.com/xiak/matrix/api/devops/v1"
	iam "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
)

type JiraView struct {
	Scope   devops.ResourceScope `json:"scope"`
	Project devops.ResourceID    `json:"projectId"`
	Account *port.JiraAccount    `json:"account,omitempty"`
	Issue   *domain.JiraIssue    `json:"issue,omitempty"`
	Moves   []domain.JiraMove    `json:"transitions,omitempty"`
}

func (l Ledger) JiraAccess(ctx context.Context, project devops.ResourceID, a port.Authorization, q port.JiraAccountCommand, authorize ProjectAuthorization) (JiraView, error) {
	var empty JiraView
	grant, err := requirementAccess(a, project, authorize)
	if err != nil {
		return empty, err
	}
	if !q.Valid() {
		return empty, domain.ErrInvalidRequirement
	}
	if l.Jira == nil {
		return empty, domain.ErrJiraDenied
	}
	if l.SalesClosed && q.Action != "STATUS" && q.Action != "DISCONNECT" && q.Action != "PAUSE" {
		return empty, domain.ErrPublicationDenied
	}
	p := port.JiraPrincipal{Tenant: a.TenantID, Project: project, Member: a.Subject.ID}
	if q.Team {
		edit, err := authorize.require(a, iam.ActionDevOpsRequirementEdit, iam.ResourceDevOpsProject, project)
		if err != nil {
			return empty, err
		}
		admin, err := authorize.require(a, iam.ActionDevOpsReleaseActivate, iam.ResourceDevOpsProject, project)
		if err != nil {
			return empty, err
		}
		if err = distinctDecisions([]string{a.DecisionID, grant.DecisionID, edit.DecisionID, admin.DecisionID}); err != nil {
			return empty, err
		}
		p.Member = ""
		grant = admin
	}
	if q.Action == "ISSUE" {
		issue, moves, err := l.Jira.Issue(ctx, p, q.IssueKey, q.Team)
		if err != nil {
			return empty, err
		}
		if !issue.Valid() || issue.Revision.Key != q.IssueKey {
			return empty, domain.ErrJiraChanged
		}
		return JiraView{Scope: devops.ResourceScope{TenantID: a.TenantID}, Project: project, Issue: &issue, Moves: moves}, nil
	}
	v, err := l.Jira.Account(ctx, p, grant, q)
	if err != nil {
		return empty, err
	}
	return JiraView{Scope: devops.ResourceScope{TenantID: a.TenantID}, Project: project, Account: &v}, nil
}
