package port

import (
	"context"

	devops "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
)

// The caller derives this identity from IAM. An empty member is reserved
// for the project service connection. Background workers cannot select users.
type JiraPrincipal struct {
	Tenant  devops.TenantID
	Project devops.ResourceID
	Member  string
}

type JiraAccount struct {
	BaseURL          string `json:"baseUrl"`
	OnlyIssue        string `json:"onlyIssue,omitempty"`
	ProjectKey       string `json:"projectKey"`
	ProjectID        string `json:"projectId"`
	Connection       string `json:"connection"`
	Team             bool   `json:"team"`
	AllowsTransition bool   `json:"allowsTransition"`
	Managed          bool   `json:"managed"`
	Version          uint64 `json:"version"`
	Status           string `json:"status"`
	Key              string `json:"key,omitempty"`
	Display          string `json:"display,omitempty"`
	State            string `json:"state,omitempty"`
	Redirect         string `json:"redirectUri,omitempty"`
	AuthorizeURL     string `json:"authorizeUrl,omitempty"`
}

type JiraAccountCommand struct {
	IssueKey string  `json:"issueKey,omitempty"`
	Action   string  `json:"action"`
	Team     bool    `json:"team,omitempty"`
	Expected *uint64 `json:"expectedVersion,omitempty"`
	Code     string  `json:"code,omitempty"`
	State    string  `json:"state,omitempty"`
}

// All changes carry the IAM decision. The provider owns PKCE, expiry,
// identity checks and encryption. No token is returned to the use cases.
type Jira interface {
	Account(context.Context, JiraPrincipal, Authorization, JiraAccountCommand) (JiraAccount, error)
	Issue(context.Context, JiraPrincipal, string, bool) (domain.JiraIssue, []domain.JiraMove, error)
	Transition(context.Context, JiraPrincipal, domain.TicketRevision, domain.JiraMove) (domain.JiraIssue, error)
}

// The database sees only a sealed grant and the principal to which it belongs.
// Every replacement is conditional on its predecessor, including revocation.
type JiraVault interface {
	JiraGrant(context.Context, JiraPrincipal, string) (uint64, []byte, error)
	ReplaceJiraGrant(context.Context, JiraPrincipal, string, uint64, []byte, string, string, string) error
}

func (q JiraAccountCommand) Valid() bool {
	if q.Action == "ISSUE" {
		return q.Expected == nil && q.Code == "" && q.State == "" && domain.ValidJiraKey(q.IssueKey)
	}
	if q.IssueKey != "" || q.Action != "EXCHANGE" && (q.Code != "" || q.State != "") {
		return false
	}
	if q.Action == "STATUS" {
		return q.Expected == nil
	}
	if q.Expected == nil || *q.Expected >= devops.MaximumContractInteger {
		return false
	}
	switch q.Action {
	case "EXCHANGE":
		return len(q.State) == 64 && len(q.Code) >= 6 && len(q.Code) <= 2048
	case "ENABLE", "PAUSE", "RESUME":
		return q.Team
	case "DISCONNECT", "AUTHORIZE":
		return true
	}
	return false
}
