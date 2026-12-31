package domain

import (
	devops "github.com/xiak/matrix/api/devops/v1"
)

// RepositoryLookup carries one page, an exact path, one binding or MR confirmation, or an account operation.
// Only the authenticated use case sets the actor. The observer adds the ticket.
type RepositoryLookup struct {
	RepositoryPath string                        `json:"repositoryPath,omitempty"`
	SourceBranch   string                        `json:"sourceBranch,omitempty"`
	MergeRequest   uint64                        `json:"mergeRequest,omitempty"`
	Actor          string                        `json:"actor,omitempty"`
	Project        devops.ResourceID             `json:"project,omitempty"`
	Account        *devops.GitLabAccountRequest  `json:"account,omitempty"`
	Ticket         string                        `json:"-"`
	Page           uint64                        `json:"page,omitempty"`
	Confirm        *devops.RepositoryBindingSpec `json:"confirm,omitempty"`
}

func (q RepositoryLookup) Valid(connection devops.ResourceID) bool {
	if q.RepositoryPath != "" && (q.Account != nil || q.Page != 1 || q.Confirm != nil || devops.ValidateRepositoryPath(q.RepositoryPath) != nil) {
		return false
	}
	if q.SourceBranch != "" && (q.MergeRequest != 0 || q.Confirm == nil || q.SourceBranch == q.Confirm.TrustedDefaultBranch || devops.ValidateTrustedDefaultBranch(q.SourceBranch) != nil) {
		return false
	}
	if (q.MergeRequest != 0 || q.SourceBranch != "") && (q.MergeRequest > devops.MaximumContractInteger || q.Confirm == nil ||
		!devops.RepositoryMatchesSource(devops.GitLabAdapterID, *q.Confirm) || q.Actor != "" || q.Project != "" || q.Account != nil) {
		return false
	}
	if q.Actor != "" || q.Project != "" || q.Account != nil {
		if devops.ValidateID("actor", q.Actor) != nil || devops.ValidateID("project", string(q.Project)) != nil {
			return false
		}
		if q.Account != nil {
			return q.Account.Valid() && q.Page == 0 && q.Confirm == nil
		}
	}
	if q.Confirm == nil {
		return q.Page >= 1 && q.Page <= devops.MaxRepositoryPage
	}
	return q.Page == 0 && q.Confirm.SourceConnectionID == connection && devops.ValidateRepositoryBindingSpec(*q.Confirm) == nil
}

type RepositoryObservation struct {
	SourceBranch string                         `json:"sourceBranch,omitempty"`
	Change       *devops.ChangeIdentity         `json:"change,omitempty"`
	Account      *devops.GitLabAccount          `json:"account,omitempty"`
	Status       string                         `json:"status"`
	HasMore      bool                           `json:"hasMore,omitempty"`
	Items        []devops.RepositoryBindingSpec `json:"items,omitempty"`
}

const (
	SourceReadable    = "READABLE"
	SourceChanged     = "CHANGED"
	SourceDenied      = "DENIED"
	SourceThrottled   = "THROTTLED"
	SourceUnsupported = "UNSUPPORTED"
	SourceUnavailable = "UNAVAILABLE"
)

func (v RepositoryObservation) Valid(id devops.ResourceID, q RepositoryLookup) bool {
	if !q.Valid(id) || v.SourceBranch != "" && v.Change == nil {
		return false
	}
	if v.Change != nil {
		if q.SourceBranch == "" && q.MergeRequest == 0 || q.SourceBranch != v.SourceBranch || v.Status != SourceReadable || v.Change.Action != devops.ChangeUpdated ||
			q.MergeRequest != 0 && v.Change.Number != q.MergeRequest || devops.ValidateChangeIdentity(*v.Change) != nil ||
			len(v.Change.HeadCommit) != 40 || len(v.Change.TrustedBaseCommit) != 40 || v.Change.HeadCommit == v.Change.TrustedBaseCommit {
			return false
		}
	} else if q.MergeRequest != 0 && v.Status == SourceReadable {
		return false
	}
	if v.Account != nil {
		return q.Account != nil && v.Account.ValidFor(*q.Account) && v.Status == SourceReadable && len(v.Items) == 0 && !v.HasMore
	}
	if q.Account != nil && v.Status == SourceReadable {
		return false
	}
	switch v.Status {
	case SourceChanged, SourceDenied, SourceThrottled, SourceUnsupported, SourceUnavailable:
		return len(v.Items) == 0 && !v.HasMore
	case SourceReadable:
	default:
		return false
	}
	if q.Confirm != nil {
		return len(v.Items) == 1 && !v.HasMore && v.Items[0] == *q.Confirm
	}
	if q.RepositoryPath != "" && (v.HasMore || len(v.Items) != 1 || q.RepositoryPath != v.Items[0].RepositoryPath) {
		return false
	}
	if len(v.Items) > devops.RepositoryDiscoveryPageSize || v.HasMore && q.Page >= devops.MaxRepositoryPage {
		return false
	}
	for i, r := range v.Items {
		if r.SourceConnectionID != id || devops.ValidateRepositoryBindingSpec(r) != nil {
			return false
		}
		for _, prior := range v.Items[:i] {
			if prior.ExternalRepositoryID == r.ExternalRepositoryID || prior.RepositoryPath == r.RepositoryPath {
				return false
			}
		}
	}
	return true
}
