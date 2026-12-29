package domain

import (
	devops "github.com/xiak/matrix/api/devops/v1"
)

// RepositoryLookup is either a numbered page of the authorized account or
// confirmation of ONE stable repository. No caller supplies an endpoint,
// provider URL, permission mask, credential reference or arbitrary query.
type RepositoryLookup struct {
	Page    uint64                        `json:"page,omitempty"`
	Confirm *devops.RepositoryBindingSpec `json:"confirm,omitempty"`
}

func (q RepositoryLookup) Valid(connection devops.ResourceID) bool {
	if q.Confirm == nil {
		return q.Page >= 1 && q.Page <= devops.MaxRepositoryPage
	}
	return q.Page == 0 && q.Confirm.SourceConnectionID == connection && devops.ValidateRepositoryBindingSpec(*q.Confirm) == nil
}

type RepositoryObservation struct {
	Status  string                         `json:"status"`
	HasMore bool                           `json:"hasMore,omitempty"`
	Items   []devops.RepositoryBindingSpec `json:"items,omitempty"`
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
	if !q.Valid(id) {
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
