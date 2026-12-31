package gitlab

import (
	"context"
	"net/url"
	"strconv"
	"strings"

	devops "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
)

// The default branch tip, not the merge base from a diff, is the trusted
// target. The source branch is used only after both project IDs match.
func (s *session) mergeRequest(ctx context.Context, r devops.RepositoryBindingSpec, iid uint64, required int) (devops.ChangeIdentity, string, string) {
	var none devops.ChangeIdentity
	if s.personal || !devops.RepositoryMatchesSource(devops.GitLabAdapterID, r) || devops.ValidateRepositoryBindingSpec(r) != nil || iid == 0 || iid > devops.MaximumContractInteger {
		return none, "", domain.SourceUnsupported
	}
	base, status := s.verifyProject(ctx, r, required)
	if status != domain.SourceReadable {
		return none, "", status
	}
	var mr struct {
		IID     uint64 `json:"iid"`
		Project int64  `json:"project_id"`
		Source  int64  `json:"source_project_id"`
		Target  int64  `json:"target_project_id"`
		State   string `json:"state"`
		Branch  string `json:"source_branch"`
		Into    string `json:"target_branch"`
		Head    string `json:"sha"`
	}
	path := "projects/" + string(r.ExternalRepositoryID) + "/merge_requests/" + strconv.FormatUint(iid, 10)
	status, _ = s.get(ctx, path, &mr, 0)
	if status != domain.SourceReadable {
		return none, "", status
	}
	change := devops.ChangeIdentity{Number: iid, Action: devops.ChangeUpdated, HeadCommit: mr.Head, TrustedBaseCommit: base}
	if mr.IID != iid || mr.State != "opened" || strconv.FormatInt(mr.Project, 10) != string(r.ExternalRepositoryID) ||
		mr.Source != mr.Project || mr.Target != mr.Project || mr.Into != r.TrustedDefaultBranch ||
		mr.Branch == mr.Into || devops.ValidateTrustedDefaultBranch(mr.Branch) != nil ||
		len(base) != 40 || len(mr.Head) != 40 || strings.Trim(mr.Head, "0") == "" || base == mr.Head || devops.ValidateChangeIdentity(change) != nil {
		return none, "", domain.SourceChanged
	}
	return change, mr.Branch, domain.SourceReadable
}

// openChange watches one exact source/target pair. The list is a hint, never
// the authority for a commit. An ambiguous page, fork or moving head fails shut.
func (s *session) openChange(ctx context.Context, r devops.RepositoryBindingSpec, branch string) domain.RepositoryObservation {
	fail := func(status string) domain.RepositoryObservation { return domain.RepositoryObservation{Status: status} }
	query := url.Values{"scope": {"all"}, "state": {"opened"}, "source_branch": {branch}, "target_branch": {r.TrustedDefaultBranch}, "per_page": {"2"}, "page": {"1"}}
	var rows []struct {
		IID    uint64 `json:"iid"`
		Source int64  `json:"source_project_id"`
	}
	path := "projects/" + string(r.ExternalRepositoryID) + "/merge_requests?" + query.Encode()
	status, more := s.get(ctx, path, &rows, 0)
	if status != domain.SourceReadable {
		return fail(status)
	}
	if rows == nil || more || len(rows) > 1 {
		return fail(domain.SourceChanged)
	}
	out := domain.RepositoryObservation{Status: status, Items: []devops.RepositoryBindingSpec{r}}
	if len(rows) == 0 {
		return out
	}
	m := rows[0]
	if strconv.FormatInt(m.Source, 10) != string(r.ExternalRepositoryID) {
		return fail(domain.SourceChanged)
	}
	change, actual, status := s.mergeRequest(ctx, r, m.IID, 20)
	if status != domain.SourceReadable {
		return fail(status)
	}
	if actual != branch {
		return fail(domain.SourceChanged)
	}
	// The list projection may lag a push. Use only its identity, then
	// corroborate the current MR detail with the exact same-project source ref.
	tip, status := s.branchTip(ctx, r, branch, false)
	if status != domain.SourceReadable {
		return fail(status)
	}
	if tip != change.HeadCommit {
		return fail(domain.SourceChanged)
	}
	out.Change = &change
	out.SourceBranch = branch
	return out
}
