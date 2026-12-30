package gitlab

import (
	"context"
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
