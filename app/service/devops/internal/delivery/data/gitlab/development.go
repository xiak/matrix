package gitlab

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/sourcecredential"
	"github.com/xiak/matrix/app/service/devops/sourcetrust"
)

// TaskWriter never accepts arbitrary refs, URLs, payloads, or user OAuth grants.
type TaskWriter struct {
	Credentials CredentialResolver
	Trust       TrustResolver
}

func (w TaskWriter) open(ctx context.Context, c devops.SourceConnection, d domain.DevelopmentTask) (*session, error) {
	if !d.Valid() || w.Credentials == nil || w.Trust == nil || c.Metadata.Scope.TenantID != d.Tenant || c.Metadata.ID != d.Source || domain.SourceSpecDigest(c.Spec) != d.SourceDigest ||
		c.Status.Health != devops.SourceConnectionReady || c.Spec.AdapterID != devops.GitLabAdapterID || c.Spec.GitLabAccess != "" || devops.ValidateSourceConnection(c) != nil ||
		devops.ValidateRepositoryBindingSpec(d.Spec()) != nil {
		return nil, domain.ErrPublicationDenied
	}
	origin := c.Spec.EndpointOrigin
	ref, err := sourcecredential.GitLabDevelopmentReference(d.Source, origin, c.Spec.FetchCredentialRef, d.Repository)
	if _, managed := sourcetrust.PublicOrigin(origin); managed || err != nil {
		return nil, domain.ErrPublicationDenied
	}
	s, reason := openReference(ctx, c, w.Credentials, w.Trust, ref)
	if reason != "" {
		return nil, domain.ErrDevelopmentUnavailable
	}
	return s, nil
}
func taskSourceError(status string) error {
	switch status {
	case domain.SourceDenied:
		return domain.ErrPublicationDenied
	case domain.SourceChanged:
		return domain.ErrFlowConflict
	}
	return domain.ErrDevelopmentUnavailable
}
func (w TaskWriter) Prepare(ctx context.Context, c devops.SourceConnection, d domain.DevelopmentTask) (string, string, error) {
	s, err := w.open(ctx, c, d)
	if err != nil {
		return "", "", err
	}
	defer s.close()
	base, status := s.verifyProject(ctx, d.Spec(), 30)
	if status != domain.SourceReadable {
		return "", "", taskSourceError(status)
	}
	head, status, absent := s.lookupBranch(ctx, d.Spec(), d.Branch, false)
	if d.State == domain.TaskTodo && absent {
		return base, base, nil
	}
	if status != domain.SourceReadable {
		return "", "", taskSourceError(status)
	}
	if d.State == domain.TaskDeveloping && (head == d.Base || head == base) {
		return "", "", domain.ErrNoTaskCommit
	}
	if d.State != domain.TaskDeveloping {
		return "", "", domain.ErrFlowConflict
	}
	iid, err := s.taskMerge(ctx, d)
	if err != nil {
		return "", "", err
	}
	if iid != 0 {
		return "", "", domain.ErrFlowConflict
	}
	return head, base, nil
}

// Include closed requests. Replaying an interrupted confirmation must never
// create another MR after somebody closed the original.
func (s *session) taskMerge(ctx context.Context, d domain.DevelopmentTask) (uint64, error) {
	query := url.Values{"scope": {"all"}, "state": {"all"}, "source_branch": {d.Branch}, "per_page": {"2"}, "page": {"1"}}
	var rows []struct {
		IID   uint64 `json:"iid"`
		Title string `json:"title"`
		State string `json:"state"`
	}
	status, more := s.get(ctx, "projects/"+string(d.Repository)+"/merge_requests?"+query.Encode(), &rows, 0)
	if status != domain.SourceReadable {
		return 0, taskSourceError(status)
	}
	if rows == nil || more || len(rows) > 1 {
		return 0, domain.ErrFlowConflict
	}
	if len(rows) == 0 {
		return 0, nil
	}
	row := rows[0]
	if row.State != "opened" || row.Title != taskTitle(d) || row.IID == 0 {
		return 0, domain.ErrFlowConflict
	}
	return row.IID, nil
}
func taskTitle(d domain.DevelopmentTask) string { return "Draft: Matrix " + d.ID }
func (s *session) create(ctx context.Context, path string, fields map[string]string, result any) error {
	raw, _ := json.Marshal(fields)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.origin+"/api/v4/projects/"+path, bytes.NewReader(raw))
	if err != nil {
		return domain.ErrDevelopmentUnavailable
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("PRIVATE-TOKEN", string(s.credential.Current))
	resp, err := s.client.Do(req)
	if err != nil {
		return domain.ErrDevelopmentUnavailable
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return domain.ErrPublicationDenied
	}
	if resp.StatusCode != http.StatusCreated || !readJSON(resp, result) {
		return domain.ErrDevelopmentUnavailable
	}
	return nil
}
func (w TaskWriter) Apply(ctx context.Context, c devops.SourceConnection, d domain.DevelopmentTask) (string, uint64, error) {
	s, err := w.open(ctx, c, d)
	if err != nil {
		return "", 0, err
	}
	defer s.close()
	base, status := s.verifyProject(ctx, d.Spec(), 30)
	if status != domain.SourceReadable {
		return "", 0, taskSourceError(status)
	}
	if base != d.Base {
		return "", 0, domain.ErrFlowConflict
	}
	tip, status, absent := s.lookupBranch(ctx, d.Spec(), d.Branch, false)
	if d.State == domain.TaskBranchPending && absent {
		var created struct {
			Name string `json:"name"`
		}
		if err := s.create(ctx, string(d.Repository)+"/repository/branches", map[string]string{"branch": d.Branch, "ref": d.Base}, &created); err != nil {
			return "", 0, err
		}
		if created.Name != d.Branch {
			return "", 0, domain.ErrFlowConflict
		}
		tip, status = s.branchTip(ctx, d.Spec(), d.Branch, false)
	}
	if status != domain.SourceReadable {
		return "", 0, taskSourceError(status)
	}
	if d.State == domain.TaskBranchPending && tip == base {
		return tip, 0, nil
	}
	if d.State != domain.TaskMRPending || tip != d.Head {
		return "", 0, domain.ErrFlowConflict
	}
	iid, err := s.taskMerge(ctx, d)
	if err != nil {
		return "", 0, err
	}
	if iid == 0 {
		var created struct {
			IID     uint64 `json:"iid"`
			Project int64  `json:"project_id"`
			Title   string `json:"title"`
		}
		if err := s.create(ctx, string(d.Repository)+"/merge_requests", map[string]string{"source_branch": d.Branch, "target_branch": d.Target, "title": taskTitle(d)}, &created); err != nil {
			return "", 0, err
		}
		if created.IID == 0 || strconv.FormatInt(created.Project, 10) != string(d.Repository) || created.Title != taskTitle(d) {
			return "", 0, domain.ErrFlowConflict
		}
		iid = created.IID
	}
	change, branch, status := s.mergeRequest(ctx, d.Spec(), iid, 30)
	if status != domain.SourceReadable {
		return "", 0, taskSourceError(status)
	}
	if branch != d.Branch || change.HeadCommit != d.Head || change.TrustedBaseCommit != base {
		return "", 0, domain.ErrFlowConflict
	}
	return tip, iid, nil
}

// Review uses only the project-scoped task credential and a GET. The
// source ref can be gone and the target can have advanced since acceptance.
func (w TaskWriter) Review(ctx context.Context, c devops.SourceConnection, d domain.DevelopmentTask) (domain.TaskReview, error) {
	var zero domain.TaskReview
	if d.State != domain.TaskInReview {
		return zero, domain.ErrFlowConflict
	}
	s, err := w.open(ctx, c, d)
	if err != nil {
		return zero, err
	}
	defer s.close()
	target, status := s.verifyProject(ctx, d.Spec(), 20)
	if status != domain.SourceReadable {
		return zero, taskSourceError(status)
	}
	var mr struct {
		IID          uint64          `json:"iid"`
		Project      int64           `json:"project_id"`
		Source       int64           `json:"source_project_id"`
		Target       int64           `json:"target_project_id"`
		State        string          `json:"state"`
		Draft        *bool           `json:"draft"`
		WIP          *bool           `json:"work_in_progress"`
		Detail       json.RawMessage `json:"detailed_merge_status"`
		Conflicts    json.RawMessage `json:"has_conflicts"`
		Branch       string          `json:"source_branch"`
		Into         string          `json:"target_branch"`
		Head         string          `json:"sha"`
		Commit       string          `json:"merge_commit_sha"`
		Squash       *bool           `json:"squash"`
		SquashCommit string          `json:"squash_commit_sha"`
		MergedAt     time.Time       `json:"merged_at"`
	}
	status, _ = s.get(ctx, "projects/"+string(d.Repository)+"/merge_requests/"+strconv.FormatUint(d.MR, 10), &mr, 0)
	if status != domain.SourceReadable {
		return zero, taskSourceError(status)
	}
	if mr.IID != d.MR || strconv.FormatInt(mr.Project, 10) != string(d.Repository) || mr.Source != mr.Project || mr.Target != mr.Project || mr.Branch != d.Branch || mr.Into != d.Target {
		return zero, domain.ErrFlowConflict
	}
	review := domain.TaskReview{MR: mr.IID, Head: mr.Head, CheckedAt: time.Now().UTC()}
	switch mr.State {
	case "opened":
		// Older GitLab instances may only supply work_in_progress. Missing
		// or contradictory flags do not establish that the MR left draft.
		review.State = "DRAFT_UNKNOWN"
		draft := mr.Draft
		if draft == nil {
			draft = mr.WIP
		}
		if draft != nil && (mr.WIP == nil || *draft == *mr.WIP) {
			if *draft {
				review.State = "DRAFT"
			} else {
				review.State = "OPEN"
			}
		}
		// These optional fields must never invalidate an actual merge
		// receipt. In particular, false has_conflicts is not approval.
		var detail string
		var conflicts bool
		if (len(mr.Detail) == 0 || json.Unmarshal(mr.Detail, &detail) == nil) &&
			(len(mr.Conflicts) == 0 || json.Unmarshal(mr.Conflicts, &conflicts) == nil) {
			if review.State == "OPEN" && detail == "draft_status" {
				review.State = "DRAFT_UNKNOWN"
			}
			review.MergeCheck = mergeCheck(detail, conflicts)
		}
		return review, nil
	case "closed":
		review.State = "CLOSED"
		return review, nil
	case "merged":
		review.State = "MERGED"
	default:
		return zero, domain.ErrFlowConflict
	}
	// GitLab can omit merge_commit_sha for fast-forward merges. Without
	// a merge SHA, require a non-squashed MR and direct proof at the target.
	if mr.Commit == "" && mr.Squash != nil && !*mr.Squash && mr.SquashCommit == "" && target == d.Head {
		mr.Commit = target
	}
	review.Merge = &domain.TaskMerge{MR: mr.IID, Head: mr.Head, Commit: mr.Commit, MergedAt: mr.MergedAt.UTC()}
	return review, nil
}

// Never return raw provider messages, approvers, or URLs to the task reader.
func mergeCheck(detail string, conflicts bool) string {
	if conflicts {
		return "CONFLICT"
	}
	switch detail {
	case "conflict":
		return "CONFLICT"
	case "need_rebase":
		return "REBASE"
	case "not_approved":
		return "APPROVAL"
	case "requested_changes":
		return "CHANGES_REQUESTED"
	case "discussions_not_resolved":
		return "DISCUSSIONS"
	case "ci_still_running":
		return "CI_RUNNING"
	case "ci_must_pass":
		return "CI_REQUIRED"
	case "status_checks_must_pass":
		return "STATUS_CHECKS"
	case "security_policy_violations", "security_policy_pipeline_check":
		return "SECURITY"
	case "merge_request_blocked":
		return "DEPENDENCY"
	case "jira_association_missing":
		return "ISSUE_LINK"
	case "title_regex":
		return "TITLE"
	case "locked_paths", "locked_lfs_files":
		return "LOCKED"
	case "merge_time":
		return "SCHEDULE"
	case "commits_status":
		return "SOURCE"
	case "unchecked", "checking", "preparing", "approvals_syncing":
		return "CHECKING"
	case "mergeable":
		return "NO_BLOCK_REPORTED"
	default:
		return "UNKNOWN"
	}
}
