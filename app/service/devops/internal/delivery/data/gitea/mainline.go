package gitea

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/url"
	"strconv"

	git "github.com/go-git/go-git/v5"
	gitconfig "github.com/go-git/go-git/v5/config"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/object"
	devops "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/sourcetrust"
)

// FetchMerge uses the operator's loopback route to the same pinned Git
// instance. Only a successful Matrix check and an authoritative merged PR
// with an unchanged default branch can select a commit.
func (*Adapter) FetchMerge(ctx context.Context, client *http.Client, token []byte, run devops.PipelineRun, binding devops.RepositoryBinding, connection devops.SourceConnection, expected string, out io.Writer) error {
	origin, managed := sourcetrust.PublicOrigin(connection.Spec.EndpointOrigin)
	if !managed || connection.Spec.AdapterID != AdapterID || len(token) < 32 || client == nil || client.CheckRedirect == nil {
		return domain.ErrPublicationDenied
	}
	remote, path, err := fetchRepositoryURL(origin, binding.Spec.RepositoryPath)
	if err != nil {
		return domain.ErrPublicationDenied
	}
	api := "/api/v1/repos/" + binding.Spec.RepositoryPath
	var repo repositoryResponse
	status, err := providerJSON(ctx, client, origin, api, token, &repo)
	if err != nil || status != http.StatusOK || !repositoryMatches(connection, binding, repo) || repo.Permissions == nil || !repo.Permissions.Pull {
		return domain.ErrPublicationDenied
	}
	var pr struct {
		pullRequest
		Merged bool         `json:"merged"`
		Commit string       `json:"merge_commit_sha"`
		Author userResponse `json:"user"`
	}
	pull := api + "/pulls/" + strconv.FormatUint(run.Input.Change.Number, 10)
	status, err = providerJSON(ctx, client, origin, pull, token, &pr)
	if err != nil || status != http.StatusOK || !pr.Merged || pr.Commit != expected || !validSHA1(expected) ||
		pr.Number != int64(run.Input.Change.Number) || pr.Head.SHA != run.Input.Change.HeadCommit ||
		pr.Base.Ref != binding.Spec.TrustedDefaultBranch || pr.Base.RepoID != repo.ID || pr.Head.RepoID != repo.ID {
		return domain.ErrPublicationDenied
	}
	if permitted, e := approvedPull(ctx, client, token, origin, api, pull, pr.Base.Ref, pr.Author.ID, pr.Head.SHA); e != nil || !permitted {
		return domain.ErrPublicationDenied
	}
	gitRepo, commit, err := mergedTree(ctx, client, origin, remote, path, token, binding.Spec.TrustedDefaultBranch, expected)
	if err != nil {
		return err
	}
	if err = domain.SelectMerge(run, expected, []string{commit.ParentHashes[0].String(), commit.ParentHashes[1].String()}); err != nil {
		return err
	}
	_, err = archiveCommit(ctx, gitRepo, commit, out)
	return err
}

// Read the trusted default branch only. A merged flag cannot select an
// arbitrary revision, a different tip, a squash or an octopus merge.
func mergedTree(ctx context.Context, client *http.Client, origin, remote, path string, token []byte, name, expected string) (*git.Repository, *object.Commit, error) {
	branch := plumbing.ReferenceName("refs/heads/" + name)
	if branch.Validate() != nil {
		return nil, nil, domain.ErrPublicationDenied
	}
	gitRepo, err := fetchReferences(ctx, client, origin, remote, path, token, []gitconfig.RefSpec{
		gitconfig.RefSpec("+" + branch.String() + ":" + localBaseReference.String()),
	}, 1)
	if err != nil || !referenceMatches(gitRepo, localBaseReference, plumbing.NewHash(expected)) {
		return nil, nil, domain.ErrPublicationDenied
	}
	commit, err := gitRepo.CommitObject(plumbing.NewHash(expected))
	if err != nil || commit.Hash.String() != expected || len(commit.ParentHashes) != 2 {
		return nil, nil, domain.ErrPublicationDenied
	}
	return gitRepo, commit, nil
}

func approvedPull(ctx context.Context, client *http.Client, token []byte, origin, api, pull, branch string, author int64, head string) (bool, error) {
	var policy protection
	status, err := providerJSON(ctx, client, origin, api+"/branch_protections/"+url.PathEscape(branch), token, &policy)
	if err != nil || status != http.StatusOK || policy.Branch != branch {
		return false, domain.ErrPublicationDenied
	}
	var reviews []pullReview
	status, err = providerJSON(ctx, client, origin, pull+"/reviews?limit=50&page=1", token, &reviews)
	if err != nil || status != http.StatusOK || reviews == nil || len(reviews) >= 50 {
		return false, domain.ErrPublicationDenied
	}
	return policy.permits(author, head, reviews), nil
}

// ObserveMerge fetches a tree only for an explicit comparison of a confirmed merge. A second pull and
// branch read fences head/base movement while we are collecting reviews.
// No snapshot is suitable for bypassing provider-side merge checks.
func (*Adapter) ObserveMerge(ctx context.Context, client *http.Client, token []byte, source devops.SourceConnectionSpec, q domain.MergeProbe) (domain.MergeObservation, error) {
	var none domain.MergeObservation
	origin, managed := sourcetrust.PublicOrigin(source.EndpointOrigin)
	b := q.Binding
	if !managed || source.AdapterID != AdapterID || !q.Matches(q.Scope, b.SourceConnectionID, source) || len(token) < 32 || client == nil || client.CheckRedirect == nil {
		return none, domain.ErrPublicationDenied
	}
	remote, path, err := fetchRepositoryURL(origin, b.RepositoryPath)
	if err != nil {
		return none, domain.ErrPublicationDenied
	}
	api := "/api/v1/repos/" + b.RepositoryPath
	get := func(path string, dst any) bool {
		code, err := providerJSON(ctx, client, origin, path, token, dst)
		return err == nil && code == http.StatusOK
	}
	var repo repositoryResponse
	if !get(api, &repo) || !repositoryMatches(devops.SourceConnection{Spec: source}, devops.RepositoryBinding{Spec: b}, repo) || repo.Permissions == nil || !repo.Permissions.Pull {
		return none, domain.ErrPublicationDenied
	}
	pull := api + "/pulls/" + strconv.FormatUint(q.Number, 10)
	branchTip := func() string {
		var branch struct {
			Name   string `json:"name"`
			Commit struct {
				ID string `json:"id"`
			} `json:"commit"`
		}
		if !get(api+"/branches/"+url.PathEscape(b.TrustedDefaultBranch), &branch) || branch.Name != b.TrustedDefaultBranch || !validSHA1(branch.Commit.ID) {
			return ""
		}
		return branch.Commit.ID
	}
	read := func() (domain.MergeObservation, int64, error) {
		var pr struct {
			pullRequest
			State     string       `json:"state"`
			Author    userResponse `json:"user"`
			Mergeable *bool        `json:"mergeable"`
			Draft     bool         `json:"draft"`
		}
		if !get(pull, &pr) || pr.Number != int64(q.Number) || pr.Base.Ref != b.TrustedDefaultBranch || pr.Head.RepoID != repo.ID || pr.Base.RepoID != repo.ID || !validSHA1(pr.Head.SHA) || !validSHA1(pr.Base.SHA) {
			return none, 0, domain.ErrPublicationDenied
		}
		o := domain.MergeObservation{Head: pr.Head.SHA, Base: pr.Base.SHA}
		switch {
		case pr.Merged:
			o.State = "MERGED"
			if q.VerifyCommit != "" && validSHA1(pr.MergeCommit) {
				o.Commit, o.Tip = pr.MergeCommit, branchTip()
			}
		case pr.State == "closed":
			o.State = "CLOSED"
		case pr.State == "open":
			o.State, o.Base = "OPEN", branchTip()
			if o.Base == "" {
				return none, 0, domain.ErrPublicationDenied
			}
			if !pr.Draft && o.Base == pr.Base.SHA {
				o.Mergeable = pr.Mergeable
			}
		default:
			return none, 0, domain.ErrPublicationDenied
		}
		return o, pr.Author.ID, nil
	}
	first, author, err := read()
	if q.VerifyCommit != "" {
		if err != nil || first.State != "MERGED" || first.Commit != q.VerifyCommit || first.Tip != q.VerifyCommit {
			return first, err
		}
		approved, e := approvedPull(ctx, client, token, origin, api, pull, b.TrustedDefaultBranch, author, first.Head)
		if e != nil || !approved {
			return none, domain.ErrPublicationDenied
		}
		repo, commit, e := mergedTree(ctx, client, origin, remote, path, token, b.TrustedDefaultBranch, q.VerifyCommit)
		if e != nil || commit.ParentHashes[1].String() != first.Head {
			return none, domain.ErrPublicationDenied
		}
		h := sha256.New()
		if _, e = archiveCommit(ctx, repo, commit, h); e != nil {
			return none, e
		}
		last, again, e := read()
		if e != nil || author != again || first != last {
			return none, domain.ErrPublicationDenied
		}
		last.Base = commit.ParentHashes[0].String()
		last.ReviewsSatisfied = true
		last.Archive = "sha256:" + hex.EncodeToString(h.Sum(nil))
		return last, nil
	}
	if err != nil || first.Mergeable == nil || !*first.Mergeable {
		return first, err
	}
	approved, err := approvedPull(ctx, client, token, origin, api, pull, b.TrustedDefaultBranch, author, first.Head)
	if err != nil {
		return none, err
	}
	last, again, err := read()
	if err != nil {
		return none, err
	}
	if author != again || first.Base != last.Base || first.Head != last.Head {
		last.Mergeable = nil
		return last, nil
	}
	last.ReviewsSatisfied = approved
	return last, nil
}

type protection struct {
	Branch       string `json:"rule_name"`
	Required     int    `json:"required_approvals"`
	DismissStale bool   `json:"dismiss_stale_approvals"`
	Push         *bool  `json:"enable_push"`
}

type pullReview struct {
	User      userResponse `json:"user"`
	State     string       `json:"state"`
	Commit    string       `json:"commit_id"`
	Stale     bool         `json:"stale"`
	Dismissed bool         `json:"dismissed"`
	Official  bool         `json:"official"`
}

// This delivery profile requires an independent, current approval. Never
// count an author, a repeat voter or a review for another commit.
func (p protection) permits(author int64, head string, reviews []pullReview) bool {
	if author <= 0 || p.Required < 1 || !p.DismissStale || p.Push == nil || *p.Push || len(reviews) >= 50 {
		return false
	}
	voters := make(map[int64]bool)
	for _, r := range reviews {
		if !r.Official || r.Dismissed || r.Stale || r.Commit != head || r.User.ID <= 0 || r.User.ID == author {
			continue
		}
		switch r.State {
		case "APPROVED":
			voters[r.User.ID] = true
		case "COMMENT":
			continue
		default:
			return false
		}
	}
	return len(voters) >= p.Required
}
