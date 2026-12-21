package gitea

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strconv"

	gitconfig "github.com/go-git/go-git/v5/config"
	"github.com/go-git/go-git/v5/plumbing"
	devops "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/sourcetrust"
)

// FetchMerge uses the operator's loopback route to the same pinned Git
// instance. Only a successful Matrix check and an authoritative merged PR
// with an unchanged default branch can select a commit.
func FetchMerge(ctx context.Context, client *http.Client, token []byte, run devops.PipelineRun, binding devops.RepositoryBinding, connection devops.SourceConnection, expected string, out io.Writer) error {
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
	var policy protection
	status, err = providerJSON(ctx, client, origin, api+"/branch_protections/"+url.PathEscape(pr.Base.Ref), token, &policy)
	if err != nil || status != http.StatusOK || policy.Branch != pr.Base.Ref {
		return domain.ErrPublicationDenied
	}
	var reviews []pullReview
	status, err = providerJSON(ctx, client, origin, pull+"/reviews?limit=50&page=1", token, &reviews)
	if err != nil || status != http.StatusOK || !policy.permits(pr.Author.ID, pr.Head.SHA, reviews) {
		return domain.ErrPublicationDenied
	}
	branch := plumbing.ReferenceName("refs/heads/" + binding.Spec.TrustedDefaultBranch)
	if branch.Validate() != nil {
		return domain.ErrPublicationDenied
	}
	gitRepo, err := fetchReferences(ctx, client, origin, remote, path, token, []gitconfig.RefSpec{
		gitconfig.RefSpec("+" + branch.String() + ":" + localBaseReference.String()),
	})
	if err != nil || !referenceMatches(gitRepo, localBaseReference, plumbing.NewHash(expected)) {
		return domain.ErrPublicationDenied
	}
	commit, err := gitRepo.CommitObject(plumbing.NewHash(expected))
	if err != nil || commit.Hash.String() != expected || len(commit.ParentHashes) != 2 {
		return domain.ErrPublicationDenied
	}
	if err = domain.SelectMerge(run, expected, []string{commit.ParentHashes[0].String(), commit.ParentHashes[1].String()}); err != nil {
		return err
	}
	_, err = archiveCommit(ctx, gitRepo, commit, out)
	return err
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
