package gitea

import (
	"context"
	"io"
	"net/http"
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
	url, path, err := fetchRepositoryURL(origin, binding.Spec.RepositoryPath)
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
		Merged bool   `json:"merged"`
		Commit string `json:"merge_commit_sha"`
	}
	status, err = providerJSON(ctx, client, origin, api+"/pulls/"+strconv.FormatUint(run.Input.Change.Number, 10), token, &pr)
	if err != nil || status != http.StatusOK || !pr.Merged || pr.Commit != expected || !validSHA1(expected) || pr.Number != int64(run.Input.Change.Number) || pr.Head.SHA != run.Input.Change.HeadCommit ||
		pr.Base.Ref != binding.Spec.TrustedDefaultBranch || pr.Base.RepoID != repo.ID || pr.Head.RepoID != repo.ID {
		return domain.ErrPublicationDenied
	}
	branch := plumbing.ReferenceName("refs/heads/" + binding.Spec.TrustedDefaultBranch)
	if branch.Validate() != nil {
		return domain.ErrPublicationDenied
	}
	gitRepo, err := fetchReferences(ctx, client, origin, url, path, token, []gitconfig.RefSpec{gitconfig.RefSpec("+" + branch.String() + ":" + localBaseReference.String())})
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
