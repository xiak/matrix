// Package sourcegit reads exact refs using a closed HTTPS transport shared
// by the source adapters. Provider identity and permissions stay upstream.
package sourcegit

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	git "github.com/go-git/go-git/v5"
	gitconfig "github.com/go-git/go-git/v5/config"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/filemode"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/go-git/go-git/v5/plumbing/transport/client"
	githttp "github.com/go-git/go-git/v5/plumbing/transport/http"
	"github.com/go-git/go-git/v5/storage/memory"
	devopsv1 "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/sourcearchive"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/runlifecycle"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/sourceacquisition"
)

const (
	gitDialTimeout            = 5 * time.Second
	gitResponseHeaderTimeout  = 10 * time.Second
	maximumAdvertisementBytes = int64(1024 * 1024)
	maximumUploadPackBytes    = sourcearchive.MaximumExpandedBytes + sourcearchive.MaximumArchiveBytes
	maximumTreeDepth          = 128
	gitAuthenticationUsername = "matrix-source-fetch"
	localBaseReference        = plumbing.ReferenceName("refs/matrix/base")
	localHeadReference        = plumbing.ReferenceName("refs/matrix/head")
)

var httpsProtocolMutex sync.Mutex

func NewClient(roots *x509.CertPool) *http.Client {
	dialer := &net.Dialer{Timeout: gitDialTimeout, KeepAlive: -1}
	transport := &http.Transport{
		Proxy:                  nil,
		DialContext:            dialer.DialContext,
		ForceAttemptHTTP2:      true,
		DisableCompression:     true,
		DisableKeepAlives:      true,
		TLSHandshakeTimeout:    gitDialTimeout,
		ResponseHeaderTimeout:  gitResponseHeaderTimeout,
		ExpectContinueTimeout:  time.Second,
		MaxResponseHeaderBytes: maximumAdvertisementBytes,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
	}
	return &http.Client{
		Transport: transport,
		Timeout:   sourceacquisition.AcquisitionDeadline,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("provider redirects are not permitted")
		},
	}
}

// Fetch checks both tips before materializing a snapshot, including HEAD-only checks.
func Fetch(ctx context.Context, command sourceacquisition.Command, destination io.Writer, providerClient *http.Client, token []byte, headRef string) (sourceacquisition.ArchiveContent, error) {
	if providerClient == nil || providerClient.CheckRedirect == nil || len(token) == 0 || destination == nil || sourceacquisition.ValidateCommand(command) != nil || command.Lease.Mode != runlifecycle.ClaimExecute {
		return sourceacquisition.ArchiveContent{}, sourceacquisition.ErrSourceUnavailable
	}
	headCommit := command.Lease.Run.Input.Change.HeadCommit
	baseCommit := command.Lease.Run.Input.Change.TrustedBaseCommit
	if !ValidSHA1(headCommit) || !ValidSHA1(baseCommit) {
		return sourceacquisition.ArchiveContent{}, sourceacquisition.ErrSourceUnavailable
	}
	repositoryURL, repositoryPath, err := fetchRepositoryURL(
		command.Connection.Spec.EndpointOrigin,
		command.BindingRevision.Spec.RepositoryPath,
	)
	if err != nil {
		return sourceacquisition.ArchiveContent{}, sourceacquisition.ErrSourceUnavailable
	}

	baseSource := plumbing.ReferenceName(
		"refs/heads/" + command.BindingRevision.Spec.TrustedDefaultBranch,
	)
	headSource := plumbing.ReferenceName(headRef)
	if baseSource.Validate() != nil || headSource.Validate() != nil {
		return sourceacquisition.ArchiveContent{}, sourceacquisition.ErrSourceUnavailable
	}
	refspecs := []gitconfig.RefSpec{
		gitconfig.RefSpec("+" + baseSource.String() + ":" + localBaseReference.String()),
		gitconfig.RefSpec("+" + headSource.String() + ":" + localHeadReference.String()),
	}
	step := command.Revision.Spec.Checkout()
	depth := 1
	switch step.Mode {
	case devopsv1.CheckoutHead:
	case devopsv1.CheckoutMergeCandidate:
		depth = 64
	default:
		return sourceacquisition.ArchiveContent{}, sourceacquisition.ErrSourceUnavailable
	}
	repository, err := fetchReferences(ctx, providerClient, command.Connection.Spec.EndpointOrigin, repositoryURL, repositoryPath, token, refspecs, depth)
	if err != nil {
		return sourceacquisition.ArchiveContent{}, err
	}
	expectedHead := plumbing.NewHash(headCommit)
	expectedBase := plumbing.NewHash(baseCommit)
	if !referenceMatches(repository, localHeadReference, expectedHead) ||
		!referenceMatches(repository, localBaseReference, expectedBase) {
		return sourceacquisition.ArchiveContent{}, sourceacquisition.ErrCommitMismatch
	}
	head, err := repository.CommitObject(expectedHead)
	if err != nil || head.Hash != expectedHead {
		return sourceacquisition.ArchiveContent{}, sourceacquisition.ErrSourceUnavailable
	}
	base, err := repository.CommitObject(expectedBase)
	if err != nil || base.Hash != expectedBase {
		return sourceacquisition.ArchiveContent{}, sourceacquisition.ErrSourceUnavailable
	}
	if step.Mode == devopsv1.CheckoutMergeCandidate {
		return archiveCandidate(ctx, repository, base, head, destination)
	}
	dir := command.Revision.Spec.SourceDirectory
	if dir != "" && command.Connection.Spec.AdapterID != devopsv1.GitLabAdapterID {
		return sourceacquisition.ArchiveContent{}, sourceacquisition.ErrSourceUnavailable
	}
	return archiveDirectory(ctx, repository, head, dir, destination)
}

func fetchWithHTTPSClient(httpClient *http.Client, fetch func() error) error {
	httpsProtocolMutex.Lock()
	defer httpsProtocolMutex.Unlock()
	previous, found := client.Protocols["https"]
	client.InstallProtocol("https", githttp.NewClientWithOptions(httpClient, &githttp.ClientOptions{
		CacheMaxEntries: 1, RedirectPolicy: githttp.NoFollowRedirects,
	}))
	defer func() {
		if found {
			client.InstallProtocol("https", previous)
		} else {
			delete(client.Protocols, "https")
		}
	}()
	return fetch()
}

func ArchiveCommit(
	ctx context.Context,
	repository *git.Repository,
	commit *object.Commit,
	destination io.Writer,
) (sourceacquisition.ArchiveContent, error) {
	return archiveDirectory(ctx, repository, commit, "", destination)
}

func archiveDirectory(ctx context.Context, repository *git.Repository, commit *object.Commit, dir string, destination io.Writer) (sourceacquisition.ArchiveContent, error) {
	if ctx == nil || repository == nil || commit == nil || destination == nil {
		return sourceacquisition.ArchiveContent{}, sourceacquisition.ErrSourceUnavailable
	}
	tree, err := commit.Tree()
	if err != nil {
		return sourceacquisition.ArchiveContent{}, Failure(ctx, err)
	}
	if dir != "" {
		for _, part := range strings.Split(dir, "/") {
			entry, err := tree.FindEntry(part)
			if err != nil || entry.Mode != filemode.Dir {
				return sourceacquisition.ArchiveContent{}, sourceacquisition.ErrSourceUnavailable
			}
			tree, err = repository.TreeObject(entry.Hash)
			if err != nil {
				return sourceacquisition.ArchiveContent{}, Failure(ctx, err)
			}
		}
	}
	state := treeWalkState{}
	if err := collectSourceFiles(ctx, repository, tree, "", 0, &state); err != nil {
		return sourceacquisition.ArchiveContent{}, Failure(ctx, err)
	}
	content, err := sourcearchive.Write(ctx, destination, state.files)
	if err != nil {
		return sourceacquisition.ArchiveContent{}, Failure(ctx, err)
	}
	return content, nil
}

type treeWalkState struct {
	entries       uint64
	expandedBytes int64
	files         []sourcearchive.File
}

func collectSourceFiles(
	ctx context.Context,
	repository *git.Repository,
	tree *object.Tree,
	prefix string,
	depth int,
	state *treeWalkState,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if depth > maximumTreeDepth || state == nil || tree == nil {
		return sourcearchive.ErrInvalid
	}
	entries := append([]object.TreeEntry(nil), tree.Entries...)
	sort.Slice(entries, func(left, right int) bool { return entries[left].Name < entries[right].Name })
	for index, entry := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		if index > 0 && entries[index-1].Name == entry.Name ||
			entry.Name == "" || strings.Contains(entry.Name, "/") ||
			state.entries >= sourcearchive.MaximumPathCount {
			return sourcearchive.ErrInvalid
		}
		state.entries++
		filePath := entry.Name
		if prefix != "" {
			filePath = prefix + "/" + entry.Name
		}
		if sourcearchive.ValidatePath(filePath) != nil {
			return sourcearchive.ErrInvalid
		}
		switch entry.Mode {
		case filemode.Dir:
			child, err := repository.TreeObject(entry.Hash)
			if err != nil {
				return err
			}
			if err := collectSourceFiles(ctx, repository, child, filePath, depth+1, state); err != nil {
				return err
			}
		case filemode.Regular, filemode.Executable:
			blob, err := repository.BlobObject(entry.Hash)
			if err != nil || blob.Size < 0 ||
				blob.Size > sourcearchive.MaximumExpandedBytes-state.expandedBytes {
				return sourcearchive.ErrInvalid
			}
			state.expandedBytes += blob.Size
			fileBlob := blob
			state.files = append(state.files, sourcearchive.File{
				BlobID: entry.Hash.String(),
				Path:   filePath, Executable: entry.Mode == filemode.Executable, Size: blob.Size,
				Open: fileBlob.Reader,
			})
		default:
			return sourcearchive.ErrInvalid
		}
	}
	return nil
}

func referenceMatches(
	repository *git.Repository,
	name plumbing.ReferenceName,
	want plumbing.Hash,
) bool {
	reference, err := repository.Reference(name, true)
	return err == nil && reference.Name() == name && reference.Hash() == want
}

func ValidSHA1(value string) bool {
	if len(value) != 40 {
		return false
	}
	for _, character := range value {
		if character < '0' || character > '9' && character < 'a' || character > 'f' {
			return false
		}
	}
	return true
}

func fetchRepositoryURL(endpointOrigin, repositoryPath string) (string, string, error) {
	segments := strings.Split(repositoryPath, "/")
	endpoint, err := url.Parse(endpointOrigin)
	if err != nil || len(segments) < 2 || endpoint.Scheme != "https" || endpoint.Host == "" ||
		endpoint.User != nil || endpoint.Path != "" || endpoint.RawPath != "" ||
		endpoint.RawQuery != "" || endpoint.ForceQuery || endpoint.Fragment != "" {
		return "", "", errors.New("Git fetch origin is invalid")
	}
	for _, segment := range segments {
		if segment == "" || segment == "." || segment == ".." || url.PathEscape(segment) != segment {
			return "", "", errors.New("Git repository path is invalid")
		}
	}
	repositoryURLPath := "/" + repositoryPath + ".git"
	endpoint.Path = repositoryURLPath
	return endpoint.String(), repositoryURLPath, nil
}

func Failure(ctx context.Context, cause error) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	if errors.Is(cause, sourceacquisition.ErrCommitMismatch) {
		return sourceacquisition.ErrCommitMismatch
	}
	if errors.Is(cause, context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}
	return sourceacquisition.ErrSourceUnavailable
}

type closedGitTransport struct {
	base           http.RoundTripper
	endpointOrigin string
	repositoryPath string
}

func (transport *closedGitTransport) CloseIdleConnections() {
	if closer, ok := transport.base.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
}

func (transport *closedGitTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if transport == nil || transport.base == nil || request == nil || request.URL == nil {
		return nil, sourceacquisition.ErrSourceUnavailable
	}
	origin := request.URL.Scheme + "://" + request.URL.Host
	infoRefs := transport.repositoryPath + "/info/refs"
	uploadPack := transport.repositoryPath + "/git-upload-pack"
	maximumBytes := maximumUploadPackBytes
	validRequest := request.URL.Scheme == "https" && origin == transport.endpointOrigin &&
		request.URL.User == nil && request.URL.Fragment == "" && request.URL.Opaque == "" &&
		request.URL.RawPath == "" && !request.URL.ForceQuery
	switch {
	case request.Method == http.MethodGet && request.URL.Path == infoRefs &&
		request.URL.RawQuery == "service=git-upload-pack":
		maximumBytes = maximumAdvertisementBytes
	case request.Method == http.MethodPost && request.URL.Path == uploadPack && request.URL.RawQuery == "":
	default:
		validRequest = false
	}
	if !validRequest {
		return nil, sourceacquisition.ErrSourceUnavailable
	}
	response, err := transport.base.RoundTrip(request)
	if err != nil {
		return response, err
	}
	if response == nil || response.Body == nil ||
		(response.ContentLength > maximumBytes && response.ContentLength >= 0) {
		if response != nil && response.Body != nil {
			_ = response.Body.Close()
		}
		return nil, sourceacquisition.ErrSourceUnavailable
	}
	response.Body = &boundedReadCloser{source: response.Body, remaining: maximumBytes}
	return response, nil
}

type boundedReadCloser struct {
	source    io.ReadCloser
	remaining int64
	exhausted bool
}

func (reader *boundedReadCloser) Read(buffer []byte) (int, error) {
	if reader.exhausted {
		return 0, sourceacquisition.ErrSourceUnavailable
	}
	if int64(len(buffer)) > reader.remaining+1 {
		buffer = buffer[:reader.remaining+1]
	}
	written, err := reader.source.Read(buffer)
	reader.remaining -= int64(written)
	if reader.remaining < 0 {
		reader.exhausted = true
		return 0, sourceacquisition.ErrSourceUnavailable
	}
	return written, err
}

func (reader *boundedReadCloser) Close() error {
	return reader.source.Close()
}
func fetchReferences(ctx context.Context, providerClient *http.Client, origin, repositoryURL, repositoryPath string, token []byte, refspecs []gitconfig.RefSpec, depth int) (*git.Repository, error) {
	authentication := &githttp.BasicAuth{
		Username: gitAuthenticationUsername,
		Password: string(token),
	}
	defer func() { authentication.Password = "" }()

	storage := memory.NewStorage()
	repository, err := git.Init(storage, nil)
	if err != nil {
		return nil, sourceacquisition.ErrSourceUnavailable
	}
	remote, err := repository.CreateRemote(&gitconfig.RemoteConfig{
		Name: "origin", URLs: []string{repositoryURL},
	})
	if err != nil {
		return nil, sourceacquisition.ErrSourceUnavailable
	}
	for _, refspec := range refspecs {
		if refspec.Validate() != nil {
			return nil, sourceacquisition.ErrSourceUnavailable
		}
	}

	closedClient := *providerClient
	closedClient.Transport = &closedGitTransport{
		base: providerClient.Transport, endpointOrigin: origin,
		repositoryPath: repositoryPath,
	}
	err = fetchWithHTTPSClient(&closedClient, func() error {
		return remote.FetchContext(ctx, &git.FetchOptions{
			RefSpecs: refspecs, Depth: depth, Auth: authentication,
			Tags: git.NoTags, Force: true,
		})
	})
	closedClient.CloseIdleConnections()
	if err != nil && !errors.Is(err, git.NoErrAlreadyUpToDate) {
		return nil, Failure(ctx, err)
	}

	return repository, nil
}

// Read the trusted default branch only. A merged flag cannot select an
// arbitrary revision, a different tip, a squash or an octopus merge.
func MergedTree(ctx context.Context, client *http.Client, origin, repositoryPath string, token []byte, name, expected string) (*git.Repository, *object.Commit, error) {
	remote, path, err := fetchRepositoryURL(origin, repositoryPath)
	if err != nil {
		return nil, nil, sourceacquisition.ErrSourceUnavailable
	}
	branch := plumbing.ReferenceName("refs/heads/" + name)
	if branch.Validate() != nil {
		return nil, nil, sourceacquisition.ErrSourceUnavailable
	}
	gitRepo, err := fetchReferences(ctx, client, origin, remote, path, token, []gitconfig.RefSpec{
		gitconfig.RefSpec("+" + branch.String() + ":" + localBaseReference.String()),
	}, 1)
	if err != nil || !referenceMatches(gitRepo, localBaseReference, plumbing.NewHash(expected)) {
		return nil, nil, sourceacquisition.ErrSourceUnavailable
	}
	commit, err := gitRepo.CommitObject(plumbing.NewHash(expected))
	if err != nil || commit.Hash.String() != expected || len(commit.ParentHashes) != 2 {
		return nil, nil, sourceacquisition.ErrSourceUnavailable
	}
	return gitRepo, commit, nil
}
