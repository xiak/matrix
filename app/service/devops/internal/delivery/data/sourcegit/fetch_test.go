package sourcegit

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/go-git/go-billy/v5"
	"github.com/go-git/go-billy/v5/memfs"
	git "github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/go-git/go-git/v5/storage/memory"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/sourcearchive"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/sourceacquisition"
)

func TestArchiveCandidateVerifiesBothTreesAndRejectsAmbiguousHistory(t *testing.T) {
	ctx := context.Background()
	fs := memfs.New()
	repo, err := git.Init(memory.NewStorage(), fs)
	if err != nil {
		t.Fatal(err)
	}
	w, err := repo.Worktree()
	if err != nil {
		t.Fatal(err)
	}
	commit := func(price, shipping string, parents ...plumbing.Hash) *object.Commit {
		t.Helper()
		for name, body := range map[string]string{"price": price, "shipping": shipping} {
			writeBillyFile(t, fs, name, body, 0644)
			if _, e := w.Add(name); e != nil {
				t.Fatal(e)
			}
		}
		h, e := w.Commit("change", &git.CommitOptions{Author: &object.Signature{Name: "Matrix", Email: "matrix@example.com", When: time.Unix(0, 0).UTC()}, Parents: parents, AllowEmptyCommits: true})
		if e != nil {
			t.Fatal(e)
		}
		c, e := repo.CommitObject(h)
		if e != nil {
			t.Fatal(e)
		}
		return c
	}
	original := commit("120", "15")
	target := commit("99", "15", original.Hash)
	head := commit("120", "5", original.Hash)
	merged := commit("99", "5", target.Hash, head.Hash)
	var actual, want bytes.Buffer
	if _, err := ArchiveCommit(ctx, repo, merged, &want); err != nil {
		t.Fatal(err)
	}
	result, err := archiveCandidate(ctx, repo, target, head, &actual)
	if err != nil || result.MergeBase != original.Hash.String() || !bytes.Equal(actual.Bytes(), want.Bytes()) {
		t.Fatal("combined snapshot differs from actual merge", err)
	}
	actual.Reset()
	if _, e := archiveCandidate(ctx, repo, original, head, &actual); e != nil || bytes.Equal(actual.Bytes(), want.Bytes()) {
		t.Fatal("fast forward candidate", e)
	}
	actual.Reset()
	conflict := commit("89", "15", original.Hash)
	if _, e := archiveCandidate(ctx, repo, target, conflict, &actual); !errors.Is(e, sourcearchive.ErrPathConflict) || actual.Len() != 0 {
		t.Fatal("conflict fell back to head", e)
	}
	opposite := commit("99", "5", head.Hash, target.Hash)
	shallow := commit("100", "5", head.Hash, plumbing.NewHash(strings.Repeat("7", 40)))
	for _, pair := range [][2]*object.Commit{{merged, opposite}, {target, shallow}, {merged, target}, {head, head}} {
		if _, e := archiveCandidate(ctx, repo, pair[0], pair[1], &actual); !errors.Is(e, sourceacquisition.ErrSourceUnavailable) || actual.Len() != 0 {
			t.Fatal("ambiguous, truncated or already merged", e)
		}
	}
}

func TestArchiveCommitWalksBlobsWithoutCheckoutAndRejectsSymlinks(t *testing.T) {
	storage := memory.NewStorage()
	filesystem := memfs.New()
	repository, err := git.Init(storage, filesystem)
	if err != nil {
		t.Fatal(err)
	}
	if err := filesystem.MkdirAll("cmd/matrix", 0o755); err != nil {
		t.Fatal(err)
	}
	writeBillyFile(t, filesystem, "README.md", "matrix\n", 0o644)
	writeBillyFile(t, filesystem, "cmd/matrix/main.go", "package main\n", 0o755)
	worktree, err := repository.Worktree()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := worktree.Add("README.md"); err != nil {
		t.Fatal(err)
	}
	if _, err := worktree.Add("cmd/matrix/main.go"); err != nil {
		t.Fatal(err)
	}
	commitHash, err := worktree.Commit("fixture", &git.CommitOptions{
		Author: &object.Signature{
			Name: "Matrix", Email: "matrix@example.com",
			When: time.Unix(0, 0).UTC(),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	commit, err := repository.CommitObject(commitHash)
	if err != nil {
		t.Fatal(err)
	}
	var archive bytes.Buffer
	content, err := ArchiveCommit(context.Background(), repository, commit, &archive)
	if err != nil || content.PathCount != 2 ||
		content.ExpandedBytes != int64(len("matrix\n")+len("package main\n")) {
		t.Fatalf("archive content=%#v err=%v", content, err)
	}
	inspected, err := sourcearchive.Inspect(context.Background(), bytes.NewReader(archive.Bytes()))
	if err != nil || inspected != content {
		t.Fatalf("inspected=%#v want=%#v err=%v", inspected, content, err)
	}
	assertArchiveModes(t, archive.Bytes(), map[string]int64{
		"README.md": 0o644, "cmd/matrix/main.go": 0o755,
	})

	var scoped bytes.Buffer
	summary, err := archiveDirectory(t.Context(), repository, commit, "cmd/matrix", &scoped)
	if err != nil || summary.PathCount != 1 {
		t.Fatal("scoped archive", summary, err)
	}
	assertArchiveModes(t, scoped.Bytes(), map[string]int64{"main.go": 0o755})
	for _, bad := range []string{"missing", "README.md", "cmd/matrix/main.go", "cmd/../cmd"} {
		if _, err := archiveDirectory(t.Context(), repository, commit, bad, io.Discard); err == nil {
			t.Fatalf("accepted %q as source directory", bad)
		}
	}

	if err := filesystem.Symlink("README.md", "source-link"); err != nil {
		t.Skipf("in-memory filesystem cannot create a symlink: %v", err)
	}
	if _, err := worktree.Add("source-link"); err != nil {
		t.Fatal(err)
	}
	symlinkHash, err := worktree.Commit("symlink", &git.CommitOptions{
		Author: &object.Signature{
			Name: "Matrix", Email: "matrix@example.com",
			When: time.Unix(1, 0).UTC(),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	symlinkCommit, err := repository.CommitObject(symlinkHash)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ArchiveCommit(context.Background(), repository, symlinkCommit, io.Discard); !errors.Is(err, sourceacquisition.ErrSourceUnavailable) {
		t.Fatalf("symlink tree error=%v", err)
	}
}

func TestClosedGitTransportRejectsEveryUnapprovedRequestShape(t *testing.T) {
	called := 0
	transport := &closedGitTransport{
		base: roundTripperFunc(func(*http.Request) (*http.Response, error) {
			called++
			return &http.Response{
				StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("response")),
				ContentLength: 8,
			}, nil
		}),
		endpointOrigin: "https://git.example.com", repositoryPath: "/matrix/service.git",
	}
	requests := []string{
		"http://git.example.com/matrix/service.git/info/refs?service=git-upload-pack",
		"https://other.example.com/matrix/service.git/info/refs?service=git-upload-pack",
		"https://git.example.com/matrix/other.git/info/refs?service=git-upload-pack",
		"https://git.example.com/matrix/service.git/info/refs?service=git-receive-pack",
	}
	for _, rawURL := range requests {
		request, err := http.NewRequest(http.MethodGet, rawURL, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := transport.RoundTrip(request); !errors.Is(err, sourceacquisition.ErrSourceUnavailable) {
			t.Fatalf("request %q error=%v", rawURL, err)
		}
	}
	if called != 0 {
		t.Fatalf("unapproved transport called its network boundary %d times", called)
	}
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (function roundTripperFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return function(request)
}

func writeBillyFile(
	t *testing.T,
	filesystem billy.Filesystem,
	name, content string,
	mode os.FileMode,
) {
	t.Helper()
	file, err := filesystem.OpenFile(name, os.O_CREATE|os.O_TRUNC|os.O_RDWR, mode)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(file, content); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
}

func assertArchiveModes(t *testing.T, document []byte, want map[string]int64) {
	t.Helper()
	gzipReader, err := gzip.NewReader(bytes.NewReader(document))
	if err != nil {
		t.Fatal(err)
	}
	defer gzipReader.Close()
	tarReader := tar.NewReader(gzipReader)
	got := make(map[string]int64)
	for {
		header, err := tarReader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		got[header.Name] = header.Mode
	}
	for name, mode := range want {
		if got[name] != mode {
			t.Fatalf("archive mode %s=%#o want=%#o", name, got[name], mode)
		}
	}
}
