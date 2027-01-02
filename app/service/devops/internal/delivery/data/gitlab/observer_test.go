package gitlab

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/sourcecredential"
)

type identity struct {
	connection devops.SourceConnection
	roots      *x509.CertPool
}
type trust struct{ *identity }

func (t trust) Resolve(_ context.Context, scope devops.ResourceScope, origin string) (*x509.CertPool, bool, error) {
	if t.connection.Metadata.Scope != scope || t.connection.Spec.EndpointOrigin != origin {
		return nil, false, errors.New("trust mismatch")
	}
	return t.roots, true, nil
}

const sampleToken = "test-only-project-credential"

func (i *identity) Resolve(_ context.Context, scope devops.ResourceScope, ref devops.ResourceID) (sourcecredential.Material, error) {
	route, err := sourcecredential.GitLabAPIReference(i.connection.Metadata.ID, i.connection.Spec.EndpointOrigin, i.connection.Spec.FetchCredentialRef)
	if err != nil || i.connection.Metadata.Scope != scope || ref != route {
		return sourcecredential.Material{}, errors.New("route mismatch")
	}
	return sourcecredential.NewMaterial(sourcecredential.PurposeGitLabAPI, []byte(sampleToken), nil)
}

func fixture(t *testing.T, handler http.HandlerFunc) (*Observer, devops.SourceConnection) {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.Header.Get("PRIVATE-TOKEN") != sampleToken || r.Header.Get("Authorization") != "" || strings.Contains(r.RequestURI, sampleToken) {
			t.Error("invalid project read")
			w.WriteHeader(403)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		handler(w, r)
	}))
	t.Cleanup(srv.Close)
	c, err := domain.NewSourceConnection(devops.CreateSourceConnectionRequest{ID: "gitlab-source", Name: "gitlab-source", Spec: devops.SourceConnectionSpec{AdapterID: devops.GitLabAdapterID, EndpointOrigin: srv.URL, FetchCredentialRef: "project-api"}}, devops.ResourceScope{TenantID: "tenant-one"}, time.Now().UTC().Truncate(time.Microsecond))
	if err != nil {
		t.Fatal(err)
	}
	i := &identity{c, x509.NewCertPool()}
	i.roots.AddCert(srv.Certificate())
	o, err := NewObserver(i, trust{i}, i, &memoryGrant{})
	if err != nil {
		t.Fatal(err)
	}
	return o, c
}

func bind(t *testing.T, c devops.SourceConnection, spec devops.RepositoryBindingSpec) devops.RepositoryBinding {
	t.Helper()
	project := devops.DevOpsProject{APIVersion: devops.APIVersion, Kind: "DevOpsProject", Metadata: c.Metadata}
	project.Metadata.ID = "project-test"
	b, err := domain.NewRepositoryBinding(devops.CreateRepositoryBindingRequest{ID: "binding", Name: "binding", ProjectID: project.Metadata.ID, Spec: spec}, project, c, c.Metadata.CreatedAt)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

const (
	row    = `{"id":9007199254740993,"path_with_namespace":"acme/back/services","archived":false,"empty_repo":false,"repository_access_level":"private","default_branch":"release/stable","permissions":{"group_access":{"access_level":20}}}`
	single = "/api/v4/projects/9007199254740993"
	head   = single + "/repository/branches/release%2Fstable"
	proof  = `{"default":true,"name":"release/stable","commit":{"id":"1111111111111111111111111111111111111111"}}`
)

func candidate(c devops.SourceConnection) devops.RepositoryBindingSpec {
	return devops.RepositoryBindingSpec{SourceConnectionID: c.Metadata.ID, ExternalRepositoryID: "9007199254740993", RepositoryPath: "acme/back/services", TrustedDefaultBranch: "release/stable"}
}

type taskCredential struct{ *identity }

func (i taskCredential) Resolve(_ context.Context, scope devops.ResourceScope, ref devops.ResourceID) (sourcecredential.Material, error) {
	c := i.connection
	want, err := sourcecredential.GitLabDevelopmentReference(c.Metadata.ID, c.Spec.EndpointOrigin, c.Spec.FetchCredentialRef, candidate(c).ExternalRepositoryID)
	if err != nil || c.Metadata.Scope != scope || ref != want {
		return sourcecredential.Material{}, errors.New("wrong task credential")
	}
	return sourcecredential.NewMaterial(sourcecredential.PurposeGitLabDevelopment, []byte(sampleToken), nil)
}

func TestTaskGitLabWriteRequiresProjectRoleExactBranchAndNoClosedMR(t *testing.T) {
	for _, variant := range []string{"reader", "mismatched", "closed", "recovered"} {
		t.Run(variant, func(t *testing.T) {
			base, tip := strings.Repeat("1", 40), strings.Repeat("b", 40)
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if req.Method != "GET" || req.Header.Get("PRIVATE-TOKEN") != sampleToken || req.Header.Get("Authorization") != "" {
					t.Error("unexpected write or identity")
					w.WriteHeader(403)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				switch req.URL.EscapedPath() {
				case single:
					project := row
					if variant != "reader" {
						project = strings.Replace(row, ":20}", ":30}", 1)
					}
					fmt.Fprint(w, project)
				case head:
					fmt.Fprint(w, proof)
				case single + "/merge_requests":
					if req.URL.Query().Get("state") != "all" || !strings.HasPrefix(req.URL.Query().Get("source_branch"), "feat/devops-candidates/task-") {
						t.Error("missing task history")
					}
					fmt.Fprint(w, `[{"state":"closed","iid":17}]`)
				default:
					const prefix = single + "/repository/branches/"
					branch := strings.TrimPrefix(req.URL.Path, prefix)
					if !strings.HasPrefix(branch, "feat/devops-candidates/task-") {
						t.Error("unexpected ref")
					}
					commit := base
					if variant == "mismatched" {
						branch = "another"
					}
					if variant == "closed" {
						commit = tip
					}
					fmt.Fprintf(w, `{"name":%q,"default":false,"commit":{"id":%q}}`, branch, commit)
				}
			}))
			defer srv.Close()
			now := time.Now().UTC().Truncate(time.Microsecond)
			c, err := domain.NewSourceConnection(devops.CreateSourceConnectionRequest{ID: "gitlab-source", Name: "gitlab-source", Spec: devops.SourceConnectionSpec{AdapterID: devops.GitLabAdapterID, EndpointOrigin: srv.URL, FetchCredentialRef: "project-api"}}, devops.ResourceScope{TenantID: "tenant-one"}, now)
			if err != nil {
				t.Fatal(err)
			}
			c, _, err = domain.ObserveSourceConnectionHealth(c, c.Metadata.ResourceVersion, domain.SourceConnectionHealthObservation{Health: devops.SourceConnectionReady, Reason: devops.SourceConnectionReasonObserved}, now.Add(time.Second))
			if err != nil {
				t.Fatal(err)
			}
			id := &identity{c, x509.NewCertPool()}
			id.roots.AddCert(srv.Certificate())
			writer := TaskWriter{taskCredential{id}, trust{id}}
			b := bind(t, c, candidate(c))
			route := domain.DevelopmentRoute{Tenant: c.Metadata.Scope.TenantID, Project: b.ProjectID, Owner: "dev", Source: c.Metadata.ID, Repository: b.Spec.ExternalRepositoryID, Workflow: "flow-" + strings.Repeat("b", 32), Digest: domain.ContentDigest([]byte("flow"))}
			d, err := domain.NewDevelopmentTask(route, b, c, domain.DevelopmentCommand{Action: "CREATE", Title: "Review"}, 0, domain.ContentDigest([]byte("retry")), now)
			if err != nil {
				t.Fatal(err)
			}
			advance := func(sha string) {
				d, err = d.Advance(sha, base, 0, now)
				if err != nil {
					t.Fatal(err)
				}
			}
			advance(base)
			if variant == "closed" {
				advance(base)
				advance(tip)
			}
			got, mr, err := writer.Apply(t.Context(), c, d)
			want := domain.ErrFlowConflict
			if variant == "reader" {
				want = domain.ErrPublicationDenied
			}
			if variant == "recovered" {
				if err != nil || got != base || mr != 0 {
					t.Fatal("could not reconcile created branch", err)
				}
			} else if !errors.Is(err, want) || got != "" || mr != 0 {
				t.Fatal("wrong result", got, mr, err)
			}
		})
	}
}

func TestTaskMergeRequiresExactMRAndCheckedHeadAfterSourceDeletion(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	var response string
	target := proof
	o, c := fixture(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.EscapedPath() {
		case single:
			fmt.Fprint(w, row)
		case head:
			fmt.Fprint(w, target)
		case single + "/merge_requests/17":
			fmt.Fprint(w, response)
		default:
			t.Error("source branch is gone")
			w.WriteHeader(404)
		}
	})
	c, _, err := domain.ObserveSourceConnectionHealth(c, c.Metadata.ResourceVersion, domain.SourceConnectionHealthObservation{Health: devops.SourceConnectionReady, Reason: devops.SourceConnectionReasonObserved}, c.Metadata.CreatedAt.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	w := TaskWriter{taskCredential{o.credentials.(*identity)}, o.trust}
	b := bind(t, c, candidate(c))
	route := domain.DevelopmentRoute{Tenant: c.Metadata.Scope.TenantID, Project: b.ProjectID, Owner: "dev", Source: c.Metadata.ID, Repository: b.Spec.ExternalRepositoryID, Workflow: "flow-" + strings.Repeat("b", 32), Digest: domain.ContentDigest([]byte("flow"))}
	d, err := domain.NewDevelopmentTask(route, b, c, domain.DevelopmentCommand{Action: "CREATE", Title: "Review"}, 0, domain.ContentDigest([]byte("create")), now)
	if err != nil {
		t.Fatal(err)
	}
	base, tip := strings.Repeat("a", 40), strings.Repeat("b", 40)
	for i, v := range []string{base, base, tip, tip} {
		var iid uint64
		if i == 3 {
			iid = 17
		}
		d, err = d.Advance(v, base, iid, now)
		if err != nil {
			t.Fatal(err)
		}
	}
	merged := fmt.Sprintf(`{"iid":17,"project_id":9007199254740993,"source_project_id":9007199254740993,"target_project_id":9007199254740993,"state":"merged","source_branch":%q,"target_branch":"release/stable","sha":%q,"merge_commit_sha":%q,"merged_at":"2027-03-06T08:00:00+08:00"}`, d.Branch, tip, strings.Repeat("c", 40))
	merge := func() (*domain.TaskMerge, error) {
		r, err := w.Review(t.Context(), c, d)
		if err != nil {
			return nil, err
		}
		return r.ConfirmedMerge(d)
	}
	opened := strings.Replace(merged, `"state":"merged"`, `"state":"opened"`, 1)
	for flags, want := range map[string]string{
		`"draft":true`:                          "DRAFT",
		`"draft":false`:                         "OPEN",
		`"work_in_progress":true`:               "DRAFT",
		`"draft":null,"work_in_progress":false`: "OPEN",
		`"draft":true,"work_in_progress":false`: "DRAFT_UNKNOWN",
		`"title":"Draft: name"`:                 "DRAFT_UNKNOWN",
	} {
		response = strings.Replace(opened, "{", "{"+flags+",", 1)
		r, err := w.Review(t.Context(), c, d)
		if err != nil {
			t.Fatal(err)
		}
		if state, _, err := r.StatusFor(d); err != nil || state != want || r.Merge != nil {
			t.Fatal(flags, state, err)
		}
	}
	for detail, expected := range map[string]string{
		"conflict": "CONFLICT", "need_rebase": "REBASE", "not_approved": "APPROVAL",
		"requested_changes": "CHANGES_REQUESTED", "discussions_not_resolved": "DISCUSSIONS",
		"ci_still_running": "CI_RUNNING", "ci_must_pass": "CI_REQUIRED", "status_checks_must_pass": "STATUS_CHECKS",
		"security_policy_violations": "SECURITY", "security_policy_pipeline_check": "SECURITY",
		"merge_request_blocked": "DEPENDENCY", "jira_association_missing": "ISSUE_LINK", "title_regex": "TITLE",
		"locked_paths": "LOCKED", "locked_lfs_files": "LOCKED", "merge_time": "SCHEDULE", "commits_status": "SOURCE",
		"unchecked": "CHECKING", "checking": "CHECKING", "preparing": "CHECKING", "approvals_syncing": "CHECKING",
		"mergeable": "NO_BLOCK_REPORTED", "not_open": "UNKNOWN", "provider-secret": "UNKNOWN",
	} {
		response = strings.Replace(opened, "{", fmt.Sprintf(`{"draft":false,"has_conflicts":false,"detailed_merge_status":%q,`, detail), 1)
		r, err := w.Review(t.Context(), c, d)
		if err != nil {
			t.Fatal(err)
		}
		if state, check, err := r.StatusFor(d); err != nil || state != "OPEN" || check != expected {
			t.Fatal(detail, state, check, err)
		}
		if m, err := r.ConfirmedMerge(d); err != nil || m != nil {
			t.Fatal("merge check advanced a task", detail, err)
		}
	}
	for _, row := range []struct{ facts, state, check string }{
		{`"draft":false,"merge_status":"can_be_merged","has_conflicts":false`, "OPEN", "UNKNOWN"},
		{`"draft":false,"detailed_merge_status":{"untrusted":1}`, "OPEN", "UNKNOWN"},
		{`"draft":false,"detailed_merge_status":"mergeable","has_conflicts":"yes"`, "OPEN", "UNKNOWN"},
		{`"draft":false,"detailed_merge_status":"mergeable","has_conflicts":true`, "OPEN", "CONFLICT"},
		{`"draft":false,"detailed_merge_status":"draft_status"`, "DRAFT_UNKNOWN", "UNKNOWN"},
		{`"draft":true,"detailed_merge_status":"mergeable"`, "DRAFT", "DRAFT"},
		{`"draft":true,"detailed_merge_status":"draft_status","has_conflicts":true`, "DRAFT", "CONFLICT"},
		{`"draft":true,"detailed_merge_status":"ci_must_pass"`, "DRAFT", "CI_REQUIRED"},
		{`"work_in_progress":true`, "DRAFT", "DRAFT"},
		{`"detailed_merge_status":"mergeable"`, "DRAFT_UNKNOWN", "UNKNOWN"},
	} {
		response = strings.Replace(opened, "{", "{"+row.facts+",", 1)
		r, err := w.Review(t.Context(), c, d)
		if err != nil {
			t.Fatal(err)
		}
		if state, check, err := r.StatusFor(d); err != nil || state != row.state || check != row.check {
			t.Fatal(row, state, check, err)
		}
	}
	for _, source := range []string{opened, merged, strings.Replace(opened, "opened", "closed", 1)} {
		source = strings.Replace(source, "{", `{"draft":false,"detailed_merge_status":"mergeable",`, 1)
		response = strings.Replace(source, tip, strings.Repeat("d", 40), 1)
		r, err := w.Review(t.Context(), c, d)
		if err != nil {
			t.Fatal(err)
		}
		if state, check, err := r.StatusFor(d); err != nil || state != "HEAD_CHANGED" || check != "" {
			t.Fatal(state, err)
		}
		if m, err := r.ConfirmedMerge(d); err == nil || m != nil {
			t.Fatal("new tip advanced checked task")
		}
	}
	response = strings.Replace(merged, "{", `{"detailed_merge_status":{"future":true},`, 1)
	m, err := merge()
	if err != nil || m == nil || !d.ConfirmedBy(*m) || m.MergedAt.Hour() != 0 {
		t.Fatal("valid merge", err)
	}
	ff := strings.Replace(merged, `"merge_commit_sha":"`+strings.Repeat("c", 40)+`"`, `"merge_commit_sha":null,"squash":false,"squash_commit_sha":null`, 1)
	response = ff
	if m, err := merge(); m != nil || err == nil {
		t.Fatal("accepted fast-forward without target proof")
	}
	target = strings.Replace(proof, strings.Repeat("1", 40), tip, 1)
	if m, err := merge(); err != nil || m == nil || m.Commit != tip {
		t.Fatal("fast-forward", m, err)
	}
	for _, invalid := range []string{strings.Replace(ff, "false", "true", 1), strings.Replace(ff, "false", "null", 1), strings.Replace(ff, `"squash_commit_sha":null`, `"squash_commit_sha":"`+tip+`"`, 1)} {
		response = invalid
		if m, err := merge(); m != nil || err == nil {
			t.Fatal("unproven fast-forward")
		}
	}
	target = proof
	for _, v := range []string{"closed", "opened"} {
		response = strings.Replace(merged, `"merged"`, `"`+v+`"`, 1)
		if m, err := merge(); m != nil || err != nil {
			t.Fatal(v, m, err)
		}
	}
	for before, after := range map[string]string{`"iid":17`: `"iid":18`, `"source_project_id":9007199254740993`: `"source_project_id":3`, `"target_project_id":9007199254740993`: `"target_project_id":3`, tip: base, d.Branch: "other", "release/stable": "main", strings.Repeat("c", 40): base, "merged_at": "missing"} {
		response = strings.Replace(merged, before, after, 1)
		if m, err := merge(); m != nil || err == nil {
			t.Fatal("accepted mismatch", before, m)
		}
	}
}

func TestProjectDiscoveryConfirmationAndBinding(t *testing.T) {
	o, c := fixture(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.EscapedPath() {
		case "/api/v4/user":
			fmt.Fprint(w, `{"id":17,"state":"active"}`)
		case "/api/v4/projects":
			for key, v := range map[string]string{"membership": "true", "page": "2", "per_page": strconv.Itoa(devops.RepositoryDiscoveryPageSize), "archived": "false", "order_by": "id", "sort": "asc", "min_access_level": "20"} {
				if r.URL.Query().Get(key) != v {
					t.Errorf("bad %s", key)
				}
			}
			w.Header().Set("X-Page", "2")
			w.Header().Set("X-Next-Page", "3")
			w.Header().Set("Link", `<https://another.invalid/ignored>; rel="next"`)
			fmt.Fprint(w, `[{"id":1,"path_with_namespace":"org/blank","empty_repo":true,"archived":false},`+row+"]")
		case single:
			fmt.Fprint(w, row)
		case head:
			fmt.Fprint(w, proof)
		default:
			t.Errorf("unexpected path %s", r.URL.EscapedPath())
			w.WriteHeader(404)
		}
	})
	ctx := t.Context()
	health, err := o.ObserveSourceConnection(ctx, c)
	if err != nil || health.Health != devops.SourceConnectionReady {
		t.Fatalf("health %v %v", health, err)
	}
	page := o.ReadRepositories(ctx, c, domain.RepositoryLookup{Page: 2})
	if page.Status != domain.SourceReadable || !page.HasMore || len(page.Items) != 1 || page.Items[0] != candidate(c) {
		t.Fatalf("page %#v", page)
	}
	item := page.Items[0]
	if result := o.ReadRepositories(ctx, c, domain.RepositoryLookup{Confirm: &item}); result.Status != domain.SourceReadable || len(result.Items) != 1 || result.Items[0] != item {
		t.Fatal("confirmation")
	}
	b := bind(t, c, item)
	h, err := o.ObserveRepositoryBinding(ctx, c, b)
	if err != nil || h.Health != devops.RepositoryBindingReady {
		t.Fatal("binding health", h, err)
	}
	b.Metadata.Scope.TenantID = "tenant-other"
	if _, err = o.ObserveRepositoryBinding(ctx, c, b); err == nil {
		t.Fatal("cross-tenant binding")
	}
	for _, key := range []string{"tenant", "adapter", "connection", "credential", "origin"} {
		x := c
		switch key {
		case "tenant":
			x.Metadata.Scope.TenantID = "tenant-other"
		case "adapter":
			x.Spec.AdapterID = "other"
		case "connection":
			x.Metadata.ID = "other"
		case "credential":
			x.Spec.FetchCredentialRef = "changed"
		case "origin":
			x.Spec.EndpointOrigin = "https://unapproved.invalid"
		}
		if r := o.ReadRepositories(ctx, x, domain.RepositoryLookup{Page: 2}); r.Status == domain.SourceReadable || len(r.Items) > 0 {
			t.Fatal(key)
		}
	}
}

func TestLookupExactGitLabProjectNeverListsOrFollowsRenamedPaths(t *testing.T) {
	for _, tc := range []struct{ name, body, want string }{
		{"exact", row, domain.SourceReadable},
		{"moved", strings.Replace(row, "acme/back/services", "acme/back/renamed", 1), domain.SourceChanged},
		{"no membership", strings.Replace(row, "level\":20", "level\":10", 1), domain.SourceDenied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o, c := fixture(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.EscapedPath() {
				case "/api/v4/user":
					fmt.Fprint(w, `{"id":17,"state":"active"}`)
				case "/api/v4/projects/acme%2Fback%2Fservices":
					fmt.Fprint(w, tc.body)
				case head:
					if tc.want != domain.SourceReadable {
						t.Error("branch read before path and membership checks")
					}
					fmt.Fprint(w, proof)
				default:
					t.Errorf("unexpected request %s", r.RequestURI)
					w.WriteHeader(404)
				}
			})
			q := domain.RepositoryLookup{Page: 1, RepositoryPath: candidate(c).RepositoryPath}
			got := o.ReadRepositories(t.Context(), c, q)
			if got.Status != tc.want || !got.Valid(c.Metadata.ID, q) || tc.want == domain.SourceReadable && got.Items[0] != candidate(c) {
				t.Fatal(got)
			}
		})
	}
}

func TestGitLabRecheckRejectsStaleIdentityAndUnavailableEvidence(t *testing.T) {
	for _, tc := range []struct {
		name, body, branch, status string
		code                       int
	}{
		{"renamed", strings.Replace(row, "acme/", "moved/", 1), proof, domain.SourceChanged, 200},
		{"recreated", strings.Replace(row, "0993", "0994", 1), proof, domain.SourceChanged, 200},
		{"branch changed", strings.Replace(row, "release/stable", "main", 1), proof, domain.SourceChanged, 200},
		{"branch moved", row, strings.Replace(proof, "true", "false", 1), domain.SourceChanged, 200},
		{"no commit", row, "{}", domain.SourceUnavailable, 200},
		{"permissions revoked", strings.Replace(row, "level\":20", "level\":10", 1), proof, domain.SourceDenied, 200},
		{"disabled", strings.Replace(row, "private", "disabled", 1), proof, domain.SourceDenied, 200},
		{"empty", strings.Replace(row, `"empty_repo":false`, `"empty_repo":true`, 1), proof, domain.SourceDenied, 200},
		{"unknown archive", strings.Replace(row, "archived", "other", 1), proof, domain.SourceUnavailable, 200},
		{"duplicate", strings.Replace(row, "{", `{"ID":1,`, 1), proof, domain.SourceUnavailable, 200},
		{"redirect", "", "", domain.SourceUnavailable, 302},
		{"denied", "", "", domain.SourceDenied, 401},
		{"forbidden", "", "", domain.SourceDenied, 403},
		{"removed", "", "", domain.SourceChanged, 404},
		{"rate limit", "", "", domain.SourceThrottled, 429},
		{"outage", "", "", domain.SourceUnavailable, 503},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o, c := fixture(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.EscapedPath() {
				case single:
					if tc.code == 302 {
						w.Header().Set("Location", "/elsewhere")
					}
					w.WriteHeader(tc.code)
					fmt.Fprint(w, tc.body)
				case head:
					fmt.Fprint(w, tc.branch)
				default:
					t.Error("unexpected request")
					w.WriteHeader(500)
				}
			})
			x := candidate(c)
			r := o.ReadRepositories(t.Context(), c, domain.RepositoryLookup{Confirm: &x})
			if r.Status != tc.status || len(r.Items) != 0 || r.HasMore {
				t.Fatalf("recheck %#v", r)
			}
			if h, err := o.ObserveRepositoryBinding(t.Context(), c, bind(t, c, x)); err != nil || h.Health != devops.RepositoryBindingUnavailable {
				t.Fatal(h, err)
			}
		})
	}
}

func TestGitLabRejectsInvalidPages(t *testing.T) {
	for _, tc := range []struct{ next, body string }{
		{"4", "[" + row + "]"}, {"2", "[]"}, {"", "null"}, {"", "[" + row + "," + row + "]"}, {"", strings.Repeat(" ", 512*1024) + "[]"},
	} {
		o, c := fixture(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.EscapedPath() == head {
				fmt.Fprint(w, proof)
				return
			}
			w.Header().Set("X-Next-Page", tc.next)
			fmt.Fprint(w, tc.body)
		})
		r := o.ReadRepositories(t.Context(), c, domain.RepositoryLookup{Page: 1})
		if r.Status != domain.SourceUnavailable || r.HasMore || len(r.Items) != 0 {
			t.Fatal("invalid page accepted")
		}
	}
}

type memoryGrant struct {
	revision int64
	data     []byte
}

func (m *memoryGrant) GitLabGrant(_ context.Context, _ devops.TenantID, ticket string, expected *int64, sealed []byte) (int64, []byte, error) {
	if ticket == "" || expected != nil && *expected != m.revision {
		return 0, nil, errors.New("ticket or revision mismatch")
	}
	if expected != nil {
		m.revision++
		m.data = append([]byte(nil), sealed...)
	}
	return m.revision, append([]byte(nil), m.data...), nil
}

type withdrawDuringLookup struct {
	*memoryGrant
	reads int
}

func (g *withdrawDuringLookup) GitLabGrant(ctx context.Context, tenant devops.TenantID, ticket string, expected *int64, sealed []byte) (int64, []byte, error) {
	if expected == nil {
		g.reads++
		if g.reads == 2 {
			g.revision++
		}
	}
	return g.memoryGrant.GitLabGrant(ctx, tenant, ticket, expected, sealed)
}

type oauthApp struct{ *identity }

const testClient = "matrix-public-client-12121"
const callback = "https://console.test/console/gitlab-return/"

func (i oauthApp) Resolve(_ context.Context, scope devops.ResourceScope, ref devops.ResourceID) (sourcecredential.Material, error) {
	route, _ := sourcecredential.GitLabAPIReference(i.connection.Metadata.ID, i.connection.Spec.EndpointOrigin, i.connection.Spec.GitLabOAuthRef)
	if scope != i.connection.Metadata.Scope || ref != route {
		return sourcecredential.Material{}, errors.New("wrong OAuth route")
	}
	app := sourcecredential.GitLabApplication{ClientID: testClient, RedirectURI: callback, Key: []byte(strings.Repeat("x", 32))}
	data, _ := json.Marshal(app)
	return sourcecredential.NewMaterial(sourcecredential.PurposeGitLabOAuth, data, nil)
}

func TestPersonalAccessRequiresBothPrincipalsAndFencesGrants(t *testing.T) {
	const code = "a-synthetic-authorization-code"
	var issue, revocations, serviceReads atomic.Int32
	var missingMembership, rotateUser, badRevoke, tooBroad atomic.Bool
	var challenge atomic.Value
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		token, bearer := r.Header.Get("Private-Token"), r.Header.Get("Authorization")
		if r.URL.Path == "/oauth/token/info" {
			if r.Method != "GET" || r.URL.RawQuery != "" || token != "" || bearer != fmt.Sprintf("Bearer test-access-credential-%d", issue.Load()) {
				t.Error("invalid token information read")
				w.WriteHeader(403)
				return
			}
			fmt.Fprintf(w, `{"scope":["read_api"],"resource_owner_id":71,"application":{"uid":"%s"}}`, testClient)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/oauth/") {
			if r.Method != "POST" || token != "" || bearer != "" || r.URL.RawQuery != "" || r.ParseForm() != nil || r.Form.Get("client_id") != testClient || r.Form.Has("client_secret") {
				t.Error("bad OAuth transport")
				w.WriteHeader(400)
				return
			}
			if r.URL.Path == "/oauth/revoke" {
				if !strings.HasPrefix(r.Form.Get("token"), "test-access-") {
					t.Error("wrong credential revoked")
				}
				revocations.Add(1)
				if badRevoke.Load() {
					fmt.Fprint(w, `{"error":"not_released"}`)
				} else {
					fmt.Fprint(w, "{}")
				}
				return
			}
			if r.URL.Path != "/oauth/token" || r.Form.Get("redirect_uri") != callback {
				t.Error("wrong provider action")
				w.WriteHeader(400)
				return
			}
			if r.Form.Get("grant_type") == "authorization_code" {
				digest := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
				if r.Form.Get("code") != code || r.Form.Get("redirect_uri") != callback || challenge.Load() != base64.RawURLEncoding.EncodeToString(digest[:]) {
					t.Error("code not bound to verifier")
				}
			} else if r.Form.Get("grant_type") != "refresh_token" || r.Form.Get("refresh_token") != fmt.Sprintf("test-refresh-credential-%d", issue.Load()) {
				t.Error("refresh not rotated")
			}
			if issue.Load() == 0 {
				fmt.Fprintf(w, `{"token_type":"bearer","access_token":"test-access-credential-%d","refresh_token":"test-refresh-credential-1","created_at":%d,"expires_in":7200}`, issue.Add(1), time.Now().Unix())
				return
			}
			scope := "read_api"
			if tooBroad.Load() {
				scope = "api"
			}
			fmt.Fprintf(w, `{"token_type":"Bearer","access_token":"test-access-credential-%[1]d","refresh_token":"test-refresh-credential-%[1]d","scope":"%[2]s","created_at":%[3]d,"expires_in":7200}`, issue.Add(1), scope, time.Now().Unix())
			return
		}
		if r.Method != "GET" {
			t.Error("provider write")
			w.WriteHeader(405)
			return
		}
		if token == sampleToken && bearer == "" {
			serviceReads.Add(1)
		} else if token != "" || bearer != fmt.Sprintf("Bearer test-access-credential-%d", issue.Load()) {
			t.Error("wrong authority")
			w.WriteHeader(401)
			return
		}
		switch r.URL.EscapedPath() {
		case "/api/v4/user":
			user := 71
			if rotateUser.Load() {
				user++
			}
			fmt.Fprintf(w, `{"id":%d,"username":"member","state":"active"}`, user)
		case "/api/v4/projects":
			if token == "" {
				t.Error("queried unrelated personal projects")
			}
			fmt.Fprint(w, "["+row+"]")
		case "/api/v4/projects/acme%2Fback%2Fservices":
			if token == "" {
				t.Error("personal project lookup must be verified by stable id")
			}
			fmt.Fprint(w, row)
		case single:
			if missingMembership.Load() && token == "" {
				fmt.Fprint(w, strings.Replace(row, "level\":20", "level\":10", 1))
				return
			}
			fmt.Fprint(w, row)
		case head:
			fmt.Fprint(w, proof)
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	c, err := domain.NewSourceConnection(devops.CreateSourceConnectionRequest{ID: "personal", Name: "personal", Spec: devops.SourceConnectionSpec{AdapterID: devops.GitLabAdapterID, EndpointOrigin: srv.URL, FetchCredentialRef: "team", GitLabOAuthRef: "consent", GitLabAccess: devops.GitLabPersonal}}, devops.ResourceScope{TenantID: "tenant-one"}, time.Now().UTC().Truncate(time.Microsecond))
	if err != nil {
		t.Fatal(err)
	}
	i := &identity{c, x509.NewCertPool()}
	i.roots.AddCert(srv.Certificate())
	store := &memoryGrant{}
	o, err := NewObserver(i, trust{i}, oauthApp{i}, store)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	who := domain.RepositoryLookup{Actor: "alice", Project: "checkout", Ticket: "live"}
	action := func(a string, state string) domain.RepositoryObservation {
		q := who
		q.Account = &devops.GitLabAccountRequest{Action: a, State: state}
		if a == "EXCHANGE" {
			q.Account.Code = code
		}
		got := o.ReadRepositories(ctx, c, q)
		if !got.Valid(c.Metadata.ID, q) {
			t.Fatal("invalid account result", a, got.Status)
		}
		return got
	}
	begin := func() string {
		a := action("AUTHORIZE", "")
		if a.Account == nil || a.Account.ClientID != testClient || a.Account.RedirectURI != callback || strings.Contains(string(store.data), a.Account.State) {
			t.Fatal("invalid public authorization", a.Status)
		}
		challenge.Store(a.Account.Challenge)
		return a.Account.State
	}
	page := who
	page.Page = 1
	if o.ReadRepositories(ctx, c, page).Status != domain.SourceDenied || o.ReadRepositories(ctx, c, domain.RepositoryLookup{Page: 1}).Status != domain.SourceDenied || serviceReads.Load() != 0 {
		t.Fatal("team-only fallback")
	}
	oldState := begin()
	previous, e := o.consent(ctx, c, who)
	if e != nil {
		t.Fatal(e)
	}
	previous.grant.PendingUntil = time.Now().Unix() - 1
	if !previous.replace(ctx, previous.grant) || action("EXCHANGE", oldState).Status != domain.SourceDenied || issue.Load() != 0 {
		t.Fatal("expired consent reached GitLab")
	}
	state := begin()
	if action("EXCHANGE", strings.Repeat("a", 64)).Status != domain.SourceDenied || issue.Load() != 0 {
		t.Fatal("accepted mismatched state")
	}
	who.Actor = "bob"
	if action("EXCHANGE", state).Status != domain.SourceUnavailable {
		t.Fatal("grant transferable to another actor")
	}
	who.Actor = "alice"
	who.Project = "another"
	if action("EXCHANGE", state).Status != domain.SourceUnavailable {
		t.Fatal("grant transferable to another project")
	}
	who.Project = "checkout"
	linked := action("EXCHANGE", state)
	if linked.Account == nil || linked.Account.UserID != "71" || issue.Load() != 1 || strings.Contains(string(store.data), "test-access") || strings.Contains(string(store.data), "test-refresh") {
		t.Fatal("grant not sealed", linked.Status)
	}
	if action("EXCHANGE", state).Status != domain.SourceDenied || issue.Load() != 1 {
		t.Fatal("code replay")
	}
	if got := o.ReadRepositories(ctx, c, page); len(got.Items) != 1 || got.Items[0] != candidate(c) {
		t.Fatalf("bad intersection %v", got.Status)
	}
	exact := page
	exact.RepositoryPath = candidate(c).RepositoryPath
	if got := o.ReadRepositories(ctx, c, exact); got.Status != domain.SourceReadable || !got.Valid(c.Metadata.ID, exact) {
		t.Fatalf("personal address: %+v", got)
	}
	missingMembership.Store(true)
	if got := o.ReadRepositories(ctx, c, exact); got.Status != domain.SourceDenied || len(got.Items) != 0 {
		t.Fatal("exact lookup escaped personal permissions")
	}
	if got := o.ReadRepositories(ctx, c, page); len(got.Items) != 0 || got.Status != domain.SourceReadable {
		t.Fatal("leaked service-only project")
	}
	confirm := who
	spec := candidate(c)
	confirm.Confirm = &spec
	if got := o.ReadRepositories(ctx, c, confirm); got.Status != domain.SourceDenied {
		t.Fatal("user lost permission before binding")
	}
	missingMembership.Store(false)
	// A second ticket disconnecting between discovery and the final read
	// prevents even a successful remote response from reaching the caller.
	saved := *store
	o.grants = &withdrawDuringLookup{memoryGrant: store}
	if got := o.ReadRepositories(ctx, c, page); got.Status != domain.SourceChanged || len(got.Items) != 0 {
		t.Fatal("returned page after grant withdrawal")
	}
	*store = saved
	o.grants = store
	expire := func() {
		g, e := o.consent(ctx, c, who)
		if e != nil {
			t.Fatal(e)
		}
		g.grant.ExpiresAt = time.Now().Unix()
		if !g.replace(ctx, g.grant) {
			t.Fatal("expire")
		}
	}
	expire()
	if got := action("STATUS", ""); got.Account == nil || got.Account.UserID != "71" || issue.Load() != 2 {
		t.Fatal("refresh lost identity")
	}
	rotateUser.Store(true)
	expire()
	if action("STATUS", "").Status != domain.SourceDenied || revocations.Load() != 1 {
		t.Fatal("rotated into different user")
	}
	rotateUser.Store(false)
	tooBroad.Store(true)
	if action("EXCHANGE", begin()).Status != domain.SourceDenied || revocations.Load() != 2 {
		t.Fatal("overbroad grant accepted")
	}
	tooBroad.Store(false)
	if action("EXCHANGE", begin()).Status != domain.SourceReadable {
		t.Fatal("reauthorize")
	}
	c.Spec.GitLabAccess = devops.GitLabPaused
	n := serviceReads.Load()
	if action("AUTHORIZE", "").Status != domain.SourceDenied || o.ReadRepositories(ctx, c, page).Status != domain.SourceDenied || serviceReads.Load() != n {
		t.Fatal("paused connection used")
	}
	badRevoke.Store(true)
	if got := action("DISCONNECT", ""); got.Account == nil || got.Account.Status != "REVOKE_UNCONFIRMED" {
		t.Fatal("false revoke success")
	}
	c.Spec.GitLabAccess = devops.GitLabPersonal
	if o.ReadRepositories(ctx, c, page).Status != domain.SourceDenied || serviceReads.Load() != n {
		t.Fatal("revoked local grant used")
	}
	badRevoke.Store(false)
	if action("EXCHANGE", begin()).Status != domain.SourceReadable || action("DISCONNECT", "").Account.Status != "UNLINKED" || revocations.Load() != 4 {
		t.Fatal("revoke failed")
	}
}

func TestBoundMergeRequestRequiresCurrentSameProjectAndDefaultTarget(t *testing.T) {
	const tip = "2222222222222222222222222222222222222222"
	const mr = `{"iid":14,"project_id":9007199254740993,"source_project_id":9007199254740993,"target_project_id":9007199254740993,"state":"opened","source_branch":"feat/proof","target_branch":"release/stable","sha":"` + tip + `"}`
	for _, tt := range []struct {
		old, replacement string
		valid            bool
	}{
		{"", "", true}, {"opened", "closed", false}, {`"iid":14`, `"iid":15`, false},
		{`source_project_id":9007199254740993`, `source_project_id":3`, false},
		{`target_project_id":9007199254740993`, `target_project_id":5`, false},
		{"release/stable", "main", false}, {"feat/proof", "../proof", false},
		{tip, strings.Repeat("0", 40), false}, {tip, strings.Repeat("1", 40), false},
		{tip, tip + "1", false}, {`"state":`, `"state":"closed","state":`, false},
	} {
		o, c := fixture(t, func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.EscapedPath() {
			case single:
				fmt.Fprint(w, row)
			case head:
				fmt.Fprint(w, proof)
			case single + "/merge_requests/14":
				fmt.Fprint(w, strings.Replace(mr, tt.old, tt.replacement, 1))
			default:
				t.Error("unexpected provider read")
				w.WriteHeader(404)
			}
		})
		spec := candidate(c)
		q := domain.RepositoryLookup{Confirm: &spec, MergeRequest: 14}
		result := o.ReadRepositories(t.Context(), c, q)
		if !result.Valid(c.Metadata.ID, q) || (result.Status == domain.SourceReadable) != tt.valid {
			t.Fatalf("mutation %s returned %+v", tt.old, result)
		}
		if tt.valid && (result.Change == nil || result.Change.HeadCommit != tip || result.Change.TrustedBaseCommit != strings.Repeat("1", 40)) {
			t.Fatal("missing verified tips")
		}
		if result.Valid(c.Metadata.ID, domain.RepositoryLookup{Confirm: &spec}) && tt.valid {
			t.Fatal("MR fields accepted on a binding lookup")
		}
		q.Actor, q.Project = "reader", "project"
		if q.Valid(c.Metadata.ID) {
			t.Fatal("personal grants cannot drive checks")
		}
	}
}

func TestProjectWriteNeverFallsBackToTheReadCredential(t *testing.T) {
	o, c := fixture(t, func(http.ResponseWriter, *http.Request) { t.Error("unexpected provider request") })
	if s, _ := openService(t.Context(), c, o.credentials, o.trust, candidate(c).ExternalRepositoryID); s != nil {
		s.close()
		t.Fatal("read reference accepted for report")
	}
	c.Spec.GitLabAccess = devops.GitLabPaused
	if s, _ := openService(t.Context(), c, o.credentials, o.trust, ""); s != nil {
		s.close()
		t.Fatal("paused service opened")
	}
}

func TestWorkflowSourceChecksExactBranchAndRefetchesMR(t *testing.T) {
	const tip = "2222222222222222222222222222222222222222"
	const mr = `{"iid":14,"project_id":9007199254740993,"source_project_id":9007199254740993,"target_project_id":9007199254740993,"state":"opened","source_branch":"feat/proof","target_branch":"release/stable","sha":"` + tip + `"}`
	for _, tt := range []struct {
		name, list, detail, status string
		more, matched              bool
	}{
		{"no current MR", "[]", "", domain.SourceReadable, false, false},
		{"stale index", "[" + strings.Replace(mr, tip, strings.Repeat("4", 40), 1) + "]", mr, domain.SourceReadable, false, true},
		{"exact", "[" + mr + "]", mr, domain.SourceReadable, false, true},
		{"fork", "[" + strings.Replace(mr, `"source_project_id":9007199254740993`, `"source_project_id":2`, 1) + "]", "", domain.SourceChanged, false, false},
		{"ambiguous", "[" + mr + "," + mr + "]", "", domain.SourceChanged, false, false},
		{"paged", "[" + mr + "]", "", domain.SourceUnavailable, true, false},
		{"moved", "[" + mr + "]", strings.Replace(mr, tip, strings.Repeat("3", 40), 1), domain.SourceChanged, false, false},
		{"wrong source", "[" + mr + "]", strings.Replace(mr, "feat/proof", "feat/other", 1), domain.SourceChanged, false, false},
		{"wrong target", "[" + mr + "]", strings.Replace(mr, "release/stable", "main", 1), domain.SourceChanged, false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			o, c := fixture(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.EscapedPath() {
				case single + "/merge_requests":
					if r.URL.RawQuery != "page=1&per_page=2&scope=all&source_branch=feat%2Fproof&state=opened&target_branch=release%2Fstable" {
						t.Error("unscoped query")
					}
					if tt.more {
						w.Header().Set("X-Next-Page", "2")
					}
					fmt.Fprint(w, tt.list)
				case single:
					fmt.Fprint(w, row)
				case head:
					fmt.Fprint(w, proof)
				case single + "/repository/branches/feat%2Fproof":
					fmt.Fprint(w, `{"name":"feat/proof","default":false,"commit":{"id":"`+tip+`"}}`)
				case single + "/merge_requests/14":
					if tt.detail == "" {
						t.Error("unapproved MR")
					}
					fmt.Fprint(w, tt.detail)
				default:
					t.Error("unexpected route")
					w.WriteHeader(404)
				}
			})
			spec := candidate(c)
			q := domain.RepositoryLookup{Confirm: &spec, SourceBranch: "feat/proof"}
			got := o.ReadRepositories(t.Context(), c, q)
			if !got.Valid(c.Metadata.ID, q) || got.Status != tt.status || (got.Change != nil) != tt.matched {
				t.Fatal(got)
			}
			q.SourceBranch = "other"
			if tt.matched && got.Valid(c.Metadata.ID, q) {
				t.Fatal("foreign branch response")
			}
			q.MergeRequest = 14
			if q.Valid(c.Metadata.ID) {
				t.Fatal("ambiguous request")
			}
			q.MergeRequest, q.Actor, q.Project = 0, "alice", "project"
			if q.Valid(c.Metadata.ID) {
				t.Fatal("personal discovery authorized automation")
			}
		})
	}
}
