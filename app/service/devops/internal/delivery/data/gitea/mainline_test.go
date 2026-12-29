package gitea

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	devops "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
)

func TestProtectedMergeRequiresIndependentCurrentVotes(t *testing.T) {
	head := strings.Repeat("a", 40)
	push := false
	p := protection{Required: 1, DismissStale: true, Push: &push}
	approved := pullReview{User: userResponse{ID: 2}, State: "APPROVED", Commit: head, Official: true}
	if !p.permits(1, head, []pullReview{approved}) {
		t.Fatal("valid review denied")
	}
	for _, mutate := range []func(*pullReview){
		func(r *pullReview) { r.Commit = strings.Repeat("b", 40) },
		func(r *pullReview) { r.Stale = true },
		func(r *pullReview) { r.Dismissed = true },
		func(r *pullReview) { r.Official = false },
		func(r *pullReview) { r.User.ID = 1 },
		func(r *pullReview) { r.User.ID = 0 },
		func(r *pullReview) { r.State = "REQUEST_CHANGES" },
	} {
		changed := approved
		mutate(&changed)
		if p.permits(1, head, []pullReview{changed}) {
			t.Fatalf("accepted %+v", changed)
		}
	}
	objection := approved
	objection.State = "REQUEST_CHANGES"
	if p.permits(1, head, []pullReview{approved, objection}) {
		t.Fatal("unresolved objection ignored")
	}
	p.Required = 2
	if p.permits(1, head, []pullReview{approved, approved}) {
		t.Fatal("repeat approval counted twice")
	}
	second := approved
	second.User.ID = 3
	votes := []pullReview{approved, second}
	if !p.permits(1, head, votes) {
		t.Fatal("distinct approvers denied")
	}
	push = true
	if p.permits(1, head, votes) {
		t.Fatal("accepted direct push policy")
	}
	push = false
	p.DismissStale = false
	if p.permits(1, head, votes) {
		t.Fatal("accepted weak review policy")
	}
}

func TestNativeHookRecoversLostResponseAndRefusesRetargeting(t *testing.T) {
	const origin = "https://127.0.0.1:23000"
	p := domain.ExecutorProfile{ID: "runner", Scope: devops.ResourceScope{TenantID: "tenant"}, PublicKey: strings.Repeat("a", 64),
		Source:      devops.SourceConnectionSpec{AdapterID: AdapterID, EndpointOrigin: "https://git-23000-" + strings.Repeat("a", 48) + ".managed.matrix.invalid:13306", FetchCredentialRef: "read", ReportCredentialRef: "report", WebhookSecretRef: "secret"},
		Binding:     devops.RepositoryBindingSpec{SourceConnectionID: "source", ExternalRepositoryID: "42", RepositoryPath: "team/service", TrustedDefaultBranch: "main"},
		RegistryPin: domain.ContentDigest([]byte("cert")), Repository: "team/service"}
	token, secret := bytes.Repeat([]byte("t"), 32), bytes.Repeat([]byte("s"), 32)
	var hooks []nativeHook
	posted := 0
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, Transport: roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		if r.Header.Get("Authorization") != "token "+string(token) || r.URL.Scheme+"://"+r.URL.Host != origin {
			t.Fatal("unexpected authority")
		}
		var result any
		switch r.Method + " " + r.URL.Path {
		case "GET /api/v1/repos/team/service":
			result = repositoryResponse{ID: 42, FullName: "team/service", DefaultBranch: "main", URL: origin + "/api", HTMLURL: origin + "/team/service", CloneURL: origin + "/team/service.git", ObjectFormatName: "sha1"}
		case "GET /api/v1/repos/team/service/hooks":
			result = append([]nativeHook{}, hooks...)
		case "POST /api/v1/repos/team/service/hooks":
			var h nativeHook
			if json.NewDecoder(r.Body).Decode(&h) != nil || h.Config["secret"] != string(secret) || h.Config["url"] != eventSink {
				t.Fatal("unbound provider hook")
			}
			posted++
			h.ID = 12
			delete(h.Config, "secret")
			hooks = append(hooks, h)
			return nil, io.ErrUnexpectedEOF
		default:
			t.Fatal("unexpected side effect")
		}
		raw, _ := json.Marshal(result)
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(bytes.NewReader(raw))}, nil
	})}
	ensure := func() error { return NewAdapter().EnsureNativeHook(t.Context(), client, p, token, secret) }
	if ensure() == nil || ensure() != nil || posted != 1 {
		t.Fatal("ambiguous creation must converge without another write")
	}
	original := hooks[0]
	for _, mutate := range []func(*nativeHook){func(h *nativeHook) { h.Active = false }, func(h *nativeHook) { h.Name = "someone-else" }, func(h *nativeHook) { h.Events = []string{"push"} }, func(h *nativeHook) { h.Branch = "other" }} {
		h := original
		mutate(&h)
		hooks = []nativeHook{h}
		if ensure() == nil || posted != 1 {
			t.Fatal("adopted a mismatched hook")
		}
	}
	hooks = []nativeHook{original, original}
	if ensure() == nil || posted != 1 {
		t.Fatal("duplicated or ambiguous webhook")
	}
}

func TestOnlyOwnedAdministeredRepositoriesAreOffered(t *testing.T) {
	const origin = "https://127.0.0.1:23000"
	source := devops.SourceConnectionSpec{AdapterID: AdapterID, EndpointOrigin: "https://git-23000-" + strings.Repeat("a", 48) + ".managed.matrix.invalid:13306"}
	token := bytes.Repeat([]byte("z"), 32)
	owned := repositoryResponse{ID: 42, FullName: "team/service", DefaultBranch: "main", URL: origin + "/api", HTMLURL: origin + "/team/service", CloneURL: origin + "/team/service.git",
		ObjectFormatName: "sha1", Permissions: &permission{Admin: true, Pull: true, Push: true}}
	personal, shared, readOnly, alias := owned, owned, owned, owned
	shared.FullName = "collaborator/service"
	readOnly.Permissions = &permission{Pull: true}
	alias.CloneURL = "https://foreign.invalid/alias.git"
	partial := false
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, Transport: roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method != "GET" || r.Header.Get("Authorization") != "token "+string(token) || r.URL.Scheme+"://"+r.URL.Host != origin {
			t.Fatal("unexpected provider request")
		}
		h := http.Header{"Content-Type": {"application/json"}}
		var value any
		switch r.URL.Path {
		case "/api/v1/user":
			value = userResponse{ID: 1, Login: "team"}
		case "/api/v1/user/repos":
			value = []repositoryResponse{personal, readOnly, shared, alias}
			if partial {
				h.Set("Link", `<next>; rel="next"`)
			}
		default:
			t.Fatal("unexpected path")
		}
		raw, _ := json.Marshal(value)
		return &http.Response{StatusCode: 200, Header: h, Body: io.NopCloser(bytes.NewReader(raw))}, nil
	})}
	foreign := source
	foreign.AdapterID = "foreign-provider"
	if _, err := NewAdapter().ManagedRepositories(t.Context(), client, foreign, "source", token); err == nil {
		t.Fatal("catalog accepted an unrelated source protocol")
	}
	found, err := NewAdapter().ManagedRepositories(t.Context(), client, source, "source", token)
	if err != nil || len(found) != 1 || found[0].RepositoryPath != "team/service" || found[0].ExternalRepositoryID != "42" {
		t.Fatalf("catalog: %v %v", found, err)
	}
	partial = true
	if _, err := NewAdapter().ManagedRepositories(t.Context(), client, source, "source", token); err == nil {
		t.Fatal("partial catalog accepted")
	}
}

func TestIntegrationObservationRejectsAChangeDuringReviewAndUnavailableEvidence(t *testing.T) {
	const origin = "https://127.0.0.1:23000"
	const api = "/api/v1/repos/team/service"
	source := devops.SourceConnectionSpec{AdapterID: AdapterID, EndpointOrigin: "https://git-23000-" + strings.Repeat("a", 48) + ".managed.matrix.invalid:13306", FetchCredentialRef: "read", ReportCredentialRef: "report", WebhookSecretRef: "secret"}
	q := domain.MergeProbe{Scope: devops.ResourceScope{TenantID: "tenant"}, ConnectionDigest: domain.SourceSpecDigest(source), Number: 1, Binding: devops.RepositoryBindingSpec{SourceConnectionID: "source", ExternalRepositoryID: "42", RepositoryPath: "team/service", TrustedDefaultBranch: "main"}}
	v := domain.IntegrationInput{Probe: q, Head: strings.Repeat("a", 40), Base: strings.Repeat("b", 40), Check: devops.PipelineRunSucceeded, Current: true, Ready: true}
	token := bytes.Repeat([]byte("r"), 32)
	for _, invalid := range []string{"refs/heads/main", strings.Repeat("0", 40), strings.Repeat("a", 64)} {
		probe := q
		probe.VerifyCommit = invalid
		if probe.Matches(q.Scope, q.Binding.SourceConnectionID, source) {
			t.Fatal("accepted non-commit as target evidence")
		}
	}
	for _, tc := range []struct{ attempt, want string }{
		{"stable", "CHECKED"}, {"advance", "BASE_CHANGED"}, {"amend", "HEAD_CHANGED"}, {"withdraw", "REVIEW_REQUIRED"}, {"unreadable", "UNVERIFIED"}, {"conflict", "NOT_MERGEABLE"}, {"wrong-repo", "UNVERIFIED"}, {"merged", "MOVED"}, {"new-tip", "MOVED"},
	} {
		t.Run(tc.attempt, func(t *testing.T) {
			head, base := v.Head, v.Base
			probe := q
			if tc.want == "MOVED" {
				probe.VerifyCommit = strings.Repeat("c", 40)
			}
			c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, Transport: roundTripperFunc(func(r *http.Request) (*http.Response, error) {
				if r.Method != "GET" || r.URL.Scheme+"://"+r.URL.Host != origin || r.Header.Get("Authorization") != "token "+string(token) {
					t.Fatal("unexpected action or authority")
				}
				var value any
				status := 200
				switch r.URL.Path {
				case api:
					value = repositoryResponse{ID: 42, FullName: "team/service", DefaultBranch: "main", URL: origin + "/api", HTMLURL: origin + "/team/service", CloneURL: origin + "/team/service.git", ObjectFormatName: "sha1", Permissions: &permission{Pull: true}}
				case api + "/pulls/1":
					id := int64(42)
					if tc.attempt == "wrong-repo" {
						id = 99
					}
					value = map[string]any{"number": 1, "state": "open", "mergeable": tc.attempt != "conflict", "user": userResponse{ID: 1}, "head": hookBranch{RepoID: id, SHA: head}, "base": hookBranch{RepoID: 42, Ref: "main", SHA: base}}
					if tc.want == "MOVED" {
						pr := value.(map[string]any)
						pr["merged"], pr["state"], pr["merge_commit_sha"] = true, "closed", probe.VerifyCommit
						if tc.attempt == "merged" {
							pr["merge_commit_sha"] = base
						}
					}
				case api + "/branches/main":
					value = map[string]any{"name": "main", "commit": map[string]string{"id": base}}
				case api + "/branch_protections/main":
					no := false
					value = protection{Branch: "main", Required: 1, DismissStale: true, Push: &no}
				case api + "/pulls/1/reviews":
					value = []pullReview{{User: userResponse{ID: 2}, Official: true, State: "APPROVED", Commit: v.Head, Dismissed: tc.attempt == "withdraw"}}
					switch tc.attempt {
					case "advance":
						base = strings.Repeat("c", 40)
					case "amend":
						head = strings.Repeat("d", 40)
					case "unreadable":
						status = 403
					}
				default:
					t.Fatalf("unexpected path %q", r.URL.Path)
				}
				raw, err := json.Marshal(value)
				if err != nil {
					t.Fatal(err)
				}
				return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(bytes.NewReader(raw))}, nil
			})}
			obs, err := NewAdapter().ObserveMerge(t.Context(), c, token, source, probe)
			if tc.want == "MOVED" {
				if err != nil || obs.State != "MERGED" || obs.Tip != base || obs.Archive != "" ||
					(obs.Commit != probe.VerifyCommit) != (tc.attempt == "merged") {
					t.Fatal("unexpected evidence for changed target")
				}
				return
			}
			if item := v.Assess(obs); item.Status != tc.want || (err != nil) != (tc.want == "UNVERIFIED") {
				t.Fatalf("got %+v, %v; expected %s", item, err, tc.want)
			}
		})
	}
}
