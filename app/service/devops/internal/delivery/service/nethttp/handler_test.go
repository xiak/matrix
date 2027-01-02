package nethttp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	devopsv1 "github.com/xiak/matrix/api/devops/v1"
	iamv1 "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/mainline"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/pipelineconfiguration"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/runcontrol"
)

func TestHandlerReadinessIsAnonymousExactAndSanitized(t *testing.T) {
	readyErr := error(nil)
	readiness := devopsv1.Readiness{
		APIVersion: devopsv1.APIVersion, Kind: "Readiness", State: devopsv1.ReadinessReady,
		SchemaVersion: 1, CheckedAt: time.Date(2026, 9, 8, 4, 5, 6, 789_000, time.UTC),
	}
	handler, err := NewHandler(&fakeAuthorizer{}, newFakeWorkflow(t), Config{
		Readiness:     func(context.Context) (devopsv1.Readiness, error) { return readiness, readyErr },
		NewRequestID:  func() (string, error) { return "request-test", nil },
		SourceIngress: &fakeSourceIngress{},
		RunControl:    newFakeRunControl(t),
	})
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/ready", nil))
	if response.Code != http.StatusOK || response.Header().Get("Matrix-Request-ID") != "request-test" {
		t.Fatalf("readiness status=%d headers=%#v body=%s", response.Code, response.Header(), response.Body.String())
	}
	var got devopsv1.Readiness
	if err := json.Unmarshal(response.Body.Bytes(), &got); err != nil || got != readiness {
		t.Fatalf("readiness=%#v err=%v", got, err)
	}
	readyErr = errors.New("database credential=do-not-expose")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/ready", nil))
	assertProblem(t, response, http.StatusServiceUnavailable, devopsv1.ErrorUnavailable)
	if strings.Contains(response.Body.String(), "credential") || strings.Contains(response.Body.String(), "do-not-expose") {
		t.Fatalf("native readiness error leaked: %s", response.Body.String())
	}
}

func TestHandlerCreatesProjectWithExactIAMAuthorityAndNoCallerTenant(t *testing.T) {
	authorizer := &fakeAuthorizer{}
	workflow := newFakeWorkflow(t)
	workflow.project.Metadata.Name = "订单服务"
	handler := mustHandler(t, authorizer, workflow)
	request := jsonRequest(t, http.MethodPost, "/v1/projects", devopsv1.CreateDevOpsProjectRequest{
		ID: "project-one", Name: "订单服务",
	})
	request.Header.Set("Authorization", "Bearer caller-credential")
	request.Header.Set("Idempotency-Key", "create-project-one")
	request.Header.Set("Matrix-Correlation-ID", "correlation-one")
	request.Header.Set("traceparent", "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusCreated || response.Header().Get("Location") != "/v1/projects/project-one" ||
		response.Header().Get("ETag") != `"1"` {
		t.Fatalf("create status=%d headers=%#v body=%s", response.Code, response.Header(), response.Body.String())
	}
	if authorizer.request.Resource != (iamv1.ResourceReference{Kind: iamv1.ResourceDevOpsProject, ID: "project-one"}) ||
		authorizer.request.Action != iamv1.ActionDevOpsProjectCreate ||
		authorizer.request.Credential != "Bearer caller-credential" ||
		authorizer.request.CorrelationID != "correlation-one" ||
		workflow.createProject.Request.Name != "订单服务" ||
		workflow.createProject.Authorization.TenantID != "tenant-authorized" ||
		workflow.createProject.Authorization.Subject.ID != "user-authorized" {
		t.Fatalf("authorization=%#v command=%#v", authorizer.request, workflow.createProject)
	}

	for _, forbiddenHeader := range forbiddenAuthorityHeaders {
		request = jsonRequest(t, http.MethodPost, "/v1/projects", devopsv1.CreateDevOpsProjectRequest{
			ID: "project-one", Name: "project-one",
		})
		request.Header.Set("Authorization", "Bearer caller-credential")
		request.Header.Set("Idempotency-Key", "create-project-one")
		request.Header.Set(forbiddenHeader, "forged")
		response = httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		assertProblem(t, response, http.StatusBadRequest, devopsv1.ErrorInvalidArgument)
	}
	if workflow.createProjectCalls != 1 {
		t.Fatalf("forged authority headers reached workflow %d times", workflow.createProjectCalls)
	}
}

func TestStaleActivationReturnsNoRevisionOrRetrySignal(t *testing.T) {
	workflow := newFakeWorkflow(t)
	workflow.err = pipelineconfiguration.ErrResourceVersionConflict
	request := httptest.NewRequest(http.MethodPost, "/v1/pipelines/invoice/activate", nil)
	request.Header.Set("Authorization", "Bearer caller-credential")
	request.Header.Set("Idempotency-Key", "activate-graph")
	request.Header.Set("If-Match", `"3"`)
	response := httptest.NewRecorder()
	mustHandler(t, &fakeAuthorizer{}, workflow).ServeHTTP(response, request)
	assertProblem(t, response, http.StatusPreconditionFailed, devopsv1.ErrorPreconditionFailed)
	var problem devopsv1.Problem
	if err := json.Unmarshal(response.Body.Bytes(), &problem); err != nil || problem.Retryable ||
		response.Header().Get("Location") != "" || response.Header().Get("Retry-After") != "" {
		t.Fatalf("stale activation returned a revision or a retry: %s", response.Body)
	}
}

func TestProjectQuotaIsNotATransientQueueFailure(t *testing.T) {
	workflow := newFakeWorkflow(t)
	workflow.err = pipelineconfiguration.ErrProjectCapacityExceeded
	handler := mustHandler(t, &fakeAuthorizer{}, workflow)
	request := jsonRequest(t, http.MethodPost, "/v1/projects", devopsv1.CreateDevOpsProjectRequest{
		ID: "project-two", Name: "project-two",
	})
	request.Header.Set("Authorization", "Bearer caller-credential")
	request.Header.Set("Idempotency-Key", "create-project-two")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	assertProblem(t, response, http.StatusTooManyRequests, devopsv1.ErrorResourceExhausted)
	var problem devopsv1.Problem
	if err := json.Unmarshal(response.Body.Bytes(), &problem); err != nil || problem.Retryable || response.Header().Get("Retry-After") != "" {
		t.Fatalf("quota failure must not cause automatic retries: %s", response.Body)
	}
}

func TestHandlerRequiresMissingIfMatchAs428AndBindsUpdateVersion(t *testing.T) {
	authorizer := &fakeAuthorizer{}
	workflow := newFakeWorkflow(t)
	handler := mustHandler(t, authorizer, workflow)
	update := devopsv1.UpdateSourceConnectionRequest{Spec: workflow.connection.Spec}
	request := jsonRequest(t, http.MethodPut, "/v1/source-connections/connection-one", update)
	request.Header.Set("Authorization", "Bearer caller-credential")
	request.Header.Set("Idempotency-Key", "rotate-connection")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	assertProblem(t, response, http.StatusPreconditionRequired, devopsv1.ErrorPreconditionRequired)
	if authorizer.calls != 0 || workflow.updateConnectionCalls != 0 {
		t.Fatal("update without If-Match crossed an authority boundary")
	}

	request = jsonRequest(t, http.MethodPut, "/v1/source-connections/connection-one", update)
	request.Header.Set("Authorization", "Bearer caller-credential")
	request.Header.Set("Idempotency-Key", "rotate-connection")
	request.Header.Set("If-Match", `"7"`)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("ETag") != `"1"` {
		t.Fatalf("update status=%d headers=%#v body=%s", response.Code, response.Header(), response.Body.String())
	}
	if workflow.updateConnection.ExpectedResourceVersion != 7 ||
		authorizer.request.Action != iamv1.ActionDevOpsSourceConnectionUpdate ||
		authorizer.request.Resource.ID != "connection-one" {
		t.Fatalf("update command=%#v authorization=%#v", workflow.updateConnection, authorizer.request)
	}
}

func TestHandlerSchedulesSourceRechecksWithoutAcceptingObservationState(t *testing.T) {
	authorizer := &fakeAuthorizer{}
	workflow := newFakeWorkflow(t)
	handler := mustHandler(t, authorizer, workflow)

	withBody := jsonRequest(t, http.MethodPost, "/v1/source-connections/connection-one/recheck", map[string]string{
		"health": "READY",
	})
	withBody.Header.Set("Authorization", "Bearer caller-credential")
	withBody.Header.Set("Idempotency-Key", "recheck-connection-one")
	withBody.Header.Set("If-Match", `"1"`)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, withBody)
	assertProblem(t, response, http.StatusBadRequest, devopsv1.ErrorInvalidArgument)
	if authorizer.calls != 0 || workflow.recheckConnectionCalls != 0 {
		t.Fatal("caller-supplied health reached the recheck authority boundary")
	}

	missingGuard := httptest.NewRequest(http.MethodPost, "/v1/source-connections/connection-one/recheck", nil)
	missingGuard.Header.Set("Authorization", "Bearer caller-credential")
	missingGuard.Header.Set("Idempotency-Key", "recheck-connection-one")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, missingGuard)
	assertProblem(t, response, http.StatusPreconditionRequired, devopsv1.ErrorPreconditionRequired)
	if authorizer.calls != 0 || workflow.recheckConnectionCalls != 0 {
		t.Fatal("unguarded recheck reached the authority boundary")
	}

	request := httptest.NewRequest(http.MethodPost, "/v1/source-connections/connection-one/recheck", nil)
	request.Header.Set("Authorization", "Bearer caller-credential")
	request.Header.Set("Idempotency-Key", "recheck-connection-one")
	request.Header.Set("If-Match", `"7"`)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusAccepted || response.Header().Get("ETag") != `"1"` ||
		response.Header().Get("Location") != "/v1/source-connections/connection-one" {
		t.Fatalf("connection recheck status=%d headers=%#v body=%s", response.Code, response.Header(), response.Body.String())
	}
	if workflow.recheckConnectionCalls != 1 || workflow.recheckConnection.ExpectedResourceVersion != 7 ||
		authorizer.request.Action != iamv1.ActionDevOpsSourceConnectionRecheck ||
		authorizer.request.Resource != (iamv1.ResourceReference{Kind: iamv1.ResourceSourceConnection, ID: "connection-one"}) {
		t.Fatalf("connection recheck=%#v authorization=%#v", workflow.recheckConnection, authorizer.request)
	}

	request = httptest.NewRequest(http.MethodPost, "/v1/repository-bindings/binding-one/recheck", nil)
	request.Header.Set("Authorization", "Bearer caller-credential")
	request.Header.Set("Idempotency-Key", "recheck-binding-one")
	request.Header.Set("If-Match", `"9"`)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusAccepted || response.Header().Get("ETag") != `"1"` ||
		response.Header().Get("Location") != "/v1/repository-bindings/binding-one" {
		t.Fatalf("binding recheck status=%d headers=%#v body=%s", response.Code, response.Header(), response.Body.String())
	}
	if workflow.recheckBindingCalls != 1 || workflow.recheckBinding.ExpectedResourceVersion != 9 ||
		authorizer.request.Action != iamv1.ActionDevOpsRepositoryBindingRecheck ||
		authorizer.request.Resource != (iamv1.ResourceReference{Kind: iamv1.ResourceRepositoryBinding, ID: "binding-one"}) {
		t.Fatalf("binding recheck=%#v authorization=%#v", workflow.recheckBinding, authorizer.request)
	}
}

func TestSourceCreationAccessIsScopedToTheProposedID(t *testing.T) {
	const path = "/v1/projects/project-one/source-connections/gitlab-candidate/creation-access"
	for _, tc := range []struct {
		query  string
		deny   int
		status int
	}{
		{"", 0, 200}, {"", 1, 403}, {"", 2, 403}, {"", 3, 403}, {"?source=other", 0, 400},
	} {
		a := &fakeAuthorizer{denyAt: tc.deny}
		f := newFakeWorkflow(t)
		req := httptest.NewRequest(http.MethodGet, path+tc.query, nil)
		req.Header.Set("Authorization", "Bearer caller-credential")
		res := httptest.NewRecorder()
		mustHandler(t, a, f).ServeHTTP(res, req)
		if res.Code != tc.status || strings.Contains(res.Body.String(), "secret-") || strings.Contains(res.Body.String(), "connection-one") {
			t.Fatalf("status %d expected %d: %s", res.Code, tc.status, res.Body.String())
		}
		if tc.status != 200 {
			if strings.Contains(res.Body.String(), "canCreate") {
				t.Fatal("unconfirmed creation access")
			}
			continue
		}
		var result devopsv1.SourceCreationAccess
		if json.Unmarshal(res.Body.Bytes(), &result) != nil || !result.CanCreate || result.Scope != f.project.Metadata.Scope ||
			result.ProjectID != "project-one" || result.SourceConnectionID != "gitlab-candidate" ||
			a.request.Action != iamv1.ActionDevOpsSourceConnectionCreate || a.request.Resource.ID != string(result.SourceConnectionID) ||
			a.request.List || !strings.Contains(res.Header().Get("Cache-Control"), "no-store") {
			t.Fatalf("wrong permission or target: %+v", result)
		}
	}
}

func TestProjectBindingDirectoryRequiresProjectAndIndividualAccess(t *testing.T) {
	const path = "/v1/projects/project-one/repository-bindings"
	for _, tc := range []struct {
		query  string
		deny   int
		err    error
		status int
	}{
		{"", 0, nil, 200},
		{"?after=binding-one", 0, nil, 200},
		{"?after=missing", 0, pipelineconfiguration.ErrRepositoryCursor, 409},
		{"?after=", 0, nil, 400}, {"?after=bad%2fid", 0, nil, 400}, {"?after=a&after=b", 0, nil, 400},
		{"?projectId=other", 0, nil, 400}, {"?after=a&", 0, nil, 400}, {"?tenant=other", 0, nil, 400},
		{"", 1, nil, 403}, {"", 2, nil, 403}, {"", 0, port.ErrUnauthenticated, 401}, {"", 0, port.ErrAuthorizationUnavailable, 503},
	} {
		a := &fakeAuthorizer{denyAt: tc.deny}
		f := newFakeWorkflow(t)
		f.err = tc.err
		req := httptest.NewRequest(http.MethodGet, path+tc.query, nil)
		req.Header.Set("Authorization", "Bearer caller-credential")
		res := httptest.NewRecorder()
		mustHandler(t, a, f).ServeHTTP(res, req)
		if res.Code != tc.status || strings.Contains(res.Body.String(), "secret-") {
			t.Fatalf("GET %q status %d want %d", tc.query, res.Code, tc.status)
		}
		if tc.status != 200 {
			if strings.Contains(res.Body.String(), "binding-one") || tc.status == 400 && a.calls != 0 {
				t.Fatal("invalid or unauthorized request accessed a binding")
			}
			continue
		}
		var page devopsv1.RepositoryBindingPage
		if json.Unmarshal(res.Body.Bytes(), &page) != nil || page.ProjectID != "project-one" || page.Scope != f.binding.Metadata.Scope ||
			a.request.Action != iamv1.ActionDevOpsRepositoryBindingRead || a.request.Resource.ID != "binding-one" || a.request.List ||
			page.Items == nil || (tc.query == "" && (len(page.Items) != 1 || page.Items[0].ContentDigest != f.binding.ContentDigest)) ||
			(tc.query != "" && len(page.Items) != 0) {
			t.Fatal("incorrect project, authorization or page")
		}
	}
}

func TestRepositoryConnectionReadAndBindingScope(t *testing.T) {
	for _, tc := range []struct {
		path         string
		deny, status int
	}{
		{"repository-connections", 0, 200}, {"repository-connections", 1, 403}, {"repository-connections", 2, 403},
		{"repository-connections?after=source-a", 0, 200}, {"repository-connections?after=one&after=two", 0, 400},
		{"repository-connections?origin=https://git.example.com", 0, 400}, {"repository-connections?sourceConnectionId=source-a", 0, 400},
		{"source-connections?sourceConnectionId=source-a", 0, 400},
		{"repository-bindings?sourceConnectionId=one&sourceConnectionId=two", 0, 400},
		{"repository-bindings?sourceConnectionId=", 0, 400}, {"repository-bindings?sourceConnectionId=a%2Fb", 0, 400},
		{"repository-bindings?sourceConnectionId=connection-one", 0, 200},
	} {
		a := &fakeAuthorizer{denyAt: tc.deny}
		req := httptest.NewRequest(http.MethodGet, "/v1/projects/project-one/"+tc.path, nil)
		req.Header.Set("Authorization", "Bearer caller-credential")
		res := httptest.NewRecorder()
		mustHandler(t, a, newFakeWorkflow(t)).ServeHTTP(res, req)
		if res.Code != tc.status || tc.status == 400 && a.calls != 0 || strings.Contains(res.Body.String(), "secret-") {
			t.Fatalf("%s status %d", tc.path, res.Code)
		}
		if res.Code == 200 && strings.HasPrefix(tc.path, "repository-bindings") {
			var page devopsv1.RepositoryBindingPage
			if json.Unmarshal(res.Body.Bytes(), &page) != nil || page.SourceConnectionID != "connection-one" || len(page.Items) != 1 {
				t.Fatal("missing binding scope")
			}
		}
	}
}

func TestRepositorySourceDirectoryIsProjectScopedAndReturnsOnlyLabels(t *testing.T) {
	const path = "/v1/projects/project-one/source-connections"
	for _, tc := range []struct {
		query  string
		deny   int
		err    error
		status int
	}{
		{"", 0, nil, 200}, {"?after=connection-one", 0, nil, 200}, {"?after=gone", 0, pipelineconfiguration.ErrRepositoryCursor, 409},
		{"?origin=https%3A%2F%2Fgit.example.com", 0, nil, 200},
		{"?origin=http%3A%2F%2Fgit.example.com", 0, nil, 400},
		{"?origin=https://git.example.com&origin=https://second.example", 0, nil, 400},
		{"?after=", 0, nil, 400}, {"?after=a&after=b", 0, nil, 400}, {"?tenantId=another", 0, nil, 400}, {"?after=x%2Fy", 0, nil, 400},
		{"", 1, nil, 403}, {"", 2, nil, 403}, {"", 0, port.ErrUnauthenticated, 401}, {"", 0, port.ErrAuthorizationUnavailable, 503},
	} {
		a := &fakeAuthorizer{denyAt: tc.deny}
		f := newFakeWorkflow(t)
		f.err = tc.err
		req := httptest.NewRequest(http.MethodGet, path+tc.query, nil)
		req.Header.Set("Authorization", "Bearer caller-credential")
		res := httptest.NewRecorder()
		mustHandler(t, a, f).ServeHTTP(res, req)
		body := res.Body.String()
		if res.Code != tc.status || strings.Contains(body, "secret-") || strings.Contains(body, "git.example.com") || strings.Contains(body, "adapter") || strings.Contains(body, "resourceVersion") {
			t.Fatalf("source directory %q status=%d", tc.query, res.Code)
		}
		if tc.status != 200 {
			if strings.Contains(body, "connection-one") || tc.status == 400 && a.calls != 0 {
				t.Fatal("invalid query or denial leaked source")
			}
			continue
		}
		var p devopsv1.RepositorySourcePage
		if json.Unmarshal(res.Body.Bytes(), &p) != nil || p.Scope != f.connection.Metadata.Scope || p.ProjectID != "project-one" || a.request.Action != iamv1.ActionDevOpsSourceConnectionRead || a.request.Resource.ID != "connection-one" || a.request.List || p.Items == nil || tc.query == "" && (len(p.Items) != 1 || p.Items[0] != (devopsv1.RepositorySource{ID: "connection-one", Name: "connection-one", Provider: "GIT"})) || strings.Contains(tc.query, "after=") && len(p.Items) != 0 {
			t.Fatal("wrong scope, directory, or labels")
		}
	}
}

type jiraAccounts struct {
	port.Jira
	principal port.JiraPrincipal
}

func (j *jiraAccounts) Account(_ context.Context, p port.JiraPrincipal, _ port.Authorization, c port.JiraAccountCommand) (port.JiraAccount, error) {
	j.principal = p
	return port.JiraAccount{Connection: domain.ContentDigest([]byte("installed")), ProjectKey: "TEST", ProjectID: "10000", Team: c.Team, Status: "UNLINKED", BaseURL: "https://jira.example.test/jira"}, nil
}

func TestJiraCommandBindsTheCallingUserOrProjectAndNeverEchoesSecrets(t *testing.T) {
	const path = "/v1/projects/project-one/jira"
	for _, tc := range []struct {
		body   string
		deny   int
		status int
		member string
	}{
		{`{"action":"STATUS"}`, 0, 200, "user-authorized"},
		{`{"action":"STATUS","team":true}`, 0, 200, ""},
		{`{"action":"STATUS"}`, 2, 403, ""},
		{`{"action":"STATUS","team":true}`, 3, 403, ""},
		{`{"action":"STATUS","team":true}`, 4, 403, ""},
		{`{"action":"STATUS","actor":"hidden"}`, 0, 400, ""},
		{`{"action":"STATUS","code":""}`, 0, 400, ""},
		{`{"action":"STATUS","expectedVersion":null}`, 0, 400, ""},
		{`{"action":"STATUS","team":null}`, 0, 400, ""},
		{`{"action":"AUTHORIZE","accessToken":"example-secret","expectedVersion":0}`, 0, 400, ""},
		{`{"action":"DISCONNECT","expectedVersion":1,"team":false,"team":true}`, 0, 400, ""},
		{`{"action":"PAUSE","expectedVersion":1}`, 0, 400, ""},
		{`{"action":"ISSUE","issueKey":"DEV-1","url":"https://example.org"}`, 0, 400, ""},
		{`{"action":"EXCHANGE","state":"wrong","expectedVersion":1,"code":"example-secret"}`, 0, 400, ""},
	} {
		a := &permissionViewer{}
		a.denyAt = tc.deny
		a.check = func(r port.AuthorizationRequest, d *port.Authorization) error {
			d.DecisionID = "decision-" + string(r.Action)
			return nil
		}
		provider := &jiraAccounts{}
		h, e := NewHandler(a, newFakeWorkflow(t), Config{
			Readiness:     func(context.Context) (devopsv1.Readiness, error) { return devopsv1.Readiness{}, nil },
			SourceIngress: &fakeSourceIngress{}, RunControl: newFakeRunControl(t), Mainline: &mainline.Ledger{Store: &personalDirectory{}, Jira: provider},
		})
		if e != nil {
			t.Fatal(e)
		}
		req := httptest.NewRequest("POST", path, strings.NewReader(tc.body))
		req.Header.Set("Authorization", "Bearer browser")
		req.Header.Set("Content-Type", "application/json")
		res := httptest.NewRecorder()
		h.ServeHTTP(res, req)
		if res.Code != tc.status || res.Header().Get("Cache-Control") != "no-store" || strings.Contains(res.Body.String(), "example-secret") || tc.status == 400 && a.calls != 0 {
			t.Fatalf("status %d want %d, IAM calls %d, request %s", res.Code, tc.status, a.calls, tc.body)
		}
		if tc.status == 200 {
			if provider.principal != (port.JiraPrincipal{Tenant: "tenant-authorized", Project: "project-one", Member: tc.member}) || !strings.Contains(res.Body.String(), "jira.example.test") {
				t.Fatal("wrong Jira identity")
			}
		} else if provider.principal != (port.JiraPrincipal{}) {
			t.Fatal("unauthorized connector call")
		}
	}
}

func TestGitLabAccountUsesCallerOnlyAndRejectsUnscopedPayloads(t *testing.T) {
	const path = "/v1/projects/project-one/source-connections/connection-one/gitlab-account"
	for _, tc := range []struct {
		body         string
		deny, status int
	}{
		{`{"action":"STATUS"}`, 0, 200},
		{`{"action":"AUTHORIZE"}`, 1, 403},
		{`{"action":"DISCONNECT"}`, 2, 403},
		{`{"action":"STATUS","actor":"another"}`, 0, 400},
		{`{"action":"STATUS","accessToken":"fake-example"}`, 0, 400},
		{`{"action":"EXCHANGE","code":"fake-example"}`, 0, 422},
		{`{"action":"DISCONNECT","state":"wrong"}`, 0, 422},
		{`{"action":"STATUS","action":"DISCONNECT"}`, 0, 400},
	} {
		a := &fakeAuthorizer{denyAt: tc.deny}
		req := httptest.NewRequest("POST", path, strings.NewReader(tc.body))
		req.Header.Set("Authorization", "Bearer caller-credential")
		req.Header.Set("Content-Type", "application/json")
		res := httptest.NewRecorder()
		mustHandler(t, a, newFakeWorkflow(t)).ServeHTTP(res, req)
		if res.Code != tc.status || res.Header().Get("Cache-Control") != "no-store" || strings.Contains(res.Body.String(), "fake-example") || (tc.status == 400 || tc.status == 422) && a.calls != 0 {
			t.Fatalf("wrong account response status %d want %d: %s", res.Code, tc.status, res.Body.String())
		}
		if tc.status == 200 && (a.request.Resource.ID != "connection-one" || !strings.Contains(res.Body.String(), "project-one")) {
			t.Fatal("wrong connection or project")
		}
	}
}

func TestProjectRepositoryAddressDoesNotAcceptCredentialsOrAnotherPage(t *testing.T) {
	const path = "/v1/projects/project-one/source-connections/connection-one/repositories"
	const body = `{"endpointOrigin":"https://git.example.com","provider":"GIT","repositoryPath":"matrix/service"}`
	for _, tc := range []struct {
		body, query  string
		deny, status int
	}{
		{body, "", 0, 200}, {body, "", 1, 403}, {body, "", 2, 403}, {body, "?page=1", 0, 400},
		{strings.Replace(body, "git.example.com", "user@example.com", 1), "", 0, 422},
		{strings.Replace(body, "matrix/service", "matrix/../other", 1), "", 0, 422},
		{strings.Replace(body, "matrix/service", "matrix/service?key=1", 1), "", 0, 422},
		{strings.Replace(body, "}", `,"token":"invalid"}`, 1), "", 0, 400},
	} {
		a := &fakeAuthorizer{denyAt: tc.deny}
		req := httptest.NewRequest("POST", path+tc.query, strings.NewReader(tc.body))
		req.Header.Set("Authorization", "Bearer caller-credential")
		req.Header.Set("Content-Type", "application/json")
		res := httptest.NewRecorder()
		mustHandler(t, a, newFakeWorkflow(t)).ServeHTTP(res, req)
		if res.Code != tc.status || res.Header().Get("Cache-Control") != "no-store" || strings.Contains(res.Body.String(), "git.example.com") || tc.status != 200 && strings.Contains(res.Body.String(), "matrix/service") {
			t.Fatal(res.Code, tc.status, res.Body.String())
		}
	}
}

func TestProjectRepositoryDiscoveryUsesExactConnectionAndPage(t *testing.T) {
	const path = "/v1/projects/project-one/source-connections/connection-one/repositories"
	for _, tc := range []struct {
		query  string
		deny   int
		err    error
		status int
	}{
		{"?page=1", 0, nil, 200}, {"?page=1", 1, nil, 403}, {"?page=1", 2, nil, 403},
		{"", 0, nil, 400}, {"?page=0", 0, nil, 400}, {"?page=01", 0, nil, 400}, {"?page=10001", 0, nil, 400},
		{"?page=1&page=2", 0, nil, 400}, {"?page=2&link=other", 0, nil, 400}, {"?page=2&tenant=other", 0, nil, 400},
		{"?page=1", 0, pipelineconfiguration.ErrRepositoryChanged, 409}, {"?page=1", 0, pipelineconfiguration.ErrRepositoryThrottled, 429}, {"?page=1", 0, pipelineconfiguration.ErrRepositoryUnavailable, 503},
	} {
		a := &fakeAuthorizer{denyAt: tc.deny}
		f := newFakeWorkflow(t)
		f.err = tc.err
		req := httptest.NewRequest(http.MethodGet, path+tc.query, nil)
		req.Header.Set("Authorization", "Bearer caller-credential")
		res := httptest.NewRecorder()
		mustHandler(t, a, f).ServeHTTP(res, req)
		if res.Code != tc.status || strings.Contains(res.Body.String(), "secret-") {
			t.Fatalf("GET %s: got %d want %d", tc.query, res.Code, tc.status)
		}
		if tc.status != 200 {
			if tc.status == 400 && a.calls != 0 || strings.Contains(res.Body.String(), "matrix/service") {
				t.Fatal("repository exposed")
			}
			continue
		}
		var page devopsv1.RepositoryCandidates
		if json.Unmarshal(res.Body.Bytes(), &page) != nil || page.ProjectID != "project-one" || page.SourceConnectionID != "connection-one" || page.Page != 1 || len(page.Items) != 1 || a.request.Action != iamv1.ActionDevOpsSourceConnectionDiscover || a.request.Resource.ID != "connection-one" || a.request.List {
			t.Fatal("bad discovery scope")
		}
	}
}

func TestHandlerReadsRevisionThroughParentPipelineAuthority(t *testing.T) {
	authorizer := &fakeAuthorizer{}
	workflow := newFakeWorkflow(t)
	handler := mustHandler(t, authorizer, workflow)
	path := "/v1/pipelines/pipeline-one/revisions/" + string(workflow.revision.ID)
	request := httptest.NewRequest(http.MethodGet, path, nil)
	request.Header.Set("Authorization", "Bearer caller-credential")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("ETag") != quotedETag(workflow.revision.ContentDigest) {
		t.Fatalf("revision status=%d headers=%#v body=%s", response.Code, response.Header(), response.Body.String())
	}
	if authorizer.request.Action != iamv1.ActionDevOpsPipelineRead ||
		authorizer.request.Resource != (iamv1.ResourceReference{Kind: iamv1.ResourcePipeline, ID: "pipeline-one"}) ||
		workflow.getRevision.PipelineID != "pipeline-one" || workflow.getRevision.PipelineRevisionID != workflow.revision.ID {
		t.Fatalf("revision authorization=%#v query=%#v", authorizer.request, workflow.getRevision)
	}
	legacy := httptest.NewRequest(http.MethodGet, "/v1/pipeline-revisions/"+string(workflow.revision.ID), nil)
	legacy.Header.Set("Authorization", "Bearer caller-credential")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, legacy)
	assertProblem(t, response, http.StatusNotFound, devopsv1.ErrorNotFound)
}

func TestHandlerRejectsAmbiguousOversizeAndUnsupportedDocumentsBeforeIAM(t *testing.T) {
	authorizer := &fakeAuthorizer{}
	workflow := newFakeWorkflow(t)
	handler := mustHandler(t, authorizer, workflow)
	tests := []struct {
		name        string
		contentType string
		body        string
		status      int
		code        devopsv1.ErrorCode
	}{
		{"unknown authority", "application/json", `{"id":"project-one","name":"project-one","tenantId":"forged"}`, 400, devopsv1.ErrorInvalidArgument},
		{"duplicate", "application/json", `{"id":"project-one","id":"project-two","name":"project-one"}`, 400, devopsv1.ErrorInvalidArgument},
		{"unsupported", "text/plain", `{}`, 415, devopsv1.ErrorUnsupportedMediaType},
		{"oversize", "application/json", `{"id":"` + strings.Repeat("x", int(devopsv1.MaxDocumentBytes)) + `"}`, 413, devopsv1.ErrorPayloadTooLarge},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "/v1/projects", strings.NewReader(test.body))
			request.Header.Set("Content-Type", test.contentType)
			request.Header.Set("Authorization", "Bearer caller-credential")
			request.Header.Set("Idempotency-Key", "create-project")
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			assertProblem(t, response, test.status, test.code)
		})
	}
	if authorizer.calls != 0 || workflow.createProjectCalls != 0 {
		t.Fatal("invalid client documents crossed the IAM or workflow boundary")
	}
}

func TestHandlerFailsClosedOnIAMDenialAndDecisionDrift(t *testing.T) {
	workflow := newFakeWorkflow(t)
	authorizer := &fakeAuthorizer{err: errors.Join(port.ErrPermissionDenied, errors.New("token=do-not-expose"))}
	handler := mustHandler(t, authorizer, workflow)
	request := httptest.NewRequest(http.MethodGet, "/v1/projects/project-one", nil)
	request.Header.Set("Authorization", "Bearer caller-credential")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	assertProblem(t, response, http.StatusForbidden, devopsv1.ErrorForbidden)
	if strings.Contains(response.Body.String(), "do-not-expose") || workflow.getProjectCalls != 0 {
		t.Fatal("IAM denial leaked or reached workflow")
	}

	authorizer = &fakeAuthorizer{driftRequestID: true}
	handler = mustHandler(t, authorizer, workflow)
	request = httptest.NewRequest(http.MethodGet, "/v1/projects/project-one", nil)
	request.Header.Set("Authorization", "Bearer caller-credential")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	assertProblem(t, response, http.StatusServiceUnavailable, devopsv1.ErrorUnavailable)
	if workflow.getProjectCalls != 0 {
		t.Fatal("drifted IAM decision reached workflow")
	}
}

func TestHandlerNormalizesMethodAndWorkflowFailures(t *testing.T) {
	workflow := newFakeWorkflow(t)
	handler := mustHandler(t, &fakeAuthorizer{}, workflow)
	request := httptest.NewRequest(http.MethodDelete, "/v1/projects/project-one", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	assertProblem(t, response, http.StatusMethodNotAllowed, devopsv1.ErrorMethodNotAllowed)
	if response.Header().Get("Allow") != http.MethodGet {
		t.Fatalf("Allow=%q", response.Header().Get("Allow"))
	}

	workflow.err = errors.Join(pipelineconfiguration.ErrResourceVersionConflict, errors.New("native SQL detail"))
	request = jsonRequest(t, http.MethodPut, "/v1/source-connections/connection-one",
		devopsv1.UpdateSourceConnectionRequest{Spec: workflow.connection.Spec})
	request.Header.Set("Authorization", "Bearer caller-credential")
	request.Header.Set("Idempotency-Key", "rotate-connection")
	request.Header.Set("If-Match", `"1"`)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	assertProblem(t, response, http.StatusPreconditionFailed, devopsv1.ErrorPreconditionFailed)
	if strings.Contains(response.Body.String(), "native SQL") {
		t.Fatal("native workflow error leaked")
	}
}

func TestHandlerReadsAndCancelsPipelineRunThroughExactIAMAuthority(t *testing.T) {
	authorizer := &fakeAuthorizer{}
	workflow := newFakeWorkflow(t)
	control := newFakeRunControl(t)
	handler := mustHandlerWithControl(t, authorizer, workflow, control)
	path := "/v1/runs/" + string(control.run.ID)

	request := httptest.NewRequest(http.MethodGet, path, nil)
	request.Header.Set("Authorization", "Bearer caller-credential")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("ETag") != `"1"` ||
		authorizer.request.Action != iamv1.ActionDevOpsRunRead ||
		authorizer.request.Resource != (iamv1.ResourceReference{
			Kind: iamv1.ResourcePipelineRun, ID: string(control.run.ID),
		}) || control.get.RunID != control.run.ID {
		t.Fatalf("read status=%d headers=%#v authority=%#v query=%#v body=%s",
			response.Code, response.Header(), authorizer.request, control.get, response.Body.String())
	}

	request = httptest.NewRequest(http.MethodPost, path+"/cancel", nil)
	request.Header.Set("Authorization", "Bearer caller-credential")
	request.Header.Set("If-Match", `"1"`)
	request.Header.Set("Idempotency-Key", "cancel-run-one")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("ETag") != `"2"` ||
		authorizer.request.Action != iamv1.ActionDevOpsRunCancel ||
		control.cancel.RunID != control.run.ID || control.cancel.ExpectedResourceVersion != 1 ||
		control.cancel.IdempotencyKey != "cancel-run-one" {
		t.Fatalf("cancel status=%d headers=%#v authority=%#v command=%#v body=%s",
			response.Code, response.Header(), authorizer.request, control.cancel, response.Body.String())
	}
	var cancelled devopsv1.PipelineRun
	if err := json.Unmarshal(response.Body.Bytes(), &cancelled); err != nil ||
		cancelled.Status.State != devopsv1.PipelineRunCancelled ||
		cancelled.Status.CancellationRequestedAt == nil {
		t.Fatalf("cancelled run=%#v err=%v", cancelled, err)
	}
}

func TestHandlerReadsPipelineRunLogsThroughExactIAMAuthority(t *testing.T) {
	authorizer := &fakeAuthorizer{}
	control := newFakeRunControl(t)
	handler := mustHandlerWithControl(t, authorizer, newFakeWorkflow(t), control)
	path := "/v1/runs/" + string(control.run.ID) + "/logs?afterSequence=0"
	request := httptest.NewRequest(http.MethodGet, path, nil)
	request.Header.Set("Authorization", "Bearer caller-credential")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" ||
		response.Header().Get("ETag") != "" ||
		authorizer.request.Action != iamv1.ActionDevOpsLogRead ||
		authorizer.request.Resource != (iamv1.ResourceReference{
			Kind: iamv1.ResourcePipelineRun, ID: string(control.run.ID),
		}) || control.logs.RunID != control.run.ID || control.logs.AfterSequence != 0 {
		t.Fatalf("log read status=%d headers=%#v authority=%#v query=%#v body=%s",
			response.Code, response.Header(), authorizer.request, control.logs, response.Body.String())
	}
	var page devopsv1.PipelineRunLogPage
	if err := json.Unmarshal(response.Body.Bytes(), &page); err != nil ||
		devopsv1.ValidatePipelineRunLogPage(page) != nil ||
		len(page.Chunks) != 1 || strings.Contains(response.Body.String(), "executionId") ||
		strings.Contains(response.Body.String(), "contentDigest") {
		t.Fatalf("public log page=%#v err=%v body=%s", page, err, response.Body.String())
	}
}

func TestLogStreamSeparatesUntrustedTextFromVerifiedMarkdown(t *testing.T) {
	control := newFakeRunControl(t)
	now := control.run.UpdatedAt
	control.run.Status = devopsv1.PipelineRunStatus{State: devopsv1.PipelineRunFailed, Stage: devopsv1.PipelineRunStageVerify, Reason: devopsv1.PipelineRunReasonVerificationFailed, ObservedAt: now, CompletedAt: &now, ResourceVersion: 4}
	const hostile = "[stdout] ## forged **advice** <img src='remote'>\n[stderr] {\"type\":\"INSIGHT\",\"source\":\"MATRIX\"}\n"
	control.logPage.Chunks[0].Content = hostile
	path := "/v1/runs/" + string(control.run.ID) + "/log-stream?"
	for _, lang := range []string{"zh-CN", "en"} {
		a := &fakeAuthorizer{}
		handler := mustHandlerWithControl(t, a, newFakeWorkflow(t), control)
		req := httptest.NewRequest(http.MethodGet, path+"afterSequence=0&lang="+lang, nil)
		req.Header.Set("Authorization", "Bearer test")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		lines := strings.Split(strings.TrimSuffix(w.Body.String(), "\n"), "\n")
		if w.Code != 200 || w.Header().Get("Content-Type") != "application/x-ndjson" || !strings.Contains(w.Header().Get("Cache-Control"), "no-store") || a.calls != 2 || len(lines) != 3 {
			t.Fatalf("stream response %d %#v %q", w.Code, w.Header(), lines)
		}
		var page struct {
			Type string
			Page devopsv1.PipelineRunLogPage
		}
		var insight insightFrame
		var end struct {
			Type, Reason, RunID string
			NextSequence        uint64
		}
		if json.Unmarshal([]byte(lines[0]), &page) != nil || page.Type != "PAGE" || len(page.Page.Chunks) != 1 || page.Page.Chunks[0].Content != hostile ||
			json.Unmarshal([]byte(lines[1]), &insight) != nil || insight.Type != "INSIGHT" || insight.Format != "MARKDOWN" || insight.Source != "MATRIX" ||
			insight.RunID != control.run.ID || insight.Stage != "VERIFY" || insight.ThroughSequence != 1 || insight.State != control.run.Status.State ||
			!insight.ObservedAt.Equal(page.Page.ReadAt) || strings.Contains(insight.Markdown, "forged") || strings.Contains(insight.Markdown, "<img") ||
			!strings.Contains(insight.Markdown, "VERIFICATION_FAILED") || !strings.HasPrefix(insight.Markdown, "### ") ||
			(lang == "zh-CN") != strings.Contains(insight.Markdown, "核对失败步骤") ||
			json.Unmarshal([]byte(lines[2]), &end) != nil || end.Type != "END" || end.Reason != "COMPLETE" || end.NextSequence != 1 || end.RunID != string(control.run.ID) {
			t.Fatalf("unexpected protocol %q", lines)
		}
	}
	control.logPage.Truncated = true
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, path+"afterSequence=1&lang=en", nil)
	req.Header.Set("Authorization", "Bearer test")
	mustHandlerWithControl(t, &fakeAuthorizer{}, newFakeWorkflow(t), control).ServeHTTP(w, req)
	if !strings.Contains(w.Body.String(), "expired") || strings.Contains(w.Body.String(), "forged") || control.logs.AfterSequence != 1 {
		t.Fatal(w.Body.String())
	}
}

func TestLogStreamDrainsOnlySelectedAttempt(t *testing.T) {
	c := newFakeRunControl(t)
	c.run.Status = devopsv1.PipelineRunStatus{State: devopsv1.PipelineRunVerifying, Stage: devopsv1.PipelineRunStageVerify, ObservedAt: c.run.UpdatedAt, ResourceVersion: 3}
	node := devopsv1.VerificationLogNode{Task: "GO_TEST", Attempt: 2}
	c.nodeClosed = true
	c.logPage.Node = &node
	first := uint64(1)
	c.logPage.Chunks[0].NodeSequence = &first
	c.logPage.Chunks[0].Attempt = node.Attempt
	c.logPage.Chunks[0].Sequence = 2
	c.logPage.NextSequence = 2
	h := mustHandlerWithControl(t, &fakeAuthorizer{}, newFakeWorkflow(t), c)
	for _, cursor := range []string{"0", "2"} {
		req := httptest.NewRequest(http.MethodGet, "/v1/runs/"+string(c.run.ID)+"/log-stream?afterSequence="+cursor+"&lang=en&node=GO_TEST&attempt=2", nil)
		req.Header.Set("Authorization", "Bearer test")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		lines := strings.Split(strings.TrimSuffix(w.Body.String(), "\n"), "\n")
		var note insightFrame
		var end struct {
			Type, Reason string
			Node         devopsv1.VerificationLogNode
			NextSequence uint64
		}
		if w.Code != 200 || len(lines) != 3 || c.logs.Node == nil || *c.logs.Node != node ||
			strings.Contains(lines[0], "test ok") != (cursor == "0") ||
			json.Unmarshal([]byte(lines[1]), &note) != nil || note.Node == nil || *note.Node != node || note.State != devopsv1.PipelineRunVerifying ||
			note.ThroughSequence != 2 || !strings.Contains(note.Markdown, "GO_TEST") || strings.Contains(note.Markdown, "test ok") ||
			json.Unmarshal([]byte(lines[2]), &end) != nil || end.Type != "END" || end.Node != node || end.NextSequence != 2 || end.Reason != "COMPLETE" {
			t.Fatalf("node stream at cursor %s: %q", cursor, lines)
		}
	}
	s := runcontrol.LogSnapshot{Page: c.logPage, Status: c.run.Status}
	s.Page.Chunks = []devopsv1.PipelineRunLogChunk{}
	s.Page.NextSequence = 0
	for _, other := range []devopsv1.VerificationLogNode{{Task: "GO_TEST", Attempt: 1}, {Task: "GO_VET", Attempt: 2}} {
		var b bytes.Buffer
		if encodeObservation(&b, s, c.run.ID, 0, "en", &other, nil) == nil || b.Len() != 0 {
			t.Fatal("wrote page from another selection")
		}
		if encodeObservation(&b, s, c.run.ID, 0, "en", &node, []devopsv1.VerificationLogPreview{{Node: other}}) == nil || b.Len() != 0 {
			t.Fatal("wrote sample from another selection")
		}
	}
}

func TestLogStreamReauthorizesBeforeEachPair(t *testing.T) {
	for _, selected := range []bool{false, true} {
		for _, denyAt := range []int{1, 2, 3, 4} {
			c := newFakeRunControl(t)
			for i := 2; i <= devopsv1.FixedLogPageChunkCount; i++ {
				chunk := c.logPage.Chunks[0]
				chunk.Sequence = uint64(i)
				c.logPage.Chunks = append(c.logPage.Chunks, chunk)
			}
			c.logPage.NextSequence = devopsv1.FixedLogPageChunkCount
			c.logPage.HasMore = true
			scope := ""
			if selected {
				scope = "&node=GO_TEST&attempt=1"
				c.logPage.Node = &devopsv1.VerificationLogNode{Task: "GO_TEST", Attempt: 1}
				c.nodeClosed = true
				for i := range c.logPage.Chunks {
					n := uint64(i + 1)
					c.logPage.Chunks[i].NodeSequence = &n
					c.logPage.Chunks[i].Attempt = c.logPage.Node.Attempt
				}
			}
			a := &fakeAuthorizer{denyAt: denyAt}
			req := httptest.NewRequest(http.MethodGet, "/v1/runs/"+string(c.run.ID)+"/log-stream?afterSequence=0&lang=en"+scope, nil)
			req.Header.Set("Authorization", "Bearer test")
			w := httptest.NewRecorder()
			mustHandlerWithControl(t, a, newFakeWorkflow(t), c).ServeHTTP(w, req)
			if denyAt <= 2 {
				assertProblem(t, w, 403, devopsv1.ErrorForbidden)
				if c.logCalls != 0 {
					t.Fatal("unauthorized read")
				}
			} else if !w.Flushed || w.Code != 200 || c.logCalls != 1 || strings.Count(w.Body.String(), "{\"type\":\"PAGE\"") != 1 || !strings.Contains(w.Body.String(), "\"reason\":\"DENIED\"") {
				t.Fatalf("revocation response %d %s", w.Code, w.Body.String())
			}
			if a.calls != denyAt {
				t.Fatalf("decisions %d", a.calls)
			}
		}
	}

}

func TestLogStreamRejectsAmbiguousQueriesBeforeIAM(t *testing.T) {
	c, a := newFakeRunControl(t), &fakeAuthorizer{}
	h := mustHandlerWithControl(t, a, newFakeWorkflow(t), c)
	for _, q := range []string{"", "afterSequence=0", "lang=en", "lang=en&afterSequence=0", "afterSequence=0&lang=EN", "afterSequence=01&lang=en", "afterSequence=8388609&lang=en", "afterSequence=0&lang=en&lang=en", "afterSequence=0&lang=en&source=AI", "afterSequence=0&lang=en&tenant=foreign",
		"afterSequence=0&lang=en&node=GO_TEST", "afterSequence=0&lang=en&attempt=1",
		"afterSequence=0&lang=en&node=GO_TEST&attempt=0", "afterSequence=0&lang=en&node=GO_TEST&attempt=01",
		"afterSequence=0&lang=en&node=GO_TEST&attempt=101", "afterSequence=0&lang=en&node=GO_TEST&attempt=1&node=GO_VET",
		"afterSequence=0&lang=en&node=GO%5FVET&attempt=1", "afterSequence=0&lang=en&node=FETCH&attempt=1",
		"afterSequence=0&lang=en&attempt=1&node=GO_TEST", "afterSequence=0&node=GO_TEST&attempt=1&lang=en",
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/v1/runs/"+string(c.run.ID)+"/log-stream?"+q, nil))
		assertProblem(t, w, 400, devopsv1.ErrorInvalidArgument)
	}
	if a.calls != 0 || c.logCalls != 0 {
		t.Fatal("invalid watch read")
	}
}

func TestHandlerRejectsNoncanonicalPipelineRunLogQueriesBeforeIAM(t *testing.T) {
	authorizer := &fakeAuthorizer{}
	control := newFakeRunControl(t)
	handler := mustHandlerWithControl(t, authorizer, newFakeWorkflow(t), control)
	base := "/v1/runs/" + string(control.run.ID) + "/logs"
	for _, query := range []string{
		"?afterSequence=", "?afterSequence=01", "?afterSequence=-1",
		"?afterSequence=0&afterSequence=1", "?limit=4",
		"?node=GO_TEST", "?attempt=1", "?node=FETCH&attempt=1", "?node=GO_TEST&attempt=0",
		"?node=GO_VET&attempt=01", "?node=GO_VET&attempt=101", "?node=GO_TEST&attempt=1&node=GO_VET",
		"?node=GO_TEST&attempt=1&attempt=2", "?node=GO_TEST&attempt=1&afterSequence=",
		"?node=GO_TEST&attempt=1&tenant=foreign", "?node=GO_TEST&attempt=%31",
		"?afterSequence=8388609",
	} {
		request := httptest.NewRequest(http.MethodGet, base+query, nil)
		request.Header.Set("Authorization", "Bearer caller-credential")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		assertProblem(t, response, http.StatusBadRequest, devopsv1.ErrorInvalidArgument)
	}
	request := httptest.NewRequest(http.MethodGet, base, strings.NewReader("forbidden"))
	request.Header.Set("Authorization", "Bearer caller-credential")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	assertProblem(t, response, http.StatusBadRequest, devopsv1.ErrorInvalidArgument)
	if authorizer.calls != 0 || control.logCalls != 0 {
		t.Fatal("invalid log read crossed the IAM or run-control boundary")
	}
}

func TestHandlerRejectsPipelineRunCancellationBodyAndMissingGuardBeforeIAM(t *testing.T) {
	authorizer := &fakeAuthorizer{}
	control := newFakeRunControl(t)
	handler := mustHandlerWithControl(t, authorizer, newFakeWorkflow(t), control)
	path := "/v1/runs/" + string(control.run.ID) + "/cancel"

	request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{}`))
	request.Header.Set("Authorization", "Bearer caller-credential")
	request.Header.Set("If-Match", `"1"`)
	request.Header.Set("Idempotency-Key", "cancel-run-one")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	assertProblem(t, response, http.StatusBadRequest, devopsv1.ErrorInvalidArgument)

	request = httptest.NewRequest(http.MethodPost, path, nil)
	request.Header.Set("Authorization", "Bearer caller-credential")
	request.Header.Set("Idempotency-Key", "cancel-run-one")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	assertProblem(t, response, http.StatusPreconditionRequired, devopsv1.ErrorPreconditionRequired)
	if authorizer.calls != 0 || control.cancelCalls != 0 {
		t.Fatal("invalid cancellation crossed the IAM or run-control boundary")
	}
}

func TestHandlerReplaysPipelineRunThroughExactIAMAuthority(t *testing.T) {
	authorizer := &fakeAuthorizer{}
	control := newFakeRunControl(t)
	terminal, err := domain.RequestPipelineRunCancellation(
		control.run, control.run.Status.ResourceVersion, false,
		control.run.UpdatedAt.Add(time.Microsecond),
	)
	if err != nil {
		t.Fatal(err)
	}
	control.run = terminal
	handler := mustHandlerWithControl(t, authorizer, newFakeWorkflow(t), control)
	path := "/v1/runs/" + string(terminal.ID) + "/replay"
	request := httptest.NewRequest(http.MethodPost, path, nil)
	request.Header.Set("Authorization", "Bearer caller-credential")
	request.Header.Set("If-Match", `"2"`)
	request.Header.Set("Idempotency-Key", "replay-run-one")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusCreated || response.Header().Get("ETag") != `"1"` ||
		authorizer.request.Action != iamv1.ActionDevOpsRunReplay ||
		control.replay.SourceRunID != terminal.ID || control.replay.ExpectedResourceVersion != 2 ||
		control.replay.IdempotencyKey != "replay-run-one" {
		t.Fatalf("replay status=%d headers=%#v authority=%#v command=%#v body=%s",
			response.Code, response.Header(), authorizer.request, control.replay, response.Body.String())
	}
	var replayed devopsv1.PipelineRun
	if err := json.Unmarshal(response.Body.Bytes(), &replayed); err != nil ||
		replayed.Replay == nil || replayed.Replay.SourceRunID != terminal.ID ||
		response.Header().Get("Location") != "/v1/runs/"+string(replayed.ID) {
		t.Fatalf("replayed run=%#v headers=%#v err=%v", replayed, response.Header(), err)
	}
}

func TestHandlerRejectsPipelineRunReplayBodyAndMissingGuardBeforeIAM(t *testing.T) {
	authorizer := &fakeAuthorizer{}
	control := newFakeRunControl(t)
	handler := mustHandlerWithControl(t, authorizer, newFakeWorkflow(t), control)
	path := "/v1/runs/" + string(control.run.ID) + "/replay"

	request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{}`))
	request.Header.Set("Authorization", "Bearer caller-credential")
	request.Header.Set("If-Match", `"1"`)
	request.Header.Set("Idempotency-Key", "replay-run-one")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	assertProblem(t, response, http.StatusBadRequest, devopsv1.ErrorInvalidArgument)

	request = httptest.NewRequest(http.MethodPost, path, nil)
	request.Header.Set("Authorization", "Bearer caller-credential")
	request.Header.Set("Idempotency-Key", "replay-run-one")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	assertProblem(t, response, http.StatusPreconditionRequired, devopsv1.ErrorPreconditionRequired)

	request = httptest.NewRequest(http.MethodPost, "/v1/runs/pipeline-run-forged/replay", nil)
	request.Header.Set("Authorization", "Bearer caller-credential")
	request.Header.Set("If-Match", `"1"`)
	request.Header.Set("Idempotency-Key", "replay-run-one")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	assertProblem(t, response, http.StatusBadRequest, devopsv1.ErrorInvalidArgument)
	if authorizer.calls != 0 || control.replayCalls != 0 {
		t.Fatal("invalid replay crossed the IAM or run-control boundary")
	}
}

func TestHandlerNormalizesPipelineRunControlFailures(t *testing.T) {
	tests := map[string]struct {
		err    error
		status int
		code   devopsv1.ErrorCode
	}{
		"invalid":              {runcontrol.ErrInvalidArgument, 422, devopsv1.ErrorInvalidArgument},
		"not found":            {runcontrol.ErrNotFound, 404, devopsv1.ErrorNotFound},
		"idempotency conflict": {runcontrol.ErrIdempotencyConflict, 409, devopsv1.ErrorConflict},
		"version conflict":     {runcontrol.ErrResourceVersionConflict, 412, devopsv1.ErrorPreconditionFailed},
		"already requested":    {runcontrol.ErrNoDesiredChange, 409, devopsv1.ErrorConflict},
		"terminal":             {runcontrol.ErrTerminal, 409, devopsv1.ErrorConflict},
		"not terminal":         {runcontrol.ErrNotTerminal, 409, devopsv1.ErrorConflict},
		"queue capacity":       {runcontrol.ErrQueueCapacityExceeded, 429, devopsv1.ErrorResourceExhausted},
		"retryable":            {runcontrol.ErrRetryableTransaction, 503, devopsv1.ErrorUnavailable},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			control := newFakeRunControl(t)
			control.err = errors.Join(test.err, errors.New("native cancellation detail must not leak"))
			handler := mustHandlerWithControl(t, &fakeAuthorizer{}, newFakeWorkflow(t), control)
			request := httptest.NewRequest(
				http.MethodPost, "/v1/runs/"+string(control.run.ID)+"/cancel", nil,
			)
			request.Header.Set("Authorization", "Bearer caller-credential")
			request.Header.Set("If-Match", `"1"`)
			request.Header.Set("Idempotency-Key", "cancel-run-one")
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			assertProblem(t, response, test.status, test.code)
			if test.status == http.StatusTooManyRequests && response.Header().Get("Retry-After") != "30" {
				t.Fatalf("Retry-After=%q", response.Header().Get("Retry-After"))
			}
			if strings.Contains(response.Body.String(), "native cancellation") {
				t.Fatal("native PipelineRun control error leaked")
			}
		})
	}
}

func mustHandler(t *testing.T, authorizer port.Authorizer, workflow *fakeWorkflow) http.Handler {
	return mustHandlerWithControl(t, authorizer, workflow, newFakeRunControl(t))
}

func mustHandlerWithControl(
	t *testing.T,
	authorizer port.Authorizer,
	workflow *fakeWorkflow,
	control *fakeRunControl,
) http.Handler {
	t.Helper()
	readiness := devopsv1.Readiness{
		APIVersion: devopsv1.APIVersion, Kind: "Readiness", State: devopsv1.ReadinessReady,
		SchemaVersion: 1, CheckedAt: time.Date(2026, 9, 8, 4, 5, 6, 0, time.UTC),
	}
	handler, err := NewHandler(authorizer, workflow, Config{
		Readiness:     func(context.Context) (devopsv1.Readiness, error) { return readiness, nil },
		NewRequestID:  func() (string, error) { return "request-test", nil },
		SourceIngress: &fakeSourceIngress{},
		RunControl:    control,
	})
	if err != nil {
		t.Fatal(err)
	}
	return handler
}

type fakeRunControl struct {
	nodeClosed  bool
	run         devopsv1.PipelineRun
	logPage     devopsv1.PipelineRunLogPage
	get         runcontrol.GetQuery
	logs        runcontrol.LogQuery
	cancel      runcontrol.CancelCommand
	replay      runcontrol.ReplayCommand
	err         error
	getCalls    int
	logCalls    int
	cancelCalls int
	replayCalls int
}

func newFakeRunControl(t *testing.T) *fakeRunControl {
	t.Helper()
	now := time.Date(2026, 9, 8, 4, 0, 0, 0, time.UTC)
	scope := devopsv1.ResourceScope{TenantID: "tenant-authorized"}
	input := devopsv1.PipelineRunInput{
		SourceEventID:           "source-event-111111111111111111111111111111111111111111111111",
		SourceEventDigest:       "sha256:" + strings.Repeat("1", 64),
		PipelineRevisionID:      "pipeline-revision-222222222222222222222222222222222222222222222222",
		PipelineRevisionDigest:  "sha256:" + strings.Repeat("2", 64),
		RepositoryBindingID:     "binding-one",
		RepositoryBindingDigest: "sha256:" + strings.Repeat("3", 64),
		Change: devopsv1.ChangeIdentity{
			Number: 1, Action: devopsv1.ChangeOpened,
			HeadCommit: strings.Repeat("4", 40), TrustedBaseCommit: strings.Repeat("5", 40),
		},
	}
	digest := devopsv1.PipelineRunInputDigest(input)
	id, err := devopsv1.PipelineRunID(scope, input.SourceEventID, input.PipelineRevisionID, digest)
	if err != nil {
		t.Fatal(err)
	}
	run := devopsv1.PipelineRun{
		APIVersion: devopsv1.APIVersion, Kind: "PipelineRun", ID: id, Scope: scope,
		ProjectID: "project-one", PipelineID: "pipeline-one", Input: input, InputDigest: digest,
		Status: devopsv1.PipelineRunStatus{
			State: devopsv1.PipelineRunQueued, Stage: devopsv1.PipelineRunStageReceive,
			Reason: devopsv1.PipelineRunReasonEventAdmitted, ResourceVersion: 1, ObservedAt: now,
		},
		CreatedAt: now, UpdatedAt: now,
	}
	if err := devopsv1.ValidatePipelineRun(run); err != nil {
		t.Fatal(err)
	}
	readAt := now.Add(time.Second)
	return &fakeRunControl{
		run: run,
		logPage: devopsv1.PipelineRunLogPage{
			APIVersion: devopsv1.APIVersion, Kind: "PipelineRunLogPage",
			RunID: run.ID, AfterSequence: 0, NextSequence: 1,
			Chunks: []devopsv1.PipelineRunLogChunk{{
				Sequence: 1,
				Step:     devopsv1.VerificationStep{Ordinal: 1, Kind: devopsv1.VerificationStepGoTest},
				Content:  "[stdout] test ok\n", ExpiresAt: readAt.Add(14 * 24 * time.Hour),
			}},
			ReadAt: readAt,
		},
	}
}

func (control *fakeRunControl) Get(
	_ context.Context,
	query runcontrol.GetQuery,
) (devopsv1.PipelineRun, error) {
	control.getCalls++
	control.get = query
	return control.run, control.err
}

func (control *fakeRunControl) Logs(
	_ context.Context,
	query runcontrol.LogQuery,
) (devopsv1.PipelineRunLogPage, error) {
	control.logCalls++
	control.logs = query
	if control.err != nil {
		return devopsv1.PipelineRunLogPage{}, control.err
	}
	page := control.logPage
	page.AfterSequence = query.AfterSequence
	if query.AfterSequence != 0 {
		page.NextSequence = query.AfterSequence
		page.Chunks = []devopsv1.PipelineRunLogChunk{}
	}
	return page, nil
}

func (control *fakeRunControl) ObserveLogs(ctx context.Context, q runcontrol.LogQuery, reader port.Authorization) (runcontrol.LogSnapshot, error) {
	if reader.Action != iamv1.ActionDevOpsRunRead || q.Authorization.Action != iamv1.ActionDevOpsLogRead ||
		reader.Resource != q.Authorization.Resource || reader.Resource.ID != string(q.RunID) {
		return runcontrol.LogSnapshot{}, errors.New("unexpected stream authority")
	}
	page, err := control.Logs(ctx, q)
	return runcontrol.LogSnapshot{Page: page, Status: control.run.Status, NodeClosed: control.nodeClosed}, err
}

func (control *fakeRunControl) Cancel(
	_ context.Context,
	command runcontrol.CancelCommand,
) (runcontrol.Result, error) {
	control.cancelCalls++
	control.cancel = command
	if control.err != nil {
		return runcontrol.Result{}, control.err
	}
	cancelled, err := domain.RequestPipelineRunCancellation(
		control.run, command.ExpectedResourceVersion, false,
		control.run.UpdatedAt.Add(time.Microsecond),
	)
	return runcontrol.Result{Value: cancelled}, err
}

func (control *fakeRunControl) Replay(
	_ context.Context,
	command runcontrol.ReplayCommand,
) (runcontrol.Result, error) {
	control.replayCalls++
	control.replay = command
	if control.err != nil {
		return runcontrol.Result{}, control.err
	}
	replayed, err := domain.ReplayPipelineRun(
		control.run, "operation-"+devopsv1.ResourceID(strings.Repeat("9", 64)),
		command.Authorization.Subject, control.run.UpdatedAt.Add(time.Microsecond),
	)
	return runcontrol.Result{Value: replayed}, err
}

func jsonRequest(t *testing.T, method, path string, value any) *http.Request {
	t.Helper()
	body, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(method, path, bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	return request
}

func assertProblem(t *testing.T, response *httptest.ResponseRecorder, status int, code devopsv1.ErrorCode) {
	t.Helper()
	if response.Code != status || response.Header().Get("Content-Type") != "application/problem+json" {
		t.Fatalf("problem status=%d headers=%#v body=%s", response.Code, response.Header(), response.Body.String())
	}
	var problem devopsv1.Problem
	if err := json.Unmarshal(response.Body.Bytes(), &problem); err != nil ||
		devopsv1.ValidateProblem(problem) != nil || problem.Code != code || problem.Status != status {
		t.Fatalf("problem=%#v err=%v", problem, err)
	}
}

type fakeAuthorizer struct {
	denyAt         int
	request        port.AuthorizationRequest
	calls          int
	err            error
	driftRequestID bool
}

func (authorizer *fakeAuthorizer) Authorize(_ context.Context, request port.AuthorizationRequest) (port.Authorization, error) {
	authorizer.calls++
	if authorizer.denyAt == authorizer.calls {
		return port.Authorization{}, port.ErrPermissionDenied
	}
	authorizer.request = request
	if authorizer.err != nil {
		return port.Authorization{}, authorizer.err
	}
	requestID := request.RequestID
	if authorizer.driftRequestID {
		requestID = "request-other"
	}
	return port.Authorization{
		TenantID: "tenant-authorized", Subject: devopsv1.SubjectRef{Kind: devopsv1.SubjectUser, ID: "user-authorized"},
		DecisionID: "decision-authorized", Action: request.Action, Resource: request.Resource,
		RequestID: requestID, CorrelationID: request.CorrelationID, TraceParent: request.TraceParent,
	}, nil
}

type fakeWorkflow struct {
	project    devopsv1.DevOpsProject
	connection devopsv1.SourceConnection
	binding    devopsv1.RepositoryBinding
	pipeline   devopsv1.Pipeline
	revision   devopsv1.PipelineRevision
	activation devopsv1.PipelineActivation
	err        error

	createProject          pipelineconfiguration.CreateProjectCommand
	createProjectCalls     int
	updateConnection       pipelineconfiguration.UpdateSourceConnectionCommand
	updateConnectionCalls  int
	recheckConnection      pipelineconfiguration.RecheckSourceConnectionCommand
	recheckConnectionCalls int
	recheckBinding         pipelineconfiguration.RecheckRepositoryBindingCommand
	recheckBindingCalls    int
	getProjectCalls        int
	getRevision            pipelineconfiguration.GetPipelineRevisionQuery
}

func newFakeWorkflow(t *testing.T) *fakeWorkflow {
	t.Helper()
	now := time.Date(2026, 9, 8, 4, 0, 0, 0, time.UTC)
	scope := devopsv1.ResourceScope{TenantID: "tenant-authorized"}
	project, err := domain.NewDevOpsProject(devopsv1.CreateDevOpsProjectRequest{ID: "project-one", Name: "project-one"}, scope, now)
	if err != nil {
		t.Fatal(err)
	}
	connection, err := domain.NewSourceConnection(devopsv1.CreateSourceConnectionRequest{
		ID: "connection-one", Name: "connection-one",
		Spec: devopsv1.SourceConnectionSpec{
			AdapterID: "source-adapter-one", EndpointOrigin: "https://git.example.com",
			WebhookSecretRef: "secret-webhook", FetchCredentialRef: "secret-fetch", ReportCredentialRef: "secret-report",
		},
	}, scope, now)
	if err != nil {
		t.Fatal(err)
	}
	binding, err := domain.NewRepositoryBinding(devopsv1.CreateRepositoryBindingRequest{
		ID: "binding-one", Name: "binding-one", ProjectID: project.Metadata.ID,
		Spec: devopsv1.RepositoryBindingSpec{
			SourceConnectionID: connection.Metadata.ID, ExternalRepositoryID: "repository-one",
			RepositoryPath: "matrix/service", TrustedDefaultBranch: "main",
		},
	}, project, connection, now)
	if err != nil {
		t.Fatal(err)
	}
	pipeline, err := domain.NewPipeline(devopsv1.CreatePipelineRequest{
		ID: "pipeline-one", Name: "pipeline-one", ProjectID: project.Metadata.ID,
		Draft: devopsv1.PipelineDraftSpec{
			RepositoryBindingID: binding.Metadata.ID, TriggerPolicy: devopsv1.TriggerChange,
			VerificationProfile: devopsv1.VerificationGo126OfflineV1,
			DependencyEgress:    devopsv1.DependencyEgressNone, ReporterPolicy: devopsv1.ReporterChangeCheckV1,
		},
	}, project, binding, now)
	if err != nil {
		t.Fatal(err)
	}
	activation, err := domain.ActivatePipeline(
		pipeline, pipeline.Metadata.ResourceVersion,
		devopsv1.SubjectRef{Kind: devopsv1.SubjectUser, ID: "user-authorized"}, binding, now.Add(time.Microsecond),
	)
	if err != nil {
		t.Fatal(err)
	}
	return &fakeWorkflow{
		project: project, connection: connection, binding: binding,
		pipeline: activation.Pipeline, revision: activation.Revision, activation: activation,
	}
}

func (workflow *fakeWorkflow) GetProject(_ context.Context, query pipelineconfiguration.GetProjectQuery) (devopsv1.DevOpsProject, error) {
	workflow.getProjectCalls++
	return workflow.project, workflow.err
}
func (workflow *fakeWorkflow) GitLabWeb(context.Context, pipelineconfiguration.DiscoverRepositoriesQuery, devopsv1.ResourceID, string) *devopsv1.GitLabWeb {
	return nil
}

func (workflow *fakeWorkflow) GetSourceConnection(context.Context, pipelineconfiguration.GetSourceConnectionQuery) (devopsv1.SourceConnection, error) {
	return workflow.connection, workflow.err
}
func (workflow *fakeWorkflow) GitLabAccount(_ context.Context, q pipelineconfiguration.DiscoverRepositoriesQuery, request devopsv1.GitLabAccountRequest) (devopsv1.GitLabAccountView, error) {
	_, err := q.Authorize(iamv1.ActionDevOpsSourceConnectionDiscover, iamv1.ResourceSourceConnection, q.SourceID)
	return devopsv1.GitLabAccountView{ProjectID: q.ProjectID, SourceConnectionID: q.SourceID, Scope: devopsv1.ResourceScope{TenantID: q.ProjectRead.TenantID}, Account: devopsv1.GitLabAccount{Status: "UNLINKED"}}, err
}
func (workflow *fakeWorkflow) DiscoverRepositories(_ context.Context, q pipelineconfiguration.DiscoverRepositoriesQuery) (devopsv1.RepositoryCandidates, error) {
	_, err := q.Authorize(iamv1.ActionDevOpsSourceConnectionDiscover, iamv1.ResourceSourceConnection, q.SourceID)
	if err != nil {
		return devopsv1.RepositoryCandidates{}, err
	}
	return devopsv1.RepositoryCandidates{Scope: workflow.binding.Metadata.Scope, ProjectID: q.ProjectID, SourceConnectionID: q.SourceID, SourceConnectionVersion: 1, ObservedAt: workflow.binding.Metadata.CreatedAt, Page: q.Page, Items: []devopsv1.RepositoryBindingSpec{workflow.binding.Spec}}, workflow.err
}

func (workflow *fakeWorkflow) ListRepositoryConnections(_ context.Context, q pipelineconfiguration.RepositoryDirectoryQuery) (devopsv1.RepositoryConnectionPage, error) {
	return devopsv1.RepositoryConnectionPage{Scope: workflow.binding.Metadata.Scope, ProjectID: q.ProjectID, Items: []devopsv1.RepositoryConnection{}}, workflow.err
}
func (workflow *fakeWorkflow) ListRepositorySources(_ context.Context, q pipelineconfiguration.RepositoryDirectoryQuery) (devopsv1.RepositorySourcePage, error) {
	c := workflow.connection.Metadata
	out := devopsv1.RepositorySourcePage{Scope: c.Scope, ProjectID: q.ProjectID, Items: []devopsv1.RepositorySource{}}
	if q.ProjectRead.Action != iamv1.ActionDevOpsProjectRead || q.Directory.Action != iamv1.ActionDevOpsRepositoryBindingList || q.Directory.Resource.ID != string(q.ProjectID) || q.ProjectRead.Resource.ID != string(q.ProjectID) {
		return out, port.ErrAuthorizationUnavailable
	}
	for _, action := range []iamv1.Action{iamv1.ActionDevOpsSourceConnectionDiscover, iamv1.ActionDevOpsSourceConnectionRead} {
		if _, err := q.Authorize(action, iamv1.ResourceSourceConnection, c.ID); err != nil {
			return out, err
		}
	}
	if q.After == "" {
		out.Items = append(out.Items, devopsv1.RepositorySource{ID: c.ID, Name: c.Name, Provider: devopsv1.RepositoryProviderGit})
	}
	return out, workflow.err
}
func (workflow *fakeWorkflow) ListRepositoryBindings(_ context.Context, q pipelineconfiguration.RepositoryDirectoryQuery) (devopsv1.RepositoryBindingPage, error) {
	b := workflow.binding
	page := devopsv1.RepositoryBindingPage{SourceConnectionID: q.SourceID, ProjectID: q.ProjectID, Scope: b.Metadata.Scope, Items: []devopsv1.RepositoryBinding{}}
	if q.Directory.Action != iamv1.ActionDevOpsRepositoryBindingList || q.ProjectRead.Action != iamv1.ActionDevOpsProjectRead ||
		q.ProjectID != b.ProjectID || q.Directory.Resource.ID != string(q.ProjectID) || q.ProjectRead.Resource.ID != string(q.ProjectID) {
		return page, port.ErrAuthorizationUnavailable
	}
	if _, err := q.Authorize(iamv1.ActionDevOpsRepositoryBindingRead, iamv1.ResourceRepositoryBinding, b.Metadata.ID); err != nil {
		return page, err
	}
	if q.After == "" && (q.SourceID == "" || q.SourceID == b.Spec.SourceConnectionID) {
		page.Items = append(page.Items, b)
	}
	return page, workflow.err
}
func (workflow *fakeWorkflow) GetRepositoryBinding(context.Context, pipelineconfiguration.GetRepositoryBindingQuery) (devopsv1.RepositoryBinding, error) {
	return workflow.binding, workflow.err
}
func (workflow *fakeWorkflow) GetPipeline(context.Context, pipelineconfiguration.GetPipelineQuery) (devopsv1.Pipeline, error) {
	return workflow.pipeline, workflow.err
}
func (workflow *fakeWorkflow) GetPipelineRevision(_ context.Context, query pipelineconfiguration.GetPipelineRevisionQuery) (devopsv1.PipelineRevision, error) {
	workflow.getRevision = query
	return workflow.revision, workflow.err
}
func (workflow *fakeWorkflow) CreateProject(_ context.Context, command pipelineconfiguration.CreateProjectCommand) (pipelineconfiguration.Result[devopsv1.DevOpsProject], error) {
	workflow.createProjectCalls++
	workflow.createProject = command
	return pipelineconfiguration.Result[devopsv1.DevOpsProject]{Value: workflow.project}, workflow.err
}
func (workflow *fakeWorkflow) CreateSourceConnection(context.Context, pipelineconfiguration.CreateSourceConnectionCommand) (pipelineconfiguration.Result[devopsv1.SourceConnection], error) {
	return pipelineconfiguration.Result[devopsv1.SourceConnection]{Value: workflow.connection}, workflow.err
}
func (workflow *fakeWorkflow) UpdateSourceConnection(_ context.Context, command pipelineconfiguration.UpdateSourceConnectionCommand) (pipelineconfiguration.Result[devopsv1.SourceConnection], error) {
	workflow.updateConnectionCalls++
	workflow.updateConnection = command
	return pipelineconfiguration.Result[devopsv1.SourceConnection]{Value: workflow.connection}, workflow.err
}
func (workflow *fakeWorkflow) RecheckSourceConnection(_ context.Context, command pipelineconfiguration.RecheckSourceConnectionCommand) (pipelineconfiguration.Result[devopsv1.SourceConnection], error) {
	workflow.recheckConnectionCalls++
	workflow.recheckConnection = command
	return pipelineconfiguration.Result[devopsv1.SourceConnection]{Value: workflow.connection}, workflow.err
}
func (workflow *fakeWorkflow) CreateRepositoryBinding(context.Context, pipelineconfiguration.CreateRepositoryBindingCommand) (pipelineconfiguration.Result[devopsv1.RepositoryBinding], error) {
	return pipelineconfiguration.Result[devopsv1.RepositoryBinding]{Value: workflow.binding}, workflow.err
}
func (workflow *fakeWorkflow) UpdateRepositoryBinding(context.Context, pipelineconfiguration.UpdateRepositoryBindingCommand) (pipelineconfiguration.Result[devopsv1.RepositoryBinding], error) {
	return pipelineconfiguration.Result[devopsv1.RepositoryBinding]{Value: workflow.binding}, workflow.err
}
func (workflow *fakeWorkflow) RecheckRepositoryBinding(_ context.Context, command pipelineconfiguration.RecheckRepositoryBindingCommand) (pipelineconfiguration.Result[devopsv1.RepositoryBinding], error) {
	workflow.recheckBindingCalls++
	workflow.recheckBinding = command
	return pipelineconfiguration.Result[devopsv1.RepositoryBinding]{Value: workflow.binding}, workflow.err
}
func (workflow *fakeWorkflow) CreatePipeline(context.Context, pipelineconfiguration.CreatePipelineCommand) (pipelineconfiguration.Result[devopsv1.Pipeline], error) {
	return pipelineconfiguration.Result[devopsv1.Pipeline]{Value: workflow.pipeline}, workflow.err
}
func (workflow *fakeWorkflow) UpdatePipelineDraft(context.Context, pipelineconfiguration.UpdatePipelineDraftCommand) (pipelineconfiguration.Result[devopsv1.Pipeline], error) {
	return pipelineconfiguration.Result[devopsv1.Pipeline]{Value: workflow.pipeline}, workflow.err
}
func (workflow *fakeWorkflow) ActivatePipeline(context.Context, pipelineconfiguration.ActivatePipelineCommand) (pipelineconfiguration.Result[devopsv1.PipelineActivation], error) {
	return pipelineconfiguration.Result[devopsv1.PipelineActivation]{Value: workflow.activation}, workflow.err
}

type workspaceRows struct{ mainline.Transaction }

func (r workspaceRows) WithinMainline(_ context.Context, _ port.Authorization, fn func(mainline.Transaction, time.Time) error) error {
	return fn(r, time.Time{})
}
func (workspaceRows) Resources(_ context.Context, after devopsv1.ResourceID, _ int) ([]devopsv1.WorkspaceResource, error) {
	if after != "" {
		return nil, nil
	}
	return []devopsv1.WorkspaceResource{{ID: "collection", Name: "Visible"}, {ID: "hidden", Name: "Hidden"}}, nil
}

type workspaceIAM struct {
	fakeAuthorizer
	mismatch bool
}

func (a *workspaceIAM) Authorize(ctx context.Context, r port.AuthorizationRequest) (port.Authorization, error) {
	d, err := a.fakeAuthorizer.Authorize(ctx, r)
	d.List = r.List
	if !r.List && r.Resource.ID == "hidden" {
		return port.Authorization{}, port.ErrPermissionDenied
	}
	if a.mismatch && !r.List {
		d.Subject.ID = "other-user"
	}
	return d, err
}
func (workspaceRows) ChangeRows(_ context.Context, q mainline.ChangeFilter, anchor devopsv1.ResourceID, _ mainline.ProjectChange, _ int) ([]mainline.ProjectChange, error) {
	if anchor != "" {
		return nil, nil
	}
	now := time.Unix(1000, 0).UTC()
	rows := []mainline.ProjectChange{}
	for index, pipeline := range []devopsv1.ResourceID{"visible", "hidden", "visible"} {
		if q.Pipeline != "" && q.Pipeline != pipeline {
			continue
		}
		rows = append(rows, mainline.ProjectChange{PipelineID: pipeline, BindingID: "source", InputDigest: domain.ContentDigest([]byte{byte(index)}),
			RunID: devopsv1.ResourceID("pipeline-run-" + strings.Repeat(string(rune('a'+index)), 48)), Number: 42, Head: strings.Repeat("1", 40), Revision: domain.ContentDigest([]byte("pipeline")),
			StartedAt: now.Add(-time.Duration(index) * time.Second), UpdatedAt: now, CheckState: devopsv1.PipelineRunSucceeded})
	}
	return rows, nil
}

func (workspaceRows) CheckWindows(context.Context, devopsv1.ResourceID, devopsv1.ResourceID) (devopsv1.PipelineRun, devopsv1.PipelineRevision, []domain.CheckTaskWindow, error) {
	return devopsv1.PipelineRun{}, devopsv1.PipelineRevision{}, nil, domain.ErrPublicationDenied
}

func (workspaceRows) FlowEvidence(context.Context, []devopsv1.ResourceID, []devopsv1.ResourceID) ([]mainline.RunEvidence, error) {
	return nil, nil
}

type checkDirectory struct {
	mainline.Transaction
	keys       []mainline.CheckKey
	inSnapshot bool
	changed    bool
	reads      int
}

func (d *checkDirectory) WithinMainline(_ context.Context, _ port.Authorization, fn func(mainline.Transaction, time.Time) error) error {
	d.inSnapshot = true
	defer func() { d.inSnapshot = false }()
	return fn(d, time.Now().UTC())
}
func (d *checkDirectory) CheckIndex(_ context.Context, _ mainline.CheckSelection, after mainline.CheckKey, n int) ([]mainline.CheckKey, error) {
	d.reads++
	if d.changed && d.reads > 1 {
		return nil, nil
	}
	var result []mainline.CheckKey
	for _, k := range d.keys {
		if after.RunID != "" && k.RunID >= after.RunID {
			continue
		}
		result = append(result, k)
		if len(result) == n {
			break
		}
	}
	return result, nil
}

type checkReader struct {
	workspaceIAM
	d        *checkDirectory
	runError error
}

func (a *checkReader) Authorize(ctx context.Context, r port.AuthorizationRequest) (port.Authorization, error) {
	if a.d.inSnapshot {
		return port.Authorization{}, port.ErrAuthorizationUnavailable
	}
	if r.Action == iamv1.ActionDevOpsRunRead && a.runError != nil {
		return port.Authorization{}, a.runError
	}
	return a.workspaceIAM.Authorize(ctx, r)
}

func (d *checkDirectory) PublicationIndex(_ context.Context, anchor string, after mainline.PublicationKey, n int) ([]mainline.PublicationKey, error) {
	var keys []mainline.PublicationKey
	for _, k := range d.keys {
		id := "artifact-" + strings.Repeat("1", 16) + strings.TrimPrefix(string(k.RunID), "pipeline-run-")
		if anchor != "" && anchor != id || after.ArtifactID != "" && id >= after.ArtifactID {
			continue
		}
		keys = append(keys, mainline.PublicationKey{ArtifactID: id, RunID: k.RunID, PipelineID: k.PipelineID, ConfirmedAt: k.StartedAt})
		if len(keys) == n {
			break
		}
	}
	return keys, nil
}

type personalDirectory struct {
	workspaceRows
	replays []mainline.ProjectChange
	project devopsv1.ResourceID
}

func (p *personalDirectory) WithinMainline(_ context.Context, a port.Authorization, fn func(mainline.Transaction, time.Time) error) error {
	p.project = devopsv1.ResourceID(a.Resource.ID)
	return fn(p, time.Now().UTC())
}
func (p *personalDirectory) WorkCandidates(_ context.Context, after devopsv1.ResourceID, n int) ([]mainline.WorkCandidate, error) {
	var rows []mainline.WorkCandidate
	for _, id := range []devopsv1.ResourceID{"a", "b", "c", "d", "e", "f", "g", "hidden", "i", "j"} {
		if id > after && len(rows) < n {
			rows = append(rows, mainline.WorkCandidate{Project: id, Replays: true})
		}
	}
	return rows, nil
}
func (p *personalDirectory) ChangeRows(ctx context.Context, q mainline.ChangeFilter, anchor devopsv1.ResourceID, after mainline.ProjectChange, n int) ([]mainline.ProjectChange, error) {
	if p.project == "hidden" || !q.OwnReplays {
		return nil, domain.ErrPublicationDenied
	}
	if p.replays != nil {
		for i, row := range p.replays {
			if after.RunID == "" || row.StartedAt.Before(after.StartedAt) {
				return p.replays[i:min(i+n, len(p.replays))], nil
			}
		}
		return nil, nil
	}
	rows, err := p.workspaceRows.ChangeRows(ctx, q, anchor, after, n)
	for i := range rows {
		rows[i].ReplayOf = devopsv1.ResourceID("pipeline-run-" + strings.Repeat("9", 48))
		rows[i].RunID = devopsv1.ResourceID("pipeline-run-" + fmt.Sprintf("%048x", int(p.project[0])*10+i))
	}
	return rows, err
}

type personalReader struct {
	workspaceIAM
	denyList bool
	revoked  bool
	first    string
	runErr   error
}

func (a *personalReader) Authorize(ctx context.Context, r port.AuthorizationRequest) (port.Authorization, error) {
	if a.denyList && r.List && r.Action == iamv1.ActionDevOpsPipelineRead {
		return port.Authorization{}, port.ErrPermissionDenied
	}
	if r.Action == iamv1.ActionDevOpsRunRead {
		if a.runErr != nil {
			return port.Authorization{}, a.runErr
		}
		if a.revoked && a.first == r.Resource.ID {
			return port.Authorization{}, port.ErrPermissionDenied
		}
		if a.first == "" {
			a.first = r.Resource.ID
		}
	}
	return a.workspaceIAM.Authorize(ctx, r)
}
func TestPersonalReplaysOnlyLinkToTheNewestVisibleAttemptOfTheSameInput(t *testing.T) {
	id := func(i int) devopsv1.ResourceID { return devopsv1.ResourceID(fmt.Sprintf("pipeline-run-%048x", i)) }
	now := time.Unix(1000, 0).UTC()
	source := mainline.ProjectChange{PipelineID: "shipping", BindingID: "repo", Number: 3800, ReplayOf: id(60),
		Head: strings.Repeat("1", 40), Revision: domain.ContentDigest([]byte("revision")), InputDigest: domain.ContentDigest([]byte("input")),
		UpdatedAt: now, CheckState: devopsv1.PipelineRunFailed}
	store := &personalDirectory{}
	// A late completion must not replace a newer request. Skipped rows require a second read.
	for i := 1; i <= 26; i++ {
		r := source
		r.StartedAt, r.RunID = now.Add(-time.Duration(i)*time.Second), id(i)
		switch i {
		case 1:
			r.CheckState, r.UpdatedAt = devopsv1.PipelineRunSucceeded, r.StartedAt
		case 2:
			r.ReplayOf = id(61)
		case 3:
			r.PipelineID = "tax"
		case 4:
			r.BindingID = "other"
		case 5:
			r.Number++
		case 6:
			r.Head = strings.Repeat("2", 40)
		case 7:
			r.Revision = domain.ContentDigest([]byte("changed"))
		case 8:
			r.InputDigest = domain.ContentDigest([]byte("changed"))
		case 9, 25, 26:
		default:
			r.PipelineID = "hidden"
		}
		store.replays = append(store.replays, r)
	}
	a := &personalReader{}
	h, err := NewHandler(a, newFakeWorkflow(t), Config{
		Readiness:     func(context.Context) (devopsv1.Readiness, error) { return devopsv1.Readiness{}, nil },
		SourceIngress: &fakeSourceIngress{}, RunControl: newFakeRunControl(t), Mainline: &mainline.Ledger{Store: store},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, denied := range []bool{false, true} {
		a.revoked, a.first = denied, string(id(1))
		req := httptest.NewRequest("GET", "/v1/my-work?after=i", nil)
		req.Header.Set("Authorization", "Bearer browser")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		var page mainline.PersonalWorkPage
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &page) != nil || len(page.Items) != 1 ||
			strings.Contains(w.Body.String(), string(source.ReplayOf)) || denied && strings.Contains(w.Body.String(), string(id(1))) {
			t.Fatalf("unexpected personal index: %d %s", w.Code, w.Body)
		}
		want := []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 25, 26}
		latest := 1
		if denied {
			want = want[1:]
			latest = 9
		}
		rows := page.Items[0].Replays
		if len(rows) != len(want) {
			t.Fatal("wrong visible count", rows)
		}
		for i, n := range want {
			var link devopsv1.ResourceID
			if n >= 9 && n != latest {
				link = id(latest)
			}
			r := rows[i]
			if r.Run != id(n) || r.LatestRun != link || !r.StartedAt.Equal(store.replays[n-1].StartedAt) || r.State != store.replays[n-1].CheckState {
				t.Fatalf("denied=%v attempt=%d got %+v", denied, n, r)
			}
		}
	}
}

func TestPersonalWorkIsScopedBeforePaginationAndRecheckedBeforeReturn(t *testing.T) {
	a := &personalReader{}
	h, err := NewHandler(a, newFakeWorkflow(t), Config{
		Readiness:     func(context.Context) (devopsv1.Readiness, error) { return devopsv1.Readiness{}, nil },
		SourceIngress: &fakeSourceIngress{}, RunControl: newFakeRunControl(t), Mainline: &mainline.Ledger{Store: &personalDirectory{}},
	})
	if err != nil {
		t.Fatal(err)
	}
	get := func(q string, status int, count int, next devopsv1.ResourceID) {
		t.Helper()
		req := httptest.NewRequest("GET", "/v1/my-work"+q, nil)
		req.Header.Set("Authorization", "Bearer browser")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		var page mainline.PersonalWorkPage
		if w.Code != status || w.Header().Get("Cache-Control") != "no-store" || strings.Contains(w.Body.String(), "hidden") ||
			count == 0 && strings.Contains(w.Body.String(), "pipeline-run-") ||
			status == 200 && (json.Unmarshal(w.Body.Bytes(), &page) != nil || page.SubjectID != "user-authorized" || page.Scope.TenantID != "tenant-authorized" || page.ObservedAt.IsZero() || page.Items == nil || len(page.Items) != count || page.NextAfter != next) {
			t.Fatalf("personal work %s: %d %s", q, w.Code, w.Body)
		}
		for _, item := range page.Items {
			if len(item.Replays) != 2 || item.Replays[0].Pipeline != "visible" || item.Review != nil || item.Release != nil {
				t.Fatal("unexpected row", item)
			}
		}
	}
	for _, q := range []string{"?", "?after=", "?subjectId=another", "?tenantId=other", "?after=a&after=b", "?after=a&", "?after=../x"} {
		get(q, 400, 0, "")
	}
	get("", 200, 8, "i")
	get("?after=i", 200, 1, "")
	get("?after=j", 200, 0, "")
	a.denyList = true
	get("", 200, 0, "")
	a.denyList = false
	a.mismatch = true
	get("", 503, 0, "")
	a.mismatch = false
	a.runErr = port.ErrUnauthenticated
	get("", 401, 0, "")
	a.runErr = port.ErrAuthorizationUnavailable
	get("", 503, 0, "")
	a.runErr = port.ErrPermissionDenied
	get("", 200, 0, "")
	a.runErr = nil
	a.revoked = true
	a.first = ""
	get("", 403, 0, "")
}

func TestGoModuleUsageOnlyDisclosesReadablePublications(t *testing.T) {
	d := &checkDirectory{}
	a := &checkReader{d: d}
	h, err := NewHandler(a, newFakeWorkflow(t), Config{
		Readiness:     func(context.Context) (devopsv1.Readiness, error) { return devopsv1.Readiness{}, nil },
		SourceIngress: &fakeSourceIngress{}, RunControl: newFakeRunControl(t), Mainline: &mainline.Ledger{Store: d},
	})
	if err != nil {
		t.Fatal(err)
	}
	get := func(q string, status int) {
		t.Helper()
		req := httptest.NewRequest("GET", "/v1/projects/shop/go-module-usage"+q, nil)
		req.Header.Set("Authorization", "Bearer browser")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		var page mainline.ModuleUsagePage
		if w.Code != status || w.Header().Get("Cache-Control") != "no-store" || strings.Contains(w.Body.String(), "artifact-") || strings.Contains(w.Body.String(), "pipeline-run-") || status == 200 && (json.Unmarshal(w.Body.Bytes(), &page) != nil || page.Items == nil || len(page.Items) != 0 || page.ProjectID != "shop" || page.NextAfter != "" || page.ObservedAt.IsZero()) {
			t.Fatalf("module usage %d: %s", w.Code, w.Body)
		}
	}
	anchor := "?after=artifact-" + strings.Repeat("1", 64)
	for _, q := range []string{"?after=", "?tenantId=x", anchor + "&after=x", anchor + "&", "?after=ARTIFACT-bad"} {
		get(q, 400)
	}
	get("", 200)
	get(anchor, 409)
	key := mainline.CheckKey{PipelineID: "hidden", RunID: devopsv1.ResourceID("pipeline-run-" + strings.Repeat("1", 48)), StartedAt: time.Now()}
	d.keys = []mainline.CheckKey{key}
	get("", 200)
	get(anchor, 409)
	d.keys[0].PipelineID = "visible"
	a.runError = port.ErrPermissionDenied
	get("", 200)
	get(anchor, 409)
	a.runError = port.ErrAuthorizationUnavailable
	get("", 503)
	a.runError = port.ErrUnauthenticated
	get("", 401)
}

func TestCheckHistoryWindowAndFinalPermissions(t *testing.T) {
	d := &checkDirectory{}
	a := &personalReader{}
	h, err := NewHandler(a, newFakeWorkflow(t), Config{
		Readiness:     func(context.Context) (devopsv1.Readiness, error) { return devopsv1.Readiness{}, nil },
		SourceIngress: &fakeSourceIngress{}, RunControl: newFakeRunControl(t), Mainline: &mainline.Ledger{Store: d},
	})
	if err != nil {
		t.Fatal(err)
	}
	const dates = "?from=2026-01-01T00:00:00Z&until=2026-02-01T00:00:00Z"
	const query = dates + "&projectId=shop&projectId=cart"
	t.Run("risk follow-up rejects caller authority and ambiguous evidence", func(t *testing.T) {
		register := "/v1/projects/shop/risk-register" + dates
		inbox := "/v1/projects/shop/risk-inbox" + dates
		target := "/v1/projects/shop/risk-follow-ups" + dates + "&kind=STALLED&runId=pipeline-run-" + strings.Repeat("c", 48) + "&stepVersion=1&evidenceDigest=sha256:" + strings.Repeat("d", 64)
		for _, test := range []struct{ url, body string }{
			{"/v1/risk-subscriptions?viewerId=admin", ""},
			{"/v1/risk-subscriptions", `{"expectedRevision":0,"subscribe":"shop","viewerId":"admin"}`},
			{"/v1/risk-subscriptions", `{"expectedRevision":1,"subscribe":"shop","unsubscribe":1}`},
			{"/v1/risk-subscriptions", `{"expectedRevision":0,"unsubscribe":1}`},
			{"/v1/risk-subscriptions", `{"subscribe":"shop"}`},
			{register + "&viewerId=admin", ""}, {register + "&pipelineId=hidden", ""}, {register + dates, ""},
			{inbox + "&viewerId=admin", ""}, {inbox + "&pipelineId=hidden", ""}, {inbox + dates, ""},
			{inbox, `{"reminderId":"sha256:` + strings.Repeat("a", 64) + `"}`}, {inbox, `{"viewerId":"admin","reminderId":"forged"}`},
			{target + "&kind=STALLED", ""}, {target + "&actor=admin", ""}, {strings.Replace(target, "stepVersion=1", "stepVersion=0", 1), ""},
			{target, `{"expectedVersion":0,"action":"CLAIM","reason":"Investigate","actor":"admin"}`},
			{target, `{"action":"DISMISS","reason":"Suppress","expectedVersion":0}`},
			{target, `{"action":"CLAIM","reason":"Inspect"}`},
		} {
			method := "GET"
			if test.body != "" {
				method = "POST"
			}
			req := httptest.NewRequest(method, test.url, strings.NewReader(test.body))
			req.Header.Set("Authorization", "Bearer browser")
			if method == "POST" {
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Idempotency-Key", "console-risk-request-00001")
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			if w.Code != 400 || d.reads != 0 {
				t.Fatal("accepted ambiguous selection or command", w.Code, d.reads, w.Body.String())
			}
		}
	})
	get := func(q string, status int) mainline.CheckHistory {
		t.Helper()
		d.reads = 0
		a.first = ""
		req := httptest.NewRequest("GET", "/v1/check-history"+q, nil)
		req.Header.Set("Authorization", "Bearer browser")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		var r mainline.CheckHistory
		if w.Code != status || w.Header().Get("Cache-Control") != "no-store" || strings.Contains(w.Body.String(), "hidden") ||
			status != 200 && strings.Contains(w.Body.String(), "projectIds") || status == 200 && json.Unmarshal(w.Body.Bytes(), &r) != nil {
			t.Fatalf("history HTTP %d: %s", w.Code, w.Body)
		}
		return r
	}
	for _, q := range []string{dates, query + "&projectId=shop", query + "&projectId=", query + "&", query + "&tenantId=x", query + "&pipelineId=x", query + "&until=x", query + "&projectId=a&projectId=b&projectId=c&projectId=d&projectId=e&projectId=f&projectId=g", strings.Replace(query, "02-01", "02-02", 1)} {
		get(q, 400)
	}
	get(query+"&projectId=hidden", 403)
	a.denyList = true
	get(query, 403)
	a.denyList = false
	empty := get(query, 200)
	if empty.Status != "READY" || len(empty.Projects) != 2 || empty.Projects[0] != "cart" || empty.Progress == nil || empty.Progress.Expected != 0 || empty.Summary == nil || empty.DeliverySummary == nil || empty.DeliverySummary.Tracked != 0 || empty.Risks == nil || empty.Risks.PolicyVersion != 1 || empty.Risks.Items == nil || len(empty.Risks.Items) != 0 || empty.Trend == nil || empty.Trend.Days == nil || len(empty.Trend.Days) != 0 || empty.Trend.Overall.CheckToDeploy.P50 != nil || empty.DeliverySummary.TimeToPublish.P50 != nil || empty.Items == nil || empty.Digest == "" {
		t.Fatal("empty history", empty)
	}
	for i := 66; i > 0; i-- {
		hex := strconv.FormatInt(int64(i), 16)
		d.keys = append(d.keys, mainline.CheckKey{ProjectID: "shop", PipelineID: "visible", RunID: devopsv1.ResourceID("pipeline-run-" + strings.Repeat("0", 48-len(hex)) + hex), StartedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)})
	}
	d.keys[0].PipelineID = "hidden"
	report := get(query, 200)
	if report.Status != "LIMIT" || report.Risks != nil || report.Trend != nil || report.Progress != nil || len(report.Items) != 0 || report.Digest != "" || report.Summary != nil {
		t.Fatal("partial limit response")
	}
	a.revoked = true
	get(query, 403)
	a.revoked = false
	a.runErr = port.ErrAuthorizationUnavailable
	get(query, 503)
	a.runErr = port.ErrUnauthenticated
	get(query, 401)
	a.runErr = port.ErrPermissionDenied
	if masked := get(dates+"&projectId=cart&projectId=shop", 200); masked.Digest != empty.Digest || masked.Progress.Expected != 0 || masked.Risks == nil || len(masked.Risks.Items) != 0 {
		t.Fatal("hidden runs disclosed")
	}
	d.changed = true
	get(query, 409)
}

func TestCheckMetricsHTTPFiltersBeforeTheLimitAndDiscardsStaleReads(t *testing.T) {
	d := &checkDirectory{}
	a := &checkReader{d: d}
	h, err := NewHandler(a, newFakeWorkflow(t), Config{
		Readiness:     func(context.Context) (devopsv1.Readiness, error) { return devopsv1.Readiness{}, nil },
		SourceIngress: &fakeSourceIngress{}, RunControl: newFakeRunControl(t), Mainline: &mainline.Ledger{Store: d},
	})
	if err != nil {
		t.Fatal(err)
	}
	const base = "/v1/projects/shop/check-metrics"
	const q = "?from=2026-01-01T00:00:00Z&until=2026-02-01T00:00:00Z"
	get := func(query string, status int) domain.CheckMetrics {
		t.Helper()
		d.reads = 0
		req := httptest.NewRequest("GET", base+query, nil)
		req.Header.Set("Authorization", "Bearer browser")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		var result domain.CheckMetrics
		if w.Code != status || w.Header().Get("Cache-Control") != "no-store" || strings.Contains(w.Body.String(), "hidden") || strings.Contains(w.Body.String(), "pipeline-run-") ||
			status == 200 && json.Unmarshal(w.Body.Bytes(), &result) != nil {
			t.Fatalf("check metrics %d: %s", w.Code, w.Body)
		}
		return result
	}
	for _, query := range []string{"", q + "&pipelineId=", q + "&from=x", q + "&q=foo", q + "&tenantId=x", q + "&&pipelineId=x", q + "&pipelineId=x/y", strings.Replace(q, "02-01", "02-02", 1), strings.Replace(q, "01-01", "02-01", 1), strings.Replace(q, "Z", ".0Z", 1), strings.Replace(q, "Z", "%2B00:00", 1)} {
		get(query, 400)
	}
	if a.calls != 0 {
		t.Fatal("invalid window reached IAM")
	}
	a.denyAt = 2
	get(q, 403)
	r := get(q+"&pipelineId=visible", 200)
	if r.Status != "READY" || r.Items == nil || len(r.Items) != 0 || r.Summary == nil || r.Window.PipelineID != "visible" || r.ProjectID != "shop" || r.Digest == "" {
		t.Fatal("empty report", r)
	}
	empty := get(q, 200)
	for i := 129; i >= 1; i-- {
		pipe := devopsv1.ResourceID("visible")
		if i > 65 {
			pipe = "hidden"
		}
		hex := strconv.FormatInt(int64(i), 16)
		d.keys = append(d.keys, mainline.CheckKey{PipelineID: pipe, RunID: devopsv1.ResourceID("pipeline-run-" + strings.Repeat("0", 48-len(hex)) + hex), StartedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)})
	}
	r = get(q, 200)
	if r.Status != "LIMIT" || r.Summary != nil || r.Digest != "" || r.Items == nil || len(r.Items) != 0 || d.reads != 3 {
		t.Fatal("limit counted invisible runs or emitted partial data")
	}
	a.runError = port.ErrAuthorizationUnavailable
	get(q, 503)
	a.runError = port.ErrUnauthenticated
	get(q, 401)
	a.runError = port.ErrPermissionDenied
	r = get(q, 200)
	if r.Status != "READY" || len(r.Items) != 0 || r.Summary == nil || r.Summary.Open != 0 || r.Digest != empty.Digest {
		t.Fatal("denied run disclosed")
	}
	d.keys = d.keys[len(d.keys)-1:]
	d.changed = true
	get(q, 409)
}

func TestProjectChangeHTTPBindsFiltersAndRuntimeAuthority(t *testing.T) {
	a := &workspaceIAM{}
	h, err := NewHandler(a, newFakeWorkflow(t), Config{
		Readiness:     func(context.Context) (devopsv1.Readiness, error) { return devopsv1.Readiness{}, nil },
		SourceIngress: &fakeSourceIngress{}, RunControl: newFakeRunControl(t), Mainline: &mainline.Ledger{Store: workspaceRows{}},
	})
	if err != nil {
		t.Fatal(err)
	}
	get := func(query string, status int) []byte {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/v1/projects/shop/changes"+query, nil)
		req.Header.Set("Authorization", "Bearer browser")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != status || w.Header().Get("Cache-Control") != "no-store" || strings.Contains(w.Body.String(), "hidden") || strings.Contains(w.Body.String(), "first-proof") {
			t.Fatalf("status %d: %s", w.Code, w.Body)
		}
		return w.Body.Bytes()
	}
	run := "/pipeline-run-" + strings.Repeat("a", 48)
	digest := domain.ContentDigest([]byte("source"))
	for _, query := range []string{"?changeNumber=0", "?changeNumber=01", "?changeNumber=%2b1", "?changeNumber=1.0", "?changeNumber=9007199254740992", "?changeNumber=1&changeNumber=1", "?changeNumber=1&q=42",
		"?bindingDigest=" + digest + "&changeNumber=1", "?bindingDigest=" + digest + "&repositoryBindingId=source", "?bindingDigest=bad&repositoryBindingId=source&changeNumber=1", run + "?pipelineId=a&changeNumber=42",
		"?tenantId=a", "?q=", "?q=x&q=y", "?q=x&&status=QUEUED", "?repositoryBindingId=bad/path", "?repositoryBindingId=a&repositoryBindingId=b", run + "?pipelineId=a&repositoryBindingId=b", "?status=DEPLOYED", "?q=%00", "?q=%20x", "?pipelineId=", "?after=other", "?q=" + strings.Repeat("s", 97), run, run + "?pipelineId=a&status=FAILED", "/other?pipelineId=a"} {
		get(query, 400)
	}
	if a.calls != 0 {
		t.Fatal("invalid filters reached IAM")
	}
	var page mainline.ChangePage
	if err := json.Unmarshal(get("?q=MR+%2342&status=SUCCEEDED", 200), &page); err != nil || page.ProjectID != "shop" || page.Scope.TenantID != "tenant-authorized" || len(page.Items) != 2 || a.calls != 4 {
		t.Fatalf("unexpected change page or duplicate IAM call: %v (%d) %+v", err, a.calls, page)
	}
	if err := json.Unmarshal(get("?changeNumber=42", 200), &page); err != nil || page.Number != 42 || len(page.Items) != 2 || page.BindingDigest != "" {
		t.Fatalf("exact MR filter: %v %+v", err, page)
	}
	// The fake store always returns MR 42. A mismatched row must fail closed.
	get("?changeNumber=4", 503)
	get("?repositoryBindingId=source&changeNumber=42&bindingDigest="+digest, 403)
	get("?after="+run[1:]+"."+strings.Repeat("0", 64), 409)
	get(run+"?pipelineId=visible", 403)
	if a.request.Action != iamv1.ActionDevOpsRunRead || a.request.Resource.ID != run[1:] || a.request.List {
		t.Fatal("detail did not request exact run authority")
	}
	get(run+"?pipelineId=hidden", 403)
	if a.request.Action != iamv1.ActionDevOpsPipelineRead {
		t.Fatal("continued past pipeline refusal")
	}
	for _, suffix := range []string{"/supply-chain", "/sbom", "/timing", "/original"} {
		get(run+suffix, 400)
		get(run+suffix+"?pipelineId=visible&tenantId=foreign", 400)
		get(run+suffix+"?pipelineId=hidden", 403)
		if a.request.Action != iamv1.ActionDevOpsPipelineRead {
			t.Fatal("change lookup continued past pipeline refusal", suffix)
		}
		get(run+suffix+"?pipelineId=visible", 403)
		if a.request.Action != iamv1.ActionDevOpsRunRead || a.request.Resource.ID != run[1:] || a.request.List {
			t.Fatal("change lookup did not require the exact run", suffix)
		}
	}
	a.mismatch = true
	get("", 403)
}

func TestCycloneDXDownloadMatchesVerifiedReceiptAndRequiresAnInventory(t *testing.T) {
	digest := domain.ContentDigest([]byte("manifest"))
	proof := mainline.SupplyChain{InventoryStatus: "MISSING", ArtifactID: "artifact-" + digest[7:], ManifestDigest: digest,
		RecordedAt: time.Date(2026, 12, 16, 1, 0, 0, 0, time.UTC), MergeCommit: strings.Repeat("1", 40)}
	read := func(export bool) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		writeSupplyChain(w, httptest.NewRequest(http.MethodGet, "/", nil), proof, export)
		return w
	}
	var summary struct{ InventoryStatus, SBOMDigest string }
	w := read(false)
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &summary) != nil || summary.InventoryStatus != "MISSING" || summary.SBOMDigest != "" || bytes.Contains(w.Body.Bytes(), []byte(`"inventory":`)) || read(true).Code != 409 {
		t.Fatal("a missing inventory was exported or presented as empty")
	}
	proof.InventoryStatus = "VERIFIED"
	proof.Inventory = &domain.GoInventory{BinaryDigest: domain.ContentDigest([]byte("binary")), GoVersion: "go1.26.12", Module: "example.org/freight", Modules: []domain.LinkedModule{
		{Path: "example.org/lib", Version: "v1.0.0", Replacement: &domain.ModuleVersion{Path: "example.org/patch", Version: "v1.0.1"}},
		{Path: "example.org/tariff", Version: "v1.2.0", Local: true},
	}}
	if json.Unmarshal(read(false).Body.Bytes(), &summary) != nil || summary.InventoryStatus != "VERIFIED" {
		t.Fatal("inventory unavailable")
	}
	out := read(true)
	if out.Code != 200 || out.Header().Get("Content-Type") != "application/vnd.cyclonedx+json" || out.Header().Get("X-Content-Type-Options") != "nosniff" ||
		!strings.Contains(out.Header().Get("Content-Disposition"), proof.ArtifactID+".cdx.json") || domain.ContentDigest(out.Body.Bytes()) != summary.SBOMDigest {
		t.Fatal("unexpected bytes or download headers")
	}
	type component struct{ Name, Version string }
	var doc struct {
		BomFormat, SpecVersion string
		Metadata               struct{ Component component }
		Components             []component
		Compositions           []struct{ Aggregate string }
	}
	if json.Unmarshal(out.Body.Bytes(), &doc) != nil || doc.BomFormat != "CycloneDX" || doc.SpecVersion != "1.6" || doc.Metadata.Component != (component{proof.ArtifactID, proof.ManifestDigest}) ||
		len(doc.Compositions) != 1 || doc.Compositions[0].Aggregate != "incomplete" || !slices.Contains(doc.Components, component{"example.org/patch", "v1.0.1"}) ||
		!slices.Contains(doc.Components, component{"example.org/tariff", ""}) || slices.Contains(doc.Components, component{"example.org/tariff", "v1.2.0"}) {
		t.Fatal("incorrect coverage or effective versions", doc)
	}
}

func TestWorkspaceSeparatesCollectionAndInstanceGrants(t *testing.T) {
	a := &workspaceIAM{}
	h, err := NewHandler(a, newFakeWorkflow(t), Config{
		Readiness:     func(context.Context) (devopsv1.Readiness, error) { return devopsv1.Readiness{}, nil },
		SourceIngress: &fakeSourceIngress{}, RunControl: newFakeRunControl(t), Mainline: &mainline.Ledger{Store: workspaceRows{}},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/v1/projects", "/v1/source-connections", "/v1/pipelines"} {
		check := func(query string, status int) {
			t.Helper()
			req := httptest.NewRequest(http.MethodGet, path+query, nil)
			req.Header.Set("Authorization", "Bearer browser")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			body := w.Body.String()
			if w.Code != status || strings.Contains(body, "hidden") || strings.Contains(body, "Visible") != (status == 200 && query == "") {
				t.Fatalf("%s%s: status=%d body=%s", path, query, w.Code, body)
			}
		}
		check("?tenantId=other", 400)
		check("?after=x&after=y", 400)
		check("", 200)
		check("?after=collection", 200)
		a.mismatch = true
		check("", 503)
		a.mismatch = false
		a.err = port.ErrPermissionDenied
		check("", 403)
		a.err = nil
	}
}

// No runs are visible in this pipeline. An empty workbench still has an
// explicit flows array, while the existing worker must not receive one.
func (workspaceRows) Snapshot(context.Context) (mainline.Timeline, error) {
	return mainline.Timeline{PipelineID: "orders", ProjectID: "shop", Checks: []mainline.Check{}, Deliveries: []domain.Delivery{}, Artifacts: []domain.ArtifactVersion{}}, nil
}

func TestWorkbenchViewRequiresSinglePipelineDecision(t *testing.T) {
	a := &fakeAuthorizer{}
	h, err := NewHandler(a, newFakeWorkflow(t), Config{
		Readiness:     func(context.Context) (devopsv1.Readiness, error) { return devopsv1.Readiness{}, nil },
		SourceIngress: &fakeSourceIngress{}, RunControl: newFakeRunControl(t), Mainline: &mainline.Ledger{Store: workspaceRows{}},
	})
	if err != nil {
		t.Fatal(err)
	}
	get := func(query string, scope bool, want int) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/v1/pipelines/orders/delivery"+query, nil)
		req.Header.Set("Authorization", "Bearer console")
		if scope {
			req.Header.Set("Matrix-Tenant-ID", "tenant-requested")
		}
		response := httptest.NewRecorder()
		h.ServeHTTP(response, req)
		if response.Code != want || response.Header().Get("Cache-Control") != "no-store" || strings.Contains(response.Body.String(), `"flows":[]`) != (want == 200 && query != "") {
			t.Fatalf("%s: %d %s", query, response.Code, response.Body.String())
		}
	}
	for _, q := range []string{"?view=", "?view=other", "?view=workbench&view=workbench", "?view=workbench&tenantId=a", "?View=workbench", "?view=%77orkbench"} {
		get(q, false, 400)
	}
	const view = "?view=workbench"
	get(view, true, 400)
	if a.calls != 0 {
		t.Fatal("ambiguous workbench reached IAM")
	}
	get("", false, 200)
	get(view, false, 200)
	if a.calls != 2 || a.request.List || a.request.Action != iamv1.ActionDevOpsPipelineRead || a.request.Resource != (iamv1.ResourceReference{Kind: iamv1.ResourcePipeline, ID: "orders"}) {
		t.Fatal("incorrect authority")
	}
	a.driftRequestID = true
	get(view, false, 503)
	a.err = port.ErrPermissionDenied
	get(view, false, 403)
}

func (workspaceRows) ReleaseFlow(_ context.Context, id devopsv1.ResourceID, _ string) (domain.ReleaseFlow, string, error) {
	return domain.ReleaseFlow{Project: id, State: "EMPTY"}, "", nil
}
func (workspaceRows) ReleaseSource(_ context.Context, id devopsv1.ResourceID, auth port.Authorization, _ devopsv1.ResourceID) (mainline.ReleaseSource, error) {
	return mainline.ReleaseSource{Repository: "team/" + auth.Resource.ID, Timeline: mainline.Timeline{PipelineID: devopsv1.ResourceID(auth.Resource.ID), ProjectID: id}}, nil
}
func (workspaceRows) SaveRelease(_ context.Context, f domain.ReleaseFlow, action, key, request string, decisions []string) error {
	if action != "SAVE" || len(decisions) != 5 || f.Version != 1 || key == "" || request == "" {
		return errors.New("incomplete decision set")
	}
	return nil
}

type releaseHistory struct {
	workspaceRows
	flow   domain.ReleaseFlow
	lookup func(iamv1.ResolveProjectActorsRequest) (iamv1.ProjectActors, error)
}

func (r *releaseHistory) WithinMainline(_ context.Context, _ port.Authorization, fn func(mainline.Transaction, time.Time) error) error {
	return fn(r, time.Time{})
}
func (r *releaseHistory) ReleaseFlow(_ context.Context, id devopsv1.ResourceID, _ string) (domain.ReleaseFlow, string, error) {
	if r.flow.Version == 0 {
		return domain.ReleaseFlow{Project: id, State: "EMPTY"}, "", nil
	}
	return r.flow, "", nil
}
func (r *releaseHistory) ReleaseActorDecisions(_ context.Context, _ mainline.ReleaseView) (map[string]string, error) {
	return map[string]string{"user-authorized": "saved", "user-two": "approved", "unrelated": "other"}, nil
}
func (r *releaseHistory) ResolveProjectActors(ctx context.Context, token string, q iamv1.ResolveProjectActorsRequest) (iamv1.ProjectActors, error) {
	if _, ok := ctx.Deadline(); !ok || token != "Bearer console" {
		return iamv1.ProjectActors{}, errors.New("missing deadline or viewer")
	}
	return r.lookup(q)
}

type permissionViewer struct {
	fakeAuthorizer
	check func(port.AuthorizationRequest, *port.Authorization) error
}

func (a *permissionViewer) Authorize(ctx context.Context, request port.AuthorizationRequest) (port.Authorization, error) {
	d, err := a.fakeAuthorizer.Authorize(ctx, request)
	if err == nil && a.check != nil {
		err = a.check(request, &d)
	}
	return d, err
}

func TestWorkspaceOnlyReportsVerifiedProjectResponsibilities(t *testing.T) {
	for _, tc := range []struct {
		role   string
		grants []iamv1.Action
		status int
	}{
		{"member", nil, 200}, {"tester", []iamv1.Action{iamv1.ActionDevOpsRequirementRead, iamv1.ActionDevOpsIntegrationTest}, 200},
		{"release", []iamv1.Action{iamv1.ActionDevOpsReleaseExecute, iamv1.ActionDevOpsReleaseRollback}, 200},
		{"reviewer", []iamv1.Action{iamv1.ActionDevOpsRiskRead, iamv1.ActionDevOpsRiskReview}, 200},
		{"admin without project grant", nil, 403}, {"drift", nil, 503}, {"timeout", nil, 503}, {"other project", nil, 503}, {"injected", nil, 400},
	} {
		t.Run(tc.role, func(t *testing.T) {
			viewer := &permissionViewer{}
			viewer.check = func(r port.AuthorizationRequest, a *port.Authorization) error {
				if r.Resource.Kind != iamv1.ResourceDevOpsProject || r.Resource.ID != "project-one" || r.List {
					t.Fatal("unexpected resource")
				}
				if r.Action == iamv1.ActionDevOpsProjectRead {
					if tc.role == "admin without project grant" {
						return port.ErrActionDenied
					}
					return nil
				}
				if r.Action == iamv1.ActionDevOpsReleaseEdit {
					if tc.role == "drift" {
						a.Subject.ID = "someone-else"
						return nil
					}
					if tc.role == "timeout" {
						return port.ErrAuthorizationUnavailable
					}
				}
				if slices.Contains(tc.grants, r.Action) || tc.role == "timeout" || tc.role == "drift" {
					return nil
				}
				return port.ErrActionDenied
			}
			path := "/v1/projects/project-one/workspace"
			if tc.role == "injected" {
				path += "?viewerId=another-user"
			}
			f := newFakeWorkflow(t)
			if tc.role == "other project" {
				f.project.Metadata.ID = "other"
			}
			r := httptest.NewRequest(http.MethodGet, path, nil)
			r.Header.Set("Authorization", "Bearer caller-credential")
			w := httptest.NewRecorder()
			mustHandler(t, viewer, f).ServeHTTP(w, r)
			if w.Code != tc.status {
				t.Fatalf("got %d want %d: %s", w.Code, tc.status, w.Body.String())
			}
			if w.Code != 200 {
				if strings.Contains(w.Body.String(), "devops.requirement.read") || strings.Contains(w.Body.String(), "user-authorized") {
					t.Fatal("partial result")
				}
				return
			}
			var p mainline.ProjectWorkspace
			if err := json.Unmarshal(w.Body.Bytes(), &p); err != nil || p.ProjectID != "project-one" || p.Scope.TenantID != "tenant-authorized" || p.ViewerID != "user-authorized" || p.Actions == nil || !slices.Equal(p.Actions, tc.grants) || !strings.Contains(w.Header().Get("Cache-Control"), "no-store") {
				t.Fatalf("unexpected workspace: %s", w.Body.String())
			}
		})
	}
}

func TestReviewTaskDoesNotDiscloseAnotherUsersBatch(t *testing.T) {
	viewer := &permissionViewer{}
	history := &releaseHistory{flow: domain.ReleaseFlow{Project: "shop", Version: 5, State: "WAITING_APPROVAL", Enforced: true, Author: "another-editor", Expires: time.Now().UTC().Add(time.Hour), Digest: domain.ContentDigest([]byte("private")),
		Graph: &domain.ReleaseGraph{Nodes: []domain.ReleaseNode{{ID: "one", Kind: "VERIFY", Pipeline: "freight"}, {ID: "two", Kind: "VERIFY", Pipeline: "tax"}}}}}
	history.lookup = func(iamv1.ResolveProjectActorsRequest) (iamv1.ProjectActors, error) {
		t.Fatal("resolved names for hidden batch")
		return iamv1.ProjectActors{}, nil
	}
	h, err := NewHandler(viewer, newFakeWorkflow(t), Config{Readiness: func(context.Context) (devopsv1.Readiness, error) { return devopsv1.Readiness{}, nil }, SourceIngress: &fakeSourceIngress{}, RunControl: newFakeRunControl(t), Mainline: &mainline.Ledger{Store: history, Actors: history}})
	if err != nil {
		t.Fatal(err)
	}
	query := func(suffix string, want int, status string) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/v1/projects/shop/release-review"+suffix, nil)
		req.Header.Set("Authorization", "Bearer console")
		response := httptest.NewRecorder()
		h.ServeHTTP(response, req)
		var item map[string]any
		if response.Code != want || response.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(response.Body.Bytes(), &item) != nil ||
			(want == 200 && (len(item) != 4 || item["projectId"] != "shop" || item["version"] != float64(5) || item["mode"] != "ENFORCED" || item["status"] != status)) ||
			strings.Contains(response.Body.String(), history.flow.Digest) || strings.Contains(response.Body.String(), "another-editor") || strings.Contains(response.Body.String(), "freight") {
			t.Fatalf("review status %d: %s", response.Code, response.Body.String())
		}
	}
	query("?subject=other", 400, "")
	query("?tenantId=other", 400, "")
	if viewer.calls != 0 {
		t.Fatal("authority selectors reached IAM")
	}
	var deny error = port.ErrActionDenied
	viewer.check = func(q port.AuthorizationRequest, d *port.Authorization) error {
		if q.List || q.Credential != "Bearer console" {
			t.Fatal("incorrect authority")
		}
		switch q.Action {
		case iamv1.ActionDevOpsProjectRead, iamv1.ActionDevOpsPipelineRead:
			return nil
		case iamv1.ActionDevOpsReleaseReview:
			return deny
		default:
			t.Fatal("unrelated permission probed", q.Action)
			return nil
		}
	}
	query("", 200, "DENIED")
	deny = port.ErrAuthorizationUnavailable
	query("", 503, "")
	history.flow.StartedBy = "user-authorized"
	query("", 200, "SELF")
	viewer.check = func(q port.AuthorizationRequest, d *port.Authorization) error {
		if q.Action == iamv1.ActionDevOpsPipelineRead && q.Resource.ID == "tax" {
			return port.ErrActionDenied
		}
		return nil
	}
	query("", 403, "")
}

func TestSoftwareReleaseRejectsScopeInjectionAndCrossActionGrants(t *testing.T) {
	viewer := &permissionViewer{}
	h, err := NewHandler(viewer, newFakeWorkflow(t), Config{
		Readiness:     func(context.Context) (devopsv1.Readiness, error) { return devopsv1.Readiness{}, nil },
		SourceIngress: &fakeSourceIngress{}, RunControl: newFakeRunControl(t),
		Mainline: &mainline.Ledger{Store: workspaceRows{}},
	})
	if err != nil {
		t.Fatal(err)
	}
	request := func(path, body string, want int) {
		t.Helper()
		method := http.MethodGet
		if body != "" {
			method = http.MethodPost
		}
		r := httptest.NewRequest(method, "/v1/projects/shop/pipelines/freight/releases"+path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer console")
		if body != "" {
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Idempotency-Key", "freight-design")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want || w.Header().Get("Cache-Control") != "no-store" || strings.Contains(w.Body.String(), "secret-design") {
			t.Fatalf("path %s status %d (want %d) body %s", path, w.Code, want, w.Body.String())
		}
	}

	for _, path := range []string{"?tenantId=other", "?after=", "?after=x&after=x", "/v1?owner=other", "/v1?after=x", "/x..y", "/v1.", "/v%2F1"} {
		request(path, "", 400)
	}
	digest := domain.ContentDigest([]byte("artifact"))
	publish := `{"action":"PUBLISH","expectedVersion":1,"manifestDigest":"` + digest + `"}`
	save := `{"action":"SAVE","expectedVersion":0,"title":"Freight","notes":"secret-design","prerelease":false,"runId":"pipeline-run-` + strings.Repeat("2", 48) + `","inputDigest":"` + digest + `","manifestDigest":"` + digest + `"}`
	for _, body := range []string{strings.Replace(publish, "PUBLISH", "DEPLOY", 1), strings.Replace(publish, "expectedVersion", "ExpectedVersion", 1),
		publish[:len(publish)-1] + `,"prerelease":null}`, publish[:len(publish)-1] + `,"actor":"foreign"}`, publish[:len(publish)-1] + `,"action":"PUBLISH"}`,
		save[:len(save)-1] + `,"target":"prod"}`, strings.Replace(save, "false", "null", 1), strings.Replace(save, `,"prerelease":false`, "", 1)} {
		request("/v1", body, 400)
	}
	if viewer.calls != 0 {
		t.Fatal("invalid release reached authorization")
	}
	viewer.check = func(q port.AuthorizationRequest, d *port.Authorization) error {
		if q.List {
			t.Fatal("distribution must authorize an instance")
		}
		d.DecisionID = "allow-" + string(q.Action)
		switch q.Action {
		case iamv1.ActionDevOpsDistributionEdit, iamv1.ActionDevOpsDistributionPublish:
			return port.ErrActionDenied
		case iamv1.ActionDevOpsDistributionRead, iamv1.ActionDevOpsProjectRead:
			if q.Resource.ID != "shop" || q.Resource.Kind != iamv1.ResourceDevOpsProject {
				t.Fatal("unexpected project")
			}
		case iamv1.ActionDevOpsPipelineRead:
			if q.Resource.ID != "freight" || q.Resource.Kind != iamv1.ResourcePipeline {
				t.Fatal("unexpected pipeline")
			}
		default:
			t.Fatal("unexpected permission", q.Action)
		}
		return nil
	}
	request("/v1.2.0", save, 403)
	request("/v1.2.0", publish, 403)
	request("?after=unrelated", "", 400)
	viewer.check = func(q port.AuthorizationRequest, d *port.Authorization) error {
		if q.Action == iamv1.ActionDevOpsDistributionRead {
			d.Subject.ID = "foreign"
		}
		return nil
	}
	request("/v1.2.0", "", 503)
}

func TestRequirementRejectsAmbiguousCommandsAndUnrelatedDecisions(t *testing.T) {
	viewer := &permissionViewer{}
	h, err := NewHandler(viewer, newFakeWorkflow(t), Config{
		Readiness:     func(context.Context) (devopsv1.Readiness, error) { return devopsv1.Readiness{}, nil },
		SourceIngress: &fakeSourceIngress{}, RunControl: newFakeRunControl(t),
		Mainline: &mainline.Ledger{Store: workspaceRows{}},
	})
	if err != nil {
		t.Fatal(err)
	}
	request := func(path, body string, want int) {
		t.Helper()
		method := http.MethodGet
		if body != "" {
			method = http.MethodPost
		}
		r := httptest.NewRequest(method, "/v1/projects/shop/requirements"+path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer console")
		if body != "" {
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Idempotency-Key", "freight-design")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want || w.Header().Get("Cache-Control") != "no-store" || strings.Contains(w.Body.String(), "secret-design") {
			t.Fatalf("path %s status %d (want %d) body %s", path, w.Code, want, w.Body.String())
		}
	}
	for _, path := range []string{"?tenantId=other", "?runId=", "?release=", "?release=x&release=y", "/rate?release=x", "?after=x&after=y", "/Wrong", "/rate?version=0", "/rate?version=01", "/rate?version=1&version=2", "/rate?version=9007199254740992", "/rate?subject=reader"} {
		request(path, "", 400)
	}
	const decide = `{"action":"APPROVE","expectedVersion":1,"reason":"secret-design"}`
	const save = `{"action":"SAVE","expectedVersion":0,"title":"Freight","design":"secret-design","criteria":"4999 and 5000","release":"cart","risk":"HIGH","plannedAt":"2027-03-12T10:30:00Z","changes":[]}`
	request("/rate?version=1", decide, 400)
	digest := "sha256:" + strings.Repeat("b", 64)
	accept := strings.Replace(decide, "APPROVE", "ACCEPT", 1)
	observed := accept[:len(accept)-1] + `,"deliveryDigest":"` + digest + `"}`
	tracked := observed[:len(observed)-1] + `,"taskDigest":"` + digest + `"}`
	for _, body := range []string{accept, observed[:len(observed)-1] + `,"taskDigest":null}`, tracked[:len(tracked)-1] + `,"changes":null}`, strings.Replace(tracked, "ACCEPT", "APPROVE", 1), strings.Replace(observed, digest, "x", 1)} {
		request("/rate", body, 400)
	}
	for _, body := range []string{
		decide[:len(decide)-1] + `,"action":"RETURN"}`,
		decide[:len(decide)-1] + `,"actor":"someone"}`,
		decide[:len(decide)-1] + `,"title":""}`,
		decide[:len(decide)-1] + `,"changes":null}`,
		strings.Replace(decide, "expectedVersion", "ExpectedVersion", 1),
		save[:len(save)-1] + `,"reason":""}`,
		strings.Replace(save, "2027-03-12", "2027-02-30", 1),
		strings.Replace(save, `,"changes":[]`, "", 1),
		strings.Replace(save, `[]`, `[{"tenantId":"other"}]`, 1),
	} {
		request("/rate", body, 400)
	}
	if viewer.calls != 0 {
		t.Fatal("invalid request reached IAM")
	}
	viewer.check = func(q port.AuthorizationRequest, d *port.Authorization) error {
		if q.List || q.Resource.ID != "shop" || q.Resource.Kind != iamv1.ResourceDevOpsProject {
			t.Fatal("non project permission", q.Action)
		}
		switch q.Action {
		case iamv1.ActionDevOpsProjectRead, iamv1.ActionDevOpsRequirementRead:
			d.DecisionID = "permitted-" + string(q.Action)
			return nil
		case iamv1.ActionDevOpsRequirementEdit, iamv1.ActionDevOpsRequirementReview, iamv1.ActionDevOpsRequirementAccept:
			return port.ErrActionDenied
		default:
			t.Fatal("unrelated permission", q.Action)
			return nil
		}
	}
	request("/rate", save, 403)
	request("/rate", decide, 403)
	request("/rate", observed, 403)
	request("/rate", tracked, 403)
	viewer.check = func(q port.AuthorizationRequest, d *port.Authorization) error {
		if q.Action == iamv1.ActionDevOpsRequirementRead {
			d.Subject.ID = "another-user"
		}
		return nil
	}
	request("/rate", "", 503)
	viewer.check = nil // All three allows have the same decision ID.
	request("/rate", save, 503)
}

type planPolicies struct {
	workspaceRows
	head    mainline.PlanPolicyRevision
	targets []mainline.InvocationTarget
}

func (p *planPolicies) WorkflowInstances(context.Context, mainline.WorkflowSelection) ([]domain.WorkflowInstance, error) {
	return nil, nil
}
func (p *planPolicies) RecentInvocations(context.Context, mainline.InvocationTarget) ([]mainline.RecordedInvocation, error) {
	return nil, nil
}
func (p *planPolicies) InvocationTargets(context.Context) ([]mainline.InvocationTarget, error) {
	return p.targets, nil
}
func (p *planPolicies) WithinMainline(_ context.Context, _ port.Authorization, fn func(mainline.Transaction, time.Time) error) error {
	return fn(p, time.Date(2027, 1, 10, 1, 0, 0, 0, time.UTC))
}
func (p *planPolicies) PlanPolicy(_ context.Context, project devopsv1.ResourceID, v *uint64, _ string) (mainline.PlanPolicyRecord, error) {
	r := p.head
	if v != nil && *v == 0 || r.Version == 0 {
		r = mainline.PlanPolicyRevision{Scope: devopsv1.ResourceScope{TenantID: "tenant-authorized"}, Project: project, Source: "PLATFORM", Platform: domain.PlatformPlanLimits(), PlanPolicy: domain.NewPlanPolicy("tenant-authorized", project, 0, domain.PlatformPlanLimits())}
	}
	if v != nil && *v != r.Version {
		return mainline.PlanPolicyRecord{}, domain.ErrPlanPolicyMissing
	}
	return mainline.PlanPolicyRecord{Revision: r}, nil
}
func (p *planPolicies) SavePlanPolicy(_ context.Context, rec mainline.PlanPolicyRecord) error {
	p.head = rec.Revision
	return nil
}
func (p *planPolicies) ReleaseRequirements(_ context.Context, project devopsv1.ResourceID, release string) ([]domain.Requirement, error) {
	return []domain.Requirement{{Scope: devopsv1.ResourceScope{TenantID: "tenant-authorized"}, Project: project, Design: "private draft", Owner: "private author", RequirementSummary: domain.RequirementSummary{ID: "quote", Version: 4, Release: release, State: "DRAFT", PlannedAt: time.Date(2027, 1, 10, 1, 0, 0, 0, time.UTC)}}}, nil
}

func TestTaskCatalogAndPlanCheckHaveSeparateReadAuthority(t *testing.T) {
	viewer := &permissionViewer{}
	workflow := newFakeWorkflow(t)
	store := &planPolicies{}
	h, err := NewHandler(viewer, workflow, Config{
		Readiness:     func(context.Context) (devopsv1.Readiness, error) { return devopsv1.Readiness{}, nil },
		SourceIngress: &fakeSourceIngress{}, RunControl: newFakeRunControl(t), Mainline: &mainline.Ledger{Store: store, SalesClosed: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	request := func(path, body string, want int, key ...string) []byte {
		t.Helper()
		method := "GET"
		if body != "" {
			method = "POST"
		}
		req := httptest.NewRequest(method, "/v1/projects/project-one/"+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer console")
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if len(key) != 0 {
			req.Header.Set("Idempotency-Key", key[0])
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		text := w.Body.String()
		if w.Code != want || w.Header().Get("Cache-Control") != "no-store" || strings.Contains(text, "private") ||
			want != 200 && (strings.Contains(text, "quote") || strings.Contains(text, "PLAN_") || strings.Contains(text, "inputDigest")) {
			t.Fatalf("got %d, want %d: %s", w.Code, want, text)
		}
		return w.Body.Bytes()
	}
	const body = `{"release":"r1","opensAt":"2027-01-10T01:00:00Z","closesAt":"2027-01-10T02:00:00Z","tasks":[{"id":"PLAN_WINDOW","version":1},{"id":"PLAN_CHANGES","version":1}]}`
	const graph = `{"nodes":[{"task":{"id":"GO_VET","version":1},"needs":[]},{"task":{"id":"GO_TEST","version":1},"needs":[]}]}`
	const preview = "verification-plan"
	request(preview, "", 405)
	request(preview+"?other=1", graph, 400)
	request(preview, graph, 400, "key")
	request(preview, strings.Replace(graph, `"nodes"`, `"resolvedTasks":[],"nodes"`, 1), 400)
	request(preview, strings.Replace(graph, `"version":1`, `"definitionDigest":"chosen","version":1`, 1), 400)
	request(preview, strings.Replace(graph, "GO_TEST", "CHECKOUT", 1), 400)
	request(preview, strings.Replace(graph, `"nodes"`, `"checkout":{"ref":"main"},"nodes"`, 1), 400)
	request(preview, strings.Replace(graph, "GO_TEST", "GO_VET", 1), 400)
	request(preview, strings.Replace(graph, `"needs":[]`, `"needs":["GO_VET"]`, 1), 400)
	request(preview, strings.Replace(graph, `"needs":[]`, `"needs":[],"script":"private"`, 1), 400)
	const path = "plan-check"
	request("task-catalog?source=all", "", 400)
	request("workflow-node-types?project=elsewhere", "", 400)
	request("workflow-node-types", body, 405)
	instance := "instance-" + strings.Repeat("a", 64)
	flowID := "flow-" + strings.Repeat("b", 32)
	for _, q := range []string{"?id=", "?id=no", "?id=" + instance + "&id=" + instance, "?workflowId=" + flowID, "?workflowId=" + flowID + "&revision=01", "?workflowId=" + flowID + "&revision=0", "?id=" + instance + "&revision=2", "?project=elsewhere"} {
		request("workflow-instances"+q, "", 400)
	}
	request("workflow-instances", body, 405)
	request("workflow-models?id=all", "", 400)
	comparison := "workflow-models?id=flow-" + strings.Repeat("a", 32) + "&revision=3&compare="
	for _, invalid := range []string{"", "current", "active&compare=previous", "previous&version=2", "active&revision=2"} {
		request(comparison+invalid, "", 400)
	}
	request("workflow-models?compare=previous", "", 400)
	request("development-tasks?id=all", "", 400)
	const inspectMR = "review=task-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	request("development-tasks?review=17", "", 400)
	request("development-tasks?"+inspectMR+"&"+inspectMR, "", 400)
	request("development-tasks?"+inspectMR+"&iid=17", "", 400)
	request("test-requests?"+inspectMR, "", 400)
	request("development-tasks?owner=other", "", 400)
	request("development-tasks?view=overview&owner=other", "", 400)
	request("development-tasks?view=overview&view=overview", "", 400)
	request("development-tasks?view=overview&checks=x", "", 400)
	request("development-tasks?view=other", "", 400)
	request("test-requests?view=overview", "", 400)
	request("test-requests?reviewerId=other", "", 400)
	request("test-requests?id=all", "", 400)
	testRequest := `{"action":"REQUEST","id":"task-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","requirementId":"req","requirementVersion":1,"mergeCommit":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","reviewerId":"qa","note":"verify","expectedVersion":0}`
	request("test-requests", testRequest, 400)
	for _, extra := range []string{`"actorId":"other"`, `"note":"extra"`, `"tests":null`, `"version":1`, `"severity":"MAJOR"`, `"defect":{"status":"CLOSED"}`} {
		request("test-requests", strings.TrimSuffix(testRequest, "}")+","+extra+"}", 400, "test")
	}
	request("development-tasks", testRequest, 400, "test")
	request("development-tasks", `{"action":"CREATE","title":"dev"}`, 400)
	for _, extra := range []string{`"sourceBranch":"main"`, `"mergeRequest":12`, `"ownerId":"other"`, `"headCommit":"123"`, `"title":"duplicate"`, `"workflowState":"SUCCEEDED"`, `"repair":{}`, `"fixFor":"other"`, `"returnVersion":2`} {
		request("development-tasks", `{"action":"CREATE","title":"dev",`+extra+`}`, 400, "task")
	}
	request("workflow-models?revision=0", "", 400)
	const draft = `{"action":"SAVE","expectedRevision":0,"name":"Workflow","subject":"RELEASE","graph":{"stages":[{"id":"s","name":"Stage"}],"nodes":[{"id":"a","name":"Approval","stageId":"s","kind":"APPROVAL","kindVersion":1,"needs":[],"timeoutHours":12}]}}`
	for _, field := range []string{`"actorId":"other"`, `"mode":""`, `"timeoutHours":1`, `"needs":null`, `"parameters":[]`, `"availability":"EXECUTABLE"`, `"status":"RUNNING"`, `"code":"WF-010"`} {
		request("workflow-models", strings.Replace(draft, `"id":"a"`, field+`,"id":"a"`, 1), 400, "model-save")
	}
	request("workflow-models", draft, 400)
	for _, layout := range []string{`{}`, `null`, `{"width":0}`, `{"position":{"x":0}}`, `{"position":{"x":0.5,"y":0}}`, `{"position":{"x":0,"y":0},"zoom":2}`, `{"height":-1}`} {
		request("workflow-models", strings.Replace(draft, `"id":"a"`, `"layout":`+layout+`,"id":"a"`, 1), 400, "model-layout")
	}
	request("workflow-models?revision=1", draft, 400, "model-save")
	request("task-catalog", body, 405)
	request(path, "", 405)
	request(path, body, 400, "command")
	request(path+"?project=elsewhere", body, 400)
	for _, bad := range []string{
		body[:len(body)-1] + `,"tenantId":"other"}`, strings.Replace(body, "PLAN_CHANGES", "PLAN_WINDOW", 1), strings.Replace(body, "PLAN_WINDOW", "GO_TEST", 1),
		strings.Replace(body, `"version":1`, `"version":2`, 1), strings.Replace(body, `"version":1`, `"version":1,"version":1`, 1),
		strings.Replace(body, "02:00", "01:00", 1), strings.Replace(body, "Z", "+00:00", 1), strings.Replace(body, "Z", ".0Z", 1),
		strings.Replace(body, `"version":1`, `"version":1,"script":"echo"`, 1),
	} {
		request(path, bad, 400)
	}
	if viewer.calls != 0 || workflow.getProjectCalls != 0 {
		t.Fatal("malformed check reached a dependency")
	}
	allowed := false
	viewer.check = func(q port.AuthorizationRequest, a *port.Authorization) error {
		if q.List || q.Resource.ID != "project-one" || q.Resource.Kind != iamv1.ResourceDevOpsProject {
			t.Fatal("unscoped read")
		}
		switch q.Action {
		case iamv1.ActionDevOpsProjectRead:
			return nil
		case iamv1.ActionDevOpsRequirementRead:
			if !allowed {
				return port.ErrActionDenied
			}
			a.DecisionID = "allow-requirement"
			return nil
		default:
			t.Fatal("unexpected dependency", q.Action)
			return port.ErrActionDenied
		}
	}
	var catalog mainline.TaskCatalog
	raw := request("task-catalog", "", 200)
	if err := json.Unmarshal(raw, &catalog); err != nil || catalog.Project != "project-one" || catalog.Scope.TenantID != "tenant-authorized" || len(catalog.Items) != 6 || viewer.calls != 1 || workflow.getProjectCalls != 1 {
		t.Fatal("catalog", err)
	}
	if first := catalog.Items[0]; first.TaskVersion != devopsv1.ResolveCheckout(false).TaskVersion || first.Provider != "MATRIX" || first.Execution != "FETCH" || first.Input != "CHANGE" ||
		first.Output != "SOURCE_SNAPSHOT" || first.Network != "SOURCE_CONNECTION" || !slices.Equal(first.Modes, []string{"HEAD", "MERGE_CANDIDATE"}) ||
		first.TimeoutSeconds != 120 || !slices.Equal(first.RequiredActions, []iamv1.Action{iamv1.ActionDevOpsPipelineActivate}) || first.ToolchainDigest != "" || first.Limits != nil {
		t.Fatal("checkout task", first)
	}
	for i, item := range catalog.Items[1:] {
		if item.Version != 1 || len(item.Modes) != 0 || item.TimeoutSeconds != 0 || item.Network != "NONE" || item.Provider != "MATRIX" {
			t.Fatal("unexpected task definition")
		}
		if i < 2 {
			if item.ID != string(devopsv1.FixedVerificationSteps()[i].Kind) || item.Output != []string{"TEST_RESULT", "VET_RESULT"}[i] || item.Execution != "FIXED_PIPELINE" || item.Input != "SOURCE_SNAPSHOT" ||
				item.ToolchainDigest != devopsv1.Go126OfflineToolchainImageDigest || item.Limits == nil || *item.Limits != devopsv1.FixedVerificationLimits() || !slices.Equal(item.RequiredActions, []iamv1.Action{iamv1.ActionDevOpsPipelineActivate}) {
				t.Fatal("source task", item)
			}
		} else if item.TaskVersion != domain.PlanTaskVersions()[i-2] || item.Execution != "READ_ONLY" || item.Output != "REQUIREMENT_BLOCKERS" || item.Input != "RELEASE_PLAN" || item.ToolchainDigest != "" || item.Limits != nil ||
			!slices.Equal(item.RequiredActions, []iamv1.Action{iamv1.ActionDevOpsProjectRead, iamv1.ActionDevOpsRequirementRead}) {
			t.Fatal("plan task", item)
		}
	}
	var compiled mainline.ProjectVerificationPlan
	if e := json.Unmarshal(request(preview, graph, 200), &compiled); e != nil || compiled.Project != catalog.Project || compiled.Scope != catalog.Scope ||
		len(compiled.Waves) != 1 || !slices.Equal(compiled.Waves[0], []string{"GO_TEST", "GO_VET"}) || compiled.PlanDigest == "" || compiled.ToolchainImageDigest != catalog.Items[1].ToolchainDigest || compiled.Checkout != devopsv1.ResolveCheckout(false) || viewer.calls != 2 || workflow.getProjectCalls != 2 {
		t.Fatalf("unexpected preview %v %#v", e, compiled)
	}
	var library mainline.WorkflowNodeCatalog
	if err := json.Unmarshal(request("workflow-node-types", "", 200), &library); err != nil || library.Project != catalog.Project || library.Scope != catalog.Scope || !reflect.DeepEqual(library.Items, domain.WorkflowNodeTypes()) {
		t.Fatal("workflow node catalog", err)
	}
	request("workflow-instances", "", 200)
	request("workflow-instances?workflowId="+flowID+"&revision=2", "", 200)
	request("workflow-instances?id="+instance, "", 403)
	t.Run("project node directory filters denied versions and rejects untrustworthy decisions", func(t *testing.T) {
		prior := viewer.check
		defer func() { viewer.check = prior; store.targets = nil }()
		item := mainline.InvocationTarget{Pipeline: "visible", Name: "checkout", Revision: devopsv1.PipelineRevisionReference{ID: "pipeline-revision-" + devopsv1.ResourceID(strings.Repeat("e", 48)), Revision: 3, ContentDigest: domain.ContentDigest([]byte("content"))}}
		secret := item
		secret.Pipeline = "hidden"
		secret.Name = "private"
		store.targets = []mainline.InvocationTarget{item, secret}
		drift := false
		viewer.check = func(r port.AuthorizationRequest, a *port.Authorization) error {
			if r.Action != iamv1.ActionDevOpsPipelineRead {
				return nil
			}
			if r.Resource.Kind != iamv1.ResourcePipeline || r.List {
				t.Fatal("requires individual resource decisions")
			}
			a.DecisionID = "decision-" + r.Resource.ID
			if r.Resource.ID == string(secret.Pipeline) {
				return port.ErrActionDenied
			}
			if drift {
				a.Subject.ID = "other"
			}
			return nil
		}
		var partial mainline.WorkflowNodeCatalog
		if err := json.Unmarshal(request("workflow-node-types", "", 200), &partial); err != nil || !slices.Equal(partial.Pipelines, []mainline.InvocationTarget{item}) {
			t.Fatal("unexpected targets", err, partial.Pipelines)
		}
		request("workflow-node-types/pipelines/hidden", "", 403)
		request("workflow-node-types/pipelines/visible", "", 200)
		request("workflow-node-types/pipelines/visible?project=other", "", 400)
		drift = true
		request("workflow-node-types", "", 503)
		request("workflow-node-types/pipelines/visible", "", 503)
	})
	request("workflow-models", draft, 403, "model-save")
	request("test-requests", testRequest, 403, "test")
	request("test-requests", "", 403)
	request("development-tasks", `{"action":"CREATE","title":"dev"}`, 403, "task")
	request("workflow-models", strings.Replace(draft, `"id":"s"`, `"layout":{"position":{"x":-30,"y":0},"width":360},"id":"s"`, 1), 403, "model-layout")
	digests := make(map[string]bool)
	for _, definition := range catalog.Items {
		digest := definition.DefinitionDigest
		if devopsv1.ValidateDigest("definitionDigest", digest) != nil || digests[digest] {
			t.Fatal("each registered definition needs its own digest", definition.ID, digest)
		}
		digests[digest] = true
	}
	// Ordering constraints never route one check's verdict into the other's source input.
	plans := make(map[string]bool)
	for _, candidate := range []bool{false, true} {
		for _, first := range []string{"", "GO_TEST", "GO_VET"} {
			var spec devopsv1.VerificationGraph
			if err := json.Unmarshal([]byte(graph), &spec); err != nil {
				t.Fatal(err)
			}
			spec.MergeCandidate = candidate
			for i, node := range spec.Nodes {
				if first != "" && node.Task.ID != first {
					spec.Nodes[i].Needs = []string{first}
				}
			}
			payload, err := json.Marshal(spec)
			if err != nil {
				t.Fatal(err)
			}
			want, err := devopsv1.CompileVerificationGraph(spec)
			if err != nil {
				t.Fatal(err)
			}
			var got mainline.ProjectVerificationPlan
			if err := json.Unmarshal(request(preview, string(payload), 200), &got); err != nil || len(got.ResolvedTasks) != 3 ||
				!reflect.DeepEqual(got.VerificationPlan, want) || plans[got.PlanDigest] {
				t.Fatalf("preview for candidate=%v first=%q: %v, %#v", candidate, first, err, got)
			}
			plans[got.PlanDigest] = true
			for i, resolved := range got.ResolvedTasks {
				from, mode := "CHECKOUT", ""
				if i == 0 {
					from, mode = "RUN_CHANGE", want.Checkout.Mode
				}
				if !reflect.DeepEqual(resolved.Task, catalog.Items[i]) || resolved.InputFrom != from || resolved.Parameters.Mode != mode {
					t.Fatalf("task %d in plan %s: %#v", i, got.PlanDigest, resolved)
				}
			}
		}
	}
	if len(catalog.ScriptTasks) != 1 {
		t.Fatal("missing script task")
	}
	def := catalog.ScriptTasks[0]
	if def.TaskVersion != devopsv1.FileSizeTask() || def.Script == nil || def.Script.Availability != "EXECUTABLE" ||
		def.Script.Interpreter != "/bin/sh" || def.Script.ScriptDigest != devopsv1.FileSizeScriptDigest ||
		!slices.Equal(def.Script.FileSets, []string{"ALL", "GO"}) || def.Script.MinKiB != 1 || def.Script.MaxKiB != devopsv1.MaxFileKiB ||
		def.Network != "NONE" || def.ToolchainDigest != devopsv1.Go126OfflineToolchainImageDigest || def.Execution != "REVIEWED_SCRIPT" ||
		def.Limits == nil || *def.Limits != devopsv1.FixedVerificationLimits() || devopsv1.ValidateDigest("definitionDigest", def.DefinitionDigest) != nil {
		t.Fatal("script definition does not describe sandbox")
	}
	defBytes := def
	defBytes.DefinitionDigest = ""
	encoded, marshalErr := json.Marshal(defBytes)
	if marshalErr != nil || domain.ContentDigest(encoded) != def.DefinitionDigest {
		t.Fatal("script parameters and interpreter must be covered by the catalog digest")
	}
	script := func(id, files string) string {
		return `{"nodeId":"` + id + `","task":{"id":"SOURCE_FILE_SIZE","version":1},"script":{"scriptDigest":"` + devopsv1.FileSizeScriptDigest + `","fileSet":"` + files + `","maxFileKiB":10},"needs":[]}`
	}
	mixed := strings.Replace(graph, `"needs":[]`, `"needs":["script-4","script-2"]`, 1)
	mixed = mixed[:len(mixed)-2] + "," + script("script-4", "ALL") + "," + script("script-2", "GO") + "]}"
	for _, bad := range []string{
		strings.Replace(mixed, "script-4", "script-3", 1),
		strings.ReplaceAll(mixed, "script-4", "script-2"),
		strings.Replace(mixed, devopsv1.FileSizeScriptDigest, domain.ContentDigest([]byte("other")), 1),
		strings.Replace(mixed, `"fileSet":"ALL"`, `"fileSet":"*.go"`, 1),
		strings.Replace(mixed, `"maxFileKiB":10`, `"maxFileKiB":524289`, 1),
		strings.Replace(mixed, `"maxFileKiB":10`, `"maxFileKiB":"10"`, 1),
		strings.Replace(mixed, `"scriptDigest":`, `"command":"private","scriptDigest":`, 1),
		strings.Replace(mixed, `"scriptDigest":`, `"interpreter":"private","scriptDigest":`, 1),
		strings.Replace(mixed, `"scriptDigest":`, `"scope":"foreign","scriptDigest":`, 1),
		strings.Replace(mixed, `"fileSet":"ALL"`, `"fileSet":"ALL","fileSet":"GO"`, 1),
	} {
		request(preview, bad, 400)
	}
	var trial mainline.ProjectVerificationPlan
	if err := json.Unmarshal(request(preview, mixed, 200), &trial); err != nil || len(trial.ResolvedTasks) != 5 ||
		!reflect.DeepEqual(trial.Waves, [][]string{{"GO_TEST", "script-2", "script-4"}, {"GO_VET"}}) || trial.Project != catalog.Project || trial.Scope != catalog.Scope {
		t.Fatal("reviewed script preview", err, trial.Waves)
	}
	for i, item := range trial.ResolvedTasks[3:] {
		if item.NodeID != []string{"script-2", "script-4"}[i] || item.InputFrom != "CHECKOUT" || !reflect.DeepEqual(item.Task, def) ||
			item.Parameters.FileSet != []string{"GO", "ALL"}[i] || item.Parameters.MaxFileKiB != 10 || item.Parameters.Mode != "" {
			t.Fatal("script instance was not resolved from the reviewed definition", i)
		}
	}
	teamBody := body[:len(body)-1] + `,"teamTasks":[{"id":"team-00000000000000000000000000000001","version":1,"definitionDigest":"` + domain.ContentDigest([]byte("sample")) + `"}]}`
	request(path, teamBody, 403)
	request(path, strings.Replace(teamBody, `"definitionDigest"`, `"script":"private","definitionDigest"`, 1), 400)
	request(path, strings.Replace(teamBody, `"version":1,"definitionDigest"`, `"version":0,"definitionDigest"`, 1), 400)
	request(path, strings.Replace(teamBody, `"teamTasks"`, `"scope":null,"teamTasks"`, 1), 400)
	request(path, body, 403)
	allowed = true
	var report domain.PlanCheckResult
	if err := json.Unmarshal(request(path, body, 200), &report); err != nil || report.Project != catalog.Project || report.Scope != catalog.Scope || report.Status != "BLOCKED" || len(report.Checks) != 2 || report.Checks[0].Status != "PASSED" || !slices.Equal(report.Checks[1].FailedIDs, []string{"quote"}) || store.head.Version != 0 {
		t.Fatal("check", err)
	}
	viewer.check = func(q port.AuthorizationRequest, a *port.Authorization) error {
		if q.Action == iamv1.ActionDevOpsRequirementRead {
			a.Subject.ID = "another-reader"
		}
		return nil
	}
	request(path, body, 503)
	workflow.project.Metadata.Scope.TenantID = "another-tenant"
	request("task-catalog", "", 403)
	request("workflow-node-types", "", 403)
	request(preview, graph, 403)
	request(preview, mixed, 403)
	workflow.err = pipelineconfiguration.ErrNotFound
	request("task-catalog", "", 404)
	request("workflow-node-types", "", 404)
	request(preview, graph, 404)
	viewer.err = port.ErrPermissionDenied
	request("task-catalog", "", 403)
	request("workflow-node-types", "", 403)
	request(path, body, 403)
	request(preview, graph, 403)
	viewer.err = port.ErrUnauthenticated
	request(path, body, 401)
	request(preview, graph, 401)
}

func TestProjectPlanPolicySeparatesReadAndActivation(t *testing.T) {
	viewer := &permissionViewer{}
	store := &planPolicies{}
	h, err := NewHandler(viewer, newFakeWorkflow(t), Config{
		Readiness:     func(context.Context) (devopsv1.Readiness, error) { return devopsv1.Readiness{}, nil },
		SourceIngress: &fakeSourceIngress{}, RunControl: newFakeRunControl(t), Mainline: &mainline.Ledger{Store: store},
	})
	if err != nil {
		t.Fatal(err)
	}
	request := func(query, body string, want int) mainline.PlanPolicyRevision {
		t.Helper()
		method := http.MethodGet
		if body != "" {
			method = http.MethodPost
		}
		req := httptest.NewRequest(method, "/v1/projects/shop/plan-policy"+query, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer console")
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Idempotency-Key", "limit-window-"+strconv.Itoa(viewer.calls))
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		var out mainline.PlanPolicyRevision
		if w.Code != want || w.Header().Get("Cache-Control") != "no-store" || want != 200 && strings.Contains(w.Body.String(), "review limit") ||
			want == 200 && (json.Unmarshal(w.Body.Bytes(), &out) != nil || !out.ValidFor("tenant-authorized", "shop")) {
			t.Fatalf("%s status=%d want=%d body=%s", query, w.Code, want, w.Body.String())
		}
		return out
	}
	for _, q := range []string{"?", "?projectId=elsewhere", "?version=-1", "?version=00", "?version=9007199254740992", "?version=1&version=1", "?version=%31", "?version="} {
		request(q, "", 400)
	}
	digest := domain.NewPlanPolicy("tenant-authorized", "shop", 0, domain.PlatformPlanLimits()).Digest
	act := `{"action":"ACTIVATE","expectedVersion":0,"expectedDigest":"` + digest + `","reason":"review limit","limits":{"maxRequirements":10,"maxWindowMinutes":60}}`
	request("?version=0", act, 400)
	for _, bad := range []string{act[:len(act)-1] + `,"actor":"other"}`, act[:len(act)-1] + `,"restoreVersion":null}`, act[:len(act)-1] + `,"action":"ACTIVATE"}`, strings.Replace(act, ":60}", ":1441}", 1), strings.Replace(act, "maxRequirements", "MAXREQUIREMENTS", 1), strings.Replace(act, `"maxRequirements":10`, `"maxRequirements":10,"maxRequirements":2`, 1)} {
		request("", bad, 400)
	}
	if viewer.calls != 0 {
		t.Fatal("invalid request reached IAM")
	}
	if r := request("", "", 200); r.Version != 0 || r.Source != "PLATFORM" || r.Digest != digest || viewer.calls != 1 || viewer.request.Action != iamv1.ActionDevOpsProjectRead {
		t.Fatal("project read did not return the default")
	}
	request("?version=1", "", 404)
	canActivate := false
	viewer.check = func(q port.AuthorizationRequest, d *port.Authorization) error {
		if q.Resource.ID != "shop" || q.Resource.Kind != iamv1.ResourceDevOpsProject {
			t.Fatal("wrong authorization resource")
		}
		if q.Action == iamv1.ActionDevOpsProjectRead {
			return nil
		}
		if q.Action != iamv1.ActionDevOpsReleaseActivate || !canActivate {
			return port.ErrActionDenied
		}
		d.DecisionID = "allow-activation"
		return nil
	}
	request("", act, 403)
	canActivate = true
	v := request("", act, 200)
	if v.Version != 1 || v.ActivatedAt.IsZero() || v.Limits.MaxRequirements != 10 || v.Source != "PROJECT" {
		t.Fatal("activation not returned")
	}
	request("", act, 409)
	if request("?version=0", "", 200).Digest != digest || request("?version=1", "", 200).Digest != v.Digest {
		t.Fatal("revisions mixed")
	}
	restore := `{"action":"RESTORE","expectedVersion":1,"expectedDigest":"` + v.Digest + `","reason":"undo review limit","restoreVersion":0}`
	if r := request("", restore, 200); r.Version != 2 || r.RestoredFrom == nil || *r.RestoredFrom != 0 || r.Limits != r.Platform {
		t.Fatal("wrong restore receipt")
	}
}

func TestReleasePermissionPreviewIsSelfOnlyVersionedAndReadOnly(t *testing.T) {
	viewer := &permissionViewer{}
	history := &releaseHistory{flow: domain.ReleaseFlow{Project: "shop", Version: 7, State: "DRAFT", Graph: &domain.ReleaseGraph{
		Nodes: []domain.ReleaseNode{{ID: "a", Kind: "VERIFY", Pipeline: "freight"}, {ID: "b", Kind: "VERIFY", Pipeline: "tax"}, {ID: "c", Kind: "VERIFY"}},
		Edges: []domain.ReleaseEdge{},
	}}}
	h, err := NewHandler(viewer, newFakeWorkflow(t), Config{Readiness: func(context.Context) (devopsv1.Readiness, error) { return devopsv1.Readiness{}, nil }, SourceIngress: &fakeSourceIngress{}, RunControl: newFakeRunControl(t), Mainline: &mainline.Ledger{Store: history}})
	if err != nil {
		t.Fatal(err)
	}
	call := func(method, query string, spoof bool, status int) mainline.ReleasePermissionPreview {
		t.Helper()
		req := httptest.NewRequest(method, "/v1/projects/shop/release-permissions"+query, nil)
		req.Header.Set("Authorization", "Bearer console")
		if spoof {
			req.Header.Set("Matrix-Tenant-ID", "tenant-two")
		}
		response := httptest.NewRecorder()
		h.ServeHTTP(response, req)
		var preview mainline.ReleasePermissionPreview
		if response.Code != status || response.Header().Get("Cache-Control") != "no-store" ||
			status == 200 && json.Unmarshal(response.Body.Bytes(), &preview) != nil ||
			status != 200 && strings.Contains(response.Body.String(), "permissions") {
			t.Fatalf("preview status=%d want=%d body=%s", response.Code, status, response.Body.String())
		}
		return preview
	}
	call("DELETE", "", false, 405)
	call("POST", "", false, 400)
	call("GET", "?user=other", false, 400)
	call("GET", "", true, 400)
	if viewer.calls != 0 {
		t.Fatal("spoofed viewer reached IAM")
	}
	viewer.check = func(q port.AuthorizationRequest, d *port.Authorization) error {
		if q.Credential != "Bearer console" || q.List {
			t.Fatal("non-instance or changed credential")
		}
		if q.Action == iamv1.ActionDevOpsPipelineActivate && q.Resource.ID == "tax" ||
			strings.HasPrefix(string(q.Action), "devops.release.") && q.Action != iamv1.ActionDevOpsReleaseReview {
			return port.ErrActionDenied
		}
		return nil
	}
	result := call("GET", "", false, 200)
	if result.Version != 7 || result.Project != "shop" || result.Mode != "PREVIEW" || result.PipelineCount != 2 ||
		result.CurrentAction != iamv1.ActionDevOpsPipelineActivate || result.CurrentGranted || len(result.Permissions) != 8 ||
		result.Permissions[3].Action != iamv1.ActionDevOpsReleaseReview {
		t.Fatal(result)
	}
	for _, item := range result.Permissions {
		if item.Granted != (item.Action == iamv1.ActionDevOpsReleaseReview) {
			t.Fatal("wrong viewer permissions", item)
		}
	}
	for _, failure := range []struct {
		name   string
		status int
	}{
		{"unreadable-pipeline", 403}, {"transport", 403}, {"tenant-drift", 503}, {"subject-drift", 503}, {"logout", 401}, {"outage", 503}, {"project-revoked", 403}, {"saved-concurrently", 409},
	} {
		t.Run(failure.name, func(t *testing.T) {
			reads := 0
			viewer.check = func(q port.AuthorizationRequest, d *port.Authorization) error {
				if q.Action == iamv1.ActionDevOpsProjectRead {
					reads++
				}
				if failure.name == "project-revoked" && reads > 1 {
					return port.ErrActionDenied
				}
				if failure.name == "unreadable-pipeline" && q.Action == iamv1.ActionDevOpsPipelineRead {
					return port.ErrActionDenied
				}
				if q.Action == iamv1.ActionDevOpsReleaseExecute {
					switch failure.name {
					case "transport":
						return port.ErrPermissionDenied
					case "tenant-drift":
						d.TenantID = "foreign"
					case "subject-drift":
						d.Subject.ID = "foreign"
					case "logout":
						return port.ErrUnauthenticated
					case "outage":
						return port.ErrAuthorizationUnavailable
					case "saved-concurrently":
						history.flow.Version++
					}
				}
				return nil
			}
			call("GET", "", false, failure.status)
		})
	}
}

type templateHistory struct {
	mainline.Transaction
	saved domain.ReleaseTemplate
}

func (s *templateHistory) WithinMainline(_ context.Context, _ port.Authorization, fn func(mainline.Transaction, time.Time) error) error {
	return fn(s, time.Date(2026, 12, 29, 0, 0, 0, 0, time.UTC))
}
func (s *templateHistory) ReleaseTemplates(_ context.Context, id devopsv1.ResourceID, version uint64) ([]domain.ReleaseTemplate, error) {
	if s.saved.Version == 0 || id != "" && (s.saved.ID != id || s.saved.Version != version) {
		return nil, nil
	}
	return []domain.ReleaseTemplate{s.saved}, nil
}
func (s *templateHistory) PriorTemplate(context.Context, string, string) (*domain.ReleaseTemplate, error) {
	return nil, nil
}
func (s *templateHistory) RecordTemplate(_ context.Context, r domain.ReleaseTemplate, key, request string, decisions []string) (domain.ReleaseTemplate, error) {
	if len(decisions) < 4 || key == "" || request == "" {
		return domain.ReleaseTemplate{}, errors.New("missing evidence")
	}
	s.saved = r
	return r, nil
}

func TestReleaseTemplateAuthorityHistoryAndClosedCommands(t *testing.T) {
	viewer := &permissionViewer{}
	store := &templateHistory{}
	ledger := &mainline.Ledger{Store: store}
	h, err := NewHandler(viewer, newFakeWorkflow(t), Config{Readiness: func(context.Context) (devopsv1.Readiness, error) { return devopsv1.Readiness{}, nil }, SourceIngress: &fakeSourceIngress{}, RunControl: newFakeRunControl(t), Mainline: ledger})
	if err != nil {
		t.Fatal(err)
	}
	var pipelineFailure, errorEdit error
	viewer.check = func(q port.AuthorizationRequest, d *port.Authorization) error {
		d.DecisionID = string(q.Action) + "-" + q.Resource.ID
		switch q.Action {
		case iamv1.ActionDevOpsProjectRead, iamv1.ActionDevOpsReleaseEdit:
			if q.Resource.ID != "shop" || q.Resource.Kind != iamv1.ResourceDevOpsProject {
				t.Fatal("wrong project")
			}
			if q.Action == iamv1.ActionDevOpsReleaseEdit {
				return errorEdit
			}
		case iamv1.ActionDevOpsPipelineRead:
			if q.Resource.Kind != iamv1.ResourcePipeline {
				t.Fatal("wrong pipeline")
			}
			if q.Resource.ID == "tax" {
				return pipelineFailure
			}
		default:
			t.Fatal("unexpected authority", q.Action)
		}
		return nil
	}
	request := func(query, body string, want int) string {
		t.Helper()
		method := http.MethodGet
		if body != "" {
			method = http.MethodPost
		}
		req := httptest.NewRequest(method, "/v1/projects/shop/release-templates"+query, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer console")
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Idempotency-Key", "templates-01")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != want || w.Header().Get("Cache-Control") != "no-store" || want != 200 && strings.Contains(w.Body.String(), "security-team") {
			t.Fatalf("status=%d want=%d response=%s", w.Code, want, w.Body.String())
		}
		return w.Body.String()
	}
	const body = `{"name":"security-team","expectedVersion":0,"graph":{"planRequired":true,"nodes":[{"id":"a","kind":"VERIFY","pipelineId":"tax","x":0,"y":1},{"id":"b","kind":"VERIFY","pipelineId":"api","x":4,"y":7},{"id":"gate","kind":"APPROVAL","x":7,"y":3},{"id":"end","kind":"RELEASE","x":12,"y":3}],"edges":[{"from":"a","to":"gate"},{"from":"b","to":"gate"},{"from":"gate","to":"end"}]}}`
	request("?version=1", body, 400)
	for _, bad := range []string{`"templateId":null,`, `"actor":"other",`, `"name":"dup",`, `"expectedVersion":0,`, `"inputs":[],`, `"scope":{},`} {
		request("", "{"+bad+body[1:], 400)
	}
	for _, flag := range []string{"null", "false", "1"} {
		request("", strings.Replace(body, "true", flag, 1), 400)
	}
	for _, bad := range []string{"", `"x":null,`, `"x":0,"condition":"",`} {
		request("", strings.Replace(body, `"x":0,`, bad, 1), 400)
	}
	request("", strings.Replace(body, `"from":"a"`, `"from":"a","on":null`, 1), 400)
	errorEdit = port.ErrActionDenied
	request("", body, 403)
	errorEdit = nil
	pipelineFailure = port.ErrActionDenied
	request("", body, 403)
	pipelineFailure = nil
	request("", body, 200)
	query := "?templateId=" + string(store.saved.ID) + "&version=1"
	ref, err := json.Marshal(store.saved.Reference())
	draft := strings.Replace(body, `"name":"security-team"`, `"action":"SAVE","template":`+string(ref), 1)
	if err != nil || !releaseDocument([]byte(draft), &domain.ReleaseCommand{}) {
		t.Fatal("could not select an exact template revision", err)
	}
	for _, bad := range []string{
		strings.Replace(draft, string(ref), "null", 1),
		strings.Replace(draft, `"x":0,`, "", 1),
		strings.Replace(draft, `"templateId"`, `"name":"other","templateId"`, 1),
		strings.Replace(draft, `"version":1`, `"version":0`, 1),
		strings.Replace(draft, store.saved.Digest, "wrong", 1),
		`{"action":"ACTIVATE","expectedVersion":1,"template":` + string(ref) + `}`,
	} {
		if releaseDocument([]byte(bad), &domain.ReleaseCommand{}) {
			t.Fatal("accepted ambiguous template selection", bad)
		}
	}
	if !strings.Contains(request(query, "", 200), `"pipelineId":"tax"`) {
		t.Fatal("missing exact graph")
	}
	if s := request("", "", 200); !strings.Contains(s, "security-team") || strings.Contains(s, "pipelineId") {
		t.Fatal("expected only visible summaries")
	}
	for _, q := range []string{"?", "?version=1", "?templateId=" + string(store.saved.ID), query + "&version=1", query + "&extra=1", query + "x", query[:len(query)-1] + "0", query[:len(query)-1] + "01"} {
		request(q, "", 400)
	}
	request(query+"0", "", 403)
	pipelineFailure = port.ErrActionDenied
	if s := request("", "", 200); !strings.Contains(s, `"items":[]`) {
		t.Fatal("hidden template counted")
	}
	request(query, "", 403)
	updated := strings.Replace(body, `"expectedVersion":0`, `"expectedVersion":1,"templateId":"`+string(store.saved.ID)+`"`, 1)
	request("", strings.Replace(updated, "tax", "new", 1), 403)
	pipelineFailure = port.ErrAuthorizationUnavailable
	request("", "", 503)
	pipelineFailure = nil
	ledger.SalesClosed = true
	request("", body, 403)
	request(query, "", 200)
}
func TestProjectReleaseUsesOnlyIAMTenantAndRequiresCanonicalCommands(t *testing.T) {
	a := &fakeAuthorizer{}
	history := &releaseHistory{}
	calls := 0
	history.lookup = func(q iamv1.ResolveProjectActorsRequest) (iamv1.ProjectActors, error) {
		calls++
		if q.ProjectID != "shop" || q.ViewerDecisionID != "decision-authorized" || len(q.DecisionIDs) != 1 || q.DecisionIDs[0] != "saved" {
			t.Fatal("wrong receipt scope", q)
		}
		return iamv1.ProjectActors{TenantID: "tenant-authorized", ProjectID: "shop", ViewerDecisionID: q.ViewerDecisionID, Actors: []iamv1.ProjectActor{{ID: "user-authorized", DecisionID: "saved", Username: "operator"}}}, nil
	}
	h, err := NewHandler(a, newFakeWorkflow(t), Config{Readiness: func(context.Context) (devopsv1.Readiness, error) { return devopsv1.Readiness{}, nil }, SourceIngress: &fakeSourceIngress{}, RunControl: newFakeRunControl(t), Mainline: &mainline.Ledger{Store: history, Actors: history}})
	if err != nil {
		t.Fatal(err)
	}
	check := func(body, query string, key, spoof bool, want int) string {
		t.Helper()
		method := "GET"
		if body != "" {
			method = "POST"
		}
		request := httptest.NewRequest(method, "/v1/projects/shop/release-flow"+query, strings.NewReader(body))
		request.Header.Set("Authorization", "Bearer console")
		if body != "" {
			request.Header.Set("Content-Type", "application/json")
		}
		if key {
			request.Header.Set("Idempotency-Key", "edit-release")
		}
		if spoof {
			request.Header.Set("Matrix-Tenant-ID", "tenant-two")
		}
		response := httptest.NewRecorder()
		h.ServeHTTP(response, request)
		if response.Code != want || response.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("got %d %s want %d", response.Code, response.Body.String(), want)
		}
		return response.Body.String()
	}
	const draft = `{"action":"SAVE","expectedVersion":0,"graph":{"nodes":[{"id":"a","kind":"VERIFY","pipelineId":"tax","x":0,"y":1},{"id":"b","kind":"VERIFY","pipelineId":"freight","x":30,"y":20}],"edges":[]}}`
	check("", "?projectId=shop", false, false, 400)
	check("", "?actors=user-two", false, false, 400)
	check(strings.Replace(draft, `"action":`, `"actors":[{"id":"user-two"}],"action":`, 1), "", true, false, 400)
	check("", "", false, true, 400)
	check(draft, "", false, false, 400)
	check(strings.Replace(draft, `"x":0`, `"x":0,"shell":"other"`, 1), "", true, false, 400)
	check(strings.Replace(draft, `"nodes":`, `"planRequired":"true","nodes":`, 1), "", true, false, 400)
	check(strings.Replace(draft, `"action":`, `"planStatus":"OPEN","action":`, 1), "", true, false, 400)
	check(strings.Replace(draft, `"nodes":`, `"planRequired":false,"nodes":`, 1), "", true, false, 400)
	check(strings.Replace(draft, `"nodes":`, `"planRequired":null,"nodes":`, 1), "", true, false, 400)
	check(strings.Replace(draft, `"action":`, `"plan":null,"action":`, 1), "", true, false, 400)
	check(strings.Replace(draft, `"kind":"VERIFY"`, `"kind":"VERIFY","task":null`, 1), "", true, false, 400)
	check(strings.Replace(draft, `"action":`, `"planChecks":[],"action":`, 1), "", true, false, 400)
	check(strings.Replace(draft, `"action":`, `"teamTasks":null,"action":`, 1), "", true, false, 400)
	check(`{"action":"REPIN","reason":"update","expectedVersion":1,"teamTasks":[]}`, "", true, false, 400)
	const planned = `{"action":"START","expectedVersion":1,"inputs":[{"pipelineId":"a","runId":"aa"},{"pipelineId":"b","runId":"bb"}],"plan":{"release":"2027.1","opensAt":"2027-01-01T00:00:00Z","closesAt":"2027-01-02T00:00:00Z","requirements":[{"id":"checkout","version":2}]}}`
	if !releaseDocument([]byte(planned), &domain.ReleaseCommand{}) {
		t.Fatal("rejected UTC plan")
	}
	for _, v := range []string{"00.000Z", "00.0000000001Z", "00+00:00", "00+02:00"} {
		check(strings.Replace(planned, "00Z", v, 1), "", true, false, 400)
	}
	if a.calls != 0 {
		t.Fatal("ambiguous envelope reached IAM")
	}
	if got := check("", "", false, false, 200); !strings.Contains(got, `"candidates":[],"steps":[]`) || a.calls != 1 || a.request.Action != iamv1.ActionDevOpsProjectRead {
		t.Fatal("unbound empty graph", got)
	}
	if got := check(draft, "", true, false, 200); !strings.Contains(got, `"state":"DRAFT"`) || calls != 1 || !strings.Contains(got, `"actors":[{"id":"user-authorized","username":"operator"}]`) || a.calls != 6 || a.request.Action != iamv1.ActionDevOpsPipelineActivate {
		t.Fatal("missing per-pipeline checks", got)
	}
	check(`{"action":"ACTIVATE","expectedVersion":2}`, "", true, false, 409)
	check(`{"action":"APPROVE","expectedVersion":0}`, "", true, false, 400)
	check(`{"action":"ACTIVATE"}`, "", true, false, 400)
	check(`{"action":"START","expectedVersion":1,"inputs":[]}`, "", true, false, 400)
	if calls != 1 {
		t.Fatal("invalid command attempted actor lookup")
	}
	// A pre-projection version carries only IDs, including three roles held by the same user.
	history.flow = domain.ReleaseFlow{Project: "shop", Version: 7, State: "APPROVED", Graph: &domain.ReleaseGraph{Nodes: []domain.ReleaseNode{{ID: "a", Kind: "VERIFY", Pipeline: "freight"}, {ID: "b", Kind: "VERIFY", Pipeline: "tax"}}},
		Author: "user-authorized", ActivatedBy: "user-authorized", StartedBy: "user-authorized", ApprovedBy: "user-two"}
	result := iamv1.ProjectActors{TenantID: "tenant-authorized", ProjectID: "shop", ViewerDecisionID: "decision-authorized", Actors: []iamv1.ProjectActor{{ID: "user-two", DecisionID: "approved", Username: "reviewer"}, {ID: "user-authorized", DecisionID: "saved", Username: "operator"}}}
	history.lookup = func(q iamv1.ResolveProjectActorsRequest) (iamv1.ProjectActors, error) {
		calls++
		if len(q.DecisionIDs) != 2 || q.DecisionIDs[0] != "saved" || q.DecisionIDs[1] != "approved" {
			t.Fatal("expected only the two recorded actors", q)
		}
		return result, nil
	}
	got := check("", "", false, false, 200)
	if calls != 2 || !strings.Contains(got, `"actors":[{"id":"user-authorized","username":"operator"},{"id":"user-two","username":"reviewer"}]`) || strings.Contains(got, "decisionId") || !strings.Contains(got, `"approvedBy":"user-two"`) {
		t.Fatal("old receipt actors", got)
	}
	a.err = port.ErrPermissionDenied
	check("", "", false, false, 403)
	if calls != 2 {
		t.Fatal("lookup after denied read")
	}
	a.err = nil
	result.TenantID = "tenant-other"
	if got := check("", "", false, false, 200); strings.Contains(got, `"actors"`) {
		t.Fatal("cross tenant response", got)
	}
	result.TenantID = "tenant-authorized"
	result.Actors = result.Actors[:1]
	result.Actors[0].ID = "unrelated"
	if got := check("", "", false, false, 200); strings.Contains(got, `"actors"`) {
		t.Fatal("substituted subject", got)
	}
	history.lookup = func(iamv1.ResolveProjectActorsRequest) (iamv1.ProjectActors, error) {
		return iamv1.ProjectActors{}, context.DeadlineExceeded
	}
	history.flow = domain.ReleaseFlow{}
	if got := check(draft, "", true, false, 200); strings.Contains(got, `"actors"`) || !strings.Contains(got, `"author":"user-authorized"`) {
		t.Fatal("lost write receipt", got)
	}
}

type integrationEvidence struct {
	unsigned bool
	records  []mainline.IntegrationRecord
	workspaceRows
	input domain.IntegrationInput
	probe func() (domain.MergeObservation, error)
}

func (s *integrationEvidence) WithinMainline(_ context.Context, _ port.Authorization, fn func(mainline.Transaction, time.Time) error) error {
	return fn(s, time.Now())
}
func (s *integrationEvidence) Requirement(context.Context, string, uint64, string) (mainline.RequirementRecord, error) {
	return mainline.RequirementRecord{Item: domain.Requirement{RequirementSummary: domain.RequirementSummary{ID: "quote", Version: 3, State: "REVIEWED", Release: "spring"}, Owner: "author", Scope: devopsv1.ResourceScope{TenantID: "tenant-authorized"}, Project: "shop", Changes: []domain.RequirementChange{s.input.Change}}}, nil
}
func (s *integrationEvidence) IntegrationInputs(context.Context, []domain.RequirementChange) ([]domain.IntegrationInput, error) {
	return []domain.IntegrationInput{s.input}, nil
}
func (s *integrationEvidence) ExecutionOrigin(_ context.Context, c domain.RequirementChange) (domain.ExecutionOrigin, error) {
	if s.unsigned {
		return domain.ExecutionOrigin{RequirementChange: c, Status: "MISSING", Reason: "NO_SIGNATURE"}, nil
	}
	return domain.ExecutionOrigin{RequirementChange: c, Status: "PASSED", Reason: "VERIFIED", Mode: "SEQUENTIAL",
		Revision: c.InputDigest, Archive: c.InputDigest, Build: c.InputDigest, Check: c.InputDigest, Evidence: c.InputDigest, Attempt: 1, Signed: 1}, nil
}
func (s *integrationEvidence) IntegrationRecord(_ context.Context, _ domain.Requirement, key string) (mainline.IntegrationRecord, error) {
	for _, rec := range s.records {
		if rec.KeyDigest == key {
			return rec, nil
		}
	}
	if len(s.records) == 0 {
		return mainline.IntegrationRecord{}, nil
	}
	rec := s.records[len(s.records)-1]
	rec.KeyDigest = ""
	return rec, nil
}
func (s *integrationEvidence) SaveIntegrationRecord(_ context.Context, rec mainline.IntegrationRecord) error {
	s.records = append(s.records, rec)
	return nil
}
func (s *integrationEvidence) ObserveMerge(context.Context, domain.MergeProbe) (domain.MergeObservation, error) {
	return s.probe()
}

type releaseEvidence struct {
	*integrationEvidence
	member domain.Requirement
}

func (s *releaseEvidence) WithinMainline(_ context.Context, _ port.Authorization, fn func(mainline.Transaction, time.Time) error) error {
	return fn(s, time.Now())
}
func (s *releaseEvidence) PlanPolicy(ctx context.Context, project devopsv1.ResourceID, v *uint64, key string) (mainline.PlanPolicyRecord, error) {
	return (&planPolicies{}).PlanPolicy(ctx, project, v, key)
}
func (s *releaseEvidence) IntegrationMembers(_ context.Context, release string, limit int) ([]domain.Requirement, []domain.IntegrationDecision, error) {
	if release != s.member.Release {
		return nil, nil, nil
	}
	return []domain.Requirement{s.member}, []domain.IntegrationDecision{{}}, nil
}

type jointEvidence struct {
	duty  mainline.DutyRecord
	saved mainline.BaselineRecord

	proof func(domain.MergeProbe) (domain.MergeObservation, error)
	prior *domain.JointCheck
	*releaseEvidence
	inputs   []domain.IntegrationInput
	approval domain.IntegrationDecision
	recorded domain.JointPlan
	ids      []string
	key      string
}

func (s *jointEvidence) DutyRecord(context.Context, domain.DutyKey, uint64, string) (mainline.DutyRecord, error) {
	return s.duty, nil
}
func (s *jointEvidence) BaselineRecord(_ context.Context, k domain.DutyKey, version uint64, key string) (mainline.BaselineRecord, error) {
	r := s.saved
	if r.Baseline.DutyKey != k || version != 0 && r.Baseline.Version != version {
		return mainline.BaselineRecord{Baseline: domain.SourceBaseline{DutyKey: k}}, nil
	}
	if r.KeyDigest != key {
		r.KeyDigest = ""
	}
	return r, nil
}
func (s *jointEvidence) SaveBaseline(_ context.Context, r mainline.BaselineRecord) error {
	if s.saved.Baseline.Version != 0 {
		return errors.New("repeated seal")
	}
	s.saved = r
	return nil
}

func (s *jointEvidence) ObserveMerge(_ context.Context, q domain.MergeProbe) (domain.MergeObservation, error) {
	if q.VerifyCommit != "" && s.proof != nil {
		return s.proof(q)
	}
	return s.probe()
}

func (s *jointEvidence) WithinMainline(_ context.Context, _ port.Authorization, fn func(mainline.Transaction, time.Time) error) error {
	return fn(s, time.Now())
}
func (s *jointEvidence) IntegrationInputs(context.Context, []domain.RequirementChange) ([]domain.IntegrationInput, error) {
	return s.inputs, nil
}
func (s *jointEvidence) IntegrationMembers(context.Context, string, int) ([]domain.Requirement, []domain.IntegrationDecision, error) {
	return []domain.Requirement{s.member}, []domain.IntegrationDecision{s.approval}, nil
}
func (s *jointEvidence) JointCheck(_ context.Context, report domain.ReleaseIntegration, plan *domain.JointPlan, key string, ids []string) (*domain.JointCheck, error) {
	if plan == nil {
		if s.prior != nil && s.prior.Digest == report.JointDigest() && key == "" {
			return s.prior, nil
		}
		return nil, nil
	}
	s.recorded, s.ids, s.key = *plan, ids, key
	return &domain.JointCheck{Digest: plan.Digest, Host: plan.Sources[0].Run, Attempt: plan.Attempt, Status: "QUEUED", RequestedAt: time.Now().UTC()}, nil
}

func TestIntegrationJointRequiresEachReplayAndRechecksAfterReadingSources(t *testing.T) {
	scope := devopsv1.ResourceScope{TenantID: "tenant-authorized"}
	member := domain.Requirement{Scope: scope, Project: "shop", Owner: "author", RequirementSummary: domain.RequirementSummary{ID: "checkout", Title: "cart", Version: 2, Release: "spring", State: "REVIEWED"}}
	live := domain.MergeObservation{Head: strings.Repeat("a", 40), Base: strings.Repeat("b", 40), State: "OPEN", Mergeable: new(true), ReviewsSatisfied: true}
	store := &jointEvidence{releaseEvidence: &releaseEvidence{integrationEvidence: &integrationEvidence{probe: func() (domain.MergeObservation, error) { return live, nil }}, member: member}}
	for i, id := range []devopsv1.ResourceID{"freight", "checkout"} {
		digest := domain.ContentDigest([]byte(id))
		link := domain.RequirementChange{Run: devopsv1.ResourceID("pipeline-run-" + digest[7:55]), Pipeline: id, InputDigest: digest}
		store.member.Changes = append(store.member.Changes, link)
		store.inputs = append(store.inputs, domain.IntegrationInput{Change: link, Binding: id, SourceOrigin: "provider", Ready: true, Current: true, Head: live.Head, Base: live.Base, Check: devopsv1.PipelineRunSucceeded,
			Probe: domain.MergeProbe{Scope: scope, Number: uint64(i + 1), Binding: devopsv1.RepositoryBindingSpec{SourceConnectionID: "source", ExternalRepositoryID: id, TrustedDefaultBranch: "main"}},
			Trial: devopsv1.MergeTrial{Status: "PREPARED", MergeBase: strings.Repeat("c", 40), ArchiveDigest: digest}})
	}
	viewer := &permissionViewer{}
	ledger := &mainline.Ledger{Store: store, IntegrationReader: store}
	h, err := NewHandler(viewer, newFakeWorkflow(t), Config{Readiness: func(context.Context) (devopsv1.Readiness, error) { return devopsv1.Readiness{}, nil }, SourceIngress: &fakeSourceIngress{}, RunControl: newFakeRunControl(t), Mainline: ledger})
	if err != nil {
		t.Fatal(err)
	}
	cmd := domain.JointCommand{Release: "spring", Digest: domain.ContentDigest(nil), Host: store.inputs[1].Change.Run, Expected: new(uint64)}
	query := ""
	call := func(body any, key string, status int) domain.ReleaseIntegration {
		t.Helper()
		verb, path := "GET", "/v1/projects/shop/release-integration"
		var raw []byte
		if body != nil {
			verb = "POST"
			raw, _ = json.Marshal(body)
		} else {
			path += "?release=spring" + query
		}
		r := httptest.NewRequest(verb, path, strings.NewReader(string(raw)))
		if key != "" {
			r.Header.Set("Idempotency-Key", key)
		}
		if body != nil {
			r.Header.Set("Content-Type", "application/json")
		}
		r.Header.Set("Authorization", "Bearer console")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		var got domain.ReleaseIntegration
		if w.Code != status || status == 200 && json.Unmarshal(w.Body.Bytes(), &got) != nil || status != 200 && strings.Contains(w.Body.String(), "checkout") {
			t.Fatalf("expected %d got %d %s", status, w.Code, w.Body)
		}
		return got
	}
	call(cmd, "", 400)
	call(map[string]any{"digest": cmd.Digest, "hostRunId": cmd.Host, "release": "spring", "expectedAttempt": 0, "sources": []string{"x"}}, "try", 400)
	if viewer.calls != 0 {
		t.Fatal("invalid command reached IAM")
	}
	denyAction := iamv1.Action("")
	replays, failAt := 0, 0
	viewer.check = func(q port.AuthorizationRequest, d *port.Authorization) error {
		d.DecisionID = "joint-" + strconv.Itoa(viewer.calls)
		if q.Action == denyAction {
			return port.ErrActionDenied
		}
		if q.Action == iamv1.ActionDevOpsRunReplay && q.Resource.ID == string(store.inputs[0].Change.Run) {
			replays++
			if replays == failAt {
				return port.ErrActionDenied
			}
		}
		return nil
	}
	view := call(nil, "", 200)
	at := time.Now().UTC().Truncate(time.Microsecond)
	store.approval = domain.IntegrationDecision{Scope: scope, Project: "shop", ID: member.ID, RequirementVersion: member.Version, Release: "spring", Definition: 1,
		Entry: 1, Version: 2, Action: "APPROVE", Requester: "author", Actor: "reviewer", Reason: "checked", SubmittedAt: at, RecordedAt: at, ExpiresAt: at.Add(24 * time.Hour), Basis: view.Members[0].Basis}
	denyAction = iamv1.ActionDevOpsIntegrationTest
	view = call(nil, "", 200)
	if view.Status != "READY" || view.Joint != nil {
		t.Fatal("unexpected initial status", view.Status)
	}
	cmd.Digest = view.Digest
	call(cmd, "denied", 403)
	denyAction = ""
	for _, n := range []int{1, 2} {
		replays, failAt = 0, n
		call(cmd, "revoked", 403)
	}
	ledger.SalesClosed = true
	call(cmd, "closed", 403)
	ledger.SalesClosed = false
	stale := cmd
	stale.Digest = domain.ContentDigest(nil)
	call(stale, "stale", 409)
	if store.key != "" {
		t.Fatal("invalid request reached joint execution")
	}
	queued := call(cmd, "start", 200)
	if queued.Joint == nil || queued.Joint.Status != "QUEUED" || queued.Digest != cmd.Digest || len(store.ids) != 24 || store.key != domain.ContentDigest([]byte("start")) ||
		len(store.recorded.Sources) != 2 || store.recorded.Sources[0].Run != cmd.Host || store.recorded.Sources[1].Run != store.inputs[0].Change.Run {
		t.Fatal("incomplete authority or selection")
	}
	query = "&reconcile=bad"
	call(nil, "", 400)
	query = "&reconcile=" + view.Digest
	call(nil, "", 409)
	store.approval.RecordedAt = at.Add(-time.Minute)
	store.approval.SubmittedAt = store.approval.RecordedAt
	store.approval.ExpiresAt = store.approval.SubmittedAt.Add(24 * time.Hour)
	v := &store.inputs[0]
	v.Commit, v.FirstMergeEvent = strings.Repeat("d", 40), at
	v.MergeSeen, v.BaseMoved = true, true
	store.prior = &domain.JointCheck{Digest: view.Digest, Attempt: 1, Host: cmd.Host, Status: "PASSED", Test: "PASSED", Vet: "PASSED",
		Archive: domain.ContentDigest(nil), Receipt: domain.ContentDigest([]byte("receipt")), RequestedAt: at.Add(-20 * time.Second), CompletedAt: at.Add(-10 * time.Second)}
	reads := 0
	store.proof = func(probe domain.MergeProbe) (domain.MergeObservation, error) {
		reads++
		if probe.VerifyCommit != v.Commit || probe.Number != v.Probe.Number {
			t.Error("incorrect commit selected")
		}
		return domain.MergeObservation{State: "MERGED", Commit: v.Commit, Tip: v.Commit, Head: v.Head, Base: v.Base, ReviewsSatisfied: true, Archive: v.Trial.ArchiveDigest}, nil
	}
	query = ""
	partial := call(nil, "", 200)
	if reads != 0 || partial.Reconciliation != nil || partial.Joint != nil || partial.Status != "PARTIAL" {
		t.Fatal("implicit fetch or expired evidence")
	}
	query = "&reconcile=" + partial.Digest
	denyAction = iamv1.ActionDevOpsRepositoryBindingRead
	call(nil, "", 403)
	if reads != 0 {
		t.Fatal("merged source inspected before authorization")
	}
	denyAction = iamv1.ActionDevOpsRunReplay
	result := call(nil, "", 200)
	if result.Reconciliation == nil || result.Reconciliation.Status != "REMAINING" || result.Reconciliation.Prior == nil || reads != 1 || result.Joint != nil {
		t.Fatalf("read-only comparison: %+v", result.Reconciliation)
	}
	query = "&reconcile=" + cmd.Digest
	call(nil, "", 409)
	query = "&reconcile=" + partial.Digest
	store.proof = func(domain.MergeProbe) (domain.MergeObservation, error) {
		denyAction = iamv1.ActionDevOpsSourceConnectionRead
		return domain.MergeObservation{}, nil
	}
	call(nil, "", 403)
	t.Run("sealing and original history require independent authorization", func(t *testing.T) {
		const path = "/v1/projects/shop/release-baseline"
		const lane = "?release=spring&channel=NORMAL"
		send := func(body any, suffix, key string, want int) domain.SourceBaseline {
			t.Helper()
			verb := "GET"
			var data []byte
			if body != nil {
				verb = "POST"
				data, _ = json.Marshal(body)
			}
			req := httptest.NewRequest(verb, path+suffix, bytes.NewReader(data))
			if key != "" {
				req.Header.Set("Idempotency-Key", key)
			}
			if data != nil {
				req.Header.Set("Content-Type", "application/json")
			}
			req.Header.Set("Authorization", "Bearer console")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			var b domain.SourceBaseline
			if w.Code != want || w.Header().Get("Cache-Control") != "no-store" || want == 200 && json.Unmarshal(w.Body.Bytes(), &b) != nil || want != 200 && strings.Contains(w.Body.String(), "checkout") {
				t.Fatalf("want %d, received %d: %.280s", want, w.Code, w.Body)
			}
			return b
		}
		k := domain.DutyKey{Scope: scope, Project: "shop", Release: "spring", Channel: "NORMAL"}
		basis, e := k.Basis([]domain.RequirementSummary{store.member.RequirementSummary}, 20)
		if e != nil {
			t.Fatal(e)
		}
		keeper := "keeper"
		store.duty = mainline.DutyRecord{Decision: domain.DutyDecision{DutyKey: k, Version: 3, Active: &domain.DutyTerm{User: keeper, AssignedBy: "dispatcher", Digest: basis.Digest, ExpiresAt: at.Add(time.Hour)}}}
		revokeAfter := false
		viewer.check = func(q port.AuthorizationRequest, d *port.Authorization) error {
			d.Subject.ID = keeper
			d.DecisionID = "seal-" + strconv.Itoa(viewer.calls)
			if q.Action == denyAction || q.Action == iamv1.ActionDevOpsIntegrationSeal && revokeAfter {
				return port.ErrActionDenied
			}
			return nil
		}
		denyAction = ""
		seal := domain.SealCommand{Channel: k.Channel, Release: k.Release, ReportDigest: partial.Digest, DutyVersion: 3, Expected: new(uint64), Reason: "first batch", Receipt: store.prior.Receipt}
		for _, path := range []string{"", lane + "&tenantId=other", lane + "&version=0", lane + "&release=spring", lane + "&version=01"} {
			send(nil, path, "", 400)
		}
		send(nil, lane, "key", 400)
		send(seal, "", "", 400)
		send(seal, lane, "bad", 400)
		send(map[string]any{"actor": "keeper"}, "", "bad", 400)
		if initial := send(nil, lane, "", 200); initial.Version != 0 || initial.DutyKey != k {
			t.Fatal(initial)
		}
		send(nil, lane+"&version=1", "", 404)
		proof := func(probe domain.MergeProbe) (domain.MergeObservation, error) {
			v := store.inputs[probe.Number-1]
			return domain.MergeObservation{State: "MERGED", Commit: v.Commit, Tip: v.Commit, Head: v.Head, Base: v.Base, ReviewsSatisfied: true, Archive: v.Trial.ArchiveDigest}, nil
		}
		store.proof = proof
		send(seal, "", "partial", 409)
		v := &store.inputs[1]
		v.Commit, v.FirstMergeEvent = strings.Repeat("e", 40), at
		v.MergeSeen, v.BaseMoved = true, true
		query = ""
		merged := call(nil, "", 200)
		seal.ReportDigest = merged.Digest
		store.proof = func(domain.MergeProbe) (domain.MergeObservation, error) {
			t.Error("observed before authority")
			return domain.MergeObservation{}, nil
		}
		for _, a := range []iamv1.Action{iamv1.ActionDevOpsIntegrationDuty, iamv1.ActionDevOpsIntegrationSeal, iamv1.ActionDevOpsSourceConnectionRead, iamv1.ActionDevOpsRunRead} {
			denyAction = a
			send(seal, "", "denied", 403)
		}
		denyAction = ""
		ledger.SalesClosed = true
		send(seal, "", "closed", 403)
		ledger.SalesClosed = false
		keeper = "other"
		send(seal, "", "wrong-user", 403)
		keeper = "keeper"
		store.proof = func(probe domain.MergeProbe) (domain.MergeObservation, error) {
			if probe.Number == 1 {
				revokeAfter = true
			}
			return proof(probe)
		}
		send(seal, "", "revoked", 403)
		revokeAfter = false
		store.proof = func(probe domain.MergeProbe) (domain.MergeObservation, error) {
			if probe.Number == 1 {
				store.duty.Decision.Version++
			}
			return proof(probe)
		}
		send(seal, "", "handover", 409)
		store.duty.Decision.Version = 3
		store.proof = func(probe domain.MergeProbe) (domain.MergeObservation, error) {
			obs, _ := proof(probe)
			if probe.Number == 1 {
				obs.Tip = obs.Head
			}
			return obs, nil
		}
		send(seal, "", "drift", 409)
		store.proof = proof
		wrong := seal
		wrong.Receipt = domain.ContentDigest(nil)
		send(wrong, "", "wrong-receipt", 409)
		if store.saved.Baseline.Version != 0 {
			t.Fatal("persisted incomplete evidence")
		}
		denyAction = iamv1.ActionDevOpsRunReplay
		saved := send(seal, "", "one", 200)
		if !saved.Valid() || saved.Version != 1 || len(store.saved.Decisions) != 22 || saved.Actor != "keeper" || saved.Report.Items[1].Commit != v.Commit {
			t.Fatal("invalid baseline", saved)
		}
		store.proof = func(domain.MergeProbe) (domain.MergeObservation, error) {
			t.Error("read provider for history")
			return domain.MergeObservation{}, nil
		}
		store.inputs = nil
		if send(nil, lane+"&version=1", "", 200).Digest != saved.Digest || send(seal, "", "one", 200).Digest != saved.Digest {
			t.Fatal("lost original version")
		}
		seal.Reason = "new request"
		send(seal, "", "one", 409)
		send(nil, lane+"&version=2", "", 404)
		denyAction = iamv1.ActionDevOpsRepositoryBindingRead
		send(nil, lane, "", 403)
		seal.Reason = "first batch"
		send(seal, "", "one", 403)
	})
}

func TestIntegrationReleaseRechecksAllReadersAndExactMembership(t *testing.T) {
	viewer := &permissionViewer{}
	scope := devopsv1.ResourceScope{TenantID: "tenant-authorized"}
	input := domain.IntegrationInput{SourceOrigin: "server", Change: domain.RequirementChange{Pipeline: "freight", Run: "run-123", InputDigest: domain.ContentDigest([]byte("one"))},
		Probe:   domain.MergeProbe{Scope: scope, Number: 1, Binding: devopsv1.RepositoryBindingSpec{SourceConnectionID: "source", ExternalRepositoryID: "1", TrustedDefaultBranch: "main"}},
		Binding: "repo", Head: strings.Repeat("a", 40), Base: strings.Repeat("b", 40), Ready: true, Current: true, Check: devopsv1.PipelineRunSucceeded}
	store := &releaseEvidence{integrationEvidence: &integrationEvidence{input: input}, member: domain.Requirement{Scope: scope, Project: "shop", Owner: "author",
		RequirementSummary: domain.RequirementSummary{ID: "order", Title: "freight", Release: "spring", Version: 2, State: "REVIEWED"}, Changes: []domain.RequirementChange{input.Change}}}
	ledger := &mainline.Ledger{Store: store, IntegrationReader: store}
	h, err := NewHandler(viewer, newFakeWorkflow(t), Config{Readiness: func(context.Context) (devopsv1.Readiness, error) { return devopsv1.Readiness{}, nil }, SourceIngress: &fakeSourceIngress{}, RunControl: newFakeRunControl(t), Mainline: ledger})
	if err != nil {
		t.Fatal(err)
	}
	query := func(s string, want int, status string) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/v1/projects/shop/release-integration"+s, nil)
		req.Header.Set("Authorization", "Bearer console")
		resp := httptest.NewRecorder()
		h.ServeHTTP(resp, req)
		var out domain.ReleaseIntegration
		if resp.Code != want || resp.Header().Get("Cache-Control") != "no-store" ||
			(want != 200 && (strings.Contains(resp.Body.String(), "freight") || strings.Contains(resp.Body.String(), input.Head))) ||
			(want == 200 && (json.Unmarshal(resp.Body.Bytes(), &out) != nil || out.Status != status || (out.Digest != "") != (status != "EMPTY"))) {
			t.Fatalf("%s want %d %s got %d %s", s, want, status, resp.Code, resp.Body)
		}
	}
	const q = "?release=spring"
	for _, s := range []string{"", "?release=", "?release=%20spring", q + "&release=spring", q + "&tenantId=foreign", q + "&after=x", q + "&version=1", q + "&runId=123"} {
		query(s, 400, "")
	}
	if viewer.calls != 0 {
		t.Fatal("bad input reached IAM")
	}
	denied := true
	viewer.check = func(q port.AuthorizationRequest, d *port.Authorization) error {
		d.DecisionID = "release-" + strconv.Itoa(viewer.calls)
		if denied && q.Action == iamv1.ActionDevOpsRunRead {
			return port.ErrActionDenied
		}
		return nil
	}
	live := domain.MergeObservation{Head: input.Head, Base: input.Base, State: "OPEN", Mergeable: new(true), ReviewsSatisfied: true}
	store.probe = func() (domain.MergeObservation, error) { t.Error("queried inaccessible repository"); return live, nil }
	query(q, 403, "")
	query("?release=Spring", 200, "EMPTY")
	denied = false
	store.probe = func() (domain.MergeObservation, error) { denied = true; return live, nil }
	query(q, 403, "")
	denied = false
	store.probe = func() (domain.MergeObservation, error) { store.member.Version++; return live, nil }
	query(q, 409, "")
	store.probe = func() (domain.MergeObservation, error) { store.input.BaseMoved = true; return live, nil }
	query(q, 409, "")
	store.input = input
	store.probe = func() (domain.MergeObservation, error) { return live, nil }
	query(q, 200, "BLOCKED")
	store.probe = func() (domain.MergeObservation, error) { store.member.Release = "next"; return live, nil }
	query(q, 409, "")
	query(q, 200, "EMPTY")
}

func TestWorkflowVerificationRequiresOneExactSelectorOrCommand(t *testing.T) {
	viewer := &permissionViewer{}
	h, err := NewHandler(viewer, newFakeWorkflow(t), Config{Readiness: func(context.Context) (devopsv1.Readiness, error) { return devopsv1.Readiness{}, nil }, SourceIngress: &fakeSourceIngress{}, RunControl: newFakeRunControl(t)})
	if err != nil {
		t.Fatal(err)
	}
	const endpoint = "/v1/projects/shop/requirements/quote/verifications"
	reject := func(method, path, body, key string, want int) {
		t.Helper()
		r := httptest.NewRequest(method, endpoint+path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer console")
		if method == "POST" {
			r.Header.Set("Content-Type", "application/json")
		}
		if key != "" {
			r.Header.Set("Idempotency-Key", key)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want || w.Header().Get("Cache-Control") != "no-store" || viewer.calls != 0 {
			t.Fatalf("unexpected verification %s %s: %d, authorization calls=%d", method, path, w.Code, viewer.calls)
		}
	}
	const q = "?version=3&item=1"
	for _, suffix := range []string{"", "?", "?item=1", "?version=0&item=1", "?version=1", "?version=3&item=9", q + "&item=2", q + "&entry=0", q + "&entry=01", q + "&entry=2&entry=3", q + "&source=other", q + "&entry=9007199254740992"} {
		reject("GET", suffix, "", "", 400)
	}
	reject("GET", q, "", "write", 400)
	reject("GET", q, "{}", "", 400)
	reject("PATCH", q, "", "", 405)
	ok := `{"requirementVersion":3,"itemOrdinal":1,"expectedEntry":0,"basisDigest":"` + domain.ContentDigest([]byte("basis")) + `"}`
	reject("POST", "", ok, "", 400)
	reject("POST", q, ok, "key", 400)
	for _, raw := range []string{
		strings.Replace(ok, `"expectedEntry":0,`, "", 1),
		strings.Replace(ok, `"expectedEntry":0`, `"expectedEntry":null`, 1),
		strings.Replace(ok, `"itemOrdinal":1`, `"itemOrdinal":1,"itemOrdinal":2`, 1),
		strings.Replace(ok, `"itemOrdinal":1`, `"itemOrdinal":0`, 1),
		strings.Replace(ok, `"itemOrdinal":1`, `"itemOrdinal":1,"runId":"other"`, 1),
		strings.Replace(ok, `"expectedEntry":0`, `"expectedEntry":9007199254740991`, 1),
		strings.Replace(ok, "sha256:", "other:", 1),
	} {
		reject("POST", "", raw, "key", 400)
	}
}

func TestIntegrationChecksScopeBeforeAndAfterProviderIO(t *testing.T) {
	viewer := &permissionViewer{}
	evidence := &integrationEvidence{input: domain.IntegrationInput{
		Change:  domain.RequirementChange{Pipeline: "freight", Run: "run-123", InputDigest: domain.ContentDigest([]byte("secret"))},
		Probe:   domain.MergeProbe{Binding: devopsv1.RepositoryBindingSpec{SourceConnectionID: "source"}, Number: 1},
		Binding: "repo-freight", Head: strings.Repeat("a", 40), Base: strings.Repeat("b", 40), Ready: true, Current: true, Check: devopsv1.PipelineRunSucceeded}}
	ledger := &mainline.Ledger{Store: evidence}
	h, err := NewHandler(viewer, newFakeWorkflow(t), Config{Readiness: func(context.Context) (devopsv1.Readiness, error) { return devopsv1.Readiness{}, nil }, SourceIngress: &fakeSourceIngress{}, RunControl: newFakeRunControl(t), Mainline: ledger})
	if err != nil {
		t.Fatal(err)
	}
	query := func(suffix string, want int, item string) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/v1/projects/shop/requirements/quote/integration"+suffix, nil)
		req.Header.Set("Authorization", "Bearer console")
		resp := httptest.NewRecorder()
		h.ServeHTTP(resp, req)
		if resp.Code != want || resp.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s expected uncached %d, got %d", suffix, want, resp.Code)
		}
		if want != http.StatusOK {
			for _, key := range []string{"workflow", "freight", evidence.input.Head} {
				if strings.Contains(resp.Body.String(), key) {
					t.Fatalf("returned integration evidence on status %d", want)
				}
			}
			return
		}
		var out domain.IntegrationReview
		if json.Unmarshal(resp.Body.Bytes(), &out) != nil || len(out.Items) != 1 || out.Items[0].Status != item ||
			(out.Status == "CHECKED") != (item == "CHECKED") || len(out.Workflow.Nodes) != 7 ||
			!slices.ContainsFunc(out.Workflow.Nodes, func(n domain.AdmissionNode) bool {
				return n.Kind == "SOURCE_CHECK" && n.State == item && n.ItemOrdinal == 1
			}) {
			t.Fatalf("%s expected %s with its source check, got %s", suffix, item, resp.Body.String())
		}
	}
	for _, bad := range []string{"", "?version=0", "?version=03", "?version=3&tenantId=other", "?version=3&version=3", "?version=3&url=other"} {
		query(bad, 400, "")
	}
	if viewer.calls != 0 {
		t.Fatal("invalid selector reached IAM")
	}
	blocked := false
	viewer.check = func(q port.AuthorizationRequest, d *port.Authorization) error {
		d.DecisionID = "decision-" + strconv.Itoa(viewer.calls)
		if q.Action == iamv1.ActionDevOpsSourceConnectionRead && blocked {
			return port.ErrActionDenied
		}
		return nil
	}
	query("?version=2", 409, "")
	const latest = "?version=3"
	query(latest, 200, "UNVERIFIED")
	ledger.IntegrationReader = evidence
	yes := true
	live := domain.MergeObservation{Head: evidence.input.Head, Base: evidence.input.Base, State: "OPEN", Mergeable: &yes, ReviewsSatisfied: true}
	blocked = true
	evidence.probe = func() (domain.MergeObservation, error) { t.Error("probe before authorization"); return live, nil }
	query(latest, 403, "")
	blocked = false
	evidence.probe = func() (domain.MergeObservation, error) { blocked = true; return live, nil }
	query(latest, 403, "")
	blocked = false
	evidence.probe = func() (domain.MergeObservation, error) { return live, context.DeadlineExceeded }
	query(latest, 200, "UNVERIFIED")
	evidence.probe = func() (domain.MergeObservation, error) { return live, nil }
	query(latest, 200, "CHECKED")
	evidence.probe = func() (domain.MergeObservation, error) { evidence.input.BaseMoved = true; return live, nil }
	query(latest, 409, "")
	evidence.input.BaseMoved = false
	evidence.probe = func() (domain.MergeObservation, error) { return live, nil }
	endpoint := "/v1/projects/shop/requirements/quote/integration"
	report := func() domain.IntegrationStage {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, endpoint+latest, nil)
		req.Header.Set("Authorization", "Bearer console")
		resp := httptest.NewRecorder()
		h.ServeHTTP(resp, req)
		var v domain.IntegrationReview
		if resp.Code != 200 || json.Unmarshal(resp.Body.Bytes(), &v) != nil || v.Admission == nil {
			t.Fatal("missing stage", resp.Code)
		}
		return *v.Admission
	}
	actor := "editor"
	denied := false
	viewer.check = func(q port.AuthorizationRequest, d *port.Authorization) error {
		d.DecisionID = "decision-" + strconv.Itoa(viewer.calls)
		d.Subject.ID = actor
		if q.Action == iamv1.ActionDevOpsRequirementReview && denied {
			return port.ErrActionDenied
		}
		return nil
	}
	send := func(body any, key string, status int) domain.IntegrationDecision {
		t.Helper()
		req := jsonRequest(t, http.MethodPost, endpoint, body)
		req.Header.Set("Authorization", "Bearer console")
		if key != "" {
			req.Header.Set("Idempotency-Key", key)
		}
		resp := httptest.NewRecorder()
		h.ServeHTTP(resp, req)
		var reply domain.IntegrationDecision
		if resp.Code != status || (status == 200 && (json.Unmarshal(resp.Body.Bytes(), &reply) != nil || reply.Actor != actor)) ||
			(status != 200 && strings.Contains(resp.Body.String(), "spring")) {
			t.Fatalf("expected %d got %d %s", status, resp.Code, resp.Body.String())
		}
		return reply
	}
	first := report()
	if first.Status != "READY" || first.Last != nil || !first.CanSubmit {
		t.Fatal(first)
	}
	zero, one := uint64(0), uint64(1)
	apply := domain.IntegrationCommand{Action: "SUBMIT", RequirementVersion: 3, Expected: &zero, Basis: first.Basis, Reason: "review spring"}
	send(apply, "", 400)
	send(map[string]any{"action": "SUBMIT", "requirementVersion": 3, "expectedVersion": 0, "basisDigest": first.Basis, "reason": apply.Reason, "skip": true}, "invalid-field", 400)
	send(map[string]any{"action": "SUBMIT", "requirementVersion": 3, "basisDigest": first.Basis, "reason": apply.Reason}, "missing", 400)
	ledger.SalesClosed = true
	send(apply, "before", 403)
	ledger.SalesClosed = false
	d := send(apply, "entry", 200)
	if d.Entry != 1 || d.Version != 1 || d.Action != "SUBMIT" || len(evidence.records) != 1 || len(evidence.records[0].Decisions) != 14 || len(evidence.records[0].Evidence) != 1 {
		t.Fatal("incomplete entry")
	}
	evidence.probe = func() (domain.MergeObservation, error) { t.Error("repeated provider call"); return live, nil }
	if send(apply, "entry", 200) != d {
		t.Fatal("lost receipt")
	}
	changed := apply
	changed.Reason = "another"
	send(changed, "entry", 409)
	actor = "reviewer"
	if d.Definition != 2 || d.ProvenanceStatus != "PASSED" || d.ProvenanceDigest == "" {
		t.Fatal("no independent provenance", d)
	}
	accept := domain.IntegrationCommand{Action: "APPROVE", RequirementVersion: 3, Expected: &one, Basis: d.Basis, Reason: "confirmed", ProvenanceDigest: d.ProvenanceDigest}
	denied = true
	send(accept, "review", 403)
	denied = false
	evidence.probe = func() (domain.MergeObservation, error) { denied = true; return live, nil }
	send(accept, "review", 403)
	denied = false
	evidence.probe = func() (domain.MergeObservation, error) { o := live; o.Base = strings.Repeat("c", 40); return o, nil }
	send(accept, "review", 409)
	if v := report(); v.Status != "CHANGED" || v.Last.Version != 1 {
		t.Fatal("lost original request")
	}
	evidence.probe = func() (domain.MergeObservation, error) { return live, nil }
	actor = "editor"
	send(accept, "review", 403)
	actor = "reviewer"
	lost := accept
	lost.ProvenanceDigest = ""
	send(lost, "missing-report", 409)
	lost.ProvenanceDigest = domain.ContentDigest([]byte("stale report"))
	send(lost, "stale-report", 409)
	lost.Action = "RETURN"
	send(lost, "misplaced-report", 400)
	accepted := send(accept, "review", 200)
	if v := report(); v.Status != "APPROVED" || v.Last.Version != 2 || accepted.Action != "APPROVE" || accepted.Entry != 1 {
		t.Fatal("missing review")
	}
	denied = true
	send(accept, "review", 403)
	denied = false
	actor = "editor"
	if send(apply, "entry", 200) != d || len(evidence.records) != 2 {
		t.Fatal("late retry resubmitted")
	}
	if withdrawn := send(domain.IntegrationCommand{Action: "CANCEL", Expected: &accepted.Version, Basis: d.Basis, Reason: "hold", RequirementVersion: 3}, "cancel", 200); withdrawn.Version != 3 || report().Status != "CANCELLED" {
		t.Fatal("cancel failed")
	}
	evidence.unsigned = true
	three := uint64(3)
	apply.Expected = &three
	unsignedEntry := send(apply, "unsigned-entry", 200)
	if unsignedEntry.ProvenanceStatus != "MISSING" || unsignedEntry.Entry != 4 || report().Status != "PROVENANCE_BLOCKED" {
		t.Fatal("unsigned evidence enabled approval", unsignedEntry)
	}
	evidence.unsigned = false
	actor = "reviewer"
	accept.Expected = &unsignedEntry.Version
	accept.ProvenanceDigest = unsignedEntry.ProvenanceDigest
	send(accept, "unconfirmed", 409)
	accept.Action, accept.ProvenanceDigest = "RETURN", ""
	if ret := send(accept, "deny-unconfirmed", 200); ret.ProvenanceDigest != unsignedEntry.ProvenanceDigest || report().Status != "RETURNED" {
		t.Fatal("cannot return a missing origin")
	}

}

type dutyStore struct {
	planPolicies
	entry mainline.DutyRecord
}

func (s *dutyStore) WithinMainline(_ context.Context, _ port.Authorization, fn func(mainline.Transaction, time.Time) error) error {
	return fn(s, time.Date(2027, 1, 10, 1, 0, 0, 0, time.UTC))
}
func (s *dutyStore) DutyRecord(_ context.Context, k domain.DutyKey, v uint64, hash string) (mainline.DutyRecord, error) {
	entry := s.entry
	if entry.Decision.DutyKey != k || v != 0 && entry.Decision.Version != v {
		return mainline.DutyRecord{Decision: domain.DutyDecision{DutyKey: k}}, nil
	}
	if entry.KeyDigest != hash {
		entry.KeyDigest = ""
	}
	return entry, nil
}
func (s *dutyStore) SaveDutyRecord(_ context.Context, r mainline.DutyRecord) error {
	s.entry = r
	return nil
}
func (s *dutyStore) Requirements(_ context.Context, _ string, q mainline.RequirementFilter, _ int) ([]domain.RequirementSummary, error) {
	return []domain.RequirementSummary{{ID: "r1", Title: "freight", Release: q.Release, Version: 1, State: "DRAFT"}}, nil
}
func TestDutyChecksEachGrantAndNeverAcceptsAnActorFromHTTP(t *testing.T) {
	viewer := &permissionViewer{}
	store := &dutyStore{}
	ledger := &mainline.Ledger{Store: store}
	h, err := NewHandler(viewer, newFakeWorkflow(t), Config{Readiness: func(context.Context) (devopsv1.Readiness, error) { return devopsv1.Readiness{}, nil }, SourceIngress: &fakeSourceIngress{}, RunControl: newFakeRunControl(t), Mainline: ledger})
	if err != nil {
		t.Fatal(err)
	}
	user := "first"
	var deny iamv1.Action
	viewer.check = func(q port.AuthorizationRequest, d *port.Authorization) error {
		d.DecisionID = "duty-" + strconv.Itoa(viewer.calls)
		d.Subject.ID = user
		if q.Action == deny {
			return port.ErrActionDenied
		}
		switch q.Action {
		case iamv1.ActionDevOpsProjectRead, iamv1.ActionDevOpsRequirementRead, iamv1.ActionDevOpsIntegrationDuty, iamv1.ActionDevOpsIntegrationAssign:
		default:
			t.Fatalf("unexpected grant %s", q.Action)
		}
		return nil
	}
	request := func(query, body, key string, want int) string {
		t.Helper()
		method := http.MethodGet
		if body != "" {
			method = http.MethodPost
		}
		req := httptest.NewRequest(method, "/v1/projects/shop/release-duty"+query, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer console")
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if key != "" {
			req.Header.Set("Idempotency-Key", key)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		data := w.Body.String()
		if w.Code != want || w.Header().Get("Cache-Control") != "no-store" || want != 200 && (strings.Contains(data, "freight") || strings.Contains(data, "rotation")) || strings.Contains(data, "decisionIds") {
			t.Fatalf("%s wanted %d got %d %s", query, want, w.Code, data)
		}
		return data
	}
	const q = "?release=spring&channel=NORMAL"
	for _, bad := range []string{"", "?release=spring", "?channel=HOTFIX", "?channel=other&release=spring", q + "&tenantId=x", q + "&release=spring", q + "&version=0", q + "&version=03", q + "&version=1&version=1"} {
		request(bad, "", "", 400)
	}
	request(q, "", "duty-test", 400)
	if viewer.calls != 0 {
		t.Fatal("invalid scope reached IAM")
	}
	deny = iamv1.ActionDevOpsRequirementRead
	request(q, "", "", 403)
	deny = ""
	var v mainline.DutyView
	if json.Unmarshal([]byte(request(q, "", "", 200)), &v) != nil || v.Version != 0 || v.ActiveStatus != "VACANT" || v.Digest == "" {
		t.Fatal(v)
	}
	request(q+"&version=1", "", "", 404)
	cmd := `{"release":"spring","channel":"NORMAL","reason":"rotation","action":"REQUEST","expectedVersion":0,"basisDigest":"` + v.Digest + `","expiresAt":"2027-01-11T00:00:00Z"}`
	for _, invalid := range []string{strings.Replace(cmd, "Z", " +00:00", 1), strings.Replace(cmd, "00Z", "00.000Z", 1), cmd[:len(cmd)-1] + `,"user":"foreign"}`, cmd[:len(cmd)-1] + `,"expectedVersion":1}`, strings.Replace(cmd, `"expectedVersion":0`, `"expectedVersion":null`, 1)} {
		request("", invalid, "duty-test", 400)
	}
	request(q, cmd, "duty-test", 400)
	deny = iamv1.ActionDevOpsIntegrationDuty
	request("", cmd, "duty-test", 403)
	deny = ""
	saved := request("", cmd, "duty-test", 200)
	if d := store.entry; d.Decision.Actor != user || !strings.Contains(saved, `"user":"first"`) || len(d.Decisions) != 3 {
		t.Fatal("incomplete duty evidence")
	}
	deny = iamv1.ActionDevOpsIntegrationDuty
	request("", cmd, "duty-test", 403)
	deny = ""
	if request("", cmd, "duty-test", 200) != saved {
		t.Fatal("lost duty receipt")
	}
	request("", cmd, "duty-next", 409)
	assign := `{"release":"spring","channel":"NORMAL","reason":"rotation","action":"ASSIGN","expectedVersion":1,"basisDigest":"` + v.Digest + `"}`
	request("", assign, "duty-assignment", 403)
	user = "other"
	deny = iamv1.ActionDevOpsIntegrationAssign
	request("", assign, "duty-assignment", 403)
	deny = ""
	request("", assign, "duty-assignment", 200)
	if got := request(q, "", "", 200); !strings.Contains(got, `"pendingStatus":"ASSIGNED"`) || !strings.Contains(got, `"assignedBy":"other"`) {
		t.Fatal(got)
	}
}

func (s *releaseEvidence) ScheduledMembers(_ context.Context, release string, _ int) ([]mainline.RequirementRecord, error) {
	if s.member.Release == release {
		return []mainline.RequirementRecord{{Item: s.member}}, nil
	}
	return nil, nil
}
func (*releaseEvidence) LastPlannedBatch(context.Context, string) (mainline.BatchRecord, error) {
	return mainline.BatchRecord{}, nil
}
func (*releaseEvidence) ReleaseSchedules(_ context.Context, after string, limit int) ([]domain.ReleaseSchedule, error) {
	var items []domain.ReleaseSchedule
	for _, v := range "abcdefghijklmnopqrstu" {
		if string(v) > after && len(items) < limit {
			items = append(items, domain.ReleaseSchedule{Release: string(v), Total: 1, First: time.Unix(1, 0), Last: time.Unix(1, 0)})
		}
	}
	return items, nil
}
func TestReleaseSchedulesRejectInvalidQueriesAndRacingReaders(t *testing.T) {
	viewer := &permissionViewer{}
	store := &releaseEvidence{integrationEvidence: &integrationEvidence{}, member: domain.Requirement{
		Scope: devopsv1.ResourceScope{TenantID: "tenant-authorized"}, Project: "shop", RequirementSummary: domain.RequirementSummary{ID: "order", Version: 2, Release: "winter + delivery", State: "REVIEWED"},
		Changes: []domain.RequirementChange{{Run: "run-a", Pipeline: "cart", InputDigest: domain.ContentDigest([]byte("a"))}}}}
	h, err := NewHandler(viewer, newFakeWorkflow(t), Config{Readiness: func(context.Context) (devopsv1.Readiness, error) { return devopsv1.Readiness{}, nil }, SourceIngress: &fakeSourceIngress{}, RunControl: newFakeRunControl(t), Mainline: &mainline.Ledger{Store: store}})
	if err != nil {
		t.Fatal(err)
	}
	read := func(path string, want int) string {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/v1/projects/shop/release-"+path, nil)
		req.Header.Set("Authorization", "Bearer console")
		resp := httptest.NewRecorder()
		h.ServeHTTP(resp, req)
		if resp.Code != want || resp.Header().Get("Cache-Control") != "no-store" || want != 200 && strings.Contains(resp.Body.String(), "order") {
			t.Fatalf("%s: got %d %s", path, resp.Code, resp.Body)
		}
		return resp.Body.String()
	}
	for _, path := range []string{"plans?after=", "plans?release=x", "plans?after=x&after=y", "progress", "progress?release=x&release=y", "progress?release=x&projectId=other", "progress?release=%20x"} {
		read(path, 400)
	}
	if viewer.calls != 0 {
		t.Fatal("invalid input reached IAM")
	}
	deny := true
	viewer.check = func(q port.AuthorizationRequest, d *port.Authorization) error {
		d.DecisionID = "read-" + strconv.Itoa(viewer.calls)
		if q.Action == iamv1.ActionDevOpsRunRead {
			if deny {
				return port.ErrActionDenied
			}
			store.member.Version++
		}
		return nil
	}
	var page mainline.ReleaseSchedules
	if json.Unmarshal([]byte(read("plans", 200)), &page) != nil || len(page.Items) != 20 || page.Next == "" {
		t.Fatal("missing continuation")
	}
	read("plans?after="+page.Next+"0", 400)
	var last mainline.ReleaseSchedules
	if json.Unmarshal([]byte(read("plans?after="+page.Next, 200)), &last) != nil || len(last.Items) != 1 || last.Items[0].Release != "u" || last.Next != "" {
		t.Fatal("release cursor")
	}
	read("progress?release=other", 200)
	const path = "progress?release=winter+%2B+delivery"
	read(path, 403)
	deny = false
	read(path, 409)
}
