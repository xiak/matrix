package nethttp

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	installationv1 "github.com/xiak/matrix/api/installation/v1"
	"github.com/xiak/matrix/app/service/installation/internal/productdiscovery"
)

const testRequestID = "request-0123456789abcdef0123456789abcdef"

func TestHandlerServesAuthorizedInstalledProducts(t *testing.T) {
	workflow := &fakeWorkflow{list: validList()}
	request := httptest.NewRequest(http.MethodGet, "/v1/installed-products", nil)
	request.Header.Set("Authorization", "Bearer user-session")
	response := httptest.NewRecorder()
	newTestHandler(t, workflow).ServeHTTP(response, request)
	if response.Code != http.StatusOK ||
		response.Header().Get("Matrix-Request-ID") != testRequestID ||
		response.Header().Get("Content-Security-Policy") == "" {
		t.Fatalf("installed-product response = %d headers=%v", response.Code, response.Header())
	}
	var result installationv1.InstalledProductList
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil ||
		installationv1.ValidateInstalledProductList(result) != nil {
		t.Fatalf("installed-product body = %s / %v", response.Body.String(), err)
	}
	if workflow.credential != "Bearer user-session" || workflow.requestID != testRequestID {
		t.Fatalf("workflow authority input = %q / %q", workflow.credential, workflow.requestID)
	}
}

func TestHandlerReturnsExplicitEmptyCatalog(t *testing.T) {
	list := validList()
	list.Products = []installationv1.InstalledProduct{}
	workflow := &fakeWorkflow{list: list}
	request := httptest.NewRequest(http.MethodGet, "/v1/installed-products", nil)
	request.Header.Set("Authorization", "Bearer user-session")
	response := httptest.NewRecorder()
	newTestHandler(t, workflow).ServeHTTP(response, request)
	var result installationv1.InstalledProductList
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &result) != nil ||
		result.Products == nil || len(result.Products) != 0 || result.ReleaseID != list.ReleaseID ||
		workflow.credential != "Bearer user-session" {
		t.Fatalf("empty installed-product response = %d %s", response.Code, response.Body.String())
	}
}

func TestHandlerRejectsMissingAuthorityQueryAndBody(t *testing.T) {
	tests := []struct {
		name   string
		target string
		body   string
		status int
	}{
		{name: "missing credential", target: "/v1/installed-products", status: http.StatusUnauthorized},
		{name: "query", target: "/v1/installed-products?tenant=forged", status: http.StatusBadRequest},
		{name: "body", target: "/v1/installed-products", body: "{}", status: http.StatusBadRequest},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var body *strings.Reader
			if test.body != "" {
				body = strings.NewReader(test.body)
			} else {
				body = strings.NewReader("")
			}
			request := httptest.NewRequest(http.MethodGet, test.target, body)
			if test.name != "missing credential" {
				request.Header.Set("Authorization", "Bearer user-session")
			}
			response := httptest.NewRecorder()
			newTestHandler(t, &fakeWorkflow{list: validList()}).ServeHTTP(response, request)
			if response.Code != test.status {
				t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
			}
		})
	}
}

func TestHandlerNormalizesWorkflowErrorsWithoutNativeText(t *testing.T) {
	tests := []struct {
		err    error
		status int
	}{
		{err: productdiscovery.ErrUnauthenticated, status: http.StatusUnauthorized},
		{err: productdiscovery.ErrPermissionDenied, status: http.StatusForbidden},
		{err: errors.New("native secret-bearing failure"), status: http.StatusServiceUnavailable},
	}
	for _, test := range tests {
		workflow := &fakeWorkflow{err: test.err}
		request := httptest.NewRequest(http.MethodGet, "/v1/installed-products", nil)
		request.Header.Set("Authorization", "Bearer user-session")
		response := httptest.NewRecorder()
		newTestHandler(t, workflow).ServeHTTP(response, request)
		if response.Code != test.status ||
			strings.Contains(response.Body.String(), "native") ||
			strings.Contains(response.Body.String(), "secret-bearing") {
			t.Fatalf("normalized response=%d body=%s", response.Code, response.Body.String())
		}
	}
}

func TestSourceIngressPassesOnlyProviderAuthenticationToInstalledDevOps(t *testing.T) {
	var services []installationv1.InstalledService
	var paused []installationv1.InstalledService
	gate := &handler{config: Config{NewRequestID: randomRequestID, Directory: func() (productdiscovery.Directory, error) {
		return productdiscovery.Directory{Services: services, PausedServices: paused}, nil
	}}}
	calls := 0
	const payload = "{\n \"action\" : \"opened\" }"
	api := gate.serviceGateway(executionTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Host != "devops-api:8080" || r.URL.Path != "/v1/source-ingress/tenant/connection" || r.Header.Get("X-Gitea-Signature") != "signature" ||
			r.Header.Get("Content-Type") != "application/json" || r.Header.Get("X-Gitea-Delivery") != "delivery" ||
			r.Header.Get("X-Gitea-Event") != "pull_request" || r.Header.Get("X-Gitea-Token") != "" ||
			r.Header.Get("X-Hub-Signature-256") != "" || r.Header.Get("Authorization") != "" ||
			r.Header.Get("Cookie") != "" || r.Header.Get("Matrix-Subject-Credential") != "" || r.Header.Get("X-Tenant-ID") != "" {
			t.Fatal("invalid webhook authority")
		}
		if body, err := io.ReadAll(r.Body); err != nil || string(body) != payload {
			t.Fatal("changed signed body")
		}
		return &http.Response{StatusCode: 204, Header: http.Header{}, Body: http.NoBody}, nil
	}))
	send := func(auth string, want int, encoding ...string) {
		req := httptest.NewRequest("POST", "/devops/v1/source-ingress/tenant/connection", strings.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Gitea-Event", "pull_request")
		req.Header.Set("X-Gitea-Delivery", "delivery")
		req.Header.Set("X-Gitea-Token", "skip")
		req.Header.Set("X-Hub-Signature-256", "compat")
		req.Header.Set("Cookie", "platform=private")
		req.Header.Set("Matrix-Subject-Credential", "user")
		req.Header.Set("X-Tenant-ID", "spoof")
		req.Header.Set("X-Gitea-Signature", "signature")
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		for _, e := range encoding {
			req.Header.Add("Content-Encoding", e)
		}
		w := httptest.NewRecorder()
		api.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("response %d want %d", w.Code, want)
		}
	}
	services = []installationv1.InstalledService{{ID: "redis", Version: "v1.3.0"}}
	send("", 404)
	paused = []installationv1.InstalledService{{ID: "devops", Version: "v1.2.0"}}
	send("", 503)
	paused = nil
	services[0].ID = "devops"
	send("Bearer user", 400)
	send("", 400, "", "gzip")
	send("", 204)
	if calls != 1 {
		t.Fatal("unadmitted source event forwarded")
	}
}

func TestHandlerReadinessUsesWorkflowState(t *testing.T) {
	for name, state := range map[string]installationv1.ReadinessState{
		"ready":     installationv1.ReadinessReady,
		"not-ready": installationv1.ReadinessNotReady,
	} {
		t.Run(name, func(t *testing.T) {
			readiness := installationv1.Readiness{
				APIVersion: installationv1.APIVersion,
				Kind:       "Readiness",
				State:      state,
				CheckedAt:  testTime(),
			}
			want := http.StatusServiceUnavailable
			if state == installationv1.ReadinessReady {
				readiness.ReleaseID = "matrix-v0.1.0-0123456789ab"
				want = http.StatusOK
			}
			response := httptest.NewRecorder()
			request := httptest.NewRequest(http.MethodGet, "/ready", nil)
			newTestHandler(t, &fakeWorkflow{readiness: readiness}).ServeHTTP(response, request)
			if response.Code != want {
				t.Fatalf("readiness status=%d body=%s", response.Code, response.Body.String())
			}
		})
	}
}

type fakeWorkflow struct {
	list       installationv1.InstalledProductList
	readiness  installationv1.Readiness
	err        error
	credential string
	requestID  string
}

func (value *fakeWorkflow) List(
	_ context.Context,
	credential string,
	requestID string,
) (installationv1.InstalledProductList, error) {
	value.credential = credential
	value.requestID = requestID
	return value.list, value.err
}

func (value *fakeWorkflow) Readiness(context.Context) installationv1.Readiness {
	return value.readiness
}

func newTestHandler(t *testing.T, workflow Workflow) http.Handler {
	t.Helper()
	handler, err := NewHandler(workflow, Config{
		NewRequestID: func() (string, error) { return testRequestID, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	return handler
}

func validList() installationv1.InstalledProductList {
	return installationv1.InstalledProductList{
		APIVersion:     installationv1.APIVersion,
		Kind:           "InstalledProductList",
		ReleaseID:      "matrix-v0.1.0-0123456789ab",
		ReleaseVersion: "v0.1.0",
		Products: []installationv1.InstalledProduct{{
			ID:         installationv1.ProductApplicationPaaS,
			Version:    "v0.1.0",
			RouteKey:   "paas",
			State:      installationv1.ProductReady,
			ObservedAt: testTime(),
		}},
		ObservedAt: testTime(),
	}
}

func testTime() time.Time {
	return time.Date(2026, 9, 7, 3, 4, 5, 0, time.UTC)
}

type executionTransport func(*http.Request) (*http.Response, error)

func (fn executionTransport) RoundTrip(r *http.Request) (*http.Response, error) { return fn(r) }

func TestMaintenanceAllowsReadsButNoForwardingToPausedRuntime(t *testing.T) {
	workflow := &fakeWorkflow{list: validList()}
	workflow.list.Products = []installationv1.InstalledProduct{}
	handlerHTTP := newTestHandler(t, workflow)
	calls := 0
	gate := &handler{workflow: workflow, config: Config{NewRequestID: randomRequestID}}
	gateway := gate.serviceGateway(executionTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Host != "paas-api:8080" {
			t.Fatal("paused runtime received traffic")
		}
		return &http.Response{StatusCode: 204, Header: http.Header{}, Body: http.NoBody}, nil
	}))
	request := func(h http.Handler, method, path string, want int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, path, nil)
		r.Header.Set("Authorization", "Bearer reader")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %s status %d, want %d", method, path, w.Code, want)
		}
		return w
	}
	workflow.list.PausedServices = []installationv1.InstalledService{}
	const catalog = "/v1/installed-products"
	w := request(handlerHTTP, "GET", catalog, 200)
	var first installationv1.InstalledProductList
	if err := installationv1.Decode(w.Body, &first); err != nil || w.Header().Get("Cache-Control") != "no-store" ||
		first.PausedServices == nil || len(first.PausedServices) != 0 || len(first.Services) != 0 {
		t.Fatal("first install cannot be cached or mistaken for a stable empty host")
	}
	request(gateway, "POST", "/managed-services/v1/quota-entitlements", 503)
	workflow.list.PausedServices = []installationv1.InstalledService{{ID: "keycloak", Version: "v1.3.0"}}
	w = request(handlerHTTP, "GET", catalog, 200)
	var list installationv1.InstalledProductList
	if err := installationv1.Decode(w.Body, &list); err != nil || len(list.Services) != 0 ||
		len(list.PausedServices) != 1 || list.PausedServices[0] != workflow.list.PausedServices[0] {
		t.Fatal("old admission missing or routable during maintenance", err)
	}
	workflow.list.Services = []installationv1.InstalledService{{ID: "application-paas", Version: "v1.1.0"}}
	request(gateway, "GET", "/paas/v1/services", 204)
	for _, method := range []string{"GET", "POST", "PUT", "DELETE", "PATCH"} {
		request(gateway, method, "/managed-services/v1/services", 503)
	}
	workflow.err = productdiscovery.ErrPermissionDenied
	request(handlerHTTP, "GET", catalog, 403)
	request(gateway, "GET", "/paas/v1/services", 403)
	if calls != 1 {
		t.Fatal("incorrect forwarding decision")
	}
}

func TestExecutionRequiresDirectoryAuthorityAndStripsPlatformHeaders(t *testing.T) {
	workflow := &fakeWorkflow{list: validList()}
	gate := &handler{workflow: workflow, config: Config{NewRequestID: randomRequestID}}
	calls := 0
	api := gate.serviceGateway(executionTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Host != "matrix-managed-api:8080" || r.URL.Path != "/managed-services/v1/services" || r.Header.Get("Authorization") != "Bearer user" || r.Header.Get("Cookie") != "" || r.Header.Get("Matrix-Subject-Credential") != "" || r.Header.Get("X-Forwarded-Host") != "" {
			t.Fatal("invalid downstream authority")
		}
		return &http.Response{StatusCode: 200, Header: http.Header{"Set-Cookie": {"platform=redirect"}}, Body: io.NopCloser(strings.NewReader("{}"))}, nil
	}))
	request := func(want int) {
		r := httptest.NewRequest("GET", "/managed-services/v1/services", nil)
		r.Header.Set("Cookie", "session=private")
		r.Header.Set("X-Forwarded-Host", "other")
		r.Header.Set("Matrix-Subject-Credential", "spoof")
		r.Header.Set("Authorization", "Bearer user")
		rec := httptest.NewRecorder()
		api.ServeHTTP(rec, r)
		if rec.Code != want || rec.Header().Get("Set-Cookie") != "" {
			t.Fatalf("got %d want %d", rec.Code, want)
		}
	}
	request(404)
	workflow.list.Services = []installationv1.InstalledService{{ID: "redis", Version: "v1.3.0"}}
	workflow.err = productdiscovery.ErrPermissionDenied
	request(403)
	workflow.err = nil
	request(200)
	if calls != 1 {
		t.Fatal("unauthorized execution")
	}
}

func TestApplicationAdmissionCannotOpenSiblingAPIs(t *testing.T) {
	for _, tc := range []struct{ id, prefix, upstream string }{
		{"devops", "/devops", "devops-api:8080"}, {"application-paas", "/paas", "paas-api:8080"},
	} {
		workflow := &fakeWorkflow{list: validList()}
		workflow.list.Services = []installationv1.InstalledService{{ID: tc.id, Version: "v1.0.0", SalesClosed: true}}
		gate := &handler{workflow: workflow, config: Config{NewRequestID: randomRequestID}}
		api := gate.serviceGateway(executionTransport(func(r *http.Request) (*http.Response, error) {
			if r.Host != tc.upstream || r.URL.Path != "/v1/projects" || r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "Bearer user" {
				t.Fatal("wrong capability or destination")
			}
			return &http.Response{Request: r, StatusCode: 200, Header: http.Header{"Location": {"/v1/projects/sample"}}, Body: io.NopCloser(strings.NewReader("{}"))}, nil
		}))
		for _, prefix := range []string{"/paas", "/devops", "/managed-services"} {
			r := httptest.NewRequest("GET", prefix+"/v1/projects", nil)
			r.Header.Set("Authorization", "Bearer user")
			r.Header.Set("Cookie", "unsafe")
			rec := httptest.NewRecorder()
			api.ServeHTTP(rec, r)
			if prefix == tc.prefix {
				if rec.Code != 200 || rec.Header().Get("Location") != "/api/platform"+prefix+"/v1/projects/sample" {
					t.Fatal("lost admitted route")
				}
			} else if rec.Code != 404 {
				t.Fatal("another product was exposed")
			}
		}
	}
}
