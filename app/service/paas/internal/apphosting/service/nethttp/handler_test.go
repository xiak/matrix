package nethttp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	nodev1 "github.com/xiak/matrix/api/adapter/node/v1"
	iamv1 "github.com/xiak/matrix/api/iam/v1"
	paasv1 "github.com/xiak/matrix/api/paas/v1"
	"github.com/xiak/matrix/app/service/internal/externalrequest"
	"github.com/xiak/matrix/app/service/paas/internal/apphosting/port"
	"github.com/xiak/matrix/app/service/paas/internal/apphosting/usecase/applicationlifecycle"
	"github.com/xiak/matrix/app/service/paas/internal/apphosting/usecase/executionadmission"
	"github.com/xiak/matrix/app/service/paas/internal/apphosting/usecase/nodeenrollment"
	"github.com/xiak/matrix/app/service/paas/internal/apphosting/usecase/terminalsession"
	"github.com/xiak/matrix/app/service/paas/internal/apphosting/usecase/verifyinstallation"
)

func TestTerminalHTTPSProxyRejectsPlaintextAndForeignOrigins(t *testing.T) {
	for _, scenario := range []struct {
		origin       string
		secure, want bool
	}{
		{"https://matrix.example.test", true, true},
		{"http://matrix.example.test", true, false},
		{"https://attacker.invalid", true, false},
		{"null", true, false},
		{"", true, false},
		{"http://matrix.example.test", false, true},
	} {
		request := httptest.NewRequest(http.MethodGet, "http://matrix.example.test/api/paas/v1/terminal-sessions/session/connect", nil)
		request.Header.Set("Origin", scenario.origin)
		request.Header.Set("X-Forwarded-Proto", "https")
		request.Header.Set("Sec-WebSocket-Protocol", nodev1.TerminalSubprotocol)
		if validNorthboundTerminalUpgrade(request, scenario.secure) != scenario.want {
			t.Fatalf("terminal origin %q secure=%t", scenario.origin, scenario.secure)
		}
	}
}

func TestHandlerReadinessIsOperationalAndSanitized(t *testing.T) {
	readyErr := error(nil)
	readiness := paasv1.Readiness{
		APIVersion: paasv1.APIVersion, Kind: "Readiness", State: paasv1.ReadinessReady,
		SchemaVersion: 1, CheckedAt: time.Date(2026, 8, 26, 3, 4, 5, 678_000, time.UTC),
	}
	handler, err := NewHandler(&fakeAuthorizer{}, &fakeWorkflow{}, &fakeExecutionWorkflow{}, &fakeEnrollmentWorkflow{},
		&fakeTerminalWorkflow{}, &fakeTerminalConnector{}, &fakeInstallationVerifier{}, Config{
			InstallationID: "installation-test", CursorKey: testApplicationCursorKey(),
			Readiness: func(context.Context) (paasv1.Readiness, error) {
				return readiness, readyErr
			},
		})
	if err != nil {
		t.Fatalf("create readiness handler: %v", err)
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/ready", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("ready response=%d body=%q", response.Code, response.Body.String())
	}
	var got paasv1.Readiness
	if err := json.Unmarshal(response.Body.Bytes(), &got); err != nil || got != readiness {
		t.Fatalf("decode readiness=%#v err=%v", got, err)
	}
	readyErr = errors.New("database credential=do-not-expose")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/ready", nil))
	if response.Code != http.StatusServiceUnavailable ||
		strings.Contains(response.Body.String(), "credential") {
		t.Fatalf("not-ready response=%d body=%q", response.Code, response.Body.String())
	}
}

func TestHandlerUsesOnlyVerifierCredentialForFixedInstallationProbe(t *testing.T) {
	authorizer := &fakeAuthorizer{}
	verifier := &fakeInstallationVerifier{result: paasv1.InstallationVerification{
		APIVersion: paasv1.APIVersion, Kind: "InstallationVerification",
		InstallationID: "mxi-0123456789abcdef0123456789abcdef",
		ReleaseID:      "matrix-v0.1.0-001", State: paasv1.InstallationVerificationReady,
		DeploymentID: "installation-verification-deployment", Generation: 1,
		OperationID:     "operation-installation-verification",
		OperationState:  paasv1.OperationSucceeded,
		DeploymentPhase: paasv1.DeploymentReady,
		CheckedAt:       time.Date(2026, 8, 26, 3, 4, 5, 678_000, time.UTC),
	}}
	handler := mustHandlerWithVerifier(t, authorizer, &fakeWorkflow{}, verifier)
	request := jsonRequest(t, http.MethodPost, "/v1/installation:verify", paasv1.VerifyInstallationRequest{
		InstallationID: "mxi-0123456789abcdef0123456789abcdef",
		ReleaseID:      "matrix-v0.1.0-001",
	})
	request.Header.Set("Authorization", "Bearer verifier-credential")
	request.Header.Set("Idempotency-Key", "verify-installation-test")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("installation verification status=%d body=%s", response.Code, response.Body.String())
	}
	if verifier.calls != 1 || verifier.command.Credential != "Bearer verifier-credential" ||
		verifier.command.RequestID != "request-test" ||
		verifier.command.IdempotencyKey != "verify-installation-test" ||
		verifier.command.Request.InstallationID != "mxi-0123456789abcdef0123456789abcdef" {
		t.Fatalf("installation verification command=%#v", verifier.command)
	}
	if !reflect.DeepEqual(authorizer.request, port.AuthorizationRequest{}) {
		t.Fatalf("fixed verifier route used generic user Authorizer: %#v", authorizer.request)
	}

	request = jsonRequest(t, http.MethodPost, "/v1/installation:verify", paasv1.VerifyInstallationRequest{
		InstallationID: "mxi-0123456789abcdef0123456789abcdef",
		ReleaseID:      "matrix-v0.1.0-001",
	})
	request.Header.Set("Authorization", "Bearer verifier-credential")
	request.Header.Set("Idempotency-Key", "verify-installation-test")
	request.Header.Set("Matrix-Subject-Credential", "user-session")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest || verifier.calls != 1 {
		t.Fatalf("subject-bearing verifier status=%d calls=%d", response.Code, verifier.calls)
	}
}

type observerReader struct {
	fakeWorkflow
	err    error
	access applicationlifecycle.ObserverAccess
}

func (f *observerReader) DeliveryObserver(_ context.Context, _ port.DeploymentRoleAuthority, a applicationlifecycle.ObserverAccess) (paasv1.DeliveryObserver, error) {
	f.access = a
	return paasv1.DeliveryObserver{DeploymentID: a.Deployment, Status: "ACTIVE", Observation: &paasv1.DeliveryObservation{RevisionID: "sensitive-revision"}}, f.err
}
func TestDeliveryObserverSeparatesSessionFailuresFromLogin(t *testing.T) {
	const base = "/v1/deployments/shop/delivery-observer"
	check := `{"action":"CHECK","projectId":"checkout","bindingId":"wrb-` + strings.Repeat("f", 64) + `"}`
	for _, tc := range []struct {
		method, query, body string
		keys                []string
		err                 error
		status              int
	}{
		{"GET", "?tenantId=other", "", nil, nil, 400},
		{"GET", "", "{}", nil, nil, 400},
		{"GET", "", "", []string{"key"}, nil, 400},
		{"POST", "", check, []string{"a", "b"}, nil, 400},
		{"POST", "", check[:len(check)-1] + `,"roleId":"other"}`, nil, nil, 400},
		{"POST", "", check, nil, port.ErrPermissionDenied, 403},
		{"POST", "", check, nil, applicationlifecycle.ErrResourceVersionConflict, 409},
		{"POST", "", check, nil, port.ErrAuthorizationUnavailable, 503},
		{"POST", "", check, nil, nil, 200},
	} {
		auth := &struct {
			fakeAuthorizer
			port.DeploymentRoleAuthority
		}{}
		w := &observerReader{err: tc.err}
		h := mustHandler(t, auth, w)
		req := httptest.NewRequest(tc.method, base+tc.query, strings.NewReader(tc.body))
		req.Header.Set("Authorization", "Bearer opaque-credential")
		req.Header.Set("X-Tenant-ID", "other")
		req.Header.Set("X-Forwarded-For", "192.0.2.22")
		for _, key := range tc.keys {
			req.Header.Add("Idempotency-Key", key)
		}
		if tc.body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		r := httptest.NewRecorder()
		h.ServeHTTP(r, req)
		if r.Code != tc.status || r.Header().Get("Cache-Control") != "no-store" || strings.Contains(r.Body.String(), "opaque-credential") || (r.Code == 200) != strings.Contains(r.Body.String(), "sensitive-revision") {
			t.Fatalf("delivery observer: %d want %d", r.Code, tc.status)
		}
		if tc.status == 400 {
			if w.access.Credential != "" {
				t.Fatal("invalid request reached the workflow")
			}
			continue
		}
		if auth.request.Action != port.AuthorizeDeploymentRead || auth.request.Resource.ID != "shop" || auth.request.Resource.Kind != port.ResourceDeployment || auth.request.ResourceMode != iamv1.AuthorizationResourceInstance || w.access.SourceIP != "192.0.2.1" || w.access.Reader.TenantID != "tenant-authorized" || w.access.Installation != "installation-test" || w.access.Deployment != "shop" || w.access.Change == nil || w.access.Change.Action != "CHECK" {
			t.Fatal("observer scope was not derived from deployment read")
		}
	}
}

type permitIAM struct {
	fakeAuthorizer
	port.DeploymentRoleAuthority
	denied iamv1.Action
}

func (f *permitIAM) Authorize(ctx context.Context, r port.AuthorizationRequest) (port.Authorization, error) {
	if r.Action == f.denied {
		return port.Authorization{}, port.ErrPermissionDenied
	}
	if r.Action == port.AuthorizeApplicationRevisionCreate {
		if r.Resource.Kind != port.ResourceApplicationRevision || r.ResourceMode != iamv1.AuthorizationResourceCollection || r.CollectionUsage != iamv1.AuthorizationCollectionCreate {
			return port.Authorization{}, port.ErrPermissionDenied
		}
	} else if r.Resource.Kind != port.ResourceDeployment || r.ResourceMode != iamv1.AuthorizationResourceInstance || r.Resource.ID != "shop" {
		return port.Authorization{}, port.ErrPermissionDenied
	}
	v, e := f.fakeAuthorizer.Authorize(ctx, r)
	v.DecisionID = string(r.Action)
	return v, e
}

type permitWorkflow struct {
	fakeWorkflow
	access applicationlifecycle.DeliveryPermissionAccess
}

func (f *permitWorkflow) DeliveryPermission(_ context.Context, _ port.DeploymentRoleAuthority, a applicationlifecycle.DeliveryPermissionAccess) (paasv1.DeliveryPermit, error) {
	f.access = a
	return paasv1.DeliveryPermit{Purpose: a.Purpose, DeploymentID: a.Deployment, Status: "ACTIVE"}, nil
}
func TestDeliveryPermissionRequiresOriginalOperatorRights(t *testing.T) {
	const base = "/v1/deployments/shop/delivery-"
	for _, tc := range []struct {
		path   string
		deny   iamv1.Action
		status int
	}{
		{"release", port.AuthorizeDeploymentRead, 403}, {"release", port.AuthorizeDeploymentUpdate, 403}, {"release", port.AuthorizeApplicationRevisionCreate, 403},
		{"release", port.AuthorizeDeploymentRollback, 200}, {"rollback", port.AuthorizeDeploymentRollback, 403}, {"rollback", port.AuthorizeApplicationRevisionCreate, 200},
	} {
		role := &permitIAM{denied: tc.deny}
		wf := &permitWorkflow{}
		h := mustHandler(t, role, wf)
		d := "sha256:" + strings.Repeat("d", 64)
		s := paasv1.DeliveryPermitScope{ProjectID: "checkout", PipelineID: "orders", ApplicationID: "orders", Component: "api", Repository: "team/orders", RegistryPin: d, RevisionID: "rev", ResourceVersion: 3, Generation: 2, ExpiresAt: "2027-04-10T12:00:00Z"}
		expected := port.AuthorizeDeploymentUpdate
		if tc.path == "rollback" {
			s.SourceGeneration = 1
			s.SourceRevisionID = "older"
			expected = port.AuthorizeDeploymentRollback
		}
		body, _ := json.Marshal(paasv1.DeliveryPermitCommand{Action: "BIND", Template: &paasv1.DeliveryPermitTemplate{ID: "paas.deployment-delivery-" + tc.path, Version: 1, ContentDigest: d}, Scope: &s})
		req := httptest.NewRequest("POST", base+tc.path, bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer operator-secret")
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Idempotency-Key", "permit")
		req.Header.Set("X-Forwarded-For", "203.0.113.4")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		a := wf.access
		if rec.Code != tc.status || rec.Header().Get("Cache-Control") != "no-store" || strings.Contains(rec.Body.String(), "operator-secret") || (rec.Code == 200) != (a.Change != nil) {
			t.Fatalf("%s deny %s got %d want %d", tc.path, tc.deny, rec.Code, tc.status)
		}
		if rec.Code == 200 && (a.SourceIP != "192.0.2.1" || a.Reader.DecisionID != string(port.AuthorizeDeploymentRead) || a.Writer.DecisionID != string(expected) || a.Purpose != strings.ToUpper(tc.path) || a.Deployment != "shop" ||
			(a.Creator.DecisionID == string(port.AuthorizeApplicationRevisionCreate)) != (tc.path == "release")) {
			t.Fatal("wrong operator decisions")
		}
	}
	for _, endpoint := range []http.Handler{DeliveryEffectHandler("installation-test", nil, nil), DeliveryObserverHandler("installation-test", nil, nil)} {
		req := httptest.NewRequest(http.MethodPost, paasv1.DeliveryEffectPath, strings.NewReader("{}"))
		req.Header.Set("Authorization", "Bearer operator-secret")
		rec := httptest.NewRecorder()
		endpoint.ServeHTTP(rec, req)
		if rec.Code != 403 || rec.Body.Len() != 0 {
			t.Fatal("end-user credential reached a private listener")
		}
	}
}

type impactReader struct {
	fakeWorkflow
	impactCalls int
}

func (f *impactReader) GetDeployment(_ context.Context, a port.Authorization, id paasv1.ResourceID) (paasv1.Deployment, error) {
	return paasv1.Deployment{Metadata: paasv1.ResourceMetadata{ID: id, Scope: paasv1.ResourceScope{Kind: paasv1.AuthorityTenant, TenantID: a.TenantID}}, Spec: paasv1.DeploymentSpec{ApplicationRevisionID: "server-revision"}}, nil
}
func (f *impactReader) GetDeploymentReleaseImpact(_ context.Context, a, b port.Authorization, d paasv1.Deployment) (paasv1.DeploymentReleaseImpact, error) {
	f.impactCalls++
	return paasv1.DeploymentReleaseImpact{DeploymentID: d.Metadata.ID, RevisionID: d.Spec.ApplicationRevisionID, TenantID: a.TenantID}, nil
}

type impactAuthorizer struct {
	fakeAuthorizer
	denyRevision bool
	reads        []port.AuthorizationRequest
}

func (f *impactAuthorizer) Authorize(ctx context.Context, r port.AuthorizationRequest) (port.Authorization, error) {
	f.reads = append(f.reads, r)
	if r.Action == port.AuthorizeApplicationRevisionRead && f.denyRevision {
		return port.Authorization{}, port.ErrPermissionDenied
	}
	return f.fakeAuthorizer.Authorize(ctx, r)
}

func TestReleaseImpactUsesBothExactReadDecisions(t *testing.T) {
	for _, tc := range []struct {
		query, body string
		deny        bool
		status      int
	}{
		{"", "", false, 200}, {"", "", true, 403}, {"?revision=attacker", "", false, 400}, {"", "{}", false, 400},
	} {
		a := &impactAuthorizer{denyRevision: tc.deny}
		w := &impactReader{}
		handler := mustHandler(t, a, w)
		req := httptest.NewRequest("GET", "/v1/deployments/shop/release-impact"+tc.query, strings.NewReader(tc.body))
		req.Header.Set("Authorization", "Bearer opaque-credential")
		req.Header.Set("X-Tenant-ID", "other")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		if response.Code != tc.status || response.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("impact: %d %s", response.Code, response.Body.String())
		}
		if tc.status == 400 {
			if len(a.reads) != 0 {
				t.Fatal("accepted client selector")
			}
			continue
		}
		if len(a.reads) != 2 || a.reads[0].Action != port.AuthorizeDeploymentRead || a.reads[0].Resource.ID != "shop" ||
			a.reads[1].Action != port.AuthorizeApplicationRevisionRead || a.reads[1].Resource.ID != "server-revision" {
			t.Fatal("wrong deployment or revision")
		}
		if tc.deny {
			if w.impactCalls != 0 || strings.Contains(response.Body.String(), "server-revision") {
				t.Fatal("revision disclosed")
			}
		} else if w.impactCalls != 1 || !strings.Contains(response.Body.String(), `"tenantId":"tenant-authorized"`) {
			t.Fatal("wrong tenant", response.Body.String())
		}
	}
}

func TestHandlerUsesAuthorizedTenantAndSubjectInsteadOfClientHeaders(t *testing.T) {
	authorizer := &fakeAuthorizer{}
	workflow := &fakeWorkflow{}
	handler := mustHandler(t, authorizer, workflow)
	body := paasv1.CreateDeploymentRequest{
		ID: "deployment-a", Name: "deployment-a",
		Spec: paasv1.DeploymentSpec{
			ApplicationRevisionID: "revision-a", PlacementPolicyID: "policy-a",
			DesiredState: paasv1.DeploymentDesiredRunning,
			Components:   []paasv1.DeploymentComponent{{Name: "api", Replicas: 1}},
		},
	}
	request := jsonRequest(t, http.MethodPost, "/v1/deployments", body)
	request.Header.Set("Authorization", "Bearer opaque-credential")
	request.Header.Set("Idempotency-Key", "create-deployment-a")
	request.Header.Set("X-Tenant-ID", "tenant-attacker")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusAccepted {
		t.Fatalf("status = %d, body = %s", response.Code, response.Body.String())
	}
	if workflow.submitCalls != 1 ||
		workflow.submitCommand.Authorization.TenantID != "tenant-authorized" ||
		workflow.submitCommand.Authorization.Subject.ID != "user-authorized" {
		t.Fatalf("submitted command = %#v", workflow.submitCommand)
	}
	if authorizer.request.Action != port.AuthorizeDeploymentCreate ||
		authorizer.request.Resource != (paasv1.ResourceRef{Kind: "Deployment", ID: "collection"}) ||
		authorizer.request.Credential != "Bearer opaque-credential" || authorizer.request.SourceIP != "192.0.2.1" {
		t.Fatalf("authorization request = %#v", authorizer.request)
	}
	if response.Header().Get("Location") != "/v1/deployments/deployment-a" ||
		response.Header().Get("Operation-Location") != "/v1/operations/operation-a" ||
		response.Header().Get("ETag") != `"1"` {
		t.Fatalf("mutation headers = %#v", response.Header())
	}
}

func TestHandlerRejectsClientIdentityFields(t *testing.T) {
	authorizer := &fakeAuthorizer{}
	workflow := &fakeWorkflow{}
	handler := mustHandler(t, authorizer, workflow)
	request := httptest.NewRequest(
		http.MethodPost,
		"/v1/applications",
		strings.NewReader(`{"id":"application-a","name":"application-a","tenantId":"tenant-attacker","requestedBy":{"type":"USER","id":"attacker"}}`),
	)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer opaque-credential")
	request.Header.Set("Idempotency-Key", "create-application-a")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, body = %s", response.Code, response.Body.String())
	}
	if workflow.createApplicationCalls != 0 {
		t.Fatal("identity-bearing client document reached the workflow")
	}
}

func TestHandlerBindsOnlyDeclaredApplicationLabelsBeforeIAM(t *testing.T) {
	authorizer := &fakeAuthorizer{}
	workflow := &fakeWorkflow{}
	handler := mustHandler(t, authorizer, workflow)
	body := paasv1.CreateApplicationRequest{ID: "application-tags", Name: "application-tags", Labels: map[string]string{
		"environment": "production", "team": "payments", "1-metadata": "retained",
	}}
	request := jsonRequest(t, http.MethodPost, "/v1/applications", body)
	request.Header.Set("Authorization", "Bearer opaque-credential")
	request.Header.Set("Idempotency-Key", "create-application-tags")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusCreated || workflow.createApplicationCalls != 1 {
		t.Fatalf("status=%d calls=%d body=%s", response.Code, workflow.createApplicationCalls, response.Body.String())
	}
	if !reflect.DeepEqual(authorizer.request.RequestLabels, body.Labels) {
		t.Fatalf("PEP did not bind the complete validated product label set: %#v", authorizer.request.RequestLabels)
	}
	expected := []iamv1.AuthorizationTag{{Key: "environment", Value: "production"}}
	if !reflect.DeepEqual(workflow.createApplicationCommand.Authorization.RequestTags, expected) ||
		!reflect.DeepEqual(workflow.createApplicationCommand.Request.Labels, body.Labels) {
		t.Fatalf("declared authorization tags or product labels changed: %#v", workflow.createApplicationCommand)
	}

	invalid := jsonRequest(t, http.MethodPost, "/v1/applications", paasv1.CreateApplicationRequest{
		ID: "application-invalid-tags", Name: "application-invalid-tags", Labels: map[string]string{"environment": " production"},
	})
	invalid.Header.Set("Authorization", "Bearer opaque-credential")
	invalid.Header.Set("Idempotency-Key", "create-application-invalid-tags")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, invalid)
	if response.Code != http.StatusBadRequest || workflow.createApplicationCalls != 1 {
		t.Fatalf("invalid label reached IAM/workflow: status=%d calls=%d", response.Code, workflow.createApplicationCalls)
	}
}

func TestHandlerCreatesApplicationThroughExactAccessKeyBoundary(t *testing.T) {
	authorizer := &fakeAuthorizer{}
	workflow := &fakeWorkflow{}
	handler := mustAccessKeyHandler(t, authorizer, workflow)
	body := paasv1.CreateApplicationRequest{ID: "application-key", Name: "application-key", Labels: map[string]string{
		"environment": "production", "team": "payments",
	}}
	request := jsonRequest(t, http.MethodPost, "/v1/applications", body)
	request.Header.Set("Idempotency-Key", "create-application-key")
	setAccessKeyEdgeHeaders(t, request, "/api/paas/v1/applications")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusCreated {
		t.Fatalf("AccessKey create status=%d body=%s", response.Code, response.Body.String())
	}
	if authorizer.accessKeyCalls != 1 || authorizer.authorizeCalls != 0 || workflow.createApplicationCalls != 1 {
		t.Fatalf("AccessKey boundary calls key=%d bearer=%d workflow=%d", authorizer.accessKeyCalls, authorizer.authorizeCalls, workflow.createApplicationCalls)
	}
	signed := authorizer.accessKeyRequest.SignedRequest
	if signed.Parameters.AccessKeyID != "key-one" || signed.Parameters.InstallationID != "installation-one" ||
		signed.Parameters.Audience != iamv1.ProductPaaS || signed.HTTP.Method != http.MethodPost ||
		signed.HTTP.Scheme != "https" || signed.HTTP.Authority != "api.example.test:443" ||
		signed.HTTP.EscapedPath != "/api/paas/v1/applications" || signed.HTTP.RawQuery != "" ||
		signed.HTTP.ContentType != "application/json" || signed.HTTP.IdempotencyKey != "create-application-key" {
		t.Fatalf("reconstructed signed request=%#v parameters=%#v", signed.HTTP, signed.Parameters)
	}
	if authorizer.accessKeyRequest.Action != port.AuthorizeApplicationCreate ||
		authorizer.accessKeyRequest.Resource != (paasv1.ResourceRef{Kind: "Application", ID: "collection"}) ||
		authorizer.accessKeyRequest.SourceIP != "192.0.2.10" ||
		!reflect.DeepEqual(authorizer.accessKeyRequest.RequestLabels, body.Labels) ||
		!reflect.DeepEqual(workflow.createApplicationCommand.Request, body) ||
		workflow.createApplicationCommand.Authorization.Subject.AccessKeyID != "key-one" {
		t.Fatalf("AccessKey PEP or workflow binding changed: request=%#v command=%#v", authorizer.accessKeyRequest, workflow.createApplicationCommand)
	}
	var operation paasv1.Operation
	if json.NewDecoder(response.Body).Decode(&operation) != nil ||
		!operation.RequestedBy.Equal(paasv1.SubjectRef{Type: paasv1.SubjectUser, ID: "user-authorized", AccessKeyID: "key-one"}) {
		t.Fatalf("AccessKey Operation attribution=%#v", operation.RequestedBy)
	}
}

func TestHandlerMapsSignedImmutableResourceGraphRoutesToExactActions(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	tests := []struct {
		name, internalPath, externalPath string
		body                             any
		action                           iamv1.Action
		resourceKind                     string
		status                           int
		calls                            func(*fakeWorkflow) int
	}{
		{
			name: "configuration", internalPath: "/v1/configurations", externalPath: "/api/paas/v1/configurations",
			body:   paasv1.CreateConfigurationRequest{ID: "configuration-key", Name: "configuration-key", ApplicationID: "application-key"},
			action: port.AuthorizeConfigurationCreate, resourceKind: port.ResourceConfiguration, status: http.StatusCreated,
			calls: func(workflow *fakeWorkflow) int { return workflow.createConfigurationCalls },
		},
		{
			name: "configuration revision", internalPath: "/v1/configuration-revisions", externalPath: "/api/paas/v1/configuration-revisions",
			body: paasv1.CreateConfigurationRevisionRequest{ID: "configuration-revision-key", Name: "configuration-revision-key",
				Spec: paasv1.ConfigurationRevisionSpec{ConfigurationID: "configuration-key", Values: map[string]string{"PORT": "8080"}, ContentDigest: digest}},
			action: port.AuthorizeConfigurationRevisionCreate, resourceKind: port.ResourceConfigurationRevision, status: http.StatusCreated,
			calls: func(workflow *fakeWorkflow) int { return workflow.createConfigurationRevisionCalls },
		},
		{
			name: "application revision", internalPath: "/v1/application-revisions", externalPath: "/api/paas/v1/application-revisions",
			body: paasv1.CreateApplicationRevisionRequest{ID: "application-revision-key", Name: "application-revision-key",
				Spec: paasv1.ApplicationRevisionSpec{ApplicationID: "application-key", Revision: "v1", ContentDigest: digest}},
			action: port.AuthorizeApplicationRevisionCreate, resourceKind: port.ResourceApplicationRevision, status: http.StatusCreated,
			calls: func(workflow *fakeWorkflow) int { return workflow.createApplicationRevisionCalls },
		},
		{
			name: "deployment", internalPath: "/v1/deployments", externalPath: "/api/paas/v1/deployments",
			body: paasv1.CreateDeploymentRequest{ID: "deployment-key", Name: "deployment-key", Spec: paasv1.DeploymentSpec{
				ApplicationRevisionID: "application-revision-key", PlacementPolicyID: "placement-key",
				DesiredState: paasv1.DeploymentDesiredRunning, Components: []paasv1.DeploymentComponent{{Name: "api", Replicas: 1}}}},
			action: port.AuthorizeDeploymentCreate, resourceKind: port.ResourceDeployment, status: http.StatusAccepted,
			calls: func(workflow *fakeWorkflow) int { return workflow.submitCalls },
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			authorizer := &fakeAuthorizer{}
			workflow := &fakeWorkflow{}
			handler := mustAccessKeyHandler(t, authorizer, workflow)
			request := jsonRequest(t, http.MethodPost, test.internalPath, test.body)
			request.Header.Set("Idempotency-Key", "create-"+strings.ReplaceAll(test.name, " ", "-"))
			setAccessKeyEdgeHeaders(t, request, test.externalPath)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != test.status || authorizer.accessKeyCalls != 1 || authorizer.authorizeCalls != 0 || test.calls(workflow) != 1 {
				t.Fatalf("signed route status=%d key=%d bearer=%d workflow=%d body=%s",
					response.Code, authorizer.accessKeyCalls, authorizer.authorizeCalls, test.calls(workflow), response.Body.String())
			}
			if authorizer.accessKeyRequest.Action != test.action ||
				authorizer.accessKeyRequest.Resource != (paasv1.ResourceRef{Kind: test.resourceKind, ID: "collection"}) ||
				authorizer.accessKeyRequest.SignedRequest.HTTP.EscapedPath != test.externalPath {
				t.Fatalf("signed route mapped to %#v", authorizer.accessKeyRequest)
			}
			var operation paasv1.Operation
			if json.NewDecoder(response.Body).Decode(&operation) != nil ||
				!operation.RequestedBy.Equal(paasv1.SubjectRef{Type: paasv1.SubjectUser, ID: "user-authorized", AccessKeyID: "key-one"}) {
				t.Fatalf("signed route Operation attribution=%#v", operation.RequestedBy)
			}
		})
	}
}

func TestHandlerControlsDeploymentThroughExactAccessKeyBoundary(t *testing.T) {
	tests := []struct {
		name, method, internalPath, externalPath string
		body                                     any
		action                                   iamv1.Action
		workflowCalls                            func(*fakeWorkflow) int
		commandAuthorization                     func(*fakeWorkflow) port.Authorization
	}{
		{
			name: "update", method: http.MethodPut,
			internalPath: "/v1/deployments/deployment-key", externalPath: "/api/paas/v1/deployments/deployment-key",
			body: paasv1.DeploymentSpec{ApplicationRevisionID: "application-revision-key", PlacementPolicyID: "placement-key",
				DesiredState: paasv1.DeploymentDesiredRunning, Components: []paasv1.DeploymentComponent{{Name: "api", Replicas: 2}}},
			action:               port.AuthorizeDeploymentUpdate,
			workflowCalls:        func(workflow *fakeWorkflow) int { return workflow.submitCalls },
			commandAuthorization: func(workflow *fakeWorkflow) port.Authorization { return workflow.submitCommand.Authorization },
		},
		{
			name: "stop", method: http.MethodPut,
			internalPath: "/v1/deployments/deployment-key", externalPath: "/api/paas/v1/deployments/deployment-key",
			body: paasv1.DeploymentSpec{ApplicationRevisionID: "application-revision-key", PlacementPolicyID: "placement-key",
				DesiredState: paasv1.DeploymentDesiredStopped, Components: []paasv1.DeploymentComponent{{Name: "api", Replicas: 1}}},
			action:               port.AuthorizeDeploymentStop,
			workflowCalls:        func(workflow *fakeWorkflow) int { return workflow.submitCalls },
			commandAuthorization: func(workflow *fakeWorkflow) port.Authorization { return workflow.submitCommand.Authorization },
		},
		{
			name: "rollback", method: http.MethodPost,
			internalPath: "/v1/deployments/deployment-key/rollback", externalPath: "/api/paas/v1/deployments/deployment-key/rollback",
			body: paasv1.RollbackDeploymentRequest{SourceGeneration: 2}, action: port.AuthorizeDeploymentRollback,
			workflowCalls:        func(workflow *fakeWorkflow) int { return workflow.rollbackCalls },
			commandAuthorization: func(workflow *fakeWorkflow) port.Authorization { return workflow.rollbackCommand.Authorization },
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			authorizer := &fakeAuthorizer{}
			workflow := &fakeWorkflow{}
			handler := mustAccessKeyHandler(t, authorizer, workflow)
			request := jsonRequest(t, test.method, test.internalPath, test.body)
			request.Header.Set("Idempotency-Key", test.name+"-deployment-key")
			request.Header.Set("If-Match", `"7"`)
			setAccessKeyEdgeHeaders(t, request, test.externalPath)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != http.StatusAccepted || authorizer.accessKeyCalls != 1 || authorizer.authorizeCalls != 0 || test.workflowCalls(workflow) != 1 {
				t.Fatalf("signed mutation status=%d key=%d bearer=%d workflow=%d body=%s",
					response.Code, authorizer.accessKeyCalls, authorizer.authorizeCalls, test.workflowCalls(workflow), response.Body.String())
			}
			if authorizer.accessKeyRequest.Action != test.action ||
				authorizer.accessKeyRequest.Resource != (paasv1.ResourceRef{Kind: port.ResourceDeployment, ID: "deployment-key"}) ||
				authorizer.accessKeyRequest.SignedRequest.HTTP.Method != test.method ||
				authorizer.accessKeyRequest.SignedRequest.HTTP.EscapedPath != test.externalPath ||
				authorizer.accessKeyRequest.SignedRequest.HTTP.IfMatch != `"7"` ||
				authorizer.accessKeyRequest.SignedRequest.HTTP.IdempotencyKey != test.name+"-deployment-key" {
				t.Fatalf("signed mutation mapped to %#v", authorizer.accessKeyRequest)
			}
			if !test.commandAuthorization(workflow).Subject.Equal(paasv1.SubjectRef{
				Type: paasv1.SubjectUser, ID: "user-authorized", AccessKeyID: "key-one",
			}) {
				t.Fatalf("signed mutation lost AccessKey attribution: %#v", test.commandAuthorization(workflow))
			}
		})
	}
}

func TestHandlerKeepsAccessKeyAdmissionClosedAndMapsNonceReplay(t *testing.T) {
	t.Run("route outside closed mapping", func(t *testing.T) {
		authorizer := &fakeAuthorizer{}
		workflow := &fakeWorkflow{}
		handler := mustAccessKeyHandler(t, authorizer, workflow)
		request := httptest.NewRequest(http.MethodGet, "/v1/applications", nil)
		setAccessKeyEdgeHeaders(t, request, "/api/paas/v1/configurations/configuration-a")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusUnauthorized || authorizer.accessKeyCalls != 0 ||
			authorizer.authorizeCalls != 0 || workflow.getApplicationCalls != 0 {
			t.Fatalf("closed AccessKey route status=%d key=%d bearer=%d workflow=%d body=%s",
				response.Code, authorizer.accessKeyCalls, authorizer.authorizeCalls, workflow.getApplicationCalls, response.Body.String())
		}
	})

	t.Run("consumed nonce", func(t *testing.T) {
		authorizer := &fakeAuthorizer{accessKeyErr: port.ErrAuthorizationReplay}
		workflow := &fakeWorkflow{}
		handler := mustAccessKeyHandler(t, authorizer, workflow)
		request := jsonRequest(t, http.MethodPost, "/v1/applications", paasv1.CreateApplicationRequest{
			ID: "application-replay", Name: "application-replay",
		})
		request.Header.Set("Idempotency-Key", "create-application-replay")
		setAccessKeyEdgeHeaders(t, request, "/api/paas/v1/applications")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusConflict || authorizer.accessKeyCalls != 1 || workflow.createApplicationCalls != 0 {
			t.Fatalf("AccessKey replay status=%d calls=%d workflow=%d body=%s",
				response.Code, authorizer.accessKeyCalls, workflow.createApplicationCalls, response.Body.String())
		}
	})
}

func TestAccessKeyRouteAdmissionIsAnExactClosedMap(t *testing.T) {
	for _, test := range []struct {
		method  string
		path    string
		actions []iamv1.Action
	}{
		{http.MethodGet, "/v1/applications", []iamv1.Action{port.AuthorizeApplicationRead}},
		{http.MethodGet, "/v1/applications/application-a", []iamv1.Action{port.AuthorizeApplicationRead}},
		{http.MethodGet, "/v1/configurations/configuration-a", []iamv1.Action{port.AuthorizeConfigurationRead}},
		{http.MethodGet, "/v1/configuration-revisions/configuration-revision-a", []iamv1.Action{port.AuthorizeConfigurationRevisionRead}},
		{http.MethodGet, "/v1/application-revisions/application-revision-a", []iamv1.Action{port.AuthorizeApplicationRevisionRead}},
		{http.MethodGet, "/v1/deployments/deployment-a", []iamv1.Action{port.AuthorizeDeploymentRead}},
		{http.MethodGet, "/v1/deployments/deployment-a/release-impact", []iamv1.Action{port.AuthorizeDeploymentRead, port.AuthorizeApplicationRevisionRead}},
		{http.MethodGet, "/v1/deployments/deployment-a/generations/1", []iamv1.Action{port.AuthorizeDeploymentRead}},
		{http.MethodGet, "/v1/deployments/deployment-a/generations/9007199254740991", []iamv1.Action{port.AuthorizeDeploymentRead}},
		{http.MethodGet, "/v1/operations/operation-a", []iamv1.Action{port.AuthorizeOperationRead}},
		{http.MethodPut, "/v1/deployments/deployment-a", []iamv1.Action{port.AuthorizeDeploymentUpdate, port.AuthorizeDeploymentStop}},
		{http.MethodPost, "/v1/deployments/deployment-a/rollback", []iamv1.Action{port.AuthorizeDeploymentRollback}},
		{http.MethodPut, "/v1/applications/application-a/labels/environment", []iamv1.Action{port.AuthorizeApplicationLabelSet}},
		{http.MethodDelete, "/v1/applications/application-a/labels/environment", []iamv1.Action{port.AuthorizeApplicationLabelDelete}},
	} {
		actions, admitted := accessKeyActionsForRoute(test.method, test.path)
		if !admitted || !reflect.DeepEqual(actions, test.actions) {
			t.Fatalf("declared route %s %s mapped to %v admitted=%v", test.method, test.path, actions, admitted)
		}
	}
	for _, test := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/v1/configurations/configuration-a/extra"},
		{http.MethodGet, "/v1/deployments/deployment-a/generations/0"},
		{http.MethodGet, "/v1/deployments/deployment-a/generations/9007199254740992"},
		{http.MethodGet, "/v1/deployments/deployment-a/generations/not-a-number"},
		{http.MethodGet, "/v1/deployments/deployment-a/generations/1/extra"},
		{http.MethodGet, "/v1/platform-operations/operation-a"},
		{http.MethodPost, "/v1/operations/operation-a"},
		{http.MethodPut, "/v1/deployments"},
		{http.MethodPut, "/v1/deployments/deployment-a/extra"},
		{http.MethodPost, "/v1/deployments/deployment-a/rollback/extra"},
		{http.MethodDelete, "/v1/deployments/deployment-a"},
		{http.MethodPut, "/v1/applications/application-a/labels/team"},
		{http.MethodDelete, "/v1/applications/application-a/labels/team"},
		{http.MethodPut, "/v1/applications/application-a/labels/environment/extra"},
	} {
		if actions, admitted := accessKeyActionsForRoute(test.method, test.path); admitted || actions != nil {
			t.Fatalf("undeclared route %s %s mapped to %v", test.method, test.path, actions)
		}
	}
}

func TestHandlerListsOnlyBearerAuthorizedApplicationCandidates(t *testing.T) {
	metadataA := testMetadata("application-a", "application-a")
	metadataA.Labels = map[string]string{"environment": "production", "team": "payments"}
	metadataB := testMetadata("application-b", "application-b")
	metadataB.Labels = map[string]string{"environment": "staging", "team": "payments"}
	applicationA := paasv1.Application{APIVersion: paasv1.APIVersion, Kind: "Application", Metadata: metadataA}
	workflow := &fakeWorkflow{
		directorySnapshot: applicationlifecycle.ApplicationDirectorySnapshot{Candidates: []applicationlifecycle.ApplicationAuthorizationSnapshot{
			{ID: metadataA.ID, ResourceVersion: metadataA.ResourceVersion, Labels: metadataA.Labels},
			{ID: metadataB.ID, ResourceVersion: metadataB.ResourceVersion, Labels: metadataB.Labels},
		}},
		directoryItems: []paasv1.Application{applicationA},
	}
	authorizer := &fakeAuthorizer{batchResult: &port.AuthorizationBatch{
		TenantID: "tenant-authorized", Subject: paasv1.SubjectRef{Type: paasv1.SubjectUser, ID: "user-authorized"},
		Items: []port.AuthorizationBatchItem{
			{Resource: paasv1.ResourceRef{Kind: port.ResourceApplication, ID: metadataA.ID}, Allowed: true,
				DecisionID: "decision-a", RequestID: "request-directory-001",
				ResourceTags: []iamv1.AuthorizationTag{{Key: "environment", Value: "production"}}},
			{Resource: paasv1.ResourceRef{Kind: port.ResourceApplication, ID: metadataB.ID}, Allowed: false,
				DecisionID: "decision-b", RequestID: "request-directory-002",
				ResourceTags: []iamv1.AuthorizationTag{{Key: "environment", Value: "staging"}}},
		},
	}}
	handler := mustDirectoryHandler(t, authorizer, workflow)
	request := httptest.NewRequest(http.MethodGet, "/v1/applications", nil)
	request.Header.Set("Authorization", "Bearer opaque-credential")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("list status=%d body=%s", response.Code, response.Body.String())
	}
	var result paasv1.ApplicationList
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil || paasv1.ValidateApplicationList(result) != nil ||
		len(result.Items) != 1 || result.Items[0].Metadata.ID != metadataA.ID || result.NextAfter != "" {
		t.Fatalf("list result=%#v err=%v", result, err)
	}
	if authorizer.resolveCalls != 1 || authorizer.authorizeCalls != 1 || authorizer.batchCalls != 1 ||
		authorizer.request.ResourceMode != iamv1.AuthorizationResourceCollection ||
		authorizer.request.CollectionUsage != iamv1.AuthorizationCollectionList ||
		len(authorizer.batchRequest.Requests) != 2 ||
		authorizer.batchRequest.Requests[0].CorrelationID != "request-directory-000" ||
		workflow.directoryInspectCalls != 1 || workflow.directoryAfter != "" ||
		len(workflow.directoryReadCommand.Decisions.Items) != 2 {
		t.Fatalf("directory flow authorizer=%#v workflow=%#v", authorizer, workflow)
	}
}

func TestHandlerUsesOneAccessKeyListAuthorizationForCandidatePage(t *testing.T) {
	metadata := testMetadata("application-key", "application-key")
	metadata.Labels = map[string]string{"environment": "production"}
	application := paasv1.Application{APIVersion: paasv1.APIVersion, Kind: "Application", Metadata: metadata}
	workflow := &fakeWorkflow{
		directorySnapshot: applicationlifecycle.ApplicationDirectorySnapshot{Candidates: []applicationlifecycle.ApplicationAuthorizationSnapshot{{
			ID: metadata.ID, ResourceVersion: metadata.ResourceVersion, Labels: metadata.Labels,
		}}},
		directoryItems: []paasv1.Application{application},
	}
	authorizer := &fakeAuthorizer{}
	handler := mustDirectoryHandler(t, authorizer, workflow)
	request := httptest.NewRequest(http.MethodGet, "/v1/applications", nil)
	setAccessKeyEdgeHeaders(t, request, "/api/paas/v1/applications")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("AccessKey list status=%d body=%s", response.Code, response.Body.String())
	}
	var result paasv1.ApplicationList
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil || paasv1.ValidateApplicationList(result) != nil ||
		len(result.Items) != 1 || result.Items[0].Metadata.ID != metadata.ID {
		t.Fatalf("AccessKey list result=%#v err=%v", result, err)
	}
	if authorizer.keyResolveCalls != 1 || authorizer.accessKeyListCalls != 1 ||
		authorizer.accessKeyCalls != 0 || authorizer.batchCalls != 0 || authorizer.authorizeCalls != 0 ||
		len(authorizer.accessKeyListRequest.Instances) != 1 ||
		authorizer.accessKeyListRequest.Collection.CollectionUsage != iamv1.AuthorizationCollectionList ||
		authorizer.accessKeyListRequest.Instances[0].CorrelationID != "request-directory-000" {
		t.Fatalf("AccessKey directory did not use one signed list call: %#v", authorizer)
	}
}

func TestAccessKeyApplicationDirectoryBindsSignedQueryAndCursorSubject(t *testing.T) {
	metadataA := testMetadata("application-key-a", "application-key-a")
	metadataA.Labels = map[string]string{"environment": "production"}
	applicationA := paasv1.Application{APIVersion: paasv1.APIVersion, Kind: "Application", Metadata: metadataA}
	workflow := &fakeWorkflow{
		directorySnapshot: applicationlifecycle.ApplicationDirectorySnapshot{Candidates: []applicationlifecycle.ApplicationAuthorizationSnapshot{{
			ID: metadataA.ID, ResourceVersion: metadataA.ResourceVersion, Labels: metadataA.Labels,
		}}, HasMore: true},
		directoryItems: []paasv1.Application{applicationA},
	}
	authorizer := &fakeAuthorizer{}
	handler := mustDirectoryHandler(t, authorizer, workflow)
	first := httptest.NewRequest(http.MethodGet, "/v1/applications", nil)
	setAccessKeyEdgeHeaders(t, first, "/api/paas/v1/applications")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, first)
	if response.Code != http.StatusOK {
		t.Fatalf("first signed page status=%d body=%s", response.Code, response.Body.String())
	}
	var page paasv1.ApplicationList
	if json.Unmarshal(response.Body.Bytes(), &page) != nil || page.NextAfter == "" {
		t.Fatalf("first signed page=%#v", page)
	}

	metadataB := testMetadata("application-key-b", "application-key-b")
	metadataB.Labels = map[string]string{"environment": "staging"}
	applicationB := paasv1.Application{APIVersion: paasv1.APIVersion, Kind: "Application", Metadata: metadataB}
	workflow.directorySnapshot = applicationlifecycle.ApplicationDirectorySnapshot{Candidates: []applicationlifecycle.ApplicationAuthorizationSnapshot{{
		ID: metadataB.ID, ResourceVersion: metadataB.ResourceVersion, Labels: metadataB.Labels,
	}}}
	workflow.directoryItems = []paasv1.Application{applicationB}
	rawQuery := "after=" + url.QueryEscape(page.NextAfter)
	second := httptest.NewRequest(http.MethodGet, "/v1/applications?"+rawQuery, nil)
	setAccessKeyEdgeHeaders(t, second, "/api/paas/v1/applications?"+rawQuery)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, second)
	if response.Code != http.StatusOK || workflow.directoryAfter != metadataA.ID ||
		authorizer.accessKeyListCalls != 2 || authorizer.authorizeCalls != 0 || authorizer.batchCalls != 0 ||
		authorizer.accessKeyListRequest.Collection.SignedRequest.HTTP.RawQuery != rawQuery {
		t.Fatalf("signed continuation status=%d after=%q authorizer=%#v body=%s",
			response.Code, workflow.directoryAfter, authorizer, response.Body.String())
	}

	inspections := workflow.directoryInspectCalls
	different := workflow.directorySubject
	different.Subject.ID = "user-other"
	authorizer.resolveResult = &different
	substitution := httptest.NewRequest(http.MethodGet, "/v1/applications?"+rawQuery, nil)
	setAccessKeyEdgeHeaders(t, substitution, "/api/paas/v1/applications?"+rawQuery)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, substitution)
	if response.Code != http.StatusBadRequest || workflow.directoryInspectCalls != inspections ||
		authorizer.accessKeyListCalls != 2 || authorizer.keyResolveCalls != 3 {
		t.Fatalf("cursor subject substitution status=%d inspections=%d/%d calls=%d/%d body=%s",
			response.Code, workflow.directoryInspectCalls, inspections, authorizer.accessKeyListCalls,
			authorizer.keyResolveCalls, response.Body.String())
	}
}

func TestApplicationDirectoryCursorTracksLastScannedCandidateAndReauthorizes(t *testing.T) {
	applications := make([]paasv1.Application, paasv1.ApplicationDirectoryPageSize+1)
	candidates := make([]applicationlifecycle.ApplicationAuthorizationSnapshot, paasv1.ApplicationDirectoryPageSize)
	for index := range applications {
		metadata := testMetadata(paasv1.ResourceID(fmt.Sprintf("application-%03d", index)), fmt.Sprintf("application-%03d", index))
		metadata.Labels = map[string]string{"environment": "production"}
		applications[index] = paasv1.Application{APIVersion: paasv1.APIVersion, Kind: "Application", Metadata: metadata}
		if index < len(candidates) {
			candidates[index] = applicationlifecycle.ApplicationAuthorizationSnapshot{
				ID: metadata.ID, ResourceVersion: metadata.ResourceVersion, Labels: metadata.Labels,
			}
		}
	}
	workflow := &fakeWorkflow{
		directorySnapshot: applicationlifecycle.ApplicationDirectorySnapshot{Candidates: candidates, HasMore: true},
		directoryItems:    []paasv1.Application{},
	}
	authorizer := &fakeAuthorizer{batchAllowed: make([]bool, len(candidates))}
	handler := mustDirectoryHandler(t, authorizer, workflow)

	first := httptest.NewRequest(http.MethodGet, "/v1/applications", nil)
	first.Header.Set("Authorization", "Bearer opaque-credential")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, first)
	if response.Code != http.StatusOK {
		t.Fatalf("denied candidate window status=%d body=%s", response.Code, response.Body.String())
	}
	var page paasv1.ApplicationList
	if json.Unmarshal(response.Body.Bytes(), &page) != nil || paasv1.ValidateApplicationList(page) != nil ||
		page.Items == nil || len(page.Items) != 0 || page.NextAfter == "" || strings.Contains(page.NextAfter, "application-049") {
		t.Fatalf("denied candidate page=%#v", page)
	}

	last := applications[len(applications)-1]
	workflow.directorySnapshot = applicationlifecycle.ApplicationDirectorySnapshot{Candidates: []applicationlifecycle.ApplicationAuthorizationSnapshot{{
		ID: last.Metadata.ID, ResourceVersion: last.Metadata.ResourceVersion, Labels: last.Metadata.Labels,
	}}}
	workflow.directoryItems = []paasv1.Application{last}
	authorizer.batchAllowed = []bool{true}
	second := httptest.NewRequest(http.MethodGet, "/v1/applications?after="+url.QueryEscape(page.NextAfter), nil)
	second.Header.Set("Authorization", "Bearer opaque-credential")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, second)
	if response.Code != http.StatusOK || workflow.directoryAfter != "application-049" {
		t.Fatalf("continuation status=%d after=%q body=%s", response.Code, workflow.directoryAfter, response.Body.String())
	}
	var continuation paasv1.ApplicationList
	if json.Unmarshal(response.Body.Bytes(), &continuation) != nil || len(continuation.Items) != 1 ||
		continuation.Items[0].Metadata.ID != "application-050" || continuation.NextAfter != "" ||
		authorizer.resolveCalls != 2 || authorizer.authorizeCalls != 2 || authorizer.batchCalls != 2 {
		t.Fatalf("continuation=%#v authorizer=%#v", continuation, authorizer)
	}

	inspections := workflow.directoryInspectCalls
	authorizer.resolveErr = port.ErrUnauthenticated
	revoked := httptest.NewRequest(http.MethodGet, "/v1/applications?after="+url.QueryEscape(page.NextAfter), nil)
	revoked.Header.Set("Authorization", "Bearer opaque-credential")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, revoked)
	if response.Code != http.StatusUnauthorized || workflow.directoryInspectCalls != inspections || authorizer.resolveCalls != 3 {
		t.Fatalf("revoked continuation status=%d inspections=%d/%d resolve=%d", response.Code,
			workflow.directoryInspectCalls, inspections, authorizer.resolveCalls)
	}
}

func TestApplicationDirectoryQueryIsClosed(t *testing.T) {
	validCursor := "pc1.opaque_continuation"
	for _, test := range []struct {
		raw  string
		want string
		ok   bool
	}{
		{"", "", true},
		{"after=" + validCursor, validCursor, true},
		{"after=application-a", "", false},
		{"after=", "", false},
		{"after=" + validCursor + "&after=" + validCursor, "", false},
		{"after=" + validCursor + "&pageSize=50", "", false},
		{"accountId=tenant-a", "", false},
		{"after=%0A", "", false},
		{"after=%70c1.opaque_continuation", "", false},
	} {
		t.Run(test.raw, func(t *testing.T) {
			got, err := parseApplicationAfter(test.raw)
			if (err == nil) != test.ok || got != test.want {
				t.Fatalf("parse got=%q err=%v", got, err)
			}
		})
	}
}

func TestHandlerRequiresInstallationBoundApplicationCursorKey(t *testing.T) {
	base := Config{InstallationID: "installation-one", CursorKey: testApplicationCursorKey(),
		Readiness: func(context.Context) (paasv1.Readiness, error) { return paasv1.Readiness{}, nil }}
	for name, mutate := range map[string]func(*Config){
		"missing installation": func(v *Config) { v.InstallationID = "" },
		"missing key":          func(v *Config) { v.CursorKey = nil },
		"short key":            func(v *Config) { v.CursorKey = make([]byte, 31) },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := base
			mutate(&candidate)
			if _, err := NewHandler(&fakeAuthorizer{}, &fakeWorkflow{}, &fakeExecutionWorkflow{}, &fakeEnrollmentWorkflow{},
				&fakeTerminalWorkflow{}, &fakeTerminalConnector{}, &fakeInstallationVerifier{}, candidate); err == nil {
				t.Fatal("invalid cursor authority accepted")
			}
		})
	}
}

func TestHandlerReadsExactApplicationThroughAccessKeySubjectResolution(t *testing.T) {
	labels := map[string]string{"environment": "production", "team": "payments"}
	metadata := testMetadata("application-key", "application-key")
	metadata.Labels = labels
	resource := paasv1.Application{APIVersion: paasv1.APIVersion, Kind: "Application", Metadata: metadata}
	authorizer := &fakeAuthorizer{}
	workflow := &fakeWorkflow{
		inspectSnapshot: &applicationlifecycle.ApplicationAuthorizationSnapshot{
			ID: metadata.ID, ResourceVersion: metadata.ResourceVersion, Labels: labels,
		},
		getApplicationResult: &resource,
	}
	handler := mustAccessKeyHandler(t, authorizer, workflow)
	request := httptest.NewRequest(http.MethodGet, "/v1/applications/application-key", nil)
	setAccessKeyEdgeHeaders(t, request, "/api/paas/v1/applications/application-key")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || authorizer.keyResolveCalls != 1 || authorizer.resolveCalls != 0 ||
		authorizer.accessKeyCalls != 1 || authorizer.authorizeCalls != 0 ||
		workflow.inspectApplicationCalls != 1 || workflow.getApplicationCalls != 1 {
		t.Fatalf("signed read status=%d key-resolve=%d bearer-resolve=%d key-authorize=%d bearer-authorize=%d inspect=%d get=%d body=%s",
			response.Code, authorizer.keyResolveCalls, authorizer.resolveCalls, authorizer.accessKeyCalls,
			authorizer.authorizeCalls, workflow.inspectApplicationCalls, workflow.getApplicationCalls, response.Body.String())
	}
	if authorizer.accessKeyRequest.Action != port.AuthorizeApplicationRead ||
		authorizer.accessKeyRequest.Resource != (paasv1.ResourceRef{Kind: port.ResourceApplication, ID: "application-key"}) ||
		authorizer.accessKeyRequest.SignedRequest.HTTP.Method != http.MethodGet ||
		authorizer.accessKeyRequest.SignedRequest.HTTP.EscapedPath != "/api/paas/v1/applications/application-key" ||
		!reflect.DeepEqual(authorizer.accessKeyRequest.ResourceLabels, labels) ||
		!workflow.readAuthorization.Subject.Equal(paasv1.SubjectRef{Type: paasv1.SubjectUser, ID: "user-authorized", AccessKeyID: "key-one"}) {
		t.Fatalf("signed read binding changed: request=%#v authorization=%#v", authorizer.accessKeyRequest, workflow.readAuthorization)
	}
	var got paasv1.Application
	if json.NewDecoder(response.Body).Decode(&got) != nil || got.Metadata.ID != metadata.ID || !reflect.DeepEqual(got.Metadata.Labels, labels) {
		t.Fatalf("signed read resource=%#v", got)
	}

	t.Run("body is rejected before IAM", func(t *testing.T) {
		authorizer := &fakeAuthorizer{}
		workflow := &fakeWorkflow{}
		handler := mustAccessKeyHandler(t, authorizer, workflow)
		request := httptest.NewRequest(http.MethodGet, "/v1/applications/application-key", strings.NewReader("{}"))
		request.Header.Set("Content-Type", "application/json")
		setAccessKeyEdgeHeaders(t, request, "/api/paas/v1/applications/application-key")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusBadRequest || authorizer.keyResolveCalls != 0 || authorizer.accessKeyCalls != 0 ||
			workflow.inspectApplicationCalls != 0 || workflow.getApplicationCalls != 0 {
			t.Fatalf("signed read body reached authority: status=%d resolve=%d authorize=%d inspect=%d get=%d",
				response.Code, authorizer.keyResolveCalls, authorizer.accessKeyCalls, workflow.inspectApplicationCalls, workflow.getApplicationCalls)
		}
	})

	t.Run("subject resolution fails closed", func(t *testing.T) {
		authorizer := &fakeAuthorizer{resolveErr: port.ErrAuthorizationUnavailable}
		workflow := &fakeWorkflow{}
		handler := mustAccessKeyHandler(t, authorizer, workflow)
		request := httptest.NewRequest(http.MethodGet, "/v1/applications/application-key", nil)
		setAccessKeyEdgeHeaders(t, request, "/api/paas/v1/applications/application-key")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusServiceUnavailable || authorizer.keyResolveCalls != 1 || authorizer.accessKeyCalls != 0 ||
			workflow.inspectApplicationCalls != 0 || workflow.getApplicationCalls != 0 {
			t.Fatalf("failed subject resolution leaked work: status=%d resolve=%d authorize=%d inspect=%d get=%d",
				response.Code, authorizer.keyResolveCalls, authorizer.accessKeyCalls, workflow.inspectApplicationCalls, workflow.getApplicationCalls)
		}
	})

	t.Run("final decision cannot switch subject", func(t *testing.T) {
		authorizer := &fakeAuthorizer{accessKeyResult: &port.Authorization{
			TenantID: "other-account", Subject: paasv1.SubjectRef{Type: paasv1.SubjectUser, ID: "other-user", AccessKeyID: "key-one"},
			DecisionID: "decision-other", RequestID: "request-test",
		}}
		workflow := &fakeWorkflow{inspectSnapshot: &applicationlifecycle.ApplicationAuthorizationSnapshot{
			ID: metadata.ID, ResourceVersion: metadata.ResourceVersion, Labels: labels,
		}}
		handler := mustAccessKeyHandler(t, authorizer, workflow)
		request := httptest.NewRequest(http.MethodGet, "/v1/applications/application-key", nil)
		setAccessKeyEdgeHeaders(t, request, "/api/paas/v1/applications/application-key")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusServiceUnavailable || authorizer.keyResolveCalls != 1 || authorizer.accessKeyCalls != 1 ||
			workflow.inspectApplicationCalls != 1 || workflow.getApplicationCalls != 0 {
			t.Fatalf("subject substitution reached resource: status=%d resolve=%d authorize=%d inspect=%d get=%d",
				response.Code, authorizer.keyResolveCalls, authorizer.accessKeyCalls, workflow.inspectApplicationCalls, workflow.getApplicationCalls)
		}
	})
}

func TestHandlerMutatesApplicationLabelsWithCurrentAndRequestedEvidence(t *testing.T) {
	authorizer := &fakeAuthorizer{}
	workflow := &fakeWorkflow{inspectSnapshot: &applicationlifecycle.ApplicationAuthorizationSnapshot{
		ID: "application-labels", ResourceVersion: 7,
		Labels: map[string]string{"environment": "production", "team": "platform"},
	}}
	handler := mustHandler(t, authorizer, workflow)

	set := jsonRequest(t, http.MethodPut, "/v1/applications/application-labels/labels/environment",
		paasv1.SetApplicationLabelRequest{Value: "staging"})
	set.Header.Set("Authorization", "Bearer opaque-credential")
	set.Header.Set("Idempotency-Key", "set-application-environment")
	set.Header.Set("If-Match", `"7"`)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, set)
	if response.Code != http.StatusOK || workflow.setApplicationLabelCalls != 1 ||
		workflow.setApplicationLabel.ApplicationID != "application-labels" ||
		workflow.setApplicationLabel.LabelKey != "environment" || workflow.setApplicationLabel.Value != "staging" ||
		workflow.setApplicationLabel.ExpectedResourceVersion != 7 ||
		workflow.setApplicationLabel.IdempotencyKey != "set-application-environment" {
		t.Fatalf("set label status=%d command=%#v body=%s", response.Code, workflow.setApplicationLabel, response.Body.String())
	}
	if authorizer.request.Action != port.AuthorizeApplicationLabelSet ||
		!reflect.DeepEqual(authorizer.request.ResourceLabels, workflow.inspectSnapshot.Labels) ||
		!reflect.DeepEqual(authorizer.request.RequestLabels, map[string]string{"environment": "staging"}) ||
		!reflect.DeepEqual(workflow.setApplicationLabel.Authorization.ResourceTags, []iamv1.AuthorizationTag{{Key: "environment", Value: "production"}}) ||
		!reflect.DeepEqual(workflow.setApplicationLabel.Authorization.RequestTags, []iamv1.AuthorizationTag{{Key: "environment", Value: "staging"}}) {
		t.Fatalf("set label authorization request=%#v command=%#v", authorizer.request, workflow.setApplicationLabel)
	}
	if response.Header().Get("ETag") != `"8"` || response.Header().Get("Location") != "/v1/applications/application-labels" {
		t.Fatalf("set label response headers=%#v", response.Header())
	}

	workflow.inspectSnapshot.ResourceVersion = 8
	workflow.inspectSnapshot.Labels["environment"] = "staging"
	deleteRequest := httptest.NewRequest(http.MethodDelete, "/v1/applications/application-labels/labels/environment", nil)
	deleteRequest.Header.Set("Authorization", "Bearer opaque-credential")
	deleteRequest.Header.Set("Idempotency-Key", "delete-application-environment")
	deleteRequest.Header.Set("If-Match", `"8"`)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, deleteRequest)
	if response.Code != http.StatusOK || workflow.deleteApplicationLabelCalls != 1 ||
		workflow.deleteApplicationLabel.ExpectedResourceVersion != 8 ||
		authorizer.request.Action != port.AuthorizeApplicationLabelDelete ||
		!reflect.DeepEqual(authorizer.request.RequestLabels, map[string]string{"environment": "staging"}) ||
		!reflect.DeepEqual(workflow.deleteApplicationLabel.Authorization.RequestTags, []iamv1.AuthorizationTag{{Key: "environment", Value: "staging"}}) {
		t.Fatalf("delete label status=%d request=%#v command=%#v body=%s", response.Code, authorizer.request, workflow.deleteApplicationLabel, response.Body.String())
	}
}

func TestHandlerMutatesApplicationLabelsThroughExactAccessKeyBoundary(t *testing.T) {
	for _, test := range []struct {
		name, method, value string
		action              iamv1.Action
		requestTags         []iamv1.AuthorizationTag
	}{
		{name: "set", method: http.MethodPut, value: "staging", action: port.AuthorizeApplicationLabelSet,
			requestTags: []iamv1.AuthorizationTag{{Key: "environment", Value: "staging"}}},
		{name: "delete", method: http.MethodDelete, action: port.AuthorizeApplicationLabelDelete,
			requestTags: []iamv1.AuthorizationTag{{Key: "environment", Value: "production"}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			authorizer := &fakeAuthorizer{}
			workflow := &fakeWorkflow{inspectSnapshot: &applicationlifecycle.ApplicationAuthorizationSnapshot{
				ID: "application-label-key", ResourceVersion: 7,
				Labels: map[string]string{"environment": "production", "team": "platform"},
			}}
			handler := mustAccessKeyHandler(t, authorizer, workflow)
			internalPath := "/v1/applications/application-label-key/labels/environment"
			var request *http.Request
			if test.method == http.MethodPut {
				request = jsonRequest(t, test.method, internalPath, paasv1.SetApplicationLabelRequest{Value: test.value})
			} else {
				request = httptest.NewRequest(test.method, internalPath, nil)
			}
			request.Header.Set("Idempotency-Key", test.name+"-application-label-key")
			request.Header.Set("If-Match", `"7"`)
			externalPath := "/api/paas" + internalPath
			setAccessKeyEdgeHeaders(t, request, externalPath)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != http.StatusOK || authorizer.keyResolveCalls != 1 || authorizer.resolveCalls != 0 ||
				authorizer.accessKeyCalls != 1 || authorizer.authorizeCalls != 0 {
				t.Fatalf("signed label %s status=%d keyResolve=%d bearerResolve=%d key=%d bearer=%d body=%s",
					test.name, response.Code, authorizer.keyResolveCalls, authorizer.resolveCalls,
					authorizer.accessKeyCalls, authorizer.authorizeCalls, response.Body.String())
			}
			expectedResourceTags := []iamv1.AuthorizationTag{{Key: "environment", Value: "production"}}
			if authorizer.accessKeyRequest.Action != test.action ||
				authorizer.accessKeyRequest.Resource != (paasv1.ResourceRef{Kind: port.ResourceApplication, ID: "application-label-key"}) ||
				!reflect.DeepEqual(authorizer.accessKeyRequest.ResourceLabels, workflow.inspectSnapshot.Labels) ||
				authorizer.accessKeyRequest.SignedRequest.HTTP.Method != test.method ||
				authorizer.accessKeyRequest.SignedRequest.HTTP.EscapedPath != externalPath ||
				authorizer.accessKeyRequest.SignedRequest.HTTP.IfMatch != `"7"` {
				t.Fatalf("signed label %s mapped to %#v", test.name, authorizer.accessKeyRequest)
			}
			var authorization port.Authorization
			if test.method == http.MethodPut {
				authorization = workflow.setApplicationLabel.Authorization
			} else {
				authorization = workflow.deleteApplicationLabel.Authorization
			}
			if !authorization.Subject.Equal(paasv1.SubjectRef{Type: paasv1.SubjectUser, ID: "user-authorized", AccessKeyID: "key-one"}) ||
				!reflect.DeepEqual(authorization.ResourceTags, expectedResourceTags) ||
				!reflect.DeepEqual(authorization.RequestTags, test.requestTags) {
				t.Fatalf("signed label %s lost key/tag evidence: %#v", test.name, authorization)
			}
		})
	}
}

func TestHandlerRejectsUndeclaredApplicationLabelBeforeIAM(t *testing.T) {
	authorizer := &fakeAuthorizer{}
	workflow := &fakeWorkflow{}
	handler := mustHandler(t, authorizer, workflow)
	request := jsonRequest(t, http.MethodPut, "/v1/applications/application-labels/labels/team",
		paasv1.SetApplicationLabelRequest{Value: "platform"})
	request.Header.Set("Authorization", "Bearer opaque-credential")
	request.Header.Set("Idempotency-Key", "set-undeclared-label")
	request.Header.Set("If-Match", `"1"`)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest || workflow.inspectApplicationCalls != 0 ||
		workflow.setApplicationLabelCalls != 0 || authorizer.request.Action != "" {
		t.Fatalf("undeclared label reached authority: status=%d request=%#v workflow=%#v", response.Code, authorizer.request, workflow)
	}
}

func TestWorkflowNoDesiredChangeProblemIsResourceNeutral(t *testing.T) {
	response := httptest.NewRecorder()
	writeWorkflowError(response, "request-no-change", applicationlifecycle.ErrNoDesiredChange)

	var problem paasv1.Problem
	if err := json.NewDecoder(response.Body).Decode(&problem); err != nil {
		t.Fatalf("decode problem: %v", err)
	}
	if response.Code != http.StatusConflict || problem.Code != paasv1.ErrorConflict ||
		problem.Title != "No desired change" || problem.Detail != "the requested desired state is unchanged" ||
		problem.Retryable {
		t.Fatalf("no-change problem = status %d, %#v", response.Code, problem)
	}
	if strings.Contains(strings.ToLower(problem.Detail), "deployment") {
		t.Fatalf("resource-neutral workflow error leaked Deployment terminology: %#v", problem)
	}
}

func TestHandlerFailsClosedOnIAMDenialAndUnavailableError(t *testing.T) {
	tests := []struct {
		name       string
		authorizer *fakeAuthorizer
		status     int
		forbidden  string
	}{
		{name: "denied", authorizer: &fakeAuthorizer{err: port.ErrPermissionDenied}, status: http.StatusForbidden},
		{
			name:       "unavailable",
			authorizer: &fakeAuthorizer{err: errors.Join(port.ErrAuthorizationUnavailable, errors.New("token=do-not-expose"))},
			status:     http.StatusServiceUnavailable,
			forbidden:  "do-not-expose",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			workflow := &fakeWorkflow{}
			handler := mustHandler(t, test.authorizer, workflow)
			request := httptest.NewRequest(http.MethodGet, "/v1/applications/application-a", nil)
			request.Header.Set("Authorization", "Bearer opaque-credential")
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != test.status {
				t.Fatalf("status = %d, body = %s", response.Code, response.Body.String())
			}
			if test.forbidden != "" && strings.Contains(response.Body.String(), test.forbidden) {
				t.Fatalf("IAM native error leaked: %s", response.Body.String())
			}
			if workflow.getApplicationCalls != 0 {
				t.Fatal("denied IAM request reached workflow")
			}
		})
	}
}

func TestHandlerRejectsInvalidSuccessfulIAMDecision(t *testing.T) {
	authorizer := &fakeAuthorizer{result: &port.Authorization{
		TenantID:   "tenant-authorized",
		Subject:    paasv1.SubjectRef{Type: paasv1.SubjectUser, ID: "user-authorized"},
		DecisionID: "decision-authorized", RequestID: "different-request",
	}}
	workflow := &fakeWorkflow{}
	handler := mustHandler(t, authorizer, workflow)
	request := httptest.NewRequest(http.MethodGet, "/v1/applications/application-a", nil)
	request.Header.Set("Authorization", "Bearer opaque-credential")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, body = %s", response.Code, response.Body.String())
	}
	if workflow.getApplicationCalls != 0 {
		t.Fatal("invalid IAM decision reached the workflow")
	}
}

func TestHandlerRequiresExactIfMatchForDeploymentMutation(t *testing.T) {
	authorizer := &fakeAuthorizer{}
	workflow := &fakeWorkflow{}
	handler := mustHandler(t, authorizer, workflow)
	request := jsonRequest(t, http.MethodPut, "/v1/deployments/deployment-a", paasv1.DeploymentSpec{})
	request.Header.Set("Authorization", "Bearer opaque-credential")
	request.Header.Set("Idempotency-Key", "update-deployment-a")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusPreconditionRequired {
		t.Fatalf("status = %d, body = %s", response.Code, response.Body.String())
	}
	if workflow.submitCalls != 0 {
		t.Fatal("update without If-Match reached workflow")
	}

	request = jsonRequest(t, http.MethodPut, "/v1/deployments/deployment-a", paasv1.DeploymentSpec{})
	request.Header.Set("Authorization", "Bearer opaque-credential")
	request.Header.Set("Idempotency-Key", "update-deployment-a")
	request.Header.Set("If-Match", `"7"`)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusAccepted {
		t.Fatalf("status = %d, body = %s", response.Code, response.Body.String())
	}
	if workflow.submitCommand.ExpectedResourceVersion != 7 {
		t.Fatalf("expected resource version = %d", workflow.submitCommand.ExpectedResourceVersion)
	}
	if authorizer.request.Action != port.AuthorizeDeploymentUpdate {
		t.Fatalf("running Deployment authorization action = %q", authorizer.request.Action)
	}

	request = jsonRequest(t, http.MethodPut, "/v1/deployments/deployment-a", paasv1.DeploymentSpec{
		DesiredState: paasv1.DeploymentDesiredStopped,
	})
	request.Header.Set("Authorization", "Bearer opaque-credential")
	request.Header.Set("Idempotency-Key", "stop-deployment-a")
	request.Header.Set("If-Match", `"7"`)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusAccepted {
		t.Fatalf("stop status = %d, body = %s", response.Code, response.Body.String())
	}
	if authorizer.request.Action != port.AuthorizeDeploymentStop {
		t.Fatalf("stopped Deployment authorization action = %q", authorizer.request.Action)
	}
}

func TestHandlerRoutesRollbackWithAuthorizedIdentityAndIfMatch(t *testing.T) {
	authorizer := &fakeAuthorizer{}
	workflow := &fakeWorkflow{}
	handler := mustHandler(t, authorizer, workflow)
	request := jsonRequest(
		t,
		http.MethodPost,
		"/v1/deployments/deployment-a/rollback",
		paasv1.RollbackDeploymentRequest{SourceGeneration: 2},
	)
	request.Header.Set("Authorization", "Bearer opaque-credential")
	request.Header.Set("Idempotency-Key", "rollback-deployment-a")
	request.Header.Set("If-Match", `"7"`)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusAccepted {
		t.Fatalf("status = %d, body = %s", response.Code, response.Body.String())
	}
	command := workflow.rollbackCommand
	if workflow.rollbackCalls != 1 || command.Authorization.TenantID != "tenant-authorized" ||
		command.DeploymentID != "deployment-a" || command.SourceGeneration != 2 ||
		command.ExpectedResourceVersion != 7 || command.IdempotencyKey != "rollback-deployment-a" {
		t.Fatalf("rollback command = %#v", command)
	}
	if authorizer.request.Action != port.AuthorizeDeploymentRollback ||
		authorizer.request.Resource != (paasv1.ResourceRef{Kind: "Deployment", ID: "deployment-a"}) {
		t.Fatalf("rollback authorization request = %#v", authorizer.request)
	}
}

func TestHandlerPassesIAMTenantToReadsAndIgnoresTenantHeader(t *testing.T) {
	authorizer := &fakeAuthorizer{}
	workflow := &fakeWorkflow{}
	handler := mustHandler(t, authorizer, workflow)
	request := httptest.NewRequest(http.MethodGet, "/v1/applications/application-a", nil)
	request.Header.Set("Authorization", "Bearer opaque-credential")
	request.Header.Set("X-Tenant-ID", "tenant-attacker")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", response.Code, response.Body.String())
	}
	if workflow.readAuthorization.TenantID != "tenant-authorized" ||
		workflow.readID != "application-a" {
		t.Fatalf("read authorization/id = %#v / %q", workflow.readAuthorization, workflow.readID)
	}
}

func TestHandlerBindsStoredApplicationLabelsAndRechecksAuthorizedSnapshot(t *testing.T) {
	authorizer := &fakeAuthorizer{}
	metadata := testMetadata("application-a", "application-a")
	metadata.ResourceVersion = 7
	metadata.Labels = map[string]string{
		"environment": "production",
		"team":        "payments",
	}
	application := paasv1.Application{
		APIVersion: paasv1.APIVersion,
		Kind:       "Application",
		Metadata:   metadata,
	}
	workflow := &fakeWorkflow{
		inspectSnapshot: &applicationlifecycle.ApplicationAuthorizationSnapshot{
			ID: metadata.ID, ResourceVersion: metadata.ResourceVersion, Labels: metadata.Labels,
		},
		getApplicationResult: &application,
	}
	handler := mustHandler(t, authorizer, workflow)
	request := httptest.NewRequest(http.MethodGet, "/v1/applications/application-a", nil)
	request.Header.Set("Authorization", "Bearer opaque-credential")
	request.Header.Set("X-Tenant-ID", "tenant-attacker")
	response := httptest.NewRecorder()

	handler.ServeHTTP(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	if authorizer.resolveCalls != 1 || workflow.inspectApplicationCalls != 1 || workflow.getApplicationCalls != 1 {
		t.Fatalf("resolve/inspect/read calls=%d/%d/%d", authorizer.resolveCalls, workflow.inspectApplicationCalls, workflow.getApplicationCalls)
	}
	if !reflect.DeepEqual(authorizer.request.ResourceLabels, metadata.Labels) {
		t.Fatalf("PEP did not bind the complete stored label set: %#v", authorizer.request.ResourceLabels)
	}
	expected := []iamv1.AuthorizationTag{{Key: "environment", Value: "production"}}
	if !reflect.DeepEqual(workflow.readAuthorization.ResourceTags, expected) {
		t.Fatalf("declared resource tags=%#v, want %#v", workflow.readAuthorization.ResourceTags, expected)
	}
	if workflow.inspectSubject.TenantID != "tenant-authorized" ||
		workflow.inspectSubject.Subject != (paasv1.SubjectRef{Type: paasv1.SubjectUser, ID: "user-authorized"}) {
		t.Fatalf("inspection subject=%#v", workflow.inspectSubject)
	}
}

func TestHandlerFailsClosedWhenApplicationAuthorizationFactsChange(t *testing.T) {
	baseMetadata := testMetadata("application-a", "application-a")
	baseMetadata.ResourceVersion = 7
	baseMetadata.Labels = map[string]string{"environment": "production", "team": "payments"}
	baseSnapshot := applicationlifecycle.ApplicationAuthorizationSnapshot{
		ID: baseMetadata.ID, ResourceVersion: baseMetadata.ResourceVersion, Labels: baseMetadata.Labels,
	}
	resourceTags := []iamv1.AuthorizationTag{{Key: "environment", Value: "production"}}

	tests := []struct {
		name       string
		authorizer *fakeAuthorizer
		workflow   *fakeWorkflow
	}{
		{
			name: "subject changed between resolution and authorization",
			authorizer: &fakeAuthorizer{result: &port.Authorization{
				TenantID: "tenant-other", Subject: paasv1.SubjectRef{Type: paasv1.SubjectUser, ID: "user-other"},
				DecisionID: "decision-authorized", RequestID: "request-test", ResourceTags: resourceTags,
			}},
			workflow: &fakeWorkflow{inspectSnapshot: &baseSnapshot},
		},
		{
			name:       "resource version changed after authorization",
			authorizer: &fakeAuthorizer{},
			workflow: &fakeWorkflow{
				inspectSnapshot: &baseSnapshot,
				getApplicationResult: &paasv1.Application{
					APIVersion: paasv1.APIVersion, Kind: "Application",
					Metadata: func() paasv1.ResourceMetadata {
						changed := baseMetadata
						changed.ResourceVersion++
						return changed
					}(),
				},
			},
		},
		{
			name:       "declared resource tag changed after authorization",
			authorizer: &fakeAuthorizer{},
			workflow: &fakeWorkflow{
				inspectSnapshot: &baseSnapshot,
				getApplicationResult: &paasv1.Application{
					APIVersion: paasv1.APIVersion, Kind: "Application",
					Metadata: func() paasv1.ResourceMetadata {
						changed := baseMetadata
						changed.Labels = map[string]string{"environment": "staging", "team": "payments"}
						return changed
					}(),
				},
			},
		},
		{
			name:       "missing resource appeared after authorization",
			authorizer: &fakeAuthorizer{},
			workflow: &fakeWorkflow{
				inspectErr: applicationlifecycle.ErrNotFound,
				getApplicationResult: &paasv1.Application{
					APIVersion: paasv1.APIVersion, Kind: "Application", Metadata: baseMetadata,
				},
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			handler := mustHandler(t, test.authorizer, test.workflow)
			request := httptest.NewRequest(http.MethodGet, "/v1/applications/application-a", nil)
			request.Header.Set("Authorization", "Bearer opaque-credential")
			response := httptest.NewRecorder()

			handler.ServeHTTP(response, request)

			if response.Code != http.StatusServiceUnavailable {
				t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
			}
		})
	}
}

func TestHandlerPreservesApplicationNotFoundWithoutAuthorizingAnAppearingResource(t *testing.T) {
	authorizer := &fakeAuthorizer{}
	workflow := &fakeWorkflow{
		inspectErr:        applicationlifecycle.ErrNotFound,
		getApplicationErr: applicationlifecycle.ErrNotFound,
	}
	handler := mustHandler(t, authorizer, workflow)
	request := httptest.NewRequest(http.MethodGet, "/v1/applications/application-a", nil)
	request.Header.Set("Authorization", "Bearer opaque-credential")
	response := httptest.NewRecorder()

	handler.ServeHTTP(response, request)

	if response.Code != http.StatusNotFound || workflow.inspectApplicationCalls != 1 || workflow.getApplicationCalls != 1 {
		t.Fatalf("status=%d inspect/read=%d/%d body=%s", response.Code, workflow.inspectApplicationCalls, workflow.getApplicationCalls, response.Body.String())
	}
	if authorizer.request.ResourceLabels != nil || workflow.readAuthorization.ResourceTags != nil {
		t.Fatalf("missing resource acquired tags: request=%#v authorization=%#v", authorizer.request.ResourceLabels, workflow.readAuthorization.ResourceTags)
	}
}

func TestHandlerUsesSocketPeerInsteadOfCallerForwardingHeaders(t *testing.T) {
	authorizer := &fakeAuthorizer{}
	workflow := &fakeWorkflow{}
	handler := mustHandler(t, authorizer, workflow)
	request := httptest.NewRequest(http.MethodGet, "/v1/applications/application-a", nil)
	request.RemoteAddr = "198.51.100.23:443"
	request.Header.Set("Authorization", "Bearer opaque-credential")
	request.Header.Set("Forwarded", "for=203.0.113.99")
	request.Header.Set("X-Forwarded-For", "203.0.113.98, 203.0.113.97")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || authorizer.request.SourceIP != "198.51.100.23" || workflow.getApplicationCalls != 1 {
		t.Fatalf("socket authority status=%d request=%#v calls=%d", response.Code, authorizer.request, workflow.getApplicationCalls)
	}
}

func TestHandlerFailsClosedWithoutCanonicalSocketPeer(t *testing.T) {
	for _, remote := range []string{"", "198.51.100.23", "198.51.100.23:0", "0.0.0.0:443", "[::]:443", "[::ffff:192.0.2.1]:443"} {
		t.Run(remote, func(t *testing.T) {
			authorizer := &fakeAuthorizer{}
			workflow := &fakeWorkflow{}
			handler := mustHandler(t, authorizer, workflow)
			request := httptest.NewRequest(http.MethodGet, "/v1/applications/application-a", nil)
			request.RemoteAddr = remote
			request.Header.Set("Authorization", "Bearer opaque-credential")
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != http.StatusServiceUnavailable || !reflect.DeepEqual(authorizer.request, port.AuthorizationRequest{}) || workflow.getApplicationCalls != 0 {
				t.Fatalf("invalid socket authority remote=%q status=%d request=%#v calls=%d", remote, response.Code, authorizer.request, workflow.getApplicationCalls)
			}
		})
	}
}

type fakeAuthorizer struct {
	request              port.AuthorizationRequest
	accessKeyRequest     port.AccessKeyAuthorizationRequest
	batchRequest         port.AuthorizationBatchRequest
	accessKeyListRequest port.AccessKeyListAuthorizationRequest
	resolveRequest       port.SubjectResolutionRequest
	resolveCalls         int
	keyResolveCalls      int
	authorizeCalls       int
	accessKeyCalls       int
	batchCalls           int
	accessKeyListCalls   int
	err                  error
	accessKeyErr         error
	batchErr             error
	accessKeyListErr     error
	resolveErr           error
	result               *port.Authorization
	accessKeyResult      *port.Authorization
	batchResult          *port.AuthorizationBatch
	batchAllowed         []bool
	accessKeyListResult  *port.AccessKeyListAuthorization
	resolveResult        *port.AuthorizationSubjectContext
}

func (authorizer *fakeAuthorizer) AuthorizeBatch(
	_ context.Context,
	request port.AuthorizationBatchRequest,
) (port.AuthorizationBatch, error) {
	authorizer.batchCalls++
	authorizer.batchRequest = request
	if authorizer.batchErr != nil {
		return port.AuthorizationBatch{}, authorizer.batchErr
	}
	if authorizer.batchResult != nil {
		return *authorizer.batchResult, nil
	}
	result := port.AuthorizationBatch{
		TenantID: "tenant-authorized", Subject: paasv1.SubjectRef{Type: paasv1.SubjectUser, ID: "user-authorized"},
		Items: make([]port.AuthorizationBatchItem, len(request.Requests)),
	}
	for index, item := range request.Requests {
		mapped, err := port.NewIAMAuthorizationRequest(item)
		if err != nil {
			return port.AuthorizationBatch{}, err
		}
		allowed := true
		if authorizer.batchAllowed != nil {
			allowed = index < len(authorizer.batchAllowed) && authorizer.batchAllowed[index]
		}
		result.Items[index] = port.AuthorizationBatchItem{Resource: item.Resource, Allowed: allowed,
			DecisionID: "decision-batch-" + strconv.Itoa(index), RequestID: item.RequestID,
			RequestTags: mapped.RequestTags, ResourceTags: mapped.ResourceTags}
	}
	return result, nil
}

func (authorizer *fakeAuthorizer) AuthorizeAccessKeyList(
	_ context.Context,
	request port.AccessKeyListAuthorizationRequest,
) (port.AccessKeyListAuthorization, error) {
	authorizer.accessKeyListCalls++
	authorizer.accessKeyListRequest = request
	if authorizer.accessKeyListErr != nil {
		return port.AccessKeyListAuthorization{}, authorizer.accessKeyListErr
	}
	if authorizer.accessKeyListResult != nil {
		return *authorizer.accessKeyListResult, nil
	}
	collectionRequest, err := port.NewIAMAccessKeyAuthorizationRequest(request.Collection)
	if err != nil {
		return port.AccessKeyListAuthorization{}, err
	}
	subject := paasv1.SubjectRef{Type: paasv1.SubjectUser, ID: "user-authorized",
		AccessKeyID: string(request.Collection.SignedRequest.Parameters.AccessKeyID)}
	result := port.AccessKeyListAuthorization{
		Collection: port.Authorization{TenantID: "tenant-authorized", Subject: subject,
			DecisionID: "decision-collection", RequestID: request.Collection.RequestID,
			RequestTags: collectionRequest.RequestTags, ResourceTags: collectionRequest.ResourceTags},
		Instances: port.AuthorizationBatch{TenantID: "tenant-authorized", Subject: subject,
			Items: make([]port.AuthorizationBatchItem, len(request.Instances))},
	}
	for index, item := range request.Instances {
		mapped, mapErr := port.NewIAMAccessKeyAuthorizationRequest(item)
		if mapErr != nil {
			return port.AccessKeyListAuthorization{}, mapErr
		}
		result.Instances.Items[index] = port.AuthorizationBatchItem{Resource: item.Resource, Allowed: true,
			DecisionID: "decision-key-list-" + strconv.Itoa(index), RequestID: item.RequestID,
			RequestTags: mapped.RequestTags, ResourceTags: mapped.ResourceTags}
	}
	return result, nil
}

func (authorizer *fakeAuthorizer) ResolveAccessKeySubject(
	_ context.Context,
	signed iamv1.AccessKeySignedRequest,
) (port.AuthorizationSubjectContext, error) {
	authorizer.keyResolveCalls++
	if authorizer.resolveErr != nil {
		return port.AuthorizationSubjectContext{}, authorizer.resolveErr
	}
	if authorizer.resolveResult != nil {
		return *authorizer.resolveResult, nil
	}
	profile, _ := iamv1.LookupAuthorizationProfile(iamv1.ProductPaaS)
	_, digest, _ := iamv1.CanonicalizeAuthorizationProfile(profile)
	return port.AuthorizationSubjectContext{
		TenantID: "tenant-authorized",
		Subject: paasv1.SubjectRef{Type: paasv1.SubjectUser, ID: "user-authorized",
			AccessKeyID: string(signed.Parameters.AccessKeyID)},
		Profile: iamv1.AuthorizationProfileReference{Product: profile.Product, Revision: profile.Revision, ContentDigest: digest},
	}, nil
}

func (authorizer *fakeAuthorizer) ResolveSubject(
	_ context.Context,
	request port.SubjectResolutionRequest,
) (port.AuthorizationSubjectContext, error) {
	authorizer.resolveCalls++
	authorizer.resolveRequest = request
	if authorizer.resolveErr != nil {
		return port.AuthorizationSubjectContext{}, authorizer.resolveErr
	}
	if authorizer.resolveResult != nil {
		return *authorizer.resolveResult, nil
	}
	profile, _ := iamv1.LookupAuthorizationProfile(iamv1.ProductPaaS)
	_, digest, _ := iamv1.CanonicalizeAuthorizationProfile(profile)
	return port.AuthorizationSubjectContext{
		TenantID: "tenant-authorized",
		Subject:  paasv1.SubjectRef{Type: paasv1.SubjectUser, ID: "user-authorized"},
		Profile: iamv1.AuthorizationProfileReference{
			Product: profile.Product, Revision: profile.Revision, ContentDigest: digest,
		},
	}, nil
}

func (authorizer *fakeAuthorizer) Authorize(
	_ context.Context,
	request port.AuthorizationRequest,
) (port.Authorization, error) {
	authorizer.authorizeCalls++
	authorizer.request = request
	if authorizer.err != nil {
		return port.Authorization{}, authorizer.err
	}
	if authorizer.result != nil {
		return *authorizer.result, nil
	}
	iamRequest, err := port.NewIAMAuthorizationRequest(request)
	if err != nil {
		return port.Authorization{}, err
	}
	return port.Authorization{
		TenantID:   "tenant-authorized",
		Subject:    paasv1.SubjectRef{Type: paasv1.SubjectUser, ID: "user-authorized"},
		DecisionID: "decision-authorized", RequestID: request.RequestID,
		RequestTags:  iamRequest.RequestTags,
		ResourceTags: iamRequest.ResourceTags,
		AuditID:      "audit-authorized",
	}, nil
}

func (authorizer *fakeAuthorizer) AuthorizeAccessKey(
	_ context.Context,
	request port.AccessKeyAuthorizationRequest,
) (port.Authorization, error) {
	authorizer.accessKeyCalls++
	authorizer.accessKeyRequest = request
	if authorizer.accessKeyErr != nil {
		return port.Authorization{}, authorizer.accessKeyErr
	}
	if authorizer.accessKeyResult != nil {
		return *authorizer.accessKeyResult, nil
	}
	iamRequest, err := port.NewIAMAccessKeyAuthorizationRequest(request)
	if err != nil {
		return port.Authorization{}, err
	}
	return port.Authorization{
		TenantID: "tenant-authorized",
		Subject: paasv1.SubjectRef{Type: paasv1.SubjectUser, ID: "user-authorized",
			AccessKeyID: string(request.SignedRequest.Parameters.AccessKeyID)},
		DecisionID: "decision-authorized", RequestID: request.RequestID,
		RequestTags: iamRequest.RequestTags, ResourceTags: iamRequest.ResourceTags,
		AuditID: "audit-authorized",
	}, nil
}

type fakeExecutionWorkflow struct{}

func (*fakeExecutionWorkflow) CreatePool(context.Context, executionadmission.CreatePoolCommand) (paasv1.ExecutionPool, paasv1.Operation, bool, error) {
	return paasv1.ExecutionPool{}, paasv1.Operation{}, false, errors.New("unexpected CreatePool")
}
func (*fakeExecutionWorkflow) RegisterTarget(context.Context, executionadmission.RegisterTargetCommand) (paasv1.ExecutionTarget, paasv1.Operation, bool, error) {
	return paasv1.ExecutionTarget{}, paasv1.Operation{}, false, errors.New("unexpected RegisterTarget")
}
func (*fakeExecutionWorkflow) TransitionTarget(context.Context, executionadmission.TransitionTargetCommand) (executionadmission.TransitionTargetResult, error) {
	return executionadmission.TransitionTargetResult{}, errors.New("unexpected TransitionTarget")
}
func (*fakeExecutionWorkflow) GetPool(context.Context, port.Authorization, paasv1.ResourceID) (paasv1.ExecutionPool, error) {
	return paasv1.ExecutionPool{}, errors.New("unexpected GetPool")
}
func (*fakeExecutionWorkflow) ListPools(context.Context, port.Authorization) (paasv1.ExecutionPoolList, error) {
	return paasv1.ExecutionPoolList{}, errors.New("unexpected ListPools")
}
func (*fakeExecutionWorkflow) GetTarget(context.Context, port.Authorization, paasv1.ResourceID) (paasv1.ExecutionTarget, error) {
	return paasv1.ExecutionTarget{}, errors.New("unexpected GetTarget")
}
func (*fakeExecutionWorkflow) ListTargets(context.Context, port.Authorization) (paasv1.ExecutionTargetList, error) {
	return paasv1.ExecutionTargetList{}, errors.New("unexpected ListTargets")
}
func (*fakeExecutionWorkflow) GetOperation(context.Context, port.Authorization, paasv1.OperationID) (paasv1.Operation, error) {
	return paasv1.Operation{}, errors.New("unexpected platform GetOperation")
}

type fakeEnrollmentWorkflow struct{}

func (*fakeEnrollmentWorkflow) Create(context.Context, nodeenrollment.CreateCommand) (nodeenrollment.CreateResult, error) {
	return nodeenrollment.CreateResult{}, errors.New("unexpected enrollment Create")
}
func (*fakeEnrollmentWorkflow) Exchange(context.Context, nodeenrollment.ExchangeCommand) (nodeenrollment.ExchangeResult, error) {
	return nodeenrollment.ExchangeResult{}, errors.New("unexpected enrollment Exchange")
}
func (*fakeEnrollmentWorkflow) Complete(context.Context, nodeenrollment.CompleteCommand) (nodeenrollment.CompleteResult, error) {
	return nodeenrollment.CompleteResult{}, errors.New("unexpected enrollment Complete")
}
func (*fakeEnrollmentWorkflow) CreateRecoveryChallenge(context.Context, nodeenrollment.RecoveryChallengeCommand) (nodeenrollment.RecoveryChallengeResult, error) {
	return nodeenrollment.RecoveryChallengeResult{}, errors.New("unexpected enrollment CreateRecoveryChallenge")
}
func (*fakeEnrollmentWorkflow) RecoverExchange(context.Context, nodeenrollment.RecoverExchangeCommand) (nodeenrollment.ExchangeResult, error) {
	return nodeenrollment.ExchangeResult{}, errors.New("unexpected enrollment RecoverExchange")
}
func (*fakeEnrollmentWorkflow) Get(context.Context, port.Authorization, paasv1.ResourceID) (paasv1.NodeEnrollment, error) {
	return paasv1.NodeEnrollment{}, errors.New("unexpected enrollment Get")
}
func (*fakeEnrollmentWorkflow) List(context.Context, port.Authorization) (paasv1.NodeEnrollmentList, error) {
	return paasv1.NodeEnrollmentList{}, errors.New("unexpected enrollment List")
}
func (*fakeEnrollmentWorkflow) Revoke(context.Context, nodeenrollment.RevokeCommand) (nodeenrollment.RevokeResult, error) {
	return nodeenrollment.RevokeResult{}, errors.New("unexpected enrollment Revoke")
}
func (*fakeEnrollmentWorkflow) Regenerate(context.Context, nodeenrollment.RegenerateCommand) (nodeenrollment.CreateResult, error) {
	return nodeenrollment.CreateResult{}, errors.New("unexpected enrollment Regenerate")
}

type fakeTerminalWorkflow struct{}

func (*fakeTerminalWorkflow) Create(context.Context, terminalsession.CreateCommand) (terminalsession.CreateResult, error) {
	return terminalsession.CreateResult{}, errors.New("unexpected terminal Create")
}
func (*fakeTerminalWorkflow) Consume(context.Context, paasv1.ResourceID, string) (terminalsession.StoredSession, error) {
	return terminalsession.StoredSession{}, errors.New("unexpected terminal Consume")
}
func (*fakeTerminalWorkflow) Activate(context.Context, terminalsession.StoredSession) (terminalsession.StoredSession, error) {
	return terminalsession.StoredSession{}, errors.New("unexpected terminal Activate")
}
func (*fakeTerminalWorkflow) End(context.Context, paasv1.TenantID, paasv1.ResourceID, paasv1.TerminalSessionOutcome) (terminalsession.StoredSession, bool, error) {
	return terminalsession.StoredSession{}, false, errors.New("unexpected terminal End")
}
func (*fakeTerminalWorkflow) Close(context.Context, terminalsession.CloseCommand) (terminalsession.StoredSession, bool, error) {
	return terminalsession.StoredSession{}, false, errors.New("unexpected terminal Close")
}

type fakeTerminalConnector struct{}

func (*fakeTerminalConnector) OpenTerminal(context.Context, string, nodev1.TerminalOpenRequest) (port.TerminalConnection, error) {
	return nil, port.ErrTerminalUnavailable
}

type fakeWorkflow struct {
	createApplicationCalls             int
	createApplicationCommand           applicationlifecycle.CreateApplicationCommand
	createConfigurationCalls           int
	createConfigurationCommand         applicationlifecycle.CreateConfigurationCommand
	createConfigurationRevisionCalls   int
	createConfigurationRevisionCommand applicationlifecycle.CreateConfigurationRevisionCommand
	createApplicationRevisionCalls     int
	createApplicationRevisionCommand   applicationlifecycle.CreateApplicationRevisionCommand
	setApplicationLabelCalls           int
	setApplicationLabel                applicationlifecycle.SetApplicationLabelCommand
	deleteApplicationLabelCalls        int
	deleteApplicationLabel             applicationlifecycle.DeleteApplicationLabelCommand
	submitCalls                        int
	submitCommand                      applicationlifecycle.SubmitCommand
	rollbackCalls                      int
	rollbackCommand                    applicationlifecycle.RollbackCommand
	getApplicationCalls                int
	inspectApplicationCalls            int
	readAuthorization                  port.Authorization
	readID                             paasv1.ResourceID
	inspectSubject                     port.AuthorizationSubjectContext
	inspectSnapshot                    *applicationlifecycle.ApplicationAuthorizationSnapshot
	inspectErr                         error
	getApplicationResult               *paasv1.Application
	getApplicationErr                  error
	directorySnapshot                  applicationlifecycle.ApplicationDirectorySnapshot
	directoryAfter                     paasv1.ResourceID
	directorySubject                   port.AuthorizationSubjectContext
	directoryInspectCalls              int
	directoryInspectErr                error
	directoryReadCommand               applicationlifecycle.ReadApplicationDirectoryCommand
	directoryItems                     []paasv1.Application
	directoryReadErr                   error
}

type fakeInstallationVerifier struct {
	calls   int
	command verifyinstallation.Command
	result  paasv1.InstallationVerification
	err     error
}

func (value *fakeInstallationVerifier) VerifyInstallation(
	_ context.Context,
	command verifyinstallation.Command,
) (paasv1.InstallationVerification, error) {
	value.calls++
	value.command = command
	return value.result, value.err
}

func (workflow *fakeWorkflow) CreateApplication(
	_ context.Context,
	command applicationlifecycle.CreateApplicationCommand,
) (paasv1.Application, paasv1.Operation, bool, error) {
	workflow.createApplicationCalls++
	workflow.createApplicationCommand = command
	resource := paasv1.Application{Metadata: testMetadata(command.Request.ID, command.Request.Name)}
	operation := testOperation("Application", resource.Metadata.ID, paasv1.OperationCreateApplication, paasv1.OperationSucceeded)
	operation.RequestedBy = command.Authorization.Subject
	return resource, operation, false, nil
}

func (workflow *fakeWorkflow) SetApplicationLabel(
	_ context.Context,
	command applicationlifecycle.SetApplicationLabelCommand,
) (applicationlifecycle.ApplicationLabelResult, error) {
	workflow.setApplicationLabelCalls++
	workflow.setApplicationLabel = command
	return applicationlifecycle.ApplicationLabelResult{
		Operation:       testOperation("Application", command.ApplicationID, paasv1.OperationSetApplicationLabel, paasv1.OperationSucceeded),
		ResourceVersion: command.ExpectedResourceVersion + 1,
	}, nil
}

func (workflow *fakeWorkflow) DeleteApplicationLabel(
	_ context.Context,
	command applicationlifecycle.DeleteApplicationLabelCommand,
) (applicationlifecycle.ApplicationLabelResult, error) {
	workflow.deleteApplicationLabelCalls++
	workflow.deleteApplicationLabel = command
	return applicationlifecycle.ApplicationLabelResult{
		Operation:       testOperation("Application", command.ApplicationID, paasv1.OperationDeleteApplicationLabel, paasv1.OperationSucceeded),
		ResourceVersion: command.ExpectedResourceVersion + 1,
	}, nil
}

func (workflow *fakeWorkflow) CreateConfiguration(
	_ context.Context,
	command applicationlifecycle.CreateConfigurationCommand,
) (paasv1.Configuration, paasv1.Operation, bool, error) {
	workflow.createConfigurationCalls++
	workflow.createConfigurationCommand = command
	resource := paasv1.Configuration{Metadata: testMetadata(command.Request.ID, command.Request.Name), ApplicationID: command.Request.ApplicationID}
	operation := testOperation("Configuration", resource.Metadata.ID, paasv1.OperationCreateConfiguration, paasv1.OperationSucceeded)
	operation.RequestedBy = command.Authorization.Subject
	return resource, operation, false, nil
}

func (workflow *fakeWorkflow) CreateConfigurationRevision(
	_ context.Context,
	command applicationlifecycle.CreateConfigurationRevisionCommand,
) (paasv1.ConfigurationRevision, paasv1.Operation, bool, error) {
	workflow.createConfigurationRevisionCalls++
	workflow.createConfigurationRevisionCommand = command
	resource := paasv1.ConfigurationRevision{Metadata: testMetadata(command.Request.ID, command.Request.Name), Spec: command.Request.Spec}
	operation := testOperation("ConfigurationRevision", resource.Metadata.ID, paasv1.OperationCreateConfigurationRevision, paasv1.OperationSucceeded)
	operation.RequestedBy = command.Authorization.Subject
	return resource, operation, false, nil
}

func (workflow *fakeWorkflow) CreateApplicationRevision(
	_ context.Context,
	command applicationlifecycle.CreateApplicationRevisionCommand,
) (paasv1.ApplicationRevision, paasv1.Operation, bool, error) {
	workflow.createApplicationRevisionCalls++
	workflow.createApplicationRevisionCommand = command
	resource := paasv1.ApplicationRevision{Metadata: testMetadata(command.Request.ID, command.Request.Name), Spec: command.Request.Spec}
	operation := testOperation("ApplicationRevision", resource.Metadata.ID, paasv1.OperationCreateApplicationRevision, paasv1.OperationSucceeded)
	operation.RequestedBy = command.Authorization.Subject
	return resource, operation, false, nil
}

func (workflow *fakeWorkflow) Submit(
	_ context.Context,
	command applicationlifecycle.SubmitCommand,
) (applicationlifecycle.Result, error) {
	workflow.submitCalls++
	workflow.submitCommand = command
	deployment := paasv1.Deployment{
		Metadata: testMetadata(command.DeploymentID, "deployment-a"), Generation: 1,
	}
	operation := testOperation("Deployment", command.DeploymentID, paasv1.OperationDeploy, paasv1.OperationAccepted)
	operation.RequestedBy = command.Authorization.Subject
	return applicationlifecycle.Result{Deployment: deployment, Operation: operation}, nil
}

func (workflow *fakeWorkflow) ReleaseArtifact(_ context.Context, command applicationlifecycle.ReleaseArtifactCommand) (applicationlifecycle.Result, error) {
	return applicationlifecycle.Result{}, applicationlifecycle.ErrInvalidArgument
}

func (workflow *fakeWorkflow) Rollback(
	_ context.Context,
	command applicationlifecycle.RollbackCommand,
) (applicationlifecycle.Result, error) {
	workflow.rollbackCalls++
	workflow.rollbackCommand = command
	deployment := paasv1.Deployment{
		Metadata: testMetadata(command.DeploymentID, "deployment-a"), Generation: 3,
	}
	return applicationlifecycle.Result{
		Deployment: deployment,
		Operation:  testOperation("Deployment", command.DeploymentID, paasv1.OperationRollback, paasv1.OperationAccepted),
	}, nil
}

func (workflow *fakeWorkflow) GetApplication(
	_ context.Context,
	authorization port.Authorization,
	id paasv1.ResourceID,
) (paasv1.Application, error) {
	workflow.getApplicationCalls++
	workflow.readAuthorization, workflow.readID = authorization, id
	if workflow.getApplicationResult != nil || workflow.getApplicationErr != nil {
		if workflow.getApplicationResult == nil {
			return paasv1.Application{}, workflow.getApplicationErr
		}
		return *workflow.getApplicationResult, workflow.getApplicationErr
	}
	return paasv1.Application{
		APIVersion: paasv1.APIVersion, Kind: "Application", Metadata: testMetadata(id, "application-a"),
	}, nil
}

func (workflow *fakeWorkflow) InspectApplicationAuthorization(
	_ context.Context,
	subject port.AuthorizationSubjectContext,
	id paasv1.ResourceID,
) (applicationlifecycle.ApplicationAuthorizationSnapshot, error) {
	workflow.inspectApplicationCalls++
	workflow.inspectSubject, workflow.readID = subject, id
	if workflow.inspectSnapshot != nil || workflow.inspectErr != nil {
		if workflow.inspectSnapshot == nil {
			return applicationlifecycle.ApplicationAuthorizationSnapshot{}, workflow.inspectErr
		}
		return *workflow.inspectSnapshot, workflow.inspectErr
	}
	metadata := testMetadata(id, "application-a")
	return applicationlifecycle.ApplicationAuthorizationSnapshot{
		ID: metadata.ID, ResourceVersion: metadata.ResourceVersion, Labels: metadata.Labels,
	}, nil
}

func (workflow *fakeWorkflow) InspectApplicationDirectory(
	_ context.Context,
	subject port.AuthorizationSubjectContext,
	after paasv1.ResourceID,
) (applicationlifecycle.ApplicationDirectorySnapshot, error) {
	workflow.directoryInspectCalls++
	workflow.directorySubject, workflow.directoryAfter = subject, after
	return workflow.directorySnapshot, workflow.directoryInspectErr
}

func (workflow *fakeWorkflow) ReadApplicationDirectory(
	_ context.Context,
	command applicationlifecycle.ReadApplicationDirectoryCommand,
) ([]paasv1.Application, error) {
	workflow.directoryReadCommand = command
	if workflow.directoryItems == nil {
		return nil, workflow.directoryReadErr
	}
	items := make([]paasv1.Application, len(workflow.directoryItems))
	copy(items, workflow.directoryItems)
	return items, workflow.directoryReadErr
}

func (workflow *fakeWorkflow) GetConfiguration(context.Context, port.Authorization, paasv1.ResourceID) (paasv1.Configuration, error) {
	return paasv1.Configuration{}, errors.New("unexpected GetConfiguration")
}

func (workflow *fakeWorkflow) GetConfigurationRevision(context.Context, port.Authorization, paasv1.ResourceID) (paasv1.ConfigurationRevision, error) {
	return paasv1.ConfigurationRevision{}, errors.New("unexpected GetConfigurationRevision")
}

func (workflow *fakeWorkflow) GetApplicationRevision(context.Context, port.Authorization, paasv1.ResourceID) (paasv1.ApplicationRevision, error) {
	return paasv1.ApplicationRevision{}, errors.New("unexpected GetApplicationRevision")
}

func (workflow *fakeWorkflow) GetDeployment(context.Context, port.Authorization, paasv1.ResourceID) (paasv1.Deployment, error) {
	return paasv1.Deployment{}, errors.New("unexpected GetDeployment")
}

func (workflow *fakeWorkflow) ListDeployments(context.Context, port.Authorization, paasv1.ResourceID) (paasv1.DeploymentList, error) {
	return paasv1.DeploymentList{}, errors.New("unexpected ListDeployments")
}

func (workflow *fakeWorkflow) GetDeploymentReleaseImpact(context.Context, port.Authorization, port.Authorization, paasv1.Deployment) (paasv1.DeploymentReleaseImpact, error) {
	return paasv1.DeploymentReleaseImpact{}, errors.New("unexpected GetDeploymentReleaseImpact")
}

func (workflow *fakeWorkflow) GetDeploymentRuntime(context.Context, port.Authorization, paasv1.ResourceID) (paasv1.DeploymentRuntimeSnapshot, error) {
	return paasv1.DeploymentRuntimeSnapshot{}, errors.New("unexpected GetDeploymentRuntime")
}

func (workflow *fakeWorkflow) GetDeploymentGeneration(context.Context, port.Authorization, paasv1.ResourceID, uint64) (paasv1.DeploymentGeneration, error) {
	return paasv1.DeploymentGeneration{}, errors.New("unexpected GetDeploymentGeneration")
}

func (workflow *fakeWorkflow) GetOperation(context.Context, port.Authorization, paasv1.OperationID) (paasv1.Operation, error) {
	return paasv1.Operation{}, errors.New("unexpected GetOperation")
}

func mustHandler(t *testing.T, authorizer port.Authorizer, workflow Workflow) http.Handler {
	return mustHandlerWithVerifier(t, authorizer, workflow, &fakeInstallationVerifier{})
}

func mustAccessKeyHandler(t *testing.T, authorizer port.Authorizer, workflow Workflow) http.Handler {
	t.Helper()
	handler, err := NewHandler(authorizer, workflow, &fakeExecutionWorkflow{}, &fakeEnrollmentWorkflow{},
		&fakeTerminalWorkflow{}, &fakeTerminalConnector{}, &fakeInstallationVerifier{}, Config{
			NorthboundOrigin: "https://api.example.test:443", InstallationID: "installation-one",
			EdgeAssertion: testEdgeAssertion(),
			CursorKey:     testApplicationCursorKey(),
			NewRequestID:  func() (string, error) { return "request-test", nil },
			Readiness: func(context.Context) (paasv1.Readiness, error) {
				return paasv1.Readiness{APIVersion: paasv1.APIVersion, Kind: "Readiness", State: paasv1.ReadinessReady,
					SchemaVersion: 1, CheckedAt: time.Date(2026, 8, 26, 3, 4, 5, 0, time.UTC)}, nil
			},
		})
	if err != nil {
		t.Fatalf("create AccessKey HTTP handler: %v", err)
	}
	return handler
}

func mustHandlerWithVerifier(
	t *testing.T,
	authorizer port.Authorizer,
	workflow Workflow,
	verifier InstallationVerifier,
) http.Handler {
	t.Helper()
	handler, err := NewHandler(authorizer, workflow, &fakeExecutionWorkflow{}, &fakeEnrollmentWorkflow{},
		&fakeTerminalWorkflow{}, &fakeTerminalConnector{}, verifier, Config{
			InstallationID: "installation-test", CursorKey: testApplicationCursorKey(),
			NewRequestID: func() (string, error) { return "request-test", nil },
			Readiness: func(context.Context) (paasv1.Readiness, error) {
				return paasv1.Readiness{
					APIVersion: paasv1.APIVersion, Kind: "Readiness", State: paasv1.ReadinessReady,
					SchemaVersion: 1, CheckedAt: time.Date(2026, 8, 26, 3, 4, 5, 0, time.UTC),
				}, nil
			},
		})
	if err != nil {
		t.Fatalf("create HTTP handler: %v", err)
	}
	return handler
}

func testApplicationCursorKey() []byte {
	return []byte("0123456789abcdef0123456789abcdef")
}

func testEdgeAssertion() []byte {
	return []byte("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
}

func mustDirectoryHandler(t *testing.T, authorizer port.Authorizer, workflow Workflow) http.Handler {
	t.Helper()
	sequence := 0
	handler, err := NewHandler(authorizer, workflow, &fakeExecutionWorkflow{}, &fakeEnrollmentWorkflow{},
		&fakeTerminalWorkflow{}, &fakeTerminalConnector{}, &fakeInstallationVerifier{}, Config{
			NorthboundOrigin: "https://api.example.test:443", InstallationID: "installation-one",
			EdgeAssertion: testEdgeAssertion(),
			CursorKey:     testApplicationCursorKey(),
			NewRequestID: func() (string, error) {
				id := fmt.Sprintf("request-directory-%03d", sequence)
				sequence++
				return id, nil
			},
			Now: func() time.Time { return time.Date(2026, time.October, 7, 1, 2, 3, 0, time.UTC) },
			Readiness: func(context.Context) (paasv1.Readiness, error) {
				return paasv1.Readiness{APIVersion: paasv1.APIVersion, Kind: "Readiness", State: paasv1.ReadinessReady,
					SchemaVersion: 1, CheckedAt: time.Date(2026, 8, 26, 3, 4, 5, 0, time.UTC)}, nil
			},
		})
	if err != nil {
		t.Fatalf("create directory HTTP handler: %v", err)
	}
	return handler
}

func jsonRequest(t *testing.T, method, target string, value any) *http.Request {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("encode request: %v", err)
	}
	request := httptest.NewRequest(method, target, bytes.NewReader(encoded))
	request.Header.Set("Content-Type", "application/json")
	return request
}

func setAccessKeyEdgeHeaders(t *testing.T, request *http.Request, externalTarget string) {
	t.Helper()
	nonce, err := iamv1.NewSecret("AAAAAAAAAAAAAAAAAAAAAA")
	if err != nil {
		t.Fatal(err)
	}
	signature, err := iamv1.NewSecret("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
	if err != nil {
		t.Fatal(err)
	}
	header, err := iamv1.EncodeAccessKeyAuthorization(iamv1.AccessKeySignatureParameters{
		AccessKeyID: "key-one", InstallationID: "installation-one", Audience: iamv1.ProductPaaS,
		SignedAt: 1800000000, Nonce: nonce,
	}, signature)
	if err != nil {
		t.Fatal(err)
	}
	plain := header.CopyBytes()
	request.Header.Set("Authorization", string(plain))
	clear(plain)
	request.Header.Set(externalrequest.HeaderExternalOrigin, "https://api.example.test:443")
	request.Header.Set(externalrequest.HeaderExternalRequestTarget, externalTarget)
	request.Header.Set(externalrequest.HeaderExternalSourceIP, "192.0.2.10")
	request.Header.Set(externalrequest.HeaderEdgeAssertion, string(testEdgeAssertion()))
	request.Header.Set("X-Real-IP", "192.0.2.10")
	request.Header.Set("X-Forwarded-For", "192.0.2.10")
}

func testMetadata(id paasv1.ResourceID, name string) paasv1.ResourceMetadata {
	now := time.Date(2026, 8, 25, 18, 0, 0, 0, time.UTC)
	return paasv1.ResourceMetadata{
		ID: id, Name: name,
		Scope:           paasv1.ResourceScope{Kind: paasv1.AuthorityTenant, TenantID: "tenant-authorized"},
		ResourceVersion: 1, CreatedAt: now, UpdatedAt: now,
	}
}

func testOperation(
	targetKind string,
	targetID paasv1.ResourceID,
	action paasv1.OperationAction,
	state paasv1.OperationState,
) paasv1.Operation {
	now := time.Date(2026, 8, 25, 18, 0, 0, 0, time.UTC)
	operation := paasv1.Operation{
		APIVersion: paasv1.APIVersion, Kind: "Operation", ID: "operation-a",
		Scope:  paasv1.ResourceScope{Kind: paasv1.AuthorityTenant, TenantID: "tenant-authorized"},
		Action: action, Target: paasv1.ResourceRef{Kind: targetKind, ID: targetID},
		RequestedBy:            paasv1.SubjectRef{Type: paasv1.SubjectUser, ID: "user-authorized"},
		IdempotencyFingerprint: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		RequestDigest:          "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		State:                  state, Attempt: 1, CreatedAt: now, UpdatedAt: now,
	}
	if terminalOperation(state) {
		operation.TerminalAt = &now
	}
	return operation
}

type deploymentPage struct{ fakeWorkflow }

func (*deploymentPage) ListDeployments(_ context.Context, a port.Authorization, _ paasv1.ResourceID) (paasv1.DeploymentList, error) {
	now := time.Now().UTC().Truncate(time.Second)
	scope := paasv1.ResourceScope{Kind: paasv1.AuthorityTenant, TenantID: a.TenantID}
	page := paasv1.DeploymentList{APIVersion: paasv1.APIVersion, Kind: "DeploymentList", Scope: scope, NextAfter: "private"}
	for _, id := range []paasv1.ResourceID{"available", "private"} {
		page.Items = append(page.Items, paasv1.Deployment{APIVersion: paasv1.APIVersion, Kind: "Deployment",
			Metadata: paasv1.ResourceMetadata{ID: id, Name: string(id), Scope: scope, ResourceVersion: 1, CreatedAt: now, UpdatedAt: now}, Generation: 1,
			Spec:   paasv1.DeploymentSpec{ApplicationRevisionID: "revision-a", PlacementPolicyID: "placement-a", DesiredState: "RUNNING", Components: []paasv1.DeploymentComponent{{Name: "web", Replicas: 1}}},
			Status: paasv1.DeploymentStatus{Phase: "PENDING", ObservedAt: now}})
	}
	return page, nil
}

type deploymentIAM struct {
	fakeAuthorizer
	drift bool
}

func (a *deploymentIAM) Authorize(ctx context.Context, r port.AuthorizationRequest) (port.Authorization, error) {
	if r.Resource.ID == "private" {
		return port.Authorization{}, port.ErrPermissionDenied
	}
	d, err := a.fakeAuthorizer.Authorize(ctx, r)
	if a.drift && r.Resource.ID == "available" {
		d.TenantID = "tenant-other"
	}
	return d, err
}
func TestDeploymentListRequiresEachInstanceAndRedactsTheCursor(t *testing.T) {
	a := &deploymentIAM{}
	h := mustHandler(t, a, &deploymentPage{})
	for _, status := range []int{200, 503} {
		a.drift = status == 503
		r := httptest.NewRequest(http.MethodGet, "/v1/deployments", nil)
		r.Header.Set("Authorization", "Bearer opaque-credential")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != status || strings.Contains(w.Body.String(), "private") || strings.Contains(w.Body.String(), `"nextAfter":"available"`) != (status == 200) {
			t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
		}
	}
}
