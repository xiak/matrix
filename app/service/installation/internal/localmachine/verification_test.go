package localmachine

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	auditv1 "github.com/xiak/matrix/api/audit/v1"
	iamv1 "github.com/xiak/matrix/api/iam/v1"
	installationv1 "github.com/xiak/matrix/api/installation/v1"
	paasv1 "github.com/xiak/matrix/api/paas/v1"
	"github.com/xiak/matrix/app/service/installation/internal/layout"
	"github.com/xiak/matrix/app/service/installation/internal/lifecycle"
	"github.com/xiak/matrix/app/service/installation/internal/platformcommand"
)

var verificationTestTime = time.Date(2026, 8, 26, 18, 0, 0, 0, time.UTC)

func TestControlPlaneVerificationRequiresMatchingAuthoritiesAndRelease(t *testing.T) {
	plan := newControlPlaneInstallPlan(t)
	plan.Listener = "127.0.0.1"
	plan.NorthboundOrigin = "https://matrix.example.test:443"
	manifest := plan.Bundle.Manifest
	for _, fault := range []string{"", "iam-schema", "audit-schema", "release", "unexpected-json", "console", "unavailable"} {
		t.Run("fault-"+fault, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
				if request.Method != http.MethodGet || request.Host != "matrix.example.test:443" ||
					request.Header.Get("Authorization") != "" || request.Header.Get("Cookie") != "" {
					t.Error("control-plane probe changed method, host or credential boundary")
				}
				response.Header().Set("Content-Type", "application/json")
				switch request.URL.Path {
				case "/api/iam/ready":
					schema := manifest.Database.Authorities.IAM
					if fault == "iam-schema" {
						schema++
					}
					_ = json.NewEncoder(response).Encode(iamv1.Readiness{
						APIVersion: iamv1.APIVersion, Kind: "Readiness", State: iamv1.ReadinessReady,
						SchemaVersion: schema, CheckedAt: verificationTestTime,
					})
				case "/api/audit/ready":
					if fault == "unavailable" {
						response.WriteHeader(http.StatusServiceUnavailable)
						return
					}
					schema := manifest.Database.Authorities.Audit
					if fault == "audit-schema" {
						schema++
					}
					_ = json.NewEncoder(response).Encode(auditv1.Readiness{
						APIVersion: auditv1.APIVersion, Kind: "Readiness", State: auditv1.ReadinessReady,
						SchemaVersion: schema, CheckedAt: verificationTestTime,
					})
				case "/api/platform/ready":
					id := manifest.Release.ID
					if fault == "release" {
						id = "matrix-v0.3.0-0123456789ab"
					}
					_ = json.NewEncoder(response).Encode(installationv1.Readiness{
						APIVersion: installationv1.APIVersion, Kind: "Readiness", State: installationv1.ReadinessReady,
						ReleaseID: id, CheckedAt: verificationTestTime,
					})
					if fault == "unexpected-json" {
						_, _ = response.Write([]byte("{}"))
					}
				case "/":
					if fault != "console" {
						response.Header().Set("Content-Type", "text/html")
						_, _ = response.Write([]byte("<!doctype html><title>Matrix</title>"))
					}
				default:
					t.Errorf("unexpected product probe %q", request.URL.Path)
					response.WriteHeader(http.StatusNotFound)
				}
			}))
			defer server.Close()
			plan.Port = testServerPort(t, server.URL)
			result, err := newHTTPInstallationVerifier(server.Client()).Verify(context.Background(), plan)
			want := platformcommand.ErrEffectVerification
			if fault == "" {
				want = nil
			} else if fault == "unavailable" {
				want = platformcommand.ErrEffectUnavailable
			}
			if !errors.Is(err, want) || result.DeploymentID != "" {
				t.Fatalf("control plane verification returned a workload or wrong failure: %v", err)
			}
		})
	}
}

func TestHTTPInstallationVerifierPollsExactPaaSAndAuditFacts(t *testing.T) {
	plan := newInstallPlan(t)
	if err := stageInstallation(plan, rand.Reader); err != nil {
		t.Fatalf("stage verification fixture: %v", err)
	}
	credential := readTestFile(t, plan.Root, layout.InstallationVerifierCredential)
	defer clear(credential)
	verificationKey := "verify-" + plan.CorrelationID
	deploymentID, err := paasv1.InstallationVerificationDeploymentID(plan.InstallationID)
	if err != nil {
		t.Fatalf("derive fixed verification Deployment identity: %v", err)
	}
	paasCalls := 0
	auditCalls := 0
	consoleCalls := 0
	consoleStatus, consoleType, consoleBody := http.StatusOK, "text/html; charset=utf-8", "<!DOCTYPE html><title>Matrix</title>"
	expectedHost := ""
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if expectedHost != "" && (request.Host != expectedHost || request.Header.Get("X-Forwarded-Host") != "") {
			t.Error("local verifier lost its sealed public Host or trusted a proxy header")
			response.WriteHeader(http.StatusMisdirectedRequest)
			return
		}
		if request.URL.Path == "/" {
			consoleCalls++
			if request.Method != http.MethodGet || request.URL.RawQuery != "" || request.Header.Get("Authorization") != "" || request.Header.Get("Matrix-Subject-Credential") != "" {
				t.Error("public console probe received a credential or unexpected request")
			}
			response.Header().Set("Content-Type", consoleType)
			response.WriteHeader(consoleStatus)
			_, _ = response.Write([]byte(consoleBody))
			return
		}
		if request.Method != http.MethodPost || request.URL.RawQuery != "" ||
			request.Header.Get("Authorization") != "Bearer "+string(credential) ||
			request.Header.Get("Matrix-Subject-Credential") != "" {
			t.Errorf("verification request method=%s path=%s", request.Method, request.URL.RequestURI())
			response.WriteHeader(http.StatusBadRequest)
			return
		}
		response.Header().Set("Content-Type", "application/json")
		switch request.URL.Path {
		case paasVerificationPath:
			if request.Header.Get("Idempotency-Key") != verificationKey {
				t.Errorf("PaaS verification idempotency key=%q", request.Header.Get("Idempotency-Key"))
				response.WriteHeader(http.StatusBadRequest)
				return
			}
			paasCalls++
			var body paasv1.VerifyInstallationRequest
			if err := json.NewDecoder(request.Body).Decode(&body); err != nil ||
				body.InstallationID != plan.InstallationID ||
				body.ReleaseID != plan.Bundle.Manifest.Release.ID {
				t.Errorf("PaaS verification request=%#v err=%v", body, err)
				response.WriteHeader(http.StatusBadRequest)
				return
			}
			state := paasv1.InstallationVerificationPending
			operationState := paasv1.OperationAccepted
			deploymentPhase := paasv1.DeploymentPending
			if paasCalls > 1 {
				state = paasv1.InstallationVerificationReady
				operationState = paasv1.OperationSucceeded
				deploymentPhase = paasv1.DeploymentReady
			}
			_ = json.NewEncoder(response).Encode(paasv1.InstallationVerification{
				APIVersion: paasv1.APIVersion, Kind: "InstallationVerification",
				InstallationID: body.InstallationID, ReleaseID: body.ReleaseID,
				State: state, DeploymentID: deploymentID,
				Generation: 1, OperationID: "operation-verification",
				OperationState: operationState, DeploymentPhase: deploymentPhase,
				CheckedAt: verificationTestTime,
			})
		case auditVerificationPath:
			if request.Header.Get("Idempotency-Key") != "" {
				t.Errorf("Audit verification received PaaS idempotency key")
				response.WriteHeader(http.StatusBadRequest)
				return
			}
			auditCalls++
			var body auditv1.VerifyInstallationRequest
			if err := json.NewDecoder(request.Body).Decode(&body); err != nil ||
				body != (auditv1.VerifyInstallationRequest{
					InstallationID: plan.InstallationID,
					OperationID:    "operation-verification",
					DeploymentID:   string(deploymentID),
				}) {
				t.Errorf("Audit verification request=%#v err=%v", body, err)
				response.WriteHeader(http.StatusBadRequest)
				return
			}
			result := auditv1.InstallationVerification{
				APIVersion: auditv1.APIVersion, Kind: "InstallationVerification",
				InstallationID: body.InstallationID, OperationID: body.OperationID,
				DeploymentID: body.DeploymentID,
				State:        auditv1.InstallationVerificationPending,
				CheckedAt:    verificationTestTime,
			}
			if auditCalls > 1 {
				result.State = auditv1.InstallationVerificationVerified
				result.EventID = "event-verification"
				result.IAMDecisionID = "decision-verification"
				result.RecordSequence = 7
				result.FromSequence = 1
				result.ToSequence = 7
				result.RecordHash = "sha256:" + strings.Repeat("a", 64)
			}
			_ = json.NewEncoder(response).Encode(result)
		default:
			response.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	plan.Port = testServerPort(t, server.URL)

	verifier := newHTTPInstallationVerifier(server.Client())
	verifier.maximumPolls = 4
	verifier.wait = func(context.Context, time.Duration) error { return nil }
	result, err := verifier.Verify(context.Background(), plan)
	if err != nil {
		t.Fatalf("verify fixed installation flow: %v", err)
	}
	if paasCalls != 2 || auditCalls != 2 || consoleCalls != 1 || result.DeploymentID != deploymentID ||
		result.Generation != 1 {
		t.Fatalf("verification calls PaaS=%d Audit=%d", paasCalls, auditCalls)
	}
	// A deliberately non-resolving external domain proves verification stays
	// on loopback even before the proxy is installed or after it disconnects.
	plan.Listener = "127.0.0.1"
	plan.NorthboundOrigin = "https://offline-proxy.example.invalid:443"
	expectedHost = "offline-proxy.example.invalid:443"
	if _, err := verifier.Verify(context.Background(), plan); err != nil {
		t.Fatal(err)
	}
	if verifier.publicHost != "" {
		t.Fatal("verification mutated a shared client")
	}
	for _, scenario := range []struct {
		name              string
		status            int
		contentType, body string
		want              error
	}{
		{"gateway rejects UI headers", http.StatusBadGateway, "text/html", "gateway detail", platformcommand.ErrEffectUnavailable},
		{"wrong response type", http.StatusOK, "application/json", "{}", platformcommand.ErrEffectVerification},
		{"empty document", http.StatusOK, "text/html", " ", platformcommand.ErrEffectVerification},
		{"oversized document", http.StatusOK, "text/html", strings.Repeat("x", int(maximumVerificationResponseBytes)+1), platformcommand.ErrEffectVerification},
		{"redirect", http.StatusFound, "text/html", "redirect", platformcommand.ErrEffectVerification},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			consoleStatus, consoleType, consoleBody = scenario.status, scenario.contentType, scenario.body
			_, err := verifier.Verify(context.Background(), plan)
			if !errors.Is(err, scenario.want) || strings.Contains(err.Error(), "gateway detail") {
				t.Fatalf("unusable public console was not rejected safely: %v", err)
			}
		})
	}
}

func TestHTTPInstallationVerifierNormalizesUnavailableProviderOutput(t *testing.T) {
	plan := newInstallPlan(t)
	if err := stageInstallation(plan, rand.Reader); err != nil {
		t.Fatalf("stage verification fixture: %v", err)
	}
	credential := readTestFile(t, plan.Root, layout.InstallationVerifierCredential)
	defer clear(credential)
	native := "native provider failed with " + string(credential) + " at /private/provider/path"
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		calls++
		response.Header().Set("Content-Type", "text/plain")
		response.WriteHeader(http.StatusServiceUnavailable)
		_, _ = response.Write([]byte(native))
	}))
	defer server.Close()
	plan.Port = testServerPort(t, server.URL)
	verifier := newHTTPInstallationVerifier(server.Client())
	verifier.maximumPolls = 2
	verifier.wait = func(context.Context, time.Duration) error { return nil }
	_, err := verifier.Verify(context.Background(), plan)
	if !errors.Is(err, platformcommand.ErrEffectUnavailable) || calls != 2 ||
		strings.Contains(err.Error(), native) ||
		bytes.Contains([]byte(err.Error()), credential) ||
		strings.Contains(err.Error(), "/private/provider/path") {
		t.Fatalf("normalized verification error=%v calls=%d", err, calls)
	}
}

func TestHTTPInstallationVerifierRejectsMismatchedPaaSIdentity(t *testing.T) {
	plan := newInstallPlan(t)
	if err := stageInstallation(plan, rand.Reader); err != nil {
		t.Fatalf("stage verification fixture: %v", err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		response.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(response).Encode(paasv1.InstallationVerification{
			APIVersion: paasv1.APIVersion, Kind: "InstallationVerification",
			InstallationID: plan.InstallationID, ReleaseID: plan.Bundle.Manifest.Release.ID,
			State: paasv1.InstallationVerificationReady, DeploymentID: "deployment-verification",
			Generation: 1, OperationID: "operation-verification",
			OperationState: paasv1.OperationSucceeded, DeploymentPhase: paasv1.DeploymentReady,
			CheckedAt: verificationTestTime,
		})
	}))
	defer server.Close()
	plan.Port = testServerPort(t, server.URL)
	verifier := newHTTPInstallationVerifier(server.Client())
	verifier.maximumPolls = 1
	if _, err := verifier.Verify(
		context.Background(), plan,
	); !errors.Is(err, platformcommand.ErrEffectVerification) {
		t.Fatalf("mismatched PaaS verification error=%v", err)
	}
}

func TestEffectsOwnsTheFixedVerificationPhase(t *testing.T) {
	plan := newInstallPlan(t)
	verifier := &recordingInstallationVerifier{}
	effects := &Effects{
		runtime: &imageRuntime{}, entropy: rand.Reader, verifier: verifier,
	}
	if err := effects.ApplyInstallPhase(
		context.Background(), plan, lifecycle.PhaseVerifying,
	); err != nil {
		t.Fatalf("apply fixed verification phase: %v", err)
	}
	if verifier.calls != 1 || verifier.plan.InstallationID != plan.InstallationID {
		t.Fatalf("verification effect calls=%d plan=%#v", verifier.calls, verifier.plan)
	}
	if err := effects.ApplyInstallPhase(
		context.Background(), plan, lifecycle.PhaseReady,
	); !errors.Is(err, platformcommand.ErrEffectVerification) {
		t.Fatalf("unexpected install phase error=%v", err)
	}
}

type recordingInstallationVerifier struct {
	calls  int
	plan   platformcommand.InstallPlan
	result paasv1.InstallationVerification
	err    error
	after  func(platformcommand.InstallPlan) (paasv1.InstallationVerification, error)
}

func (verifier *recordingInstallationVerifier) Verify(
	_ context.Context,
	plan platformcommand.InstallPlan,
) (paasv1.InstallationVerification, error) {
	verifier.calls++
	verifier.plan = plan
	if verifier.after != nil {
		return verifier.after(plan)
	}
	return verifier.result, verifier.err
}

func testServerPort(t *testing.T, rawURL string) uint16 {
	t.Helper()
	target, err := url.Parse(rawURL)
	if err != nil {
		t.Fatalf("parse verification server URL: %v", err)
	}
	_, portText, err := net.SplitHostPort(target.Host)
	if err != nil {
		t.Fatalf("split verification server address: %v", err)
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		t.Fatalf("parse verification server port: %v", err)
	}
	return uint16(port)
}
