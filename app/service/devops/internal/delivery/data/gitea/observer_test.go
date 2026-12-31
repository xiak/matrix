package gitea

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	devopsv1 "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/sourcecredential"
)

const (
	observerWebhook = "observer-webhook-secret-0000000001"
	observerFetch   = "observer-fetch-token-000000000000001"
	observerReport  = "observer-report-token-0000000000001"
)

func TestObserverProvesFixedGiteaConnectionAndRepositoryPermissions(t *testing.T) {
	server := newObserverServer(t, observerServerMode{})
	defer server.Close()
	observer := observerForServer(t, server)
	connection := observerConnection(server.URL)

	connectionObservation, err := observer.ObserveSourceConnection(context.Background(), connection)
	if err != nil || connectionObservation.Health != devopsv1.SourceConnectionReady ||
		connectionObservation.Reason != devopsv1.SourceConnectionReasonObserved {
		t.Fatalf("connection observation=%#v err=%v", connectionObservation, err)
	}
	binding := observerBinding(t, connection)
	bindingObservation, err := observer.ObserveRepositoryBinding(
		context.Background(), connection, binding,
	)
	if err != nil || bindingObservation.Health != devopsv1.RepositoryBindingReady ||
		bindingObservation.Reason != devopsv1.RepositoryBindingReasonObserved {
		t.Fatalf("binding observation=%#v err=%v", bindingObservation, err)
	}
}

func TestPrivateManagedSourceUsesOnlyItsPinnedIngressAndReadIdentity(t *testing.T) {
	server := newObserverServer(t, observerServerMode{private: true})
	defer server.Close()
	observer := observerForServer(t, server)
	origin := "https://git-25432-" + strings.Repeat("a", 48) + ".managed.matrix.invalid:13306"
	connection := observerConnection(origin)
	transport := observer.client.Transport.(*http.Transport)
	transport.TLSClientConfig.MinVersion = tls.VersionTLS12
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if "https://"+address != origin {
			return nil, errors.New("unexpected source address")
		}
		return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
	}
	observer.trust = staticTrustResolver{roots: transport.TLSClientConfig.RootCAs, custom: true, origin: origin}
	result, err := observer.ObserveSourceConnection(t.Context(), connection)
	if err != nil || result.Health != devopsv1.SourceConnectionReady {
		t.Fatalf("private source observation: %v %v", result, err)
	}
	repo, err := observer.ObserveRepositoryBinding(t.Context(), connection, observerBinding(t, connection))
	if err != nil || repo.Health != devopsv1.RepositoryBindingReady {
		t.Fatalf("private repository observation: %v %v", repo, err)
	}
	observer.trust = staticTrustResolver{}
	result, err = observer.ObserveSourceConnection(t.Context(), connection)
	if err != nil || result.Health == devopsv1.SourceConnectionReady {
		t.Fatal("accepted a managed source without a pin")
	}
}

func TestRepositoryDiscoveryUsesFetchOnlyAndRechecksIdentity(t *testing.T) {
	for _, tc := range []struct {
		name        string
		mode        observerServerMode
		wantList    string
		wantConfirm string
	}{
		{"no report access", observerServerMode{denyReport: true}, domain.SourceReadable, domain.SourceReadable},
		{"no pull", observerServerMode{denyFetch: true}, domain.SourceReadable, domain.SourceDenied},
		{"missing", observerServerMode{missingRepository: true}, domain.SourceUnavailable, domain.SourceChanged},
		{"renamed", observerServerMode{mismatchIdentity: true}, domain.SourceReadable, domain.SourceChanged},
		{"unsupported version", observerServerMode{version: "9.9.9"}, domain.SourceUnsupported, domain.SourceUnsupported},
		{"throttled", observerServerMode{throttle: true}, domain.SourceThrottled, domain.SourceThrottled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := newObserverServer(t, tc.mode)
			defer server.Close()
			observer := observerForServer(t, server)
			c := observerConnection(server.URL)
			spec := observerBinding(t, c).Spec
			page := domain.RepositoryLookup{Page: 2}
			candidates := observer.ReadRepositories(t.Context(), c, page)
			if candidates.Status != tc.wantList || !candidates.Valid(c.Metadata.ID, page) {
				t.Fatalf("page: %#v", candidates)
			}
			if tc.wantList == domain.SourceReadable {
				if !candidates.HasMore || tc.mode.denyFetch && len(candidates.Items) != 0 || !tc.mode.denyFetch && (len(candidates.Items) != 1 || candidates.Items[0].ExternalRepositoryID != "42") {
					t.Fatalf("filter or page: %#v", candidates)
				}
			}
			exact := domain.RepositoryLookup{Page: 1, RepositoryPath: spec.RepositoryPath}
			if got := observer.ReadRepositories(t.Context(), c, exact); got.Status != tc.wantConfirm || !got.Valid(c.Metadata.ID, exact) || tc.wantConfirm == domain.SourceReadable && got.Items[0] != spec {
				t.Fatalf("exact path: %#v", got)
			}
			confirmation := domain.RepositoryLookup{Confirm: &spec}
			checked := observer.ReadRepositories(t.Context(), c, confirmation)
			if checked.Status != tc.wantConfirm || !checked.Valid(c.Metadata.ID, confirmation) {
				t.Fatalf("confirmation: %#v", checked)
			}
			if tc.wantConfirm == domain.SourceReadable {
				for _, kind := range []string{"id", "branch"} {
					changed := spec
					if kind == "id" {
						changed.ExternalRepositoryID = "43"
					} else {
						changed.TrustedDefaultBranch = "next"
					}
					if got := observer.ReadRepositories(t.Context(), c, domain.RepositoryLookup{Confirm: &changed}); got.Status != domain.SourceChanged {
						t.Fatalf("accepted changed %s: %s", kind, got.Status)
					}
				}
			}
		})
	}
}

func TestConnectionObservationFailsClosedWithNormalizedReasons(t *testing.T) {
	tests := []struct {
		name          string
		mode          observerServerMode
		resolverError error
		reason        devopsv1.SourceConnectionHealthReason
	}{
		{name: "secret", resolverError: errors.New("private path unavailable"), reason: devopsv1.SourceConnectionReasonSecretUnavailable},
		{name: "unsupported version", mode: observerServerMode{version: "1.28.0"}, reason: devopsv1.SourceConnectionReasonProviderUnsupported},
		{name: "credential rejected", mode: observerServerMode{rejectUser: true}, reason: devopsv1.SourceConnectionReasonCredentialRejected},
		{name: "ambiguous JSON", mode: observerServerMode{duplicateVersion: true}, reason: devopsv1.SourceConnectionReasonProviderUnavailable},
		{name: "redirect", mode: observerServerMode{redirectVersion: true}, reason: devopsv1.SourceConnectionReasonProviderUnavailable},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			server := newObserverServer(t, test.mode)
			defer server.Close()
			observer := observerForServer(t, server)
			if test.resolverError != nil {
				observer.webhook = staticCredentialResolver{purpose: sourcecredential.PurposeWebhook, err: test.resolverError}
			}
			observation, err := observer.ObserveSourceConnection(
				context.Background(), observerConnection(server.URL),
			)
			if err != nil || observation.Health != devopsv1.SourceConnectionUnavailable ||
				observation.Reason != test.reason {
				t.Fatalf("observation=%#v err=%v", observation, err)
			}
		})
	}
}

func TestRepositoryObservationDistinguishesIdentityAndPermissions(t *testing.T) {
	tests := []struct {
		name   string
		mode   observerServerMode
		reason devopsv1.RepositoryBindingHealthReason
	}{
		{name: "missing repository", mode: observerServerMode{missingRepository: true}, reason: devopsv1.RepositoryBindingReasonRepositoryUnavailable},
		{name: "identity mismatch", mode: observerServerMode{mismatchIdentity: true}, reason: devopsv1.RepositoryBindingReasonIdentityMismatch},
		{name: "unsupported object format", mode: observerServerMode{unsupportedFormat: true}, reason: devopsv1.RepositoryBindingReasonIdentityMismatch},
		{name: "fetch denied", mode: observerServerMode{denyFetch: true}, reason: devopsv1.RepositoryBindingReasonFetchPermissionDenied},
		{name: "report denied", mode: observerServerMode{denyReport: true}, reason: devopsv1.RepositoryBindingReasonReportPermissionDenied},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			server := newObserverServer(t, test.mode)
			defer server.Close()
			observer := observerForServer(t, server)
			connection := observerConnection(server.URL)
			observation, err := observer.ObserveRepositoryBinding(
				context.Background(), connection, observerBinding(t, connection),
			)
			if err != nil || observation.Health != devopsv1.RepositoryBindingUnavailable ||
				observation.Reason != test.reason {
				t.Fatalf("observation=%#v err=%v", observation, err)
			}
		})
	}
}

func TestObserverRequestDeadlineAndCancellationDoNotBecomeHealthFacts(t *testing.T) {
	server := newObserverServer(t, observerServerMode{delay: 100 * time.Millisecond})
	defer server.Close()
	observer := observerForServer(t, server)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if _, err := observer.ObserveSourceConnection(ctx, observerConnection(server.URL)); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("cancelled observation error=%v", err)
	}
}

type staticCredentialResolver struct {
	purpose sourcecredential.Purpose
	value   string
	err     error
}

func (resolver staticCredentialResolver) Resolve(
	context.Context,
	devopsv1.ResourceScope,
	devopsv1.ResourceID,
) (sourcecredential.Material, error) {
	if resolver.err != nil {
		return sourcecredential.Material{}, resolver.err
	}
	return sourcecredential.NewMaterial(resolver.purpose, []byte(resolver.value), nil)
}

type observerServerMode struct {
	throttle          bool
	private           bool
	version           string
	rejectUser        bool
	duplicateVersion  bool
	redirectVersion   bool
	missingRepository bool
	mismatchIdentity  bool
	unsupportedFormat bool
	denyFetch         bool
	denyReport        bool
	delay             time.Duration
}

func newObserverServer(t *testing.T, mode observerServerMode) *httptest.Server {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if mode.delay > 0 {
			timer := time.NewTimer(mode.delay)
			defer timer.Stop()
			select {
			case <-request.Context().Done():
				return
			case <-timer.C:
			}
		}
		response.Header().Set("Content-Type", "application/json; charset=utf-8")
		if mode.private && request.Host != "127.0.0.1:25432" {
			response.WriteHeader(http.StatusMisdirectedRequest)
			return
		}
		switch request.URL.Path {
		case "/api/v1/version":
			if mode.private && request.Header.Get("Authorization") != "token "+observerFetch {
				response.WriteHeader(http.StatusForbidden)
				return
			}
			if !mode.private && request.Header.Get("Authorization") != "" {
				t.Error("version probe carried a credential")
			}
			if mode.redirectVersion {
				http.Redirect(response, request, "/other", http.StatusFound)
				return
			}
			version := mode.version
			if version == "" {
				version = SupportedVersion
			}
			if mode.duplicateVersion {
				_, _ = fmt.Fprintf(response, `{"version":%q,"Version":%q}`, version, version)
				return
			}
			_, _ = fmt.Fprintf(response, `{"version":%q}`, version)
		case "/api/v1/user":
			if mode.rejectUser {
				response.WriteHeader(http.StatusUnauthorized)
				return
			}
			token := strings.TrimPrefix(request.Header.Get("Authorization"), "token ")
			if token != observerFetch && token != observerReport {
				response.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = fmt.Fprintf(response, `{"id":1,"login":%q}`, token[:8])
		case "/api/v1/user/repos", "/api/v1/repos/matrix/service":
			if mode.throttle {
				response.WriteHeader(http.StatusTooManyRequests)
				return
			}
			list := request.URL.Path == "/api/v1/user/repos"
			if list && (request.Header.Get("Authorization") != "token "+observerFetch || request.URL.Query().Get("page") != "2" || request.URL.Query().Get("limit") != "8") {
				response.WriteHeader(400)
				return
			}
			if mode.missingRepository {
				response.WriteHeader(http.StatusNotFound)
				return
			}
			token := strings.TrimPrefix(request.Header.Get("Authorization"), "token ")
			pull := token == observerFetch && !mode.denyFetch || token == observerReport
			push := token == observerReport && !mode.denyReport
			fullName := "matrix/service"
			objectFormat := "sha1"
			if mode.mismatchIdentity {
				fullName = "matrix/other"
			}
			if mode.unsupportedFormat {
				objectFormat = "sha256"
			}
			if list {
				response.Header().Set("Link", `<https://untrusted.example/repos?page=3>; rel="next"`)
				_, _ = fmt.Fprint(response, `[{"id":123,"empty":true,"permissions":{"pull":true}},`)
				defer fmt.Fprint(response, "]")
			}
			_, _ = fmt.Fprintf(response,
				`{"id":42,"full_name":%q,"url":%q,"html_url":%q,"clone_url":%q,"default_branch":"main","object_format_name":%q,"permissions":{"pull":%t,"push":%t}}`,
				fullName, serverURL(request)+"/api/v1/repos/matrix/service",
				serverURL(request)+"/matrix/service", serverURL(request)+"/matrix/service.git",
				objectFormat, pull, push,
			)
		default:
			response.WriteHeader(http.StatusNotFound)
		}
	}))
	return server
}

func observerForServer(t *testing.T, server *httptest.Server) *Observer {
	t.Helper()
	client := server.Client()
	client.Timeout = requestTimeout
	client.CheckRedirect = func(*http.Request, []*http.Request) error {
		return errors.New("redirect rejected")
	}
	observer, err := newObserver(
		staticCredentialResolver{purpose: sourcecredential.PurposeWebhook, value: observerWebhook},
		staticCredentialResolver{purpose: sourcecredential.PurposeFetch, value: observerFetch},
		staticCredentialResolver{purpose: sourcecredential.PurposeReport, value: observerReport},
		client,
	)
	if err != nil {
		t.Fatal(err)
	}
	return observer
}

func observerConnection(endpoint string) devopsv1.SourceConnection {
	connection := validConnection()
	connection.Spec.EndpointOrigin = endpoint
	return connection
}

func observerBinding(t *testing.T, connection devopsv1.SourceConnection) devopsv1.RepositoryBinding {
	t.Helper()
	project := devopsv1.DevOpsProject{
		APIVersion: devopsv1.APIVersion, Kind: "DevOpsProject",
		Metadata: devopsv1.ResourceMetadata{
			ID: "project-gitea", Name: "project-gitea", Scope: connection.Metadata.Scope,
			ResourceVersion: 1, CreatedAt: connection.Metadata.CreatedAt,
			UpdatedAt: connection.Metadata.CreatedAt,
		},
	}
	binding, err := domain.NewRepositoryBinding(
		devopsv1.CreateRepositoryBindingRequest{
			ID: "binding-gitea", Name: "binding-gitea", ProjectID: project.Metadata.ID,
			Spec: devopsv1.RepositoryBindingSpec{
				SourceConnectionID:   connection.Metadata.ID,
				ExternalRepositoryID: "42", RepositoryPath: "matrix/service",
				TrustedDefaultBranch: "main",
			},
		},
		project, connection, connection.Metadata.CreatedAt,
	)
	if err != nil {
		t.Fatal(err)
	}
	return binding
}

func serverURL(request *http.Request) string {
	return "https://" + request.Host
}
