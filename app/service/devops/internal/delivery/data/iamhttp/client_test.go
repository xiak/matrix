package iamhttp

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	devopsv1 "github.com/xiak/matrix/api/devops/v1"
	iamv1 "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
)

const (
	testServiceCredential = "mx1.DevOpsServiceCredential0000000000000000001"
	testSubjectCredential = "mx1.DevOpsSubjectCredential0000000000000000001"
)

func TestProjectActorsForwardsOnlyReceiptsAndBothCredentials(t *testing.T) {
	q := iamv1.ResolveProjectActorsRequest{ProjectID: "shop", ViewerDecisionID: "current", DecisionIDs: []string{"saved"}}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var got iamv1.ResolveProjectActorsRequest
		if r.URL.RequestURI() != "/v1/internal/project-actors:resolve" || r.Method != "POST" || r.Header.Get("Authorization") != "Bearer "+testServiceCredential || r.Header.Get("Matrix-Subject-Credential") != testSubjectCredential || iamv1.DecodeRequest(r.Body, &got) != nil || got.ProjectID != q.ProjectID || got.ViewerDecisionID != "current" || len(got.DecisionIDs) != 1 || got.DecisionIDs[0] != "saved" {
			t.Error("wrong scope")
			w.WriteHeader(400)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(iamv1.ProjectActors{TenantID: "one", ProjectID: "shop", ViewerDecisionID: "current", Actors: []iamv1.ProjectActor{{ID: "user-authorized", Username: "operator", DecisionID: "saved"}}})
	}))
	defer server.Close()
	result, err := newTestClient(t, server.URL).ResolveProjectActors(context.Background(), "Bearer "+testSubjectCredential, q)
	if err != nil || iamv1.CheckProjectActors(q, "one", result) != nil || len(result.Actors) != 1 {
		t.Fatal(err)
	}
}

func TestClientMapsExactAllowedIAMDecision(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/v1/authorize" ||
			request.Header.Get("Authorization") != "Bearer "+testServiceCredential ||
			request.Header.Get("Matrix-Subject-Credential") != testSubjectCredential {
			t.Fatalf("IAM request path=%s headers=%#v", request.URL.Path, request.Header)
		}
		var body iamv1.AuthorizationRequest
		if iamv1.DecodeRequest(request.Body, &body) != nil ||
			body.Action != iamv1.ActionDevOpsPipelineRead ||
			body.Resource != (iamv1.ResourceReference{Kind: iamv1.ResourcePipeline, ID: "pipeline-one"}) ||
			body.RequestID != "request-one" || body.CorrelationID != "correlation-one" {
			t.Fatalf("IAM authorization request=%#v", body)
		}
		response.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(response).Encode(iamv1.AuthorizationDecision{
			APIVersion: iamv1.APIVersion, Kind: "AuthorizationDecision",
			ID: "decision-one", Allowed: true, Reason: iamv1.DecisionAllowed,
			TenantID: "organization-one",
			Subject:  &iamv1.Subject{Type: iamv1.SubjectUser, ID: "user-one"},
			Action:   body.Action, Resource: body.Resource, RequestID: body.RequestID,
			Profile: &body.Profile, ResourceMode: body.ResourceMode, CollectionUsage: body.CollectionUsage,
			CorrelationID: body.CorrelationID,
			DecidedAt:     time.Date(2026, 9, 8, 1, 2, 3, 456_000, time.UTC),
		})
	}))
	defer server.Close()

	request := authorizationRequest()
	authorization, err := newTestClient(t, server.URL).Authorize(context.Background(), request)
	if err != nil {
		t.Fatalf("authorize DevOps request: %v", err)
	}
	if authorization.TenantID != "organization-one" ||
		authorization.Subject != (devopsv1.SubjectRef{Kind: devopsv1.SubjectUser, ID: "user-one"}) ||
		authorization.DecisionID != "decision-one" || authorization.Action != request.Action ||
		authorization.Resource != request.Resource || authorization.RequestID != request.RequestID ||
		authorization.CorrelationID != request.CorrelationID || authorization.TraceParent != request.TraceParent {
		t.Fatalf("DevOps authorization=%#v", authorization)
	}
}

func TestClientFailsClosedForDenialStatusAndMismatchedDecision(t *testing.T) {
	tests := []struct {
		name  string
		serve func(http.ResponseWriter, iamv1.AuthorizationRequest)
		want  error
	}{
		{"decision denied", func(response http.ResponseWriter, request iamv1.AuthorizationRequest) {
			response.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(response).Encode(iamv1.AuthorizationDecision{
				APIVersion: iamv1.APIVersion, Kind: "AuthorizationDecision", ID: "decision-denied",
				Reason: iamv1.DecisionDenied, Action: request.Action, Resource: request.Resource,
				RequestID: request.RequestID, Profile: &request.Profile, ResourceMode: request.ResourceMode,
				CollectionUsage: request.CollectionUsage, CorrelationID: request.CorrelationID,
				DecidedAt: time.Date(2026, 9, 8, 1, 2, 3, 0, time.UTC),
			})
		}, port.ErrActionDenied},
		{"refused service", func(response http.ResponseWriter, _ iamv1.AuthorizationRequest) {
			response.WriteHeader(http.StatusForbidden)
		}, port.ErrPermissionDenied},
		{"unauthenticated", func(response http.ResponseWriter, _ iamv1.AuthorizationRequest) {
			response.WriteHeader(http.StatusUnauthorized)
		}, port.ErrUnauthenticated},
		{"mismatched decision", func(response http.ResponseWriter, request iamv1.AuthorizationRequest) {
			response.Header().Set("Content-Type", "application/json")
			request.Resource.ID = "pipeline-other"
			_ = json.NewEncoder(response).Encode(iamv1.AuthorizationDecision{
				APIVersion: iamv1.APIVersion, Kind: "AuthorizationDecision", ID: "decision-other",
				Allowed: true, Reason: iamv1.DecisionAllowed, TenantID: "organization-one",
				Subject: &iamv1.Subject{Type: iamv1.SubjectUser, ID: "user-one"},
				Action:  request.Action, Resource: request.Resource, RequestID: request.RequestID,
				Profile: &request.Profile, ResourceMode: request.ResourceMode,
				CollectionUsage: request.CollectionUsage, CorrelationID: request.CorrelationID,
				DecidedAt: time.Date(2026, 9, 8, 1, 2, 3, 0, time.UTC),
			})
		}, port.ErrAuthorizationUnavailable},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
				var body iamv1.AuthorizationRequest
				if iamv1.DecodeRequest(request.Body, &body) != nil {
					t.Fatal("decode IAM request")
				}
				test.serve(response, body)
			}))
			defer server.Close()
			_, err := newTestClient(t, server.URL).Authorize(context.Background(), authorizationRequest())
			if !errors.Is(err, test.want) {
				t.Fatalf("authorization error=%v want=%v", err, test.want)
			}
		})
	}
}

func TestClientReadinessRequiresDevOpsServiceIdentity(t *testing.T) {
	purpose := iamv1.ServiceDevOps
	profile, _ := iamv1.LookupAuthorizationProfile(iamv1.ProductDevOps)
	var status, calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var ref iamv1.AuthorizationProfileReference
		if r.Method != http.MethodPost || r.RequestURI != "/v1/internal/service-identity:verify-profile" || r.Header.Get("Content-Type") != "application/json" ||
			r.Header.Get("Authorization") != "Bearer "+testServiceCredential || len(r.Header.Values("Matrix-Subject-Credential")) != 0 ||
			iamv1.DecodeRequest(r.Body, &ref) != nil || iamv1.CheckAuthorizationProfileReference(profile, ref) != nil {
			t.Error("probe did not pin the service's profile")
		}
		if code := status.Load(); code != 0 {
			response.WriteHeader(int(code))
			return
		}
		response.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(response).Encode(iamv1.ServiceIdentity{
			APIVersion: iamv1.APIVersion, Kind: "ServiceIdentity", InstallationID: "installation-one",
			AccountID: "organization-one", PrincipalID: "service-devops", Purpose: purpose,
		})
	}))
	defer server.Close()
	client := newTestClient(t, server.URL)
	if err := client.Ready(context.Background()); err != nil {
		t.Fatalf("DevOps IAM readiness: %v", err)
	}
	purpose = iamv1.ServicePaaS
	if err := client.Ready(context.Background()); !errors.Is(err, port.ErrAuthorizationUnavailable) {
		t.Fatalf("wrong service purpose readiness error=%v", err)
	}
	for _, code := range []int32{404, 422, 503} {
		status.Store(code)
		if err := client.Ready(t.Context()); !errors.Is(err, port.ErrAuthorizationUnavailable) {
			t.Fatal("unexpected readiness", code, err)
		}
	}
	if calls.Load() != 5 {
		t.Fatal("unexpected fallback to identity or retry")
	}

}

func TestClientRejectsMalformedBearerBeforeIAMCall(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls++ }))
	defer server.Close()
	request := authorizationRequest()
	for _, credential := range []string{"", testSubjectCredential, "bearer " + testSubjectCredential, "Bearer token with spaces"} {
		request.Credential = credential
		if _, err := newTestClient(t, server.URL).Authorize(context.Background(), request); !errors.Is(err, port.ErrUnauthenticated) {
			t.Fatalf("credential error=%v", err)
		}
	}
	if calls != 0 {
		t.Fatalf("malformed credentials reached IAM %d times", calls)
	}
}

func poolObserverBinding(at time.Time) iamv1.WorkloadRoleBinding {
	return iamv1.WorkloadRoleBinding{
		APIVersion: iamv1.APIVersion, Kind: "WorkloadRoleBinding", ID: iamv1.WorkloadRoleBindingID("wrb-" + strings.Repeat("1", 64)), AccountID: "commerce", RoleID: "observer",
		Workload: iamv1.ResourceReference{Kind: iamv1.ResourceDevOpsExecutorPool, ID: "pool-" + strings.Repeat("2", 64)},
		Template: iamv1.ServiceRoleTemplateReference{ID: "devops.executor-pool-observer", Version: 1, ContentDigest: "sha256:2f74549b5539f6cd48c5f188b5a788a0a09fde30f75989a90a423febabcc9a69"},
		Status:   iamv1.WorkloadRoleBindingActive, ResourceVersion: 1, CreatedAt: at, UpdatedAt: at,
	}
}

func TestPoolResolutionRequiresBoundedConsistentReply(t *testing.T) {
	b := poolObserverBinding(time.Now().UTC().Truncate(time.Microsecond))
	q := iamv1.ResolveWorkloadRoleBindingRequest{Template: b.Template, Workload: b.Workload}
	for _, scenario := range []string{"unbound", "active", "missing status", "missing binding", "unexpected binding", "tenant mismatch", "another workload", "another template", "wrong binding"} {
		t.Run(scenario, func(t *testing.T) {
			binding := b
			reply := iamv1.WorkloadRoleBindingResolution{Template: q.Template, Workload: q.Workload, AccountID: b.AccountID, Status: "ACTIVE", Binding: &binding}
			switch scenario {
			case "unbound":
				reply.Status, reply.Binding = "UNBOUND", nil
			case "missing status":
				reply.Status, reply.Binding = "", nil
			case "missing binding":
				reply.Binding = nil
			case "unexpected binding":
				reply.Status = "UNBOUND"
			case "tenant mismatch":
				reply.AccountID = "other"
			case "another workload":
				reply.Workload.ID = "other-pool"
				binding.Workload = reply.Workload
			case "another template":
				reply.Template.Version++
				binding.Template = reply.Template
			case "wrong binding":
				binding.Workload.ID = "other-pool"
			}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var got iamv1.ResolveWorkloadRoleBindingRequest
				if r.Method != "POST" || r.URL.RequestURI() != "/v1/internal/workload-role-bindings:resolve" || r.Header.Get("Authorization") != "Bearer "+testServiceCredential || r.Header.Get("Matrix-Subject-Credential") != testSubjectCredential || iamv1.DecodeRequest(r.Body, &got) != nil || got != q {
					t.Error("resolution lost the exact workload or either credential")
					w.WriteHeader(400)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(reply)
			}))
			defer server.Close()
			got, err := newTestClient(t, server.URL).ResolveWorkloadBinding(t.Context(), "Bearer "+testSubjectCredential, q)
			if scenario == "unbound" || scenario == "active" {
				if err != nil || got.Status != reply.Status || got.AccountID != b.AccountID || got.Template != b.Template || got.Workload != b.Workload || (got.Binding != nil) != (scenario == "active") || got.Binding != nil && *got.Binding != b {
					t.Fatalf("invalid resolution %v, %v", got, err)
				}
			} else if !errors.Is(err, port.ErrAuthorizationUnavailable) || got != (iamv1.WorkloadRoleBindingResolution{}) {
				t.Fatalf("accepted inconsistent response %v, %v", got, err)
			}
		})
	}
}

func TestWorkloadDiscoveryRequiresMatchingLiveRoleDecision(t *testing.T) {
	at := time.Now().UTC().Truncate(time.Microsecond)
	pool := poolObserverBinding(at)
	checkDiscoveryDecisions(t, pool, iamv1.ActionDevOpsExecutorPoolDiscover, at)
	route := pool
	route.Template.ID = "devops.delivery-route-observer"
	routeRole, _ := port.WorkloadRole(iamv1.ActionDevOpsRouteDiscover)
	route.Template.Version = routeRole.CurrentVersion()
	route.Workload = iamv1.ResourceReference{Kind: iamv1.ResourceDevOpsDeliveryRoute, ID: "route-" + strings.Repeat("3", 64)}
	checkDiscoveryDecisions(t, route, iamv1.ActionDevOpsRouteDiscover, at)
	readiness := route
	readiness.Template.ID = "devops.delivery-route-heartbeat"
	readinessRole, _ := port.WorkloadRole(iamv1.ActionDevOpsRouteHeartbeat)
	readiness.Template.Version = readinessRole.CurrentVersion()
	checkDiscoveryDecisions(t, readiness, iamv1.ActionDevOpsRouteHeartbeat, at)
	for _, wrong := range []struct {
		binding iamv1.WorkloadRoleBinding
		action  iamv1.Action
	}{
		{route, iamv1.ActionDevOpsRouteHeartbeat}, {readiness, iamv1.ActionDevOpsRouteDiscover}, {readiness, iamv1.ActionDevOpsExecutorPoolHeartbeat},
		{route, iamv1.ActionDevOpsExecutorPoolDiscover}, {pool, iamv1.ActionDevOpsRouteDiscover}, {route, iamv1.ActionDevOpsRouteBind},
	} {
		client := newTestClient(t, "http://127.0.0.1:1")
		if _, err := client.AuthorizeWorkload(context.Background(), wrong.binding, wrong.action); !errors.Is(err, port.ErrPermissionDenied) {
			t.Fatal("cross-purpose workload accepted", err)
		}
	}
}

func checkDiscoveryDecisions(t *testing.T, b iamv1.WorkloadRoleBinding, action iamv1.Action, at time.Time) {
	t.Helper()
	for _, scenario := range []string{"valid", "wrong tenant", "wrong issuer", "long lifetime", "future issuer", "stale issue", "replay", "wrong session", "wrong role", "different workload", "expired", "pre-issued", "offline"} {
		t.Run(string(action)+"/"+scenario, func(t *testing.T) {
			session := iamv1.RoleSession{APIVersion: iamv1.APIVersion, Kind: "RoleSession", ID: "session-1", AccountID: b.AccountID, RoleID: b.RoleID,
				SourceServicePrincipalID: "service-devops", Status: iamv1.SessionActive, IssuedAt: at, ExpiresAt: at.Add(time.Minute)}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "POST" || r.Header.Get("Authorization") != "Bearer "+testServiceCredential {
					t.Error("missing service credential")
					w.WriteHeader(401)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.RequestURI() {
				case "/v1/internal/service-role-sessions":
					var req iamv1.AssumeServiceRoleRequest
					if r.Header.Get("Matrix-Subject-Credential") != "" || iamv1.DecodeRequest(r.Body, &req) != nil || req.BindingID != b.ID || req.RequestID == "" {
						t.Error("invalid assumption")
						w.WriteHeader(400)
						return
					}
					issued := session
					switch scenario {
					case "offline":
						w.WriteHeader(503)
						return
					case "wrong tenant":
						issued.AccountID = "other"
					case "wrong issuer":
						issued.SourceServicePrincipalID = "service-paas"
					case "future issuer":
						issued.IssuedAt = at.Add(time.Minute)
						issued.ExpiresAt = issued.IssuedAt.Add(time.Minute)
					case "stale issue":
						issued.IssuedAt = at.Add(-time.Minute)
						issued.ExpiresAt = at
					case "long lifetime":
						issued.ExpiresAt = at.Add(2 * time.Minute)
					case "replay":
						_ = json.NewEncoder(w).Encode(map[string]any{"outcome": "EQUAL_REPLAY", "session": issued})
						return
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"outcome": "APPLIED", "session": issued, "credential": testSubjectCredential})
				case "/v1/authorize":
					var q iamv1.AuthorizationRequest
					if r.Header.Get("Matrix-Subject-Credential") != testSubjectCredential || iamv1.DecodeRequest(r.Body, &q) != nil || q.Resource != b.Workload || q.Action != action {
						t.Error("unexpected authorization scope")
						w.WriteHeader(400)
						return
					}
					d := iamv1.AuthorizationDecision{APIVersion: iamv1.APIVersion, Kind: "AuthorizationDecision", ID: "decision-one", Allowed: true, Reason: iamv1.DecisionAllowed,
						TenantID: b.AccountID, Subject: &iamv1.Subject{Type: iamv1.SubjectRole, ID: string(b.RoleID), RoleSession: &iamv1.RoleSessionReference{SessionID: session.ID, SourceServicePrincipalID: session.SourceServicePrincipalID}},
						Action: q.Action, Resource: q.Resource, RequestID: q.RequestID, Profile: &q.Profile, ResourceMode: q.ResourceMode, CorrelationID: q.CorrelationID, DecidedAt: at}
					switch scenario {
					case "wrong session":
						d.Subject.RoleSession.SessionID = "different"
					case "wrong role":
						d.Subject.ID = "different"
					case "different workload":
						d.Resource.ID = "other"
					case "expired":
						d.DecidedAt = session.ExpiresAt
					case "pre-issued":
						d.DecidedAt = at.Add(-time.Second)
					case "valid":
					default:
						t.Error("invalid session reached authorization")
					}
					_ = json.NewEncoder(w).Encode(d)
				default:
					t.Error("unexpected endpoint")
					w.WriteHeader(404)
				}
			}))
			defer server.Close()
			got, err := newTestClient(t, server.URL).AuthorizeWorkload(context.Background(), b, action)
			if scenario == "valid" {
				if err != nil || !got.Allowed || got.ID != "decision-one" {
					t.Fatal("no grant", err)
				}
			} else if !errors.Is(err, port.ErrAuthorizationUnavailable) || got.Allowed || got.Subject != nil {
				t.Fatal("accepted invalid grant", err)
			}
		})
	}
}

func TestPoolSessionSharingNeverSharesDecisions(t *testing.T) {
	b := poolObserverBinding(time.Now().UTC().Truncate(time.Microsecond))
	var exchanges, decisions, response atomic.Int32
	var requests sync.Map
	start, resume := make(chan struct{}), make(chan struct{})
	var release sync.Once
	unblock := func() { release.Do(func() { close(resume) }) }
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/internal/service-role-sessions":
			var req iamv1.AssumeServiceRoleRequest
			if iamv1.DecodeRequest(r.Body, &req) != nil || req.BindingID != b.ID {
				t.Error("unrelated binding")
				w.WriteHeader(400)
				return
			}
			n := exchanges.Add(1)
			if n == 1 {
				close(start)
				<-resume
			}
			id := strconv.Itoa(int(n))
			now := time.Now().UTC().Truncate(time.Microsecond)
			session := iamv1.RoleSession{APIVersion: iamv1.APIVersion, Kind: "RoleSession", ID: iamv1.RoleSessionID("session-" + id), AccountID: b.AccountID, RoleID: b.RoleID,
				SourceServicePrincipalID: "service-devops", Status: iamv1.SessionActive, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
			_ = json.NewEncoder(w).Encode(map[string]any{"outcome": "APPLIED", "session": session, "credential": testSubjectCredential + id})
		case "/v1/authorize":
			var q iamv1.AuthorizationRequest
			if iamv1.DecodeRequest(r.Body, &q) != nil || q.Action != iamv1.ActionDevOpsExecutorPoolDiscover || q.Resource != b.Workload {
				t.Error("unexpected pool authorization")
				w.WriteHeader(400)
				return
			}
			if _, dup := requests.LoadOrStore(q.RequestID, struct{}{}); dup {
				t.Error("shared IAM request")
			}
			decisions.Add(1)
			id, ok := strings.CutPrefix(r.Header.Get("Matrix-Subject-Credential"), testSubjectCredential)
			if !ok || id == "" {
				t.Error("no role proof")
				w.WriteHeader(401)
				return
			}
			if status := response.Swap(0); status != 0 {
				w.WriteHeader(int(status))
				return
			}
			_ = json.NewEncoder(w).Encode(iamv1.AuthorizationDecision{APIVersion: iamv1.APIVersion, Kind: "AuthorizationDecision", ID: iamv1.DecisionID(q.RequestID), Allowed: true, Reason: iamv1.DecisionAllowed,
				TenantID: b.AccountID, Subject: &iamv1.Subject{Type: iamv1.SubjectRole, ID: string(b.RoleID), RoleSession: &iamv1.RoleSessionReference{SessionID: iamv1.RoleSessionID("session-" + id), SourceServicePrincipalID: "service-devops"}},
				Action: q.Action, Resource: q.Resource, Profile: &q.Profile, RequestID: q.RequestID, CorrelationID: q.CorrelationID, ResourceMode: q.ResourceMode, DecidedAt: time.Now().UTC().Truncate(time.Microsecond)})
		default:
			w.WriteHeader(404)
		}
	}))
	defer server.Close()
	defer unblock()
	client := newTestClient(t, server.URL)
	var calls sync.WaitGroup
	read := func() {
		d, err := client.AuthorizeWorkload(t.Context(), b, iamv1.ActionDevOpsExecutorPoolDiscover)
		if err != nil || !d.Allowed || d.Subject.RoleSession.SessionID != "session-1" {
			t.Errorf("first wave %v", err)
		}
	}
	calls.Go(read)
	select {
	case <-start:
	case <-time.After(5 * time.Second):
		t.Fatal("issuer did not receive request")
	}
	timeout, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if d, err := client.AuthorizeWorkload(timeout, b, iamv1.ActionDevOpsExecutorPoolDiscover); err == nil || d.Allowed {
		t.Fatal("canceled wait granted")
	}
	for range 15 {
		calls.Go(read)
	}
	unblock()
	calls.Wait()
	if exchanges.Load() != 1 || decisions.Load() != 16 {
		t.Fatal("concurrent observations must only share issuance", exchanges.Load(), decisions.Load())
	}
	response.Store(401)
	d, err := client.AuthorizeWorkload(t.Context(), b, iamv1.ActionDevOpsExecutorPoolDiscover)
	if err != nil || !d.Allowed || d.Subject.RoleSession.SessionID != "session-2" || exchanges.Load() != 2 || decisions.Load() != 18 {
		t.Fatal("failed to exchange stale credential once", err)
	}
	response.Store(403)
	if d, err = client.AuthorizeWorkload(t.Context(), b, iamv1.ActionDevOpsExecutorPoolDiscover); !errors.Is(err, port.ErrPermissionDenied) || d.Allowed || exchanges.Load() != 2 || decisions.Load() != 19 {
		t.Fatal("retried an explicit denial", err)
	}
	response.Store(401)
	if d, err = client.AuthorizeWorkload(t.Context(), b, iamv1.ActionDevOpsExecutorPoolDiscover); !errors.Is(err, port.ErrUnauthenticated) || d.Allowed || exchanges.Load() != 3 || decisions.Load() != 20 {
		t.Fatal("retried a rejected fresh credential", err)
	}
}

type poolTransport func(*http.Request) (*http.Response, error)

func (f poolTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// The request begins before the earliest renewal and the response arrives
// after the latest. A local unbind and a hard expiry must still fence it out.
func TestPoolObservationSpansRefresh(t *testing.T) {
	for _, scenario := range []string{"refresh", "revoke", "expires"} {
		t.Run(scenario, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				b := poolObserverBinding(time.Now().UTC())
				var issued, reads atomic.Int32
				transport := poolTransport(func(r *http.Request) (*http.Response, error) {
					defer r.Body.Close()
					var result any
					switch r.URL.Path {
					case "/v1/internal/service-role-sessions":
						id := strconv.Itoa(int(issued.Add(1)))
						now := time.Now().UTC()
						result = map[string]any{"outcome": "APPLIED", "credential": testSubjectCredential + id,
							"session": iamv1.RoleSession{APIVersion: iamv1.APIVersion, Kind: "RoleSession", ID: iamv1.RoleSessionID("session-" + id), RoleID: b.RoleID, AccountID: b.AccountID, SourceServicePrincipalID: "service-devops", Status: iamv1.SessionActive, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}}
					case "/v1/authorize":
						var q iamv1.AuthorizationRequest
						if err := iamv1.DecodeRequest(r.Body, &q); err != nil {
							return nil, err
						}
						id := strings.TrimPrefix(r.Header.Get("Matrix-Subject-Credential"), testSubjectCredential)
						result = iamv1.AuthorizationDecision{APIVersion: iamv1.APIVersion, Kind: "AuthorizationDecision", ID: iamv1.DecisionID(q.RequestID), Allowed: true, Reason: iamv1.DecisionAllowed, TenantID: b.AccountID,
							Subject: &iamv1.Subject{Type: iamv1.SubjectRole, ID: string(b.RoleID), RoleSession: &iamv1.RoleSessionReference{SessionID: iamv1.RoleSessionID("session-" + id), SourceServicePrincipalID: "service-devops"}},
							Action:  q.Action, Resource: q.Resource, Profile: &q.Profile, RequestID: q.RequestID, CorrelationID: q.CorrelationID, ResourceMode: q.ResourceMode, DecidedAt: time.Now().UTC()}
						if reads.Add(1) == 2 {
							if scenario == "expires" {
								time.Sleep(12 * time.Second)
							} else {
								time.Sleep(8 * time.Second)
							}
						}
					default:
						return nil, errors.New("unexpected path")
					}
					raw, err := json.Marshal(result)
					return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(string(raw)))}, err
				})
				service, _ := iamv1.NewSecret(testServiceCredential)
				client, err := NewClient(Config{Endpoint: "http://127.0.0.1:1234", ServiceCredential: service, HTTPClient: &http.Client{Transport: transport, Timeout: 20 * time.Second}})
				if err != nil {
					t.Fatal(err)
				}
				if _, err = client.AuthorizeWorkload(t.Context(), b, iamv1.ActionDevOpsExecutorPoolDiscover); err != nil {
					t.Fatal(err)
				}
				time.Sleep(49 * time.Second)
				late := make(chan error, 1)
				go func() {
					_, err := client.AuthorizeWorkload(t.Context(), b, iamv1.ActionDevOpsExecutorPoolDiscover)
					late <- err
				}()
				synctest.Wait()
				time.Sleep(7 * time.Second)
				switch scenario {
				case "refresh":
					// New readers wait until the in-flight IAM call drains.
					fresh, err := client.AuthorizeWorkload(t.Context(), b, iamv1.ActionDevOpsExecutorPoolDiscover)
					if err != nil || fresh.Subject.RoleSession.SessionID != "session-2" || <-late != nil || issued.Load() != 2 || reads.Load() != 3 {
						t.Fatal("renewal rejected a valid observation or duplicated its decision", err)
					}
				case "revoke":
					client.observers.revoke(b)
					if <-late == nil {
						t.Fatal("late consent accepted after revoke")
					}
				case "expires":
					if <-late == nil {
						t.Fatal("late consent accepted after expiry")
					}
				}
				client.observers.revoke(b)
			})
		})
	}
}

func TestObserverSessionsSeparateTenantBudgetsAndInvalidateRacingExchange(t *testing.T) {
	b := poolObserverBinding(time.Now().UTC().Truncate(time.Microsecond))
	entered := make(chan struct{})
	release := make(chan struct{})
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req iamv1.AssumeServiceRoleRequest
		if iamv1.DecodeRequest(r.Body, &req) != nil || r.URL.Path != "/v1/internal/service-role-sessions" {
			t.Error("unexpected request")
			w.WriteHeader(400)
			return
		}
		calls.Add(1)
		account := b.AccountID
		if req.BindingID == "unrelated" {
			account = "other"
		}
		if req.BindingID == b.ID {
			close(entered)
			<-release
		}
		now := time.Now().UTC().Truncate(time.Microsecond)
		session := iamv1.RoleSession{APIVersion: iamv1.APIVersion, Kind: "RoleSession", ID: iamv1.RoleSessionID("session-" + string(req.BindingID)), AccountID: account, RoleID: b.RoleID,
			SourceServicePrincipalID: "service-devops", Status: iamv1.SessionActive, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"outcome": "APPLIED", "session": session, "credential": testSubjectCredential})
	}))
	defer server.Close()
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	defer unblock()
	client := newTestClient(t, server.URL)
	result := make(chan error, 1)
	go func() {
		_, _, err := client.observationSession(t.Context(), b)
		result <- err
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("no pending exchange")
	}
	for n := 1; n < maxObserverSessionsPerTenant; n++ {
		grant := b
		grant.ID = iamv1.WorkloadRoleBindingID("grant-" + strconv.Itoa(n))
		grant.Workload.ID = "pool-" + strconv.Itoa(n)
		if _, cached, err := client.observationSession(t.Context(), grant); err != nil || cached {
			t.Fatal("unavailable or shared unrelated grant", err)
		}
		defer client.observers.revoke(grant)
	}
	another := b
	another.ID = "over-budget"
	if _, _, err := client.observationSession(t.Context(), another); !errors.Is(err, port.ErrAuthorizationUnavailable) || calls.Load() != maxObserverSessionsPerTenant {
		t.Fatal("unbounded issuance", err)
	}
	other := b
	other.ID = "unrelated"
	other.AccountID = "other"
	defer client.observers.revoke(other)
	if _, cached, err := client.observationSession(t.Context(), other); err != nil || cached {
		t.Fatal("tenant budget interference", err)
	}
	client.observers.revoke(b)
	unblock()
	if err := <-result; !errors.Is(err, port.ErrPermissionDenied) {
		t.Fatal("late grant survived revoke", err)
	}
	if _, cached, err := client.observationSession(t.Context(), another); err != nil || cached {
		t.Fatal("budget did not recover", err)
	}
	defer client.observers.revoke(another)
	if _, cached, err := client.observationSession(t.Context(), other); err != nil || !cached {
		t.Fatal("unrelated grant invalidated", err)
	}
}

func newTestClient(t *testing.T, endpoint string) *Client {
	t.Helper()
	credential, err := iamv1.NewSecret(testServiceCredential)
	if err != nil {
		t.Fatal(err)
	}
	client, err := NewClient(Config{Endpoint: endpoint, ServiceCredential: credential})
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func authorizationRequest() port.AuthorizationRequest {
	return port.AuthorizationRequest{
		Credential: "Bearer " + testSubjectCredential,
		Action:     iamv1.ActionDevOpsPipelineRead,
		Resource:   iamv1.ResourceReference{Kind: iamv1.ResourcePipeline, ID: "pipeline-one"},
		RequestID:  "request-one", CorrelationID: "correlation-one",
		TraceParent: "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01",
	}
}
