package gitea

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	devopsv1 "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/runlifecycle"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/sourceacquisition"
	"github.com/xiak/matrix/app/service/devops/sourcecredential"
)

const fetcherToken = "fetch-token-000000000000000000001"

func TestFetcherRejectsRedirectWithoutForwardingCredential(t *testing.T) {
	var redirectedRequests atomic.Int64
	target := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		redirectedRequests.Add(1)
	}))
	defer target.Close()

	var initialRequests atomic.Int64
	origin := httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		initialRequests.Add(1)
		username, password, ok := request.BasicAuth()
		if !ok || username != "matrix-source-fetch" || password != fetcherToken {
			t.Error("initial Git request omitted its purpose-bound credential")
		}
		if request.URL.User != nil || request.URL.Path != "/matrix/service.git/info/refs" ||
			request.URL.RawQuery != "service=git-upload-pack" {
			t.Errorf("unexpected Git request URL %#v", request.URL)
		}
		http.Redirect(response, request, target.URL+"/stolen", http.StatusFound)
	}))
	defer origin.Close()
	client := origin.Client()
	client.Timeout = sourceacquisition.AcquisitionDeadline
	client.CheckRedirect = func(*http.Request, []*http.Request) error {
		return errors.New("redirect rejected")
	}
	fetcher, err := newFetcher(
		staticCredentialResolver{purpose: sourcecredential.PurposeFetch, value: fetcherToken},
		client,
	)
	if err != nil {
		t.Fatal(err)
	}
	command := fetchCommand(t, origin.URL, strings.Repeat("1", 40), strings.Repeat("2", 40))
	if _, err := fetcher.Fetch(context.Background(), command, io.Discard); !errors.Is(err, sourceacquisition.ErrSourceUnavailable) {
		t.Fatalf("redirect fetch error=%v", err)
	}
	if initialRequests.Load() != 1 || redirectedRequests.Load() != 0 {
		t.Fatalf("requests initial=%d redirected=%d", initialRequests.Load(), redirectedRequests.Load())
	}
}

func TestFetcherRejectsUnsupportedObjectFormatBeforeCredentialLookup(t *testing.T) {
	resolver := &countingCredentialResolver{}
	fetcher, err := NewFetcher(resolver, staticTrustResolver{})
	if err != nil {
		t.Fatal(err)
	}
	command := fetchCommand(
		t,
		"https://git.example.com",
		strings.Repeat("1", 64),
		strings.Repeat("2", 64),
	)
	if _, err := fetcher.Fetch(context.Background(), command, io.Discard); !errors.Is(err, sourceacquisition.ErrSourceUnavailable) {
		t.Fatalf("SHA-256 fetch error=%v", err)
	}
	if resolver.calls != 0 {
		t.Fatalf("unsupported repository resolved %d credentials", resolver.calls)
	}
	if objectFormatMatches("sha256", strings.Repeat("1", 64)) {
		t.Fatal("Gitea v0.1 ingress accepted a SHA-256 repository")
	}
}

type countingCredentialResolver struct {
	calls int
}

func (resolver *countingCredentialResolver) Resolve(
	context.Context,
	devopsv1.ResourceScope,
	devopsv1.ResourceID,
) (sourcecredential.Material, error) {
	resolver.calls++
	return sourcecredential.NewMaterial(sourcecredential.PurposeFetch, []byte(fetcherToken), nil)
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (function roundTripperFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return function(request)
}

func fetchCommand(
	t *testing.T,
	endpointOrigin, headCommit, baseCommit string,
) sourceacquisition.Command {
	t.Helper()
	base := time.Date(2026, 9, 8, 1, 2, 3, 0, time.UTC)
	scope := devopsv1.ResourceScope{TenantID: "organization-acme"}
	project, err := domain.NewDevOpsProject(devopsv1.CreateDevOpsProjectRequest{
		ID: "devops-project-platform", Name: "platform",
	}, scope, base)
	if err != nil {
		t.Fatal(err)
	}
	connection, err := domain.NewSourceConnection(devopsv1.CreateSourceConnectionRequest{
		ID: "source-connection-primary", Name: "primary",
		Spec: devopsv1.SourceConnectionSpec{
			AdapterID: AdapterID, EndpointOrigin: endpointOrigin,
			WebhookSecretRef: "webhook-secret", FetchCredentialRef: "fetch-secret",
			ReportCredentialRef: "report-secret",
		},
	}, scope, base)
	if err != nil {
		t.Fatal(err)
	}
	connection.Status.Health = devopsv1.SourceConnectionReady
	connection.Status.Reason = devopsv1.SourceConnectionReasonObserved
	binding, err := domain.NewRepositoryBinding(devopsv1.CreateRepositoryBindingRequest{
		ID: "repository-binding-api", Name: "api", ProjectID: project.Metadata.ID,
		Spec: devopsv1.RepositoryBindingSpec{
			SourceConnectionID: connection.Metadata.ID, ExternalRepositoryID: "42",
			RepositoryPath: "matrix/service", TrustedDefaultBranch: "main",
		},
	}, project, connection, base)
	if err != nil {
		t.Fatal(err)
	}
	binding.Status.Health = devopsv1.RepositoryBindingReady
	binding.Status.Reason = devopsv1.RepositoryBindingReasonObserved
	pipeline, err := domain.NewPipeline(devopsv1.CreatePipelineRequest{
		ID: "pipeline-source", Name: "pipeline-source", ProjectID: project.Metadata.ID,
		Draft: devopsv1.PipelineDraftSpec{
			RepositoryBindingID: binding.Metadata.ID, TriggerPolicy: devopsv1.TriggerChange,
			VerificationProfile: devopsv1.VerificationGo126OfflineV1,
			DependencyEgress:    devopsv1.DependencyEgressNone,
			ReporterPolicy:      devopsv1.ReporterChangeCheckV1,
		},
	}, project, binding, base)
	if err != nil {
		t.Fatal(err)
	}
	activation, err := domain.ActivatePipeline(
		pipeline, pipeline.Metadata.ResourceVersion,
		devopsv1.SubjectRef{Kind: devopsv1.SubjectUser, ID: "user-alice"},
		binding, base.Add(time.Minute),
	)
	if err != nil {
		t.Fatal(err)
	}
	change := domain.NormalizedChange{
		Scope: scope, SourceConnectionID: connection.Metadata.ID,
		VerifiedSourceConnectionVersion: connection.Metadata.ResourceVersion,
		ExternalRepositoryID:            binding.Spec.ExternalRepositoryID,
		TrustedBaseBranch:               binding.Spec.TrustedDefaultBranch,
		DeliveryID:                      "123e4567-e89b-42d3-a456-426614174000",
		CanonicalPayloadDigest:          "sha256:" + strings.Repeat("a", 64),
		Change: devopsv1.ChangeIdentity{
			Number: 42, Action: devopsv1.ChangeOpened,
			HeadCommit: headCommit, TrustedBaseCommit: baseCommit,
		},
	}
	event, err := domain.NewSourceEvent(change, connection, binding, base.Add(2*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	run, err := domain.NewPipelineRun(event, activation.Pipeline, activation.Revision)
	if err != nil {
		t.Fatal(err)
	}
	run, err = domain.AdvancePipelineRun(
		run, devopsv1.PipelineRunFetching, "", run.UpdatedAt.Add(time.Microsecond),
	)
	if err != nil {
		t.Fatal(err)
	}
	intent := runlifecycle.TaskIntent{
		RunID: run.ID, InputDigest: run.InputDigest,
		Stage: devopsv1.PipelineRunStageFetch, Attempt: 1,
	}
	intent.CommandID = runlifecycle.TaskCommandID(intent.RunID, intent.Stage, intent.Attempt)
	return sourceacquisition.Command{
		Lease: runlifecycle.Lease{
			TenantID: scope.TenantID, Run: run, Intent: intent,
			Mode: runlifecycle.ClaimExecute, WorkerID: "source-fetcher-one", FencingToken: 1,
			LeaseExpiresAt: run.UpdatedAt.Add(sourceacquisition.LeaseDuration),
		},
		Connection: connection, BindingRevision: binding,
		Revision: activation.Revision, Event: event,
	}
}
