package mainline

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
)

func TestDeliveryRechecksAuthorizationAndConfirmsOriginalDigest(t *testing.T) {
	a, s := approvedSource(t)
	var writes, confirmed, builds int
	revoked, lost, unavailable := false, true, false
	service := Service{
		Current: func(context.Context) (Approval, Source, error) {
			if revoked && builds != 0 {
				return Approval{}, Source{}, errors.New("revoked")
			}
			return a, s, nil
		},
		Fetch: func(context.Context, Source, string) ([]byte, error) { return []byte("verified tree"), nil },
		Build: func(context.Context, []byte) ([]byte, error) { builds++; return []byte("static executable"), nil },
		Package: func(i domain.MainlineInput, b []byte) (string, func(context.Context, bool) error, error) {
			return domain.ContentDigest(b), func(_ context.Context, write bool) error {
				if write {
					writes++
				}
				if lost || unavailable {
					return errors.New("no receipt")
				}
				return nil
			}, nil
		},
		Record: func(v domain.ArtifactVersion, commit bool) (bool, error) {
			if v.Destination != a.Destination || v.ManifestDigest != domain.ContentDigest([]byte("static executable")) {
				t.Fatal("receipt mismatch")
			}
			if commit {
				confirmed++
			}
			return confirmed > 0, nil
		},
	}
	ctx := context.Background()
	revoked = true
	if _, err := service.Deliver(ctx); err == nil || writes != 0 || confirmed != 0 {
		t.Fatal("revoked grant reached registry", err)
	}
	revoked = false
	if _, err := service.Deliver(ctx); !errors.Is(err, ErrPublish) || confirmed != 0 {
		t.Fatal("ambiguous version accepted", err)
	}
	lost = false
	v, err := service.Deliver(ctx)
	if err != nil || v.ID == "" || confirmed != 1 {
		t.Fatal("confirmed version not recorded", err)
	}
	if again, err := service.Deliver(ctx); err != nil || again != v || writes != 2 {
		t.Fatal("equal delivery republished", err)
	}
	unavailable = true
	if _, err := service.Deliver(ctx); !errors.Is(err, ErrPublish) || writes != 2 {
		t.Fatal("stale success reused")
	}
}

func approvedSource(t *testing.T) (Approval, Source) {
	t.Helper()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	scope := devops.ResourceScope{TenantID: "tenant-one"}
	when := time.Now().UTC().Truncate(time.Microsecond).Add(-time.Hour)
	project, err := domain.NewDevOpsProject(devops.CreateDevOpsProjectRequest{ID: "project-one", Name: "project"}, scope, when)
	check(err)
	c, err := domain.NewSourceConnection(devops.CreateSourceConnectionRequest{ID: "source-one", Name: "source", Spec: devops.SourceConnectionSpec{AdapterID: "source-adapter-gitea", EndpointOrigin: "https://git.example.com", WebhookSecretRef: "webhook", FetchCredentialRef: "fetch", ReportCredentialRef: "report"}}, scope, when)
	check(err)
	c.Status.Health = devops.SourceConnectionReady
	c.Status.Reason = devops.SourceConnectionReasonObserved
	b, err := domain.NewRepositoryBinding(devops.CreateRepositoryBindingRequest{ID: "binding-one", Name: "binding", ProjectID: project.Metadata.ID, Spec: devops.RepositoryBindingSpec{SourceConnectionID: c.Metadata.ID, ExternalRepositoryID: "42", RepositoryPath: "team/sample", TrustedDefaultBranch: "main"}}, project, c, when)
	check(err)
	b.Status.Health = devops.RepositoryBindingReady
	b.Status.Reason = devops.RepositoryBindingReasonObserved
	p, err := domain.NewPipeline(devops.CreatePipelineRequest{ID: "pipeline-one", Name: "sample", ProjectID: project.Metadata.ID, Draft: devops.PipelineDraftSpec{RepositoryBindingID: b.Metadata.ID, TriggerPolicy: devops.TriggerChange, VerificationProfile: devops.VerificationGo126OfflineV1, DependencyEgress: devops.DependencyEgressNone, ReporterPolicy: devops.ReporterChangeCheckV1}}, project, b, when)
	check(err)
	active, err := domain.ActivatePipeline(p, p.Metadata.ResourceVersion, devops.SubjectRef{Kind: devops.SubjectUser, ID: "user-owner"}, b, when.Add(time.Minute))
	check(err)
	event, err := domain.NewSourceEvent(domain.NormalizedChange{Scope: scope, SourceConnectionID: c.Metadata.ID, VerifiedSourceConnectionVersion: c.Metadata.ResourceVersion, ExternalRepositoryID: b.Spec.ExternalRepositoryID, TrustedBaseBranch: "main", DeliveryID: "123e4567-e89b-42d3-a456-426614174000", CanonicalPayloadDigest: domain.ContentDigest([]byte("change")), Change: devops.ChangeIdentity{Number: 1, Action: devops.ChangeOpened, HeadCommit: strings.Repeat("1", 40), TrustedBaseCommit: strings.Repeat("2", 40)}}, c, b, when.Add(2*time.Minute))
	check(err)
	r, err := domain.NewPipelineRun(event, active.Pipeline, active.Revision)
	check(err)
	for _, state := range []devops.PipelineRunState{devops.PipelineRunFetching, devops.PipelineRunVerifying, devops.PipelineRunReporting, devops.PipelineRunSucceeded} {
		var reason devops.PipelineRunReason
		if state == devops.PipelineRunSucceeded {
			reason = devops.PipelineRunReasonCompleted
		}
		r, err = domain.AdvancePipelineRun(r, state, reason, r.UpdatedAt.Add(time.Second))
		check(err)
	}
	return Approval{Destination: domain.Destination{Scope: scope, ProjectID: r.ProjectID, PipelineID: r.PipelineID, RevisionDigest: r.Input.PipelineRevisionDigest, RegistryPin: domain.ContentDigest([]byte("cert")), Repository: "team/service"}, RunID: r.ID, MergeCommit: strings.Repeat("a", 40)}, Source{r, active.Pipeline, b, c}
}
