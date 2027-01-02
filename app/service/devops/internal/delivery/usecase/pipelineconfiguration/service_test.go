package pipelineconfiguration

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"

	auditv1 "github.com/xiak/matrix/api/audit/v1"
	devopsv1 "github.com/xiak/matrix/api/devops/v1"
	iamv1 "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
)

func TestPipelineConfigurationJourneyIsAtomicIdempotentAndSnapshotBound(t *testing.T) {
	repository := newMemoryRepository()
	usecase, err := NewUsecase(repository, Config{MaxTransactionAttempts: 3})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	projectRequest := devopsv1.CreateDevOpsProjectRequest{ID: "project-one", Name: "project-one"}
	project, err := usecase.CreateProject(ctx, CreateProjectCommand{
		Authorization: authorization(iamv1.ActionDevOpsProjectCreate, iamv1.ResourceDevOpsProject, projectRequest.ID),
		Request:       projectRequest, IdempotencyKey: "create-project-one",
	})
	if err != nil || project.Replayed {
		t.Fatalf("create project=%#v err=%v", project, err)
	}
	usecase.config.ProjectLimitPerTenant = 1
	another := CreateProjectCommand{
		Authorization: authorization(iamv1.ActionDevOpsProjectCreate, iamv1.ResourceDevOpsProject, "project-two"),
		Request:       devopsv1.CreateDevOpsProjectRequest{ID: "project-two", Name: "project-two"}, IdempotencyKey: "create-project-two",
	}
	if _, err := usecase.CreateProject(ctx, another); !errors.Is(err, ErrProjectCapacityExceeded) {
		t.Fatalf("new project above tenant limit: %v", err)
	}
	usecase.config.SalesClosed = true
	if _, err := usecase.CreateProject(ctx, CreateProjectCommand{
		Authorization: authorization(iamv1.ActionDevOpsProjectCreate, iamv1.ResourceDevOpsProject, projectRequest.ID),
		Request:       projectRequest, IdempotencyKey: "new-command-during-closure",
	}); !errors.Is(err, ErrSalesClosed) {
		t.Fatalf("new project during closure: %v", err)
	}
	replayedProject, err := usecase.CreateProject(ctx, CreateProjectCommand{
		Authorization: authorization(iamv1.ActionDevOpsProjectCreate, iamv1.ResourceDevOpsProject, projectRequest.ID),
		Request:       projectRequest, IdempotencyKey: "create-project-one",
	})
	usecase.config.SalesClosed = false
	if err != nil || !replayedProject.Replayed || replayedProject.Value != project.Value {
		t.Fatalf("replay project=%#v err=%v", replayedProject, err)
	}
	changed := projectRequest
	changed.Name = "changed-project"
	_, err = usecase.CreateProject(ctx, CreateProjectCommand{
		Authorization: authorization(iamv1.ActionDevOpsProjectCreate, iamv1.ResourceDevOpsProject, changed.ID),
		Request:       changed, IdempotencyKey: "create-project-one",
	})
	if !errors.Is(err, ErrIdempotencyConflict) {
		t.Fatalf("changed replay error=%v", err)
	}

	connectionSpec := devopsv1.SourceConnectionSpec{
		AdapterID:        "source-adapter-gitea-v1",
		EndpointOrigin:   "https://gitea.example.com",
		WebhookSecretRef: "secret-webhook-1", FetchCredentialRef: "secret-fetch-1",
		ReportCredentialRef: "secret-report-1",
	}
	connectionRequest := devopsv1.CreateSourceConnectionRequest{ID: "connection-one", Name: "connection-one", Spec: connectionSpec}
	connection, err := usecase.CreateSourceConnection(ctx, CreateSourceConnectionCommand{
		Authorization: authorization(iamv1.ActionDevOpsSourceConnectionCreate, iamv1.ResourceSourceConnection, connectionRequest.ID),
		Request:       connectionRequest, IdempotencyKey: "create-connection-one",
	})
	if err != nil {
		t.Fatalf("create connection: %v", err)
	}
	rotatedSpec := connectionSpec
	rotatedSpec.WebhookSecretRef = "secret-webhook-2"
	rotatedSpec.FetchCredentialRef = "secret-fetch-2"
	rotatedSpec.ReportCredentialRef = "secret-report-2"
	rotated, err := usecase.UpdateSourceConnection(ctx, UpdateSourceConnectionCommand{
		Authorization:      authorization(iamv1.ActionDevOpsSourceConnectionUpdate, iamv1.ResourceSourceConnection, connectionRequest.ID),
		SourceConnectionID: connectionRequest.ID, ExpectedResourceVersion: connection.Value.Metadata.ResourceVersion,
		Request: devopsv1.UpdateSourceConnectionRequest{Spec: rotatedSpec}, IdempotencyKey: "rotate-connection-one",
	})
	if err != nil || rotated.Value.Status.Health != devopsv1.SourceConnectionPending {
		t.Fatalf("rotate connection=%#v err=%v", rotated, err)
	}

	bindingRequest := repositoryRequest("binding-one", projectRequest.ID, connectionRequest.ID, "matrix/service", "main")
	binding, err := usecase.CreateRepositoryBinding(ctx, CreateRepositoryBindingCommand{
		Authorization: authorization(iamv1.ActionDevOpsRepositoryBindingCreate, iamv1.ResourceRepositoryBinding, bindingRequest.ID),
		Request:       bindingRequest, IdempotencyKey: "create-binding-one",
	})
	if err != nil {
		t.Fatalf("create binding: %v", err)
	}
	recheckedConnection, err := usecase.RecheckSourceConnection(ctx, RecheckSourceConnectionCommand{
		Authorization: authorization(
			iamv1.ActionDevOpsSourceConnectionRecheck,
			iamv1.ResourceSourceConnection,
			connectionRequest.ID,
		),
		SourceConnectionID:      connectionRequest.ID,
		ExpectedResourceVersion: rotated.Value.Metadata.ResourceVersion,
		IdempotencyKey:          "recheck-connection-one",
	})
	if err != nil || recheckedConnection.Replayed || !reflect.DeepEqual(recheckedConnection.Value, rotated.Value) {
		t.Fatalf("recheck connection=%#v err=%v", recheckedConnection, err)
	}
	replayedConnectionRecheck, err := usecase.RecheckSourceConnection(ctx, RecheckSourceConnectionCommand{
		Authorization: authorization(
			iamv1.ActionDevOpsSourceConnectionRecheck,
			iamv1.ResourceSourceConnection,
			connectionRequest.ID,
		),
		SourceConnectionID:      connectionRequest.ID,
		ExpectedResourceVersion: rotated.Value.Metadata.ResourceVersion,
		IdempotencyKey:          "recheck-connection-one",
	})
	if err != nil || !replayedConnectionRecheck.Replayed ||
		!reflect.DeepEqual(replayedConnectionRecheck.Value, recheckedConnection.Value) {
		t.Fatalf("replay connection recheck=%#v err=%v", replayedConnectionRecheck, err)
	}
	if _, err := usecase.RecheckSourceConnection(ctx, RecheckSourceConnectionCommand{
		Authorization: authorization(
			iamv1.ActionDevOpsSourceConnectionRecheck,
			iamv1.ResourceSourceConnection,
			connectionRequest.ID,
		),
		SourceConnectionID:      connectionRequest.ID,
		ExpectedResourceVersion: rotated.Value.Metadata.ResourceVersion - 1,
		IdempotencyKey:          "recheck-stale-connection-one",
	}); !errors.Is(err, ErrResourceVersionConflict) {
		t.Fatalf("stale connection recheck error=%v", err)
	}
	recheckedBinding, err := usecase.RecheckRepositoryBinding(ctx, RecheckRepositoryBindingCommand{
		Authorization: authorization(
			iamv1.ActionDevOpsRepositoryBindingRecheck,
			iamv1.ResourceRepositoryBinding,
			bindingRequest.ID,
		),
		RepositoryBindingID:     bindingRequest.ID,
		ExpectedResourceVersion: binding.Value.Metadata.ResourceVersion,
		IdempotencyKey:          "recheck-binding-one",
	})
	if err != nil || recheckedBinding.Replayed || !reflect.DeepEqual(recheckedBinding.Value, binding.Value) {
		t.Fatalf("recheck binding=%#v err=%v", recheckedBinding, err)
	}
	secondBindingRequest := repositoryRequest("binding-two", projectRequest.ID, connectionRequest.ID, "matrix/other", "main")
	if _, err := usecase.CreateRepositoryBinding(ctx, CreateRepositoryBindingCommand{
		Authorization: authorization(iamv1.ActionDevOpsRepositoryBindingCreate, iamv1.ResourceRepositoryBinding, secondBindingRequest.ID),
		Request:       secondBindingRequest, IdempotencyKey: "create-binding-two",
	}); err != nil {
		t.Fatalf("create second binding: %v", err)
	}

	pipelineRequest := devopsv1.CreatePipelineRequest{
		ID: "pipeline-one", Name: "pipeline-one", ProjectID: projectRequest.ID,
		Draft: pipelineDraft(bindingRequest.ID),
	}
	pipeline, err := usecase.CreatePipeline(ctx, CreatePipelineCommand{
		Authorization: authorization(iamv1.ActionDevOpsPipelineCreate, iamv1.ResourcePipeline, pipelineRequest.ID),
		Request:       pipelineRequest, IdempotencyKey: "create-pipeline-one",
	})
	if err != nil {
		t.Fatalf("create pipeline: %v", err)
	}
	firstActivation, err := usecase.ActivatePipeline(ctx, ActivatePipelineCommand{
		Authorization: authorization(iamv1.ActionDevOpsPipelineActivate, iamv1.ResourcePipeline, pipelineRequest.ID),
		PipelineID:    pipelineRequest.ID, ExpectedResourceVersion: pipeline.Value.Metadata.ResourceVersion,
		IdempotencyKey: "activate-pipeline-one-v1",
	})
	if err != nil {
		t.Fatalf("activate first revision: %v", err)
	}
	firstBindingDigest := firstActivation.Value.Revision.Spec.RepositoryBindingDigest

	updatedBindingRequest := devopsv1.UpdateRepositoryBindingRequest{Spec: bindingRequest.Spec}
	updatedBindingRequest.Spec.TrustedDefaultBranch = "release"
	updatedBinding, err := usecase.UpdateRepositoryBinding(ctx, UpdateRepositoryBindingCommand{
		Authorization:       authorization(iamv1.ActionDevOpsRepositoryBindingUpdate, iamv1.ResourceRepositoryBinding, bindingRequest.ID),
		RepositoryBindingID: bindingRequest.ID, ExpectedResourceVersion: binding.Value.Metadata.ResourceVersion,
		Request: updatedBindingRequest, IdempotencyKey: "update-binding-one",
	})
	if err != nil {
		t.Fatalf("update binding: %v", err)
	}
	secondActivation, err := usecase.ActivatePipeline(ctx, ActivatePipelineCommand{
		Authorization:           authorization(iamv1.ActionDevOpsPipelineActivate, iamv1.ResourcePipeline, pipelineRequest.ID),
		PipelineID:              pipelineRequest.ID,
		ExpectedResourceVersion: firstActivation.Value.Pipeline.Metadata.ResourceVersion,
		IdempotencyKey:          "activate-pipeline-one-v2",
	})
	if err != nil {
		t.Fatalf("activate changed binding snapshot: %v", err)
	}
	if secondActivation.Value.Revision.Revision != 2 ||
		secondActivation.Value.Revision.Spec.RepositoryBindingDigest == firstBindingDigest ||
		firstActivation.Value.Revision.Spec.RepositoryBindingDigest != firstBindingDigest {
		t.Fatalf("binding snapshots were not sealed: first=%#v second=%#v", firstActivation.Value.Revision, secondActivation.Value.Revision)
	}

	updatedDraft := devopsv1.UpdatePipelineDraftRequest{Draft: pipelineDraft(secondBindingRequest.ID)}
	draftResult, err := usecase.UpdatePipelineDraft(ctx, UpdatePipelineDraftCommand{
		Authorization:           authorization(iamv1.ActionDevOpsPipelineUpdate, iamv1.ResourcePipeline, pipelineRequest.ID),
		PipelineID:              pipelineRequest.ID,
		ExpectedResourceVersion: secondActivation.Value.Pipeline.Metadata.ResourceVersion,
		Request:                 updatedDraft, IdempotencyKey: "move-pipeline-binding",
	})
	if err != nil {
		t.Fatalf("update Pipeline draft: %v", err)
	}
	thirdActivation, err := usecase.ActivatePipeline(ctx, ActivatePipelineCommand{
		Authorization: authorization(iamv1.ActionDevOpsPipelineActivate, iamv1.ResourcePipeline, pipelineRequest.ID),
		PipelineID:    pipelineRequest.ID, ExpectedResourceVersion: draftResult.Value.Metadata.ResourceVersion,
		IdempotencyKey: "activate-pipeline-one-v3",
	})
	if err != nil || thirdActivation.Value.Revision.Revision != 3 {
		t.Fatalf("third activation=%#v err=%v", thirdActivation, err)
	}

	readProject, err := usecase.GetProject(ctx, GetProjectQuery{
		Authorization: authorization(iamv1.ActionDevOpsProjectRead, iamv1.ResourceDevOpsProject, projectRequest.ID),
		ProjectID:     projectRequest.ID,
	})
	if err != nil || readProject != project.Value {
		t.Fatalf("read Project=%#v err=%v", readProject, err)
	}
	readConnection, err := usecase.GetSourceConnection(ctx, GetSourceConnectionQuery{
		Authorization:      authorization(iamv1.ActionDevOpsSourceConnectionRead, iamv1.ResourceSourceConnection, connectionRequest.ID),
		SourceConnectionID: connectionRequest.ID,
	})
	if err != nil || readConnection.Metadata.ResourceVersion != rotated.Value.Metadata.ResourceVersion {
		t.Fatalf("read SourceConnection=%#v err=%v", readConnection, err)
	}
	readBinding, err := usecase.GetRepositoryBinding(ctx, GetRepositoryBindingQuery{
		Authorization:       authorization(iamv1.ActionDevOpsRepositoryBindingRead, iamv1.ResourceRepositoryBinding, bindingRequest.ID),
		RepositoryBindingID: bindingRequest.ID,
	})
	if err != nil || readBinding.ContentDigest != updatedBinding.Value.ContentDigest {
		t.Fatalf("read RepositoryBinding=%#v err=%v", readBinding, err)
	}
	readPipeline, err := usecase.GetPipeline(ctx, GetPipelineQuery{
		Authorization: authorization(iamv1.ActionDevOpsPipelineRead, iamv1.ResourcePipeline, pipelineRequest.ID),
		PipelineID:    pipelineRequest.ID,
	})
	if err != nil || readPipeline.Metadata.ResourceVersion != thirdActivation.Value.Pipeline.Metadata.ResourceVersion {
		t.Fatalf("read Pipeline=%#v err=%v", readPipeline, err)
	}
	readRevision, err := usecase.GetPipelineRevision(ctx, GetPipelineRevisionQuery{
		Authorization:      authorization(iamv1.ActionDevOpsPipelineRead, iamv1.ResourcePipeline, pipelineRequest.ID),
		PipelineID:         pipelineRequest.ID,
		PipelineRevisionID: firstActivation.Value.Revision.ID,
	})
	if err != nil || !reflect.DeepEqual(readRevision, firstActivation.Value.Revision) {
		t.Fatalf("read immutable PipelineRevision=%#v err=%v", readRevision, err)
	}
	_, err = usecase.GetPipelineRevision(ctx, GetPipelineRevisionQuery{
		Authorization:      authorization(iamv1.ActionDevOpsPipelineRead, iamv1.ResourcePipeline, "pipeline-other"),
		PipelineID:         "pipeline-other",
		PipelineRevisionID: firstActivation.Value.Revision.ID,
	})
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-parent PipelineRevision error=%v", err)
	}

	replayedDraft, err := usecase.UpdatePipelineDraft(ctx, UpdatePipelineDraftCommand{
		Authorization:           authorization(iamv1.ActionDevOpsPipelineUpdate, iamv1.ResourcePipeline, pipelineRequest.ID),
		PipelineID:              pipelineRequest.ID,
		ExpectedResourceVersion: secondActivation.Value.Pipeline.Metadata.ResourceVersion,
		Request:                 updatedDraft, IdempotencyKey: "move-pipeline-binding",
	})
	if err != nil || !replayedDraft.Replayed || replayedDraft.Value.Metadata.ResourceVersion != draftResult.Value.Metadata.ResourceVersion ||
		replayedDraft.Value.Metadata.ResourceVersion == thirdActivation.Value.Pipeline.Metadata.ResourceVersion {
		t.Fatalf("draft replay did not preserve original snapshot: %#v err=%v", replayedDraft, err)
	}
	for _, stored := range repository.state.mutations {
		if stored.Record.Kind != MutationCreateProject {
			continue
		}
		tamperedID := stored
		tamperedID.Record.ID = "operation-tampered"
		if ValidateStoredMutation(tamperedID) == nil {
			t.Fatal("non-deterministic mutation ID was accepted")
		}
		tamperedTarget := stored
		projectCopy := *stored.Result.Project
		projectCopy.Metadata.ID = "project-other"
		tamperedTarget.Result.Project = &projectCopy
		tamperedTarget.Record.Target.ID = "project-other"
		if ValidateStoredMutation(tamperedTarget) == nil {
			t.Fatal("mutation result was retargeted away from its command")
		}
		break
	}

	if len(repository.state.mutations) != 13 || len(repository.state.audits) != 13 {
		t.Fatalf("mutation/audit count=%d/%d", len(repository.state.mutations), len(repository.state.audits))
	}
	recheckActions := map[auditv1.Action]bool{}
	for _, event := range repository.state.audits {
		if err := auditv1.ValidateEventForSource(auditv1.SourceDevOps, event); err != nil {
			t.Fatalf("invalid Audit event: %v", err)
		}
		recheckActions[event.Action] = true
	}
	if !recheckActions[auditv1.ActionDevOpsSourceConnectionRecheckScheduled] ||
		!recheckActions[auditv1.ActionDevOpsRepositoryBindingRecheckScheduled] {
		t.Fatalf("recheck Audit actions=%v", recheckActions)
	}
	if updatedBinding.Value.ContentDigest == firstBindingDigest {
		t.Fatal("binding update did not change digest")
	}
}

func TestPipelineConfigurationRejectsMismatchedAuthorityAndRetriesSerialization(t *testing.T) {
	repository := newMemoryRepository()
	repository.retryOnce = true
	usecase, _ := NewUsecase(repository, Config{MaxTransactionAttempts: 3})
	request := devopsv1.CreateDevOpsProjectRequest{ID: "project-retry", Name: "project-retry"}
	result, err := usecase.CreateProject(context.Background(), CreateProjectCommand{
		Authorization: authorization(iamv1.ActionDevOpsProjectCreate, iamv1.ResourceDevOpsProject, request.ID),
		Request:       request, IdempotencyKey: "retry-project",
	})
	if err != nil || result.Replayed || repository.calls != 2 {
		t.Fatalf("retry result=%#v calls=%d err=%v", result, repository.calls, err)
	}

	wrong := authorization(iamv1.ActionDevOpsProjectRead, iamv1.ResourceDevOpsProject, "project-wrong")
	_, err = usecase.CreateProject(context.Background(), CreateProjectCommand{
		Authorization:  wrong,
		Request:        devopsv1.CreateDevOpsProjectRequest{ID: "project-wrong", Name: "project-wrong"},
		IdempotencyKey: "wrong-authority",
	})
	if !errors.Is(err, ErrInvalidArgument) || repository.calls != 2 {
		t.Fatalf("authority error=%v calls=%d", err, repository.calls)
	}
}

func repositoryProject(t *testing.T) (*Usecase, *memoryRepository) {
	t.Helper()
	repo := newMemoryRepository()
	u, err := NewUsecase(repo, Config{MaxTransactionAttempts: 2})
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	const project = "checkout"
	for _, id := range []devopsv1.ResourceID{project, "other"} {
		if _, err := u.CreateProject(ctx, CreateProjectCommand{
			Authorization: authorization(iamv1.ActionDevOpsProjectCreate, iamv1.ResourceDevOpsProject, id),
			Request:       devopsv1.CreateDevOpsProjectRequest{ID: id, Name: string(id)}, IdempotencyKey: "create-project-" + string(id),
		}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := u.CreateSourceConnection(ctx, CreateSourceConnectionCommand{
		Authorization: authorization(iamv1.ActionDevOpsSourceConnectionCreate, iamv1.ResourceSourceConnection, "git"),
		Request: devopsv1.CreateSourceConnectionRequest{ID: "git", Name: "git", Spec: devopsv1.SourceConnectionSpec{
			AdapterID: "source-adapter-gitea-v1", EndpointOrigin: "https://git.example.com",
			WebhookSecretRef: "webhook", FetchCredentialRef: "fetch", ReportCredentialRef: "report"}},
		IdempotencyKey: "create-git",
	}); err != nil {
		t.Fatal(err)
	}

	return u, repo
}

type testDiscovery func(devopsv1.SourceConnection, domain.RepositoryLookup) domain.RepositoryObservation

func (f testDiscovery) LookupRepositories(_ context.Context, c devopsv1.SourceConnection, q domain.RepositoryLookup) (domain.RepositoryObservation, time.Time, error) {
	return f(c, q), c.Metadata.UpdatedAt, nil
}

func TestGitLabAccountIsBoundToProjectUserAndLivePermissions(t *testing.T) {
	u, repo := repositoryProject(t)
	ctx := t.Context()
	ref := devopsv1.ResourceID("lab")
	spec := devopsv1.SourceConnectionSpec{AdapterID: devopsv1.GitLabAdapterID, EndpointOrigin: "https://lab.example", FetchCredentialRef: "team-api", GitLabOAuthRef: "lab-app", GitLabAccess: devopsv1.GitLabPersonal}
	if _, err := u.CreateSourceConnection(ctx, CreateSourceConnectionCommand{Authorization: authorization(iamv1.ActionDevOpsSourceConnectionCreate, iamv1.ResourceSourceConnection, ref),
		Request: devopsv1.CreateSourceConnectionRequest{ID: ref, Name: "lab", Spec: spec}, IdempotencyKey: "source-lab"}); err != nil {
		t.Fatal(err)
	}
	deny := false
	q := DiscoverRepositoriesQuery{ProjectRead: authorization(iamv1.ActionDevOpsProjectRead, iamv1.ResourceDevOpsProject, "checkout"), ProjectID: "checkout", SourceID: ref, Authorize: func(a iamv1.Action, k iamv1.ResourceKind, id devopsv1.ResourceID) (port.Authorization, error) {
		if deny && a == iamv1.ActionDevOpsSourceConnectionDiscover {
			return port.Authorization{}, port.ErrPermissionDenied
		}
		return authorization(a, k, id), nil
	}}
	req := devopsv1.GitLabAccountRequest{Action: "STATUS"}
	asked := 0
	u.config.Discoveries = testDiscovery(func(c devopsv1.SourceConnection, in domain.RepositoryLookup) domain.RepositoryObservation {
		if !repo.mu.TryLock() {
			t.Fatal("provider called inside transaction")
		}
		repo.mu.Unlock()
		asked++
		if in.Actor != "user-one" || in.Project != "checkout" || in.Ticket != "" || in.Account == nil || *in.Account != req || c.Spec != spec {
			t.Fatal("actor or connection forged")
		}
		deny = asked == 2
		return domain.RepositoryObservation{Status: domain.SourceReadable, Account: &devopsv1.GitLabAccount{Status: "LINKED", Username: "reader", UserID: "7", ExpiresAt: 2000000000}}
	})
	if view, e := u.GitLabAccount(ctx, q, req); e != nil || view.Account.UserID != "7" || view.ProjectID != q.ProjectID || view.SourceConnectionID != ref || view.EndpointOrigin != spec.EndpointOrigin {
		t.Fatalf("wrong identity %v", e)
	}
	for range 2 {
		if view, e := u.GitLabAccount(ctx, q, req); !errors.Is(e, port.ErrPermissionDenied) || view.Account.UserID != "" || asked != 2 {
			t.Fatalf("authorization changed: %v", e)
		}
	}
	deny = false
	other := q
	other.ProjectRead.Subject.ID = "other"
	if _, e := u.GitLabAccount(ctx, other, req); !errors.Is(e, port.ErrAuthorizationUnavailable) || asked != 2 {
		t.Fatalf("mixed callers: %v", e)
	}
	bind := repositoryRequest("one", "checkout", ref, "org/sub/app", "main")
	bind.Spec.ExternalRepositoryID = "77"
	if _, e := u.CreateRepositoryBinding(ctx, CreateRepositoryBindingCommand{Authorization: authorization(iamv1.ActionDevOpsRepositoryBindingCreate, iamv1.ResourceRepositoryBinding, bind.ID), Request: bind, IdempotencyKey: "manual-direct"}); !errors.Is(e, ErrRepositoryChanged) {
		t.Fatalf("bypassed personal grant: %v", e)
	}
	edit := func(next devopsv1.SourceConnectionSpec, key string, version uint64) error {
		_, err := u.UpdateSourceConnection(ctx, UpdateSourceConnectionCommand{Authorization: authorization(iamv1.ActionDevOpsSourceConnectionUpdate, iamv1.ResourceSourceConnection, ref), SourceConnectionID: ref, ExpectedResourceVersion: version, Request: devopsv1.UpdateSourceConnectionRequest{Spec: next}, IdempotencyKey: key})
		return err
	}
	changed := spec
	changed.GitLabOAuthRef = "other-client"
	if err := edit(changed, "substitute-app", 1); err == nil {
		t.Fatal("swapped OAuth application")
	}
	paused := spec
	paused.GitLabAccess = devopsv1.GitLabPaused
	if err := edit(paused, "pause-source", 1); err != nil {
		t.Fatal(err)
	}
	if _, e := u.GitLabAccount(ctx, q, req); !errors.Is(e, ErrRepositoryChanged) || asked != 2 {
		t.Fatal("contacted paused service")
	}
	if err := edit(spec, "stale-settings", 1); err == nil {
		t.Fatal("stale service write")
	}
	if err := edit(spec, "resume-source", 2); err != nil {
		t.Fatal(err)
	}
	// A personal address must carry the same actor through resolution and the
	// independent confirmation at create time. A later team policy is not a substitute.
	exact := q
	exact.Address = &devopsv1.RepositoryAddress{Provider: "GITLAB", EndpointOrigin: spec.EndpointOrigin, RepositoryPath: bind.Spec.RepositoryPath}
	exact.Page = 1
	var resolved, confirmed bool
	u.config.Discoveries = testDiscovery(func(c devopsv1.SourceConnection, in domain.RepositoryLookup) domain.RepositoryObservation {
		if in.Actor != "user-one" || in.Project != q.ProjectID || in.Account != nil || c.Spec != spec {
			t.Fatal("lost personal authorization context")
		}
		if in.Confirm != nil {
			confirmed = *in.Confirm == bind.Spec
		} else {
			resolved = in.RepositoryPath == bind.Spec.RepositoryPath
		}
		return domain.RepositoryObservation{Status: domain.SourceReadable, Items: []devopsv1.RepositoryBindingSpec{bind.Spec}}
	})
	candidates, e := u.DiscoverRepositories(ctx, exact)
	if e != nil || !resolved || candidates.SourceConnectionVersion != 3 {
		t.Fatalf("resolve personal address: %v %+v", e, candidates)
	}
	bind.SourceConnectionVersion = &candidates.SourceConnectionVersion
	_, e = u.CreateRepositoryBinding(ctx, CreateRepositoryBindingCommand{Request: bind, Authorization: authorization(iamv1.ActionDevOpsRepositoryBindingCreate, iamv1.ResourceRepositoryBinding, bind.ID), Authorize: q.Authorize, IdempotencyKey: "bind-by-address"})
	if e != nil || !confirmed {
		t.Fatalf("personal confirmation missing: %v", e)
	}
	changed = spec
	changed.GitLabAccess = ""
	if e = edit(changed, "team-only", 3); e != nil {
		t.Fatal(e)
	}
	if _, e = u.DiscoverRepositories(ctx, exact); !errors.Is(e, ErrRepositoryChanged) {
		t.Fatal("personal lookup fell back to team identity")
	}
}

func TestAddressRequiresOneMatchingAuthorizedRepository(t *testing.T) {
	u, _ := repositoryProject(t)
	ctx := t.Context()
	spec := repositoryRequest("freight", "checkout", "git", "matrix/freight", "main").Spec
	address := devopsv1.RepositoryAddress{Provider: "GIT", EndpointOrigin: "https://git.example.com:443", RepositoryPath: spec.RepositoryPath}
	denied := false
	auth := func(a iamv1.Action, k iamv1.ResourceKind, id devopsv1.ResourceID) (port.Authorization, error) {
		if denied {
			return port.Authorization{}, port.ErrPermissionDenied
		}
		return authorization(a, k, id), nil
	}
	q := DiscoverRepositoriesQuery{ProjectRead: authorization(iamv1.ActionDevOpsProjectRead, iamv1.ResourceDevOpsProject, "checkout"), ProjectID: "checkout", SourceID: "git", Authorize: auth, Page: 1}
	calls := 0
	answer := domain.RepositoryObservation{Status: domain.SourceReadable, Items: []devopsv1.RepositoryBindingSpec{spec}}
	u.config.Discoveries = testDiscovery(func(c devopsv1.SourceConnection, in domain.RepositoryLookup) domain.RepositoryObservation {
		calls++
		if in.RepositoryPath != spec.RepositoryPath || c.Spec.EndpointOrigin != "https://git.example.com" {
			t.Fatal("not the configured origin and exact path")
		}
		return answer
	})
	for _, a := range []devopsv1.RepositoryAddress{
		{Provider: "GIT", EndpointOrigin: address.EndpointOrigin, RepositoryPath: "matrix/../other"},
		{Provider: "GIT", EndpointOrigin: "https://another.example", RepositoryPath: spec.RepositoryPath},
		{Provider: "GIT", EndpointOrigin: "https://git.example.com:8443", RepositoryPath: spec.RepositoryPath},
		{Provider: "GITLAB", EndpointOrigin: address.EndpointOrigin, RepositoryPath: spec.RepositoryPath},
		{Provider: "GIT", EndpointOrigin: "http://git.example.com", RepositoryPath: spec.RepositoryPath},
	} {
		q.Address = &a
		if _, err := u.DiscoverRepositories(ctx, q); err == nil || calls != 0 {
			t.Fatal("untrusted lookup", a, err)
		}
	}
	q.Address = &address
	denied = true
	if _, err := u.DiscoverRepositories(ctx, q); !errors.Is(err, port.ErrPermissionDenied) || calls != 0 {
		t.Fatal("lookup without permission")
	}
	denied = false
	page, err := u.DiscoverRepositories(ctx, q)
	if err != nil || len(page.Items) != 1 || page.Items[0] != spec || calls != 1 {
		t.Fatal(page, err)
	}
	for _, bad := range []domain.RepositoryObservation{
		{Status: domain.SourceReadable},
		{Status: domain.SourceReadable, Items: []devopsv1.RepositoryBindingSpec{spec}, HasMore: true},
		{Status: domain.SourceReadable, Items: []devopsv1.RepositoryBindingSpec{repositoryRequest("other", "checkout", "git", "matrix/other", "main").Spec}},
	} {
		answer = bad
		if _, err := u.DiscoverRepositories(ctx, q); !errors.Is(err, ErrRepositoryUnavailable) {
			t.Fatal("wrong repository accepted", err)
		}
	}
}

func TestRepositoryDiscoveryReauthorizesAndConfirmsTheExactSelectionOnce(t *testing.T) {
	u, repo := repositoryProject(t)
	ctx := t.Context()
	request := repositoryRequest("freight", "checkout", "git", "matrix/freight", "main")
	observed := uint64(1)
	request.SourceConnectionVersion = &observed
	allowed := true
	auth := func(action iamv1.Action, kind iamv1.ResourceKind, id devopsv1.ResourceID) (port.Authorization, error) {
		if action == iamv1.ActionDevOpsSourceConnectionDiscover && !allowed {
			return port.Authorization{}, port.ErrPermissionDenied
		}
		return authorization(action, kind, id), nil
	}
	query := DiscoverRepositoriesQuery{ProjectRead: authorization(iamv1.ActionDevOpsProjectRead, iamv1.ResourceDevOpsProject, "checkout"), ProjectID: "checkout", SourceID: "git", Page: 1, Authorize: auth}
	command := CreateRepositoryBindingCommand{
		Authorization: authorization(iamv1.ActionDevOpsRepositoryBindingCreate, iamv1.ResourceRepositoryBinding, request.ID),
		Request:       request, IdempotencyKey: "selection-freight", Authorize: auth,
	}
	calls := 0
	revoke := true
	outcome := domain.SourceReadable
	u.config.Discoveries = testDiscovery(func(c devopsv1.SourceConnection, q domain.RepositoryLookup) domain.RepositoryObservation {
		if !repo.mu.TryLock() {
			t.Fatal("remote call inside configuration transaction")
		}
		repo.mu.Unlock()
		calls++
		if c.Metadata.ID != "git" || q.Confirm != nil && *q.Confirm != request.Spec || q.Confirm == nil && q.Page != 1 {
			t.Fatal("wrong selection")
		}
		if revoke {
			allowed = false
		}
		if outcome != domain.SourceReadable {
			return domain.RepositoryObservation{Status: outcome}
		}
		return domain.RepositoryObservation{Status: domain.SourceReadable, Items: []devopsv1.RepositoryBindingSpec{request.Spec}}
	})
	if page, err := u.DiscoverRepositories(ctx, query); !errors.Is(err, port.ErrPermissionDenied) || len(page.Items) > 0 || calls != 1 {
		t.Fatalf("late revocation failed: %v", err)
	}
	if _, err := u.CreateRepositoryBinding(ctx, command); !errors.Is(err, port.ErrPermissionDenied) || calls != 1 {
		t.Fatalf("discovery permission bypass: %v", err)
	}
	allowed = true
	revoke = false
	bad := query
	bad.Authorize = func(action iamv1.Action, kind iamv1.ResourceKind, id devopsv1.ResourceID) (port.Authorization, error) {
		g := authorization(action, kind, id)
		g.Subject.ID = "another"
		return g, nil
	}
	if _, err := u.DiscoverRepositories(ctx, bad); !errors.Is(err, port.ErrAuthorizationUnavailable) || calls != 1 {
		t.Fatalf("mixed identity: %v", err)
	}
	page, err := u.DiscoverRepositories(ctx, query)
	if err != nil || page.ProjectID != "checkout" || page.SourceConnectionVersion != 1 || len(page.Items) != 1 || page.Items[0] != request.Spec || calls != 2 {
		t.Fatalf("invalid page: %v", err)
	}
	observed = 2
	if _, err := u.CreateRepositoryBinding(ctx, command); !errors.Is(err, ErrRepositoryChanged) || calls != 2 {
		t.Fatalf("stale connection: %v", err)
	}
	observed = 1
	outcome = domain.SourceChanged
	if _, err := u.CreateRepositoryBinding(ctx, command); !errors.Is(err, ErrRepositoryChanged) || calls != 3 {
		t.Fatalf("stale repository: %v", err)
	}
	outcome = domain.SourceReadable
	revoke = true
	if _, err := u.CreateRepositoryBinding(ctx, command); !errors.Is(err, port.ErrPermissionDenied) || len(repo.state.bindings) != 0 {
		t.Fatalf("grants withdrawn during confirmation: %v", err)
	}
	allowed = true
	revoke = false
	// A periodic health observation between the selection and its submission.
	tick := repo.state.connections["git"]
	tick.Metadata.ResourceVersion++
	repo.state.connections["git"] = tick
	result, err := u.CreateRepositoryBinding(ctx, command)
	if err != nil || result.Replayed || result.Value.Spec != request.Spec || calls != 5 {
		t.Fatalf("not confirmed: %v", err)
	}
	changed := tick.Spec
	changed.FetchCredentialRef = "fetch-next"
	for _, spec := range []devopsv1.SourceConnectionSpec{changed, tick.Spec} {
		current := repo.state.connections["git"]
		_, err := u.UpdateSourceConnection(ctx, UpdateSourceConnectionCommand{
			Authorization:      authorization(iamv1.ActionDevOpsSourceConnectionUpdate, iamv1.ResourceSourceConnection, "git"),
			SourceConnectionID: "git", ExpectedResourceVersion: current.Metadata.ResourceVersion,
			Request: devopsv1.UpdateSourceConnectionRequest{Spec: spec}, IdempotencyKey: "rotate-discovery-" + string(spec.FetchCredentialRef)})
		if err != nil {
			t.Fatal(err)
		}
	}
	another := command
	another.Request.ID = "second"
	another.Authorization = authorization(iamv1.ActionDevOpsRepositoryBindingCreate, iamv1.ResourceRepositoryBinding, "second")
	if _, err := u.CreateRepositoryBinding(ctx, another); !errors.Is(err, ErrRepositoryChanged) || calls != 5 {
		t.Fatalf("accepted rotated source: %v", err)
	}
	u.config.Discoveries = nil
	replay, err := u.CreateRepositoryBinding(ctx, command)
	if err != nil || !replay.Replayed || replay.Value.ContentDigest != result.Value.ContentDigest || len(repo.state.bindings) != 1 {
		t.Fatalf("lost response did not replay: %v", err)
	}
	allowed = false
	if _, err := u.CreateRepositoryBinding(ctx, command); !errors.Is(err, port.ErrPermissionDenied) {
		t.Fatalf("replayed to revoked caller: %v", err)
	}
}

func TestRepositorySourcesNeedBothPermissionsAndNeverConsultGitOrCapacity(t *testing.T) {
	u, repo := repositoryProject(t)
	ctx := t.Context()
	// No discovery adapter, bindings, pipelines or delivery executors.
	for n := 0; n < 52; n++ {
		c := repo.state.connections["git"]
		c.Metadata.ID = devopsv1.ResourceID(fmt.Sprintf("src-%02d", n))
		c.Metadata.Name = "team"
		if n == 2 {
			c.Spec = devopsv1.SourceConnectionSpec{AdapterID: devopsv1.GitLabAdapterID, EndpointOrigin: "https://git.example.org", FetchCredentialRef: "team-api"}
		}
		repo.state.connections[c.Metadata.ID] = c
	}
	revoked := devopsv1.ResourceID("")
	lostProject := false
	q := RepositoryDirectoryQuery{ProjectID: "checkout",
		ProjectRead: authorization(iamv1.ActionDevOpsProjectRead, iamv1.ResourceDevOpsProject, "checkout"),
		Directory:   authorization(iamv1.ActionDevOpsRepositoryBindingList, iamv1.ResourceDevOpsProject, "checkout"),
		Authorize: func(action iamv1.Action, kind iamv1.ResourceKind, id devopsv1.ResourceID) (port.Authorization, error) {
			if !repo.mu.TryLock() {
				t.Fatal("directory waited for IAM in a transaction")
			}
			repo.mu.Unlock()
			if kind == iamv1.ResourceDevOpsProject {
				if id != "checkout" || lostProject {
					return port.Authorization{}, port.ErrPermissionDenied
				}
				return authorization(action, kind, id), nil
			}
			if kind != iamv1.ResourceSourceConnection {
				t.Fatal("unexpected resource")
			}
			// Both a read-only grant and a discovery-only grant must be filtered.
			if action == iamv1.ActionDevOpsSourceConnectionDiscover && (id == "git" || id == revoked || id[len(id)-1]%2 == 1) ||
				action == iamv1.ActionDevOpsSourceConnectionRead && id == "src-00" {
				return port.Authorization{}, port.ErrPermissionDenied
			}
			return authorization(action, kind, id), nil
		}}
	page, err := u.ListRepositorySources(ctx, q)
	if err != nil || page.ProjectID != q.ProjectID || page.Scope.TenantID != q.Directory.TenantID || len(page.Items) != 24 || page.NextAfter != "src-48" {
		t.Fatalf("directory: items=%d next=%q err=%v", len(page.Items), page.NextAfter, err)
	}
	connections, e := u.ListRepositoryConnections(ctx, q)
	if e != nil || len(connections.Items) != 24 || connections.NextAfter != page.NextAfter {
		t.Fatal("connection directory page", e)
	}
	for i, conn := range connections.Items {
		if conn.Repositories != 0 || conn.Source == nil || *conn.Source != page.Items[i] || conn.ID != page.Items[i].ID {
			t.Fatal("unexpected unbound source", i)
		}
	}
	more := q
	more.After = connections.NextAfter
	if tail, err := u.ListRepositoryConnections(ctx, more); err != nil || len(tail.Items) != 1 || tail.Items[0].ID != "src-50" || tail.NextAfter != "" {
		t.Fatal("connection directory tail", err)
	}
	for i, v := range page.Items {
		provider := "GIT"
		if i == 0 {
			provider = "GITLAB"
		}
		if v.ID != devopsv1.ResourceID(fmt.Sprintf("src-%02d", 2*(i+1))) || v.Name != "team" || v.Provider != provider {
			t.Fatalf("wrong connection %+v", v)
		}
	}
	q.After = page.NextAfter
	tail, err := u.ListRepositorySources(ctx, q)
	if err != nil || len(tail.Items) != 1 || tail.Items[0].ID != "src-50" || tail.NextAfter != "" {
		t.Fatal("visible tail", err)
	}
	revoked = q.After
	for _, id := range []devopsv1.ResourceID{"missing", "src-00", revoked} {
		q.After = id
		if p, err := u.ListRepositorySources(ctx, q); !errors.Is(err, ErrRepositoryCursor) || len(p.Items) > 0 || p.NextAfter != "" {
			t.Fatal("stale cursor", err)
		}
	}
	q.After = ""
	revoked = "src-50"
	if p, err := u.ListRepositorySources(ctx, q); err != nil || len(p.Items) != 24 || p.NextAfter != "" {
		t.Fatal("invisible tail generated next page", err)
	}
	lostProject = true
	if p, err := u.ListRepositorySources(ctx, q); !errors.Is(err, port.ErrPermissionDenied) || len(p.Items) > 0 {
		t.Fatal("project grant changed while reading", err)
	}
	lostProject = false
	allow := q.Authorize
	for _, problem := range []string{"unavailable", "actor", "tenant", "purpose", "resource", "request"} {
		q.Authorize = func(a iamv1.Action, k iamv1.ResourceKind, id devopsv1.ResourceID) (port.Authorization, error) {
			decision, err := allow(a, k, id)
			if id == "src-06" && a == iamv1.ActionDevOpsSourceConnectionRead {
				switch problem {
				case "unavailable":
					return port.Authorization{}, port.ErrAuthorizationUnavailable
				case "actor":
					decision.Subject.ID = "other"
				case "tenant":
					decision.TenantID = "other"
				case "purpose":
					decision.Action = iamv1.ActionDevOpsSourceConnectionDiscover
				case "resource":
					decision.Resource.ID = "src-08"
				case "request":
					decision.RequestID = "other"
				}
			}
			return decision, err
		}
		if p, err := u.ListRepositorySources(ctx, q); !errors.Is(err, port.ErrAuthorizationUnavailable) || len(p.Items) > 0 || p.NextAfter != "" {
			t.Fatal("partial page on "+problem, err)
		}
	}
	q.Authorize = func(a iamv1.Action, k iamv1.ResourceKind, id devopsv1.ResourceID) (port.Authorization, error) {
		if k == iamv1.ResourceSourceConnection {
			return port.Authorization{}, port.ErrPermissionDenied
		}
		return allow(a, k, id)
	}
	if p, err := u.ListRepositorySources(ctx, q); err != nil || p.Items == nil || len(p.Items) != 0 || p.NextAfter != "" {
		t.Fatal("empty directory disclosed denied entries", err)
	}
}

func TestGitLabBrowserUsesTheAuthorizedFrozenBindingAndPublishedSite(t *testing.T) {
	u, repo := repositoryProject(t)
	ctx := t.Context()
	const project = "checkout"
	spec := devopsv1.SourceConnectionSpec{AdapterID: devopsv1.GitLabAdapterID, EndpointOrigin: "https://git.example.com", FetchCredentialRef: "lab-key"}
	if _, err := u.CreateSourceConnection(ctx, CreateSourceConnectionCommand{Authorization: authorization(iamv1.ActionDevOpsSourceConnectionCreate, iamv1.ResourceSourceConnection, "lab"),
		Request: devopsv1.CreateSourceConnectionRequest{ID: "lab", Name: "lab", Spec: spec}, IdempotencyKey: "browser-source"}); err != nil {
		t.Fatal(err)
	}
	c := repo.state.connections["lab"]
	c.Status.Health, c.Status.Reason = devopsv1.SourceConnectionReady, devopsv1.SourceConnectionReasonObserved
	repo.state.connections["lab"] = c
	req := repositoryRequest("shop-app", project, "lab", "shop/web/app", "main")
	req.Spec.ExternalRepositoryID = "123"
	if _, err := u.CreateRepositoryBinding(ctx, CreateRepositoryBindingCommand{Authorization: authorization(iamv1.ActionDevOpsRepositoryBindingCreate, iamv1.ResourceRepositoryBinding, req.ID), Request: req, IdempotencyKey: "browser-binding"}); err != nil {
		t.Fatal(err)
	}
	b := repo.state.bindings[req.ID]
	b.Status.Health, b.Status.Reason = devopsv1.RepositoryBindingReady, devopsv1.RepositoryBindingReasonObserved
	repo.state.bindings[req.ID] = b
	read := authorization(iamv1.ActionDevOpsProjectRead, iamv1.ResourceDevOpsProject, project)
	denied := iamv1.Action("")
	auth := func(action iamv1.Action, kind iamv1.ResourceKind, id devopsv1.ResourceID) (port.Authorization, error) {
		if action == denied || kind == iamv1.ResourceSourceConnection && id != "lab" {
			return port.Authorization{}, port.ErrPermissionDenied
		}
		if !repo.mu.TryLock() {
			t.Fatal("IAM inside a transaction")
		}
		repo.mu.Unlock()
		return authorization(action, kind, id), nil
	}
	q := DiscoverRepositoriesQuery{ProjectID: project, ProjectRead: read, Authorize: auth}
	lookup := func() *devopsv1.GitLabWeb { return u.GitLabWeb(ctx, q, req.ID, b.ContentDigest) }
	expected := devopsv1.GitLabWeb{BindingID: req.ID, BindingDigest: b.ContentDigest, RepositoryPath: req.Spec.RepositoryPath, Origin: spec.EndpointOrigin}
	if w := lookup(); w == nil || *w != expected {
		t.Fatalf("web destination: %+v", w)
	}
	if u.GitLabWeb(ctx, q, req.ID, "sha256:"+fmt.Sprintf("%064d", 0)) != nil {
		t.Fatal("stale binding")
	}
	for _, denied = range []iamv1.Action{iamv1.ActionDevOpsRepositoryBindingRead, iamv1.ActionDevOpsSourceConnectionRead} {
		if lookup() != nil {
			t.Fatal("disclosed without", denied)
		}
	}
	directory := RepositoryDirectoryQuery{ProjectID: project, ProjectRead: read, Directory: authorization(iamv1.ActionDevOpsRepositoryBindingList, iamv1.ResourceDevOpsProject, project), Authorize: auth}
	if page, err := u.ListRepositoryBindings(ctx, directory); err != nil || len(page.GitLab) != 0 || len(page.Items) != 1 {
		t.Fatalf("binding should remain readable: %v", err)
	}
	for _, test := range []struct {
		deny                    iamv1.Action
		discover, recheck, link bool
	}{
		{"", true, true, true},
		{iamv1.ActionDevOpsSourceConnectionRead, false, true, false},
		{iamv1.ActionDevOpsSourceConnectionDiscover, false, true, true},
		{iamv1.ActionDevOpsRepositoryBindingRecheck, true, false, true},
		{iamv1.ActionDevOpsRepositoryBindingRead, true, false, false},
	} {
		denied = test.deny
		usage, e := u.ListRepositoryConnections(ctx, directory)
		expected := 1
		if denied == iamv1.ActionDevOpsRepositoryBindingRead {
			expected = 0
		}
		if e != nil || len(usage.Items) != 1 || usage.Items[0].ID != "lab" || usage.Items[0].Ready != expected || usage.Items[0].Repositories != expected || (usage.Items[0].Source != nil) != test.discover {
			t.Fatalf("usage for %s: %+v %v", denied, usage.Items, e)
		}
		page, err := u.ListRepositoryBindings(ctx, directory)
		if err != nil || page.Access == nil || page.Access.Discover != test.discover || page.Access.Address ||
			(len(page.GitLab) == 1) != test.link || len(page.Access.Recheck) > len(page.Items) ||
			(len(page.Access.Recheck) == 1 && page.Access.Recheck[0] == req.ID) != test.recheck {
			t.Fatalf("denied %s: %+v %v", denied, page.Access, err)
		}
	}
	denied = ""
	personal := c
	personal.Spec.GitLabAccess = devopsv1.GitLabPersonal
	repo.state.connections["lab"] = personal
	if page, err := u.ListRepositoryBindings(ctx, directory); err != nil || page.Access == nil || !page.Access.Address || !page.Access.Discover {
		t.Fatalf("personal connection: %+v %v", page.Access, err)
	}
	repo.state.connections["lab"] = c
	mismatch := directory
	mismatch.Authorize = func(action iamv1.Action, kind iamv1.ResourceKind, id devopsv1.ResourceID) (port.Authorization, error) {
		d, err := auth(action, kind, id)
		if action == iamv1.ActionDevOpsRepositoryBindingRecheck {
			d.RequestID = "another-request"
		}
		return d, err
	}
	if page, err := u.ListRepositoryBindings(ctx, mismatch); err != nil || len(page.Items) != 1 || page.Access != nil {
		t.Fatalf("unconfirmed permissions must not remove readable rows or expose actions: %+v %v", page.Access, err)
	}
	site := GitLabSite{Tenant: read.TenantID, Source: "lab", Endpoint: spec.EndpointOrigin, Web: "http://git.intranet", IntranetHTTP: true}
	configured, err := NewUsecase(repo, Config{MaxTransactionAttempts: 2, GitLabSites: []GitLabSite{site}})
	if err != nil {
		t.Fatal(err)
	}
	expected.Origin, expected.IntranetHTTP = site.Web, true
	if page, err := configured.ListRepositoryBindings(ctx, directory); err != nil || len(page.GitLab) != 1 || page.GitLab[0] != expected {
		t.Fatalf("published: %+v %v", page.GitLab, err)
	}
	if _, err := indexGitLabSites([]GitLabSite{site, site}); err == nil {
		t.Fatal("duplicate mapping")
	}
	for _, web := range []string{"http://git.intranet", "javascript:alert(1)", "https://git.example.com/team", "https://user@git.example.com", "https://example.com?token=bad"} {
		candidate := site
		candidate.Web, candidate.IntranetHTTP = web, false
		if _, err := indexGitLabSites([]GitLabSite{candidate}); err == nil {
			t.Fatal("accepted invalid web origin", web)
		}
	}
	c.Spec.EndpointOrigin = "https://192.0.2.1:8443"
	repo.state.connections["lab"] = c
	if lookup() != nil || configured.GitLabWeb(ctx, q, req.ID, b.ContentDigest) != nil {
		t.Fatal("internal IP or stale mapping")
	}
}

func TestProjectBindingsFilterBeforePagingAndReauthorizeTheVisibleAnchor(t *testing.T) {
	u, repo := repositoryProject(t)
	ctx := t.Context()
	const project = "checkout"
	visible := map[devopsv1.ResourceID]bool{}
	for n := 0; n < 103; n++ {
		id := devopsv1.ResourceID(fmt.Sprintf("link-%03d", n))
		owner := devopsv1.ResourceID(project)
		if n == 1 {
			owner = "other"
		}
		visible[id] = n%2 == 0 && n < 50
		if _, err := u.CreateRepositoryBinding(ctx, CreateRepositoryBindingCommand{
			Authorization: authorization(iamv1.ActionDevOpsRepositoryBindingCreate, iamv1.ResourceRepositoryBinding, id),
			Request:       repositoryRequest(id, owner, "git", "shop/"+string(id), "main"), IdempotencyKey: "link-repo-" + string(id),
		}); err != nil {
			t.Fatal(err)
		}
	}
	q := RepositoryDirectoryQuery{
		ProjectID: project, ProjectRead: authorization(iamv1.ActionDevOpsProjectRead, iamv1.ResourceDevOpsProject, project),
		Directory: authorization(iamv1.ActionDevOpsRepositoryBindingList, iamv1.ResourceDevOpsProject, project),
		Authorize: func(action iamv1.Action, kind iamv1.ResourceKind, id devopsv1.ResourceID) (port.Authorization, error) {
			if !repo.mu.TryLock() {
				t.Fatal("IAM called within transaction")
			}
			repo.mu.Unlock()
			if id == "link-001" {
				t.Fatal("requested a decision on another project")
			}
			if !visible[id] {
				return port.Authorization{}, port.ErrPermissionDenied
			}
			return authorization(iamv1.ActionDevOpsRepositoryBindingRead, iamv1.ResourceRepositoryBinding, id), nil
		},
	}
	// More than one page of readable bindings behind a connection that
	// cannot be used for discovery. A private source with no usage stays hidden.
	hidden := repo.state.connections["git"]
	hidden.Metadata.ID = "git-private"
	repo.state.connections["git-private"] = hidden
	lookup := q
	fail := iamv1.ResourceKind("")
	lookup.Authorize = func(action iamv1.Action, kind iamv1.ResourceKind, id devopsv1.ResourceID) (port.Authorization, error) {
		if kind == fail {
			return port.Authorization{}, port.ErrAuthorizationUnavailable
		}
		if kind == iamv1.ResourceDevOpsProject {
			return authorization(action, kind, id), nil
		}
		return q.Authorize(action, kind, id)
	}
	usage, err := u.ListRepositoryConnections(ctx, lookup)
	if err != nil || len(usage.Items) != 1 || usage.Items[0] != (devopsv1.RepositoryConnection{ID: "git", Repositories: 25}) || usage.NextAfter != "" {
		t.Fatalf("visible repositories across pages: %v %+v", err, usage)
	}
	if sources, err := u.ListRepositorySources(ctx, lookup); err != nil || len(sources.Items) != 0 {
		t.Fatal("usage broadened discovery", err)
	}
	for _, fail = range []iamv1.ResourceKind{iamv1.ResourceRepositoryBinding, iamv1.ResourceSourceConnection, iamv1.ResourceDevOpsProject} {
		if partial, err := u.ListRepositoryConnections(ctx, lookup); !errors.Is(err, port.ErrAuthorizationUnavailable) || len(partial.Items) != 0 {
			t.Fatal("partial connection results on IAM failure", fail, err)
		}
	}
	fail = ""
	lookup.After = "git-private"
	if p, err := u.ListRepositoryConnections(ctx, lookup); !errors.Is(err, ErrRepositoryCursor) || len(p.Items) != 0 {
		t.Fatal("hidden source anchor", err)
	}
	lookup.After = ""
	first, err := u.ListRepositoryBindings(ctx, q)
	if err != nil || len(first.Items) != 24 || first.NextAfter != "link-046" {
		t.Fatalf("first page count=%d cursor=%q err=%v", len(first.Items), first.NextAfter, err)
	}
	for i, item := range first.Items {
		if string(item.Metadata.ID) != fmt.Sprintf("link-%03d", 2*i) {
			t.Fatal("sparse page returned a hidden record or skipped a visible one")
		}
	}
	q.After = first.NextAfter
	second, err := u.ListRepositoryBindings(ctx, q)
	if err != nil || len(second.Items) != 1 || second.Items[0].Metadata.ID != "link-048" || second.NextAfter != "" {
		t.Fatal("hidden tail leaked into navigation", err)
	}
	visible[first.NextAfter] = false
	for _, cursor := range []devopsv1.ResourceID{first.NextAfter, "link-001", "missing"} {
		q.After = cursor
		if stale, err := u.ListRepositoryBindings(ctx, q); !errors.Is(err, ErrRepositoryCursor) || len(stale.Items) != 0 || stale.NextAfter != "" {
			t.Fatalf("stale anchor %q: %v", cursor, err)
		}
	}
	q.After = ""
	visible["link-048"] = false
	page, err := u.ListRepositoryBindings(ctx, q)
	if err != nil || len(page.Items) != 23 || page.NextAfter != "" {
		t.Fatal("an inaccessible item created a next page", err)
	}
	visible = map[devopsv1.ResourceID]bool{}
	if p, err := u.ListRepositoryConnections(ctx, lookup); err != nil || p.Items == nil || len(p.Items) != 0 {
		t.Fatal("revoked bindings left a source", err)
	}
	lookup.After = "git"
	if p, err := u.ListRepositoryConnections(ctx, lookup); !errors.Is(err, ErrRepositoryCursor) || len(p.Items) != 0 {
		t.Fatal("revoked anchor", err)
	}
	page, err = u.ListRepositoryBindings(ctx, q)
	if err != nil || page.Items == nil || len(page.Items) > 0 || page.NextAfter != "" {
		t.Fatal("empty result was not empty", err)
	}
	visible["link-000"] = true
	visible["link-002"] = true
	read := q.Authorize
	for _, mutate := range []func(*port.Authorization){
		func(a *port.Authorization) { a.Subject.ID = "somebody-else" },
		func(a *port.Authorization) { a.TenantID = "other" },
		func(a *port.Authorization) { a.Resource.ID = "link-000" },
		func(a *port.Authorization) { a.RequestID = "other" },
		func(a *port.Authorization) { a.List = true },
		func(a *port.Authorization) { a.Action = iamv1.ActionDevOpsRepositoryBindingRecheck },
	} {
		q.Authorize = func(action iamv1.Action, kind iamv1.ResourceKind, id devopsv1.ResourceID) (port.Authorization, error) {
			a, err := read(action, kind, id)
			if id == "link-002" {
				mutate(&a)
			}
			return a, err
		}
		if partial, err := u.ListRepositoryBindings(ctx, q); !errors.Is(err, port.ErrAuthorizationUnavailable) || len(partial.Items) != 0 {
			t.Fatal("directory leaked partial results on decision drift", err)
		}
	}
	q.Directory = q.ProjectRead
	if _, err := u.ListRepositoryBindings(ctx, q); !errors.Is(err, port.ErrAuthorizationUnavailable) {
		t.Fatal("project read substituted for directory grant")
	}
}

func authorization(action iamv1.Action, kind iamv1.ResourceKind, id devopsv1.ResourceID) port.Authorization {
	return port.Authorization{
		TenantID: "tenant-one", Subject: devopsv1.SubjectRef{Kind: devopsv1.SubjectUser, ID: "user-one"},
		DecisionID: "decision-" + string(id), Action: action,
		Resource:  iamv1.ResourceReference{Kind: kind, ID: string(id)},
		RequestID: "request-one", CorrelationID: "correlation-one",
		TraceParent: "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01",
	}
}

func repositoryRequest(id, projectID, connectionID devopsv1.ResourceID, path, branch string) devopsv1.CreateRepositoryBindingRequest {
	return devopsv1.CreateRepositoryBindingRequest{
		ID: id, Name: string(id), ProjectID: projectID,
		Spec: devopsv1.RepositoryBindingSpec{
			SourceConnectionID: connectionID, ExternalRepositoryID: "external-" + id,
			RepositoryPath: path, TrustedDefaultBranch: branch,
		},
	}
}

func pipelineDraft(bindingID devopsv1.ResourceID) devopsv1.PipelineDraftSpec {
	return devopsv1.PipelineDraftSpec{
		RepositoryBindingID: bindingID, TriggerPolicy: devopsv1.TriggerChange,
		VerificationProfile: devopsv1.VerificationGo126OfflineV1,
		DependencyEgress:    devopsv1.DependencyEgressNone, ReporterPolicy: devopsv1.ReporterChangeCheckV1,
	}
}

type memoryState struct {
	projects    map[devopsv1.ResourceID]devopsv1.DevOpsProject
	connections map[devopsv1.ResourceID]devopsv1.SourceConnection
	bindings    map[devopsv1.ResourceID]devopsv1.RepositoryBinding
	pipelines   map[devopsv1.ResourceID]devopsv1.Pipeline
	revisions   map[devopsv1.ResourceID]devopsv1.PipelineRevision
	mutations   map[string]StoredMutation
	audits      map[string]auditv1.Event
}

type memoryRepository struct {
	mu        sync.Mutex
	state     *memoryState
	now       time.Time
	retryOnce bool
	calls     int
}

func newMemoryRepository() *memoryRepository {
	return &memoryRepository{state: &memoryState{
		projects: map[devopsv1.ResourceID]devopsv1.DevOpsProject{}, connections: map[devopsv1.ResourceID]devopsv1.SourceConnection{},
		bindings: map[devopsv1.ResourceID]devopsv1.RepositoryBinding{}, pipelines: map[devopsv1.ResourceID]devopsv1.Pipeline{},
		revisions: map[devopsv1.ResourceID]devopsv1.PipelineRevision{},
		mutations: map[string]StoredMutation{}, audits: map[string]auditv1.Event{},
	}, now: time.Date(2026, 9, 7, 10, 0, 0, 0, time.UTC)}
}

func (r *memoryRepository) WithinTransaction(ctx context.Context, tenant devopsv1.TenantID, callback func(context.Context, Transaction) error) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls++
	if r.retryOnce {
		r.retryOnce = false
		return ErrRetryableTransaction
	}
	if tenant != "tenant-one" {
		return fmt.Errorf("unexpected tenant %s", tenant)
	}
	return callback(ctx, &memoryTransaction{repository: r})
}

type memoryTransaction struct{ repository *memoryRepository }

func (tx *memoryTransaction) TransactionTime(context.Context) (time.Time, error) {
	tx.repository.now = tx.repository.now.Add(time.Microsecond)
	return tx.repository.now, nil
}
func (tx *memoryTransaction) FindMutation(_ context.Context, fingerprint string) (StoredMutation, bool, error) {
	v, ok := tx.repository.state.mutations[fingerprint]
	return v, ok, nil
}
func (tx *memoryTransaction) ProjectCapacityReached(_ context.Context, limit uint32) (bool, error) {
	return limit != 0 && uint64(len(tx.repository.state.projects)) >= uint64(limit), nil
}
func (tx *memoryTransaction) LoadProject(_ context.Context, id devopsv1.ResourceID) (devopsv1.DevOpsProject, bool, error) {
	v, ok := tx.repository.state.projects[id]
	return v, ok, nil
}
func (tx *memoryTransaction) SourceConfigurationVersion(_ context.Context, id devopsv1.ResourceID) (uint64, error) {
	var latest uint64
	for _, m := range tx.repository.state.mutations {
		if c := m.Result.SourceConnection; c != nil && c.Metadata.ID == id && (m.Record.Kind == MutationCreateSourceConnection || m.Record.Kind == MutationUpdateSourceConnection) {
			latest = max(latest, c.Metadata.ResourceVersion)
		}
	}
	return latest, nil
}
func (tx *memoryTransaction) LoadSourceConnection(_ context.Context, id devopsv1.ResourceID) (devopsv1.SourceConnection, bool, error) {
	v, ok := tx.repository.state.connections[id]
	return v, ok, nil
}
func (tx *memoryTransaction) SourceConnectionIDs(_ context.Context, lower devopsv1.ResourceID, limit int, origin string) ([]devopsv1.ResourceID, error) {
	var ids []devopsv1.ResourceID
	for id, c := range tx.repository.state.connections {
		if id >= lower && (origin == "" || canonicalOrigin(c.Spec.EndpointOrigin) == origin) {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	return ids[:min(len(ids), limit)], nil
}
func (tx *memoryTransaction) LoadSourceLabels(_ context.Context, ids []devopsv1.ResourceID) ([]SourceLabel, error) {
	var labels []SourceLabel
	for _, id := range ids {
		if c, ok := tx.repository.state.connections[id]; ok {
			labels = append(labels, SourceLabel{ID: id, Name: c.Metadata.Name, AdapterID: c.Spec.AdapterID, Personal: c.Spec.GitLabAccess == devopsv1.GitLabPersonal})
		}
	}
	return labels, nil
}
func (tx *memoryTransaction) ProjectBindingIDs(_ context.Context, project, lower devopsv1.ResourceID, limit int, sources []devopsv1.ResourceID) ([]devopsv1.ResourceID, error) {
	var ids []devopsv1.ResourceID
	for id, b := range tx.repository.state.bindings {
		if id >= lower && b.ProjectID == project && (sources == nil || slices.Contains(sources, b.Spec.SourceConnectionID)) {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	return ids[:min(len(ids), limit)], nil
}
func (tx *memoryTransaction) LoadProjectBindings(_ context.Context, project devopsv1.ResourceID, ids []devopsv1.ResourceID) ([]devopsv1.RepositoryBinding, error) {
	var items []devopsv1.RepositoryBinding
	for _, id := range ids {
		if b, ok := tx.repository.state.bindings[id]; ok && b.ProjectID == project {
			items = append(items, b)
		}
	}
	return items, nil
}
func (tx *memoryTransaction) LoadRepositoryBinding(_ context.Context, id devopsv1.ResourceID) (devopsv1.RepositoryBinding, bool, error) {
	v, ok := tx.repository.state.bindings[id]
	return v, ok, nil
}
func (tx *memoryTransaction) LoadPipeline(_ context.Context, id devopsv1.ResourceID) (devopsv1.Pipeline, bool, error) {
	v, ok := tx.repository.state.pipelines[id]
	return v, ok, nil
}
func (tx *memoryTransaction) LoadPipelineRevision(_ context.Context, id devopsv1.ResourceID) (devopsv1.PipelineRevision, bool, error) {
	v, ok := tx.repository.state.revisions[id]
	return v, ok, nil
}
func (tx *memoryTransaction) CreateProject(_ context.Context, v devopsv1.DevOpsProject, s Submission) error {
	tx.repository.state.projects[v.Metadata.ID] = v
	return tx.record(s)
}
func (tx *memoryTransaction) CreateSourceConnection(_ context.Context, v devopsv1.SourceConnection, s Submission) error {
	tx.repository.state.connections[v.Metadata.ID] = v
	return tx.record(s)
}
func (tx *memoryTransaction) UpdateSourceConnection(_ context.Context, _ uint64, v devopsv1.SourceConnection, s Submission) error {
	tx.repository.state.connections[v.Metadata.ID] = v
	return tx.record(s)
}
func (tx *memoryTransaction) RecheckSourceConnection(_ context.Context, _ uint64, _ devopsv1.SourceConnection, s Submission) error {
	return tx.record(s)
}
func (tx *memoryTransaction) CreateRepositoryBinding(_ context.Context, v devopsv1.RepositoryBinding, s Submission) error {
	tx.repository.state.bindings[v.Metadata.ID] = v
	return tx.record(s)
}
func (tx *memoryTransaction) UpdateRepositoryBinding(_ context.Context, _ uint64, v devopsv1.RepositoryBinding, s Submission) error {
	tx.repository.state.bindings[v.Metadata.ID] = v
	return tx.record(s)
}
func (tx *memoryTransaction) RecheckRepositoryBinding(_ context.Context, _ uint64, _ devopsv1.RepositoryBinding, s Submission) error {
	return tx.record(s)
}
func (tx *memoryTransaction) CreatePipeline(_ context.Context, v devopsv1.Pipeline, s Submission) error {
	tx.repository.state.pipelines[v.Metadata.ID] = v
	return tx.record(s)
}
func (tx *memoryTransaction) UpdatePipelineDraft(_ context.Context, _ uint64, v devopsv1.Pipeline, s Submission) error {
	tx.repository.state.pipelines[v.Metadata.ID] = v
	return tx.record(s)
}
func (tx *memoryTransaction) ActivatePipeline(_ context.Context, _ uint64, v devopsv1.PipelineActivation, s Submission) error {
	tx.repository.state.pipelines[v.Pipeline.Metadata.ID] = v.Pipeline
	tx.repository.state.revisions[v.Revision.ID] = v.Revision
	return tx.record(s)
}
func (tx *memoryTransaction) record(s Submission) error {
	tx.repository.state.mutations[s.Record.IdempotencyFingerprint] = StoredMutation{Record: s.Record, Result: s.Result}
	tx.repository.state.audits[string(s.AuditEvent.EventID)] = s.AuditEvent
	return nil
}
