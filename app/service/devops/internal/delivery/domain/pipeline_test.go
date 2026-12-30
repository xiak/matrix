package domain

import (
	"errors"
	"strings"
	"testing"
	"time"

	sourcev1 "github.com/xiak/matrix/api/adapter/devopssource/v1"
	devopsv1 "github.com/xiak/matrix/api/devops/v1"
)

func TestProjectAndPipelineCreationDeriveServerOwnedState(t *testing.T) {
	at := domainTime()
	scope := devopsv1.ResourceScope{TenantID: "organization-acme"}
	project, err := NewDevOpsProject(devopsv1.CreateDevOpsProjectRequest{
		ID: "devops-project-platform", Name: "平台研发 Platform",
	}, scope, at)
	if err != nil {
		t.Fatalf("create project: %v", err)
	}
	if project.Metadata.ID != "devops-project-platform" || project.Metadata.Name != "平台研发 Platform" ||
		project.Metadata.Scope != scope || project.Metadata.ResourceVersion != 1 ||
		project.Metadata.CreatedAt != at || project.Metadata.UpdatedAt != at {
		t.Fatalf("project metadata = %#v", project.Metadata)
	}

	binding := mustRepositoryBinding(t, "repository-binding-api")
	pipeline, err := NewPipeline(validCreatePipelineRequest(), project, binding, at)
	if err != nil {
		t.Fatalf("create Pipeline: %v", err)
	}
	if pipeline.Metadata.ResourceVersion != 1 || pipeline.ActiveRevision != nil {
		t.Fatalf("new Pipeline state = %#v", pipeline)
	}
	if pipeline.Draft.ContentDigest != devopsv1.PipelineDraftSpecDigest(pipeline.Draft.Spec) {
		t.Fatal("new Pipeline did not seal its draft")
	}
}

func TestGraphActivationFreezesTheSavedDependencies(t *testing.T) {
	pipeline := mustNewPipeline(t)
	actor := devopsv1.SubjectRef{Kind: devopsv1.SubjectUser, ID: "user-alice"}
	binding := mustRepositoryBinding(t, "repository-binding-api")
	active, err := ActivatePipeline(pipeline, 1, actor, binding, pipeline.Metadata.UpdatedAt.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	current := active.Pipeline
	request := devopsv1.UpdatePipelineDraftRequest{Draft: current.Draft.Spec}
	tasks := devopsv1.SourceTaskVersions()
	request.Draft.VerificationProfile = devopsv1.VerificationGo126OfflineDAGV1
	request.Draft.VerificationGraph = &devopsv1.VerificationGraph{Nodes: []devopsv1.VerificationNode{
		{Task: tasks[1], Needs: []string{}}, {Task: tasks[0], Needs: []string{tasks[1].ID}},
	}}
	next, err := UpdatePipelineDraft(current, 2, request, binding, current.Metadata.UpdatedAt.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	request.Draft.VerificationGraph.Nodes[1].Needs[0] = "CHANGED"
	if next.Draft.Spec.VerificationGraph.Nodes[0].Task != tasks[0] || devopsv1.ValidatePipeline(next) != nil || *next.ActiveRevision != *current.ActiveRevision || next.Metadata.ResourceVersion != 3 {
		t.Fatal("graph aliases the caller or changed the active revision")
	}
	invalid := active
	invalid.Pipeline = next
	if err := devopsv1.ValidateActiveRevision(next, active.Revision); err != nil {
		t.Fatal("old revision stopped taking traffic", err)
	}
	if devopsv1.ValidatePipelineActivation(invalid) == nil {
		t.Fatal("accepted fixed activation with a graph draft")
	}
	if _, err = ActivatePipeline(next, 2, actor, binding, next.Metadata.UpdatedAt.Add(time.Minute)); !errors.Is(err, ErrVersionConflict) {
		t.Fatal("stale activation", err)
	}
	sealed, err := ActivatePipeline(next, 3, actor, binding, next.Metadata.UpdatedAt.Add(time.Minute))
	if err != nil || sealed.Revision.Revision != 2 || sealed.Revision.ContentDigest == active.Revision.ContentDigest ||
		sealed.Revision.Spec.RepositoryBindingDigest != binding.ContentDigest || sealed.Revision.Spec.VerificationProfile != devopsv1.VerificationGo126OfflineDAGV1 ||
		sealed.Revision.Spec.VerificationGraph == nil || sealed.Pipeline.Metadata.ResourceVersion != 4 {
		t.Fatal("graph did not produce a new sealed revision", err)
	}
	if _, err = ActivatePipeline(sealed.Pipeline, 4, actor, binding, sealed.Revision.ActivatedAt.Add(time.Second)); !errors.Is(err, ErrUnchangedDraft) {
		t.Fatal("unchanged graph created a revision", err)
	}
	// Neither a mutation of the input nor of the draft in the response
	// may rewrite the immutable revision or the other copy of the draft.
	next.Draft.Spec.VerificationGraph.Nodes[0].Needs[0] = "CHANGED"
	if err := devopsv1.ValidatePipelineActivation(sealed); err != nil {
		t.Fatal("input aliases activation", err)
	}
	fixed, err := UpdatePipelineDraft(sealed.Pipeline, 4, devopsv1.UpdatePipelineDraftRequest{Draft: pipeline.Draft.Spec}, binding, sealed.Revision.ActivatedAt.Add(time.Minute))
	if err != nil || devopsv1.ValidateActiveRevision(fixed, sealed.Revision) != nil {
		t.Fatal("restoring a draft changed the active graph", err)
	}
	restored, err := ActivatePipeline(fixed, 5, actor, binding, fixed.Metadata.UpdatedAt.Add(time.Minute))
	if err != nil || restored.Revision.Revision != 3 || restored.Revision.Spec.VerificationGraph != nil || restored.Revision.ContentDigest != active.Revision.ContentDigest || restored.Revision.ID == active.Revision.ID {
		t.Fatal("fixed profile digest or revision identity changed", err)
	}
	sealed.Pipeline.Draft.Spec.VerificationGraph.Nodes[0].Needs[0] = "CHANGED"
	if err := devopsv1.ValidatePipelineRevision(sealed.Revision); err != nil || sealed.Revision.Spec.VerificationGraph.Nodes[0].Needs[0] != tasks[1].ID {
		t.Fatal("revision aliases mutable draft", err)
	}
}

func TestAssignmentBindsTheSealedRevisionRegardlessOfDraftDependencies(t *testing.T) {
	source, binding := readySource(t)
	source.Spec.AdapterID = "source-adapter-gitea-v1"
	p := mustNewPipeline(t)
	actor := devopsv1.SubjectRef{Kind: devopsv1.SubjectUser, ID: "user-alice"}
	active, err := ActivatePipeline(p, 1, actor, binding, p.Metadata.UpdatedAt.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	profile := ExecutorProfile{ID: "freight", Scope: p.Metadata.Scope, Source: source.Spec, Binding: binding.Spec, PublicKey: strings.Repeat("ab", 32), RegistryPin: ContentDigest([]byte("registry")), Repository: "team/freight"}
	cmd := ExecutorCommand{ExecutorID: profile.ID, ProfileDigest: profile.Digest(), Revision: active.Revision.ContentDigest}
	if _, err := cmd.Assign(profile, active.Pipeline, active.Revision, binding, source, nil, sourcev1.ManagedRepository); err != nil {
		t.Fatal(err)
	}

	// A graph revision with a newer, fixed draft must still be assignable.
	graph := active.Revision
	tasks := devopsv1.SourceTaskVersions()
	graph.Spec.VerificationProfile = devopsv1.VerificationGo126OfflineDAGV1
	graph.Spec.VerificationGraph = &devopsv1.VerificationGraph{Nodes: []devopsv1.VerificationNode{
		{Task: tasks[0], Needs: []string{tasks[1].ID}}, {Task: tasks[1], Needs: []string{}},
	}}
	current := active.Pipeline
	seal := func(r *devopsv1.PipelineRevision) {
		t.Helper()
		r.Revision++
		r.ContentDigest = devopsv1.PipelineRevisionSpecDigest(r.Spec)
		r.ID, err = devopsv1.PipelineRevisionID(r.Scope, r.PipelineID, r.Revision, r.ContentDigest)
		if err != nil {
			t.Fatal(err)
		}
		current.ActiveRevision = &devopsv1.PipelineRevisionReference{ID: r.ID, Revision: r.Revision, ContentDigest: r.ContentDigest}
		if err := devopsv1.ValidateActiveRevision(current, *r); err != nil {
			t.Fatal(err)
		}
	}
	seal(&graph)
	denied := func(r devopsv1.PipelineRevision) {
		t.Helper()
		if _, err := cmd.Assign(profile, current, r, binding, source, nil, sourcev1.ManagedRepository); !errors.Is(err, ErrPublicationDenied) {
			t.Fatalf("unexpected assignment: %v", err)
		}
	}
	denied(active.Revision)
	denied(graph)
	cmd.Revision = graph.ContentDigest
	if got, err := cmd.Assign(profile, current, graph, binding, source, nil, sourcev1.ManagedRepository); err != nil || got.Enrollment.Destination.RevisionDigest != graph.ContentDigest {
		t.Fatal("graph assignment", err)
	}
	older := graph
	seal(&graph)
	denied(older) // Same digest, different immutable revision.
	changed := binding.Spec
	changed.TrustedDefaultBranch = "release"
	graph.Spec.RepositoryBindingDigest = devopsv1.RepositoryBindingSpecDigest(changed)
	seal(&graph)
	cmd.Revision = graph.ContentDigest
	denied(graph) // A valid revision cannot stand in for the current binding.
}

func TestDraftUpdateIsOptimisticAndDoesNotChangeActiveRevision(t *testing.T) {
	pipeline := mustNewPipeline(t)
	activation, err := ActivatePipeline(
		pipeline,
		pipeline.Metadata.ResourceVersion,
		devopsv1.SubjectRef{Kind: devopsv1.SubjectUser, ID: "user-alice"},
		mustRepositoryBinding(t, "repository-binding-api"),
		pipeline.Metadata.UpdatedAt.Add(time.Minute),
	)
	if err != nil {
		t.Fatalf("activate Pipeline: %v", err)
	}
	current := activation.Pipeline
	request := devopsv1.UpdatePipelineDraftRequest{Draft: current.Draft.Spec}
	request.Draft.RepositoryBindingID = "repository-binding-next"
	updated, err := UpdatePipelineDraft(
		current,
		current.Metadata.ResourceVersion,
		request,
		mustRepositoryBinding(t, "repository-binding-next"),
		current.Metadata.UpdatedAt.Add(time.Minute),
	)
	if err != nil {
		t.Fatalf("update draft: %v", err)
	}
	if updated.Metadata.ResourceVersion != current.Metadata.ResourceVersion+1 {
		t.Fatalf("resource version = %d", updated.Metadata.ResourceVersion)
	}
	if updated.ActiveRevision == nil || current.ActiveRevision == nil ||
		*updated.ActiveRevision != *current.ActiveRevision {
		t.Fatal("draft update changed the active immutable revision")
	}
	if updated.Draft.ContentDigest == current.Draft.ContentDigest {
		t.Fatal("draft update retained the old digest")
	}
	if current.Draft.Spec.RepositoryBindingID != "repository-binding-api" {
		t.Fatal("draft update mutated the input value")
	}
	updated.ActiveRevision.ID = "pipeline-revision-mutated"
	if current.ActiveRevision.ID == updated.ActiveRevision.ID {
		t.Fatal("draft update shared its active-revision pointer with the input")
	}
}

func TestActivationResolvesOneImmutableTrustedRevision(t *testing.T) {
	pipeline := mustNewPipeline(t)
	actor := devopsv1.SubjectRef{Kind: devopsv1.SubjectUser, ID: "user-alice"}
	activatedAt := pipeline.Metadata.UpdatedAt.Add(time.Minute)
	activation, err := ActivatePipeline(
		pipeline,
		pipeline.Metadata.ResourceVersion,
		actor,
		mustRepositoryBinding(t, "repository-binding-api"),
		activatedAt,
	)
	if err != nil {
		t.Fatalf("activate Pipeline: %v", err)
	}
	if err := devopsv1.ValidatePipelineActivation(activation); err != nil {
		t.Fatalf("validate activation: %v", err)
	}
	revision := activation.Revision
	if revision.Revision != 1 || revision.ActivatedBy != actor || revision.ActivatedAt != activatedAt {
		t.Fatalf("revision identity = %#v", revision)
	}
	if revision.Spec.ExecutorProfile != devopsv1.ExecutorMatrixNativeIsolatedV1 ||
		revision.Spec.ToolchainImageDigest != devopsv1.Go126OfflineToolchainImageDigest ||
		revision.Spec.RepositoryBindingDigest != mustRepositoryBinding(t, "repository-binding-api").ContentDigest ||
		revision.Spec.DependencyEgress != devopsv1.DependencyEgressNone ||
		revision.Spec.Limits != devopsv1.FixedVerificationLimits() {
		t.Fatalf("resolved execution profile = %#v", revision.Spec)
	}
	steps := devopsv1.FixedVerificationSteps()
	if len(revision.Spec.Steps) != len(steps) || revision.Spec.Steps[0] != steps[0] ||
		revision.Spec.Steps[1] != steps[1] {
		t.Fatalf("resolved steps = %#v", revision.Spec.Steps)
	}
	if pipeline.ActiveRevision != nil || pipeline.Metadata.ResourceVersion != 1 {
		t.Fatal("activation mutated the input Pipeline")
	}

	wantID, err := devopsv1.PipelineRevisionID(
		revision.Scope,
		revision.PipelineID,
		revision.Revision,
		revision.ContentDigest,
	)
	if err != nil || revision.ID != wantID {
		t.Fatalf("revision ID = %q, want %q, error %v", revision.ID, wantID, err)
	}
}

func TestActivationRejectsUnchangedAndStaleDrafts(t *testing.T) {
	pipeline := mustNewPipeline(t)
	actor := devopsv1.SubjectRef{Kind: devopsv1.SubjectUser, ID: "user-alice"}
	activation, err := ActivatePipeline(
		pipeline,
		pipeline.Metadata.ResourceVersion,
		actor,
		mustRepositoryBinding(t, "repository-binding-api"),
		pipeline.Metadata.UpdatedAt.Add(time.Minute),
	)
	if err != nil {
		t.Fatalf("first activation: %v", err)
	}
	_, err = ActivatePipeline(
		activation.Pipeline,
		activation.Pipeline.Metadata.ResourceVersion,
		actor,
		mustRepositoryBinding(t, "repository-binding-api"),
		activation.Pipeline.Metadata.UpdatedAt.Add(time.Minute),
	)
	if !errors.Is(err, ErrUnchangedDraft) {
		t.Fatalf("unchanged activation error = %v", err)
	}
	_, err = ActivatePipeline(
		activation.Pipeline,
		pipeline.Metadata.ResourceVersion,
		actor,
		mustRepositoryBinding(t, "repository-binding-api"),
		activation.Pipeline.Metadata.UpdatedAt.Add(time.Minute),
	)
	if !errors.Is(err, ErrVersionConflict) {
		t.Fatalf("stale activation error = %v", err)
	}
}

func TestSecondActivationKeepsFirstRevisionImmutable(t *testing.T) {
	pipeline := mustNewPipeline(t)
	actor := devopsv1.SubjectRef{Kind: devopsv1.SubjectUser, ID: "user-alice"}
	first, err := ActivatePipeline(
		pipeline,
		pipeline.Metadata.ResourceVersion,
		actor,
		mustRepositoryBinding(t, "repository-binding-api"),
		pipeline.Metadata.UpdatedAt.Add(time.Minute),
	)
	if err != nil {
		t.Fatalf("first activation: %v", err)
	}
	firstRevision := first.Revision
	request := devopsv1.UpdatePipelineDraftRequest{Draft: first.Pipeline.Draft.Spec}
	request.Draft.RepositoryBindingID = "repository-binding-next"
	updated, err := UpdatePipelineDraft(
		first.Pipeline,
		first.Pipeline.Metadata.ResourceVersion,
		request,
		mustRepositoryBinding(t, "repository-binding-next"),
		first.Pipeline.Metadata.UpdatedAt.Add(time.Minute),
	)
	if err != nil {
		t.Fatalf("update draft: %v", err)
	}
	second, err := ActivatePipeline(
		updated,
		updated.Metadata.ResourceVersion,
		actor,
		mustRepositoryBinding(t, "repository-binding-next"),
		updated.Metadata.UpdatedAt.Add(time.Minute),
	)
	if err != nil {
		t.Fatalf("second activation: %v", err)
	}
	if second.Revision.Revision != 2 || second.Revision.ID == firstRevision.ID ||
		second.Revision.ContentDigest == firstRevision.ContentDigest {
		t.Fatalf("second revision = %#v", second.Revision)
	}
	if firstRevision.Spec.RepositoryBindingID != "repository-binding-api" {
		t.Fatal("later activation mutated the first revision")
	}
}

func TestActivationSealsUpdatedRepositoryBindingWithoutDraftMutation(t *testing.T) {
	project := mustDevOpsProject(t)
	connection := mustSourceConnection(t)
	binding := mustRepositoryBinding(t, "repository-binding-api")
	pipeline, err := NewPipeline(validCreatePipelineRequest(), project, binding, domainTime())
	if err != nil {
		t.Fatalf("create Pipeline: %v", err)
	}
	actor := devopsv1.SubjectRef{Kind: devopsv1.SubjectUser, ID: "user-alice"}
	first, err := ActivatePipeline(
		pipeline,
		pipeline.Metadata.ResourceVersion,
		actor,
		binding,
		domainTime().Add(time.Minute),
	)
	if err != nil {
		t.Fatalf("activate first binding snapshot: %v", err)
	}
	request := devopsv1.UpdateRepositoryBindingRequest{Spec: binding.Spec}
	request.Spec.TrustedDefaultBranch = "release/v1"
	updatedBinding, err := UpdateRepositoryBinding(
		binding,
		binding.Metadata.ResourceVersion,
		request,
		project,
		connection,
		domainTime().Add(2*time.Minute),
	)
	if err != nil {
		t.Fatalf("update repository binding: %v", err)
	}
	second, err := ActivatePipeline(
		first.Pipeline,
		first.Pipeline.Metadata.ResourceVersion,
		actor,
		updatedBinding,
		domainTime().Add(3*time.Minute),
	)
	if err != nil {
		t.Fatalf("activate updated binding snapshot: %v", err)
	}
	if second.Revision.Revision != 2 ||
		first.Revision.Spec.RepositoryBindingDigest != binding.ContentDigest ||
		second.Revision.Spec.RepositoryBindingDigest != updatedBinding.ContentDigest ||
		first.Revision.Spec.RepositoryBindingDigest == second.Revision.Spec.RepositoryBindingDigest {
		t.Fatalf("repository snapshots first=%#v second=%#v", first.Revision, second.Revision)
	}
}

func TestPipelineMutationsFailClosedAtBoundaryValues(t *testing.T) {
	pipeline := mustNewPipeline(t)
	request := devopsv1.UpdatePipelineDraftRequest{Draft: pipeline.Draft.Spec}
	request.Draft.RepositoryBindingID = "repository-binding-next"
	if _, err := UpdatePipelineDraft(
		pipeline,
		pipeline.Metadata.ResourceVersion,
		request,
		mustRepositoryBinding(t, "repository-binding-next"),
		pipeline.Metadata.UpdatedAt,
	); !errors.Is(err, ErrInvalidTime) {
		t.Fatalf("non-monotonic time error = %v", err)
	}
	pipeline.Metadata.ResourceVersion = devopsv1.MaximumContractInteger
	if _, err := UpdatePipelineDraft(
		pipeline,
		devopsv1.MaximumContractInteger,
		request,
		mustRepositoryBinding(t, "repository-binding-next"),
		pipeline.Metadata.UpdatedAt.Add(time.Minute),
	); !errors.Is(err, ErrVersionExhausted) {
		t.Fatalf("version exhaustion error = %v", err)
	}
}

func validCreatePipelineRequest() devopsv1.CreatePipelineRequest {
	return devopsv1.CreatePipelineRequest{
		ID: "pipeline-verify-change", Name: "verify-change",
		ProjectID: "devops-project-platform",
		Draft: devopsv1.PipelineDraftSpec{
			RepositoryBindingID: "repository-binding-api",
			TriggerPolicy:       devopsv1.TriggerChange,
			VerificationProfile: devopsv1.VerificationGo126OfflineV1,
			DependencyEgress:    devopsv1.DependencyEgressNone,
			ReporterPolicy:      devopsv1.ReporterChangeCheckV1,
		},
	}
}

func mustNewPipeline(t *testing.T) devopsv1.Pipeline {
	t.Helper()
	project := mustDevOpsProject(t)
	binding := mustRepositoryBinding(t, "repository-binding-api")
	pipeline, err := NewPipeline(
		validCreatePipelineRequest(),
		project,
		binding,
		domainTime(),
	)
	if err != nil {
		t.Fatalf("create Pipeline: %v", err)
	}
	return pipeline
}

func mustDevOpsProject(t *testing.T) devopsv1.DevOpsProject {
	t.Helper()
	project, err := NewDevOpsProject(
		devopsv1.CreateDevOpsProjectRequest{ID: "devops-project-platform", Name: "platform"},
		devopsv1.ResourceScope{TenantID: "organization-acme"},
		domainTime(),
	)
	if err != nil {
		t.Fatalf("create DevOps project: %v", err)
	}
	return project
}

func mustSourceConnection(t *testing.T) devopsv1.SourceConnection {
	t.Helper()
	connection, err := NewSourceConnection(
		validCreateSourceConnectionRequest(),
		devopsv1.ResourceScope{TenantID: "organization-acme"},
		domainTime(),
	)
	if err != nil {
		t.Fatalf("create source connection: %v", err)
	}
	return connection
}

func mustRepositoryBinding(t *testing.T, id devopsv1.ResourceID) devopsv1.RepositoryBinding {
	t.Helper()
	request := validCreateRepositoryBindingRequest()
	request.ID = id
	request.Name = "api"
	binding, err := NewRepositoryBinding(
		request,
		mustDevOpsProject(t),
		mustSourceConnection(t),
		domainTime(),
	)
	if err != nil {
		t.Fatalf("create repository binding: %v", err)
	}
	return binding
}

func validCreateSourceConnectionRequest() devopsv1.CreateSourceConnectionRequest {
	return devopsv1.CreateSourceConnectionRequest{
		ID: "source-connection-primary", Name: "primary",
		Spec: devopsv1.SourceConnectionSpec{
			AdapterID:           "source-adapter-change-v1",
			EndpointOrigin:      "https://git.internal.example",
			WebhookSecretRef:    "secret-webhook-primary",
			FetchCredentialRef:  "credential-fetch-read",
			ReportCredentialRef: "credential-report-write",
		},
	}
}

func validCreateRepositoryBindingRequest() devopsv1.CreateRepositoryBindingRequest {
	return devopsv1.CreateRepositoryBindingRequest{
		ID: "repository-binding-api", Name: "api", ProjectID: "devops-project-platform",
		Spec: devopsv1.RepositoryBindingSpec{
			SourceConnectionID:   "source-connection-primary",
			ExternalRepositoryID: "42",
			RepositoryPath:       "platform/api",
			TrustedDefaultBranch: "main",
		},
	}
}

func domainTime() time.Time {
	return time.Date(2026, 9, 7, 4, 5, 6, 0, time.UTC)
}
