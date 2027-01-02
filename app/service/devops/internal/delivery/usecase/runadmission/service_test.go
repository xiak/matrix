package runadmission

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	auditv1 "github.com/xiak/matrix/api/audit/v1"
	devopsv1 "github.com/xiak/matrix/api/devops/v1"
	iam "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
)

type taskActorLookup func(iam.ResolveProjectActorsRequest) (iam.ProjectActors, error)

func (f taskActorLookup) ResolveProjectActors(ctx context.Context, credential string, q iam.ResolveProjectActorsRequest) (iam.ProjectActors, error) {
	deadline, ok := ctx.Deadline()
	if credential != "Bearer viewer" || !ok || time.Until(deadline) > 500*time.Millisecond {
		return iam.ProjectActors{}, errors.New("expected a time-bounded viewer query")
	}
	return f(q)
}

func TestTaskNamesFollowAuthorizedRowsCandidatesAndExactIAMDecisions(t *testing.T) {
	a := port.Authorization{TenantID: "tenant", Subject: devopsv1.SubjectRef{Kind: devopsv1.SubjectUser, ID: "viewer"},
		Action: iam.ActionDevOpsProjectRead, Resource: iam.ResourceReference{Kind: iam.ResourceDevOpsProject, ID: "shop"},
		DecisionID: "viewer-read", RequestID: "request", CorrelationID: "trace"}
	s := &Development{receipts: map[taskMember]string{
		{"outside", "shop", "worker"}: "foreign", {"tenant", "other", "worker"}: "other-project",
	}}
	for _, id := range []string{"worker", "viewer", "qa", "candidate", "previous", "outside-list", "unrelated"} {
		s.receipts[taskMember{"tenant", "shop", id}] = id + "-read"
	}
	row := DevelopmentView{DevelopmentTask: domain.DevelopmentTask{DevelopmentRoute: domain.DevelopmentRoute{Tenant: "tenant", Project: "shop", Owner: "worker"}, AssignedBy: "viewer"},
		TestReviewer: "qa", Tests: &domain.TaskVerification{Events: []domain.TaskTestEvent{{TaskTestCommand: domain.TaskTestCommand{Reviewer: "previous"}, Actor: "worker"}}}}
	page := DevelopmentPage{Scope: devopsv1.ResourceScope{TenantID: "tenant"}, Project: "shop", Owner: "viewer", CanDevelop: true, Assignees: []string{"viewer", "worker", "candidate", "missing"}, Items: []DevelopmentView{row}}
	var requests [][]string
	lookup := taskActorLookup(func(q iam.ResolveProjectActorsRequest) (iam.ProjectActors, error) {
		if iam.ValidateResolveProjectActorsRequest(q) != nil || q.ProjectID != "shop" || q.ViewerDecisionID != a.DecisionID {
			t.Fatalf("scope drift: %+v", q)
		}
		requests = append(requests, q.DecisionIDs)
		result := iam.ProjectActors{TenantID: "tenant", ProjectID: "shop", ViewerDecisionID: a.DecisionID, Actors: []iam.ProjectActor{}}
		for _, decision := range q.DecisionIDs {
			id := strings.TrimSuffix(decision, "-read")
			result.Actors = append(result.Actors, iam.ProjectActor{ID: id, Username: "name-" + id, DecisionID: decision})
		}
		slices.Reverse(result.Actors)
		return result, nil
	})
	read := func() []port.ProjectActor { return s.PageActors(t.Context(), lookup, "Bearer viewer", a, page) }
	actors := read()
	if len(requests) != 2 || len(actors) != 5 || !slices.Equal(requests[0], []string{"worker-read", "viewer-read", "qa-read", "previous-read"}) || !slices.Equal(requests[1], []string{"candidate-read"}) ||
		actors[0] != (port.ProjectActor{ID: "worker", Username: "name-worker"}) {
		t.Fatal(requests, actors)
	}
	page.Actors = actors
	raw, _ := json.Marshal(page)
	if strings.Contains(string(raw), "-read") || strings.Contains(string(raw), "Bearer viewer") {
		t.Fatal("private receipt escaped")
	}
	requests = nil
	work := TaskOverview{Scope: page.Scope, Owner: page.Owner, Project: page.Project, Work: summarizeWork(page)}
	if got := s.WorkActors(t.Context(), lookup, "Bearer viewer", a, work); len(got) != 1 || got[0] != actors[0] || len(requests) != 1 || !slices.Equal(requests[0], []string{"worker-read"}) {
		t.Fatal(requests, got)
	}
	page.CanDevelop = false
	if len(read()) != 4 {
		t.Fatal("unused picker leaked after revocation")
	}
	page.Items = nil
	page.Reviewers = []string{"qa", "candidate"}
	if len(read()) != 0 {
		t.Fatal("reviewer picker leaked without permission to request a test")
	}
	page.CanRequestTest = true
	if got := read(); len(got) != 2 || got[0].ID != "qa" {
		t.Fatal(got)
	}
	requests = nil
	page.Reviewers = nil
	if len(read()) != 0 {
		t.Fatal("empty view")
	}
	page.CanDevelop = true
	page.Owner = "other"
	if len(read()) != 0 {
		t.Fatal("wrong viewer")
	}
	page.Owner = "viewer"
	page.Project = "other"
	if len(read()) != 0 {
		t.Fatal("wrong project")
	}
	page.Project = "shop"
	page.Scope.TenantID = "outside"
	if len(read()) != 0 || len(requests) != 0 {
		t.Fatal(requests)
	}
	page.Scope.TenantID = "tenant"
	page.Assignees = []string{"worker"}
	for _, kind := range []string{"substitution", "drift", "late", "no-login", "duplicate", "renamed"} {
		lookup = func(q iam.ResolveProjectActorsRequest) (iam.ProjectActors, error) {
			result := iam.ProjectActors{TenantID: "tenant", ProjectID: "shop", ViewerDecisionID: a.DecisionID, Actors: []iam.ProjectActor{{ID: "worker", Username: "renamed", DecisionID: "worker-read"}}}
			switch kind {
			case "substitution":
				result.Actors[0].ID = "viewer"
			case "drift":
				result.ProjectID = "another"
			case "late":
				return result, context.DeadlineExceeded
			case "no-login":
				result.Actors[0].Username = ""
			case "duplicate":
				result.Actors = append(result.Actors, result.Actors[0])
			}
			return result, nil
		}
		got := read()
		if kind == "renamed" {
			if len(got) != 1 || got[0].Username != "renamed" {
				t.Fatal(got)
			}
		} else if len(got) != 0 {
			t.Fatal(kind, got)
		}
	}
}

func TestProjectOverviewCountsAllVisibleWorkButBoundsTheOpenPreview(t *testing.T) {
	page := DevelopmentPage{CanPlan: true}
	add := func(id string, state string, merged bool, test string) {
		row := DevelopmentView{DevelopmentTask: domain.DevelopmentTask{ID: id, State: state}, TestStatus: test}
		if merged {
			row.Merge = &domain.TaskMerge{MR: 23}
		}
		page.Items = append(page.Items, row)
	}
	add("newer-merge", domain.TaskInReview, true, "PENDING")
	add("starting", domain.TaskBranchPending, false, "")
	add("waiting", domain.TaskTodo, false, "")
	for i := 1; i <= 12; i++ {
		add(strings.Repeat("a", i), domain.TaskInReview, false, "")
	}
	add("submitted", domain.TaskMRPending, false, "")
	add("work", domain.TaskDeveloping, false, "")
	add("tested", domain.TaskInReview, true, "PASSED")
	add("old", domain.TaskInReview, true, "STALE")
	work := summarizeWork(page)
	if !work.CanPlan || work.Todo != 1 || work.Developing != 3 || work.InReview != 12 || work.Merged != 3 || work.Passed != 1 {
		t.Fatal("incorrect delivery totals", work)
	}
	if len(work.Items) != 10 || work.Items[0].ID != "starting" || work.Items[1].ID != "waiting" || work.Items[9].ID != strings.Repeat("a", 8) {
		t.Fatal("unexpected preview order or cap", work.Items)
	}
}

func TestAuthenticatedSourceAdmissionCreatesAtomicOrderedRunsAndAuditFacts(t *testing.T) {
	repository := readyAdmissionRepository(t, 2)
	// The use case, not an adapter's incidental query order, owns fan-out order.
	repository.activations[0], repository.activations[1] = repository.activations[1], repository.activations[0]
	usecase := mustAdmissionUsecase(t, repository, 3)
	result, err := usecase.Admit(context.Background(), admissionCommand())
	if err != nil {
		t.Fatalf("admit source event: %v", err)
	}
	if result.Replayed || len(result.Admission.Runs) != 2 || repository.successfulCommits != 1 {
		t.Fatalf("admission result=%#v commits=%d", result, repository.successfulCommits)
	}
	if result.Admission.Runs[0].PipelineID != "pipeline-a" ||
		result.Admission.Runs[1].PipelineID != "pipeline-b" {
		t.Fatalf("PipelineRun order=%q,%q", result.Admission.Runs[0].PipelineID, result.Admission.Runs[1].PipelineID)
	}
	if err := ValidateSubmission(repository.submission); err != nil {
		t.Fatalf("validate persisted admission: %v", err)
	}
	if len(repository.submission.AuditEvents) != 3 ||
		repository.submission.AuditEvents[0].Action != auditv1.ActionDevOpsSourceEventAdmitted ||
		repository.submission.AuditEvents[1].Action != auditv1.ActionDevOpsPipelineRunCreated {
		t.Fatalf("admission Audit facts=%#v", repository.submission.AuditEvents)
	}
	for _, event := range repository.submission.AuditEvents {
		if event.Actor.Type != auditv1.ActorSystem || event.Actor.ID != sourceIngressActorID ||
			event.IAMDecisionID != "" {
			t.Fatalf("admission invented user authority: %#v", event)
		}
	}
}

func TestEqualReplayReturnsOriginalAdmissionBeforeMutableConfigurationLookup(t *testing.T) {
	repository := readyAdmissionRepository(t, 2)
	usecase := mustAdmissionUsecase(t, repository, 3)
	first, err := usecase.Admit(context.Background(), admissionCommand())
	if err != nil {
		t.Fatal(err)
	}
	repository.connection = devopsv1.SourceConnection{}
	repository.binding = devopsv1.RepositoryBinding{}
	repository.activations = nil
	repository.queued = MaximumQueuedRuns
	second, err := usecase.Admit(context.Background(), admissionCommand())
	if err != nil || !second.Replayed {
		t.Fatalf("equal replay=%#v err=%v", second, err)
	}
	if second.Admission.Event != first.Admission.Event ||
		len(second.Admission.Runs) != len(first.Admission.Runs) ||
		repository.successfulCommits != 1 || repository.configurationLoads != 2 {
		t.Fatalf("replay consulted mutable state or rewrote admission: %#v", repository)
	}
}

func TestChangedReplayAndQueueOverflowFailWithoutPartialAdmission(t *testing.T) {
	repository := readyAdmissionRepository(t, 2)
	usecase := mustAdmissionUsecase(t, repository, 3)
	if _, err := usecase.Admit(context.Background(), admissionCommand()); err != nil {
		t.Fatal(err)
	}
	changed := admissionCommand()
	changed.Change.CanonicalPayloadDigest = "sha256:" + strings.Repeat("b", 64)
	if _, err := usecase.Admit(context.Background(), changed); !errors.Is(err, ErrReplayConflict) {
		t.Fatalf("changed replay error=%v", err)
	}
	if repository.successfulCommits != 1 {
		t.Fatalf("changed replay persisted partial state: %d", repository.successfulCommits)
	}

	full := readyAdmissionRepository(t, 2)
	full.queued = MaximumQueuedRuns - 1
	if _, err := mustAdmissionUsecase(t, full, 3).Admit(
		context.Background(), admissionCommand(),
	); !errors.Is(err, ErrQueueCapacityExceeded) {
		t.Fatalf("queue overflow error=%v", err)
	}
	if full.successfulCommits != 0 || full.admission != nil {
		t.Fatal("queue overflow committed a partial admission")
	}
}

func TestAdmissionRetriesOnlyRetryableTransactions(t *testing.T) {
	repository := readyAdmissionRepository(t, 1)
	repository.failedCommits = 1
	result, err := mustAdmissionUsecase(t, repository, 2).Admit(
		context.Background(), admissionCommand(),
	)
	if err != nil || result.Replayed || repository.transactions != 2 || repository.successfulCommits != 1 {
		t.Fatalf("retried admission=%#v repository=%#v err=%v", result, repository, err)
	}

	exhausted := readyAdmissionRepository(t, 1)
	exhausted.failedCommits = 2
	if _, err := mustAdmissionUsecase(t, exhausted, 2).Admit(
		context.Background(), admissionCommand(),
	); !errors.Is(err, ErrRetryableTransaction) {
		t.Fatalf("exhausted transaction error=%v", err)
	}
	if exhausted.successfulCommits != 0 || exhausted.admission != nil {
		t.Fatal("exhausted transaction committed admission state")
	}
}

func TestAdmissionRejectsUntrustedContextAndAuditDrift(t *testing.T) {
	repository := readyAdmissionRepository(t, 1)
	command := admissionCommand()
	command.TraceParent = "00-00000000000000000000000000000000-0000000000000000-01"
	if _, err := mustAdmissionUsecase(t, repository, 1).Admit(context.Background(), command); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("invalid trace context error=%v", err)
	}

	valid, err := mustAdmissionUsecase(t, repository, 1).Admit(context.Background(), admissionCommand())
	if err != nil {
		t.Fatal(err)
	}
	submission := repository.submission
	submission.AuditEvents = append([]auditv1.Event(nil), submission.AuditEvents...)
	submission.AuditEvents[0].IAMDecisionID = "decision-forged"
	if err := ValidateSubmission(submission); err == nil {
		t.Fatal("admission accepted a forged IAM decision")
	}
	if err := ValidateAdmission(valid.Admission); err != nil {
		t.Fatal(err)
	}
	invalid := valid.Admission
	invalid.Runs = append([]devopsv1.PipelineRun(nil), invalid.Runs...)
	invalid.Runs[0].Input.SourceEventDigest = "sha256:" + strings.Repeat("f", 64)
	if err := ValidateAdmission(invalid); err == nil {
		t.Fatal("admission accepted a run detached from its event")
	}
	descendant := valid.Admission
	descendant.Runs = append([]devopsv1.PipelineRun(nil), descendant.Runs...)
	sourceRunID := descendant.Runs[0].ID
	commandID := devopsv1.ResourceID("operation-" + strings.Repeat("8", 64))
	descendant.Runs[0].Replay = &devopsv1.PipelineRunReplay{
		SourceRunID: sourceRunID, CommandID: commandID,
		RequestedBy: devopsv1.SubjectRef{Kind: devopsv1.SubjectUser, ID: "user-replay"},
	}
	descendant.Runs[0].ID, err = devopsv1.ReplayedPipelineRunID(
		descendant.Runs[0].Scope, sourceRunID, commandID,
		descendant.Runs[0].InputDigest,
	)
	if err != nil || devopsv1.ValidatePipelineRun(descendant.Runs[0]) != nil {
		t.Fatalf("construct replay descendant: %v", err)
	}
	if err := ValidateAdmission(descendant); err == nil {
		t.Fatal("provider admission accepted a manual replay descendant")
	}
}

type fakeAdmissionRepository struct {
	now                time.Time
	connection         devopsv1.SourceConnection
	binding            devopsv1.RepositoryBinding
	activations        []devopsv1.PipelineActivation
	queued             uint64
	admission          *Admission
	submission         Submission
	failedCommits      int
	transactions       int
	successfulCommits  int
	configurationLoads int
}

func (repository *fakeAdmissionRepository) WithinAdmissionTransaction(
	ctx context.Context,
	tenantID devopsv1.TenantID,
	callback func(context.Context, Transaction) error,
) error {
	repository.transactions++
	if tenantID != "organization-acme" {
		return errors.New("unexpected tenant")
	}
	tx := &fakeAdmissionTransaction{repository: repository}
	if err := callback(ctx, tx); err != nil {
		return err
	}
	if tx.pending != nil {
		admission := tx.pending.Admission
		repository.admission = &admission
		repository.submission = *tx.pending
		repository.successfulCommits++
	}
	return nil
}

type fakeAdmissionTransaction struct {
	repository *fakeAdmissionRepository
	pending    *Submission
}

func (transaction *fakeAdmissionTransaction) TransactionTime(context.Context) (time.Time, error) {
	return transaction.repository.now, nil
}

func (transaction *fakeAdmissionTransaction) LoadAdmission(
	_ context.Context,
	id devopsv1.ResourceID,
) (Admission, bool, error) {
	if transaction.repository.admission == nil || transaction.repository.admission.Event.ID != id {
		return Admission{}, false, nil
	}
	return *transaction.repository.admission, true, nil
}

func (transaction *fakeAdmissionTransaction) LoadSourceConnection(
	_ context.Context,
	id devopsv1.ResourceID,
) (devopsv1.SourceConnection, bool, error) {
	transaction.repository.configurationLoads++
	value := transaction.repository.connection
	return value, value.Metadata.ID == id, nil
}

func (transaction *fakeAdmissionTransaction) LoadRepositoryBindingForSource(
	_ context.Context,
	connectionID devopsv1.ResourceID,
	externalRepositoryID devopsv1.ResourceID,
) (devopsv1.RepositoryBinding, bool, error) {
	transaction.repository.configurationLoads++
	value := transaction.repository.binding
	found := value.Spec.SourceConnectionID == connectionID &&
		value.Spec.ExternalRepositoryID == externalRepositoryID
	return value, found, nil
}

func (transaction *fakeAdmissionTransaction) LoadMatchingActiveRevisions(
	_ context.Context,
	bindingID devopsv1.ResourceID,
	bindingDigest string,
) ([]devopsv1.PipelineActivation, error) {
	values := append([]devopsv1.PipelineActivation(nil), transaction.repository.activations...)
	for _, value := range values {
		if value.Revision.Spec.RepositoryBindingID != bindingID ||
			value.Revision.Spec.RepositoryBindingDigest != bindingDigest {
			return nil, errors.New("unexpected active revision query")
		}
	}
	return values, nil
}

func (transaction *fakeAdmissionTransaction) QueuedRunCount(context.Context) (uint64, error) {
	return transaction.repository.queued, nil
}

func (transaction *fakeAdmissionTransaction) CommitAdmission(_ context.Context, value Submission) error {
	if transaction.repository.failedCommits > 0 {
		transaction.repository.failedCommits--
		return ErrRetryableTransaction
	}
	transaction.pending = &value
	return nil
}

func readyAdmissionRepository(t *testing.T, pipelineCount int) *fakeAdmissionRepository {
	t.Helper()
	base := time.Date(2026, 9, 7, 4, 5, 6, 0, time.UTC)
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
			AdapterID: "source-adapter-one", EndpointOrigin: "https://git.example.com",
			WebhookSecretRef: "webhook-secret", FetchCredentialRef: "fetch-secret", ReportCredentialRef: "report-secret",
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
			RepositoryPath: "platform/api", TrustedDefaultBranch: "main",
		},
	}, project, connection, base)
	if err != nil {
		t.Fatal(err)
	}
	binding.Status.Health = devopsv1.RepositoryBindingReady
	binding.Status.Reason = devopsv1.RepositoryBindingReasonObserved
	activations := make([]devopsv1.PipelineActivation, pipelineCount)
	for index := 0; index < pipelineCount; index++ {
		letter := string(rune('a' + index))
		pipeline, err := domain.NewPipeline(devopsv1.CreatePipelineRequest{
			ID: devopsv1.ResourceID("pipeline-" + letter), Name: "pipeline-" + letter,
			ProjectID: project.Metadata.ID,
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
		activations[index], err = domain.ActivatePipeline(
			pipeline, pipeline.Metadata.ResourceVersion,
			devopsv1.SubjectRef{Kind: devopsv1.SubjectUser, ID: "user-alice"},
			binding, base.Add(time.Minute),
		)
		if err != nil {
			t.Fatal(err)
		}
	}
	return &fakeAdmissionRepository{
		now: base.Add(2 * time.Minute), connection: connection,
		binding: binding, activations: activations,
	}
}

func admissionCommand() Command {
	return Command{
		Change: domain.NormalizedChange{
			Scope:              devopsv1.ResourceScope{TenantID: "organization-acme"},
			SourceConnectionID: "source-connection-primary", VerifiedSourceConnectionVersion: 1,
			ExternalRepositoryID: "42", TrustedBaseBranch: "main",
			DeliveryID:             "123e4567-e89b-42d3-a456-426614174000",
			CanonicalPayloadDigest: "sha256:" + strings.Repeat("a", 64),
			Change: devopsv1.ChangeIdentity{
				Number: 42, Action: devopsv1.ChangeOpened,
				HeadCommit: strings.Repeat("1", 40), TrustedBaseCommit: strings.Repeat("2", 40),
			},
		},
		RequestID: "request-source-event", CorrelationID: "correlation-source-event",
		TraceParent: "00-5bf92f3577b34da6a3ce929d0e0e4736-10f067aa0ba902b7-01",
	}
}

func mustAdmissionUsecase(t *testing.T, repository Repository, attempts int) *Usecase {
	t.Helper()
	usecase, err := NewUsecase(repository, Config{MaxTransactionAttempts: attempts})
	if err != nil {
		t.Fatal(err)
	}
	return usecase
}

type mrReader func(devopsv1.SourceConnection, domain.RepositoryLookup) domain.RepositoryObservation

func (read mrReader) LookupRepositories(_ context.Context, c devopsv1.SourceConnection, q domain.RepositoryLookup) (domain.RepositoryObservation, time.Time, error) {
	return read(c, q), time.Time{}, nil
}

func TestGitLabSyncPinsBindingAndBothTipsAcrossTheObserverBoundary(t *testing.T) {
	repo := readyAdmissionRepository(t, 2)
	u := mustAdmissionUsecase(t, repo, 2)
	spec := repo.connection.Spec
	spec.AdapterID = devopsv1.GitLabAdapterID
	spec.WebhookSecretRef, spec.ReportCredentialRef = "", ""
	repo.connection.Spec = spec
	binding := repo.binding
	live := admissionCommand().Change.Change
	live.Action = devopsv1.ChangeUpdated
	calls := 0
	var duringLookup func()
	read := mrReader(func(c devopsv1.SourceConnection, q domain.RepositoryLookup) domain.RepositoryObservation {
		calls++
		if c.Metadata.ID != binding.Spec.SourceConnectionID || q.Confirm == nil || *q.Confirm != binding.Spec || q.Account != nil || q.Actor != "" || q.MergeRequest != 42 {
			t.Fatal("unbound lookup")
		}
		if duringLookup != nil {
			duringLookup()
		}
		return domain.RepositoryObservation{Status: domain.SourceReadable, Items: []devopsv1.RepositoryBindingSpec{binding.Spec}, Change: &live}
	})
	sync := func(project devopsv1.ResourceID) (Result, error) {
		return u.SyncGitLabMR(t.Context(), read, binding.Metadata.Scope.TenantID, project, binding.Spec.SourceConnectionID, binding.Spec.ExternalRepositoryID, 42)
	}
	if _, err := sync("another-project"); err == nil || calls != 0 {
		t.Fatal("cross-project lookup")
	}
	repo.connection.Spec.GitLabAccess = devopsv1.GitLabPaused
	if _, err := sync(binding.ProjectID); err == nil || calls != 0 {
		t.Fatal("paused connection reached GitLab")
	}
	repo.connection.Spec = spec
	live.Number++
	if _, err := sync(binding.ProjectID); err == nil {
		t.Fatal("different MR accepted")
	}
	live.Number--
	duringLookup = func() { repo.binding.Metadata.ID = "different-binding" }
	if _, err := sync(binding.ProjectID); err == nil || repo.successfulCommits != 0 {
		t.Fatal("binding changed during observation")
	}
	repo.binding = binding
	duringLookup = func() { repo.connection.Metadata.ResourceVersion++ }
	if _, err := sync(binding.ProjectID); err == nil || repo.successfulCommits != 0 {
		t.Fatal("connection changed during observation")
	}
	duringLookup = nil
	first, err := sync(binding.ProjectID)
	if err != nil || first.Replayed || len(first.Admission.Runs) != 2 {
		t.Fatal("initial admission", err)
	}
	replay, err := sync(binding.ProjectID)
	if err != nil || !replay.Replayed || replay.Admission.Event.ID != first.Admission.Event.ID || repo.successfulCommits != 1 {
		t.Fatal("duplicate admission", err)
	}
	live.HeadCommit = strings.Repeat("6", 40)
	second, err := sync(binding.ProjectID)
	if err != nil || second.Replayed || second.Admission.Event.ID == first.Admission.Event.ID {
		t.Fatal("new head lost", err)
	}
	live.TrustedBaseCommit = strings.Repeat("7", 40)
	third, err := sync(binding.ProjectID)
	if err != nil || third.Replayed || third.Admission.Event.ID == second.Admission.Event.ID {
		t.Fatal("new target lost", err)
	}
	repo.activations = nil
	live.TrustedBaseCommit = strings.Repeat("8", 40)
	if _, err := sync(binding.ProjectID); err == nil || repo.successfulCommits != 3 {
		t.Fatal("consumed a delivery without a matching pipeline")
	}
}
