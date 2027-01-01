package applicationlifecycle

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	iamv1 "github.com/xiak/matrix/api/iam/v1"
	paasv1 "github.com/xiak/matrix/api/paas/v1"
	"github.com/xiak/matrix/app/service/paas/internal/apphosting/domain"
	"github.com/xiak/matrix/app/service/paas/internal/apphosting/port"
)

var lifecycleTime = time.Date(2026, 8, 25, 16, 0, 0, 123_000, time.UTC)

func TestRoleSessionSeparatesBothBusinessIdempotencySpaces(t *testing.T) {
	for _, fingerprint := range []struct {
		name  string
		value func(port.Authorization) (string, error)
	}{
		{"deployment", func(authorization port.Authorization) (string, error) {
			return idempotencyFingerprint(mutation{authorization: authorization, deploymentID: "same-resource", kind: "SUBMIT_DEPLOYMENT", idempotencyKey: "same-key"})
		}},
		{"resource", func(authorization port.Authorization) (string, error) {
			return resourceCreationFingerprint(resourceCreation[paasv1.Application]{authorization: authorization, id: "same-resource", action: paasv1.OperationCreateApplication, idempotencyKey: "same-key"})
		}},
	} {
		t.Run(fingerprint.name, func(t *testing.T) {
			original := lifecycleAuthorization()
			original.Subject = paasv1.SubjectRef{Type: paasv1.SubjectRole, ID: "role-a", RoleSession: &paasv1.RoleSessionReference{SessionID: "session-a", SourceUserID: "user-a"}}
			want, err := fingerprint.value(original)
			if err != nil {
				t.Fatal(err)
			}
			for _, subject := range []paasv1.SubjectRef{
				{Type: paasv1.SubjectRole, ID: "role-a", RoleSession: &paasv1.RoleSessionReference{SessionID: "session-b", SourceUserID: "user-a"}},
				{Type: paasv1.SubjectRole, ID: "role-a", RoleSession: &paasv1.RoleSessionReference{SessionID: "session-a", SourceUserID: "user-b"}},
				{Type: paasv1.SubjectRole, ID: "role-b", RoleSession: &paasv1.RoleSessionReference{SessionID: "session-a", SourceUserID: "user-a"}},
				{Type: paasv1.SubjectUser, ID: "user-a"},
			} {
				changed := original
				changed.Subject = subject
				got, err := fingerprint.value(changed)
				if err != nil || got == want {
					t.Fatal("different subject could replay the accepted command", err)
				}
			}
			same := original
			same.Subject.RoleSession = &paasv1.RoleSessionReference{SessionID: "session-a", SourceUserID: "user-a"}
			got, err := fingerprint.value(same)
			if err != nil || got != want {
				t.Fatal("same role session lost exact replay", err)
			}
		})
	}
}

func TestAccessKeySeparatesBusinessIdempotencySpace(t *testing.T) {
	original := lifecycleAuthorization()
	original.Subject = paasv1.SubjectRef{Type: paasv1.SubjectUser, ID: "user-a", AccessKeyID: "key-a"}
	fingerprint := func(authorization port.Authorization) (string, error) {
		return resourceCreationFingerprint(resourceCreation[paasv1.Application]{
			authorization: authorization, id: "same-resource",
			action: paasv1.OperationCreateApplication, idempotencyKey: "same-key",
		})
	}
	want, err := fingerprint(original)
	if err != nil {
		t.Fatal(err)
	}
	for _, subject := range []paasv1.SubjectRef{
		{Type: paasv1.SubjectUser, ID: "user-a", AccessKeyID: "key-b"},
		{Type: paasv1.SubjectUser, ID: "user-a"},
		{Type: paasv1.SubjectUser, ID: "user-b", AccessKeyID: "key-a"},
	} {
		changed := original
		changed.Subject = subject
		got, err := fingerprint(changed)
		if err != nil || got == want {
			t.Fatal("different AccessKey subject could replay the accepted command", err)
		}
	}
	same := original
	got, err := fingerprint(same)
	if err != nil || got != want {
		t.Fatal("same AccessKey subject lost exact replay", err)
	}
}

func TestSubmitCreatesDeploymentGenerationAndOperationAtomically(t *testing.T) {
	transaction := lifecycleTransaction()
	repository := &fakeLifecycleRepository{transaction: transaction}
	result, err := mustLifecycleUsecase(t, repository).Submit(
		context.Background(),
		lifecycleCreateCommand(),
	)
	if err != nil {
		t.Fatalf("submit Deployment: %v", err)
	}
	if result.Replayed || result.Deployment.Generation != 1 ||
		result.Deployment.Metadata.ResourceVersion != 1 ||
		result.Deployment.Status.Phase != paasv1.DeploymentPending ||
		result.Operation.Action != paasv1.OperationDeploy ||
		result.Operation.State != paasv1.OperationAccepted {
		t.Fatalf("submission result = %#v", result)
	}
	if result.Generation.CreatedByOperationID != result.Operation.ID ||
		result.Generation.ContentDigest != paasv1.DeploymentSpecContentDigest(result.Deployment.Spec) {
		t.Fatalf("generation identity = %#v", result.Generation)
	}
	if !result.Operation.CreatedAt.Equal(lifecycleTime) ||
		!result.Deployment.Metadata.CreatedAt.Equal(lifecycleTime) {
		t.Fatalf("submission did not use database transaction time: %#v", result)
	}
	if err := paasv1.ValidateDeploymentAgainstRevision(result.Deployment, transaction.revision); err != nil {
		t.Fatalf("created Deployment is invalid: %v", err)
	}
	if err := paasv1.ValidateDeploymentGenerationAgainstRevision(result.Generation, transaction.revision); err != nil {
		t.Fatalf("created DeploymentGeneration is invalid: %v", err)
	}
	if err := paasv1.ValidateOperation(result.Operation); err != nil {
		t.Fatalf("created Operation is invalid: %v", err)
	}
	if transaction.submission == nil ||
		transaction.submission.ExpectedResourceVersion != 0 ||
		transaction.submission.Operation.ID != result.Operation.ID ||
		transaction.submission.AuditEvent.OperationID != result.Operation.ID {
		t.Fatalf("atomic submission = %#v", transaction.submission)
	}
}

func TestSubmitReplaysBeforeCurrentStateChecksAndRejectsChangedPayload(t *testing.T) {
	command := lifecycleCreateCommand()
	initialTransaction := lifecycleTransaction()
	initial, err := mustLifecycleUsecase(
		t,
		&fakeLifecycleRepository{transaction: initialTransaction},
	).Submit(context.Background(), command)
	if err != nil {
		t.Fatalf("initial submit: %v", err)
	}

	replayTransaction := lifecycleTransaction()
	replayTransaction.deployment = initial.Deployment
	replayTransaction.deploymentFound = true
	replayTransaction.storedOperation = initial.Operation
	replayTransaction.operationFound = true
	replayTransaction.generationByOperation = initial.Generation
	closed := mustLifecycleUsecase(t, &fakeLifecycleRepository{transaction: lifecycleTransaction()})
	closed.config.SalesClosed = true
	if _, err := closed.Submit(context.Background(), command); !errors.Is(err, ErrSalesClosed) {
		t.Fatalf("new deployment during closure: %v", err)
	}
	closed = mustLifecycleUsecase(t, &fakeLifecycleRepository{transaction: replayTransaction})
	closed.config.SalesClosed = true
	replayed, err := closed.Submit(context.Background(), command)
	if err != nil {
		t.Fatalf("replay pending Deployment create: %v", err)
	}
	if !replayed.Replayed || replayed.Operation.ID != initial.Operation.ID ||
		replayed.Generation.Generation != initial.Generation.Generation {
		t.Fatalf("replayed result = %#v", replayed)
	}
	if replayTransaction.submission != nil {
		t.Fatalf("exact replay created another submission: %#v", replayTransaction.submission)
	}

	changed := command
	changed.Spec.Components[0].Replicas++
	_, err = mustLifecycleUsecase(
		t,
		&fakeLifecycleRepository{transaction: replayTransaction},
	).Submit(context.Background(), changed)
	if !errors.Is(err, ErrIdempotencyConflict) {
		t.Fatalf("changed replay error = %v, want idempotency conflict", err)
	}
}

func TestSubmitEnforcesIfMatchDesiredChangeAndActiveOperation(t *testing.T) {
	current := lifecycleReadyDeployment()
	tests := []struct {
		name    string
		command SubmitCommand
		mutate  func(*paasv1.Deployment)
		want    error
	}{
		{
			name:    "stale If-Match",
			command: lifecycleUpdateCommand(current, "config-revision-b"),
			want:    ErrResourceVersionConflict,
		},
		{
			name:    "unchanged desired content",
			command: lifecycleUpdateCommand(current, "config-revision-a"),
			want:    ErrNoDesiredChange,
		},
		{
			name:    "active operation",
			command: lifecycleUpdateCommand(current, "config-revision-b"),
			mutate: func(value *paasv1.Deployment) {
				value.Status.Phase = paasv1.DeploymentApplying
			},
			want: ErrOperationInProgress,
		},
	}
	tests[0].command.ExpectedResourceVersion--
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			deployment := current
			if test.mutate != nil {
				test.mutate(&deployment)
			}
			transaction := lifecycleTransaction()
			transaction.deployment = deployment
			transaction.deploymentFound = true
			_, err := mustLifecycleUsecase(
				t,
				&fakeLifecycleRepository{transaction: transaction},
			).Submit(context.Background(), test.command)
			if !errors.Is(err, test.want) {
				t.Fatalf("error = %v, want %v", err, test.want)
			}
			if transaction.submission != nil {
				t.Fatalf("rejected mutation was submitted: %#v", transaction.submission)
			}
		})
	}
}

func TestSubmitUpdateAdvancesDesiredIdentityAndPreservesObservation(t *testing.T) {
	current := lifecycleReadyDeployment()
	transaction := lifecycleTransaction()
	transaction.deployment = current
	transaction.deploymentFound = true
	result, err := mustLifecycleUsecase(
		t,
		&fakeLifecycleRepository{transaction: transaction},
	).Submit(
		context.Background(),
		lifecycleUpdateCommand(current, "config-revision-b"),
	)
	if err != nil {
		t.Fatalf("update Deployment: %v", err)
	}
	if result.Deployment.Generation != current.Generation+1 ||
		result.Deployment.Metadata.ResourceVersion != current.Metadata.ResourceVersion+1 ||
		result.Operation.Action != paasv1.OperationUpdate ||
		result.Deployment.Status.Phase != paasv1.DeploymentPending ||
		result.Deployment.Status.PlacementDecisionID != current.Status.PlacementDecisionID {
		t.Fatalf("updated desired identity = %#v", result)
	}
	if result.Deployment.Status.ObservedGeneration != current.Status.ObservedGeneration ||
		result.Deployment.Status.ObservedApplicationRevisionID !=
			current.Status.ObservedApplicationRevisionID ||
		!result.Deployment.Status.ObservedAt.Equal(current.Status.ObservedAt) {
		t.Fatalf("update rewrote observed state: %#v", result.Deployment.Status)
	}
}

func TestSubmitStopChangesOnlyDesiredStateAndKeepsObservedPlacement(t *testing.T) {
	current := lifecycleReadyDeployment()
	command := lifecycleUpdateCommand(current, "config-revision-a")
	command.IdempotencyKey = "stop-deployment-a"
	command.Spec.DesiredState = paasv1.DeploymentDesiredStopped
	transaction := lifecycleTransaction()
	transaction.deployment = current
	transaction.deploymentFound = true
	result, err := mustLifecycleUsecase(
		t,
		&fakeLifecycleRepository{transaction: transaction},
	).Submit(context.Background(), command)
	if err != nil {
		t.Fatalf("stop Deployment: %v", err)
	}
	if result.Operation.Action != paasv1.OperationStop ||
		result.Deployment.Status.PlacementDecisionID != current.Status.PlacementDecisionID ||
		result.Deployment.Spec.DesiredState != paasv1.DeploymentDesiredStopped {
		t.Fatalf("stop desired mutation = %#v", result)
	}

	changed := command
	changed.IdempotencyKey = "stop-and-change-configuration"
	changed.Spec = lifecycleSpec("config-revision-b")
	changed.Spec.DesiredState = paasv1.DeploymentDesiredStopped
	transaction.submission = nil
	if _, err := mustLifecycleUsecase(
		t,
		&fakeLifecycleRepository{transaction: transaction},
	).Submit(context.Background(), changed); err == nil {
		t.Fatal("stop unexpectedly accepted another desired-state change")
	}
	if transaction.submission != nil {
		t.Fatalf("invalid stop was persisted: %#v", transaction.submission)
	}

	createStopped := lifecycleCreateCommand()
	createStopped.Spec.DesiredState = paasv1.DeploymentDesiredStopped
	if _, err := mustLifecycleUsecase(
		t,
		&fakeLifecycleRepository{transaction: lifecycleTransaction()},
	).Submit(context.Background(), createStopped); err == nil {
		t.Fatal("new stopped Deployment unexpectedly succeeded")
	}
}

func TestReleaseArtifactDerivesOneComponentAndReplaysOriginalOperation(t *testing.T) {
	current := lifecycleReadyDeployment()
	transaction := lifecycleTransaction()
	transaction.deployment = current
	transaction.deploymentFound = true
	usecase := mustLifecycleUsecase(t, &fakeLifecycleRepository{transaction: transaction})
	a := lifecycleAuthorization()
	b := a
	b.DecisionID = "decision-b"
	b.AuditID = "audit-flow-b"
	b.RequestID = "request-b"
	release := ReleaseArtifactCommand{Authorization: a, RevisionAuthorization: b, DeploymentID: current.Metadata.ID, ExpectedResourceVersion: current.Metadata.ResourceVersion, IdempotencyKey: "release-orders",
		Request: paasv1.ReleaseArtifactRequest{ApplicationID: "application-a", Component: "api", ExpectedGeneration: current.Generation, ArtifactID: paasv1.ResourceID("artifact-" + strings.Repeat("1", 64)), Repository: "team/orders", ManifestDigest: lifecycleDigest('d'), RegistryPin: lifecycleDigest('f'), MergeCommit: strings.Repeat("3", 40)}}
	for _, mutate := range []func(*ReleaseArtifactCommand){
		func(c *ReleaseArtifactCommand) { c.Request.ApplicationID = "other" },
		func(c *ReleaseArtifactCommand) { c.Request.Component = "wrong" },
		func(c *ReleaseArtifactCommand) { c.RevisionAuthorization.TenantID = "tenant-other" },
		func(c *ReleaseArtifactCommand) { c.Request.ExpectedGeneration++ },
		func(c *ReleaseArtifactCommand) { c.Request.Repository = "team/../../other" },
		func(c *ReleaseArtifactCommand) { c.Request.ManifestDigest = "latest" },
		func(c *ReleaseArtifactCommand) { c.ExpectedResourceVersion++ },
	} {
		bad := release
		mutate(&bad)
		if _, err := usecase.ReleaseArtifact(context.Background(), bad); err == nil || transaction.resourceSubmission != nil || transaction.submission != nil {
			t.Fatalf("invalid release persisted: %v", err)
		}
	}
	prev := transaction.revision
	result, err := usecase.ReleaseArtifact(context.Background(), release)
	if err != nil {
		t.Fatal(err)
	}
	if result.Deployment.Generation != current.Generation+1 || transaction.resourceSubmission == nil || transaction.submission == nil ||
		result.Deployment.Spec.ApplicationRevisionID != transaction.revision.Metadata.ID || transaction.revision.Spec.Components[0].Artifact.Digest != release.Request.ManifestDigest ||
		prev.Spec.Components[0].Artifact.Digest != lifecycleDigest('b') || result.Operation.Action != paasv1.OperationUpdate {
		t.Fatal("unverified release generation")
	}
	copySpec := result.Deployment.Spec
	copySpec.ApplicationRevisionID = current.Spec.ApplicationRevisionID
	if paasv1.DeploymentSpecContentDigest(copySpec) != paasv1.DeploymentSpecContentDigest(current.Spec) {
		t.Fatal("release changed unrelated deployment settings")
	}
	transaction.storedOperation = result.Operation
	transaction.operationFound = true
	transaction.deployment = result.Deployment
	transaction.generationByOperation = result.Generation
	replay, err := usecase.ReleaseArtifact(context.Background(), release)
	if err != nil || !replay.Replayed || replay.Operation.ID != result.Operation.ID {
		t.Fatalf("lost acknowledgement: %v", err)
	}
	release.Request.ManifestDigest = lifecycleDigest('e')
	if _, err := usecase.ReleaseArtifact(context.Background(), release); !errors.Is(err, ErrIdempotencyConflict) {
		t.Fatalf("changed digest replay %v", err)
	}
}

func TestRollbackCopiesAcceptedSnapshotIntoNewGeneration(t *testing.T) {
	current := lifecycleReadyDeployment()
	current.Generation = 3
	current.Metadata.ResourceVersion = 5
	current.Status.ObservedGeneration = 3
	transaction := lifecycleTransaction()
	transaction.deployment = current
	transaction.deploymentFound = true
	source := paasv1.DeploymentGeneration{
		APIVersion:           paasv1.APIVersion,
		Kind:                 "DeploymentGeneration",
		Scope:                current.Metadata.Scope,
		DeploymentID:         current.Metadata.ID,
		Generation:           1,
		Spec:                 lifecycleSpec("config-revision-a"),
		CreatedByOperationID: "operation-source",
		CreatedAt:            lifecycleTime.Add(-time.Hour),
	}
	source.ContentDigest = paasv1.DeploymentSpecContentDigest(source.Spec)
	transaction.acceptedGenerations[1] = source
	result, err := mustLifecycleUsecase(
		t,
		&fakeLifecycleRepository{transaction: transaction},
	).Rollback(context.Background(), RollbackCommand{
		Authorization:           lifecycleAuthorization(),
		DeploymentID:            "deployment-a",
		SourceGeneration:        1,
		ExpectedResourceVersion: 5,
		IdempotencyKey:          "rollback-to-one",
	})
	if err != nil {
		t.Fatalf("rollback Deployment: %v", err)
	}
	if result.Operation.Action != paasv1.OperationRollback ||
		result.Deployment.Generation != 4 ||
		result.Generation.Generation != 4 ||
		paasv1.DeploymentSpecContentDigest(result.Generation.Spec) != source.ContentDigest {
		t.Fatalf("rollback result = %#v", result)
	}
	if transaction.acceptedGenerations[1].Generation != 1 {
		t.Fatalf("rollback rewrote source generation: %#v", transaction.acceptedGenerations[1])
	}
	stoppedSource := source
	stoppedSource.Spec.DesiredState = paasv1.DeploymentDesiredStopped
	stoppedSource.ContentDigest = paasv1.DeploymentSpecContentDigest(stoppedSource.Spec)
	transaction.acceptedGenerations[1] = stoppedSource
	_, err = mustLifecycleUsecase(
		t,
		&fakeLifecycleRepository{transaction: transaction},
	).Rollback(context.Background(), RollbackCommand{
		Authorization:           lifecycleAuthorization(),
		DeploymentID:            "deployment-a",
		SourceGeneration:        1,
		ExpectedResourceVersion: 5,
		IdempotencyKey:          "rollback-to-stopped",
	})
	if err == nil {
		t.Fatal("Compose v0.1 rollback to a stopped generation must be rejected")
	}
}

func TestSubmitRetriesRolledBackSerializableTransaction(t *testing.T) {
	transaction := lifecycleTransaction()
	repository := &fakeLifecycleRepository{
		transaction:         transaction,
		afterCallbackErrors: []error{ErrRetryableTransaction},
	}
	result, err := mustLifecycleUsecase(t, repository).Submit(
		context.Background(),
		lifecycleCreateCommand(),
	)
	if err != nil {
		t.Fatalf("submit after transaction retry: %v", err)
	}
	if repository.calls != 2 || result.Operation.State != paasv1.OperationAccepted {
		t.Fatalf("retry calls/result = %d/%#v", repository.calls, result)
	}
}

func TestInspectApplicationDirectoryUsesOneBoundedSortedCandidateWindow(t *testing.T) {
	applications := make([]paasv1.Application, paasv1.ApplicationDirectoryPageSize+2)
	for index := range applications {
		applications[index] = lifecycleDirectoryApplication(index)
	}
	slices.Reverse(applications)
	transaction := lifecycleTransaction()
	transaction.applications = applications
	repository := &fakeLifecycleRepository{transaction: transaction, afterCallbackErrors: []error{ErrRetryableTransaction}}

	snapshot, err := mustLifecycleUsecase(t, repository).InspectApplicationDirectory(
		t.Context(), lifecycleDirectorySubject(t), "application-000",
	)
	if err != nil {
		t.Fatalf("inspect application directory: %v", err)
	}
	if repository.calls != 2 || !snapshot.HasMore || len(snapshot.Candidates) != paasv1.ApplicationDirectoryPageSize ||
		snapshot.Candidates[0].ID != "application-001" || snapshot.Candidates[len(snapshot.Candidates)-1].ID != "application-050" {
		t.Fatalf("candidate window calls=%d snapshot=%#v", repository.calls, snapshot)
	}
	for index, candidate := range snapshot.Candidates {
		if index > 0 && candidate.ID <= snapshot.Candidates[index-1].ID {
			t.Fatalf("candidate window is not strictly ordered: %#v", snapshot.Candidates)
		}
		candidate.Labels["environment"] = "mutated"
		if applications[paasv1.ApplicationDirectoryPageSize-index].Metadata.Labels["environment"] == "mutated" {
			t.Fatal("directory snapshot aliases repository-owned labels")
		}
	}

	empty, err := mustLifecycleUsecase(t, &fakeLifecycleRepository{transaction: transaction}).InspectApplicationDirectory(
		t.Context(), lifecycleDirectorySubject(t), "application-999",
	)
	if err != nil || empty.Candidates == nil || len(empty.Candidates) != 0 || empty.HasMore {
		t.Fatalf("empty candidate window=%#v err=%v", empty, err)
	}
}

func TestReadApplicationDirectoryFiltersDecisionsAndRechecksEveryCandidate(t *testing.T) {
	original := []paasv1.Application{lifecycleDirectoryApplication(1), lifecycleDirectoryApplication(2)}
	snapshot := lifecycleDirectorySnapshot(original, false)
	command := ReadApplicationDirectoryCommand{
		Subject: lifecycleDirectorySubject(t), Snapshot: snapshot,
		Decisions: lifecycleDirectoryDecisions(t, snapshot, []bool{true, false}),
	}
	transaction := lifecycleTransaction()
	transaction.applications = append([]paasv1.Application(nil), original...)
	result, err := mustLifecycleUsecase(t, &fakeLifecycleRepository{transaction: transaction}).ReadApplicationDirectory(t.Context(), command)
	if err != nil || len(result) != 1 || result[0].Metadata.ID != original[0].Metadata.ID {
		t.Fatalf("filtered application directory=%#v err=%v", result, err)
	}

	tests := []struct {
		name   string
		mutate func([]paasv1.Application) []paasv1.Application
	}{
		{"missing denied candidate", func(values []paasv1.Application) []paasv1.Application { return values[:1] }},
		{"allowed version changed", func(values []paasv1.Application) []paasv1.Application {
			values[0].Metadata.ResourceVersion++
			return values
		}},
		{"denied label changed", func(values []paasv1.Application) []paasv1.Application {
			values[1].Metadata.Labels = map[string]string{"environment": "restricted"}
			return values
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			values := []paasv1.Application{lifecycleDirectoryApplication(1), lifecycleDirectoryApplication(2)}
			transaction := lifecycleTransaction()
			transaction.applications = test.mutate(values)
			result, err := mustLifecycleUsecase(t, &fakeLifecycleRepository{transaction: transaction}).ReadApplicationDirectory(t.Context(), command)
			if !errors.Is(err, ErrAuthorizationSnapshotChanged) || result != nil {
				t.Fatalf("changed authorization snapshot returned %#v err=%v", result, err)
			}
		})
	}
}

func TestReadApplicationDirectoryRejectsChangedDecisionEvidenceAndRetries(t *testing.T) {
	applications := []paasv1.Application{lifecycleDirectoryApplication(1), lifecycleDirectoryApplication(2)}
	snapshot := lifecycleDirectorySnapshot(applications, false)
	command := ReadApplicationDirectoryCommand{Subject: lifecycleDirectorySubject(t), Snapshot: snapshot,
		Decisions: lifecycleDirectoryDecisions(t, snapshot, []bool{true, true})}
	transaction := lifecycleTransaction()
	transaction.applications = applications
	repository := &fakeLifecycleRepository{transaction: transaction, afterCallbackErrors: []error{ErrRetryableTransaction}}
	result, err := mustLifecycleUsecase(t, repository).ReadApplicationDirectory(t.Context(), command)
	if err != nil || repository.calls != 2 || len(result) != 2 {
		t.Fatalf("directory retry calls=%d result=%#v err=%v", repository.calls, result, err)
	}

	changed := command
	changed.Decisions.Items = append([]port.AuthorizationBatchItem(nil), command.Decisions.Items...)
	changed.Decisions.Items[1].ResourceTags = append([]iamv1.AuthorizationTag(nil), changed.Decisions.Items[0].ResourceTags...)
	result, err = mustLifecycleUsecase(t, &fakeLifecycleRepository{transaction: transaction}).ReadApplicationDirectory(t.Context(), changed)
	if !errors.Is(err, ErrInvalidArgument) || result != nil {
		t.Fatalf("changed decision evidence returned %#v err=%v", result, err)
	}
}

// A role resolution and a customer consent are independent facts. These
// tests control them separately, including failures after a successful read.
func TestDeliveryRollbackDoesNotLookUpUnrelatedRevisions(t *testing.T) {
	d := lifecycleReadyDeployment()
	tx := lifecycleTransaction()
	tx.acceptedGenerations[d.Generation-1] = paasv1.DeploymentGeneration{
		Scope: d.Metadata.Scope, DeploymentID: d.Metadata.ID, Generation: d.Generation - 1, Spec: paasv1.DeploymentSpec{ApplicationRevisionID: "previous"},
	}
	u := mustLifecycleUsecase(t, &fakeLifecycleRepository{transaction: tx})
	for _, id := range []paasv1.ResourceID{"other-app", "unknown"} {
		s := paasv1.DeliveryPermitScope{ApplicationID: tx.revision.Spec.ApplicationID, Component: "api", RevisionID: d.Spec.ApplicationRevisionID, Generation: d.Generation, ResourceVersion: d.Metadata.ResourceVersion, SourceGeneration: d.Generation - 1, SourceRevisionID: id}
		a := DeliveryPermissionAccess{Reader: lifecycleAuthorization(), Deployment: d.Metadata.ID, Purpose: paasv1.DeliveryRollback, Change: &paasv1.DeliveryPermitCommand{Action: "BIND", Scope: &s}}
		if e := u.checkDeliveryTarget(t.Context(), a, d); !errors.Is(e, ErrResourceVersionConflict) {
			t.Fatalf("wrong rollback source disclosed another revision: %v", e)
		}
	}
}

type delegatedTarget struct {
	*observationSource
	permit        DeliveryPermitRecord
	denied        bool
	secondSession bool
	issued        int
}

func (t *delegatedTarget) RegisterPermit(context.Context, DeliveryPermitRecord) error {
	return errors.New("unexpected grant")
}
func (t *delegatedTarget) Permit(context.Context, paasv1.TenantID, string) (DeliveryPermitRecord, bool, error) {
	return t.permit, true, nil
}
func (t *delegatedTarget) WithDeploymentWriter(_ context.Context, b port.DeploymentRoleScope, purpose, correlation string, run func(port.Authorization, port.Authorization) error) error {
	t.issued++
	if t.denied || string(b.ID) != t.permit.BindingID || b.Workload.ID != string(t.permit.Deployment) || string(b.AccountID) != string(t.permit.Tenant) || b.Workload.Kind != iamv1.ResourceDeployment || string(b.RoleID) != t.permit.RoleID || purpose != t.permit.Purpose || correlation == "" {
		return port.ErrPermissionDenied
	}
	a := lifecycleAuthorization()
	a.Subject = paasv1.SubjectRef{Type: paasv1.SubjectRole, ID: t.permit.RoleID, RoleSession: &paasv1.RoleSessionReference{SessionID: fmt.Sprintf("writer-%d", t.issued), SourceServicePrincipalID: "service-paas"}}
	c := a
	c.DecisionID = "revision-approval"
	if t.secondSession {
		c.Subject.RoleSession = &paasv1.RoleSessionReference{SessionID: "unexpected", SourceServicePrincipalID: "service-paas"}
	}
	return run(a, c)
}

type grantedTransaction struct {
	*fakeLifecycleTransaction
	grant    DeliveryPermitRecord
	observer string
}

func (tx *grantedTransaction) ConfirmDelivery(_ context.Context, g DeliveryPermitRecord, observer string, until time.Time) error {
	if g != tx.grant || observer != tx.observer || !time.Now().Before(until) {
		return ErrResourceVersionConflict
	}
	return nil
}

func TestDelegatedDeliveryReplaysOnlyItsOriginalAuthorizedIntent(t *testing.T) {
	now := time.Now().UTC()
	d := lifecycleReadyDeployment()
	scope := paasv1.DeliveryPermitScope{
		ProjectID: "checkout", PipelineID: "freight", ApplicationID: "application-a", Component: "api", Repository: "team/freight", RegistryPin: lifecycleDigest('f'),
		Generation: d.Generation, ResourceVersion: d.Metadata.ResourceVersion, RevisionID: d.Spec.ApplicationRevisionID, ExpiresAt: now.Add(time.Hour).Format(time.RFC3339),
	}
	grant := DeliveryPermitRecord{Tenant: d.Metadata.Scope.TenantID, Deployment: d.Metadata.ID, Installation: "matrix", Purpose: paasv1.DeliveryRelease, BindingID: "wrb-" + strings.Repeat("1", 64), RoleID: "slr-" + strings.Repeat("2", 64), TemplateDigest: lifecycleDigest('b'), KeyDigest: lifecycleDigest('e'), Actor: "approver", Decision: "update", RevisionDecision: "revision", Scope: scope}
	read := DeliveryConsent{Tenant: grant.Tenant, Deployment: grant.Deployment, BindingID: "wrb-" + strings.Repeat("3", 64), RoleID: "slr-" + strings.Repeat("4", 64), Installation: "matrix", Source: "service-devops", Project: scope.ProjectID, Version: d.Metadata.ResourceVersion, Generation: d.Generation, TemplateDigest: lifecycleDigest('a'), KeyDigest: lifecycleDigest('d'), ExpiresAt: now.Add(time.Hour)}
	tx := &grantedTransaction{fakeLifecycleTransaction: lifecycleTransaction(), grant: grant, observer: read.BindingID}
	tx.deployment, tx.deploymentFound = d, true
	o := &delegatedTarget{observationSource: &observationSource{fakeLifecycleRepository: &fakeLifecycleRepository{transaction: tx}, grant: read, auth: lifecycleAuthorization()}, permit: grant}
	o.auth.Subject = paasv1.SubjectRef{Type: paasv1.SubjectRole, ID: read.RoleID, RoleSession: &paasv1.RoleSessionReference{SessionID: "observer", SourceServicePrincipalID: "service-paas"}}
	q := paasv1.DeliveryEffect{Mode: "APPLY", Intent: lifecycleDigest('9'), BindingID: grant.BindingID, Purpose: grant.Purpose, Scope: scope,
		Probe:   paasv1.DeliveryProbe{InstallationID: "matrix", TenantID: read.Tenant, DeploymentID: read.Deployment, ProjectID: read.Project, BindingID: read.BindingID, Correlation: "slot-" + strings.Repeat("b", 64), Until: now.Add(4 * time.Second)},
		Release: &paasv1.ReleaseArtifactRequest{ApplicationID: scope.ApplicationID, Component: scope.Component, ExpectedGeneration: d.Generation, ArtifactID: paasv1.ResourceID("artifact-" + strings.Repeat("a", 64)), Repository: scope.Repository, ManifestDigest: lifecycleDigest('c'), RegistryPin: scope.RegistryPin, MergeCommit: strings.Repeat("3", 40)}}
	u := mustLifecycleUsecase(t, o)
	denied := func(bad paasv1.DeliveryEffect) {
		t.Helper()
		if v, e := u.Deliver(t.Context(), o, "matrix", bad); e == nil || v != (paasv1.DeliveryReceipt{}) {
			t.Fatalf("unexpected effect %s: %v", bad.Mode, e)
		}
	}
	for _, change := range []func(*paasv1.DeliveryEffect){
		func(r *paasv1.DeliveryEffect) { r.Mode = "LOOKUP" },
		func(r *paasv1.DeliveryEffect) { r.Probe.TenantID = "other" },
		func(r *paasv1.DeliveryEffect) { r.Probe.ProjectID = "other"; r.Scope.ProjectID = "other" },
		func(r *paasv1.DeliveryEffect) { r.Scope.PipelineID = "tax" },
		func(r *paasv1.DeliveryEffect) { r.Probe.DeploymentID = "other" },
		func(r *paasv1.DeliveryEffect) { r.Probe.BindingID = grant.BindingID },
		func(r *paasv1.DeliveryEffect) { r.Scope.RegistryPin = lifecycleDigest('a') },
		func(r *paasv1.DeliveryEffect) { r.Probe.Until = now },
	} {
		changed := q
		change(&changed)
		denied(changed)
	}
	if o.issued != 0 {
		t.Fatal("writer issued for invalid scope or read")
	}
	o.secondSession = true
	denied(q)
	o.secondSession = false
	o.permit.Scope.ExpiresAt = now.Add(-time.Second).Format(time.RFC3339)
	expired := q
	expired.Scope = o.permit.Scope
	denied(expired)
	o.permit = grant
	u.config.SalesClosed = true
	denied(q)
	u.config.SalesClosed = false
	tx.deployment.Metadata.ResourceVersion++
	denied(q)
	tx.deployment = d
	if tx.submission != nil || tx.resourceSubmission != nil {
		t.Fatal("denied operation mutated target")
	}
	o.afterRead = port.ErrPermissionDenied
	negative := q
	negative.Mode = "LOOKUP"
	if _, err := u.Deliver(t.Context(), o, "matrix", negative); !errors.Is(err, port.ErrPermissionDenied) {
		t.Fatal("absence leaked across revocation", err)
	}
	o.afterRead = nil
	beforeLookup := o.issued
	lookup := q
	lookup.Mode = "LOOKUP"
	if v, e := u.Deliver(t.Context(), o, "matrix", lookup); !errors.Is(e, ErrDeliveryAbsent) || v != (paasv1.DeliveryReceipt{}) || o.issued != beforeLookup || tx.submission != nil {
		t.Fatalf("authorized lookup must distinguish absence without a writer: %v", e)
	}
	o.afterRead = port.ErrPermissionDenied
	if v, err := u.Deliver(t.Context(), o, "matrix", q); !errors.Is(err, ErrDeliveryUnconfirmed) || v != (paasv1.DeliveryReceipt{}) {
		t.Fatalf("lost confirmation mistaken for refusal: %v", err)
	}
	if tx.submission == nil || tx.resourceSubmission == nil {
		t.Fatal("lost exit did not exercise committed operation")
	}
	op := tx.submission.Operation
	tx.storedOperation, tx.operationFound, tx.deployment, tx.generationByOperation = op, true, tx.submission.Deployment, tx.submission.Generation
	if op.RequestedBy.RoleSession == nil || op.RequestedBy.ID != grant.RoleID || tx.submission.AuditEvent.IAMDecisionID == tx.resourceSubmission.AuditEvent.IAMDecisionID {
		t.Fatal("missing writer or separate decisions")
	}
	tx.submission = nil
	tx.resourceSubmission = nil
	o.afterRead = nil
	q.Probe.Correlation = "slot-" + strings.Repeat("7", 64)
	replay, err := u.Deliver(t.Context(), o, "matrix", q)
	if err != nil || replay.OperationID != op.ID || !q.Accepts(replay, time.Now()) {
		t.Fatalf("reissued identity duplicated operation: %v", err)
	}
	o.denied = true
	denied(q)
	issued := o.issued
	q.Mode = "LOOKUP"
	got, err := u.Deliver(t.Context(), o, "matrix", q)
	if err != nil || got.OperationID != op.ID || got.RevisionID != replay.RevisionID || !q.Accepts(got, time.Now()) {
		t.Fatalf("lost receipt: %v", err)
	}
	changed := q
	changed.Intent = lifecycleDigest('3')
	denied(changed)
	changed = q
	r := *q.Release
	r.ManifestDigest = lifecycleDigest('6')
	changed.Release = &r
	denied(changed)
	o.grant.ExpiresAt = now
	denied(q)
	if o.issued != issued || tx.submission != nil || tx.resourceSubmission != nil {
		t.Fatal("recovery issued a writer or resubmitted")
	}
}

type observationSource struct {
	*fakeLifecycleRepository
	binding   iamv1.WorkloadRoleBinding
	grant     DeliveryConsent
	auth      port.Authorization
	afterRead error
}

func (o *observationSource) DeliveryConsent(context.Context, paasv1.TenantID, string) (DeliveryConsent, bool, error) {
	return o.grant, o.grant.BindingID != "", nil
}
func (o *observationSource) RegisterDeliveryConsent(context.Context, DeliveryConsent) error {
	return errors.New("unexpected new consent")
}
func (o *observationSource) ResolveDeploymentRole(context.Context, string, paasv1.ResourceID, string) (iamv1.WorkloadRoleBindingResolution, error) {
	b := o.binding
	return iamv1.WorkloadRoleBindingResolution{AccountID: b.AccountID, Workload: b.Workload, Template: b.Template, Status: "ACTIVE", Binding: &b}, nil
}
func (o *observationSource) BindDeploymentRole(context.Context, port.DeploymentConsentRequest, iamv1.WorkloadRoleBindingResolution) (iamv1.WorkloadRoleBinding, error) {
	return iamv1.WorkloadRoleBinding{}, errors.New("must not adopt a binding")
}
func (o *observationSource) RevokeDeploymentRole(context.Context, port.DeploymentConsentRequest, iamv1.WorkloadRoleBinding) error {
	return nil
}
func (o *observationSource) WithDeploymentObserver(_ context.Context, _ port.DeploymentRoleScope, _ string, read func(port.Authorization) error) error {
	if err := read(o.auth); err != nil {
		return err
	}
	return o.afterRead
}

func TestServiceProbeRequiresPinnedUnexpiredConsentAndConfirmedExit(t *testing.T) {
	d := lifecycleReadyDeployment()
	now := time.Now().UTC()
	digest := "sha256:" + strings.Repeat("c", 64)
	g := DeliveryConsent{Tenant: d.Metadata.Scope.TenantID, Deployment: d.Metadata.ID, BindingID: "wrb-" + strings.Repeat("1", 64), RoleID: "slr-" + strings.Repeat("2", 64),
		Installation: "matrix", Source: "service-devops", Project: "checkout", Version: d.Metadata.ResourceVersion, Generation: d.Generation, TemplateDigest: digest, KeyDigest: digest, ExpiresAt: now.Add(time.Hour)}
	q := paasv1.DeliveryProbe{InstallationID: g.Installation, TenantID: g.Tenant, DeploymentID: g.Deployment, BindingID: g.BindingID,
		ProjectID: g.Project, Correlation: "slot-" + strings.Repeat("d", 64), Until: now.Add(4 * time.Second)}
	for _, fault := range []string{"", "tenant", "project", "target", "installation", "binding", "source", "deadline", "consent", "role", "unconfirmed", "sales closed"} {
		t.Run("probe-"+fault, func(t *testing.T) {
			input := q
			o := &observationSource{fakeLifecycleRepository: &fakeLifecycleRepository{transaction: &fakeLifecycleTransaction{deployment: d, deploymentFound: true}}, grant: g, auth: lifecycleAuthorization()}
			o.auth.DecisionID = "observe-target"
			o.auth.Subject = paasv1.SubjectRef{Type: paasv1.SubjectRole, ID: g.RoleID, RoleSession: &paasv1.RoleSessionReference{SessionID: "one-check", SourceServicePrincipalID: "service-paas"}}
			switch fault {
			case "tenant":
				input.TenantID = "tenant-b"
			case "project":
				input.ProjectID = "other"
			case "target":
				input.DeploymentID = "other"
			case "installation":
				input.InstallationID = "other"
			case "binding":
				input.BindingID = "wrb-" + strings.Repeat("b", 64)
			case "source":
				o.grant.Source = "service-paas"
			case "deadline":
				input.Until = now
			case "consent":
				o.grant.ExpiresAt = now
			case "role":
				o.auth.Subject.ID = "another"
			case "unconfirmed":
				o.afterRead = port.ErrAuthorizationUnavailable
			}
			u, err := NewUsecase(o, Config{MaxTransactionAttempts: 1, SalesClosed: fault == "sales closed"})
			if err != nil {
				t.Fatal(err)
			}
			proof, err := u.ProbeDelivery(t.Context(), o, g.Installation, input)
			if fault != "" {
				if err == nil || proof != (paasv1.DeliveryProof{}) {
					t.Fatal("returned unverified facts")
				}
				return
			}
			if err != nil || !q.Accepts(proof, time.Now()) || proof.Observation.RevisionID != d.Spec.ApplicationRevisionID {
				t.Fatal("unavailable", err)
			}
			input.Correlation = "slot-" + strings.Repeat("a", 64)
			if input.Accepts(proof, now) || q.Accepts(proof, q.Until) {
				t.Fatal("replayed response")
			}
		})
	}
}

func TestDeliveryObserverRequiresBothGrantsUntilSessionExit(t *testing.T) {
	d := lifecycleReadyDeployment()
	now := time.Now().UTC().Truncate(time.Second)
	digest := "sha256:" + strings.Repeat("c", 64)
	b := iamv1.WorkloadRoleBinding{APIVersion: iamv1.APIVersion, Kind: "WorkloadRoleBinding", AccountID: "tenant-a", ID: iamv1.WorkloadRoleBindingID("wrb-" + strings.Repeat("e", 64)), RoleID: iamv1.RoleID("slr-" + strings.Repeat("7", 64)),
		Template: iamv1.ServiceRoleTemplateReference{ID: "paas.deployment-delivery-observer", Version: 2, ContentDigest: digest}, Workload: iamv1.ResourceReference{Kind: iamv1.ResourceDeployment, ID: string(d.Metadata.ID)},
		Status: iamv1.WorkloadRoleBindingActive, ResourceVersion: 1, CreatedAt: now.Add(-time.Minute), UpdatedAt: now.Add(-time.Minute)}
	g := DeliveryConsent{Tenant: "tenant-a", Deployment: d.Metadata.ID, BindingID: string(b.ID), RoleID: string(b.RoleID), Installation: "matrix", Source: "service-devops", Project: "checkout", Version: d.Metadata.ResourceVersion, Generation: d.Generation,
		TemplateDigest: digest, KeyDigest: digest, ExpiresAt: now.Add(time.Hour)}
	for _, tc := range []struct {
		name   string
		change func(*observationSource, *ObserverAccess)
		want   error
	}{
		{"authorized", func(*observationSource, *ObserverAccess) {}, nil},
		{"other target", func(o *observationSource, _ *ObserverAccess) { o.binding.Workload.ID = "another" }, port.ErrPermissionDenied},
		{"other tenant", func(o *observationSource, _ *ObserverAccess) { o.binding.AccountID = "other" }, port.ErrPermissionDenied},
		{"other account on check", func(o *observationSource, _ *ObserverAccess) { o.auth.TenantID = "another" }, port.ErrPermissionDenied},
		{"other installation", func(_ *observationSource, a *ObserverAccess) { a.Installation = "other" }, ErrResourceVersionConflict},
		{"other project", func(_ *observationSource, a *ObserverAccess) { a.Change.ProjectID = "tax" }, ErrResourceVersionConflict},
		{"other binding", func(o *observationSource, _ *ObserverAccess) { o.binding.ID = "another" }, ErrResourceVersionConflict},
		{"other role", func(o *observationSource, _ *ObserverAccess) { o.auth.Subject.ID = "another" }, port.ErrPermissionDenied},
		{"source session", func(o *observationSource, _ *ObserverAccess) {
			o.auth.Subject.RoleSession.SourceServicePrincipalID = "service-devops"
		}, port.ErrPermissionDenied},
		{"login fallback", func(o *observationSource, _ *ObserverAccess) { o.auth = lifecycleAuthorization() }, port.ErrPermissionDenied},
		{"access key", func(_ *observationSource, a *ObserverAccess) { a.Reader.Subject.AccessKeyID = "access-key" }, port.ErrPermissionDenied},
		{"expired", func(o *observationSource, _ *ObserverAccess) { o.grant.ExpiresAt = now }, ErrResourceVersionConflict},
		{"future", func(o *observationSource, _ *ObserverAccess) {
			o.binding.CreatedAt = now.Add(time.Minute)
			o.binding.UpdatedAt = o.binding.CreatedAt
		}, ErrResourceVersionConflict},
		{"missing receipt", func(o *observationSource, _ *ObserverAccess) { o.grant = DeliveryConsent{} }, ErrResourceVersionConflict},
		{"revoked after read", func(o *observationSource, _ *ObserverAccess) { o.afterRead = port.ErrPermissionDenied }, port.ErrPermissionDenied},
		{"no exit receipt", func(o *observationSource, _ *ObserverAccess) { o.afterRead = port.ErrAuthorizationUnavailable }, port.ErrAuthorizationUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := &observationSource{fakeLifecycleRepository: &fakeLifecycleRepository{transaction: &fakeLifecycleTransaction{deployment: d, deploymentFound: true}}, binding: b, grant: g, auth: lifecycleAuthorization()}
			o.auth.DecisionID = "observe-target"
			o.auth.Subject = paasv1.SubjectRef{Type: paasv1.SubjectRole, ID: string(b.RoleID), RoleSession: &paasv1.RoleSessionReference{SessionID: "one-check", SourceServicePrincipalID: "service-paas"}}
			a := ObserverAccess{Reader: lifecycleAuthorization(), Credential: "session", Installation: "matrix", Deployment: d.Metadata.ID, Change: &paasv1.DeliveryObserverCommand{Action: "CHECK", BindingID: g.BindingID, ProjectID: g.Project}}
			tc.change(o, &a)
			u, err := NewUsecase(o, Config{MaxTransactionAttempts: 1})
			if err != nil {
				t.Fatal(err)
			}
			got, err := u.DeliveryObserver(context.Background(), o, a)
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			if tc.want != nil {
				if got != (paasv1.DeliveryObserver{}) {
					t.Fatal("exposed a partial observation")
				}
				return
			}
			if got.Status != "ACTIVE" || got.Observation == nil || got.Observation.DecisionID != "observe-target" || got.Observation.Generation != d.Generation || got.Observation.RevisionID != d.Spec.ApplicationRevisionID || got.Observation.ObservedGeneration != d.Status.ObservedGeneration {
				t.Fatal("not the authorized target")
			}
		})
	}
}

type fakeLifecycleRepository struct {
	transaction         Transaction
	afterCallbackErrors []error
	calls               int
}

func (repository *fakeLifecycleRepository) WithinTransaction(
	ctx context.Context,
	_ paasv1.TenantID,
	callback func(context.Context, Transaction) error,
) error {
	repository.calls++
	if err := callback(ctx, repository.transaction); err != nil {
		return err
	}
	index := repository.calls - 1
	if index < len(repository.afterCallbackErrors) {
		return repository.afterCallbackErrors[index]
	}
	return nil
}

func (repository *fakeLifecycleRepository) WithinReadOnlyTransaction(
	ctx context.Context,
	tenantID paasv1.TenantID,
	callback func(context.Context, Transaction) error,
) error {
	return repository.WithinTransaction(ctx, tenantID, callback)
}

type fakeLifecycleTransaction struct {
	now                        time.Time
	deployment                 paasv1.Deployment
	deploymentFound            bool
	revision                   paasv1.ApplicationRevision
	revisionFound              bool
	policy                     paasv1.PlacementPolicy
	storedOperation            paasv1.Operation
	operationFound             bool
	acceptedGenerations        map[uint64]paasv1.DeploymentGeneration
	generationByOperation      paasv1.DeploymentGeneration
	configurationError         error
	submission                 *Submission
	application                paasv1.Application
	applicationFound           bool
	applications               []paasv1.Application
	configuration              paasv1.Configuration
	configurationFound         bool
	configurationRevision      paasv1.ConfigurationRevision
	configurationRevisionFound bool
	loadedOperation            paasv1.Operation
	loadedOperationFound       bool
	resourceSubmission         *ResourceSubmission
	applicationLabelSubmission *ApplicationLabelSubmission
}

func (transaction *fakeLifecycleTransaction) TransactionTime(context.Context) (time.Time, error) {
	return transaction.now, nil
}

func (transaction *fakeLifecycleTransaction) FindOperationByFingerprint(
	_ context.Context,
	fingerprint string,
) (paasv1.Operation, bool, error) {
	if transaction.operationFound && transaction.storedOperation.IdempotencyFingerprint == fingerprint {
		return transaction.storedOperation, true, nil
	}
	return paasv1.Operation{}, false, nil
}

func (transaction *fakeLifecycleTransaction) LoadDeployment(
	_ context.Context,
	id paasv1.ResourceID,
) (paasv1.Deployment, bool, error) {
	if transaction.deployment.Metadata.ID != id {
		return paasv1.Deployment{}, false, nil
	}
	return transaction.deployment, transaction.deploymentFound, nil
}

func (transaction *fakeLifecycleTransaction) ListDeployments(
	_ context.Context,
	after paasv1.ResourceID,
	limit int,
) ([]paasv1.Deployment, paasv1.ResourceID, error) {
	if !transaction.deploymentFound || transaction.deployment.Metadata.ID <= after || limit < 1 {
		return []paasv1.Deployment{}, "", nil
	}
	return []paasv1.Deployment{transaction.deployment}, "", nil
}

func (*fakeLifecycleTransaction) LoadDeploymentWatch(context.Context, paasv1.ResourceID) (domain.DeploymentWatch, error) {
	return domain.DeploymentWatch{}, nil
}

func (*fakeLifecycleTransaction) LoadDeploymentRuntime(
	context.Context,
	paasv1.ResourceID,
) (paasv1.DeploymentRuntimeSnapshot, bool, error) {
	return paasv1.DeploymentRuntimeSnapshot{}, false, nil
}

func (transaction *fakeLifecycleTransaction) LoadApplication(
	_ context.Context,
	id paasv1.ResourceID,
) (paasv1.Application, bool, error) {
	if transaction.application.Metadata.ID != id {
		return paasv1.Application{}, false, nil
	}
	return transaction.application, transaction.applicationFound, nil
}

func (transaction *fakeLifecycleTransaction) ListApplicationsAfter(
	_ context.Context,
	after paasv1.ResourceID,
	limit int,
) ([]paasv1.Application, error) {
	values := append([]paasv1.Application(nil), transaction.applications...)
	if values == nil && transaction.applicationFound {
		values = []paasv1.Application{transaction.application}
	}
	slices.SortFunc(values, func(left, right paasv1.Application) int {
		return cmp.Compare(left.Metadata.ID, right.Metadata.ID)
	})
	result := make([]paasv1.Application, 0, min(limit, len(values)))
	for _, value := range values {
		if value.Metadata.ID > after && len(result) < limit {
			result = append(result, value)
		}
	}
	return result, nil
}

func (transaction *fakeLifecycleTransaction) LoadApplications(
	_ context.Context,
	ids []paasv1.ResourceID,
) ([]paasv1.Application, error) {
	values := transaction.applications
	if values == nil && transaction.applicationFound {
		values = []paasv1.Application{transaction.application}
	}
	byID := make(map[paasv1.ResourceID]paasv1.Application, len(values))
	for _, value := range values {
		byID[value.Metadata.ID] = value
	}
	result := make([]paasv1.Application, 0, len(ids))
	for _, id := range ids {
		if value, found := byID[id]; found {
			result = append(result, value)
		}
	}
	return result, nil
}

func (transaction *fakeLifecycleTransaction) LoadApplicationForUpdate(
	ctx context.Context,
	id paasv1.ResourceID,
) (paasv1.Application, bool, error) {
	return transaction.LoadApplication(ctx, id)
}

func (transaction *fakeLifecycleTransaction) LoadConfiguration(
	_ context.Context,
	id paasv1.ResourceID,
) (paasv1.Configuration, bool, error) {
	if transaction.configuration.Metadata.ID != id {
		return paasv1.Configuration{}, false, nil
	}
	return transaction.configuration, transaction.configurationFound, nil
}

func (transaction *fakeLifecycleTransaction) LoadConfigurationRevision(
	_ context.Context,
	id paasv1.ResourceID,
) (paasv1.ConfigurationRevision, bool, error) {
	if transaction.configurationRevision.Metadata.ID != id {
		return paasv1.ConfigurationRevision{}, false, nil
	}
	return transaction.configurationRevision, transaction.configurationRevisionFound, nil
}

func (transaction *fakeLifecycleTransaction) LoadApplicationRevision(
	_ context.Context,
	id paasv1.ResourceID,
) (paasv1.ApplicationRevision, error) {
	if !transaction.revisionFound || transaction.revision.Metadata.ID != id {
		return paasv1.ApplicationRevision{}, ErrNotFound
	}
	return transaction.revision, nil
}

func (transaction *fakeLifecycleTransaction) ValidateConfigurationBindings(
	context.Context,
	paasv1.DeploymentSpec,
	paasv1.ResourceID,
) error {
	return transaction.configurationError
}

func (transaction *fakeLifecycleTransaction) LoadPlacementPolicy(
	context.Context,
	paasv1.ResourceID,
) (paasv1.PlacementPolicy, error) {
	return transaction.policy, nil
}

func (transaction *fakeLifecycleTransaction) LoadAcceptedGeneration(
	_ context.Context,
	_ paasv1.ResourceID,
	generation uint64,
) (paasv1.DeploymentGeneration, error) {
	value, found := transaction.acceptedGenerations[generation]
	if !found {
		return paasv1.DeploymentGeneration{}, ErrNotFound
	}
	return value, nil
}

func (transaction *fakeLifecycleTransaction) LoadGenerationByOperation(
	context.Context,
	paasv1.OperationID,
) (paasv1.DeploymentGeneration, error) {
	return transaction.generationByOperation, nil
}

func (transaction *fakeLifecycleTransaction) LoadOperation(
	_ context.Context,
	id paasv1.OperationID,
) (paasv1.Operation, bool, error) {
	if transaction.loadedOperation.ID != id {
		return paasv1.Operation{}, false, nil
	}
	return transaction.loadedOperation, transaction.loadedOperationFound, nil
}

func (transaction *fakeLifecycleTransaction) CreateApplication(
	_ context.Context,
	value paasv1.Application,
	submission ResourceSubmission,
) error {
	transaction.application, transaction.applicationFound = value, true
	transaction.resourceSubmission = &submission
	return nil
}

func (transaction *fakeLifecycleTransaction) UpdateApplicationLabel(
	_ context.Context,
	submission ApplicationLabelSubmission,
) error {
	transaction.application = submission.Application
	transaction.applicationFound = true
	transaction.applicationLabelSubmission = &submission
	return nil
}

func (transaction *fakeLifecycleTransaction) CreateConfiguration(
	_ context.Context,
	value paasv1.Configuration,
	submission ResourceSubmission,
) error {
	transaction.configuration, transaction.configurationFound = value, true
	transaction.resourceSubmission = &submission
	return nil
}

func (transaction *fakeLifecycleTransaction) CreateConfigurationRevision(
	_ context.Context,
	value paasv1.ConfigurationRevision,
	submission ResourceSubmission,
) error {
	transaction.configurationRevision, transaction.configurationRevisionFound = value, true
	transaction.resourceSubmission = &submission
	return nil
}

func (transaction *fakeLifecycleTransaction) CreateApplicationRevision(
	_ context.Context,
	value paasv1.ApplicationRevision,
	submission ResourceSubmission,
) error {
	transaction.revision = value
	transaction.revisionFound = true
	transaction.resourceSubmission = &submission
	return nil
}

func (transaction *fakeLifecycleTransaction) SubmitDeployment(
	_ context.Context,
	submission Submission,
) error {
	transaction.submission = &submission
	return nil
}

func mustLifecycleUsecase(t *testing.T, repository Repository) *Usecase {
	t.Helper()
	usecase, err := NewUsecase(repository, Config{MaxTransactionAttempts: 3})
	if err != nil {
		t.Fatalf("new application lifecycle use case: %v", err)
	}
	return usecase
}

func lifecycleTransaction() *fakeLifecycleTransaction {
	return &fakeLifecycleTransaction{
		now:                 lifecycleTime,
		revision:            lifecycleRevision(),
		revisionFound:       true,
		policy:              lifecyclePolicy(),
		acceptedGenerations: make(map[uint64]paasv1.DeploymentGeneration),
	}
}

func lifecycleCreateCommand() SubmitCommand {
	return SubmitCommand{
		Authorization:  lifecycleAuthorization(),
		DeploymentID:   "deployment-a",
		Name:           "deployment-a",
		Spec:           lifecycleSpec("config-revision-a"),
		IdempotencyKey: "create-deployment-a",
	}
}

func lifecycleUpdateCommand(
	current paasv1.Deployment,
	configurationRevisionID paasv1.ResourceID,
) SubmitCommand {
	return SubmitCommand{
		Authorization:           lifecycleAuthorization(),
		DeploymentID:            current.Metadata.ID,
		Spec:                    lifecycleSpec(configurationRevisionID),
		ExpectedResourceVersion: current.Metadata.ResourceVersion,
		IdempotencyKey:          "update-deployment-a-" + string(configurationRevisionID),
	}
}

func lifecycleAuthorization() port.Authorization {
	return port.Authorization{
		TenantID:   "tenant-a",
		Subject:    lifecycleRequester(),
		DecisionID: "decision-a",
		RequestID:  "request-a",
		AuditID:    "audit-flow-a",
	}
}

func lifecycleDirectorySubject(t *testing.T) port.AuthorizationSubjectContext {
	t.Helper()
	profile, known := iamv1.LookupAuthorizationProfile(iamv1.ProductPaaS)
	if !known {
		t.Fatal("PaaS authorization profile is missing")
	}
	_, digest, err := iamv1.CanonicalizeAuthorizationProfile(profile)
	if err != nil {
		t.Fatal(err)
	}
	return port.AuthorizationSubjectContext{
		TenantID: "tenant-a", Subject: lifecycleRequester(),
		Profile: iamv1.AuthorizationProfileReference{Product: profile.Product, Revision: profile.Revision, ContentDigest: digest},
	}
}

func lifecycleDirectoryApplication(index int) paasv1.Application {
	id := paasv1.ResourceID(fmt.Sprintf("application-%03d", index))
	metadata := lifecycleMetadata(id, string(id), uint64(index+1), false)
	metadata.Labels = map[string]string{"environment": []string{"production", "staging"}[index%2]}
	return paasv1.Application{APIVersion: paasv1.APIVersion, Kind: "Application", Metadata: metadata}
}

func lifecycleDirectorySnapshot(applications []paasv1.Application, hasMore bool) ApplicationDirectorySnapshot {
	candidates := make([]ApplicationAuthorizationSnapshot, len(applications))
	for index, application := range applications {
		candidates[index] = ApplicationAuthorizationSnapshot{ID: application.Metadata.ID,
			ResourceVersion: application.Metadata.ResourceVersion,
			Labels:          map[string]string{"environment": application.Metadata.Labels["environment"]}}
	}
	return ApplicationDirectorySnapshot{Candidates: candidates, HasMore: hasMore}
}

func lifecycleDirectoryDecisions(
	t *testing.T,
	snapshot ApplicationDirectorySnapshot,
	allowed []bool,
) port.AuthorizationBatch {
	t.Helper()
	if len(snapshot.Candidates) != len(allowed) {
		t.Fatal("directory decision fixture length mismatch")
	}
	items := make([]port.AuthorizationBatchItem, len(snapshot.Candidates))
	for index, candidate := range snapshot.Candidates {
		request := port.AuthorizationRequest{
			Credential: "Bearer directory", Action: port.AuthorizeApplicationRead,
			Resource:     paasv1.ResourceRef{Kind: port.ResourceApplication, ID: candidate.ID},
			ResourceMode: iamv1.AuthorizationResourceInstance, SourceIP: "192.0.2.10",
			ResourceLabels: candidate.Labels, RequestID: fmt.Sprintf("request-directory-%03d", index),
			CorrelationID: "request-directory",
		}
		mapped, err := port.NewIAMAuthorizationRequest(request)
		if err != nil {
			t.Fatal(err)
		}
		items[index] = port.AuthorizationBatchItem{
			Resource: request.Resource, Allowed: allowed[index], DecisionID: fmt.Sprintf("decision-directory-%03d", index),
			RequestID: request.RequestID, RequestTags: mapped.RequestTags, ResourceTags: mapped.ResourceTags,
		}
	}
	return port.AuthorizationBatch{TenantID: "tenant-a", Subject: lifecycleRequester(), Items: items}
}

func lifecycleRequester() paasv1.SubjectRef {
	return paasv1.SubjectRef{Type: paasv1.SubjectUser, ID: "user-a"}
}

func lifecycleSpec(configurationRevisionID paasv1.ResourceID) paasv1.DeploymentSpec {
	return paasv1.DeploymentSpec{
		ApplicationRevisionID: "revision-a",
		PlacementPolicyID:     "policy-a",
		DesiredState:          paasv1.DeploymentDesiredRunning,
		Components: []paasv1.DeploymentComponent{{
			Name:     "api",
			Replicas: 1,
			Bindings: []paasv1.ComponentBinding{
				{Name: "settings", ConfigurationRevisionID: configurationRevisionID},
				{
					Name: "credential",
					SecretVersion: &paasv1.SecretVersionReference{
						SecretID: "database-password",
						Version:  "version-1",
					},
				},
			},
		}},
	}
}

func lifecycleRevision() paasv1.ApplicationRevision {
	return paasv1.ApplicationRevision{
		APIVersion: paasv1.APIVersion,
		Kind:       "ApplicationRevision",
		Metadata:   lifecycleMetadata("revision-a", "revision-a", 1, true),
		Spec: paasv1.ApplicationRevisionSpec{
			ApplicationID: "application-a",
			Revision:      "revision-a",
			ContentDigest: lifecycleDigest('a'),
			Components: []paasv1.ApplicationRevisionComponent{{
				Name: "api",
				Artifact: paasv1.ArtifactRef{
					Kind:    paasv1.ArtifactOCIImage,
					Locator: "registry.example.invalid/application/api",
					Digest:  lifecycleDigest('b'),
				},
				Resources: paasv1.ResourceRequirements{
					CPUMillis:   250,
					MemoryBytes: 64 * 1024 * 1024,
				},
				Inputs: []paasv1.ComponentInput{
					{
						Name:      "settings",
						Kind:      paasv1.InputConfiguration,
						Injection: paasv1.InjectionEnvironment,
						Required:  true,
					},
					{
						Name:      "credential",
						Kind:      paasv1.InputSecret,
						Injection: paasv1.InjectionFile,
						Required:  true,
					},
				},
			}},
		},
	}
}

func lifecyclePolicy() paasv1.PlacementPolicy {
	return paasv1.PlacementPolicy{
		APIVersion: paasv1.APIVersion,
		Kind:       "PlacementPolicy",
		Metadata:   lifecycleMetadata("policy-a", "policy-a", 1, false),
		Spec: paasv1.PlacementPolicySpec{
			RequiredIsolationGuarantee: paasv1.IsolationWorkload,
			EligibleExecutionPoolIDs:   []paasv1.ResourceID{"pool-a"},
			Strategy:                   paasv1.PlacementFirstFit,
		},
	}
}

func lifecycleReadyDeployment() paasv1.Deployment {
	return paasv1.Deployment{
		APIVersion: paasv1.APIVersion,
		Kind:       "Deployment",
		Metadata:   lifecycleMetadata("deployment-a", "deployment-a", 3, false),
		Generation: 2,
		Spec:       lifecycleSpec("config-revision-a"),
		Status: paasv1.DeploymentStatus{
			Phase:                         paasv1.DeploymentReady,
			ObservedGeneration:            2,
			PlacementDecisionID:           "placement-a",
			CurrentOperationID:            "operation-ready",
			ObservedApplicationRevisionID: "revision-a",
			ReadyComponents:               1,
			ObservedAt:                    lifecycleTime.Add(-time.Minute),
		},
	}
}

func lifecycleMetadata(
	id paasv1.ResourceID,
	name string,
	resourceVersion uint64,
	immutable bool,
) paasv1.ResourceMetadata {
	createdAt := lifecycleTime.Add(-time.Hour)
	updatedAt := lifecycleTime.Add(-time.Minute)
	if immutable {
		updatedAt = createdAt
	}
	return paasv1.ResourceMetadata{
		ID:   id,
		Name: name,
		Scope: paasv1.ResourceScope{
			Kind:     paasv1.AuthorityTenant,
			TenantID: "tenant-a",
		},
		ResourceVersion: resourceVersion,
		CreatedAt:       createdAt,
		UpdatedAt:       updatedAt,
	}
}

func lifecycleDigest(character byte) string {
	return "sha256:" + strings.Repeat(string(character), 64)
}
