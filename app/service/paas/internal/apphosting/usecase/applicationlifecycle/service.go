package applicationlifecycle

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	paasv1 "github.com/xiak/matrix/api/paas/v1"
	"github.com/xiak/matrix/app/service/paas/internal/apphosting/domain"
	"github.com/xiak/matrix/app/service/paas/internal/apphosting/port"
	"github.com/xiak/matrix/app/service/paas/internal/audit"
)

const maxResourceVersion = uint64(9007199254740991)

type mutation struct {
	delivery                *deliveryIntent
	release                 *ReleaseArtifactCommand
	authorization           port.Authorization
	deploymentID            paasv1.ResourceID
	name                    string
	spec                    paasv1.DeploymentSpec
	sourceGeneration        uint64
	expectedResourceVersion uint64
	idempotencyKey          string
	kind                    string
}

type requestIdentity struct {
	Kind                    string            `json:"kind"`
	DeploymentID            paasv1.ResourceID `json:"deploymentId"`
	Name                    string            `json:"name,omitempty"`
	ExpectedResourceVersion uint64            `json:"expectedResourceVersion"`
	SourceGeneration        uint64            `json:"sourceGeneration,omitempty"`
	SpecContentDigest       string            `json:"specContentDigest"`
}

type idempotencyIdentity struct {
	TenantID       paasv1.TenantID              `json:"tenantId"`
	SubjectType    paasv1.SubjectType           `json:"subjectType"`
	SubjectID      string                       `json:"subjectId"`
	CommandKind    string                       `json:"commandKind"`
	TargetID       paasv1.ResourceID            `json:"targetId"`
	IdempotencyKey string                       `json:"idempotencyKey"`
	RoleSession    *paasv1.RoleSessionReference `json:"roleSession,omitempty"`
	AccessKeyID    string                       `json:"accessKeyId,omitempty"`
}

func NewUsecase(repository Repository, config Config) (*Usecase, error) {
	if repository == nil {
		return nil, errors.New("application lifecycle repository is required")
	}
	if config.MaxTransactionAttempts < 1 || config.MaxTransactionAttempts > 10 {
		return nil, errors.New("maximum transaction attempts must be between 1 and 10")
	}
	return &Usecase{repository: repository, config: config}, nil
}

func (usecase *Usecase) Submit(ctx context.Context, command SubmitCommand) (Result, error) {
	if err := validateSubmitCommand(command); err != nil {
		return Result{}, fmt.Errorf("%w: %v", ErrInvalidArgument, err)
	}
	return usecase.execute(ctx, mutation{
		authorization:           command.Authorization,
		deploymentID:            command.DeploymentID,
		name:                    command.Name,
		spec:                    command.Spec,
		expectedResourceVersion: command.ExpectedResourceVersion,
		idempotencyKey:          command.IdempotencyKey,
		kind:                    "SUBMIT_DEPLOYMENT",
	})
}

// ReleaseArtifact uses both decisions in the same tenant transaction. Neither
// component inputs nor deployment policy can be supplied by the delivery agent.
func (usecase *Usecase) ReleaseArtifact(ctx context.Context, c ReleaseArtifactCommand) (Result, error) {
	a, b := c.Authorization, c.RevisionAuthorization
	if validateCommandIdentity(a, c.DeploymentID, c.IdempotencyKey) != nil || port.ValidateAuthorization(b) != nil ||
		a.InstallationID != b.InstallationID || a.TenantID != b.TenantID || !a.Subject.Equal(b.Subject) || a.DecisionID == b.DecisionID ||
		c.ExpectedResourceVersion == 0 || c.ExpectedResourceVersion > maxResourceVersion || domain.ValidateRelease(c.Request) != nil {
		return Result{}, ErrInvalidArgument
	}
	return usecase.execute(ctx, mutation{authorization: a, deploymentID: c.DeploymentID, expectedResourceVersion: c.ExpectedResourceVersion,
		idempotencyKey: c.IdempotencyKey, kind: "RELEASE_ARTIFACT", release: &c})
}

func (usecase *Usecase) Rollback(ctx context.Context, command RollbackCommand) (Result, error) {
	if err := validateRollbackCommand(command); err != nil {
		return Result{}, fmt.Errorf("%w: %v", ErrInvalidArgument, err)
	}
	return usecase.execute(ctx, mutation{
		authorization:           command.Authorization,
		deploymentID:            command.DeploymentID,
		sourceGeneration:        command.SourceGeneration,
		expectedResourceVersion: command.ExpectedResourceVersion,
		idempotencyKey:          command.IdempotencyKey,
		kind:                    "ROLLBACK_DEPLOYMENT",
	})
}

func (usecase *Usecase) execute(ctx context.Context, command mutation) (Result, error) {
	if usecase == nil || usecase.repository == nil {
		return Result{}, errors.New("application lifecycle use case is nil")
	}
	if ctx == nil {
		return Result{}, errors.New("application lifecycle context is nil")
	}
	fingerprint, err := idempotencyFingerprint(command)
	if err != nil {
		return Result{}, err
	}

	run := usecase.repository.WithinTransaction
	if command.delivery != nil && command.delivery.request.Mode == "LOOKUP" {
		run = usecase.repository.WithinReadOnlyTransaction
	}
	var result Result
	var transactionErr error
	for attempt := 0; attempt < usecase.config.MaxTransactionAttempts; attempt++ {
		result = Result{}
		transactionErr = run(
			ctx,
			command.authorization.TenantID,
			func(transactionContext context.Context, transaction Transaction) error {
				var err error
				result, err = usecase.executeInTransaction(
					transactionContext,
					transaction,
					command,
					fingerprint,
				)
				return err
			},
		)
		if transactionErr == nil {
			return result, nil
		}
		if !errors.Is(transactionErr, ErrRetryableTransaction) {
			return Result{}, transactionErr
		}
		if err := ctx.Err(); err != nil {
			return Result{}, err
		}
	}
	return Result{}, fmt.Errorf("application lifecycle transaction attempts exhausted: %w", transactionErr)
}

func (usecase *Usecase) executeInTransaction(
	ctx context.Context,
	transaction Transaction,
	command mutation,
	fingerprint string,
) (Result, error) {
	if transaction == nil {
		return Result{}, errors.New("application lifecycle transaction is nil")
	}
	current, found, err := transaction.LoadDeployment(ctx, command.deploymentID)
	if err != nil {
		return Result{}, err
	}

	spec := command.spec
	if command.kind == "ROLLBACK_DEPLOYMENT" {
		source, err := transaction.LoadAcceptedGeneration(
			ctx,
			command.deploymentID,
			command.sourceGeneration,
		)
		if err != nil {
			return Result{}, err
		}
		spec = source.Spec
	}
	requestDigest, err := mutationRequestDigest(command, spec)
	if err != nil {
		return Result{}, err
	}
	storedOperation, replayed, err := transaction.FindOperationByFingerprint(ctx, fingerprint)
	if err != nil {
		return Result{}, err
	}
	if replayed {
		if storedOperation.RequestDigest != requestDigest ||
			storedOperation.Target.ID != command.deploymentID {
			return Result{}, ErrIdempotencyConflict
		}
		generation, err := transaction.LoadGenerationByOperation(ctx, storedOperation.ID)
		if err != nil {
			return Result{}, err
		}
		deployment, deploymentFound, err := transaction.LoadDeployment(ctx, command.deploymentID)
		if err != nil {
			return Result{}, err
		}
		if !deploymentFound {
			return Result{}, ErrNotFound
		}
		return Result{
			Deployment: deployment,
			Generation: generation,
			Operation:  storedOperation,
			Replayed:   true,
		}, nil
	}
	if i := command.delivery; i != nil {
		if i.request.Mode != "APPLY" {
			return Result{}, ErrDeliveryAbsent
		}
		if !found || !matchesTarget(i.grant.Scope, current) || !time.Now().Before(i.until) || i.grant.Purpose == paasv1.DeliveryRollback && spec.ApplicationRevisionID != i.grant.Scope.SourceRevisionID {
			return Result{}, ErrResourceVersionConflict
		}
	}
	if usecase.config.SalesClosed && (!found || spec.DesiredState != paasv1.DeploymentDesiredStopped) {
		return Result{}, ErrSalesClosed
	}
	if command.kind == "ROLLBACK_DEPLOYMENT" &&
		spec.DesiredState != paasv1.DeploymentDesiredRunning {
		return Result{}, errors.New("rollback source must have RUNNING desired state")
	}

	if command.expectedResourceVersion == 0 {
		if found {
			return Result{}, ErrResourceVersionConflict
		}
	} else if !found || current.Metadata.ResourceVersion != command.expectedResourceVersion {
		return Result{}, ErrResourceVersionConflict
	}
	if found && containsActivePhase(current.Status.Phase) {
		return Result{}, ErrOperationInProgress
	}
	if command.release != nil {
		previous, err := transaction.LoadApplicationRevision(ctx, current.Spec.ApplicationRevisionID)
		if err != nil {
			return Result{}, err
		}
		req, err := domain.DeriveRelease(current, previous, command.release.Request, fingerprint)
		if err != nil {
			return Result{}, ErrResourceVersionConflict
		}
		creation := revisionCreation(CreateApplicationRevisionCommand{Authorization: command.release.RevisionAuthorization, IdempotencyKey: "release-" + fingerprint[7:], Request: req})
		if err := validateResourceCreation(creation); err != nil {
			return Result{}, ErrInvalidArgument
		}
		identity, err := resourceCreationFingerprint(creation)
		if err != nil {
			return Result{}, err
		}
		digest, err := resourceCreationRequestDigest(creation)
		if err != nil {
			return Result{}, err
		}
		if _, _, err := persistResource(ctx, transaction, creation, identity, digest); err != nil {
			return Result{}, err
		}
		spec = current.Spec
		spec.ApplicationRevisionID = req.ID
	}
	if !found && spec.DesiredState == paasv1.DeploymentDesiredStopped {
		return Result{}, errors.New("a new Deployment must start in RUNNING desired state")
	}
	if found && spec.DesiredState == paasv1.DeploymentDesiredStopped {
		stopSpec := current.Spec
		stopSpec.DesiredState = paasv1.DeploymentDesiredStopped
		if paasv1.DeploymentSpecContentDigest(spec) !=
			paasv1.DeploymentSpecContentDigest(stopSpec) {
			return Result{}, errors.New("stop can only change Deployment desiredState")
		}
	}
	if command.kind == "ROLLBACK_DEPLOYMENT" &&
		(!found || command.sourceGeneration >= current.Generation) {
		return Result{}, errors.New("rollback source must be an earlier accepted generation")
	}
	if found &&
		(current.Metadata.ResourceVersion >= maxResourceVersion ||
			current.Generation >= maxResourceVersion) {
		return Result{}, ErrResourceVersionConflict
	}

	revision, err := transaction.LoadApplicationRevision(ctx, spec.ApplicationRevisionID)
	if err != nil {
		return Result{}, err
	}
	if _, err := transaction.LoadPlacementPolicy(ctx, spec.PlacementPolicyID); err != nil {
		return Result{}, err
	}
	if err := transaction.ValidateConfigurationBindings(ctx, spec, revision.Spec.ApplicationID); err != nil {
		return Result{}, err
	}
	if found && command.kind != "ROLLBACK_DEPLOYMENT" &&
		paasv1.DeploymentSpecContentDigest(spec) == paasv1.DeploymentSpecContentDigest(current.Spec) {
		return Result{}, ErrNoDesiredChange
	}

	transactionTime, err := transaction.TransactionTime(ctx)
	if err != nil {
		return Result{}, err
	}
	operationID := operationIDFromFingerprint(fingerprint)
	action := operationAction(command, found, spec)
	operation := paasv1.Operation{
		APIVersion: paasv1.APIVersion,
		Kind:       "Operation",
		ID:         operationID,
		Scope: paasv1.ResourceScope{
			Kind:     paasv1.AuthorityTenant,
			TenantID: command.authorization.TenantID,
		},
		Action:                 action,
		Target:                 paasv1.ResourceRef{Kind: "Deployment", ID: command.deploymentID},
		RequestedBy:            command.authorization.Subject,
		IdempotencyFingerprint: fingerprint,
		RequestDigest:          requestDigest,
		State:                  paasv1.OperationAccepted,
		Attempt:                1,
		CreatedAt:              transactionTime,
		UpdatedAt:              transactionTime,
	}

	deployment := newDeployment(command, current, found, spec, operationID, transactionTime)
	if err := paasv1.ValidateDeploymentAgainstRevision(deployment, revision); err != nil {
		return Result{}, fmt.Errorf("invalid Deployment mutation: %w", err)
	}
	generation := paasv1.DeploymentGeneration{
		APIVersion:           paasv1.APIVersion,
		Kind:                 "DeploymentGeneration",
		Scope:                deployment.Metadata.Scope,
		DeploymentID:         deployment.Metadata.ID,
		Generation:           deployment.Generation,
		Spec:                 deployment.Spec,
		CreatedByOperationID: operation.ID,
		CreatedAt:            transactionTime,
	}
	generation.ContentDigest = paasv1.DeploymentSpecContentDigest(generation.Spec)
	if err := paasv1.ValidateDeploymentGenerationAgainstRevision(generation, revision); err != nil {
		return Result{}, fmt.Errorf("invalid DeploymentGeneration mutation: %w", err)
	}
	if err := paasv1.ValidateOperation(operation); err != nil {
		return Result{}, fmt.Errorf("invalid Operation mutation: %w", err)
	}
	auditEvent, err := auditEventForOperation(command.authorization, operation, transactionTime)
	if err != nil {
		return Result{}, err
	}
	if err := transaction.SubmitDeployment(ctx, Submission{
		ExpectedResourceVersion: command.expectedResourceVersion,
		Deployment:              deployment,
		Generation:              generation,
		Operation:               operation,
		AuditEvent:              auditEvent,
	}); err != nil {
		return Result{}, err
	}
	if i := command.delivery; i != nil {
		fence, ok := transaction.(deliveryFence)
		if !ok || !i.authorizedReceipt(operation, generation) || ctx.Err() != nil || !time.Now().Before(i.until) {
			return Result{}, port.ErrPermissionDenied
		}
		if e := fence.ConfirmDelivery(ctx, i.grant, i.request.Probe.BindingID, i.until); e != nil {
			return Result{}, e
		}
	}
	return Result{Deployment: deployment, Generation: generation, Operation: operation}, nil
}

func newDeployment(
	command mutation,
	current paasv1.Deployment,
	found bool,
	spec paasv1.DeploymentSpec,
	operationID paasv1.OperationID,
	transactionTime time.Time,
) paasv1.Deployment {
	if !found {
		return paasv1.Deployment{
			APIVersion: paasv1.APIVersion,
			Kind:       "Deployment",
			Metadata: paasv1.ResourceMetadata{
				ID: command.deploymentID, Name: command.name,
				Scope:           paasv1.ResourceScope{Kind: paasv1.AuthorityTenant, TenantID: command.authorization.TenantID},
				ResourceVersion: 1, CreatedAt: transactionTime, UpdatedAt: transactionTime,
			},
			Generation: 1,
			Spec:       spec,
			Status: paasv1.DeploymentStatus{
				Phase: paasv1.DeploymentPending, ObservedGeneration: 0,
				CurrentOperationID: operationID, ReadyComponents: 0, ObservedAt: transactionTime,
			},
		}
	}
	metadata := current.Metadata
	metadata.ResourceVersion++
	metadata.UpdatedAt = transactionTime
	status := current.Status
	status.Phase = paasv1.DeploymentPending
	status.CurrentOperationID = operationID
	return paasv1.Deployment{
		APIVersion: paasv1.APIVersion,
		Kind:       "Deployment",
		Metadata:   metadata,
		Generation: current.Generation + 1,
		Spec:       spec,
		Status:     status,
	}
}

func operationAction(command mutation, found bool, spec paasv1.DeploymentSpec) paasv1.OperationAction {
	if command.kind == "ROLLBACK_DEPLOYMENT" {
		return paasv1.OperationRollback
	}
	if !found {
		return paasv1.OperationDeploy
	}
	if spec.DesiredState == paasv1.DeploymentDesiredStopped {
		return paasv1.OperationStop
	}
	return paasv1.OperationUpdate
}

func idempotencyFingerprint(command mutation) (string, error) {
	if command.delivery != nil {
		return command.delivery.fingerprint(), nil
	}
	encoded, err := json.Marshal(idempotencyIdentity{
		TenantID: command.authorization.TenantID, SubjectType: command.authorization.Subject.Type,
		SubjectID: command.authorization.Subject.ID, CommandKind: command.kind,
		TargetID: command.deploymentID, IdempotencyKey: command.idempotencyKey,
		RoleSession: command.authorization.Subject.RoleSession,
		AccessKeyID: command.authorization.Subject.AccessKeyID,
	})
	if err != nil {
		return "", fmt.Errorf("encode idempotency identity: %w", err)
	}
	return domain.DigestPayload(encoded), nil
}

func mutationRequestDigest(command mutation, spec paasv1.DeploymentSpec) (string, error) {
	if command.release != nil {
		raw, err := json.Marshal(struct {
			DeploymentID            paasv1.ResourceID
			ExpectedResourceVersion uint64
			Request                 paasv1.ReleaseArtifactRequest
		}{command.deploymentID, command.expectedResourceVersion, command.release.Request})
		if err != nil {
			return "", err
		}
		return domain.DigestPayload(raw), nil
	}
	encoded, err := json.Marshal(requestIdentity{
		Kind: command.kind, DeploymentID: command.deploymentID, Name: command.name,
		ExpectedResourceVersion: command.expectedResourceVersion,
		SourceGeneration:        command.sourceGeneration,
		SpecContentDigest:       paasv1.DeploymentSpecContentDigest(spec),
	})
	if err != nil {
		return "", fmt.Errorf("encode deployment mutation identity: %w", err)
	}
	return domain.DigestPayload(encoded), nil
}

func operationIDFromFingerprint(fingerprint string) paasv1.OperationID {
	digest := sha256.Sum256([]byte(fingerprint))
	return paasv1.OperationID("operation-" + hex.EncodeToString(digest[:]))
}

func validateSubmitCommand(command SubmitCommand) error {
	var problems []error
	problems = append(problems,
		validateCommandIdentity(command.Authorization, command.DeploymentID, command.IdempotencyKey),
	)
	if command.ExpectedResourceVersion > maxResourceVersion {
		problems = append(problems, errors.New("expected resource version exceeds the v1 contract"))
	}
	if command.ExpectedResourceVersion == 0 && command.Name == "" {
		problems = append(problems, errors.New("new Deployment name is required"))
	}
	if command.ExpectedResourceVersion > 0 && command.Name != "" {
		problems = append(problems, errors.New("Deployment update cannot rename the resource"))
	}
	return errors.Join(problems...)
}

func validateRollbackCommand(command RollbackCommand) error {
	var problems []error
	problems = append(problems,
		validateCommandIdentity(command.Authorization, command.DeploymentID, command.IdempotencyKey),
	)
	if command.SourceGeneration == 0 || command.SourceGeneration > maxResourceVersion {
		problems = append(problems, errors.New("rollback source generation is invalid"))
	}
	if command.ExpectedResourceVersion == 0 || command.ExpectedResourceVersion > maxResourceVersion {
		problems = append(problems, errors.New("rollback requires a valid expected resource version"))
	}
	return errors.Join(problems...)
}

func validateCommandIdentity(
	authorization port.Authorization,
	deploymentID paasv1.ResourceID,
	idempotencyKey string,
) error {
	var problems []error
	problems = append(problems,
		port.ValidateAuthorization(authorization),
		paasv1.ValidateID("deploymentId", string(deploymentID)),
		paasv1.ValidateSafeExternalText("Idempotency-Key", idempotencyKey, 128, true),
	)
	return errors.Join(problems...)
}

func auditEventForOperation(
	authorization port.Authorization,
	operation paasv1.Operation,
	occurredAt time.Time,
) (audit.Event, error) {
	action := ""
	result := audit.Accepted
	switch operation.Action {
	case paasv1.OperationCreateApplication:
		action, result = audit.ApplicationCreated, audit.Succeeded
	case paasv1.OperationSetApplicationLabel:
		action, result = audit.ApplicationLabelUpdated, audit.Succeeded
	case paasv1.OperationDeleteApplicationLabel:
		action, result = audit.ApplicationLabelDeleted, audit.Succeeded
	case paasv1.OperationCreateConfiguration:
		action, result = audit.ConfigurationCreated, audit.Succeeded
	case paasv1.OperationCreateConfigurationRevision:
		action, result = audit.ConfigurationRevisionCreated, audit.Succeeded
	case paasv1.OperationCreateApplicationRevision:
		action, result = audit.ApplicationRevisionCreated, audit.Succeeded
	case paasv1.OperationDeploy:
		action = audit.DeploymentCreated
	case paasv1.OperationUpdate:
		action = audit.DeploymentUpdated
	case paasv1.OperationStop:
		action = audit.DeploymentStopped
	case paasv1.OperationRollback:
		action = audit.DeploymentRolledBack
	default:
		return audit.Event{}, fmt.Errorf("Operation action %q has no Audit contract", operation.Action)
	}
	digest := sha256.Sum256([]byte("matrix-paas-audit-event-v1\x00" + string(operation.ID)))
	event := audit.Event{
		SchemaVersion: "v1",
		EventID:       "audit-" + hex.EncodeToString(digest[:]),
		TenantID:      authorization.TenantID,
		Actor:         authorization.Subject,
		IAMDecisionID: authorization.DecisionID,
		Action:        action,
		Target:        operation.Target,
		OperationID:   operation.ID,
		RequestDigest: operation.RequestDigest,
		Result:        result,
		RequestID:     authorization.RequestID,
		AuditID:       authorization.AuditID,
		TraceParent:   authorization.TraceParent,
		OccurredAt:    occurredAt,
	}
	if err := audit.ValidateEvent(event); err != nil {
		return audit.Event{}, fmt.Errorf("invalid Audit event: %w", err)
	}
	return event, nil
}

func containsActivePhase(phase paasv1.DeploymentPhase) bool {
	return phase == paasv1.DeploymentPending ||
		phase == paasv1.DeploymentPlacing ||
		phase == paasv1.DeploymentApplying ||
		phase == paasv1.DeploymentStopping
}
