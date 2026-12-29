package runcontrol

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	auditv1 "github.com/xiak/matrix/api/audit/v1"
	devopsv1 "github.com/xiak/matrix/api/devops/v1"
	iamv1 "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/runaudit"
)

func (service *Service) Get(ctx context.Context, query GetQuery) (devopsv1.PipelineRun, error) {
	if service == nil || service.repository == nil {
		return devopsv1.PipelineRun{}, errors.New("PipelineRun control service is nil")
	}
	if ctx == nil {
		return devopsv1.PipelineRun{}, errors.New("PipelineRun read context is nil")
	}
	if err := errors.Join(
		devopsv1.ValidatePipelineRunID("runId", query.RunID),
		port.ValidateAuthorizationForRequest(
			query.Authorization, iamv1.ActionDevOpsRunRead, iamv1.ResourcePipelineRun, query.RunID,
		),
	); err != nil {
		return devopsv1.PipelineRun{}, formatInvalid(err)
	}
	var result devopsv1.PipelineRun
	err := service.retry(ctx, query.Authorization.TenantID, func(txCtx context.Context, tx Transaction) error {
		value, found, err := tx.LoadPipelineRun(txCtx, query.RunID)
		if err != nil {
			return err
		}
		if !found {
			return ErrNotFound
		}
		result = value
		return nil
	})
	return result, err
}

func (service *Service) Logs(ctx context.Context, query LogQuery) (devopsv1.PipelineRunLogPage, error) {
	snapshot, err := service.readLogs(ctx, query, nil)
	return snapshot.Page, err
}

// LogSnapshot couples the MR state and the audited page in one database snapshot.
// An empty last page cannot race a transition to a terminal state.
type LogSnapshot struct {
	Page   devopsv1.PipelineRunLogPage
	Status devopsv1.PipelineRunStatus
	// A settled VERIFY node cannot append another batch, even while its
	// sibling is running. Neither an empty page nor a preview settles it.
	NodeClosed bool
}

func (service *Service) ObserveLogs(ctx context.Context, query LogQuery, runRead port.Authorization) (LogSnapshot, error) {
	if port.ValidateAuthorizationForRequest(runRead, iamv1.ActionDevOpsRunRead, iamv1.ResourcePipelineRun, query.RunID) != nil ||
		runRead.TenantID != query.Authorization.TenantID || runRead.Subject != query.Authorization.Subject ||
		runRead.RequestID != query.Authorization.RequestID || runRead.CorrelationID != query.Authorization.CorrelationID ||
		runRead.TraceParent != query.Authorization.TraceParent {
		return LogSnapshot{}, ErrInvalidArgument
	}
	return service.readLogs(ctx, query, &runRead)
}

func (service *Service) readLogs(ctx context.Context, query LogQuery, runRead *port.Authorization) (LogSnapshot, error) {
	if service == nil || service.repository == nil {
		return LogSnapshot{}, errors.New("PipelineRun control service is nil")
	}
	if ctx == nil {
		return LogSnapshot{}, errors.New("PipelineRun log read context is nil")
	}
	if err := errors.Join(
		devopsv1.ValidatePipelineRunID("runId", query.RunID),
		port.ValidateAuthorizationForRequest(
			query.Authorization, iamv1.ActionDevOpsLogRead, iamv1.ResourcePipelineRun, query.RunID,
		),
		validateLogCursor(query.AfterSequence),
		devopsv1.ValidateVerificationLogNode(query.Node),
	); err != nil {
		return LogSnapshot{}, formatInvalid(err)
	}

	var result LogSnapshot
	err := service.retry(ctx, query.Authorization.TenantID, func(txCtx context.Context, tx Transaction) error {
		if runRead != nil {
			run, found, err := tx.LoadPipelineRun(txCtx, query.RunID)
			if err != nil {
				return err
			}
			if !found {
				return ErrNotFound
			}
			if run.ID != query.RunID || run.Scope.TenantID != runRead.TenantID || devopsv1.ValidatePipelineRun(run) != nil {
				return errors.New("stored PipelineRun differs from the requested log stream")
			}
			result.Status = run.Status
		}
		now, err := tx.TransactionTime(txCtx)
		if err != nil {
			return err
		}
		operation := newLogReadOperation(query, now, runRead != nil && query.Node != nil)
		submission := LogReadSubmission{
			Operation: operation, AuditEvent: newLogReadEvent(operation),
		}
		if err := ValidateLogReadSubmission(submission); err != nil {
			return fmt.Errorf("invalid PipelineRun log read submission: %w", err)
		}
		stored, found, err := tx.ReadPipelineRunLogs(
			txCtx, query.RunID, query.AfterSequence, submission,
		)
		if err != nil {
			return err
		}
		if !found {
			return ErrNotFound
		}
		page := stored.Page
		if stored.NodeClosed && !operation.FollowNode || devopsv1.ValidatePipelineRunLogPage(page) != nil ||
			(page.Node == nil) != (query.Node == nil) || (query.Node != nil && *page.Node != *query.Node) ||
			page.RunID != query.RunID || page.AfterSequence != query.AfterSequence ||
			!page.ReadAt.Equal(now) {
			return errors.New("stored PipelineRun log page is invalid")
		}
		result.Page, result.NodeClosed = page, stored.NodeClosed
		return nil
	})
	if err != nil {
		return LogSnapshot{}, err
	}
	return result, nil
}

func (service *Service) Cancel(ctx context.Context, command CancelCommand) (Result, error) {
	if service == nil || service.repository == nil {
		return Result{}, errors.New("PipelineRun control service is nil")
	}
	if ctx == nil {
		return Result{}, errors.New("PipelineRun cancellation context is nil")
	}
	if err := errors.Join(
		devopsv1.ValidatePipelineRunID("runId", command.RunID),
		port.ValidateAuthorizationForRequest(
			command.Authorization, iamv1.ActionDevOpsRunCancel, iamv1.ResourcePipelineRun, command.RunID,
		),
		validateExpectedVersion(command.ExpectedResourceVersion),
		validateIdempotencyKey(command.IdempotencyKey),
	); err != nil {
		return Result{}, formatInvalid(err)
	}
	fingerprint, err := digestJSON(struct {
		TenantID       devopsv1.TenantID   `json:"tenantId"`
		Subject        devopsv1.SubjectRef `json:"subject"`
		Kind           string              `json:"kind"`
		TargetID       devopsv1.ResourceID `json:"targetId"`
		IdempotencyKey string              `json:"idempotencyKey"`
	}{command.Authorization.TenantID, command.Authorization.Subject, cancellationKind, command.RunID, command.IdempotencyKey})
	if err != nil {
		return Result{}, err
	}
	requestDigest, err := digestJSON(struct {
		Kind                    string              `json:"kind"`
		RunID                   devopsv1.ResourceID `json:"runId"`
		ExpectedResourceVersion uint64              `json:"expectedResourceVersion"`
	}{cancellationKind, command.RunID, command.ExpectedResourceVersion})
	if err != nil {
		return Result{}, err
	}

	var result Result
	err = service.retry(ctx, command.Authorization.TenantID, func(txCtx context.Context, tx Transaction) error {
		stored, found, err := tx.FindCancellation(txCtx, fingerprint)
		if err != nil {
			return err
		}
		if found {
			if err := ValidateStoredCancellation(stored); err != nil {
				return fmt.Errorf("validate stored PipelineRun cancellation: %w", err)
			}
			operation := stored.Operation
			if operation.RunID != command.RunID || operation.RequestedBy != command.Authorization.Subject ||
				operation.IAMAction != command.Authorization.Action || operation.IAMResource != command.Authorization.Resource ||
				operation.ExpectedResourceVersion != command.ExpectedResourceVersion ||
				operation.RequestDigest != requestDigest {
				return ErrIdempotencyConflict
			}
			result = Result{Value: stored.Result, Replayed: true}
			return nil
		}
		now, err := tx.TransactionTime(txCtx)
		if err != nil {
			return err
		}
		current, effectMayExist, found, err := tx.LockPipelineRunForCancellation(txCtx, command.RunID)
		if err != nil {
			return err
		}
		if !found {
			return ErrNotFound
		}
		cancelled, err := domain.RequestPipelineRunCancellation(
			current, command.ExpectedResourceVersion, effectMayExist, now,
		)
		if err != nil {
			return mapDomainError(err)
		}
		operation := CancellationOperation{
			SchemaVersion: "v1", ID: operationID(fingerprint),
			TenantID: command.Authorization.TenantID, Kind: cancellationKind,
			CommandTargetID: command.RunID, RunID: command.RunID,
			RequestedBy: command.Authorization.Subject, IAMDecisionID: command.Authorization.DecisionID,
			IAMAction: command.Authorization.Action, IAMResource: command.Authorization.Resource,
			ExpectedResourceVersion: command.ExpectedResourceVersion,
			IdempotencyFingerprint:  fingerprint, RequestDigest: requestDigest,
			ResultKind: cancellationResultKind,
			Target:     auditv1.TargetReference{Kind: auditv1.TargetPipelineRun, ID: string(command.RunID)},
			RequestID:  command.Authorization.RequestID, CorrelationID: command.Authorization.CorrelationID,
			TraceParent: command.Authorization.TraceParent, CreatedAt: now,
		}
		cancellationEvent := newCancellationEvent(operation)
		submission := Submission{Operation: operation, Result: cancelled, CancellationEvent: cancellationEvent}
		if cancelled.Status.CompletedAt != nil {
			terminal, err := runaudit.NewTerminalEvent(
				cancelled, command.Authorization.RequestID, runaudit.ControlActorID,
			)
			if err != nil {
				return err
			}
			submission.TerminalEvent = &terminal
		}
		if err := ValidateSubmission(submission); err != nil {
			return fmt.Errorf("invalid PipelineRun cancellation submission: %w", err)
		}
		if err := tx.CommitPipelineRunCancellation(
			txCtx, command.ExpectedResourceVersion, submission,
		); err != nil {
			return err
		}
		result = Result{Value: cancelled}
		return nil
	})
	return result, err
}

func (service *Service) Replay(ctx context.Context, command ReplayCommand) (Result, error) {
	if service == nil || service.repository == nil {
		return Result{}, errors.New("PipelineRun control service is nil")
	}
	if ctx == nil {
		return Result{}, errors.New("PipelineRun replay context is nil")
	}
	if err := errors.Join(
		devopsv1.ValidatePipelineRunID("sourceRunId", command.SourceRunID),
		port.ValidateAuthorizationForRequest(
			command.Authorization, iamv1.ActionDevOpsRunReplay,
			iamv1.ResourcePipelineRun, command.SourceRunID,
		),
		validateExpectedVersion(command.ExpectedResourceVersion),
		validateIdempotencyKey(command.IdempotencyKey),
	); err != nil {
		return Result{}, formatInvalid(err)
	}
	fingerprint, err := digestJSON(struct {
		TenantID       devopsv1.TenantID   `json:"tenantId"`
		Subject        devopsv1.SubjectRef `json:"subject"`
		Kind           string              `json:"kind"`
		SourceRunID    devopsv1.ResourceID `json:"sourceRunId"`
		IdempotencyKey string              `json:"idempotencyKey"`
	}{command.Authorization.TenantID, command.Authorization.Subject, replayKind, command.SourceRunID, command.IdempotencyKey})
	if err != nil {
		return Result{}, err
	}
	requestDigest, err := digestJSON(struct {
		Kind                    string              `json:"kind"`
		SourceRunID             devopsv1.ResourceID `json:"sourceRunId"`
		ExpectedResourceVersion uint64              `json:"expectedResourceVersion"`
	}{replayKind, command.SourceRunID, command.ExpectedResourceVersion})
	if err != nil {
		return Result{}, err
	}

	var result Result
	err = service.retry(ctx, command.Authorization.TenantID, func(txCtx context.Context, tx Transaction) error {
		stored, found, err := tx.FindReplay(txCtx, fingerprint)
		if err != nil {
			return err
		}
		if found {
			if err := ValidateStoredReplay(stored); err != nil {
				return fmt.Errorf("validate stored PipelineRun replay: %w", err)
			}
			operation := stored.Operation
			if operation.SourceRunID != command.SourceRunID ||
				operation.RequestedBy != command.Authorization.Subject ||
				operation.IAMAction != command.Authorization.Action ||
				operation.IAMResource != command.Authorization.Resource ||
				operation.ExpectedResourceVersion != command.ExpectedResourceVersion ||
				operation.RequestDigest != requestDigest {
				return ErrIdempotencyConflict
			}
			result = Result{Value: stored.Result, Replayed: true}
			return nil
		}

		if service.config.SalesClosed {
			return ErrSalesClosed
		}
		source, replayedAt, found, err := tx.LockPipelineRunForReplay(
			txCtx, command.SourceRunID, command.ExpectedResourceVersion,
		)
		if err != nil {
			return err
		}
		if !found {
			return ErrNotFound
		}
		submission, err := PrepareReplay(command.Authorization, source, replayedAt, fingerprint, requestDigest)
		if err != nil {
			return err
		}
		if err := tx.CommitPipelineRunReplay(
			txCtx, command.ExpectedResourceVersion, submission,
		); err != nil {
			return err
		}
		result = Result{Value: submission.Result}
		return nil
	})
	return result, err
}

// PrepareReplay binds a new run, its audit event and the exact source. The
// caller owns idempotency, the transaction and any workflow return address.
func PrepareReplay(auth port.Authorization, source devopsv1.PipelineRun, replayedAt time.Time, fingerprint, requestDigest string) (ReplaySubmission, error) {
	if err := port.ValidateAuthorizationForRequest(auth, iamv1.ActionDevOpsRunReplay, iamv1.ResourcePipelineRun, source.ID); err != nil || auth.TenantID != source.Scope.TenantID {
		return ReplaySubmission{}, ErrInvalidArgument
	}
	commandID := operationID(fingerprint)
	replayed, err := domain.ReplayPipelineRun(
		source, devopsv1.ResourceID(commandID), auth.Subject, replayedAt,
	)
	if err != nil {
		return ReplaySubmission{}, mapDomainError(err)
	}
	operation := ReplayOperation{
		SchemaVersion: "v1", ID: commandID,
		TenantID: auth.TenantID, Kind: replayKind,
		CommandTargetID: source.ID, SourceRunID: source.ID,
		RequestedBy: auth.Subject, IAMDecisionID: auth.DecisionID,
		IAMAction: auth.Action, IAMResource: auth.Resource,
		ExpectedResourceVersion: source.Status.ResourceVersion,
		IdempotencyFingerprint:  fingerprint, RequestDigest: requestDigest,
		ResultKind: replayResultKind,
		Target:     auditv1.TargetReference{Kind: auditv1.TargetPipelineRun, ID: string(replayed.ID)},
		RequestID:  auth.RequestID, CorrelationID: auth.CorrelationID,
		TraceParent: auth.TraceParent, CreatedAt: replayedAt,
	}
	submission := ReplaySubmission{
		Operation: operation, Result: replayed, AuditEvent: newReplayEvent(operation),
	}
	if err := ValidateReplaySubmission(submission); err != nil {
		return ReplaySubmission{}, fmt.Errorf("invalid PipelineRun replay submission: %w", err)
	}
	return submission, nil
}

func (service *Service) retry(
	ctx context.Context,
	tenantID devopsv1.TenantID,
	work func(context.Context, Transaction) error,
) error {
	var transactionErr error
	for attempt := 0; attempt < service.config.MaxTransactionAttempts; attempt++ {
		transactionErr = service.repository.WithinRunControlTransaction(ctx, tenantID, work)
		if transactionErr == nil || !errors.Is(transactionErr, ErrRetryableTransaction) {
			return transactionErr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	return fmt.Errorf("PipelineRun control transaction attempts exhausted: %w", transactionErr)
}

func newCancellationEvent(operation CancellationOperation) auditv1.Event {
	digest := sha256.Sum256([]byte("matrix-devops-audit-event-v1\x00" + operation.ID))
	return auditv1.Event{
		APIVersion: auditv1.APIVersion, Kind: "AuditEvent",
		EventID:       auditv1.EventID("audit-" + hex.EncodeToString(digest[:])),
		TenantID:      auditv1.TenantID(operation.TenantID),
		Actor:         auditv1.ActorReference{Type: auditv1.ActorType(operation.RequestedBy.Kind), ID: auditv1.ActorID(operation.RequestedBy.ID)},
		IAMDecisionID: auditv1.DecisionID(operation.IAMDecisionID),
		Action:        auditv1.ActionDevOpsPipelineRunCancellationRequested,
		Target:        auditv1.TargetReference{Kind: auditv1.TargetPipelineRun, ID: string(operation.RunID)},
		Result:        auditv1.ResultAccepted,
		RequestDigest: operation.RequestDigest, RequestID: operation.RequestID,
		CorrelationID: operation.CorrelationID, OperationID: auditv1.OperationID(operation.ID),
		TraceParent: operation.TraceParent, OccurredAt: operation.CreatedAt,
	}
}

func newReplayEvent(operation ReplayOperation) auditv1.Event {
	digest := sha256.Sum256([]byte("matrix-devops-audit-event-v1\x00" + operation.ID))
	return auditv1.Event{
		APIVersion: auditv1.APIVersion, Kind: "AuditEvent",
		EventID:       auditv1.EventID("audit-" + hex.EncodeToString(digest[:])),
		TenantID:      auditv1.TenantID(operation.TenantID),
		Actor:         auditv1.ActorReference{Type: auditv1.ActorType(operation.RequestedBy.Kind), ID: auditv1.ActorID(operation.RequestedBy.ID)},
		IAMDecisionID: auditv1.DecisionID(operation.IAMDecisionID),
		Action:        auditv1.ActionDevOpsPipelineRunReplayed,
		Target:        operation.Target,
		Result:        auditv1.ResultAccepted,
		RequestDigest: operation.RequestDigest, RequestID: operation.RequestID,
		CorrelationID: operation.CorrelationID, OperationID: auditv1.OperationID(operation.ID),
		TraceParent: operation.TraceParent, OccurredAt: operation.CreatedAt,
	}
}

func newLogReadOperation(query LogQuery, now time.Time, followNode bool) LogReadOperation {
	operation := LogReadOperation{
		SchemaVersion: "v1", TenantID: query.Authorization.TenantID,
		Kind: logReadKind, RunID: query.RunID, RequestedBy: query.Authorization.Subject,
		IAMDecisionID: query.Authorization.DecisionID, IAMAction: query.Authorization.Action,
		IAMResource: query.Authorization.Resource, AfterSequence: query.AfterSequence,
		Node: query.Node, FollowNode: followNode,
		RequestDigest: logReadRequestDigest(query.RunID, query.AfterSequence, query.Node, followNode),
		Target:        auditv1.TargetReference{Kind: auditv1.TargetPipelineRun, ID: string(query.RunID)},
		RequestID:     query.Authorization.RequestID, CorrelationID: query.Authorization.CorrelationID,
		TraceParent: query.Authorization.TraceParent, CreatedAt: now,
	}
	operation.ID = logReadOperationID(operation)
	return operation
}

func newLogReadEvent(operation LogReadOperation) auditv1.Event {
	return auditv1.Event{
		APIVersion: auditv1.APIVersion, Kind: "AuditEvent",
		EventID:       logReadAuditEventID(operation.ID),
		TenantID:      auditv1.TenantID(operation.TenantID),
		Actor:         auditv1.ActorReference{Type: auditv1.ActorType(operation.RequestedBy.Kind), ID: auditv1.ActorID(operation.RequestedBy.ID)},
		IAMDecisionID: auditv1.DecisionID(operation.IAMDecisionID),
		Action:        auditv1.ActionDevOpsPipelineRunLogsRead,
		Target:        operation.Target, Result: auditv1.ResultSucceeded,
		RequestDigest: operation.RequestDigest, RequestID: operation.RequestID,
		CorrelationID: operation.CorrelationID, OperationID: auditv1.OperationID(operation.ID),
		TraceParent: operation.TraceParent, OccurredAt: operation.CreatedAt,
	}
}

func logReadRequestDigest(runID devopsv1.ResourceID, afterSequence uint64, node *devopsv1.VerificationLogNode, followNode bool) string {
	digest := sha256.New()
	writeLogReadDigestString(digest, "matrix-devops-pipeline-run-log-read-v1")
	writeLogReadDigestString(digest, string(runID))
	writeLogReadDigestUint64(digest, afterSequence)
	if node != nil {
		writeLogReadDigestString(digest, string(node.Task))
		writeLogReadDigestUint64(digest, uint64(node.Attempt))
		if followNode {
			writeLogReadDigestUint64(digest, 1)
		}
	}
	return "sha256:" + hex.EncodeToString(digest.Sum(nil))
}

func logReadOperationID(operation LogReadOperation) string {
	digest := sha256.New()
	writeLogReadDigestString(digest, "matrix-devops-log-read-operation-v1")
	writeLogReadDigestString(digest, string(operation.TenantID))
	writeLogReadDigestString(digest, string(operation.RequestedBy.Kind))
	writeLogReadDigestString(digest, string(operation.RequestedBy.ID))
	writeLogReadDigestString(digest, operation.IAMDecisionID)
	writeLogReadDigestString(digest, operation.RequestID)
	writeLogReadDigestString(digest, operation.CorrelationID)
	writeLogReadDigestString(digest, operation.TraceParent)
	writeLogReadDigestString(digest, operation.RequestDigest)
	return "operation-" + hex.EncodeToString(digest.Sum(nil))
}

func logReadAuditEventID(operationID string) auditv1.EventID {
	digest := sha256.Sum256([]byte("matrix-devops-audit-event-v1\x00" + operationID))
	return auditv1.EventID("audit-" + hex.EncodeToString(digest[:]))
}

func writeLogReadDigestString(destination hash.Hash, value string) {
	writeLogReadDigestUint64(destination, uint64(len(value)))
	_, _ = destination.Write([]byte(value))
}

func writeLogReadDigestUint64(destination hash.Hash, value uint64) {
	var encoded [8]byte
	binary.BigEndian.PutUint64(encoded[:], value)
	_, _ = destination.Write(encoded[:])
}

func validateExpectedVersion(value uint64) error {
	if value == 0 || value > devopsv1.MaximumContractInteger {
		return errors.New("expected resource version is invalid")
	}
	return nil
}

func validateLogCursor(value uint64) error {
	if value > uint64(devopsv1.FixedMaxLogBytes) {
		return errors.New("PipelineRun log cursor is invalid")
	}
	return nil
}

func validateIdempotencyKey(value string) error {
	if value == "" || len([]byte(value)) > 128 || !utf8.ValidString(value) || strings.TrimSpace(value) != value {
		return errors.New("Idempotency-Key is invalid")
	}
	for _, character := range value {
		if unicode.IsControl(character) {
			return errors.New("Idempotency-Key is invalid")
		}
	}
	return nil
}

func digestJSON(value any) (string, error) {
	encoded, err := json.Marshal(value)
	if err != nil {
		return "", fmt.Errorf("encode PipelineRun control identity: %w", err)
	}
	digest := sha256.Sum256(encoded)
	return "sha256:" + hex.EncodeToString(digest[:]), nil
}

func operationID(fingerprint string) string {
	digest := sha256.Sum256([]byte("matrix-devops-operation-v1\x00" + fingerprint))
	return "operation-" + hex.EncodeToString(digest[:])
}

func mapDomainError(err error) error {
	switch {
	case errors.Is(err, domain.ErrVersionConflict), errors.Is(err, domain.ErrVersionExhausted):
		return fmt.Errorf("%w: %v", ErrResourceVersionConflict, err)
	case errors.Is(err, domain.ErrPipelineRunCancellationSet):
		return fmt.Errorf("%w: %v", ErrNoDesiredChange, err)
	case errors.Is(err, domain.ErrPipelineRunTerminal):
		return fmt.Errorf("%w: %v", ErrTerminal, err)
	case errors.Is(err, domain.ErrPipelineRunNotTerminal):
		return fmt.Errorf("%w: %v", ErrNotTerminal, err)
	case errors.Is(err, domain.ErrInvalidPipelineRunTransition), errors.Is(err, domain.ErrInvalidTime):
		return fmt.Errorf("%w: %v", ErrRetryableTransaction, err)
	default:
		return err
	}
}
