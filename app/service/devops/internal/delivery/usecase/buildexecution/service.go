package buildexecution

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	devopsbuildv1 "github.com/xiak/matrix/api/adapter/devopsbuild/v1"
	devopsv1 "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/runlifecycle"
)

type Service struct {
	repository      Repository
	archives        ArchiveReader
	executor        port.BuildExecutor
	logs            port.BuildLogSource
	config          Config
	renewalInterval time.Duration
}

type buildOperation func(context.Context) (devopsbuildv1.Receipt, bool, error)

func NewService(
	repository Repository,
	archives ArchiveReader,
	executor port.BuildExecutor,
	logs port.BuildLogSource,
	config Config,
) (*Service, error) {
	if repository == nil || archives == nil || executor == nil || logs == nil {
		return nil, errors.New("build execution boundaries are required")
	}
	if devopsv1.ValidateID("buildWorker.workerId", config.WorkerID) != nil ||
		config.LeaseDuration != LeaseDuration ||
		config.Deadline != ExecutionDeadline ||
		config.CancelGrace != CancellationGrace {
		return nil, errors.New("build execution configuration is invalid")
	}
	return &Service{
		repository:      repository,
		archives:        archives,
		executor:        executor,
		logs:            logs,
		config:          config,
		renewalInterval: HeartbeatInterval,
	}, nil
}

func (service *Service) Heartbeat(ctx context.Context) (time.Time, error) {
	if service == nil || service.repository == nil || ctx == nil {
		return time.Time{}, errors.New("build worker heartbeat is unavailable")
	}
	observedAt, err := service.repository.Heartbeat(ctx, service.config.WorkerID)
	if err != nil {
		return time.Time{}, err
	}
	if validateCanonicalTime("buildWorker.heartbeatAt", observedAt) != nil {
		return time.Time{}, errors.New("build worker heartbeat is invalid")
	}
	return observedAt, nil
}

func (service *Service) BuildOnce(ctx context.Context) (Result, error) {
	if service == nil || service.repository == nil || service.archives == nil ||
		service.executor == nil || service.logs == nil || ctx == nil {
		return Result{}, errors.New("build worker is unavailable")
	}
	command, found, err := service.repository.Claim(
		ctx,
		service.config.WorkerID,
		service.config.LeaseDuration,
	)
	if err != nil || !found {
		return Result{}, err
	}
	if err := ValidateCommand(command); err != nil {
		return Result{}, err
	}
	if command.Lease.WorkerID != service.config.WorkerID {
		return Result{}, errors.Join(
			ErrInvalidCommand,
			errors.New("command belongs to another build worker"),
		)
	}
	result, err := service.runClaim(ctx, command)
	// Cancellation expires the old DB lease immediately. Losing that race
	// must not stop this worker's other claims, including the new owner.
	if errors.Is(err, runlifecycle.ErrStaleLease) {
		result.Superseded = true
		return result, nil
	}
	return result, err
}

func (service *Service) runClaim(ctx context.Context, command Command) (Result, error) {
	result := Result{Claimed: true, CommandID: command.Lease.Intent.CommandID}
	if command.Revision.Spec.VerificationGraph != nil {
		return service.runGraph(ctx, result, command)
	}
	request, err := requestForCommand(command)
	if err != nil {
		return result, err
	}

	if command.Lease.Run.Status.CancellationRequestedAt != nil {
		if command.Lease.Mode == runlifecycle.ClaimExecute {
			return service.complete(ctx, result, Completion{
				Command: command,
				State:   devopsv1.PipelineRunCancelled,
				Reason:  devopsv1.PipelineRunReasonCancelled,
			})
		}
		return service.settleCancellation(ctx, result, command, request)
	}
	if !command.DeadlineAt.After(time.Now().UTC()) {
		if command.Lease.Mode == runlifecycle.ClaimExecute {
			return service.fail(
				ctx,
				result,
				command,
				devopsv1.PipelineRunReasonDeadlineExceeded,
				nil,
			)
		}
		return service.settleDeadline(ctx, result, command, request)
	}

	var operation buildOperation
	switch command.Lease.Mode {
	case runlifecycle.ClaimExecute:
		operation = func(effectContext context.Context) (devopsbuildv1.Receipt, bool, error) {
			archive, openErr := service.archives.Open(effectContext, command.Archive)
			if openErr != nil || archive == nil {
				if archive != nil {
					_ = archive.Close()
				}
				return devopsbuildv1.Receipt{}, false, ErrArchiveUnavailable
			}
			stopFollowing := service.followVerifiedStep(effectContext, command, request)
			receipt, executeErr := service.executor.Execute(effectContext, request, archive)
			closeErr := archive.Close()
			retained := executeErr == nil
			if closeErr != nil {
				executeErr = errors.Join(executeErr, port.ErrBuildOutcomeUnknown)
			}
			return service.drainAfterOperation(
				effectContext, command, request, receipt, retained, executeErr, stopFollowing(),
			)
		}
	case runlifecycle.ClaimObserve:
		operation = func(effectContext context.Context) (devopsbuildv1.Receipt, bool, error) {
			stopFollowing := service.followVerifiedStep(effectContext, command, request)
			receipt, retained, observeErr := service.executor.Observe(effectContext, request)
			return service.drainAfterOperation(
				effectContext, command, request, receipt, retained, observeErr, stopFollowing(),
			)
		}
	default:
		return result, ErrInvalidCommand
	}

	receipt, retained, operationErr := service.performWithRenewal(ctx, command, command.DeadlineAt, operation)
	if ctx.Err() != nil {
		return result, ctx.Err()
	}
	if uncertainBuildError(operationErr) {
		return result, operationErr
	}
	if operationErr != nil || !retained {
		return service.fail(
			ctx,
			result,
			command,
			devopsv1.PipelineRunReasonExecutorUnavailable,
			nil,
		)
	}
	if err := validateGatewayReceipt(request, receipt); err != nil {
		return service.fail(
			ctx,
			result,
			command,
			devopsv1.PipelineRunReasonExecutorUnavailable,
			nil,
		)
	}
	return service.completeReceipt(ctx, result, command, receipt)
}

// A graph shares the VERIFY lease and the original absolute deadline. Once a
// reservation is committed it is never submitted again, even on a new lease.
func (service *Service) runGraph(ctx context.Context, result Result, command Command) (Result, error) {
	lease, stop := context.WithCancel(ctx)
	renewed := make(chan error, 1)
	go service.renewUntilDone(lease, command.Lease, renewed, stop)
	cancelled := command.Lease.Run.Status.CancellationRequestedAt != nil
	var verdict devopsbuildv1.Conclusion
	var err error
	if !cancelled && command.DeadlineAt.After(time.Now()) {
		running, end := context.WithDeadline(lease, command.DeadlineAt)
		verdict, err = service.drainGraph(running, command, false)
		end()
	}
	expired := !command.DeadlineAt.After(time.Now())
	if lease.Err() == nil && (cancelled || expired && verdict == "" && (err == nil || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrExecutionUncertain))) {
		grace, end := context.WithTimeout(lease, service.config.CancelGrace)
		verdict, err = service.drainGraph(grace, command, true)
		end()
	}
	stop()
	if renewalErr := <-renewed; renewalErr != nil {
		return result, renewalErr
	}
	switch {
	case ctx.Err() != nil:
		return result, ctx.Err()
	case errors.Is(err, context.DeadlineExceeded):
		return result, ErrExecutionUncertain
	case err != nil:
		return result, err
	case cancelled:
		return service.complete(ctx, result, Completion{Command: command, State: devopsv1.PipelineRunCancelled, Reason: devopsv1.PipelineRunReasonCancelled})
	case verdict == devopsbuildv1.ConclusionPassed || verdict == devopsbuildv1.ConclusionFailed:
		return service.complete(ctx, result, Completion{Command: command, State: devopsv1.PipelineRunReporting})
	case expired:
		return service.fail(ctx, result, command, devopsv1.PipelineRunReasonDeadlineExceeded, nil)
	default:
		return service.fail(ctx, result, command, devopsv1.PipelineRunReasonExecutorUnavailable, nil)
	}
}

func (service *Service) drainGraph(ctx context.Context, command Command, stopping bool) (devopsbuildv1.Conclusion, error) {
	next, err := service.repository.ReconcileNodes(ctx, command, nil)
	for err == nil {
		switch {
		case next.Conclusion != "":
			if next.JoinedAt.IsZero() {
				return "", ErrInvalidReceipt
			}
			return next.Conclusion, nil
		case len(next.Ready)+len(next.Observe)+len(next.Cancel) != 0:
			next, err = service.runNodes(ctx, command, next, stopping)
		case stopping:
			// A deadline can pass with no capacity reserved.
			return "", nil
		default:
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			case <-time.After(time.Second):
				next, err = service.repository.ReconcileNodes(ctx, command, nil)
			}
		}
	}
	return "", err
}

// The immutable plan has at most two nodes. Commit each result on arrival,
// without waiting for its peer or keeping a transaction open during I/O.
func (service *Service) runNodes(ctx context.Context, command Command, next NodeDecision, stopping bool) (NodeDecision, error) {
	type outcome struct {
		node NodeExecution
		err  error
	}
	// Each turn may reserve new nodes as soon as one slot is released.
	// Observe contains the other in-flight requests from that turn. Only
	// the initial observation set needs to be resumed by this worker.
	results := make(chan outcome, devopsv1.MaxVerificationNodes)
	work, stop := context.WithCancel(ctx)
	var pending sync.WaitGroup
	defer func() { stop(); pending.Wait() }()
	running := 0
	launch := func(q devopsbuildv1.Request, submit, cancel bool) {
		running++
		pending.Go(func() {
			node, err := service.runNode(work, command, q, submit, cancel)
			select {
			case results <- outcome{node, err}:
			case <-work.Done():
			}
		})
	}
	for _, q := range next.Observe {
		launch(q, false, stopping)
	}
	for _, q := range next.Cancel {
		launch(q, false, true)
	}
	for {
		for _, q := range next.Ready {
			launch(q, true, stopping)
		}
		if running == 0 {
			return next, nil
		}
		select {
		case <-ctx.Done():
			return NodeDecision{}, ctx.Err()
		case r := <-results:
			running--
			if r.err != nil {
				return NodeDecision{}, r.err
			}
			var err error
			next, err = service.repository.ReconcileNodes(ctx, command, &r.node)
			if err != nil || len(next.Cancel) > 0 && !stopping {
				return next, err
			}
		}
	}
}

func (service *Service) runNode(ctx context.Context, command Command, q devopsbuildv1.Request, submit, cancel bool) (NodeExecution, error) {
	id, err := devopsbuildv1.ExecutionID(q)
	if err != nil {
		return NodeExecution{}, ErrInvalidCommand
	}
	var receipt devopsbuildv1.Receipt
	var retained bool
	switch {
	case cancel:
		receipt, retained, err = service.executor.Cancel(ctx, q)
	case submit:
		stream, openErr := service.archives.Open(ctx, command.Archive)
		if stream != nil {
			defer stream.Close()
		}
		if openErr != nil || stream == nil {
			err = ErrArchiveUnavailable
		} else {
			receipt, err = service.executor.Execute(ctx, q, stream)
			retained = err == nil
		}
	default:
		receipt, retained, err = service.executor.Observe(ctx, q)
	}
	if ctx.Err() != nil {
		return NodeExecution{}, ctx.Err()
	}
	o := devopsbuildv1.Observation{APIVersion: devopsbuildv1.APIVersion, Kind: devopsbuildv1.ObservationKind, ExecutionID: id}
	switch {
	case retained && err == nil:
		o.State, o.Receipt = devopsbuildv1.ExecutionTerminal, &receipt
	case !retained && (errors.Is(err, port.ErrBuildUnavailable) || errors.Is(err, ErrArchiveUnavailable)):
		o.State = devopsbuildv1.ExecutionCancelled
	default:
		return NodeExecution{}, ErrExecutionUncertain
	}
	if devopsbuildv1.ValidateObservation(q, o) != nil {
		return NodeExecution{}, ErrInvalidReceipt
	}
	if retained {
		if err = service.drainLogs(ctx, command, q, ""); err != nil {
			return NodeExecution{}, err
		}
	}
	return NodeExecution{Request: q, Observation: &o}, nil
}

func (service *Service) settleCancellation(
	ctx context.Context,
	result Result,
	command Command,
	request devopsbuildv1.Request,
) (Result, error) {
	receipt, retained, operationErr := service.cancelWithRenewal(ctx, command, request)
	if ctx.Err() != nil {
		return result, ctx.Err()
	}
	if uncertainBuildError(operationErr) {
		return result, operationErr
	}
	if operationErr != nil && retained {
		return service.fail(
			ctx,
			result,
			command,
			devopsv1.PipelineRunReasonExecutorUnavailable,
			nil,
		)
	}
	if errors.Is(operationErr, port.ErrBuildConflict) {
		return service.fail(
			ctx,
			result,
			command,
			devopsv1.PipelineRunReasonExecutorUnavailable,
			nil,
		)
	}
	if operationErr != nil && !errors.Is(operationErr, port.ErrBuildUnavailable) {
		return result, ErrExecutionUncertain
	}
	if retained && validateGatewayReceipt(request, receipt) != nil {
		return service.fail(
			ctx,
			result,
			command,
			devopsv1.PipelineRunReasonExecutorUnavailable,
			nil,
		)
	}
	var stored *devopsbuildv1.Receipt
	if retained {
		stored = &receipt
	}
	return service.complete(ctx, result, Completion{
		Command: command,
		State:   devopsv1.PipelineRunCancelled,
		Reason:  devopsv1.PipelineRunReasonCancelled,
		Receipt: stored,
	})
}

func (service *Service) settleDeadline(
	ctx context.Context,
	result Result,
	command Command,
	request devopsbuildv1.Request,
) (Result, error) {
	receipt, retained, operationErr := service.cancelWithRenewal(ctx, command, request)
	if ctx.Err() != nil {
		return result, ctx.Err()
	}
	if uncertainBuildError(operationErr) {
		return result, operationErr
	}
	if operationErr != nil && retained {
		return service.fail(
			ctx,
			result,
			command,
			devopsv1.PipelineRunReasonExecutorUnavailable,
			nil,
		)
	}
	if errors.Is(operationErr, port.ErrBuildConflict) {
		return service.fail(
			ctx,
			result,
			command,
			devopsv1.PipelineRunReasonExecutorUnavailable,
			nil,
		)
	}
	if operationErr != nil &&
		!errors.Is(operationErr, port.ErrBuildUnavailable) &&
		!errors.Is(operationErr, port.ErrBuildConflict) {
		return result, ErrExecutionUncertain
	}
	if retained {
		if err := validateGatewayReceipt(request, receipt); err != nil {
			return service.fail(
				ctx,
				result,
				command,
				devopsv1.PipelineRunReasonExecutorUnavailable,
				nil,
			)
		}
		if receipt.Conclusion == devopsbuildv1.ConclusionPassed ||
			receipt.Conclusion == devopsbuildv1.ConclusionFailed {
			return service.completeReceipt(ctx, result, command, receipt)
		}
	}
	return service.fail(
		ctx,
		result,
		command,
		devopsv1.PipelineRunReasonDeadlineExceeded,
		optionalReceipt(receipt, retained),
	)
}

func (service *Service) cancelWithRenewal(
	ctx context.Context,
	command Command,
	request devopsbuildv1.Request,
) (devopsbuildv1.Receipt, bool, error) {
	deadline := time.Now().UTC().Add(service.config.CancelGrace)
	return service.performWithRenewal(
		ctx,
		command,
		deadline,
		func(effectContext context.Context) (devopsbuildv1.Receipt, bool, error) {
			receipt, retained, cancelErr := service.executor.Cancel(effectContext, request)
			return service.drainAfterOperation(
				effectContext, command, request, receipt, retained, cancelErr, "",
			)
		},
	)
}

func (service *Service) drainAfterOperation(
	ctx context.Context,
	command Command,
	request devopsbuildv1.Request,
	receipt devopsbuildv1.Receipt,
	retained bool,
	operationErr error, earlyDigest string,
) (devopsbuildv1.Receipt, bool, error) {
	if earlyDigest == "" && !retained && (errors.Is(operationErr, port.ErrBuildUnavailable) ||
		errors.Is(operationErr, port.ErrBuildConflict) ||
		errors.Is(operationErr, ErrArchiveUnavailable)) {
		return receipt, retained, operationErr
	}
	if err := service.drainLogs(ctx, command, request, earlyDigest); err != nil {
		if errors.Is(err, runlifecycle.ErrStaleLease) {
			return receipt, retained, runlifecycle.ErrStaleLease
		}
		return receipt, retained, ErrExecutionUncertain
	}
	if uncertainBuildError(operationErr) {
		return receipt, retained, ErrExecutionUncertain
	}
	return receipt, retained, operationErr
}

// A fixed runner can seal GO_TEST while GO_VET is still executing. Never
// expose a candidate owner's output in a runner set. Stop and join the
// observer before the authoritative drain rechecks the prefix from zero.
func (service *Service) followVerifiedStep(ctx context.Context, command Command, request devopsbuildv1.Request) func() string {
	if request.RunnerSet != "" {
		return func() string { return "" }
	}
	watch, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	var digest string
	go func() {
		defer close(done)
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-watch.Done():
				return
			case <-ticker.C:
				batch, found, err := service.logs.ReadLogs(watch, request, 0)
				if err != nil || !found {
					continue
				}
				if batch.Step != request.Steps[0] || batch.Previous != (devopsbuildv1.LogProgress{}) ||
					devopsbuildv1.ValidateLogBatch(request, batch) != nil || ValidateLogAppend(command, batch) != nil {
					return
				}
				// A cancellation can race a committed append. Require the same
				// prefix on final read even when the early write was uncertain.
				digest = batch.ContentDigest
				_ = service.repository.AppendLogs(watch, command, batch)
				return
			}
		}
	}()
	return func() string { stop(); <-done; return digest }
}

func (service *Service) drainLogs(
	ctx context.Context,
	command Command,
	request devopsbuildv1.Request, earlyDigest string,
) error {
	progress := devopsbuildv1.LogProgress{}
	var previousStep uint32
	for count := 0; ; count++ {
		batch, found, err := service.logs.ReadLogs(
			ctx, request, progress.LastSequence,
		)
		if err != nil {
			return ErrExecutionUncertain
		}
		if count == 0 && earlyDigest != "" && (!found || batch.ContentDigest != earlyDigest) {
			return ErrInvalidLogs
		}
		if !found {
			return nil
		}
		if count >= request.Steps.Len() ||
			devopsbuildv1.ValidateLogBatch(request, batch) != nil ||
			batch.Previous != progress || batch.Step.Ordinal <= previousStep ||
			ValidateLogAppend(command, batch) != nil {
			return ErrInvalidLogs
		}
		if err := service.repository.AppendLogs(ctx, command, batch); err != nil {
			return err
		}
		progress = batch.Next
		previousStep = batch.Step.Ordinal
	}
}

func (service *Service) completeReceipt(
	ctx context.Context,
	result Result,
	command Command,
	receipt devopsbuildv1.Receipt,
) (Result, error) {
	switch receipt.Conclusion {
	case devopsbuildv1.ConclusionPassed, devopsbuildv1.ConclusionFailed:
		return service.complete(ctx, result, Completion{
			Command: command,
			State:   devopsv1.PipelineRunReporting,
			Receipt: &receipt,
		})
	case devopsbuildv1.ConclusionCancelled:
		return service.fail(
			ctx,
			result,
			command,
			devopsv1.PipelineRunReasonExecutorUnavailable,
			&receipt,
		)
	default:
		return service.fail(
			ctx,
			result,
			command,
			devopsv1.PipelineRunReasonExecutorUnavailable,
			nil,
		)
	}
}

func (service *Service) performWithRenewal(
	ctx context.Context,
	command Command,
	deadline time.Time,
	operation buildOperation,
) (devopsbuildv1.Receipt, bool, error) {
	effectContext, cancel := context.WithDeadline(ctx, deadline)
	renewalDone := make(chan error, 1)
	go service.renewUntilDone(effectContext, command.Lease, renewalDone, cancel)
	receipt, retained, operationErr := operation(effectContext)
	timedOut := errors.Is(effectContext.Err(), context.DeadlineExceeded) ||
		errors.Is(operationErr, context.DeadlineExceeded)
	cancel()
	renewalErr := <-renewalDone
	if errors.Is(renewalErr, runlifecycle.ErrStaleLease) || errors.Is(operationErr, runlifecycle.ErrStaleLease) {
		return devopsbuildv1.Receipt{}, false, runlifecycle.ErrStaleLease
	}
	if renewalErr != nil || timedOut {
		return devopsbuildv1.Receipt{}, false, ErrExecutionUncertain
	}
	return receipt, retained, operationErr
}

func (service *Service) renewUntilDone(
	ctx context.Context,
	lease runlifecycle.Lease,
	done chan<- error,
	cancel context.CancelFunc,
) {
	ticker := time.NewTicker(service.renewalInterval)
	defer ticker.Stop()
	lastExpiry := lease.LeaseExpiresAt
	for {
		select {
		case <-ctx.Done():
			done <- nil
			return
		case <-ticker.C:
			expiresAt, err := service.repository.Renew(
				ctx,
				lease.Guard(),
				service.config.LeaseDuration,
			)
			if err == nil {
				err = validateCanonicalTime("buildWorker.leaseExpiresAt", expiresAt)
			}
			if err == nil && !expiresAt.After(lastExpiry) {
				err = errors.New("build execution lease did not advance")
			}
			if err != nil {
				cancel()
				done <- fmt.Errorf("renew build execution lease: %w", err)
				return
			}
			lastExpiry = expiresAt
		}
	}
}

func (service *Service) fail(
	ctx context.Context,
	result Result,
	command Command,
	reason devopsv1.PipelineRunReason,
	receipt *devopsbuildv1.Receipt,
) (Result, error) {
	return service.complete(ctx, result, Completion{
		Command: command,
		State:   devopsv1.PipelineRunFailed,
		Reason:  reason,
		Receipt: receipt,
	})
}

func (service *Service) complete(
	ctx context.Context,
	result Result,
	completion Completion,
) (Result, error) {
	if err := ValidateCompletion(completion); err != nil {
		return result, err
	}
	updated, err := service.repository.Complete(ctx, completion)
	if err != nil {
		return result, err
	}
	if err := runlifecycle.ValidateReturnedTransition(
		completion.Command.Lease.Run,
		updated,
		completion.State,
		completion.Reason,
	); err != nil {
		return result, err
	}
	result.Run = updated
	return result, nil
}

func (service *Service) Readiness(ctx context.Context) (devopsv1.Readiness, error) {
	if service == nil || service.repository == nil || ctx == nil {
		return devopsv1.Readiness{}, errors.New("build worker readiness is unavailable")
	}
	return service.repository.Readiness(ctx)
}

func uncertainBuildError(err error) bool {
	return err != nil &&
		!errors.Is(err, port.ErrBuildUnavailable) &&
		!errors.Is(err, port.ErrBuildConflict) &&
		!errors.Is(err, ErrArchiveUnavailable)
}

func optionalReceipt(
	receipt devopsbuildv1.Receipt,
	retained bool,
) *devopsbuildv1.Receipt {
	if !retained {
		return nil
	}
	return &receipt
}
