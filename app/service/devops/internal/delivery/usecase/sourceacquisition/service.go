package sourceacquisition

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	devopsv1 "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/sourcearchive"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/runlifecycle"
)

type Service struct {
	repository      Repository
	fetchers        port.SourceAdapters[SourceFetcher]
	archiveStore    ArchiveStore
	config          Config
	renewalInterval time.Duration
}

func NewService(
	repository Repository,
	archiveStore ArchiveStore,
	config Config,
	fetchers ...SourceFetcher,
) (*Service, error) {
	if repository == nil || archiveStore == nil {
		return nil, errors.New("source acquisition boundaries are required")
	}
	if devopsv1.ValidateID("sourceFetcher.workerId", config.WorkerID) != nil ||
		config.LeaseDuration != LeaseDuration || config.Deadline != AcquisitionDeadline {
		return nil, errors.New("source acquisition configuration is invalid")
	}
	registered, err := port.RegisterSourceAdapters(fetchers...)
	if err != nil {
		return nil, err
	}
	return &Service{
		repository: repository, fetchers: registered, archiveStore: archiveStore,
		config: config, renewalInterval: HeartbeatInterval,
	}, nil
}

func (service *Service) Heartbeat(ctx context.Context) (time.Time, error) {
	if service == nil || service.repository == nil || ctx == nil {
		return time.Time{}, errors.New("source fetcher heartbeat is unavailable")
	}
	observedAt, err := service.repository.Heartbeat(ctx, service.config.WorkerID)
	if err != nil {
		return time.Time{}, err
	}
	if validateCanonicalTime("sourceFetcher.heartbeatAt", observedAt) != nil {
		return time.Time{}, errors.New("source fetcher heartbeat is invalid")
	}
	return observedAt, nil
}

func (service *Service) FetchOnce(ctx context.Context) (Result, error) {
	if service == nil || service.repository == nil ||
		service.archiveStore == nil || ctx == nil {
		return Result{}, errors.New("source fetcher is unavailable")
	}
	command, found, err := service.repository.Claim(
		ctx, service.config.WorkerID, service.config.LeaseDuration,
	)
	if err != nil || !found {
		return Result{}, err
	}
	if err := ValidateCommand(command); err != nil {
		return Result{}, err
	}
	if command.Lease.WorkerID != service.config.WorkerID {
		return Result{}, errors.Join(ErrInvalidCommand, errors.New("command belongs to another worker"))
	}
	result := Result{Claimed: true, CommandID: command.Lease.Intent.CommandID}
	if command.Lease.Run.Status.CancellationRequestedAt != nil {
		return service.complete(ctx, result, Completion{
			Command: command, State: devopsv1.PipelineRunCancelled,
			Reason: devopsv1.PipelineRunReasonCancelled,
		})
	}

	var operation func(context.Context) (sourcearchive.Receipt, bool, error)
	switch command.Lease.Mode {
	case runlifecycle.ClaimExecute:
		fetcher, supported := service.fetchers.For(command.Connection.Spec)
		if !supported {
			return service.fail(ctx, result, command, devopsv1.PipelineRunReasonSourceUnavailable)
		}
		operation = func(effectContext context.Context) (sourcearchive.Receipt, bool, error) {
			receipt, publishErr := service.archiveStore.Publish(
				effectContext,
				command,
				func(destination io.Writer) (ArchiveContent, error) {
					return fetcher.Fetch(effectContext, command, destination)
				},
			)
			return receipt, publishErr == nil, publishErr
		}
	case runlifecycle.ClaimObserve:
		operation = func(effectContext context.Context) (sourcearchive.Receipt, bool, error) {
			return service.archiveStore.Observe(effectContext, command)
		}
	default:
		return Result{}, ErrInvalidCommand
	}

	receipt, published, timedOut, operationErr, coordinationErr := service.performWithRenewal(
		ctx, command, operation,
	)
	if ctx.Err() != nil {
		return result, ctx.Err()
	}
	if coordinationErr != nil {
		// Renewal and repository failures are coordination uncertainty. They
		// must leave the intent open for the next fence instead of inventing a
		// terminal provider result.
		return result, coordinationErr
	}
	if errors.Is(operationErr, ErrArchiveUncertain) {
		return result, operationErr
	}
	if timedOut {
		return service.fail(ctx, result, command, devopsv1.PipelineRunReasonDeadlineExceeded)
	}
	if command.Revision.Spec.Checkout().Mode == devopsv1.CheckoutMergeCandidate && errors.Is(operationErr, sourcearchive.ErrPathConflict) {
		return service.complete(ctx, result, Completion{Command: command, State: devopsv1.PipelineRunFailed, Reason: devopsv1.PipelineRunReasonSourceUnavailable, TrialConflict: true})
	}
	if operationErr != nil || !published {
		reason := devopsv1.PipelineRunReasonSourceUnavailable
		if errors.Is(operationErr, ErrCommitMismatch) {
			reason = devopsv1.PipelineRunReasonCommitMismatch
		}
		return service.fail(ctx, result, command, reason)
	}
	if err := ValidateReceipt(command, receipt); err != nil {
		return service.fail(ctx, result, command, devopsv1.PipelineRunReasonSourceUnavailable)
	}
	return service.complete(ctx, result, Completion{
		Command: command, State: devopsv1.PipelineRunVerifying, Receipt: &receipt,
	})
}

func (service *Service) performWithRenewal(
	ctx context.Context,
	command Command,
	operation func(context.Context) (sourcearchive.Receipt, bool, error),
) (sourcearchive.Receipt, bool, bool, error, error) {
	effectContext, cancel := context.WithTimeout(ctx, service.config.Deadline)
	renewalDone := make(chan error, 1)
	go service.renewUntilDone(effectContext, command.Lease, renewalDone, cancel)
	receipt, found, operationErr := operation(effectContext)
	timedOut := errors.Is(effectContext.Err(), context.DeadlineExceeded) ||
		errors.Is(operationErr, context.DeadlineExceeded)
	cancel()
	renewalErr := <-renewalDone
	if renewalErr != nil {
		return sourcearchive.Receipt{}, false, false, operationErr, renewalErr
	}
	if timedOut {
		return sourcearchive.Receipt{}, false, true, context.DeadlineExceeded, nil
	}
	return receipt, found, false, operationErr, nil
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
			expiresAt, err := service.repository.Renew(ctx, lease.Guard(), service.config.LeaseDuration)
			if err == nil {
				err = validateCanonicalTime("sourceFetcher.leaseExpiresAt", expiresAt)
			}
			if err == nil && !expiresAt.After(lastExpiry) {
				err = errors.New("source acquisition lease did not advance")
			}
			if err != nil {
				cancel()
				done <- fmt.Errorf("renew source acquisition lease: %w", err)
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
) (Result, error) {
	return service.complete(ctx, result, Completion{
		Command: command, State: devopsv1.PipelineRunFailed, Reason: reason,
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
	if !completion.Trial().Equal(updated.MergeTrial) {
		return result, ErrInvalidReceipt
	}
	result.Run = updated
	return result, nil
}

func (service *Service) Readiness(ctx context.Context) (devopsv1.Readiness, error) {
	if service == nil || service.repository == nil || ctx == nil {
		return devopsv1.Readiness{}, errors.New("source fetcher readiness is unavailable")
	}
	return service.repository.Readiness(ctx)
}
