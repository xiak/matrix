package auditdispatch

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	auditv1 "github.com/xiak/matrix/api/audit/v1"
)

func NewUsecase(
	repository Repository,
	ingestor AuditIngestor,
	config Config,
) (*Usecase, error) {
	if repository == nil || ingestor == nil {
		return nil, errors.New("IAM Audit repository and ingestor are required")
	}
	if strings.TrimSpace(config.WorkerID) != config.WorkerID ||
		auditv1.ValidateID("workerId", config.WorkerID) != nil {
		return nil, errors.New("IAM Audit worker ID is invalid")
	}
	if config.LeaseDuration < time.Second || config.LeaseDuration > 5*time.Minute ||
		config.LeaseDuration%time.Second != 0 {
		return nil, errors.New("IAM Audit lease duration must be whole seconds between one second and five minutes")
	}
	if config.DeliveryTimeout <= 0 || config.DeliveryTimeout >= config.LeaseDuration {
		return nil, errors.New("IAM Audit delivery timeout must be positive and shorter than its lease")
	}
	if config.InitialBackoff < time.Second || config.InitialBackoff > 24*time.Hour ||
		config.InitialBackoff%time.Second != 0 {
		return nil, errors.New("IAM Audit initial backoff is invalid")
	}
	if config.MaxBackoff < config.InitialBackoff || config.MaxBackoff > 24*time.Hour ||
		config.MaxBackoff%time.Second != 0 {
		return nil, errors.New("IAM Audit maximum backoff is invalid")
	}
	if config.MaxAttempts < 1 || config.MaxAttempts > 100 {
		return nil, errors.New("IAM Audit maximum attempts must be between 1 and 100")
	}
	return &Usecase{repository: repository, ingestor: ingestor, config: config}, nil
}

// MaxClaimWindow bounds one durable lease transaction. Each half has its
// own Audit request, deadline and per-event fallback; no over-sized request
// crosses the IAM boundary.
const MaxClaimWindow = 2 * auditv1.MaxIngestBatch

// DispatchAvailable drains work that is already due. No timer waits for a
// batch to fill. Reserve time for an isolated delivery when a batch is rejected.
func (usecase *Usecase) DispatchAvailable(ctx context.Context) error {
	if usecase == nil || usecase.repository == nil || usecase.ingestor == nil {
		return errors.New("IAM Audit dispatch use case is nil")
	}
	if ctx == nil {
		return errors.New("IAM Audit dispatch context is nil")
	}
	limit := MaxClaimWindow
	if usecase.config.LeaseDuration <= 2*usecase.config.DeliveryTimeout {
		limit = 1
	}
	var previous []Completion
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		claims, err := usecase.repository.CompleteAndClaim(ctx, usecase.config.WorkerID, usecase.config.LeaseDuration, previous, limit)
		if err != nil {
			return fmt.Errorf("advance IAM Audit outbox: %w", err)
		}
		if len(claims) == 0 {
			return nil
		}
		if len(claims) > limit {
			return errors.New("IAM Audit claim limit exceeded")
		}
		for _, claim := range claims {
			if err := ValidateClaim(claim); err != nil {
				return fmt.Errorf("validate claimed IAM Audit event: %w", err)
			}
		}
		if len(claims) <= auditv1.MaxIngestBatch {
			previous = usecase.deliver(ctx, claims)
			continue
		}
		// Run the windows concurrently so a retry cannot spend the other
		// window's lease. Bind each result to its original claim position.
		var first []Completion
		var group sync.WaitGroup
		group.Go(func() { first = usecase.deliver(ctx, claims[:auditv1.MaxIngestBatch]) })
		second := usecase.deliver(ctx, claims[auditv1.MaxIngestBatch:])
		group.Wait()
		previous = append(first, second...)
	}
}

// A batch has exactly one physical owner and one chain. Retried events
// always use individual receipts so that a bad neighbor cannot exhaust them.
func batchRequest(claims []Claim) (auditv1.IngestBatchRequest, bool) {
	if len(claims) < 2 {
		return auditv1.IngestBatchRequest{}, false
	}
	first := claims[0]
	batch := auditv1.IngestBatchRequest{Events: make([]auditv1.Event, len(claims))}
	for i, c := range claims {
		if c.Attempts != 1 || c.AccountID != first.AccountID || c.Event.TenantID != first.Event.TenantID ||
			c.Event.InstallationID != first.Event.InstallationID {
			return auditv1.IngestBatchRequest{}, false
		}
		batch.Events[i] = c.Event
	}
	return batch, true
}

func (usecase *Usecase) deliver(ctx context.Context, claims []Claim) []Completion {
	completed := make([]Completion, len(claims))
	if batch, ok := batchRequest(claims); ok {
		delivery, cancel := context.WithTimeout(ctx, usecase.config.DeliveryTimeout)
		err := usecase.ingestor.IngestBatch(delivery, batch)
		cancel()
		if err == nil {
			for i, claim := range claims {
				completed[i] = usecase.outcome(claim, nil)
			}
			return completed
		}
		// A batch rejection is never evidence against an individual event.
		// On an unknown commit, replay each stable identity independently.
	}
	// At most MaxIngestBatch calls share a single delivery window. No slow
	// tenant can consume the remaining leases of its neighbors in series.
	delivery, cancel := context.WithTimeout(ctx, usecase.config.DeliveryTimeout)
	defer cancel()
	send := func(i int) {
		claim := claims[i]
		completed[i] = usecase.outcome(claim, usecase.ingestor.Ingest(delivery, claim.Event))
	}
	if len(claims) == 1 {
		send(0)
		return completed
	}
	var workers sync.WaitGroup
	for i := range claims {
		workers.Go(func() { send(i) })
	}
	workers.Wait()
	return completed
}

func (usecase *Usecase) outcome(claim Claim, deliveryErr error) Completion {
	completion := Completion{
		EventID: claim.EventID, WorkerID: usecase.config.WorkerID,
		FencingToken: claim.FencingToken,
	}
	switch {
	case deliveryErr == nil:
		completion.Outcome = OutcomeDelivered
	case terminalDeliveryError(deliveryErr):
		completion.Outcome = OutcomeDeadLetter
		completion.ErrorCode = "audit.delivery.rejected"
	case claim.Attempts >= usecase.config.MaxAttempts:
		completion.Outcome = OutcomeDeadLetter
		completion.ErrorCode = "audit.delivery.exhausted"
	default:
		completion.Outcome = OutcomeRetry
		completion.RetryDelay = backoff(usecase.config, claim.Attempts)
	}
	return completion
}

func (usecase *Usecase) Snapshot(ctx context.Context) (Snapshot, error) {
	if usecase == nil || usecase.repository == nil {
		return Snapshot{}, errors.New("IAM Audit dispatch use case is nil")
	}
	if ctx == nil {
		return Snapshot{}, errors.New("IAM Audit snapshot context is nil")
	}
	return usecase.repository.Snapshot(ctx)
}

// ValidateClaim binds the event chain to its independently stored IAM owner.
func ValidateClaim(claim Claim) error {
	var problems []error
	problems = append(problems,
		auditv1.ValidateEventForSource(auditv1.SourceIAM, claim.Event),
		auditv1.ValidateID("organizationId", string(claim.AccountID)),
	)
	if claim.InstallationID != "" {
		problems = append(problems, auditv1.ValidateID("installationId", claim.InstallationID))
	}
	if claim.EventID != claim.Event.EventID {
		problems = append(problems, errors.New("IAM Audit claim and event identity differ"))
	}
	if claim.Event.InstallationID != "" {
		if claim.InstallationID != claim.Event.InstallationID {
			problems = append(problems, errors.New("IAM Audit event differs from its owner's sealed installation"))
		}
	} else if string(claim.AccountID) != string(claim.Event.TenantID) {
		problems = append(problems, errors.New("IAM Audit event differs from its owning tenant"))
	}
	if claim.Attempts < 1 || claim.Attempts > 100 {
		problems = append(problems, errors.New("IAM Audit claim attempt is invalid"))
	}
	if claim.FencingToken < 1 || claim.FencingToken > 9007199254740991 {
		problems = append(problems, errors.New("IAM Audit claim fencing token is invalid"))
	}
	if claim.LeaseExpiresAt.IsZero() || claim.LeaseExpiresAt.Location() != time.UTC ||
		claim.LeaseExpiresAt != claim.LeaseExpiresAt.Round(0) ||
		claim.LeaseExpiresAt.Nanosecond()%1_000 != 0 {
		problems = append(problems, errors.New("IAM Audit claim lease expiry is invalid"))
	}
	return errors.Join(problems...)
}

func terminalDeliveryError(err error) bool {
	return errors.Is(err, ErrIngestInvalid) ||
		errors.Is(err, ErrIngestUnauthenticated) ||
		errors.Is(err, ErrIngestConflict)
}

func backoff(config Config, attempts int) time.Duration {
	delay := config.InitialBackoff
	for attempt := 1; attempt < attempts && delay < config.MaxBackoff; attempt++ {
		if delay > config.MaxBackoff/2 {
			return config.MaxBackoff
		}
		delay *= 2
	}
	if delay > config.MaxBackoff {
		return config.MaxBackoff
	}
	return delay
}
