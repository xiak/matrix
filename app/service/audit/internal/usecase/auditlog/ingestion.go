package auditlog

import (
	"context"
	"errors"
	"slices"

	auditv1 "github.com/xiak/matrix/api/audit/v1"
	iamv1 "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/audit/internal/authority"
)

func (service *Service) Ingest(
	ctx context.Context,
	serviceCredential iamv1.Secret,
	event auditv1.Event,
) (auditv1.IngestionResult, error) {
	source, err := service.authorizeEvent(ctx, serviceCredential, event)
	if err != nil {
		return auditv1.IngestionResult{}, err
	}
	results, err := service.commitEvents(ctx, source, []auditv1.Event{event})
	if err != nil {
		return auditv1.IngestionResult{}, err
	}
	return results[0], nil
}

// IngestBatch obtains independent evidence for every IAM event before
// taking any event or chain lock. No per-request credential shortcut.
func (service *Service) IngestBatch(ctx context.Context, credential iamv1.Secret, request auditv1.IngestBatchRequest) (auditv1.IngestBatchResult, error) {
	if auditv1.ValidateIngestBatchRequest(request) != nil {
		return auditv1.IngestBatchResult{}, ErrInvalidArgument
	}
	for _, event := range request.Events {
		source, err := service.authorizeEvent(ctx, credential, event)
		if err != nil {
			return auditv1.IngestBatchResult{}, err
		}
		if source != auditv1.SourceIAM {
			return auditv1.IngestBatchResult{}, ErrForbidden
		}
	}
	results, err := service.commitEvents(ctx, auditv1.SourceIAM, request.Events)
	if err != nil {
		return auditv1.IngestBatchResult{}, err
	}
	return auditv1.IngestBatchResult{APIVersion: auditv1.APIVersion, Kind: "IngestBatchResult", Results: results}, nil
}

func (service *Service) authorizeEvent(ctx context.Context, serviceCredential iamv1.Secret, event auditv1.Event) (auditv1.Source, error) {
	if auditv1.ValidateEvent(event) != nil {
		return "", ErrInvalidArgument
	}
	producer, err := service.iam.ResolveAuditProducer(ctx, serviceCredential, iamv1.ResolveAuditProducerRequest{
		Event: event,
	})
	if err != nil {
		return "", err
	}
	if iamv1.ValidateAuditProducerAuthorization(producer) != nil || producer.TenantID != iamv1.AccountID(event.TenantID) ||
		producer.InstallationID != event.InstallationID {
		return "", ErrUnavailable
	}
	source, err := sourceForIdentity(producer.Producer)
	if err != nil {
		return "", err
	}
	_, digest, err := auditv1.CanonicalizeEvent(source, event)
	if err != nil {
		return "", ErrInvalidArgument
	}
	if digest != producer.ContentDigest {
		return "", ErrUnavailable
	}
	return source, nil
}

// Lock all event identities in a stable order before acquiring the chain
// head. Replays and new records still follow the producer's original order.
func (service *Service) commitEvents(ctx context.Context, source auditv1.Source, events []auditv1.Event) ([]auditv1.IngestionResult, error) {
	ids := make([]auditv1.EventID, len(events))
	for i, event := range events {
		ids[i] = event.EventID
	}
	slices.Sort(ids)
	results := make([]auditv1.IngestionResult, len(events))
	chain := authority.ChainFor(events[0].TenantID, events[0].InstallationID)
	err := service.withinChain(ctx, chain, func(txContext context.Context, tx Transaction) error {
		for _, id := range ids {
			if err := tx.LockEvent(txContext, source, id); err != nil {
				return err
			}
		}
		for i, event := range events {
			if err := appendAuthorized(txContext, tx, source, event, &results[i]); err != nil {
				return err
			}
			if auditv1.ValidateIngestionResult(results[i]) != nil {
				return ErrUnavailable
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return results, nil
}

func appendAuthorized(transactionContext context.Context, transaction Transaction, source auditv1.Source, event auditv1.Event, result *auditv1.IngestionResult) error {

	existing, found, err := transaction.LookupRecord(transactionContext, source, event.EventID)
	if err != nil {
		return err
	}
	if found {
		outcome, _, err := authority.ClassifyReplay(&existing.Replay, source, event)
		if errors.Is(err, authority.ErrReplayConflict) {
			return ErrConflict
		}
		if err != nil || outcome != authority.ReplayEqual ||
			auditv1.ValidateAuditRecord(existing.Record) != nil {
			return ErrUnavailable
		}
		*result = auditv1.IngestionResult{
			APIVersion: auditv1.APIVersion,
			Kind:       "IngestionResult",
			Outcome:    auditv1.IngestionDuplicate,
			Record:     existing.Record,
		}
		return nil
	}
	head, ingestedAt, err := transaction.LockChainHead(
		transactionContext, authority.ChainFor(event.TenantID, event.InstallationID),
	)
	if err != nil {
		return err
	}
	record, fact, err := authority.AppendRecord(
		head,
		head.Sequence+1,
		source,
		event,
		ingestedAt,
	)
	if err != nil {
		return ErrUnavailable
	}
	outcome, err := transaction.AppendRecord(transactionContext, AppendMutation{Record: record, Fact: fact})
	if err != nil {
		return err
	}
	if outcome != auditv1.IngestionAccepted {
		return ErrUnavailable
	}
	*result = auditv1.IngestionResult{
		APIVersion: auditv1.APIVersion,
		Kind:       "IngestionResult",
		Outcome:    outcome,
		Record:     record,
	}
	return nil
}
