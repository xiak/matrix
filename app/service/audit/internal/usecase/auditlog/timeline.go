package auditlog

import (
	"context"

	auditv1 "github.com/xiak/matrix/api/audit/v1"
	iamv1 "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/audit/internal/authority"
)

func (s *Service) QueryTimeline(ctx context.Context, credential iamv1.Secret, requestID string, req auditv1.TimelineRequest) (auditv1.TimelinePage, error) {
	if req.PageSize < 1 || req.PageSize > auditv1.MaxPageSize || len(req.Cursor) > 51 {
		return auditv1.TimelinePage{}, ErrInvalidArgument
	}
	var page auditv1.TimelinePage
	err := s.accessTimeline(ctx, credential, requestID, req, func(ctx context.Context, tx Transaction, decision iamv1.AuthorizationDecision, head uint64) error {
		chain := authority.TenantChain(auditv1.TenantID(decision.TenantID))
		binding, err := digestSanitized("timeline-v1", []any{s.config.InstallationID, chain, decision.Subject, decision.Profile, req.PageSize})
		if err != nil {
			return err
		}
		before := head + 1
		if req.Cursor != "" {
			before, err = s.cursors.OpenPosition(req.Cursor, binding)
			if err != nil || before > head+1 {
				return ErrInvalidArgument
			}
		}
		rows, err := readTimeline(ctx, tx, RecordQuery{ChainID: chain, Timeline: true, BeforeSequence: before, Limit: req.PageSize + 1})
		if err != nil {
			return err
		}
		page = auditv1.TimelinePage{TenantID: chain.TenantID(), APIVersion: auditv1.APIVersion, Kind: "AuditTimelinePage", Entries: make([]auditv1.TimelineEntry, 0, len(rows))}
		if len(rows) > req.PageSize {
			rows = rows[:req.PageSize]
			page.NextCursor, err = s.cursors.SealPosition(rows[len(rows)-1].Sequence, binding)
			if err != nil {
				return ErrUnavailable
			}
		}
		for _, row := range rows {
			event := row.Record.Event
			entry := auditv1.TimelineEntry{Action: event.Action, Result: event.Result, OccurredAt: event.OccurredAt,
				RequestID: event.RequestID, DecisionID: event.IAMDecisionID}
			if event.Action != auditv1.ActionIAMAuthorizationDecided {
				entry.ResourceID = event.Target.ID
				entry.OperationID = event.OperationID
				entry.Outcome = event.Outcome
				entry.Reason = event.Reason
			}
			page.Entries = append(page.Entries, entry)
		}
		return nil
	})
	if err != nil {
		return auditv1.TimelinePage{}, err
	}
	return page, nil
}

// Each successful use of the restricted outlet commits its own read evidence.
// The callback is local and retryable. No exchange or network I/O under the lock.
func (s *Service) accessTimeline(ctx context.Context, credential iamv1.Secret, requestID string, input any,
	read func(context.Context, Transaction, iamv1.AuthorizationDecision, uint64) error) error {
	if auditv1.ValidateID("requestId", requestID) != nil {
		return ErrInvalidArgument
	}
	decision, err := s.authorize(ctx, requestAuthentication{subjectCredential: credential}, requestID, iamv1.ActionAuditRecordRead,
		iamv1.ResourceReference{Kind: iamv1.ResourceAuditRecord, ID: "collection"})
	if err != nil {
		return err
	}
	actor, err := actorForDecision(decision)
	if err != nil || decision.TenantID == "" || decision.InstallationID != "" {
		return ErrForbidden
	}
	digest, err := digestSanitized("timeline-read", input)
	if err != nil {
		return err
	}
	return s.withinChain(ctx, authority.TenantChain(auditv1.TenantID(decision.TenantID)), func(ctx context.Context, tx Transaction) error {
		now, err := transactionTime(ctx, tx)
		if err != nil {
			return err
		}
		access, err := s.prepareAccessEvent(ctx, tx, decision, actor, auditv1.ActionAuditRecordsRead, auditv1.TargetAuditRecords, "records", digest, requestID, now)
		if err != nil {
			return err
		}
		if err = read(ctx, tx, decision, access.Record.Sequence-1); err != nil {
			return err
		}
		return appendPreparedAccessEvent(ctx, tx, access)
	})
}

func readTimeline(ctx context.Context, tx Transaction, q RecordQuery) ([]RecordQueryRow, error) {
	rows, err := tx.ReadRecords(ctx, q)
	if err != nil {
		return nil, err
	}
	if len(rows) > q.Limit {
		return nil, ErrUnavailable
	}
	lower, upper := q.AfterSequence, q.BeforeSequence
	for _, row := range rows {
		if row.Record == nil || row.Record.Sequence != row.Sequence || row.Sequence <= lower || row.Sequence >= upper {
			return nil, ErrUnavailable
		}
		rec := *row.Record
		initial := authority.Checkpoint{ChainID: q.ChainID, Sequence: row.Sequence - 1, RecordHash: rec.PreviousHash}
		if _, err := authority.VerifyChain(initial, []auditv1.AuditRecord{rec}); err != nil {
			return nil, ErrConflict
		}
		switch rec.Event.Action {
		case auditv1.ActionIAMAuthorizationDecided:
			if rec.Event.Result != auditv1.ResultDenied {
				return nil, ErrUnavailable
			}
		case auditv1.ActionManagedServiceInstallationCreated, auditv1.ActionManagedServiceInstallationReady, auditv1.ActionDevOpsPipelineRunCompleted:
		default:
			return nil, ErrUnavailable
		}
		if q.Forward {
			lower = row.Sequence
		} else {
			upper = row.Sequence
		}
	}
	return rows, nil
}
