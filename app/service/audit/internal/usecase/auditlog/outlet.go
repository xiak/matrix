package auditlog

import (
	"context"
	auditv1 "github.com/xiak/matrix/api/audit/v1"
	iamv1 "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/audit/internal/authority"
	domain "github.com/xiak/matrix/app/service/audit/internal/domain/exchange"
	"github.com/xiak/matrix/app/service/audit/internal/domain/site"
	"github.com/xiak/matrix/app/service/audit/internal/usecase/exchange"
)

// The pilot permits only direct IAM users, never delegated roles or a global
// reader. The explicit exchange grants are checked separately in the ledger.
func (s *Service) Identify(ctx context.Context, credential iamv1.Secret, requestID string, r auditv1.ExchangeRequest) (domain.Principal, uint64, error) {
	var p domain.Principal
	var through uint64
	err := s.accessTimeline(ctx, credential, requestID, r, func(ctx context.Context, tx Transaction, d iamv1.AuthorizationDecision, head uint64) error {
		if d.Subject.Type != iamv1.SubjectUser || d.Subject.AccessKeyID != "" || s.config.InstallationID == "" {
			return ErrForbidden
		}
		// Prove the installed, tenant-scoped outlet is readable before
		// advertising the closed source. Never require a historical event.
		switch r.Command {
		case "verify", "activate", "resume":
			if _, err := readTimeline(ctx, tx, RecordQuery{ChainID: authority.TenantChain(auditv1.TenantID(d.TenantID)), Timeline: true, BeforeSequence: head + 1, Limit: 1}); err != nil {
				return err
			}
		}
		p = domain.Principal{Installation: s.config.InstallationID, Tenant: string(d.TenantID), User: d.Subject.ID, Decision: string(d.ID)}
		through = head
		return nil
	})
	return p, through, err
}

func (s *Service) Collect(ctx context.Context, credential iamv1.Secret, requestID string, p domain.Principal, source auditv1.Source, sub domain.Subscription) (exchange.Batch, error) {
	const limit = 50
	var batch exchange.Batch
	err := s.accessTimeline(ctx, credential, requestID, []any{source, sub.Alias, sub.Position, sub.Revision}, func(ctx context.Context, tx Transaction, d iamv1.AuthorizationDecision, head uint64) error {
		if d.Subject.Type != iamv1.SubjectUser || d.Subject.ID != p.User || string(d.TenantID) != p.Tenant || s.config.InstallationID != p.Installation {
			return ErrForbidden
		}
		if sub.Position > head || domain.Producer(sub.EventType) != source {
			return ErrConflict
		}
		batch = exchange.Batch{Start: sub.Position, Through: head}
		rows, err := readTimeline(ctx, tx, RecordQuery{ChainID: authority.TenantChain(auditv1.TenantID(p.Tenant)), Timeline: true, Forward: true, AfterSequence: sub.Position, BeforeSequence: head + 1, Limit: limit + 1})
		if err != nil {
			return err
		}
		if len(rows) > limit {
			rows = rows[:limit]
			batch.Through = rows[limit-1].Sequence
		}
		for _, row := range rows {
			if row.Record.Source != source {
				continue
			}
			event, err := domain.Project(sub.Alias, source, row.Record.Event)
			if err != nil {
				return err
			}
			batch.Events = append(batch.Events, event)
		}
		return nil
	})
	return batch, err
}

func (s *Service) IdentifySite(ctx context.Context, credential iamv1.Secret, requestID string, req auditv1.SiteRequest) (site.Principal, error) {
	var actor site.Principal
	err := s.accessTimeline(ctx, credential, requestID, []any{"linux-site", req}, func(_ context.Context, _ Transaction, d iamv1.AuthorizationDecision, _ uint64) error {
		if d.Subject.Type != iamv1.SubjectUser || d.Subject.AccessKeyID != "" || s.config.InstallationID == "" {
			return ErrForbidden
		}
		actor = site.Principal{Installation: s.config.InstallationID, Tenant: string(d.TenantID), User: d.Subject.ID, Decision: string(d.ID)}
		return nil
	})
	return actor, err
}
