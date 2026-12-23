// Package exchange coordinates authorized, explicitly advanced read-only
// delivery. Audit and the receiver each commit before their caller advances.
package exchange

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	auditv1 "github.com/xiak/matrix/api/audit/v1"
	iamv1 "github.com/xiak/matrix/api/iam/v1"
	domain "github.com/xiak/matrix/app/service/audit/internal/domain/exchange"
)

type Batch struct {
	Start, Through uint64
	Events         []auditv1.ExchangeEvent
}
type Outlet interface {
	Identify(context.Context, iamv1.Secret, string, auditv1.ExchangeRequest) (domain.Principal, uint64, error)
	Collect(context.Context, iamv1.Secret, string, domain.Principal, auditv1.Source, domain.Subscription) (Batch, error)
}

type Ledger interface {
	Current(context.Context, domain.Principal, auditv1.ExchangeRequest) (domain.Subscription, error)
	Commit(context.Context, domain.Principal, auditv1.ExchangeRequest, string, uint64, Batch) (uint64, error)
	Receive(context.Context, domain.Principal, auditv1.ExchangeRequest, uint64) error
	Confirm(context.Context, domain.Principal, auditv1.ExchangeRequest, uint64) error
	Status(context.Context, domain.Principal, auditv1.ExchangeRequest) (auditv1.ExchangeStatus, error)
}

type Service struct {
	Outlet Outlet
	Ledger Ledger
}

func (s *Service) Execute(ctx context.Context, credential iamv1.Secret, requestID string, r auditv1.ExchangeRequest) (auditv1.ExchangeStatus, error) {
	var empty auditv1.ExchangeStatus
	if err := domain.Validate(r); err != nil {
		return empty, err
	}
	actor, head, err := s.Outlet.Identify(ctx, credential, requestID, r)
	if err != nil {
		return empty, err
	}
	if r.Command == "status" {
		return s.Ledger.Status(ctx, actor, r)
	}
	var batch Batch
	if r.Command == "collect" {
		sub, err := s.Ledger.Current(ctx, actor, r)
		if err != nil {
			return empty, err
		}
		if _, err = sub.Apply(actor.User, r, head); err != nil {
			return empty, err
		}
		batch, err = s.Outlet.Collect(ctx, credential, requestID, actor, r.Producer, sub)
		if err != nil {
			return empty, err
		}
	}
	body, err := json.Marshal(r)
	if err != nil {
		return empty, domain.ErrInvalid
	}
	digest := sha256.Sum256(body)
	generation, err := s.Ledger.Commit(ctx, actor, r, hex.EncodeToString(digest[:]), head, batch)
	if err != nil {
		return empty, err
	}
	// A replay has no new claim. Only a separate reconciliation may resolve
	// a crash or lost response, always by consulting the original recipient.
	if generation != 0 {
		current, _, err := s.Outlet.Identify(ctx, credential, requestID, r)
		if err != nil {
			return empty, err
		}
		if current.Installation != actor.Installation || current.Tenant != actor.Tenant || current.User != actor.User {
			return empty, domain.ErrForbidden
		}
		if err = s.Ledger.Receive(ctx, current, r, generation); err != nil {
			return empty, err
		}
		if err = s.Ledger.Confirm(ctx, current, r, generation); err != nil {
			return empty, err
		}
	}
	return s.Ledger.Status(ctx, actor, r)
}
