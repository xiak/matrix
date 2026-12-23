// Package exchange coordinates authorized, explicitly advanced read-only
// delivery. Audit and the receiver each commit before their caller advances.
package exchange

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"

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

// Parcel is an immutable, already approved view. A broker is never an
// authority for the tenant, recipient, claim generation or sender.
type Parcel struct {
	Source, EventID string
	Content         []byte
}

type Handoff interface {
	Transfer(context.Context, domain.Principal, auditv1.ExchangeRequest, Parcel, func([]byte) error) error
	Close()
}

type Ledger interface {
	Current(context.Context, domain.Principal, auditv1.ExchangeRequest) (domain.Subscription, error)
	Commit(context.Context, domain.Principal, auditv1.ExchangeRequest, string, uint64, Batch) (uint64, error)
	Parcel(context.Context, domain.Principal, auditv1.ExchangeRequest, uint64) (Parcel, error)
	Stage(context.Context, domain.Principal, auditv1.ExchangeRequest, uint64, []byte) error
	Interrupted(context.Context, domain.Principal, auditv1.ExchangeRequest, uint64, string) error
	Receive(context.Context, domain.Principal, auditv1.ExchangeRequest, uint64) error
	Confirm(context.Context, domain.Principal, auditv1.ExchangeRequest, uint64) error
	Status(context.Context, domain.Principal, auditv1.ExchangeRequest) (auditv1.ExchangeStatus, error)
}

type Service struct {
	Outlet Outlet
	Ledger Ledger
	Broker Handoff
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
		return s.status(ctx, actor, r)
	}
	var batch Batch
	if r.Command == "preview" && r.Transport == domain.JetStream && s.Broker == nil {
		return empty, domain.ErrConflict
	}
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
		parcel, err := s.Ledger.Parcel(ctx, current, r, generation)
		if err != nil {
			return empty, err
		}
		if len(parcel.Content) > 0 {
			if s.Broker == nil {
				err = errors.New("transport unavailable")
			} else {
				err = s.Broker.Transfer(ctx, current, r, parcel, func(payload []byte) error {
					return s.Ledger.Stage(ctx, current, r, generation, payload)
				})
			}
			if err != nil {
				_ = s.Ledger.Interrupted(ctx, current, r, generation, "TRANSPORT_UNAVAILABLE")
				return empty, err
			}
			// The broker may have waited during revocation. Reauthorize before
			// any effect, even when a previous attempt already stored the bytes.
			current, _, err = s.Outlet.Identify(ctx, credential, requestID, r)
			if err != nil {
				return empty, err
			}
			if current.Installation != actor.Installation || current.Tenant != actor.Tenant || current.User != actor.User {
				return empty, domain.ErrForbidden
			}
		}
		if err = s.Ledger.Receive(ctx, current, r, generation); err != nil {
			_ = s.Ledger.Interrupted(ctx, current, r, generation, "RECEIVER_UNAVAILABLE")
			return empty, err
		}
		if err = s.Ledger.Confirm(ctx, current, r, generation); err != nil {
			return empty, err
		}
	}
	return s.status(ctx, actor, r)
}

func (s *Service) status(ctx context.Context, actor domain.Principal, r auditv1.ExchangeRequest) (auditv1.ExchangeStatus, error) {
	st, err := s.Ledger.Status(ctx, actor, r)
	st.JetStreamEnabled = s.Broker != nil
	return st, err
}
