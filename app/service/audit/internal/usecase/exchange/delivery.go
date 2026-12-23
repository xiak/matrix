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
	Route           auditv1.ExchangeRoute
	Content         []byte
}

type Handoff interface {
	Transfer(context.Context, domain.Principal, auditv1.ExchangeRequest, Parcel, func([]byte) error) error
	Close()
}

type Ledger interface {
	Current(context.Context, domain.Principal, auditv1.ExchangeRequest) (domain.Subscription, error)
	Commit(context.Context, domain.Principal, auditv1.ExchangeRequest, string, uint64, Batch, []auditv1.ExchangeRoute) (uint64, error)
	Parcel(context.Context, domain.Principal, auditv1.ExchangeRequest, uint64) (Parcel, error)
	Stage(context.Context, domain.Principal, auditv1.ExchangeRequest, uint64, auditv1.ExchangeRoute, []byte) error
	Interrupted(context.Context, domain.Principal, auditv1.ExchangeRequest, uint64, string) error
	Receive(context.Context, domain.Principal, auditv1.ExchangeRequest, uint64, auditv1.ExchangeRoute) error
	Confirm(context.Context, domain.Principal, auditv1.ExchangeRequest, uint64) error
	Status(context.Context, domain.Principal, auditv1.ExchangeRequest) (auditv1.ExchangeStatus, error)
}

// Only the composition root supplies routes. A profile is a versioned,
// non-secret description of the resolution scope, destination and guarantees.
type Route struct {
	offer   auditv1.ExchangeRoute
	handoff Handoff
}

func Bind(id string, epoch uint64, profile string, handoff Handoff) Route {
	if profile == "" {
		return Route{}
	}
	digest := sha256.Sum256([]byte(domain.Destination + "/" + profile))
	return Route{offer: auditv1.ExchangeRoute{ID: id, Epoch: epoch, Digest: hex.EncodeToString(digest[:]), Durable: handoff != nil}, handoff: handoff}
}

func (s *Service) catalog() []auditv1.ExchangeRoute {
	offers := []auditv1.ExchangeRoute{}
	if len(s.Routes) > 16 {
		return offers
	}
	seen := map[string]bool{}
	for _, route := range s.Routes {
		if seen[route.offer.ID] || !domain.ValidRoute(route.offer) || route.offer.Durable != (route.handoff != nil) {
			return []auditv1.ExchangeRoute{}
		}
		seen[route.offer.ID] = true
		offers = append(offers, route.offer)
	}
	return offers
}

func (s *Service) resolve(pin auditv1.ExchangeRoute) (Handoff, error) {
	for _, route := range s.Routes {
		if route.offer == pin {
			return route.handoff, nil
		}
	}
	return nil, domain.ErrConflict
}

type Service struct {
	Outlet Outlet
	Ledger Ledger
	Routes []Route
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
	routes := s.catalog()
	if r.Command == "collect" {
		sub, err := s.Ledger.Current(ctx, actor, r)
		if err != nil {
			return empty, err
		}
		if err = sub.CheckRoute(r, routes); err != nil {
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
	generation, err := s.Ledger.Commit(ctx, actor, r, hex.EncodeToString(digest[:]), head, batch, routes)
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
		driver, err := s.resolve(parcel.Route)
		if err != nil {
			return empty, err
		}
		if len(parcel.Content) > 0 {
			if driver == nil {
				err = errors.New("transport unavailable")
			} else {
				err = driver.Transfer(ctx, current, r, parcel, func(payload []byte) error {
					return s.Ledger.Stage(ctx, current, r, generation, parcel.Route, payload)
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
		if err = s.Ledger.Receive(ctx, current, r, generation, parcel.Route); err != nil {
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
	if err != nil {
		return auditv1.ExchangeStatus{}, err
	}
	st.EventTypes = []auditv1.ExchangeEventType{}
	for _, item := range auditv1.ExchangePublications() {
		if contract, ok := auditv1.ContractForAction(item.Action); ok && contract.Source == r.Producer {
			st.EventTypes = append(st.EventTypes, item.Event)
		}
	}
	st.Routes = s.catalog()
	return st, err
}
