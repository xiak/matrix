package mainline

import (
	"context"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
	iam "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
)

type Catalog struct {
	Verifying int                      `json:"verifying,omitempty"`
	Capacity  domain.Capacity          `json:"capacity"`
	Digest    string                   `json:"digest"`
	Online    bool                     `json:"online"`
	Policy    domain.PoolPolicy        `json:"policy"`
	Members   []domain.ExecutorProfile `json:"members"`
}

func (l Ledger) Capacities(ctx context.Context, a port.Authorization, id devops.ResourceID, observation *domain.CapacityObservation) (Catalog, error) {
	var result Catalog
	action := iam.ActionDevOpsSourceConnectionRead
	if observation != nil {
		action = iam.ActionDevOpsSourceConnectionUpdate
	}
	if port.ValidateAuthorizationForRequest(a, action, iam.ResourceSourceConnection, id) != nil {
		return result, domain.ErrPublicationDenied
	}
	err := l.Store.WithinMainline(ctx, a, func(tx Transaction, now time.Time) error {
		if observation != nil {
			c := observation.Capacity
			if c.Scope.TenantID != a.TenantID || c.Connection != id || observation.Verify(now) != nil {
				return domain.ErrPublicationDenied
			}
			if l.SalesClosed {
				existing, err := tx.Catalog(ctx)
				if err != nil || len(existing.Members) == 0 {
					return domain.ErrPublicationDenied
				}
			}
			if err := tx.Advertise(ctx, *observation); err != nil {
				return err
			}
		}
		var err error
		result, err = tx.Catalog(ctx)
		return err
	})
	return result, err
}

func (l Ledger) Register(ctx context.Context, a port.Authorization, id devops.ResourceID, r domain.Registration) (domain.ExecutorProfile, error) {
	var result domain.ExecutorProfile
	if l.SalesClosed || port.ValidateAuthorizationForRequest(a, iam.ActionDevOpsSourceConnectionUpdate, iam.ResourceSourceConnection, id) != nil {
		return result, domain.ErrPublicationDenied
	}
	err := l.Store.WithinMainline(ctx, a, func(tx Transaction, _ time.Time) error {
		c, err := tx.Catalog(ctx)
		if err != nil {
			return err
		}
		if c.Capacity.Connection != id || c.Capacity.Scope.TenantID != a.TenantID || c.Digest != r.CapacityDigest {
			return ErrStale
		}
		result, err = c.Capacity.Register(r)
		if err != nil {
			return err
		}
		fresh, err := c.Policy.Admit(r, result, c.Members)
		if err != nil {
			return ErrStale
		}
		if !fresh {
			return nil
		}
		if !c.Online {
			return ErrStale
		}
		return tx.Register(ctx, result)
	})
	return result, err
}

// Record the exact user decision. Only the enrolled signer can advance the
// delivery and only Application PaaS can restore a previous generation.
func (l Ledger) RequestRollback(ctx context.Context, a port.Authorization, id devops.ResourceID, r domain.RollbackRequest) error {
	if port.ValidateAuthorizationForRequest(a, iam.ActionDevOpsPipelineActivate, iam.ResourcePipeline, id) != nil {
		return domain.ErrPublicationDenied
	}
	return l.Store.WithinMainline(ctx, a, func(tx Transaction, _ time.Time) error {
		s, err := tx.Snapshot(ctx)
		if err != nil {
			return err
		}
		if s.PipelineID != id || s.Executor == nil || s.Enrollment == nil || len(s.Deliveries) == 0 {
			return ErrStale
		}
		if s.Rollback != nil {
			if *s.Rollback == r {
				return nil
			}
			return ErrStale
		}
		if !r.Matches(*s.Enrollment, s.Deliveries[0]) {
			return ErrStale
		}
		return tx.RequestRollback(ctx, r)
	})
}

func (l Ledger) ConfigurePool(ctx context.Context, a port.Authorization, id devops.ResourceID, next domain.PoolPolicy) error {
	if port.ValidateAuthorizationForRequest(a, iam.ActionDevOpsSourceConnectionUpdate, iam.ResourceSourceConnection, id) != nil ||
		(l.SalesClosed && !next.Paused) {
		return domain.ErrPublicationDenied
	}
	return l.Store.WithinMainline(ctx, a, func(tx Transaction, _ time.Time) error {
		c, err := tx.Catalog(ctx)
		if err != nil {
			return err
		}
		if c.Capacity.Scope.TenantID != a.TenantID || c.Capacity.Connection != id {
			return domain.ErrPublicationDenied
		}
		if err = c.Policy.Apply(next); err == domain.ErrStaleAssignment {
			return ErrStale
		} else if err != nil {
			return err
		}
		if c.Policy == next {
			return nil
		}
		if !c.Capacity.Supports(next) || (!next.Paused && !c.Online) {
			return ErrStale
		}
		return tx.SavePool(ctx, next)
	})
}
