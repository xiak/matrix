package mainline

import (
	"context"
	"time"

	sourcev1 "github.com/xiak/matrix/api/adapter/devopssource/v1"
	devops "github.com/xiak/matrix/api/devops/v1"
	iam "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
)

type Catalog struct {
	CanVerifyResume bool                     `json:"canVerifyResume,omitempty"`
	Verifying       int                      `json:"verifying,omitempty"`
	Capacity        domain.Capacity          `json:"capacity"`
	Digest          string                   `json:"digest"`
	Online          bool                     `json:"online"`
	Policy          domain.PoolPolicy        `json:"policy"`
	Members         []domain.ExecutorProfile `json:"members"`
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
			if c.Scope.TenantID != a.TenantID || c.Connection != id || observation.Verify(now, sourcev1.ManagedRepository) != nil {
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
	if err == nil && result.CanVerifyResume {
		pool := domain.PoolWorkload{Tenant: a.TenantID, Connection: id, Owner: a.Subject, Pool: result.Policy.ID, Signer: result.Capacity.PublicKey}
		result.CanVerifyResume = observation == nil && !result.Online && !l.SalesClosed && l.heartbeatConfigured(pool)
	}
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
		result, err = c.Capacity.Register(r, sourcev1.ManagedRepository)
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
func (l Ledger) RequestRollback(ctx context.Context, a port.Authorization, id devops.ResourceID, r domain.RollbackRequest, authorize ProjectAuthorization) error {
	hasRead := port.ValidateAuthorizationForRequest(a, iam.ActionDevOpsPipelineRead, iam.ResourcePipeline, id) == nil
	if !hasRead && port.ValidateAuthorizationForRequest(a, iam.ActionDevOpsPipelineActivate, iam.ResourcePipeline, id) != nil {
		return domain.ErrPublicationDenied
	}
	// Derive project membership on the server. Recheck the project, mode and
	// latest deployment in the write transaction after the remote decisions.
	var project devops.ResourceID
	var enforced bool
	err := l.Store.WithinMainline(ctx, a, func(tx Transaction, _ time.Time) error {
		var err error
		project, enforced, err = tx.RollbackAuthority(ctx, id)
		return err
	})
	if err != nil {
		return err
	}
	check := func(action iam.Action, kind iam.ResourceKind, target devops.ResourceID) (port.Authorization, error) {
		d, err := authorize(action, kind, target)
		if err != nil {
			return d, err
		}
		if a.Subject != d.Subject || a.TenantID != d.TenantID || a.RequestID != d.RequestID || port.ValidateAuthorizationForRequest(d, action, kind, target) != nil {
			return d, domain.ErrPublicationDenied
		}
		return d, nil
	}
	var decision string
	if enforced {
		if !hasRead || a.Subject.Kind != devops.SubjectUser {
			return domain.ErrPublicationDenied
		}
		if _, err := check(iam.ActionDevOpsProjectRead, iam.ResourceDevOpsProject, project); err != nil {
			return err
		}
		grant, err := check(iam.ActionDevOpsReleaseRollback, iam.ResourceDevOpsProject, project)
		if err != nil {
			return err
		}
		decision = grant.DecisionID
	} else if hasRead {
		grant, err := check(iam.ActionDevOpsPipelineActivate, iam.ResourcePipeline, id)
		if err != nil {
			return err
		}
		a = grant
	}
	return l.Store.WithinMainline(ctx, a, func(tx Transaction, _ time.Time) error {
		current, mode, err := tx.RollbackAuthority(ctx, id)
		if err != nil {
			return err
		}
		if current != project || mode != enforced {
			return ErrStale
		}
		s, err := tx.Snapshot(ctx)
		if err != nil {
			return err
		}
		if s.ProjectID != project || s.PipelineID != id || s.Executor == nil || s.Enrollment == nil || len(s.Deliveries) == 0 {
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
		return tx.RequestRollback(ctx, r, decision)
	})
}

func (l Ledger) ConfigurePool(ctx context.Context, a port.Authorization, id devops.ResourceID, next domain.PoolPolicy) error {
	if port.ValidateAuthorizationForRequest(a, iam.ActionDevOpsSourceConnectionUpdate, iam.ResourceSourceConnection, id) != nil ||
		(l.SalesClosed && !next.Paused) {
		return domain.ErrPublicationDenied
	}
	// A long pause outlives the 45-second advertisement. Only an explicit
	// unchanged-policy resume can obtain a fresh proof outside the transaction.
	var pending domain.PoolWorkload
	var version uint64
	apply := func(proof *HeartbeatProof) error {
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
			if !c.Capacity.Supports(next) {
				return ErrStale
			}
			if !next.Paused && !c.Online {
				if !c.CanVerifyResume || !c.Policy.ResumeOnly(next) {
					return ErrStale
				}
				if proof == nil {
					pending = domain.PoolWorkload{Tenant: a.TenantID, Connection: id, Owner: a.Subject, Pool: c.Policy.ID, Signer: c.Capacity.PublicKey}
					version = c.Policy.Version
					return nil
				}
				if proof.Pool != pending || proof.Claim.Policy != c.Policy || proof.Challenge.CapacityDigest != c.Digest {
					return ErrStale
				}
			}
			return tx.SavePool(ctx, next, proof)
		})
	}
	if err := apply(nil); err != nil || version == 0 {
		return err
	}
	if !l.heartbeatConfigured(pending) {
		return ErrStale
	}
	proof, err := l.attestCapacity(ctx, pending, version)
	if err != nil {
		return err
	}
	if proof == nil {
		return ErrStale
	}
	return apply(proof)
}
