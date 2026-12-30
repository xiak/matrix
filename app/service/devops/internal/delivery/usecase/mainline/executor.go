package mainline

import (
	"context"
	"errors"
	"time"

	sourcev1 "github.com/xiak/matrix/api/adapter/devopssource/v1"
	devops "github.com/xiak/matrix/api/devops/v1"
	iam "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
)

// The same IAM principal must own the advertised route and authorize the
// pipeline. Authority to read another pipeline never delegates a worker.
type Executor struct {
	Profile    domain.ExecutorProfile `json:"profile"`
	Digest     string                 `json:"digest"`
	LastSeen   time.Time              `json:"lastSeen"`
	Online     bool                   `json:"online"`
	Ready      bool                   `json:"ready"`
	Assignment *domain.Assignment     `json:"assignment,omitempty"`
}

type ExecutorStatus struct {
	ID       devops.ResourceID      `json:"id"`
	LastSeen time.Time              `json:"lastSeen"`
	Online   bool                   `json:"online"`
	Ready    bool                   `json:"ready"`
	Version  uint64                 `json:"version"`
	Command  domain.ExecutorCommand `json:"command"`
}

func (x Executor) Status() *ExecutorStatus {
	if x.Assignment == nil {
		return nil
	}
	return &ExecutorStatus{x.Profile.ID, x.LastSeen, x.Online, x.Ready, x.Assignment.Version, x.Assignment.Command}
}

type ExecutorStore interface {
	DeliveryRoute(context.Context) (domain.DeliveryRoute, error)
	// Pool and the active revision are read from the same serializable snapshot.
	Pool(context.Context, devops.ResourceID, devops.ResourceID) ([]Executor, error)
	Observe(context.Context, domain.ExecutorHeartbeat) error
	Configuration(context.Context) (devops.Pipeline, devops.RepositoryBinding, devops.SourceConnection, error)
	LoadPipelineRevision(context.Context, devops.ResourceID) (devops.PipelineRevision, bool, error)
	SaveAssignment(context.Context, domain.Assignment) error
}

func (l Ledger) Pool(ctx context.Context, a port.Authorization, id devops.ResourceID) ([]Executor, error) {
	if port.ValidateAuthorizationForRequest(a, iam.ActionDevOpsSourceConnectionRead, iam.ResourceSourceConnection, id) != nil {
		return nil, domain.ErrPublicationDenied
	}
	var items []Executor
	err := l.Store.WithinMainline(ctx, a, func(tx Transaction, _ time.Time) error {
		var err error
		items, err = tx.Pool(ctx, id, "")
		return err
	})
	return items, err
}

func (l Ledger) Observe(ctx context.Context, a port.Authorization, id devops.ResourceID, h domain.ExecutorHeartbeat) (Executor, error) {
	var out Executor
	if port.ValidateAuthorizationForRequest(a, iam.ActionDevOpsSourceConnectionUpdate, iam.ResourceSourceConnection, id) != nil ||
		h.Profile.Scope.TenantID != a.TenantID || h.Profile.Binding.SourceConnectionID != id {
		return out, domain.ErrPublicationDenied
	}
	err := l.Store.WithinMainline(ctx, a, func(tx Transaction, now time.Time) error {
		if h.Verify(now, sourcev1.ManagedRepository) != nil {
			return domain.ErrPublicationDenied
		}
		if l.SalesClosed {
			rows, err := tx.Pool(ctx, id, h.Profile.ID)
			if err != nil {
				return err
			}
			if len(rows) != 1 {
				return domain.ErrPublicationDenied
			}
		}
		if err := tx.Observe(ctx, h); err != nil {
			return err
		}
		rows, err := tx.Pool(ctx, id, h.Profile.ID)
		if err != nil {
			return err
		}
		if len(rows) != 1 || rows[0].Profile != h.Profile {
			return domain.ErrPublicationDenied
		}
		out = rows[0]
		return nil
	})
	return out, err
}

func (l Ledger) Assign(ctx context.Context, a port.Authorization, id devops.ResourceID, c domain.ExecutorCommand) (*ExecutorStatus, error) {
	if port.ValidateAuthorizationForRequest(a, iam.ActionDevOpsPipelineActivate, iam.ResourcePipeline, id) != nil ||
		(l.SalesClosed && !c.Paused) || devops.ValidateID("executorId", string(c.ExecutorID)) != nil {
		return nil, domain.ErrPublicationDenied
	}
	var out *ExecutorStatus
	err := l.Store.WithinMainline(ctx, a, func(tx Transaction, _ time.Time) error {
		p, b, s, err := tx.Configuration(ctx)
		if err != nil {
			return err
		}
		if p.ActiveRevision == nil || p.ActiveRevision.ContentDigest != c.Revision {
			return domain.ErrPublicationDenied
		}
		revision, ok, err := tx.LoadPipelineRevision(ctx, p.ActiveRevision.ID)
		if err != nil {
			return err
		}
		if !ok {
			return domain.ErrPublicationDenied
		}
		rows, err := tx.Pool(ctx, s.Metadata.ID, c.ExecutorID)
		if err != nil {
			return err
		}
		if len(rows) != 1 || p.Metadata.ID != id {
			return domain.ErrPublicationDenied
		}
		x := rows[0]
		assignment, err := c.Assign(x.Profile, p, revision, b, s, x.Assignment, sourcev1.ManagedRepository)
		if errors.Is(err, domain.ErrStaleAssignment) {
			return ErrStale
		}
		if err != nil {
			return err
		}
		if x.Assignment != nil && *x.Assignment == assignment {
			out = x.Status()
			return nil
		}
		if !c.Paused && !x.Online {
			return ErrStale
		}
		if x.Assignment == nil {
			state, err := tx.Snapshot(ctx)
			if err != nil {
				return err
			}
			if state.Enrollment != nil || state.Revision != c.Revision {
				return ErrStale
			}
			if err := tx.Activate(ctx, assignment.Enrollment); err != nil {
				return err
			}
		}
		if err := tx.SaveAssignment(ctx, assignment); err != nil {
			return err
		}
		x.Assignment = &assignment
		x.Ready = false
		out = x.Status()
		return nil
	})
	return out, err
}
