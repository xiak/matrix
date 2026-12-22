package mainline

import (
	"context"
	"errors"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
	iam "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
)

type Check struct {
	RunID     devops.ResourceID       `json:"runId"`
	Number    uint64                  `json:"changeNumber"`
	Head      string                  `json:"headCommit"`
	Phase     devops.PipelineRunState `json:"state"`
	UpdatedAt time.Time               `json:"updatedAt"`
}

type Timeline struct {
	Rollback   *domain.RollbackRequest  `json:"rollbackRequest,omitempty"`
	Executor   *ExecutorStatus          `json:"executor,omitempty"`
	PipelineID devops.ResourceID        `json:"pipelineId"`
	ProjectID  devops.ResourceID        `json:"projectId"`
	Revision   string                   `json:"revisionDigest"`
	Enrollment *domain.Enrollment       `json:"enrollment,omitempty"`
	Checks     []Check                  `json:"checks"`
	Deliveries []domain.Delivery        `json:"deliveries"`
	Artifacts  []domain.ArtifactVersion `json:"artifacts"`
}

type Transaction interface {
	RequestRollback(context.Context, domain.RollbackRequest) error
	Advertise(context.Context, domain.CapacityObservation) error
	Catalog(context.Context) (Catalog, error)
	SavePool(context.Context, domain.PoolPolicy) error
	Register(context.Context, domain.ExecutorProfile) error
	ExecutorStore
	Snapshot(context.Context) (Timeline, error)
	Activate(context.Context, domain.Enrollment) error
	Append(context.Context, domain.Delivery, domain.SignedTransition) error
}

type Repository interface {
	WithinMainline(context.Context, port.Authorization, func(Transaction, time.Time) error) error
}

type Ledger struct {
	Store       Repository
	SalesClosed bool
}

var ErrStale = errors.New("mainline state changed")

// One IAM decision is bound to one pipeline, including the tenant and
// immutable revision. No provider or registry request runs inside this tx.
func (l Ledger) Read(ctx context.Context, a port.Authorization, id devops.ResourceID) (Timeline, error) {
	var out Timeline
	if port.ValidateAuthorizationForRequest(a, iam.ActionDevOpsPipelineRead, iam.ResourcePipeline, id) != nil {
		return out, domain.ErrPublicationDenied
	}
	err := l.Store.WithinMainline(ctx, a, func(tx Transaction, _ time.Time) error { var err error; out, err = tx.Snapshot(ctx); return err })
	return out, err
}

func (l Ledger) Activate(ctx context.Context, a port.Authorization, id devops.ResourceID, e domain.Enrollment) error {
	if l.SalesClosed || port.ValidateAuthorizationForRequest(a, iam.ActionDevOpsPipelineActivate, iam.ResourcePipeline, id) != nil ||
		e.Validate() != nil || e.Destination.Scope.TenantID != a.TenantID || e.Destination.PipelineID != id {
		return domain.ErrPublicationDenied
	}
	return l.Store.WithinMainline(ctx, a, func(tx Transaction, _ time.Time) error {
		snapshot, err := tx.Snapshot(ctx)
		if err != nil {
			return err
		}
		if e.Destination.ProjectID != snapshot.ProjectID || e.Destination.RevisionDigest != snapshot.Revision {
			return ErrStale
		}
		if existing := snapshot.Enrollment; existing != nil {
			if *existing != e {
				return ErrStale
			}
			return nil
		}
		return tx.Activate(ctx, e)
	})
}

func (l Ledger) Report(ctx context.Context, a port.Authorization, id devops.ResourceID, signed domain.SignedTransition) (domain.Delivery, error) {
	var out domain.Delivery
	if port.ValidateAuthorizationForRequest(a, iam.ActionDevOpsPipelineActivate, iam.ResourcePipeline, id) != nil ||
		(l.SalesClosed && (signed.Change.Phase == domain.Building || signed.Change.Phase == domain.Deploying)) {
		return out, domain.ErrPublicationDenied
	}
	err := l.Store.WithinMainline(ctx, a, func(tx Transaction, now time.Time) error {
		state, err := tx.Snapshot(ctx)
		if err != nil {
			return err
		}
		if state.Enrollment == nil || signed.Verify(*state.Enrollment) != nil {
			return domain.ErrPublicationDenied
		}
		for _, d := range state.Deliveries {
			c := signed.Change
			if d.Candidate.RunID != c.RunID || d.Candidate.Commit != c.Commit || d.Candidate.Revision != state.Revision {
				continue
			}
			// A lost acknowledgement can only replay the same transition and result.
			if d.Version == c.Expected+1 && d.Phase == c.Phase && d.Handoff == c.Handoff && ((c.Handoff != (domain.Handoff{}) && c.Artifact == nil) || (d.Artifact == nil && c.Artifact == nil) || (d.Artifact != nil && c.Artifact != nil && *d.Artifact == *c.Artifact)) {
				out = d
				return nil
			}
			if state.Executor != nil && !state.Executor.Ready && (c.Phase == domain.Building || c.Phase == domain.Deploying) {
				return ErrStale
			}
			if c.Phase == domain.RollingBack && state.Executor != nil && (state.Rollback == nil || !state.Rollback.Matches(*state.Enrollment, d)) {
				return ErrStale
			}
			next, err := d.Advance(*state.Enrollment, c, now)
			if err != nil {
				return ErrStale
			}
			if err := tx.Append(ctx, next, signed); err != nil {
				return err
			}
			out = next
			return nil
		}
		return ErrStale
	})
	return out, err
}
