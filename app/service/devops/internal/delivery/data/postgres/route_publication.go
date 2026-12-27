package postgres

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	iam "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/mainline"
)

// Resolve only the newest independently eligible merge. Reconstruct the two
// signed receipts inside the same snapshot. Do not take a task, destination,
// credential, or version from a caller.
func livePublication(ctx context.Context, tx pgx.Tx, p mainline.ReadinessProof) (mainline.PublicationOffer, domain.Delivery, mainlineTx, error) {
	g, d, t, err := liveRouteTask(ctx, tx, p)
	o := mainline.PublicationOffer{Readiness: p}
	if err != nil {
		return o, d, t, err
	}
	if d.Phase != domain.Built && (d.Phase != domain.Publishing || !d.LeaseUntil.IsZero()) {
		return o, d, t, mainline.ErrNoPublication
	}
	if decodeDocument("publication read", g.read, &o.Reader) != nil || len(g.write) != 0 && decodeDocument("publication write", g.write, &o.Writer) != nil {
		return o, d, t, domain.ErrPublicationDenied
	}
	q := domain.PublicationRequest{Challenge: p.Challenge, Proof: p.Report, PoolVersion: p.Claim.PoolVersion, Candidate: d.Candidate}
	get := func(v uint64, s *domain.SignedTransition) error {
		var raw []byte
		e := tx.QueryRow(ctx, `SELECT receipt FROM delivery.mainline_history WHERE tenant_id=$1 AND pipeline_id=$2 AND run_id=$3 AND version=$4`,
			t.auth.TenantID, t.auth.Resource.ID, d.Candidate.RunID, v).Scan(&raw)
		if e != nil {
			return e
		}
		if decodeDocument("signed publication evidence", raw, s) != nil || s.Change.Expected+1 != v {
			return domain.ErrPublicationDenied
		}
		return nil
	}
	v := d.Version
	if d.Phase == domain.Publishing {
		q.Intent = &domain.SignedTransition{}
		if err = get(v, q.Intent); err != nil {
			return o, d, t, err
		}
		v--
	}
	if err = get(v, &q.Built); err != nil {
		return o, d, t, err
	}
	if d.Phase == domain.Built && (d.Build == nil || q.Built.Change.Build == nil || *d.Build != *q.Built.Change.Build) {
		return o, d, t, domain.ErrPublicationDenied
	}
	q.Source, err = t.taskSource(ctx, d.Candidate)
	if err != nil {
		return o, d, t, err
	}
	o.Request = q
	if !o.Valid(g.now) {
		return o, d, t, mainline.ErrStale
	}
	return o, d, t, nil
}
func (db *ControlPlaneRepository) PendingPublication(ctx context.Context, p mainline.ReadinessProof) (mainline.PublicationOffer, error) {
	var o mainline.PublicationOffer
	err := db.withinTenantTransaction(ctx, p.Claim.Route.Pool.Tenant, func(tx pgx.Tx) error {
		var err error
		o, _, _, err = livePublication(ctx, tx, p)
		return err
	})
	return o, err
}

func (db *ControlPlaneRepository) CommitPublication(ctx context.Context, o mainline.PublicationOffer, s domain.SignedTransition, a iam.AuthorizationDecision) error {
	if !o.Accepts(s, a, time.Now()) {
		return domain.ErrPublicationDenied
	}
	return db.withinTenantTransaction(ctx, o.Readiness.Claim.Route.Pool.Tenant, func(tx pgx.Tx) error {
		current, d, t, err := livePublication(ctx, tx, o.Readiness)
		if err != nil {
			return err
		}
		var now time.Time
		if err := tx.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
			return err
		}
		if current.Reader != o.Reader || current.Writer != o.Writer || current.Request.Built.Signature != o.Request.Built.Signature ||
			!current.Accepts(s, a, now) {
			return mainline.ErrStale
		}
		next, err := d.Advance(current.Request.Challenge.Assignment.Enrollment, s.Change, now)
		if err != nil {
			return err
		}
		t.auth.DecisionID = string(a.ID)
		t.auth.RequestID = a.RequestID
		return t.Append(ctx, next, s)
	})
}
