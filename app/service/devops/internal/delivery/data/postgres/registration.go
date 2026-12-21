package postgres

import (
	"context"
	"errors"
	"github.com/jackc/pgx/v5"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/mainline"
)

func (t mainlineTx) Advertise(ctx context.Context, h domain.CapacityObservation) error {
	result, err := t.tx.Exec(ctx, `INSERT INTO delivery.executor_capacity AS c(tenant_id,connection_id,principal,public_key,document,seen_at)
 VALUES($1,$2,$3,$4,$5,$6)
 ON CONFLICT (tenant_id,connection_id,principal) DO UPDATE SET seen_at=excluded.seen_at,document=excluded.document
 WHERE c.public_key=excluded.public_key AND c.seen_at<excluded.seen_at`, t.auth.TenantID, t.auth.Resource.ID, t.auth.Subject, h.Capacity.PublicKey, h.Capacity, h.ObservedAt)
	if err == nil && result.RowsAffected() != 1 {
		return mainline.ErrStale
	}
	return err
}
func (t mainlineTx) Catalog(ctx context.Context) (mainline.Catalog, error) {
	var c mainline.Catalog
	var raw, p []byte
	err := t.tx.QueryRow(ctx, `SELECT c.document,c.seen_at>transaction_timestamp()-interval '45 seconds',r.document FROM delivery.executor_capacity c
 LEFT JOIN delivery.executor_registrations r USING (tenant_id,connection_id,principal)
 WHERE c.tenant_id=$1 AND c.connection_id=$2 AND c.principal=$3`, t.auth.TenantID, t.auth.Resource.ID, t.auth.Subject).Scan(&raw, &c.Online, &p)
	if errors.Is(err, pgx.ErrNoRows) {
		return c, mainline.ErrStale
	}
	if err != nil {
		return c, err
	}
	if decodeDocument("Capacity", raw, &c.Capacity) != nil || c.Capacity.Validate() != nil {
		return c, domain.ErrPublicationDenied
	}
	c.Digest = c.Capacity.Digest()
	if p != nil {
		var profile domain.ExecutorProfile
		if decodeDocument("ExecutorProfile", p, &profile) != nil || profile.Validate() != nil || profile.PublicKey != c.Capacity.PublicKey {
			return c, domain.ErrPublicationDenied
		}
		c.Registered = &profile
	}
	return c, nil
}

func (t mainlineTx) Register(ctx context.Context, p domain.ExecutorProfile) error {
	result, err := t.tx.Exec(ctx, `INSERT INTO delivery.executor_registrations(tenant_id,connection_id,principal,executor_id,document,decision_id,request_id)
 SELECT $1,$2,$3,$4,$5,$6,$7 WHERE NOT EXISTS(SELECT FROM delivery.delivery_executors WHERE tenant_id=$1 AND id=$4)`,
		t.auth.TenantID, t.auth.Resource.ID, t.auth.Subject, p.ID, p, t.auth.DecisionID, t.auth.RequestID)
	if err == nil && result.RowsAffected() != 1 {
		return mainline.ErrStale
	}
	return err
}

func (t mainlineTx) RequestRollback(ctx context.Context, r domain.RollbackRequest) error {
	result, err := t.tx.Exec(ctx, `INSERT INTO delivery.rollback_requests(tenant_id,pipeline_id,revision_digest,run_id,principal,document,decision_id,request_id)
 SELECT a.tenant_id,a.pipeline_id,a.revision_digest,$3,x.principal,$4,$5,$6 FROM delivery.executor_assignments a
 JOIN delivery.delivery_executors x ON x.tenant_id=a.tenant_id AND x.id=a.executor_id
 JOIN delivery.pipelines p ON p.tenant_id=a.tenant_id AND p.id=a.pipeline_id AND p.active_revision_digest=a.revision_digest
 WHERE a.tenant_id=$1 AND a.pipeline_id=$2 AND x.principal=$7 AND a.version=1`, t.auth.TenantID, t.auth.Resource.ID, r.RunID, r, t.auth.DecisionID, t.auth.RequestID, t.auth.Subject)
	if err == nil && result.RowsAffected() != 1 {
		return domain.ErrPublicationDenied
	}
	return err
}
