package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	paasv1 "github.com/xiak/matrix/api/paas/v1"
	"github.com/xiak/matrix/app/service/paas/internal/apphosting/domain"
	"github.com/xiak/matrix/app/service/paas/internal/apphosting/usecase/refreshdeploymentruntime"
)

var _ refreshdeploymentruntime.Repository = (*DeploymentRuntimeRepository)(nil)

func (transaction *applicationTransaction) LoadDeploymentWatch(ctx context.Context, deployment paasv1.ResourceID) (domain.DeploymentWatch, error) {
	var state domain.DeploymentWatch
	var raw []byte
	err := transaction.tx.QueryRow(ctx, `SELECT watch FROM paas.deployment_runtime_snapshots WHERE tenant_id=$1 AND deployment_id=$2`, transaction.tenantID, deployment).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && len(raw) == 0 {
		return state, nil
	}
	if err != nil {
		return state, err
	}
	err = decodeDocument("DeploymentWatch", raw, &state)
	return state, err
}

type DeploymentRuntimeRepository struct {
	pool *pgxpool.Pool
}

func NewDeploymentRuntimeRepository(pool *pgxpool.Pool) (*DeploymentRuntimeRepository, error) {
	if pool == nil {
		return nil, errors.New("PostgreSQL connection pool is required")
	}
	return &DeploymentRuntimeRepository{pool: pool}, nil
}

func (repository *DeploymentRuntimeRepository) Next(
	ctx context.Context,
	cursor refreshdeploymentruntime.Cursor,
) (refreshdeploymentruntime.Candidate, bool, error) {
	if repository == nil || repository.pool == nil || ctx == nil {
		return refreshdeploymentruntime.Candidate{}, false, errors.New("Deployment runtime repository is unavailable")
	}
	var afterTenant, afterDeployment any
	if cursor.TenantID != "" || cursor.DeploymentID != "" {
		if paasv1.ValidateID("tenantId", string(cursor.TenantID)) != nil ||
			paasv1.ValidateID("deploymentId", string(cursor.DeploymentID)) != nil {
			return refreshdeploymentruntime.Candidate{}, false, errors.New("Deployment runtime cursor is invalid")
		}
		afterTenant, afterDeployment = string(cursor.TenantID), string(cursor.DeploymentID)
	}
	var value refreshdeploymentruntime.Candidate
	err := repository.pool.QueryRow(
		ctx,
		`SELECT tenant_id,
		        deployment_id,
		        deployment_generation,
		        application_revision_id,
		        execution_target_id,
		        placement_decision_id,
		        content_digest
		   FROM paas.next_deployment_runtime_candidate($1, $2)`,
		afterTenant,
		afterDeployment,
	).Scan(
		&value.TenantID,
		&value.DeploymentID,
		&value.Generation,
		&value.ApplicationRevisionID,
		&value.ExecutionTargetID,
		&value.PlacementDecisionID,
		&value.ContentDigest,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return refreshdeploymentruntime.Candidate{}, false, nil
	}
	if err != nil {
		return refreshdeploymentruntime.Candidate{}, false, fmt.Errorf("select Deployment runtime candidate: %w", err)
	}
	return value, true, nil
}

func (repository *DeploymentRuntimeRepository) Store(
	ctx context.Context,
	tenantID paasv1.TenantID,
	placementDecisionID paasv1.ResourceID,
	snapshot refreshdeploymentruntime.TelemetrySnapshot,
) (bool, error) {
	if repository == nil || repository.pool == nil || ctx == nil {
		return false, errors.New("Deployment runtime repository is unavailable")
	}
	if paasv1.ValidateID("tenantId", string(tenantID)) != nil ||
		paasv1.ValidateID("placementDecisionId", string(placementDecisionID)) != nil ||
		paasv1.ValidateDeploymentRuntimeObservation(snapshot.Runtime) != nil ||
		paasv1.ValidateDeploymentResourceObservation(snapshot.Resources) != nil ||
		snapshot.Runtime.DeploymentID != snapshot.Resources.DeploymentID ||
		snapshot.Runtime.Generation != snapshot.Resources.Generation ||
		snapshot.Runtime.ApplicationRevisionID != snapshot.Resources.ApplicationRevisionID ||
		snapshot.Runtime.ExecutionTargetID != snapshot.Resources.ExecutionTargetID ||
		snapshot.RuntimeValidUntil.Location() != time.UTC ||
		!snapshot.RuntimeValidUntil.After(snapshot.Runtime.ObservedAt) ||
		snapshot.ResourcesValidUntil.Location() != time.UTC ||
		!snapshot.ResourcesValidUntil.After(snapshot.Resources.ObservedAt) {
		return false, errors.New("Deployment telemetry snapshot is invalid")
	}
	runtimeDocument, err := json.Marshal(snapshot.Runtime)
	if err != nil {
		return false, fmt.Errorf("encode Deployment runtime observation: %w", err)
	}
	resourceDocument, err := json.Marshal(snapshot.Resources)
	if err != nil {
		return false, fmt.Errorf("encode Deployment resource observation: %w", err)
	}
	var stored bool
	err = withinTenantTransaction(ctx, repository.pool, tenantID, pgx.TxOptions{}, func(tx pgx.Tx) error {
		// The fenced write holds the deployment and sample row locks until
		// assessment, alert transition and outbox insertion all commit.
		err := tx.QueryRow(
			ctx,
			`SELECT paas.store_deployment_telemetry_snapshot(
		    $1, $2, $3, $4, $5, $6,
		    $7, $8, $9, $10, $11, $12
		)`,
			string(tenantID),
			string(snapshot.Runtime.DeploymentID),
			snapshot.Runtime.Generation,
			string(snapshot.Runtime.ApplicationRevisionID),
			string(snapshot.Runtime.ExecutionTargetID),
			string(placementDecisionID),
			snapshot.Runtime.ObservedAt,
			snapshot.RuntimeValidUntil,
			runtimeDocument,
			snapshot.Resources.ObservedAt,
			snapshot.ResourcesValidUntil,
			resourceDocument,
		).Scan(&stored)
		if err != nil || !stored {
			return err
		}
		lease := applicationTransaction{&placementTransaction{tx: tx, tenantID: tenantID}}
		d, found, err := lease.LoadDeployment(ctx, snapshot.Runtime.DeploymentID)
		if err != nil {
			return err
		}
		if !found || d.Status.PlacementDecisionID != placementDecisionID || d.Generation != snapshot.Runtime.Generation ||
			d.Spec.ApplicationRevisionID != snapshot.Runtime.ApplicationRevisionID {
			return refreshdeploymentruntime.ErrSnapshotRejected
		}
		prior, err := lease.LoadDeploymentWatch(ctx, d.Metadata.ID)
		if err != nil {
			return err
		}
		var now time.Time
		if err = tx.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
			return err
		}
		watch, pressure := prior.Observe(d, paasv1.DeploymentRuntimeValue{Observation: snapshot.Runtime, ValidUntil: snapshot.RuntimeValidUntil},
			paasv1.DeploymentResourceValue{Observation: snapshot.Resources, ValidUntil: snapshot.ResourcesValidUntil}, databaseTime(now))
		var saved bool
		err = tx.QueryRow(ctx, `SELECT paas.store_deployment_watch($1,$2,$3,$4)`, d.Metadata.ID, d.Generation, snapshot.Runtime.ObservedAt, watch).Scan(&saved)
		if err != nil {
			return err
		}
		if !saved {
			return refreshdeploymentruntime.ErrSnapshotRejected
		}
		return tx.QueryRow(ctx, `SELECT paas.record_pressure(true,$1,$2,$3,$4,$5)`, tenantID, d.Metadata.ID, d.Generation, snapshot.Resources.ObservedAt, pressure).Scan(&stored)
	})
	if err != nil {
		var postgresError *pgconn.PgError
		if errors.As(err, &postgresError) && postgresError.Code == "MX409" {
			return false, fmt.Errorf(
				"store Deployment runtime snapshot: %w",
				refreshdeploymentruntime.ErrSnapshotRejected,
			)
		}
		return false, fmt.Errorf("store Deployment telemetry snapshot: %w", err)
	}
	return stored, nil
}
