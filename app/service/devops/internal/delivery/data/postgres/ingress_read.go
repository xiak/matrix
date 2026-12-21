package postgres

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	devopsv1 "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/runadmission"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/sourceingress"
)

func (repository *ControlPlaneRepository) ReadSourceConnection(
	ctx context.Context,
	scope devopsv1.ResourceScope,
	id devopsv1.ResourceID,
) (devopsv1.SourceConnection, bool, error) {
	if repository == nil || repository.pool == nil {
		return devopsv1.SourceConnection{}, false, errors.New("delivery control-plane repository is nil")
	}
	if ctx == nil {
		return devopsv1.SourceConnection{}, false, errors.New("source ingress read context is nil")
	}
	if err := errors.Join(
		devopsv1.ValidateResourceScope(scope),
		devopsv1.ValidateID("sourceConnectionId", string(id)),
	); err != nil {
		return devopsv1.SourceConnection{}, false, err
	}
	tx, err := repository.pool.BeginTx(ctx, pgx.TxOptions{
		IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly,
	})
	if err != nil {
		return devopsv1.SourceConnection{}, false, fmt.Errorf("begin source ingress read: %w", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	var configuredTenant string
	if err := tx.QueryRow(
		ctx,
		"SELECT set_config('matrix.devops_tenant_id', $1, true)",
		string(scope.TenantID),
	).Scan(&configuredTenant); err != nil {
		return devopsv1.SourceConnection{}, false, fmt.Errorf("set source ingress tenant context: %w", err)
	}
	var effectiveTenant string
	if err := tx.QueryRow(ctx, "SELECT delivery.current_tenant_id()").Scan(&effectiveTenant); err != nil {
		return devopsv1.SourceConnection{}, false, fmt.Errorf("verify source ingress tenant context: %w", err)
	}
	if configuredTenant != string(scope.TenantID) || effectiveTenant != string(scope.TenantID) {
		return devopsv1.SourceConnection{}, false, errors.New("source ingress tenant context verification failed")
	}
	value, found, err := (&configurationTransaction{
		tx: tx, tenantID: scope.TenantID,
	}).LoadSourceConnection(ctx, id)
	if err != nil {
		return devopsv1.SourceConnection{}, false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return devopsv1.SourceConnection{}, false, fmt.Errorf("commit source ingress read: %w", err)
	}
	return value, found, nil
}

func (repository *ControlPlaneRepository) RecordMainline(ctx context.Context, e sourceingress.MainlineEvent) error {
	if _, err := devopsv1.SourceEventID(e.Scope, e.ConnectionID, e.DeliveryID); err != nil || e.Signal.Validate() != nil ||
		devopsv1.ValidateID("repository", string(e.RepositoryID)) != nil || devopsv1.ValidateDigest("payload", e.PayloadDigest) != nil {
		return sourceingress.ErrInvalidArgument
	}
	return repository.withinTenantTransaction(ctx, e.Scope.TenantID, func(tx pgx.Tx) error {
		var bound bool
		err := tx.QueryRow(ctx, `SELECT EXISTS(
		 SELECT FROM delivery.source_connections c JOIN delivery.repository_bindings b ON b.tenant_id=c.tenant_id AND b.source_connection_id=c.id
		 WHERE c.tenant_id=$1 AND c.id=$2 AND c.resource_version=$3 AND c.document#>>'{status,health}'='READY'
		   AND b.external_repository_id=$4 AND b.document#>>'{spec,trustedDefaultBranch}'=$5 AND b.document#>>'{status,health}'='READY'
		)`, e.Scope.TenantID, e.ConnectionID, e.Version, e.RepositoryID, e.Signal.Branch).Scan(&bound)
		if err != nil {
			return err
		}
		if !bound {
			return sourceingress.ErrPrecondition
		}
		prior := e.Signal.Base
		if e.Signal.Number != 0 {
			prior = e.Signal.Head
		}
		args := []any{e.Scope.TenantID, e.ConnectionID, e.RepositoryID, e.Signal.Branch, e.Signal.Commit, e.Signal.Number == 0, prior, e.Signal.Number, e.DeliveryID, e.PayloadDigest}
		tag, err := tx.Exec(ctx, `INSERT INTO delivery.mainline_events
			(tenant_id,connection_id,repository_id,branch,commit_id,is_push,prior_commit,change_number,delivery_id,payload_digest)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) ON CONFLICT DO NOTHING`, args...)
		if err != nil || tag.RowsAffected() == 1 {
			return err
		}
		var equal bool
		err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM delivery.mainline_events WHERE
		 tenant_id=$1 AND connection_id=$2 AND repository_id=$3 AND branch=$4 AND commit_id=$5 AND is_push=$6 AND
		 prior_commit=$7 AND change_number=$8 AND delivery_id=$9 AND payload_digest=$10)`, args...).Scan(&equal)
		if err != nil {
			return err
		}
		if !equal {
			return runadmission.ErrReplayConflict
		}
		return nil
	})
}
