package postgres

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/jackc/pgx/v5"

	devopsv1 "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/pipelineconfiguration"
)

func (transaction *configurationTransaction) TransactionTime(ctx context.Context) (time.Time, error) {
	var value time.Time
	if err := transaction.tx.QueryRow(ctx, "SELECT transaction_timestamp()").Scan(&value); err != nil {
		return time.Time{}, fmt.Errorf("read PostgreSQL transaction time: %w", err)
	}
	return value.UTC(), nil
}

func (transaction *configurationTransaction) FindMutation(
	ctx context.Context,
	fingerprint string,
) (pipelineconfiguration.StoredMutation, bool, error) {
	if err := devopsv1.ValidateDigest("idempotencyFingerprint", fingerprint); err != nil {
		return pipelineconfiguration.StoredMutation{}, false, err
	}
	var (
		id, kind, commandTargetID, requestDigest, resultKind string
		createdAt                                            time.Time
		recordDocument, resultDocument                       []byte
	)
	err := transaction.tx.QueryRow(
		ctx,
		`SELECT id, mutation_kind, command_target_id, request_digest,
		        result_kind, created_at, document, result_document
		   FROM delivery.mutations
		  WHERE tenant_id = $1 AND idempotency_fingerprint = $2`,
		string(transaction.tenantID), fingerprint,
	).Scan(&id, &kind, &commandTargetID, &requestDigest, &resultKind, &createdAt, &recordDocument, &resultDocument)
	if errors.Is(err, pgx.ErrNoRows) {
		return pipelineconfiguration.StoredMutation{}, false, nil
	}
	if err != nil {
		return pipelineconfiguration.StoredMutation{}, false, fmt.Errorf("find delivery mutation replay: %w", err)
	}
	var stored pipelineconfiguration.StoredMutation
	if err := decodeDocument("MutationRecord", recordDocument, &stored.Record); err != nil {
		return pipelineconfiguration.StoredMutation{}, false, err
	}
	if err := decodeDocument("MutationResult", resultDocument, &stored.Result); err != nil {
		return pipelineconfiguration.StoredMutation{}, false, err
	}
	if err := pipelineconfiguration.ValidateStoredMutation(stored); err != nil {
		return pipelineconfiguration.StoredMutation{}, false, fmt.Errorf("validate stored delivery mutation: %w", err)
	}
	if stored.Record.ID != id || stored.Record.TenantID != transaction.tenantID ||
		string(stored.Record.Kind) != kind || string(stored.Record.CommandTargetID) != commandTargetID ||
		stored.Record.IdempotencyFingerprint != fingerprint || stored.Record.RequestDigest != requestDigest ||
		string(stored.Record.ResultKind) != resultKind || !stored.Record.CreatedAt.Equal(createdAt.UTC()) {
		return pipelineconfiguration.StoredMutation{}, false, errors.New("stored delivery mutation relational identity mismatch")
	}
	return stored, true, nil
}

// Read the tenant range in the same SERIALIZABLE transaction as the
// project, mutation receipt and audit event. A competing last-slot insert
// forces a serialization retry, including a fresh idempotency check.
func (transaction *configurationTransaction) ProjectCapacityReached(ctx context.Context, limit uint32) (bool, error) {
	if limit == 0 {
		return false, nil
	}
	var full bool
	err := transaction.tx.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM delivery.projects WHERE tenant_id = $1
		ORDER BY id LIMIT 1 OFFSET $2
	)`, transaction.tenantID, int64(limit)-1).Scan(&full)
	if err != nil {
		return false, fmt.Errorf("check tenant project capacity: %w", err)
	}
	return full, nil
}

func (transaction *configurationTransaction) LoadProject(
	ctx context.Context,
	id devopsv1.ResourceID,
) (devopsv1.DevOpsProject, bool, error) {
	var resourceVersion uint64
	var document []byte
	err := transaction.queryResource(ctx, "projects", id, &resourceVersion, &document)
	if errors.Is(err, pgx.ErrNoRows) {
		return devopsv1.DevOpsProject{}, false, nil
	}
	if err != nil {
		return devopsv1.DevOpsProject{}, false, fmt.Errorf("load DevOpsProject: %w", err)
	}
	var value devopsv1.DevOpsProject
	if err := decodeDocument("DevOpsProject", document, &value); err != nil {
		return value, false, err
	}
	if err := devopsv1.ValidateDevOpsProject(value); err != nil {
		return value, false, fmt.Errorf("validate stored DevOpsProject: %w", err)
	}
	if value.Metadata.ID != id || value.Metadata.Scope.TenantID != transaction.tenantID || value.Metadata.ResourceVersion != resourceVersion {
		return value, false, errors.New("stored DevOpsProject relational identity mismatch")
	}
	return value, true, nil
}

// Only user configuration mutations advance this revision. An observer's
// periodic health receipt increments resource_version without changing access.
func (transaction *configurationTransaction) SourceConfigurationVersion(ctx context.Context, id devopsv1.ResourceID) (uint64, error) {
	var version uint64
	err := transaction.tx.QueryRow(ctx, `SELECT (result_document#>>'{sourceConnection,metadata,resourceVersion}')::bigint
    FROM delivery.mutations WHERE tenant_id=$1 AND command_target_id=$2
      AND mutation_kind IN ('CREATE_SOURCE_CONNECTION','UPDATE_SOURCE_CONNECTION')
    ORDER BY (result_document#>>'{sourceConnection,metadata,resourceVersion}')::bigint DESC LIMIT 1`, transaction.tenantID, id).Scan(&version)
	return version, err
}

func (transaction *configurationTransaction) LoadSourceConnection(
	ctx context.Context,
	id devopsv1.ResourceID,
) (devopsv1.SourceConnection, bool, error) {
	if err := devopsv1.ValidateID("sourceConnectionId", string(id)); err != nil {
		return devopsv1.SourceConnection{}, false, err
	}
	var adapterID string
	var resourceVersion uint64
	var document []byte
	err := transaction.tx.QueryRow(ctx,
		`SELECT adapter_id, resource_version, document FROM delivery.source_connections
		  WHERE tenant_id = $1 AND id = $2`, string(transaction.tenantID), string(id),
	).Scan(&adapterID, &resourceVersion, &document)
	if errors.Is(err, pgx.ErrNoRows) {
		return devopsv1.SourceConnection{}, false, nil
	}
	if err != nil {
		return devopsv1.SourceConnection{}, false, fmt.Errorf("load SourceConnection: %w", err)
	}
	var value devopsv1.SourceConnection
	if err := decodeDocument("SourceConnection", document, &value); err != nil {
		return value, false, err
	}
	if err := devopsv1.ValidateSourceConnection(value); err != nil {
		return value, false, fmt.Errorf("validate stored SourceConnection: %w", err)
	}
	if value.Metadata.ID != id || value.Metadata.Scope.TenantID != transaction.tenantID ||
		value.Metadata.ResourceVersion != resourceVersion || string(value.Spec.AdapterID) != adapterID {
		return value, false, errors.New("stored SourceConnection relational identity mismatch")
	}
	return value, true, nil
}

func (transaction *configurationTransaction) LoadRepositoryBinding(
	ctx context.Context,
	id devopsv1.ResourceID,
) (devopsv1.RepositoryBinding, bool, error) {
	if err := devopsv1.ValidateID("repositoryBindingId", string(id)); err != nil {
		return devopsv1.RepositoryBinding{}, false, err
	}
	row := transaction.tx.QueryRow(ctx, bindingSelect+` WHERE tenant_id=$1 AND id=$2`, transaction.tenantID, id)
	value, found, err := transaction.scanRepositoryBinding(row)
	if err == nil && found && value.Metadata.ID != id {
		return devopsv1.RepositoryBinding{}, false, errors.New("stored RepositoryBinding ID mismatch")
	}
	return value, found, err
}

const bindingSelect = `SELECT id,project_id,source_connection_id,external_repository_id,
        content_digest,resource_version,document FROM delivery.repository_bindings`

func (transaction *configurationTransaction) SourceConnectionIDs(ctx context.Context, lower devopsv1.ResourceID, limit int, origin string) ([]devopsv1.ResourceID, error) {
	rows, err := transaction.tx.Query(ctx, `SELECT id FROM delivery.source_connections
        WHERE tenant_id=$1 AND id>=$2 AND ($4::text='' OR document->'spec'->>'endpointOrigin' IN ($4, $4 || ':443'))
        ORDER BY id LIMIT $3`, transaction.tenantID, lower, limit, origin)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[devopsv1.ResourceID])
}

// Project pickers must not load connection endpoints or secret references.
func (transaction *configurationTransaction) LoadSourceLabels(ctx context.Context, ids []devopsv1.ResourceID) ([]pipelineconfiguration.SourceLabel, error) {
	rows, err := transaction.tx.Query(ctx, `SELECT id,resource_version,document->'metadata',document->'spec'->>'adapterId',
        COALESCE(document->'spec'->>'gitLabAccess'='PERSONAL',false) FROM delivery.source_connections
        WHERE tenant_id=$1 AND id=ANY($2::text[]) ORDER BY id`, transaction.tenantID, ids)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (pipelineconfiguration.SourceLabel, error) {
		var id, adapter devopsv1.ResourceID
		var personal bool
		var version uint64
		var document []byte
		var meta devopsv1.ResourceMetadata
		var empty pipelineconfiguration.SourceLabel
		if err := row.Scan(&id, &version, &document, &adapter, &personal); err != nil {
			return empty, err
		}
		if err := decodeDocument("SourceConnection metadata", document, &meta); err != nil {
			return empty, err
		}
		if devopsv1.ValidateResourceMetadata(meta) != nil || id != meta.ID || meta.Scope.TenantID != transaction.tenantID || version != meta.ResourceVersion {
			return empty, errors.New("stored source connection label mismatch")
		}
		return pipelineconfiguration.SourceLabel{ID: id, Name: meta.Name, AdapterID: adapter, Personal: personal}, nil
	})
}

func (transaction *configurationTransaction) ProjectBindingIDs(ctx context.Context, project, lower devopsv1.ResourceID, limit int, sources []devopsv1.ResourceID) ([]devopsv1.ResourceID, error) {
	rows, err := transaction.tx.Query(ctx, `SELECT id FROM delivery.repository_bindings
        WHERE tenant_id=$1 AND project_id=$2 AND id>=$3
        AND ($5::text[] IS NULL OR source_connection_id=ANY($5::text[]))
        ORDER BY id LIMIT $4`, transaction.tenantID, project, lower, limit, sources)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[devopsv1.ResourceID])
}

func (transaction *configurationTransaction) LoadProjectBindings(ctx context.Context, project devopsv1.ResourceID, ids []devopsv1.ResourceID) ([]devopsv1.RepositoryBinding, error) {
	rows, err := transaction.tx.Query(ctx, bindingSelect+` WHERE tenant_id=$1 AND project_id=$2 AND id=ANY($3::text[]) ORDER BY id`, transaction.tenantID, project, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]devopsv1.RepositoryBinding, 0, len(ids))
	for rows.Next() {
		b, found, err := transaction.scanRepositoryBinding(rows)
		if err != nil {
			return nil, err
		}
		if !found || b.ProjectID != project {
			return nil, errors.New("stored RepositoryBinding project mismatch")
		}
		items = append(items, b)
	}
	return items, rows.Err()
}

func (transaction *configurationTransaction) scanRepositoryBinding(row pgx.Row) (devopsv1.RepositoryBinding, bool, error) {
	var id devopsv1.ResourceID
	var projectID, connectionID, externalRepositoryID, contentDigest string
	var resourceVersion uint64
	var document []byte
	err := row.Scan(&id, &projectID, &connectionID, &externalRepositoryID, &contentDigest, &resourceVersion, &document)
	if errors.Is(err, pgx.ErrNoRows) {
		return devopsv1.RepositoryBinding{}, false, nil
	}
	if err != nil {
		return devopsv1.RepositoryBinding{}, false, fmt.Errorf("load RepositoryBinding: %w", err)
	}
	var value devopsv1.RepositoryBinding
	if err := decodeDocument("RepositoryBinding", document, &value); err != nil {
		return value, false, err
	}
	if err := devopsv1.ValidateRepositoryBinding(value); err != nil {
		return value, false, fmt.Errorf("validate stored RepositoryBinding: %w", err)
	}
	if value.Metadata.ID != id || value.Metadata.Scope.TenantID != transaction.tenantID ||
		value.Metadata.ResourceVersion != resourceVersion || string(value.ProjectID) != projectID ||
		string(value.Spec.SourceConnectionID) != connectionID ||
		string(value.Spec.ExternalRepositoryID) != externalRepositoryID || value.ContentDigest != contentDigest {
		return value, false, errors.New("stored RepositoryBinding relational identity mismatch")
	}
	return value, true, nil
}

func (transaction *configurationTransaction) LoadPipeline(
	ctx context.Context,
	id devopsv1.ResourceID,
) (devopsv1.Pipeline, bool, error) {
	if err := devopsv1.ValidateID("pipelineId", string(id)); err != nil {
		return devopsv1.Pipeline{}, false, err
	}
	var projectID, bindingID, draftDigest string
	var resourceVersion uint64
	var document []byte
	err := transaction.tx.QueryRow(ctx,
		`SELECT project_id, repository_binding_id, draft_digest, resource_version, document
		   FROM delivery.pipelines WHERE tenant_id = $1 AND id = $2`,
		string(transaction.tenantID), string(id),
	).Scan(&projectID, &bindingID, &draftDigest, &resourceVersion, &document)
	if errors.Is(err, pgx.ErrNoRows) {
		return devopsv1.Pipeline{}, false, nil
	}
	if err != nil {
		return devopsv1.Pipeline{}, false, fmt.Errorf("load Pipeline: %w", err)
	}
	var value devopsv1.Pipeline
	if err := decodeDocument("Pipeline", document, &value); err != nil {
		return value, false, err
	}
	if err := devopsv1.ValidatePipeline(value); err != nil {
		return value, false, fmt.Errorf("validate stored Pipeline: %w", err)
	}
	if value.Metadata.ID != id || value.Metadata.Scope.TenantID != transaction.tenantID ||
		value.Metadata.ResourceVersion != resourceVersion || string(value.ProjectID) != projectID ||
		string(value.Draft.Spec.RepositoryBindingID) != bindingID || value.Draft.ContentDigest != draftDigest {
		return value, false, errors.New("stored Pipeline relational identity mismatch")
	}
	return value, true, nil
}

func (transaction *configurationTransaction) LoadPipelineRevision(
	ctx context.Context,
	id devopsv1.ResourceID,
) (devopsv1.PipelineRevision, bool, error) {
	if err := devopsv1.ValidateID("pipelineRevisionId", string(id)); err != nil {
		return devopsv1.PipelineRevision{}, false, err
	}
	var pipelineID, projectID, bindingID, bindingDigest, contentDigest string
	var revision uint64
	var activatedAt time.Time
	var document []byte
	err := transaction.tx.QueryRow(ctx,
		`SELECT pipeline_id, project_id, repository_binding_id, repository_binding_digest,
		        revision, content_digest, activated_at, document
		   FROM delivery.pipeline_revisions WHERE tenant_id = $1 AND id = $2`,
		string(transaction.tenantID), string(id),
	).Scan(&pipelineID, &projectID, &bindingID, &bindingDigest, &revision, &contentDigest, &activatedAt, &document)
	if errors.Is(err, pgx.ErrNoRows) {
		return devopsv1.PipelineRevision{}, false, nil
	}
	if err != nil {
		return devopsv1.PipelineRevision{}, false, fmt.Errorf("load PipelineRevision: %w", err)
	}
	var value devopsv1.PipelineRevision
	if err := decodeDocument("PipelineRevision", document, &value); err != nil {
		return value, false, err
	}
	if err := devopsv1.ValidatePipelineRevision(value); err != nil {
		return value, false, fmt.Errorf("validate stored PipelineRevision: %w", err)
	}
	if value.ID != id || value.Scope.TenantID != transaction.tenantID ||
		string(value.PipelineID) != pipelineID || string(value.ProjectID) != projectID ||
		string(value.Spec.RepositoryBindingID) != bindingID || value.Spec.RepositoryBindingDigest != bindingDigest ||
		value.Revision != revision || value.ContentDigest != contentDigest || !value.ActivatedAt.Equal(activatedAt.UTC()) {
		return value, false, errors.New("stored PipelineRevision relational identity mismatch")
	}
	return value, true, nil
}

func (transaction *configurationTransaction) queryResource(
	ctx context.Context,
	table string,
	id devopsv1.ResourceID,
	resourceVersion *uint64,
	document *[]byte,
) error {
	if err := devopsv1.ValidateID("resourceId", string(id)); err != nil {
		return err
	}
	if table != "projects" {
		return errors.New("unsupported delivery resource table")
	}
	return transaction.tx.QueryRow(ctx,
		`SELECT resource_version, document FROM delivery.projects WHERE tenant_id = $1 AND id = $2`,
		string(transaction.tenantID), string(id),
	).Scan(resourceVersion, document)
}

func decodeDocument[T any](kind string, document []byte, target *T) error {
	if len(document) == 0 {
		return fmt.Errorf("stored %s document is empty", kind)
	}
	decoder := json.NewDecoder(bytes.NewReader(document))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return fmt.Errorf("decode stored %s document: %w", kind, err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			return fmt.Errorf("stored %s document contains trailing JSON", kind)
		}
		return fmt.Errorf("decode stored %s document trailer: %w", kind, err)
	}
	return nil
}
