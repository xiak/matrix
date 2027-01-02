BEGIN;
SET LOCAL ROLE matrix_devops_owner;

REVOKE ALL ON SCHEMA delivery FROM PUBLIC;
GRANT USAGE ON SCHEMA delivery
    TO matrix_devops_api, matrix_devops_check_reporter,
       matrix_devops_source_fetcher,
       matrix_devops_worker, matrix_devops_source_observer;

CREATE OR REPLACE FUNCTION delivery.current_tenant_id()
RETURNS text
LANGUAGE sql
STABLE
PARALLEL SAFE
SET search_path = pg_catalog, pg_temp
AS $function$
    SELECT CASE
        WHEN current_setting('matrix.devops_tenant_id', true)
            COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        THEN current_setting('matrix.devops_tenant_id', true)
        ELSE NULL
    END
$function$;

CREATE TABLE IF NOT EXISTS delivery.projects (
    tenant_id text COLLATE "C" NOT NULL,
    id text COLLATE "C" NOT NULL,
    resource_version bigint NOT NULL,
    document jsonb NOT NULL,
    PRIMARY KEY (tenant_id, id),
    CONSTRAINT projects_ids_valid CHECK (
        tenant_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
    ),
    CONSTRAINT projects_version_valid CHECK (
        resource_version BETWEEN 1 AND 9007199254740991
    ),
    CONSTRAINT projects_document_identity CHECK (
        document->>'apiVersion' = 'devops.matrix.xiak.com/v1'
        AND document->>'kind' = 'DevOpsProject'
        AND document#>>'{metadata,id}' = id
        AND document#>>'{metadata,scope,tenantId}' = tenant_id
        AND CASE
            WHEN document#>>'{metadata,resourceVersion}' ~ '^[1-9][0-9]*$'
            THEN (document#>>'{metadata,resourceVersion}')::numeric = resource_version
            ELSE false
        END
    )
);

CREATE TABLE IF NOT EXISTS delivery.source_connections (
    tenant_id text COLLATE "C" NOT NULL,
    id text COLLATE "C" NOT NULL,
    adapter_id text COLLATE "C" NOT NULL,
    resource_version bigint NOT NULL,
    document jsonb NOT NULL,
    PRIMARY KEY (tenant_id, id),
    CONSTRAINT source_connections_ids_valid CHECK (
        tenant_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND adapter_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
    ),
    CONSTRAINT source_connections_version_valid CHECK (
        resource_version BETWEEN 1 AND 9007199254740991
    ),
    CONSTRAINT source_connections_document_identity CHECK (
        document->>'apiVersion' = 'devops.matrix.xiak.com/v1'
        AND document->>'kind' = 'SourceConnection'
        AND document#>>'{metadata,id}' = id
        AND document#>>'{metadata,scope,tenantId}' = tenant_id
        AND document#>>'{spec,adapterId}' = adapter_id
        AND CASE
            WHEN document#>>'{metadata,resourceVersion}' ~ '^[1-9][0-9]*$'
            THEN (document#>>'{metadata,resourceVersion}')::numeric = resource_version
            ELSE false
        END
    )
);

CREATE TABLE IF NOT EXISTS delivery.repository_bindings (
    tenant_id text COLLATE "C" NOT NULL,
    id text COLLATE "C" NOT NULL,
    project_id text COLLATE "C" NOT NULL,
    source_connection_id text COLLATE "C" NOT NULL,
    external_repository_id text COLLATE "C" NOT NULL,
    content_digest text COLLATE "C" NOT NULL,
    resource_version bigint NOT NULL,
    document jsonb NOT NULL,
    PRIMARY KEY (tenant_id, id),
    CONSTRAINT repository_bindings_project_identity_uq UNIQUE (tenant_id, id, project_id),
    CONSTRAINT repository_bindings_project_fk FOREIGN KEY (tenant_id, project_id)
        REFERENCES delivery.projects (tenant_id, id),
    CONSTRAINT repository_bindings_connection_fk FOREIGN KEY (tenant_id, source_connection_id)
        REFERENCES delivery.source_connections (tenant_id, id),
    CONSTRAINT repository_bindings_ids_valid CHECK (
        tenant_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND project_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND source_connection_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND external_repository_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
    ),
    CONSTRAINT repository_bindings_digest_valid CHECK (
        content_digest COLLATE "C" ~ '^sha256:[0-9a-f]{64}$'
    ),
    CONSTRAINT repository_bindings_version_valid CHECK (
        resource_version BETWEEN 1 AND 9007199254740991
    ),
    CONSTRAINT repository_bindings_document_identity CHECK (
        document->>'apiVersion' = 'devops.matrix.xiak.com/v1'
        AND document->>'kind' = 'RepositoryBinding'
        AND document#>>'{metadata,id}' = id
        AND document#>>'{metadata,scope,tenantId}' = tenant_id
        AND document->>'projectId' = project_id
        AND document#>>'{spec,sourceConnectionId}' = source_connection_id
        AND document#>>'{spec,externalRepositoryId}' = external_repository_id
        AND document->>'contentDigest' = content_digest
        AND CASE
            WHEN document#>>'{metadata,resourceVersion}' ~ '^[1-9][0-9]*$'
            THEN (document#>>'{metadata,resourceVersion}')::numeric = resource_version
            ELSE false
        END
    )
);

CREATE TABLE IF NOT EXISTS delivery.repository_binding_revisions (
    tenant_id text COLLATE "C" NOT NULL,
    binding_id text COLLATE "C" NOT NULL,
    project_id text COLLATE "C" NOT NULL,
    source_connection_id text COLLATE "C" NOT NULL,
    external_repository_id text COLLATE "C" NOT NULL,
    content_digest text COLLATE "C" NOT NULL,
    resource_version bigint NOT NULL,
    created_at timestamptz(6) NOT NULL,
    document jsonb NOT NULL,
    PRIMARY KEY (tenant_id, binding_id, content_digest),
    CONSTRAINT repository_binding_revisions_version_uq UNIQUE (
        tenant_id, binding_id, resource_version
    ),
    CONSTRAINT repository_binding_revisions_project_identity_uq UNIQUE (
        tenant_id, binding_id, content_digest, project_id
    ),
    CONSTRAINT repository_binding_revisions_binding_fk FOREIGN KEY (tenant_id, binding_id)
        REFERENCES delivery.repository_bindings (tenant_id, id),
    CONSTRAINT repository_binding_revisions_project_fk FOREIGN KEY (tenant_id, project_id)
        REFERENCES delivery.projects (tenant_id, id),
    CONSTRAINT repository_binding_revisions_connection_fk FOREIGN KEY (tenant_id, source_connection_id)
        REFERENCES delivery.source_connections (tenant_id, id),
    CONSTRAINT repository_binding_revisions_values_valid CHECK (
        tenant_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND binding_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND project_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND source_connection_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND external_repository_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND content_digest COLLATE "C" ~ '^sha256:[0-9a-f]{64}$'
        AND resource_version BETWEEN 1 AND 9007199254740991
    ),
    CONSTRAINT repository_binding_revisions_document_identity CHECK (
        document->>'apiVersion' = 'devops.matrix.xiak.com/v1'
        AND document->>'kind' = 'RepositoryBinding'
        AND document#>>'{metadata,id}' = binding_id
        AND document#>>'{metadata,scope,tenantId}' = tenant_id
        AND document->>'projectId' = project_id
        AND document#>>'{spec,sourceConnectionId}' = source_connection_id
        AND document#>>'{spec,externalRepositoryId}' = external_repository_id
        AND document->>'contentDigest' = content_digest
        AND CASE
            WHEN document#>>'{metadata,resourceVersion}' ~ '^[1-9][0-9]*$'
            THEN (document#>>'{metadata,resourceVersion}')::numeric = resource_version
            ELSE false
        END
        AND (document#>>'{metadata,updatedAt}')::timestamptz = created_at
    )
);

DROP POLICY IF EXISTS owner_schema_upgrade ON delivery.repository_bindings;
CREATE POLICY owner_schema_upgrade ON delivery.repository_bindings
    TO matrix_devops_owner USING (true) WITH CHECK (true);
DROP POLICY IF EXISTS owner_schema_upgrade ON delivery.repository_binding_revisions;
CREATE POLICY owner_schema_upgrade ON delivery.repository_binding_revisions
    TO matrix_devops_owner USING (true) WITH CHECK (true);

ALTER TABLE delivery.repository_bindings
    ADD COLUMN IF NOT EXISTS external_repository_id text COLLATE "C";
UPDATE delivery.repository_bindings
   SET external_repository_id = document#>>'{spec,externalRepositoryId}'
 WHERE external_repository_id IS NULL;
ALTER TABLE delivery.repository_bindings
    ALTER COLUMN external_repository_id SET NOT NULL,
    DROP CONSTRAINT IF EXISTS repository_bindings_ids_valid,
    DROP CONSTRAINT IF EXISTS repository_bindings_document_identity;
ALTER TABLE delivery.repository_bindings
    ADD CONSTRAINT repository_bindings_ids_valid CHECK (
        tenant_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND project_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND source_connection_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND external_repository_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
    ),
    ADD CONSTRAINT repository_bindings_document_identity CHECK (
        document->>'apiVersion' = 'devops.matrix.xiak.com/v1'
        AND document->>'kind' = 'RepositoryBinding'
        AND document#>>'{metadata,id}' = id
        AND document#>>'{metadata,scope,tenantId}' = tenant_id
        AND document->>'projectId' = project_id
        AND document#>>'{spec,sourceConnectionId}' = source_connection_id
        AND document#>>'{spec,externalRepositoryId}' = external_repository_id
        AND document->>'contentDigest' = content_digest
        AND CASE
            WHEN document#>>'{metadata,resourceVersion}' ~ '^[1-9][0-9]*$'
            THEN (document#>>'{metadata,resourceVersion}')::numeric = resource_version
            ELSE false
        END
    );

ALTER TABLE delivery.repository_binding_revisions
    ADD COLUMN IF NOT EXISTS external_repository_id text COLLATE "C";
UPDATE delivery.repository_binding_revisions
   SET external_repository_id = document#>>'{spec,externalRepositoryId}'
 WHERE external_repository_id IS NULL;
ALTER TABLE delivery.repository_binding_revisions
    ALTER COLUMN external_repository_id SET NOT NULL,
    DROP CONSTRAINT IF EXISTS repository_binding_revisions_values_valid,
    DROP CONSTRAINT IF EXISTS repository_binding_revisions_document_identity;
ALTER TABLE delivery.repository_binding_revisions
    ADD CONSTRAINT repository_binding_revisions_values_valid CHECK (
        tenant_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND binding_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND project_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND source_connection_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND external_repository_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND content_digest COLLATE "C" ~ '^sha256:[0-9a-f]{64}$'
        AND resource_version BETWEEN 1 AND 9007199254740991
    ),
    ADD CONSTRAINT repository_binding_revisions_document_identity CHECK (
        document->>'apiVersion' = 'devops.matrix.xiak.com/v1'
        AND document->>'kind' = 'RepositoryBinding'
        AND document#>>'{metadata,id}' = binding_id
        AND document#>>'{metadata,scope,tenantId}' = tenant_id
        AND document->>'projectId' = project_id
        AND document#>>'{spec,sourceConnectionId}' = source_connection_id
        AND document#>>'{spec,externalRepositoryId}' = external_repository_id
        AND document->>'contentDigest' = content_digest
        AND CASE
            WHEN document#>>'{metadata,resourceVersion}' ~ '^[1-9][0-9]*$'
            THEN (document#>>'{metadata,resourceVersion}')::numeric = resource_version
            ELSE false
        END
        AND (document#>>'{metadata,updatedAt}')::timestamptz = created_at
    );

DO $matrix_repository_source_identity_constraints$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_constraint
         WHERE connamespace = 'delivery'::regnamespace
           AND conname = 'repository_bindings_source_repository_uq'
    ) THEN
        ALTER TABLE delivery.repository_bindings
            ADD CONSTRAINT repository_bindings_source_repository_uq
            UNIQUE (tenant_id, source_connection_id, external_repository_id);
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_constraint
         WHERE connamespace = 'delivery'::regnamespace
           AND conname = 'repository_binding_revisions_source_identity_uq'
    ) THEN
        ALTER TABLE delivery.repository_binding_revisions
            ADD CONSTRAINT repository_binding_revisions_source_identity_uq
            UNIQUE (
                tenant_id, binding_id, content_digest, project_id,
                source_connection_id, external_repository_id
            );
    END IF;
END
$matrix_repository_source_identity_constraints$;

CREATE INDEX IF NOT EXISTS repository_bindings_project_page
    ON delivery.repository_bindings (tenant_id, project_id, id);

DROP POLICY owner_schema_upgrade ON delivery.repository_bindings;
DROP POLICY owner_schema_upgrade ON delivery.repository_binding_revisions;

CREATE TABLE IF NOT EXISTS delivery.pipelines (
    tenant_id text COLLATE "C" NOT NULL,
    id text COLLATE "C" NOT NULL,
    project_id text COLLATE "C" NOT NULL,
    repository_binding_id text COLLATE "C" NOT NULL,
    draft_digest text COLLATE "C" NOT NULL,
    active_revision_id text COLLATE "C",
    active_revision bigint,
    active_revision_digest text COLLATE "C",
    resource_version bigint NOT NULL,
    document jsonb NOT NULL,
    PRIMARY KEY (tenant_id, id),
    CONSTRAINT pipelines_project_identity_uq UNIQUE (tenant_id, id, project_id),
    CONSTRAINT pipelines_project_fk FOREIGN KEY (tenant_id, project_id)
        REFERENCES delivery.projects (tenant_id, id),
    CONSTRAINT pipelines_binding_fk FOREIGN KEY (tenant_id, repository_binding_id, project_id)
        REFERENCES delivery.repository_bindings (tenant_id, id, project_id),
    CONSTRAINT pipelines_values_valid CHECK (
        tenant_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND project_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND repository_binding_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND draft_digest COLLATE "C" ~ '^sha256:[0-9a-f]{64}$'
        AND resource_version BETWEEN 1 AND 9007199254740991
        AND num_nonnulls(active_revision_id, active_revision, active_revision_digest) IN (0, 3)
        AND (active_revision IS NULL OR active_revision BETWEEN 1 AND 9007199254740991)
        AND (active_revision_digest IS NULL OR active_revision_digest COLLATE "C" ~ '^sha256:[0-9a-f]{64}$')
    ),
    CONSTRAINT pipelines_document_identity CHECK (
        document->>'apiVersion' = 'devops.matrix.xiak.com/v1'
        AND document->>'kind' = 'Pipeline'
        AND document#>>'{metadata,id}' = id
        AND document#>>'{metadata,scope,tenantId}' = tenant_id
        AND document->>'projectId' = project_id
        AND document#>>'{draft,spec,repositoryBindingId}' = repository_binding_id
        AND document#>>'{draft,contentDigest}' = draft_digest
        AND CASE
            WHEN document#>>'{metadata,resourceVersion}' ~ '^[1-9][0-9]*$'
            THEN (document#>>'{metadata,resourceVersion}')::numeric = resource_version
            ELSE false
        END
        AND (
            (active_revision_id IS NULL AND NOT (document ? 'activeRevision'))
            OR (
                document#>>'{activeRevision,id}' = active_revision_id
                AND (document#>>'{activeRevision,revision}')::numeric = active_revision
                AND document#>>'{activeRevision,contentDigest}' = active_revision_digest
            )
        )
    )
);

CREATE TABLE IF NOT EXISTS delivery.pipeline_revisions (
    tenant_id text COLLATE "C" NOT NULL,
    id text COLLATE "C" NOT NULL,
    pipeline_id text COLLATE "C" NOT NULL,
    project_id text COLLATE "C" NOT NULL,
    repository_binding_id text COLLATE "C" NOT NULL,
    repository_binding_digest text COLLATE "C" NOT NULL,
    revision bigint NOT NULL,
    content_digest text COLLATE "C" NOT NULL,
    activated_at timestamptz(6) NOT NULL,
    document jsonb NOT NULL,
    PRIMARY KEY (tenant_id, id),
    CONSTRAINT pipeline_revisions_number_uq UNIQUE (tenant_id, pipeline_id, revision),
    CONSTRAINT pipeline_revisions_active_identity_uq UNIQUE (
        tenant_id, id, pipeline_id, revision, content_digest
    ),
    CONSTRAINT pipeline_revisions_pipeline_fk FOREIGN KEY (tenant_id, pipeline_id, project_id)
        REFERENCES delivery.pipelines (tenant_id, id, project_id),
    CONSTRAINT pipeline_revisions_binding_snapshot_fk FOREIGN KEY (
        tenant_id, repository_binding_id, repository_binding_digest, project_id
    ) REFERENCES delivery.repository_binding_revisions (
        tenant_id, binding_id, content_digest, project_id
    ),
    CONSTRAINT pipeline_revisions_values_valid CHECK (
        tenant_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND pipeline_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND project_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND repository_binding_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND repository_binding_digest COLLATE "C" ~ '^sha256:[0-9a-f]{64}$'
        AND revision BETWEEN 1 AND 9007199254740991
        AND content_digest COLLATE "C" ~ '^sha256:[0-9a-f]{64}$'
    ),
    CONSTRAINT pipeline_revisions_document_identity CHECK (
        document->>'apiVersion' = 'devops.matrix.xiak.com/v1'
        AND document->>'kind' = 'PipelineRevision'
        AND document->>'id' = id
        AND document#>>'{scope,tenantId}' = tenant_id
        AND document->>'pipelineId' = pipeline_id
        AND document->>'projectId' = project_id
        AND document#>>'{spec,repositoryBindingId}' = repository_binding_id
        AND document#>>'{spec,repositoryBindingDigest}' = repository_binding_digest
        AND (document->>'revision')::numeric = revision
        AND document->>'contentDigest' = content_digest
        AND (document->>'activatedAt')::timestamptz = activated_at
    )
);

DO $matrix_pipeline_active_fk$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_constraint
         WHERE connamespace = 'delivery'::regnamespace
           AND conname = 'pipelines_active_revision_fk'
    ) THEN
        ALTER TABLE delivery.pipelines
            ADD CONSTRAINT pipelines_active_revision_fk
            FOREIGN KEY (
                tenant_id, active_revision_id, id, active_revision, active_revision_digest
            ) REFERENCES delivery.pipeline_revisions (
                tenant_id, id, pipeline_id, revision, content_digest
            ) DEFERRABLE INITIALLY DEFERRED;
    END IF;
END
$matrix_pipeline_active_fk$;

DO $matrix_pipeline_run_revision_identity$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_constraint
         WHERE connamespace = 'delivery'::regnamespace
           AND conname = 'pipeline_revisions_run_identity_uq'
    ) THEN
        ALTER TABLE delivery.pipeline_revisions
            ADD CONSTRAINT pipeline_revisions_run_identity_uq UNIQUE (
                tenant_id, id, content_digest, pipeline_id, project_id,
                repository_binding_id, repository_binding_digest
            );
    END IF;
END
$matrix_pipeline_run_revision_identity$;

DO $matrix_pipeline_build_receipt_identity$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_constraint
         WHERE connamespace = 'delivery'::regnamespace
           AND conname = 'pipeline_revisions_build_receipt_uq'
    ) THEN
        ALTER TABLE delivery.pipeline_revisions
            ADD CONSTRAINT pipeline_revisions_build_receipt_uq UNIQUE (
                tenant_id, id, content_digest
            );
    END IF;
END
$matrix_pipeline_build_receipt_identity$;

CREATE TABLE IF NOT EXISTS delivery.source_events (
    tenant_id text COLLATE "C" NOT NULL,
    id text COLLATE "C" NOT NULL,
    project_id text COLLATE "C" NOT NULL,
    source_connection_id text COLLATE "C" NOT NULL,
    repository_binding_id text COLLATE "C" NOT NULL,
    repository_binding_digest text COLLATE "C" NOT NULL,
    external_repository_id text COLLATE "C" NOT NULL,
    delivery_id text COLLATE "C" NOT NULL,
    canonical_payload_digest text COLLATE "C" NOT NULL,
    content_digest text COLLATE "C" NOT NULL,
    received_at timestamptz(6) NOT NULL,
    document jsonb NOT NULL,
    PRIMARY KEY (tenant_id, id),
    CONSTRAINT source_events_delivery_uq UNIQUE (
        tenant_id, source_connection_id, delivery_id
    ),
    CONSTRAINT source_events_run_identity_uq UNIQUE (
        tenant_id, id, content_digest, project_id,
        repository_binding_id, repository_binding_digest
    ),
    CONSTRAINT source_events_binding_snapshot_fk FOREIGN KEY (
        tenant_id, repository_binding_id, repository_binding_digest,
        project_id, source_connection_id, external_repository_id
    ) REFERENCES delivery.repository_binding_revisions (
        tenant_id, binding_id, content_digest,
        project_id, source_connection_id, external_repository_id
    ),
    CONSTRAINT source_events_values_valid CHECK (
        tenant_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND id COLLATE "C" ~ '^source-event-[0-9a-f]{48}$'
        AND project_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND source_connection_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND repository_binding_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND external_repository_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND delivery_id COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
        AND repository_binding_digest COLLATE "C" ~ '^sha256:[0-9a-f]{64}$'
        AND canonical_payload_digest COLLATE "C" ~ '^sha256:[0-9a-f]{64}$'
        AND content_digest COLLATE "C" ~ '^sha256:[0-9a-f]{64}$'
    ),
    CONSTRAINT source_events_document_identity CHECK (
        document->>'apiVersion' = 'devops.matrix.xiak.com/v1'
        AND document->>'kind' = 'SourceEvent'
        AND document->>'id' = id
        AND document#>>'{scope,tenantId}' = tenant_id
        AND document#>>'{spec,projectId}' = project_id
        AND document#>>'{spec,sourceConnectionId}' = source_connection_id
        AND document#>>'{spec,repositoryBindingId}' = repository_binding_id
        AND document#>>'{spec,repositoryBindingDigest}' = repository_binding_digest
        AND document#>>'{spec,externalRepositoryId}' = external_repository_id
        AND document#>>'{spec,deliveryId}' = delivery_id
        AND document#>>'{spec,canonicalPayloadDigest}' = canonical_payload_digest
        AND document->>'contentDigest' = content_digest
        AND (document->>'receivedAt')::timestamptz = received_at
    )
);

CREATE TABLE IF NOT EXISTS delivery.pipeline_runs (
    tenant_id text COLLATE "C" NOT NULL,
    id text COLLATE "C" NOT NULL,
    input_digest text COLLATE "C" NOT NULL,
    source_event_id text COLLATE "C" NOT NULL,
    source_event_digest text COLLATE "C" NOT NULL,
    pipeline_id text COLLATE "C" NOT NULL,
    project_id text COLLATE "C" NOT NULL,
    pipeline_revision_id text COLLATE "C" NOT NULL,
    pipeline_revision_digest text COLLATE "C" NOT NULL,
    repository_binding_id text COLLATE "C" NOT NULL,
    repository_binding_digest text COLLATE "C" NOT NULL,
    replay_of_run_id text COLLATE "C",
    replay_command_id text COLLATE "C",
    creation_operation_id text COLLATE "C" NOT NULL,
    state text COLLATE "C" NOT NULL,
    stage text COLLATE "C" NOT NULL,
    reason text COLLATE "C",
    resource_version bigint NOT NULL,
    cancellation_requested_at timestamptz(6),
    completed_at timestamptz(6),
    created_at timestamptz(6) NOT NULL,
    updated_at timestamptz(6) NOT NULL,
    document jsonb NOT NULL,
    PRIMARY KEY (tenant_id, id),
    CONSTRAINT pipeline_runs_replay_command_uq UNIQUE (
        tenant_id, replay_command_id
    ),
    CONSTRAINT pipeline_runs_source_event_fk FOREIGN KEY (
        tenant_id, source_event_id, source_event_digest, project_id,
        repository_binding_id, repository_binding_digest
    ) REFERENCES delivery.source_events (
        tenant_id, id, content_digest, project_id,
        repository_binding_id, repository_binding_digest
    ),
    CONSTRAINT pipeline_runs_revision_fk FOREIGN KEY (
        tenant_id, pipeline_revision_id, pipeline_revision_digest,
        pipeline_id, project_id, repository_binding_id,
        repository_binding_digest
    ) REFERENCES delivery.pipeline_revisions (
        tenant_id, id, content_digest, pipeline_id, project_id,
        repository_binding_id, repository_binding_digest
    ),
    CONSTRAINT pipeline_runs_replay_source_fk FOREIGN KEY (
        tenant_id, replay_of_run_id
    ) REFERENCES delivery.pipeline_runs (tenant_id, id),
    CONSTRAINT pipeline_runs_values_valid CHECK (
        tenant_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND id COLLATE "C" ~ '^pipeline-run-[0-9a-f]{48}$'
        AND source_event_id COLLATE "C" ~ '^source-event-[0-9a-f]{48}$'
        AND pipeline_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND project_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND pipeline_revision_id COLLATE "C" ~ '^pipeline-revision-[0-9a-f]{48}$'
        AND repository_binding_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND source_event_digest COLLATE "C" ~ '^sha256:[0-9a-f]{64}$'
        AND pipeline_revision_digest COLLATE "C" ~ '^sha256:[0-9a-f]{64}$'
        AND repository_binding_digest COLLATE "C" ~ '^sha256:[0-9a-f]{64}$'
        AND resource_version BETWEEN 1 AND 9007199254740991
        AND updated_at >= created_at
        AND state IN (
            'QUEUED', 'FETCHING', 'VERIFYING', 'REPORTING', 'SUCCEEDED',
            'FAILED', 'CANCELLED', 'RECONCILING', 'MANUAL_INTERVENTION'
        )
        AND stage IN ('RECEIVE', 'FETCH', 'VERIFY', 'REPORT')
        AND (reason IS NULL OR reason IN (
            'EVENT_ADMITTED', 'COMPLETED', 'SOURCE_UNAVAILABLE',
            'COMMIT_MISMATCH', 'EXECUTOR_UNAVAILABLE', 'VERIFICATION_FAILED',
            'DEADLINE_EXCEEDED', 'REPORT_UNAVAILABLE', 'REPORT_CONFLICT',
            'CANCELLED', 'EXTERNAL_EFFECT_UNCERTAIN',
            'RECONCILIATION_EXHAUSTED'
        ))
        AND (
            (state = 'QUEUED' AND stage = 'RECEIVE'
                AND reason = 'EVENT_ADMITTED' AND resource_version = 1
                AND completed_at IS NULL AND created_at = updated_at)
            OR (state = 'FETCHING' AND stage = 'FETCH'
                AND reason IS NULL AND completed_at IS NULL)
            OR (state = 'VERIFYING' AND stage = 'VERIFY'
                AND reason IS NULL AND completed_at IS NULL)
            OR (state = 'REPORTING' AND stage = 'REPORT'
                AND reason IS NULL AND completed_at IS NULL)
            OR (state = 'SUCCEEDED' AND stage = 'REPORT'
                AND reason = 'COMPLETED' AND completed_at = updated_at)
            OR (state = 'FAILED' AND reason IN (
                    'SOURCE_UNAVAILABLE', 'COMMIT_MISMATCH',
                    'EXECUTOR_UNAVAILABLE', 'VERIFICATION_FAILED',
                    'DEADLINE_EXCEEDED', 'REPORT_UNAVAILABLE', 'REPORT_CONFLICT'
                ) AND completed_at = updated_at)
            OR (state = 'CANCELLED' AND reason = 'CANCELLED'
                AND completed_at = updated_at)
            OR (state = 'RECONCILING' AND stage = 'REPORT'
                AND reason = 'EXTERNAL_EFFECT_UNCERTAIN' AND completed_at IS NULL)
            OR (state = 'MANUAL_INTERVENTION' AND stage = 'REPORT'
                AND reason = 'RECONCILIATION_EXHAUSTED'
                AND completed_at = updated_at)
        )
    ),
    CONSTRAINT pipeline_runs_document_identity CHECK (
        document->>'apiVersion' = 'devops.matrix.xiak.com/v1'
        AND document->>'kind' = 'PipelineRun'
        AND document->>'id' = id
        AND document#>>'{scope,tenantId}' = tenant_id
        AND document->>'projectId' = project_id
        AND document->>'pipelineId' = pipeline_id
        AND document#>>'{input,sourceEventId}' = source_event_id
        AND document#>>'{input,sourceEventDigest}' = source_event_digest
        AND document#>>'{input,pipelineRevisionId}' = pipeline_revision_id
        AND document#>>'{input,pipelineRevisionDigest}' = pipeline_revision_digest
        AND document#>>'{input,repositoryBindingId}' = repository_binding_id
        AND document#>>'{input,repositoryBindingDigest}' = repository_binding_digest
        AND document->>'inputDigest' = input_digest
        AND document#>>'{status,state}' = state
        AND document#>>'{status,stage}' = stage
        AND document#>>'{status,reason}' IS NOT DISTINCT FROM reason
        AND (document#>>'{status,resourceVersion}')::numeric = resource_version
        AND (document#>>'{status,observedAt}')::timestamptz = updated_at
        AND (
            (completed_at IS NULL AND NOT ((document#>'{status}') ? 'completedAt'))
            OR (document#>>'{status,completedAt}')::timestamptz = completed_at
        )
        AND (document->>'createdAt')::timestamptz = created_at
        AND (document->>'updatedAt')::timestamptz = updated_at
    )
);

CREATE INDEX IF NOT EXISTS pipeline_runs_tenant_queue_idx
    ON delivery.pipeline_runs (tenant_id, state, created_at, id);
CREATE INDEX IF NOT EXISTS pipeline_runs_project_changes_idx
    ON delivery.pipeline_runs (tenant_id, project_id, created_at DESC, id DESC);

DROP POLICY IF EXISTS owner_schema_upgrade ON delivery.pipeline_runs;
CREATE POLICY owner_schema_upgrade ON delivery.pipeline_runs
    TO matrix_devops_owner USING (true) WITH CHECK (true);

ALTER TABLE delivery.pipeline_runs
    ADD COLUMN IF NOT EXISTS input_digest text COLLATE "C";
ALTER TABLE delivery.pipeline_runs
    ADD COLUMN IF NOT EXISTS cancellation_requested_at timestamptz(6);
ALTER TABLE delivery.pipeline_runs
    ADD COLUMN IF NOT EXISTS replay_of_run_id text COLLATE "C";
ALTER TABLE delivery.pipeline_runs
    ADD COLUMN IF NOT EXISTS replay_command_id text COLLATE "C";
ALTER TABLE delivery.pipeline_runs
    ADD COLUMN IF NOT EXISTS creation_operation_id text COLLATE "C";
UPDATE delivery.pipeline_runs
   SET input_digest = document->>'inputDigest'
 WHERE input_digest IS NULL;
UPDATE delivery.pipeline_runs
   SET cancellation_requested_at =
       (document#>>'{status,cancellationRequestedAt}')::timestamptz
 WHERE cancellation_requested_at IS NULL
   AND document#>'{status}' ? 'cancellationRequestedAt';
UPDATE delivery.pipeline_runs
   SET cancellation_requested_at = completed_at,
       document = jsonb_set(
           document,
           '{status,cancellationRequestedAt}',
           to_jsonb(to_char(
               completed_at AT TIME ZONE 'UTC',
               'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'
           )),
           true
       )
 WHERE state = 'CANCELLED'
   AND cancellation_requested_at IS NULL;
UPDATE delivery.pipeline_runs
   SET creation_operation_id = id
 WHERE creation_operation_id IS NULL;
ALTER TABLE delivery.pipeline_runs
    ALTER COLUMN input_digest SET NOT NULL;
ALTER TABLE delivery.pipeline_runs
    ALTER COLUMN creation_operation_id SET NOT NULL;

ALTER TABLE delivery.pipeline_runs
    DROP CONSTRAINT IF EXISTS pipeline_runs_event_revision_uq;
CREATE UNIQUE INDEX IF NOT EXISTS pipeline_runs_event_revision_original_uq
    ON delivery.pipeline_runs (
        tenant_id, source_event_id, pipeline_revision_id
    )
    WHERE replay_of_run_id IS NULL;

CREATE INDEX IF NOT EXISTS pipeline_runs_direct_replays_idx
    ON delivery.pipeline_runs (tenant_id, project_id, replay_of_run_id, created_at DESC, id DESC)
    WHERE replay_of_run_id IS NOT NULL;

DO $matrix_pipeline_run_replay_identity$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_constraint
         WHERE connamespace = 'delivery'::regnamespace
           AND conname = 'pipeline_runs_replay_command_uq'
    ) THEN
        ALTER TABLE delivery.pipeline_runs
            ADD CONSTRAINT pipeline_runs_replay_command_uq
            UNIQUE (tenant_id, replay_command_id);
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_constraint
         WHERE connamespace = 'delivery'::regnamespace
           AND conname = 'pipeline_runs_replay_source_fk'
    ) THEN
        ALTER TABLE delivery.pipeline_runs
            ADD CONSTRAINT pipeline_runs_replay_source_fk FOREIGN KEY (
                tenant_id, replay_of_run_id
            ) REFERENCES delivery.pipeline_runs (tenant_id, id);
    END IF;
END
$matrix_pipeline_run_replay_identity$;

ALTER TABLE delivery.pipeline_runs
    DROP CONSTRAINT IF EXISTS pipeline_runs_replay_valid;
ALTER TABLE delivery.pipeline_runs
    ADD CONSTRAINT pipeline_runs_replay_valid CHECK (
        (
            replay_of_run_id IS NULL
            AND replay_command_id IS NULL
            AND creation_operation_id = id
            AND NOT (document ? 'replay')
        )
        OR (
            replay_of_run_id IS NOT NULL
            AND replay_command_id IS NOT NULL
            AND creation_operation_id = replay_command_id
            AND replay_of_run_id <> id
            AND replay_of_run_id COLLATE "C" ~ '^pipeline-run-[0-9a-f]{48}$'
            AND replay_command_id COLLATE "C" ~ '^operation-[0-9a-f]{64}$'
            AND document ? 'replay'
            AND jsonb_typeof(document->'replay') = 'object'
            AND (document->'replay') ?& ARRAY[
                'sourceRunId', 'commandId', 'requestedBy'
            ]
            AND ((document->'replay') - ARRAY[
                'sourceRunId', 'commandId', 'requestedBy'
            ]) = '{}'::jsonb
            AND document#>>'{replay,sourceRunId}' = replay_of_run_id
            AND document#>>'{replay,commandId}' = replay_command_id
            AND jsonb_typeof(document#>'{replay,requestedBy}') = 'object'
            AND (document#>'{replay,requestedBy}') ?& ARRAY['kind', 'id']
            AND ((document#>'{replay,requestedBy}') - ARRAY['kind', 'id']) = '{}'::jsonb
            AND document#>>'{replay,requestedBy,kind}' IN (
                'USER', 'SERVICE_ACCOUNT'
            )
            AND document#>>'{replay,requestedBy,id}' COLLATE "C"
                ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        )
    );

ALTER TABLE delivery.pipeline_runs
    DROP CONSTRAINT IF EXISTS pipeline_runs_cancellation_valid;
ALTER TABLE delivery.pipeline_runs
    ADD CONSTRAINT pipeline_runs_cancellation_valid CHECK (
        (
            cancellation_requested_at IS NULL
            AND NOT (document#>'{status}' ? 'cancellationRequestedAt')
            AND state <> 'CANCELLED'
        )
        OR (
            cancellation_requested_at IS NOT NULL
            AND state <> 'QUEUED'
            AND cancellation_requested_at >= created_at
            AND cancellation_requested_at <= updated_at
            AND document#>'{status}' ? 'cancellationRequestedAt'
            AND (document#>>'{status,cancellationRequestedAt}')::timestamptz
                = cancellation_requested_at
        )
    );

DO $matrix_pipeline_run_task_identity$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_constraint
         WHERE connamespace = 'delivery'::regnamespace
           AND conname = 'pipeline_runs_task_identity_uq'
    ) THEN
        ALTER TABLE delivery.pipeline_runs
            ADD CONSTRAINT pipeline_runs_task_identity_uq
            UNIQUE (tenant_id, id, input_digest);
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_constraint
         WHERE connamespace = 'delivery'::regnamespace
           AND conname = 'pipeline_runs_input_digest_valid'
    ) THEN
        ALTER TABLE delivery.pipeline_runs
            ADD CONSTRAINT pipeline_runs_input_digest_valid CHECK (
                input_digest COLLATE "C" ~ '^sha256:[0-9a-f]{64}$'
                AND document->>'inputDigest' = input_digest
            );
    END IF;
END
$matrix_pipeline_run_task_identity$;

DROP POLICY owner_schema_upgrade ON delivery.pipeline_runs;

CREATE TABLE IF NOT EXISTS delivery.pipeline_run_tasks (
    tenant_id text COLLATE "C" NOT NULL,
    run_id text COLLATE "C" NOT NULL,
    input_digest text COLLATE "C" NOT NULL,
    stage text COLLATE "C" NOT NULL,
    attempt bigint NOT NULL,
    command_id text COLLATE "C" NOT NULL,
    status text COLLATE "C" NOT NULL,
    available_at timestamptz(6) NOT NULL,
    lease_owner text COLLATE "C",
    lease_expires_at timestamptz(6),
    fencing_token bigint NOT NULL,
    reconciliation_attempts bigint NOT NULL,
    last_claimed_at timestamptz(6),
    completed_at timestamptz(6),
    created_at timestamptz(6) NOT NULL,
    updated_at timestamptz(6) NOT NULL,
    PRIMARY KEY (tenant_id, run_id, stage, attempt),
    CONSTRAINT pipeline_run_tasks_command_uq UNIQUE (tenant_id, command_id),
    CONSTRAINT pipeline_run_tasks_run_fk FOREIGN KEY (
        tenant_id, run_id, input_digest
    ) REFERENCES delivery.pipeline_runs (tenant_id, id, input_digest)
        ON DELETE CASCADE,
    CONSTRAINT pipeline_run_tasks_values_valid CHECK (
        tenant_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND run_id COLLATE "C" ~ '^pipeline-run-[0-9a-f]{48}$'
        AND input_digest COLLATE "C" ~ '^sha256:[0-9a-f]{64}$'
        AND stage IN ('FETCH', 'VERIFY', 'REPORT')
        AND attempt BETWEEN 1 AND 100
        AND command_id = run_id || ':' || lower(stage) || ':' || attempt::text
        AND command_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND status IN ('INTENT', 'COMPLETED')
        AND fencing_token BETWEEN 0 AND 9007199254740991
        AND reconciliation_attempts BETWEEN 0 AND 10
        AND ((lease_owner IS NULL) = (lease_expires_at IS NULL))
        AND (lease_owner IS NULL OR lease_owner COLLATE "C"
            ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$')
        AND ((fencing_token = 0) = (last_claimed_at IS NULL))
        AND ((status = 'COMPLETED') = (completed_at IS NOT NULL))
        AND (status = 'INTENT' OR lease_owner IS NULL)
        AND available_at >= created_at
        AND updated_at >= created_at
        AND (last_claimed_at IS NULL OR last_claimed_at >= created_at)
        AND (last_claimed_at IS NULL OR updated_at >= last_claimed_at)
        AND (lease_expires_at IS NULL OR lease_expires_at > last_claimed_at)
        AND (completed_at IS NULL OR completed_at >= created_at)
    )
);

CREATE UNIQUE INDEX IF NOT EXISTS pipeline_run_tasks_open_uq
    ON delivery.pipeline_run_tasks (tenant_id, run_id)
    WHERE status = 'INTENT';
CREATE INDEX IF NOT EXISTS pipeline_run_tasks_due_idx
    ON delivery.pipeline_run_tasks (
        status, available_at, lease_expires_at, tenant_id, run_id
    );

CREATE TABLE IF NOT EXISTS delivery.source_archives (
    tenant_id text COLLATE "C" NOT NULL,
    run_id text COLLATE "C" NOT NULL,
    command_id text COLLATE "C" NOT NULL,
    input_digest text COLLATE "C" NOT NULL,
    archive_digest text COLLATE "C" NOT NULL,
    archive_bytes bigint NOT NULL,
    expanded_bytes bigint NOT NULL,
    path_count bigint NOT NULL,
    head_commit text COLLATE "C" NOT NULL,
    trusted_base_commit text COLLATE "C" NOT NULL,
    media_type text COLLATE "C" NOT NULL,
    created_at timestamptz(6) NOT NULL,
    PRIMARY KEY (tenant_id, run_id),
    CONSTRAINT source_archives_command_uq UNIQUE (tenant_id, command_id),
    CONSTRAINT source_archives_run_fk FOREIGN KEY (
        tenant_id, run_id, input_digest
    ) REFERENCES delivery.pipeline_runs (tenant_id, id, input_digest)
        ON DELETE CASCADE,
    CONSTRAINT source_archives_values_valid CHECK (
        tenant_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND run_id COLLATE "C" ~ '^pipeline-run-[0-9a-f]{48}$'
        AND split_part(command_id, ':', 1) = run_id
        AND command_id COLLATE "C"
            ~ '^pipeline-run-[0-9a-f]{48}:fetch:([1-9]|[1-9][0-9]|100)$'
        AND input_digest COLLATE "C" ~ '^sha256:[0-9a-f]{64}$'
        AND archive_digest COLLATE "C" ~ '^sha256:[0-9a-f]{64}$'
        AND archive_bytes BETWEEN 1 AND 67108864
        AND expanded_bytes BETWEEN 0 AND 536870912
        AND path_count BETWEEN 0 AND 20000
        AND head_commit COLLATE "C" ~ '^([0-9a-f]{40}|[0-9a-f]{64})$'
        AND trusted_base_commit COLLATE "C" ~ '^([0-9a-f]{40}|[0-9a-f]{64})$'
        AND media_type = 'application/vnd.matrix.devops.source.v1+tar+gzip'
    )
);

CREATE TABLE IF NOT EXISTS delivery.build_receipts (
    tenant_id text COLLATE "C" NOT NULL,
    run_id text COLLATE "C" NOT NULL,
    command_id text COLLATE "C" NOT NULL,
    input_digest text COLLATE "C" NOT NULL,
    source_archive_digest text COLLATE "C" NOT NULL,
    pipeline_revision_id text COLLATE "C" NOT NULL,
    pipeline_revision_digest text COLLATE "C" NOT NULL,
    executor_id text COLLATE "C",
    executor_profile text COLLATE "C" NOT NULL,
    toolchain_image_digest text COLLATE "C" NOT NULL,
    conclusion text COLLATE "C" NOT NULL,
    content_digest text COLLATE "C" NOT NULL,
    created_at timestamptz(6) NOT NULL,
    document jsonb NOT NULL,
    PRIMARY KEY (tenant_id, run_id),
    CONSTRAINT build_receipts_command_uq UNIQUE (tenant_id, command_id),
    CONSTRAINT build_receipts_identity_uq UNIQUE (
        tenant_id, run_id, content_digest
    ),
    CONSTRAINT build_receipts_run_fk FOREIGN KEY (
        tenant_id, run_id, input_digest
    ) REFERENCES delivery.pipeline_runs (tenant_id, id, input_digest)
        ON DELETE CASCADE,
    CONSTRAINT build_receipts_revision_fk FOREIGN KEY (
        tenant_id, pipeline_revision_id, pipeline_revision_digest
    ) REFERENCES delivery.pipeline_revisions (tenant_id, id, content_digest)
);

-- A joined verification may span multiple executors. Preserve each signed
-- observation on its task; never invent an executor for the entire run.
ALTER TABLE delivery.build_receipts
    ALTER COLUMN executor_id DROP NOT NULL,
    DROP CONSTRAINT IF EXISTS build_receipts_values_valid;
ALTER TABLE delivery.build_receipts
    ADD CONSTRAINT build_receipts_values_valid CHECK (coalesce(
        tenant_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND run_id COLLATE "C" ~ '^pipeline-run-[0-9a-f]{48}$'
        AND split_part(command_id, ':', 1) = run_id
        AND command_id COLLATE "C"
            ~ '^pipeline-run-[0-9a-f]{48}:verify:([1-9]|[1-9][0-9]|100)$'
        AND input_digest COLLATE "C" ~ '^sha256:[0-9a-f]{64}$'
        AND source_archive_digest COLLATE "C" ~ '^sha256:[0-9a-f]{64}$'
        AND pipeline_revision_id COLLATE "C"
            ~ '^pipeline-revision-[0-9a-f]{48}$'
        AND pipeline_revision_digest COLLATE "C" ~ '^sha256:[0-9a-f]{64}$'
        AND executor_profile = 'MATRIX_NATIVE_ISOLATED_V1'
        AND toolchain_image_digest =
            'sha256:07558d5472e9acb5fc5656b485e963602e925e00111b8ad676a804306e711ba3'
        AND conclusion IN ('PASSED', 'FAILED', 'CANCELLED')
        AND content_digest COLLATE "C" ~ '^sha256:[0-9a-f]{64}$'
        AND document->>'tenantId' = tenant_id
        AND document->>'runId' = run_id
        AND document->>'commandId' = command_id
        AND document->>'inputDigest' = input_digest
        AND document->>'sourceArchiveDigest' = source_archive_digest
        AND document->>'pipelineRevisionId' = pipeline_revision_id
        AND document->>'pipelineRevisionDigest' = pipeline_revision_digest
        AND CASE WHEN executor_id IS NULL THEN
            NOT document ?| ARRAY['executorId','runnerProof'] AND document ? 'waves'
            AND conclusion <> 'CANCELLED'
            AND jsonb_array_length(document->'steps') BETWEEN 2 AND 6
            AND jsonb_array_length(document->'waves') BETWEEN 1 AND jsonb_array_length(document->'steps')
            AND jsonb_array_length(jsonb_path_query_array(document, '$.waves[*][*]')) = jsonb_array_length(document->'steps')
            AND document#>>'{steps,0,kind}'='GO_TEST' AND document#>>'{steps,1,kind}'='GO_VET'
        ELSE
            executor_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
            AND document->>'executorId' = executor_id AND NOT document ? 'waves'
        END
        AND document->>'executorProfile' = executor_profile
        AND document->>'toolchainImageDigest' = toolchain_image_digest
        AND document->>'conclusion' = conclusion
        AND document->>'contentDigest' = content_digest
    ,false));

CREATE TABLE IF NOT EXISTS delivery.check_receipts (
    tenant_id text COLLATE "C" NOT NULL,
    run_id text COLLATE "C" NOT NULL,
    command_id text COLLATE "C" NOT NULL,
    input_digest text COLLATE "C" NOT NULL,
    adapter_id text COLLATE "C" NOT NULL,
    source_connection_id text COLLATE "C" NOT NULL,
    repository_binding_id text COLLATE "C" NOT NULL,
    repository_binding_digest text COLLATE "C" NOT NULL,
    head_commit text COLLATE "C" NOT NULL,
    pipeline_revision_id text COLLATE "C" NOT NULL,
    pipeline_revision_digest text COLLATE "C" NOT NULL,
    build_receipt_digest text COLLATE "C" NOT NULL,
    provider_status_id bigint NOT NULL,
    request_digest text COLLATE "C" NOT NULL,
    content_digest text COLLATE "C" NOT NULL,
    created_at timestamptz(6) NOT NULL,
    document jsonb NOT NULL,
    PRIMARY KEY (tenant_id, run_id),
    CONSTRAINT check_receipts_command_uq UNIQUE (tenant_id, command_id),
    CONSTRAINT check_receipts_run_fk FOREIGN KEY (
        tenant_id, run_id, input_digest
    ) REFERENCES delivery.pipeline_runs (tenant_id, id, input_digest)
        ON DELETE CASCADE,
    CONSTRAINT check_receipts_connection_fk FOREIGN KEY (
        tenant_id, source_connection_id
    ) REFERENCES delivery.source_connections (tenant_id, id),
    CONSTRAINT check_receipts_binding_revision_fk FOREIGN KEY (
        tenant_id, repository_binding_id, repository_binding_digest
    ) REFERENCES delivery.repository_binding_revisions (
        tenant_id, binding_id, content_digest
    ),
    CONSTRAINT check_receipts_pipeline_revision_fk FOREIGN KEY (
        tenant_id, pipeline_revision_id, pipeline_revision_digest
    ) REFERENCES delivery.pipeline_revisions (tenant_id, id, content_digest),
    CONSTRAINT check_receipts_build_receipt_fk FOREIGN KEY (
        tenant_id, run_id, build_receipt_digest
    ) REFERENCES delivery.build_receipts (tenant_id, run_id, content_digest)
);
ALTER TABLE delivery.check_receipts DROP CONSTRAINT IF EXISTS check_receipts_values_valid;
ALTER TABLE delivery.check_receipts ADD CONSTRAINT check_receipts_values_valid CHECK (
        tenant_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND run_id COLLATE "C" ~ '^pipeline-run-[0-9a-f]{48}$'
        AND command_id = run_id || ':report:' || split_part(command_id, ':', 3)
        AND command_id COLLATE "C"
            ~ '^pipeline-run-[0-9a-f]{48}:report:([1-9]|[1-9][0-9]|100)$'
        AND input_digest COLLATE "C" ~ '^sha256:[0-9a-f]{64}$'
        AND adapter_id IN (__APPROVED_CHECK_ADAPTER_IDS__)
        AND source_connection_id COLLATE "C"
            ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND repository_binding_id COLLATE "C"
            ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND repository_binding_digest COLLATE "C"
            ~ '^sha256:[0-9a-f]{64}$'
        AND head_commit COLLATE "C" ~ '^[0-9a-f]{40}$'
        AND pipeline_revision_id COLLATE "C"
            ~ '^pipeline-revision-[0-9a-f]{48}$'
        AND pipeline_revision_digest COLLATE "C"
            ~ '^sha256:[0-9a-f]{64}$'
        AND build_receipt_digest COLLATE "C" ~ '^sha256:[0-9a-f]{64}$'
        AND provider_status_id BETWEEN 1 AND 9007199254740991
        AND request_digest COLLATE "C" ~ '^sha256:[0-9a-f]{64}$'
        AND content_digest COLLATE "C" ~ '^sha256:[0-9a-f]{64}$'
        AND document->>'tenantId' = tenant_id
        AND document->>'runId' = run_id
        AND document->>'commandId' = command_id
        AND document->>'inputDigest' = input_digest
        AND document->'adapterId' IS NOT DISTINCT FROM to_jsonb(adapter_id)
        AND document->>'sourceConnectionId' = source_connection_id
        AND document->>'repositoryBindingId' = repository_binding_id
        AND document->>'repositoryBindingDigest' = repository_binding_digest
        AND document->>'headCommit' = head_commit
        AND document->>'pipelineRevisionId' = pipeline_revision_id
        AND document->>'pipelineRevisionDigest' = pipeline_revision_digest
        AND document->>'buildReceiptDigest' = build_receipt_digest
        AND document->>'providerStatusId' = provider_status_id::text
        AND document->>'requestDigest' = request_digest
        AND document->>'contentDigest' = content_digest
);

CREATE TABLE IF NOT EXISTS delivery.pipeline_run_logs (
    tenant_id text COLLATE "C" NOT NULL,
    run_id text COLLATE "C" NOT NULL,
    command_id text COLLATE "C" NOT NULL,
    input_digest text COLLATE "C" NOT NULL,
    execution_id text COLLATE "C" NOT NULL,
    step_ordinal bigint NOT NULL,
    step_kind text COLLATE "C" NOT NULL,
    previous_native_bytes bigint NOT NULL,
    previous_normalized_bytes bigint NOT NULL,
    previous_sequence bigint NOT NULL,
    next_native_bytes bigint NOT NULL,
    next_normalized_bytes bigint NOT NULL,
    last_sequence bigint NOT NULL,
    chunk_count bigint NOT NULL,
    content_digest text COLLATE "C" NOT NULL,
    created_at timestamptz(6) NOT NULL,
    expires_at timestamptz(6) NOT NULL,
    document jsonb NOT NULL,
    PRIMARY KEY (tenant_id, run_id, last_sequence),
    CONSTRAINT pipeline_run_logs_run_fk FOREIGN KEY (
        tenant_id, run_id, input_digest
    ) REFERENCES delivery.pipeline_runs (tenant_id, id, input_digest)
        ON DELETE CASCADE,
    CONSTRAINT pipeline_run_logs_task_fk FOREIGN KEY (
        tenant_id, command_id
    ) REFERENCES delivery.pipeline_run_tasks (tenant_id, command_id)
        ON DELETE CASCADE
);

-- Keep the run cursor in the indexed columns. Independent node batches
-- retain the original execution ID, local byte counters, sequence and hashes.
ALTER TABLE delivery.pipeline_run_logs
    ADD COLUMN IF NOT EXISTS node_command_id text COLLATE "C",
    DROP CONSTRAINT IF EXISTS pipeline_run_logs_command_step_uq,
    DROP CONSTRAINT IF EXISTS pipeline_run_logs_instance_uq,
    DROP CONSTRAINT IF EXISTS pipeline_run_logs_values_valid;
ALTER TABLE delivery.pipeline_run_logs ADD CONSTRAINT pipeline_run_logs_instance_uq
    UNIQUE NULLS NOT DISTINCT (tenant_id,command_id,step_ordinal,node_command_id);
ALTER TABLE delivery.pipeline_run_logs ADD CONSTRAINT pipeline_run_logs_values_valid CHECK (
        tenant_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND run_id COLLATE "C" ~ '^pipeline-run-[0-9a-f]{48}$'
        AND command_id = run_id || ':verify:' ||
            split_part(command_id, ':', 3)
        AND command_id COLLATE "C"
            ~ '^pipeline-run-[0-9a-f]{48}:verify:([1-9]|[1-9][0-9]|100)$'
        AND input_digest COLLATE "C" ~ '^sha256:[0-9a-f]{64}$'
        AND execution_id COLLATE "C" ~ '^sha256:[0-9a-f]{64}$'
        AND (
            (step_ordinal = 1 AND step_kind = 'GO_TEST')
            OR (step_ordinal = 2 AND step_kind = 'GO_VET')
            OR (step_ordinal = 4 AND step_kind = 'SOURCE_FILE_SIZE' AND node_command_id IS NOT NULL)
        )
        AND previous_native_bytes BETWEEN 0 AND 8388608
        AND previous_normalized_bytes BETWEEN 0 AND 8388608
        AND previous_sequence BETWEEN 0 AND 8388608
        AND next_native_bytes BETWEEN 1 AND 8388608
        AND next_normalized_bytes BETWEEN 1 AND 8388608
        AND last_sequence BETWEEN 1 AND 8388608
        AND next_native_bytes > previous_native_bytes
        AND next_normalized_bytes > previous_normalized_bytes
        AND last_sequence > previous_sequence
        AND ((previous_native_bytes = 0) = (previous_normalized_bytes = 0))
        AND chunk_count BETWEEN 1 AND 1024
        AND last_sequence - previous_sequence = chunk_count
        AND content_digest COLLATE "C" ~ '^sha256:[0-9a-f]{64}$'
        AND expires_at = created_at + interval '14 days'
        AND document->>'executionId' = execution_id
        AND (document#>>'{step,ordinal}')::bigint = step_ordinal
        AND document#>>'{step,kind}' = step_kind
        AND (document#>>'{previous,nativeBytes}')::bigint = previous_native_bytes
        AND (document#>>'{previous,normalizedBytes}')::bigint =
            previous_normalized_bytes
        AND (document#>>'{next,nativeBytes}')::bigint = next_native_bytes
        AND (document#>>'{next,normalizedBytes}')::bigint = next_normalized_bytes
        AND CASE WHEN node_command_id IS NULL THEN
                ((previous_native_bytes = 0) = (previous_sequence = 0))
                AND (document#>>'{previous,lastSequence}')::bigint = previous_sequence
                AND (document#>>'{next,lastSequence}')::bigint = last_sequence
            ELSE
                node_command_id = command_id || ':' || step_kind || ':1'
                    || CASE WHEN step_ordinal=4 THEN ':'||split_part(node_command_id,':',6) ELSE '' END
                AND (step_ordinal<>4 OR split_part(node_command_id,':',6) COLLATE "C" ~ '^script-[1-4]$')
                AND previous_native_bytes = 0 AND previous_sequence <= 5120
                AND (document#>>'{previous,lastSequence}')::bigint = 0
                AND (document#>>'{next,lastSequence}')::bigint = chunk_count
            END
        AND jsonb_array_length(document->'chunks') = chunk_count
        AND document->>'contentDigest' = content_digest
    );

CREATE INDEX IF NOT EXISTS pipeline_run_logs_expiry_idx
    ON delivery.pipeline_run_logs (expires_at, tenant_id, run_id);

CREATE TABLE IF NOT EXISTS delivery.mutations (
    tenant_id text COLLATE "C" NOT NULL,
    id text COLLATE "C" NOT NULL,
    mutation_kind text COLLATE "C" NOT NULL,
    command_target_id text COLLATE "C" NOT NULL,
    target_kind text COLLATE "C" NOT NULL,
    target_id text COLLATE "C" NOT NULL,
    idempotency_fingerprint text COLLATE "C" NOT NULL,
    request_digest text COLLATE "C" NOT NULL,
    result_kind text COLLATE "C" NOT NULL,
    created_at timestamptz(6) NOT NULL,
    document jsonb NOT NULL,
    result_document jsonb NOT NULL,
    PRIMARY KEY (tenant_id, id),
    CONSTRAINT mutations_idempotency_uq UNIQUE (tenant_id, idempotency_fingerprint),
    CONSTRAINT mutations_values_valid CHECK (
        tenant_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND command_target_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND target_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND mutation_kind IN (
            'CREATE_PROJECT', 'CREATE_SOURCE_CONNECTION', 'UPDATE_SOURCE_CONNECTION',
            'RECHECK_SOURCE_CONNECTION',
            'CREATE_REPOSITORY_BINDING', 'UPDATE_REPOSITORY_BINDING',
            'RECHECK_REPOSITORY_BINDING',
            'CREATE_PIPELINE', 'UPDATE_PIPELINE_DRAFT', 'ACTIVATE_PIPELINE',
            'CANCEL_PIPELINE_RUN', 'REPLAY_PIPELINE_RUN'
        )
        AND idempotency_fingerprint COLLATE "C" ~ '^sha256:[0-9a-f]{64}$'
        AND request_digest COLLATE "C" ~ '^sha256:[0-9a-f]{64}$'
        AND (
            (mutation_kind = 'CANCEL_PIPELINE_RUN'
                AND command_target_id = target_id
                AND target_kind = 'PIPELINE_RUN'
                AND result_kind = 'PipelineRun')
            OR (mutation_kind = 'REPLAY_PIPELINE_RUN'
                AND command_target_id <> target_id
                AND target_kind = 'PIPELINE_RUN'
                AND result_kind = 'PipelineRun')
            OR (mutation_kind NOT IN (
                    'CANCEL_PIPELINE_RUN', 'REPLAY_PIPELINE_RUN'
                )
                AND target_kind IN (
                    'DEVOPS_PROJECT', 'SOURCE_CONNECTION',
                    'REPOSITORY_BINDING', 'PIPELINE', 'PIPELINE_REVISION'
                )
                AND result_kind IN (
                    'DevOpsProject', 'SourceConnection', 'RepositoryBinding',
                    'Pipeline', 'PipelineActivation'
                ))
        )
    ),
    CONSTRAINT mutations_document_identity CHECK (
        document->>'schemaVersion' = 'v1'
        AND document->>'id' = id
        AND document->>'tenantId' = tenant_id
        AND document->>'kind' = mutation_kind
        AND document->>'commandTargetId' = command_target_id
        AND document#>>'{target,kind}' = target_kind
        AND document#>>'{target,id}' = target_id
        AND document->>'idempotencyFingerprint' = idempotency_fingerprint
        AND document->>'requestDigest' = request_digest
        AND document->>'resultKind' = result_kind
        AND (document->>'createdAt')::timestamptz = created_at
        AND result_document->>'kind' = result_kind
    )
);

CREATE INDEX IF NOT EXISTS source_configuration_revision
    ON delivery.mutations(tenant_id, command_target_id,
        ((result_document#>>'{sourceConnection,metadata,resourceVersion}')::bigint) DESC)
    WHERE mutation_kind IN ('CREATE_SOURCE_CONNECTION','UPDATE_SOURCE_CONNECTION');

ALTER TABLE delivery.mutations
    DROP CONSTRAINT IF EXISTS mutations_values_valid;
ALTER TABLE delivery.mutations
    ADD CONSTRAINT mutations_values_valid CHECK (
        tenant_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND command_target_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND target_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND mutation_kind IN (
            'CREATE_PROJECT', 'CREATE_SOURCE_CONNECTION', 'UPDATE_SOURCE_CONNECTION',
            'RECHECK_SOURCE_CONNECTION',
            'CREATE_REPOSITORY_BINDING', 'UPDATE_REPOSITORY_BINDING',
            'RECHECK_REPOSITORY_BINDING',
            'CREATE_PIPELINE', 'UPDATE_PIPELINE_DRAFT', 'ACTIVATE_PIPELINE',
            'CANCEL_PIPELINE_RUN', 'REPLAY_PIPELINE_RUN'
        )
        AND idempotency_fingerprint COLLATE "C" ~ '^sha256:[0-9a-f]{64}$'
        AND request_digest COLLATE "C" ~ '^sha256:[0-9a-f]{64}$'
        AND (
            (mutation_kind = 'CANCEL_PIPELINE_RUN'
                AND command_target_id = target_id
                AND target_kind = 'PIPELINE_RUN'
                AND result_kind = 'PipelineRun')
            OR (mutation_kind = 'REPLAY_PIPELINE_RUN'
                AND command_target_id <> target_id
                AND target_kind = 'PIPELINE_RUN'
                AND result_kind = 'PipelineRun')
            OR (mutation_kind NOT IN (
                    'CANCEL_PIPELINE_RUN', 'REPLAY_PIPELINE_RUN'
                )
                AND target_kind IN (
                    'DEVOPS_PROJECT', 'SOURCE_CONNECTION',
                    'REPOSITORY_BINDING', 'PIPELINE', 'PIPELINE_REVISION'
                )
                AND result_kind IN (
                    'DevOpsProject', 'SourceConnection', 'RepositoryBinding',
                    'Pipeline', 'PipelineActivation'
                ))
        )
    );

CREATE TABLE IF NOT EXISTS delivery.audit_operations (
    tenant_id text COLLATE "C" NOT NULL,
    id text COLLATE "C" NOT NULL,
    operation_kind text COLLATE "C" NOT NULL,
    target_kind text COLLATE "C" NOT NULL,
    target_id text COLLATE "C" NOT NULL,
    created_at timestamptz(6) NOT NULL,
    PRIMARY KEY (tenant_id, id),
    CONSTRAINT audit_operations_values_valid CHECK (
        tenant_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND target_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND (
            (operation_kind = 'CONFIGURATION_MUTATION'
                AND target_kind IN (
                    'DEVOPS_PROJECT', 'SOURCE_CONNECTION',
                    'REPOSITORY_BINDING', 'PIPELINE', 'PIPELINE_REVISION'
                ))
            OR (operation_kind = 'SOURCE_RECHECK_SCHEDULED'
                AND target_kind IN ('SOURCE_CONNECTION', 'REPOSITORY_BINDING')
                AND id COLLATE "C" ~ '^operation-[0-9a-f]{64}$')
            OR (operation_kind = 'SOURCE_EVENT_ADMISSION'
                AND target_kind = 'SOURCE_EVENT' AND id = target_id)
            OR (operation_kind = 'PIPELINE_RUN_CREATION'
                AND target_kind = 'PIPELINE_RUN' AND id = target_id)
            OR (operation_kind = 'PIPELINE_RUN_CANCELLATION'
                AND target_kind = 'PIPELINE_RUN'
                AND target_id COLLATE "C" ~ '^pipeline-run-[0-9a-f]{48}$'
                AND id COLLATE "C" ~ '^operation-[0-9a-f]{64}$')
            OR (operation_kind = 'PIPELINE_RUN_REPLAY'
                AND target_kind = 'PIPELINE_RUN'
                AND target_id COLLATE "C" ~ '^pipeline-run-[0-9a-f]{48}$'
                AND id COLLATE "C" ~ '^operation-[0-9a-f]{64}$')
            OR (operation_kind = 'PIPELINE_RUN_TERMINAL'
                AND target_kind = 'PIPELINE_RUN'
                AND target_id COLLATE "C" ~ '^pipeline-run-[0-9a-f]{48}$'
                AND id COLLATE "C" ~ '^pipeline-run-[0-9a-f]{48}:terminal:[1-9][0-9]{0,15}$'
                AND split_part(id, ':', 1) = target_id)
            OR (operation_kind = 'PIPELINE_RUN_LOG_READ'
                AND target_kind = 'PIPELINE_RUN'
                AND target_id COLLATE "C" ~ '^pipeline-run-[0-9a-f]{48}$'
                AND id COLLATE "C" ~ '^operation-[0-9a-f]{64}$')
            OR (operation_kind = 'SOURCE_HEALTH_OBSERVATION'
                AND target_kind IN ('SOURCE_CONNECTION', 'REPOSITORY_BINDING')
                AND id COLLATE "C" ~ '^source-observation-[0-9a-f]{64}$')
        )
    )
);

ALTER TABLE delivery.audit_operations
    DROP CONSTRAINT IF EXISTS audit_operations_values_valid;
ALTER TABLE delivery.audit_operations
    ADD CONSTRAINT audit_operations_values_valid CHECK (
        tenant_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND target_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND (
            (operation_kind = 'CONFIGURATION_MUTATION'
                AND target_kind IN (
                    'DEVOPS_PROJECT', 'SOURCE_CONNECTION',
                    'REPOSITORY_BINDING', 'PIPELINE', 'PIPELINE_REVISION'
                ))
            OR (operation_kind = 'SOURCE_RECHECK_SCHEDULED'
                AND target_kind IN ('SOURCE_CONNECTION', 'REPOSITORY_BINDING')
                AND id COLLATE "C" ~ '^operation-[0-9a-f]{64}$')
            OR (operation_kind = 'SOURCE_EVENT_ADMISSION'
                AND target_kind = 'SOURCE_EVENT' AND id = target_id)
            OR (operation_kind = 'PIPELINE_RUN_CREATION'
                AND target_kind = 'PIPELINE_RUN' AND id = target_id)
            OR (operation_kind = 'PIPELINE_RUN_CANCELLATION'
                AND target_kind = 'PIPELINE_RUN'
                AND target_id COLLATE "C" ~ '^pipeline-run-[0-9a-f]{48}$'
                AND id COLLATE "C" ~ '^operation-[0-9a-f]{64}$')
            OR (operation_kind = 'PIPELINE_RUN_REPLAY'
                AND target_kind = 'PIPELINE_RUN'
                AND target_id COLLATE "C" ~ '^pipeline-run-[0-9a-f]{48}$'
                AND id COLLATE "C" ~ '^operation-[0-9a-f]{64}$')
            OR (operation_kind = 'PIPELINE_RUN_TERMINAL'
                AND target_kind = 'PIPELINE_RUN'
                AND target_id COLLATE "C" ~ '^pipeline-run-[0-9a-f]{48}$'
                AND id COLLATE "C" ~ '^pipeline-run-[0-9a-f]{48}:terminal:[1-9][0-9]{0,15}$'
                AND split_part(id, ':', 1) = target_id)
            OR (operation_kind = 'PIPELINE_RUN_LOG_READ'
                AND target_kind = 'PIPELINE_RUN'
                AND target_id COLLATE "C" ~ '^pipeline-run-[0-9a-f]{48}$'
                AND id COLLATE "C" ~ '^operation-[0-9a-f]{64}$')
            OR (operation_kind = 'SOURCE_HEALTH_OBSERVATION'
                AND target_kind IN ('SOURCE_CONNECTION', 'REPOSITORY_BINDING')
                AND id COLLATE "C" ~ '^source-observation-[0-9a-f]{64}$')
        )
    );

DROP POLICY IF EXISTS owner_schema_upgrade ON delivery.mutations;
CREATE POLICY owner_schema_upgrade ON delivery.mutations
    TO matrix_devops_owner USING (true) WITH CHECK (true);
DROP POLICY IF EXISTS owner_schema_upgrade ON delivery.audit_operations;
CREATE POLICY owner_schema_upgrade ON delivery.audit_operations
    TO matrix_devops_owner USING (true) WITH CHECK (true);

INSERT INTO delivery.audit_operations (
    tenant_id, id, operation_kind, target_kind, target_id, created_at
)
SELECT tenant_id, id,
       CASE mutation_kind
           WHEN 'CANCEL_PIPELINE_RUN' THEN 'PIPELINE_RUN_CANCELLATION'
           WHEN 'REPLAY_PIPELINE_RUN' THEN 'PIPELINE_RUN_REPLAY'
           WHEN 'RECHECK_SOURCE_CONNECTION' THEN 'SOURCE_RECHECK_SCHEDULED'
           WHEN 'RECHECK_REPOSITORY_BINDING' THEN 'SOURCE_RECHECK_SCHEDULED'
           ELSE 'CONFIGURATION_MUTATION'
       END,
       target_kind, target_id, created_at
  FROM delivery.mutations
ON CONFLICT (tenant_id, id) DO NOTHING;

DROP POLICY owner_schema_upgrade ON delivery.mutations;

ALTER TABLE delivery.pipeline_runs
    DROP CONSTRAINT IF EXISTS pipeline_runs_audit_operation_fk;

DO $matrix_audit_operation_constraints$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_constraint
         WHERE connamespace = 'delivery'::regnamespace
           AND conname = 'mutations_audit_operation_fk'
    ) THEN
        ALTER TABLE delivery.mutations
            ADD CONSTRAINT mutations_audit_operation_fk
            FOREIGN KEY (tenant_id, id)
            REFERENCES delivery.audit_operations (tenant_id, id);
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_constraint
         WHERE connamespace = 'delivery'::regnamespace
           AND conname = 'source_events_audit_operation_fk'
    ) THEN
        ALTER TABLE delivery.source_events
            ADD CONSTRAINT source_events_audit_operation_fk
            FOREIGN KEY (tenant_id, id)
            REFERENCES delivery.audit_operations (tenant_id, id);
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_constraint
         WHERE connamespace = 'delivery'::regnamespace
           AND conname = 'pipeline_runs_audit_operation_fk'
    ) THEN
        ALTER TABLE delivery.pipeline_runs
            ADD CONSTRAINT pipeline_runs_audit_operation_fk
            FOREIGN KEY (tenant_id, creation_operation_id)
            REFERENCES delivery.audit_operations (tenant_id, id);
    END IF;
END
$matrix_audit_operation_constraints$;

CREATE TABLE IF NOT EXISTS delivery.audit_outbox (
    tenant_id text COLLATE "C" NOT NULL,
    event_id text COLLATE "C" NOT NULL,
    operation_id text COLLATE "C" NOT NULL,
    status text COLLATE "C" NOT NULL,
    available_at timestamptz(6) NOT NULL,
    attempts integer NOT NULL,
    fencing_token bigint NOT NULL,
    lease_owner text COLLATE "C",
    lease_expires_at timestamptz(6),
    last_error_code text COLLATE "C",
    delivered_at timestamptz(6),
    created_at timestamptz(6) NOT NULL,
    updated_at timestamptz(6) NOT NULL,
    document jsonb NOT NULL,
    PRIMARY KEY (tenant_id, event_id),
    CONSTRAINT audit_outbox_operation_fk FOREIGN KEY (tenant_id, operation_id)
        REFERENCES delivery.audit_operations (tenant_id, id),
    CONSTRAINT audit_outbox_values_valid CHECK (
        tenant_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND event_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND operation_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND status IN ('PENDING', 'LEASED', 'RETRY', 'DELIVERED', 'DEAD_LETTER')
        AND attempts BETWEEN 0 AND 100
        AND fencing_token BETWEEN 0 AND 9007199254740991
        AND ((lease_owner IS NULL) = (lease_expires_at IS NULL))
        AND updated_at >= created_at
    ),
    CONSTRAINT audit_outbox_document_identity CHECK (
        document->>'apiVersion' = 'audit.matrix.xiak.com/v1'
        AND document->>'kind' = 'AuditEvent'
        AND document->>'eventId' = event_id
        AND document->>'tenantId' = tenant_id
        AND document->>'operationId' = operation_id
    )
);

ALTER TABLE delivery.audit_outbox
    ADD COLUMN IF NOT EXISTS delivered_at timestamptz(6);

ALTER TABLE delivery.audit_outbox
    DROP CONSTRAINT IF EXISTS audit_outbox_operation_fk;
ALTER TABLE delivery.audit_outbox
    ADD CONSTRAINT audit_outbox_operation_fk
    FOREIGN KEY (tenant_id, operation_id)
    REFERENCES delivery.audit_operations (tenant_id, id);

DROP POLICY owner_schema_upgrade ON delivery.audit_operations;

DO $matrix_audit_outbox_state_constraint$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_constraint
         WHERE connamespace = 'delivery'::regnamespace
           AND conname = 'audit_outbox_delivery_state_valid'
    ) THEN
        ALTER TABLE delivery.audit_outbox
            ADD CONSTRAINT audit_outbox_delivery_state_valid CHECK (
                ((status = 'LEASED') = (lease_owner IS NOT NULL))
                AND (
                    (status = 'DELIVERED'
                        AND delivered_at IS NOT NULL
                        AND delivered_at >= created_at
                        AND last_error_code IS NULL)
                    OR (status = 'DEAD_LETTER'
                        AND delivered_at IS NULL
                        AND last_error_code IS NOT NULL)
                    OR (status IN ('PENDING', 'LEASED', 'RETRY')
                        AND delivered_at IS NULL
                        AND last_error_code IS NULL)
                )
            );
    END IF;
END
$matrix_audit_outbox_state_constraint$;

-- Short-lived handoff between the API and the existing source observer.
-- No configuration mutation, credential, upstream URL or reusable catalog.
-- A GitLab account is delegated by one Matrix user in one project. Only
-- the observer can access the sealed material, through a live lookup ticket.
CREATE TABLE IF NOT EXISTS delivery.gitlab_grants (
    tenant_id text COLLATE "C" NOT NULL,
    source_id text COLLATE "C" NOT NULL,
    project_id text COLLATE "C" NOT NULL,
    actor_id text COLLATE "C" NOT NULL,
    revision bigint NOT NULL CHECK (revision>0),
    encrypted bytea NOT NULL CHECK (octet_length(encrypted) BETWEEN 28 AND 8192),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id,source_id,project_id,actor_id),
    FOREIGN KEY (tenant_id,source_id) REFERENCES delivery.source_connections(tenant_id,id),
    FOREIGN KEY (tenant_id,project_id) REFERENCES delivery.projects(tenant_id,id),
    CHECK (actor_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$')
);
ALTER TABLE delivery.gitlab_grants ENABLE ROW LEVEL SECURITY;
ALTER TABLE delivery.gitlab_grants FORCE ROW LEVEL SECURITY;

-- Empty member denotes project automation. Only the current sealed material
-- is retained. Revision tombstones fence concurrent refresh and revocation.
CREATE TABLE IF NOT EXISTS delivery.jira_grants (
    tenant_id text COLLATE "C" NOT NULL,
    project_id text COLLATE "C" NOT NULL,
    member_id text COLLATE "C" NOT NULL CHECK (member_id='' OR member_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
    connection_digest text COLLATE "C" NOT NULL CHECK (connection_digest ~ '^sha256:[a-f0-9]{64}$'),
    version bigint NOT NULL CHECK (version BETWEEN 1 AND 9007199254740991),
    sealed bytea CHECK (octet_length(sealed) BETWEEN 28 AND 65536),
    PRIMARY KEY (tenant_id,member_id,connection_digest),
    FOREIGN KEY (tenant_id,project_id) REFERENCES delivery.projects(tenant_id,id)
);
ALTER TABLE delivery.jira_grants ENABLE ROW LEVEL SECURITY;
ALTER TABLE delivery.jira_grants FORCE ROW LEVEL SECURITY;

CREATE TABLE IF NOT EXISTS delivery.jira_grant_log (
    tenant_id text COLLATE "C" NOT NULL,
    project_id text COLLATE "C" NOT NULL,
    member_id text COLLATE "C" NOT NULL,
    connection_digest text COLLATE "C" NOT NULL,
    version bigint NOT NULL CHECK (version>0),
    action text NOT NULL CHECK (action IN ('AUTHORIZE','EXCHANGE','EXCHANGE_CONFIRMED','ENABLE','DISCONNECT','PAUSE','RESUME','REFRESH','REFRESH_CONFIRMED')),
    actor text NOT NULL,
    decision text NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    PRIMARY KEY (tenant_id,member_id,connection_digest,version),
    FOREIGN KEY (tenant_id,project_id) REFERENCES delivery.projects(tenant_id,id),
    FOREIGN KEY (tenant_id,member_id,connection_digest)
        REFERENCES delivery.jira_grants(tenant_id,member_id,connection_digest),
    CHECK ((actor<>'' AND decision<>'' AND (member_id='' OR member_id=actor))
        OR (actor='' AND decision='' AND action IN ('REFRESH','REFRESH_CONFIRMED')))
);
ALTER TABLE delivery.jira_grant_log ENABLE ROW LEVEL SECURITY;
ALTER TABLE delivery.jira_grant_log FORCE ROW LEVEL SECURITY;

CREATE TABLE IF NOT EXISTS delivery.repository_lookups (
    tenant_id text COLLATE "C" NOT NULL,
    ticket text COLLATE "C" NOT NULL,
    source_id text COLLATE "C" NOT NULL,
    source_version bigint NOT NULL,
    lookup jsonb NOT NULL,
    expires_at timestamptz NOT NULL,
    claimed boolean NOT NULL DEFAULT false,
    observed_at timestamptz,
    answer jsonb,
    PRIMARY KEY (tenant_id,ticket),
    FOREIGN KEY (tenant_id,source_id) REFERENCES delivery.source_connections(tenant_id,id),
    CONSTRAINT repository_lookup_shape CHECK (
        ticket ~ '^[0-9a-f]{32}$' AND source_version > 0
        AND jsonb_typeof(lookup)='object' AND octet_length(lookup::text)<=2048
        AND (answer IS NULL)=(observed_at IS NULL)
        AND (answer IS NULL OR (claimed AND observed_at<expires_at
             AND jsonb_typeof(answer)='object' AND octet_length(answer::text)<=16384))
    )
);
CREATE INDEX IF NOT EXISTS repository_lookups_expiry ON delivery.repository_lookups(expires_at);
ALTER TABLE delivery.repository_lookups ENABLE ROW LEVEL SECURITY;
ALTER TABLE delivery.repository_lookups FORCE ROW LEVEL SECURITY;

CREATE TABLE IF NOT EXISTS delivery.source_observation_tasks (
    tenant_id text COLLATE "C" NOT NULL,
    resource_kind text COLLATE "C" NOT NULL,
    resource_id text COLLATE "C" NOT NULL,
    resource_version bigint NOT NULL,
    available_at timestamptz(6) NOT NULL,
    lease_owner text COLLATE "C",
    lease_expires_at timestamptz(6),
    fencing_token bigint NOT NULL,
    last_claimed_at timestamptz(6),
    created_at timestamptz(6) NOT NULL,
    updated_at timestamptz(6) NOT NULL,
    PRIMARY KEY (tenant_id, resource_kind, resource_id),
    CONSTRAINT source_observation_tasks_values_valid CHECK (
        tenant_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND resource_kind IN ('SOURCE_CONNECTION', 'REPOSITORY_BINDING')
        AND resource_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND resource_version BETWEEN 1 AND 9007199254740991
        AND fencing_token BETWEEN 0 AND 9007199254740991
        AND ((lease_owner IS NULL) = (lease_expires_at IS NULL))
        AND (lease_owner IS NULL OR lease_owner COLLATE "C"
            ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$')
        AND ((fencing_token = 0) = (last_claimed_at IS NULL))
        AND available_at >= created_at
        AND updated_at >= created_at
        AND (last_claimed_at IS NULL OR last_claimed_at >= created_at)
        AND (last_claimed_at IS NULL OR updated_at >= last_claimed_at)
        AND (lease_expires_at IS NULL OR lease_expires_at > last_claimed_at)
    )
);

CREATE INDEX IF NOT EXISTS source_observation_tasks_due_idx
    ON delivery.source_observation_tasks (
        available_at, lease_expires_at, tenant_id, resource_kind, resource_id
    );

CREATE TABLE IF NOT EXISTS delivery.source_observer_heartbeat (
    singleton boolean PRIMARY KEY DEFAULT true,
    worker_id text COLLATE "C" NOT NULL,
    observed_at timestamptz(6) NOT NULL,
    CONSTRAINT source_observer_heartbeat_singleton CHECK (singleton),
    CONSTRAINT source_observer_heartbeat_worker_valid CHECK (
        worker_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
    )
);

CREATE TABLE IF NOT EXISTS delivery.source_fetcher_heartbeat (
    singleton boolean PRIMARY KEY DEFAULT true,
    worker_id text COLLATE "C" NOT NULL,
    observed_at timestamptz(6) NOT NULL,
    CONSTRAINT source_fetcher_heartbeat_singleton CHECK (singleton),
    CONSTRAINT source_fetcher_heartbeat_worker_valid CHECK (
        worker_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
    )
);

CREATE TABLE IF NOT EXISTS delivery.build_worker_heartbeat (
    singleton boolean PRIMARY KEY DEFAULT true,
    worker_id text COLLATE "C" NOT NULL,
    observed_at timestamptz(6) NOT NULL,
    CONSTRAINT build_worker_heartbeat_singleton CHECK (singleton),
    CONSTRAINT build_worker_heartbeat_worker_valid CHECK (
        worker_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
    )
);

CREATE TABLE IF NOT EXISTS delivery.check_reporter_heartbeat (
    singleton boolean PRIMARY KEY DEFAULT true,
    worker_id text COLLATE "C" NOT NULL,
    observed_at timestamptz(6) NOT NULL,
    CONSTRAINT check_reporter_heartbeat_singleton CHECK (singleton),
    CONSTRAINT check_reporter_heartbeat_worker_valid CHECK (
        worker_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
    )
);

INSERT INTO delivery.source_observation_tasks (
    tenant_id, resource_kind, resource_id, resource_version, available_at,
    fencing_token, created_at, updated_at
)
SELECT source.tenant_id, 'SOURCE_CONNECTION', source.id,
       source.resource_version, transaction_timestamp(), 0,
       transaction_timestamp(), transaction_timestamp()
  FROM delivery.source_connections AS source
ON CONFLICT ON CONSTRAINT source_observation_tasks_pkey DO UPDATE
   SET resource_version = excluded.resource_version,
       available_at = excluded.available_at,
       lease_owner = NULL,
       lease_expires_at = NULL,
       updated_at = excluded.updated_at
 WHERE source_observation_tasks.resource_version <> excluded.resource_version;

INSERT INTO delivery.source_observation_tasks (
    tenant_id, resource_kind, resource_id, resource_version, available_at,
    fencing_token, created_at, updated_at
)
SELECT binding.tenant_id, 'REPOSITORY_BINDING', binding.id,
       binding.resource_version, transaction_timestamp(), 0,
       transaction_timestamp(), transaction_timestamp()
  FROM delivery.repository_bindings AS binding
ON CONFLICT ON CONSTRAINT source_observation_tasks_pkey DO UPDATE
   SET resource_version = excluded.resource_version,
       available_at = excluded.available_at,
       lease_owner = NULL,
       lease_expires_at = NULL,
       updated_at = excluded.updated_at
 WHERE source_observation_tasks.resource_version <> excluded.resource_version;

-- A merged review and a branch update arrive independently. Store only
-- the authenticated projection, never the provider envelope or token.
CREATE TABLE IF NOT EXISTS delivery.mainline_events (
    tenant_id text COLLATE "C" NOT NULL,
    connection_id text COLLATE "C" NOT NULL,
    repository_id text COLLATE "C" NOT NULL,
    branch text COLLATE "C" NOT NULL,
    commit_id text COLLATE "C" NOT NULL CHECK (commit_id ~ '^[0-9a-f]{40}$'),
    is_push boolean NOT NULL,
    prior_commit text COLLATE "C" NOT NULL CHECK (prior_commit ~ '^[0-9a-f]{40}$' AND prior_commit <> commit_id),
    change_number bigint NOT NULL CHECK ((is_push AND change_number=0) OR (NOT is_push AND change_number BETWEEN 1 AND 9007199254740991)),
    delivery_id text COLLATE "C" NOT NULL CHECK (delivery_id ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'),
    payload_digest text COLLATE "C" NOT NULL CHECK (payload_digest ~ '^sha256:[0-9a-f]{64}$'),
    received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, connection_id, delivery_id),
    UNIQUE (tenant_id, connection_id, repository_id, branch, commit_id, is_push),
    FOREIGN KEY (tenant_id,connection_id) REFERENCES delivery.source_connections (tenant_id,id)
);
ALTER TABLE delivery.mainline_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE delivery.mainline_events FORCE ROW LEVEL SECURITY;

CREATE TABLE IF NOT EXISTS delivery.mainline_enrollments (
    tenant_id text COLLATE "C" NOT NULL,
    pipeline_id text COLLATE "C" NOT NULL,
    revision_digest text COLLATE "C" NOT NULL,
    document jsonb NOT NULL,
    decision_id text COLLATE "C" NOT NULL,
    enrolled_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id,pipeline_id,revision_digest),
    FOREIGN KEY (tenant_id,pipeline_id) REFERENCES delivery.pipelines(tenant_id,id),
    CHECK ((document#>>'{destination,scope,tenantId}'=tenant_id AND
           document#>>'{destination,pipelineId}'=pipeline_id AND
           document#>>'{destination,revisionDigest}'=revision_digest AND
           document->>'publicKey' ~ '^[a-f0-9]{64}$') IS TRUE)
);
-- Public executor capabilities are immutable after first observation. A
-- heartbeat only extends liveness. Control commands are append-only receipts.
CREATE TABLE IF NOT EXISTS delivery.delivery_executors (
    tenant_id text COLLATE "C" NOT NULL,
    id text COLLATE "C" NOT NULL,
    connection_id text COLLATE "C" NOT NULL,
    principal jsonb NOT NULL,
    profile jsonb NOT NULL,
    decision_id text COLLATE "C" NOT NULL,
    seen_at timestamptz NOT NULL,
    ready_for text NOT NULL,
    PRIMARY KEY (tenant_id,id),
    CHECK ((profile->>'id'=id AND profile#>>'{scope,tenantId}'=tenant_id AND
        profile#>>'{binding,sourceConnectionId}'=connection_id AND
        profile->>'publicKey' ~ '^[a-f0-9]{64}$') IS TRUE),
    CHECK (ready_for='' OR ready_for ~ '^sha256:[a-f0-9]{64}$')
);
-- A service attestation is not the user-authenticated worker heartbeat.
-- Keep its consent, fence and proof separate from the legacy admission path.
ALTER TABLE delivery.delivery_executors
    ADD COLUMN IF NOT EXISTS build_claim jsonb,
    ADD COLUMN IF NOT EXISTS build_receipt jsonb,
    ADD COLUMN IF NOT EXISTS publication_read jsonb,
    ADD COLUMN IF NOT EXISTS hosting_release jsonb,
    ADD COLUMN IF NOT EXISTS hosting_rollback jsonb,
    ADD COLUMN IF NOT EXISTS hosting_binding jsonb,
    ADD COLUMN IF NOT EXISTS hosting_target text COLLATE "C",
    ADD COLUMN IF NOT EXISTS hosting_since timestamptz,
    ADD COLUMN IF NOT EXISTS hosting_due timestamptz,
    ADD COLUMN IF NOT EXISTS publication_write jsonb,
    ADD COLUMN IF NOT EXISTS route_binding jsonb,
    ADD COLUMN IF NOT EXISTS route_blocked boolean NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS route_generation bigint NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS route_intent text,
    ADD COLUMN IF NOT EXISTS route_prior_intents text[] NOT NULL DEFAULT '{}',
    ADD COLUMN IF NOT EXISTS route_seen_at timestamptz,
    ADD COLUMN IF NOT EXISTS route_proof jsonb;
CREATE TABLE IF NOT EXISTS delivery.executor_assignments (
    tenant_id text COLLATE "C" NOT NULL,
    executor_id text COLLATE "C" NOT NULL,
    pipeline_id text COLLATE "C" NOT NULL,
    revision_digest text COLLATE "C" NOT NULL,
    version bigint NOT NULL CHECK (version BETWEEN 1 AND 9007199254740991),
    paused boolean NOT NULL,
    document jsonb NOT NULL,
    decision_id text COLLATE "C" NOT NULL,
    request_id text COLLATE "C" NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id,executor_id,version),
    UNIQUE (tenant_id,pipeline_id,revision_digest,version),
    FOREIGN KEY (tenant_id,executor_id) REFERENCES delivery.delivery_executors(tenant_id,id),
    FOREIGN KEY (tenant_id,pipeline_id,revision_digest)
        REFERENCES delivery.mainline_enrollments(tenant_id,pipeline_id,revision_digest),
    CHECK ((document->>'pipelineId'=pipeline_id AND (document->>'version')::bigint=version AND
        document#>>'{command,executorId}'=executor_id AND document#>>'{command,revisionDigest}'=revision_digest
        AND (document#>>'{command,paused}')::boolean=paused) IS TRUE)
);
ALTER TABLE delivery.delivery_executors ENABLE ROW LEVEL SECURITY;
ALTER TABLE delivery.delivery_executors FORCE ROW LEVEL SECURITY;
ALTER TABLE delivery.executor_assignments ENABLE ROW LEVEL SECURITY;
ALTER TABLE delivery.executor_assignments FORCE ROW LEVEL SECURITY;
-- Account discovery and pipeline-specific grants have separate lifetimes.
CREATE TABLE IF NOT EXISTS delivery.executor_capacity (
    tenant_id text COLLATE "C" NOT NULL,
    connection_id text COLLATE "C" NOT NULL,
    principal jsonb NOT NULL,
    public_key text COLLATE "C" NOT NULL CHECK (public_key ~ '^[a-f0-9]{64}$'),
    document jsonb NOT NULL,
    seen_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id,connection_id,principal),
    UNIQUE (tenant_id,public_key),
    CHECK ((document->>'sourceConnectionId'=connection_id AND document#>>'{scope,tenantId}'=tenant_id
        AND document->>'publicKey'=public_key) IS TRUE)
);
-- The existing tenant/connection/owner row fences ordinary advertisement and
-- delegated renewal. Never store a user token, role credential or private key.
ALTER TABLE delivery.executor_capacity
 ADD COLUMN IF NOT EXISTS heartbeat_binding jsonb,
 ADD COLUMN IF NOT EXISTS mr_claim_binding jsonb,
 ADD COLUMN IF NOT EXISTS mr_receipt_binding jsonb,
 ADD COLUMN IF NOT EXISTS heartbeat_blocked boolean NOT NULL DEFAULT false,
 ADD COLUMN IF NOT EXISTS heartbeat_generation bigint NOT NULL DEFAULT 0,
 ADD COLUMN IF NOT EXISTS heartbeat_due_at timestamptz,
 ADD COLUMN IF NOT EXISTS heartbeat_decision text,
 ADD COLUMN IF NOT EXISTS heartbeat_version bigint,
 ADD COLUMN IF NOT EXISTS heartbeat_intent text,
 ADD COLUMN IF NOT EXISTS heartbeat_prior_intents text[] NOT NULL DEFAULT '{}';
CREATE TABLE IF NOT EXISTS delivery.executor_registrations (
    tenant_id text COLLATE "C" NOT NULL,
    connection_id text COLLATE "C" NOT NULL,
    principal jsonb NOT NULL,
    executor_id text COLLATE "C" NOT NULL,
    document jsonb NOT NULL,
    decision_id text COLLATE "C" NOT NULL,
    request_id text COLLATE "C" NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (tenant_id,executor_id),
    FOREIGN KEY (tenant_id,connection_id,principal) REFERENCES delivery.executor_capacity,
    CHECK ((document->>'id'=executor_id AND document#>>'{scope,tenantId}'=tenant_id
        AND document#>>'{binding,sourceConnectionId}'=connection_id) IS TRUE)
);
-- D20 installed one route per account. The tenant/executor identity stays
-- unique. Existing documents, workspace paths and signing keys stay intact.
ALTER TABLE delivery.executor_registrations DROP CONSTRAINT IF EXISTS executor_registrations_pkey;
CREATE UNIQUE INDEX IF NOT EXISTS executor_repository_claim ON delivery.executor_registrations
    (tenant_id,connection_id,principal,(document->>'repository'));
CREATE TABLE IF NOT EXISTS delivery.executor_pools (
    tenant_id text COLLATE "C" NOT NULL,
    connection_id text COLLATE "C" NOT NULL,
    principal jsonb NOT NULL,
    pool_id text COLLATE "C" NOT NULL,
    parallelism smallint NOT NULL,
    paused boolean NOT NULL,
    version bigint NOT NULL CHECK (version BETWEEN 1 AND 9007199254740991),
    decision_id text COLLATE "C" NOT NULL,
    request_id text COLLATE "C" NOT NULL,
    last_claim_at timestamptz,
    PRIMARY KEY (tenant_id,connection_id,principal),
    FOREIGN KEY (tenant_id,connection_id,principal) REFERENCES delivery.executor_capacity
);
ALTER TABLE delivery.executor_pools
 ADD COLUMN IF NOT EXISTS recycle_seconds integer NOT NULL DEFAULT 0,
 ADD COLUMN IF NOT EXISTS runner_set text NOT NULL DEFAULT '',
 ADD COLUMN IF NOT EXISTS min_nodes smallint NOT NULL DEFAULT 0,
 DROP CONSTRAINT IF EXISTS executor_pools_parallelism_check;
ALTER TABLE delivery.executor_pools ADD CONSTRAINT executor_pools_parallelism_check CHECK (
 (runner_set='' AND recycle_seconds=0 AND min_nodes=0 AND parallelism BETWEEN 1 AND 2)
 OR (runner_set<>'' AND parallelism BETWEEN 1 AND 8
     AND ((recycle_seconds=0 AND min_nodes BETWEEN 1 AND parallelism)
       OR (recycle_seconds IN (30,120,600) AND min_nodes BETWEEN 0 AND parallelism))
     AND cardinality(string_to_array(runner_set,',')) BETWEEN parallelism AND 8));
ALTER TABLE delivery.executor_pools ENABLE ROW LEVEL SECURITY;
ALTER TABLE delivery.executor_pools FORCE ROW LEVEL SECURITY;
-- The project adopts split authority once. No edit to a signed flow,
-- no global default switch, and no implicit downgrade on an older binary.
CREATE TABLE IF NOT EXISTS delivery.release_permission_policies (
    tenant_id text COLLATE "C" NOT NULL,
    project_id text COLLATE "C" NOT NULL,
    version bigint NOT NULL CHECK (version BETWEEN 0 AND 9007199254740991),
    actor_id text COLLATE "C" NOT NULL CHECK (actor_id <> ''),
    key_digest text NOT NULL CHECK (key_digest ~ '^sha256:[a-f0-9]{64}$'),
    request_id text NOT NULL CHECK (request_id <> ''),
    decision_ids text[] NOT NULL CHECK (cardinality(decision_ids) >= 3 AND array_position(decision_ids,NULL) IS NULL AND array_position(decision_ids,'') IS NULL),
    recorded_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    PRIMARY KEY (tenant_id,project_id),
    FOREIGN KEY (tenant_id,project_id) REFERENCES delivery.projects(tenant_id,id)
);
ALTER TABLE delivery.release_permission_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE delivery.release_permission_policies FORCE ROW LEVEL SECURITY;

-- A policy revision targets the next planned START. Older batches retain
-- the policy included in their approval digest. No runner reads this table.
CREATE TABLE IF NOT EXISTS delivery.plan_policy_revisions (
    tenant_id text COLLATE "C" NOT NULL,
    project_id text COLLATE "C" NOT NULL,
    version bigint NOT NULL CHECK (version BETWEEN 1 AND 9007199254740991),
    actor_id text COLLATE "C" NOT NULL CHECK (actor_id <> ''),
    read_decision text NOT NULL CHECK (read_decision <> ''),
    activation_decision text NOT NULL CHECK (activation_decision <> '' AND activation_decision <> read_decision),
    request_id text NOT NULL CHECK (request_id <> ''),
    key_digest text NOT NULL CHECK (key_digest ~ '^sha256:[a-f0-9]{64}$'),
    request_digest text NOT NULL CHECK (request_digest ~ '^sha256:[a-f0-9]{64}$'),
    document jsonb NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    PRIMARY KEY (tenant_id,project_id,version),
    UNIQUE (tenant_id,project_id,actor_id,key_digest),
    FOREIGN KEY (tenant_id,project_id) REFERENCES delivery.projects(tenant_id,id),
    CHECK ((document#>>'{scope,tenantId}'=tenant_id AND document->>'projectId'=project_id
        AND (document->>'version')::bigint=version AND document->>'source'='PROJECT'
        AND document->>'digest' ~ '^sha256:[a-f0-9]{64}$'
        AND document->'platformLimits'='{"maxRequirements":20,"maxWindowMinutes":1440}'::jsonb
        AND (document#>>'{limits,maxRequirements}')::integer BETWEEN 1 AND 20
        AND (document#>>'{limits,maxWindowMinutes}')::integer BETWEEN 1 AND 1440
        AND length(document->>'reason') BETWEEN 1 AND 240
        AND (document->>'activatedAt')::timestamptz=recorded_at
        AND (NOT (document ? 'restoredFrom') OR (document->>'restoredFrom')::bigint BETWEEN 0 AND version-2)) IS TRUE)
);
ALTER TABLE delivery.plan_policy_revisions ENABLE ROW LEVEL SECURITY;
ALTER TABLE delivery.plan_policy_revisions FORCE ROW LEVEL SECURITY;

CREATE OR REPLACE FUNCTION delivery.check_plan_policy_revision() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    previous_version bigint;
    previous_limits jsonb;
    restored_limits jsonb;
BEGIN
    SELECT version,document->'limits' INTO previous_version,previous_limits
      FROM delivery.plan_policy_revisions WHERE tenant_id=NEW.tenant_id AND project_id=NEW.project_id
      ORDER BY version DESC LIMIT 1;
    IF NEW.version<>coalesce(previous_version,0)+1
       OR NEW.document->'limits'=coalesce(previous_limits,NEW.document->'platformLimits') THEN
        RAISE EXCEPTION 'plan policy revision conflict' USING ERRCODE='40001';
    END IF;
    IF NEW.document ? 'restoredFrom' THEN
        IF NEW.document->>'restoredFrom'='0' THEN
            restored_limits:=NEW.document->'platformLimits';
        ELSE
            SELECT document->'limits' INTO restored_limits FROM delivery.plan_policy_revisions
              WHERE tenant_id=NEW.tenant_id AND project_id=NEW.project_id AND version=(NEW.document->>'restoredFrom')::bigint;
        END IF;
        IF restored_limits IS DISTINCT FROM NEW.document->'limits' THEN
            RAISE EXCEPTION 'wrong plan policy source' USING ERRCODE='40001';
        END IF;
    END IF;
    RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION delivery.check_plan_policy_revision() FROM PUBLIC;
CREATE OR REPLACE TRIGGER plan_policy_revision BEFORE INSERT ON delivery.plan_policy_revisions
    FOR EACH ROW EXECUTE FUNCTION delivery.check_plan_policy_revision();

CREATE TABLE IF NOT EXISTS delivery.requirement_revisions (
    tenant_id text COLLATE "C" NOT NULL,
    project_id text COLLATE "C" NOT NULL,
    requirement_id text COLLATE "C" NOT NULL CHECK (requirement_id ~ '^[a-z0-9][a-z0-9-]{0,47}$'),
    version bigint NOT NULL CHECK (version BETWEEN 1 AND 9007199254740991),
    actor_id text COLLATE "C" NOT NULL CHECK (actor_id <> ''),
    action text NOT NULL CHECK (action IN ('SAVE','APPROVE','RETURN','DEFER','ACCEPT','REPORT_DEFECT')),
    authority text NOT NULL,
    owner_decision text NOT NULL CHECK (owner_decision <> ''),
    decision_ids text[] NOT NULL CHECK (cardinality(decision_ids) BETWEEN 3 AND 35
        AND array_position(decision_ids,NULL) IS NULL AND array_position(decision_ids,'') IS NULL),
    request_id text NOT NULL CHECK (request_id <> ''),
    key_digest text COLLATE "C" NOT NULL CHECK (key_digest ~ '^sha256:[a-f0-9]{64}$'),
    request_digest text NOT NULL CHECK (request_digest ~ '^sha256:[a-f0-9]{64}$'),
    document jsonb NOT NULL,
    acceptance jsonb,
    recorded_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    PRIMARY KEY (tenant_id,project_id,requirement_id,version),
    UNIQUE (tenant_id,project_id,requirement_id,actor_id,key_digest),
    FOREIGN KEY (tenant_id,project_id) REFERENCES delivery.projects,
    CHECK ((document#>>'{scope,tenantId}'=tenant_id AND document->>'projectId'=project_id
        AND document->>'id'=requirement_id AND (document->>'version')::bigint=version
        AND document->>'actor'=actor_id AND document->>'action'=action
        AND (document->>'updatedAt')::timestamptz=recorded_at
        AND jsonb_array_length(document->'changes') BETWEEN 0 AND 8
        AND document->>'state'=CASE action
            WHEN 'SAVE' THEN 'DRAFT' WHEN 'APPROVE' THEN 'REVIEWED' WHEN 'RETURN' THEN 'RETURNED'
            WHEN 'DEFER' THEN 'DEFERRED' WHEN 'ACCEPT' THEN 'ACCEPTED' WHEN 'REPORT_DEFECT' THEN 'DEFECT' END
        AND authority=CASE action
            WHEN 'SAVE' THEN 'devops.requirement.edit' WHEN 'DEFER' THEN 'devops.requirement.edit'
            WHEN 'APPROVE' THEN 'devops.requirement.review' WHEN 'RETURN' THEN 'devops.requirement.review'
            ELSE 'devops.requirement.accept' END) IS TRUE),
    CHECK (CASE WHEN action='ACCEPT' THEN (jsonb_array_length(acceptance)>0 AND
        jsonb_array_length(acceptance)=jsonb_array_length(document->'changes')) IS TRUE
        ELSE acceptance IS NULL OR acceptance='null'::jsonb END)
);
CREATE INDEX IF NOT EXISTS requirement_heads_idx
    ON delivery.requirement_revisions(tenant_id,project_id,requirement_id,version DESC);
CREATE INDEX IF NOT EXISTS requirement_release_lookup
    ON delivery.requirement_revisions(tenant_id,project_id,(document->>'release'),requirement_id,version DESC);
ALTER TABLE delivery.requirement_revisions ENABLE ROW LEVEL SECURITY;
ALTER TABLE delivery.requirement_revisions FORCE ROW LEVEL SECURITY;

CREATE OR REPLACE FUNCTION delivery.check_requirement_revision() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    prior delivery.requirement_revisions%ROWTYPE;
    link jsonb;
    attestation jsonb;
    n integer := 0;
BEGIN
    SELECT * INTO prior FROM delivery.requirement_revisions
    WHERE tenant_id=NEW.tenant_id AND project_id=NEW.project_id AND requirement_id=NEW.requirement_id
    ORDER BY version DESC LIMIT 1;
    IF NEW.version<>COALESCE(prior.version,0)+1 THEN
        RAISE EXCEPTION 'requirement version changed' USING ERRCODE='40001';
    END IF;
    IF NEW.action='SAVE' THEN
        IF NEW.document ? 'taskStartVersion' AND (prior.action IN ('SAVE','APPROVE')
            AND prior.document->'changes'='[]'::jsonb AND jsonb_array_length(NEW.document->'changes')>0
            AND NEW.document - ARRAY['version','updatedAt','reason','actor','action','state','changes','taskStartVersion'] =
                prior.document - ARRAY['version','updatedAt','reason','actor','action','state','changes']
            AND (NEW.document->>'taskStartVersion')::bigint=prior.version-CASE WHEN prior.action='APPROVE' THEN 1 ELSE 0 END
        ) IS NOT TRUE THEN
            RAISE EXCEPTION 'task scope changed' USING ERRCODE='40001';
        END IF;
        IF prior.action='ACCEPT' OR NEW.actor_id IS DISTINCT FROM NEW.document->>'owner'
           OR NEW.decision_ids[1]<>NEW.owner_decision THEN
            RAISE EXCEPTION 'invalid requirement owner' USING ERRCODE='42501';
        END IF;
    ELSIF prior.version IS NULL OR NEW.owner_decision<>prior.owner_decision
       OR (NEW.action<>'DEFER' AND NEW.actor_id=prior.document->>'owner')
       OR NEW.document - ARRAY['version','updatedAt','reason','actor','action','state','taskGate'] IS DISTINCT FROM
          prior.document - ARRAY['version','updatedAt','reason','actor','action','state','taskGate']
       OR NOT (CASE NEW.action
           WHEN 'APPROVE' THEN prior.action='SAVE'
           WHEN 'RETURN' THEN prior.action='SAVE'
           WHEN 'DEFER' THEN prior.action IN ('SAVE','APPROVE')
           WHEN 'ACCEPT' THEN prior.action='APPROVE'
           WHEN 'REPORT_DEFECT' THEN prior.action IN ('APPROVE','ACCEPT') END) THEN
        RAISE EXCEPTION 'invalid requirement decision' USING ERRCODE='42501';
    END IF;
    IF NEW.action='ACCEPT' AND NOT (NEW.document ? 'taskGate') AND EXISTS (
        SELECT FROM delivery.development_tasks t WHERE t.tenant_id=NEW.tenant_id AND t.project_id=NEW.project_id
            AND t.document ? 'requirementId' AND t.document->>'requirementId'=NEW.requirement_id
    ) THEN
        RAISE EXCEPTION 'missing task evidence' USING ERRCODE='40001';
    END IF;
    IF NEW.document ? 'taskGate' AND (NEW.action='ACCEPT'
        AND NEW.document#>>'{taskGate,status}'='READY'
        AND (NEW.document#>>'{taskGate,requirementVersion}')::bigint=prior.version
        AND NEW.document#>>'{taskGate,digest}' ~ '^sha256:[a-f0-9]{64}$'
        AND (NEW.document#>>'{taskGate,total}')::int>0
        AND NEW.document#>>'{taskGate,total}'=NEW.document#>>'{taskGate,passed}'
        AND NEW.document#>>'{taskGate,total}'=NEW.document#>>'{taskGate,merged}'
        AND NEW.document#>>'{taskGate,untested}'='0' AND NEW.document#>>'{taskGate,pending}'='0'
        AND NEW.document#>>'{taskGate,returned}'='0' AND NEW.document#>>'{taskGate,openDefects}'='0') IS NOT TRUE THEN
        RAISE EXCEPTION 'invalid requirement task receipt' USING ERRCODE='42501';
    END IF;
    FOR link IN SELECT value FROM jsonb_array_elements(NEW.document->'changes') LOOP
        IF NOT EXISTS (SELECT FROM delivery.pipeline_runs r WHERE r.tenant_id=NEW.tenant_id
            AND r.project_id=NEW.project_id AND r.id=link->>'runId' AND r.pipeline_id=link->>'pipelineId'
            AND r.input_digest=link->>'inputDigest' AND NOT EXISTS (
                SELECT FROM delivery.workflow_verifications v WHERE v.tenant_id=r.tenant_id AND v.run_id=r.id)) THEN
            RAISE EXCEPTION 'invalid requirement input' USING ERRCODE='42501';
        END IF;
        IF NEW.action='ACCEPT' THEN
            attestation := NEW.acceptance->n;
            IF NOT EXISTS (SELECT FROM delivery.mainline_history h WHERE h.tenant_id=NEW.tenant_id
                AND h.pipeline_id=link->>'pipelineId' AND h.run_id=link->>'runId' AND h.run_id=attestation->>'runId'
                AND h.version=(attestation->>'version')::bigint AND h.phase='DEPLOYED'
                AND h.document#>>'{handoff,operationId}'=attestation->>'operationId'
                AND h.document#>>'{artifact,manifestDigest}'=attestation->>'manifestDigest'
                AND NOT EXISTS (SELECT FROM delivery.mainline_history later WHERE later.tenant_id=h.tenant_id
                    AND later.pipeline_id=h.pipeline_id AND later.run_id=h.run_id AND later.version>h.version)
                AND NOT EXISTS (SELECT FROM delivery.rollback_requests b WHERE b.tenant_id=h.tenant_id
                    AND b.pipeline_id=h.pipeline_id AND b.run_id=h.run_id)) THEN
                RAISE EXCEPTION 'deployment receipt changed' USING ERRCODE='40001';
            END IF;
        END IF;
        n:=n+1;
    END LOOP;
    RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION delivery.check_requirement_revision() FROM PUBLIC;
CREATE OR REPLACE TRIGGER requirement_revision BEFORE INSERT ON delivery.requirement_revisions
    FOR EACH ROW EXECUTE FUNCTION delivery.check_requirement_revision();

-- An attempted composition is neither a new source event nor a new MR
-- status. Its input and decision references never change after admission.
CREATE TABLE IF NOT EXISTS delivery.joint_checks (
    tenant_id text COLLATE "C" NOT NULL,
    project_id text COLLATE "C" NOT NULL,
    release_name text COLLATE "C" NOT NULL CHECK (char_length(release_name) BETWEEN 1 AND 64),
    digest text COLLATE "C" NOT NULL CHECK (digest ~ '^sha256:[0-9a-f]{64}$'),
    attempt bigint NOT NULL CHECK (attempt BETWEEN 1 AND 9007199254740991),
    actor_id text COLLATE "C" NOT NULL CHECK (actor_id<>''),
    request_id text NOT NULL CHECK (request_id<>''),
    decision_ids text[] NOT NULL CHECK (cardinality(decision_ids) BETWEEN 24 AND 86
        AND array_position(decision_ids,NULL) IS NULL AND array_position(decision_ids,'') IS NULL),
    key_digest text COLLATE "C" NOT NULL CHECK (key_digest ~ '^sha256:[0-9a-f]{64}$'),
    input_digest text COLLATE "C" NOT NULL CHECK (input_digest ~ '^sha256:[0-9a-f]{64}$'),
    execution_id text COLLATE "C" NOT NULL CHECK (execution_id='pipeline-run-'||substr(input_digest,8,48)),
    plan jsonb NOT NULL,
    route jsonb NOT NULL,
    requested_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    available_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    deadline_at timestamptz NOT NULL DEFAULT transaction_timestamp()+interval '20 minutes',
    started_at timestamptz,
    worker_id text COLLATE "C",
    fence bigint NOT NULL DEFAULT 0,
    submission jsonb,
    approval jsonb,
    request_digest text COLLATE "C",
    status text NOT NULL DEFAULT 'QUEUED' CHECK (status IN ('QUEUED','RUNNING','PASSED','FAILED','UNAVAILABLE','UNSUPPORTED')),
    completed_at timestamptz,
    receipt jsonb,
    PRIMARY KEY (tenant_id,project_id,release_name,digest,attempt),
    UNIQUE (tenant_id,project_id,release_name,actor_id,key_digest),
    UNIQUE (tenant_id,execution_id),
    FOREIGN KEY (tenant_id,project_id) REFERENCES delivery.projects(tenant_id,id),
    CHECK ((plan#>>'{scope,tenantId}'=tenant_id AND plan->>'projectId'=project_id
        AND plan->>'release'=release_name AND plan->>'digest'=digest AND (plan->>'attempt')::bigint=attempt
        AND jsonb_array_length(plan->'sources') BETWEEN 2 AND 8) IS TRUE),
    CHECK ((status IN ('PASSED','FAILED'))=(receipt IS NOT NULL)),
    CHECK ((status IN ('QUEUED','RUNNING'))=(completed_at IS NULL))
);
ALTER TABLE delivery.joint_checks ENABLE ROW LEVEL SECURITY;
ALTER TABLE delivery.joint_checks FORCE ROW LEVEL SECURITY;
CREATE INDEX IF NOT EXISTS joint_checks_waiting ON delivery.joint_checks (available_at,tenant_id,execution_id) WHERE completed_at IS NULL;

CREATE TABLE IF NOT EXISTS delivery.risk_follow_ups (
    tenant_id text COLLATE "C" NOT NULL,
    project_id text COLLATE "C" NOT NULL,
    episode text COLLATE "C" NOT NULL CHECK (episode ~ '^sha256:[a-f0-9]{64}$'),
    version bigint NOT NULL CHECK (version BETWEEN 1 AND 128),
    actor_id text COLLATE "C" NOT NULL CHECK (actor_id <> ''),
    action text NOT NULL CHECK (action IN ('CLAIM','REPORT','RELEASE','RETURN','VERIFY','REASSIGN')),
    authority text NOT NULL,
    decision_ids text[] NOT NULL CHECK (cardinality(decision_ids)=2 AND decision_ids[1]<>decision_ids[2]
        AND array_position(decision_ids,NULL) IS NULL AND array_position(decision_ids,'') IS NULL),
    request_id text NOT NULL CHECK (request_id <> ''),
    key_digest text COLLATE "C" NOT NULL CHECK (key_digest ~ '^sha256:[a-f0-9]{64}$'),
    request_digest text NOT NULL CHECK (request_digest ~ '^sha256:[a-f0-9]{64}$'),
    document jsonb NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    PRIMARY KEY (tenant_id,project_id,episode,version),
    UNIQUE (tenant_id,project_id,actor_id,key_digest),
    FOREIGN KEY (tenant_id,project_id) REFERENCES delivery.projects(tenant_id,id),
    CHECK (((document->>'version')::bigint=version AND document->>'actor'=actor_id AND document->>'action'=action
        AND char_length(document->>'reason') BETWEEN 1 AND 240
        AND (document->>'recordedAt')::timestamptz=recorded_at
        AND document->>'evidenceDigest' ~ '^sha256:[a-f0-9]{64}$'
        AND jsonb_array_length(document#>'{risk,runIds}') BETWEEN 1 AND 64
        AND (action<>'VERIFY' OR document#>>'{risk,state}'='CLEARED')
        AND authority=CASE WHEN action IN ('CLAIM','REPORT','RELEASE') THEN 'devops.risk.handle'
                           ELSE 'devops.risk.review' END) IS TRUE)
);
ALTER TABLE delivery.risk_follow_ups ENABLE ROW LEVEL SECURITY;
ALTER TABLE delivery.risk_follow_ups FORCE ROW LEVEL SECURITY;

CREATE TABLE IF NOT EXISTS delivery.risk_subscription_revisions (
    tenant_id text COLLATE "C" NOT NULL,
    viewer_id text COLLATE "C" NOT NULL CHECK (viewer_id <> ''),
    revision bigint NOT NULL CHECK (revision BETWEEN 1 AND 9007199254740991),
    items jsonb NOT NULL CHECK (jsonb_typeof(items) = 'array' AND jsonb_array_length(items) <= 8),
    key_digest text COLLATE "C" NOT NULL CHECK (key_digest ~ '^sha256:[a-f0-9]{64}$'),
    request_digest text COLLATE "C" NOT NULL CHECK (request_digest ~ '^sha256:[a-f0-9]{64}$'),
    decision_id text NOT NULL CHECK (decision_id <> ''),
    request_id text NOT NULL CHECK (request_id <> ''),
    recorded_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    PRIMARY KEY (tenant_id, viewer_id, revision),
    UNIQUE (tenant_id, viewer_id, key_digest)
);
ALTER TABLE delivery.risk_subscription_revisions ENABLE ROW LEVEL SECURITY;
ALTER TABLE delivery.risk_subscription_revisions FORCE ROW LEVEL SECURITY;

CREATE TABLE IF NOT EXISTS delivery.risk_read_receipts (
    tenant_id text COLLATE "C" NOT NULL,
    project_id text COLLATE "C" NOT NULL,
    viewer_id text COLLATE "C" NOT NULL CHECK (viewer_id <> ''),
    reminder_id text COLLATE "C" NOT NULL CHECK (reminder_id ~ '^sha256:[a-f0-9]{64}$'),
    read_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    decision_id text NOT NULL CHECK (decision_id <> ''),
    request_id text NOT NULL CHECK (request_id <> ''),
    PRIMARY KEY (tenant_id, project_id, viewer_id, reminder_id),
    FOREIGN KEY (tenant_id, project_id) REFERENCES delivery.projects(tenant_id, id)
);
ALTER TABLE delivery.risk_read_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE delivery.risk_read_receipts FORCE ROW LEVEL SECURITY;

CREATE TABLE IF NOT EXISTS delivery.release_duty_decisions (
    tenant_id text COLLATE "C" NOT NULL,
    project_id text COLLATE "C" NOT NULL,
    release_name text COLLATE "C" NOT NULL CHECK (char_length(release_name) BETWEEN 1 AND 64),
    channel text NOT NULL CHECK (channel IN ('NORMAL','HOTFIX')),
    version bigint NOT NULL CHECK (version BETWEEN 1 AND 9007199254740991),
    actor_id text COLLATE "C" NOT NULL CHECK (actor_id <> ''),
    action text NOT NULL CHECK (action IN ('REQUEST','ASSIGN','ACCEPT','WITHDRAW','CANCEL','END')),
    authority text NOT NULL,
    decision_ids text[] NOT NULL CHECK (cardinality(decision_ids) = 3
        AND array_position(decision_ids,NULL) IS NULL AND array_position(decision_ids,'') IS NULL),
    request_id text NOT NULL CHECK (request_id <> ''),
    key_digest text COLLATE "C" NOT NULL CHECK (key_digest ~ '^sha256:[a-f0-9]{64}$'),
    request_digest text NOT NULL CHECK (request_digest ~ '^sha256:[a-f0-9]{64}$'),
    document jsonb NOT NULL,
    basis jsonb NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    PRIMARY KEY (tenant_id,project_id,release_name,channel,version),
    UNIQUE (tenant_id,project_id,release_name,channel,actor_id,key_digest),
    FOREIGN KEY (tenant_id,project_id) REFERENCES delivery.projects(tenant_id,id),
    CHECK ((document#>>'{scope,tenantId}'=tenant_id AND document->>'projectId'=project_id
        AND document->>'release'=release_name AND document->>'channel'=channel
        AND (document->>'version')::bigint=version AND document->>'actor'=actor_id AND document->>'action'=action
        AND char_length(document->>'reason') BETWEEN 1 AND 240
        AND (document->>'recordedAt')::timestamptz=recorded_at
        AND authority=CASE WHEN action IN ('REQUEST','ACCEPT','WITHDRAW') THEN 'devops.integration.duty'
                           ELSE 'devops.integration.assign' END) IS TRUE),
    CHECK ((CASE WHEN basis->>'coverage'='CURRENT' THEN
        jsonb_array_length(basis->'members') BETWEEN 1 AND 20 AND basis->>'basisDigest' ~ '^sha256:[a-f0-9]{64}$'
        ELSE basis->>'coverage' IN ('EMPTY','LIMIT') AND basis->'members'='[]'::jsonb AND NOT basis ? 'basisDigest' END) IS TRUE)
);
ALTER TABLE delivery.release_duty_decisions ENABLE ROW LEVEL SECURITY;
ALTER TABLE delivery.release_duty_decisions FORCE ROW LEVEL SECURITY;

CREATE OR REPLACE FUNCTION delivery.check_release_duty_decision() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    prior delivery.release_duty_decisions%ROWTYPE;
    active jsonb;
    pending jsonb;
BEGIN
    SELECT * INTO prior FROM delivery.release_duty_decisions
     WHERE tenant_id=NEW.tenant_id AND project_id=NEW.project_id AND release_name=NEW.release_name
       AND channel=NEW.channel ORDER BY version DESC LIMIT 1;
    IF NEW.recorded_at<>transaction_timestamp() OR NEW.version<>COALESCE(prior.version,0)+1
       OR NEW.recorded_at<prior.recorded_at THEN
        RAISE EXCEPTION 'duty changed' USING ERRCODE='40001';
    END IF;
    IF (SELECT count(DISTINCT id) FROM unnest(NEW.decision_ids) auth(id))<>3 THEN
        RAISE EXCEPTION 'reused duty authority' USING ERRCODE='42501';
    END IF;
    IF (prior.document#>>'{active,expiresAt}')::timestamptz>NEW.recorded_at THEN active:=prior.document->'active'; END IF;
    IF (prior.document#>>'{pending,expiresAt}')::timestamptz>NEW.recorded_at THEN pending:=prior.document->'pending'; END IF;
    IF NEW.action='REQUEST' THEN
        IF pending IS NOT NULL OR (NEW.document#>>'{pending,user}'=NEW.actor_id
           AND (NEW.document#>>'{pending,requestVersion}')::bigint=NEW.version
           AND (NEW.document#>>'{pending,expiresAt}')::timestamptz>NEW.recorded_at
           AND NEW.document#>>'{pending,basisDigest}'=NEW.basis->>'basisDigest'
           AND NOT (NEW.document->'pending' ? 'assignedBy')) IS NOT TRUE THEN
            RAISE EXCEPTION 'invalid duty request' USING ERRCODE='42501';
        END IF;
        pending:=NEW.document->'pending';
    ELSIF NEW.action='END' THEN
        IF active IS NULL THEN RAISE EXCEPTION 'vacant duty' USING ERRCODE='40001'; END IF;
        active:=NULL;
    ELSIF pending IS NULL OR (NEW.action IN ('ASSIGN','ACCEPT')
          AND pending->>'basisDigest' IS DISTINCT FROM NEW.basis->>'basisDigest') THEN
        RAISE EXCEPTION 'stale duty request' USING ERRCODE='40001';
    ELSIF NEW.action='ASSIGN' THEN
        IF pending ? 'assignedBy' OR NEW.actor_id=pending->>'user' THEN
            RAISE EXCEPTION 'invalid duty assignment' USING ERRCODE='42501';
        END IF;
        pending:=pending||jsonb_build_object('assignedBy',NEW.actor_id);
    ELSE
        IF NEW.action IN ('WITHDRAW','ACCEPT') AND NEW.actor_id IS DISTINCT FROM pending->>'user' THEN
            RAISE EXCEPTION 'not duty candidate' USING ERRCODE='42501';
        END IF;
        IF NEW.action='ACCEPT' THEN
            IF NOT pending ? 'assignedBy' THEN RAISE EXCEPTION 'unassigned duty' USING ERRCODE='42501'; END IF;
            active:=pending;
        END IF;
        pending:=NULL;
    END IF;
    IF active IS DISTINCT FROM NEW.document->'active' OR pending IS DISTINCT FROM NEW.document->'pending' THEN
        RAISE EXCEPTION 'inconsistent duty handover' USING ERRCODE='42501';
    END IF;
    RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION delivery.check_release_duty_decision() FROM PUBLIC;
CREATE OR REPLACE TRIGGER release_duty_decision BEFORE INSERT ON delivery.release_duty_decisions
    FOR EACH ROW EXECUTE FUNCTION delivery.check_release_duty_decision();

CREATE TABLE IF NOT EXISTS delivery.source_baselines (
    tenant_id text COLLATE "C" NOT NULL,
    project_id text COLLATE "C" NOT NULL,
    release_name text COLLATE "C" NOT NULL,
    channel text NOT NULL,
    version bigint NOT NULL CHECK (version BETWEEN 1 AND 9007199254740991),
    duty_version bigint NOT NULL,
    actor_id text COLLATE "C" NOT NULL CHECK (actor_id <> ''),
    decision_ids text[] NOT NULL CHECK (cardinality(decision_ids) BETWEEN 16 AND 72
        AND array_position(decision_ids,NULL) IS NULL AND array_position(decision_ids,'') IS NULL),
    request_id text NOT NULL CHECK (request_id <> ''),
    key_digest text COLLATE "C" NOT NULL CHECK (key_digest ~ '^sha256:[a-f0-9]{64}$'),
    request_digest text COLLATE "C" NOT NULL CHECK (request_digest ~ '^sha256:[a-f0-9]{64}$'),
    digest text COLLATE "C" NOT NULL CHECK (digest ~ '^sha256:[a-f0-9]{64}$'),
    document jsonb NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    PRIMARY KEY (tenant_id,project_id,release_name,channel,version),
    UNIQUE (tenant_id,project_id,release_name,channel,actor_id,key_digest),
    FOREIGN KEY (tenant_id,project_id,release_name,channel,duty_version)
        REFERENCES delivery.release_duty_decisions(tenant_id,project_id,release_name,channel,version),
    CHECK ((document#>>'{scope,tenantId}'=tenant_id AND document->>'projectId'=project_id
        AND document->>'release'=release_name AND document->>'channel'=channel
        AND (document->>'version')::bigint=version AND (document->>'dutyVersion')::bigint=duty_version
        AND document->>'actor'=actor_id AND document->>'digest'=digest
        AND char_length(document->>'reason') BETWEEN 1 AND 240
        AND document#>'{report,scope}'=document->'scope' AND document#>>'{report,projectId}'=project_id
        AND document#>>'{report,release}'=release_name AND document#>>'{report,status}'='MERGED'
        AND document#>>'{report,digest}' ~ '^sha256:[a-f0-9]{64}$'
        AND (document#>>'{report,observedAt}')::timestamptz=recorded_at
        AND document#>>'{report,reconciliation,status}'='MATCHED'
        AND jsonb_array_length(document#>'{report,members}') BETWEEN 1 AND 20
        AND jsonb_array_length(document#>'{report,items}') BETWEEN 1 AND 8
        AND jsonb_array_length(document#>'{report,items}')=jsonb_array_length(document#>'{report,reconciliation,items}')
        AND jsonb_array_length(document#>'{report,items}')=jsonb_array_length(document->'sourceConnectionIds')) IS TRUE)
);
ALTER TABLE delivery.source_baselines ENABLE ROW LEVEL SECURITY;
ALTER TABLE delivery.source_baselines FORCE ROW LEVEL SECURITY;

CREATE OR REPLACE FUNCTION delivery.check_source_baseline() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    prior delivery.source_baselines%ROWTYPE;
    duty delivery.release_duty_decisions%ROWTYPE;
    report jsonb := NEW.document->'report';
    joint jsonb := report#>'{reconciliation,prior}';
    items jsonb := report->'items';
BEGIN
    SELECT * INTO prior FROM delivery.source_baselines
      WHERE tenant_id=NEW.tenant_id AND project_id=NEW.project_id AND release_name=NEW.release_name
        AND channel=NEW.channel ORDER BY version DESC LIMIT 1;
    SELECT * INTO duty FROM delivery.release_duty_decisions
      WHERE tenant_id=NEW.tenant_id AND project_id=NEW.project_id AND release_name=NEW.release_name
        AND channel=NEW.channel ORDER BY version DESC LIMIT 1;
    IF NEW.recorded_at<>transaction_timestamp() OR NEW.version<>coalesce(prior.version,0)+1
       OR NEW.document->>'previousDigest' IS DISTINCT FROM prior.digest OR NEW.recorded_at<prior.recorded_at
       OR report->>'digest'=prior.document#>>'{report,digest}'
       OR duty.version IS DISTINCT FROM NEW.duty_version OR duty.document#>>'{active,user}' IS DISTINCT FROM NEW.actor_id
       OR ((duty.document#>>'{active,expiresAt}')::timestamptz>NEW.recorded_at) IS NOT TRUE THEN
        RAISE EXCEPTION 'source baseline or duty changed' USING ERRCODE='40001';
    END IF;
    IF (SELECT count(DISTINCT id) FROM unnest(NEW.decision_ids) auth(id))<>cardinality(NEW.decision_ids) THEN
        RAISE EXCEPTION 'reused baseline authority' USING ERRCODE='42501';
    END IF;
    IF EXISTS (
        SELECT FROM jsonb_array_elements(items) WITH ORDINALITY x(item,n)
        JOIN jsonb_array_elements(report#>'{reconciliation,items}') WITH ORDINALITY y(cmp,n) USING(n)
        LEFT JOIN delivery.pipeline_runs r ON r.tenant_id=NEW.tenant_id AND r.project_id=NEW.project_id
          AND r.id=item->>'runId' AND r.pipeline_id=item->>'pipelineId'
          AND r.repository_binding_id=item->>'repositoryBindingId' AND r.input_digest=item->>'inputDigest'
        LEFT JOIN delivery.source_events e ON e.tenant_id=r.tenant_id AND e.project_id=r.project_id
          AND e.id=r.source_event_id AND e.source_connection_id=NEW.document->'sourceConnectionIds'->>(n::int-1)
        WHERE (e.id IS NOT NULL AND r.state='SUCCEEDED' AND item->>'status'='MERGED'
          AND item->>'mergeCommit' ~ '^[0-9a-f]{40}$' AND cmp->>'runId'=r.id AND cmp->>'status'='MATCHED'
          AND cmp->>'archiveDigest'=r.document#>>'{mergeTrial,archiveDigest}') IS NOT TRUE
    ) THEN
        RAISE EXCEPTION 'invalid sealed source' USING ERRCODE='40001';
    END IF;
    IF jsonb_array_length(items)>1 AND NOT EXISTS (
        SELECT FROM (SELECT * FROM delivery.joint_checks
          WHERE tenant_id=NEW.tenant_id AND project_id=NEW.project_id AND release_name=NEW.release_name
            AND digest=joint->>'digest' ORDER BY attempt DESC LIMIT 1) j
        WHERE j.status='PASSED' AND j.attempt=(joint->>'attempt')::bigint
          AND j.receipt->>'contentDigest'=joint->>'receiptDigest'
    ) THEN
        RAISE EXCEPTION 'joint result changed' USING ERRCODE='40001';
    END IF;
    RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION delivery.check_source_baseline() FROM PUBLIC;
CREATE OR REPLACE TRIGGER source_baseline BEFORE INSERT ON delivery.source_baselines
    FOR EACH ROW EXECUTE FUNCTION delivery.check_source_baseline();

CREATE TABLE IF NOT EXISTS delivery.integration_decisions (
    tenant_id text COLLATE "C" NOT NULL,
    project_id text COLLATE "C" NOT NULL,
    requirement_id text COLLATE "C" NOT NULL,
    requirement_version bigint NOT NULL,
    version bigint NOT NULL CHECK (version BETWEEN 1 AND 9007199254740991),
    actor_id text COLLATE "C" NOT NULL CHECK (actor_id <> ''),
    action text NOT NULL CHECK (action IN ('SUBMIT','APPROVE','RETURN','CANCEL')),
    authority text NOT NULL,
    decision_ids text[] NOT NULL CHECK (cardinality(decision_ids) BETWEEN 7 AND 70
        AND array_position(decision_ids,NULL) IS NULL AND array_position(decision_ids,'') IS NULL),
    request_id text NOT NULL CHECK (request_id <> ''),
    key_digest text COLLATE "C" NOT NULL CHECK (key_digest ~ '^sha256:[a-f0-9]{64}$'),
    request_digest text NOT NULL CHECK (request_digest ~ '^sha256:[a-f0-9]{64}$'),
    document jsonb NOT NULL,
    evidence jsonb,
    recorded_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    PRIMARY KEY (tenant_id,project_id,requirement_id,requirement_version,version),
    UNIQUE (tenant_id,project_id,requirement_id,actor_id,key_digest),
    FOREIGN KEY (tenant_id,project_id,requirement_id,requirement_version)
        REFERENCES delivery.requirement_revisions(tenant_id,project_id,requirement_id,version)
);
-- Keep accepted v1 entries readable. A later submission must have its
-- own immutable origin report, even when the selection has not changed.
ALTER TABLE delivery.integration_decisions
    ADD COLUMN IF NOT EXISTS provenance jsonb,
    DROP CONSTRAINT IF EXISTS integration_decisions_check,
    DROP CONSTRAINT IF EXISTS integration_decisions_receipt;
ALTER TABLE delivery.integration_decisions ADD CONSTRAINT integration_decisions_receipt
    CHECK ((document#>>'{scope,tenantId}'=tenant_id AND document->>'projectId'=project_id
        AND document->>'requirementId'=requirement_id AND (document->>'requirementVersion')::bigint=requirement_version
        AND (document->>'version')::bigint=version AND document->>'actor'=actor_id AND document->>'action'=action
        AND document->>'basisDigest' ~ '^sha256:[a-f0-9]{64}$'
        AND CASE document->>'definitionVersion'
              WHEN '1' THEN provenance IS NULL AND NOT document ?| ARRAY['provenanceDigest','provenanceStatus']
              WHEN '2' THEN document->>'provenanceDigest' ~ '^sha256:[a-f0-9]{64}$'
                AND document->>'provenanceStatus' IN ('PASSED','MISSING','MISMATCH')
                AND (action<>'APPROVE' OR document->>'provenanceStatus'='PASSED')
                AND (action='SUBMIT')=(provenance IS NOT NULL)
              ELSE false END
        AND char_length(document->>'reason') BETWEEN 1 AND 240
        AND (document->>'recordedAt')::timestamptz=recorded_at
        AND (document->>'submittedAt')::timestamptz<=recorded_at AND (document->>'expiresAt')::timestamptz>recorded_at
        AND (document->>'expiresAt')::timestamptz=(document->>'submittedAt')::timestamptz+interval '24 hours'
        AND authority=CASE WHEN action IN ('SUBMIT','CANCEL') THEN 'devops.requirement.edit'
                           ELSE 'devops.requirement.review' END) IS TRUE);
ALTER TABLE delivery.integration_decisions ENABLE ROW LEVEL SECURITY;
ALTER TABLE delivery.integration_decisions FORCE ROW LEVEL SECURITY;

CREATE OR REPLACE FUNCTION delivery.check_integration_decision() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    req delivery.requirement_revisions%ROWTYPE;
    prior delivery.integration_decisions%ROWTYPE;
    proof jsonb;
    collected text := 'PASSED';
    item jsonb;
    link jsonb;
    n integer := 0;
BEGIN
    SELECT * INTO req FROM delivery.requirement_revisions
        WHERE tenant_id=NEW.tenant_id AND project_id=NEW.project_id AND requirement_id=NEW.requirement_id
        ORDER BY version DESC LIMIT 1;
    SELECT * INTO prior FROM delivery.integration_decisions
        WHERE tenant_id=NEW.tenant_id AND project_id=NEW.project_id AND requirement_id=NEW.requirement_id
          AND requirement_version=NEW.requirement_version ORDER BY version DESC LIMIT 1;
    IF NEW.recorded_at<>transaction_timestamp() OR req.version IS DISTINCT FROM NEW.requirement_version OR req.action<>'APPROVE'
       OR req.document->>'release' IS DISTINCT FROM NEW.document->>'release'
       OR NEW.version<>COALESCE(prior.version,0)+1
       OR NEW.recorded_at<prior.recorded_at THEN
        RAISE EXCEPTION 'integration stage changed' USING ERRCODE='40001';
    END IF;
    IF (SELECT count(DISTINCT id) FROM unnest(NEW.decision_ids) auth(id))<>cardinality(NEW.decision_ids) THEN
        RAISE EXCEPTION 'reused integration authority' USING ERRCODE='42501';
    END IF;
    IF NEW.action='SUBMIT' THEN
        IF (NEW.document->>'definitionVersion'='2'
           AND NEW.provenance @> '{"checker":"MATRIX_EXECUTION_ORIGIN","checkerVersion":1,"policy":"SIGNED_SOURCE","policyVersion":1}'
           AND NEW.provenance->>'reportDigest'=NEW.document->>'provenanceDigest'
           AND NEW.provenance->>'basisDigest'=NEW.document->>'basisDigest'
           AND NEW.provenance->>'entry'=NEW.document->>'entry'
           AND (NEW.provenance->>'issuedAt')::timestamptz=NEW.recorded_at
           AND (NEW.provenance->>'expiresAt')::timestamptz=(NEW.document->>'expiresAt')::timestamptz
           AND jsonb_array_length(NEW.provenance->'items')=jsonb_array_length(req.document->'changes')) IS NOT TRUE THEN
            RAISE EXCEPTION 'invalid execution origin report' USING ERRCODE='42501';
        END IF;
        IF (prior.action IN ('SUBMIT','APPROVE') AND NEW.recorded_at<(prior.document->>'expiresAt')::timestamptz)
           OR NEW.actor_id IS DISTINCT FROM NEW.document->>'requestedBy'
           OR NEW.recorded_at IS DISTINCT FROM (NEW.document->>'submittedAt')::timestamptz
           OR NEW.version IS DISTINCT FROM (NEW.document->>'entry')::bigint THEN
            RAISE EXCEPTION 'invalid integration entry' USING ERRCODE='42501';
        END IF;
    ELSIF prior.version IS NULL OR NEW.document - ARRAY['version','actor','action','reason','recordedAt'] IS DISTINCT FROM
               prior.document - ARRAY['version','actor','action','reason','recordedAt']
        OR (NEW.action='CANCEL' AND (prior.action NOT IN ('SUBMIT','APPROVE') OR NEW.actor_id<>prior.document->>'requestedBy'))
        OR (NEW.action<>'CANCEL' AND (prior.action<>'SUBMIT' OR NEW.actor_id IN (prior.actor_id,req.document->>'owner'))) THEN
        RAISE EXCEPTION 'invalid integration decision' USING ERRCODE='42501';
    END IF;
    IF NEW.action IN ('SUBMIT','APPROVE') THEN
        IF (jsonb_array_length(NEW.evidence) BETWEEN 1 AND 8 AND
            jsonb_array_length(NEW.evidence)=jsonb_array_length(req.document->'changes')) IS NOT TRUE THEN
            RAISE EXCEPTION 'missing integration evidence' USING ERRCODE='42501';
        END IF;
        FOR item IN SELECT value FROM jsonb_array_elements(NEW.evidence) LOOP
            link:=req.document->'changes'->n;
            IF (item @> link AND item->>'checkState'='SUCCEEDED' AND item->'mergeable'='true'::jsonb
                AND item->>'currentHead'=item->>'headCommit' AND item->>'currentBase'=item->>'baseCommit'
                AND (item->>'status'='CHECKED' OR NEW.action='SUBMIT' AND item->>'status'='REVIEW_REQUIRED')) IS NOT TRUE
                OR NOT EXISTS (SELECT FROM delivery.pipeline_runs r WHERE r.tenant_id=NEW.tenant_id
                    AND r.project_id=NEW.project_id AND r.id=link->>'runId' AND r.pipeline_id=link->>'pipelineId'
                    AND r.input_digest=link->>'inputDigest' AND r.repository_binding_id=item->>'repositoryBindingId'
                    AND r.document#>>'{input,change,number}'=item->>'changeNumber'
                    AND r.document#>>'{input,change,headCommit}'=item->>'headCommit'
                    AND r.document#>>'{input,change,trustedBaseCommit}'=item->>'baseCommit'
                    AND item->'mergeTrial' IS NOT DISTINCT FROM r.document->'mergeTrial'
                    AND r.state='SUCCEEDED' AND r.replay_of_run_id IS NULL) THEN
                RAISE EXCEPTION 'invalid integration evidence' USING ERRCODE='42501';
            END IF;
            IF NEW.action='SUBMIT' THEN
                proof:=NEW.provenance->'items'->n;
                IF (proof @> link AND (proof->>'itemOrdinal')::integer=n+1) IS NOT TRUE THEN
                    RAISE EXCEPTION 'foreign execution origin' USING ERRCODE='42501';
                END IF;
                CASE proof->>'status'
                WHEN 'PASSED' THEN
                    IF NOT EXISTS (
                        SELECT FROM delivery.read_check_windows(NEW.project_id,link->>'pipelineId',link->>'runId',true) w
                        CROSS JOIN LATERAL jsonb_array_elements(w.task_windows) AS x(t)
                        WHERE w.run_document->>'inputDigest'=link->>'inputDigest'
                          AND w.run_document#>>'{input,pipelineRevisionDigest}'=proof->>'revisionDigest'
                          AND t->>'stage'='VERIFY' AND t->>'attempt'=proof->>'verificationAttempt'
                          AND t#>>'{verification,conclusion}'='PASSED'
                          AND t->'origin' @> '{"bound":true,"signed":true}'
                          AND t#>>'{origin,archive}'=proof->>'archiveDigest'
                          AND t#>>'{origin,build}'=proof->>'buildDigest'
                          AND t#>>'{origin,check}'=proof->>'checkDigest'
                          AND proof->>'evidenceDigest' ~ '^sha256:[a-f0-9]{64}$'
                          AND proof->>'reason'='VERIFIED'
                          AND CASE WHEN (t#>>'{origin,graph}')::boolean THEN
                              proof->>'mode'='GRAPH' AND (proof->>'signedResults')::int=jsonb_array_length(t#>'{verification,steps}')
                              ELSE proof->>'mode'='SEQUENTIAL' AND proof->>'signedResults'='1' END
                          AND EXISTS (SELECT FROM jsonb_array_elements(w.task_windows) f
                              WHERE f#>>'{snapshot,archiveDigest}'=proof->>'archiveDigest')
                          AND EXISTS (SELECT FROM jsonb_array_elements(w.task_windows) c
                              WHERE c->>'reportConfirmed'='true')
                    ) THEN
                        RAISE EXCEPTION 'unconfirmed execution origin' USING ERRCODE='42501';
                    END IF;
                WHEN 'MISSING' THEN
                    IF collected='PASSED' THEN collected:='MISSING'; END IF;
                WHEN 'MISMATCH' THEN collected:='MISMATCH';
                ELSE RAISE EXCEPTION 'unknown execution origin' USING ERRCODE='42501';
                END CASE;
            END IF;
            n:=n+1;
        END LOOP;
        IF NEW.action='SUBMIT' AND (NEW.document->>'provenanceStatus' IS DISTINCT FROM collected
             OR NEW.provenance->>'status' IS DISTINCT FROM collected) THEN
            RAISE EXCEPTION 'incorrect execution origin verdict' USING ERRCODE='42501';
        END IF;
    ELSIF NEW.evidence IS NOT NULL AND NEW.evidence<>'null'::jsonb THEN
        RAISE EXCEPTION 'unexpected integration evidence' USING ERRCODE='42501';
    END IF;
    RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION delivery.check_integration_decision() FROM PUBLIC;
CREATE OR REPLACE TRIGGER integration_decision BEFORE INSERT ON delivery.integration_decisions
    FOR EACH ROW EXECUTE FUNCTION delivery.check_integration_decision();

-- The return address is committed with the new replay. A worker must never
-- observe the run before it can distinguish a local result from a Git check.
CREATE TABLE IF NOT EXISTS delivery.workflow_verifications (
    tenant_id text COLLATE "C" NOT NULL,
    project_id text COLLATE "C" NOT NULL,
    requirement_id text COLLATE "C" NOT NULL,
    requirement_version bigint NOT NULL,
    item_ordinal bigint NOT NULL CHECK (item_ordinal BETWEEN 1 AND 8),
    entry bigint NOT NULL CHECK (entry BETWEEN 1 AND 9007199254740991),
    actor_id text COLLATE "C" NOT NULL,
    key_digest text COLLATE "C" NOT NULL,
    request_digest text NOT NULL,
    decision_ids text[] NOT NULL CHECK (cardinality(decision_ids)=8 AND array_position(decision_ids,NULL) IS NULL AND array_position(decision_ids,'') IS NULL),
    operation_id text COLLATE "C" NOT NULL,
    run_id text COLLATE "C" NOT NULL,
    basis_digest text NOT NULL CHECK (basis_digest ~ '^sha256:[0-9a-f]{64}$'),
    basis jsonb NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    PRIMARY KEY (tenant_id,project_id,requirement_id,requirement_version,item_ordinal,entry),
    UNIQUE (tenant_id,project_id,requirement_id,actor_id,key_digest),
    UNIQUE (tenant_id,operation_id),
    UNIQUE (tenant_id,run_id),
    FOREIGN KEY (tenant_id,project_id,requirement_id,requirement_version)
        REFERENCES delivery.requirement_revisions(tenant_id,project_id,requirement_id,version),
    FOREIGN KEY (tenant_id,run_id) REFERENCES delivery.pipeline_runs(tenant_id,id),
    FOREIGN KEY (tenant_id,operation_id) REFERENCES delivery.pipeline_runs(tenant_id,replay_command_id)
);
ALTER TABLE delivery.workflow_verifications ENABLE ROW LEVEL SECURITY;
ALTER TABLE delivery.workflow_verifications FORCE ROW LEVEL SECURITY;

-- Only MR checks and ordinary user replays belong to the change list,
-- personal inbox and MR metrics. Exact execution evidence uses pipeline_runs.
CREATE OR REPLACE VIEW delivery.repository_checks WITH (security_invoker=true) AS
    SELECT r.* FROM delivery.pipeline_runs r
    WHERE NOT EXISTS (SELECT FROM delivery.workflow_verifications v
                      WHERE v.tenant_id=r.tenant_id AND v.run_id=r.id);

-- Template revisions are independent of release_flow_versions. Slot counts
-- are checked in the same serializable transaction as the append.
CREATE TABLE IF NOT EXISTS delivery.team_task_revisions (
    tenant_id text COLLATE "C" NOT NULL,
    project_id text COLLATE "C" NOT NULL,
    task_id text COLLATE "C" NOT NULL CHECK (task_id ~ '^team-[a-f0-9]{32}$'),
    name text COLLATE "C" NOT NULL CHECK (length(name) BETWEEN 1 AND 64),
    revision bigint NOT NULL CHECK (revision BETWEEN 1 AND 9007199254740991),
    actor_id text NOT NULL CHECK (actor_id <> ''),
    key_digest text NOT NULL CHECK (key_digest ~ '^sha256:[a-f0-9]{64}$'),
    request_digest text NOT NULL CHECK (request_digest ~ '^sha256:[a-f0-9]{64}$'),
    request_id text NOT NULL CHECK (request_id <> ''),
    read_decision text NOT NULL CHECK (read_decision <> ''),
    write_decision text NOT NULL CHECK (write_decision <> '' AND write_decision <> read_decision),
    document jsonb NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    PRIMARY KEY (tenant_id,project_id,task_id,revision),
    UNIQUE (tenant_id,project_id,actor_id,key_digest),
    FOREIGN KEY (tenant_id,project_id) REFERENCES delivery.projects(tenant_id,id),
    CHECK ((document#>>'{scope,tenantId}'=tenant_id AND document->>'projectId'=project_id
        AND document->>'id'=task_id AND document->>'name'=name AND document->>'actor'=actor_id
        AND (document->>'revision')::bigint=revision AND (document->>'recordedAt')::timestamptz=recorded_at
        AND length(document->>'reason') BETWEEN 1 AND 240
        AND document#>>'{latest,id}'=task_id AND (document#>>'{latest,version}')::bigint BETWEEN 1 AND revision
        AND document#>>'{latest,definitionDigest}' ~ '^sha256:[a-f0-9]{64}$'
        AND (document#>>'{latest,minimumPipelines}')::integer BETWEEN 1 AND 8
        AND document#>>'{latest,author}' <> '') IS TRUE)
);
CREATE UNIQUE INDEX IF NOT EXISTS team_task_names ON delivery.team_task_revisions(tenant_id,project_id,name) WHERE revision=1;
ALTER TABLE delivery.team_task_revisions ENABLE ROW LEVEL SECURITY;
ALTER TABLE delivery.team_task_revisions FORCE ROW LEVEL SECURITY;

CREATE OR REPLACE FUNCTION delivery.check_team_task_revision() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    prior jsonb;
    latest jsonb := NEW.document->'latest';
    active jsonb := NEW.document->'active';
    valid boolean;
BEGIN
    IF NEW.revision=1 THEN
        IF (SELECT count(*) FROM delivery.team_task_revisions
            WHERE tenant_id=NEW.tenant_id AND project_id=NEW.project_id AND revision=1) >= 16 THEN
            RAISE EXCEPTION 'task limit' USING ERRCODE='40001';
        END IF;
        prior := '{"latest":{"version":0,"state":"EMPTY"}}';
    ELSE
        SELECT document INTO prior FROM delivery.team_task_revisions
        WHERE tenant_id=NEW.tenant_id AND project_id=NEW.project_id AND task_id=NEW.task_id
          AND revision=NEW.revision-1 AND name=NEW.name;
    END IF;
    -- Every decision refers to the exact preceding immutable definition.
    CASE NEW.document->>'action'
    WHEN 'SUBMIT' THEN
        valid := prior#>>'{latest,state}' <> 'PENDING' AND latest->>'state'='PENDING'
            AND latest->>'author'=NEW.actor_id AND (latest->>'version')::bigint=(prior#>>'{latest,version}')::bigint+1
            AND active IS NOT DISTINCT FROM prior->'active';
    WHEN 'APPROVE','REJECT' THEN
        valid := prior#>>'{latest,state}'='PENDING' AND latest->>'author'<>NEW.actor_id
            AND (latest - 'state')=((prior->'latest') - 'state') AND
            CASE WHEN NEW.document->>'action'='APPROVE' THEN latest->>'state'='ACTIVE' AND active=latest
                 ELSE latest->>'state'='REJECTED' AND active IS NOT DISTINCT FROM prior->'active' END;
    WHEN 'REVOKE' THEN
        valid := prior ? 'active' AND active IS NULL AND latest =
            CASE WHEN prior->'latest'=prior->'active' THEN (prior->'latest') || '{"state":"REVOKED"}'::jsonb
                 ELSE prior->'latest' END;
    ELSE valid := false;
    END CASE;
    IF valid IS NOT TRUE THEN RAISE EXCEPTION 'task version conflict' USING ERRCODE='40001'; END IF;
    RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION delivery.check_team_task_revision() FROM PUBLIC;
CREATE OR REPLACE TRIGGER team_task_revision BEFORE INSERT ON delivery.team_task_revisions
    FOR EACH ROW EXECUTE FUNCTION delivery.check_team_task_revision();

-- Project workflow definitions have no execution authority. An activation
-- selects an existing saved version, it cannot supply a replacement graph.
CREATE TABLE IF NOT EXISTS delivery.workflow_definitions (
    tenant_id text COLLATE "C" NOT NULL,
    project_id text COLLATE "C" NOT NULL,
    workflow_id text COLLATE "C" NOT NULL CHECK (workflow_id ~ '^flow-[a-f0-9]{32}$'),
    name text COLLATE "C" NOT NULL CHECK (length(name) BETWEEN 1 AND 64),
    revision bigint NOT NULL CHECK (revision BETWEEN 1 AND 9007199254740991),
    actor_id text COLLATE "C" NOT NULL CHECK (actor_id <> ''),
    key_digest text NOT NULL CHECK (key_digest ~ '^sha256:[a-f0-9]{64}$'),
    request_digest text NOT NULL CHECK (request_digest ~ '^sha256:[a-f0-9]{64}$'),
    request_id text NOT NULL CHECK (request_id <> ''),
    decision_ids text[] NOT NULL CHECK (cardinality(decision_ids) >= 2 AND array_position(decision_ids,NULL) IS NULL
        AND decision_ids[1]<>decision_ids[2]),
    document jsonb NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    PRIMARY KEY (tenant_id,project_id,workflow_id,revision),
    UNIQUE (tenant_id,project_id,actor_id,key_digest),
    FOREIGN KEY (tenant_id,project_id) REFERENCES delivery.projects(tenant_id,id),
    CHECK ((document#>>'{scope,tenantId}'=tenant_id AND document->>'projectId'=project_id
        AND document->>'id'=workflow_id AND document->>'name'=name AND document->>'actorId'=actor_id
        AND (document->>'revision')::bigint=revision AND (document->>'recordedAt')::timestamptz=recorded_at
        AND document->>'subject' IN ('CHANGE','REQUIREMENT','RELEASE')
        AND document->>'action' IN ('SAVE','ACTIVATE')
        AND (document->>'version')::bigint BETWEEN 1 AND revision
        AND document->>'digest' ~ '^sha256:[a-f0-9]{64}$'
        AND jsonb_array_length(document#>'{graph,stages}') BETWEEN 1 AND 12
        AND jsonb_array_length(document#>'{graph,nodes}') BETWEEN 0 AND 48) IS TRUE)
);
CREATE UNIQUE INDEX IF NOT EXISTS workflow_names
    ON delivery.workflow_definitions(tenant_id,project_id,name) WHERE revision=1;
ALTER TABLE delivery.workflow_definitions ENABLE ROW LEVEL SECURITY;
ALTER TABLE delivery.workflow_definitions FORCE ROW LEVEL SECURITY;

CREATE OR REPLACE FUNCTION delivery.check_workflow_definition() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    prior jsonb;
    d jsonb := NEW.document;
BEGIN
    IF NEW.revision=1 THEN
        IF (SELECT count(*) FROM delivery.workflow_definitions
            WHERE tenant_id=NEW.tenant_id AND project_id=NEW.project_id AND revision=1) >= 16 THEN
            RAISE EXCEPTION 'workflow capacity reached' USING ERRCODE='40001';
        END IF;
        prior := '{"version":0}';
    ELSE
        SELECT document INTO prior FROM delivery.workflow_definitions
         WHERE tenant_id=NEW.tenant_id AND project_id=NEW.project_id AND workflow_id=NEW.workflow_id
           AND revision=NEW.revision-1 AND name=NEW.name AND document->>'subject'=d->>'subject';
        IF NOT FOUND THEN
            RAISE EXCEPTION 'missing workflow predecessor' USING ERRCODE='40001';
        END IF;
    END IF;
    IF d->>'action'='SAVE' THEN
        IF (d->'active' IS DISTINCT FROM prior->'active'
            OR d->'graph'=prior->'graph' OR d->>'digest'=prior->>'digest'
            OR (d->>'version')::bigint<>(prior->>'version')::bigint+1) THEN
            RAISE EXCEPTION 'invalid workflow edit' USING ERRCODE='40001';
        END IF;
    ELSIF (prior->>'action'='SAVE' AND d->'graph'=prior->'graph'
        AND d->'version'=prior->'version' AND d->'digest'=prior->'digest'
        AND d->'active'=jsonb_build_object('version',prior->'version','digest',prior->'digest')
        AND jsonb_array_length(d#>'{graph,nodes}')>0) IS NOT TRUE THEN
        RAISE EXCEPTION 'invalid workflow activation' USING ERRCODE='40001';
    END IF;
    IF EXISTS (SELECT FROM jsonb_array_elements(d#>'{graph,nodes}') n
        WHERE n ? 'pipelineId' AND (n->>'kind'<>'PIPELINE' OR NOT EXISTS (SELECT FROM delivery.pipelines
            WHERE tenant_id=NEW.tenant_id AND project_id=NEW.project_id AND id=n->>'pipelineId'))) THEN
        RAISE EXCEPTION 'unavailable workflow pipeline' USING ERRCODE='23503';
    END IF;
    RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION delivery.check_workflow_definition() FROM PUBLIC;
CREATE OR REPLACE TRIGGER workflow_definition BEFORE INSERT ON delivery.workflow_definitions
    FOR EACH ROW EXECUTE FUNCTION delivery.check_workflow_definition();

-- The definition and start are immutable. Only the control plane appends
-- facts. A dispatch and its one concrete run must commit in the same transaction.
CREATE TABLE IF NOT EXISTS delivery.development_tasks (
    tenant_id text COLLATE "C" NOT NULL,
    project_id text COLLATE "C" NOT NULL,
    owner_id text COLLATE "C" NOT NULL CHECK (owner_id <> ''),
    task_id text COLLATE "C" NOT NULL CHECK (task_id ~ '^task-[a-f0-9]{32}$'),
    version integer NOT NULL CHECK (version BETWEEN 1 AND 5),
    predecessor integer GENERATED ALWAYS AS (nullif(version-1,0)) STORED,
    binding_id text COLLATE "C" NOT NULL,
    key_digest text COLLATE "C" NOT NULL CHECK (key_digest ~ '^sha256:[a-f0-9]{64}$'),
    request_digest text COLLATE "C" NOT NULL CHECK (request_digest ~ '^sha256:[a-f0-9]{64}$'),
    decision_id text NOT NULL CHECK (decision_id <> ''),
    document jsonb NOT NULL,
    PRIMARY KEY (tenant_id,project_id,owner_id,task_id,version),
    FOREIGN KEY (tenant_id,project_id,owner_id,task_id,predecessor)
        REFERENCES delivery.development_tasks(tenant_id,project_id,owner_id,task_id,version),
    FOREIGN KEY (tenant_id,binding_id,project_id) REFERENCES delivery.repository_bindings(tenant_id,id,project_id),
    CHECK ((document->>'tenantId'=tenant_id AND document->>'projectId'=project_id AND
      document->>'ownerId'=owner_id AND document->>'id'=task_id AND document->>'bindingId'=binding_id AND
      document->>'sourceBranch'='feat/devops-candidates/'||task_id AND (document->>'version')::integer=version AND
      document->>'state'=(ARRAY['TODO','BRANCH_PENDING','DEVELOPING','MR_PENDING','IN_REVIEW'])[version] AND
      (document->>'updatedAt')::timestamptz=transaction_timestamp()) IS TRUE)
);
CREATE UNIQUE INDEX IF NOT EXISTS development_request
    ON delivery.development_tasks(tenant_id,project_id,owner_id,key_digest) WHERE version IN (1,2,4);
ALTER TABLE delivery.development_tasks ENABLE ROW LEVEL SECURITY;
ALTER TABLE delivery.development_tasks FORCE ROW LEVEL SECURITY;

CREATE UNIQUE INDEX IF NOT EXISTS development_creation
    ON delivery.development_tasks(tenant_id,project_id,(coalesce(document->>'assignedBy',owner_id)),key_digest)
    WHERE version=1;

-- A failed task has at most one successor, regardless of the assignee.
CREATE UNIQUE INDEX IF NOT EXISTS development_repair_predecessor
    ON delivery.development_tasks(tenant_id,project_id,(document->'repair'->>'previousTaskId'))
    WHERE version=1 AND document ? 'repair';
CREATE UNIQUE INDEX IF NOT EXISTS development_repair_round
    ON delivery.development_tasks(tenant_id,project_id,(document->'repair'->>'id'),
        ((document->'repair'->>'round')::integer) DESC,version DESC)
    WHERE document ? 'repair';

CREATE INDEX IF NOT EXISTS development_requirement_tasks
    ON delivery.development_tasks(tenant_id,project_id,(document->>'requirementId'),task_id,owner_id,version DESC)
    WHERE document ? 'requirementId';

CREATE TABLE IF NOT EXISTS delivery.development_plans (
    tenant_id text COLLATE "C" NOT NULL,
    project_id text COLLATE "C" NOT NULL,
    version integer NOT NULL CHECK(version BETWEEN 1 AND 4096),
    predecessor integer GENERATED ALWAYS AS (nullif(version-1,0)) STORED,
    actor_id text COLLATE "C" NOT NULL CHECK(actor_id <> ''),
    decision_id text NOT NULL CHECK(decision_id <> ''),
    key_digest text COLLATE "C" NOT NULL CHECK(key_digest ~ '^sha256:[a-f0-9]{64}$'),
    requirement_id text COLLATE "C",
    revision bigint,
    command jsonb NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    PRIMARY KEY (tenant_id,project_id,version),
    UNIQUE (tenant_id,project_id,actor_id,key_digest),
    FOREIGN KEY (tenant_id,project_id) REFERENCES delivery.projects(tenant_id,id),
    FOREIGN KEY (tenant_id,project_id,predecessor) REFERENCES delivery.development_plans(tenant_id,project_id,version),
    FOREIGN KEY (tenant_id,project_id,requirement_id,revision)
        REFERENCES delivery.requirement_revisions(tenant_id,project_id,requirement_id,version),
    CHECK (((command->>'expectedPlanVersion')::int=version-1 AND
        ((command->>'action'='CREATE_ITERATION' AND requirement_id IS NULL AND revision IS NULL)
          OR (command->>'action'='SCHEDULE' AND requirement_id=command->>'requirementId'
              AND revision=(command->>'requirementVersion')::bigint))) IS TRUE)
);
ALTER TABLE delivery.development_plans ENABLE ROW LEVEL SECURITY;
ALTER TABLE delivery.development_plans FORCE ROW LEVEL SECURITY;

CREATE TABLE IF NOT EXISTS delivery.development_merges (
    tenant_id text COLLATE "C" NOT NULL,
    project_id text COLLATE "C" NOT NULL,
    owner_id text COLLATE "C" NOT NULL,
    task_id text COLLATE "C" NOT NULL,
    task_version integer NOT NULL DEFAULT 5 CHECK(task_version=5),
    instance_id text COLLATE "C" NOT NULL CHECK(instance_id ~ '^instance-[a-f0-9]{64}$'),
    evidence jsonb NOT NULL,
    observed_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    PRIMARY KEY (tenant_id,project_id,owner_id,task_id),
    UNIQUE (tenant_id,project_id,instance_id),
    FOREIGN KEY (tenant_id,project_id,owner_id,task_id,task_version)
        REFERENCES delivery.development_tasks(tenant_id,project_id,owner_id,task_id,version),
    CHECK ((evidence->>'headCommit' ~ '^[a-f0-9]{40}$' AND evidence->>'mergeCommit' ~ '^[a-f0-9]{40}$'
       AND (evidence->>'mergeRequest')::bigint > 0 AND (evidence->>'mergedAt')::timestamptz IS NOT NULL) IS TRUE)
);
ALTER TABLE delivery.development_merges ENABLE ROW LEVEL SECURITY;
ALTER TABLE delivery.development_merges FORCE ROW LEVEL SECURITY;

CREATE TABLE IF NOT EXISTS delivery.development_tests (
    tenant_id text COLLATE "C" NOT NULL,
    project_id text COLLATE "C" NOT NULL,
    owner_id text COLLATE "C" NOT NULL,
    task_id text COLLATE "C" NOT NULL,
    version integer NOT NULL CHECK (version BETWEEN 1 AND 64),
    predecessor integer GENERATED ALWAYS AS (nullif(version-1,0)) STORED,
    reviewer_id text COLLATE "C" NOT NULL CHECK (reviewer_id<>'' AND reviewer_id<>owner_id),
    actor_id text COLLATE "C" NOT NULL,
    decision_id text NOT NULL CHECK (decision_id<>''),
    key_digest text COLLATE "C" NOT NULL CHECK (key_digest ~ '^sha256:[a-f0-9]{64}$'),
    document jsonb NOT NULL,
    PRIMARY KEY (tenant_id,project_id,owner_id,task_id,version),
    UNIQUE (tenant_id,project_id,actor_id,key_digest),
    FOREIGN KEY (tenant_id,project_id,owner_id,task_id)
        REFERENCES delivery.development_merges(tenant_id,project_id,owner_id,task_id),
    FOREIGN KEY (tenant_id,project_id,owner_id,task_id,predecessor)
        REFERENCES delivery.development_tests(tenant_id,project_id,owner_id,task_id,version),
    CHECK ((document->>'id'=task_id AND document->>'actorId'=actor_id AND document->>'reviewerId'=reviewer_id AND
        (document->>'expectedVersion')::int=version-1 AND (document->>'recordedAt')::timestamptz=transaction_timestamp() AND
        ((version%2=1 AND actor_id=owner_id AND document->>'action'='REQUEST') OR
         (version%2=0 AND actor_id=reviewer_id AND document->>'action' IN ('PASS','RETURN')))) IS TRUE)
);
ALTER TABLE delivery.development_tests ENABLE ROW LEVEL SECURITY;
ALTER TABLE delivery.development_tests FORCE ROW LEVEL SECURITY;
CREATE INDEX IF NOT EXISTS development_tests_inbox ON delivery.development_tests(tenant_id,project_id,reviewer_id,task_id);

CREATE TABLE IF NOT EXISTS delivery.workflow_instances (
    tenant_id text COLLATE "C" NOT NULL,
    project_id text COLLATE "C" NOT NULL,
    workflow_id text COLLATE "C" NOT NULL,
    revision bigint NOT NULL,
    id text COLLATE "C" NOT NULL CHECK (id ~ '^instance-[a-f0-9]{64}$'),
    document jsonb NOT NULL,
    PRIMARY KEY (tenant_id,id),
    FOREIGN KEY (tenant_id,project_id,workflow_id,revision)
        REFERENCES delivery.workflow_definitions(tenant_id,project_id,workflow_id,revision),
    CHECK ((document->>'id'=id AND document->>'workflowId'=workflow_id
        AND (document->>'revision')::bigint=revision AND document->>'digest' ~ '^sha256:[a-f0-9]{64}$'
        AND document#>>'{trigger,scope,tenantId}'=tenant_id AND document#>>'{trigger,projectId}'=project_id
        AND (document->>'at')::timestamptz=transaction_timestamp()
        AND jsonb_typeof(document->'targets')='object') IS TRUE)
);
CREATE INDEX IF NOT EXISTS workflow_subscription ON delivery.workflow_instances
    (tenant_id,project_id,workflow_id,(document->>'digest'),(document#>>'{trigger,sourceBranch}'));
ALTER TABLE delivery.workflow_instances ENABLE ROW LEVEL SECURITY;
ALTER TABLE delivery.workflow_instances FORCE ROW LEVEL SECURITY;

CREATE TABLE IF NOT EXISTS delivery.workflow_node_events (
    tenant_id text COLLATE "C" NOT NULL,
    instance_id text COLLATE "C" NOT NULL,
    sequence integer NOT NULL CHECK (sequence BETWEEN 1 AND 67),
    node_id text COLLATE "C" NOT NULL,
    kind text COLLATE "C" NOT NULL,
    run_id text COLLATE "C",
    source_event_id text COLLATE "C",
    input_digest text COLLATE "C",
    document jsonb NOT NULL,
    PRIMARY KEY (tenant_id,instance_id,sequence),
    UNIQUE (tenant_id,instance_id,node_id,kind),
    FOREIGN KEY (tenant_id,instance_id) REFERENCES delivery.workflow_instances(tenant_id,id),
    FOREIGN KEY (tenant_id,run_id,input_digest) REFERENCES delivery.pipeline_runs(tenant_id,id,input_digest)
        DEFERRABLE INITIALLY DEFERRED,
    CHECK ((document->>'kind'=kind AND (document->>'sequence')::integer=sequence
        AND document->>'nodeId'=node_id AND (document->>'recordedAt')::timestamptz=transaction_timestamp()
        AND document->>'runId' IS NOT DISTINCT FROM run_id
        AND document->>'sourceEventId' IS NOT DISTINCT FROM source_event_id
        AND document->>'inputDigest' IS NOT DISTINCT FROM input_digest
        AND ((kind='INVOCATION_BLOCKED'
               AND document->>'reason' IN ('CHANGE_SUPERSEDED','WORKFLOW_CHANGED','REVISION_CHANGED','SALES_CLOSED','JIRA_MOVE_UNAVAILABLE')
               AND run_id IS NULL AND input_digest IS NULL AND source_event_id IS NULL)
           OR (kind IN ('ISSUE_SYNCED','TRANSITION_CLAIMED','ISSUE_TRANSITIONED','TRANSITION_UNCONFIRMED')
               AND run_id IS NULL AND input_digest IS NULL AND source_event_id IS NULL
               AND (document ? 'snapshot')=(kind='ISSUE_SYNCED')
               AND (document ? 'move')=(kind='TRANSITION_CLAIMED')
               AND (document ? 'receipt')=(kind='ISSUE_TRANSITIONED'))
           OR (kind IN ('PIPELINE_INVOKED','PIPELINE_COMPLETED') AND run_id IS NOT NULL
               AND source_event_id IS NOT NULL AND input_digest IS NOT NULL))
        AND CASE WHEN kind='PIPELINE_COMPLETED' THEN document->>'outcome' IN ('SUCCEEDED','FAILED','CANCELLED')
                 ELSE NOT (document ? 'outcome') END) IS TRUE)
);
CREATE UNIQUE INDEX IF NOT EXISTS workflow_dispatch
    ON delivery.workflow_node_events(tenant_id,source_event_id) WHERE kind='PIPELINE_INVOKED';
CREATE UNIQUE INDEX IF NOT EXISTS workflow_run_receipt
    ON delivery.workflow_node_events(tenant_id,run_id,kind) WHERE run_id IS NOT NULL;
ALTER TABLE delivery.workflow_node_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE delivery.workflow_node_events FORCE ROW LEVEL SECURITY;

CREATE TABLE IF NOT EXISTS delivery.release_template_revisions (
    tenant_id text COLLATE "C" NOT NULL,
    project_id text COLLATE "C" NOT NULL,
    template_id text COLLATE "C" NOT NULL CHECK (template_id ~ '^tpl-[a-f0-9]{32}$'),
    name text COLLATE "C" NOT NULL CHECK (length(name) BETWEEN 1 AND 64),
    version bigint NOT NULL CHECK (version BETWEEN 1 AND 9007199254740991),
    actor_id text NOT NULL CHECK (actor_id <> ''),
    key_digest text NOT NULL CHECK (key_digest ~ '^sha256:[a-f0-9]{64}$'),
    request_digest text NOT NULL CHECK (request_digest ~ '^sha256:[a-f0-9]{64}$'),
    request_id text NOT NULL CHECK (request_id <> ''),
    decision_ids text[] NOT NULL CHECK (cardinality(decision_ids) BETWEEN 4 AND 18
        AND decision_ids[1] <> decision_ids[2] AND array_position(decision_ids,NULL) IS NULL
        AND array_position(decision_ids,'') IS NULL),
    document jsonb NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    PRIMARY KEY (tenant_id,project_id,template_id,version),
    UNIQUE (tenant_id,project_id,actor_id,key_digest),
    FOREIGN KEY (tenant_id,project_id) REFERENCES delivery.projects(tenant_id,id)
);
-- Eight repositories, four planned checks, one inventory check and up to
-- four nodes for the branch, human decisions and release. Upgrade in place.
ALTER TABLE delivery.release_template_revisions DROP CONSTRAINT IF EXISTS release_template_revisions_check;
ALTER TABLE delivery.release_template_revisions ADD CONSTRAINT release_template_revisions_check
    CHECK ((document#>>'{scope,tenantId}'=tenant_id AND document->>'projectId'=project_id
        AND document->>'templateId'=template_id AND document->>'name'=name
        AND (document->>'version')::bigint=version AND (document->>'savedAt')::timestamptz=recorded_at
        AND document->>'digest' ~ '^sha256:[a-f0-9]{64}$'
        AND jsonb_array_length(document#>'{graph,nodes}') BETWEEN 4 AND 17
        AND jsonb_array_length(document#>'{graph,edges}') BETWEEN 3 AND 32) IS TRUE);
CREATE UNIQUE INDEX IF NOT EXISTS release_template_names
    ON delivery.release_template_revisions(tenant_id,project_id,name) WHERE version=1;
ALTER TABLE delivery.release_template_revisions ENABLE ROW LEVEL SECURITY;
ALTER TABLE delivery.release_template_revisions FORCE ROW LEVEL SECURITY;

CREATE OR REPLACE FUNCTION delivery.check_release_template_revision() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF NEW.version=1 THEN
        IF (SELECT count(*) FROM delivery.release_template_revisions
            WHERE tenant_id=NEW.tenant_id AND project_id=NEW.project_id AND version=1) >= 16 THEN
            RAISE EXCEPTION 'template limit' USING ERRCODE='40001';
        END IF;
    ELSIF NOT EXISTS (SELECT FROM delivery.release_template_revisions
        WHERE tenant_id=NEW.tenant_id AND project_id=NEW.project_id AND template_id=NEW.template_id
        AND version=NEW.version-1 AND name=NEW.name) THEN
        RAISE EXCEPTION 'template version conflict' USING ERRCODE='40001';
    END IF;
    IF EXISTS (SELECT FROM jsonb_array_elements(NEW.document#>'{graph,nodes}') node
        WHERE node->>'kind'='VERIFY' AND NOT EXISTS (SELECT FROM delivery.pipelines
            WHERE tenant_id=NEW.tenant_id AND project_id=NEW.project_id AND id=node->>'pipelineId')) THEN
        RAISE EXCEPTION 'unavailable template pipeline' USING ERRCODE='23503';
    END IF;
    RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION delivery.check_release_template_revision() FROM PUBLIC;
CREATE OR REPLACE TRIGGER release_template_revision BEFORE INSERT ON delivery.release_template_revisions
    FOR EACH ROW EXECUTE FUNCTION delivery.check_release_template_revision();

CREATE TABLE IF NOT EXISTS delivery.release_flow_versions (
    tenant_id text COLLATE "C" NOT NULL,
    project_id text COLLATE "C" NOT NULL,
    version bigint NOT NULL CHECK (version BETWEEN 1 AND 9007199254740991),
    actor_id text COLLATE "C" NOT NULL CHECK (actor_id <> ''),
    action text NOT NULL,
    key_digest text COLLATE "C" NOT NULL CHECK (key_digest ~ '^sha256:[a-f0-9]{64}$'),
    request_digest text NOT NULL CHECK (request_digest ~ '^sha256:[a-f0-9]{64}$'),
    request_id text NOT NULL CHECK (request_id <> ''),
    decision_ids text[] NOT NULL CHECK (cardinality(decision_ids) >= 2 AND array_position(decision_ids,NULL) IS NULL),
    document jsonb NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    PRIMARY KEY (tenant_id,project_id,version),
    UNIQUE (tenant_id,project_id,actor_id,key_digest),
    FOREIGN KEY (tenant_id,project_id) REFERENCES delivery.projects(tenant_id,id),
    CHECK ((document->>'projectId'=project_id AND (document->>'version')::bigint=version
        AND document->>'state' IN ('DRAFT','ARMED','WAITING_APPROVAL','APPROVED','BLOCKED','REJECTED','CANCELLED','RELEASING')
        AND jsonb_typeof(document->'graph')='object') IS TRUE)
);
ALTER TABLE delivery.release_flow_versions DROP CONSTRAINT IF EXISTS release_flow_versions_action_check;
ALTER TABLE delivery.release_flow_versions ADD CONSTRAINT release_flow_versions_action_check
    CHECK (action IN ('SAVE','ACTIVATE','DEACTIVATE','REPIN','START','APPROVE','REJECT','CANCEL','RESET','RELEASE'));
ALTER TABLE delivery.release_flow_versions ENABLE ROW LEVEL SECURITY;
ALTER TABLE delivery.release_flow_versions FORCE ROW LEVEL SECURITY;

CREATE TABLE IF NOT EXISTS delivery.rollback_requests (
    tenant_id text COLLATE "C" NOT NULL,
    pipeline_id text COLLATE "C" NOT NULL,
    revision_digest text COLLATE "C" NOT NULL,
    run_id text COLLATE "C" NOT NULL,
    principal jsonb NOT NULL,
    document jsonb NOT NULL,
    decision_id text COLLATE "C" NOT NULL,
    request_id text COLLATE "C" NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id,pipeline_id,run_id),
    FOREIGN KEY (tenant_id,pipeline_id,revision_digest) REFERENCES delivery.mainline_enrollments,
    CHECK ((document->>'runId'=run_id AND (document->>'version')::bigint>0) IS TRUE)
);
ALTER TABLE delivery.executor_capacity ENABLE ROW LEVEL SECURITY;
ALTER TABLE delivery.executor_capacity FORCE ROW LEVEL SECURITY;
ALTER TABLE delivery.executor_registrations ENABLE ROW LEVEL SECURITY;
ALTER TABLE delivery.executor_registrations FORCE ROW LEVEL SECURITY;
ALTER TABLE delivery.rollback_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE delivery.rollback_requests FORCE ROW LEVEL SECURITY;
ALTER TABLE delivery.release_flow_versions ADD COLUMN IF NOT EXISTS release_action text;
ALTER TABLE delivery.rollback_requests ADD COLUMN IF NOT EXISTS release_decision_id text;

CREATE OR REPLACE FUNCTION delivery.check_release_authority() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    project text;
    checked boolean;
    required_action text;
    prior jsonb;
    active_limits jsonb;
    n jsonb;
    old_node jsonb;
    receipt jsonb;
    task_head jsonb;
    position_idx integer := 0;
    receipt_idx integer := 0;
    blocked boolean := false;
    inventory_policy text;
    inventory jsonb;
    local_count integer;
    pipelines jsonb;
    instant timestamptz;
BEGIN
    IF TG_TABLE_NAME='release_flow_versions' THEN
        project := NEW.project_id;
        checked := NEW.release_action IS NOT NULL;
        -- A writer that does not understand the schedule cannot drop it
        -- during activation, approval or execution of an existing graph.
        SELECT document INTO prior FROM delivery.release_flow_versions
          WHERE tenant_id=NEW.tenant_id AND project_id=NEW.project_id
          ORDER BY version DESC LIMIT 1;
        -- Replacing an invalidated task must never open a deployment gap.
        -- Keep the graph intact, including node order, layout and all edges.
        IF NEW.action='REPIN' THEN
            IF (prior->>'state'='ARMED' AND NEW.document->>'state'='ARMED'
                AND prior#>'{graph,planRequired}'='true'::jsonb
                AND NEW.document->>'author'=prior->>'author' AND NEW.document->>'activatedBy'=NEW.actor_id
                AND length(btrim(NEW.document->>'reason')) BETWEEN 1 AND 240
                AND NOT NEW.document ? 'template' AND NEW.document->'graph'<>prior->'graph'
                AND ((NEW.document->'graph') - 'nodes')=((prior->'graph') - 'nodes')
                AND jsonb_array_length(NEW.document#>'{graph,nodes}')=jsonb_array_length(prior#>'{graph,nodes}')
                AND cardinality(NEW.decision_ids)>=5 AND NEW.decision_ids[2]<>NEW.decision_ids[3]
                AND NEW.decision_ids[3]<>NEW.decision_ids[1]) IS NOT TRUE THEN
                RAISE EXCEPTION 'invalid active task update' USING ERRCODE='40001';
            END IF;
        ELSIF NEW.action='SAVE' AND (NEW.document ? 'template' OR prior ? 'template') THEN
            IF NEW.document->>'state' IS DISTINCT FROM 'DRAFT'
                OR (prior IS NOT NULL AND prior->>'state' IS DISTINCT FROM 'DRAFT') THEN
                RAISE EXCEPTION 'release template outside draft' USING ERRCODE='40001';
            END IF;
            IF NEW.document ? 'template' AND NOT EXISTS (
                SELECT FROM delivery.release_template_revisions r
                 WHERE r.tenant_id=NEW.tenant_id AND r.project_id=NEW.project_id
                   AND r.template_id=NEW.document#>>'{template,templateId}'
                   AND r.version=(NEW.document#>>'{template,version}')::bigint
                   AND r.document->'graph'=NEW.document->'graph'
                   AND NEW.document->'template'=jsonb_build_object('templateId',r.template_id,
                       'version',r.version,'contentDigest',r.document->>'digest','name',r.name)
            ) THEN
                RAISE EXCEPTION 'release template revision mismatch' USING ERRCODE='40001';
            END IF;
        ELSIF NEW.action<>'SAVE' AND (NEW.document->'template' IS DISTINCT FROM prior->'template'
            OR (prior ? 'template' AND NEW.document->'graph' IS DISTINCT FROM prior->'graph')) THEN
            RAISE EXCEPTION 'release template changed' USING ERRCODE='40001';
        END IF;
        -- Freeze the verified publication for every selected candidate. A writer
        -- with an older graph vocabulary cannot discard a gate after activation.
        IF (NEW.document#>'{graph,nodes}') @> '[{"kind":"INVENTORY_CHECK"}]'
            OR (prior#>'{graph,nodes}') @> '[{"kind":"INVENTORY_CHECK"}]' THEN
            IF NEW.version<>COALESCE((prior->>'version')::bigint,0)+1
                OR (NEW.action='SAVE' AND (NEW.document->>'state'<>'DRAFT'
                    OR (prior IS NOT NULL AND prior->>'state'<>'DRAFT')))
                OR (NEW.action NOT IN ('SAVE','REPIN') AND NEW.document->'graph' IS DISTINCT FROM prior->'graph')
                OR (NEW.action IN ('APPROVE','REJECT','CANCEL','RELEASE') AND
                    (prior->>'state'='BLOCKED' OR NEW.document->'members' IS DISTINCT FROM prior->'members'
                     OR NEW.document->'digest' IS DISTINCT FROM prior->'digest'
                     OR NEW.document->'expiresAt' IS DISTINCT FROM prior->'expiresAt')) THEN
                RAISE EXCEPTION 'release inventory gate changed' USING ERRCODE='40001';
            END IF;
            FOR n IN SELECT value FROM jsonb_array_elements(NEW.document#>'{graph,nodes}') WHERE value->>'kind'='INVENTORY_CHECK' LOOP
                IF inventory_policy IS NOT NULL OR (n->>'inventoryPolicy' IN
                        ('REQUIRE_INVENTORY_V1','NO_LOCAL_REPLACEMENTS_V1')) IS NOT TRUE THEN
                    RAISE EXCEPTION 'invalid release inventory policy' USING ERRCODE='40001';
                END IF;
                inventory_policy := n->>'inventoryPolicy';
            END LOOP;
            IF NEW.action='START' THEN
                SELECT jsonb_agg(value->'pipelineId' ORDER BY (value->>'pipelineId') COLLATE "C") INTO pipelines
                  FROM jsonb_array_elements(NEW.document#>'{graph,nodes}') WHERE value->>'kind'='VERIFY';
                IF (prior->>'state'='ARMED' AND NEW.document->>'state' IN ('BLOCKED','WAITING_APPROVAL')
                    AND jsonb_array_length(pipelines) BETWEEN 2 AND 8
                    AND pipelines=(SELECT jsonb_agg(value->'pipelineId' ORDER BY ordinality)
                        FROM jsonb_array_elements(NEW.document->'members') WITH ORDINALITY)) IS NOT TRUE THEN
                    RAISE EXCEPTION 'incomplete release inventory' USING ERRCODE='40001';
                END IF;
                FOR n IN SELECT value FROM jsonb_array_elements(NEW.document->'members') LOOP
                    SELECT h.receipt#>'{change,inventory}' INTO inventory
                      FROM delivery.artifact_versions v JOIN delivery.mainline_history h USING (tenant_id,pipeline_id,run_id,version)
                     WHERE v.tenant_id=NEW.tenant_id AND v.id=n->>'artifactId' AND v.run_id=n->>'runId'
                       AND v.pipeline_id=n->>'pipelineId' AND h.revision_digest=n->>'revisionDigest'
                       AND v.document#>>'{input,destination,projectId}'=NEW.project_id
                       AND v.document#>>'{input,mergeCommit}'=n->>'mergeCommit'
                       AND v.document->>'manifestDigest'=n->>'manifestDigest'
                       AND h.phase='PUBLISHED' AND h.receipt#>'{change,artifact}'=v.document
                       AND h.document->'artifact'=v.document AND h.receipt->>'signature' ~ '^[0-9a-fA-F]{128}$'
                       AND 'sha256:'||encode(sha256(decode(h.receipt->>'signature','hex')),'hex')=n->>'signatureDigest';
                    IF NOT FOUND OR inventory IS NOT NULL AND jsonb_typeof(inventory->'modules') IS DISTINCT FROM 'array' THEN
                        RAISE EXCEPTION 'unconfirmed release publication' USING ERRCODE='40001';
                    END IF;
                    SELECT count(*) INTO local_count FROM jsonb_array_elements(inventory->'modules') WHERE value->'local'='true'::jsonb;
                    IF COALESCE(n->'inventoryPresent','false'::jsonb)<>to_jsonb(inventory IS NOT NULL)
                        OR COALESCE(n->'localReplacements','0'::jsonb)<>to_jsonb(local_count) THEN
                        RAISE EXCEPTION 'wrong release inventory evidence' USING ERRCODE='40001';
                    END IF;
                    blocked := blocked OR inventory IS NULL OR (inventory_policy='NO_LOCAL_REPLACEMENTS_V1' AND local_count>0);
                END LOOP;
            END IF;
        END IF;
        -- A writer unaware of the gate cannot omit a result, substitute
        -- another version or send a blocked batch to approval.
        IF NEW.action IN ('SAVE','ACTIVATE','REPIN','START') THEN
            FOR n IN SELECT value FROM jsonb_array_elements(NEW.document#>'{graph,nodes}') LOOP
                IF NEW.action='REPIN' THEN
                    old_node := (prior#>'{graph,nodes}')->position_idx;
                    IF n IS DISTINCT FROM old_node AND (n->>'kind'='PLAN_CHECK'
                        AND (n - 'task')=(old_node - 'task') AND n#>>'{task,id}'=old_node#>>'{task,id}'
                        AND (n#>>'{task,version}')::bigint>(old_node#>>'{task,version}')::bigint) IS NOT TRUE THEN
                        RAISE EXCEPTION 'active graph changed' USING ERRCODE='40001';
                    END IF;
                END IF;
                position_idx := position_idx+1;
                IF n->>'kind' IS DISTINCT FROM 'PLAN_CHECK' THEN CONTINUE; END IF;
                SELECT document INTO task_head FROM delivery.team_task_revisions
                    WHERE tenant_id=NEW.tenant_id AND project_id=NEW.project_id AND task_id=n#>>'{task,id}'
                    ORDER BY revision DESC LIMIT 1;
                IF (NEW.document#>'{graph,planRequired}'='true'::jsonb
                    AND n->'task'=((task_head->'active') - 'author' - 'state' - 'minimumPipelines')) IS NOT TRUE THEN
                    RAISE EXCEPTION 'inactive plan task' USING ERRCODE='40001';
                END IF;
                IF NEW.action='START' THEN
                    receipt := (NEW.document->'planChecks')->receipt_idx;
                    IF (receipt @> (n->'task') AND receipt->>'nodeId'=n->>'id'
                        AND receipt->'name'=task_head->'name'
                        AND receipt->'minimumPipelines'=task_head#>'{active,minimumPipelines}'
                        AND receipt->>'inputDigest' ~ '^sha256:[0-9a-f]{64}$'
                        AND receipt->>'status' IN ('BLOCKED','PASSED')
                        AND (receipt->>'status'='BLOCKED')=(jsonb_array_length(receipt->'failedIds')>0)) IS NOT TRUE THEN
                        RAISE EXCEPTION 'plan task proof mismatch' USING ERRCODE='40001';
                    END IF;
                    blocked := blocked OR receipt->>'status'='BLOCKED';
                    receipt_idx := receipt_idx+1;
                END IF;
            END LOOP;
        END IF;
        IF NEW.action IN ('APPROVE','REJECT','CANCEL','RELEASE') THEN
            IF NEW.document->'planChecks' IS DISTINCT FROM prior->'planChecks' OR
                (prior ? 'planChecks' AND prior->>'state'='BLOCKED') THEN
                RAISE EXCEPTION 'frozen plan checks changed' USING ERRCODE='40001';
            END IF;
        ELSIF (receipt_idx=0 AND NEW.document ? 'planChecks') OR
            (receipt_idx>0 AND jsonb_array_length(NEW.document->'planChecks') IS DISTINCT FROM receipt_idx)
            OR (blocked AND NEW.document->>'state' IS DISTINCT FROM 'BLOCKED') THEN
            RAISE EXCEPTION 'invalid release check result' USING ERRCODE='40001';
        END IF;
        IF NEW.action='START' AND NEW.document ? 'plan' THEN
            SELECT document INTO active_limits FROM delivery.plan_policy_revisions
              WHERE tenant_id=NEW.tenant_id AND project_id=NEW.project_id ORDER BY version DESC LIMIT 1;
            IF active_limits IS NULL THEN
                -- A fresh project has no row. Only the inherited bounds are valid.
                IF (NEW.document#>'{planPolicy,version}'='0'::jsonb
                    AND NEW.document#>>'{planPolicy,digest}' ~ '^sha256:[a-f0-9]{64}$'
                    AND NEW.document#>'{planPolicy,limits}'='{"maxRequirements":20,"maxWindowMinutes":1440}'::jsonb) IS NOT TRUE THEN
                    RAISE EXCEPTION 'missing platform plan limits' USING ERRCODE='40001';
                END IF;
            ELSIF NEW.document->'planPolicy' IS DISTINCT FROM jsonb_build_object('version',active_limits->'version',
                    'digest',active_limits->'digest','limits',active_limits->'limits') THEN
                RAISE EXCEPTION 'wrong project plan limits' USING ERRCODE='40001';
            END IF;
            IF (jsonb_array_length(NEW.document#>'{plan,requirements}') BETWEEN 1 AND
                    (NEW.document#>>'{planPolicy,limits,maxRequirements}')::integer
                AND (NEW.document#>>'{plan,opensAt}')::timestamptz < (NEW.document#>>'{plan,closesAt}')::timestamptz
                AND (NEW.document#>>'{plan,closesAt}')::timestamptz - (NEW.document#>>'{plan,opensAt}')::timestamptz
                    <= make_interval(mins => (NEW.document#>>'{planPolicy,limits,maxWindowMinutes}')::integer)) IS NOT TRUE THEN
                RAISE EXCEPTION 'active plan limits not honored' USING ERRCODE='40001';
            END IF;
        END IF;
        IF NEW.document ? 'taskDigest' AND (NEW.document ? 'plan'
           AND NEW.document->>'taskDigest' ~ '^sha256:[a-f0-9]{64}$') IS NOT TRUE THEN
           RAISE EXCEPTION 'invalid plan task evidence' USING ERRCODE='40001';
        END IF;
        IF prior#>>'{graph,planRequired}'='true' OR NEW.document#>>'{graph,planRequired}'='true'
           OR NEW.document ? 'plan' THEN
            IF NEW.version<>COALESCE((prior->>'version')::bigint,0)+1
               OR (NEW.action='SAVE' AND prior IS NOT NULL AND prior->>'state'<>'DRAFT')
               OR (NEW.action NOT IN ('SAVE','REPIN') AND prior->'graph' IS DISTINCT FROM NEW.document->'graph')
               OR (NEW.action IN ('START','APPROVE','REJECT','RELEASE','CANCEL')) <> (NEW.document ? 'plan')
               OR (NEW.document ? 'plan' AND (jsonb_typeof(NEW.document->'plan')<>'object'
                   OR NEW.document#>>'{graph,planRequired}' IS DISTINCT FROM 'true')) THEN
                RAISE EXCEPTION 'release plan policy changed' USING ERRCODE='40001';
            END IF;
            IF NEW.action IN ('APPROVE','REJECT','RELEASE','CANCEL') AND
                (NEW.document->'plan' IS DISTINCT FROM prior->'plan'
                 OR NEW.document->'taskDigest' IS DISTINCT FROM prior->'taskDigest'
                 OR NEW.document->'planPolicy' IS DISTINCT FROM prior->'planPolicy'
                 OR NEW.document->'members' IS DISTINCT FROM prior->'members'
                 OR NEW.document->'digest' IS DISTINCT FROM prior->'digest'
                 OR NEW.document->'expiresAt' IS DISTINCT FROM prior->'expiresAt') THEN
                RAISE EXCEPTION 'frozen release changed' USING ERRCODE='40001';
            END IF;
            IF NEW.action IN ('START','APPROVE','RELEASE') THEN
                instant := clock_timestamp();
                IF (instant < (NEW.document->>'expiresAt')::timestamptz
                    AND (NEW.document->>'expiresAt')::timestamptz <= (NEW.document#>>'{plan,closesAt}')::timestamptz
                    AND (NEW.action<>'RELEASE' OR instant >= (NEW.document#>>'{plan,opensAt}')::timestamptz)) IS NOT TRUE THEN
                    RAISE EXCEPTION 'release window closed' USING ERRCODE='40001';
                END IF;
            END IF;
        END IF;
        required_action := CASE NEW.action
            WHEN 'SAVE' THEN 'devops.release.edit'
            WHEN 'ACTIVATE' THEN 'devops.release.activate'
            WHEN 'DEACTIVATE' THEN 'devops.release.activate'
            WHEN 'REPIN' THEN 'devops.release.activate'
            WHEN 'START' THEN 'devops.release.start'
            WHEN 'APPROVE' THEN 'devops.release.review'
            WHEN 'REJECT' THEN 'devops.release.review'
            WHEN 'RELEASE' THEN 'devops.release.execute'
            WHEN 'CANCEL' THEN 'devops.release.cancel'
            WHEN 'RESET' THEN 'devops.release.reset' END;
        IF checked AND (NEW.release_action IS DISTINCT FROM required_action
            OR NULLIF(NEW.decision_ids[2],'') IS NULL OR NEW.decision_ids[1]=NEW.decision_ids[2]) THEN
            RAISE EXCEPTION 'invalid release authority' USING ERRCODE='42501';
        END IF;
    ELSE
        SELECT project_id INTO STRICT project FROM delivery.pipelines
            WHERE tenant_id=NEW.tenant_id AND id=NEW.pipeline_id;
        checked := NULLIF(NEW.release_decision_id,'') IS NOT NULL;
        IF checked AND NEW.release_decision_id=NEW.decision_id THEN
            RAISE EXCEPTION 'invalid rollback authority' USING ERRCODE='42501';
        END IF;
    END IF;
    IF checked IS DISTINCT FROM EXISTS (SELECT FROM delivery.release_permission_policies
        WHERE tenant_id=NEW.tenant_id AND project_id=project) THEN
        RAISE EXCEPTION 'project release authority changed' USING ERRCODE='40001';
    END IF;
    RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION delivery.check_release_authority() FROM PUBLIC;
CREATE OR REPLACE TRIGGER release_authority BEFORE INSERT ON delivery.release_flow_versions
    FOR EACH ROW EXECUTE FUNCTION delivery.check_release_authority();
CREATE OR REPLACE TRIGGER rollback_authority BEFORE INSERT ON delivery.rollback_requests
    FOR EACH ROW EXECUTE FUNCTION delivery.check_release_authority();

CREATE TABLE IF NOT EXISTS delivery.mainline_history (
    tenant_id text COLLATE "C" NOT NULL,
    pipeline_id text COLLATE "C" NOT NULL,
    revision_digest text COLLATE "C" NOT NULL,
    run_id text COLLATE "C" NOT NULL,
    version bigint NOT NULL CHECK(version > 0),
    phase text COLLATE "C" NOT NULL,
    document jsonb NOT NULL,
    receipt jsonb NOT NULL,
    decision_id text COLLATE "C" NOT NULL,
    request_id text COLLATE "C" NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY(tenant_id,pipeline_id,run_id,version),
    FOREIGN KEY(tenant_id,pipeline_id,revision_digest) REFERENCES delivery.mainline_enrollments(tenant_id,pipeline_id,revision_digest),
    FOREIGN KEY(tenant_id,run_id) REFERENCES delivery.pipeline_runs(tenant_id,id),
    CHECK ((document#>>'{candidate,runId}'=run_id AND document#>>'{candidate,revisionDigest}'=revision_digest AND
        (document->>'version')::bigint=version AND document->>'phase'=phase AND
        receipt#>>'{change,phase}'=phase AND receipt#>>'{change,runId}'=run_id AND
        (receipt#>>'{change,expectedVersion}')::bigint=version-1) IS TRUE)
);
-- A signed effect and its immutable inputs share a commit. A newer merge
-- must not hide an uncertain outcome for the previous run.
ALTER TABLE delivery.mainline_history ADD COLUMN IF NOT EXISTS hosting_evidence jsonb;
CREATE INDEX IF NOT EXISTS hosting_pending_lookup ON delivery.mainline_history
    (tenant_id,pipeline_id,revision_digest,run_id,version DESC)
    WHERE hosting_evidence IS NOT NULL AND phase IN ('DEPLOYING','ROLLING_BACK');
CREATE TABLE IF NOT EXISTS delivery.artifact_versions (
    tenant_id text COLLATE "C" NOT NULL,
    pipeline_id text COLLATE "C" NOT NULL,
    run_id text COLLATE "C" NOT NULL,
    version bigint NOT NULL,
    id text COLLATE "C" NOT NULL CHECK (id ~ '^artifact-[0-9a-f]{64}$'),
    document jsonb NOT NULL,
    confirmed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY(tenant_id,id),
    UNIQUE(tenant_id,pipeline_id,run_id),
    FOREIGN KEY(tenant_id,pipeline_id,run_id,version) REFERENCES delivery.mainline_history(tenant_id,pipeline_id,run_id,version),
    CHECK ((document->>'id'=id AND document#>>'{input,runId}'=run_id AND document->>'manifestDigest' ~ '^sha256:[0-9a-f]{64}$' AND
        document#>>'{input,destination,pipelineId}'=pipeline_id AND document#>>'{input,destination,scope,tenantId}'=tenant_id) IS TRUE)
);
CREATE INDEX IF NOT EXISTS artifact_versions_pipeline_recent_idx
    ON delivery.artifact_versions(tenant_id,pipeline_id,confirmed_at DESC,id);

-- Distribution is an append-only decision over one confirmed package.
-- It grants no write path to a deployment, a registry or a Git reference.
CREATE TABLE IF NOT EXISTS delivery.software_release_revisions (
    tenant_id text COLLATE "C" NOT NULL,
    project_id text COLLATE "C" NOT NULL,
    pipeline_id text COLLATE "C" NOT NULL,
    tag text COLLATE "C" NOT NULL CHECK (tag ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$'
        AND tag NOT LIKE '%..%' AND right(tag,1) <> '.'),
    version bigint NOT NULL CHECK (version BETWEEN 1 AND 9007199254740991),
    artifact_id text COLLATE "C" NOT NULL,
    actor_id text COLLATE "C" NOT NULL CHECK (actor_id <> ''),
    authority text NOT NULL CHECK (authority IN ('devops.distribution.edit','devops.distribution.publish')),
    author_decision text NOT NULL CHECK (author_decision <> ''),
    decision_ids text[] NOT NULL CHECK (cardinality(decision_ids)=5
        AND array_position(decision_ids,NULL) IS NULL AND array_position(decision_ids,'') IS NULL),
    request_id text NOT NULL CHECK (request_id <> ''),
    key_digest text COLLATE "C" NOT NULL CHECK (key_digest ~ '^sha256:[a-f0-9]{64}$'),
    request_digest text NOT NULL CHECK (request_digest ~ '^sha256:[a-f0-9]{64}$'),
    document jsonb NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    PRIMARY KEY (tenant_id,project_id,pipeline_id,tag,version),
    UNIQUE (tenant_id,project_id,pipeline_id,tag,actor_id,key_digest),
    FOREIGN KEY (tenant_id,pipeline_id,project_id) REFERENCES delivery.pipelines(tenant_id,id,project_id),
    FOREIGN KEY (tenant_id,artifact_id) REFERENCES delivery.artifact_versions(tenant_id,id),
    CHECK ((document#>>'{scope,tenantId}'=tenant_id AND document->>'projectId'=project_id
        AND document->>'pipelineId'=pipeline_id AND document->>'tag'=tag AND document->>'artifactId'=artifact_id
        AND (document->>'version')::bigint=version AND document->>'actor'=actor_id
        AND (document->>'updatedAt')::timestamptz=recorded_at
        AND length(document->>'title') BETWEEN 1 AND 120 AND length(document->>'notes') BETWEEN 1 AND 1500
        AND jsonb_typeof(document->'prerelease')='boolean'
        AND document->>'state'=CASE authority WHEN 'devops.distribution.edit' THEN 'DRAFT' ELSE 'PUBLISHED' END) IS TRUE)
);
CREATE INDEX IF NOT EXISTS software_release_creation
    ON delivery.software_release_revisions(tenant_id,project_id,pipeline_id,recorded_at DESC,tag DESC) WHERE version=1;
ALTER TABLE delivery.software_release_revisions ENABLE ROW LEVEL SECURITY;
ALTER TABLE delivery.software_release_revisions FORCE ROW LEVEL SECURITY;

CREATE OR REPLACE FUNCTION delivery.check_software_release_revision() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    prior delivery.software_release_revisions%ROWTYPE;
    mutable text[] := ARRAY['version','actor','state','updatedAt'];
BEGIN
    IF (SELECT count(DISTINCT id) FROM unnest(NEW.decision_ids) id) <> 5 THEN
        RAISE EXCEPTION 'independent distribution decisions required' USING ERRCODE='23514';
    END IF;
    SELECT * INTO prior FROM delivery.software_release_revisions
    WHERE tenant_id=NEW.tenant_id AND project_id=NEW.project_id AND pipeline_id=NEW.pipeline_id AND tag=NEW.tag
    ORDER BY version DESC LIMIT 1;
    IF NEW.version<>COALESCE(prior.version,0)+1 OR prior.document->>'state'='PUBLISHED' THEN
        RAISE EXCEPTION 'software release version changed' USING ERRCODE='40001';
    END IF;
    IF NEW.version=1 THEN
        IF NEW.authority<>'devops.distribution.edit' OR NEW.author_decision IS DISTINCT FROM NEW.decision_ids[1]
            OR NEW.document->>'author' IS DISTINCT FROM NEW.actor_id OR NOT EXISTS (
                SELECT FROM delivery.artifact_versions v
                JOIN delivery.mainline_history h USING (tenant_id,pipeline_id,run_id,version)
                WHERE v.tenant_id=NEW.tenant_id AND v.pipeline_id=NEW.pipeline_id AND v.id=NEW.artifact_id
                    AND h.phase='PUBLISHED' AND h.document->'artifact'=v.document
                    AND v.run_id=NEW.document->>'runId'
                    AND v.document#>>'{input,destination,projectId}'=NEW.project_id
                    AND v.document#>>'{input,destination,repository}'=NEW.document->>'repository'
                    AND v.document#>>'{input,mergeCommit}'=NEW.document->>'mergeCommit'
                    AND v.document#>>'{input,inputDigest}'=NEW.document->>'inputDigest'
                    AND v.document->>'manifestDigest'=NEW.document->>'manifestDigest'
                    AND NEW.document->>'inventoryStatus'=CASE WHEN jsonb_typeof(h.receipt#>'{change,inventory}')='object'
                        THEN 'VERIFIED' ELSE 'MISSING' END
            ) THEN
            RAISE EXCEPTION 'unconfirmed release artifact' USING ERRCODE='23514';
        END IF;
    ELSE
        IF NEW.authority='devops.distribution.edit' THEN
            mutable := mutable || ARRAY['title','notes','prerelease'];
        END IF;
        IF NEW.author_decision<>prior.author_decision OR NEW.recorded_at<prior.recorded_at
            OR (NEW.document-mutable) IS DISTINCT FROM (prior.document-mutable) THEN
            RAISE EXCEPTION 'immutable release evidence' USING ERRCODE='23514';
        END IF;
    END IF;
    RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION delivery.check_software_release_revision() FROM PUBLIC;
CREATE OR REPLACE TRIGGER software_release_revision BEFORE INSERT ON delivery.software_release_revisions
    FOR EACH ROW EXECUTE FUNCTION delivery.check_software_release_revision();

-- An observation is evidence about an existing publication, never a new
-- deployment phase. A second grant cannot relabel the original observation.
CREATE TABLE IF NOT EXISTS delivery.hosting_observations (
    tenant_id text COLLATE "C" NOT NULL,
    pipeline_id text COLLATE "C" NOT NULL,
    run_id text COLLATE "C" NOT NULL,
    version bigint NOT NULL,
    artifact_id text COLLATE "C" NOT NULL,
    binding_id text COLLATE "C" NOT NULL CHECK (binding_id ~ '^wrb-[a-f0-9]{64}$'),
    route_id text COLLATE "C" NOT NULL CHECK (route_id ~ '^route-[a-f0-9]{64}$'),
    assignment_version bigint NOT NULL CHECK (assignment_version>0),
    pool_generation bigint NOT NULL CHECK (pool_generation>0),
    route_generation bigint NOT NULL CHECK (route_generation>0),
    renewal_signature text NOT NULL CHECK (renewal_signature ~ '^[a-f0-9]{128}$'),
    dispatch_id text NOT NULL,
    commit_id text NOT NULL CHECK (commit_id<>dispatch_id),
    request jsonb NOT NULL,
    proof jsonb NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id,artifact_id,binding_id),
    FOREIGN KEY (tenant_id,artifact_id) REFERENCES delivery.artifact_versions(tenant_id,id),
    FOREIGN KEY (tenant_id,pipeline_id,run_id,version) REFERENCES delivery.mainline_history(tenant_id,pipeline_id,run_id,version),
    CHECK ((request->>'tenantId'=tenant_id AND request->>'bindingId' ~ '^wrb-[a-f0-9]{64}$'
        AND request->>'bindingId' <> binding_id AND request->>'correlationId' ~ '^slot-[a-f0-9]{64}$'
        AND proof->>'requestDigest' ~ '^sha256:[a-f0-9]{64}$'
        AND proof#>>'{observation,decisionId}' <> ''
        AND recorded_at < (request->>'until')::timestamptz AND recorded_at < (proof->>'expiresAt')::timestamptz) IS TRUE)
);
ALTER TABLE delivery.hosting_observations ENABLE ROW LEVEL SECURITY;
ALTER TABLE delivery.hosting_observations FORCE ROW LEVEL SECURITY;

ALTER TABLE delivery.mainline_enrollments ENABLE ROW LEVEL SECURITY;
ALTER TABLE delivery.mainline_enrollments FORCE ROW LEVEL SECURITY;
ALTER TABLE delivery.mainline_history ENABLE ROW LEVEL SECURITY;
ALTER TABLE delivery.mainline_history FORCE ROW LEVEL SECURITY;
ALTER TABLE delivery.artifact_versions ENABLE ROW LEVEL SECURITY;
ALTER TABLE delivery.artifact_versions FORCE ROW LEVEL SECURITY;

ALTER TABLE delivery.projects ENABLE ROW LEVEL SECURITY;
ALTER TABLE delivery.projects FORCE ROW LEVEL SECURITY;
ALTER TABLE delivery.source_connections ENABLE ROW LEVEL SECURITY;
ALTER TABLE delivery.source_connections FORCE ROW LEVEL SECURITY;
ALTER TABLE delivery.repository_bindings ENABLE ROW LEVEL SECURITY;
ALTER TABLE delivery.repository_bindings FORCE ROW LEVEL SECURITY;
ALTER TABLE delivery.repository_binding_revisions ENABLE ROW LEVEL SECURITY;
ALTER TABLE delivery.repository_binding_revisions FORCE ROW LEVEL SECURITY;
ALTER TABLE delivery.pipelines ENABLE ROW LEVEL SECURITY;
ALTER TABLE delivery.pipelines FORCE ROW LEVEL SECURITY;
ALTER TABLE delivery.pipeline_revisions ENABLE ROW LEVEL SECURITY;
ALTER TABLE delivery.pipeline_revisions FORCE ROW LEVEL SECURITY;
ALTER TABLE delivery.source_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE delivery.source_events FORCE ROW LEVEL SECURITY;
ALTER TABLE delivery.pipeline_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE delivery.pipeline_runs FORCE ROW LEVEL SECURITY;
ALTER TABLE delivery.pipeline_run_tasks ENABLE ROW LEVEL SECURITY;
ALTER TABLE delivery.pipeline_run_tasks FORCE ROW LEVEL SECURITY;
ALTER TABLE delivery.source_archives ENABLE ROW LEVEL SECURITY;
ALTER TABLE delivery.source_archives FORCE ROW LEVEL SECURITY;
ALTER TABLE delivery.build_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE delivery.build_receipts FORCE ROW LEVEL SECURITY;
ALTER TABLE delivery.check_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE delivery.check_receipts FORCE ROW LEVEL SECURITY;
-- Independent receipts. No producer, audit lease or log body depends
-- on this rebuildable projection.
CREATE TABLE IF NOT EXISTS delivery.check_history (
    tenant_id text COLLATE "C" NOT NULL,
    event_id text COLLATE "C" NOT NULL,
    run_id text COLLATE "C" NOT NULL,
    schema_version smallint NOT NULL DEFAULT 1,
    source_digest bytea NOT NULL,
    received_at timestamptz(6) NOT NULL,
    processed_at timestamptz(6) NOT NULL,
    task_windows jsonb NOT NULL,
    PRIMARY KEY (tenant_id, event_id),
    UNIQUE (tenant_id, run_id),
    CONSTRAINT check_history_values_valid CHECK (
        schema_version = 1 AND octet_length(source_digest) = 32
        AND jsonb_typeof(task_windows) = 'array'
        AND event_id ~ '^audit-[0-9a-f]{64}$'
        AND run_id ~ '^pipeline-run-[0-9a-f]{48}$'
    )
);
-- Stage observations may be committed long after the terminal check. Keep
-- independently rebuildable receipts, never copies of signatures or inventories.
CREATE TABLE IF NOT EXISTS delivery.stage_history (
    tenant_id text COLLATE "C" NOT NULL,
    pipeline_id text COLLATE "C" NOT NULL,
    run_id text COLLATE "C" NOT NULL,
    version bigint NOT NULL CHECK (version > 0),
    phase text COLLATE "C" NOT NULL,
    source_digest bytea NOT NULL CHECK (octet_length(source_digest)=32),
    received_at timestamptz(6) NOT NULL,
    processed_at timestamptz(6) NOT NULL,
    PRIMARY KEY (tenant_id,pipeline_id,run_id,version)
);
ALTER TABLE delivery.stage_history ENABLE ROW LEVEL SECURITY;
ALTER TABLE delivery.stage_history FORCE ROW LEVEL SECURITY;
CREATE INDEX IF NOT EXISTS mainline_history_arrival_idx
    ON delivery.mainline_history (recorded_at,tenant_id,pipeline_id,run_id,version);
CREATE INDEX IF NOT EXISTS terminal_check_events_idx
    ON delivery.audit_outbox (created_at, tenant_id, event_id)
    WHERE document->>'action' = 'devops.pipeline-run.completed';
ALTER TABLE delivery.check_history ENABLE ROW LEVEL SECURITY;
ALTER TABLE delivery.check_history FORCE ROW LEVEL SECURITY;
ALTER TABLE delivery.pipeline_run_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE delivery.pipeline_run_logs FORCE ROW LEVEL SECURITY;
ALTER TABLE delivery.mutations ENABLE ROW LEVEL SECURITY;
ALTER TABLE delivery.mutations FORCE ROW LEVEL SECURITY;
ALTER TABLE delivery.audit_operations ENABLE ROW LEVEL SECURITY;
ALTER TABLE delivery.audit_operations FORCE ROW LEVEL SECURITY;
ALTER TABLE delivery.audit_outbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE delivery.audit_outbox FORCE ROW LEVEL SECURITY;
ALTER TABLE delivery.source_observation_tasks ENABLE ROW LEVEL SECURITY;
ALTER TABLE delivery.source_observation_tasks FORCE ROW LEVEL SECURITY;
ALTER TABLE delivery.source_observer_heartbeat ENABLE ROW LEVEL SECURITY;
ALTER TABLE delivery.source_observer_heartbeat FORCE ROW LEVEL SECURITY;
ALTER TABLE delivery.source_fetcher_heartbeat ENABLE ROW LEVEL SECURITY;
ALTER TABLE delivery.source_fetcher_heartbeat FORCE ROW LEVEL SECURITY;
ALTER TABLE delivery.build_worker_heartbeat ENABLE ROW LEVEL SECURITY;
ALTER TABLE delivery.build_worker_heartbeat FORCE ROW LEVEL SECURITY;
ALTER TABLE delivery.check_reporter_heartbeat ENABLE ROW LEVEL SECURITY;
ALTER TABLE delivery.check_reporter_heartbeat FORCE ROW LEVEL SECURITY;

DO $matrix_delivery_policy$
DECLARE
    table_name text;
BEGIN
    FOREACH table_name IN ARRAY ARRAY[
        'projects', 'source_connections', 'repository_bindings',
        'repository_binding_revisions', 'pipelines', 'pipeline_revisions',
        'source_events', 'pipeline_runs', 'pipeline_run_tasks',
        'source_archives', 'build_receipts', 'check_receipts',
        'pipeline_run_logs', 'check_history', 'stage_history',
        'mutations', 'audit_operations',
        'repository_lookups', 'gitlab_grants', 'jira_grants', 'jira_grant_log',
        'audit_outbox', 'source_observation_tasks', 'mainline_events',
        'delivery_executors', 'executor_assignments',
        'executor_capacity', 'executor_registrations', 'executor_pools', 'rollback_requests', 'release_flow_versions', 'team_task_revisions', 'workflow_definitions', 'workflow_instances', 'workflow_node_events', 'development_tasks', 'development_plans', 'development_merges', 'development_tests', 'release_template_revisions', 'release_permission_policies', 'plan_policy_revisions', 'requirement_revisions', 'workflow_verifications', 'risk_follow_ups', 'risk_subscription_revisions', 'risk_read_receipts', 'release_duty_decisions', 'source_baselines', 'joint_checks', 'integration_decisions', 'software_release_revisions',
        'mainline_enrollments', 'mainline_history', 'artifact_versions', 'hosting_observations'
    ]
    LOOP
        IF NOT EXISTS (
            SELECT 1 FROM pg_catalog.pg_policies
             WHERE schemaname = 'delivery' AND tablename = table_name
               AND policyname = 'tenant_isolation'
        ) THEN
            EXECUTE format(
                'CREATE POLICY tenant_isolation ON delivery.%I '
                'USING (tenant_id = delivery.current_tenant_id()) '
                'WITH CHECK (tenant_id = delivery.current_tenant_id())',
                table_name
            );
        END IF;
    END LOOP;
END
$matrix_delivery_policy$;

DROP POLICY IF EXISTS owner_stage_history ON delivery.stage_history;
CREATE POLICY owner_stage_history ON delivery.stage_history
    TO matrix_devops_owner USING (true) WITH CHECK (true);
DO $matrix_audit_outbox_owner_policy$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_policies
         WHERE schemaname = 'delivery' AND tablename = 'check_history'
           AND policyname = 'owner_check_history'
    ) THEN
        CREATE POLICY owner_check_history ON delivery.check_history
            TO matrix_devops_owner USING (true) WITH CHECK (true);
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_policies
         WHERE schemaname = 'delivery' AND tablename = 'audit_outbox'
           AND policyname = 'owner_dispatch'
    ) THEN
        CREATE POLICY owner_dispatch ON delivery.audit_outbox
            TO matrix_devops_owner
            USING (true)
            WITH CHECK (true);
    END IF;
END
$matrix_audit_outbox_owner_policy$;

DO $matrix_run_worker_owner_policy$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_policies
         WHERE schemaname = 'delivery' AND tablename = 'pipeline_runs'
           AND policyname = 'owner_run_worker'
    ) THEN
        CREATE POLICY owner_run_worker ON delivery.pipeline_runs
            TO matrix_devops_owner
            USING (true)
            WITH CHECK (true);
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_policies
         WHERE schemaname = 'delivery' AND tablename = 'pipeline_run_tasks'
           AND policyname = 'owner_run_worker'
    ) THEN
        CREATE POLICY owner_run_worker ON delivery.pipeline_run_tasks
            TO matrix_devops_owner
            USING (true)
            WITH CHECK (true);
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_policies
         WHERE schemaname = 'delivery' AND tablename = 'audit_operations'
           AND policyname = 'owner_run_worker'
    ) THEN
        CREATE POLICY owner_run_worker ON delivery.audit_operations
            TO matrix_devops_owner
            USING (true)
            WITH CHECK (true);
    END IF;
END
$matrix_run_worker_owner_policy$;

DO $matrix_source_fetcher_owner_policy$
DECLARE
    table_name text;
BEGIN
    FOREACH table_name IN ARRAY ARRAY[
        'source_connections', 'repository_binding_revisions',
        'pipeline_revisions', 'source_events', 'pipeline_runs',
        'pipeline_run_tasks', 'source_archives', 'source_fetcher_heartbeat'
    ]
    LOOP
        IF NOT EXISTS (
            SELECT 1 FROM pg_catalog.pg_policies
             WHERE schemaname = 'delivery' AND tablename = table_name
               AND policyname = 'owner_source_fetcher'
        ) THEN
            EXECUTE format(
                'CREATE POLICY owner_source_fetcher ON delivery.%I '
                'TO matrix_devops_owner USING (true) WITH CHECK (true)',
                table_name
            );
        END IF;
    END LOOP;
END
$matrix_source_fetcher_owner_policy$;

-- The SECURITY DEFINER claim function selects a tenant only after it
-- finds eligible work. Only its non-login owner may inspect all pauses.
DROP POLICY IF EXISTS owner_executor_dispatch ON delivery.executor_pools;
CREATE POLICY owner_executor_dispatch ON delivery.executor_pools TO matrix_devops_owner USING (true) WITH CHECK (true);
DROP POLICY IF EXISTS owner_executor_dispatch ON delivery.executor_registrations;
CREATE POLICY owner_executor_dispatch ON delivery.executor_registrations FOR SELECT TO matrix_devops_owner USING (true);
DROP POLICY IF EXISTS owner_executor_dispatch ON delivery.mainline_history;
CREATE POLICY owner_executor_dispatch ON delivery.mainline_history FOR SELECT TO matrix_devops_owner USING (true);
DROP POLICY IF EXISTS owner_executor_dispatch ON delivery.executor_assignments;
CREATE POLICY owner_executor_dispatch ON delivery.executor_assignments
    FOR SELECT TO matrix_devops_owner USING (true);

DO $matrix_build_worker_owner_policy$
DECLARE
    table_name text;
BEGIN
    FOREACH table_name IN ARRAY ARRAY[
        'pipeline_revisions', 'pipeline_runs', 'pipeline_run_tasks',
        'source_archives', 'build_receipts', 'pipeline_run_logs',
        'build_worker_heartbeat',
        'audit_operations', 'audit_outbox', 'joint_checks'
    ]
    LOOP
        IF NOT EXISTS (
            SELECT 1 FROM pg_catalog.pg_policies
             WHERE schemaname = 'delivery' AND tablename = table_name
               AND policyname = 'owner_build_worker'
        ) THEN
            EXECUTE format(
                'CREATE POLICY owner_build_worker ON delivery.%I '
                'TO matrix_devops_owner USING (true) WITH CHECK (true)',
                table_name
            );
        END IF;
    END LOOP;
END
$matrix_build_worker_owner_policy$;

DO $matrix_check_reporter_owner_policy$
DECLARE
    table_name text;
BEGIN
    FOREACH table_name IN ARRAY ARRAY[
        'source_connections', 'repository_binding_revisions',
        'pipeline_revisions', 'pipeline_runs', 'pipeline_run_tasks',
        'build_receipts', 'check_receipts', 'workflow_verifications', 'check_reporter_heartbeat',
        'audit_operations', 'audit_outbox'
    ]
    LOOP
        IF NOT EXISTS (
            SELECT 1 FROM pg_catalog.pg_policies
             WHERE schemaname = 'delivery' AND tablename = table_name
               AND policyname = 'owner_check_reporter'
        ) THEN
            EXECUTE format(
                'CREATE POLICY owner_check_reporter ON delivery.%I '
                'TO matrix_devops_owner USING (true) WITH CHECK (true)',
                table_name
            );
        END IF;
    END LOOP;
END
$matrix_check_reporter_owner_policy$;

DO $matrix_source_observer_owner_policy$
DECLARE
    table_name text;
BEGIN
    FOREACH table_name IN ARRAY ARRAY[
        'source_connections', 'repository_bindings',
        'repository_lookups', 'gitlab_grants',
        'source_observation_tasks', 'source_observer_heartbeat',
        'audit_operations', 'audit_outbox'
    ]
    LOOP
        IF NOT EXISTS (
            SELECT 1 FROM pg_catalog.pg_policies
             WHERE schemaname = 'delivery' AND tablename = table_name
               AND policyname = 'owner_source_observer'
        ) THEN
            EXECUTE format(
                'CREATE POLICY owner_source_observer ON delivery.%I '
                'TO matrix_devops_owner USING (true) WITH CHECK (true)',
                table_name
            );
        END IF;
    END LOOP;
END
$matrix_source_observer_owner_policy$;

CREATE OR REPLACE FUNCTION delivery.commit_configuration_mutation(
    requested_kind text,
    expected_resource_version bigint,
    submitted_resource jsonb,
    submitted_secondary jsonb,
    submitted_mutation jsonb,
    submitted_result jsonb,
    submitted_audit_event jsonb
)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    effective_tenant_id text;
    effective_now timestamptz(6);
    expected_iam_action text;
    expected_iam_resource text;
    expected_audit_action text;
    expected_audit_target text;
    expected_result_kind text;
    result_field text;
    resource_kind text;
    resource_id text;
    audit_target_id text;
    current_document jsonb;
    affected integer;
BEGIN
    effective_tenant_id := delivery.current_tenant_id();
    effective_now := transaction_timestamp();
    IF effective_tenant_id IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = '42501',
            MESSAGE = 'valid transaction-local delivery tenant is required';
    END IF;

    expected_iam_action := CASE requested_kind
        WHEN 'CREATE_PROJECT' THEN 'devops.project.create'
        WHEN 'CREATE_SOURCE_CONNECTION' THEN 'devops.source-connection.create'
        WHEN 'UPDATE_SOURCE_CONNECTION' THEN 'devops.source-connection.update'
        WHEN 'RECHECK_SOURCE_CONNECTION' THEN 'devops.source-connection.recheck'
        WHEN 'CREATE_REPOSITORY_BINDING' THEN 'devops.repository-binding.create'
        WHEN 'UPDATE_REPOSITORY_BINDING' THEN 'devops.repository-binding.update'
        WHEN 'RECHECK_REPOSITORY_BINDING' THEN 'devops.repository-binding.recheck'
        WHEN 'CREATE_PIPELINE' THEN 'devops.pipeline.create'
        WHEN 'UPDATE_PIPELINE_DRAFT' THEN 'devops.pipeline.update'
        WHEN 'ACTIVATE_PIPELINE' THEN 'devops.pipeline.activate'
        ELSE NULL
    END;
    expected_iam_resource := CASE
        WHEN requested_kind = 'CREATE_PROJECT' THEN 'DEVOPS_PROJECT'
        WHEN requested_kind IN (
            'CREATE_SOURCE_CONNECTION', 'UPDATE_SOURCE_CONNECTION',
            'RECHECK_SOURCE_CONNECTION'
        )
            THEN 'SOURCE_CONNECTION'
        WHEN requested_kind IN (
            'CREATE_REPOSITORY_BINDING', 'UPDATE_REPOSITORY_BINDING',
            'RECHECK_REPOSITORY_BINDING'
        )
            THEN 'REPOSITORY_BINDING'
        ELSE 'PIPELINE'
    END;
    expected_audit_action := CASE requested_kind
        WHEN 'CREATE_PROJECT' THEN 'devops.project.created'
        WHEN 'CREATE_SOURCE_CONNECTION' THEN 'devops.source-connection.created'
        WHEN 'UPDATE_SOURCE_CONNECTION' THEN 'devops.source-connection.updated'
        WHEN 'RECHECK_SOURCE_CONNECTION' THEN 'devops.source-connection.recheck-scheduled'
        WHEN 'CREATE_REPOSITORY_BINDING' THEN 'devops.repository-binding.created'
        WHEN 'UPDATE_REPOSITORY_BINDING' THEN 'devops.repository-binding.updated'
        WHEN 'RECHECK_REPOSITORY_BINDING' THEN 'devops.repository-binding.recheck-scheduled'
        WHEN 'CREATE_PIPELINE' THEN 'devops.pipeline.created'
        WHEN 'UPDATE_PIPELINE_DRAFT' THEN 'devops.pipeline.draft-updated'
        WHEN 'ACTIVATE_PIPELINE' THEN 'devops.pipeline-revision.activated'
        ELSE NULL
    END;
    expected_audit_target := CASE
        WHEN requested_kind = 'CREATE_PROJECT' THEN 'DEVOPS_PROJECT'
        WHEN requested_kind IN (
            'CREATE_SOURCE_CONNECTION', 'UPDATE_SOURCE_CONNECTION',
            'RECHECK_SOURCE_CONNECTION'
        )
            THEN 'SOURCE_CONNECTION'
        WHEN requested_kind IN (
            'CREATE_REPOSITORY_BINDING', 'UPDATE_REPOSITORY_BINDING',
            'RECHECK_REPOSITORY_BINDING'
        )
            THEN 'REPOSITORY_BINDING'
        WHEN requested_kind = 'ACTIVATE_PIPELINE' THEN 'PIPELINE_REVISION'
        ELSE 'PIPELINE'
    END;
    expected_result_kind := CASE
        WHEN requested_kind = 'CREATE_PROJECT' THEN 'DevOpsProject'
        WHEN requested_kind IN (
            'CREATE_SOURCE_CONNECTION', 'UPDATE_SOURCE_CONNECTION',
            'RECHECK_SOURCE_CONNECTION'
        )
            THEN 'SourceConnection'
        WHEN requested_kind IN (
            'CREATE_REPOSITORY_BINDING', 'UPDATE_REPOSITORY_BINDING',
            'RECHECK_REPOSITORY_BINDING'
        )
            THEN 'RepositoryBinding'
        WHEN requested_kind = 'ACTIVATE_PIPELINE' THEN 'PipelineActivation'
        ELSE 'Pipeline'
    END;
    result_field := CASE expected_result_kind
        WHEN 'DevOpsProject' THEN 'project'
        WHEN 'SourceConnection' THEN 'sourceConnection'
        WHEN 'RepositoryBinding' THEN 'repositoryBinding'
        WHEN 'Pipeline' THEN 'pipeline'
        WHEN 'PipelineActivation' THEN 'pipelineActivation'
        ELSE NULL
    END;
    resource_kind := CASE
        WHEN requested_kind = 'CREATE_PROJECT' THEN 'DevOpsProject'
        WHEN requested_kind IN (
            'CREATE_SOURCE_CONNECTION', 'UPDATE_SOURCE_CONNECTION',
            'RECHECK_SOURCE_CONNECTION'
        )
            THEN 'SourceConnection'
        WHEN requested_kind IN (
            'CREATE_REPOSITORY_BINDING', 'UPDATE_REPOSITORY_BINDING',
            'RECHECK_REPOSITORY_BINDING'
        )
            THEN 'RepositoryBinding'
        ELSE 'Pipeline'
    END;
    IF expected_iam_action IS NULL OR expected_resource_version IS NULL
       OR expected_resource_version NOT BETWEEN 0 AND 9007199254740991 THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'delivery mutation kind or version is invalid';
    END IF;
    IF (requested_kind = 'ACTIVATE_PIPELINE' AND jsonb_typeof(submitted_secondary) IS DISTINCT FROM 'object')
       OR (requested_kind <> 'ACTIVATE_PIPELINE' AND submitted_secondary IS NOT NULL) THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'delivery secondary resource is invalid';
    END IF;
    IF jsonb_typeof(submitted_resource) IS DISTINCT FROM 'object'
       OR jsonb_typeof(submitted_mutation) IS DISTINCT FROM 'object'
       OR jsonb_typeof(submitted_result) IS DISTINCT FROM 'object'
       OR jsonb_typeof(submitted_audit_event) IS DISTINCT FROM 'object'
       OR jsonb_typeof(submitted_resource->'metadata') IS DISTINCT FROM 'object'
       OR jsonb_typeof(submitted_mutation->'requestedBy') IS DISTINCT FROM 'object'
       OR jsonb_typeof(submitted_mutation->'iamResource') IS DISTINCT FROM 'object'
       OR jsonb_typeof(submitted_mutation->'target') IS DISTINCT FROM 'object'
       OR jsonb_typeof(submitted_audit_event->'actor') IS DISTINCT FROM 'object'
       OR jsonb_typeof(submitted_audit_event->'target') IS DISTINCT FROM 'object' THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'delivery mutation documents must be objects';
    END IF;

    resource_id := submitted_resource#>>'{metadata,id}';
    audit_target_id := CASE WHEN requested_kind = 'ACTIVATE_PIPELINE'
        THEN submitted_secondary->>'id' ELSE resource_id END;
    IF NOT (submitted_resource ?& ARRAY['apiVersion', 'kind', 'metadata'])
       OR NOT ((submitted_resource->'metadata') ?& ARRAY[
            'id', 'name', 'scope', 'resourceVersion', 'createdAt', 'updatedAt'
       ])
       OR submitted_resource->>'apiVersion' IS DISTINCT FROM 'devops.matrix.xiak.com/v1'
       OR submitted_resource->>'kind' IS DISTINCT FROM resource_kind
       OR submitted_resource#>>'{metadata,scope,tenantId}' IS DISTINCT FROM effective_tenant_id
       OR COALESCE(resource_id, '') COLLATE "C" !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR (requested_kind NOT IN (
                'RECHECK_SOURCE_CONNECTION', 'RECHECK_REPOSITORY_BINDING'
           ) AND (submitted_resource#>>'{metadata,updatedAt}')::timestamptz IS DISTINCT FROM effective_now)
       OR (CASE WHEN requested_kind LIKE 'CREATE_%'
            THEN (expected_resource_version <> 0
                 OR submitted_resource#>>'{metadata,resourceVersion}' IS DISTINCT FROM '1'
                 OR (submitted_resource#>>'{metadata,createdAt}')::timestamptz IS DISTINCT FROM effective_now)
            WHEN requested_kind IN (
                'RECHECK_SOURCE_CONNECTION', 'RECHECK_REPOSITORY_BINDING'
            ) THEN (expected_resource_version < 1
                 OR (submitted_resource#>>'{metadata,resourceVersion}')::numeric
                    IS DISTINCT FROM expected_resource_version)
            ELSE (expected_resource_version < 1
                 OR (submitted_resource#>>'{metadata,resourceVersion}')::numeric
                    IS DISTINCT FROM expected_resource_version + 1)
          END) THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'delivery resource identity is invalid';
    END IF;

    IF NOT (submitted_mutation ?& ARRAY[
            'schemaVersion', 'id', 'tenantId', 'kind', 'commandTargetId',
            'requestedBy', 'iamDecisionId', 'iamAction', 'iamResource',
            'idempotencyFingerprint', 'requestDigest', 'resultKind', 'target',
            'requestId', 'correlationId', 'createdAt'
       ])
       OR (submitted_mutation - ARRAY[
            'schemaVersion', 'id', 'tenantId', 'kind', 'commandTargetId',
            'requestedBy', 'iamDecisionId', 'iamAction', 'iamResource',
            'idempotencyFingerprint', 'requestDigest', 'resultKind', 'target',
            'requestId', 'correlationId', 'traceparent', 'createdAt'
       ]) <> '{}'::jsonb
       OR ((submitted_mutation->'requestedBy') - ARRAY['kind', 'id']) <> '{}'::jsonb
       OR ((submitted_mutation->'iamResource') - ARRAY['kind', 'id']) <> '{}'::jsonb
       OR ((submitted_mutation->'target') - ARRAY['kind', 'id']) <> '{}'::jsonb
       OR submitted_mutation->>'schemaVersion' IS DISTINCT FROM 'v1'
       OR submitted_mutation->>'tenantId' IS DISTINCT FROM effective_tenant_id
       OR submitted_mutation->>'kind' IS DISTINCT FROM requested_kind
       OR submitted_mutation->>'commandTargetId' IS DISTINCT FROM resource_id
       OR submitted_mutation->>'iamAction' IS DISTINCT FROM expected_iam_action
       OR submitted_mutation#>>'{iamResource,kind}' IS DISTINCT FROM expected_iam_resource
       OR submitted_mutation#>>'{iamResource,id}' IS DISTINCT FROM resource_id
       OR submitted_mutation->>'resultKind' IS DISTINCT FROM expected_result_kind
       OR submitted_mutation#>>'{target,kind}' IS DISTINCT FROM expected_audit_target
       OR submitted_mutation#>>'{target,id}' IS DISTINCT FROM audit_target_id
       OR COALESCE(submitted_mutation->>'id', '') COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR COALESCE(submitted_mutation#>>'{requestedBy,id}', '') COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR submitted_mutation#>>'{requestedBy,kind}' NOT IN ('USER', 'SERVICE_ACCOUNT')
       OR COALESCE(submitted_mutation->>'iamDecisionId', '') COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR COALESCE(submitted_mutation->>'idempotencyFingerprint', '') COLLATE "C"
            !~ '^sha256:[0-9a-f]{64}$'
       OR COALESCE(submitted_mutation->>'requestDigest', '') COLLATE "C"
            !~ '^sha256:[0-9a-f]{64}$'
       OR COALESCE(submitted_mutation->>'requestId', '') COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR COALESCE(submitted_mutation->>'correlationId', '') COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR (submitted_mutation->>'createdAt')::timestamptz IS DISTINCT FROM effective_now THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'delivery mutation record is invalid';
    END IF;

    IF submitted_result->>'kind' IS DISTINCT FROM expected_result_kind
       OR (submitted_result - ARRAY['kind', result_field]) <> '{}'::jsonb
       OR (CASE WHEN requested_kind = 'ACTIVATE_PIPELINE'
            THEN (submitted_result->result_field->'pipeline' IS DISTINCT FROM submitted_resource
                 OR submitted_result->result_field->'revision' IS DISTINCT FROM submitted_secondary)
            ELSE submitted_result->result_field IS DISTINCT FROM submitted_resource
          END) THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'delivery mutation result is invalid';
    END IF;

    IF NOT (submitted_audit_event ?& ARRAY[
            'apiVersion', 'kind', 'eventId', 'tenantId', 'actor',
            'iamDecisionId', 'action', 'target', 'result', 'requestDigest',
            'requestId', 'correlationId', 'operationId', 'occurredAt'
       ])
       OR (submitted_audit_event - ARRAY[
            'apiVersion', 'kind', 'eventId', 'tenantId', 'actor',
            'iamDecisionId', 'action', 'target', 'result', 'requestDigest',
            'requestId', 'correlationId', 'operationId', 'traceparent', 'occurredAt'
       ]) <> '{}'::jsonb
       OR ((submitted_audit_event->'actor') - ARRAY['type', 'id']) <> '{}'::jsonb
       OR ((submitted_audit_event->'target') - ARRAY['kind', 'id']) <> '{}'::jsonb
       OR submitted_audit_event->>'apiVersion' IS DISTINCT FROM 'audit.matrix.xiak.com/v1'
       OR submitted_audit_event->>'kind' IS DISTINCT FROM 'AuditEvent'
       OR submitted_audit_event->>'tenantId' IS DISTINCT FROM effective_tenant_id
       OR submitted_audit_event#>>'{actor,type}' IS DISTINCT FROM submitted_mutation#>>'{requestedBy,kind}'
       OR submitted_audit_event#>>'{actor,id}' IS DISTINCT FROM submitted_mutation#>>'{requestedBy,id}'
       OR submitted_audit_event->>'iamDecisionId' IS DISTINCT FROM submitted_mutation->>'iamDecisionId'
       OR submitted_audit_event->>'action' IS DISTINCT FROM expected_audit_action
       OR submitted_audit_event->'target' IS DISTINCT FROM submitted_mutation->'target'
       OR submitted_audit_event->>'result' IS DISTINCT FROM 'SUCCEEDED'
       OR submitted_audit_event->>'requestDigest' IS DISTINCT FROM submitted_mutation->>'requestDigest'
       OR submitted_audit_event->>'requestId' IS DISTINCT FROM submitted_mutation->>'requestId'
       OR submitted_audit_event->>'correlationId' IS DISTINCT FROM submitted_mutation->>'correlationId'
       OR submitted_audit_event->>'operationId' IS DISTINCT FROM submitted_mutation->>'id'
       OR COALESCE(submitted_audit_event->>'traceparent', '')
            IS DISTINCT FROM COALESCE(submitted_mutation->>'traceparent', '')
       OR (submitted_audit_event->>'occurredAt')::timestamptz IS DISTINCT FROM effective_now
       OR COALESCE(submitted_audit_event->>'eventId', '') COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$' THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'delivery Audit event is invalid';
    END IF;

    CASE requested_kind
    WHEN 'CREATE_PROJECT' THEN
        INSERT INTO delivery.projects (tenant_id, id, resource_version, document)
        VALUES (effective_tenant_id, resource_id, 1, submitted_resource);
    WHEN 'CREATE_SOURCE_CONNECTION' THEN
        INSERT INTO delivery.source_connections (
            tenant_id, id, adapter_id, resource_version, document
        ) VALUES (
            effective_tenant_id, resource_id,
            submitted_resource#>>'{spec,adapterId}', 1, submitted_resource
        );
    WHEN 'UPDATE_SOURCE_CONNECTION' THEN
        SELECT document INTO current_document
          FROM delivery.source_connections
         WHERE tenant_id = effective_tenant_id AND id = resource_id
         FOR UPDATE;
        IF current_document IS NULL
           OR (current_document#>>'{metadata,resourceVersion}')::numeric <> expected_resource_version THEN
            RAISE EXCEPTION USING ERRCODE = 'MX409', MESSAGE = 'SourceConnection version conflict';
        END IF;
        IF current_document#>>'{spec,adapterId}' IS DISTINCT FROM submitted_resource#>>'{spec,adapterId}'
           OR current_document#>>'{spec,endpointOrigin}'
                IS DISTINCT FROM submitted_resource#>>'{spec,endpointOrigin}'
           OR current_document#>>'{metadata,name}' IS DISTINCT FROM submitted_resource#>>'{metadata,name}'
           OR current_document#>>'{metadata,createdAt}' IS DISTINCT FROM submitted_resource#>>'{metadata,createdAt}' THEN
            RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'SourceConnection immutable identity changed';
        END IF;
        UPDATE delivery.source_connections
           SET resource_version = expected_resource_version + 1,
               document = submitted_resource
         WHERE tenant_id = effective_tenant_id AND id = resource_id
           AND resource_version = expected_resource_version;
    WHEN 'RECHECK_SOURCE_CONNECTION' THEN
        SELECT document INTO current_document
          FROM delivery.source_connections
         WHERE tenant_id = effective_tenant_id AND id = resource_id
         FOR UPDATE;
        IF current_document IS NULL
           OR (current_document#>>'{metadata,resourceVersion}')::numeric <> expected_resource_version THEN
            RAISE EXCEPTION USING ERRCODE = 'MX409', MESSAGE = 'SourceConnection version conflict';
        END IF;
        IF current_document IS DISTINCT FROM submitted_resource THEN
            RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'SourceConnection recheck changed resource state';
        END IF;
    WHEN 'CREATE_REPOSITORY_BINDING' THEN
        INSERT INTO delivery.repository_bindings (
            tenant_id, id, project_id, source_connection_id, external_repository_id,
            content_digest, resource_version, document
        ) VALUES (
            effective_tenant_id, resource_id, submitted_resource->>'projectId',
            submitted_resource#>>'{spec,sourceConnectionId}',
            submitted_resource#>>'{spec,externalRepositoryId}',
            submitted_resource->>'contentDigest', 1, submitted_resource
        );
        INSERT INTO delivery.repository_binding_revisions (
            tenant_id, binding_id, project_id, source_connection_id,
            external_repository_id,
            content_digest, resource_version, created_at, document
        ) VALUES (
            effective_tenant_id, resource_id, submitted_resource->>'projectId',
            submitted_resource#>>'{spec,sourceConnectionId}',
            submitted_resource#>>'{spec,externalRepositoryId}',
            submitted_resource->>'contentDigest', 1, effective_now, submitted_resource
        );
    WHEN 'UPDATE_REPOSITORY_BINDING' THEN
        SELECT document INTO current_document
          FROM delivery.repository_bindings
         WHERE tenant_id = effective_tenant_id AND id = resource_id
         FOR UPDATE;
        IF current_document IS NULL
           OR (current_document#>>'{metadata,resourceVersion}')::numeric <> expected_resource_version THEN
            RAISE EXCEPTION USING ERRCODE = 'MX409', MESSAGE = 'RepositoryBinding version conflict';
        END IF;
        IF current_document->>'projectId' IS DISTINCT FROM submitted_resource->>'projectId'
           OR current_document#>>'{spec,sourceConnectionId}' IS DISTINCT FROM submitted_resource#>>'{spec,sourceConnectionId}'
           OR current_document#>>'{spec,externalRepositoryId}' IS DISTINCT FROM submitted_resource#>>'{spec,externalRepositoryId}'
           OR current_document#>>'{metadata,name}' IS DISTINCT FROM submitted_resource#>>'{metadata,name}'
           OR current_document#>>'{metadata,createdAt}' IS DISTINCT FROM submitted_resource#>>'{metadata,createdAt}' THEN
            RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'RepositoryBinding immutable identity changed';
        END IF;
        UPDATE delivery.repository_bindings
           SET content_digest = submitted_resource->>'contentDigest',
               resource_version = expected_resource_version + 1,
               document = submitted_resource
         WHERE tenant_id = effective_tenant_id AND id = resource_id
           AND resource_version = expected_resource_version;
        INSERT INTO delivery.repository_binding_revisions (
            tenant_id, binding_id, project_id, source_connection_id,
            external_repository_id,
            content_digest, resource_version, created_at, document
        ) VALUES (
            effective_tenant_id, resource_id, submitted_resource->>'projectId',
            submitted_resource#>>'{spec,sourceConnectionId}',
            submitted_resource#>>'{spec,externalRepositoryId}',
            submitted_resource->>'contentDigest', expected_resource_version + 1,
            effective_now, submitted_resource
        );
    WHEN 'RECHECK_REPOSITORY_BINDING' THEN
        SELECT document INTO current_document
          FROM delivery.repository_bindings
         WHERE tenant_id = effective_tenant_id AND id = resource_id
         FOR UPDATE;
        IF current_document IS NULL
           OR (current_document#>>'{metadata,resourceVersion}')::numeric <> expected_resource_version THEN
            RAISE EXCEPTION USING ERRCODE = 'MX409', MESSAGE = 'RepositoryBinding version conflict';
        END IF;
        IF current_document IS DISTINCT FROM submitted_resource THEN
            RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'RepositoryBinding recheck changed resource state';
        END IF;
    WHEN 'CREATE_PIPELINE' THEN
        INSERT INTO delivery.pipelines (
            tenant_id, id, project_id, repository_binding_id, draft_digest,
            active_revision_id, active_revision, active_revision_digest,
            resource_version, document
        ) VALUES (
            effective_tenant_id, resource_id, submitted_resource->>'projectId',
            submitted_resource#>>'{draft,spec,repositoryBindingId}',
            submitted_resource#>>'{draft,contentDigest}', NULL, NULL, NULL, 1,
            submitted_resource
        );
    WHEN 'UPDATE_PIPELINE_DRAFT' THEN
        SELECT document INTO current_document
          FROM delivery.pipelines
         WHERE tenant_id = effective_tenant_id AND id = resource_id
         FOR UPDATE;
        IF current_document IS NULL
           OR (current_document#>>'{metadata,resourceVersion}')::numeric <> expected_resource_version THEN
            RAISE EXCEPTION USING ERRCODE = 'MX409', MESSAGE = 'Pipeline version conflict';
        END IF;
        IF current_document->>'projectId' IS DISTINCT FROM submitted_resource->>'projectId'
           OR current_document#>>'{metadata,name}' IS DISTINCT FROM submitted_resource#>>'{metadata,name}'
           OR current_document#>>'{metadata,createdAt}' IS DISTINCT FROM submitted_resource#>>'{metadata,createdAt}'
           OR current_document->'activeRevision' IS DISTINCT FROM submitted_resource->'activeRevision' THEN
            RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'Pipeline immutable identity changed';
        END IF;
        UPDATE delivery.pipelines
           SET repository_binding_id = submitted_resource#>>'{draft,spec,repositoryBindingId}',
               draft_digest = submitted_resource#>>'{draft,contentDigest}',
               resource_version = expected_resource_version + 1,
               document = submitted_resource
         WHERE tenant_id = effective_tenant_id AND id = resource_id
           AND resource_version = expected_resource_version;
    WHEN 'ACTIVATE_PIPELINE' THEN
        IF jsonb_typeof(submitted_secondary) IS DISTINCT FROM 'object'
           OR submitted_secondary->>'apiVersion' IS DISTINCT FROM 'devops.matrix.xiak.com/v1'
           OR submitted_secondary->>'kind' IS DISTINCT FROM 'PipelineRevision'
           OR submitted_secondary#>>'{scope,tenantId}' IS DISTINCT FROM effective_tenant_id
           OR submitted_secondary->>'pipelineId' IS DISTINCT FROM resource_id
           OR submitted_secondary->>'projectId' IS DISTINCT FROM submitted_resource->>'projectId'
           OR submitted_secondary#>>'{spec,repositoryBindingId}'
                IS DISTINCT FROM submitted_resource#>>'{draft,spec,repositoryBindingId}'
           OR submitted_secondary->'activatedBy' IS DISTINCT FROM submitted_mutation->'requestedBy'
           OR (submitted_secondary->>'activatedAt')::timestamptz IS DISTINCT FROM effective_now THEN
            RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'PipelineRevision identity is invalid';
        END IF;
        SELECT document INTO current_document
          FROM delivery.pipelines
         WHERE tenant_id = effective_tenant_id AND id = resource_id
         FOR UPDATE;
        IF current_document IS NULL
           OR (current_document#>>'{metadata,resourceVersion}')::numeric <> expected_resource_version THEN
            RAISE EXCEPTION USING ERRCODE = 'MX409', MESSAGE = 'Pipeline version conflict';
        END IF;
        IF current_document->>'projectId' IS DISTINCT FROM submitted_resource->>'projectId'
           OR current_document#>>'{metadata,name}' IS DISTINCT FROM submitted_resource#>>'{metadata,name}'
           OR current_document#>>'{metadata,createdAt}' IS DISTINCT FROM submitted_resource#>>'{metadata,createdAt}'
           OR current_document->'draft' IS DISTINCT FROM submitted_resource->'draft' THEN
            RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'Pipeline activation changed its draft identity';
        END IF;
        INSERT INTO delivery.pipeline_revisions (
            tenant_id, id, pipeline_id, project_id, repository_binding_id,
            repository_binding_digest, revision, content_digest, activated_at, document
        ) VALUES (
            effective_tenant_id, submitted_secondary->>'id', resource_id,
            submitted_secondary->>'projectId',
            submitted_secondary#>>'{spec,repositoryBindingId}',
            submitted_secondary#>>'{spec,repositoryBindingDigest}',
            (submitted_secondary->>'revision')::bigint,
            submitted_secondary->>'contentDigest', effective_now, submitted_secondary
        );
        UPDATE delivery.pipelines
           SET active_revision_id = submitted_secondary->>'id',
               active_revision = (submitted_secondary->>'revision')::bigint,
               active_revision_digest = submitted_secondary->>'contentDigest',
               resource_version = expected_resource_version + 1,
               document = submitted_resource
         WHERE tenant_id = effective_tenant_id AND id = resource_id
           AND resource_version = expected_resource_version;
    ELSE
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'unsupported delivery mutation';
    END CASE;

    IF requested_kind IN (
        'RECHECK_SOURCE_CONNECTION', 'RECHECK_REPOSITORY_BINDING'
    ) THEN
        affected := 1;
    ELSE
        GET DIAGNOSTICS affected = ROW_COUNT;
    END IF;
    IF affected <> 1 THEN
        RAISE EXCEPTION USING ERRCODE = 'MX409', MESSAGE = 'delivery resource version conflict';
    END IF;

    IF requested_kind IN (
        'CREATE_SOURCE_CONNECTION', 'UPDATE_SOURCE_CONNECTION',
        'CREATE_REPOSITORY_BINDING', 'UPDATE_REPOSITORY_BINDING'
    ) THEN
        INSERT INTO delivery.source_observation_tasks (
            tenant_id, resource_kind, resource_id, resource_version,
            available_at, fencing_token, created_at, updated_at
        ) VALUES (
            effective_tenant_id,
            CASE
                WHEN requested_kind IN (
                    'CREATE_SOURCE_CONNECTION', 'UPDATE_SOURCE_CONNECTION'
                ) THEN 'SOURCE_CONNECTION'
                ELSE 'REPOSITORY_BINDING'
            END,
            resource_id,
            (submitted_resource#>>'{metadata,resourceVersion}')::bigint,
            effective_now, 0, effective_now, effective_now
        )
        ON CONFLICT ON CONSTRAINT source_observation_tasks_pkey DO UPDATE
           SET resource_version = excluded.resource_version,
               available_at = excluded.available_at,
               lease_owner = NULL,
               lease_expires_at = NULL,
               updated_at = greatest(
                   excluded.updated_at,
                   source_observation_tasks.last_claimed_at
               );
    END IF;

    IF requested_kind IN (
        'RECHECK_SOURCE_CONNECTION', 'RECHECK_REPOSITORY_BINDING'
    ) THEN
        INSERT INTO delivery.source_observation_tasks (
            tenant_id, resource_kind, resource_id, resource_version,
            available_at, fencing_token, created_at, updated_at
        ) VALUES (
            effective_tenant_id,
            CASE requested_kind
                WHEN 'RECHECK_SOURCE_CONNECTION' THEN 'SOURCE_CONNECTION'
                ELSE 'REPOSITORY_BINDING'
            END,
            resource_id, expected_resource_version, effective_now, 0,
            effective_now, effective_now
        )
        ON CONFLICT ON CONSTRAINT source_observation_tasks_pkey DO UPDATE
           SET resource_version = excluded.resource_version,
               available_at = least(
                   source_observation_tasks.available_at,
                   excluded.available_at
               ),
               updated_at = greatest(
                   excluded.updated_at,
                   source_observation_tasks.last_claimed_at
               );
    END IF;

    IF requested_kind = 'UPDATE_SOURCE_CONNECTION' THEN
        INSERT INTO delivery.source_observation_tasks (
            tenant_id, resource_kind, resource_id, resource_version,
            available_at, fencing_token, created_at, updated_at
        )
        SELECT binding.tenant_id, 'REPOSITORY_BINDING', binding.id,
               binding.resource_version, effective_now, 0,
               effective_now, effective_now
          FROM delivery.repository_bindings AS binding
         WHERE binding.tenant_id = effective_tenant_id
           AND binding.source_connection_id = resource_id
        ON CONFLICT ON CONSTRAINT source_observation_tasks_pkey DO UPDATE
           SET resource_version = excluded.resource_version,
               available_at = excluded.available_at,
               lease_owner = NULL,
               lease_expires_at = NULL,
               updated_at = greatest(
                   excluded.updated_at,
                   source_observation_tasks.last_claimed_at
               );
    END IF;

    INSERT INTO delivery.audit_operations (
        tenant_id, id, operation_kind, target_kind, target_id, created_at
    ) VALUES (
        effective_tenant_id, submitted_mutation->>'id',
        CASE WHEN requested_kind IN (
            'RECHECK_SOURCE_CONNECTION', 'RECHECK_REPOSITORY_BINDING'
        ) THEN 'SOURCE_RECHECK_SCHEDULED' ELSE 'CONFIGURATION_MUTATION' END,
        expected_audit_target, audit_target_id,
        effective_now
    );

    INSERT INTO delivery.mutations (
        tenant_id, id, mutation_kind, command_target_id, target_kind, target_id,
        idempotency_fingerprint, request_digest, result_kind, created_at,
        document, result_document
    ) VALUES (
        effective_tenant_id, submitted_mutation->>'id', requested_kind, resource_id,
        expected_audit_target, audit_target_id,
        submitted_mutation->>'idempotencyFingerprint', submitted_mutation->>'requestDigest',
        expected_result_kind, effective_now, submitted_mutation, submitted_result
    );

    INSERT INTO delivery.audit_outbox (
        tenant_id, event_id, operation_id, status, available_at, attempts,
        fencing_token, created_at, updated_at, document
    ) VALUES (
        effective_tenant_id, submitted_audit_event->>'eventId',
        submitted_mutation->>'id', 'PENDING', effective_now, 0, 0,
        effective_now, effective_now, submitted_audit_event
    );
END
$function$;

CREATE OR REPLACE FUNCTION delivery.lock_pipeline_run_for_cancellation(
    requested_run_id text
)
RETURNS TABLE (run_document jsonb, effect_may_exist boolean)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    effective_tenant_id text;
    locked_document jsonb;
    pending_command_id text;
BEGIN
    effective_tenant_id := delivery.current_tenant_id();
    IF effective_tenant_id IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = '42501',
            MESSAGE = 'valid transaction-local delivery tenant is required';
    END IF;
    IF requested_run_id IS NULL
       OR requested_run_id COLLATE "C" !~ '^pipeline-run-[0-9a-f]{48}$' THEN
        RAISE EXCEPTION USING ERRCODE = '22023',
            MESSAGE = 'PipelineRun cancellation identity is invalid';
    END IF;

    SELECT run.document
      INTO locked_document
      FROM delivery.pipeline_runs AS run
     WHERE run.tenant_id = effective_tenant_id
       AND run.id = requested_run_id
     FOR UPDATE;
    IF NOT FOUND THEN
        RETURN;
    END IF;

    SELECT task.command_id
      INTO pending_command_id
      FROM delivery.pipeline_run_tasks AS task
     WHERE task.tenant_id = effective_tenant_id
       AND task.run_id = requested_run_id
       AND task.status = 'INTENT'
     LIMIT 1
     FOR UPDATE;

    run_document := locked_document;
    effect_may_exist := pending_command_id IS NOT NULL;
    RETURN NEXT;
END
$function$;

REVOKE ALL ON FUNCTION delivery.lock_pipeline_run_for_cancellation(text)
    FROM PUBLIC, matrix_devops_worker;
GRANT EXECUTE ON FUNCTION delivery.lock_pipeline_run_for_cancellation(text)
    TO matrix_devops_api;

CREATE OR REPLACE FUNCTION delivery.commit_pipeline_run_cancellation(
    expected_resource_version bigint,
    submitted_run_document jsonb,
    submitted_operation jsonb,
    submitted_cancellation_event jsonb,
    submitted_terminal_event jsonb
)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    effective_tenant_id text;
    effective_now timestamptz(6);
    requested_run_id text;
    current_state text;
    current_stage text;
    current_reason text;
    current_resource_version bigint;
    current_cancellation_requested_at timestamptz(6);
    current_completed_at timestamptz(6);
    current_updated_at timestamptz(6);
    current_run_document jsonb;
    current_command_id text;
    effect_may_exist boolean;
    terminal boolean;
    operation_id text;
    expected_cancellation_event_id text;
    terminal_operation_id text;
    expected_terminal_event_id text;
    affected_rows bigint;
BEGIN
    effective_tenant_id := delivery.current_tenant_id();
    effective_now := transaction_timestamp();
    IF effective_tenant_id IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = '42501',
            MESSAGE = 'valid transaction-local delivery tenant is required';
    END IF;
    IF expected_resource_version IS NULL
       OR expected_resource_version NOT BETWEEN 1 AND 9007199254740991
       OR jsonb_typeof(submitted_run_document) IS DISTINCT FROM 'object'
       OR jsonb_typeof(submitted_operation) IS DISTINCT FROM 'object'
       OR jsonb_typeof(submitted_cancellation_event) IS DISTINCT FROM 'object'
       OR (submitted_terminal_event IS NOT NULL
           AND jsonb_typeof(submitted_terminal_event) IS DISTINCT FROM 'object') THEN
        RAISE EXCEPTION USING ERRCODE = '22023',
            MESSAGE = 'PipelineRun cancellation documents are invalid';
    END IF;

    requested_run_id := submitted_operation->>'runId';
    IF COALESCE(requested_run_id, '') COLLATE "C"
            !~ '^pipeline-run-[0-9a-f]{48}$' THEN
        RAISE EXCEPTION USING ERRCODE = '22023',
            MESSAGE = 'PipelineRun cancellation target is invalid';
    END IF;

    SELECT run.state,
           run.stage,
           run.reason,
           run.resource_version,
           run.cancellation_requested_at,
           run.completed_at,
           run.updated_at,
           run.document
      INTO current_state,
           current_stage,
           current_reason,
           current_resource_version,
           current_cancellation_requested_at,
           current_completed_at,
           current_updated_at,
           current_run_document
      FROM delivery.pipeline_runs AS run
     WHERE run.tenant_id = effective_tenant_id
       AND run.id = requested_run_id
     FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = 'MX404',
            MESSAGE = 'PipelineRun does not exist';
    END IF;
    IF current_resource_version <> expected_resource_version THEN
        RAISE EXCEPTION USING ERRCODE = 'MX409',
            MESSAGE = 'PipelineRun version conflict';
    END IF;
    IF current_state IN ('SUCCEEDED', 'FAILED', 'CANCELLED', 'MANUAL_INTERVENTION')
       OR current_completed_at IS NOT NULL THEN
        RAISE EXCEPTION USING ERRCODE = 'MX410',
            MESSAGE = 'terminal PipelineRun cannot be cancelled';
    END IF;
    IF current_cancellation_requested_at IS NOT NULL THEN
        RAISE EXCEPTION USING ERRCODE = 'MX411',
            MESSAGE = 'PipelineRun cancellation is already requested';
    END IF;
    IF current_resource_version >= 9007199254740991 THEN
        RAISE EXCEPTION USING ERRCODE = 'MX409',
            MESSAGE = 'PipelineRun resource version is exhausted';
    END IF;
    IF effective_now <= current_updated_at THEN
        RAISE EXCEPTION USING ERRCODE = '40001',
            MESSAGE = 'PipelineRun cancellation observation time did not advance';
    END IF;

    SELECT task.command_id
      INTO current_command_id
      FROM delivery.pipeline_run_tasks AS task
     WHERE task.tenant_id = effective_tenant_id
       AND task.run_id = requested_run_id
       AND task.status = 'INTENT'
     LIMIT 1
     FOR UPDATE;
    effect_may_exist := current_command_id IS NOT NULL;
    IF current_state = 'QUEUED' AND effect_may_exist THEN
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE = 'queued PipelineRun cannot have an external effect';
    END IF;
    IF current_state = 'RECONCILING' AND NOT effect_may_exist THEN
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE = 'reconciling PipelineRun lost its uncertain intent';
    END IF;
    terminal := NOT effect_may_exist;

    IF jsonb_typeof(submitted_run_document->'status') IS DISTINCT FROM 'object'
       OR NOT ((submitted_run_document->'status') ?& ARRAY[
            'state', 'stage', 'resourceVersion', 'observedAt',
            'cancellationRequestedAt'
       ])
       OR ((submitted_run_document->'status') - ARRAY[
            'state', 'stage', 'reason', 'resourceVersion', 'observedAt',
            'cancellationRequestedAt', 'completedAt'
       ]) <> '{}'::jsonb
       OR (submitted_run_document - ARRAY['status', 'updatedAt']) IS DISTINCT FROM
            (current_run_document - ARRAY['status', 'updatedAt'])
       OR submitted_run_document#>>'{status,state}' IS DISTINCT FROM
            (CASE WHEN terminal THEN 'CANCELLED' ELSE current_state END)
       OR submitted_run_document#>>'{status,stage}' IS DISTINCT FROM current_stage
       OR submitted_run_document#>>'{status,reason}' IS DISTINCT FROM
            (CASE WHEN terminal THEN 'CANCELLED' ELSE current_reason END)
       OR submitted_run_document#>>'{status,resourceVersion}' IS DISTINCT FROM
            (current_resource_version + 1)::text
       OR COALESCE(submitted_run_document#>>'{status,observedAt}', '') COLLATE "C"
            !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]{1,6})?Z$'
       OR NOT pg_input_is_valid(
            COALESCE(submitted_run_document#>>'{status,observedAt}', ''),
            'timestamptz'
       )
       OR (submitted_run_document#>>'{status,observedAt}')::timestamptz
            IS DISTINCT FROM effective_now
       OR COALESCE(
            submitted_run_document#>>'{status,cancellationRequestedAt}', ''
          ) COLLATE "C"
            !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]{1,6})?Z$'
       OR NOT pg_input_is_valid(
            COALESCE(
                submitted_run_document#>>'{status,cancellationRequestedAt}', ''
            ),
            'timestamptz'
       )
       OR (submitted_run_document#>>'{status,cancellationRequestedAt}')::timestamptz
            IS DISTINCT FROM effective_now
       OR COALESCE(submitted_run_document->>'updatedAt', '') COLLATE "C"
            !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]{1,6})?Z$'
       OR NOT pg_input_is_valid(
            COALESCE(submitted_run_document->>'updatedAt', ''), 'timestamptz'
       )
       OR (submitted_run_document->>'updatedAt')::timestamptz
            IS DISTINCT FROM effective_now
       OR (terminal AND (
            NOT (submitted_run_document->'status' ? 'completedAt')
            OR COALESCE(
                submitted_run_document#>>'{status,completedAt}', ''
            ) COLLATE "C"
                !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]{1,6})?Z$'
            OR NOT pg_input_is_valid(
                COALESCE(submitted_run_document#>>'{status,completedAt}', ''),
                'timestamptz'
            )
            OR (submitted_run_document#>>'{status,completedAt}')::timestamptz
                IS DISTINCT FROM effective_now
       ))
       OR (NOT terminal AND submitted_run_document->'status' ? 'completedAt') THEN
        RAISE EXCEPTION USING ERRCODE = '22023',
            MESSAGE = 'submitted PipelineRun cancellation differs from database state';
    END IF;

    operation_id := submitted_operation->>'id';
    IF jsonb_typeof(submitted_operation->'requestedBy') IS DISTINCT FROM 'object'
       OR jsonb_typeof(submitted_operation->'iamResource') IS DISTINCT FROM 'object'
       OR jsonb_typeof(submitted_operation->'target') IS DISTINCT FROM 'object'
       OR NOT (submitted_operation ?& ARRAY[
            'schemaVersion', 'id', 'tenantId', 'kind', 'commandTargetId',
            'runId', 'requestedBy', 'iamDecisionId', 'iamAction', 'iamResource',
            'expectedResourceVersion', 'idempotencyFingerprint', 'requestDigest',
            'resultKind', 'target', 'requestId', 'correlationId', 'createdAt'
       ])
       OR (submitted_operation - ARRAY[
            'schemaVersion', 'id', 'tenantId', 'kind', 'commandTargetId',
            'runId', 'requestedBy', 'iamDecisionId', 'iamAction', 'iamResource',
            'expectedResourceVersion', 'idempotencyFingerprint', 'requestDigest',
            'resultKind', 'target', 'requestId', 'correlationId', 'traceparent',
            'createdAt'
       ]) <> '{}'::jsonb
       OR ((submitted_operation->'requestedBy') - ARRAY['kind', 'id']) <> '{}'::jsonb
       OR ((submitted_operation->'iamResource') - ARRAY['kind', 'id']) <> '{}'::jsonb
       OR ((submitted_operation->'target') - ARRAY['kind', 'id']) <> '{}'::jsonb
       OR submitted_operation->>'schemaVersion' IS DISTINCT FROM 'v1'
       OR submitted_operation->>'tenantId' IS DISTINCT FROM effective_tenant_id
       OR submitted_operation->>'kind' IS DISTINCT FROM 'CANCEL_PIPELINE_RUN'
       OR submitted_operation->>'commandTargetId' IS DISTINCT FROM requested_run_id
       OR submitted_operation->>'iamAction' IS DISTINCT FROM 'devops.run.cancel'
       OR submitted_operation#>>'{iamResource,kind}' IS DISTINCT FROM 'PIPELINE_RUN'
       OR submitted_operation#>>'{iamResource,id}' IS DISTINCT FROM requested_run_id
       OR submitted_operation#>>'{target,kind}' IS DISTINCT FROM 'PIPELINE_RUN'
       OR submitted_operation#>>'{target,id}' IS DISTINCT FROM requested_run_id
       OR submitted_operation->>'resultKind' IS DISTINCT FROM 'PipelineRun'
       OR COALESCE(operation_id, '') COLLATE "C" !~ '^operation-[0-9a-f]{64}$'
       OR operation_id IS DISTINCT FROM 'operation-' || encode(
            sha256(
                convert_to('matrix-devops-operation-v1', 'UTF8')
                || decode('00', 'hex')
                || convert_to(
                    submitted_operation->>'idempotencyFingerprint', 'UTF8'
                )
            ),
            'hex'
       )
       OR COALESCE(submitted_operation#>>'{requestedBy,id}', '') COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR submitted_operation#>>'{requestedBy,kind}' NOT IN ('USER', 'SERVICE_ACCOUNT')
       OR COALESCE(submitted_operation->>'iamDecisionId', '') COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR COALESCE(submitted_operation->>'idempotencyFingerprint', '') COLLATE "C"
            !~ '^sha256:[0-9a-f]{64}$'
       OR COALESCE(submitted_operation->>'requestDigest', '') COLLATE "C"
            !~ '^sha256:[0-9a-f]{64}$'
       OR COALESCE(submitted_operation->>'requestId', '') COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR COALESCE(submitted_operation->>'correlationId', '') COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR NOT pg_input_is_valid(
            COALESCE(submitted_operation->>'expectedResourceVersion', ''),
            'bigint'
       )
       OR (submitted_operation->>'expectedResourceVersion')::bigint
            IS DISTINCT FROM expected_resource_version
       OR NOT pg_input_is_valid(
            COALESCE(submitted_operation->>'createdAt', ''), 'timestamptz'
       )
       OR (submitted_operation->>'createdAt')::timestamptz
            IS DISTINCT FROM effective_now
       OR (
            submitted_operation ? 'traceparent'
            AND COALESCE(submitted_operation->>'traceparent', '') COLLATE "C"
                !~ '^00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$'
       ) THEN
        RAISE EXCEPTION USING ERRCODE = '22023',
            MESSAGE = 'PipelineRun cancellation Operation is invalid';
    END IF;

    expected_cancellation_event_id := 'audit-' || encode(
        sha256(
            convert_to('matrix-devops-audit-event-v1', 'UTF8')
            || decode('00', 'hex')
            || convert_to(operation_id, 'UTF8')
        ),
        'hex'
    );
    IF jsonb_typeof(submitted_cancellation_event->'actor') IS DISTINCT FROM 'object'
       OR jsonb_typeof(submitted_cancellation_event->'target') IS DISTINCT FROM 'object'
       OR NOT (submitted_cancellation_event ?& ARRAY[
            'apiVersion', 'kind', 'eventId', 'tenantId', 'actor',
            'iamDecisionId', 'action', 'target', 'result', 'requestDigest',
            'requestId', 'correlationId', 'operationId', 'occurredAt'
       ])
       OR (submitted_cancellation_event - ARRAY[
            'apiVersion', 'kind', 'eventId', 'tenantId', 'actor',
            'iamDecisionId', 'action', 'target', 'result', 'requestDigest',
            'requestId', 'correlationId', 'operationId', 'traceparent',
            'occurredAt'
       ]) <> '{}'::jsonb
       OR ((submitted_cancellation_event->'actor') - ARRAY['type', 'id']) <> '{}'::jsonb
       OR ((submitted_cancellation_event->'target') - ARRAY['kind', 'id']) <> '{}'::jsonb
       OR submitted_cancellation_event->>'apiVersion'
            IS DISTINCT FROM 'audit.matrix.xiak.com/v1'
       OR submitted_cancellation_event->>'kind' IS DISTINCT FROM 'AuditEvent'
       OR submitted_cancellation_event->>'eventId'
            IS DISTINCT FROM expected_cancellation_event_id
       OR submitted_cancellation_event->>'tenantId' IS DISTINCT FROM effective_tenant_id
       OR submitted_cancellation_event->'actor'
            IS DISTINCT FROM jsonb_build_object(
                'type', submitted_operation#>>'{requestedBy,kind}',
                'id', submitted_operation#>>'{requestedBy,id}'
            )
       OR submitted_cancellation_event->>'iamDecisionId'
            IS DISTINCT FROM submitted_operation->>'iamDecisionId'
       OR submitted_cancellation_event->>'action'
            IS DISTINCT FROM 'devops.pipeline-run.cancellation-requested'
       OR submitted_cancellation_event->'target'
            IS DISTINCT FROM jsonb_build_object('kind', 'PIPELINE_RUN', 'id', requested_run_id)
       OR submitted_cancellation_event->>'result' IS DISTINCT FROM 'ACCEPTED'
       OR submitted_cancellation_event->>'requestDigest'
            IS DISTINCT FROM submitted_operation->>'requestDigest'
       OR submitted_cancellation_event->>'requestId'
            IS DISTINCT FROM submitted_operation->>'requestId'
       OR submitted_cancellation_event->>'correlationId'
            IS DISTINCT FROM submitted_operation->>'correlationId'
       OR submitted_cancellation_event->>'operationId' IS DISTINCT FROM operation_id
       OR (submitted_cancellation_event ? 'traceparent')
            IS DISTINCT FROM (submitted_operation ? 'traceparent')
       OR submitted_cancellation_event->>'traceparent'
            IS DISTINCT FROM submitted_operation->>'traceparent'
       OR NOT pg_input_is_valid(
            COALESCE(submitted_cancellation_event->>'occurredAt', ''),
            'timestamptz'
       )
       OR (submitted_cancellation_event->>'occurredAt')::timestamptz
            IS DISTINCT FROM effective_now THEN
        RAISE EXCEPTION USING ERRCODE = '22023',
            MESSAGE = 'PipelineRun cancellation Audit fact is invalid';
    END IF;

    IF terminal THEN
        terminal_operation_id := requested_run_id || ':terminal:' ||
            (current_resource_version + 1)::text;
        expected_terminal_event_id := 'audit-' || encode(
            sha256(
                convert_to('matrix-devops-audit-event-v1', 'UTF8')
                || decode('00', 'hex')
                || convert_to(terminal_operation_id, 'UTF8')
            ),
            'hex'
        );
        IF jsonb_typeof(submitted_terminal_event) IS DISTINCT FROM 'object'
           OR jsonb_typeof(submitted_terminal_event->'actor') IS DISTINCT FROM 'object'
           OR jsonb_typeof(submitted_terminal_event->'target') IS DISTINCT FROM 'object'
           OR NOT (submitted_terminal_event ?& ARRAY[
                'apiVersion', 'kind', 'eventId', 'tenantId', 'actor',
                'action', 'target', 'result', 'outcome', 'reason',
                'requestDigest', 'requestId', 'correlationId',
                'operationId', 'occurredAt'
           ])
           OR (submitted_terminal_event - ARRAY[
                'apiVersion', 'kind', 'eventId', 'tenantId', 'actor',
                'action', 'target', 'result', 'outcome', 'reason',
                'requestDigest', 'requestId', 'correlationId',
                'operationId', 'occurredAt'
           ]) <> '{}'::jsonb
           OR ((submitted_terminal_event->'actor') - ARRAY['type', 'id']) <> '{}'::jsonb
           OR ((submitted_terminal_event->'target') - ARRAY['kind', 'id']) <> '{}'::jsonb
           OR submitted_terminal_event->>'apiVersion'
                IS DISTINCT FROM 'audit.matrix.xiak.com/v1'
           OR submitted_terminal_event->>'kind' IS DISTINCT FROM 'AuditEvent'
           OR submitted_terminal_event->>'eventId'
                IS DISTINCT FROM expected_terminal_event_id
           OR submitted_terminal_event->>'tenantId' IS DISTINCT FROM effective_tenant_id
           OR submitted_terminal_event->'actor' IS DISTINCT FROM
                jsonb_build_object('type', 'SYSTEM', 'id', 'system-devops-run-control')
           OR submitted_terminal_event ? 'iamDecisionId'
           OR submitted_terminal_event ? 'traceparent'
           OR submitted_terminal_event->>'action'
                IS DISTINCT FROM 'devops.pipeline-run.completed'
           OR submitted_terminal_event->'target' IS DISTINCT FROM
                jsonb_build_object('kind', 'PIPELINE_RUN', 'id', requested_run_id)
           OR submitted_terminal_event->>'result' IS DISTINCT FROM 'SUCCEEDED'
           OR submitted_terminal_event->>'outcome' IS DISTINCT FROM 'CANCELLED'
           OR submitted_terminal_event->>'reason' IS DISTINCT FROM 'CANCELLED'
           OR submitted_terminal_event->>'requestDigest'
                IS DISTINCT FROM current_run_document->>'inputDigest'
           OR submitted_terminal_event->>'requestId'
                IS DISTINCT FROM submitted_operation->>'requestId'
           OR submitted_terminal_event->>'correlationId' IS DISTINCT FROM requested_run_id
           OR submitted_terminal_event->>'operationId'
                IS DISTINCT FROM terminal_operation_id
           OR NOT pg_input_is_valid(
                COALESCE(submitted_terminal_event->>'occurredAt', ''),
                'timestamptz'
           )
           OR (submitted_terminal_event->>'occurredAt')::timestamptz
                IS DISTINCT FROM effective_now THEN
            RAISE EXCEPTION USING ERRCODE = '22023',
                MESSAGE = 'PipelineRun cancellation terminal Audit fact is invalid';
        END IF;
    ELSIF submitted_terminal_event IS NOT NULL THEN
        RAISE EXCEPTION USING ERRCODE = '22023',
            MESSAGE = 'pending PipelineRun cancellation cannot emit a terminal Audit fact';
    END IF;

    INSERT INTO delivery.audit_operations (
        tenant_id, id, operation_kind, target_kind, target_id, created_at
    ) VALUES (
        effective_tenant_id, operation_id, 'PIPELINE_RUN_CANCELLATION',
        'PIPELINE_RUN', requested_run_id, effective_now
    );
    INSERT INTO delivery.mutations (
        tenant_id, id, mutation_kind, command_target_id, target_kind, target_id,
        idempotency_fingerprint, request_digest, result_kind, created_at,
        document, result_document
    ) VALUES (
        effective_tenant_id, operation_id, 'CANCEL_PIPELINE_RUN',
        requested_run_id, 'PIPELINE_RUN', requested_run_id,
        submitted_operation->>'idempotencyFingerprint',
        submitted_operation->>'requestDigest', 'PipelineRun', effective_now,
        submitted_operation, submitted_run_document
    );
    UPDATE delivery.pipeline_runs AS cancelled
       SET state = CASE WHEN terminal THEN 'CANCELLED' ELSE current_state END,
           reason = CASE WHEN terminal THEN 'CANCELLED' ELSE current_reason END,
           resource_version = current_resource_version + 1,
           cancellation_requested_at = effective_now,
           completed_at = CASE WHEN terminal THEN effective_now ELSE NULL END,
           updated_at = effective_now,
           document = submitted_run_document
     WHERE cancelled.tenant_id = effective_tenant_id
       AND cancelled.id = requested_run_id
       AND cancelled.resource_version = expected_resource_version;
    GET DIAGNOSTICS affected_rows = ROW_COUNT;
    IF affected_rows <> 1 THEN
        RAISE EXCEPTION USING ERRCODE = 'MX409',
            MESSAGE = 'PipelineRun cancellation version conflict';
    END IF;
    IF effect_may_exist THEN
        UPDATE delivery.pipeline_run_tasks AS task
           SET available_at = effective_now,
               lease_expires_at = CASE
                   WHEN task.lease_owner IS NULL THEN NULL
                   ELSE effective_now
               END,
               updated_at = effective_now
         WHERE task.tenant_id = effective_tenant_id
           AND task.run_id = requested_run_id
           AND task.command_id = current_command_id
           AND task.status = 'INTENT';
        GET DIAGNOSTICS affected_rows = ROW_COUNT;
        IF affected_rows <> 1 THEN
            RAISE EXCEPTION USING ERRCODE = '40001',
                MESSAGE = 'PipelineRun cancellation intent changed concurrently';
        END IF;
    END IF;
    INSERT INTO delivery.audit_outbox (
        tenant_id, event_id, operation_id, status, available_at, attempts,
        fencing_token, created_at, updated_at, document
    ) VALUES (
        effective_tenant_id, expected_cancellation_event_id, operation_id,
        'PENDING', effective_now, 0, 0, effective_now, effective_now,
        submitted_cancellation_event
    );

    IF terminal THEN
        INSERT INTO delivery.audit_operations (
            tenant_id, id, operation_kind, target_kind, target_id, created_at
        ) VALUES (
            effective_tenant_id, terminal_operation_id, 'PIPELINE_RUN_TERMINAL',
            'PIPELINE_RUN', requested_run_id, effective_now
        );
        INSERT INTO delivery.audit_outbox (
            tenant_id, event_id, operation_id, status, available_at, attempts,
            fencing_token, created_at, updated_at, document
        ) VALUES (
            effective_tenant_id, expected_terminal_event_id,
            terminal_operation_id, 'PENDING', effective_now, 0, 0,
            effective_now, effective_now, submitted_terminal_event
        );
    END IF;
END
$function$;

REVOKE ALL ON FUNCTION delivery.commit_pipeline_run_cancellation(
    bigint, jsonb, jsonb, jsonb, jsonb
) FROM PUBLIC, matrix_devops_worker;
GRANT EXECUTE ON FUNCTION delivery.commit_pipeline_run_cancellation(
    bigint, jsonb, jsonb, jsonb, jsonb
) TO matrix_devops_api;

CREATE OR REPLACE FUNCTION delivery.lock_pipeline_run_for_replay(
    requested_source_run_id text,
    expected_resource_version bigint
)
RETURNS TABLE (run_document jsonb, replayed_at timestamptz(6))
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    effective_tenant_id text;
    locked_state text;
    locked_resource_version bigint;
    locked_completed_at timestamptz(6);
    locked_updated_at timestamptz(6);
    locked_document jsonb;
BEGIN
    effective_tenant_id := delivery.current_tenant_id();
    IF effective_tenant_id IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = '42501',
            MESSAGE = 'valid transaction-local delivery tenant is required';
    END IF;
    IF COALESCE(requested_source_run_id, '') COLLATE "C"
            !~ '^pipeline-run-[0-9a-f]{48}$'
       OR expected_resource_version IS NULL
       OR expected_resource_version NOT BETWEEN 1 AND 9007199254740991 THEN
        RAISE EXCEPTION USING ERRCODE = '22023',
            MESSAGE = 'PipelineRun replay selector is invalid';
    END IF;

    SELECT run.state, run.resource_version, run.completed_at,
           run.updated_at, run.document
      INTO locked_state, locked_resource_version, locked_completed_at,
           locked_updated_at, locked_document
      FROM delivery.pipeline_runs AS run
     WHERE run.tenant_id = effective_tenant_id
       AND run.id = requested_source_run_id
     FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = 'MX404',
            MESSAGE = 'PipelineRun does not exist';
    END IF;
    IF locked_resource_version <> expected_resource_version THEN
        RAISE EXCEPTION USING ERRCODE = 'MX409',
            MESSAGE = 'PipelineRun version conflict';
    END IF;
    IF EXISTS (SELECT FROM delivery.workflow_verifications w
                WHERE w.tenant_id=effective_tenant_id AND w.run_id=requested_source_run_id)
       OR locked_state NOT IN ('SUCCEEDED', 'FAILED', 'CANCELLED', 'MANUAL_INTERVENTION')
       OR locked_completed_at IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = 'MX412',
            MESSAGE = 'nonterminal PipelineRun cannot be replayed';
    END IF;

    run_document := locked_document;
    replayed_at := greatest(
        transaction_timestamp()::timestamptz(6),
        locked_updated_at + interval '1 microsecond'
    );
    RETURN NEXT;
END
$function$;

REVOKE ALL ON FUNCTION delivery.lock_pipeline_run_for_replay(text, bigint)
    FROM PUBLIC, matrix_devops_worker;
GRANT EXECUTE ON FUNCTION delivery.lock_pipeline_run_for_replay(text, bigint)
    TO matrix_devops_api;

CREATE OR REPLACE FUNCTION delivery.commit_pipeline_run_replay(
    expected_resource_version bigint,
    submitted_run_document jsonb,
    submitted_operation jsonb,
    submitted_audit_event jsonb
)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    effective_tenant_id text;
    effective_now timestamptz(6);
    source_run_id text;
    source_input_digest text;
    source_event_id text;
    source_event_digest text;
    source_pipeline_id text;
    source_project_id text;
    source_pipeline_revision_id text;
    source_pipeline_revision_digest text;
    source_repository_binding_id text;
    source_repository_binding_digest text;
    source_state text;
    source_resource_version bigint;
    source_completed_at timestamptz(6);
    source_updated_at timestamptz(6);
    source_run_document jsonb;
    replayed_run_id text;
    operation_id text;
    expected_audit_event_id text;
    queued_run_count bigint;
BEGIN
    effective_tenant_id := delivery.current_tenant_id();
    IF effective_tenant_id IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = '42501',
            MESSAGE = 'valid transaction-local delivery tenant is required';
    END IF;
    IF expected_resource_version IS NULL
       OR expected_resource_version NOT BETWEEN 1 AND 9007199254740991
       OR jsonb_typeof(submitted_run_document) IS DISTINCT FROM 'object'
       OR jsonb_typeof(submitted_operation) IS DISTINCT FROM 'object'
       OR jsonb_typeof(submitted_audit_event) IS DISTINCT FROM 'object'
       OR octet_length(submitted_run_document::text) > 131072
       OR octet_length(submitted_operation::text) > 131072
       OR octet_length(submitted_audit_event::text) > 131072 THEN
        RAISE EXCEPTION USING ERRCODE = '22023',
            MESSAGE = 'PipelineRun replay documents are invalid';
    END IF;

    source_run_id := submitted_operation->>'sourceRunId';
    IF COALESCE(source_run_id, '') COLLATE "C"
            !~ '^pipeline-run-[0-9a-f]{48}$' THEN
        RAISE EXCEPTION USING ERRCODE = '22023',
            MESSAGE = 'PipelineRun replay source is invalid';
    END IF;

    SELECT run.input_digest, run.source_event_id, run.source_event_digest,
           run.pipeline_id, run.project_id, run.pipeline_revision_id,
           run.pipeline_revision_digest, run.repository_binding_id,
           run.repository_binding_digest, run.state, run.resource_version,
           run.completed_at, run.updated_at, run.document
      INTO source_input_digest, source_event_id, source_event_digest,
           source_pipeline_id, source_project_id, source_pipeline_revision_id,
           source_pipeline_revision_digest, source_repository_binding_id,
           source_repository_binding_digest, source_state,
           source_resource_version, source_completed_at, source_updated_at,
           source_run_document
      FROM delivery.pipeline_runs AS run
     WHERE run.tenant_id = effective_tenant_id
       AND run.id = source_run_id
     FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = 'MX404',
            MESSAGE = 'PipelineRun does not exist';
    END IF;
    IF source_resource_version <> expected_resource_version THEN
        RAISE EXCEPTION USING ERRCODE = 'MX409',
            MESSAGE = 'PipelineRun version conflict';
    END IF;
    IF EXISTS (SELECT FROM delivery.workflow_verifications w
                WHERE w.tenant_id=effective_tenant_id AND w.run_id=source_run_id)
       OR source_state NOT IN ('SUCCEEDED', 'FAILED', 'CANCELLED', 'MANUAL_INTERVENTION')
       OR source_completed_at IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = 'MX412',
            MESSAGE = 'nonterminal PipelineRun cannot be replayed';
    END IF;
    effective_now := greatest(
        transaction_timestamp()::timestamptz(6),
        source_updated_at + interval '1 microsecond'
    );

    replayed_run_id := submitted_run_document->>'id';
    operation_id := submitted_operation->>'id';
    IF jsonb_typeof(submitted_run_document->'scope') IS DISTINCT FROM 'object'
       OR jsonb_typeof(submitted_run_document->'input') IS DISTINCT FROM 'object'
       OR jsonb_typeof(submitted_run_document->'replay') IS DISTINCT FROM 'object'
       OR jsonb_typeof(submitted_run_document#>'{replay,requestedBy}') IS DISTINCT FROM 'object'
       OR jsonb_typeof(submitted_run_document->'status') IS DISTINCT FROM 'object'
       OR NOT (submitted_run_document ?& ARRAY[
            'apiVersion', 'kind', 'id', 'scope', 'projectId', 'pipelineId',
            'input', 'inputDigest', 'replay', 'status', 'createdAt', 'updatedAt'
       ])
       OR (submitted_run_document - ARRAY[
            'apiVersion', 'kind', 'id', 'scope', 'projectId', 'pipelineId',
            'input', 'inputDigest', 'replay', 'status', 'createdAt', 'updatedAt'
       ]) <> '{}'::jsonb
       OR ((submitted_run_document->'scope') - ARRAY['tenantId']) <> '{}'::jsonb
       OR NOT ((submitted_run_document->'scope') ?& ARRAY['tenantId'])
       OR ((submitted_run_document->'replay') - ARRAY[
            'sourceRunId', 'commandId', 'requestedBy'
       ]) <> '{}'::jsonb
       OR NOT ((submitted_run_document->'replay') ?& ARRAY[
            'sourceRunId', 'commandId', 'requestedBy'
       ])
       OR ((submitted_run_document#>'{replay,requestedBy}') - ARRAY['kind', 'id'])
            <> '{}'::jsonb
       OR NOT ((submitted_run_document#>'{replay,requestedBy}') ?& ARRAY['kind', 'id'])
       OR ((submitted_run_document->'status') - ARRAY[
            'state', 'stage', 'reason', 'resourceVersion', 'observedAt'
       ]) <> '{}'::jsonb
       OR NOT ((submitted_run_document->'status') ?& ARRAY[
            'state', 'stage', 'reason', 'resourceVersion', 'observedAt'
       ])
       OR submitted_run_document->>'apiVersion'
            IS DISTINCT FROM 'devops.matrix.xiak.com/v1'
       OR submitted_run_document->>'kind' IS DISTINCT FROM 'PipelineRun'
       OR submitted_run_document#>>'{scope,tenantId}' IS DISTINCT FROM effective_tenant_id
       OR COALESCE(replayed_run_id, '') COLLATE "C"
            !~ '^pipeline-run-[0-9a-f]{48}$'
       OR replayed_run_id IS NOT DISTINCT FROM source_run_id
       OR submitted_run_document->>'projectId' IS DISTINCT FROM source_project_id
       OR submitted_run_document->>'pipelineId' IS DISTINCT FROM source_pipeline_id
       OR submitted_run_document->'input' IS DISTINCT FROM source_run_document->'input'
       OR submitted_run_document->>'inputDigest' IS DISTINCT FROM source_input_digest
       OR submitted_run_document#>>'{replay,sourceRunId}' IS DISTINCT FROM source_run_id
       OR submitted_run_document#>>'{replay,commandId}' IS DISTINCT FROM operation_id
       OR submitted_run_document#>'{replay,requestedBy}'
            IS DISTINCT FROM submitted_operation->'requestedBy'
       OR submitted_run_document#>>'{status,state}' IS DISTINCT FROM 'QUEUED'
       OR submitted_run_document#>>'{status,stage}' IS DISTINCT FROM 'RECEIVE'
       OR submitted_run_document#>>'{status,reason}' IS DISTINCT FROM 'EVENT_ADMITTED'
       OR submitted_run_document#>>'{status,resourceVersion}' IS DISTINCT FROM '1'
       OR COALESCE(submitted_run_document#>>'{status,observedAt}', '') COLLATE "C"
            !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]{1,6})?Z$'
       OR NOT pg_input_is_valid(
            COALESCE(submitted_run_document#>>'{status,observedAt}', ''),
            'timestamptz'
       )
       OR (submitted_run_document#>>'{status,observedAt}')::timestamptz
            IS DISTINCT FROM effective_now
       OR COALESCE(submitted_run_document->>'createdAt', '') COLLATE "C"
            !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]{1,6})?Z$'
       OR NOT pg_input_is_valid(
            COALESCE(submitted_run_document->>'createdAt', ''), 'timestamptz'
       )
       OR (submitted_run_document->>'createdAt')::timestamptz
            IS DISTINCT FROM effective_now
       OR submitted_run_document->>'updatedAt'
            IS DISTINCT FROM submitted_run_document->>'createdAt' THEN
        RAISE EXCEPTION USING ERRCODE = '22023',
            MESSAGE = 'queued PipelineRun replay document is invalid';
    END IF;

    IF jsonb_typeof(submitted_operation->'requestedBy') IS DISTINCT FROM 'object'
       OR jsonb_typeof(submitted_operation->'iamResource') IS DISTINCT FROM 'object'
       OR jsonb_typeof(submitted_operation->'target') IS DISTINCT FROM 'object'
       OR NOT (submitted_operation ?& ARRAY[
            'schemaVersion', 'id', 'tenantId', 'kind', 'commandTargetId',
            'sourceRunId', 'requestedBy', 'iamDecisionId', 'iamAction',
            'iamResource', 'expectedResourceVersion', 'idempotencyFingerprint',
            'requestDigest', 'resultKind', 'target', 'requestId',
            'correlationId', 'createdAt'
       ])
       OR (submitted_operation - ARRAY[
            'schemaVersion', 'id', 'tenantId', 'kind', 'commandTargetId',
            'sourceRunId', 'requestedBy', 'iamDecisionId', 'iamAction',
            'iamResource', 'expectedResourceVersion', 'idempotencyFingerprint',
            'requestDigest', 'resultKind', 'target', 'requestId',
            'correlationId', 'traceparent', 'createdAt'
       ]) <> '{}'::jsonb
       OR ((submitted_operation->'requestedBy') - ARRAY['kind', 'id']) <> '{}'::jsonb
       OR NOT ((submitted_operation->'requestedBy') ?& ARRAY['kind', 'id'])
       OR ((submitted_operation->'iamResource') - ARRAY['kind', 'id']) <> '{}'::jsonb
       OR NOT ((submitted_operation->'iamResource') ?& ARRAY['kind', 'id'])
       OR ((submitted_operation->'target') - ARRAY['kind', 'id']) <> '{}'::jsonb
       OR NOT ((submitted_operation->'target') ?& ARRAY['kind', 'id'])
       OR submitted_operation->>'schemaVersion' IS DISTINCT FROM 'v1'
       OR submitted_operation->>'tenantId' IS DISTINCT FROM effective_tenant_id
       OR submitted_operation->>'kind' IS DISTINCT FROM 'REPLAY_PIPELINE_RUN'
       OR submitted_operation->>'commandTargetId' IS DISTINCT FROM source_run_id
       OR submitted_operation->>'iamAction' IS DISTINCT FROM 'devops.run.replay'
       OR submitted_operation#>>'{iamResource,kind}' IS DISTINCT FROM 'PIPELINE_RUN'
       OR submitted_operation#>>'{iamResource,id}' IS DISTINCT FROM source_run_id
       OR submitted_operation#>>'{target,kind}' IS DISTINCT FROM 'PIPELINE_RUN'
       OR submitted_operation#>>'{target,id}' IS DISTINCT FROM replayed_run_id
       OR submitted_operation->>'resultKind' IS DISTINCT FROM 'PipelineRun'
       OR COALESCE(operation_id, '') COLLATE "C" !~ '^operation-[0-9a-f]{64}$'
       OR operation_id IS DISTINCT FROM 'operation-' || encode(
            sha256(
                convert_to('matrix-devops-operation-v1', 'UTF8')
                || decode('00', 'hex')
                || convert_to(
                    submitted_operation->>'idempotencyFingerprint', 'UTF8'
                )
            ),
            'hex'
       )
       OR COALESCE(submitted_operation#>>'{requestedBy,id}', '') COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR submitted_operation#>>'{requestedBy,kind}' NOT IN ('USER', 'SERVICE_ACCOUNT')
       OR COALESCE(submitted_operation->>'iamDecisionId', '') COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR COALESCE(submitted_operation->>'idempotencyFingerprint', '') COLLATE "C"
            !~ '^sha256:[0-9a-f]{64}$'
       OR COALESCE(submitted_operation->>'requestDigest', '') COLLATE "C"
            !~ '^sha256:[0-9a-f]{64}$'
       OR COALESCE(submitted_operation->>'requestId', '') COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR COALESCE(submitted_operation->>'correlationId', '') COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR NOT pg_input_is_valid(
            COALESCE(submitted_operation->>'expectedResourceVersion', ''), 'bigint'
       )
       OR (submitted_operation->>'expectedResourceVersion')::bigint
            IS DISTINCT FROM expected_resource_version
       OR NOT pg_input_is_valid(
            COALESCE(submitted_operation->>'createdAt', ''), 'timestamptz'
       )
       OR (submitted_operation->>'createdAt')::timestamptz
            IS DISTINCT FROM effective_now
       OR (
            submitted_operation ? 'traceparent'
            AND COALESCE(submitted_operation->>'traceparent', '') COLLATE "C"
                !~ '^00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$'
       ) THEN
        RAISE EXCEPTION USING ERRCODE = '22023',
            MESSAGE = 'PipelineRun replay Operation is invalid';
    END IF;

    expected_audit_event_id := 'audit-' || encode(
        sha256(
            convert_to('matrix-devops-audit-event-v1', 'UTF8')
            || decode('00', 'hex')
            || convert_to(operation_id, 'UTF8')
        ),
        'hex'
    );
    IF jsonb_typeof(submitted_audit_event->'actor') IS DISTINCT FROM 'object'
       OR jsonb_typeof(submitted_audit_event->'target') IS DISTINCT FROM 'object'
       OR NOT (submitted_audit_event ?& ARRAY[
            'apiVersion', 'kind', 'eventId', 'tenantId', 'actor',
            'iamDecisionId', 'action', 'target', 'result', 'requestDigest',
            'requestId', 'correlationId', 'operationId', 'occurredAt'
       ])
       OR (submitted_audit_event - ARRAY[
            'apiVersion', 'kind', 'eventId', 'tenantId', 'actor',
            'iamDecisionId', 'action', 'target', 'result', 'requestDigest',
            'requestId', 'correlationId', 'operationId', 'traceparent',
            'occurredAt'
       ]) <> '{}'::jsonb
       OR ((submitted_audit_event->'actor') - ARRAY['type', 'id']) <> '{}'::jsonb
       OR ((submitted_audit_event->'target') - ARRAY['kind', 'id']) <> '{}'::jsonb
       OR submitted_audit_event->>'apiVersion'
            IS DISTINCT FROM 'audit.matrix.xiak.com/v1'
       OR submitted_audit_event->>'kind' IS DISTINCT FROM 'AuditEvent'
       OR submitted_audit_event->>'eventId' IS DISTINCT FROM expected_audit_event_id
       OR submitted_audit_event->>'tenantId' IS DISTINCT FROM effective_tenant_id
       OR submitted_audit_event->'actor' IS DISTINCT FROM
            jsonb_build_object(
                'type', submitted_operation#>>'{requestedBy,kind}',
                'id', submitted_operation#>>'{requestedBy,id}'
            )
       OR submitted_audit_event->>'iamDecisionId'
            IS DISTINCT FROM submitted_operation->>'iamDecisionId'
       OR submitted_audit_event->>'action'
            IS DISTINCT FROM 'devops.pipeline-run.replayed'
       OR submitted_audit_event->'target' IS DISTINCT FROM
            jsonb_build_object('kind', 'PIPELINE_RUN', 'id', replayed_run_id)
       OR submitted_audit_event->>'result' IS DISTINCT FROM 'ACCEPTED'
       OR submitted_audit_event->>'requestDigest'
            IS DISTINCT FROM submitted_operation->>'requestDigest'
       OR submitted_audit_event->>'requestId'
            IS DISTINCT FROM submitted_operation->>'requestId'
       OR submitted_audit_event->>'correlationId'
            IS DISTINCT FROM submitted_operation->>'correlationId'
       OR submitted_audit_event->>'operationId' IS DISTINCT FROM operation_id
       OR (submitted_audit_event ? 'traceparent')
            IS DISTINCT FROM (submitted_operation ? 'traceparent')
       OR submitted_audit_event->>'traceparent'
            IS DISTINCT FROM submitted_operation->>'traceparent'
       OR NOT pg_input_is_valid(
            COALESCE(submitted_audit_event->>'occurredAt', ''), 'timestamptz'
       )
       OR (submitted_audit_event->>'occurredAt')::timestamptz
            IS DISTINCT FROM effective_now THEN
        RAISE EXCEPTION USING ERRCODE = '22023',
            MESSAGE = 'PipelineRun replay Audit fact is invalid';
    END IF;

    PERFORM pg_advisory_xact_lock(
        hashtextextended('matrix-devops-queued-runs-v1:' || effective_tenant_id, 0)
    );
    SELECT count(*) INTO queued_run_count
      FROM delivery.pipeline_runs
     WHERE tenant_id = effective_tenant_id AND state = 'QUEUED';
    IF queued_run_count >= 32 THEN
        RAISE EXCEPTION USING ERRCODE = 'MX429',
            MESSAGE = 'tenant queued-run capacity is exhausted';
    END IF;

    INSERT INTO delivery.audit_operations (
        tenant_id, id, operation_kind, target_kind, target_id, created_at
    ) VALUES (
        effective_tenant_id, operation_id, 'PIPELINE_RUN_REPLAY',
        'PIPELINE_RUN', replayed_run_id, effective_now
    );
    INSERT INTO delivery.mutations (
        tenant_id, id, mutation_kind, command_target_id, target_kind, target_id,
        idempotency_fingerprint, request_digest, result_kind, created_at,
        document, result_document
    ) VALUES (
        effective_tenant_id, operation_id, 'REPLAY_PIPELINE_RUN', source_run_id,
        'PIPELINE_RUN', replayed_run_id,
        submitted_operation->>'idempotencyFingerprint',
        submitted_operation->>'requestDigest', 'PipelineRun', effective_now,
        submitted_operation, submitted_run_document
    );
    INSERT INTO delivery.pipeline_runs (
        tenant_id, id, input_digest, source_event_id, source_event_digest,
        pipeline_id, project_id, pipeline_revision_id,
        pipeline_revision_digest, repository_binding_id,
        repository_binding_digest, replay_of_run_id, replay_command_id,
        creation_operation_id, state, stage, reason, resource_version,
        cancellation_requested_at, completed_at, created_at, updated_at,
        document
    ) VALUES (
        effective_tenant_id, replayed_run_id, source_input_digest,
        source_event_id, source_event_digest, source_pipeline_id,
        source_project_id, source_pipeline_revision_id,
        source_pipeline_revision_digest, source_repository_binding_id,
        source_repository_binding_digest, source_run_id, operation_id,
        operation_id, 'QUEUED', 'RECEIVE', 'EVENT_ADMITTED', 1,
        NULL, NULL, effective_now, effective_now, submitted_run_document
    );
    INSERT INTO delivery.audit_outbox (
        tenant_id, event_id, operation_id, status, available_at, attempts,
        fencing_token, created_at, updated_at, document
    ) VALUES (
        effective_tenant_id, expected_audit_event_id, operation_id,
        'PENDING', effective_now, 0, 0, effective_now, effective_now,
        submitted_audit_event
    );
END
$function$;

REVOKE ALL ON FUNCTION delivery.commit_pipeline_run_replay(
    bigint, jsonb, jsonb, jsonb
) FROM PUBLIC, matrix_devops_worker;
GRANT EXECUTE ON FUNCTION delivery.commit_pipeline_run_replay(
    bigint, jsonb, jsonb, jsonb
) TO matrix_devops_api;

CREATE OR REPLACE FUNCTION delivery.commit_workflow_verification(
    expected_resource_version bigint, submitted_run jsonb, submitted_operation jsonb,
    submitted_audit jsonb, submitted_call jsonb, submitted_basis jsonb, decisions text[]
)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    tenant text := delivery.current_tenant_id();
    project text := submitted_call->>'projectId';
    requirement text := submitted_call->>'requirementId';
    revision bigint := (submitted_call->>'requirementVersion')::bigint;
    item bigint := (submitted_call->>'itemOrdinal')::bigint;
    next_entry bigint := (submitted_call->>'entry')::bigint;
    prior_entry bigint;
    finished timestamptz;
    source delivery.pipeline_runs%ROWTYPE;
    selected jsonb;
BEGIN
    IF tenant IS NULL OR tenant IS DISTINCT FROM submitted_call#>>'{scope,tenantId}'
       OR project IS DISTINCT FROM submitted_run->>'projectId'
       OR submitted_operation#>>'{requestedBy,kind}' IS DISTINCT FROM 'USER'
       OR submitted_call->>'operationId' IS DISTINCT FROM submitted_operation->>'id'
       OR decisions[8] IS DISTINCT FROM submitted_operation->>'iamDecisionId'
       OR (SELECT count(DISTINCT d) FROM unnest(decisions) AS d) <> 8
       OR item IS NULL OR item NOT BETWEEN 1 AND 8 OR next_entry IS NULL
       OR coalesce(submitted_basis->>'instanceId','') !~ '^sha256:[0-9a-f]{64}$' THEN
        RAISE EXCEPTION 'invalid verification authority' USING ERRCODE='22023';
    END IF;

    SELECT req.document->'changes'->(item::int-1) INTO selected
    FROM delivery.requirement_revisions req
    WHERE req.tenant_id=tenant AND req.project_id=project AND req.requirement_id=requirement
      AND req.version=revision AND req.document->>'state'='REVIEWED'
      AND NOT EXISTS (SELECT FROM delivery.requirement_revisions newer
          WHERE newer.tenant_id=tenant AND newer.project_id=project
            AND newer.requirement_id=requirement AND newer.version>revision);
    SELECT r.* INTO source FROM delivery.pipeline_runs r
    JOIN delivery.pipelines p ON p.tenant_id=r.tenant_id AND p.project_id=r.project_id AND p.id=r.pipeline_id
      AND p.active_revision_id=r.pipeline_revision_id AND p.active_revision_digest=r.pipeline_revision_digest
      AND p.repository_binding_id=r.repository_binding_id
    JOIN delivery.repository_bindings b ON b.tenant_id=r.tenant_id AND b.project_id=r.project_id
      AND b.id=r.repository_binding_id AND b.content_digest=r.repository_binding_digest
    JOIN delivery.source_connections c ON c.tenant_id=b.tenant_id AND c.id=b.source_connection_id
    WHERE r.tenant_id=tenant AND r.project_id=project AND r.id=selected->>'runId'
      AND r.pipeline_id=selected->>'pipelineId' AND r.input_digest=selected->>'inputDigest'
      AND b.document#>>'{status,health}'='READY' AND c.document#>>'{status,health}'='READY'
      AND r.replay_of_run_id IS NULL AND r.state IN ('SUCCEEDED','FAILED')
      AND r.id=submitted_operation->>'sourceRunId' AND r.resource_version=expected_resource_version
    FOR UPDATE OF r;
    IF NOT FOUND OR submitted_basis IS DISTINCT FROM (selected || jsonb_build_object(
          'definitionId','requirement-verification','definitionVersion',1,
          'instanceId',submitted_basis->>'instanceId','nodeId','verify-'||item,
          'revisionId',source.pipeline_revision_id,'revisionDigest',source.pipeline_revision_digest,
          'repositoryBindingId',source.repository_binding_id,'changeNumber',source.document#>'{input,change,number}',
          'headCommit',source.document#>>'{input,change,headCommit}',
          'baseCommit',source.document#>>'{input,change,trustedBaseCommit}','reportTo','WORKFLOW')) THEN
        RAISE EXCEPTION 'verification selection changed' USING ERRCODE='40001';
    END IF;

    SELECT v.entry,child.completed_at INTO prior_entry,finished
      FROM delivery.workflow_verifications v
      JOIN delivery.pipeline_runs child ON child.tenant_id=v.tenant_id AND child.id=v.run_id
     WHERE v.tenant_id=tenant AND v.project_id=project AND v.requirement_id=requirement
       AND v.requirement_version=revision AND v.item_ordinal=item ORDER BY v.entry DESC LIMIT 1;
    IF next_entry<>coalesce(prior_entry,0)+1 OR (prior_entry IS NOT NULL AND finished IS NULL) THEN
        RAISE EXCEPTION 'verification entry changed' USING ERRCODE='40001';
    END IF;

    PERFORM delivery.commit_pipeline_run_replay(expected_resource_version,submitted_run,submitted_operation,submitted_audit);
    INSERT INTO delivery.workflow_verifications (
        tenant_id,project_id,requirement_id,requirement_version,item_ordinal,entry,
        actor_id,key_digest,request_digest,decision_ids,operation_id,run_id,basis_digest,basis
    ) VALUES (
        tenant,project,requirement,revision,item,next_entry,submitted_operation#>>'{requestedBy,id}',
        submitted_operation->>'idempotencyFingerprint',submitted_operation->>'requestDigest',
        decisions,submitted_operation->>'id',submitted_run->>'id',submitted_call->>'basisDigest',submitted_basis
    );
END
$function$;
REVOKE ALL ON FUNCTION delivery.commit_workflow_verification(bigint,jsonb,jsonb,jsonb,jsonb,jsonb,text[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION delivery.commit_workflow_verification(bigint,jsonb,jsonb,jsonb,jsonb,jsonb,text[]) TO matrix_devops_api;

CREATE OR REPLACE FUNCTION delivery.commit_run_admission(
    submitted_event jsonb,
    submitted_runs jsonb,
    submitted_audit_events jsonb
)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    effective_tenant_id text;
    effective_now timestamptz(6);
    admitted_event_id text;
    admitted_project_id text;
    admitted_source_connection_id text;
    admitted_repository_binding_id text;
    admitted_repository_binding_digest text;
    admitted_external_repository_id text;
    admitted_delivery_id text;
    admitted_canonical_payload_digest text;
    admitted_content_digest text;
    submitted_run_count integer;
    expected_run_count bigint;
    workflow_pipeline text;
    queued_run_count bigint;
    run_index integer;
    audit_index integer;
    run_document jsonb;
    audit_document jsonb;
    expected_action text;
    expected_target_kind text;
    expected_target_id text;
    expected_request_digest text;
    first_request_id text;
    first_correlation_id text;
    first_traceparent text;
BEGIN
    effective_tenant_id := delivery.current_tenant_id();
    effective_now := transaction_timestamp();
    IF effective_tenant_id IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = '42501',
            MESSAGE = 'valid transaction-local delivery tenant is required';
    END IF;
    IF jsonb_typeof(submitted_event) IS DISTINCT FROM 'object'
       OR jsonb_typeof(submitted_runs) IS DISTINCT FROM 'array'
       OR jsonb_typeof(submitted_audit_events) IS DISTINCT FROM 'array'
       OR octet_length(submitted_event::text) > 131072
       OR octet_length(submitted_runs::text) > 8388608
       OR octet_length(submitted_audit_events::text) > 8388608 THEN
        RAISE EXCEPTION USING ERRCODE = '22023',
            MESSAGE = 'run admission documents are invalid';
    END IF;

    submitted_run_count := jsonb_array_length(submitted_runs);
    IF submitted_run_count NOT BETWEEN 0 AND 32
       OR jsonb_array_length(submitted_audit_events) <> submitted_run_count + 1 THEN
        RAISE EXCEPTION USING ERRCODE = '22023',
            MESSAGE = 'run admission fan-out is invalid';
    END IF;

    admitted_event_id := submitted_event->>'id';
    admitted_project_id := submitted_event#>>'{spec,projectId}';
    admitted_source_connection_id := submitted_event#>>'{spec,sourceConnectionId}';
    admitted_repository_binding_id := submitted_event#>>'{spec,repositoryBindingId}';
    admitted_repository_binding_digest := submitted_event#>>'{spec,repositoryBindingDigest}';
    admitted_external_repository_id := submitted_event#>>'{spec,externalRepositoryId}';
    admitted_delivery_id := submitted_event#>>'{spec,deliveryId}';
    admitted_canonical_payload_digest := submitted_event#>>'{spec,canonicalPayloadDigest}';
    admitted_content_digest := submitted_event->>'contentDigest';

    IF NOT (submitted_event ?& ARRAY[
            'apiVersion', 'kind', 'id', 'scope', 'spec',
            'contentDigest', 'receivedAt'
       ])
       OR (submitted_event - ARRAY[
            'apiVersion', 'kind', 'id', 'scope', 'spec',
            'contentDigest', 'receivedAt'
       ]) <> '{}'::jsonb
       OR jsonb_typeof(submitted_event->'scope') IS DISTINCT FROM 'object'
       OR jsonb_typeof(submitted_event->'spec') IS DISTINCT FROM 'object'
       OR jsonb_typeof(submitted_event#>'{spec,change}') IS DISTINCT FROM 'object'
       OR ((submitted_event->'scope') - ARRAY['tenantId']) <> '{}'::jsonb
       OR NOT ((submitted_event->'scope') ?& ARRAY['tenantId'])
       OR ((submitted_event->'spec') - ARRAY[
            'projectId', 'sourceConnectionId', 'repositoryBindingId',
            'repositoryBindingDigest', 'externalRepositoryId', 'deliveryId',
            'canonicalPayloadDigest', 'change'
       ]) <> '{}'::jsonb
       OR NOT ((submitted_event->'spec') ?& ARRAY[
            'projectId', 'sourceConnectionId', 'repositoryBindingId',
            'repositoryBindingDigest', 'externalRepositoryId', 'deliveryId',
            'canonicalPayloadDigest', 'change'
       ])
       OR ((submitted_event#>'{spec,change}') - ARRAY[
            'number', 'action', 'headCommit', 'trustedBaseCommit'
       ]) <> '{}'::jsonb
       OR NOT ((submitted_event#>'{spec,change}') ?& ARRAY[
            'number', 'action', 'headCommit', 'trustedBaseCommit'
       ])
       OR submitted_event->>'apiVersion' IS DISTINCT FROM 'devops.matrix.xiak.com/v1'
       OR submitted_event->>'kind' IS DISTINCT FROM 'SourceEvent'
       OR submitted_event#>>'{scope,tenantId}' IS DISTINCT FROM effective_tenant_id
       OR COALESCE(admitted_event_id, '') COLLATE "C" !~ '^source-event-[0-9a-f]{48}$'
       OR COALESCE(admitted_project_id, '') COLLATE "C" !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR COALESCE(admitted_source_connection_id, '') COLLATE "C" !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR COALESCE(admitted_repository_binding_id, '') COLLATE "C" !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR COALESCE(admitted_external_repository_id, '') COLLATE "C" !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR COALESCE(admitted_delivery_id, '') COLLATE "C" !~ '^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
       OR COALESCE(admitted_repository_binding_digest, '') COLLATE "C" !~ '^sha256:[0-9a-f]{64}$'
       OR COALESCE(admitted_canonical_payload_digest, '') COLLATE "C" !~ '^sha256:[0-9a-f]{64}$'
       OR COALESCE(admitted_content_digest, '') COLLATE "C" !~ '^sha256:[0-9a-f]{64}$'
       OR submitted_event#>>'{spec,change,action}' NOT IN ('OPENED', 'REOPENED', 'UPDATED')
       OR COALESCE(submitted_event#>>'{spec,change,number}', '') COLLATE "C" !~ '^[1-9][0-9]*$'
       OR (submitted_event#>>'{spec,change,number}')::numeric > 9007199254740991
       OR COALESCE(submitted_event#>>'{spec,change,headCommit}', '') COLLATE "C"
            !~ '^([0-9a-f]{40}|[0-9a-f]{64})$'
       OR COALESCE(submitted_event#>>'{spec,change,trustedBaseCommit}', '') COLLATE "C"
            !~ '^([0-9a-f]{40}|[0-9a-f]{64})$'
       OR COALESCE(submitted_event->>'receivedAt', '') COLLATE "C"
            !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]{1,6})?Z$'
       OR NOT pg_input_is_valid(COALESCE(submitted_event->>'receivedAt', ''), 'timestamptz')
       OR (submitted_event->>'receivedAt')::timestamptz IS DISTINCT FROM effective_now THEN
        RAISE EXCEPTION USING ERRCODE = '22023',
            MESSAGE = 'SourceEvent admission document is invalid';
    END IF;

    IF NOT EXISTS (
        SELECT 1
          FROM delivery.source_connections AS connection
          JOIN delivery.repository_bindings AS binding
            ON binding.tenant_id = connection.tenant_id
           AND binding.source_connection_id = connection.id
         WHERE connection.tenant_id = effective_tenant_id
           AND connection.id = admitted_source_connection_id
           AND connection.document#>>'{status,health}' = 'READY'
           AND binding.id = admitted_repository_binding_id
           AND binding.project_id = admitted_project_id
           AND binding.external_repository_id = admitted_external_repository_id
           AND binding.content_digest = admitted_repository_binding_digest
           AND binding.document#>>'{status,health}' = 'READY'
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '23503',
            MESSAGE = 'SourceEvent has no ready repository binding';
    END IF;

    PERFORM pg_advisory_xact_lock(
        hashtextextended('matrix-devops-queued-runs-v1:' || effective_tenant_id, 0)
    );
    -- Ordinary source deliveries still fan out to every matching revision.
    -- A workflow command is narrower: bind the sole submitted run to its
    -- frozen definition node, project, change, revision and input before insert.
    IF EXISTS (SELECT FROM delivery.workflow_node_events
        WHERE tenant_id=effective_tenant_id AND source_event_id=admitted_event_id AND kind='PIPELINE_INVOKED') THEN
        SELECT node->>'pipelineId' INTO workflow_pipeline
        FROM delivery.workflow_node_events e
        JOIN delivery.workflow_instances i ON i.tenant_id=e.tenant_id AND i.id=e.instance_id
        JOIN delivery.workflow_definitions d ON d.tenant_id=i.tenant_id AND d.project_id=i.project_id
            AND d.workflow_id=i.workflow_id AND d.revision=i.revision
        CROSS JOIN LATERAL jsonb_array_elements(d.document#>'{graph,nodes}') node
        WHERE e.tenant_id=effective_tenant_id AND e.source_event_id=admitted_event_id AND e.kind='PIPELINE_INVOKED'
          AND e.run_id=submitted_runs#>>'{0,id}' AND e.input_digest=submitted_runs#>>'{0,inputDigest}'
          AND i.project_id=admitted_project_id AND i.document#>'{trigger,change}'=submitted_event#>'{spec,change}'
          AND i.document#>>'{trigger,repositoryBindingId}'=admitted_repository_binding_id
          AND i.document#>>'{trigger,repositoryBindingDigest}'=admitted_repository_binding_digest
          AND d.document->>'action'='ACTIVATE'
          AND ((d.document->>'subject'='CHANGE' AND NOT (i.document->'trigger' ? 'ticket'))
            OR (d.document->>'subject'='REQUIREMENT' AND EXISTS (
                SELECT FROM delivery.workflow_node_events s
                CROSS JOIN LATERAL jsonb_array_elements(d.document#>'{graph,nodes}') root
                WHERE s.tenant_id=i.tenant_id AND s.instance_id=i.id AND s.sequence=1 AND s.kind='ISSUE_SYNCED'
                  AND root->>'id'=s.node_id AND root->>'kind'='JIRA_SYNC' AND root->>'direction'='PULL'
                  AND root->>'kindVersion'='1' AND s.document#>'{snapshot,revision}'=i.document#>'{trigger,ticket}')))
          AND d.document->>'digest'=i.document->>'digest'
          AND node->>'id'=e.node_id AND node->>'kind'='PIPELINE' AND node->>'kindVersion'='1'
          AND node->>'mode'='INVOKE' AND node->>'pipelineId'=submitted_runs#>>'{0,pipelineId}'
          AND i.document->'targets'->(node->>'pipelineId')->>'id'=submitted_runs#>>'{0,input,pipelineRevisionId}'
          AND i.document->'targets'->(node->>'pipelineId')->>'contentDigest'=submitted_runs#>>'{0,input,pipelineRevisionDigest}';
        IF workflow_pipeline IS NULL OR submitted_run_count<>1 THEN
            RAISE EXCEPTION 'invalid workflow dispatch' USING ERRCODE='23503';
        END IF;
    END IF;
    SELECT count(*) INTO expected_run_count
      FROM delivery.pipelines AS pipeline
      JOIN delivery.pipeline_revisions AS revision
        ON revision.tenant_id = pipeline.tenant_id
       AND revision.id = pipeline.active_revision_id
       AND revision.pipeline_id = pipeline.id
       AND revision.revision = pipeline.active_revision
       AND revision.content_digest = pipeline.active_revision_digest
     WHERE pipeline.tenant_id = effective_tenant_id
       AND revision.project_id = admitted_project_id
       AND revision.repository_binding_id = admitted_repository_binding_id
       AND revision.repository_binding_digest = admitted_repository_binding_digest
       AND revision.document#>>'{spec,triggerPolicy}' = 'CHANGE'
       AND (workflow_pipeline IS NULL OR pipeline.id=workflow_pipeline);
    IF expected_run_count <> submitted_run_count THEN
        RAISE EXCEPTION USING ERRCODE = '23503',
            MESSAGE = 'PipelineRun fan-out does not match active revisions';
    END IF;
    SELECT count(*) INTO queued_run_count
      FROM delivery.pipeline_runs
     WHERE tenant_id = effective_tenant_id AND state = 'QUEUED';
    IF queued_run_count + submitted_run_count > 32 THEN
        RAISE EXCEPTION USING ERRCODE = 'MX429',
            MESSAGE = 'tenant queued-run capacity is exhausted';
    END IF;

    INSERT INTO delivery.audit_operations (
        tenant_id, id, operation_kind, target_kind, target_id, created_at
    ) VALUES (
        effective_tenant_id, admitted_event_id, 'SOURCE_EVENT_ADMISSION',
        'SOURCE_EVENT', admitted_event_id, effective_now
    );
    INSERT INTO delivery.source_events (
        tenant_id, id, project_id, source_connection_id,
        repository_binding_id, repository_binding_digest,
        external_repository_id, delivery_id, canonical_payload_digest,
        content_digest, received_at, document
    ) VALUES (
        effective_tenant_id, admitted_event_id, admitted_project_id,
        admitted_source_connection_id, admitted_repository_binding_id,
        admitted_repository_binding_digest, admitted_external_repository_id,
        admitted_delivery_id, admitted_canonical_payload_digest,
        admitted_content_digest, effective_now, submitted_event
    );

    IF submitted_run_count > 0 THEN
        FOR run_index IN 0..submitted_run_count - 1 LOOP
            run_document := submitted_runs->run_index;
            IF jsonb_typeof(run_document) IS DISTINCT FROM 'object'
               OR NOT (run_document ?& ARRAY[
                    'apiVersion', 'kind', 'id', 'scope', 'projectId',
                    'pipelineId', 'input', 'inputDigest', 'status',
                    'createdAt', 'updatedAt'
               ])
               OR (run_document - ARRAY[
                    'apiVersion', 'kind', 'id', 'scope', 'projectId',
                    'pipelineId', 'input', 'inputDigest', 'status',
                    'createdAt', 'updatedAt'
               ]) <> '{}'::jsonb
               OR jsonb_typeof(run_document->'scope') IS DISTINCT FROM 'object'
               OR jsonb_typeof(run_document->'input') IS DISTINCT FROM 'object'
               OR jsonb_typeof(run_document#>'{input,change}') IS DISTINCT FROM 'object'
               OR jsonb_typeof(run_document->'status') IS DISTINCT FROM 'object'
               OR ((run_document->'scope') - ARRAY['tenantId']) <> '{}'::jsonb
               OR ((run_document->'input') - ARRAY[
                    'sourceEventId', 'sourceEventDigest', 'pipelineRevisionId',
                    'pipelineRevisionDigest', 'repositoryBindingId',
                    'repositoryBindingDigest', 'change'
               ]) <> '{}'::jsonb
               OR ((run_document->'status') - ARRAY[
                    'state', 'stage', 'reason', 'resourceVersion', 'observedAt'
               ]) <> '{}'::jsonb
               OR run_document->>'apiVersion' IS DISTINCT FROM 'devops.matrix.xiak.com/v1'
               OR run_document->>'kind' IS DISTINCT FROM 'PipelineRun'
               OR run_document#>>'{scope,tenantId}' IS DISTINCT FROM effective_tenant_id
               OR run_document->>'projectId' IS DISTINCT FROM admitted_project_id
               OR COALESCE(run_document->>'id', '') COLLATE "C" !~ '^pipeline-run-[0-9a-f]{48}$'
               OR COALESCE(run_document->>'pipelineId', '') COLLATE "C"
                    !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
               OR run_document#>>'{input,sourceEventId}' IS DISTINCT FROM admitted_event_id
               OR run_document#>>'{input,sourceEventDigest}' IS DISTINCT FROM admitted_content_digest
               OR run_document#>>'{input,repositoryBindingId}' IS DISTINCT FROM admitted_repository_binding_id
               OR run_document#>>'{input,repositoryBindingDigest}' IS DISTINCT FROM admitted_repository_binding_digest
               OR run_document#>'{input,change}' IS DISTINCT FROM submitted_event#>'{spec,change}'
               OR COALESCE(run_document#>>'{input,pipelineRevisionId}', '') COLLATE "C"
                    !~ '^pipeline-revision-[0-9a-f]{48}$'
               OR COALESCE(run_document#>>'{input,pipelineRevisionDigest}', '') COLLATE "C"
                    !~ '^sha256:[0-9a-f]{64}$'
               OR COALESCE(run_document->>'inputDigest', '') COLLATE "C"
                    !~ '^sha256:[0-9a-f]{64}$'
               OR run_document#>>'{status,state}' IS DISTINCT FROM 'QUEUED'
               OR run_document#>>'{status,stage}' IS DISTINCT FROM 'RECEIVE'
               OR run_document#>>'{status,reason}' IS DISTINCT FROM 'EVENT_ADMITTED'
               OR run_document#>>'{status,resourceVersion}' IS DISTINCT FROM '1'
               OR (run_document#>>'{status,observedAt}')::timestamptz IS DISTINCT FROM effective_now
               OR (run_document->>'createdAt')::timestamptz IS DISTINCT FROM effective_now
               OR (run_document->>'updatedAt')::timestamptz IS DISTINCT FROM effective_now
               OR NOT EXISTS (
                    SELECT 1
                      FROM delivery.pipelines AS pipeline
                      JOIN delivery.pipeline_revisions AS revision
                        ON revision.tenant_id = pipeline.tenant_id
                       AND revision.id = pipeline.active_revision_id
                       AND revision.pipeline_id = pipeline.id
                       AND revision.revision = pipeline.active_revision
                       AND revision.content_digest = pipeline.active_revision_digest
                     WHERE pipeline.tenant_id = effective_tenant_id
                       AND pipeline.id = run_document->>'pipelineId'
                       AND pipeline.project_id = admitted_project_id
                       AND revision.id = run_document#>>'{input,pipelineRevisionId}'
                       AND revision.content_digest = run_document#>>'{input,pipelineRevisionDigest}'
                       AND revision.repository_binding_id = admitted_repository_binding_id
                       AND revision.repository_binding_digest = admitted_repository_binding_digest
                       AND revision.document#>>'{spec,triggerPolicy}' = 'CHANGE'
               ) THEN
                RAISE EXCEPTION USING ERRCODE = '22023',
                    MESSAGE = 'queued PipelineRun admission document is invalid';
            END IF;

            INSERT INTO delivery.audit_operations (
                tenant_id, id, operation_kind, target_kind, target_id, created_at
            ) VALUES (
                effective_tenant_id, run_document->>'id',
                'PIPELINE_RUN_CREATION', 'PIPELINE_RUN',
                run_document->>'id', effective_now
            );
            INSERT INTO delivery.pipeline_runs (
                tenant_id, id, input_digest, source_event_id, source_event_digest,
                pipeline_id, project_id, pipeline_revision_id,
                pipeline_revision_digest, repository_binding_id,
                repository_binding_digest, creation_operation_id,
                state, stage, reason,
                resource_version, completed_at, created_at, updated_at, document
            ) VALUES (
                effective_tenant_id, run_document->>'id', run_document->>'inputDigest', admitted_event_id,
                admitted_content_digest, run_document->>'pipelineId',
                admitted_project_id,
                run_document#>>'{input,pipelineRevisionId}',
                run_document#>>'{input,pipelineRevisionDigest}',
                admitted_repository_binding_id, admitted_repository_binding_digest,
                run_document->>'id', 'QUEUED', 'RECEIVE', 'EVENT_ADMITTED', 1, NULL,
                effective_now, effective_now, run_document
            );
        END LOOP;
    END IF;

    first_request_id := submitted_audit_events#>>'{0,requestId}';
    first_correlation_id := submitted_audit_events#>>'{0,correlationId}';
    first_traceparent := submitted_audit_events#>>'{0,traceparent}';
    FOR audit_index IN 0..submitted_run_count LOOP
        audit_document := submitted_audit_events->audit_index;
        IF audit_index = 0 THEN
            expected_action := 'devops.source-event.admitted';
            expected_target_kind := 'SOURCE_EVENT';
            expected_target_id := admitted_event_id;
            expected_request_digest := admitted_content_digest;
        ELSE
            run_document := submitted_runs->(audit_index - 1);
            expected_action := 'devops.pipeline-run.created';
            expected_target_kind := 'PIPELINE_RUN';
            expected_target_id := run_document->>'id';
            expected_request_digest := run_document->>'inputDigest';
        END IF;
        IF jsonb_typeof(audit_document) IS DISTINCT FROM 'object'
           OR NOT (audit_document ?& ARRAY[
                'apiVersion', 'kind', 'eventId', 'tenantId', 'actor',
                'action', 'target', 'result', 'requestDigest', 'requestId',
                'correlationId', 'operationId', 'occurredAt'
           ])
           OR (audit_document - ARRAY[
                'apiVersion', 'kind', 'eventId', 'tenantId', 'actor',
                'action', 'target', 'result', 'requestDigest', 'requestId',
                'correlationId', 'operationId', 'traceparent', 'occurredAt'
           ]) <> '{}'::jsonb
           OR jsonb_typeof(audit_document->'actor') IS DISTINCT FROM 'object'
           OR jsonb_typeof(audit_document->'target') IS DISTINCT FROM 'object'
           OR ((audit_document->'actor') - ARRAY['type', 'id']) <> '{}'::jsonb
           OR ((audit_document->'target') - ARRAY['kind', 'id']) <> '{}'::jsonb
           OR audit_document->>'apiVersion' IS DISTINCT FROM 'audit.matrix.xiak.com/v1'
           OR audit_document->>'kind' IS DISTINCT FROM 'AuditEvent'
           OR audit_document->>'tenantId' IS DISTINCT FROM effective_tenant_id
           OR audit_document#>>'{actor,type}' IS DISTINCT FROM 'SYSTEM'
           OR audit_document#>>'{actor,id}' IS DISTINCT FROM 'system-devops-source-ingress'
           OR audit_document ? 'iamDecisionId'
           OR audit_document->>'action' IS DISTINCT FROM expected_action
           OR audit_document#>>'{target,kind}' IS DISTINCT FROM expected_target_kind
           OR audit_document#>>'{target,id}' IS DISTINCT FROM expected_target_id
           OR audit_document->>'result' IS DISTINCT FROM 'ACCEPTED'
           OR audit_document->>'requestDigest' IS DISTINCT FROM expected_request_digest
           OR audit_document->>'operationId' IS DISTINCT FROM expected_target_id
           OR audit_document->>'requestId' IS DISTINCT FROM first_request_id
           OR audit_document->>'correlationId' IS DISTINCT FROM first_correlation_id
           OR COALESCE(audit_document->>'traceparent', '')
                IS DISTINCT FROM COALESCE(first_traceparent, '')
           OR COALESCE(audit_document->>'eventId', '') COLLATE "C"
                !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
           OR COALESCE(audit_document->>'requestId', '') COLLATE "C"
                !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
           OR COALESCE(audit_document->>'correlationId', '') COLLATE "C"
                !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
           OR (audit_document ? 'traceparent' AND (
                COALESCE(audit_document->>'traceparent', '') COLLATE "C"
                    !~ '^00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$'
                OR split_part(audit_document->>'traceparent', '-', 2) = repeat('0', 32)
                OR split_part(audit_document->>'traceparent', '-', 3) = repeat('0', 16)
           ))
           OR (audit_document->>'occurredAt')::timestamptz IS DISTINCT FROM effective_now THEN
            RAISE EXCEPTION USING ERRCODE = '22023',
                MESSAGE = 'run admission Audit fact is invalid';
        END IF;

        INSERT INTO delivery.audit_outbox (
            tenant_id, event_id, operation_id, status, available_at, attempts,
            fencing_token, created_at, updated_at, document
        ) VALUES (
            effective_tenant_id, audit_document->>'eventId', expected_target_id,
            'PENDING', effective_now, 0, 0, effective_now, effective_now,
            audit_document
        );
    END LOOP;
END
$function$;

REVOKE ALL ON FUNCTION delivery.commit_run_admission(jsonb, jsonb, jsonb)
    FROM PUBLIC, matrix_devops_worker;
GRANT EXECUTE ON FUNCTION delivery.commit_run_admission(jsonb, jsonb, jsonb)
    TO matrix_devops_api;

-- New MR verification and mainline builds consume the SAME budget. The
-- durable task intent and signed lease are the claims. Reconciliation never
-- needs a second slot. The write to the pool row fences stale snapshots of
-- serializable API clients as well as concurrent read-committed workers.
-- One VERIFY lease still owns the run. Its two bounded source checks have
-- independent reservations. NULL means the first slot is held by the parent.
ALTER TABLE delivery.pipeline_run_tasks
    ADD COLUMN IF NOT EXISTS verification_nodes jsonb,
    ADD COLUMN IF NOT EXISTS verification_verdict text,
    ADD COLUMN IF NOT EXISTS verification_joined_at timestamptz(6);

-- Every selected source must still belong to its original pipeline and
-- share the same signed pool. Never return the archive inventory to the API.
CREATE OR REPLACE FUNCTION delivery.joint_inputs(j delivery.joint_checks)
RETURNS TABLE(route jsonb,archives jsonb)
LANGUAGE sql STABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $inputs$
    SELECT jsonb_build_object(
        'connection',p.connection_id,'owner',p.principal,'pool',p.pool_id,'version',p.version,'nodes',p.runner_set,
        'claim',c.mr_claim_binding->>'id','receipt',c.mr_receipt_binding->>'id',
        'revision', (array_agg(v.pipeline_revision_digest ORDER BY x.ord))[1],
        'assignments',jsonb_agg(jsonb_build_array(a.executor_id,a.version) ORDER BY x.ord)),
        jsonb_agg(jsonb_build_object('tenantId',s.tenant_id,'runId',s.run_id,'commandId',s.command_id,
            'inputDigest',s.input_digest,'archiveDigest',s.archive_digest,'archiveBytes',s.archive_bytes,
            'expandedBytes',s.expanded_bytes,'pathCount',s.path_count,'headCommit',s.head_commit,
            'trustedBaseCommit',s.trusted_base_commit,'mediaType',s.media_type,'mergeBase',v.document#>>'{mergeTrial,mergeBase}') ORDER BY x.ord)
    FROM jsonb_array_elements(j.plan->'sources') WITH ORDINALITY x(item,ord)
    JOIN delivery.pipeline_runs v ON v.tenant_id=j.tenant_id AND v.project_id=j.project_id
        AND v.id=x.item->>'runId' AND v.input_digest=x.item->>'inputDigest' AND v.pipeline_id=x.item->>'pipelineId'
        AND v.repository_binding_id=x.item->>'repositoryBindingId'
    JOIN delivery.pipelines l ON l.tenant_id=v.tenant_id AND l.id=v.pipeline_id AND l.active_revision_id=v.pipeline_revision_id
        AND l.active_revision_digest=v.pipeline_revision_digest AND l.repository_binding_id=v.repository_binding_id
    JOIN delivery.repository_bindings b ON b.tenant_id=v.tenant_id AND b.id=v.repository_binding_id
        AND b.content_digest=v.repository_binding_digest AND b.document#>>'{status,health}'='READY'
    JOIN delivery.source_archives s ON s.tenant_id=v.tenant_id AND s.run_id=v.id AND s.input_digest=v.input_digest
        AND s.archive_digest=x.item->>'archiveDigest' AND s.archive_digest=v.document#>>'{mergeTrial,archiveDigest}'
    JOIN LATERAL (SELECT * FROM delivery.executor_assignments aa WHERE aa.tenant_id=v.tenant_id
        AND aa.pipeline_id=v.pipeline_id AND aa.revision_digest=v.pipeline_revision_digest ORDER BY aa.version DESC LIMIT 1) a ON NOT a.paused
    JOIN delivery.executor_registrations r ON r.tenant_id=a.tenant_id AND r.executor_id=a.executor_id
    JOIN delivery.executor_pools p ON p.tenant_id=r.tenant_id AND p.connection_id=r.connection_id AND p.principal=r.principal
    JOIN delivery.executor_capacity c ON c.tenant_id=p.tenant_id AND c.connection_id=p.connection_id AND c.principal=p.principal
    WHERE j.tenant_id=delivery.current_tenant_id() AND v.state='SUCCEEDED' AND v.replay_of_run_id IS NULL
        AND v.document#>>'{mergeTrial,status}'='PREPARED' AND NOT p.paused AND p.runner_set<>''
        AND c.mr_claim_binding->>'status'='ACTIVE' AND c.mr_receipt_binding->>'status'='ACTIVE'
    GROUP BY p.connection_id,p.principal,p.pool_id,p.version,p.runner_set,c.mr_claim_binding,c.mr_receipt_binding
    HAVING count(*)=jsonb_array_length(j.plan->'sources') AND count(DISTINCT v.repository_binding_id)=count(*)
$inputs$;
REVOKE ALL ON FUNCTION delivery.joint_inputs(delivery.joint_checks) FROM PUBLIC;

CREATE OR REPLACE FUNCTION delivery.check_joint_admission()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $admit$
DECLARE
    prior delivery.joint_checks%ROWTYPE;
BEGIN
    IF NEW.tenant_id IS DISTINCT FROM delivery.current_tenant_id() THEN
        RAISE EXCEPTION 'invalid joint project' USING ERRCODE='42501';
    END IF;
    SELECT * INTO prior FROM delivery.joint_checks WHERE tenant_id=NEW.tenant_id AND project_id=NEW.project_id
      AND release_name=NEW.release_name AND digest=NEW.digest ORDER BY attempt DESC LIMIT 1;
    SELECT i.route INTO NEW.route FROM delivery.joint_inputs(NEW) i;
    IF NEW.route IS NULL OR NEW.attempt<>coalesce(prior.attempt,0)+1
       OR (prior.completed_at IS NULL AND prior.deadline_at>transaction_timestamp()) THEN
        RAISE EXCEPTION 'joint selection unavailable' USING ERRCODE='40001';
    END IF;
    RETURN NEW;
END
$admit$;
REVOKE ALL ON FUNCTION delivery.check_joint_admission() FROM PUBLIC;
CREATE OR REPLACE TRIGGER joint_admission BEFORE INSERT ON delivery.joint_checks
 FOR EACH ROW EXECUTE FUNCTION delivery.check_joint_admission();

CREATE OR REPLACE FUNCTION delivery.executor_room(t text,p text,rev text,reserve boolean)
RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, pg_temp AS $room$
DECLARE
    s delivery.executor_pools%ROWTYPE;
    used integer;
BEGIN
    SELECT pool.* INTO s FROM delivery.executor_assignments a
      JOIN delivery.executor_registrations r USING (tenant_id,executor_id)
      JOIN delivery.executor_pools pool USING (tenant_id,connection_id,principal)
     WHERE a.tenant_id=t AND a.pipeline_id=p AND a.revision_digest=rev AND a.version=1;
    IF NOT FOUND THEN RETURN true; END IF;
    IF reserve THEN
        UPDATE delivery.executor_pools SET last_claim_at=clock_timestamp()
        WHERE tenant_id=t AND connection_id=s.connection_id AND principal=s.principal
        RETURNING * INTO STRICT s;
    END IF;
    IF s.paused THEN RETURN false; END IF;
    WITH routes AS (
        SELECT a.tenant_id,a.pipeline_id,a.revision_digest
          FROM delivery.executor_registrations r JOIN delivery.executor_assignments a USING (tenant_id,executor_id)
         WHERE r.tenant_id=t AND r.connection_id=s.connection_id AND r.principal=s.principal AND a.version=1
    ), last_transition AS (
        SELECT DISTINCT ON (h.pipeline_id,h.run_id) h.phase,h.document
          FROM routes r JOIN delivery.mainline_history h USING (tenant_id,pipeline_id,revision_digest)
         ORDER BY h.pipeline_id,h.run_id,h.version DESC
    )
    SELECT (SELECT COALESCE(sum(CASE WHEN k.verification_verdict IS NOT NULL THEN 0
                 WHEN k.verification_nodes IS NULL THEN 1
                 ELSE (SELECT count(*) FROM jsonb_each(k.verification_nodes) n
                       WHERE NOT n.value ? 'observation') END),0)
              FROM routes r
              JOIN delivery.pipeline_runs v ON v.tenant_id=t AND v.pipeline_id=r.pipeline_id AND v.pipeline_revision_digest=r.revision_digest
              JOIN delivery.pipeline_run_tasks k ON k.tenant_id=t AND k.run_id=v.id
             WHERE k.stage='VERIFY' AND k.status='INTENT' AND k.fencing_token>0)
          +(SELECT count(*) FROM delivery.joint_checks j WHERE j.tenant_id=t AND j.status='RUNNING'
              AND j.route->>'connection'=s.connection_id AND j.route->'owner'=s.principal AND j.deadline_at>transaction_timestamp())
          +(SELECT count(*) FROM last_transition WHERE phase IN ('BUILDING','PUBLISHING')
             AND (document->>'leaseUntil')::timestamptz>transaction_timestamp()) INTO used;
    RETURN used < s.parallelism;
END
$room$;
REVOKE ALL ON FUNCTION delivery.executor_room(text,text,text,boolean) FROM PUBLIC;

CREATE OR REPLACE FUNCTION delivery.claim_joint_check(worker text)
RETURNS TABLE(plan jsonb,archives jsonb,nodes text,fence bigint,started_at timestamptz,submission jsonb)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $claim$
DECLARE
    j delivery.joint_checks%ROWTYPE;
    frozen jsonb;
    stamp timestamptz := statement_timestamp();
BEGIN
    IF worker IS NULL OR worker !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$' THEN RETURN; END IF;
    SELECT * INTO j FROM delivery.joint_checks q WHERE q.completed_at IS NULL AND q.deadline_at>stamp AND q.available_at<=stamp
        ORDER BY q.available_at,q.tenant_id,q.execution_id LIMIT 1 FOR UPDATE SKIP LOCKED;
    IF NOT FOUND THEN RETURN; END IF;
    PERFORM set_config('matrix.devops_tenant_id',j.tenant_id,true);
    SELECT i.route,i.archives INTO frozen,archives FROM delivery.joint_inputs(j) i;
    IF frozen IS DISTINCT FROM j.route THEN
        UPDATE delivery.joint_checks SET status='UNAVAILABLE',completed_at=stamp
         WHERE tenant_id=j.tenant_id AND execution_id=j.execution_id;
        RETURN;
    END IF;
    IF j.started_at IS NULL AND NOT delivery.executor_room(j.tenant_id,j.plan#>>'{sources,0,pipelineId}',j.route->>'revision',true) THEN
        UPDATE delivery.joint_checks SET available_at=stamp+interval '1 second'
         WHERE tenant_id=j.tenant_id AND execution_id=j.execution_id;
        RETURN;
    END IF;
    UPDATE delivery.joint_checks q
       SET status='RUNNING',worker_id=worker,fence=q.fence+1,available_at=stamp+interval '30 seconds',
           started_at=coalesce(q.started_at,stamp),deadline_at=coalesce(q.started_at,stamp)+interval '20 minutes'
     WHERE tenant_id=j.tenant_id AND execution_id=j.execution_id
     RETURNING q.plan,q.route->>'nodes',q.fence,q.started_at,q.submission INTO plan,nodes,fence,started_at,submission;
    RETURN NEXT;
END
$claim$;
REVOKE ALL ON FUNCTION delivery.claim_joint_check(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION delivery.claim_joint_check(text) TO matrix_devops_worker;

-- Persist the single dispatch before crossing the gateway. A subsequent
-- worker can only observe the frozen request and settle its signed result.
CREATE OR REPLACE FUNCTION delivery.advance_joint_check(t text,run text,worker text,token bigint,action text,body jsonb,digest text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $advance$
DECLARE
    j delivery.joint_checks%ROWTYPE;
    stamp timestamptz := statement_timestamp();
    unsigned_receipt bytea;
BEGIN
    SELECT * INTO j FROM delivery.joint_checks q WHERE q.tenant_id=t AND q.execution_id=run
        AND q.worker_id=worker AND q.fence=token AND q.available_at>stamp AND q.deadline_at>stamp
        AND q.status='RUNNING' FOR UPDATE;
    IF NOT FOUND THEN RETURN false; END IF;
    IF action='RENEW' THEN
        UPDATE delivery.joint_checks SET available_at=stamp+interval '30 seconds' WHERE tenant_id=t AND execution_id=run;
        RETURN true;
    END IF;
    PERFORM set_config('matrix.devops_tenant_id',t,true);
    IF action IN ('DISPATCH','PASSED','FAILED') AND NOT EXISTS
        (SELECT FROM delivery.joint_inputs(j) i WHERE i.route=j.route) THEN RETURN false; END IF;
    IF action='DISPATCH' AND j.submission IS NULL AND
        (body->>'tenantId'=t AND body->>'runId'=run AND body->>'commandId'=run||':verify:1'
          AND body->>'inputDigest'=j.input_digest AND body->>'runnerSet'=j.route->>'nodes'
          AND (body->>'startedAt')::timestamptz=j.started_at AND (body->>'deadlineAt')::timestamptz=j.deadline_at
          AND digest ~ '^sha256:[0-9a-f]{64}$') IS TRUE THEN
        UPDATE delivery.joint_checks SET submission=body,request_digest=advance_joint_check.digest WHERE tenant_id=t AND execution_id=run;
        RETURN true;
    END IF;
    IF action IN ('PASSED','FAILED') THEN
        unsigned_receipt:=delivery.verification_fields(
              'matrix-devops-build-receipt-v1',t,run,j.submission->>'commandId',j.input_digest,
              j.submission->>'sourceArchiveDigest',j.submission->>'pipelineRevisionId',j.submission->>'pipelineRevisionDigest',
              body->>'executorId',j.submission->>'executorProfile',j.submission->>'toolchainImageDigest',action)
              || int8send(1::bigint) || delivery.verification_fields('GO_TEST',body#>>'{steps,0,conclusion}')
              || int8send(2::bigint) || delivery.verification_fields('GO_VET',body#>>'{steps,1,conclusion}');
        IF (j.submission IS NOT NULL AND j.approval->>'effect'='RECEIPT'
              AND j.approval->>'runnerId'=body->>'executorId'
              AND j.approval->>'evidenceDigest'='sha256:'||encode(sha256(unsigned_receipt),'hex')
              AND j.approval->>'fencingToken'=body#>>'{runnerProof,fencingToken}'
              AND body->>'contentDigest'='sha256:'||encode(sha256(unsigned_receipt
                    || delivery.verification_fields(j.request_digest)
                    || int8send((j.approval->>'fencingToken')::bigint)
                    || delivery.verification_fields(body#>>'{runnerProof,publicKey}',body#>>'{runnerProof,signature}')),'hex')
              AND body->>'pipelineRevisionId'=j.submission->>'pipelineRevisionId'
              AND body->>'executorProfile'=j.submission->>'executorProfile'
              AND body->>'toolchainImageDigest'=j.submission->>'toolchainImageDigest'
              AND jsonb_array_length(body->'steps')=2 AND body#>>'{steps,0,kind}'='GO_TEST' AND body#>>'{steps,1,kind}'='GO_VET'
              AND body#>>'{steps,0,ordinal}'='1' AND body#>>'{steps,1,ordinal}'='2'
              AND ((body#>>'{steps,0,conclusion}'='PASSED' AND body#>>'{steps,1,conclusion}'=action)
                OR (action='FAILED' AND body#>>'{steps,0,conclusion}'='FAILED' AND body#>>'{steps,1,conclusion}'='NOT_RUN'))
              AND body->>'conclusion'=action AND body->>'tenantId'=t AND body->>'runId'=run
              AND body->>'commandId'=j.submission->>'commandId' AND body->>'inputDigest'=j.input_digest
              AND body->>'sourceArchiveDigest'=j.submission->>'sourceArchiveDigest'
              AND body->>'pipelineRevisionDigest'=j.submission->>'pipelineRevisionDigest'
              AND body#>>'{runnerProof,requestDigest}'=j.request_digest
              AND body->>'executorId'=ANY(string_to_array(j.route->>'nodes',','))) IS NOT TRUE THEN RETURN false; END IF;
    ELSIF action IS NULL OR action NOT IN ('UNAVAILABLE','UNSUPPORTED') OR body IS NOT NULL THEN RETURN false;
    END IF;
    UPDATE delivery.joint_checks SET status=action,completed_at=stamp,receipt=body WHERE tenant_id=t AND execution_id=run;
    RETURN true;
END
$advance$;
REVOKE ALL ON FUNCTION delivery.advance_joint_check(text,text,text,bigint,text,jsonb,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION delivery.advance_joint_check(text,text,text,bigint,text,jsonb,text) TO matrix_devops_worker;

CREATE OR REPLACE FUNCTION delivery.check_build_capacity()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp
AS $capacity$
BEGIN
    IF NEW.tenant_id IS DISTINCT FROM delivery.current_tenant_id() OR
       NOT delivery.executor_room(NEW.tenant_id,NEW.pipeline_id,NEW.revision_digest,true) THEN
        RAISE EXCEPTION USING ERRCODE='40001', MESSAGE='delivery capacity unavailable';
    END IF;
    RETURN NEW;
END
$capacity$;
REVOKE ALL ON FUNCTION delivery.check_build_capacity() FROM PUBLIC;
CREATE OR REPLACE TRIGGER mainline_capacity BEFORE INSERT ON delivery.mainline_history
    FOR EACH ROW WHEN (NEW.phase='BUILDING') EXECUTE FUNCTION delivery.check_build_capacity();

-- Legacy installations keep the original two-active-run tenant budget.
-- Only a revision assigned to dedicated slots may use the higher ceiling.
CREATE OR REPLACE FUNCTION delivery.active_run_limit(t text,p text,rev text)
RETURNS integer LANGUAGE sql STABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $limit$
 SELECT greatest(2,COALESCE((
    SELECT pool.parallelism FROM delivery.executor_assignments a
     JOIN delivery.executor_registrations r USING(tenant_id,executor_id)
     JOIN delivery.executor_pools pool USING(tenant_id,connection_id,principal)
    WHERE a.tenant_id=t AND a.pipeline_id=p AND a.revision_digest=rev AND a.version=1
      AND pool.runner_set<>'' AND NOT pool.paused
 ),2))::integer
$limit$;
REVOKE ALL ON FUNCTION delivery.active_run_limit(text,text,text) FROM PUBLIC;

CREATE OR REPLACE FUNCTION delivery.claim_pipeline_run_task_internal(
    requested_worker_id text,
    requested_lease_seconds integer,
    requested_stages text[]
)
RETURNS TABLE (
    tenant_id text,
    run_id text,
    command_id text,
    input_digest text,
    stage text,
    attempt bigint,
    claim_mode text,
    fencing_token bigint,
    lease_expires_at timestamptz,
    reconciliation_attempts bigint,
    run_document jsonb
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    selected_tenant_id text;
    selected_pipeline text;
    selected_revision text;
    cancelling boolean;
    selected_run_id text;
    selected_input_digest text;
    selected_state text;
    selected_stage text;
    selected_resource_version bigint;
    selected_updated_at timestamptz(6);
    selected_run_document jsonb;
    selected_task_stage text;
    selected_task_attempt bigint;
    selected_command_id text;
    selected_fencing_token bigint;
    selected_reconciliation_attempts bigint;
    effective_stage text;
    effective_attempt bigint;
    effective_command_id text;
    effective_fencing_token bigint;
    effective_lease_expires_at timestamptz(6);
    effective_now timestamptz(6);
    effective_time_text text;
    effective_run_document jsonb;
    effective_claim_mode text;
BEGIN
    IF requested_worker_id IS NULL
       OR requested_worker_id COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR requested_lease_seconds IS NULL
       OR requested_lease_seconds NOT BETWEEN 1 AND 300
       OR requested_stages IS NULL
       OR requested_stages NOT IN (
            ARRAY['FETCH']::text[], ARRAY['VERIFY']::text[],
            ARRAY['REPORT']::text[]
       ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE = 'PipelineRun task claim parameters are invalid';
    END IF;

    SELECT run.pipeline_id,run.pipeline_revision_digest,run.cancellation_requested_at IS NOT NULL,
           run.tenant_id,
           run.id,
           run.input_digest,
           run.state,
           run.stage,
           run.resource_version,
           run.updated_at,
           run.document,
           task.stage,
           task.attempt,
           task.command_id,
           task.fencing_token,
           task.reconciliation_attempts
      INTO selected_pipeline,selected_revision,cancelling,
           selected_tenant_id,
           selected_run_id,
           selected_input_digest,
           selected_state,
           selected_stage,
           selected_resource_version,
           selected_updated_at,
           selected_run_document,
           selected_task_stage,
           selected_task_attempt,
           selected_command_id,
           selected_fencing_token,
           selected_reconciliation_attempts
      FROM delivery.pipeline_runs AS run
      LEFT JOIN LATERAL (
            SELECT pending.stage,
                   pending.attempt,
                   pending.command_id,
                   pending.available_at,
                   pending.lease_owner,
                   pending.lease_expires_at,
                   pending.fencing_token,
                   pending.reconciliation_attempts
              FROM delivery.pipeline_run_tasks AS pending
             WHERE pending.tenant_id = run.tenant_id
               AND pending.run_id = run.id
               AND pending.status = 'INTENT'
             LIMIT 1
      ) AS task ON true
     WHERE run.state NOT IN (
            'SUCCEEDED', 'FAILED', 'CANCELLED', 'MANUAL_INTERVENTION'
       )
       AND run.resource_version < 9007199254740991
       -- Drain new verification work only. Reconciliation, cancellation and
       -- reporting must continue to converge after an operator pauses a slot.
       AND (run.state <> 'VERIFYING' OR task.fencing_token > 0 OR run.cancellation_requested_at IS NOT NULL OR
           (delivery.executor_room(run.tenant_id,run.pipeline_id,run.pipeline_revision_digest,false)
            AND NOT COALESCE((SELECT a.paused FROM delivery.executor_assignments a
              WHERE a.tenant_id=run.tenant_id AND a.pipeline_id=run.pipeline_id
                AND a.revision_digest=run.pipeline_revision_digest
              ORDER BY a.version DESC LIMIT 1),false)))
       AND (
            (task.command_id IS NOT NULL
                AND task.stage = ANY(requested_stages)
                AND task.available_at <= transaction_timestamp()
                AND task.fencing_token < 9007199254740991
                AND (task.lease_owner IS NULL
                    OR task.lease_expires_at <= transaction_timestamp()))
            OR (task.command_id IS NULL
                AND CASE run.state
                    WHEN 'QUEUED' THEN 'FETCH'
                    WHEN 'FETCHING' THEN 'FETCH'
                    WHEN 'VERIFYING' THEN 'VERIFY'
                    WHEN 'REPORTING' THEN 'REPORT'
                    ELSE NULL
                END = ANY(requested_stages))
       )
       AND (
            run.state <> 'QUEUED'
            OR (
                SELECT count(*)
                  FROM delivery.pipeline_runs AS active
                 WHERE active.tenant_id = run.tenant_id
                   AND active.state IN (
                        'FETCHING', 'VERIFYING', 'REPORTING', 'RECONCILING'
                   )
            ) < delivery.active_run_limit(run.tenant_id,run.pipeline_id,run.pipeline_revision_digest)
       )
     ORDER BY (
            SELECT max(history.last_claimed_at)
              FROM delivery.pipeline_run_tasks AS history
             WHERE history.tenant_id = run.tenant_id
       ) ASC NULLS FIRST,
       CASE
            WHEN task.command_id IS NOT NULL THEN 0
            WHEN run.state <> 'QUEUED' THEN 1
            ELSE 2
       END,
       COALESCE(task.available_at, run.updated_at),
       run.created_at,
       run.tenant_id COLLATE "C",
       run.id COLLATE "C"
     LIMIT 1
     FOR UPDATE OF run SKIP LOCKED;

    IF NOT FOUND THEN
        RETURN;
    END IF;

    IF selected_state='VERIFYING' AND NOT cancelling AND COALESCE(selected_fencing_token,0)=0 AND
       NOT delivery.executor_room(selected_tenant_id,selected_pipeline,selected_revision,true) THEN
        RETURN;
    END IF;

    IF selected_state = 'QUEUED' THEN
        PERFORM pg_advisory_xact_lock(
            hashtextextended(
                'matrix-devops-queued-runs-v1:' || selected_tenant_id,
                0
            )
        );
        IF (
            SELECT count(*)
              FROM delivery.pipeline_runs AS active
             WHERE active.tenant_id = selected_tenant_id
               AND active.state IN (
                    'FETCHING', 'VERIFYING', 'REPORTING', 'RECONCILING'
               )
        ) >= delivery.active_run_limit(selected_tenant_id,selected_pipeline,selected_revision) THEN
            RETURN;
        END IF;
    END IF;

    effective_now := greatest(
        transaction_timestamp(),
        selected_updated_at + interval '1 microsecond'
    );
    effective_time_text := to_char(
        effective_now AT TIME ZONE 'UTC',
        'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'
    );
    effective_lease_expires_at := effective_now
        + make_interval(secs => requested_lease_seconds);
    effective_run_document := selected_run_document;

    IF selected_command_id IS NULL THEN
        effective_stage := CASE selected_state
            WHEN 'QUEUED' THEN 'FETCH'
            WHEN 'FETCHING' THEN 'FETCH'
            WHEN 'VERIFYING' THEN 'VERIFY'
            WHEN 'REPORTING' THEN 'REPORT'
            ELSE NULL
        END;
        IF effective_stage IS NULL THEN
            RAISE EXCEPTION USING
                ERRCODE = '55000',
                MESSAGE = 'PipelineRun has no claimable task stage';
        END IF;

        SELECT COALESCE(max(history.attempt), 0) + 1
          INTO effective_attempt
          FROM delivery.pipeline_run_tasks AS history
         WHERE history.tenant_id = selected_tenant_id
           AND history.run_id = selected_run_id
           AND history.stage = effective_stage;
        IF effective_attempt NOT BETWEEN 1 AND 100 THEN
            RAISE EXCEPTION USING
                ERRCODE = '55000',
                MESSAGE = 'PipelineRun task attempts are exhausted';
        END IF;
        effective_command_id := selected_run_id || ':' || lower(effective_stage)
            || ':' || effective_attempt::text;
        effective_fencing_token := 1;
        selected_reconciliation_attempts := 0;
        effective_claim_mode := 'EXECUTE';

        IF selected_state = 'QUEUED' THEN
            effective_run_document := jsonb_set(
                jsonb_set(
                    selected_run_document,
                    '{status}',
                    jsonb_build_object(
                        'state', 'FETCHING',
                        'stage', 'FETCH',
                        'resourceVersion', selected_resource_version + 1,
                        'observedAt', effective_time_text
                    ),
                    false
                ),
                '{updatedAt}',
                to_jsonb(effective_time_text),
                false
            );
        END IF;

        INSERT INTO delivery.pipeline_run_tasks (
            tenant_id, run_id, input_digest, stage, attempt, command_id,
            status, available_at, lease_owner, lease_expires_at,
            fencing_token, reconciliation_attempts, last_claimed_at,
            created_at, updated_at
        ) VALUES (
            selected_tenant_id, selected_run_id, selected_input_digest,
            effective_stage, effective_attempt, effective_command_id,
            'INTENT', effective_now, requested_worker_id,
            effective_lease_expires_at, effective_fencing_token,
            selected_reconciliation_attempts, effective_now,
            effective_now, effective_now
        ) ON CONFLICT DO NOTHING;
        IF NOT FOUND THEN
            RETURN;
        END IF;

        IF selected_state = 'QUEUED' THEN
            UPDATE delivery.pipeline_runs AS claimed_run
               SET state = 'FETCHING',
                   stage = 'FETCH',
                   reason = NULL,
                   resource_version = selected_resource_version + 1,
                   updated_at = effective_now,
                   document = effective_run_document
             WHERE claimed_run.tenant_id = selected_tenant_id
               AND claimed_run.id = selected_run_id
               AND claimed_run.state = 'QUEUED'
               AND claimed_run.resource_version = selected_resource_version;
            IF NOT FOUND THEN
                RAISE EXCEPTION USING
                    ERRCODE = '55000',
                    MESSAGE = 'PipelineRun changed during task claim';
            END IF;
        END IF;
    ELSE
        effective_stage := selected_task_stage;
        effective_attempt := selected_task_attempt;
        effective_command_id := selected_command_id;
        effective_fencing_token := selected_fencing_token + 1;
        effective_claim_mode := 'OBSERVE';
        UPDATE delivery.pipeline_run_tasks AS claimed_task
           SET lease_owner = requested_worker_id,
               lease_expires_at = effective_lease_expires_at,
               fencing_token = effective_fencing_token,
               last_claimed_at = effective_now,
               updated_at = effective_now
         WHERE claimed_task.tenant_id = selected_tenant_id
           AND claimed_task.run_id = selected_run_id
           AND claimed_task.stage = selected_task_stage
           AND claimed_task.attempt = selected_task_attempt
           AND claimed_task.status = 'INTENT';
    END IF;

    RETURN QUERY SELECT
        selected_tenant_id,
        selected_run_id,
        effective_command_id,
        selected_input_digest,
        effective_stage,
        effective_attempt,
        effective_claim_mode,
        effective_fencing_token,
        effective_lease_expires_at,
        selected_reconciliation_attempts,
        effective_run_document;
END
$function$;

REVOKE ALL ON FUNCTION delivery.claim_pipeline_run_task_internal(
    text, integer, text[]
) FROM PUBLIC, matrix_devops_api, matrix_devops_source_fetcher,
       matrix_devops_source_observer, matrix_devops_worker,
       matrix_devops_check_reporter;

DROP FUNCTION IF EXISTS delivery.claim_pipeline_run_task(text, integer);

CREATE OR REPLACE FUNCTION delivery.claim_source_fetch_task(
    requested_worker_id text,
    requested_lease_seconds integer
)
RETURNS TABLE (
    tenant_id text,
    run_id text,
    command_id text,
    input_digest text,
    stage text,
    attempt bigint,
    claim_mode text,
    fencing_token bigint,
    lease_expires_at timestamptz,
    reconciliation_attempts bigint,
    run_document jsonb,
    connection_document jsonb,
    binding_revision_document jsonb,
    pipeline_revision_document jsonb,
    source_event_document jsonb
)
LANGUAGE sql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
    WITH claimed AS MATERIALIZED (
        SELECT *
          FROM delivery.claim_pipeline_run_task_internal(
            requested_worker_id,
            requested_lease_seconds,
            ARRAY['FETCH']::text[]
          )
    )
    SELECT claimed.tenant_id,
           claimed.run_id,
           claimed.command_id,
           claimed.input_digest,
           claimed.stage,
           claimed.attempt,
           claimed.claim_mode,
           claimed.fencing_token,
           claimed.lease_expires_at,
           claimed.reconciliation_attempts,
           claimed.run_document,
           source.document,
           binding_revision.document,
           pipeline_revision.document,
           source_event.document
      FROM claimed
      JOIN delivery.pipeline_runs AS run
        ON run.tenant_id = claimed.tenant_id
       AND run.id = claimed.run_id
       AND run.input_digest = claimed.input_digest
      JOIN delivery.repository_binding_revisions AS binding_revision
        ON binding_revision.tenant_id = run.tenant_id
       AND binding_revision.binding_id = run.repository_binding_id
       AND binding_revision.content_digest = run.repository_binding_digest
      JOIN delivery.source_connections AS source
        ON source.tenant_id = binding_revision.tenant_id
       AND source.id = binding_revision.source_connection_id
      JOIN delivery.pipeline_revisions AS pipeline_revision
        ON pipeline_revision.tenant_id = run.tenant_id
       AND pipeline_revision.id = run.pipeline_revision_id
       AND pipeline_revision.content_digest = run.pipeline_revision_digest
      JOIN delivery.source_events AS source_event
        ON source_event.tenant_id = run.tenant_id
       AND source_event.id = run.source_event_id
       AND source_event.content_digest = run.source_event_digest
$function$;

REVOKE ALL ON FUNCTION delivery.claim_source_fetch_task(text, integer)
    FROM PUBLIC, matrix_devops_api, matrix_devops_source_observer,
         matrix_devops_worker;
GRANT EXECUTE ON FUNCTION delivery.claim_source_fetch_task(text, integer)
    TO matrix_devops_source_fetcher;

-- A reconciliation must use exactly the submission originally dispatched,
-- even when a policy has since changed. Freeze the eligible slots on first claim.
ALTER TABLE delivery.pipeline_run_tasks ADD COLUMN IF NOT EXISTS runner_set text NOT NULL DEFAULT '';
-- A fixed tenant and exact input are required. The product API cannot
-- list worker tasks, open archives or change the worker lease.
DROP FUNCTION IF EXISTS delivery.live_verification(text,text,text,text,text,text,text);
CREATE OR REPLACE FUNCTION delivery.live_verification(
    requested_run text, requested_command text, requested_input text,
    requested_source text, requested_revision text, requested_nodes text, requested_effect text,
    requested_digest text
) RETURNS TABLE (
    connection_id text, principal jsonb, pool_id text, public_key text,
    pool_version bigint, assignment_version bigint, worker_fence bigint, cancelling boolean, binding jsonb, node boolean
) LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $verify$
    SELECT p.connection_id, p.principal, p.pool_id, c.public_key, p.version, a.version, k.fencing_token,
           v.cancellation_requested_at IS NOT NULL, CASE WHEN requested_effect IN ('RECEIPT','CANCELLED') THEN c.mr_receipt_binding ELSE c.mr_claim_binding END,
           revision.document#>>'{spec,verificationProfile}'='GO_1_26_OFFLINE_DAG_V1'
      FROM delivery.pipeline_runs v
      JOIN delivery.pipeline_revisions revision ON revision.tenant_id=v.tenant_id AND revision.id=v.pipeline_revision_id
           AND revision.content_digest=v.pipeline_revision_digest
      JOIN delivery.pipeline_run_tasks k ON k.tenant_id=v.tenant_id AND k.run_id=v.id AND k.input_digest=v.input_digest
      JOIN delivery.source_archives s ON s.tenant_id=v.tenant_id AND s.run_id=v.id AND s.input_digest=v.input_digest
      JOIN LATERAL (
          SELECT x.executor_id,x.version,x.paused FROM delivery.executor_assignments x
           WHERE x.tenant_id=v.tenant_id AND x.pipeline_id=v.pipeline_id AND x.revision_digest=v.pipeline_revision_digest
           ORDER BY x.version DESC LIMIT 1
      ) a ON true
      JOIN delivery.executor_registrations r ON r.tenant_id=v.tenant_id AND r.executor_id=a.executor_id
      JOIN delivery.executor_pools p ON p.tenant_id=r.tenant_id AND p.connection_id=r.connection_id AND p.principal=r.principal
      JOIN delivery.executor_capacity c ON c.tenant_id=p.tenant_id AND c.connection_id=p.connection_id AND c.principal=p.principal
     WHERE v.tenant_id=delivery.current_tenant_id() AND v.id=requested_run AND v.input_digest=requested_input
       AND v.pipeline_revision_digest=requested_revision AND v.state='VERIFYING' AND v.stage='VERIFY'
       AND k.status='INTENT' AND k.stage='VERIFY' AND k.verification_verdict IS NULL
       AND CASE revision.document#>>'{spec,verificationProfile}'
           WHEN 'GO_1_26_OFFLINE_V1' THEN k.command_id=requested_command
           WHEN 'GO_1_26_OFFLINE_DAG_V1' THEN EXISTS (
               SELECT FROM jsonb_each(k.verification_nodes) n
                WHERE n.value->>'commandId'=requested_command
                  AND n.value->>'requestDigest'=requested_digest
                  AND NOT n.value ? 'observation'
                  AND (requested_effect <> 'PREVIEW' OR NOT n.value ? 'approval'))
           ELSE false END
       AND k.lease_owner IS NOT NULL
       AND k.runner_set<>'' AND k.runner_set=requested_nodes AND p.runner_set=k.runner_set
       AND s.archive_digest=requested_source
       AND ((v.cancellation_requested_at IS NOT NULL AND requested_effect IN ('RENEW','CANCELLED'))
         OR (v.cancellation_requested_at IS NULL AND k.lease_expires_at>statement_timestamp()
           AND (requested_effect IN ('RENEW','LOG','RECEIPT','CANCELLED') OR
             (requested_effect='PREVIEW' AND revision.document#>>'{spec,verificationProfile}'='GO_1_26_OFFLINE_DAG_V1') OR
             (requested_effect='CLAIM' AND NOT a.paused AND NOT p.paused
                AND c.seen_at>statement_timestamp()-interval '45 seconds'))))
    UNION ALL
    SELECT p.connection_id,p.principal,p.pool_id,c.public_key,p.version,(j.route#>>'{assignments,0,1}')::bigint,
           j.fence,false,CASE WHEN requested_effect IN ('RECEIPT','CANCELLED') THEN c.mr_receipt_binding ELSE c.mr_claim_binding END,true
      FROM delivery.joint_checks j
      JOIN delivery.executor_pools p ON p.tenant_id=j.tenant_id AND p.connection_id=j.route->>'connection'
          AND p.principal=j.route->'owner' AND p.runner_set=requested_nodes
      JOIN delivery.executor_capacity c ON c.tenant_id=p.tenant_id AND c.connection_id=p.connection_id AND c.principal=p.principal
     WHERE j.tenant_id=delivery.current_tenant_id() AND j.execution_id=requested_run AND j.input_digest=requested_input
       AND j.status='RUNNING' AND j.available_at>statement_timestamp() AND j.deadline_at>statement_timestamp()
       AND j.submission->>'commandId'=requested_command AND j.request_digest=requested_digest
       AND j.submission->>'sourceArchiveDigest'=requested_source AND j.submission->>'pipelineRevisionDigest'=requested_revision
       AND (requested_effect IN ('RENEW','LOG','RECEIPT','CANCELLED') OR
            (requested_effect='CLAIM' AND c.seen_at>statement_timestamp()-interval '45 seconds'))
       AND EXISTS (SELECT FROM delivery.joint_inputs(j) i WHERE i.route=j.route)
$verify$;
REVOKE ALL ON FUNCTION delivery.live_verification(text,text,text,text,text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION delivery.live_verification(text,text,text,text,text,text,text,text) TO matrix_devops_api;

-- Only the gateway-facing API may pin the authenticated slot and evidence,
-- after its IAM round trip. This is not completion: the gateway may still
-- lose its fence before persisting the observation.
CREATE OR REPLACE FUNCTION delivery.approve_verification_node(
    v jsonb, worker bigint, pool bigint, assignment bigint, approved_binding jsonb
) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $approve$
DECLARE
    t text := delivery.current_tenant_id();
    id text := split_part(v->>'commandId',':',4);
    k delivery.pipeline_run_tasks%ROWTYPE;
    previous jsonb;
BEGIN
    IF t IS NULL OR v->>'tenantId' IS DISTINCT FROM t OR id NOT IN ('GO_TEST','GO_VET','SOURCE_FILE_SIZE','')
       OR (v->>'effect' IN ('RECEIPT','CANCELLED') AND (v->>'evidenceDigest') ~ '^sha256:[0-9a-f]{64}$'
           AND (v->>'runnerKeyDigest') ~ '^sha256:[0-9a-f]{64}$' AND (v->>'fencingToken')::bigint>0
           AND approved_binding->>'status'='ACTIVE' AND octet_length(v::text)<4096) IS NOT TRUE THEN
        RETURN false;
    END IF;
    -- A joint check has one two-step command. Pin the same authenticated
    -- decision and slot evidence as a graph node, without a second MR row.
    IF id='' THEN
        SELECT approval INTO previous FROM delivery.joint_checks WHERE tenant_id=t
          AND execution_id=v->>'runId' AND fence=worker AND status='RUNNING' FOR UPDATE;
        IF NOT FOUND OR NOT EXISTS (SELECT FROM delivery.live_verification(v->>'runId',v->>'commandId',
             v->>'inputDigest',v->>'sourceDigest',v->>'revisionDigest',v->>'runnerSet',v->>'effect',v->>'requestDigest') g
             WHERE g.node AND g.worker_fence=worker AND g.pool_version=pool AND g.assignment_version=assignment
               AND g.binding=approved_binding) THEN RETURN false; END IF;
        IF previous IS NOT NULL AND ((previous->>'fencingToken')::bigint > (v->>'fencingToken')::bigint OR
            (previous->>'fencingToken'=v->>'fencingToken' AND (previous-'nonce')<>(v-'nonce'))) THEN RETURN false; END IF;
        UPDATE delivery.joint_checks SET approval=v WHERE tenant_id=t AND execution_id=v->>'runId';
        RETURN true;
    END IF;
    SELECT task.* INTO k FROM delivery.pipeline_runs run
      JOIN delivery.pipeline_run_tasks task ON task.tenant_id=run.tenant_id AND task.run_id=run.id
     WHERE run.tenant_id=t AND run.id=v->>'runId' AND task.stage='VERIFY' AND task.status='INTENT'
       AND task.fencing_token=worker
     FOR UPDATE OF run,task;
    IF NOT FOUND OR NOT EXISTS (SELECT FROM delivery.live_verification(v->>'runId',v->>'commandId',
         v->>'inputDigest',v->>'sourceDigest',v->>'revisionDigest',v->>'runnerSet',v->>'effect',v->>'requestDigest') g
         WHERE g.node AND g.worker_fence=worker AND g.pool_version=pool AND g.assignment_version=assignment
           AND g.binding=approved_binding) THEN RETURN false; END IF;
    -- Recover the exact reserved instance, including for repeated task versions.
    SELECT entry.key INTO id FROM jsonb_each(k.verification_nodes) entry
     WHERE entry.value->>'commandId'=v->>'commandId' AND entry.value->>'requestDigest'=v->>'requestDigest';
    IF NOT FOUND THEN RETURN false; END IF;
    previous := k.verification_nodes->id->'approval';
    IF previous IS NOT NULL AND ((previous->>'fencingToken')::bigint > (v->>'fencingToken')::bigint OR
        (previous->>'fencingToken'=v->>'fencingToken' AND (previous-'nonce')<>(v-'nonce'))) THEN RETURN false; END IF;
    UPDATE delivery.pipeline_run_tasks
       SET verification_nodes=jsonb_set(k.verification_nodes,ARRAY[id,'approval'],v)
     WHERE tenant_id=t AND command_id=k.command_id;
    RETURN true;
END
$approve$;
REVOKE ALL ON FUNCTION delivery.approve_verification_node(jsonb,bigint,bigint,bigint,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION delivery.approve_verification_node(jsonb,bigint,bigint,bigint,jsonb) TO matrix_devops_api;

DROP FUNCTION IF EXISTS delivery.claim_build_task(text,integer);
CREATE OR REPLACE FUNCTION delivery.claim_build_task(
    requested_worker_id text,
    requested_lease_seconds integer
)
RETURNS TABLE (
    tenant_id text,
    run_id text,
    command_id text,
    input_digest text,
    stage text,
    attempt bigint,
    claim_mode text,
    fencing_token bigint,
    lease_expires_at timestamptz,
    reconciliation_attempts bigint,
    run_document jsonb,
    pipeline_revision_document jsonb,
    source_archive_document jsonb,
    started_at timestamptz,
    deadline_at timestamptz,
    runner_set text
)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    claimed record;
    frozen_set text;
    claimed_task_started_at timestamptz(6);
    claimed_revision_document jsonb;
    claimed_archive_document jsonb;
BEGIN
    SELECT internal_claim.*
      INTO claimed
      FROM delivery.claim_pipeline_run_task_internal(
            requested_worker_id,
            requested_lease_seconds,
            ARRAY['VERIFY']::text[]
      ) AS internal_claim;
    IF NOT FOUND THEN
        RETURN;
    END IF;

    IF claimed.fencing_token=1 THEN
       UPDATE delivery.pipeline_run_tasks k SET runner_set=pool.runner_set
         FROM delivery.pipeline_runs v JOIN delivery.executor_assignments a
           ON a.tenant_id=v.tenant_id AND a.pipeline_id=v.pipeline_id AND a.revision_digest=v.pipeline_revision_digest AND a.version=1
         JOIN delivery.executor_registrations r ON r.tenant_id=a.tenant_id AND r.executor_id=a.executor_id
         JOIN delivery.executor_pools pool ON pool.tenant_id=r.tenant_id AND pool.connection_id=r.connection_id AND pool.principal=r.principal
        WHERE k.tenant_id=claimed.tenant_id AND k.run_id=claimed.run_id AND k.command_id=claimed.command_id
          AND k.stage='VERIFY' AND v.tenant_id=k.tenant_id AND v.id=k.run_id AND pool.runner_set<>'';
    END IF;

    SELECT task.runner_set, task.created_at,
           revision.document,
           jsonb_build_object(
                'tenantId', archive.tenant_id,
                'runId', archive.run_id,
                'commandId', archive.command_id,
                'inputDigest', archive.input_digest,
                'headCommit', archive.head_commit,
                'trustedBaseCommit', archive.trusted_base_commit,
                'mediaType', archive.media_type,
                'archiveDigest', archive.archive_digest,
                'archiveBytes', archive.archive_bytes,
                'expandedBytes', archive.expanded_bytes,
                'pathCount', archive.path_count
           ) || CASE WHEN run.document ? 'mergeTrial' THEN
                jsonb_build_object('mergeBase',run.document#>>'{mergeTrial,mergeBase}')
                ELSE '{}'::jsonb END
      INTO frozen_set, claimed_task_started_at,
           claimed_revision_document,
           claimed_archive_document
      FROM delivery.pipeline_run_tasks AS task
      JOIN delivery.pipeline_runs AS run
        ON run.tenant_id = task.tenant_id
       AND run.id = task.run_id
       AND run.input_digest = task.input_digest
      JOIN delivery.pipeline_revisions AS revision
        ON revision.tenant_id = run.tenant_id
       AND revision.id = run.pipeline_revision_id
       AND revision.content_digest = run.pipeline_revision_digest
      JOIN delivery.source_archives AS archive
        ON archive.tenant_id = run.tenant_id
       AND archive.run_id = run.id
       AND archive.input_digest = run.input_digest
     WHERE task.tenant_id = claimed.tenant_id
       AND task.run_id = claimed.run_id
       AND task.command_id = claimed.command_id
       AND task.stage = 'VERIFY'
       AND task.attempt = claimed.attempt
       AND task.status = 'INTENT'
       AND task.lease_owner = requested_worker_id
       AND task.fencing_token = claimed.fencing_token;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE = 'Claimed build task inputs are unavailable';
    END IF;

    RETURN QUERY SELECT
        claimed.tenant_id::text,
        claimed.run_id::text,
        claimed.command_id::text,
        claimed.input_digest::text,
        claimed.stage::text,
        claimed.attempt::bigint,
        claimed.claim_mode::text,
        claimed.fencing_token::bigint,
        claimed.lease_expires_at::timestamptz,
        claimed.reconciliation_attempts::bigint,
        claimed.run_document::jsonb,
        claimed_revision_document,
        claimed_archive_document,
        claimed_task_started_at,
        claimed_task_started_at + interval '20 minutes', frozen_set;
END
$function$;

REVOKE ALL ON FUNCTION delivery.claim_build_task(text, integer)
    FROM PUBLIC, matrix_devops_api, matrix_devops_source_fetcher,
         matrix_devops_source_observer;
GRANT EXECUTE ON FUNCTION delivery.claim_build_task(text, integer)
    TO matrix_devops_worker;

-- Same length-prefixed UTF-8 encoding as the build and reporting contracts.
CREATE OR REPLACE FUNCTION delivery.verification_fields(VARIADIC fields text[])
RETURNS bytea LANGUAGE sql IMMUTABLE STRICT SET search_path = pg_catalog, pg_temp AS $fields$
    SELECT CASE WHEN count(*)=count(field) THEN
        string_agg(int8send(octet_length(convert_to(field,'UTF8'))::bigint) || convert_to(field,'UTF8'),
                   ''::bytea ORDER BY pos) END
    FROM unnest(fields) WITH ORDINALITY items(field,pos)
$fields$;
REVOKE ALL ON FUNCTION delivery.verification_fields(text[]) FROM PUBLIC;

-- The worker calls this under one transaction, first applying at most
-- one gateway observation, then committing the derived readiness or join.
-- A lease replacement must not turn an old reservation into a new dispatch.
CREATE OR REPLACE FUNCTION delivery.verification_turn(
    guard jsonb, settled jsonb, candidates jsonb, verdict text
) RETURNS TABLE(nodes jsonb, conclusion text, joined_at timestamptz, added text[])
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $turn$
DECLARE
    k record;
    p text;
    rev text;
    graph jsonb;
    cancelling boolean;
    id text;
    item jsonb;
    slot jsonb;
    receipt jsonb;
    approval jsonb;
    unsigned_receipt bytea;
    spec jsonb;
    step_name text;
    step_no bigint;
    status text;
BEGIN
    SELECT task.*, v.pipeline_id, v.pipeline_revision_digest,
           r.document#>'{spec,verificationGraph,nodes}' AS graph, v.cancellation_requested_at IS NOT NULL AS cancelling
      INTO k
      FROM delivery.pipeline_runs v
      JOIN delivery.pipeline_run_tasks task ON task.tenant_id=v.tenant_id AND task.run_id=v.id
      JOIN delivery.pipeline_revisions r ON r.tenant_id=v.tenant_id AND r.id=v.pipeline_revision_id
      JOIN delivery.source_archives s ON s.tenant_id=v.tenant_id AND s.run_id=v.id AND s.input_digest=v.input_digest
     WHERE v.tenant_id=guard->>'tenantId' AND v.id=guard->>'runId'
       AND v.state='VERIFYING' AND v.stage='VERIFY' AND v.input_digest=guard->>'inputDigest'
       AND v.resource_version=(guard->>'version')::bigint
       AND (v.cancellation_requested_at IS NOT NULL)=(guard->>'cancelling')::boolean
       AND r.content_digest=guard->>'revision' AND r.content_digest=v.pipeline_revision_digest
       AND r.document#>>'{spec,verificationProfile}'='GO_1_26_OFFLINE_DAG_V1'
       AND s.archive_digest=guard->>'source' AND s.archive_bytes=(guard->>'bytes')::bigint
       AND s.expanded_bytes=(guard->>'expanded')::bigint AND s.path_count=(guard->>'paths')::bigint
       AND task.stage='VERIFY' AND task.status='INTENT' AND task.command_id=guard->>'commandId'
       AND task.runner_set<>'' AND task.runner_set=guard->>'runnerSet'
       AND task.created_at=(guard->>'startedAt')::timestamptz
       AND task.lease_owner=guard->>'worker' AND task.fencing_token=(guard->>'fence')::bigint
     FOR UPDATE OF v,task;
    IF NOT FOUND OR k.lease_expires_at IS NULL OR k.lease_expires_at<=clock_timestamp() THEN
        RAISE EXCEPTION USING ERRCODE='MX412', MESSAGE='verification lease is stale';
    END IF;
    p:=k.pipeline_id; rev:=k.pipeline_revision_digest; graph:=k.graph; cancelling:=k.cancelling;
    nodes:=coalesce(k.verification_nodes,'{}'::jsonb);
    conclusion:=k.verification_verdict;
    joined_at:=k.verification_joined_at;
    added:=ARRAY[]::text[];
    IF settled IS NOT NULL THEN
        id:=settled->>'id';
        SELECT value INTO spec FROM jsonb_array_elements(graph)
         WHERE coalesce(value->>'nodeId',value#>>'{task,id}')=id;
        IF NOT FOUND THEN
            RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='node missing from admitted graph';
        END IF;
        step_name:=spec#>>'{task,id}';
        step_no:=CASE step_name WHEN 'GO_TEST' THEN 1 WHEN 'GO_VET' THEN 2 WHEN 'SOURCE_FILE_SIZE' THEN 4 END;
        slot:=nodes->id;
        item:=settled->'observation';
        receipt:=item->'receipt';
        approval:=slot->'approval';
        IF slot IS NULL OR item IS NULL OR octet_length(item::text)>16384
           OR (slot ? 'observation' AND slot->'observation'<>item) THEN
            RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='unknown or conflicting node observation';
        END IF;
        IF NOT slot ? 'observation' THEN
            IF item->>'state'='TERMINAL' THEN
                -- Bind the exact outcome to the independent gateway approval,
                -- including the ordinal of this task in the source catalog.
                unsigned_receipt:=delivery.verification_fields(
                    'matrix-devops-build-receipt-v1',k.tenant_id,k.run_id,slot->>'commandId',
                    k.input_digest,guard->>'source',receipt->>'pipelineRevisionId',rev,
                    receipt->>'executorId',receipt->>'executorProfile',receipt->>'toolchainImageDigest',
                    receipt->>'conclusion',receipt#>>'{node,planDigest}',step_name)
                    || int8send(1::bigint)
                    || CASE WHEN step_no=4 THEN delivery.verification_fields(
                            id,spec#>>'{script,scriptDigest}',spec#>>'{script,fileSet}')
                            || int8send((spec#>>'{script,maxFileKiB}')::bigint)
                       ELSE ''::bytea END
                    || int8send(step_no) || delivery.verification_fields(step_name,receipt->>'conclusion');
            END IF;
            IF conclusion IS NOT NULL OR (CASE item->>'state'
              WHEN 'TERMINAL' THEN NOT coalesce(
                receipt->>'commandId'=slot->>'commandId' AND receipt->>'runId'=k.run_id
                AND receipt->>'tenantId'=k.tenant_id AND receipt->>'inputDigest'=k.input_digest
                AND receipt#>'{node,task}'=spec->'task' AND receipt#>>'{node,task,version}'='1'
                AND receipt#>'{node,nodeId}' IS NOT DISTINCT FROM spec->'nodeId'
                AND receipt#>'{node,script}' IS NOT DISTINCT FROM spec->'script'
                AND receipt->>'executorId'=approval->>'runnerId'
                AND receipt->>'sourceArchiveDigest'=guard->>'source'
                AND receipt->>'pipelineRevisionDigest'=rev
                AND jsonb_array_length(receipt->'steps')=1 AND receipt#>>'{steps,0,kind}'=step_name
                AND receipt#>>'{steps,0,ordinal}'=step_no::text
                AND receipt#>>'{steps,0,conclusion}'=receipt->>'conclusion'
                AND approval->>'evidenceDigest'='sha256:'||encode(sha256(unsigned_receipt),'hex')
                AND receipt->>'contentDigest'='sha256:'||encode(sha256(unsigned_receipt
                    || delivery.verification_fields(slot->>'requestDigest')
                    || int8send((approval->>'fencingToken')::bigint)
                    || delivery.verification_fields(receipt#>>'{runnerProof,publicKey}',receipt#>>'{runnerProof,signature}')),'hex')
                AND receipt#>>'{runnerProof,requestDigest}'=slot->>'requestDigest'
                AND receipt#>>'{runnerProof,fencingToken}'=approval->>'fencingToken'
                AND receipt->>'conclusion' IN ('PASSED','FAILED','CANCELLED')
                AND (receipt->>'conclusion'='CANCELLED')=(approval->>'effect'='CANCELLED'), false)
              WHEN 'CANCELLED' THEN NOT (approval IS NULL AND receipt IS NOT DISTINCT FROM 'null'::jsonb)
              ELSE true END) THEN
                RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='unapproved verification result';
            END IF;
            -- Record the first accepted outcome in the same transaction.
            -- A reservation predating node clocks has no measurable interval.
            nodes:=jsonb_set(nodes,ARRAY[id,'observation'],item);
            IF slot ? 'reservedAt' THEN
                nodes:=jsonb_set(nodes,ARRAY[id,'settledAt'],
                    to_jsonb(to_char(clock_timestamp() AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"')));
            END IF;
            UPDATE delivery.pipeline_run_tasks SET verification_nodes=nodes
             WHERE tenant_id=k.tenant_id AND command_id=k.command_id;
        END IF;
    END IF;
    IF conclusion IS NOT NULL THEN
        RETURN NEXT; RETURN;
    END IF;
    IF candidates IS NOT NULL AND jsonb_array_length(candidates)>0 THEN
        IF cancelling OR verdict IS NOT NULL OR jsonb_array_length(candidates)>jsonb_array_length(graph) THEN
            RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='invalid verification reservation';
        END IF;
        -- Serialize with pool resize, pause and mainline lease acquisition.
        PERFORM 1 FROM delivery.executor_assignments a
          JOIN delivery.executor_registrations e USING(tenant_id,executor_id)
          JOIN delivery.executor_pools pool USING(tenant_id,connection_id,principal)
         WHERE a.tenant_id=k.tenant_id AND a.pipeline_id=p AND a.revision_digest=rev
           AND pool.runner_set=k.runner_set AND NOT pool.paused AND NOT a.paused
           AND NOT EXISTS (SELECT FROM delivery.executor_assignments b
               WHERE b.tenant_id=a.tenant_id AND b.pipeline_id=p AND b.revision_digest=rev AND b.version>a.version)
         FOR UPDATE OF pool;
        IF NOT FOUND OR clock_timestamp() >= k.created_at+interval '20 minutes' THEN RETURN NEXT; RETURN; END IF;
        FOR item IN SELECT value FROM jsonb_array_elements(candidates) LOOP
            id:=item->>'id';
            SELECT value INTO spec FROM jsonb_array_elements(graph)
             WHERE coalesce(value->>'nodeId',value#>>'{task,id}')=id;
            step_name:=spec#>>'{task,id}';
            IF spec IS NULL OR nodes ? id OR NOT coalesce(
                 (step_name IN ('GO_TEST','GO_VET') AND NOT spec ?| ARRAY['nodeId','script']) OR
                 (step_name='SOURCE_FILE_SIZE' AND spec->>'nodeId' COLLATE "C" ~ '^script-[1-4]$'
                   AND spec#>>'{script,fileSet}' IN ('ALL','GO') AND (spec#>>'{script,maxFileKiB}')::bigint BETWEEN 1 AND 524288
                   AND spec#>>'{script,scriptDigest}' ~ '^sha256:[0-9a-f]{64}$'), false)
               OR spec#>>'{task,version}' IS DISTINCT FROM '1'
               OR (item->>'requestDigest' ~ '^sha256:[0-9a-f]{64}$') IS NOT TRUE
               OR EXISTS (SELECT FROM jsonb_array_elements_text(spec->'needs') need
                  WHERE nodes->need->'observation'->'receipt'->>'conclusion' IS DISTINCT FROM 'PASSED') THEN
                RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='node is not ready';
            END IF;
            EXIT WHEN nodes<>'{}'::jsonb AND NOT delivery.executor_room(k.tenant_id,p,rev,true);
            nodes:=nodes || jsonb_build_object(id,jsonb_build_object(
                'commandId',k.command_id||':'||step_name||':1'||coalesce(':'||(spec->>'nodeId'),''),
                'requestDigest',item->>'requestDigest',
                'reservedAt',to_char(clock_timestamp() AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"')));
            added:=array_append(added,id);
            UPDATE delivery.pipeline_run_tasks SET verification_nodes=nodes
             WHERE tenant_id=k.tenant_id AND command_id=k.command_id;
        END LOOP;
    END IF;
    IF verdict IS NOT NULL THEN
        IF EXISTS (SELECT FROM jsonb_each(nodes) n WHERE NOT n.value ? 'observation') THEN
            RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='unfinished verification node';
        END IF;
        SELECT CASE WHEN cancelling OR bool_or(n.value#>>'{observation,state}'='CANCELLED' OR n.value#>>'{observation,receipt,conclusion}'='CANCELLED') THEN 'CANCELLED'
                    WHEN bool_or(n.value#>>'{observation,receipt,conclusion}'='FAILED')
                        AND NOT EXISTS (SELECT FROM jsonb_array_elements(graph) spec_node
                            WHERE NOT nodes ? coalesce(spec_node->>'nodeId',spec_node#>>'{task,id}')
                              AND NOT EXISTS (SELECT FROM jsonb_array_elements_text(spec_node->'needs') need
                                  WHERE nodes->need#>>'{observation,receipt,conclusion}' IS DISTINCT FROM 'PASSED'))
                        THEN 'FAILED'
                    WHEN count(*)=jsonb_array_length(graph) AND bool_and(n.value#>>'{observation,receipt,conclusion}'='PASSED') THEN 'PASSED'
               END INTO status FROM jsonb_each(nodes) n;
        IF verdict IS DISTINCT FROM status THEN
            RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='invalid verification join';
        END IF;
        joined_at:=clock_timestamp();
        conclusion:=verdict;
        UPDATE delivery.pipeline_run_tasks SET verification_verdict=verdict, verification_joined_at=joined_at
         WHERE tenant_id=k.tenant_id AND command_id=k.command_id;
    END IF;
    IF k.lease_expires_at<=clock_timestamp() THEN
        RAISE EXCEPTION USING ERRCODE='MX412', MESSAGE='verification lease expired';
    END IF;
    RETURN NEXT;
END
$turn$;
REVOKE ALL ON FUNCTION delivery.verification_turn(jsonb,jsonb,jsonb,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION delivery.verification_turn(jsonb,jsonb,jsonb,text) TO matrix_devops_worker;

DROP FUNCTION IF EXISTS delivery.claim_check_report_task(text, integer);
CREATE OR REPLACE FUNCTION delivery.claim_check_report_task(
    requested_worker_id text,
    requested_lease_seconds integer
)
RETURNS TABLE (
    tenant_id text,
    run_id text,
    command_id text,
    input_digest text,
    stage text,
    attempt bigint,
    claim_mode text,
    fencing_token bigint,
    lease_expires_at timestamptz,
    reconciliation_attempts bigint,
    run_document jsonb,
    connection_document jsonb,
    binding_revision_document jsonb,
    pipeline_revision_document jsonb,
    build_receipt_document jsonb,
    workflow_operation_id text
)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    claimed record;
    workflow_call text;
    claimed_connection_document jsonb;
    claimed_binding_document jsonb;
    claimed_revision_document jsonb;
    claimed_build_receipt_document jsonb;
BEGIN
    SELECT internal_claim.*
      INTO claimed
      FROM delivery.claim_pipeline_run_task_internal(
            requested_worker_id,
            requested_lease_seconds,
            ARRAY['REPORT']::text[]
      ) AS internal_claim;
    IF NOT FOUND THEN
        RETURN;
    END IF;

    SELECT CASE WHEN w.operation_id IS NULL THEN source.document END,
           w.operation_id,
           binding_revision.document,
           revision.document,
           receipt.document
      INTO claimed_connection_document,
           workflow_call,
           claimed_binding_document,
           claimed_revision_document,
           claimed_build_receipt_document
      FROM delivery.pipeline_run_tasks AS task
      JOIN delivery.pipeline_runs AS run
        ON run.tenant_id = task.tenant_id
       AND run.id = task.run_id
       AND run.input_digest = task.input_digest
      JOIN delivery.repository_binding_revisions AS binding_revision
        ON binding_revision.tenant_id = run.tenant_id
       AND binding_revision.binding_id = run.repository_binding_id
       AND binding_revision.content_digest = run.repository_binding_digest
      JOIN delivery.source_connections AS source
        ON source.tenant_id = binding_revision.tenant_id
       AND source.id = binding_revision.source_connection_id
      JOIN delivery.pipeline_revisions AS revision
        ON revision.tenant_id = run.tenant_id
       AND revision.id = run.pipeline_revision_id
       AND revision.content_digest = run.pipeline_revision_digest
       AND revision.document#>>'{spec,reporterPolicy}' = 'CHANGE_CHECK_V1'
      JOIN delivery.build_receipts AS receipt
        ON receipt.tenant_id = run.tenant_id
       AND receipt.run_id = run.id
       AND receipt.input_digest = run.input_digest
       AND receipt.pipeline_revision_id = run.pipeline_revision_id
       AND receipt.pipeline_revision_digest = run.pipeline_revision_digest
       AND receipt.conclusion IN ('PASSED', 'FAILED')
      LEFT JOIN delivery.workflow_verifications w ON w.tenant_id=run.tenant_id AND w.run_id=run.id
     WHERE task.tenant_id = claimed.tenant_id
       AND task.run_id = claimed.run_id
       AND task.command_id = claimed.command_id
       AND task.stage = 'REPORT'
       AND task.attempt = claimed.attempt
       AND task.status = 'INTENT'
       AND task.lease_owner = requested_worker_id
       AND task.fencing_token = claimed.fencing_token;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE = 'Claimed check report task inputs are unavailable';
    END IF;

    RETURN QUERY SELECT
        claimed.tenant_id::text,
        claimed.run_id::text,
        claimed.command_id::text,
        claimed.input_digest::text,
        claimed.stage::text,
        claimed.attempt::bigint,
        claimed.claim_mode::text,
        claimed.fencing_token::bigint,
        claimed.lease_expires_at::timestamptz,
        claimed.reconciliation_attempts::bigint,
        claimed.run_document::jsonb,
        claimed_connection_document,
        claimed_binding_document,
        claimed_revision_document,
        claimed_build_receipt_document,
        workflow_call;
END
$function$;

REVOKE ALL ON FUNCTION delivery.claim_check_report_task(text, integer)
    FROM PUBLIC, matrix_devops_api, matrix_devops_source_fetcher,
         matrix_devops_source_observer, matrix_devops_worker,
         matrix_devops_check_reporter;
GRANT EXECUTE ON FUNCTION delivery.claim_check_report_task(text, integer)
    TO matrix_devops_check_reporter;

CREATE OR REPLACE FUNCTION delivery.renew_pipeline_run_task_internal(
    requested_tenant_id text,
    requested_run_id text,
    requested_command_id text,
    requested_worker_id text,
    expected_fencing_token bigint,
    requested_lease_seconds integer,
    requested_stage text
)
RETURNS timestamptz
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    renewed_expires_at timestamptz(6);
BEGIN
    IF requested_tenant_id IS NULL
       OR requested_tenant_id COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR requested_run_id IS NULL
       OR requested_run_id COLLATE "C" !~ '^pipeline-run-[0-9a-f]{48}$'
       OR requested_command_id IS NULL
       OR requested_command_id COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR requested_worker_id IS NULL
       OR requested_worker_id COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR expected_fencing_token IS NULL
       OR expected_fencing_token NOT BETWEEN 1 AND 9007199254740991
       OR requested_lease_seconds IS NULL
       OR requested_lease_seconds NOT BETWEEN 1 AND 300
       OR requested_stage NOT IN ('FETCH', 'VERIFY', 'REPORT') THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE = 'PipelineRun task renewal parameters are invalid';
    END IF;

    UPDATE delivery.pipeline_run_tasks AS task
       SET lease_expires_at = greatest(
                task.lease_expires_at,
                transaction_timestamp()
                    + make_interval(secs => requested_lease_seconds)
           ),
           updated_at = transaction_timestamp()
     WHERE task.tenant_id = requested_tenant_id
       AND task.run_id = requested_run_id
       AND task.command_id = requested_command_id
       AND task.status = 'INTENT'
       AND task.lease_owner = requested_worker_id
       AND task.fencing_token = expected_fencing_token
       AND task.lease_expires_at > clock_timestamp()
       AND task.stage = requested_stage
    RETURNING task.lease_expires_at INTO renewed_expires_at;
    IF renewed_expires_at IS NULL THEN
        RAISE EXCEPTION USING
            ERRCODE = 'MX412',
            MESSAGE = 'PipelineRun task lease or fencing token is stale';
    END IF;
    RETURN renewed_expires_at;
END
$function$;

REVOKE ALL ON FUNCTION delivery.renew_pipeline_run_task_internal(
    text, text, text, text, bigint, integer, text
) FROM PUBLIC, matrix_devops_api, matrix_devops_source_fetcher,
       matrix_devops_source_observer, matrix_devops_worker;

DROP FUNCTION IF EXISTS delivery.renew_pipeline_run_task(
    text, text, text, text, bigint, integer
);

CREATE OR REPLACE FUNCTION delivery.renew_source_fetch_task(
    requested_tenant_id text,
    requested_run_id text,
    requested_command_id text,
    requested_worker_id text,
    expected_fencing_token bigint,
    requested_lease_seconds integer
)
RETURNS timestamptz
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
BEGIN
    IF NOT EXISTS (
        SELECT 1
          FROM delivery.pipeline_run_tasks AS task
         WHERE task.tenant_id = requested_tenant_id
           AND task.run_id = requested_run_id
           AND task.command_id = requested_command_id
           AND task.stage = 'FETCH'
           AND task.status = 'INTENT'
           AND task.lease_owner = requested_worker_id
           AND task.fencing_token = expected_fencing_token
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = 'MX412',
            MESSAGE = 'source fetch task lease or fencing token is stale';
    END IF;
    RETURN delivery.renew_pipeline_run_task_internal(
        requested_tenant_id,
        requested_run_id,
        requested_command_id,
        requested_worker_id,
        expected_fencing_token,
        requested_lease_seconds,
        'FETCH'
    );
END
$function$;

REVOKE ALL ON FUNCTION delivery.renew_source_fetch_task(
    text, text, text, text, bigint, integer
) FROM PUBLIC, matrix_devops_api, matrix_devops_source_observer,
       matrix_devops_worker;
GRANT EXECUTE ON FUNCTION delivery.renew_source_fetch_task(
    text, text, text, text, bigint, integer
) TO matrix_devops_source_fetcher;

CREATE OR REPLACE FUNCTION delivery.renew_build_task(
    requested_tenant_id text,
    requested_run_id text,
    requested_command_id text,
    requested_worker_id text,
    expected_fencing_token bigint,
    requested_lease_seconds integer
)
RETURNS timestamptz
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
BEGIN
    IF NOT EXISTS (
        SELECT 1
          FROM delivery.pipeline_run_tasks AS task
         WHERE task.tenant_id = requested_tenant_id
           AND task.run_id = requested_run_id
           AND task.command_id = requested_command_id
           AND task.stage = 'VERIFY'
           AND task.status = 'INTENT'
           AND task.lease_owner = requested_worker_id
           AND task.fencing_token = expected_fencing_token
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = 'MX412',
            MESSAGE = 'build task lease or fencing token is stale';
    END IF;
    RETURN delivery.renew_pipeline_run_task_internal(
        requested_tenant_id,
        requested_run_id,
        requested_command_id,
        requested_worker_id,
        expected_fencing_token,
        requested_lease_seconds,
        'VERIFY'
    );
END
$function$;

REVOKE ALL ON FUNCTION delivery.renew_build_task(
    text, text, text, text, bigint, integer
) FROM PUBLIC, matrix_devops_api, matrix_devops_source_fetcher,
       matrix_devops_source_observer;
GRANT EXECUTE ON FUNCTION delivery.renew_build_task(
    text, text, text, text, bigint, integer
) TO matrix_devops_worker;

CREATE OR REPLACE FUNCTION delivery.append_build_logs(
    requested_tenant_id text,
    requested_run_id text,
    requested_command_id text,
    requested_worker_id text,
    expected_fencing_token bigint,
    submitted_batch jsonb
)
RETURNS bigint
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    current_task record;
    existing_log record;
    previous_log record;
    node_command text;
    instance_id text;
    cursor_base bigint := 0;
    has_previous boolean;
    batch_step_ordinal bigint;
    batch_step_kind text;
    previous_native_bytes bigint;
    previous_normalized_bytes bigint;
    previous_sequence bigint;
    next_native_bytes bigint;
    next_normalized_bytes bigint;
    next_sequence bigint;
    submitted_chunk_count bigint;
    chunk_record record;
    chunk_sequence bigint;
    chunk_content text;
    expected_execution_id text;
    expected_chunk_digest text;
    expected_batch_material bytea;
    expected_batch_digest text;
    normalized_delta bigint := 0;
BEGIN
    IF requested_tenant_id IS NULL
       OR requested_tenant_id COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR requested_run_id IS NULL
       OR requested_run_id COLLATE "C" !~ '^pipeline-run-[0-9a-f]{48}$'
       OR requested_command_id IS NULL
       OR requested_command_id COLLATE "C"
            !~ '^pipeline-run-[0-9a-f]{48}:verify:([1-9]|[1-9][0-9]|100)$'
       OR split_part(requested_command_id, ':', 1) <> requested_run_id
       OR requested_worker_id IS NULL
       OR requested_worker_id COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR expected_fencing_token IS NULL
       OR expected_fencing_token NOT BETWEEN 1 AND 9007199254740991
       OR jsonb_typeof(submitted_batch) IS DISTINCT FROM 'object'
       OR NOT (submitted_batch ?& ARRAY[
            'executionId', 'step', 'previous', 'next', 'chunks', 'contentDigest'
       ])
       OR (submitted_batch - ARRAY[
            'executionId', 'step', 'previous', 'next', 'chunks', 'contentDigest'
       ]) <> '{}'::jsonb
       OR jsonb_typeof(submitted_batch->'executionId') IS DISTINCT FROM 'string'
       OR jsonb_typeof(submitted_batch->'step') IS DISTINCT FROM 'object'
       OR NOT (submitted_batch->'step' ?& ARRAY['ordinal', 'kind'])
       OR ((submitted_batch->'step') - ARRAY['ordinal', 'kind']) <> '{}'::jsonb
       OR jsonb_typeof(submitted_batch#>'{step,ordinal}') IS DISTINCT FROM 'number'
       OR NOT pg_input_is_valid(
            COALESCE(submitted_batch#>>'{step,ordinal}', ''), 'bigint'
       )
       OR jsonb_typeof(submitted_batch#>'{step,kind}') IS DISTINCT FROM 'string'
       OR jsonb_typeof(submitted_batch->'previous') IS DISTINCT FROM 'object'
       OR NOT (submitted_batch->'previous' ?& ARRAY[
            'nativeBytes', 'normalizedBytes', 'lastSequence'
       ])
       OR ((submitted_batch->'previous') - ARRAY[
            'nativeBytes', 'normalizedBytes', 'lastSequence'
       ]) <> '{}'::jsonb
       OR jsonb_typeof(submitted_batch#>'{previous,nativeBytes}')
            IS DISTINCT FROM 'number'
       OR NOT pg_input_is_valid(
            COALESCE(submitted_batch#>>'{previous,nativeBytes}', ''), 'bigint'
       )
       OR jsonb_typeof(submitted_batch#>'{previous,normalizedBytes}')
            IS DISTINCT FROM 'number'
       OR NOT pg_input_is_valid(
            COALESCE(submitted_batch#>>'{previous,normalizedBytes}', ''), 'bigint'
       )
       OR jsonb_typeof(submitted_batch#>'{previous,lastSequence}')
            IS DISTINCT FROM 'number'
       OR NOT pg_input_is_valid(
            COALESCE(submitted_batch#>>'{previous,lastSequence}', ''), 'bigint'
       )
       OR jsonb_typeof(submitted_batch->'next') IS DISTINCT FROM 'object'
       OR NOT (submitted_batch->'next' ?& ARRAY[
            'nativeBytes', 'normalizedBytes', 'lastSequence'
       ])
       OR ((submitted_batch->'next') - ARRAY[
            'nativeBytes', 'normalizedBytes', 'lastSequence'
       ]) <> '{}'::jsonb
       OR jsonb_typeof(submitted_batch#>'{next,nativeBytes}')
            IS DISTINCT FROM 'number'
       OR NOT pg_input_is_valid(
            COALESCE(submitted_batch#>>'{next,nativeBytes}', ''), 'bigint'
       )
       OR jsonb_typeof(submitted_batch#>'{next,normalizedBytes}')
            IS DISTINCT FROM 'number'
       OR NOT pg_input_is_valid(
            COALESCE(submitted_batch#>>'{next,normalizedBytes}', ''), 'bigint'
       )
       OR jsonb_typeof(submitted_batch#>'{next,lastSequence}')
            IS DISTINCT FROM 'number'
       OR NOT pg_input_is_valid(
            COALESCE(submitted_batch#>>'{next,lastSequence}', ''), 'bigint'
       )
       OR jsonb_typeof(submitted_batch->'chunks') IS DISTINCT FROM 'array'
       OR jsonb_typeof(submitted_batch->'contentDigest') IS DISTINCT FROM 'string'
       OR COALESCE(submitted_batch->>'contentDigest', '') COLLATE "C"
            !~ '^sha256:[0-9a-f]{64}$' THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE = 'build log batch is invalid';
    END IF;

    batch_step_ordinal := (submitted_batch#>>'{step,ordinal}')::bigint;
    batch_step_kind := submitted_batch#>>'{step,kind}';
    previous_native_bytes :=
        (submitted_batch#>>'{previous,nativeBytes}')::bigint;
    previous_normalized_bytes :=
        (submitted_batch#>>'{previous,normalizedBytes}')::bigint;
    previous_sequence :=
        (submitted_batch#>>'{previous,lastSequence}')::bigint;
    next_native_bytes := (submitted_batch#>>'{next,nativeBytes}')::bigint;
    next_normalized_bytes :=
        (submitted_batch#>>'{next,normalizedBytes}')::bigint;
    next_sequence := (submitted_batch#>>'{next,lastSequence}')::bigint;
    submitted_chunk_count := jsonb_array_length(submitted_batch->'chunks');

    IF COALESCE(submitted_batch->>'executionId', '') COLLATE "C"
            !~ '^sha256:[0-9a-f]{64}$'
       OR NOT (
            (batch_step_ordinal = 1 AND batch_step_kind = 'GO_TEST')
            OR (batch_step_ordinal = 2 AND batch_step_kind = 'GO_VET')
            OR (batch_step_ordinal = 4 AND batch_step_kind = 'SOURCE_FILE_SIZE')
       )
       OR previous_native_bytes NOT BETWEEN 0 AND 8388608
       OR previous_normalized_bytes NOT BETWEEN 0 AND 8388608
       OR previous_sequence NOT BETWEEN 0 AND 8388608
       OR next_native_bytes NOT BETWEEN 1 AND 8388608
       OR next_normalized_bytes NOT BETWEEN 1 AND 8388608
       OR next_sequence NOT BETWEEN 1 AND 8388608
       OR ((previous_native_bytes = 0) <> (previous_normalized_bytes = 0))
       OR ((previous_native_bytes = 0) <> (previous_sequence = 0))
       OR next_native_bytes <= previous_native_bytes
       OR next_normalized_bytes <= previous_normalized_bytes
       OR next_sequence <= previous_sequence
       OR submitted_chunk_count NOT BETWEEN 1 AND 1024
       OR next_sequence - previous_sequence <> submitted_chunk_count THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE = 'build log progress is invalid';
    END IF;

    SELECT task.input_digest, task.verification_nodes, task.verification_verdict,
           task.lease_expires_at, run.pipeline_revision_digest, archive.archive_digest,
           revision.document#>>'{spec,verificationProfile}' AS profile
      INTO current_task
      FROM delivery.pipeline_run_tasks AS task
      JOIN delivery.pipeline_runs AS run
        ON run.tenant_id = task.tenant_id
       AND run.id = task.run_id
       AND run.input_digest = task.input_digest
      JOIN delivery.pipeline_revisions AS revision
        ON revision.tenant_id = run.tenant_id
       AND revision.id = run.pipeline_revision_id
       AND revision.content_digest = run.pipeline_revision_digest
      JOIN delivery.source_archives AS archive
        ON archive.tenant_id = task.tenant_id
       AND archive.run_id = task.run_id
       AND archive.input_digest = task.input_digest
     WHERE task.tenant_id = requested_tenant_id
       AND task.run_id = requested_run_id
       AND task.command_id = requested_command_id
       AND task.stage = 'VERIFY'
       AND task.status = 'INTENT'
       AND task.lease_owner = requested_worker_id
       AND task.fencing_token = expected_fencing_token
       AND task.lease_expires_at > transaction_timestamp()
       AND run.state = 'VERIFYING'
       AND run.stage = 'VERIFY'
     FOR UPDATE OF task;
    IF NOT FOUND OR current_task.lease_expires_at <= clock_timestamp() THEN
        RAISE EXCEPTION USING
            ERRCODE = 'MX412',
            MESSAGE = 'build log lease or fencing token is stale';
    END IF;

    IF current_task.profile = 'GO_1_26_OFFLINE_DAG_V1' THEN
        -- A step kind may name several slots. Identify the reservation by
        -- the same execution identity that authenticates this batch.
        SELECT n.key,n.value->>'commandId' INTO instance_id,node_command
          FROM jsonb_each(current_task.verification_nodes) n
         WHERE n.value->>'commandId'=requested_command_id||':'||batch_step_kind||':1'||
               CASE WHEN batch_step_ordinal=4 THEN ':'||n.key ELSE '' END
           AND CASE WHEN batch_step_ordinal=4 THEN n.key COLLATE "C" ~ '^script-[1-4]$'
                     AND submitted_batch->>'executionId'='sha256:'||encode(sha256(delivery.verification_fields(
                           'matrix-devops-build-instance-v1',requested_tenant_id,n.value->>'commandId',
                           current_task.input_digest,current_task.pipeline_revision_digest,current_task.archive_digest)),'hex')
                    ELSE n.key=batch_step_kind END;
        IF NOT FOUND OR previous_sequence <> 0 THEN
            RAISE EXCEPTION USING ERRCODE = 'MX409', MESSAGE = 'verification log has no matching reservation';
        END IF;
    ELSIF current_task.profile IS DISTINCT FROM 'GO_1_26_OFFLINE_V1' OR batch_step_ordinal=4 THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'unknown verification log profile';
    END IF;
    expected_execution_id := 'sha256:' || encode(sha256(
        CASE WHEN batch_step_ordinal=4 THEN delivery.verification_fields('matrix-devops-build-instance-v1',requested_tenant_id)
             ELSE delivery.verification_fields('matrix-devops-build-execution-v1') END
        || delivery.verification_fields(coalesce(node_command,requested_command_id),current_task.input_digest,
                                        current_task.pipeline_revision_digest,current_task.archive_digest)
    ), 'hex');
    IF submitted_batch->>'executionId' IS DISTINCT FROM expected_execution_id THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE = 'build log execution identity is invalid';
    END IF;

    expected_batch_material :=
        int8send(octet_length(convert_to(
            'matrix-devops-build-log-batch-v1', 'UTF8'
        ))::bigint)
        || convert_to('matrix-devops-build-log-batch-v1', 'UTF8')
        || int8send(octet_length(convert_to(
            expected_execution_id, 'UTF8'
        ))::bigint) || convert_to(expected_execution_id, 'UTF8')
        || int8send(batch_step_ordinal)
        || int8send(octet_length(convert_to(
            batch_step_kind, 'UTF8'
        ))::bigint) || convert_to(batch_step_kind, 'UTF8')
        || int8send(previous_native_bytes)
        || int8send(previous_normalized_bytes)
        || int8send(previous_sequence)
        || int8send(next_native_bytes)
        || int8send(next_normalized_bytes)
        || int8send(next_sequence)
        || int8send(submitted_chunk_count);

    FOR chunk_record IN
        SELECT value, ordinal
          FROM jsonb_array_elements(submitted_batch->'chunks')
               WITH ORDINALITY AS chunk(value, ordinal)
         ORDER BY ordinal
    LOOP
        IF jsonb_typeof(chunk_record.value) IS DISTINCT FROM 'object'
           OR NOT (chunk_record.value ?& ARRAY[
                'sequence', 'content', 'contentDigest'
           ])
           OR (chunk_record.value - ARRAY[
                'sequence', 'content', 'contentDigest'
           ]) <> '{}'::jsonb
           OR jsonb_typeof(chunk_record.value->'sequence')
                IS DISTINCT FROM 'number'
           OR NOT pg_input_is_valid(
                COALESCE(chunk_record.value->>'sequence', ''), 'bigint'
           )
           OR jsonb_typeof(chunk_record.value->'content')
                IS DISTINCT FROM 'string'
           OR jsonb_typeof(chunk_record.value->'contentDigest')
                IS DISTINCT FROM 'string' THEN
            RAISE EXCEPTION USING
                ERRCODE = '22023',
                MESSAGE = 'build log chunk is invalid';
        END IF;
        chunk_sequence := (chunk_record.value->>'sequence')::bigint;
        chunk_content := chunk_record.value->>'content';
        IF chunk_sequence <> previous_sequence + chunk_record.ordinal
           OR octet_length(convert_to(chunk_content, 'UTF8')) NOT BETWEEN 1 AND 65536
           OR COALESCE(chunk_record.value->>'contentDigest', '') COLLATE "C"
                !~ '^sha256:[0-9a-f]{64}$'
           OR EXISTS (
                SELECT 1
                  FROM generate_series(1, char_length(chunk_content)) AS position(index)
                 WHERE ascii(substr(chunk_content, position.index, 1))
                        BETWEEN 0 AND 8
                    OR ascii(substr(chunk_content, position.index, 1))
                        IN (11, 12)
                    OR ascii(substr(chunk_content, position.index, 1))
                        BETWEEN 14 AND 31
                    OR ascii(substr(chunk_content, position.index, 1))
                        BETWEEN 127 AND 159
           )
           OR EXISTS (
                SELECT 1
                  FROM regexp_split_to_table(chunk_content, E'\\n') AS line(value)
                 WHERE octet_length(convert_to(line.value, 'UTF8')) > 16393
                    OR (line.value <> '' AND left(line.value, 9) NOT IN (
                        '[stdout] ', '[stderr] '
                    ))
           ) THEN
            RAISE EXCEPTION USING
                ERRCODE = '22023',
                MESSAGE = 'build log chunk content is invalid';
        END IF;

        expected_chunk_digest := 'sha256:' || encode(sha256(
            int8send(octet_length(convert_to(
                'matrix-devops-build-log-chunk-v1', 'UTF8'
            ))::bigint)
            || convert_to('matrix-devops-build-log-chunk-v1', 'UTF8')
            || int8send(octet_length(convert_to(
                expected_execution_id, 'UTF8'
            ))::bigint) || convert_to(expected_execution_id, 'UTF8')
            || int8send(batch_step_ordinal)
            || int8send(octet_length(convert_to(
                batch_step_kind, 'UTF8'
            ))::bigint) || convert_to(batch_step_kind, 'UTF8')
            || int8send(chunk_sequence)
            || int8send(octet_length(convert_to(
                chunk_content, 'UTF8'
            ))::bigint) || convert_to(chunk_content, 'UTF8')
        ), 'hex');
        IF chunk_record.value->>'contentDigest'
                IS DISTINCT FROM expected_chunk_digest THEN
            RAISE EXCEPTION USING
                ERRCODE = '22023',
                MESSAGE = 'build log chunk digest is invalid';
        END IF;
        normalized_delta := normalized_delta +
            octet_length(convert_to(chunk_content, 'UTF8'));
        expected_batch_material := expected_batch_material
            || int8send(chunk_sequence)
            || int8send(octet_length(convert_to(
                expected_chunk_digest, 'UTF8'
            ))::bigint) || convert_to(expected_chunk_digest, 'UTF8');
    END LOOP;

    expected_batch_digest := 'sha256:' || encode(
        sha256(expected_batch_material), 'hex'
    );
    IF normalized_delta <> next_normalized_bytes - previous_normalized_bytes
       OR submitted_batch->>'contentDigest'
            IS DISTINCT FROM expected_batch_digest THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE = 'build log batch digest is invalid';
    END IF;

    SELECT log.document
      INTO existing_log
      FROM delivery.pipeline_run_logs AS log
     WHERE log.tenant_id = requested_tenant_id
       AND log.run_id = requested_run_id
       AND log.command_id = requested_command_id
       AND log.step_ordinal = batch_step_ordinal
       AND log.node_command_id IS NOT DISTINCT FROM node_command;
    IF FOUND THEN
        IF existing_log.document = submitted_batch THEN
            RETURN next_sequence;
        END IF;
        RAISE EXCEPTION USING
            ERRCODE = 'MX409',
            MESSAGE = 'build log sequence conflicts';
    END IF;

    SELECT log.step_ordinal, log.node_command_id,
           log.next_native_bytes,
           log.next_normalized_bytes,
           log.last_sequence
      INTO previous_log
      FROM delivery.pipeline_run_logs AS log
     WHERE log.tenant_id = requested_tenant_id
       AND log.run_id = requested_run_id
     ORDER BY log.last_sequence DESC
     LIMIT 1;
    has_previous := FOUND;

    IF node_command IS NOT NULL THEN
        IF current_task.verification_verdict IS NOT NULL
           OR current_task.verification_nodes->instance_id ? 'observation'
           OR (has_previous AND (previous_log.node_command_id IS NULL OR previous_log.last_sequence > 5120))
           OR EXISTS (
               SELECT FROM (SELECT count(*) AS batches, sum(l.next_native_bytes) AS native,
                                    sum(l.next_normalized_bytes) AS normalized
                              FROM delivery.pipeline_run_logs l
                             WHERE l.tenant_id=requested_tenant_id AND l.run_id=requested_run_id) totals
                WHERE totals.batches>=6 OR totals.native+next_native_bytes>8388608
                   OR totals.normalized+next_normalized_bytes>8388608
           ) THEN
            RAISE EXCEPTION USING ERRCODE = 'MX409', MESSAGE = 'verification log is closed or exceeds the run budget';
        END IF;
        IF has_previous THEN
            cursor_base := previous_log.last_sequence;
        END IF;
    ELSIF (has_previous AND (
            previous_log.node_command_id IS NOT NULL
            OR previous_native_bytes <> previous_log.next_native_bytes
            OR previous_normalized_bytes <> previous_log.next_normalized_bytes
            OR previous_sequence <> previous_log.last_sequence
            OR batch_step_ordinal <= previous_log.step_ordinal
        )) OR (NOT has_previous AND previous_sequence <> 0) THEN
        RAISE EXCEPTION USING ERRCODE = 'MX409', MESSAGE = 'build log order conflicts';
    END IF;
    IF current_task.lease_expires_at <= clock_timestamp() THEN
        RAISE EXCEPTION USING ERRCODE = 'MX412', MESSAGE = 'build log lease expired';
    END IF;

    INSERT INTO delivery.pipeline_run_logs (
        tenant_id, run_id, command_id, input_digest, execution_id,
        step_ordinal, step_kind, node_command_id,
        previous_native_bytes, previous_normalized_bytes, previous_sequence,
        next_native_bytes, next_normalized_bytes, last_sequence, chunk_count,
        content_digest, created_at, expires_at, document
    ) VALUES (
        requested_tenant_id, requested_run_id, requested_command_id,
        current_task.input_digest, expected_execution_id,
        batch_step_ordinal, batch_step_kind, node_command,
        previous_native_bytes, previous_normalized_bytes, cursor_base + previous_sequence,
        next_native_bytes, next_normalized_bytes, cursor_base + next_sequence,
        submitted_chunk_count, submitted_batch->>'contentDigest',
        transaction_timestamp(), transaction_timestamp() + interval '14 days',
        submitted_batch
    );
    RETURN next_sequence;
END
$function$;

REVOKE ALL ON FUNCTION delivery.append_build_logs(
    text, text, text, text, bigint, jsonb
) FROM PUBLIC, matrix_devops_api, matrix_devops_source_fetcher,
       matrix_devops_source_observer;
GRANT EXECUTE ON FUNCTION delivery.append_build_logs(
    text, text, text, text, bigint, jsonb
) TO matrix_devops_worker;

-- One statement snapshot for a single authorized run. No lease identity,
-- fencing token, logs or runner placement may leave the task boundary.
DROP FUNCTION IF EXISTS delivery.read_check_windows(text, text, text);
CREATE OR REPLACE FUNCTION delivery.read_check_windows(
    requested_project_id text, requested_pipeline_id text, requested_run_id text, include_node_receipts boolean
)
RETURNS TABLE (run_document jsonb, task_windows jsonb)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
    SELECT r.document, COALESCE((
        SELECT jsonb_agg(jsonb_build_object(
            'stage', t.stage, 'attempt', t.attempt,
            'startedAt', to_char(t.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
            'completedAt', to_char(t.completed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
            'reclaimed', t.fencing_token > 1,
            'snapshot', CASE WHEN a.command_id IS NOT NULL THEN jsonb_build_object(
                'headCommit',a.head_commit,'trustedBaseCommit',a.trusted_base_commit,
                'archiveDigest',a.archive_digest,'archiveBytes',a.archive_bytes,
                'expandedBytes',a.expanded_bytes,'pathCount',a.path_count,
                'mergeBase',r.document#>>'{mergeTrial,mergeBase}'
            ) END,
            'reportConfirmed', CASE WHEN t.stage = 'REPORT' AND t.status = 'COMPLETED' AND EXISTS (
                SELECT 1 FROM delivery.check_receipts cr
                 WHERE cr.tenant_id = t.tenant_id AND cr.run_id = t.run_id
                   AND cr.command_id = t.command_id AND cr.input_digest = t.input_digest
                   AND cr.pipeline_revision_id = r.pipeline_revision_id
                   AND cr.pipeline_revision_digest = r.pipeline_revision_digest
            ) THEN true END,
            'nodeStates', CASE WHEN t.stage = 'VERIFY' THEN (
                SELECT jsonb_object_agg(n.key,
                    CASE WHEN NOT n.value ? 'observation' THEN 'RESERVED'
                         WHEN n.value#>>'{observation,state}' = 'CANCELLED' THEN 'CANCELLED'
                         ELSE n.value#>>'{observation,receipt,conclusion}' END)
                  FROM jsonb_each(t.verification_nodes) n
            ) END,
            'nodeTimings', CASE WHEN t.stage = 'VERIFY' THEN (
                SELECT jsonb_object_agg(n.key, jsonb_build_object(
                    'reservedAt',n.value->'reservedAt','settledAt',n.value->'settledAt'))
                  FROM jsonb_each(t.verification_nodes) n
                 WHERE n.value ? 'reservedAt'
                   AND (n.value ? 'settledAt' OR NOT n.value ? 'observation')
            ) END,
            'verification', CASE WHEN b.command_id IS NOT NULL THEN jsonb_build_object(
                'conclusion', b.conclusion,
                'steps', (SELECT jsonb_agg(jsonb_build_object(
                    'ordinal', step.value->'ordinal', 'kind', step.value->'kind', 'nodeId',step.value->'nodeId',
                    'conclusion', step.value->'conclusion'
                ) ORDER BY step.pos)
                  FROM jsonb_array_elements(b.document->'steps') WITH ORDINALITY step(value, pos))
            ) || CASE WHEN b.executor_id IS NULL THEN jsonb_build_object('waves',b.document->'waves')
                      ELSE '{}'::jsonb END END
        ) || CASE WHEN include_node_receipts AND t.stage = 'VERIFY' THEN jsonb_build_object(
            -- Only the accepted command can vouch for this run. The API
            -- receives identifiers and predicates, never signature bytes.
            'origin', CASE WHEN b.command_id IS NOT NULL THEN jsonb_build_object(
                'build',b.content_digest,'archive',b.source_archive_digest,
                'check',coalesce(cr.content_digest,''),
                'graph',b.executor_id IS NULL,
                'bound',coalesce(cr.build_receipt_digest=b.content_digest
                    AND cr.repository_binding_id=r.repository_binding_id
                    AND cr.repository_binding_digest=r.repository_binding_digest
                    AND cr.head_commit=r.document#>>'{input,change,headCommit}'
                    AND cr.pipeline_revision_id=r.pipeline_revision_id
                    AND cr.pipeline_revision_digest=r.pipeline_revision_digest,false),
                'signed',CASE WHEN b.executor_id IS NOT NULL THEN coalesce(
                    t.runner_set<>'' AND b.executor_id=ANY(string_to_array(t.runner_set,','))
                    AND length(b.document#>>'{runnerProof,signature}')>0,false)
                ELSE coalesce((SELECT count(*)=jsonb_array_length(b.document->'steps')
                        AND bool_and(coalesce(n.value#>>'{observation,state}'='TERMINAL'
                            AND length(n.value#>>'{observation,receipt,runnerProof,signature}')>0
                            AND n.value#>>'{observation,receipt,runnerProof,requestDigest}'=n.value->>'requestDigest',false))
                    FROM jsonb_each(t.verification_nodes) n),false) END)
            END,
            -- Return only the public identifiers of a command's accepted
            -- terminal node. Never expose the raw observation or approval.
            'nodeReceipts', (
                SELECT jsonb_object_agg(n.key, CASE WHEN
                    v->>'tenantId'=t.tenant_id AND v->>'runId'=t.run_id AND v->>'inputDigest'=t.input_digest
                    AND v->>'commandId'=n.value->>'commandId'
                    AND v->>'pipelineRevisionId'=r.pipeline_revision_id
                    AND v->>'pipelineRevisionDigest'=r.pipeline_revision_digest
                    THEN jsonb_build_object(
                        'nodeId',v#>'{node,nodeId}', 'task',jsonb_build_object('id',v#>'{node,task,id}','version',v#>'{node,task,version}'),
                        'planDigest',v#>'{node,planDigest}', 'toolchainImageDigest',v->'toolchainImageDigest',
                        'sourceArchiveDigest',v->'sourceArchiveDigest', 'contentDigest',v->'contentDigest')
                    END)
                  FROM jsonb_each(t.verification_nodes) n
                  CROSS JOIN LATERAL (SELECT n.value#>'{observation,receipt}' AS v) accepted
                 WHERE n.value#>>'{observation,state}'='TERMINAL' AND v->>'conclusion' IN ('PASSED','FAILED')
            )
        ) ELSE '{}'::jsonb END ORDER BY t.created_at, t.stage, t.attempt)
          FROM delivery.pipeline_run_tasks t
          LEFT JOIN delivery.source_archives a
            ON t.stage = 'FETCH' AND t.status = 'COMPLETED'
           AND a.tenant_id = t.tenant_id AND a.run_id = t.run_id
           AND a.input_digest = t.input_digest AND a.command_id = t.command_id
          LEFT JOIN delivery.build_receipts b
            ON t.stage = 'VERIFY' AND t.status = 'COMPLETED'
           AND b.tenant_id = t.tenant_id AND b.run_id = t.run_id
           AND b.input_digest = t.input_digest AND b.command_id = t.command_id
           AND b.pipeline_revision_id = r.pipeline_revision_id
           AND b.pipeline_revision_digest = r.pipeline_revision_digest
          LEFT JOIN delivery.check_receipts cr
            ON include_node_receipts AND b.command_id IS NOT NULL AND cr.tenant_id = r.tenant_id
           AND cr.run_id = r.id AND cr.input_digest = r.input_digest
         WHERE t.tenant_id = r.tenant_id AND t.run_id = r.id AND t.input_digest = r.input_digest
    ), '[]'::jsonb)
      FROM delivery.pipeline_runs r
     WHERE r.tenant_id = delivery.current_tenant_id()
       AND r.project_id = requested_project_id AND r.pipeline_id = requested_pipeline_id
       AND r.id = requested_run_id
$function$;
REVOKE ALL ON FUNCTION delivery.read_check_windows(text, text, text, boolean)
    FROM PUBLIC, matrix_devops_worker, matrix_devops_check_reporter,
         matrix_devops_source_fetcher, matrix_devops_source_observer;
GRANT EXECUTE ON FUNCTION delivery.read_check_windows(text, text, text, boolean) TO matrix_devops_api;

-- Terminal events and run/task state commit atomically. Match receipts
-- rather than a high timestamp: an earlier transaction may commit late.
CREATE OR REPLACE FUNCTION delivery.project_check_history()
RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    previous_context text := current_setting('matrix.devops_tenant_id',true);
    entry record;
    inserted integer := 0;
BEGIN
    IF NOT pg_try_advisory_xact_lock(144859246, 1) THEN
        RETURN 0;
    END IF;
    FOR entry IN
        SELECT e.tenant_id, e.event_id, e.created_at, e.document,
               r.id, r.project_id, r.pipeline_id
          FROM delivery.audit_outbox e
          JOIN delivery.pipeline_runs r
            ON r.tenant_id = e.tenant_id AND r.id = e.document#>>'{target,id}'
         WHERE e.document->>'action' = 'devops.pipeline-run.completed'
           AND NOT EXISTS (SELECT 1 FROM delivery.check_history h
                            WHERE h.tenant_id=e.tenant_id AND h.event_id=e.event_id)
           AND e.operation_id = r.id || ':terminal:' || r.resource_version::text
           AND e.event_id = 'audit-' || encode(sha256(convert_to('matrix-devops-audit-event-v1','UTF8')
               || decode('00','hex') || convert_to(e.operation_id,'UTF8')), 'hex')
           AND e.document->>'apiVersion' = 'audit.matrix.xiak.com/v1'
           AND e.document->>'kind' = 'AuditEvent'
           AND e.document->>'operationId' = e.operation_id
           AND e.document->>'eventId' = e.event_id
           AND e.document->>'tenantId' = e.tenant_id
           AND e.document#>>'{target,kind}' = 'PIPELINE_RUN'
           AND e.document->>'result' = 'SUCCEEDED'
           AND e.document->>'outcome' = r.state
           AND e.document->>'reason' = r.reason
           AND e.document->>'requestDigest' = r.input_digest
           AND r.completed_at = e.created_at
           AND CASE WHEN pg_input_is_valid(e.document->>'occurredAt','timestamptz')
                    THEN (e.document->>'occurredAt')::timestamptz = r.completed_at ELSE false END
         ORDER BY e.created_at, e.tenant_id, e.event_id
         LIMIT 16
    LOOP
        PERFORM set_config('matrix.devops_tenant_id',entry.tenant_id,true);
        INSERT INTO delivery.check_history (
            tenant_id,event_id,run_id,source_digest,received_at,processed_at,task_windows
        )
        SELECT entry.tenant_id,entry.event_id,entry.id,
               sha256(convert_to(jsonb_build_array(entry.document,w.run_document,w.task_windows)::text,'UTF8')),
               entry.created_at,clock_timestamp(),w.task_windows
          FROM delivery.read_check_windows(entry.project_id,entry.pipeline_id,entry.id,false) w
        ON CONFLICT DO NOTHING;
        IF FOUND THEN
            inserted := inserted + 1;
        END IF;
    END LOOP;
    -- Reserve at least half a batch for later delivery events even under
    -- sustained check traffic. Never advance past gaps with a high timestamp.
    WITH projected AS (
        INSERT INTO delivery.stage_history (
            tenant_id,pipeline_id,run_id,version,phase,source_digest,received_at,processed_at
        )
        SELECT h.tenant_id,h.pipeline_id,h.run_id,h.version,h.phase,
               sha256(convert_to(jsonb_build_array(h.document,h.receipt)::text,'UTF8')),
               h.recorded_at,clock_timestamp()
          FROM delivery.mainline_history h
         WHERE NOT EXISTS (SELECT FROM delivery.stage_history s
                            WHERE (s.tenant_id,s.pipeline_id,s.run_id,s.version)=
                                  (h.tenant_id,h.pipeline_id,h.run_id,h.version))
         ORDER BY h.recorded_at,h.tenant_id,h.pipeline_id,h.run_id,h.version
         LIMIT (32-inserted)
        ON CONFLICT DO NOTHING
        RETURNING 1
    )
    SELECT inserted+count(*) INTO inserted FROM projected;
    PERFORM set_config('matrix.devops_tenant_id',COALESCE(previous_context,''),true);
    RETURN inserted;
END
$function$;
REVOKE ALL ON FUNCTION delivery.project_check_history()
    FROM PUBLIC, matrix_devops_api, matrix_devops_check_reporter,
         matrix_devops_source_fetcher, matrix_devops_source_observer;
GRANT EXECUTE ON FUNCTION delivery.project_check_history() TO matrix_devops_worker;

-- The web role has no direct access to receipts or audit documents.
CREATE OR REPLACE FUNCTION delivery.read_check_history(requested_runs text[])
RETURNS TABLE (run_document jsonb, task_windows jsonb, event_id text,
               received_at timestamptz, processed_at timestamptz, conflict boolean)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
    SELECT r.document,COALESCE(h.task_windows,'[]'::jsonb),COALESCE(h.event_id,''),
           h.received_at,h.processed_at,
           h.event_id IS NOT NULL AND (
               h.schema_version <> 1 OR e.created_at IS DISTINCT FROM h.received_at
               OR h.source_digest IS DISTINCT FROM
                  sha256(convert_to(jsonb_build_array(e.document,r.document,h.task_windows)::text,'UTF8'))
           )
      FROM delivery.pipeline_runs r
      LEFT JOIN delivery.check_history h ON h.tenant_id=r.tenant_id AND h.run_id=r.id
      LEFT JOIN delivery.audit_outbox e ON e.tenant_id=h.tenant_id AND e.event_id=h.event_id
     WHERE r.tenant_id=delivery.current_tenant_id()
       AND cardinality(requested_runs) BETWEEN 1 AND 64
       AND r.id=ANY(requested_runs) AND r.completed_at IS NOT NULL
     ORDER BY r.created_at DESC,r.id DESC
$function$;
REVOKE ALL ON FUNCTION delivery.read_check_history(text[])
    FROM PUBLIC, matrix_devops_worker, matrix_devops_check_reporter,
         matrix_devops_source_fetcher, matrix_devops_source_observer;
GRANT EXECUTE ON FUNCTION delivery.read_check_history(text[]) TO matrix_devops_api;

-- Use the authoritative version sequence as denominator. A missing row
-- stays visible as a gap even if a later observation has already arrived.
CREATE OR REPLACE FUNCTION delivery.read_stage_history(requested_runs text[])
RETURNS TABLE (pipeline_id text, run_id text, version bigint, source_digest text,
               received_at timestamptz, processed_at timestamptz, conflict boolean)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
    SELECT h.pipeline_id,h.run_id,h.version,
           COALESCE('sha256:'||encode(s.source_digest,'hex'),''),
           h.recorded_at,s.processed_at,
           s.version IS NOT NULL AND (
               s.received_at<>h.recorded_at OR s.phase<>h.phase OR
               s.source_digest<>sha256(convert_to(jsonb_build_array(h.document,h.receipt)::text,'UTF8'))
           )
      FROM delivery.mainline_history h
      LEFT JOIN delivery.stage_history s USING (tenant_id,pipeline_id,run_id,version)
     WHERE h.tenant_id=delivery.current_tenant_id()
       AND cardinality(requested_runs) BETWEEN 1 AND 64
       AND h.run_id=ANY(requested_runs)
$function$;
REVOKE ALL ON FUNCTION delivery.read_stage_history(text[])
    FROM PUBLIC, matrix_devops_worker, matrix_devops_check_reporter,
         matrix_devops_source_fetcher, matrix_devops_source_observer;
GRANT EXECUTE ON FUNCTION delivery.read_stage_history(text[]) TO matrix_devops_api;

CREATE OR REPLACE FUNCTION delivery.read_pipeline_run_logs(
    requested_run_id text,
    requested_after_sequence bigint,
    submitted_operation jsonb,
    submitted_audit_event jsonb
)
RETURNS TABLE (page_document jsonb)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    effective_tenant_id text;
    effective_now timestamptz(6);
    requested_by_kind text;
    requested_by_id text;
    expected_request_digest text;
    expected_operation_id text;
    expected_event_id text;
    selected_node jsonb := submitted_operation->'node';
    selected_key text := coalesce(selected_node->>'nodeId',selected_node->>'task');
    follow_node boolean := submitted_operation ? 'followNode';
    node_closed boolean;
    selected_command_id text;
    selected_chunks jsonb;
    selected_next_sequence bigint;
    selected_has_more boolean;
    selected_truncated boolean;
    operation_inserted integer;
    event_inserted integer;
BEGIN
    effective_tenant_id := delivery.current_tenant_id();
    effective_now := transaction_timestamp();

    IF requested_run_id IS NULL
       OR requested_run_id COLLATE "C" !~ '^pipeline-run-[0-9a-f]{48}$'
       OR requested_after_sequence IS NULL
       OR requested_after_sequence NOT BETWEEN 0 AND 8388608
       OR jsonb_typeof(submitted_operation) IS DISTINCT FROM 'object'
       OR NOT (submitted_operation ?& ARRAY[
            'schemaVersion', 'id', 'tenantId', 'kind', 'runId',
            'requestedBy', 'iamDecisionId', 'iamAction', 'iamResource',
            'afterSequence', 'requestDigest', 'target', 'requestId',
            'correlationId', 'createdAt'
       ])
       OR (submitted_operation - ARRAY[
            'schemaVersion', 'id', 'tenantId', 'kind', 'runId', 'node', 'followNode',
            'requestedBy', 'iamDecisionId', 'iamAction', 'iamResource',
            'afterSequence', 'requestDigest', 'target', 'requestId',
            'correlationId', 'traceparent', 'createdAt'
       ]) <> '{}'::jsonb
       OR jsonb_typeof(submitted_operation->'requestedBy')
            IS DISTINCT FROM 'object'
       OR NOT (submitted_operation->'requestedBy' ?& ARRAY['kind', 'id'])
       OR ((submitted_operation->'requestedBy') - ARRAY['kind', 'id'])
            <> '{}'::jsonb
       OR jsonb_typeof(submitted_operation->'iamResource')
            IS DISTINCT FROM 'object'
       OR NOT (submitted_operation->'iamResource' ?& ARRAY['kind', 'id'])
       OR ((submitted_operation->'iamResource') - ARRAY['kind', 'id'])
            <> '{}'::jsonb
       OR jsonb_typeof(submitted_operation->'target')
            IS DISTINCT FROM 'object'
       OR NOT (submitted_operation->'target' ?& ARRAY['kind', 'id'])
       OR ((submitted_operation->'target') - ARRAY['kind', 'id'])
            <> '{}'::jsonb
       OR jsonb_typeof(submitted_operation->'schemaVersion')
            IS DISTINCT FROM 'string'
       OR jsonb_typeof(submitted_operation->'id') IS DISTINCT FROM 'string'
       OR jsonb_typeof(submitted_operation->'tenantId') IS DISTINCT FROM 'string'
       OR jsonb_typeof(submitted_operation->'kind') IS DISTINCT FROM 'string'
       OR jsonb_typeof(submitted_operation->'runId') IS DISTINCT FROM 'string'
       OR jsonb_typeof(submitted_operation#>'{requestedBy,kind}')
            IS DISTINCT FROM 'string'
       OR jsonb_typeof(submitted_operation#>'{requestedBy,id}')
            IS DISTINCT FROM 'string'
       OR jsonb_typeof(submitted_operation->'iamDecisionId')
            IS DISTINCT FROM 'string'
       OR jsonb_typeof(submitted_operation->'iamAction')
            IS DISTINCT FROM 'string'
       OR jsonb_typeof(submitted_operation#>'{iamResource,kind}')
            IS DISTINCT FROM 'string'
       OR jsonb_typeof(submitted_operation#>'{iamResource,id}')
            IS DISTINCT FROM 'string'
       OR jsonb_typeof(submitted_operation->'afterSequence')
            IS DISTINCT FROM 'number'
       OR NOT pg_input_is_valid(
            COALESCE(submitted_operation->>'afterSequence', ''), 'bigint'
       )
       OR jsonb_typeof(submitted_operation->'requestDigest')
            IS DISTINCT FROM 'string'
       OR jsonb_typeof(submitted_operation#>'{target,kind}')
            IS DISTINCT FROM 'string'
       OR jsonb_typeof(submitted_operation#>'{target,id}')
            IS DISTINCT FROM 'string'
       OR jsonb_typeof(submitted_operation->'requestId')
            IS DISTINCT FROM 'string'
       OR jsonb_typeof(submitted_operation->'correlationId')
            IS DISTINCT FROM 'string'
       OR jsonb_typeof(submitted_operation->'createdAt')
            IS DISTINCT FROM 'string'
       OR (submitted_operation ? 'traceparent'
            AND jsonb_typeof(submitted_operation->'traceparent')
                IS DISTINCT FROM 'string') THEN
        RAISE EXCEPTION USING ERRCODE = '22023',
            MESSAGE = 'PipelineRun log read Operation is invalid';
    END IF;

    IF follow_node AND (selected_node IS NULL OR submitted_operation->'followNode' IS DISTINCT FROM 'true'::jsonb) THEN
        RAISE EXCEPTION USING ERRCODE = '22023',
            MESSAGE = 'PipelineRun log follow requires one node';
    END IF;

    IF selected_node IS NOT NULL AND (
        jsonb_typeof(selected_node) IS DISTINCT FROM 'object'
        OR NOT coalesce(CASE WHEN selected_node ? 'nodeId'
             THEN selected_node->>'task'='SOURCE_FILE_SIZE' AND selected_key COLLATE "C" ~ '^script-[1-4]$'
             ELSE selected_key IN ('GO_TEST','GO_VET') END,false)
        OR jsonb_typeof(selected_node->'attempt') IS DISTINCT FROM 'number'
        OR COALESCE(selected_node->>'attempt','') COLLATE "C" !~ '^([1-9]|[1-9][0-9]|100)$'
        OR selected_node IS DISTINCT FROM jsonb_build_object(
            'task', selected_node->>'task', 'attempt', selected_node->'attempt'
        ) || CASE WHEN selected_node ? 'nodeId' THEN jsonb_build_object('nodeId',selected_key) ELSE '{}'::jsonb END
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '22023',
            MESSAGE = 'PipelineRun log node selection is invalid';
    END IF;

    requested_by_kind := submitted_operation#>>'{requestedBy,kind}';
    requested_by_id := submitted_operation#>>'{requestedBy,id}';
    IF submitted_operation->>'schemaVersion' IS DISTINCT FROM 'v1'
       OR submitted_operation->>'tenantId' IS DISTINCT FROM effective_tenant_id
       OR submitted_operation->>'kind' IS DISTINCT FROM 'READ_PIPELINE_RUN_LOGS'
       OR submitted_operation->>'runId' IS DISTINCT FROM requested_run_id
       OR requested_by_kind NOT IN ('USER', 'SERVICE_ACCOUNT')
       OR COALESCE(requested_by_id, '') COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR COALESCE(submitted_operation->>'iamDecisionId', '') COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR submitted_operation->>'iamAction' IS DISTINCT FROM 'devops.log.read'
       OR submitted_operation->'iamResource' IS DISTINCT FROM
            jsonb_build_object('kind', 'PIPELINE_RUN', 'id', requested_run_id)
       OR (submitted_operation->>'afterSequence')::bigint
            IS DISTINCT FROM requested_after_sequence
       OR submitted_operation->'target' IS DISTINCT FROM
            jsonb_build_object('kind', 'PIPELINE_RUN', 'id', requested_run_id)
       OR COALESCE(submitted_operation->>'requestId', '') COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR COALESCE(submitted_operation->>'correlationId', '') COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR (submitted_operation ? 'traceparent' AND (
            submitted_operation->>'traceparent' COLLATE "C"
                !~ '^00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$'
       ))
       OR COALESCE(submitted_operation->>'createdAt', '') COLLATE "C"
            !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]{1,6})?Z$'
       OR NOT pg_input_is_valid(
            COALESCE(submitted_operation->>'createdAt', ''), 'timestamptz'
       ) THEN
        RAISE EXCEPTION USING ERRCODE = '22023',
            MESSAGE = 'PipelineRun log read Operation identity is invalid';
    END IF;
    IF (submitted_operation->>'createdAt')::timestamptz
            IS DISTINCT FROM effective_now THEN
        RAISE EXCEPTION USING ERRCODE = '22023',
            MESSAGE = 'PipelineRun log read time is invalid';
    END IF;

    expected_request_digest := 'sha256:' || encode(sha256(
        int8send(octet_length(convert_to(
            'matrix-devops-pipeline-run-log-read-v1', 'UTF8'
        ))::bigint)
        || convert_to('matrix-devops-pipeline-run-log-read-v1', 'UTF8')
        || int8send(octet_length(convert_to(
            requested_run_id, 'UTF8'
        ))::bigint) || convert_to(requested_run_id, 'UTF8')
        || int8send(requested_after_sequence)
        || CASE WHEN selected_node IS NULL THEN ''::bytea ELSE
             int8send(octet_length(convert_to(selected_key,'UTF8'))::bigint)
             || convert_to(selected_key,'UTF8')
             || int8send((selected_node->>'attempt')::bigint)
             || CASE WHEN follow_node THEN int8send(1::bigint) ELSE ''::bytea END
           END
    ), 'hex');
    IF submitted_operation->>'requestDigest'
            IS DISTINCT FROM expected_request_digest THEN
        RAISE EXCEPTION USING ERRCODE = '22023',
            MESSAGE = 'PipelineRun log read request digest is invalid';
    END IF;

    expected_operation_id := 'operation-' || encode(sha256(
        int8send(octet_length(convert_to(
            'matrix-devops-log-read-operation-v1', 'UTF8'
        ))::bigint)
        || convert_to('matrix-devops-log-read-operation-v1', 'UTF8')
        || int8send(octet_length(convert_to(
            effective_tenant_id, 'UTF8'
        ))::bigint) || convert_to(effective_tenant_id, 'UTF8')
        || int8send(octet_length(convert_to(
            requested_by_kind, 'UTF8'
        ))::bigint) || convert_to(requested_by_kind, 'UTF8')
        || int8send(octet_length(convert_to(
            requested_by_id, 'UTF8'
        ))::bigint) || convert_to(requested_by_id, 'UTF8')
        || int8send(octet_length(convert_to(
            submitted_operation->>'iamDecisionId', 'UTF8'
        ))::bigint) || convert_to(submitted_operation->>'iamDecisionId', 'UTF8')
        || int8send(octet_length(convert_to(
            submitted_operation->>'requestId', 'UTF8'
        ))::bigint) || convert_to(submitted_operation->>'requestId', 'UTF8')
        || int8send(octet_length(convert_to(
            submitted_operation->>'correlationId', 'UTF8'
        ))::bigint) || convert_to(submitted_operation->>'correlationId', 'UTF8')
        || int8send(octet_length(convert_to(
            COALESCE(submitted_operation->>'traceparent', ''), 'UTF8'
        ))::bigint) || convert_to(
            COALESCE(submitted_operation->>'traceparent', ''), 'UTF8'
        )
        || int8send(octet_length(convert_to(
            expected_request_digest, 'UTF8'
        ))::bigint) || convert_to(expected_request_digest, 'UTF8')
    ), 'hex');
    IF submitted_operation->>'id' IS DISTINCT FROM expected_operation_id THEN
        RAISE EXCEPTION USING ERRCODE = '22023',
            MESSAGE = 'PipelineRun log read Operation digest is invalid';
    END IF;

    expected_event_id := 'audit-' || encode(sha256(
        convert_to('matrix-devops-audit-event-v1', 'UTF8')
        || decode('00', 'hex')
        || convert_to(expected_operation_id, 'UTF8')
    ), 'hex');
    IF jsonb_typeof(submitted_audit_event) IS DISTINCT FROM 'object'
       OR NOT (submitted_audit_event ?& ARRAY[
            'apiVersion', 'kind', 'eventId', 'tenantId', 'actor',
            'iamDecisionId', 'action', 'target', 'result', 'requestDigest',
            'requestId', 'correlationId', 'operationId', 'occurredAt'
       ])
       OR (submitted_audit_event - ARRAY[
            'apiVersion', 'kind', 'eventId', 'tenantId', 'actor',
            'iamDecisionId', 'action', 'target', 'result', 'requestDigest',
            'requestId', 'correlationId', 'operationId', 'traceparent',
            'occurredAt'
       ]) <> '{}'::jsonb
       OR jsonb_typeof(submitted_audit_event->'actor') IS DISTINCT FROM 'object'
       OR NOT (submitted_audit_event->'actor' ?& ARRAY['type', 'id'])
       OR ((submitted_audit_event->'actor') - ARRAY['type', 'id']) <> '{}'::jsonb
       OR jsonb_typeof(submitted_audit_event->'target') IS DISTINCT FROM 'object'
       OR NOT (submitted_audit_event->'target' ?& ARRAY['kind', 'id'])
       OR ((submitted_audit_event->'target') - ARRAY['kind', 'id']) <> '{}'::jsonb
       OR (submitted_audit_event ? 'traceparent'
            AND jsonb_typeof(submitted_audit_event->'traceparent')
                IS DISTINCT FROM 'string')
       OR submitted_audit_event->>'apiVersion'
            IS DISTINCT FROM 'audit.matrix.xiak.com/v1'
       OR submitted_audit_event->>'kind' IS DISTINCT FROM 'AuditEvent'
       OR submitted_audit_event->>'eventId' IS DISTINCT FROM expected_event_id
       OR submitted_audit_event->>'tenantId' IS DISTINCT FROM effective_tenant_id
       OR submitted_audit_event->'actor' IS DISTINCT FROM jsonb_build_object(
            'type', requested_by_kind, 'id', requested_by_id
       )
       OR submitted_audit_event->>'iamDecisionId'
            IS DISTINCT FROM submitted_operation->>'iamDecisionId'
       OR submitted_audit_event->>'action'
            IS DISTINCT FROM 'devops.pipeline-run.logs-read'
       OR submitted_audit_event->'target' IS DISTINCT FROM
            jsonb_build_object('kind', 'PIPELINE_RUN', 'id', requested_run_id)
       OR submitted_audit_event->>'result' IS DISTINCT FROM 'SUCCEEDED'
       OR submitted_audit_event->>'requestDigest'
            IS DISTINCT FROM expected_request_digest
       OR submitted_audit_event->>'requestId'
            IS DISTINCT FROM submitted_operation->>'requestId'
       OR submitted_audit_event->>'correlationId'
            IS DISTINCT FROM submitted_operation->>'correlationId'
       OR submitted_audit_event->>'operationId'
            IS DISTINCT FROM expected_operation_id
       OR COALESCE(submitted_audit_event->>'traceparent', '')
            IS DISTINCT FROM COALESCE(submitted_operation->>'traceparent', '')
       OR COALESCE(submitted_audit_event->>'occurredAt', '') COLLATE "C"
            !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]{1,6})?Z$'
       OR NOT pg_input_is_valid(
            COALESCE(submitted_audit_event->>'occurredAt', ''), 'timestamptz'
       )
       OR octet_length(submitted_audit_event::text) > 131072 THEN
        RAISE EXCEPTION USING ERRCODE = '22023',
            MESSAGE = 'PipelineRun log read Audit fact is invalid';
    END IF;
    IF (submitted_audit_event->>'occurredAt')::timestamptz
            IS DISTINCT FROM effective_now THEN
        RAISE EXCEPTION USING ERRCODE = '22023',
            MESSAGE = 'PipelineRun log read Audit time is invalid';
    END IF;

    PERFORM 1
      FROM delivery.pipeline_runs AS run
     WHERE run.tenant_id = effective_tenant_id
       AND run.id = requested_run_id;
    IF NOT FOUND THEN
        RETURN;
    END IF;

    IF selected_node IS NOT NULL THEN
        -- A gateway approval alone still permits an archive append. Only a
        -- settled observation or a closed task rules out further output.
        SELECT task.command_id, task.status = 'COMPLETED' OR task.verification_verdict IS NOT NULL
               OR (task.verification_nodes->selected_key) ? 'observation'
          INTO selected_command_id, node_closed
          FROM delivery.pipeline_run_tasks AS task
         WHERE task.tenant_id = effective_tenant_id AND task.run_id = requested_run_id
           AND task.stage = 'VERIFY' AND task.attempt = (selected_node->>'attempt')::bigint;
    END IF;

    -- Select the batch before lookahead and retention checks. A sibling
    -- must not cause an extra page or an apparent gap in the selected node.
    WITH scoped AS NOT MATERIALIZED (
        SELECT log.*
          FROM delivery.pipeline_run_logs AS log
         WHERE log.tenant_id = effective_tenant_id AND log.run_id = requested_run_id
           AND (selected_node IS NULL OR (
                log.command_id = selected_command_id AND log.node_command_id IS NOT NULL
                AND log.step_kind = selected_node->>'task'
                AND log.node_command_id=selected_command_id||':'||log.step_kind||':1'||coalesce(':'||(selected_node->>'nodeId'),'')
           ))
    ), available AS MATERIALIZED (
        SELECT log.step_ordinal,
               log.step_kind,
               split_part(log.command_id,':',3)::integer AS attempt,
               nullif(split_part(log.node_command_id,':',6),'') AS instance_id,
               log.expires_at,
               log.previous_sequence + chunk.ordinal AS sequence,
               CASE WHEN log.node_command_id IS NOT NULL THEN chunk.ordinal END AS node_sequence,
               chunk.value->>'content' AS content
          FROM scoped AS log
          CROSS JOIN LATERAL jsonb_array_elements(log.document->'chunks')
               WITH ORDINALITY AS chunk(value, ordinal)
         WHERE log.expires_at > effective_now
           AND log.previous_sequence + chunk.ordinal > requested_after_sequence
         ORDER BY log.previous_sequence + chunk.ordinal
         LIMIT 5
    ), numbered AS (
        SELECT available.*,
               row_number() OVER (ORDER BY available.sequence) AS page_ordinal
          FROM available
    )
    SELECT COALESCE(
               jsonb_agg(
                   jsonb_build_object(
                       'sequence', numbered.sequence,
                       'step', jsonb_build_object(
                           'ordinal', numbered.step_ordinal,
                           'kind', numbered.step_kind
                       ),
                       'content', numbered.content,
                       'expiresAt', to_char(
                           numbered.expires_at AT TIME ZONE 'UTC',
                           'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'
                       )
                   ) || CASE WHEN numbered.node_sequence IS NULL THEN '{}'::jsonb
                        ELSE jsonb_strip_nulls(jsonb_build_object('nodeSequence',numbered.node_sequence,
                            'attempt',numbered.attempt,'nodeId',numbered.instance_id)) END
                     ORDER BY numbered.sequence
               ) FILTER (WHERE numbered.page_ordinal <= 4),
               '[]'::jsonb
           ),
           COALESCE(
               max(numbered.sequence) FILTER (WHERE numbered.page_ordinal <= 4),
               requested_after_sequence
           ),
           count(*) > 4,
           EXISTS (
               SELECT 1 FROM scoped AS log
                WHERE log.expires_at <= effective_now
                  AND log.last_sequence > requested_after_sequence
           )
      INTO selected_chunks, selected_next_sequence, selected_has_more, selected_truncated
      FROM numbered;

    INSERT INTO delivery.audit_operations (
        tenant_id, id, operation_kind, target_kind, target_id, created_at
    ) VALUES (
        effective_tenant_id, expected_operation_id,
        'PIPELINE_RUN_LOG_READ', 'PIPELINE_RUN', requested_run_id, effective_now
    ) ON CONFLICT (tenant_id, id) DO NOTHING;
    GET DIAGNOSTICS operation_inserted = ROW_COUNT;
    IF operation_inserted = 0 AND NOT EXISTS (
        SELECT 1
          FROM delivery.audit_operations AS operation
         WHERE operation.tenant_id = effective_tenant_id
           AND operation.id = expected_operation_id
           AND operation.operation_kind = 'PIPELINE_RUN_LOG_READ'
           AND operation.target_kind = 'PIPELINE_RUN'
           AND operation.target_id = requested_run_id
           AND operation.created_at = effective_now
    ) THEN
        RAISE EXCEPTION USING ERRCODE = 'MX409',
            MESSAGE = 'PipelineRun log read Operation conflicts';
    END IF;

    INSERT INTO delivery.audit_outbox (
        tenant_id, event_id, operation_id, status, available_at, attempts,
        fencing_token, created_at, updated_at, document
    ) VALUES (
        effective_tenant_id, expected_event_id, expected_operation_id,
        'PENDING', effective_now, 0, 0, effective_now, effective_now,
        submitted_audit_event
    ) ON CONFLICT (tenant_id, event_id) DO NOTHING;
    GET DIAGNOSTICS event_inserted = ROW_COUNT;
    IF event_inserted = 0 AND NOT EXISTS (
        SELECT 1
          FROM delivery.audit_outbox AS outbox
         WHERE outbox.tenant_id = effective_tenant_id
           AND outbox.event_id = expected_event_id
           AND outbox.operation_id = expected_operation_id
           AND outbox.document = submitted_audit_event
    ) THEN
        RAISE EXCEPTION USING ERRCODE = 'MX409',
            MESSAGE = 'PipelineRun log read Audit fact conflicts';
    END IF;

    page_document := jsonb_build_object(
        'apiVersion', 'devops.matrix.xiak.com/v1',
        'kind', 'PipelineRunLogPage',
        'runId', requested_run_id,
        'afterSequence', requested_after_sequence,
        'nextSequence', selected_next_sequence,
        'chunks', selected_chunks,
        'hasMore', selected_has_more,
        'truncated', selected_truncated,
        'readAt', to_char(
            effective_now AT TIME ZONE 'UTC',
            'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'
        )
    );
    IF selected_node IS NOT NULL THEN
        page_document := page_document || jsonb_build_object('node', selected_node);
        IF follow_node THEN
            page_document := page_document || jsonb_build_object('nodeClosed', COALESCE(node_closed, false));
        END IF;
    END IF;
    RETURN NEXT;
END
$function$;

REVOKE ALL ON FUNCTION delivery.read_pipeline_run_logs(
    text, bigint, jsonb, jsonb
) FROM PUBLIC, matrix_devops_worker, matrix_devops_source_fetcher,
       matrix_devops_source_observer;
GRANT EXECUTE ON FUNCTION delivery.read_pipeline_run_logs(
    text, bigint, jsonb, jsonb
) TO matrix_devops_api;

DROP FUNCTION IF EXISTS delivery.advance_pipeline_run_task(
    text, text, text, text, bigint, text, text
);
CREATE OR REPLACE FUNCTION delivery.advance_pipeline_run_task(
    requested_tenant_id text,
    requested_run_id text,
    requested_command_id text,
    requested_worker_id text,
    expected_fencing_token bigint,
    requested_state text,
    requested_reason text,
    submitted_run_document jsonb,
    submitted_audit_event jsonb
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    current_state text;
    current_stage text;
    current_resource_version bigint;
    current_cancellation_requested_at timestamptz(6);
    current_updated_at timestamptz(6);
    current_run_document jsonb;
    current_task_stage text;
    current_task_status text;
    current_lease_owner text;
    current_lease_expires_at timestamptz(6);
    current_fencing_token bigint;
    current_reconciliation_attempts bigint;
    transition_allowed boolean;
    reason_allowed boolean;
    terminal boolean;
    next_stage text;
    effective_now timestamptz(6);
    next_document jsonb;
    terminal_operation_id text;
    expected_audit_event_id text;
BEGIN
    IF requested_tenant_id IS NULL
       OR requested_tenant_id COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR requested_run_id IS NULL
       OR requested_run_id COLLATE "C" !~ '^pipeline-run-[0-9a-f]{48}$'
       OR requested_command_id IS NULL
       OR requested_command_id COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR requested_worker_id IS NULL
       OR requested_worker_id COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR expected_fencing_token IS NULL
       OR expected_fencing_token NOT BETWEEN 1 AND 9007199254740991
       OR jsonb_typeof(submitted_run_document) IS DISTINCT FROM 'object' THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE = 'PipelineRun task transition identity is invalid';
    END IF;

    SELECT run.state,
           run.stage,
           run.resource_version,
           run.cancellation_requested_at,
           run.updated_at,
           run.document,
           task.stage,
           task.status,
           task.lease_owner,
           task.lease_expires_at,
           task.fencing_token,
           task.reconciliation_attempts
      INTO current_state,
           current_stage,
           current_resource_version,
           current_cancellation_requested_at,
           current_updated_at,
           current_run_document,
           current_task_stage,
           current_task_status,
           current_lease_owner,
           current_lease_expires_at,
           current_fencing_token,
           current_reconciliation_attempts
      FROM delivery.pipeline_runs AS run
      JOIN delivery.pipeline_run_tasks AS task
        ON task.tenant_id = run.tenant_id
       AND task.run_id = run.id
       AND task.command_id = requested_command_id
     WHERE run.tenant_id = requested_tenant_id
       AND run.id = requested_run_id
     FOR UPDATE OF run, task;
    IF NOT FOUND
       OR current_task_status <> 'INTENT'
       OR current_lease_owner IS DISTINCT FROM requested_worker_id
       OR current_fencing_token <> expected_fencing_token
       OR current_lease_expires_at IS NULL
       OR current_lease_expires_at <= clock_timestamp()
       OR current_task_stage <> current_stage THEN
        RAISE EXCEPTION USING
            ERRCODE = 'MX412',
            MESSAGE = 'PipelineRun task lease or fencing token is stale';
    END IF;

    IF current_task_stage = 'FETCH'
       AND NOT pg_has_role(
            session_user,
            'matrix_devops_source_fetcher',
            'MEMBER'
       ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '42501',
            MESSAGE = 'FETCH completion requires the source fetcher boundary';
    END IF;

    transition_allowed :=
        (current_state = 'FETCHING'
            AND requested_state IN ('VERIFYING', 'FAILED', 'CANCELLED'))
        OR (current_state = 'VERIFYING'
            AND requested_state IN ('REPORTING', 'FAILED', 'CANCELLED'))
        OR (current_state = 'REPORTING'
            AND requested_state IN ('SUCCEEDED', 'FAILED', 'CANCELLED'))
        OR (current_state = 'RECONCILING'
            AND requested_state IN (
                'SUCCEEDED', 'FAILED', 'CANCELLED', 'MANUAL_INTERVENTION'
            ));
    reason_allowed :=
        (requested_state IN ('VERIFYING', 'REPORTING') AND requested_reason IS NULL)
        OR (requested_state = 'SUCCEEDED' AND requested_reason = 'COMPLETED')
        OR (requested_state = 'CANCELLED' AND requested_reason = 'CANCELLED')
        OR (requested_state = 'MANUAL_INTERVENTION'
            AND requested_reason = 'RECONCILIATION_EXHAUSTED')
        OR (requested_state = 'FAILED' AND (
            (current_state = 'FETCHING' AND requested_reason IN (
                'SOURCE_UNAVAILABLE', 'COMMIT_MISMATCH', 'DEADLINE_EXCEEDED'
            ))
            OR (current_state = 'VERIFYING' AND requested_reason IN (
                'EXECUTOR_UNAVAILABLE', 'VERIFICATION_FAILED', 'DEADLINE_EXCEEDED'
            ))
            OR (current_state IN ('REPORTING', 'RECONCILING')
                AND requested_reason IN (
                    'VERIFICATION_FAILED', 'REPORT_UNAVAILABLE',
                    'REPORT_CONFLICT', 'DEADLINE_EXCEEDED'
                ))
        ));
    IF NOT transition_allowed OR NOT reason_allowed
       OR (current_cancellation_requested_at IS NOT NULL
            AND requested_state NOT IN (
                'SUCCEEDED', 'FAILED', 'CANCELLED',
                'RECONCILING', 'MANUAL_INTERVENTION'
            ))
       OR (requested_state = 'CANCELLED'
            AND current_cancellation_requested_at IS NULL)
       OR (requested_state = 'MANUAL_INTERVENTION'
            AND current_reconciliation_attempts < 10)
       OR (current_state = 'FETCHING' AND requested_state = 'VERIFYING'
            AND NOT EXISTS (
                SELECT 1
                  FROM delivery.source_archives AS archive
                 WHERE archive.tenant_id = requested_tenant_id
                   AND archive.run_id = requested_run_id
                   AND archive.command_id = requested_command_id
                   AND archive.input_digest = current_run_document->>'inputDigest'
                   AND archive.head_commit =
                        current_run_document#>>'{input,change,headCommit}'
                   AND archive.trusted_base_commit =
                        current_run_document#>>'{input,change,trustedBaseCommit}'
            ))
       OR (current_state = 'VERIFYING' AND requested_state = 'REPORTING'
            AND NOT EXISTS (
                SELECT 1
                  FROM delivery.build_receipts AS receipt
                 WHERE receipt.tenant_id = requested_tenant_id
                   AND receipt.run_id = requested_run_id
                   AND receipt.command_id = requested_command_id
                   AND receipt.input_digest = current_run_document->>'inputDigest'
                   AND receipt.source_archive_digest = (
                        SELECT archive.archive_digest
                          FROM delivery.source_archives AS archive
                         WHERE archive.tenant_id = requested_tenant_id
                           AND archive.run_id = requested_run_id
                   )
                   AND receipt.pipeline_revision_id =
                        current_run_document#>>'{input,pipelineRevisionId}'
                   AND receipt.pipeline_revision_digest =
                        current_run_document#>>'{input,pipelineRevisionDigest}'
                   AND receipt.conclusion IN ('PASSED', 'FAILED')
            ))
       OR (current_state IN ('REPORTING', 'RECONCILING')
            AND (
                (requested_state = 'SUCCEEDED'
                    AND requested_reason = 'COMPLETED')
                OR (requested_state = 'FAILED'
                    AND requested_reason = 'VERIFICATION_FAILED')
            )
            AND NOT EXISTS (
                SELECT FROM delivery.workflow_verifications v
                JOIN delivery.build_receipts b ON b.tenant_id=v.tenant_id AND b.run_id=v.run_id
                 WHERE v.tenant_id=requested_tenant_id AND v.run_id=requested_run_id
                   AND v.operation_id=current_run_document#>>'{replay,commandId}'
                   AND b.input_digest=current_run_document->>'inputDigest'
                   AND b.pipeline_revision_id=current_run_document#>>'{input,pipelineRevisionId}'
                   AND b.pipeline_revision_digest=current_run_document#>>'{input,pipelineRevisionDigest}'
                   AND ((requested_state='SUCCEEDED' AND b.conclusion='PASSED')
                     OR (requested_state='FAILED' AND b.conclusion='FAILED'))
            )
            AND NOT EXISTS (
                SELECT 1
                  FROM delivery.check_receipts AS check_receipt
                  JOIN delivery.build_receipts AS build_receipt
                    ON build_receipt.tenant_id = check_receipt.tenant_id
                   AND build_receipt.run_id = check_receipt.run_id
                   AND build_receipt.content_digest =
                        check_receipt.build_receipt_digest
                 WHERE check_receipt.tenant_id = requested_tenant_id
                   AND check_receipt.run_id = requested_run_id
                   AND check_receipt.command_id = requested_command_id
                   AND check_receipt.input_digest =
                        current_run_document->>'inputDigest'
                   AND check_receipt.head_commit =
                        current_run_document#>>'{input,change,headCommit}'
                   AND check_receipt.pipeline_revision_id =
                        current_run_document#>>'{input,pipelineRevisionId}'
                   AND check_receipt.pipeline_revision_digest =
                        current_run_document#>>'{input,pipelineRevisionDigest}'
                   AND (
                        (requested_state = 'SUCCEEDED'
                            AND build_receipt.conclusion = 'PASSED')
                        OR (requested_state = 'FAILED'
                            AND build_receipt.conclusion = 'FAILED')
                   )
            ))
       OR current_resource_version >= 9007199254740991 THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE = 'PipelineRun task transition is invalid';
    END IF;

    terminal := requested_state IN (
        'SUCCEEDED', 'FAILED', 'CANCELLED', 'MANUAL_INTERVENTION'
    );
    next_stage := CASE requested_state
        WHEN 'VERIFYING' THEN 'VERIFY'
        WHEN 'REPORTING' THEN 'REPORT'
        WHEN 'SUCCEEDED' THEN 'REPORT'
        WHEN 'MANUAL_INTERVENTION' THEN 'REPORT'
        ELSE current_stage
    END;
    effective_now := greatest(
        transaction_timestamp(),
        current_updated_at + interval '1 microsecond'
    );
    -- Fenced source completion checked the only newly writable field.
    -- All later transitions must preserve it byte for byte.
    IF current_state='FETCHING' AND submitted_run_document ? 'mergeTrial' THEN
        current_run_document := current_run_document || jsonb_build_object('mergeTrial',submitted_run_document->'mergeTrial');
    END IF;
    IF jsonb_typeof(submitted_run_document->'status') IS DISTINCT FROM 'object'
       OR NOT ((submitted_run_document->'status') ?& ARRAY[
            'state', 'stage', 'resourceVersion', 'observedAt'
       ])
        OR ((submitted_run_document->'status') - ARRAY[
            'state', 'stage', 'reason', 'resourceVersion',
            'observedAt', 'cancellationRequestedAt', 'completedAt'
        ]) <> '{}'::jsonb
       OR (submitted_run_document - ARRAY['status', 'updatedAt']) IS DISTINCT FROM
            (current_run_document - ARRAY['status', 'updatedAt'])
       OR submitted_run_document#>>'{status,state}' IS DISTINCT FROM requested_state
       OR submitted_run_document#>>'{status,stage}' IS DISTINCT FROM next_stage
        OR submitted_run_document#>>'{status,reason}' IS DISTINCT FROM requested_reason
        OR submitted_run_document#>'{status,cancellationRequestedAt}'
            IS DISTINCT FROM current_run_document#>'{status,cancellationRequestedAt}'
       OR submitted_run_document#>>'{status,resourceVersion}' IS DISTINCT FROM
            (current_resource_version + 1)::text
       OR COALESCE(submitted_run_document#>>'{status,observedAt}', '') COLLATE "C"
            !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]{1,6})?Z$'
       OR NOT pg_input_is_valid(
            COALESCE(submitted_run_document#>>'{status,observedAt}', ''),
            'timestamptz'
       )
       OR (submitted_run_document#>>'{status,observedAt}')::timestamptz IS DISTINCT FROM effective_now
       OR COALESCE(submitted_run_document->>'updatedAt', '') COLLATE "C"
            !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]{1,6})?Z$'
       OR NOT pg_input_is_valid(
            COALESCE(submitted_run_document->>'updatedAt', ''), 'timestamptz'
       )
       OR (submitted_run_document->>'updatedAt')::timestamptz IS DISTINCT FROM effective_now
       OR (terminal AND (
            NOT (submitted_run_document->'status' ? 'completedAt')
            OR COALESCE(submitted_run_document#>>'{status,completedAt}', '') COLLATE "C"
                !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]{1,6})?Z$'
            OR NOT pg_input_is_valid(
                COALESCE(submitted_run_document#>>'{status,completedAt}', ''),
                'timestamptz'
            )
            OR (submitted_run_document#>>'{status,completedAt}')::timestamptz IS DISTINCT FROM effective_now
       ))
       OR (NOT terminal AND submitted_run_document->'status' ? 'completedAt') THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE = 'submitted PipelineRun transition document differs from database state';
    END IF;
    next_document := submitted_run_document;

    IF terminal THEN
        terminal_operation_id := requested_run_id || ':terminal:' ||
            (current_resource_version + 1)::text;
        expected_audit_event_id := 'audit-' || encode(
            sha256(
                convert_to('matrix-devops-audit-event-v1', 'UTF8')
                || decode('00', 'hex')
                || convert_to(terminal_operation_id, 'UTF8')
            ),
            'hex'
        );
        IF jsonb_typeof(submitted_audit_event) IS DISTINCT FROM 'object'
           OR NOT (submitted_audit_event ?& ARRAY[
                'apiVersion', 'kind', 'eventId', 'tenantId', 'actor',
                'action', 'target', 'result', 'outcome', 'reason',
                'requestDigest', 'requestId', 'correlationId',
                'operationId', 'occurredAt'
           ])
           OR (submitted_audit_event - ARRAY[
                'apiVersion', 'kind', 'eventId', 'tenantId', 'actor',
                'action', 'target', 'result', 'outcome', 'reason',
                'requestDigest', 'requestId', 'correlationId',
                'operationId', 'occurredAt'
           ]) <> '{}'::jsonb
           OR jsonb_typeof(submitted_audit_event->'actor') IS DISTINCT FROM 'object'
           OR jsonb_typeof(submitted_audit_event->'target') IS DISTINCT FROM 'object'
           OR ((submitted_audit_event->'actor') - ARRAY['type', 'id']) <> '{}'::jsonb
           OR ((submitted_audit_event->'target') - ARRAY['kind', 'id']) <> '{}'::jsonb
           OR submitted_audit_event->>'apiVersion' IS DISTINCT FROM 'audit.matrix.xiak.com/v1'
           OR submitted_audit_event->>'kind' IS DISTINCT FROM 'AuditEvent'
           OR submitted_audit_event->>'eventId' IS DISTINCT FROM expected_audit_event_id
           OR submitted_audit_event->>'tenantId' IS DISTINCT FROM requested_tenant_id
           OR submitted_audit_event#>>'{actor,type}' IS DISTINCT FROM 'SYSTEM'
           OR submitted_audit_event#>>'{actor,id}' IS DISTINCT FROM 'system-devops-run-worker'
           OR submitted_audit_event ? 'iamDecisionId'
           OR submitted_audit_event ? 'traceparent'
           OR submitted_audit_event->>'action' IS DISTINCT FROM 'devops.pipeline-run.completed'
           OR submitted_audit_event#>>'{target,kind}' IS DISTINCT FROM 'PIPELINE_RUN'
           OR submitted_audit_event#>>'{target,id}' IS DISTINCT FROM requested_run_id
           OR submitted_audit_event->>'result' IS DISTINCT FROM 'SUCCEEDED'
           OR submitted_audit_event->>'outcome' IS DISTINCT FROM requested_state
           OR submitted_audit_event->>'reason' IS DISTINCT FROM requested_reason
           OR submitted_audit_event->>'requestDigest' IS DISTINCT FROM
                current_run_document->>'inputDigest'
           OR submitted_audit_event->>'requestId' IS DISTINCT FROM requested_command_id
           OR submitted_audit_event->>'correlationId' IS DISTINCT FROM requested_run_id
           OR submitted_audit_event->>'operationId' IS DISTINCT FROM terminal_operation_id
           OR (submitted_audit_event->>'occurredAt')::timestamptz IS DISTINCT FROM effective_now THEN
            RAISE EXCEPTION USING
                ERRCODE = '22023',
                MESSAGE = 'PipelineRun terminal Audit fact is invalid';
        END IF;
    ELSIF submitted_audit_event IS NOT NULL THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE = 'nonterminal PipelineRun transition cannot emit a terminal Audit fact';
    END IF;

    UPDATE delivery.pipeline_runs AS transitioned
       SET state = requested_state,
           stage = next_stage,
           reason = requested_reason,
           resource_version = current_resource_version + 1,
           completed_at = CASE WHEN terminal THEN effective_now ELSE NULL END,
           updated_at = effective_now,
           document = next_document
     WHERE transitioned.tenant_id = requested_tenant_id
       AND transitioned.id = requested_run_id;
    UPDATE delivery.pipeline_run_tasks AS completed
       SET status = 'COMPLETED',
           lease_owner = NULL,
           lease_expires_at = NULL,
           completed_at = effective_now,
           updated_at = effective_now
     WHERE completed.tenant_id = requested_tenant_id
       AND completed.run_id = requested_run_id
       AND completed.command_id = requested_command_id;
    IF terminal THEN
        INSERT INTO delivery.audit_operations (
            tenant_id, id, operation_kind, target_kind, target_id, created_at
        ) VALUES (
            requested_tenant_id, terminal_operation_id,
            'PIPELINE_RUN_TERMINAL', 'PIPELINE_RUN', requested_run_id,
            effective_now
        );
        INSERT INTO delivery.audit_outbox (
            tenant_id, event_id, operation_id, status, available_at, attempts,
            fencing_token, created_at, updated_at, document
        ) VALUES (
            requested_tenant_id, submitted_audit_event->>'eventId',
            terminal_operation_id, 'PENDING', effective_now, 0, 0,
            effective_now, effective_now, submitted_audit_event
        );
    END IF;
    RETURN next_document;
END
$function$;

REVOKE ALL ON FUNCTION delivery.advance_pipeline_run_task(
    text, text, text, text, bigint, text, text, jsonb, jsonb
) FROM PUBLIC, matrix_devops_api, matrix_devops_source_fetcher,
       matrix_devops_source_observer, matrix_devops_worker;

CREATE OR REPLACE FUNCTION delivery.complete_build_task(
    requested_tenant_id text,
    requested_run_id text,
    requested_command_id text,
    requested_worker_id text,
    expected_fencing_token bigint,
    requested_state text,
    requested_reason text,
    submitted_receipt jsonb,
    submitted_run_document jsonb,
    submitted_audit_event jsonb
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    current_input_digest text;
    current_pipeline_revision_id text;
    current_pipeline_revision_digest text;
    current_source_archive_digest text;
    current_executor_profile text;
    current_toolchain_image_digest text;
    current_task_stage text;
    current_task_status text;
    current_lease_owner text;
    current_lease_expires_at timestamptz(6);
    current_fencing_token bigint;
    expected_receipt_digest text;
    authorized_runners text;
    graph jsonb;
    verified jsonb;
    verdict text;
    joined timestamptz;
    cancelled boolean;
    expired boolean;
    waves jsonb;
    wave jsonb;
    placed jsonb := '[]'::jsonb;
    joined_steps jsonb := '[]'::jsonb;
    join_material bytea;
    instance record;
    result_state text;
    result_digest text;
BEGIN
    SELECT run.input_digest,
           run.pipeline_revision_id,
           run.pipeline_revision_digest,
           archive.archive_digest,
           revision.document#>>'{spec,executorProfile}',
           revision.document#>>'{spec,toolchainImageDigest}',
           task.stage,
           task.status,
           task.lease_owner,
           task.lease_expires_at,
           task.fencing_token,
           task.runner_set,
           CASE WHEN revision.document#>>'{spec,verificationProfile}'='GO_1_26_OFFLINE_DAG_V1'
                THEN revision.document#>'{spec,verificationGraph,nodes}' END,
           task.verification_nodes, task.verification_verdict, task.verification_joined_at,
           run.cancellation_requested_at IS NOT NULL, task.created_at+interval '20 minutes' <= clock_timestamp()
      INTO current_input_digest,
           current_pipeline_revision_id,
           current_pipeline_revision_digest,
           current_source_archive_digest,
           current_executor_profile,
           current_toolchain_image_digest,
           current_task_stage,
           current_task_status,
           current_lease_owner,
           current_lease_expires_at,
           current_fencing_token,
           authorized_runners,graph,verified,verdict,joined,cancelled,expired
      FROM delivery.pipeline_runs AS run
      JOIN delivery.pipeline_run_tasks AS task
        ON task.tenant_id = run.tenant_id
       AND task.run_id = run.id
       AND task.command_id = requested_command_id
      JOIN delivery.source_archives AS archive
        ON archive.tenant_id = run.tenant_id
       AND archive.run_id = run.id
       AND archive.input_digest = run.input_digest
      JOIN delivery.pipeline_revisions AS revision
        ON revision.tenant_id = run.tenant_id
       AND revision.id = run.pipeline_revision_id
       AND revision.content_digest = run.pipeline_revision_digest
       AND (revision.document#>>'{spec,verificationProfile}'='GO_1_26_OFFLINE_V1'
         OR (revision.document#>>'{spec,verificationProfile}'='GO_1_26_OFFLINE_DAG_V1'
             AND jsonb_array_length(revision.document#>'{spec,verificationGraph,nodes}') BETWEEN 2 AND 6))
     WHERE run.tenant_id = requested_tenant_id
       AND run.id = requested_run_id
     FOR UPDATE OF run, task;
    IF NOT FOUND
       OR current_task_stage <> 'VERIFY'
       OR current_task_status <> 'INTENT'
       OR current_lease_owner IS DISTINCT FROM requested_worker_id
       OR current_fencing_token <> expected_fencing_token
       OR current_lease_expires_at IS NULL
       OR current_lease_expires_at <= clock_timestamp() THEN
        RAISE EXCEPTION USING
            ERRCODE = 'MX412',
            MESSAGE = 'build task lease or fencing token is stale';
    END IF;

    IF graph IS NOT NULL THEN
        IF submitted_receipt IS NOT NULL OR coalesce(authorized_runners,'')=''
           OR EXISTS (SELECT FROM jsonb_each(verified) n WHERE NOT n.value ? 'observation')
           OR NOT coalesce(CASE requested_state
             WHEN 'REPORTING' THEN NOT cancelled AND joined IS NOT NULL AND verdict IN ('PASSED','FAILED')
             WHEN 'CANCELLED' THEN cancelled AND requested_reason='CANCELLED'
             WHEN 'FAILED' THEN NOT cancelled AND
                  ((requested_reason='EXECUTOR_UNAVAILABLE' AND verdict='CANCELLED')
                    OR (requested_reason='DEADLINE_EXCEEDED' AND expired AND coalesce(verdict,'CANCELLED')='CANCELLED'))
             ELSE false END,false) THEN
            RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='verification join cannot complete this run';
        END IF;
        IF requested_state='REPORTING' THEN
            -- Rebuild canonical waves from the frozen DAG, independent of
            -- reservation order, capacity and actual completion order.
            waves:='[]'::jsonb;
            WHILE jsonb_array_length(graph)>jsonb_array_length(placed) LOOP
                SELECT jsonb_agg(entry.id ORDER BY entry.id COLLATE "C") INTO wave
                  FROM jsonb_array_elements(graph) n,
                       LATERAL (SELECT coalesce(n->>'nodeId',n#>>'{task,id}') AS id) entry
                 WHERE NOT placed ? entry.id
                   AND NOT EXISTS (SELECT FROM jsonb_array_elements_text(n->'needs') need WHERE NOT placed ? need);
                IF wave IS NULL THEN RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='unresolved admitted graph'; END IF;
                waves:=waves||jsonb_build_array(wave);
                placed:=placed||wave;
            END LOOP;
            join_material:=delivery.verification_fields('matrix-devops-verification-join-v1',
                requested_tenant_id,requested_run_id,requested_command_id,current_input_digest,
                current_source_archive_digest,current_pipeline_revision_id,current_pipeline_revision_digest,verdict);
            FOR instance IN
                SELECT coalesce(n->>'nodeId',n#>>'{task,id}') COLLATE "C" AS id,
                       n#>>'{task,id}' AS kind, n->>'nodeId' AS script_id
                  FROM jsonb_array_elements(graph) n ORDER BY id
            LOOP
                result_state:=coalesce(verified->instance.id#>>'{observation,receipt,conclusion}','NOT_RUN');
                result_digest:=coalesce(verified->instance.id#>>'{observation,receipt,contentDigest}','');
                join_material:=join_material
                    || CASE WHEN instance.script_id IS NULL THEN ''::bytea ELSE delivery.verification_fields(instance.id) END
                    || delivery.verification_fields(result_state,result_digest);
                joined_steps:=joined_steps||jsonb_strip_nulls(jsonb_build_object(
                    'ordinal',CASE instance.kind WHEN 'GO_TEST' THEN 1 WHEN 'GO_VET' THEN 2 WHEN 'SOURCE_FILE_SIZE' THEN 4 END,
                    'kind',instance.kind,'nodeId',instance.script_id,'conclusion',result_state,'receiptDigest',result_digest));
            END LOOP;
            expected_receipt_digest:='sha256:'||encode(sha256(join_material),'hex');
            submitted_receipt:=jsonb_build_object(
                'tenantId',requested_tenant_id,'runId',requested_run_id,'commandId',requested_command_id,
                'inputDigest',current_input_digest,'sourceArchiveDigest',current_source_archive_digest,
                'pipelineRevisionId',current_pipeline_revision_id,'pipelineRevisionDigest',current_pipeline_revision_digest,
                'executorProfile',current_executor_profile,'toolchainImageDigest',current_toolchain_image_digest,
                'conclusion',verdict,'contentDigest',expected_receipt_digest,'waves',waves,
                'steps',joined_steps);
        END IF;
    ELSIF requested_state = 'REPORTING' AND submitted_receipt IS NULL THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE = 'reporting requires a build receipt';
    ELSIF submitted_receipt IS NOT NULL THEN
        IF jsonb_typeof(submitted_receipt) IS DISTINCT FROM 'object'
           OR NOT (submitted_receipt ?& ARRAY[
                'tenantId', 'runId', 'commandId', 'inputDigest',
                'sourceArchiveDigest', 'pipelineRevisionId',
                'pipelineRevisionDigest', 'executorId', 'executorProfile',
                'toolchainImageDigest', 'conclusion', 'steps', 'contentDigest'
           ])
           OR (submitted_receipt - ARRAY[
                'tenantId', 'runId', 'commandId', 'inputDigest',
                'sourceArchiveDigest', 'pipelineRevisionId',
                'pipelineRevisionDigest', 'executorId', 'executorProfile',
                'toolchainImageDigest', 'conclusion', 'steps', 'contentDigest', 'runnerProof'
           ]) <> '{}'::jsonb
           OR (authorized_runners <> '') IS DISTINCT FROM (submitted_receipt ? 'runnerProof')
           OR EXISTS (
                SELECT 1
                  FROM unnest(ARRAY[
                    'tenantId', 'runId', 'commandId', 'inputDigest',
                    'sourceArchiveDigest', 'pipelineRevisionId',
                    'pipelineRevisionDigest', 'executorId', 'executorProfile',
                    'toolchainImageDigest', 'conclusion', 'contentDigest'
                  ]) AS string_field(name)
                 WHERE jsonb_typeof(submitted_receipt->string_field.name)
                    IS DISTINCT FROM 'string'
           )
           OR jsonb_typeof(submitted_receipt->'steps') IS DISTINCT FROM 'array'
           OR jsonb_array_length(submitted_receipt->'steps') <> 2 THEN
            RAISE EXCEPTION USING
                ERRCODE = '22023',
                MESSAGE = 'build receipt shape is invalid';
        END IF;
        IF EXISTS (
            SELECT 1
              FROM jsonb_array_elements(submitted_receipt->'steps')
                    WITH ORDINALITY AS step(document, ordinal)
             WHERE jsonb_typeof(step.document) IS DISTINCT FROM 'object'
                OR NOT (step.document ?& ARRAY['ordinal', 'kind', 'conclusion'])
                OR (step.document - ARRAY['ordinal', 'kind', 'conclusion'])
                    <> '{}'::jsonb
                OR jsonb_typeof(step.document->'ordinal') IS DISTINCT FROM 'number'
                OR jsonb_typeof(step.document->'kind') IS DISTINCT FROM 'string'
                OR jsonb_typeof(step.document->'conclusion') IS DISTINCT FROM 'string'
                OR step.document->>'ordinal' IS DISTINCT FROM step.ordinal::text
                OR step.document->>'kind' IS DISTINCT FROM CASE step.ordinal
                    WHEN 1 THEN 'GO_TEST'
                    WHEN 2 THEN 'GO_VET'
                    ELSE NULL
                END
        ) THEN
            RAISE EXCEPTION USING
                ERRCODE = '22023',
                MESSAGE = 'build receipt steps are invalid';
        END IF;
        IF submitted_receipt->>'tenantId' IS DISTINCT FROM requested_tenant_id
           OR submitted_receipt->>'runId' IS DISTINCT FROM requested_run_id
           OR submitted_receipt->>'commandId' IS DISTINCT FROM requested_command_id
           OR submitted_receipt->>'inputDigest' IS DISTINCT FROM current_input_digest
           OR submitted_receipt->>'sourceArchiveDigest'
                IS DISTINCT FROM current_source_archive_digest
           OR submitted_receipt->>'pipelineRevisionId'
                IS DISTINCT FROM current_pipeline_revision_id
           OR submitted_receipt->>'pipelineRevisionDigest'
                IS DISTINCT FROM current_pipeline_revision_digest
           OR COALESCE(submitted_receipt->>'executorId', '') COLLATE "C"
                !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
           OR (authorized_runners='' AND (submitted_receipt->>'executorId') LIKE 'pool-%')
           OR (authorized_runners<>'' AND NOT ((submitted_receipt->>'executorId') = ANY(string_to_array(authorized_runners,','))))
           OR submitted_receipt->>'executorProfile'
                IS DISTINCT FROM current_executor_profile
           OR submitted_receipt->>'executorProfile'
                IS DISTINCT FROM 'MATRIX_NATIVE_ISOLATED_V1'
           OR submitted_receipt->>'toolchainImageDigest'
                IS DISTINCT FROM current_toolchain_image_digest
           OR submitted_receipt->>'toolchainImageDigest' IS DISTINCT FROM
                'sha256:07558d5472e9acb5fc5656b485e963602e925e00111b8ad676a804306e711ba3'
           OR COALESCE(submitted_receipt->>'contentDigest', '') COLLATE "C"
                !~ '^sha256:[0-9a-f]{64}$'
           OR NOT (
                (submitted_receipt->>'conclusion' = 'PASSED'
                    AND submitted_receipt#>>'{steps,0,conclusion}' = 'PASSED'
                    AND submitted_receipt#>>'{steps,1,conclusion}' = 'PASSED')
                OR (submitted_receipt->>'conclusion' = 'FAILED' AND (
                    (submitted_receipt#>>'{steps,0,conclusion}' = 'FAILED'
                        AND submitted_receipt#>>'{steps,1,conclusion}' = 'NOT_RUN')
                    OR (submitted_receipt#>>'{steps,0,conclusion}' = 'PASSED'
                        AND submitted_receipt#>>'{steps,1,conclusion}' = 'FAILED')
                ))
                OR (submitted_receipt->>'conclusion' = 'CANCELLED' AND (
                    (submitted_receipt#>>'{steps,0,conclusion}' = 'CANCELLED'
                        AND submitted_receipt#>>'{steps,1,conclusion}' = 'NOT_RUN')
                    OR (submitted_receipt#>>'{steps,0,conclusion}' = 'PASSED'
                        AND submitted_receipt#>>'{steps,1,conclusion}' = 'CANCELLED')
                ))
           )
           OR (requested_state = 'REPORTING'
                AND submitted_receipt->>'conclusion' NOT IN ('PASSED', 'FAILED'))
           OR (requested_state = 'FAILED'
                AND submitted_receipt->>'conclusion' <> 'CANCELLED') THEN
            RAISE EXCEPTION USING
                ERRCODE = '22023',
                MESSAGE = 'build receipt authority is invalid';
        END IF;

        -- A pooled receipt must carry the proof verified by the worker.
        -- Preserve non-pool digests. Only a new claim can change the slot fence.
        IF authorized_runners <> '' AND (
            jsonb_typeof(submitted_receipt->'runnerProof') IS DISTINCT FROM 'object'
            OR ((submitted_receipt->'runnerProof') - ARRAY['requestDigest','fencingToken','publicKey','signature']) <> '{}'::jsonb
            OR jsonb_typeof(submitted_receipt#>'{runnerProof,requestDigest}') IS DISTINCT FROM 'string'
            OR (submitted_receipt#>>'{runnerProof,requestDigest}') COLLATE "C" !~ '^sha256:[0-9a-f]{64}$'
            OR jsonb_typeof(submitted_receipt#>'{runnerProof,fencingToken}') IS DISTINCT FROM 'number'
            OR (submitted_receipt#>>'{runnerProof,fencingToken}') COLLATE "C" !~ '^[1-9][0-9]{0,15}$'
            OR (submitted_receipt#>>'{runnerProof,fencingToken}')::numeric > 9007199254740991
            OR jsonb_typeof(submitted_receipt#>'{runnerProof,publicKey}') IS DISTINCT FROM 'string'
            OR length(submitted_receipt#>>'{runnerProof,publicKey}') > 2731
            OR (submitted_receipt#>>'{runnerProof,publicKey}') COLLATE "C" !~ '^[A-Za-z0-9_-]+$'
            OR jsonb_typeof(submitted_receipt#>'{runnerProof,signature}') IS DISTINCT FROM 'string'
            OR length(submitted_receipt#>>'{runnerProof,signature}') > 1366
            OR (submitted_receipt#>>'{runnerProof,signature}') COLLATE "C" !~ '^[A-Za-z0-9_-]+$'
        ) THEN
            RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='pooled runner proof is invalid';
        END IF;
        expected_receipt_digest := 'sha256:' || encode(sha256(
            int8send(octet_length(convert_to(
                'matrix-devops-build-receipt-v1', 'UTF8'
            ))::bigint)
            || convert_to('matrix-devops-build-receipt-v1', 'UTF8')
            || int8send(octet_length(convert_to(
                submitted_receipt->>'tenantId', 'UTF8'
            ))::bigint) || convert_to(submitted_receipt->>'tenantId', 'UTF8')
            || int8send(octet_length(convert_to(
                submitted_receipt->>'runId', 'UTF8'
            ))::bigint) || convert_to(submitted_receipt->>'runId', 'UTF8')
            || int8send(octet_length(convert_to(
                submitted_receipt->>'commandId', 'UTF8'
            ))::bigint) || convert_to(submitted_receipt->>'commandId', 'UTF8')
            || int8send(octet_length(convert_to(
                submitted_receipt->>'inputDigest', 'UTF8'
            ))::bigint) || convert_to(submitted_receipt->>'inputDigest', 'UTF8')
            || int8send(octet_length(convert_to(
                submitted_receipt->>'sourceArchiveDigest', 'UTF8'
            ))::bigint) || convert_to(submitted_receipt->>'sourceArchiveDigest', 'UTF8')
            || int8send(octet_length(convert_to(
                submitted_receipt->>'pipelineRevisionId', 'UTF8'
            ))::bigint) || convert_to(submitted_receipt->>'pipelineRevisionId', 'UTF8')
            || int8send(octet_length(convert_to(
                submitted_receipt->>'pipelineRevisionDigest', 'UTF8'
            ))::bigint) || convert_to(submitted_receipt->>'pipelineRevisionDigest', 'UTF8')
            || int8send(octet_length(convert_to(
                submitted_receipt->>'executorId', 'UTF8'
            ))::bigint) || convert_to(submitted_receipt->>'executorId', 'UTF8')
            || int8send(octet_length(convert_to(
                submitted_receipt->>'executorProfile', 'UTF8'
            ))::bigint) || convert_to(submitted_receipt->>'executorProfile', 'UTF8')
            || int8send(octet_length(convert_to(
                submitted_receipt->>'toolchainImageDigest', 'UTF8'
            ))::bigint) || convert_to(submitted_receipt->>'toolchainImageDigest', 'UTF8')
            || int8send(octet_length(convert_to(
                submitted_receipt->>'conclusion', 'UTF8'
            ))::bigint) || convert_to(submitted_receipt->>'conclusion', 'UTF8')
            || int8send(1::bigint)
            || int8send(octet_length(convert_to(
                submitted_receipt#>>'{steps,0,kind}', 'UTF8'
            ))::bigint) || convert_to(submitted_receipt#>>'{steps,0,kind}', 'UTF8')
            || int8send(octet_length(convert_to(
                submitted_receipt#>>'{steps,0,conclusion}', 'UTF8'
            ))::bigint) || convert_to(submitted_receipt#>>'{steps,0,conclusion}', 'UTF8')
            || int8send(2::bigint)
            || int8send(octet_length(convert_to(
                submitted_receipt#>>'{steps,1,kind}', 'UTF8'
            ))::bigint) || convert_to(submitted_receipt#>>'{steps,1,kind}', 'UTF8')
            || int8send(octet_length(convert_to(
                submitted_receipt#>>'{steps,1,conclusion}', 'UTF8'
            ))::bigint) || convert_to(submitted_receipt#>>'{steps,1,conclusion}', 'UTF8')
            || CASE WHEN authorized_runners = '' THEN ''::bytea ELSE
                int8send(71::bigint) || convert_to(submitted_receipt#>>'{runnerProof,requestDigest}', 'UTF8')
                || int8send((submitted_receipt#>>'{runnerProof,fencingToken}')::bigint)
                || int8send(octet_length(submitted_receipt#>>'{runnerProof,publicKey}')::bigint)
                || convert_to(submitted_receipt#>>'{runnerProof,publicKey}', 'UTF8')
                || int8send(octet_length(submitted_receipt#>>'{runnerProof,signature}')::bigint)
                || convert_to(submitted_receipt#>>'{runnerProof,signature}', 'UTF8')
            END
        ), 'hex');
        IF submitted_receipt->>'contentDigest' IS DISTINCT FROM
            expected_receipt_digest THEN
            RAISE EXCEPTION USING
                ERRCODE = '22023',
                MESSAGE = 'build receipt digest is invalid';
        END IF;
    END IF;

    IF submitted_receipt IS NOT NULL THEN
        INSERT INTO delivery.build_receipts (
            tenant_id, run_id, command_id, input_digest,
            source_archive_digest, pipeline_revision_id,
            pipeline_revision_digest, executor_id, executor_profile,
            toolchain_image_digest, conclusion, content_digest,
            created_at, document
        ) VALUES (
            requested_tenant_id,
            requested_run_id,
            requested_command_id,
            current_input_digest,
            current_source_archive_digest,
            current_pipeline_revision_id,
            current_pipeline_revision_digest,
            submitted_receipt->>'executorId',
            submitted_receipt->>'executorProfile',
            submitted_receipt->>'toolchainImageDigest',
            submitted_receipt->>'conclusion',
            submitted_receipt->>'contentDigest',
            transaction_timestamp(),
            submitted_receipt
        );
    END IF;

    RETURN delivery.advance_pipeline_run_task(
        requested_tenant_id,
        requested_run_id,
        requested_command_id,
        requested_worker_id,
        expected_fencing_token,
        requested_state,
        requested_reason,
        submitted_run_document,
        submitted_audit_event
    );
END
$function$;

REVOKE ALL ON FUNCTION delivery.complete_build_task(
    text, text, text, text, bigint, text, text, jsonb, jsonb, jsonb
) FROM PUBLIC, matrix_devops_api, matrix_devops_source_fetcher,
       matrix_devops_source_observer;
GRANT EXECUTE ON FUNCTION delivery.complete_build_task(
    text, text, text, text, bigint, text, text, jsonb, jsonb, jsonb
) TO matrix_devops_worker;

CREATE OR REPLACE FUNCTION delivery.complete_check_report_task(
    requested_tenant_id text,
    requested_run_id text,
    requested_command_id text,
    requested_worker_id text,
    expected_fencing_token bigint,
    requested_state text,
    requested_reason text,
    submitted_receipt jsonb,
    submitted_run_document jsonb,
    submitted_audit_event jsonb
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    current_input_digest text;
    current_pipeline_id text;
    current_head_commit text;
    current_adapter_id text;
    current_endpoint_origin text;
    current_source_connection_id text;
    current_repository_binding_id text;
    current_repository_binding_digest text;
    current_external_repository_id text;
    current_repository_path text;
    current_pipeline_revision_id text;
    current_pipeline_revision_digest text;
    current_build_receipt_digest text;
    current_build_conclusion text;
    current_source_directory text;
    current_task_stage text;
    current_task_status text;
    current_lease_owner text;
    current_lease_expires_at timestamptz(6);
    current_fencing_token bigint;
    expected_context text;
    expected_state text;
    expected_description text;
    expected_request_digest text;
    expected_receipt_digest text;
    receipt_required boolean;
    stored_receipt integer;
BEGIN
    SELECT run.input_digest,
           run.pipeline_id,
           run.document#>>'{input,change,headCommit}',
           source.adapter_id,
           source.document#>>'{spec,endpointOrigin}',
           source.id,
           binding_revision.binding_id,
           binding_revision.content_digest,
           binding_revision.external_repository_id,
           binding_revision.document#>>'{spec,repositoryPath}',
           revision.id,
           revision.content_digest,
           build_receipt.content_digest,
           build_receipt.conclusion,
           revision.document#>>'{spec,sourceDirectory}',
           task.stage,
           task.status,
           task.lease_owner,
           task.lease_expires_at,
           task.fencing_token
      INTO current_input_digest,
           current_pipeline_id,
           current_head_commit,
           current_adapter_id,
           current_endpoint_origin,
           current_source_connection_id,
           current_repository_binding_id,
           current_repository_binding_digest,
           current_external_repository_id,
           current_repository_path,
           current_pipeline_revision_id,
           current_pipeline_revision_digest,
           current_build_receipt_digest,
           current_build_conclusion,
           current_source_directory,
           current_task_stage,
           current_task_status,
           current_lease_owner,
           current_lease_expires_at,
           current_fencing_token
      FROM delivery.pipeline_runs AS run
      JOIN delivery.pipeline_run_tasks AS task
        ON task.tenant_id = run.tenant_id
       AND task.run_id = run.id
       AND task.command_id = requested_command_id
      JOIN delivery.repository_binding_revisions AS binding_revision
        ON binding_revision.tenant_id = run.tenant_id
       AND binding_revision.binding_id = run.repository_binding_id
       AND binding_revision.content_digest = run.repository_binding_digest
      JOIN delivery.source_connections AS source
        ON source.tenant_id = binding_revision.tenant_id
       AND source.id = binding_revision.source_connection_id
      JOIN delivery.pipeline_revisions AS revision
        ON revision.tenant_id = run.tenant_id
       AND revision.id = run.pipeline_revision_id
       AND revision.content_digest = run.pipeline_revision_digest
       AND revision.document#>>'{spec,reporterPolicy}' = 'CHANGE_CHECK_V1'
      JOIN delivery.build_receipts AS build_receipt
        ON build_receipt.tenant_id = run.tenant_id
       AND build_receipt.run_id = run.id
       AND build_receipt.input_digest = run.input_digest
       AND build_receipt.pipeline_revision_id = run.pipeline_revision_id
       AND build_receipt.pipeline_revision_digest = run.pipeline_revision_digest
       AND build_receipt.conclusion IN ('PASSED', 'FAILED')
     WHERE run.tenant_id = requested_tenant_id
       AND run.id = requested_run_id
     FOR UPDATE OF run, task;
    IF NOT FOUND
       OR current_task_stage <> 'REPORT'
       OR current_task_status <> 'INTENT'
       OR current_lease_owner IS DISTINCT FROM requested_worker_id
       OR current_fencing_token <> expected_fencing_token
       OR current_lease_expires_at IS NULL
       OR current_lease_expires_at <= clock_timestamp() THEN
        RAISE EXCEPTION USING
            ERRCODE = 'MX412',
            MESSAGE = 'check report task lease or fencing token is stale';
    END IF;

    receipt_required :=
        (requested_state = 'SUCCEEDED'
            AND requested_reason = 'COMPLETED'
            AND current_build_conclusion = 'PASSED')
        OR (requested_state = 'FAILED'
            AND requested_reason = 'VERIFICATION_FAILED'
            AND current_build_conclusion = 'FAILED');
    IF EXISTS (SELECT FROM delivery.workflow_verifications w
                WHERE w.tenant_id=requested_tenant_id AND w.run_id=requested_run_id) THEN
        IF submitted_receipt IS NOT NULL OR NOT (receipt_required OR
            (requested_state='CANCELLED' AND requested_reason='CANCELLED')) THEN
            RAISE EXCEPTION 'invalid workflow result' USING ERRCODE='22023';
        END IF;
        receipt_required := false;
    END IF;
    IF (requested_state = 'SUCCEEDED' AND current_build_conclusion <> 'PASSED')
       OR (requested_state = 'FAILED'
            AND requested_reason = 'VERIFICATION_FAILED'
            AND current_build_conclusion <> 'FAILED')
       OR (receipt_required AND submitted_receipt IS NULL)
       OR (NOT receipt_required AND submitted_receipt IS NOT NULL) THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE = 'check report completion receipt is invalid';
    END IF;

    IF submitted_receipt IS NOT NULL THEN
        IF jsonb_typeof(submitted_receipt) IS DISTINCT FROM 'object'
           OR NOT (submitted_receipt ?& ARRAY[
                'tenantId', 'runId', 'commandId', 'inputDigest',
                'adapterId', 'sourceConnectionId', 'repositoryBindingId',
                'repositoryBindingDigest', 'headCommit',
                'pipelineRevisionId', 'pipelineRevisionDigest',
                'buildReceiptDigest', 'providerStatusId', 'requestDigest',
                'contentDigest'
           ])
           OR (submitted_receipt - ARRAY[
                'tenantId', 'runId', 'commandId', 'inputDigest',
                'adapterId', 'sourceConnectionId', 'repositoryBindingId',
                'repositoryBindingDigest', 'headCommit',
                'pipelineRevisionId', 'pipelineRevisionDigest',
                'buildReceiptDigest', 'providerStatusId', 'requestDigest',
                'contentDigest'
           ]) <> '{}'::jsonb
           OR EXISTS (
                SELECT 1
                  FROM unnest(ARRAY[
                    'tenantId', 'runId', 'commandId', 'inputDigest',
                    'adapterId', 'sourceConnectionId', 'repositoryBindingId',
                    'repositoryBindingDigest', 'headCommit',
                    'pipelineRevisionId', 'pipelineRevisionDigest',
                    'buildReceiptDigest', 'requestDigest', 'contentDigest'
                  ]) AS string_field(name)
                 WHERE jsonb_typeof(submitted_receipt->string_field.name)
                    IS DISTINCT FROM 'string'
           )
           OR jsonb_typeof(submitted_receipt->'providerStatusId')
                IS DISTINCT FROM 'number'
           OR COALESCE(submitted_receipt->>'providerStatusId', '') COLLATE "C"
                !~ '^[1-9][0-9]*$'
           OR NOT pg_input_is_valid(
                COALESCE(submitted_receipt->>'providerStatusId', ''), 'bigint'
           ) THEN
            RAISE EXCEPTION USING
                ERRCODE = '22023',
                MESSAGE = 'check receipt shape is invalid';
        END IF;
        IF (submitted_receipt->>'providerStatusId')::bigint
                NOT BETWEEN 1 AND 9007199254740991
           OR submitted_receipt->>'tenantId' IS DISTINCT FROM requested_tenant_id
           OR submitted_receipt->>'runId' IS DISTINCT FROM requested_run_id
           OR submitted_receipt->>'commandId' IS DISTINCT FROM requested_command_id
           OR submitted_receipt->>'inputDigest' IS DISTINCT FROM current_input_digest
           OR submitted_receipt->>'adapterId' IS DISTINCT FROM current_adapter_id
           OR current_adapter_id NOT IN (__APPROVED_CHECK_ADAPTER_IDS__)
           OR submitted_receipt->>'sourceConnectionId'
                IS DISTINCT FROM current_source_connection_id
           OR submitted_receipt->>'repositoryBindingId'
                IS DISTINCT FROM current_repository_binding_id
           OR submitted_receipt->>'repositoryBindingDigest'
                IS DISTINCT FROM current_repository_binding_digest
           OR submitted_receipt->>'headCommit' IS DISTINCT FROM current_head_commit
           OR current_head_commit COLLATE "C" !~ '^[0-9a-f]{40}$'
           OR submitted_receipt->>'pipelineRevisionId'
                IS DISTINCT FROM current_pipeline_revision_id
           OR submitted_receipt->>'pipelineRevisionDigest'
                IS DISTINCT FROM current_pipeline_revision_digest
           OR submitted_receipt->>'buildReceiptDigest'
                IS DISTINCT FROM current_build_receipt_digest
           OR COALESCE(submitted_receipt->>'requestDigest', '') COLLATE "C"
                !~ '^sha256:[0-9a-f]{64}$'
           OR COALESCE(submitted_receipt->>'contentDigest', '') COLLATE "C"
                !~ '^sha256:[0-9a-f]{64}$' THEN
            RAISE EXCEPTION USING
                ERRCODE = '22023',
                MESSAGE = 'check receipt authority is invalid';
        END IF;

        expected_context := 'matrix/' || current_pipeline_id || '/'
            || requested_run_id;
        expected_state := CASE current_build_conclusion
            WHEN 'PASSED' THEN 'success'
            WHEN 'FAILED' THEN 'failure'
            ELSE NULL
        END;
        expected_description := CASE current_build_conclusion
            WHEN 'PASSED' THEN 'Matrix verification passed'
            WHEN 'FAILED' THEN 'Matrix verification failed'
            ELSE NULL
        END;
        IF current_source_directory IS NOT NULL THEN
            expected_description := expected_description || ' (directory: ' || current_source_directory || ')';
        END IF;
        expected_request_digest := 'sha256:' || encode(sha256(
            int8send(octet_length(convert_to(
                'matrix-devops-check-request-v1', 'UTF8'
            ))::bigint)
            || convert_to('matrix-devops-check-request-v1', 'UTF8')
            || int8send(octet_length(convert_to(
                requested_command_id, 'UTF8'
            ))::bigint) || convert_to(requested_command_id, 'UTF8')
            || int8send(octet_length(convert_to(
                current_input_digest, 'UTF8'
            ))::bigint) || convert_to(current_input_digest, 'UTF8')
            || int8send(octet_length(convert_to(
                current_adapter_id, 'UTF8'
            ))::bigint) || convert_to(current_adapter_id, 'UTF8')
            || int8send(octet_length(convert_to(
                current_endpoint_origin, 'UTF8'
            ))::bigint) || convert_to(current_endpoint_origin, 'UTF8')
            || int8send(octet_length(convert_to(
                current_repository_binding_id, 'UTF8'
            ))::bigint) || convert_to(current_repository_binding_id, 'UTF8')
            || int8send(octet_length(convert_to(
                current_repository_binding_digest, 'UTF8'
            ))::bigint) || convert_to(current_repository_binding_digest, 'UTF8')
            || int8send(octet_length(convert_to(
                current_external_repository_id, 'UTF8'
            ))::bigint) || convert_to(current_external_repository_id, 'UTF8')
            || int8send(octet_length(convert_to(
                current_repository_path, 'UTF8'
            ))::bigint) || convert_to(current_repository_path, 'UTF8')
            || int8send(octet_length(convert_to(
                current_head_commit, 'UTF8'
            ))::bigint) || convert_to(current_head_commit, 'UTF8')
            || int8send(octet_length(convert_to(
                current_pipeline_id, 'UTF8'
            ))::bigint) || convert_to(current_pipeline_id, 'UTF8')
            || int8send(octet_length(convert_to(
                current_pipeline_revision_id, 'UTF8'
            ))::bigint) || convert_to(current_pipeline_revision_id, 'UTF8')
            || int8send(octet_length(convert_to(
                current_pipeline_revision_digest, 'UTF8'
            ))::bigint) || convert_to(current_pipeline_revision_digest, 'UTF8')
            || int8send(octet_length(convert_to(
                current_build_receipt_digest, 'UTF8'
            ))::bigint) || convert_to(current_build_receipt_digest, 'UTF8')
            || int8send(octet_length(convert_to(
                expected_context, 'UTF8'
            ))::bigint) || convert_to(expected_context, 'UTF8')
            || int8send(octet_length(convert_to(
                expected_state, 'UTF8'
            ))::bigint) || convert_to(expected_state, 'UTF8')
            || int8send(octet_length(convert_to(
                expected_description, 'UTF8'
            ))::bigint) || convert_to(expected_description, 'UTF8')
            || int8send(0::bigint)
        ), 'hex');
        IF submitted_receipt->>'requestDigest' IS DISTINCT FROM
            expected_request_digest THEN
            RAISE EXCEPTION USING
                ERRCODE = '22023',
                MESSAGE = 'check request digest is invalid';
        END IF;

        expected_receipt_digest := 'sha256:' || encode(sha256(
            int8send(octet_length(convert_to(
                'matrix-devops-check-receipt-v1', 'UTF8'
            ))::bigint)
            || convert_to('matrix-devops-check-receipt-v1', 'UTF8')
            || int8send(octet_length(convert_to(
                requested_tenant_id, 'UTF8'
            ))::bigint) || convert_to(requested_tenant_id, 'UTF8')
            || int8send(octet_length(convert_to(
                requested_run_id, 'UTF8'
            ))::bigint) || convert_to(requested_run_id, 'UTF8')
            || int8send(octet_length(convert_to(
                requested_command_id, 'UTF8'
            ))::bigint) || convert_to(requested_command_id, 'UTF8')
            || int8send(octet_length(convert_to(
                current_input_digest, 'UTF8'
            ))::bigint) || convert_to(current_input_digest, 'UTF8')
            || int8send(octet_length(convert_to(
                current_adapter_id, 'UTF8'
            ))::bigint) || convert_to(current_adapter_id, 'UTF8')
            || int8send(octet_length(convert_to(
                current_source_connection_id, 'UTF8'
            ))::bigint) || convert_to(current_source_connection_id, 'UTF8')
            || int8send(octet_length(convert_to(
                current_repository_binding_id, 'UTF8'
            ))::bigint) || convert_to(current_repository_binding_id, 'UTF8')
            || int8send(octet_length(convert_to(
                current_repository_binding_digest, 'UTF8'
            ))::bigint) || convert_to(current_repository_binding_digest, 'UTF8')
            || int8send(octet_length(convert_to(
                current_head_commit, 'UTF8'
            ))::bigint) || convert_to(current_head_commit, 'UTF8')
            || int8send(octet_length(convert_to(
                current_pipeline_revision_id, 'UTF8'
            ))::bigint) || convert_to(current_pipeline_revision_id, 'UTF8')
            || int8send(octet_length(convert_to(
                current_pipeline_revision_digest, 'UTF8'
            ))::bigint) || convert_to(current_pipeline_revision_digest, 'UTF8')
            || int8send(octet_length(convert_to(
                current_build_receipt_digest, 'UTF8'
            ))::bigint) || convert_to(current_build_receipt_digest, 'UTF8')
            || int8send(octet_length(convert_to(
                submitted_receipt->>'providerStatusId', 'UTF8'
            ))::bigint) || convert_to(
                submitted_receipt->>'providerStatusId', 'UTF8'
            )
            || int8send(octet_length(convert_to(
                expected_request_digest, 'UTF8'
            ))::bigint) || convert_to(expected_request_digest, 'UTF8')
        ), 'hex');
        IF submitted_receipt->>'contentDigest' IS DISTINCT FROM
            expected_receipt_digest THEN
            RAISE EXCEPTION USING
                ERRCODE = '22023',
                MESSAGE = 'check receipt digest is invalid';
        END IF;

        INSERT INTO delivery.check_receipts (
            tenant_id, run_id, command_id, input_digest, adapter_id,
            source_connection_id, repository_binding_id,
            repository_binding_digest, head_commit, pipeline_revision_id,
            pipeline_revision_digest, build_receipt_digest,
            provider_status_id, request_digest, content_digest,
            created_at, document
        ) VALUES (
            requested_tenant_id, requested_run_id, requested_command_id,
            current_input_digest, current_adapter_id,
            current_source_connection_id, current_repository_binding_id,
            current_repository_binding_digest, current_head_commit,
            current_pipeline_revision_id, current_pipeline_revision_digest,
            current_build_receipt_digest,
            (submitted_receipt->>'providerStatusId')::bigint,
            expected_request_digest, expected_receipt_digest,
            transaction_timestamp(), submitted_receipt
        )
        ON CONFLICT (tenant_id, run_id) DO UPDATE
           SET document = check_receipts.document
         WHERE check_receipts.document = excluded.document
        RETURNING 1 INTO stored_receipt;
        IF stored_receipt IS DISTINCT FROM 1 THEN
            RAISE EXCEPTION USING
                ERRCODE = '55000',
                MESSAGE = 'check receipt conflicts with stored evidence';
        END IF;
    ELSIF EXISTS (
        SELECT 1
          FROM delivery.check_receipts AS receipt
         WHERE receipt.tenant_id = requested_tenant_id
           AND receipt.run_id = requested_run_id
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE = 'receipt-free completion conflicts with stored check evidence';
    END IF;

    RETURN delivery.advance_pipeline_run_task(
        requested_tenant_id,
        requested_run_id,
        requested_command_id,
        requested_worker_id,
        expected_fencing_token,
        requested_state,
        requested_reason,
        submitted_run_document,
        submitted_audit_event
    );
END
$function$;

REVOKE ALL ON FUNCTION delivery.complete_check_report_task(
    text, text, text, text, bigint, text, text, jsonb, jsonb, jsonb
) FROM PUBLIC, matrix_devops_api, matrix_devops_source_fetcher,
       matrix_devops_source_observer, matrix_devops_worker,
       matrix_devops_check_reporter;
GRANT EXECUTE ON FUNCTION delivery.complete_check_report_task(
    text, text, text, text, bigint, text, text, jsonb, jsonb, jsonb
) TO matrix_devops_check_reporter;

CREATE OR REPLACE FUNCTION delivery.complete_source_fetch_task(
    requested_tenant_id text,
    requested_run_id text,
    requested_command_id text,
    requested_worker_id text,
    expected_fencing_token bigint,
    requested_state text,
    requested_reason text,
    submitted_receipt jsonb,
    submitted_run_document jsonb,
    submitted_audit_event jsonb
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    trial boolean;
    current_input_digest text;
    current_run_document jsonb;
    current_task_stage text;
    current_task_status text;
    current_lease_owner text;
    current_lease_expires_at timestamptz(6);
    current_fencing_token bigint;
BEGIN
    SELECT coalesce(revision.document#>'{spec,verificationGraph,mergeCandidate}'='true'::jsonb, false),
           run.input_digest,
           run.document,
           task.stage,
           task.status,
           task.lease_owner,
           task.lease_expires_at,
           task.fencing_token
      INTO trial, current_input_digest,
           current_run_document,
           current_task_stage,
           current_task_status,
           current_lease_owner,
           current_lease_expires_at,
           current_fencing_token
      FROM delivery.pipeline_runs AS run
      JOIN delivery.pipeline_revisions AS revision
        ON revision.tenant_id = run.tenant_id AND revision.id = run.pipeline_revision_id
       AND revision.content_digest = run.pipeline_revision_digest
      JOIN delivery.pipeline_run_tasks AS task
        ON task.tenant_id = run.tenant_id
       AND task.run_id = run.id
       AND task.command_id = requested_command_id
     WHERE run.tenant_id = requested_tenant_id
       AND run.id = requested_run_id
     FOR UPDATE OF run, task;
    IF NOT FOUND
       OR current_task_stage <> 'FETCH'
       OR current_task_status <> 'INTENT'
       OR current_lease_owner IS DISTINCT FROM requested_worker_id
       OR current_fencing_token <> expected_fencing_token
       OR current_lease_expires_at IS NULL
       OR current_lease_expires_at <= clock_timestamp() THEN
        RAISE EXCEPTION USING
            ERRCODE = 'MX412',
            MESSAGE = 'source fetch task lease or fencing token is stale';
    END IF;

    -- Only this fenced FETCH can attach trial evidence. The immutable revision
    -- selects the source mode, never a field supplied by the caller.
    IF current_run_document ? 'mergeTrial' OR
       (CASE
       WHEN trial AND requested_state='VERIFYING' THEN
            jsonb_typeof(submitted_receipt->'mergeBase') IS DISTINCT FROM 'string'
            OR (submitted_receipt->>'mergeBase') COLLATE "C" !~ '^([0-9a-f]{40}|[0-9a-f]{64})$'
            OR (submitted_receipt->>'mergeBase') ~ '^0+$'
            OR length(submitted_receipt->>'mergeBase') <> length(submitted_receipt->>'headCommit')
            OR length(submitted_receipt->>'mergeBase') <> length(submitted_receipt->>'trustedBaseCommit')
            OR submitted_run_document->'mergeTrial' IS DISTINCT FROM jsonb_build_object(
                'status','PREPARED','mergeBase',submitted_receipt->>'mergeBase','archiveDigest',submitted_receipt->>'archiveDigest')
       WHEN trial AND requested_state='FAILED' THEN
            submitted_run_document->'mergeTrial' IS DISTINCT FROM '{"status":"UNAVAILABLE"}'::jsonb
            AND (requested_reason IS DISTINCT FROM 'SOURCE_UNAVAILABLE'
                 OR submitted_run_document->'mergeTrial' IS DISTINCT FROM '{"status":"CONFLICT"}'::jsonb)
       ELSE submitted_run_document ? 'mergeTrial' OR coalesce(submitted_receipt ? 'mergeBase',false)
       END) THEN
        RAISE EXCEPTION 'invalid source trial evidence' USING ERRCODE='22023';
    END IF;

    IF requested_state = 'VERIFYING' THEN
        IF requested_reason IS NOT NULL
           OR jsonb_typeof(submitted_receipt) IS DISTINCT FROM 'object'
           OR NOT (submitted_receipt ?& ARRAY[
                'tenantId', 'runId', 'commandId', 'inputDigest',
                'headCommit', 'trustedBaseCommit', 'mediaType',
                'archiveDigest', 'archiveBytes', 'expandedBytes', 'pathCount'
           ])
           OR (submitted_receipt - ARRAY[
                'mergeBase',
                'tenantId', 'runId', 'commandId', 'inputDigest',
                'headCommit', 'trustedBaseCommit', 'mediaType',
                'archiveDigest', 'archiveBytes', 'expandedBytes', 'pathCount'
           ]) <> '{}'::jsonb
           OR EXISTS (
                SELECT 1
                  FROM unnest(ARRAY[
                    'tenantId', 'runId', 'commandId', 'inputDigest',
                    'headCommit', 'trustedBaseCommit', 'mediaType',
                    'archiveDigest'
                  ]) AS string_field(name)
                 WHERE jsonb_typeof(submitted_receipt->string_field.name)
                    IS DISTINCT FROM 'string'
           )
           OR EXISTS (
                SELECT 1
                  FROM unnest(ARRAY[
                    'archiveBytes', 'expandedBytes', 'pathCount'
                  ]) AS number_field(name)
                 WHERE jsonb_typeof(submitted_receipt->number_field.name)
                    IS DISTINCT FROM 'number'
           )
           OR submitted_receipt->>'tenantId' IS DISTINCT FROM requested_tenant_id
           OR submitted_receipt->>'runId' IS DISTINCT FROM requested_run_id
           OR submitted_receipt->>'commandId' IS DISTINCT FROM requested_command_id
           OR submitted_receipt->>'inputDigest' IS DISTINCT FROM current_input_digest
           OR submitted_receipt->>'headCommit' IS DISTINCT FROM
                current_run_document#>>'{input,change,headCommit}'
           OR submitted_receipt->>'trustedBaseCommit' IS DISTINCT FROM
                current_run_document#>>'{input,change,trustedBaseCommit}'
           OR submitted_receipt->>'mediaType' IS DISTINCT FROM
                'application/vnd.matrix.devops.source.v1+tar+gzip'
           OR COALESCE(submitted_receipt->>'archiveDigest', '') COLLATE "C"
                !~ '^sha256:[0-9a-f]{64}$'
           OR NOT (CASE
                WHEN COALESCE(submitted_receipt->>'archiveBytes', '') COLLATE "C"
                    ~ '^[1-9][0-9]*$'
                THEN (submitted_receipt->>'archiveBytes')::numeric
                    BETWEEN 1 AND 67108864
                ELSE false
           END)
           OR NOT (CASE
                WHEN COALESCE(submitted_receipt->>'expandedBytes', '') COLLATE "C"
                    ~ '^[0-9]+$'
                THEN (submitted_receipt->>'expandedBytes')::numeric
                    BETWEEN 0 AND 536870912
                ELSE false
           END)
           OR NOT (CASE
                WHEN COALESCE(submitted_receipt->>'pathCount', '') COLLATE "C"
                    ~ '^[0-9]+$'
                THEN (submitted_receipt->>'pathCount')::numeric
                    BETWEEN 0 AND 20000
                ELSE false
           END) THEN
            RAISE EXCEPTION USING
                ERRCODE = '22023',
                MESSAGE = 'source archive receipt is invalid';
        END IF;

        INSERT INTO delivery.source_archives (
            tenant_id, run_id, command_id, input_digest,
            archive_digest, archive_bytes, expanded_bytes, path_count,
            head_commit, trusted_base_commit, media_type, created_at
        ) VALUES (
            requested_tenant_id,
            requested_run_id,
            requested_command_id,
            current_input_digest,
            submitted_receipt->>'archiveDigest',
            (submitted_receipt->>'archiveBytes')::bigint,
            (submitted_receipt->>'expandedBytes')::bigint,
            (submitted_receipt->>'pathCount')::bigint,
            submitted_receipt->>'headCommit',
            submitted_receipt->>'trustedBaseCommit',
            submitted_receipt->>'mediaType',
            transaction_timestamp()
        );
    ELSIF submitted_receipt IS NOT NULL THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE = 'terminal source fetch completion cannot store a receipt';
    END IF;

    RETURN delivery.advance_pipeline_run_task(
        requested_tenant_id,
        requested_run_id,
        requested_command_id,
        requested_worker_id,
        expected_fencing_token,
        requested_state,
        requested_reason,
        submitted_run_document,
        submitted_audit_event
    );
END
$function$;

REVOKE ALL ON FUNCTION delivery.complete_source_fetch_task(
    text, text, text, text, bigint, text, text, jsonb, jsonb, jsonb
) FROM PUBLIC, matrix_devops_api, matrix_devops_source_observer,
       matrix_devops_worker;
GRANT EXECUTE ON FUNCTION delivery.complete_source_fetch_task(
    text, text, text, text, bigint, text, text, jsonb, jsonb, jsonb
) TO matrix_devops_source_fetcher;

CREATE OR REPLACE FUNCTION delivery.mark_pipeline_run_report_uncertain(
    requested_tenant_id text,
    requested_run_id text,
    requested_command_id text,
    requested_worker_id text,
    expected_fencing_token bigint,
    requested_next_attempt_at timestamptz
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    current_state text;
    current_stage text;
    current_resource_version bigint;
    current_updated_at timestamptz(6);
    current_run_document jsonb;
    current_task_status text;
    current_lease_owner text;
    current_lease_expires_at timestamptz(6);
    current_fencing_token bigint;
    effective_now timestamptz(6);
    effective_time_text text;
    next_document jsonb;
BEGIN
    IF requested_tenant_id IS NULL
       OR requested_tenant_id COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR requested_run_id IS NULL
       OR requested_run_id COLLATE "C" !~ '^pipeline-run-[0-9a-f]{48}$'
       OR requested_command_id IS NULL
       OR requested_command_id COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR requested_worker_id IS NULL
       OR requested_worker_id COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR expected_fencing_token IS NULL
       OR expected_fencing_token NOT BETWEEN 1 AND 9007199254740991
       OR requested_next_attempt_at IS NULL
       OR date_trunc('microseconds', requested_next_attempt_at)
            <> requested_next_attempt_at
       OR requested_next_attempt_at <= transaction_timestamp()
       OR requested_next_attempt_at > transaction_timestamp() + interval '24 hours' THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE = 'PipelineRun report uncertainty parameters are invalid';
    END IF;

    SELECT run.state,
           run.stage,
           run.resource_version,
           run.updated_at,
           run.document,
           task.status,
           task.lease_owner,
           task.lease_expires_at,
           task.fencing_token
      INTO current_state,
           current_stage,
           current_resource_version,
           current_updated_at,
           current_run_document,
           current_task_status,
           current_lease_owner,
           current_lease_expires_at,
           current_fencing_token
      FROM delivery.pipeline_runs AS run
      JOIN delivery.pipeline_run_tasks AS task
        ON task.tenant_id = run.tenant_id
       AND task.run_id = run.id
       AND task.command_id = requested_command_id
       AND task.stage = 'REPORT'
     WHERE run.tenant_id = requested_tenant_id
       AND run.id = requested_run_id
     FOR UPDATE OF run, task;
    IF NOT FOUND
       OR current_state <> 'REPORTING'
       OR current_stage <> 'REPORT'
       OR current_task_status <> 'INTENT'
       OR current_lease_owner IS DISTINCT FROM requested_worker_id
       OR current_fencing_token <> expected_fencing_token
       OR current_lease_expires_at IS NULL
       OR current_lease_expires_at <= clock_timestamp() THEN
        RAISE EXCEPTION USING
            ERRCODE = 'MX412',
            MESSAGE = 'PipelineRun task lease or fencing token is stale';
    END IF;
    IF current_resource_version >= 9007199254740991 THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE = 'PipelineRun resource version is exhausted';
    END IF;

    effective_now := greatest(
        transaction_timestamp(),
        current_updated_at + interval '1 microsecond'
    );
    effective_time_text := to_char(
        effective_now AT TIME ZONE 'UTC',
        'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'
    );
    next_document := jsonb_set(
        jsonb_set(
            current_run_document,
            '{status}',
            jsonb_build_object(
                'state', 'RECONCILING',
                'stage', 'REPORT',
                'reason', 'EXTERNAL_EFFECT_UNCERTAIN',
                'resourceVersion', current_resource_version + 1,
                'observedAt', effective_time_text
            ),
            false
        ),
        '{updatedAt}', to_jsonb(effective_time_text), false
    );
    IF current_run_document#>'{status,cancellationRequestedAt}' IS NOT NULL THEN
        next_document := jsonb_set(
            next_document,
            '{status,cancellationRequestedAt}',
            current_run_document#>'{status,cancellationRequestedAt}',
            true
        );
    END IF;
    UPDATE delivery.pipeline_runs AS transitioned
       SET state = 'RECONCILING',
           stage = 'REPORT',
           reason = 'EXTERNAL_EFFECT_UNCERTAIN',
           resource_version = current_resource_version + 1,
           updated_at = effective_now,
           document = next_document
     WHERE transitioned.tenant_id = requested_tenant_id
       AND transitioned.id = requested_run_id;
    UPDATE delivery.pipeline_run_tasks AS uncertain
       SET available_at = requested_next_attempt_at,
           lease_owner = NULL,
           lease_expires_at = NULL,
           updated_at = effective_now
     WHERE uncertain.tenant_id = requested_tenant_id
       AND uncertain.run_id = requested_run_id
       AND uncertain.command_id = requested_command_id;
    RETURN next_document;
END
$function$;

REVOKE ALL ON FUNCTION delivery.mark_pipeline_run_report_uncertain(
    text, text, text, text, bigint, timestamptz
) FROM PUBLIC, matrix_devops_api, matrix_devops_worker,
       matrix_devops_source_fetcher, matrix_devops_source_observer,
       matrix_devops_check_reporter;
GRANT EXECUTE ON FUNCTION delivery.mark_pipeline_run_report_uncertain(
    text, text, text, text, bigint, timestamptz
) TO matrix_devops_check_reporter;

CREATE OR REPLACE FUNCTION delivery.defer_pipeline_run_reconciliation(
    requested_tenant_id text,
    requested_run_id text,
    requested_command_id text,
    requested_worker_id text,
    expected_fencing_token bigint,
    requested_next_attempt_at timestamptz
)
RETURNS bigint
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    current_attempts bigint;
    affected_rows bigint;
BEGIN
    IF requested_tenant_id IS NULL
       OR requested_tenant_id COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR requested_run_id IS NULL
       OR requested_run_id COLLATE "C" !~ '^pipeline-run-[0-9a-f]{48}$'
       OR requested_command_id IS NULL
       OR requested_command_id COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR requested_worker_id IS NULL
       OR requested_worker_id COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR expected_fencing_token IS NULL
       OR expected_fencing_token NOT BETWEEN 1 AND 9007199254740991
       OR requested_next_attempt_at IS NULL
       OR date_trunc('microseconds', requested_next_attempt_at)
            <> requested_next_attempt_at
       OR requested_next_attempt_at <= transaction_timestamp()
       OR requested_next_attempt_at > transaction_timestamp() + interval '24 hours' THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE = 'PipelineRun reconciliation deferral parameters are invalid';
    END IF;

    SELECT task.reconciliation_attempts
      INTO current_attempts
      FROM delivery.pipeline_runs AS run
      JOIN delivery.pipeline_run_tasks AS task
        ON task.tenant_id = run.tenant_id
       AND task.run_id = run.id
       AND task.command_id = requested_command_id
       AND task.stage = 'REPORT'
     WHERE run.tenant_id = requested_tenant_id
       AND run.id = requested_run_id
       AND run.state = 'RECONCILING'
       AND task.status = 'INTENT'
       AND task.lease_owner = requested_worker_id
       AND task.fencing_token = expected_fencing_token
       AND task.lease_expires_at > clock_timestamp()
     FOR UPDATE OF run, task;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING
            ERRCODE = 'MX412',
            MESSAGE = 'PipelineRun task lease or fencing token is stale';
    END IF;
    IF current_attempts >= 10 THEN
        RAISE EXCEPTION USING
            ERRCODE = 'MX410',
            MESSAGE = 'PipelineRun reconciliation attempts are exhausted';
    END IF;

    UPDATE delivery.pipeline_run_tasks AS deferred
       SET reconciliation_attempts = current_attempts + 1,
           available_at = requested_next_attempt_at,
           lease_owner = NULL,
           lease_expires_at = NULL,
           updated_at = transaction_timestamp()
     WHERE deferred.tenant_id = requested_tenant_id
       AND deferred.run_id = requested_run_id
       AND deferred.command_id = requested_command_id;
    GET DIAGNOSTICS affected_rows = ROW_COUNT;
    IF affected_rows <> 1 THEN
        RAISE EXCEPTION USING
            ERRCODE = 'MX412',
            MESSAGE = 'PipelineRun task lease or fencing token is stale';
    END IF;
    RETURN current_attempts + 1;
END
$function$;

REVOKE ALL ON FUNCTION delivery.defer_pipeline_run_reconciliation(
    text, text, text, text, bigint, timestamptz
) FROM PUBLIC, matrix_devops_api, matrix_devops_worker,
       matrix_devops_source_fetcher, matrix_devops_source_observer,
       matrix_devops_check_reporter;
GRANT EXECUTE ON FUNCTION delivery.defer_pipeline_run_reconciliation(
    text, text, text, text, bigint, timestamptz
) TO matrix_devops_check_reporter;

CREATE OR REPLACE FUNCTION delivery.claim_audit_event(
    requested_worker_id text,
    requested_lease_seconds integer
)
RETURNS TABLE (
    tenant_id text,
    event_id text,
    attempts integer,
    fencing_token bigint,
    lease_expires_at timestamptz,
    document jsonb
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
BEGIN
    IF requested_worker_id IS NULL
       OR requested_worker_id COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR requested_lease_seconds IS NULL
       OR requested_lease_seconds NOT BETWEEN 1 AND 300 THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE = 'Audit claim parameters are invalid';
    END IF;
    RETURN QUERY
    WITH candidate AS (
        SELECT pending.tenant_id, pending.event_id
          FROM delivery.audit_outbox AS pending
         WHERE pending.attempts < 100
           AND pending.fencing_token < 9007199254740991
           AND (
                (pending.status IN ('PENDING', 'RETRY')
                    AND pending.available_at <= transaction_timestamp())
                OR (pending.status = 'LEASED'
                    AND pending.lease_expires_at <= transaction_timestamp())
           )
         ORDER BY pending.available_at, pending.created_at,
                  pending.tenant_id COLLATE "C", pending.event_id COLLATE "C"
         LIMIT 1
         FOR UPDATE SKIP LOCKED
    )
    UPDATE delivery.audit_outbox AS claimed
       SET status = 'LEASED',
           attempts = claimed.attempts + 1,
           lease_owner = requested_worker_id,
           lease_expires_at = transaction_timestamp()
                + make_interval(secs => requested_lease_seconds),
           fencing_token = claimed.fencing_token + 1,
           last_error_code = NULL,
           delivered_at = NULL,
           updated_at = transaction_timestamp()
      FROM candidate
     WHERE claimed.tenant_id = candidate.tenant_id
       AND claimed.event_id = candidate.event_id
    RETURNING claimed.tenant_id, claimed.event_id, claimed.attempts,
              claimed.fencing_token, claimed.lease_expires_at, claimed.document;
END
$function$;

REVOKE ALL ON FUNCTION delivery.claim_audit_event(text, integer)
    FROM PUBLIC, matrix_devops_api;
GRANT EXECUTE ON FUNCTION delivery.claim_audit_event(text, integer)
    TO matrix_devops_worker;

CREATE OR REPLACE FUNCTION delivery.complete_audit_event(
    requested_tenant_id text,
    requested_event_id text,
    requested_worker_id text,
    expected_fencing_token bigint,
    requested_outcome text,
    requested_retry_at timestamptz,
    requested_error_code text
)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    affected_rows bigint;
BEGIN
    IF requested_tenant_id IS NULL
       OR requested_tenant_id COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR requested_event_id IS NULL
       OR requested_event_id COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR requested_worker_id IS NULL
       OR requested_worker_id COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR expected_fencing_token IS NULL
       OR expected_fencing_token NOT BETWEEN 1 AND 9007199254740991
       OR requested_outcome NOT IN ('DELIVERED', 'RETRY', 'DEAD_LETTER')
       OR (requested_outcome = 'RETRY'
            AND (requested_retry_at IS NULL
                OR requested_retry_at <= transaction_timestamp()
                OR requested_retry_at > transaction_timestamp() + interval '24 hours'))
       OR (requested_outcome <> 'RETRY' AND requested_retry_at IS NOT NULL)
       OR (requested_outcome = 'DEAD_LETTER'
            AND (requested_error_code IS NULL
                OR requested_error_code COLLATE "C" !~ '^[A-Z][A-Z0-9_]{0,63}$'))
       OR (requested_outcome <> 'DEAD_LETTER' AND requested_error_code IS NOT NULL) THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE = 'Audit completion parameters are invalid';
    END IF;

    UPDATE delivery.audit_outbox AS event
       SET status = requested_outcome,
           available_at = CASE
                WHEN requested_outcome = 'RETRY' THEN requested_retry_at
                ELSE event.available_at
           END,
           lease_owner = NULL,
           lease_expires_at = NULL,
           last_error_code = CASE
                WHEN requested_outcome = 'DEAD_LETTER' THEN requested_error_code
                ELSE NULL
           END,
           delivered_at = CASE
                WHEN requested_outcome = 'DELIVERED' THEN transaction_timestamp()
                ELSE NULL
           END,
           updated_at = transaction_timestamp()
     WHERE event.tenant_id = requested_tenant_id
       AND event.event_id = requested_event_id
       AND event.status = 'LEASED'
       AND event.lease_owner = requested_worker_id
       AND event.fencing_token = expected_fencing_token
       AND event.lease_expires_at > clock_timestamp();
    GET DIAGNOSTICS affected_rows = ROW_COUNT;
    IF affected_rows <> 1 THEN
        RAISE EXCEPTION USING
            ERRCODE = 'MX412',
            MESSAGE = 'Audit event lease or fencing token is stale';
    END IF;
END
$function$;

REVOKE ALL ON FUNCTION delivery.complete_audit_event(
    text, text, text, bigint, text, timestamptz, text
) FROM PUBLIC, matrix_devops_api;
GRANT EXECUTE ON FUNCTION delivery.complete_audit_event(
    text, text, text, bigint, text, timestamptz, text
) TO matrix_devops_worker;

CREATE OR REPLACE FUNCTION delivery.audit_outbox_snapshot()
RETURNS TABLE (
    pending_count bigint,
    leased_count bigint,
    retry_count bigint,
    delivered_count bigint,
    dead_letter_count bigint,
    expired_lease_count bigint
)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
    SELECT
        count(*) FILTER (WHERE status = 'PENDING'),
        count(*) FILTER (WHERE status = 'LEASED'),
        count(*) FILTER (WHERE status = 'RETRY'),
        count(*) FILTER (WHERE status = 'DELIVERED'),
        count(*) FILTER (WHERE status = 'DEAD_LETTER'),
        count(*) FILTER (
            WHERE status = 'LEASED'
              AND lease_expires_at <= transaction_timestamp()
        )
    FROM delivery.audit_outbox
$function$;

REVOKE ALL ON FUNCTION delivery.audit_outbox_snapshot()
    FROM PUBLIC, matrix_devops_api;
GRANT EXECUTE ON FUNCTION delivery.audit_outbox_snapshot()
    TO matrix_devops_worker;

DROP POLICY IF EXISTS owner_source_contract_upgrade
    ON delivery.source_connections;
CREATE POLICY owner_source_contract_upgrade
    ON delivery.source_connections
    TO matrix_devops_owner USING (true) WITH CHECK (true);
DROP POLICY IF EXISTS owner_source_contract_upgrade
    ON delivery.repository_bindings;
CREATE POLICY owner_source_contract_upgrade
    ON delivery.repository_bindings
    TO matrix_devops_owner USING (true) WITH CHECK (true);
DROP POLICY IF EXISTS owner_source_contract_upgrade
    ON delivery.repository_binding_revisions;
CREATE POLICY owner_source_contract_upgrade
    ON delivery.repository_binding_revisions
    TO matrix_devops_owner USING (true) WITH CHECK (true);
DROP POLICY IF EXISTS owner_source_contract_upgrade
    ON delivery.mutations;
CREATE POLICY owner_source_contract_upgrade
    ON delivery.mutations
    TO matrix_devops_owner USING (true) WITH CHECK (true);

DO $matrix_devops_exact_source_origin$
BEGIN
    IF EXISTS (
        SELECT 1
          FROM delivery.source_connections
         WHERE document#>'{spec,allowedEndpointOrigins}' IS NOT NULL
           AND CASE
                WHEN jsonb_typeof(document#>'{spec,allowedEndpointOrigins}') = 'array'
                THEN jsonb_array_length(document#>'{spec,allowedEndpointOrigins}') <> 1
                  OR (
                    document#>'{spec,endpointOrigin}' IS NOT NULL
                    AND document#>>'{spec,endpointOrigin}'
                        IS DISTINCT FROM document#>>'{spec,allowedEndpointOrigins,0}'
                  )
                ELSE true
               END
    ) OR EXISTS (
        SELECT 1
          FROM delivery.mutations
         WHERE result_document#>'{sourceConnection,spec,allowedEndpointOrigins}' IS NOT NULL
           AND CASE
                WHEN jsonb_typeof(result_document#>'{sourceConnection,spec,allowedEndpointOrigins}') = 'array'
                THEN jsonb_array_length(result_document#>'{sourceConnection,spec,allowedEndpointOrigins}') <> 1
                  OR (
                    result_document#>'{sourceConnection,spec,endpointOrigin}' IS NOT NULL
                    AND result_document#>>'{sourceConnection,spec,endpointOrigin}'
                        IS DISTINCT FROM result_document#>>'{sourceConnection,spec,allowedEndpointOrigins,0}'
                  )
                ELSE true
               END
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '22023',
            MESSAGE = 'legacy SourceConnection must contain exactly one endpoint origin';
    END IF;
END
$matrix_devops_exact_source_origin$;

UPDATE delivery.source_connections
   SET document = jsonb_set(
        document #- '{spec,allowedEndpointOrigins}',
        '{spec,endpointOrigin}',
        document#>'{spec,allowedEndpointOrigins,0}',
        true
   )
 WHERE document#>'{spec,allowedEndpointOrigins}' IS NOT NULL;

UPDATE delivery.mutations
   SET result_document = jsonb_set(
        result_document #- '{sourceConnection,spec,allowedEndpointOrigins}',
        '{sourceConnection,spec,endpointOrigin}',
        result_document#>'{sourceConnection,spec,allowedEndpointOrigins,0}',
        true
   )
 WHERE result_document#>'{sourceConnection,spec,allowedEndpointOrigins}' IS NOT NULL;

UPDATE delivery.source_connections
   SET document = jsonb_set(
        document,
        '{status,reason}',
        to_jsonb(CASE document#>>'{status,health}'
            WHEN 'PENDING' THEN 'CONFIGURATION_CHANGED'
            WHEN 'READY' THEN 'OBSERVED'
            ELSE 'PROVIDER_UNAVAILABLE'
        END),
        true
   )
 WHERE document#>'{status,reason}' IS NULL;

UPDATE delivery.repository_bindings
   SET document = jsonb_set(
        document,
        '{status,reason}',
        to_jsonb(CASE document#>>'{status,health}'
            WHEN 'PENDING' THEN 'CONFIGURATION_CHANGED'
            WHEN 'READY' THEN 'OBSERVED'
            ELSE 'REPOSITORY_UNAVAILABLE'
        END),
        true
   )
 WHERE document#>'{status,reason}' IS NULL;

UPDATE delivery.repository_binding_revisions
   SET document = jsonb_set(
        document,
        '{status,reason}',
        to_jsonb(CASE document#>>'{status,health}'
            WHEN 'PENDING' THEN 'CONFIGURATION_CHANGED'
            WHEN 'READY' THEN 'OBSERVED'
            ELSE 'REPOSITORY_UNAVAILABLE'
        END),
        true
   )
 WHERE document#>'{status,reason}' IS NULL;

UPDATE delivery.mutations
   SET result_document = jsonb_set(
        result_document,
        '{sourceConnection,status,reason}',
        to_jsonb(CASE result_document#>>'{sourceConnection,status,health}'
            WHEN 'PENDING' THEN 'CONFIGURATION_CHANGED'
            WHEN 'READY' THEN 'OBSERVED'
            ELSE 'PROVIDER_UNAVAILABLE'
        END),
        true
   )
 WHERE result_document#>'{sourceConnection,status}' IS NOT NULL
   AND result_document#>'{sourceConnection,status,reason}' IS NULL;

UPDATE delivery.mutations
   SET result_document = jsonb_set(
        result_document,
        '{repositoryBinding,status,reason}',
        to_jsonb(CASE result_document#>>'{repositoryBinding,status,health}'
            WHEN 'PENDING' THEN 'CONFIGURATION_CHANGED'
            WHEN 'READY' THEN 'OBSERVED'
            ELSE 'REPOSITORY_UNAVAILABLE'
        END),
        true
   )
 WHERE result_document#>'{repositoryBinding,status}' IS NOT NULL
   AND result_document#>'{repositoryBinding,status,reason}' IS NULL;

DO $matrix_devops_source_contract_valid$
BEGIN
    IF EXISTS (
        SELECT 1
          FROM delivery.source_connections
         WHERE document#>'{spec,allowedEndpointOrigins}' IS NOT NULL
            OR jsonb_typeof(document#>'{spec,endpointOrigin}') IS DISTINCT FROM 'string'
            OR (
                document#>>'{status,health}' = 'PENDING'
                AND document#>>'{status,reason}' = 'CONFIGURATION_CHANGED'
                OR document#>>'{status,health}' = 'READY'
                AND document#>>'{status,reason}' = 'OBSERVED'
                OR document#>>'{status,health}' = 'UNAVAILABLE'
                AND document#>>'{status,reason}' IN (
                    'SECRET_UNAVAILABLE', 'PROVIDER_UNAVAILABLE',
                    'PROVIDER_UNSUPPORTED', 'CREDENTIAL_REJECTED'
                )
            ) IS NOT TRUE
    ) OR EXISTS (
        SELECT 1
          FROM delivery.repository_bindings
         WHERE (
                document#>>'{status,health}' = 'PENDING'
                AND document#>>'{status,reason}' IN (
                    'CONFIGURATION_CHANGED', 'CONNECTION_NOT_READY'
                )
                OR document#>>'{status,health}' = 'READY'
                AND document#>>'{status,reason}' = 'OBSERVED'
                OR document#>>'{status,health}' = 'UNAVAILABLE'
                AND document#>>'{status,reason}' IN (
                    'REPOSITORY_UNAVAILABLE', 'IDENTITY_MISMATCH',
                    'FETCH_PERMISSION_DENIED', 'REPORT_PERMISSION_DENIED'
                )
            ) IS NOT TRUE
    ) OR EXISTS (
        SELECT 1
          FROM delivery.repository_binding_revisions
         WHERE (
                document#>>'{status,health}' = 'PENDING'
                AND document#>>'{status,reason}' IN (
                    'CONFIGURATION_CHANGED', 'CONNECTION_NOT_READY'
                )
                OR document#>>'{status,health}' = 'READY'
                AND document#>>'{status,reason}' = 'OBSERVED'
                OR document#>>'{status,health}' = 'UNAVAILABLE'
                AND document#>>'{status,reason}' IN (
                    'REPOSITORY_UNAVAILABLE', 'IDENTITY_MISMATCH',
                    'FETCH_PERMISSION_DENIED', 'REPORT_PERMISSION_DENIED'
                )
            ) IS NOT TRUE
    ) OR EXISTS (
        SELECT 1
          FROM delivery.mutations
         WHERE result_document#>'{sourceConnection}' IS NOT NULL
           AND (
                result_document#>'{sourceConnection,spec,allowedEndpointOrigins}' IS NOT NULL
                OR jsonb_typeof(result_document#>'{sourceConnection,spec,endpointOrigin}')
                    IS DISTINCT FROM 'string'
                OR result_document#>'{sourceConnection,status,reason}' IS NULL
           )
    ) OR EXISTS (
        SELECT 1
          FROM delivery.mutations
         WHERE result_document#>'{repositoryBinding}' IS NOT NULL
           AND result_document#>'{repositoryBinding,status,reason}' IS NULL
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '22023',
            MESSAGE = 'source readiness contract migration is incomplete';
    END IF;
END
$matrix_devops_source_contract_valid$;

DROP POLICY owner_source_contract_upgrade ON delivery.source_connections;
DROP POLICY owner_source_contract_upgrade ON delivery.repository_bindings;
DROP POLICY owner_source_contract_upgrade ON delivery.repository_binding_revisions;
DROP POLICY owner_source_contract_upgrade ON delivery.mutations;

CREATE OR REPLACE FUNCTION delivery.record_source_fetcher_heartbeat(
    requested_worker_id text
)
RETURNS timestamptz
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    effective_observed_at timestamptz(6);
BEGIN
    IF requested_worker_id IS NULL
       OR requested_worker_id COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$' THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE = 'source fetcher heartbeat identity is invalid';
    END IF;

    INSERT INTO delivery.source_fetcher_heartbeat (
        singleton, worker_id, observed_at
    ) VALUES (
        true, requested_worker_id, transaction_timestamp()
    )
    ON CONFLICT (singleton) DO UPDATE
       SET worker_id = CASE
               WHEN excluded.observed_at >= source_fetcher_heartbeat.observed_at
               THEN excluded.worker_id
               ELSE source_fetcher_heartbeat.worker_id
           END,
           observed_at = greatest(
               excluded.observed_at,
               source_fetcher_heartbeat.observed_at
           )
    RETURNING observed_at INTO effective_observed_at;

    RETURN effective_observed_at;
END
$function$;

REVOKE ALL ON FUNCTION delivery.record_source_fetcher_heartbeat(text)
    FROM PUBLIC, matrix_devops_api, matrix_devops_source_observer,
         matrix_devops_worker;
GRANT EXECUTE ON FUNCTION delivery.record_source_fetcher_heartbeat(text)
    TO matrix_devops_source_fetcher;

CREATE OR REPLACE FUNCTION delivery.record_build_worker_heartbeat(
    requested_worker_id text
)
RETURNS timestamptz
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    effective_observed_at timestamptz(6);
BEGIN
    IF requested_worker_id IS NULL
       OR requested_worker_id COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$' THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE = 'build worker heartbeat identity is invalid';
    END IF;

    INSERT INTO delivery.build_worker_heartbeat (
        singleton, worker_id, observed_at
    ) VALUES (
        true, requested_worker_id, transaction_timestamp()
    )
    ON CONFLICT (singleton) DO UPDATE
       SET worker_id = CASE
               WHEN excluded.observed_at >= build_worker_heartbeat.observed_at
               THEN excluded.worker_id
               ELSE build_worker_heartbeat.worker_id
           END,
           observed_at = greatest(
               excluded.observed_at,
               build_worker_heartbeat.observed_at
           )
    RETURNING observed_at INTO effective_observed_at;

    RETURN effective_observed_at;
END
$function$;

REVOKE ALL ON FUNCTION delivery.record_build_worker_heartbeat(text)
    FROM PUBLIC, matrix_devops_api, matrix_devops_source_fetcher,
         matrix_devops_source_observer;
GRANT EXECUTE ON FUNCTION delivery.record_build_worker_heartbeat(text)
    TO matrix_devops_worker;

CREATE OR REPLACE FUNCTION delivery.record_check_reporter_heartbeat(
    requested_worker_id text
)
RETURNS timestamptz
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    effective_observed_at timestamptz(6);
BEGIN
    IF requested_worker_id IS NULL
       OR requested_worker_id COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$' THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE = 'check reporter heartbeat identity is invalid';
    END IF;

    INSERT INTO delivery.check_reporter_heartbeat (
        singleton, worker_id, observed_at
    ) VALUES (
        true, requested_worker_id, transaction_timestamp()
    )
    ON CONFLICT (singleton) DO UPDATE
       SET worker_id = CASE
               WHEN excluded.observed_at >= check_reporter_heartbeat.observed_at
               THEN excluded.worker_id
               ELSE check_reporter_heartbeat.worker_id
           END,
           observed_at = greatest(
               excluded.observed_at,
               check_reporter_heartbeat.observed_at
           )
    RETURNING observed_at INTO effective_observed_at;

    RETURN effective_observed_at;
END
$function$;

REVOKE ALL ON FUNCTION delivery.record_check_reporter_heartbeat(text)
    FROM PUBLIC, matrix_devops_api, matrix_devops_source_fetcher,
         matrix_devops_source_observer, matrix_devops_worker,
         matrix_devops_check_reporter;
GRANT EXECUTE ON FUNCTION delivery.record_check_reporter_heartbeat(text)
    TO matrix_devops_check_reporter;

-- A caller cannot submit a connection document. Both submission and
-- consumption compare the stored version, including credential rotation.
CREATE OR REPLACE FUNCTION delivery.request_repositories(
    request_ticket text, requested_source text, expected_version bigint, query_spec jsonb
) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $function$
DECLARE
    tenant text := delivery.current_tenant_id();
BEGIN
    IF tenant IS NULL OR NOT EXISTS (
        SELECT 1 FROM delivery.source_connections
         WHERE tenant_id=tenant AND id=requested_source AND resource_version=expected_version
    ) THEN RETURN false; END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended('repository-lookup:' || tenant,0));
    IF (SELECT count(*) FROM delivery.repository_lookups
         WHERE tenant_id=tenant AND expires_at>clock_timestamp()) >= 8 THEN
        RAISE EXCEPTION USING ERRCODE='53300',MESSAGE='repository discovery busy';
    END IF;
    INSERT INTO delivery.repository_lookups(tenant_id,ticket,source_id,source_version,lookup,expires_at)
        VALUES(tenant,request_ticket,requested_source,expected_version,query_spec,clock_timestamp()+interval '15 seconds');
    RETURN true;
END
$function$;

CREATE OR REPLACE FUNCTION delivery.claim_repository_lookup()
RETURNS TABLE(tenant_id text, ticket text, source_version bigint, connection jsonb, lookup jsonb)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $function$
BEGIN
    DELETE FROM delivery.repository_lookups q WHERE q.expires_at <= statement_timestamp();
    RETURN QUERY
    WITH candidate AS (
        SELECT q.tenant_id,q.ticket FROM delivery.repository_lookups q
         WHERE NOT q.claimed AND q.expires_at>clock_timestamp()
         ORDER BY q.expires_at,q.ticket LIMIT 1 FOR UPDATE SKIP LOCKED
    )
    UPDATE delivery.repository_lookups q SET claimed=true
      FROM candidate e, delivery.source_connections c
     WHERE q.tenant_id=e.tenant_id AND q.ticket=e.ticket
       AND c.tenant_id=q.tenant_id AND c.id=q.source_id
    RETURNING q.tenant_id,q.ticket,q.source_version,c.document,q.lookup;
END
$function$;

-- The worker cannot supply an arbitrary account key. A changed source or
-- abandoned lookup cannot finish an exchange or revive a disconnected grant.
CREATE OR REPLACE FUNCTION delivery.access_gitlab_grant(
    requested_tenant text, request_ticket text, expected_revision bigint, sealed_value bytea
) RETURNS TABLE(grant_version bigint, sealed bytea)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $function$
DECLARE
    link text;
    project text;
    actor text;
    sequence_no bigint;
    previous bytea;
BEGIN
    SELECT q.source_id,q.lookup->>'project',q.lookup->>'actor'
      INTO link,project,actor
      FROM delivery.repository_lookups q JOIN delivery.source_connections c
        ON c.tenant_id=q.tenant_id AND c.id=q.source_id AND c.resource_version=q.source_version
     WHERE q.tenant_id=requested_tenant AND q.ticket=request_ticket AND q.claimed
       AND q.answer IS NULL AND q.expires_at>clock_timestamp()
       AND c.document#>>'{spec,adapterId}'='source-adapter-gitlab-v1'
       AND c.document#>>'{spec,gitLabOAuthRef}' IS NOT NULL
       AND (c.document#>>'{spec,gitLabAccess}'='PERSONAL'
            OR q.lookup#>>'{account,action}'='DISCONNECT')
       FOR SHARE OF q,c;
    IF link IS NULL OR actor IS NULL OR project IS NULL THEN RETURN; END IF;
    IF (expected_revision IS NULL) <> (sealed_value IS NULL) THEN RETURN; END IF;
    IF expected_revision IS NULL THEN
        SELECT g.revision,g.encrypted INTO sequence_no,previous FROM delivery.gitlab_grants g
         WHERE g.tenant_id=requested_tenant AND g.source_id=link
           AND g.project_id=project AND g.actor_id=actor;
        RETURN QUERY SELECT coalesce(sequence_no,0::bigint),previous;
    ELSIF expected_revision=0 THEN
        RETURN QUERY INSERT INTO delivery.gitlab_grants AS g
            (tenant_id,source_id,project_id,actor_id,revision,encrypted)
             VALUES(requested_tenant,link,project,actor,1,sealed_value)
             ON CONFLICT DO NOTHING RETURNING g.revision,NULL::bytea;
    ELSE
        RETURN QUERY UPDATE delivery.gitlab_grants g
           SET revision=g.revision+1,encrypted=sealed_value,updated_at=clock_timestamp()
         WHERE g.tenant_id=requested_tenant AND g.source_id=link
           AND g.project_id=project AND g.actor_id=actor AND g.revision=expected_revision
         RETURNING g.revision,NULL::bytea;
    END IF;
END
$function$;
REVOKE ALL ON FUNCTION delivery.access_gitlab_grant(text,text,bigint,bytea) FROM PUBLIC;

CREATE OR REPLACE FUNCTION delivery.reply_repository_lookup(
    requested_tenant text, request_ticket text, observation jsonb
) RETURNS void LANGUAGE sql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $function$
    UPDATE delivery.repository_lookups
       SET observed_at=statement_timestamp(),answer=observation
     WHERE tenant_id=requested_tenant AND ticket=request_ticket AND claimed
       AND answer IS NULL AND expires_at>clock_timestamp();
$function$;

CREATE OR REPLACE FUNCTION delivery.take_repository_lookup(request_ticket text, abandon boolean)
RETURNS TABLE(observed_at timestamptz, answer jsonb)
LANGUAGE sql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $function$
    DELETE FROM delivery.repository_lookups q USING delivery.source_connections c
     WHERE q.tenant_id=delivery.current_tenant_id() AND q.ticket=request_ticket
       AND q.tenant_id=c.tenant_id AND q.source_id=c.id
       AND (abandon OR (q.answer IS NOT NULL AND q.expires_at>clock_timestamp()))
    RETURNING q.observed_at,CASE WHEN q.source_version=c.resource_version THEN q.answer
        ELSE '{"status":"CHANGED"}'::jsonb END;
$function$;

REVOKE ALL ON FUNCTION delivery.request_repositories(text,text,bigint,jsonb),
    delivery.take_repository_lookup(text,boolean), delivery.claim_repository_lookup(),
    delivery.reply_repository_lookup(text,text,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION delivery.request_repositories(text,text,bigint,jsonb),
    delivery.take_repository_lookup(text,boolean) TO matrix_devops_api;

CREATE OR REPLACE FUNCTION delivery.record_source_observer_heartbeat(
    requested_worker_id text
)
RETURNS timestamptz
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    effective_observed_at timestamptz(6);
BEGIN
    IF requested_worker_id IS NULL
       OR requested_worker_id COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$' THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE = 'source observer heartbeat identity is invalid';
    END IF;

    INSERT INTO delivery.source_observer_heartbeat (
        singleton, worker_id, observed_at
    ) VALUES (
        true, requested_worker_id, transaction_timestamp()
    )
    ON CONFLICT (singleton) DO UPDATE
       SET worker_id = CASE
               WHEN excluded.observed_at >= source_observer_heartbeat.observed_at
               THEN excluded.worker_id
               ELSE source_observer_heartbeat.worker_id
           END,
           observed_at = greatest(
               excluded.observed_at,
               source_observer_heartbeat.observed_at
           )
    RETURNING observed_at INTO effective_observed_at;

    RETURN effective_observed_at;
END
$function$;

REVOKE ALL ON FUNCTION delivery.record_source_observer_heartbeat(text)
    FROM PUBLIC, matrix_devops_api, matrix_devops_worker;
GRANT EXECUTE ON FUNCTION delivery.record_source_observer_heartbeat(text)
    TO matrix_devops_source_observer;

CREATE OR REPLACE FUNCTION delivery.claim_source_observation(
    requested_worker_id text,
    requested_lease_seconds integer
)
RETURNS TABLE (
    tenant_id text,
    resource_kind text,
    resource_id text,
    resource_version bigint,
    fencing_token bigint,
    claimed_at timestamptz,
    lease_expires_at timestamptz,
    connection_document jsonb,
    binding_document jsonb
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    selected_tenant_id text;
    selected_resource_kind text;
    selected_resource_id text;
    selected_resource_version bigint;
    selected_fencing_token bigint;
    selected_last_claimed_at timestamptz(6);
    effective_fencing_token bigint;
    effective_claimed_at timestamptz(6);
    effective_lease_expires_at timestamptz(6);
    selected_connection_document jsonb;
    selected_binding_document jsonb;
BEGIN
    IF requested_worker_id IS NULL
       OR requested_worker_id COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR requested_lease_seconds IS DISTINCT FROM 30 THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE = 'source observation claim parameters are invalid';
    END IF;

    SELECT task.tenant_id,
           task.resource_kind,
           task.resource_id,
           task.resource_version,
           task.fencing_token,
           task.last_claimed_at
      INTO selected_tenant_id,
           selected_resource_kind,
           selected_resource_id,
           selected_resource_version,
           selected_fencing_token,
           selected_last_claimed_at
      FROM delivery.source_observation_tasks AS task
     WHERE task.available_at <= transaction_timestamp()
       AND task.resource_version < 9007199254740991
       AND task.fencing_token < 9007199254740991
       AND (
            task.lease_owner IS NULL
            OR task.lease_expires_at <= transaction_timestamp()
       )
       AND (
            (task.resource_kind = 'SOURCE_CONNECTION' AND EXISTS (
                SELECT 1
                  FROM delivery.source_connections AS source
                 WHERE source.tenant_id = task.tenant_id
                   AND source.id = task.resource_id
                   AND source.resource_version = task.resource_version
            ))
            OR (task.resource_kind = 'REPOSITORY_BINDING' AND EXISTS (
                SELECT 1
                  FROM delivery.repository_bindings AS binding
                  JOIN delivery.source_connections AS source
                    ON source.tenant_id = binding.tenant_id
                   AND source.id = binding.source_connection_id
                 WHERE binding.tenant_id = task.tenant_id
                   AND binding.id = task.resource_id
                   AND binding.resource_version = task.resource_version
            ))
       )
     ORDER BY (
            SELECT max(fairness.last_claimed_at)
              FROM delivery.source_observation_tasks AS fairness
             WHERE fairness.tenant_id = task.tenant_id
       ) ASC NULLS FIRST,
       task.available_at,
       task.tenant_id COLLATE "C",
       task.resource_kind COLLATE "C",
       task.resource_id COLLATE "C"
     LIMIT 1
     FOR UPDATE OF task SKIP LOCKED;

    IF NOT FOUND THEN
        RETURN;
    END IF;

    effective_claimed_at := greatest(
        transaction_timestamp(),
        selected_last_claimed_at + interval '1 microsecond'
    );
    effective_fencing_token := selected_fencing_token + 1;
    effective_lease_expires_at := effective_claimed_at
        + make_interval(secs => requested_lease_seconds);

    UPDATE delivery.source_observation_tasks AS claimed
       SET lease_owner = requested_worker_id,
           lease_expires_at = effective_lease_expires_at,
           fencing_token = effective_fencing_token,
           last_claimed_at = effective_claimed_at,
           updated_at = effective_claimed_at
     WHERE claimed.tenant_id = selected_tenant_id
       AND claimed.resource_kind = selected_resource_kind
       AND claimed.resource_id = selected_resource_id;

    IF selected_resource_kind = 'SOURCE_CONNECTION' THEN
        SELECT source.document
          INTO selected_connection_document
          FROM delivery.source_connections AS source
         WHERE source.tenant_id = selected_tenant_id
           AND source.id = selected_resource_id
           AND source.resource_version = selected_resource_version;
        selected_binding_document := NULL;
    ELSE
        SELECT source.document, binding.document
          INTO selected_connection_document, selected_binding_document
          FROM delivery.repository_bindings AS binding
          JOIN delivery.source_connections AS source
            ON source.tenant_id = binding.tenant_id
           AND source.id = binding.source_connection_id
         WHERE binding.tenant_id = selected_tenant_id
           AND binding.id = selected_resource_id
           AND binding.resource_version = selected_resource_version;
    END IF;

    IF selected_connection_document IS NULL
       OR (selected_resource_kind = 'REPOSITORY_BINDING'
            AND selected_binding_document IS NULL) THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE = 'source observation resource disappeared during claim';
    END IF;

    RETURN QUERY SELECT
        selected_tenant_id,
        selected_resource_kind,
        selected_resource_id,
        selected_resource_version,
        effective_fencing_token,
        effective_claimed_at,
        effective_lease_expires_at,
        selected_connection_document,
        selected_binding_document;
END
$function$;

REVOKE ALL ON FUNCTION delivery.claim_source_observation(text, integer)
    FROM PUBLIC, matrix_devops_api, matrix_devops_worker;
GRANT EXECUTE ON FUNCTION delivery.claim_source_observation(text, integer)
    TO matrix_devops_source_observer;

CREATE OR REPLACE FUNCTION delivery.complete_source_observation(
    requested_tenant_id text,
    requested_resource_kind text,
    requested_resource_id text,
    expected_resource_version bigint,
    requested_worker_id text,
    expected_fencing_token bigint,
    submitted_resource jsonb,
    submitted_audit_event jsonb
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    current_document jsonb;
    current_queue_version bigint;
    current_lease_owner text;
    current_lease_expires_at timestamptz(6);
    current_fencing_token bigint;
    expected_document_kind text;
    expected_target_kind text;
    expected_audit_action text;
    effective_now timestamptz(6);
    effective_time_text text;
    observation_payload text;
    expected_request_digest text;
    expected_operation_id text;
    expected_event_id text;
    transitioned boolean;
    health_pair_valid boolean;
    affected integer;
BEGIN
    IF requested_tenant_id IS NULL
       OR requested_tenant_id COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR requested_resource_kind NOT IN (
            'SOURCE_CONNECTION', 'REPOSITORY_BINDING'
       )
       OR requested_resource_id IS NULL
       OR requested_resource_id COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR expected_resource_version IS NULL
       OR expected_resource_version NOT BETWEEN 1 AND 9007199254740990
       OR requested_worker_id IS NULL
       OR requested_worker_id COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR expected_fencing_token IS NULL
       OR expected_fencing_token NOT BETWEEN 1 AND 9007199254740991
       OR jsonb_typeof(submitted_resource) IS DISTINCT FROM 'object'
       OR (
            submitted_audit_event IS NOT NULL
            AND jsonb_typeof(submitted_audit_event) IS DISTINCT FROM 'object'
       ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE = 'source observation completion parameters are invalid';
    END IF;

    expected_document_kind := CASE requested_resource_kind
        WHEN 'SOURCE_CONNECTION' THEN 'SourceConnection'
        ELSE 'RepositoryBinding'
    END;
    expected_target_kind := requested_resource_kind;
    expected_audit_action := CASE requested_resource_kind
        WHEN 'SOURCE_CONNECTION'
            THEN 'devops.source-connection.health-transitioned'
        ELSE 'devops.repository-binding.health-transitioned'
    END;

    IF requested_resource_kind = 'SOURCE_CONNECTION' THEN
        SELECT source.document
          INTO current_document
          FROM delivery.source_connections AS source
         WHERE source.tenant_id = requested_tenant_id
           AND source.id = requested_resource_id
         FOR UPDATE;
    ELSE
        SELECT binding.document
          INTO current_document
          FROM delivery.repository_bindings AS binding
         WHERE binding.tenant_id = requested_tenant_id
           AND binding.id = requested_resource_id
         FOR UPDATE;
    END IF;

    IF current_document IS NULL
       OR (current_document#>>'{metadata,resourceVersion}')::numeric
            IS DISTINCT FROM expected_resource_version THEN
        RAISE EXCEPTION USING
            ERRCODE = 'MX412',
            MESSAGE = 'source observation resource version is stale';
    END IF;

    SELECT task.resource_version,
           task.lease_owner,
           task.lease_expires_at,
           task.fencing_token
      INTO current_queue_version,
           current_lease_owner,
           current_lease_expires_at,
           current_fencing_token
      FROM delivery.source_observation_tasks AS task
     WHERE task.tenant_id = requested_tenant_id
       AND task.resource_kind = requested_resource_kind
       AND task.resource_id = requested_resource_id
     FOR UPDATE;

    IF NOT FOUND
       OR current_queue_version IS DISTINCT FROM expected_resource_version
       OR current_lease_owner IS DISTINCT FROM requested_worker_id
       OR current_fencing_token IS DISTINCT FROM expected_fencing_token
       OR current_lease_expires_at <= transaction_timestamp() THEN
        RAISE EXCEPTION USING
            ERRCODE = 'MX412',
            MESSAGE = 'source observation lease or fencing token is stale';
    END IF;

    effective_now := greatest(
        transaction_timestamp(),
        (current_document#>>'{metadata,updatedAt}')::timestamptz
            + interval '1 microsecond'
    );
    effective_time_text := to_char(
        effective_now AT TIME ZONE 'UTC',
        'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'
    );

    IF jsonb_typeof(submitted_resource->'metadata') IS DISTINCT FROM 'object'
       OR jsonb_typeof(submitted_resource->'status') IS DISTINCT FROM 'object'
       OR submitted_resource->>'apiVersion'
            IS DISTINCT FROM 'devops.matrix.xiak.com/v1'
       OR submitted_resource->>'kind' IS DISTINCT FROM expected_document_kind
       OR submitted_resource#>>'{metadata,scope,tenantId}'
            IS DISTINCT FROM requested_tenant_id
       OR submitted_resource#>>'{metadata,id}'
            IS DISTINCT FROM requested_resource_id
       OR (submitted_resource#>>'{metadata,resourceVersion}')::numeric
            IS DISTINCT FROM expected_resource_version + 1
       OR (submitted_resource#>>'{metadata,updatedAt}')::timestamptz
            IS DISTINCT FROM effective_now
       OR (submitted_resource#>>'{status,observedAt}')::timestamptz
            IS DISTINCT FROM effective_now
       OR (submitted_resource - ARRAY['metadata', 'status'])
            IS DISTINCT FROM (current_document - ARRAY['metadata', 'status'])
       OR ((submitted_resource->'metadata')
            - ARRAY['resourceVersion', 'updatedAt'])
            IS DISTINCT FROM ((current_document->'metadata')
                - ARRAY['resourceVersion', 'updatedAt'])
       OR ((submitted_resource->'status')
            - ARRAY['health', 'reason', 'observedAt']) <> '{}'::jsonb THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE = 'source observation resource document is invalid';
    END IF;

    health_pair_valid := CASE requested_resource_kind
        WHEN 'SOURCE_CONNECTION' THEN
            (submitted_resource#>>'{status,health}' = 'READY'
                AND submitted_resource#>>'{status,reason}' = 'OBSERVED')
            OR (submitted_resource#>>'{status,health}' = 'UNAVAILABLE'
                AND submitted_resource#>>'{status,reason}' IN (
                    'SECRET_UNAVAILABLE', 'PROVIDER_UNAVAILABLE',
                    'PROVIDER_UNSUPPORTED', 'CREDENTIAL_REJECTED'
                ))
        ELSE
            (submitted_resource#>>'{status,health}' = 'PENDING'
                AND submitted_resource#>>'{status,reason}'
                    = 'CONNECTION_NOT_READY')
            OR (submitted_resource#>>'{status,health}' = 'READY'
                AND submitted_resource#>>'{status,reason}' = 'OBSERVED')
            OR (submitted_resource#>>'{status,health}' = 'UNAVAILABLE'
                AND submitted_resource#>>'{status,reason}' IN (
                    'REPOSITORY_UNAVAILABLE', 'IDENTITY_MISMATCH',
                    'FETCH_PERMISSION_DENIED', 'REPORT_PERMISSION_DENIED'
                ))
    END;
    IF NOT health_pair_valid THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE = 'source observation health pair is invalid';
    END IF;

    transitioned := current_document#>>'{status,health}'
            IS DISTINCT FROM submitted_resource#>>'{status,health}'
        OR current_document#>>'{status,reason}'
            IS DISTINCT FROM submitted_resource#>>'{status,reason}';
    observation_payload := array_to_string(ARRAY[
        'matrix-devops-source-health-observation-v1',
        expected_target_kind,
        requested_tenant_id,
        requested_resource_id,
        submitted_resource#>>'{status,health}',
        submitted_resource#>>'{status,reason}',
        (expected_resource_version + 1)::text,
        effective_time_text
    ], E'\n');
    expected_request_digest := 'sha256:' || encode(
        sha256(convert_to(observation_payload, 'UTF8')), 'hex'
    );
    expected_operation_id := 'source-observation-'
        || substring(expected_request_digest FROM 8);
    expected_event_id := 'audit-' || encode(
        sha256(
            convert_to('matrix-devops-audit-event-v1', 'UTF8')
            || decode('00', 'hex')
            || convert_to(expected_operation_id, 'UTF8')
        ),
        'hex'
    );

    IF transitioned AND (
        submitted_audit_event IS NULL
        OR NOT (submitted_audit_event ?& ARRAY[
            'apiVersion', 'kind', 'eventId', 'tenantId', 'actor',
            'action', 'target', 'result', 'requestDigest', 'requestId',
            'correlationId', 'operationId', 'occurredAt'
        ])
        OR (submitted_audit_event - ARRAY[
            'apiVersion', 'kind', 'eventId', 'tenantId', 'actor',
            'action', 'target', 'result', 'requestDigest', 'requestId',
            'correlationId', 'operationId', 'occurredAt'
        ]) <> '{}'::jsonb
        OR jsonb_typeof(submitted_audit_event->'actor') IS DISTINCT FROM 'object'
        OR jsonb_typeof(submitted_audit_event->'target') IS DISTINCT FROM 'object'
        OR ((submitted_audit_event->'actor') - ARRAY['type', 'id']) <> '{}'::jsonb
        OR ((submitted_audit_event->'target') - ARRAY['kind', 'id']) <> '{}'::jsonb
        OR submitted_audit_event->>'apiVersion'
            IS DISTINCT FROM 'audit.matrix.xiak.com/v1'
        OR submitted_audit_event->>'kind' IS DISTINCT FROM 'AuditEvent'
        OR submitted_audit_event->>'eventId' IS DISTINCT FROM expected_event_id
        OR submitted_audit_event->>'tenantId' IS DISTINCT FROM requested_tenant_id
        OR submitted_audit_event#>>'{actor,type}' IS DISTINCT FROM 'SYSTEM'
        OR submitted_audit_event#>>'{actor,id}'
            IS DISTINCT FROM 'system-devops-source-observer'
        OR submitted_audit_event->>'action' IS DISTINCT FROM expected_audit_action
        OR submitted_audit_event#>>'{target,kind}'
            IS DISTINCT FROM expected_target_kind
        OR submitted_audit_event#>>'{target,id}'
            IS DISTINCT FROM requested_resource_id
        OR submitted_audit_event->>'result' IS DISTINCT FROM 'SUCCEEDED'
        OR submitted_audit_event->>'requestDigest'
            IS DISTINCT FROM expected_request_digest
        OR submitted_audit_event->>'requestId'
            IS DISTINCT FROM expected_operation_id
        OR submitted_audit_event->>'correlationId'
            IS DISTINCT FROM requested_resource_id
        OR submitted_audit_event->>'operationId'
            IS DISTINCT FROM expected_operation_id
        OR (submitted_audit_event->>'occurredAt')::timestamptz
            IS DISTINCT FROM effective_now
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE = 'source health transition Audit fact is invalid';
    ELSIF NOT transitioned AND submitted_audit_event IS NOT NULL THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE = 'equal source health observation cannot emit Audit';
    END IF;

    IF requested_resource_kind = 'SOURCE_CONNECTION' THEN
        UPDATE delivery.source_connections AS source
           SET resource_version = expected_resource_version + 1,
               document = submitted_resource
         WHERE source.tenant_id = requested_tenant_id
           AND source.id = requested_resource_id
           AND source.resource_version = expected_resource_version;
    ELSE
        UPDATE delivery.repository_bindings AS binding
           SET resource_version = expected_resource_version + 1,
               document = submitted_resource
         WHERE binding.tenant_id = requested_tenant_id
           AND binding.id = requested_resource_id
           AND binding.resource_version = expected_resource_version;
    END IF;
    GET DIAGNOSTICS affected = ROW_COUNT;
    IF affected <> 1 THEN
        RAISE EXCEPTION USING
            ERRCODE = 'MX412',
            MESSAGE = 'source observation resource version is stale';
    END IF;

    UPDATE delivery.source_observation_tasks AS task
       SET resource_version = expected_resource_version + 1,
           available_at = effective_now + interval '60 seconds',
           lease_owner = NULL,
           lease_expires_at = NULL,
           updated_at = effective_now
     WHERE task.tenant_id = requested_tenant_id
       AND task.resource_kind = requested_resource_kind
       AND task.resource_id = requested_resource_id
       AND task.resource_version = expected_resource_version
       AND task.lease_owner = requested_worker_id
       AND task.fencing_token = expected_fencing_token;
    GET DIAGNOSTICS affected = ROW_COUNT;
    IF affected <> 1 THEN
        RAISE EXCEPTION USING
            ERRCODE = 'MX412',
            MESSAGE = 'source observation lease or fencing token is stale';
    END IF;

    IF transitioned AND requested_resource_kind = 'SOURCE_CONNECTION' THEN
        INSERT INTO delivery.source_observation_tasks (
            tenant_id, resource_kind, resource_id, resource_version,
            available_at, fencing_token, created_at, updated_at
        )
        SELECT binding.tenant_id, 'REPOSITORY_BINDING', binding.id,
               binding.resource_version, effective_now, 0,
               effective_now, effective_now
          FROM delivery.repository_bindings AS binding
         WHERE binding.tenant_id = requested_tenant_id
           AND binding.source_connection_id = requested_resource_id
        ON CONFLICT ON CONSTRAINT source_observation_tasks_pkey DO UPDATE
           SET resource_version = excluded.resource_version,
               available_at = least(
                   source_observation_tasks.available_at,
                   excluded.available_at
               ),
               lease_owner = NULL,
               lease_expires_at = NULL,
               updated_at = greatest(
                   excluded.updated_at,
                   source_observation_tasks.last_claimed_at
               );
    END IF;

    IF transitioned THEN
        INSERT INTO delivery.audit_operations (
            tenant_id, id, operation_kind, target_kind, target_id, created_at
        ) VALUES (
            requested_tenant_id, expected_operation_id,
            'SOURCE_HEALTH_OBSERVATION', expected_target_kind,
            requested_resource_id, effective_now
        );
        INSERT INTO delivery.audit_outbox (
            tenant_id, event_id, operation_id, status, available_at,
            attempts, fencing_token, created_at, updated_at, document
        ) VALUES (
            requested_tenant_id, expected_event_id, expected_operation_id,
            'PENDING', effective_now, 0, 0, effective_now, effective_now,
            submitted_audit_event
        );
    END IF;

    RETURN submitted_resource;
END
$function$;

REVOKE ALL ON FUNCTION delivery.complete_source_observation(
    text, text, text, bigint, text, bigint, jsonb, jsonb
) FROM PUBLIC, matrix_devops_api, matrix_devops_worker;
GRANT EXECUTE ON FUNCTION delivery.complete_source_observation(
    text, text, text, bigint, text, bigint, jsonb, jsonb
) TO matrix_devops_source_observer;

CREATE OR REPLACE FUNCTION delivery.build_worker_readiness()
RETURNS TABLE (ready boolean, schema_version bigint, checked_at timestamptz)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
    SELECT
        to_regclass('delivery.pipeline_runs') IS NOT NULL
        AND to_regclass('delivery.pipeline_run_tasks') IS NOT NULL
        AND to_regclass('delivery.source_archives') IS NOT NULL
        AND to_regclass('delivery.build_receipts') IS NOT NULL
        AND to_regclass('delivery.pipeline_run_logs') IS NOT NULL
        AND to_regclass('delivery.build_worker_heartbeat') IS NOT NULL
        AND to_regprocedure(
            'delivery.record_build_worker_heartbeat(text)'
        ) IS NOT NULL
        AND to_regprocedure(
            'delivery.claim_build_task(text,integer)'
        ) IS NOT NULL
        AND to_regprocedure(
            'delivery.renew_build_task(text,text,text,text,bigint,integer)'
        ) IS NOT NULL
        AND to_regprocedure(
            'delivery.append_build_logs(text,text,text,text,bigint,jsonb)'
        ) IS NOT NULL
        AND to_regprocedure(
            'delivery.read_pipeline_run_logs(text,bigint,jsonb,jsonb)'
        ) IS NOT NULL
        AND to_regprocedure(
            'delivery.complete_build_task(text,text,text,text,bigint,text,text,jsonb,jsonb,jsonb)'
        ) IS NOT NULL
        AND EXISTS (
            SELECT 1
              FROM delivery.build_worker_heartbeat AS heartbeat
             WHERE heartbeat.singleton
               AND heartbeat.observed_at <= transaction_timestamp()
               AND heartbeat.observed_at
                    >= transaction_timestamp() - interval '30 seconds'
        )
        AND NOT EXISTS (
            SELECT 1
              FROM delivery.pipeline_run_tasks AS task
             WHERE task.stage = 'VERIFY'
               AND task.fencing_token >= 9007199254740991
        )
        AND NOT EXISTS (
            SELECT 1
              FROM delivery.build_receipts AS receipt
              JOIN delivery.pipeline_runs AS run
                ON run.tenant_id = receipt.tenant_id
               AND run.id = receipt.run_id
               AND run.input_digest = receipt.input_digest
              JOIN delivery.pipeline_run_tasks AS task
                ON task.tenant_id = receipt.tenant_id
               AND task.run_id = receipt.run_id
               AND task.command_id = receipt.command_id
              JOIN delivery.source_archives AS archive
                ON archive.tenant_id = receipt.tenant_id
               AND archive.run_id = receipt.run_id
             WHERE task.stage <> 'VERIFY'
                OR task.status <> 'COMPLETED'
                -- A terminal cancellation retains VERIFY and the exact runner
                -- receipt. An in-flight VERIFY must still have no receipt.
                OR (run.stage = 'VERIFY' AND NOT (
                    (run.state = 'CANCELLED' AND run.reason = 'CANCELLED'
                        AND run.cancellation_requested_at IS NOT NULL)
                    OR (run.state = 'FAILED' AND run.reason IN (
                            'DEADLINE_EXCEEDED', 'EXECUTOR_UNAVAILABLE'
                        ) AND receipt.conclusion = 'CANCELLED')
                ))
                OR receipt.source_archive_digest <> archive.archive_digest
                OR receipt.pipeline_revision_id <> run.pipeline_revision_id
                OR receipt.pipeline_revision_digest <> run.pipeline_revision_digest
        )
        AND NOT EXISTS (
            SELECT 1
              FROM delivery.pipeline_run_logs AS log
              JOIN delivery.pipeline_run_tasks AS task
                ON task.tenant_id = log.tenant_id
               AND task.command_id = log.command_id
              JOIN delivery.pipeline_runs AS run
                ON run.tenant_id = log.tenant_id
               AND run.id = log.run_id
               AND run.input_digest = log.input_digest
             WHERE task.run_id <> log.run_id
                OR task.input_digest <> log.input_digest
                OR task.stage <> 'VERIFY'
                OR log.expires_at <> log.created_at + interval '14 days'
                OR (log.node_command_id IS NOT NULL AND log.node_command_id IS DISTINCT FROM
                    (task.verification_nodes->coalesce(nullif(split_part(log.node_command_id,':',6),''),log.step_kind)->>'commandId'))
                OR (log.previous_sequence = 0 AND EXISTS (
                    SELECT 1
                      FROM delivery.pipeline_run_logs AS earlier
                     WHERE earlier.tenant_id = log.tenant_id
                       AND earlier.run_id = log.run_id
                       AND earlier.last_sequence < log.last_sequence
                ))
                OR (log.previous_sequence > 0 AND NOT EXISTS (
                    SELECT 1
                      FROM delivery.pipeline_run_logs AS earlier
                     WHERE earlier.tenant_id = log.tenant_id
                       AND earlier.run_id = log.run_id
                       AND earlier.last_sequence = log.previous_sequence
                       AND CASE WHEN log.node_command_id IS NULL THEN
                            earlier.node_command_id IS NULL
                            AND earlier.next_native_bytes = log.previous_native_bytes
                            AND earlier.next_normalized_bytes = log.previous_normalized_bytes
                            AND earlier.step_ordinal < log.step_ordinal
                        ELSE earlier.node_command_id IS NOT NULL
                            AND earlier.node_command_id <> log.node_command_id
                        END
                ))
                OR EXISTS (SELECT FROM delivery.pipeline_run_logs AS sibling
                     WHERE sibling.tenant_id = log.tenant_id AND sibling.run_id = log.run_id
                     HAVING CASE WHEN log.node_command_id IS NULL THEN count(*)>2 ELSE
                         count(*)>6 OR sum(sibling.next_native_bytes)>8388608
                         OR sum(sibling.next_normalized_bytes)>8388608 END)
        ),
        1::bigint,
        transaction_timestamp()
$function$;

REVOKE ALL ON FUNCTION delivery.build_worker_readiness()
    FROM PUBLIC, matrix_devops_api, matrix_devops_source_fetcher,
         matrix_devops_source_observer;
GRANT EXECUTE ON FUNCTION delivery.build_worker_readiness()
    TO matrix_devops_worker;

CREATE OR REPLACE FUNCTION delivery.check_reporter_readiness()
RETURNS TABLE (ready boolean, schema_version bigint, checked_at timestamptz)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
    SELECT
        to_regclass('delivery.source_connections') IS NOT NULL
        AND to_regclass('delivery.repository_binding_revisions') IS NOT NULL
        AND to_regclass('delivery.pipeline_revisions') IS NOT NULL
        AND to_regclass('delivery.pipeline_runs') IS NOT NULL
        AND to_regclass('delivery.pipeline_run_tasks') IS NOT NULL
        AND to_regclass('delivery.build_receipts') IS NOT NULL
        AND to_regclass('delivery.check_receipts') IS NOT NULL
        AND to_regclass('delivery.check_reporter_heartbeat') IS NOT NULL
        AND to_regprocedure(
            'delivery.record_check_reporter_heartbeat(text)'
        ) IS NOT NULL
        AND to_regprocedure(
            'delivery.claim_check_report_task(text,integer)'
        ) IS NOT NULL
        AND to_regprocedure(
            'delivery.complete_check_report_task(text,text,text,text,bigint,text,text,jsonb,jsonb,jsonb)'
        ) IS NOT NULL
        AND to_regprocedure(
            'delivery.mark_pipeline_run_report_uncertain(text,text,text,text,bigint,timestamp with time zone)'
        ) IS NOT NULL
        AND to_regprocedure(
            'delivery.defer_pipeline_run_reconciliation(text,text,text,text,bigint,timestamp with time zone)'
        ) IS NOT NULL
        AND EXISTS (
            SELECT 1
              FROM delivery.check_reporter_heartbeat AS heartbeat
             WHERE heartbeat.singleton
               AND heartbeat.observed_at <= transaction_timestamp()
               AND heartbeat.observed_at
                    >= transaction_timestamp() - interval '30 seconds'
        )
        AND NOT EXISTS (
            SELECT 1
              FROM delivery.pipeline_run_tasks AS task
             WHERE task.stage = 'REPORT'
               AND task.fencing_token >= 9007199254740991
        )
        AND NOT EXISTS (
            SELECT 1
              FROM delivery.check_receipts AS receipt
              JOIN delivery.pipeline_runs AS run
                ON run.tenant_id = receipt.tenant_id
               AND run.id = receipt.run_id
               AND run.input_digest = receipt.input_digest
              JOIN delivery.pipeline_run_tasks AS task
                ON task.tenant_id = receipt.tenant_id
               AND task.run_id = receipt.run_id
               AND task.command_id = receipt.command_id
              JOIN delivery.build_receipts AS build_receipt
                ON build_receipt.tenant_id = receipt.tenant_id
               AND build_receipt.run_id = receipt.run_id
               AND build_receipt.content_digest = receipt.build_receipt_digest
              JOIN delivery.repository_binding_revisions AS binding_revision
                ON binding_revision.tenant_id = receipt.tenant_id
               AND binding_revision.binding_id = receipt.repository_binding_id
               AND binding_revision.content_digest =
                    receipt.repository_binding_digest
              JOIN delivery.source_connections AS source
                ON source.tenant_id = receipt.tenant_id
               AND source.id = receipt.source_connection_id
              JOIN delivery.pipeline_revisions AS revision
                ON revision.tenant_id = receipt.tenant_id
               AND revision.id = receipt.pipeline_revision_id
               AND revision.content_digest = receipt.pipeline_revision_digest
             WHERE task.stage <> 'REPORT'
                OR task.status <> 'COMPLETED'
                OR run.state NOT IN ('SUCCEEDED', 'FAILED')
                OR receipt.head_commit <>
                    run.document#>>'{input,change,headCommit}'
                OR EXISTS (SELECT FROM delivery.workflow_verifications v WHERE v.tenant_id=run.tenant_id AND v.run_id=run.id)
                OR receipt.adapter_id <> source.adapter_id
                OR binding_revision.source_connection_id <>
                    receipt.source_connection_id
                OR binding_revision.project_id <> run.project_id
                OR revision.pipeline_id <> run.pipeline_id
                OR revision.project_id <> run.project_id
                OR revision.document#>>'{spec,reporterPolicy}' <>
                    'CHANGE_CHECK_V1'
                OR (run.state = 'SUCCEEDED'
                    AND build_receipt.conclusion <> 'PASSED')
                OR (run.state = 'FAILED'
                    AND run.reason = 'VERIFICATION_FAILED'
                    AND build_receipt.conclusion <> 'FAILED')
        )
        AND NOT EXISTS (
            SELECT 1
              FROM delivery.pipeline_runs AS run
             WHERE (
                    run.state = 'SUCCEEDED'
                    OR (run.state = 'FAILED'
                        AND run.reason = 'VERIFICATION_FAILED')
               )
               AND NOT EXISTS (
                    SELECT FROM delivery.workflow_verifications v
                    JOIN delivery.build_receipts b ON b.tenant_id=v.tenant_id AND b.run_id=v.run_id
                    JOIN delivery.pipeline_run_tasks t ON t.tenant_id=v.tenant_id AND t.run_id=v.run_id
                        AND t.stage='REPORT' AND t.status='COMPLETED'
                     WHERE v.tenant_id=run.tenant_id AND v.run_id=run.id AND v.operation_id=run.replay_command_id
                       AND b.input_digest=run.input_digest AND b.pipeline_revision_id=run.pipeline_revision_id
                       AND b.pipeline_revision_digest=run.pipeline_revision_digest
                       AND ((run.state='SUCCEEDED' AND b.conclusion='PASSED')
                         OR (run.state='FAILED' AND b.conclusion='FAILED'))
               )
               AND NOT EXISTS (
                    SELECT 1
                      FROM delivery.check_receipts AS receipt
                     WHERE receipt.tenant_id = run.tenant_id
                       AND receipt.run_id = run.id
                       AND receipt.input_digest = run.input_digest
                       AND receipt.head_commit =
                            run.document#>>'{input,change,headCommit}'
                       AND receipt.pipeline_revision_id =
                            run.pipeline_revision_id
                       AND receipt.pipeline_revision_digest =
                            run.pipeline_revision_digest
               )
        ),
        1::bigint,
        transaction_timestamp()
$function$;

REVOKE ALL ON FUNCTION delivery.check_reporter_readiness()
    FROM PUBLIC, matrix_devops_api, matrix_devops_source_fetcher,
         matrix_devops_source_observer, matrix_devops_worker,
         matrix_devops_check_reporter;
GRANT EXECUTE ON FUNCTION delivery.check_reporter_readiness()
    TO matrix_devops_check_reporter;

CREATE OR REPLACE FUNCTION delivery.source_fetcher_readiness()
RETURNS TABLE (ready boolean, schema_version bigint, checked_at timestamptz)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
    SELECT
        to_regclass('delivery.pipeline_runs') IS NOT NULL
        AND to_regclass('delivery.pipeline_run_tasks') IS NOT NULL
        AND to_regclass('delivery.source_archives') IS NOT NULL
        AND to_regclass('delivery.source_fetcher_heartbeat') IS NOT NULL
        AND to_regprocedure(
            'delivery.record_source_fetcher_heartbeat(text)'
        ) IS NOT NULL
        AND to_regprocedure(
            'delivery.claim_source_fetch_task(text,integer)'
        ) IS NOT NULL
        AND to_regprocedure(
            'delivery.renew_source_fetch_task(text,text,text,text,bigint,integer)'
        ) IS NOT NULL
        AND to_regprocedure(
            'delivery.complete_source_fetch_task(text,text,text,text,bigint,text,text,jsonb,jsonb,jsonb)'
        ) IS NOT NULL
        AND EXISTS (
            SELECT 1
              FROM delivery.source_fetcher_heartbeat AS heartbeat
             WHERE heartbeat.singleton
               AND heartbeat.observed_at <= transaction_timestamp()
               AND heartbeat.observed_at
                    >= transaction_timestamp() - interval '30 seconds'
        )
        AND NOT EXISTS (
            SELECT 1
              FROM delivery.pipeline_run_tasks AS task
             WHERE task.stage = 'FETCH'
               AND task.fencing_token >= 9007199254740991
        )
        AND NOT EXISTS (
            SELECT 1
              FROM delivery.source_archives AS archive
              JOIN delivery.pipeline_runs AS run
                ON run.tenant_id = archive.tenant_id
               AND run.id = archive.run_id
               AND run.input_digest = archive.input_digest
              JOIN delivery.pipeline_run_tasks AS task
                ON task.tenant_id = archive.tenant_id
               AND task.run_id = archive.run_id
               AND task.command_id = archive.command_id
             WHERE task.stage <> 'FETCH'
                OR task.status <> 'COMPLETED'
                OR run.stage = 'FETCH'
                OR archive.head_commit <>
                    run.document#>>'{input,change,headCommit}'
                OR archive.trusted_base_commit <>
                    run.document#>>'{input,change,trustedBaseCommit}'
        ),
        1::bigint,
        transaction_timestamp()
$function$;

REVOKE ALL ON FUNCTION delivery.source_fetcher_readiness()
    FROM PUBLIC, matrix_devops_api, matrix_devops_source_observer,
         matrix_devops_worker;
GRANT EXECUTE ON FUNCTION delivery.source_fetcher_readiness()
    TO matrix_devops_source_fetcher;

CREATE OR REPLACE FUNCTION delivery.source_observer_readiness()
RETURNS TABLE (ready boolean, schema_version bigint, checked_at timestamptz)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
    SELECT
        to_regclass('delivery.source_observation_tasks') IS NOT NULL
        AND to_regclass('delivery.source_observer_heartbeat') IS NOT NULL
        AND to_regprocedure(
            'delivery.record_source_observer_heartbeat(text)'
        ) IS NOT NULL
        AND to_regprocedure(
            'delivery.claim_source_observation(text,integer)'
        ) IS NOT NULL
        AND to_regprocedure(
            'delivery.complete_source_observation(text,text,text,bigint,text,bigint,jsonb,jsonb)'
        ) IS NOT NULL
        AND EXISTS (
            SELECT 1
              FROM delivery.source_observer_heartbeat AS heartbeat
             WHERE heartbeat.singleton
               AND heartbeat.observed_at <= transaction_timestamp()
               AND heartbeat.observed_at
                    >= transaction_timestamp() - interval '30 seconds'
        )
        AND NOT EXISTS (
            SELECT 1
              FROM delivery.source_observation_tasks AS task
             WHERE task.fencing_token >= 9007199254740991
                OR (task.resource_kind = 'SOURCE_CONNECTION' AND NOT EXISTS (
                    SELECT 1
                      FROM delivery.source_connections AS source
                     WHERE source.tenant_id = task.tenant_id
                       AND source.id = task.resource_id
                       AND source.resource_version = task.resource_version
                ))
                OR (task.resource_kind = 'REPOSITORY_BINDING' AND NOT EXISTS (
                    SELECT 1
                      FROM delivery.repository_bindings AS binding
                     WHERE binding.tenant_id = task.tenant_id
                       AND binding.id = task.resource_id
                       AND binding.resource_version = task.resource_version
                ))
        ),
        1::bigint,
        transaction_timestamp()
$function$;

REVOKE ALL ON FUNCTION delivery.source_observer_readiness()
    FROM PUBLIC, matrix_devops_api, matrix_devops_worker;
GRANT EXECUTE ON FUNCTION delivery.source_observer_readiness()
    TO matrix_devops_source_observer;

CREATE OR REPLACE FUNCTION delivery.readiness()
RETURNS TABLE (ready boolean, schema_version bigint, checked_at timestamptz)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
    SELECT
        to_regclass('delivery.projects') IS NOT NULL
        AND to_regclass('delivery.source_connections') IS NOT NULL
        AND to_regclass('delivery.repository_bindings') IS NOT NULL
        AND to_regclass('delivery.pipelines') IS NOT NULL
        AND to_regclass('delivery.pipeline_revisions') IS NOT NULL
        AND to_regclass('delivery.source_events') IS NOT NULL
        AND to_regclass('delivery.pipeline_runs') IS NOT NULL
        AND to_regclass('delivery.pipeline_run_tasks') IS NOT NULL
        AND to_regclass('delivery.source_archives') IS NOT NULL
        AND to_regclass('delivery.build_receipts') IS NOT NULL
        AND to_regclass('delivery.check_receipts') IS NOT NULL
        AND to_regclass('delivery.pipeline_run_logs') IS NOT NULL
        AND to_regclass('delivery.source_fetcher_heartbeat') IS NOT NULL
        AND to_regclass('delivery.build_worker_heartbeat') IS NOT NULL
        AND to_regclass('delivery.check_reporter_heartbeat') IS NOT NULL
        AND to_regclass('delivery.audit_operations') IS NOT NULL
        AND to_regclass('delivery.source_observation_tasks') IS NOT NULL
        AND to_regclass('delivery.source_observer_heartbeat') IS NOT NULL
        AND to_regprocedure(
            'delivery.commit_configuration_mutation(text,bigint,jsonb,jsonb,jsonb,jsonb,jsonb)'
        ) IS NOT NULL
        AND to_regprocedure(
            'delivery.lock_pipeline_run_for_cancellation(text)'
        ) IS NOT NULL
        AND to_regprocedure(
            'delivery.commit_pipeline_run_cancellation(bigint,jsonb,jsonb,jsonb,jsonb)'
        ) IS NOT NULL
        AND to_regprocedure(
            'delivery.lock_pipeline_run_for_replay(text,bigint)'
        ) IS NOT NULL
        AND to_regprocedure(
            'delivery.commit_pipeline_run_replay(bigint,jsonb,jsonb,jsonb)'
        ) IS NOT NULL
        AND to_regprocedure(
            'delivery.commit_run_admission(jsonb,jsonb,jsonb)'
        ) IS NOT NULL
        AND to_regprocedure(
            'delivery.record_source_fetcher_heartbeat(text)'
        ) IS NOT NULL
        AND to_regprocedure(
            'delivery.claim_source_fetch_task(text,integer)'
        ) IS NOT NULL
        AND to_regprocedure(
            'delivery.record_build_worker_heartbeat(text)'
        ) IS NOT NULL
        AND to_regprocedure(
            'delivery.claim_build_task(text,integer)'
        ) IS NOT NULL
        AND to_regprocedure(
            'delivery.renew_build_task(text,text,text,text,bigint,integer)'
        ) IS NOT NULL
        AND to_regprocedure(
            'delivery.append_build_logs(text,text,text,text,bigint,jsonb)'
        ) IS NOT NULL
        AND to_regprocedure(
            'delivery.complete_build_task(text,text,text,text,bigint,text,text,jsonb,jsonb,jsonb)'
        ) IS NOT NULL
        AND to_regprocedure(
            'delivery.record_check_reporter_heartbeat(text)'
        ) IS NOT NULL
        AND to_regprocedure(
            'delivery.claim_check_report_task(text,integer)'
        ) IS NOT NULL
        AND to_regprocedure(
            'delivery.complete_check_report_task(text,text,text,text,bigint,text,text,jsonb,jsonb,jsonb)'
        ) IS NOT NULL
        AND to_regprocedure(
            'delivery.renew_source_fetch_task(text,text,text,text,bigint,integer)'
        ) IS NOT NULL
        AND to_regprocedure(
            'delivery.complete_source_fetch_task(text,text,text,text,bigint,text,text,jsonb,jsonb,jsonb)'
        ) IS NOT NULL
        AND to_regprocedure(
            'delivery.record_source_observer_heartbeat(text)'
        ) IS NOT NULL
        AND to_regprocedure(
            'delivery.claim_source_observation(text,integer)'
        ) IS NOT NULL
        AND to_regprocedure(
            'delivery.complete_source_observation(text,text,text,bigint,text,bigint,jsonb,jsonb)'
        ) IS NOT NULL
        AND to_regprocedure(
            'delivery.advance_pipeline_run_task(text,text,text,text,bigint,text,text,jsonb,jsonb)'
        ) IS NOT NULL
        AND to_regprocedure(
            'delivery.advance_pipeline_run_task(text,text,text,text,bigint,text,text)'
        ) IS NULL
        AND to_regprocedure(
            'delivery.mark_pipeline_run_report_uncertain(text,text,text,text,bigint,timestamp with time zone)'
        ) IS NOT NULL
        AND to_regprocedure(
            'delivery.defer_pipeline_run_reconciliation(text,text,text,text,bigint,timestamp with time zone)'
        ) IS NOT NULL
        AND NOT EXISTS (
            SELECT 1
              FROM delivery.pipeline_run_tasks AS task
              JOIN delivery.pipeline_runs AS run
                ON run.tenant_id = task.tenant_id AND run.id = task.run_id
             WHERE task.fencing_token >= 9007199254740991
                OR (task.status = 'INTENT' AND (
                    run.state IN (
                        'SUCCEEDED', 'FAILED', 'CANCELLED', 'MANUAL_INTERVENTION'
                    )
                    OR task.stage <> run.stage
                ))
        )
        AND NOT EXISTS (
            SELECT 1 FROM delivery.pipeline_runs AS run
             WHERE run.state = 'RECONCILING'
               AND NOT EXISTS (
                    SELECT 1 FROM delivery.pipeline_run_tasks AS task
                     WHERE task.tenant_id = run.tenant_id
                       AND task.run_id = run.id
                       AND task.stage = 'REPORT'
                       AND task.status = 'INTENT'
                )
        )
        AND NOT EXISTS (
            SELECT 1 FROM delivery.pipeline_runs AS run
             WHERE run.state IN ('REPORTING', 'RECONCILING', 'SUCCEEDED')
               AND NOT EXISTS (
                    SELECT 1 FROM delivery.build_receipts AS receipt
                     WHERE receipt.tenant_id = run.tenant_id
                       AND receipt.run_id = run.id
                       AND receipt.input_digest = run.input_digest
                       AND receipt.pipeline_revision_id = run.pipeline_revision_id
                       AND receipt.pipeline_revision_digest = run.pipeline_revision_digest
                       AND receipt.conclusion IN ('PASSED', 'FAILED')
               )
        )
        AND NOT EXISTS (
            SELECT 1 FROM delivery.pipeline_runs AS run
             WHERE run.cancellation_requested_at IS NOT NULL
               AND run.state NOT IN (
                    'SUCCEEDED', 'FAILED', 'CANCELLED', 'MANUAL_INTERVENTION'
               )
               AND NOT EXISTS (
                    SELECT 1 FROM delivery.pipeline_run_tasks AS task
                     WHERE task.tenant_id = run.tenant_id
                       AND task.run_id = run.id
                       AND task.status = 'INTENT'
               )
        )
        AND NOT EXISTS (
            SELECT active.tenant_id
              FROM delivery.pipeline_runs AS active
             WHERE active.state IN (
                'FETCHING', 'VERIFYING', 'REPORTING', 'RECONCILING'
             )
             GROUP BY active.tenant_id
            HAVING count(*) > 2
        )
        AND NOT EXISTS (
            SELECT 1 FROM delivery.audit_outbox AS outbox
             WHERE outbox.status = 'DEAD_LETTER'
                OR outbox.attempts >= 100
                OR outbox.fencing_token >= 9007199254740991
        )
        AND (SELECT fetcher.ready FROM delivery.source_fetcher_readiness() AS fetcher)
        AND (SELECT reporter.ready FROM delivery.check_reporter_readiness() AS reporter)
        AND (
            NOT EXISTS (SELECT 1 FROM delivery.source_connections)
            OR EXISTS (
                SELECT 1
                  FROM delivery.source_observer_heartbeat AS heartbeat
                 WHERE heartbeat.singleton
                   AND heartbeat.observed_at <= transaction_timestamp()
                   AND heartbeat.observed_at
                        >= transaction_timestamp() - interval '30 seconds'
            )
        ),
        1::bigint,
        transaction_timestamp()
$function$;

REVOKE ALL ON FUNCTION delivery.readiness()
    FROM PUBLIC, matrix_devops_source_fetcher,
         matrix_devops_worker, matrix_devops_source_observer;
GRANT EXECUTE ON FUNCTION delivery.readiness() TO matrix_devops_api;

CREATE OR REPLACE FUNCTION delivery.worker_readiness()
RETURNS TABLE (ready boolean, schema_version bigint, checked_at timestamptz)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
    SELECT
        to_regclass('delivery.audit_outbox') IS NOT NULL
        AND to_regprocedure('delivery.claim_audit_event(text,integer)') IS NOT NULL
        AND to_regprocedure(
            'delivery.complete_audit_event(text,text,text,bigint,text,timestamptz,text)'
        ) IS NOT NULL
        AND to_regprocedure('delivery.audit_outbox_snapshot()') IS NOT NULL
        AND NOT EXISTS (
            SELECT 1 FROM delivery.audit_outbox AS outbox
             WHERE outbox.status = 'DEAD_LETTER'
                OR outbox.attempts >= 100
                OR outbox.fencing_token >= 9007199254740991
        ),
        1::bigint,
        transaction_timestamp()
$function$;

REVOKE ALL ON FUNCTION delivery.worker_readiness()
    FROM PUBLIC, matrix_devops_api, matrix_devops_source_fetcher,
         matrix_devops_source_observer;
GRANT EXECUTE ON FUNCTION delivery.worker_readiness() TO matrix_devops_worker;

REVOKE ALL ON FUNCTION delivery.current_tenant_id() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION delivery.current_tenant_id()
    TO matrix_devops_api, matrix_devops_worker;
REVOKE ALL ON FUNCTION delivery.commit_configuration_mutation(
    text, bigint, jsonb, jsonb, jsonb, jsonb, jsonb
) FROM PUBLIC, matrix_devops_worker;
GRANT EXECUTE ON FUNCTION delivery.commit_configuration_mutation(
    text, bigint, jsonb, jsonb, jsonb, jsonb, jsonb
) TO matrix_devops_api;

REVOKE ALL ON ALL TABLES IN SCHEMA delivery FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA delivery
    FROM matrix_devops_api, matrix_devops_source_fetcher,
         matrix_devops_worker, matrix_devops_source_observer,
         matrix_devops_check_reporter;
GRANT SELECT, INSERT ON delivery.executor_pools TO matrix_devops_api;
GRANT UPDATE (runner_set,min_nodes,recycle_seconds,parallelism,paused,version,decision_id,request_id) ON delivery.executor_pools TO matrix_devops_api;
GRANT SELECT, INSERT ON delivery.jira_grants TO matrix_devops_api;
GRANT UPDATE (version,sealed) ON delivery.jira_grants TO matrix_devops_api;
GRANT INSERT ON delivery.jira_grant_log TO matrix_devops_api;
GRANT SELECT, INSERT ON delivery.hosting_observations TO matrix_devops_api;
GRANT SELECT, INSERT ON delivery.team_task_revisions, delivery.workflow_definitions,
    delivery.workflow_instances, delivery.workflow_node_events, delivery.development_tasks,
    delivery.development_plans, delivery.development_merges, delivery.development_tests TO matrix_devops_api;
GRANT SELECT, INSERT ON delivery.release_template_revisions TO matrix_devops_api;
GRANT SELECT, INSERT ON delivery.plan_policy_revisions TO matrix_devops_api;
GRANT SELECT, INSERT ON delivery.requirement_revisions TO matrix_devops_api;
GRANT SELECT ON delivery.workflow_verifications TO matrix_devops_api;
GRANT SELECT ON delivery.repository_checks TO matrix_devops_api;
GRANT SELECT, INSERT (tenant_id,project_id,release_name,digest,attempt,actor_id,request_id,decision_ids,key_digest,input_digest,execution_id,plan)
    ON delivery.joint_checks TO matrix_devops_api;
GRANT SELECT, INSERT ON delivery.risk_follow_ups, delivery.risk_subscription_revisions, delivery.risk_read_receipts, delivery.release_duty_decisions TO matrix_devops_api;
GRANT SELECT, INSERT ON delivery.source_baselines TO matrix_devops_api;
GRANT SELECT, INSERT ON delivery.integration_decisions TO matrix_devops_api;
GRANT SELECT, INSERT ON delivery.software_release_revisions TO matrix_devops_api;
GRANT SELECT, INSERT ON delivery.executor_capacity, delivery.executor_registrations, delivery.rollback_requests, delivery.release_flow_versions, delivery.release_permission_policies TO matrix_devops_api;
GRANT UPDATE (seen_at,document,mr_claim_binding,mr_receipt_binding,heartbeat_binding,heartbeat_blocked,heartbeat_generation,heartbeat_due_at,heartbeat_decision,heartbeat_version,heartbeat_intent,heartbeat_prior_intents) ON delivery.executor_capacity TO matrix_devops_api;
GRANT SELECT, INSERT ON delivery.delivery_executors, delivery.executor_assignments TO matrix_devops_api;
GRANT UPDATE (seen_at,ready_for,build_claim,build_receipt,publication_read,publication_write,hosting_release,hosting_rollback,hosting_binding,hosting_target,hosting_since,hosting_due,route_binding,route_blocked,route_generation,route_intent,route_prior_intents,route_seen_at,route_proof) ON delivery.delivery_executors TO matrix_devops_api;
GRANT SELECT ON delivery.projects TO matrix_devops_api;
GRANT SELECT ON delivery.source_connections TO matrix_devops_api;
GRANT SELECT ON delivery.repository_bindings TO matrix_devops_api;
GRANT SELECT ON delivery.repository_binding_revisions TO matrix_devops_api;
GRANT SELECT ON delivery.pipelines TO matrix_devops_api;
GRANT SELECT ON delivery.pipeline_revisions TO matrix_devops_api;
GRANT SELECT ON delivery.source_events TO matrix_devops_api;
GRANT SELECT ON delivery.pipeline_runs TO matrix_devops_api;
GRANT SELECT, INSERT ON delivery.mainline_events TO matrix_devops_api;
GRANT SELECT, INSERT ON delivery.mainline_enrollments, delivery.mainline_history, delivery.artifact_versions TO matrix_devops_api;
GRANT SELECT ON delivery.mutations TO matrix_devops_api;

REVOKE ALL ON ALL FUNCTIONS IN SCHEMA delivery
    FROM matrix_devops_source_fetcher;
GRANT EXECUTE ON FUNCTION delivery.record_source_fetcher_heartbeat(text)
    TO matrix_devops_source_fetcher;
GRANT EXECUTE ON FUNCTION delivery.claim_source_fetch_task(text, integer)
    TO matrix_devops_source_fetcher;
GRANT EXECUTE ON FUNCTION delivery.renew_source_fetch_task(
    text, text, text, text, bigint, integer
) TO matrix_devops_source_fetcher;
GRANT EXECUTE ON FUNCTION delivery.complete_source_fetch_task(
    text, text, text, text, bigint, text, text, jsonb, jsonb, jsonb
) TO matrix_devops_source_fetcher;
GRANT EXECUTE ON FUNCTION delivery.source_fetcher_readiness()
    TO matrix_devops_source_fetcher;

REVOKE ALL ON ALL FUNCTIONS IN SCHEMA delivery
    FROM matrix_devops_check_reporter;
GRANT EXECUTE ON FUNCTION delivery.record_check_reporter_heartbeat(text)
    TO matrix_devops_check_reporter;
GRANT EXECUTE ON FUNCTION delivery.claim_check_report_task(text, integer)
    TO matrix_devops_check_reporter;
GRANT EXECUTE ON FUNCTION delivery.complete_check_report_task(
    text, text, text, text, bigint, text, text, jsonb, jsonb, jsonb
) TO matrix_devops_check_reporter;
GRANT EXECUTE ON FUNCTION delivery.mark_pipeline_run_report_uncertain(
    text, text, text, text, bigint, timestamptz
) TO matrix_devops_check_reporter;
GRANT EXECUTE ON FUNCTION delivery.defer_pipeline_run_reconciliation(
    text, text, text, text, bigint, timestamptz
) TO matrix_devops_check_reporter;
GRANT EXECUTE ON FUNCTION delivery.check_reporter_readiness()
    TO matrix_devops_check_reporter;

REVOKE ALL ON ALL FUNCTIONS IN SCHEMA delivery
    FROM matrix_devops_source_observer;
GRANT EXECUTE ON FUNCTION delivery.record_source_observer_heartbeat(text)
    TO matrix_devops_source_observer;
GRANT EXECUTE ON FUNCTION delivery.claim_source_observation(text, integer)
    TO matrix_devops_source_observer;
GRANT EXECUTE ON FUNCTION delivery.complete_source_observation(
    text, text, text, bigint, text, bigint, jsonb, jsonb
) TO matrix_devops_source_observer;
GRANT EXECUTE ON FUNCTION delivery.claim_repository_lookup(),
    delivery.access_gitlab_grant(text,text,bigint,bytea),
    delivery.reply_repository_lookup(text,text,jsonb) TO matrix_devops_source_observer;
GRANT EXECUTE ON FUNCTION delivery.source_observer_readiness()
    TO matrix_devops_source_observer;

COMMIT;
