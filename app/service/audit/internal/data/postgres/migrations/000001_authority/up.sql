BEGIN;
SET LOCAL ROLE matrix_audit_owner;

REVOKE ALL ON SCHEMA audit FROM PUBLIC;

CREATE OR REPLACE FUNCTION audit.current_chain_id()
RETURNS text
LANGUAGE sql
STABLE
PARALLEL SAFE
SET search_path = pg_catalog, pg_temp
AS $function$
    SELECT CASE
        WHEN current_setting('matrix.audit_chain_id', true)
            COLLATE "C" ~ '^(tenant:|installation:)[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        THEN current_setting('matrix.audit_chain_id', true)
        ELSE NULL
    END
$function$;

-- Existing tenant facts retain their bytes, sequence and hashes. Only storage
-- partition metadata changes; immutable records are never updated or copied.
DO $matrix_audit_partition_upgrade$
BEGIN
    IF to_regclass('audit.tenant_heads') IS NOT NULL THEN
        ALTER TABLE audit.tenant_heads RENAME TO chain_heads;
    END IF;
    IF to_regclass('audit.records') IS NOT NULL AND NOT EXISTS (
        SELECT 1 FROM information_schema.columns
         WHERE table_schema = 'audit' AND table_name = 'records'
           AND column_name = 'chain_id'
    ) THEN
        ALTER TABLE audit.event_registry DROP CONSTRAINT event_registry_record_fk;
        ALTER TABLE audit.records DROP CONSTRAINT records_pkey;
        ALTER TABLE audit.chain_heads DROP CONSTRAINT tenant_heads_pkey;
        ALTER TABLE audit.chain_heads DROP CONSTRAINT tenant_heads_values_valid;
        ALTER TABLE audit.records DROP CONSTRAINT records_values_valid;
        ALTER TABLE audit.event_registry DROP CONSTRAINT event_registry_values_valid;
        ALTER TABLE audit.chain_heads
            ALTER COLUMN tenant_id DROP NOT NULL,
            ADD COLUMN installation_id text COLLATE "C",
            ADD COLUMN chain_id text COLLATE "C" GENERATED ALWAYS AS (
                CASE WHEN installation_id IS NOT NULL THEN 'installation:' || installation_id
                     ELSE 'tenant:' || tenant_id END
            ) STORED;
        ALTER TABLE audit.records
            ALTER COLUMN tenant_id DROP NOT NULL,
            ADD COLUMN installation_id text COLLATE "C",
            ADD COLUMN chain_id text COLLATE "C" GENERATED ALWAYS AS (
                CASE WHEN installation_id IS NOT NULL THEN 'installation:' || installation_id
                     ELSE 'tenant:' || tenant_id END
            ) STORED;
        ALTER TABLE audit.event_registry
            ALTER COLUMN tenant_id DROP NOT NULL,
            ADD COLUMN installation_id text COLLATE "C",
            ADD COLUMN chain_id text COLLATE "C" GENERATED ALWAYS AS (
                CASE WHEN installation_id IS NOT NULL THEN 'installation:' || installation_id
                     ELSE 'tenant:' || tenant_id END
            ) STORED;
        ALTER TABLE audit.chain_heads ADD PRIMARY KEY (chain_id);
        ALTER TABLE audit.records ADD PRIMARY KEY (chain_id, sequence);
        -- The preceding DDL holds ACCESS EXCLUSIVE locks until COMMIT. The
        -- non-superuser owner must see every retained row to validate the FK;
        -- restore forced RLS before another connection can access the table.
        ALTER TABLE audit.records NO FORCE ROW LEVEL SECURITY;
        ALTER TABLE audit.event_registry ADD CONSTRAINT event_registry_record_fk
            FOREIGN KEY (chain_id, sequence) REFERENCES audit.records (chain_id, sequence);
        ALTER TABLE audit.records FORCE ROW LEVEL SECURITY;
        DROP INDEX IF EXISTS audit.records_paas_operation_uq;
    END IF;
END
$matrix_audit_partition_upgrade$;

CREATE TABLE IF NOT EXISTS audit.chain_heads (
    tenant_id text COLLATE "C",
    installation_id text COLLATE "C",
    chain_id text COLLATE "C" GENERATED ALWAYS AS (
        CASE WHEN installation_id IS NOT NULL THEN 'installation:' || installation_id
             ELSE 'tenant:' || tenant_id END
    ) STORED PRIMARY KEY,
    last_sequence bigint NOT NULL DEFAULT 0,
    last_record_hash text COLLATE "C" NOT NULL DEFAULT
        'sha256:0000000000000000000000000000000000000000000000000000000000000000',
    updated_at timestamptz(6) NOT NULL
);

CREATE TABLE IF NOT EXISTS audit.records (
    tenant_id text COLLATE "C",
    installation_id text COLLATE "C",
    chain_id text COLLATE "C" GENERATED ALWAYS AS (
        CASE WHEN installation_id IS NOT NULL THEN 'installation:' || installation_id
             ELSE 'tenant:' || tenant_id END
    ) STORED,
    sequence bigint NOT NULL,
    source text COLLATE "C" NOT NULL,
    event_id text COLLATE "C" NOT NULL,
    event_document jsonb NOT NULL,
    canonical_document text COLLATE "C" NOT NULL,
    content_digest text COLLATE "C" NOT NULL,
    previous_hash text COLLATE "C" NOT NULL,
    record_hash text COLLATE "C" NOT NULL,
    ingested_at timestamptz(6) NOT NULL,
    retention text COLLATE "C" NOT NULL,
    PRIMARY KEY (chain_id, sequence),
    CONSTRAINT records_event_uq UNIQUE (source, event_id)
);

CREATE TABLE IF NOT EXISTS audit.event_registry (
    source text COLLATE "C" NOT NULL,
    event_id text COLLATE "C" NOT NULL,
    tenant_id text COLLATE "C",
    installation_id text COLLATE "C",
    chain_id text COLLATE "C" GENERATED ALWAYS AS (
        CASE WHEN installation_id IS NOT NULL THEN 'installation:' || installation_id
             ELSE 'tenant:' || tenant_id END
    ) STORED,
    sequence bigint NOT NULL,
    canonical_document text COLLATE "C" NOT NULL,
    content_digest text COLLATE "C" NOT NULL,
    record_hash text COLLATE "C" NOT NULL,
    PRIMARY KEY (source, event_id),
    CONSTRAINT event_registry_record_fk FOREIGN KEY (
        chain_id, sequence
    ) REFERENCES audit.records (chain_id, sequence)
);

-- The event contract is the source catalog owner. Rebuild these two closed
-- source constraints on every idempotent migration replay so a retained
-- pre-DevOps database admits the same sources as the current functions. The
-- migration runs under the installation migration lock, before runtime
-- processes are admitted.
ALTER TABLE audit.records DROP CONSTRAINT IF EXISTS records_values_valid;
ALTER TABLE audit.event_registry DROP CONSTRAINT IF EXISTS event_registry_values_valid;

DO $matrix_audit_values$
DECLARE
    table_name text;
BEGIN
    FOREACH table_name IN ARRAY ARRAY['chain_heads', 'records', 'event_registry']
    LOOP
        IF NOT EXISTS (
            SELECT 1 FROM pg_catalog.pg_constraint
             WHERE conrelid = ('audit.' || table_name)::regclass
               AND conname = table_name || '_authority_valid'
        ) THEN
            EXECUTE format(
                'ALTER TABLE audit.%I ADD CONSTRAINT %I CHECK ('
                '((tenant_id IS NULL) <> (installation_id IS NULL)) '
                'AND (tenant_id IS NULL OR tenant_id COLLATE "C" ~ '
                '''^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'') '
                'AND (installation_id IS NULL OR installation_id COLLATE "C" ~ '
                '''^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$''))',
                table_name, table_name || '_authority_valid'
            );
        END IF;
    END LOOP;
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_constraint
        WHERE conrelid = 'audit.chain_heads'::regclass AND conname = 'chain_heads_values_valid') THEN
        ALTER TABLE audit.chain_heads ADD CONSTRAINT chain_heads_values_valid CHECK (
            last_sequence BETWEEN 0 AND 9007199254740991
            AND last_record_hash COLLATE "C" ~ '^sha256:[0-9a-f]{64}$'
            AND (last_sequence > 0 OR last_record_hash =
                'sha256:0000000000000000000000000000000000000000000000000000000000000000')
        );
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_constraint
        WHERE conrelid = 'audit.records'::regclass AND conname = 'records_values_valid') THEN
        ALTER TABLE audit.records ADD CONSTRAINT records_values_valid CHECK ((
            sequence BETWEEN 1 AND 9007199254740991
            AND source IN ('IAM', 'PAAS', 'DEVOPS', 'AUDIT')
            AND event_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
            AND length(canonical_document) BETWEEN 1 AND 131072
            AND canonical_document LIKE '{"canonicalVersion":"matrix.audit.canonical-event.v1",%'
            AND content_digest COLLATE "C" ~ '^sha256:[0-9a-f]{64}$'
            AND previous_hash COLLATE "C" ~ '^sha256:[0-9a-f]{64}$'
            AND record_hash COLLATE "C" ~ '^sha256:[0-9a-f]{64}$'
            AND retention = 'INDEFINITE'
            AND event_document->>'apiVersion' = 'audit.matrix.xiak.com/v1'
            AND event_document->>'kind' = 'AuditEvent'
            AND event_document->>'eventId' = event_id
            AND (event_document->>'tenantId') IS NOT DISTINCT FROM tenant_id
            AND (event_document->>'installationId') IS NOT DISTINCT FROM installation_id
            AND (event_document ? 'tenantId') = (tenant_id IS NOT NULL)
            AND (event_document ? 'installationId') = (installation_id IS NOT NULL)
        ) IS TRUE);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_constraint
        WHERE conrelid = 'audit.event_registry'::regclass AND conname = 'event_registry_values_valid') THEN
        ALTER TABLE audit.event_registry ADD CONSTRAINT event_registry_values_valid CHECK (
            source IN ('IAM', 'PAAS', 'DEVOPS', 'AUDIT')
            AND event_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
            AND sequence BETWEEN 1 AND 9007199254740991
            AND content_digest COLLATE "C" ~ '^sha256:[0-9a-f]{64}$'
            AND record_hash COLLATE "C" ~ '^sha256:[0-9a-f]{64}$'
        );
    END IF;
END
$matrix_audit_values$;

DROP INDEX IF EXISTS audit.records_tenant_time_desc_idx;
DROP INDEX IF EXISTS audit.records_tenant_action_desc_idx;
DROP INDEX IF EXISTS audit.records_tenant_actor_desc_idx;
CREATE INDEX IF NOT EXISTS records_chain_time_desc_idx
    ON audit.records (chain_id, ingested_at DESC, sequence DESC);
CREATE INDEX IF NOT EXISTS records_chain_action_desc_idx
    ON audit.records (chain_id, (event_document->>'action'), sequence DESC);
CREATE INDEX IF NOT EXISTS records_chain_actor_desc_idx
    ON audit.records (chain_id, (event_document#>>'{actor,id}'), sequence DESC);
-- One asynchronous operation can emit multiple closed lifecycle facts (for
-- example, termination accepted and termination completed). Event identity
-- remains globally unique, while one action may occur at most once for the
-- same operation. Installation verification only accepts one deployment
-- admission fact, so retain a stricter partial identity for that lookup.
DROP INDEX IF EXISTS audit.records_paas_operation_uq;
CREATE UNIQUE INDEX IF NOT EXISTS records_paas_operation_action_uq
    ON audit.records (
        chain_id,
        (event_document->>'operationId'),
        (event_document->>'action')
    )
    WHERE source = 'PAAS' AND event_document ? 'operationId';
CREATE UNIQUE INDEX IF NOT EXISTS records_paas_verification_operation_uq
    ON audit.records (chain_id, (event_document->>'operationId'))
    WHERE source = 'PAAS'
      AND event_document->>'action' IN (
        'paas.deployment.created', 'paas.deployment.updated'
      );

ALTER TABLE audit.chain_heads ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit.chain_heads FORCE ROW LEVEL SECURITY;
ALTER TABLE audit.records ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit.records FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_isolation ON audit.chain_heads;
DROP POLICY IF EXISTS tenant_isolation ON audit.records;
DROP FUNCTION IF EXISTS audit.current_tenant_id();
DO $matrix_audit_policies$
DECLARE
    table_name text;
BEGIN
    FOREACH table_name IN ARRAY ARRAY['chain_heads', 'records']
    LOOP
        IF NOT EXISTS (
            SELECT 1 FROM pg_catalog.pg_policies
             WHERE schemaname = 'audit' AND tablename = table_name
               AND policyname = 'authority_isolation'
        ) THEN
            EXECUTE format(
                'CREATE POLICY authority_isolation ON audit.%I '
                'USING (chain_id = audit.current_chain_id()) '
                'WITH CHECK (chain_id = audit.current_chain_id())',
                table_name
            );
        END IF;
    END LOOP;
END
$matrix_audit_policies$;

DROP FUNCTION IF EXISTS audit.lock_tenant_head(text);
DROP FUNCTION IF EXISTS audit.assert_event(text, text, text, jsonb);
DROP FUNCTION IF EXISTS audit.calculate_record_hash(text, bigint, text, text, timestamptz, text);
DROP FUNCTION IF EXISTS audit.append_record(text, text, text, bigint, jsonb, text, text, text, text, timestamptz);
DROP FUNCTION IF EXISTS audit.read_records(text, bigint, integer, timestamptz, timestamptz, text, text, text);
DROP FUNCTION IF EXISTS audit.read_checkpoint(text, bigint);
DROP FUNCTION IF EXISTS audit.lookup_paas_operation_record(text, text);
DROP FUNCTION IF EXISTS audit.read_chain(text, bigint, integer);

CREATE OR REPLACE FUNCTION audit.reject_record_mutation()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $function$
BEGIN
    RAISE EXCEPTION USING
        ERRCODE = '42501',
        MESSAGE = 'Audit records are immutable';
END
$function$;

DROP TRIGGER IF EXISTS records_are_immutable ON audit.records;
CREATE TRIGGER records_are_immutable
BEFORE UPDATE OR DELETE ON audit.records
FOR EACH ROW EXECUTE FUNCTION audit.reject_record_mutation();

DROP TRIGGER IF EXISTS records_cannot_be_truncated ON audit.records;
CREATE TRIGGER records_cannot_be_truncated
BEFORE TRUNCATE ON audit.records
FOR EACH STATEMENT EXECUTE FUNCTION audit.reject_record_mutation();

CREATE OR REPLACE FUNCTION audit.actor_reference_valid(actor jsonb)
RETURNS boolean LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,pg_temp AS $function$
    SELECT COALESCE(jsonb_typeof(actor)='object' AND actor ?& ARRAY['type','id']
      AND jsonb_typeof(actor->'id')='string' AND actor->>'id' COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
      AND CASE WHEN actor->>'type'='ROLE' THEN
        actor ? 'roleSession' AND actor-ARRAY['type','id','roleSession']='{}'::jsonb
        AND jsonb_typeof(actor->'roleSession')='object' AND (actor->'roleSession') ? 'sessionId'
        AND jsonb_typeof(actor#>'{roleSession,sessionId}')='string'
        AND actor#>>'{roleSession,sessionId}' COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND (((actor->'roleSession') ?& ARRAY['sessionId','sourceUserId']
              AND (actor->'roleSession')-ARRAY['sessionId','sourceUserId']='{}'::jsonb
              AND jsonb_typeof(actor#>'{roleSession,sourceUserId}')='string'
              AND actor#>>'{roleSession,sourceUserId}' COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$')
          OR ((actor->'roleSession') ?& ARRAY['sessionId','sourceServicePrincipalId']
              AND (actor->'roleSession')-ARRAY['sessionId','sourceServicePrincipalId']='{}'::jsonb
              AND jsonb_typeof(actor#>'{roleSession,sourceServicePrincipalId}')='string'
              AND actor#>>'{roleSession,sourceServicePrincipalId}' COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'))
      WHEN actor ? 'accessKeyId' THEN actor->>'type'='USER' AND actor-ARRAY['type','id','accessKeyId']='{}'::jsonb
        AND jsonb_typeof(actor->'accessKeyId')='string' AND actor->>'accessKeyId' COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
      ELSE actor->>'type' IN('USER','SERVICE_ACCOUNT','SYSTEM') AND actor-ARRAY['type','id']='{}'::jsonb END,false)
$function$;
REVOKE ALL ON FUNCTION audit.actor_reference_valid(jsonb) FROM PUBLIC,matrix_audit_runtime;

CREATE OR REPLACE FUNCTION audit.assert_event(
    submitted_source text,
    submitted_event_id text,
    submitted_chain_id text,
    submitted_event jsonb
)
RETURNS void
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    expected_source text;
    expected_target_kind text;
    expected_result text;
    iam_decision_permitted boolean;
    iam_decision_required boolean;
    operation_required boolean;
    role_actor_permitted boolean;
    access_key_actor_permitted boolean;
    action_name text;
    platform_only boolean;
BEGIN
    action_name := submitted_event->>'action';
    platform_only := action_name IN (
        'iam.enterprise.created','iam.enterprise.account-added','iam.enterprise.limit-set',
            'iam.account.created', 'iam.account.disabled', 'iam.account.enabled', 'iam.account-root.credentials-recovered',
        'iam.tenant.created', 'iam.tenant.disabled', 'iam.tenant.enabled', 'iam.tenant-administrator.recovered',
        'iam.installation-primary.credentials-recovered',
        'iam.authentication-recovery.closed', 'iam.authentication-recovery.reconciled', 'iam.authentication-recovery.reopened',
        'iam.platform-policy-attachment.created', 'iam.platform-policy-attachment.revoked',
        'paas.execution-pool.created', 'paas.execution-target.registered',
        'paas.execution-target.drained', 'paas.execution-target.activated', 'paas.execution-target.removed',
        'audit.platform-records.read', 'audit.platform-integrity.verified'
    );
    SELECT contract.source, contract.target_kind, contract.result,
           contract.iam_permitted, contract.iam_required,
           contract.operation_required, contract.role_permitted,
           contract.access_key_permitted
      INTO expected_source, expected_target_kind, expected_result,
           iam_decision_permitted, iam_decision_required,
           operation_required, role_actor_permitted,
           access_key_actor_permitted
      -- Keep actor capabilities on the same closed action row as source,
      -- target, result, decision, and operation requirements. Missing or
      -- unknown rows remain denied by the IS DISTINCT FROM true checks below.
      FROM (VALUES
        ('iam.enterprise.created', 'IAM', 'ENTERPRISE', 'SUCCEEDED', true, true, false, false, false),
        ('iam.enterprise.account-added', 'IAM', 'ENTERPRISE', 'SUCCEEDED', true, true, false, false, false),
        ('iam.enterprise.limit-set', 'IAM', 'ENTERPRISE', 'SUCCEEDED', true, true, false, false, false),
        ('iam.department.created', 'IAM', 'DEPARTMENT', 'SUCCEEDED', true, true, false, false, false),
        ('iam.department.updated', 'IAM', 'DEPARTMENT', 'SUCCEEDED', true, true, false, false, false),
        ('iam.department.deleted', 'IAM', 'DEPARTMENT', 'SUCCEEDED', true, true, false, false, false),
        ('iam.department.member-assigned', 'IAM', 'USER', 'SUCCEEDED', true, true, false, false, false),
        ('iam.account.created', 'IAM', 'ACCOUNT', 'SUCCEEDED', true, true, false, false, false),
        ('iam.account.disabled', 'IAM', 'ACCOUNT', 'SUCCEEDED', true, true, false, false, false),
        ('iam.account.enabled', 'IAM', 'ACCOUNT', 'SUCCEEDED', true, true, false, false, false),
        ('iam.account-root.credentials-recovered', 'IAM', 'USER', 'SUCCEEDED', true, true, false, false, false),
        ('iam.account.alias-set', 'IAM', 'ACCOUNT', 'SUCCEEDED', true, true, false, false, false),
        ('iam.security-settings.updated', 'IAM', 'ACCOUNT', 'SUCCEEDED', true, true, false, false, false),
        ('iam.user.created', 'IAM', 'USER', 'SUCCEEDED', true, true, false, false, false),
        ('iam.user.updated', 'IAM', 'USER', 'SUCCEEDED', true, true, false, false, false),
        ('iam.user.deleted', 'IAM', 'USER', 'SUCCEEDED', true, true, false, false, false),
        ('iam.policy.created', 'IAM', 'POLICY', 'SUCCEEDED', true, true, false, false, false),
        ('iam.policy-version.created', 'IAM', 'POLICY', 'SUCCEEDED', true, true, false, false, false),
        ('iam.policy-version.deleted', 'IAM', 'POLICY', 'SUCCEEDED', true, true, false, false, false),
        ('iam.user.permission-boundary.set', 'IAM', 'USER', 'SUCCEEDED', true, true, false, false, false),
        ('iam.user.permission-boundary.removed', 'IAM', 'USER', 'SUCCEEDED', true, true, false, false, false),
        ('iam.policy.default-version-set', 'IAM', 'POLICY', 'SUCCEEDED', true, true, false, false, false),
        ('iam.policy.updated', 'IAM', 'POLICY', 'SUCCEEDED', true, true, false, false, false),
        ('iam.policy.deleted', 'IAM', 'POLICY', 'SUCCEEDED', true, true, false, false, false),
        ('iam.group.created', 'IAM', 'GROUP', 'SUCCEEDED', true, true, false, false, false),
        ('iam.group.updated', 'IAM', 'GROUP', 'SUCCEEDED', true, true, false, false, false),
        ('iam.group.deleted', 'IAM', 'GROUP', 'SUCCEEDED', true, true, false, false, false),
        ('iam.role.created', 'IAM', 'ROLE', 'SUCCEEDED', true, true, false, false, false),
        ('iam.role.updated', 'IAM', 'ROLE', 'SUCCEEDED', true, true, false, false, false),
        ('iam.role.disabled', 'IAM', 'ROLE', 'SUCCEEDED', true, true, false, false, false),
        ('iam.role.enabled', 'IAM', 'ROLE', 'SUCCEEDED', true, true, false, false, false),
        ('iam.role.trust-set', 'IAM', 'ROLE', 'SUCCEEDED', true, true, false, false, false),
        ('iam.role.deleted', 'IAM', 'ROLE', 'SUCCEEDED', true, true, false, false, false),
        ('iam.role.permission-boundary.set', 'IAM', 'ROLE', 'SUCCEEDED', true, true, false, false, false),
        ('iam.role.permission-boundary.removed', 'IAM', 'ROLE', 'SUCCEEDED', true, true, false, false, false),
        ('iam.role-session.issued', 'IAM', 'ROLE_SESSION', 'SUCCEEDED', true, true, false, false, false),
        ('iam.role-session.revoked', 'IAM', 'ROLE_SESSION', 'SUCCEEDED', false, false, false, false, false),
        ('iam.role-session.admin-revoked', 'IAM', 'ROLE_SESSION', 'SUCCEEDED', true, true, false, false, false),
        ('iam.role-session.exited', 'IAM', 'ROLE_SESSION', 'SUCCEEDED', false, false, false, true, false),
        ('iam.service-role-session.issued', 'IAM', 'ROLE_SESSION', 'SUCCEEDED', false, false, false, false, false),
        ('iam.service-linked-role.created', 'IAM', 'ROLE', 'SUCCEEDED', true, true, false, false, false),
        ('iam.workload-role-binding.created', 'IAM', 'WORKLOAD_ROLE_BINDING', 'SUCCEEDED', true, true, false, false, false),
        ('iam.workload-role-binding.revoked', 'IAM', 'WORKLOAD_ROLE_BINDING', 'SUCCEEDED', true, true, false, false, false),
        ('iam.access-key.created', 'IAM', 'ACCESS_KEY', 'SUCCEEDED', true, true, false, false, false),
        ('iam.access-key.enabled', 'IAM', 'ACCESS_KEY', 'SUCCEEDED', true, true, false, false, false),
        ('iam.access-key.disabled', 'IAM', 'ACCESS_KEY', 'SUCCEEDED', true, true, false, false, false),
        ('iam.access-key.network-restrictions-updated', 'IAM', 'ACCESS_KEY', 'SUCCEEDED', true, true, false, false, false),
        ('iam.access-key.deleted', 'IAM', 'ACCESS_KEY', 'SUCCEEDED', true, true, false, false, false),
        ('iam.security-report.created', 'IAM', 'SECURITY_REPORT', 'SUCCEEDED', true, true, false, false, false),
        ('iam.security-report.download-started', 'IAM', 'SECURITY_REPORT', 'SUCCEEDED', true, true, false, false, false),
        ('iam.access-analyzer.created', 'IAM', 'ACCESS_ANALYZER', 'SUCCEEDED', true, true, false, false, false),
        ('iam.access-analyzer.updated', 'IAM', 'ACCESS_ANALYZER', 'SUCCEEDED', true, true, false, false, false),
        ('iam.access-analyzer.disposition-updated', 'IAM', 'ACCESS_ANALYZER', 'SUCCEEDED', true, true, false, false, false),
        ('iam.access-key.automatically-disabled', 'IAM', 'ACCESS_KEY', 'SUCCEEDED', false, false, false, false, false),
        ('iam.access-finding.detected', 'IAM', 'ACCESS_FINDING', 'SUCCEEDED', false, false, false, false, false),
        ('iam.access-finding.resolved', 'IAM', 'ACCESS_FINDING', 'SUCCEEDED', false, false, false, false, false),
        ('iam.access-finding.archived', 'IAM', 'ACCESS_FINDING', 'SUCCEEDED', true, true, false, false, false),
        ('iam.access-finding.unarchived', 'IAM', 'ACCESS_FINDING', 'SUCCEEDED', true, true, false, false, false),
        ('iam.group-membership.created', 'IAM', 'GROUP_MEMBERSHIP', 'SUCCEEDED', true, true, false, false, false),
        ('iam.group-membership.removed', 'IAM', 'GROUP_MEMBERSHIP', 'SUCCEEDED', true, true, false, false, false),
        ('iam.user.status-set', 'IAM', 'USER', 'SUCCEEDED', true, true, false, false, false),
        ('iam.user.password-reset', 'IAM', 'USER', 'SUCCEEDED', true, true, false, false, false),
        ('iam.user.password-changed', 'IAM', 'USER', 'SUCCEEDED', false, false, false, false, false),
        ('iam.user.password-reset-required', 'IAM', 'USER', 'DENIED', false, false, false, false, false),
        ('iam.tenant.created', 'IAM', 'ORGANIZATION', 'SUCCEEDED', true, true, false, false, false),
        ('iam.tenant.disabled', 'IAM', 'ORGANIZATION', 'SUCCEEDED', true, true, false, false, false),
        ('iam.tenant.enabled', 'IAM', 'ORGANIZATION', 'SUCCEEDED', true, true, false, false, false),
        ('iam.tenant-administrator.recovered', 'IAM', 'PRINCIPAL', 'SUCCEEDED', true, true, false, false, false),
        ('iam.installation-primary.credentials-recovered', 'IAM', 'PRINCIPAL', 'SUCCEEDED', false, false, false, false, false),
        ('iam.authentication-recovery.closed', 'IAM', 'INSTALLATION', 'SUCCEEDED', false, false, false, false, false),
        ('iam.authentication-recovery.reconciled', 'IAM', 'INSTALLATION', 'SUCCEEDED', false, false, false, false, false),
        ('iam.authentication-recovery.reopened', 'IAM', 'INSTALLATION', 'SUCCEEDED', false, false, false, false, false),
        ('iam.organization.created', 'IAM', 'ORGANIZATION', 'SUCCEEDED', true, true, false, false, false),
        ('iam.account-alias.set', 'IAM', 'ORGANIZATION', 'SUCCEEDED', true, true, false, false, false),
        ('iam.principal.status-set', 'IAM', 'PRINCIPAL', 'SUCCEEDED', true, true, false, false, false),
        ('iam.password.reset', 'IAM', 'PRINCIPAL', 'SUCCEEDED', true, true, false, false, false),
        ('iam.bootstrap.applied', 'IAM', 'INSTALLATION', 'SUCCEEDED', false, false, false, false, false),
        ('iam.session.issued', 'IAM', 'SESSION', 'SUCCEEDED', false, false, false, false, false),
        ('iam.session.revoked', 'IAM', 'SESSION', 'SUCCEEDED', true, false, false, false, false),
        ('iam.session.others-revoked', 'IAM', 'PRINCIPAL', 'SUCCEEDED', false, false, false, false, false),
        ('iam.notification-contact.verification-started', 'IAM', 'USER', 'SUCCEEDED', false, false, false, false, false),
        ('iam.notification-contact.verified', 'IAM', 'USER', 'SUCCEEDED', false, false, false, false, false),
        ('iam.notification-contact.replaced', 'IAM', 'USER', 'SUCCEEDED', false, false, false, false, false),
        ('iam.authenticator.bound', 'IAM', 'PRINCIPAL', 'SUCCEEDED', false, false, false, false, false),
        ('iam.authenticator.replaced', 'IAM', 'PRINCIPAL', 'SUCCEEDED', false, false, false, false, false),
        ('iam.authenticator.removed', 'IAM', 'PRINCIPAL', 'SUCCEEDED', false, false, false, false, false),
        ('iam.authenticator.recovery-started', 'IAM', 'PRINCIPAL', 'SUCCEEDED', false, false, false, false, false),
        ('iam.authenticator.recovered', 'IAM', 'PRINCIPAL', 'SUCCEEDED', false, false, false, false, false),
        ('iam.recovery-codes.regenerated', 'IAM', 'PRINCIPAL', 'SUCCEEDED', false, false, false, false, false),
        ('iam.password.changed', 'IAM', 'PRINCIPAL', 'SUCCEEDED', false, false, false, false, false),
        ('iam.principal.created', 'IAM', 'PRINCIPAL', 'SUCCEEDED', true, true, false, false, false),
        ('iam.role-binding.put', 'IAM', 'ROLE_BINDING', 'SUCCEEDED', true, true, false, false, false),
        ('iam.role-binding.revoked', 'IAM', 'ROLE_BINDING', 'SUCCEEDED', true, true, false, false, false),
        ('iam.policy-attachment.created', 'IAM', 'POLICY_ATTACHMENT', 'SUCCEEDED', true, true, false, false, false),
        ('iam.policy-attachment.revoked', 'IAM', 'POLICY_ATTACHMENT', 'SUCCEEDED', true, true, false, false, false),
        ('iam.platform-policy-attachment.created', 'IAM', 'POLICY_ATTACHMENT', 'SUCCEEDED', true, true, false, false, false),
        ('iam.platform-policy-attachment.revoked', 'IAM', 'POLICY_ATTACHMENT', 'SUCCEEDED', true, true, false, false, false),
        ('iam.authorization.decided', 'IAM', 'AUTHORIZATION_DECISION', NULL, true, true, false, true, true),
        ('paas.application.created', 'PAAS', 'APPLICATION', 'SUCCEEDED', true, true, true, true, true),
        ('paas.application-label.updated', 'PAAS', 'APPLICATION', 'SUCCEEDED', true, true, true, true, true),
        ('paas.application-label.deleted', 'PAAS', 'APPLICATION', 'SUCCEEDED', true, true, true, true, true),
        ('paas.configuration.created', 'PAAS', 'CONFIGURATION', 'SUCCEEDED', true, true, true, true, true),
        ('paas.configuration-revision.created', 'PAAS', 'CONFIGURATION_REVISION', 'SUCCEEDED', true, true, true, true, true),
        ('paas.application-revision.created', 'PAAS', 'APPLICATION_REVISION', 'SUCCEEDED', true, true, true, true, true),
        ('paas.deployment.created', 'PAAS', 'DEPLOYMENT', 'ACCEPTED', true, true, true, true, true),
        ('paas.deployment.updated', 'PAAS', 'DEPLOYMENT', 'ACCEPTED', true, true, true, true, true),
        ('paas.deployment.stopped', 'PAAS', 'DEPLOYMENT', 'ACCEPTED', true, true, true, true, true),
        ('paas.deployment.rolled-back', 'PAAS', 'DEPLOYMENT', 'ACCEPTED', true, true, true, true, true),
        ('managedservice.service-activation.activated', 'PAAS', 'SERVICE_ACTIVATION', 'SUCCEEDED', true, true, false, true, false),
        ('managedservice.quota-entitlement.activated', 'PAAS', 'QUOTA_ENTITLEMENT', 'SUCCEEDED', true, true, false, false, false),
        ('managedservice.service-installation.created', 'PAAS', 'SERVICE_INSTALLATION', 'ACCEPTED', true, true, true, false, false),
        ('managedservice.service-installation.ready', 'PAAS', 'SERVICE_INSTALLATION', 'SUCCEEDED', true, true, false, false, false),
        ('managedservice.service-installation.termination-requested', 'PAAS', 'SERVICE_INSTALLATION', 'ACCEPTED', true, true, true, false, false),
        ('managedservice.service-installation.terminated', 'PAAS', 'SERVICE_INSTALLATION', 'SUCCEEDED', true, true, true, false, false),
        ('devops.project.created', 'DEVOPS', 'DEVOPS_PROJECT', 'SUCCEEDED', true, true, true, false, false),
        ('devops.source-connection.created', 'DEVOPS', 'SOURCE_CONNECTION', 'SUCCEEDED', true, true, true, false, false),
        ('devops.source-connection.updated', 'DEVOPS', 'SOURCE_CONNECTION', 'SUCCEEDED', true, true, true, false, false),
        ('devops.source-connection.recheck-scheduled', 'DEVOPS', 'SOURCE_CONNECTION', 'SUCCEEDED', true, true, true, false, false),
        ('devops.source-connection.health-transitioned', 'DEVOPS', 'SOURCE_CONNECTION', 'SUCCEEDED', false, false, true, false, false),
        ('devops.repository-binding.created', 'DEVOPS', 'REPOSITORY_BINDING', 'SUCCEEDED', true, true, true, false, false),
        ('devops.repository-binding.updated', 'DEVOPS', 'REPOSITORY_BINDING', 'SUCCEEDED', true, true, true, false, false),
        ('devops.repository-binding.recheck-scheduled', 'DEVOPS', 'REPOSITORY_BINDING', 'SUCCEEDED', true, true, true, false, false),
        ('devops.repository-binding.health-transitioned', 'DEVOPS', 'REPOSITORY_BINDING', 'SUCCEEDED', false, false, true, false, false),
        ('devops.pipeline.created', 'DEVOPS', 'PIPELINE', 'SUCCEEDED', true, true, true, false, false),
        ('devops.pipeline.draft-updated', 'DEVOPS', 'PIPELINE', 'SUCCEEDED', true, true, true, false, false),
        ('devops.pipeline-revision.activated', 'DEVOPS', 'PIPELINE_REVISION', 'SUCCEEDED', true, true, true, false, false),
        ('devops.source-event.admitted', 'DEVOPS', 'SOURCE_EVENT', 'ACCEPTED', false, false, true, false, false),
        ('devops.pipeline-run.created', 'DEVOPS', 'PIPELINE_RUN', 'ACCEPTED', false, false, true, false, false),
        ('devops.pipeline-run.replayed', 'DEVOPS', 'PIPELINE_RUN', 'ACCEPTED', true, true, true, false, false),
        ('devops.pipeline-run.cancellation-requested', 'DEVOPS', 'PIPELINE_RUN', 'ACCEPTED', true, true, true, false, false),
        ('devops.pipeline-run.completed', 'DEVOPS', 'PIPELINE_RUN', 'SUCCEEDED', false, false, true, false, false),
        ('devops.pipeline-run.logs-read', 'DEVOPS', 'PIPELINE_RUN', 'SUCCEEDED', true, true, true, false, false),
        ('audit.records.read', 'AUDIT', 'AUDIT_RECORDS', 'SUCCEEDED', true, true, false, true, true),
        ('audit.integrity.verified', 'AUDIT', 'AUDIT_CHAIN', 'SUCCEEDED', true, true, false, true, true),
        ('paas.execution-pool.created', 'PAAS', 'EXECUTION_POOL', 'SUCCEEDED', true, true, true, false, false),
        ('paas.execution-target.registered', 'PAAS', 'EXECUTION_TARGET', 'SUCCEEDED', true, true, true, false, false),
        ('paas.execution-target.drained', 'PAAS', 'EXECUTION_TARGET', 'SUCCEEDED', true, true, true, false, false),
        ('paas.execution-target.activated', 'PAAS', 'EXECUTION_TARGET', 'SUCCEEDED', true, true, true, false, false),
        ('paas.execution-target.removed', 'PAAS', 'EXECUTION_TARGET', 'SUCCEEDED', true, true, true, false, false),
        ('paas.terminal-session.created', 'PAAS', 'TERMINAL_SESSION', 'ACCEPTED', true, true, false, false, false),
        ('paas.terminal-session.started', 'PAAS', 'TERMINAL_SESSION', 'SUCCEEDED', true, true, false, false, false),
        ('paas.terminal-session.ended', 'PAAS', 'TERMINAL_SESSION', NULL, true, true, false, false, false),
        ('audit.platform-records.read', 'AUDIT', 'AUDIT_RECORDS', 'SUCCEEDED', true, true, false, false, false),
        ('audit.platform-integrity.verified', 'AUDIT', 'AUDIT_CHAIN', 'SUCCEEDED', true, true, false, false, false)
      ) AS contract(
        action, source, target_kind, result, iam_permitted,
        iam_required, operation_required, role_permitted,
        access_key_permitted
      )
     WHERE contract.action = action_name;
    IF action_name = 'iam.authorization.decided' THEN
        IF submitted_event->>'result' IN ('ALLOWED', 'DENIED') THEN
            expected_result := submitted_event->>'result';
        END IF;
    END IF;
    IF action_name = 'paas.terminal-session.ended' THEN
        IF submitted_event->>'result' IN (
            'COMPLETED', 'UNSUPPORTED', 'EXPIRED', 'DISCONNECTED',
            'REVOKED', 'REPLACED', 'FAILED'
        ) THEN
            expected_result := submitted_event->>'result';
        END IF;
    END IF;
    IF jsonb_typeof(submitted_event) <> 'object'
       OR jsonb_typeof(submitted_event->'actor') <> 'object'
       OR jsonb_typeof(submitted_event->'target') <> 'object'
       OR jsonb_typeof(submitted_event->'apiVersion') <> 'string'
       OR jsonb_typeof(submitted_event->'kind') <> 'string'
       OR jsonb_typeof(submitted_event->'eventId') <> 'string'
       OR jsonb_typeof(submitted_event->'action') <> 'string'
       OR jsonb_typeof(submitted_event->'result') <> 'string'
       OR jsonb_typeof(submitted_event->'requestDigest') <> 'string'
       OR (submitted_event ? 'authorityEvidenceDigest'
            AND jsonb_typeof(submitted_event->'authorityEvidenceDigest') <> 'string')
       OR jsonb_typeof(submitted_event->'requestId') <> 'string'
       OR jsonb_typeof(submitted_event->'correlationId') <> 'string'
       OR jsonb_typeof(submitted_event->'occurredAt') <> 'string'
       OR NOT (submitted_event ?& ARRAY[
            'apiVersion', 'kind', 'eventId', 'actor', 'action',
            'target', 'result', 'requestDigest', 'requestId',
            'correlationId', 'occurredAt'
       ])
       OR NOT ((submitted_event->'actor') ?& ARRAY['type', 'id'])
       OR NOT ((submitted_event->'target') ?& ARRAY['kind', 'id'])
       OR (submitted_event - ARRAY[
            'apiVersion', 'kind', 'eventId', 'tenantId', 'installationId', 'actor',
            'iamDecisionId', 'action', 'target', 'result', 'requestDigest',
            'authorityEvidenceDigest',
            'requestId', 'correlationId', 'operationId', 'traceparent',
            'outcome', 'reason', 'occurredAt'
       ]) <> '{}'::jsonb
       OR NOT audit.actor_reference_valid(submitted_event->'actor')
       OR (submitted_event#>>'{actor,type}'='ROLE'
            AND role_actor_permitted IS DISTINCT FROM true)
       OR ((submitted_event->'target') - ARRAY['kind', 'id', 'tenantId']) <> '{}'::jsonb
       OR (action_name IN ('iam.account-root.credentials-recovered','iam.tenant-administrator.recovered','iam.installation-primary.credentials-recovered') AND (
            jsonb_typeof(submitted_event#>'{target,tenantId}') IS DISTINCT FROM 'string'
            OR COALESCE(submitted_event#>>'{target,tenantId}','') COLLATE "C" !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
          ))
       OR (action_name NOT IN ('iam.account-root.credentials-recovered','iam.tenant-administrator.recovered','iam.installation-primary.credentials-recovered') AND (submitted_event->'target') ? 'tenantId')
       OR jsonb_typeof(submitted_event#>'{actor,type}') <> 'string'
       OR jsonb_typeof(submitted_event#>'{actor,id}') <> 'string'
       OR jsonb_typeof(submitted_event#>'{target,kind}') <> 'string'
       OR jsonb_typeof(submitted_event#>'{target,id}') <> 'string'
       OR (submitted_event ? 'iamDecisionId'
            AND jsonb_typeof(submitted_event->'iamDecisionId') <> 'string')
       OR (submitted_event ? 'operationId'
            AND jsonb_typeof(submitted_event->'operationId') <> 'string')
       OR (submitted_event ? 'traceparent'
            AND jsonb_typeof(submitted_event->'traceparent') <> 'string')
       OR (submitted_event ? 'outcome'
            AND jsonb_typeof(submitted_event->'outcome') <> 'string')
       OR (submitted_event ? 'reason'
            AND jsonb_typeof(submitted_event->'reason') <> 'string')
       OR octet_length(submitted_event::text) > 131072
       OR submitted_event->>'apiVersion' IS DISTINCT FROM 'audit.matrix.xiak.com/v1'
       OR submitted_event->>'kind' IS DISTINCT FROM 'AuditEvent'
       OR submitted_event->>'eventId' IS DISTINCT FROM submitted_event_id
       OR (platform_only AND (
            left(submitted_chain_id, 13) IS DISTINCT FROM 'installation:'
            OR jsonb_typeof(submitted_event->'installationId') IS DISTINCT FROM 'string'
            OR submitted_event->>'installationId' IS DISTINCT FROM substr(submitted_chain_id, 14)
            OR submitted_event ? 'tenantId'
            OR (action_name NOT IN ('iam.installation-primary.credentials-recovered','iam.authentication-recovery.closed',
                'iam.authentication-recovery.reconciled','iam.authentication-recovery.reopened')
                AND submitted_event#>>'{actor,type}' IS DISTINCT FROM 'USER')
            OR (action_name = 'iam.installation-primary.credentials-recovered' AND (
                submitted_event#>>'{actor,type}' IS DISTINCT FROM 'SYSTEM'
                OR submitted_event#>>'{actor,id}' IS DISTINCT FROM 'iam-local-recovery'))
            OR (action_name IN ('iam.authentication-recovery.closed','iam.authentication-recovery.reconciled',
                'iam.authentication-recovery.reopened') AND (
                submitted_event#>>'{actor,type}' IS DISTINCT FROM 'SYSTEM'
                OR submitted_event#>>'{actor,id}' IS DISTINCT FROM 'iam-authentication-recovery'
                OR submitted_event#>>'{target,id}' IS DISTINCT FROM submitted_event->>'installationId'))
          ))
       OR (NOT platform_only AND (
            left(submitted_chain_id, 7) IS DISTINCT FROM 'tenant:'
            OR jsonb_typeof(submitted_event->'tenantId') IS DISTINCT FROM 'string'
            OR submitted_event->>'tenantId' IS DISTINCT FROM substr(submitted_chain_id, 8)
            OR submitted_event ? 'installationId'
          ))
       OR submitted_source IS DISTINCT FROM expected_source
       OR submitted_event#>>'{target,kind}' IS DISTINCT FROM expected_target_kind
       OR submitted_event->>'result' IS DISTINCT FROM expected_result
       OR COALESCE(submitted_event_id, '') COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR COALESCE(submitted_chain_id, '') COLLATE "C"
            !~ '^(tenant:|installation:)[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR COALESCE(submitted_event#>>'{actor,id}', '') COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR submitted_event#>>'{actor,type}' NOT IN ('USER', 'SERVICE_ACCOUNT', 'SYSTEM', 'ROLE')
       OR (submitted_event->'actor' ? 'accessKeyId' AND (
            access_key_actor_permitted IS DISTINCT FROM true
            OR submitted_event ? 'installationId'))
       OR (action_name='iam.role-session.exited' AND (
            submitted_event#>>'{actor,type}' IS DISTINCT FROM 'ROLE'
            OR submitted_event#>>'{actor,roleSession,sessionId}' IS DISTINCT FROM submitted_event#>>'{target,id}'))
       OR (action_name='iam.service-role-session.issued'
            AND submitted_event#>>'{actor,type}' IS DISTINCT FROM 'SERVICE_ACCOUNT')
       OR (action_name IN ('iam.access-finding.detected','iam.access-finding.resolved','iam.access-key.automatically-disabled') AND (
             submitted_event#>>'{actor,type}' IS DISTINCT FROM 'SYSTEM'
             OR submitted_event#>>'{actor,id}' IS DISTINCT FROM 'iam.access-analyzer'))
       OR (action_name IN ('devops.source-connection.health-transitioned','devops.repository-binding.health-transitioned') AND (
             submitted_event#>>'{actor,type}' IS DISTINCT FROM 'SYSTEM'
             OR submitted_event#>>'{actor,id}' IS DISTINCT FROM 'system-devops-source-observer'))
       OR (action_name IN ('devops.source-event.admitted','devops.pipeline-run.created') AND (
             submitted_event#>>'{actor,type}' IS DISTINCT FROM 'SYSTEM'
             OR submitted_event#>>'{actor,id}' IS DISTINCT FROM 'system-devops-source-ingress'))
       OR (action_name = 'devops.pipeline-run.completed' AND (
             submitted_event#>>'{actor,type}' IS DISTINCT FROM 'SYSTEM'
             OR submitted_event#>>'{actor,id}' NOT IN ('system-devops-run-worker','system-devops-run-control')))
       OR (action_name IN ('iam.user.password-reset-required','iam.session.others-revoked','iam.notification-contact.verification-started','iam.notification-contact.verified','iam.notification-contact.replaced','iam.authenticator.bound','iam.authenticator.replaced','iam.authenticator.removed',
            'iam.authenticator.recovery-started','iam.authenticator.recovered','iam.recovery-codes.regenerated') AND (
            submitted_event#>>'{actor,type}' IS DISTINCT FROM 'USER'
            OR submitted_event#>>'{actor,id}' IS DISTINCT FROM submitted_event#>>'{target,id}'))
        OR (action_name IN ('iam.account.alias-set','iam.security-settings.updated','iam.department.created','iam.department.updated','iam.department.deleted','iam.department.member-assigned',
            'iam.user.created','iam.user.updated','iam.user.deleted','iam.user.status-set',
            'iam.policy.created','iam.policy.updated','iam.policy.deleted','iam.policy-version.created','iam.policy-version.deleted','iam.policy.default-version-set','iam.group.created','iam.group.updated','iam.group.deleted','iam.group-membership.created','iam.group-membership.removed',
            'iam.role.created','iam.role.updated','iam.role.disabled','iam.role.enabled','iam.role.trust-set','iam.role.deleted',
            'iam.role.permission-boundary.set','iam.role.permission-boundary.removed',
            'iam.role-session.issued','iam.role-session.revoked','iam.role-session.admin-revoked',
            'iam.service-linked-role.created','iam.workload-role-binding.created','iam.workload-role-binding.revoked',
            'iam.access-key.created','iam.access-key.enabled','iam.access-key.disabled','iam.access-key.network-restrictions-updated','iam.access-key.deleted',
             'iam.security-report.created','iam.security-report.download-started','iam.access-analyzer.created','iam.access-analyzer.updated','iam.access-analyzer.disposition-updated',
            'iam.access-finding.archived','iam.access-finding.unarchived',
            'iam.user.permission-boundary.set','iam.user.permission-boundary.removed',
            'iam.user.password-reset','iam.user.password-changed','iam.user.password-reset-required',
            'iam.policy-attachment.created','iam.policy-attachment.revoked')
            AND submitted_event#>>'{actor,type}' IS DISTINCT FROM 'USER')
       OR COALESCE(submitted_event#>>'{target,id}', '') COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR COALESCE(submitted_event->>'requestDigest', '') COLLATE "C"
            !~ '^sha256:[0-9a-f]{64}$'
       OR (submitted_event ? 'authorityEvidenceDigest' AND (
            COALESCE(submitted_event->>'authorityEvidenceDigest','') COLLATE "C"
              !~ '^sha256:[0-9a-f]{64}$'
            OR action_name NOT IN (
              'iam.role.updated','iam.role.disabled','iam.role.enabled','iam.role.deleted','iam.role.trust-set',
              'iam.policy-attachment.created','iam.policy-attachment.revoked',
              'iam.platform-policy-attachment.created','iam.platform-policy-attachment.revoked')))
       OR COALESCE(submitted_event->>'requestId', '') COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR COALESCE(submitted_event->>'correlationId', '') COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR (submitted_event ? 'iamDecisionId' AND
            COALESCE(submitted_event->>'iamDecisionId', '') COLLATE "C"
                !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$')
       OR (submitted_event ? 'operationId' AND
            COALESCE(submitted_event->>'operationId', '') COLLATE "C"
                !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$')
       OR (submitted_event ? 'traceparent' AND (
            COALESCE(submitted_event->>'traceparent', '') COLLATE "C"
                !~ '^00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$'
            OR split_part(submitted_event->>'traceparent', '-', 2) = repeat('0', 32)
            OR split_part(submitted_event->>'traceparent', '-', 3) = repeat('0', 16)
       ))
       OR COALESCE(submitted_event->>'occurredAt', '') COLLATE "C"
            !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]{1,6})?Z$'
       OR NOT pg_input_is_valid(
            COALESCE(submitted_event->>'occurredAt', ''), 'timestamptz'
       )
       OR (iam_decision_required AND NOT (submitted_event ? 'iamDecisionId'))
       OR (NOT iam_decision_permitted AND submitted_event ? 'iamDecisionId')
       OR (operation_required AND NOT (submitted_event ? 'operationId'))
       OR (NOT operation_required AND submitted_event ? 'operationId')
       OR (action_name = 'devops.pipeline-run.completed' AND (
            NOT (submitted_event ?& ARRAY['outcome', 'reason'])
            OR NOT (
                (submitted_event->>'outcome' = 'SUCCEEDED'
                    AND submitted_event->>'reason' = 'COMPLETED')
                OR (submitted_event->>'outcome' = 'FAILED'
                    AND submitted_event->>'reason' IN (
                        'SOURCE_UNAVAILABLE', 'COMMIT_MISMATCH',
                        'EXECUTOR_UNAVAILABLE', 'VERIFICATION_FAILED',
                        'DEADLINE_EXCEEDED', 'REPORT_UNAVAILABLE',
                        'REPORT_CONFLICT'
                    ))
                OR (submitted_event->>'outcome' = 'CANCELLED'
                    AND submitted_event->>'reason' = 'CANCELLED')
                OR (submitted_event->>'outcome' = 'MANUAL_INTERVENTION'
                    AND submitted_event->>'reason' = 'RECONCILIATION_EXHAUSTED')
            )
       ))
       OR (action_name <> 'devops.pipeline-run.completed'
            AND (submitted_event ? 'outcome' OR submitted_event ? 'reason'))
       OR (action_name = 'iam.authorization.decided'
            AND submitted_event#>>'{target,id}' IS DISTINCT FROM
                submitted_event->>'iamDecisionId') THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE = 'closed sanitized Audit event is invalid';
    END IF;
END
$function$;

CREATE OR REPLACE FUNCTION audit.role_actor_contract_ready()
RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $function$
    SELECT to_regprocedure('audit.read_records(text,bigint,integer,timestamptz,timestamptz,text,text,text)') IS NULL
      AND (SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='audit' AND p.proname='read_records')=1
      AND EXISTS(SELECT 1 FROM pg_proc p WHERE p.oid=to_regprocedure('audit.read_records(text,bigint,integer,timestamptz,timestamptz,text,jsonb)')
        AND p.proowner='matrix_audit_owner'::regrole AND p.prosecdef AND p.proretset AND p.prorettype='audit.records'::regtype
        AND p.pronargs=7 AND p.pronargdefaults=0 AND p.provariadic=0 AND NOT p.proisstrict
        AND p.provolatile='v' AND p.proparallel='u' AND NOT p.proleakproof
        AND p.proallargtypes IS NULL AND p.proargmodes IS NULL AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
        AND p.proargnames=ARRAY['submitted_chain_id','submitted_before_sequence','submitted_page_size','submitted_from','submitted_to','submitted_action','submitted_actor']
        AND has_function_privilege('matrix_audit_runtime',p.oid,'EXECUTE')
        AND NOT EXISTS(SELECT 1 FROM aclexplode(COALESCE(p.proacl,acldefault('f',p.proowner))) a
          WHERE a.grantee NOT IN(p.proowner,'matrix_audit_runtime'::regrole) OR (a.grantee<>p.proowner AND a.is_grantable)))
      AND EXISTS(SELECT 1 FROM pg_proc p WHERE p.oid=to_regprocedure('audit.actor_reference_valid(jsonb)')
        AND p.proowner='matrix_audit_owner'::regrole AND NOT p.prosecdef AND p.provolatile='i' AND NOT p.proisstrict
        AND p.prorettype='boolean'::regtype AND NOT p.proretset AND p.pronargdefaults=0
        AND p.pronargs=1 AND p.provariadic=0 AND p.proparallel='u' AND NOT p.proleakproof
        AND p.proallargtypes IS NULL AND p.proargmodes IS NULL AND p.proargnames=ARRAY['actor']
        AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
        AND (SELECT count(*) FROM pg_proc other WHERE other.pronamespace=p.pronamespace AND other.proname=p.proname)=1
        AND NOT EXISTS(SELECT 1 FROM aclexplode(COALESCE(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner))
$function$;
REVOKE ALL ON FUNCTION audit.role_actor_contract_ready() FROM PUBLIC,matrix_audit_runtime;

CREATE OR REPLACE FUNCTION audit.readiness()
RETURNS TABLE (ready boolean, schema_version bigint, checked_at timestamptz)
LANGUAGE sql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
    SELECT
        to_regclass('audit.chain_heads') IS NOT NULL
        AND to_regclass('audit.records') IS NOT NULL
        AND to_regclass('audit.event_registry') IS NOT NULL
        AND audit.role_actor_contract_ready(),
        40::bigint,
        transaction_timestamp()
$function$;

CREATE OR REPLACE FUNCTION audit.lock_event(
    submitted_source text,
    submitted_event_id text
)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
BEGIN
    IF submitted_source NOT IN ('IAM', 'PAAS', 'DEVOPS', 'AUDIT')
       OR COALESCE(submitted_event_id, '') COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$' THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'Audit event identity is invalid';
    END IF;
    PERFORM pg_advisory_xact_lock(
        hashtextextended(
            'matrix.audit.event.v1:' || submitted_source || ':' || submitted_event_id,
            0
        )
    );
END
$function$;

DROP FUNCTION IF EXISTS audit.lookup_event(text, text);
CREATE OR REPLACE FUNCTION audit.lookup_record(
    submitted_source text,
    submitted_event_id text
)
RETURNS SETOF audit.records
LANGUAGE plpgsql
SECURITY DEFINER
STABLE
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    stored_chain_id text;
    stored_sequence bigint;
BEGIN
    IF submitted_source NOT IN ('IAM', 'PAAS', 'DEVOPS', 'AUDIT')
       OR COALESCE(submitted_event_id, '') COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$' THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'Audit event identity is invalid';
    END IF;
    SELECT registry.chain_id, registry.sequence
      INTO stored_chain_id, stored_sequence
      FROM audit.event_registry AS registry
     WHERE registry.source = submitted_source
       AND registry.event_id = submitted_event_id;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    PERFORM set_config('matrix.audit_chain_id', stored_chain_id, true);
    RETURN QUERY
    SELECT record.*
      FROM audit.records AS record
     WHERE record.chain_id = stored_chain_id
       AND record.sequence = stored_sequence;
END
$function$;

CREATE OR REPLACE FUNCTION audit.calculate_record_hash(
    submitted_chain_id text,
    submitted_sequence bigint,
    submitted_content_digest text,
    submitted_previous_hash text,
    submitted_ingested_at timestamptz,
    submitted_retention text
)
RETURNS text
LANGUAGE sql
IMMUTABLE
PARALLEL SAFE
SET search_path = pg_catalog, pg_temp
AS $function$
    SELECT 'sha256:' || encode(
        sha256(
            convert_to(CASE WHEN left(submitted_chain_id, 13) = 'installation:'
                THEN 'matrix.audit.record.platform.v1' ELSE 'matrix.audit.record.v1' END, 'UTF8')
            || decode('00', 'hex')
            || int4send(octet_length(substr(submitted_chain_id, strpos(submitted_chain_id, ':') + 1)))
            || convert_to(substr(submitted_chain_id, strpos(submitted_chain_id, ':') + 1), 'UTF8')
            || int8send(submitted_sequence)
            || decode(substr(submitted_content_digest, 8), 'hex')
            || decode(substr(submitted_previous_hash, 8), 'hex')
            || int4send(27)
            || convert_to(
                to_char(
                    submitted_ingested_at AT TIME ZONE 'UTC',
                    'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'
                ),
                'UTF8'
            )
            || int4send(octet_length(submitted_retention))
            || convert_to(submitted_retention, 'UTF8')
        ),
        'hex'
    )
$function$;

CREATE OR REPLACE FUNCTION audit.lock_chain_head(submitted_chain_id text)
RETURNS TABLE (
    last_sequence bigint,
    last_record_hash text,
    ingested_at timestamptz
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
BEGIN
    IF COALESCE(submitted_chain_id, '') COLLATE "C"
            !~ '^(tenant:|installation:)[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$' THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'Audit authority identity is invalid';
    END IF;
    PERFORM set_config('matrix.audit_chain_id', submitted_chain_id, true);
    INSERT INTO audit.chain_heads (
        tenant_id, installation_id, last_sequence, last_record_hash, updated_at
    ) VALUES (
        CASE WHEN left(submitted_chain_id, 7) = 'tenant:' THEN substr(submitted_chain_id, 8) END,
        CASE WHEN left(submitted_chain_id, 13) = 'installation:' THEN substr(submitted_chain_id, 14) END,
        0,
        'sha256:0000000000000000000000000000000000000000000000000000000000000000',
        transaction_timestamp()
    ) ON CONFLICT (chain_id) DO NOTHING;
    RETURN QUERY
    SELECT head.last_sequence, head.last_record_hash,
           transaction_timestamp()
      FROM audit.chain_heads AS head
     WHERE head.chain_id = submitted_chain_id
     FOR UPDATE;
END
$function$;

CREATE OR REPLACE FUNCTION audit.append_record(
    submitted_source text,
    submitted_event_id text,
    submitted_chain_id text,
    submitted_sequence bigint,
    submitted_event_document jsonb,
    submitted_canonical_document text,
    submitted_content_digest text,
    submitted_previous_hash text,
    submitted_record_hash text,
    submitted_ingested_at timestamptz
)
RETURNS TABLE (
    outcome text,
    stored_sequence bigint,
    stored_record_hash text
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    existing audit.event_registry%ROWTYPE;
    head audit.chain_heads%ROWTYPE;
    canonical jsonb;
BEGIN
    PERFORM audit.assert_event(
        submitted_source, submitted_event_id,
        submitted_chain_id, submitted_event_document
    );
    SELECT * INTO existing
      FROM audit.event_registry
     WHERE source = submitted_source AND event_id = submitted_event_id;
    IF FOUND THEN
        IF existing.chain_id = submitted_chain_id
           AND existing.canonical_document = submitted_canonical_document
           AND existing.content_digest = submitted_content_digest
           AND ((existing.canonical_document::jsonb->'event') - 'occurredAt') =
               (submitted_event_document - 'occurredAt')
           AND (existing.canonical_document::jsonb#>>'{event,occurredAt}')::timestamptz =
               (submitted_event_document->>'occurredAt')::timestamptz THEN
            RETURN QUERY SELECT 'DUPLICATE', existing.sequence, existing.record_hash;
            RETURN;
        END IF;
        RAISE EXCEPTION USING
            ERRCODE = '23505',
            MESSAGE = 'Audit event replay content conflicts';
    END IF;
    IF NOT pg_input_is_valid(submitted_canonical_document, 'jsonb') THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'Audit canonical document is invalid';
    END IF;
    canonical := submitted_canonical_document::jsonb;
    IF submitted_sequence IS NULL
       OR submitted_sequence NOT BETWEEN 1 AND 9007199254740991
       OR COALESCE(submitted_content_digest, '') COLLATE "C"
            !~ '^sha256:[0-9a-f]{64}$'
       OR COALESCE(submitted_previous_hash, '') COLLATE "C"
            !~ '^sha256:[0-9a-f]{64}$'
       OR COALESCE(submitted_record_hash, '') COLLATE "C"
            !~ '^sha256:[0-9a-f]{64}$'
       OR length(submitted_canonical_document) NOT BETWEEN 1 AND 131072
       OR submitted_canonical_document NOT LIKE
            '{"canonicalVersion":"matrix.audit.canonical-event.v1",%'
       OR jsonb_typeof(canonical) <> 'object'
       OR jsonb_typeof(canonical->'event') <> 'object'
       OR (canonical - ARRAY['canonicalVersion', 'source', 'event']) <> '{}'::jsonb
       OR canonical->>'canonicalVersion' IS DISTINCT FROM
            'matrix.audit.canonical-event.v1'
       OR canonical->>'source' IS DISTINCT FROM submitted_source
       OR canonical#>>'{event,eventId}' IS DISTINCT FROM submitted_event_id
       OR ((canonical->'event') - 'occurredAt') IS DISTINCT FROM
            (submitted_event_document - 'occurredAt')
       OR COALESCE(canonical#>>'{event,occurredAt}', '') COLLATE "C"
            !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}[.][0-9]{6}Z$'
       OR NOT pg_input_is_valid(
            COALESCE(canonical#>>'{event,occurredAt}', ''), 'timestamptz'
       )
       OR submitted_content_digest IS DISTINCT FROM 'sha256:' || encode(
            sha256(convert_to(submitted_canonical_document, 'UTF8')),
            'hex'
       )
       OR submitted_ingested_at IS NULL
       OR submitted_record_hash IS DISTINCT FROM audit.calculate_record_hash(
            submitted_chain_id,
            submitted_sequence,
            submitted_content_digest,
            submitted_previous_hash,
            submitted_ingested_at,
            'INDEFINITE'
       )
       OR submitted_ingested_at IS DISTINCT FROM transaction_timestamp() THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'Audit record input is invalid';
    END IF;
    IF (canonical#>>'{event,occurredAt}')::timestamptz IS DISTINCT FROM
       (submitted_event_document->>'occurredAt')::timestamptz THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'Audit event time is not canonical';
    END IF;
    PERFORM set_config('matrix.audit_chain_id', submitted_chain_id, true);
    SELECT * INTO head
      FROM audit.chain_heads
     WHERE chain_id = submitted_chain_id
     FOR UPDATE;
    IF NOT FOUND
       OR submitted_sequence <> head.last_sequence + 1
       OR submitted_previous_hash <> head.last_record_hash THEN
        RAISE EXCEPTION USING ERRCODE = '40001', MESSAGE = 'Audit chain head is stale';
    END IF;
    INSERT INTO audit.records (
        tenant_id, installation_id, sequence, source, event_id, event_document,
        canonical_document, content_digest, previous_hash, record_hash,
        ingested_at, retention
    ) VALUES (
        submitted_event_document->>'tenantId', submitted_event_document->>'installationId',
        submitted_sequence, submitted_source, submitted_event_id, submitted_event_document,
        submitted_canonical_document, submitted_content_digest,
        submitted_previous_hash, submitted_record_hash,
        submitted_ingested_at, 'INDEFINITE'
    );
    INSERT INTO audit.event_registry (
        source, event_id, tenant_id, installation_id, sequence, canonical_document,
        content_digest, record_hash
    ) VALUES (
        submitted_source, submitted_event_id,
        submitted_event_document->>'tenantId', submitted_event_document->>'installationId',
        submitted_sequence, submitted_canonical_document,
        submitted_content_digest, submitted_record_hash
    );
    UPDATE audit.chain_heads
       SET last_sequence = submitted_sequence,
           last_record_hash = submitted_record_hash,
           updated_at = submitted_ingested_at
     WHERE chain_id = submitted_chain_id;
    RETURN QUERY SELECT 'ACCEPTED', submitted_sequence, submitted_record_hash;
END
$function$;

DROP FUNCTION IF EXISTS audit.read_records(text, bigint, integer);
CREATE OR REPLACE FUNCTION audit.read_records(
    submitted_chain_id text,
    submitted_before_sequence bigint,
    submitted_page_size integer,
    submitted_from timestamptz,
    submitted_to timestamptz,
    submitted_action text,
    submitted_actor jsonb
)
RETURNS SETOF audit.records
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
BEGIN
    IF COALESCE(submitted_chain_id, '') COLLATE "C"
            !~ '^(tenant:|installation:)[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR submitted_before_sequence IS NULL
       OR submitted_before_sequence NOT BETWEEN 1 AND 9007199254740992
       OR submitted_page_size IS NULL
       OR submitted_page_size NOT BETWEEN 1 AND 201
       OR (submitted_from IS NOT NULL AND submitted_to IS NOT NULL
            AND submitted_to < submitted_from)
        OR (submitted_action IS NOT NULL AND submitted_action NOT IN (
            'iam.enterprise.created','iam.enterprise.account-added','iam.enterprise.limit-set',
            'iam.account.created', 'iam.account.disabled', 'iam.account.enabled',
            'iam.account-root.credentials-recovered', 'iam.account.alias-set','iam.security-settings.updated',
            'iam.department.created','iam.department.updated','iam.department.deleted','iam.department.member-assigned',
            'iam.user.created', 'iam.user.updated', 'iam.user.deleted',
            'iam.policy.created','iam.policy.updated','iam.policy.deleted','iam.policy-version.created','iam.policy-version.deleted','iam.policy.default-version-set','iam.group.created','iam.group.updated','iam.group.deleted',
            'iam.role.created','iam.role.updated','iam.role.disabled','iam.role.enabled','iam.role.trust-set','iam.role.deleted',
            'iam.role.permission-boundary.set','iam.role.permission-boundary.removed',
            'iam.role-session.issued','iam.role-session.revoked','iam.role-session.exited','iam.role-session.admin-revoked','iam.service-role-session.issued',
            'iam.service-linked-role.created','iam.workload-role-binding.created','iam.workload-role-binding.revoked',
            'iam.access-key.created','iam.access-key.enabled','iam.access-key.disabled','iam.access-key.network-restrictions-updated','iam.access-key.deleted',
             'iam.security-report.created','iam.security-report.download-started','iam.access-analyzer.created','iam.access-analyzer.updated','iam.access-analyzer.disposition-updated',
             'iam.access-key.automatically-disabled','iam.access-finding.detected','iam.access-finding.resolved','iam.access-finding.archived','iam.access-finding.unarchived',
            'iam.user.permission-boundary.set','iam.user.permission-boundary.removed',
            'iam.group-membership.created','iam.group-membership.removed',
            'iam.user.status-set', 'iam.user.password-reset',
            'iam.user.password-changed', 'iam.user.password-reset-required',
            'iam.bootstrap.applied', 'iam.session.issued',
            'iam.session.revoked', 'iam.session.others-revoked', 'iam.password.changed',
            'iam.notification-contact.verification-started','iam.notification-contact.verified','iam.notification-contact.replaced',
            'iam.authenticator.bound','iam.authenticator.replaced','iam.authenticator.removed',
            'iam.authenticator.recovery-started','iam.authenticator.recovered','iam.recovery-codes.regenerated',
            'iam.policy-attachment.created', 'iam.policy-attachment.revoked',
            'iam.platform-policy-attachment.created', 'iam.platform-policy-attachment.revoked',
            'iam.principal.created', 'iam.role-binding.put',
            'iam.organization.created', 'iam.account-alias.set',
            'iam.tenant.created', 'iam.tenant.disabled', 'iam.tenant.enabled',
            'iam.tenant-administrator.recovered',
            'iam.installation-primary.credentials-recovered',
            'iam.authentication-recovery.closed','iam.authentication-recovery.reconciled','iam.authentication-recovery.reopened',
            'iam.principal.status-set', 'iam.password.reset',
            'iam.role-binding.revoked', 'iam.authorization.decided',
            'paas.application.created', 'paas.configuration.created',
            'paas.application-label.updated', 'paas.application-label.deleted',
            'paas.configuration-revision.created',
            'paas.application-revision.created', 'paas.deployment.created',
            'paas.deployment.updated', 'paas.deployment.stopped',
            'paas.deployment.rolled-back',
            'managedservice.service-activation.activated',
            'managedservice.quota-entitlement.activated',
            'managedservice.service-installation.created',
            'managedservice.service-installation.ready',
            'managedservice.service-installation.termination-requested',
            'managedservice.service-installation.terminated',
            'devops.project.created',
            'devops.source-connection.created', 'devops.source-connection.updated',
            'devops.source-connection.recheck-scheduled', 'devops.source-connection.health-transitioned',
            'devops.repository-binding.created', 'devops.repository-binding.updated',
            'devops.repository-binding.recheck-scheduled', 'devops.repository-binding.health-transitioned',
            'devops.pipeline.created', 'devops.pipeline.draft-updated',
            'devops.pipeline-revision.activated', 'devops.source-event.admitted',
            'devops.pipeline-run.created', 'devops.pipeline-run.replayed',
            'devops.pipeline-run.cancellation-requested', 'devops.pipeline-run.completed',
            'devops.pipeline-run.logs-read',
            'audit.records.read',
            'audit.integrity.verified',
            'paas.execution-pool.created', 'paas.execution-target.registered',
            'paas.execution-target.drained', 'paas.execution-target.activated', 'paas.execution-target.removed',
            'paas.terminal-session.created', 'paas.terminal-session.started', 'paas.terminal-session.ended',
            'audit.platform-records.read', 'audit.platform-integrity.verified'
       ))
       OR (submitted_actor IS NOT NULL AND NOT audit.actor_reference_valid(submitted_actor)) THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'Audit query input is invalid';
    END IF;
    PERFORM set_config('matrix.audit_chain_id', submitted_chain_id, true);
    RETURN QUERY
    SELECT record.*
      FROM audit.records AS record
     WHERE record.chain_id = submitted_chain_id
       AND record.sequence < submitted_before_sequence
       AND (
            submitted_from IS NULL
            OR (record.event_document->>'occurredAt')::timestamptz >= submitted_from
       )
       AND (
            submitted_to IS NULL
            OR (record.event_document->>'occurredAt')::timestamptz <= submitted_to
       )
       AND (
            submitted_action IS NULL
            OR record.event_document->>'action' = submitted_action
       )
       AND (
            submitted_actor IS NULL OR record.event_document->'actor'=submitted_actor
       )
     ORDER BY record.sequence DESC
     LIMIT submitted_page_size;
END
$function$;

-- The same sparse index serves descending UI pages and ascending authorized
-- exports. An audit of a read never feeds the next batch.
CREATE INDEX IF NOT EXISTS records_timeline_idx ON audit.records (chain_id, sequence)
WHERE (event_document->>'action' IN ('managedservice.service-installation.created',
        'managedservice.service-installation.ready','devops.pipeline-run.completed')
    OR (event_document->>'action'='iam.authorization.decided' AND event_document->>'result'='DENIED'));

CREATE OR REPLACE FUNCTION audit.read_timeline(
    scope_id text, after_seq bigint, before_seq bigint, page_limit integer, forward_scan boolean
)
RETURNS SETOF audit.records
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $function$
BEGIN
    IF COALESCE(scope_id,'') COLLATE "C" !~ '^tenant:[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR after_seq IS NULL OR after_seq < 0 OR before_seq IS NULL
       OR before_seq NOT BETWEEN 1 AND 9007199254740992
       OR after_seq >= before_seq OR page_limit IS NULL OR page_limit NOT BETWEEN 1 AND 201
       OR forward_scan IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'Invalid timeline scope';
    END IF;
    PERFORM set_config('matrix.audit_chain_id', scope_id, true);
    -- Direction is a boolean, never caller-provided SQL.
    RETURN QUERY EXECUTE
      'SELECT * FROM audit.records
        WHERE chain_id=$1 AND sequence>$2 AND sequence<$3
          AND (event_document->>''action'' IN (''managedservice.service-installation.created'',
            ''managedservice.service-installation.ready'',''devops.pipeline-run.completed'')
            OR (event_document->>''action''=''iam.authorization.decided'' AND event_document->>''result''=''DENIED''))
        ORDER BY sequence ' || CASE WHEN forward_scan THEN 'ASC' ELSE 'DESC' END || ' LIMIT $4'
        USING scope_id, after_seq, before_seq, page_limit;
END
$function$;

CREATE OR REPLACE FUNCTION audit.read_checkpoint(
    submitted_chain_id text,
    submitted_sequence bigint
)
RETURNS TABLE (record_hash text)
LANGUAGE plpgsql
SECURITY DEFINER
STABLE
SET search_path = pg_catalog, pg_temp
AS $function$
BEGIN
    IF COALESCE(submitted_chain_id, '') COLLATE "C"
            !~ '^(tenant:|installation:)[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR submitted_sequence IS NULL
       OR submitted_sequence NOT BETWEEN 1 AND 9007199254740991 THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'Audit checkpoint input is invalid';
    END IF;
    PERFORM set_config('matrix.audit_chain_id', submitted_chain_id, true);
    RETURN QUERY
    SELECT record.record_hash
      FROM audit.records AS record
     WHERE record.chain_id = submitted_chain_id
       AND record.sequence = submitted_sequence;
END
$function$;

CREATE OR REPLACE FUNCTION audit.lookup_paas_operation_record(
    submitted_chain_id text,
    submitted_operation_id text
)
RETURNS SETOF audit.records
LANGUAGE plpgsql
SECURITY DEFINER
STABLE
SET search_path = pg_catalog, pg_temp
AS $function$
BEGIN
    IF COALESCE(submitted_chain_id, '') COLLATE "C"
            !~ '^(tenant:|installation:)[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR COALESCE(submitted_operation_id, '') COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$' THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'PaaS Audit operation lookup is invalid';
    END IF;
    PERFORM set_config('matrix.audit_chain_id', submitted_chain_id, true);
    RETURN QUERY
    SELECT record.*
      FROM audit.records AS record
     WHERE record.chain_id = submitted_chain_id
       AND record.source = 'PAAS'
       AND record.event_document->>'operationId' = submitted_operation_id
       AND record.event_document->>'action' IN (
            'paas.deployment.created', 'paas.deployment.updated'
       );
END
$function$;

CREATE OR REPLACE FUNCTION audit.read_chain(
    submitted_chain_id text,
    submitted_from_sequence bigint,
    submitted_maximum_records integer
)
RETURNS SETOF audit.records
LANGUAGE plpgsql
SECURITY DEFINER
STABLE
SET search_path = pg_catalog, pg_temp
AS $function$
BEGIN
    IF COALESCE(submitted_chain_id, '') COLLATE "C"
            !~ '^(tenant:|installation:)[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR submitted_from_sequence IS NULL
       OR submitted_from_sequence NOT BETWEEN 1 AND 9007199254740991
       OR submitted_maximum_records IS NULL
       OR submitted_maximum_records NOT BETWEEN 1 AND 10001 THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'Audit chain input is invalid';
    END IF;
    PERFORM set_config('matrix.audit_chain_id', submitted_chain_id, true);
    RETURN QUERY
    SELECT record.*
      FROM audit.records AS record
     WHERE record.chain_id = submitted_chain_id
       AND record.sequence >= submitted_from_sequence
     ORDER BY record.sequence
     LIMIT submitted_maximum_records;
END
$function$;

REVOKE ALL ON ALL TABLES IN SCHEMA audit FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA audit FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA audit FROM matrix_audit_runtime;
REVOKE ALL ON SCHEMA audit FROM matrix_audit_runtime;
GRANT USAGE ON SCHEMA audit TO matrix_audit_runtime;
GRANT EXECUTE ON FUNCTION audit.readiness()
    TO matrix_audit_runtime;
GRANT EXECUTE ON FUNCTION audit.lock_event(text, text)
    TO matrix_audit_runtime;
GRANT EXECUTE ON FUNCTION audit.lookup_record(text, text)
    TO matrix_audit_runtime;
GRANT EXECUTE ON FUNCTION audit.lock_chain_head(text)
    TO matrix_audit_runtime;
GRANT EXECUTE ON FUNCTION audit.append_record(
    text, text, text, bigint, jsonb, text, text, text, text, timestamptz
) TO matrix_audit_runtime;
GRANT EXECUTE ON FUNCTION audit.read_records(
    text, bigint, integer, timestamptz, timestamptz, text, jsonb
)
    TO matrix_audit_runtime;
GRANT EXECUTE ON FUNCTION audit.read_timeline(text,bigint,bigint,integer,boolean)
    TO matrix_audit_runtime;
GRANT EXECUTE ON FUNCTION audit.read_checkpoint(text, bigint)
    TO matrix_audit_runtime;
GRANT EXECUTE ON FUNCTION audit.lookup_paas_operation_record(text, text)
    TO matrix_audit_runtime;
GRANT EXECUTE ON FUNCTION audit.read_chain(text, bigint, integer)
    TO matrix_audit_runtime;

ALTER DEFAULT PRIVILEGES FOR ROLE matrix_audit_owner IN SCHEMA audit
    REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE matrix_audit_owner IN SCHEMA audit
    REVOKE ALL ON FUNCTIONS FROM PUBLIC;

COMMIT;
