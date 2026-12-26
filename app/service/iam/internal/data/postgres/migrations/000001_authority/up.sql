SET LOCAL ROLE matrix_iam_owner;

REVOKE ALL ON SCHEMA iam FROM PUBLIC;

-- Account is the current ownership aggregate. Upgrade the pre-release table
-- name before any current definition is compiled; never create two sources of
-- ownership truth.
DO $account_table_cutover$
BEGIN
    IF to_regclass('iam.accounts') IS NULL AND to_regclass('iam.organizations') IS NOT NULL THEN
        ALTER TABLE iam.organizations RENAME TO accounts;
    ELSIF to_regclass('iam.accounts') IS NOT NULL AND to_regclass('iam.organizations') IS NOT NULL THEN
        RAISE EXCEPTION USING ERRCODE='23514', MESSAGE='IAM account ownership tables conflict';
    END IF;
END $account_table_cutover$;

-- IAM identifiers contain only ASCII bytes. Check the byte budget separately
-- so long identifiers do not require a counted regular expression per field
-- on every decision, evidence check and audit event. Missing values fail closed.
CREATE OR REPLACE FUNCTION iam.valid_authority_id(candidate text)
RETURNS boolean LANGUAGE sql IMMUTABLE PARALLEL SAFE
SET search_path = pg_catalog, pg_temp AS $function$
    SELECT COALESCE(octet_length(candidate) BETWEEN 1 AND 128
        AND candidate COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]*$', false)
$function$;

CREATE OR REPLACE FUNCTION iam.current_tenant_id()
RETURNS text
LANGUAGE sql
STABLE
PARALLEL SAFE
SET search_path = pg_catalog, pg_temp
AS $function$
    SELECT CASE
        WHEN iam.valid_authority_id(current_setting('matrix.iam_tenant_id', true))
        THEN current_setting('matrix.iam_tenant_id', true)
        ELSE NULL
    END
$function$;

CREATE TABLE IF NOT EXISTS iam.bootstrap_receipts (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    installation_id text COLLATE "C" NOT NULL UNIQUE,
    content_digest text COLLATE "C" NOT NULL,
    organization_id text COLLATE "C" NOT NULL,
    administrator_principal_id text COLLATE "C" NOT NULL,
    applied_at timestamptz(6) NOT NULL,
    CONSTRAINT bootstrap_receipts_identity_valid CHECK (
        installation_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND organization_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND administrator_principal_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND content_digest COLLATE "C" ~ '^sha256:[0-9a-f]{64}$'
    )
);

CREATE TABLE IF NOT EXISTS iam.accounts (
    id text COLLATE "C" PRIMARY KEY,
    display_name text NOT NULL,
    status text COLLATE "C" NOT NULL,
    resource_version bigint NOT NULL,
    created_at timestamptz(6) NOT NULL,
    updated_at timestamptz(6) NOT NULL,
    CONSTRAINT accounts_values_valid CHECK (
        id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND length(display_name) BETWEEN 1 AND 128
        AND btrim(display_name) = display_name
        AND status IN ('ACTIVE', 'DISABLED')
        AND resource_version BETWEEN 1 AND 9007199254740991
        AND updated_at >= created_at
    )
);

CREATE TABLE IF NOT EXISTS iam.principals (
    tenant_id text COLLATE "C" NOT NULL,
    id text COLLATE "C" NOT NULL,
    principal_type text COLLATE "C" NOT NULL,
    login_name text COLLATE "C",
    display_name text NOT NULL,
    status text COLLATE "C" NOT NULL,
    must_change_password boolean NOT NULL DEFAULT false,
    resource_version bigint NOT NULL,
    created_at timestamptz(6) NOT NULL,
    updated_at timestamptz(6) NOT NULL,
    deleted_at timestamptz(6),
    PRIMARY KEY (tenant_id, id),
    CONSTRAINT principals_account_fk FOREIGN KEY (tenant_id)
        REFERENCES iam.accounts (id),
    CONSTRAINT principals_login_uq UNIQUE (tenant_id, login_name),
    CONSTRAINT principals_values_valid CHECK (
        tenant_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND principal_type IN ('USER', 'SERVICE_ACCOUNT')
        AND status IN ('ACTIVE', 'DISABLED')
        AND length(display_name) BETWEEN 1 AND 128
        AND btrim(display_name) = display_name
        AND resource_version BETWEEN 1 AND 9007199254740991
        AND updated_at >= created_at
        AND (deleted_at IS NULL OR (
            principal_type = 'USER'
            AND status = 'DISABLED'
            AND NOT must_change_password
            AND deleted_at >= created_at
            AND updated_at = deleted_at
        ))
        AND (
            (
                principal_type = 'USER'
                AND login_name COLLATE "C" ~ '^[a-z][a-z0-9._-]{2,63}$'
            )
            OR (
                principal_type = 'SERVICE_ACCOUNT'
                AND login_name IS NULL
                AND NOT must_change_password
            )
        )
    )
);

-- A deleted USER remains as an irreversible identity tombstone so historical
-- resource/audit references and the tenant-local login-name reservation never
-- change meaning. Retained pre-extension principals are live by definition.
ALTER TABLE iam.principals ADD COLUMN IF NOT EXISTS deleted_at timestamptz(6);
ALTER TABLE iam.principals DROP CONSTRAINT IF EXISTS principals_values_valid;
ALTER TABLE iam.principals ADD CONSTRAINT principals_values_valid CHECK (
    tenant_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
    AND id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
    AND principal_type IN ('USER', 'SERVICE_ACCOUNT')
    AND status IN ('ACTIVE', 'DISABLED')
    AND length(display_name) BETWEEN 1 AND 128
    AND btrim(display_name) = display_name
    AND resource_version BETWEEN 1 AND 9007199254740991
    AND updated_at >= created_at
    AND (deleted_at IS NULL OR (
        principal_type = 'USER'
        AND status = 'DISABLED'
        AND NOT must_change_password
        AND deleted_at >= created_at
        AND updated_at = deleted_at
    ))
    AND (
        (principal_type = 'USER' AND login_name COLLATE "C" ~ '^[a-z][a-z0-9._-]{2,63}$')
        OR (principal_type = 'SERVICE_ACCOUNT' AND login_name IS NULL AND NOT must_change_password)
    )
);

CREATE TABLE IF NOT EXISTS iam.policies (
    id text COLLATE "C" PRIMARY KEY,
    management text COLLATE "C" NOT NULL,
    owner_tenant_id text COLLATE "C" REFERENCES iam.accounts(id),
    display_name text NOT NULL,
    authority_scope text COLLATE "C" NOT NULL,
    status text COLLATE "C" NOT NULL,
    default_version_id text COLLATE "C" NOT NULL,
    resource_version bigint NOT NULL,
    created_at timestamptz(6) NOT NULL,
    updated_at timestamptz(6) NOT NULL,
    UNIQUE (id, authority_scope),
    CONSTRAINT policies_values_valid CHECK (
        id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND default_version_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND octet_length(display_name) BETWEEN 1 AND 128 AND btrim(display_name)=display_name
        AND display_name !~ '[[:cntrl:]]'
        AND status IN ('ACTIVE','RETIRED')
        AND resource_version BETWEEN 1 AND 9007199254740991 AND updated_at >= created_at
        AND ((management='SYSTEM' AND owner_tenant_id IS NULL AND id LIKE 'system._%'
              AND authority_scope IN ('TENANT','INSTALLATION','INSTALLATION_PROBE'))
          OR (management='CUSTOMER' AND owner_tenant_id IS NOT NULL AND id NOT LIKE 'system.%'
              AND authority_scope='TENANT'))
    )
);

CREATE TABLE IF NOT EXISTS iam.policy_versions (
    policy_id text COLLATE "C" NOT NULL,
    id text COLLATE "C" NOT NULL,
    authority_scope text COLLATE "C" NOT NULL,
    document jsonb NOT NULL,
    canonical_document text NOT NULL,
    content_digest text COLLATE "C" NOT NULL,
    created_at timestamptz(6) NOT NULL,
    retired_at timestamptz(6),
    contract_version integer NOT NULL,
    compilation jsonb,
    PRIMARY KEY (policy_id,id),
    FOREIGN KEY (policy_id,authority_scope) REFERENCES iam.policies(id,authority_scope),
    CONSTRAINT policy_versions_content_valid CHECK (
        id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND octet_length(canonical_document) BETWEEN 1 AND 131072
        AND jsonb_typeof(document)='object' AND document ?& ARRAY['languageVersion','scope','statements']
        AND jsonb_typeof(document->'languageVersion')='string'
        AND jsonb_typeof(document->'scope')='string'
        AND document->>'languageVersion'='1' AND document->>'scope'=authority_scope
        AND jsonb_typeof(document->'statements')='array'
        AND jsonb_array_length(document->'statements') BETWEEN 1 AND 64
        AND contract_version IN (1,2)
    )
);

ALTER TABLE iam.policy_versions ADD COLUMN IF NOT EXISTS retired_at timestamptz(6);
-- Only rows present before this transaction's seed/publication phase can be
-- legacy. The preflight has already checked Root management eligibility.
DO $policy_version_contract_cutover$
BEGIN
    LOCK TABLE iam.policy_versions IN ACCESS EXCLUSIVE MODE;
    IF NOT EXISTS(SELECT 1 FROM pg_catalog.pg_attribute WHERE attrelid='iam.policy_versions'::regclass
        AND attname='contract_version' AND NOT attisdropped) THEN
        ALTER TABLE iam.policy_versions NO FORCE ROW LEVEL SECURITY;
        DROP TRIGGER IF EXISTS policy_versions_are_immutable ON iam.policy_versions;
        ALTER TABLE iam.policy_versions ADD COLUMN contract_version integer;
        UPDATE iam.policy_versions SET contract_version=1;
        ALTER TABLE iam.policy_versions ALTER COLUMN contract_version SET NOT NULL;
        ALTER TABLE iam.policy_versions FORCE ROW LEVEL SECURITY;
    END IF;
END $policy_version_contract_cutover$;
ALTER TABLE iam.policy_versions ADD COLUMN IF NOT EXISTS compilation jsonb;
ALTER TABLE iam.policy_versions DROP CONSTRAINT IF EXISTS policy_versions_content_valid;
ALTER TABLE iam.policy_versions ADD CONSTRAINT policy_versions_content_valid CHECK (COALESCE(
    id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
    AND octet_length(canonical_document) BETWEEN 1 AND 131072
    AND (canonical_document IS JSON OBJECT WITH UNIQUE KEYS)
    AND jsonb_typeof(document)='object' AND document ?& ARRAY['languageVersion','scope','statements']
    AND document-ARRAY['languageVersion','scope','statements']='{}'::jsonb
    AND jsonb_typeof(document->'languageVersion')='string' AND document->>'languageVersion'='1'
    AND jsonb_typeof(document->'scope')='string' AND document->>'scope'=authority_scope
    AND jsonb_typeof(document->'statements')='array' AND jsonb_array_length(document->'statements') BETWEEN 1 AND 64
    AND contract_version IN (1,2)
    AND CASE WHEN contract_version=1 THEN
        compilation IS NULL AND octet_length(canonical_document)<=65536 AND canonical_document::jsonb=document
        AND content_digest='sha256:'||encode(sha256(convert_to('matrix.iam.policy.v1','UTF8')||decode('00','hex')||convert_to(canonical_document,'UTF8')),'hex')
      ELSE
        compilation IS NOT NULL AND jsonb_typeof(compilation)='object'
        AND compilation ?& ARRAY['compilationVersion','profiles','resolvedStatements']
        AND compilation-ARRAY['compilationVersion','profiles','resolvedStatements']='{}'::jsonb
        AND compilation->>'compilationVersion'='1' AND jsonb_typeof(compilation->'compilationVersion')='string'
        AND jsonb_typeof(compilation->'profiles')='array' AND jsonb_array_length(compilation->'profiles') BETWEEN 1 AND 16
        AND jsonb_typeof(compilation->'resolvedStatements')='array' AND jsonb_array_length(compilation->'resolvedStatements')=jsonb_array_length(document->'statements')
        AND canonical_document::jsonb=compilation||jsonb_build_object('document',document)
        AND content_digest='sha256:'||encode(sha256(convert_to('matrix.iam.policy-compilation.v1','UTF8')||decode('00','hex')||convert_to(canonical_document,'UTF8')),'hex')
      END, false));
ALTER TABLE iam.policy_versions DROP CONSTRAINT IF EXISTS policy_versions_retirement_valid;
ALTER TABLE iam.policy_versions ADD CONSTRAINT policy_versions_retirement_valid CHECK (retired_at IS NULL OR retired_at>=created_at);

CREATE OR REPLACE FUNCTION iam.policy_version_snapshot(version iam.policy_versions)
RETURNS jsonb LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,pg_temp AS $function$
    SELECT jsonb_build_object('canonical',version.canonical_document,'value',jsonb_strip_nulls(jsonb_build_object('policyId',version.policy_id,'versionId',version.id,
        'document',version.document,'contentDigest',version.content_digest,'contractVersion',version.contract_version,
        'compilation',version.compilation)));
$function$;
REVOKE ALL ON FUNCTION iam.policy_version_snapshot(iam.policy_versions) FROM PUBLIC,matrix_iam_api,matrix_iam_worker,matrix_iam_credential_recovery;

CREATE OR REPLACE FUNCTION iam.policy_version_contract_ready()
RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $function$
    SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_attribute a
        WHERE a.attrelid='iam.policy_versions'::regclass AND a.attname='contract_version'
          AND a.atttypid='integer'::regtype AND a.attnotnull AND NOT a.attisdropped
          AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_attrdef d WHERE d.adrelid=a.attrelid AND d.adnum=a.attnum))
      AND EXISTS(SELECT 1 FROM pg_catalog.pg_attribute a
        WHERE a.attrelid='iam.policy_versions'::regclass AND a.attname='compilation'
          AND a.atttypid='jsonb'::regtype AND NOT a.attnotnull AND NOT a.attisdropped
          AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_attrdef d WHERE d.adrelid=a.attrelid AND d.adnum=a.attnum))
      AND EXISTS(SELECT 1 FROM pg_catalog.pg_constraint c WHERE c.conrelid='iam.policy_versions'::regclass
          AND c.conname='policy_versions_content_valid' AND c.contype='c' AND c.convalidated)
      AND (SELECT count(*) FROM pg_catalog.pg_proc p WHERE p.pronamespace='iam'::regnamespace
          AND p.proname IN ('create_policy','create_policy_version'))=2
      AND EXISTS(SELECT 1 FROM pg_catalog.pg_proc p
          WHERE p.oid=to_regprocedure('iam.create_policy(text,text,text,text,text,text,text,text,jsonb,integer,text)')
            AND p.pronargdefaults=0 AND p.pronargs=11 AND p.prorettype='jsonb'::regtype
            AND NOT p.proretset AND p.prosecdef AND p.proowner='matrix_iam_owner'::regrole)
      AND EXISTS(SELECT 1 FROM pg_catalog.pg_proc p
          WHERE p.oid=to_regprocedure('iam.create_policy_version(text,text,text,text,bigint,text,text,text,jsonb,integer,text)')
            AND p.pronargdefaults=0 AND p.pronargs=11 AND p.prorettype='jsonb'::regtype
            AND NOT p.proretset AND p.prosecdef AND p.proowner='matrix_iam_owner'::regrole)
      AND EXISTS(SELECT 1 FROM pg_catalog.pg_proc p WHERE p.oid=to_regprocedure('iam.policy_version_snapshot(iam.policy_versions)')
          AND p.pronargs=1 AND p.pronargdefaults=0 AND p.prorettype='jsonb'::regtype AND NOT p.proretset
          AND NOT p.prosecdef AND p.proowner='matrix_iam_owner'::regrole)
      AND EXISTS(SELECT 1 FROM pg_catalog.pg_proc p WHERE p.oid=to_regprocedure('iam.recorded_policy_version_matches(jsonb)')
          AND p.pronargs=1 AND p.pronargdefaults=0 AND p.prorettype='boolean'::regtype AND NOT p.proretset
          AND NOT p.prosecdef AND p.proowner='matrix_iam_owner'::regrole)
      AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_proc p CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl,acldefault('f',p.proowner))) a
          WHERE p.oid IN (to_regprocedure('iam.policy_version_snapshot(iam.policy_versions)'),to_regprocedure('iam.assert_policy_compilation(text,text,text)'),
              to_regprocedure('iam.recorded_policy_version_matches(jsonb)'))
          AND a.privilege_type='EXECUTE' AND a.grantee<>p.proowner)
      AND to_regprocedure('iam.assert_policy_compilation(text,text,text)') IS NOT NULL
      AND to_regprocedure('iam.assert_customer_policy_document(text,text)') IS NULL;
$function$;
REVOKE ALL ON FUNCTION iam.policy_version_contract_ready() FROM PUBLIC,matrix_iam_api,matrix_iam_worker,matrix_iam_credential_recovery;

ALTER TABLE iam.policies DROP CONSTRAINT IF EXISTS policies_default_version_fk;
ALTER TABLE iam.policies ADD CONSTRAINT policies_default_version_fk
    FOREIGN KEY (id,default_version_id) REFERENCES iam.policy_versions(policy_id,id)
    DEFERRABLE INITIALLY DEFERRED;

DO $policy_attachment_target_upgrade$
BEGIN
    IF to_regclass('iam.policy_attachments') IS NOT NULL THEN
        IF EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema='iam' AND table_name='policy_attachments' AND column_name='principal_id')
           AND EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema='iam' AND table_name='policy_attachments' AND column_name='target_id') THEN
            RAISE EXCEPTION USING ERRCODE='23514', MESSAGE='IAM attachment target columns conflict';
        ELSIF EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema='iam' AND table_name='policy_attachments' AND column_name='principal_id') THEN
            ALTER TABLE iam.policy_attachments RENAME COLUMN principal_id TO target_id;
        END IF;
    END IF;
END $policy_attachment_target_upgrade$;

CREATE TABLE IF NOT EXISTS iam.policy_attachments (
    tenant_id text COLLATE "C" NOT NULL,
    id text COLLATE "C" NOT NULL,
    target_id text COLLATE "C" NOT NULL,
    target_kind text COLLATE "C" NOT NULL,
    policy_id text COLLATE "C" NOT NULL,
    delegation_ceiling_policy_id text COLLATE "C",
    authority_scope text COLLATE "C" NOT NULL,
    installation_id text COLLATE "C",
    resource_version bigint NOT NULL,
    created_at timestamptz(6) NOT NULL,
    updated_at timestamptz(6) NOT NULL,
    revoked_at timestamptz(6),
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (policy_id,authority_scope) REFERENCES iam.policies(id,authority_scope)
);

ALTER TABLE iam.policy_attachments
    ADD COLUMN IF NOT EXISTS delegation_ceiling_policy_id text COLLATE "C";
ALTER TABLE iam.policy_attachments DROP CONSTRAINT IF EXISTS policy_attachments_delegation_ceiling_fk;
ALTER TABLE iam.policy_attachments ADD CONSTRAINT policy_attachments_delegation_ceiling_fk
    FOREIGN KEY (delegation_ceiling_policy_id) REFERENCES iam.policies(id);

ALTER TABLE iam.policy_attachments DROP CONSTRAINT IF EXISTS policy_attachments_principal_fk;
ALTER TABLE iam.policy_attachments DROP CONSTRAINT IF EXISTS policy_attachments_target_fk;
DROP INDEX IF EXISTS iam.policy_attachments_active_uq;
CREATE UNIQUE INDEX policy_attachments_active_uq ON iam.policy_attachments
    (tenant_id,target_kind,target_id,policy_id) WHERE revoked_at IS NULL;

ALTER TABLE iam.policy_attachments DROP CONSTRAINT IF EXISTS policy_attachments_values_valid;
ALTER TABLE iam.policy_attachments ADD CONSTRAINT policy_attachments_values_valid CHECK (
        id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND target_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND policy_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND (delegation_ceiling_policy_id IS NULL
          OR (target_kind='GROUP' AND delegation_ceiling_policy_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'))
        AND target_kind IN ('USER','SERVICE_ACCOUNT','GROUP','ROLE')
        AND ((authority_scope='TENANT' AND installation_id IS NULL)
          OR (authority_scope='INSTALLATION' AND target_kind='USER'
              AND installation_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$' AND installation_id IS NOT NULL)
          OR (authority_scope='INSTALLATION_PROBE' AND target_kind='SERVICE_ACCOUNT'
              AND installation_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$' AND installation_id IS NOT NULL))
        AND resource_version BETWEEN 1 AND 9007199254740991
        AND updated_at >= created_at
        AND (revoked_at IS NULL OR (revoked_at = updated_at AND revoked_at >= created_at AND resource_version >= 2))
    );

CREATE OR REPLACE FUNCTION iam.reject_policy_history_change()
RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $function$
BEGIN
    RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='IAM policy history is immutable';
END $function$;

-- Product declarations are installation-wide release metadata, not tenant
-- permissions. Only the migration owner may register or select a declaration.
CREATE TABLE IF NOT EXISTS iam.authorization_profiles (
    product text NOT NULL,
    revision bigint NOT NULL,
    canonical_document text NOT NULL,
    content_digest text NOT NULL,
    created_at timestamptz(6) NOT NULL DEFAULT transaction_timestamp(),
    PRIMARY KEY(product,revision),
    CONSTRAINT authorization_profiles_valid CHECK (
        product COLLATE "C" ~ '^[a-z][a-z0-9_-]{0,63}$'
        AND revision BETWEEN 1 AND 9007199254740991
        AND octet_length(canonical_document) BETWEEN 1 AND 65536
        AND jsonb_typeof(canonical_document::jsonb)='object'
        AND canonical_document::jsonb ?& ARRAY['apiVersion','kind','product','revision','callingService','actions']
        AND canonical_document::jsonb-ARRAY['apiVersion','kind','product','revision','callingService','actions']='{}'::jsonb
        AND jsonb_typeof(canonical_document::jsonb->'apiVersion')='string'
        AND jsonb_typeof(canonical_document::jsonb->'kind')='string'
        AND jsonb_typeof(canonical_document::jsonb->'product')='string'
        AND jsonb_typeof(canonical_document::jsonb->'callingService')='string'
        AND canonical_document::jsonb->>'apiVersion'='iam.matrix.xiak.com/v1'
        AND canonical_document::jsonb->>'kind'='AuthorizationProfile'
        AND canonical_document::jsonb->>'product'=product
        AND jsonb_typeof(canonical_document::jsonb->'revision')='number'
        AND (canonical_document::jsonb->>'revision')::bigint=revision
        AND canonical_document::jsonb->>'callingService' COLLATE "C" ~ '^[A-Z][A-Z0-9_-]{0,63}$'
        AND jsonb_typeof(canonical_document::jsonb->'actions')='array'
        AND jsonb_array_length(canonical_document::jsonb->'actions') BETWEEN 1 AND 128
        AND content_digest='sha256:'||encode(sha256(
            convert_to('matrix.iam.authorization-profile.v1','UTF8')||decode('00','hex')||convert_to(canonical_document,'UTF8')),'hex')
    )
);
-- Derive the searchable action array from the exact archived declaration.
-- Existing revisions are populated on upgrade. This does not select the
-- current head or introduce a second writable action catalog.
ALTER TABLE iam.authorization_profiles ADD COLUMN IF NOT EXISTS declared_actions
    jsonb GENERATED ALWAYS AS (canonical_document::jsonb->'actions') STORED NOT NULL;
CREATE TABLE IF NOT EXISTS iam.authorization_profile_heads (
    product text PRIMARY KEY,
    revision bigint NOT NULL,
    adopted_at timestamptz(6) NOT NULL DEFAULT transaction_timestamp(),
    FOREIGN KEY(product,revision) REFERENCES iam.authorization_profiles(product,revision)
);
CREATE OR REPLACE FUNCTION iam.guard_authorization_profile_head_change()
RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $function$
BEGIN
    IF NEW.product IS DISTINCT FROM OLD.product OR NEW.revision<=OLD.revision
        OR NEW.adopted_at IS DISTINCT FROM transaction_timestamp() THEN
        RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='IAM profile current selection is invalid';
    END IF;
    RETURN NEW;
END
$function$;
DROP TRIGGER IF EXISTS authorization_profiles_are_immutable ON iam.authorization_profiles;
CREATE TRIGGER authorization_profiles_are_immutable BEFORE UPDATE OR DELETE ON iam.authorization_profiles
FOR EACH ROW EXECUTE FUNCTION iam.reject_policy_history_change();
DROP TRIGGER IF EXISTS authorization_profiles_cannot_be_truncated ON iam.authorization_profiles;
CREATE TRIGGER authorization_profiles_cannot_be_truncated BEFORE TRUNCATE ON iam.authorization_profiles
FOR EACH STATEMENT EXECUTE FUNCTION iam.reject_policy_history_change();
DROP TRIGGER IF EXISTS authorization_profile_heads_advance ON iam.authorization_profile_heads;
CREATE TRIGGER authorization_profile_heads_advance BEFORE UPDATE ON iam.authorization_profile_heads
FOR EACH ROW EXECUTE FUNCTION iam.guard_authorization_profile_head_change();
DROP TRIGGER IF EXISTS authorization_profile_heads_cannot_be_deleted ON iam.authorization_profile_heads;
CREATE TRIGGER authorization_profile_heads_cannot_be_deleted BEFORE DELETE ON iam.authorization_profile_heads
FOR EACH ROW EXECUTE FUNCTION iam.reject_policy_history_change();
DROP TRIGGER IF EXISTS authorization_profile_heads_cannot_be_truncated ON iam.authorization_profile_heads;
CREATE TRIGGER authorization_profile_heads_cannot_be_truncated BEFORE TRUNCATE ON iam.authorization_profile_heads
FOR EACH STATEMENT EXECUTE FUNCTION iam.reject_policy_history_change();
ALTER TABLE iam.authorization_profiles ENABLE ALWAYS TRIGGER authorization_profiles_are_immutable;
ALTER TABLE iam.authorization_profiles ENABLE ALWAYS TRIGGER authorization_profiles_cannot_be_truncated;
ALTER TABLE iam.authorization_profile_heads ENABLE ALWAYS TRIGGER authorization_profile_heads_advance;
ALTER TABLE iam.authorization_profile_heads ENABLE ALWAYS TRIGGER authorization_profile_heads_cannot_be_deleted;
ALTER TABLE iam.authorization_profile_heads ENABLE ALWAYS TRIGGER authorization_profile_heads_cannot_be_truncated;

DO $profile_registration$
DECLARE
    seeds jsonb := __AUTHORIZATION_PROFILE_SEEDS__;
    seed jsonb;
BEGIN
    LOCK TABLE iam.authorization_profile_heads IN SHARE ROW EXCLUSIVE MODE;
    -- Old readers left row-lock markers on this bounded metadata set.
    -- Compact only marked heads, before publication and its FK checks.
    IF EXISTS (SELECT FROM iam.authorization_profile_heads WHERE xmax<>'0'::xid) THEN
        CLUSTER iam.authorization_profile_heads USING authorization_profile_heads_pkey;
    END IF;
    FOR seed IN SELECT value FROM jsonb_array_elements(seeds->'archive')
        ORDER BY value->>'product',(value->>'revision')::bigint LOOP
        INSERT INTO iam.authorization_profiles(product,revision,canonical_document,content_digest)
        VALUES(seed->>'product',(seed->>'revision')::bigint,seed->>'canonicalDocument',seed->>'contentDigest')
        ON CONFLICT(product,revision) DO NOTHING;
        IF NOT EXISTS(SELECT 1 FROM iam.authorization_profiles archive
            WHERE archive.product=seed->>'product' AND archive.revision=(seed->>'revision')::bigint
              AND archive.canonical_document=seed->>'canonicalDocument' AND archive.content_digest=seed->>'contentDigest') THEN
            RAISE EXCEPTION USING ERRCODE='23514', MESSAGE='IAM immutable product registration conflicts';
        END IF;
    END LOOP;
    FOR seed IN SELECT value FROM jsonb_array_elements(seeds->'heads') ORDER BY value->>'product' LOOP
        IF NOT EXISTS(SELECT 1 FROM iam.authorization_profiles archive
            WHERE archive.product=seed->>'product' AND archive.revision=(seed->>'revision')::bigint
              AND archive.content_digest=seed->>'contentDigest')
            OR EXISTS(SELECT 1 FROM iam.authorization_profile_heads head
                WHERE head.product=seed->>'product' AND head.revision>(seed->>'revision')::bigint) THEN
            RAISE EXCEPTION USING ERRCODE='23514', MESSAGE='IAM current product selection conflicts';
        END IF;
        IF EXISTS (SELECT 1 FROM iam.authorization_profile_heads h
            WHERE h.product=seed->>'product' AND h.revision=(seed->>'revision')::bigint) THEN
            CONTINUE;
        END IF;
        INSERT INTO iam.authorization_profile_heads(product,revision)
        VALUES(seed->>'product',(seed->>'revision')::bigint)
        ON CONFLICT(product) DO UPDATE SET revision=EXCLUDED.revision,adopted_at=transaction_timestamp()
        WHERE iam.authorization_profile_heads.revision<EXCLUDED.revision;
    END LOOP;
    IF EXISTS(SELECT 1 FROM iam.authorization_profile_heads head
        WHERE NOT EXISTS(SELECT 1 FROM jsonb_array_elements(seeds->'heads') expected
            WHERE expected->>'product'=head.product)) THEN
        RAISE EXCEPTION USING ERRCODE='23514', MESSAGE='IAM current product set conflicts';
    END IF;
END
$profile_registration$;

-- A relation share lock blocks writes without dirtying each current head.
-- The serializable snapshot can predate lock acquisition. Keep PostgreSQL's
-- locking recheck for any tuple with an update or a previous locker. Never
-- interpret a nonzero xmax as proof that a particular change committed.
CREATE OR REPLACE FUNCTION iam.lock_authorization_heads()
RETURNS void LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $function$
BEGIN
    LOCK TABLE iam.authorization_profile_heads IN SHARE MODE;
    PERFORM head.product FROM iam.authorization_profile_heads head
        WHERE head.xmax <> '0'::xid ORDER BY head.product FOR SHARE OF head;
END
$function$;
REVOKE ALL ON FUNCTION iam.lock_authorization_heads() FROM PUBLIC;

CREATE OR REPLACE FUNCTION iam.current_authorization_profiles()
RETURNS TABLE(product text,revision bigint,canonical_document text,content_digest text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $function$
BEGIN
    PERFORM iam.lock_authorization_heads();
    RETURN QUERY SELECT archive.product,archive.revision,archive.canonical_document,archive.content_digest
    FROM iam.authorization_profile_heads head JOIN iam.authorization_profiles archive
      ON archive.product=head.product AND archive.revision=head.revision
    ORDER BY head.product;
END
$function$;
CREATE OR REPLACE FUNCTION iam.lookup_authorization_profile(expected_product text,expected_revision bigint,expected_digest text)
RETURNS TABLE(product text,revision bigint,canonical_document text,content_digest text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $function$
    SELECT archive.product,archive.revision,archive.canonical_document,archive.content_digest
    FROM iam.authorization_profiles archive
    WHERE archive.product=expected_product AND archive.revision=expected_revision AND archive.content_digest=expected_digest
$function$;

CREATE OR REPLACE FUNCTION iam.guard_policy_metadata_change()
RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $function$
BEGIN
    IF ROW(NEW.id,NEW.management,NEW.owner_tenant_id,NEW.authority_scope,NEW.created_at)
        IS DISTINCT FROM ROW(OLD.id,OLD.management,OLD.owner_tenant_id,OLD.authority_scope,OLD.created_at)
        OR OLD.status='RETIRED' OR NEW.resource_version <> OLD.resource_version+1
        OR NEW.updated_at <> transaction_timestamp()
        OR EXISTS(SELECT 1 FROM iam.policy_versions v WHERE v.policy_id=NEW.id AND v.id=NEW.default_version_id AND v.retired_at IS NOT NULL) THEN
        RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='IAM policy metadata transition is invalid';
    END IF;
    RETURN NEW;
END $function$;

CREATE OR REPLACE FUNCTION iam.guard_policy_version_change()
RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $function$
BEGIN
    IF TG_OP='INSERT' THEN
        IF NEW.contract_version IS DISTINCT FROM 2 THEN RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='IAM new policy version requires compiled content'; END IF;
        PERFORM iam.assert_policy_compilation(NEW.canonical_document,NEW.content_digest,NEW.authority_scope);
        IF NEW.retired_at IS NOT NULL THEN RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='IAM policy version must begin active'; END IF;
        RETURN NEW;
    END IF;
    IF TG_OP='DELETE' THEN RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='IAM policy content cannot be deleted'; END IF;
    IF to_jsonb(NEW)-'retired_at' IS DISTINCT FROM to_jsonb(OLD)-'retired_at'
       OR OLD.retired_at IS NOT NULL OR NEW.retired_at IS NULL OR NEW.retired_at<>transaction_timestamp() THEN
        RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='IAM policy content is immutable except terminal retirement';
    END IF;
    PERFORM 1 FROM iam.policies p WHERE p.id=OLD.policy_id AND p.management='CUSTOMER'
       AND p.status='ACTIVE' AND p.default_version_id<>OLD.id FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='IAM policy version cannot be retired'; END IF;
    RETURN NEW;
END $function$;

CREATE OR REPLACE FUNCTION iam.guard_policy_attachment_change()
RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $function$
DECLARE subject_kind text; policy_scope text; policy_owner text; sealed_installation text;
    ceiling_scope text; ceiling_owner text;
BEGIN
    IF TG_OP='UPDATE' THEN
        IF ROW(NEW.tenant_id,NEW.id,NEW.target_id,NEW.target_kind,NEW.policy_id,NEW.delegation_ceiling_policy_id,
               NEW.authority_scope,NEW.installation_id,NEW.created_at)
            IS DISTINCT FROM ROW(OLD.tenant_id,OLD.id,OLD.target_id,OLD.target_kind,OLD.policy_id,OLD.delegation_ceiling_policy_id,
               OLD.authority_scope,OLD.installation_id,OLD.created_at)
            OR OLD.revoked_at IS NOT NULL OR NEW.revoked_at IS NULL
            OR NEW.resource_version <> OLD.resource_version+1 OR NEW.updated_at <> transaction_timestamp()
            OR NEW.revoked_at <> NEW.updated_at THEN
            RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='IAM attachment is immutable except terminal revocation';
        END IF;
        RETURN NEW;
    END IF;
    PERFORM set_config('matrix.iam_tenant_id',NEW.tenant_id,true);
    IF NEW.target_kind='GROUP' THEN
        PERFORM 1 FROM iam.groups AS target_group
         WHERE target_group.tenant_id=NEW.tenant_id AND target_group.id=NEW.target_id AND target_group.deleted_at IS NULL
         FOR KEY SHARE;
        IF NOT FOUND THEN
            RAISE EXCEPTION USING ERRCODE='23503', MESSAGE='IAM attachment group is unavailable';
        END IF;
        subject_kind := 'GROUP';
    ELSIF NEW.target_kind='ROLE' THEN
        PERFORM 1 FROM iam.roles target_role WHERE target_role.tenant_id=NEW.tenant_id
          AND target_role.id=NEW.target_id AND target_role.deleted_at IS NULL FOR KEY SHARE;
        IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='23503', MESSAGE='IAM attachment role is unavailable'; END IF;
        subject_kind := 'ROLE';
    ELSE
        SELECT principal.principal_type INTO subject_kind FROM iam.principals AS principal
            WHERE principal.tenant_id=NEW.tenant_id AND principal.id=NEW.target_id;
    END IF;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE='23503', MESSAGE='IAM attachment subject is unavailable';
    END IF;
    SELECT policy.authority_scope,policy.owner_tenant_id INTO policy_scope,policy_owner
        FROM iam.policies AS policy WHERE policy.id=NEW.policy_id FOR KEY SHARE;
    IF NOT FOUND OR (policy_owner IS NOT NULL AND policy_owner<>NEW.tenant_id)
        OR (NEW.target_kind IS NOT NULL AND NEW.target_kind<>subject_kind)
        OR (NEW.authority_scope IS NOT NULL AND NEW.authority_scope<>policy_scope) THEN
        RAISE EXCEPTION USING ERRCODE='23503', MESSAGE='IAM attachment policy ownership conflicts';
    END IF;
    NEW.target_kind := subject_kind;
    NEW.authority_scope := policy_scope;
    IF NEW.delegation_ceiling_policy_id IS NOT NULL THEN
        SELECT policy.authority_scope,policy.owner_tenant_id INTO ceiling_scope,ceiling_owner
          FROM iam.policies AS policy WHERE policy.id=NEW.delegation_ceiling_policy_id FOR KEY SHARE;
        IF NOT FOUND OR subject_kind<>'GROUP' OR policy_scope<>'TENANT' OR ceiling_scope<>'TENANT'
          OR ceiling_owner IS DISTINCT FROM NEW.tenant_id THEN
            RAISE EXCEPTION USING ERRCODE='23503', MESSAGE='IAM attachment delegation ceiling conflicts';
        END IF;
    END IF;
    IF policy_scope='TENANT' THEN
        IF NEW.installation_id IS NOT NULL THEN
            RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='IAM tenant attachment cannot select an installation';
        END IF;
    ELSE
        SELECT receipt.installation_id INTO sealed_installation FROM iam.bootstrap_receipts AS receipt WHERE receipt.singleton;
        IF sealed_installation IS NULL OR (NEW.installation_id IS NOT NULL AND NEW.installation_id<>sealed_installation)
            OR (policy_scope='INSTALLATION' AND subject_kind<>'USER')
            OR (policy_scope='INSTALLATION_PROBE' AND subject_kind<>'SERVICE_ACCOUNT') THEN
            RAISE EXCEPTION USING ERRCODE='23503', MESSAGE='IAM installation attachment ownership conflicts';
        END IF;
        NEW.installation_id := sealed_installation;
    END IF;
    RETURN NEW;
END $function$;

DROP TRIGGER IF EXISTS policy_metadata_transitions ON iam.policies;
CREATE TRIGGER policy_metadata_transitions BEFORE UPDATE ON iam.policies
    FOR EACH ROW EXECUTE FUNCTION iam.guard_policy_metadata_change();
DROP TRIGGER IF EXISTS policy_metadata_cannot_be_deleted ON iam.policies;
CREATE TRIGGER policy_metadata_cannot_be_deleted BEFORE DELETE ON iam.policies
    FOR EACH ROW EXECUTE FUNCTION iam.reject_policy_history_change();
DROP TRIGGER IF EXISTS policy_metadata_cannot_be_truncated ON iam.policies;
CREATE TRIGGER policy_metadata_cannot_be_truncated BEFORE TRUNCATE ON iam.policies
    FOR EACH STATEMENT EXECUTE FUNCTION iam.reject_policy_history_change();
DROP TRIGGER IF EXISTS policy_versions_are_immutable ON iam.policy_versions;
CREATE TRIGGER policy_versions_are_immutable BEFORE INSERT OR UPDATE OR DELETE ON iam.policy_versions
    FOR EACH ROW EXECUTE FUNCTION iam.guard_policy_version_change();
DROP TRIGGER IF EXISTS policy_versions_cannot_be_truncated ON iam.policy_versions;
CREATE TRIGGER policy_versions_cannot_be_truncated BEFORE TRUNCATE ON iam.policy_versions
    FOR EACH STATEMENT EXECUTE FUNCTION iam.reject_policy_history_change();
DROP TRIGGER IF EXISTS policy_attachment_transitions ON iam.policy_attachments;
CREATE TRIGGER policy_attachment_transitions BEFORE INSERT OR UPDATE ON iam.policy_attachments
    FOR EACH ROW EXECUTE FUNCTION iam.guard_policy_attachment_change();
DROP TRIGGER IF EXISTS policy_attachments_cannot_be_deleted ON iam.policy_attachments;
CREATE TRIGGER policy_attachments_cannot_be_deleted BEFORE DELETE ON iam.policy_attachments
    FOR EACH ROW EXECUTE FUNCTION iam.reject_policy_history_change();
DROP TRIGGER IF EXISTS policy_attachments_cannot_be_truncated ON iam.policy_attachments;
CREATE TRIGGER policy_attachments_cannot_be_truncated BEFORE TRUNCATE ON iam.policy_attachments
    FOR EACH STATEMENT EXECUTE FUNCTION iam.reject_policy_history_change();
ALTER TABLE iam.policies ENABLE ALWAYS TRIGGER policy_metadata_transitions;
ALTER TABLE iam.policies ENABLE ALWAYS TRIGGER policy_metadata_cannot_be_deleted;
ALTER TABLE iam.policies ENABLE ALWAYS TRIGGER policy_metadata_cannot_be_truncated;
ALTER TABLE iam.policy_versions ENABLE ALWAYS TRIGGER policy_versions_are_immutable;
ALTER TABLE iam.policy_versions ENABLE ALWAYS TRIGGER policy_versions_cannot_be_truncated;
ALTER TABLE iam.policy_attachments ENABLE ALWAYS TRIGGER policy_attachment_transitions;
ALTER TABLE iam.policy_attachments ENABLE ALWAYS TRIGGER policy_attachments_cannot_be_deleted;
ALTER TABLE iam.policy_attachments ENABLE ALWAYS TRIGGER policy_attachments_cannot_be_truncated;

ALTER TABLE iam.policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE iam.policies FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS policies_owner_isolation ON iam.policies;
CREATE POLICY policies_owner_isolation ON iam.policies
    USING (owner_tenant_id IS NULL OR owner_tenant_id=iam.current_tenant_id())
    WITH CHECK (owner_tenant_id IS NULL OR owner_tenant_id=iam.current_tenant_id());
ALTER TABLE iam.policy_versions ENABLE ROW LEVEL SECURITY;
ALTER TABLE iam.policy_versions FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS policy_versions_owner_isolation ON iam.policy_versions;
CREATE POLICY policy_versions_owner_isolation ON iam.policy_versions
    USING (EXISTS(SELECT 1 FROM iam.policies AS policy WHERE policy.id=policy_versions.policy_id))
    WITH CHECK (EXISTS(SELECT 1 FROM iam.policies AS policy WHERE policy.id=policy_versions.policy_id));

CREATE TABLE IF NOT EXISTS iam.user_credentials (
    tenant_id text COLLATE "C" NOT NULL,
    principal_id text COLLATE "C" NOT NULL,
    password_hash text COLLATE "C" NOT NULL,
    changed_at timestamptz(6) NOT NULL,
    PRIMARY KEY (tenant_id, principal_id),
    CONSTRAINT user_credentials_principal_fk FOREIGN KEY (tenant_id, principal_id)
        REFERENCES iam.principals (tenant_id, id),
    CONSTRAINT user_credentials_hash_valid CHECK (
        length(password_hash) BETWEEN 64 AND 512
        AND password_hash LIKE '$matrix-iam-v1$argon2id$v=19$%'
    )
);

-- Credential lineage is a monotonic per-user generation, not wall-clock order.
-- Existing credentials start at generation one; legacy sessions stay unbound.
ALTER TABLE iam.user_credentials ADD COLUMN IF NOT EXISTS credential_version bigint NOT NULL DEFAULT 1
    CHECK (credential_version > 0);

-- Bounded verifier history stays with its existing credential owner. The
-- commitment detects damaged retained state; it is not a password fingerprint,
-- a proof that Go compared plaintext, or a second public canonical encoder.
CREATE OR REPLACE FUNCTION iam.password_history_digest(history jsonb)
RETURNS bytea LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,pg_temp AS $function$
    SELECT sha256(convert_to('matrix.iam.password-history.v1'||history::text,'UTF8'))
$function$;

CREATE OR REPLACE FUNCTION iam.valid_password_history(history jsonb,commitment bytea,generation bigint,password_time timestamptz)
RETURNS boolean LANGUAGE plpgsql IMMUTABLE SET search_path=pg_catalog,pg_temp AS $function$
DECLARE entry jsonb; previous_generation bigint:=generation; recorded_generation bigint; recorded_time timestamptz;
BEGIN
    IF history IS NULL OR jsonb_typeof(history) IS DISTINCT FROM 'array' OR commitment IS NULL
        OR generation IS NULL OR generation<1 OR (password_time IS NOT NULL AND NOT isfinite(password_time)) THEN RETURN false; END IF;
    IF jsonb_array_length(history)>24 OR octet_length(history::text)>24576
        OR commitment IS DISTINCT FROM iam.password_history_digest(history) THEN RETURN false; END IF;
    FOR entry IN SELECT value FROM jsonb_array_elements(history) LOOP
        IF jsonb_typeof(entry) IS DISTINCT FROM 'object' THEN RETURN false; END IF;
        IF NOT entry ?& ARRAY['generation','hash','changedAt'] OR (entry-ARRAY['generation','hash','changedAt'])<>'{}'::jsonb
            OR jsonb_typeof(entry->'generation') IS DISTINCT FROM 'number'
            OR COALESCE(entry->>'generation','') !~ '^[1-9][0-9]{0,18}$'
            OR jsonb_typeof(entry->'hash') IS DISTINCT FROM 'string'
            OR COALESCE(entry->>'hash','') !~ '^\$matrix-iam-v1\$argon2id\$v=19\$m=65536,t=3,p=1\$[A-Za-z0-9+/]{22}\$[A-Za-z0-9+/]{43}$'
            OR jsonb_typeof(entry->'changedAt') NOT IN ('null','string') THEN RETURN false; END IF;
        recorded_generation:=(entry->>'generation')::bigint;
        IF recorded_generation>=previous_generation THEN RETURN false; END IF;
        previous_generation:=recorded_generation;
        IF entry->'changedAt'<>'null'::jsonb THEN
            recorded_time:=(entry->>'changedAt')::timestamptz;
            IF NOT isfinite(recorded_time) OR entry->>'changedAt' IS DISTINCT FROM
                to_char(recorded_time AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"') THEN RETURN false; END IF;
        END IF;
    END LOOP;
    RETURN true;
EXCEPTION WHEN invalid_text_representation OR numeric_value_out_of_range OR invalid_datetime_format OR datetime_field_overflow THEN
    RETURN false;
END $function$;

-- A retained verifier has known bytes, but its actual password age and older
-- passwords cannot be inferred from a generation or generic changed_at.
DO $password_history_initialization$
DECLARE present integer;
BEGIN
    SELECT count(*) INTO present FROM pg_catalog.pg_attribute WHERE attrelid='iam.user_credentials'::regclass
        AND attname IN ('password_history','password_history_digest','password_changed_at') AND NOT attisdropped;
    IF present=0 THEN
        IF to_regprocedure('iam.guard_password_history()') IS NOT NULL THEN
            RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='IAM password history authority is missing';
        END IF;
        ALTER TABLE iam.user_credentials ADD COLUMN password_history jsonb NOT NULL DEFAULT '[]'::jsonb;
        ALTER TABLE iam.user_credentials ADD COLUMN password_history_digest bytea NOT NULL DEFAULT iam.password_history_digest('[]'::jsonb);
        ALTER TABLE iam.user_credentials ADD COLUMN password_changed_at timestamptz(6);
    ELSIF present<>3 THEN
        RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='IAM password history authority is incomplete';
    END IF;
END $password_history_initialization$;
ALTER TABLE iam.user_credentials DROP CONSTRAINT IF EXISTS user_password_history_valid;
ALTER TABLE iam.user_credentials ADD CONSTRAINT user_password_history_valid CHECK(
    iam.valid_password_history(password_history,password_history_digest,credential_version,password_changed_at));

CREATE OR REPLACE FUNCTION iam.guard_password_history()
RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $function$
BEGIN
    IF TG_OP='INSERT' THEN
        IF NEW.password_history IS DISTINCT FROM '[]'::jsonb
            OR NEW.password_history_digest IS DISTINCT FROM iam.password_history_digest('[]'::jsonb)
            OR NEW.password_changed_at IS NOT NULL OR NOT isfinite(NEW.changed_at) THEN
            RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='IAM initial password history is invalid';
        END IF;
        NEW.password_changed_at:=NEW.changed_at;
        RETURN NEW;
    END IF;
    IF NOT iam.valid_password_history(OLD.password_history,OLD.password_history_digest,OLD.credential_version,OLD.password_changed_at)
        OR NEW.password_history IS DISTINCT FROM OLD.password_history
        OR NEW.password_history_digest IS DISTINCT FROM OLD.password_history_digest
        OR NEW.password_changed_at IS DISTINCT FROM OLD.password_changed_at THEN
        RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='IAM password history mutation is invalid';
    END IF;
    IF NEW.password_hash IS DISTINCT FROM OLD.password_hash THEN
        IF NEW.credential_version<>OLD.credential_version+1 OR NOT isfinite(NEW.changed_at) THEN
            RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='IAM password write generation is invalid';
        END IF;
        SELECT jsonb_agg(item.value ORDER BY item.ordinality) INTO NEW.password_history
        FROM jsonb_array_elements(jsonb_build_array(jsonb_build_object('generation',OLD.credential_version,
            'hash',OLD.password_hash,'changedAt',CASE WHEN OLD.password_changed_at IS NULL THEN NULL ELSE
                to_char(OLD.password_changed_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"') END))||OLD.password_history)
            WITH ORDINALITY item(value,ordinality) WHERE item.ordinality<=24;
        NEW.password_history_digest:=iam.password_history_digest(NEW.password_history);
        NEW.password_changed_at:=NEW.changed_at;
    END IF;
    -- A same-hash authentication recovery fence keeps both history and age.
    RETURN NEW;
END $function$;
DROP TRIGGER IF EXISTS guard_password_history ON iam.user_credentials;
CREATE TRIGGER guard_password_history BEFORE INSERT OR UPDATE ON iam.user_credentials
    FOR EACH ROW EXECUTE FUNCTION iam.guard_password_history();
ALTER TABLE iam.user_credentials ENABLE ALWAYS TRIGGER guard_password_history;
REVOKE ALL ON FUNCTION iam.password_history_digest(jsonb),iam.valid_password_history(jsonb,bytea,bigint,timestamptz),
    iam.guard_password_history() FROM PUBLIC,matrix_iam_api,matrix_iam_worker,matrix_iam_notification_worker,
    matrix_iam_credential_recovery,matrix_iam_authentication_recovery,matrix_iam_backup_custody;

CREATE OR REPLACE FUNCTION iam.password_history_contract_ready()
RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $function$
    SELECT (SELECT count(*)=3 FROM pg_catalog.pg_attribute a JOIN (VALUES
        ('password_history','jsonb'::regtype,true),('password_history_digest','bytea'::regtype,true),
        ('password_changed_at','timestamptz'::regtype,false)) expected(name,kind,required)
        ON a.attname=expected.name AND a.atttypid=expected.kind AND a.attnotnull=expected.required
        WHERE a.attrelid='iam.user_credentials'::regclass AND NOT a.attisdropped)
      AND EXISTS(SELECT 1 FROM pg_catalog.pg_constraint c WHERE c.conrelid='iam.user_credentials'::regclass
        AND c.conname='user_password_history_valid' AND c.contype='c' AND c.convalidated)
      AND EXISTS(SELECT 1 FROM pg_catalog.pg_trigger t WHERE t.tgrelid='iam.user_credentials'::regclass
        AND t.tgname='guard_password_history' AND t.tgenabled='A' AND NOT t.tgisinternal
        AND t.tgtype=23 AND t.tgfoid=to_regprocedure('iam.guard_password_history()'))
      AND (SELECT count(*)=3 FROM pg_catalog.pg_proc p JOIN (VALUES
        ('iam.password_history_digest(jsonb)','bytea'::regtype,'i','history'),
        ('iam.valid_password_history(jsonb,bytea,bigint,timestamptz)','boolean'::regtype,'i','history,commitment,generation,password_time'),
        ('iam.guard_password_history()','trigger'::regtype,'v','')) expected(signature,kind,volatility,names)
        ON p.oid=to_regprocedure(expected.signature) AND p.prorettype=expected.kind
        AND p.provolatile::text=expected.volatility AND COALESCE(array_to_string(p.proargnames,','),'')=expected.names
        WHERE p.proowner='matrix_iam_owner'::regrole AND NOT p.prosecdef AND NOT p.proretset
          AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
          AND NOT EXISTS(SELECT 1 FROM aclexplode(COALESCE(p.proacl,acldefault('f',p.proowner))) acl
            WHERE acl.grantee<>p.proowner AND acl.privilege_type='EXECUTE'))
$function$;
REVOKE ALL ON FUNCTION iam.password_history_contract_ready() FROM PUBLIC,matrix_iam_api,matrix_iam_worker,
    matrix_iam_notification_worker,matrix_iam_credential_recovery,matrix_iam_authentication_recovery,matrix_iam_backup_custody;

CREATE TABLE IF NOT EXISTS iam.login_index (
    login_name text COLLATE "C" PRIMARY KEY,
    tenant_id text COLLATE "C" NOT NULL,
    principal_id text COLLATE "C" NOT NULL,
    CONSTRAINT login_index_principal_fk FOREIGN KEY (tenant_id, principal_id)
        REFERENCES iam.principals (tenant_id, id),
    CONSTRAINT login_index_values_valid CHECK (
        login_name COLLATE "C" ~ '^[a-z][a-z0-9._-]{2,63}$'
    )
);

CREATE TABLE IF NOT EXISTS iam.service_credentials (
    tenant_id text COLLATE "C" NOT NULL,
    principal_id text COLLATE "C" NOT NULL,
    purpose text COLLATE "C" NOT NULL,
    lookup_digest text COLLATE "C" NOT NULL,
    verification_digest text COLLATE "C" NOT NULL,
    created_at timestamptz(6) NOT NULL,
    revoked_at timestamptz(6),
    PRIMARY KEY (tenant_id, principal_id),
    CONSTRAINT service_credentials_principal_fk FOREIGN KEY (tenant_id, principal_id)
        REFERENCES iam.principals (tenant_id, id),
    CONSTRAINT service_credentials_purpose_uq UNIQUE (tenant_id, purpose),
    CONSTRAINT service_credentials_values_valid CHECK (
        purpose IN ('IAM', 'PLATFORM', 'PAAS', 'DEVOPS', 'AUDIT', 'INSTALLATION_VERIFIER')
        AND lookup_digest COLLATE "C" ~ '^sha256:[0-9a-f]{64}$'
        AND verification_digest COLLATE "C" ~ '^sha256:[0-9a-f]{64}$'
        AND lookup_digest <> verification_digest
        AND (revoked_at IS NULL OR revoked_at >= created_at)
    )
);

-- CREATE TABLE IF NOT EXISTS does not replace the accepted v0.1 constraint.
-- Recreate this closed enum constraint so an in-place upgrade can enroll the
-- Foundation platform or a selected optional product without rewriting the
-- legacy bootstrap.
ALTER TABLE iam.service_credentials
    DROP CONSTRAINT IF EXISTS service_credentials_values_valid;
ALTER TABLE iam.service_credentials
    ADD CONSTRAINT service_credentials_values_valid CHECK (
        purpose IN ('IAM', 'PLATFORM', 'PAAS', 'DEVOPS', 'AUDIT', 'INSTALLATION_VERIFIER')
        AND lookup_digest COLLATE "C" ~ '^sha256:[0-9a-f]{64}$'
        AND verification_digest COLLATE "C" ~ '^sha256:[0-9a-f]{64}$'
        AND lookup_digest <> verification_digest
        AND (revoked_at IS NULL OR revoked_at >= created_at)
    );

CREATE TABLE IF NOT EXISTS iam.service_credential_index (
    lookup_digest text COLLATE "C" PRIMARY KEY,
    tenant_id text COLLATE "C" NOT NULL,
    principal_id text COLLATE "C" NOT NULL,
    CONSTRAINT service_credential_index_credential_fk FOREIGN KEY (tenant_id, principal_id)
        REFERENCES iam.service_credentials (tenant_id, principal_id),
    CONSTRAINT service_credential_index_digest_valid CHECK (
        lookup_digest COLLATE "C" ~ '^sha256:[0-9a-f]{64}$'
    )
);

-- K2 binds history to the original service credential tuple, not an invented
-- credential ID/version. Existing rows must already agree with the locator;
-- migration never repairs a changed identity or resurrects revoked material.
CREATE UNIQUE INDEX IF NOT EXISTS service_credentials_lookup_identity_uq
    ON iam.service_credentials(tenant_id,principal_id,lookup_digest);
ALTER TABLE iam.service_credentials NO FORCE ROW LEVEL SECURITY;
DO $service_identity_history$ BEGIN
    IF EXISTS(SELECT 1 FROM iam.service_credentials c LEFT JOIN iam.service_credential_index i
      ON i.tenant_id=c.tenant_id AND i.principal_id=c.principal_id AND i.lookup_digest=c.lookup_digest
      WHERE i.lookup_digest IS NULL)
      OR EXISTS(SELECT 1 FROM iam.service_credential_index i LEFT JOIN iam.service_credentials c
        ON c.tenant_id=i.tenant_id AND c.principal_id=i.principal_id AND c.lookup_digest=i.lookup_digest
        WHERE c.principal_id IS NULL) THEN
        RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='service credential history conflicts'; END IF;
END $service_identity_history$;
ALTER TABLE iam.service_credential_index DROP CONSTRAINT IF EXISTS service_credential_index_credential_fk;
ALTER TABLE iam.service_credential_index ADD CONSTRAINT service_credential_index_credential_fk
    FOREIGN KEY(tenant_id,principal_id,lookup_digest) REFERENCES iam.service_credentials(tenant_id,principal_id,lookup_digest);
ALTER TABLE iam.service_credentials FORCE ROW LEVEL SECURITY;

CREATE OR REPLACE FUNCTION iam.guard_service_credential_change()
RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $function$
BEGIN
    IF ROW(NEW.tenant_id,NEW.principal_id,NEW.purpose,NEW.lookup_digest,NEW.verification_digest,NEW.created_at)
       IS DISTINCT FROM ROW(OLD.tenant_id,OLD.principal_id,OLD.purpose,OLD.lookup_digest,OLD.verification_digest,OLD.created_at)
       OR OLD.revoked_at IS NOT NULL OR NEW.revoked_at IS NULL OR NEW.revoked_at<>transaction_timestamp() THEN
        RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='service credential identity is immutable'; END IF;
    RETURN NEW;
END $function$;
DROP TRIGGER IF EXISTS service_credential_revoked_once ON iam.service_credentials;
CREATE TRIGGER service_credential_revoked_once BEFORE UPDATE ON iam.service_credentials
    FOR EACH ROW EXECUTE FUNCTION iam.guard_service_credential_change();
ALTER TABLE iam.service_credentials ENABLE ALWAYS TRIGGER service_credential_revoked_once;
DO $service_history_protection$ DECLARE relation_name text; BEGIN
    FOREACH relation_name IN ARRAY ARRAY['service_credentials','service_credential_index'] LOOP
        EXECUTE format('DROP TRIGGER IF EXISTS identity_cannot_delete ON iam.%I',relation_name);
        EXECUTE format('CREATE TRIGGER identity_cannot_delete BEFORE DELETE ON iam.%I FOR EACH ROW EXECUTE FUNCTION iam.reject_policy_history_change()',relation_name);
        EXECUTE format('ALTER TABLE iam.%I ENABLE ALWAYS TRIGGER identity_cannot_delete',relation_name);
        EXECUTE format('DROP TRIGGER IF EXISTS identity_cannot_truncate ON iam.%I',relation_name);
        EXECUTE format('CREATE TRIGGER identity_cannot_truncate BEFORE TRUNCATE ON iam.%I FOR EACH STATEMENT EXECUTE FUNCTION iam.reject_policy_history_change()',relation_name);
        EXECUTE format('ALTER TABLE iam.%I ENABLE ALWAYS TRIGGER identity_cannot_truncate',relation_name);
    END LOOP;
END $service_history_protection$;
DROP TRIGGER IF EXISTS identity_cannot_update ON iam.service_credential_index;
CREATE TRIGGER identity_cannot_update BEFORE UPDATE ON iam.service_credential_index
    FOR EACH ROW EXECUTE FUNCTION iam.reject_policy_history_change();
ALTER TABLE iam.service_credential_index ENABLE ALWAYS TRIGGER identity_cannot_update;
REVOKE ALL ON FUNCTION iam.guard_service_credential_change() FROM PUBLIC,matrix_iam_api,matrix_iam_worker;

CREATE TABLE IF NOT EXISTS iam.sessions (
    tenant_id text COLLATE "C" NOT NULL,
    id text COLLATE "C" NOT NULL,
    principal_id text COLLATE "C" NOT NULL,
    verification_digest text COLLATE "C" NOT NULL,
    status text COLLATE "C" NOT NULL,
    resource_version bigint NOT NULL,
    issued_at timestamptz(6) NOT NULL,
    expires_at timestamptz(6) NOT NULL,
    revoked_at timestamptz(6),
    PRIMARY KEY (tenant_id, id),
    CONSTRAINT sessions_principal_fk FOREIGN KEY (tenant_id, principal_id)
        REFERENCES iam.principals (tenant_id, id),
    CONSTRAINT sessions_values_valid CHECK (
        id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND principal_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND verification_digest COLLATE "C" ~ '^sha256:[0-9a-f]{64}$'
        AND status IN ('ACTIVE', 'REVOKED')
        AND resource_version BETWEEN 1 AND 9007199254740991
        AND expires_at > issued_at
        AND (
            (status = 'ACTIVE' AND revoked_at IS NULL)
            OR (status = 'REVOKED' AND revoked_at IS NOT NULL AND revoked_at >= issued_at)
        )
    )
);

-- Retained pre-extension sessions have no credential epoch and must log in
-- again. Transaction timestamps cannot prove which password issued them;
-- neither migration replay nor explicit retention may bless those rows.
ALTER TABLE iam.sessions ADD COLUMN IF NOT EXISTS credential_version bigint CHECK (credential_version > 0);

-- Retained Sessions predate an authoritative activity waterline. Leaving both
-- fields NULL deliberately makes those rows fail closed; migration replay must
-- never infer activity from issued_at or bless an old bearer with today's
-- Account setting.
ALTER TABLE iam.sessions ADD COLUMN IF NOT EXISTS last_activity_at timestamptz(6);
ALTER TABLE iam.sessions ADD COLUMN IF NOT EXISTS idle_timeout_seconds integer;
ALTER TABLE iam.sessions DROP CONSTRAINT IF EXISTS sessions_activity_valid;
ALTER TABLE iam.sessions ADD CONSTRAINT sessions_activity_valid CHECK (
    (last_activity_at IS NULL AND idle_timeout_seconds IS NULL)
    OR (last_activity_at IS NOT NULL AND idle_timeout_seconds BETWEEN 300 AND 3600
        AND idle_timeout_seconds % 60 = 0
        AND last_activity_at >= issued_at AND last_activity_at < expires_at)
);

CREATE OR REPLACE FUNCTION iam.guard_session_activity()
RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $function$
BEGIN
    IF TG_OP='INSERT' THEN
        IF NEW.last_activity_at IS NULL OR NEW.idle_timeout_seconds IS NULL THEN
            RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='new session activity is required';
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.idle_timeout_seconds IS DISTINCT FROM OLD.idle_timeout_seconds
        OR (OLD.last_activity_at IS NULL AND NEW.last_activity_at IS NOT NULL)
        OR (OLD.last_activity_at IS NOT NULL AND NEW.last_activity_at IS NULL)
        OR (NEW.last_activity_at IS DISTINCT FROM OLD.last_activity_at AND (
            NEW.last_activity_at<=OLD.last_activity_at
            OR current_setting('matrix.iam_session_touch_id',true) IS DISTINCT FROM OLD.id)) THEN
        RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='session activity transition is invalid';
    END IF;
    RETURN NEW;
END $function$;
DROP TRIGGER IF EXISTS guard_activity ON iam.sessions;
CREATE TRIGGER guard_activity BEFORE INSERT OR UPDATE ON iam.sessions
    FOR EACH ROW EXECUTE FUNCTION iam.guard_session_activity();
ALTER TABLE iam.sessions ENABLE ALWAYS TRIGGER guard_activity;
REVOKE ALL ON FUNCTION iam.guard_session_activity()
    FROM PUBLIC,matrix_iam_api,matrix_iam_worker,matrix_iam_credential_recovery;

-- One bounded slot per real USER. Sequence never resets with a window or
-- credential change; replacing this temporary slot cannot replay old proof.
CREATE TABLE IF NOT EXISTS iam.password_attempts (
    tenant_id text COLLATE "C" NOT NULL,
    principal_id text COLLATE "C" NOT NULL,
    credential_version bigint NOT NULL CHECK (credential_version > 0),
    account_version bigint NOT NULL CHECK (account_version > 0),
    principal_version bigint NOT NULL CHECK (principal_version > 0),
    window_started_at timestamptz(6) NOT NULL,
    used_attempts integer NOT NULL CHECK (used_attempts BETWEEN 0 AND 5),
    attempt_sequence bigint NOT NULL CHECK (attempt_sequence > 0),
    attempt_id text COLLATE "C" NOT NULL CHECK (attempt_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
    purpose text COLLATE "C" NOT NULL,
    session_id text COLLATE "C",
    state text COLLATE "C" NOT NULL CHECK (state IN ('RESERVED','SUCCEEDED','REJECTED','ABANDONED')),
    reserved_at timestamptz(6) NOT NULL,
    expires_at timestamptz(6) NOT NULL,
    completed_at timestamptz(6),
    PRIMARY KEY (tenant_id,principal_id),
    -- Deleted users lose their password row, not their permanent identity or
    -- this bounded history. Credential generation is rechecked by the functions.
    FOREIGN KEY (tenant_id,principal_id) REFERENCES iam.principals(tenant_id,id),
    FOREIGN KEY (tenant_id,session_id) REFERENCES iam.sessions(tenant_id,id),
    CHECK (expires_at=reserved_at+interval '30 seconds'),
    CHECK ((state='RESERVED' AND completed_at IS NULL) OR (state<>'RESERVED' AND completed_at IS NOT NULL)),
    CHECK (state='SUCCEEDED' OR used_attempts>0)
);

ALTER TABLE iam.password_attempts ADD COLUMN IF NOT EXISTS intent_digest text COLLATE "C";
DO $password_purpose$
DECLARE legacy_constraint text; purpose_column smallint; session_column smallint;
BEGIN
    SELECT attnum INTO purpose_column FROM pg_catalog.pg_attribute WHERE attrelid='iam.password_attempts'::regclass AND attname='purpose';
    SELECT attnum INTO session_column FROM pg_catalog.pg_attribute WHERE attrelid='iam.password_attempts'::regclass AND attname='session_id';
    FOR legacy_constraint IN SELECT conname FROM pg_catalog.pg_constraint
        WHERE conrelid='iam.password_attempts'::regclass AND contype='c'
            AND cardinality(conkey)=2 AND conkey @> ARRAY[purpose_column,session_column] LOOP
        EXECUTE format('ALTER TABLE iam.password_attempts DROP CONSTRAINT %I',legacy_constraint);
    END LOOP;
    ALTER TABLE iam.password_attempts DROP CONSTRAINT IF EXISTS password_attempt_purpose_valid;
    ALTER TABLE iam.password_attempts ADD CONSTRAINT password_attempt_purpose_valid CHECK (
            (purpose='LOGIN' AND session_id IS NULL AND intent_digest IS NULL)
            OR (purpose='PASSWORD_CHANGE' AND session_id IS NOT NULL AND intent_digest IS NULL)
            OR (purpose IN ('NOTIFICATION_CONTACT_VERIFY','TOTP_ENROLLMENT','STEP_UP') AND session_id IS NOT NULL AND intent_digest IS NOT NULL
                AND intent_digest ~ '^sha256:[0-9a-f]{64}$'));
END $password_purpose$;

CREATE TABLE IF NOT EXISTS iam.session_index (
    lookup_digest text COLLATE "C" PRIMARY KEY,
    tenant_id text COLLATE "C" NOT NULL,
    session_id text COLLATE "C" NOT NULL,
    CONSTRAINT session_index_session_fk FOREIGN KEY (tenant_id, session_id)
        REFERENCES iam.sessions (tenant_id, id),
    CONSTRAINT session_index_digest_valid CHECK (
        lookup_digest COLLATE "C" ~ '^sha256:[0-9a-f]{64}$'
    )
);

-- Exact archived meaning is a stored decision invariant, independent of heads.
-- This private predicate does not authenticate a producer or grant permission.
CREATE OR REPLACE FUNCTION iam.authorization_tags_valid(tags jsonb)
RETURNS boolean LANGUAGE plpgsql IMMUTABLE SET search_path=pg_catalog,pg_temp AS $function$
DECLARE
    tag jsonb;
    previous_key text COLLATE "C" := '';
    whitespace text:=U&'\0009\000A\000B\000C\000D\0020\0085\00A0\1680\2000\2001\2002\2003\2004\2005\2006\2007\2008\2009\200A\2028\2029\202F\205F\3000';
BEGIN
    IF tags IS NULL OR jsonb_typeof(tags) IS DISTINCT FROM 'array'
       OR jsonb_array_length(tags) NOT BETWEEN 1 AND 8 THEN
        RETURN false;
    END IF;
    FOR tag IN SELECT value FROM jsonb_array_elements(tags) LOOP
        IF jsonb_typeof(tag) IS DISTINCT FROM 'object'
           OR NOT tag ?& ARRAY['key','value'] OR (tag-ARRAY['key','value'])<>'{}'::jsonb
           OR jsonb_typeof(tag->'key') IS DISTINCT FROM 'string'
           OR jsonb_typeof(tag->'value') IS DISTINCT FROM 'string'
           OR (tag->>'key') COLLATE "C" !~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'
           OR (tag->>'key') COLLATE "C"<=previous_key
           OR octet_length(tag->>'value')>128
           OR btrim(tag->>'value',whitespace)<>tag->>'value'
           OR (tag->>'value') COLLATE "C" ~ U&'[\0001-\001F\007F-\009F]' THEN
            RETURN false;
        END IF;
        previous_key:=tag->>'key';
    END LOOP;
    RETURN true;
END
$function$;

-- Reuse the statement plan across decisions. Product and digest narrow
-- the candidate set only. Still require exact JSON, action and shape.
-- Only the archive guard and the locked current-head recorder select
-- declarations. Both apply the same target, subject and condition checks.
CREATE OR REPLACE FUNCTION iam.authorization_decision_action_matches(decision jsonb, action jsonb)
RETURNS boolean LANGUAGE plpgsql STABLE SET search_path = pg_catalog, pg_temp
SET plan_cache_mode = force_generic_plan
AS $function$
BEGIN
    RETURN COALESCE(EXISTS(
        SELECT 1 FROM jsonb_array_elements(action->'resourceShapes') shape
        WHERE action->'action'=decision->'action'
          AND action->'resourceKind'=decision#>'{resource,kind}'
          AND (decision->'allowed'='false'::jsonb OR CASE WHEN action ? 'subjectTypes'
            THEN action->'subjectTypes' ? (decision#>>'{subject,type}')
            ELSE decision#>>'{subject,type}'=CASE WHEN action->>'scope'='INSTALLATION_PROBE' THEN 'SERVICE_ACCOUNT' ELSE 'USER' END END)
           AND (decision->'allowed'='false'::jsonb OR decision#>>'{subject,type}'<>'USER' OR
            CASE WHEN decision->'subject' ? 'accessKeyId' THEN action->>'scope'='TENANT'
              AND action->'userAuthenticationMethods' ? 'ACCESS_KEY'
            ELSE NOT action ? 'userAuthenticationMethods' OR action->'userAuthenticationMethods' ? 'LOGIN_SESSION' END)
          AND (NOT decision ? 'networkContext' OR EXISTS(
            SELECT 1 FROM jsonb_array_elements(COALESCE(action->'conditions','[]'::jsonb)) condition
             WHERE condition=jsonb_build_object('key','request.source-ip','valueType','IP','source','CALLING_SERVICE_NETWORK')))
          AND (NOT decision ? 'requestTags' OR (
            iam.authorization_tags_valid(decision->'requestTags')
            AND NOT EXISTS(
              SELECT 1 FROM jsonb_array_elements(decision->'requestTags') tag
               WHERE NOT EXISTS(
                 SELECT 1 FROM jsonb_array_elements(COALESCE(action->'conditions','[]'::jsonb)) condition
                  WHERE condition=jsonb_build_object('key','request.tag/'||(tag->>'key'),'valueType','STRING','source','CALLING_SERVICE_REQUEST_TAG')))))
          AND (NOT decision ? 'resourceTags' OR (
            iam.authorization_tags_valid(decision->'resourceTags')
            AND NOT EXISTS(
              SELECT 1 FROM jsonb_array_elements(decision->'resourceTags') tag
               WHERE NOT EXISTS(
                 SELECT 1 FROM jsonb_array_elements(COALESCE(action->'conditions','[]'::jsonb)) condition
                  WHERE condition=jsonb_build_object('key','resource.tag/'||(tag->>'key'),'valueType','STRING','source','CALLING_SERVICE_RESOURCE_TAG')))))
          AND (CASE WHEN decision->'allowed'='true'::jsonb THEN
            CASE WHEN action->>'scope'='INSTALLATION' THEN
              decision ? 'installationId' AND NOT decision ? 'tenantId' AND decision#>>'{subject,type}'='USER'
            WHEN action->>'scope' IN ('TENANT','INSTALLATION_PROBE') THEN
              decision ? 'tenantId' AND NOT decision ? 'installationId'
            ELSE false END
          ELSE decision->'allowed'='false'::jsonb AND NOT decision ?| ARRAY['tenantId','installationId','subject'] END)
          AND shape->'mode'=decision->'resourceMode'
          AND (CASE WHEN shape->>'mode'='INSTANCE' THEN NOT decision ? 'collectionUsage'
               WHEN shape->>'mode'='COLLECTION' THEN decision#>>'{resource,id}'='collection'
                 AND decision->'collectionUsage'=shape->'collectionUsage'
                 AND decision->>'collectionUsage' IN ('COLLECTION_LIST','COLLECTION_CREATE')
               ELSE false END)
    ),false);
END
$function$;

CREATE OR REPLACE FUNCTION iam.authorization_decision_profile_matches(decision jsonb)
RETURNS boolean LANGUAGE plpgsql STABLE SET search_path = pg_catalog, pg_temp
SET plan_cache_mode = force_generic_plan
AS $function$
BEGIN
    RETURN COALESCE(EXISTS(
        SELECT 1 FROM iam.authorization_profiles archive
        CROSS JOIN LATERAL jsonb_array_elements(archive.declared_actions) action
        WHERE archive.product=decision#>>'{profile,product}'
          AND archive.content_digest=decision#>>'{profile,contentDigest}'
          AND decision->'profile'=jsonb_build_object('product',archive.product,'revision',archive.revision,'contentDigest',archive.content_digest)
          AND action->'action'=decision->'action'
          AND iam.authorization_decision_action_matches(decision,action)
    ),false);
END
$function$;

CREATE TABLE IF NOT EXISTS iam.authorization_decisions (
    tenant_id text COLLATE "C" NOT NULL,
    id text COLLATE "C" NOT NULL,
    principal_id text COLLATE "C" NOT NULL,
    allowed boolean NOT NULL,
    action_name text COLLATE "C" NOT NULL,
    target_kind text COLLATE "C" NOT NULL,
    target_id text COLLATE "C" NOT NULL,
    request_id text COLLATE "C" NOT NULL,
    decided_at timestamptz(6) NOT NULL,
    document jsonb NOT NULL,
    PRIMARY KEY (tenant_id, id),
    CONSTRAINT authorization_decisions_principal_fk FOREIGN KEY (tenant_id, principal_id)
        REFERENCES iam.principals (tenant_id, id)
);
ALTER TABLE iam.authorization_decisions
    DROP CONSTRAINT IF EXISTS authorization_decisions_values_valid,
    ADD CONSTRAINT authorization_decisions_values_valid CHECK (
        iam.valid_authority_id(id)
        AND iam.valid_authority_id(target_id)
        AND iam.valid_authority_id(request_id)
        AND document->>'apiVersion' = 'iam.matrix.xiak.com/v1'
        AND document->>'kind' = 'AuthorizationDecision'
        AND document->>'id' = id
        AND document->>'action' = action_name
        AND document#>>'{resource,kind}' = target_kind
        AND document#>>'{resource,id}' = target_id
        AND document->>'requestId' = request_id
    );

-- Historical decisions retain NULL provenance; it is never guessed from
-- current permissions. Every new record must use the evidence-bound function.
ALTER TABLE iam.authorization_decisions ADD COLUMN IF NOT EXISTS policy_evidence jsonb;
-- Compress the decision as well as the policy on wide rows. Prefer inline
-- values after compression, retaining TOAST overflow for large evidence.
-- A storage change applies only to future tuples, including on replay.
DO $decision_compression$
BEGIN
    IF current_setting('block_size')::integer >= 8192 THEN
        ALTER TABLE iam.authorization_decisions SET (toast_tuple_target=2500);
        ALTER TABLE iam.authorization_decisions
            ALTER COLUMN document SET STORAGE MAIN,
            ALTER COLUMN policy_evidence SET STORAGE MAIN;
    END IF;
    IF EXISTS (SELECT FROM pg_catalog.pg_settings
        WHERE name='default_toast_compression' AND 'lz4'=ANY(enumvals)) THEN
        ALTER TABLE iam.authorization_decisions
            ALTER COLUMN policy_evidence SET COMPRESSION lz4,
            ALTER COLUMN document SET COMPRESSION lz4;
    END IF;
END
$decision_compression$;
ALTER TABLE iam.authorization_decisions ADD COLUMN IF NOT EXISTS boundary_evidence jsonb;
ALTER TABLE iam.authorization_decisions ALTER COLUMN principal_id DROP NOT NULL;
ALTER TABLE iam.authorization_decisions ADD COLUMN IF NOT EXISTS subject_type text COLLATE "C";
ALTER TABLE iam.authorization_decisions ADD COLUMN IF NOT EXISTS role_id text COLLATE "C";
ALTER TABLE iam.authorization_decisions ADD COLUMN IF NOT EXISTS source_principal_id text COLLATE "C";
ALTER TABLE iam.authorization_decisions ADD COLUMN IF NOT EXISTS source_service_account_id text COLLATE "C";
ALTER TABLE iam.authorization_decisions ADD COLUMN IF NOT EXISTS source_service_principal_id text COLLATE "C";
ALTER TABLE iam.authorization_decisions ADD COLUMN IF NOT EXISTS role_evidence jsonb;
ALTER TABLE iam.authorization_decisions ADD COLUMN IF NOT EXISTS access_key_id text COLLATE "C";
ALTER TABLE iam.authorization_decisions DROP CONSTRAINT IF EXISTS authorization_decisions_source_principal_fk;
ALTER TABLE iam.authorization_decisions ADD CONSTRAINT authorization_decisions_source_principal_fk
    FOREIGN KEY(tenant_id,source_principal_id) REFERENCES iam.principals(tenant_id,id);
ALTER TABLE iam.authorization_decisions DROP CONSTRAINT IF EXISTS authorization_decisions_source_service_principal_fk;
ALTER TABLE iam.authorization_decisions ADD CONSTRAINT authorization_decisions_source_service_principal_fk
    FOREIGN KEY(source_service_account_id,source_service_principal_id) REFERENCES iam.principals(tenant_id,id);
-- No default, fallback, or repeat-time backfill. Only pre-cutover rows enter
-- contract1, and the enclosing transaction must validate every complete row.
-- ACCESS EXCLUSIVE plus transactional DDL exposes no mutable/RLS-free window.
DO $decision_contract_cutover$
BEGIN
    LOCK TABLE iam.authorization_decisions IN ACCESS EXCLUSIVE MODE;
    IF NOT EXISTS(SELECT 1 FROM pg_catalog.pg_attribute
        WHERE attrelid='iam.authorization_decisions'::regclass AND attname='contract_version' AND NOT attisdropped) THEN
        ALTER TABLE iam.authorization_decisions NO FORCE ROW LEVEL SECURITY;
        DROP TRIGGER IF EXISTS authorization_decisions_are_immutable ON iam.authorization_decisions;
        ALTER TABLE iam.authorization_decisions ADD COLUMN contract_version integer;
        UPDATE iam.authorization_decisions SET contract_version=1;
        ALTER TABLE iam.authorization_decisions ALTER COLUMN contract_version SET NOT NULL;
        ALTER TABLE iam.authorization_decisions FORCE ROW LEVEL SECURITY;
    END IF;
END $decision_contract_cutover$;
ALTER TABLE iam.authorization_decisions ADD COLUMN IF NOT EXISTS profile_product text COLLATE "C";
ALTER TABLE iam.authorization_decisions ADD COLUMN IF NOT EXISTS profile_revision bigint;
ALTER TABLE iam.authorization_decisions ADD COLUMN IF NOT EXISTS profile_content_digest text COLLATE "C";
ALTER TABLE iam.authorization_decisions ADD COLUMN IF NOT EXISTS resource_mode text COLLATE "C";
ALTER TABLE iam.authorization_decisions ADD COLUMN IF NOT EXISTS collection_usage text COLLATE "C";
ALTER TABLE iam.authorization_decisions DROP CONSTRAINT IF EXISTS authorization_decision_contract_valid;
ALTER TABLE iam.authorization_decisions ADD CONSTRAINT authorization_decision_contract_valid CHECK (COALESCE(
    contract_version IN (1,2,3,4,5,6,7)
    AND (access_key_id IS NULL OR (contract_version IN (4,5,6,7) AND subject_type='USER'
      AND iam.valid_authority_id(access_key_id)))
    AND (CASE WHEN contract_version IN (1,2) THEN principal_id IS NOT NULL AND subject_type IS NULL AND role_id IS NULL
        AND source_principal_id IS NULL AND source_service_account_id IS NULL AND source_service_principal_id IS NULL AND role_evidence IS NULL
      ELSE subject_type IS NOT NULL AND policy_evidence IS NOT NULL AND boundary_evidence IS NOT NULL AND
        CASE WHEN subject_type='ROLE' THEN principal_id IS NULL AND role_id IS NOT NULL
          AND jsonb_typeof(role_evidence)='object' AND role_evidence->>'roleId'=role_id
          AND jsonb_typeof(role_evidence->'sessionId')='string' AND iam.valid_authority_id(role_evidence->>'sessionId')
          AND ((source_principal_id IS NOT NULL AND source_service_account_id IS NULL AND source_service_principal_id IS NULL
              AND role_evidence->>'sourceUserId'=source_principal_id AND NOT role_evidence ? 'sourceServicePrincipalId')
            OR (source_principal_id IS NULL AND source_service_account_id IS NOT NULL AND source_service_principal_id IS NOT NULL
              AND role_evidence->'authorityContractVersion'='3'::jsonb
              AND role_evidence->>'sourceServicePrincipalId'=source_service_principal_id
              AND role_evidence#>>'{service,identity,organizationId}'=source_service_account_id
              AND NOT role_evidence ? 'sourceUserId'))
        ELSE subject_type IN ('USER','SERVICE_ACCOUNT') AND principal_id IS NOT NULL AND role_id IS NULL
          AND source_principal_id IS NULL AND source_service_account_id IS NULL AND source_service_principal_id IS NULL
          AND role_evidence IS NULL END END)
    AND jsonb_typeof(document)='object'
    AND document ?& ARRAY['apiVersion','kind','id','allowed','reason','action','resource','requestId','decidedAt']
    AND (document-ARRAY['apiVersion','kind','id','allowed','reason','action','resource','requestId','decidedAt',
        'tenantId','installationId','subject','profile','resourceMode','collectionUsage','networkContext','requestTags','resourceTags','correlationId'])='{}'::jsonb
    AND jsonb_typeof(document->'allowed')='boolean' AND document->>'allowed'=allowed::text
    AND jsonb_typeof(document->'apiVersion')='string' AND jsonb_typeof(document->'kind')='string'
    AND jsonb_typeof(document->'id')='string' AND jsonb_typeof(document->'action')='string'
    AND jsonb_typeof(document->'requestId')='string' AND jsonb_typeof(document->'reason')='string'
    AND document->>'reason'=CASE WHEN allowed THEN 'ALLOWED' ELSE 'DENIED' END
    AND document->>'apiVersion'='iam.matrix.xiak.com/v1' AND document->>'kind'='AuthorizationDecision'
    AND document->>'id'=id AND document->>'action'=action_name AND document->>'requestId'=request_id
    AND jsonb_typeof(document->'resource')='object' AND document->'resource'=jsonb_build_object('kind',target_kind,'id',target_id)
    AND jsonb_typeof(document->'decidedAt')='string'
    AND document->>'decidedAt' COLLATE "C" ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]{1,6})?Z$'
    AND pg_input_is_valid(document->>'decidedAt','timestamptz')
    AND (document->>'decidedAt')::timestamptz=decided_at
    AND (CASE WHEN allowed THEN
        jsonb_typeof(document->'subject')='object'
        AND document->'subject' ?& ARRAY['type','id']
        AND (CASE WHEN contract_version IN (3,4,5,6,7) AND subject_type='ROLE' THEN
          document->'subject'=jsonb_build_object('type','ROLE','id',role_id,'roleSession',
            jsonb_build_object('sessionId',role_evidence->>'sessionId')||
              CASE WHEN source_service_principal_id IS NOT NULL
                THEN jsonb_build_object('sourceServicePrincipalId',source_service_principal_id)
                ELSE jsonb_build_object('sourceUserId',source_principal_id) END)
          AND NOT document ? 'installationId'
          WHEN access_key_id IS NOT NULL THEN
            document->'subject'=jsonb_build_object('type','USER','id',principal_id,'accessKeyId',access_key_id)
            AND NOT document ? 'installationId'
          ELSE ((document->'subject')-ARRAY['type','id'])='{}'::jsonb AND document#>>'{subject,id}'=principal_id
            AND document#>>'{subject,type}' IN ('USER','SERVICE_ACCOUNT')
            AND (contract_version NOT IN (3,4,5,6,7) OR document#>>'{subject,type}'=subject_type) END)
        AND jsonb_typeof(document#>'{subject,id}')='string'
        AND jsonb_typeof(document#>'{subject,type}')='string'
        AND ((document ? 'tenantId' AND NOT document ? 'installationId' AND jsonb_typeof(document->'tenantId')='string' AND document->>'tenantId'=tenant_id)
          OR (document ? 'installationId' AND NOT document ? 'tenantId'
            AND jsonb_typeof(document->'installationId')='string' AND iam.valid_authority_id(document->>'installationId')))
      ELSE NOT document ?| ARRAY['tenantId','installationId','subject'] END)
    AND (CASE WHEN contract_version=1 THEN
        profile_product IS NULL AND profile_revision IS NULL AND profile_content_digest IS NULL AND resource_mode IS NULL AND collection_usage IS NULL
        AND NOT document ?| ARRAY['profile','resourceMode','collectionUsage','correlationId']
      WHEN contract_version IN (2,3,4,5,6,7) THEN
        profile_product IS NOT NULL AND profile_revision IS NOT NULL AND profile_content_digest IS NOT NULL AND resource_mode IS NOT NULL
        AND document ?& ARRAY['profile','resourceMode','correlationId']
        AND document->'profile'=jsonb_build_object('product',profile_product,'revision',profile_revision,'contentDigest',profile_content_digest)
        AND document->>'resourceMode'=resource_mode
        AND jsonb_typeof(document->'correlationId')='string'
        AND iam.valid_authority_id(document->>'correlationId')
        AND (CASE WHEN resource_mode='INSTANCE' THEN collection_usage IS NULL AND NOT document ? 'collectionUsage'
             WHEN resource_mode='COLLECTION' THEN collection_usage IS NOT NULL AND document->>'collectionUsage'=collection_usage
              ELSE false END)
        AND (CASE WHEN contract_version<5 THEN NOT document ? 'networkContext'
          WHEN NOT document ? 'networkContext' THEN true
          WHEN jsonb_typeof(document->'networkContext') IS DISTINCT FROM 'object'
            OR ((document->'networkContext')-ARRAY['sourceIp'])<>'{}'::jsonb
            OR jsonb_typeof(document#>'{networkContext,sourceIp}') IS DISTINCT FROM 'string'
            OR NOT pg_input_is_valid(document#>>'{networkContext,sourceIp}','inet') THEN false
          ELSE document#>>'{networkContext,sourceIp}'=host((document#>>'{networkContext,sourceIp}')::inet)
            AND (document#>>'{networkContext,sourceIp}')::inet NOT IN ('0.0.0.0'::inet,'::'::inet)
            AND NOT (document#>>'{networkContext,sourceIp}')::inet << '224.0.0.0/4'::inet
            AND NOT (document#>>'{networkContext,sourceIp}')::inet << 'ff00::/8'::inet
            AND NOT (document#>>'{networkContext,sourceIp}')::inet <<= '::ffff:0.0.0.0/96'::inet END)
        AND (CASE WHEN contract_version<6 THEN NOT document ? 'requestTags'
          WHEN NOT document ? 'requestTags' THEN true
          ELSE iam.authorization_tags_valid(document->'requestTags') END)
        AND (CASE WHEN contract_version<7 THEN NOT document ? 'resourceTags'
          WHEN NOT document ? 'resourceTags' THEN true
          ELSE iam.authorization_tags_valid(document->'resourceTags') END)
      ELSE false END),false));
-- A CHECK must depend only on its own row. Looking up the archive from a
-- CHECK makes valid populated pg_restore fail before profile data is loaded.
-- The archive is immutable: an exact insertion check plus a real FK preserves
-- its relationship without making COPY depend on table load order.
ALTER TABLE iam.authorization_decisions DROP CONSTRAINT IF EXISTS authorization_decisions_profile_fk;
ALTER TABLE iam.authorization_decisions ADD CONSTRAINT authorization_decisions_profile_fk
    FOREIGN KEY(profile_product,profile_revision) REFERENCES iam.authorization_profiles(product,revision);
CREATE OR REPLACE FUNCTION iam.guard_authorization_decision_profile()
RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $function$
BEGIN
    -- Reopen the immutable archive independently of the recorder. Look up
    -- the action once for identical references, then check every target.
    IF EXISTS (
        WITH declarations AS MATERIALIZED (
            SELECT DISTINCT d.document->'profile' AS ref,d.document->'action' AS verb
            FROM inserted_decisions d WHERE d.contract_version IN (2,3,4,5,6,7)
        ), actions AS MATERIALIZED (
            SELECT r.ref,r.verb,action
            FROM declarations r JOIN iam.authorization_profiles archive
              ON archive.product=r.ref->>'product' AND archive.content_digest=r.ref->>'contentDigest'
            CROSS JOIN LATERAL jsonb_array_elements(archive.declared_actions) action
            WHERE r.ref=jsonb_build_object('product',archive.product,'revision',archive.revision,'contentDigest',archive.content_digest)
              AND action->'action'=r.verb
        )
        SELECT FROM inserted_decisions d WHERE d.contract_version IN (2,3,4,5,6,7)
          AND NOT EXISTS (SELECT FROM actions a WHERE a.ref=d.document->'profile' AND a.verb=d.document->'action'
                            AND iam.authorization_decision_action_matches(d.document,a.action))
    ) THEN
        RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='authorization decision archived profile conflicts';
    END IF;
    RETURN NULL;
END $function$;
DROP TRIGGER IF EXISTS authorization_decision_profile_is_bound ON iam.authorization_decisions;
CREATE TRIGGER authorization_decision_profile_is_bound AFTER INSERT ON iam.authorization_decisions
    REFERENCING NEW TABLE AS inserted_decisions
    FOR EACH STATEMENT EXECUTE FUNCTION iam.guard_authorization_decision_profile();
ALTER TABLE iam.authorization_decisions ENABLE ALWAYS TRIGGER authorization_decision_profile_is_bound;
ALTER TABLE iam.authorization_decisions DROP CONSTRAINT IF EXISTS authorization_boundary_evidence_valid;
ALTER TABLE iam.authorization_decisions ADD CONSTRAINT authorization_boundary_evidence_valid CHECK (
    boundary_evidence IS NULL OR jsonb_typeof(boundary_evidence)='object'
);
ALTER TABLE iam.authorization_decisions DROP CONSTRAINT IF EXISTS authorization_policy_evidence_valid;
ALTER TABLE iam.authorization_decisions ADD CONSTRAINT authorization_policy_evidence_valid CHECK (
    policy_evidence IS NULL OR (jsonb_typeof(policy_evidence)='array' AND jsonb_array_length(policy_evidence)<=256)
);
DROP TRIGGER IF EXISTS authorization_decisions_are_immutable ON iam.authorization_decisions;
CREATE TRIGGER authorization_decisions_are_immutable BEFORE UPDATE OR DELETE ON iam.authorization_decisions
    FOR EACH ROW EXECUTE FUNCTION iam.reject_policy_history_change();
DROP TRIGGER IF EXISTS authorization_decisions_cannot_be_truncated ON iam.authorization_decisions;
CREATE TRIGGER authorization_decisions_cannot_be_truncated BEFORE TRUNCATE ON iam.authorization_decisions
    FOR EACH STATEMENT EXECUTE FUNCTION iam.reject_policy_history_change();
ALTER TABLE iam.authorization_decisions ENABLE ALWAYS TRIGGER authorization_decisions_are_immutable;
ALTER TABLE iam.authorization_decisions ENABLE ALWAYS TRIGGER authorization_decisions_cannot_be_truncated;

CREATE TABLE IF NOT EXISTS iam.audit_outbox (
    tenant_id text COLLATE "C" NOT NULL,
    event_id text COLLATE "C" NOT NULL,
    event_document jsonb NOT NULL,
    status text COLLATE "C" NOT NULL DEFAULT 'PENDING',
    attempts integer NOT NULL DEFAULT 0,
    fencing_token bigint NOT NULL DEFAULT 0,
    worker_id text COLLATE "C",
    lease_expires_at timestamptz(6),
    next_attempt_at timestamptz(6) NOT NULL,
    error_code text COLLATE "C",
    created_at timestamptz(6) NOT NULL,
    updated_at timestamptz(6) NOT NULL,
    PRIMARY KEY (tenant_id, event_id),
    CONSTRAINT audit_outbox_event_uq UNIQUE (event_id),
    CONSTRAINT audit_outbox_values_valid CHECK (
        event_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND status IN ('PENDING', 'IN_FLIGHT', 'RETRY', 'DELIVERED', 'DEAD_LETTER')
        AND attempts BETWEEN 0 AND 100
        AND fencing_token BETWEEN 0 AND 9007199254740991
        AND updated_at >= created_at
        AND (error_code IS NULL OR error_code COLLATE "C" ~ '^[a-z][a-z0-9.]{2,127}$')
        AND (
            (status = 'DEAD_LETTER' AND error_code IS NOT NULL)
            OR (status <> 'DEAD_LETTER' AND error_code IS NULL)
        )
        AND (
            (status = 'IN_FLIGHT' AND worker_id IS NOT NULL AND lease_expires_at IS NOT NULL)
            OR (status <> 'IN_FLIGHT' AND worker_id IS NULL AND lease_expires_at IS NULL)
        )
    )
);

-- Preserve oldest-first dispatch while excluding terminal history.
-- Readiness and lease expiry remain transaction-time predicates.
CREATE INDEX IF NOT EXISTS audit_outbox_claim_candidates
    ON iam.audit_outbox(created_at, event_id)
    WHERE attempts < 100 AND status IN ('PENDING', 'RETRY', 'IN_FLIGHT');

-- Exact self-revocation completion is a historical relation, not a permit.
-- A new intent cannot claim a session ended by logout, a reset, or an admin.
CREATE UNIQUE INDEX IF NOT EXISTS sessions_owner_reference_uq ON iam.sessions(tenant_id,principal_id,id);
CREATE TABLE IF NOT EXISTS iam.session_self_revocations (
    tenant_id text COLLATE "C" NOT NULL,
    user_id text COLLATE "C" NOT NULL,
    request_id text COLLATE "C" NOT NULL,
    actor_session_id text COLLATE "C" NOT NULL,
    target_session_id text COLLATE "C" NOT NULL,
    input_digest text COLLATE "C" NOT NULL,
    resource_version bigint NOT NULL,
    revoked_at timestamptz(6) NOT NULL,
    event_id text COLLATE "C" NOT NULL,
    CONSTRAINT session_self_revocations_pk PRIMARY KEY(tenant_id,user_id,request_id),
    CONSTRAINT session_self_revocations_target_uq UNIQUE(tenant_id,target_session_id),
    CONSTRAINT session_self_revocations_event_uq UNIQUE(tenant_id,event_id),
    CONSTRAINT session_self_revocations_actor_fk FOREIGN KEY(tenant_id,user_id,actor_session_id)
        REFERENCES iam.sessions(tenant_id,principal_id,id),
    CONSTRAINT session_self_revocations_target_fk FOREIGN KEY(tenant_id,user_id,target_session_id)
        REFERENCES iam.sessions(tenant_id,principal_id,id),
    CONSTRAINT session_self_revocations_event_fk FOREIGN KEY(tenant_id,event_id)
        REFERENCES iam.audit_outbox(tenant_id,event_id),
    CONSTRAINT session_self_revocations_values_valid CHECK (
        request_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND actor_session_id<>target_session_id
        AND input_digest ~ '^sha256:[0-9a-f]{64}$'
        AND resource_version BETWEEN 2 AND 9007199254740991
        AND isfinite(revoked_at)
    )
);
ALTER TABLE iam.session_self_revocations ENABLE ROW LEVEL SECURITY;
ALTER TABLE iam.session_self_revocations FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON iam.session_self_revocations;
CREATE POLICY tenant_isolation ON iam.session_self_revocations
    USING(tenant_id=iam.current_tenant_id()) WITH CHECK(tenant_id=iam.current_tenant_id());
DROP TRIGGER IF EXISTS self_revocations_are_immutable ON iam.session_self_revocations;
CREATE TRIGGER self_revocations_are_immutable BEFORE UPDATE OR DELETE ON iam.session_self_revocations
    FOR EACH ROW EXECUTE FUNCTION iam.reject_policy_history_change();
ALTER TABLE iam.session_self_revocations ENABLE ALWAYS TRIGGER self_revocations_are_immutable;
DROP TRIGGER IF EXISTS self_revocations_cannot_truncate ON iam.session_self_revocations;
CREATE TRIGGER self_revocations_cannot_truncate BEFORE TRUNCATE ON iam.session_self_revocations
    FOR EACH STATEMENT EXECUTE FUNCTION iam.reject_policy_history_change();
ALTER TABLE iam.session_self_revocations ENABLE ALWAYS TRIGGER self_revocations_cannot_truncate;

CREATE OR REPLACE FUNCTION iam.self_session_revocation_digest(actor_session text,target_session text,request_id text)
RETURNS text LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE SET search_path=pg_catalog,pg_temp AS $function$
    SELECT 'sha256:'||encode(sha256(convert_to('matrix.iam.request.v1','UTF8')||decode('00','hex')||
        convert_to('revoke-own-session','UTF8')||decode('00','hex')||convert_to(
        '{"actorSessionId":'||to_json(actor_session)::text||',"sessionId":'||to_json(target_session)::text||
        ',"requestId":'||to_json(request_id)::text||'}','UTF8')),'hex')
$function$;

CREATE OR REPLACE FUNCTION iam.guard_self_session_completion()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $function$
DECLARE receipt iam.session_self_revocations%ROWTYPE; target iam.sessions%ROWTYPE; event jsonb;
    bound_tenant text; bound_target text; bound_event text; bound_request text; bound_user text;
BEGIN
    IF TG_TABLE_NAME='session_self_revocations' THEN
        bound_tenant:=NEW.tenant_id; bound_request:=NEW.request_id; bound_user:=NEW.user_id;
    ELSIF TG_TABLE_NAME='sessions' THEN
        bound_tenant:=OLD.tenant_id; bound_target:=OLD.id;
    ELSE
        bound_tenant:=OLD.tenant_id; bound_event:=OLD.event_id;
    END IF;
    PERFORM set_config('matrix.iam_tenant_id',bound_tenant,true);
    FOR receipt IN SELECT r.* FROM iam.session_self_revocations r WHERE r.tenant_id=bound_tenant AND
        ((TG_TABLE_NAME='session_self_revocations' AND r.user_id=bound_user AND r.request_id=bound_request)
         OR (TG_TABLE_NAME='sessions' AND r.target_session_id=bound_target)
         OR (TG_TABLE_NAME='audit_outbox' AND r.event_id=bound_event))
    LOOP
        SELECT s.* INTO target FROM iam.sessions s WHERE s.tenant_id=receipt.tenant_id AND s.id=receipt.target_session_id;
        IF NOT FOUND OR target.principal_id IS DISTINCT FROM receipt.user_id OR target.status IS DISTINCT FROM 'REVOKED'
            OR target.resource_version IS DISTINCT FROM receipt.resource_version OR target.revoked_at IS DISTINCT FROM receipt.revoked_at THEN
            RAISE EXCEPTION USING ERRCODE='23514', MESSAGE='self session completion target differs';
        END IF;
        SELECT o.event_document INTO event FROM iam.audit_outbox o WHERE o.tenant_id=receipt.tenant_id AND o.event_id=receipt.event_id;
        IF NOT FOUND OR event->>'apiVersion' IS DISTINCT FROM 'audit.matrix.xiak.com/v1' OR event->>'kind' IS DISTINCT FROM 'AuditEvent'
            OR event->>'eventId' IS DISTINCT FROM receipt.event_id OR event->>'tenantId' IS DISTINCT FROM receipt.tenant_id
            OR event->>'action' IS DISTINCT FROM 'iam.session.revoked' OR event->>'result' IS DISTINCT FROM 'SUCCEEDED'
            OR event->'actor' IS DISTINCT FROM jsonb_build_object('type','USER','id',receipt.user_id)
            OR event->'target' IS DISTINCT FROM jsonb_build_object('kind','SESSION','id',receipt.target_session_id)
            OR event->>'requestId' IS DISTINCT FROM receipt.request_id OR event->>'correlationId' IS DISTINCT FROM receipt.request_id
            OR event->>'requestDigest' IS DISTINCT FROM receipt.input_digest
            OR (event->>'occurredAt')::timestamptz IS DISTINCT FROM receipt.revoked_at
            OR (event-ARRAY['apiVersion','kind','eventId','tenantId','actor','action','target','result','requestId','correlationId','requestDigest','occurredAt'])<>'{}'::jsonb
            OR receipt.input_digest IS DISTINCT FROM iam.self_session_revocation_digest(receipt.actor_session_id,receipt.target_session_id,receipt.request_id) THEN
            RAISE EXCEPTION USING ERRCODE='23514', MESSAGE='self session completion evidence differs';
        END IF;
    END LOOP;
    RETURN NULL;
END $function$;
DROP TRIGGER IF EXISTS self_revocations_match_evidence ON iam.session_self_revocations;
CREATE CONSTRAINT TRIGGER self_revocations_match_evidence AFTER INSERT ON iam.session_self_revocations
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION iam.guard_self_session_completion();
ALTER TABLE iam.session_self_revocations ENABLE ALWAYS TRIGGER self_revocations_match_evidence;
DROP TRIGGER IF EXISTS sessions_match_self_completion ON iam.sessions;
CREATE CONSTRAINT TRIGGER sessions_match_self_completion AFTER UPDATE OR DELETE ON iam.sessions
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION iam.guard_self_session_completion();
ALTER TABLE iam.sessions ENABLE ALWAYS TRIGGER sessions_match_self_completion;
DROP TRIGGER IF EXISTS outbox_matches_self_completion ON iam.audit_outbox;
CREATE CONSTRAINT TRIGGER outbox_matches_self_completion AFTER UPDATE ON iam.audit_outbox
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION iam.guard_self_session_completion();
ALTER TABLE iam.audit_outbox ENABLE ALWAYS TRIGGER outbox_matches_self_completion;

-- One immutable completion owns the whole set, including the empty set.
-- Target rows are inserted before that completion; history cannot grow later.
CREATE TABLE IF NOT EXISTS iam.session_other_revocations (
    tenant_id text COLLATE "C" NOT NULL,
    user_id text COLLATE "C" NOT NULL,
    request_id text COLLATE "C" NOT NULL,
    actor_session_id text COLLATE "C" NOT NULL,
    input_digest text COLLATE "C" NOT NULL,
    completed_at timestamptz(6) NOT NULL,
    revoked_count bigint NOT NULL,
    event_id text COLLATE "C" NOT NULL,
    CONSTRAINT session_other_revocations_pk PRIMARY KEY(tenant_id,user_id,request_id),
    CONSTRAINT session_other_revocations_event_uq UNIQUE(tenant_id,event_id),
    CONSTRAINT session_other_revocations_actor_fk FOREIGN KEY(tenant_id,user_id,actor_session_id)
        REFERENCES iam.sessions(tenant_id,principal_id,id),
    CONSTRAINT session_other_revocations_event_fk FOREIGN KEY(tenant_id,event_id)
        REFERENCES iam.audit_outbox(tenant_id,event_id),
    CONSTRAINT session_other_revocations_values_valid CHECK (
        request_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND input_digest ~ '^sha256:[0-9a-f]{64}$'
        AND revoked_count BETWEEN 0 AND 9007199254740991 AND isfinite(completed_at)
    )
);
CREATE TABLE IF NOT EXISTS iam.session_other_revocation_targets (
    tenant_id text COLLATE "C" NOT NULL,
    user_id text COLLATE "C" NOT NULL,
    request_id text COLLATE "C" NOT NULL,
    session_id text COLLATE "C" NOT NULL,
    resource_version bigint NOT NULL,
    CONSTRAINT session_other_targets_pk PRIMARY KEY(tenant_id,session_id),
    CONSTRAINT session_other_targets_completion_fk FOREIGN KEY(tenant_id,user_id,request_id)
        REFERENCES iam.session_other_revocations(tenant_id,user_id,request_id) DEFERRABLE INITIALLY DEFERRED,
    CONSTRAINT session_other_targets_session_fk FOREIGN KEY(tenant_id,user_id,session_id)
        REFERENCES iam.sessions(tenant_id,principal_id,id),
    CONSTRAINT session_other_targets_version_valid CHECK (resource_version BETWEEN 2 AND 9007199254740991)
);
CREATE INDEX IF NOT EXISTS session_other_targets_completion ON iam.session_other_revocation_targets(tenant_id,user_id,request_id);
DO $other_session_protection$
DECLARE relation_name text;
BEGIN
    FOREACH relation_name IN ARRAY ARRAY['session_other_revocations','session_other_revocation_targets'] LOOP
        EXECUTE format('ALTER TABLE iam.%I ENABLE ROW LEVEL SECURITY',relation_name);
        EXECUTE format('ALTER TABLE iam.%I FORCE ROW LEVEL SECURITY',relation_name);
        EXECUTE format('DROP POLICY IF EXISTS tenant_isolation ON iam.%I',relation_name);
        EXECUTE format('CREATE POLICY tenant_isolation ON iam.%I USING(tenant_id=iam.current_tenant_id()) WITH CHECK(tenant_id=iam.current_tenant_id())',relation_name);
        EXECUTE format('DROP TRIGGER IF EXISTS other_session_history_immutable ON iam.%I',relation_name);
        EXECUTE format('CREATE TRIGGER other_session_history_immutable BEFORE UPDATE OR DELETE ON iam.%I FOR EACH ROW EXECUTE FUNCTION iam.reject_policy_history_change()',relation_name);
        EXECUTE format('ALTER TABLE iam.%I ENABLE ALWAYS TRIGGER other_session_history_immutable',relation_name);
        EXECUTE format('DROP TRIGGER IF EXISTS other_session_history_no_truncate ON iam.%I',relation_name);
        EXECUTE format('CREATE TRIGGER other_session_history_no_truncate BEFORE TRUNCATE ON iam.%I FOR EACH STATEMENT EXECUTE FUNCTION iam.reject_policy_history_change()',relation_name);
        EXECUTE format('ALTER TABLE iam.%I ENABLE ALWAYS TRIGGER other_session_history_no_truncate',relation_name);
    END LOOP;
END $other_session_protection$;

CREATE OR REPLACE FUNCTION iam.other_session_revocation_digest(actor_session text,request_id text)
RETURNS text LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE SET search_path=pg_catalog,pg_temp AS $function$
    SELECT 'sha256:'||encode(sha256(convert_to('matrix.iam.request.v1','UTF8')||decode('00','hex')||
        convert_to('revoke-other-sessions','UTF8')||decode('00','hex')||convert_to(
        '{"actorSessionId":'||to_json(actor_session)::text||',"requestId":'||to_json(request_id)::text||'}','UTF8')),'hex')
$function$;

CREATE OR REPLACE FUNCTION iam.guard_other_session_target()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $function$
DECLARE evidence iam.session_other_revocation_targets%ROWTYPE; receipt iam.session_other_revocations%ROWTYPE;
    target iam.sessions%ROWTYPE;
BEGIN
    IF TG_TABLE_NAME='sessions' THEN
        PERFORM set_config('matrix.iam_tenant_id',OLD.tenant_id,true);
        SELECT r.* INTO evidence FROM iam.session_other_revocation_targets r WHERE r.tenant_id=OLD.tenant_id AND r.session_id=OLD.id;
        IF NOT FOUND THEN RETURN NULL; END IF;
    ELSE
        evidence:=NEW;
        PERFORM set_config('matrix.iam_tenant_id',evidence.tenant_id,true);
    END IF;
    SELECT r.* INTO receipt FROM iam.session_other_revocations r
        WHERE r.tenant_id=evidence.tenant_id AND r.user_id=evidence.user_id AND r.request_id=evidence.request_id;
    IF TG_WHEN='BEFORE' THEN
        IF FOUND THEN RAISE EXCEPTION USING ERRCODE='23514', MESSAGE='other session completion is sealed'; END IF;
        RETURN NEW;
    END IF;
    IF NOT FOUND OR receipt.actor_session_id=evidence.session_id THEN
        RAISE EXCEPTION USING ERRCODE='23514', MESSAGE='other session target owner differs';
    END IF;
    SELECT s.* INTO target FROM iam.sessions s WHERE s.tenant_id=evidence.tenant_id AND s.id=evidence.session_id;
    IF NOT FOUND OR target.principal_id IS DISTINCT FROM evidence.user_id OR target.status IS DISTINCT FROM 'REVOKED'
        OR target.resource_version IS DISTINCT FROM evidence.resource_version OR target.revoked_at IS DISTINCT FROM receipt.completed_at THEN
        RAISE EXCEPTION USING ERRCODE='23514', MESSAGE='other session target completion differs';
    END IF;
    RETURN NULL;
END $function$;
DROP TRIGGER IF EXISTS other_session_target_before_seal ON iam.session_other_revocation_targets;
CREATE TRIGGER other_session_target_before_seal BEFORE INSERT ON iam.session_other_revocation_targets
    FOR EACH ROW EXECUTE FUNCTION iam.guard_other_session_target();
ALTER TABLE iam.session_other_revocation_targets ENABLE ALWAYS TRIGGER other_session_target_before_seal;
DROP TRIGGER IF EXISTS other_session_target_matches_state ON iam.session_other_revocation_targets;
CREATE CONSTRAINT TRIGGER other_session_target_matches_state AFTER INSERT ON iam.session_other_revocation_targets
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION iam.guard_other_session_target();
ALTER TABLE iam.session_other_revocation_targets ENABLE ALWAYS TRIGGER other_session_target_matches_state;
DROP TRIGGER IF EXISTS sessions_match_other_completion ON iam.sessions;
CREATE CONSTRAINT TRIGGER sessions_match_other_completion AFTER UPDATE OR DELETE ON iam.sessions
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION iam.guard_other_session_target();
ALTER TABLE iam.sessions ENABLE ALWAYS TRIGGER sessions_match_other_completion;

CREATE OR REPLACE FUNCTION iam.guard_other_session_completion()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $function$
DECLARE receipt iam.session_other_revocations%ROWTYPE; event jsonb;
BEGIN
    IF TG_TABLE_NAME='audit_outbox' THEN
        PERFORM set_config('matrix.iam_tenant_id',OLD.tenant_id,true);
        SELECT r.* INTO receipt FROM iam.session_other_revocations r WHERE r.tenant_id=OLD.tenant_id AND r.event_id=OLD.event_id;
        IF NOT FOUND THEN RETURN NULL; END IF;
    ELSE
        receipt:=NEW;
        PERFORM set_config('matrix.iam_tenant_id',receipt.tenant_id,true);
    END IF;
    IF receipt.revoked_count IS DISTINCT FROM (SELECT count(*) FROM iam.session_other_revocation_targets t
        WHERE t.tenant_id=receipt.tenant_id AND t.user_id=receipt.user_id AND t.request_id=receipt.request_id) THEN
        RAISE EXCEPTION USING ERRCODE='23514', MESSAGE='other session completion count differs';
    END IF;
    SELECT o.event_document INTO event FROM iam.audit_outbox o WHERE o.tenant_id=receipt.tenant_id AND o.event_id=receipt.event_id;
    IF NOT FOUND OR event->>'apiVersion' IS DISTINCT FROM 'audit.matrix.xiak.com/v1' OR event->>'kind' IS DISTINCT FROM 'AuditEvent'
        OR event->>'eventId' IS DISTINCT FROM receipt.event_id OR event->>'tenantId' IS DISTINCT FROM receipt.tenant_id
        OR event->>'action' IS DISTINCT FROM 'iam.session.others-revoked' OR event->>'result' IS DISTINCT FROM 'SUCCEEDED'
        OR event->'actor' IS DISTINCT FROM jsonb_build_object('type','USER','id',receipt.user_id)
        OR event->'target' IS DISTINCT FROM jsonb_build_object('kind','PRINCIPAL','id',receipt.user_id)
        OR event->>'requestId' IS DISTINCT FROM receipt.request_id OR event->>'correlationId' IS DISTINCT FROM receipt.request_id
        OR event->>'requestDigest' IS DISTINCT FROM receipt.input_digest
        OR (event->>'occurredAt')::timestamptz IS DISTINCT FROM receipt.completed_at
        OR (event-ARRAY['apiVersion','kind','eventId','tenantId','actor','action','target','result','requestId','correlationId','requestDigest','occurredAt'])<>'{}'::jsonb
        OR receipt.input_digest IS DISTINCT FROM iam.other_session_revocation_digest(receipt.actor_session_id,receipt.request_id) THEN
        RAISE EXCEPTION USING ERRCODE='23514', MESSAGE='other session completion evidence differs';
    END IF;
    RETURN NULL;
END $function$;
DROP TRIGGER IF EXISTS other_session_completion_matches_evidence ON iam.session_other_revocations;
CREATE CONSTRAINT TRIGGER other_session_completion_matches_evidence AFTER INSERT ON iam.session_other_revocations
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION iam.guard_other_session_completion();
ALTER TABLE iam.session_other_revocations ENABLE ALWAYS TRIGGER other_session_completion_matches_evidence;
DROP TRIGGER IF EXISTS outbox_matches_other_session_completion ON iam.audit_outbox;
CREATE CONSTRAINT TRIGGER outbox_matches_other_session_completion AFTER UPDATE ON iam.audit_outbox
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION iam.guard_other_session_completion();
ALTER TABLE iam.audit_outbox ENABLE ALWAYS TRIGGER outbox_matches_other_session_completion;

ALTER TABLE iam.accounts ENABLE ROW LEVEL SECURITY;
ALTER TABLE iam.accounts FORCE ROW LEVEL SECURITY;
ALTER TABLE iam.principals ENABLE ROW LEVEL SECURITY;
ALTER TABLE iam.principals FORCE ROW LEVEL SECURITY;
ALTER TABLE iam.policy_attachments ENABLE ROW LEVEL SECURITY;
ALTER TABLE iam.policy_attachments FORCE ROW LEVEL SECURITY;
ALTER TABLE iam.user_credentials ENABLE ROW LEVEL SECURITY;
ALTER TABLE iam.user_credentials FORCE ROW LEVEL SECURITY;
ALTER TABLE iam.password_attempts ENABLE ROW LEVEL SECURITY;
ALTER TABLE iam.password_attempts FORCE ROW LEVEL SECURITY;
ALTER TABLE iam.service_credentials ENABLE ROW LEVEL SECURITY;
ALTER TABLE iam.service_credentials FORCE ROW LEVEL SECURITY;
ALTER TABLE iam.sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE iam.sessions FORCE ROW LEVEL SECURITY;
ALTER TABLE iam.authorization_decisions ENABLE ROW LEVEL SECURITY;
ALTER TABLE iam.authorization_decisions FORCE ROW LEVEL SECURITY;
ALTER TABLE iam.audit_outbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE iam.audit_outbox FORCE ROW LEVEL SECURITY;

DO $matrix_iam_policies$
DECLARE
    table_name text;
BEGIN
    FOREACH table_name IN ARRAY ARRAY[
        'principals', 'policy_attachments', 'user_credentials', 'password_attempts',
        'service_credentials', 'sessions', 'authorization_decisions'
    ]
    LOOP
        IF NOT EXISTS (
            SELECT 1 FROM pg_catalog.pg_policies
             WHERE schemaname = 'iam' AND tablename = table_name
               AND policyname = 'tenant_isolation'
        ) THEN
            EXECUTE format(
                'CREATE POLICY tenant_isolation ON iam.%I '
                'USING (tenant_id = iam.current_tenant_id()) '
                'WITH CHECK (tenant_id = iam.current_tenant_id())',
                table_name
            );
        END IF;
    END LOOP;
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_policies
         WHERE schemaname = 'iam' AND tablename = 'accounts'
           AND policyname = 'tenant_isolation'
    ) THEN
        CREATE POLICY tenant_isolation ON iam.accounts
            USING (id = iam.current_tenant_id())
            WITH CHECK (id = iam.current_tenant_id());
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_policies
         WHERE schemaname = 'iam' AND tablename = 'audit_outbox'
           AND policyname = 'tenant_or_dispatcher'
    ) THEN
        CREATE POLICY tenant_or_dispatcher ON iam.audit_outbox
            USING (
                tenant_id = iam.current_tenant_id()
                OR current_setting('matrix.iam_dispatcher', true) = 'trusted'
            )
            WITH CHECK (
                tenant_id = iam.current_tenant_id()
                OR current_setting('matrix.iam_dispatcher', true) = 'trusted'
            );
    END IF;
END
$matrix_iam_policies$;

CREATE OR REPLACE FUNCTION iam.assert_audit_event(
    submitted_event jsonb,
    expected_tenant_id text,
    expected_action text,
    expected_target_kind text,
    expected_target_id text,
    expected_result text
)
RETURNS void
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    local_recovery boolean := expected_action = 'iam.installation-primary.credentials-recovered';
    authority_evidence boolean := expected_action IN (
        'iam.role.updated','iam.role.disabled','iam.role.enabled','iam.role.deleted','iam.role.trust-set',
        'iam.policy-attachment.created','iam.policy-attachment.revoked',
        'iam.platform-policy-attachment.created','iam.platform-policy-attachment.revoked');
    platform_lifecycle boolean := expected_action IN (
        'iam.enterprise.created','iam.enterprise.account-added','iam.enterprise.limit-set',
            'iam.account.created','iam.account.disabled','iam.account.enabled','iam.account-root.credentials-recovered',
        'iam.tenant.created','iam.tenant.disabled','iam.tenant.enabled','iam.tenant-administrator.recovered',
        'iam.installation-primary.credentials-recovered',
        'iam.platform-policy-attachment.created','iam.platform-policy-attachment.revoked');
BEGIN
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
            'occurredAt'
       ]) <> '{}'::jsonb
       OR (CASE WHEN submitted_event#>>'{actor,type}'='ROLE' THEN
            expected_action NOT IN ('iam.authorization.decided','iam.role-session.exited')
            OR ((submitted_event->'actor')-ARRAY['type','id','roleSession'])<>'{}'::jsonb
            OR jsonb_typeof(submitted_event#>'{actor,roleSession}') IS DISTINCT FROM 'object'
            OR NOT COALESCE(
              ((submitted_event#>'{actor,roleSession}') ?& ARRAY['sessionId','sourceUserId']
                AND ((submitted_event#>'{actor,roleSession}')-ARRAY['sessionId','sourceUserId'])='{}'::jsonb
                AND jsonb_typeof(submitted_event#>'{actor,roleSession,sessionId}')='string'
                AND jsonb_typeof(submitted_event#>'{actor,roleSession,sourceUserId}')='string'
                AND iam.valid_authority_id(submitted_event#>>'{actor,roleSession,sessionId}')
                AND iam.valid_authority_id(submitted_event#>>'{actor,roleSession,sourceUserId}'))
              OR (expected_action IN ('iam.authorization.decided','iam.role-session.exited')
                AND (submitted_event#>'{actor,roleSession}') ?& ARRAY['sessionId','sourceServicePrincipalId']
                AND ((submitted_event#>'{actor,roleSession}')-ARRAY['sessionId','sourceServicePrincipalId'])='{}'::jsonb
                AND jsonb_typeof(submitted_event#>'{actor,roleSession,sessionId}')='string'
                AND jsonb_typeof(submitted_event#>'{actor,roleSession,sourceServicePrincipalId}')='string'
                AND iam.valid_authority_id(submitted_event#>>'{actor,roleSession,sessionId}')
                AND iam.valid_authority_id(submitted_event#>>'{actor,roleSession,sourceServicePrincipalId}')),
              false)
          WHEN submitted_event->'actor' ? 'accessKeyId' THEN
            expected_action<>'iam.authorization.decided' OR submitted_event#>>'{actor,type}'<>'USER'
            OR ((submitted_event->'actor')-ARRAY['type','id','accessKeyId'])<>'{}'::jsonb
            OR jsonb_typeof(submitted_event#>'{actor,accessKeyId}') IS DISTINCT FROM 'string'
            OR NOT iam.valid_authority_id(submitted_event#>>'{actor,accessKeyId}')
          ELSE ((submitted_event->'actor') - ARRAY['type','id']) <> '{}'::jsonb END)
       OR ((submitted_event->'target') - ARRAY['kind', 'id', 'tenantId']) <> '{}'::jsonb
       OR (expected_action IN ('iam.account-root.credentials-recovered','iam.tenant-administrator.recovered','iam.installation-primary.credentials-recovered') AND (
            jsonb_typeof(submitted_event#>'{target,tenantId}') IS DISTINCT FROM 'string'
            OR NOT iam.valid_authority_id(submitted_event#>>'{target,tenantId}')
          ))
       OR (expected_action NOT IN ('iam.account-root.credentials-recovered','iam.tenant-administrator.recovered','iam.installation-primary.credentials-recovered') AND (submitted_event->'target') ? 'tenantId')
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
       OR octet_length(submitted_event::text) > 131072
       OR submitted_event->>'apiVersion' IS DISTINCT FROM 'audit.matrix.xiak.com/v1'
       OR submitted_event->>'kind' IS DISTINCT FROM 'AuditEvent'
       OR (NOT platform_lifecycle AND (
            jsonb_typeof(submitted_event->'tenantId') IS DISTINCT FROM 'string'
            OR submitted_event->>'tenantId' IS DISTINCT FROM expected_tenant_id
            OR submitted_event ? 'installationId'
          ))
       OR (platform_lifecycle AND (
            submitted_event ? 'tenantId'
            OR jsonb_typeof(submitted_event->'installationId') IS DISTINCT FROM 'string'
            OR (NOT local_recovery AND submitted_event#>>'{actor,type}' IS DISTINCT FROM 'USER')
            OR (local_recovery AND (submitted_event#>>'{actor,type}' IS DISTINCT FROM 'SYSTEM'
                OR submitted_event#>>'{actor,id}' IS DISTINCT FROM 'iam-local-recovery'))
            OR NOT EXISTS(SELECT 1 FROM iam.bootstrap_receipts AS receipt
                WHERE receipt.organization_id=expected_tenant_id AND receipt.installation_id=submitted_event->>'installationId')
          ))
       OR submitted_event->>'action' IS DISTINCT FROM expected_action
       OR submitted_event#>>'{target,kind}' IS DISTINCT FROM expected_target_kind
       OR submitted_event#>>'{target,id}' IS DISTINCT FROM expected_target_id
       OR submitted_event->>'result' IS DISTINCT FROM expected_result
       OR NOT iam.valid_authority_id(submitted_event->>'eventId')
       OR NOT iam.valid_authority_id(submitted_event#>>'{actor,id}')
       OR submitted_event#>>'{actor,type}' NOT IN ('USER', 'SERVICE_ACCOUNT', 'SYSTEM', 'ROLE')
       OR NOT iam.valid_authority_id(submitted_event#>>'{target,id}')
       OR COALESCE(submitted_event->>'requestDigest', '') COLLATE "C"
            !~ '^sha256:[0-9a-f]{64}$'
       OR (authority_evidence AND COALESCE(
             submitted_event->>'authorityEvidenceDigest','') COLLATE "C"
             !~ '^sha256:[0-9a-f]{64}$')
       OR (NOT authority_evidence AND submitted_event ? 'authorityEvidenceDigest')
       OR NOT iam.valid_authority_id(submitted_event->>'requestId')
       OR NOT iam.valid_authority_id(submitted_event->>'correlationId')
       OR (submitted_event ? 'iamDecisionId' AND
            NOT iam.valid_authority_id(submitted_event->>'iamDecisionId'))
       OR submitted_event ? 'operationId'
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
        OR (expected_action IN (
            'iam.bootstrap.applied', 'iam.session.issued',
            'iam.password.changed', 'iam.user.password-changed', 'iam.user.password-reset-required', 'iam.installation-primary.credentials-recovered',
            'iam.role-session.revoked','iam.role-session.exited','iam.service-role-session.issued',
            'iam.notification-contact.verification-started','iam.notification-contact.verified','iam.authenticator.bound','iam.authenticator.replaced','iam.authenticator.removed',
            'iam.authenticator.recovery-started','iam.authenticator.recovered','iam.recovery-codes.regenerated'
        ) AND submitted_event ? 'iamDecisionId')
        OR (expected_action IN (
            'iam.enterprise.created','iam.enterprise.account-added','iam.enterprise.limit-set',
            'iam.account.created', 'iam.account.disabled', 'iam.account.enabled',
            'iam.account-root.credentials-recovered', 'iam.account.alias-set','iam.security-settings.updated',
            'iam.department.created','iam.department.updated','iam.department.deleted','iam.department.member-assigned',
            'iam.user.created', 'iam.user.updated', 'iam.user.deleted',
            'iam.user.permission-boundary.set','iam.user.permission-boundary.removed',
            'iam.policy.created','iam.policy.updated','iam.policy.deleted','iam.policy-version.created','iam.policy-version.deleted','iam.policy.default-version-set','iam.group.created','iam.group.updated','iam.group.deleted',
            'iam.role.created','iam.role.updated','iam.role.disabled','iam.role.enabled','iam.role.trust-set','iam.role.deleted',
            'iam.role.permission-boundary.set','iam.role.permission-boundary.removed',
            'iam.role-session.issued','iam.role-session.admin-revoked',
            'iam.access-key.created','iam.access-key.enabled','iam.access-key.disabled','iam.access-key.network-restrictions-updated','iam.access-key.deleted',
            'iam.security-report.created','iam.security-report.download-started','iam.access-analyzer.created','iam.access-analyzer.updated',
            'iam.group-membership.created','iam.group-membership.removed',
            'iam.user.status-set', 'iam.user.password-reset',
            'iam.policy-attachment.created', 'iam.policy-attachment.revoked',
            'iam.platform-policy-attachment.created', 'iam.platform-policy-attachment.revoked',
            'iam.principal.created', 'iam.role-binding.put',
            'iam.role-binding.revoked', 'iam.authorization.decided',
            'iam.organization.created', 'iam.account-alias.set',
            'iam.principal.status-set', 'iam.password.reset',
            'iam.tenant.created', 'iam.tenant.disabled', 'iam.tenant.enabled', 'iam.tenant-administrator.recovered'
       ) AND NOT (submitted_event ? 'iamDecisionId'))
       OR (expected_action = 'iam.role-session.exited' AND (
            submitted_event#>>'{actor,type}' IS DISTINCT FROM 'ROLE'
            OR (((submitted_event#>'{actor,roleSession}') ? 'sourceUserId') =
                ((submitted_event#>'{actor,roleSession}') ? 'sourceServicePrincipalId'))
            OR submitted_event#>>'{actor,roleSession,sessionId}' IS DISTINCT FROM submitted_event#>>'{target,id}'))
       OR (expected_action = 'iam.service-role-session.issued'
            AND submitted_event#>>'{actor,type}' IS DISTINCT FROM 'SERVICE_ACCOUNT')
       OR (expected_action = 'iam.authorization.decided'
            AND submitted_event#>>'{target,id}' IS DISTINCT FROM
                submitted_event->>'iamDecisionId') THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE = 'sanitized IAM Audit event is invalid';
    END IF;
    IF expected_action NOT IN ('iam.access-finding.detected','iam.access-finding.resolved')
       AND (submitted_event->>'occurredAt')::timestamptz IS DISTINCT FROM transaction_timestamp() THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE = 'IAM Audit event must use database transaction time';
    END IF;
END
$function$;

CREATE OR REPLACE FUNCTION iam.apply_bootstrap(
    submitted_installation_id text,
    submitted_content_digest text,
    submitted_organization_id text,
    submitted_organization_name text,
    submitted_administrator_id text,
    submitted_login_name text,
    submitted_administrator_name text,
    submitted_password_hash text,
    submitted_services jsonb,
    submitted_audit_event jsonb
)
RETURNS text
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    existing iam.bootstrap_receipts%ROWTYPE;
    effective_now timestamptz(6) := transaction_timestamp();
    service jsonb;
    expected_purposes text[];
    expected_purpose text;
    service_id text;
    lookup_digest text;
    verification_digest text;
    index integer;
BEGIN
    SELECT * INTO existing
      FROM iam.bootstrap_receipts
     WHERE singleton
     FOR UPDATE;
    IF FOUND THEN
        IF existing.installation_id = submitted_installation_id
           AND existing.content_digest = submitted_content_digest THEN
            RETURN 'EQUAL_REPLAY';
        END IF;
        RAISE EXCEPTION USING
            ERRCODE = '23505',
            MESSAGE = 'IAM bootstrap conflicts with installed authority';
    END IF;
    IF submitted_installation_id COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR submitted_organization_id COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR submitted_administrator_id COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR submitted_login_name COLLATE "C" !~ '^[a-z][a-z0-9._-]{2,63}$'
       OR submitted_content_digest COLLATE "C" !~ '^sha256:[0-9a-f]{64}$'
       OR submitted_password_hash NOT LIKE '$matrix-iam-v1$argon2id$v=19$%'
       OR jsonb_typeof(submitted_services) IS DISTINCT FROM 'array' THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'IAM bootstrap input is invalid';
    END IF;
    CASE jsonb_array_length(submitted_services)
        WHEN 3 THEN expected_purposes := ARRAY['IAM', 'PLATFORM', 'AUDIT'];
        WHEN 5 THEN expected_purposes := ARRAY['IAM', 'PLATFORM', 'PAAS', 'AUDIT', 'INSTALLATION_VERIFIER'];
        ELSE RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'IAM bootstrap service inventory is invalid';
    END CASE;
    PERFORM set_config('matrix.iam_tenant_id', submitted_organization_id, true);
    PERFORM iam.assert_audit_event(
        submitted_audit_event,
        submitted_organization_id,
        'iam.bootstrap.applied',
        'INSTALLATION',
        submitted_installation_id,
        'SUCCEEDED'
    );
    INSERT INTO iam.accounts (
        id, display_name, status, resource_version, created_at, updated_at
    ) VALUES (
        submitted_organization_id, submitted_organization_name,
        'ACTIVE', 1, effective_now, effective_now
    );
    INSERT INTO iam.principals (
        tenant_id, id, principal_type, login_name, display_name, status,
        must_change_password, resource_version, created_at, updated_at
    ) VALUES (
        submitted_organization_id, submitted_administrator_id, 'USER',
        submitted_login_name, submitted_administrator_name, 'ACTIVE',
        true, 1, effective_now, effective_now
    );
    INSERT INTO iam.user_credentials (
        tenant_id, principal_id, password_hash, changed_at
    ) VALUES (
        submitted_organization_id, submitted_administrator_id,
        submitted_password_hash, effective_now
    );
    INSERT INTO iam.login_index (login_name, tenant_id, principal_id)
    VALUES (
        submitted_login_name, submitted_organization_id,
        submitted_administrator_id
    );
    INSERT INTO iam.account_roots(account_id,principal_id,login_name)
    VALUES(submitted_organization_id,submitted_administrator_id,submitted_login_name);
    INSERT INTO iam.bootstrap_receipts (
        installation_id, content_digest, organization_id,
        administrator_principal_id, applied_at
    ) VALUES (
        submitted_installation_id, submitted_content_digest,
        submitted_organization_id, submitted_administrator_id, effective_now
    );
    INSERT INTO iam.policy_attachments (
        tenant_id, id, target_id, policy_id, resource_version,
        created_at, updated_at
    ) VALUES (
        submitted_organization_id, 'bootstrap-admin-binding',
        submitted_administrator_id, 'system.account-administrator', 1,
        effective_now, effective_now
    );
    INSERT INTO iam.policy_attachments (
        tenant_id, id, target_id, policy_id, resource_version,
        created_at, updated_at
    ) VALUES (
        submitted_organization_id, 'bootstrap-platform-operator-binding',
        submitted_administrator_id, 'system.platform-operator', 1,
        effective_now, effective_now
    );
    FOR index IN 0..cardinality(expected_purposes) - 1 LOOP
        service := submitted_services->index;
        expected_purpose := expected_purposes[index + 1];
        IF jsonb_typeof(service) <> 'object'
           OR NOT (service ?& ARRAY[
                'purpose', 'principalId', 'lookupDigest', 'verificationDigest'
           ])
           OR (service - ARRAY[
                'purpose', 'principalId', 'lookupDigest', 'verificationDigest'
           ]) <> '{}'::jsonb
           OR service->>'purpose' IS DISTINCT FROM expected_purpose
           OR service->>'principalId' COLLATE "C"
                !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
           OR service->>'lookupDigest' COLLATE "C" !~ '^sha256:[0-9a-f]{64}$'
           OR service->>'verificationDigest' COLLATE "C" !~ '^sha256:[0-9a-f]{64}$'
           OR service->>'lookupDigest' = service->>'verificationDigest' THEN
            RAISE EXCEPTION USING
                ERRCODE = '22023',
                MESSAGE = 'IAM bootstrap service inventory is invalid';
        END IF;
        service_id := service->>'principalId';
        lookup_digest := service->>'lookupDigest';
        verification_digest := service->>'verificationDigest';
        INSERT INTO iam.principals (
            tenant_id, id, principal_type, display_name, status,
            must_change_password, resource_version, created_at, updated_at
        ) VALUES (
            submitted_organization_id, service_id, 'SERVICE_ACCOUNT',
            expected_purpose, 'ACTIVE', false, 1, effective_now, effective_now
        );
        INSERT INTO iam.service_credentials (
            tenant_id, principal_id, purpose, lookup_digest,
            verification_digest, created_at
        ) VALUES (
            submitted_organization_id, service_id, expected_purpose,
            lookup_digest, verification_digest, effective_now
        );
        INSERT INTO iam.service_credential_index (
            lookup_digest, tenant_id, principal_id
        ) VALUES (lookup_digest, submitted_organization_id, service_id);
        IF expected_purpose = 'INSTALLATION_VERIFIER' THEN
            INSERT INTO iam.policy_attachments (
                tenant_id, id, target_id, policy_id, resource_version,
                created_at, updated_at
            ) VALUES (
                submitted_organization_id, 'bootstrap-verifier-binding',
                service_id, 'system.installation-verifier', 1,
                effective_now, effective_now
            );
        END IF;
    END LOOP;
    INSERT INTO iam.audit_outbox (
        tenant_id, event_id, event_document, next_attempt_at,
        created_at, updated_at
    ) VALUES (
        submitted_organization_id, submitted_audit_event->>'eventId',
        submitted_audit_event, effective_now, effective_now, effective_now
    );
    RETURN 'APPLIED';
END
$function$;

-- Release-selected authority expansion. Runtime roles receive no EXECUTE
-- grant. The original four/five-service bootstrap receipts remain unchanged
-- so accepted predecessors can be restored without a compatibility file.
DROP FUNCTION IF EXISTS iam.ensure_platform_service(text, text, text, text, text);
DROP FUNCTION IF EXISTS iam.verify_platform_service(text, text, text, text);

CREATE OR REPLACE FUNCTION iam.ensure_release_service(
    submitted_installation_id text,
    submitted_purpose text,
    submitted_lookup_digest text,
    submitted_verification_digest text,
    submitted_request_digest text
)
RETURNS text
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    receipt iam.bootstrap_receipts%ROWTYPE;
    effective_now timestamptz(6) := transaction_timestamp();
    service_principal_id text;
    service_display_name text;
    request_id text;
    event_id text;
    audit_event jsonb;
BEGIN
    CASE submitted_purpose
        WHEN 'PLATFORM' THEN
            service_principal_id := 'service-platform';
            service_display_name := 'PLATFORM';
        WHEN 'PAAS' THEN
            service_principal_id := 'service-paas';
            service_display_name := 'PAAS';
        WHEN 'DEVOPS' THEN
            service_principal_id := 'service-devops';
            service_display_name := 'DEVOPS';
        ELSE
            RAISE EXCEPTION USING
                ERRCODE = '22023',
                MESSAGE = 'IAM release service enrollment input is invalid';
    END CASE;
    IF submitted_installation_id COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR submitted_lookup_digest COLLATE "C" !~ '^sha256:[0-9a-f]{64}$'
       OR submitted_verification_digest COLLATE "C" !~ '^sha256:[0-9a-f]{64}$'
       OR submitted_request_digest COLLATE "C" !~ '^sha256:[0-9a-f]{64}$'
       OR submitted_lookup_digest = submitted_verification_digest THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE = 'IAM release service enrollment input is invalid';
    END IF;

    SELECT * INTO receipt
      FROM iam.bootstrap_receipts
     WHERE singleton
     FOR UPDATE;
    IF NOT FOUND THEN
        IF EXISTS (
            SELECT 1 FROM iam.service_credential_index AS indexed
             WHERE indexed.lookup_digest = submitted_lookup_digest
                OR indexed.principal_id = service_principal_id
        ) THEN
            RAISE EXCEPTION USING
                ERRCODE = '23505',
                MESSAGE = 'IAM release service conflicts with uninitialized authority';
        END IF;
        RETURN 'UNINITIALIZED';
    END IF;
    IF receipt.installation_id IS DISTINCT FROM submitted_installation_id THEN
        RAISE EXCEPTION USING
            ERRCODE = '23505',
            MESSAGE = 'IAM release service installation conflicts with bootstrap receipt';
    END IF;

    PERFORM set_config('matrix.iam_tenant_id', receipt.organization_id, true);
    -- Combined installations own PAAS through their immutable bootstrap.
    -- Only a standalone authority can admit a separate execution adapter.
    IF submitted_purpose = 'PAAS' AND EXISTS (
        SELECT 1 FROM iam.service_credentials
        WHERE tenant_id = receipt.organization_id AND purpose = 'INSTALLATION_VERIFIER'
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '23505',
            MESSAGE = 'IAM service identity already belongs to bootstrap';
    END IF;
    IF EXISTS (
        SELECT 1
          FROM iam.principals AS principal
          JOIN iam.service_credentials AS credential
            ON credential.tenant_id = principal.tenant_id
           AND credential.principal_id = principal.id
          JOIN iam.service_credential_index AS indexed
            ON indexed.tenant_id = credential.tenant_id
           AND indexed.principal_id = credential.principal_id
           AND indexed.lookup_digest = credential.lookup_digest
         WHERE principal.tenant_id = receipt.organization_id
           AND principal.id = service_principal_id
           AND principal.principal_type = 'SERVICE_ACCOUNT'
           AND principal.login_name IS NULL
           AND principal.display_name = service_display_name
           AND principal.status = 'ACTIVE'
           AND NOT principal.must_change_password
           AND principal.resource_version = 1
           AND credential.purpose = submitted_purpose
           AND credential.lookup_digest = submitted_lookup_digest
           AND credential.verification_digest = submitted_verification_digest
           AND credential.revoked_at IS NULL
    ) THEN
        RETURN 'EQUAL_REPLAY';
    END IF;
    IF EXISTS (
        SELECT 1 FROM iam.principals AS principal
         WHERE principal.tenant_id = receipt.organization_id
           AND principal.id = service_principal_id
    ) OR EXISTS (
        SELECT 1 FROM iam.service_credentials AS credential
         WHERE credential.tenant_id = receipt.organization_id
           AND credential.purpose = submitted_purpose
    ) OR EXISTS (
        SELECT 1 FROM iam.service_credential_index AS indexed
         WHERE indexed.lookup_digest = submitted_lookup_digest
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '23505',
            MESSAGE = 'IAM release service conflicts with installed authority';
    END IF;

    INSERT INTO iam.principals (
        tenant_id, id, principal_type, display_name, status,
        must_change_password, resource_version, created_at, updated_at
    ) VALUES (
        receipt.organization_id, service_principal_id, 'SERVICE_ACCOUNT',
        service_display_name, 'ACTIVE', false, 1, effective_now, effective_now
    );
    INSERT INTO iam.service_credentials (
        tenant_id, principal_id, purpose, lookup_digest,
        verification_digest, created_at
    ) VALUES (
        receipt.organization_id, service_principal_id, submitted_purpose,
        submitted_lookup_digest, submitted_verification_digest, effective_now
    );
    INSERT INTO iam.service_credential_index (
        lookup_digest, tenant_id, principal_id
    ) VALUES (
        submitted_lookup_digest, receipt.organization_id, service_principal_id
    );

    request_id := 'migration-' || lower(submitted_purpose) || '-' ||
        substring(submitted_request_digest FROM 8);
    event_id := 'event-' || request_id;
    audit_event := jsonb_build_object(
        'apiVersion', 'audit.matrix.xiak.com/v1',
        'kind', 'AuditEvent',
        'eventId', event_id,
        'tenantId', receipt.organization_id,
        'actor', jsonb_build_object('type', 'SYSTEM', 'id', 'iam-migration'),
        -- Keep the accepted N-1 action so a failed upgrade can roll back while
        -- the old Audit consumer still drains this durable fact. The fixed
        -- actor and request identity distinguish the authority expansion.
        'action', 'iam.bootstrap.applied',
        'target', jsonb_build_object(
            'kind', 'INSTALLATION', 'id', submitted_installation_id
        ),
        'result', 'SUCCEEDED',
        'requestDigest', submitted_request_digest,
        'requestId', request_id,
        'correlationId', request_id,
        'occurredAt', to_char(
            effective_now AT TIME ZONE 'UTC',
            'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'
        )
    );
    PERFORM iam.assert_audit_event(
        audit_event,
        receipt.organization_id,
        'iam.bootstrap.applied',
        'INSTALLATION',
        submitted_installation_id,
        'SUCCEEDED'
    );
    INSERT INTO iam.audit_outbox (
        tenant_id, event_id, event_document, next_attempt_at,
        created_at, updated_at
    ) VALUES (
        receipt.organization_id, event_id, audit_event, effective_now,
        effective_now, effective_now
    );
    RETURN 'APPLIED';
END
$function$;

CREATE OR REPLACE FUNCTION iam.verify_release_service(
    submitted_installation_id text,
    submitted_purpose text,
    submitted_lookup_digest text,
    submitted_verification_digest text
)
RETURNS text
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    receipt iam.bootstrap_receipts%ROWTYPE;
    service_principal_id text;
    service_display_name text;
BEGIN
    CASE submitted_purpose
        WHEN 'PLATFORM' THEN
            service_principal_id := 'service-platform';
            service_display_name := 'PLATFORM';
        WHEN 'PAAS' THEN
            service_principal_id := 'service-paas';
            service_display_name := 'PAAS';
        WHEN 'DEVOPS' THEN
            service_principal_id := 'service-devops';
            service_display_name := 'DEVOPS';
        ELSE
            RAISE EXCEPTION USING
                ERRCODE = '22023',
                MESSAGE = 'IAM release service verification input is invalid';
    END CASE;
    IF submitted_installation_id COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR submitted_lookup_digest COLLATE "C" !~ '^sha256:[0-9a-f]{64}$'
       OR submitted_verification_digest COLLATE "C" !~ '^sha256:[0-9a-f]{64}$'
       OR submitted_lookup_digest = submitted_verification_digest THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE = 'IAM release service verification input is invalid';
    END IF;
    SELECT * INTO receipt
      FROM iam.bootstrap_receipts
     WHERE singleton;
    IF NOT FOUND THEN
        IF EXISTS (
            SELECT 1 FROM iam.service_credential_index AS indexed
             WHERE indexed.lookup_digest = submitted_lookup_digest
                OR indexed.principal_id = service_principal_id
        ) THEN
            RAISE EXCEPTION USING
                ERRCODE = '23505',
                MESSAGE = 'IAM release service conflicts with uninitialized authority';
        END IF;
        RETURN 'UNINITIALIZED';
    END IF;
    IF receipt.installation_id IS DISTINCT FROM submitted_installation_id THEN
        RAISE EXCEPTION USING
            ERRCODE = '23505',
            MESSAGE = 'IAM release service installation conflicts with bootstrap receipt';
    END IF;
    PERFORM set_config('matrix.iam_tenant_id', receipt.organization_id, true);
    IF NOT EXISTS (
        SELECT 1
          FROM iam.principals AS principal
          JOIN iam.service_credentials AS credential
            ON credential.tenant_id = principal.tenant_id
           AND credential.principal_id = principal.id
          JOIN iam.service_credential_index AS indexed
            ON indexed.tenant_id = credential.tenant_id
           AND indexed.principal_id = credential.principal_id
           AND indexed.lookup_digest = credential.lookup_digest
         WHERE principal.tenant_id = receipt.organization_id
           AND principal.id = service_principal_id
           AND principal.principal_type = 'SERVICE_ACCOUNT'
           AND principal.login_name IS NULL
           AND principal.display_name = service_display_name
           AND principal.status = 'ACTIVE'
           AND NOT principal.must_change_password
           AND principal.resource_version = 1
           AND credential.purpose = submitted_purpose
           AND credential.lookup_digest = submitted_lookup_digest
           AND credential.verification_digest = submitted_verification_digest
           AND credential.revoked_at IS NULL
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '23505',
            MESSAGE = 'IAM release service differs from installed authority';
    END IF;
    RETURN 'READY';
END
$function$;

CREATE OR REPLACE FUNCTION iam.bootstrap_status()
RETURNS TABLE (
    state text,
    installation_id text,
    organization_id text,
    content_digest text,
    applied_at timestamptz
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
BEGIN
    RETURN QUERY
    SELECT 'READY'::text, receipt.installation_id, receipt.organization_id,
           receipt.content_digest, receipt.applied_at
      FROM iam.bootstrap_receipts AS receipt
     WHERE receipt.singleton;
    IF NOT FOUND THEN
        RETURN QUERY SELECT 'UNINITIALIZED'::text, NULL::text, NULL::text,
                            NULL::text, NULL::timestamptz;
    END IF;
END
$function$;

-- Shared private ABI/row-protection verification, valid even before bootstrap.
CREATE OR REPLACE FUNCTION iam.authorization_decision_contract_version()
RETURNS integer LANGUAGE sql IMMUTABLE PARALLEL SAFE
SET search_path=pg_catalog,pg_temp AS $function$
    SELECT 7
$function$;
REVOKE ALL ON FUNCTION iam.authorization_decision_contract_version() FROM PUBLIC,matrix_iam_api,matrix_iam_worker,
    matrix_iam_notification_worker,matrix_iam_credential_recovery,matrix_iam_authentication_recovery,matrix_iam_backup_custody;

CREATE OR REPLACE FUNCTION iam.authorization_decision_contract_ready()
RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $function$
    SELECT iam.authorization_decision_contract_version()=7
           AND EXISTS(SELECT 1 FROM pg_catalog.pg_proc AS version
                WHERE version.oid=to_regprocedure('iam.authorization_decision_contract_version()')
                  AND version.proowner='matrix_iam_owner'::regrole AND NOT version.prosecdef
                  AND version.pronargs=0 AND version.prorettype='integer'::regtype AND NOT version.proretset
                  AND version.provolatile='i' AND version.proparallel='s'
                  AND COALESCE((SELECT count(*)=1 AND bool_and(
                    (SELECT array_agg(parse_ident(btrim(component.name),true) ORDER BY component.position)
                     FROM unnest(string_to_array(substr(config.setting,strpos(config.setting,'=')+1),','))
                       WITH ORDINALITY AS component(name,position))=ARRAY[ARRAY['pg_catalog'],ARRAY['pg_temp']])
                    FROM unnest(version.proconfig) AS config(setting) WHERE split_part(config.setting,'=',1)='search_path'),false)
                  AND NOT EXISTS(SELECT 1 FROM aclexplode(COALESCE(version.proacl,acldefault('f',version.proowner))) permission
                    WHERE permission.grantee<>version.proowner))
           AND EXISTS(SELECT 1 FROM pg_catalog.pg_proc AS tags
                WHERE tags.oid=to_regprocedure('iam.authorization_tags_valid(jsonb)')
                  AND tags.proowner='matrix_iam_owner'::regrole AND NOT tags.prosecdef
                  AND tags.pronargs=1 AND tags.proargtypes=ARRAY['jsonb'::regtype::oid]::oidvector
                  AND tags.prorettype='boolean'::regtype AND NOT tags.proretset
                  AND tags.provolatile='i' AND tags.proparallel='u'
                  AND tags.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
                  AND NOT EXISTS(SELECT 1 FROM aclexplode(COALESCE(tags.proacl,acldefault('f',tags.proowner))) permission
                    WHERE permission.grantee<>tags.proowner))
	       AND to_regprocedure('iam.authorization_request_tags_valid(jsonb)') IS NULL
           AND EXISTS(SELECT 1 FROM pg_catalog.pg_proc writer
                WHERE writer.oid=to_regprocedure('iam.record_authorization_batch(text,text,jsonb,jsonb,jsonb,integer,jsonb,jsonb)')
                  AND writer.proowner='matrix_iam_owner'::regrole AND writer.prosecdef
                  AND writer.provolatile='v' AND writer.proparallel='u' AND NOT writer.proisstrict
                  AND writer.prorettype='void'::regtype AND NOT writer.proretset
                  AND writer.proconfig=ARRAY['search_path=pg_catalog, pg_temp','plan_cache_mode=force_generic_plan']
                  AND has_function_privilege('matrix_iam_api',writer.oid,'EXECUTE')
                  AND NOT EXISTS(SELECT 1 FROM aclexplode(COALESCE(writer.proacl,acldefault('f',writer.proowner))) permission
                      WHERE permission.grantee NOT IN (writer.proowner,'matrix_iam_api'::regrole)))
           AND EXISTS(SELECT 1 FROM pg_catalog.pg_proc AS recorder
                WHERE recorder.oid=to_regprocedure('iam.record_authorization(text,text,jsonb,jsonb,jsonb,jsonb,integer,jsonb,jsonb)')
                  AND recorder.prosecdef AND recorder.proowner='matrix_iam_owner'::regrole
                  AND recorder.proargnames=ARRAY['submitted_tenant_id','submitted_subject_id','input_authorization','submitted_audit_event',
                    'submitted_policy_evidence','submitted_boundary_evidence','input_contract_version','submitted_role_evidence','submitted_key_evidence']
                  AND recorder.pronargs=9 AND recorder.pronargdefaults=0 AND recorder.provariadic=0
                  AND recorder.prorettype='void'::regtype AND NOT recorder.proretset
                  AND recorder.proallargtypes IS NULL AND recorder.proargmodes IS NULL
                  AND recorder.provolatile='v' AND recorder.proparallel='u' AND NOT recorder.proisstrict AND NOT recorder.proleakproof)
           AND to_regprocedure('iam.record_authorization(text,text,jsonb,jsonb,jsonb,jsonb,integer)') IS NULL
           AND to_regprocedure('iam.record_authorization(text,text,jsonb,jsonb,jsonb,jsonb,integer,jsonb)') IS NULL
           AND to_regprocedure('iam.record_authorization(text,text,jsonb,jsonb,jsonb,jsonb)') IS NULL
           AND (SELECT count(*) FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
                WHERE n.nspname='iam' AND p.proname='record_authorization')=1
           AND NOT EXISTS(SELECT 1 FROM (VALUES
                ('contract_version','integer'::regtype,true),('profile_product','text'::regtype,false),
                ('profile_revision','bigint'::regtype,false),('profile_content_digest','text'::regtype,false),
                ('resource_mode','text'::regtype,false),('collection_usage','text'::regtype,false),
                ('principal_id','text'::regtype,false),('subject_type','text'::regtype,false),('role_id','text'::regtype,false),
                ('source_principal_id','text'::regtype,false),('source_service_account_id','text'::regtype,false),
                ('source_service_principal_id','text'::regtype,false),('role_evidence','jsonb'::regtype,false),('access_key_id','text'::regtype,false)) expected(name,type_oid,required)
                LEFT JOIN pg_catalog.pg_attribute a ON a.attrelid='iam.authorization_decisions'::regclass AND a.attname=expected.name AND NOT a.attisdropped
                WHERE a.attnum IS NULL OR a.atttypid<>expected.type_oid OR a.attnotnull<>expected.required OR a.atthasdef)
           AND EXISTS(SELECT 1 FROM pg_catalog.pg_constraint c WHERE c.conrelid='iam.authorization_decisions'::regclass
                AND c.conname='authorization_decision_contract_valid' AND c.contype='c' AND c.convalidated)
           AND EXISTS(SELECT 1 FROM pg_catalog.pg_constraint c WHERE c.conrelid='iam.authorization_decisions'::regclass
                AND c.conname='authorization_decisions_profile_fk' AND c.contype='f'
                AND c.confrelid='iam.authorization_profiles'::regclass AND c.convalidated AND NOT c.condeferrable
                AND c.confupdtype='a' AND c.confdeltype='a' AND c.confmatchtype='s'
                AND ARRAY(SELECT a.attname::text FROM unnest(c.conkey) WITH ORDINALITY k(number,position)
                  JOIN pg_catalog.pg_attribute a ON a.attrelid=c.conrelid AND a.attnum=k.number ORDER BY k.position)=ARRAY['profile_product','profile_revision']
                AND ARRAY(SELECT a.attname::text FROM unnest(c.confkey) WITH ORDINALITY k(number,position)
                  JOIN pg_catalog.pg_attribute a ON a.attrelid=c.confrelid AND a.attnum=k.number ORDER BY k.position)=ARRAY['product','revision'])
           AND EXISTS(SELECT 1 FROM pg_catalog.pg_trigger t WHERE t.tgrelid='iam.authorization_decisions'::regclass
                AND t.tgname='authorization_decision_profile_is_bound' AND t.tgtype=4 AND t.tgenabled='A' AND NOT t.tgisinternal
                AND t.tgnewtable='inserted_decisions' AND t.tgqual IS NULL AND t.tgnargs=0
                AND t.tgfoid=to_regprocedure('iam.guard_authorization_decision_profile()'))
           AND EXISTS(SELECT 1 FROM pg_catalog.pg_proc p WHERE p.oid=to_regprocedure('iam.guard_authorization_decision_profile()')
                AND p.proowner='matrix_iam_owner'::regrole AND NOT p.prosecdef AND p.pronargs=0
                AND p.prorettype='trigger'::regtype AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
                AND NOT EXISTS(SELECT 1 FROM aclexplode(COALESCE(p.proacl,acldefault('f',p.proowner))) permission WHERE permission.grantee<>p.proowner))
           AND NOT EXISTS(SELECT 1 FROM (VALUES
                ('authorization_decisions_principal_fk','iam.principals',ARRAY['tenant_id','principal_id']),
                ('authorization_decisions_source_principal_fk','iam.principals',ARRAY['tenant_id','source_principal_id']),
                ('authorization_decisions_source_service_principal_fk','iam.principals',ARRAY['source_service_account_id','source_service_principal_id']),
                ('authorization_decisions_role_fk','iam.roles',ARRAY['tenant_id','role_id'])) expected(name,target_table,source_columns)
                WHERE NOT EXISTS(SELECT 1 FROM pg_catalog.pg_constraint c WHERE c.conrelid='iam.authorization_decisions'::regclass
                  AND c.conname=expected.name AND c.contype='f' AND c.confrelid=to_regclass(expected.target_table)
                  AND c.convalidated AND NOT c.condeferrable AND c.confupdtype='a' AND c.confdeltype='a' AND c.confmatchtype='s'
                  AND ARRAY(SELECT a.attname::text FROM unnest(c.conkey) WITH ORDINALITY k(number,position)
                    JOIN pg_catalog.pg_attribute a ON a.attrelid=c.conrelid AND a.attnum=k.number ORDER BY k.position)=expected.source_columns
                  AND ARRAY(SELECT a.attname::text FROM unnest(c.confkey) WITH ORDINALITY k(number,position)
                    JOIN pg_catalog.pg_attribute a ON a.attrelid=c.confrelid AND a.attnum=k.number ORDER BY k.position)=ARRAY['tenant_id','id']))
           AND EXISTS(SELECT 1 FROM pg_catalog.pg_proc evidence
                WHERE evidence.oid=to_regprocedure('iam.read_audit_evidence(text,text,text,text,jsonb)')
                  AND evidence.prosecdef AND evidence.proowner='matrix_iam_owner'::regrole AND evidence.proretset
                  AND cardinality(evidence.proallargtypes)=10
                  AND evidence.proallargtypes[6:10]=ARRAY['text'::regtype::oid,'jsonb'::regtype::oid,'jsonb'::regtype::oid,'text'::regtype::oid,'integer'::regtype::oid]
                  AND evidence.proargnames[6:10]=ARRAY['installation_id','event_document','decision_document','verifier_principal_id','decision_contract_version'])
           AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_proc p CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl,acldefault('f',p.proowner))) permission
                WHERE p.oid IN (to_regprocedure('iam.record_authorization(text,text,jsonb,jsonb,jsonb,jsonb,integer,jsonb,jsonb)'),to_regprocedure('iam.read_audit_evidence(text,text,text,text,jsonb)'))
                  AND (permission.grantee NOT IN (p.proowner,'matrix_iam_api'::regrole)
                    OR (permission.grantee='matrix_iam_api'::regrole AND (permission.is_grantable OR permission.privilege_type<>'EXECUTE'))))
           AND has_function_privilege('matrix_iam_api','iam.record_authorization(text,text,jsonb,jsonb,jsonb,jsonb,integer,jsonb,jsonb)','EXECUTE')
           AND has_function_privilege('matrix_iam_api','iam.read_audit_evidence(text,text,text,text,jsonb)','EXECUTE')
           AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_proc p
                WHERE p.oid IN (to_regprocedure('iam.record_authorization(text,text,jsonb,jsonb,jsonb,jsonb,integer,jsonb,jsonb)'),to_regprocedure('iam.read_audit_evidence(text,text,text,text,jsonb)'))
                  AND NOT COALESCE((SELECT count(*)=1 AND bool_and(
                    (SELECT array_agg(parse_ident(btrim(component.name),true) ORDER BY component.position)
                     FROM unnest(string_to_array(substr(config.setting,strpos(config.setting,'=')+1),','))
                       WITH ORDINALITY AS component(name,position))=ARRAY[ARRAY['pg_catalog'],ARRAY['pg_temp']])
                    FROM unnest(p.proconfig) AS config(setting) WHERE split_part(config.setting,'=',1)='search_path'),false))
           AND to_regprocedure('iam.assert_allowed_decision(text,text,text,text,text,text)') IS NULL
           AND to_regprocedure('iam.assert_allowed_decision(text,text,text,text,text,text,text,text)') IS NOT NULL
           AND (SELECT count(*) FROM pg_catalog.pg_trigger protection WHERE protection.tgrelid='iam.authorization_decisions'::regclass
                AND protection.tgname IN ('authorization_decisions_are_immutable','authorization_decisions_cannot_be_truncated')
                AND protection.tgenabled='A' AND NOT protection.tgisinternal AND protection.tgfoid=to_regprocedure('iam.reject_policy_history_change()'))=2
$function$;

-- This private check is shared by migration verification and live readiness.
-- A matching schema number alone does not prove the callable session ABI.
CREATE OR REPLACE FUNCTION iam.policy_attachment_contract_ready()
RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $function$
    SELECT (SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
        WHERE n.nspname='iam' AND p.proname IN ('create_policy_attachment','revoke_policy_attachment'))=2
      AND EXISTS(SELECT 1 FROM pg_attribute attribute
        WHERE attribute.attrelid='iam.policy_attachments'::regclass AND NOT attribute.attisdropped
          AND attribute.attname='delegation_ceiling_policy_id' AND attribute.atttypid='text'::regtype
          AND NOT attribute.attnotnull AND NOT attribute.atthasdef)
      AND EXISTS(SELECT 1 FROM pg_constraint constraint_value
        WHERE constraint_value.conrelid='iam.policy_attachments'::regclass
          AND constraint_value.conname='policy_attachments_delegation_ceiling_fk'
          AND constraint_value.contype='f' AND constraint_value.convalidated)
      AND EXISTS(SELECT 1 FROM pg_attribute attribute
        WHERE attribute.attrelid=to_regclass('iam.groups') AND NOT attribute.attisdropped
          AND attribute.attname='authorization_generation' AND attribute.atttypid='bigint'::regtype
          AND attribute.attnotnull AND NOT attribute.atthasdef)
      AND EXISTS(SELECT 1 FROM pg_constraint constraint_value
        WHERE constraint_value.conrelid=to_regclass('iam.groups')
          AND constraint_value.conname='groups_values_valid'
          AND constraint_value.contype='c' AND constraint_value.convalidated)
      AND EXISTS(SELECT 1 FROM pg_proc function_value
        WHERE function_value.oid=to_regprocedure('iam.bump_group_authorization_generation(text,text)')
          AND function_value.proowner='matrix_iam_owner'::regrole AND NOT function_value.prosecdef
          AND function_value.provolatile='v' AND function_value.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
          AND NOT EXISTS(SELECT 1 FROM aclexplode(COALESCE(function_value.proacl,acldefault('f',function_value.proowner))) privilege
            WHERE privilege.grantee<>function_value.proowner))
      AND NOT EXISTS(SELECT 1 FROM (VALUES
        ('iam.create_policy_attachment(text,text,text,text,text,bigint,text,text,jsonb,text)',10,false,'jsonb'::regtype),
        ('iam.revoke_policy_attachment(text,text,bigint,text,text,jsonb,text)',7,true,'record'::regtype)
        ) expected(signature,arguments,returns_set,result_type)
        LEFT JOIN pg_proc p ON p.oid=to_regprocedure(expected.signature)
        WHERE p.oid IS NULL OR NOT p.prosecdef OR p.proowner<>'matrix_iam_owner'::regrole
          OR p.pronargs<>expected.arguments OR p.pronargdefaults<>0 OR p.provariadic<>0
          OR p.provolatile<>'v' OR p.proparallel<>'u' OR p.proisstrict OR p.proleakproof
          OR p.proargnames[expected.arguments] IS DISTINCT FROM 'actor_session_id'
          OR p.proretset<>expected.returns_set OR p.prorettype<>expected.result_type
          OR (NOT expected.returns_set AND (p.proallargtypes IS NOT NULL OR p.proargmodes IS NOT NULL))
          OR (expected.returns_set AND (cardinality(p.proallargtypes) IS DISTINCT FROM 10
            OR cardinality(p.proargnames) IS DISTINCT FROM 10 OR cardinality(p.proargmodes) IS DISTINCT FROM 10
            OR p.proargnames[8:10] IS DISTINCT FROM ARRAY['resource_version','revoked_at','applied']
            OR p.proallargtypes[8:10] IS DISTINCT FROM ARRAY['bigint'::regtype::oid,'timestamptz'::regtype::oid,'boolean'::regtype::oid]
            OR p.proargmodes[8:10] IS DISTINCT FROM ARRAY['t','t','t']::"char"[]))
          OR NOT has_function_privilege('matrix_iam_api',p.oid,'EXECUTE')
          OR EXISTS(SELECT 1 FROM aclexplode(COALESCE(p.proacl,acldefault('f',p.proowner))) permission
            WHERE permission.grantee NOT IN (p.proowner,'matrix_iam_api'::regrole)
              OR (permission.grantee='matrix_iam_api'::regrole AND permission.is_grantable))
          OR NOT COALESCE((SELECT count(*)=1 AND bool_and(
            (SELECT array_agg(parse_ident(btrim(component.name),true) ORDER BY component.position)
             FROM unnest(string_to_array(substr(config.setting,strpos(config.setting,'=')+1),','))
               WITH ORDINALITY AS component(name,position))=ARRAY[ARRAY['pg_catalog'],ARRAY['pg_temp']])
            FROM unnest(p.proconfig) AS config(setting) WHERE split_part(config.setting,'=',1)='search_path'),false))
$function$;

CREATE OR REPLACE FUNCTION iam.readiness()
RETURNS TABLE (ready boolean, schema_version bigint, checked_at timestamptz)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
BEGIN
    PERFORM set_config('matrix.iam_dispatcher', 'trusted', true);
    RETURN QUERY
    SELECT EXISTS (
               SELECT 1 FROM iam.bootstrap_receipts AS receipt
                WHERE receipt.singleton
           ) AND to_regprocedure('iam.read_audit_evidence(text,text,text,text,jsonb)') IS NOT NULL
           AND to_regprocedure('iam.current_authorization_profiles()') IS NOT NULL
           AND to_regprocedure('iam.lookup_authorization_profile(text,bigint,text)') IS NOT NULL
           AND EXISTS(SELECT 1 FROM iam.authorization_profile_heads)
           AND (SELECT count(*) FROM pg_catalog.pg_proc p
                WHERE p.oid IN (to_regprocedure('iam.resource_kind_for_action(text)'),to_regprocedure('iam.is_platform_action(text)'))
                  AND p.provolatile='s' AND p.proparallel='u' AND NOT p.prosecdef AND NOT p.proretset AND p.proowner='matrix_iam_owner'::regrole
                  AND NOT has_function_privilege('public',p.oid,'EXECUTE')
                  AND NOT has_function_privilege('matrix_iam_api',p.oid,'EXECUTE')
                  AND NOT has_function_privilege('matrix_iam_worker',p.oid,'EXECUTE')
                  AND NOT has_function_privilege('matrix_iam_credential_recovery',p.oid,'EXECUTE'))=2
           AND to_regclass('iam.role_bindings') IS NULL
           AND (SELECT count(*) FROM pg_catalog.pg_class AS group_table
                WHERE group_table.oid IN (to_regclass('iam.groups'),to_regclass('iam.group_memberships'))
                  AND group_table.relrowsecurity AND group_table.relforcerowsecurity
                  AND group_table.relowner='matrix_iam_owner'::regrole)=2
           AND EXISTS(SELECT 1 FROM pg_catalog.pg_attribute WHERE attrelid='iam.policy_attachments'::regclass
                AND attname='target_id' AND atttypid='text'::regtype AND attnotnull AND NOT attisdropped)
           AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_attribute WHERE attrelid='iam.policy_attachments'::regclass
                AND attname='principal_id' AND NOT attisdropped)
           AND iam.policy_attachment_contract_ready()
           AND iam.role_contract_ready()
           AND iam.access_key_contract_ready()
           AND iam.login_session_contract_ready()
           AND iam.account_security_settings_contract_ready()
           AND to_regprocedure('iam.create_group(text,text,text,text,text,text,jsonb)') IS NOT NULL
           AND (SELECT count(*) FROM pg_catalog.pg_proc AS policy_entry
                WHERE policy_entry.oid IN (to_regprocedure('iam.read_policy(text,text,text,text)'),
                    to_regprocedure('iam.create_policy(text,text,text,text,text,text,text,text,jsonb,integer,text)'),
                    to_regprocedure('iam.list_policy_versions(text,text,text,text)'),
                    to_regprocedure('iam.read_policy_version(text,text,text,text,text)'),
                    to_regprocedure('iam.create_policy_version(text,text,text,text,bigint,text,text,text,jsonb,integer,text)'),
                    to_regprocedure('iam.set_default_policy_version(text,text,text,text,bigint,text,jsonb,text)'),
                    to_regprocedure('iam.update_policy(text,text,text,text,bigint,text,jsonb,text)'),
                    to_regprocedure('iam.delete_policy(text,text,text,text,bigint,jsonb,text)'),
                    to_regprocedure('iam.delete_policy_version(text,text,text,text,text,bigint,jsonb,text)'))
                  AND policy_entry.prorettype='jsonb'::regtype AND NOT policy_entry.proretset
                  AND policy_entry.prosecdef AND policy_entry.proowner='matrix_iam_owner'::regrole)=9
           AND EXISTS(SELECT 1 FROM pg_catalog.pg_attribute WHERE attrelid='iam.policy_versions'::regclass
                AND attname='retired_at' AND atttypid='timestamptz'::regtype AND NOT attnotnull AND NOT attisdropped)
           AND EXISTS(SELECT 1 FROM pg_catalog.pg_trigger WHERE tgrelid='iam.policy_versions'::regclass
                AND tgname='policy_versions_are_immutable' AND tgenabled='A'
                AND tgfoid=to_regprocedure('iam.guard_policy_version_change()'))
           AND to_regprocedure('iam.create_group_membership(text,text,text,text,text,text,jsonb)') IS NOT NULL
           AND EXISTS(SELECT 1 FROM pg_catalog.pg_proc AS removal
                WHERE removal.oid=to_regprocedure('iam.remove_group_membership(text,text,text,text,text,bigint,jsonb)')
                  AND removal.prosecdef AND removal.proowner='matrix_iam_owner'::regrole AND removal.proretset
                  AND removal.proargnames[8:9]=ARRAY['membership','applied']
                  AND removal.proallargtypes[8:9]=ARRAY['jsonb'::regtype::oid,'boolean'::regtype::oid])
           AND to_regprocedure('iam.record_authorization(text,text,jsonb,jsonb)') IS NULL
           AND EXISTS(SELECT 1 FROM pg_catalog.pg_proc AS directory
                WHERE directory.oid=to_regprocedure('iam.list_policies(text,text,text,text)')
                  AND directory.prorettype='jsonb'::regtype AND NOT directory.proretset
                  AND directory.prosecdef AND directory.proowner='matrix_iam_owner'::regrole)
           AND iam.authorization_decision_contract_ready()
           AND iam.policy_version_contract_ready()
           AND iam.policy_default_version_contract_ready()
           AND iam.policy_version_retirement_contract_ready()
           AND iam.policy_metadata_update_contract_ready()
           AND iam.policy_deletion_contract_ready()
           AND EXISTS(SELECT 1 FROM pg_catalog.pg_proc AS lookup
                WHERE lookup.oid=to_regprocedure('iam.lookup_session(text)')
                  AND cardinality(lookup.proallargtypes)=25 AND lookup.proargnames[23:25]=ARRAY['policies','boundary','credential_generation']
                  AND lookup.proallargtypes[23:25]=ARRAY['jsonb'::regtype::oid,'jsonb'::regtype::oid,'bigint'::regtype::oid])
           AND EXISTS(SELECT 1 FROM pg_catalog.pg_attribute AS evidence
                WHERE evidence.attrelid='iam.authorization_decisions'::regclass AND evidence.attname='policy_evidence'
                  AND evidence.atttypid='jsonb'::regtype AND NOT evidence.attisdropped)
           AND EXISTS(SELECT 1 FROM pg_catalog.pg_attribute AS evidence
                WHERE evidence.attrelid='iam.authorization_decisions'::regclass AND evidence.attname='boundary_evidence'
                  AND evidence.atttypid='jsonb'::regtype AND NOT evidence.attisdropped)
           AND EXISTS(SELECT 1 FROM pg_catalog.pg_class AS boundary_table
                WHERE boundary_table.oid=to_regclass('iam.user_permission_boundaries')
                  AND boundary_table.relrowsecurity AND boundary_table.relforcerowsecurity
                  AND boundary_table.relowner='matrix_iam_owner'::regrole)
           AND (SELECT count(*) FROM pg_catalog.pg_proc AS boundary_entry
                WHERE boundary_entry.oid IN (
                    to_regprocedure('iam.read_user_permission_boundary(text,text,text,text)'),
                    to_regprocedure('iam.change_user_permission_boundary(text,text,text,text,bigint,text,bigint,text,jsonb,text)'))
                  AND boundary_entry.prorettype='jsonb'::regtype AND NOT boundary_entry.proretset
                  AND boundary_entry.prosecdef AND boundary_entry.proowner='matrix_iam_owner'::regrole)=2
           AND (SELECT count(*) FROM pg_catalog.pg_class AS policy_table
                WHERE policy_table.oid IN (to_regclass('iam.policies'),to_regclass('iam.policy_versions'),to_regclass('iam.policy_attachments'),
                    to_regclass('iam.policy_default_version_changes'))
                   AND policy_table.relrowsecurity AND policy_table.relforcerowsecurity
                   AND policy_table.relowner='matrix_iam_owner'::regrole)=4
           AND (SELECT count(*) FROM pg_catalog.pg_trigger AS protection
                WHERE protection.tgrelid='iam.authorization_decisions'::regclass
                  AND protection.tgname IN ('authorization_decisions_are_immutable','authorization_decisions_cannot_be_truncated')
                  AND NOT protection.tgisinternal AND protection.tgenabled='A')=2
            AND to_regprocedure('iam.set_account_status(text,text,text,text,text,bigint,jsonb)') IS NOT NULL
            AND iam.root_password_recovery_contract_ready()
            AND to_regprocedure('iam.read_user(text,text,text,text)') IS NOT NULL
            AND to_regprocedure('iam.update_user(text,text,text,text,text,bigint,jsonb)') IS NOT NULL
            AND to_regprocedure('iam.delete_user(text,text,text,text,bigint,text,jsonb)') IS NOT NULL
            AND EXISTS(SELECT 1 FROM pg_catalog.pg_proc AS snapshot
                WHERE snapshot.oid=to_regprocedure('iam.account_management_snapshot(text)')
                  AND snapshot.prorettype='jsonb'::regtype AND NOT snapshot.proretset
                  AND NOT snapshot.prosecdef AND snapshot.proowner='matrix_iam_owner'::regrole)
            AND to_regprocedure('iam.set_organization_status(text,text,text,text,text,bigint,jsonb)') IS NULL
            AND to_regprocedure('iam.recover_organization_administrator(text,text,text,text,text,bigint,text,text,jsonb)') IS NULL
           AND iam.password_attempt_contract_ready()
           AND iam.password_history_contract_ready()
           AND iam.user_password_reset_contract_ready()
           AND iam.totp_custody_contract_ready()
           AND iam.totp_backup_custody_contract_ready()
           AND iam.totp_authentication_contract_ready()
           AND iam.notification_contract_ready()
           AND iam.authentication_recovery_contract_ready()
           AND to_regprocedure('iam.change_password(text,text,text,text,jsonb)') IS NULL
           AND iam.local_credential_recovery_contract_ready()
           AND EXISTS (SELECT 1 FROM pg_catalog.pg_class AS receipt
                WHERE receipt.oid=to_regclass('iam.local_credential_recoveries')
                  AND receipt.relrowsecurity AND receipt.relforcerowsecurity
                  AND receipt.relowner='matrix_iam_owner'::regrole)
           AND (SELECT count(*) FROM pg_catalog.pg_trigger AS protection
                WHERE protection.tgrelid=to_regclass('iam.local_credential_recoveries')
                  AND protection.tgname IN ('local_recovery_receipts_are_immutable','local_recovery_receipts_cannot_be_truncated')
                  AND NOT protection.tgisinternal AND protection.tgenabled='A') = 2
           AND EXISTS (
               SELECT 1 FROM pg_catalog.pg_attribute AS column_definition
                WHERE column_definition.attrelid = 'iam.sessions'::regclass
                  AND column_definition.attname = 'credential_version'
                  AND column_definition.atttypid = 'bigint'::regtype
                  AND NOT column_definition.attisdropped
           )
           AND EXISTS (
               SELECT 1 FROM pg_catalog.pg_attribute AS column_definition
                WHERE column_definition.attrelid = 'iam.user_credentials'::regclass
                  AND column_definition.attname = 'credential_version'
                  AND column_definition.atttypid = 'bigint'::regtype
                  AND column_definition.attnotnull
                  AND NOT column_definition.attisdropped
           )
           AND EXISTS (
               SELECT 1 FROM pg_catalog.pg_attribute AS column_definition
                WHERE column_definition.attrelid = 'iam.principals'::regclass
                  AND column_definition.attname = 'deleted_at'
                  AND column_definition.atttypid = 'timestamptz'::regtype
                  AND NOT column_definition.attnotnull
                  AND NOT column_definition.attisdropped
           )
           AND EXISTS (
               SELECT 1 FROM pg_catalog.pg_proc AS claim
                WHERE claim.oid = to_regprocedure('iam.claim_audit_event(text,integer)')
                  AND claim.proallargtypes = ARRAY['text'::regtype::oid, 'integer'::regtype::oid,
                      'text'::regtype::oid, 'text'::regtype::oid, 'jsonb'::regtype::oid,
                      'integer'::regtype::oid, 'bigint'::regtype::oid, 'timestamptz'::regtype::oid, 'text'::regtype::oid]
                  AND claim.proargnames[3:9] = ARRAY['tenant_id','event_id','event_document','attempts',
                      'fencing_token','lease_expires_at','installation_id']
                  AND claim.proargmodes[3:9] = ARRAY['t','t','t','t','t','t','t']::"char"[]
           )
           AND NOT EXISTS (
               SELECT 1 FROM iam.audit_outbox AS outbox
                WHERE outbox.status = 'DEAD_LETTER' OR outbox.attempts >= 100
           ),
           53::bigint,
           transaction_timestamp();
END
$function$;

-- Current projections come from the registered source declaration, never a
-- second CASE catalog. Callers hold current_authorization_profiles() locks for
-- the transaction; historical proof uses exact archive references separately.
-- Kind and scope must come from the same selected declaration. Scalar
-- selection also rejects duplicate action declarations. The recorder
-- additionally binds the exact reference while holding the head locks.
CREATE OR REPLACE FUNCTION iam.current_authorization_action(submitted_action text, expected_profile jsonb)
RETURNS jsonb LANGUAGE plpgsql STABLE PARALLEL UNSAFE
SET search_path = pg_catalog, pg_temp SET plan_cache_mode = force_generic_plan AS $function$
BEGIN
    RETURN (SELECT action
        FROM iam.authorization_profile_heads head
        JOIN iam.authorization_profiles archive ON archive.product=head.product AND archive.revision=head.revision
        CROSS JOIN LATERAL jsonb_array_elements(archive.declared_actions) action
        WHERE head.product=split_part(submitted_action,'.',1)
          AND action->>'action'=submitted_action
          AND (expected_profile IS NULL OR expected_profile=jsonb_build_object(
              'product',archive.product,'revision',archive.revision,'contentDigest',archive.content_digest)));
END
$function$;

CREATE OR REPLACE FUNCTION iam.resource_kind_for_action(submitted_action text)
RETURNS text LANGUAGE plpgsql STABLE PARALLEL UNSAFE
SET search_path = pg_catalog, pg_temp AS $function$
BEGIN
    RETURN iam.current_authorization_action(submitted_action,NULL)->>'resourceKind';
END
$function$;

CREATE OR REPLACE FUNCTION iam.is_platform_action(submitted_action text)
RETURNS boolean LANGUAGE plpgsql STABLE PARALLEL UNSAFE
SET search_path = pg_catalog, pg_temp AS $function$
DECLARE scope_name text := iam.current_authorization_action(submitted_action,NULL)->>'scope';
BEGIN
    RETURN CASE WHEN scope_name IN ('TENANT','INSTALLATION','INSTALLATION_PROBE')
                THEN scope_name='INSTALLATION' END;
END
$function$;

CREATE OR REPLACE FUNCTION iam.lookup_login(submitted_login_name text)
RETURNS TABLE (
    tenant_id text,
    principal_id text,
    password_hash text,
    organization_status text,
    principal_status text,
    must_change_password boolean
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    indexed iam.login_index%ROWTYPE;
BEGIN
    SELECT * INTO indexed
      FROM iam.login_index
     WHERE login_name = submitted_login_name;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    PERFORM set_config('matrix.iam_tenant_id', indexed.tenant_id, true);
    RETURN QUERY
    SELECT organization.id, principal.id, credential.password_hash,
           organization.status, principal.status,
           principal.must_change_password
      FROM iam.accounts AS organization
      JOIN iam.principals AS principal
        ON principal.tenant_id = organization.id
       AND principal.id = indexed.principal_id
      JOIN iam.user_credentials AS credential
        ON credential.tenant_id = principal.tenant_id
       AND credential.principal_id = principal.id
     WHERE organization.id = indexed.tenant_id
       AND principal.login_name = submitted_login_name;
END
$function$;

-- The resolver above is internal. The only runtime path to a password hash
-- reserves durable work before returning it. The two input shapes are closed:
-- login realm, or a currently authenticated same-user Session for recheck.
DROP FUNCTION IF EXISTS iam.reserve_password_attempt(text,text,text,text,text);
DROP FUNCTION IF EXISTS iam.reserve_password_attempt(text,text,text,text,text,text,text);
CREATE OR REPLACE FUNCTION iam.reserve_password_attempt(
    submitted_login_name text, submitted_tenant_id text, submitted_principal_id text,
    submitted_session_id text, submitted_attempt_id text, submitted_purpose text, submitted_intent_digest text
)
RETURNS TABLE (tenant_id text, principal_id text, password_hash text, must_change_password boolean,
    credential_generation bigint, attempt_sequence bigint, expires_at timestamptz, password_history text[], history_digest text,
    password_settings jsonb, settings_version bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $function$
DECLARE
    account_id text; user_id text; account_version bigint;
    subject iam.principals%ROWTYPE; credential iam.user_credentials%ROWTYPE;
    caller iam.sessions%ROWTYPE; budget iam.password_attempts%ROWTYPE; recovery_floor record;
    effective_now timestamptz(6); next_sequence bigint; used integer; window_start timestamptz;
BEGIN
    IF COALESCE(submitted_attempt_id,'') COLLATE "C" !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$' THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='password attempt is invalid';
    END IF;
    IF submitted_purpose IS NULL OR NOT (
        (submitted_purpose='LOGIN' AND submitted_login_name IS NOT NULL AND submitted_intent_digest IS NULL)
        OR (submitted_purpose='PASSWORD_CHANGE' AND submitted_login_name IS NULL AND submitted_intent_digest IS NULL)
        OR (submitted_purpose IN ('NOTIFICATION_CONTACT_VERIFY','TOTP_ENROLLMENT','STEP_UP') AND submitted_login_name IS NULL
            AND submitted_intent_digest IS NOT NULL AND submitted_intent_digest ~ '^sha256:[0-9a-f]{64}$')) THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='password attempt purpose is invalid';
    END IF;
    IF submitted_login_name IS NOT NULL THEN
        IF submitted_tenant_id IS NOT NULL OR submitted_principal_id IS NOT NULL OR submitted_session_id IS NOT NULL THEN
            RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='password attempt purpose is invalid';
        END IF;
        SELECT r.tenant_id,r.principal_id INTO account_id,user_id FROM iam.lookup_login(submitted_login_name) r;
        IF NOT FOUND THEN RETURN; END IF;
    ELSE
        IF COALESCE(submitted_tenant_id,'') COLLATE "C" !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
            OR COALESCE(submitted_principal_id,'') COLLATE "C" !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
            OR COALESCE(submitted_session_id,'') COLLATE "C" !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$' THEN
            RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='password attempt subject is invalid';
        END IF;
        account_id:=submitted_tenant_id; user_id:=submitted_principal_id;
    END IF;
    PERFORM set_config('matrix.iam_tenant_id',account_id,true);
    SELECT a.resource_version INTO account_version FROM iam.accounts a WHERE a.id=account_id AND a.status='ACTIVE' FOR SHARE;
    IF NOT FOUND THEN RETURN; END IF;
    SELECT * INTO subject FROM iam.principals p WHERE p.tenant_id=account_id AND p.id=user_id
        AND p.principal_type='USER' AND p.status='ACTIVE' AND p.deleted_at IS NULL FOR UPDATE;
    IF NOT FOUND THEN RETURN; END IF;
    IF submitted_purpose IN ('NOTIFICATION_CONTACT_VERIFY','TOTP_ENROLLMENT','STEP_UP') AND subject.must_change_password THEN RETURN; END IF;
    SELECT * INTO credential FROM iam.user_credentials c WHERE c.tenant_id=account_id AND c.principal_id=user_id FOR UPDATE;
    IF NOT FOUND THEN RETURN; END IF;
    IF submitted_purpose='PASSWORD_CHANGE' AND NOT iam.valid_password_history(credential.password_history,
        credential.password_history_digest,credential.credential_version,credential.password_changed_at) THEN
        RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='password history is unavailable';
    END IF;
    IF submitted_session_id IS NOT NULL THEN
        SELECT * INTO caller FROM iam.sessions s WHERE s.tenant_id=account_id AND s.principal_id=user_id
            AND s.id=submitted_session_id FOR UPDATE;
        IF NOT FOUND OR caller.status<>'ACTIVE' OR caller.revoked_at IS NOT NULL
            OR caller.credential_version IS DISTINCT FROM credential.credential_version
            OR NOT iam.session_mfa_eligible(account_id,user_id,submitted_session_id) THEN RETURN; END IF;
    END IF;
    SELECT * INTO budget FROM iam.password_attempts b WHERE b.tenant_id=account_id AND b.principal_id=user_id FOR UPDATE;
    SELECT * INTO recovery_floor FROM iam.authentication_recovery_attempt_floors f WHERE f.tenant_id=account_id AND f.user_id=subject.id;
    effective_now:=clock_timestamp();
    IF submitted_session_id IS NOT NULL AND (caller.expires_at<=effective_now
        OR caller.last_activity_at IS NULL OR caller.idle_timeout_seconds IS NULL
        OR caller.last_activity_at+make_interval(secs=>caller.idle_timeout_seconds)<=effective_now) THEN RETURN; END IF;
    IF budget.credential_version=credential.credential_version THEN
        -- Neither a fresh purpose, caller request ID nor another replica refunds
        -- a reservation. A crashed verifier costs an attempt until window expiry.
        IF budget.state='RESERVED' AND budget.expires_at>effective_now THEN RETURN; END IF;
        IF budget.state='RESERVED' THEN
            UPDATE iam.password_attempts b SET state='ABANDONED',completed_at=effective_now
                WHERE b.tenant_id=account_id AND b.principal_id=user_id;
        END IF;
        IF budget.window_started_at+interval '60 seconds'>effective_now
          AND NOT COALESCE(recovery_floor.password_generation=credential.credential_version
            AND recovery_floor.password_sequence>=budget.attempt_sequence,false) THEN
            IF budget.used_attempts>=5 THEN RETURN; END IF;
            used:=budget.used_attempts; window_start:=budget.window_started_at;
        END IF;
    END IF;
    IF recovery_floor.password_generation=credential.credential_version
      AND recovery_floor.password_sequence>=COALESCE(budget.attempt_sequence,0)
      AND recovery_floor.password_window_started_at+interval '60 seconds'>effective_now THEN
        IF recovery_floor.password_used_attempts>=5 THEN RETURN; END IF;
        used:=recovery_floor.password_used_attempts; window_start:=recovery_floor.password_window_started_at;
    END IF;
    IF budget.attempt_id=submitted_attempt_id THEN RETURN; END IF;
    used:=COALESCE(used,0)+1; window_start:=COALESCE(window_start,effective_now);
    next_sequence:=greatest(COALESCE(budget.attempt_sequence,0),COALESCE(recovery_floor.password_sequence,0))+1;
    INSERT INTO iam.password_attempts AS b (tenant_id,principal_id,credential_version,account_version,principal_version,
        window_started_at,used_attempts,attempt_sequence,attempt_id,purpose,intent_digest,session_id,state,reserved_at,expires_at)
    VALUES (account_id,user_id,credential.credential_version,account_version,subject.resource_version,
        window_start,used,next_sequence,submitted_attempt_id,
        submitted_purpose,submitted_intent_digest,
        submitted_session_id,'RESERVED',effective_now,effective_now+interval '30 seconds')
    ON CONFLICT ON CONSTRAINT password_attempts_pkey DO UPDATE SET
        credential_version=EXCLUDED.credential_version,account_version=EXCLUDED.account_version,principal_version=EXCLUDED.principal_version,
        window_started_at=EXCLUDED.window_started_at,used_attempts=EXCLUDED.used_attempts,attempt_sequence=EXCLUDED.attempt_sequence,
        attempt_id=EXCLUDED.attempt_id,purpose=EXCLUDED.purpose,intent_digest=EXCLUDED.intent_digest,session_id=EXCLUDED.session_id,state='RESERVED',
        reserved_at=EXCLUDED.reserved_at,expires_at=EXCLUDED.expires_at,completed_at=NULL;
    RETURN QUERY SELECT account_id,user_id,credential.password_hash,subject.must_change_password,
        credential.credential_version,next_sequence,effective_now+interval '30 seconds',
        CASE WHEN submitted_purpose='PASSWORD_CHANGE' THEN ARRAY(SELECT e.value->>'hash'
            FROM jsonb_array_elements(credential.password_history) WITH ORDINALITY e(value,ordinality) ORDER BY e.ordinality) END,
        CASE WHEN submitted_purpose='PASSWORD_CHANGE' THEN 'sha256:'||encode(credential.password_history_digest,'hex') END,
        CASE WHEN submitted_purpose='PASSWORD_CHANGE' THEN iam.user_password_settings(account_id,user_id) END,
        CASE WHEN submitted_purpose='PASSWORD_CHANGE' THEN (SELECT a.security_settings_version FROM iam.accounts a WHERE a.id=account_id) END;
END
$function$;

CREATE OR REPLACE FUNCTION iam.reject_password_attempt(tenant text,subject_id text,attempt text,sequence bigint)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $function$
BEGIN
    PERFORM set_config('matrix.iam_tenant_id',tenant,true);
    PERFORM 1 FROM iam.accounts a WHERE a.id=tenant FOR SHARE;
    PERFORM 1 FROM iam.principals p WHERE p.tenant_id=tenant AND p.id=subject_id FOR UPDATE;
    -- Stale completion is a no-op, never a change to another/new-generation
    -- attempt. The already committed debit does not depend on this response.
    UPDATE iam.password_attempts b SET state=CASE WHEN b.expires_at>clock_timestamp() THEN 'REJECTED' ELSE 'ABANDONED' END,
        completed_at=clock_timestamp()
        WHERE b.tenant_id=tenant AND b.principal_id=subject_id AND b.attempt_id=attempt
            AND b.attempt_sequence=sequence AND b.state='RESERVED';
END
$function$;

-- Not granted to a runtime role. Call only in the final mutation transaction;
-- success consumption rolls back with any later Session/password/outbox error.
DROP FUNCTION IF EXISTS iam.consume_password_attempt(text,text,text,text,bigint);
CREATE OR REPLACE FUNCTION iam.consume_password_attempt(tenant text,subject_id text,session_id text,attempt text,sequence bigint,
    expected_purpose text,expected_intent_digest text)
RETURNS bigint LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $function$
DECLARE
    account_version bigint; subject iam.principals%ROWTYPE; credential iam.user_credentials%ROWTYPE;
    caller iam.sessions%ROWTYPE; budget iam.password_attempts%ROWTYPE; effective_now timestamptz;
BEGIN
    PERFORM set_config('matrix.iam_tenant_id',tenant,true);
    SELECT a.resource_version INTO account_version FROM iam.accounts a WHERE a.id=tenant AND a.status='ACTIVE' FOR SHARE;
    IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='password attempt is unavailable'; END IF;
    SELECT * INTO subject FROM iam.principals p WHERE p.tenant_id=tenant AND p.id=subject_id
        AND p.principal_type='USER' AND p.status='ACTIVE' AND p.deleted_at IS NULL FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='password attempt is unavailable'; END IF;
    SELECT * INTO credential FROM iam.user_credentials c WHERE c.tenant_id=tenant AND c.principal_id=subject_id FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='password attempt is unavailable'; END IF;
    IF session_id IS NOT NULL THEN
        SELECT * INTO caller FROM iam.sessions s WHERE s.tenant_id=tenant AND s.principal_id=subject_id AND s.id=session_id FOR UPDATE;
        IF NOT FOUND OR caller.status<>'ACTIVE' OR caller.revoked_at IS NOT NULL
            OR caller.credential_version IS DISTINCT FROM credential.credential_version THEN
            RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='password attempt is unavailable';
        END IF;
    END IF;
    SELECT * INTO budget FROM iam.password_attempts b WHERE b.tenant_id=tenant AND b.principal_id=subject_id FOR UPDATE;
    effective_now:=clock_timestamp();
    IF NOT FOUND OR budget.attempt_id IS DISTINCT FROM attempt OR budget.attempt_sequence IS DISTINCT FROM sequence
        OR budget.session_id IS DISTINCT FROM session_id OR budget.state<>'RESERVED'
        OR budget.purpose IS DISTINCT FROM expected_purpose OR budget.intent_digest IS DISTINCT FROM expected_intent_digest
        OR budget.credential_version<>credential.credential_version OR budget.account_version<>account_version
        OR budget.principal_version<>subject.resource_version OR budget.expires_at<=effective_now
        OR (session_id IS NOT NULL AND (caller.expires_at<=effective_now
            OR caller.last_activity_at IS NULL OR caller.idle_timeout_seconds IS NULL
            OR caller.last_activity_at+make_interval(secs=>caller.idle_timeout_seconds)<=effective_now))
        OR (expected_purpose IN ('NOTIFICATION_CONTACT_VERIFY','TOTP_ENROLLMENT','STEP_UP') AND subject.must_change_password)
        OR (session_id IS NOT NULL AND NOT iam.session_mfa_eligible(tenant,subject_id,session_id)) THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='password attempt is unavailable';
    END IF;
    UPDATE iam.password_attempts b SET state='SUCCEEDED',completed_at=effective_now,
        used_attempts=CASE WHEN expected_purpose='PASSWORD_CHANGE' THEN 0 ELSE b.used_attempts END,
        window_started_at=CASE WHEN expected_purpose='PASSWORD_CHANGE' THEN effective_now ELSE b.window_started_at END
        WHERE b.tenant_id=tenant AND b.principal_id=subject_id;
    RETURN credential.credential_version;
END
$function$;

DROP FUNCTION IF EXISTS iam.issue_session(text,text,text,text,text,integer,jsonb);
CREATE OR REPLACE FUNCTION iam.issue_session(
    submitted_session_id text,
    submitted_tenant_id text,
    submitted_principal_id text,
    submitted_lookup_digest text,
    submitted_verification_digest text,
    submitted_lifetime_seconds integer,
    submitted_audit_event jsonb,
    submitted_attempt_id text,
    submitted_attempt_sequence bigint
)
RETURNS TABLE (issued_at timestamptz, expires_at timestamptz)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    effective_now timestamptz(6) := transaction_timestamp();
    effective_expires_at timestamptz(6);
    password_version bigint;
    authentication_state jsonb;
    password_expiry jsonb;
    session_idle_seconds integer;
BEGIN
    IF submitted_session_id COLLATE "C" !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR submitted_tenant_id COLLATE "C" !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR submitted_principal_id COLLATE "C" !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR submitted_lookup_digest COLLATE "C" !~ '^sha256:[0-9a-f]{64}$'
       OR submitted_verification_digest COLLATE "C" !~ '^sha256:[0-9a-f]{64}$'
       OR submitted_lookup_digest = submitted_verification_digest
       OR submitted_lifetime_seconds NOT BETWEEN 60 AND 86400 THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'session input is invalid';
    END IF;
    effective_expires_at := effective_now + make_interval(secs => submitted_lifetime_seconds);
    PERFORM set_config('matrix.iam_tenant_id', submitted_tenant_id, true);
    authentication_state:=iam.login_authentication_state(submitted_tenant_id,submitted_principal_id);
    IF COALESCE(authentication_state->>'state','') NOT IN ('NEVER_BOUND','REMOVED')
        OR authentication_state->'enrollmentRequired' IS DISTINCT FROM 'false'::jsonb THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='further authentication is required';
    END IF;
    password_version:=iam.consume_password_attempt(submitted_tenant_id,submitted_principal_id,NULL,submitted_attempt_id,submitted_attempt_sequence,'LOGIN',NULL);
    password_expiry:=iam.password_expiry_state(submitted_tenant_id,submitted_principal_id,clock_timestamp());
    IF password_expiry ? 'passwordResetReason' THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='password expiry requires further authentication';
    END IF;
    IF password_expiry ? 'passwordExpiresAt' THEN
        effective_expires_at:=LEAST(effective_expires_at,(password_expiry->>'passwordExpiresAt')::timestamptz);
    END IF;
    IF effective_expires_at<=clock_timestamp() THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='session issuance deadline has passed';
    END IF;
    session_idle_seconds:=iam.user_session_idle_seconds(submitted_tenant_id,submitted_principal_id);
    IF session_idle_seconds IS NULL OR session_idle_seconds NOT BETWEEN 300 AND 3600
        OR session_idle_seconds%60<>0 THEN
        RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='session idle authority is unavailable';
    END IF;
    UPDATE iam.password_attempts b SET used_attempts=0,window_started_at=clock_timestamp()
        WHERE b.tenant_id=submitted_tenant_id AND b.principal_id=submitted_principal_id;
    PERFORM iam.assert_audit_event(
        submitted_audit_event, submitted_tenant_id,
        'iam.session.issued', 'SESSION', submitted_session_id, 'SUCCEEDED'
    );
    PERFORM iam.assert_user_audit_actor(submitted_tenant_id,submitted_principal_id,submitted_audit_event);
    INSERT INTO iam.sessions (
        tenant_id, id, principal_id, verification_digest, status, resource_version,
        issued_at, expires_at, credential_version, authentication_method, authenticated_at, mfa_revision,
        last_activity_at, idle_timeout_seconds
    ) VALUES (
        submitted_tenant_id, submitted_session_id, submitted_principal_id,
        submitted_verification_digest, 'ACTIVE', 1, effective_now,
        effective_expires_at, password_version, 'PASSWORD', effective_now, (authentication_state->>'revision')::bigint,
        effective_now, session_idle_seconds
    );
    INSERT INTO iam.session_index (lookup_digest, tenant_id, session_id)
    VALUES (submitted_lookup_digest, submitted_tenant_id, submitted_session_id);
    INSERT INTO iam.audit_outbox (
        tenant_id, event_id, event_document, next_attempt_at,
        created_at, updated_at
    ) VALUES (
        submitted_tenant_id, submitted_audit_event->>'eventId',
        submitted_audit_event, effective_now, effective_now, effective_now
    );
    RETURN QUERY SELECT effective_now, effective_expires_at;
END
$function$;

CREATE OR REPLACE FUNCTION iam.password_attempt_contract_ready()
RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $function$
    SELECT COALESCE(
        EXISTS (SELECT 1 FROM pg_catalog.pg_class c WHERE c.oid=to_regclass('iam.password_attempts')
            AND c.relrowsecurity AND c.relforcerowsecurity AND c.relowner='matrix_iam_owner'::regrole)
        AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_constraint c WHERE c.conrelid=to_regclass('iam.password_attempts') AND NOT c.convalidated)
        AND EXISTS (SELECT 1 FROM pg_catalog.pg_proc p WHERE p.oid=to_regprocedure('iam.reserve_password_attempt(text,text,text,text,text,text,text)')
            AND p.prosecdef AND p.proretset AND p.prorettype='record'::regtype AND p.proowner='matrix_iam_owner'::regrole
            AND p.proallargtypes=ARRAY['text'::regtype,'text'::regtype,'text'::regtype,'text'::regtype,'text'::regtype,'text'::regtype,'text'::regtype,
                'text'::regtype,'text'::regtype,'text'::regtype,'boolean'::regtype,'bigint'::regtype,'bigint'::regtype,'timestamptz'::regtype,
                'text[]'::regtype,'text'::regtype,'jsonb'::regtype,'bigint'::regtype]::oid[]
            AND p.proargnames=ARRAY['submitted_login_name','submitted_tenant_id','submitted_principal_id','submitted_session_id','submitted_attempt_id','submitted_purpose','submitted_intent_digest',
                'tenant_id','principal_id','password_hash','must_change_password','credential_generation','attempt_sequence','expires_at','password_history','history_digest','password_settings','settings_version'])
        AND (SELECT count(*) FROM pg_catalog.pg_proc p WHERE p.oid IN (
                to_regprocedure('iam.reserve_password_attempt(text,text,text,text,text,text,text)'),
                to_regprocedure('iam.reject_password_attempt(text,text,text,bigint)'),
                to_regprocedure('iam.issue_session(text,text,text,text,text,integer,jsonb,text,bigint)'),
                to_regprocedure('iam.change_password(text,text,text,text,jsonb,text,boolean,text,bigint,text,bigint)'))
            AND p.prosecdef AND p.proowner='matrix_iam_owner'::regrole
            AND has_function_privilege('matrix_iam_api',p.oid,'EXECUTE')
            AND NOT has_function_privilege('matrix_iam_worker',p.oid,'EXECUTE')
            AND NOT has_function_privilege('matrix_iam_credential_recovery',p.oid,'EXECUTE')
            AND NOT has_function_privilege('public',p.oid,'EXECUTE'))=4
        AND (SELECT count(*) FROM pg_catalog.pg_proc p WHERE p.oid IN (
                to_regprocedure('iam.consume_password_attempt(text,text,text,text,bigint,text,text)'),to_regprocedure('iam.lookup_login(text)'))
            AND p.proowner='matrix_iam_owner'::regrole
            AND NOT has_function_privilege('matrix_iam_api',p.oid,'EXECUTE')
            AND NOT has_function_privilege('matrix_iam_worker',p.oid,'EXECUTE')
            AND NOT has_function_privilege('matrix_iam_credential_recovery',p.oid,'EXECUTE')
            AND NOT has_function_privilege('public',p.oid,'EXECUTE'))=2
        AND to_regprocedure('iam.lookup_password(text,text)') IS NULL
        AND to_regprocedure('iam.reserve_password_attempt(text,text,text,text,text)') IS NULL
        AND to_regprocedure('iam.consume_password_attempt(text,text,text,text,bigint)') IS NULL
        AND to_regprocedure('iam.issue_session(text,text,text,text,text,integer,jsonb)') IS NULL
        AND to_regprocedure('iam.change_password(text,text,text,text,jsonb,text,boolean)') IS NULL
        AND to_regprocedure('iam.change_password(text,text,text,text,jsonb,text,boolean,text,bigint)') IS NULL
        AND to_regprocedure('iam.change_password(text,text,text,text,jsonb,text,boolean,text,bigint,text)') IS NULL,false)
$function$;

CREATE OR REPLACE FUNCTION iam.current_policy_snapshot(tenant text, principal text)
RETURNS jsonb LANGUAGE plpgsql STABLE SET search_path=pg_catalog,pg_temp AS $function$
BEGIN
    RETURN (SELECT COALESCE(jsonb_agg(jsonb_strip_nulls(jsonb_build_object(
        'policy',jsonb_strip_nulls(jsonb_build_object('apiVersion','iam.matrix.xiak.com/v1','kind','Policy',
            'id',p.id,'management',p.management,'accountId',p.owner_tenant_id,'displayName',p.display_name,
            'scope',p.authority_scope,'status',p.status,'defaultVersionId',p.default_version_id,
            'resourceVersion',p.resource_version,'createdAt',p.created_at,'updatedAt',p.updated_at)),
        'version',iam.policy_version_snapshot(v),
        'attachment',jsonb_strip_nulls(jsonb_build_object('apiVersion','iam.matrix.xiak.com/v1','kind','PolicyAttachment',
            'id',a.id,'accountId',a.tenant_id,'target',jsonb_build_object('kind',a.target_kind,'id',a.target_id),
            'policyId',a.policy_id,'scope',a.authority_scope,'installationId',a.installation_id,
            'resourceVersion',a.resource_version,'createdAt',a.created_at,'updatedAt',a.updated_at)),
        'membership',a.membership)) ORDER BY a.id), '[]'::jsonb)
    FROM (SELECT sources.* FROM (
        SELECT attachment.*,NULL::jsonb AS membership FROM iam.policy_attachments AS attachment
        JOIN iam.principals AS subject ON subject.tenant_id=attachment.tenant_id
            AND subject.id=attachment.target_id AND subject.principal_type=attachment.target_kind
        JOIN iam.policies AS available ON available.id=attachment.policy_id AND available.status='ACTIVE'
        WHERE attachment.tenant_id=tenant AND subject.id=principal AND attachment.revoked_at IS NULL
        UNION ALL
        SELECT attachment.*,iam.group_membership_snapshot(tenant,member.id) AS membership
        FROM iam.group_memberships AS member
        JOIN iam.principals AS subject ON subject.tenant_id=member.tenant_id AND subject.id=member.user_id
            AND subject.principal_type='USER' AND subject.status='ACTIVE' AND subject.deleted_at IS NULL
        JOIN iam.groups AS g ON g.tenant_id=member.tenant_id AND g.id=member.group_id AND g.deleted_at IS NULL
        JOIN iam.policy_attachments AS attachment ON attachment.tenant_id=member.tenant_id
            AND attachment.target_kind='GROUP' AND attachment.target_id=g.id AND attachment.revoked_at IS NULL
        JOIN iam.policies AS available ON available.id=attachment.policy_id AND available.status='ACTIVE'
        WHERE member.tenant_id=tenant AND member.user_id=principal AND member.removed_at IS NULL
    ) AS sources ORDER BY sources.id LIMIT 257) AS a
    JOIN iam.policies AS p ON p.id=a.policy_id
    JOIN iam.policy_versions AS v ON v.policy_id=p.id AND v.id=p.default_version_id AND v.retired_at IS NULL);
END
$function$;

DROP FUNCTION IF EXISTS iam.lookup_session(text);
CREATE FUNCTION iam.lookup_session(submitted_lookup_digest text)
RETURNS TABLE (
    organization_id text,
    organization_display_name text,
    organization_status text,
    organization_resource_version bigint,
    organization_created_at timestamptz,
    organization_updated_at timestamptz,
    principal_id text,
    principal_type text,
    principal_login_name text,
    principal_display_name text,
    principal_status text,
    principal_must_change_password boolean,
    principal_resource_version bigint,
    principal_created_at timestamptz,
    principal_updated_at timestamptz,
    session_id text,
    session_status text,
    session_issued_at timestamptz,
    session_expires_at timestamptz,
    session_revoked_at timestamptz,
    verification_digest text,
    policies jsonb,
    boundary jsonb,
    credential_generation bigint
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    indexed iam.session_index%ROWTYPE;
BEGIN
    SELECT * INTO indexed
      FROM iam.session_index
     WHERE lookup_digest = submitted_lookup_digest;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    PERFORM set_config('matrix.iam_tenant_id', indexed.tenant_id, true);
    RETURN QUERY
    SELECT organization.id, organization.display_name, organization.status,
           organization.resource_version, organization.created_at,
           organization.updated_at,
           principal.id, principal.principal_type, principal.login_name,
           principal.display_name, principal.status,
           principal.must_change_password, principal.resource_version,
           principal.created_at, principal.updated_at,
           session.id, session.status, session.issued_at, session.expires_at,
           session.revoked_at, session.verification_digest,
           iam.current_policy_snapshot(principal.tenant_id,principal.id),
           iam.current_user_boundary(principal.tenant_id,principal.id),
           credential.credential_version
      FROM iam.sessions AS session
      JOIN iam.accounts AS organization ON organization.id = session.tenant_id
      JOIN iam.principals AS principal
        ON principal.tenant_id = session.tenant_id
       AND principal.id = session.principal_id
      JOIN iam.user_credentials AS credential
        ON credential.tenant_id = principal.tenant_id
       AND credential.principal_id = principal.id
     WHERE session.tenant_id = indexed.tenant_id
       AND session.id = indexed.session_id
       AND session.status = 'ACTIVE'
       AND session.revoked_at IS NULL
       AND session.expires_at > transaction_timestamp()
       AND session.credential_version = credential.credential_version
       AND iam.session_mfa_eligible(session.tenant_id,session.principal_id,session.id)
       AND organization.status = 'ACTIVE'
       AND principal.status = 'ACTIVE';
END
$function$;

CREATE OR REPLACE FUNCTION iam.list_own_sessions(tenant text,user_id text,current_session text,after_id text)
RETURNS TABLE(id text,status text,issued_at timestamptz,expires_at timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $function$
DECLARE generation bigint;
BEGIN
    IF COALESCE(tenant,'') COLLATE "C" !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        OR COALESCE(user_id,'') COLLATE "C" !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        OR COALESCE(current_session,'') COLLATE "C" !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        OR after_id IS NULL OR (after_id<>'' AND after_id COLLATE "C" !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$') THEN
        RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='own session query is invalid';
    END IF;
    PERFORM set_config('matrix.iam_tenant_id',tenant,true);
    SELECT c.credential_version INTO generation FROM iam.accounts a
      JOIN iam.principals p ON p.tenant_id=a.id AND p.id=user_id AND p.principal_type='USER' AND p.status='ACTIVE' AND p.deleted_at IS NULL
      JOIN iam.user_credentials c ON c.tenant_id=p.tenant_id AND c.principal_id=p.id
      JOIN iam.sessions s ON s.tenant_id=p.tenant_id AND s.principal_id=p.id AND s.id=current_session
        AND s.status='ACTIVE' AND s.revoked_at IS NULL AND s.expires_at>transaction_timestamp() AND s.credential_version=c.credential_version
      WHERE a.id=tenant AND a.status='ACTIVE' AND iam.session_mfa_eligible(tenant,user_id,current_session);
    IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='own session caller is unavailable'; END IF;
    RETURN QUERY SELECT s.id,s.status,s.issued_at,s.expires_at FROM iam.sessions s
      WHERE s.tenant_id=tenant AND s.principal_id=user_id AND s.status='ACTIVE' AND s.revoked_at IS NULL
        AND s.credential_version=generation AND s.expires_at>transaction_timestamp() AND s.id>after_id COLLATE "C"
        AND iam.session_mfa_eligible(tenant,user_id,s.id)
      ORDER BY s.id COLLATE "C" LIMIT 101;
END $function$;

-- The foreground client may explicitly renew only the Session it currently
-- possesses. Ordinary authenticated reads never call this function. The
-- waterline is written at most once per minute, while eligibility is checked
-- against the database clock again after the normal Account -> USER ->
-- credential -> Session lock order.
CREATE OR REPLACE FUNCTION iam.touch_session(tenant text,user_id text,session_id text)
RETURNS TABLE(last_activity_at timestamptz,idle_expires_at timestamptz,absolute_expires_at timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $function$
DECLARE stored_account iam.accounts%ROWTYPE; stored_user iam.principals%ROWTYPE;
    stored_session iam.sessions%ROWTYPE; generation bigint; effective_now timestamptz(6);
BEGIN
    IF COALESCE(tenant,'') COLLATE "C" !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        OR COALESCE(user_id,'') COLLATE "C" !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        OR COALESCE(session_id,'') COLLATE "C" !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$' THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='session touch input is invalid';
    END IF;
    PERFORM set_config('matrix.iam_tenant_id',tenant,true);
    SELECT * INTO stored_account FROM iam.accounts a WHERE a.id=tenant FOR SHARE;
    IF NOT FOUND OR stored_account.status<>'ACTIVE' OR NOT iam.valid_session_settings(stored_account.session_settings) THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='session activity is unavailable';
    END IF;
    SELECT * INTO stored_user FROM iam.principals p
        WHERE p.tenant_id=tenant AND p.id=user_id AND p.principal_type='USER' FOR SHARE;
    IF NOT FOUND OR stored_user.status<>'ACTIVE' OR stored_user.deleted_at IS NOT NULL OR stored_user.must_change_password THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='session activity is unavailable';
    END IF;
    SELECT c.credential_version INTO generation FROM iam.user_credentials c
        WHERE c.tenant_id=tenant AND c.principal_id=user_id FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='session activity is unavailable';
    END IF;
    SELECT * INTO stored_session FROM iam.sessions s
        WHERE s.tenant_id=tenant AND s.principal_id=user_id AND s.id=session_id FOR UPDATE;
    effective_now:=clock_timestamp();
    IF NOT FOUND OR stored_session.status<>'ACTIVE' OR stored_session.revoked_at IS NOT NULL
        OR stored_session.expires_at<=effective_now OR stored_session.credential_version IS DISTINCT FROM generation
        OR stored_session.last_activity_at IS NULL OR stored_session.idle_timeout_seconds IS NULL
        OR stored_session.idle_timeout_seconds NOT BETWEEN 300 AND 3600 OR stored_session.idle_timeout_seconds%60<>0
        OR stored_session.last_activity_at+make_interval(secs=>stored_session.idle_timeout_seconds)<=effective_now
        OR NOT iam.session_mfa_eligible(tenant,user_id,session_id) THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='session activity is unavailable';
    END IF;
    IF stored_session.last_activity_at+interval '60 seconds'<=effective_now THEN
        PERFORM set_config('matrix.iam_session_touch_id',session_id,true);
        UPDATE iam.sessions s SET last_activity_at=effective_now
            WHERE s.tenant_id=tenant AND s.principal_id=user_id AND s.id=session_id;
        stored_session.last_activity_at:=effective_now;
    END IF;
    RETURN QUERY SELECT stored_session.last_activity_at,
        stored_session.last_activity_at+make_interval(secs=>stored_session.idle_timeout_seconds),stored_session.expires_at;
END $function$;
REVOKE ALL ON FUNCTION iam.touch_session(text,text,text)
    FROM PUBLIC,matrix_iam_worker,matrix_iam_credential_recovery;
GRANT EXECUTE ON FUNCTION iam.touch_session(text,text,text) TO matrix_iam_api;

DROP FUNCTION IF EXISTS iam.lookup_service(text);
CREATE FUNCTION iam.lookup_service(submitted_lookup_digest text)
RETURNS TABLE (
    tenant_id text,
    principal_id text,
    purpose text,
    verification_digest text,
    installation_id text
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    indexed iam.service_credential_index%ROWTYPE;
BEGIN
    SELECT * INTO indexed
      FROM iam.service_credential_index
     WHERE lookup_digest = submitted_lookup_digest;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    PERFORM set_config('matrix.iam_tenant_id', indexed.tenant_id, true);
    RETURN QUERY
    SELECT credential.tenant_id, credential.principal_id,
           credential.purpose, credential.verification_digest, receipt.installation_id
      FROM iam.service_credentials AS credential
      JOIN iam.accounts AS organization ON organization.id = credential.tenant_id
      JOIN iam.principals AS principal
        ON principal.tenant_id = credential.tenant_id
       AND principal.id = credential.principal_id
      JOIN iam.bootstrap_receipts AS receipt ON receipt.organization_id = credential.tenant_id
     WHERE credential.tenant_id = indexed.tenant_id
       AND credential.principal_id = indexed.principal_id
       AND credential.revoked_at IS NULL
       AND organization.status = 'ACTIVE'
       AND principal.status = 'ACTIVE';
END
$function$;

CREATE OR REPLACE FUNCTION iam.lookup_service_policies(
    submitted_tenant_id text,
    submitted_principal_id text
)
RETURNS TABLE (policies jsonb)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
BEGIN
    IF submitted_tenant_id COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR submitted_principal_id COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$' THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE = 'IAM service subject is invalid';
    END IF;
    PERFORM set_config('matrix.iam_tenant_id', submitted_tenant_id, true);
    RETURN QUERY
    SELECT iam.current_policy_snapshot(principal.tenant_id,principal.id)
      FROM iam.accounts AS organization
      JOIN iam.principals AS principal
        ON principal.tenant_id = organization.id
     WHERE organization.id = submitted_tenant_id
       AND organization.status = 'ACTIVE'
       AND principal.id = submitted_principal_id
       AND principal.principal_type = 'SERVICE_ACCOUNT'
       AND principal.status = 'ACTIVE'
       AND EXISTS (
           SELECT 1
             FROM iam.service_credentials AS credential
            WHERE credential.tenant_id = principal.tenant_id
              AND credential.principal_id = principal.id
              AND credential.revoked_at IS NULL
       );
END
$function$;

DROP FUNCTION IF EXISTS iam.record_authorization(text,text,jsonb,jsonb);
DROP FUNCTION IF EXISTS iam.record_authorization(text,text,jsonb,jsonb,jsonb);
DROP FUNCTION IF EXISTS iam.record_authorization(text,text,jsonb,jsonb,jsonb,jsonb);
DROP FUNCTION IF EXISTS iam.record_authorization(text,text,jsonb,jsonb,jsonb,jsonb,integer);
DROP FUNCTION IF EXISTS iam.record_authorization(text,text,jsonb,jsonb,jsonb,jsonb,integer,jsonb);
-- A bounded window can share the same policy and boundary evidence.
-- Each entry retains its own validated decision and audit event.
CREATE OR REPLACE FUNCTION iam.record_authorization_batch(
    submitted_tenant_id text,
    submitted_subject_id text,
    submitted_items jsonb,
    submitted_policy_evidence jsonb,
    submitted_boundary_evidence jsonb,
    input_contract_version integer,
    submitted_role_evidence jsonb,
    submitted_key_evidence jsonb
)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
SET plan_cache_mode = force_generic_plan
AS $function$
DECLARE
    effective_now timestamptz(6) := transaction_timestamp();
    item jsonb;
    first_request jsonb;
    input_authorization jsonb;
    submitted_audit_event jsonb;
    decisions jsonb[] := '{}';
    events jsonb[] := '{}';
    previous_resource text COLLATE "C" := '';
    request_ids text[] := '{}';
    actor_type text;
    declared_action jsonb;
    decision_allowed boolean;
    credential_checked boolean := false;
    expected_result text;
    platform_action boolean;
    evidence jsonb;
    previous_attachment text COLLATE "C" := '';
    submitted_request jsonb;
    submitted_decision jsonb;
    binding_key text;
    expected_subject jsonb;
BEGIN
    IF input_contract_version IS DISTINCT FROM 7 OR submitted_role_evidence IS NULL OR submitted_key_evidence IS NULL
       OR (submitted_role_evidence<>'null'::jsonb AND submitted_key_evidence<>'null'::jsonb) THEN
        RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='authorization contract version is invalid';
    END IF;
    IF jsonb_typeof(submitted_items) IS DISTINCT FROM 'array' OR jsonb_array_length(submitted_items) NOT BETWEEN 1 AND 50 THEN
        RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='authorization write count is invalid';
    END IF;
    PERFORM iam.lock_authorization_heads();
    FOR item IN SELECT value FROM jsonb_array_elements(submitted_items) LOOP
        IF jsonb_typeof(item) IS DISTINCT FROM 'object' OR (item-ARRAY['authorization','audit'])<>'{}'::jsonb
           OR jsonb_typeof(item->'audit') IS DISTINCT FROM 'object' THEN
            RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='authorization evidence pair is invalid';
        END IF;
        input_authorization := item->'authorization';
        submitted_audit_event := item->'audit';
        IF jsonb_typeof(input_authorization) IS DISTINCT FROM 'object'
            OR NOT input_authorization ?& ARRAY['request','decision']
            OR (input_authorization-ARRAY['request','decision'])<>'{}'::jsonb
            OR jsonb_typeof(input_authorization->'request') IS DISTINCT FROM 'object'
            OR jsonb_typeof(input_authorization->'decision') IS DISTINCT FROM 'object' THEN
            RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='authorization command is invalid';
        END IF;
        submitted_request := input_authorization->'request';
        submitted_decision := input_authorization->'decision';
        IF NOT submitted_request ?& ARRAY['action','resource','requestId','correlationId','profile','resourceMode']
            OR (submitted_request-ARRAY['action','resource','requestId','correlationId','profile','resourceMode','collectionUsage','networkContext','requestTags','resourceTags'])<>'{}'::jsonb THEN
            RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='authorization request is invalid';
        END IF;
        FOREACH binding_key IN ARRAY ARRAY['action','resource','requestId','correlationId','profile','resourceMode','collectionUsage','networkContext','requestTags','resourceTags'] LOOP
            IF (submitted_request ? binding_key)<>(submitted_decision ? binding_key)
                OR submitted_request->binding_key IS DISTINCT FROM submitted_decision->binding_key THEN
                RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='authorization request binding differs';
            END IF;
        END LOOP;
        FOREACH binding_key IN ARRAY ARRAY['action','requestId','correlationId','resourceMode'] LOOP
            IF jsonb_typeof(submitted_request->binding_key) IS DISTINCT FROM 'string' THEN
                RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='authorization request binding is invalid';
            END IF;
        END LOOP;
        IF jsonb_typeof(submitted_request->'profile') IS DISTINCT FROM 'object'
            OR NOT iam.valid_authority_id(submitted_request->>'correlationId') THEN
            RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='authorization request profile is invalid';
        END IF;
        IF first_request IS NULL THEN
            first_request := submitted_request;
            declared_action := iam.current_authorization_action(submitted_request->>'action',submitted_request->'profile');
        END IF;
        IF jsonb_array_length(submitted_items)>1 THEN
            -- Only an ordered login-session instance window can share evidence.
            -- Each request still has its own tags, target, decision and audit.
            IF submitted_role_evidence<>'null'::jsonb OR submitted_key_evidence<>'null'::jsonb
               OR declared_action->'instanceListBatch' IS DISTINCT FROM 'true'::jsonb
               OR submitted_request->>'resourceMode' IS DISTINCT FROM 'INSTANCE' OR submitted_request ? 'collectionUsage'
               OR submitted_request->'action' IS DISTINCT FROM first_request->'action'
               OR submitted_request->'profile' IS DISTINCT FROM first_request->'profile'
               OR submitted_request->'correlationId' IS DISTINCT FROM first_request->'correlationId'
               OR submitted_request->'networkContext' IS DISTINCT FROM first_request->'networkContext'
               OR submitted_request#>>'{resource,id}' COLLATE "C" <= previous_resource
               OR submitted_request->>'requestId' = ANY(request_ids) THEN
                RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='authorization window binding differs';
            END IF;
            previous_resource := submitted_request#>>'{resource,id}';
            request_ids := array_append(request_ids,submitted_request->>'requestId');
        END IF;
        -- The recorder already matched the entire request/decision profile,
        -- action and current head. Reuse that declaration for this window.
        -- The INSERT trigger independently checks the immutable archive.
        IF declared_action IS NULL
            OR NOT iam.authorization_decision_action_matches(submitted_decision,declared_action) THEN
            RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='authorization profile or target is not current';
        END IF;
        IF NOT iam.valid_authority_id(submitted_tenant_id)
           OR NOT iam.valid_authority_id(submitted_subject_id)
           OR jsonb_typeof(submitted_decision) <> 'object'
           OR jsonb_typeof(submitted_decision->'resource') <> 'object'
           OR jsonb_typeof(submitted_decision->'allowed') <> 'boolean'
           OR NOT (submitted_decision ?& ARRAY[
                'apiVersion', 'kind', 'id', 'allowed', 'reason', 'action',
                'resource', 'requestId', 'decidedAt', 'profile', 'resourceMode', 'correlationId'
           ])
           OR (submitted_decision - ARRAY[
                'apiVersion', 'kind', 'id', 'allowed', 'reason', 'tenantId',
                 'subject', 'installationId', 'action', 'resource', 'requestId', 'decidedAt', 'profile', 'resourceMode', 'collectionUsage', 'networkContext', 'requestTags', 'resourceTags', 'correlationId'
           ]) <> '{}'::jsonb
           OR NOT ((submitted_decision->'resource') ?& ARRAY['kind', 'id'])
           OR ((submitted_decision->'resource') - ARRAY['kind', 'id']) <> '{}'::jsonb
           OR submitted_decision->>'apiVersion' IS DISTINCT FROM
                'iam.matrix.xiak.com/v1'
           OR submitted_decision->>'kind' IS DISTINCT FROM 'AuthorizationDecision'
           OR NOT iam.valid_authority_id(submitted_decision->>'id')
           OR NOT iam.valid_authority_id(submitted_decision#>>'{resource,id}')
           OR NOT iam.valid_authority_id(submitted_decision->>'requestId')
           OR COALESCE(submitted_decision->>'decidedAt', '') COLLATE "C"
                !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]{1,6})?Z$'
           OR NOT pg_input_is_valid(
                COALESCE(submitted_decision->>'decidedAt', ''), 'timestamptz'
           )
           OR (submitted_decision->>'decidedAt')::timestamptz IS DISTINCT FROM
                effective_now THEN
            RAISE EXCEPTION USING
                ERRCODE = '22023',
                MESSAGE = 'authorization decision is invalid';
        END IF;

        -- Every subsequent decision is already bound to this identical
        -- JSON value, including the distinction between absent and null.
        IF cardinality(decisions)=0 AND submitted_request ? 'networkContext' THEN
            IF jsonb_typeof(submitted_request->'networkContext') IS DISTINCT FROM 'object'
               OR ((submitted_request->'networkContext')-ARRAY['sourceIp'])<>'{}'::jsonb
               OR jsonb_typeof(submitted_request#>'{networkContext,sourceIp}') IS DISTINCT FROM 'string' THEN
                RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='authorization network context is invalid';
            END IF;
            IF NOT pg_input_is_valid(submitted_request#>>'{networkContext,sourceIp}','inet') THEN
                RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='authorization network context is invalid';
            END IF;
            IF submitted_request#>>'{networkContext,sourceIp}'<>host((submitted_request#>>'{networkContext,sourceIp}')::inet)
               OR (submitted_request#>>'{networkContext,sourceIp}')::inet IN ('0.0.0.0'::inet,'::'::inet)
               OR (submitted_request#>>'{networkContext,sourceIp}')::inet << '224.0.0.0/4'::inet
               OR (submitted_request#>>'{networkContext,sourceIp}')::inet << 'ff00::/8'::inet
               OR (submitted_request#>>'{networkContext,sourceIp}')::inet <<= '::ffff:0.0.0.0/96'::inet THEN
                RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='authorization network context is invalid';
            END IF;
        END IF;

        IF declared_action->>'resourceKind' IS NULL
           OR COALESCE(declared_action->>'scope','') NOT IN ('TENANT','INSTALLATION','INSTALLATION_PROBE')
           OR submitted_decision#>>'{resource,kind}' IS DISTINCT FROM declared_action->>'resourceKind' THEN
            RAISE EXCEPTION USING
                ERRCODE = '22023',
                MESSAGE = 'authorization action and resource are invalid';
        END IF;

        platform_action := declared_action->>'scope'='INSTALLATION';
        decision_allowed := (submitted_decision->>'allowed')::boolean;
        -- These facts are arguments of the entire write and are checked under
        -- the same authority locks and snapshot as every individual decision.
        IF cardinality(decisions)=0 THEN
            PERFORM set_config('matrix.iam_tenant_id', submitted_tenant_id, true);
            IF submitted_key_evidence <> 'null'::jsonb THEN
                actor_type:='USER';
                PERFORM iam.assert_current_access_key_authorization(submitted_tenant_id,submitted_subject_id,submitted_decision,submitted_key_evidence);
                expected_subject:=jsonb_build_object('type','USER','id',submitted_subject_id,'accessKeyId',submitted_key_evidence->>'accessKeyId');
            ELSIF submitted_role_evidence <> 'null'::jsonb THEN
                actor_type:='ROLE';
                PERFORM iam.assert_current_role_authorization(submitted_tenant_id,submitted_subject_id,submitted_role_evidence);
                expected_subject:=jsonb_build_object('type','ROLE','id',submitted_subject_id)||CASE WHEN submitted_role_evidence->'authorityContractVersion'='3'::jsonb
                    THEN jsonb_build_object('roleSession',jsonb_build_object('sessionId',submitted_role_evidence->>'sessionId',
                      'sourceServicePrincipalId',submitted_role_evidence->>'sourceServicePrincipalId'))
                    ELSE jsonb_build_object('roleSession',jsonb_build_object('sessionId',submitted_role_evidence->>'sessionId',
                      'sourceUserId',submitted_role_evidence->>'sourceUserId')) END;
            ELSE
              SELECT principal.principal_type INTO actor_type
              FROM iam.accounts AS organization
              JOIN iam.principals AS principal
                ON principal.tenant_id = organization.id
             WHERE organization.id = submitted_tenant_id
               AND organization.status = 'ACTIVE'
               AND principal.id = submitted_subject_id
               AND principal.status = 'ACTIVE';
            IF NOT FOUND THEN
                RAISE EXCEPTION USING
                    ERRCODE = '42501',
                    MESSAGE = 'authorization subject is unavailable';
            END IF;
              expected_subject:=jsonb_build_object('type',actor_type,'id',submitted_subject_id);
            END IF;

            IF jsonb_array_length(submitted_items)>1 AND actor_type IS DISTINCT FROM 'USER' THEN
                RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='authorization window requires a user';
            END IF;
        END IF;
        -- Check the common principal at the first allow, even after a
        -- denied prefix. The whole window has one tenant and one snapshot.
        IF decision_allowed AND actor_type='USER' AND NOT credential_checked THEN
            IF EXISTS(SELECT 1 FROM iam.principals AS principal
                WHERE principal.tenant_id=submitted_tenant_id AND principal.id=submitted_subject_id AND principal.must_change_password) THEN
                RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='authorization subject requires credential replacement';
            END IF;
            credential_checked := jsonb_array_length(submitted_items)>1
                AND current_setting('transaction_isolation') IN ('serializable','repeatable read');
        END IF;
        IF jsonb_typeof(submitted_policy_evidence) IS DISTINCT FROM 'array'
            OR jsonb_array_length(submitted_policy_evidence)>256
            OR (actor_type='ROLE' AND submitted_role_evidence->'authorityContractVersion'='3'::jsonb
                AND jsonb_array_length(submitted_policy_evidence)<>0)
            OR (decision_allowed AND jsonb_array_length(submitted_policy_evidence)=0
                AND NOT (actor_type='ROLE' AND submitted_role_evidence->'authorityContractVersion'='3'::jsonb)) THEN
            RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='authorization policy evidence is invalid';
        END IF;
        IF cardinality(decisions)=0 THEN
            FOR evidence IN SELECT value FROM jsonb_array_elements(submitted_policy_evidence) LOOP
                IF jsonb_typeof(evidence) IS DISTINCT FROM 'object'
                    OR NOT evidence ?& ARRAY['attachmentId','resourceVersion','version','contractVersion']
                    OR (evidence-ARRAY['attachmentId','resourceVersion','version','membershipId','membershipResourceVersion','contractVersion','compilation']) <> '{}'::jsonb
                    OR NOT iam.valid_authority_id(evidence->>'attachmentId')
                    OR evidence->>'attachmentId' COLLATE "C" <= previous_attachment
                    OR jsonb_typeof(evidence->'resourceVersion') IS DISTINCT FROM 'number'
                    OR COALESCE(evidence->>'resourceVersion','') !~ '^[1-9][0-9]{0,15}$'
                    OR jsonb_typeof(evidence->'version') IS DISTINCT FROM 'object'
                    OR NOT (evidence->'version') ?& ARRAY['policyId','versionId','contentDigest']
                    OR ((evidence->'version')-ARRAY['policyId','versionId','contentDigest']) <> '{}'::jsonb
                    OR (evidence ? 'membershipId')<>(evidence ? 'membershipResourceVersion')
                    OR (evidence ? 'membershipId' AND (
                        jsonb_typeof(evidence->'membershipId') IS DISTINCT FROM 'string'
                        OR NOT iam.valid_authority_id(evidence->>'membershipId')
                        OR jsonb_typeof(evidence->'membershipResourceVersion') IS DISTINCT FROM 'number'
                        OR COALESCE(evidence->>'membershipResourceVersion','') !~ '^[1-9][0-9]{0,15}$')) THEN
                    RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='authorization policy evidence shape is invalid';
                END IF;
                IF NOT EXISTS(SELECT 1 FROM iam.policy_attachments AS attachment
                    JOIN iam.policies AS policy ON policy.id=attachment.policy_id
                    JOIN iam.policy_versions AS version ON version.policy_id=policy.id AND version.id=policy.default_version_id AND version.retired_at IS NULL
                    WHERE attachment.tenant_id=submitted_tenant_id AND attachment.id=evidence->>'attachmentId'
                      AND ((NOT evidence ? 'membershipId' AND attachment.target_id=submitted_subject_id AND attachment.target_kind=actor_type)
                        OR (actor_type='USER' AND attachment.target_kind='GROUP' AND attachment.authority_scope='TENANT'
                            AND evidence ? 'membershipId' AND EXISTS(
                                SELECT 1 FROM iam.group_memberships AS membership
                                JOIN iam.groups AS g ON g.tenant_id=membership.tenant_id AND g.id=membership.group_id AND g.deleted_at IS NULL
                                WHERE membership.tenant_id=submitted_tenant_id AND membership.id=evidence->>'membershipId'
                                  AND membership.group_id=attachment.target_id AND membership.user_id=submitted_subject_id
                                  AND membership.resource_version=(evidence->>'membershipResourceVersion')::bigint
                                  AND membership.removed_at IS NULL)))
                      AND attachment.resource_version=(evidence->>'resourceVersion')::bigint
                      AND attachment.revoked_at IS NULL AND policy.status='ACTIVE'
                      AND (policy.owner_tenant_id IS NULL OR policy.owner_tenant_id=submitted_tenant_id)
                      AND policy.id=evidence#>>'{version,policyId}' AND version.id=evidence#>>'{version,versionId}'
                      AND version.content_digest=evidence#>>'{version,contentDigest}'
                      AND evidence->'contractVersion'=to_jsonb(version.contract_version)
                      AND ((version.contract_version=1 AND NOT evidence ? 'compilation')
                          OR (version.contract_version=2 AND evidence->'compilation'=version.compilation))
                      AND attachment.authority_scope=CASE WHEN platform_action THEN 'INSTALLATION'
                          WHEN submitted_decision->>'action'='installation.verify' THEN 'INSTALLATION_PROBE' ELSE 'TENANT' END) THEN
                    RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='authorization policy evidence is not current for its subject';
                END IF;
                previous_attachment := evidence->>'attachmentId';
            END LOOP;
            IF actor_type='ROLE' THEN
              IF submitted_boundary_evidence IS DISTINCT FROM '{"state":"NOT_APPLICABLE"}'::jsonb THEN
                RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='role cannot submit a user boundary'; END IF;
            ELSE
              PERFORM iam.assert_current_user_boundary_evidence(submitted_tenant_id,submitted_subject_id,
                submitted_decision->>'action',submitted_boundary_evidence);
            END IF;
        END IF;
        expected_result := CASE WHEN decision_allowed THEN 'ALLOWED' ELSE 'DENIED' END;
        IF submitted_decision->>'reason' IS DISTINCT FROM expected_result
           OR (decision_allowed AND (
                NOT (submitted_decision ? 'subject')
                OR jsonb_typeof(submitted_decision->'subject') <> 'object'
                OR submitted_decision->'subject' IS DISTINCT FROM expected_subject
                OR (NOT platform_action AND (
                    submitted_decision ? 'installationId'
                    OR submitted_decision->>'tenantId' IS DISTINCT FROM submitted_tenant_id
                ))
                OR (platform_action AND (
                    submitted_decision ? 'tenantId'
                    OR jsonb_typeof(submitted_decision->'installationId') IS DISTINCT FROM 'string'
                    OR actor_type <> 'USER'
                    OR NOT EXISTS (
                        SELECT 1 FROM iam.bootstrap_receipts AS receipt
                         WHERE receipt.organization_id = submitted_tenant_id
                           AND receipt.installation_id = submitted_decision->>'installationId'
                    )
                    OR NOT EXISTS (
                        SELECT 1 FROM iam.policy_attachments AS binding
                        JOIN iam.principals AS principal
                          ON principal.tenant_id = binding.tenant_id AND principal.id = binding.target_id
                         WHERE binding.tenant_id = submitted_tenant_id
                           AND binding.target_id = submitted_subject_id
                           AND binding.authority_scope = 'INSTALLATION'
                           AND binding.revoked_at IS NULL
                           AND NOT principal.must_change_password
                    )
                ))
            ))
            OR (NOT decision_allowed AND (
                submitted_decision ? 'tenantId' OR submitted_decision ? 'installationId' OR submitted_decision ? 'subject'
           )) THEN
            RAISE EXCEPTION USING
                ERRCODE = '22023',
                MESSAGE = 'authorization decision authority is invalid';
        END IF;

        PERFORM iam.assert_audit_event(
            submitted_audit_event,
            submitted_tenant_id,
            'iam.authorization.decided',
            'AUTHORIZATION_DECISION',
            submitted_decision->>'id',
            expected_result
        );
        IF submitted_audit_event->>'iamDecisionId' IS DISTINCT FROM
                submitted_decision->>'id'
           OR submitted_audit_event->>'requestId' IS DISTINCT FROM
                submitted_decision->>'requestId'
           OR submitted_audit_event->>'correlationId' IS DISTINCT FROM
                submitted_decision->>'correlationId'
           OR submitted_audit_event->'actor' IS DISTINCT FROM expected_subject THEN
            RAISE EXCEPTION USING
                ERRCODE = '22023',
                MESSAGE = 'authorization Audit event authority is invalid';
        END IF;

        decisions := array_append(decisions,submitted_decision);
        events := array_append(events,submitted_audit_event);
    END LOOP;

    -- Both INSERTs retain per-row constraints, foreign keys and archive validation.
    -- A single failed row aborts all groups of the enclosing transaction.
    INSERT INTO iam.authorization_decisions (
        tenant_id, id, principal_id, allowed, action_name, target_kind,
        target_id, request_id, decided_at, document, policy_evidence, boundary_evidence,
        contract_version, profile_product, profile_revision, profile_content_digest, resource_mode, collection_usage,
        subject_type, role_id, source_principal_id, source_service_account_id, source_service_principal_id,
        role_evidence, access_key_id
    ) SELECT
        submitted_tenant_id,
        entry->>'id',
        CASE WHEN actor_type='ROLE' THEN NULL ELSE submitted_subject_id END,
        (entry->>'allowed')::boolean,
        entry->>'action',
        entry#>>'{resource,kind}',
        entry#>>'{resource,id}',
        entry->>'requestId',
        effective_now,
        entry,
        submitted_policy_evidence,
        submitted_boundary_evidence,
        7,
        entry#>>'{profile,product}',
        (entry#>>'{profile,revision}')::bigint,
        entry#>>'{profile,contentDigest}',
        entry->>'resourceMode',
        entry->>'collectionUsage',
        actor_type, CASE WHEN actor_type='ROLE' THEN submitted_subject_id ELSE NULL END,
        CASE WHEN actor_type='ROLE' AND submitted_role_evidence->'authorityContractVersion'<>'3'::jsonb
          THEN submitted_role_evidence->>'sourceUserId' ELSE NULL END,
        CASE WHEN actor_type='ROLE' AND submitted_role_evidence->'authorityContractVersion'='3'::jsonb
          THEN submitted_role_evidence#>>'{service,identity,organizationId}' ELSE NULL END,
        CASE WHEN actor_type='ROLE' AND submitted_role_evidence->'authorityContractVersion'='3'::jsonb
          THEN submitted_role_evidence->>'sourceServicePrincipalId' ELSE NULL END,
        nullif(submitted_role_evidence,'null'::jsonb),
        submitted_key_evidence->>'accessKeyId'
    FROM unnest(decisions) AS entry;
    IF submitted_key_evidence<>'null'::jsonb THEN
        PERFORM iam.record_access_key_evidence(submitted_tenant_id,submitted_subject_id,decisions[1]->>'id',submitted_key_evidence);
    END IF;
    INSERT INTO iam.audit_outbox (
        tenant_id, event_id, event_document, next_attempt_at,
        created_at, updated_at
    ) SELECT submitted_tenant_id, event->>'eventId', event, effective_now, effective_now, effective_now
        FROM unnest(events) AS event;
END
$function$;

-- Keep the installed scalar SQL contract for single commands, service
-- identities, roles and access keys. All paths enforce one set of checks.
CREATE OR REPLACE FUNCTION iam.record_authorization(
    submitted_tenant_id text,
    submitted_subject_id text,
    input_authorization jsonb,
    submitted_audit_event jsonb,
    submitted_policy_evidence jsonb,
    submitted_boundary_evidence jsonb,
    input_contract_version integer,
    submitted_role_evidence jsonb,
    submitted_key_evidence jsonb
)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
SET plan_cache_mode = force_generic_plan
AS $function$
BEGIN
    PERFORM iam.record_authorization_batch(submitted_tenant_id,submitted_subject_id,
        jsonb_build_array(jsonb_build_object('authorization',input_authorization,'audit',submitted_audit_event)),
        submitted_policy_evidence,submitted_boundary_evidence,input_contract_version,submitted_role_evidence,submitted_key_evidence);
END
$function$;

DROP FUNCTION IF EXISTS iam.assert_allowed_decision(text,text,text,text,text,text);
CREATE OR REPLACE FUNCTION iam.assert_allowed_decision(
    submitted_tenant_id text,
    submitted_actor_principal_id text,
    submitted_decision_id text,
    submitted_action text,
    submitted_target_kind text,
    submitted_target_id text,
    submitted_resource_mode text,
    submitted_collection_usage text
)
RETURNS void
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $function$
BEGIN
    IF submitted_tenant_id COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR submitted_actor_principal_id COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR submitted_decision_id COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR submitted_target_id COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$' THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'authorization reference is invalid';
    END IF;
    IF iam.resource_kind_for_action(submitted_action) IS NULL
       OR iam.resource_kind_for_action(submitted_action) IS DISTINCT FROM submitted_target_kind THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'authorization action is not current';
    END IF;
    PERFORM set_config('matrix.iam_tenant_id', submitted_tenant_id, true);
    IF NOT EXISTS (
        SELECT 1
          FROM iam.authorization_decisions AS decision
         WHERE decision.tenant_id = submitted_tenant_id
           AND decision.id = submitted_decision_id
           AND decision.principal_id = submitted_actor_principal_id
           AND decision.allowed
           AND decision.action_name = submitted_action
           AND decision.target_kind = submitted_target_kind
           AND decision.target_id = submitted_target_id
           AND decision.contract_version = 7 AND decision.subject_type='USER' AND decision.access_key_id IS NULL
           AND EXISTS(SELECT 1 FROM iam.authorization_profile_heads head
             JOIN iam.authorization_profiles archive ON archive.product=head.product AND archive.revision=head.revision
             WHERE head.product=decision.profile_product AND head.revision=decision.profile_revision
               AND archive.content_digest=decision.profile_content_digest)
           AND decision.resource_mode = submitted_resource_mode
           AND decision.collection_usage IS NOT DISTINCT FROM submitted_collection_usage
           AND decision.decided_at = transaction_timestamp()
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'authorization decision is unavailable';
    END IF;
END
$function$;

CREATE OR REPLACE FUNCTION iam.assert_user_audit_actor(
    submitted_tenant_id text,
    submitted_actor_principal_id text,
    submitted_audit_event jsonb
)
RETURNS void
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $function$
BEGIN
    PERFORM set_config('matrix.iam_tenant_id', submitted_tenant_id, true);
    IF submitted_audit_event#>>'{actor,type}' IS DISTINCT FROM 'USER'
       OR submitted_audit_event#>>'{actor,id}' IS DISTINCT FROM submitted_actor_principal_id
       OR NOT EXISTS (
            SELECT 1
              FROM iam.principals AS principal
             WHERE principal.tenant_id = submitted_tenant_id
               AND principal.id = submitted_actor_principal_id
               AND principal.principal_type = 'USER'
               AND principal.status = 'ACTIVE'
       ) THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'Audit actor is unavailable';
    END IF;
END
$function$;

DROP FUNCTION IF EXISTS iam.lookup_password(text,text);

DROP FUNCTION IF EXISTS iam.change_password(text,text,text,text,jsonb);
DROP FUNCTION IF EXISTS iam.change_password(text,text,text,text,jsonb,text,boolean);
DROP FUNCTION IF EXISTS iam.change_password(text,text,text,text,jsonb,text,boolean,text,bigint);
DROP FUNCTION IF EXISTS iam.change_password(text,text,text,text,jsonb,text,boolean,text,bigint,text);
CREATE OR REPLACE FUNCTION iam.change_password(
    submitted_tenant_id text,
    submitted_principal_id text,
    submitted_expected_password_hash text,
    submitted_new_password_hash text,
    submitted_audit_event jsonb,
    submitted_session_id text,
    submitted_revoke_other_sessions boolean,
    submitted_attempt_id text,
    submitted_attempt_sequence bigint,
    submitted_history_digest text,
    submitted_settings_version bigint
)
RETURNS TABLE (changed_at timestamptz, bootstrap_file_retirable boolean)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    effective_now timestamptz(6) := transaction_timestamp();
    changed integer;
    retirable boolean;
    subject iam.principals%ROWTYPE;
    previous_version bigint;
    revoke_others boolean;
BEGIN
    IF submitted_tenant_id COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR submitted_principal_id COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR submitted_expected_password_hash NOT LIKE '$matrix-iam-v1$argon2id$v=19$%'
       OR submitted_new_password_hash NOT LIKE '$matrix-iam-v1$argon2id$v=19$%'
       OR submitted_expected_password_hash = submitted_new_password_hash
       OR COALESCE(submitted_session_id,'') COLLATE "C" !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR submitted_revoke_other_sessions IS NULL
       OR COALESCE(submitted_history_digest,'') !~ '^sha256:[0-9a-f]{64}$'
       OR submitted_settings_version IS NULL OR submitted_settings_version NOT BETWEEN 1 AND 9007199254740991 THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'password mutation is invalid';
    END IF;
    PERFORM set_config('matrix.iam_tenant_id', submitted_tenant_id, true);
    -- The consumed reservation locks and rechecks the same principal, password
    -- and actual bearer Session as reset/recovery/logout and platform grants.
    previous_version:=iam.consume_password_attempt(submitted_tenant_id,submitted_principal_id,submitted_session_id,
        submitted_attempt_id,submitted_attempt_sequence,'PASSWORD_CHANGE',NULL);
    IF submitted_settings_version IS DISTINCT FROM (SELECT a.security_settings_version FROM iam.accounts a WHERE a.id=submitted_tenant_id) THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='password settings changed concurrently';
    END IF;
    SELECT * INTO subject FROM iam.principals AS principal
     WHERE principal.tenant_id = submitted_tenant_id AND principal.id = submitted_principal_id
       AND principal.principal_type = 'USER' AND principal.status = 'ACTIVE';
    PERFORM 1 FROM iam.user_credentials AS credential
     WHERE credential.tenant_id = submitted_tenant_id AND credential.principal_id = submitted_principal_id
       AND credential.password_hash = submitted_expected_password_hash
       AND submitted_history_digest='sha256:'||encode(credential.password_history_digest,'hex')
       AND iam.valid_password_history(credential.password_history,credential.password_history_digest,
           credential.credential_version,credential.password_changed_at);
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'password changed concurrently';
    END IF;
    revoke_others := subject.must_change_password OR submitted_revoke_other_sessions;
    PERFORM iam.assert_audit_event(
        submitted_audit_event, submitted_tenant_id,
        'iam.user.password-changed', 'USER', submitted_principal_id, 'SUCCEEDED'
    );
    PERFORM iam.assert_user_audit_actor(
        submitted_tenant_id, submitted_principal_id, submitted_audit_event
    );
    UPDATE iam.user_credentials AS credential
       SET password_hash = submitted_new_password_hash,
           changed_at = effective_now,
           credential_version = previous_version + 1
     WHERE credential.tenant_id = submitted_tenant_id
       AND credential.principal_id = submitted_principal_id
       AND credential.password_hash = submitted_expected_password_hash;
    GET DIAGNOSTICS changed = ROW_COUNT;
    IF changed <> 1 THEN
        RAISE EXCEPTION USING ERRCODE = '40001', MESSAGE = 'password changed concurrently';
    END IF;
    UPDATE iam.principals AS principal
       SET must_change_password = false,
           resource_version = principal.resource_version + 1,
           updated_at = effective_now
     WHERE principal.tenant_id = submitted_tenant_id
       AND principal.id = submitted_principal_id
       AND principal.principal_type = 'USER'
       AND principal.status = 'ACTIVE';
    GET DIAGNOSTICS changed = ROW_COUNT;
    IF changed <> 1 THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'password subject is unavailable';
    END IF;
    UPDATE iam.sessions AS session
       SET status = 'REVOKED', revoked_at = effective_now,
           resource_version = session.resource_version + 1
     WHERE session.tenant_id = submitted_tenant_id AND session.principal_id = submitted_principal_id
       AND session.id <> submitted_session_id AND session.status = 'ACTIVE'
       AND (revoke_others OR session.credential_version IS DISTINCT FROM previous_version);
    -- Only still-active sessions admitted by this password change advance to
    -- the new credential epoch. Revoked sessions are never restored.
    UPDATE iam.sessions AS session
       SET credential_version = previous_version + 1, resource_version = session.resource_version + 1
     WHERE session.tenant_id = submitted_tenant_id AND session.principal_id = submitted_principal_id
       AND session.status = 'ACTIVE' AND session.revoked_at IS NULL AND session.expires_at > effective_now;
    SELECT EXISTS (
        SELECT 1
          FROM iam.bootstrap_receipts AS receipt
         WHERE receipt.singleton
           AND receipt.organization_id = submitted_tenant_id
           AND receipt.administrator_principal_id = submitted_principal_id
    ) INTO retirable;
    INSERT INTO iam.audit_outbox (
        tenant_id, event_id, event_document, next_attempt_at,
        created_at, updated_at
    ) VALUES (
        submitted_tenant_id, submitted_audit_event->>'eventId',
        submitted_audit_event, effective_now, effective_now, effective_now
    );
    RETURN QUERY SELECT effective_now, retirable;
END
$function$;

DROP FUNCTION IF EXISTS iam.revoke_session(text,text,text,text,jsonb);
CREATE OR REPLACE FUNCTION iam.revoke_session(
    submitted_tenant_id text,
    submitted_session_id text,
    submitted_actor_principal_id text,
    submitted_decision_id text,
    submitted_audit_event jsonb,
    submitted_actor_session_id text
)
RETURNS TABLE (resource_version bigint, revoked_at timestamptz, applied boolean)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    effective_now timestamptz(6) := transaction_timestamp();
    stored iam.sessions%ROWTYPE;
    validation_now timestamptz(6);
    actor_generation bigint;
    own_other boolean;
    original iam.session_self_revocations%ROWTYPE;
    input_digest text;
BEGIN
    IF COALESCE(submitted_tenant_id,'') COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR COALESCE(submitted_session_id,'') COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR COALESCE(submitted_actor_principal_id,'') COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR COALESCE(submitted_actor_session_id,'') COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR (submitted_decision_id IS NOT NULL AND submitted_decision_id COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$') THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'session revocation is invalid';
    END IF;
    PERFORM set_config('matrix.iam_tenant_id', submitted_tenant_id, true);
    PERFORM 1 FROM iam.accounts AS organization
     WHERE organization.id=submitted_tenant_id AND organization.status='ACTIVE' FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='session organization is unavailable';
    END IF;
    -- Discover the immutable principal reference without locking the session
    -- ahead of password/reset/recovery, which all lock its principal first.
    SELECT * INTO stored FROM iam.sessions AS session
     WHERE session.tenant_id=submitted_tenant_id AND session.id=submitted_session_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='session is unavailable';
    END IF;
    -- Do not upgrade a decision's FK KEY SHARE to FOR UPDATE. Both identities
    -- are immutable references; NO KEY UPDATE serializes all credential/status
    -- writers without deadlocking two administrators' earlier decision FKs.
    PERFORM 1 FROM iam.principals AS principal
     WHERE principal.tenant_id=submitted_tenant_id AND principal.id IN(stored.principal_id,submitted_actor_principal_id)
     ORDER BY principal.id COLLATE "C" FOR NO KEY UPDATE;
    PERFORM 1 FROM iam.user_credentials c WHERE c.tenant_id=submitted_tenant_id
      AND c.principal_id IN(stored.principal_id,submitted_actor_principal_id) ORDER BY c.principal_id COLLATE "C" FOR SHARE;
    PERFORM 1 FROM iam.sessions s WHERE s.tenant_id=submitted_tenant_id AND s.id IN(submitted_session_id,submitted_actor_session_id)
      ORDER BY s.id COLLATE "C" FOR UPDATE;
    -- A valid caller can expire while waiting for a credential/session writer.
    -- Keep the original fact timestamp, but recheck eligibility at the locks.
    validation_now:=clock_timestamp();
    SELECT c.credential_version INTO actor_generation FROM iam.principals p
      JOIN iam.user_credentials c ON c.tenant_id=p.tenant_id AND c.principal_id=p.id
      JOIN iam.sessions s ON s.tenant_id=p.tenant_id AND s.principal_id=p.id AND s.id=submitted_actor_session_id
        AND s.status='ACTIVE' AND s.revoked_at IS NULL AND s.expires_at>validation_now AND s.credential_version=c.credential_version
        AND s.last_activity_at IS NOT NULL AND s.idle_timeout_seconds IS NOT NULL
        AND s.last_activity_at+make_interval(secs=>s.idle_timeout_seconds)>validation_now
      WHERE p.tenant_id=submitted_tenant_id AND p.id=submitted_actor_principal_id AND p.principal_type='USER'
        AND p.status='ACTIVE' AND p.deleted_at IS NULL AND (submitted_decision_id IS NULL OR NOT p.must_change_password);
    IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='session caller is unavailable'; END IF;
    SELECT * INTO stored
      FROM iam.sessions AS session
     WHERE session.tenant_id = submitted_tenant_id
       AND session.id = submitted_session_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'session is unavailable';
    END IF;
    IF submitted_decision_id IS NULL THEN
        IF stored.principal_id <> submitted_actor_principal_id
           OR submitted_audit_event ? 'iamDecisionId' THEN
            RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'session self-revocation is forbidden';
        END IF;
    ELSE
        PERFORM iam.assert_allowed_decision(
            submitted_tenant_id, submitted_actor_principal_id,
            submitted_decision_id, 'iam.session.revoke', 'SESSION', submitted_session_id
        ,'INSTANCE',NULL);
        IF submitted_audit_event->>'iamDecisionId' IS DISTINCT FROM submitted_decision_id THEN
            RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'session decision correlation is invalid';
        END IF;
    END IF;
    PERFORM iam.assert_audit_event(submitted_audit_event,submitted_tenant_id,
        'iam.session.revoked','SESSION',submitted_session_id,'SUCCEEDED');
    PERFORM iam.assert_user_audit_actor(submitted_tenant_id,submitted_actor_principal_id,submitted_audit_event);
    own_other:=submitted_decision_id IS NULL AND submitted_actor_session_id<>submitted_session_id;
    IF own_other THEN
        input_digest:=iam.self_session_revocation_digest(submitted_actor_session_id,submitted_session_id,submitted_audit_event->>'requestId');
        IF submitted_audit_event->>'requestDigest' IS DISTINCT FROM input_digest
            OR submitted_audit_event->>'correlationId' IS DISTINCT FROM submitted_audit_event->>'requestId' THEN
            RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='self session intent is invalid';
        END IF;
        SELECT r.* INTO original FROM iam.session_self_revocations r WHERE r.tenant_id=submitted_tenant_id
            AND r.user_id=submitted_actor_principal_id AND r.request_id=submitted_audit_event->>'requestId';
        IF FOUND THEN
            IF original.actor_session_id<>submitted_actor_session_id OR original.target_session_id<>submitted_session_id
                OR original.input_digest<>input_digest THEN
                RAISE EXCEPTION USING ERRCODE='P0002', MESSAGE='self session intent conflicts';
            END IF;
            RETURN QUERY SELECT original.resource_version,original.revoked_at,false;
            RETURN;
        END IF;
        IF stored.status<>'ACTIVE' OR stored.revoked_at IS NOT NULL OR stored.expires_at<=validation_now
            OR stored.credential_version IS DISTINCT FROM actor_generation
            OR stored.last_activity_at IS NULL OR stored.idle_timeout_seconds IS NULL
            OR stored.last_activity_at+make_interval(secs=>stored.idle_timeout_seconds)<=validation_now THEN
            RAISE EXCEPTION USING ERRCODE='P0002', MESSAGE='self session target is no longer available';
        END IF;
    END IF;
    IF stored.status = 'REVOKED' THEN
        RETURN QUERY SELECT stored.resource_version, stored.revoked_at, false;
        RETURN;
    END IF;
    UPDATE iam.sessions AS session
       SET status = 'REVOKED',
           resource_version = session.resource_version + 1,
           revoked_at = effective_now
     WHERE session.tenant_id = submitted_tenant_id
       AND session.id = submitted_session_id;
    INSERT INTO iam.audit_outbox (
        tenant_id, event_id, event_document, next_attempt_at,
        created_at, updated_at
    ) VALUES (
        submitted_tenant_id, submitted_audit_event->>'eventId',
        submitted_audit_event, effective_now, effective_now, effective_now
    );
    IF own_other THEN
        INSERT INTO iam.session_self_revocations(tenant_id,user_id,request_id,actor_session_id,target_session_id,input_digest,resource_version,revoked_at,event_id)
        VALUES(submitted_tenant_id,submitted_actor_principal_id,submitted_audit_event->>'requestId',submitted_actor_session_id,
            submitted_session_id,input_digest,stored.resource_version+1,effective_now,submitted_audit_event->>'eventId');
    END IF;
    RETURN QUERY SELECT stored.resource_version + 1, effective_now, true;
END
$function$;

CREATE OR REPLACE FUNCTION iam.revoke_other_sessions(
    submitted_tenant_id text,submitted_user_id text,submitted_actor_session_id text,submitted_audit_event jsonb
)
RETURNS TABLE(revoked_count bigint,completed_at timestamptz,applied boolean)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $function$
DECLARE effective_now timestamptz(6):=transaction_timestamp(); validation_now timestamptz(6);
    actor_generation bigint; input_digest text; affected bigint; original iam.session_other_revocations%ROWTYPE;
BEGIN
    IF COALESCE(submitted_tenant_id,'') COLLATE "C" !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        OR COALESCE(submitted_user_id,'') COLLATE "C" !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        OR COALESCE(submitted_actor_session_id,'') COLLATE "C" !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$' THEN
        RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='other session revocation is invalid';
    END IF;
    PERFORM set_config('matrix.iam_tenant_id',submitted_tenant_id,true);
    PERFORM 1 FROM iam.accounts a WHERE a.id=submitted_tenant_id AND a.status='ACTIVE' FOR SHARE;
    IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='session account is unavailable'; END IF;
    PERFORM 1 FROM iam.principals p WHERE p.tenant_id=submitted_tenant_id AND p.id=submitted_user_id
        AND p.principal_type='USER' AND p.status='ACTIVE' AND p.deleted_at IS NULL FOR NO KEY UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='session user is unavailable'; END IF;
    SELECT c.credential_version INTO actor_generation FROM iam.user_credentials c
        WHERE c.tenant_id=submitted_tenant_id AND c.principal_id=submitted_user_id FOR SHARE;
    IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='session credentials are unavailable'; END IF;
    PERFORM 1 FROM iam.sessions s WHERE s.tenant_id=submitted_tenant_id AND s.principal_id=submitted_user_id AND s.status='ACTIVE'
        ORDER BY s.id COLLATE "C" FOR UPDATE;
    validation_now:=clock_timestamp();
    IF NOT EXISTS(SELECT 1 FROM iam.sessions s WHERE s.tenant_id=submitted_tenant_id AND s.principal_id=submitted_user_id
        AND s.id=submitted_actor_session_id AND s.status='ACTIVE' AND s.revoked_at IS NULL AND s.expires_at>validation_now
        AND s.credential_version=actor_generation AND s.last_activity_at IS NOT NULL AND s.idle_timeout_seconds IS NOT NULL
        AND s.last_activity_at+make_interval(secs=>s.idle_timeout_seconds)>validation_now) THEN
        RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='session caller is unavailable';
    END IF;
    PERFORM iam.assert_audit_event(submitted_audit_event,submitted_tenant_id,
        'iam.session.others-revoked','PRINCIPAL',submitted_user_id,'SUCCEEDED');
    PERFORM iam.assert_user_audit_actor(submitted_tenant_id,submitted_user_id,submitted_audit_event);
    input_digest:=iam.other_session_revocation_digest(submitted_actor_session_id,submitted_audit_event->>'requestId');
    IF submitted_audit_event->>'requestDigest' IS DISTINCT FROM input_digest
        OR submitted_audit_event->>'correlationId' IS DISTINCT FROM submitted_audit_event->>'requestId'
        OR (submitted_audit_event-ARRAY['apiVersion','kind','eventId','tenantId','actor','action','target','result','requestId','correlationId','requestDigest','occurredAt'])<>'{}'::jsonb
        OR submitted_audit_event->'actor' IS DISTINCT FROM jsonb_build_object('type','USER','id',submitted_user_id)
        OR submitted_audit_event->'target' IS DISTINCT FROM jsonb_build_object('kind','PRINCIPAL','id',submitted_user_id) THEN
        RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='other session intent is invalid';
    END IF;
    SELECT r.* INTO original FROM iam.session_other_revocations r WHERE r.tenant_id=submitted_tenant_id
        AND r.user_id=submitted_user_id AND r.request_id=submitted_audit_event->>'requestId';
    IF FOUND THEN
        IF original.actor_session_id<>submitted_actor_session_id OR original.input_digest<>input_digest THEN
            RAISE EXCEPTION USING ERRCODE='P0002', MESSAGE='other session intent conflicts';
        END IF;
        RETURN QUERY SELECT original.revoked_count,original.completed_at,false;
        RETURN;
    END IF;
    WITH ended AS (
        UPDATE iam.sessions s SET status='REVOKED',resource_version=s.resource_version+1,revoked_at=effective_now
        WHERE s.tenant_id=submitted_tenant_id AND s.principal_id=submitted_user_id AND s.id<>submitted_actor_session_id
            AND s.status='ACTIVE' AND s.revoked_at IS NULL AND s.expires_at>validation_now AND s.credential_version=actor_generation
            AND s.last_activity_at IS NOT NULL AND s.idle_timeout_seconds IS NOT NULL
            AND s.last_activity_at+make_interval(secs=>s.idle_timeout_seconds)>validation_now
        RETURNING s.id,s.resource_version
    ) INSERT INTO iam.session_other_revocation_targets(tenant_id,user_id,request_id,session_id,resource_version)
        SELECT submitted_tenant_id,submitted_user_id,submitted_audit_event->>'requestId',e.id,e.resource_version FROM ended e;
    GET DIAGNOSTICS affected=ROW_COUNT;
    INSERT INTO iam.audit_outbox(tenant_id,event_id,event_document,next_attempt_at,created_at,updated_at)
        VALUES(submitted_tenant_id,submitted_audit_event->>'eventId',submitted_audit_event,effective_now,effective_now,effective_now);
    INSERT INTO iam.session_other_revocations(tenant_id,user_id,request_id,actor_session_id,input_digest,completed_at,revoked_count,event_id)
        VALUES(submitted_tenant_id,submitted_user_id,submitted_audit_event->>'requestId',submitted_actor_session_id,input_digest,
            effective_now,affected,submitted_audit_event->>'eventId');
    RETURN QUERY SELECT affected,effective_now,true;
END $function$;

CREATE OR REPLACE FUNCTION iam.login_session_contract_ready()
RETURNS boolean LANGUAGE plpgsql STABLE SET search_path=pg_catalog,pg_temp AS $function$
DECLARE expected record; entry pg_proc%ROWTYPE;
BEGIN
    FOR expected IN SELECT * FROM (VALUES('session_other_revocations',8),('session_other_revocation_targets',5)) e(relation_name,column_count) LOOP
        IF NOT EXISTS(SELECT 1 FROM pg_class c WHERE c.oid=to_regclass('iam.'||expected.relation_name) AND c.relkind='r'
            AND c.relowner='matrix_iam_owner'::regrole AND c.relrowsecurity AND c.relforcerowsecurity)
            OR (SELECT count(*) FROM pg_attribute a WHERE a.attrelid=to_regclass('iam.'||expected.relation_name) AND a.attnum>0 AND NOT a.attisdropped)<>expected.column_count
            OR (SELECT count(*) FROM pg_policies WHERE schemaname='iam' AND tablename=expected.relation_name)<>1
            OR NOT EXISTS(SELECT 1 FROM pg_policies WHERE schemaname='iam' AND tablename=expected.relation_name
                AND policyname='tenant_isolation' AND cmd='ALL' AND roles=ARRAY['public']::name[]
                AND qual='(tenant_id = iam.current_tenant_id())' AND with_check=qual)
            OR EXISTS(SELECT 1 FROM (VALUES('matrix_iam_api'),('matrix_iam_worker'),('matrix_iam_credential_recovery'),('public')) r(name)
                WHERE has_table_privilege(r.name,'iam.'||expected.relation_name,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
                    OR has_any_column_privilege(r.name,'iam.'||expected.relation_name,'SELECT,INSERT,UPDATE,REFERENCES')) THEN RETURN false; END IF;
    END LOOP;
    FOR expected IN SELECT * FROM (VALUES
        ('session_other_revocations','tenant_id','text'::regtype),('session_other_revocations','user_id','text'::regtype),
        ('session_other_revocations','request_id','text'::regtype),('session_other_revocations','actor_session_id','text'::regtype),
        ('session_other_revocations','input_digest','text'::regtype),('session_other_revocations','completed_at','timestamptz'::regtype),
        ('session_other_revocations','revoked_count','bigint'::regtype),('session_other_revocations','event_id','text'::regtype),
        ('session_other_revocation_targets','tenant_id','text'::regtype),('session_other_revocation_targets','user_id','text'::regtype),
        ('session_other_revocation_targets','request_id','text'::regtype),('session_other_revocation_targets','session_id','text'::regtype),
        ('session_other_revocation_targets','resource_version','bigint'::regtype)
    ) e(relation_name,name,data_type) LOOP
        IF NOT EXISTS(SELECT 1 FROM pg_attribute a WHERE a.attrelid=to_regclass('iam.'||expected.relation_name)
            AND a.attname=expected.name AND a.atttypid=expected.data_type AND a.attnotnull AND NOT a.attisdropped
            AND (expected.data_type<>'text'::regtype OR a.attcollation='"C"'::regcollation)) THEN RETURN false; END IF;
    END LOOP;
    FOR expected IN SELECT * FROM (VALUES
        ('session_other_revocations','session_other_revocations_pk','p',ARRAY['tenant_id','user_id','request_id'],NULL::text,NULL::text[],false),
        ('session_other_revocations','session_other_revocations_event_uq','u',ARRAY['tenant_id','event_id'],NULL,NULL::text[],false),
        ('session_other_revocations','session_other_revocations_actor_fk','f',ARRAY['tenant_id','user_id','actor_session_id'],'iam.sessions',ARRAY['tenant_id','principal_id','id'],false),
        ('session_other_revocations','session_other_revocations_event_fk','f',ARRAY['tenant_id','event_id'],'iam.audit_outbox',ARRAY['tenant_id','event_id'],false),
        ('session_other_revocation_targets','session_other_targets_pk','p',ARRAY['tenant_id','session_id'],NULL,NULL::text[],false),
        ('session_other_revocation_targets','session_other_targets_completion_fk','f',ARRAY['tenant_id','user_id','request_id'],'iam.session_other_revocations',ARRAY['tenant_id','user_id','request_id'],true),
        ('session_other_revocation_targets','session_other_targets_session_fk','f',ARRAY['tenant_id','user_id','session_id'],'iam.sessions',ARRAY['tenant_id','principal_id','id'],false)
    ) e(relation_name,name,kind,columns,reference_table,reference_columns,deferred) LOOP
        IF NOT EXISTS(SELECT 1 FROM pg_constraint c WHERE c.conrelid=to_regclass('iam.'||expected.relation_name)
            AND c.conname=expected.name AND c.contype::text=expected.kind AND c.convalidated AND c.condeferrable=expected.deferred AND c.condeferred=expected.deferred
            AND ARRAY(SELECT a.attname::text FROM unnest(c.conkey) WITH ORDINALITY k(number,position)
                JOIN pg_attribute a ON a.attrelid=c.conrelid AND a.attnum=k.number ORDER BY k.position)=expected.columns
            AND (expected.kind<>'f' OR (c.confrelid=to_regclass(expected.reference_table) AND c.confupdtype='a' AND c.confdeltype='a'
                AND ARRAY(SELECT a.attname::text FROM unnest(c.confkey) WITH ORDINALITY k(number,position)
                    JOIN pg_attribute a ON a.attrelid=c.confrelid AND a.attnum=k.number ORDER BY k.position)=expected.reference_columns))) THEN RETURN false; END IF;
    END LOOP;
    IF NOT EXISTS(SELECT 1 FROM pg_constraint WHERE conrelid='iam.session_other_revocations'::regclass
        AND conname='session_other_revocations_values_valid' AND contype='c' AND convalidated)
        OR NOT EXISTS(SELECT 1 FROM pg_constraint WHERE conrelid='iam.session_other_revocation_targets'::regclass
        AND conname='session_other_targets_version_valid' AND contype='c' AND convalidated) THEN RETURN false; END IF;
    IF to_regprocedure('iam.revoke_session(text,text,text,text,jsonb)') IS NOT NULL THEN RETURN false; END IF;
    IF NOT EXISTS(SELECT 1 FROM pg_class c WHERE c.oid=to_regclass('iam.session_self_revocations') AND c.relkind='r'
        AND c.relowner='matrix_iam_owner'::regrole AND c.relrowsecurity AND c.relforcerowsecurity) THEN RETURN false; END IF;
    IF (SELECT count(*) FROM pg_policies WHERE schemaname='iam' AND tablename='session_self_revocations')<>1 OR
       NOT EXISTS(SELECT 1 FROM pg_policies WHERE schemaname='iam' AND tablename='session_self_revocations'
        AND policyname='tenant_isolation' AND cmd='ALL' AND roles=ARRAY['public']::name[]
        AND qual='(tenant_id = iam.current_tenant_id())' AND with_check=qual) THEN RETURN false; END IF;
    IF EXISTS(SELECT 1 FROM (VALUES('matrix_iam_api'),('matrix_iam_worker'),('matrix_iam_credential_recovery'),('public')) r(name)
        WHERE has_table_privilege(r.name,'iam.session_self_revocations','SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
          OR has_any_column_privilege(r.name,'iam.session_self_revocations','SELECT,INSERT,UPDATE,REFERENCES')) THEN RETURN false; END IF;
    FOR expected IN SELECT * FROM (VALUES
        ('tenant_id','text'::regtype),('user_id','text'::regtype),('request_id','text'::regtype),
        ('actor_session_id','text'::regtype),('target_session_id','text'::regtype),('input_digest','text'::regtype),
        ('resource_version','bigint'::regtype),('revoked_at','timestamptz'::regtype),('event_id','text'::regtype)
    ) e(name,data_type) LOOP
        IF NOT EXISTS(SELECT 1 FROM pg_attribute a WHERE a.attrelid='iam.session_self_revocations'::regclass
            AND a.attname=expected.name AND a.atttypid=expected.data_type AND a.attnotnull AND NOT a.attisdropped
            AND (expected.data_type<>'text'::regtype OR a.attcollation='"C"'::regcollation)) THEN RETURN false; END IF;
    END LOOP;
    FOR expected IN SELECT * FROM (VALUES
        ('session_self_revocations_pk','p',ARRAY['tenant_id','user_id','request_id'],NULL::text,NULL::text[]),
        ('session_self_revocations_target_uq','u',ARRAY['tenant_id','target_session_id'],NULL::text,NULL::text[]),
        ('session_self_revocations_event_uq','u',ARRAY['tenant_id','event_id'],NULL::text,NULL::text[]),
        ('session_self_revocations_actor_fk','f',ARRAY['tenant_id','user_id','actor_session_id'],'iam.sessions',ARRAY['tenant_id','principal_id','id']),
        ('session_self_revocations_target_fk','f',ARRAY['tenant_id','user_id','target_session_id'],'iam.sessions',ARRAY['tenant_id','principal_id','id']),
        ('session_self_revocations_event_fk','f',ARRAY['tenant_id','event_id'],'iam.audit_outbox',ARRAY['tenant_id','event_id'])
    ) e(name,kind,columns,reference_table,reference_columns) LOOP
        IF NOT EXISTS(SELECT 1 FROM pg_constraint c WHERE c.conrelid='iam.session_self_revocations'::regclass
            AND c.conname=expected.name AND c.contype::text=expected.kind AND c.convalidated AND NOT c.condeferrable
            AND ARRAY(SELECT a.attname::text FROM unnest(c.conkey) WITH ORDINALITY k(number,position)
                JOIN pg_attribute a ON a.attrelid=c.conrelid AND a.attnum=k.number ORDER BY k.position)=expected.columns
            AND (expected.kind<>'f' OR (c.confrelid=to_regclass(expected.reference_table) AND c.confupdtype='a' AND c.confdeltype='a'
                AND ARRAY(SELECT a.attname::text FROM unnest(c.confkey) WITH ORDINALITY k(number,position)
                    JOIN pg_attribute a ON a.attrelid=c.confrelid AND a.attnum=k.number ORDER BY k.position)=expected.reference_columns))) THEN RETURN false; END IF;
    END LOOP;
    IF NOT EXISTS(SELECT 1 FROM pg_constraint c WHERE c.conrelid='iam.session_self_revocations'::regclass
        AND c.conname='session_self_revocations_values_valid' AND c.contype='c' AND c.convalidated) THEN RETURN false; END IF;
    FOR expected IN SELECT * FROM (VALUES
        ('session_other_revocations','other_session_history_immutable','iam.reject_policy_history_change()',27,false),
        ('session_other_revocations','other_session_history_no_truncate','iam.reject_policy_history_change()',34,false),
        ('session_other_revocation_targets','other_session_history_immutable','iam.reject_policy_history_change()',27,false),
        ('session_other_revocation_targets','other_session_history_no_truncate','iam.reject_policy_history_change()',34,false),
        ('session_other_revocations','other_session_completion_matches_evidence','iam.guard_other_session_completion()',5,true),
        ('audit_outbox','outbox_matches_other_session_completion','iam.guard_other_session_completion()',17,true),
        ('session_other_revocation_targets','other_session_target_before_seal','iam.guard_other_session_target()',7,false),
        ('session_other_revocation_targets','other_session_target_matches_state','iam.guard_other_session_target()',5,true),
        ('sessions','sessions_match_other_completion','iam.guard_other_session_target()',25,true),
        ('session_self_revocations','self_revocations_are_immutable','iam.reject_policy_history_change()',27,false),
        ('session_self_revocations','self_revocations_cannot_truncate','iam.reject_policy_history_change()',34,false),
        ('session_self_revocations','self_revocations_match_evidence','iam.guard_self_session_completion()',5,true),
        ('sessions','sessions_match_self_completion','iam.guard_self_session_completion()',25,true),
        ('audit_outbox','outbox_matches_self_completion','iam.guard_self_session_completion()',17,true)
    ) e(table_name,name,signature,event_type,deferred) LOOP
        IF NOT EXISTS(SELECT 1 FROM pg_trigger t WHERE t.tgrelid=to_regclass('iam.'||expected.table_name) AND t.tgname=expected.name
            AND NOT t.tgisinternal AND t.tgenabled='A' AND t.tgfoid=to_regprocedure(expected.signature) AND t.tgtype=expected.event_type
            AND t.tgdeferrable=expected.deferred AND t.tginitdeferred=expected.deferred AND t.tgqual IS NULL) THEN RETURN false; END IF;
    END LOOP;
    FOR expected IN SELECT * FROM (VALUES
        ('iam.revoke_other_sessions(text,text,text,jsonb)',true,ARRAY['submitted_tenant_id','submitted_user_id','submitted_actor_session_id',
            'submitted_audit_event','revoked_count','completed_at','applied']),
        ('iam.list_own_sessions(text,text,text,text)',true,ARRAY['tenant','user_id','current_session','after_id','id','status','issued_at','expires_at']),
        ('iam.revoke_session(text,text,text,text,jsonb,text)',true,ARRAY['submitted_tenant_id','submitted_session_id','submitted_actor_principal_id',
            'submitted_decision_id','submitted_audit_event','submitted_actor_session_id','resource_version','revoked_at','applied']),
        ('iam.lookup_session(text)',true,ARRAY['submitted_lookup_digest','organization_id','organization_display_name','organization_status',
            'organization_resource_version','organization_created_at','organization_updated_at','principal_id','principal_type','principal_login_name',
            'principal_display_name','principal_status','principal_must_change_password','principal_resource_version','principal_created_at','principal_updated_at',
            'session_id','session_status','session_issued_at','session_expires_at','session_revoked_at','verification_digest','policies','boundary','credential_generation'])
    ) e(signature,api_callable,names) LOOP
        SELECT p.* INTO entry FROM pg_proc p WHERE p.oid=to_regprocedure(expected.signature);
        IF NOT FOUND THEN RETURN false; END IF;
        IF entry.proowner<>'matrix_iam_owner'::regrole OR NOT entry.prosecdef OR NOT entry.proretset OR entry.prorettype<>'record'::regtype
            OR entry.proargnames IS DISTINCT FROM expected.names OR entry.pronargdefaults<>0 OR entry.provariadic<>0 OR entry.proisstrict
            OR entry.provolatile<>'v' OR entry.proparallel<>'u' OR entry.proconfig IS DISTINCT FROM ARRAY['search_path=pg_catalog, pg_temp']
            OR NOT has_function_privilege('matrix_iam_api',entry.oid,'EXECUTE')
            OR has_function_privilege('matrix_iam_worker',entry.oid,'EXECUTE') OR has_function_privilege('matrix_iam_credential_recovery',entry.oid,'EXECUTE')
            OR has_function_privilege('public',entry.oid,'EXECUTE') THEN RETURN false; END IF;
    END LOOP;
    IF NOT EXISTS(SELECT 1 FROM pg_proc p WHERE p.oid=to_regprocedure('iam.revoke_other_sessions(text,text,text,jsonb)')
        AND p.proallargtypes=ARRAY['text'::regtype::oid,'text'::regtype::oid,'text'::regtype::oid,'jsonb'::regtype::oid,
            'bigint'::regtype::oid,'timestamptz'::regtype::oid,'boolean'::regtype::oid]
        AND p.proargmodes=ARRAY['i','i','i','i','t','t','t']::"char"[])
       OR NOT EXISTS(SELECT 1 FROM pg_proc p WHERE p.oid=to_regprocedure('iam.list_own_sessions(text,text,text,text)')
        AND p.proallargtypes=ARRAY['text'::regtype::oid,'text'::regtype::oid,'text'::regtype::oid,'text'::regtype::oid,
            'text'::regtype::oid,'text'::regtype::oid,'timestamptz'::regtype::oid,'timestamptz'::regtype::oid]
        AND p.proargmodes=ARRAY['i','i','i','i','t','t','t','t']::"char"[])
       OR NOT EXISTS(SELECT 1 FROM pg_proc p WHERE p.oid=to_regprocedure('iam.revoke_session(text,text,text,text,jsonb,text)')
        AND p.proallargtypes=ARRAY['text'::regtype::oid,'text'::regtype::oid,'text'::regtype::oid,'text'::regtype::oid,
            'jsonb'::regtype::oid,'text'::regtype::oid,'bigint'::regtype::oid,'timestamptz'::regtype::oid,'boolean'::regtype::oid]
        AND p.proargmodes=ARRAY['i','i','i','i','i','i','t','t','t']::"char"[]) THEN RETURN false; END IF;
    FOR expected IN SELECT * FROM (VALUES
        ('iam.guard_other_session_target()',true,'trigger'::regtype),
        ('iam.guard_other_session_completion()',true,'trigger'::regtype),
        ('iam.other_session_revocation_digest(text,text)',false,'text'::regtype),
        ('iam.guard_self_session_completion()',true,'trigger'::regtype),
        ('iam.self_session_revocation_digest(text,text,text)',false,'text'::regtype),
        ('iam.login_session_contract_ready()',false,'boolean'::regtype)
    ) e(signature,defining,result_type) LOOP
        SELECT p.* INTO entry FROM pg_proc p WHERE p.oid=to_regprocedure(expected.signature);
        IF NOT FOUND THEN RETURN false; END IF;
        IF entry.proowner<>'matrix_iam_owner'::regrole OR entry.prosecdef<>expected.defining OR entry.proretset OR entry.prorettype<>expected.result_type
            OR entry.proconfig IS DISTINCT FROM ARRAY['search_path=pg_catalog, pg_temp']
            OR has_function_privilege('matrix_iam_api',entry.oid,'EXECUTE') OR has_function_privilege('matrix_iam_worker',entry.oid,'EXECUTE')
            OR has_function_privilege('matrix_iam_credential_recovery',entry.oid,'EXECUTE') OR has_function_privilege('public',entry.oid,'EXECUTE') THEN RETURN false; END IF;
    END LOOP;
    RETURN true;
END $function$;

DROP FUNCTION IF EXISTS iam.create_user(text,text,text,text,text,text,text,jsonb);
DROP FUNCTION IF EXISTS iam.create_user(text,text,text,text,text,text,text,jsonb,bigint);
CREATE OR REPLACE FUNCTION iam.create_user(
    submitted_tenant_id text,
    submitted_principal_id text,
    submitted_login_name text,
    submitted_display_name text,
    submitted_password_hash text,
    submitted_actor_principal_id text,
    submitted_actor_session_id text,
    submitted_decision_id text,
    submitted_boundary_id text,
    submitted_boundary_policy_id text,
    submitted_boundary_policy_version bigint,
    submitted_audit_event jsonb,
    submitted_settings_version bigint
)
RETURNS TABLE (created_at timestamptz, updated_at timestamptz)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    effective_now timestamptz(6) := transaction_timestamp();
    actor_is_root boolean := false;
    actor_boundary_policy_id text;
    boundary_policy iam.policies%ROWTYPE;
BEGIN
    IF submitted_tenant_id COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR submitted_principal_id COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR submitted_actor_principal_id COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR submitted_actor_session_id COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR submitted_decision_id COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR submitted_login_name COLLATE "C" !~ '^[a-z][a-z0-9._-]{2,63}$'
       OR length(submitted_display_name) NOT BETWEEN 1 AND 128
       OR btrim(submitted_display_name) <> submitted_display_name
       OR submitted_password_hash NOT LIKE '$matrix-iam-v1$argon2id$v=19$%'
       OR submitted_boundary_id IS NULL OR submitted_boundary_policy_id IS NULL
       OR submitted_boundary_policy_version IS NULL
       OR (submitted_boundary_policy_id='' AND
            (submitted_boundary_id<>'' OR submitted_boundary_policy_version<>0))
       OR (submitted_boundary_policy_id<>'' AND
            (submitted_boundary_policy_id COLLATE "C" !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
             OR submitted_boundary_id COLLATE "C" !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
             OR submitted_boundary_policy_version NOT BETWEEN 1 AND 9007199254740991))
       OR submitted_settings_version IS NULL OR submitted_settings_version NOT BETWEEN 1 AND 9007199254740991 THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'user mutation is invalid';
    END IF;
    PERFORM set_config('matrix.iam_tenant_id',submitted_tenant_id,true);
    PERFORM 1 FROM iam.accounts a WHERE a.id=submitted_tenant_id AND a.status='ACTIVE' FOR SHARE;
    IF NOT FOUND OR submitted_settings_version IS DISTINCT FROM (SELECT a.security_settings_version FROM iam.accounts a WHERE a.id=submitted_tenant_id) THEN
        RAISE EXCEPTION USING ERRCODE='P0002',MESSAGE='password settings changed concurrently';
    END IF;
    -- Credential, boundary, platform-binding and status writers take the same
    -- Account -> USER barrier. A waiting serializable request must retry and
    -- reauthorize rather than create an unbounded replacement identity.
    PERFORM 1 FROM iam.principals p
     WHERE p.tenant_id=submitted_tenant_id AND p.id=submitted_actor_principal_id
       AND p.principal_type='USER' AND p.status='ACTIVE' AND p.deleted_at IS NULL
       AND NOT p.must_change_password FOR NO KEY UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='user creator is unavailable'; END IF;
    PERFORM 1 FROM iam.user_credentials c JOIN iam.sessions s
      ON s.tenant_id=c.tenant_id AND s.principal_id=c.principal_id
     WHERE c.tenant_id=submitted_tenant_id AND c.principal_id=submitted_actor_principal_id
       AND s.id=submitted_actor_session_id AND s.status='ACTIVE' AND s.revoked_at IS NULL
       AND s.expires_at>clock_timestamp() AND s.credential_version=c.credential_version
       AND s.last_activity_at IS NOT NULL AND s.idle_timeout_seconds IS NOT NULL
       AND s.last_activity_at+make_interval(secs=>s.idle_timeout_seconds)>clock_timestamp()
     FOR SHARE OF c,s;
    IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='user creator session is unavailable'; END IF;
    PERFORM 1 FROM iam.account_roots r
     WHERE r.account_id=submitted_tenant_id AND r.principal_id=submitted_actor_principal_id FOR SHARE;
    actor_is_root:=FOUND;
    IF NOT actor_is_root THEN
        IF submitted_boundary_policy_id='' OR EXISTS(
            SELECT 1 FROM iam.policy_attachments a
             WHERE a.tenant_id=submitted_tenant_id AND a.target_kind='USER'
               AND a.target_id=submitted_actor_principal_id AND a.authority_scope='INSTALLATION'
               AND a.revoked_at IS NULL
        ) THEN
            RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='delegated user creator is unavailable';
        END IF;
        SELECT b.policy_id INTO actor_boundary_policy_id
          FROM iam.user_permission_boundaries b
         WHERE b.tenant_id=submitted_tenant_id AND b.user_id=submitted_actor_principal_id
           AND b.revoked_at IS NULL FOR SHARE;
        IF NOT FOUND OR actor_boundary_policy_id IS DISTINCT FROM submitted_boundary_policy_id THEN
            RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='delegated user boundary is unavailable';
        END IF;
    END IF;
    IF submitted_boundary_policy_id<>'' THEN
        SELECT * INTO boundary_policy FROM iam.policies p
         WHERE p.id=submitted_boundary_policy_id AND p.status='ACTIVE' AND p.authority_scope='TENANT'
           AND (p.owner_tenant_id IS NULL OR p.owner_tenant_id=submitted_tenant_id) FOR SHARE;
        IF NOT FOUND OR boundary_policy.resource_version<>submitted_boundary_policy_version THEN
            RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='user boundary policy revision conflicts';
        END IF;
        IF NOT actor_is_root AND (boundary_policy.management<>'CUSTOMER'
            OR boundary_policy.owner_tenant_id IS DISTINCT FROM submitted_tenant_id) THEN
            RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='delegated user boundary policy is unavailable';
        END IF;
        PERFORM 1 FROM iam.policy_versions v
         WHERE v.policy_id=boundary_policy.id AND v.id=boundary_policy.default_version_id
           AND v.authority_scope='TENANT' AND v.retired_at IS NULL FOR SHARE;
        IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='user boundary version is unavailable'; END IF;
    END IF;
    PERFORM iam.assert_allowed_decision(
        submitted_tenant_id, submitted_actor_principal_id,
        submitted_decision_id, 'iam.user.create', 'ACCOUNT', submitted_tenant_id
    ,'INSTANCE',NULL);
    PERFORM iam.assert_audit_event(
        submitted_audit_event, submitted_tenant_id,
        'iam.user.created', 'USER', submitted_principal_id, 'SUCCEEDED'
    );
    PERFORM iam.assert_user_audit_actor(
        submitted_tenant_id, submitted_actor_principal_id, submitted_audit_event
    );
    IF submitted_audit_event->>'iamDecisionId' IS DISTINCT FROM submitted_decision_id THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'user decision correlation is invalid';
    END IF;
    INSERT INTO iam.principals (
        tenant_id, id, principal_type, login_name, display_name, status,
        must_change_password, resource_version, created_at, updated_at
    ) VALUES (
        submitted_tenant_id, submitted_principal_id, 'USER', submitted_login_name,
        submitted_display_name, 'ACTIVE', true, 1, effective_now, effective_now
    );
    INSERT INTO iam.user_credentials (
        tenant_id, principal_id, password_hash, changed_at
    ) VALUES (
        submitted_tenant_id, submitted_principal_id,
        submitted_password_hash, effective_now
    );
    INSERT INTO iam.login_index (login_name, tenant_id, principal_id)
    VALUES (submitted_login_name, submitted_tenant_id, submitted_principal_id);
    IF submitted_boundary_policy_id<>'' THEN
        INSERT INTO iam.user_permission_boundaries(
            tenant_id,id,user_id,policy_id,resource_version,created_at,updated_at
        ) VALUES (
            submitted_tenant_id,submitted_boundary_id,submitted_principal_id,
            submitted_boundary_policy_id,1,effective_now,effective_now
        );
    END IF;
    INSERT INTO iam.audit_outbox (
        tenant_id, event_id, event_document, next_attempt_at,
        created_at, updated_at
    ) VALUES (
        submitted_tenant_id, submitted_audit_event->>'eventId',
        submitted_audit_event, effective_now, effective_now, effective_now
    );
    RETURN QUERY SELECT effective_now, effective_now;
END
$function$;

CREATE OR REPLACE FUNCTION iam.lookup_policy(submitted_tenant_id text, submitted_policy_id text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE result jsonb;
BEGIN
    IF COALESCE(submitted_tenant_id,'') COLLATE "C" !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR COALESCE(submitted_policy_id,'') COLLATE "C" !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$' THEN
        RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='policy reference is invalid';
    END IF;
    PERFORM set_config('matrix.iam_tenant_id',submitted_tenant_id,true);
    SELECT jsonb_strip_nulls(jsonb_build_object(
        'apiVersion','iam.matrix.xiak.com/v1','kind','Policy','id',p.id,
        'management',p.management,'accountId',p.owner_tenant_id,'displayName',p.display_name,
        'scope',p.authority_scope,'status',p.status,'defaultVersionId',p.default_version_id,
        'resourceVersion',p.resource_version,'createdAt',p.created_at,'updatedAt',p.updated_at))
      INTO result FROM iam.policies AS p
     WHERE p.id=submitted_policy_id AND (p.owner_tenant_id IS NULL OR p.owner_tenant_id=submitted_tenant_id);
    RETURN result;
END $function$;

CREATE OR REPLACE FUNCTION iam.lookup_policy_attachment(submitted_tenant_id text, submitted_attachment_id text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE result jsonb;
BEGIN
    IF COALESCE(submitted_tenant_id,'') COLLATE "C" !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR COALESCE(submitted_attachment_id,'') COLLATE "C" !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$' THEN
        RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='policy attachment reference is invalid';
    END IF;
    PERFORM set_config('matrix.iam_tenant_id',submitted_tenant_id,true);
    SELECT jsonb_strip_nulls(jsonb_build_object(
        'apiVersion','iam.matrix.xiak.com/v1','kind','PolicyAttachment','id',a.id,'accountId',a.tenant_id,
        'target',jsonb_build_object('kind',a.target_kind,'id',a.target_id),'policyId',a.policy_id,
        'scope',a.authority_scope,'installationId',a.installation_id,'resourceVersion',a.resource_version,
        'createdAt',a.created_at,'updatedAt',a.updated_at,'revokedAt',a.revoked_at))
      INTO result FROM iam.policy_attachments AS a
     WHERE a.tenant_id=submitted_tenant_id AND a.id=submitted_attachment_id;
    RETURN result;
END $function$;

CREATE OR REPLACE FUNCTION iam.list_policies(
    submitted_tenant_id text, submitted_actor_principal_id text, submitted_decision_id text, submitted_scope text
)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    installation text;
    items jsonb;
BEGIN
    IF submitted_scope IS NULL OR submitted_scope NOT IN ('TENANT','INSTALLATION') THEN
        RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='policy directory scope is invalid';
    END IF;
    PERFORM set_config('matrix.iam_tenant_id',submitted_tenant_id,true);
    IF NOT EXISTS(SELECT 1 FROM iam.principals AS p JOIN iam.accounts AS o ON o.id=p.tenant_id
        WHERE p.tenant_id=submitted_tenant_id AND p.id=submitted_actor_principal_id
          AND p.principal_type='USER' AND p.status='ACTIVE' AND NOT p.must_change_password AND o.status='ACTIVE') THEN
        RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='policy directory actor is unavailable';
    END IF;
    IF submitted_scope='INSTALLATION' THEN
        SELECT installation_id INTO installation FROM iam.bootstrap_receipts WHERE organization_id=submitted_tenant_id;
        IF installation IS NULL THEN
            RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='policy directory installation is unavailable';
        END IF;
        PERFORM iam.assert_allowed_decision(submitted_tenant_id,submitted_actor_principal_id,submitted_decision_id,
            'iam.platform-policy.list','INSTALLATION',installation,'INSTANCE',NULL);
    ELSE
        PERFORM iam.assert_allowed_decision(submitted_tenant_id,submitted_actor_principal_id,submitted_decision_id,
            'iam.policy.list','ACCOUNT',submitted_tenant_id,'INSTANCE',NULL);
    END IF;
    SELECT COALESCE(jsonb_agg(jsonb_strip_nulls(jsonb_build_object(
        'apiVersion','iam.matrix.xiak.com/v1','kind','Policy','id',p.id,'management',p.management,
        'accountId',p.owner_tenant_id,'displayName',p.display_name,'scope',p.authority_scope,'status',p.status,
        'defaultVersionId',p.default_version_id,'resourceVersion',p.resource_version,
        'createdAt',p.created_at,'updatedAt',p.updated_at)) ORDER BY p.id COLLATE "C"),'[]'::jsonb)
      INTO items FROM (SELECT * FROM iam.policies
        WHERE authority_scope=submitted_scope AND status='ACTIVE' AND (owner_tenant_id IS NULL OR owner_tenant_id=submitted_tenant_id)
        ORDER BY id COLLATE "C" LIMIT 257) AS p;
    IF jsonb_array_length(items)>256 THEN
        RAISE EXCEPTION USING ERRCODE='54000', MESSAGE='policy directory exceeds its read budget';
    END IF;
    RETURN jsonb_strip_nulls(jsonb_build_object('apiVersion','iam.matrix.xiak.com/v1','kind','PolicyList',
        'accountId',submitted_tenant_id,'scope',submitted_scope,'installationId',installation,'items',items));
END $function$;

DROP FUNCTION IF EXISTS iam.create_policy_attachment(text,text,text,text,bigint,text,text,jsonb);
DROP FUNCTION IF EXISTS iam.create_policy_attachment(text,text,text,text,text,bigint,text,text,jsonb);
CREATE OR REPLACE FUNCTION iam.create_policy_attachment(
    submitted_tenant_id text, submitted_attachment_id text, submitted_target_kind text, submitted_target_id text,
    submitted_policy_id text, submitted_policy_version bigint, submitted_actor_principal_id text,
    submitted_decision_id text, submitted_audit_event jsonb, actor_session_id text
)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    effective_now timestamptz(6) := transaction_timestamp();
    stored iam.policy_attachments%ROWTYPE;
    policy iam.policies%ROWTYPE;
    target_user iam.principals%ROWTYPE;
    action_name text;
    event_action text;
    delegation jsonb;
BEGIN
    IF COALESCE(submitted_tenant_id,'') COLLATE "C" !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR COALESCE(submitted_attachment_id,'') COLLATE "C" !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR submitted_target_kind IS NULL OR submitted_target_kind NOT IN ('USER','GROUP','ROLE')
       OR COALESCE(actor_session_id,'') COLLATE "C" !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR COALESCE(submitted_target_id,'') COLLATE "C" !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR COALESCE(submitted_policy_id,'') COLLATE "C" !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR submitted_policy_version IS NULL OR submitted_policy_version NOT BETWEEN 1 AND 9007199254740991 THEN
        RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='policy attachment input is invalid';
    END IF;
    PERFORM set_config('matrix.iam_tenant_id',submitted_tenant_id,true);
    PERFORM 1 FROM iam.accounts WHERE id=submitted_tenant_id AND status='ACTIVE' FOR SHARE;
    IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='account is unavailable'; END IF;
    -- Lock the complete real USER set in one stable order: actor, direct USER
    -- target, or every current member of a Group target. Credential, logout,
    -- membership and platform-grant writers serialize on these rows.
    -- The decision already holds an actor FK KEY SHARE: protect mutable
    -- identity state without competing to upgrade that immutable key reference.
    PERFORM 1 FROM iam.principals p WHERE p.tenant_id=submitted_tenant_id
        AND (p.id=submitted_actor_principal_id
          OR (submitted_target_kind='USER' AND p.id=submitted_target_id)
          OR (submitted_target_kind='GROUP' AND EXISTS(
              SELECT 1 FROM iam.group_memberships AS membership
               WHERE membership.tenant_id=submitted_tenant_id
                 AND membership.group_id=submitted_target_id
                 AND membership.user_id=p.id AND membership.removed_at IS NULL)))
        ORDER BY p.id FOR NO KEY UPDATE;
    PERFORM 1 FROM iam.principals p WHERE p.tenant_id=submitted_tenant_id AND p.id=submitted_actor_principal_id
        AND p.principal_type='USER' AND p.status='ACTIVE' AND p.deleted_at IS NULL AND NOT p.must_change_password;
    IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='attachment actor is unavailable'; END IF;
    PERFORM 1 FROM iam.user_credentials c JOIN iam.sessions s
        ON s.tenant_id=c.tenant_id AND s.principal_id=c.principal_id
        WHERE c.tenant_id=submitted_tenant_id AND c.principal_id=submitted_actor_principal_id AND s.id=actor_session_id
          AND s.status='ACTIVE' AND s.revoked_at IS NULL AND s.expires_at>clock_timestamp()
          AND s.credential_version=c.credential_version AND s.last_activity_at IS NOT NULL AND s.idle_timeout_seconds IS NOT NULL
          AND s.last_activity_at+make_interval(secs=>s.idle_timeout_seconds)>clock_timestamp() FOR SHARE OF c,s;
    IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='attachment session is unavailable'; END IF;
    IF submitted_target_kind='USER' THEN
        SELECT * INTO target_user FROM iam.principals
         WHERE tenant_id=submitted_tenant_id AND id=submitted_target_id AND principal_type='USER' AND status='ACTIVE'
           AND deleted_at IS NULL FOR NO KEY UPDATE;
        IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='attachment target is unavailable'; END IF;
    ELSIF submitted_target_kind='GROUP' THEN
        -- The delegation helper locks every current member/boundary before the
        -- Group barrier so membership and attachment writers share one order.
        NULL;
    ELSE
        -- The delegation helper locks the actor ceiling before the Role and
        -- its boundary. Doing that here in the opposite order deadlocks with
        -- a ceiling default-version writer.
        NULL;
    END IF;
    SELECT * INTO policy FROM iam.policies
     WHERE id=submitted_policy_id AND status='ACTIVE'
       AND (owner_tenant_id IS NULL OR owner_tenant_id=submitted_tenant_id);
    IF NOT FOUND OR policy.authority_scope NOT IN ('TENANT','INSTALLATION')
       OR (submitted_target_kind IN ('GROUP','ROLE') AND policy.authority_scope<>'TENANT') THEN
        RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='attachment policy is unavailable';
    END IF;
    IF policy.resource_version <> submitted_policy_version THEN
        RAISE EXCEPTION USING ERRCODE='23505', MESSAGE='policy revision conflicts';
    END IF;
    IF policy.authority_scope='INSTALLATION' AND (target_user.must_change_password OR NOT EXISTS (
        SELECT 1 FROM iam.bootstrap_receipts WHERE organization_id=submitted_tenant_id
    )) THEN RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='platform target is unavailable'; END IF;
    action_name := CASE WHEN submitted_target_kind='GROUP' THEN 'iam.group-policy-attachment.create'
                   WHEN submitted_target_kind='ROLE' THEN 'iam.role-policy-attachment.create'
                   WHEN policy.authority_scope='INSTALLATION' THEN 'iam.platform-policy-attachment.create'
                   ELSE 'iam.policy-attachment.create' END;
    event_action := CASE policy.authority_scope WHEN 'INSTALLATION' THEN 'iam.platform-policy-attachment.created'
                    ELSE 'iam.policy-attachment.created' END;
    PERFORM iam.assert_allowed_decision(submitted_tenant_id,submitted_actor_principal_id,submitted_decision_id,
        action_name,submitted_target_kind,submitted_target_id,'INSTANCE',NULL);
    delegation:=iam.lock_policy_attachment_delegation(submitted_tenant_id,submitted_actor_principal_id,
        submitted_decision_id,action_name,submitted_target_kind,submitted_target_id,policy.authority_scope,policy.id);
    IF delegation IS NULL THEN
        RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='policy attachment delegation is unavailable';
    END IF;
    -- The helper holds the attached policy and, for delegated tenant writes,
    -- the common ceiling in stable order. Re-read every mutable policy field
    -- after that barrier instead of trusting the pre-lock action selection.
    SELECT * INTO policy FROM iam.policies
     WHERE id=submitted_policy_id AND status='ACTIVE'
       AND (owner_tenant_id IS NULL OR owner_tenant_id=submitted_tenant_id);
    IF NOT FOUND OR policy.authority_scope NOT IN ('TENANT','INSTALLATION')
       OR (submitted_target_kind IN ('GROUP','ROLE') AND policy.authority_scope<>'TENANT')
       OR policy.resource_version<>submitted_policy_version THEN
        RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='policy revision conflicts';
    END IF;
    submitted_audit_event:=jsonb_set(submitted_audit_event,'{authorityEvidenceDigest}',
      to_jsonb(iam.policy_attachment_authority_evidence_digest(
        submitted_audit_event->>'requestDigest',delegation)),true);
    PERFORM iam.assert_audit_event(submitted_audit_event,submitted_tenant_id,event_action,'POLICY_ATTACHMENT',submitted_attachment_id,'SUCCEEDED');
    PERFORM iam.assert_user_audit_actor(submitted_tenant_id,submitted_actor_principal_id,submitted_audit_event);
    IF submitted_audit_event->>'iamDecisionId' IS DISTINCT FROM submitted_decision_id THEN
        RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='attachment decision correlation is invalid';
    END IF;
    SELECT * INTO stored FROM iam.policy_attachments
     WHERE tenant_id=submitted_tenant_id AND id=submitted_attachment_id FOR UPDATE;
    IF FOUND THEN
        IF stored.target_kind<>submitted_target_kind OR stored.target_id<>submitted_target_id
           OR stored.policy_id<>submitted_policy_id OR stored.revoked_at IS NOT NULL
           OR NOT EXISTS (SELECT 1 FROM iam.audit_outbox WHERE tenant_id=submitted_tenant_id
               AND event_document->>'action'=event_action AND event_document#>>'{target,id}'=stored.id
               AND event_document->>'requestId'=submitted_audit_event->>'requestId'
               AND event_document->>'requestDigest'=submitted_audit_event->>'requestDigest'
               AND event_document->>'authorityEvidenceDigest'=submitted_audit_event->>'authorityEvidenceDigest'
               AND event_document#>>'{actor,id}'=submitted_actor_principal_id) THEN
            RAISE EXCEPTION USING ERRCODE='23505', MESSAGE='attachment intent conflicts';
        END IF;
        RETURN iam.lookup_policy_attachment(submitted_tenant_id,stored.id);
    END IF;
    IF submitted_target_kind='GROUP' THEN
        PERFORM iam.bump_group_authorization_generation(submitted_tenant_id,submitted_target_id);
    END IF;
    INSERT INTO iam.policy_attachments(tenant_id,id,target_kind,target_id,policy_id,delegation_ceiling_policy_id,
        resource_version,created_at,updated_at)
    VALUES(submitted_tenant_id,submitted_attachment_id,submitted_target_kind,submitted_target_id,submitted_policy_id,
        CASE WHEN delegation->'targetBoundary'->>'state'='GROUP_BOUND'
          THEN delegation#>>'{targetBoundary,ceilingPolicyId}' END,1,effective_now,effective_now);
    IF submitted_target_kind='ROLE' THEN
        UPDATE iam.roles r SET security_generation=r.security_generation+1 WHERE r.tenant_id=submitted_tenant_id AND r.id=submitted_target_id;
    END IF;
    INSERT INTO iam.audit_outbox(tenant_id,event_id,event_document,next_attempt_at,created_at,updated_at)
    VALUES(submitted_tenant_id,submitted_audit_event->>'eventId',submitted_audit_event,effective_now,effective_now,effective_now);
    RETURN iam.lookup_policy_attachment(submitted_tenant_id,submitted_attachment_id);
END $function$;

DROP FUNCTION IF EXISTS iam.revoke_policy_attachment(text,text,text,text,jsonb);
DROP FUNCTION IF EXISTS iam.revoke_policy_attachment(text,text,bigint,text,text,jsonb);
CREATE OR REPLACE FUNCTION iam.revoke_policy_attachment(
    submitted_tenant_id text, submitted_attachment_id text, submitted_resource_version bigint,
    submitted_actor_principal_id text, submitted_decision_id text, submitted_audit_event jsonb, actor_session_id text
)
RETURNS TABLE(resource_version bigint, revoked_at timestamptz, applied boolean)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    effective_now timestamptz(6) := transaction_timestamp();
    stored iam.policy_attachments%ROWTYPE;
    action_name text;
    event_action text;
    initial_target_kind text;
    initial_target_id text;
    initial_policy_id text;
    initial_scope text;
    delegation jsonb;
BEGIN
    IF COALESCE(submitted_tenant_id,'') COLLATE "C" !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR COALESCE(submitted_attachment_id,'') COLLATE "C" !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR COALESCE(actor_session_id,'') COLLATE "C" !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR submitted_resource_version IS NULL OR submitted_resource_version NOT BETWEEN 1 AND 9007199254740991 THEN
        RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='attachment revocation input is invalid';
    END IF;
    PERFORM set_config('matrix.iam_tenant_id',submitted_tenant_id,true);
    PERFORM 1 FROM iam.accounts WHERE id=submitted_tenant_id AND status='ACTIVE' FOR SHARE;
    IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='account is unavailable'; END IF;
    SELECT * INTO stored FROM iam.policy_attachments
     WHERE tenant_id=submitted_tenant_id AND id=submitted_attachment_id;
    IF NOT FOUND OR stored.target_kind NOT IN ('USER','GROUP','ROLE') OR stored.authority_scope NOT IN ('TENANT','INSTALLATION')
       OR (stored.target_kind IN ('GROUP','ROLE') AND stored.authority_scope<>'TENANT') THEN
        RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='attachment is unavailable';
    END IF;
    initial_target_kind:=stored.target_kind; initial_target_id:=stored.target_id;
    initial_policy_id:=stored.policy_id; initial_scope:=stored.authority_scope;
    -- The immutable target may be read before locking; mutation locks always
    -- start with the same complete sorted actor/USER set as attachment
    -- creation, including every current Group member.
    PERFORM 1 FROM iam.principals p WHERE p.tenant_id=submitted_tenant_id
        AND (p.id=submitted_actor_principal_id
          OR (stored.target_kind='USER' AND p.id=stored.target_id)
          OR (stored.target_kind='GROUP' AND EXISTS(
              SELECT 1 FROM iam.group_memberships AS membership
               WHERE membership.tenant_id=submitted_tenant_id
                 AND membership.group_id=stored.target_id
                 AND membership.user_id=p.id AND membership.removed_at IS NULL)))
        ORDER BY p.id FOR NO KEY UPDATE;
    PERFORM 1 FROM iam.principals p WHERE p.tenant_id=submitted_tenant_id AND p.id=submitted_actor_principal_id
        AND p.principal_type='USER' AND p.status='ACTIVE' AND p.deleted_at IS NULL AND NOT p.must_change_password;
    IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='attachment actor is unavailable'; END IF;
    PERFORM 1 FROM iam.user_credentials c JOIN iam.sessions s
        ON s.tenant_id=c.tenant_id AND s.principal_id=c.principal_id
        WHERE c.tenant_id=submitted_tenant_id AND c.principal_id=submitted_actor_principal_id AND s.id=actor_session_id
          AND s.status='ACTIVE' AND s.revoked_at IS NULL AND s.expires_at>clock_timestamp()
          AND s.credential_version=c.credential_version AND s.last_activity_at IS NOT NULL AND s.idle_timeout_seconds IS NOT NULL
          AND s.last_activity_at+make_interval(secs=>s.idle_timeout_seconds)>clock_timestamp() FOR SHARE OF c,s;
    IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='attachment session is unavailable'; END IF;
    IF stored.target_kind='GROUP' THEN
        -- lock_policy_attachment_delegation owns the member/boundary/Group
        -- order and verifies the immutable ceiling before the attachment row.
        NULL;
    ELSIF stored.target_kind='ROLE' THEN
        -- The delegation helper owns the ceiling -> Role -> Role boundary
        -- order for root and delegated revocations alike.
        NULL;
    ELSE
        PERFORM 1 FROM iam.principals WHERE tenant_id=submitted_tenant_id AND id=stored.target_id FOR NO KEY UPDATE;
    END IF;
    action_name := CASE WHEN stored.target_kind='GROUP' THEN 'iam.group-policy-attachment.revoke'
                   WHEN stored.target_kind='ROLE' THEN 'iam.role-policy-attachment.revoke'
                   WHEN stored.authority_scope='INSTALLATION' THEN 'iam.platform-policy-attachment.revoke'
                   ELSE 'iam.policy-attachment.revoke' END;
    event_action := CASE stored.authority_scope WHEN 'INSTALLATION' THEN 'iam.platform-policy-attachment.revoked'
                    ELSE 'iam.policy-attachment.revoked' END;
    PERFORM iam.assert_allowed_decision(submitted_tenant_id,submitted_actor_principal_id,submitted_decision_id,
        action_name,'POLICY_ATTACHMENT',submitted_attachment_id,'INSTANCE',NULL);
    delegation:=iam.lock_policy_attachment_delegation(submitted_tenant_id,submitted_actor_principal_id,
        submitted_decision_id,action_name,stored.target_kind,stored.target_id,stored.authority_scope,stored.policy_id);
    IF delegation IS NULL THEN
        RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='policy attachment delegation is unavailable';
    END IF;
    SELECT * INTO stored FROM iam.policy_attachments
     WHERE tenant_id=submitted_tenant_id AND id=submitted_attachment_id FOR UPDATE;
    IF NOT FOUND OR stored.target_kind IS DISTINCT FROM initial_target_kind
      OR stored.target_id IS DISTINCT FROM initial_target_id OR stored.policy_id IS DISTINCT FROM initial_policy_id
      OR stored.authority_scope IS DISTINCT FROM initial_scope THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='attachment changed during revocation';
    END IF;
    IF stored.target_kind='USER' AND stored.policy_id='system.account-administrator' AND EXISTS (
        SELECT 1 FROM iam.account_roots WHERE account_id=submitted_tenant_id AND principal_id=stored.target_id
    ) THEN RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='primary authority is protected'; END IF;
    submitted_audit_event:=jsonb_set(submitted_audit_event,'{authorityEvidenceDigest}',
      to_jsonb(iam.policy_attachment_authority_evidence_digest(
        submitted_audit_event->>'requestDigest',delegation)),true);
    PERFORM iam.assert_audit_event(submitted_audit_event,submitted_tenant_id,event_action,'POLICY_ATTACHMENT',submitted_attachment_id,'SUCCEEDED');
    PERFORM iam.assert_user_audit_actor(submitted_tenant_id,submitted_actor_principal_id,submitted_audit_event);
    IF submitted_audit_event->>'iamDecisionId' IS DISTINCT FROM submitted_decision_id THEN
        RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='attachment decision correlation is invalid';
    END IF;
    IF stored.revoked_at IS NOT NULL THEN
        IF stored.resource_version<>submitted_resource_version+1 OR NOT EXISTS (
            SELECT 1 FROM iam.audit_outbox WHERE tenant_id=submitted_tenant_id
            AND event_document->>'action'=event_action AND event_document#>>'{target,id}'=stored.id
            AND event_document->>'requestId'=submitted_audit_event->>'requestId'
            AND event_document->>'requestDigest'=submitted_audit_event->>'requestDigest'
            AND event_document->>'authorityEvidenceDigest'=submitted_audit_event->>'authorityEvidenceDigest'
            AND event_document#>>'{actor,id}'=submitted_actor_principal_id
        ) THEN RAISE EXCEPTION USING ERRCODE='23505', MESSAGE='revocation intent conflicts'; END IF;
        RETURN QUERY SELECT stored.resource_version,stored.revoked_at,false;
        RETURN;
    END IF;
    IF stored.resource_version<>submitted_resource_version OR stored.resource_version=9007199254740991 THEN
        RAISE EXCEPTION USING ERRCODE='23505', MESSAGE='attachment revision conflicts';
    END IF;
    IF stored.target_kind='GROUP' THEN
        PERFORM iam.bump_group_authorization_generation(submitted_tenant_id,stored.target_id);
    END IF;
    UPDATE iam.policy_attachments AS attachment SET resource_version=stored.resource_version+1,
        updated_at=effective_now,revoked_at=effective_now
     WHERE attachment.tenant_id=submitted_tenant_id AND attachment.id=submitted_attachment_id;
    IF stored.target_kind='ROLE' THEN
        UPDATE iam.roles r SET security_generation=r.security_generation+1 WHERE r.tenant_id=submitted_tenant_id AND r.id=stored.target_id;
    END IF;
    INSERT INTO iam.audit_outbox(tenant_id,event_id,event_document,next_attempt_at,created_at,updated_at)
    VALUES(submitted_tenant_id,submitted_audit_event->>'eventId',submitted_audit_event,effective_now,effective_now,effective_now);
    RETURN QUERY SELECT stored.resource_version+1,effective_now,true;
END $function$;

DROP FUNCTION IF EXISTS iam.claim_audit_event(text, integer);
CREATE FUNCTION iam.claim_audit_event(
    submitted_worker_id text,
    submitted_lease_seconds integer
)
RETURNS TABLE (
    tenant_id text,
    event_id text,
    event_document jsonb,
    attempts integer,
    fencing_token bigint,
    lease_expires_at timestamptz,
    installation_id text
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
BEGIN
    IF COALESCE(submitted_worker_id, '') COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR submitted_lease_seconds IS NULL
       OR submitted_lease_seconds NOT BETWEEN 1 AND 300 THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'Audit claim input is invalid';
    END IF;
    PERFORM set_config('matrix.iam_dispatcher', 'trusted', true);
    RETURN QUERY
    WITH candidate AS (
        SELECT outbox.tenant_id, outbox.event_id
          FROM iam.audit_outbox AS outbox
         WHERE outbox.attempts < 100
           -- Match the partial index directly so ORDER BY can stop at the
           -- first eligible row instead of sorting both deadline branches.
           AND outbox.status IN ('PENDING', 'RETRY', 'IN_FLIGHT')
           AND (
                (
                    outbox.status IN ('PENDING', 'RETRY')
                    AND outbox.next_attempt_at <= transaction_timestamp()
                )
                OR (
                    outbox.status = 'IN_FLIGHT'
                    AND outbox.lease_expires_at <= transaction_timestamp()
                )
           )
         ORDER BY outbox.created_at, outbox.event_id
         FOR UPDATE SKIP LOCKED
         LIMIT 1
    ), claimed AS (
        UPDATE iam.audit_outbox AS outbox
           SET status = 'IN_FLIGHT',
               attempts = outbox.attempts + 1,
               fencing_token = outbox.fencing_token + 1,
               worker_id = submitted_worker_id,
               lease_expires_at = transaction_timestamp()
                    + make_interval(secs => submitted_lease_seconds),
               error_code = NULL,
               updated_at = transaction_timestamp()
          FROM candidate
         WHERE outbox.tenant_id = candidate.tenant_id
           AND outbox.event_id = candidate.event_id
        RETURNING outbox.*
    )
    SELECT claimed.tenant_id, claimed.event_id, claimed.event_document,
           claimed.attempts, claimed.fencing_token, claimed.lease_expires_at,
           COALESCE(receipt.installation_id, '')
      FROM claimed
      LEFT JOIN iam.bootstrap_receipts AS receipt
        ON receipt.organization_id = claimed.tenant_id;
END
$function$;

CREATE OR REPLACE FUNCTION iam.complete_audit_event(
    submitted_event_id text,
    submitted_worker_id text,
    submitted_fencing_token bigint,
    submitted_outcome text,
    submitted_retry_seconds integer,
    submitted_error_code text
)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    changed integer;
BEGIN
    IF submitted_outcome IS NULL
       OR submitted_outcome NOT IN ('DELIVERED', 'RETRY', 'DEAD_LETTER')
       OR COALESCE(submitted_event_id, '') COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR COALESCE(submitted_worker_id, '') COLLATE "C"
            !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR submitted_fencing_token IS NULL
       OR submitted_fencing_token NOT BETWEEN 1 AND 9007199254740991
       OR submitted_retry_seconds IS NULL
       OR (submitted_outcome = 'RETRY' AND submitted_retry_seconds NOT BETWEEN 1 AND 86400)
       OR (submitted_outcome <> 'RETRY' AND submitted_retry_seconds <> 0)
       OR (submitted_outcome = 'DEAD_LETTER'
            AND COALESCE(submitted_error_code, '') COLLATE "C"
                !~ '^[a-z][a-z0-9.]{2,127}$')
       OR (submitted_outcome <> 'DEAD_LETTER'
            AND submitted_error_code IS NOT NULL) THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'Audit completion input is invalid';
    END IF;
    PERFORM set_config('matrix.iam_dispatcher', 'trusted', true);
    UPDATE iam.audit_outbox AS outbox
       SET status = submitted_outcome,
           worker_id = NULL,
           lease_expires_at = NULL,
           next_attempt_at = CASE
                WHEN submitted_outcome = 'RETRY' THEN transaction_timestamp()
                    + make_interval(secs => submitted_retry_seconds)
                ELSE outbox.next_attempt_at
           END,
           error_code = CASE
                WHEN submitted_outcome = 'DEAD_LETTER' THEN submitted_error_code
                ELSE NULL
           END,
           updated_at = transaction_timestamp()
     WHERE outbox.event_id = submitted_event_id
       AND outbox.status = 'IN_FLIGHT'
       AND outbox.worker_id = submitted_worker_id
       AND outbox.fencing_token = submitted_fencing_token;
    GET DIAGNOSTICS changed = ROW_COUNT;
    IF changed <> 1 THEN
        RAISE EXCEPTION USING
            ERRCODE = '40001',
            MESSAGE = 'Audit outbox lease or fencing token is stale';
    END IF;
END
$function$;

CREATE OR REPLACE FUNCTION iam.audit_outbox_snapshot()
RETURNS TABLE (
    pending_count bigint,
    leased_count bigint,
    retry_count bigint,
    delivered_count bigint,
    dead_letter_count bigint,
    expired_lease_count bigint
)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
BEGIN
    PERFORM set_config('matrix.iam_dispatcher', 'trusted', true);
    RETURN QUERY SELECT
        count(*) FILTER (WHERE status = 'PENDING'),
        count(*) FILTER (WHERE status = 'IN_FLIGHT'),
        count(*) FILTER (WHERE status = 'RETRY'),
        count(*) FILTER (WHERE status = 'DELIVERED'),
        count(*) FILTER (WHERE status = 'DEAD_LETTER'),
        count(*) FILTER (
            WHERE status = 'IN_FLIGHT'
              AND lease_expires_at <= transaction_timestamp()
        )
    FROM iam.audit_outbox;
END
$function$;

REVOKE ALL ON ALL TABLES IN SCHEMA iam FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA iam FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA iam
    FROM matrix_iam_api, matrix_iam_worker;
REVOKE ALL ON SCHEMA iam FROM matrix_iam_api, matrix_iam_worker;
GRANT USAGE ON SCHEMA iam TO matrix_iam_api, matrix_iam_worker;
GRANT EXECUTE ON FUNCTION iam.bootstrap_status() TO matrix_iam_api;
GRANT EXECUTE ON FUNCTION iam.readiness() TO matrix_iam_api;
GRANT EXECUTE ON FUNCTION iam.current_authorization_profiles() TO matrix_iam_api;
GRANT EXECUTE ON FUNCTION iam.lookup_authorization_profile(text,bigint,text) TO matrix_iam_api;
GRANT EXECUTE ON FUNCTION iam.reserve_password_attempt(text,text,text,text,text,text,text) TO matrix_iam_api;
GRANT EXECUTE ON FUNCTION iam.reject_password_attempt(text,text,text,bigint) TO matrix_iam_api;
GRANT EXECUTE ON FUNCTION iam.apply_bootstrap(
    text, text, text, text, text, text, text, text, jsonb, jsonb
) TO matrix_iam_api;
GRANT EXECUTE ON FUNCTION iam.issue_session(
    text, text, text, text, text, integer, jsonb, text, bigint
) TO matrix_iam_api;
GRANT EXECUTE ON FUNCTION iam.lookup_session(text) TO matrix_iam_api;
GRANT EXECUTE ON FUNCTION iam.list_own_sessions(text,text,text,text) TO matrix_iam_api;
GRANT EXECUTE ON FUNCTION iam.touch_session(text,text,text) TO matrix_iam_api;
GRANT EXECUTE ON FUNCTION iam.revoke_other_sessions(text,text,text,jsonb) TO matrix_iam_api;
GRANT EXECUTE ON FUNCTION iam.lookup_service(text) TO matrix_iam_api;
GRANT EXECUTE ON FUNCTION iam.lookup_service_policies(text, text) TO matrix_iam_api;
GRANT EXECUTE ON FUNCTION iam.record_authorization_batch(
    text, text, jsonb, jsonb, jsonb, integer, jsonb, jsonb
) TO matrix_iam_api;
GRANT EXECUTE ON FUNCTION iam.record_authorization(
    text, text, jsonb, jsonb, jsonb, jsonb, integer, jsonb, jsonb
) TO matrix_iam_api;
GRANT EXECUTE ON FUNCTION iam.change_password(
    text, text, text, text, jsonb, text, boolean, text, bigint, text, bigint
) TO matrix_iam_api;
GRANT EXECUTE ON FUNCTION iam.revoke_session(
    text, text, text, text, jsonb, text
) TO matrix_iam_api;
GRANT EXECUTE ON FUNCTION iam.create_user(
    text, text, text, text, text, text, text, text, text, text, bigint, jsonb, bigint
) TO matrix_iam_api;
GRANT EXECUTE ON FUNCTION iam.create_policy_attachment(
    text, text, text, text, text, bigint, text, text, jsonb, text
) TO matrix_iam_api;
GRANT EXECUTE ON FUNCTION iam.lookup_policy(text, text) TO matrix_iam_api;
GRANT EXECUTE ON FUNCTION iam.list_policies(text, text, text, text) TO matrix_iam_api;
GRANT EXECUTE ON FUNCTION iam.lookup_policy_attachment(text, text) TO matrix_iam_api;
GRANT EXECUTE ON FUNCTION iam.revoke_policy_attachment(
    text, text, bigint, text, text, jsonb, text
) TO matrix_iam_api;
GRANT EXECUTE ON FUNCTION iam.claim_audit_event(text, integer) TO matrix_iam_worker;
GRANT EXECUTE ON FUNCTION iam.complete_audit_event(
    text, text, bigint, text, integer, text
) TO matrix_iam_worker;
GRANT EXECUTE ON FUNCTION iam.audit_outbox_snapshot() TO matrix_iam_worker;

ALTER DEFAULT PRIVILEGES FOR ROLE matrix_iam_owner IN SCHEMA iam
    REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE matrix_iam_owner IN SCHEMA iam
    REVOKE ALL ON FUNCTIONS FROM PUBLIC;
