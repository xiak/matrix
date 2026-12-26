SET LOCAL ROLE matrix_iam_owner;

-- Trust anchors and client keys are provisioned outside the tenant API. A
-- different issuer, client or protocol under the same alias needs fresh consent.
CREATE TABLE IF NOT EXISTS iam.federation_providers (
    tenant_id text COLLATE "C" NOT NULL REFERENCES iam.accounts(id),
    provider_id text COLLATE "C" NOT NULL CHECK(provider_id ~ '^[a-z][a-z0-9-]{0,62}$'),
    trust text COLLATE "C" NOT NULL CHECK(trust ~ '^[0-9a-f]{64}$'),
    protocol text NOT NULL CHECK(protocol IN ('OIDC','SAML')),
    revision bigint NOT NULL CHECK(revision>0), enabled boolean NOT NULL,
    bindings jsonb NOT NULL CHECK(jsonb_typeof(bindings)='array' AND jsonb_array_length(bindings)<=100
        AND (NOT enabled OR jsonb_array_length(bindings)>0)),
    PRIMARY KEY(tenant_id,provider_id)
);
-- Append-only request receipts double as the local administrative audit trail.
-- Neither raw tokens nor subject lists are retained in the history.
CREATE TABLE IF NOT EXISTS iam.federation_changes (
    tenant_id text COLLATE "C" NOT NULL, provider_id text COLLATE "C" NOT NULL,
    revision bigint NOT NULL, request_id text COLLATE "C" NOT NULL, actor_id text COLLATE "C" NOT NULL,
    intent bytea NOT NULL, enabled boolean NOT NULL, binding_count integer NOT NULL,
    changed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY(tenant_id,request_id), UNIQUE(tenant_id,provider_id,revision),
    FOREIGN KEY(tenant_id,provider_id) REFERENCES iam.federation_providers(tenant_id,provider_id)
);
CREATE TABLE IF NOT EXISTS iam.federation_logins (
    tenant_id text COLLATE "C" NOT NULL, session_id text COLLATE "C" NOT NULL,
    provider_id text COLLATE "C" NOT NULL, revision bigint NOT NULL,
    session_index text COLLATE "C" NOT NULL CHECK(length(session_index)<=512),
    PRIMARY KEY(tenant_id,session_id),
    FOREIGN KEY(tenant_id,session_id) REFERENCES iam.sessions(tenant_id,id) ON DELETE CASCADE,
    FOREIGN KEY(tenant_id,provider_id,revision) REFERENCES iam.federation_changes(tenant_id,provider_id,revision)
);

DO $isolation$
DECLARE rel text;
BEGIN
    FOREACH rel IN ARRAY ARRAY['federation_providers','federation_changes','federation_logins'] LOOP
        EXECUTE format('ALTER TABLE iam.%I ENABLE ROW LEVEL SECURITY',rel);
        EXECUTE format('ALTER TABLE iam.%I FORCE ROW LEVEL SECURITY',rel);
        EXECUTE format('DROP POLICY IF EXISTS tenant_isolation ON iam.%I',rel);
        EXECUTE format('CREATE POLICY tenant_isolation ON iam.%I USING(tenant_id=iam.current_tenant_id())',rel);
        EXECUTE format('REVOKE ALL ON iam.%I FROM PUBLIC,matrix_iam_api,matrix_iam_worker,matrix_iam_notification_worker',rel);
    END LOOP;
    IF NOT EXISTS(SELECT 1 FROM pg_constraint WHERE conrelid='iam.sessions'::regclass
        AND conname='session_authentication_fact' AND pg_get_constraintdef(oid) LIKE '%OIDC%') THEN
        ALTER TABLE iam.sessions DROP CONSTRAINT session_authentication_fact;
        ALTER TABLE iam.sessions ADD CONSTRAINT session_authentication_fact CHECK(
            (authentication_method IS NULL AND authenticated_at IS NULL AND mfa_revision IS NULL)
            OR (authentication_method IS NOT NULL AND authentication_method IN ('PASSWORD','PASSWORD_TOTP','OIDC','SAML')
                AND authenticated_at IS NOT NULL AND mfa_revision IS NOT NULL AND mfa_revision>0));
    END IF;
END $isolation$;

CREATE OR REPLACE FUNCTION iam.federation_settings(tenant text,actor text,caller text,source_id text,anchor text,method text,cmd jsonb)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $function$
DECLARE old iam.federation_providers; previous iam.federation_changes; fingerprint bytea;
    new_revision bigint; active boolean; entry jsonb; members jsonb;
BEGIN
    PERFORM set_config('matrix.iam_tenant_id',tenant,true);
    PERFORM 1 FROM iam.sessions s JOIN iam.account_roots r ON (r.account_id,r.principal_id)=(s.tenant_id,s.principal_id)
      JOIN iam.principals p ON (p.tenant_id,p.id)=(s.tenant_id,s.principal_id)
      JOIN iam.user_credentials c ON (c.tenant_id,c.principal_id)=(s.tenant_id,s.principal_id)
      JOIN iam.accounts a ON a.id=s.tenant_id
      WHERE (s.tenant_id,s.principal_id,s.id)=(tenant,actor,caller)
        AND a.status='ACTIVE' AND p.status='ACTIVE' AND p.deleted_at IS NULL AND NOT p.must_change_password
        AND NOT EXISTS (SELECT 1 FROM iam.bootstrap_receipts b WHERE b.organization_id=tenant)
        AND s.authentication_method IN ('PASSWORD','PASSWORD_TOTP') AND s.status='ACTIVE' AND s.revoked_at IS NULL
        AND s.expires_at>clock_timestamp() AND s.credential_version=c.credential_version
        AND iam.session_mfa_eligible(tenant,actor,caller);
    IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='local root required'; END IF;
    IF cmd IS NOT NULL THEN
        -- The account row also serializes two attempts to create revision one.
        PERFORM 1 FROM iam.accounts a WHERE a.id=tenant FOR UPDATE;
        fingerprint:=sha256(convert_to(jsonb_build_array(actor,source_id,anchor,method,cmd)::text,'UTF8'));
        SELECT * INTO previous FROM iam.federation_changes h WHERE h.tenant_id=tenant AND h.request_id=cmd->>'requestId';
        IF FOUND THEN
            IF previous.intent IS DISTINCT FROM fingerprint THEN
                RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='request conflict';
            END IF;
            cmd:=NULL;
        END IF;
    END IF;
    SELECT * INTO old FROM iam.federation_providers f WHERE (f.tenant_id,f.provider_id)=(tenant,source_id);
    IF cmd IS NOT NULL THEN
        IF (cmd->>'expectedVersion')::bigint IS DISTINCT FROM COALESCE(old.revision,0) THEN
            RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='provider changed';
        END IF;
        active:=(cmd->>'enabled')::boolean;
        members:=cmd->'bindings';
        IF (SELECT count(DISTINCT b->>'userId') FROM jsonb_array_elements(members) b)<>jsonb_array_length(members)
           OR (SELECT count(DISTINCT b->>'subject') FROM jsonb_array_elements(members) b)<>jsonb_array_length(members) THEN
            RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='ambiguous binding';
        END IF;
        FOR entry IN SELECT * FROM jsonb_array_elements(members) LOOP
            IF NOT active AND old.trust=anchor AND old.bindings @> jsonb_build_array(entry) THEN CONTINUE; END IF;
            PERFORM 1 FROM iam.principals p
              WHERE (p.tenant_id,p.id)=(tenant,entry->>'userId') AND p.principal_type='USER'
                AND p.status='ACTIVE' AND p.deleted_at IS NULL AND NOT p.must_change_password
                AND NOT EXISTS(SELECT 1 FROM iam.account_roots r WHERE (r.account_id,r.principal_id)=(tenant,p.id))
              FOR SHARE;
            IF NOT FOUND OR (entry->>'subject') COLLATE "C" !~ '^[!-~]{1,255}$' THEN
                RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='binding unavailable';
            END IF;
        END LOOP;
        new_revision:=COALESCE(old.revision,0)+1;
        INSERT INTO iam.federation_providers VALUES(tenant,source_id,anchor,method,new_revision,active,members)
          ON CONFLICT(tenant_id,provider_id) DO UPDATE SET trust=anchor,protocol=method,revision=new_revision,enabled=active,bindings=members
          RETURNING * INTO old;
        INSERT INTO iam.federation_changes(tenant_id,provider_id,revision,request_id,actor_id,intent,enabled,binding_count)
          VALUES(tenant,source_id,new_revision,cmd->>'requestId',actor,fingerprint,active,jsonb_array_length(members));
    END IF;
    RETURN jsonb_build_object('version',COALESCE(old.revision,0),'enabled',COALESCE(old.enabled AND old.trust=anchor,false),
        'bindings',CASE WHEN old.trust=anchor THEN old.bindings ELSE '[]'::jsonb END);
END $function$;

-- Only expose an enabled revision at sign-in. Resolve an exact subject only
-- after the browser and provider response have been verified. The read lock
-- holds to the end of issuance, serializing a concurrent disable or rebind.
CREATE OR REPLACE FUNCTION iam.federation_match(tenant text,source_id text,anchor text,external_id text)
RETURNS TABLE(version bigint,member text) LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $function$
BEGIN
    PERFORM set_config('matrix.iam_tenant_id',tenant,true);
    RETURN QUERY SELECT f.revision,COALESCE((SELECT b->>'userId' FROM jsonb_array_elements(f.bindings) b
       WHERE (b->>'subject') COLLATE "C"=external_id),'')
       FROM iam.federation_providers f JOIN iam.accounts a ON a.id=f.tenant_id
       WHERE (f.tenant_id,f.provider_id,f.trust)=(tenant,source_id,anchor) AND f.enabled AND a.status='ACTIVE' FOR SHARE OF f;
END $function$;

CREATE OR REPLACE FUNCTION iam.federation_session(tenant text,actor text,caller text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $function$
BEGIN
    PERFORM set_config('matrix.iam_tenant_id',tenant,true);
    RETURN (SELECT jsonb_build_object('providerId',p.provider_id,'protocol',p.protocol,'trust',p.trust,
       'subject',b->>'subject','sessionIndex',l.session_index)
      FROM iam.federation_logins l JOIN iam.federation_providers p USING(tenant_id,provider_id,revision)
      JOIN iam.sessions s ON (s.tenant_id,s.id)=(l.tenant_id,l.session_id)
      CROSS JOIN LATERAL jsonb_array_elements(p.bindings) b
      WHERE (l.tenant_id,s.principal_id,l.session_id)=(tenant,actor,caller) AND p.enabled AND b->>'userId'=actor);
END $function$;

CREATE OR REPLACE FUNCTION iam.issue_federation_session(
    submitted_session_id text,
    submitted_tenant_id text,
    submitted_principal_id text,
    submitted_lookup_digest text,
    submitted_verification_digest text,
    submitted_lifetime_seconds integer,
    submitted_audit_event jsonb,
    source_id text, anchor text, expected_revision bigint, external_id text, external_session text
)
RETURNS TABLE(issued_at timestamptz, expires_at timestamptz)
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
    method text;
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
    SELECT p.protocol INTO method FROM iam.federation_providers p
       WHERE (p.tenant_id,p.provider_id,p.revision,p.trust)=(submitted_tenant_id,source_id,expected_revision,anchor)
         AND p.enabled AND p.bindings @> jsonb_build_array(jsonb_build_object('subject',external_id,'userId',submitted_principal_id))
       FOR SHARE;
    IF NOT FOUND OR submitted_session_id !~ '^sso-[0-9a-f]{32}$' THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='identity binding unavailable';
    END IF;
    SELECT c.credential_version INTO password_version FROM iam.user_credentials c
      JOIN iam.principals u ON (u.tenant_id,u.id)=(c.tenant_id,c.principal_id)
      JOIN iam.accounts a ON a.id=u.tenant_id
      WHERE (u.tenant_id,u.id)=(submitted_tenant_id,submitted_principal_id)
        AND u.status='ACTIVE' AND u.deleted_at IS NULL AND u.principal_type='USER' AND NOT u.must_change_password
        AND a.status='ACTIVE' AND NOT EXISTS(SELECT 1 FROM iam.account_roots r WHERE (r.account_id,r.principal_id)=(a.id,u.id))
      FOR SHARE OF c,u;
    IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='identity unavailable'; END IF;
    authentication_state:=iam.login_authentication_state(submitted_tenant_id,submitted_principal_id);
    IF COALESCE(authentication_state->>'state','') NOT IN ('NEVER_BOUND','REMOVED')
        OR authentication_state->'enrollmentRequired' IS DISTINCT FROM 'false'::jsonb THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='further authentication is required';
    END IF;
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
        effective_expires_at, password_version, method, effective_now, (authentication_state->>'revision')::bigint,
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
    INSERT INTO iam.federation_logins VALUES(submitted_tenant_id,submitted_session_id,source_id,expected_revision,external_session);
    RETURN QUERY SELECT effective_now,effective_expires_at;
END
$function$;

REVOKE ALL ON FUNCTION iam.federation_settings(text,text,text,text,text,text,jsonb),
    iam.federation_match(text,text,text,text),iam.federation_session(text,text,text),
    iam.issue_federation_session(text,text,text,text,text,integer,jsonb,text,text,bigint,text,text)
    FROM PUBLIC,matrix_iam_api,matrix_iam_worker,matrix_iam_notification_worker,matrix_iam_credential_recovery;
GRANT EXECUTE ON FUNCTION iam.federation_settings(text,text,text,text,text,text,jsonb),
    iam.federation_match(text,text,text,text),iam.federation_session(text,text,text),
    iam.issue_federation_session(text,text,text,text,text,integer,jsonb,text,text,bigint,text,text)
    TO matrix_iam_api;
RESET ROLE;
