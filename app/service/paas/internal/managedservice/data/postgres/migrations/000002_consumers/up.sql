-- Application composition and resource-side holds share a local transaction.
-- No existing installation, quota, deployment, operation or credential is replaced.
CREATE SCHEMA IF NOT EXISTS composition;
REVOKE ALL ON SCHEMA composition FROM PUBLIC;
GRANT USAGE ON SCHEMA composition TO matrix_paas_api;
CREATE TABLE IF NOT EXISTS composition.revisions (
    tenant_id text NOT NULL, principal text NOT NULL, project text NOT NULL,
    system_id text NOT NULL, environment text NOT NULL, revision bigint NOT NULL CHECK (revision>0),
    record jsonb NOT NULL, created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id,principal,project,system_id,environment,revision)
);
CREATE TABLE IF NOT EXISTS composition.receipts (
    tenant_id text NOT NULL, principal text NOT NULL, action text NOT NULL,
    command_key text NOT NULL, digest text NOT NULL, decision text NOT NULL,
    result jsonb NOT NULL, created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id,principal,action,command_key)
);
-- Append-only release observations share the revision owner. No worker
-- credential or caller token is required for a later manual resumption.
CREATE TABLE IF NOT EXISTS composition.rollouts (
    tenant_id text NOT NULL, principal text NOT NULL, project text NOT NULL,
    system_id text NOT NULL, environment text NOT NULL, revision bigint NOT NULL,
    id text NOT NULL, version bigint NOT NULL CHECK(version>0), record jsonb NOT NULL,
    ordinal bigint GENERATED ALWAYS AS IDENTITY, created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY(tenant_id,principal,id,version),
    FOREIGN KEY(tenant_id,principal,project,system_id,environment,revision)
        REFERENCES composition.revisions(tenant_id,principal,project,system_id,environment,revision)
);
CREATE INDEX IF NOT EXISTS latest_rollout ON composition.rollouts
    (tenant_id,principal,project,system_id,environment,ordinal DESC);
DO $scope$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['revisions','receipts','rollouts'] LOOP
        EXECUTE format('ALTER TABLE composition.%I ENABLE ROW LEVEL SECURITY',t);
        EXECUTE format('ALTER TABLE composition.%I FORCE ROW LEVEL SECURITY',t);
        EXECUTE format('DROP POLICY IF EXISTS actor ON composition.%I',t);
        EXECUTE format('CREATE POLICY actor ON composition.%I USING (
            tenant_id=managedservice.current_tenant_id() AND principal=current_setting(''matrix.composition_actor'',true))',t);
        EXECUTE format('GRANT SELECT,INSERT ON composition.%I TO matrix_paas_api',t);
    END LOOP;
END
$scope$;

CREATE TABLE IF NOT EXISTS managedservice.consumer_bindings (
    tenant_id text NOT NULL, principal text NOT NULL, project text NOT NULL, system_id text NOT NULL,
    environment text NOT NULL, revision bigint NOT NULL, unit text NOT NULL, input text NOT NULL,
    id text PRIMARY KEY CHECK(id ~ '^b[0-9a-f]{30}$'), installation_id text NOT NULL,
    expected_version bigint NOT NULL, offering text NOT NULL, engine text NOT NULL, region text NOT NULL,
    node text NOT NULL, shared boolean NOT NULL, workload_key text NOT NULL, source text NOT NULL,
    namespace text NOT NULL CHECK(namespace ~ '^m[0-9a-f]{24}$'), shape text NOT NULL, state text NOT NULL DEFAULT 'PENDING',
    binding_version bigint NOT NULL DEFAULT 1, sealed text NOT NULL DEFAULT '',
    due timestamptz NOT NULL DEFAULT clock_timestamp(), attempts int NOT NULL DEFAULT 0,
    FOREIGN KEY(tenant_id,installation_id) REFERENCES managedservice.service_installations(tenant_id,id),
    FOREIGN KEY(tenant_id,principal,project,system_id,environment,revision)
        REFERENCES composition.revisions(tenant_id,principal,project,system_id,environment,revision),
    CHECK(state IN ('PENDING','ACTIVE','RECONCILING','RELEASING','RELEASED')),
    CHECK((state='ACTIVE')=(sealed<>'')), CHECK(source IN ('NEW','REUSE'))
);
CREATE UNIQUE INDEX IF NOT EXISTS consumer_slot ON managedservice.consumer_bindings
    (tenant_id,principal,project,system_id,environment,unit,input) WHERE state<>'RELEASED';
CREATE INDEX IF NOT EXISTS consumer_installation ON managedservice.consumer_bindings
    (tenant_id,installation_id) WHERE state<>'RELEASED';
CREATE INDEX IF NOT EXISTS consumer_due ON managedservice.consumer_bindings(due)
    WHERE state IN ('PENDING','RECONCILING','RELEASING');
ALTER TABLE managedservice.consumer_bindings ENABLE ROW LEVEL SECURITY;
ALTER TABLE managedservice.consumer_bindings FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS actor ON managedservice.consumer_bindings;
CREATE POLICY actor ON managedservice.consumer_bindings USING
    (tenant_id=managedservice.current_tenant_id() AND principal=current_setting('matrix.composition_actor',true));
GRANT SELECT,INSERT ON managedservice.consumer_bindings TO matrix_paas_api;
-- Even an API session cannot mark a native credential released. Only the
-- worker can acknowledge a grant or revocation.
CREATE OR REPLACE FUNCTION managedservice.request_consumer_release(
    binding text, requested_project text, requested_system text, expected bigint)
RETURNS SETOF managedservice.consumer_bindings
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $body$
    UPDATE managedservice.consumer_bindings SET state='RELEASING',binding_version=binding_version+1,
        sealed='',due=clock_timestamp()
    WHERE id=binding AND project=requested_project AND system_id=requested_system
      AND tenant_id=managedservice.current_tenant_id() AND principal=current_setting('matrix.composition_actor',true)
      AND binding_version=expected AND state IN ('PENDING','ACTIVE','RECONCILING')
    RETURNING *
$body$;
REVOKE ALL ON FUNCTION managedservice.request_consumer_release(text,text,text,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION managedservice.request_consumer_release(text,text,text,bigint) TO matrix_paas_api;

-- A changed tuple invalidates a serializable termination snapshot even if it
-- started before the hold committed. Do not bump the user-visible version.
ALTER TABLE managedservice.service_installations ADD COLUMN IF NOT EXISTS consumer_epoch bigint NOT NULL DEFAULT 0;
ALTER TABLE managedservice.service_installations ADD COLUMN IF NOT EXISTS scoped_credentials boolean NOT NULL DEFAULT false;
CREATE OR REPLACE FUNCTION managedservice.protect_consumer()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $body$
DECLARE
    instance managedservice.service_installations%ROWTYPE;
    selected composition.revisions%ROWTYPE;
BEGIN
    IF NEW.tenant_id IS DISTINCT FROM managedservice.current_tenant_id()
       OR NEW.principal IS DISTINCT FROM current_setting('matrix.composition_actor',true)
       OR NEW.state<>'PENDING' OR NEW.binding_version<>1 THEN
        RAISE EXCEPTION USING ERRCODE='MX409';
    END IF;
    UPDATE managedservice.service_installations SET consumer_epoch=consumer_epoch+1
     WHERE tenant_id=NEW.tenant_id AND id=NEW.installation_id AND phase='READY'
       AND resource_version=NEW.expected_version AND engine_version=NEW.engine
       AND offering_id=NEW.offering AND region_id=NEW.region
       AND (offering_id IN ('mysql-8.4','rabbitmq-4.1') OR (offering_id='redis-8.2' AND scoped_credentials)) RETURNING * INTO instance;
    IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='MX409'; END IF;
    SELECT * INTO selected FROM composition.revisions
      WHERE tenant_id=NEW.tenant_id AND principal=NEW.principal AND project=NEW.project
        AND system_id=NEW.system_id AND environment=NEW.environment ORDER BY revision DESC LIMIT 1;
    IF NOT FOUND OR selected.revision<>NEW.revision THEN RAISE EXCEPTION USING ERRCODE='MX409'; END IF;
    IF NEW.source='NEW' AND (instance.created_at<selected.created_at OR NOT EXISTS (
        SELECT FROM managedservice.quota_entitlements WHERE tenant_id=NEW.tenant_id
          AND id=instance.quota_entitlement_id AND quota_shape_id=NEW.shape)) THEN
        RAISE EXCEPTION USING ERRCODE='MX409';
    END IF;
    IF EXISTS (SELECT FROM managedservice.consumer_bindings b WHERE b.tenant_id=NEW.tenant_id AND b.state<>'RELEASED'
        AND ((b.installation_id=NEW.installation_id AND
          (NOT NEW.shared OR NOT b.shared OR (b.principal,b.project,b.system_id,b.environment,b.node)
              IS DISTINCT FROM (NEW.principal,NEW.project,NEW.system_id,NEW.environment,NEW.node)))
        OR ((b.principal,b.project,b.system_id,b.environment,b.node)=(NEW.principal,NEW.project,NEW.system_id,NEW.environment,NEW.node)
              AND b.installation_id<>NEW.installation_id))) THEN
        RAISE EXCEPTION USING ERRCODE='MX409';
    END IF;
    RETURN NEW;
END
$body$;
REVOKE ALL ON FUNCTION managedservice.protect_consumer() FROM PUBLIC;
DROP TRIGGER IF EXISTS protect_consumer ON managedservice.consumer_bindings;
CREATE TRIGGER protect_consumer BEFORE INSERT ON managedservice.consumer_bindings
    FOR EACH ROW EXECUTE FUNCTION managedservice.protect_consumer();

-- Claim and finish execute under one bounded worker row lock. SKIP LOCKED
-- permits distinct consumers to progress. Losing the transaction leaves the
-- durable request blocking termination and repeatable by its native user ID.
CREATE OR REPLACE FUNCTION managedservice.next_consumer()
RETURNS TABLE(account text,resource text,offering_id text,username text,space text,public_key text,releasing boolean,version bigint)
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $body$
    SELECT tenant_id,installation_id,offering,id,namespace,workload_key,state='RELEASING',binding_version
    FROM managedservice.consumer_bindings WHERE state IN ('PENDING','RECONCILING','RELEASING')
      AND due<=clock_timestamp() ORDER BY due,id LIMIT 1 FOR UPDATE SKIP LOCKED
$body$;
CREATE OR REPLACE FUNCTION managedservice.finish_consumer(who text,expected bigint,success boolean,envelope text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $body$
BEGIN
    UPDATE managedservice.consumer_bindings SET
        state=CASE WHEN state='RELEASING' THEN CASE WHEN success THEN 'RELEASED' ELSE 'RELEASING' END
                   WHEN success THEN 'ACTIVE' ELSE 'RECONCILING' END,
        sealed=CASE WHEN success AND state<>'RELEASING' THEN envelope ELSE '' END,
        attempts=attempts+1, due=clock_timestamp()+make_interval(secs=>least(60,2+attempts*3)),
        binding_version=binding_version+1
      WHERE id=who AND binding_version=expected AND state IN ('PENDING','RECONCILING','RELEASING');
    RETURN FOUND;
END
$body$;
REVOKE ALL ON FUNCTION managedservice.next_consumer(),managedservice.finish_consumer(text,bigint,boolean,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION managedservice.next_consumer(),managedservice.finish_consumer(text,bigint,boolean,text) TO matrix_paas_worker;
