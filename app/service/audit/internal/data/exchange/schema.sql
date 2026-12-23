-- Optional read-only pilot. Run as the exchange schema owner in its
-- dedicated database, never on the Audit runtime connection.
BEGIN;
DO $roles$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname='matrix_exchange_runtime') THEN
        CREATE ROLE matrix_exchange_runtime NOLOGIN NOSUPERUSER NOBYPASSRLS;
    END IF;
    IF EXISTS (SELECT FROM pg_roles WHERE rolname='matrix_exchange_runtime'
               AND (rolcanlogin OR rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb)) THEN
        RAISE EXCEPTION 'Unsafe exchange role';
    END IF;
END
$roles$;
CREATE SCHEMA IF NOT EXISTS exchange;
REVOKE ALL ON SCHEMA exchange FROM PUBLIC;
GRANT USAGE ON SCHEMA exchange TO matrix_exchange_runtime;

-- Only the installation authority provisions the pilot grants. The runtime
-- has no write authority over membership, including its own.
CREATE TABLE IF NOT EXISTS exchange.grants (
    scope text NOT NULL, principal text NOT NULL, operate boolean NOT NULL, approve boolean NOT NULL,
    PRIMARY KEY (scope,principal), CHECK (operate OR approve)
);
CREATE TABLE IF NOT EXISTS exchange.subscriptions (
    scope text NOT NULL, producer text NOT NULL CHECK(producer IN ('PAAS','DEVOPS')),
    alias uuid NOT NULL DEFAULT gen_random_uuid() UNIQUE,
    state text NOT NULL DEFAULT 'UNREGISTERED' CHECK(state IN
        ('UNREGISTERED','REGISTERED','VERIFIED','PREVIEWED','APPROVED','ACTIVE','PAUSED','REVOKED','QUARANTINED')),
    revision bigint NOT NULL DEFAULT 0 CHECK(revision>=0),
    owner_id text NOT NULL DEFAULT '', reviewer text NOT NULL DEFAULT '',
    event_type text NOT NULL DEFAULT '', prefix text NOT NULL DEFAULT '',
    position bigint NOT NULL DEFAULT 0 CHECK(position>=0),
    PRIMARY KEY(scope,producer),
    CHECK (reviewer='' OR reviewer<>owner_id),
    CHECK (state NOT IN ('APPROVED','ACTIVE','PAUSED') OR (owner_id<>'' AND reviewer<>'' AND event_type<>''))
);
CREATE TABLE IF NOT EXISTS exchange.commands (
    scope text NOT NULL, principal text NOT NULL, request_id text NOT NULL,
    producer text NOT NULL, decision text NOT NULL, command text NOT NULL,
    revision bigint NOT NULL, digest text NOT NULL, outcome text NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY(scope,principal,request_id),
    FOREIGN KEY(scope,producer) REFERENCES exchange.subscriptions
);
CREATE TABLE IF NOT EXISTS exchange.accepted (
    scope text NOT NULL, producer text NOT NULL, event_id text NOT NULL,
    content bytea NOT NULL CHECK(octet_length(content) BETWEEN 1 AND 65536),
    digest text NOT NULL, accepted_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY(scope,producer,event_id),
    FOREIGN KEY(scope,producer) REFERENCES exchange.subscriptions
);
CREATE TABLE IF NOT EXISTS exchange.deliveries (
    scope text NOT NULL, producer text NOT NULL, event_id text NOT NULL,
    id uuid NOT NULL DEFAULT gen_random_uuid(), revision bigint NOT NULL,
    state text NOT NULL DEFAULT 'PENDING' CHECK(state IN ('PENDING','UNKNOWN','CONFIRMED','QUARANTINED')),
    generation bigint NOT NULL DEFAULT 0, receipt uuid, enqueued_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY(scope,producer,event_id), UNIQUE(scope,producer,id),
    FOREIGN KEY(scope,producer,event_id) REFERENCES exchange.accepted,
    CHECK ((state='CONFIRMED')=(receipt IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS pending_order ON exchange.deliveries(scope,producer,state,enqueued_at,id);
-- Read-only recipient. The immutable event view and its acknowledgment
-- are a single durable insert. One key can never acquire a new receipt.
CREATE TABLE IF NOT EXISTS exchange.projection (
    scope text NOT NULL, producer text NOT NULL, event_id text NOT NULL,
    content bytea NOT NULL, receipt uuid NOT NULL DEFAULT gen_random_uuid(),
    accepted_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY(scope,producer,event_id), UNIQUE(scope,receipt)
);
DO $isolation$
DECLARE relation text;
BEGIN
    FOREACH relation IN ARRAY ARRAY['grants','subscriptions','commands','accepted','deliveries','projection'] LOOP
        EXECUTE format('ALTER TABLE exchange.%I ENABLE ROW LEVEL SECURITY', relation);
        EXECUTE format('ALTER TABLE exchange.%I FORCE ROW LEVEL SECURITY', relation);
        EXECUTE format('DROP POLICY IF EXISTS tenant ON exchange.%I',relation);
        EXECUTE format('CREATE POLICY tenant ON exchange.%I USING
            (scope=current_setting(''matrix.exchange_scope'',true)) WITH CHECK
            (scope=current_setting(''matrix.exchange_scope'',true))',relation);
    END LOOP;
END
$isolation$;
REVOKE ALL ON ALL TABLES IN SCHEMA exchange FROM PUBLIC, matrix_exchange_runtime;
GRANT SELECT ON exchange.grants,exchange.subscriptions,exchange.commands,exchange.accepted,
    exchange.deliveries,exchange.projection TO matrix_exchange_runtime;
GRANT INSERT ON exchange.commands,exchange.accepted,exchange.deliveries,exchange.projection TO matrix_exchange_runtime;
GRANT INSERT(scope,producer), UPDATE(state,revision,owner_id,reviewer,event_type,prefix,position)
    ON exchange.subscriptions TO matrix_exchange_runtime;
GRANT UPDATE(state,generation,receipt) ON exchange.deliveries TO matrix_exchange_runtime;
COMMIT;
