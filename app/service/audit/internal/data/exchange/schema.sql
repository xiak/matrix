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
ALTER TABLE exchange.grants ADD COLUMN IF NOT EXISTS replay boolean NOT NULL DEFAULT false;
ALTER TABLE exchange.grants DROP CONSTRAINT IF EXISTS grants_check;
ALTER TABLE exchange.grants ADD CONSTRAINT grants_check CHECK(operate OR approve OR replay);

CREATE TABLE IF NOT EXISTS exchange.sources (
    scope text NOT NULL, producer text NOT NULL CHECK(producer IN ('PAAS','DEVOPS')),
    alias uuid NOT NULL DEFAULT gen_random_uuid() UNIQUE,
    PRIMARY KEY(scope,producer)
);

-- Upgrade the installed single-route ledger atomically. Preserve every alias,
-- request digest, delivery ID, grant and original receipt under "default".
DO $upgrade$
BEGIN
    IF EXISTS (SELECT FROM pg_attribute WHERE attrelid=to_regclass('exchange.subscriptions')
        AND attname='alias' AND NOT attisdropped) THEN
        ALTER TABLE exchange.subscriptions NO FORCE ROW LEVEL SECURITY;
        INSERT INTO exchange.sources(scope,producer,alias)
            SELECT scope,producer,alias FROM exchange.subscriptions;
        ALTER TABLE exchange.commands DROP CONSTRAINT commands_scope_producer_fkey;
        ALTER TABLE exchange.accepted DROP CONSTRAINT accepted_scope_producer_fkey,
            ADD FOREIGN KEY(scope,producer) REFERENCES exchange.sources;
        ALTER TABLE exchange.subscriptions DROP COLUMN alias, DROP CONSTRAINT subscriptions_pkey,
            ADD COLUMN subscription text NOT NULL DEFAULT 'default',
            ADD PRIMARY KEY(scope,producer,subscription),
            ADD FOREIGN KEY(scope,producer) REFERENCES exchange.sources;
        ALTER TABLE exchange.commands ADD COLUMN subscription text NOT NULL DEFAULT 'default',
            ADD FOREIGN KEY(scope,producer,subscription) REFERENCES exchange.subscriptions;
        ALTER TABLE exchange.projection DROP CONSTRAINT projection_pkey,
            ADD COLUMN subscription text NOT NULL DEFAULT 'default',
            ADD PRIMARY KEY(scope,producer,subscription,event_id);
        ALTER TABLE exchange.deliveries DROP CONSTRAINT deliveries_pkey, DROP CONSTRAINT deliveries_state_check,
            ADD COLUMN subscription text NOT NULL DEFAULT 'default',
            ADD PRIMARY KEY(scope,producer,subscription,event_id),
            ADD FOREIGN KEY(scope,producer,subscription) REFERENCES exchange.subscriptions,
            ADD CHECK(state IN ('PENDING','UNKNOWN','CONFIRMED','QUARANTINED','DEAD'));
        DROP INDEX IF EXISTS exchange.pending_order;
    END IF;
END
$upgrade$;

CREATE TABLE IF NOT EXISTS exchange.subscriptions (
    scope text NOT NULL, producer text NOT NULL CHECK(producer IN ('PAAS','DEVOPS')),
    subscription text NOT NULL DEFAULT 'default',
    state text NOT NULL DEFAULT 'UNREGISTERED' CHECK(state IN
        ('UNREGISTERED','REGISTERED','VERIFIED','PREVIEWED','APPROVED','ACTIVE','PAUSED','REVOKED','QUARANTINED')),
    revision bigint NOT NULL DEFAULT 0 CHECK(revision>=0),
    owner_id text NOT NULL DEFAULT '', reviewer text NOT NULL DEFAULT '',
    event_type text NOT NULL DEFAULT '', prefix text NOT NULL DEFAULT '',
    position bigint NOT NULL DEFAULT 0 CHECK(position>=0),
    PRIMARY KEY(scope,producer,subscription),
    FOREIGN KEY(scope,producer) REFERENCES exchange.sources,
    CHECK (reviewer='' OR reviewer<>owner_id),
    CHECK (state NOT IN ('APPROVED','ACTIVE','PAUSED') OR (owner_id<>'' AND reviewer<>'' AND event_type<>''))
);
ALTER TABLE exchange.subscriptions
    ADD COLUMN IF NOT EXISTS transport text NOT NULL DEFAULT 'postgres',
    ADD COLUMN IF NOT EXISTS rate integer NOT NULL DEFAULT 20 CHECK(rate BETWEEN 1 AND 100),
    ADD COLUMN IF NOT EXISTS next_send timestamptz,
    ADD COLUMN IF NOT EXISTS next_replay timestamptz;
-- Convert the two installed T04 profiles once, under the same exclusive
-- transaction as the schema change. No update of events, claims or receipts.
DO $profiles$
BEGIN
 IF NOT EXISTS (SELECT FROM pg_attribute WHERE attrelid='exchange.subscriptions'::regclass
     AND attname='route_epoch' AND NOT attisdropped) THEN
    ALTER TABLE exchange.subscriptions NO FORCE ROW LEVEL SECURITY;
    ALTER TABLE exchange.subscriptions
      DROP CONSTRAINT IF EXISTS subscriptions_transport_check,
      ALTER COLUMN transport SET DEFAULT '',
      ADD COLUMN route_epoch bigint NOT NULL DEFAULT 0,
      ADD COLUMN route_digest text NOT NULL DEFAULT '',
      ADD COLUMN requires_inbox boolean NOT NULL DEFAULT false;
    -- A single-route installation predating T04 had only local delivery.
    UPDATE exchange.subscriptions SET
      requires_inbox=transport='jetstream',route_epoch=1,
      route_digest=encode(sha256(CASE WHEN transport='jetstream'
         THEN 'timeline.v1/internal-stream-inbox-v1'::bytea ELSE 'timeline.v1/local-transaction-v1'::bytea END),'hex'),
      transport=CASE WHEN transport='jetstream' THEN 'relay' ELSE 'direct' END
      WHERE event_type<>'' AND transport IN ('postgres','jetstream');
    UPDATE exchange.subscriptions SET state='QUARANTINED', revision=revision+1
      WHERE event_type<>'' AND route_epoch=0;
    UPDATE exchange.subscriptions SET transport='' WHERE route_epoch=0 AND event_type='';
    ALTER TABLE exchange.subscriptions ADD CONSTRAINT delivery_profile CHECK(
      (route_epoch=0 AND route_digest='' AND NOT requires_inbox
       AND ((event_type='' AND transport='') OR state IN ('QUARANTINED','REVOKED')))
      OR (transport ~ '^[a-z][a-z0-9-]{0,31}$' AND route_epoch BETWEEN 1 AND 9007199254740991
          AND route_digest ~ '^[0-9a-f]{64}$'));
    ALTER TABLE exchange.subscriptions FORCE ROW LEVEL SECURITY;
 END IF;
END
$profiles$;
CREATE TABLE IF NOT EXISTS exchange.commands (
    scope text NOT NULL, principal text NOT NULL, request_id text NOT NULL,
    producer text NOT NULL, subscription text NOT NULL DEFAULT 'default', decision text NOT NULL, command text NOT NULL,
    revision bigint NOT NULL, digest text NOT NULL, outcome text NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY(scope,principal,request_id),
    FOREIGN KEY(scope,producer,subscription) REFERENCES exchange.subscriptions
);
ALTER TABLE exchange.commands
    ADD COLUMN IF NOT EXISTS delivery text NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS replay_id text NOT NULL DEFAULT '';
CREATE TABLE IF NOT EXISTS exchange.accepted (
    scope text NOT NULL, producer text NOT NULL, event_id text NOT NULL,
    content bytea NOT NULL CHECK(octet_length(content) BETWEEN 1 AND 65536),
    digest text NOT NULL, accepted_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY(scope,producer,event_id),
    FOREIGN KEY(scope,producer) REFERENCES exchange.sources
);
CREATE TABLE IF NOT EXISTS exchange.deliveries (
    scope text NOT NULL, producer text NOT NULL, event_id text NOT NULL,
    subscription text NOT NULL DEFAULT 'default',
    id uuid NOT NULL DEFAULT gen_random_uuid(), revision bigint NOT NULL,
    state text NOT NULL DEFAULT 'PENDING' CHECK(state IN ('PENDING','UNKNOWN','CONFIRMED','QUARANTINED','DEAD')),
    generation bigint NOT NULL DEFAULT 0, receipt uuid, enqueued_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY(scope,producer,subscription,event_id), UNIQUE(scope,producer,id),
    FOREIGN KEY(scope,producer,subscription) REFERENCES exchange.subscriptions,
    FOREIGN KEY(scope,producer,event_id) REFERENCES exchange.accepted,
    CHECK ((state='CONFIRMED')=(receipt IS NOT NULL))
);
ALTER TABLE exchange.deliveries
    ADD COLUMN IF NOT EXISTS attempts integer NOT NULL DEFAULT 0 CHECK(attempts>=0),
    ADD COLUMN IF NOT EXISTS failure text NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS retry_at timestamptz,
    ADD COLUMN IF NOT EXISTS requester text NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS approver text NOT NULL DEFAULT '' CHECK(approver='' OR approver<>requester),
    ADD COLUMN IF NOT EXISTS approved_revision bigint,
    ADD COLUMN IF NOT EXISTS approval_until timestamptz;
CREATE INDEX IF NOT EXISTS pending_order ON exchange.deliveries(scope,producer,subscription,state,enqueued_at,id);
CREATE INDEX IF NOT EXISTS delivery_prefix ON exchange.deliveries(scope,producer,subscription,enqueued_at,id);
-- The broker can write only the exact bytes of an authorized handoff.
-- This inbox remains separate from final target receipts.
CREATE TABLE IF NOT EXISTS exchange.inbox (
    scope text NOT NULL, producer text NOT NULL, subscription text NOT NULL, event_id text NOT NULL,
    content bytea NOT NULL, received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY(scope,producer,subscription,event_id),
    FOREIGN KEY(scope,producer,subscription,event_id) REFERENCES exchange.deliveries
);
-- Read-only recipient. The immutable event view and its acknowledgment
-- are a single durable insert. One key can never acquire a new receipt.
CREATE TABLE IF NOT EXISTS exchange.projection (
    scope text NOT NULL, producer text NOT NULL, event_id text NOT NULL,
    subscription text NOT NULL DEFAULT 'default',
    content bytea NOT NULL, receipt uuid NOT NULL DEFAULT gen_random_uuid(),
    accepted_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY(scope,producer,subscription,event_id), UNIQUE(scope,receipt)
);
-- No replay table is a source for deliveries, notifications or live receipts.
CREATE TABLE IF NOT EXISTS exchange.replays (
    scope text NOT NULL, producer text NOT NULL, subscription text NOT NULL, actor text NOT NULL,
    id uuid NOT NULL DEFAULT gen_random_uuid(), revision bigint NOT NULL, created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz NOT NULL DEFAULT clock_timestamp()+interval '15 minutes',
    state text NOT NULL DEFAULT 'RUNNING' CHECK(state IN ('RUNNING','COMPLETE','CANCELLED')),
    PRIMARY KEY(scope,id), FOREIGN KEY(scope,producer,subscription) REFERENCES exchange.subscriptions
);
CREATE INDEX IF NOT EXISTS replay_lookup ON exchange.replays(scope,producer,subscription,actor,created_at DESC);
CREATE TABLE IF NOT EXISTS exchange.replay_manifest (
    scope text NOT NULL, replay_id uuid NOT NULL, ordinal integer NOT NULL CHECK(ordinal BETWEEN 1 AND 1000),
    event_id text NOT NULL, digest text NOT NULL, PRIMARY KEY(scope,replay_id,ordinal),
    FOREIGN KEY(scope,replay_id) REFERENCES exchange.replays
);
CREATE TABLE IF NOT EXISTS exchange.rebuilt (
    scope text NOT NULL, replay_id uuid NOT NULL, ordinal integer NOT NULL, content bytea NOT NULL,
    PRIMARY KEY(scope,replay_id,ordinal), FOREIGN KEY(scope,replay_id,ordinal) REFERENCES exchange.replay_manifest
);
DO $isolation$
DECLARE relation text;
BEGIN
    FOREACH relation IN ARRAY ARRAY['grants','sources','subscriptions','commands','accepted','deliveries','projection','inbox','replays','replay_manifest','rebuilt'] LOOP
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
GRANT SELECT ON exchange.grants,exchange.sources,exchange.subscriptions,exchange.commands,
    exchange.accepted,exchange.deliveries,exchange.projection,exchange.inbox,
    exchange.replays,exchange.replay_manifest,exchange.rebuilt TO matrix_exchange_runtime;
GRANT INSERT ON exchange.commands,exchange.accepted,exchange.deliveries,exchange.projection,
    exchange.inbox,exchange.replay_manifest,exchange.rebuilt TO matrix_exchange_runtime;
GRANT INSERT(scope,producer) ON exchange.sources TO matrix_exchange_runtime;
GRANT INSERT(scope,producer,subscription), UPDATE(state,revision,owner_id,reviewer,event_type,prefix,position,
    rate,transport,route_epoch,route_digest,requires_inbox,next_send,next_replay) ON exchange.subscriptions TO matrix_exchange_runtime;
GRANT UPDATE(state,generation,receipt,attempts,failure,retry_at,requester,approver,approved_revision,approval_until)
    ON exchange.deliveries TO matrix_exchange_runtime;
GRANT INSERT(scope,producer,subscription,actor,revision), UPDATE(state) ON exchange.replays TO matrix_exchange_runtime;
COMMIT;
