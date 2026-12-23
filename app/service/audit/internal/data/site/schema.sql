-- Optional companion in the exchange database, after exchange/schema.sql.
-- The installation owner provisions the source, identity pins and local
-- grants. The collector gets neither database credential.
BEGIN;
DO $role$
BEGIN
 IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname='matrix_site_intake') THEN
   CREATE ROLE matrix_site_intake NOLOGIN NOSUPERUSER NOBYPASSRLS;
 END IF;
 IF EXISTS(SELECT FROM pg_roles WHERE rolname='matrix_site_intake' AND
    (rolcanlogin OR rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb)) THEN
   RAISE EXCEPTION 'Unsafe site intake role';
 END IF;
END
$role$;

CREATE SCHEMA IF NOT EXISTS site;
REVOKE ALL ON SCHEMA site FROM PUBLIC;
GRANT USAGE ON SCHEMA site TO matrix_site_intake,matrix_exchange_runtime;

CREATE TABLE IF NOT EXISTS site.sources(
 scope text NOT NULL, name text NOT NULL CHECK(name ~ '^[a-z][a-z0-9-]{0,31}$'),
 source text NOT NULL UNIQUE CHECK(source ~ '^[0-9a-f]{32}$'),
 state text NOT NULL DEFAULT 'REGISTERED' CHECK(state IN ('REGISTERED','REQUESTED','ACTIVE','REVOKED')),
 revision bigint NOT NULL DEFAULT 1 CHECK(revision>0),
 epoch bigint NOT NULL DEFAULT 0 CHECK(epoch>=0), proposer text NOT NULL DEFAULT '', reviewer text NOT NULL DEFAULT '',
 position bigint NOT NULL DEFAULT 0 CHECK(position>=0),
 receipt text NOT NULL DEFAULT '',file_id text NOT NULL DEFAULT '',end_offset bigint NOT NULL DEFAULT 0,
 coverage text NOT NULL DEFAULT 'UNSEEN' CHECK(coverage IN ('UNSEEN','OBSERVING','PARTIAL','CATCHING_UP','UNAVAILABLE','GAP')),
 last_contact timestamptz,
 PRIMARY KEY(scope,source), UNIQUE(scope,name),
 CHECK(reviewer='' OR reviewer<>proposer),
 CHECK(state<>'ACTIVE' OR (epoch>0 AND proposer<>'' AND reviewer<>''))
);
CREATE TABLE IF NOT EXISTS site.credentials(
 scope text NOT NULL,source text NOT NULL,epoch bigint NOT NULL CHECK(epoch>0),
 fingerprint text NOT NULL UNIQUE CHECK(fingerprint ~ '^[a-f0-9]{64}$'),
 PRIMARY KEY(scope,source,epoch), FOREIGN KEY(scope,source) REFERENCES site.sources
);
CREATE TABLE IF NOT EXISTS site.grants(
 scope text NOT NULL, principal text NOT NULL, operate boolean NOT NULL, approve boolean NOT NULL,
 PRIMARY KEY(scope,principal)
);
CREATE TABLE IF NOT EXISTS site.commands(
 scope text NOT NULL,source text NOT NULL,principal text NOT NULL,decision text NOT NULL,
 request_id text NOT NULL,command text NOT NULL,revision bigint NOT NULL,epoch bigint NOT NULL,
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(scope,principal,request_id),FOREIGN KEY(scope,source) REFERENCES site.sources
);
CREATE TABLE IF NOT EXISTS site.records(
 scope text NOT NULL,source text NOT NULL,seq bigint NOT NULL CHECK(seq>0), epoch bigint NOT NULL,
 file_id text NOT NULL, start_offset bigint NOT NULL, end_offset bigint NOT NULL,
 evidence jsonb NOT NULL,receipt text NOT NULL,received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(scope,source,seq), UNIQUE(scope,source,file_id,start_offset),
 FOREIGN KEY(scope,source,epoch) REFERENCES site.credentials,
 CHECK(start_offset>=0 AND end_offset>start_offset)
);
DO $isolation$
DECLARE rel text;
BEGIN
 FOREACH rel IN ARRAY ARRAY['sources','credentials','grants','records','commands'] LOOP
  EXECUTE format('ALTER TABLE site.%I ENABLE ROW LEVEL SECURITY', rel);
  EXECUTE format('ALTER TABLE site.%I FORCE ROW LEVEL SECURITY', rel);
  EXECUTE format('DROP POLICY IF EXISTS tenant ON site.%I', rel);
  EXECUTE format('CREATE POLICY tenant ON site.%I TO matrix_exchange_runtime USING
    (scope=current_setting(''matrix.site_scope'',true)) WITH CHECK (scope=current_setting(''matrix.site_scope'',true))',rel);
 END LOOP;
END
$isolation$;
DROP POLICY IF EXISTS peer ON site.credentials;
CREATE POLICY peer ON site.credentials FOR SELECT TO matrix_site_intake USING
 (fingerprint=current_setting('matrix.peer',true));
DROP POLICY IF EXISTS active ON site.sources;
CREATE POLICY active ON site.sources TO matrix_site_intake USING
 (state='ACTIVE' AND (scope,source,epoch) IN (SELECT scope,source,epoch FROM site.credentials));
DROP POLICY IF EXISTS append ON site.records;
CREATE POLICY append ON site.records FOR INSERT TO matrix_site_intake WITH CHECK
 ((scope,source,epoch) IN (SELECT scope,source,epoch FROM site.sources));
REVOKE ALL ON ALL TABLES IN SCHEMA site FROM PUBLIC,matrix_site_intake,matrix_exchange_runtime;
GRANT SELECT ON site.sources,site.credentials,site.grants,site.commands,site.records TO matrix_exchange_runtime;
GRANT INSERT ON site.commands TO matrix_exchange_runtime;
GRANT UPDATE(state,revision,epoch,proposer,reviewer,last_contact) ON site.sources TO matrix_exchange_runtime;
GRANT SELECT ON site.sources,site.credentials TO matrix_site_intake;
GRANT INSERT ON site.records TO matrix_site_intake;
GRANT UPDATE(position,receipt,file_id,end_offset,coverage,last_contact) ON site.sources TO matrix_site_intake;
COMMIT;
