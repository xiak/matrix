-- Optional Audit extension. Apply after the authority migration as installer.
-- Every login is dedicated to one approved tenant. A user-controlled GUC
-- cannot choose the chain, and a worker cannot create or approve orders.
BEGIN;
DO $roles$
DECLARE r text;
BEGIN
 FOREACH r IN ARRAY ARRAY['matrix_archive_owner','matrix_archive_operator','matrix_archive_worker','matrix_archive_publisher','matrix_archive_freeze','matrix_archive_release','matrix_archive_rotate'] LOOP
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname=r) THEN
   EXECUTE format('CREATE ROLE %I NOLOGIN NOSUPERUSER NOBYPASSRLS',r);
  END IF;
  IF EXISTS(SELECT FROM pg_roles WHERE rolname=r AND (rolcanlogin OR rolsuper OR rolbypassrls OR rolcreaterole)) THEN
    RAISE EXCEPTION 'unsafe archive role';
  END IF;
 END LOOP;
END $roles$;
GRANT USAGE ON SCHEMA audit TO matrix_archive_owner;
GRANT EXECUTE ON FUNCTION audit.read_chain(text,bigint,integer) TO matrix_archive_owner;
CREATE SCHEMA IF NOT EXISTS archive AUTHORIZATION matrix_archive_owner;
SET LOCAL ROLE matrix_archive_owner;
REVOKE ALL ON SCHEMA archive FROM PUBLIC;
GRANT USAGE ON SCHEMA archive TO matrix_archive_worker,matrix_archive_operator,matrix_archive_publisher;
ALTER DEFAULT PRIVILEGES IN SCHEMA archive REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;

CREATE TABLE IF NOT EXISTS archive.bindings(
 scope text PRIMARY KEY, chain text NOT NULL UNIQUE CHECK (chain ~ '^tenant:[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}$'),
 profile jsonb NOT NULL CHECK (profile ? 'Alias' AND profile->>'Alias'=scope),
 worker name NOT NULL UNIQUE, proposer name NOT NULL UNIQUE, reviewer name NOT NULL UNIQUE,
 enabled boolean NOT NULL DEFAULT false,
 CHECK (worker<>proposer AND worker<>reviewer AND proposer<>reviewer)
);
-- Existing scopes remain readable. Enabling publication requires a
-- separately provisioned storage identity, even for an upgraded installation.
ALTER TABLE archive.bindings ADD COLUMN IF NOT EXISTS publisher name;
CREATE UNIQUE INDEX IF NOT EXISTS publisher_scope ON archive.bindings(publisher);
CREATE TABLE IF NOT EXISTS archive.generations(
 scope text NOT NULL REFERENCES archive.bindings, epoch bigint NOT NULL, fingerprint text NOT NULL,
 registered_at timestamptz NOT NULL DEFAULT clock_timestamp(), operation text,
 PRIMARY KEY(scope,epoch), UNIQUE(scope,fingerprint)
);
INSERT INTO archive.generations(scope,epoch,fingerprint)
 SELECT scope,(profile->>'Epoch')::bigint,profile->>'Keys' FROM archive.bindings
 ON CONFLICT(scope,epoch) DO NOTHING;

CREATE TABLE IF NOT EXISTS archive.progress(
 scope text PRIMARY KEY REFERENCES archive.bindings,
 generation bigint NOT NULL DEFAULT 0, head bytea, job text, pending bytea,
 CHECK(pending IS NULL OR job IS NOT NULL)
);
CREATE TABLE IF NOT EXISTS archive.orders(
 scope text NOT NULL REFERENCES archive.bindings, id text NOT NULL CHECK(id ~ '^[a-zA-Z0-9][a-zA-Z0-9_-]{0,79}$'),
 request jsonb NOT NULL, profile jsonb NOT NULL, requested_by name NOT NULL,
 requested_at timestamptz NOT NULL DEFAULT clock_timestamp(), approved_by name, approved_at timestamptz,
 PRIMARY KEY(scope,id), CHECK(requested_by<>approved_by)
);
CREATE TABLE IF NOT EXISTS archive.checkpoints(
 scope text NOT NULL, id text NOT NULL, sequence bigint NOT NULL CHECK(sequence>0),
 receipt bytea NOT NULL, verified_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(scope,id), UNIQUE(scope,sequence), FOREIGN KEY(scope,id) REFERENCES archive.orders
);
-- Short publication intents change twice before the checkpoint. Keep
-- compressed bytes inline when they fit. Oversize orders still use TOAST.
-- These settings leave existing intents and signed receipts untouched.
ALTER TABLE archive.progress ALTER COLUMN pending SET STORAGE MAIN;
ALTER TABLE archive.checkpoints ALTER COLUMN receipt SET STORAGE MAIN;
-- A freeze extends custody for this whole partition, including the keys.
-- The indefinite source policy never authorizes physical deletion or an
-- object-lock downgrade, even after the final case has been released.
CREATE TABLE IF NOT EXISTS archive.cases(
 scope text NOT NULL, case_ref text NOT NULL, opened text NOT NULL, released text,
 PRIMARY KEY(scope,case_ref),FOREIGN KEY(scope,opened) REFERENCES archive.orders,
 FOREIGN KEY(scope,released) REFERENCES archive.orders
);

CREATE OR REPLACE FUNCTION archive.check_duty(kind text,actor name)
 RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF kind IN ('freeze','release','rotate') AND
    NOT pg_has_role(actor,('matrix_archive_'||kind)::name,'USAGE') THEN
  RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='archive duty required';
 END IF;
END $$;

CREATE OR REPLACE FUNCTION archive.propose(op text,kind text,reason text,amount integer,omitted bigint[],repair bigint)
 RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE b archive.bindings;
BEGIN
 SELECT * INTO STRICT b FROM archive.bindings WHERE proposer=session_user AND enabled FOR SHARE;
 PERFORM archive.check_duty(kind,session_user);
 IF kind IN ('freeze','release','rotate') AND (amount<>0 OR cardinality(omitted)<>0 OR repair<>0)
    OR kind='rotate' AND reason !~ '^[a-f0-9]{64}$' THEN RAISE EXCEPTION 'invalid custody order'; END IF;
 IF kind IS NULL OR kind NOT IN ('normal','late','recovery','freeze','release','rotate') OR reason IS NULL
    OR reason !~ '^[a-zA-Z0-9][a-zA-Z0-9_-]{0,79}$' OR amount NOT BETWEEN 0 AND 10000
    OR amount IS NULL OR omitted IS NULL OR repair IS NULL OR cardinality(omitted)>256 THEN RAISE EXCEPTION 'invalid archive order'; END IF;
 INSERT INTO archive.orders(scope,id,request,profile,requested_by)
 VALUES(b.scope,op,jsonb_build_object('ID',op,'Kind',kind,'Reason',reason,'Limit',amount,'Withhold',omitted,'Repair',repair),b.profile,session_user);
END $$;
CREATE OR REPLACE FUNCTION archive.approve(op text)
 RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE b archive.bindings; q jsonb;
BEGIN
 SELECT * INTO STRICT b FROM archive.bindings WHERE reviewer=session_user AND enabled FOR UPDATE;
 UPDATE archive.orders SET approved_by=session_user,approved_at=clock_timestamp(),
 request=request||jsonb_build_object('Approval',gen_random_uuid()::text)
 WHERE scope=b.scope AND id=op AND profile=b.profile AND requested_by=b.proposer AND approved_by IS NULL
 RETURNING request INTO STRICT q;
 PERFORM archive.check_duty(q->>'Kind',session_user);
 PERFORM archive.check_duty(q->>'Kind',b.proposer);
 IF q->>'Kind'='rotate' THEN
  IF EXISTS(SELECT FROM archive.progress WHERE scope=b.scope AND (job IS NOT NULL OR pending IS NOT NULL)) THEN
   RAISE EXCEPTION 'complete pending operation before rotation';
  END IF;
  -- A subsequent checkpoint must either reuse or immediately follow
  -- its predecessor's generation. Never strand a chain by skipping one.
  IF (SELECT o.profile FROM archive.checkpoints c
      JOIN archive.orders o ON o.scope=c.scope AND o.id=c.id
      WHERE c.scope=b.scope ORDER BY c.sequence DESC LIMIT 1) <> b.profile THEN
   RAISE EXCEPTION 'seal the current generation before rotating again';
  END IF;
  INSERT INTO archive.generations(scope,epoch,fingerprint)
   VALUES(b.scope,(b.profile->>'Epoch')::bigint,b.profile->>'Keys') ON CONFLICT(scope,epoch) DO NOTHING;
  INSERT INTO archive.generations(scope,epoch,fingerprint,operation)
   VALUES(b.scope,(b.profile->>'Epoch')::bigint+1,q->>'Reason',op);
  UPDATE archive.bindings SET profile=b.profile||jsonb_build_object(
    'Keys',q->>'Reason','Epoch',(b.profile->>'Epoch')::bigint+1) WHERE scope=b.scope;
 ELSIF q->>'Kind'='freeze' THEN
  INSERT INTO archive.cases(scope,case_ref,opened) VALUES(b.scope,q->>'Reason',op);
 ELSIF q->>'Kind'='release' THEN
  UPDATE archive.cases SET released=op WHERE scope=b.scope AND case_ref=q->>'Reason' AND released IS NULL;
  IF NOT FOUND THEN RAISE EXCEPTION 'case not open'; END IF;
 ELSE
  PERFORM pg_notify('archive_'||left(encode(sha256(convert_to(b.profile->>'Keys','UTF8')),'hex'),48)||'_orders','');
 END IF;
END $$;

CREATE OR REPLACE FUNCTION archive.authorized(alias_ref text,chain_ref text,pinned jsonb,op text)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE q jsonb;
BEGIN
 SELECT o.request INTO STRICT q FROM archive.bindings b
 JOIN archive.orders o ON o.scope=b.scope AND o.profile=b.profile AND o.id=op
 WHERE b.worker=session_user AND b.enabled AND b.chain=chain_ref AND b.scope=alias_ref
 AND b.profile=pinned AND o.requested_by=b.proposer AND o.approved_by=b.reviewer
 AND o.request->>'Kind' IN ('normal','late','recovery') FOR SHARE OF b,o;
 RETURN q;
END $$;
CREATE OR REPLACE FUNCTION archive.records(first_seq bigint,n integer)
 RETURNS SETOF audit.records LANGUAGE sql SECURITY DEFINER STABLE SET search_path=pg_catalog,pg_temp AS $$
 SELECT r.* FROM archive.bindings b
 JOIN archive.progress p ON p.scope=b.scope
 JOIN archive.orders o ON o.scope=p.scope AND o.id=p.job AND o.approved_by=b.reviewer AND o.profile=b.profile
 CROSS JOIN LATERAL audit.read_chain(b.chain,first_seq,n) r
 WHERE b.worker=session_user AND b.enabled AND o.requested_by=b.proposer
 AND o.request->>'Kind' IN ('normal','late','recovery') AND n=(o.request->>'Limit')::integer
 AND NOT EXISTS(SELECT 1 FROM archive.checkpoints c WHERE c.scope=p.scope AND c.id=p.job)
 AND first_seq=CASE WHEN o.request->>'Kind'='recovery' THEN (o.request->>'Repair')::bigint
 ELSE coalesce((convert_from(p.head,'UTF8')::jsonb->>'High')::bigint,0)+1 END
 ORDER BY r.sequence
$$;

-- A publisher sees no authoritative rows or table grants. Every attempt
-- rechecks the current registration, both approvals, and the reserved job.
CREATE OR REPLACE FUNCTION archive.publication(alias_ref text,pinned jsonb)
 RETURNS TABLE(operation text,envelope bytea,observed timestamptz)
 LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT p.job,p.pending,clock_timestamp() FROM archive.bindings b
 JOIN archive.progress p ON p.scope=b.scope
 JOIN archive.orders o ON o.scope=p.scope AND o.id=p.job AND o.profile=b.profile
 WHERE b.scope=alias_ref AND b.publisher=session_user AND b.enabled AND b.profile=pinned
 AND b.publisher NOT IN (b.proposer,b.reviewer,b.worker) AND o.approved_by=b.reviewer AND o.requested_by=b.proposer
 AND o.request->>'Kind' IN ('normal','late','recovery') AND p.pending IS NOT NULL
 AND NOT EXISTS(SELECT FROM archive.checkpoints c WHERE c.scope=p.scope AND c.id=p.job)
$$;
CREATE OR REPLACE FUNCTION archive.retained(alias_ref text,pinned jsonb,after_sequence bigint)
 RETURNS TABLE(receipt bytea,observed timestamptz)
 LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT c.receipt,clock_timestamp() FROM archive.bindings b
 JOIN archive.checkpoints c ON c.scope=b.scope
 WHERE b.scope=alias_ref AND b.publisher=session_user AND b.enabled AND b.profile=pinned
 AND b.publisher NOT IN (b.proposer,b.reviewer,b.worker) AND c.sequence>after_sequence
 ORDER BY c.sequence LIMIT 1
$$;

REVOKE ALL ON ALL FUNCTIONS IN SCHEMA archive FROM PUBLIC;
GRANT EXECUTE ON FUNCTION archive.publication(text,jsonb),archive.retained(text,jsonb,bigint) TO matrix_archive_publisher;
GRANT EXECUTE ON FUNCTION archive.propose(text,text,text,integer,bigint[],bigint),archive.approve(text) TO matrix_archive_operator;
GRANT EXECUTE ON FUNCTION archive.authorized(text,text,jsonb,text),archive.records(bigint,integer) TO matrix_archive_worker;
ALTER TABLE archive.bindings ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS assigned ON archive.bindings;
CREATE POLICY assigned ON archive.bindings FOR SELECT USING (enabled AND session_user IN (worker,proposer,reviewer));
DO $isolate$
DECLARE rel text;
BEGIN
 FOREACH rel IN ARRAY ARRAY['orders','progress','checkpoints','cases'] LOOP
  EXECUTE format('ALTER TABLE archive.%I ENABLE ROW LEVEL SECURITY',rel);
  EXECUTE format('DROP POLICY IF EXISTS assigned ON archive.%I',rel);
  IF rel IN ('progress','checkpoints') THEN
   -- Even an operator with an inherited worker role cannot write the
   -- journal unless its login is the worker for this specific binding.
   EXECUTE format('CREATE POLICY assigned ON archive.%I USING (scope IN (SELECT scope FROM archive.bindings WHERE enabled AND worker=session_user))',rel);
  ELSE
   EXECUTE format('CREATE POLICY assigned ON archive.%I USING (scope IN (SELECT scope FROM archive.bindings WHERE enabled AND session_user IN (worker,proposer,reviewer)))',rel);
  END IF;
 END LOOP;
END $isolate$;
GRANT SELECT ON archive.bindings,archive.orders,archive.cases TO matrix_archive_operator,matrix_archive_worker;
GRANT SELECT,INSERT ON archive.checkpoints,archive.progress TO matrix_archive_worker;
GRANT UPDATE(generation,head,job,pending) ON archive.progress TO matrix_archive_worker;
COMMIT;
