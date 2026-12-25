SET LOCAL ROLE matrix_iam_owner;

-- Registration belongs to the trusted installer. Neither a subscriber nor
-- an event can bind a certificate, expand the audience or set a destination.
CREATE TABLE IF NOT EXISTS iam.notification_resources (
    tenant_id text COLLATE "C" NOT NULL, resource_id text COLLATE "C" NOT NULL,
    display_name text NOT NULL, group_id text COLLATE "C" NOT NULL,
    registered_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY(tenant_id,resource_id),
    FOREIGN KEY(tenant_id,group_id) REFERENCES iam.groups(tenant_id,id),
    CHECK(resource_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
    CHECK(length(display_name) BETWEEN 1 AND 128 AND btrim(display_name)<>'' AND display_name !~ '[[:cntrl:]]')
);
CREATE TABLE IF NOT EXISTS iam.notification_publishers (
    tenant_id text COLLATE "C" NOT NULL REFERENCES iam.accounts(id),
    service_id text COLLATE "C" NOT NULL CHECK(service_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
    cert_sha256 bytea NOT NULL UNIQUE CHECK(octet_length(cert_sha256)=32),
    PRIMARY KEY(tenant_id,service_id)
);
CREATE TABLE IF NOT EXISTS iam.notification_routes (
    tenant_id text COLLATE "C" NOT NULL, service_id text COLLATE "C" NOT NULL, resource_id text COLLATE "C" NOT NULL,
    topic text COLLATE "C" NOT NULL CHECK(topic IN ('RESOURCE_ALERT','DEPLOYMENT_RESULT')),
    authorized_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY(tenant_id,resource_id,topic),
    FOREIGN KEY(tenant_id,service_id) REFERENCES iam.notification_publishers(tenant_id,service_id),
    FOREIGN KEY(tenant_id,resource_id) REFERENCES iam.notification_resources(tenant_id,resource_id)
);
CREATE TABLE IF NOT EXISTS iam.notification_route_receipts (
    tenant_id text COLLATE "C" NOT NULL REFERENCES iam.accounts(id),
    request_id text COLLATE "C" NOT NULL CHECK(request_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
    intent jsonb NOT NULL, applied_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY(tenant_id,request_id)
);
CREATE TABLE IF NOT EXISTS iam.notification_subscriptions (
    tenant_id text COLLATE "C" NOT NULL, user_id text COLLATE "C" NOT NULL,
    topic text COLLATE "C" NOT NULL CHECK(topic IN ('RESOURCE_ALERT','DEPLOYMENT_RESULT')),
    enabled boolean NOT NULL, scope text NOT NULL CHECK(scope IN ('ALL','SELECTED')),
    resource_ids text[] COLLATE "C" NOT NULL, minimum_level text NOT NULL CHECK(minimum_level IN ('INFO','WARNING','CRITICAL')),
    channels text[] NOT NULL, resource_version bigint NOT NULL CHECK(resource_version BETWEEN 1 AND 9007199254740991),
    changed_at timestamptz NOT NULL,
    PRIMARY KEY(tenant_id,user_id,topic),
    FOREIGN KEY(tenant_id,user_id) REFERENCES iam.principals(tenant_id,id),
    CHECK(cardinality(resource_ids)<=50 AND (scope='SELECTED' OR cardinality(resource_ids)=0)
        AND (NOT enabled OR scope='ALL' OR cardinality(resource_ids)>0)),
    CHECK(channels <@ ARRAY['INBOX','EMAIL'] AND cardinality(channels)<=2 AND (NOT enabled OR cardinality(channels)>0))
);
CREATE TABLE IF NOT EXISTS iam.notification_preference_receipts (
    tenant_id text COLLATE "C" NOT NULL, user_id text COLLATE "C" NOT NULL,
    request_id text COLLATE "C" NOT NULL CHECK(request_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
    topic text COLLATE "C" NOT NULL, intent jsonb NOT NULL, applied_at timestamptz NOT NULL,
    PRIMARY KEY(tenant_id,user_id,request_id),
    FOREIGN KEY(tenant_id,user_id,topic) REFERENCES iam.notification_subscriptions(tenant_id,user_id,topic)
);
-- Even an event with zero matches consumes the native identity. Replaying it
-- after a new grant, new subscription or channel change cannot create effects.
CREATE TABLE IF NOT EXISTS iam.notification_event_receipts (
    tenant_id text COLLATE "C" NOT NULL, service_id text COLLATE "C" NOT NULL,
    event_id text COLLATE "C" NOT NULL CHECK(event_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
    resource_id text COLLATE "C" NOT NULL, fact text COLLATE "C" NOT NULL, occurred_at timestamptz NOT NULL,
    received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    receipt_id uuid NOT NULL DEFAULT gen_random_uuid(),
    PRIMARY KEY(tenant_id,service_id,event_id), UNIQUE(tenant_id,receipt_id)
);
-- Address material never enters the outbox. An email is for exactly the
-- verified contact revision, membership and preference active at receipt.
CREATE TABLE IF NOT EXISTS iam.subscription_mail (
    tenant_id text COLLATE "C" NOT NULL, user_id text COLLATE "C" NOT NULL,
    receipt_id uuid NOT NULL, id uuid NOT NULL DEFAULT gen_random_uuid(),
    topic text COLLATE "C" NOT NULL, membership_id text COLLATE "C" NOT NULL,
    contact_revision bigint NOT NULL, subscription_revision bigint NOT NULL,
    state text NOT NULL DEFAULT 'PENDING' CHECK(state IN ('PENDING','SENDING','ACCEPTED','REJECTED','UNAVAILABLE','CANCELLED','UNKNOWN')),
    attempts int NOT NULL DEFAULT 0 CHECK(attempts BETWEEN 0 AND 5),
    due_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY(tenant_id,id), UNIQUE(tenant_id,user_id,receipt_id),
    FOREIGN KEY(tenant_id,receipt_id) REFERENCES iam.notification_event_receipts(tenant_id,receipt_id),
    FOREIGN KEY(tenant_id,user_id,topic) REFERENCES iam.notification_subscriptions(tenant_id,user_id,topic)
);
CREATE INDEX IF NOT EXISTS subscription_mail_due ON iam.subscription_mail(due_at,id) WHERE state IN ('PENDING','SENDING');
CREATE TABLE IF NOT EXISTS iam.subscription_channel (
    channel text PRIMARY KEY CHECK(channel='EMAIL'), valid_until timestamptz NOT NULL
);
REVOKE ALL ON iam.subscription_channel FROM PUBLIC,matrix_iam_api,matrix_iam_worker,matrix_iam_notification_worker;
DO $subscription_rls$
DECLARE rel text;
BEGIN
    FOREACH rel IN ARRAY ARRAY['notification_resources','notification_publishers','notification_routes',
        'notification_route_receipts','notification_subscriptions','notification_preference_receipts','notification_event_receipts','subscription_mail'] LOOP
        EXECUTE format('ALTER TABLE iam.%I ENABLE ROW LEVEL SECURITY',rel);
        EXECUTE format('ALTER TABLE iam.%I FORCE ROW LEVEL SECURITY',rel);
        EXECUTE format('DROP POLICY IF EXISTS tenant_isolation ON iam.%I',rel);
        EXECUTE format('CREATE POLICY tenant_isolation ON iam.%I USING(tenant_id=iam.current_tenant_id())',rel);
        EXECUTE format('REVOKE ALL ON iam.%I FROM PUBLIC,matrix_iam_api,matrix_iam_worker,matrix_iam_notification_worker',rel);
    END LOOP;
END $subscription_rls$;
DROP POLICY IF EXISTS dispatch_due ON iam.subscription_mail;
CREATE POLICY dispatch_due ON iam.subscription_mail FOR SELECT
    USING(current_setting('matrix.iam_subscription_delivery',true)='trusted');
DROP POLICY IF EXISTS dispatch_claim ON iam.subscription_mail;
CREATE POLICY dispatch_claim ON iam.subscription_mail FOR UPDATE
    USING(current_setting('matrix.iam_subscription_delivery',true)='trusted')
    WITH CHECK(tenant_id=iam.current_tenant_id());

-- The migrator serializes registration with installation changes. A
-- withdrawn certificate can never be reassigned to another service/account.
CREATE OR REPLACE FUNCTION iam.configure_notification_route(lookup text,proof text,document jsonb)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $function$
DECLARE tenant text:=document->>'accountId'; resource text:=document->>'resourceId';
    producer text:=document->>'serviceId'; subject text:=document->>'topic'; audience text:=document->>'groupId';
    request_key text:=document->>'requestId'; prior jsonb; pin bytea;
BEGIN
    IF iam.verify_release_service(document->>'installationId','PLATFORM',lookup,proof) IS DISTINCT FROM 'READY'
       OR document->>'operation' NOT IN ('ENROLL','WITHDRAW') OR document->>'certificateDigest' !~ '^sha256:[a-f0-9]{64}$' THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='notification installation not verified';
    END IF;
    pin:=decode(substr(document->>'certificateDigest',8),'hex');
    PERFORM set_config('matrix.iam_tenant_id',tenant,true);
    SELECT r.intent INTO prior FROM iam.notification_route_receipts r
        WHERE (r.tenant_id,r.request_id)=(tenant,request_key);
    IF FOUND THEN
        IF prior IS DISTINCT FROM document THEN RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='route intent conflict'; END IF;
        RETURN 'EQUAL_REPLAY';
    END IF;
    IF document->>'operation'='ENROLL' THEN
        PERFORM 1 FROM iam.groups g JOIN iam.accounts a ON a.id=g.tenant_id
           WHERE (g.tenant_id,g.id)=(tenant,audience) AND g.deleted_at IS NULL AND a.status='ACTIVE' FOR SHARE OF a,g;
        IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='inactive notification audience'; END IF;
        INSERT INTO iam.notification_resources(tenant_id,resource_id,display_name,group_id)
            VALUES(tenant,resource,document->>'displayName',audience) ON CONFLICT DO NOTHING;
        INSERT INTO iam.notification_publishers VALUES(tenant,producer,pin) ON CONFLICT DO NOTHING;
        INSERT INTO iam.notification_routes(tenant_id,service_id,resource_id,topic)
            VALUES(tenant,producer,resource,subject) ON CONFLICT DO NOTHING;
    END IF;
    PERFORM 1 FROM iam.notification_routes b
        JOIN iam.notification_resources r ON (r.tenant_id,r.resource_id)=(b.tenant_id,b.resource_id)
        JOIN iam.notification_publishers p ON (p.tenant_id,p.service_id)=(b.tenant_id,b.service_id)
        WHERE (b.tenant_id,b.resource_id,b.topic,b.service_id,p.cert_sha256,r.group_id,r.display_name)
            =(tenant,resource,subject,producer,pin,audience,document->>'displayName') FOR UPDATE OF b;
    IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='notification binding conflict'; END IF;
    IF document->>'operation'='WITHDRAW' THEN
        DELETE FROM iam.notification_routes b WHERE (b.tenant_id,b.resource_id,b.topic)=(tenant,resource,subject);
    END IF;
    INSERT INTO iam.notification_route_receipts(tenant_id,request_id,intent) VALUES(tenant,request_key,document);
    RETURN 'APPLIED';
END $function$;
REVOKE ALL ON FUNCTION iam.configure_notification_route(text,text,jsonb) FROM PUBLIC,matrix_iam_api,
    matrix_iam_worker,matrix_iam_notification_worker,matrix_iam_credential_recovery;
GRANT EXECUTE ON FUNCTION iam.configure_notification_route(text,text,jsonb) TO matrix_iam_migrator;

-- Re-evaluate actual group membership at read, save, delivery and mail claim.
CREATE OR REPLACE FUNCTION iam.notification_audience(tenant text)
RETURNS TABLE(resource_id text,display_name text,user_id text,membership_id text,since timestamptz)
LANGUAGE sql STABLE STRICT SET search_path=pg_catalog,pg_temp AS $function$
    SELECT r.resource_id,r.display_name,m.user_id,m.id,greatest(m.created_at,r.registered_at)
      FROM iam.notification_resources r JOIN iam.groups g ON (g.tenant_id,g.id)=(r.tenant_id,r.group_id)
      JOIN iam.group_memberships m ON (m.tenant_id,m.group_id)=(g.tenant_id,g.id)
      JOIN iam.principals p ON (p.tenant_id,p.id)=(m.tenant_id,m.user_id)
      JOIN iam.accounts a ON a.id=r.tenant_id
      WHERE r.tenant_id=tenant AND g.deleted_at IS NULL AND m.removed_at IS NULL
        AND p.status='ACTIVE' AND p.principal_type='USER' AND p.deleted_at IS NULL AND a.status='ACTIVE'
        AND EXISTS(SELECT 1 FROM iam.notification_routes b WHERE (b.tenant_id,b.resource_id)=(tenant,r.resource_id))
$function$;

CREATE OR REPLACE FUNCTION iam.notification_preferences(tenant text,recipient text,login_session text,subject text,cmd jsonb)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $function$
DECLARE allowed text[]; catalog jsonb; mail boolean; configs jsonb; resources text[]; channels_selected text[];
        prior iam.notification_preference_receipts%ROWTYPE; version_now bigint; stamp timestamptz;
BEGIN
    PERFORM iam.personal_inbox(tenant,recipient,login_session,'count','',false,1);
    SELECT COALESCE(array_agg(a.resource_id),'{}'),COALESCE(jsonb_agg(jsonb_build_object('id',a.resource_id,
        'displayName',a.display_name) ORDER BY a.resource_id COLLATE "C"),'[]') INTO allowed,catalog
        FROM iam.notification_audience(tenant) a WHERE a.user_id=recipient;
    mail:=EXISTS(SELECT 1 FROM iam.subscription_channel WHERE channel='EMAIL' AND valid_until>clock_timestamp())
      AND EXISTS(SELECT 1 FROM iam.notification_contacts c WHERE (c.tenant_id,c.user_id)=(tenant,recipient));
    IF cmd IS NOT NULL THEN
        IF subject NOT IN ('RESOURCE_ALERT','DEPLOYMENT_RESULT') OR jsonb_typeof(cmd)<>'object'
           OR NOT cmd ?& ARRAY['resourceVersion','enabled','requestId','channels','resourceIds','minimumLevel','scope']
           OR cmd-ARRAY['resourceVersion','enabled','requestId','channels','resourceIds','minimumLevel','scope']<>'{}'
           OR jsonb_typeof(cmd->'enabled')<>'boolean' OR jsonb_typeof(cmd->'resourceVersion')<>'number'
           OR jsonb_typeof(cmd->'channels')<>'array' OR jsonb_typeof(cmd->'resourceIds')<>'array' THEN
            RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid preference';
        END IF;
        SELECT * INTO prior FROM iam.notification_preference_receipts r
          WHERE (r.tenant_id,r.user_id,r.request_id)=(tenant,recipient,cmd->>'requestId');
        IF FOUND THEN
            IF (prior.topic,prior.intent) IS DISTINCT FROM (subject,cmd) THEN
                RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='request conflict';
            END IF;
        ELSE
            resources:=ARRAY(SELECT jsonb_array_elements_text(cmd->'resourceIds'));
            channels_selected:=ARRAY(SELECT jsonb_array_elements_text(cmd->'channels'));
            IF NOT resources <@ allowed OR ((cmd->>'enabled')::boolean AND 'EMAIL'=ANY(channels_selected) AND NOT mail) THEN
                RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='notification scope not available';
            END IF;
            SELECT s.resource_version INTO version_now FROM iam.notification_subscriptions s
              WHERE (s.tenant_id,s.user_id,s.topic)=(tenant,recipient,subject) FOR UPDATE;
            IF COALESCE(version_now,0) IS DISTINCT FROM (cmd->>'resourceVersion')::bigint THEN
                RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='subscription revision changed';
            END IF;
            stamp:=clock_timestamp();
            INSERT INTO iam.notification_subscriptions AS s VALUES(tenant,recipient,subject,(cmd->>'enabled')::boolean,
                cmd->>'scope',resources,cmd->>'minimumLevel',channels_selected,COALESCE(version_now,0)+1,stamp)
              ON CONFLICT(tenant_id,user_id,topic) DO UPDATE SET enabled=excluded.enabled,scope=excluded.scope,
                resource_ids=excluded.resource_ids,minimum_level=excluded.minimum_level,channels=excluded.channels,
                resource_version=excluded.resource_version,changed_at=excluded.changed_at
                WHERE s.resource_version=version_now;
            IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='concurrent subscription'; END IF;
            INSERT INTO iam.notification_preference_receipts VALUES(tenant,recipient,cmd->>'requestId',subject,cmd,stamp);
        END IF;
    END IF;
    SELECT jsonb_agg(jsonb_build_object('topic',t.topic,'enabled',COALESCE(s.enabled,false),'scope',COALESCE(s.scope,'ALL'),
        'resourceIds',ARRAY(SELECT id FROM unnest(s.resource_ids) id WHERE id=ANY(allowed) ORDER BY id COLLATE "C"),
        'minimumLevel',COALESCE(s.minimum_level,'INFO'),'channels',COALESCE(s.channels,'{}'),
        'resourceVersion',COALESCE(s.resource_version,0)) ORDER BY t.seq) INTO configs
      FROM (VALUES('RESOURCE_ALERT',1),('DEPLOYMENT_RESULT',2)) t(topic,seq)
      LEFT JOIN iam.notification_subscriptions s ON (s.tenant_id,s.user_id,s.topic)=(tenant,recipient,t.topic);
    RETURN jsonb_build_object('resources',catalog,'emailAvailable',mail,'items',configs);
END $function$;

CREATE OR REPLACE FUNCTION iam.receive_notification_event(tenant text,producer text,pin bytea,resource text,native_id text,
    source_fact text,occurred timestamptz)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $function$
DECLARE rule jsonb:=iam.personal_notification_rule(source_fact,1,'RESOURCE_SUBSCRIBER');
    receipt uuid; previous iam.notification_event_receipts%ROWTYPE; subscriber record; granted_at timestamptz;
BEGIN
    PERFORM set_config('matrix.iam_tenant_id',tenant,true);
    SELECT b.authorized_at INTO granted_at FROM iam.notification_publishers p
      JOIN iam.notification_routes b ON (b.tenant_id,b.service_id)=(p.tenant_id,p.service_id)
      WHERE (p.tenant_id,p.service_id,p.cert_sha256,b.resource_id,b.topic)=(tenant,producer,pin,resource,rule->>'topic')
      FOR SHARE OF b,p;
    IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='source not authorized'; END IF;
    SELECT * INTO previous FROM iam.notification_event_receipts e
      WHERE (e.tenant_id,e.service_id,e.event_id)=(tenant,producer,native_id);
    IF FOUND THEN
        IF (previous.resource_id,previous.fact,previous.occurred_at) IS DISTINCT FROM (resource,source_fact,occurred) THEN
            RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='source identity conflict';
        END IF;
        RETURN;
    END IF;
    IF occurred IS NULL OR occurred<greatest(granted_at,clock_timestamp()-interval '24 hours') OR occurred>clock_timestamp() THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='event outside live authorization';
    END IF;
    INSERT INTO iam.notification_event_receipts(tenant_id,service_id,event_id,resource_id,fact,occurred_at)
        VALUES(tenant,producer,native_id,resource,source_fact,occurred)
        ON CONFLICT(tenant_id,service_id,event_id) DO NOTHING RETURNING receipt_id INTO receipt;
    IF NOT FOUND THEN
        -- Restart in a fresh serializable snapshot to compare the winner.
        RAISE EXCEPTION USING ERRCODE='40001',MESSAGE='concurrent event receipt';
    END IF;
    FOR subscriber IN
        SELECT s.user_id,s.channels,s.resource_version,a.membership_id,c.resource_version AS contact_version
          FROM iam.notification_subscriptions s JOIN iam.notification_audience(tenant) a ON a.user_id=s.user_id
          LEFT JOIN iam.notification_contacts c ON (c.tenant_id,c.user_id)=(s.tenant_id,s.user_id)
          WHERE (s.tenant_id,s.topic,a.resource_id)=(tenant,rule->>'topic',resource) AND s.enabled
            AND greatest(s.changed_at,a.since)<=occurred AND (rule->'thresholds') ? s.minimum_level
            AND (s.scope='ALL' OR resource=ANY(s.resource_ids))
          ORDER BY s.user_id FOR SHARE OF s
    LOOP
        IF 'INBOX'=ANY(subscriber.channels) THEN
            PERFORM iam.deliver_personal_event(tenant,subscriber.user_id,source_fact,1,'RESOURCE_SUBSCRIBER',receipt::text,resource,occurred);
        END IF;
        IF 'EMAIL'=ANY(subscriber.channels) AND subscriber.contact_version IS NOT NULL THEN
            INSERT INTO iam.subscription_mail(tenant_id,user_id,receipt_id,topic,membership_id,contact_revision,subscription_revision)
              VALUES(tenant,subscriber.user_id,receipt,rule->>'topic',subscriber.membership_id,subscriber.contact_version,subscriber.resource_version);
        END IF;
    END LOOP;
END $function$;

-- Only the installation-bound SMTP dispatcher may renew this short lease.
-- No SMTP calls inside transactions. Lost in-flight outcomes are uncertain,
-- never automatically resubmitted. Only proven pre-DATA failures can retry.
CREATE OR REPLACE FUNCTION iam.claim_subscription_mail()
RETURNS TABLE(account_id text,delivery_id uuid,attempt integer,address text,resource text,template text,level_name text,occurred timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $function$
DECLARE item iam.subscription_mail%ROWTYPE; rule jsonb;
BEGIN
    PERFORM iam.assert_notification_worker();
    IF iam.read_email_verification_keyset() IS NULL THEN RAISE EXCEPTION 'email custody unavailable'; END IF;
    INSERT INTO iam.subscription_channel AS ch VALUES('EMAIL',clock_timestamp()+interval '90 seconds')
       ON CONFLICT(channel) DO UPDATE SET valid_until=excluded.valid_until WHERE ch.valid_until<clock_timestamp()+interval '60 seconds';
    PERFORM set_config('matrix.iam_subscription_delivery','trusted',true);
    FOR item IN SELECT m.* FROM iam.subscription_mail m WHERE m.state IN ('PENDING','SENDING') AND m.due_at<=clock_timestamp()
       ORDER BY m.due_at,m.id LIMIT 16 FOR UPDATE SKIP LOCKED
    LOOP
        PERFORM set_config('matrix.iam_tenant_id',item.tenant_id,true);
        IF item.state='SENDING' THEN
            UPDATE iam.subscription_mail m SET state='UNKNOWN' WHERE (m.tenant_id,m.id)=(item.tenant_id,item.id);
            CONTINUE;
        END IF;
        SELECT c.email,e.resource_id,e.occurred_at,iam.personal_notification_rule(e.fact,1,'RESOURCE_SUBSCRIBER')
          INTO address,resource,occurred,rule FROM iam.notification_event_receipts e
          JOIN iam.notification_subscriptions s ON (s.tenant_id,s.user_id,s.topic)=(e.tenant_id,item.user_id,item.topic)
          JOIN iam.notification_contacts c ON (c.tenant_id,c.user_id)=(s.tenant_id,s.user_id)
          JOIN iam.notification_routes b ON (b.tenant_id,b.service_id,b.resource_id,b.topic)=(e.tenant_id,e.service_id,e.resource_id,item.topic)
          JOIN iam.notification_audience(item.tenant_id) a ON (a.user_id,a.resource_id)=(s.user_id,e.resource_id)
          WHERE (e.tenant_id,e.receipt_id)=(item.tenant_id,item.receipt_id) AND c.resource_version=item.contact_revision
            AND s.enabled AND 'EMAIL'=ANY(s.channels) AND s.resource_version=item.subscription_revision
            AND a.membership_id=item.membership_id AND greatest(a.since,b.authorized_at)<=e.occurred_at
            AND e.occurred_at>clock_timestamp()-interval '24 hours' FOR SHARE OF s,c,b;
        IF NOT FOUND OR rule IS NULL THEN
            UPDATE iam.subscription_mail m SET state='CANCELLED' WHERE (m.tenant_id,m.id)=(item.tenant_id,item.id);
            CONTINUE;
        END IF;
        account_id:=item.tenant_id; delivery_id:=item.id; attempt:=item.attempts+1;
        template:=rule->>'template'; level_name:=rule->>'level';
        UPDATE iam.subscription_mail m SET state='SENDING',attempts=attempt,due_at=clock_timestamp()+interval '1 minute'
          WHERE (m.tenant_id,m.id)=(item.tenant_id,item.id);
        RETURN NEXT;
        EXIT;
    END LOOP;
    PERFORM set_config('matrix.iam_subscription_delivery','',true);
    PERFORM set_config('matrix.iam_tenant_id','',true);
END $function$;

CREATE OR REPLACE FUNCTION iam.complete_subscription_mail(tenant text,delivery uuid,attempt integer,outcome text)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $function$
BEGIN
    PERFORM iam.assert_notification_worker();
    PERFORM set_config('matrix.iam_tenant_id',tenant,true);
    UPDATE iam.subscription_mail m SET state=CASE WHEN outcome='UNAVAILABLE' AND attempt<5 THEN 'PENDING' ELSE outcome END,
        due_at=clock_timestamp()+iam.notification_retry_delay(attempt)
        WHERE (m.tenant_id,m.id,m.attempts)=(tenant,delivery,attempt) AND m.state='SENDING'
          AND outcome IN ('ACCEPTED','UNKNOWN','REJECTED','UNAVAILABLE');
    IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='invalid mail claim'; END IF;
END $function$;

REVOKE ALL ON FUNCTION iam.notification_audience(text),iam.notification_preferences(text,text,text,text,jsonb),
    iam.receive_notification_event(text,text,bytea,text,text,text,timestamptz),
    iam.claim_subscription_mail(),iam.complete_subscription_mail(text,uuid,integer,text)
    FROM PUBLIC,matrix_iam_api,matrix_iam_worker,matrix_iam_notification_worker,matrix_iam_credential_recovery;
GRANT EXECUTE ON FUNCTION iam.notification_preferences(text,text,text,text,jsonb),
    iam.receive_notification_event(text,text,bytea,text,text,text,timestamptz) TO matrix_iam_api;
GRANT EXECUTE ON FUNCTION iam.claim_subscription_mail(),iam.complete_subscription_mail(text,uuid,integer,text)
    TO matrix_iam_notification_worker;
RESET ROLE;
