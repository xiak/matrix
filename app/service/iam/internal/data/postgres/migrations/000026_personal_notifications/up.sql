SET LOCAL ROLE matrix_iam_owner;

-- The position is local to one recipient. A transactional row lock orders
-- concurrent deliveries even if the statements started in reverse order.
CREATE TABLE IF NOT EXISTS iam.personal_mailboxes (
    tenant_id text COLLATE "C" NOT NULL,
    user_id text COLLATE "C" NOT NULL,
    last_position bigint NOT NULL CHECK (last_position > 0),
    read_count bigint NOT NULL DEFAULT 0 CHECK (read_count BETWEEN 0 AND last_position),
    PRIMARY KEY (tenant_id,user_id),
    FOREIGN KEY (tenant_id,user_id) REFERENCES iam.principals(tenant_id,id)
);

CREATE TABLE IF NOT EXISTS iam.personal_notifications (
    tenant_id text COLLATE "C" NOT NULL,
    user_id text COLLATE "C" NOT NULL,
    ordinal bigint NOT NULL CHECK (ordinal > 0),
    id uuid NOT NULL DEFAULT gen_random_uuid(),
    source_event text COLLATE "C" NOT NULL,
    source_version integer NOT NULL CHECK (source_version>0),
    recipient_kind text COLLATE "C" NOT NULL,
    event_key text COLLATE "C" NOT NULL,
    resource_id text COLLATE "C" NOT NULL,
    kind text NOT NULL,
    CHECK (length(event_key) BETWEEN 1 AND 128 AND length(resource_id) BETWEEN 1 AND 128),
    CHECK (length(source_event) BETWEEN 1 AND 128 AND length(recipient_kind) BETWEEN 1 AND 64
           AND kind COLLATE "C" ~ '^[A-Z][A-Z0-9_]{0,63}$'),
    created_at timestamptz(6) NOT NULL,
    read_at timestamptz(6) CHECK (read_at >= created_at),
    PRIMARY KEY (tenant_id,user_id,ordinal),
    UNIQUE (tenant_id,user_id,id),
    UNIQUE (tenant_id,user_id,source_event,event_key),
    FOREIGN KEY (tenant_id,user_id) REFERENCES iam.personal_mailboxes(tenant_id,user_id)
);
CREATE INDEX IF NOT EXISTS personal_notifications_unread
    ON iam.personal_notifications(tenant_id,user_id,ordinal) WHERE read_at IS NULL;

ALTER TABLE iam.personal_mailboxes ENABLE ROW LEVEL SECURITY;
ALTER TABLE iam.personal_mailboxes FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS mailbox_recipient ON iam.personal_mailboxes;
CREATE POLICY mailbox_recipient ON iam.personal_mailboxes
    USING (tenant_id=iam.current_tenant_id() AND user_id=current_setting('matrix.iam_inbox_user',true));
ALTER TABLE iam.personal_notifications ENABLE ROW LEVEL SECURITY;
ALTER TABLE iam.personal_notifications FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS notification_recipient ON iam.personal_notifications;
CREATE POLICY notification_recipient ON iam.personal_notifications
    USING (tenant_id=iam.current_tenant_id() AND user_id=current_setting('matrix.iam_inbox_user',true));
REVOKE ALL ON iam.personal_mailboxes,iam.personal_notifications FROM PUBLIC,matrix_iam_api,matrix_iam_worker,matrix_iam_credential_recovery;

-- Closed rules map trusted domain facts to display codes. The private
-- adapter supplies the recipient, never a browser or a raw event payload.
CREATE OR REPLACE FUNCTION iam.personal_notification_rule(fact text,revision integer,audience text)
RETURNS jsonb LANGUAGE sql IMMUTABLE STRICT SET search_path=pg_catalog,pg_temp AS $function$
    SELECT (SELECT rule FROM jsonb_array_elements(__PERSONAL_INBOX_RULES__) AS rule
      WHERE (rule->>'fact',(rule->>'version')::integer,rule->>'recipient')=(fact,revision,audience))
$function$;

CREATE OR REPLACE FUNCTION iam.personal_notification_template(fact text,revision integer,audience text)
RETURNS text LANGUAGE sql IMMUTABLE STRICT SET search_path=pg_catalog,pg_temp AS $function$
    SELECT iam.personal_notification_rule(fact,revision,audience)->>'template'
$function$;

CREATE OR REPLACE FUNCTION iam.deliver_personal_event(
    tenant text,recipient text,fact text,revision integer,audience text,
    business_key text,resource text,occurred timestamptz
) RETURNS void LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $function$
DECLARE prior_user text:=current_setting('matrix.iam_inbox_user',true);
        next_position bigint; template text; previous iam.personal_notifications%ROWTYPE;
BEGIN
    template:=iam.personal_notification_template(fact,revision,audience);
    IF template IS NULL OR tenant IS DISTINCT FROM iam.current_tenant_id() THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='personal notification source rejected';
    END IF;
    PERFORM set_config('matrix.iam_inbox_user',recipient,true);
    SELECT * INTO previous FROM iam.personal_notifications n
        WHERE (n.tenant_id,n.user_id,n.source_event,n.event_key)=(tenant,recipient,fact,business_key);
    IF FOUND THEN
        IF (previous.resource_id,previous.created_at,previous.source_version,previous.recipient_kind)
          IS DISTINCT FROM (resource,occurred,revision,audience) THEN
            RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='personal notification fact conflict';
        END IF;
    ELSE
        INSERT INTO iam.personal_mailboxes AS box(tenant_id,user_id,last_position)
            VALUES(tenant,recipient,1)
            ON CONFLICT (tenant_id,user_id) DO UPDATE SET last_position=box.last_position+1
            RETURNING last_position INTO next_position;
        INSERT INTO iam.personal_notifications(tenant_id,user_id,ordinal,source_event,source_version,recipient_kind,event_key,resource_id,kind,created_at)
            VALUES(tenant,recipient,next_position,fact,revision,audience,business_key,resource,template,occurred);
    END IF;
    PERFORM set_config('matrix.iam_inbox_user',COALESCE(prior_user,''),true);
END $function$;

-- Observe real membership changes including removals on group deletion.
-- Audit records, replayed decisions and existing memberships are not inputs.
CREATE OR REPLACE FUNCTION iam.notify_group_member()
RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $function$
BEGIN
    PERFORM iam.deliver_personal_event(NEW.tenant_id,NEW.user_id,
        CASE WHEN NEW.removed_at IS NULL THEN 'iam.group-membership.created' ELSE 'iam.group-membership.removed' END,
        1,'AFFECTED_MEMBER',NEW.id,NEW.group_id,NEW.updated_at);
    RETURN NULL;
END $function$;
DROP TRIGGER IF EXISTS personal_membership_delivery ON iam.group_memberships;
CREATE TRIGGER personal_membership_delivery AFTER INSERT OR UPDATE OF removed_at ON iam.group_memberships
    FOR EACH ROW EXECUTE FUNCTION iam.notify_group_member();
ALTER TABLE iam.group_memberships ENABLE ALWAYS TRIGGER personal_membership_delivery;

-- In addition to the authenticated application
-- boundary, verify that this exact active login owns the mailbox. No grants,
-- address, delivery worker or third-party notification subscription required.
CREATE OR REPLACE FUNCTION iam.inbox_matches(kind text, resource text, read_at timestamptz, state text, kinds text[], keyword text, titles text[]) RETURNS boolean
 LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,pg_temp AS $filter$
 SELECT (state='' OR (state='READ')=(read_at IS NOT NULL)) AND (kinds IS NULL OR kind=ANY(kinds))
  AND (keyword='' OR strpos(lower(resource COLLATE "C"),lower(keyword COLLATE "C"))>0 OR kind=ANY(titles))
$filter$;
REVOKE ALL ON FUNCTION iam.inbox_matches(text,text,timestamptz,text,text[],text,text[]) FROM PUBLIC;

CREATE OR REPLACE FUNCTION iam.filtered_personal_inbox(
    tenant text, recipient text, login_session text, operation text,
    reference text, state text, page_limit integer, kinds text[], keyword text, titles text[]
) RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $function$
DECLARE boundary bigint; page jsonb:='[]'::jsonb; latest uuid; unread bigint; applied bigint; stats jsonb:='{}'::jsonb;
BEGIN
    IF operation IS NULL OR operation NOT IN ('list','count','read','readAll')
       OR page_limit IS NULL OR page_limit NOT BETWEEN 1 AND 51
       OR reference IS NULL OR state IS NULL OR state NOT IN ('','READ','UNREAD') OR keyword IS NULL
       OR (operation='count' AND reference<>'') OR (operation IN ('read','readAll') AND reference='') THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid personal inbox command';
    END IF;
    PERFORM set_config('matrix.iam_tenant_id',tenant,true);
    PERFORM 1 FROM iam.sessions s
        JOIN iam.accounts a ON a.id=s.tenant_id
        JOIN iam.principals p ON (p.tenant_id,p.id)=(s.tenant_id,s.principal_id)
        JOIN iam.user_credentials c ON (c.tenant_id,c.principal_id)=(s.tenant_id,s.principal_id)
        WHERE (s.tenant_id,s.principal_id,s.id)=(tenant,recipient,login_session)
          AND a.status='ACTIVE' AND p.principal_type='USER' AND p.status='ACTIVE'
          AND p.deleted_at IS NULL AND NOT p.must_change_password
          AND s.status='ACTIVE' AND s.revoked_at IS NULL AND s.expires_at>clock_timestamp()
          AND s.credential_version=c.credential_version AND iam.session_mfa_eligible(tenant,recipient,login_session);
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='personal inbox session unavailable';
    END IF;
    PERFORM set_config('matrix.iam_inbox_user',recipient,true);
    IF operation='readAll' AND reference='empty' THEN
        boundary:=0;
    ELSIF reference<>'' THEN
        SELECT n.ordinal INTO boundary FROM iam.personal_notifications n
          WHERE (n.tenant_id,n.user_id,n.id)=(tenant,recipient,reference::uuid);
        IF NOT FOUND THEN
            RAISE EXCEPTION USING ERRCODE='P0002',MESSAGE='unknown personal notification';
        END IF;
    END IF;
    IF operation IN ('read','readAll') THEN
        UPDATE iam.personal_notifications n SET read_at=greatest(transaction_timestamp(),n.created_at)
            WHERE (n.tenant_id,n.user_id)=(tenant,recipient) AND n.read_at IS NULL
              AND iam.inbox_matches(n.kind,n.resource_id,n.read_at,state,kinds,keyword,titles)
              AND n.ordinal<=boundary AND (operation='readAll' OR n.ordinal=boundary);
        GET DIAGNOSTICS applied=ROW_COUNT;
        IF applied>0 THEN
            UPDATE iam.personal_mailboxes b SET read_count=b.read_count+applied
              WHERE (b.tenant_id,b.user_id)=(tenant,recipient);
        END IF;
    ELSIF operation='list' THEN
        SELECT jsonb_build_object('totalCount',COALESCE(sum(num),0),
          'filteredUnreadCount',COALESCE(sum(pending),0),
          'unreadByType',COALESCE(jsonb_object_agg(kind,all_unread),'{}'::jsonb))
        INTO stats FROM (
          SELECT n.kind,count(*) FILTER (WHERE matched) num,
            count(*) FILTER (WHERE matched AND n.read_at IS NULL) pending,
            count(*) FILTER (WHERE n.read_at IS NULL) all_unread
          FROM iam.personal_notifications n CROSS JOIN LATERAL
            (SELECT iam.inbox_matches(n.kind,n.resource_id,n.read_at,state,kinds,keyword,titles) AS matched) matches
          WHERE (n.tenant_id,n.user_id)=(tenant,recipient) GROUP BY n.kind
        ) counts;
        SELECT COALESCE(jsonb_agg(jsonb_strip_nulls(jsonb_build_object('id',item.id,'type',item.kind,
              'groupId',CASE WHEN item.recipient_kind='AFFECTED_MEMBER' THEN item.resource_id END,
              'resourceId',CASE WHEN item.recipient_kind='RESOURCE_SUBSCRIBER' THEN item.resource_id END,
              'level',iam.personal_notification_rule(item.source_event,item.source_version,item.recipient_kind)->>'level',
              'createdAt',item.created_at,'readAt',item.read_at))
              ORDER BY item.ordinal DESC),'[]'::jsonb) INTO page
          FROM (SELECT n.* FROM iam.personal_notifications n
                WHERE (n.tenant_id,n.user_id)=(tenant,recipient)
                  AND (boundary IS NULL OR n.ordinal<boundary) AND iam.inbox_matches(n.kind,n.resource_id,n.read_at,state,kinds,keyword,titles)
                ORDER BY n.ordinal DESC LIMIT page_limit) AS item;
    END IF;
    SELECT n.id,b.last_position-b.read_count INTO latest,unread
      FROM iam.personal_mailboxes b JOIN iam.personal_notifications n
        ON (n.tenant_id,n.user_id,n.ordinal)=(b.tenant_id,b.user_id,b.last_position)
      WHERE (b.tenant_id,b.user_id)=(tenant,recipient);
    RETURN stats || jsonb_build_object('through',COALESCE(latest::text,'empty'),'unreadCount',COALESCE(unread,0),'items',page);
END $function$;

-- Retain the deployed signature during incremental rollouts and for route checks.
CREATE OR REPLACE FUNCTION iam.personal_inbox(
    tenant text, recipient text, login_session text, operation text,
    reference text, only_unread boolean, page_limit integer
) RETURNS jsonb LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $function$
    SELECT iam.filtered_personal_inbox(tenant,recipient,login_session,operation,reference,
      CASE WHEN only_unread AND operation='list' THEN 'UNREAD' WHEN NOT only_unread THEN '' END,
      page_limit,NULL,'',NULL)
$function$;
REVOKE ALL ON FUNCTION iam.filtered_personal_inbox(text,text,text,text,text,text,integer,text[],text,text[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION iam.filtered_personal_inbox(text,text,text,text,text,text,integer,text[],text,text[]) TO matrix_iam_api;

-- Bounded invalidation across replicas. No content, counts, addresses or
-- reusable login credentials pass through this channel. A changed result
-- only requests a fresh authenticated read.
CREATE OR REPLACE FUNCTION iam.changed_personal_inboxes(
    tenants text[],recipients text[],logins text[],positions text[],counts bigint[]
) RETURNS boolean[] LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $function$
DECLARE i integer; size integer:=cardinality(tenants); changes boolean[]:='{}'; different boolean;
BEGIN
    IF size IS NULL OR size NOT BETWEEN 1 AND 512 OR
       (cardinality(recipients),cardinality(logins),cardinality(positions),cardinality(counts))
           IS DISTINCT FROM (size,size,size,size) THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid inbox watch batch';
    END IF;
    FOR i IN 1..size LOOP
        PERFORM set_config('matrix.iam_tenant_id',tenants[i],true);
        PERFORM set_config('matrix.iam_inbox_user',recipients[i],true);
        SELECT (COALESCE(n.id::text,'empty'),COALESCE(b.last_position-b.read_count,0))
               IS DISTINCT FROM (positions[i],counts[i]) INTO different
          FROM iam.sessions s LEFT JOIN iam.personal_mailboxes b
            ON (b.tenant_id,b.user_id)=(s.tenant_id,s.principal_id)
          LEFT JOIN iam.personal_notifications n
            ON (n.tenant_id,n.user_id,n.ordinal)=(b.tenant_id,b.user_id,b.last_position)
          WHERE (s.tenant_id,s.principal_id,s.id)=(tenants[i],recipients[i],logins[i])
            AND s.status='ACTIVE' AND s.revoked_at IS NULL AND s.expires_at>clock_timestamp();
        changes:=array_append(changes,COALESCE(different,true));
    END LOOP;
    RETURN changes;
END $function$;

REVOKE ALL ON FUNCTION iam.notify_group_member(),iam.personal_inbox(text,text,text,text,text,boolean,integer),
    iam.personal_notification_rule(text,integer,text),iam.personal_notification_template(text,integer,text),
    iam.deliver_personal_event(text,text,text,integer,text,text,text,timestamptz),
    iam.changed_personal_inboxes(text[],text[],text[],text[],bigint[])
    FROM PUBLIC,matrix_iam_api,matrix_iam_worker,matrix_iam_credential_recovery;
GRANT EXECUTE ON FUNCTION iam.personal_inbox(text,text,text,text,text,boolean,integer) TO matrix_iam_api;
GRANT EXECUTE ON FUNCTION iam.changed_personal_inboxes(text[],text[],text[],text[],bigint[]) TO matrix_iam_api;
RESET ROLE;
