SET LOCAL ROLE matrix_iam_owner;

-- Platform ownership is a private index, like account_roots. There is no
-- adoption path from an existing account, including the installation account.
CREATE TABLE IF NOT EXISTS iam.enterprises (
    id text COLLATE "C" PRIMARY KEY CHECK (id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
    display_name text NOT NULL CHECK (octet_length(display_name) BETWEEN 1 AND 128
        AND btrim(display_name)=display_name AND display_name !~ '[[:cntrl:]]'),
    home_account_id text COLLATE "C" NOT NULL UNIQUE REFERENCES iam.account_roots(account_id),
    administrator_id text COLLATE "C" NOT NULL,
    account_limit integer NOT NULL CHECK (account_limit BETWEEN 1 AND 10000),
    resource_version bigint NOT NULL CHECK (resource_version BETWEEN 1 AND 9007199254740991),
    created_at timestamptz(6) NOT NULL,
    updated_at timestamptz(6) NOT NULL CHECK (updated_at>=created_at),
    FOREIGN KEY(home_account_id,administrator_id) REFERENCES iam.principals(tenant_id,id)
);
CREATE TABLE IF NOT EXISTS iam.enterprise_accounts (
    account_id text COLLATE "C" PRIMARY KEY REFERENCES iam.account_roots(account_id),
    enterprise_id text COLLATE "C" NOT NULL REFERENCES iam.enterprises(id),
    UNIQUE(enterprise_id,account_id)
);
ALTER TABLE iam.enterprises DROP CONSTRAINT IF EXISTS enterprise_home_owned;
ALTER TABLE iam.enterprises ADD CONSTRAINT enterprise_home_owned
    FOREIGN KEY(id,home_account_id) REFERENCES iam.enterprise_accounts(enterprise_id,account_id)
    DEFERRABLE INITIALLY DEFERRED;

CREATE TABLE IF NOT EXISTS iam.departments (
    tenant_id text COLLATE "C" REFERENCES iam.enterprises(home_account_id),
    id text COLLATE "C" CHECK (id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
    display_name text COLLATE "C" NOT NULL CHECK (octet_length(display_name) BETWEEN 1 AND 128
        AND btrim(display_name)=display_name AND display_name !~ '[[:cntrl:]]'),
    parent_id text COLLATE "C" CHECK (parent_id<>id),
    PRIMARY KEY (tenant_id,id),
    UNIQUE NULLS NOT DISTINCT (tenant_id,parent_id,display_name),
    FOREIGN KEY (tenant_id,parent_id) REFERENCES iam.departments(tenant_id,id)
);
CREATE TABLE IF NOT EXISTS iam.department_members (
    tenant_id text COLLATE "C",
    user_id text COLLATE "C",
    department_id text COLLATE "C" NOT NULL,
    PRIMARY KEY(tenant_id,user_id),
    FOREIGN KEY (tenant_id,user_id) REFERENCES iam.principals(tenant_id,id),
    FOREIGN KEY (tenant_id,department_id) REFERENCES iam.departments(tenant_id,id)
);
CREATE INDEX IF NOT EXISTS department_members_by_department ON iam.department_members(tenant_id,department_id);
CREATE TABLE IF NOT EXISTS iam.enterprise_commands (
    tenant_id text COLLATE "C",
    actor_id text COLLATE "C",
    request_id text COLLATE "C",
    enterprise_id text COLLATE "C" NOT NULL REFERENCES iam.enterprises(id),
    digest text COLLATE "C" NOT NULL CHECK (digest ~ '^sha256:[0-9a-f]{64}$'),
    PRIMARY KEY(tenant_id,actor_id,request_id),
    FOREIGN KEY(tenant_id,actor_id) REFERENCES iam.principals(tenant_id,id)
);
REVOKE ALL ON iam.enterprises,iam.enterprise_accounts,iam.enterprise_commands,iam.departments,iam.department_members
    FROM PUBLIC,matrix_iam_api,matrix_iam_worker,matrix_iam_credential_recovery;
DO $isolation$
DECLARE rel text;
BEGIN
    FOREACH rel IN ARRAY ARRAY['departments','department_members','enterprise_commands'] LOOP
        EXECUTE format('ALTER TABLE iam.%I ENABLE ROW LEVEL SECURITY',rel);
        EXECUTE format('ALTER TABLE iam.%I FORCE ROW LEVEL SECURITY',rel);
        EXECUTE format('DROP POLICY IF EXISTS tenant_isolation ON iam.%I',rel);
        EXECUTE format('CREATE POLICY tenant_isolation ON iam.%I USING (tenant_id=iam.current_tenant_id()) WITH CHECK (tenant_id=iam.current_tenant_id())',rel);
    END LOOP;
END $isolation$;

CREATE OR REPLACE FUNCTION iam.is_enterprise_administrator(tenant text,actor text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $function$
BEGIN
    PERFORM set_config('matrix.iam_tenant_id',tenant,true);
    RETURN EXISTS(SELECT 1 FROM iam.enterprises e
        JOIN iam.accounts a ON a.id=e.home_account_id
        JOIN iam.principals p ON (p.tenant_id,p.id)=(e.home_account_id,e.administrator_id)
        WHERE e.home_account_id=tenant AND e.administrator_id=actor AND a.status='ACTIVE'
          AND p.principal_type='USER' AND p.status='ACTIVE' AND NOT p.must_change_password AND p.deleted_at IS NULL);
END $function$;

CREATE OR REPLACE FUNCTION iam.enterprise_summary(e iam.enterprises)
RETURNS jsonb LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $function$
    SELECT jsonb_build_object('id',e.id,'displayName',e.display_name,
        'homeAccountId',e.home_account_id,'administratorId',e.administrator_id,'accountLimit',e.account_limit,
        'accountCount',(SELECT count(*) FROM iam.enterprise_accounts ea WHERE ea.enterprise_id=e.id),
        'resourceVersion',e.resource_version,'createdAt',e.created_at,'updatedAt',e.updated_at)
$function$;

CREATE OR REPLACE FUNCTION iam.read_enterprise(tenant text,actor text,decision text,selection text,
    reference text,intent text,submitted_digest text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $function$
DECLARE local_dir boolean:=selection IN ('directory','directory-change');
    writing boolean:=selection IN ('open','platform-change','directory-change');
    entity iam.enterprises%ROWTYPE; prior iam.enterprise_commands%ROWTYPE;
    enterprise_key text; directory jsonb; completed boolean:=false;
BEGIN
    IF selection IS NULL OR selection NOT IN ('list','detail','owner','directory','open','platform-change','directory-change') THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='unknown enterprise selection';
    END IF;
    IF local_dir THEN
        PERFORM iam.assert_allowed_decision(tenant,actor,decision,
            CASE WHEN writing THEN 'iam.enterprise.directory.manage' ELSE 'iam.enterprise.directory.read' END,
            'ACCOUNT',tenant,'INSTANCE',NULL);
        IF reference IS DISTINCT FROM '' OR NOT iam.is_enterprise_administrator(tenant,actor) THEN
            RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='local enterprise unavailable';
        END IF;
        SELECT e.id INTO enterprise_key FROM iam.enterprises e WHERE e.home_account_id=tenant AND e.administrator_id=actor;
    ELSE
        IF writing THEN
            PERFORM iam.assert_allowed_decision(tenant,actor,decision,'iam.account.create','ACCOUNT','collection','COLLECTION','COLLECTION_CREATE');
        ELSE
            PERFORM iam.assert_allowed_decision(tenant,actor,decision,'iam.account.read','ACCOUNT','collection','COLLECTION','COLLECTION_LIST');
        END IF;
        IF selection='list' THEN
            RETURN jsonb_build_object('items',COALESCE((SELECT jsonb_agg(iam.enterprise_summary(e) ORDER BY e.id)
                FROM iam.enterprises e),'[]'::jsonb));
        ELSIF selection='owner' THEN
            IF NOT EXISTS(SELECT 1 FROM iam.account_roots r WHERE r.account_id=reference) THEN
                RAISE EXCEPTION USING ERRCODE='ME404',MESSAGE='account not found';
            END IF;
            RETURN jsonb_build_object('directory',jsonb_build_object('enterprise',(
                SELECT iam.enterprise_summary(e) FROM iam.enterprises e
                JOIN iam.enterprise_accounts ea ON ea.enterprise_id=e.id WHERE ea.account_id=reference)));
        END IF;
        enterprise_key:=reference;
    END IF;
    IF writing THEN
        SELECT * INTO prior FROM iam.enterprise_commands c
          WHERE c.tenant_id=tenant AND c.actor_id=actor AND c.request_id=intent;
        completed:=FOUND;
        IF completed AND (prior.digest IS DISTINCT FROM submitted_digest OR prior.enterprise_id IS DISTINCT FROM enterprise_key) THEN
            RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='enterprise request conflicts';
        END IF;
        SELECT * INTO entity FROM iam.enterprises e WHERE e.id=enterprise_key FOR UPDATE;
    ELSE
        SELECT * INTO entity FROM iam.enterprises e WHERE e.id=enterprise_key;
    END IF;
    IF entity.id IS NULL THEN
        IF selection='open' THEN RETURN '{}'::jsonb; END IF;
        RAISE EXCEPTION USING ERRCODE='ME404',MESSAGE='enterprise not found';
    END IF;
    directory:=jsonb_build_object('enterprise',iam.enterprise_summary(entity),'accounts',(
        SELECT jsonb_agg(iam.account_snapshot(ea.account_id) ORDER BY ea.account_id)
        FROM iam.enterprise_accounts ea WHERE ea.enterprise_id=entity.id));
    PERFORM set_config('matrix.iam_tenant_id',tenant,true);
    IF local_dir THEN
        directory:=directory||jsonb_build_object('accountId',tenant,
            'departments',COALESCE((SELECT jsonb_agg(jsonb_build_object('id',d.id,'displayName',d.display_name,
                'parentId',d.parent_id) ORDER BY d.id) FROM iam.departments d WHERE d.tenant_id=tenant),'[]'::jsonb),
            'members',COALESCE((SELECT jsonb_agg(jsonb_build_object('userId',p.id,'loginName',p.login_name,
                'displayName',p.display_name,'status',p.status,'departmentId',dm.department_id) ORDER BY p.login_name)
                FROM iam.principals p LEFT JOIN iam.department_members dm ON (dm.tenant_id,dm.user_id)=(p.tenant_id,p.id)
                WHERE p.tenant_id=tenant AND p.principal_type='USER' AND p.deleted_at IS NULL
                  AND NOT EXISTS(SELECT 1 FROM iam.account_roots r WHERE (r.account_id,r.principal_id)=(tenant,p.id))),'[]'::jsonb));
    END IF;
    RETURN jsonb_build_object('directory',directory,'completed',completed);
END $function$;

-- Seed a separate USER and a tenant-owned delegation ceiling, without a
-- platform session in the customer account. The ceiling is never a grant.
CREATE OR REPLACE FUNCTION iam.open_enterprise_administrator(home text,principal text,login text,
    principal_name text,secret_hash text)
RETURNS void LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $function$
DECLARE at_time timestamptz:=transaction_timestamp();
    ceiling text:='enterprise-boundary-'||encode(sha256(convert_to(home,'UTF8')),'hex');
    template iam.policy_versions%ROWTYPE;
BEGIN
    PERFORM set_config('matrix.iam_tenant_id',home,true);
    IF COALESCE(login,'') COLLATE "C" !~ '^[a-z][a-z0-9._-]{2,63}$'
      OR COALESCE(secret_hash,'') NOT LIKE '$matrix-iam-v1$argon2id$v=19$%'
      OR COALESCE(octet_length(principal_name),0) NOT BETWEEN 1 AND 128 OR btrim(principal_name)<>principal_name
      OR principal_name ~ '[[:cntrl:]]' THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid enterprise administrator';
    END IF;
    SELECT v.* INTO STRICT template FROM iam.policies p JOIN iam.policy_versions v
      ON (v.policy_id,v.id)=(p.id,p.default_version_id)
      WHERE p.id='system.enterprise-administrator' AND p.management='SYSTEM' AND p.status='ACTIVE'
        AND v.authority_scope='TENANT' AND v.retired_at IS NULL;
    INSERT INTO iam.policies(id,management,owner_tenant_id,display_name,authority_scope,status,
        default_version_id,resource_version,created_at,updated_at)
      VALUES(ceiling,'CUSTOMER',home,'EnterpriseDirectoryBoundary','TENANT','ACTIVE',template.id,1,at_time,at_time);
    INSERT INTO iam.policy_versions(policy_id,id,authority_scope,document,canonical_document,content_digest,created_at,contract_version,compilation)
      VALUES(ceiling,template.id,'TENANT',template.document,template.canonical_document,
        template.content_digest,at_time,template.contract_version,template.compilation);
    INSERT INTO iam.principals(tenant_id,id,principal_type,login_name,display_name,status,must_change_password,resource_version,created_at,updated_at)
      VALUES(home,principal,'USER',login,principal_name,'ACTIVE',true,1,at_time,at_time);
    INSERT INTO iam.user_credentials(tenant_id,principal_id,password_hash,changed_at)
      VALUES(home,principal,secret_hash,at_time);
    INSERT INTO iam.login_index(login_name,tenant_id,principal_id) VALUES(login,home,principal);
    INSERT INTO iam.user_permission_boundaries(tenant_id,id,user_id,policy_id,resource_version,created_at,updated_at)
      VALUES(home,'enterprise-administrator-boundary',principal,ceiling,1,at_time,at_time);
    INSERT INTO iam.policy_attachments(tenant_id,id,target_kind,target_id,policy_id,authority_scope,resource_version,created_at,updated_at)
      VALUES(home,'enterprise-administrator-binding','USER',principal,template.policy_id,'TENANT',1,at_time,at_time);
END $function$;

CREATE OR REPLACE FUNCTION iam.apply_enterprise_change(tenant text,actor text,decision text,op text,
    target text,new_name text,new_account text,new_limit integer,parent text,expected bigint,
    admin_id text,admin_login text,admin_name text,admin_hash text,event jsonb)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $function$
DECLARE entity iam.enterprises%ROWTYPE; at_time timestamptz:=transaction_timestamp();
    fact text; target_type text; used integer; enterprise_key text;
BEGIN
    IF op IN ('open','add','limit') THEN
        PERFORM iam.assert_allowed_decision(tenant,actor,decision,'iam.account.create','ACCOUNT','collection','COLLECTION','COLLECTION_CREATE');
        enterprise_key:=target;
        target_type:='ENTERPRISE';
    ELSIF op IN ('create-department','update-department','delete-department','assign') THEN
        PERFORM iam.assert_allowed_decision(tenant,actor,decision,'iam.enterprise.directory.manage','ACCOUNT',tenant,'INSTANCE',NULL);
        IF NOT iam.is_enterprise_administrator(tenant,actor) THEN
            RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='local enterprise unavailable';
        END IF;
        SELECT e.id INTO enterprise_key FROM iam.enterprises e WHERE e.home_account_id=tenant AND e.administrator_id=actor;
        target_type:=CASE WHEN op='assign' THEN 'USER' ELSE 'DEPARTMENT' END;
    ELSE
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='unknown enterprise change';
    END IF;
    IF op<>'open' THEN
        SELECT * INTO entity FROM iam.enterprises e WHERE e.id=enterprise_key FOR UPDATE;
        IF NOT FOUND OR entity.resource_version IS DISTINCT FROM expected THEN
            RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='enterprise version conflicts';
        END IF;
    END IF;
    -- Only a creation completed by this exact authorization in this transaction
    -- can enter the ownership index. Retained and system accounts stay outside.
    IF op IN ('open','add') AND (EXISTS(SELECT 1 FROM iam.bootstrap_receipts b WHERE b.organization_id=new_account)
        OR NOT EXISTS(SELECT 1 FROM iam.account_lifecycle_completions c JOIN iam.audit_outbox o
          ON o.tenant_id=c.actor_account_id AND o.event_id=c.event_id
          WHERE c.actor_account_id=tenant AND c.actor_principal_id=actor AND c.operation='ACCOUNT_CREATE'
            AND c.account_id=new_account AND c.request_id=event->>'requestId' AND c.occurred_at=at_time
            AND o.event_document->>'iamDecisionId'=decision AND o.event_document->>'action'='iam.account.created')) THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='account opening evidence required';
    END IF;
    IF op IN ('add','limit') THEN
        SELECT count(*) INTO used FROM iam.enterprise_accounts ea WHERE ea.enterprise_id=enterprise_key;
        IF (op='add' AND used>=entity.account_limit) OR
           (op='limit' AND (new_limit<used OR new_limit>10000 OR new_limit=entity.account_limit)) THEN
            RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='enterprise limit conflicts';
        END IF;
    END IF;
    IF op='open' THEN
        fact:='iam.enterprise.created';
        IF expected IS DISTINCT FROM 0 THEN RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='invalid opening version'; END IF;
        PERFORM iam.open_enterprise_administrator(new_account,admin_id,admin_login,admin_name,admin_hash);
        PERFORM set_config('matrix.iam_tenant_id',tenant,true);
        INSERT INTO iam.enterprises(id,display_name,home_account_id,administrator_id,account_limit,resource_version,created_at,updated_at)
          VALUES(enterprise_key,new_name,new_account,admin_id,new_limit,1,at_time,at_time);
    ELSIF op='add' THEN
        fact:='iam.enterprise.account-added';
    ELSIF op='limit' THEN
        fact:='iam.enterprise.limit-set';
    ELSE
        IF parent IS NOT NULL AND NOT EXISTS(SELECT 1 FROM iam.departments d WHERE d.tenant_id=tenant AND d.id=parent) THEN
            RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='department does not exist';
        END IF;
        IF op='create-department' THEN
            fact:='iam.department.created';
            INSERT INTO iam.departments(tenant_id,id,display_name,parent_id) VALUES(tenant,target,new_name,parent);
        ELSIF op='update-department' THEN
            fact:='iam.department.updated';
            IF EXISTS (WITH RECURSIVE path(id) AS (
                SELECT parent COLLATE "C" UNION SELECT d.parent_id FROM iam.departments d JOIN path p ON d.id=p.id WHERE d.tenant_id=tenant
            ) SELECT 1 FROM path WHERE id=target) THEN
                RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='cyclic department parent';
            END IF;
            UPDATE iam.departments SET display_name=new_name,parent_id=parent WHERE tenant_id=tenant AND id=target;
            IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='department does not exist'; END IF;
        ELSIF op='delete-department' THEN
            fact:='iam.department.deleted';
            IF EXISTS(SELECT 1 FROM iam.departments d WHERE d.tenant_id=tenant AND d.parent_id=target)
              OR EXISTS(SELECT 1 FROM iam.department_members m JOIN iam.principals p ON (p.tenant_id,p.id)=(m.tenant_id,m.user_id)
                  WHERE m.tenant_id=tenant AND m.department_id=target AND p.deleted_at IS NULL) THEN
                RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='department not empty';
            END IF;
            DELETE FROM iam.department_members WHERE tenant_id=tenant AND department_id=target;
            DELETE FROM iam.departments WHERE tenant_id=tenant AND id=target;
            IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='department does not exist'; END IF;
        ELSE
            fact:='iam.department.member-assigned';
            PERFORM 1 FROM iam.principals p WHERE p.tenant_id=tenant AND p.id=target AND p.principal_type='USER'
              AND p.deleted_at IS NULL AND (parent IS NULL OR p.status='ACTIVE')
              AND NOT EXISTS(SELECT 1 FROM iam.account_roots r WHERE (r.account_id,r.principal_id)=(tenant,target)) FOR SHARE;
            IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='local member unavailable'; END IF;
            IF parent IS NULL THEN
                DELETE FROM iam.department_members WHERE tenant_id=tenant AND user_id=target;
            ELSE
                INSERT INTO iam.department_members(tenant_id,user_id,department_id) VALUES(tenant,target,parent)
                  ON CONFLICT(tenant_id,user_id) DO UPDATE SET department_id=EXCLUDED.department_id;
            END IF;
        END IF;
    END IF;
    IF op IN ('open','add') THEN
        INSERT INTO iam.enterprise_accounts(account_id,enterprise_id) VALUES(new_account,enterprise_key);
    END IF;
    IF op<>'open' THEN
        UPDATE iam.enterprises SET account_limit=CASE WHEN op='limit' THEN new_limit ELSE account_limit END,
            resource_version=resource_version+1,updated_at=at_time WHERE id=enterprise_key;
    END IF;
    PERFORM iam.append_account_event(tenant,actor,decision,fact,target_type,target,event);
    INSERT INTO iam.enterprise_commands(tenant_id,actor_id,request_id,enterprise_id,digest)
      VALUES(tenant,actor,event->>'requestId',enterprise_key,event->>'requestDigest');
END $function$;

REVOKE ALL ON FUNCTION iam.enterprise_summary(iam.enterprises),
    iam.open_enterprise_administrator(text,text,text,text,text),
    iam.is_enterprise_administrator(text,text),
    iam.read_enterprise(text,text,text,text,text,text,text),
    iam.apply_enterprise_change(text,text,text,text,text,text,text,integer,text,bigint,text,text,text,text,jsonb)
    FROM PUBLIC,matrix_iam_api,matrix_iam_worker,matrix_iam_credential_recovery;
GRANT EXECUTE ON FUNCTION iam.is_enterprise_administrator(text,text),
    iam.read_enterprise(text,text,text,text,text,text,text),
    iam.apply_enterprise_change(text,text,text,text,text,text,text,integer,text,bigint,text,text,text,text,jsonb)
    TO matrix_iam_api;
RESET ROLE;
