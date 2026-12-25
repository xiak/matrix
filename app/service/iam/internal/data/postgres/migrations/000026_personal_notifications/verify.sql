DO $verify_personal_inbox$
DECLARE rel regclass; routine regprocedure; rule jsonb;
BEGIN
    FOREACH rel IN ARRAY ARRAY['iam.personal_mailboxes'::regclass,'iam.personal_notifications'::regclass] LOOP
        IF NOT EXISTS(SELECT 1 FROM pg_catalog.pg_class c WHERE c.oid=rel AND c.relowner='matrix_iam_owner'::regrole
                AND c.relrowsecurity AND c.relforcerowsecurity)
          OR (SELECT count(*) FROM pg_catalog.pg_policy WHERE polrelid=rel)<>1
          OR has_table_privilege('matrix_iam_api',rel,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE')
          OR has_table_privilege('matrix_iam_worker',rel,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE')
          OR has_table_privilege('public',rel,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE') THEN
            RAISE EXCEPTION 'personal inbox storage protection invalid';
        END IF;
    END LOOP;
    IF NOT EXISTS(SELECT 1 FROM pg_catalog.pg_trigger WHERE tgrelid='iam.group_memberships'::regclass
        AND tgname='personal_membership_delivery' AND tgenabled='A' AND tgtype=21
        AND tgfoid='iam.notify_group_member()'::regprocedure) THEN
        RAISE EXCEPTION 'personal inbox delivery trigger invalid';
    END IF;
    FOREACH routine IN ARRAY ARRAY[
        'iam.personal_inbox(text,text,text,text,text,boolean,integer)'::regprocedure,
        'iam.filtered_personal_inbox(text,text,text,text,text,text,integer,text[],text,text[])'::regprocedure,
        'iam.changed_personal_inboxes(text[],text[],text[],text[],bigint[])'::regprocedure
    ] LOOP
        IF NOT EXISTS(SELECT 1 FROM pg_catalog.pg_proc WHERE oid=routine AND prosecdef
            AND proowner='matrix_iam_owner'::regrole AND 'search_path=pg_catalog, pg_temp'=ANY(proconfig))
          OR NOT has_function_privilege('matrix_iam_api',routine,'EXECUTE')
          OR has_function_privilege('public',routine,'EXECUTE')
          OR has_function_privilege('matrix_iam_worker',routine,'EXECUTE') THEN
            RAISE EXCEPTION 'personal inbox authority invalid';
        END IF;
    END LOOP;
    FOREACH routine IN ARRAY ARRAY[
        'iam.notify_group_member()'::regprocedure,
        'iam.personal_notification_rule(text,integer,text)'::regprocedure,
        'iam.personal_notification_template(text,integer,text)'::regprocedure,
        'iam.deliver_personal_event(text,text,text,integer,text,text,text,timestamptz)'::regprocedure
    ] LOOP
        IF NOT EXISTS(SELECT 1 FROM pg_catalog.pg_proc WHERE oid=routine AND NOT prosecdef
            AND proowner='matrix_iam_owner'::regrole AND 'search_path=pg_catalog, pg_temp'=ANY(proconfig))
          OR has_function_privilege('matrix_iam_api',routine,'EXECUTE')
          OR has_function_privilege('public',routine,'EXECUTE')
          OR has_function_privilege('matrix_iam_worker',routine,'EXECUTE') THEN
            RAISE EXCEPTION 'personal inbox producer exposed';
        END IF;
    END LOOP;
    FOR rule IN SELECT * FROM jsonb_array_elements(__PERSONAL_INBOX_RULES__) LOOP
        IF iam.personal_notification_template(rule->>'fact',(rule->>'version')::integer,rule->>'recipient')
            IS DISTINCT FROM (rule->>'template') THEN
            RAISE EXCEPTION 'personal inbox rule mismatch';
        END IF;
    END LOOP;
END $verify_personal_inbox$;
