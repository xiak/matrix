SET LOCAL ROLE matrix_iam_owner;
DO $verify$
DECLARE rel regclass; proc regprocedure; is_mail boolean;
BEGIN
    FOREACH rel IN ARRAY ARRAY['iam.notification_resources'::regclass,'iam.notification_publishers'::regclass,
        'iam.notification_routes'::regclass,'iam.notification_route_receipts'::regclass,
        'iam.notification_subscriptions'::regclass,'iam.notification_event_receipts'::regclass,
        'iam.notification_preference_receipts'::regclass,'iam.subscription_mail'::regclass,'iam.subscription_channel'::regclass]
    LOOP
        IF NOT EXISTS(SELECT 1 FROM pg_class WHERE oid=rel AND relowner='matrix_iam_owner'::regrole AND
            (rel='iam.subscription_channel'::regclass OR (relrowsecurity AND relforcerowsecurity)))
           OR EXISTS(SELECT 1 FROM pg_roles WHERE rolname IN ('matrix_iam_api','matrix_iam_notification_worker',
              'matrix_iam_worker','matrix_iam_credential_recovery','matrix_iam_backup_custody')
              AND has_table_privilege(oid,rel,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')) THEN
            RAISE EXCEPTION 'invalid notification table privileges';
        END IF;
    END LOOP;
    FOREACH proc IN ARRAY ARRAY['iam.notification_preferences(text,text,text,text,jsonb)'::regprocedure,
        'iam.receive_notification_event(text,text,bytea,text,text,text,timestamptz)'::regprocedure,
        'iam.claim_subscription_mail()'::regprocedure,'iam.complete_subscription_mail(text,uuid,integer,text)'::regprocedure]
    LOOP
        is_mail:=proc IN ('iam.claim_subscription_mail()'::regprocedure,'iam.complete_subscription_mail(text,uuid,integer,text)'::regprocedure);
        IF NOT EXISTS(SELECT 1 FROM pg_proc WHERE oid=proc AND proowner='matrix_iam_owner'::regrole AND prosecdef
            AND proconfig=ARRAY['search_path=pg_catalog, pg_temp'])
          OR has_function_privilege('matrix_iam_api',proc,'EXECUTE')=is_mail
          OR has_function_privilege('matrix_iam_notification_worker',proc,'EXECUTE')<>is_mail
          OR has_function_privilege('public',proc,'EXECUTE') OR has_function_privilege('matrix_iam_worker',proc,'EXECUTE') THEN
            RAISE EXCEPTION 'invalid notification role separation';
        END IF;
    END LOOP;
    proc:='iam.configure_notification_route(text,text,jsonb)'::regprocedure;
    IF NOT has_function_privilege('matrix_iam_migrator',proc,'EXECUTE') OR has_function_privilege('public',proc,'EXECUTE')
        OR has_function_privilege('matrix_iam_api',proc,'EXECUTE') OR has_function_privilege('matrix_iam_worker',proc,'EXECUTE')
        OR has_function_privilege('matrix_iam_notification_worker',proc,'EXECUTE')
        OR has_function_privilege('matrix_iam_api','iam.notification_audience(text)','EXECUTE') THEN
        RAISE EXCEPTION 'notification membership exposure';
    END IF;
END $verify$;
RESET ROLE;
