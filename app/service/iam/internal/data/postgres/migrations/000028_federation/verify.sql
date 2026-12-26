SET LOCAL ROLE matrix_iam_owner;
DO $verify$
DECLARE rel regclass; proc regprocedure;
BEGIN
    FOREACH rel IN ARRAY ARRAY['iam.federation_providers'::regclass,'iam.federation_changes'::regclass,
        'iam.federation_logins'::regclass] LOOP
        IF NOT EXISTS(SELECT 1 FROM pg_class WHERE oid=rel AND relowner='matrix_iam_owner'::regrole
             AND relrowsecurity AND relforcerowsecurity)
           OR EXISTS(SELECT 1 FROM pg_roles WHERE rolname IN ('matrix_iam_api','matrix_iam_notification_worker',
              'matrix_iam_worker','matrix_iam_credential_recovery','matrix_iam_backup_custody')
              AND has_table_privilege(oid,rel,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')) THEN
            RAISE EXCEPTION 'invalid federation table privileges';
        END IF;
    END LOOP;
    FOREACH proc IN ARRAY ARRAY['iam.federation_settings(text,text,text,text,text,text,jsonb)'::regprocedure,
        'iam.federation_match(text,text,text,text)'::regprocedure,'iam.federation_session(text,text,text)'::regprocedure,
        'iam.issue_federation_session(text,text,text,text,text,integer,jsonb,text,text,bigint,text,text)'::regprocedure] LOOP
        IF NOT EXISTS(SELECT 1 FROM pg_proc WHERE oid=proc AND proowner='matrix_iam_owner'::regrole AND prosecdef)
           OR NOT has_function_privilege('matrix_iam_api',proc,'EXECUTE')
           OR has_function_privilege('matrix_iam_worker',proc,'EXECUTE')
           OR has_function_privilege('matrix_iam_notification_worker',proc,'EXECUTE') THEN
            RAISE EXCEPTION 'invalid federation authority';
        END IF;
    END LOOP;
END $verify$;
RESET ROLE;
