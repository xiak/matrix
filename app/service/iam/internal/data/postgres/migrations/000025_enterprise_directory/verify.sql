DO $verify_enterprise$
DECLARE rel text; routine regprocedure;
BEGIN
    FOREACH rel IN ARRAY ARRAY['enterprises','enterprise_accounts','enterprise_commands','departments','department_members'] LOOP
        IF NOT EXISTS(SELECT 1 FROM pg_catalog.pg_class c WHERE c.oid=to_regclass('iam.'||rel)
            AND c.relowner='matrix_iam_owner'::regrole
            AND (rel IN ('enterprises','enterprise_accounts') OR (c.relrowsecurity AND c.relforcerowsecurity)))
          OR has_table_privilege('matrix_iam_api','iam.'||rel,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE')
          OR has_table_privilege('matrix_iam_worker','iam.'||rel,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE')
          OR has_table_privilege('public','iam.'||rel,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE') THEN
            RAISE EXCEPTION 'enterprise storage protection is invalid';
        END IF;
    END LOOP;
    FOREACH routine IN ARRAY ARRAY[
        'iam.is_enterprise_administrator(text,text)'::regprocedure,
        'iam.read_enterprise(text,text,text,text,text,text,text)'::regprocedure,
        'iam.apply_enterprise_change(text,text,text,text,text,text,text,integer,text,bigint,text,text,text,text,jsonb)'::regprocedure
    ] LOOP
        IF NOT EXISTS(SELECT 1 FROM pg_catalog.pg_proc p WHERE p.oid=routine AND p.prosecdef
            AND p.proowner='matrix_iam_owner'::regrole AND 'search_path=pg_catalog, pg_temp'=ANY(p.proconfig))
          OR NOT has_function_privilege('matrix_iam_api',routine,'EXECUTE')
          OR has_function_privilege('public',routine,'EXECUTE')
          OR has_function_privilege('matrix_iam_worker',routine,'EXECUTE') THEN
            RAISE EXCEPTION 'enterprise routine protection is invalid';
        END IF;
    END LOOP;
    IF has_function_privilege('matrix_iam_api','iam.open_enterprise_administrator(text,text,text,text,text)','EXECUTE')
      OR has_function_privilege('matrix_iam_api','iam.enterprise_summary(iam.enterprises)','EXECUTE')
      OR EXISTS(SELECT 1 FROM iam.enterprises e JOIN iam.account_roots r ON r.account_id=e.home_account_id
          WHERE r.principal_id=e.administrator_id OR e.account_limit<(SELECT count(*) FROM iam.enterprise_accounts a WHERE a.enterprise_id=e.id))
      OR EXISTS(SELECT 1 FROM iam.enterprise_accounts a JOIN iam.bootstrap_receipts b ON b.organization_id=a.account_id) THEN
        RAISE EXCEPTION 'enterprise ownership invariant is invalid';
    END IF;
END $verify_enterprise$;
