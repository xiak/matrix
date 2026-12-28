SET LOCAL ROLE matrix_iam_owner;
DO $verify$
DECLARE proc regprocedure;
BEGIN
  FOREACH proc IN ARRAY ARRAY[
    'iam.read_project_actors(text,text,text,text,text,text,text,text,text[])'::regprocedure,
    'iam.read_project_review(text,text,text,text,text,text,text,text,text,text)'::regprocedure
  ] LOOP
    IF NOT EXISTS (SELECT 1 FROM pg_proc WHERE oid=proc AND proowner='matrix_iam_owner'::regrole AND prosecdef)
       OR NOT has_function_privilege('matrix_iam_api',proc,'EXECUTE')
       OR has_function_privilege('matrix_iam_worker',proc,'EXECUTE')
       OR has_function_privilege('matrix_iam_notification_worker',proc,'EXECUTE')
       OR has_function_privilege('matrix_iam_credential_recovery',proc,'EXECUTE') THEN
        RAISE EXCEPTION 'invalid project actor lookup authority';
    END IF;
  END LOOP;
END $verify$;
RESET ROLE;
