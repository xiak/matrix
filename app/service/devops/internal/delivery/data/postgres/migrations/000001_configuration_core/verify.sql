DO $matrix_delivery_verify$
DECLARE
    missing text;
    table_name text;
BEGIN
    IF to_regnamespace('delivery') IS NULL OR (
        SELECT owner_role.rolname
          FROM pg_catalog.pg_namespace AS namespace
          JOIN pg_catalog.pg_roles AS owner_role ON owner_role.oid = namespace.nspowner
         WHERE namespace.nspname = 'delivery'
    ) IS DISTINCT FROM 'matrix_devops_owner' THEN
        RAISE EXCEPTION 'delivery schema ownership is invalid';
    END IF;

    IF NOT EXISTS (SELECT FROM pg_catalog.pg_index WHERE indrelid=to_regclass('delivery.development_tasks')
        AND indexrelid=to_regclass('delivery.development_requirement_tasks') AND indisvalid AND indisready) THEN
        RAISE EXCEPTION 'requirement task lookup unavailable';
    END IF;
    IF (SELECT count(*) FROM pg_catalog.pg_index
        WHERE indrelid=to_regclass('delivery.development_tasks') AND indisvalid AND indisunique AND indisready
          AND indexrelid IN (to_regclass('delivery.development_repair_predecessor'),to_regclass('delivery.development_repair_round'))) <> 2 THEN
        RAISE EXCEPTION 'development repair uniqueness is unavailable';
    END IF;

    SELECT string_agg(required.name, ', ' ORDER BY required.name)
      INTO missing
      FROM (
        VALUES
            ('matrix_devops_owner'), ('matrix_devops_migrator'),
            ('matrix_devops_api'), ('matrix_devops_worker'),
            ('matrix_devops_check_reporter'),
            ('matrix_devops_source_fetcher'),
            ('matrix_devops_source_observer')
      ) AS required(name)
     WHERE NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles AS role
         WHERE role.rolname = required.name
           AND NOT role.rolcanlogin AND role.rolinherit
           AND NOT role.rolsuper AND NOT role.rolcreatedb
           AND NOT role.rolcreaterole AND NOT role.rolreplication
           AND NOT role.rolbypassrls
     );
    IF missing IS NOT NULL THEN
        RAISE EXCEPTION 'missing or overprivileged DevOps roles: %', missing;
    END IF;
    IF NOT pg_has_role('matrix_devops_migrator', 'matrix_devops_owner', 'MEMBER')
       OR pg_has_role('matrix_devops_api', 'matrix_devops_owner', 'MEMBER')
       OR pg_has_role('matrix_devops_api', 'matrix_devops_migrator', 'MEMBER')
       OR pg_has_role('matrix_devops_worker', 'matrix_devops_owner', 'MEMBER')
       OR pg_has_role('matrix_devops_worker', 'matrix_devops_migrator', 'MEMBER')
       OR pg_has_role('matrix_devops_check_reporter', 'matrix_devops_owner', 'MEMBER')
       OR pg_has_role('matrix_devops_check_reporter', 'matrix_devops_migrator', 'MEMBER')
       OR pg_has_role('matrix_devops_source_fetcher', 'matrix_devops_owner', 'MEMBER')
       OR pg_has_role('matrix_devops_source_fetcher', 'matrix_devops_migrator', 'MEMBER')
       OR pg_has_role('matrix_devops_source_observer', 'matrix_devops_owner', 'MEMBER')
       OR pg_has_role('matrix_devops_source_observer', 'matrix_devops_migrator', 'MEMBER') THEN
        RAISE EXCEPTION 'DevOps role memberships are unsafe';
    END IF;
    IF EXISTS (
        SELECT 1
          FROM pg_catalog.pg_auth_members AS membership
          JOIN pg_catalog.pg_roles AS member_role ON member_role.oid = membership.member
         WHERE member_role.rolname IN (
            'matrix_devops_api', 'matrix_devops_worker',
            'matrix_devops_check_reporter',
            'matrix_devops_source_fetcher',
            'matrix_devops_source_observer'
         )
    ) THEN
        RAISE EXCEPTION 'DevOps runtime group roles inherit another role';
    END IF;

    SELECT string_agg(required.name, ', ' ORDER BY required.name)
      INTO missing
      FROM (
        VALUES
            ('delivery_executors'), ('executor_assignments'),
            ('executor_capacity'), ('executor_registrations'), ('executor_pools'), ('rollback_requests'), ('release_flow_versions'), ('team_task_revisions'), ('workflow_definitions'), ('workflow_instances'), ('workflow_node_events'), ('development_tasks'), ('development_plans'), ('development_merges'), ('development_tests'), ('release_template_revisions'), ('release_permission_policies'), ('plan_policy_revisions'), ('requirement_revisions'), ('workflow_verifications'), ('risk_follow_ups'), ('risk_subscription_revisions'), ('risk_read_receipts'), ('release_duty_decisions'), ('source_baselines'), ('joint_checks'), ('integration_decisions'), ('software_release_revisions'), ('hosting_observations'),
            ('projects'), ('source_connections'), ('repository_bindings'),
            ('repository_binding_revisions'), ('pipelines'),
            ('pipeline_revisions'), ('source_events'), ('pipeline_runs'),
            ('pipeline_run_tasks'), ('source_archives'), ('build_receipts'),
            ('check_receipts'), ('pipeline_run_logs'), ('check_history'), ('stage_history'), ('repository_lookups'), ('gitlab_grants'), ('jira_grants'), ('jira_grant_log'),
            ('mutations'), ('audit_operations'),
            ('audit_outbox'), ('source_observation_tasks'),
            ('source_fetcher_heartbeat'), ('source_observer_heartbeat'),
            ('build_worker_heartbeat'), ('check_reporter_heartbeat')
      ) AS required(name)
     WHERE to_regclass('delivery.' || required.name) IS NULL;
    IF missing IS NOT NULL THEN
        RAISE EXCEPTION 'missing delivery tables: %', missing;
    END IF;

    SELECT string_agg(class.relname, ', ' ORDER BY class.relname)
      INTO missing
      FROM pg_catalog.pg_class AS class
      JOIN pg_catalog.pg_namespace AS namespace ON namespace.oid = class.relnamespace
      JOIN pg_catalog.pg_roles AS owner_role ON owner_role.oid = class.relowner
     WHERE namespace.nspname = 'delivery' AND class.relkind = 'r'
       AND (
            owner_role.rolname <> 'matrix_devops_owner'
            OR NOT class.relrowsecurity OR NOT class.relforcerowsecurity
       );
    IF missing IS NOT NULL THEN
        RAISE EXCEPTION 'delivery table ownership or forced RLS is invalid: %', missing;
    END IF;

    SELECT string_agg(required.table_name, ', ' ORDER BY required.table_name)
      INTO missing
      FROM (
        VALUES
            ('delivery_executors'), ('executor_assignments'),
            ('executor_capacity'), ('executor_registrations'), ('executor_pools'), ('rollback_requests'), ('release_flow_versions'), ('team_task_revisions'), ('workflow_definitions'), ('workflow_instances'), ('workflow_node_events'), ('development_tasks'), ('development_plans'), ('development_merges'), ('development_tests'), ('release_template_revisions'), ('release_permission_policies'), ('plan_policy_revisions'), ('requirement_revisions'), ('workflow_verifications'), ('risk_follow_ups'), ('release_duty_decisions'), ('source_baselines'), ('joint_checks'), ('integration_decisions'), ('software_release_revisions'), ('hosting_observations'),
            ('projects'), ('source_connections'), ('repository_bindings'),
            ('repository_binding_revisions'), ('pipelines'),
            ('pipeline_revisions'), ('source_events'), ('pipeline_runs'),
            ('pipeline_run_tasks'), ('source_archives'), ('build_receipts'),
            ('check_receipts'), ('pipeline_run_logs'), ('check_history'), ('stage_history'), ('repository_lookups'), ('gitlab_grants'), ('jira_grants'), ('jira_grant_log'),
            ('mutations'), ('audit_operations'),
            ('audit_outbox'), ('source_observation_tasks')
     ) AS required(table_name)
     WHERE NOT EXISTS (
        SELECT 1 FROM information_schema.columns AS column_info
         WHERE column_info.table_schema = 'delivery'
           AND column_info.table_name = required.table_name
           AND column_info.column_name = 'tenant_id'
           AND column_info.ordinal_position = 1
     ) OR NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_policies AS policy
         WHERE policy.schemaname = 'delivery'
           AND policy.tablename = required.table_name
           AND policy.policyname = 'tenant_isolation'
     );
    IF missing IS NOT NULL THEN
        RAISE EXCEPTION 'delivery tenant-leading policy is missing: %', missing;
    END IF;
    IF EXISTS (
        SELECT 1 FROM pg_catalog.pg_policies AS policy
         WHERE policy.schemaname = 'delivery'
           AND policy.policyname = 'owner_schema_upgrade'
    ) THEN
        RAISE EXCEPTION 'temporary delivery schema-upgrade policy remains installed';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_policies AS policy
         WHERE policy.schemaname = 'delivery'
           AND policy.tablename = 'executor_assignments'
           AND policy.policyname = 'owner_executor_dispatch'
           AND policy.permissive = 'PERMISSIVE'
           AND policy.cmd = 'SELECT'
           AND policy.roles = ARRAY['matrix_devops_owner']::name[]
           AND policy.qual = 'true'
    ) OR has_table_privilege('matrix_devops_worker','delivery.executor_assignments','SELECT')
      OR has_table_privilege('matrix_devops_worker','delivery.executor_pools','SELECT')
      OR NOT has_table_privilege('matrix_devops_api','delivery.hosting_observations','SELECT')
      OR NOT has_table_privilege('matrix_devops_api','delivery.hosting_observations','INSERT')
      OR has_table_privilege('matrix_devops_api','delivery.hosting_observations','UPDATE,DELETE,TRUNCATE')
      OR has_any_column_privilege('matrix_devops_api','delivery.hosting_observations','UPDATE')
      OR EXISTS (SELECT FROM unnest(ARRAY['hosting_observations','workflow_definitions','workflow_instances','workflow_node_events','development_tasks','development_plans','development_merges','development_tests','jira_grants','jira_grant_log']) target(name)
            WHERE (SELECT count(*) FROM pg_policies WHERE schemaname='delivery' AND tablename=target.name) <> 1
               OR NOT EXISTS (SELECT FROM pg_policies WHERE schemaname='delivery' AND tablename=target.name
                    AND policyname='tenant_isolation' AND cmd='ALL'
                    AND qual='(tenant_id = delivery.current_tenant_id())' AND with_check=qual))
      OR EXISTS (SELECT FROM unnest(ARRAY['matrix_devops_worker','matrix_devops_source_fetcher',
            'matrix_devops_source_observer','matrix_devops_check_reporter']) r(name)
            WHERE has_table_privilege(r.name,'delivery.hosting_observations','SELECT,INSERT,UPDATE,DELETE,TRUNCATE')
               OR has_any_column_privilege(r.name,'delivery.hosting_observations','SELECT,INSERT,UPDATE'))
      OR EXISTS (SELECT FROM unnest(ARRAY['matrix_devops_worker','matrix_devops_source_fetcher',
            'matrix_devops_source_observer','matrix_devops_check_reporter']) r(name)
            WHERE has_table_privilege(r.name,'delivery.plan_policy_revisions','SELECT,INSERT,UPDATE,DELETE,TRUNCATE')
               OR has_any_column_privilege(r.name,'delivery.plan_policy_revisions','SELECT,INSERT,UPDATE'))
      OR NOT has_table_privilege('matrix_devops_api','delivery.plan_policy_revisions','SELECT')
      OR NOT has_table_privilege('matrix_devops_api','delivery.plan_policy_revisions','INSERT')
      OR has_table_privilege('matrix_devops_api','delivery.plan_policy_revisions','UPDATE,DELETE,TRUNCATE')
      OR has_any_column_privilege('matrix_devops_api','delivery.plan_policy_revisions','UPDATE')
      OR NOT EXISTS (SELECT FROM pg_catalog.pg_trigger WHERE tgrelid='delivery.plan_policy_revisions'::regclass AND tgname='plan_policy_revision' AND tgenabled='O')
      OR EXISTS (SELECT FROM unnest(ARRAY['matrix_devops_worker','matrix_devops_source_fetcher',
            'matrix_devops_source_observer','matrix_devops_check_reporter']) r(name)
            WHERE has_table_privilege(r.name,'delivery.team_task_revisions','SELECT,INSERT,UPDATE,DELETE,TRUNCATE')
               OR has_any_column_privilege(r.name,'delivery.team_task_revisions','SELECT,INSERT,UPDATE'))
      OR NOT has_table_privilege('matrix_devops_api','delivery.team_task_revisions','SELECT')
      OR NOT has_table_privilege('matrix_devops_api','delivery.team_task_revisions','INSERT')
      OR has_table_privilege('matrix_devops_api','delivery.team_task_revisions','UPDATE,DELETE,TRUNCATE')
      OR has_any_column_privilege('matrix_devops_api','delivery.team_task_revisions','UPDATE')
      OR NOT EXISTS (SELECT FROM pg_catalog.pg_trigger WHERE tgrelid='delivery.team_task_revisions'::regclass AND tgname='team_task_revision' AND tgenabled='O')
      OR EXISTS (SELECT FROM unnest(ARRAY['matrix_devops_worker','matrix_devops_source_fetcher',
            'matrix_devops_source_observer','matrix_devops_check_reporter']) r(name)
            CROSS JOIN unnest(ARRAY['workflow_definitions','workflow_instances','workflow_node_events','development_tasks','development_plans','development_merges','development_tests','jira_grants','jira_grant_log']) target(name)
            WHERE has_table_privilege(r.name,'delivery.'||target.name,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE')
               OR has_any_column_privilege(r.name,'delivery.'||target.name,'SELECT,INSERT,UPDATE'))
      OR EXISTS (SELECT FROM unnest(ARRAY['workflow_definitions','workflow_instances','workflow_node_events','development_tasks','development_plans','development_merges','development_tests']) target(name)
            WHERE NOT has_table_privilege('matrix_devops_api','delivery.'||target.name,'SELECT')
               OR NOT has_table_privilege('matrix_devops_api','delivery.'||target.name,'INSERT')
               OR has_table_privilege('matrix_devops_api','delivery.'||target.name,'UPDATE,DELETE,TRUNCATE')
               OR has_any_column_privilege('matrix_devops_api','delivery.'||target.name,'UPDATE'))
      OR NOT has_table_privilege('matrix_devops_api','delivery.jira_grants','SELECT')
      OR NOT has_table_privilege('matrix_devops_api','delivery.jira_grants','INSERT')
      OR has_table_privilege('matrix_devops_api','delivery.jira_grants','UPDATE,DELETE,TRUNCATE')
      OR EXISTS (SELECT FROM unnest(ARRAY['tenant_id','project_id','member_id','connection_digest','version','sealed']) c(name)
          WHERE has_column_privilege('matrix_devops_api','delivery.jira_grants',c.name,'UPDATE') <> (c.name IN ('version','sealed')))
      OR NOT has_table_privilege('matrix_devops_api','delivery.jira_grant_log','INSERT')
      OR has_table_privilege('matrix_devops_api','delivery.jira_grant_log','SELECT,UPDATE,DELETE,TRUNCATE')
      OR has_any_column_privilege('matrix_devops_api','delivery.jira_grant_log','SELECT,UPDATE')
      OR NOT EXISTS (SELECT FROM pg_catalog.pg_trigger WHERE tgrelid='delivery.workflow_definitions'::regclass AND tgname='workflow_definition' AND tgenabled='O')
      OR EXISTS (SELECT FROM unnest(ARRAY['matrix_devops_worker','matrix_devops_source_fetcher',
            'matrix_devops_source_observer','matrix_devops_check_reporter']) r(name)
            WHERE has_table_privilege(r.name,'delivery.release_template_revisions','SELECT,INSERT,UPDATE,DELETE,TRUNCATE')
               OR has_any_column_privilege(r.name,'delivery.release_template_revisions','SELECT,INSERT,UPDATE'))
      OR NOT has_table_privilege('matrix_devops_api','delivery.release_template_revisions','SELECT')
      OR NOT has_table_privilege('matrix_devops_api','delivery.release_template_revisions','INSERT')
      OR has_table_privilege('matrix_devops_api','delivery.release_template_revisions','UPDATE,DELETE,TRUNCATE')
      OR has_any_column_privilege('matrix_devops_api','delivery.release_template_revisions','UPDATE')
      OR NOT EXISTS (SELECT FROM pg_catalog.pg_trigger WHERE tgrelid='delivery.release_template_revisions'::regclass AND tgname='release_template_revision' AND tgenabled='O')
      OR has_table_privilege('matrix_devops_worker','delivery.joint_checks','SELECT,INSERT,UPDATE,DELETE,TRUNCATE')
      OR NOT has_table_privilege('matrix_devops_api','delivery.joint_checks','SELECT')
      OR NOT has_column_privilege('matrix_devops_api','delivery.joint_checks','plan','INSERT')
      OR has_column_privilege('matrix_devops_api','delivery.joint_checks','receipt','INSERT')
      OR has_table_privilege('matrix_devops_api','delivery.joint_checks','UPDATE,DELETE,TRUNCATE')
      OR NOT has_function_privilege('matrix_devops_worker','delivery.claim_joint_check(text)','EXECUTE')
      OR NOT has_function_privilege('matrix_devops_worker','delivery.advance_joint_check(text,text,text,bigint,text,jsonb,text)','EXECUTE')
      OR has_function_privilege('matrix_devops_api','delivery.claim_joint_check(text)','EXECUTE')
      OR has_function_privilege('matrix_devops_api','delivery.advance_joint_check(text,text,text,bigint,text,jsonb,text)','EXECUTE')
      OR has_function_privilege('matrix_devops_api','delivery.joint_inputs(delivery.joint_checks)','EXECUTE')
      OR NOT EXISTS (SELECT FROM pg_catalog.pg_trigger WHERE tgrelid='delivery.joint_checks'::regclass AND tgname='joint_admission' AND tgenabled='O')
      OR has_table_privilege('matrix_devops_worker','delivery.risk_subscription_revisions','SELECT,INSERT,UPDATE,DELETE,TRUNCATE')
      OR NOT has_table_privilege('matrix_devops_api','delivery.risk_subscription_revisions','SELECT')
      OR NOT has_table_privilege('matrix_devops_api','delivery.risk_subscription_revisions','INSERT')
      OR has_table_privilege('matrix_devops_api','delivery.risk_subscription_revisions','UPDATE,DELETE,TRUNCATE')
      OR has_table_privilege('matrix_devops_worker','delivery.risk_read_receipts','SELECT,INSERT,UPDATE,DELETE,TRUNCATE')
      OR NOT has_table_privilege('matrix_devops_api','delivery.risk_read_receipts','SELECT')
      OR NOT has_table_privilege('matrix_devops_api','delivery.risk_read_receipts','INSERT')
      OR has_table_privilege('matrix_devops_api','delivery.risk_read_receipts','UPDATE,DELETE,TRUNCATE')
      OR has_table_privilege('matrix_devops_worker','delivery.risk_follow_ups','SELECT,INSERT,UPDATE,DELETE,TRUNCATE')
      OR NOT has_table_privilege('matrix_devops_api','delivery.risk_follow_ups','SELECT')
      OR NOT has_table_privilege('matrix_devops_api','delivery.risk_follow_ups','INSERT')
      OR has_table_privilege('matrix_devops_api','delivery.risk_follow_ups','UPDATE,DELETE,TRUNCATE')
      OR has_table_privilege('matrix_devops_worker','delivery.release_duty_decisions','SELECT,INSERT,UPDATE,DELETE,TRUNCATE')
      OR NOT has_table_privilege('matrix_devops_api','delivery.release_duty_decisions','SELECT')
      OR NOT has_table_privilege('matrix_devops_api','delivery.release_duty_decisions','INSERT')
      OR has_table_privilege('matrix_devops_api','delivery.release_duty_decisions','UPDATE,DELETE,TRUNCATE')
      OR NOT EXISTS (SELECT FROM pg_catalog.pg_trigger WHERE tgrelid='delivery.release_duty_decisions'::regclass AND tgname='release_duty_decision' AND tgenabled='O')
      OR has_table_privilege('matrix_devops_worker','delivery.source_baselines','SELECT,INSERT,UPDATE,DELETE,TRUNCATE')
      OR NOT has_table_privilege('matrix_devops_api','delivery.source_baselines','SELECT')
      OR NOT has_table_privilege('matrix_devops_api','delivery.source_baselines','INSERT')
      OR has_table_privilege('matrix_devops_api','delivery.source_baselines','UPDATE,DELETE,TRUNCATE')
      OR NOT EXISTS (SELECT FROM pg_catalog.pg_trigger WHERE tgrelid='delivery.source_baselines'::regclass AND tgname='source_baseline' AND tgenabled='O')
      OR has_table_privilege('matrix_devops_worker','delivery.integration_decisions','SELECT,INSERT,UPDATE,DELETE,TRUNCATE')
      OR NOT has_table_privilege('matrix_devops_api','delivery.integration_decisions','SELECT')
      OR NOT has_table_privilege('matrix_devops_api','delivery.integration_decisions','INSERT')
      OR has_table_privilege('matrix_devops_api','delivery.integration_decisions','UPDATE,DELETE,TRUNCATE')
      OR NOT EXISTS (SELECT FROM pg_catalog.pg_constraint WHERE conrelid='delivery.integration_decisions'::regclass
                     AND conname='integration_decisions_receipt' AND convalidated)
      OR NOT EXISTS (SELECT FROM pg_catalog.pg_trigger WHERE tgrelid='delivery.integration_decisions'::regclass AND tgname='integration_decision' AND tgenabled='O')
      OR NOT EXISTS (SELECT FROM pg_catalog.pg_class WHERE oid='delivery.repository_checks'::regclass
          AND relkind='v' AND 'security_invoker=true'=ANY(reloptions))
      OR NOT has_table_privilege('matrix_devops_api','delivery.repository_checks','SELECT')
      OR has_table_privilege('matrix_devops_worker','delivery.repository_checks','SELECT')
      OR has_table_privilege('matrix_devops_worker','delivery.workflow_verifications','SELECT,INSERT,UPDATE,DELETE,TRUNCATE')
      OR NOT has_table_privilege('matrix_devops_api','delivery.workflow_verifications','SELECT')
      OR has_table_privilege('matrix_devops_api','delivery.workflow_verifications','INSERT,UPDATE,DELETE,TRUNCATE')
      OR NOT has_function_privilege('matrix_devops_api','delivery.commit_workflow_verification(bigint,jsonb,jsonb,jsonb,jsonb,jsonb,text[])','EXECUTE')
      OR has_function_privilege('matrix_devops_worker','delivery.commit_workflow_verification(bigint,jsonb,jsonb,jsonb,jsonb,jsonb,text[])','EXECUTE')
      OR has_table_privilege('matrix_devops_worker','delivery.requirement_revisions','SELECT,INSERT,UPDATE,DELETE,TRUNCATE')
      OR NOT has_table_privilege('matrix_devops_api','delivery.requirement_revisions','SELECT')
      OR NOT has_table_privilege('matrix_devops_api','delivery.requirement_revisions','INSERT')
      OR has_table_privilege('matrix_devops_api','delivery.requirement_revisions','UPDATE,DELETE,TRUNCATE')
      OR NOT EXISTS (SELECT FROM pg_catalog.pg_trigger WHERE tgrelid='delivery.requirement_revisions'::regclass AND tgname='requirement_revision' AND tgenabled='O')
      OR has_table_privilege('matrix_devops_worker','delivery.software_release_revisions','SELECT,INSERT,UPDATE,DELETE,TRUNCATE')
      OR NOT has_table_privilege('matrix_devops_api','delivery.software_release_revisions','SELECT')
      OR NOT has_table_privilege('matrix_devops_api','delivery.software_release_revisions','INSERT')
      OR has_table_privilege('matrix_devops_api','delivery.software_release_revisions','UPDATE,DELETE,TRUNCATE')
      OR NOT EXISTS (SELECT FROM pg_catalog.pg_trigger WHERE tgrelid='delivery.software_release_revisions'::regclass AND tgname='software_release_revision' AND tgenabled='O')
      OR has_table_privilege('matrix_devops_worker','delivery.release_flow_versions','SELECT,INSERT,UPDATE,DELETE,TRUNCATE')
      OR has_table_privilege('matrix_devops_worker','delivery.release_permission_policies','SELECT,INSERT,UPDATE,DELETE,TRUNCATE')
      OR NOT has_table_privilege('matrix_devops_api','delivery.release_flow_versions','INSERT')
      OR NOT has_table_privilege('matrix_devops_api','delivery.release_permission_policies','INSERT')
      OR NOT has_table_privilege('matrix_devops_api','delivery.release_flow_versions','SELECT')
      OR NOT has_table_privilege('matrix_devops_api','delivery.release_permission_policies','SELECT')
      OR NOT has_column_privilege('matrix_devops_api','delivery.executor_pools','recycle_seconds','UPDATE')
      OR NOT has_column_privilege('matrix_devops_api','delivery.executor_pools','min_nodes','UPDATE')
      OR NOT has_column_privilege('matrix_devops_api','delivery.executor_pools','runner_set','UPDATE')
      OR has_column_privilege('matrix_devops_api','delivery.pipeline_run_tasks','runner_set','UPDATE')
      OR has_column_privilege('matrix_devops_worker','delivery.pipeline_run_tasks','runner_set','UPDATE')
      OR has_function_privilege('matrix_devops_api','delivery.active_run_limit(text,text,text)','EXECUTE')
      OR has_function_privilege('matrix_devops_worker','delivery.active_run_limit(text,text,text)','EXECUTE')
      OR has_column_privilege('matrix_devops_api','delivery.executor_pools','principal','UPDATE')
      OR has_column_privilege('matrix_devops_api','delivery.executor_pools','last_claim_at','UPDATE')
      OR has_function_privilege('matrix_devops_api','delivery.executor_room(text,text,text,boolean)','EXECUTE')
      OR has_function_privilege('matrix_devops_worker','delivery.executor_room(text,text,text,boolean)','EXECUTE')
      OR NOT EXISTS (SELECT FROM pg_catalog.pg_trigger WHERE tgrelid='delivery.release_flow_versions'::regclass AND tgname='release_authority' AND tgenabled='O')
      OR NOT EXISTS (SELECT FROM pg_catalog.pg_trigger WHERE tgrelid='delivery.rollback_requests'::regclass AND tgname='rollback_authority' AND tgenabled='O')
      OR NOT EXISTS (SELECT FROM pg_catalog.pg_trigger WHERE tgrelid='delivery.mainline_history'::regclass AND tgname='mainline_capacity' AND tgenabled='O')
      OR has_table_privilege('matrix_devops_api','delivery.executor_registrations','UPDATE,DELETE,TRUNCATE')
      OR has_table_privilege('matrix_devops_api','delivery.release_flow_versions','UPDATE,DELETE,TRUNCATE')
      OR has_table_privilege('matrix_devops_api','delivery.release_permission_policies','UPDATE,DELETE,TRUNCATE')
      OR has_table_privilege('matrix_devops_api','delivery.rollback_requests','UPDATE,DELETE,TRUNCATE')
      OR NOT has_function_privilege('matrix_devops_worker','delivery.verification_turn(jsonb,jsonb,jsonb,text)','EXECUTE')
      OR NOT has_function_privilege('matrix_devops_api','delivery.approve_verification_node(jsonb,bigint,bigint,bigint,jsonb)','EXECUTE')
      OR EXISTS (SELECT FROM unnest(ARRAY['matrix_devops_worker','matrix_devops_api','matrix_devops_source_fetcher',
             'matrix_devops_check_reporter','matrix_devops_source_observer']) AS role(name)
          WHERE (role.name<>'matrix_devops_worker' AND has_function_privilege(role.name,'delivery.verification_turn(jsonb,jsonb,jsonb,text)','EXECUTE'))
             OR (role.name<>'matrix_devops_api' AND has_function_privilege(role.name,'delivery.approve_verification_node(jsonb,bigint,bigint,bigint,jsonb)','EXECUTE'))
             OR EXISTS (SELECT FROM unnest(ARRAY['verification_nodes','verification_verdict','verification_joined_at']) AS node(col)
                  WHERE has_column_privilege(role.name,'delivery.pipeline_run_tasks',node.col,'UPDATE')))
      OR NOT has_function_privilege('matrix_devops_api','delivery.live_verification(text,text,text,text,text,text,text,text)','EXECUTE')
      OR EXISTS (SELECT 1 FROM unnest(ARRAY['matrix_devops_worker','matrix_devops_source_observer',
           'matrix_devops_source_fetcher','matrix_devops_check_reporter']) AS role(name)
          WHERE has_function_privilege(role.name,'delivery.live_verification(text,text,text,text,text,text,text,text)','EXECUTE'))
      OR EXISTS (SELECT 1 FROM unnest(ARRAY['mr_claim_binding','mr_receipt_binding','heartbeat_binding','heartbeat_blocked','heartbeat_generation',
             'heartbeat_due_at','heartbeat_decision','heartbeat_version','heartbeat_intent','heartbeat_prior_intents']) AS h(col)
          WHERE NOT has_column_privilege('matrix_devops_api','delivery.executor_capacity',h.col,'UPDATE')
             OR has_column_privilege('matrix_devops_worker','delivery.executor_capacity',h.col,'UPDATE'))
      OR has_column_privilege('matrix_devops_api','delivery.executor_capacity','public_key','UPDATE')
      OR NOT has_column_privilege('matrix_devops_api','delivery.mainline_history','hosting_evidence','INSERT')
      OR has_column_privilege('matrix_devops_api','delivery.mainline_history','hosting_evidence','UPDATE')
      OR has_table_privilege('matrix_devops_worker','delivery.executor_capacity','SELECT')
      OR has_table_privilege('matrix_devops_api','delivery.executor_assignments','UPDATE,DELETE,TRUNCATE')
      OR EXISTS (SELECT 1 FROM unnest(ARRAY['build_claim','build_receipt','publication_read','publication_write','hosting_release','hosting_rollback','hosting_binding','hosting_target','hosting_since','hosting_due','route_binding','route_blocked','route_generation','route_intent','route_prior_intents','route_seen_at','route_proof']) AS h(col)
          WHERE NOT has_column_privilege('matrix_devops_api','delivery.delivery_executors',h.col,'UPDATE')
             OR EXISTS (SELECT 1 FROM unnest(ARRAY['matrix_devops_worker','matrix_devops_check_reporter',
                  'matrix_devops_source_fetcher','matrix_devops_source_observer']) AS actor(name)
                WHERE has_column_privilege(actor.name,'delivery.delivery_executors',h.col,'UPDATE')))
      OR has_column_privilege('matrix_devops_api','delivery.delivery_executors','profile','UPDATE')
      OR has_column_privilege('matrix_devops_api','delivery.delivery_executors','principal','UPDATE')
    THEN
        RAISE EXCEPTION 'executor assignment visibility or immutability is unsafe';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_policies AS policy
         WHERE policy.schemaname = 'delivery'
           AND policy.tablename = 'audit_outbox'
           AND policy.policyname = 'owner_dispatch'
           AND policy.permissive = 'PERMISSIVE'
           AND policy.cmd = 'ALL'
           AND policy.roles = ARRAY['matrix_devops_owner']::name[]
           AND policy.qual = 'true'
           AND policy.with_check = 'true'
    ) THEN
        RAISE EXCEPTION 'delivery Audit owner dispatch policy is missing or unsafe';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM information_schema.columns AS column_info
         WHERE column_info.table_schema = 'delivery'
           AND column_info.table_name = 'audit_outbox'
           AND column_info.column_name = 'delivered_at'
           AND column_info.data_type = 'timestamp with time zone'
    ) THEN
        RAISE EXCEPTION 'delivery Audit completion timestamp is missing';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM information_schema.columns AS column_info
         WHERE column_info.table_schema = 'delivery'
           AND column_info.table_name = 'pipeline_runs'
           AND column_info.column_name = 'input_digest'
           AND column_info.is_nullable = 'NO'
    ) THEN
        RAISE EXCEPTION 'PipelineRun relational input digest is missing';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM information_schema.columns AS column_info
         WHERE column_info.table_schema = 'delivery'
           AND column_info.table_name = 'pipeline_run_logs'
           AND column_info.column_name = 'node_command_id'
           AND column_info.data_type = 'text'
           AND column_info.is_nullable = 'YES'
           AND column_info.collation_name = 'C'
    ) THEN
        RAISE EXCEPTION 'PipelineRun log node command is missing or invalid';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM information_schema.columns AS column_info
         WHERE column_info.table_schema = 'delivery'
           AND column_info.table_name = 'pipeline_runs'
           AND column_info.column_name = 'cancellation_requested_at'
           AND column_info.data_type = 'timestamp with time zone'
    ) THEN
        RAISE EXCEPTION 'PipelineRun cancellation timestamp is missing';
    END IF;
    IF (
        SELECT count(*)
          FROM information_schema.columns AS column_info
         WHERE column_info.table_schema = 'delivery'
           AND column_info.table_name = 'pipeline_runs'
           AND (
                (column_info.column_name IN ('replay_of_run_id', 'replay_command_id')
                    AND column_info.is_nullable = 'YES')
                OR (column_info.column_name = 'creation_operation_id'
                    AND column_info.is_nullable = 'NO')
           )
    ) <> 3 THEN
        RAISE EXCEPTION 'PipelineRun replay identity columns are missing or unsafe';
    END IF;
    IF to_regclass('delivery.pipeline_runs_event_revision_original_uq') IS NULL
       OR to_regclass('delivery.pipeline_run_logs_expiry_idx') IS NULL
       OR EXISTS (
            SELECT 1 FROM pg_catalog.pg_constraint
             WHERE connamespace = 'delivery'::regnamespace
               AND conname = 'pipeline_runs_event_revision_uq'
       ) THEN
        RAISE EXCEPTION 'PipelineRun or log indexes are invalid';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_policies AS policy
         WHERE policy.schemaname = 'delivery'
           AND policy.tablename = 'pipeline_runs'
           AND policy.policyname = 'owner_run_worker'
           AND policy.permissive = 'PERMISSIVE'
           AND policy.cmd = 'ALL'
           AND policy.roles = ARRAY['matrix_devops_owner']::name[]
           AND policy.qual = 'true'
           AND policy.with_check = 'true'
    ) OR NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_policies AS policy
         WHERE policy.schemaname = 'delivery'
           AND policy.tablename = 'pipeline_run_tasks'
           AND policy.policyname = 'owner_run_worker'
           AND policy.permissive = 'PERMISSIVE'
           AND policy.cmd = 'ALL'
           AND policy.roles = ARRAY['matrix_devops_owner']::name[]
           AND policy.qual = 'true'
           AND policy.with_check = 'true'
    ) THEN
        RAISE EXCEPTION 'delivery run-worker owner policies are missing or unsafe';
    END IF;

    SELECT string_agg(required.table_name, ', ' ORDER BY required.table_name)
      INTO missing
      FROM (
        VALUES
            ('source_connections'), ('repository_binding_revisions'),
            ('pipeline_revisions'), ('source_events'), ('pipeline_runs'),
            ('pipeline_run_tasks'), ('source_archives'),
            ('source_fetcher_heartbeat')
      ) AS required(table_name)
     WHERE NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_policies AS policy
         WHERE policy.schemaname = 'delivery'
           AND policy.tablename = required.table_name
           AND policy.policyname = 'owner_source_fetcher'
           AND policy.permissive = 'PERMISSIVE'
           AND policy.cmd = 'ALL'
           AND policy.roles = ARRAY['matrix_devops_owner']::name[]
           AND policy.qual = 'true'
           AND policy.with_check = 'true'
     );
    IF missing IS NOT NULL THEN
        RAISE EXCEPTION 'delivery source-fetcher owner policies are missing or unsafe: %', missing;
    END IF;

    SELECT string_agg(required.table_name, ', ' ORDER BY required.table_name)
      INTO missing
      FROM (
        VALUES
            ('pipeline_revisions'), ('pipeline_runs'),
            ('pipeline_run_tasks'), ('source_archives'), ('build_receipts'),
            ('pipeline_run_logs'),
            ('build_worker_heartbeat'), ('audit_operations'), ('audit_outbox')
      ) AS required(table_name)
     WHERE NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_policies AS policy
         WHERE policy.schemaname = 'delivery'
           AND policy.tablename = required.table_name
           AND policy.policyname = 'owner_build_worker'
           AND policy.permissive = 'PERMISSIVE'
           AND policy.cmd = 'ALL'
           AND policy.roles = ARRAY['matrix_devops_owner']::name[]
           AND policy.qual = 'true'
           AND policy.with_check = 'true'
     );
    IF missing IS NOT NULL THEN
        RAISE EXCEPTION 'delivery build-worker owner policies are missing or unsafe: %', missing;
    END IF;

    SELECT string_agg(required.table_name, ', ' ORDER BY required.table_name)
      INTO missing
      FROM (
        VALUES
            ('source_connections'), ('repository_binding_revisions'),
            ('pipeline_revisions'), ('pipeline_runs'),
            ('pipeline_run_tasks'), ('build_receipts'), ('check_receipts'), ('workflow_verifications'),
            ('check_reporter_heartbeat'), ('audit_operations'), ('audit_outbox')
      ) AS required(table_name)
     WHERE NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_policies AS policy
         WHERE policy.schemaname = 'delivery'
           AND policy.tablename = required.table_name
           AND policy.policyname = 'owner_check_reporter'
           AND policy.permissive = 'PERMISSIVE'
           AND policy.cmd = 'ALL'
           AND policy.roles = ARRAY['matrix_devops_owner']::name[]
           AND policy.qual = 'true'
           AND policy.with_check = 'true'
     );
    IF missing IS NOT NULL THEN
        RAISE EXCEPTION 'delivery check-reporter owner policies are missing or unsafe: %', missing;
    END IF;

    SELECT string_agg(required.table_name, ', ' ORDER BY required.table_name)
      INTO missing
      FROM (
        VALUES
            ('source_connections'), ('repository_bindings'),
            ('source_observation_tasks'), ('source_observer_heartbeat'),
            ('audit_operations'), ('audit_outbox')
      ) AS required(table_name)
     WHERE NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_policies AS policy
         WHERE policy.schemaname = 'delivery'
           AND policy.tablename = required.table_name
           AND policy.policyname = 'owner_source_observer'
           AND policy.permissive = 'PERMISSIVE'
           AND policy.cmd = 'ALL'
           AND policy.roles = ARRAY['matrix_devops_owner']::name[]
           AND policy.qual = 'true'
           AND policy.with_check = 'true'
     );
    IF missing IS NOT NULL THEN
        RAISE EXCEPTION 'delivery source-observer owner policies are missing or unsafe: %', missing;
    END IF;

    SELECT string_agg(required.name, ', ' ORDER BY required.name)
      INTO missing
      FROM (
        VALUES
            ('repository_bindings_project_fk'),
            ('repository_bindings_connection_fk'),
            ('repository_bindings_source_repository_uq'),
            ('repository_binding_revisions_binding_fk'),
            ('repository_binding_revisions_project_fk'),
            ('repository_binding_revisions_connection_fk'),
            ('repository_binding_revisions_source_identity_uq'),
            ('pipelines_project_fk'), ('pipelines_binding_fk'),
            ('pipeline_revisions_pipeline_fk'),
            ('pipeline_revisions_binding_snapshot_fk'),
            ('pipeline_revisions_run_identity_uq'),
            ('pipeline_revisions_build_receipt_uq'),
            ('pipelines_active_revision_fk'),
            ('source_events_delivery_uq'), ('source_events_run_identity_uq'),
            ('source_events_binding_snapshot_fk'),
            ('source_events_audit_operation_fk'),
            ('pipeline_runs_source_event_fk'), ('pipeline_runs_revision_fk'),
            ('pipeline_runs_audit_operation_fk'),
            ('pipeline_runs_replay_command_uq'),
            ('pipeline_runs_replay_source_fk'),
            ('pipeline_runs_replay_valid'),
            ('pipeline_runs_task_identity_uq'),
            ('pipeline_runs_input_digest_valid'),
            ('pipeline_runs_cancellation_valid'),
            ('pipeline_run_tasks_command_uq'), ('pipeline_run_tasks_run_fk'),
            ('pipeline_run_tasks_values_valid'),
            ('source_archives_command_uq'), ('source_archives_run_fk'),
            ('source_archives_values_valid'),
            ('build_receipts_command_uq'), ('build_receipts_identity_uq'),
            ('build_receipts_run_fk'),
            ('build_receipts_revision_fk'), ('build_receipts_values_valid'),
            ('check_receipts_command_uq'), ('check_receipts_run_fk'),
            ('check_receipts_connection_fk'),
            ('check_receipts_binding_revision_fk'),
            ('check_receipts_pipeline_revision_fk'),
            ('check_receipts_build_receipt_fk'),
            ('check_receipts_values_valid'),
            ('pipeline_run_logs_instance_uq'),
            ('pipeline_run_logs_run_fk'), ('pipeline_run_logs_task_fk'),
            ('pipeline_run_logs_values_valid'),
            ('mutations_idempotency_uq'), ('mutations_audit_operation_fk'),
            ('audit_outbox_operation_fk'),
            ('audit_outbox_delivery_state_valid'),
            ('source_observation_tasks_values_valid'),
            ('source_fetcher_heartbeat_singleton'),
            ('source_fetcher_heartbeat_worker_valid'),
            ('build_worker_heartbeat_singleton'),
            ('build_worker_heartbeat_worker_valid'),
            ('source_observer_heartbeat_singleton'),
            ('source_observer_heartbeat_worker_valid'),
            ('check_reporter_heartbeat_singleton'),
            ('check_reporter_heartbeat_worker_valid')
      ) AS required(name)
     WHERE NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_constraint
         WHERE connamespace = 'delivery'::regnamespace AND conname = required.name
     );
    IF missing IS NOT NULL THEN
        RAISE EXCEPTION 'missing delivery constraints: %', missing;
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_constraint
         WHERE connamespace = 'delivery'::regnamespace
           AND conname = 'pipelines_active_revision_fk'
           AND condeferrable AND condeferred
    ) THEN
        RAISE EXCEPTION 'Pipeline active revision ownership link is not deferred';
    END IF;
    IF NOT EXISTS (
        SELECT 1
          FROM pg_catalog.pg_constraint AS constraint_info
         WHERE constraint_info.connamespace = 'delivery'::regnamespace
           AND constraint_info.conname = 'audit_outbox_operation_fk'
           AND constraint_info.confrelid = 'delivery.audit_operations'::regclass
    ) THEN
        RAISE EXCEPTION 'delivery Audit outbox does not reference generalized operations';
    END IF;

    IF NOT EXISTS (
        SELECT 1
          FROM pg_catalog.pg_proc AS procedure
          JOIN pg_catalog.pg_namespace AS namespace ON namespace.oid = procedure.pronamespace
          JOIN pg_catalog.pg_roles AS owner_role ON owner_role.oid = procedure.proowner
         WHERE namespace.nspname = 'delivery'
           AND procedure.proname = 'commit_configuration_mutation'
           AND pg_catalog.pg_get_function_identity_arguments(procedure.oid) =
               'requested_kind text, expected_resource_version bigint, submitted_resource jsonb, submitted_secondary jsonb, submitted_mutation jsonb, submitted_result jsonb, submitted_audit_event jsonb'
           AND procedure.prosecdef
           AND 'search_path=pg_catalog, pg_temp' = ANY(procedure.proconfig)
           AND owner_role.rolname = 'matrix_devops_owner'
    ) THEN
        RAISE EXCEPTION 'delivery configuration transaction function is missing or unsafe';
    END IF;

    SELECT string_agg(required.name, ', ' ORDER BY required.name)
      INTO missing
      FROM (
        VALUES
            ('commit_run_admission',
             'submitted_event jsonb, submitted_runs jsonb, submitted_audit_events jsonb'),
            ('lock_pipeline_run_for_cancellation',
             'requested_run_id text'),
            ('commit_pipeline_run_cancellation',
             'expected_resource_version bigint, submitted_run_document jsonb, submitted_operation jsonb, submitted_cancellation_event jsonb, submitted_terminal_event jsonb'),
            ('lock_pipeline_run_for_replay',
             'requested_source_run_id text, expected_resource_version bigint'),
            ('commit_workflow_verification',
             'expected_resource_version bigint, submitted_run jsonb, submitted_operation jsonb, submitted_audit jsonb, submitted_call jsonb, submitted_basis jsonb, decisions text[]'),
            ('commit_pipeline_run_replay',
             'expected_resource_version bigint, submitted_run_document jsonb, submitted_operation jsonb, submitted_audit_event jsonb'),
            ('claim_pipeline_run_task_internal',
             'requested_worker_id text, requested_lease_seconds integer, requested_stages text[]'),
            ('renew_pipeline_run_task_internal',
             'requested_tenant_id text, requested_run_id text, requested_command_id text, requested_worker_id text, expected_fencing_token bigint, requested_lease_seconds integer, requested_stage text'),
            ('record_source_fetcher_heartbeat',
             'requested_worker_id text'),
            ('claim_source_fetch_task',
             'requested_worker_id text, requested_lease_seconds integer'),
            ('renew_source_fetch_task',
             'requested_tenant_id text, requested_run_id text, requested_command_id text, requested_worker_id text, expected_fencing_token bigint, requested_lease_seconds integer'),
            ('complete_source_fetch_task',
             'requested_tenant_id text, requested_run_id text, requested_command_id text, requested_worker_id text, expected_fencing_token bigint, requested_state text, requested_reason text, submitted_receipt jsonb, submitted_run_document jsonb, submitted_audit_event jsonb'),
            ('record_build_worker_heartbeat',
             'requested_worker_id text'),
            ('live_verification',
              'requested_run text, requested_command text, requested_input text, requested_source text, requested_revision text, requested_nodes text, requested_effect text, requested_digest text'),
            ('approve_verification_node',
             'v jsonb, worker bigint, pool bigint, assignment bigint, approved_binding jsonb'),
            ('verification_turn',
             'guard jsonb, settled jsonb, candidates jsonb, verdict text'),
            ('claim_build_task',
             'requested_worker_id text, requested_lease_seconds integer'),
            ('renew_build_task',
             'requested_tenant_id text, requested_run_id text, requested_command_id text, requested_worker_id text, expected_fencing_token bigint, requested_lease_seconds integer'),
            ('append_build_logs',
             'requested_tenant_id text, requested_run_id text, requested_command_id text, requested_worker_id text, expected_fencing_token bigint, submitted_batch jsonb'),
            ('request_repositories','request_ticket text, requested_source text, expected_version bigint, query_spec jsonb'),
            ('access_gitlab_grant','requested_tenant text, request_ticket text, expected_revision bigint, sealed_value bytea'),
            ('claim_repository_lookup',''),
            ('reply_repository_lookup','requested_tenant text, request_ticket text, observation jsonb'),
            ('take_repository_lookup','request_ticket text, abandon boolean'),
            ('project_check_history', ''),
            ('read_check_history', 'requested_runs text[]'),
            ('read_stage_history', 'requested_runs text[]'),
            ('read_check_windows',
             'requested_project_id text, requested_pipeline_id text, requested_run_id text, include_node_receipts boolean'),
            ('read_pipeline_run_logs',
             'requested_run_id text, requested_after_sequence bigint, submitted_operation jsonb, submitted_audit_event jsonb'),
            ('complete_build_task',
             'requested_tenant_id text, requested_run_id text, requested_command_id text, requested_worker_id text, expected_fencing_token bigint, requested_state text, requested_reason text, submitted_receipt jsonb, submitted_run_document jsonb, submitted_audit_event jsonb'),
            ('record_check_reporter_heartbeat',
             'requested_worker_id text'),
            ('claim_check_report_task',
             'requested_worker_id text, requested_lease_seconds integer'),
            ('complete_check_report_task',
             'requested_tenant_id text, requested_run_id text, requested_command_id text, requested_worker_id text, expected_fencing_token bigint, requested_state text, requested_reason text, submitted_receipt jsonb, submitted_run_document jsonb, submitted_audit_event jsonb'),
            ('advance_pipeline_run_task',
             'requested_tenant_id text, requested_run_id text, requested_command_id text, requested_worker_id text, expected_fencing_token bigint, requested_state text, requested_reason text, submitted_run_document jsonb, submitted_audit_event jsonb'),
            ('mark_pipeline_run_report_uncertain',
             'requested_tenant_id text, requested_run_id text, requested_command_id text, requested_worker_id text, expected_fencing_token bigint, requested_next_attempt_at timestamp with time zone'),
            ('defer_pipeline_run_reconciliation',
             'requested_tenant_id text, requested_run_id text, requested_command_id text, requested_worker_id text, expected_fencing_token bigint, requested_next_attempt_at timestamp with time zone'),
            ('claim_audit_event',
             'requested_worker_id text, requested_lease_seconds integer'),
            ('complete_audit_event',
             'requested_tenant_id text, requested_event_id text, requested_worker_id text, expected_fencing_token bigint, requested_outcome text, requested_retry_at timestamp with time zone, requested_error_code text'),
            ('audit_outbox_snapshot', ''),
            ('record_source_observer_heartbeat',
             'requested_worker_id text'),
            ('claim_source_observation',
             'requested_worker_id text, requested_lease_seconds integer'),
            ('complete_source_observation',
             'requested_tenant_id text, requested_resource_kind text, requested_resource_id text, expected_resource_version bigint, requested_worker_id text, expected_fencing_token bigint, submitted_resource jsonb, submitted_audit_event jsonb'),
            ('source_fetcher_readiness', ''),
            ('build_worker_readiness', ''),
            ('check_reporter_readiness', ''),
            ('source_observer_readiness', ''),
            ('readiness', ''),
            ('worker_readiness', '')
      ) AS required(name, arguments)
     WHERE NOT EXISTS (
        SELECT 1
          FROM pg_catalog.pg_proc AS procedure
          JOIN pg_catalog.pg_namespace AS namespace ON namespace.oid = procedure.pronamespace
          JOIN pg_catalog.pg_roles AS owner_role ON owner_role.oid = procedure.proowner
         WHERE namespace.nspname = 'delivery'
           AND procedure.proname = required.name
           AND pg_catalog.pg_get_function_identity_arguments(procedure.oid) = required.arguments
           AND procedure.prosecdef
           AND 'search_path=pg_catalog, pg_temp' = ANY(procedure.proconfig)
           AND owner_role.rolname = 'matrix_devops_owner'
     );
    IF missing IS NOT NULL THEN
        RAISE EXCEPTION 'delivery protected functions are missing or unsafe: %', missing;
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_policies WHERE schemaname='delivery'
         AND tablename='repository_lookups' AND policyname='owner_source_observer'
         AND roles=ARRAY['matrix_devops_owner']::name[] AND qual='true' AND with_check='true'
    ) OR EXISTS (
        SELECT 1 FROM unnest(ARRAY['matrix_devops_api','matrix_devops_worker',
            'matrix_devops_source_fetcher','matrix_devops_source_observer','matrix_devops_check_reporter']) AS runtime(role_name)
         WHERE has_any_column_privilege(role_name,'delivery.repository_lookups','SELECT,INSERT,UPDATE,REFERENCES')
            OR has_table_privilege(role_name,'delivery.repository_lookups','DELETE,TRUNCATE,TRIGGER')
            OR has_function_privilege(role_name,'delivery.request_repositories(text,text,bigint,jsonb)','EXECUTE') <> (role_name='matrix_devops_api')
            OR has_function_privilege(role_name,'delivery.take_repository_lookup(text,boolean)','EXECUTE') <> (role_name='matrix_devops_api')
            OR has_any_column_privilege(role_name,'delivery.gitlab_grants','SELECT,INSERT,UPDATE,REFERENCES')
            OR has_table_privilege(role_name,'delivery.gitlab_grants','DELETE,TRUNCATE,TRIGGER')
            OR has_function_privilege(role_name,'delivery.access_gitlab_grant(text,text,bigint,bytea)','EXECUTE') <> (role_name='matrix_devops_source_observer')
            OR has_function_privilege(role_name,'delivery.claim_repository_lookup()','EXECUTE') <> (role_name='matrix_devops_source_observer')
            OR has_function_privilege(role_name,'delivery.reply_repository_lookup(text,text,jsonb)','EXECUTE') <> (role_name='matrix_devops_source_observer')
    ) THEN RAISE EXCEPTION 'repository discovery boundary is invalid'; END IF;

    IF to_regclass('delivery.mainline_history_arrival_idx') IS NULL OR NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_policies WHERE schemaname='delivery'
          AND tablename='stage_history' AND policyname='owner_stage_history'
          AND roles=ARRAY['matrix_devops_owner']::name[] AND qual='true' AND with_check='true'
    ) THEN RAISE EXCEPTION 'invalid DevOps stage history boundary'; END IF;

    IF to_regclass('delivery.terminal_check_events_idx') IS NULL OR NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_policies WHERE schemaname='delivery'
         AND tablename='check_history' AND policyname='owner_check_history'
         AND roles=ARRAY['matrix_devops_owner']::name[] AND qual='true' AND with_check='true'
    ) OR EXISTS (
        SELECT 1 FROM unnest(ARRAY['matrix_devops_api','matrix_devops_worker',
            'matrix_devops_source_fetcher','matrix_devops_source_observer','matrix_devops_check_reporter']) AS runtime(role_name)
         WHERE has_any_column_privilege(role_name,'delivery.check_history','SELECT,INSERT,UPDATE,REFERENCES')
            OR has_any_column_privilege(role_name,'delivery.stage_history','SELECT,INSERT,UPDATE,REFERENCES')
            OR has_function_privilege(role_name,'delivery.read_stage_history(text[])','EXECUTE') <> (role_name='matrix_devops_api')
            OR has_function_privilege(role_name,'delivery.read_check_history(text[])','EXECUTE') <> (role_name='matrix_devops_api')
            OR has_function_privilege(role_name,'delivery.project_check_history()','EXECUTE') <> (role_name='matrix_devops_worker')
    ) THEN
        RAISE EXCEPTION 'invalid DevOps check history boundary';
    END IF;

    IF NOT has_function_privilege('matrix_devops_api', 'delivery.read_check_windows(text,text,text,boolean)', 'EXECUTE')
       OR EXISTS (
           SELECT 1 FROM unnest(ARRAY['matrix_devops_worker', 'matrix_devops_source_fetcher',
                    'matrix_devops_source_observer', 'matrix_devops_check_reporter']) AS runtime(role_name)
            WHERE has_function_privilege(runtime.role_name, 'delivery.read_check_windows(text,text,text,boolean)', 'EXECUTE')
       ) THEN
        RAISE EXCEPTION 'invalid DevOps check timing privileges';
    END IF;

    IF EXISTS (
        SELECT 1
          FROM unnest(ARRAY[
            'delivery.claim_pipeline_run_task_internal(text,integer,text[])',
            'delivery.renew_pipeline_run_task_internal(text,text,text,text,bigint,integer,text)',
            'delivery.advance_pipeline_run_task(text,text,text,text,bigint,text,text,jsonb,jsonb)'
          ]) AS internal_function(identity)
         WHERE has_function_privilege(
                'matrix_devops_api', internal_function.identity, 'EXECUTE'
            )
            OR has_function_privilege(
                'matrix_devops_worker', internal_function.identity, 'EXECUTE'
            )
            OR has_function_privilege(
                'matrix_devops_check_reporter', internal_function.identity,
                'EXECUTE'
            )
            OR has_function_privilege(
                'matrix_devops_source_fetcher', internal_function.identity, 'EXECUTE'
            )
            OR has_function_privilege(
                'matrix_devops_source_observer', internal_function.identity, 'EXECUTE'
            )
    ) THEN
        RAISE EXCEPTION 'a DevOps runtime can execute an internal task function';
    END IF;

    IF to_regprocedure(
        'delivery.advance_pipeline_run_task(text,text,text,text,bigint,text,text)'
    ) IS NOT NULL THEN
        RAISE EXCEPTION 'legacy PipelineRun transition function bypasses terminal Audit';
    END IF;
    IF to_regprocedure(
        'delivery.claim_pipeline_run_task(text,integer)'
    ) IS NOT NULL OR to_regprocedure(
        'delivery.renew_pipeline_run_task(text,text,text,text,bigint,integer)'
    ) IS NOT NULL THEN
        RAISE EXCEPTION 'superseded generic REPORT worker boundary remains installed';
    END IF;

    IF has_schema_privilege('matrix_devops_api', 'delivery', 'CREATE')
       OR has_schema_privilege('matrix_devops_source_fetcher', 'delivery', 'CREATE')
       OR has_schema_privilege('matrix_devops_worker', 'delivery', 'CREATE')
       OR has_schema_privilege('matrix_devops_check_reporter', 'delivery', 'CREATE')
       OR has_schema_privilege('matrix_devops_source_observer', 'delivery', 'CREATE')
       OR NOT has_schema_privilege('matrix_devops_api', 'delivery', 'USAGE')
       OR NOT has_schema_privilege('matrix_devops_source_fetcher', 'delivery', 'USAGE')
       OR NOT has_schema_privilege('matrix_devops_worker', 'delivery', 'USAGE')
       OR NOT has_schema_privilege('matrix_devops_check_reporter', 'delivery', 'USAGE')
       OR NOT has_schema_privilege('matrix_devops_source_observer', 'delivery', 'USAGE')
       OR NOT has_function_privilege(
            'matrix_devops_api',
            'delivery.commit_configuration_mutation(text,bigint,jsonb,jsonb,jsonb,jsonb,jsonb)',
            'EXECUTE'
       )
       OR has_function_privilege(
            'matrix_devops_worker',
            'delivery.commit_configuration_mutation(text,bigint,jsonb,jsonb,jsonb,jsonb,jsonb)',
            'EXECUTE'
       )
       OR NOT has_function_privilege(
            'matrix_devops_api',
            'delivery.lock_pipeline_run_for_cancellation(text)', 'EXECUTE'
       )
       OR has_function_privilege(
            'matrix_devops_worker',
            'delivery.lock_pipeline_run_for_cancellation(text)', 'EXECUTE'
       )
       OR NOT has_function_privilege(
            'matrix_devops_api',
            'delivery.commit_pipeline_run_cancellation(bigint,jsonb,jsonb,jsonb,jsonb)',
            'EXECUTE'
       )
       OR has_function_privilege(
            'matrix_devops_worker',
            'delivery.commit_pipeline_run_cancellation(bigint,jsonb,jsonb,jsonb,jsonb)',
            'EXECUTE'
       )
       OR NOT has_function_privilege(
            'matrix_devops_api',
            'delivery.lock_pipeline_run_for_replay(text,bigint)', 'EXECUTE'
       )
       OR has_function_privilege(
            'matrix_devops_worker',
            'delivery.lock_pipeline_run_for_replay(text,bigint)', 'EXECUTE'
       )
       OR NOT has_function_privilege(
            'matrix_devops_api',
            'delivery.commit_pipeline_run_replay(bigint,jsonb,jsonb,jsonb)',
            'EXECUTE'
       )
       OR has_function_privilege(
            'matrix_devops_worker',
            'delivery.commit_pipeline_run_replay(bigint,jsonb,jsonb,jsonb)',
            'EXECUTE'
       )
       OR NOT has_function_privilege(
            'matrix_devops_api',
            'delivery.commit_run_admission(jsonb,jsonb,jsonb)', 'EXECUTE'
       )
       OR has_function_privilege(
            'matrix_devops_worker',
            'delivery.commit_run_admission(jsonb,jsonb,jsonb)', 'EXECUTE'
       )
       OR NOT has_function_privilege(
            'matrix_devops_api', 'delivery.readiness()', 'EXECUTE'
       )
       OR has_function_privilege(
            'matrix_devops_worker', 'delivery.readiness()', 'EXECUTE'
       )
       OR NOT has_function_privilege(
            'matrix_devops_worker',
            'delivery.record_build_worker_heartbeat(text)', 'EXECUTE'
       )
       OR has_function_privilege(
            'matrix_devops_api',
            'delivery.record_build_worker_heartbeat(text)', 'EXECUTE'
       )
       OR NOT has_function_privilege(
            'matrix_devops_worker',
            'delivery.claim_build_task(text,integer)', 'EXECUTE'
       )
       OR has_function_privilege(
            'matrix_devops_api',
            'delivery.claim_build_task(text,integer)', 'EXECUTE'
       )
       OR NOT has_function_privilege(
            'matrix_devops_worker',
            'delivery.renew_build_task(text,text,text,text,bigint,integer)',
            'EXECUTE'
       )
       OR has_function_privilege(
            'matrix_devops_api',
            'delivery.renew_build_task(text,text,text,text,bigint,integer)',
            'EXECUTE'
       )
       OR NOT has_function_privilege(
            'matrix_devops_worker',
            'delivery.append_build_logs(text,text,text,text,bigint,jsonb)',
            'EXECUTE'
       )
       OR has_function_privilege(
            'matrix_devops_api',
            'delivery.append_build_logs(text,text,text,text,bigint,jsonb)',
            'EXECUTE'
       )
       OR NOT has_function_privilege(
            'matrix_devops_api',
            'delivery.read_pipeline_run_logs(text,bigint,jsonb,jsonb)',
            'EXECUTE'
       )
       OR has_function_privilege(
            'matrix_devops_worker',
            'delivery.read_pipeline_run_logs(text,bigint,jsonb,jsonb)',
            'EXECUTE'
       )
       OR has_function_privilege(
            'matrix_devops_source_fetcher',
            'delivery.read_pipeline_run_logs(text,bigint,jsonb,jsonb)',
            'EXECUTE'
       )
       OR has_function_privilege(
            'matrix_devops_source_observer',
            'delivery.read_pipeline_run_logs(text,bigint,jsonb,jsonb)',
            'EXECUTE'
       )
       OR NOT has_function_privilege(
            'matrix_devops_worker',
            'delivery.complete_build_task(text,text,text,text,bigint,text,text,jsonb,jsonb,jsonb)',
            'EXECUTE'
       )
       OR has_function_privilege(
            'matrix_devops_api',
            'delivery.complete_build_task(text,text,text,text,bigint,text,text,jsonb,jsonb,jsonb)',
            'EXECUTE'
       )
       OR NOT has_function_privilege(
            'matrix_devops_worker',
            'delivery.build_worker_readiness()', 'EXECUTE'
       )
       OR has_function_privilege(
            'matrix_devops_api',
            'delivery.build_worker_readiness()', 'EXECUTE'
       )
       OR NOT has_function_privilege(
            'matrix_devops_check_reporter',
            'delivery.record_check_reporter_heartbeat(text)',
            'EXECUTE'
       )
       OR has_function_privilege(
            'matrix_devops_api',
            'delivery.record_check_reporter_heartbeat(text)',
            'EXECUTE'
       )
       OR NOT has_function_privilege(
            'matrix_devops_check_reporter',
            'delivery.claim_check_report_task(text,integer)',
            'EXECUTE'
       )
       OR has_function_privilege(
            'matrix_devops_api',
            'delivery.claim_check_report_task(text,integer)',
            'EXECUTE'
       )
       OR NOT has_function_privilege(
            'matrix_devops_check_reporter',
            'delivery.complete_check_report_task(text,text,text,text,bigint,text,text,jsonb,jsonb,jsonb)',
            'EXECUTE'
       )
       OR has_function_privilege(
            'matrix_devops_api',
            'delivery.complete_check_report_task(text,text,text,text,bigint,text,text,jsonb,jsonb,jsonb)',
            'EXECUTE'
       )
       OR NOT has_function_privilege(
            'matrix_devops_check_reporter',
            'delivery.check_reporter_readiness()',
            'EXECUTE'
       )
       OR has_function_privilege(
            'matrix_devops_api',
            'delivery.check_reporter_readiness()',
            'EXECUTE'
       )
       OR NOT has_function_privilege(
            'matrix_devops_check_reporter',
            'delivery.mark_pipeline_run_report_uncertain(text,text,text,text,bigint,timestamp with time zone)',
            'EXECUTE'
       )
       OR has_function_privilege(
            'matrix_devops_api',
            'delivery.mark_pipeline_run_report_uncertain(text,text,text,text,bigint,timestamp with time zone)',
            'EXECUTE'
       )
       OR NOT has_function_privilege(
            'matrix_devops_check_reporter',
            'delivery.defer_pipeline_run_reconciliation(text,text,text,text,bigint,timestamp with time zone)',
            'EXECUTE'
       )
       OR has_function_privilege(
            'matrix_devops_api',
            'delivery.defer_pipeline_run_reconciliation(text,text,text,text,bigint,timestamp with time zone)',
            'EXECUTE'
       )
       OR NOT has_function_privilege(
            'matrix_devops_worker', 'delivery.worker_readiness()', 'EXECUTE'
       )
       OR has_function_privilege(
            'matrix_devops_api', 'delivery.worker_readiness()', 'EXECUTE'
       )
       OR NOT has_function_privilege(
            'matrix_devops_worker',
            'delivery.claim_audit_event(text,integer)', 'EXECUTE'
       )
       OR has_function_privilege(
            'matrix_devops_api',
            'delivery.claim_audit_event(text,integer)', 'EXECUTE'
       )
       OR NOT has_function_privilege(
            'matrix_devops_worker',
            'delivery.complete_audit_event(text,text,text,bigint,text,timestamptz,text)',
            'EXECUTE'
       )
       OR has_function_privilege(
            'matrix_devops_api',
            'delivery.complete_audit_event(text,text,text,bigint,text,timestamptz,text)',
            'EXECUTE'
       )
       OR NOT has_function_privilege(
            'matrix_devops_worker', 'delivery.audit_outbox_snapshot()', 'EXECUTE'
       )
       OR has_function_privilege(
            'matrix_devops_api', 'delivery.audit_outbox_snapshot()', 'EXECUTE'
       )
       OR NOT has_function_privilege(
            'matrix_devops_source_observer',
            'delivery.record_source_observer_heartbeat(text)', 'EXECUTE'
       )
       OR NOT has_function_privilege(
            'matrix_devops_source_observer',
            'delivery.claim_source_observation(text,integer)', 'EXECUTE'
       )
       OR NOT has_function_privilege(
            'matrix_devops_source_observer',
            'delivery.complete_source_observation(text,text,text,bigint,text,bigint,jsonb,jsonb)',
            'EXECUTE'
       )
       OR NOT has_function_privilege(
            'matrix_devops_source_observer',
            'delivery.source_observer_readiness()', 'EXECUTE'
       )
       OR has_function_privilege(
            'matrix_devops_api',
            'delivery.record_source_observer_heartbeat(text)', 'EXECUTE'
       )
       OR has_function_privilege(
            'matrix_devops_worker',
            'delivery.record_source_observer_heartbeat(text)', 'EXECUTE'
       )
       OR has_function_privilege(
            'matrix_devops_api',
            'delivery.claim_source_observation(text,integer)', 'EXECUTE'
       )
       OR has_function_privilege(
            'matrix_devops_worker',
            'delivery.claim_source_observation(text,integer)', 'EXECUTE'
       )
       OR has_function_privilege(
            'matrix_devops_api',
            'delivery.complete_source_observation(text,text,text,bigint,text,bigint,jsonb,jsonb)',
            'EXECUTE'
       )
       OR has_function_privilege(
            'matrix_devops_worker',
            'delivery.complete_source_observation(text,text,text,bigint,text,bigint,jsonb,jsonb)',
            'EXECUTE'
       )
       OR has_function_privilege(
            'matrix_devops_api',
            'delivery.source_observer_readiness()', 'EXECUTE'
       )
       OR has_function_privilege(
            'matrix_devops_worker',
            'delivery.source_observer_readiness()', 'EXECUTE'
       ) THEN
        RAISE EXCEPTION 'delivery schema or function privileges are invalid';
    END IF;

    IF NOT has_function_privilege(
            'matrix_devops_source_fetcher',
            'delivery.record_source_fetcher_heartbeat(text)', 'EXECUTE'
       )
       OR NOT has_function_privilege(
            'matrix_devops_source_fetcher',
            'delivery.claim_source_fetch_task(text,integer)', 'EXECUTE'
       )
       OR NOT has_function_privilege(
            'matrix_devops_source_fetcher',
            'delivery.renew_source_fetch_task(text,text,text,text,bigint,integer)',
            'EXECUTE'
       )
       OR NOT has_function_privilege(
            'matrix_devops_source_fetcher',
            'delivery.complete_source_fetch_task(text,text,text,text,bigint,text,text,jsonb,jsonb,jsonb)',
            'EXECUTE'
       )
       OR NOT has_function_privilege(
            'matrix_devops_source_fetcher',
            'delivery.source_fetcher_readiness()', 'EXECUTE'
       ) THEN
        RAISE EXCEPTION 'DevOps source fetcher is missing an exact function authority';
    END IF;

    IF EXISTS (
        SELECT 1
          FROM pg_catalog.pg_proc AS function_info
          JOIN pg_catalog.pg_namespace AS namespace
            ON namespace.oid = function_info.pronamespace
         WHERE namespace.nspname = 'delivery'
           AND has_function_privilege(
                'matrix_devops_check_reporter', function_info.oid, 'EXECUTE'
           )
           AND function_info.oid NOT IN (
                to_regprocedure(
                    'delivery.record_check_reporter_heartbeat(text)'
                ),
                to_regprocedure(
                    'delivery.claim_check_report_task(text,integer)'
                ),
                to_regprocedure(
                    'delivery.complete_check_report_task(text,text,text,text,bigint,text,text,jsonb,jsonb,jsonb)'
                ),
                to_regprocedure(
                    'delivery.mark_pipeline_run_report_uncertain(text,text,text,text,bigint,timestamp with time zone)'
                ),
                to_regprocedure(
                    'delivery.defer_pipeline_run_reconciliation(text,text,text,text,bigint,timestamp with time zone)'
                ),
                to_regprocedure('delivery.check_reporter_readiness()')
           )
    ) THEN
        RAISE EXCEPTION 'DevOps check reporter can execute an undeclared delivery function';
    END IF;

    IF EXISTS (
        SELECT 1
          FROM pg_catalog.pg_proc AS function_info
          JOIN pg_catalog.pg_namespace AS namespace
            ON namespace.oid = function_info.pronamespace
         WHERE namespace.nspname = 'delivery'
           AND function_info.proname IN (
                'record_check_reporter_heartbeat',
                'claim_check_report_task',
                'complete_check_report_task',
                'mark_pipeline_run_report_uncertain',
                'defer_pipeline_run_reconciliation',
                'check_reporter_readiness'
           )
           AND (
                has_function_privilege(
                    'matrix_devops_api', function_info.oid, 'EXECUTE'
                )
                OR has_function_privilege(
                    'matrix_devops_worker', function_info.oid, 'EXECUTE'
                )
                OR has_function_privilege(
                    'matrix_devops_source_fetcher', function_info.oid, 'EXECUTE'
                )
                OR has_function_privilege(
                    'matrix_devops_source_observer', function_info.oid, 'EXECUTE'
                )
           )
    ) THEN
        RAISE EXCEPTION 'another DevOps runtime can execute a check-reporter function';
    END IF;

    IF EXISTS (
        SELECT 1
          FROM pg_catalog.pg_proc AS function_info
          JOIN pg_catalog.pg_namespace AS namespace
            ON namespace.oid = function_info.pronamespace
         WHERE namespace.nspname = 'delivery'
           AND function_info.proname IN (
                'record_build_worker_heartbeat',
                'claim_build_task',
                'verification_turn',
                'renew_build_task',
                'append_build_logs',
                'complete_build_task',
                'build_worker_readiness'
           )
           AND (
                has_function_privilege(
                    'matrix_devops_api', function_info.oid, 'EXECUTE'
                )
                OR has_function_privilege(
                    'matrix_devops_source_fetcher', function_info.oid, 'EXECUTE'
                )
                OR has_function_privilege(
                    'matrix_devops_source_observer', function_info.oid, 'EXECUTE'
                )
                OR has_function_privilege(
                    'matrix_devops_check_reporter', function_info.oid, 'EXECUTE'
                )
           )
    ) THEN
        RAISE EXCEPTION 'another DevOps runtime can execute a build-worker function';
    END IF;

    IF EXISTS (
        SELECT 1
          FROM pg_catalog.pg_proc AS function_info
          JOIN pg_catalog.pg_namespace AS namespace
            ON namespace.oid = function_info.pronamespace
         WHERE namespace.nspname = 'delivery'
           AND has_function_privilege(
                'matrix_devops_source_fetcher', function_info.oid, 'EXECUTE'
           )
           AND function_info.oid NOT IN (
                to_regprocedure(
                    'delivery.record_source_fetcher_heartbeat(text)'
                ),
                to_regprocedure(
                    'delivery.claim_source_fetch_task(text,integer)'
                ),
                to_regprocedure(
                    'delivery.renew_source_fetch_task(text,text,text,text,bigint,integer)'
                ),
                to_regprocedure(
                    'delivery.complete_source_fetch_task(text,text,text,text,bigint,text,text,jsonb,jsonb,jsonb)'
                ),
                to_regprocedure('delivery.source_fetcher_readiness()')
           )
    ) THEN
        RAISE EXCEPTION 'DevOps source fetcher can execute an undeclared delivery function';
    END IF;

    IF EXISTS (
        SELECT 1
          FROM pg_catalog.pg_proc AS function_info
          JOIN pg_catalog.pg_namespace AS namespace
            ON namespace.oid = function_info.pronamespace
         WHERE namespace.nspname = 'delivery'
           AND function_info.proname IN (
                'record_source_fetcher_heartbeat',
                'claim_source_fetch_task',
                'renew_source_fetch_task',
                'complete_source_fetch_task',
                'source_fetcher_readiness'
           )
           AND (
                has_function_privilege(
                    'matrix_devops_api', function_info.oid, 'EXECUTE'
                )
                OR has_function_privilege(
                    'matrix_devops_worker', function_info.oid, 'EXECUTE'
                )
                OR has_function_privilege(
                    'matrix_devops_source_observer', function_info.oid, 'EXECUTE'
                )
                OR has_function_privilege(
                    'matrix_devops_check_reporter', function_info.oid, 'EXECUTE'
                )
           )
    ) THEN
        RAISE EXCEPTION 'another DevOps runtime can execute a source-fetcher function';
    END IF;

    FOREACH table_name IN ARRAY ARRAY[
        'projects', 'source_connections', 'repository_bindings',
        'repository_binding_revisions', 'pipelines', 'pipeline_revisions',
        'source_events', 'pipeline_runs', 'pipeline_run_tasks',
        'source_archives', 'build_receipts', 'check_receipts',
        'pipeline_run_logs', 'check_history', 'stage_history', 'repository_lookups', 'gitlab_grants', 'mutations',
        'audit_operations', 'audit_outbox', 'source_observation_tasks',
        'source_fetcher_heartbeat', 'source_observer_heartbeat',
        'build_worker_heartbeat', 'check_reporter_heartbeat'
    ]
    LOOP
        IF has_table_privilege(
            'matrix_devops_api', 'delivery.' || table_name,
            'INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER'
        ) OR has_table_privilege(
            'matrix_devops_worker', 'delivery.' || table_name,
            'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER'
        ) OR has_table_privilege(
            'matrix_devops_source_fetcher', 'delivery.' || table_name,
            'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER'
        ) OR has_table_privilege(
            'matrix_devops_source_observer', 'delivery.' || table_name,
            'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER'
        ) OR has_table_privilege(
            'matrix_devops_check_reporter', 'delivery.' || table_name,
            'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER'
        ) THEN
            RAISE EXCEPTION 'unsafe direct table privilege on delivery.%', table_name;
        END IF;
        IF table_name NOT IN (
            'pipeline_run_tasks', 'audit_outbox', 'audit_operations',
            'source_archives', 'build_receipts', 'check_receipts',
            'pipeline_run_logs', 'check_history', 'stage_history', 'repository_lookups', 'gitlab_grants',
            'source_observation_tasks',
            'source_fetcher_heartbeat', 'source_observer_heartbeat',
            'build_worker_heartbeat', 'check_reporter_heartbeat'
        )
           AND NOT has_table_privilege(
                'matrix_devops_api', 'delivery.' || table_name, 'SELECT'
           ) THEN
            RAISE EXCEPTION 'DevOps API cannot read delivery.%', table_name;
        END IF;
    END LOOP;
    IF has_table_privilege('matrix_devops_api', 'delivery.pipeline_run_tasks', 'SELECT')
       OR has_table_privilege('matrix_devops_api', 'delivery.audit_outbox', 'SELECT')
       OR has_table_privilege('matrix_devops_api', 'delivery.audit_operations', 'SELECT')
       OR has_table_privilege('matrix_devops_api', 'delivery.source_observation_tasks', 'SELECT')
       OR has_table_privilege('matrix_devops_api', 'delivery.source_archives', 'SELECT')
       OR has_table_privilege('matrix_devops_api', 'delivery.build_receipts', 'SELECT')
       OR has_table_privilege('matrix_devops_api', 'delivery.check_receipts', 'SELECT')
       OR has_table_privilege('matrix_devops_api', 'delivery.pipeline_run_logs', 'SELECT')
       OR has_table_privilege('matrix_devops_api', 'delivery.source_fetcher_heartbeat', 'SELECT')
       OR has_table_privilege('matrix_devops_api', 'delivery.build_worker_heartbeat', 'SELECT')
       OR has_table_privilege('matrix_devops_api', 'delivery.check_reporter_heartbeat', 'SELECT')
       OR has_table_privilege('matrix_devops_api', 'delivery.source_observer_heartbeat', 'SELECT') THEN
        RAISE EXCEPTION 'DevOps API can read internal delivery tables';
    END IF;

    IF EXISTS (
        SELECT 1
          FROM pg_catalog.pg_proc AS function_info
          JOIN pg_catalog.pg_namespace AS namespace
            ON namespace.oid = function_info.pronamespace
         WHERE namespace.nspname = 'delivery'
           AND has_function_privilege(
                'matrix_devops_source_observer', function_info.oid, 'EXECUTE'
           )
           AND function_info.oid NOT IN (
                to_regprocedure(
                    'delivery.record_source_observer_heartbeat(text)'
                ),
                to_regprocedure(
                    'delivery.claim_source_observation(text,integer)'
                ),
                to_regprocedure(
                    'delivery.complete_source_observation(text,text,text,bigint,text,bigint,jsonb,jsonb)'
                ),
                to_regprocedure('delivery.access_gitlab_grant(text,text,bigint,bytea)'),
                to_regprocedure('delivery.claim_repository_lookup()'),
                to_regprocedure('delivery.reply_repository_lookup(text,text,jsonb)'),
                to_regprocedure('delivery.source_observer_readiness()')
           )
    ) THEN
        RAISE EXCEPTION 'DevOps source observer can execute an undeclared delivery function';
    END IF;

    IF EXISTS (
        SELECT 1
          FROM pg_catalog.pg_namespace AS namespace
         WHERE namespace.nspname IN ('iam', 'audit', 'paas')
           AND (
                has_schema_privilege('matrix_devops_api', namespace.oid, 'USAGE')
                OR has_schema_privilege('matrix_devops_worker', namespace.oid, 'USAGE')
                OR has_schema_privilege(
                    'matrix_devops_source_fetcher', namespace.oid, 'USAGE'
                )
                OR has_schema_privilege(
                    'matrix_devops_source_observer', namespace.oid, 'USAGE'
                )
                OR has_schema_privilege(
                    'matrix_devops_check_reporter', namespace.oid, 'USAGE'
                )
           )
    ) THEN
        RAISE EXCEPTION 'DevOps runtime roles cross a service schema boundary';
    END IF;
END
$matrix_delivery_verify$;
