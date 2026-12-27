SET LOCAL ROLE matrix_iam_owner;

-- Decisions are immutable. Look up only the viewer and up to four exact
-- project receipts by (tenant_id,id); never grant directory/list privileges.
CREATE OR REPLACE FUNCTION iam.read_project_actors(
    origin_tenant text, producer text, installation text, tenant text, viewer text,
    viewer_session text, viewer_decision text, project text, receipts text[])
RETURNS TABLE(decision_id text, actor_id text, username text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $function$
BEGIN
    IF cardinality(receipts) NOT BETWEEN 1 AND 4 OR receipts IS NULL THEN RETURN; END IF;
    PERFORM set_config('matrix.iam_tenant_id',origin_tenant,true);
    IF NOT EXISTS (
        SELECT 1 FROM iam.bootstrap_receipts b
        JOIN iam.service_credentials c ON c.tenant_id=b.organization_id
        JOIN iam.principals p ON (p.tenant_id,p.id)=(c.tenant_id,c.principal_id)
        JOIN iam.accounts a ON a.id=c.tenant_id
        WHERE b.organization_id=origin_tenant AND b.installation_id=installation
          AND c.principal_id=producer AND c.purpose='DEVOPS' AND c.revoked_at IS NULL
          AND p.principal_type='SERVICE_ACCOUNT' AND p.status='ACTIVE' AND a.status='ACTIVE'
    ) THEN RETURN; END IF;

    PERFORM set_config('matrix.iam_tenant_id',tenant,true);
    IF NOT EXISTS (
        SELECT 1 FROM iam.authorization_decisions d
        JOIN iam.sessions s ON (s.tenant_id,s.principal_id)=(d.tenant_id,d.principal_id)
        JOIN iam.principals p ON (p.tenant_id,p.id)=(s.tenant_id,s.principal_id)
        JOIN iam.accounts a ON a.id=s.tenant_id
        WHERE d.tenant_id=tenant AND d.id=viewer_decision AND d.principal_id=viewer
          AND d.allowed AND d.action_name='devops.project.read' AND d.profile_product='devops'
          AND d.target_kind='DEVOPS_PROJECT' AND d.target_id=project AND d.resource_mode='INSTANCE'
          AND d.decided_at>=s.issued_at AND d.decided_at>=transaction_timestamp()-interval '1 minute'
          AND s.id=viewer_session AND s.status='ACTIVE' AND s.revoked_at IS NULL AND s.expires_at>clock_timestamp()
          AND a.status='ACTIVE' AND p.status='ACTIVE' AND p.deleted_at IS NULL AND NOT p.must_change_password
          AND p.principal_type='USER'
    ) THEN RETURN; END IF;

    RETURN QUERY
        SELECT d.id,d.principal_id,p.login_name
        FROM iam.authorization_decisions d
        JOIN iam.principals p ON (p.tenant_id,p.id)=(d.tenant_id,d.principal_id)
        WHERE d.tenant_id=tenant AND d.id=ANY(receipts)
          AND d.allowed AND d.action_name='devops.project.read' AND d.profile_product='devops'
          AND d.target_kind='DEVOPS_PROJECT' AND d.target_id=project AND d.resource_mode='INSTANCE'
          AND p.principal_type='USER' AND p.deleted_at IS NULL AND p.login_name IS NOT NULL;
END $function$;

REVOKE ALL ON FUNCTION iam.read_project_actors(text,text,text,text,text,text,text,text,text[])
    FROM PUBLIC,matrix_iam_api,matrix_iam_worker,matrix_iam_notification_worker,matrix_iam_credential_recovery;
GRANT EXECUTE ON FUNCTION iam.read_project_actors(text,text,text,text,text,text,text,text,text[]) TO matrix_iam_api;
RESET ROLE;
