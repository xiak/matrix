package migrations

import (
	"cmp"
	_ "embed"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"

	iamv1 "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/iam/internal/authority"
	"github.com/xiak/matrix/app/service/internal/postgresmigration"
)

// Hold the profile archive to its release budget even when earlier
// registrations are retained for installed policies.
const maxAuthorizationProfileSeedBytes = iamv1.MaxProductAuthorizationReleaseCatalogBytes

var (
	//go:embed 000001_authority/bootstrap.sql
	bootstrapSQL string
	//go:embed 000001_authority/up.sql
	authorityUpSQL string
	//go:embed 000001_authority/verify.sql
	authorityVerifySQL string
	//go:embed 000003_tenant_accounts/up.sql
	tenantAccountsUpSQL string
	//go:embed 000003_tenant_accounts/verify.sql
	tenantAccountsVerifySQL string
	//go:embed 000004_local_credential_recovery/up.sql
	localRecoveryUpSQL string
	//go:embed 000004_local_credential_recovery/verify.sql
	localRecoveryVerifySQL string
	//go:embed 000006_policy_authority/up.sql
	policyUpSQL string
	//go:embed 000006_policy_authority/verify.sql
	policyVerifySQL string
	//go:embed 000009_groups/up.sql
	groupsUpSQL string
	//go:embed 000009_groups/verify.sql
	groupsVerifySQL string
	//go:embed 000010_roles/up.sql
	rolesUpSQL string
	//go:embed 000010_roles/verify.sql
	rolesVerifySQL string
	//go:embed 000011_access_keys/up.sql
	accessKeysUpSQL string
	//go:embed 000011_access_keys/verify.sql
	accessKeysVerifySQL string
	//go:embed 000012_totp/up.sql
	totpUpSQL string
	//go:embed 000012_totp/verify.sql
	totpVerifySQL string
	//go:embed 000013_security_mail/up.sql
	securityMailUpSQL string
	//go:embed 000013_security_mail/verify.sql
	securityMailVerifySQL string
	//go:embed 000014_authentication_recovery/up.sql
	authenticationRecoveryUpSQL string
	//go:embed 000014_authentication_recovery/verify.sql
	authenticationRecoveryVerifySQL string
	//go:embed 000015_authentication_recovery_inspection/up.sql
	authenticationRecoveryInspectionUpSQL string
	//go:embed 000015_authentication_recovery_inspection/verify.sql
	authenticationRecoveryInspectionVerifySQL string
	//go:embed 000016_service_roles/up.sql
	serviceRolesUpSQL string
	//go:embed 000016_service_roles/verify.sql
	serviceRolesVerifySQL string
	//go:embed 000017_security_reports/up.sql
	securityReportsUpSQL string
	//go:embed 000017_security_reports/verify.sql
	securityReportsVerifySQL string
	//go:embed 000018_access_analyzers/up.sql
	accessAnalyzersUpSQL string
	//go:embed 000018_access_analyzers/verify.sql
	accessAnalyzersVerifySQL string
	//go:embed 000019_access_analysis/up.sql
	accessAnalysisUpSQL string
	//go:embed 000019_access_analysis/verify.sql
	accessAnalysisVerifySQL string
	//go:embed 000020_access_disposition/up.sql
	accessDispositionUpSQL string
	//go:embed 000020_access_disposition/verify.sql
	accessDispositionVerifySQL string
	//go:embed 000021_policy_attachment_changes/up.sql
	policyAttachmentChangesUpSQL string
	//go:embed 000021_policy_attachment_changes/verify.sql
	policyAttachmentChangesVerifySQL string
	//go:embed 000022_access_key_list_authorization/up.sql
	accessKeyListAuthorizationUpSQL string
	//go:embed 000022_access_key_list_authorization/verify.sql
	accessKeyListAuthorizationVerifySQL string
	//go:embed 000023_access_key_credential_state/up.sql
	accessKeyCredentialStateUpSQL string
	//go:embed 000023_access_key_credential_state/verify.sql
	accessKeyCredentialStateVerifySQL string
	//go:embed 000024_release_product_authority/up.sql
	releaseProductAuthorityUpSQL string
	//go:embed 000024_release_product_authority/verify.sql
	releaseProductAuthorityVerifySQL string
	//go:embed 000025_enterprise_directory/up.sql
	enterpriseUpSQL string
	//go:embed 000025_enterprise_directory/verify.sql
	enterpriseVerifySQL string
	//go:embed 000026_personal_notifications/up.sql
	inboxUpSQL string
	//go:embed 000026_personal_notifications/verify.sql
	inboxVerifySQL string
	//go:embed 000027_notification_subscriptions/up.sql
	subscriptionsUpSQL string
	//go:embed 000027_notification_subscriptions/verify.sql
	subscriptionsVerifySQL string
	//go:embed 000028_federation/up.sql
	federationUpSQL string
	//go:embed 000028_federation/verify.sql
	federationVerifySQL string
	//go:embed 000029_project_actors/up.sql
	projectActorsUpSQL string
	//go:embed 000029_project_actors/verify.sql
	projectActorsVerifySQL string
)

func Source() postgresmigration.Source {
	return SourceWithProductAuthorization(iamv1.ProductAuthorizationReleaseCatalog{
		APIVersion: iamv1.APIVersion, Kind: iamv1.ProductAuthorizationReleaseCatalogKind,
		Profiles: []iamv1.AuthorizationProfile{}, ProfileHistory: []iamv1.AuthorizationProfile{},
		ServiceRolePolicies: []iamv1.ProductServiceRolePolicy{}, ServiceRoleTemplates: []iamv1.ServiceRoleTemplate{},
	})
}

// SourceWithProductAuthorization assembles one authenticated product catalog
// into IAM's immutable Profile, service-role policy and template seeds. It is
// not a signature verifier or a tenant-facing registration API.
func SourceWithProductAuthorization(catalog iamv1.ProductAuthorizationReleaseCatalog) postgresmigration.Source {
	if _, err := iamv1.EncodeProductAuthorizationReleaseCatalog(catalog); err != nil {
		return postgresmigration.Source{Context: "iam"}
	}
	currentProfiles, historicalProfiles, err := authorizationProfilesForSource(catalog.Profiles, catalog.ProfileHistory)
	if err != nil {
		return postgresmigration.Source{Context: "iam"}
	}
	policySQL, err := systemPolicySQL(catalog.ServiceRolePolicies)
	if err != nil {
		// A corrupt code-owned policy must stop bootstrap/apply, never omit a seed.
		return postgresmigration.Source{Context: "iam"}
	}
	profileSeeds, err := authorizationProfileSeeds(currentProfiles, historicalProfiles)
	const profilePlaceholder = "__AUTHORIZATION_PROFILE_SEEDS__"
	if err != nil || strings.Count(authorityUpSQL, profilePlaceholder) != 1 || strings.Count(authorityVerifySQL, profilePlaceholder) != 1 {
		return postgresmigration.Source{Context: "iam"}
	}
	// Apply and its final verification run in a single transaction. Pass the
	// signed profile archive once, unconditionally replacing any session value.
	// The standalone verifier never depends on a session setting.
	profileLiteral := "'" + strings.ReplaceAll(profileSeeds, "'", "''") + "'"
	localProfiles := registeredProfiles("pg_catalog.current_setting('matrix_iam.release_profiles')::jsonb")
	authoritySQL := "SET LOCAL matrix_iam.release_profiles = " + profileLiteral + ";\n" +
		strings.Replace(authorityUpSQL, profilePlaceholder, localProfiles, 1)
	templateSeeds, seedCount, err := serviceRoleTemplateSeeds(catalog.ServiceRoleTemplates)
	const templatePlaceholder = "__SERVICE_ROLE_TEMPLATE_SEEDS__"
	const countPlaceholder = "__SERVICE_ROLE_TEMPLATE_SEED_COUNT__"
	const limitPlaceholder = "__SERVICE_ROLE_TEMPLATE_LIST_LIMIT__"
	if err != nil || strings.Count(serviceRolesUpSQL, countPlaceholder) != 1 || strings.Count(serviceRolesUpSQL, limitPlaceholder) != 2 ||
		strings.Count(serviceRolesUpSQL, templatePlaceholder) != 1 || strings.Count(serviceRolesVerifySQL, templatePlaceholder) != 1 {
		return postgresmigration.Source{Context: "iam"}
	}
	templateLiteral := "'" + strings.ReplaceAll(templateSeeds, "'", "''") + "'::jsonb"
	serviceRolesSQL := strings.Replace(serviceRolesUpSQL, countPlaceholder, strconv.Itoa(seedCount), 1)
	serviceRolesSQL = strings.ReplaceAll(serviceRolesSQL, limitPlaceholder, strconv.Itoa(iamv1.MaxServiceRoleTemplateListItems))
	serviceRolesSQL = strings.Replace(serviceRolesSQL, templatePlaceholder, templateLiteral, 1)
	serviceRolesVerification := strings.Replace(serviceRolesVerifySQL, templatePlaceholder, templateLiteral, 1)
	const rulePlaceholder = "__PERSONAL_INBOX_RULES__"
	rules, err := json.Marshal(authority.PersonalNotificationRules())
	if err != nil || strings.Count(inboxUpSQL, rulePlaceholder) != 1 || strings.Count(inboxVerifySQL, rulePlaceholder) != 1 {
		return postgresmigration.Source{Context: "iam"}
	}
	ruleLiteral := "'" + strings.ReplaceAll(string(rules), "'", "''") + "'::jsonb"
	inboxSQL := strings.Replace(inboxUpSQL, rulePlaceholder, ruleLiteral, 1) + "\n" + subscriptionsUpSQL
	inboxVerification := strings.Replace(inboxVerifySQL, rulePlaceholder, ruleLiteral, 1) + "\n" + subscriptionsVerifySQL
	remainingChecks := "\n" + tenantAccountsVerifySQL + "\n" + localRecoveryVerifySQL + "\n" + policyVerifySQL + "\n" + groupsVerifySQL + "\n" + rolesVerifySQL + "\n" + accessKeysVerifySQL + "\n" + totpVerifySQL + "\n" + securityMailVerifySQL + "\n" + authenticationRecoveryVerifySQL + "\n" + authenticationRecoveryInspectionVerifySQL + "\n" + serviceRolesVerification + "\n" + securityReportsVerifySQL + "\n" + accessAnalyzersVerifySQL + "\n" + accessAnalysisVerifySQL + "\n" + accessDispositionVerifySQL + "\n" + policyAttachmentChangesVerifySQL + "\n" + accessKeyListAuthorizationVerifySQL + "\n" + accessKeyCredentialStateVerifySQL + "\n" + releaseProductAuthorityVerifySQL + "\n" + enterpriseVerifySQL + "\n" + inboxVerification + "\n" + federationVerifySQL + "\n" + projectActorsVerifySQL
	return postgresmigration.Source{
		Context: "iam", BootstrapSQL: bootstrapSQL,
		// IAM owns one commit boundary across schema, retained-state changes and
		// its final invariant verification. A late failure exposes none of them.
		UpSQL:         "BEGIN;\n" + policyCutoverPreflight + "\n" + authoritySQL + "\n" + tenantAccountsUpSQL + "\n" + localRecoveryUpSQL + "\n" + policySQL + "\n" + groupsUpSQL + "\n" + rolesUpSQL + "\n" + accessKeysUpSQL + "\n" + totpUpSQL + "\n" + securityMailUpSQL + "\n" + authenticationRecoveryUpSQL + "\n" + authenticationRecoveryInspectionUpSQL + "\n" + serviceRolesSQL + "\n" + securityReportsUpSQL + "\n" + accessAnalyzersUpSQL + "\n" + accessAnalysisUpSQL + "\n" + accessDispositionUpSQL + "\n" + policyAttachmentChangesUpSQL + "\n" + accessKeyListAuthorizationUpSQL + "\n" + accessKeyCredentialStateUpSQL + "\n" + releaseProductAuthorityUpSQL + "\n" + enterpriseUpSQL + "\n" + inboxSQL + "\n" + federationUpSQL + "\n" + projectActorsUpSQL + "\n" + strings.Replace(authorityVerifySQL, profilePlaceholder, localProfiles, 1) + remainingChecks + "\nCOMMIT;",
		VerifySQL:     strings.Replace(authorityVerifySQL, profilePlaceholder, registeredProfiles(profileLiteral+"::jsonb"), 1) + remainingChecks,
		ExecutionRole: "matrix_iam_migrator",
	}
}

func authorizationProfilesForSource(additionalCurrent, additionalHistorical []iamv1.AuthorizationProfile) ([]iamv1.AuthorizationProfile, []iamv1.AuthorizationProfile, error) {
	current := iamv1.AllAuthorizationProfiles()
	historical := iamv1.HistoricalAuthorizationProfiles()
	heads := make(map[iamv1.ProductID]iamv1.AuthorizationProfile, len(current)+len(additionalCurrent))
	additionalHeads := make(map[iamv1.ProductID]iamv1.AuthorizationProfile, len(additionalCurrent))
	for _, profile := range current {
		heads[profile.Product] = profile
	}
	for _, profile := range additionalCurrent {
		if !supportedAdditionalAuthorizationProfile(profile) {
			return nil, nil, errors.New("invalid additional current authorization profile")
		}
		if _, duplicate := heads[profile.Product]; duplicate {
			return nil, nil, errors.New("duplicate current authorization profile product")
		}
		heads[profile.Product] = iamv1.CloneAuthorizationProfile(profile)
		additionalHeads[profile.Product] = iamv1.CloneAuthorizationProfile(profile)
		current = append(current, iamv1.CloneAuthorizationProfile(profile))
	}
	if len(current) == 0 || len(current) > iamv1.MaxAuthorizationProfileRegistryItems {
		return nil, nil, errors.New("invalid current authorization profile registry size")
	}
	type archiveKey struct {
		product  iamv1.ProductID
		revision uint64
	}
	archive := make(map[archiveKey]struct{}, len(current)+len(historical)+len(additionalHistorical))
	for _, profile := range current {
		archive[archiveKey{profile.Product, profile.Revision}] = struct{}{}
	}
	for _, profile := range historical {
		archive[archiveKey{profile.Product, profile.Revision}] = struct{}{}
	}
	for _, profile := range additionalHistorical {
		head, known := additionalHeads[profile.Product]
		key := archiveKey{profile.Product, profile.Revision}
		if !known || !supportedAdditionalAuthorizationProfile(profile) || profile.Revision >= head.Revision ||
			profile.CallingService != head.CallingService {
			return nil, nil, errors.New("invalid additional historical authorization profile")
		}
		if _, duplicate := archive[key]; duplicate {
			return nil, nil, errors.New("duplicate historical authorization profile revision")
		}
		archive[key] = struct{}{}
		historical = append(historical, iamv1.CloneAuthorizationProfile(profile))
	}
	if len(historical)+len(current) > iamv1.MaxAuthorizationProfileArchiveItems {
		return nil, nil, errors.New("invalid authorization profile archive size")
	}
	slices.SortFunc(current, func(left, right iamv1.AuthorizationProfile) int { return cmp.Compare(left.Product, right.Product) })
	slices.SortFunc(historical, func(left, right iamv1.AuthorizationProfile) int {
		if order := cmp.Compare(left.Product, right.Product); order != 0 {
			return order
		}
		return cmp.Compare(left.Revision, right.Revision)
	})
	return current, historical, nil
}

// The first external-product slice is deliberately tenant-only. Installation
// and probe scopes need their own release/admission and response-schema slice;
// accepting them here would turn a syntactic Profile into unsupported platform
// authority. Calling services must already exist in the sealed bootstrap.
func supportedAdditionalAuthorizationProfile(profile iamv1.AuthorizationProfile) bool {
	return iamv1.CheckTenantProductAuthorizationProfile(profile) == nil
}

func serviceRoleTemplateSeeds(additional []iamv1.ServiceRoleTemplate) (string, int, error) {
	type seed struct {
		ID            iamv1.ServiceRoleTemplateID     `json:"id"`
		Version       uint64                          `json:"version"`
		CanonicalSpec string                          `json:"canonicalSpec"`
		ContentDigest string                          `json:"contentDigest"`
		Status        iamv1.ServiceRoleTemplateStatus `json:"status"`
		RetainedOnly  bool                            `json:"retainedOnly"`
	}
	templates, err := authority.BuiltInServiceRoleTemplateArchive()
	if err != nil {
		return "", 0, errors.New("invalid service role template registration set")
	}
	type templateKey struct {
		id      iamv1.ServiceRoleTemplateID
		version uint64
	}
	heads, err := authority.BuiltInServiceRoleTemplates()
	if err != nil {
		return "", 0, err
	}
	retained := make(map[templateKey]bool, len(templates))
	for _, template := range templates {
		retained[templateKey{template.ID, template.Version}] = true
	}
	for _, head := range heads {
		delete(retained, templateKey{head.ID, head.Version})
	}
	for _, template := range additional {
		if iamv1.ValidateServiceRoleTemplate(template) != nil {
			return "", 0, errors.New("invalid additional service role template registration")
		}
		templates = append(templates, template)
	}
	// Historical built-in assertions never occupy a directory slot. Only
	// trusted built-in history may exceed the public directory bound.
	if len(additional) > iamv1.MaxProductServiceRoleTemplates ||
		len(templates)-len(retained) > iamv1.MaxServiceRoleTemplateListItems {
		return "", 0, errors.New("invalid service role template registration set")
	}
	slices.SortFunc(templates, func(left, right iamv1.ServiceRoleTemplate) int {
		if order := cmp.Compare(left.ID, right.ID); order != 0 {
			return order
		}
		return cmp.Compare(left.Version, right.Version)
	})
	seeds := make([]seed, 0, len(templates))
	var previous templateKey
	for index, template := range templates {
		key := templateKey{template.ID, template.Version}
		if index > 0 && key == previous {
			return "", 0, errors.New("duplicate service role template registration")
		}
		canonical, digest, err := iamv1.CanonicalizeServiceRoleTemplateSpec(template.Spec)
		if err != nil || digest != template.ContentDigest {
			return "", 0, errors.New("invalid service role template registration")
		}
		seeds = append(seeds, seed{template.ID, template.Version, canonical, digest, template.Status, retained[key]})
		previous = key
	}
	encoded, err := json.Marshal(seeds)
	return string(encoded), len(seeds), err
}

// Adjacent objects repeat across retained revisions. Intern exact byte strings
// at this delimiter, even inside nested arrays. Do not parse and re-marshal
// canonical JSON through jsonb, which changes key order and signed bytes.
const profileSeparator = "},{"

// Both apply and standalone verification reconstruct the original text. Only
// the release owns the dictionary and indices, never an entry from the DB.
func registeredProfiles(input string) string {
	return `(SELECT jsonb_build_object('heads', seeds->'heads', 'archive',
        (SELECT jsonb_agg((entry-'parts') || jsonb_build_object('canonicalDocument',
            (SELECT string_agg((seeds->'dictionary')->>(part::int), '` + profileSeparator + `' ORDER BY pos)
               FROM jsonb_array_elements_text(entry->'parts') WITH ORDINALITY AS parts(part,pos))))
           FROM jsonb_array_elements(seeds->'archive') AS entries(entry)))
        FROM (VALUES (` + input + `)) AS catalog(seeds))`
}

// Archive insertion and current selection are distinct release decisions.
// Required historical declarations are archived without becoming current.
// Never infer heads from archive order or reinterpret a stored compilation.
func authorizationProfileSeeds(profiles, historical []iamv1.AuthorizationProfile) (string, error) {
	type registration struct {
		iamv1.AuthorizationProfileReference
		Parts []int `json:"parts"`
	}
	seeds := struct {
		Dictionary []string                              `json:"dictionary"`
		Archive    []registration                        `json:"archive"`
		Heads      []iamv1.AuthorizationProfileReference `json:"heads"`
	}{}
	if len(profiles) == 0 || len(profiles) > iamv1.MaxAuthorizationProfileRegistryItems {
		return "", errors.New("invalid IAM profile registration set")
	}
	dictionary := make(map[string]int)
	for i, profile := range slices.Concat(profiles, historical) {
		canonical, digest, err := iamv1.CanonicalizeAuthorizationProfile(profile)
		if err != nil {
			return "", err
		}
		reference := iamv1.AuthorizationProfileReference{Product: profile.Product, Revision: profile.Revision, ContentDigest: digest}
		seed := registration{AuthorizationProfileReference: reference}
		for part := range strings.SplitSeq(canonical, profileSeparator) {
			index, ok := dictionary[part]
			if !ok {
				index = len(seeds.Dictionary)
				dictionary[part] = index
				seeds.Dictionary = append(seeds.Dictionary, part)
			}
			seed.Parts = append(seed.Parts, index)
		}
		seeds.Archive = append(seeds.Archive, seed)
		if i < len(profiles) {
			seeds.Heads = append(seeds.Heads, reference)
		}
	}
	encoded, err := json.Marshal(seeds)
	if err != nil || int64(len(encoded)) > maxAuthorizationProfileSeedBytes {
		return "", errors.New("IAM profile registration seed exceeds its release budget")
	}
	return string(encoded), nil
}

const policyCutoverPreflight = `SET LOCAL ROLE matrix_iam_owner;
DO $policy_preflight$
DECLARE target record; table_name text;
BEGIN
    IF to_regclass('iam.role_bindings') IS NOT NULL THEN
        IF to_regclass('iam.policy_attachments') IS NOT NULL THEN
            RAISE EXCEPTION USING ERRCODE='23514', MESSAGE='IAM has conflicting old and new permission authorities';
        END IF;
        LOCK TABLE iam.role_bindings IN ACCESS EXCLUSIVE MODE;
    END IF;
    IF to_regclass('iam.policy_versions') IS NOT NULL AND NOT EXISTS(
        SELECT 1 FROM pg_catalog.pg_attribute WHERE attrelid=to_regclass('iam.policy_versions')
          AND attname='contract_version' AND NOT attisdropped) THEN
        -- This qualification precedes every legacy marker and new seed. Do not
        -- transform existing Root Deny/conditional attachments into a lockout.
        LOCK TABLE iam.accounts,iam.principals,iam.account_roots,iam.policies,iam.policy_versions,iam.policy_attachments IN ACCESS EXCLUSIVE MODE;
        FOREACH table_name IN ARRAY ARRAY['accounts','principals','account_roots','policies','policy_versions','policy_attachments'] LOOP
            EXECUTE format('ALTER TABLE iam.%I NO FORCE ROW LEVEL SECURITY',table_name);
        END LOOP;
        IF to_regclass('iam.group_memberships') IS NOT NULL THEN
            LOCK TABLE iam.groups,iam.group_memberships IN ACCESS EXCLUSIVE MODE;
            ALTER TABLE iam.groups NO FORCE ROW LEVEL SECURITY;
            ALTER TABLE iam.group_memberships NO FORCE ROW LEVEL SECURITY;
        END IF;
        IF EXISTS(SELECT 1 FROM iam.bootstrap_receipts receipt WHERE receipt.singleton AND NOT EXISTS(
            SELECT 1 FROM iam.account_roots root WHERE root.account_id=receipt.organization_id
              AND root.principal_id=receipt.administrator_principal_id)) THEN
            RAISE EXCEPTION USING ERRCODE='23514', MESSAGE='IAM policy cutover bootstrap Root differs';
        END IF;
        FOR target IN SELECT account.id,root.principal_id FROM iam.accounts account
            LEFT JOIN iam.account_roots root ON root.account_id=account.id LOOP
            IF target.principal_id IS NULL OR NOT EXISTS(SELECT 1 FROM iam.principals p
                WHERE p.tenant_id=target.id AND p.id=target.principal_id AND p.principal_type='USER'
                  AND p.status='ACTIVE' AND p.deleted_at IS NULL) OR NOT EXISTS(
                SELECT 1 FROM iam.policy_attachments attachment JOIN iam.policies policy ON policy.id=attachment.policy_id
                  JOIN iam.policy_versions version ON version.policy_id=policy.id AND version.id=policy.default_version_id
                WHERE attachment.tenant_id=target.id AND attachment.target_kind='USER' AND attachment.target_id=target.principal_id
                  AND attachment.revoked_at IS NULL AND policy.id='system.account-administrator' AND policy.management='SYSTEM'
                  AND policy.status='ACTIVE' AND policy.authority_scope='TENANT' AND version.retired_at IS NULL
                  AND version.id='version-2202a829e32905bb3d522996f01b4b5141430a25d0733fa1c75ad620deb24273'
                  AND version.content_digest='sha256:2202a829e32905bb3d522996f01b4b5141430a25d0733fa1c75ad620deb24273') THEN
                RAISE EXCEPTION USING ERRCODE='23514', MESSAGE='IAM policy cutover Root management is unsupported';
            END IF;
            IF EXISTS(SELECT 1 FROM iam.policy_attachments attachment JOIN iam.policies policy ON policy.id=attachment.policy_id
                WHERE attachment.tenant_id=target.id AND attachment.target_kind='USER' AND attachment.target_id=target.principal_id
                  AND attachment.revoked_at IS NULL AND policy.management='CUSTOMER') THEN
                RAISE EXCEPTION USING ERRCODE='23514', MESSAGE='IAM policy cutover requires prior Root attachment removal';
            END IF;
            IF to_regclass('iam.group_memberships') IS NOT NULL THEN
              IF EXISTS(
                SELECT 1 FROM iam.group_memberships membership JOIN iam.groups group_subject
                  ON group_subject.tenant_id=membership.tenant_id AND group_subject.id=membership.group_id AND group_subject.deleted_at IS NULL
                JOIN iam.policy_attachments attachment ON attachment.tenant_id=membership.tenant_id
                  AND attachment.target_kind='GROUP' AND attachment.target_id=membership.group_id AND attachment.revoked_at IS NULL
                JOIN iam.policies policy ON policy.id=attachment.policy_id AND policy.management='CUSTOMER'
                WHERE membership.tenant_id=target.id AND membership.user_id=target.principal_id AND membership.removed_at IS NULL) THEN
                RAISE EXCEPTION USING ERRCODE='23514', MESSAGE='IAM policy cutover requires prior Root group attachment removal';
              END IF;
            END IF;
        END LOOP;
        FOREACH table_name IN ARRAY ARRAY['accounts','principals','account_roots','policies','policy_versions','policy_attachments'] LOOP
            EXECUTE format('ALTER TABLE iam.%I FORCE ROW LEVEL SECURITY',table_name);
        END LOOP;
        IF to_regclass('iam.group_memberships') IS NOT NULL THEN
            ALTER TABLE iam.groups FORCE ROW LEVEL SECURITY;
            ALTER TABLE iam.group_memberships FORCE ROW LEVEL SECURITY;
        END IF;
    END IF;
END $policy_preflight$;`

func systemPolicySQL(additional []iamv1.ProductServiceRolePolicy) (string, error) {
	type seed struct {
		LegacyRole        string                   `json:"legacyRole"`
		PolicyID          iamv1.PolicyID           `json:"policyId"`
		DisplayName       string                   `json:"displayName"`
		VersionID         iamv1.PolicyVersionID    `json:"versionId"`
		Scope             iamv1.AuthorityScope     `json:"scope"`
		Document          json.RawMessage          `json:"document"`
		CanonicalDocument string                   `json:"canonicalDocument"`
		ContentDigest     string                   `json:"contentDigest"`
		Compilation       *iamv1.PolicyCompilation `json:"compilation"`
	}
	seeds := []seed{
		{LegacyRole: "ORGANIZATION_ADMIN", PolicyID: iamv1.SystemPolicyAccountAdministrator, DisplayName: "AccountAdministrator"},
		{LegacyRole: "PLATFORM_OPERATOR", PolicyID: iamv1.SystemPolicyPlatformOperator, DisplayName: "PlatformOperator"},
		{LegacyRole: "PAAS_DEVELOPER", PolicyID: iamv1.SystemPolicyPaaSDeveloper, DisplayName: "PaaSDeveloper"},
		{LegacyRole: "PAAS_VIEWER", PolicyID: iamv1.SystemPolicyPaaSViewer, DisplayName: "PaaSViewer"},
		{LegacyRole: "AUDIT_READER", PolicyID: iamv1.SystemPolicyAuditReader, DisplayName: "AuditReader"},
		{LegacyRole: "INSTALLATION_VERIFIER", PolicyID: iamv1.SystemPolicyInstallationVerifier, DisplayName: "InstallationVerifier"},
		{PolicyID: iamv1.SystemPolicyPaaSDeploymentDeliveryObserver, DisplayName: "PaaSDeploymentDeliveryObserver"},
		{PolicyID: iamv1.SystemPolicyPaaSDeploymentDeliveryRollback, DisplayName: "PaaSDeploymentDeliveryRollback"},
		{PolicyID: iamv1.SystemPolicyPaaSDeploymentDeliveryRelease, DisplayName: "PaaSDeploymentDeliveryRelease"},
		{PolicyID: iamv1.SystemPolicyDevOpsRouteBuildClaim, DisplayName: "DevOpsRouteBuildClaim"},
		{PolicyID: iamv1.SystemPolicyDevOpsRouteBuildReceipt, DisplayName: "DevOpsRouteBuildReceipt"},
		{PolicyID: iamv1.SystemPolicyDevOpsRoutePublicationRead, DisplayName: "DevOpsRoutePublicationRead"},
		{PolicyID: iamv1.SystemPolicyDevOpsRoutePublicationWrite, DisplayName: "DevOpsRoutePublicationWrite"},
		{PolicyID: iamv1.SystemPolicyDevOpsRouteHostingObserver, DisplayName: "DevOpsRouteHostingObserver"},
		{PolicyID: iamv1.SystemPolicyDevOpsRouteHostingRollback, DisplayName: "DevOpsRouteHostingRollback"},
		{PolicyID: iamv1.SystemPolicyDevOpsRouteHostingRelease, DisplayName: "DevOpsRouteHostingRelease"},
		{PolicyID: iamv1.SystemPolicyDevOpsRouteHeartbeat, DisplayName: "DevOpsRouteHeartbeat"},
		{PolicyID: iamv1.SystemPolicyDevOpsRouteObserver, DisplayName: "DevOpsRouteObserver"},
		{PolicyID: iamv1.SystemPolicyDevOpsPoolClaim, DisplayName: "DevOpsPoolClaim"},
		{PolicyID: iamv1.SystemPolicyDevOpsPoolReceipt, DisplayName: "DevOpsPoolReceipt"},
		{PolicyID: iamv1.SystemPolicyDevOpsPoolHeartbeat, DisplayName: "DevOpsPoolHeartbeat"},
		{PolicyID: iamv1.SystemPolicyDevOpsPoolObserver, DisplayName: "DevOpsPoolObserver"},
		{PolicyID: iamv1.SystemPolicyManagedServiceInstallationReader, DisplayName: "ManagedServiceInstallationReader"},
		{PolicyID: iamv1.SystemPolicyGroupReader, DisplayName: "GroupReader"},
		{PolicyID: iamv1.SystemPolicyEnterpriseAdministrator, DisplayName: "EnterpriseAdministrator"},
		{PolicyID: iamv1.SystemPolicyServiceRoleAdministrator, DisplayName: "ServiceRoleAdministrator"},
		{PolicyID: iamv1.SystemPolicyServiceActivationAdministrator, DisplayName: "ServiceActivationAdministrator"},
	}
	for index := range seeds {
		version, err := authority.SystemPolicyVersion(seeds[index].PolicyID)
		if err != nil {
			return "", err
		}
		canonical, digest, err := iamv1.CanonicalizePolicyCompilation(version.Document, *version.Compilation, iamv1.AllAuthorizationProfiles())
		if err != nil {
			return "", err
		}
		seeds[index].VersionID, seeds[index].Scope = version.ID, version.Document.Scope
		var content struct {
			Document json.RawMessage `json:"document"`
		}
		if err := json.Unmarshal([]byte(canonical), &content); err != nil {
			return "", err
		}
		seeds[index].Document, seeds[index].CanonicalDocument, seeds[index].ContentDigest = content.Document, canonical, digest
		seeds[index].Compilation = version.Compilation
	}
	for _, published := range additional {
		version := published.Version
		canonical, err := iamv1.CanonicalizePolicyVersion(version)
		if err != nil || version.ContractVersion != iamv1.PolicyVersionCompiledContract ||
			version.Compilation == nil || version.Document.Scope != iamv1.AuthorityScopeTenant {
			return "", errors.New("invalid product service role policy")
		}
		var content struct {
			Document json.RawMessage `json:"document"`
		}
		if err := json.Unmarshal([]byte(canonical), &content); err != nil {
			return "", errors.New("invalid product service role policy")
		}
		seeds = append(seeds, seed{PolicyID: version.PolicyID, DisplayName: published.DisplayName,
			VersionID: version.ID, Scope: version.Document.Scope, Document: content.Document,
			CanonicalDocument: canonical, ContentDigest: version.ContentDigest, Compilation: version.Compilation})
	}
	slices.SortFunc(seeds, func(left, right seed) int { return cmp.Compare(left.PolicyID, right.PolicyID) })
	encoded, err := json.Marshal(seeds)
	if err != nil {
		return "", err
	}
	return strings.Replace(policyUpSQL, "__POLICY_SEED_DOCUMENT__", "'"+strings.ReplaceAll(string(encoded), "'", "''")+"'::jsonb", 1), nil
}
