"use client";

import { useEffect, useId, useLayoutEffect, useRef, useState } from "react";
import { useMessages, useTranslations, type Messages } from "next-intl";
import { Plus } from "lucide-react";
import { Alert, ContentLoader, ContentPage, FormField, Table, TablePagination, TableSkeleton, EmptyState, Badge, Button, Card, Input, LoadingNotice, Typography, PageSkeleton, Tabs, useContentPageRecheck, type PageCommandsHandle } from "@ui/xiak";
import { useAccountAccess, useAccountCapabilities } from "../application/AccountAccessProvider";
import { defaultAccountSettingsSection, type AccountAccessView, type AccountSettingsSection } from "../domain/accounts";
import type { AccountAccessScene } from "../scenes/accountAccessScene";
import { AccountIdentifier, AccountOverview } from "./AccountOverview";
import { AccountUserDirectory, useUserVisit } from "./AccountUserDirectory";
import { CreateTenantWorkspace } from "./AccountUserDialogs";
import { CreateUserWizard } from "./CreateUserWizard";
import { AccessGroups } from "./AccessGroups";
import { AccountLiveGroups, LiveGroupDirectory, useGroupVisit } from "./AccountLiveGroups";
import { GroupCreationWizard } from "./GroupCreationWizard";
import { AccessPolicies } from "./AccessPolicies";
import { PolicyAuthoringWizard } from "./PolicyAuthoringWizard";
import { policyCreationMethod, type PolicyCreationMethod } from "./PolicyCreationMethods";
import { PolicyConfigurationReview } from "./PolicyConfigurationReview";
import { CurrentAccessDiagnosisPreview } from "./CurrentAccessDiagnosisPreview";
import { AccessAnalysisPreview, SecurityReportDirectoryPreview } from "./AccessReports";
import { AccessRoles } from "./AccessRoles";
import { RoleCreationWizard } from "./RoleCreationWizard";
import { AccessFederationWorkspace } from "./AccessIdentity";
import { AccessCredentials } from "./AccessCredentials";
import { LiveAccessCredentials } from "./LiveAccessCredentials";
import { AccessSecuritySettings } from "./AccessSecuritySettings";
import { AccessCollaborationBoundaries } from "./AccessCollaborationBoundaries";
import { AccountPolicyDirectory, usePolicyVisit } from "./AccountPolicyDirectory";
import { LivePolicyCreationWizard } from "./LivePolicyCreationWizard";
import { AccountTenantWorkspace } from "./AccountTenantWorkspace";
import { LiveAccountTenants, useTenantSearch, useTenantVisit } from "./LiveAccountTenants";
import { AccountLifecycleRecoveryNotice } from "./AccountLifecycleRecoveryNotice";
import { OrganizationGovernancePreview } from "./OrganizationGovernancePreview";
import { OwnSessionsPage } from "./OwnSessionsPage";
import { LivePersonalSecuritySettings } from "./LivePersonalSecuritySettings";
import { LiveAccountSecuritySettings } from "./LiveAccountSecuritySettings";
import { RoleSelfServicePreview } from "./RoleSelfServicePreview";
import { LiveRoleSelfService } from "./LiveRoleSelfService";
import { useRoleSession } from "../application/RoleSessionProvider";
import { useSession } from "../application/SessionProvider";
import { AccountLiveRoles, AccountLiveRolesWorkspace, useRoleVisit } from "./AccountLiveRoles";
import { LiveRoleCreationWizard } from "./LiveRoleCreationWizard";
import { AccessAnalysisClientLoading, LiveAccessAnalysis } from "./LiveAccessAnalysis";
import { LiveSecurityReport } from "./LiveSecurityReport";
import { ServiceAuthorizationPreview } from "./ServiceAuthorizationPreview";
import { AccountServiceAuthorizations } from "./AccountServiceAuthorizations";
import { AuthorizationProfilePublishingWorkspace } from "./AccountAuthorizationProfileCatalog";
import { LiveUserDeletionUnknownView, type AccountUserDetailTab } from "./AccountUserWorkspace";
import styles from "./AccountAccessRenderer.module.css";
import { AccountDirectoryReadFailure, useAccountDirectoryPagination } from "./AccountReadBoundary";

const aliasPattern = "[a-z][a-z0-9\\-]{1,61}[a-z0-9]";
const accountSignInSettingsId = "account-sign-in-settings";

function UserSettings({ scene }: { scene: AccountAccessScene }) {
  const t = useTranslations("AccountAccess");
  const access = useAccountAccess();
  const aliasId = useId();
  const [alias, setAlias] = useState(scene.loginAlias ?? "");
  return <Card variant="plain">
    <Card.Header><div><Typography.Title as="h2" id={accountSignInSettingsId} level={3} tabIndex={-1}>{t("alias")}</Typography.Title><Typography.Text tone="muted">{t("aliasSubtitle")}</Typography.Text></div><Badge status={scene.loginAlias ? "success" : "neutral"}>{scene.loginAlias ? t("aliasSet") : t("aliasUnset")}</Badge></Card.Header>
    <Card.Body stacked>
      <p className={styles.note}>{t("aliasHint")}</p>
      <Card.Facts layout="summary">
        <div><dt>{t("accountId")}</dt><dd><AccountIdentifier label={t("accountId")} value={scene.accountId} /></dd></div>
        <div><dt>{t("primaryLogin")}</dt><dd>{scene.rootLoginName}</dd></div>
        <div><dt>{t("idLogin")}</dt><dd><AccountIdentifier label={t("idLogin")} value={`username@${scene.accountId}`} /></dd></div>
        <div><dt>{t("aliasLogin")}</dt><dd>{scene.loginAlias ? <AccountIdentifier label={t("aliasLogin")} value={`username@${scene.loginAlias}`} /> : t("aliasPending")}</dd></div>
      </Card.Facts>
      {scene.canSetAlias ? <form className={styles.aliasForm} onSubmit={async (event) => { event.preventDefault(); await access.execute({ kind: "set-alias", alias: alias.trim(), resourceVersion: scene.accountVersion }); }}>
        <FormField id={aliasId} label={t("alias")} hint={t("aliasRule")}><Input id={aliasId} aria-describedby={`${aliasId}-hint`} autoComplete="off" maxLength={63} minLength={3} onChange={(event) => setAlias(event.target.value)} pattern={aliasPattern} placeholder={t("aliasPlaceholder")} required value={alias} /></FormField>
        <p className={styles.note}>{t("aliasChangeHint")}</p>
        <div><Button disabled={access.busy || access.loading || !alias.trim() || alias.trim() === scene.loginAlias} type="submit">{access.busy ? t("saving") : t("saveAlias")}</Button></div>
      </form> : <p className={styles.note}>{t("aliasAdminHint")}</p>}
    </Card.Body>
  </Card>;
}

function TenantDirectory({ scene }: { scene: AccountAccessScene }) {
  const t = useTranslations("AccountAccess");
  const w = useTranslations("IamWorkspace");
  const collection = useTranslations("Collection");
  const access = useAccountAccess();
  const [creating, setCreating] = useState(false);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [section, setSection] = useState<"accounts" | "governance">("accounts");
  const pager = useAccountDirectoryPagination(scene.nextAccountPage, access.accountsPage);
  const filter = useTenantSearch(() => {
    if (pager.index > 0) access.accountsPage("");
    pager.restart();
  });
  const tenants = scene.accounts.filter(filter.matches);
  const pagination = pager.paginate(tenants);
  const createActionFocus = useRef<PageCommandsHandle>(null);
  const accountTriggers = useRef(new Map<string, HTMLButtonElement>());
  const returnToAccount = useRef<string | null>(null);
  useLayoutEffect(() => {
    if (selectedId || !returnToAccount.current) return;
    accountTriggers.current.get(returnToAccount.current)?.focus({ preventScroll: true });
    returnToAccount.current = null;
  }, [selectedId]);
  const previousCreating = useRef(false);
  const selected = scene.accounts.find((account) => account.id === selectedId);
  useLayoutEffect(() => {
    const wasCreating = previousCreating.current;
    previousCreating.current = creating;
    if (wasCreating && !creating) createActionFocus.current?.focus("create");
  }, [creating]);
  if (selected) return <AccountTenantWorkspace account={selected} key={`${selected.id}:${selected.resourceVersion}`} onBack={() => { returnToAccount.current = selected.id; setSelectedId(null); }} />;
  if (creating) return <CreateTenantWorkspace onClose={() => setCreating(false)} onCreated={() => setCreating(false)}
    busy={access.busy} disabled={access.loading || !scene.canCreateAccounts}
    onCreate={input => access.execute({ kind: "create-account", ...input })}
    feedback={access.error ? <Alert status="danger" tabIndex={-1}>{t(`errors.${access.error}`)}</Alert> : null} />;
  return <Tabs.Root value={section} onValueChange={(value) => setSection(value as typeof section)}>
    <Tabs.List aria-label={t("tenantManagementSections")}>
      <Tabs.Trigger value="accounts">{t("tenantAccounts")}</Tabs.Trigger>
      <Tabs.Trigger value="governance">{t("organizationGovernance.tab")}</Tabs.Trigger>
    </Tabs.List>
    <Tabs.Content value="accounts"><div className={styles.stack}>
      <ContentPage.Heading title={t("tenantAccounts")} scrollKey="tenant-directory" actions={scene.canCreateAccounts ? <ContentPage.Commands label={collection("pageActions")} focusRef={createActionFocus} primaryBusy={access.loading} primary={{ id: "create", label: t("openTenant"), icon: <Plus aria-hidden="true" />, disabled: access.busy, onSelect: () => { setCreating(true); setSelectedId(null); } }} /> : undefined} />
      {scene.directoryFailures?.accounts ? <AccountDirectoryReadFailure kind="accounts" /> :
        <ContentPage.Directory search={filter.search}>
          <Table compact={["main", "detail", "detail", "status"]} aria-label={t("tenantTable")} mobileLayout="stack"
            empty={!tenants.length && (filter.active ? filter.empty(pagination.controls.next) : <EmptyState title={t("noTenants")} />)}>
            <Table.Head labels={[t("tenant"), t("primaryLogin"), t("alias"), t("status")]} />
            <tbody>{pagination.rows.map((account) => <Table.Row key={account.id}><td data-label={t("tenant")}><Table.PrimaryAction ref={(node) => { if (node) accountTriggers.current.set(account.id, node); else accountTriggers.current.delete(account.id); }} onClick={() => { setSelectedId(account.id); setCreating(false); }}>{account.name}</Table.PrimaryAction><small>{account.id}</small></td><td data-label={t("primaryLogin")}>{account.rootLoginName}</td><td data-label={t("alias")}>{account.loginAlias ?? t("aliasUnset")}</td><td data-label={t("status")}><Badge status={account.enabled ? "success" : "neutral"}>{t(account.enabled ? "tenantActive" : "tenantDisabled")}</Badge></td></Table.Row>)}</tbody>
          </Table>
          <Table.Footer note={t("tenantScopeHint")}><TablePagination {...pagination.controls} disabled={access.busy || access.loading}
            labels={{ summary: w("cursorPage", { page: pagination.page }), pageSize: w("pageSize"),
              previous: w("previous"), next: t("nextPage") }} /></Table.Footer>
        </ContentPage.Directory>}
    </div></Tabs.Content>
    <Tabs.Content value="governance"><OrganizationGovernancePreview /></Tabs.Content>
  </Tabs.Root>;
}

type AccountAccessRendererProps = { prepareCreate?: boolean; affiliation?(id: string): React.ReactNode; createAccount?: boolean; view?: AccountAccessView; entityId?: string; policyMethod?: string; userTab?: AccountUserDetailTab; settingsSection?: AccountSettingsSection; onSettingsSectionChange?(section: AccountSettingsSection): void; onNavigate(view: AccountAccessView, id?: string, method?: PolicyCreationMethod, userTab?: AccountUserDetailTab): void };

// These two workspaces have a command row with a title distinct from the
// navigation label. Its presence does not depend on the caller's grants.
export function hasAccountCommandHeading(view?: string) {
  return view === "security-reports" || view === "role-access";
}

// Static route labels are available before session recovery. Never use an
// unverified entity ID as a display name while waiting for the directory.
export function accountAccessTitle(view: AccountAccessView, messages: Messages) {
  const { AccountAccess: account, IamWorkspace: workspace } = messages;
  return ({
    overview: messages.ConsoleScope.accessHome,
    users: account.usersTitle,
    tenants: account.tenantAccounts,
    settings: account.settings,
    groups: workspace.groups,
    policies: workspace.policies,
    roles: workspace.roles,
    "service-authorizations": messages.RoleWorkspace.serviceAuthorization,
    "policy-configuration": workspace.policyConfigurationReview,
    "access-diagnosis": workspace.currentAccessDiagnosis,
    "access-analysis": workspace.accessAnalysis.title,
    "security-reports": workspace.securityReportLive.title,
    "authorization-profiles": messages.AuthorizationProfilePublishingPreview.workspaceTitle,
    providers: workspace.providers,
    federations: workspace.federations,
    keys: workspace.keys,
    "user-sso": workspace.userSso,
    "create-user": account.createUserTitle,
    "create-group": workspace.createGroup,
    "create-policy": workspace.createPolicy,
    "policy-language": workspace.policyLanguagePreview,
    "create-role": workspace.createRole,
    sessions: messages.OwnSessions.title,
    "role-access": messages.RoleSelfServiceLive.title
  } satisfies Record<AccountAccessView, string>)[view];
}

function AccountAccessInitialLoading({ entityId, view, prepareCreate }: { entityId?: string; view: AccountAccessView; prepareCreate?: boolean }) {
  const collection = useTranslations("Collection");
  const t = useTranslations("AccountAccess");
  const title = accountAccessTitle(view, useMessages());
  const w = useTranslations("IamWorkspace");
  const role = useTranslations("RoleWorkspace");
  const group = useTranslations("GroupWorkspace");
  const policy = useTranslations("AccountPolicyDirectory");
  const create = prepareCreate && (view === "tenants" ? t("openTenant") : view === "groups" ? w("createGroup")
    : view === "roles" ? w("createRole") : view === "policies" ? policy("createPolicy") : undefined);
  const directory = view === "tenants" ? {
    compact: ["main", "detail", "detail", "status"] as const,
    headers: [t("tenant"), t("primaryLogin"), t("alias"), t("status")], cells: ["identity", "text", "text", "status"] as const
  } : view === "roles" ? {
    compact: ["main", "status", "detail", "detail"] as const,
    headers: [w("name"), w("state"), role("maximumSession"), role("updated")], cells: ["identity", "status", "number", "date"] as const
  } : view === "groups" ? {
    compact: ["main", "value", "detail"] as const,
    headers: [w("name"), group("directPolicies"), w("created")], cells: ["identity", "number", "date"] as const
  } : view === "policies" ? {
    compact: ["main", "detail", "summary", "status", "detail"] as const,
    headers: [policy("policy"), policy("management"), policy("scope"), policy("status"), policy("updated")],
    cells: ["text", "text", "text", "status", "date"] as const
  } : null;

  return <div className={styles.stack}>
    {!entityId && !view.startsWith("create-") && view !== "policy-language" && view !== "settings" &&
      <ContentPage.Heading title={title} scrollKey={`loading:${view}`}
        refresh={view === "tenants" ? { label: collection("refresh"), loading: true } : undefined}
        actions={create && <ContentPage.Commands label={collection("pageActions")} preparingPrimary={{ label: create, icon: <Plus aria-hidden="true" /> }} />} />}
    {entityId ? <Card.Loading label={t("loading")} /> : directory
      ? <TableSkeleton compact={directory.compact} header={view !== "tenants"} label={t("loading")} rows={5} columns={directory.cells} labels={directory.headers} />
      : view === "overview" ? <PageSkeleton label={t("loading")} layout="dashboard" /> : <ContentLoader label={t("loading")} />}
  </div>;
}

export function AccountAccessRenderer(props: AccountAccessRendererProps) {
  const roleSession = useRoleSession();
  const capabilities = useAccountCapabilities();
  const t = useTranslations("AccountAccess");
  const w = useTranslations("IamWorkspace");
  if (roleSession.mode !== "USER" || props.view === "role-access") {
    if (roleSession.supported) return <LiveRoleSelfService />;
    if (capabilities.hasPreviewWorkspace) return <RoleSelfServicePreview />;
    return <><ContentPage.Heading title={t("roleAccessTitle")} scrollKey="role-access-unavailable" />
      <EmptyState title={w("notConnected")} description={w("notConnectedHint")} /></>;
  }
  if (props.view === "sessions") return <OwnSessionsPage />;
  return <ManagedAccountAccessRenderer {...props} />;
}

function ManagedAccountAccessRenderer({ view = "overview", prepareCreate, affiliation, createAccount, entityId, policyMethod, userTab, settingsSection = defaultAccountSettingsSection, onSettingsSectionChange, onNavigate }: AccountAccessRendererProps) {
  const t = useTranslations("AccountAccess");
  const w = useTranslations("IamWorkspace");
  const access = useAccountAccess();
  const session = useSession();
  const capabilities = useAccountCapabilities();
  const userVisit = useUserVisit(view === "users" && !entityId);
  const scene = access.scene ?? (view === "users" && !entityId && !userVisit.display ? access.initialUserDirectory : null);
  const workspace = access.workspace;
  // A menu destination can render before its IAM client is ready, even with a cached scene.
  const waitingForClient = view === "security-reports" && capabilities.supportsLiveSecurityReports && !access.securityReports;
  const showPageLoading = scene ? waitingForClient : access.loading;
  useContentPageRecheck(!!access.scene && access.loading && access.authorityPending && !entityId &&
    ["users", "policies", "groups", "roles"].includes(view));
  const unknownReset = access.passwordResetUnknown;
  const resetLookup = access.passwordResetLookup;
  const deletionUnknowns = access.userDeletionUnknowns;
  const clearFeedback = access.clearFeedback;
  const workflow = view === "create-user" || view === "create-policy" || view === "policy-language" || view === "create-group" || view === "create-role";
  useEffect(() => { clearFeedback(); }, [view, clearFeedback]);
  const previewOnly = ["create-policy", "policy-language", "policy-configuration", "access-diagnosis", "access-analysis", "security-reports", "roles", "create-role", "service-authorizations", "providers", "user-sso", "federations", "keys", "authorization-profiles"].includes(view);
  const denied = scene && (
    (view === "users" && !entityId && !scene.canListUsers) ||
    (view === "create-user" && !scene.canCreateUsers) ||
    (view === "groups" && (workspace ? !scene.canListUsers : !entityId && !scene.canListGroups)) ||
    (view === "roles" && (workspace ? !scene.canListUsers : capabilities.supportsLiveRoles && !entityId && !scene.canListRoles)) ||
    (view === "service-authorizations" && workspace && !scene.canListUsers) ||
    (view === "create-role" && !workspace && (!access.roles || !scene.canCreateRoles)) ||
    (view === "create-group" && !(workspace ? scene.canListUsers : scene.canCreateGroups)) ||
    (view === "tenants" && !scene.canReadAccounts) ||
    (view === "policies" && !(workspace ? scene.canListUsers : entityId || scene.canViewPolicies)) ||
    (view === "create-policy" && !workspace && !scene.canCreatePolicies && !access.policyCreate?.pending) ||
    (view === "keys" && !workspace && !scene.canListOwnAccessKeys) ||
    (view === "service-authorizations" && !workspace && !access.serviceRoleTemplates && !access.serviceLinkedRoles) ||
    (previewOnly && capabilities.hasPreviewWorkspace && !scene.canListUsers)
  );
  const liveTenants = view === "tenants" && !denied && (scene || showPageLoading && !entityId && !createAccount)
    ? access.accountLifecycle : null;
  const tenantVisit = useTenantVisit(view === "tenants");
  const policyVisit = usePolicyVisit(view === "policies" && !entityId && !workspace);
  const groupVisit = useGroupVisit(view === "groups" && !entityId && !workspace);
  const roleVisit = useRoleVisit(view === "roles" && !entityId && !workspace);
  // Mount the real collection while its client is being verified, even on
  // the first visit. Its toolbar owns the actions and only its rows load.
  const pendingDirectory = !scene && showPageLoading && !access.error && !capabilities.hasPreviewWorkspace && !entityId;
  const liveGroups = view === "groups" && !entityId && !workspace && !denied && (scene && access.groups || pendingDirectory);
  const liveRoles = view === "roles" && !entityId && !workspace && !denied && (scene && access.roles || pendingDirectory);
  const livePolicies = view === "policies" && !workspace && !denied &&
    (scene || pendingDirectory);
  useLayoutEffect(() => {
    if (view === "tenants" && (denied || scene?.directoryFailures?.accounts || (!scene && access.error))) tenantVisit.forget();
    // An IAM response may revoke a sibling directory while we are away.
    const current = access.scene;
    if ((!current && access.error) || current && !current.canListGroups) groupVisit.forget();
    if ((!current && access.error) || current && !current.canListRoles) roleVisit.forget();
    if ((!current && access.error) || current && (!current.canListUsers || current.directoryFailures?.users)) userVisit.forget();
    if ((!current && access.error) || current && (!current.canViewPolicies ||
      current.directoryFailures?.tenantPolicies || current.directoryFailures?.platformPolicies)) policyVisit.forget();
  }, [access.error, access.scene, denied, groupVisit, roleVisit, policyVisit, scene, tenantVisit, userVisit, view]);
  const recoveryActive = Boolean(access.accountLifecycle?.pending || access.accountLifecycle?.recoveryError);
  const recovery = access.accountLifecycle && (view === "tenants" || recoveryActive)
    ? <AccountLifecycleRecoveryNotice client={access.accountLifecycle} key={session.sessionRevision} /> : null;
  return <section aria-label={t("title")} aria-busy={showPageLoading || access.loading || access.busy} className={styles.stack}>
    {recoveryActive && recovery}
    {access.userDeletionRecoveryError ? <Alert status="danger" role="alert">{t("userDeleteRecoveryUnavailable")}</Alert> : null}
    {deletionUnknowns.filter((intent) => view !== "users" || entityId !== intent.userId).map((intent) =>
      <LiveUserDeletionUnknownView key={`${intent.accountId}:${intent.actorPrincipalId}:${intent.userId}:${intent.commandRequestId}`} intent={intent} />)}
    {unknownReset ? <Alert status={resetLookup?.status === "confirmed" ? "success" : "warning"}><div className={styles.confirmation}>
      <strong>{t(resetLookup?.status === "confirmed" ? "resetConfirmedTitle" : "resetUnknownTitle")}</strong>
      <p>{t("resetUnknownTarget", { user: unknownReset.userQualifiedName, version: unknownReset.resourceVersion })}</p>
      <p>{resetLookup?.status === "confirmed" ? t("resetConfirmedHint", { version: resetLookup.completion.resultingResourceVersion, time: resetLookup.completion.occurredAt }) : t("resetUnknownHint")}</p>
      {resetLookup && resetLookup.status !== "confirmed" ? <p role="status">{t(`resetLookup.${resetLookup.status}`)}</p> : null}
      <p>{t("resetUnknownRequestId")} <code className={styles.resetRequestId}>{unknownReset.requestId}</code></p>
      <div className={styles.actions}>
        {resetLookup?.status !== "confirmed" ? <Button disabled={access.busy || access.loading} onClick={() => void access.lookupUnknownPasswordReset(unknownReset.requestId)} variant="secondary">{t("queryOriginalReset")}</Button> : null}
        {resetLookup?.status === "confirmed" ? <Button disabled={access.busy} onClick={() => access.acknowledgeUnknownPasswordReset(unknownReset.requestId)} variant="ghost">{t("dismissConfirmedReset")}</Button> : null}
      </div>
    </div></Alert> : null}
    {access.error && !workflow ? <Alert status="danger">{t(`errors.${access.error}`)}</Alert> : null}
    {access.success && !workflow && view !== "policies" ? <Alert status="success">{t(access.success)}</Alert> : null}
    {access.workspaceError && !workflow && view !== "policies" ? <Alert status="danger">{w(`errors.${access.workspaceError}`)}</Alert> : null}
    {showPageLoading && !liveGroups && !liveRoles && !liveTenants && !livePolicies && !createAccount && (view !== "users" || !!entityId) ? <AccountAccessInitialLoading entityId={entityId} view={view} prepareCreate={prepareCreate} /> : access.loading && !liveTenants ? <LoadingNotice label={t("loading")} /> : null}
    {view === "users" && !denied && (scene || showPageLoading && !entityId) ?
      <AccountUserDirectory prepareCreate={prepareCreate} key={workspace ? `${entityId ?? "users"}:${userTab ?? "identity"}` : entityId ?? "users"} entityId={entityId} initialDetailTab={userTab} onChangeDetailTab={(id, tab) => onNavigate("users", id, undefined, tab)} scene={scene ?? undefined} onCreate={() => onNavigate("create-user")} onOpen={onNavigate} /> :
      liveTenants ? <LiveAccountTenants accountId={entityId} backToList={() => onNavigate("tenants")} affiliation={affiliation}
        client={liveTenants} scene={scene ?? undefined} prepareCreate={prepareCreate} onCloseCreate={createAccount ? () => onNavigate("tenants") : undefined} /> :
      liveGroups ? <LiveGroupDirectory client={scene ? access.groups : null} onCreate={() => onNavigate("create-group")} onOpen={onNavigate} /> :
      liveRoles ? <AccountLiveRolesWorkspace client={scene ? access.roles : null} serviceRoleTemplates={access.serviceRoleTemplates} serviceLinkedRoles={access.serviceLinkedRoles} onCreate={() => onNavigate("create-role")} onOpen={onNavigate} revokeIntent={access.roleSessionRevokeIntent} onRevokeIntentChange={access.changeRoleSessionRevokeIntent} /> :
      livePolicies ? <AccountPolicyDirectory key={`${session.current?.session.organizationId}:${session.sessionRevision}`} scene={scene ?? undefined} entityId={entityId}
        visit={policyVisit} prepareCreate={prepareCreate} onOpen={(id) => onNavigate("policies", id)} onCreate={() => onNavigate("create-policy")} /> :
      scene && !showPageLoading ? denied ? <EmptyState title={t("accessDenied")} description={t("accessDeniedHint")} action={<Button onClick={() => onNavigate("overview")} variant="secondary">{t("backToOverview")}</Button>} /> :
      view === "overview" ? <AccountOverview scene={scene} onNavigate={onNavigate} /> :
      view === "create-user" ? <CreateUserWizard onBack={() => onNavigate("users")} /> :
      view === "tenants" ? <TenantDirectory scene={scene} /> :
      view === "settings" ? settingsSection === "sign-in" ? <UserSettings key={scene.accountVersion} scene={scene} />
        : workspace ? <AccessSecuritySettings onOpenPersonalSecurity={() => onSettingsSectionChange?.("personal-security")} section={settingsSection} workspace={workspace} />
          : settingsSection === "account-security" ? <LiveAccountSecuritySettings client={access.accountSecuritySettings} /> : <LivePersonalSecuritySettings /> :
      view === "create-policy" && !workspace && access.policyCreate ? <LivePolicyCreationWizard client={access.policyCreate}
        authorizationPending={access.loading} onBack={() => onNavigate("policies")} onDone={(id) => onNavigate("policies", id)} /> :
      view === "policy-language" && workspace ? <LivePolicyCreationWizard preview onBack={() => onNavigate("policies")} /> :
      view === "create-group" ? <GroupCreationWizard workspace={workspace ?? undefined} onBack={() => onNavigate("groups")} onDone={(id) => onNavigate("groups", id)} /> :
      view === "groups" && workspace ? <AccessGroups key={entityId ?? "groups"} entityId={entityId} workspace={workspace} scene={scene} onCreate={() => onNavigate("create-group")} onOpen={onNavigate} /> :
      view === "groups" && access.groups ? <AccountLiveGroups key={`${access.groups.accountId}:${access.groups.actorPrincipalId}:${session.sessionRevision}`} client={access.groups} entityId={entityId} scene={scene} onCreate={() => onNavigate("create-group")} onOpen={onNavigate} /> :
      view === "roles" && !workspace && access.roles ? <AccountLiveRoles key={`${access.roles.identity}:${entityId ?? "roles"}`} client={access.roles} serviceRoleTemplates={access.serviceRoleTemplates} serviceLinkedRoles={access.serviceLinkedRoles} entityId={entityId} onCreate={() => onNavigate("create-role")} onOpen={onNavigate} revokeIntent={access.roleSessionRevokeIntent} onRevokeIntentChange={access.changeRoleSessionRevokeIntent} /> :
      view === "service-authorizations" && !workspace && (access.serviceLinkedRoles || access.serviceRoleTemplates) ? <AccountServiceAuthorizations
        key={access.serviceLinkedRoles?.sessionRevision ?? access.serviceRoleTemplates?.sessionRevision}
        relations={access.serviceLinkedRoles ?? null} templates={access.serviceRoleTemplates ?? null} sessions={access.roles} /> :
      view === "create-role" && !workspace && access.roles ? <LiveRoleCreationWizard client={access.roles} scene={scene} onBack={() => onNavigate("roles")} onDone={(id) => onNavigate("roles", id)} /> :
      view === "keys" && !workspace && access.accessKeys ? <LiveAccessCredentials accountSecuritySettings={access.accountSecuritySettings} authorizationProfiles={access.authorizationProfiles} client={access.accessKeys} scene={scene} createIntent={access.accessKeyCreateIntent} mutationIntent={access.accessKeyMutationIntent} recoveryError={access.accessKeyRecoveryError}
        loadOwner={access.loadUser} userDirectory={{ busy: access.busy, loading: access.loading, readPage: access.usersPage }} onInspectPermissions={(ownerId) => onNavigate("users", ownerId, undefined, "policies")} /> :
      view === "access-diagnosis" ? <CurrentAccessDiagnosisPreview workspace={workspace ?? undefined} scene={scene} onOpen={onNavigate} /> :
      view === "access-analysis" && !workspace && access.accessAnalysis ? <LiveAccessAnalysis key={`${access.accessAnalysis.accountId}:${access.accessAnalysis.sessionRevision}`} authorizationPending={access.loading} client={access.accessAnalysis} onNavigate={onNavigate} /> :
      view === "access-analysis" && !workspace && capabilities.supportsLiveAccessAnalysis ? <AccessAnalysisClientLoading canList={scene.canListAccessAnalyzers} /> :
      view === "access-analysis" ? <AccessAnalysisPreview key={`${scene.accountId}:${session.sessionRevision}`} workspace={workspace ?? undefined} scene={scene} onNavigate={onNavigate} /> :
      view === "security-reports" && !workspace && access.securityReports ? <LiveSecurityReport key={`${access.securityReports.accountId}:${access.securityReports.sessionRevision}`} authorizationPending={access.loading} client={access.securityReports} /> :
      view === "security-reports" ? <SecurityReportDirectoryPreview key={`${scene.accountId}:${session.sessionRevision}`} workspace={workspace ?? undefined} scene={scene} currentSession={session.current?.session} /> :
      !workspace ? <EmptyState title={w("notConnected")} description={w("notConnectedHint")} /> :
      view === "create-policy" ? <PolicyAuthoringWizard method={policyCreationMethod(policyMethod)} workspace={workspace} scene={scene} doneLabel={w("finishBack")} onBack={() => onNavigate("policies")} onDone={() => onNavigate("policies")} /> :
      view === "create-role" ? <RoleCreationWizard workspace={workspace} scene={scene} onBack={() => onNavigate("roles")} onDone={(id) => onNavigate("roles", id)} /> :
      view === "policies" ? <AccessPolicies key={entityId ?? "policies"} entityId={entityId} workspace={workspace} scene={scene} onCreate={(method) => onNavigate("create-policy", undefined, method)} onOpen={onNavigate} /> :
      view === "roles" ? <AccessRoles key={entityId ?? "roles"} workspace={workspace} scene={scene} entityId={entityId} onCreate={() => onNavigate("create-role")} onOpen={onNavigate} /> :
      view === "service-authorizations" ? <ServiceAuthorizationPreview workspace={workspace} /> :
      view === "policy-configuration" ? <PolicyConfigurationReview key={entityId ?? "policy-configuration"} workspace={workspace} scene={scene} entityId={entityId} onOpen={onNavigate} /> :
      view === "authorization-profiles" ? <AuthorizationProfilePublishingWorkspace /> :
      view === "providers" ? <AccessFederationWorkspace current="role" accountId={workspace.accountId} /> :
      view === "federations" ? <AccessCollaborationBoundaries accountId={workspace.accountId} /> :
      view === "keys" ? <AccessCredentials workspace={workspace} scene={scene} onInspectPermissions={(ownerId) => onNavigate("users", ownerId, undefined, "policies")} /> :
      <AccessFederationWorkspace current="user" accountId={workspace.accountId} /> : null}
    {!recoveryActive && recovery}
  </section>;
}
