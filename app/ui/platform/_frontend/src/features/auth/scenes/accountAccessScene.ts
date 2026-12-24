import type {
  Account,
  AccountAccess,
  AccountIdentity,
  AccountPolicy,
  ActionCapability,
  CapabilityRestriction,
  DirectoryPage,
  IamAction,
  PolicyDirectory,
  GroupPolicyAttachment,
  UserAccess,
  UserPolicyAttachment
} from "../domain/accounts";

export type AccountDirectoryKind = "users" | "accounts" | "tenantPolicies" | "platformPolicies";
export type AccountDirectoryFailures = Partial<Record<AccountDirectoryKind, "unavailable">>;

export function buildAccountPolicyScene(policy: AccountPolicy) {
  return { ...policy, owner: policy.management === "SYSTEM" ? "system" as const : "tenant" as const,
    scopeKind: policy.scope === "INSTALLATION" ? "platform" as const : "tenant" as const, available: policy.status === "ACTIVE" };
}

export function findActionCapability(
  capabilities: ActionCapability[],
  action: IamAction,
  kind: ActionCapability["resource"]["kind"],
  id: string
): ActionCapability | null {
  return capabilities.find((item) => item.action === action && item.resource.kind === kind && item.resource.id === id) ?? null;
}

function credentialProtection(...reasons: Array<CapabilityRestriction | null>): "platform" | "self" | null {
  if (reasons.includes("INSTALLATION_AUTHORITY_PROTECTED")) return "platform";
  if (reasons.includes("SELF_PROTECTED")) return "self";
  return null;
}

function describeAttachment(attachment: UserPolicyAttachment | GroupPolicyAttachment, policyById: ReadonlyMap<string, AccountPolicy>) {
  const policy = policyById.get(attachment.policyId);
  return {
    ...attachment,
    label: policy?.displayName ?? attachment.policyId,
    policyStatus: policy?.status ?? null,
    policyResourceVersion: policy?.resourceVersion ?? null
  };
}

function describeIdentitySource(
  source: AccountIdentity["policySources"][number],
  policyById: ReadonlyMap<string, AccountPolicy>
) {
  return {
    ...describeAttachment(source.attachment, policyById),
    source: source.kind === "GROUP" ? "group" as const : "direct" as const,
    groupId: source.kind === "GROUP" ? source.membership.groupId : null
  };
}

export function buildAccountUserScene(
  account: Pick<Account, "id" | "loginAlias">,
  policies: readonly AccountPolicy[],
  access: UserAccess
) {
  const { user, policyAttachments, capabilities } = access;
  if (
    user.accountId !== account.id ||
    policyAttachments.some((attachment) => attachment.accountId !== account.id || attachment.target.id !== user.id)
  ) throw new Error("INVALID_IAM_TENANT");
  const policyById = new Map(policies.map((policy) => [policy.id, policy]));
  const userCapability = (action: IamAction) => findActionCapability(capabilities, action, "USER", user.id);
  const readCapability = userCapability("iam.user.read");
  const updateCapability = userCapability("iam.user.update");
  const deleteCapability = userCapability("iam.user.delete");
  const statusCapability = userCapability("iam.user.set-status");
  const resetCapability = userCapability("iam.user.reset-password");
  const tenantAttachCapability = userCapability("iam.policy-attachment.create");
  const platformAttachCapability = userCapability("iam.platform-policy-attachment.create");
  const protection = credentialProtection(
    updateCapability?.restrictionReason ?? null,
    deleteCapability?.restrictionReason ?? null,
    statusCapability?.restrictionReason ?? null,
    resetCapability?.restrictionReason ?? null
  );
  return {
    accountType: "subuser" as const,
    accountId: account.id,
    id: user.id,
    name: user.displayName,
    loginName: user.loginName,
    source: "local" as const,
    qualifiedName: `${user.loginName}@${account.loginAlias ?? account.id}`,
    protected: protection !== null,
    credentialProtection: protection,
    enabled: user.status === "ACTIVE",
    resourceVersion: user.resourceVersion,
    state: user.status === "DISABLED" ? "disabled" as const : user.mustChangePassword ? "passwordChangeRequired" as const : "active" as const,
    canRead: readCapability?.available === true,
    readRestrictionReason: readCapability?.restrictionReason ?? null,
    canUpdate: updateCapability?.available === true,
    updateRestrictionReason: updateCapability?.restrictionReason ?? null,
    canDelete: deleteCapability?.available === true,
    deleteRestrictionReason: deleteCapability?.restrictionReason ?? null,
    canSetStatus: statusCapability?.available === true,
    statusRestrictionReason: statusCapability?.restrictionReason ?? null,
    canResetPassword: resetCapability?.available === true,
    passwordRestrictionReason: resetCapability?.restrictionReason ?? null,
    canAttachTenantPolicy: tenantAttachCapability?.available === true,
    tenantAttachmentRestrictionReason: tenantAttachCapability?.restrictionReason ?? null,
    canAttachPlatformPolicy: platformAttachCapability?.available === true,
    platformAttachmentRestrictionReason: platformAttachCapability?.restrictionReason ?? null,
    canSetPermissionBoundary: userCapability("iam.user.permission-boundary.set")?.available === true,
    permissionBoundarySetRestrictionReason: userCapability("iam.user.permission-boundary.set")?.restrictionReason ?? null,
    canRemovePermissionBoundary: userCapability("iam.user.permission-boundary.remove")?.available === true,
    permissionBoundaryRemoveRestrictionReason: userCapability("iam.user.permission-boundary.remove")?.restrictionReason ?? null,
    attachments: policyAttachments.map((attachment) => {
      const action = attachment.scope === "INSTALLATION" ? "iam.platform-policy-attachment.revoke" : "iam.policy-attachment.revoke";
      const revoke = findActionCapability(capabilities, action, "POLICY_ATTACHMENT", attachment.id);
      return {
        ...describeAttachment(attachment, policyById),
        canRevoke: revoke?.available === true,
        revokeRestrictionReason: revoke?.restrictionReason ?? null
      };
    })
  };
}

export function buildAccountTenantScene(access: AccountAccess) {
  const { account, capabilities } = access;
  return {
    id: account.id,
    name: account.displayName,
    loginAlias: account.loginAlias,
    rootLoginName: account.rootIdentity.loginName,
    rootPrincipalId: account.rootIdentity.principalId,
    enabled: account.status === "ACTIVE",
    resourceVersion: account.resourceVersion,
    canSetStatus: findActionCapability(capabilities, "iam.account.set-status", "ACCOUNT", account.id)?.available === true,
    statusRestrictionReason: findActionCapability(capabilities, "iam.account.set-status", "ACCOUNT", account.id)?.restrictionReason ?? null,
    canRecoverRoot: findActionCapability(capabilities, "iam.account.recover-root-credentials", "ACCOUNT", account.id)?.available === true,
    recoveryRestrictionReason: findActionCapability(capabilities, "iam.account.recover-root-credentials", "ACCOUNT", account.id)?.restrictionReason ?? null
  };
}

// The installation account is protected by IAM. Its login and organization names are configurable.
export function isCustomerTenant(account: AccountTenantScene) {
  return account.statusRestrictionReason !== "SYSTEM_ACCOUNT_PROTECTED";
}

export function buildAccountAccessScene(
  identity: AccountIdentity,
  users: DirectoryPage<UserAccess> | null,
  accounts: DirectoryPage<AccountAccess> | null,
  tenantPolicies: PolicyDirectory | null,
  platformPolicies: PolicyDirectory | null,
  directoryFailures: AccountDirectoryFailures = {}
) {
  const account = identity.account;
  if (!identity.permissionBoundary || identity.permissionBoundary.accountId !== account.id ||
      identity.permissionBoundary.userId !== identity.user.id || identity.permissionBoundary.resourceVersion !== identity.user.resourceVersion ||
      (identity.identityKind === "ROOT_IDENTITY" && identity.permissionBoundary.policy !== null)) throw new Error("INVALID_IAM_IDENTITY");
  const policies = [...(tenantPolicies?.items ?? []), ...(platformPolicies?.items ?? [])];
  if (new Set(policies.map((policy) => policy.id)).size !== policies.length) throw new Error("INVALID_IAM_POLICY_DIRECTORY");
  const policyById = new Map(policies.map((policy) => [policy.id, policy]));
  const identityCapability = (action: IamAction, id = account.id, kind: ActionCapability["resource"]["kind"] = "ACCOUNT") =>
    findActionCapability(identity.capabilities, action, kind, id);
  const rootIsCurrent = identity.identityKind === "ROOT_IDENTITY";
  const ceiling = identity.permissionBoundary.policy;
  const delegated = !rootIsCurrent && ceiling ? tenantPolicies?.items.find(policy =>
    policy.id === ceiling.policyId && policy.accountId === account.id && policy.scope === "TENANT" &&
    policy.management === "CUSTOMER" && policy.status === "ACTIVE" && policy.defaultVersionId === ceiling.versionId) : undefined;

  return {
    accountId: account.id,
    accountName: account.displayName,
    accountVersion: account.resourceVersion,
    accountEnabled: account.status === "ACTIVE",
    loginAlias: account.loginAlias,
    rootLoginName: account.rootIdentity.loginName,
    identityLabel: identity.user.displayName,
    currentUserId: identity.user.id,
    currentLoginName: identity.user.loginName,
    currentUserEnabled: identity.user.status === "ACTIVE",
    identityKind: identity.identityKind,
    permissionBoundary: identity.permissionBoundary,
    isRoot: rootIsCurrent,
    rootUserId: account.rootIdentity.principalId,
    creationBoundary: delegated ? { policyId: delegated.id, policyResourceVersion: delegated.resourceVersion } : null,
    identityAttachments: identity.policySources.map((source) => describeIdentitySource(source, policyById)),
    directoryFailures,
    canListUsers: identityCapability("iam.user.list")?.available === true && (users !== null || Boolean(directoryFailures.users)),
    canCreateUsers: identityCapability("iam.user.create")?.available === true,
    createUsersRestrictionReason: identityCapability("iam.user.create")?.restrictionReason ?? null,
    canListGroups: identityCapability("iam.group.list")?.available === true,
    listGroupsRestrictionReason: identityCapability("iam.group.list")?.restrictionReason ?? null,
    canCreateGroups: identityCapability("iam.group.create")?.available === true,
    createGroupsRestrictionReason: identityCapability("iam.group.create")?.restrictionReason ?? null,
    canListRoles: identityCapability("iam.role.list")?.available === true,
    listRolesRestrictionReason: identityCapability("iam.role.list")?.restrictionReason ?? null,
    canCreateRoles: identityCapability("iam.role.create")?.available === true,
    createRolesRestrictionReason: identityCapability("iam.role.create")?.restrictionReason ?? null,
    canListOwnAccessKeys: identityCapability("iam.access-key.list", identity.user.id, "USER")?.available === true,
    ownAccessKeysRestrictionReason: identityCapability("iam.access-key.list", identity.user.id, "USER")?.restrictionReason ?? null,
    canListAccessAnalyzers: identityCapability("iam.access-analyzer.list")?.available === true,
    listAccessAnalyzersRestrictionReason: identityCapability("iam.access-analyzer.list")?.restrictionReason ?? null,
    canCreateAccessAnalyzers: identityCapability("iam.access-analyzer.create")?.available === true,
    createAccessAnalyzersRestrictionReason: identityCapability("iam.access-analyzer.create")?.restrictionReason ?? null,
    canCreateSecurityReports: identityCapability("iam.security-report.create")?.available === true,
    createSecurityReportsRestrictionReason: identityCapability("iam.security-report.create")?.restrictionReason ?? null,
    canListServiceRoleTemplates: identityCapability("iam.service-role-template.list")?.available === true,
    serviceRoleTemplatesRestrictionReason: identityCapability("iam.service-role-template.list")?.restrictionReason ?? null,
    canListServiceLinkedRoles: identityCapability("iam.service-linked-role.list")?.available === true,
    serviceLinkedRolesRestrictionReason: identityCapability("iam.service-linked-role.list")?.restrictionReason ?? null,
    canReadSecuritySettings: identityCapability("iam.security-settings.read")?.available === true,
    securitySettingsReadRestrictionReason: identityCapability("iam.security-settings.read")?.restrictionReason ?? null,
    canUpdateSecuritySettings: identityCapability("iam.security-settings.update")?.available === true,
    securitySettingsUpdateRestrictionReason: identityCapability("iam.security-settings.update")?.restrictionReason ?? null,
    canCreatePolicies: identityCapability("iam.policy.create")?.available === true,
    createPoliciesRestrictionReason: identityCapability("iam.policy.create")?.restrictionReason ?? null,
    canSetAlias: identityCapability("iam.account.alias-set")?.available === true,
    setAliasRestrictionReason: identityCapability("iam.account.alias-set")?.restrictionReason ?? null,
    canReadAccounts: identityCapability("iam.account.read", "collection")?.available === true && (accounts !== null || Boolean(directoryFailures.accounts)),
    canCreateAccounts: identityCapability("iam.account.create", "collection")?.available === true,
    createAccountsRestrictionReason: identityCapability("iam.account.create", "collection")?.restrictionReason ?? null,
    canViewPolicies: (identityCapability("iam.policy.list")?.available === true && tenantPolicies !== null) || platformPolicies !== null ||
      Boolean(directoryFailures.tenantPolicies || directoryFailures.platformPolicies),
    tenantPoliciesAvailable: tenantPolicies !== null,
    platformPoliciesAvailable: platformPolicies !== null,
    policies: policies.map(buildAccountPolicyScene),
    accountOwner: {
      id: account.rootIdentity.principalId,
      accountType: "primary" as const,
      loginName: account.rootIdentity.loginName,
      name: rootIsCurrent ? identity.user.displayName : null,
      isCurrent: rootIsCurrent,
      state: rootIsCurrent
        ? identity.user.status === "DISABLED" ? "disabled" as const : identity.user.mustChangePassword ? "passwordChangeRequired" as const : "active" as const
        : null,
      attachments: rootIsCurrent ? identity.policySources.map((source) => describeIdentitySource(source, policyById)) : []
    },
    users: users?.items.map((item) => buildAccountUserScene(account, policies, item)) ?? [],
    nextUserPage: users?.nextAfter ?? null,
    directoryComplete: users !== null && !users.nextAfter,
    accounts: accounts?.items.map(buildAccountTenantScene) ?? [],
    nextAccountPage: accounts?.nextAfter ?? null
  };
}

export type AccountAccessScene = ReturnType<typeof buildAccountAccessScene>;
export type AccountUserScene = AccountAccessScene["users"][number];
export type AccountTenantScene = AccountAccessScene["accounts"][number];
export type TenantAccountScene = AccountAccessScene["accounts"][number];
