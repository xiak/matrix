"use client";

import { createContext, useCallback, useContext, useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { HttpProblem, requestToken } from "@/infrastructure/http/jsonRequest";
import { useSession, useSessionCredential, type SessionSignInNotice } from "./SessionProvider";
import { useLiveUserCreation, type UserCreationClient } from "./userCreation";
import { useLivePolicyMutation, type PolicyMutationClient } from "./policyMutation";
import { UserManagementReviewRejected } from "./userManagementMutation";
import type {
  Account,
  AccountIdentity,
  AccountLifecycleIntent,
  AccountLifecycleCompletion,
  AccountAccess as AccountAccessResource,
  AccountCommand,
  AccountPolicyDetail,
  AccountPolicyDocument,
  AccountPolicyVersionDirectory,
  AccountSecuritySettingsChange,
  AccountSecuritySettings,
  AccountPolicy,
  AccountPolicyAccess,
  AuthorizationProfileDirectory,
  CapabilityRestriction,
  CreateAccountLifecycleCommand,
  DirectoryPage,
  Group,
  GroupAccess,
  GroupDeletion,
  GroupMembership,
  GroupMembershipPage,
  GroupPolicyAttachment,
  PolicyAttachmentChange,
  PolicyAttachmentChangeExpectation,
  PolicyAttachmentChangeOperationExpectation,
  PolicyVersionMutationRecoveryIntent,
  PolicyAttachmentRevocation,
  RolePolicyAttachment,
  RecoverAccountRootCredentialsCommand,
  SetAccountLifecycleStatusCommand,
  PasswordResetRequestIdentity,
  UserPasswordResetCompletion,
  UserDeletion,
  UserDeletionIntent,
  UserPermissionBoundary,
  User,
  UserManagementIntent,
  UserManagementCompletion,
  SecuritySettingsUpdateIntent
} from "../domain/accounts";
import type { ServiceLinkedRoleAccess, ServiceLinkedRoleDirectory, ServiceRoleTemplateDirectory } from "../domain/serviceAuthorization";
import { type AccessWorkspace, type AccessWorkspaceCommand, type PendingAccountRuleChange } from "../domain/accessWorkspace";
import { AccessWorkspaceError } from "../domain/accessWorkspaceError";
import type { AccountRepository } from "../repositories/iamRepository";
import type { AccessKeyAccess, AccessKeyCreation, AccessKeyDeletion, AccessKeyDirectory, AccessKeyNetworkChange, AccessKeyStatus, AccessKeyStatusChange } from "../domain/accessKeys";
import { accessKeyNetworkRestrictionsEqual, accessKeyNetworkRestrictionsValid, type AccessKeyNetworkRestrictions } from "../domain/accessKeyNetwork";
import { httpAccountRepository } from "../repositories/httpIamRepository";
import { clearAccountLifecycleIntent, parseAccountLifecycleIntent, readAccountLifecycleIntent, sameAccountLifecycleActor, writeAccountLifecycleIntent } from "../repositories/accountLifecycleRecoveryStorage";
import { clearUserDeletionIntent, readUserDeletionIntents, writeUserDeletionIntent } from "../repositories/userDeletionRecoveryStorage";
import { clearPolicyMutationIntent, isPolicyVersionMutationIntent, parsePolicyMutationIntent, policyMutationStorageEvent,
  policyMutationStorageKey, readPolicyMutationIntent, withPolicyMutationLock, writePolicyMutationIntent,
  type PolicyMutationOwner } from "../repositories/policyMutationRecoveryStorage";
import { buildAccountAccessScene, buildAccountPolicyScene, buildAccountTenantScene, buildAccountUserScene, findActionCapability, type AccountAccessScene, type AccountUserScene, type AccountDirectoryKind, type AccountDirectoryFailures } from "../scenes/accountAccessScene";
import { userBatchDisabledReason, type UserBatchCommand } from "../domain/userBatch";
import type { CreateRoleCommand, CreateRolePolicyAttachmentCommand, DeleteRoleCommand, RemoveRolePermissionBoundaryCommand, Role, RoleAccess, RoleDeletion, RoleDirectory, RolePermissionBoundary, RoleSessionAccess, RoleSessionDirectory, RoleSessionFilter, RoleSessionListing, RoleSessionRevocation, RoleTrustVersionDirectory, SetRolePermissionBoundaryCommand, SetRoleStatusCommand, SetRoleTrustPolicyCommand, UpdateRoleCommand } from "../domain/roles";
import type { AccessAnalyzer, AccessAnalyzerAccess, AccessAnalyzerDirectory, AccessFinding, AccessFindingAccess, AccessFindingDirectory, AccessFindingDispositionCommand, AccessFindingStatusFilter, CreateAccessAnalyzerCommand, SetAccessDispositionCommand, UpdateAccessAnalyzerCommand } from "../domain/accessAnalysis";
import type { AccountSecurityReportAccess, AccountSecurityReportCreation, AccountSecurityReportDownload } from "../domain/securityReports";
import type { SecurityStepUp } from "../domain/personalSecurity";
import { sameSecuritySettingsIntent, userDeletionResultMatches } from "../domain/accounts";

type AccountError = "expired" | "forbidden" | "conflict" | "invalid" | "unavailable";
type PasswordMutationError = AccountError | "passwordRejected";
type WorkspaceExecutionError = AccessWorkspaceError["code"] | AccountError;

function workspaceCommandHasConfirmedCompletion(command: AccessWorkspaceCommand): boolean {
  switch (command.kind) {
    case "create-key":
    case "save-account-rule":
      return command.responseMode === "success";
    case "verify-personal-notification-address":
    case "begin-personal-notification-replacement":
    case "confirm-personal-notification-replacement":
    case "inspect-personal-notification-replacement":
      return false;
    default:
      return true;
  }
}

export type UserBoundarySnapshot = {
  user: AccountUserScene;
  boundary: UserPermissionBoundary;
  policies: AccountPolicy[];
  policiesAvailable: boolean;
};
export type UserManagementClient = {
  identity: string; accountId: string; actorPrincipalId: string;
  canBegin(intent: UserManagementIntent): boolean;
  submit(intent: UserManagementIntent): Promise<User>;
  readCompletion(intent: UserManagementIntent): Promise<UserManagementCompletion>;
  expire(): void;
};
export type UserDeletionClient = {
  identity: string;
  accountId: string;
  actorPrincipalId: string;
  delete(userId: string, command: { resourceVersion: number; requestId: string; expectedLoginName: string }): Promise<UserDeletion>;
  expire(): void;
};
export class UserDeletionRecoveryUnavailable extends Error {
  constructor() { super("USER_DELETION_RECOVERY_UNAVAILABLE"); }
}
export class UserDeletionRejected extends Error {
  constructor(readonly reason: "expired" | "forbidden" | "conflict" | "invalid") {
    super(`USER_DELETION_REJECTED:${reason}`);
  }
}
export type UserBoundaryClient = {
  accountId: string;
  load(userId: string): Promise<UserBoundarySnapshot>;
  set(userId: string, command: { policyId: string; policyResourceVersion: number; resourceVersion: number; requestId: string }): Promise<UserPermissionBoundary>;
  remove(userId: string, command: { resourceVersion: number; requestId: string }): Promise<UserPermissionBoundary>;
};

export type GroupAccessClient = {
  identity: string;
  accountId: string;
  actorPrincipalId: string;
  expire(): void;
  canList: boolean;
  listRestrictionReason: CapabilityRestriction | null;
  canCreate: boolean;
  createRestrictionReason: CapabilityRestriction | null;
  list(after?: string): Promise<DirectoryPage<GroupAccess>>;
  get(groupId: string): Promise<GroupAccess>;
  create(command: { name: string; description?: string; requestId: string }): Promise<Group>;
  update(groupId: string, command: { name: string; description?: string; resourceVersion: number; requestId: string }): Promise<Group>;
  delete(groupId: string, command: { resourceVersion: number; requestId: string }): Promise<GroupDeletion>;
  listMemberships(groupId: string, after?: string): Promise<GroupMembershipPage>;
  createMembership(groupId: string, command: { userId: string; requestId: string }): Promise<GroupMembership>;
  removeMembership(groupId: string, membershipId: string, command: { resourceVersion: number; requestId: string }): Promise<GroupMembership>;
  createPolicyAttachment(groupId: string, command: { policyId: string; policyResourceVersion: number; requestId: string }): Promise<GroupPolicyAttachment>;
  revokePolicyAttachment(attachmentId: string, command: { resourceVersion: number; requestId: string }): Promise<PolicyAttachmentRevocation>;
  inspectPolicyAttachmentChange(expectation: PolicyAttachmentChangeOperationExpectation): Promise<PolicyAttachmentChange>;
};

export type AuthorizationProfileLoad =
  | { status: "ready"; directory: AuthorizationProfileDirectory }
  | { status: "forbidden" | "routeUnavailable" | "unavailable" | "expired" };

export type AuthorizationProfileClient = {
  accountId: string;
  preview: boolean;
  load(): Promise<AuthorizationProfileLoad>;
};

export type ServiceRoleTemplateLoad =
  | { status: "ready"; directory: ServiceRoleTemplateDirectory }
  | { status: "forbidden" | "routeUnavailable" | "unavailable" | "expired" };

export type ServiceRoleTemplateClient = {
  sessionRevision: number;
  load(): Promise<ServiceRoleTemplateLoad>;
};

export type ServiceLinkedRoleDirectoryLoad =
  | { status: "ready"; directory: ServiceLinkedRoleDirectory }
  | { status: "forbidden" | "routeUnavailable" | "unavailable" | "expired" };

export type ServiceLinkedRoleAccessLoad =
  | { status: "ready"; access: ServiceLinkedRoleAccess }
  | { status: "forbidden" | "notFound" | "routeUnavailable" | "unavailable" | "expired" };

export type ServiceLinkedRoleClient = {
  accountId: string;
  sessionRevision: number;
  list(after?: string): Promise<ServiceLinkedRoleDirectoryLoad>;
  read(roleId: string, after?: string): Promise<ServiceLinkedRoleAccessLoad>;
};

type AccountPolicyReadFailure = { status: "forbidden" | "notFound" | "routeUnavailable" | "unavailable" | "expired" };
export type AccountPolicyReadLoad = { status: "ready"; access: AccountPolicyAccess } | AccountPolicyReadFailure;
export type AccountPolicyVersionReadLoad = { status: "ready"; detail: AccountPolicyDetail } | AccountPolicyReadFailure;
export type AccountPolicyVersionDirectoryLoad = { status: "ready"; directory: AccountPolicyVersionDirectory } | AccountPolicyReadFailure;

export type PolicyCreateIntent = {
  accountId: string;
  displayName: string;
  documentJSON: string;
  requestId: string;
  phase: "submitting" | "unknown";
};

export type PolicyCreateResult =
  | { status: "applied"; detail: AccountPolicyDetail }
  | { status: "rejected"; reason: "forbidden" | "conflict" | "invalid" | "expired" | "routeUnavailable" }
  | { status: "unknown" | "blocked" };

export type PolicyCreateClient = {
  pending: PolicyCreateIntent | null;
  begin(input: { displayName: string; document: AccountPolicyDocument }): Promise<PolicyCreateResult>;
  retry(): Promise<PolicyCreateResult>;
  acknowledge(): boolean;
};

export type AccountPolicyReadClient = {
  accountId: string;
  sessionRevision: number;
  continuityIdentity: object;
  read(policyId: string): Promise<AccountPolicyReadLoad>;
  listVersions?(policyId: string): Promise<AccountPolicyVersionDirectoryLoad>;
  readVersion?(policyId: string, versionId: string): Promise<AccountPolicyVersionReadLoad>;
};

type PolicyVersionMutationBase = {
  policyId: string;
  expectedDefaultVersionId: string;
  resourceVersion: number;
};

export type PolicyVersionMutationInput = PolicyVersionMutationBase & (
  | { kind: "publish"; document: AccountPolicyDocument }
  | { kind: "set-default" | "retire"; versionId: string }
);

export type PolicyVersionMutationIntent = PolicyVersionMutationBase & (
  | { kind: "publish"; documentJSON: string }
  | { kind: "set-default" | "retire"; versionId: string }
) & {
  accountId: string;
  actorPrincipalId: string;
  requestId: string;
  phase: "submitting" | "unknown" | "observing";
  observation: { resourceVersion: number; defaultVersionId: string; versionIds: string[] } | null;
  observationError: "forbidden" | "expired" | "unavailable" | null;
};

export type PolicyVersionMutationResult =
  | { status: "applied"; detail: AccountPolicyDetail }
  | { status: "rejected"; reason: "forbidden" | "conflict" | "invalid" | "notFound" | "expired" }
  | { status: "unknown" | "blocked" };

export type PolicyVersionMutationClient = {
  pending: PolicyVersionMutationIntent | null;
  blockedByMetadata: boolean;
  blockedByAuthority: boolean;
  retryBlockedByAuthority: boolean;
  recoveryError: "unavailable" | null;
  canPublish: boolean;
  begin(input: PolicyVersionMutationInput): Promise<PolicyVersionMutationResult>;
  retry(): Promise<PolicyVersionMutationResult>;
  observe(): Promise<boolean>;
  acknowledge(): Promise<boolean>;
};

function samePolicyMutationOwner(left: PolicyMutationOwner | null, right: PolicyMutationOwner | null): boolean {
  return Boolean(left && right && left.accountId === right.accountId && left.actorPrincipalId === right.actorPrincipalId);
}

function recoverPolicyVersionMutation(intent: PolicyVersionMutationRecoveryIntent): PolicyVersionMutationIntent {
  const base = { accountId: intent.accountId, actorPrincipalId: intent.actorPrincipalId, policyId: intent.policy.id,
    expectedDefaultVersionId: intent.policy.defaultVersionId, resourceVersion: intent.policy.resourceVersion,
    requestId: intent.requestId, phase: "unknown" as const, observation: null, observationError: null };
  if (intent.kind === "publish-version") return { ...base, kind: "publish", documentJSON: intent.documentJSON };
  return { ...base, kind: intent.kind === "set-default-version" ? "set-default" : "retire", versionId: intent.versionId };
}

function samePolicyVersionMutationCommand(left: PolicyVersionMutationIntent, right: PolicyVersionMutationIntent): boolean {
  return left.accountId === right.accountId && left.actorPrincipalId === right.actorPrincipalId &&
    left.policyId === right.policyId && left.expectedDefaultVersionId === right.expectedDefaultVersionId &&
    left.resourceVersion === right.resourceVersion && left.requestId === right.requestId && left.kind === right.kind &&
    (left.kind === "publish" && right.kind === "publish" ? left.documentJSON === right.documentJSON :
      left.kind !== "publish" && right.kind !== "publish" ? left.versionId === right.versionId : false);
}

export type AccountSecuritySettingsLoad =
  | { status: "ready"; settings: AccountSecuritySettings }
  | { status: "forbidden" | "routeUnavailable" | "unavailable" | "expired" };

export type AccountSecuritySettingsMutationState =
  | "STEP_UP_UNKNOWN"
  | "PENDING"
  | "VERIFICATION_UNKNOWN"
  | "PROVED"
  | "APPLY_UNKNOWN"
  | "COMPLETED"
  | "EXPIRED";

export type AccountSecuritySettingsMutationIntent = Readonly<{
  accountId: string;
  actorId: string;
  requestId: string;
  expectedFactorRevision: number;
  state: AccountSecuritySettingsMutationState;
  settings: SecuritySettingsUpdateIntent;
  stepUp: SecurityStepUp | null;
}>;

export type AccountSecuritySettingsUpdateClient = {
  intent: AccountSecuritySettingsMutationIntent | null;
  begin(current: AccountSecuritySettings, settings: SecuritySettingsUpdateIntent, expectedFactorRevision: number): Promise<SecurityStepUp>;
  retryStepUp(): Promise<SecurityStepUp>;
  inspectStepUp(): Promise<SecurityStepUp>;
  verifyStepUp(command: { requestId: string; password: string; code: string }): Promise<SecurityStepUp>;
  apply(): Promise<AccountSecuritySettingsChange>;
  inspectChange(): Promise<AccountSecuritySettingsChange>;
  clear(requestId: string): boolean;
};

/** The review failed before a new command was registered or dispatched. */
export class AccountSecuritySettingsReviewRejected extends Error {
  constructor() { super("ACCOUNT_SECURITY_SETTINGS_REVIEW_REJECTED"); this.name = "AccountSecuritySettingsReviewRejected"; }
}

export type AccountSecuritySettingsClient = {
  identity: string;
  accountId: string;
  principalId: string;
  sessionId: string;
  sessionRevision: number;
  canRead: boolean;
  canUpdate: boolean;
  update?: AccountSecuritySettingsUpdateClient;
  load(): Promise<AccountSecuritySettingsLoad>;
};

export type AccessKeyClient = {
  accountId: string;
  list(userId: string): Promise<AccessKeyDirectory>;
  read(userId: string, accessKeyId: string): Promise<AccessKeyAccess>;
  create(userId: string, command: { userResourceVersion: number; networkRestrictions: AccessKeyNetworkRestrictions; requestId: string }): Promise<AccessKeyCreation>;
  acknowledgeIssued(requestId: string, accessKeyId: string): boolean;
  acknowledgeMutation(requestId: string): boolean;
  setStatus(userId: string, accessKeyId: string, command: { accessKeyResourceVersion: number; requestId: string; status: AccessKeyStatus }): Promise<AccessKeyStatusChange>;
  setNetworkRestrictions(userId: string, accessKeyId: string, command: { accessKeyResourceVersion: number; networkRestrictions: AccessKeyNetworkRestrictions; requestId: string }): Promise<AccessKeyNetworkChange>;
  delete(userId: string, accessKeyId: string, command: { accessKeyResourceVersion: number; requestId: string }): Promise<AccessKeyDeletion>;
};

export type AccessAnalysisClient = {
  accountId: string;
  sessionRevision: number;
  continuityIdentity: object;
  canList: boolean;
  canCreate: boolean;
  listAnalyzers(after?: string, signal?: AbortSignal): Promise<AccessAnalyzerDirectory>;
  readAnalyzer(analyzerId: string, signal?: AbortSignal): Promise<AccessAnalyzerAccess>;
  createAnalyzer(command: CreateAccessAnalyzerCommand): Promise<AccessAnalyzer>;
  updateAnalyzer(analyzerId: string, command: UpdateAccessAnalyzerCommand): Promise<AccessAnalyzer>;
  setDisposition(analyzerId: string, command: SetAccessDispositionCommand): Promise<AccessAnalyzer>;
  listFindings(analyzerId: string, status: AccessFindingStatusFilter, after?: string, signal?: AbortSignal): Promise<AccessFindingDirectory>;
  readFinding(analyzerId: string, findingId: string, signal?: AbortSignal): Promise<AccessFindingAccess>;
  archiveFinding(analyzerId: string, findingId: string, command: AccessFindingDispositionCommand): Promise<AccessFinding>;
  unarchiveFinding(analyzerId: string, findingId: string, command: AccessFindingDispositionCommand): Promise<AccessFinding>;
};

export type SecurityReportClient = {
  accountId: string;
  sessionRevision: number;
  continuityIdentity: object;
  canCreate: boolean;
  create(command: { formatVersion: 2; requestId: string }): Promise<AccountSecurityReportCreation>;
  read(reportId: string): Promise<AccountSecurityReportAccess>;
  download(reportId: string): Promise<AccountSecurityReportDownload>;
};

export type AccountLifecycleMutation =
  | { kind: "create"; command: CreateAccountLifecycleCommand }
  | { kind: "set-status"; accountId: string; command: SetAccountLifecycleStatusCommand }
  | { kind: "recover-root-credentials"; accountId: string; command: RecoverAccountRootCredentialsCommand };

export type AccountLifecyclePending = Readonly<{
  intent: AccountLifecycleIntent;
  phase: "submitting" | "unknown" | "confirmed" | "rejected";
  checking: boolean;
  error: "expired" | "forbidden" | "notFound" | "unavailable" | "invalid" | null;
  completion: AccountLifecycleCompletion | null;
}>;

export type AccountLifecycleMutationResult =
  | { status: "applied"; account: Account }
  | { status: "conflict" }
  | { status: "unknown" }
  | { status: "blocked" }
  | { status: "rejected"; reason: PasswordMutationError };

export type AccountLifecycleClient = {
  identity: object;
  sessionRevision: number;
  canCreate: boolean;
  createRestrictionReason: CapabilityRestriction | null;
  pending: AccountLifecyclePending | null;
  recoveryError: AccountError | null;
  ready: boolean;
  list(after?: string): Promise<DirectoryPage<AccountAccessResource>>;
  read(accountId: string): Promise<AccountAccessResource>;
  create(command: CreateAccountLifecycleCommand): Promise<AccountLifecycleMutationResult>;
  setStatus(accountId: string, command: SetAccountLifecycleStatusCommand): Promise<AccountLifecycleMutationResult>;
  recoverRootCredentials(accountId: string, command: RecoverAccountRootCredentialsCommand): Promise<AccountLifecycleMutationResult>;
  restore(summary: string): boolean;
  inspect(): Promise<boolean>;
  acknowledge(): boolean;
};

type AccountLifecycleOwner = Readonly<{
  repository: NonNullable<AccountRepository["accountLifecycle"]>;
  credential: string;
  sessionRevision: number;
  actorAccountId: string;
  actorPrincipalId: string;
}>;

type AccountLifecycleObservation = {
  owner: AccountLifecycleOwner;
  pending: AccountLifecyclePending | null;
  error: AccountError | null;
};

export type AccessKeyCreateIntent = Readonly<{
  accountId: string;
  actorId: string;
  userId: string;
  userResourceVersion: number;
  networkRestrictions: AccessKeyNetworkRestrictions;
  requestId: string;
} & ({ phase: "unknown" } | { phase: "recovered"; keyId: string })>;

type AccessKeyMutationBase = Readonly<{
  accountId: string;
  actorId: string;
  userId: string;
  accessKeyId: string;
  accessKeyResourceVersion: number;
  requestId: string;
  phase: "unknown" | "completed";
}>;

export type AccessKeyMutationIntent = AccessKeyMutationBase & Readonly<
  | { operation: "set-status"; status: AccessKeyStatus }
  | { operation: "set-network-restrictions"; networkRestrictions: AccessKeyNetworkRestrictions }
  | { operation: "delete" }
>;

export type RoleAccessClient = {
  identity: string;
  accountId: string;
  actorPrincipalId: string;
  sessionRevision: number;
  canCreate: boolean;
  createRestrictionReason: CapabilityRestriction | null;
  list(after?: string): Promise<RoleDirectory>;
  read(roleId: string): Promise<RoleAccess>;
  readPermissionBoundary(roleId: string): Promise<RolePermissionBoundary>;
  listTenantPolicies(): Promise<{ items: AccountPolicy[]; available: boolean }>;
  setPermissionBoundary(roleId: string, command: SetRolePermissionBoundaryCommand): Promise<RolePermissionBoundary>;
  removePermissionBoundary(roleId: string, command: RemoveRolePermissionBoundaryCommand): Promise<RolePermissionBoundary>;
  listTrustVersions(roleId: string, after?: string): Promise<RoleTrustVersionDirectory>;
  create(command: CreateRoleCommand): Promise<Role>;
  update(roleId: string, command: UpdateRoleCommand): Promise<Role>;
  setStatus(roleId: string, command: SetRoleStatusCommand): Promise<Role>;
  setTrustPolicy(roleId: string, command: SetRoleTrustPolicyCommand): Promise<Role>;
  delete(roleId: string, command: DeleteRoleCommand): Promise<RoleDeletion>;
  createPolicyAttachment(roleId: string, command: CreateRolePolicyAttachmentCommand): Promise<RolePolicyAttachment>;
  revokePolicyAttachment(attachmentId: string, command: { resourceVersion: number; requestId: string }): Promise<PolicyAttachmentRevocation>;
  inspectPolicyAttachmentChange(expectation: PolicyAttachmentChangeOperationExpectation): Promise<PolicyAttachmentChange>;
  listSessions(roleId: string, filter: RoleSessionFilter, after?: string): Promise<RoleSessionDirectory>;
  readSession(roleId: string, sessionId: string): Promise<RoleSessionAccess>;
  revokeSession(roleId: string, sessionId: string, requestId: string): Promise<RoleSessionRevocation>;
};

export type RoleSessionRevokeIntent = {
  accountId: string;
  roleId: string;
  item: RoleSessionListing;
  requestId: string;
  phase: "confirm" | "submitting" | "unknown" | "checking";
  open: boolean;
  observation?: RoleSessionListing;
};

type UserPolicyChangeBase = {
  accountId: string;
  actorId: string;
  userId: string;
  userQualifiedName: string;
  policyId: string;
  policyDisplayName: string;
  policyScope: "INSTALLATION" | "TENANT";
  requestId: string;
  phase: "review" | "submitting" | "unknown" | "checking" | "confirmed" | "conflict" | "rejected";
  lookupStatus: "unchecked" | "stillUnknown" | "forbidden" | "unavailable" | "expired" | "confirmed";
  completion: PolicyAttachmentChange | null;
  error: AccountError | null;
};
export type UserPolicyChangeIntent = UserPolicyChangeBase & (
  | { kind: "attach"; defaultVersionId: string; policyResourceVersion: number }
  | { kind: "revoke"; attachmentId: string; attachmentResourceVersion: number }
);

export type PolicyDirectoryView = { query: string; kind: string; service: string; category: string; sort: string; page: number; pageSize: number };
export const defaultPolicyDirectoryView: PolicyDirectoryView = { query: "", kind: "all", service: "all", category: "all", sort: "name", page: 1, pageSize: 10 };
export type UserDirectoryView = { query: string; state: string; role: string };
const defaultUserDirectoryView: UserDirectoryView = { query: "", state: "all", role: "all" };

export type PasswordResetUnknown = PasswordResetRequestIdentity & Readonly<{
  userQualifiedName: string;
}>;
export type PasswordResetLookup =
  | { requestId: string; status: "confirmed"; completion: UserPasswordResetCompletion }
  | { requestId: string; status: "unresolved" | "denied" | "unavailable" };

const passwordResetUnknownStoragePrefix = "matrix-iam-user-reset-unknown:v1:";
const accessKeyCreateStoragePrefix = "matrix-iam-access-key-create:v1:";
const accessKeyMutationStoragePrefix = "matrix-iam-access-key-mutation:v1:";
const accountSecuritySettingsStoragePrefix = "matrix-iam-account-security-settings:v1:";
const userPolicyChangeStoragePrefix = "matrix-iam-user-policy-change:v1:";

function userPolicyChangeStorageKey(accountId: string, actorId: string): string {
  return userPolicyChangeStoragePrefix + encodeURIComponent(accountId) + ":" + encodeURIComponent(actorId);
}

function readUserPolicyChangeIntent(accountId: string, actorId: string): UserPolicyChangeIntent | null {
  try {
    const raw = window.sessionStorage.getItem(userPolicyChangeStorageKey(accountId, actorId));
    if (!raw || raw.length > 8192) return null;
    const value: unknown = JSON.parse(raw);
    if (!value || typeof value !== "object" || Array.isArray(value)) return null;
    const record = value as Record<string, unknown>;
    const common = ["kind", "accountId", "actorId", "userId", "userQualifiedName", "policyId", "policyDisplayName", "policyScope", "requestId", "phase", "lookupStatus", "completion", "error"];
    const specific = record.kind === "attach" ? ["defaultVersionId", "policyResourceVersion"] :
      record.kind === "revoke" ? ["attachmentId", "attachmentResourceVersion"] : null;
    if (!specific || Object.keys(record).length !== common.length + specific.length ||
        [...common, ...specific].some((field) => !Object.hasOwn(record, field)) ||
        record.accountId !== accountId || record.actorId !== actorId || record.phase !== "unknown" ||
        !["unchecked", "stillUnknown", "forbidden", "unavailable", "expired"].includes(String(record.lookupStatus)) ||
        record.completion !== null || record.error !== null ||
        typeof record.userId !== "string" || !record.userId || record.userId.length > 256 ||
        typeof record.userQualifiedName !== "string" || !record.userQualifiedName || record.userQualifiedName.length > 512 ||
        typeof record.policyId !== "string" || !record.policyId || record.policyId.length > 256 ||
        typeof record.policyDisplayName !== "string" || !record.policyDisplayName || record.policyDisplayName.length > 256 ||
        (record.policyScope !== "TENANT" && record.policyScope !== "INSTALLATION") ||
        typeof record.requestId !== "string" || !new RegExp(`^ui-user-${record.kind === "attach" ? "attachment" : "revocation"}-[0-9a-f]{32}$`).test(record.requestId)) return null;
    if (record.kind === "attach") {
      if (typeof record.defaultVersionId !== "string" || !record.defaultVersionId || record.defaultVersionId.length > 256 ||
          typeof record.policyResourceVersion !== "number" || !Number.isSafeInteger(record.policyResourceVersion) ||
          record.policyResourceVersion < 1 || record.policyResourceVersion >= Number.MAX_SAFE_INTEGER) return null;
    } else if (typeof record.attachmentId !== "string" || !record.attachmentId || record.attachmentId.length > 256 ||
        typeof record.attachmentResourceVersion !== "number" || !Number.isSafeInteger(record.attachmentResourceVersion) ||
        record.attachmentResourceVersion < 1 || record.attachmentResourceVersion >= Number.MAX_SAFE_INTEGER) return null;
    return record as UserPolicyChangeIntent;
  } catch { return null; }
}

function storeUserPolicyChangeIntent(intent: UserPolicyChangeIntent): void {
  const reminder: UserPolicyChangeIntent = { ...intent, phase: "unknown", completion: null, error: null,
    lookupStatus: intent.lookupStatus === "confirmed" ? "unchecked" : intent.lookupStatus };
  try { window.sessionStorage.setItem(userPolicyChangeStorageKey(intent.accountId, intent.actorId), JSON.stringify(reminder)); }
  catch { /* The in-memory lock remains active while this tab is alive. */ }
}

function clearUserPolicyChangeIntent(intent: UserPolicyChangeIntent): void {
  try { window.sessionStorage.removeItem(userPolicyChangeStorageKey(intent.accountId, intent.actorId)); }
  catch { /* Storage loss cannot prove the original relationship command failed. */ }
}

function validSecuritySettingsIntent(value: unknown): value is SecuritySettingsUpdateIntent {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const record = value as Record<string, unknown>;
  if (Object.keys(record).length !== 5 || !["expectedResourceVersion", "mfa", "password", "session", "accessKeyNetwork"].every((field) => Object.hasOwn(record, field)) ||
      typeof record.expectedResourceVersion !== "number" || !Number.isSafeInteger(record.expectedResourceVersion) || record.expectedResourceVersion < 1 || record.expectedResourceVersion >= Number.MAX_SAFE_INTEGER ||
      !record.mfa || typeof record.mfa !== "object" || Array.isArray(record.mfa) ||
      !record.password || typeof record.password !== "object" || Array.isArray(record.password) ||
      !record.session || typeof record.session !== "object" || Array.isArray(record.session) ||
      !record.accessKeyNetwork || typeof record.accessKeyNetwork !== "object" || Array.isArray(record.accessKeyNetwork)) return false;
  const mfa = record.mfa as Record<string, unknown>;
  const password = record.password as Record<string, unknown>;
  const session = record.session as Record<string, unknown>;
  const passwordFields = ["minimumLength", "requireLowercase", "requireUppercase", "requireDigit", "requireSymbol", "historyCount", "maxAgeDays", "expiryMode"];
  return Object.keys(mfa).length === 1 && typeof mfa.requiredForUsers === "boolean" &&
    Object.keys(password).length === passwordFields.length && passwordFields.every((field) => Object.hasOwn(password, field)) &&
    typeof password.minimumLength === "number" && Number.isSafeInteger(password.minimumLength) && password.minimumLength >= 15 && password.minimumLength <= 128 &&
    typeof password.requireLowercase === "boolean" && typeof password.requireUppercase === "boolean" &&
    typeof password.requireDigit === "boolean" && typeof password.requireSymbol === "boolean" &&
    typeof password.historyCount === "number" && Number.isSafeInteger(password.historyCount) && password.historyCount >= 0 && password.historyCount <= 24 &&
    typeof password.maxAgeDays === "number" && Number.isSafeInteger(password.maxAgeDays) && password.maxAgeDays >= 0 && password.maxAgeDays <= 365 &&
    (password.expiryMode === "CHANGE_PASSWORD" || password.expiryMode === "ADMIN_RESET") &&
    Object.keys(session).length === 1 && typeof session.idleTimeoutMinutes === "number" &&
    Number.isSafeInteger(session.idleTimeoutMinutes) && session.idleTimeoutMinutes >= 5 && session.idleTimeoutMinutes <= 60 &&
    accessKeyNetworkRestrictionsValid(record.accessKeyNetwork as AccessKeyNetworkRestrictions);
}

function validSecurityStepUp(value: unknown, requestId: string, expectedFactorRevision: number, settings: SecuritySettingsUpdateIntent): value is SecurityStepUp {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const record = value as Record<string, unknown>;
  const fields = ["id", "requestId", "operation", "expectedFactorRevision", "securitySettings", "state", "createdAt", "expiresAt", "provedAt", "consumedAt"];
  if (Object.keys(record).length !== fields.length || fields.some((field) => !Object.hasOwn(record, field)) ||
      typeof record.id !== "string" || !record.id || record.requestId !== requestId ||
      record.operation !== "SECURITY_SETTINGS_UPDATE" || record.expectedFactorRevision !== expectedFactorRevision ||
      !validSecuritySettingsIntent(record.securitySettings) || !sameSecuritySettingsIntent(record.securitySettings, settings) ||
      !["PENDING", "PROVED", "CONSUMED", "EXPIRED"].includes(String(record.state)) ||
      typeof record.createdAt !== "string" || !Number.isFinite(Date.parse(record.createdAt)) ||
      typeof record.expiresAt !== "string" || !Number.isFinite(Date.parse(record.expiresAt)) || Date.parse(record.createdAt) > Date.parse(record.expiresAt) ||
      record.provedAt !== null && (typeof record.provedAt !== "string" || !Number.isFinite(Date.parse(record.provedAt))) ||
      record.consumedAt !== null && (typeof record.consumedAt !== "string" || !Number.isFinite(Date.parse(record.consumedAt)))) return false;
  return true;
}

function accountSecuritySettingsStorageKey(accountId: string, actorId: string): string {
  return accountSecuritySettingsStoragePrefix + encodeURIComponent(accountId) + ":" + encodeURIComponent(actorId);
}

function readAccountSecuritySettingsIntent(accountId: string, actorId: string): AccountSecuritySettingsMutationIntent | null {
  try {
    const raw = window.sessionStorage.getItem(accountSecuritySettingsStorageKey(accountId, actorId));
    if (!raw || raw.length > 16384) return null;
    const value: unknown = JSON.parse(raw);
    if (!value || typeof value !== "object" || Array.isArray(value)) return null;
    const record = value as Record<string, unknown>;
    const fields = ["accountId", "actorId", "requestId", "expectedFactorRevision", "state", "settings", "stepUp"];
    if (Object.keys(record).length !== fields.length || fields.some((field) => !Object.hasOwn(record, field)) ||
        record.accountId !== accountId || record.actorId !== actorId ||
        typeof record.requestId !== "string" || !/^ui-account-security-settings-[0-9a-f]{32}$/.test(record.requestId) ||
        typeof record.expectedFactorRevision !== "number" || !Number.isSafeInteger(record.expectedFactorRevision) || record.expectedFactorRevision < 1 ||
        !["STEP_UP_UNKNOWN", "PENDING", "VERIFICATION_UNKNOWN", "PROVED", "APPLY_UNKNOWN", "COMPLETED", "EXPIRED"].includes(String(record.state)) ||
        !validSecuritySettingsIntent(record.settings)) return null;
    const state = record.state as AccountSecuritySettingsMutationState;
    if (state === "STEP_UP_UNKNOWN" ? record.stepUp !== null :
      !validSecurityStepUp(record.stepUp, record.requestId, record.expectedFactorRevision, record.settings)) return null;
    return record as AccountSecuritySettingsMutationIntent;
  } catch { return null; }
}

function storeAccountSecuritySettingsIntent(intent: AccountSecuritySettingsMutationIntent): void {
  try { window.sessionStorage.setItem(accountSecuritySettingsStorageKey(intent.accountId, intent.actorId), JSON.stringify(intent)); }
  catch { /* The in-memory lock remains authoritative while this tab is alive. */ }
}

function clearAccountSecuritySettingsIntent(intent: AccountSecuritySettingsMutationIntent): void {
  try { window.sessionStorage.removeItem(accountSecuritySettingsStorageKey(intent.accountId, intent.actorId)); }
  catch { /* Retaining an old reminder is safer than silently unlocking an unresolved write. */ }
}

function accessKeyCreateStorageKey(accountId: string, actorId: string): string {
  return accessKeyCreateStoragePrefix + encodeURIComponent(accountId) + ":" + encodeURIComponent(actorId);
}
type AccessKeyStoredIntent<T> = { status: "empty" } | { status: "ready"; intent: T } | { status: "blocked" };
function readAccessKeyCreateIntent(accountId: string, actorId: string): AccessKeyStoredIntent<AccessKeyCreateIntent> {
  try {
    const raw = window.sessionStorage.getItem(accessKeyCreateStorageKey(accountId, actorId));
    if (raw === null) return { status: "empty" };
    if (!raw || raw.length > 2048) return { status: "blocked" };
    const value: unknown = JSON.parse(raw);
    if (!value || typeof value !== "object" || Array.isArray(value)) return { status: "blocked" };
    const record = value as Record<string, unknown>;
    const base = ["accountId", "actorId", "userId", "userResourceVersion", "networkRestrictions", "requestId", "phase"];
    if (record.accountId !== accountId || record.actorId !== actorId ||
      typeof record.userId !== "string" || !record.userId || record.userId.length > 256 ||
      typeof record.userResourceVersion !== "number" || !Number.isSafeInteger(record.userResourceVersion) || record.userResourceVersion < 1 ||
      !record.networkRestrictions || typeof record.networkRestrictions !== "object" || Array.isArray(record.networkRestrictions) ||
      !accessKeyNetworkRestrictionsValid(record.networkRestrictions as AccessKeyNetworkRestrictions) ||
      typeof record.requestId !== "string" || !/^ui-access-key-create-[0-9a-f]{32}$/.test(record.requestId) ||
      (record.phase !== "unknown" && record.phase !== "recovered") ||
      Object.keys(record).length !== base.length + (record.phase === "recovered" ? 1 : 0) ||
      base.some((field) => !Object.hasOwn(record, field)) ||
      (record.phase === "recovered" && (typeof record.keyId !== "string" || !record.keyId || record.keyId.length > 256))) return { status: "blocked" };
    return { status: "ready", intent: record as AccessKeyCreateIntent };
  } catch { return { status: "blocked" }; }
}
function storeAccessKeyCreateIntent(intent: AccessKeyCreateIntent): boolean {
  try { window.sessionStorage.setItem(accessKeyCreateStorageKey(intent.accountId, intent.actorId), JSON.stringify(intent)); return true; }
  catch { return false; }
}
function clearAccessKeyCreateIntent(intent: AccessKeyCreateIntent): boolean {
  try { window.sessionStorage.removeItem(accessKeyCreateStorageKey(intent.accountId, intent.actorId)); return true; }
  catch { return false; }
}

function accessKeyMutationStorageKey(accountId: string, actorId: string): string {
  return accessKeyMutationStoragePrefix + encodeURIComponent(accountId) + ":" + encodeURIComponent(actorId);
}
function readAccessKeyMutationIntent(accountId: string, actorId: string): AccessKeyStoredIntent<AccessKeyMutationIntent> {
  try {
    const raw = window.sessionStorage.getItem(accessKeyMutationStorageKey(accountId, actorId));
    if (raw === null) return { status: "empty" };
    if (!raw || raw.length > 4096) return { status: "blocked" };
    const value: unknown = JSON.parse(raw);
    if (!value || typeof value !== "object" || Array.isArray(value)) return { status: "blocked" };
    const record = value as Record<string, unknown>;
    const base = ["accountId", "actorId", "userId", "accessKeyId", "accessKeyResourceVersion", "operation", "requestId", "phase"];
    if (record.accountId !== accountId || record.actorId !== actorId ||
      typeof record.userId !== "string" || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(record.userId) ||
      typeof record.accessKeyId !== "string" || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(record.accessKeyId) ||
      typeof record.accessKeyResourceVersion !== "number" || !Number.isSafeInteger(record.accessKeyResourceVersion) || record.accessKeyResourceVersion < 1 ||
      (record.phase !== "unknown" && record.phase !== "completed") ||
      (record.operation !== "set-status" && record.operation !== "set-network-restrictions" && record.operation !== "delete") ||
      typeof record.requestId !== "string") return { status: "blocked" };
    if (record.operation === "set-status") {
      if (Object.keys(record).length !== base.length + 1 || base.some((field) => !Object.hasOwn(record, field)) ||
        !Object.hasOwn(record, "status") || (record.status !== "ENABLED" && record.status !== "DISABLED") ||
        !/^ui-access-key-status-[0-9a-f]{32}$/.test(record.requestId)) return { status: "blocked" };
    } else if (record.operation === "set-network-restrictions") {
      if (Object.keys(record).length !== base.length + 1 || base.some((field) => !Object.hasOwn(record, field)) ||
        !Object.hasOwn(record, "networkRestrictions") || !record.networkRestrictions || typeof record.networkRestrictions !== "object" ||
        Array.isArray(record.networkRestrictions) || !accessKeyNetworkRestrictionsValid(record.networkRestrictions as AccessKeyNetworkRestrictions) ||
        !/^ui-access-key-network-[0-9a-f]{32}$/.test(record.requestId)) return { status: "blocked" };
    } else if (Object.keys(record).length !== base.length || base.some((field) => !Object.hasOwn(record, field)) ||
      !/^ui-access-key-delete-[0-9a-f]{32}$/.test(record.requestId)) return { status: "blocked" };
    return { status: "ready", intent: record as AccessKeyMutationIntent };
  } catch { return { status: "blocked" }; }
}
function storeAccessKeyMutationIntent(intent: AccessKeyMutationIntent): boolean {
  try { window.sessionStorage.setItem(accessKeyMutationStorageKey(intent.accountId, intent.actorId), JSON.stringify(intent)); return true; }
  catch { return false; }
}
function clearAccessKeyMutationIntent(intent: AccessKeyMutationIntent): boolean {
  try { window.sessionStorage.removeItem(accessKeyMutationStorageKey(intent.accountId, intent.actorId)); return true; }
  catch { return false; }
}

function sameAccessKeyMutationIntent(left: AccessKeyMutationIntent, right: AccessKeyMutationIntent): boolean {
  if (left.accountId !== right.accountId || left.actorId !== right.actorId || left.userId !== right.userId ||
    left.accessKeyId !== right.accessKeyId || left.accessKeyResourceVersion !== right.accessKeyResourceVersion ||
    left.requestId !== right.requestId || left.operation !== right.operation) return false;
  if (left.operation === "set-status" && right.operation === "set-status") return left.status === right.status;
  if (left.operation === "set-network-restrictions" && right.operation === "set-network-restrictions") {
    return accessKeyNetworkRestrictionsEqual(left.networkRestrictions, right.networkRestrictions);
  }
  return left.operation === "delete" && right.operation === "delete";
}

function accessKeyMutationIntentValid(intent: AccessKeyMutationIntent): boolean {
  if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(intent.accountId) ||
    !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(intent.actorId) ||
    !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(intent.userId) ||
    !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(intent.accessKeyId) ||
    !Number.isSafeInteger(intent.accessKeyResourceVersion) || intent.accessKeyResourceVersion < 1) return false;
  if (intent.operation === "set-status") {
    return /^ui-access-key-status-[0-9a-f]{32}$/.test(intent.requestId) && (intent.status === "ENABLED" || intent.status === "DISABLED");
  }
  if (intent.operation === "set-network-restrictions") {
    return /^ui-access-key-network-[0-9a-f]{32}$/.test(intent.requestId) && accessKeyNetworkRestrictionsValid(intent.networkRestrictions);
  }
  return /^ui-access-key-delete-[0-9a-f]{32}$/.test(intent.requestId);
}
function passwordResetUnknownStorageKey(accountId: string, actorId: string): string {
  return passwordResetUnknownStoragePrefix + encodeURIComponent(accountId) + ":" + encodeURIComponent(actorId);
}
function readPasswordResetUnknown(accountId: string, actorId: string): PasswordResetUnknown | null {
  try {
    const raw = window.sessionStorage.getItem(passwordResetUnknownStorageKey(accountId, actorId));
    if (!raw || raw.length > 2048) return null;
    const value: unknown = JSON.parse(raw);
    if (!value || typeof value !== "object" || Array.isArray(value)) return null;
    const record = value as Record<string, unknown>;
    const fields = ["accountId", "actorId", "userId", "userQualifiedName", "resourceVersion", "requestId"];
    if (Object.keys(record).length !== fields.length || fields.some((field) => !Object.hasOwn(record, field))) return null;
    if (record.accountId !== accountId || record.actorId !== actorId ||
      typeof record.userId !== "string" || !record.userId || record.userId.length > 256 ||
      typeof record.userQualifiedName !== "string" || !record.userQualifiedName || record.userQualifiedName.length > 512 ||
      typeof record.resourceVersion !== "number" || !Number.isSafeInteger(record.resourceVersion) || record.resourceVersion < 1 || record.resourceVersion > Number.MAX_SAFE_INTEGER - 1 ||
      typeof record.requestId !== "string" || !/^ui-user-reset-[0-9a-f]{32}$/.test(record.requestId)) return null;
    return record as PasswordResetUnknown;
  } catch { return null; }
}
function storePasswordResetUnknown(intent: PasswordResetUnknown): void {
  try { window.sessionStorage.setItem(passwordResetUnknownStorageKey(intent.accountId, intent.actorId), JSON.stringify(intent)); }
  catch { /* The visible in-memory warning remains; tab storage is only a best-effort reminder. */ }
}
function clearPasswordResetUnknown(intent: PasswordResetUnknown): void {
  try { window.sessionStorage.removeItem(passwordResetUnknownStorageKey(intent.accountId, intent.actorId)); }
  catch { /* A stale reminder is safer than treating storage loss as proof of completion. */ }
}

type AccountAccess = {
  supportsUserBatch: boolean;
  executeUserBatch(command: UserBatchCommand): Promise<boolean>;
  policyDirectoryView: { read(): PolicyDirectoryView; remember(value: PolicyDirectoryView): void };
  userDirectoryView: { read(): UserDirectoryView; remember(value: UserDirectoryView): void };
  workspace: AccessWorkspace | null;
  workspaceError: WorkspaceExecutionError | null;
  executeWorkspace(command: AccessWorkspaceCommand, onError?: (error: WorkspaceExecutionError) => void): Promise<{ issuedKey?: { id: string; secret: string }; recoveryCodes?: string[] } | null>;
  clearWorkspaceError(): void;
  clearFeedback(): void;
  groups: GroupAccessClient | null;
  userManagement: UserManagementClient | null;
  userDeletion: UserDeletionClient | null;
  userDeletionUnknowns: readonly UserDeletionIntent[];
  userDeletionRecoveryError: boolean;
  permissionBoundaries: UserBoundaryClient | null;
  authorizationProfiles: AuthorizationProfileClient | null;
  serviceRoleTemplates: ServiceRoleTemplateClient | null;
  serviceLinkedRoles: ServiceLinkedRoleClient | null;
  policyRead: AccountPolicyReadClient | null;
  policyCreate: PolicyCreateClient | null;
  policyMutation: PolicyMutationClient | null;
  policyVersionMutation: PolicyVersionMutationClient | null;
  accountLifecycle: AccountLifecycleClient | null;
  userCreation: UserCreationClient | null;
  accountSecuritySettings: AccountSecuritySettingsClient | null;
  accessAnalysis: AccessAnalysisClient | null;
  securityReports: SecurityReportClient | null;
  accessKeys: AccessKeyClient | null;
  accessKeyRecoveryError: boolean;
  accessKeyCreateIntent: AccessKeyCreateIntent | null;
  accessKeyMutationIntent: AccessKeyMutationIntent | null;
  roles: RoleAccessClient | null;
  roleSessionRevokeIntent: RoleSessionRevokeIntent | null;
  changeRoleSessionRevokeIntent(expectedRequestId: string | null, next: RoleSessionRevokeIntent | null): void;
  userPolicyChangeReady: boolean;
  userPolicyChangeIntent: UserPolicyChangeIntent | null;
  beginUserPolicyAttachment(user: AccountUserScene, policyId: string): boolean;
  beginUserPolicyRevocation(user: AccountUserScene, attachmentId: string): boolean;
  submitUserPolicyChange(requestId: string): Promise<boolean>;
  inspectUserPolicyChange(requestId: string): Promise<boolean>;
  endUserPolicyChange(requestId: string): boolean;
  scene: AccountAccessScene | null;
  initialUserDirectory?: AccountAccessScene;
  authorityPending: boolean;
  loading: boolean;
  busy: boolean;
  error: PasswordMutationError | null;
  success: "completed" | null;
  reload(): void;
  usersPage(after: string): void;
  accountsPage(after: string): void;
  retryDirectory(kind: AccountDirectoryKind): Promise<void>;
  refreshPolicyDirectory(): Promise<void>;
  loadUser(userId: string): Promise<AccountUserScene>;
  passwordResetUnknown: PasswordResetUnknown | null;
  passwordResetLookup: PasswordResetLookup | null;
  resetUserPassword(user: AccountUserScene, initialPassword: string): Promise<"applied" | "rejected" | "unknown">;
  lookupUnknownPasswordReset(requestId: string): Promise<void>;
  acknowledgeUnknownPasswordReset(requestId: string): boolean;
  execute(command: Exclude<AccountCommand, { kind: "reset-password" }>): Promise<boolean>;
};

const AccountAccessContext = createContext<AccountAccess | null>(null);
type AccountCapabilities = Pick<AccountAccessScene,
  "canListUsers" | "canListGroups" | "canListRoles" | "canReadAccounts" | "canCreateAccounts" | "canViewPolicies" |
  "canListOwnAccessKeys" | "canListAccessAnalyzers" | "canCreateAccessAnalyzers" | "canCreateSecurityReports" |
  "canListServiceRoleTemplates" | "canListServiceLinkedRoles" | "canReadSecuritySettings" | "canCreatePolicies"> & {
  hasPreviewWorkspace: boolean;
  supportsLiveRoles: boolean;
  supportsLiveAccessKeys: boolean;
  supportsLiveAccessAnalysis: boolean;
  supportsLiveSecurityReports: boolean;
  supportsLiveServiceAuthorizations: boolean;
};
const AccountCapabilitiesContext = createContext<AccountCapabilities | null>(null);

export function accountError(error: unknown): AccountError {
  if (error instanceof HttpProblem) {
    if (error.status === 401) return "expired";
    if (error.status === 403) return "forbidden";
    if (error.status === 409) return "conflict";
    if (error.status === 422 || error.status === 400) return "invalid";
  }
  return "unavailable";
}

function passwordMutationError(error: unknown): PasswordMutationError {
  return error instanceof HttpProblem && error.status === 422 && error.code === "iam.password.rejected"
    ? "passwordRejected" : accountError(error);
}

function userDeletionRejection(error: unknown): UserDeletionRejected["reason"] | null {
  if (!(error instanceof HttpProblem)) return null;
  if (error.status === 401 && error.code === "iam.authentication.failed") return "expired";
  if (error.status === 403 && error.code === "iam.authorization.denied") return "forbidden";
  if (error.status === 409 && error.code === "iam.state.conflict") return "conflict";
  if (error.status === 422 && (error.code === "iam.argument.invalid" || error.code === "iam.verification.rejected")) return "invalid";
  if (error.status === 400 && [
    "iam.body.unexpected",
    "iam.header.unsupported",
    "iam.json.invalid",
    "iam.query.unsupported",
    "iam.request.invalid"
  ].includes(error.code)) return "invalid";
  return null;
}

function executeAccountLifecycleMutation(owner: AccountLifecycleOwner, mutation: AccountLifecycleMutation): Promise<Account> {
  if (mutation.kind === "create") return owner.repository.create(owner.credential, mutation.command);
  if (mutation.kind === "set-status") return owner.repository.setStatus(owner.credential, mutation.accountId, mutation.command);
  return owner.repository.recoverRootCredentials(owner.credential, mutation.accountId, mutation.command);
}

async function readWhenAuthorized<T>(read: () => Promise<T>): Promise<T | null> {
  try {
    return await read();
  } catch (error) {
    if (error instanceof HttpProblem && error.status === 403) return null;
    throw error;
  }
}

// LIVE collection availability is not the mandatory current-identity boundary.
// Keep denial distinct from an unavailable projection; neither supplies data.
async function observeDirectory<T>(read: () => Promise<T>, isolate: boolean): Promise<{ value: T | null; failed: boolean }> {
  try { return { value: await read(), failed: false }; }
  catch (failure) {
    if (failure instanceof HttpProblem && failure.status === 403) return { value: null, failed: false };
    if (!isolate || failure instanceof HttpProblem && failure.status === 401) throw failure;
    return { value: null, failed: true };
  }
}

function accountCommandAvailable(scene: AccountAccessScene, command: AccountCommand, exactUsers: ReadonlyMap<string, AccountUserScene>): boolean {
  if (command.kind === "create-account") return scene.canCreateAccounts;
  if (command.kind === "set-alias") return scene.canSetAlias;
  if (command.kind === "set-account-status" || command.kind === "recover-root-credentials") {
    const account = scene.accounts.find((item) => item.id === command.accountId);
    return command.kind === "set-account-status" ? account?.canSetStatus === true : account?.canRecoverRoot === true;
  }
  const user = exactUsers.get(command.userId) ?? scene.users.find((item) => item.id === command.userId);
  if (!user) return false;
  if (command.kind === "set-status") return user.canSetStatus;
  if (command.kind === "reset-password") return user.canResetPassword;
  const policy = scene.policies.find((item) => item.id === command.policyId);
  if (!policy || policy.status !== "ACTIVE" || policy.resourceVersion !== command.policyResourceVersion) return false;
  return policy.scope === "INSTALLATION" ? user.canAttachPlatformPolicy : user.canAttachTenantPolicy;
}

export function AccountAccessProvider({ children, repository = httpAccountRepository, active = true, usersFirst = false, directoryScope, takeInitialIdentity, verifiedIdentity, initialAccountAfter, initialUserAfter }: {
  children: ReactNode;
  repository?: AccountRepository;
  active?: boolean;
  usersFirst?: boolean;
  directoryScope?: "platform" | "account";
  initialAccountAfter?: string;
  initialUserAfter?: string;
  takeInitialIdentity?(credential: string): AccountIdentity | undefined;
  verifiedIdentity?: AccountIdentity;
}) {
  const credential = useSessionCredential();
  const session = useSession();
  const expireSession = session.expire;
  const tenantId = session.current?.session.organizationId;
  const principalId = session.current?.session.principalId;
  const sessionId = session.current?.session.id;
  const sessionRevision = session.sessionRevision;
  const [scene, setScene] = useState<AccountAccessScene | null>(null);
  const [workspace, setWorkspace] = useState<AccessWorkspace | null>(null);
  const [workspaceError, setWorkspaceError] = useState<AccountAccess["workspaceError"]>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<PasswordMutationError | null>(null);
  const [success, setSuccess] = useState<"completed" | null>(null);
  const [revision, setRevision] = useState(0);
  const authorityRefreshPending = useRef(true);
  const [authorityRefreshRequested, setAuthorityRefreshRequested] = useState(true);
  const requestAuthorityRefresh = useCallback(() => {
    authorityRefreshPending.current = true;
    setAuthorityRefreshRequested(true);
    setLoading(true);
    setRevision((current) => current + 1);
  }, []);
  const mutationPending = useRef(false);
  const directoryRequest = useRef({ users: 0, accounts: 0, tenantPolicies: 0, platformPolicies: 0 });
  // View context survives list/detail navigation, not account/session changes.
  // Keeping it outside React state avoids rerendering the shell on each keystroke.
  const viewSession = useMemo(() => ({ credential, tenantId, principalId, sessionRevision }), [credential, tenantId, principalId, sessionRevision]);
  // A successful shell recheck supplies one fresh identity for the same
  // mounted directory. Never reuse it for a later retry or another session.
  const previousCheck = useRef({ viewSession, verifiedIdentity });
  const renewed = useRef<{ session: typeof viewSession; identity: AccountIdentity } | null>(null);
  useLayoutEffect(() => {
    const previous = previousCheck.current;
    previousCheck.current = { viewSession, verifiedIdentity };
    if (!active || previous.viewSession !== viewSession) {
      renewed.current = null;
      return;
    }
    if (!verifiedIdentity || previous.verifiedIdentity === verifiedIdentity) return;
    renewed.current = { session: viewSession, identity: verifiedIdentity };
    requestAuthorityRefresh();
  }, [active, requestAuthorityRefresh, verifiedIdentity, viewSession]);
  // A route change may reveal an in-flight page, but must never restart the
  // authority request or discard a directory the session already owns.
  const preferUsers = useRef(usersFirst);
  useLayoutEffect(() => { preferUsers.current = usersFirst; }, [usersFirst]);
  const [firstPage, setFirstPage] = useState<{
    session: typeof viewSession; repository: AccountRepository; revision: number; directory: AccountAccessScene;
  } | null>(null);
  const initialUserDirectory = active && loading && !scene && firstPage?.session === viewSession &&
    firstPage.repository === repository && firstPage.revision === revision ? firstPage.directory : undefined;
  const [verifiedIdentityOwner, setVerifiedIdentityOwner] = useState<{ session: typeof viewSession; repository: AccountRepository } | null>(null);
  const currentViewSession = useRef(viewSession);
  const settingsOwner = useMemo(() => ({ repository, viewSession, active, identity: requestToken("ui-settings-view-") }), [repository, viewSession, active]);
  const currentSettingsOwner = useRef<typeof settingsOwner | null>(settingsOwner);
  useLayoutEffect(() => { currentSettingsOwner.current = settingsOwner; return () => { currentSettingsOwner.current = null; }; }, [settingsOwner]);
  const policyAttachmentReadOwner = useMemo(() => ({ repository, viewSession, active }), [repository, viewSession, active]);
  const currentPolicyAttachmentReadOwner = useRef<typeof policyAttachmentReadOwner | null>(policyAttachmentReadOwner);
  useLayoutEffect(() => {
    currentPolicyAttachmentReadOwner.current = policyAttachmentReadOwner;
    return () => {
      if (currentPolicyAttachmentReadOwner.current === policyAttachmentReadOwner) currentPolicyAttachmentReadOwner.current = null;
    };
  }, [policyAttachmentReadOwner]);
  // Exact target reads are not members of the signed directory. Retain only
  // advisory UI facts for this Session, repository and read generation.
  const exactUsers = useMemo(() => ({ active, repository, revision, viewSession,
    users: new Map<string, AccountUserScene>(), requests: new Map<string, number>() }), [active, repository, revision, viewSession]);
  const currentExactUsers = useRef(exactUsers);
  const currentScene = useRef(scene);
  const verifiedIdentitySession = useRef<typeof viewSession | null>(null);
  const accessKeyOwner = useMemo(() => ({ repository, viewSession, exactUsers, identity: requestToken("ui-access-key-view-") }), [exactUsers, repository, viewSession]);
  const currentAccessKeyOwner = useRef<typeof accessKeyOwner | null>(accessKeyOwner);
  const resourceAccessOwner = useMemo(() => ({ repository, viewSession, active }), [active, repository, viewSession]);
  const currentResourceAccessOwner = useRef<typeof resourceAccessOwner | null>(resourceAccessOwner);
  const verifiedAuthority = verifiedIdentityOwner?.session === viewSession && verifiedIdentityOwner.repository === repository
    ? verifiedIdentityOwner : null;
  const exactAuthorityOwner = useMemo(() => ({ continuity: resourceAccessOwner, authority: verifiedAuthority }),
    [resourceAccessOwner, verifiedAuthority]);
  const authorityPending = authorityRefreshRequested || exactAuthorityOwner.authority === null;
  const currentExactAuthorityOwner = useRef<typeof exactAuthorityOwner | null>(exactAuthorityOwner);
  const exactPolicies = useMemo(() => ({ owner: exactAuthorityOwner, accesses: new Map<string, AccountPolicyAccess>(), requests: new Map<string, number>() }),
    [exactAuthorityOwner]);
  const currentExactPolicies = useRef<typeof exactPolicies | null>(exactPolicies);
  const [policyAuthorityRevision, setPolicyAuthorityRevision] = useState(0);
  const accessKeyStorageObservationRef = useRef<{ owner: typeof accessKeyOwner; status: "ready" | "blocked" } | null>(null);
  const [accessKeyStorageObservation, setAccessKeyStorageObservation] = useState<typeof accessKeyStorageObservationRef.current>(null);
  const markAccessKeyStorage = useCallback((owner: typeof accessKeyOwner, status: "ready" | "blocked") => {
    if (currentAccessKeyOwner.current !== owner) return false;
    const next = { owner, status };
    accessKeyStorageObservationRef.current = next;
    setAccessKeyStorageObservation(next);
    return true;
  }, []);
  const accessKeyRecoveryError = accessKeyStorageObservation?.owner !== accessKeyOwner || accessKeyStorageObservation.status !== "ready";
  useLayoutEffect(() => { currentViewSession.current = viewSession; }, [viewSession]);
  useLayoutEffect(() => {
    currentResourceAccessOwner.current = resourceAccessOwner;
    return () => {
      if (currentResourceAccessOwner.current === resourceAccessOwner) currentResourceAccessOwner.current = null;
    };
  }, [resourceAccessOwner]);
  useLayoutEffect(() => {
    currentExactAuthorityOwner.current = exactAuthorityOwner;
    authorityRefreshPending.current = authorityPending;
    return () => {
      if (currentExactAuthorityOwner.current === exactAuthorityOwner) currentExactAuthorityOwner.current = null;
    };
  }, [authorityPending, exactAuthorityOwner]);
  useLayoutEffect(() => {
    currentExactPolicies.current = exactPolicies;
    return () => {
      if (currentExactPolicies.current === exactPolicies) currentExactPolicies.current = null;
    };
  }, [exactPolicies]);
  useLayoutEffect(() => { currentExactUsers.current = exactUsers; }, [exactUsers]);
  useLayoutEffect(() => { currentScene.current = scene; }, [scene]);
  useLayoutEffect(() => {
    currentAccessKeyOwner.current = accessKeyOwner;
    return () => {
      if (currentAccessKeyOwner.current === accessKeyOwner) currentAccessKeyOwner.current = null;
    };
  }, [accessKeyOwner]);
  const accountLifecycleOwner = useMemo<AccountLifecycleOwner | null>(() => {
    if (directoryScope === "account" || !active || !credential || !tenantId || !principalId || !repository.accountLifecycle || repository.workspace) return null;
    return { repository: repository.accountLifecycle, credential, sessionRevision, actorAccountId: tenantId, actorPrincipalId: principalId };
  }, [active, credential, directoryScope, tenantId, principalId, repository, sessionRevision]);
  const currentLifecycleOwner = useRef(accountLifecycleOwner);
  useLayoutEffect(() => { currentLifecycleOwner.current = accountLifecycleOwner; }, [accountLifecycleOwner]);
  const lifecycleObservationRef = useRef<AccountLifecycleObservation | null>(null);
  const [lifecycleObservation, setLifecycleObservation] = useState<AccountLifecycleObservation | null>(null);
  const [lifecycleReadRevision, setLifecycleReadRevision] = useState(0);
  const lifecycleViewIdentity = useMemo(() => ({ owner: accountLifecycleOwner, revision: lifecycleReadRevision }), [accountLifecycleOwner, lifecycleReadRevision]);
  const commitLifecycleObservation = useCallback((observation: AccountLifecycleObservation) => {
    lifecycleObservationRef.current = observation;
    setLifecycleObservation(observation);
  }, []);
  useEffect(() => {
    let current = true;
    queueMicrotask(() => {
      if (!current || !accountLifecycleOwner) return;
      try {
        const intent = readAccountLifecycleIntent(window.localStorage, accountLifecycleOwner);
        commitLifecycleObservation({ owner: accountLifecycleOwner, error: null,
          pending: intent ? { intent, phase: "unknown", checking: false, error: null, completion: null } : null });
      } catch {
        commitLifecycleObservation({ owner: accountLifecycleOwner, error: "unavailable", pending: null });
      }
    });
    return () => { current = false; };
  }, [accountLifecycleOwner, commitLifecycleObservation]);
  const [storedRoleSessionRevokeIntent, setStoredRoleSessionRevokeIntent] = useState<{ session: typeof viewSession; intent: RoleSessionRevokeIntent } | null>(null);
  const roleSessionRevokeIntent = storedRoleSessionRevokeIntent?.session === viewSession ? storedRoleSessionRevokeIntent.intent : null;
  const userPolicyChangeOwner = useMemo(() => ({ repository, viewSession, active }), [repository, viewSession, active]);
  const currentUserPolicyChangeOwner = useRef<typeof userPolicyChangeOwner | null>(userPolicyChangeOwner);
  useLayoutEffect(() => {
    currentUserPolicyChangeOwner.current = userPolicyChangeOwner;
    return () => {
      if (currentUserPolicyChangeOwner.current === userPolicyChangeOwner) currentUserPolicyChangeOwner.current = null;
    };
  }, [userPolicyChangeOwner]);
  const userPolicyChangeReady = Boolean(active && verifiedIdentityOwner?.session === viewSession && verifiedIdentityOwner.repository === repository);
  const ownsVerifiedUserPolicyChange = useCallback(() => userPolicyChangeReady &&
    currentViewSession.current === viewSession && currentUserPolicyChangeOwner.current === userPolicyChangeOwner,
  [userPolicyChangeOwner, userPolicyChangeReady, viewSession]);
  const userPolicyChangeIdentityKey = active && tenantId && principalId && !repository.workspace
    ? userPolicyChangeStorageKey(tenantId, principalId) : null;
  const [storedUserPolicyChange, setStoredUserPolicyChange] = useState<{
    owner: typeof userPolicyChangeOwner;
    intent: UserPolicyChangeIntent | null;
  }>(() => ({
    owner: userPolicyChangeOwner,
    intent: userPolicyChangeIdentityKey && typeof window !== "undefined" && tenantId && principalId
      ? readUserPolicyChangeIntent(tenantId, principalId) : null
  }));
  if (storedUserPolicyChange.owner !== userPolicyChangeOwner) {
    const restored = userPolicyChangeIdentityKey && typeof window !== "undefined" && tenantId && principalId
      ? readUserPolicyChangeIntent(tenantId, principalId) : null;
    setStoredUserPolicyChange({ owner: userPolicyChangeOwner, intent: restored });
  }
  const userPolicyChangeIntent = storedUserPolicyChange.owner === userPolicyChangeOwner ? storedUserPolicyChange.intent : null;
  const userPolicyChangeRef = useRef<{ owner: typeof userPolicyChangeOwner; intent: UserPolicyChangeIntent } | null>(
    userPolicyChangeIntent ? { owner: userPolicyChangeOwner, intent: userPolicyChangeIntent } : null
  );
  useLayoutEffect(() => {
    userPolicyChangeRef.current = userPolicyChangeIntent ? { owner: userPolicyChangeOwner, intent: userPolicyChangeIntent } : null;
  }, [userPolicyChangeIntent, userPolicyChangeOwner]);
  const userPolicySubmission = useRef<{ owner: typeof userPolicyChangeOwner; requestId: string } | null>(null);
  useLayoutEffect(() => {
    const submission = userPolicySubmission.current;
    if (!submission || submission.owner === userPolicyChangeOwner) return;
    userPolicySubmission.current = null;
    mutationPending.current = false;
    setBusy(false);
  }, [userPolicyChangeOwner]);
  const passwordResetUnknownRef = useRef<{ session: typeof viewSession; intent: PasswordResetUnknown } | null>(null);
  const [storedPasswordResetUnknown, setStoredPasswordResetUnknown] = useState<typeof passwordResetUnknownRef.current>(null);
  const passwordResetUnknown = storedPasswordResetUnknown?.session === viewSession ? storedPasswordResetUnknown.intent : null;
  const [storedPasswordResetLookup, setStoredPasswordResetLookup] = useState<{ session: typeof viewSession; result: PasswordResetLookup } | null>(null);
  const userDeletionRecoveryOwner = useMemo(() => active && tenantId && principalId && !repository.workspace &&
    verifiedIdentityOwner?.session === viewSession && verifiedIdentityOwner.repository === repository
    ? { accountId: tenantId, actorPrincipalId: principalId, repository, viewSession }
    : null, [active, principalId, repository, tenantId, verifiedIdentityOwner, viewSession]);
  type UserDeletionRecoveryObservation = {
    owner: typeof userDeletionRecoveryOwner;
    intents: readonly UserDeletionIntent[];
    recoveryError: boolean;
    submittingRequestId: string | null;
  };
  const [storedUserDeletionRecovery, setStoredUserDeletionRecovery] = useState<UserDeletionRecoveryObservation | null>(null);
  if ((storedUserDeletionRecovery?.owner ?? null) !== userDeletionRecoveryOwner) {
    let next: UserDeletionRecoveryObservation | null = null;
    if (userDeletionRecoveryOwner && typeof window !== "undefined") {
      try {
        next = { owner: userDeletionRecoveryOwner, intents: readUserDeletionIntents(window.sessionStorage, userDeletionRecoveryOwner), recoveryError: false, submittingRequestId: null };
      } catch {
        next = { owner: userDeletionRecoveryOwner, intents: [], recoveryError: true, submittingRequestId: null };
      }
    }
    setStoredUserDeletionRecovery(next);
  }
  const userDeletionRecovery = storedUserDeletionRecovery?.owner === userDeletionRecoveryOwner ? storedUserDeletionRecovery : null;
  const userDeletionSubmission = useRef<{ owner: NonNullable<typeof userDeletionRecoveryOwner>; intent: UserDeletionIntent } | null>(null);
  const userDeletionUnknowns = (userDeletionRecovery?.intents ?? []).filter((intent) =>
    userDeletionRecovery?.submittingRequestId !== intent.commandRequestId);
  const userDeletionRecoveryError = Boolean(userDeletionRecoveryOwner && (!userDeletionRecovery || userDeletionRecovery.recoveryError));
  const userDeletionRecoveryRef = useRef<UserDeletionRecoveryObservation | null>(userDeletionRecovery);
  const currentUserDeletionRecoveryOwner = useRef<typeof userDeletionRecoveryOwner>(userDeletionRecoveryOwner);
  useLayoutEffect(() => {
    currentUserDeletionRecoveryOwner.current = userDeletionRecoveryOwner;
    userDeletionRecoveryRef.current = userDeletionRecovery;
  }, [userDeletionRecovery, userDeletionRecoveryOwner]);
  const publishUserDeletionRecovery = useCallback((owner: NonNullable<typeof userDeletionRecoveryOwner>, intents: readonly UserDeletionIntent[], recoveryError = false, submittingRequestId: string | null = null) => {
    if (currentUserDeletionRecoveryOwner.current !== owner) return false;
    const next: UserDeletionRecoveryObservation = { owner, intents: Object.freeze([...intents]), recoveryError, submittingRequestId };
    userDeletionRecoveryRef.current = next;
    setStoredUserDeletionRecovery(next);
    return true;
  }, []);
  useLayoutEffect(() => {
    if (userDeletionSubmission.current?.owner !== userDeletionRecoveryOwner) userDeletionSubmission.current = null;
  }, [userDeletionRecoveryOwner]);
  const accessKeyCreateRef = useRef<{ session: typeof viewSession; intent: AccessKeyCreateIntent } | null>(null);
  const accessKeyCreateSubmitting = useRef<{ session: typeof viewSession; requestId: string } | null>(null);
  const accessKeyIssuedRef = useRef<{ session: typeof viewSession; requestId: string; accessKeyId: string } | null>(null);
  const [storedAccessKeyCreate, setStoredAccessKeyCreate] = useState<typeof accessKeyCreateRef.current>(null);
  const accessKeyCreateIntent = storedAccessKeyCreate?.session === viewSession ? storedAccessKeyCreate.intent : null;
  const accessKeyMutationRef = useRef<{ session: typeof viewSession; intent: AccessKeyMutationIntent } | null>(null);
  const accessKeyMutationSubmitting = useRef<{ session: typeof viewSession; requestId: string } | null>(null);
  const [storedAccessKeyMutation, setStoredAccessKeyMutation] = useState<typeof accessKeyMutationRef.current>(null);
  const accessKeyMutationIntent = storedAccessKeyMutation?.session === viewSession ? storedAccessKeyMutation.intent : null;
  const securitySettingsIntentRef = useRef<AccountSecuritySettingsMutationIntent | null>(null);
  const securitySettingsIdentityKey = active && tenantId && principalId && !repository.workspace
    ? accountSecuritySettingsStorageKey(tenantId, principalId) : null;
  const [storedSecuritySettingsIntent, setStoredSecuritySettingsIntent] = useState<{
    identityKey: string | null;
    intent: AccountSecuritySettingsMutationIntent | null;
  }>({ identityKey: null, intent: null });
  if (storedSecuritySettingsIntent.identityKey !== securitySettingsIdentityKey) {
    const restored = securitySettingsIdentityKey && typeof window !== "undefined" && tenantId && principalId
      ? readAccountSecuritySettingsIntent(tenantId, principalId) : null;
    setStoredSecuritySettingsIntent({ identityKey: securitySettingsIdentityKey, intent: restored });
  }
  const securitySettingsIntent = storedSecuritySettingsIntent.identityKey === securitySettingsIdentityKey
    ? storedSecuritySettingsIntent.intent : null;
  useLayoutEffect(() => { securitySettingsIntentRef.current = securitySettingsIntent; }, [securitySettingsIntent]);
  const securitySettingsMutationPending = useRef<string | null>(null);
  const passwordResetLookup = storedPasswordResetLookup?.session === viewSession && storedPasswordResetLookup.result.requestId === passwordResetUnknown?.requestId
    ? storedPasswordResetLookup.result : null;
  useEffect(() => {
    const stored = passwordResetUnknownRef.current;
    if (!stored || stored.session === viewSession) return;
    passwordResetUnknownRef.current = null;
    setStoredPasswordResetUnknown(null);
    setStoredPasswordResetLookup(null);
  }, [viewSession]);
  useEffect(() => {
    if (accessKeyCreateRef.current?.session === viewSession) return;
    accessKeyCreateRef.current = null;
    accessKeyIssuedRef.current = null;
    setStoredAccessKeyCreate(null);
  }, [viewSession]);
  useEffect(() => {
    if (accessKeyMutationRef.current?.session === viewSession) return;
    accessKeyMutationRef.current = null;
    setStoredAccessKeyMutation(null);
  }, [viewSession]);
  const rememberSecuritySettingsIntent = useCallback((expectedRequestId: string | null, next: AccountSecuritySettingsMutationIntent | null): boolean => {
    if (currentViewSession.current !== viewSession || currentSettingsOwner.current !== settingsOwner || !tenantId || !principalId || !securitySettingsIdentityKey) return false;
    const current = securitySettingsIntentRef.current;
    if (expectedRequestId === null) {
      if (current || !next || next.accountId !== tenantId || next.actorId !== principalId) return false;
    } else if (!current || current.requestId !== expectedRequestId || next && (
      next.requestId !== current.requestId || next.accountId !== current.accountId || next.actorId !== current.actorId ||
      next.expectedFactorRevision !== current.expectedFactorRevision || !sameSecuritySettingsIntent(next.settings, current.settings)
    )) return false;
    securitySettingsIntentRef.current = next;
    setStoredSecuritySettingsIntent({ identityKey: securitySettingsIdentityKey, intent: next });
    if (next) storeAccountSecuritySettingsIntent(next);
    else if (current) clearAccountSecuritySettingsIntent(current);
    return true;
  }, [principalId, securitySettingsIdentityKey, settingsOwner, tenantId, viewSession]);
  const rememberUserPolicyChange = useCallback((expectedRequestId: string | null, next: UserPolicyChangeIntent | null): boolean => {
    if (currentViewSession.current !== viewSession || currentUserPolicyChangeOwner.current !== userPolicyChangeOwner) return false;
    const stored = userPolicyChangeRef.current;
    const current = stored?.owner === userPolicyChangeOwner ? stored.intent : null;
    if (expectedRequestId === null) {
      if (current || !next || next.accountId !== tenantId || next.actorId !== principalId) return false;
    } else if (!current || current.requestId !== expectedRequestId || next && (
      next.requestId !== current.requestId || next.accountId !== current.accountId || next.actorId !== current.actorId || next.kind !== current.kind || next.userId !== current.userId ||
      next.userQualifiedName !== current.userQualifiedName || next.policyId !== current.policyId ||
      next.policyDisplayName !== current.policyDisplayName || next.policyScope !== current.policyScope ||
      (next.kind === "attach" && current.kind === "attach" ?
        next.policyResourceVersion !== current.policyResourceVersion || next.defaultVersionId !== current.defaultVersionId :
        next.kind === "revoke" && current.kind === "revoke" ?
          next.attachmentId !== current.attachmentId || next.attachmentResourceVersion !== current.attachmentResourceVersion : true)
    )) return false;
    userPolicyChangeRef.current = next ? { owner: userPolicyChangeOwner, intent: next } : null;
    setStoredUserPolicyChange({ owner: userPolicyChangeOwner, intent: next });
    if (next && (next.phase === "submitting" || next.phase === "unknown" || next.phase === "checking" || next.phase === "confirmed")) storeUserPolicyChangeIntent(next);
    else if (current) clearUserPolicyChangeIntent(current);
    return true;
  }, [principalId, tenantId, userPolicyChangeOwner, viewSession]);
  const policyCreateRef = useRef<{ session: typeof viewSession; intent: PolicyCreateIntent } | null>(null);
  const [storedPolicyCreate, setStoredPolicyCreate] = useState<typeof policyCreateRef.current>(null);
  const policyCreateIntent = storedPolicyCreate?.session === viewSession ? storedPolicyCreate.intent : null;
  const rememberPolicyCreate = useCallback((expectedRequestId: string | null, next: PolicyCreateIntent | null): boolean => {
    if (currentViewSession.current !== viewSession) return false;
    const stored = policyCreateRef.current;
    const current = stored?.session === viewSession ? stored.intent : null;
    if (expectedRequestId === null) {
      if (current || !next || next.accountId !== tenantId) return false;
    } else if (!current || current.requestId !== expectedRequestId || next && (
      next.accountId !== current.accountId || next.requestId !== current.requestId ||
      next.displayName !== current.displayName || next.documentJSON !== current.documentJSON
    )) return false;
    const updated = next ? { session: viewSession, intent: next } : null;
    policyCreateRef.current = updated;
    setStoredPolicyCreate(updated);
    return true;
  }, [tenantId, viewSession]);
  const versionMutationOwner = useMemo<PolicyMutationOwner | null>(() => active && tenantId && principalId
    ? { accountId: tenantId, actorPrincipalId: principalId } : null, [active, principalId, tenantId]);
  const versionMutationRef = useRef<{ owner: PolicyMutationOwner; intent: PolicyVersionMutationIntent } | null>(null);
  const [storedVersionMutation, setStoredVersionMutation] = useState<typeof versionMutationRef.current>(null);
  const [versionMutationRecovery, setVersionMutationRecovery] = useState<{ owner: PolicyMutationOwner; error: "unavailable" | null } | null>(null);
  const versionMutationIntent = samePolicyMutationOwner(storedVersionMutation?.owner ?? null, versionMutationOwner)
    ? storedVersionMutation!.intent : null;
  const rememberVersionMutation = useCallback((expectedRequestId: string | null, next: PolicyVersionMutationIntent | null): boolean => {
    if (!versionMutationOwner) return false;
    const stored = versionMutationRef.current;
    const current = samePolicyMutationOwner(stored?.owner ?? null, versionMutationOwner) ? stored!.intent : null;
    if (expectedRequestId === null) {
      if (current || !next || next.accountId !== versionMutationOwner.accountId ||
          next.actorPrincipalId !== versionMutationOwner.actorPrincipalId) return false;
    } else {
      if (!current || current.requestId !== expectedRequestId) return false;
      if (next && (
        next.requestId !== current.requestId || next.accountId !== current.accountId ||
        next.actorPrincipalId !== current.actorPrincipalId || next.policyId !== current.policyId ||
        next.kind !== current.kind || next.resourceVersion !== current.resourceVersion ||
        (next.kind === "publish" && current.kind === "publish" ? next.documentJSON !== current.documentJSON :
          next.kind !== "publish" && current.kind !== "publish" ? next.versionId !== current.versionId : true) ||
        next.expectedDefaultVersionId !== current.expectedDefaultVersionId
      )) return false;
    }
    const updated = next ? { owner: versionMutationOwner, intent: next } : null;
    versionMutationRef.current = updated;
    setStoredVersionMutation(updated);
    return true;
  }, [versionMutationOwner]);
  useEffect(() => {
    if (!versionMutationOwner) return;
    const observe = () => {
      let stored: PolicyVersionMutationRecoveryIntent | null = null;
      try {
        const candidate = readPolicyMutationIntent(window.localStorage, versionMutationOwner);
        stored = isPolicyVersionMutationIntent(candidate) ? candidate : null;
        setVersionMutationRecovery({ owner: versionMutationOwner, error: null });
      } catch {
        setVersionMutationRecovery({ owner: versionMutationOwner, error: "unavailable" });
        return;
      }
      const current = versionMutationRef.current;
      if (!stored) {
        if (samePolicyMutationOwner(current?.owner ?? null, versionMutationOwner)) {
          versionMutationRef.current = null;
          setStoredVersionMutation(null);
        }
        return;
      }
      const recovered = recoverPolicyVersionMutation(stored);
      if (samePolicyMutationOwner(current?.owner ?? null, versionMutationOwner) && current &&
          samePolicyVersionMutationCommand(current.intent, recovered)) return;
      const updated = { owner: versionMutationOwner, intent: recovered };
      versionMutationRef.current = updated;
      setStoredVersionMutation(updated);
    };
    const onStorage = (event: StorageEvent) => {
      if (event.key === null || event.key === policyMutationStorageKey(versionMutationOwner)) observe();
    };
    const onLocal = (event: Event) => {
      if ((event as CustomEvent<unknown>).detail === policyMutationStorageKey(versionMutationOwner)) observe();
    };
    queueMicrotask(observe);
    window.addEventListener("storage", onStorage);
    window.addEventListener(policyMutationStorageEvent, onLocal);
    return () => {
      window.removeEventListener("storage", onStorage);
      window.removeEventListener(policyMutationStorageEvent, onLocal);
    };
  }, [versionMutationOwner]);
  const changeRoleSessionRevokeIntent = useCallback((expectedRequestId: string | null, next: RoleSessionRevokeIntent | null) => {
    setStoredRoleSessionRevokeIntent((stored) => {
      const current = stored?.session === viewSession ? stored.intent : null;
      if (expectedRequestId === null) {
        if (current || !next || next.accountId !== tenantId || next.item.session.accountId !== tenantId || next.item.session.roleId !== next.roleId) return stored;
        return { session: viewSession, intent: next };
      }
      if (!current || current.requestId !== expectedRequestId) return stored;
      if (next && (
        next.requestId !== current.requestId || next.accountId !== current.accountId || next.roleId !== current.roleId ||
        next.item.session.id !== current.item.session.id || next.item.session.accountId !== current.item.session.accountId || next.item.session.roleId !== current.item.session.roleId
      )) return stored;
      return next ? { session: viewSession, intent: next } : null;
    });
  }, [tenantId, viewSession]);
  const unrecoverableAccountRule = useRef<{ session: typeof viewSession; intent: PendingAccountRuleChange } | null>(null);
  const storedPolicyView = useRef<{ session: typeof viewSession; view: PolicyDirectoryView } | null>(null);
  const policyDirectoryView = useMemo(() => ({
    read() { const stored = storedPolicyView.current; return stored?.session === viewSession ? stored.view : { ...defaultPolicyDirectoryView }; },
    remember(view: PolicyDirectoryView) { storedPolicyView.current = { session: viewSession, view: { ...view } }; }
  }), [viewSession]);
  const clearWorkspaceError = useCallback(() => setWorkspaceError(null), []);
  const protectedMutation = useCallback(<T,>(request: () => Promise<T>): Promise<T> => {
    if (workspace?.personalMfa.reauthenticationRequired) {
      setWorkspaceError("reauthenticationRequired");
      return Promise.reject(new AccessWorkspaceError("reauthenticationRequired"));
    }
    return request();
  }, [workspace?.personalMfa.reauthenticationRequired]);
  const storedUserView = useRef<{ session: typeof viewSession; view: UserDirectoryView } | null>(null);
  const userDirectoryView = useMemo(() => ({
    read() { const stored = storedUserView.current; return stored?.session === viewSession ? stored.view : { ...defaultUserDirectoryView }; },
    remember(view: UserDirectoryView) { storedUserView.current = { session: viewSession, view: { ...view } }; }
  }), [viewSession]);
  const clearFeedback = useCallback(() => { setWorkspaceError(null); setSuccess(null); }, []);
  const canListUsers = Boolean(scene?.canListUsers);
  const canListGroups = Boolean(scene?.canListGroups);
  const canListRoles = Boolean(scene?.canListRoles);
  const canReadAccounts = Boolean(scene?.canReadAccounts);
  const canCreateAccounts = Boolean(scene?.canCreateAccounts);
  const canViewPolicies = Boolean(scene?.canViewPolicies);
  const canListOwnAccessKeys = Boolean(scene?.canListOwnAccessKeys);
  const canListAccessAnalyzers = Boolean(scene?.canListAccessAnalyzers);
  const canCreateAccessAnalyzers = Boolean(scene?.canCreateAccessAnalyzers);
  const canCreateSecurityReports = Boolean(scene?.canCreateSecurityReports);
  const canListServiceRoleTemplates = Boolean(scene?.canListServiceRoleTemplates);
  const canListServiceLinkedRoles = Boolean(scene?.canListServiceLinkedRoles);
  const canReadSecuritySettings = Boolean(scene?.canReadSecuritySettings);
  const canCreatePolicies = Boolean(scene?.canCreatePolicies);
  const hasPreviewWorkspace = Boolean(repository.workspace);
  const supportsLiveRoles = Boolean(repository.roles);
  const supportsLiveAccessKeys = Boolean(!repository.workspace && repository.accessKeys);
  const supportsLiveServiceAuthorizations = Boolean(!repository.workspace && (repository.listServiceRoleTemplates || repository.listServiceLinkedRoles));
  const supportsLiveAccessAnalysis = Boolean(!repository.workspace && repository.accessAnalysis);
  const supportsLiveSecurityReports = Boolean(!repository.workspace && repository.securityReports);
  // Navigation observes permission changes, not every form's pending/error state.
  const capabilities = useMemo(() => ({
    canListUsers,
    canListGroups,
    canListRoles,
    canReadAccounts,
    canCreateAccounts,
    canViewPolicies,
    canListOwnAccessKeys,
    canListAccessAnalyzers,
    canCreateAccessAnalyzers,
    canCreateSecurityReports,
    canListServiceRoleTemplates,
    canListServiceLinkedRoles,
    canReadSecuritySettings,
    canCreatePolicies,
    hasPreviewWorkspace,
    supportsLiveRoles,
    supportsLiveAccessKeys,
    supportsLiveAccessAnalysis,
    supportsLiveSecurityReports,
    supportsLiveServiceAuthorizations
  }), [canCreateAccounts, canCreateAccessAnalyzers, canCreatePolicies, canCreateSecurityReports, canListAccessAnalyzers,
    canListGroups, canListOwnAccessKeys, canListRoles, canListServiceLinkedRoles, canListServiceRoleTemplates, canListUsers,
    canReadAccounts, canReadSecuritySettings, canViewPolicies, hasPreviewWorkspace,
    supportsLiveAccessAnalysis, supportsLiveAccessKeys, supportsLiveRoles, supportsLiveSecurityReports, supportsLiveServiceAuthorizations]);

  useEffect(() => {
    if (!active || !credential || !tenantId) return;
    if (unrecoverableAccountRule.current?.session !== viewSession) unrecoverableAccountRule.current = null;
    let mounted = true;
    let reveal: number | undefined;
    directoryRequest.current.users += 1;
    directoryRequest.current.accounts += 1;
    directoryRequest.current.tenantPolicies += 1;
    directoryRequest.current.platformPolicies += 1;
    async function read() {
      // A discarded mount must not consume the one-use identity or start a directory read.
      await Promise.resolve();
      if (!mounted || currentViewSession.current !== viewSession) return;
      const check = renewed.current?.session === viewSession ? renewed.current : null;
      const initial = check?.identity ?? (revision === 0 ? takeInitialIdentity?.(credential!) : undefined);
      renewed.current = null;
      const identity = initial ?? await repository.currentIdentity(credential!);
      if (!mounted || currentViewSession.current !== viewSession) return;
      if (identity.account.id !== tenantId || identity.user.id !== principalId) throw new Error("INVALID_IAM_IDENTITY");
      const currentCapability = (action: Parameters<typeof findActionCapability>[1], id = identity.account.id) =>
        findActionCapability(identity.capabilities, action, "ACCOUNT", id)?.available === true;
      const absent = { value: null, failed: false };
      const isolate = !repository.workspace;
      const userAfter = isolate && !revision ? initialUserAfter : undefined;
      const [userRead, accountRead, tenantRead, platformRead] = await Promise.all([
        directoryScope !== "platform" && currentCapability("iam.user.list") ? observeDirectory(async () => {
          const page = userAfter ? await repository.listUsers(credential!, userAfter) : await repository.listUsers(credential!);
          if (page.items.some((entry) => entry.user.accountId !== tenantId || entry.user.id === identity.account.rootIdentity.principalId)) throw new Error("INVALID_IAM_TENANT");
          // Keep reads parallel. Only project a second scene if another directory
          // still blocks the next paint. Never expose it to command clients.
          if (isolate && !userAfter && mounted && preferUsers.current && !verifiedIdentitySession.current) {
            reveal = requestAnimationFrame(() => {
              if (!mounted || currentViewSession.current !== viewSession || !preferUsers.current) return;
              let directory: AccountAccessScene;
              try { directory = buildAccountAccessScene(identity, page, null, null, null); }
              catch { return; } // The complete read owns identity and projection errors.
              setFirstPage({ session: viewSession, repository, revision, directory });
            });
          }
          return page;
        }, isolate) : absent,
        directoryScope !== "account" && currentCapability("iam.account.read", "collection") ? observeDirectory(() =>
          initialAccountAfter && !revision ? repository.listAccounts(credential!, initialAccountAfter) : repository.listAccounts(credential!), isolate) : absent,
        directoryScope !== "platform" && currentCapability("iam.policy.list") ? observeDirectory(async () => {
          const directory = await repository.listPolicies(credential!, false);
          if (directory.accountId !== tenantId || directory.scope !== "TENANT") throw new Error("INVALID_IAM_TENANT");
          return directory;
        }, isolate) : absent,
        directoryScope ? absent : observeDirectory(async () => {
          const directory = await repository.listPolicies(credential!, true);
          if (directory.accountId !== tenantId || directory.scope !== "INSTALLATION") throw new Error("INVALID_IAM_TENANT");
          return directory;
        }, isolate)
      ]);
      const users = userRead.value, accounts = accountRead.value;
      let tenantPolicies = tenantRead.value, platformPolicies = platformRead.value;
      const failures: AccountDirectoryFailures = {};
      if (userRead.failed) failures.users = "unavailable";
      if (accountRead.failed) failures.accounts = "unavailable";
      if (tenantRead.failed) failures.tenantPolicies = "unavailable";
      if (platformRead.failed) failures.platformPolicies = "unavailable";
      const combinedPolicies = [...(tenantPolicies?.items ?? []), ...(platformPolicies?.items ?? [])];
      if (new Set(combinedPolicies.map((policy) => policy.id)).size !== combinedPolicies.length) {
        if (!isolate) throw new Error("INVALID_IAM_POLICY_DIRECTORY");
        tenantPolicies = null; platformPolicies = null;
        failures.tenantPolicies = "unavailable"; failures.platformPolicies = "unavailable";
      }
      // The advanced workspace is an explicit preview capability. Do not fetch its
      // larger graph unless the live directory boundary has authorized management.
      let extension = users !== null && repository.workspace ? await repository.workspace.read(credential!) : null;
      const localLock = unrecoverableAccountRule.current?.session === viewSession ? unrecoverableAccountRule.current.intent : null;
      if (extension && localLock) {
        if (extension.pendingAccountRuleChange && extension.pendingAccountRuleChange.requestId !== localLock.requestId) throw new Error("INVALID_PREVIEW_RECOVERY_STATE");
        extension = { ...extension, pendingAccountRuleChange: extension.pendingAccountRuleChange ?? localLock };
      }
      if (extension && (extension.accountId !== tenantId || extension.mode !== "preview")) throw new Error("INVALID_IAM_TENANT");
      const directory = buildAccountAccessScene(identity, users, accounts, tenantPolicies, platformPolicies, failures);
      // Even a final window is not the entire directory when it starts after a cursor.
      return { scene: userAfter ? { ...directory, directoryComplete: false } : directory, extension };
    }
    read().then((loaded) => { if (loaded && mounted && currentViewSession.current === viewSession) {
      verifiedIdentitySession.current = viewSession;
      setAuthorityRefreshRequested(false);
      setVerifiedIdentityOwner({ session: viewSession, repository });
      if (!repository.workspace && loaded.scene.accountId === tenantId && loaded.scene.currentUserId === principalId &&
        passwordResetUnknownRef.current?.session !== viewSession) {
        const intent = readPasswordResetUnknown(tenantId, principalId);
        if (intent) {
          const stored = { session: viewSession, intent };
          passwordResetUnknownRef.current = stored;
          setStoredPasswordResetUnknown(stored);
        }
      }
      if (!repository.workspace && loaded.scene.accountId === tenantId && loaded.scene.currentUserId === principalId) {
        const createStored = readAccessKeyCreateIntent(tenantId, principalId);
        const mutationStored = readAccessKeyMutationIntent(tenantId, principalId);
        markAccessKeyStorage(accessKeyOwner, createStored.status === "blocked" || mutationStored.status === "blocked" ? "blocked" : "ready");
        if (createStored.status === "ready" && accessKeyCreateRef.current?.session !== viewSession) {
          const stored = { session: viewSession, intent: createStored.intent };
          accessKeyCreateRef.current = stored;
          setStoredAccessKeyCreate(stored);
        }
        if (mutationStored.status === "ready" && accessKeyMutationRef.current?.session !== viewSession) {
          const stored = { session: viewSession, intent: mutationStored.intent };
          accessKeyMutationRef.current = stored;
          setStoredAccessKeyMutation(stored);
        }
      }
      setScene(loaded.scene); setWorkspace(loaded.extension); setError(null);
    } },
      (failure: unknown) => { if (mounted && currentViewSession.current === viewSession) {
        verifiedIdentitySession.current = null; setVerifiedIdentityOwner(null); setScene(null); setWorkspace(null); setError(accountError(failure));
        if (failure instanceof HttpProblem && failure.status === 401) expireSession(credential!, sessionRevision);
      } })
      .finally(() => {
        if (reveal !== undefined) cancelAnimationFrame(reveal);
        if (mounted) { setFirstPage(null); setLoading(false); }
        mounted = false;
      });
    return () => {
      mounted = false;
      if (reveal !== undefined) cancelAnimationFrame(reveal);
    };
  }, [accessKeyOwner, active, credential, directoryScope, expireSession, initialAccountAfter, initialUserAfter, markAccessKeyStorage, principalId, repository, revision, sessionRevision, takeInitialIdentity, tenantId, viewSession]);

  const loadUser = useCallback(async (userId: string): Promise<AccountUserScene> => {
    if (!active || !credential || !scene || !userId || userId === scene.accountOwner.id ||
        currentExactUsers.current !== exactUsers || currentViewSession.current !== viewSession) throw new Error("INVALID_IAM_USER_TARGET");
    const request = (exactUsers.requests.get(userId) ?? 0) + 1;
    exactUsers.requests.set(userId, request);
    exactUsers.users.delete(userId);
    try {
      const access = await repository.getUser(credential, userId);
      if (currentExactUsers.current !== exactUsers || currentViewSession.current !== viewSession ||
          exactUsers.requests.get(userId) !== request) throw new Error("STALE_IAM_STATE");
      if (access.user.id !== userId || access.user.accountId !== tenantId) throw new Error("INVALID_IAM_TENANT");
      const user = buildAccountUserScene({ id: scene.accountId, loginAlias: scene.loginAlias }, scene.policies, access);
      exactUsers.users.set(userId, user);
      return user;
    } catch (failure) {
      if (currentExactUsers.current === exactUsers && currentViewSession.current === viewSession && exactUsers.requests.get(userId) === request &&
          failure instanceof HttpProblem && failure.status === 401) expireSession(credential, sessionRevision);
      throw failure;
    }
  }, [active, credential, exactUsers, expireSession, repository, scene, sessionRevision, tenantId, viewSession]);

  const inspectPolicyAttachmentChange = useCallback(async (expectation: PolicyAttachmentChangeOperationExpectation): Promise<PolicyAttachmentChange> => {
    const read = repository.readPolicyAttachmentChange;
    const owner = policyAttachmentReadOwner;
    if (currentPolicyAttachmentReadOwner.current !== owner || !active || !credential || !scene || scene.accountId !== tenantId ||
        scene.currentUserId !== principalId || verifiedIdentityOwner?.session !== viewSession ||
        verifiedIdentityOwner.repository !== repository || !read) {
      throw new Error("IAM_POLICY_ATTACHMENT_COMPLETION_UNAVAILABLE");
    }
    const bound: PolicyAttachmentChangeExpectation = {
      ...expectation,
      accountId: scene.accountId,
      actorPrincipalId: scene.currentUserId
    };
    try {
      const completion = await read(credential, bound);
      if (currentPolicyAttachmentReadOwner.current !== owner) throw new Error("STALE_IAM_POLICY_ATTACHMENT_OWNER");
      return completion;
    } catch (failure) {
      if (currentPolicyAttachmentReadOwner.current !== owner) throw new Error("STALE_IAM_POLICY_ATTACHMENT_OWNER");
      if (failure instanceof HttpProblem && failure.status === 401 && expireSession(credential, sessionRevision)) {
        setScene(null); setWorkspace(null); setWorkspaceError(null); setSuccess(null); setError("expired");
      }
      throw failure;
    }
  }, [active, credential, expireSession, policyAttachmentReadOwner, principalId, repository, scene, sessionRevision, tenantId, verifiedIdentityOwner, viewSession]);

  const projectAccountSnapshot = useCallback((account: Account, access?: AccountAccessResource) => {
    setScene((current) => {
      if (!current) return current;
      const index = current.accounts.findIndex((item) => item.id === account.id);
      if (index < 0) return current;
      const existing = current.accounts[index]!;
      const projected = access ? buildAccountTenantScene(access) : {
        ...existing,
        name: account.displayName,
        loginAlias: account.loginAlias,
        rootLoginName: account.rootIdentity.loginName,
        rootPrincipalId: account.rootIdentity.principalId,
        enabled: account.status === "ACTIVE",
        resourceVersion: account.resourceVersion
      };
      if (existing.name === projected.name && existing.loginAlias === projected.loginAlias &&
          existing.rootLoginName === projected.rootLoginName && existing.rootPrincipalId === projected.rootPrincipalId &&
          existing.enabled === projected.enabled && existing.resourceVersion === projected.resourceVersion &&
          existing.canSetStatus === projected.canSetStatus && existing.statusRestrictionReason === projected.statusRestrictionReason &&
          existing.canRecoverRoot === projected.canRecoverRoot && existing.recoveryRestrictionReason === projected.recoveryRestrictionReason) {
        return current;
      }
      const accounts = [...current.accounts];
      accounts[index] = projected;
      return { ...current, accounts };
    });
  }, []);

  const runAccountLifecycleMutation = useCallback(async (mutation: AccountLifecycleMutation): Promise<AccountLifecycleMutationResult> => {
    const owner = accountLifecycleOwner, observation = lifecycleObservationRef.current;
    if (!owner || observation?.owner !== owner || observation.error) return { status: "rejected", reason: "unavailable" };
    if (observation.pending) return { status: "blocked" };
    const base = { format: 1, actorAccountId: owner.actorAccountId, actorPrincipalId: owner.actorPrincipalId,
      accountId: mutation.kind === "create" ? mutation.command.id : mutation.accountId, commandRequestId: mutation.command.requestId };
    const intent = parseAccountLifecycleIntent(mutation.kind === "create"
      ? { ...base, operation: "ACCOUNT_CREATE", expectedResourceVersion: 0 }
      : mutation.kind === "set-status"
        ? { ...base, operation: "ACCOUNT_SET_STATUS", expectedResourceVersion: mutation.command.resourceVersion, intendedStatus: mutation.command.status }
        : { ...base, operation: "ACCOUNT_ROOT_CREDENTIALS_RECOVER", expectedResourceVersion: mutation.command.resourceVersion });
    if (!intent) return { status: "rejected", reason: "invalid" };
    try {
      const existing = readAccountLifecycleIntent(window.localStorage, owner);
      if (existing) {
        commitLifecycleObservation({ owner, error: null, pending: { intent: existing, phase: "unknown", checking: false, error: null, completion: null } });
        return { status: "blocked" };
      }
      writeAccountLifecycleIntent(window.localStorage, intent);
    } catch {
      commitLifecycleObservation({ owner, pending: null, error: "unavailable" });
      return { status: "rejected", reason: "unavailable" };
    }
    const submission: AccountLifecycleObservation = { owner, error: null,
      pending: { intent, phase: "submitting", checking: false, error: null, completion: null } };
    commitLifecycleObservation(submission);
    const isCurrent = () => currentLifecycleOwner.current === owner && lifecycleObservationRef.current === submission;
    const clearKnownOutcome = (phase: "confirmed" | "rejected") => {
      try {
        clearAccountLifecycleIntent(window.localStorage, intent);
        commitLifecycleObservation({ owner, error: null, pending: null });
      } catch {
        commitLifecycleObservation({ owner, error: null, pending: { intent, phase, checking: false, error: "unavailable", completion: null } });
      }
    };
    try {
      // The credential-bearing command exists only for this one dispatch. It is
      // never retained in recovery state or available to a retry method.
      const account = await executeAccountLifecycleMutation(owner, mutation);
      if (!isCurrent()) return { status: "blocked" };
      clearKnownOutcome("confirmed");
      projectAccountSnapshot(account);
      return { status: "applied", account };
    } catch (failure) {
      if (!isCurrent()) return { status: "blocked" };
      if (failure instanceof HttpProblem && [400, 401, 403, 404, 409, 413, 415, 422].includes(failure.status)) {
        clearKnownOutcome("rejected");
        if (failure.status === 401 && expireSession(owner.credential, owner.sessionRevision)) {
          verifiedIdentitySession.current = null;
          setScene(null); setWorkspace(null); setWorkspaceError(null); setSuccess(null); setError("expired");
        }
        return failure.status === 409 ? { status: "conflict" } : { status: "rejected", reason: passwordMutationError(failure) };
      }
      commitLifecycleObservation({ ...submission, pending: { ...submission.pending!, phase: "unknown" } });
      return { status: "unknown" };
    }
  }, [accountLifecycleOwner, commitLifecycleObservation, expireSession, projectAccountSnapshot]);

  const accountLifecycle = useMemo<AccountLifecycleClient | null>(() => {
    if (!accountLifecycleOwner) return null;
    const owner = accountLifecycleOwner;
    const observation = lifecycleObservation?.owner === owner ? lifecycleObservation : null;
    const read = async <T,>(request: Promise<T>): Promise<T> => {
      try {
        const value = await request;
        if (currentLifecycleOwner.current !== owner) throw new Error("STALE_IAM_STATE");
        return value;
      }
      catch (failure) {
        if (currentLifecycleOwner.current !== owner) throw failure;
        if (failure instanceof HttpProblem && failure.status === 401 && expireSession(owner.credential, owner.sessionRevision)) {
          verifiedIdentitySession.current = null;
          setScene(null); setWorkspace(null); setWorkspaceError(null); setSuccess(null); setError("expired");
        }
        throw failure;
      }
    };
    return {
      identity: lifecycleViewIdentity,
      sessionRevision,
      canCreate: scene?.canCreateAccounts ?? false,
      createRestrictionReason: scene ? scene.createAccountsRestrictionReason : "AUTHORITY_REQUIRED",
      ready: Boolean(observation && !observation.error),
      recoveryError: observation?.error ?? null,
      pending: observation?.pending ?? null,
      list: async (after) => {
        const page = await read(owner.repository.list(owner.credential, after));
        if (after === undefined) {
          setScene((current) => current ? {
            ...current,
            accounts: page.items.map(buildAccountTenantScene),
            nextAccountPage: page.nextAfter,
            directoryFailures: { ...current.directoryFailures, accounts: undefined }
          } : current);
        }
        return page;
      },
      read: async (accountId) => {
        const access = await read(owner.repository.read(owner.credential, accountId));
        projectAccountSnapshot(access.account, access);
        return access;
      },
      create: (command) => runAccountLifecycleMutation({ kind: "create", command }),
      setStatus: (accountId, command) => runAccountLifecycleMutation({ kind: "set-status", accountId, command }),
      recoverRootCredentials: (accountId, command) => runAccountLifecycleMutation({ kind: "recover-root-credentials", accountId, command }),
      restore: (summary) => {
        if (summary.length > 16_384 || currentLifecycleOwner.current !== owner) return false;
        let intent: AccountLifecycleIntent | null;
        try { intent = parseAccountLifecycleIntent(JSON.parse(summary)); } catch { return false; }
        if (!intent || !sameAccountLifecycleActor(intent, owner)) return false;
        const current = lifecycleObservationRef.current;
        if (current?.owner !== owner) return false;
        if (current?.owner === owner && current.pending && (current.pending.checking || current.pending.phase !== "unknown" ||
            JSON.stringify(current.pending.intent) !== JSON.stringify(intent))) return false;
        try { writeAccountLifecycleIntent(window.localStorage, intent); } catch { return false; }
        commitLifecycleObservation({ owner, error: null, pending: { intent, phase: "unknown", checking: false, error: null, completion: null } });
        return true;
      },
      inspect: async () => {
        const current = lifecycleObservationRef.current;
        if (currentLifecycleOwner.current !== owner || current?.owner !== owner || !current.pending ||
            current.pending.phase !== "unknown" || current.pending.checking) return false;
        const intent = current.pending.intent;
        const checking = { ...current, pending: { ...current.pending, checking: true, error: null } };
        commitLifecycleObservation(checking);
        const isCurrent = () => currentLifecycleOwner.current === owner && lifecycleObservationRef.current === checking;
        try {
          const completion = await owner.repository.readCompletion(owner.credential, intent);
          if (!isCurrent()) return false;
          if (completion.actorAccountId !== intent.actorAccountId || completion.actorPrincipalId !== intent.actorPrincipalId ||
              completion.accountId !== intent.accountId || completion.commandRequestId !== intent.commandRequestId ||
              completion.operation !== intent.operation || completion.expectedResourceVersion !== intent.expectedResourceVersion ||
              completion.resultingResourceVersion !== intent.expectedResourceVersion + 1 ||
              (intent.operation === "ACCOUNT_SET_STATUS" && completion.status !== intent.intendedStatus)) throw new Error("INVALID_IAM_RESPONSE");
          // A completion is never projected into Account facts or capabilities.
          commitLifecycleObservation({ owner, error: null, pending: { intent, phase: "confirmed", checking: false, error: null, completion } });
          // Retire any pre-command detail/capability view without performing a
          // resource read as part of original-command inspection.
          setLifecycleReadRevision((revision) => revision + 1);
          return true;
        } catch (failure) {
          if (!isCurrent()) return false;
          const reason = failure instanceof HttpProblem && failure.status === 401 ? "expired"
            : failure instanceof HttpProblem && failure.status === 403 ? "forbidden"
              : failure instanceof HttpProblem && failure.status === 404 ? "notFound" : "unavailable";
          commitLifecycleObservation({ owner, error: null, pending: { intent, phase: "unknown", checking: false, error: reason, completion: null } });
          if (reason === "expired" && expireSession(owner.credential, owner.sessionRevision)) {
            verifiedIdentitySession.current = null;
            setScene(null); setWorkspace(null); setWorkspaceError(null); setSuccess(null); setError("expired");
          }
          return false;
        }
      },
      acknowledge: () => {
        const current = lifecycleObservationRef.current;
        if (currentLifecycleOwner.current !== owner || current?.owner !== owner || !current.pending || current.pending.checking ||
            !["confirmed", "rejected"].includes(current.pending.phase)) return false;
        try { clearAccountLifecycleIntent(window.localStorage, current.pending.intent); }
        catch { commitLifecycleObservation({ ...current, pending: { ...current.pending, error: "unavailable" } }); return false; }
        commitLifecycleObservation({ owner, error: null, pending: null });
        return true;
      }
    };
  }, [accountLifecycleOwner, commitLifecycleObservation, expireSession, lifecycleObservation, lifecycleViewIdentity, projectAccountSnapshot, runAccountLifecycleMutation, scene, sessionRevision]);

  const userManagementOwner = useMemo(() => ({ active, repository, viewSession, identity: requestToken("ui-user-management-view-") }), [active, repository, viewSession]);
  const currentUserManagementOwner = useRef<typeof userManagementOwner | null>(userManagementOwner);
  useLayoutEffect(() => { currentUserManagementOwner.current = userManagementOwner; return () => { currentUserManagementOwner.current = null; }; }, [userManagementOwner]);
  const userManagement = useMemo<UserManagementClient | null>(() => {
    const commands = repository.userManagement;
    if (!active || !credential || !scene || repository.workspace || !commands || scene.accountId !== tenantId || scene.currentUserId !== principalId || verifiedIdentityOwner?.session !== viewSession || verifiedIdentityOwner.repository !== repository) return null;
    const owns = () => currentUserManagementOwner.current === userManagementOwner && currentViewSession.current === viewSession && currentExactUsers.current === exactUsers;
    const canBegin = (intent: UserManagementIntent) => {
      const user = exactUsers.users.get(intent.userId);
      return Boolean(owns() && intent.accountId === tenantId && intent.actorPrincipalId === principalId && user && user.id !== scene.accountOwner.id &&
        user.resourceVersion === intent.expectedResourceVersion && (intent.operation === "USER_UPDATE" ? user.canUpdate && user.name !== intent.intendedDisplayName : user.canSetStatus && user.enabled !== (intent.intendedStatus === "ACTIVE")));
    };
    return {
      identity: userManagementOwner.identity, accountId: tenantId, actorPrincipalId: principalId, canBegin,
      submit(intent) { if (!canBegin(intent)) return Promise.reject(new UserManagementReviewRejected()); return commands.submit(credential, intent); },
      readCompletion(intent) {
        if (!owns() || intent.accountId !== tenantId || intent.actorPrincipalId !== principalId) return Promise.reject(new Error("STALE_USER_MANAGEMENT_OWNER"));
        return commands.readCompletion(credential, intent);
      },
      expire() { if (owns() && expireSession(credential, sessionRevision)) { setScene(null); setWorkspace(null); setWorkspaceError(null); setSuccess(null); setError("expired"); } }
    };
  }, [active, credential, exactUsers, expireSession, principalId, repository, scene, sessionRevision, tenantId, userManagementOwner, verifiedIdentityOwner, viewSession]);

  const userDeletionOwner = useMemo(() => ({ active, repository, viewSession, identity: requestToken("ui-user-deletion-view-") }), [active, repository, viewSession]);
  const currentUserDeletionOwner = useRef<typeof userDeletionOwner | null>(userDeletionOwner);
  useLayoutEffect(() => { currentUserDeletionOwner.current = userDeletionOwner; return () => { currentUserDeletionOwner.current = null; }; }, [userDeletionOwner]);
  const userDeletion = useMemo<UserDeletionClient | null>(() => {
    const remove = repository.deleteUser;
    if (!active || !credential || !scene || repository.workspace || !remove || scene.accountId !== tenantId || scene.currentUserId !== principalId ||
        verifiedIdentityOwner?.session !== viewSession || verifiedIdentityOwner.repository !== repository || !userDeletionRecoveryOwner) return null;
    const owns = () => currentUserDeletionOwner.current === userDeletionOwner && currentViewSession.current === viewSession && currentExactUsers.current === exactUsers;
    return {
      identity: userDeletionOwner.identity,
      accountId: tenantId,
      actorPrincipalId: principalId,
      async delete(userId, command) {
        const user = exactUsers.users.get(userId);
        if (!owns() || !user || user.id === scene.accountOwner.id || user.id === principalId || !user.canDelete ||
            user.accountId !== tenantId || user.resourceVersion !== command.resourceVersion || user.loginName !== command.expectedLoginName) {
          throw new UserDeletionRejected("conflict");
        }
        const recovery = userDeletionRecoveryRef.current;
        if (currentUserDeletionRecoveryOwner.current !== userDeletionRecoveryOwner || recovery?.owner !== userDeletionRecoveryOwner ||
            recovery.recoveryError || recovery.intents.some((known) => known.userId === userId) ||
            userDeletionSubmission.current?.owner === userDeletionRecoveryOwner) {
          throw new UserDeletionRecoveryUnavailable();
        }
        const intent: UserDeletionIntent = Object.freeze({
          format: 1,
          accountId: tenantId,
          actorPrincipalId: principalId,
          userId,
          loginName: command.expectedLoginName,
          expectedResourceVersion: command.resourceVersion,
          commandRequestId: command.requestId
        });
        try {
          writeUserDeletionIntent(window.sessionStorage, intent);
        } catch {
          publishUserDeletionRecovery(userDeletionRecoveryOwner, recovery.intents, true);
          throw new UserDeletionRecoveryUnavailable();
        }
        const pending = [...recovery.intents, intent].sort((left, right) => left.userId.localeCompare(right.userId));
        const submission = { owner: userDeletionRecoveryOwner, intent };
        userDeletionSubmission.current = submission;
        publishUserDeletionRecovery(userDeletionRecoveryOwner, pending, false, intent.commandRequestId);
        try {
          const result = await protectedMutation(() => remove(credential, tenantId, userId, command));
          if (!owns() || currentUserDeletionRecoveryOwner.current !== userDeletionRecoveryOwner || userDeletionSubmission.current !== submission) return result;
          if (!userDeletionResultMatches(result, intent)) throw new Error("INVALID_IAM_USER_DELETION");
          const remaining = pending.filter((known) => known.userId !== intent.userId);
          try {
            clearUserDeletionIntent(window.sessionStorage, intent);
            publishUserDeletionRecovery(userDeletionRecoveryOwner, remaining);
          } catch {
            // The verified server receipt remains success evidence. Keep the
            // deletion boundary closed because the stale local fence could not
            // be removed safely.
            publishUserDeletionRecovery(userDeletionRecoveryOwner, remaining, true);
          }
          return result;
        } catch (failure) {
          if (!owns() || currentUserDeletionRecoveryOwner.current !== userDeletionRecoveryOwner || userDeletionSubmission.current !== submission) throw failure;
          const rejection = userDeletionRejection(failure);
          if (rejection) {
            const remaining = pending.filter((known) => known.userId !== intent.userId);
            try {
              clearUserDeletionIntent(window.sessionStorage, intent);
              publishUserDeletionRecovery(userDeletionRecoveryOwner, remaining);
            } catch {
              publishUserDeletionRecovery(userDeletionRecoveryOwner, remaining, true);
              throw new UserDeletionRecoveryUnavailable();
            }
            throw new UserDeletionRejected(rejection);
          } else {
            publishUserDeletionRecovery(userDeletionRecoveryOwner, pending);
          }
          throw failure;
        } finally {
          if (userDeletionSubmission.current === submission) userDeletionSubmission.current = null;
        }
      },
      expire() {
        if (owns() && expireSession(credential, sessionRevision)) {
          setScene(null); setWorkspace(null); setWorkspaceError(null); setSuccess(null); setError("expired");
        }
      }
    };
  }, [active, credential, exactUsers, expireSession, principalId, protectedMutation, publishUserDeletionRecovery, repository, scene, sessionRevision, tenantId, userDeletionOwner, userDeletionRecoveryOwner, verifiedIdentityOwner, viewSession]);

  const groupsOwner = useMemo(() => ({ active, repository, viewSession, identity: requestToken("ui-groups-view-") }), [active, repository, viewSession]);
  const currentGroupsOwner = useRef<typeof groupsOwner | null>(groupsOwner);
  useLayoutEffect(() => { currentGroupsOwner.current = groupsOwner; return () => { currentGroupsOwner.current = null; }; }, [groupsOwner]);
  const groups = useMemo<GroupAccessClient | null>(() => {
    if (!active || !credential || !scene || scene.accountId !== tenantId || verifiedIdentityOwner?.session !== viewSession || verifiedIdentityOwner.repository !== repository) return null;
    const accountId = scene.accountId;
    return {
      identity: groupsOwner.identity,
      accountId,
      actorPrincipalId: scene.currentUserId,
      expire() {
        if (currentGroupsOwner.current === groupsOwner && currentViewSession.current === viewSession && expireSession(credential, sessionRevision)) {
          setScene(null); setWorkspace(null); setWorkspaceError(null); setSuccess(null); setError("expired");
        }
      },
      canList: scene.canListGroups,
      listRestrictionReason: scene.listGroupsRestrictionReason,
      canCreate: scene.canCreateGroups,
      createRestrictionReason: scene.createGroupsRestrictionReason,
      list: (after) => repository.listGroups(credential, accountId, after),
      get: (groupId) => repository.getGroup(credential, accountId, groupId),
      create: (command) => protectedMutation(() => repository.createGroup(credential, accountId, command)),
      update: (groupId, command) => protectedMutation(() => repository.updateGroup(credential, accountId, groupId, command)),
      delete: (groupId, command) => protectedMutation(() => repository.deleteGroup(credential, accountId, groupId, command)),
      listMemberships: (groupId, after) => repository.listGroupMemberships(credential, accountId, groupId, after),
      createMembership: (groupId, command) => protectedMutation(() => repository.createGroupMembership(credential, accountId, groupId, command)),
      removeMembership: (groupId, membershipId, command) => protectedMutation(() => repository.removeGroupMembership(credential, accountId, groupId, membershipId, command)),
      createPolicyAttachment: (groupId, command) => protectedMutation(() => repository.createGroupPolicyAttachment(credential, accountId, groupId, command)),
      revokePolicyAttachment: (attachmentId, command) => protectedMutation(() => repository.revokePolicyAttachment(credential, attachmentId, command)),
      inspectPolicyAttachmentChange
    };
  }, [active, credential, expireSession, groupsOwner, inspectPolicyAttachmentChange, protectedMutation, repository, scene, sessionRevision, tenantId, verifiedIdentityOwner, viewSession]);

  const permissionBoundaries = useMemo<UserBoundaryClient | null>(() => {
    const boundaryRepository = repository.permissionBoundaries;
    if (!active || !credential || !scene || scene.accountId !== tenantId || !boundaryRepository) return null;
    const accountId = scene.accountId;
    const target = (userId: string) => {
      if (!userId || userId === scene.accountOwner.id) throw new Error("INVALID_IAM_USER_TARGET");
      return userId;
    };
    const scoped = async <T,>(request: Promise<T>): Promise<T> => {
      try { return await request; }
      catch (failure) {
        if (failure instanceof HttpProblem && failure.status === 401 && expireSession(credential)) {
          setScene(null); setWorkspace(null); setWorkspaceError(null); setSuccess(null); setError("expired");
        }
        throw failure;
      }
    };
    return {
      accountId,
      load: (userId) => scoped((async () => {
        const user = await loadUser(target(userId));
        const boundary = await boundaryRepository.read(credential, accountId, userId);
        if (boundary.accountId !== accountId || boundary.userId !== userId) throw new Error("INVALID_IAM_TENANT");
        if (boundary.resourceVersion !== user.resourceVersion) throw new HttpProblem(409, "IAM_USER_REVISION_CHANGED");
        const policyRead = scene.tenantPoliciesAvailable ? await observeDirectory(async () => {
          const directory = await repository.listPolicies(credential, false);
          if (directory.accountId !== accountId || directory.scope !== "TENANT") throw new Error("INVALID_IAM_TENANT");
          return directory;
        }, !repository.workspace) : null;
        const directory = policyRead?.value ?? null;
        const policies = directory?.items ?? [];
        return { user, boundary, policies, policiesAvailable: directory !== null };
      })()),
      set: (userId, command) => protectedMutation(() => scoped(boundaryRepository.set(credential, accountId, target(userId), command))),
      remove: (userId, command) => protectedMutation(() => scoped(boundaryRepository.remove(credential, accountId, target(userId), command)))
    };
  }, [active, credential, expireSession, loadUser, protectedMutation, repository, scene, tenantId]);

  const authorizationProfiles = useMemo<AuthorizationProfileClient | null>(() => {
    if (!active || !credential || !scene || scene.accountId !== tenantId || !scene.canViewPolicies) return null;
    const accountId = scene.accountId;
    return {
      accountId,
      preview: Boolean(repository.workspace),
      async load() {
        try {
          const directory = await repository.listAuthorizationProfiles(credential);
          if (directory.accountId !== accountId) throw new Error("INVALID_IAM_TENANT");
          return { status: "ready", directory };
        } catch (failure) {
          if (failure instanceof HttpProblem) {
            if (failure.status === 401) {
              if (expireSession(credential)) {
                setScene(null); setWorkspace(null); setWorkspaceError(null); setSuccess(null); setError("expired");
              }
              return { status: "expired" };
            }
            if (failure.status === 403) return { status: "forbidden" };
            if (failure.status === 404 && failure.code === "iam.route.notfound") return { status: "routeUnavailable" };
          }
          return { status: "unavailable" };
        }
      }
    };
  }, [active, credential, expireSession, repository, scene, tenantId]);

  const serviceRoleTemplates = useMemo<ServiceRoleTemplateClient | null>(() => {
    const read = repository.listServiceRoleTemplates;
    if (!active || !credential || !scene || scene.accountId !== tenantId || !scene.canListServiceRoleTemplates || repository.workspace || !read) return null;
    return {
      sessionRevision,
      async load() {
        try {
          return { status: "ready", directory: await read(credential) };
        } catch (failure) {
          if (failure instanceof HttpProblem) {
            if (failure.status === 401) {
              if (expireSession(credential, sessionRevision)) {
                setScene(null); setWorkspace(null); setWorkspaceError(null); setSuccess(null); setError("expired");
              }
              return { status: "expired" };
            }
            if (failure.status === 403) return { status: "forbidden" };
            if (failure.status === 404 && failure.code === "iam.route.notfound") return { status: "routeUnavailable" };
          }
          return { status: "unavailable" };
        }
      }
    };
  }, [active, credential, expireSession, repository, scene, sessionRevision, tenantId]);

  const serviceLinkedRoles = useMemo<ServiceLinkedRoleClient | null>(() => {
    const list = repository.listServiceLinkedRoles;
    const read = repository.getServiceLinkedRole;
    if (!active || !credential || !scene || scene.accountId !== tenantId || !scene.canListServiceLinkedRoles || repository.workspace || !list || !read) return null;
    const accountId = scene.accountId;
    const failed = (failure: unknown): Exclude<ServiceLinkedRoleDirectoryLoad, { status: "ready" }> => {
      if (failure instanceof HttpProblem) {
        if (failure.status === 401) {
          if (expireSession(credential, sessionRevision)) {
            setScene(null); setWorkspace(null); setWorkspaceError(null); setSuccess(null); setError("expired");
          }
          return { status: "expired" };
        }
        if (failure.status === 403) return { status: "forbidden" };
        if (failure.status === 404 && failure.code === "iam.route.notfound") return { status: "routeUnavailable" };
      }
      return { status: "unavailable" };
    };
    const accessFailed = (failure: unknown): Exclude<ServiceLinkedRoleAccessLoad, { status: "ready" }> => {
      if (failure instanceof HttpProblem && failure.status === 404 && failure.code !== "iam.route.notfound") return { status: "notFound" };
      return failed(failure);
    };
    return {
      accountId,
      sessionRevision,
      async list(after) {
        try { return { status: "ready", directory: await list(credential, accountId, after) }; }
        catch (failure) { return failed(failure); }
      },
      async read(roleId, after) {
        try { return { status: "ready", access: await read(credential, accountId, roleId, after) }; }
        catch (failure) { return accessFailed(failure); }
      }
    };
  }, [active, credential, expireSession, repository, scene, sessionRevision, tenantId]);

  const policyReadAccountId = scene?.accountId;
  const policyRead = useMemo<AccountPolicyReadClient | null>(() => {
    if (!active || !credential || !policyReadAccountId || policyReadAccountId !== tenantId || !repository.readPolicy || repository.workspace || !exactAuthorityOwner.authority) return null;
    const accountId = policyReadAccountId;
    const owns = () => currentExactAuthorityOwner.current === exactAuthorityOwner && !authorityRefreshPending.current;
    const readFailure = (failure: unknown): AccountPolicyReadFailure => {
      if (failure instanceof HttpProblem) {
        if (failure.status === 401) {
          if (owns() && expireSession(credential, sessionRevision)) {
            setScene(null); setWorkspace(null); setWorkspaceError(null); setSuccess(null); setError("expired");
          }
          return { status: "expired" };
        }
        if (failure.status === 403) return { status: "forbidden" };
        if (failure.status === 404) return { status: failure.code === "iam.route.notfound" ? "routeUnavailable" : "notFound" };
      }
      return { status: "unavailable" };
    };
    return {
      accountId, sessionRevision, continuityIdentity: exactAuthorityOwner.continuity,
      async read(policyId) {
        const request = (exactPolicies.requests.get(policyId) ?? 0) + 1;
        exactPolicies.requests.set(policyId, request);
        if (exactPolicies.accesses.delete(policyId)) setPolicyAuthorityRevision((current) => current + 1);
        try {
          if (!owns()) throw new HttpProblem(409, "IAM_AUTHORITY_REFRESH_IN_PROGRESS");
          const access = await repository.readPolicy!(credential, accountId, policyId);
          const detail = access.detail;
          if (!owns() || currentExactPolicies.current !== exactPolicies || exactPolicies.requests.get(policyId) !== request) throw new Error("STALE_IAM_STATE");
          if (detail.policy.id !== policyId || detail.policy.scope !== "TENANT" ||
              detail.policy.accountId !== null && detail.policy.accountId !== accountId ||
              detail.version.policyId !== policyId || detail.version.versionId !== detail.policy.defaultVersionId) throw new Error("INVALID_IAM_RESPONSE");
          exactPolicies.accesses.set(policyId, structuredClone(access));
          setPolicyAuthorityRevision((current) => current + 1);
          return { status: "ready", access };
        } catch (failure) {
          if (currentExactPolicies.current === exactPolicies && exactPolicies.requests.get(policyId) === request && exactPolicies.accesses.delete(policyId)) {
            setPolicyAuthorityRevision((current) => current + 1);
          }
          return readFailure(failure);
        }
      },
      listVersions: repository.listPolicyVersions ? async (policyId) => {
        try {
          if (!owns()) throw new HttpProblem(409, "IAM_AUTHORITY_REFRESH_IN_PROGRESS");
          const directory = await repository.listPolicyVersions!(credential, accountId, policyId);
          if (!owns()) throw new Error("STALE_IAM_STATE");
          if (directory.policy.id !== policyId || directory.policy.management !== "CUSTOMER" ||
              directory.policy.accountId !== accountId || directory.policy.scope !== "TENANT" ||
              directory.policy.status !== "ACTIVE" || !directory.items.some((item) => item.versionId === directory.policy.defaultVersionId)) {
            throw new Error("INVALID_IAM_RESPONSE");
          }
          return { status: "ready", directory };
        } catch (failure) { return readFailure(failure); }
      } : undefined,
      readVersion: repository.readPolicyVersion ? async (policyId, versionId) => {
        try {
          if (!owns()) throw new HttpProblem(409, "IAM_AUTHORITY_REFRESH_IN_PROGRESS");
          const detail = await repository.readPolicyVersion!(credential, accountId, policyId, versionId);
          if (!owns()) throw new Error("STALE_IAM_STATE");
          if (detail.policy.id !== policyId || detail.policy.management !== "CUSTOMER" ||
              detail.policy.accountId !== accountId || detail.policy.scope !== "TENANT" ||
              detail.policy.status !== "ACTIVE" || detail.version.policyId !== policyId || detail.version.versionId !== versionId) {
            throw new Error("INVALID_IAM_RESPONSE");
          }
          return { status: "ready", detail };
        } catch (failure) { return readFailure(failure); }
      } : undefined
    };
  }, [active, credential, exactAuthorityOwner, exactPolicies, expireSession, repository, policyReadAccountId, sessionRevision, tenantId]);

  const policyCreate = useMemo<PolicyCreateClient | null>(() => {
    if (!active || !credential || !scene || scene.accountId !== tenantId || repository.workspace || !repository.createPolicy) return null;
    const accountId = scene.accountId;
    const pending = policyCreateIntent?.accountId === accountId ? policyCreateIntent : null;
    if (!scene.canCreatePolicies && !pending) return null;
    const expire = () => {
      if (expireSession(credential, sessionRevision)) {
        setScene(null); setWorkspace(null); setWorkspaceError(null); setSuccess(null); setError("expired");
      }
    };
    const attempt = async (intent: PolicyCreateIntent, retrying: boolean): Promise<PolicyCreateResult> => {
      try {
        const detail = await repository.createPolicy!(credential, accountId, {
          displayName: intent.displayName, document: JSON.parse(intent.documentJSON) as AccountPolicyDocument, requestId: intent.requestId
        });
        if (!rememberPolicyCreate(intent.requestId, null)) return { status: "blocked" };
        setScene((current) => current?.accountId === accountId ? { ...current,
          policies: current.policies.some((policy) => policy.id === detail.policy.id) ? current.policies : [...current.policies,
            { ...detail.policy, owner: "tenant" as const, scopeKind: "tenant" as const, available: true }]
        } : current);
        return { status: "applied", detail };
      } catch (failure) {
        if (policyCreateRef.current?.session !== viewSession || policyCreateRef.current.intent.requestId !== intent.requestId) return { status: "blocked" };
        if (!retrying && failure instanceof HttpProblem && [400, 401, 403, 404, 409, 413, 415, 422].includes(failure.status)) {
          rememberPolicyCreate(intent.requestId, null);
          if (failure.status === 401) expire();
          return { status: "rejected", reason: failure.status === 401 ? "expired" : failure.status === 403 ? "forbidden" :
            failure.status === 404 ? "routeUnavailable" : failure.status === 409 ? "conflict" : "invalid" };
        }
        rememberPolicyCreate(intent.requestId, { ...intent, phase: "unknown" });
        if (failure instanceof HttpProblem && failure.status === 401) expire();
        return { status: "unknown" };
      }
    };
    return {
      pending,
      begin(input) {
        if (authorityRefreshPending.current || !scene.canCreatePolicies || !input.displayName.trim() || input.document.scope !== "TENANT") return Promise.resolve({ status: "blocked" });
        const intent: PolicyCreateIntent = { accountId, displayName: input.displayName.trim(),
          documentJSON: JSON.stringify(input.document), requestId: requestToken("ui-policy-create-"), phase: "submitting" };
        if (!rememberPolicyCreate(null, intent)) return Promise.resolve({ status: "blocked" });
        return attempt(intent, false);
      },
      retry() {
        if (authorityRefreshPending.current) return Promise.resolve({ status: "blocked" });
        const current = policyCreateRef.current;
        if (current?.session !== viewSession || current.intent.phase !== "unknown") return Promise.resolve({ status: "blocked" });
        const intent = { ...current.intent, phase: "submitting" as const };
        if (!rememberPolicyCreate(intent.requestId, intent)) return Promise.resolve({ status: "blocked" });
        return attempt(intent, true);
      },
      acknowledge() {
        const current = policyCreateRef.current;
        return current?.session === viewSession && current.intent.phase === "unknown" && rememberPolicyCreate(current.intent.requestId, null);
      }
    };
  }, [active, credential, expireSession, policyCreateIntent, rememberPolicyCreate, repository, scene, sessionRevision, tenantId, viewSession]);

  const expirePolicyMutationOwner = useCallback((originalCredential: string, revision: number) => {
    if (expireSession(originalCredential, revision)) {
      verifiedIdentitySession.current = null;
      setScene(null); setWorkspace(null); setWorkspaceError(null); setSuccess(null); setError("expired");
    }
  }, [expireSession]);
  const currentExactPolicyAccess = useCallback((policyId: string, action: Parameters<typeof findActionCapability>[1]) => {
    void policyAuthorityRevision;
    if (authorityRefreshPending.current || currentExactPolicies.current !== exactPolicies) return null;
    const access = exactPolicies.accesses.get(policyId);
    return access && findActionCapability(access.capabilities, action, "POLICY", policyId)?.available === true ? access : null;
  }, [exactPolicies, policyAuthorityRevision]);
  const authorizePolicyMutationBegin = useCallback((detail: AccountPolicyDetail, input: { kind: "update"; displayName: string } | { kind: "retire" }) => {
    const current = currentExactPolicyAccess(detail.policy.id, input.kind === "update" ? "iam.policy.update" : "iam.policy.delete");
    return Boolean(current && current.detail.policy.accountId === detail.policy.accountId && current.detail.policy.management === detail.policy.management &&
      current.detail.policy.scope === detail.policy.scope && current.detail.policy.status === detail.policy.status &&
      current.detail.policy.resourceVersion === detail.policy.resourceVersion && current.detail.policy.defaultVersionId === detail.policy.defaultVersionId &&
      current.detail.version.policyId === detail.version.policyId && current.detail.version.versionId === detail.version.versionId &&
      current.detail.version.contentDigest === detail.version.contentDigest);
  }, [currentExactPolicyAccess]);
  const policyMutation = useLivePolicyMutation({
    enabled: Boolean(active && !repository.workspace && scene?.accountId === tenantId &&
      verifiedIdentityOwner?.session === viewSession && verifiedIdentityOwner.repository === repository),
    accountId: tenantId, actorPrincipalId: principalId, credential: credential ?? undefined,
    sessionRevision, repository, protect: protectedMutation, onExpired: expirePolicyMutationOwner,
    versionPolicyId: versionMutationIntent?.policyId, authorityPending,
    authorizeBegin: authorizePolicyMutationBegin
  });

  const policyVersionAction = useCallback((intent: Pick<PolicyVersionMutationInput, "kind">) => intent.kind === "publish"
    ? "iam.policy-version.create" as const : intent.kind === "set-default" ? "iam.policy.set-default-version" as const : "iam.policy-version.delete" as const, []);
  const recoveryPolicyVersionAction = useCallback((intent: PolicyVersionMutationRecoveryIntent) => intent.kind === "publish-version"
    ? "iam.policy-version.create" as const : intent.kind === "set-default-version" ? "iam.policy.set-default-version" as const : "iam.policy-version.delete" as const, []);
  const policyVersionBeginAccess = useCallback((input: PolicyVersionMutationInput) => {
    const current = currentExactPolicyAccess(input.policyId, policyVersionAction(input));
    return current && current.detail.policy.resourceVersion === input.resourceVersion &&
      current.detail.policy.defaultVersionId === input.expectedDefaultVersionId ? current : null;
  }, [currentExactPolicyAccess, policyVersionAction]);
  void policyAuthorityRevision;
  const policyVersionMutation = useMemo<PolicyVersionMutationClient | null>(() => {
    if (!active || !credential || !scene || scene.accountId !== tenantId || !versionMutationOwner || repository.workspace ||
        !repository.setDefaultPolicyVersion || !repository.retirePolicyVersion || !repository.readPolicy || !repository.listPolicyVersions) return null;
    const accountId = scene.accountId;
    const clientSession = viewSession;
    const storageReady = samePolicyMutationOwner(versionMutationRecovery?.owner ?? null, versionMutationOwner) &&
      versionMutationRecovery?.error === null && policyMutation?.recoveryError !== "unavailable";
    const currentStored = () => {
      const stored = readPolicyMutationIntent(window.localStorage, versionMutationOwner);
      return isPolicyVersionMutationIntent(stored) ? stored : null;
    };
    const ownsSession = () => currentViewSession.current === clientSession &&
      currentViewSession.current.tenantId === versionMutationOwner.accountId &&
      currentViewSession.current.principalId === versionMutationOwner.actorPrincipalId;
    const ownsIntent = (intent: PolicyVersionMutationIntent) => {
      const current = versionMutationRef.current;
      return ownsSession() && samePolicyMutationOwner(current?.owner ?? null, versionMutationOwner) &&
        Boolean(current && samePolicyVersionMutationCommand(current.intent, intent));
    };
    const expire = () => {
      if (ownsSession() && expireSession(credential, sessionRevision)) {
        setScene(null); setWorkspace(null); setWorkspaceError(null); setSuccess(null); setError("expired");
      }
    };
    const projectApplied = (intent: PolicyVersionMutationIntent, detail: AccountPolicyDetail) => {
      const exact = exactPolicies.accesses.get(intent.policyId);
      if (currentExactPolicies.current === exactPolicies && exact) {
        if (detail.version.versionId === detail.policy.defaultVersionId) {
          exactPolicies.accesses.set(intent.policyId, { detail: structuredClone(detail), capabilities: exact.capabilities });
        } else {
          exactPolicies.accesses.delete(intent.policyId);
        }
        setPolicyAuthorityRevision((current) => current + 1);
      }
      setScene((current) => current?.accountId === accountId ? { ...current,
        policies: current.policies.map((policy) => policy.id === intent.policyId ? { ...policy, ...detail.policy } : policy)
      } : current);
    };
    const resultMatches = (stored: PolicyVersionMutationRecoveryIntent, detail: AccountPolicyDetail) => {
      const policy = detail.policy;
      if (policy.id !== stored.policy.id || policy.accountId !== stored.accountId || policy.management !== "CUSTOMER" ||
          policy.scope !== "TENANT" || policy.status !== "ACTIVE" || policy.displayName !== stored.policy.displayName ||
          policy.createdAt !== stored.policy.createdAt || policy.resourceVersion !== stored.policy.resourceVersion + 1 ||
          detail.version.policyId !== stored.policy.id) return false;
      if (stored.kind === "publish-version") {
        return policy.defaultVersionId === stored.policy.defaultVersionId && detail.version.versionId !== stored.policy.defaultVersionId;
      }
      if (stored.kind === "set-default-version") {
        return policy.defaultVersionId === stored.versionId && detail.version.versionId === stored.versionId;
      }
      return policy.defaultVersionId === stored.policy.defaultVersionId && detail.version.versionId === stored.policy.defaultVersionId &&
        detail.version.contentDigest === stored.contentDigest;
    };
    const publishUnknown = (intent: PolicyVersionMutationIntent) => {
      rememberVersionMutation(intent.requestId, { ...intent, phase: "unknown", observation: null, observationError: null });
    };
    const attempt = async (stored: PolicyVersionMutationRecoveryIntent, retrying: boolean): Promise<PolicyVersionMutationResult> => {
      const intent = { ...recoverPolicyVersionMutation(stored), phase: "submitting" as const };
      try {
        const detail = await protectedMutation(() => stored.kind === "publish-version"
          ? repository.createPolicyVersion!(credential, accountId, stored.policy.id, {
            document: JSON.parse(stored.documentJSON) as AccountPolicyDocument,
            resourceVersion: stored.policy.resourceVersion, expectedDefaultVersionId: stored.policy.defaultVersionId, requestId: stored.requestId
          })
          : stored.kind === "set-default-version" ? repository.setDefaultPolicyVersion!(credential, accountId, stored.policy.id, {
            versionId: stored.versionId, resourceVersion: stored.policy.resourceVersion, requestId: stored.requestId
          })
          : repository.retirePolicyVersion!(credential, accountId, stored.policy.id, stored.versionId, {
            resourceVersion: stored.policy.resourceVersion, expectedDefaultVersionId: stored.policy.defaultVersionId, requestId: stored.requestId
          }));
        if (!ownsIntent(intent) || !resultMatches(stored, detail)) {
          if (ownsIntent(intent)) publishUnknown(intent);
          return ownsIntent(intent) ? { status: "unknown" } : { status: "blocked" };
        }
        try { clearPolicyMutationIntent(window.localStorage, stored); }
        catch { publishUnknown(intent); return { status: "unknown" }; }
        projectApplied(intent, detail);
        return { status: "applied", detail };
      } catch (failure) {
        if (!ownsIntent(intent)) return { status: "blocked" };
        if (failure instanceof AccessWorkspaceError) {
          try { clearPolicyMutationIntent(window.localStorage, stored); } catch { publishUnknown(intent); return { status: "unknown" }; }
          return { status: "blocked" };
        }
        if (!retrying && failure instanceof HttpProblem && [400, 401, 403, 404, 409, 413, 415, 422].includes(failure.status)) {
          try { clearPolicyMutationIntent(window.localStorage, stored); }
          catch { publishUnknown(intent); if (failure.status === 401) expire(); return { status: "unknown" }; }
          if (failure.status === 401) expire();
          return { status: "rejected", reason: failure.status === 401 ? "expired" : failure.status === 403 ? "forbidden" : failure.status === 404 ? "notFound" : failure.status === 409 ? "conflict" : "invalid" };
        }
        publishUnknown(intent);
        if (failure instanceof HttpProblem && failure.status === 401) expire();
        return { status: "unknown" };
      }
    };
    const coordinate = async <T,>(run: () => Promise<T>, blocked: T): Promise<T> => {
      if (!ownsSession() || !storageReady) return blocked;
      try {
        return await withPolicyMutationLock(versionMutationOwner, async () => ownsSession() ? run() : blocked);
      } catch {
        if (ownsSession()) setVersionMutationRecovery({ owner: versionMutationOwner, error: "unavailable" });
        return blocked;
      }
    };
    // This is presentation state, so derive it from the current render's exact
    // authority snapshot. The retry handler independently revalidates the
    // journal and the current ref-owned snapshot under the cross-tab lock.
    void policyAuthorityRevision;
    const retryAccess = versionMutationIntent ? exactPolicies.accesses.get(versionMutationIntent.policyId) : null;
    const retryBlockedByAuthority = Boolean(versionMutationIntent && (authorityPending || !retryAccess ||
      findActionCapability(retryAccess.capabilities, policyVersionAction(versionMutationIntent), "POLICY", versionMutationIntent.policyId)?.available !== true));
    return {
      pending: versionMutationIntent,
      blockedByMetadata: Boolean(policyMutation?.pending),
      blockedByAuthority: authorityPending,
      retryBlockedByAuthority,
      recoveryError: storageReady ? null : "unavailable",
      canPublish: Boolean(repository.createPolicyVersion) && storageReady,
      begin(input) {
        const initial = policyVersionBeginAccess(input);
        if (!initial || policyMutation?.pending || !storageReady || input.kind === "publish" && !repository.createPolicyVersion ||
            input.kind === "retire" && input.versionId === input.expectedDefaultVersionId ||
            input.kind === "set-default" && input.versionId === input.expectedDefaultVersionId ||
            !scene.policies.some((policy) => policy.id === input.policyId && policy.management === "CUSTOMER" && policy.accountId === accountId && policy.scope === "TENANT" && policy.status === "ACTIVE")) {
          return Promise.resolve({ status: "blocked" });
        }
        return coordinate(async () => {
          const access = policyVersionBeginAccess(input);
          if (!access || currentStored() || readPolicyMutationIntent(window.localStorage, versionMutationOwner)) return { status: "blocked" };
          const subject = input.kind === "publish"
            ? { kind: "publish-version" as const, documentJSON: JSON.stringify(input.document) }
            : { kind: input.kind === "set-default" ? "set-default-version" as const : "retire-version" as const, versionId: input.versionId };
          const stored = parsePolicyMutationIntent({ format: 1, ...subject, accountId, actorPrincipalId: versionMutationOwner.actorPrincipalId,
            policy: structuredClone(access.detail.policy), contentDigest: access.detail.version.contentDigest,
            requestId: requestToken("ui-policy-version-"), createdAt: new Date().toISOString(), state: "UNKNOWN" });
          if (!isPolicyVersionMutationIntent(stored)) return { status: "blocked" };
          writePolicyMutationIntent(window.localStorage, stored);
          const intent = { ...recoverPolicyVersionMutation(stored), phase: "submitting" as const };
          // The local storage event is synchronous in this document, so it may
          // already have rehydrated the just-journaled command. Promote that
          // exact command to submitting; never interpret it as a competing
          // mutation and leave a write that was never dispatched.
          const observed = versionMutationRef.current;
          const expectedRequestId = samePolicyMutationOwner(observed?.owner ?? null, versionMutationOwner) && observed &&
            samePolicyVersionMutationCommand(observed.intent, intent) ? intent.requestId : null;
          if (!rememberVersionMutation(expectedRequestId, intent)) return { status: "blocked" };
          return attempt(stored, false);
        }, { status: "blocked" });
      },
      retry() {
        const current = versionMutationRef.current;
        if (authorityRefreshPending.current || retryBlockedByAuthority || !current ||
            !samePolicyMutationOwner(current.owner, versionMutationOwner) || current.intent.phase !== "unknown") {
          return Promise.resolve({ status: "blocked" });
        }
        return coordinate(async () => {
          const stored = currentStored();
          if (!stored || !currentExactPolicyAccess(stored.policy.id, recoveryPolicyVersionAction(stored)) ||
              !samePolicyVersionMutationCommand(current.intent, recoverPolicyVersionMutation(stored))) return { status: "blocked" };
          const submitting = { ...current.intent, phase: "submitting" as const, observation: null, observationError: null };
          if (!rememberVersionMutation(submitting.requestId, submitting)) return { status: "blocked" };
          return attempt(stored, true);
        }, { status: "blocked" });
      },
      async observe() {
        const current = versionMutationRef.current;
        if (authorityRefreshPending.current || !current || !samePolicyMutationOwner(current.owner, versionMutationOwner) ||
            current.intent.phase !== "unknown") return false;
        const stored = currentStored();
        if (!stored || !samePolicyVersionMutationCommand(current.intent, recoverPolicyVersionMutation(stored))) return false;
        const intent = { ...current.intent, phase: "observing" as const, observation: null, observationError: null };
        if (!rememberVersionMutation(intent.requestId, intent)) return false;
        try {
          const access = await repository.readPolicy!(credential, accountId, intent.policyId);
          const detail = access.detail;
          const directory = await repository.listPolicyVersions!(credential, accountId, intent.policyId);
          if (!ownsIntent(intent) || detail.policy.id !== intent.policyId || directory.policy.id !== intent.policyId ||
              detail.policy.accountId !== accountId || directory.policy.accountId !== accountId ||
              detail.policy.management !== "CUSTOMER" || directory.policy.management !== "CUSTOMER" ||
              detail.policy.scope !== "TENANT" || directory.policy.scope !== "TENANT" ||
              detail.policy.status !== "ACTIVE" || directory.policy.status !== "ACTIVE" ||
              detail.policy.resourceVersion !== directory.policy.resourceVersion ||
              detail.policy.defaultVersionId !== directory.policy.defaultVersionId ||
              detail.version.versionId !== detail.policy.defaultVersionId ||
              !directory.items.some((item) => item.versionId === directory.policy.defaultVersionId)) throw new Error("INVALID_IAM_RESPONSE");
          return rememberVersionMutation(intent.requestId, { ...intent, phase: "unknown", observation: {
            resourceVersion: detail.policy.resourceVersion, defaultVersionId: detail.policy.defaultVersionId,
            versionIds: directory.items.map((item) => item.versionId)
          }, observationError: null });
        } catch (failure) {
          if (!ownsIntent(intent)) return false;
          const observationError = failure instanceof HttpProblem && failure.status === 403 ? "forbidden" :
            failure instanceof HttpProblem && failure.status === 401 ? "expired" : "unavailable";
          rememberVersionMutation(intent.requestId, { ...intent, phase: "unknown", observation: null, observationError });
          if (observationError === "expired") expire();
          return false;
        }
      },
      acknowledge() {
        const current = versionMutationRef.current;
        if (!current || !samePolicyMutationOwner(current.owner, versionMutationOwner) ||
            current.intent.phase !== "unknown" || !current.intent.observation) return Promise.resolve(false);
        return coordinate(async () => {
          const stored = currentStored();
          if (!stored || !samePolicyVersionMutationCommand(current.intent, recoverPolicyVersionMutation(stored))) return false;
          try { clearPolicyMutationIntent(window.localStorage, stored); return true; } catch { return false; }
        }, false);
      }
    };
  }, [active, authorityPending, credential, currentExactPolicyAccess, exactPolicies, expireSession, policyAuthorityRevision,
    policyMutation, policyVersionAction, policyVersionBeginAccess, protectedMutation, recoveryPolicyVersionAction, rememberVersionMutation,
    repository, scene, sessionRevision, tenantId, versionMutationIntent, versionMutationOwner, versionMutationRecovery, viewSession]);

  const accountSecuritySettings = useMemo<AccountSecuritySettingsClient | null>(() => {
    const reader = repository.accountSecuritySettings;
    if (!active || !credential || !scene || scene.accountId !== tenantId || !principalId || !sessionId || !reader ||
        verifiedIdentityOwner?.session !== viewSession || verifiedIdentityOwner.repository !== repository) return null;
    const accountId = scene.accountId;
    const canRead = scene.canReadSecuritySettings;
    const canUpdate = scene.canUpdateSecuritySettings;
    const updater = reader.update;
    const mutationIntent = securitySettingsIntent?.accountId === accountId && securitySettingsIntent.actorId === principalId
      ? securitySettingsIntent : null;
    const knownStartRejection = (failure: unknown) => failure instanceof HttpProblem && [400, 401, 403, 409, 413, 415, 422, 429].includes(failure.status);
    const expireCurrent = (notice?: SessionSignInNotice) => {
      if (currentSettingsOwner.current !== settingsOwner) return;
      if (expireSession(credential, sessionRevision, notice)) {
        setScene(null); setWorkspace(null); setWorkspaceError(null); setSuccess(null); setError("expired");
      }
    };
    const requireMutation = () => {
      const current = securitySettingsIntentRef.current;
      if (currentViewSession.current !== viewSession || currentSettingsOwner.current !== settingsOwner || !current || current.accountId !== accountId || current.actorId !== principalId) {
        throw new Error("INVALID_IAM_STATE");
      }
      return current;
    };
    const replaceMutation = (current: AccountSecuritySettingsMutationIntent, next: AccountSecuritySettingsMutationIntent) => {
      if (!rememberSecuritySettingsIntent(current.requestId, next)) throw new Error("STALE_IAM_SESSION");
    };
    const validateStepUp = (value: SecurityStepUp, current: AccountSecuritySettingsMutationIntent) => {
      if (!validSecurityStepUp(value, current.requestId, current.expectedFactorRevision, current.settings)) {
        throw new Error("INVALID_IAM_RESPONSE");
      }
      return value;
    };
    const startStepUp = async (current: AccountSecuritySettingsMutationIntent) => {
      if (!updater || current.state !== "STEP_UP_UNKNOWN") throw new Error("INVALID_IAM_STATE");
      const stepUp = validateStepUp(await updater.startStepUp(credential, {
        requestId: current.requestId,
        expectedFactorRevision: current.expectedFactorRevision,
        intent: current.settings
      }), current);
      replaceMutation(current, { ...current, state: "PENDING", stepUp });
      return stepUp;
    };
    return {
      identity: settingsOwner.identity, accountId, principalId, sessionId, sessionRevision, canRead, canUpdate,
      update: updater && (canRead && canUpdate || Boolean(mutationIntent)) ? {
        intent: mutationIntent,
        async begin(current, proposed, expectedFactorRevision) {
          if (!canRead || !canUpdate || securitySettingsIntentRef.current || currentViewSession.current !== viewSession || current.accountId !== accountId ||
              currentSettingsOwner.current !== settingsOwner || !Number.isSafeInteger(expectedFactorRevision) || expectedFactorRevision < 2 ||
              !validSecuritySettingsIntent(proposed) || proposed.expectedResourceVersion !== current.resourceVersion) throw new AccountSecuritySettingsReviewRejected();
          const before = { expectedResourceVersion: current.resourceVersion, mfa: current.mfa, password: current.password,
            session: current.session, accessKeyNetwork: current.accessKeyNetwork };
          if (!validSecuritySettingsIntent(before) || sameSecuritySettingsIntent(before, proposed)) throw new AccountSecuritySettingsReviewRejected();
          const settings = structuredClone(proposed);
          const pending: AccountSecuritySettingsMutationIntent = {
            accountId,
            actorId: principalId,
            requestId: requestToken("ui-account-security-settings-"),
            expectedFactorRevision,
            state: "STEP_UP_UNKNOWN",
            settings,
            stepUp: null
          };
          if (!rememberSecuritySettingsIntent(null, pending)) throw new AccountSecuritySettingsReviewRejected();
          securitySettingsMutationPending.current = pending.requestId;
          try { return await startStepUp(pending); }
          catch (failure) {
            const stored = securitySettingsIntentRef.current as AccountSecuritySettingsMutationIntent | null;
            if (knownStartRejection(failure) && stored?.requestId === pending.requestId) {
              rememberSecuritySettingsIntent(pending.requestId, null);
              if (failure instanceof HttpProblem && failure.status === 401) expireCurrent();
            }
            throw failure;
          } finally {
            if (securitySettingsMutationPending.current === pending.requestId) securitySettingsMutationPending.current = null;
          }
        },
        async retryStepUp() {
          const current = requireMutation();
          if (securitySettingsMutationPending.current) throw new Error("INVALID_IAM_STATE");
          securitySettingsMutationPending.current = current.requestId;
          try { return await startStepUp(current); }
          catch (failure) {
            if (knownStartRejection(failure) && securitySettingsIntentRef.current?.requestId === current.requestId) {
              rememberSecuritySettingsIntent(current.requestId, null);
              if (failure instanceof HttpProblem && failure.status === 401) expireCurrent();
            }
            throw failure;
          } finally {
            if (securitySettingsMutationPending.current === current.requestId) securitySettingsMutationPending.current = null;
          }
        },
        async inspectStepUp() {
          const current = requireMutation();
          if (securitySettingsMutationPending.current || current.state === "COMPLETED") throw new Error("INVALID_IAM_STATE");
          securitySettingsMutationPending.current = current.requestId;
          try {
            const stepUp = validateStepUp(await updater.stepUpByRequest(
              credential, current.requestId, current.expectedFactorRevision, current.settings
            ), current);
            const state: AccountSecuritySettingsMutationState = stepUp.state === "PENDING" ? "PENDING"
              : stepUp.state === "PROVED" ? "PROVED" : stepUp.state === "CONSUMED" ? "APPLY_UNKNOWN" : "EXPIRED";
            replaceMutation(current, { ...current, state, stepUp });
            return stepUp;
          } catch (failure) {
            if (failure instanceof HttpProblem && failure.status === 401) expireCurrent();
            throw failure;
          } finally {
            if (securitySettingsMutationPending.current === current.requestId) securitySettingsMutationPending.current = null;
          }
        },
        async verifyStepUp(command) {
          const current = requireMutation();
          if (securitySettingsMutationPending.current || current.state !== "PENDING" || !current.stepUp) throw new Error("INVALID_IAM_STATE");
          replaceMutation(current, { ...current, state: "VERIFICATION_UNKNOWN" });
          securitySettingsMutationPending.current = current.requestId;
          try {
            // Password/TOTP rejection and an invalid bearer intentionally share
            // 401. A verification request alone cannot expire the login Session.
            const stepUp = validateStepUp(await updater.verifyStepUp(
              credential, current.stepUp.id, current.requestId, current.expectedFactorRevision, current.settings, command
            ), current);
            replaceMutation({ ...current, state: "VERIFICATION_UNKNOWN" }, {
              ...current, state: stepUp.state === "PROVED" ? "PROVED" : "EXPIRED", stepUp
            });
            return stepUp;
          } catch (failure) {
            if (failure instanceof HttpProblem && [400, 401, 413, 415, 422, 429].includes(failure.status) &&
                securitySettingsIntentRef.current?.requestId === current.requestId) {
              replaceMutation({ ...current, state: "VERIFICATION_UNKNOWN" }, current);
            }
            throw failure;
          } finally {
            if (securitySettingsMutationPending.current === current.requestId) securitySettingsMutationPending.current = null;
          }
        },
        async apply() {
          const current = requireMutation();
          if (securitySettingsMutationPending.current || current.state !== "PROVED" || !current.stepUp) throw new Error("INVALID_IAM_STATE");
          if (!canUpdate) throw new HttpProblem(403, "IAM_FORBIDDEN");
          const unknown = { ...current, state: "APPLY_UNKNOWN" as const };
          replaceMutation(current, unknown);
          securitySettingsMutationPending.current = current.requestId;
          try {
            const result = await updater.apply(credential, accountId, {
              requestId: current.requestId,
              stepUpId: current.stepUp.id,
              intent: current.settings
            });
            const completed = { ...unknown, state: "COMPLETED" as const };
            replaceMutation(unknown, completed);
            expireCurrent({ kind: "SECURITY_SETTINGS_UPDATED", requestId: current.requestId });
            return result.change;
          } catch (failure) {
            // Once PUT was dispatched, every failure is outcome-unknown. Keep
            // the original request and frozen full intent for authoritative lookup.
            if (failure instanceof HttpProblem && failure.status === 401) expireCurrent();
            throw failure;
          } finally {
            if (securitySettingsMutationPending.current === current.requestId) securitySettingsMutationPending.current = null;
          }
        },
        async inspectChange() {
          const current = requireMutation();
          if (securitySettingsMutationPending.current || current.state !== "APPLY_UNKNOWN") throw new Error("INVALID_IAM_STATE");
          securitySettingsMutationPending.current = current.requestId;
          try {
            const change = await updater.changeByRequest(credential, accountId, current.requestId, current.settings);
            replaceMutation(current, { ...current, state: "COMPLETED" });
            return change;
          } catch (failure) {
            if (failure instanceof HttpProblem && failure.status === 401) expireCurrent();
            throw failure;
          } finally {
            if (securitySettingsMutationPending.current === current.requestId) securitySettingsMutationPending.current = null;
          }
        },
        clear(requestId) {
          const current = securitySettingsIntentRef.current;
          if (!current || current.requestId !== requestId || current.accountId !== accountId || current.actorId !== principalId ||
              current.state !== "COMPLETED" && current.state !== "EXPIRED" || securitySettingsMutationPending.current) return false;
          return rememberSecuritySettingsIntent(requestId, null);
        }
      } : undefined,
      async load() {
        if (!canRead) return { status: "forbidden" };
        try {
          const settings = await reader.read(credential, accountId);
          if (currentSettingsOwner.current !== settingsOwner) throw new Error("STALE_IAM_STATE");
          if (settings.accountId !== accountId) throw new Error("INVALID_IAM_TENANT");
          return { status: "ready", settings };
        } catch (failure) {
          if (failure instanceof HttpProblem) {
            if (failure.status === 401) {
              if (currentSettingsOwner.current === settingsOwner && expireSession(credential, sessionRevision)) {
                setScene(null); setWorkspace(null); setWorkspaceError(null); setSuccess(null); setError("expired");
              }
              return { status: "expired" };
            }
            if (failure.status === 403) return { status: "forbidden" };
            if (failure.status === 404 && failure.code === "iam.route.notfound") return { status: "routeUnavailable" };
          }
          return { status: "unavailable" };
        }
      }
    };
  }, [active, credential, expireSession, principalId, rememberSecuritySettingsIntent, repository, scene, securitySettingsIntent, sessionId, sessionRevision, settingsOwner, tenantId, verifiedIdentityOwner, viewSession]);

  // Unrelated collection retries must not replace these independent clients.
  const observedAccountId = scene && scene.accountId === tenantId ? scene.accountId : null;
  const accessAnalysis = useMemo<AccessAnalysisClient | null>(() => {
    const analysisRepository = repository.accessAnalysis;
    if (!active || !credential || !observedAccountId || !analysisRepository || repository.workspace || !exactAuthorityOwner.authority) return null;
    const accountId = observedAccountId;
    const owns = () => currentExactAuthorityOwner.current === exactAuthorityOwner && !authorityRefreshPending.current;
    const scoped = async <T,>(request: () => Promise<T>): Promise<T> => {
      if (!owns()) throw new HttpProblem(409, "IAM_AUTHORITY_REFRESH_IN_PROGRESS");
      try {
        const value = await request();
        if (!owns()) throw new Error("STALE_IAM_STATE");
        return value;
      }
      catch (failure) {
        if (owns() && failure instanceof HttpProblem && failure.status === 401 && expireSession(credential, sessionRevision)) {
          setScene(null); setWorkspace(null); setWorkspaceError(null); setSuccess(null); setError("expired");
        }
        throw failure;
      }
    };
    return {
      accountId,
      sessionRevision,
      continuityIdentity: exactAuthorityOwner.continuity,
      canList: scene?.canListAccessAnalyzers ?? false,
      canCreate: scene?.canCreateAccessAnalyzers ?? false,
      listAnalyzers: (after, signal) => scoped(() => analysisRepository.listAnalyzers(credential, accountId, after, signal)),
      readAnalyzer: (analyzerId, signal) => scoped(() => analysisRepository.readAnalyzer(credential, accountId, analyzerId, signal)),
      createAnalyzer: (command) => scoped(() => analysisRepository.createAnalyzer(credential, accountId, command)),
      updateAnalyzer: (analyzerId, command) => scoped(() => analysisRepository.updateAnalyzer(credential, accountId, analyzerId, command)),
      setDisposition: (analyzerId, command) => scoped(() => analysisRepository.setDisposition(credential, accountId, analyzerId, command)),
      listFindings: (analyzerId, status, after, signal) => scoped(() => analysisRepository.listFindings(credential, accountId, analyzerId, status, after, signal)),
      readFinding: (analyzerId, findingId, signal) => scoped(() => analysisRepository.readFinding(credential, accountId, analyzerId, findingId, signal)),
      archiveFinding: (analyzerId, findingId, command) => scoped(() => analysisRepository.archiveFinding(credential, accountId, analyzerId, findingId, command)),
      unarchiveFinding: (analyzerId, findingId, command) => scoped(() => analysisRepository.unarchiveFinding(credential, accountId, analyzerId, findingId, command))
    };
  }, [active, credential, exactAuthorityOwner, expireSession, observedAccountId, repository, scene?.canCreateAccessAnalyzers, scene?.canListAccessAnalyzers, sessionRevision]);

  const securityReports = useMemo<SecurityReportClient | null>(() => {
    const reportRepository = repository.securityReports;
    if (!active || !credential || !observedAccountId || !reportRepository || repository.workspace || !exactAuthorityOwner.authority) return null;
    const accountId = observedAccountId;
    const owns = () => currentExactAuthorityOwner.current === exactAuthorityOwner && !authorityRefreshPending.current;
    const scoped = async <T,>(request: () => Promise<T>): Promise<T> => {
      if (!owns()) throw new HttpProblem(409, "IAM_AUTHORITY_REFRESH_IN_PROGRESS");
      try {
        const value = await request();
        if (!owns()) throw new Error("STALE_IAM_STATE");
        return value;
      }
      catch (failure) {
        if (owns() && failure instanceof HttpProblem && failure.status === 401 && expireSession(credential, sessionRevision)) {
          setScene(null); setWorkspace(null); setWorkspaceError(null); setSuccess(null); setError("expired");
        }
        throw failure;
      }
    };
    return {
      accountId,
      sessionRevision,
      continuityIdentity: exactAuthorityOwner.continuity,
      canCreate: scene?.canCreateSecurityReports ?? false,
      create: (command) => scoped(() => reportRepository.create(credential, accountId, command)),
      read: (reportId) => scoped(() => reportRepository.read(credential, accountId, reportId)),
      download: (reportId) => scoped(() => reportRepository.download(credential, accountId, reportId))
    };
  }, [active, credential, exactAuthorityOwner, expireSession, observedAccountId, repository, scene?.canCreateSecurityReports, sessionRevision]);

  const accessKeys = useMemo<AccessKeyClient | null>(() => {
    const keyRepository = repository.accessKeys;
    if (!active || !credential || !principalId || !scene || scene.accountId !== tenantId || !keyRepository) return null;
    const accountId = scene.accountId;
    const owns = () => currentAccessKeyOwner.current === accessKeyOwner;
    const recoveryAvailable = () => accessKeyStorageObservationRef.current?.owner === accessKeyOwner && accessKeyStorageObservationRef.current.status === "ready";
    const recoveryFailure = () => new HttpProblem(503, "ACCESS_KEY_RECOVERY_STORAGE_UNAVAILABLE");
    const blockRecovery = () => { markAccessKeyStorage(accessKeyOwner, "blocked"); };
    const target = (userId: string) => {
      const knownUser = userId === scene.currentUserId || exactUsers.users.has(userId) || scene.users.some((user) => user.id === userId);
      if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(userId) || !owns() || !knownUser) {
        throw new Error("INVALID_IAM_USER_TARGET");
      }
      return userId;
    };
    const scoped = async <T,>(request: Promise<T>): Promise<T> => {
      try {
        const value = await request;
        if (!owns()) throw new Error("STALE_IAM_STATE");
        return value;
      }
      catch (failure) {
        if (owns() && failure instanceof HttpProblem && failure.status === 401 && expireSession(credential, sessionRevision)) {
          setScene(null); setWorkspace(null); setWorkspaceError(null); setSuccess(null); setError("expired");
        }
        throw failure;
      }
    };
    const submitMutation = async <T,>(intent: AccessKeyMutationIntent, request: () => Promise<T>): Promise<T> => {
      if (!accessKeyMutationIntentValid(intent)) throw new HttpProblem(400, "INVALID_ACCESS_KEY_MUTATION_INTENT");
      if (!recoveryAvailable()) throw recoveryFailure();
      if (accessKeyMutationSubmitting.current?.session === viewSession) throw new HttpProblem(409, "ACCESS_KEY_MUTATION_IN_FLIGHT");
      const pending = accessKeyMutationRef.current?.session === viewSession ? accessKeyMutationRef.current.intent : null;
      if (pending && (pending.phase !== "unknown" || !sameAccessKeyMutationIntent(pending, intent))) {
        throw new HttpProblem(409, "ACCESS_KEY_MUTATION_INTENT_LOCKED");
      }
      const activeIntent = pending ?? intent;
      if (!pending) {
        if (!storeAccessKeyMutationIntent(activeIntent)) { blockRecovery(); throw recoveryFailure(); }
        const stored = { session: viewSession, intent: activeIntent };
        accessKeyMutationRef.current = stored;
        setStoredAccessKeyMutation(stored);
      }
      const submission = { session: viewSession, requestId: activeIntent.requestId };
      accessKeyMutationSubmitting.current = submission;
      try {
        const result = await scoped(request());
        const stored = accessKeyMutationRef.current;
        if (owns() && stored?.session === viewSession &&
          stored.intent.phase === "unknown" && sameAccessKeyMutationIntent(stored.intent, activeIntent)) {
          const completed: AccessKeyMutationIntent = { ...activeIntent, phase: "completed" };
          if (!storeAccessKeyMutationIntent(completed)) { blockRecovery(); throw recoveryFailure(); }
          const next = { session: viewSession, intent: completed };
          accessKeyMutationRef.current = next;
          setStoredAccessKeyMutation(next);
        }
        return result;
      } catch (failure) {
        if (!pending && failure instanceof HttpProblem && [400, 401, 403, 404, 409, 413, 415, 422].includes(failure.status)) {
          const stored = accessKeyMutationRef.current;
          if (owns() && stored?.session === viewSession &&
            stored.intent.phase === "unknown" && sameAccessKeyMutationIntent(stored.intent, activeIntent)) {
            if (clearAccessKeyMutationIntent(stored.intent)) {
              accessKeyMutationRef.current = null;
              setStoredAccessKeyMutation(null);
            } else blockRecovery();
          }
        }
        throw failure;
      } finally {
        if (accessKeyMutationSubmitting.current === submission) accessKeyMutationSubmitting.current = null;
      }
    };
    return {
      accountId,
      list: (userId) => scoped(keyRepository.list(credential, accountId, target(userId))),
      read: (userId, accessKeyId) => scoped(keyRepository.read(credential, accountId, target(userId), accessKeyId)),
      create: async (userId, command) => {
        target(userId);
        if (!Number.isSafeInteger(command.userResourceVersion) || command.userResourceVersion < 1 ||
          !/^ui-access-key-create-[0-9a-f]{32}$/.test(command.requestId)) throw new HttpProblem(400, "INVALID_ACCESS_KEY_CREATE_INTENT");
        if (!recoveryAvailable()) throw recoveryFailure();
        if (accessKeyCreateSubmitting.current?.session === viewSession) throw new HttpProblem(409, "ACCESS_KEY_CREATE_IN_FLIGHT");
        if (accessKeyMutationRef.current?.session === viewSession) throw new HttpProblem(409, "ACCESS_KEY_MUTATION_INTENT_LOCKED");
        const pending = accessKeyCreateRef.current?.session === viewSession ? accessKeyCreateRef.current.intent : null;
        if (pending && (pending.phase !== "unknown" || pending.userId !== userId || pending.userResourceVersion !== command.userResourceVersion ||
          !accessKeyNetworkRestrictionsEqual(pending.networkRestrictions, command.networkRestrictions) || pending.requestId !== command.requestId)) {
          throw new HttpProblem(409, "ACCESS_KEY_CREATE_INTENT_LOCKED");
        }
        const intent: AccessKeyCreateIntent = pending ?? {
          accountId, actorId: principalId, userId, userResourceVersion: command.userResourceVersion,
          networkRestrictions: command.networkRestrictions,
          requestId: command.requestId, phase: "unknown"
        };
        if (!pending) {
          if (!storeAccessKeyCreateIntent(intent)) { blockRecovery(); throw recoveryFailure(); }
          const stored = { session: viewSession, intent };
          accessKeyCreateRef.current = stored;
          setStoredAccessKeyCreate(stored);
        }
        const submission = { session: viewSession, requestId: command.requestId };
        accessKeyCreateSubmitting.current = submission;
        try {
          const result = await scoped(keyRepository.create(credential, accountId, userId, command));
          if (owns() && accessKeyCreateRef.current?.session === viewSession && accessKeyCreateRef.current.intent.requestId === intent.requestId) {
            const recovered: AccessKeyCreateIntent = { ...intent, phase: "recovered", keyId: result.key.id };
            if (!storeAccessKeyCreateIntent(recovered)) { blockRecovery(); throw recoveryFailure(); }
            const stored = { session: viewSession, intent: recovered };
            accessKeyCreateRef.current = stored;
            setStoredAccessKeyCreate(stored);
            accessKeyIssuedRef.current = result.outcome === "APPLIED"
              ? { session: viewSession, requestId: intent.requestId, accessKeyId: result.key.id } : null;
          }
          return result;
        } catch (failure) {
          if (!pending && failure instanceof HttpProblem && [400, 401, 403, 404, 409, 413, 415, 422].includes(failure.status) &&
            owns() && accessKeyCreateRef.current?.session === viewSession && accessKeyCreateRef.current.intent.requestId === intent.requestId) {
            if (clearAccessKeyCreateIntent(intent)) {
              accessKeyCreateRef.current = null;
              setStoredAccessKeyCreate(null);
            } else blockRecovery();
          }
          throw failure;
        } finally { if (accessKeyCreateSubmitting.current === submission) accessKeyCreateSubmitting.current = null; }
      },
      acknowledgeIssued: (requestId, accessKeyId) => {
        const issued = accessKeyIssuedRef.current;
        const pending = accessKeyCreateRef.current?.session === viewSession ? accessKeyCreateRef.current.intent : null;
        if (!owns() || issued?.session !== viewSession || issued.requestId !== requestId ||
          issued.accessKeyId !== accessKeyId || pending?.phase !== "recovered" || pending.requestId !== requestId || pending.keyId !== accessKeyId) return false;
        if (!clearAccessKeyCreateIntent(pending)) { blockRecovery(); return false; }
        accessKeyIssuedRef.current = null;
        accessKeyCreateRef.current = null;
        setStoredAccessKeyCreate(null);
        return true;
      },
      acknowledgeMutation: (requestId) => {
        const stored = accessKeyMutationRef.current;
        if (!owns() || stored?.session !== viewSession ||
          stored.intent.requestId !== requestId || stored.intent.phase !== "completed") return false;
        const intent = stored.intent;
        const pendingCreate = accessKeyCreateRef.current?.session === viewSession ? accessKeyCreateRef.current.intent : null;
        if (intent.operation === "delete" && pendingCreate?.phase === "recovered" &&
          pendingCreate.userId === intent.userId && pendingCreate.keyId === intent.accessKeyId) {
          if (!clearAccessKeyCreateIntent(pendingCreate)) { blockRecovery(); return false; }
        }
        if (!clearAccessKeyMutationIntent(intent)) { blockRecovery(); return false; }
        accessKeyMutationRef.current = null;
        setStoredAccessKeyMutation(null);
        if (intent.operation === "delete" && pendingCreate?.phase === "recovered" &&
          pendingCreate.userId === intent.userId && pendingCreate.keyId === intent.accessKeyId) {
          accessKeyIssuedRef.current = null;
          accessKeyCreateRef.current = null;
          setStoredAccessKeyCreate(null);
        }
        return true;
      },
      setStatus: (userId, accessKeyId, command) => {
        const targetUser = target(userId);
        const intent: AccessKeyMutationIntent = { accountId, actorId: principalId, userId: targetUser, accessKeyId,
          accessKeyResourceVersion: command.accessKeyResourceVersion, operation: "set-status", status: command.status,
          requestId: command.requestId, phase: "unknown" };
        return submitMutation(intent, () => keyRepository.setStatus(credential, accountId, targetUser, accessKeyId, command));
      },
      setNetworkRestrictions: (userId, accessKeyId, command) => {
        const targetUser = target(userId);
        const intent: AccessKeyMutationIntent = { accountId, actorId: principalId, userId: targetUser, accessKeyId,
          accessKeyResourceVersion: command.accessKeyResourceVersion, operation: "set-network-restrictions",
          networkRestrictions: command.networkRestrictions, requestId: command.requestId, phase: "unknown" };
        return submitMutation(intent, () => keyRepository.setNetworkRestrictions(credential, accountId, targetUser, accessKeyId, command));
      },
      delete: async (userId, accessKeyId, command) => {
        const targetUser = target(userId);
        const intent: AccessKeyMutationIntent = { accountId, actorId: principalId, userId: targetUser, accessKeyId,
          accessKeyResourceVersion: command.accessKeyResourceVersion, operation: "delete",
          requestId: command.requestId, phase: "unknown" };
        return submitMutation(intent, () => keyRepository.delete(credential, accountId, targetUser, accessKeyId, command));
      }
    };
  }, [accessKeyOwner, active, credential, exactUsers, expireSession, markAccessKeyStorage, principalId, repository, scene, sessionRevision, tenantId, viewSession]);

  const rolesOwner = useMemo(() => ({ active, repository, viewSession, identity: requestToken("ui-roles-view-") }), [active, repository, viewSession]);
  const currentRolesOwner = useRef<typeof rolesOwner | null>(rolesOwner);
  useLayoutEffect(() => {
    currentRolesOwner.current = rolesOwner;
    return () => {
      if (currentRolesOwner.current === rolesOwner) currentRolesOwner.current = null;
    };
  }, [rolesOwner]);
  const roles = useMemo<RoleAccessClient | null>(() => {
    const roleRepository = repository.roles;
    if (!active || !credential || !scene || scene.accountId !== tenantId || !roleRepository ||
        verifiedIdentityOwner?.session !== viewSession || verifiedIdentityOwner.repository !== repository) return null;
    const accountId = scene.accountId;
    const owns = () => currentRolesOwner.current === rolesOwner && currentViewSession.current === viewSession;
    const scoped = async <T,>(request: () => Promise<T>): Promise<T> => {
      if (!owns()) throw new Error("STALE_IAM_ROLE_OWNER");
      try {
        const result = await request();
        if (!owns()) throw new Error("STALE_IAM_ROLE_OWNER");
        return result;
      }
      catch (failure) {
        if (!owns()) throw new Error("STALE_IAM_ROLE_OWNER");
        if (failure instanceof HttpProblem && failure.status === 401 && expireSession(credential, sessionRevision)) {
          setScene(null); setWorkspace(null); setWorkspaceError(null); setSuccess(null); setError("expired");
        }
        throw failure;
      }
    };
    return {
      identity: rolesOwner.identity,
      accountId,
      actorPrincipalId: scene.currentUserId,
      sessionRevision,
      canCreate: scene.canCreateRoles,
      createRestrictionReason: scene.createRolesRestrictionReason,
      list: (after) => scoped(() => roleRepository.list(credential, accountId, after)),
      read: (roleId) => scoped(() => roleRepository.read(credential, accountId, roleId)),
      readPermissionBoundary: (roleId) => scoped(() => roleRepository.readPermissionBoundary(credential, accountId, roleId)),
      listTenantPolicies: () => scoped(async () => {
        if (!scene.tenantPoliciesAvailable) return { items: [], available: false };
        const directory = await readWhenAuthorized(() => repository.listPolicies(credential, false));
        if (!directory) return { items: [], available: false };
        if (directory.accountId !== accountId || directory.scope !== "TENANT" || directory.installationId !== null) throw new Error("INVALID_IAM_TENANT");
        return { items: directory.items, available: true };
      }),
      setPermissionBoundary: (roleId, command) => protectedMutation(() => scoped(() => roleRepository.setPermissionBoundary(credential, accountId, roleId, command))),
      removePermissionBoundary: (roleId, command) => protectedMutation(() => scoped(() => roleRepository.removePermissionBoundary(credential, accountId, roleId, command))),
      listTrustVersions: (roleId, after) => scoped(() => roleRepository.listTrustVersions(credential, accountId, roleId, after)),
      create: (command) => protectedMutation(() => scoped(() => roleRepository.create(credential, accountId, command))),
      update: (roleId, command) => protectedMutation(() => scoped(() => roleRepository.update(credential, accountId, roleId, command))),
      setStatus: (roleId, command) => protectedMutation(() => scoped(() => roleRepository.setStatus(credential, accountId, roleId, command))),
      setTrustPolicy: (roleId, command) => protectedMutation(() => scoped(() => roleRepository.setTrustPolicy(credential, accountId, roleId, command))),
      delete: (roleId, command) => protectedMutation(() => scoped(() => roleRepository.delete(credential, accountId, roleId, command))),
      createPolicyAttachment: (roleId, command) => protectedMutation(() => scoped(() => roleRepository.createPolicyAttachment(credential, accountId, roleId, command))),
      revokePolicyAttachment: (attachmentId, command) => protectedMutation(() => scoped(() => repository.revokePolicyAttachment(credential, attachmentId, command))),
      inspectPolicyAttachmentChange,
      listSessions: (roleId, filter, after) => scoped(() => roleRepository.listSessions(credential, accountId, roleId, filter, after)),
      readSession: (roleId, sessionId) => scoped(() => roleRepository.readSession(credential, accountId, roleId, sessionId)),
      revokeSession: (roleId, sessionId, requestId) => scoped(() => roleRepository.revokeSession(credential, accountId, roleId, sessionId, requestId))
    };
  }, [active, credential, expireSession, inspectPolicyAttachmentChange, protectedMutation, repository, rolesOwner, scene, sessionRevision, tenantId, verifiedIdentityOwner, viewSession]);

  const loadUsersPage = useCallback(async (after: string) => {
    if (!active || !credential || !scene || loading || mutationPending.current) return;
    const source = scene;
    const request = ++directoryRequest.current.users;
    const isCurrent = () => request === directoryRequest.current.users && currentViewSession.current === viewSession && currentExactUsers.current === exactUsers;
    setLoading(true); setError(null); setSuccess(null);
    try {
      const users = await repository.listUsers(credential, after || undefined);
      if (!isCurrent()) return;
      if (users.items.some((entry) => entry.user.accountId !== tenantId || entry.user.id === source.accountOwner.id)) throw new Error("INVALID_IAM_TENANT");
      const items = users.items.map((entry) => buildAccountUserScene({ id: source.accountId, loginAlias: source.loginAlias }, source.policies, entry));
      setScene((current) => current?.accountId === source.accountId ? {
        ...current,
        users: items,
        nextUserPage: users.nextAfter,
        directoryComplete: !after && !users.nextAfter,
        canListUsers: true,
        directoryFailures: { ...current.directoryFailures, users: undefined }
      } : current);
    } catch (failure) {
      if (!isCurrent()) return;
      if (repository.workspace) { setError(accountError(failure)); return; }
      exactUsers.users.clear();
      for (const [userId, version] of exactUsers.requests) exactUsers.requests.set(userId, version + 1);
      const denied = failure instanceof HttpProblem && [401, 403].includes(failure.status);
      setScene((current) => current?.accountId === source.accountId ? { ...current, users: [], nextUserPage: null, directoryComplete: false,
        canListUsers: denied ? false : current.canListUsers,
        directoryFailures: { ...current.directoryFailures, users: denied ? undefined : "unavailable" } } : current);
      if (failure instanceof HttpProblem && failure.status === 401) expireSession(credential, sessionRevision);
    } finally {
      if (isCurrent()) setLoading(false);
    }
  }, [active, credential, exactUsers, expireSession, loading, repository, scene, sessionRevision, tenantId, viewSession]);

  const loadAccountsPage = useCallback(async (after: string) => {
    if (!active || !credential || !scene || loading || mutationPending.current) return;
    const source = scene;
    const request = ++directoryRequest.current.accounts;
    const isCurrent = () => request === directoryRequest.current.accounts && currentViewSession.current === viewSession && currentExactUsers.current === exactUsers;
    setLoading(true); setError(null); setSuccess(null);
    try {
      const accounts = await repository.listAccounts(credential, after || undefined);
      if (!isCurrent()) return;
      setScene((current) => current?.accountId === source.accountId ? {
        ...current,
        accounts: accounts.items.map(buildAccountTenantScene),
        nextAccountPage: accounts.nextAfter,
        canReadAccounts: true,
        directoryFailures: { ...current.directoryFailures, accounts: undefined }
      } : current);
    } catch (failure) {
      if (!isCurrent()) return;
      if (repository.workspace) { setError(accountError(failure)); return; }
      const denied = failure instanceof HttpProblem && [401, 403].includes(failure.status);
      setScene((current) => current?.accountId === source.accountId ? { ...current, accounts: [], nextAccountPage: null,
        canReadAccounts: denied ? false : current.canReadAccounts,
        directoryFailures: { ...current.directoryFailures, accounts: denied ? undefined : "unavailable" } } : current);
      if (failure instanceof HttpProblem && failure.status === 401) expireSession(credential, sessionRevision);
    } finally {
      if (isCurrent()) setLoading(false);
    }
  }, [active, credential, exactUsers, expireSession, loading, repository, scene, sessionRevision, viewSession]);

  const loadPolicyDirectory = useCallback(async (kind: "tenantPolicies" | "platformPolicies") => {
    if (!active || !credential || !scene || loading || mutationPending.current ||
        currentViewSession.current !== viewSession || currentExactUsers.current !== exactUsers) return;
    const request = ++directoryRequest.current[kind];
    const isCurrent = () => request === directoryRequest.current[kind] && currentViewSession.current === viewSession && currentExactUsers.current === exactUsers;
    const platform = kind === "platformPolicies";
    setLoading(true);
    try {
      const observed = await observeDirectory(async () => {
        const directory = await repository.listPolicies(credential, platform);
        if (directory.accountId !== scene.accountId || directory.scope !== (platform ? "INSTALLATION" : "TENANT")) throw new Error("INVALID_IAM_TENANT");
        return directory;
      }, true);
      if (!isCurrent()) return;
      setScene((current) => {
        if (!current || current.accountId !== scene.accountId) return current;
        const directoryFailures = { ...current.directoryFailures, [kind]: observed.failed ? "unavailable" as const : undefined };
        const tenantPoliciesAvailable = platform ? current.tenantPoliciesAvailable : observed.value !== null;
        const platformPoliciesAvailable = platform ? observed.value !== null : current.platformPoliciesAvailable;
        const policies = [...current.policies.filter((policy) => policy.scope !== (platform ? "INSTALLATION" : "TENANT")), ...(observed.value?.items ?? []).map(buildAccountPolicyScene)];
        if (new Set(policies.map((policy) => policy.id)).size !== policies.length) return {
          ...current, policies: [], tenantPoliciesAvailable: false, platformPoliciesAvailable: false, canViewPolicies: true,
          directoryFailures: { ...directoryFailures, tenantPolicies: "unavailable", platformPolicies: "unavailable" }
        };
        return { ...current, directoryFailures, tenantPoliciesAvailable, platformPoliciesAvailable,
          canViewPolicies: tenantPoliciesAvailable || platformPoliciesAvailable || Boolean(directoryFailures.tenantPolicies || directoryFailures.platformPolicies),
          policies };
      });
    } catch (failure) {
      if (isCurrent() && failure instanceof HttpProblem && failure.status === 401) {
        setScene(null); setWorkspace(null); expireSession(credential, sessionRevision);
      }
    } finally { if (isCurrent()) setLoading(false); }
  }, [active, credential, exactUsers, expireSession, loading, repository, scene, sessionRevision, viewSession]);

  const retryDirectory = useCallback(async (kind: AccountDirectoryKind) => {
    if (!scene?.directoryFailures[kind]) return;
    if (kind === "users") return loadUsersPage("");
    if (kind === "accounts") return loadAccountsPage("");
    return loadPolicyDirectory(kind);
  }, [loadAccountsPage, loadPolicyDirectory, loadUsersPage, scene]);

  const beginUserPolicyAttachment = useCallback((user: AccountUserScene, policyId: string): boolean => {
    if (!ownsVerifiedUserPolicyChange() || !active || !credential || !scene || loading || mutationPending.current || !tenantId || !principalId) return false;
    const policy = scene.policies.find((item) => item.id === policyId);
    if (user.accountId !== tenantId || user.id === scene.accountOwner.id || !policy || policy.status !== "ACTIVE" ||
      !(policy.scope === "INSTALLATION" ? user.canAttachPlatformPolicy : user.canAttachTenantPolicy)) return false;
    return rememberUserPolicyChange(null, {
      kind: "attach", accountId: tenantId, actorId: principalId, userId: user.id, userQualifiedName: user.qualifiedName,
      policyId, policyDisplayName: policy.displayName, policyScope: policy.scope,
      defaultVersionId: policy.defaultVersionId, policyResourceVersion: policy.resourceVersion,
      requestId: requestToken("ui-user-attachment-"), phase: "review", lookupStatus: "unchecked", completion: null, error: null
    });
  }, [active, credential, loading, ownsVerifiedUserPolicyChange, principalId, rememberUserPolicyChange, scene, tenantId]);

  const beginUserPolicyRevocation = useCallback((user: AccountUserScene, attachmentId: string): boolean => {
    if (!ownsVerifiedUserPolicyChange() || !active || !credential || !scene || loading || mutationPending.current || !tenantId || !principalId || user.accountId !== tenantId) return false;
    const attachment = user.attachments.find((item) => item.id === attachmentId);
    if (!attachment || !attachment.canRevoke || attachment.accountId !== tenantId || attachment.target.id !== user.id) return false;
    return rememberUserPolicyChange(null, {
      kind: "revoke", accountId: tenantId, actorId: principalId, userId: user.id, userQualifiedName: user.qualifiedName,
      policyId: attachment.policyId, policyDisplayName: attachment.label, policyScope: attachment.scope,
      attachmentId: attachment.id, attachmentResourceVersion: attachment.resourceVersion,
      requestId: requestToken("ui-user-revocation-"), phase: "review", lookupStatus: "unchecked", completion: null, error: null
    });
  }, [active, credential, loading, ownsVerifiedUserPolicyChange, principalId, rememberUserPolicyChange, scene, tenantId]);

  const submitUserPolicyChange = useCallback(async (requestId: string): Promise<boolean> => {
    const owner = userPolicyChangeOwner;
    const stored = userPolicyChangeRef.current;
    const intent = stored?.owner === owner && stored.intent.requestId === requestId ? stored.intent : null;
    if (!ownsVerifiedUserPolicyChange() || !active || !credential || !scene || !intent || intent.accountId !== tenantId || loading || mutationPending.current ||
      intent.phase !== "review") return false;
    // A first submission must still match the selected directory revision.
    // Once its result is unknown, recovery is read-only through the immutable
    // completion query; this write path never replays the command.
    if (intent.kind === "attach" && !scene.policies.some((policy) => policy.id === intent.policyId &&
      policy.status === "ACTIVE" && policy.resourceVersion === intent.policyResourceVersion)) {
      rememberUserPolicyChange(requestId, { ...intent, phase: "conflict", error: "conflict" });
      return false;
    }
    if (!rememberUserPolicyChange(requestId, { ...intent, phase: "submitting", completion: null, error: null })) return false;
    const submission = { owner, requestId };
    userPolicySubmission.current = submission;
    mutationPending.current = true;
    setBusy(true); setError(null); setSuccess(null);
    try {
      if (intent.kind === "attach") await repository.execute(credential, {
        kind: "create-policy-attachment", userId: intent.userId, policyId: intent.policyId,
        policyResourceVersion: intent.policyResourceVersion, requestId: intent.requestId
      });
      else await repository.revokePolicyAttachment(credential, intent.attachmentId, {
        resourceVersion: intent.attachmentResourceVersion, requestId: intent.requestId
      });
      if (currentViewSession.current !== viewSession || currentUserPolicyChangeOwner.current !== owner) return false;
      rememberUserPolicyChange(requestId, null);
      setSuccess("completed"); requestAuthorityRefresh();
      return true;
    } catch (failure) {
      if (currentViewSession.current !== viewSession || currentUserPolicyChangeOwner.current !== owner) return false;
      const reason = accountError(failure);
      rememberUserPolicyChange(requestId, {
        ...intent, phase: reason === "unavailable" ? "unknown" : reason === "conflict" ? "conflict" : "rejected",
        lookupStatus: reason === "unavailable" ? intent.lookupStatus : "unchecked", completion: null, error: reason
      });
      if (reason === "expired" && expireSession(credential, sessionRevision)) {
        setScene(null); setWorkspace(null); setWorkspaceError(null); setSuccess(null); setError("expired");
      }
      return false;
    } finally {
      if (userPolicySubmission.current === submission) {
        userPolicySubmission.current = null;
        mutationPending.current = false;
        setBusy(false);
      }
    }
  }, [active, credential, expireSession, loading, ownsVerifiedUserPolicyChange, rememberUserPolicyChange, repository, requestAuthorityRefresh, scene, sessionRevision, tenantId, userPolicyChangeOwner, viewSession]);

  const inspectUserPolicyChange = useCallback(async (requestId: string): Promise<boolean> => {
    const owner = userPolicyChangeOwner;
    const stored = userPolicyChangeRef.current;
    const intent = stored?.owner === owner && stored.intent.requestId === requestId ? stored.intent : null;
    const read = repository.readPolicyAttachmentChange;
    if (!ownsVerifiedUserPolicyChange() || !active || !credential || !scene || !intent || intent.phase !== "unknown" || intent.accountId !== tenantId ||
        intent.actorId !== principalId || loading || mutationPending.current) return false;
    if (!read) {
      rememberUserPolicyChange(requestId, { ...intent, lookupStatus: "unavailable", completion: null, error: "unavailable" });
      return false;
    }
    const expectation: PolicyAttachmentChangeExpectation = intent.kind === "attach" ? {
      operation: "CREATE", accountId: intent.accountId, actorPrincipalId: intent.actorId, requestId: intent.requestId,
      target: { kind: "USER", id: intent.userId }, policyId: intent.policyId, policyResourceVersion: intent.policyResourceVersion
    } : {
      operation: "REVOKE", accountId: intent.accountId, actorPrincipalId: intent.actorId, requestId: intent.requestId,
      attachmentId: intent.attachmentId, expectedResourceVersion: intent.attachmentResourceVersion
    };
    if (!rememberUserPolicyChange(requestId, { ...intent, phase: "checking", completion: null, error: null })) return false;
    const submission = { owner, requestId };
    userPolicySubmission.current = submission;
    mutationPending.current = true;
    setBusy(true); setError(null); setSuccess(null);
    try {
      const completion = await read(credential, expectation);
      if (currentViewSession.current !== viewSession || currentUserPolicyChangeOwner.current !== owner) return false;
      rememberUserPolicyChange(requestId, { ...intent, phase: "confirmed", lookupStatus: "confirmed", completion, error: null });
      requestAuthorityRefresh();
      return true;
    } catch (failure) {
      if (currentViewSession.current !== viewSession || currentUserPolicyChangeOwner.current !== owner) return false;
      const status = failure instanceof HttpProblem && failure.status === 404 ? "stillUnknown" :
        failure instanceof HttpProblem && failure.status === 403 ? "forbidden" :
          failure instanceof HttpProblem && failure.status === 401 ? "expired" : "unavailable";
      rememberUserPolicyChange(requestId, { ...intent, phase: "unknown", lookupStatus: status, completion: null,
        error: status === "forbidden" ? "forbidden" : status === "expired" ? "expired" : "unavailable" });
      if (status === "expired" && expireSession(credential, sessionRevision)) {
        setScene(null); setWorkspace(null); setWorkspaceError(null); setSuccess(null); setError("expired");
      }
      return false;
    } finally {
      if (userPolicySubmission.current === submission) {
        userPolicySubmission.current = null;
        mutationPending.current = false;
        setBusy(false);
      }
    }
  }, [active, credential, expireSession, loading, ownsVerifiedUserPolicyChange, principalId, rememberUserPolicyChange, repository, requestAuthorityRefresh, scene, sessionRevision, tenantId, userPolicyChangeOwner, viewSession]);

  const endUserPolicyChange = useCallback((requestId: string): boolean => {
    const stored = userPolicyChangeRef.current;
    const intent = stored?.owner === userPolicyChangeOwner && stored.intent.requestId === requestId ? stored.intent : null;
    if (!intent || intent.phase === "submitting" || intent.phase === "checking" || intent.phase === "unknown" ||
        !rememberUserPolicyChange(requestId, null)) return false;
    if (intent.phase !== "review") {
      directoryRequest.current.users += 1;
      directoryRequest.current.accounts += 1;
      requestAuthorityRefresh();
    }
    return true;
  }, [rememberUserPolicyChange, requestAuthorityRefresh, userPolicyChangeOwner]);

  const expireUserCreationOwner = useCallback((expectedCredential: string, expectedRevision: number) => {
    if (expireSession(expectedCredential, expectedRevision)) {
      setScene(null); setWorkspace(null); setWorkspaceError(null); setSuccess(null); setError("expired");
    }
  }, [expireSession]);
  const refreshCreatedUserDirectory = requestAuthorityRefresh;
  // Route activation pauses reads, not the originating Session's frozen command.
  // Keep that command while another service is visible; expose actions only in IAM.
  const retainedUserCreation = useLiveUserCreation({
    active: Boolean(!repository.workspace && scene && (scene.isRoot || scene.creationBoundary) && scene.canCreateUsers && scene.accountEnabled &&
      scene.accountId === tenantId && verifiedIdentityOwner?.session === viewSession && verifiedIdentityOwner.repository === repository),
    accountId: tenantId, credential: credential ?? undefined, rootUserId: scene?.rootUserId,
    permissionBoundary: scene?.creationBoundary,
    sessionRevision, repository, onExpired: expireUserCreationOwner, onCreated: refreshCreatedUserDirectory
  });
  const userCreation = active ? retainedUserCreation : null;

  const value = useMemo<AccountAccess>(() => ({
    userCreation,
    userPolicyChangeReady,
    supportsUserBatch: Boolean(repository.executeUserBatch),
    async executeUserBatch(command) {
      if (!active || !credential || !scene || !workspace || !repository.executeUserBatch || loading || mutationPending.current) return false;
      if (workspace.personalMfa.reauthenticationRequired) { setWorkspaceError("reauthenticationRequired"); return false; }
      const targets = command.targets.map((target) => {
        const user = scene.users.find((entry) => entry.id === target.id);
        return {
          id: target.id,
          enabled: target.id === scene.accountOwner.id ? null : user?.enabled ?? null,
          canSetStatus: user?.canSetStatus ?? false,
          canAttachPolicy: user?.canAttachTenantPolicy ?? false,
          canDelete: user?.canDelete ?? false,
          protected: user?.protected ?? true
        };
      });
      const unavailable = command.targets.some((target) => target.id !== scene.accountOwner.id && !scene.users.some((user) => user.id === target.id && user.resourceVersion === target.resourceVersion));
      if (unavailable || userBatchDisabledReason(command.action, { targets, rootId: scene.accountOwner.id, actorId: scene.currentUserId, canListUsers: scene.canListUsers, supported: true })) { setWorkspaceError("ineligibleUsers"); return false; }
      mutationPending.current = true;
      setBusy(true); setWorkspaceError(null); setSuccess(null);
      try {
        const result = await repository.executeUserBatch(credential, command);
        if (result.workspace.accountId !== tenantId || result.workspace.mode !== "preview") throw new Error("INVALID_IAM_TENANT");
        setWorkspace(result.workspace); setSuccess("completed");
        requestAuthorityRefresh();
        return true;
      } catch (failure) { setWorkspaceError(failure instanceof AccessWorkspaceError ? failure.code : accountError(failure)); return false; }
      finally { mutationPending.current = false; setBusy(false); }
    },
    policyDirectoryView,
    refreshPolicyDirectory: () => loadPolicyDirectory("tenantPolicies"),
    userDirectoryView,
    groups,
    userManagement,
    userDeletion,
    userDeletionUnknowns,
    userDeletionRecoveryError,
    permissionBoundaries,
    authorizationProfiles,
    serviceRoleTemplates,
    serviceLinkedRoles,
    policyRead,
    policyCreate,
    policyMutation,
    policyVersionMutation,
    accountLifecycle,
    accessAnalysis,
    securityReports,
    accessKeys,
    accessKeyRecoveryError,
    accessKeyCreateIntent: accessKeyCreateIntent?.accountId === tenantId ? accessKeyCreateIntent : null,
    accessKeyMutationIntent: accessKeyMutationIntent?.accountId === tenantId ? accessKeyMutationIntent : null,
    roles,
    roleSessionRevokeIntent: roleSessionRevokeIntent?.accountId === tenantId ? roleSessionRevokeIntent : null,
    changeRoleSessionRevokeIntent,
    userPolicyChangeIntent: userPolicyChangeIntent?.accountId === tenantId ? userPolicyChangeIntent : null,
    beginUserPolicyAttachment, beginUserPolicyRevocation, submitUserPolicyChange, inspectUserPolicyChange, endUserPolicyChange,
    workspace, workspaceError,
    clearWorkspaceError, clearFeedback,
    async executeWorkspace(command, onError) {
      if (!active || !credential || !scene?.canListUsers || !repository.workspace || loading || mutationPending.current) return null;
      if (workspace?.personalMfa.reauthenticationRequired) { setWorkspaceError("reauthenticationRequired"); return null; }
      if ("principalId" in command && command.principalId === scene.accountOwner.id) { setWorkspaceError("forbidden"); return null; }
      mutationPending.current = true;
      setBusy(true); setWorkspaceError(null); setSuccess(null);
      try {
        const result = await repository.workspace.execute(credential, command);
        if (result.workspace.accountId !== tenantId || result.workspace.mode !== "preview") throw new Error("INVALID_IAM_TENANT");
        setWorkspace(result.workspace);
        if (command.kind === "create-subuser" || command.kind === "delete-user" || command.kind === "update-user") requestAuthorityRefresh();
        if (workspaceCommandHasConfirmedCompletion(command)) setSuccess("completed");
        return { issuedKey: result.issuedKey, recoveryCodes: result.recoveryCodes };
      } catch (failure) {
        const code = failure instanceof AccessWorkspaceError ? failure.code : accountError(failure);
        if (command.kind === "save-account-rule" && code === "unavailable") {
          const unknownIntent: PendingAccountRuleChange = {
            requestId: command.requestId,
            baselineRuleVersion: command.expectedRuleVersion,
            baselineLoginProtection: command.expectedLoginProtection,
            requestedLoginProtection: command.loginProtection,
            status: "UNKNOWN" as const
          };
          try {
            const recovered = await repository.workspace.execute(credential, {
              kind: "remember-account-rule-change-unknown",
              requestId: command.requestId,
              expectedRuleVersion: command.expectedRuleVersion,
              expectedLoginProtection: command.expectedLoginProtection,
              loginProtection: command.loginProtection
            });
            if (recovered.workspace.accountId !== tenantId || recovered.workspace.mode !== "preview") throw new Error("INVALID_IAM_TENANT");
            unrecoverableAccountRule.current = null;
            setWorkspace(recovered.workspace);
          } catch {
            // The preview journal is the durable owner. Keep a provider-level lock
            // if that isolated journal is itself unavailable; never unlock on error.
            const unrecoverable = { ...unknownIntent, status: "UNRECOVERABLE" as const };
            unrecoverableAccountRule.current = { session: viewSession, intent: unrecoverable };
            setWorkspace((current) => current ? { ...current, pendingAccountRuleChange: unrecoverable } : current);
          }
        }
        setWorkspaceError(code);
        onError?.(code);
        return null;
      } finally { mutationPending.current = false; setBusy(false); }
    },
    accountSecuritySettings, scene, initialUserDirectory, authorityPending, loading, busy, error, success,
    reload() { directoryRequest.current.users += 1; directoryRequest.current.accounts += 1; requestAuthorityRefresh(); },
    usersPage(after) { void loadUsersPage(after); },
    accountsPage(after) { void loadAccountsPage(after); },
    retryDirectory,
    loadUser,
    passwordResetUnknown,
    passwordResetLookup,
    async resetUserPassword(user, initialPassword) {
      if (!active || !credential || !tenantId || !principalId || loading || mutationPending.current ||
          currentViewSession.current !== viewSession || currentExactUsers.current !== exactUsers) return "rejected";
      if (passwordResetUnknownRef.current?.session === viewSession) return "unknown";
      if (workspace?.personalMfa.reauthenticationRequired) { setWorkspaceError("reauthenticationRequired"); return "rejected"; }
      const command: Extract<AccountCommand, { kind: "reset-password" }> = {
        kind: "reset-password", userId: user.id, resourceVersion: user.resourceVersion,
        initialPassword, requestId: requestToken("ui-user-reset-")
      };
      const observed = currentScene.current;
      if (!observed || verifiedIdentitySession.current !== viewSession || observed.accountId !== tenantId || observed.currentUserId !== principalId || !accountCommandAvailable(observed, command, exactUsers.users)) { setError("forbidden"); return "rejected"; }
      mutationPending.current = true;
      setBusy(true); setError(null); setSuccess(null);
      try {
        await repository.execute(credential, command);
        if (currentViewSession.current !== viewSession || currentExactUsers.current !== exactUsers) return "rejected";
        setSuccess("completed");
        requestAuthorityRefresh();
        return "applied";
      } catch (failure) {
        if (currentViewSession.current !== viewSession || currentExactUsers.current !== exactUsers) return "rejected";
        if (failure instanceof HttpProblem && [400, 401, 403, 409, 422].includes(failure.status)) {
          setError(passwordMutationError(failure));
          return "rejected";
        }
        const stored = { session: viewSession, intent: {
          accountId: tenantId, actorId: principalId, userId: user.id, userQualifiedName: user.qualifiedName,
          resourceVersion: user.resourceVersion, requestId: command.requestId
        } };
        passwordResetUnknownRef.current = stored;
        setStoredPasswordResetUnknown(stored);
        setStoredPasswordResetLookup(null);
        if (!repository.workspace) storePasswordResetUnknown(stored.intent);
        return "unknown";
      } finally { mutationPending.current = false; setBusy(false); }
    },
    async lookupUnknownPasswordReset(requestId) {
      const stored = passwordResetUnknownRef.current;
      if (!active || !credential || !tenantId || !principalId || loading || mutationPending.current ||
          stored?.session !== viewSession || stored.intent.requestId !== requestId ||
          stored.intent.accountId !== tenantId || stored.intent.actorId !== principalId ||
          verifiedIdentitySession.current !== viewSession) return;
      mutationPending.current = true;
      setBusy(true);
      try {
        const completion = await repository.readPasswordResetCompletion(credential, stored.intent);
        if (currentViewSession.current !== viewSession || passwordResetUnknownRef.current !== stored) return;
        setStoredPasswordResetLookup({ session: viewSession, result: { requestId, status: "confirmed", completion } });
      } catch (failure) {
        if (currentViewSession.current !== viewSession || passwordResetUnknownRef.current !== stored) return;
        const status = failure instanceof HttpProblem && failure.status === 404 ? "unresolved"
          : failure instanceof HttpProblem && [401, 403].includes(failure.status) ? "denied" : "unavailable";
        setStoredPasswordResetLookup({ session: viewSession, result: { requestId, status } });
      } finally { mutationPending.current = false; setBusy(false); }
    },
    acknowledgeUnknownPasswordReset(requestId) {
      const stored = passwordResetUnknownRef.current;
      if (stored?.session !== viewSession || stored.intent.requestId !== requestId || mutationPending.current ||
          passwordResetLookup?.requestId !== requestId || passwordResetLookup.status !== "confirmed") return false;
      if (!repository.workspace) clearPasswordResetUnknown(stored.intent);
      passwordResetUnknownRef.current = null;
      setStoredPasswordResetUnknown(null);
      setStoredPasswordResetLookup(null);
      return true;
    },
    async execute(command) {
      if (!repository.workspace && command.kind === "set-status") return false;
      if (!active || !credential || loading || mutationPending.current ||
          currentViewSession.current !== viewSession || currentExactUsers.current !== exactUsers) return false;
      if (workspace?.personalMfa.reauthenticationRequired) { setWorkspaceError("reauthenticationRequired"); return false; }
      const observed = currentScene.current;
      if (!observed || verifiedIdentitySession.current !== viewSession || observed.accountId !== tenantId || observed.currentUserId !== principalId || !accountCommandAvailable(observed, command, exactUsers.users)) { setError("forbidden"); return false; }
      mutationPending.current = true;
      setBusy(true); setError(null); setSuccess(null);
      try {
        await repository.execute(credential, command);
        if (currentViewSession.current !== viewSession || currentExactUsers.current !== exactUsers) return false;
        setSuccess("completed");
        requestAuthorityRefresh();
        return true;
      } catch (failure) {
        if (currentViewSession.current === viewSession && currentExactUsers.current === exactUsers) setError(accountError(failure));
        return false;
      }
      finally { mutationPending.current = false; setBusy(false); }
    }
  }), [active, authorityPending, busy, credential, error, exactUsers, initialUserDirectory, loading, repository, requestAuthorityRefresh, retryDirectory, loadPolicyDirectory, scene, success, tenantId, principalId, viewSession, workspace, workspaceError, clearWorkspaceError, clearFeedback, groups, userManagement, userDeletion, userDeletionUnknowns, userDeletionRecoveryError, permissionBoundaries, authorizationProfiles, serviceRoleTemplates, serviceLinkedRoles, policyRead, policyCreate, policyMutation, policyVersionMutation, accountLifecycle, userCreation, userPolicyChangeReady, accountSecuritySettings, accessAnalysis, securityReports, accessKeys, accessKeyRecoveryError, accessKeyCreateIntent, accessKeyMutationIntent, roles, roleSessionRevokeIntent, changeRoleSessionRevokeIntent, userPolicyChangeIntent, passwordResetUnknown, passwordResetLookup, beginUserPolicyAttachment, beginUserPolicyRevocation, submitUserPolicyChange, inspectUserPolicyChange, endUserPolicyChange, loadUser, loadUsersPage, loadAccountsPage, policyDirectoryView, userDirectoryView]);

  return <AccountCapabilitiesContext.Provider value={capabilities}>
    <AccountAccessContext.Provider value={value}>{children}</AccountAccessContext.Provider>
  </AccountCapabilitiesContext.Provider>;
}

export function useAccountCapabilities(): AccountCapabilities {
  const value = useContext(AccountCapabilitiesContext);
  if (!value) throw new Error("useAccountCapabilities must be used inside AccountAccessProvider");
  return value;
}

export function useAccountAccess(): AccountAccess {
  const value = useContext(AccountAccessContext);
  if (!value) throw new Error("useAccountAccess must be used inside AccountAccessProvider");
  return value;
}

/** Shared workspace primitives may receive an explicit operation controller. */
export function useOptionalAccountAccess(): AccountAccess | null {
  return useContext(AccountAccessContext);
}
