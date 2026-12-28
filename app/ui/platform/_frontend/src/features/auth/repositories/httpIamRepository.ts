import { productPasswordRequirements, type PasswordRequirements } from "../domain/passwordEntry";
import { HttpProblem, requestJSON, requestJSONResponse, requestPlatform, requestToken } from "@/infrastructure/http/jsonRequest";
import { validFederationBindings, validProviderId, type FederationBinding, type FederationProvider, type FederationSource } from "../domain/accounts";
import { policyDisplayNameValid, policyMetadataResultMatches, policyVersionLimit, userManagementCompletionMatches, userManagementResultMatches } from "../domain/accounts";
import type {
  Account,
  AccountLifecycleCompletion,
  AccountLifecycleIntent,
  AccountAccess,
  AccountIdentity,
  AccountSecuritySettings,
  AccountPasswordSettings,
  AccountSessionSettings,
  RetainedAccountSecuritySettings,
  RecoverAccountRootCredentialsCommand,
  AccountSecuritySettingsChange,
  AccountSecuritySettingsUpdate,
  SecuritySettingsUpdateIntent,
  SetAccountLifecycleStatusCommand,
  AccountPolicy,
  AccountPolicyAccess,
  AccountPolicyDetail,
  AccountPolicyDocument,
  AccountPolicyVersion,
  AccountPolicyVersionDirectory,
  ActionCapability,
  AuthorizationAuthorityScope,
  AuthorizationProfile,
  AuthorizationProfileAction,
  AuthorizationProfileCondition,
  AuthorizationProfileDirectory,
  AuthorizationResourceShape,
  CapabilityRestriction,
  CreateAccountLifecycleCommand,
  DirectoryPage,
  Group,
  GroupAccess,
  GroupDeletion,
  GroupMembership,
  GroupMembershipPage,
  GroupPolicyAttachment,
  IamAction,
  PolicyAttachmentChange,
  PolicyAttachmentChangeExpectation,
  PolicyDirectory,
  PolicyGrantSource,
  PolicyAttachmentRevocation,
  PolicyManagement,
  PolicyScope,
  PolicyStatus,
  PasswordResetRequestIdentity,
  UserPasswordResetCompletion,
  User,
  UserDeletion,
  UserManagementCompletion,
  UserAccess,
  UserPolicyAttachment,
  RolePolicyAttachment,
  UserPermissionBoundary
} from "../domain/accounts";
import { serviceRoleTemplatePurposes } from "../domain/serviceAuthorization";
import type {
  ServiceLinkedRoleAccess,
  ServiceLinkedRoleDirectory,
  ServiceLinkedRoleMetadata,
  ServiceLinkedRoleRelation,
  ServiceRoleTemplate,
  ServiceRoleTemplateDirectory,
  ServiceRoleTemplatePurpose,
  ServiceRoleTemplateReference,
  ServicePrincipalReference,
  WorkloadRoleBinding
} from "../domain/serviceAuthorization";
import type {
  AuthenticationChallenge,
  AuthenticatorRecovery,
  AuthenticatorRecoveryConfirmation,
  AuthenticatorRecoveryStart,
  LoginResult,
  OtherSessionsRevocation,
  OwnSessionPage,
  OwnSessionRevocation,
  SessionActivity,
  SessionSummary
} from "../domain/session";
import {
  notificationChannels, notificationLevels, resourceMessageLevels, subscriptionSelectionLimit, subscriptionTopics,
  messageCategory, notificationEvents, notificationGroups, type NotificationFilter,
  type NotificationSubscription, type PersonalNotification, type PersonalNotificationList, type SubscriptionCenter
} from "../domain/notifications";
import type { AccessKeyAccess, AccessKeyCreation, AccessKeyDeletion, AccessKeyDirectory, AccessKeyNetworkChange, AccessKeyStatus, AccessKeyStatusChange, ManagedAccessKey } from "../domain/accessKeys";
import type { AuthenticatorRemoval, AuthenticatorState, EnrollmentChallengeState, NotificationContact, NotificationContactReplacementIntent, NotificationContactReplacementVerification, NotificationContactVerification, NotificationDeliveryObservation, RecoveryCodeRegeneration, RecoveryCodeRegenerationResponse, SecurityStepUp, TOTPEnrollment, TOTPEnrollmentConfirmation, TOTPEnrollmentStart, TOTPRemovalResponse } from "../domain/personalSecurity";
import type { ChangePasswordCommand, AccountRepository, IamRepository, LoginCommand } from "./iamRepository";
import { parseAccountLifecycleIntent } from "./accountLifecycleRecoveryStorage";
import { parseUserManagementIntent } from "./userManagementRecoveryStorage";
import type { AssumeRoleCommand, AssumeRoleResult, AssumableRole, AssumableRoleDirectory, CurrentRoleIdentity, LiveRoleSession, Role, RoleAccess, RoleCapability, RoleCapabilityAction, RoleDeletion, RoleDirectory, RoleListing, RolePermissionBoundary, RoleSessionAccess, RoleSessionDirectory, RoleSessionFilter, RoleSessionLifecycle, RoleSessionListing, RoleSessionRevocation, RoleSessionSource, RoleTrustDocument, RoleTrustVersion, RoleTrustVersionDirectory, UserRoleSession } from "../domain/roles";
import { accessObservationSources, type AccessAnalyzer, type AccessAnalyzerAccess, type AccessAnalyzerDirectory, type AccessDispositionRule, type AccessFinding, type AccessFindingAccess, type AccessFindingDirectory, type AccessFindingStatusFilter, type AccessObservationCoverage } from "../domain/accessAnalysis";
import { sourceCidrValid } from "../domain/policyLanguage";
import { accessKeyAuthorizationSourceIpValid, accessKeyNetworkRestrictionsEqual, accessKeyNetworkRestrictionsValid, type AccessKeyNetworkRestrictions, type AccessKeyUsageObservation } from "../domain/accessKeyNetwork";
import { accountSecurityReportCoverage, accountSecurityReportLimits, type AccountSecurityReport, type AccountSecurityReportAccess, type AccountSecurityReportCreation, type AccountSecurityReportDownload, type AccountSecurityReportMetadata, type SecurityReportAccessKey, type SecurityReportMFAState, type SecurityReportTimeObservation, type SecurityReportUser } from "../domain/securityReports";

function accountRecord(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("INVALID_IAM_RESPONSE");
  return value as Record<string, unknown>;
}

function accountText(value: unknown): string {
  if (typeof value !== "string" || !value.length) throw new Error("INVALID_IAM_RESPONSE");
  return value;
}

function accountIdentifier(value: unknown): string {
  const result = accountText(value);
  if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(result)) throw new Error("INVALID_IAM_RESPONSE");
  return result;
}

function groupText(value: unknown, minimum: number, maximum: number): string {
  if (typeof value !== "string" || value.trim() !== value || /\p{Cc}/u.test(value) ||
      Array.from(value).length < minimum || Array.from(value).length > maximum) throw new Error("INVALID_IAM_RESPONSE");
  return value;
}

function accountVersion(value: unknown): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 1) throw new Error("INVALID_IAM_RESPONSE");
  return value;
}

function accountTimestamp(value: unknown): string {
  const result = accountText(value);
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$/.test(result) || Number.isNaN(Date.parse(result)) ||
      new Date(result).toISOString().slice(0, 19) !== result.slice(0, 19)) throw new Error("INVALID_IAM_RESPONSE");
  return result;
}

function parsePasswordResetCompletion(value: unknown, request: PasswordResetRequestIdentity): UserPasswordResetCompletion {
  const wire = accountRecord(value);
  exactKeys(wire, ["apiVersion", "kind", "accountId", "actorPrincipalId", "userId", "requestId", "expectedResourceVersion", "resultingResourceVersion", "eventId", "occurredAt"]);
  requireAccountKind(wire, "UserPasswordResetCompletion");
  const completion: UserPasswordResetCompletion = {
    accountId: accountIdentifier(wire.accountId), actorPrincipalId: accountIdentifier(wire.actorPrincipalId),
    userId: accountIdentifier(wire.userId), requestId: accountIdentifier(wire.requestId),
    expectedResourceVersion: accountVersion(wire.expectedResourceVersion),
    resultingResourceVersion: accountVersion(wire.resultingResourceVersion),
    eventId: accountIdentifier(wire.eventId), occurredAt: accountTimestamp(wire.occurredAt)
  };
  if (completion.accountId !== request.accountId || completion.actorPrincipalId !== request.actorId ||
      completion.userId !== request.userId || completion.requestId !== request.requestId ||
      completion.expectedResourceVersion !== request.resourceVersion ||
      completion.resultingResourceVersion !== request.resourceVersion + 1) throw new Error("INVALID_IAM_RESPONSE");
  return completion;
}

function timestampOrder(value: string): string {
  return value.slice(0, 19) + "." + value.slice(19, -1).slice(1).padEnd(6, "0");
}

function timestampMicros(value: string): bigint {
  const wholeSeconds = Date.parse(`${value.slice(0, 19)}Z`);
  const fractionalMicros = value.slice(19, -1).slice(1).padEnd(6, "0");
  return BigInt(wholeSeconds) * 1_000n + BigInt(fractionalMicros || "0");
}

function chronologicalTimestamps(created: unknown, updated: unknown) {
  const createdAt = accountTimestamp(created);
  const updatedAt = accountTimestamp(updated);
  if (timestampOrder(updatedAt) < timestampOrder(createdAt)) throw new Error("INVALID_IAM_RESPONSE");
  return { createdAt, updatedAt };
}

function accountStatus(value: unknown): "ACTIVE" | "DISABLED" {
  if (value !== "ACTIVE" && value !== "DISABLED") throw new Error("INVALID_IAM_RESPONSE");
  return value;
}

function policyScope(value: unknown): PolicyScope {
  if (value !== "TENANT" && value !== "INSTALLATION") throw new Error("INVALID_IAM_RESPONSE");
  return value;
}

const capabilityActions = new Set<IamAction>([
  "iam.account.create", "iam.account.read", "iam.account.set-status", "iam.account.recover-root-credentials",
  "iam.account.alias-set", "iam.user.list", "iam.user.create", "iam.policy.list", "iam.user.read",
  "iam.group.list", "iam.group.create", "iam.group.read", "iam.group.update", "iam.group.delete",
  "iam.group-membership.list", "iam.group-membership.create", "iam.group-membership.remove",
  "iam.group-policy-attachment.create", "iam.group-policy-attachment.revoke",
  "iam.role.list", "iam.role.create",
  "iam.access-analyzer.list", "iam.access-analyzer.create", "iam.access-analyzer.update",
  "iam.access-analyzer.set-disposition", "iam.access-finding.list", "iam.access-finding.archive", "iam.access-finding.unarchive",
  "iam.security-report.create", "iam.security-report.download",
  "iam.service-role-template.list", "iam.service-linked-role.list",
  "iam.security-settings.read", "iam.security-settings.update",
  "iam.policy.create", "iam.policy.update", "iam.policy.delete", "iam.policy-version.list", "iam.policy-version.read",
  "iam.policy-version.create", "iam.policy-version.delete", "iam.policy.set-default-version",
  "iam.user.update", "iam.user.delete", "iam.user.set-status",
  "iam.user.permission-boundary.set", "iam.user.permission-boundary.remove",
  "iam.user.reset-password", "iam.policy-attachment.create", "iam.platform-policy-attachment.create",
  "iam.policy-attachment.revoke", "iam.platform-policy-attachment.revoke",
  "iam.access-key.list", "iam.access-key.create", "iam.access-key.read", "iam.access-key.set-status",
  "iam.access-key.set-network-restrictions", "iam.access-key.delete"
]);

const capabilityRestrictions = new Set<CapabilityRestriction>([
  "AUTHORITY_REQUIRED", "CURRENT_CREDENTIAL_CHANGE_REQUIRED", "SELF_PROTECTED", "ROOT_IDENTITY_PROTECTED",
  "INSTALLATION_AUTHORITY_PROTECTED", "SYSTEM_ACCOUNT_PROTECTED", "TARGET_DISABLED",
  "TARGET_CREDENTIAL_CHANGE_REQUIRED", "TARGET_MUST_BE_DISABLED", "SESSION_NOT_REVOCABLE", "ACCESS_KEY_LIMIT_REACHED", "RESOURCE_VERSION_EXHAUSTED"
]);

function capabilityResourceKind(action: IamAction): ActionCapability["resource"]["kind"] {
  if (action === "iam.policy.update" || action === "iam.policy.delete" || action === "iam.policy-version.list" ||
      action === "iam.policy-version.read" || action === "iam.policy-version.create" || action === "iam.policy-version.delete" ||
      action === "iam.policy.set-default-version") return "POLICY";
  if (action === "iam.access-analyzer.update" || action === "iam.access-analyzer.set-disposition" ||
      action === "iam.access-finding.list") return "ACCESS_ANALYZER";
  if (action === "iam.access-finding.archive" || action === "iam.access-finding.unarchive") return "ACCESS_FINDING";
  if (action === "iam.security-report.download") return "SECURITY_REPORT";
  if (action === "iam.access-key.read" || action === "iam.access-key.set-status" ||
      action === "iam.access-key.set-network-restrictions" || action === "iam.access-key.delete") return "ACCESS_KEY";
  if (action === "iam.user.read" || action === "iam.user.update" || action === "iam.user.delete" ||
      action === "iam.user.permission-boundary.set" || action === "iam.user.permission-boundary.remove" ||
      action === "iam.user.set-status" || action === "iam.user.reset-password" ||
      action === "iam.policy-attachment.create" || action === "iam.platform-policy-attachment.create" ||
      action === "iam.access-key.list" || action === "iam.access-key.create") return "USER";
  if (action === "iam.policy-attachment.revoke" || action === "iam.platform-policy-attachment.revoke" ||
      action === "iam.group-policy-attachment.revoke") return "POLICY_ATTACHMENT";
  if (action === "iam.group.read" || action === "iam.group.update" || action === "iam.group.delete" ||
      action === "iam.group-membership.list" || action === "iam.group-membership.create" ||
      action === "iam.group-policy-attachment.create") return "GROUP";
  if (action === "iam.group-membership.remove") return "GROUP_MEMBERSHIP";
  return "ACCOUNT";
}

function parseCapability(value: unknown): ActionCapability {
  const wire = accountRecord(value);
  exactKeys(wire, ["action", "resource", "available"], ["restrictionReason"]);
  if (typeof wire.action !== "string" || !capabilityActions.has(wire.action as IamAction) || typeof wire.available !== "boolean") {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  const action = wire.action as IamAction;
  const resource = accountRecord(wire.resource);
  exactKeys(resource, ["kind", "id"]);
  const reason = wire.restrictionReason;
  if (resource.kind !== capabilityResourceKind(action) || typeof resource.id !== "string" || !resource.id.length ||
      (wire.available && reason !== undefined) ||
      (!wire.available && (typeof reason !== "string" || !capabilityRestrictions.has(reason as CapabilityRestriction)))) {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  return {
    action,
    resource: { kind: resource.kind as ActionCapability["resource"]["kind"], id: resource.id },
    available: wire.available,
    restrictionReason: wire.available ? null : reason as CapabilityRestriction
  };
}

function capabilityKey(value: Pick<ActionCapability, "action" | "resource">): string {
  return `${value.action}\u0000${value.resource.kind}\u0000${value.resource.id}`;
}

function parseCapabilities(value: unknown, expected: Array<Pick<ActionCapability, "action" | "resource">>): ActionCapability[] {
  if (!Array.isArray(value) || value.length !== expected.length) throw new Error("INVALID_IAM_RESPONSE");
  const capabilities = value.map(parseCapability);
  const actual = new Set(capabilities.map(capabilityKey));
  if (actual.size !== capabilities.length || expected.some((item) => !actual.has(capabilityKey(item)))) {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  return capabilities;
}

function exactKeys(wire: Record<string, unknown>, required: string[], optional: string[] = []) {
  const allowed = new Set([...required, ...optional]);
  if (required.some((key) => !(key in wire)) || Object.keys(wire).some((key) => !allowed.has(key))) throw new Error("INVALID_IAM_RESPONSE");
}

function requireAccountKind(wire: Record<string, unknown>, kind: string) {
  if (wire.apiVersion !== "iam.matrix.xiak.com/v1" || wire.kind !== kind) throw new Error("INVALID_IAM_RESPONSE");
}

export function parseAccount(value: unknown): Account {
  const wire = accountRecord(value);
  exactKeys(wire, ["apiVersion", "kind", "id", "displayName", "status", "rootIdentity", "loginAlias", "resourceVersion", "createdAt", "updatedAt"]);
  requireAccountKind(wire, "Account");
  const root = accountRecord(wire.rootIdentity);
  exactKeys(root, ["principalId", "loginName"]);
  if (wire.loginAlias !== null && (typeof wire.loginAlias !== "string" || !/^[a-z][a-z0-9-]{1,61}[a-z0-9]$/.test(wire.loginAlias))) throw new Error("INVALID_IAM_RESPONSE");
  accountTimestamp(wire.createdAt);
  accountTimestamp(wire.updatedAt);
  return {
    id: accountText(wire.id),
    displayName: accountText(wire.displayName),
    status: accountStatus(wire.status),
    rootIdentity: { principalId: accountText(root.principalId), loginName: accountText(root.loginName) },
    loginAlias: wire.loginAlias,
    resourceVersion: accountVersion(wire.resourceVersion)
  };
}

function parseUser(value: unknown): User {
  const wire = accountRecord(value);
  exactKeys(wire, ["apiVersion", "kind", "id", "accountId", "loginName", "displayName", "status", "resourceVersion", "createdAt", "updatedAt"], ["mustChangePassword"]);
  requireAccountKind(wire, "User");
  if (wire.mustChangePassword !== undefined && typeof wire.mustChangePassword !== "boolean") throw new Error("INVALID_IAM_RESPONSE");
  accountTimestamp(wire.createdAt);
  accountTimestamp(wire.updatedAt);
  return {
    id: accountText(wire.id),
    accountId: accountText(wire.accountId),
    loginName: accountText(wire.loginName),
    displayName: accountText(wire.displayName),
    status: accountStatus(wire.status),
    mustChangePassword: wire.mustChangePassword === true,
    resourceVersion: accountVersion(wire.resourceVersion)
  };
}

function parseUserDeletion(value: unknown, accountId: string, userId: string, expectedLoginName: string, resourceVersion: number): UserDeletion {
  const wire = accountRecord(value);
  exactKeys(wire, ["apiVersion", "kind", "accountId", "id", "loginName", "resourceVersion", "deletedAt"]);
  requireAccountKind(wire, "UserDeletion");
  const result: UserDeletion = {
    accountId: accountIdentifier(wire.accountId),
    id: accountIdentifier(wire.id),
    loginName: accountText(wire.loginName),
    resourceVersion: accountVersion(wire.resourceVersion),
    deletedAt: accountTimestamp(wire.deletedAt)
  };
  if (result.accountId !== accountId || result.id !== userId || result.loginName !== expectedLoginName || result.resourceVersion !== resourceVersion + 1) {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  return result;
}

function parseAttachment(value: unknown): Omit<UserPolicyAttachment, "target"> & {
  target: { kind: "USER" | "GROUP"; id: string };
} {
  const wire = accountRecord(value);
  exactKeys(wire, ["apiVersion", "kind", "id", "accountId", "target", "policyId", "scope", "resourceVersion", "createdAt", "updatedAt"], ["installationId"]);
  requireAccountKind(wire, "PolicyAttachment");
  const target = accountRecord(wire.target);
  exactKeys(target, ["kind", "id"]);
  const scope = policyScope(wire.scope);
  if ((target.kind !== "USER" && target.kind !== "GROUP") ||
      (target.kind === "GROUP" && scope !== "TENANT") ||
      (scope === "TENANT" && wire.installationId !== undefined) ||
      (scope === "INSTALLATION" && typeof wire.installationId !== "string")) throw new Error("INVALID_IAM_RESPONSE");
  return {
    id: accountIdentifier(wire.id),
    accountId: accountIdentifier(wire.accountId),
    target: { kind: target.kind, id: accountIdentifier(target.id) },
    policyId: accountIdentifier(wire.policyId),
    scope,
    installationId: scope === "INSTALLATION" ? accountIdentifier(wire.installationId) : null,
    resourceVersion: accountVersion(wire.resourceVersion),
    ...chronologicalTimestamps(wire.createdAt, wire.updatedAt)
  };
}

function parsePolicyAttachment(value: unknown): UserPolicyAttachment {
  const attachment = parseAttachment(value);
  if (attachment.target.kind !== "USER") throw new Error("INVALID_IAM_RESPONSE");
  return { ...attachment, target: { kind: "USER", id: attachment.target.id } };
}

function parseGroupPolicyAttachment(value: unknown): GroupPolicyAttachment {
  const attachment = parseAttachment(value);
  if (attachment.target.kind !== "GROUP" || attachment.scope !== "TENANT") throw new Error("INVALID_IAM_RESPONSE");
  return {
    ...attachment,
    scope: "TENANT",
    installationId: null,
    target: { kind: "GROUP", id: attachment.target.id }
  };
}

function parsePolicyAttachmentRevocation(value: unknown): PolicyAttachmentRevocation {
  const wire = accountRecord(value);
  exactKeys(wire, ["apiVersion", "kind", "id", "resourceVersion", "revokedAt"]);
  requireAccountKind(wire, "Revocation");
  return {
    id: accountIdentifier(wire.id),
    resourceVersion: accountVersion(wire.resourceVersion),
    revokedAt: accountTimestamp(wire.revokedAt)
  };
}

function parsePolicyAttachmentChange(value: unknown, expected: PolicyAttachmentChangeExpectation): PolicyAttachmentChange {
  const wire = accountRecord(value);
  const base = ["apiVersion", "kind", "operation", "accountId", "actorPrincipalId", "requestId", "completedAt"];
  const operation = wire.operation;
  if (operation === "CREATE") exactKeys(wire, [...base, "target", "policyId", "policyResourceVersion", "attachment"]);
  else if (operation === "REVOKE") exactKeys(wire, [...base, "attachmentId", "expectedResourceVersion", "revocation"]);
  else throw new Error("INVALID_IAM_RESPONSE");
  requireAccountKind(wire, "PolicyAttachmentChange");
  const accountId = accountIdentifier(wire.accountId);
  const actorPrincipalId = accountIdentifier(wire.actorPrincipalId);
  const requestId = accountIdentifier(wire.requestId);
  const completedAt = accountTimestamp(wire.completedAt);
  if (accountId !== expected.accountId || actorPrincipalId !== expected.actorPrincipalId || requestId !== expected.requestId ||
      operation !== expected.operation) throw new Error("INVALID_IAM_RESPONSE");
  if (operation === "CREATE" && expected.operation === "CREATE") {
    const target = accountRecord(wire.target);
    exactKeys(target, ["kind", "id"]);
    if (target.kind !== "USER" && target.kind !== "GROUP" && target.kind !== "ROLE") throw new Error("INVALID_IAM_RESPONSE");
    const targetId = accountIdentifier(target.id);
    const policyId = accountIdentifier(wire.policyId);
    const policyResourceVersion = accountVersion(wire.policyResourceVersion);
    const attachment = target.kind === "USER" ? parsePolicyAttachment(wire.attachment) :
      target.kind === "GROUP" ? parseGroupPolicyAttachment(wire.attachment) : parseRolePolicyAttachment(wire.attachment, accountId, targetId);
    if (target.kind !== expected.target.kind || targetId !== expected.target.id || policyId !== expected.policyId ||
        policyResourceVersion !== expected.policyResourceVersion || attachment.accountId !== accountId ||
        attachment.target.kind !== target.kind || attachment.target.id !== targetId || attachment.policyId !== policyId || attachment.resourceVersion !== 1 ||
        attachment.createdAt !== completedAt || attachment.updatedAt !== completedAt) throw new Error("INVALID_IAM_RESPONSE");
    return { operation, accountId, actorPrincipalId, requestId, completedAt,
      target: { kind: target.kind, id: targetId }, policyId, policyResourceVersion, attachment };
  }
  if (operation === "REVOKE" && expected.operation === "REVOKE") {
    const attachmentId = accountIdentifier(wire.attachmentId);
    const expectedResourceVersion = accountVersion(wire.expectedResourceVersion);
    const revocation = parsePolicyAttachmentRevocation(wire.revocation);
    if (expectedResourceVersion >= Number.MAX_SAFE_INTEGER || attachmentId !== expected.attachmentId ||
        expectedResourceVersion !== expected.expectedResourceVersion || revocation.id !== attachmentId ||
        revocation.resourceVersion !== expectedResourceVersion + 1 || revocation.revokedAt !== completedAt) {
      throw new Error("INVALID_IAM_RESPONSE");
    }
    return { operation, accountId, actorPrincipalId, requestId, completedAt, attachmentId, expectedResourceVersion, revocation };
  }
  throw new Error("INVALID_IAM_RESPONSE");
}

function parseGroupMembership(value: unknown): GroupMembership {
  const wire = accountRecord(value);
  exactKeys(
    wire,
    ["apiVersion", "kind", "id", "accountId", "groupId", "userId", "createdBy", "resourceVersion", "createdAt", "updatedAt"],
    ["removedAt", "removedBy"]
  );
  requireAccountKind(wire, "GroupMembership");
  const membership: GroupMembership = {
    id: accountIdentifier(wire.id),
    accountId: accountIdentifier(wire.accountId),
    groupId: accountIdentifier(wire.groupId),
    userId: accountIdentifier(wire.userId),
    createdBy: accountIdentifier(wire.createdBy),
    resourceVersion: accountVersion(wire.resourceVersion),
    ...chronologicalTimestamps(wire.createdAt, wire.updatedAt)
  };
  if (wire.removedAt === undefined) {
    if (wire.removedBy !== undefined || membership.resourceVersion !== 1 || membership.updatedAt !== membership.createdAt) {
      throw new Error("INVALID_IAM_RESPONSE");
    }
  } else {
    membership.removedAt = accountTimestamp(wire.removedAt);
    membership.removedBy = accountIdentifier(wire.removedBy);
    if (membership.resourceVersion < 2 || membership.removedAt !== membership.updatedAt) throw new Error("INVALID_IAM_RESPONSE");
  }
  return membership;
}

function parsePolicyGrantSource(value: unknown): PolicyGrantSource {
  const wire = accountRecord(value);
  if (wire.kind === "DIRECT") {
    exactKeys(wire, ["kind", "attachment"]);
    return { kind: "DIRECT", attachment: parsePolicyAttachment(wire.attachment) };
  }
  if (wire.kind !== "GROUP") throw new Error("INVALID_IAM_RESPONSE");
  exactKeys(wire, ["kind", "attachment", "membership"]);
  const attachment = parseGroupPolicyAttachment(wire.attachment);
  const membership = parseGroupMembership(wire.membership);
  if (membership.removedAt !== undefined || membership.accountId !== attachment.accountId ||
      membership.groupId !== attachment.target.id) throw new Error("INVALID_IAM_RESPONSE");
  return { kind: "GROUP", membership, attachment };
}

function parseGroup(value: unknown): Group {
  const wire = accountRecord(value);
  exactKeys(wire, ["apiVersion", "kind", "id", "accountId", "name", "resourceVersion", "createdAt", "updatedAt"], ["description"]);
  requireAccountKind(wire, "Group");
  return {
    id: accountIdentifier(wire.id),
    accountId: accountIdentifier(wire.accountId),
    name: groupText(wire.name, 1, 64),
    description: wire.description === undefined ? "" : groupText(wire.description, 0, 512),
    resourceVersion: accountVersion(wire.resourceVersion),
    ...chronologicalTimestamps(wire.createdAt, wire.updatedAt)
  };
}

function parseManagedAccessKey(value: unknown): ManagedAccessKey {
  const wire = accountRecord(value);
  exactKeys(wire, ["apiVersion", "kind", "id", "accountId", "userId", "status", "credentialState", "networkRestrictions", "resourceVersion", "createdAt", "updatedAt"]);
  requireAccountKind(wire, "AccessKey");
  if (wire.status !== "ENABLED" && wire.status !== "DISABLED") throw new Error("INVALID_IAM_RESPONSE");
  if (wire.credentialState !== "CURRENT" && wire.credentialState !== "RECOVERY_FENCED") throw new Error("INVALID_IAM_RESPONSE");
  const resourceVersion = accountVersion(wire.resourceVersion);
  if (resourceVersion === 1 && wire.status !== "ENABLED") throw new Error("INVALID_IAM_RESPONSE");
  return {
    id: accountIdentifier(wire.id),
    accountId: accountIdentifier(wire.accountId),
    userId: accountIdentifier(wire.userId),
    status: wire.status,
    credentialState: wire.credentialState,
    networkRestrictions: parseAccessKeyNetworkRestrictions(wire.networkRestrictions),
    resourceVersion,
    ...chronologicalTimestamps(wire.createdAt, wire.updatedAt)
  };
}

function accessKeyCapabilities(accessKeyId: string): Array<Pick<ActionCapability, "action" | "resource">> {
  return (["iam.access-key.read", "iam.access-key.set-status", "iam.access-key.set-network-restrictions", "iam.access-key.delete"] as const).map((action) => ({
    action,
    resource: { kind: "ACCESS_KEY" as const, id: accessKeyId }
  }));
}

function parseAccessKeyAccess(value: unknown, accountId: string, userId: string, accessKeyId?: string): AccessKeyAccess {
  const wire = accountRecord(value);
  exactKeys(wire, ["key", "usage", "capabilities"]);
  const key = parseManagedAccessKey(wire.key);
  if (key.accountId !== accountId || key.userId !== userId || (accessKeyId !== undefined && key.id !== accessKeyId)) {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  return { key, usage: parseAccessKeyUsage(wire.usage), capabilities: parseCapabilities(wire.capabilities, accessKeyCapabilities(key.id)) };
}

function parseAccessKeyNetworkRestrictions(value: unknown): AccessKeyNetworkRestrictions {
  const wire = accountRecord(value);
  exactKeys(wire, ["allowedSourceCidrs"]);
  if (!Array.isArray(wire.allowedSourceCidrs) || wire.allowedSourceCidrs.some((entry) => typeof entry !== "string")) {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  const restrictions = { allowedSourceCidrs: [...wire.allowedSourceCidrs] as string[] };
  if (!accessKeyNetworkRestrictionsValid(restrictions)) throw new Error("INVALID_IAM_RESPONSE");
  return restrictions;
}

function parseAccessKeyUsage(value: unknown): AccessKeyUsageObservation {
  const wire = accountRecord(value);
  exactKeys(wire, ["observedAt"], ["lastAuthorization"]);
  const observedAt = accountTimestamp(wire.observedAt);
  if (wire.lastAuthorization === undefined) return { observedAt };
  const authorization = accountRecord(wire.lastAuthorization);
  exactKeys(authorization, ["evaluatedAt", "allowed", "product", "action", "sourceIp"]);
  const evaluatedAt = accountTimestamp(authorization.evaluatedAt);
  const product = accountText(authorization.product);
  const action = accountText(authorization.action);
  const sourceIp = accountText(authorization.sourceIp);
  if (timestampOrder(evaluatedAt) > timestampOrder(observedAt) || typeof authorization.allowed !== "boolean" ||
      !/^[a-z][a-z0-9-]{0,63}$/.test(product) || !/^[a-z][a-z0-9-]*(?:\.[a-z][a-z0-9-]*)+$/.test(action) ||
      !action.startsWith(`${product}.`) || !accessKeyAuthorizationSourceIpValid(sourceIp)) throw new Error("INVALID_IAM_RESPONSE");
  return { observedAt, lastAuthorization: { evaluatedAt, allowed: authorization.allowed, product, action, sourceIp } };
}

function parseAccessKeyDirectory(value: unknown, accountId: string, userId: string): AccessKeyDirectory {
  const wire = accountRecord(value);
  exactKeys(wire, ["apiVersion", "kind", "accountId", "userId", "userResourceVersion", "capabilities", "items"]);
  requireAccountKind(wire, "AccessKeyList");
  if (wire.accountId !== accountId || wire.userId !== userId || !Array.isArray(wire.items) || wire.items.length > 2) {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  const items = wire.items.map((item) => parseAccessKeyAccess(item, accountId, userId));
  if (items.some((item, index) => index > 0 && items[index - 1]!.key.id >= item.key.id)) throw new Error("INVALID_IAM_RESPONSE");
  return {
    accountId,
    userId,
    userResourceVersion: accountVersion(wire.userResourceVersion),
    capabilities: parseCapabilities(wire.capabilities, [{ action: "iam.access-key.create", resource: { kind: "USER", id: userId } }]),
    items
  };
}

function parseAccessKeyCreation(value: unknown, accountId: string, userId: string): AccessKeyCreation {
  const wire = accountRecord(value);
  if (wire.outcome === "APPLIED") {
    exactKeys(wire, ["outcome", "key", "secret"]);
    if (typeof wire.secret !== "string" || wire.secret.length < 1 || wire.secret.length > 16384) throw new Error("INVALID_IAM_RESPONSE");
    const key = parseManagedAccessKey(wire.key);
    if (key.accountId !== accountId || key.userId !== userId || key.resourceVersion !== 1 || key.status !== "ENABLED" || key.credentialState !== "CURRENT") throw new Error("INVALID_IAM_RESPONSE");
    return { outcome: "APPLIED", key, secret: wire.secret };
  }
  if (wire.outcome !== "EQUAL_REPLAY") throw new Error("INVALID_IAM_RESPONSE");
  exactKeys(wire, ["outcome", "key"]);
  const key = parseManagedAccessKey(wire.key);
  if (key.accountId !== accountId || key.userId !== userId || key.resourceVersion !== 1 || key.status !== "ENABLED" || key.credentialState !== "CURRENT") throw new Error("INVALID_IAM_RESPONSE");
  return { outcome: "EQUAL_REPLAY", key };
}

function parseAccessKeyStatusChange(value: unknown, accountId: string, userId: string, accessKeyId: string, commandVersion: number, status: AccessKeyStatus): AccessKeyStatusChange {
  const wire = accountRecord(value);
  exactKeys(wire, ["outcome", "key"]);
  if (wire.outcome !== "APPLIED" && wire.outcome !== "EQUAL_REPLAY") throw new Error("INVALID_IAM_RESPONSE");
  const key = parseManagedAccessKey(wire.key);
  if (key.accountId !== accountId || key.userId !== userId || key.id !== accessKeyId || key.status !== status || key.resourceVersion !== commandVersion + 1) {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  return { outcome: wire.outcome, key };
}

function parseAccessKeyNetworkChange(value: unknown, accountId: string, userId: string, accessKeyId: string, commandVersion: number, restrictions: AccessKeyNetworkRestrictions): AccessKeyNetworkChange {
  const wire = accountRecord(value);
  exactKeys(wire, ["outcome", "key"]);
  if (wire.outcome !== "APPLIED" && wire.outcome !== "EQUAL_REPLAY") throw new Error("INVALID_IAM_RESPONSE");
  const key = parseManagedAccessKey(wire.key);
  if (key.accountId !== accountId || key.userId !== userId || key.id !== accessKeyId || key.resourceVersion !== commandVersion + 1 ||
      key.networkRestrictions.allowedSourceCidrs.length !== restrictions.allowedSourceCidrs.length ||
      key.networkRestrictions.allowedSourceCidrs.some((entry, index) => entry !== restrictions.allowedSourceCidrs[index])) {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  return { outcome: wire.outcome, key };
}

function parseAccessKeyDeletion(value: unknown, accountId: string, userId: string, accessKeyId: string, commandVersion: number): AccessKeyDeletion {
  const wire = accountRecord(value);
  exactKeys(wire, ["outcome", "deletion"]);
  if (wire.outcome !== "APPLIED" && wire.outcome !== "EQUAL_REPLAY") throw new Error("INVALID_IAM_RESPONSE");
  const deletion = accountRecord(wire.deletion);
  exactKeys(deletion, ["apiVersion", "kind", "id", "accountId", "userId", "resourceVersion", "deletedAt"]);
  requireAccountKind(deletion, "AccessKeyDeletion");
  const result = {
    id: accountIdentifier(deletion.id),
    accountId: accountIdentifier(deletion.accountId),
    userId: accountIdentifier(deletion.userId),
    resourceVersion: accountVersion(deletion.resourceVersion),
    deletedAt: accountTimestamp(deletion.deletedAt)
  };
  if (result.accountId !== accountId || result.userId !== userId || result.id !== accessKeyId || result.resourceVersion !== commandVersion + 1) {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  return { outcome: wire.outcome, deletion: result };
}

function accessAnalysisAgeDays(value: unknown): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 1 || value > 365) {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  return value;
}

function accountRevisionOrZero(value: unknown): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) throw new Error("INVALID_IAM_RESPONSE");
  return value;
}

function parseAccessDispositionRule(value: unknown): AccessDispositionRule {
  const wire = accountRecord(value);
  exactKeys(wire, ["mode", "findingDelayDays"]);
  if (wire.mode === "REVIEW_ONLY" && wire.findingDelayDays === 0) {
    return { mode: "REVIEW_ONLY", findingDelayDays: 0 };
  }
  if (wire.mode === "DISABLE_UNUSED_ACCESS_KEYS" && typeof wire.findingDelayDays === "number" &&
      Number.isSafeInteger(wire.findingDelayDays) && wire.findingDelayDays >= 1 && wire.findingDelayDays <= 30) {
    return { mode: "DISABLE_UNUSED_ACCESS_KEYS", findingDelayDays: wire.findingDelayDays };
  }
  throw new Error("INVALID_IAM_RESPONSE");
}

function accessDispositionIntent(value: AccessDispositionRule): AccessDispositionRule {
  if (value.mode === "REVIEW_ONLY" && value.findingDelayDays === 0) {
    return { mode: "REVIEW_ONLY", findingDelayDays: 0 };
  }
  if (value.mode === "DISABLE_UNUSED_ACCESS_KEYS" && Number.isSafeInteger(value.findingDelayDays) &&
      value.findingDelayDays >= 1 && value.findingDelayDays <= 30) {
    return { mode: "DISABLE_UNUSED_ACCESS_KEYS", findingDelayDays: value.findingDelayDays };
  }
  throw new Error("INVALID_IAM_REQUEST");
}

function parseAccessAnalyzer(value: unknown, accountId: string, analyzerId?: string): AccessAnalyzer {
  const wire = accountRecord(value);
  exactKeys(wire, ["apiVersion", "kind", "id", "accountId", "type", "status", "unusedAccessAgeDays", "disposition", "resourceVersion", "createdAt", "updatedAt"]);
  requireAccountKind(wire, "AccessAnalyzer");
  if (wire.type !== "UNUSED_ACCESS" || wire.status !== "ACTIVE" && wire.status !== "DISABLED") {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  const result: AccessAnalyzer = {
    id: accountIdentifier(wire.id),
    accountId: accountIdentifier(wire.accountId),
    type: "UNUSED_ACCESS",
    status: wire.status,
    unusedAccessAgeDays: accessAnalysisAgeDays(wire.unusedAccessAgeDays),
    disposition: parseAccessDispositionRule(wire.disposition),
    resourceVersion: accountVersion(wire.resourceVersion),
    ...chronologicalTimestamps(wire.createdAt, wire.updatedAt)
  };
  if (result.accountId !== accountId || analyzerId !== undefined && result.id !== analyzerId) throw new Error("INVALID_IAM_RESPONSE");
  return result;
}

function parseAccessAnalyzerAccess(value: unknown, accountId: string, analyzerId: string): AccessAnalyzerAccess {
  const wire = accountRecord(value);
  exactKeys(wire, ["apiVersion", "kind", "analyzer", "capabilities"]);
  requireAccountKind(wire, "AccessAnalyzerDetail");
  const analyzer = parseAccessAnalyzer(wire.analyzer, accountId, analyzerId);
  const resource = { kind: "ACCESS_ANALYZER" as const, id: analyzer.id };
  return { analyzer, capabilities: parseCapabilities(wire.capabilities, [
    { action: "iam.access-analyzer.update", resource },
    { action: "iam.access-analyzer.set-disposition", resource },
    { action: "iam.access-finding.list", resource }
  ]) };
}

function parseAccessAnalyzerDirectory(value: unknown, accountId: string, after?: string): AccessAnalyzerDirectory {
  const wire = accountRecord(value);
  exactKeys(wire, ["apiVersion", "kind", "accountId", "items"], ["nextAfter"]);
  requireAccountKind(wire, "AccessAnalyzerList");
  if (accountIdentifier(wire.accountId) !== accountId || !Array.isArray(wire.items) || wire.items.length > 100) {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  const items = wire.items.map((item) => parseAccessAnalyzer(item, accountId));
  const nextAfter = orderedDirectoryPage(items.map((item) => item.id), wire.nextAfter, after);
  if (nextAfter && items.length !== 100) throw new Error("INVALID_IAM_RESPONSE");
  return { accountId, items, nextAfter };
}

function parseAccessObservationCoverage(value: unknown, observedAt: string): AccessObservationCoverage[] {
  if (!Array.isArray(value) || value.length !== accessObservationSources.length) throw new Error("INVALID_IAM_RESPONSE");
  return value.map((entry, index) => {
    const wire = accountRecord(entry);
    exactKeys(wire, ["source", "state"], ["observedFrom", "observedThrough", "reason"]);
    const source = accessObservationSources[index]!;
    if (wire.source !== source) throw new Error("INVALID_IAM_RESPONSE");
    if (wire.state === "NOT_INCLUDED") {
      if (wire.observedFrom !== undefined || wire.observedThrough !== undefined || wire.reason !== "SOURCE_NOT_IMPLEMENTED") {
        throw new Error("INVALID_IAM_RESPONSE");
      }
      return { source, state: "NOT_INCLUDED", observedFrom: null, observedThrough: null, reason: "SOURCE_NOT_IMPLEMENTED" };
    }
    const observedFrom = accountTimestamp(wire.observedFrom);
    const observedThrough = accountTimestamp(wire.observedThrough);
    if (timestampOrder(observedThrough) < timestampOrder(observedFrom) || timestampOrder(observedThrough) > timestampOrder(observedAt)) {
      throw new Error("INVALID_IAM_RESPONSE");
    }
    if (wire.state === "COMPLETE") {
      if (wire.reason !== undefined) throw new Error("INVALID_IAM_RESPONSE");
      return { source, state: "COMPLETE", observedFrom, observedThrough, reason: null };
    }
    if (wire.state !== "INSUFFICIENT_COVERAGE" ||
      !["OBSERVATION_WINDOW_INCOMPLETE", "HISTORICAL_PROVENANCE_UNKNOWN", "RESTORE_GAP", "SOURCE_NOT_READY"].includes(String(wire.reason))) {
      throw new Error("INVALID_IAM_RESPONSE");
    }
    return {
      source,
      state: "INSUFFICIENT_COVERAGE",
      observedFrom,
      observedThrough,
      reason: wire.reason as "OBSERVATION_WINDOW_INCOMPLETE" | "HISTORICAL_PROVENANCE_UNKNOWN" | "RESTORE_GAP" | "SOURCE_NOT_READY"
    };
  });
}

function parseAccessFinding(value: unknown, accountId: string, analyzerId: string, findingId?: string): AccessFinding {
  const wire = accountRecord(value);
  exactKeys(wire, [
    "apiVersion", "kind", "id", "accountId", "analyzerId", "analyzerRevision", "type", "status", "target",
    "targetResourceVersion", "conditionGeneration", "activityRevision", "recoveryEpoch", "windowStartedAt", "observedAt",
    "resourceVersion", "createdAt", "updatedAt"
  ], ["recoveryCommandId", "recoveryCompletedAt", "lastActivityAt", "resolvedAt", "resolutionReason"]);
  requireAccountKind(wire, "AccessFinding");
  if (wire.type !== "UNUSED_PASSWORD" && wire.type !== "UNUSED_ACCESS_KEY" && wire.type !== "UNUSED_ROLE" ||
      wire.status !== "ACTIVE" && wire.status !== "ARCHIVED" && wire.status !== "RESOLVED") throw new Error("INVALID_IAM_RESPONSE");
  const findingType = wire.type;
  const findingStatus = wire.status as AccessFinding["status"];
  const id = accountIdentifier(wire.id);
  const owner = accountIdentifier(wire.accountId);
  const analyzer = accountIdentifier(wire.analyzerId);
  if (owner !== accountId || analyzer !== analyzerId || findingId !== undefined && id !== findingId) throw new Error("INVALID_IAM_RESPONSE");
  const targetWire = accountRecord(wire.target);
  exactKeys(targetWire, ["kind", "id"]);
  const expectedTargetKind = findingType === "UNUSED_PASSWORD" ? "USER" : findingType === "UNUSED_ACCESS_KEY" ? "ACCESS_KEY" : "ROLE";
  if (targetWire.kind !== expectedTargetKind) throw new Error("INVALID_IAM_RESPONSE");
  const target = { kind: expectedTargetKind, id: accountIdentifier(targetWire.id) };
  const windowStartedAt = accountTimestamp(wire.windowStartedAt);
  const observedAt = accountTimestamp(wire.observedAt);
  const createdAt = accountTimestamp(wire.createdAt);
  const updatedAt = accountTimestamp(wire.updatedAt);
  if (timestampOrder(observedAt) <= timestampOrder(windowStartedAt) || timestampOrder(createdAt) > timestampOrder(observedAt) ||
      timestampOrder(createdAt) > timestampOrder(updatedAt)) throw new Error("INVALID_IAM_RESPONSE");
  const lastActivityAt = wire.lastActivityAt === undefined ? null : accountTimestamp(wire.lastActivityAt);
  if (lastActivityAt && timestampOrder(lastActivityAt) >= timestampOrder(windowStartedAt)) throw new Error("INVALID_IAM_RESPONSE");
  const recoveryEpoch = accountRevisionOrZero(wire.recoveryEpoch);
  const recoveryCommandId = wire.recoveryCommandId === undefined ? null : accountIdentifier(wire.recoveryCommandId);
  const recoveryCompletedAt = wire.recoveryCompletedAt === undefined ? null : accountTimestamp(wire.recoveryCompletedAt);
  if (recoveryEpoch === 0 ? recoveryCommandId !== null || recoveryCompletedAt !== null
    : recoveryCommandId === null || recoveryCompletedAt === null || timestampOrder(windowStartedAt) < timestampOrder(recoveryCompletedAt)) {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  const resolvedAt = wire.resolvedAt === undefined ? null : accountTimestamp(wire.resolvedAt);
  const resolutionReasonWire = wire.resolutionReason;
  let resolutionReason: AccessFinding["resolutionReason"] = null;
  if (findingStatus === "RESOLVED") {
    if (!resolvedAt || timestampOrder(resolvedAt) < timestampOrder(createdAt) || timestampOrder(resolvedAt) !== timestampOrder(updatedAt) ||
        timestampOrder(observedAt) !== timestampOrder(updatedAt) ||
        resolutionReasonWire !== "CONDITION_CLEARED" && resolutionReasonWire !== "AUTOMATIC_DISPOSITION") throw new Error("INVALID_IAM_RESPONSE");
    resolutionReason = resolutionReasonWire;
  } else if (resolvedAt || resolutionReasonWire !== undefined) throw new Error("INVALID_IAM_RESPONSE");
  const common = {
    id,
    accountId: owner,
    analyzerId: analyzer,
    analyzerRevision: accountVersion(wire.analyzerRevision),
    status: findingStatus,
    targetResourceVersion: accountVersion(wire.targetResourceVersion),
    conditionGeneration: accountVersion(wire.conditionGeneration),
    activityRevision: accountVersion(wire.activityRevision),
    recoveryEpoch,
    recoveryCommandId,
    recoveryCompletedAt,
    windowStartedAt,
    observedAt,
    lastActivityAt,
    resourceVersion: accountVersion(wire.resourceVersion),
    createdAt,
    updatedAt,
    resolvedAt,
    resolutionReason
  };
  if (findingType === "UNUSED_PASSWORD") return { ...common, type: "UNUSED_PASSWORD", target: target as { kind: "USER"; id: string } };
  if (findingType === "UNUSED_ACCESS_KEY") return { ...common, type: "UNUSED_ACCESS_KEY", target: target as { kind: "ACCESS_KEY"; id: string } };
  return { ...common, type: "UNUSED_ROLE", target: target as { kind: "ROLE"; id: string } };
}

function parseAccessFindingAccess(value: unknown, accountId: string, analyzerId: string, findingId: string): AccessFindingAccess {
  const wire = accountRecord(value);
  exactKeys(wire, ["apiVersion", "kind", "finding", "capabilities"]);
  requireAccountKind(wire, "AccessFindingDetail");
  const finding = parseAccessFinding(wire.finding, accountId, analyzerId, findingId);
  const resource = { kind: "ACCESS_FINDING" as const, id: finding.id };
  return { finding, capabilities: parseCapabilities(wire.capabilities, [
    { action: "iam.access-finding.archive", resource },
    { action: "iam.access-finding.unarchive", resource }
  ]) };
}

function parseAccessFindingDirectory(value: unknown, accountId: string, analyzerId: string, status: AccessFindingStatusFilter, after?: string): AccessFindingDirectory {
  const wire = accountRecord(value);
  exactKeys(wire, ["apiVersion", "kind", "accountId", "analyzerId", "observedAt", "coverage", "items"], ["nextAfter"]);
  requireAccountKind(wire, "AccessFindingList");
  if (accountIdentifier(wire.accountId) !== accountId || accountIdentifier(wire.analyzerId) !== analyzerId || !Array.isArray(wire.items) || wire.items.length > 100) {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  const observedAt = accountTimestamp(wire.observedAt);
  const coverage = parseAccessObservationCoverage(wire.coverage, observedAt);
  const items = wire.items.map((item) => parseAccessFinding(item, accountId, analyzerId));
  if (items.some((item) => timestampOrder(item.observedAt) > timestampOrder(observedAt) || status !== "ALL" && item.status !== status)) {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  const nextAfter = orderedDirectoryPage(items.map((item) => item.id), wire.nextAfter, after);
  if (nextAfter && items.length !== 100) throw new Error("INVALID_IAM_RESPONSE");
  return { accountId, analyzerId, observedAt, coverage, items, nextAfter };
}

function securityMailAddress(value: unknown): string {
  if (typeof value !== "string" || value.length > 254) throw new Error("INVALID_IAM_RESPONSE");
  const separator = value.indexOf("@");
  if (separator <= 0 || separator !== value.lastIndexOf("@")) throw new Error("INVALID_IAM_RESPONSE");
  const local = value.slice(0, separator);
  const domain = value.slice(separator + 1);
  if (local.length > 64 || local.startsWith(".") || local.endsWith(".") || local.includes("..") ||
      !/^[A-Za-z0-9.!#$%&'*+\-/=?^_`{|}~]+$/.test(local) || domain !== domain.toLowerCase() ||
      domain.length > 253 || !domain.includes(".") || domain.split(".").some((label) =>
        !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))) throw new Error("INVALID_IAM_RESPONSE");
  return value;
}

function parseNotificationContact(value: unknown): NotificationContact {
  const wire = accountRecord(value);
  requireAccountKind(wire, "NotificationContact");
  const accountId = accountIdentifier(wire.accountId);
  const userId = accountIdentifier(wire.userId);
  if (wire.state === "NONE") {
    exactKeys(wire, ["apiVersion", "kind", "accountId", "userId", "state", "resourceVersion"], ["pendingVerificationId"]);
    if (wire.resourceVersion !== 0) throw new Error("INVALID_IAM_RESPONSE");
    return {
      accountId,
      userId,
      state: "NONE",
      resourceVersion: 0,
      pendingVerificationId: wire.pendingVerificationId === undefined ? null : accountIdentifier(wire.pendingVerificationId)
    };
  }
  if (wire.state !== "VERIFIED") throw new Error("INVALID_IAM_RESPONSE");
  exactKeys(wire, ["apiVersion", "kind", "accountId", "userId", "state", "resourceVersion", "email", "verifiedAt"], ["pendingVerificationId"]);
  return {
    accountId,
    userId,
    state: "VERIFIED",
    resourceVersion: accountVersion(wire.resourceVersion),
    email: securityMailAddress(wire.email),
    verifiedAt: accountTimestamp(wire.verifiedAt),
    pendingVerificationId: wire.pendingVerificationId === undefined ? null : accountIdentifier(wire.pendingVerificationId)
  };
}

function parseNotificationDelivery(value: unknown, issuedAt: string): NotificationDeliveryObservation {
  const wire = accountRecord(value);
  exactKeys(wire, ["state", "attempts", "updatedAt"], ["lastOutcome", "lastSmtpCode"]);
  const states = new Set(["PENDING", "IN_FLIGHT", "RETRY_WAIT", "ACCEPTED", "FAILED", "EXPIRED"]);
  const outcomes = new Set(["ACCEPTED", "REJECTED", "UNKNOWN", "UNAVAILABLE"]);
  if (typeof wire.state !== "string" || !states.has(wire.state) || typeof wire.attempts !== "number" ||
      !Number.isInteger(wire.attempts) || wire.attempts < 0 || wire.attempts > 5) throw new Error("INVALID_IAM_RESPONSE");
  const attempts = wire.attempts;
  const lastOutcome = wire.lastOutcome === undefined ? null : wire.lastOutcome;
  const lastSmtpCode = wire.lastSmtpCode === undefined ? null : wire.lastSmtpCode;
  if (lastOutcome !== null && (typeof lastOutcome !== "string" || !outcomes.has(lastOutcome)) ||
      lastSmtpCode !== null && (typeof lastSmtpCode !== "number" || !Number.isInteger(lastSmtpCode) || lastSmtpCode < 1 || lastSmtpCode > 599)) {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  if (wire.state === "PENDING" && (attempts !== 0 || lastOutcome !== null) ||
      wire.state !== "PENDING" && wire.state !== "EXPIRED" && attempts === 0 ||
      wire.state === "IN_FLIGHT" && (attempts === 1 ? lastOutcome !== null : lastOutcome === null) ||
      wire.state === "RETRY_WAIT" && attempts >= 5 || wire.state === "EXPIRED" && attempts >= 5 ||
      lastOutcome === null && (lastSmtpCode !== null || attempts > 1 || wire.state === "EXPIRED" && attempts !== 0 || wire.state === "RETRY_WAIT" || wire.state === "ACCEPTED" || wire.state === "FAILED") ||
      lastOutcome === "ACCEPTED" && (wire.state !== "ACCEPTED" || lastSmtpCode !== 250) ||
      lastOutcome === "REJECTED" && (lastSmtpCode === null || lastSmtpCode < 400 || wire.state === "ACCEPTED" ||
        lastSmtpCode >= 500 && wire.state !== "FAILED" || lastSmtpCode < 500 && wire.state === "FAILED" && attempts !== 5) ||
      (lastOutcome === "UNKNOWN" || lastOutcome === "UNAVAILABLE") && (lastSmtpCode !== null || wire.state === "ACCEPTED" || wire.state === "FAILED" && attempts !== 5)) {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  const updatedAt = accountTimestamp(wire.updatedAt);
  if (timestampOrder(updatedAt) < timestampOrder(issuedAt)) throw new Error("INVALID_IAM_RESPONSE");
  return { state: wire.state as NotificationDeliveryObservation["state"], attempts, lastOutcome: lastOutcome as NotificationDeliveryObservation["lastOutcome"], lastSmtpCode, updatedAt };
}

function parseNotificationVerification(value: unknown): NotificationContactVerification;
function parseNotificationVerification(value: unknown, expected: "CHALLENGE_FIRST_ADDRESS"): NotificationContactVerification;
function parseNotificationVerification(value: unknown, expected: NotificationContactReplacementIntent & { requestId: string }): NotificationContactReplacementVerification;
function parseNotificationVerification(value: unknown, expected?: "CHALLENGE_FIRST_ADDRESS" | (NotificationContactReplacementIntent & { requestId: string })): NotificationContactVerification | NotificationContactReplacementVerification {
  const wire = accountRecord(value);
  exactKeys(wire, ["apiVersion", "kind", "id", "accountId", "userId", "requestId", "purpose", "expectedResourceVersion", "email", "state", "issuedAt", "expiresAt", "delivery"], ["completedAt"]);
  requireAccountKind(wire, "NotificationContactVerification");
  const requestId = accountIdentifier(wire.requestId);
  const email = securityMailAddress(wire.email);
  const challengeScoped = expected === "CHALLENGE_FIRST_ADDRESS";
  let replacement: { purpose: "REPLACEMENT"; expectedResourceVersion: number } | undefined;
  if ((!expected || challengeScoped) && (wire.purpose !== "FIRST_ADDRESS" || wire.expectedResourceVersion !== 0)) throw new Error("INVALID_IAM_RESPONSE");
  if (expected && !challengeScoped) {
    const expectedResourceVersion = accountVersion(wire.expectedResourceVersion);
    if (expectedResourceVersion > 9_007_199_254_740_990 || wire.purpose !== "REPLACEMENT" ||
        expectedResourceVersion !== expected.expectedResourceVersion || requestId !== expected.requestId || email !== expected.email) {
      throw new Error("INVALID_IAM_RESPONSE");
    }
    replacement = { purpose: "REPLACEMENT", expectedResourceVersion };
  }
  if (wire.state !== "PENDING" && wire.state !== "VERIFIED" && wire.state !== "CANCELLED" && wire.state !== "EXPIRED") throw new Error("INVALID_IAM_RESPONSE");
  const issuedAt = accountTimestamp(wire.issuedAt);
  const expiresAt = accountTimestamp(wire.expiresAt);
  const lifetimeMicros = timestampMicros(expiresAt) - timestampMicros(issuedAt);
  const maximumLifetimeMicros = 10n * 60n * 1_000_000n;
  if (challengeScoped ? lifetimeMicros <= 0n || lifetimeMicros > maximumLifetimeMicros : lifetimeMicros !== maximumLifetimeMicros) {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  const completedAt = wire.completedAt === undefined ? null : accountTimestamp(wire.completedAt);
  if (wire.state === "PENDING") {
    if (completedAt !== null) throw new Error("INVALID_IAM_RESPONSE");
  } else if (completedAt === null || timestampOrder(completedAt) < timestampOrder(issuedAt) ||
      wire.state === "VERIFIED" && timestampOrder(completedAt) >= timestampOrder(expiresAt) ||
      wire.state === "EXPIRED" && timestampOrder(completedAt) !== timestampOrder(expiresAt)) throw new Error("INVALID_IAM_RESPONSE");
  return {
    id: accountIdentifier(wire.id),
    accountId: accountIdentifier(wire.accountId),
    userId: accountIdentifier(wire.userId),
    requestId,
    email,
    ...replacement,
    state: wire.state,
    issuedAt,
    expiresAt,
    completedAt,
    delivery: parseNotificationDelivery(wire.delivery, issuedAt)
  };
}

function parseAuthenticatorState(value: unknown): AuthenticatorState {
  const wire = accountRecord(value);
  requireAccountKind(wire, "AuthenticatorState");
  if (wire.enrollmentState === "NEVER_BOUND") {
    exactKeys(wire, ["apiVersion", "kind", "enrollmentState", "factorRevision"]);
    if (wire.factorRevision !== 1) throw new Error("INVALID_IAM_RESPONSE");
    return { enrollmentState: "NEVER_BOUND", factorRevision: 1, factorId: null };
  }
  if (wire.enrollmentState === "REMOVED") {
    exactKeys(wire, ["apiVersion", "kind", "enrollmentState", "factorRevision"]);
    const factorRevision = accountVersion(wire.factorRevision);
    if (factorRevision < 3) throw new Error("INVALID_IAM_RESPONSE");
    return { enrollmentState: "REMOVED", factorRevision, factorId: null };
  }
  if (wire.enrollmentState === "BOUND") {
    exactKeys(wire, ["apiVersion", "kind", "enrollmentState", "factorRevision", "factorId"]);
    const factorRevision = accountVersion(wire.factorRevision);
    if (factorRevision <= 1) throw new Error("INVALID_IAM_RESPONSE");
    return { enrollmentState: "BOUND", factorRevision, factorId: accountIdentifier(wire.factorId) };
  }
  if (wire.enrollmentState !== "RECOVERY_REQUIRED") throw new Error("INVALID_IAM_RESPONSE");
  exactKeys(wire, ["apiVersion", "kind", "enrollmentState", "factorRevision"], ["factorId"]);
  return {
    enrollmentState: "RECOVERY_REQUIRED",
    factorRevision: accountVersion(wire.factorRevision),
    factorId: wire.factorId === undefined ? null : accountIdentifier(wire.factorId)
  };
}

function parseTOTPEnrollment(value: unknown, expectedPurpose: "INITIAL" | "CHALLENGE_INITIAL" | "REPLACEMENT" = "INITIAL"): TOTPEnrollment {
  const wire = accountRecord(value);
  exactKeys(wire, ["apiVersion", "kind", "id", "requestId", "purpose", "factorRevision", "state", "createdAt", "expiresAt"], ["completedAt"]);
  requireAccountKind(wire, "TOTPEnrollment");
  if (wire.state !== "PENDING" && wire.state !== "CONFIRMED" && wire.state !== "CANCELLED" && wire.state !== "EXPIRED") throw new Error("INVALID_IAM_RESPONSE");
  const createdAt = accountTimestamp(wire.createdAt);
  const expiresAt = accountTimestamp(wire.expiresAt);
  const lifetime = timestampMicros(expiresAt) - timestampMicros(createdAt);
  const factorRevision = accountVersion(wire.factorRevision);
  if (factorRevision > 9_007_199_254_740_990 ||
      wire.purpose !== (expectedPurpose === "REPLACEMENT" ? "REPLACEMENT" : "INITIAL") ||
      expectedPurpose === "INITIAL" && lifetime !== 5n * 60n * 1_000_000n ||
      expectedPurpose === "CHALLENGE_INITIAL" && (factorRevision === 2 || lifetime <= 0n || lifetime > 5n * 60n * 1_000_000n) ||
      expectedPurpose === "REPLACEMENT" && (factorRevision < 2 || lifetime <= 0n || lifetime > 120n * 1_000_000n)) throw new Error("INVALID_IAM_RESPONSE");
  const completedAt = wire.completedAt === undefined ? null : accountTimestamp(wire.completedAt);
  if (wire.state === "PENDING") {
    if (completedAt !== null) throw new Error("INVALID_IAM_RESPONSE");
  } else if (completedAt === null || timestampOrder(completedAt) < timestampOrder(createdAt) ||
      wire.state === "CONFIRMED" && timestampOrder(completedAt) >= timestampOrder(expiresAt)) throw new Error("INVALID_IAM_RESPONSE");
  return {
    id: accountIdentifier(wire.id),
    requestId: accountIdentifier(wire.requestId),
    purpose: expectedPurpose === "REPLACEMENT" ? "REPLACEMENT" : "INITIAL",
    factorRevision,
    state: wire.state,
    createdAt,
    expiresAt,
    completedAt
  };
}

function parseTOTPEnrollmentStart(value: unknown, expectedPurpose: "INITIAL" | "CHALLENGE_INITIAL" | "REPLACEMENT" = "INITIAL"): TOTPEnrollmentStart {
  const wire = accountRecord(value);
  if (wire.outcome === "APPLIED") {
    exactKeys(wire, ["outcome", "enrollment", "provisioning"]);
    const enrollment = parseTOTPEnrollment(wire.enrollment, expectedPurpose);
    const provisioning = accountRecord(wire.provisioning);
    exactKeys(provisioning, ["seed", "uri"]);
    if (enrollment.state !== "PENDING" || typeof provisioning.seed !== "string" || !provisioning.seed || provisioning.seed.length > 16384 ||
        typeof provisioning.uri !== "string" || !provisioning.uri || provisioning.uri.length > 16384) throw new Error("INVALID_IAM_RESPONSE");
    return { outcome: "APPLIED", enrollment, provisioning: { seed: provisioning.seed, uri: provisioning.uri } };
  }
  if (wire.outcome !== "EQUAL_REPLAY") throw new Error("INVALID_IAM_RESPONSE");
  exactKeys(wire, ["outcome", "enrollment"]);
  return { outcome: "EQUAL_REPLAY", enrollment: parseTOTPEnrollment(wire.enrollment, expectedPurpose) };
}

function parseTOTPEnrollmentConfirmation(value: unknown, enrollmentId: string, expectedPurpose: "INITIAL" | "CHALLENGE_INITIAL" | "REPLACEMENT" = "INITIAL"): TOTPEnrollmentConfirmation {
  const wire = accountRecord(value);
  exactKeys(wire, ["enrollment", "nextStep", "recoveryCodes"]);
  const enrollment = parseTOTPEnrollment(wire.enrollment, expectedPurpose);
  if (enrollment.id !== enrollmentId || enrollment.state !== "CONFIRMED" || wire.nextStep !== "REAUTHENTICATE" ||
      !Array.isArray(wire.recoveryCodes) || wire.recoveryCodes.length !== 10 ||
      wire.recoveryCodes.some((code) => typeof code !== "string" || !code || code.length > 16384) ||
      new Set(wire.recoveryCodes).size !== wire.recoveryCodes.length) throw new Error("INVALID_IAM_RESPONSE");
  return { enrollment, nextStep: "REAUTHENTICATE", recoveryCodes: wire.recoveryCodes as string[] };
}

function boundedFactorRevision(value: unknown): number {
  const revision = accountVersion(value);
  if (revision <= 1 || revision > 9_007_199_254_740_990) throw new Error("INVALID_IAM_RESPONSE");
  return revision;
}

function parseSecuritySettingsIntent(value: unknown): SecuritySettingsUpdateIntent {
  const wire = accountRecord(value);
  exactKeys(wire, ["expectedResourceVersion", "mfa", "password", "session", "accessKeyNetwork"]);
  const mfa = accountRecord(wire.mfa);
  exactKeys(mfa, ["requiredForUsers"]);
  const expectedResourceVersion = accountVersion(wire.expectedResourceVersion);
  if (expectedResourceVersion >= Number.MAX_SAFE_INTEGER || typeof mfa.requiredForUsers !== "boolean") throw new Error("INVALID_IAM_RESPONSE");
  return { expectedResourceVersion, mfa: { requiredForUsers: mfa.requiredForUsers },
    password: parseAccountPasswordSettings(wire.password), session: parseAccountSessionSettings(wire.session),
    accessKeyNetwork: parseAccessKeyNetworkRestrictions(wire.accessKeyNetwork) };
}

function accountPasswordSettingsEqual(actual: AccountPasswordSettings, expected: AccountPasswordSettings): boolean {
  return actual.minimumLength === expected.minimumLength &&
    actual.requireLowercase === expected.requireLowercase &&
    actual.requireUppercase === expected.requireUppercase &&
    actual.requireDigit === expected.requireDigit &&
    actual.requireSymbol === expected.requireSymbol &&
    actual.historyCount === expected.historyCount &&
    actual.maxAgeDays === expected.maxAgeDays &&
    actual.expiryMode === expected.expiryMode;
}

function sameSecuritySettingsIntent(actual: SecuritySettingsUpdateIntent, expected: SecuritySettingsUpdateIntent): boolean {
  return actual.expectedResourceVersion === expected.expectedResourceVersion && actual.mfa.requiredForUsers === expected.mfa.requiredForUsers &&
    accountPasswordSettingsEqual(actual.password, expected.password) && actual.session.idleTimeoutMinutes === expected.session.idleTimeoutMinutes &&
    accessKeyNetworkRestrictionsEqual(actual.accessKeyNetwork, expected.accessKeyNetwork);
}

function parseSecurityStepUp(
  value: unknown,
  operation: SecurityStepUp["operation"],
  expectedIntent?: SecuritySettingsUpdateIntent,
  expectedNotificationContact?: NotificationContactReplacementIntent
): SecurityStepUp {
  const wire = accountRecord(value);
  exactKeys(wire, ["apiVersion", "kind", "id", "requestId", "operation", "expectedFactorRevision", ...(operation === "SECURITY_SETTINGS_UPDATE" ? ["securitySettings"] : []), ...(operation === "NOTIFICATION_CONTACT_REPLACE" ? ["notificationContact"] : []), "state", "createdAt", "expiresAt"], ["provedAt", "consumedAt"]);
  requireAccountKind(wire, "StepUp");
  if (wire.operation !== operation ||
      (operation === "SECURITY_SETTINGS_UPDATE") !== Boolean(expectedIntent) ||
      (operation === "NOTIFICATION_CONTACT_REPLACE") !== Boolean(expectedNotificationContact) ||
      wire.state !== "PENDING" && wire.state !== "PROVED" && wire.state !== "CONSUMED" && wire.state !== "EXPIRED") {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  const securitySettings = operation === "SECURITY_SETTINGS_UPDATE" ? parseSecuritySettingsIntent(wire.securitySettings) : undefined;
  if (securitySettings && expectedIntent && !sameSecuritySettingsIntent(securitySettings, expectedIntent)) throw new Error("INVALID_IAM_RESPONSE");
  let notificationContact: NotificationContactReplacementIntent | undefined;
  if (operation === "NOTIFICATION_CONTACT_REPLACE") {
    const intent = accountRecord(wire.notificationContact);
    exactKeys(intent, ["expectedResourceVersion", "email"]);
    const expectedResourceVersion = accountVersion(intent.expectedResourceVersion);
    if (expectedResourceVersion > 9_007_199_254_740_990) throw new Error("INVALID_IAM_RESPONSE");
    notificationContact = { expectedResourceVersion, email: securityMailAddress(intent.email) };
    if (!expectedNotificationContact || notificationContact.expectedResourceVersion !== expectedNotificationContact.expectedResourceVersion ||
        notificationContact.email !== expectedNotificationContact.email) throw new Error("INVALID_IAM_RESPONSE");
  }
  const createdAt = accountTimestamp(wire.createdAt);
  const expiresAt = accountTimestamp(wire.expiresAt);
  if (timestampMicros(expiresAt) - timestampMicros(createdAt) !== 120n * 1_000_000n) throw new Error("INVALID_IAM_RESPONSE");
  const provedAt = wire.provedAt === undefined ? null : accountTimestamp(wire.provedAt);
  const consumedAt = wire.consumedAt === undefined ? null : accountTimestamp(wire.consumedAt);
  if (provedAt !== null && (timestampOrder(provedAt) < timestampOrder(createdAt) || timestampOrder(provedAt) >= timestampOrder(expiresAt)) ||
      consumedAt !== null && (provedAt === null || timestampOrder(consumedAt) < timestampOrder(provedAt) || timestampOrder(consumedAt) >= timestampOrder(expiresAt)) ||
      wire.state === "PENDING" && (provedAt !== null || consumedAt !== null) ||
      wire.state === "PROVED" && (provedAt === null || consumedAt !== null) ||
      wire.state === "CONSUMED" && (provedAt === null || consumedAt === null) ||
      wire.state === "EXPIRED" && consumedAt !== null) {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  return {
    id: accountIdentifier(wire.id),
    requestId: accountIdentifier(wire.requestId),
    operation,
    expectedFactorRevision: boundedFactorRevision(wire.expectedFactorRevision),
    ...(securitySettings ? { securitySettings } : {}),
    ...(notificationContact ? { notificationContact } : {}),
    state: wire.state,
    createdAt,
    expiresAt,
    provedAt,
    consumedAt
  };
}

function parseRecoveryCodeRegeneration(value: unknown): RecoveryCodeRegeneration {
  const wire = accountRecord(value);
  exactKeys(wire, ["apiVersion", "kind", "id", "requestId", "factorId", "factorRevision", "createdAt"]);
  requireAccountKind(wire, "RecoveryCodeRegeneration");
  return {
    id: accountIdentifier(wire.id),
    requestId: accountIdentifier(wire.requestId),
    factorId: accountIdentifier(wire.factorId),
    factorRevision: boundedFactorRevision(wire.factorRevision),
    createdAt: accountTimestamp(wire.createdAt)
  };
}

function parseAuthenticatorRemoval(value: unknown, requestId: string): AuthenticatorRemoval {
  const wire = accountRecord(value);
  exactKeys(wire, ["apiVersion", "kind", "id", "requestId", "factorId", "factorRevision", "removedAt"]);
  requireAccountKind(wire, "AuthenticatorRemoval");
  const factorRevision = accountVersion(wire.factorRevision);
  if (wire.requestId !== requestId || factorRevision < 3) throw new Error("INVALID_IAM_RESPONSE");
  return { id: accountIdentifier(wire.id), requestId, factorId: accountIdentifier(wire.factorId),
    factorRevision, removedAt: accountTimestamp(wire.removedAt) };
}

function parseTOTPRemovalResponse(value: unknown, requestId: string, expectedFactorRevision: number): TOTPRemovalResponse {
  const wire = accountRecord(value);
  if (wire.outcome !== "APPLIED" && wire.outcome !== "EQUAL_REPLAY") throw new Error("INVALID_IAM_RESPONSE");
  exactKeys(wire, ["outcome", "removal", ...(wire.outcome === "APPLIED" ? ["nextStep"] : [])]);
  const removal = parseAuthenticatorRemoval(wire.removal, requestId);
  if (removal.factorRevision !== expectedFactorRevision + 1 || wire.outcome === "APPLIED" && wire.nextStep !== "REAUTHENTICATE") {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  return wire.outcome === "APPLIED" ? { outcome: "APPLIED", removal, nextStep: "REAUTHENTICATE" } : { outcome: "EQUAL_REPLAY", removal };
}

function parseRecoveryCodeRegenerationResponse(value: unknown): RecoveryCodeRegenerationResponse {
  const wire = accountRecord(value);
  if (wire.outcome === "APPLIED") {
    exactKeys(wire, ["outcome", "regeneration", "recoveryCodes"]);
    if (!Array.isArray(wire.recoveryCodes) || wire.recoveryCodes.length !== 10 ||
        wire.recoveryCodes.some((code) => typeof code !== "string" || !code || code.length > 16384) ||
        new Set(wire.recoveryCodes).size !== wire.recoveryCodes.length) throw new Error("INVALID_IAM_RESPONSE");
    return {
      outcome: "APPLIED",
      regeneration: parseRecoveryCodeRegeneration(wire.regeneration),
      recoveryCodes: wire.recoveryCodes as string[]
    };
  }
  if (wire.outcome !== "EQUAL_REPLAY") throw new Error("INVALID_IAM_RESPONSE");
  exactKeys(wire, ["outcome", "regeneration"]);
  return { outcome: "EQUAL_REPLAY", regeneration: parseRecoveryCodeRegeneration(wire.regeneration) };
}

function parseGroupAccess(value: unknown, accountId: string): GroupAccess {
  const wire = accountRecord(value);
  exactKeys(wire, ["group", "policyAttachments", "capabilities"]);
  const group = parseGroup(wire.group);
  if (group.accountId !== accountId || !Array.isArray(wire.policyAttachments) || wire.policyAttachments.length > 256) {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  const policyAttachments = wire.policyAttachments.map(parseGroupPolicyAttachment);
  if (policyAttachments.some((attachment) => attachment.accountId !== accountId || attachment.target.id !== group.id) ||
      new Set(policyAttachments.map((attachment) => attachment.id)).size !== policyAttachments.length ||
      new Set(policyAttachments.map((attachment) => attachment.policyId)).size !== policyAttachments.length) {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  const resource = { kind: "GROUP" as const, id: group.id };
  const capabilities = parseCapabilities(wire.capabilities, [
    { action: "iam.group.read", resource },
    { action: "iam.group.update", resource },
    { action: "iam.group.delete", resource },
    { action: "iam.group-membership.list", resource },
    { action: "iam.group-membership.create", resource },
    { action: "iam.group-policy-attachment.create", resource },
    ...policyAttachments.map((attachment) => ({
      action: "iam.group-policy-attachment.revoke" as const,
      resource: { kind: "POLICY_ATTACHMENT" as const, id: attachment.id }
    }))
  ]);
  return { group, policyAttachments, capabilities };
}

const roleCapabilityActions = new Set<RoleCapabilityAction>([
  "iam.role.read", "iam.role.update", "iam.role.set-status", "iam.role.delete", "iam.role-trust.set",
  "iam.role-policy-attachment.create", "iam.role-policy-attachment.revoke",
  "iam.role.permission-boundary.set", "iam.role.permission-boundary.remove", "iam.role-session.list",
  "iam.role-session.read", "iam.role-session.revoke", "iam.role.assume"
]);

function roleCapabilityResourceKind(action: RoleCapabilityAction): RoleCapability["resource"]["kind"] {
  if (action === "iam.role-policy-attachment.revoke") return "POLICY_ATTACHMENT";
  if (action === "iam.role-session.read" || action === "iam.role-session.revoke") return "ROLE_SESSION";
  return "ROLE";
}

function parseRoleCapability(value: unknown): RoleCapability {
  const wire = accountRecord(value);
  exactKeys(wire, ["action", "resource", "available"], ["restrictionReason"]);
  if (typeof wire.action !== "string" || !roleCapabilityActions.has(wire.action as RoleCapabilityAction) || typeof wire.available !== "boolean") {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  const action = wire.action as RoleCapabilityAction;
  const resource = accountRecord(wire.resource);
  exactKeys(resource, ["kind", "id"]);
  const reason = wire.restrictionReason;
  if (resource.kind !== roleCapabilityResourceKind(action) || typeof resource.id !== "string" || !resource.id.length ||
      (wire.available && reason !== undefined) ||
      (!wire.available && (typeof reason !== "string" || !capabilityRestrictions.has(reason as CapabilityRestriction)))) {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  return {
    action,
    resource: { kind: resource.kind as RoleCapability["resource"]["kind"], id: accountIdentifier(resource.id) },
    available: wire.available,
    restrictionReason: wire.available ? null : reason as CapabilityRestriction
  };
}

function roleCapabilityKey(value: Pick<RoleCapability, "action" | "resource">): string {
  return `${value.action}\u0000${value.resource.kind}\u0000${value.resource.id}`;
}

function parseRoleCapabilities(value: unknown, expected: Array<Pick<RoleCapability, "action" | "resource">>): RoleCapability[] {
  if (!Array.isArray(value) || value.length !== expected.length) throw new Error("INVALID_IAM_RESPONSE");
  const capabilities = value.map(parseRoleCapability);
  const actual = new Set(capabilities.map(roleCapabilityKey));
  if (actual.size !== capabilities.length || expected.some((item) => !actual.has(roleCapabilityKey(item)))) {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  return capabilities;
}

function parseRoleTag(value: unknown): { key: string; value: string } {
  const wire = accountRecord(value);
  exactKeys(wire, ["key", "value"]);
  return { key: groupText(wire.key, 1, 64), value: groupText(wire.value, 0, 256) };
}

function parseRoleWithManagement<M extends "CUSTOMER" | "SERVICE_LINKED">(value: unknown, management: M): Omit<Role, "management"> & { management: M } {
  const wire = accountRecord(value);
  exactKeys(wire, [
    "apiVersion", "kind", "id", "accountId", "name", "description", "tags", "management", "status",
    "maxSessionDurationSeconds", "resourceVersion", "currentTrustVersionId", "createdAt", "updatedAt"
  ]);
  requireAccountKind(wire, "Role");
  if (wire.management !== management || (wire.status !== "ACTIVE" && wire.status !== "DISABLED") ||
      !Array.isArray(wire.tags) || wire.tags.length > 50 || typeof wire.maxSessionDurationSeconds !== "number" ||
      !Number.isSafeInteger(wire.maxSessionDurationSeconds) || wire.maxSessionDurationSeconds < 60 || wire.maxSessionDurationSeconds > 43200) {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  const tags = wire.tags.map(parseRoleTag);
  if (new Set(tags.map((tag) => tag.key)).size !== tags.length ||
      tags.reduce((size, tag) => size + tag.key.length + tag.value.length, String(wire.name).length + String(wire.description).length) > 4096) {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  return {
    id: accountIdentifier(wire.id),
    accountId: accountIdentifier(wire.accountId),
    name: groupText(wire.name, 1, 64),
    description: groupText(wire.description, 0, 512),
    tags,
    management,
    status: wire.status,
    maxSessionDurationSeconds: wire.maxSessionDurationSeconds,
    resourceVersion: accountVersion(wire.resourceVersion),
    currentTrustVersionId: accountIdentifier(wire.currentTrustVersionId),
    ...chronologicalTimestamps(wire.createdAt, wire.updatedAt)
  };
}

function parseRole(value: unknown): Role {
  return parseRoleWithManagement(value, "CUSTOMER");
}

function roleCapabilities(roleId: string): Array<Pick<RoleCapability, "action" | "resource">> {
  const resource = { kind: "ROLE" as const, id: roleId };
  return ([
    "iam.role.read", "iam.role.update", "iam.role.set-status", "iam.role.delete", "iam.role-trust.set",
    "iam.role-policy-attachment.create", "iam.role.permission-boundary.set", "iam.role.permission-boundary.remove",
    "iam.role-session.list"
  ] as const).map((action) => ({ action, resource }));
}

function parseRoleListing(value: unknown, accountId: string): RoleListing {
  const wire = accountRecord(value);
  exactKeys(wire, ["role", "capabilities"]);
  const role = parseRole(wire.role);
  if (role.accountId !== accountId) throw new Error("INVALID_IAM_RESPONSE");
  return { role, capabilities: parseRoleCapabilities(wire.capabilities, roleCapabilities(role.id)) };
}

function parseRoleDirectory(value: unknown, accountId: string, after?: string): RoleDirectory {
  const wire = accountRecord(value);
  exactKeys(wire, ["apiVersion", "kind", "accountId", "items"], ["nextAfter"]);
  requireAccountKind(wire, "RoleList");
  if (accountIdentifier(wire.accountId) !== accountId || !Array.isArray(wire.items) || wire.items.length > 100) {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  const items = wire.items.map((item) => parseRoleListing(item, accountId));
  const nextAfter = orderedDirectoryPage(items.map((item) => item.role.id), wire.nextAfter, after);
  if (nextAfter && items.length !== 100) throw new Error("INVALID_IAM_RESPONSE");
  if (new TextEncoder().encode(JSON.stringify(wire)).length > 4 * 1024 * 1024) throw new Error("INVALID_IAM_RESPONSE");
  return { accountId, items, nextAfter };
}

function parseRolePolicyAttachment(value: unknown, accountId: string, roleId: string): RolePolicyAttachment {
  const wire = accountRecord(value);
  exactKeys(wire, ["apiVersion", "kind", "id", "accountId", "target", "policyId", "scope", "resourceVersion", "createdAt", "updatedAt"], ["installationId"]);
  requireAccountKind(wire, "PolicyAttachment");
  const target = accountRecord(wire.target);
  exactKeys(target, ["kind", "id"]);
  if (wire.accountId !== accountId || target.kind !== "ROLE" || target.id !== roleId || wire.scope !== "TENANT" || wire.installationId !== undefined) {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  return {
    id: accountIdentifier(wire.id), accountId, target: { kind: "ROLE", id: roleId },
    policyId: accountIdentifier(wire.policyId), scope: "TENANT", resourceVersion: accountVersion(wire.resourceVersion),
    ...chronologicalTimestamps(wire.createdAt, wire.updatedAt)
  };
}

function parseRoleDeletion(value: unknown, accountId: string, roleId: string, expectedName: string, resourceVersion: number): RoleDeletion {
  const wire = accountRecord(value);
  exactKeys(wire, ["apiVersion", "kind", "id", "accountId", "name", "resourceVersion", "revokedPolicyAttachments", "deletedAt"]);
  requireAccountKind(wire, "RoleDeletion");
  if (typeof wire.revokedPolicyAttachments !== "number" || !Number.isSafeInteger(wire.revokedPolicyAttachments) || wire.revokedPolicyAttachments < 0) {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  const result: RoleDeletion = {
    id: accountIdentifier(wire.id), accountId: accountIdentifier(wire.accountId), name: groupText(wire.name, 1, 64),
    resourceVersion: accountVersion(wire.resourceVersion), revokedPolicyAttachments: wire.revokedPolicyAttachments,
    deletedAt: accountTimestamp(wire.deletedAt)
  };
  if (result.accountId !== accountId || result.id !== roleId || result.name !== expectedName || result.resourceVersion !== resourceVersion + 1) {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  return result;
}

function parseRoleTrustDocument(value: unknown): RoleTrustDocument {
  const wire = accountRecord(value);
  exactKeys(wire, ["languageVersion", "statements"]);
  if (wire.languageVersion !== "1" || !Array.isArray(wire.statements) || wire.statements.length > 8) throw new Error("INVALID_IAM_RESPONSE");
  const statements = wire.statements.map((entry) => {
    const statement = accountRecord(entry);
    exactKeys(statement, ["sid", "effect", "principals"]);
    if ((statement.effect !== "ALLOW" && statement.effect !== "DENY") || !Array.isArray(statement.principals) ||
        !statement.principals.length || statement.principals.length > 32) throw new Error("INVALID_IAM_RESPONSE");
    const principals = statement.principals.map((entry) => {
      const principal = accountRecord(entry);
      exactKeys(principal, ["type", "id"]);
      if (principal.type !== "USER") throw new Error("INVALID_IAM_RESPONSE");
      return { type: "USER" as const, id: accountIdentifier(principal.id) };
    });
    if (new Set(principals.map((principal) => principal.id)).size !== principals.length) throw new Error("INVALID_IAM_RESPONSE");
    return { sid: accountIdentifier(statement.sid), effect: statement.effect as "ALLOW" | "DENY", principals };
  });
  if (new Set(statements.map((statement) => statement.sid)).size !== statements.length ||
      statements.reduce((count, statement) => count + statement.principals.length, 0) > 256) throw new Error("INVALID_IAM_RESPONSE");
  const document = { languageVersion: "1" as const, statements };
  if (new TextEncoder().encode(JSON.stringify(document)).length > 16 * 1024) throw new Error("INVALID_IAM_RESPONSE");
  return document;
}

function parseRoleTrustVersion(value: unknown): RoleTrustVersion {
  const wire = accountRecord(value);
  exactKeys(wire, ["apiVersion", "kind", "id", "accountId", "roleId", "document", "contentDigest", "createdAt"]);
  requireAccountKind(wire, "RoleTrustVersion");
  if (typeof wire.contentDigest !== "string" || !/^sha256:[a-f0-9]{64}$/.test(wire.contentDigest)) throw new Error("INVALID_IAM_RESPONSE");
  return {
    id: accountIdentifier(wire.id), accountId: accountIdentifier(wire.accountId), roleId: accountIdentifier(wire.roleId),
    document: parseRoleTrustDocument(wire.document), contentDigest: wire.contentDigest, createdAt: accountTimestamp(wire.createdAt)
  };
}

function canonicalRoleTrust(document: RoleTrustDocument): string {
  const compare = (left: string, right: string) => left < right ? -1 : left > right ? 1 : 0;
  return JSON.stringify({
    languageVersion: document.languageVersion,
    statements: [...document.statements].sort((left, right) => compare(left.sid, right.sid)).map((statement) => ({
      sid: statement.sid,
      effect: statement.effect,
      principals: [...statement.principals].sort((left, right) => compare(left.id, right.id)).map((principal) => ({ type: principal.type, id: principal.id }))
    }))
  });
}

async function verifyRoleTrustDigest(version: RoleTrustVersion): Promise<void> {
  const source = new TextEncoder().encode(`matrix.iam.role-trust.v1\u0000${canonicalRoleTrust(version.document)}`);
  const digest = await crypto.subtle.digest("SHA-256", source);
  const actual = `sha256:${Array.from(new Uint8Array(digest), (value) => value.toString(16).padStart(2, "0")).join("")}`;
  if (actual !== version.contentDigest) throw new Error("INVALID_IAM_RESPONSE");
}

async function parseRoleTrustVersionDirectory(value: unknown, accountId: string, roleId: string, after?: string): Promise<RoleTrustVersionDirectory> {
  const wire = accountRecord(value);
  exactKeys(wire, ["apiVersion", "kind", "accountId", "roleId", "items"], ["nextAfter"]);
  requireAccountKind(wire, "RoleTrustVersionList");
  if (accountIdentifier(wire.accountId) !== accountId || accountIdentifier(wire.roleId) !== roleId ||
      !Array.isArray(wire.items) || wire.items.length > 100) throw new Error("INVALID_IAM_RESPONSE");
  const items = wire.items.map(parseRoleTrustVersion);
  if (items.some((item) => item.accountId !== accountId || item.roleId !== roleId)) throw new Error("INVALID_IAM_RESPONSE");
  await Promise.all(items.map(verifyRoleTrustDigest));
  const nextAfter = orderedDirectoryPage(items.map((item) => item.id), wire.nextAfter, after);
  if (new TextEncoder().encode(JSON.stringify(wire)).length > 4 * 1024 * 1024) throw new Error("INVALID_IAM_RESPONSE");
  return { accountId, roleId, items, nextAfter };
}

function parseRolePermissionBoundary(value: unknown, accountId: string, roleId: string): RolePermissionBoundary {
  const wire = accountRecord(value);
  exactKeys(wire, ["apiVersion", "kind", "accountId", "roleId", "resourceVersion", "policy"]);
  requireAccountKind(wire, "RolePermissionBoundary");
  if (accountIdentifier(wire.accountId) !== accountId || accountIdentifier(wire.roleId) !== roleId) throw new Error("INVALID_IAM_RESPONSE");
  const resourceVersion = accountVersion(wire.resourceVersion);
  if (wire.policy === null) return { accountId, roleId, resourceVersion, policy: null };
  const policy = accountRecord(wire.policy);
  exactKeys(policy, ["policyId", "versionId", "contentDigest"]);
  if (typeof policy.contentDigest !== "string" || !/^sha256:[a-f0-9]{64}$/.test(policy.contentDigest)) throw new Error("INVALID_IAM_RESPONSE");
  return { accountId, roleId, resourceVersion, policy: {
    policyId: accountIdentifier(policy.policyId),
    versionId: accountIdentifier(policy.versionId),
    contentDigest: policy.contentDigest
  } };
}

function parseRoleAccess(value: unknown, accountId: string, roleId: string): RoleAccess {
  const wire = accountRecord(value);
  exactKeys(wire, ["role", "trustVersion", "policyAttachments", "capabilities"]);
  const role = parseRole(wire.role);
  const trustVersion = parseRoleTrustVersion(wire.trustVersion);
  if (role.id !== roleId || role.accountId !== accountId || trustVersion.accountId !== accountId || trustVersion.roleId !== roleId ||
      trustVersion.id !== role.currentTrustVersionId || timestampOrder(trustVersion.createdAt) < timestampOrder(role.createdAt) ||
      timestampOrder(trustVersion.createdAt) > timestampOrder(role.updatedAt) || !Array.isArray(wire.policyAttachments) || wire.policyAttachments.length > 256) {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  const policyAttachments = wire.policyAttachments.map((attachment) => parseRolePolicyAttachment(attachment, accountId, roleId));
  if (new Set(policyAttachments.map((attachment) => attachment.id)).size !== policyAttachments.length ||
      new Set(policyAttachments.map((attachment) => attachment.policyId)).size !== policyAttachments.length) throw new Error("INVALID_IAM_RESPONSE");
  const resource = { kind: "ROLE" as const, id: roleId };
  const capabilities = parseRoleCapabilities(wire.capabilities, [
    ...roleCapabilities(roleId),
    { action: "iam.role.assume", resource },
    ...policyAttachments.map((attachment) => ({ action: "iam.role-policy-attachment.revoke" as const, resource: { kind: "POLICY_ATTACHMENT" as const, id: attachment.id } }))
  ]);
  if (new TextEncoder().encode(JSON.stringify(wire)).length > 512 * 1024) throw new Error("INVALID_IAM_RESPONSE");
  return { role, trustVersion, policyAttachments, capabilities };
}

function parseRoleSessionRecord(value: unknown): LiveRoleSession {
  const wire = accountRecord(value);
  exactKeys(wire, ["apiVersion", "kind", "id", "accountId", "roleId", "status", "issuedAt", "expiresAt"], ["sourceUserId", "sourceServicePrincipalId", "revokedAt"]);
  requireAccountKind(wire, "RoleSession");
  const id = accountIdentifier(wire.id), issuedAt = accountTimestamp(wire.issuedAt), expiresAt = accountTimestamp(wire.expiresAt);
  const status = wire.status;
  const revokedAt = wire.revokedAt === undefined ? null : accountTimestamp(wire.revokedAt);
  const hasUserSource = "sourceUserId" in wire, hasServiceSource = "sourceServicePrincipalId" in wire;
  if ((status !== "ACTIVE" && status !== "REVOKED") || (status === "REVOKED") !== Boolean(revokedAt) ||
      hasUserSource === hasServiceSource ||
      timestampMicros(expiresAt) <= timestampMicros(issuedAt) || timestampMicros(expiresAt) - timestampMicros(issuedAt) > 43_200_000_000n ||
      (revokedAt && timestampMicros(revokedAt) < timestampMicros(issuedAt))) throw new Error("INVALID_IAM_RESPONSE");
  const normalizedStatus = status === "ACTIVE" ? "ACTIVE" as const : "REVOKED" as const;
  const common = { id, accountId: accountIdentifier(wire.accountId), roleId: accountIdentifier(wire.roleId), status: normalizedStatus, issuedAt, expiresAt, revokedAt };
  return hasUserSource
    ? { ...common, sourceUserId: accountIdentifier(wire.sourceUserId) }
    : { ...common, sourceServicePrincipalId: accountIdentifier(wire.sourceServicePrincipalId) };
}

function isUserRoleSession(session: LiveRoleSession): session is UserRoleSession {
  return typeof session.sourceUserId === "string";
}

function parseUserRoleSessionRecord(value: unknown): UserRoleSession {
  const session = parseRoleSessionRecord(value);
  if (!isUserRoleSession(session)) throw new Error("INVALID_IAM_RESPONSE");
  return session;
}

function parseLiveRoleSession(value: unknown, accountId: string, roleId: string, sessionId?: string): LiveRoleSession {
  const session = parseRoleSessionRecord(value);
  if (session.accountId !== accountId || session.roleId !== roleId || sessionId && session.id !== sessionId) {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  return session;
}

function roleDiscoveryCursor(value: unknown): string {
  if (typeof value !== "string" || value.length < 5 || value.length > 384 || !/^ir1\.[A-Za-z0-9_-]+$/.test(value)) {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  return value;
}

function parseAssumableRole(value: unknown, accountId: string): AssumableRole {
  const wire = accountRecord(value);
  exactKeys(wire, ["roleId", "accountId", "name", "status", "maxSessionDurationSeconds", "resourceVersion", "capability"]);
  const roleId = accountIdentifier(wire.roleId);
  const capability = parseRoleCapability(wire.capability);
  if (accountIdentifier(wire.accountId) !== accountId || wire.status !== "ACTIVE" ||
      typeof wire.maxSessionDurationSeconds !== "number" || !Number.isSafeInteger(wire.maxSessionDurationSeconds) ||
      wire.maxSessionDurationSeconds < 60 || wire.maxSessionDurationSeconds > 43200 ||
      capability.action !== "iam.role.assume" || capability.resource.kind !== "ROLE" || capability.resource.id !== roleId ||
      !capability.available || capability.restrictionReason !== null) throw new Error("INVALID_IAM_RESPONSE");
  return {
    roleId,
    accountId,
    name: groupText(wire.name, 1, 64),
    status: "ACTIVE",
    maxSessionDurationSeconds: wire.maxSessionDurationSeconds,
    resourceVersion: accountVersion(wire.resourceVersion),
    capability: capability as AssumableRole["capability"]
  };
}

function parseAssumableRoleDirectory(value: unknown, after?: string): AssumableRoleDirectory {
  const wire = accountRecord(value);
  exactKeys(wire, ["apiVersion", "kind", "accountId", "sourceUserId", "items"], ["nextAfter"]);
  requireAccountKind(wire, "AssumableRoleList");
  const accountId = accountIdentifier(wire.accountId);
  const sourceUserId = accountIdentifier(wire.sourceUserId);
  if (!Array.isArray(wire.items) || wire.items.length > 20 || new TextEncoder().encode(JSON.stringify(wire)).length > 64 * 1024) {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  const items = wire.items.map((item) => parseAssumableRole(item, accountId));
  if (items.some((item, index) => item.roleId <= (index ? items[index - 1]!.roleId : ""))) throw new Error("INVALID_IAM_RESPONSE");
  const nextAfter = wire.nextAfter === undefined ? null : roleDiscoveryCursor(wire.nextAfter);
  if (nextAfter === after) throw new Error("INVALID_IAM_RESPONSE");
  return { accountId, sourceUserId, items, nextAfter };
}

function parseAssumeRoleResult(value: unknown, roleId: string, command: AssumeRoleCommand): AssumeRoleResult {
  const wire = accountRecord(value);
  exactKeys(wire, ["outcome", "session"], ["browserCredential"]);
  const session = parseUserRoleSessionRecord(wire.session);
  if (session.roleId !== roleId || session.status !== "ACTIVE" || session.revokedAt !== null ||
      timestampMicros(session.expiresAt) - timestampMicros(session.issuedAt) !== BigInt(command.durationSeconds) * 1_000_000n) {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  if (wire.outcome === "APPLIED") {
    return { outcome: "APPLIED", session, credential: browserCredential(wire.browserCredential, "r") };
  }
  if (wire.outcome === "EQUAL_REPLAY" && !("browserCredential" in wire)) return { outcome: "EQUAL_REPLAY", session, credential: null };
  throw new Error("INVALID_IAM_RESPONSE");
}

function parseCurrentRoleIdentity(value: unknown): CurrentRoleIdentity {
  const wire = accountRecord(value);
  exactKeys(wire, ["apiVersion", "kind", "session", "account", "role", "sourceUser"]);
  requireAccountKind(wire, "CurrentRoleIdentity");
  const session = parseUserRoleSessionRecord(wire.session);
  const account = accountRecord(wire.account);
  const role = accountRecord(wire.role);
  const sourceUser = accountRecord(wire.sourceUser);
  exactKeys(account, ["id", "displayName"]);
  exactKeys(role, ["id", "name"]);
  exactKeys(sourceUser, ["id", "loginName", "displayName"]);
  const result: CurrentRoleIdentity = {
    session: session as CurrentRoleIdentity["session"],
    account: { id: accountIdentifier(account.id), displayName: groupText(account.displayName, 1, 128) },
    role: { id: accountIdentifier(role.id), name: groupText(role.name, 1, 64) },
    sourceUser: {
      id: accountIdentifier(sourceUser.id), loginName: accountText(sourceUser.loginName), displayName: groupText(sourceUser.displayName, 1, 128)
    }
  };
  if (session.status !== "ACTIVE" || session.revokedAt !== null || result.account.id !== session.accountId ||
      result.role.id !== session.roleId || result.sourceUser.id !== session.sourceUserId ||
      !/^[a-z][a-z0-9._-]{2,63}$/.test(result.sourceUser.loginName)) throw new Error("INVALID_IAM_RESPONSE");
  return result;
}

function roleSessionLifecycle(session: LiveRoleSession, observedAt: string): RoleSessionLifecycle {
  if (timestampMicros(observedAt) < timestampMicros(session.issuedAt) || (session.revokedAt && timestampMicros(observedAt) < timestampMicros(session.revokedAt))) {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  if (session.revokedAt) return "REVOKED";
  return timestampMicros(observedAt) >= timestampMicros(session.expiresAt) ? "EXPIRED" : "UNREVOKED";
}

function parseRoleSessionListing(value: unknown, accountId: string, roleId: string, observedAt: string): RoleSessionListing {
  const wire = accountRecord(value);
  exactKeys(wire, ["session", "source", "lifecycle", "revokeCapability"]);
  const session = parseLiveRoleSession(wire.session, accountId, roleId);
  const sourceWire = accountRecord(wire.source);
  let source: RoleSessionSource;
  if (sourceWire.type === "USER") {
    exactKeys(sourceWire, ["type", "user"]);
    const user = accountRecord(sourceWire.user);
    exactKeys(user, ["id", "loginName", "displayName"]);
    source = { type: "USER", user: { id: accountIdentifier(user.id), loginName: accountText(user.loginName), displayName: groupText(user.displayName, 1, 128) } };
    if (!/^[a-z][a-z0-9._-]{2,63}$/.test(source.user.loginName) || !isUserRoleSession(session) || source.user.id !== session.sourceUserId) {
      throw new Error("INVALID_IAM_RESPONSE");
    }
  } else if (sourceWire.type === "SERVICE_ACCOUNT") {
    exactKeys(sourceWire, ["type", "servicePrincipal"]);
    const principal = accountRecord(sourceWire.servicePrincipal);
    exactKeys(principal, ["installationId", "principalId", "purpose"]);
    if (typeof principal.purpose !== "string" || !serviceRolePurposes.has(principal.purpose as ServiceRoleTemplatePurpose) || isUserRoleSession(session)) {
      throw new Error("INVALID_IAM_RESPONSE");
    }
    const servicePrincipal: ServicePrincipalReference = {
      installationId: accountIdentifier(principal.installationId),
      principalId: accountIdentifier(principal.principalId),
      purpose: principal.purpose as ServiceRoleTemplatePurpose
    };
    if (servicePrincipal.principalId !== session.sourceServicePrincipalId) throw new Error("INVALID_IAM_RESPONSE");
    source = { type: "SERVICE_ACCOUNT", servicePrincipal };
  } else {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  const lifecycle = wire.lifecycle;
  if ((lifecycle !== "UNREVOKED" && lifecycle !== "EXPIRED" && lifecycle !== "REVOKED") || lifecycle !== roleSessionLifecycle(session, observedAt)) {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  const revokeCapability = parseRoleCapability(wire.revokeCapability);
  if (revokeCapability.action !== "iam.role-session.revoke" || revokeCapability.resource.id !== session.id ||
      (lifecycle !== "UNREVOKED" && revokeCapability.available)) throw new Error("INVALID_IAM_RESPONSE");
  return { session, source, lifecycle, revokeCapability };
}

function parseRoleSessionDirectory(value: unknown, accountId: string, roleId: string, after?: string): RoleSessionDirectory {
  const wire = accountRecord(value);
  exactKeys(wire, ["apiVersion", "kind", "accountId", "roleId", "observedAt", "items"], ["nextAfter"]);
  requireAccountKind(wire, "RoleSessionList");
  const observedAt = accountTimestamp(wire.observedAt);
  if (accountIdentifier(wire.accountId) !== accountId || accountIdentifier(wire.roleId) !== roleId || !Array.isArray(wire.items) || wire.items.length > 100) {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  const items = wire.items.map((item) => parseRoleSessionListing(item, accountId, roleId, observedAt));
  if (items.some((item, index) => item.session.id <= (index ? items[index - 1]!.session.id : ""))) throw new Error("INVALID_IAM_RESPONSE");
  const nextAfter = wire.nextAfter === undefined ? null : pageCursor(wire.nextAfter);
  if (nextAfter === after || new TextEncoder().encode(JSON.stringify(wire)).length > 512 * 1024) throw new Error("INVALID_IAM_RESPONSE");
  return { accountId, roleId, observedAt, items, nextAfter };
}

function parseRoleSessionAccess(value: unknown, accountId: string, roleId: string, sessionId: string): RoleSessionAccess {
  const wire = accountRecord(value);
  exactKeys(wire, ["apiVersion", "kind", "observedAt", "item"]);
  requireAccountKind(wire, "RoleSessionAccess");
  const observedAt = accountTimestamp(wire.observedAt), item = parseRoleSessionListing(wire.item, accountId, roleId, observedAt);
  if (item.session.id !== sessionId) throw new Error("INVALID_IAM_RESPONSE");
  return { observedAt, item };
}

function parseRoleSessionRevocation(value: unknown, accountId: string, roleId: string, sessionId: string): RoleSessionRevocation {
  const wire = accountRecord(value);
  exactKeys(wire, ["outcome", "session"]);
  if (wire.outcome !== "APPLIED" && wire.outcome !== "EQUAL_REPLAY") throw new Error("INVALID_IAM_RESPONSE");
  const session = parseLiveRoleSession(wire.session, accountId, roleId, sessionId);
  if (session.status !== "REVOKED") throw new Error("INVALID_IAM_RESPONSE");
  return { outcome: wire.outcome, session };
}

function roleSessionQuery(filter: RoleSessionFilter, after?: string): string {
  if (filter.lifecycle !== "ALL" && filter.lifecycle !== "UNREVOKED" && filter.lifecycle !== "EXPIRED" && filter.lifecycle !== "REVOKED") throw new Error("INVALID_IAM_RESPONSE");
  if (filter.sourceType !== "ALL" && filter.sourceType !== "USER" && filter.sourceType !== "SERVICE_ACCOUNT") throw new Error("INVALID_IAM_RESPONSE");
  if ((filter.exactKind === "sourceUser" && filter.sourceType === "SERVICE_ACCOUNT") ||
      (filter.exactKind === "sourceServicePrincipal" && filter.sourceType === "USER")) throw new Error("INVALID_IAM_RESPONSE");
  const query = new URLSearchParams();
  if (after) query.set("after", pageCursor(after));
  if (filter.sourceType !== "ALL") query.set("sourceType", filter.sourceType);
  const exactId = filter.exactId.trim();
  if (exactId) query.set(filter.exactKind === "session" ? "sessionId" : filter.exactKind === "sourceUser" ? "sourceUserId" : "sourceServicePrincipalId", accountIdentifier(exactId));
  if (filter.lifecycle !== "UNREVOKED") query.set("lifecycle", filter.lifecycle);
  const encoded = query.toString();
  return encoded ? `?${encoded}` : "";
}

function pageCursor(value: unknown): string {
  if (typeof value !== "string" || value.length <= 4 || value.length > 384 || !value.startsWith("ic1.") || /[^A-Za-z0-9_-]/.test(value.slice(4))) throw new Error("INVALID_IAM_RESPONSE");
  return value;
}

function pageQuery(after?: string): string {
  return after === undefined ? "" : `?after=${encodeURIComponent(pageCursor(after))}`;
}

const subscriptionsPath = "/api/iam/v1/auth/notification-subscriptions";

function notificationOption<T extends string>(value: unknown, options: readonly T[]): T {
  const option = options.find(item => item === value);
  if (!option) throw new Error("INVALID_IAM_RESPONSE");
  return option;
}

function subscriptionCenter(value: unknown): SubscriptionCenter {
  const wire = accountRecord(value);
  requireAccountKind(wire, "NotificationSubscriptionCenter");
  exactKeys(wire, ["apiVersion", "kind", "resources", "emailAvailable", "items"]);
  if (typeof wire.emailAvailable !== "boolean" || !Array.isArray(wire.resources) ||
      !Array.isArray(wire.items) || wire.items.length !== subscriptionTopics.length) throw new Error("INVALID_IAM_RESPONSE");
  const resources = wire.resources.map(value => {
    const resource = accountRecord(value);
    exactKeys(resource, ["id", "displayName"]);
    return { id: accountIdentifier(resource.id), displayName: groupText(resource.displayName, 1, 128) };
  });
  if (new Set(resources.map(resource => resource.id)).size !== resources.length) throw new Error("INVALID_IAM_RESPONSE");
  const items = wire.items.map((value): NotificationSubscription => {
    const rule = accountRecord(value);
    exactKeys(rule, ["topic", "enabled", "scope", "resourceIds", "minimumLevel", "channels", "resourceVersion"]);
    const { enabled, resourceVersion } = rule;
    const scope = notificationOption(rule.scope, ["ALL", "SELECTED"]);
    if (typeof enabled !== "boolean" || typeof resourceVersion !== "number" || !Number.isSafeInteger(resourceVersion) ||
        resourceVersion < 0 || !Array.isArray(rule.resourceIds) || rule.resourceIds.length > subscriptionSelectionLimit ||
        scope === "ALL" && rule.resourceIds.length || !Array.isArray(rule.channels) || rule.channels.length > notificationChannels.length) {
      throw new Error("INVALID_IAM_RESPONSE");
    }
    const resourceIds = rule.resourceIds.map(accountIdentifier);
    const channels = rule.channels.map(channel => notificationOption(channel, notificationChannels));
    if (new Set(resourceIds).size !== resourceIds.length || new Set(channels).size !== channels.length) throw new Error("INVALID_IAM_RESPONSE");
    return { topic: notificationOption(rule.topic, subscriptionTopics), enabled, scope, resourceIds,
      minimumLevel: notificationOption(rule.minimumLevel, notificationLevels), channels, resourceVersion };
  });
  if (new Set(items.map(item => item.topic)).size !== items.length) throw new Error("INVALID_IAM_RESPONSE");
  const allowed = new Set(resources.map(resource => resource.id));
  if (items.some(rule => rule.resourceIds.some(id => !allowed.has(id)) || rule.enabled && !rule.channels.length)) {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  return { resources, emailAvailable: wire.emailAvailable, items };
}

const notificationPath = "/api/iam/v1/auth/notifications";

function notificationCount(value: unknown) {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) throw new Error("INVALID_IAM_RESPONSE");
  return value;
}

// Serialize a closed set of fields even if a caller passes an object
// containing a cursor, identity or stale read boundary.
function notificationScope(filter: NotificationFilter) {
  const { category, type, status, q, titleTypes } = filter;
  if (q !== undefined && (!q.trim() || q !== q.trim() || [...q].length > 128 || /\p{Cc}/u.test(q)) ||
    titleTypes && (!q || titleTypes.length !== new Set(titleTypes).size)) throw new Error("INVALID_IAM_REQUEST");
  return {
    ...(category && { category: notificationOption(category, notificationGroups) }),
    ...(type && { type: notificationOption(type, notificationEvents) }),
    ...(status && { status: notificationOption(status, ["UNREAD", "READ"]) }),
    ...(q && { q }), ...(titleTypes?.length && { titleTypes: titleTypes.map(key => notificationOption(key, notificationEvents)) })
  };
}

function notificationSummary(wire: Record<string, unknown>, list = false) {
  requireAccountKind(wire, list ? "PersonalNotificationList" : "PersonalNotificationSummary");
  const keys = ["apiVersion", "kind", "unreadCount", "through"];
  if (list) exactKeys(wire, [...keys, "items", "totalCount", "filteredUnreadCount", "unreadByType"], ["nextAfter"]);
  else exactKeys(wire, keys);
  const unreadCount = notificationCount(wire.unreadCount);
  return { unreadCount, through: accountText(wire.through) };
}

function notificationTime(value: unknown) {
  const text = accountText(value);
  if (!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)$/.test(text) ||
    !Number.isFinite(Date.parse(text))) throw new Error("INVALID_IAM_RESPONSE");
  return text;
}

// Only the authenticated recipient is addressable. Both cursors and the
// read-all boundary are opaque values issued by IAM.
export const personalNotifications = {
  async subscriptions(credential: string, signal: AbortSignal) {
    return subscriptionCenter(await requestJSON(subscriptionsPath, { headers: accountHeaders(credential), signal }));
  },
  async saveSubscription(credential: string, rule: NotificationSubscription, requestId: string, signal: AbortSignal) {
    const topic = notificationOption(rule.topic, subscriptionTopics);
    const { enabled, scope, resourceIds, minimumLevel, channels, resourceVersion } = rule;
    return subscriptionCenter(await requestJSON(subscriptionsPath + "/" + topic, {
      method: "POST", headers: { ...accountHeaders(credential), "Content-Type": "application/json" }, signal,
      body: JSON.stringify({ enabled, scope, resourceIds, minimumLevel, channels, resourceVersion, requestId: accountIdentifier(requestId) })
    }));
  },
  async watch(credential: string, snapshot: Pick<PersonalNotificationList, "through" | "unreadCount">, signal: AbortSignal) {
    return notificationSummary(accountRecord(await requestJSON(notificationPath + ":watch", {
      method: "POST", headers: { ...accountHeaders(credential), "Content-Type": "application/json" },
      body: JSON.stringify({ through: snapshot.through, unreadCount: snapshot.unreadCount }), signal
    })));
  },
  async summary(credential: string, signal: AbortSignal) {
    return notificationSummary(accountRecord(await requestJSON(notificationPath + "/unread-count", {
      headers: accountHeaders(credential), signal
    })));
  },
  async list(credential: string, signal: AbortSignal, filter: NotificationFilter, pageSize: number, after?: string): Promise<PersonalNotificationList> {
    if (![10, 20, 50].includes(pageSize)) throw new Error("INVALID_IAM_REQUEST");
    const query = new URLSearchParams({ pageSize: String(pageSize) });
    if (after) query.set("after", after);
    for (const [key, value] of Object.entries(notificationScope(filter))) {
      query.set(key, Array.isArray(value) ? value.join(",") : value);
    }
    const wire = accountRecord(await requestJSON(notificationPath + "?" + query, {
      headers: accountHeaders(credential), signal
    }));
    const summary = notificationSummary(wire, true);
    const totalCount = notificationCount(wire.totalCount);
    const filteredUnreadCount = notificationCount(wire.filteredUnreadCount);
    const counts = accountRecord(wire.unreadByType);
    const unreadByType = {} as PersonalNotificationList["unreadByType"];
    for (const key of notificationEvents) unreadByType[key] = notificationCount(counts[key]);
    if (Object.values(unreadByType).reduce((sum, value) => sum + value, 0) > summary.unreadCount ||
      filteredUnreadCount > Math.min(totalCount, summary.unreadCount) ||
      filter.status === "READ" && filteredUnreadCount !== 0 ||
      filter.status === "UNREAD" && filteredUnreadCount !== totalCount ||
      !Array.isArray(wire.items) || wire.items.length > Math.min(pageSize, totalCount)) throw new Error("INVALID_IAM_RESPONSE");
    const items = wire.items.map((value): PersonalNotification => {
      const item = accountRecord(value);
      if (!/^[A-Z][A-Z0-9_]{0,95}$/.test(accountText(item.type)) ||
        filter.status === "UNREAD" && "readAt" in item || filter.status === "READ" && !("readAt" in item)) throw new Error("INVALID_IAM_RESPONSE");
      const receipt = {
        id: accountIdentifier(item.id), createdAt: notificationTime(item.createdAt),
        readAt: "readAt" in item ? notificationTime(item.readAt) : undefined
      };
      const type = accountText(item.type);
      if (Object.hasOwn(resourceMessageLevels, type)) {
        exactKeys(item, ["id", "type", "resourceId", "level", "createdAt"], ["readAt"]);
        const event = type as keyof typeof resourceMessageLevels;
        const level = resourceMessageLevels[event];
        if (item.level !== level) throw new Error("INVALID_IAM_RESPONSE");
        return { ...receipt, type: event, resourceId: accountIdentifier(item.resourceId), level };
      }
      // An unfamiliar event may be displayed and acknowledged, but never
      // forward its body, URL or service-specific fields to the renderer.
      if (item.type !== "GROUP_JOINED" && item.type !== "GROUP_LEFT") return { ...receipt, type: "PLATFORM" };
      exactKeys(item, ["id", "type", "groupId", "createdAt"], ["readAt"]);
      return { ...receipt, type: item.type, groupId: accountIdentifier(item.groupId) };
    });
    const nextAfter = "nextAfter" in wire ? accountText(wire.nextAfter) : undefined;
    if (new Set(items.map(item => item.id)).size !== items.length || nextAfter && (!items.length || nextAfter === after) ||
      items.some(item => filter.type && filter.type !== item.type || filter.category && filter.category !== messageCategory(item.type)) ||
      items.filter(item => !item.readAt).length > filteredUnreadCount) throw new Error("INVALID_IAM_RESPONSE");
    return { ...summary, unreadByType, filteredUnreadCount, totalCount, items, nextAfter };
  },
  async read(credential: string, target: { id: string } | { through: string; filter?: NotificationFilter }, signal: AbortSignal) {
    const suffix = "id" in target ? "/" + encodeURIComponent(accountIdentifier(target.id)) + ":read" : ":readAll";
    return notificationSummary(accountRecord(await requestJSON(notificationPath + suffix, {
      method: "POST", headers: { ...accountHeaders(credential), "Content-Type": "application/json" },
      body: JSON.stringify("through" in target ? { through: accountText(target.through), ...notificationScope(target.filter ?? {}) } : {}), signal
    })));
  }
};

function parseOwnSession(value: unknown): SessionSummary {
  const wire = accountRecord(value);
  exactKeys(wire, ["apiVersion", "kind", "id", "organizationId", "principalId", "status", "issuedAt", "expiresAt"]);
  requireAccountKind(wire, "Session");
  if (wire.status !== "ACTIVE") throw new Error("INVALID_IAM_RESPONSE");
  const issuedAt = accountTimestamp(wire.issuedAt);
  const expiresAt = accountTimestamp(wire.expiresAt);
  if (timestampOrder(issuedAt) >= timestampOrder(expiresAt)) throw new Error("INVALID_IAM_RESPONSE");
  return {
    id: accountIdentifier(wire.id),
    organizationId: accountIdentifier(wire.organizationId),
    principalId: accountIdentifier(wire.principalId),
    status: "ACTIVE",
    issuedAt,
    expiresAt
  };
}

function parseSessionActivity(value: unknown, expected: SessionSummary): SessionActivity {
  const wire = accountRecord(value);
  exactKeys(wire, ["apiVersion", "kind", "sessionId", "accountId", "userId", "lastActivityAt", "idleExpiresAt", "absoluteExpiresAt"]);
  requireAccountKind(wire, "SessionActivity");
  const lastActivityAt = accountTimestamp(wire.lastActivityAt);
  const idleExpiresAt = accountTimestamp(wire.idleExpiresAt);
  const absoluteExpiresAt = accountTimestamp(wire.absoluteExpiresAt);
  const idleMilliseconds = Date.parse(idleExpiresAt) - Date.parse(lastActivityAt);
  if (accountIdentifier(wire.sessionId) !== expected.id ||
      accountIdentifier(wire.accountId) !== expected.organizationId ||
      accountIdentifier(wire.userId) !== expected.principalId ||
      timestampOrder(absoluteExpiresAt) !== timestampOrder(expected.expiresAt) ||
      timestampOrder(lastActivityAt) < timestampOrder(expected.issuedAt) ||
      idleMilliseconds < 5 * 60_000 || idleMilliseconds > 60 * 60_000 || idleMilliseconds % 60_000 !== 0 ||
      timestampOrder(lastActivityAt) >= timestampOrder(absoluteExpiresAt)) throw new Error("INVALID_IAM_RESPONSE");
  return {
    sessionId: expected.id,
    accountId: expected.organizationId,
    userId: expected.principalId,
    lastActivityAt,
    idleExpiresAt,
    absoluteExpiresAt
  };
}

function parseOwnSessionPage(value: unknown): OwnSessionPage {
  const wire = accountRecord(value);
  exactKeys(wire, ["apiVersion", "kind", "accountId", "userId", "currentSessionId", "observedAt", "items"], ["nextCursor"]);
  requireAccountKind(wire, "SessionList");
  if (!Array.isArray(wire.items) || wire.items.length > 100) throw new Error("INVALID_IAM_RESPONSE");
  const accountId = accountIdentifier(wire.accountId);
  const userId = accountIdentifier(wire.userId);
  const currentSessionId = accountIdentifier(wire.currentSessionId);
  const observedAt = accountTimestamp(wire.observedAt);
  const observedOrder = timestampOrder(observedAt);
  const items = wire.items.map(parseOwnSession);
  if (items.some((item, index) =>
    item.organizationId !== accountId ||
    item.principalId !== userId ||
    (index > 0 && items[index - 1]!.id >= item.id) ||
    timestampOrder(item.issuedAt) > observedOrder ||
    timestampOrder(item.expiresAt) <= observedOrder
  )) throw new Error("INVALID_IAM_RESPONSE");
  const nextCursor = wire.nextCursor === undefined ? null : pageCursor(wire.nextCursor);
  if (nextCursor && items.length !== 100) throw new Error("INVALID_IAM_RESPONSE");
  return { accountId, userId, currentSessionId, observedAt, items, nextCursor };
}

function parseOwnSessionRevocation(value: unknown, targetSessionId: string): OwnSessionRevocation {
  const wire = accountRecord(value);
  exactKeys(wire, ["outcome", "revocation"]);
  if (wire.outcome !== "APPLIED" && wire.outcome !== "EQUAL_REPLAY") throw new Error("INVALID_IAM_RESPONSE");
  const revocation = accountRecord(wire.revocation);
  exactKeys(revocation, ["apiVersion", "kind", "id", "resourceVersion", "revokedAt"]);
  requireAccountKind(revocation, "Revocation");
  const id = accountIdentifier(revocation.id);
  if (id !== targetSessionId) throw new Error("INVALID_IAM_RESPONSE");
  return {
    outcome: wire.outcome,
    revocation: {
      id,
      resourceVersion: accountVersion(revocation.resourceVersion),
      revokedAt: accountTimestamp(revocation.revokedAt)
    }
  };
}

function parseOtherSessionsRevocation(value: unknown, requestId: string): OtherSessionsRevocation {
  const wire = accountRecord(value);
  exactKeys(wire, [
    "apiVersion", "kind", "outcome", "accountId", "userId", "currentSessionId",
    "requestId", "revokedCount", "completedAt"
  ]);
  requireAccountKind(wire, "OtherSessionsRevocation");
  if (wire.outcome !== "APPLIED" && wire.outcome !== "EQUAL_REPLAY") throw new Error("INVALID_IAM_RESPONSE");
  if (wire.requestId !== requestId) throw new Error("INVALID_IAM_RESPONSE");
  if (typeof wire.revokedCount !== "number" || !Number.isSafeInteger(wire.revokedCount) || wire.revokedCount < 0) {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  return {
    outcome: wire.outcome,
    accountId: accountIdentifier(wire.accountId),
    userId: accountIdentifier(wire.userId),
    currentSessionId: accountIdentifier(wire.currentSessionId),
    requestId,
    revokedCount: wire.revokedCount,
    completedAt: accountTimestamp(wire.completedAt)
  };
}

function orderedDirectoryPage(ids: string[], next: unknown, after?: string): string | null {
  if (ids.some((id, index) => id <= (index === 0 ? "" : ids[index - 1]!))) throw new Error("INVALID_IAM_RESPONSE");
  if (next === undefined) return null;
  if (ids.length !== 100 || next === after) throw new Error("INVALID_IAM_RESPONSE");
  return pageCursor(next);
}

function parseGroupMembershipPage(value: unknown, accountId: string, groupId: string, after?: string): GroupMembershipPage {
  const wire = accountRecord(value);
  exactKeys(wire, ["apiVersion", "kind", "accountId", "groupId", "items"], ["nextAfter"]);
  requireAccountKind(wire, "GroupMembershipList");
  if (wire.accountId !== accountId || wire.groupId !== groupId || !Array.isArray(wire.items) || wire.items.length > 100) {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  const items = wire.items.map((value) => {
    const item = accountRecord(value);
    exactKeys(item, ["membership", "capabilities"]);
    const membership = parseGroupMembership(item.membership);
    if (membership.accountId !== accountId || membership.groupId !== groupId || membership.removedAt !== undefined) {
      throw new Error("INVALID_IAM_RESPONSE");
    }
    const capabilities = parseCapabilities(item.capabilities, [{
      action: "iam.group-membership.remove",
      resource: { kind: "GROUP_MEMBERSHIP", id: membership.id }
    }]);
    return { membership, capabilities };
  });
  const nextAfter = orderedDirectoryPage(items.map((item) => item.membership.id), wire.nextAfter, after);
  if (new Set(items.map((item) => item.membership.userId)).size !== items.length) throw new Error("INVALID_IAM_RESPONSE");
  return { accountId, groupId, items, nextAfter };
}

function postAccount(credential: string, path: string, body: Record<string, unknown>): Promise<unknown> {
  return requestJSON<unknown>(path, {
    method: "POST",
    headers: { ...accountHeaders(credential), "Content-Type": "application/json" },
    body: JSON.stringify(body)
  });
}

function authorizationIdentifier(value: unknown, upper: boolean): string {
  const text = accountText(value);
  const pattern = upper ? /^[A-Z][A-Z0-9_-]{0,63}$/ : /^[a-z][a-z0-9_-]{0,63}$/;
  if (!pattern.test(text)) throw new Error("INVALID_IAM_RESPONSE");
  return text;
}

function parseAuthorizationCondition(value: unknown): AuthorizationProfileCondition {
  const wire = accountRecord(value);
  exactKeys(wire, ["key", "valueType", "source"]);
  if (wire.key === "iam.current-time" && wire.valueType === "TIME" && wire.source === "IAM_TRANSACTION_TIME") {
    return { key: wire.key, valueType: wire.valueType, source: wire.source };
  }
  if ((wire.key === "iam.account-id" || wire.key === "iam.principal-id") &&
      wire.valueType === "STRING" && wire.source === "IAM_AUTHENTICATED_IDENTITY") {
    return { key: wire.key, valueType: wire.valueType, source: wire.source };
  }
  if (wire.key === "request.source-ip" && wire.valueType === "IP" && wire.source === "CALLING_SERVICE_NETWORK") {
    return { key: wire.key, valueType: wire.valueType, source: wire.source };
  }
  if (wire.key === "request.tag/environment" && wire.valueType === "STRING" && wire.source === "CALLING_SERVICE_REQUEST_TAG") {
    return { key: wire.key, valueType: wire.valueType, source: wire.source };
  }
  if (wire.key === "resource.tag/environment" && wire.valueType === "STRING" && wire.source === "CALLING_SERVICE_RESOURCE_TAG") {
    return { key: wire.key, valueType: wire.valueType, source: wire.source };
  }
  throw new Error("INVALID_IAM_RESPONSE");
}

function parseAuthorizationShape(value: unknown, scope: AuthorizationAuthorityScope): AuthorizationResourceShape {
  const wire = accountRecord(value);
  exactKeys(wire, ["mode", "prefixAllowed"], ["collectionUsage"]);
  if (typeof wire.prefixAllowed !== "boolean") throw new Error("INVALID_IAM_RESPONSE");
  if (wire.mode === "INSTANCE") {
    if (wire.collectionUsage !== undefined || (scope !== "TENANT" && wire.prefixAllowed)) throw new Error("INVALID_IAM_RESPONSE");
    return { mode: "INSTANCE", prefixAllowed: wire.prefixAllowed };
  }
  if (wire.mode !== "COLLECTION" || wire.prefixAllowed ||
      (wire.collectionUsage !== "COLLECTION_LIST" && wire.collectionUsage !== "COLLECTION_CREATE")) {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  return { mode: "COLLECTION", prefixAllowed: false, collectionUsage: wire.collectionUsage };
}

function parseAuthorizationAction(value: unknown, product: string): AuthorizationProfileAction {
  const wire = accountRecord(value);
  exactKeys(wire, ["action", "resourceKind", "scope", "resourceShapes"], ["conditions", "instanceListBatch", "resultResourceKind", "subjectTypes", "userAuthenticationMethods"]);
  const action = accountText(wire.action);
  const parts = action.split(".");
  if (!/^[a-z][a-z0-9_-]{0,63}(\.[a-z][a-z0-9_-]{0,63}){1,4}$/.test(action) || action.length > 128 || parts[0] !== product) {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  if (wire.scope !== "TENANT" && wire.scope !== "INSTALLATION" && wire.scope !== "INSTALLATION_PROBE") {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  const scope = wire.scope as AuthorizationAuthorityScope;
  const subjectTypes = wire.subjectTypes === undefined ? undefined : wire.subjectTypes;
  if (subjectTypes !== undefined && (!Array.isArray(subjectTypes) || subjectTypes.length < 1 || subjectTypes.length > 3 ||
      subjectTypes.some((subject) => subject !== "USER" && subject !== "SERVICE_ACCOUNT" && subject !== "ROLE") ||
      new Set(subjectTypes).size !== subjectTypes.length)) throw new Error("INVALID_IAM_RESPONSE");
  const userAuthenticationMethods = wire.userAuthenticationMethods === undefined ? undefined : wire.userAuthenticationMethods;
  if (userAuthenticationMethods !== undefined && (!Array.isArray(userAuthenticationMethods) ||
      userAuthenticationMethods.length < 1 || userAuthenticationMethods.length > 2 ||
      userAuthenticationMethods.some((method) => method !== "LOGIN_SESSION" && method !== "ACCESS_KEY") ||
      new Set(userAuthenticationMethods).size !== userAuthenticationMethods.length ||
      (subjectTypes === undefined ? scope === "INSTALLATION_PROBE" : !subjectTypes.includes("USER")))) {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  if (!Array.isArray(wire.resourceShapes) || wire.resourceShapes.length < 1 || wire.resourceShapes.length > 3) {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  const resourceShapes = wire.resourceShapes.map((shape) => parseAuthorizationShape(shape, scope));
  const shapeKeys = resourceShapes.map((shape) => `${shape.mode}:${shape.collectionUsage ?? ""}`);
  if (new Set(shapeKeys).size !== shapeKeys.length) throw new Error("INVALID_IAM_RESPONSE");

  const instanceListBatch = wire.instanceListBatch === undefined ? undefined : wire.instanceListBatch;
  if (instanceListBatch !== undefined && typeof instanceListBatch !== "boolean") throw new Error("INVALID_IAM_RESPONSE");
  const hasInstance = resourceShapes.some((shape) => shape.mode === "INSTANCE");
  const hasCollectionList = resourceShapes.some((shape) => shape.collectionUsage === "COLLECTION_LIST");

  const conditionValues = wire.conditions === undefined || wire.conditions === null ? [] : wire.conditions;
  if (!Array.isArray(conditionValues) || conditionValues.length > 8 || (scope !== "TENANT" && conditionValues.length)) {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  const conditions = conditionValues.map(parseAuthorizationCondition);
  if (new Set(conditions.map((condition) => condition.key)).size !== conditions.length) throw new Error("INVALID_IAM_RESPONSE");

  const resultResourceKind = wire.resultResourceKind === undefined ? undefined : authorizationIdentifier(wire.resultResourceKind, true);
  if (resourceShapes.some((shape) => shape.collectionUsage === "COLLECTION_LIST") && resultResourceKind !== undefined ||
      resourceShapes.some((shape) => shape.collectionUsage === "COLLECTION_CREATE") && resultResourceKind === undefined) {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  if (instanceListBatch && (scope !== "TENANT" || resultResourceKind !== undefined || !hasInstance || !hasCollectionList)) {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  return {
    action,
    resourceKind: authorizationIdentifier(wire.resourceKind, true),
    scope,
    resourceShapes,
    ...(instanceListBatch === undefined ? {} : { instanceListBatch }),
    ...(conditions.length ? { conditions } : {}),
    ...(resultResourceKind === undefined ? {} : { resultResourceKind }),
    ...(subjectTypes === undefined ? {} : { subjectTypes }),
    ...(userAuthenticationMethods === undefined ? {} : { userAuthenticationMethods })
  };
}

function parseAuthorizationProfile(value: unknown): AuthorizationProfile {
  const wire = accountRecord(value);
  exactKeys(wire, ["apiVersion", "kind", "product", "revision", "callingService", "actions"]);
  requireAccountKind(wire, "AuthorizationProfile");
  const product = authorizationIdentifier(wire.product, false);
  if (!Array.isArray(wire.actions) || wire.actions.length < 1 || wire.actions.length > 128) throw new Error("INVALID_IAM_RESPONSE");
  const actions = wire.actions.map((action) => parseAuthorizationAction(action, product));
  if (new Set(actions.map((action) => action.action)).size !== actions.length) throw new Error("INVALID_IAM_RESPONSE");
  return {
    product,
    revision: accountVersion(wire.revision),
    callingService: authorizationIdentifier(wire.callingService, true),
    actions
  };
}

function parseAuthorizationProfileDirectory(value: unknown): AuthorizationProfileDirectory {
  const wire = accountRecord(value);
  exactKeys(wire, ["apiVersion", "kind", "accountId", "items"]);
  requireAccountKind(wire, "AuthorizationProfileList");
  if (!Array.isArray(wire.items) || wire.items.length < 1 || wire.items.length > 16) throw new Error("INVALID_IAM_RESPONSE");
  const items = wire.items.map((value) => {
    const entry = accountRecord(value);
    exactKeys(entry, ["profile", "contentDigest"]);
    if (typeof entry.contentDigest !== "string" || !/^sha256:[a-f0-9]{64}$/.test(entry.contentDigest)) {
      throw new Error("INVALID_IAM_RESPONSE");
    }
    return { profile: parseAuthorizationProfile(entry.profile), contentDigest: entry.contentDigest };
  });
  if (items.some((entry, index) => index > 0 && items[index - 1]!.profile.product >= entry.profile.product)) {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  return { accountId: accountIdentifier(wire.accountId), items };
}

const serviceRolePurposes = new Set<ServiceRoleTemplatePurpose>(serviceRoleTemplatePurposes);
const serviceAuthorizationResourceKinds = new Set([
  "ACCOUNT", "USER", "ACCESS_KEY", "POLICY", "ROLE", "ROLE_SESSION", "ORGANIZATION", "PRINCIPAL", "GROUP",
  "GROUP_MEMBERSHIP", "ROLE_BINDING", "WORKLOAD_ROLE_BINDING", "POLICY_ATTACHMENT", "SESSION", "APPLICATION",
  "CONFIGURATION", "CONFIGURATION_REVISION", "APPLICATION_REVISION", "DEPLOYMENT", "OPERATION", "SERVICE_OFFERING",
  "REGION", "QUOTA_ENTITLEMENT", "SERVICE_INSTALLATION", "AUDIT_RECORD", "AUDIT_CHAIN", "INSTALLATION",
  "EXECUTION_POOL", "EXECUTION_TARGET", "NODE_ENROLLMENT", "DEVOPS_EXECUTOR_POOL", "DEVOPS_DELIVERY_ROUTE"
]);

function contentDigest(value: unknown): string {
  if (typeof value !== "string" || !/^sha256:[a-f0-9]{64}$/.test(value)) throw new Error("INVALID_IAM_RESPONSE");
  return value;
}

function parsePolicyVersionReference(value: unknown): ServiceRoleTemplate["spec"]["policyVersion"] {
  const wire = accountRecord(value);
  exactKeys(wire, ["policyId", "versionId", "contentDigest"]);
  return {
    policyId: accountIdentifier(wire.policyId),
    versionId: accountIdentifier(wire.versionId),
    contentDigest: contentDigest(wire.contentDigest)
  };
}

function parseServiceRoleTemplateReference(value: unknown): ServiceRoleTemplateReference {
  const wire = accountRecord(value);
  exactKeys(wire, ["id", "version", "contentDigest"]);
  return { id: accountIdentifier(wire.id), version: accountVersion(wire.version), contentDigest: contentDigest(wire.contentDigest) };
}

function serviceRoleAction(value: unknown, product: string): string {
  const action = accountText(value);
  if (action.length > 128 || !/^[a-z][a-z0-9_-]{0,63}(\.[a-z][a-z0-9_-]{0,63}){1,4}$/.test(action) || action.split(".")[0] !== product) {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  return action;
}

function parseServiceRoleTemplate(value: unknown): ServiceRoleTemplate {
  const wire = accountRecord(value);
  exactKeys(wire, ["apiVersion", "kind", "id", "version", "spec", "contentDigest", "status"]);
  requireAccountKind(wire, "ServiceRoleTemplate");
  if (wire.status !== "ACTIVE" && wire.status !== "RETIRED") throw new Error("INVALID_IAM_RESPONSE");
  const spec = accountRecord(wire.spec);
  exactKeys(spec, ["product", "servicePurpose", "roleName", "roleDescription", "policyVersion", "workloads", "maxSessionDurationSeconds"]);
  if (typeof spec.servicePurpose !== "string" || !serviceRolePurposes.has(spec.servicePurpose as ServiceRoleTemplatePurpose) ||
      !Array.isArray(spec.workloads) || spec.workloads.length < 1 || spec.workloads.length > 16 ||
      typeof spec.maxSessionDurationSeconds !== "number" || !Number.isSafeInteger(spec.maxSessionDurationSeconds) ||
      spec.maxSessionDurationSeconds < 60 || spec.maxSessionDurationSeconds > 43_200) throw new Error("INVALID_IAM_RESPONSE");
  const product = authorizationIdentifier(spec.product, false);
  const workloads = spec.workloads.map((value) => {
    const workload = accountRecord(value);
    exactKeys(workload, ["resourceKind", "bindAction", "unbindAction"]);
    const resourceKind = accountText(workload.resourceKind);
    if (!serviceAuthorizationResourceKinds.has(resourceKind)) throw new Error("INVALID_IAM_RESPONSE");
    const bindAction = serviceRoleAction(workload.bindAction, product);
    const unbindAction = serviceRoleAction(workload.unbindAction, product);
    if (bindAction === unbindAction) throw new Error("INVALID_IAM_RESPONSE");
    return { resourceKind, bindAction, unbindAction };
  });
  if (new Set(workloads.map((workload) => workload.resourceKind)).size !== workloads.length) throw new Error("INVALID_IAM_RESPONSE");
  return {
    id: accountIdentifier(wire.id),
    version: accountVersion(wire.version),
    spec: {
      product,
      servicePurpose: spec.servicePurpose as ServiceRoleTemplatePurpose,
      roleName: groupText(spec.roleName, 1, 64),
      roleDescription: groupText(spec.roleDescription, 0, 512),
      policyVersion: parsePolicyVersionReference(spec.policyVersion),
      workloads,
      maxSessionDurationSeconds: spec.maxSessionDurationSeconds
    },
    contentDigest: contentDigest(wire.contentDigest),
    status: wire.status
  };
}

function parseServiceRoleTemplateDirectory(value: unknown): ServiceRoleTemplateDirectory {
  const wire = accountRecord(value);
  exactKeys(wire, ["apiVersion", "kind", "items"]);
  requireAccountKind(wire, "ServiceRoleTemplateList");
  // Service templates and account directories have independent limits.
  if (!Array.isArray(wire.items) || wire.items.length > 116 ||
      new TextEncoder().encode(JSON.stringify(value)).byteLength > 256 * 1024) throw new Error("INVALID_IAM_RESPONSE");
  const items = wire.items.map(parseServiceRoleTemplate);
  if (items.some((item, index) => index > 0 && items[index - 1]!.id >= item.id)) throw new Error("INVALID_IAM_RESPONSE");
  return { items };
}

function parseServiceLinkedRole(value: unknown): ServiceLinkedRoleRelation {
  const wire = accountRecord(value);
  exactKeys(wire, ["apiVersion", "kind", "role", "template", "servicePrincipal", "permissionCeiling"]);
  requireAccountKind(wire, "ServiceLinkedRole");
  const servicePrincipal = accountRecord(wire.servicePrincipal);
  exactKeys(servicePrincipal, ["installationId", "principalId", "purpose"]);
  if (typeof servicePrincipal.purpose !== "string" || !serviceRolePurposes.has(servicePrincipal.purpose as ServiceRoleTemplatePurpose)) {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  return {
    role: parseRoleWithManagement(wire.role, "SERVICE_LINKED") as ServiceLinkedRoleMetadata,
    template: parseServiceRoleTemplateReference(wire.template),
    servicePrincipal: {
      installationId: accountIdentifier(servicePrincipal.installationId),
      principalId: accountIdentifier(servicePrincipal.principalId),
      purpose: servicePrincipal.purpose as ServiceRoleTemplatePurpose
    },
    permissionCeiling: parsePolicyVersionReference(wire.permissionCeiling)
  };
}

function parseWorkloadRoleBinding(value: unknown): WorkloadRoleBinding {
  const wire = accountRecord(value);
  exactKeys(wire, ["apiVersion", "kind", "id", "accountId", "roleId", "template", "workload", "status", "resourceVersion", "createdAt", "updatedAt"], ["revokedAt"]);
  requireAccountKind(wire, "WorkloadRoleBinding");
  const workload = accountRecord(wire.workload);
  exactKeys(workload, ["kind", "id"]);
  const kind = accountText(workload.kind);
  if (!serviceAuthorizationResourceKinds.has(kind)) throw new Error("INVALID_IAM_RESPONSE");
  const createdAt = accountTimestamp(wire.createdAt);
  const updatedAt = accountTimestamp(wire.updatedAt);
  const active = wire.status === "ACTIVE" && wire.resourceVersion === 1 && wire.revokedAt === undefined && timestampOrder(updatedAt) === timestampOrder(createdAt);
  const revokedAt = wire.revokedAt === undefined ? null : accountTimestamp(wire.revokedAt);
  const revoked = wire.status === "REVOKED" && wire.resourceVersion === 2 && revokedAt !== null &&
    timestampOrder(updatedAt) === timestampOrder(revokedAt) && timestampOrder(revokedAt) >= timestampOrder(createdAt);
  if (!active && !revoked) throw new Error("INVALID_IAM_RESPONSE");
  return {
    id: accountIdentifier(wire.id),
    accountId: accountIdentifier(wire.accountId),
    roleId: accountIdentifier(wire.roleId),
    template: parseServiceRoleTemplateReference(wire.template),
    workload: { kind, id: accountIdentifier(workload.id) },
    status: wire.status as WorkloadRoleBinding["status"],
    resourceVersion: accountVersion(wire.resourceVersion),
    createdAt,
    updatedAt,
    revokedAt
  };
}

function parseServiceLinkedRoleDirectory(value: unknown, accountId: string, after?: string): ServiceLinkedRoleDirectory {
  const wire = accountRecord(value);
  exactKeys(wire, ["apiVersion", "kind", "accountId", "items"], ["nextAfter"]);
  requireAccountKind(wire, "ServiceLinkedRoleList");
  if (accountIdentifier(wire.accountId) !== accountId || !Array.isArray(wire.items) || wire.items.length > 100 ||
      new TextEncoder().encode(JSON.stringify(value)).byteLength > 4 * 1024 * 1024) throw new Error("INVALID_IAM_RESPONSE");
  const items = wire.items.map((value) => {
    const item = accountRecord(value);
    exactKeys(item, ["relation", "bindingCount", "activeBindingCount"]);
    const relation = parseServiceLinkedRole(item.relation);
    if (relation.role.accountId !== accountId || typeof item.bindingCount !== "number" || !Number.isSafeInteger(item.bindingCount) || item.bindingCount < 1 ||
        typeof item.activeBindingCount !== "number" || !Number.isSafeInteger(item.activeBindingCount) || item.activeBindingCount < 0 || item.activeBindingCount > item.bindingCount) {
      throw new Error("INVALID_IAM_RESPONSE");
    }
    return { relation, bindingCount: item.bindingCount, activeBindingCount: item.activeBindingCount };
  });
  return { accountId, items, nextAfter: orderedDirectoryPage(items.map((item) => item.relation.role.id), wire.nextAfter, after) };
}

function parseServiceLinkedRoleAccess(value: unknown, accountId: string, roleId: string, after?: string): ServiceLinkedRoleAccess {
  const wire = accountRecord(value);
  exactKeys(wire, ["apiVersion", "kind", "relation", "bindings"], ["nextAfter"]);
  requireAccountKind(wire, "ServiceLinkedRoleAccess");
  if (!Array.isArray(wire.bindings) || wire.bindings.length > 100 ||
      new TextEncoder().encode(JSON.stringify(value)).byteLength > 512 * 1024) throw new Error("INVALID_IAM_RESPONSE");
  const relation = parseServiceLinkedRole(wire.relation);
  if (relation.role.accountId !== accountId || relation.role.id !== roleId) throw new Error("INVALID_IAM_RESPONSE");
  const bindings = wire.bindings.map(parseWorkloadRoleBinding);
  if (bindings.some((binding) => binding.accountId !== accountId || binding.roleId !== roleId ||
      binding.template.id !== relation.template.id || binding.template.version !== relation.template.version ||
      binding.template.contentDigest !== relation.template.contentDigest)) throw new Error("INVALID_IAM_RESPONSE");
  return { relation, bindings, nextAfter: orderedDirectoryPage(bindings.map((binding) => binding.id), wire.nextAfter, after) };
}

function parsePolicy(value: unknown): AccountPolicy {
  const wire = accountRecord(value);
  exactKeys(wire, ["apiVersion", "kind", "id", "management", "displayName", "scope", "status", "defaultVersionId", "resourceVersion", "createdAt", "updatedAt"], ["accountId"]);
  requireAccountKind(wire, "Policy");
  const management = wire.management as PolicyManagement;
  const status = wire.status as PolicyStatus;
  const scope = policyScope(wire.scope);
  if (
    (management !== "SYSTEM" && management !== "CUSTOMER") ||
    (status !== "ACTIVE" && status !== "RETIRED") ||
    (management === "SYSTEM" && (wire.accountId !== undefined || !String(wire.id).startsWith("system."))) ||
    (management === "CUSTOMER" && (typeof wire.accountId !== "string" || scope !== "TENANT" || String(wire.id).startsWith("system.")))
  ) throw new Error("INVALID_IAM_RESPONSE");
  return {
    id: accountText(wire.id),
    management,
    accountId: management === "CUSTOMER" ? accountText(wire.accountId) : null,
    displayName: accountText(wire.displayName),
    scope,
    status,
    defaultVersionId: accountText(wire.defaultVersionId),
    resourceVersion: accountVersion(wire.resourceVersion),
    createdAt: accountTimestamp(wire.createdAt),
    updatedAt: accountTimestamp(wire.updatedAt)
  };
}

function policyArray(value: unknown, maximum: number): unknown[] {
  if (!Array.isArray(value) || value.length < 1 || value.length > maximum) throw new Error("INVALID_IAM_RESPONSE");
  return value;
}

function policyDigest(value: unknown): string {
  if (typeof value !== "string" || !/^sha256:[a-f0-9]{64}$/.test(value)) throw new Error("INVALID_IAM_RESPONSE");
  return value;
}

const exactPolicyAction = /^[a-z][a-z0-9_-]{0,63}(\.[a-z][a-z0-9_-]{0,63}){1,4}$/;
const familyPolicyAction = /^[a-z][a-z0-9_-]{0,63}\.[a-z][a-z0-9_-]{0,63}\.\*$/;
// Resource kinds belong to the exact current product AuthorizationProfile.
// The console validates only the public wire grammar here; IAM validates the
// referenced Action/resource pairing against its signed current directory.
const productAuthorizationResourceKind = /^[A-Z][A-Z0-9_-]{0,63}$/;

function policyTagValue(value: unknown): string {
  const text = accountText(value);
  if (new TextEncoder().encode(text).length > 128 || text.trim() !== text || /\p{Cc}/u.test(text)) {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  return text;
}

function parsePolicyDocument(value: unknown): AccountPolicyDocument {
  const wire = accountRecord(value);
  exactKeys(wire, ["languageVersion", "scope", "statements"]);
  if (wire.languageVersion !== "1" || wire.scope !== "TENANT" || new TextEncoder().encode(JSON.stringify(wire)).length > 64 * 1024) {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  const statements: AccountPolicyDocument["statements"] = policyArray(wire.statements, 64).map((item) => {
    const statement = accountRecord(item);
    exactKeys(statement, ["sid", "effect", "actions", "resources"], ["conditions"]);
    const sid = accountIdentifier(statement.sid);
    const effect = statement.effect;
    if (effect !== "ALLOW" && effect !== "DENY") throw new Error("INVALID_IAM_RESPONSE");
    const actions = policyArray(statement.actions, 128).map((action) => {
      const id = accountText(action);
      if ((!exactPolicyAction.test(id) && !familyPolicyAction.test(id)) || id.length > 128) throw new Error("INVALID_IAM_RESPONSE");
      return id;
    });
    if (new Set(actions).size !== actions.length) throw new Error("INVALID_IAM_RESPONSE");
    const resources: AccountPolicyDocument["statements"][number]["resources"] = policyArray(statement.resources, 64).map((item) => {
      const resource = accountRecord(item);
      exactKeys(resource, ["kind", "match"], ["id"]);
      const match = accountText(resource.match);
      if (typeof resource.kind !== "string" || !productAuthorizationResourceKind.test(resource.kind) ||
          match !== "EXACT" && match !== "PREFIX_IN_AUTHORITY" && match !== "ANY_IN_AUTHORITY" ||
          match === "ANY_IN_AUTHORITY" && resource.id !== undefined ||
          match !== "ANY_IN_AUTHORITY" && resource.id === undefined) throw new Error("INVALID_IAM_RESPONSE");
      return { kind: resource.kind, match, ...(resource.id === undefined ? {} : { id: accountIdentifier(resource.id) }) };
    });
    if (new Set(resources.map((resource) => JSON.stringify(resource))).size !== resources.length) throw new Error("INVALID_IAM_RESPONSE");
    const conditions = statement.conditions === undefined ? undefined : policyArray(statement.conditions, 16).map((item) => {
      const condition = accountRecord(item);
      exactKeys(condition, ["key", "operator", "values"]);
      const key = accountText(condition.key);
      const operator = accountText(condition.operator);
      if ((key !== "iam.account-id" && key !== "iam.principal-id" && key !== "iam.current-time" &&
          key !== "request.source-ip" && key !== "request.tag/environment" && key !== "resource.tag/environment") ||
          (key === "iam.current-time"
            ? operator !== "DATE_GREATER_THAN_EQUALS" && operator !== "DATE_LESS_THAN"
            : key === "request.source-ip"
              ? operator !== "IP_ADDRESS" && operator !== "NOT_IP_ADDRESS"
              : operator !== "STRING_EQUALS" && operator !== "STRING_NOT_EQUALS")) throw new Error("INVALID_IAM_RESPONSE");
      const values = policyArray(condition.values, key === "iam.current-time" ? 1 : 16).map((entry) => {
        if (key === "iam.current-time") return accountTimestamp(entry);
        if (key === "request.source-ip") {
          const range = accountText(entry);
          if (!sourceCidrValid(range)) throw new Error("INVALID_IAM_RESPONSE");
          return range;
        }
        return key === "request.tag/environment" || key === "resource.tag/environment" ? policyTagValue(entry) : accountIdentifier(entry);
      });
      if (new Set(values).size !== values.length) throw new Error("INVALID_IAM_RESPONSE");
      return { key, operator, values };
    });
    if (conditions && new Set(conditions.map((condition) => JSON.stringify(condition))).size !== conditions.length) throw new Error("INVALID_IAM_RESPONSE");
    return { sid, effect, actions, resources, ...(conditions ? { conditions } : {}) };
  });
  if (new Set(statements.map((statement) => statement.sid)).size !== statements.length) throw new Error("INVALID_IAM_RESPONSE");
  return { languageVersion: "1", scope: "TENANT", statements };
}

function parsePolicyVersion(value: unknown, policyId: string): AccountPolicyVersion {
  const wire = accountRecord(value);
  exactKeys(wire, ["policyId", "versionId", "document", "contentDigest", "contractVersion"], ["compilation"]);
  if (accountIdentifier(wire.policyId) !== policyId) throw new Error("INVALID_IAM_RESPONSE");
  const versionId = accountIdentifier(wire.versionId);
  const document = parsePolicyDocument(wire.document);
  const contentDigest = policyDigest(wire.contentDigest);
  if (wire.contractVersion === 1 && wire.compilation === undefined) {
    if (document.statements.some((statement) => statement.actions.some((action) => familyPolicyAction.test(action)))) throw new Error("INVALID_IAM_RESPONSE");
    return { policyId, versionId, document, contentDigest, contractVersion: 1 };
  }
  if (wire.contractVersion !== 2 || wire.compilation === undefined) throw new Error("INVALID_IAM_RESPONSE");
  const compilation = accountRecord(wire.compilation);
  exactKeys(compilation, ["compilationVersion", "profiles", "resolvedStatements"]);
  if (compilation.compilationVersion !== "1" || new TextEncoder().encode(JSON.stringify(compilation)).length > 128 * 1024) {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  const profiles = policyArray(compilation.profiles, 16).map((item) => {
    const reference = accountRecord(item);
    exactKeys(reference, ["product", "revision", "contentDigest"]);
    if (typeof reference.product !== "string" || !/^[a-z][a-z0-9_-]{0,63}$/.test(reference.product)) throw new Error("INVALID_IAM_RESPONSE");
    return { product: reference.product, revision: accountVersion(reference.revision), contentDigest: policyDigest(reference.contentDigest) };
  });
  const resolvedStatements = policyArray(compilation.resolvedStatements, 64).map((item) => {
    const resolved = accountRecord(item);
    exactKeys(resolved, ["sid", "actions"]);
    const actions = policyArray(resolved.actions, 128).map((action) => accountText(action));
    if (actions.some((action) => !exactPolicyAction.test(action)) || new Set(actions).size !== actions.length) throw new Error("INVALID_IAM_RESPONSE");
    return { sid: accountIdentifier(resolved.sid), actions };
  });
  if (resolvedStatements.length !== document.statements.length ||
      new Set(resolvedStatements.map((item) => item.sid)).size !== resolvedStatements.length ||
      resolvedStatements.some((item) => !document.statements.some((statement) => statement.sid === item.sid)) ||
      new Set(profiles.map((item) => item.product)).size !== profiles.length) throw new Error("INVALID_IAM_RESPONSE");
  const products = new Set<string>();
  for (const statement of document.statements) {
    const resolved = resolvedStatements.find((item) => item.sid === statement.sid)!;
    const frozen = new Set(resolved.actions);
    if (statement.actions.some((action) => exactPolicyAction.test(action) && !frozen.has(action))) throw new Error("INVALID_IAM_RESPONSE");
    for (const action of resolved.actions) {
      const covered = statement.actions.some((authorAction) => authorAction === action ||
        familyPolicyAction.test(authorAction) && action.startsWith(authorAction.slice(0, -1)) &&
          !action.slice(authorAction.length - 1).includes("."));
      if (!covered) throw new Error("INVALID_IAM_RESPONSE");
      products.add(action.split(".")[0]!);
    }
    if (statement.actions.some((authorAction) => familyPolicyAction.test(authorAction) &&
        !resolved.actions.some((action) => action.startsWith(authorAction.slice(0, -1))))) throw new Error("INVALID_IAM_RESPONSE");
  }
  if (profiles.length !== products.size || profiles.some((item) => !products.has(item.product))) throw new Error("INVALID_IAM_RESPONSE");
  return { policyId, versionId, document, contentDigest, contractVersion: 2,
    compilation: { compilationVersion: "1", profiles, resolvedStatements } };
}

function parsePolicyDetail(value: unknown, accountId: string, policyId: string): AccountPolicyDetail {
  const wire = accountRecord(value);
  exactKeys(wire, ["apiVersion", "kind", "policy", "version"]);
  requireAccountKind(wire, "PolicyDetail");
  const policy = parsePolicy(wire.policy);
  if (policy.id !== policyId || policy.scope !== "TENANT" || policy.status !== "ACTIVE" ||
      policy.accountId !== null && policy.accountId !== accountId) throw new Error("INVALID_IAM_RESPONSE");
  const version = parsePolicyVersion(wire.version, policyId);
  if (version.versionId !== policy.defaultVersionId) throw new Error("INVALID_IAM_RESPONSE");
  return { policy, version };
}

function parsePolicyAccess(value: unknown, accountId: string, policyId: string): AccountPolicyAccess {
  const wire = accountRecord(value);
  exactKeys(wire, ["apiVersion", "kind", "detail", "capabilities"]);
  requireAccountKind(wire, "PolicyAccess");
  const detail = parsePolicyDetail(wire.detail, accountId, policyId);
  const resource = { kind: "POLICY" as const, id: detail.policy.id };
  const capabilities = parseCapabilities(wire.capabilities, [
    { action: "iam.policy.update", resource },
    { action: "iam.policy.delete", resource },
    { action: "iam.policy-version.list", resource },
    { action: "iam.policy-version.read", resource },
    { action: "iam.policy-version.create", resource },
    { action: "iam.policy-version.delete", resource },
    { action: "iam.policy.set-default-version", resource }
  ]);
  return { detail, capabilities };
}

function customerPolicyMutationTarget(source: AccountPolicy, accountId: string, resourceVersion: number) {
  if (source.management !== "CUSTOMER" || source.scope !== "TENANT" || source.status !== "ACTIVE" ||
      source.accountId !== accountIdentifier(accountId) || source.resourceVersion !== accountVersion(resourceVersion) ||
      resourceVersion === Number.MAX_SAFE_INTEGER) throw new Error("INVALID_IAM_REQUEST");
  return accountIdentifier(source.id);
}

function parseCreatedPolicyDetail(value: unknown, accountId: string, command: { displayName: string; document: AccountPolicyDocument }): AccountPolicyDetail {
  const wire = accountRecord(value);
  exactKeys(wire, ["apiVersion", "kind", "policy", "version"]);
  requireAccountKind(wire, "PolicyDetail");
  const policy = parsePolicy(wire.policy);
  const detail = parsePolicyDetail(value, accountId, policy.id);
  if (policy.management !== "CUSTOMER" || policy.accountId !== accountId || policy.status !== "ACTIVE" ||
      policy.displayName !== command.displayName ||
      comparablePolicyDocument(detail.version.document) !== comparablePolicyDocument(command.document)) throw new Error("INVALID_IAM_RESPONSE");
  return detail;
}

function parseCustomerVersionPolicy(value: unknown, accountId: string, policyId: string): AccountPolicy {
  const policy = parsePolicy(value);
  if (policy.id !== policyId || policy.management !== "CUSTOMER" || policy.accountId !== accountId ||
      policy.scope !== "TENANT" || policy.status !== "ACTIVE") throw new Error("INVALID_IAM_RESPONSE");
  return policy;
}

function parsePolicyVersionDirectory(value: unknown, accountId: string, policyId: string): AccountPolicyVersionDirectory {
  const wire = accountRecord(value);
  exactKeys(wire, ["apiVersion", "kind", "policy", "items"]);
  requireAccountKind(wire, "PolicyVersionList");
  const policy = parseCustomerVersionPolicy(wire.policy, accountId, policyId);
  const items = policyArray(wire.items, policyVersionLimit).map((item) => parsePolicyVersion(item, policyId));
  if (items.some((item, index) => index > 0 && items[index - 1]!.versionId >= item.versionId) ||
      !items.some((item) => item.versionId === policy.defaultVersionId)) throw new Error("INVALID_IAM_RESPONSE");
  return { policy, items };
}

function parsePolicyVersionDetail(value: unknown, accountId: string, policyId: string, versionId?: string): AccountPolicyDetail {
  const wire = accountRecord(value);
  exactKeys(wire, ["apiVersion", "kind", "policy", "version"]);
  requireAccountKind(wire, "PolicyVersionDetail");
  const policy = parseCustomerVersionPolicy(wire.policy, accountId, policyId);
  const version = parsePolicyVersion(wire.version, policyId);
  if (versionId !== undefined && version.versionId !== versionId) throw new Error("INVALID_IAM_RESPONSE");
  return { policy, version };
}

// Compare a publish response with the submitted declaration after the
// contract's order-insensitive sets are sorted. This verifies response
// identity; IAM alone validates action/resource/condition semantics.
function comparablePolicyDocument(document: AccountPolicyDocument): string {
  const compare = (left: string, right: string) => left < right ? -1 : left > right ? 1 : 0;
  return JSON.stringify({ languageVersion: document.languageVersion, scope: document.scope,
    statements: document.statements.map((statement) => ({ sid: statement.sid, effect: statement.effect,
      actions: [...statement.actions].sort(),
      resources: statement.resources.map((resource) => ({ kind: resource.kind, match: resource.match, ...(resource.id === undefined ? {} : { id: resource.id }) }))
        .sort((left, right) => compare(`${left.kind}\0${left.match}\0${left.id ?? ""}`, `${right.kind}\0${right.match}\0${right.id ?? ""}`)),
      ...(statement.conditions?.length ? { conditions: statement.conditions.map((condition) => ({ key: condition.key,
        operator: condition.operator, values: [...condition.values].sort() }))
        .sort((left, right) => compare(`${left.key}\0${left.operator}`, `${right.key}\0${right.operator}`)) } : {})
    })).sort((left, right) => compare(left.sid, right.sid)) });
}

function parsePolicyDirectory(value: unknown, expectedScope: PolicyScope): PolicyDirectory {
  const wire = accountRecord(value);
  exactKeys(wire, ["apiVersion", "kind", "accountId", "scope", "items"], ["installationId"]);
  requireAccountKind(wire, "PolicyList");
  if (
    wire.scope !== expectedScope ||
    !Array.isArray(wire.items) ||
    wire.items.length > 256 ||
    (expectedScope === "TENANT" && wire.installationId !== undefined) ||
    (expectedScope === "INSTALLATION" && typeof wire.installationId !== "string")
  ) throw new Error("INVALID_IAM_RESPONSE");
  const accountId = accountText(wire.accountId);
  const items = wire.items.map(parsePolicy);
  if (
    items.some((policy) => policy.scope !== expectedScope || (policy.accountId !== null && policy.accountId !== accountId)) ||
    items.some((policy, index) => index > 0 && items[index - 1]!.id >= policy.id) ||
    new Set(items.map((policy) => policy.id)).size !== items.length
  ) throw new Error("INVALID_IAM_RESPONSE");
  return { accountId, scope: expectedScope, installationId: expectedScope === "INSTALLATION" ? accountText(wire.installationId) : null, items };
}

function parseUserPermissionBoundary(value: unknown, accountId: string, userId: string): UserPermissionBoundary {
  const wire = accountRecord(value);
  exactKeys(wire, ["apiVersion", "kind", "accountId", "userId", "resourceVersion", "policy"]);
  requireAccountKind(wire, "UserPermissionBoundary");
  if (accountIdentifier(wire.accountId) !== accountId || accountIdentifier(wire.userId) !== userId) throw new Error("INVALID_IAM_RESPONSE");
  const resourceVersion = accountVersion(wire.resourceVersion);
  if (wire.policy === null) return { accountId, userId, resourceVersion, policy: null };
  const policy = accountRecord(wire.policy);
  exactKeys(policy, ["policyId", "versionId", "contentDigest"]);
  if (typeof policy.contentDigest !== "string" || !/^sha256:[a-f0-9]{64}$/.test(policy.contentDigest)) throw new Error("INVALID_IAM_RESPONSE");
  return { accountId, userId, resourceVersion, policy: {
    policyId: accountIdentifier(policy.policyId),
    versionId: accountIdentifier(policy.versionId),
    contentDigest: policy.contentDigest
  } };
}

function parseFederationSource(wire: Record<string, unknown>): FederationSource {
  const providerId = accountText(wire.providerId);
  if (!validProviderId(providerId) || (wire.protocol !== "OIDC" && wire.protocol !== "SAML")) throw new Error("INVALID_IAM_RESPONSE");
  return { providerId, protocol: wire.protocol };
}

function parseFederationDirectory(value: unknown): FederationProvider[] {
  const wire = accountRecord(value);
  exactKeys(wire, ["providers"]);
  if (!Array.isArray(wire.providers)) throw new Error("INVALID_IAM_RESPONSE");
  const providers = wire.providers.map(item => {
    const provider = accountRecord(item);
    exactKeys(provider, ["providerId", "displayName", "protocol", "issuer", "enabled", "version", "bindings"]);
    if (typeof provider.enabled !== "boolean" || typeof provider.version !== "number" ||
        !Number.isSafeInteger(provider.version) || provider.version < 0 || !Array.isArray(provider.bindings) ||
        provider.bindings.length > 100) throw new Error("INVALID_IAM_RESPONSE");
    const bindings = provider.bindings.map(entry => {
      const binding = accountRecord(entry);
      exactKeys(binding, ["userId", "subject"]);
      return { subject: accountText(binding.subject), userId: accountIdentifier(binding.userId) };
    });
    if (!validFederationBindings(bindings)) throw new Error("INVALID_IAM_RESPONSE");
    return { ...parseFederationSource(provider), displayName: groupText(provider.displayName, 1, 128),
      issuer: groupText(provider.issuer, 1, 2048), enabled: provider.enabled, version: provider.version, bindings };
  });
  if (new Set(providers.map(p => p.providerId)).size !== providers.length) throw new Error("INVALID_IAM_RESPONSE");
  return providers;
}

const federationPath = "/api/iam/v1/auth/federation";
export const httpFederationRepository = {
  async list(credential: string, signal: AbortSignal) {
    return parseFederationDirectory(await requestJSON<unknown>(federationPath, {
      headers: accountHeaders(credential), redirect: "error", signal
    }));
  },
  async replace(credential: string, providerId: string, command: {
    requestId: string; expectedVersion: number; enabled: boolean; bindings: FederationBinding[];
  }) {
    if (!validProviderId(providerId) || !validFederationBindings(command.bindings) || (command.enabled && !command.bindings.length)) {
      throw new Error("INVALID_FEDERATION_CHANGE");
    }
    const providers = parseFederationDirectory(await requestJSON<unknown>(federationPath + "/" + encodeURIComponent(providerId), {
      method: "POST", headers: { ...accountHeaders(credential), "Content-Type": "application/json" }, redirect: "error",
      body: JSON.stringify({ requestId: command.requestId, expectedVersion: command.expectedVersion, enabled: command.enabled,
        bindings: command.bindings.map(({ subject, userId }) => ({ subject, userId })) })
    }));
    const updated = providers.find(p => p.providerId === providerId);
    if (!updated || updated.version <= command.expectedVersion || updated.enabled !== command.enabled ||
        updated.bindings.length !== command.bindings.length || !command.bindings.every(({ subject, userId }) =>
          updated.bindings.some(binding => binding.subject === subject && binding.userId === userId))) throw new Error("INVALID_IAM_RESPONSE");
    return providers;
  }
};

// Only the same-origin IAM response can delegate navigation. No callback
// parameter, issuer label or locally supplied return URL can select the IdP.
function federationDestination(value: unknown) {
  const wire = accountRecord(value);
  exactKeys(wire, ["redirectUrl"]);
  const redirect = accountText(wire.redirectUrl);
  if (!/^https:\/\/[^/]/i.test(redirect) || /[\s\\]/u.test(redirect) || /\p{Cc}/u.test(redirect)) throw new Error("INVALID_IAM_RESPONSE");
  const url = new URL(redirect);
  if (url.protocol !== "https:" || url.username || url.password || url.hash) throw new Error("INVALID_IAM_RESPONSE");
  return url.href;
}

function parseAccountIdentity(value: unknown): AccountIdentity {
  const wire = accountRecord(value);
  exactKeys(wire, ["apiVersion", "kind", "account", "user", "identityKind", "policySources", "permissionBoundary", "capabilities"], ["enterpriseAdministrator", "federation"]);
  requireAccountKind(wire, "CurrentIdentity");
  const source = "federation" in wire ? accountRecord(wire.federation) : undefined;
  if (source) {
    exactKeys(source, ["providerId", "protocol"]);
    if (wire.identityKind !== "USER") throw new Error("INVALID_IAM_RESPONSE");
  }
  if (wire.enterpriseAdministrator !== undefined && (typeof wire.enterpriseAdministrator !== "boolean" ||
      wire.enterpriseAdministrator && wire.identityKind !== "USER")) throw new Error("INVALID_IAM_RESPONSE");
  if (!Array.isArray(wire.policySources) || wire.policySources.length > 256 ||
      (wire.identityKind !== "ROOT_IDENTITY" && wire.identityKind !== "USER")) throw new Error("INVALID_IAM_RESPONSE");
  const account = parseAccount(wire.account);
  const user = parseUser(wire.user);
  const permissionBoundary = parseUserPermissionBoundary(wire.permissionBoundary, account.id, user.id);
  const policySources = wire.policySources.map(parsePolicyGrantSource);
  const accountResource = { kind: "ACCOUNT" as const, id: account.id };
  const capabilities = parseCapabilities(wire.capabilities, [
    { action: "iam.account.create", resource: { kind: "ACCOUNT", id: "collection" } },
    { action: "iam.account.read", resource: { kind: "ACCOUNT", id: "collection" } },
    { action: "iam.account.alias-set", resource: accountResource },
    { action: "iam.user.list", resource: accountResource },
    { action: "iam.user.create", resource: accountResource },
    { action: "iam.policy.list", resource: accountResource },
    { action: "iam.group.list", resource: accountResource },
    { action: "iam.group.create", resource: accountResource },
    { action: "iam.role.list", resource: accountResource },
    { action: "iam.role.create", resource: accountResource },
    { action: "iam.access-key.list", resource: { kind: "USER", id: user.id } },
    { action: "iam.access-analyzer.list", resource: accountResource },
    { action: "iam.access-analyzer.create", resource: accountResource },
    { action: "iam.security-report.create", resource: accountResource },
    { action: "iam.service-role-template.list", resource: accountResource },
    { action: "iam.service-linked-role.list", resource: accountResource },
    { action: "iam.security-settings.read", resource: accountResource },
    { action: "iam.security-settings.update", resource: accountResource },
    { action: "iam.policy.create", resource: accountResource }
  ]);
  if (
    account.id !== user.accountId ||
    permissionBoundary.resourceVersion !== user.resourceVersion ||
    (wire.identityKind === "ROOT_IDENTITY" && permissionBoundary.policy !== null) ||
    (wire.identityKind === "ROOT_IDENTITY") !== (account.rootIdentity.principalId === user.id) ||
    policySources.some((source) => source.attachment.accountId !== user.accountId ||
      (source.kind === "DIRECT"
        ? source.attachment.target.id !== user.id
        : source.membership.userId !== user.id || wire.identityKind !== "USER")) ||
    policySources.some((source, index) => index > 0 && policySources[index - 1]!.attachment.id >= source.attachment.id)
  ) throw new Error("INVALID_IAM_RESPONSE");
  return { account, user, identityKind: wire.identityKind, policySources, permissionBoundary, capabilities,
    ...(source && { federation: parseFederationSource(source) }),
    ...(wire.enterpriseAdministrator === true ? { enterpriseAdministrator: true } : {}) };
}

function parseUserAccess(value: unknown): UserAccess {
  const wire = accountRecord(value);
  exactKeys(wire, ["user", "policyAttachments", "capabilities"]);
  if (!Array.isArray(wire.policyAttachments) || wire.policyAttachments.length > 256) throw new Error("INVALID_IAM_RESPONSE");
  const user = parseUser(wire.user);
  const policyAttachments = wire.policyAttachments.map(parsePolicyAttachment);
  if (
    policyAttachments.some((attachment) => attachment.target.id !== user.id || attachment.accountId !== user.accountId) ||
    new Set(policyAttachments.map((attachment) => attachment.id)).size !== policyAttachments.length ||
    new Set(policyAttachments.map((attachment) => attachment.policyId)).size !== policyAttachments.length
  ) throw new Error("INVALID_IAM_RESPONSE");
  const capabilities = parseCapabilities(wire.capabilities, [
    { action: "iam.user.read", resource: { kind: "USER", id: user.id } },
    { action: "iam.user.update", resource: { kind: "USER", id: user.id } },
    { action: "iam.user.delete", resource: { kind: "USER", id: user.id } },
    { action: "iam.user.permission-boundary.set", resource: { kind: "USER", id: user.id } },
    { action: "iam.user.permission-boundary.remove", resource: { kind: "USER", id: user.id } },
    { action: "iam.user.set-status", resource: { kind: "USER", id: user.id } },
    { action: "iam.user.reset-password", resource: { kind: "USER", id: user.id } },
    { action: "iam.policy-attachment.create", resource: { kind: "USER", id: user.id } },
    { action: "iam.platform-policy-attachment.create", resource: { kind: "USER", id: user.id } },
    ...policyAttachments.map((attachment) => ({
      action: attachment.scope === "INSTALLATION" ? "iam.platform-policy-attachment.revoke" as const : "iam.policy-attachment.revoke" as const,
      resource: { kind: "POLICY_ATTACHMENT" as const, id: attachment.id }
    }))
  ]);
  return { user, policyAttachments, capabilities };
}

function parseAccountAccess(value: unknown): AccountAccess {
  const wire = accountRecord(value);
  exactKeys(wire, ["account", "capabilities"]);
  const account = parseAccount(wire.account);
  const capabilities = parseCapabilities(wire.capabilities, [
    { action: "iam.account.set-status", resource: { kind: "ACCOUNT", id: account.id } },
    { action: "iam.account.recover-root-credentials", resource: { kind: "ACCOUNT", id: account.id } }
  ]);
  return { account, capabilities };
}

function accountPage<T>(value: unknown, kind: string, parse: (item: unknown) => T, identifier: (item: T) => string, after?: string): DirectoryPage<T> {
  const wire = accountRecord(value);
  exactKeys(wire, ["apiVersion", "kind", "items"], ["nextAfter"]);
  requireAccountKind(wire, kind);
  if (!Array.isArray(wire.items) || wire.items.length > 100) throw new Error("INVALID_IAM_RESPONSE");
  const items = wire.items.map(parse);
  return { items, nextAfter: orderedDirectoryPage(items.map(identifier), wire.nextAfter, after) };
}

function accountHeaders(credential: string): HeadersInit { return { Authorization: `Bearer ${credential}` }; }

function parseAccountPasswordSettings(value: unknown): AccountPasswordSettings {
  const wire = accountRecord(value);
  const base = ["minimumLength", "requireLowercase", "requireUppercase", "requireDigit", "requireSymbol", "historyCount"];
  exactKeys(wire, [...base, "maxAgeDays", "expiryMode"]);
  if (!Number.isSafeInteger(wire.minimumLength) || (wire.minimumLength as number) < 15 || (wire.minimumLength as number) > 128 ||
      !Number.isSafeInteger(wire.historyCount) || (wire.historyCount as number) < 0 || (wire.historyCount as number) > 24 ||
      typeof wire.requireLowercase !== "boolean" || typeof wire.requireUppercase !== "boolean" ||
      typeof wire.requireDigit !== "boolean" || typeof wire.requireSymbol !== "boolean") throw new Error("INVALID_IAM_RESPONSE");
  if (!Number.isSafeInteger(wire.maxAgeDays) || (wire.maxAgeDays as number) < 0 || (wire.maxAgeDays as number) > 365 ||
      (wire.expiryMode !== "CHANGE_PASSWORD" && wire.expiryMode !== "ADMIN_RESET")) throw new Error("INVALID_IAM_RESPONSE");
  return {
    minimumLength: wire.minimumLength as number, historyCount: wire.historyCount as number,
    requireLowercase: wire.requireLowercase, requireUppercase: wire.requireUppercase,
    requireDigit: wire.requireDigit, requireSymbol: wire.requireSymbol,
    maxAgeDays: wire.maxAgeDays as number,
    expiryMode: wire.expiryMode as AccountPasswordSettings["expiryMode"]
  };
}

function parseRetainedAccountPasswordSettings(value: unknown): NonNullable<RetainedAccountSecuritySettings["password"]> {
  const wire = accountRecord(value);
  const base = ["minimumLength", "requireLowercase", "requireUppercase", "requireDigit", "requireSymbol", "historyCount"];
  exactKeys(wire, base, ["maxAgeDays", "expiryMode"]);
  const current = wire.maxAgeDays === undefined && wire.expiryMode === undefined ? null : parseAccountPasswordSettings(wire);
  if (current) return current;
  if (!Number.isSafeInteger(wire.minimumLength) || (wire.minimumLength as number) < 15 || (wire.minimumLength as number) > 128 ||
      !Number.isSafeInteger(wire.historyCount) || (wire.historyCount as number) < 0 || (wire.historyCount as number) > 24 ||
      typeof wire.requireLowercase !== "boolean" || typeof wire.requireUppercase !== "boolean" ||
      typeof wire.requireDigit !== "boolean" || typeof wire.requireSymbol !== "boolean") throw new Error("INVALID_IAM_RESPONSE");
  return { minimumLength: wire.minimumLength as number, historyCount: wire.historyCount as number,
    requireLowercase: wire.requireLowercase, requireUppercase: wire.requireUppercase,
    requireDigit: wire.requireDigit, requireSymbol: wire.requireSymbol };
}

function parseAccountSessionSettings(value: unknown): AccountSessionSettings {
  const wire = accountRecord(value);
  exactKeys(wire, ["idleTimeoutMinutes"]);
  if (!Number.isSafeInteger(wire.idleTimeoutMinutes) || (wire.idleTimeoutMinutes as number) < 5 || (wire.idleTimeoutMinutes as number) > 60) {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  return { idleTimeoutMinutes: wire.idleTimeoutMinutes as number };
}

function parseAccountSecuritySettings(value: unknown, expectedAccountId: string): AccountSecuritySettings {
  const wire = accountRecord(value);
  const base = ["apiVersion", "kind", "accountId", "resourceVersion", "mfa", "updatedAt"];
  exactKeys(wire, [...base, "password", "session", "accessKeyNetwork"]);
  requireAccountKind(wire, "AccountSecuritySettings");
  const accountId = accountIdentifier(wire.accountId);
  const mfa = accountRecord(wire.mfa);
  exactKeys(mfa, ["requiredForUsers"]);
  if (accountId !== accountIdentifier(expectedAccountId) || typeof mfa.requiredForUsers !== "boolean") throw new Error("INVALID_IAM_RESPONSE");
  if (wire.password === null || wire.session === null || wire.accessKeyNetwork === null) throw new Error("INVALID_IAM_RESPONSE");
  return { accountId, resourceVersion: accountVersion(wire.resourceVersion), mfa: { requiredForUsers: mfa.requiredForUsers },
    password: parseAccountPasswordSettings(wire.password), session: parseAccountSessionSettings(wire.session),
    accessKeyNetwork: parseAccessKeyNetworkRestrictions(wire.accessKeyNetwork),
    updatedAt: accountTimestamp(wire.updatedAt) };
}

function parseRetainedAccountSecuritySettings(value: unknown, expectedAccountId: string): RetainedAccountSecuritySettings {
  const wire = accountRecord(value);
  exactKeys(wire, ["apiVersion", "kind", "accountId", "resourceVersion", "mfa", "updatedAt"], ["password", "session", "accessKeyNetwork"]);
  requireAccountKind(wire, "AccountSecuritySettings");
  const accountId = accountIdentifier(wire.accountId);
  const mfa = accountRecord(wire.mfa);
  exactKeys(mfa, ["requiredForUsers"]);
  if (accountId !== accountIdentifier(expectedAccountId) || typeof mfa.requiredForUsers !== "boolean") throw new Error("INVALID_IAM_RESPONSE");
  return { accountId, resourceVersion: accountVersion(wire.resourceVersion), mfa: { requiredForUsers: mfa.requiredForUsers },
    password: wire.password === undefined ? null : parseRetainedAccountPasswordSettings(wire.password),
    session: wire.session === undefined ? null : parseAccountSessionSettings(wire.session),
    accessKeyNetwork: wire.accessKeyNetwork === undefined ? null : parseAccessKeyNetworkRestrictions(wire.accessKeyNetwork),
    updatedAt: accountTimestamp(wire.updatedAt) };
}

function parseAccountSecuritySettingsChange(value: unknown, accountId: string, requestId: string, intent: SecuritySettingsUpdateIntent): AccountSecuritySettingsChange {
  const wire = accountRecord(value);
  exactKeys(wire, ["apiVersion", "kind", "requestId", "expectedResourceVersion", "settings", "callerSessionEnded"]);
  requireAccountKind(wire, "AccountSecuritySettingsChange");
  const settings = parseRetainedAccountSecuritySettings(wire.settings, accountId);
  if (settings.password === null || settings.session === null || settings.accessKeyNetwork === null) throw new Error("INVALID_IAM_RESPONSE");
  if (accountIdentifier(wire.requestId) !== requestId || accountVersion(wire.expectedResourceVersion) !== intent.expectedResourceVersion ||
      settings.resourceVersion !== intent.expectedResourceVersion + 1 || settings.mfa.requiredForUsers !== intent.mfa.requiredForUsers ||
      !accountPasswordSettingsEqual(settings.password as AccountPasswordSettings, intent.password) || settings.session.idleTimeoutMinutes !== intent.session.idleTimeoutMinutes ||
      !accessKeyNetworkRestrictionsEqual(settings.accessKeyNetwork, intent.accessKeyNetwork) ||
      wire.callerSessionEnded !== true) throw new Error("INVALID_IAM_RESPONSE");
  return { requestId, expectedResourceVersion: intent.expectedResourceVersion, settings, callerSessionEnded: true };
}

function parseAccountSecuritySettingsUpdate(value: unknown, accountId: string, requestId: string, intent: SecuritySettingsUpdateIntent): AccountSecuritySettingsUpdate {
  const wire = accountRecord(value);
  exactKeys(wire, ["outcome", "change"]);
  if (wire.outcome !== "APPLIED" && wire.outcome !== "EQUAL_REPLAY") throw new Error("INVALID_IAM_RESPONSE");
  return { outcome: wire.outcome, change: parseAccountSecuritySettingsChange(wire.change, accountId, requestId, intent) };
}

function securityReportCount(value: unknown, maximum: number): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0 || value > maximum) throw new Error("INVALID_IAM_RESPONSE");
  return value;
}

function securityReportDigest(value: unknown): string {
  const result = accountText(value);
  if (!/^sha256:[0-9a-f]{64}$/.test(result)) throw new Error("INVALID_IAM_RESPONSE");
  return result;
}

function parseAccountSecurityReportMetadata(value: unknown, expectedAccountId: string, expectedReportId?: string): AccountSecurityReportMetadata {
  const wire = accountRecord(value);
  exactKeys(wire, ["apiVersion", "kind", "id", "accountId", "formatVersion", "observedAt", "expiresAt", "documentDigest", "csvContentDigest", "userCount", "accessKeyCount", "rowCount", "csvBytes"]);
  requireAccountKind(wire, "AccountSecurityReportMetadata");
  const id = accountIdentifier(wire.id);
  const accountId = accountIdentifier(wire.accountId);
  const observedAt = accountTimestamp(wire.observedAt);
  const expiresAt = accountTimestamp(wire.expiresAt);
  const userCount = securityReportCount(wire.userCount, accountSecurityReportLimits.users);
  const accessKeyCount = securityReportCount(wire.accessKeyCount, accountSecurityReportLimits.accessKeys);
  const rowCount = securityReportCount(wire.rowCount, accountSecurityReportLimits.rows);
  const csvBytes = securityReportCount(wire.csvBytes, accountSecurityReportLimits.csvBytes);
  const formatVersion = wire.formatVersion;
  const retentionMicros = BigInt(accountSecurityReportLimits.retainedDays * 24 * 60 * 60) * 1_000_000n;
  if (accountId !== accountIdentifier(expectedAccountId) || expectedReportId !== undefined && id !== accountIdentifier(expectedReportId) || formatVersion !== 1 && formatVersion !== 2 ||
      timestampMicros(expiresAt) - timestampMicros(observedAt) !== retentionMicros || rowCount !== 1 + userCount + accessKeyCount || csvBytes < 1) {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  return { apiVersion: "iam.matrix.xiak.com/v1", kind: "AccountSecurityReportMetadata", id, accountId, formatVersion,
    observedAt, expiresAt, documentDigest: securityReportDigest(wire.documentDigest), csvContentDigest: securityReportDigest(wire.csvContentDigest),
    userCount, accessKeyCount, rowCount, csvBytes };
}

function parseSecurityReportObservation(value: unknown, createdAt: string, observedAt: string): SecurityReportTimeObservation {
  const wire = accountRecord(value);
  exactKeys(wire, ["state"], ["observedAt"]);
  if (wire.state !== "OBSERVED" && wire.state !== "NOT_OBSERVED_IN_RETAINED_IAM_STATE" && wire.state !== "UNKNOWN") throw new Error("INVALID_IAM_RESPONSE");
  if (wire.state !== "OBSERVED") {
    if (wire.observedAt !== undefined) throw new Error("INVALID_IAM_RESPONSE");
    return { state: wire.state };
  }
  const timestamp = accountTimestamp(wire.observedAt);
  if (timestampOrder(timestamp) < timestampOrder(createdAt) || timestampOrder(timestamp) > timestampOrder(observedAt)) throw new Error("INVALID_IAM_RESPONSE");
  return { state: wire.state, observedAt: timestamp };
}

function parseSecurityReportMFA(value: unknown): SecurityReportMFAState {
  const wire = accountRecord(value);
  exactKeys(wire, ["enrollmentState"], ["factorRevision"]);
  if (wire.enrollmentState !== "NEVER_BOUND" && wire.enrollmentState !== "BOUND" && wire.enrollmentState !== "RECOVERY_REQUIRED" &&
      wire.enrollmentState !== "REMOVED" && wire.enrollmentState !== "UNKNOWN") throw new Error("INVALID_IAM_RESPONSE");
  if (wire.enrollmentState === "UNKNOWN") {
    if (wire.factorRevision !== undefined) throw new Error("INVALID_IAM_RESPONSE");
    return { enrollmentState: wire.enrollmentState };
  }
  const factorRevision = accountVersion(wire.factorRevision);
  if (wire.enrollmentState === "NEVER_BOUND" && factorRevision !== 1) throw new Error("INVALID_IAM_RESPONSE");
  return { enrollmentState: wire.enrollmentState, factorRevision };
}

function parseSecurityReportUser(value: unknown, observedAt: string): SecurityReportUser {
  const wire = accountRecord(value);
  exactKeys(wire, ["id", "loginName", "displayName", "status", "root", "resourceVersion", "createdAt", "mfa", "lastPasswordLogin"], ["mustChangePassword"]);
  const id = accountIdentifier(wire.id);
  const loginName = accountText(wire.loginName);
  const displayName = groupText(wire.displayName, 1, 128);
  const createdAt = accountTimestamp(wire.createdAt);
  if (!/^[a-z][a-z0-9._-]{2,63}$/.test(loginName) || wire.status !== "ACTIVE" && wire.status !== "DISABLED" ||
      typeof wire.root !== "boolean" || wire.mustChangePassword !== undefined && typeof wire.mustChangePassword !== "boolean" ||
      timestampOrder(createdAt) > timestampOrder(observedAt)) throw new Error("INVALID_IAM_RESPONSE");
  return { id, loginName, displayName, status: wire.status, root: wire.root,
    ...(wire.mustChangePassword === true ? { mustChangePassword: true } : {}), resourceVersion: accountVersion(wire.resourceVersion), createdAt,
    mfa: parseSecurityReportMFA(wire.mfa), lastPasswordLogin: parseSecurityReportObservation(wire.lastPasswordLogin, createdAt, observedAt) };
}

function parseSecurityReportAccessKey(value: unknown, observedAt: string, formatVersion: 1 | 2): SecurityReportAccessKey {
  const wire = accountRecord(value);
  exactKeys(wire, ["id", "userId", "status", "networkRestrictions", "resourceVersion", "createdAt", ...(formatVersion === 2 ? ["credentialState"] : [])], ["lastAuthorization"]);
  const createdAt = accountTimestamp(wire.createdAt);
  if (wire.status !== "ENABLED" && wire.status !== "DISABLED" || timestampOrder(createdAt) > timestampOrder(observedAt)) throw new Error("INVALID_IAM_RESPONSE");
  if (formatVersion === 2 && wire.credentialState !== "CURRENT" && wire.credentialState !== "RECOVERY_FENCED") throw new Error("INVALID_IAM_RESPONSE");
  const usage = parseAccessKeyUsage({ observedAt, ...(wire.lastAuthorization === undefined ? {} : { lastAuthorization: wire.lastAuthorization }) });
  if (usage.lastAuthorization && timestampOrder(usage.lastAuthorization.evaluatedAt) < timestampOrder(createdAt)) throw new Error("INVALID_IAM_RESPONSE");
  return { id: accountIdentifier(wire.id), userId: accountIdentifier(wire.userId), status: wire.status,
    ...(formatVersion === 2 ? { credentialState: wire.credentialState as "CURRENT" | "RECOVERY_FENCED" } : {}),
    networkRestrictions: parseAccessKeyNetworkRestrictions(wire.networkRestrictions), resourceVersion: accountVersion(wire.resourceVersion), createdAt,
    ...(usage.lastAuthorization ? { lastAuthorization: usage.lastAuthorization } : {}) };
}

function parseAccountSecurityReport(value: unknown, accountId: string, reportId?: string): AccountSecurityReport {
  const wire = accountRecord(value);
  exactKeys(wire, ["metadata", "accountSecuritySettingsVersion", "coverage", "users", "accessKeys"]);
  const metadata = parseAccountSecurityReportMetadata(wire.metadata, accountId, reportId);
  if (!Array.isArray(wire.coverage) || wire.coverage.length !== accountSecurityReportCoverage.length || !Array.isArray(wire.users) || !Array.isArray(wire.accessKeys)) {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  const coverage = wire.coverage.map((value, index) => {
    const item = accountRecord(value);
    exactKeys(item, ["source", "state"]);
    const expected = accountSecurityReportCoverage[index]!;
    if (item.source !== expected[0] || item.state !== expected[1]) throw new Error("INVALID_IAM_RESPONSE");
    return { source: expected[0], state: expected[1] };
  });
  const users = wire.users.map((item) => parseSecurityReportUser(item, metadata.observedAt));
  const accessKeys = wire.accessKeys.map((item) => parseSecurityReportAccessKey(item, metadata.observedAt, metadata.formatVersion));
  if (users.length !== metadata.userCount || accessKeys.length !== metadata.accessKeyCount || users.filter((user) => user.root).length !== 1 ||
      users.some((user, index) => index > 0 && users[index - 1]!.id >= user.id) ||
      accessKeys.some((key, index) => index > 0 && accessKeys[index - 1]!.id >= key.id) ||
      accessKeys.some((key) => !users.some((user) => user.id === key.userId))) throw new Error("INVALID_IAM_RESPONSE");
  return { metadata, accountSecuritySettingsVersion: accountVersion(wire.accountSecuritySettingsVersion), coverage, users, accessKeys };
}

function parseAccountSecurityReportAccess(value: unknown, accountId: string, reportId: string): AccountSecurityReportAccess {
  const wire = accountRecord(value);
  exactKeys(wire, ["apiVersion", "kind", "report", "capabilities"]);
  requireAccountKind(wire, "AccountSecurityReportDetail");
  const report = parseAccountSecurityReport(wire.report, accountId, reportId);
  return { report, capabilities: parseCapabilities(wire.capabilities, [{
    action: "iam.security-report.download",
    resource: { kind: "SECURITY_REPORT", id: report.metadata.id }
  }]) };
}

function parseAccountSecurityReportCreation(value: unknown, accountId: string, requestId: string): AccountSecurityReportCreation {
  const wire = accountRecord(value);
  exactKeys(wire, ["outcome", "metadata"]);
  if (wire.outcome !== "APPLIED" && wire.outcome !== "EQUAL_REPLAY" || !requestId) throw new Error("INVALID_IAM_RESPONSE");
  const metadata = parseAccountSecurityReportMetadata(wire.metadata, accountId);
  if (metadata.formatVersion !== 2) throw new Error("INVALID_IAM_RESPONSE");
  return { outcome: wire.outcome, metadata };
}

async function createAccountSecurityReport(credential: string, accountId: string, requestId: string): Promise<AccountSecurityReportCreation> {
  const response = await requestPlatform("/api/iam/v1/account/security-reports", {
    method: "POST",
    cache: "no-store",
    headers: { ...accountHeaders(credential), Accept: "application/json", "Content-Type": "application/json" },
    body: JSON.stringify({ formatVersion: 2, requestId })
  });
  let body: unknown;
  try { body = await response.json(); }
  catch { throw new HttpProblem(response.status, "INVALID_PLATFORM_RESPONSE"); }
  if (!response.ok) {
    const code = body && typeof body === "object" && "code" in body && typeof body.code === "string" ? body.code : "PLATFORM_REQUEST_REJECTED";
    throw new HttpProblem(response.status, code);
  }
  const result = parseAccountSecurityReportCreation(body, accountId, requestId);
  if (result.outcome === "APPLIED" ? response.status !== 201 : response.status !== 200) throw new Error("INVALID_IAM_RESPONSE");
  return result;
}

async function rejectedSecurityReportResponse(response: Response): Promise<never> {
  let code = "PLATFORM_REQUEST_REJECTED";
  try {
    const body = await response.json() as unknown;
    if (body && typeof body === "object" && "code" in body && typeof body.code === "string") code = body.code;
  } catch { /* The status remains authoritative when the error body is not JSON. */ }
  throw new HttpProblem(response.status, code);
}

async function readAccountSecurityReport(credential: string, accountId: string, reportId: string): Promise<AccountSecurityReportAccess> {
  const response = await requestPlatform(`/api/iam/v1/account/security-reports/${encodeURIComponent(reportId)}`, {
    cache: "no-store",
    headers: { ...accountHeaders(credential), Accept: "application/json" }
  });
  if (!response.ok) return rejectedSecurityReportResponse(response);
  const cacheControl = response.headers.get("Cache-Control")?.toLowerCase() ?? "";
  if (response.status !== 200 || !cacheControl.split(",").map((value) => value.trim()).includes("no-store")) {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  let body: unknown;
  try { body = await response.json(); }
  catch { throw new Error("INVALID_IAM_RESPONSE"); }
  return parseAccountSecurityReportAccess(body, accountId, reportId);
}

async function downloadAccountSecurityReportCSV(credential: string, metadata: AccountSecurityReportMetadata): Promise<AccountSecurityReportDownload> {
  const filename = `matrix-iam-security-report-${metadata.id}.csv`;
  const response = await requestPlatform(`/api/iam/v1/account/security-reports/${encodeURIComponent(metadata.id)}/content`, {
    cache: "no-store",
    headers: { ...accountHeaders(credential), Accept: "text/csv" }
  });
  if (!response.ok) return rejectedSecurityReportResponse(response);
  const contentType = response.headers.get("Content-Type")?.toLowerCase() ?? "";
  const disposition = response.headers.get("Content-Disposition");
  const cacheControl = response.headers.get("Cache-Control")?.toLowerCase() ?? "";
  if (!/^text\/csv(?:\s*;\s*charset=utf-8)?$/.test(contentType) || disposition !== `attachment; filename="${filename}"` ||
      !cacheControl.split(",").map((value) => value.trim()).includes("no-store") || response.headers.get("Content-Encoding")) {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  const bytes = new Uint8Array(await response.arrayBuffer());
  if (bytes.length !== metadata.csvBytes || bytes.length < 1 || bytes.length > accountSecurityReportLimits.csvBytes) throw new Error("INVALID_IAM_RESPONSE");
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  const encoded = Array.from(digest, (value) => value.toString(16).padStart(2, "0")).join("");
  if (`sha256:${encoded}` !== metadata.csvContentDigest) throw new Error("INVALID_IAM_RESPONSE");
  return { metadata, bytes, filename };
}

async function listAccountLifecycle(credential: string, after?: string): Promise<DirectoryPage<AccountAccess>> {
  return accountPage<AccountAccess>(
    await requestJSON<unknown>(`/api/iam/v1/accounts${pageQuery(after)}`, { headers: accountHeaders(credential) }),
    "AccountList",
    parseAccountAccess,
    (item) => item.account.id,
    after
  );
}

async function readAccountLifecycle(credential: string, accountId: string): Promise<AccountAccess> {
  const target = accountIdentifier(accountId);
  const access = parseAccountAccess(await requestJSON<unknown>(
    `/api/iam/v1/accounts/${encodeURIComponent(target)}`,
    { headers: accountHeaders(credential) }
  ));
  if (access.account.id !== target) throw new Error("INVALID_IAM_RESPONSE");
  return access;
}

async function createAccountLifecycle(credential: string, command: CreateAccountLifecycleCommand): Promise<Account> {
  const target = accountIdentifier(command.id);
  const requestId = accountIdentifier(command.requestId);
  const account = parseAccount(await requestJSON<unknown>("/api/iam/v1/accounts", {
    method: "POST",
    headers: { ...accountHeaders(credential), "Content-Type": "application/json" },
    body: JSON.stringify({
      id: target,
      displayName: command.displayName,
      rootLoginName: command.rootLoginName,
      rootDisplayName: command.rootDisplayName,
      initialPassword: command.initialPassword,
      requestId
    })
  }));
  if (account.id !== target || account.displayName !== command.displayName || account.status !== "ACTIVE" ||
      account.rootIdentity.loginName !== command.rootLoginName || account.loginAlias !== null || account.resourceVersion !== 1) {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  return account;
}

async function setAccountLifecycleStatus(
  credential: string,
  accountId: string,
  command: SetAccountLifecycleStatusCommand
): Promise<Account> {
  const target = accountIdentifier(accountId);
  const requestId = accountIdentifier(command.requestId);
  const account = parseAccount(await requestJSON<unknown>(
    `/api/iam/v1/accounts/${encodeURIComponent(target)}:set-status`,
    {
      method: "POST",
      headers: { ...accountHeaders(credential), "Content-Type": "application/json" },
      body: JSON.stringify({ status: command.status, resourceVersion: command.resourceVersion, requestId })
    }
  ));
  if (account.id !== target || account.status !== command.status || account.resourceVersion <= command.resourceVersion) {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  return account;
}

async function recoverAccountRootCredentials(
  credential: string,
  accountId: string,
  command: RecoverAccountRootCredentialsCommand
): Promise<Account> {
  const target = accountIdentifier(accountId);
  const requestId = accountIdentifier(command.requestId);
  const account = parseAccount(await requestJSON<unknown>(
    `/api/iam/v1/accounts/${encodeURIComponent(target)}:recover-root-credentials`,
    {
      method: "POST",
      headers: { ...accountHeaders(credential), "Content-Type": "application/json" },
      body: JSON.stringify({ initialPassword: command.initialPassword, resourceVersion: command.resourceVersion, requestId })
    }
  ));
  if (account.id !== target || account.resourceVersion <= command.resourceVersion) throw new Error("INVALID_IAM_RESPONSE");
  return account;
}

async function readAccountLifecycleCompletion(credential: string, original: AccountLifecycleIntent): Promise<AccountLifecycleCompletion> {
  const intent = parseAccountLifecycleIntent(original);
  if (!intent) throw new Error("INVALID_ACCOUNT_LIFECYCLE_REQUEST");
  const query = new URLSearchParams({ operation: intent.operation, expectedResourceVersion: String(intent.expectedResourceVersion) });
  const response = await requestJSONResponse<unknown>(
    `/api/iam/v1/accounts/${encodeURIComponent(intent.accountId)}/lifecycle-completions/${encodeURIComponent(intent.commandRequestId)}?${query}`,
    { headers: accountHeaders(credential) }
  );
  if (response.status !== 200 || response.headers.get("Cache-Control") !== "no-store" ||
      response.headers.get("Content-Type")?.split(";")[0]?.trim().toLowerCase() !== "application/json") throw new Error("INVALID_IAM_RESPONSE");
  const wire = accountRecord(response.body);
  exactKeys(wire, ["apiVersion", "kind", "actorAccountId", "actorPrincipalId", "operation", "accountId", "commandRequestId",
    "expectedResourceVersion", "resultingResourceVersion", "status", "eventId", "occurredAt",
    ...(intent.operation === "ACCOUNT_SET_STATUS" ? [] : ["rootPrincipalId"])]);
  requireAccountKind(wire, "AccountLifecycleCompletion");
  if (wire.actorAccountId !== intent.actorAccountId || wire.actorPrincipalId !== intent.actorPrincipalId ||
      wire.operation !== intent.operation || wire.accountId !== intent.accountId || wire.commandRequestId !== intent.commandRequestId ||
      wire.expectedResourceVersion !== intent.expectedResourceVersion || wire.resultingResourceVersion !== intent.expectedResourceVersion + 1 ||
      (intent.operation === "ACCOUNT_SET_STATUS" ? wire.status !== intent.intendedStatus
        : intent.operation === "ACCOUNT_CREATE" ? wire.status !== "ACTIVE"
          : wire.status !== "ACTIVE" && wire.status !== "DISABLED")) throw new Error("INVALID_IAM_RESPONSE");
  const base = { actorAccountId: intent.actorAccountId, actorPrincipalId: intent.actorPrincipalId, accountId: intent.accountId,
    commandRequestId: intent.commandRequestId, eventId: accountIdentifier(wire.eventId), occurredAt: accountTimestamp(wire.occurredAt) };
  if (intent.operation === "ACCOUNT_SET_STATUS") return { ...base, operation: intent.operation, status: intent.intendedStatus,
    expectedResourceVersion: intent.expectedResourceVersion, resultingResourceVersion: intent.expectedResourceVersion + 1 };
  const rootPrincipalId = accountIdentifier(wire.rootPrincipalId);
  if (intent.operation === "ACCOUNT_CREATE") return { ...base, operation: intent.operation, expectedResourceVersion: 0,
    resultingResourceVersion: 1, status: "ACTIVE", rootPrincipalId };
  return { ...base, operation: intent.operation, expectedResourceVersion: intent.expectedResourceVersion,
    resultingResourceVersion: intent.expectedResourceVersion + 1, status: wire.status as Account["status"], rootPrincipalId };
}

export const httpAccountRepository: AccountRepository = {
  userManagement: {
    async submit(credential, original) {
      const intent = parseUserManagementIntent(original);
      if (!intent) throw new Error("INVALID_USER_MANAGEMENT_REQUEST");
      const response = await requestJSONResponse<unknown>(`/api/iam/v1/users/${encodeURIComponent(intent.userId)}:${intent.operation === "USER_UPDATE" ? "update" : "set-status"}`, {
        method: "POST", headers: { ...accountHeaders(credential), "Content-Type": "application/json" },
        body: JSON.stringify({ ...(intent.operation === "USER_UPDATE" ? { displayName: intent.intendedDisplayName } : { status: intent.intendedStatus }), resourceVersion: intent.expectedResourceVersion, requestId: intent.commandRequestId })
      });
      if (response.status !== 200) throw new Error("INVALID_IAM_RESPONSE");
      const user = parseUser(response.body);
      if (!userManagementResultMatches(user, intent)) throw new Error("INVALID_IAM_RESPONSE");
      return user;
    },
    async readCompletion(credential, original) {
      const intent = parseUserManagementIntent(original);
      if (!intent) throw new Error("INVALID_USER_MANAGEMENT_REQUEST");
      const query = new URLSearchParams({ operation: intent.operation, expectedResourceVersion: String(intent.expectedResourceVersion) });
      const response = await requestJSONResponse<unknown>(`/api/iam/v1/users/${encodeURIComponent(intent.userId)}/management-completions/${encodeURIComponent(intent.commandRequestId)}?${query}`, { headers: accountHeaders(credential) });
      if (response.status !== 200 || response.headers.get("Cache-Control") !== "no-store" || response.headers.get("Content-Type")?.split(";")[0]?.trim().toLowerCase() !== "application/json") throw new Error("INVALID_IAM_RESPONSE");
      const wire = accountRecord(response.body);
      exactKeys(wire, ["apiVersion", "kind", "accountId", "actorPrincipalId", "userId", "commandRequestId", "operation", "expectedResourceVersion", "result", "eventId", "occurredAt"]);
      requireAccountKind(wire, "UserManagementCompletion");
      if (wire.operation !== "USER_UPDATE" && wire.operation !== "USER_SET_STATUS") throw new Error("INVALID_IAM_RESPONSE");
      const completion: UserManagementCompletion = { accountId: accountIdentifier(wire.accountId), actorPrincipalId: accountIdentifier(wire.actorPrincipalId),
        userId: accountIdentifier(wire.userId), commandRequestId: accountIdentifier(wire.commandRequestId), operation: wire.operation,
        expectedResourceVersion: accountVersion(wire.expectedResourceVersion), result: parseUser(wire.result), eventId: accountIdentifier(wire.eventId), occurredAt: accountTimestamp(wire.occurredAt) };
      if (!userManagementCompletionMatches(completion, intent)) throw new Error("INVALID_IAM_RESPONSE");
      return completion;
    }
  },
  async createUser(credential, accountId, command) {
    if (!command.requestId || !accountId) throw new Error("INVALID_IAM_REQUEST");
    const permissionBoundary = command.permissionBoundary === null ? null : {
      policyId: accountIdentifier(command.permissionBoundary.policyId),
      policyResourceVersion: accountVersion(command.permissionBoundary.policyResourceVersion)
    };
    const value = await requestJSON<unknown>("/api/iam/v1/users", {
      method: "POST", headers: { ...accountHeaders(credential), "Content-Type": "application/json" },
      body: JSON.stringify({ loginName: command.loginName, displayName: command.displayName,
        initialPassword: command.initialPassword, permissionBoundary, requestId: command.requestId })
    });
    const user = parseUser(value);
    if (user.accountId !== accountId || user.loginName !== command.loginName || user.displayName !== command.displayName ||
        user.status !== "ACTIVE" || !user.mustChangePassword || user.resourceVersion !== 1) throw new Error("INVALID_IAM_RESPONSE");
    return user;
  },
  accountLifecycle: {
    list: listAccountLifecycle,
    read: readAccountLifecycle,
    create: createAccountLifecycle,
    setStatus: setAccountLifecycleStatus,
    recoverRootCredentials: recoverAccountRootCredentials,
    readCompletion: readAccountLifecycleCompletion
  },
  securityReports: {
    async create(credential, accountId, command) {
      const owner = accountIdentifier(accountId);
      if (command.formatVersion !== 2) throw new Error("INVALID_IAM_REQUEST");
      const requestId = accountIdentifier(command.requestId);
      return createAccountSecurityReport(credential, owner, requestId);
    },
    async read(credential, accountId, reportId) {
      const owner = accountIdentifier(accountId);
      const target = accountIdentifier(reportId);
      return readAccountSecurityReport(credential, owner, target);
    },
    async download(credential, accountId, reportId) {
      const owner = accountIdentifier(accountId);
      const target = accountIdentifier(reportId);
      const current = await readAccountSecurityReport(credential, owner, target);
      return downloadAccountSecurityReportCSV(credential, current.report.metadata);
    }
  },
  accessAnalysis: {
    async listAnalyzers(credential, accountId, after, signal) {
      const owner = accountIdentifier(accountId);
      return parseAccessAnalyzerDirectory(await requestJSON<unknown>(
        `/api/iam/v1/account/access-analyzers${pageQuery(after)}`,
        { headers: accountHeaders(credential), signal }
      ), owner, after);
    },
    async readAnalyzer(credential, accountId, analyzerId, signal) {
      const owner = accountIdentifier(accountId);
      const target = accountIdentifier(analyzerId);
      return parseAccessAnalyzerAccess(await requestJSON<unknown>(
        `/api/iam/v1/account/access-analyzers/${encodeURIComponent(target)}`,
        { headers: accountHeaders(credential), signal }
      ), owner, target);
    },
    async createAnalyzer(credential, accountId, command) {
      const owner = accountIdentifier(accountId);
      if (command.type !== "UNUSED_ACCESS") throw new Error("INVALID_IAM_REQUEST");
      const unusedAccessAgeDays = command.unusedAccessAgeDays === undefined ? undefined : accessAnalysisAgeDays(command.unusedAccessAgeDays);
      const result = parseAccessAnalyzer(await requestJSON<unknown>("/api/iam/v1/account/access-analyzers", {
        method: "POST",
        headers: { ...accountHeaders(credential), "Content-Type": "application/json" },
        body: JSON.stringify({ type: command.type, ...(unusedAccessAgeDays === undefined ? {} : { unusedAccessAgeDays }), requestId: accountIdentifier(command.requestId) })
      }), owner);
      if (result.resourceVersion !== 1 || result.type !== command.type ||
          result.unusedAccessAgeDays !== (unusedAccessAgeDays ?? 90)) throw new Error("INVALID_IAM_RESPONSE");
      return result;
    },
    async updateAnalyzer(credential, accountId, analyzerId, command) {
      const owner = accountIdentifier(accountId);
      const target = accountIdentifier(analyzerId);
      const resourceVersion = accountVersion(command.resourceVersion);
      if (resourceVersion === Number.MAX_SAFE_INTEGER || command.status !== "ACTIVE" && command.status !== "DISABLED") throw new Error("INVALID_IAM_REQUEST");
      const unusedAccessAgeDays = accessAnalysisAgeDays(command.unusedAccessAgeDays);
      const result = parseAccessAnalyzer(await requestJSON<unknown>(
        `/api/iam/v1/account/access-analyzers/${encodeURIComponent(target)}:update`, {
          method: "POST",
          headers: { ...accountHeaders(credential), "Content-Type": "application/json" },
          body: JSON.stringify({ status: command.status, unusedAccessAgeDays, resourceVersion, requestId: accountIdentifier(command.requestId) })
        }
      ), owner, target);
      if (result.status !== command.status || result.unusedAccessAgeDays !== unusedAccessAgeDays || result.resourceVersion !== resourceVersion + 1) {
        throw new Error("INVALID_IAM_RESPONSE");
      }
      return result;
    },
    async setDisposition(credential, accountId, analyzerId, command) {
      const owner = accountIdentifier(accountId);
      const target = accountIdentifier(analyzerId);
      const resourceVersion = accountVersion(command.resourceVersion);
      if (resourceVersion === Number.MAX_SAFE_INTEGER) throw new Error("INVALID_IAM_REQUEST");
      const disposition = accessDispositionIntent(command.disposition);
      const result = parseAccessAnalyzer(await requestJSON<unknown>(
        `/api/iam/v1/account/access-analyzers/${encodeURIComponent(target)}:set-disposition`, {
          method: "POST",
          headers: { ...accountHeaders(credential), "Content-Type": "application/json" },
          body: JSON.stringify({ disposition, resourceVersion, requestId: accountIdentifier(command.requestId) })
        }
      ), owner, target);
      if (result.resourceVersion !== resourceVersion + 1 || result.disposition.mode !== disposition.mode ||
          result.disposition.findingDelayDays !== disposition.findingDelayDays) throw new Error("INVALID_IAM_RESPONSE");
      return result;
    },
    async listFindings(credential, accountId, analyzerId, status, after, signal) {
      const owner = accountIdentifier(accountId);
      const target = accountIdentifier(analyzerId);
      if (status !== "ALL" && status !== "ACTIVE" && status !== "ARCHIVED" && status !== "RESOLVED") throw new Error("INVALID_IAM_REQUEST");
      const query = new URLSearchParams({ status });
      if (after !== undefined) query.set("after", pageCursor(after));
      return parseAccessFindingDirectory(await requestJSON<unknown>(
        `/api/iam/v1/account/access-analyzers/${encodeURIComponent(target)}/findings?${query.toString()}`,
        { headers: accountHeaders(credential), signal }
      ), owner, target, status, after);
    },
    async readFinding(credential, accountId, analyzerId, findingId, signal) {
      const owner = accountIdentifier(accountId);
      const analyzer = accountIdentifier(analyzerId);
      const target = accountIdentifier(findingId);
      return parseAccessFindingAccess(await requestJSON<unknown>(
        `/api/iam/v1/account/access-analyzers/${encodeURIComponent(analyzer)}/findings/${encodeURIComponent(target)}`,
        { headers: accountHeaders(credential), signal }
      ), owner, analyzer, target);
    },
    async archiveFinding(credential, accountId, analyzerId, findingId, command) {
      const owner = accountIdentifier(accountId);
      const analyzer = accountIdentifier(analyzerId);
      const target = accountIdentifier(findingId);
      const resourceVersion = accountVersion(command.resourceVersion);
      if (resourceVersion === Number.MAX_SAFE_INTEGER) throw new Error("INVALID_IAM_REQUEST");
      const result = parseAccessFinding(await requestJSON<unknown>(
        `/api/iam/v1/account/access-analyzers/${encodeURIComponent(analyzer)}/findings/${encodeURIComponent(target)}:archive`, {
          method: "POST",
          headers: { ...accountHeaders(credential), "Content-Type": "application/json" },
          body: JSON.stringify({ resourceVersion, requestId: accountIdentifier(command.requestId) })
        }
      ), owner, analyzer, target);
      if (result.status !== "ARCHIVED" || result.resourceVersion !== resourceVersion + 1) throw new Error("INVALID_IAM_RESPONSE");
      return result;
    },
    async unarchiveFinding(credential, accountId, analyzerId, findingId, command) {
      const owner = accountIdentifier(accountId);
      const analyzer = accountIdentifier(analyzerId);
      const target = accountIdentifier(findingId);
      const resourceVersion = accountVersion(command.resourceVersion);
      if (resourceVersion === Number.MAX_SAFE_INTEGER) throw new Error("INVALID_IAM_REQUEST");
      const result = parseAccessFinding(await requestJSON<unknown>(
        `/api/iam/v1/account/access-analyzers/${encodeURIComponent(analyzer)}/findings/${encodeURIComponent(target)}:unarchive`, {
          method: "POST",
          headers: { ...accountHeaders(credential), "Content-Type": "application/json" },
          body: JSON.stringify({ resourceVersion, requestId: accountIdentifier(command.requestId) })
        }
      ), owner, analyzer, target);
      if (result.status !== "ACTIVE" || result.resourceVersion !== resourceVersion + 1) throw new Error("INVALID_IAM_RESPONSE");
      return result;
    }
  },
  accountSecuritySettings: {
    async read(credential, accountId) {
      return parseAccountSecuritySettings(await requestJSON<unknown>("/api/iam/v1/account/security-settings", {
        headers: accountHeaders(credential)
      }), accountId);
    },
    update: {
      async startStepUp(credential, command) {
        const requestId = accountIdentifier(command.requestId);
        const expectedFactorRevision = boundedFactorRevision(command.expectedFactorRevision);
        const intent = parseSecuritySettingsIntent(command.intent);
        const result = parseSecurityStepUp(await requestJSON<unknown>("/api/iam/v1/auth/step-up", {
          method: "POST",
          headers: { ...accountHeaders(credential), "Content-Type": "application/json" },
          body: JSON.stringify({ requestId, operation: "SECURITY_SETTINGS_UPDATE", expectedFactorRevision, securitySettings: intent })
        }), "SECURITY_SETTINGS_UPDATE", intent);
        if (result.requestId !== requestId || result.expectedFactorRevision !== expectedFactorRevision || result.state !== "PENDING") throw new Error("INVALID_IAM_RESPONSE");
        return result;
      },
      async stepUpByRequest(credential, requestId, expectedFactorRevision, expectedIntent) {
        const target = accountIdentifier(requestId);
        const revision = boundedFactorRevision(expectedFactorRevision);
        const intent = parseSecuritySettingsIntent(expectedIntent);
        const result = parseSecurityStepUp(await requestJSON<unknown>(
          `/api/iam/v1/auth/step-up/by-request/${encodeURIComponent(target)}`,
          { headers: accountHeaders(credential) }
        ), "SECURITY_SETTINGS_UPDATE", intent);
        if (result.requestId !== target || result.expectedFactorRevision !== revision) throw new Error("INVALID_IAM_RESPONSE");
        return result;
      },
      async verifyStepUp(credential, stepUpId, originalRequestId, expectedFactorRevision, expectedIntent, command) {
        const target = accountIdentifier(stepUpId);
        const original = accountIdentifier(originalRequestId);
        const revision = boundedFactorRevision(expectedFactorRevision);
        const intent = parseSecuritySettingsIntent(expectedIntent);
        const result = parseSecurityStepUp(await requestJSON<unknown>(
          `/api/iam/v1/auth/step-up/${encodeURIComponent(target)}:verify`, {
            method: "POST",
            headers: { ...accountHeaders(credential), "Content-Type": "application/json" },
            body: JSON.stringify({ requestId: accountIdentifier(command.requestId), password: accountText(command.password), code: accountText(command.code) })
          }
        ), "SECURITY_SETTINGS_UPDATE", intent);
        if (result.id !== target || result.requestId !== original || result.expectedFactorRevision !== revision ||
            result.state !== "PROVED" && result.state !== "EXPIRED") throw new Error("INVALID_IAM_RESPONSE");
        return result;
      },
      async apply(credential, accountId, command) {
        const target = accountIdentifier(accountId);
        const requestId = accountIdentifier(command.requestId);
        const stepUpId = accountIdentifier(command.stepUpId);
        const intent = parseSecuritySettingsIntent(command.intent);
        return parseAccountSecuritySettingsUpdate(await requestJSON<unknown>("/api/iam/v1/account/security-settings", {
          method: "PUT",
          headers: { ...accountHeaders(credential), "Content-Type": "application/json" },
          body: JSON.stringify({ requestId, stepUpId, expectedResourceVersion: intent.expectedResourceVersion, mfa: intent.mfa,
            password: intent.password, session: intent.session, accessKeyNetwork: intent.accessKeyNetwork })
        }), target, requestId, intent);
      },
      async changeByRequest(credential, accountId, requestId, expectedIntent) {
        const target = accountIdentifier(accountId);
        const original = accountIdentifier(requestId);
        const intent = parseSecuritySettingsIntent(expectedIntent);
        return parseAccountSecuritySettingsChange(await requestJSON<unknown>(
          `/api/iam/v1/account/security-settings/changes/${encodeURIComponent(original)}`,
          { headers: accountHeaders(credential) }
        ), target, original, intent);
      }
    }
  },
  roles: {
    async list(credential, accountId, after) {
      return parseRoleDirectory(await requestJSON<unknown>(
        `/api/iam/v1/roles${pageQuery(after)}`,
        { headers: accountHeaders(credential) }
      ), accountIdentifier(accountId), after);
    },
    async read(credential, accountId, roleId) {
      const target = accountIdentifier(roleId);
      const access = parseRoleAccess(await requestJSON<unknown>(
        `/api/iam/v1/roles/${encodeURIComponent(target)}`,
        { headers: accountHeaders(credential) }
      ), accountIdentifier(accountId), target);
      await verifyRoleTrustDigest(access.trustVersion);
      return access;
    },
    async readPermissionBoundary(credential, accountId, roleId) {
      const target = accountIdentifier(roleId);
      return parseRolePermissionBoundary(await requestJSON<unknown>(
        `/api/iam/v1/roles/${encodeURIComponent(target)}/permission-boundary`,
        { headers: accountHeaders(credential) }
      ), accountIdentifier(accountId), target);
    },
    async setPermissionBoundary(credential, accountId, roleId, command) {
      const owner = accountIdentifier(accountId);
      const target = accountIdentifier(roleId);
      const resourceVersion = accountVersion(command.resourceVersion);
      if (resourceVersion === Number.MAX_SAFE_INTEGER) throw new Error("INVALID_IAM_REQUEST");
      const policyId = accountIdentifier(command.policyId);
      const result = parseRolePermissionBoundary(await requestJSON<unknown>(
        `/api/iam/v1/roles/${encodeURIComponent(target)}/permission-boundary`, {
          method: "PUT",
          headers: { ...accountHeaders(credential), "Content-Type": "application/json" },
          body: JSON.stringify({
            policyId,
            policyResourceVersion: accountVersion(command.policyResourceVersion),
            resourceVersion,
            requestId: accountIdentifier(command.requestId)
          })
        }
      ), owner, target);
      if (result.resourceVersion !== resourceVersion + 1 || result.policy?.policyId !== policyId) throw new Error("INVALID_IAM_RESPONSE");
      return result;
    },
    async removePermissionBoundary(credential, accountId, roleId, command) {
      const owner = accountIdentifier(accountId);
      const target = accountIdentifier(roleId);
      const resourceVersion = accountVersion(command.resourceVersion);
      if (resourceVersion === Number.MAX_SAFE_INTEGER) throw new Error("INVALID_IAM_REQUEST");
      const result = parseRolePermissionBoundary(await requestJSON<unknown>(
        `/api/iam/v1/roles/${encodeURIComponent(target)}/permission-boundary`, {
          method: "DELETE",
          headers: { ...accountHeaders(credential), "Content-Type": "application/json" },
          body: JSON.stringify({ resourceVersion, requestId: accountIdentifier(command.requestId) })
        }
      ), owner, target);
      if (result.resourceVersion !== resourceVersion + 1 || result.policy !== null) throw new Error("INVALID_IAM_RESPONSE");
      return result;
    },
    async listTrustVersions(credential, accountId, roleId, after) {
      const target = accountIdentifier(roleId);
      return parseRoleTrustVersionDirectory(await requestJSON<unknown>(
        `/api/iam/v1/roles/${encodeURIComponent(target)}/trust-versions${pageQuery(after)}`,
        { headers: accountHeaders(credential) }
      ), accountIdentifier(accountId), target, after);
    },
    async create(credential, accountId, command) {
      const owner = accountIdentifier(accountId);
      const name = groupText(command.name, 1, 64);
      const description = groupText(command.description, 0, 512);
      const tags = command.tags.map((tag) => ({ key: groupText(tag.key, 1, 64), value: groupText(tag.value, 0, 256) }));
      const maxSessionDurationSeconds = command.maxSessionDurationSeconds;
      const trustPolicy = parseRoleTrustDocument(command.trustPolicy);
      const requestId = accountIdentifier(command.requestId);
      if (tags.length > 50 || new Set(tags.map((tag) => tag.key)).size !== tags.length ||
          tags.reduce((size, tag) => size + tag.key.length + tag.value.length, name.length + description.length) > 4096 ||
          !Number.isSafeInteger(maxSessionDurationSeconds) || maxSessionDurationSeconds < 60 || maxSessionDurationSeconds > 43200) {
        throw new Error("INVALID_IAM_REQUEST");
      }
      const role = parseRole(await postAccount(credential, "/api/iam/v1/roles", {
        name, description, tags, maxSessionDurationSeconds, trustPolicy, requestId
      }));
      if (role.accountId !== owner || role.name !== name || role.description !== description ||
          role.maxSessionDurationSeconds !== maxSessionDurationSeconds || role.status !== "ACTIVE" ||
          JSON.stringify(role.tags) !== JSON.stringify(tags)) throw new Error("INVALID_IAM_RESPONSE");
      return role;
    },
    async update(credential, accountId, roleId, command) {
      const owner = accountIdentifier(accountId), target = accountIdentifier(roleId);
      const name = groupText(command.name, 1, 64), description = groupText(command.description, 0, 512);
      const tags = command.tags.map((tag) => ({ key: groupText(tag.key, 1, 64), value: groupText(tag.value, 0, 256) }));
      const maxSessionDurationSeconds = command.maxSessionDurationSeconds, resourceVersion = accountVersion(command.resourceVersion);
      if (resourceVersion === Number.MAX_SAFE_INTEGER || tags.length > 50 || new Set(tags.map((tag) => tag.key)).size !== tags.length ||
          tags.reduce((size, tag) => size + tag.key.length + tag.value.length, name.length + description.length) > 4096 ||
          !Number.isSafeInteger(maxSessionDurationSeconds) || maxSessionDurationSeconds < 60 || maxSessionDurationSeconds > 43200) {
        throw new Error("INVALID_IAM_REQUEST");
      }
      const role = parseRole(await requestJSON<unknown>(`/api/iam/v1/roles/${encodeURIComponent(target)}`, {
        method: "PATCH", headers: { ...accountHeaders(credential), "Content-Type": "application/json" },
        body: JSON.stringify({ name, description, tags, maxSessionDurationSeconds, resourceVersion, requestId: accountIdentifier(command.requestId) })
      }));
      if (role.accountId !== owner || role.id !== target || role.resourceVersion !== resourceVersion + 1 || role.name !== name ||
          role.description !== description || role.maxSessionDurationSeconds !== maxSessionDurationSeconds || JSON.stringify(role.tags) !== JSON.stringify(tags)) {
        throw new Error("INVALID_IAM_RESPONSE");
      }
      return role;
    },
    async setStatus(credential, accountId, roleId, command) {
      const owner = accountIdentifier(accountId), target = accountIdentifier(roleId), resourceVersion = accountVersion(command.resourceVersion);
      if (resourceVersion === Number.MAX_SAFE_INTEGER || (command.status !== "ACTIVE" && command.status !== "DISABLED")) throw new Error("INVALID_IAM_REQUEST");
      const role = parseRole(await postAccount(credential, `/api/iam/v1/roles/${encodeURIComponent(target)}:set-status`, {
        status: command.status, resourceVersion, requestId: accountIdentifier(command.requestId)
      }));
      if (role.accountId !== owner || role.id !== target || role.resourceVersion !== resourceVersion + 1 || role.status !== command.status) {
        throw new Error("INVALID_IAM_RESPONSE");
      }
      return role;
    },
    async setTrustPolicy(credential, accountId, roleId, command) {
      const owner = accountIdentifier(accountId), target = accountIdentifier(roleId), resourceVersion = accountVersion(command.resourceVersion);
      if (resourceVersion === Number.MAX_SAFE_INTEGER) throw new Error("INVALID_IAM_REQUEST");
      const document = parseRoleTrustDocument(command.document);
      const role = parseRole(await requestJSON<unknown>(`/api/iam/v1/roles/${encodeURIComponent(target)}/trust-policy`, {
        method: "PUT", headers: { ...accountHeaders(credential), "Content-Type": "application/json" },
        body: JSON.stringify({ document, resourceVersion, requestId: accountIdentifier(command.requestId) })
      }));
      if (role.accountId !== owner || role.id !== target || role.resourceVersion !== resourceVersion + 1) throw new Error("INVALID_IAM_RESPONSE");
      return role;
    },
    async delete(credential, accountId, roleId, command) {
      const owner = accountIdentifier(accountId), target = accountIdentifier(roleId), resourceVersion = accountVersion(command.resourceVersion);
      if (resourceVersion === Number.MAX_SAFE_INTEGER) throw new Error("INVALID_IAM_REQUEST");
      const expectedName = groupText(command.expectedName, 1, 64);
      return parseRoleDeletion(await requestJSON<unknown>(`/api/iam/v1/roles/${encodeURIComponent(target)}`, {
        method: "DELETE", headers: { ...accountHeaders(credential), "Content-Type": "application/json" },
        body: JSON.stringify({ resourceVersion, requestId: accountIdentifier(command.requestId) })
      }), owner, target, expectedName, resourceVersion);
    },
    async createPolicyAttachment(credential, accountId, roleId, command) {
      const owner = accountIdentifier(accountId), target = accountIdentifier(roleId), policyId = accountIdentifier(command.policyId);
      const attachment = parseRolePolicyAttachment(await postAccount(credential, "/api/iam/v1/policy-attachments", {
        target: { kind: "ROLE", id: target }, policyId,
        policyResourceVersion: accountVersion(command.policyResourceVersion), requestId: accountIdentifier(command.requestId)
      }), owner, target);
      if (attachment.policyId !== policyId) throw new Error("INVALID_IAM_RESPONSE");
      return attachment;
    },
    async listSessions(credential, accountId, roleId, filter, after) {
      const target = accountIdentifier(roleId);
      return parseRoleSessionDirectory(await requestJSON<unknown>(
        `/api/iam/v1/roles/${encodeURIComponent(target)}/sessions${roleSessionQuery(filter, after)}`,
        { headers: accountHeaders(credential) }
      ), accountIdentifier(accountId), target, after);
    },
    async readSession(credential, accountId, roleId, sessionId) {
      const target = accountIdentifier(roleId), session = accountIdentifier(sessionId);
      return parseRoleSessionAccess(await requestJSON<unknown>(
        `/api/iam/v1/roles/${encodeURIComponent(target)}/sessions/${encodeURIComponent(session)}`,
        { headers: accountHeaders(credential) }
      ), accountIdentifier(accountId), target, session);
    },
    async revokeSession(credential, accountId, roleId, sessionId, requestId) {
      const target = accountIdentifier(roleId), session = accountIdentifier(sessionId), request = accountIdentifier(requestId);
      return parseRoleSessionRevocation(await requestJSON<unknown>(
        `/api/iam/v1/roles/${encodeURIComponent(target)}/sessions/${encodeURIComponent(session)}:revoke`,
        { method: "POST", headers: { ...accountHeaders(credential), "Content-Type": "application/json" }, body: JSON.stringify({ requestId: request }) }
      ), accountIdentifier(accountId), target, session);
    }
  },
  accessKeys: {
    async list(credential, accountId, userId) {
      const target = accountIdentifier(userId);
      return parseAccessKeyDirectory(await requestJSON<unknown>(
        `/api/iam/v1/users/${encodeURIComponent(target)}/access-keys`,
        { headers: accountHeaders(credential) }
      ), accountIdentifier(accountId), target);
    },
    async read(credential, accountId, userId, accessKeyId) {
      const target = accountIdentifier(userId);
      const keyId = accountIdentifier(accessKeyId);
      return parseAccessKeyAccess(await requestJSON<unknown>(
        `/api/iam/v1/users/${encodeURIComponent(target)}/access-keys/${encodeURIComponent(keyId)}`,
        { headers: accountHeaders(credential) }
      ), accountIdentifier(accountId), target, keyId);
    },
    async create(credential, accountId, userId, command) {
      const target = accountIdentifier(userId);
      const userResourceVersion = accountVersion(command.userResourceVersion);
      if (!accessKeyNetworkRestrictionsValid(command.networkRestrictions)) throw new Error("INVALID_IAM_REQUEST");
      return parseAccessKeyCreation(await postAccount(
        credential,
        `/api/iam/v1/users/${encodeURIComponent(target)}/access-keys`,
        { userResourceVersion, networkRestrictions: command.networkRestrictions, requestId: accountIdentifier(command.requestId) }
      ), accountIdentifier(accountId), target);
    },
    async setStatus(credential, accountId, userId, accessKeyId, command) {
      const target = accountIdentifier(userId);
      const keyId = accountIdentifier(accessKeyId);
      const accessKeyResourceVersion = accountVersion(command.accessKeyResourceVersion);
      if (accessKeyResourceVersion === Number.MAX_SAFE_INTEGER || (command.status !== "ENABLED" && command.status !== "DISABLED")) {
        throw new Error("INVALID_IAM_REQUEST");
      }
      return parseAccessKeyStatusChange(await postAccount(
        credential,
        `/api/iam/v1/users/${encodeURIComponent(target)}/access-keys/${encodeURIComponent(keyId)}:set-status`,
        { accessKeyResourceVersion, requestId: accountIdentifier(command.requestId), status: command.status }
      ), accountIdentifier(accountId), target, keyId, accessKeyResourceVersion, command.status);
    },
    async setNetworkRestrictions(credential, accountId, userId, accessKeyId, command) {
      const target = accountIdentifier(userId);
      const keyId = accountIdentifier(accessKeyId);
      const accessKeyResourceVersion = accountVersion(command.accessKeyResourceVersion);
      if (accessKeyResourceVersion === Number.MAX_SAFE_INTEGER || !accessKeyNetworkRestrictionsValid(command.networkRestrictions)) {
        throw new Error("INVALID_IAM_REQUEST");
      }
      return parseAccessKeyNetworkChange(await requestJSON<unknown>(
        `/api/iam/v1/users/${encodeURIComponent(target)}/access-keys/${encodeURIComponent(keyId)}/network-restrictions`,
        { method: "PUT", headers: { ...accountHeaders(credential), "Content-Type": "application/json" }, body: JSON.stringify({
          accessKeyResourceVersion, networkRestrictions: command.networkRestrictions, requestId: accountIdentifier(command.requestId)
        }) }
      ), accountIdentifier(accountId), target, keyId, accessKeyResourceVersion, command.networkRestrictions);
    },
    async delete(credential, accountId, userId, accessKeyId, command) {
      const target = accountIdentifier(userId);
      const keyId = accountIdentifier(accessKeyId);
      const accessKeyResourceVersion = accountVersion(command.accessKeyResourceVersion);
      if (accessKeyResourceVersion === Number.MAX_SAFE_INTEGER) throw new Error("INVALID_IAM_REQUEST");
      return parseAccessKeyDeletion(await postAccount(
        credential,
        `/api/iam/v1/users/${encodeURIComponent(target)}/access-keys/${encodeURIComponent(keyId)}:delete`,
        { accessKeyResourceVersion, requestId: accountIdentifier(command.requestId) }
      ), accountIdentifier(accountId), target, keyId, accessKeyResourceVersion);
    }
  },
  permissionBoundaries: {
    async read(credential, accountId, userId) {
      return parseUserPermissionBoundary(await requestJSON<unknown>(
        `/api/iam/v1/users/${encodeURIComponent(accountIdentifier(userId))}/permission-boundary`,
        { headers: accountHeaders(credential) }
      ), accountId, userId);
    },
    async set(credential, accountId, userId, command) {
      const resourceVersion = accountVersion(command.resourceVersion);
      if (resourceVersion === Number.MAX_SAFE_INTEGER) throw new Error("INVALID_IAM_REQUEST");
      const result = parseUserPermissionBoundary(await requestJSON<unknown>(
        `/api/iam/v1/users/${encodeURIComponent(accountIdentifier(userId))}/permission-boundary`, {
          method: "PUT", headers: { ...accountHeaders(credential), "Content-Type": "application/json" },
          body: JSON.stringify({ policyId: accountIdentifier(command.policyId), policyResourceVersion: accountVersion(command.policyResourceVersion), resourceVersion, requestId: accountIdentifier(command.requestId) })
        }
      ), accountId, userId);
      if (result.resourceVersion !== resourceVersion + 1 || result.policy?.policyId !== command.policyId) throw new Error("INVALID_IAM_RESPONSE");
      return result;
    },
    async remove(credential, accountId, userId, command) {
      const resourceVersion = accountVersion(command.resourceVersion);
      if (resourceVersion === Number.MAX_SAFE_INTEGER) throw new Error("INVALID_IAM_REQUEST");
      const result = parseUserPermissionBoundary(await requestJSON<unknown>(
        `/api/iam/v1/users/${encodeURIComponent(accountIdentifier(userId))}/permission-boundary`, {
          method: "DELETE", headers: { ...accountHeaders(credential), "Content-Type": "application/json" },
          body: JSON.stringify({ resourceVersion, requestId: accountIdentifier(command.requestId) })
        }
      ), accountId, userId);
      if (result.resourceVersion !== resourceVersion + 1 || result.policy !== null) throw new Error("INVALID_IAM_RESPONSE");
      return result;
    }
  },
  async currentIdentity(credential) {
    return parseAccountIdentity(await requestJSON<unknown>("/api/iam/v1/auth/me", { headers: accountHeaders(credential) }));
  },
  async listUsers(credential, after) {
    return accountPage<UserAccess>(await requestJSON<unknown>(`/api/iam/v1/users${pageQuery(after)}`, { headers: accountHeaders(credential) }), "UserList", parseUserAccess, (item) => item.user.id, after);
  },
  async getUser(credential, userId) {
    const access = parseUserAccess(await requestJSON<unknown>(`/api/iam/v1/users/${encodeURIComponent(userId)}`, { headers: accountHeaders(credential) }));
    if (access.user.id !== userId) throw new Error("INVALID_IAM_RESPONSE");
    return access;
  },
  async deleteUser(credential, accountId, userId, command) {
    const owner = accountIdentifier(accountId);
    const target = accountIdentifier(userId);
    const resourceVersion = accountVersion(command.resourceVersion);
    if (resourceVersion === Number.MAX_SAFE_INTEGER) throw new Error("INVALID_IAM_REQUEST");
    const requestId = accountIdentifier(command.requestId);
    const expectedLoginName = accountText(command.expectedLoginName);
    return parseUserDeletion(await requestJSON<unknown>(`/api/iam/v1/users/${encodeURIComponent(target)}:delete`, {
      method: "POST",
      headers: { ...accountHeaders(credential), "Content-Type": "application/json" },
      body: JSON.stringify({ resourceVersion, requestId })
    }), owner, target, expectedLoginName, resourceVersion);
  },
  async readPasswordResetCompletion(credential, request) {
    const userId = accountIdentifier(request.userId);
    const requestId = accountIdentifier(request.requestId);
    const version = accountVersion(request.resourceVersion);
    if (version > Number.MAX_SAFE_INTEGER - 1) throw new Error("INVALID_IAM_REQUEST");
    return parsePasswordResetCompletion(await requestJSON<unknown>(
      `/api/iam/v1/users/${encodeURIComponent(userId)}/password-resets/${encodeURIComponent(requestId)}?resourceVersion=${version}`,
      { headers: accountHeaders(credential) }
    ), request);
  },
  async listPolicies(credential, platform) {
    return parsePolicyDirectory(await requestJSON<unknown>(platform ? "/api/iam/v1/platform-policies" : "/api/iam/v1/policies", { headers: accountHeaders(credential) }), platform ? "INSTALLATION" : "TENANT");
  },
  async readPolicy(credential, accountId, policyId) {
    return parsePolicyAccess(await requestJSON<unknown>(`/api/iam/v1/policies/${encodeURIComponent(accountIdentifier(policyId))}`, { headers: accountHeaders(credential) }), accountIdentifier(accountId), policyId);
  },
  async createPolicy(credential, accountId, command) {
    const displayName = command.displayName.trim();
    if (!displayName || displayName !== command.displayName || new TextEncoder().encode(displayName).length > 128) throw new Error("INVALID_IAM_REQUEST");
    return parseCreatedPolicyDetail(await requestJSON<unknown>("/api/iam/v1/policies", {
      method: "POST", headers: { ...accountHeaders(credential), "Content-Type": "application/json" },
      body: JSON.stringify({ displayName, document: command.document, requestId: accountIdentifier(command.requestId) })
    }), accountIdentifier(accountId), command);
  },
  async updatePolicy(credential, accountId, source, command) {
    const before = structuredClone(source);
    const policyId = customerPolicyMutationTarget(before.policy, accountId, command.resourceVersion);
    const displayName = command.displayName;
    if (!policyDisplayNameValid(displayName) || displayName === before.policy.displayName ||
        !/^sha256:[a-f0-9]{64}$/.test(before.contentDigest)) {
      throw new Error("INVALID_IAM_REQUEST");
    }
    const detail = parsePolicyDetail(await requestJSON<unknown>(`/api/iam/v1/policies/${encodeURIComponent(policyId)}`, {
      method: "PATCH", headers: { ...accountHeaders(credential), "Content-Type": "application/json" },
      body: JSON.stringify({ displayName, resourceVersion: command.resourceVersion, requestId: accountIdentifier(command.requestId) })
    }), accountId, policyId);
    if (!policyMetadataResultMatches(detail.policy, before.policy, displayName, "ACTIVE") ||
        detail.version.contentDigest !== before.contentDigest) {
      throw new Error("INVALID_IAM_RESPONSE");
    }
    return detail;
  },
  async deletePolicy(credential, accountId, source, command) {
    const before = { ...source };
    const policyId = customerPolicyMutationTarget(before, accountId, command.resourceVersion);
    const policy = parsePolicy(await requestJSON<unknown>(`/api/iam/v1/policies/${encodeURIComponent(policyId)}`, {
      method: "DELETE", headers: { ...accountHeaders(credential), "Content-Type": "application/json" },
      body: JSON.stringify({ resourceVersion: command.resourceVersion, requestId: accountIdentifier(command.requestId) })
    }));
    if (!policyMetadataResultMatches(policy, before, before.displayName, "RETIRED")) throw new Error("INVALID_IAM_RESPONSE");
    return policy;
  },
  async listPolicyVersions(credential, accountId, policyId) {
    return parsePolicyVersionDirectory(await requestJSON<unknown>(`/api/iam/v1/policies/${encodeURIComponent(accountIdentifier(policyId))}/versions`, { headers: accountHeaders(credential) }), accountIdentifier(accountId), policyId);
  },
  async readPolicyVersion(credential, accountId, policyId, versionId) {
    return parsePolicyVersionDetail(await requestJSON<unknown>(`/api/iam/v1/policies/${encodeURIComponent(accountIdentifier(policyId))}/versions/${encodeURIComponent(accountIdentifier(versionId))}`, { headers: accountHeaders(credential) }), accountIdentifier(accountId), policyId, versionId);
  },
  async createPolicyVersion(credential, accountId, policyId, command) {
    const resourceVersion = accountVersion(command.resourceVersion);
    if (resourceVersion === Number.MAX_SAFE_INTEGER) throw new Error("INVALID_IAM_REQUEST");
    const expectedDefaultVersionId = accountIdentifier(command.expectedDefaultVersionId);
    const detail = parsePolicyVersionDetail(await requestJSON<unknown>(
      `/api/iam/v1/policies/${encodeURIComponent(accountIdentifier(policyId))}/versions`, {
        method: "POST", headers: { ...accountHeaders(credential), "Content-Type": "application/json" },
        body: JSON.stringify({ document: command.document, resourceVersion, requestId: accountIdentifier(command.requestId) })
      }
    ), accountIdentifier(accountId), policyId);
    if (detail.policy.resourceVersion !== resourceVersion + 1 ||
        detail.policy.defaultVersionId !== expectedDefaultVersionId ||
        detail.version.versionId === expectedDefaultVersionId ||
        comparablePolicyDocument(detail.version.document) !== comparablePolicyDocument(command.document)) throw new Error("INVALID_IAM_RESPONSE");
    return detail;
  },
  async setDefaultPolicyVersion(credential, accountId, policyId, command) {
    const resourceVersion = accountVersion(command.resourceVersion);
    if (resourceVersion === Number.MAX_SAFE_INTEGER) throw new Error("INVALID_IAM_REQUEST");
    const versionId = accountIdentifier(command.versionId);
    const detail = parsePolicyDetail(await requestJSON<unknown>(
      `/api/iam/v1/policies/${encodeURIComponent(accountIdentifier(policyId))}:set-default-version`, {
        method: "POST", headers: { ...accountHeaders(credential), "Content-Type": "application/json" },
        body: JSON.stringify({ versionId, resourceVersion, requestId: accountIdentifier(command.requestId) })
      }
    ), accountIdentifier(accountId), policyId);
    if (detail.policy.management !== "CUSTOMER" || detail.policy.accountId !== accountId ||
        detail.policy.resourceVersion !== resourceVersion + 1 || detail.policy.defaultVersionId !== versionId) throw new Error("INVALID_IAM_RESPONSE");
    return detail;
  },
  async retirePolicyVersion(credential, accountId, policyId, versionId, command) {
    const resourceVersion = accountVersion(command.resourceVersion);
    if (resourceVersion === Number.MAX_SAFE_INTEGER) throw new Error("INVALID_IAM_REQUEST");
    const expectedDefaultVersionId = accountIdentifier(command.expectedDefaultVersionId);
    if (versionId === expectedDefaultVersionId) throw new Error("INVALID_IAM_REQUEST");
    const detail = parsePolicyDetail(await requestJSON<unknown>(
      `/api/iam/v1/policies/${encodeURIComponent(accountIdentifier(policyId))}/versions/${encodeURIComponent(accountIdentifier(versionId))}`, {
        method: "DELETE", headers: { ...accountHeaders(credential), "Content-Type": "application/json" },
        body: JSON.stringify({ resourceVersion, requestId: accountIdentifier(command.requestId) })
      }
    ), accountIdentifier(accountId), policyId);
    if (detail.policy.management !== "CUSTOMER" || detail.policy.accountId !== accountId ||
        detail.policy.resourceVersion !== resourceVersion + 1 || detail.policy.defaultVersionId !== expectedDefaultVersionId) throw new Error("INVALID_IAM_RESPONSE");
    return detail;
  },
  async listAuthorizationProfiles(credential) {
    return parseAuthorizationProfileDirectory(await requestJSON<unknown>("/api/iam/v1/authorization-profiles", { headers: accountHeaders(credential) }));
  },
  async listServiceRoleTemplates(credential) {
    return parseServiceRoleTemplateDirectory(await requestJSON<unknown>("/api/iam/v1/service-role-templates", { headers: accountHeaders(credential) }));
  },
  async listServiceLinkedRoles(credential, accountId, after) {
    const expectedAccountId = accountIdentifier(accountId);
    return parseServiceLinkedRoleDirectory(await requestJSON<unknown>(
      `/api/iam/v1/service-linked-roles${pageQuery(after)}`,
      { headers: accountHeaders(credential) }
    ), expectedAccountId, after);
  },
  async getServiceLinkedRole(credential, accountId, roleId, after) {
    const expectedAccountId = accountIdentifier(accountId);
    const exactRoleId = accountIdentifier(roleId);
    return parseServiceLinkedRoleAccess(await requestJSON<unknown>(
      `/api/iam/v1/service-linked-roles/${encodeURIComponent(exactRoleId)}${pageQuery(after)}`,
      { headers: accountHeaders(credential) }
    ), expectedAccountId, exactRoleId, after);
  },
  async listAccounts(credential, after) {
    return listAccountLifecycle(credential, after);
  },
  async listGroups(credential, accountId, after) {
    const wire = accountRecord(await requestJSON<unknown>(
      `/api/iam/v1/groups${pageQuery(after)}`,
      { headers: accountHeaders(credential) }
    ));
    exactKeys(wire, ["apiVersion", "kind", "items"], ["nextAfter"]);
    requireAccountKind(wire, "GroupList");
    if (!Array.isArray(wire.items) || wire.items.length > 100) throw new Error("INVALID_IAM_RESPONSE");
    const items = wire.items.map((item) => parseGroupAccess(item, accountId));
    return { items, nextAfter: orderedDirectoryPage(items.map((item) => item.group.id), wire.nextAfter, after) };
  },
  async getGroup(credential, accountId, groupId) {
    const access = parseGroupAccess(await requestJSON<unknown>(
      `/api/iam/v1/groups/${encodeURIComponent(groupId)}`,
      { headers: accountHeaders(credential) }
    ), accountId);
    if (access.group.id !== groupId) throw new Error("INVALID_IAM_RESPONSE");
    return access;
  },
  async createGroup(credential, accountId, command) {
    const group = parseGroup(await postAccount(credential, "/api/iam/v1/groups", {
      name: command.name,
      description: command.description,
      requestId: command.requestId
    }));
    if (group.accountId !== accountId || group.name !== command.name || group.description !== (command.description ?? "") ||
        group.resourceVersion !== 1 || group.updatedAt !== group.createdAt) throw new Error("INVALID_IAM_RESPONSE");
    return group;
  },
  async updateGroup(credential, accountId, groupId, command) {
    const group = parseGroup(await postAccount(credential, `/api/iam/v1/groups/${encodeURIComponent(groupId)}:update`, {
      name: command.name,
      description: command.description,
      resourceVersion: command.resourceVersion,
      requestId: command.requestId
    }));
    if (group.accountId !== accountId || group.id !== groupId || group.name !== command.name ||
        group.description !== (command.description ?? "") || group.resourceVersion !== command.resourceVersion + 1) {
      throw new Error("INVALID_IAM_RESPONSE");
    }
    return group;
  },
  async deleteGroup(credential, accountId, groupId, command) {
    const wire = accountRecord(await postAccount(credential, `/api/iam/v1/groups/${encodeURIComponent(groupId)}:delete`, {
      resourceVersion: command.resourceVersion,
      requestId: command.requestId
    }));
    exactKeys(wire, ["apiVersion", "kind", "accountId", "id", "name", "resourceVersion", "removedMemberships", "revokedPolicyAttachments", "deletedAt"]);
    requireAccountKind(wire, "GroupDeletion");
    const count = (value: unknown) => {
      if (typeof value !== "number" || !Number.isInteger(value) || value < 0 || value > 4294967295) {
        throw new Error("INVALID_IAM_RESPONSE");
      }
      return value;
    };
    const result: GroupDeletion = {
      id: accountIdentifier(wire.id),
      accountId: accountIdentifier(wire.accountId),
      name: groupText(wire.name, 1, 64),
      resourceVersion: accountVersion(wire.resourceVersion),
      removedMemberships: count(wire.removedMemberships),
      revokedPolicyAttachments: count(wire.revokedPolicyAttachments),
      deletedAt: accountTimestamp(wire.deletedAt)
    };
    if (result.id !== groupId || result.accountId !== accountId || result.resourceVersion !== command.resourceVersion + 1) {
      throw new Error("INVALID_IAM_RESPONSE");
    }
    return result;
  },
  async listGroupMemberships(credential, accountId, groupId, after) {
    return parseGroupMembershipPage(await requestJSON<unknown>(
      `/api/iam/v1/groups/${encodeURIComponent(groupId)}/memberships${pageQuery(after)}`,
      { headers: accountHeaders(credential) }
    ), accountId, groupId, after);
  },
  async createGroupMembership(credential, accountId, groupId, command) {
    const membership = parseGroupMembership(await postAccount(
      credential,
      `/api/iam/v1/groups/${encodeURIComponent(groupId)}/memberships`,
      { userId: command.userId, requestId: command.requestId }
    ));
    if (membership.accountId !== accountId || membership.groupId !== groupId || membership.userId !== command.userId ||
        membership.removedAt !== undefined) throw new Error("INVALID_IAM_RESPONSE");
    return membership;
  },
  async removeGroupMembership(credential, accountId, groupId, membershipId, command) {
    const membership = parseGroupMembership(await postAccount(
      credential,
      `/api/iam/v1/groups/${encodeURIComponent(groupId)}/memberships/${encodeURIComponent(membershipId)}:remove`,
      { resourceVersion: command.resourceVersion, requestId: command.requestId }
    ));
    if (membership.accountId !== accountId || membership.groupId !== groupId || membership.id !== membershipId ||
        membership.removedAt === undefined || membership.resourceVersion !== command.resourceVersion + 1) {
      throw new Error("INVALID_IAM_RESPONSE");
    }
    return membership;
  },
  async createGroupPolicyAttachment(credential, accountId, groupId, command) {
    const attachment = parseGroupPolicyAttachment(await postAccount(credential, "/api/iam/v1/policy-attachments", {
      target: { kind: "GROUP", id: groupId },
      policyId: command.policyId,
      policyResourceVersion: command.policyResourceVersion,
      requestId: command.requestId
    }));
    if (attachment.accountId !== accountId || attachment.target.id !== groupId || attachment.policyId !== command.policyId) {
      throw new Error("INVALID_IAM_RESPONSE");
    }
    return attachment;
  },
  async revokePolicyAttachment(credential, attachmentId, command) {
    const result = parsePolicyAttachmentRevocation(await postAccount(
      credential,
      `/api/iam/v1/policy-attachments/${encodeURIComponent(attachmentId)}:revoke`,
      { resourceVersion: command.resourceVersion, requestId: command.requestId }
    ));
    if (result.id !== attachmentId || result.resourceVersion !== command.resourceVersion + 1) {
      throw new Error("INVALID_IAM_RESPONSE");
    }
    return result;
  },
  async readPolicyAttachmentChange(credential, expectation) {
    const requestId = accountIdentifier(expectation.requestId);
    return parsePolicyAttachmentChange(await requestJSON<unknown>(
      `/api/iam/v1/policy-attachment-changes/by-request/${encodeURIComponent(requestId)}`,
      { headers: accountHeaders(credential) }
    ), { ...expectation, accountId: accountIdentifier(expectation.accountId), actorPrincipalId: accountIdentifier(expectation.actorPrincipalId), requestId });
  },
  async execute(credential, command) {
    if (command.kind === "set-status") throw new Error("USER_MANAGEMENT_CLIENT_REQUIRED");
    if (command.kind === "create-account" || command.kind === "set-account-status" || command.kind === "recover-root-credentials") {
      throw new Error("ACCOUNT_LIFECYCLE_CLIENT_REQUIRED");
    }
    const requestId = command.kind === "create-policy-attachment" || command.kind === "reset-password" ? command.requestId : requestToken("ui-account-");
    let path: string;
    let body: object;
    switch (command.kind) {
      case "set-alias": path = "/api/iam/v1/account:alias"; body = { alias: command.alias, resourceVersion: command.resourceVersion }; break;
      case "reset-password": path = `/api/iam/v1/users/${encodeURIComponent(command.userId)}:reset-password`; body = { initialPassword: command.initialPassword, resourceVersion: command.resourceVersion }; break;
      case "create-policy-attachment": path = "/api/iam/v1/policy-attachments"; body = { target: { kind: "USER", id: command.userId }, policyId: command.policyId, policyResourceVersion: command.policyResourceVersion }; break;
      default: throw new Error("INVALID_IAM_COMMAND");
    }
    const result = await requestJSON<unknown>(path, { method: "POST", headers: { ...accountHeaders(credential), "Content-Type": "application/json" }, body: JSON.stringify({ ...body, requestId }) });
    if (command.kind === "set-alias") {
      const parsed = parseAccount(result);
      if (parsed.loginAlias !== command.alias || parsed.resourceVersion <= command.resourceVersion) throw new Error("INVALID_IAM_RESPONSE");
      return;
    }
    if (command.kind === "create-policy-attachment") {
      const attachment = parsePolicyAttachment(result);
      if (attachment.target.id !== command.userId || attachment.policyId !== command.policyId) throw new Error("INVALID_IAM_RESPONSE");
      return;
    }
    const user = parseUser(result);
    if (user.id !== command.userId || user.resourceVersion <= command.resourceVersion) throw new Error("INVALID_IAM_RESPONSE");
    if (command.kind === "reset-password" && !user.mustChangePassword) throw new Error("INVALID_IAM_RESPONSE");
  }
};


function parseActiveSession(value: unknown): SessionSummary {
  const wire = accountRecord(value);
  exactKeys(wire, ["apiVersion", "kind", "id", "organizationId", "principalId", "status", "issuedAt", "expiresAt"]);
  requireAccountKind(wire, "Session");
  if (wire.status !== "ACTIVE") throw new Error("INVALID_IAM_RESPONSE");
  const issuedAt = accountTimestamp(wire.issuedAt);
  const expiresAt = accountTimestamp(wire.expiresAt);
  if (timestampOrder(expiresAt) <= timestampOrder(issuedAt)) throw new Error("INVALID_IAM_RESPONSE");
  return {
    id: accountIdentifier(wire.id),
    organizationId: accountIdentifier(wire.organizationId),
    principalId: accountIdentifier(wire.principalId),
    status: "ACTIVE",
    issuedAt,
    expiresAt
  };
}

function parseAuthenticationChallenge(value: unknown): AuthenticationChallenge {
  const wire = accountRecord(value);
  exactKeys(wire, ["apiVersion", "kind", "id", "purpose", "nextStep", "expiresAt"]);
  requireAccountKind(wire, "AuthenticationChallenge");
  const base = {
    id: accountIdentifier(wire.id),
    expiresAt: accountTimestamp(wire.expiresAt)
  };
  if (wire.purpose === "LOGIN" &&
      (wire.nextStep === "TOTP" || wire.nextStep === "PASSWORD_CHANGE" || wire.nextStep === "RECOVER")) {
    return { ...base, purpose: "LOGIN", nextStep: wire.nextStep };
  }
  if (wire.purpose === "RECOVERY" && wire.nextStep === "ENROLLMENT") {
    return { ...base, purpose: "RECOVERY", nextStep: "ENROLLMENT" };
  }
  if (wire.purpose === "ENROLLMENT" && (wire.nextStep === "PASSWORD_CHANGE" || wire.nextStep === "ENROLLMENT")) {
    return { ...base, purpose: "ENROLLMENT", nextStep: wire.nextStep };
  }
  throw new Error("INVALID_IAM_RESPONSE");
}

function parseEnrollmentChallengeState(value: unknown, challengeId: string): EnrollmentChallengeState {
  const wire = accountRecord(value);
  const challenge = parseAuthenticationChallenge(wire.challenge);
  if (challenge.id !== challengeId || challenge.purpose !== "ENROLLMENT") throw new Error("INVALID_IAM_RESPONSE");
  if (challenge.nextStep === "PASSWORD_CHANGE") {
    exactKeys(wire, ["challenge"]);
    return { challenge };
  }
  exactKeys(wire, ["challenge", "notificationContact"], ["enrollment"]);
  const notificationContact = parseNotificationContact(wire.notificationContact);
  const enrollment = wire.enrollment === undefined ? undefined : parseTOTPEnrollment(wire.enrollment, "CHALLENGE_INITIAL");
  if (enrollment && (enrollment.state !== "PENDING" ||
      timestampOrder(enrollment.expiresAt) > timestampOrder(challenge.expiresAt) || notificationContact.state !== "VERIFIED" ||
      timestampOrder(notificationContact.verifiedAt) > timestampOrder(enrollment.createdAt))) {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  return { challenge, notificationContact, ...(enrollment ? { enrollment: { ...enrollment, purpose: "INITIAL", state: "PENDING" } } : {}) };
}

function parseAuthenticatorRecovery(value: unknown, expectedRequestId?: string): AuthenticatorRecovery {
  const wire = accountRecord(value);
  const terminal = wire.state === "COMPLETED" || wire.state === "SUPERSEDED" || wire.state === "EXPIRED";
  exactKeys(
    wire,
    terminal
      ? ["apiVersion", "kind", "id", "requestId", "state", "createdAt", "expiresAt", "completedAt"]
      : ["apiVersion", "kind", "id", "requestId", "state", "createdAt", "expiresAt"]
  );
  requireAccountKind(wire, "AuthenticatorRecovery");
  if (wire.state !== "STARTED" && !terminal) throw new Error("INVALID_IAM_RESPONSE");
  const requestId = accountIdentifier(wire.requestId);
  if (expectedRequestId !== undefined && requestId !== accountIdentifier(expectedRequestId)) {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  const createdAt = accountTimestamp(wire.createdAt);
  const expiresAt = accountTimestamp(wire.expiresAt);
  const createdMicros = timestampMicros(createdAt);
  const expiresMicros = timestampMicros(expiresAt);
  if (expiresMicros <= createdMicros || expiresMicros - createdMicros > 300_000_000n) {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  const recovery: AuthenticatorRecovery = {
    id: accountIdentifier(wire.id),
    requestId,
    state: wire.state as AuthenticatorRecovery["state"],
    createdAt,
    expiresAt
  };
  if (terminal) {
    const completedAt = accountTimestamp(wire.completedAt);
    const completedMicros = timestampMicros(completedAt);
    if (completedMicros < createdMicros ||
        (wire.state === "COMPLETED" && completedMicros >= expiresMicros) ||
        (wire.state === "EXPIRED" && completedMicros < expiresMicros)) {
      throw new Error("INVALID_IAM_RESPONSE");
    }
    recovery.completedAt = completedAt;
  }
  return recovery;
}

function responseSecret(value: unknown): string {
  const result = accountText(value);
  if (result.length > 16_384) throw new Error("INVALID_IAM_RESPONSE");
  return result;
}

function parseAuthenticatorRecoveryStart(value: unknown, requestId: string): AuthenticatorRecoveryStart {
  const wire = accountRecord(value);
  exactKeys(wire, ["recovery", "challenge", "challengeCredential", "provisioning"]);
  const recovery = parseAuthenticatorRecovery(wire.recovery, requestId);
  const challenge = parseAuthenticationChallenge(wire.challenge);
  const provisioning = accountRecord(wire.provisioning);
  exactKeys(provisioning, ["seed", "uri"]);
  if (recovery.state !== "STARTED" || challenge.purpose !== "RECOVERY" ||
      challenge.nextStep !== "ENROLLMENT" || challenge.expiresAt !== recovery.expiresAt) {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  return {
    recovery: { ...recovery, state: "STARTED" },
    challenge,
    challengeCredential: responseSecret(wire.challengeCredential),
    provisioning: { seed: responseSecret(provisioning.seed), uri: responseSecret(provisioning.uri) }
  };
}

function parseAuthenticatorRecoveryConfirmation(
  value: unknown,
  recoveryRequestId: string
): AuthenticatorRecoveryConfirmation {
  const wire = accountRecord(value);
  exactKeys(wire, ["recovery", "nextStep", "recoveryCodes"]);
  const recovery = parseAuthenticatorRecovery(wire.recovery, recoveryRequestId);
  if (wire.nextStep !== "REAUTHENTICATE" || recovery.state !== "COMPLETED" || !recovery.completedAt ||
      !Array.isArray(wire.recoveryCodes) || wire.recoveryCodes.length !== 10) {
    throw new Error("INVALID_IAM_RESPONSE");
  }
  const recoveryCodes = wire.recoveryCodes.map(responseSecret);
  if (new Set(recoveryCodes).size !== recoveryCodes.length) throw new Error("INVALID_IAM_RESPONSE");
  return {
    recovery: { ...recovery, state: "COMPLETED", completedAt: recovery.completedAt },
    nextStep: "REAUTHENTICATE",
    recoveryCodes
  };
}

function browserCredential(value: unknown, kind: "s" | "r"): string {
  if (typeof value !== "string" || !new RegExp(`^mxb1\\.${kind}\\.[0-9a-f]{64}$`).test(value)) throw new Error("INVALID_IAM_RESPONSE");
  return value;
}

function parseLogin(value: unknown): LoginResult {
  const wire = accountRecord(value);
  if (wire.outcome === "AUTHENTICATED") {
    exactKeys(wire, ["outcome", "session", "browserCredential", "mustChangePassword"]);
    if (typeof wire.mustChangePassword !== "boolean") {
      throw new Error("INVALID_IAM_RESPONSE");
    }
    return {
      outcome: "AUTHENTICATED",
      credential: browserCredential(wire.browserCredential, "s"),
      mustChangePassword: wire.mustChangePassword,
      session: parseActiveSession(wire.session)
    };
  }
  if (wire.outcome === "CHALLENGE_REQUIRED") {
    exactKeys(wire, ["outcome", "challenge", "challengeCredential"]);
    if (typeof wire.challengeCredential !== "string" || !wire.challengeCredential) throw new Error("INVALID_IAM_RESPONSE");
    const challenge = parseAuthenticationChallenge(wire.challenge);
    if (challenge.purpose !== "LOGIN" && challenge.purpose !== "ENROLLMENT") throw new Error("INVALID_IAM_RESPONSE");
    return {
      outcome: "CHALLENGE_REQUIRED",
      challenge,
      challengeCredential: wire.challengeCredential
    };
  }
  throw new Error("INVALID_IAM_RESPONSE");
}

function parsePasswordRequirements(value: unknown, personal: boolean): PasswordRequirements {
  const wire = accountRecord(value);
  requireAccountKind(wire, personal ? "PasswordRequirements" : "PasswordInputRequirements");
  const fields = ["apiVersion", "kind", "maximumLength", "maximumUTF8Bytes"];
  exactKeys(wire, [...fields, ...(personal ? ["password", "settingsVersion", "source"] :
    ["minimumLength", "requireLowercase", "requireUppercase", "requireDigit", "requireSymbol"])]);
  if (personal && (wire.source !== "ACCOUNT" && wire.source !== "PROTECTED_IDENTITY" ||
      !Number.isSafeInteger(wire.settingsVersion) || (wire.settingsVersion as number) < 0)) throw new Error("INVALID_IAM_RESPONSE");
  const rules = personal ? parseAccountPasswordSettings(wire.password) : wire;
  const { minimumLength, requireLowercase, requireUppercase, requireDigit, requireSymbol } = rules;
  const { maximumLength, maximumUTF8Bytes } = wire;
  if (typeof minimumLength !== "number" || !Number.isSafeInteger(minimumLength) ||
      minimumLength < productPasswordRequirements.minimumLength ||
      maximumLength !== productPasswordRequirements.maximumLength || minimumLength > maximumLength ||
      maximumUTF8Bytes !== productPasswordRequirements.maximumUTF8Bytes ||
      typeof requireLowercase !== "boolean" || typeof requireUppercase !== "boolean" ||
      typeof requireDigit !== "boolean" || typeof requireSymbol !== "boolean") throw new Error("INVALID_IAM_RESPONSE");
  return { minimumLength, maximumLength, maximumUTF8Bytes, requireLowercase, requireUppercase, requireDigit, requireSymbol };
}

export const httpIamRepository: IamRepository = {
  federation: {
    async start(accountId, providerId) {
      if (!validProviderId(providerId)) throw new Error("INVALID_PROVIDER");
      return federationDestination(await requestJSON<unknown>(federationPath + "/start", {
        method: "POST", headers: { "Matrix-Browser-Transport": "cookie", "Content-Type": "application/json" },
        body: JSON.stringify({ accountId: accountIdentifier(accountId), providerId }), redirect: "error"
      }));
    },
    async logout(credential) {
      const response = await requestJSON<unknown>(federationPath + "/logout", {
        method: "POST", headers: { ...accountHeaders(credential), "Content-Type": "application/json" },
        body: JSON.stringify({ requestId: requestToken("ui-logout-") }), redirect: "error"
      });
      // The local session is already closed, even when no safe front-channel destination remains.
      try { return federationDestination(response); } catch { return null; }
    }
  },
  async readPasswordRequirements(request, signal) {
    if (request.purpose === "challenge") {
      const id = encodeURIComponent(accountIdentifier(request.challengeId));
      return parsePasswordRequirements(await requestJSON<unknown>(`/api/iam/v1/auth/challenges/${id}/password-requirements`, {
        method: "POST", credentials: "omit", headers: { "Content-Type": "application/json" }, signal,
        body: JSON.stringify({ challengeCredential: responseSecret(request.challengeCredential) })
      }), true);
    }
    const target = "targetId" in request ? "/" + encodeURIComponent(accountIdentifier(request.targetId)) : "";
    const personal = request.purpose === "self";
    const path = personal ? "/api/iam/v1/auth/password-requirements" : `/api/iam/v1/password-requirements/${request.purpose}${target}`;
    return parsePasswordRequirements(await requestJSON<unknown>(path, { headers: accountHeaders(request.credential), signal }), personal);
  },
  async restoreSession(includeIdentity = false) {
    try {
      const wire = accountRecord(await requestJSON<unknown>("/api/iam/v1/auth/browser-session", {
        headers: { "Matrix-Browser-Transport": "cookie", ...(includeIdentity ? { "Matrix-Browser-Identity": "current" } : {}) }
      }));
      exactKeys(wire, ["session", "loginName", "mustChangePassword", "browserCredential"], includeIdentity ? ["identity"] : []);
      if (typeof wire.mustChangePassword !== "boolean") throw new Error("INVALID_IAM_RESPONSE");
      const session = parseActiveSession(wire.session);
      const identity = "identity" in wire ? parseAccountIdentity(wire.identity) : undefined;
      if (identity && (wire.mustChangePassword || identity.user.mustChangePassword || identity.account.id !== session.organizationId ||
        identity.user.id !== session.principalId || identity.account.status !== "ACTIVE" || identity.user.status !== "ACTIVE")) {
        throw new Error("INVALID_IAM_RESPONSE");
      }
      return { session, identity, loginName: accountText(wire.loginName),
        mustChangePassword: wire.mustChangePassword, credential: browserCredential(wire.browserCredential, "s") };
    } catch (error) {
      if (error instanceof HttpProblem && error.status === 401) return null;
      throw error;
    }
  },
  async login(command: LoginCommand): Promise<LoginResult> {
    const wire = await requestJSON<unknown>("/api/iam/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json", "Matrix-Browser-Transport": "cookie" },
      body: JSON.stringify({ loginName: command.loginName, password: command.password, requestId: requestToken("ui-login-") })
    });
    const result = parseLogin(wire);
    if (result.outcome === "CHALLENGE_REQUIRED" && result.challenge.purpose === "LOGIN" && result.challenge.nextStep === "PASSWORD_CHANGE") {
      throw new Error("INVALID_IAM_RESPONSE");
    }
    return result;
  },
  roleSelfService: {
    async listAssumable(credential, after) {
      const query = after ? `?after=${encodeURIComponent(roleDiscoveryCursor(after))}` : "";
      return parseAssumableRoleDirectory(await requestJSON<unknown>(`/api/iam/v1/auth/assumable-roles${query}`, {
        headers: accountHeaders(credential)
      }), after);
    },
    async assume(credential, roleId, command) {
      const target = accountIdentifier(roleId);
      const normalized: AssumeRoleCommand = {
        resourceVersion: accountVersion(command.resourceVersion),
        durationSeconds: command.durationSeconds,
        requestId: accountIdentifier(command.requestId)
      };
      if (!Number.isSafeInteger(normalized.durationSeconds) || normalized.durationSeconds < 60 || normalized.durationSeconds > 43200) {
        throw new Error("INVALID_IAM_REQUEST");
      }
      return parseAssumeRoleResult(await requestJSON<unknown>(`/api/iam/v1/roles/${encodeURIComponent(target)}:assume`, {
        method: "POST",
        headers: { ...accountHeaders(credential), "Content-Type": "application/json" },
        body: JSON.stringify(normalized)
      }), target, normalized);
    },
    async readByRequest(credential, requestId) {
      const target = accountIdentifier(requestId);
      return parseUserRoleSessionRecord(await requestJSON<unknown>(
        `/api/iam/v1/auth/role-sessions/by-request/${encodeURIComponent(target)}`,
        { headers: accountHeaders(credential) }
      ));
    },
    async revokeByRequest(credential, issuanceRequestId, requestId) {
      const issuance = accountIdentifier(issuanceRequestId);
      const request = accountIdentifier(requestId);
      const session = parseUserRoleSessionRecord(await requestJSON<unknown>(
        `/api/iam/v1/auth/role-sessions/by-request/${encodeURIComponent(issuance)}:revoke`,
        {
          method: "POST",
          headers: { ...accountHeaders(credential), "Content-Type": "application/json" },
          body: JSON.stringify({ requestId: request })
        }
      ));
      if (session.status !== "REVOKED") throw new Error("INVALID_IAM_RESPONSE");
      return session;
    },
    async currentIdentity(roleCredential) {
      return parseCurrentRoleIdentity(await requestJSON<unknown>("/api/iam/v1/auth/role-session", {
        headers: accountHeaders(responseSecret(roleCredential))
      }));
    },
    async logout(roleCredential, requestId) {
      const session = parseUserRoleSessionRecord(await requestJSON<unknown>("/api/iam/v1/auth/role-session:logout", {
        method: "POST",
        headers: { ...accountHeaders(responseSecret(roleCredential)), "Content-Type": "application/json" },
        body: JSON.stringify({ requestId: accountIdentifier(requestId) })
      }));
      if (session.status !== "REVOKED") throw new Error("INVALID_IAM_RESPONSE");
      return session;
    },
    async revalidateSource(credential, accountId, userId) {
      const identity = parseAccountIdentity(await requestJSON<unknown>("/api/iam/v1/auth/me", {
        headers: accountHeaders(credential)
      }));
      if (identity.account.id !== accountIdentifier(accountId) || identity.user.id !== accountIdentifier(userId)) {
        throw new Error("INVALID_IAM_RESPONSE");
      }
    }
  },
  authenticationChallenges: {
    async verify(command) {
      const wire = await requestJSON<unknown>(`/api/iam/v1/auth/challenges/${encodeURIComponent(accountIdentifier(command.challengeId))}:verify`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "Matrix-Browser-Transport": "cookie" },
        body: JSON.stringify({
          requestId: requestToken("ui-login-challenge-"),
          challengeCredential: command.challengeCredential,
          code: command.code
        })
      });
      const result = parseLogin(wire);
      if (result.outcome === "CHALLENGE_REQUIRED" && result.challenge.nextStep !== "PASSWORD_CHANGE") {
        throw new Error("INVALID_IAM_RESPONSE");
      }
      return result;
    },
    async changePassword(command) {
      const wire = accountRecord(await requestJSON<unknown>(`/api/iam/v1/auth/challenges/${encodeURIComponent(accountIdentifier(command.challengeId))}:password`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          requestId: requestToken("ui-login-password-"),
          challengeCredential: command.challengeCredential,
          newPassword: command.newPassword
        })
      }));
      exactKeys(wire, ["nextStep", "changedAt"]);
      if (wire.nextStep !== "REAUTHENTICATE") throw new Error("INVALID_IAM_RESPONSE");
      return { nextStep: "REAUTHENTICATE", changedAt: accountTimestamp(wire.changedAt) };
    },
    async inspectFirstEnrollment(command) {
      const challengeId = accountIdentifier(command.challengeId);
      const wire = await requestJSON<unknown>(`/api/iam/v1/auth/challenges/${encodeURIComponent(challengeId)}:enrollment-state`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ challengeCredential: responseSecret(command.challengeCredential) })
      });
      return parseEnrollmentChallengeState(wire, challengeId);
    },
    async startFirstContact(command) {
      const wire = await requestJSON<unknown>(`/api/iam/v1/auth/challenges/${encodeURIComponent(accountIdentifier(command.challengeId))}/notification-contact/verifications`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: command.email, requestId: accountIdentifier(command.requestId),
          challengeCredential: responseSecret(command.challengeCredential) })
      });
      const verification = parseNotificationVerification(wire, "CHALLENGE_FIRST_ADDRESS");
      if (verification.requestId !== command.requestId || verification.email !== command.email || verification.state !== "PENDING") {
        throw new Error("INVALID_IAM_RESPONSE");
      }
      return verification;
    },
    async confirmFirstContact(command) {
      const wire = await requestJSON<unknown>(`/api/iam/v1/auth/challenges/${encodeURIComponent(accountIdentifier(command.challengeId))}/notification-contact/verifications/${encodeURIComponent(accountIdentifier(command.verificationId))}:confirm`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ code: command.code, requestId: accountIdentifier(command.requestId),
          challengeCredential: responseSecret(command.challengeCredential) })
      });
      const verification = parseNotificationVerification(wire, "CHALLENGE_FIRST_ADDRESS");
      if (verification.id !== command.verificationId || verification.state !== "VERIFIED") throw new Error("INVALID_IAM_RESPONSE");
      return verification;
    },
    async startFirstTOTP(command) {
      const wire = await requestJSON<unknown>(`/api/iam/v1/auth/challenges/${encodeURIComponent(accountIdentifier(command.challengeId))}:enroll`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ requestId: accountIdentifier(command.requestId),
          challengeCredential: responseSecret(command.challengeCredential) })
      });
      const result = parseTOTPEnrollmentStart(wire, "CHALLENGE_INITIAL");
      if (result.enrollment.requestId !== command.requestId) throw new Error("INVALID_IAM_RESPONSE");
      return result;
    },
    async confirmFirstTOTP(command) {
      const wire = await requestJSON<unknown>(`/api/iam/v1/auth/challenges/${encodeURIComponent(accountIdentifier(command.challengeId))}:confirm-enrollment`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ requestId: accountIdentifier(command.requestId), code: command.code,
          challengeCredential: responseSecret(command.challengeCredential) })
      });
      return parseTOTPEnrollmentConfirmation(wire, command.enrollmentId, "CHALLENGE_INITIAL");
    },
    async startRecovery(command) {
      const requestId = accountIdentifier(command.requestId);
      const wire = await requestJSON<unknown>(`/api/iam/v1/auth/challenges/${encodeURIComponent(accountIdentifier(command.challengeId))}:recover`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          requestId,
          challengeCredential: responseSecret(command.challengeCredential),
          recoveryCode: responseSecret(command.recoveryCode)
        })
      });
      return parseAuthenticatorRecoveryStart(wire, requestId);
    },
    async confirmRecovery(command) {
      if (!/^[0-9]{6}$/.test(command.code)) throw new Error("INVALID_IAM_RESPONSE");
      const wire = await requestJSON<unknown>(`/api/iam/v1/auth/challenges/${encodeURIComponent(accountIdentifier(command.challengeId))}:confirm-recovery`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          requestId: accountIdentifier(command.requestId),
          challengeCredential: responseSecret(command.challengeCredential),
          code: command.code
        })
      });
      return parseAuthenticatorRecoveryConfirmation(wire, command.recoveryRequestId);
    },
    async inspectRecovery(command) {
      const requestId = accountIdentifier(command.requestId);
      return parseAuthenticatorRecovery(await requestJSON<unknown>(
        `/api/iam/v1/auth/challenges/${encodeURIComponent(accountIdentifier(command.challengeId))}:recovery-result`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            requestId,
            challengeCredential: responseSecret(command.challengeCredential)
          })
        }
      ), requestId);
    }
  },
  async changePassword(credential: string, command: ChangePasswordCommand): Promise<void> {
    const wire = accountRecord(await requestJSON<unknown>("/api/iam/v1/auth/password", {
      method: "POST",
      headers: { Authorization: `Bearer ${credential}`, "Content-Type": "application/json" },
      body: JSON.stringify({ currentPassword: command.currentPassword, newPassword: command.newPassword, revokeOtherSessions: command.revokeOtherSessions, requestId: requestToken("ui-password-") })
    }));
    exactKeys(wire, ["changedAt", "bootstrapFileRetirable"]);
    accountTimestamp(wire.changedAt);
    if (typeof wire.bootstrapFileRetirable !== "boolean") throw new Error("INVALID_IAM_RESPONSE");
  },
  async logout(credential: string): Promise<void> {
    await requestJSON<unknown>("/api/iam/v1/auth/logout", {
      method: "POST",
      headers: { Authorization: `Bearer ${credential}`, "Content-Type": "application/json" },
      body: JSON.stringify({ requestId: requestToken("ui-logout-") })
    });
  },
  personalSecurity: {
    async notificationContact(credential) {
      return parseNotificationContact(await requestJSON<unknown>("/api/iam/v1/auth/notification-contact", {
        headers: accountHeaders(credential)
      }));
    },
    async startNotificationVerification(credential, command) {
      const password = accountText(command.password);
      const email = securityMailAddress(command.email);
      const requestId = accountIdentifier(command.requestId);
      const verification = parseNotificationVerification(await requestJSON<unknown>("/api/iam/v1/auth/notification-contact/verifications", {
        method: "POST",
        headers: { ...accountHeaders(credential), "Content-Type": "application/json" },
        body: JSON.stringify({ email, password, requestId })
      }));
      if (verification.email !== email || verification.requestId !== requestId) throw new Error("INVALID_IAM_RESPONSE");
      return verification;
    },
    async notificationVerification(credential, verificationId) {
      const target = accountIdentifier(verificationId);
      const verification = parseNotificationVerification(await requestJSON<unknown>(
        `/api/iam/v1/auth/notification-contact/verifications/${encodeURIComponent(target)}`,
        { headers: accountHeaders(credential) }
      ));
      if (verification.id !== target) throw new Error("INVALID_IAM_RESPONSE");
      return verification;
    },
    async confirmNotificationVerification(credential, verificationId, command) {
      if (!/^[0-9]{8}$/.test(command.code)) throw new Error("INVALID_IAM_RESPONSE");
      const target = accountIdentifier(verificationId);
      const verification = parseNotificationVerification(await requestJSON<unknown>(
        `/api/iam/v1/auth/notification-contact/verifications/${encodeURIComponent(target)}:confirm`,
        {
          method: "POST",
          headers: { ...accountHeaders(credential), "Content-Type": "application/json" },
          body: JSON.stringify({ code: command.code, requestId: accountIdentifier(command.requestId) })
        }
      ));
      if (verification.id !== target) throw new Error("INVALID_IAM_RESPONSE");
      return verification;
    },
    notificationReplacement: {
      async startStepUp(credential, command) {
        const requestId = accountIdentifier(command.requestId);
        const expectedFactorRevision = boundedFactorRevision(command.expectedFactorRevision);
        const expectedResourceVersion = accountVersion(command.notificationContact.expectedResourceVersion);
        if (expectedResourceVersion > 9_007_199_254_740_990) throw new Error("INVALID_IAM_RESPONSE");
        const notificationContact = {
          expectedResourceVersion,
          email: securityMailAddress(command.notificationContact.email)
        };
        const result = parseSecurityStepUp(await requestJSON<unknown>("/api/iam/v1/auth/step-up", {
          method: "POST",
          headers: { ...accountHeaders(credential), "Content-Type": "application/json" },
          body: JSON.stringify({ requestId, operation: "NOTIFICATION_CONTACT_REPLACE", expectedFactorRevision, notificationContact })
        }), "NOTIFICATION_CONTACT_REPLACE", undefined, notificationContact);
        if (result.requestId !== requestId || result.expectedFactorRevision !== expectedFactorRevision || result.state !== "PENDING") {
          throw new Error("INVALID_IAM_RESPONSE");
        }
        return result;
      },
      async stepUpByRequest(credential, requestId, expectedFactorRevision, notificationContact) {
        const target = accountIdentifier(requestId);
        const factorRevision = boundedFactorRevision(expectedFactorRevision);
        const expected = {
          expectedResourceVersion: accountVersion(notificationContact.expectedResourceVersion),
          email: securityMailAddress(notificationContact.email)
        };
        if (expected.expectedResourceVersion > 9_007_199_254_740_990) throw new Error("INVALID_IAM_RESPONSE");
        const result = parseSecurityStepUp(await requestJSON<unknown>(
          `/api/iam/v1/auth/step-up/by-request/${encodeURIComponent(target)}`,
          { headers: accountHeaders(credential) }
        ), "NOTIFICATION_CONTACT_REPLACE", undefined, expected);
        if (result.requestId !== target || result.expectedFactorRevision !== factorRevision) throw new Error("INVALID_IAM_RESPONSE");
        return result;
      },
      async verifyStepUp(credential, stepUpId, originalRequestId, expectedFactorRevision, notificationContact, command) {
        const target = accountIdentifier(stepUpId);
        const original = accountIdentifier(originalRequestId);
        const factorRevision = boundedFactorRevision(expectedFactorRevision);
        const expected = {
          expectedResourceVersion: accountVersion(notificationContact.expectedResourceVersion),
          email: securityMailAddress(notificationContact.email)
        };
        if (expected.expectedResourceVersion > 9_007_199_254_740_990) throw new Error("INVALID_IAM_RESPONSE");
        const result = parseSecurityStepUp(await requestJSON<unknown>(
          `/api/iam/v1/auth/step-up/${encodeURIComponent(target)}:verify`,
          {
            method: "POST",
            headers: { ...accountHeaders(credential), "Content-Type": "application/json" },
            body: JSON.stringify({
              requestId: accountIdentifier(command.requestId),
              password: accountText(command.password),
              code: accountText(command.code)
            })
          }
        ), "NOTIFICATION_CONTACT_REPLACE", undefined, expected);
        if (result.id !== target || result.requestId !== original || result.expectedFactorRevision !== factorRevision ||
            result.state !== "PROVED" && result.state !== "EXPIRED") throw new Error("INVALID_IAM_RESPONSE");
        return result;
      },
      async startVerification(credential, command) {
        const stepUpId = accountIdentifier(command.stepUpId);
        const requestId = accountIdentifier(command.requestId);
        const expectedResourceVersion = accountVersion(command.expectedResourceVersion);
        if (expectedResourceVersion > 9_007_199_254_740_990) throw new Error("INVALID_IAM_RESPONSE");
        const email = securityMailAddress(command.email);
        return parseNotificationVerification(await requestJSON<unknown>("/api/iam/v1/auth/notification-contact/replacements", {
          method: "POST",
          headers: { ...accountHeaders(credential), "Content-Type": "application/json" },
          body: JSON.stringify({ stepUpId, expectedResourceVersion, email, requestId })
        }), { requestId, expectedResourceVersion, email });
      },
      async verification(credential, verificationId, command) {
        const target = accountIdentifier(verificationId);
        const expectedResourceVersion = accountVersion(command.expectedResourceVersion);
        if (expectedResourceVersion > 9_007_199_254_740_990) throw new Error("INVALID_IAM_RESPONSE");
        const expected = {
          requestId: accountIdentifier(command.requestId),
          expectedResourceVersion,
          email: securityMailAddress(command.email)
        };
        const result = parseNotificationVerification(await requestJSON<unknown>(
          `/api/iam/v1/auth/notification-contact/verifications/${encodeURIComponent(target)}`,
          { headers: accountHeaders(credential) }
        ), expected);
        if (result.id !== target) throw new Error("INVALID_IAM_RESPONSE");
        return result;
      },
      async confirmVerification(credential, verificationId, original, command) {
        if (!/^[0-9]{8}$/.test(command.code)) throw new Error("INVALID_IAM_RESPONSE");
        const target = accountIdentifier(verificationId);
        const expectedResourceVersion = accountVersion(original.expectedResourceVersion);
        if (expectedResourceVersion > 9_007_199_254_740_990) throw new Error("INVALID_IAM_RESPONSE");
        const expected = {
          requestId: accountIdentifier(original.requestId),
          expectedResourceVersion,
          email: securityMailAddress(original.email)
        };
        const result = parseNotificationVerification(await requestJSON<unknown>(
          `/api/iam/v1/auth/notification-contact/verifications/${encodeURIComponent(target)}:confirm`,
          {
            method: "POST",
            headers: { ...accountHeaders(credential), "Content-Type": "application/json" },
            body: JSON.stringify({ code: command.code, requestId: accountIdentifier(command.requestId) })
          }
        ), expected);
        if (result.id !== target || result.state !== "VERIFIED") throw new Error("INVALID_IAM_RESPONSE");
        return result;
      }
    },
    async authenticatorState(credential) {
      return parseAuthenticatorState(await requestJSON<unknown>("/api/iam/v1/auth/authenticators", {
        headers: accountHeaders(credential)
      }));
    },
    async startTOTPEnrollment(credential, command) {
      const expectedFactorRevision = accountVersion(command.expectedFactorRevision);
      if (expectedFactorRevision > 9_007_199_254_740_990) throw new Error("INVALID_IAM_RESPONSE");
      const requestId = accountIdentifier(command.requestId);
      const result = parseTOTPEnrollmentStart(await requestJSON<unknown>("/api/iam/v1/auth/totp/enrollments", {
        method: "POST",
        headers: { ...accountHeaders(credential), "Content-Type": "application/json" },
        body: JSON.stringify({
          requestId,
          password: accountText(command.password),
          expectedFactorRevision
        })
      }));
      if (result.enrollment.requestId !== requestId || result.enrollment.factorRevision !== expectedFactorRevision) throw new Error("INVALID_IAM_RESPONSE");
      return result;
    },
    replacement: {
      async startStepUp(credential, command) {
        const requestId = accountIdentifier(command.requestId);
        const expectedFactorRevision = boundedFactorRevision(command.expectedFactorRevision);
        const result = parseSecurityStepUp(await requestJSON<unknown>("/api/iam/v1/auth/step-up", {
          method: "POST",
          headers: { ...accountHeaders(credential), "Content-Type": "application/json" },
          body: JSON.stringify({ requestId, operation: "TOTP_REPLACE", expectedFactorRevision })
        }), "TOTP_REPLACE");
        if (result.requestId !== requestId || result.expectedFactorRevision !== expectedFactorRevision || result.state !== "PENDING") throw new Error("INVALID_IAM_RESPONSE");
        return result;
      },
      async stepUpByRequest(credential, requestId) {
        const target = accountIdentifier(requestId);
        const result = parseSecurityStepUp(await requestJSON<unknown>(
          `/api/iam/v1/auth/step-up/by-request/${encodeURIComponent(target)}`,
          { headers: accountHeaders(credential) }
        ), "TOTP_REPLACE");
        if (result.requestId !== target) throw new Error("INVALID_IAM_RESPONSE");
        return result;
      },
      async verifyStepUp(credential, stepUpId, command) {
        const target = accountIdentifier(stepUpId);
        if (!/^[0-9]{6}$/.test(command.code)) throw new Error("INVALID_IAM_RESPONSE");
        const result = parseSecurityStepUp(await requestJSON<unknown>(
          `/api/iam/v1/auth/step-up/${encodeURIComponent(target)}:verify`,
          {
            method: "POST",
            headers: { ...accountHeaders(credential), "Content-Type": "application/json" },
            body: JSON.stringify({ requestId: accountIdentifier(command.requestId), password: accountText(command.password), code: accountText(command.code) })
          }
        ), "TOTP_REPLACE");
        if (result.id !== target || result.state !== "PROVED" && result.state !== "EXPIRED") throw new Error("INVALID_IAM_RESPONSE");
        return result;
      },
      async startEnrollment(credential, command) {
        const requestId = accountIdentifier(command.requestId);
        const stepUpId = accountIdentifier(command.stepUpId);
        const expectedFactorRevision = boundedFactorRevision(command.expectedFactorRevision);
        const result = parseTOTPEnrollmentStart(await requestJSON<unknown>("/api/iam/v1/auth/totp/enrollments:replace", {
          method: "POST",
          headers: { ...accountHeaders(credential), "Content-Type": "application/json" },
          body: JSON.stringify({ requestId, stepUpId, expectedFactorRevision })
        }), "REPLACEMENT");
        if (result.enrollment.purpose !== "REPLACEMENT" || result.enrollment.requestId !== requestId || result.enrollment.factorRevision !== expectedFactorRevision) throw new Error("INVALID_IAM_RESPONSE");
        return result;
      },
      async enrollmentByRequest(credential, requestId) {
        const target = accountIdentifier(requestId);
        const enrollment = parseTOTPEnrollment(await requestJSON<unknown>(
          `/api/iam/v1/auth/totp/enrollments/by-request/${encodeURIComponent(target)}`,
          { headers: accountHeaders(credential) }
        ), "REPLACEMENT");
        if (enrollment.requestId !== target) throw new Error("INVALID_IAM_RESPONSE");
        return enrollment;
      },
      async cancelEnrollment(credential, enrollmentId) {
        const target = accountIdentifier(enrollmentId);
        const enrollment = parseTOTPEnrollment(await requestJSON<unknown>(
          `/api/iam/v1/auth/totp/enrollments/${encodeURIComponent(target)}`,
          { method: "DELETE", headers: accountHeaders(credential) }
        ), "REPLACEMENT");
        if (enrollment.id !== target || enrollment.state !== "CANCELLED" && enrollment.state !== "EXPIRED") throw new Error("INVALID_IAM_RESPONSE");
        return enrollment;
      },
      async confirmEnrollment(credential, enrollmentId, command) {
        const target = accountIdentifier(enrollmentId);
        if (!/^[0-9]{6}$/.test(command.code)) throw new Error("INVALID_IAM_RESPONSE");
        return parseTOTPEnrollmentConfirmation(await requestJSON<unknown>(
          `/api/iam/v1/auth/totp/enrollments/${encodeURIComponent(target)}:confirm`,
          { method: "POST", headers: { ...accountHeaders(credential), "Content-Type": "application/json" },
            body: JSON.stringify({ requestId: accountIdentifier(command.requestId), code: accountText(command.code) }) }
        ), target, "REPLACEMENT");
      }
    },
    removal: {
      async startStepUp(credential, command) {
        const requestId = accountIdentifier(command.requestId);
        const expectedFactorRevision = boundedFactorRevision(command.expectedFactorRevision);
        const proof = parseSecurityStepUp(await requestJSON<unknown>("/api/iam/v1/auth/step-up", {
          method: "POST", headers: { ...accountHeaders(credential), "Content-Type": "application/json" },
          body: JSON.stringify({ requestId, operation: "TOTP_REMOVE", expectedFactorRevision })
        }), "TOTP_REMOVE");
        if (proof.requestId !== requestId || proof.expectedFactorRevision !== expectedFactorRevision || proof.state !== "PENDING") throw new Error("INVALID_IAM_RESPONSE");
        return proof;
      },
      async stepUpByRequest(credential, requestId) {
        const target = accountIdentifier(requestId);
        const proof = parseSecurityStepUp(await requestJSON<unknown>(
          `/api/iam/v1/auth/step-up/by-request/${encodeURIComponent(target)}`, { headers: accountHeaders(credential) }
        ), "TOTP_REMOVE");
        if (proof.requestId !== target) throw new Error("INVALID_IAM_RESPONSE");
        return proof;
      },
      async verifyStepUp(credential, stepUpId, command) {
        const target = accountIdentifier(stepUpId);
        if (!/^[0-9]{6}$/.test(command.code)) throw new Error("INVALID_IAM_RESPONSE");
        const proof = parseSecurityStepUp(await requestJSON<unknown>(
          `/api/iam/v1/auth/step-up/${encodeURIComponent(target)}:verify`,
          { method: "POST", headers: { ...accountHeaders(credential), "Content-Type": "application/json" },
            body: JSON.stringify({ requestId: accountIdentifier(command.requestId), password: accountText(command.password), code: accountText(command.code) }) }
        ), "TOTP_REMOVE");
        if (proof.id !== target || proof.state !== "PROVED" && proof.state !== "EXPIRED") throw new Error("INVALID_IAM_RESPONSE");
        return proof;
      },
      async remove(credential, command) {
        const requestId = accountIdentifier(command.requestId);
        const expectedFactorRevision = boundedFactorRevision(command.expectedFactorRevision);
        return parseTOTPRemovalResponse(await requestJSON<unknown>("/api/iam/v1/auth/totp:remove", {
          method: "POST", headers: { ...accountHeaders(credential), "Content-Type": "application/json" },
          body: JSON.stringify({ requestId, stepUpId: accountIdentifier(command.stepUpId), expectedFactorRevision })
        }), requestId, expectedFactorRevision);
      },
      async removalByRequest(credential, requestId) {
        const target = accountIdentifier(requestId);
        return parseAuthenticatorRemoval(await requestJSON<unknown>(
          `/api/iam/v1/auth/totp/removals/by-request/${encodeURIComponent(target)}`, { headers: accountHeaders(credential) }
        ), target);
      }
    },
    async totpEnrollment(credential, enrollmentId) {
      const target = accountIdentifier(enrollmentId);
      const enrollment = parseTOTPEnrollment(await requestJSON<unknown>(
        `/api/iam/v1/auth/totp/enrollments/${encodeURIComponent(target)}`,
        { headers: accountHeaders(credential) }
      ));
      if (enrollment.id !== target) throw new Error("INVALID_IAM_RESPONSE");
      return enrollment;
    },
    async totpEnrollmentByRequest(credential, requestId) {
      const target = accountIdentifier(requestId);
      const enrollment = parseTOTPEnrollment(await requestJSON<unknown>(
        `/api/iam/v1/auth/totp/enrollments/by-request/${encodeURIComponent(target)}`,
        { headers: accountHeaders(credential) }
      ));
      if (enrollment.requestId !== target) throw new Error("INVALID_IAM_RESPONSE");
      return enrollment;
    },
    async cancelTOTPEnrollment(credential, enrollmentId) {
      const target = accountIdentifier(enrollmentId);
      const enrollment = parseTOTPEnrollment(await requestJSON<unknown>(
        `/api/iam/v1/auth/totp/enrollments/${encodeURIComponent(target)}`,
        { method: "DELETE", headers: accountHeaders(credential) }
      ));
      if (enrollment.id !== target || (enrollment.state !== "CANCELLED" && enrollment.state !== "EXPIRED")) throw new Error("INVALID_IAM_RESPONSE");
      return enrollment;
    },
    async confirmTOTPEnrollment(credential, enrollmentId, command) {
      const target = accountIdentifier(enrollmentId);
      const code = accountText(command.code);
      return parseTOTPEnrollmentConfirmation(await requestJSON<unknown>(
        `/api/iam/v1/auth/totp/enrollments/${encodeURIComponent(target)}:confirm`,
        {
          method: "POST",
          headers: { ...accountHeaders(credential), "Content-Type": "application/json" },
          body: JSON.stringify({ requestId: accountIdentifier(command.requestId), code })
        }
      ), target);
    },
    recoveryCodes: {
      async startStepUp(credential, command) {
        const requestId = accountIdentifier(command.requestId);
        const expectedFactorRevision = boundedFactorRevision(command.expectedFactorRevision);
        const result = parseSecurityStepUp(await requestJSON<unknown>("/api/iam/v1/auth/step-up", {
          method: "POST",
          headers: { ...accountHeaders(credential), "Content-Type": "application/json" },
          body: JSON.stringify({ requestId, operation: "RECOVERY_CODES_REGENERATE", expectedFactorRevision })
        }), "RECOVERY_CODES_REGENERATE");
        if (result.requestId !== requestId || result.expectedFactorRevision !== expectedFactorRevision || result.state !== "PENDING") {
          throw new Error("INVALID_IAM_RESPONSE");
        }
        return result;
      },
      async stepUpByRequest(credential, requestId) {
        const target = accountIdentifier(requestId);
        const result = parseSecurityStepUp(await requestJSON<unknown>(
          `/api/iam/v1/auth/step-up/by-request/${encodeURIComponent(target)}`,
          { headers: accountHeaders(credential) }
        ), "RECOVERY_CODES_REGENERATE");
        if (result.requestId !== target) throw new Error("INVALID_IAM_RESPONSE");
        return result;
      },
      async verifyStepUp(credential, stepUpId, command) {
        const target = accountIdentifier(stepUpId);
        const result = parseSecurityStepUp(await requestJSON<unknown>(
          `/api/iam/v1/auth/step-up/${encodeURIComponent(target)}:verify`,
          {
            method: "POST",
            headers: { ...accountHeaders(credential), "Content-Type": "application/json" },
            body: JSON.stringify({
              requestId: accountIdentifier(command.requestId),
              password: accountText(command.password),
              code: accountText(command.code)
            })
          }
        ), "RECOVERY_CODES_REGENERATE");
        if (result.id !== target || result.state !== "PROVED" && result.state !== "EXPIRED") throw new Error("INVALID_IAM_RESPONSE");
        return result;
      },
      async regenerate(credential, command) {
        const requestId = accountIdentifier(command.requestId);
        const stepUpId = accountIdentifier(command.stepUpId);
        const expectedFactorRevision = boundedFactorRevision(command.expectedFactorRevision);
        const result = parseRecoveryCodeRegenerationResponse(await requestJSON<unknown>("/api/iam/v1/auth/recovery-codes:regenerate", {
          method: "POST",
          headers: { ...accountHeaders(credential), "Content-Type": "application/json" },
          body: JSON.stringify({ requestId, stepUpId, expectedFactorRevision })
        }));
        if (result.regeneration.requestId !== requestId || result.regeneration.factorRevision !== expectedFactorRevision) {
          throw new Error("INVALID_IAM_RESPONSE");
        }
        return result;
      },
      async regenerationByRequest(credential, requestId) {
        const target = accountIdentifier(requestId);
        const result = parseRecoveryCodeRegeneration(await requestJSON<unknown>(
          `/api/iam/v1/auth/recovery-codes/regenerations/by-request/${encodeURIComponent(target)}`,
          { headers: accountHeaders(credential) }
        ));
        if (result.requestId !== target) throw new Error("INVALID_IAM_RESPONSE");
        return result;
      }
    }
  },
  sessions: {
    async touchCurrent(credential: string, expected: SessionSummary): Promise<SessionActivity> {
      const response = await requestJSONResponse<unknown>("/api/iam/v1/auth/sessions/current:touch", {
        method: "POST",
        headers: accountHeaders(credential)
      });
      if (response.headers.get("Cache-Control")?.trim().toLowerCase() !== "no-store") throw new Error("INVALID_IAM_RESPONSE");
      return parseSessionActivity(response.body, expected);
    },
    async list(credential: string, after?: string): Promise<OwnSessionPage> {
      return parseOwnSessionPage(await requestJSON<unknown>(
        `/api/iam/v1/auth/sessions${pageQuery(after)}`,
        { headers: accountHeaders(credential) }
      ));
    },
    async revoke(credential: string, targetSessionId: string, requestId: string): Promise<OwnSessionRevocation> {
      const target = accountIdentifier(targetSessionId);
      const request = accountIdentifier(requestId);
      const value = await requestJSON<unknown>(`/api/iam/v1/auth/sessions/${encodeURIComponent(target)}:revoke`, {
        method: "POST",
        headers: { ...accountHeaders(credential), "Content-Type": "application/json" },
        body: JSON.stringify({ requestId: request })
      });
      return parseOwnSessionRevocation(value, target);
    },
    async revokeOthers(credential: string, requestId: string): Promise<OtherSessionsRevocation> {
      const request = accountIdentifier(requestId);
      const value = await requestJSON<unknown>("/api/iam/v1/auth/sessions:revoke-others", {
        method: "POST",
        headers: { ...accountHeaders(credential), "Content-Type": "application/json" },
        body: JSON.stringify({ requestId: request })
      });
      return parseOtherSessionsRevocation(value, request);
    }
  }
};
