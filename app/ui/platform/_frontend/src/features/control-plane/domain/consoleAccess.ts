import type { AccountAccessView, AccountIdentity, IamAction } from "@/features/auth/domain/accounts";

// Only a verified IAM capability on the account collection admits the platform portal.
export function consoleAccess(identity: AccountIdentity) {
  const may = (action: IamAction, id = identity.account.id, kind: "ACCOUNT" | "USER" = "ACCOUNT") =>
    identity.capabilities.some((c) => c.action === action && c.available &&
      c.resource.kind === kind && c.resource.id === id);
  const platform = may("iam.account.read", "collection");
  const owner = !platform && identity.identityKind === "ROOT_IDENTITY";
  const directory = !platform && identity.identityKind === "USER" && identity.enterpriseAdministrator === true;
  const provision = platform && may("iam.account.create", "collection");
  const views = new Set<AccountAccessView>(["overview", "sessions", "settings", "role-access"]);
  if (owner && !identity.federation) {
    views.add("providers");
    views.add("user-sso");
  }
  if (may("iam.user.list")) {
    views.add("users");
    if (may("iam.user.create")) views.add("create-user");
  }
  if (may("iam.group.list")) {
    views.add("groups");
    if (may("iam.group.create")) views.add("create-group");
  }
  if (may("iam.role.list")) {
    views.add("roles");
    if (may("iam.role.create")) views.add("create-role");
  }
  if (may("iam.policy.list")) {
    views.add("policies");
    if (may("iam.policy.create")) views.add("create-policy");
  }
  if (may("iam.service-role-template.list") || may("iam.service-linked-role.list")) views.add("service-authorizations");
  if (may("iam.access-key.list", identity.user.id, "USER")) views.add("keys");
  if (may("iam.access-analyzer.list") || may("iam.access-analyzer.create")) views.add("access-analysis");
  if (may("iam.security-report.create")) views.add("security-reports");
  return { platform, owner, directory, provision, views, accountSettings: may("iam.security-settings.read"), signIn: may("iam.account.alias-set") };
}

export type ConsoleAccess = ReturnType<typeof consoleAccess>;
