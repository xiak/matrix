import { cleanup, render, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { LocaleProvider } from "@/i18n/LocaleProvider";
import type { AccountIdentity, ActionCapability, IamAction } from "@/features/auth/domain/accounts";
import { httpAccountRepository } from "@/features/auth/repositories/httpIamRepository";
import { HttpProblem } from "@/infrastructure/http/jsonRequest";
import { httpAuditRepository, queryPlatformAudit } from "@/features/audit/repositories/httpAuditRepository";
import { httpControlPlaneRepository } from "../repositories/httpControlPlaneRepository";
import { controlPlaneInventory } from "../repositories/installedProducts";
import ControlPlaneLayout from "./ControlPlaneLayout";

const route = vi.hoisted(() => ({ user: "admin", id: "one", exit: vi.fn(), expire: vi.fn() }));
vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
  usePathname: () => window.location.pathname,
  useSearchParams: () => new URLSearchParams(window.location.search)
}));
vi.mock("@/features/auth/application/SessionProvider", () => ({
  useSession: () => ({
    current: { session: { id: route.id, organizationId: "company", principalId: route.user }, loginName: route.user },
    phase: "authenticated", logout: route.exit
  })
}));
vi.mock("@/features/auth/application/RoleSessionProvider", () => ({
  useRoleSession: () => ({ mode: "USER", supported: false }),
  useEffectiveCredential: () => route.id,
  useExpireEffectiveCredential: () => route.expire
}));
vi.mock("../repositories/installedProducts", () => ({ controlPlaneInventory: vi.fn() }));
vi.mock("@/features/audit/repositories/httpAuditRepository", () => ({
  queryPlatformAudit: vi.fn(),
  httpAuditRepository: { query: vi.fn() }
}));

function ability(action: IamAction, id = "company"): ActionCapability {
  return { action, available: true, restrictionReason: null, resource: { kind: "ACCOUNT", id } };
}
function identity(kind: AccountIdentity["identityKind"], capabilities: ActionCapability[]): AccountIdentity {
  return {
    identityKind: kind, capabilities, policySources: [],
    account: { id: "company", displayName: "Acme", status: "ACTIVE", resourceVersion: 1,
      loginAlias: null, rootIdentity: { loginName: "owner", principalId: kind === "ROOT_IDENTITY" ? route.user : "owner" } },
    user: { id: route.user, accountId: "company", loginName: route.user, displayName: route.user, status: "ACTIVE", resourceVersion: 1, mustChangePassword: false },
    permissionBoundary: { accountId: "company", userId: route.user, resourceVersion: 1, policy: null }
  };
}
function app() { return <LocaleProvider><ControlPlaneLayout>{null}</ControlPlaneLayout></LocaleProvider>; }
function menu() { return within(document.getElementById("console-product-navigation")!); }

beforeEach(() => {
  route.user = "admin";
  route.id = "one";
  window.history.replaceState(null, "", "/console/");
  vi.mocked(controlPlaneInventory).mockResolvedValue("empty");
  vi.spyOn(httpAccountRepository, "listAccounts").mockResolvedValue({ items: [], nextAfter: null });
  vi.spyOn(httpAccountRepository, "listUsers").mockResolvedValue({ items: [], nextAfter: null });
  vi.mocked(httpAuditRepository.query).mockRejectedValue(new HttpProblem(403, "denied"));
  vi.mocked(queryPlatformAudit).mockRejectedValue(new HttpProblem(403, "denied"));
  vi.stubGlobal("fetch", vi.fn().mockResolvedValue({ ok: true, json: async () => ({
    apiVersion: "installation.matrix.xiak.com/v1", kind: "Readiness", state: "READY", releaseId: "v1", checkedAt: "2026-12-24T00:00:00Z"
  }) }));
});
afterEach(() => { cleanup(); vi.restoreAllMocks(); vi.clearAllMocks(); vi.unstubAllGlobals(); });

describe("live console authority and navigation", () => {
  it("keeps a platform administrator in the platform portal even when they have account grants", async () => {
    route.user = "another-root";
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(identity("ROOT_IDENTITY", [
      ability("iam.account.read", "collection"), ability("iam.user.list"), ability("iam.user.create")
    ]));
    vi.mocked(controlPlaneInventory).mockResolvedValue([{ id: "devops", version: "v1.0.0", salesClosed: false }]);
    const page = render(app());
    await screen.findByText("平台管理员");
    expect(menu().getByText("企业账号")).toBeTruthy();
    expect(menu().queryByText("访问管理")).toBeNull();
    expect(screen.queryByRole("group", { name: "切换管理范围" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Acme" })).toBeNull();
    for (const href of ["/console/access/users/", "/console/access/create-user/", "/console/?service=devops",
      "/console/?view=grants", "/console/access/role-access/", "/console/access/settings/?section=account-security",
      "/console/access/settings/?section=sign-in", "/console/audit/?scope=account"]) {
      window.history.pushState(null, "", href);
      page.rerender(app());
      expect(await screen.findByText("当前身份无法访问此页面")).toBeTruthy();
    }
    window.history.pushState(null, "", "/console/?scope=account");
    page.rerender(app());
    expect(menu().getByText("平台总览")).toBeTruthy();
    expect(screen.queryByText("团队与权限")).toBeNull();
    expect(httpAccountRepository.listUsers).not.toHaveBeenCalled();
    expect(httpAuditRepository.query).not.toHaveBeenCalled();
    expect(queryPlatformAudit).toHaveBeenCalled();
    expect(httpAccountRepository.currentIdentity).toHaveBeenCalledTimes(1);
  });

  it("excludes the IAM protected account and requires the independent create capability for onboarding", async () => {
    const read = ability("iam.account.read", "collection");
    const create = ability("iam.account.create", "collection");
    const admin = identity("ROOT_IDENTITY", [read, create]);
    const protectedAccount = { account: admin.account, capabilities: [
      { ...ability("iam.account.set-status"), available: false, restrictionReason: "SYSTEM_ACCOUNT_PROTECTED" as const }
    ] };
    vi.mocked(httpAccountRepository.listAccounts).mockResolvedValue({ items: [protectedAccount], nextAfter: null });
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValueOnce(admin)
      .mockResolvedValue(identity("ROOT_IDENTITY", [read]));
    const page = render(app());
    await screen.findByText("暂无企业账号");
    expect(screen.queryByText("Acme")).toBeNull();
    const link = new URL((screen.getByRole("link", { name: "开通企业账号" }) as HTMLAnchorElement).href);
    expect(link.pathname.replace(/\/$/, "")).toBe("/console/access/tenants");
    expect(link.searchParams.get("action")).toBe("create");
    route.id = "read-only";
    page.rerender(app());
    await screen.findByText("暂无企业账号");
    expect(screen.queryByRole("link", { name: "开通企业账号" })).toBeNull();
  });

  it("keeps installed tenant workspaces closed to platform identities in the combined export", async () => {
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(identity("ROOT_IDENTITY", [
      ability("iam.account.read", "collection")
    ]));
    vi.mocked(controlPlaneInventory).mockResolvedValue([{ id: "devops", version: "v1.0.0", salesClosed: false }]);
    const load = vi.spyOn(httpControlPlaneRepository, "load").mockResolvedValue({ regions: [] });
    const definitions = vi.spyOn(httpControlPlaneRepository, "listServiceDefinitions");
    const enter = vi.fn(() => null);
    window.history.replaceState(null, "", "/console/devops/");
    render(<LocaleProvider><ControlPlaneLayout combined={{
      repository: httpControlPlaneRepository, href: () => "/console/devops/", render: enter
    }}>{null}</ControlPlaneLayout></LocaleProvider>);
    await screen.findByText("当前身份无法访问此页面");
    expect(enter).not.toHaveBeenCalled();
    expect(load.mock.calls.every(([, resources]) => resources.every((key) => key === "regions"))).toBe(true);
    expect(definitions).not.toHaveBeenCalled();
  });

  it("does not infer platform authority from the name admin or from a requested URL", async () => {
    window.history.replaceState(null, "", "/console/?scope=platform");
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(identity("ROOT_IDENTITY", [ability("iam.user.list")]));
    const page = render(app());
    await screen.findByText("团队与权限");
    expect(menu().getByText("控制台总览")).toBeTruthy();
    expect(screen.queryByRole("group", { name: "切换管理范围" })).toBeNull();
    expect(menu().queryByText("产品目录")).toBeNull();
    window.history.pushState(null, "", "/console/access/tenants/");
    page.rerender(app());
    expect(await screen.findByText("当前身份无法访问此页面")).toBeTruthy();
    expect(httpAccountRepository.listAccounts).not.toHaveBeenCalled();
    expect(queryPlatformAudit).not.toHaveBeenCalled();
  });

  it("gives a user only personal tools and installed products, and discards them on session change", async () => {
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(identity("USER", []));
    vi.mocked(controlPlaneInventory).mockResolvedValueOnce([{ id: "devops", version: "v1.0.0", salesClosed: false }]);
    const page = render(app());
    await screen.findByText("我的账号");
    expect(await menu().findByText("DevOps")).toBeTruthy();
    expect(menu().getByText("我的权限")).toBeTruthy();
    expect(menu().getByText("个人安全")).toBeTruthy();
    expect(menu().queryByText("访问管理")).toBeNull();
    expect(menu().queryByText("操作审计")).toBeNull();
    expect(httpAccountRepository.listUsers).not.toHaveBeenCalled();
    route.id = "two";
    window.history.pushState(null, "", "/console/?service=devops");
    page.rerender(app());
    expect(screen.queryByText("v1.0.0")).toBeNull();
    await screen.findByText("当前身份无法访问此页面");
    expect(menu().queryByText("DevOps")).toBeNull();
    window.history.pushState(null, "", "/console/access/users/");
    page.rerender(app());
    expect(screen.getByText("当前身份无法访问此页面")).toBeTruthy();
    expect(httpAccountRepository.listUsers).not.toHaveBeenCalled();
  });

  it("fails closed if IAM answers for the wrong session principal", async () => {
    const mismatch = identity("ROOT_IDENTITY", [ability("iam.account.read", "collection")]);
    mismatch.user.id = "other";
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(mismatch);
    render(app());
    expect(await screen.findByText("暂时无法确认当前身份")).toBeTruthy();
    expect(httpAccountRepository.listAccounts).not.toHaveBeenCalled();
    expect(controlPlaneInventory).not.toHaveBeenCalled();
  });
});
