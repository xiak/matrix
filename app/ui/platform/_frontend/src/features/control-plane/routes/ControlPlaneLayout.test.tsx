import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { LocaleProvider } from "@/i18n/LocaleProvider";
import type { AccountIdentity, ActionCapability, IamAction } from "@/features/auth/domain/accounts";
import { httpAccountRepository } from "@/features/auth/repositories/httpIamRepository";
import * as enterprises from "@/features/enterprise/repositories/httpEnterprise";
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
  useSessionCredential: () => route.id,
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
  vi.spyOn(enterprises, "listEnterprises").mockResolvedValue([]);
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
  it("shares only the initial IAM check and discovers managed services when the product menu opens", async () => {
    const who = vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(
      identity("ROOT_IDENTITY", [ability("iam.user.list")]));
    const definitions = vi.spyOn(httpControlPlaneRepository, "listServiceDefinitions")
      .mockRejectedValue(new HttpProblem(403, "denied"));
    const combined = { repository: httpControlPlaneRepository, href: () => "/console/", render: () => null };
    const shell = () => <LocaleProvider><ControlPlaneLayout combined={combined}>{null}</ControlPlaneLayout></LocaleProvider>;
    window.history.replaceState(null, "", "/console/access/users/");
    const page = render(shell());
    await waitFor(() => expect(httpAccountRepository.listUsers).toHaveBeenCalledTimes(1));
    expect(who).toHaveBeenCalledTimes(1);
    expect(definitions).not.toHaveBeenCalled();
    expect(httpAuditRepository.query).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "打开产品与服务" }));
    await waitFor(() => expect(definitions).toHaveBeenCalledExactlyOnceWith("one"));
    expect(httpAccountRepository.listUsers).toHaveBeenCalledTimes(1);
    window.history.replaceState(null, "", "/console/");
    page.rerender(shell());
    window.history.replaceState(null, "", "/console/access/users/");
    page.rerender(shell());
    await waitFor(() => expect(who).toHaveBeenCalledTimes(2));
  });

  it("checks PaaS installation on direct entry without probing audit or managed services", async () => {
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(identity("ROOT_IDENTITY", []));
    const definitions = vi.spyOn(httpControlPlaneRepository, "listServiceDefinitions");
    const enter = vi.fn(() => <p>Application list</p>);
    const combined = { repository: httpControlPlaneRepository, href: () => "/console/applications/", render: enter };
    const shell = () => <LocaleProvider><ControlPlaneLayout combined={combined}>{null}</ControlPlaneLayout></LocaleProvider>;
    const app = { id: "application-paas", version: "v0.1.0", salesClosed: false };
    vi.mocked(controlPlaneInventory).mockResolvedValueOnce([{ ...app, health: "UNAVAILABLE" }])
      .mockResolvedValueOnce([{ ...app, health: "READY" }]);
    window.history.replaceState(null, "", "/console/applications/");
    const page = render(shell());
    await screen.findByText("当前身份无法访问此页面");
    expect(enter).not.toHaveBeenCalled();
    route.id = "two";
    page.rerender(shell());
    await screen.findByText("Application list");
    expect(controlPlaneInventory).toHaveBeenCalledWith("two", expect.any(AbortSignal), "products");
    expect(definitions).not.toHaveBeenCalled();
    expect(httpAuditRepository.query).not.toHaveBeenCalled();
  });

  it("keeps a platform administrator in the platform portal even when they have account grants", async () => {
    route.user = "another-root";
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(identity("ROOT_IDENTITY", [
      ability("iam.account.read", "collection"), ability("iam.user.list"), ability("iam.user.create")
    ]));
    vi.mocked(controlPlaneInventory).mockResolvedValue([{ id: "devops", version: "v1.0.0", salesClosed: false }]);
    const page = render(app());
    await screen.findByText("平台管理员");
    expect(menu().getByText("企业管理")).toBeTruthy();
    expect(menu().getByText("租户管理")).toBeTruthy();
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
    await screen.findByText("暂无企业");
    expect(screen.queryByText("Acme")).toBeNull();
    const link = new URL((screen.getByRole("link", { name: "开通企业" }) as HTMLAnchorElement).href);
    expect(link.searchParams.get("view")).toBe("enterprises");
    expect(link.searchParams.get("action")).toBe("create");
    route.id = "read-only";
    page.rerender(app());
    await screen.findByText("暂无企业");
    expect(screen.queryByRole("link", { name: "开通企业" })).toBeNull();
  });

  it("searches the department menu without replacing the member filter or the saved expansion state", async () => {
    route.user = "director";
    const delegated = identity("USER", [ability("iam.user.list"), ability("iam.group.list")]);
    vi.spyOn(httpAccountRepository, "listGroups").mockResolvedValue({ items: [], nextAfter: null });
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue({ ...delegated, enterpriseAdministrator: true });
    const createdAt = "2026-12-01T00:00:00Z";
    const read = vi.spyOn(enterprises, "readOrganization").mockResolvedValue({
      enterprise: { id: "acme", displayName: "Acme", accountCount: 1, accountLimit: 2, homeAccountId: "company",
        administratorId: route.user, resourceVersion: 1, createdAt, updatedAt: createdAt },
      accounts: [delegated.account], accountId: "company",
      departments: [{ id: "org", displayName: "技术部", parentId: null }, { id: "dev", displayName: "研发部", parentId: "org" }],
      members: [
        { userId: "director", displayName: "主管", loginName: "director", departmentId: null, status: "ACTIVE" },
        { userId: "emma", displayName: "李晓", loginName: "emma", departmentId: "dev", status: "ACTIVE" }
      ]
    });
    window.history.pushState(null, "", "/console/?view=organization");
    render(app());
    const departments = await screen.findByRole("searchbox", { name: /搜索部门/ });
    const members = screen.getByRole("searchbox", { name: /搜索姓名/ });
    fireEvent.click(menu().getByRole("button", { name: "收起技术部" }));
    expect(menu().queryByText("研发部")).toBeNull();
    fireEvent.change(members, { target: { value: "emma" } });
    fireEvent.change(departments, { target: { value: "DEV" } });
    expect(menu().getByText("技术部")).toBeTruthy();
    fireEvent.click(menu().getByText("研发部"));
    fireEvent.change(departments, { target: { value: "missing" } });
    expect(menu().getByText("没有匹配的部门")).toBeTruthy();
    expect(screen.getByText("李晓")).toBeTruthy();
    fireEvent.keyDown(departments, { key: "Escape" });
    expect(menu().queryByText("研发部")).toBeNull();
    expect(screen.getByRole("heading", { name: "研发部" })).toBeTruthy();
    expect(screen.getByDisplayValue("emma")).toBe(members);
    expect(read).toHaveBeenCalledTimes(1);
  });

  it("keeps department edits while switching views, excludes descendants, and never infers user or group grants", async () => {
    route.user = "director";
    const delegated = identity("USER", []);
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue({ ...delegated, enterpriseAdministrator: true });
    const list = vi.spyOn(httpAccountRepository, "listGroups");
    const membership = vi.spyOn(httpAccountRepository, "listGroupMemberships");
    const write = vi.spyOn(enterprises, "changeOrganization").mockRejectedValue(new HttpProblem(409, "conflict"));
    const createdAt = "2026-12-01T00:00:00Z";
    vi.spyOn(enterprises, "readOrganization").mockResolvedValue({
      enterprise: { id: "acme", displayName: "Acme", accountCount: 1, accountLimit: 2, homeAccountId: "company",
        administratorId: route.user, resourceVersion: 4, createdAt, updatedAt: createdAt },
      accounts: [delegated.account], accountId: "company",
      departments: [{ id: "org", displayName: "技术部", parentId: null }, { id: "dev", displayName: "研发部", parentId: "org" }],
      members: [{ userId: "emma", displayName: "李晓", loginName: "emma", departmentId: "dev", status: "ACTIVE" }]
    });
    window.history.replaceState(null, "", "/console/?view=organization");
    render(app());
    await screen.findByRole("group", { name: "组织图" });
    const press = (name: string) => fireEvent.click(screen.getByRole("button", { name }));
    fireEvent.click(menu().getByText("技术部"));
    const name = () => screen.getByRole("textbox", { name: "部门名称" });
    fireEvent.change(name(), { target: { value: "平台部" } });
    expect(screen.getByRole("combobox", { name: "上级部门" }).querySelectorAll("option")).toHaveLength(1);
    press("部门目录");
    fireEvent.click(menu().getByText("研发部"));
    press("组织图");
    fireEvent.click(menu().getByText("技术部"));
    expect((name() as HTMLInputElement).value).toBe("平台部");
    press("仅直属");
    expect(screen.queryByText("李晓")).toBeNull();
    press("含下级部门");
    press("李晓");
    expect(screen.queryByRole("link", { name: "用户详情" })).toBeNull();
    expect(screen.queryByRole("button", { name: "管理用户组" })).toBeNull();
    expect(screen.queryByRole("link", { name: "创建子账号" })).toBeNull();
    expect(list).not.toHaveBeenCalled();
    expect(membership).not.toHaveBeenCalled();
    press("返回部门");
    expect(write).not.toHaveBeenCalled();
    press("保存更改");
    await screen.findByRole("button", { name: "核对最新状态" });
    expect(write).toHaveBeenCalledTimes(1);
    expect((screen.getByRole("button", { name: "保存更改" }) as HTMLButtonElement).disabled).toBe(true);
    expect(menu().queryByText("平台部")).toBeNull();
  });

  it("admits only the designated administrator and checks the same session on direct access", async () => {
    route.user = "director";
    const delegated = identity("USER", [ability("iam.user.list"), ability("iam.group.list")]);
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValueOnce({ ...delegated, enterpriseAdministrator: true })
      .mockResolvedValue(delegated);
    const reader = vi.spyOn(enterprises, "readOrganization").mockRejectedValue(new HttpProblem(403, "iam.authorization.denied"));
    window.history.pushState(null, "", "/console/?view=organization");
    const page = render(app());
    await screen.findByText("当前身份没有操作权限。");
    expect(reader).toHaveBeenCalledExactlyOnceWith("one", "company", "director");
    expect(menu().getByText("组织架构")).toBeTruthy();
    expect(menu().queryByText("企业管理")).toBeNull();
    route.id = "two";
    page.rerender(app());
    await screen.findByText("当前身份无法访问此页面");
    expect(menu().queryByText("组织架构")).toBeNull();
    expect(reader).toHaveBeenCalledTimes(1);
    window.history.pushState(null, "", "/console/?view=enterprises&action=create");
    page.rerender(app());
    expect(screen.queryByRole("form", { name: "开通企业" })).toBeNull();
    expect(enterprises.listEnterprises).not.toHaveBeenCalled();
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
