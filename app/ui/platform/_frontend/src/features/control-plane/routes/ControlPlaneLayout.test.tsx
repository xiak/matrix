import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { StrictMode, Suspense, useContext, useEffect, useLayoutEffect, useState } from "react";
import { Boxes } from "lucide-react";
import { Sider, type SiderMenu } from "@ui/xiak";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { LocaleProvider } from "@/i18n/LocaleProvider";
import type { NotificationSubscription, SubscriptionCenter } from "@/features/auth/domain/notifications";
import type { AccountIdentity, ActionCapability, IamAction } from "@/features/auth/domain/accounts";
import { OwnSessionsProvider } from "@/features/auth/application/OwnSessionsProvider";
import { httpAccountRepository, httpFederationRepository, httpIamRepository, personalNotifications } from "@/features/auth/repositories/httpIamRepository";
import * as enterprises from "@/features/enterprise/repositories/httpEnterprise";
import { HttpProblem } from "@/infrastructure/http/jsonRequest";
import { httpAuditRepository, queryPlatformAudit } from "@/features/audit/repositories/httpAuditRepository";
import { AUDIT_API_VERSION } from "@/features/audit/domain/audit";
import { httpControlPlaneRepository } from "../repositories/httpControlPlaneRepository";
import { controlPlaneInventory } from "../repositories/installedProducts";
import { ConsoleFrame } from "../renderers/ConsoleFrame";
import { consoleRouteHref } from "../domain/selection";
import { installedWorkspaces } from "../scenes/serviceDirectory";
import ControlPlaneLayout, { type CombinedProducts } from "./ControlPlaneLayout";

const route = vi.hoisted(() => ({ user: "admin", id: "one", restoringRole: false, exit: vi.fn(), expire: vi.fn(), take: vi.fn(), push: vi.fn() }));
vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: route.push, replace: vi.fn() }),
  usePathname: () => window.location.pathname,
  useSearchParams: () => new URLSearchParams(window.location.search)
}));
vi.mock("next/link", () => ({
  default: ({ onNavigate, onClick, replace, scroll, prefetch, ...props }: React.ComponentProps<"a"> & {
    replace?: boolean; scroll?: boolean; prefetch?: boolean; onNavigate?(event: { preventDefault(): void }): void;
  }) => <a {...props} data-replace={replace} data-scroll={scroll} data-prefetch={prefetch} onClick={event => {
    onClick?.(event);
    if (event.defaultPrevented) return;
    event.preventDefault();
    onNavigate?.({ preventDefault() {} });
  }} />
}));
vi.mock("@/features/auth/application/SessionProvider", () => ({
  useSessionCredential: () => route.id,
  usePasswordRequirementReader: () => null,
  useSession: () => ({
    current: { session: { id: route.id, organizationId: "company", principalId: route.user }, loginName: route.user },
    phase: "authenticated", sessionRevision: route.id, logout: route.exit, takeRestoredIdentity: route.take,
    passwordChange: { identity: route.id, state: "idle" },
    expire: route.expire, isCurrentSession: (id: string, revision: string) => route.id === id && route.id === revision
  })
}));
vi.mock("@/features/auth/application/RoleSessionProvider", () => ({
  useRoleSession: () => ({ mode: route.restoringRole ? "BLOCKED" : "USER", restoringRole: route.restoringRole, supported: false }),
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
  route.take.mockReset();
  route.push.mockReset();
  route.user = "admin";
  route.id = "one";
  route.restoringRole = false;
  vi.spyOn(personalNotifications, "watch").mockImplementation(() => new Promise(() => {}));
  vi.spyOn(personalNotifications, "summary").mockResolvedValue({ unreadCount: 0, through: "current" });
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
afterEach(() => { cleanup(); sessionStorage.clear(); vi.restoreAllMocks(); vi.clearAllMocks(); vi.unstubAllGlobals(); });

describe("live console authority and navigation", () => {
  const provider = { providerId: "oidc", displayName: "Enterprise IdP", issuer: "https://id.example.test", protocol: "OIDC" as const,
    enabled: false, bindings: [], version: 0 };
  it.each(["member", "director", "platform"])("never sends a provider request for a %s opening SSO administration directly", async actor => {
    const entry = actor === "platform" ? identity("ROOT_IDENTITY", [ability("iam.account.read", "collection")]) :
      { ...identity("USER", [ability("iam.user.list")]), enterpriseAdministrator: actor === "director" };
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(entry);
    const read = vi.spyOn(httpFederationRepository, "list").mockResolvedValue([provider]);
    window.history.replaceState(null, "", "/console/access/user-sso/");
    render(app());
    await screen.findByText("当前身份无法访问此页面");
    expect(read).not.toHaveBeenCalled();
    expect(screen.queryByRole("link", { name: "身份提供商" })).toBeNull();
    expect(screen.queryByRole("link", { name: "用户单点登录" })).toBeNull();
  });

  it("opens the tenant provider directory and keeps the role journey read-only", async () => {
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(identity("ROOT_IDENTITY", []));
    vi.spyOn(httpFederationRepository, "list").mockResolvedValue([provider]);
    const save = vi.spyOn(httpFederationRepository, "replace");
    window.history.replaceState(null, "", "/console/access/providers/");
    render(app());
    await screen.findByText("Enterprise IdP");
    expect(httpAccountRepository.listUsers).not.toHaveBeenCalled();
    fireEvent.mouseDown(screen.getByRole("tab", { name: "角色 SSO 预览" }), { button: 0 });
    await screen.findByRole("tab", { name: "角色 SSO 预览", selected: true });
    expect(within(screen.getByRole("tabpanel")).queryByRole("button")).toBeNull();
    expect(save).not.toHaveBeenCalled();
  });

  it("never substitutes the first provider when a provider from the incoming link is unavailable", async () => {
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(identity("ROOT_IDENTITY", [ability("iam.user.list")]));
    vi.spyOn(httpFederationRepository, "list").mockResolvedValue([provider]);
    window.history.replaceState(null, "", "/console/access/user-sso/?provider=another");
    render(app());
    await screen.findByText("此身份提供商在当前租户不可用");
    expect(screen.queryByRole("button", { name: "保存更改" })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "查看可用来源" }));
    expect(screen.getByRole("option", { name: /Enterprise IdP/ })).toBeTruthy();
  });

  it("drops the entire user selector if a page includes a user from a different account", async () => {
    const root = identity("ROOT_IDENTITY", [ability("iam.user.list")]);
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(root);
    vi.spyOn(httpFederationRepository, "list").mockResolvedValue([provider]);
    vi.mocked(httpAccountRepository.listUsers).mockResolvedValue({ nextAfter: null, items: [
      { user: { ...root.user, accountId: "other-account", loginName: "unrelated", id: "unrelated" }, capabilities: [], policyAttachments: [] }
    ] });
    window.history.replaceState(null, "", "/console/access/user-sso/");
    render(app());
    await screen.findByText("暂时无法读取身份提供商");
    expect(screen.queryByText(/unrelated/)).toBeNull();
    expect(screen.queryByRole("button", { name: "添加绑定" })).toBeNull();
  });

  it("selects eligible local users across pages, confirms one scoped change, and rejects stale writes", async () => {
    const root = identity("ROOT_IDENTITY", [ability("iam.user.list")]);
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(root);
    const saml = { ...provider, protocol: "SAML" as const, providerId: "saml", version: 5 };
    vi.spyOn(httpFederationRepository, "list").mockResolvedValue([provider, saml]);
    const save = vi.spyOn(httpFederationRepository, "replace").mockRejectedValue(new HttpProblem(409, "conflict"));
    const row = (id: string, disabled = false) => ({ user: { ...root.user, id, loginName: id,
      status: disabled ? "DISABLED" as const : "ACTIVE" as const }, capabilities: [], policyAttachments: [] });
    vi.mocked(httpAccountRepository.listUsers).mockResolvedValueOnce({ items: [row(root.user.id), row("disabled", true),
      { ...row("first"), user: { ...row("first").user, mustChangePassword: true } }], nextAfter: "first" })
      .mockResolvedValueOnce({ items: [row("member")], nextAfter: null });
    window.history.replaceState(null, "", "/console/access/user-sso/?provider=saml");
    render(app());
    fireEvent.click(await screen.findByRole("button", { name: "添加绑定" }));
    const dialog = within(await screen.findByRole("dialog"));
    expect(dialog.getAllByRole("option")).toHaveLength(2);
    expect(dialog.getByText(/NameID/)).toBeTruthy();
    fireEvent.change(dialog.getByLabelText("IAM 用户"), { target: { value: "member" } });
    const subject = dialog.getByLabelText("外部用户标识");
    fireEvent.change(subject, { target: { value: "invalid value" } });
    expect(dialog.getByRole("button", { name: "加入列表" }).hasAttribute("disabled")).toBe(true);
    fireEvent.change(subject, { target: { value: "Subject-01" } });
    fireEvent.click(dialog.getByRole("button", { name: "加入列表" }));
    fireEvent.click(screen.getByRole("checkbox", { name: "启用用户单点登录" }));
    fireEvent.click(screen.getByRole("button", { name: "保存更改" }));
    expect(save).not.toHaveBeenCalled();
    fireEvent.click(await screen.findByRole("button", { name: "确认保存" }));
    await screen.findByText(/配置已由他人更新/);
    expect(save).toHaveBeenCalledExactlyOnceWith("one", "saml", { expectedVersion: 5, requestId: expect.stringMatching(/^ui-sso-/),
      enabled: true, bindings: [{ subject: "Subject-01", userId: "member" }] });
    expect(screen.queryByText("Subject-01")).toBeNull();
  });

  it("allows disabling a source with stale bindings without dropping or re-enabling those subjects", async () => {
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(identity("ROOT_IDENTITY", [ability("iam.user.list")]));
    const source = { ...provider, version: 2, enabled: true, bindings: [{ subject: "External-1", userId: "former-user" }] };
    vi.spyOn(httpFederationRepository, "list").mockResolvedValue([source]);
    const save = vi.spyOn(httpFederationRepository, "replace").mockResolvedValue([{ ...source, enabled: false, version: 3 }]);
    window.history.replaceState(null, "", "/console/access/user-sso/");
    render(app());
    await screen.findByText("用户不可用");
    fireEvent.click(screen.getByRole("checkbox", { name: "启用用户单点登录" }));
    fireEvent.click(screen.getByRole("button", { name: "保存更改" }));
    fireEvent.click(await screen.findByRole("button", { name: "确认保存" }));
    await screen.findByText("已保存单点登录配置。");
    expect(save).toHaveBeenCalledWith("one", "oidc", expect.objectContaining({ enabled: false, bindings: source.bindings }));
    fireEvent.click(screen.getByRole("checkbox", { name: "启用用户单点登录" }));
    expect(screen.getByRole("button", { name: "保存更改" }).hasAttribute("disabled")).toBe(true);
    fireEvent.click(screen.getByRole("button", { name: "移除 former-user 的绑定" }));
    expect(screen.queryByText("External-1")).toBeNull();
    expect(screen.getByText(/至少绑定一位/)).toBeTruthy();
  });
  const joined = { id: "first", type: "GROUP_JOINED" as const, groupId: "team-01", createdAt: "2026-12-25T02:03:04Z" };
  const left = { ...joined, id: "second", type: "GROUP_LEFT" as const };
  const counts = { RESOURCE_WARNING: 0, RESOURCE_CRITICAL: 0, RESOURCE_RECOVERED: 0, DEPLOYMENT_SUCCEEDED: 0,
    DEPLOYMENT_FAILED: 0, GROUP_JOINED: 0, GROUP_LEFT: 0 };
  const page = { unreadCount: 1, totalCount: 1, filteredUnreadCount: 1, unreadByType: { ...counts, GROUP_JOINED: 1 },
    through: "initial", items: [joined] };

  describe("personal subscriptions", () => {
    const rule: NotificationSubscription = { topic: "RESOURCE_ALERT", enabled: false, resourceVersion: 0,
      scope: "ALL", resourceIds: [], minimumLevel: "INFO", channels: [] };
    const deployments: NotificationSubscription = { ...rule, topic: "DEPLOYMENT_RESULT" };
    const center: SubscriptionCenter = { emailAvailable: false,
      resources: [{ id: "svc-orders", displayName: "Orders" }, { id: "svc-store", displayName: "Store" }], items: [rule, deployments] };
    const enabled: NotificationSubscription = { ...rule, enabled: true, scope: "SELECTED", resourceIds: ["svc-orders"],
      minimumLevel: "CRITICAL", channels: ["INBOX"], resourceVersion: 1 };
    const button = (name: string) => screen.getByRole("button", { name });
    const open = async (name = "订阅资源告警") => fireEvent.click(await screen.findByRole("button", { name }));

    beforeEach(() => {
      window.history.replaceState(null, "", "/console/messages/?tab=subscriptions");
      vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(identity("USER", []));
      vi.spyOn(personalNotifications, "summary").mockResolvedValue({ unreadCount: 0, through: "current" });
      vi.spyOn(personalNotifications, "subscriptions").mockResolvedValue(center);
    });

    it("withholds private settings and the bell until role restoration has finished", async () => {
      route.restoringRole = true;
      render(app());
      expect(await screen.findByRole("status")).toBeTruthy();
      expect(screen.queryByRole("button", { name: /打开通知|打开消息中心/ })).toBeNull();
      expect(personalNotifications.summary).not.toHaveBeenCalled();
      expect(personalNotifications.subscriptions).not.toHaveBeenCalled();
      expect(screen.queryByText("资源告警")).toBeNull();
    });

    it("keeps settings off the list route and renders only the localized type, severity and resource", async () => {
      window.history.replaceState(null, "", "/console/messages/");
      vi.spyOn(personalNotifications, "list").mockResolvedValue({ ...page, items: [{
        id: "failure", type: "DEPLOYMENT_FAILED", level: "CRITICAL", resourceId: "svc-orders", createdAt: joined.createdAt
      }] });
      render(app());
      await screen.findByRole("button", { name: /部署失败，严重 svc-orders/ });
      expect(screen.getByText("严重")).toBeTruthy();
      expect(personalNotifications.subscriptions).not.toHaveBeenCalled();
      expect(screen.getByRole("button", { name: "订阅设置" })).toBeTruthy();
    });

    it("expires only the credential that received 401", async () => {
      vi.mocked(personalNotifications.subscriptions).mockRejectedValue(new HttpProblem(401, "iam.authentication.failed"));
      render(app());
      await waitFor(() => expect(route.expire).toHaveBeenCalledWith("one"));
      expect(screen.queryByRole("button", { name: "订阅资源告警" })).toBeNull();
    });

    it("loads just settings and the bell, filters authorized resources and preserves receipts on unsubscribe", async () => {
      const list = vi.spyOn(personalNotifications, "list");
      const read = vi.spyOn(personalNotifications, "read");
      const save = vi.spyOn(personalNotifications, "saveSubscription")
        .mockResolvedValueOnce({ ...center, items: [enabled, deployments] }).mockResolvedValueOnce(center);
      render(app());
      await open();
      expect(screen.getByRole("checkbox", { name: "邮件" })).toHaveProperty("disabled", true);
      fireEvent.click(screen.getByRole("radio", { name: "指定资源" }));
      expect(button("确认订阅")).toHaveProperty("disabled", true);
      fireEvent.change(screen.getByLabelText("搜索资源名称或 ID"), { target: { value: "ORDERS" } });
      expect(screen.queryByRole("checkbox", { name: /Store/ })).toBeNull();
      fireEvent.click(screen.getByRole("checkbox", { name: /Orders/ }));
      fireEvent.click(screen.getByRole("radio", { name: "严重" }));
      expect(screen.getByText("仅接收严重告警。")).toBeTruthy();
      fireEvent.click(screen.getByRole("checkbox", { name: "站内消息" }));
      expect(button("确认订阅")).toHaveProperty("disabled", true);
      fireEvent.click(screen.getByRole("checkbox", { name: "站内消息" }));
      fireEvent.click(button("确认订阅"));
      await screen.findByText("订阅设置已保存。");
      expect(save.mock.calls[0]![1]).toEqual({ ...enabled, resourceVersion: 0 });
      await open("退订资源告警");
      expect(screen.getByText(/退订后将停止接收/)).toBeTruthy();
      fireEvent.click(button("确认退订"));
      await screen.findByText("已退订，历史消息已保留。");
      expect(save.mock.calls[1]![1]).toEqual({ ...enabled, enabled: false, resourceIds: [], channels: [] });
      expect(save.mock.calls[0]![2]).not.toBe(save.mock.calls[1]![2]);
      expect(list).not.toHaveBeenCalled();
      expect(read).not.toHaveBeenCalled();
    });

    it("supports an eligible email channel, keeps an unconfirmed intent immutable and retries with the same key", async () => {
      const selected: NotificationSubscription = { ...deployments, enabled: true, channels: ["EMAIL"] };
      vi.mocked(personalNotifications.subscriptions).mockResolvedValue({ ...center, emailAvailable: true });
      const save = vi.spyOn(personalNotifications, "saveSubscription").mockRejectedValueOnce(new Error("connection dropped"))
        .mockResolvedValueOnce({ ...center, emailAvailable: true, items: [rule, { ...selected, resourceVersion: 1 }] });
      render(app());
      await open("订阅部署结果");
      fireEvent.click(screen.getByRole("checkbox", { name: "邮件" }));
      fireEvent.click(screen.getByRole("checkbox", { name: "站内消息" }));
      fireEvent.click(button("确认订阅"));
      await screen.findByText(/未能确认保存结果/);
      expect(screen.getByRole("checkbox", { name: "邮件" }).matches(":disabled")).toBe(true);
      expect(screen.queryByText("订阅设置已保存。")).toBeNull();
      fireEvent.click(button("重试原请求"));
      await screen.findByText("订阅设置已保存。");
      expect(save.mock.calls[0]![1]).toEqual(selected);
      expect(save.mock.calls[1]!.slice(0, 3)).toEqual(save.mock.calls[0]!.slice(0, 3));
    });

    it.each([403, 409])("discards stale authorization or version on %s and requires an explicit reload", async status => {
      vi.mocked(personalNotifications.subscriptions).mockResolvedValueOnce({ ...center, items: [enabled, deployments] })
        .mockResolvedValueOnce({ ...center, resources: [], items: [{ ...enabled, resourceIds: [], resourceVersion: 2 }, deployments] });
      const save = vi.spyOn(personalNotifications, "saveSubscription").mockRejectedValueOnce(new HttpProblem(status, "iam.denied"));
      render(app());
      await open("编辑资源告警订阅");
      fireEvent.click(screen.getByRole("radio", { name: "警告" }));
      fireEvent.click(button("保存"));
      await screen.findByText(status === 409 ? /订阅已在其他页面更新/ : /资源或接收渠道不可用/);
      expect(screen.queryByRole("dialog")).toBeNull();
      expect(screen.queryByText("svc-orders")).toBeNull();
      fireEvent.click(button("重新获取"));
      await open("编辑资源告警订阅");
      expect(screen.getByText("暂无可选资源")).toBeTruthy();
      expect(button("保存")).toHaveProperty("disabled", true);
      expect(save).toHaveBeenCalledTimes(1);
    });

    it("allows removing a selected resource at the 50 resource boundary", async () => {
      const resources = Array.from({ length: 51 }, (_, i) => ({ id: "app-" + i, displayName: "App " + i }));
      vi.mocked(personalNotifications.subscriptions).mockResolvedValue({ ...center, resources,
        items: [{ ...enabled, resourceIds: resources.slice(0, 50).map(item => item.id) }, deployments] });
      render(app());
      await open("编辑资源告警订阅");
      const extra = screen.getByRole("checkbox", { name: /app-50/ });
      expect(extra).toHaveProperty("disabled", true);
      fireEvent.click(screen.getByRole("checkbox", { name: /app-0/ }));
      expect(extra).toHaveProperty("disabled", false);
    });

    it("does not invent unsubscribed rows when an older installation lacks the endpoint", async () => {
      vi.mocked(personalNotifications.subscriptions).mockRejectedValue(new HttpProblem(404, "missing"));
      render(app());
      await screen.findByText(/当前版本暂不支持订阅设置/);
      expect(screen.queryByText("未订阅")).toBeNull();
    });

    it("cancels the previous identity's request and ignores a late directory after switching user", async () => {
      let deliver!: (value: SubscriptionCenter) => void;
      const load = vi.mocked(personalNotifications.subscriptions).mockImplementationOnce(() => new Promise(done => { deliver = done; }))
        .mockResolvedValueOnce({ ...center, resources: [] });
      const view = render(app());
      await waitFor(() => expect(load).toHaveBeenCalledTimes(1));
      route.id = "two";
      view.rerender(app());
      await open();
      expect(load.mock.calls[0]![1].aborted).toBe(true);
      deliver(center);
      fireEvent.click(screen.getByRole("radio", { name: "指定资源" }));
      expect(await screen.findByText("暂无可选资源")).toBeTruthy();
      expect(screen.queryByText("svc-orders")).toBeNull();
    });
  });

  it("keeps a slow preview on the bell and discards it if dismissed before delivery", async () => {
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(identity("USER", []));
    vi.spyOn(personalNotifications, "summary").mockResolvedValue({ through: "a", unreadCount: 1 });
    let deliver!: (value: typeof page) => void;
    const list = vi.spyOn(personalNotifications, "list").mockImplementationOnce(() => new Promise(done => { deliver = done; }))
      .mockResolvedValue(page);
    render(app());
    const bell = await screen.findByRole("button", { name: "打开消息中心，1 条未读消息" });
    fireEvent.click(bell);
    await waitFor(() => expect(list).toHaveBeenCalledTimes(1));
    expect(bell.getAttribute("aria-busy")).toBe("true");
    expect(bell.getAttribute("aria-expanded")).toBe("false");
    expect(bell.hasAttribute("aria-controls")).toBe(false);
    expect(screen.queryByRole("dialog", { name: "消息中心" })).toBeNull();
    fireEvent.keyDown(document.body, { key: "Escape" });
    expect(list.mock.calls[0]![1].aborted).toBe(true);
    deliver(page);
    expect(document.activeElement).toBe(bell);
    expect(bell.hasAttribute("aria-busy")).toBe(false);
    expect(screen.queryByRole("dialog", { name: "消息中心" })).toBeNull();
    fireEvent.click(bell);
    expect(await screen.findByRole("dialog", { name: "消息中心" })).toBeTruthy();
    expect(bell.getAttribute("aria-expanded")).toBe("true");
    fireEvent.keyDown(document.body, { key: "Escape" });
  });

  it("limits initial loading to the inbox list and keeps the controls mounted when data arrives", async () => {
    window.history.replaceState(null, "", "/console/messages/");
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(identity("USER", []));
    let deliver!: (value: typeof page) => void;
    vi.spyOn(personalNotifications, "list").mockImplementationOnce(() => new Promise(done => { deliver = done; }));
    render(app());
    const status = await screen.findByRole("status", { name: "正在加载消息" });
    expect(status.getAttribute("aria-busy")).toBe("true");
    const state = screen.getByRole("combobox", { name: "筛选阅读状态" });
    const head = screen.getByRole("columnheader", { name: "消息标题" });
    const categories = screen.getByRole("navigation", { name: "消息分类" });
    expect(menu().queryByRole("button", { name: "资源告警" })).toBeNull();
    const action = screen.getByRole("button", { name: "全部已读" });
    expect(action).toHaveProperty("disabled", true);
    expect(screen.queryByText("暂无消息")).toBeNull();
    deliver(page);
    await screen.findByText("已加入用户组");
    expect(status.isConnected).toBe(false);
    expect(state).toBe(screen.getByRole("combobox", { name: "筛选阅读状态" }));
    expect(head).toBe(screen.getByRole("columnheader", { name: "消息标题" }));
    expect(categories).toBe(screen.getByRole("navigation", { name: "消息分类" }));
    expect(action).toBe(screen.getByRole("button", { name: "全部已读" }));
    expect(action).toHaveProperty("disabled", false);
  });

  it("observes changes without a manual refresh and aborts the old watch on hide and sign-out", async () => {
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(identity("USER", []));
    vi.spyOn(personalNotifications, "summary").mockResolvedValue({ through: "a", unreadCount: 0 });
    let resolve!: (value: { through: string; unreadCount: number }) => void;
    const watcher = vi.mocked(personalNotifications.watch).mockImplementationOnce(() => new Promise(done => { resolve = done; }));
    const view = render(app());
    await waitFor(() => expect(watcher).toHaveBeenCalledTimes(1));
    const signal = watcher.mock.calls[0]![2];
    resolve({ through: "b", unreadCount: 1 });
    expect(await screen.findByRole("button", { name: "打开消息中心，1 条未读消息" })).toBeTruthy();
    const hidden = vi.spyOn(document, "hidden", "get").mockReturnValue(true);
    fireEvent(document, new Event("visibilitychange"));
    expect(signal.aborted).toBe(true);
    hidden.mockReturnValue(false);
    fireEvent(document, new Event("visibilitychange"));
    await waitFor(() => expect(watcher).toHaveBeenCalledTimes(2));
    view.unmount();
    expect(watcher.mock.calls[1]![2].aborted).toBe(true);
  });

  it("clears the session inbox on a revoked watch without keeping stale personal data on screen", async () => {
    window.history.replaceState(null, "", "/console/messages/");
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(identity("USER", []));
    vi.spyOn(personalNotifications, "list").mockResolvedValue(page);
    vi.mocked(personalNotifications.watch).mockRejectedValueOnce(new HttpProblem(401, "iam.authentication.failed"));
    render(app());
    expect(await screen.findByText("暂时无法获取消息")).toBeTruthy();
    expect(route.expire).toHaveBeenCalledExactlyOnceWith("one");
    expect(screen.queryByText("已加入用户组")).toBeNull();
    expect(screen.getByRole("button", { name: "打开通知" }).textContent).toBe("通知");
  });

  it("only reads the recipient summary until opened, then marks the displayed snapshot without consuming later mail", async () => {
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(identity("USER", []));
    vi.spyOn(personalNotifications, "summary").mockResolvedValue({ through: "prior", unreadCount: 1 });
    const list = vi.spyOn(personalNotifications, "list").mockResolvedValueOnce(page).mockResolvedValue({
      ...page, unreadCount: 1, totalCount: 2, through: "later", items: [left, { ...joined, readAt: joined.createdAt }]
    });
    const read = vi.spyOn(personalNotifications, "read").mockResolvedValue({ through: "later", unreadCount: 1 });
    render(app());
    const bell = await screen.findByRole("button", { name: "打开消息中心，1 条未读消息" });
    expect(list).not.toHaveBeenCalled();
    fireEvent.click(bell);
    const panel = within(await screen.findByRole("dialog", { name: "消息中心" }));
    expect(await panel.findByText("已加入用户组")).toBeTruthy();
    expect(read).not.toHaveBeenCalled();
    expect(panel.getByRole("link", { name: "1 条未读" }).getAttribute("href")).toMatch(/^\/console\/messages\/?\?read=unread$/);
    fireEvent.click(panel.getByRole("button", { name: "全部已读" }));
    expect(await panel.findByText("已移出用户组")).toBeTruthy();
    expect(read).toHaveBeenCalledExactlyOnceWith("one", { through: "initial" }, expect.anything());
    expect(bell.textContent).toBe("通知·1");
    fireEvent.click(panel.getByRole("button", { name: /已加入用户组.*已读.*查看详情/ }));
    const detail = await screen.findByRole("dialog", { name: "消息详情" });
    expect(within(detail).getByText(/你的账号已加入用户组 team-01/)).toBeTruthy();
    fireEvent.click(within(detail).getByRole("button", { name: "关闭消息详情" }));
    expect(document.activeElement).toBe(bell);
    expect(read).toHaveBeenCalledTimes(1);
  });

  it("offers the personal inbox in core services without replacing the project menu", async () => {
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(identity("USER", []));
    render(app());
    fireEvent.click(await screen.findByRole("button", { name: "打开产品与服务" }));
    const link = await screen.findByRole("link", { name: "消息中心" });
    expect(link.getAttribute("href")).toMatch(/^\/console\/messages\/?$/);
    expect(menu().queryByText("消息中心")).toBeNull();
  });

  it("keeps the project menu, local tree search and global counters separate from the paginated result", async () => {
    window.history.replaceState(null, "", "/console/messages/?category=ACCOUNT_ACCESS&read=unread");
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(identity("USER", []));
    const list = vi.spyOn(personalNotifications, "list").mockResolvedValue({
      ...page, unreadCount: 28, totalCount: 24, filteredUnreadCount: 24, nextAfter: "more",
      unreadByType: { ...counts, GROUP_JOINED: 21, GROUP_LEFT: 3, RESOURCE_WARNING: 4 }
    });
    const view = render(app());
    const table = await screen.findByRole("table", { name: "消息列表" });
    await within(table).findByText("已加入用户组");
    const menuItem = menu().getByRole("link", { name: "我的工作台" });
    const tree = within(screen.getByRole("navigation", { name: "消息分类" }));
    expect(tree.getByRole("button", { name: "全部消息" }).textContent).toContain("28");
    expect(tree.getByRole("button", { name: "账号与权限" }).textContent).toContain("24");
    expect(tree.getByRole("button", { name: "资源告警" }).textContent).toContain("4");
    expect(screen.getByRole("button", { name: "标为已读 (24)" })).toHaveProperty("disabled", false);
    fireEvent.click(screen.getByRole("button", { name: "下一页" }));
    await waitFor(() => expect(list).toHaveBeenLastCalledWith("one", expect.anything(),
      { category: "ACCOUNT_ACCESS", status: "UNREAD" }, 10, "more"));
    const search = tree.getByRole("searchbox");
    fireEvent.change(search, { target: { value: "移出" } });
    expect(tree.queryByRole("button", { name: "资源告警" })).toBeNull();
    expect(list).toHaveBeenCalledTimes(2);
    const category = tree.getByRole("button", { name: "移出用户组" });
    category.focus();
    fireEvent.click(category);
    expect(window.location.search).toContain("category=GROUP_LEFT");
    view.rerender(app());
    await waitFor(() => expect(list).toHaveBeenLastCalledWith("one", expect.anything(), { type: "GROUP_LEFT", status: "UNREAD" }, 10, undefined));
    expect(screen.getByRole("button", { name: "上一页" })).toHaveProperty("disabled", true);
    expect(menu().getByRole("link", { name: "我的工作台" })).toBe(menuItem);
    expect(document.activeElement).toBe(category);
    expect(screen.getByRole("table", { name: "消息列表" })).toBe(table);
  });

  it("matches translated titles and marks only the displayed query, including matching receipts off the page", async () => {
    window.history.replaceState(null, "", "/console/messages/?category=ACCOUNT_ACCESS");
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(identity("USER", []));
    const list = vi.spyOn(personalNotifications, "list").mockResolvedValueOnce(page).mockResolvedValue({
      ...page, through: "filtered", unreadCount: 13, totalCount: 11, filteredUnreadCount: 11, nextAfter: "more",
      unreadByType: { ...counts, GROUP_JOINED: 11, GROUP_LEFT: 2 }
    });
    const read = vi.spyOn(personalNotifications, "read").mockResolvedValue({ through: "new", unreadCount: 2 });
    render(app());
    const field = await screen.findByRole("searchbox", { name: "搜索消息" });
    const action = await screen.findByRole("button", { name: "标为已读 (1)" });
    fireEvent.compositionStart(field);
    fireEvent.change(field, { target: { value: " 加入 " } });
    expect(action).toHaveProperty("disabled", true);
    fireEvent.click(action);
    expect(read).not.toHaveBeenCalled();
    fireEvent.compositionEnd(field);
    fireEvent.keyDown(field, { key: "Enter" });
    const matching = await screen.findByRole("button", { name: "标为已读 (11)" });
    const filter = { q: "加入", titleTypes: ["GROUP_JOINED"], category: "ACCOUNT_ACCESS" };
    expect(list).toHaveBeenLastCalledWith("one", expect.anything(), filter, 10, undefined);
    expect(window.location.search).not.toContain("q=");
    fireEvent.click(matching);
    expect(read).toHaveBeenCalledExactlyOnceWith("one", { through: "filtered", filter }, expect.anything());
  });

  it("uses a separate global preview and snapshot while the table is filtered, with only one active watch", async () => {
    window.history.replaceState(null, "", "/console/messages/?category=GROUP_JOINED");
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(identity("USER", []));
    const list = vi.spyOn(personalNotifications, "list").mockImplementation(async (_credential, _signal, filter) =>
      filter.type ? { ...page, through: "visible" } : { ...page, through: "global", items: [left] });
    const read = vi.spyOn(personalNotifications, "read").mockResolvedValue({ through: "new", unreadCount: 0 });
    render(app());
    fireEvent.click(await screen.findByRole("button", { name: "打开消息中心，1 条未读消息" }));
    const preview = within(await screen.findByRole("dialog", { name: "消息中心" }));
    expect(await preview.findByText("已移出用户组")).toBeTruthy();
    expect(within(screen.getByRole("table")).getByText("已加入用户组")).toBeTruthy();
    expect(list).toHaveBeenLastCalledWith("one", expect.anything(), {}, 10);
    await waitFor(() => expect(personalNotifications.watch).toHaveBeenCalledTimes(1));
    fireEvent.click(preview.getByRole("button", { name: "全部已读" }));
    expect(read).toHaveBeenCalledExactlyOnceWith("one", { through: "global" }, expect.anything());
  });

  it("renders before acknowledging and holds the last unread row until the reader closes", async () => {
    window.history.replaceState(null, "", "/console/messages/?read=unread");
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(identity("USER", []));
    const list = vi.spyOn(personalNotifications, "list")
      .mockResolvedValueOnce({ ...page, items: [left], unreadCount: 2, totalCount: 2, filteredUnreadCount: 2, nextAfter: "cursor1" })
      .mockResolvedValueOnce(page)
      .mockResolvedValue({ ...page, items: [], unreadByType: counts, totalCount: 0, filteredUnreadCount: 0, unreadCount: 0 });
    const read = vi.spyOn(personalNotifications, "read").mockResolvedValue({ through: "later", unreadCount: 0 });
    render(app());
    expect(await screen.findByText("已移出用户组")).toBeTruthy();
    expect(screen.getByRole("combobox", { name: "筛选阅读状态" }).textContent).toBe("未读");
    fireEvent.click(screen.getByRole("button", { name: "下一页" }));
    const message = await screen.findByRole("button", { name: /已加入用户组.*未读.*查看详情/ });
    expect(list).toHaveBeenCalledWith("one", expect.anything(), { status: "UNREAD" }, 10, "cursor1");
    fireEvent.click(message);
    const pane = screen.getByRole("complementary", { name: "消息详情" });
    expect(within(pane).getByText(/你的账号已加入用户组 team-01/)).toBeTruthy();
    expect(read).not.toHaveBeenCalled();
    await waitFor(() => expect(screen.getByRole("button", { name: "打开消息中心，0 条未读消息" })).toBeTruthy());
    expect(message.isConnected).toBe(true);
    expect(pane.isConnected).toBe(true);
    expect(screen.queryByText("暂无未读消息")).toBeNull();
    fireEvent.keyDown(pane, { key: "Escape" });
    expect(await screen.findByText("暂无未读消息")).toBeTruthy();
    expect(read).toHaveBeenCalledExactlyOnceWith("one", { id: joined.id }, expect.anything());
    expect(screen.getByRole("button", { name: "打开消息中心，0 条未读消息" }).hasAttribute("data-unread")).toBe(false);
    expect(screen.queryByText("第 2 页")).toBeNull();
  });

  it("keeps a filtered cursor, restores scroll and focuses the next unread after closing", async () => {
    window.history.replaceState(null, "", "/console/messages/?category=ACCOUNT_ACCESS&read=unread");
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(identity("USER", []));
    const list = vi.spyOn(personalNotifications, "list")
      .mockResolvedValueOnce({ ...page, nextAfter: "next" })
      .mockResolvedValueOnce({ ...page, totalCount: 12, items: [joined, left] })
      .mockResolvedValue({ ...page, totalCount: 11, items: [left] });
    const read = vi.spyOn(personalNotifications, "read").mockResolvedValue({ through: "current", unreadCount: 1 });
    render(app());
    await screen.findByText("已加入用户组");
    fireEvent.click(screen.getByRole("button", { name: "下一页" }));
    const table = within(screen.getByRole("table", { name: "消息列表" }));
    await table.findByText("已移出用户组");
    const viewport = document.querySelector<HTMLElement>("[data-page-scroll]")!;
    viewport.scrollTop = 248;
    fireEvent.click(table.getByText("已加入用户组"));
    await waitFor(() => expect(list).toHaveBeenCalledTimes(3));
    viewport.scrollTop = 12;
    fireEvent.click(screen.getByRole("button", { name: "关闭消息详情" }));
    expect(viewport.scrollTop).toBe(248);
    expect(document.activeElement).toBe(table.getByRole("button", { name: /已移出用户组.*查看详情/ }));
    expect(list).toHaveBeenLastCalledWith("one", expect.anything(), { category: "ACCOUNT_ACCESS", status: "UNREAD" }, 10, "next");
    expect(read).toHaveBeenCalledExactlyOnceWith("one", { id: joined.id }, expect.anything());
  });

  it("returns to the closest populated page when the last unread on page three disappears", async () => {
    window.history.replaceState(null, "", "/console/messages/?read=unread");
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(identity("USER", []));
    const list = vi.spyOn(personalNotifications, "list")
      .mockResolvedValueOnce({ ...page, totalCount: 21, nextAfter: "second" })
      .mockResolvedValueOnce({ ...page, totalCount: 21, items: [left], nextAfter: "third" })
      .mockResolvedValueOnce({ ...page, totalCount: 21 })
      .mockResolvedValueOnce({ ...page, totalCount: 20, items: [] })
      .mockResolvedValue({ ...page, totalCount: 20, items: [left] });
    vi.spyOn(personalNotifications, "read").mockResolvedValue({ through: "current", unreadCount: 20 });
    render(app());
    const next = () => fireEvent.click(screen.getByRole("button", { name: "下一页" }));
    await screen.findByText("已加入用户组");
    next();
    await screen.findByText("已移出用户组");
    next();
    fireEvent.click(await screen.findByText("已加入用户组"));
    await waitFor(() => expect(list).toHaveBeenCalledTimes(4));
    expect(screen.queryByText("暂无未读消息")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "关闭消息详情" }));
    expect(await screen.findByText("已移出用户组")).toBeTruthy();
    expect(list).toHaveBeenLastCalledWith("one", expect.anything(), { status: "UNREAD" }, 10, "second");
  });

  it("keeps bulk read bounded to the visible snapshot when another message arrives during reading", async () => {
    window.history.replaceState(null, "", "/console/messages/?category=ACCOUNT_ACCESS");
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(identity("USER", []));
    vi.spyOn(personalNotifications, "list")
      .mockResolvedValueOnce({ ...page, totalCount: 2, unreadCount: 2, filteredUnreadCount: 2, items: [joined, left] })
      .mockResolvedValue({ ...page, totalCount: 3, through: "newer", items: [{ ...joined, id: "late" }, left] });
    const read = vi.spyOn(personalNotifications, "read").mockResolvedValue({ through: "newer", unreadCount: 2 });
    render(app());
    fireEvent.click(await screen.findByText("已加入用户组"));
    const bulk = await screen.findByRole("button", { name: "标为已读 (1)" });
    await waitFor(() => expect(bulk).toHaveProperty("disabled", false));
    fireEvent.click(bulk);
    expect(read).toHaveBeenLastCalledWith("one", { through: "initial", filter: { category: "ACCOUNT_ACCESS" } }, expect.anything());
  });

  it("acknowledges an unread preview only after its detail becomes visible", async () => {
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(identity("USER", []));
    vi.spyOn(personalNotifications, "list").mockResolvedValue(page);
    const read = vi.spyOn(personalNotifications, "read").mockResolvedValue({ through: "initial", unreadCount: 0 });
    render(app());
    fireEvent.click(await screen.findByRole("button", { name: "打开消息中心，0 条未读消息" }));
    const message = await screen.findByRole("button", { name: /已加入用户组.*未读.*查看详情/ });
    const hidden = vi.spyOn(document, "hidden", "get").mockReturnValue(true);
    fireEvent.click(message);
    const detail = await screen.findByRole("dialog", { name: "消息详情" });
    expect(within(detail).getByText(/你的账号已加入用户组 team-01/)).toBeTruthy();
    await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
    expect(read).not.toHaveBeenCalled();
    hidden.mockReturnValue(false);
    fireEvent(document, new Event("visibilitychange"));
    await waitFor(() => expect(read).toHaveBeenCalledExactlyOnceWith("one", { id: joined.id }, expect.anything()));
  });

  it("shows related messages from the current page and never acknowledges the same item twice", async () => {
    window.history.replaceState(null, "", "/console/messages/");
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(identity("USER", []));
    const otherGroup = { ...joined, id: "third", groupId: "team-03" };
    vi.spyOn(personalNotifications, "list").mockResolvedValue({
      ...page, totalCount: 3, filteredUnreadCount: 3, unreadCount: 3, items: [joined, left, otherGroup]
    });
    const read = vi.spyOn(personalNotifications, "read").mockResolvedValue({ through: "current", unreadCount: 1 });
    render(app());
    fireEvent.click(await screen.findByRole("button", { name: /已加入用户组.*team-01/ }));
    const pane = within(screen.getByRole("complementary", { name: "消息详情" }));
    expect(pane.queryByText(/team-03/)).toBeNull();
    await waitFor(() => expect(read).toHaveBeenCalledTimes(1));
    fireEvent.click(pane.getByRole("button", { name: /已移出用户组/ }));
    expect(pane.getByText(/你的账号已从用户组 team-01 移出/)).toBeTruthy();
    await waitFor(() => expect(read).toHaveBeenCalledTimes(2));
    fireEvent.click(pane.getByRole("button", { name: "上一条" }));
    expect(pane.getByText(/你的账号已加入用户组 team-01/)).toBeTruthy();
    fireEvent.click(pane.getByRole("button", { name: "下一条" }));
    fireEvent.click(pane.getByRole("button", { name: "返回列表" }));
    expect(read.mock.calls.map(call => call[1])).toEqual([{ id: joined.id }, { id: left.id }]);
  });

  it("cancels before paint, retries a failed receipt in place and clears details on identity change", async () => {
    window.history.replaceState(null, "", "/console/messages/");
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(identity("USER", []));
    vi.spyOn(personalNotifications, "list").mockResolvedValue(page);
    const read = vi.spyOn(personalNotifications, "read").mockRejectedValueOnce(new HttpProblem(503, "iam.unavailable"))
      .mockResolvedValue({ through: "current", unreadCount: 0 });
    const view = render(app());
    const message = await screen.findByText("已加入用户组");
    fireEvent.click(message);
    fireEvent.click(screen.getByRole("button", { name: "关闭消息详情" }));
    expect(read).not.toHaveBeenCalled();
    fireEvent.click(message);
    const pane = within(screen.getByRole("complementary", { name: "消息详情" }));
    fireEvent.click(await pane.findByRole("button", { name: "重试" }));
    await waitFor(() => expect(read).toHaveBeenCalledTimes(2));
    expect(pane.queryByRole("alert")).toBeNull();
    route.id = "two";
    view.rerender(app());
    expect(screen.queryByRole("complementary", { name: "消息详情" })).toBeNull();
  });

  it("drops an in-flight response on identity change, retries failed reads and rechecks on focus", async () => {
    window.history.replaceState(null, "", "/console/messages/");
    vi.spyOn(httpAccountRepository, "currentIdentity").mockImplementation(async () => identity("USER", []));
    let complete!: (value: typeof page) => void;
    const pending = new Promise<typeof page>(resolve => { complete = resolve; });
    const list = vi.spyOn(personalNotifications, "list").mockReturnValueOnce(pending)
      .mockRejectedValueOnce(new HttpProblem(403, "iam.authorization.denied"))
      .mockResolvedValueOnce({ ...page, items: [], unreadByType: counts, totalCount: 0, filteredUnreadCount: 0, unreadCount: 0 })
      .mockResolvedValue({ ...page, items: [left] });
    const view = render(app());
    await waitFor(() => expect(list).toHaveBeenCalledTimes(1));
    route.user = "another";
    route.id = "two";
    view.rerender(app());
    expect(await screen.findByText("暂时无法获取消息")).toBeTruthy();
    complete(page);
    expect(screen.getByRole("button", { name: "打开通知" })).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "重试" }));
    expect(await screen.findByText("暂无消息")).toBeTruthy();
    fireEvent.focus(window);
    expect(await screen.findByText("已移出用户组")).toBeTruthy();
    expect(screen.queryByText("已加入用户组")).toBeNull();
    expect(list).toHaveBeenLastCalledWith("two", expect.anything(), {}, 10, undefined);
  });

  it("keeps the shared frame and withholds navigation and account data until the actor is known", async () => {
    route.restoringRole = true;
    const read = vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(identity("ROOT_IDENTITY", []));
    const view = render(app());
    expect(screen.getByRole("status")).toBeTruthy();
    expect(screen.getByLabelText("全局导航").textContent).toContain("Matrix");
    expect(screen.queryByRole("link")).toBeNull();
    expect(screen.queryByRole("button")).toBeNull();
    expect(screen.queryByText("admin")).toBeNull();
    expect(read).not.toHaveBeenCalled();
    route.restoringRole = false;
    view.rerender(app());
    expect(await screen.findByRole("button", { name: "打开产品与服务" })).toBeTruthy();
    expect(read).toHaveBeenCalledTimes(1);
  });

  it.each([
    ["/console/?view=enterprises", "企业管理", true],
    ["/console/?view=enterprises&action=create", "开通企业", false],
    ["/console/?view=organization", "组织架构", false],
    ["/console/access/users/", "用户", true],
    ["/console/access/tenants/", "租户管理", true],
    ["/console/access/security-reports/", "账号安全报告", false],
    ["/console/access/role-access/", "角色会话", false],
    ["/console/messages/", "消息中心", true],
    ["/console/applications/", "应用服务", true]
  ])("shows only the public route title at %s while verifying access", (path, title, inBanner) => {
    window.history.replaceState(null, "", path);
    vi.spyOn(httpAccountRepository, "currentIdentity").mockReturnValue(new Promise(() => {}));
    render(app());
    const workspace = screen.getByRole("main");
    const heading = within(workspace).getByRole("heading", { level: 1 });
    expect(heading.textContent).toBe(title);
    expect(heading.closest("header")?.hasAttribute("data-module-heading")).toBe(inBanner);
    expect(within(workspace).getByRole("status")).toBeTruthy();
    expect(screen.getByLabelText("全局导航")).toBeTruthy();
    expect(screen.queryByRole("link")).toBeNull();
    expect(screen.queryByText("Acme")).toBeNull();
    expect(screen.queryByText("admin")).toBeNull();
    expect(enterprises.listEnterprises).not.toHaveBeenCalled();
  });

  it("switches compact header panels directly and only returns focus on Escape", async () => {
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(identity("ROOT_IDENTITY", []));
    render(app());
    const products = await screen.findByRole("button", { name: "打开产品与服务" });
    const account = screen.getByRole("button", { name: /打开账号菜单/ });
    fireEvent.click(products);
    expect(screen.getByRole("dialog", { name: "云产品入口" }).hasAttribute("aria-modal")).toBe(false);
    const directory = within(screen.getByRole("dialog", { name: "云产品入口" }));
    expect(directory.getByRole("link", { name: "消息中心" }).getAttribute("href")).toBe("/console/messages/");
    expect(menu().queryByRole("link", { name: "消息中心" })).toBeNull();
    expect(account.closest("[inert]")).toBeNull();
    const initialAuditReads = vi.mocked(httpAuditRepository.query).mock.calls.length;
    const notifications = screen.getByRole("button", { name: "打开消息中心，0 条未读消息" });
    fireEvent.pointerDown(notifications);
    fireEvent.click(notifications);
    const inbox = await screen.findByRole("dialog", { name: "消息中心" });
    expect(inbox.hasAttribute("aria-modal")).toBe(false);
    expect(await within(inbox).findByText("暂时无法获取消息")).toBeTruthy();
    expect(within(inbox).getByRole("link", { name: "查看全部消息" }).getAttribute("href")).toBe("/console/messages/");
    expect(httpAuditRepository.query).toHaveBeenCalledTimes(initialAuditReads);
    fireEvent.keyDown(document.body, { key: "Escape" });
    expect(document.activeElement).toBe(notifications);
    fireEvent.click(notifications);
    fireEvent.pointerDown(account);
    fireEvent.click(account);
    expect(screen.queryByRole("dialog", { name: "消息中心" })).toBeNull();
    expect(screen.queryByRole("dialog", { name: "云产品入口" })).toBeNull();
    expect(screen.getByRole("dialog").hasAttribute("aria-modal")).toBe(false);
    fireEvent.keyDown(document.body, { key: "Escape" });
    expect(document.activeElement).toBe(account);
    expect(screen.queryByRole("dialog")).toBeNull();

    fireEvent.click(products);
    fireEvent.pointerDown(document.body);
    expect(screen.queryByRole("dialog")).toBeNull();
    fireEvent.click(account);
    fireEvent.focusIn(products);
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  it("keeps the directory inert during a manual recheck and drops it on revocation", async () => {
    const allowed = () => identity("USER", [ability("iam.user.list")]);
    const who = vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(allowed());
    window.history.replaceState(null, "", "/console/access/users/");
    render(app());
    await waitFor(() => expect(httpAccountRepository.listUsers).toHaveBeenCalledOnce());
    const table = await screen.findByRole("table");
    const refresh = screen.getByRole("button", { name: "刷新权限" });
    let permit!: (value: AccountIdentity) => void;
    let list!: () => void;
    who.mockImplementationOnce(() => new Promise(done => { permit = done; }));
    vi.mocked(httpAccountRepository.listUsers).mockImplementationOnce(() => new Promise(done => {
      list = () => done({ items: [], nextAfter: null });
    }));
    fireEvent.click(refresh);
    await waitFor(() => expect(who).toHaveBeenCalledTimes(2));
    expect(refresh.getAttribute("aria-busy")).toBe("true");
    expect(table.closest("[inert]")).toBeTruthy();
    expect(screen.queryByRole("progressbar")).toBeNull();
    permit(allowed());
    await waitFor(() => expect(httpAccountRepository.listUsers).toHaveBeenCalledTimes(2));
    expect(screen.getByRole("table")).toBe(table);
    expect(refresh).toHaveProperty("disabled", true);
    expect(screen.queryByRole("progressbar")).toBeNull();
    list();
    await waitFor(() => expect(refresh).toHaveProperty("disabled", false));
    expect(screen.getByRole("table")).toBe(table);
    expect(table.closest("[inert]")).toBeNull();
    expect(who).toHaveBeenCalledTimes(2);
    who.mockResolvedValueOnce(identity("USER", []));
    fireEvent.click(refresh);
    await screen.findByText("当前身份无法访问此页面");
    expect(table.isConnected).toBe(false);
    expect(httpAccountRepository.listUsers).toHaveBeenCalledTimes(2);
  });

  it("keeps IAM labels inert on a return and forgets revoked users even when a policy page observed the change", async () => {
    const actor = identity("USER", [ability("iam.user.list"), ability("iam.policy.list")]);
    const policiesOnly = identity("USER", [ability("iam.policy.list")]);
    const who = vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(actor);
    const time = "2026-12-01T00:00:00Z";
    vi.spyOn(httpAccountRepository, "listPolicies").mockResolvedValue({
      accountId: "company", scope: "TENANT", installationId: null, items: [{
        id: "reports", displayName: "Report viewer", management: "CUSTOMER", scope: "TENANT", status: "ACTIVE",
        defaultVersionId: "v1", accountId: "company", resourceVersion: 1, createdAt: time, updatedAt: time
      }]
    });
    const user = { ...actor.user, id: "a1", loginName: "ana", displayName: "Ana Brown" };
    vi.mocked(httpAccountRepository.listUsers).mockResolvedValue({ items: [{ user, capabilities: [], policyAttachments: [] }], nextAfter: null });
    window.history.replaceState(null, "", "/console/access/users/");
    const view = render(app());
    await screen.findByText("Ana Brown");
    fireEvent.change(screen.getByRole("searchbox"), { target: { value: "Ana" } });
    const visit = (name: string) => {
      window.history.replaceState(null, "", "/console/access/" + name + "/");
      view.rerender(app());
    };
    visit("policies");
    await screen.findByText("Report viewer");
    let verify!: (value: AccountIdentity) => void;
    who.mockImplementationOnce(() => new Promise(resolve => { verify = resolve; }));
    visit("users");
    await waitFor(() => expect(who).toHaveBeenCalledTimes(3));
    const row = screen.getByText("Ana Brown").closest("tr");
    expect(row?.closest("[inert]")).toBeTruthy();
    expect(screen.getByRole("searchbox")).toHaveProperty("value", "Ana");
    verify(actor);
    await waitFor(() => expect(row?.closest("[inert]")).toBeNull());
    expect(screen.getByText("Ana Brown").closest("tr")).toBe(row);
    who.mockImplementationOnce(() => new Promise(resolve => { verify = resolve; }));
    visit("policies");
    await waitFor(() => expect(who).toHaveBeenCalledTimes(4));
    const policy = screen.getByText("Report viewer");
    expect(policy.closest("[inert]")).toBeTruthy();
    verify(policiesOnly);
    await waitFor(() => expect(policy.closest("[inert]")).toBeNull());
    who.mockImplementationOnce(() => new Promise(() => {}));
    visit("users");
    await waitFor(() => expect(who).toHaveBeenCalledTimes(5));
    expect(screen.queryByText("Ana Brown")).toBeNull();
    expect(screen.getByRole("searchbox")).toHaveProperty("value", "");
  });

  it("shares only the initial IAM check and discovers managed services when the product menu opens", async () => {
    const who = vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(
      identity("ROOT_IDENTITY", [ability("iam.user.list")]));
    const definitions = vi.spyOn(httpControlPlaneRepository, "listServiceDefinitions")
      .mockRejectedValue(new HttpProblem(403, "denied"));
    const combined = { installedWorkspaces, repository: httpControlPlaneRepository, href: () => "/console/", render: () => null };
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

  it("requests only the live product inventory when React replays a portal mount", async () => {
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(identity("USER", []));
    vi.mocked(controlPlaneInventory).mockResolvedValue([{ id: "devops", version: "v1.0.0", salesClosed: false }]);
    render(app(), { reactStrictMode: true });
    await waitFor(() => expect(menu().getByRole("link", { name: "DevOps" })).toBeTruthy());
    expect(controlPlaneInventory).toHaveBeenCalledTimes(1);
    expect(vi.mocked(controlPlaneInventory).mock.calls[0]![1].aborted).toBe(false);
  });

  it("keeps a direct account entry interactive through first catalog discovery and subsequent visits", async () => {
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(identity("USER", [ability("iam.user.list")]));
    vi.mocked(controlPlaneInventory).mockResolvedValue([{ id: "devops", version: "v1.0.0", salesClosed: false }]);
    let deny!: () => void;
    const read = vi.spyOn(httpControlPlaneRepository, "listServiceDefinitions")
      .mockImplementation(() => new Promise((_, reject) => { deny = () => reject(new HttpProblem(403, "denied")); }));
    const combined = { installedWorkspaces, repository: httpControlPlaneRepository, href: () => "/console/", render: () => null };
    const shell = () => <LocaleProvider><ControlPlaneLayout combined={combined}>{null}</ControlPlaneLayout></LocaleProvider>;
    window.history.replaceState(null, "", "/console/access/users/");
    const page = render(shell());
    const product = await waitFor(() => menu().getByRole("link", { name: "DevOps" }));
    const personal = menu().getByRole("link", { name: "我的会话" });
    expect(read).not.toHaveBeenCalled();
    for (const href of ["/console/", "/console/access/users/", "/console/?view=products"]) {
      window.history.replaceState(null, "", href);
      await act(async () => { page.rerender(shell()); });
      expect(menu().getByRole("link", { name: "DevOps" })).toBe(product);
      expect(menu().getByRole("link", { name: "我的会话" })).toBe(personal);
    }
    expect(read).toHaveBeenCalledTimes(1);
    await act(async () => { deny(); });
    expect(menu().getByRole("link", { name: "我的会话" })).toBe(personal);
  });

  it("uses the initial identity once, then rechecks after a new session and rejects a different principal", async () => {
    const initial = identity("ROOT_IDENTITY", []);
    const who = vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(initial);
    route.take.mockReturnValueOnce(initial);
    const page = render(app());
    await waitFor(() => expect(controlPlaneInventory).toHaveBeenCalledWith("one", expect.any(AbortSignal), "services"));
    expect(who).not.toHaveBeenCalled();
    route.id = "two";
    page.rerender(app());
    await waitFor(() => expect(who).toHaveBeenCalledWith("two"));
    route.id = "three";
    route.take.mockReturnValueOnce({ ...initial, user: { ...initial.user, id: "foreign" } });
    page.rerender(app());
    await screen.findByText("暂时无法确认当前身份");
    expect(controlPlaneInventory).not.toHaveBeenCalledWith("three", expect.anything(), expect.anything());
  });

  it("keeps the committed product on screen until the directory publishes its successor", async () => {
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(identity("ROOT_IDENTITY", [ability("iam.account.read", "collection")]));
    const service = { id: "keycloak", version: "v1.3.0", salesClosed: false };
    vi.mocked(controlPlaneInventory).mockResolvedValueOnce({ active: [], paused: [service] })
      .mockResolvedValue([{ ...service, version: "v1.3.1" }]);
    window.history.replaceState(null, "", "/console/?view=products&item=keycloak");
    vi.useFakeTimers();
    try {
      await act(async () => { render(app()); });
      expect(screen.getByText("切换中")).toBeTruthy();
      expect(screen.getByText("v1.3.0")).toBeTruthy();
      expect(screen.queryByText("尚未安装业务产品")).toBeNull();
      await act(async () => { await vi.advanceTimersByTimeAsync(3100); });
      expect(screen.queryByText("切换中")).toBeNull();
      expect(screen.getByText("v1.3.1")).toBeTruthy();
      await act(async () => { await vi.advanceTimersByTimeAsync(10000); });
      expect(controlPlaneInventory).toHaveBeenCalledTimes(2);
    } finally { vi.useRealTimers(); }
  });

  it("drops read-only inventory and pending refreshes when tenant authority changes", async () => {
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(identity("ROOT_IDENTITY", []));
    const paused = { id: "devops", version: "v1.3.0", salesClosed: false };
    vi.mocked(controlPlaneInventory).mockResolvedValueOnce({ active: [], paused: [paused] }).mockResolvedValue("denied");
    window.history.replaceState(null, "", "/console/?service=devops");
    const page = render(app());
    await screen.findByText(/产品切换中/);
    const signal = vi.mocked(controlPlaneInventory).mock.calls[0]?.[1];
    route.id = "two";
    page.rerender(app());
    await waitFor(() => expect(signal?.aborted).toBe(true));
    await screen.findByText("当前身份无法访问此页面");
    expect(screen.queryByText(/产品切换中/)).toBeNull();
  });

  it("shares a single navigation slot and rejects late contributions after product and identity changes", async () => {
    const who = vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(identity("USER", []));
    const hosting = { id: "application-paas", version: "v1.0.0", salesClosed: false };
    vi.mocked(controlPlaneInventory).mockResolvedValueOnce([hosting, { ...hosting, id: "devops" }])
      .mockResolvedValue([hosting]);
    const publishers: ((menu: SiderMenu | null) => void)[] = [];
    const contribution = (label: string): SiderMenu => ({ label, items: [
      { id: "work", label, icon: Boxes, selected: true, onSelect: vi.fn() }
    ] });
    function Product({ id }: { id: string }) {
      const publish = useContext(Sider.MenuContext);
      useLayoutEffect(() => {
        if (!publish) return;
        publishers.push(publish);
        publish(contribution(id));
        return () => publish(null);
      }, [id, publish]);
      return <p>{id}</p>;
    }
    const combined: CombinedProducts = {
      installedWorkspaces, repository: httpControlPlaneRepository, href: consoleRouteHref,
      render: (_, frame) => <ConsoleFrame {...frame} productIcon={Boxes} productName="Product" items={[]}
        atHome={false} pageTitle="Product" transitionKey={frame.productId!}>
        <Product id={frame.productId!} />
      </ConsoleFrame>
    };
    const shell = () => <LocaleProvider><ControlPlaneLayout combined={combined}>{null}</ControlPlaneLayout></LocaleProvider>;
    window.history.replaceState(null, "", "/console/devops/");
    const page = render(shell());
    const first = await screen.findByRole("navigation", { name: "devops" });
    const firstPublisher = publishers[0]!;
    const visit = async (href: string, name: string) => {
      window.history.replaceState(null, "", href);
      await act(async () => { page.rerender(shell()); });
      expect(menu().getByRole("navigation", { name })).toBe(first);
      expect(menu().getByRole("link", { name: "返回控制台" })).toBeTruthy();
      expect(menu().getByRole("button", { name }).getAttribute("aria-current")).toBe("page");
    };
    await visit("/console/devops/pipelines/", "devops");
    expect(publishers).toHaveLength(1);
    await visit("/console/applications/", "application-paas");
    act(() => firstPublisher(null));
    expect(menu().getByRole("button", { name: "application-paas" })).toBeTruthy();
    await visit("/console/devops/", "devops");
    act(() => firstPublisher(contribution("stale")));
    expect(menu().queryByText("stale")).toBeNull();
    expect(menu().getByRole("button", { name: "devops" })).toBeTruthy();
    expect(who).toHaveBeenCalledTimes(1);
    expect(controlPlaneInventory).toHaveBeenCalledTimes(1);
    route.id = "two";
    page.rerender(shell());
    await screen.findByText("当前身份无法访问此页面");
    act(() => publishers.at(-1)!(contribution("stale")));
    expect(menu().queryByText("stale")).toBeNull();
    expect(menu().queryByRole("button", { name: "devops" })).toBeNull();
  });

  it("uses one product menu for grouped actions, compact navigation and withdrawn access", async () => {
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(identity("USER", []));
    vi.mocked(controlPlaneInventory).mockResolvedValue([{ id: "application-paas", version: "v1.0.0", salesClosed: false }]);
    const open = vi.fn();
    const catalog: SiderMenu = {
      label: "应用服务",
      items: [
        { id: "list", icon: Boxes, label: "资源", onSelect: open },
        { id: "history", icon: Boxes, label: "历史", selected: true, onSelect: vi.fn() }
      ],
      outline: () => ({ planned: "待开放", sections: [
        { id: "instances", icon: Boxes, label: "实例", group: "应用", children: [
          { action: "list", label: "实例列表" }, { action: "admin", label: "内部管理" }, { label: "扩容" }
        ] },
        { id: "logs", icon: Boxes, label: "应用记录", children: [{ action: "history", label: "操作记录" }] },
        { id: "private", icon: Boxes, label: "后台", group: "管理", children: [{ action: "audit", label: "审计" }] }
      ] })
    };
    let publish: (menu: SiderMenu | null) => void;
    function Product() {
      const update = useContext(Sider.MenuContext);
      useLayoutEffect(() => {
        if (!update) return;
        publish = update;
        update(catalog);
        return () => update(null);
      }, [update]);
      return null;
    }
    const combined: CombinedProducts = {
      installedWorkspaces, repository: httpControlPlaneRepository, href: consoleRouteHref,
      render: (_, frame) => <ConsoleFrame {...frame} productIcon={Boxes} productName="应用" items={[]}
        atHome={false} pageTitle="应用" transitionKey="application-paas"><Product /></ConsoleFrame>
    };
    window.history.replaceState(null, "", "/console/applications/");
    render(<LocaleProvider><ControlPlaneLayout combined={combined}>{null}</ControlPlaneLayout></LocaleProvider>);
    const nav = await screen.findByRole("navigation", { name: "应用服务" });
    const branch = within(nav).getByRole("button", { name: "实例" });
    expect(within(nav).getByRole("button", { name: "操作记录" }).getAttribute("aria-current")).toBe("page");
    expect(within(nav).queryByText("管理")).toBeNull();
    fireEvent.keyDown(branch, { key: "ArrowRight" });
    expect(within(nav).queryByText("内部管理")).toBeNull();
    expect(within(nav).queryByText("操作记录")).toBeNull();
    const entry = within(nav).getByRole("button", { name: "实例列表" });
    fireEvent.click(entry);
    expect(open).toHaveBeenCalledOnce();
    entry.focus();
    fireEvent.keyDown(entry, { key: "Escape" });
    expect(document.activeElement).toBe(branch);
    expect(branch.getAttribute("aria-expanded")).toBe("false");
    fireEvent.click(menu().getByRole("button", { name: "收起侧栏" }));
    const icon = within(nav).getByRole("button", { name: "实例" });
    icon.focus();
    fireEvent.keyDown(icon, { key: "Enter" });
    const flyout = within(await screen.findByRole("menu", { name: "实例" }));
    const future = flyout.getByRole("menuitem", { name: "扩容 · 待开放" });
    expect(future.getAttribute("aria-disabled")).toBe("true");
    expect(flyout.queryByText("内部管理")).toBeNull();
    fireEvent.click(future);
    expect(open).toHaveBeenCalledOnce();
    act(() => publish({ ...catalog, items: catalog.items.slice(1) }));
    expect(screen.queryByText("实例列表")).toBeNull();
    expect(screen.queryByText("内部管理")).toBeNull();
    expect(menu().getByRole("link", { name: "返回控制台" })).toBeTruthy();
  });

  it("checks PaaS installation on direct entry without probing audit or managed services", async () => {
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(identity("ROOT_IDENTITY", []));
    const definitions = vi.spyOn(httpControlPlaneRepository, "listServiceDefinitions");
    const enter = vi.fn(() => <p>Application list</p>);
    const combined = { installedWorkspaces, repository: httpControlPlaneRepository, href: () => "/console/applications/", render: enter };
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
    const avatar = await screen.findByRole("button", { name: /打开账号菜单，当前用户 another-root/ });
    const header = screen.getByLabelText("全局导航");
    expect(header.textContent).not.toContain("平台管理员");
    expect(header.textContent).not.toContain("another-root");
    expect(avatar.textContent).toBe("A");
    const buttons = within(header).getAllByRole("button");
    expect(buttons.slice(-3)).toEqual([
      within(header).getByRole("button", { name: /切换到.*模式/ }),
      within(header).getByRole("button", { name: /^(打开通知|打开消息中心，0 条未读消息)$/ }),
      avatar
    ]);
    fireEvent.click(avatar);
    const account = screen.getByRole("dialog", { name: "账号菜单" });
    expect(account.textContent).toContain("another-root");
    expect(account.textContent).toContain("平台管理员");
    fireEvent.keyDown(document.body, { key: "Escape" });
    expect(menu().getByText("企业管理")).toBeTruthy();
    expect(menu().getByText("租户管理")).toBeTruthy();
    expect(menu().getByText("企业与租户")).toBeTruthy();
    expect(menu().getByText("平台运维")).toBeTruthy();
    expect(menu().queryByText("我的账号")).toBeNull();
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
    const overview = within(screen.getByRole("main"));
    const health = overview.getByTitle("查看平台状态");
    expect(health.getAttribute("href")).toBe("/console/?view=status");
    expect(health.textContent).toContain("控制面状态");
    expect(overview.queryByText("查看平台状态")).toBeNull();
    expect(overview.getByRole("heading", { level: 1 }).closest("header")?.querySelector("a,button")).toBeNull();
    expect(screen.queryByText("团队与权限")).toBeNull();
    expect(httpAccountRepository.listUsers).not.toHaveBeenCalled();
    expect(httpAuditRepository.query).not.toHaveBeenCalled();
    expect(queryPlatformAudit).toHaveBeenCalled();
    expect(httpAccountRepository.currentIdentity).toHaveBeenCalledTimes(1);
  });

  it.each([true, false])("prepares only the verified tenant action while loading (provision=%s)", async (provision) => {
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(identity("ROOT_IDENTITY", [
      ability("iam.account.read", "collection"), ...(provision ? [ability("iam.account.create", "collection")] : [])
    ]));
    let finish!: () => void;
    vi.mocked(httpAccountRepository.listAccounts).mockImplementationOnce(() => new Promise(resolve => {
      finish = () => resolve({ items: [], nextAfter: null });
    }));
    window.history.replaceState(null, "", "/console/access/tenants/");
    render(app());
    await waitFor(() => expect(httpAccountRepository.listAccounts).toHaveBeenCalledOnce());
    const label = "开通租户";
    const refresh = await screen.findByRole("button", { name: "刷新" });
    expect(refresh).toHaveProperty("disabled", true);
    expect(screen.queryByRole("button", { name: label })).toBeNull();
    expect(Boolean(screen.queryByText(label))).toBe(provision);
    const search = screen.getByRole("searchbox", { name: "搜索租户名称或 ID" });
    const header = screen.getByRole("columnheader", { name: "租户" });
    fireEvent.change(search, { target: { value: "north" } });
    expect(screen.queryByText("没有匹配的租户")).toBeNull();
    finish();
    await waitFor(() => expect(refresh).toHaveProperty("disabled", false));
    expect(screen.getByRole("button", { name: "刷新" })).toBe(refresh);
    expect(Boolean(screen.queryByRole("button", { name: label }))).toBe(provision);
    expect(screen.getByRole("searchbox")).toBe(search);
    expect(search).toHaveProperty("value", "north");
    expect(screen.getByRole("columnheader", { name: "租户" })).toBe(header);
    expect(screen.getByText("没有匹配的租户")).toBeTruthy();
  });

  it("reads the tenant directory once on direct entry even when React replays the mount", async () => {
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(identity("ROOT_IDENTITY", [
      ability("iam.account.read", "collection"), ability("iam.account.create", "collection")
    ]));
    window.history.replaceState(null, "", "/console/access/tenants/");
    render(app(), { reactStrictMode: true });
    await screen.findByRole("button", { name: "开通租户" });
    expect(httpAccountRepository.listAccounts).toHaveBeenCalledTimes(1);
  });

  it("returns to the same tenant cursor with read-only rows and reauthorizes it before opening details", async () => {
    const admin = identity("ROOT_IDENTITY", [ability("iam.account.read", "collection")]);
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(admin);
    const tenant = (id: string, displayName: string) => ({ account: { ...admin.account, id, displayName }, capabilities: [] });
    const list = vi.mocked(httpAccountRepository.listAccounts).mockResolvedValueOnce({
      items: [tenant("north", "North tenant")], nextAfter: "south-window"
    });
    vi.spyOn(httpAccountRepository.accountLifecycle!, "list").mockResolvedValueOnce({
      items: [tenant("south", "South tenant")], nextAfter: null
    });
    window.history.replaceState(null, "", "/console/access/tenants/");
    const screenView = render(app(), { reactStrictMode: true });
    await screen.findByRole("button", { name: "North tenant" });
    const banner = screen.getByLabelText("全局导航");
    expect(within(banner).getByText("租户管理")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "下一页" }));
    await screen.findByRole("button", { name: "South tenant" });
    window.history.replaceState(null, "", "/console/?view=enterprises");
    screenView.rerender(app());
    await screen.findByRole("heading", { level: 1, name: "企业管理" });
    expect(within(banner).getByText("企业管理")).toBeTruthy();
    expect(within(banner).queryByText("租户管理")).toBeNull();
    let finish!: () => void;
    list.mockImplementationOnce(() => new Promise(resolve => {
      finish = () => resolve({ items: [tenant("south", "South revised")], nextAfter: null });
    }));
    window.history.replaceState(null, "", "/console/access/tenants/");
    screenView.rerender(app());
    await waitFor(() => expect(list).toHaveBeenLastCalledWith(route.id, "south-window"));
    const row = screen.getByRole("button", { name: "South tenant" });
    expect(row.closest("tbody")?.hasAttribute("inert")).toBe(true);
    expect(screen.queryByText("North tenant")).toBeNull();
    expect(screen.getByRole("button", { name: "刷新" })).toHaveProperty("disabled", true);
    finish();
    expect(await screen.findByRole("button", { name: "South revised" })).toBe(row);
    expect(screen.getByRole("button", { name: "刷新" })).toHaveProperty("disabled", false);
    expect(row.closest("tbody")?.hasAttribute("inert")).toBe(false);
    expect(list).toHaveBeenCalledTimes(2);
  });

  it("shows the verified enterprise alongside the tenant identity without granting lifecycle actions", async () => {
    const admin = identity("ROOT_IDENTITY", [ability("iam.account.read", "collection")]);
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(admin);
    const tenant = { account: { ...admin.account, id: "north", displayName: "North tenant" }, capabilities: [] };
    vi.mocked(httpAccountRepository.listAccounts).mockResolvedValue({ items: [tenant], nextAfter: null });
    vi.spyOn(httpAccountRepository.accountLifecycle!, "read").mockResolvedValue(tenant);
    const time = "2026-12-01T00:00:00Z";
    vi.spyOn(enterprises, "accountEnterprise").mockResolvedValue({
      id: "acme", displayName: "ACME", accountCount: 1, accountLimit: 2,
      homeAccountId: "north", administratorId: "director", resourceVersion: 1, createdAt: time, updatedAt: time
    });
    window.history.replaceState(null, "", "/console/access/tenants/");
    render(app());
    fireEvent.click(await screen.findByRole("button", { name: "North tenant" }));
    const facts = within(await screen.findByLabelText("账户身份"));
    expect(facts.getByText("租户 ID")).toBeTruthy();
    expect(facts.getByText("所属企业")).toBeTruthy();
    const company = await facts.findByRole("link", { name: /ACME/ });
    expect(new URL((company as HTMLAnchorElement).href).searchParams.get("id")).toBe("acme");
    expect((screen.getByRole("button", { name: "停用账户" }) as HTMLButtonElement).disabled).toBe(true);
    expect((screen.getByRole("button", { name: "恢复根身份凭据" }) as HTMLButtonElement).disabled).toBe(true);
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

  it("retries a failed tenant count in place without reloading the other sections", async () => {
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(identity("ROOT_IDENTITY", [
      ability("iam.account.read", "collection")
    ]));
    vi.mocked(httpAccountRepository.listAccounts).mockRejectedValueOnce(new HttpProblem(503, "unavailable"));
    render(app());
    const retry = await screen.findByRole("button", { name: "重新读取租户管理" });
    const counts = within(screen.getByRole("region", { name: "概览指标" }));
    expect(counts.getByRole("link", { name: /租户管理/ }).textContent).toContain("–");
    expect(retry.closest("a")).toBeNull();
    fireEvent.click(retry);
    expect(await counts.findByText("当前页已启用 0 个租户")).toBeTruthy();
    expect(httpAccountRepository.listAccounts).toHaveBeenCalledTimes(2);
    expect(enterprises.listEnterprises).toHaveBeenCalledTimes(1);
    expect(queryPlatformAudit).toHaveBeenCalledTimes(1);
  });

  it("keeps authorized destinations and focus when folding the sidebar, including after a reload", async () => {
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(identity("ROOT_IDENTITY", [
      ability("iam.account.read", "collection")
    ]));
    vi.mocked(queryPlatformAudit).mockResolvedValue({ apiVersion: AUDIT_API_VERSION, kind: "AuditRecordPage",
      omittedRecordCount: 0, records: [], authorityKind: "INSTALLATION", installationId: "local" });
    window.history.replaceState(null, "", "/console/audit/");
    const first = render(app());
    await screen.findByText("第 1 页 · 0 条记录");
    const links = menu().getAllByRole("link");
    const toggle = menu().getByRole("button", { name: "收起侧栏" });
    const table = screen.getByRole("table", { name: "审计记录" });
    toggle.focus();
    fireEvent.click(toggle);
    expect(menu().getByRole("button", { name: "展开侧栏" })).toBe(toggle);
    expect(toggle.getAttribute("aria-expanded")).toBe("false");
    expect(document.activeElement).toBe(toggle);
    expect(menu().getByRole("link", { name: "平台操作记录" }).getAttribute("aria-current")).toBe("page");
    expect(menu().getAllByRole("link").every((link, index) => link === links[index])).toBe(true);
    expect(screen.getByRole("table", { name: "审计记录" })).toBe(table);
    expect(queryPlatformAudit).toHaveBeenCalledTimes(1);

    first.unmount();
    render(app());
    await screen.findByText("第 1 页 · 0 条记录");
    const expand = menu().getByRole("button", { name: "展开侧栏" });
    expect(menu().getAllByRole("link").map(link => link.getAttribute("href"))).toEqual(links.map(link => link.getAttribute("href")));
    fireEvent.click(expand);
    expect(menu().getByRole("button", { name: "收起侧栏" }).getAttribute("aria-expanded")).toBe("true");
  });

  it("opens only authorized security sections next to a collapsed settings icon", async () => {
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(identity("ROOT_IDENTITY", [
      ability("iam.account.alias-set")
    ]));
    window.history.replaceState(null, "", "/console/access/");
    render(app());
    const toggle = await screen.findByRole("button", { name: "收起侧栏" });
    fireEvent.click(toggle);
    const trigger = menu().getByRole("button", { name: "用户设置" });
    trigger.focus();
    fireEvent.keyDown(trigger, { key: "Enter" });
    const flyout = within(await screen.findByRole("menu", { name: "用户设置" }));
    expect(flyout.getByRole("menuitem", { name: "本人安全" }).getAttribute("href")).toBe("/console/access/settings/?section=personal-security");
    expect(flyout.getByRole("menuitem", { name: "登录与账号" }).getAttribute("href")).toBe("/console/access/settings/?section=sign-in");
    expect(flyout.queryByRole("menuitem", { name: "账号安全策略" })).toBeNull();
    fireEvent.keyDown(document, { key: "Escape" });
    await waitFor(() => expect(document.activeElement).toBe(trigger));
    expect(screen.queryByRole("menu", { name: "用户设置" })).toBeNull();
    fireEvent.click(toggle);
  });

  it("shows the authorized settings child in the banner on direct visits and history navigation", async () => {
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(identity("ROOT_IDENTITY", [
      ability("iam.account.alias-set")
    ]));
    window.history.replaceState(null, "", "/console/access/settings/?section=sign-in");
    const view = render(app());
    const banner = screen.getByLabelText("全局导航");
    await within(banner).findByText("登录与账号");
    expect((await menu().findByRole("link", { name: "登录与账号" })).getAttribute("aria-current")).toBe("page");
    window.history.replaceState(null, "", "/console/access/settings/?section=personal-security");
    view.rerender(app());
    expect(within(banner).getByText("本人安全")).toBeTruthy();
    expect(within(banner).queryByText("登录与账号")).toBeNull();
    expect(menu().getByRole("link", { name: "本人安全" }).getAttribute("aria-current")).toBe("page");
    const child = menu().getByRole("link", { name: "本人安全" });
    const branch = menu().getByRole("button", { name: "用户设置", expanded: true });
    window.history.replaceState(null, "", "/console/");
    await act(async () => { view.rerender(app()); });
    expect(menu().getByRole("button", { name: "用户设置", expanded: true })).toBe(branch);
    expect(menu().getByRole("link", { name: "本人安全" })).toBe(child);
    expect(child.hasAttribute("aria-current")).toBe(false);
    fireEvent.click(branch);
    expect(menu().queryByRole("link", { name: "本人安全" })).toBeNull();
  });

  it("keeps the verified audit menu link across list windows and drops it on denial", async () => {
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(identity("ROOT_IDENTITY", [
      ability("iam.account.read", "collection")
    ]));
    const empty = { apiVersion: AUDIT_API_VERSION, kind: "AuditRecordPage", omittedRecordCount: 0,
      authorityKind: "INSTALLATION", installationId: "local" } as const;
    let accept!: () => void;
    let deny!: () => void;
    const query = vi.mocked(queryPlatformAudit).mockResolvedValueOnce({ ...empty, records: [] })
      .mockImplementationOnce(() => new Promise(resolve => { accept = () => resolve({ ...empty, records: [] }); }))
      .mockImplementationOnce(() => new Promise((_, reject) => { deny = () => reject(new HttpProblem(403, "denied")); }));
    window.history.replaceState(null, "", "/console/?view=enterprises");
    const view = render(app());
    const item = { name: "平台操作记录" };
    const link = await waitFor(() => menu().getByRole("link", item));

    window.history.replaceState(null, "", "/console/audit/");
    view.rerender(app());
    await waitFor(() => expect(query).toHaveBeenCalledTimes(2));
    expect(menu().getByRole("link", item)).toBe(link);
    expect(link.getAttribute("aria-current")).toBe("page");
    expect(screen.queryByText("第 1 页 · 0 条记录")).toBeNull();
    accept();
    await screen.findByText("第 1 页 · 0 条记录");
    expect(menu().getByRole("link", item)).toBe(link);

    window.history.replaceState(null, "", "/console/?view=enterprises");
    view.rerender(app());
    await waitFor(() => expect(query).toHaveBeenCalledTimes(3));
    expect(menu().getByRole("link", item)).toBe(link);
    deny();
    await waitFor(() => expect(menu().queryByRole("link", item)).toBeNull());
  });

  it.each([true, false])("uses the authorized first audit window once and rechecks on refresh, platform=%s", async (platform) => {
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(identity("ROOT_IDENTITY",
      platform ? [ability("iam.account.read", "collection")] : []));
    const empty = { apiVersion: AUDIT_API_VERSION, kind: "AuditRecordPage", omittedRecordCount: 0 } as const;
    vi.mocked(queryPlatformAudit).mockResolvedValue({ ...empty, records: [], authorityKind: "INSTALLATION", installationId: "local" });
    vi.mocked(httpAuditRepository.query).mockResolvedValue({ ...empty, records: [], authorityKind: "TENANT", tenantId: "company" });
    const query = platform ? queryPlatformAudit : httpAuditRepository.query;
    window.history.replaceState(null, "", "/console/audit/");
    render(app(), { reactStrictMode: true });
    await screen.findByText("第 1 页 · 0 条记录");
    expect(query).toHaveBeenCalledTimes(1);
    expect(vi.mocked(query).mock.calls[0]![1]).toEqual({ pageSize: 10 });
    expect(Boolean(screen.queryByRole("button", { name: "校验完整性" }))).toBe(!platform);
    fireEvent.click(screen.getByRole("button", { name: "刷新当前结果" }));
    await waitFor(() => expect(query).toHaveBeenCalledTimes(2));
    expect(platform ? httpAuditRepository.query : queryPlatformAudit).not.toHaveBeenCalled();
  });

  it("revalidates the last successful audit page exactly once without showing the overview or a pending page", async () => {
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(identity("ROOT_IDENTITY", [
      ability("iam.account.read", "collection")
    ]));
    const empty = { apiVersion: AUDIT_API_VERSION, kind: "AuditRecordPage", omittedRecordCount: 0, records: [] as [],
      authorityKind: "INSTALLATION", installationId: "local" } as const;
    const read = vi.mocked(queryPlatformAudit).mockResolvedValueOnce({ ...empty, nextCursor: "c2" })
      .mockResolvedValueOnce({ ...empty, nextCursor: "c3" }).mockImplementationOnce(() => new Promise(() => {}))
      .mockResolvedValueOnce(empty);
    window.history.replaceState(null, "", "/console/audit/");
    const screenView = render(app(), { reactStrictMode: true });
    await screen.findByText("第 1 页 · 0 条记录");
    fireEvent.click(screen.getByRole("button", { name: "下一页" }));
    await screen.findByText("第 2 页 · 0 条记录");
    fireEvent.click(screen.getByRole("button", { name: "下一页" }));
    await waitFor(() => expect(read).toHaveBeenLastCalledWith(route.id, { pageSize: 10, cursor: "c3" }));
    window.history.replaceState(null, "", "/console/?view=enterprises");
    screenView.rerender(app());
    await waitFor(() => expect(read).toHaveBeenCalledTimes(4));
    let reject!: () => void;
    read.mockImplementationOnce(() => new Promise((_, deny) => { reject = () => deny(new HttpProblem(403, "denied")); }));
    window.history.replaceState(null, "", "/console/audit/");
    screenView.rerender(app());
    await waitFor(() => expect(read).toHaveBeenLastCalledWith(route.id, { pageSize: 10, cursor: "c2" }));
    expect(screen.getByText("第 2 页 · 0 条记录")).toBeTruthy();
    expect(screen.getByRole("button", { name: "上一页" })).toHaveProperty("disabled", true);
    reject();
    await screen.findByText("当前身份无法访问此页面");
    expect(screen.queryByText("第 2 页 · 0 条记录")).toBeNull();
    expect(read).toHaveBeenCalledTimes(5);
  });

  it("removes the verified audit link if a later query is denied without a route change", async () => {
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(identity("ROOT_IDENTITY", [
      ability("iam.account.read", "collection")
    ]));
    vi.mocked(queryPlatformAudit).mockResolvedValueOnce({ apiVersion: AUDIT_API_VERSION, kind: "AuditRecordPage",
      omittedRecordCount: 0, records: [], authorityKind: "INSTALLATION", installationId: "local" });
    window.history.replaceState(null, "", "/console/audit/");
    render(app());
    await screen.findByText("第 1 页 · 0 条记录");
    expect(menu().getByText("平台操作记录")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "刷新当前结果" }));
    await screen.findByText("当前身份无法访问此页面");
    expect(menu().queryByText("平台操作记录")).toBeNull();
    expect(queryPlatformAudit).toHaveBeenCalledTimes(2);
  });

  it("offers a retry on a failed platform audit read and keeps a denied response closed", async () => {
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(identity("ROOT_IDENTITY", [
      ability("iam.account.read", "collection")
    ]));
    vi.mocked(queryPlatformAudit).mockRejectedValueOnce(new HttpProblem(503, "unavailable"));
    window.history.replaceState(null, "", "/console/audit/");
    render(app());
    await screen.findByText("暂时无法读取操作记录");
    const auditTable = screen.getByRole("table", { name: "审计记录" });
    expect(within(auditTable).getAllByRole("columnheader")).toHaveLength(4);
    expect(within(auditTable).queryByRole("cell")).toBeNull();
    expect(screen.queryByText("没有匹配的审计记录")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "重新加载" }));
    expect(await screen.findByText("当前身份无法访问此页面")).toBeTruthy();
    expect(menu().queryByText("平台操作记录")).toBeNull();
    expect(screen.queryByRole("button", { name: "查询条件" })).toBeNull();
    expect(httpAuditRepository.query).not.toHaveBeenCalled();
  });

  it("distinguishes a failed readiness check from an empty inventory and retries the platform observations", async () => {
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(identity("ROOT_IDENTITY", [
      ability("iam.account.read", "collection")
    ]));
    vi.mocked(fetch).mockRejectedValueOnce(new Error("unavailable"));
    vi.mocked(controlPlaneInventory).mockResolvedValue([{ id: "devops", version: "v1.0.0", salesClosed: false }]);
    window.history.replaceState(null, "", "/console/?view=status");
    render(app());
    const table = await screen.findByRole("table", { name: "已安装产品" });
    const headers = within(table).getAllByRole("columnheader");
    expect(headers.map(cell => cell.textContent)).toEqual(["产品", "版本", "状态"]);
    expect(await screen.findByRole("link", { name: "DevOps" })).toBeTruthy();
    expect(screen.queryByText("尚未安装业务产品")).toBeNull();
    expect(screen.queryByText("暂时无法读取控制面状态。")).toBeNull();
    const search = screen.getByRole("searchbox", { name: "搜索产品名称或 ID" });
    expect(screen.queryByRole("region", { name: "控制面状态" })).toBeNull();
    fireEvent.change(search, { target: { value: "no-such-product" } });
    expect(screen.getByText("没有符合当前条件的记录")).toBeTruthy();
    expect(within(table).getAllByRole("row")).toHaveLength(1);
    fireEvent.change(search, { target: { value: "DEVOPS" } });
    expect(within(table).getByRole("link", { name: "DevOps" })).toBeTruthy();
    let finish!: () => void;
    vi.mocked(controlPlaneInventory).mockReturnValueOnce(new Promise(resolve => { finish = () => resolve("empty"); }));
    const product = within(table).getByRole("link", { name: "DevOps" });
    fireEvent.click(screen.getByRole("button", { name: "刷新平台状态" }));
    await waitFor(() => expect(controlPlaneInventory).toHaveBeenCalledTimes(2));
    expect(within(table).getByRole("link", { name: "DevOps" })).toBe(product);
    finish();
    await screen.findByText("尚未安装业务产品");
    const status = await screen.findByRole("region", { name: "控制面状态" });
    expect(status.compareDocumentPosition(search) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(within(status).getByText("正常")).toBeTruthy();
    const details = within(status).getByRole("button", { name: "详情" });
    expect(details.getAttribute("aria-expanded")).toBe("false");
    fireEvent.click(details);
    expect(details.getAttribute("aria-expanded")).toBe("true");
    const facts = document.getElementById(details.getAttribute("aria-controls")!)!;
    expect(within(facts).getByText("v1")).toBeTruthy();
    expect(facts.querySelector("time")?.dateTime).toBe("2026-12-24T00:00:00Z");
    fireEvent.click(details);
    expect(details.getAttribute("aria-expanded")).toBe("false");
    expect(search).toHaveProperty("value", "DEVOPS");
    expect(controlPlaneInventory).toHaveBeenCalledTimes(2);
    expect(screen.queryByText("暂时无法读取控制面状态。")).toBeNull();
    expect(screen.queryByRole("link", { name: "DevOps" })).toBeNull();
  });

  it("keeps the status directory when both reads fail and shows a reported unhealthy state on retry", async () => {
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(identity("ROOT_IDENTITY", [
      ability("iam.account.read", "collection")
    ]));
    vi.mocked(fetch).mockRejectedValueOnce(new Error("unavailable"));
    vi.mocked(controlPlaneInventory).mockResolvedValue("unavailable");
    window.history.replaceState(null, "", "/console/?view=status");
    render(app());
    await screen.findByText("暂未获取产品数据");
    const table = screen.getByRole("table", { name: "已安装产品" });
    const first = within(table).getByRole("columnheader", { name: "产品" });
    expect(within(table).queryByRole("cell")).toBeNull();
    expect(screen.queryByText("尚未安装业务产品")).toBeNull();
    expect(screen.queryByText("共 0 个产品")).toBeNull();
    expect(screen.queryByText("暂时无法读取控制面状态。")).toBeNull();
    expect(screen.queryByText("正常")).toBeNull();
    vi.mocked(fetch).mockResolvedValueOnce(new Response(JSON.stringify({
      apiVersion: "installation.matrix.xiak.com/v1", kind: "Readiness", state: "DEGRADED", releaseId: "v2", checkedAt: "2026-12-24T00:00:00Z"
    })));
    vi.mocked(controlPlaneInventory).mockResolvedValue("empty");
    fireEvent.click(screen.getByRole("button", { name: "刷新平台状态" }));
    expect(within(await screen.findByRole("region", { name: "控制面状态" })).getByText("异常")).toBeTruthy();
    await screen.findByText("共 0 个产品");
    expect(screen.getByRole("columnheader", { name: "产品" })).toBe(first);
    expect(screen.getByRole("table", { name: "已安装产品" })).toBe(table);
  });

  it("keeps product and status searches independent and revalidates the shell inventory once on return", async () => {
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(identity("ROOT_IDENTITY", [
      ability("iam.account.read", "collection")
    ]));
    const product = { id: "devops", version: "v1.0.0", salesClosed: true };
    const inventory = vi.mocked(controlPlaneInventory).mockResolvedValue([product]);
    window.history.replaceState(null, "", "/console/?view=products");
    const view = render(app());
    await screen.findByText("v1.0.0");
    fireEvent.change(screen.getByRole("searchbox"), { target: { value: "dev" } });
    window.history.replaceState(null, "", "/console/?view=status");
    view.rerender(app());
    expect(screen.getByRole("searchbox")).toHaveProperty("value", "");
    fireEvent.change(screen.getByRole("searchbox"), { target: { value: "other" } });
    let finish!: () => void;
    inventory.mockImplementationOnce(() => new Promise(resolve => {
      finish = () => resolve([{ ...product, version: "v2.0.0" }]);
    }));
    window.history.replaceState(null, "", "/console/?view=products");
    view.rerender(app());
    await waitFor(() => expect(inventory).toHaveBeenCalledTimes(2));
    const row = screen.getByText("v1.0.0").closest("tr");
    expect(screen.getByRole("searchbox")).toHaveProperty("value", "dev");
    finish();
    expect((await screen.findByText("v2.0.0")).closest("tr")).toBe(row);
    expect(inventory).toHaveBeenCalledTimes(2);
  });

  it("highlights one accepted row immediately while the committed page retains aria-current", async () => {
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(identity("USER", [ability("iam.user.list")]));
    let release!: () => void;
    const waiting = new Promise<void>(resolve => { release = resolve; });
    function Router() {
      const [next, setNext] = useState<string>();
      useEffect(() => { vi.spyOn(window.history, "pushState").mockImplementationOnce((_state, _unused, url) => setNext(String(url))); }, []);
      if (next && window.location.pathname !== next) throw waiting;
      return <ControlPlaneLayout>{null}</ControlPlaneLayout>;
    }
    render(<LocaleProvider><Suspense><Router /></Suspense></LocaleProvider>);
    const users = await screen.findByRole("link", { name: "用户" });
    const home = menu().getByRole("link", { name: "我的工作台" });
    fireEvent.click(users);
    await waitFor(() => expect(users.getAttribute("aria-busy")).toBe("true"));
    expect(menu().getByRole("link", { current: "page" })).toBe(home);
    const highlights = () => Array.from(menu().getByRole("navigation").querySelectorAll('[data-selected="true"]'));
    expect(highlights()).toEqual([users]);
    expect(document.querySelector("main [data-navigating]")?.getAttribute("aria-busy")).toBe("true");
    expect(users.getAttribute("data-prefetch")).toBe("false");
    expect(route.push).not.toHaveBeenCalled();
    await act(async () => { window.history.replaceState(null, "", "/console/access/users/"); release(); });
    expect(menu().getByRole("link", { current: "page" })).toBe(users);
    expect(highlights()).toEqual([users]);
    expect(users.hasAttribute("aria-busy")).toBe(false);
    expect(document.querySelector("main [data-navigating]")).toBeNull();
  });

  it("keeps every authorized portal row mounted when visiting its target, a nested page and home", async () => {
    const member = identity("USER", [ability("iam.user.list"), ability("iam.user.create")]);
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(member);
    vi.mocked(controlPlaneInventory).mockResolvedValue([{ id: "devops", version: "v1.0.0", salesClosed: false }]);
    const current = { loginName: route.user, session: { id: route.id, principalId: route.user, organizationId: "company",
      status: "ACTIVE" as const, issuedAt: "2026-01-01T00:01:00Z", expiresAt: "2099-01-01T00:01:00Z" } };
    const portal = () => <OwnSessionsProvider repository={httpIamRepository} restoring={false} credential={route.id}
      current={current} expire={route.expire}>{app()}</OwnSessionsProvider>;
    const view = render(portal());
    const home = await waitFor(() => menu().getByRole("link", { name: "我的工作台" }));
    const product = await menu().findByRole("link", { name: "DevOps" });
    const navigation = menu().getByRole("navigation");
    const nodes = () => Array.from(navigation.querySelectorAll("p,a,button,svg"));
    const original = nodes();
    const content = original.map(node => [node.textContent, node.getAttribute("href")]);
    const links = Array.from(navigation.querySelectorAll("a"));
    const account = links.filter(link => link !== home && link !== product);
    expect(account.map(link => link.pathname + link.search)).toEqual(expect.arrayContaining([
      "/console/?view=grants", "/console/access/settings/", "/console/access/sessions/", "/console/access/", "/console/access/users/"
    ]));
    const visit = async (href: string, selected: Element) => {
      window.history.replaceState(null, "", href);
      await act(async () => { view.rerender(portal()); });
      expect(menu().getByRole("navigation")).toBe(navigation);
      const current = nodes();
      expect(current.map(node => [node.textContent, node.getAttribute("href")])).toEqual(content);
      expect(current.every((node, index) => node === original[index])).toBe(true);
      const active = navigation.querySelectorAll('[aria-current="page"]');
      expect(active).toHaveLength(1);
      expect(active[0]).toBe(selected);
    };
    for (const link of account) {
      await visit(link.pathname + link.search, link);
      await visit("/console/", home);
    }
    const users = navigation.querySelector('a[href="/console/access/users/"]')!;
    await visit("/console/access/create-user/", users);
    await visit("/console/", home);
  });

  it("keeps the same sidebar rows while revisiting products and removes shortcuts on a denied read", async () => {
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(identity("USER", []));
    const product = { id: "devops", version: "v1.0.0", salesClosed: false };
    const inventory = vi.mocked(controlPlaneInventory).mockResolvedValue([product]);
    const view = render(app());
    await waitFor(() => expect(menu().getByRole("link", { name: "DevOps" })).toBeTruthy());
    function visit(path: string) {
      window.history.replaceState(null, "", path);
      view.rerender(app());
    }
    const links = menu().getAllByRole("link");
    function sameSidebar() {
      const current = menu().getAllByRole("link");
      expect(current).toHaveLength(links.length);
      links.forEach((link, index) => expect(current[index]).toBe(link));
    }
    visit("/console/?view=products");
    await screen.findByRole("searchbox");
    for (const denied of [false, false, true]) {
      visit("/console/");
      sameSidebar();
      let finish!: () => void;
      inventory.mockImplementationOnce(() => new Promise(resolve => {
        finish = () => resolve(denied ? "denied" : [product]);
      }));
      visit("/console/?view=products");
      await waitFor(() => expect(finish).toBeTypeOf("function"));
      sameSidebar();
      await act(async () => finish());
      if (!denied) sameSidebar();
    }
    expect(menu().queryByRole("link", { name: "DevOps" })).toBeNull();
    expect(screen.queryByText(product.version)).toBeNull();
  });

  it("keeps the catalog heading in the banner before the authorized sidebar link exists and after a denied refresh", async () => {
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(identity("USER", []));
    let complete!: () => void;
    vi.mocked(controlPlaneInventory).mockImplementationOnce(() => new Promise(resolve => {
      complete = () => resolve([{ id: "devops", version: "v1.0.0", salesClosed: false }]);
    })).mockResolvedValue("denied");
    window.history.replaceState(null, "", "/console/?view=products");
    render(app());
    const search = await screen.findByRole("searchbox", { name: "搜索产品名称或 ID" });
    const heading = screen.getByRole("heading", { level: 1, name: "产品目录" });
    function checkFrame() {
      expect(screen.getByRole("heading", { level: 1 })).toBe(heading);
      expect(heading.closest("header")?.hasAttribute("data-module-heading")).toBe(true);
      expect(within(screen.getByLabelText("全局导航")).getByText("产品目录")).toBeTruthy();
      expect(screen.getByRole("searchbox")).toBe(search);
      expect(screen.getByRole("button", { name: "刷新产品清单" }).closest("header")).toBeNull();
    }
    checkFrame();
    const navigation = menu().getByRole("navigation");
    const home = within(navigation).getByRole("link");
    expect(navigation.getAttribute("aria-busy")).toBe("true");
    expect(menu().queryByRole("link", { name: "我的权限" })).toBeNull();
    expect(menu().queryByRole("link", { name: "DevOps" })).toBeNull();
    await act(async () => complete());
    await menu().findByRole("link", { name: "DevOps" });
    expect(navigation.hasAttribute("aria-busy")).toBe(false);
    expect(navigation.contains(home)).toBe(true);
    expect(menu().getByRole("link", { name: "我的权限" })).toBeTruthy();
    checkFrame();
    fireEvent.click(screen.getByRole("button", { name: "刷新产品清单" }));
    await screen.findByRole("heading", { name: "当前身份没有读取服务列表的权限。" });
    expect(menu().queryByRole("link", { name: "DevOps" })).toBeNull();
    checkFrame();
  });

  it("returns a platform product detail to the directory and never treats denied inventory as empty", async () => {
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(identity("ROOT_IDENTITY", [
      ability("iam.account.read", "collection")
    ]));
    vi.mocked(controlPlaneInventory).mockResolvedValueOnce([{ id: "devops", version: "v1.0.0", salesClosed: true }])
      .mockResolvedValue("denied");
    window.history.replaceState(null, "", "/console/?view=products&item=devops");
    const page = render(app());
    await screen.findByRole("heading", { level: 1, name: "DevOps" });
    expect(screen.getByText("已停售")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "返回已安装产品" }));
    page.rerender(app());
    await screen.findByRole("table", { name: "已安装产品" });
    expect(screen.queryByRole("button", { name: "返回已安装产品" })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "刷新产品清单" }));
    await screen.findByRole("heading", { name: "当前身份没有读取服务列表的权限。" });
    expect(screen.queryByText("尚未安装业务产品")).toBeNull();
    expect(screen.queryByRole("link", { name: "DevOps" })).toBeNull();
  });

  it("keeps one enterprise title and one onboarding link through refresh, filtering and permission changes", async () => {
    const read = ability("iam.account.read", "collection");
    const admin = identity("ROOT_IDENTITY", [read, ability("iam.account.create", "collection")]);
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(admin);
    window.history.replaceState(null, "", "/console/?view=enterprises");
    const page = render(app());
    await screen.findByRole("heading", { name: "暂无企业" });
    expect(screen.getByRole("heading", { level: 1, name: "企业管理" })).toBeTruthy();
    expect(screen.queryByRole("heading", { name: "企业列表" })).toBeNull();
    const open = screen.getByRole("link", { name: "开通企业" });
    const emptyTable = screen.getByRole("table", { name: "企业列表" });
    const search = screen.getByRole("searchbox", { name: "搜索企业名称或 ID" });

    const time = "2026-12-01T00:00:00Z";
    vi.mocked(enterprises.listEnterprises).mockResolvedValue(["acme", "north"].map((id) => ({
      id, displayName: id.toUpperCase(), accountCount: 1, accountLimit: 3, homeAccountId: "main-" + id,
      administratorId: "director-" + id, resourceVersion: 1, createdAt: time, updatedAt: time
    })));
    fireEvent.click(screen.getByRole("button", { name: "重新加载" }));
    await screen.findByRole("link", { name: "ACME" });
    expect(screen.getByRole("link", { name: "开通企业" })).toBe(open);
    expect(screen.getByRole("searchbox", { name: "搜索企业名称或 ID" })).toBe(search);
    fireEvent.change(search, { target: { value: "main-ACME" } });
    expect(screen.getByRole("link", { name: "ACME" })).toBeTruthy();
    expect(screen.queryByRole("link", { name: "NORTH" })).toBeNull();
    fireEvent.change(search, { target: { value: "missing" } });
    expect(screen.getByText("没有匹配的结果")).toBeTruthy();
    expect(screen.getByText("共 0 家企业")).toBeTruthy();
    expect(screen.getByRole("table", { name: "企业列表" })).toBe(emptyTable);
    expect(within(emptyTable).getAllByRole("columnheader")).toHaveLength(4);
    expect(screen.queryByText("暂无企业")).toBeNull();
    fireEvent.click(screen.getByText("清空搜索"));
    expect(screen.getByRole("link", { name: "NORTH" })).toBeTruthy();

    vi.mocked(httpAccountRepository.currentIdentity).mockResolvedValue(identity("ROOT_IDENTITY", [read]));
    vi.mocked(enterprises.listEnterprises).mockResolvedValue([]);
    route.id = "read-only";
    page.rerender(app());
    await screen.findByText("开通的企业会显示在这里。");
    expect(screen.queryByRole("link", { name: "开通企业" })).toBeNull();
  });

  it("keeps the enterprise query, headers and pagination during first read and refresh", async () => {
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(identity("ROOT_IDENTITY", [
      ability("iam.account.read", "collection"), ability("iam.account.create", "collection")
    ]));
    const time = "2026-12-01T00:00:00Z";
    const item = { id: "north", displayName: "North", accountCount: 1, accountLimit: 1, homeAccountId: "home",
      administratorId: "creator", resourceVersion: 1, createdAt: time, updatedAt: time };
    let release!: (rows: typeof item[]) => void;
    vi.mocked(enterprises.listEnterprises).mockImplementation(() => new Promise(done => { release = done; }));
    window.history.replaceState(null, "", "/console/?view=enterprises");
    render(app());
    const banner = screen.getByLabelText("全局导航");
    const language = banner.querySelector("[data-header-language]");
    expect(language).toBeTruthy();
    const search = await screen.findByRole("searchbox") as HTMLInputElement;
    const next = screen.getByRole("button", { name: "下一页" });
    const table = screen.getByRole("table");
    const head = table.querySelector("thead");
    expect(next).toHaveProperty("disabled", true);
    expect(table.getAttribute("aria-busy")).toBe("true");
    expect(within(table).getAllByRole("row")).toHaveLength(1);
    search.focus();
    fireEvent.change(search, { target: { value: "nor" } });
    release([item, { ...item, id: "other", displayName: "South" }]);
    const link = await screen.findByRole("link", { name: "North" });
    expect(screen.queryByText("South")).toBeNull();
    expect(document.activeElement).toBe(search);
    expect(screen.getByRole("table").querySelector("thead")).toBe(head);
    expect(screen.getByRole("button", { name: "下一页" })).toBe(next);
    const reload = screen.getByRole("button", { name: "重新加载" });
    fireEvent.click(reload);
    await waitFor(() => expect(enterprises.listEnterprises).toHaveBeenCalledTimes(2));
    expect(reload.getAttribute("aria-busy")).toBe("true");
    const heading = screen.getByRole("heading", { level: 1 });
    expect(within(heading.closest("header")!).queryByRole("progressbar")).toBeNull();
    expect(within(reload).queryByRole("progressbar")).toBeNull();
    expect(reload.closest("[data-page-scroll]")).toBeTruthy();
    expect(reload.closest("[data-page-scroll]")).toBe(search.closest("[data-page-scroll]"));
    expect(reload.closest("header")).toBeNull();
    expect(screen.getAllByLabelText("全局导航")).toEqual([banner]);
    expect(banner.querySelector("[data-header-language]")).toBe(language);
    expect(screen.getByRole("link", { name: "North" })).toBe(link);
    release([{ ...item, displayName: "North updated" }]);
    await screen.findByRole("link", { name: "North updated" });
    expect(screen.getByRole("searchbox")).toBe(search);
    expect(search.value).toBe("nor");
    expect(screen.getByRole("table").querySelector("thead")).toBe(head);
  });

  it("restores the filtered enterprise page, reconciles row changes and forgets a denied observation", async () => {
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(identity("ROOT_IDENTITY", [
      ability("iam.account.read", "collection")
    ]));
    const time = "2026-12-01T00:00:00Z";
    const companies = Array.from({ length: 13 }, (_, id) => ({
      id: "west-" + id, displayName: "West " + id, accountCount: 1, accountLimit: 2, homeAccountId: "home-" + id,
      administratorId: "admin", resourceVersion: 1, createdAt: time, updatedAt: time
    }));
    const list = vi.mocked(enterprises.listEnterprises).mockResolvedValueOnce(companies);
    window.history.replaceState(null, "", "/console/?view=enterprises");
    const view = render(app());
    await screen.findByRole("link", { name: "West 0" });
    fireEvent.change(screen.getByRole("searchbox"), { target: { value: "West" } });
    fireEvent.click(screen.getByRole("button", { name: "下一页" }));
    async function revisit() {
      window.history.replaceState(null, "", "/console/access/tenants/");
      view.rerender(app());
      await screen.findByRole("columnheader", { name: "租户" });
      window.history.replaceState(null, "", "/console/?view=enterprises");
      view.rerender(app());
    }
    let release!: (rows: typeof companies) => void;
    list.mockImplementationOnce(() => new Promise(resolve => { release = resolve; }));
    await revisit();
    await waitFor(() => expect(list).toHaveBeenCalledTimes(2));
    expect(screen.getByRole("searchbox")).toHaveProperty("value", "West");
    const steady = screen.getByRole("link", { name: "West 10" });
    const updated = screen.getByRole("link", { name: "West 11" });
    expect(screen.queryByText("West 0")).toBeNull();
    release([...companies.slice(0, 11).map(item => ({ ...item })), { ...companies[11]!, displayName: "West revised" }]);
    expect(await screen.findByRole("link", { name: "West revised" })).toBe(updated);
    expect(screen.getByRole("link", { name: "West 10" })).toBe(steady);
    expect(screen.queryByText("West 12")).toBeNull();
    list.mockRejectedValueOnce(new HttpProblem(403, "denied"));
    await revisit();
    await waitFor(() => expect(screen.queryByText("West 10")).toBeNull());
    list.mockImplementationOnce(() => new Promise(() => {}));
    await revisit();
    await waitFor(() => expect(list).toHaveBeenCalledTimes(4));
    expect(screen.queryByText("West 10")).toBeNull();
    expect(screen.getByRole("searchbox")).toHaveProperty("value", "");
  });

  it("returns to the filtered enterprise page with fresh data and drops the position on session change", async () => {
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(identity("ROOT_IDENTITY", [
      ability("iam.account.read", "collection"), ability("iam.account.create", "collection")
    ]));
    const time = "2026-12-01T00:00:00Z";
    const rows = Array.from({ length: 21 }, (_, index) => ({
      id: "north-" + index, displayName: "North " + index, accountCount: 1, accountLimit: 1, homeAccountId: "home-" + index,
      administratorId: "admin-" + index, resourceVersion: 1, createdAt: time, updatedAt: time
    }));
    vi.mocked(enterprises.listEnterprises).mockResolvedValue(rows);
    vi.spyOn(enterprises, "getEnterprise").mockResolvedValue({ enterprise: rows[20]!, accounts: [] });
    window.history.replaceState(null, "", "/console/?view=enterprises");
    const page = render(app());
    fireEvent.change(await screen.findByRole("searchbox"), { target: { value: "North" } });
    await screen.findByRole("link", { name: "North 0" });
    fireEvent.click(screen.getByRole("button", { name: "下一页" }));
    expect(screen.getByRole("link", { name: "North 10" })).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "下一页" }));
    fireEvent.click(screen.getByRole("link", { name: "North 20" }));
    page.rerender(app());
    const heading = await screen.findByRole("heading", { level: 1, name: "企业详情" });
    const goBack = within(heading.closest("header")!).getByRole("button", { name: "返回企业列表" });
    expect(goBack.textContent).toBe("返回企业列表");
    expect(goBack.compareDocumentPosition(heading) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    const banner = screen.getByLabelText("全局导航");
    expect(within(banner).getByText("企业管理")).toBeTruthy();
    expect(within(banner).queryByText("企业详情")).toBeNull();
    vi.mocked(enterprises.listEnterprises).mockResolvedValue([...rows, { ...rows[0]!, id: "north-21", displayName: "North 21" }]);
    fireEvent.click(goBack);
    page.rerender(app());
    expect((await screen.findByRole("searchbox") as HTMLInputElement).value).toBe("North");
    expect(await screen.findByRole("link", { name: "North 21" })).toBeTruthy();
    expect(screen.queryByRole("link", { name: "North 0" })).toBeNull();
    route.id = "another-session";
    page.rerender(app());
    expect((await screen.findByRole("searchbox") as HTMLInputElement).value).toBe("");
    expect(await screen.findByRole("link", { name: "North 0" })).toBeTruthy();
  });

  it("provides a way back from a full or inaccessible enterprise without offering a tenant form", async () => {
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(identity("ROOT_IDENTITY", [
      ability("iam.account.read", "collection"), ability("iam.account.create", "collection")
    ]));
    vi.spyOn(enterprises, "getEnterprise").mockResolvedValueOnce({
      enterprise: { id: "full", displayName: "Full", accountCount: 1, accountLimit: 1, homeAccountId: "home",
        administratorId: "director", resourceVersion: 1, createdAt: "2026-12-01T00:00:00Z", updatedAt: "2026-12-01T00:00:00Z" },
      accounts: []
    }).mockRejectedValue(new HttpProblem(403, "denied"));
    window.history.replaceState(null, "", "/console/?view=enterprises&id=full&action=add");
    const page = render(app());
    await screen.findByRole("button", { name: "已达租户上限" });
    expect(screen.getByRole("heading", { level: 1, name: "企业详情" })).toBeTruthy();
    expect(screen.queryByRole("link", { name: "增开租户" })).toBeNull();
    window.history.pushState(null, "", "/console/?view=enterprises&id=other&action=add");
    page.rerender(app());
    await screen.findByText("当前身份没有操作权限。");
    expect(screen.queryByRole("button", { name: "调整租户上限" })).toBeNull();
    expect(screen.queryByRole("heading", { name: "增开租户" })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "返回企业列表" }));
    page.rerender(app());
    await screen.findByRole("heading", { name: "暂无企业" });
  });

  it("resumes group filters with inert rows, reconciles by ID and drops a denied return", async () => {
    route.user = "director";
    const delegated = identity("USER", [ability("iam.user.list"), ability("iam.group.list")]);
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(delegated);
    const groups = (name: string) => ({ nextAfter: null, items: [{
      group: { accountId: "company", id: "alpha", name, description: "Engineering", resourceVersion: 1,
        createdAt: "2026-12-01T00:00:00Z", updatedAt: "2026-12-01T00:00:00Z" },
      capabilities: [], policyAttachments: []
    }] });
    const list = vi.spyOn(httpAccountRepository, "listGroups").mockResolvedValue(groups("Team One"));
    const address = "/console/access/groups/";
    window.history.replaceState(null, "", address);
    const view = render(app());
    await screen.findByText("Team One");
    fireEvent.change(screen.getByRole("searchbox"), { target: { value: "Team" } });
    async function revisit() {
      window.history.replaceState(null, "", "/console/access/users/");
      view.rerender(app());
      await screen.findByRole("table");
      window.history.replaceState(null, "", address);
      view.rerender(app());
    }
    let reply!: (data: ReturnType<typeof groups>) => void;
    list.mockImplementationOnce(() => new Promise(resolve => { reply = resolve; }));
    await revisit();
    await waitFor(() => expect(reply).toBeDefined());
    const row = screen.getByText("Team One").closest("tr");
    expect(row?.closest("tbody")?.hasAttribute("inert")).toBe(true);
    expect(screen.getByDisplayValue("Team")).toBeTruthy();
    reply(groups("Team Two"));
    expect((await screen.findByText("Team Two")).closest("tr")).toBe(row);
    expect(row?.closest("tbody")?.hasAttribute("inert")).toBe(false);
    list.mockRejectedValueOnce(new HttpProblem(403, "denied"));
    await revisit();
    await waitFor(() => expect(screen.queryByText("Team Two")).toBeNull());
    list.mockImplementationOnce(() => new Promise(() => {}));
    await revisit();
    expect(screen.queryByText("Team Two")).toBeNull();
    expect(screen.queryByDisplayValue("Team")).toBeNull();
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
    fireEvent.click(await menu().findByRole("button", { name: "收起技术部" }));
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

  it("keeps the content header when the organization editor replaces the sidebar", async () => {
    route.user = "director";
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue({ ...identity("USER", []), enterpriseAdministrator: true });
    vi.spyOn(enterprises, "readOrganization").mockImplementation(() => new Promise(() => {}));
    const page = render(app());
    await waitFor(() => expect(menu().getByText("组织架构")).toBeTruthy());
    const header = screen.getByRole("heading", { level: 1 }).closest("header")!;
    window.history.pushState(null, "", "/console/?view=organization");
    page.rerender(app());
    expect((await screen.findByRole("heading", { level: 1, name: "组织架构" })).closest("header")).toBe(header);
    expect(within(header).queryByRole("progressbar")).toBeNull();
    expect(screen.getAllByRole("status").some(status => !header.contains(status))).toBe(true);
    window.history.pushState(null, "", "/console/");
    page.rerender(app());
    expect(screen.getByRole("heading", { level: 1 }).closest("header")).toBe(header);
    expect(within(header).queryByRole("progressbar")).toBeNull();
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
      installedWorkspaces, repository: httpControlPlaneRepository, href: () => "/console/devops/", render: enter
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

  it("selects projects on demand and withdraws history evidence on a gap, changed selection or revoked access", async () => {
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(identity("USER", []));
    vi.mocked(controlPlaneInventory).mockResolvedValue([{ id: "devops", version: "v1.0.0", salesClosed: false }]);
    const requests: string[][] = [];
    const runId = "pipeline-run-" + "d".repeat(48);
    const digest = "sha256:" + "a".repeat(64);
    const read = vi.fn(async (path: string) => {
      const scope = { tenantId: "company" };
      if (path.endsWith("/projects")) return Response.json({ scope, items: [{ id: "orders", name: "Orders" }, { id: "sales", name: "Sales" }] });
      if (path.endsWith("/my-work")) return Response.json({ scope, subjectId: route.user, observedAt: "2026-01-01T00:00:00Z", items: [] });
      if (!path.includes("/check-history?")) throw new Error(path);
      const q = new URL(path, "https://example.test").searchParams;
      const window = { from: q.get("from")!, until: q.get("until")! };
      const projectIds = q.getAll("projectId");
      requests.push(projectIds);
      const at = window.from;
      const base = { scope, projectIds, window, observedAt: at };
      if (requests.length === 2) return Response.json({ ...base, status: "GAP", items: [],
        progress: { expected: 1, indexed: 0, conflicts: 1, deliveryExpected: 4, deliveryIndexed: 2, deliveryConflicts: 1 } });
      if (requests.length === 4) return new Response(null, { status: 403 });
      const delivery = requests.length === 3 ? {
        mergeCommit: "f".repeat(40), mergeReceivedAt: at, pushReceivedAt: at, artifactId: "artifact-" + "b".repeat(64),
        steps: ["BUILDING", "PUBLISHING", "PUBLISHED", "DEPLOYING", "DEPLOY_FAILED", "ROLLING_BACK", "ROLLED_BACK"].map((phase, i) =>
          ({ phase, version: i + 1, attempt: 1, observedAt: at, receivedAt: at, processedAt: at, sourceDigest: digest }))
      } : undefined;
      const stepCount = delivery?.steps.length ?? 0;
      const complete = delivery ? 1 : 0;
      const zero = { samples: 1, p50Us: 0, p95Us: 0, p99Us: 0 };
      const none = { samples: 0 };
      const check = { runId, pipelineId: "freight", repositoryBindingId: "freight-repo", inputDigest: digest,
        revisionDigest: digest, changeNumber: 42, replay: false, checkState: delivery ? "SUCCEEDED" : "CANCELLED",
        reason: delivery ? "COMPLETED" : "CANCELLED", startedAt: at, completedAt: at,
        elapsedUs: 0, coverage: "MISSING", attempts: 0, retriedAttempts: 0, reclaimedAttempts: 0 };
      const outcomes = { passed: complete, failed: 0, retried: 0, deployed: 0, deployFailed: complete, rolledBack: complete, rollbackFailed: 0, checkToDeploy: none };
      return Response.json({ ...base, status: "READY", evidenceDigest: digest,
        risks: { policyVersion: 1, items: delivery ? [{ kind: "DELIVERY_FAILURE", state: "CLEARED", runIds: [runId], stepVersion: 5 }] : [] },
        trend: { overall: outcomes, days: [{ date: at.slice(0, 10), outcomes }] },
        progress: { expected: 1, indexed: 1, conflicts: 0, through: { startedAt: at, runId }, lastProcessedAt: at,
          deliveryExpected: stepCount, deliveryIndexed: stepCount, deliveryConflicts: 0 },
        items: [{ projectId: "orders", check, eventId: "audit-" + "3".repeat(64), version: 2, receivedAt: at, processedAt: at, delivery }],
        summary: { succeeded: complete, failed: 0, cancelled: 1 - complete, manual: 0, open: 0, replays: 0, complete: 0, partial: 0, missing: 1,
          attempts: 0, retriedAttempts: 0, reclaimedAttempts: 0, elapsed: zero, firstClaim: none, tasks: none },
        deliverySummary: { tracked: complete, published: complete, deployed: 0, deployFailed: complete, rolledBack: complete, rollbackFailed: 0,
          mergeWait: delivery ? zero : none, timeToPublish: delivery ? zero : none, timeToDeploy: none, timeToRollback: delivery ? zero : none } });
    });
    vi.stubGlobal("fetch", read);
    window.history.replaceState(null, "", "/console/?service=devops");
    render(app());
    const wait = async (selector: string) => waitFor(() => expect(document.querySelector(selector)).toBeTruthy());
    await wait("[data-inbox=ready]");
    fireEvent.click(document.querySelector("[data-action=check-history]")!);
    await wait("[data-check-history=editing]");
    expect(requests).toHaveLength(0);
    const run = () => fireEvent.click(document.querySelector("[data-action=run-history]")!);
    run();
    await wait("[data-history-project=orders]");
    fireEvent.click(document.querySelector("[data-check-sample] > summary")!);
    await wait("[data-delivery-unknown]");
    expect(requests).toEqual([["orders", "sales"]]);
    fireEvent.click(document.querySelector("[name=history-project][value=sales]")!);
    expect(document.querySelector("[data-check-sample],[data-delivery-summary],[data-delivery-unknown]")).toBeNull();
    run();
    await wait("[data-check-history=GAP]");
    expect(document.querySelector("[data-check-duration],[data-check-sample],[data-delivery-summary]")).toBeNull();
    expect(document.querySelector('[data-delivery-progress="2"]')?.textContent).toContain("2 / 4");
    run();
    await wait("[data-check-history=READY]");
    expect(document.querySelector("[data-delivery-count=deployFailed]")?.textContent).toBe("1");
    expect(document.querySelector("[data-delivery-count=rolledBack]")?.textContent).toBe("1");
    fireEvent.click(document.querySelector("[data-delivery-durations] > summary")!);
    expect(document.querySelector('[data-delivery-duration=timeToDeploy][data-samples="0"]')?.textContent).toContain("—");
    expect(document.querySelector('[data-delivery-duration=timeToRollback][data-samples="1"]')?.textContent).toContain("0 µs");
    expect(document.querySelector("[data-check-sample] > summary [data-last-delivery=ROLLED_BACK]")).toBeTruthy();
    expect(document.querySelector("[data-history-delivery]")).toBeNull();
    fireEvent.click(document.querySelector("[data-check-sample] > summary")!);
    await wait('[data-history-delivery="' + runId + '"]');
    const step = document.querySelector('[data-delivery-step="5"][data-phase=DEPLOY_FAILED][data-attempt="1"]')!;
    fireEvent.click(step.querySelector("summary")!);
    expect(step.textContent).toContain(digest);
    expect(document.querySelectorAll("[data-delivery-step]")).toHaveLength(7);
    expect(document.querySelector("[data-history-delivery]")?.textContent).toContain("artifact-" + "b".repeat(64));
    expect(read.mock.calls.filter(([url]) => url.includes("/check-history?"))).toHaveLength(3);
    expect(document.querySelector("[data-check-sample]")?.textContent).toContain(runId);
    run();
    await wait("[data-check-history=denied]");
    expect(document.querySelector("[data-check-sample],[data-history-progress],[data-delivery-summary],[data-delivery-step]")).toBeNull();
    expect(requests.slice(1)).toEqual([["orders"], ["orders"], ["orders"]]);
  });

  it("opens personal work without a project picker or per-project reads, and scopes every task to the signed-in user", async () => {
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(identity("USER", []));
    vi.mocked(controlPlaneInventory).mockResolvedValue([{ id: "devops", version: "v1.0.0", salesClosed: false }]);
    const review = { title: "Orders 1.2", version: 2, digest: "sha256:" + "a".repeat(64), expiresAt: "2099-01-01T00:00:00Z" };
    const change = { startedAt: "2026-01-01T00:00:00Z", updatedAt: "2026-01-01T00:00:00Z", pipelineId: "freight", changeNumber: 9, runId: "pipeline-run-" + "b".repeat(48), checkState: "FAILED" };
    const read = vi.fn(async (path: string) => {
      const scope = { tenantId: "company" };
      if (path.endsWith("/projects")) return Response.json({ scope, items: [
        { id: "orders", name: "Orders" }, { id: "sales", name: "Sales" },
        { id: "tax", name: "Tax", myWork: { projectId: "tax", subjectId: route.user, review: { ...review, title: "Private" }, changes: [] } }
      ] });
      if (path.endsWith("/risk-subscriptions")) return Response.json({ scope: { tenantId: "company" },
        viewerId: route.user, revision: 0, items: [] });
      if (path.endsWith("/my-work")) return Response.json({ scope, subjectId: route.user, observedAt: change.updatedAt,
        items: [{ projectId: "orders", review, replays: [] }, { projectId: "sales", replays: [change] }] });
      if (path.endsWith("/projects/orders/release-review")) return Response.json({ projectId: "orders", version: 3, mode: "PREVIEW", status: "NONE" });
      if (path.endsWith("/pipelines")) return Response.json({ scope: { tenantId: "company" }, items: [] });
      throw new Error(path);
    });
    vi.stubGlobal("fetch", read);
    window.history.replaceState(null, "", "/console/?service=devops");
    render(app());
    await screen.findByText("Orders 1.2");
    expect(screen.getAllByText("MR #9")).toHaveLength(1);
    expect(screen.queryByText("Private")).toBeNull();
    expect(document.querySelector("select[name=project],select[name=pipeline]")).toBeNull();
    await waitFor(() => expect(read.mock.calls.map(([path]) => path.split("/").pop()).sort())
      .toEqual(["my-work", "projects", "risk-subscriptions"]));
    fireEvent.click(document.querySelector("[data-work-review=orders]")!);
    await waitFor(() => expect(document.querySelector("[data-review-status=NONE]")).toBeTruthy());
    expect(read.mock.calls.filter(([path]) => path.endsWith("/release-review"))).toHaveLength(1);
    expect(document.querySelector("[data-action=APPROVE]")).toBeNull();
  });

  it("keeps prior reruns in history but only queues the latest visible failure per frozen input", async () => {
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(identity("USER", []));
    vi.mocked(controlPlaneInventory).mockResolvedValue([{ id: "devops", version: "v1.0.0", salesClosed: false }]);
    const scope = { tenantId: "company" };
    const updatedAt = "2027-01-02T14:00:00Z";
    const attempt = (n: number) => ({ pipelineId: "freight", changeNumber: 3800, checkState: "FAILED",
      startedAt: "2027-01-02T13:30:00.00000" + n + "Z", updatedAt, runId: "pipeline-run-" + n + "f".repeat(47) });
    const pass = { ...attempt(4), checkState: "SUCCEEDED", updatedAt: "2027-01-02T13:31:00Z" };
    const failed = attempt(3);
    const superseded = { ...attempt(2), latestRunId: pass.runId };
    const earlier = { ...attempt(1), latestRunId: failed.runId };
    const task = { id: "task-" + "5".repeat(32), state: "IN_REVIEW", workflowState: "FAILED", updatedAt,
      instanceId: "instance-" + "3".repeat(64), mergeRequest: 3800, nodeId: "lint", title: "Shipping rates" };
    const other = { projectId: "a", replays: [attempt(5)] };
    const project = { projectId: "b", tasks: [task], replays: [pass, failed, superseded, earlier] };
    let projects: unknown[] = [project];
    vi.stubGlobal("fetch", vi.fn(async (path: string) => {
      if (path.endsWith("/projects")) return Response.json({ scope, items: [{ id: "a", name: "Tax" }, { id: "b", name: "Orders" }] });
      if (path.endsWith("/risk-subscriptions")) return Response.json({ scope, viewerId: route.user, revision: 0, items: [] });
      if (path.endsWith("/my-work")) return Response.json({ scope, subjectId: route.user, observedAt: updatedAt, items: projects });
      throw new Error(path);
    }));
    window.history.replaceState(null, "", "/console/?service=devops");
    render(app());
    const find = (selector: string) => document.querySelector<HTMLButtonElement>(selector);
    const rows = () => [...document.querySelectorAll<HTMLButtonElement>("[data-work-change]")];
    await screen.findByText(task.title);
    expect(rows().map(x => x.dataset.workChange)).toEqual([failed.runId]);
    const marker = rows()[0]!.querySelector("code")!.textContent!;
    fireEvent.keyDown(find("[data-work-tab=changes]")!, { key: "Enter" });
    expect(rows().map(x => x.dataset.workChange)).toEqual(project.replays.map(x => x.runId));
    expect(new Set(rows().map(x => x.querySelector("code")?.textContent)).size).toBe(4);
    expect(rows()[0]!.textContent).toContain("最近重跑");
    expect(rows()[2]!.textContent).not.toContain("最近重跑");
    fireEvent.click(find("[data-action=filter-work]")!);
    fireEvent.change(screen.getByRole("searchbox"), { target: { value: marker } });
    expect(rows().map(x => x.dataset.workChange)).toEqual([failed.runId]);
    expect(rows()[0]!.textContent).toContain(marker);

    for (const invalid of [
      { latestRunId: other.replays[0]!.runId }, { latestRunId: earlier.runId }, { latestRunId: superseded.runId },
      { latestRunId: "unknown" }, { latestRunId: null }, { pipelineId: "tax" }, { changeNumber: 3801 },
      { startedAt: pass.startedAt }, { startedAt: "invalid" }, { updatedAt: "2027-01-02T13:30:00Z" }
    ]) {
      projects = [other, { ...project, replays: [pass, failed, superseded, { ...earlier, ...invalid }] }];
      fireEvent.click(find("[data-action=refresh-my-work]")!);
      await waitFor(() => expect(find("[data-my-work][data-inbox=changed]")).toBeTruthy());
      expect(find("[data-work-kind]")).toBeNull();
    }
  });

  it("distinguishes assigned work from manual reruns and returns to the filtered task after access is lost", async () => {
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(identity("USER", []));
    vi.mocked(controlPlaneInventory).mockResolvedValue([{ id: "devops", version: "v1.0.0", salesClosed: false }]);
    const scope = { tenantId: "company" };
    const updatedAt = "2027-01-01T00:00:00Z";
    const failed = { id: "task-" + "5".repeat(32), state: "IN_REVIEW", workflowState: "FAILED", updatedAt,
      instanceId: "instance-" + "3".repeat(64), mergeRequest: 19, nodeId: "lint", title: "Shipping rates" };
    const ready = { ...failed, id: "task-" + "2".repeat(32), mergeRequest: 20, title: "Tax calculation",
      workflowState: "SUCCEEDED", instanceId: "instance-" + "4".repeat(64), nodeId: undefined };
    const replay = { startedAt: updatedAt, updatedAt, pipelineId: "shipping", changeNumber: 19, runId: "pipeline-run-" + "b".repeat(48), checkState: "FAILED" };
    let tasks: unknown[] = [ready, failed];
    const read = vi.fn(async (path: string) => {
      if (path.endsWith("/projects")) return Response.json({ scope, items: [{ id: "a", name: "Tax" }, { id: "b", name: "Orders" }] });
      if (path.endsWith("/risk-subscriptions")) return Response.json({ scope, viewerId: route.user, revision: 0, items: [] });
      if (path.endsWith("/my-work")) return Response.json({ scope, subjectId: route.user, observedAt: updatedAt,
        items: [{ projectId: "b", tasks, replays: [replay] }] });
      if (path.endsWith("/projects/b/development-tasks?id=" + failed.id)) return Response.json({}, { status: 403 });
      throw new Error(path);
    });
    vi.stubGlobal("fetch", read);
    window.history.replaceState(null, "", "/console/?service=devops");
    render(app());
    const find = (selector: string) => document.querySelector<HTMLButtonElement>(selector);
    await screen.findByText(failed.title);
    expect(screen.queryByText(ready.title)).toBeNull();
    expect(find("[data-work-kind=change]")?.textContent).toContain("重跑失败");
    fireEvent.keyDown(find("[data-work-tab=tasks]")!, { key: "Enter" });
    await screen.findByText(ready.title);
    expect(find("[data-work-kind=change]")).toBeNull();
    fireEvent.click(find("[data-action=filter-work]")!);
    fireEvent.change(document.querySelector("input[name=work-search]")!, { target: { value: "!19" } });
    expect(screen.queryByText(ready.title)).toBeNull();
    expect(read.mock.calls).toHaveLength(3);
    fireEvent.click(find("[data-work-task]")!);
    await waitFor(() => expect(find("[data-development-tasks=b] [role=alert]")).toBeTruthy());
    expect(window.location.search).toBe("?service=devops&tab=my-tasks");
    expect(JSON.stringify(window.history.state)).not.toContain(failed.title);
    expect(read.mock.calls.some(([path]) => path.endsWith("/projects/b/development-tasks?id=" + failed.id))).toBe(true);
    fireEvent.click(find("[data-development-tasks=b] [data-action=back]")!);
    await waitFor(() => expect(document.activeElement?.getAttribute("data-work-task")).toBe(failed.id));
    expect(document.querySelector<HTMLInputElement>("input[name=work-search]")?.value).toBe("!19");
    for (const invalid of [[failed, failed], [{ ...failed, nodeId: undefined }], [{ ...ready, testVersion: 1 }], [{ ...failed, instanceId: "bad" }]]) {
      tasks = invalid;
      fireEvent.click(find("[data-action=refresh-my-work]")!);
      await waitFor(() => expect(find("[data-my-work][data-inbox=changed]")).toBeTruthy());
      expect(find("[data-work-kind]")).toBeNull();
    }
  });

  it("discards the whole inbox when a later page loses its identity or permission, and never reuses an old review", async () => {
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(identity("USER", []));
    vi.mocked(controlPlaneInventory).mockResolvedValue([{ id: "devops", version: "v1.0.0", salesClosed: false }]);
    const projects = [..."abcdefghi"].map(id => ({ id, name: id }));
    const rows = projects.map(({ id }) => ({ projectId: id, replays: [],
      release: { version: 2, title: "Deploy " + id, state: "BLOCKED" } }));
    const scope = { tenantId: "company" };
    let result = "cross-user";
    const read = vi.fn(async (path: string) => {
      if (path.endsWith("/projects")) return Response.json({ scope, items: projects });
      const page = { scope, subjectId: route.user, observedAt: "2026-01-01T00:00:00Z" };
      if (path.endsWith("/my-work")) return Response.json({ ...page, items: rows.slice(0, 8), nextAfter: "h" });
      if (!path.endsWith("/my-work?after=h")) throw new Error(path);
      if (result === "denied") return new Response(null, { status: 403 });
      return Response.json({ ...page, subjectId: result === "cross-user" ? "other" : route.user, items: rows.slice(8) });
    });
    vi.stubGlobal("fetch", read);
    window.history.replaceState(null, "", "/console/?service=devops");
    render(app());
    await waitFor(() => expect(document.querySelector("[data-inbox=changed]")).toBeTruthy());
    expect(screen.queryByText("Deploy a")).toBeNull();
    result = "ready";
    const refresh = document.querySelector<HTMLButtonElement>("[data-action=refresh-my-work]")!;
    const icon = refresh.querySelector("svg");
    fireEvent.click(refresh);
    expect(refresh.disabled).toBe(true);
    expect(refresh.getAttribute("aria-busy")).toBe("true");
    fireEvent.click(refresh);
    await screen.findByText("Deploy a");
    expect(document.querySelector("[data-action=refresh-my-work] svg")).toBe(icon);
    expect(refresh.disabled).toBe(false);
    fireEvent.click(screen.getByRole("button", { name: "下一页" }));
    expect(screen.getByText("Deploy i")).toBeTruthy();
    result = "denied";
    fireEvent.click(document.querySelector("[data-action=refresh-my-work]")!);
    expect(screen.queryByText("Deploy i")).toBeNull();
    await waitFor(() => expect(document.querySelector("[data-inbox=denied]")).toBeTruthy());
    expect(document.querySelector("[data-work-kind]")).toBeNull();
    expect(document.querySelector("[data-work-project=a]")).toBeTruthy();
  });

  it("prioritizes deadlines and blockers, searches across pages and keeps the position on return", async () => {
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(identity("USER", []));
    vi.mocked(controlPlaneInventory).mockResolvedValue([{ id: "devops", version: "v1.0.0", salesClosed: false }]);
    const changes = Array.from({ length: 14 }, (_, i) => ({
      startedAt: new Date(Date.parse("2026-01-01T00:00:00Z") - i).toISOString(),
      updatedAt: "2026-01-01T00:00:00Z", pipelineId: "freight", changeNumber: 100 + i,
      runId: "pipeline-run-" + i.toString(16).padStart(48, "0"), checkState: i < 10 ? "FAILED" : "SUCCEEDED"
    }));
    const items = ["a", "b", "c", "d"].map((id, index) => ({
      projectId: id, replays: index === 0 ? changes : [],
      ...(index < 2 ? { review: { version: 3, title: "Review " + id, digest: "sha256:" + id.repeat(64),
        expiresAt: index ? "2098-01-01T00:00:00Z" : "2099-01-01T00:00:00Z" } }
        : { release: { version: 4, title: "Ship " + id, state: index === 2 ? "SUCCEEDED" : "BLOCKED" } })
    }));
    const read = vi.fn(async (path: string) => {
      if (path.endsWith("/projects")) return Response.json({ scope: { tenantId: "company" },
        items: items.map(({ projectId: id }) => ({ id, name: "Project " + id })) });
      if (path.endsWith("/risk-subscriptions")) return Response.json({ scope: { tenantId: "company" },
        viewerId: route.user, revision: 0, items: [] });
      if (path.endsWith("/my-work")) return Response.json({ scope: { tenantId: "company" }, subjectId: route.user,
        observedAt: "2026-01-01T00:00:00Z", items });
      if (path.endsWith("/pipelines")) return Response.json({ scope: { tenantId: "company" }, items: [] });
      if (path.includes("/changes?")) return Response.json({ scope: { tenantId: "company" }, projectId: "a", items: [] });
      throw new Error(path);
    });
    vi.stubGlobal("fetch", read);
    window.history.replaceState(null, "", "/console/?service=devops");
    render(app());
    await screen.findByText("Review b");
    const rows = () => [...document.querySelectorAll<HTMLButtonElement>("[data-work-kind]")];
    expect(rows()).toHaveLength(6);
    expect(rows()[0]?.textContent).toContain("Review b");
    expect(document.querySelector("[name=work-search]")).toBeNull();
    const toggle = document.querySelector<HTMLButtonElement>("[data-action=filter-work]")!;
    fireEvent.click(toggle);
    const query = screen.getByRole("searchbox") as HTMLInputElement;
    expect(document.activeElement).toBe(query);
    fireEvent.change(query, { target: { value: "Review b" } });
    fireEvent.mouseLeave(query);
    fireEvent.blur(query);
    expect(rows()).toHaveLength(1);
    const filter = screen.getByRole("button", { name: "筛选" });
    fireEvent.keyDown(filter, { key: "Enter" });
    fireEvent.click(screen.getByRole("menuitemradio", { name: "我的审批" }));
    expect(query.value).toBe("Review b");
    fireEvent.click(screen.getByRole("button", { name: "清空搜索" }));
    expect(query.value).toBe("");
    expect(document.activeElement).toBe(query);
    expect(rows()).toHaveLength(2);
    fireEvent.change(query, { target: { value: "Review" } });
    fireEvent.click(screen.getByRole("button", { name: "收起搜索" }));
    expect(screen.queryByRole("searchbox")).toBeNull();
    expect(toggle.getAttribute("aria-expanded")).toBe("false");
    expect(document.activeElement).toBe(toggle);
    expect(rows()).toHaveLength(2);
    fireEvent.keyDown(filter, { key: "Enter" });
    fireEvent.click(screen.getByRole("menuitemradio", { name: "全部待办" }));
    expect(rows()).toHaveLength(6);
    fireEvent.keyDown(document.querySelector("[data-work-tab=releases]")!, { key: "Enter" });
    expect(rows()[0]?.textContent).toContain("Ship d");
    fireEvent.keyDown(screen.getByRole("button", { name: "筛选" }), { key: "Enter" });
    fireEvent.click(screen.getByRole("menuitemradio", { name: "已完成" }));
    expect(rows()).toHaveLength(1);
    expect(rows()[0]?.textContent).toContain("Ship c");
    fireEvent.keyDown(document.querySelector("[data-work-tab=changes]")!, { key: "Enter" });
    expect(rows()).toHaveLength(6);
    fireEvent.click(document.querySelector("[data-action=filter-work]")!);
    fireEvent.change(screen.getByRole("searchbox"), { target: { value: "#113" } });
    expect(rows()).toHaveLength(1);
    expect(rows()[0]?.textContent).toContain("MR #113");
    fireEvent.keyDown(screen.getByRole("searchbox"), { key: "Escape", isComposing: true });
    expect(rows()).toHaveLength(1);
    fireEvent.keyDown(screen.getByRole("searchbox"), { key: "Escape" });
    expect((screen.getByRole("searchbox") as HTMLInputElement).value).toBe("");
    fireEvent.keyDown(screen.getByRole("searchbox"), { key: "Escape" });
    expect(screen.queryByRole("searchbox")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "下一页" }));
    expect(rows()[0]?.textContent).toContain("MR #106");
    fireEvent.click(toggle);
    expect(rows()[0]?.textContent).toContain("MR #106");
    fireEvent.click(toggle);
    expect(rows()[0]?.textContent).toContain("MR #106");
    await waitFor(() => expect(read.mock.calls.map(([path]) => path.split("/").pop()).sort())
      .toEqual(["my-work", "projects", "risk-subscriptions"]));
    fireEvent.click(rows()[0]!);
    await waitFor(() => expect(read.mock.calls.some(([path]) => path.includes("q=" + changes[6]!.runId))).toBe(true));
    await screen.findByText("全部变更");
    expect(document.querySelector("select[name=project],input[name=flow-search],[data-run-id]")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "返回我的工作" }));
    await screen.findByText("MR #106");
    expect(rows()[0]).toBe(document.activeElement);
    expect(screen.queryByText("Review b")).toBeNull();
    fireEvent.click(document.querySelector("[data-action=filter-work]")!);
    fireEvent.change(screen.getByRole("searchbox"), { target: { value: "#106" } });
    fireEvent.click(document.querySelector("[data-action=refresh-my-work]")!);
    expect(rows()).toHaveLength(0);
    expect(screen.queryByText("没有符合当前条件的记录")).toBeNull();
    expect(document.querySelector('[data-work-tab=changes][aria-selected=true]:disabled')).toBeTruthy();
    expect(document.querySelector('[data-search-toggle=work-search]:disabled')).toBeTruthy();
    expect(document.querySelector('[data-filter-toggle=work-changes]:disabled')).toBeTruthy();
    await screen.findByText("MR #106");
    expect((screen.getByRole("searchbox") as HTMLInputElement).value).toBe("#106");
    expect(document.querySelector('[data-filter-toggle=work-changes]:enabled')).toBeTruthy();
  });

  it("hands the product shell back to the portal without rendering a third menu while the router waits", async () => {
    const { ConsoleRouteLayout } = await import("./ConsoleRouteLayout");
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(identity("USER", []));
    vi.mocked(controlPlaneInventory).mockResolvedValue([{ id: "devops", version: "v1.0.0", salesClosed: false }]);
    vi.spyOn(httpControlPlaneRepository, "listServiceDefinitions").mockRejectedValue(new HttpProblem(403, "denied"));
    const scope = { tenantId: "company" };
    vi.stubGlobal("fetch", vi.fn(async (path: string) => {
      if (path.endsWith("/projects")) return Response.json({ scope, items: [{ id: "orders", name: "Orders" }] });
      if (path.endsWith("/my-work")) return Response.json({ scope, subjectId: route.user, observedAt: "2026-01-01T00:00:00Z", items: [] });
      throw new Error(path);
    }));
    window.history.replaceState(null, "", "/console/devops/");
    let release!: () => void;
    const waiting = new Promise<void>(resolve => { release = resolve; });
    function Router() {
      const [next, setNext] = useState<string>();
      useEffect(() => { vi.spyOn(window.history, "pushState").mockImplementationOnce((_state, _unused, url) => setNext(String(url))); }, []);
      if (next && window.location.pathname !== next) throw waiting;
      return <ConsoleRouteLayout>{null}</ConsoleRouteLayout>;
    }
    render(<LocaleProvider><Suspense><Router /></Suspense></LocaleProvider>);
    const back = await screen.findByRole("link", { name: "返回控制台" });
    await waitFor(() => expect(document.querySelector('[data-inbox="ready"]')).toBeTruthy());
    const rows = menu().getByRole("navigation").querySelectorAll("a,button");
    const heading = screen.getByRole("heading", { level: 1 });
    fireEvent.click(back);
    await waitFor(() => expect(window.history.pushState).toHaveBeenCalledWith(null, "", "/console/"));
    expect(route.push).not.toHaveBeenCalled();
    expect(back.getAttribute("aria-busy")).toBe("true");
    const pendingRows = menu().getByRole("navigation").querySelectorAll("a,button");
    expect(pendingRows).toHaveLength(rows.length);
    rows.forEach((row, index) => expect(pendingRows[index]).toBe(row));
    expect(heading.textContent).toBe("我的工作");
    expect(heading.isConnected).toBe(true);
    expect(document.querySelector("main [data-page-scroll]")?.closest("[inert]")).toBeTruthy();
    await act(async () => { window.history.replaceState(null, "", "/console/"); release(); });
    await screen.findByRole("heading", { level: 1, name: "我的工作台" });
    expect(menu().queryByRole("link", { name: "返回控制台" })).toBeNull();
    expect(menu().getByRole("link", { name: "DevOps" })).toBeTruthy();
  });

  it("keeps DevOps navigation in place while the new view verifies project and pipeline access", async () => {
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(identity("USER", []));
    vi.mocked(controlPlaneInventory).mockResolvedValue([{ id: "devops", version: "v1.0.0", salesClosed: false }]);
    const scope = { tenantId: "company" };
    const projects = () => Response.json({ scope, items: [{ id: "orders", name: "Orders" }, { id: "sales", name: "Sales" }] });
    let resolveProjects!: (value: Response) => void;
    let resolvePipelines!: (value: Response) => void;
    const read = vi.fn(async (path: string) => {
      if (path.endsWith("/projects")) return new Promise<Response>(resolve => { resolveProjects = resolve; });
      if (path.endsWith("/pipelines")) return new Promise<Response>(resolve => { resolvePipelines = resolve; });
      if (path.endsWith("/source-connections")) return Response.json({ scope, items: [] });
      throw new Error(path);
    });
    vi.stubGlobal("fetch", read);
    window.history.replaceState(null, "", "/console/?service=devops");
    const page = render(app());
    await waitFor(() => expect(resolveProjects).toBeTypeOf("function"));
    const sidebar = within(screen.getByRole("navigation", { name: "DevOps 导航" }));
    const heading = screen.getByRole("heading", { name: "我的工作", level: 1 });
    expect(document.querySelector('[data-workspace-loading="overview"]')).toBeTruthy();
    expect(document.querySelector("[data-my-work], select[name=project]")).toBeNull();
    expect(heading.closest("header")?.hasAttribute("data-module-heading")).toBe(true);
    const controls = () => sidebar.getAllByRole("button").filter(button => button.parentElement?.hasAttribute("data-section"));
    const initial = controls();
    const expand = (label: string) => fireEvent.click(sidebar.getByRole("button", { name: label }));
    const compose = () => sidebar.getByRole<HTMLButtonElement>("button", { name: "流程库" });
    expand("研发流程");
    expect(compose().disabled).toBe(true);
    expand("代码仓库");
    const repositories = sidebar.getByRole<HTMLButtonElement>("button", { name: "项目仓库" });
    expect(repositories.disabled).toBe(true);
    await act(async () => resolveProjects(projects()));
    expect(repositories.disabled).toBe(false);
    expect(screen.getByRole("heading", { name: "我的工作", level: 1 })).toBe(heading);
    fireEvent.click(repositories);
    expect(repositories.getAttribute("aria-current")).toBe("page");
    expect(screen.getByRole("heading", { name: /选择项目 · 项目仓库/ })).toBeTruthy();
    expect(read.mock.calls.some(([path]) => path.endsWith("/pipelines") || path.endsWith("/source-connections"))).toBe(false);
    expand("研发流程");
    expect(compose().disabled).toBe(false);
    fireEvent.click(compose());
    await waitFor(() => expect(resolvePipelines).toBeTypeOf("function"));
    expect(compose().getAttribute("aria-current")).toBe("page");
    expect(compose().disabled).toBe(false);
    expect(repositories.disabled).toBe(false);
    await act(async () => resolvePipelines(Response.json({ scope, items: [] })));
    expect(compose().disabled).toBe(false);
    expand("流水线");
    expand("全部流水线");
    expect(window.location.search).toBe("?service=devops&view=pipelines");
    expect(sidebar.getByRole("button", { name: "我的工作" }).hasAttribute("aria-current")).toBe(false);
    page.rerender(app());
    await waitFor(() => expect(read.mock.calls.filter(([url]) => url.endsWith("/projects"))).toHaveLength(2));
    expect(controls().every((control, index) => control === initial[index])).toBe(true);
    expect(controls()).toHaveLength(initial.length);
    expect(sidebar.getByRole("button", { name: "全部流水线" }).getAttribute("aria-current")).toBe("page");
    // The previous directory supplies read-only labels while the pipeline
    // list revalidates. Never tear that preview down for a second skeleton.
    expect(document.querySelector('[data-project-directory="loading"] select[name=project]:disabled')).toBeTruthy();
    expect(document.querySelector('[data-workspace-loading="overview"]')).toBeNull();
    expand("代码仓库");
    const pending = sidebar.getByRole<HTMLButtonElement>("button", { name: "项目仓库" });
    expect(pending.disabled).toBe(true);
    fireEvent.click(pending);
    expect(read.mock.calls.some(([url]) => url.endsWith("/repository-bindings"))).toBe(false);
    await act(async () => resolveProjects(new Response(null, { status: 403 })));
    expect(document.querySelector("[data-workspace-loading]")).toBeNull();
    expect(sidebar.queryByRole("button", { name: "代码仓库" })).toBeNull();
    expect(screen.queryByText("Sales")).toBeNull();
    window.history.pushState(null, "", "/console/?service=devops&view=environments");
    page.rerender(app());
    await waitFor(() => expect(read.mock.calls.filter(([url]) => url.endsWith("/projects"))).toHaveLength(3));
    expect(sidebar.queryByRole("button", { name: "代码仓库" })).toBeNull();
    await act(async () => resolveProjects(projects()));
    await waitFor(() => expect(sidebar.getByRole("button", { name: "代码仓库" })).toBeTruthy());
    expand("代码仓库");
    expect(sidebar.getByRole<HTMLButtonElement>("button", { name: "项目仓库" }).disabled).toBe(false);
  });

  it("withdraws the pending DevOps menu when the product check denies access", async () => {
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(identity("USER", []));
    vi.mocked(controlPlaneInventory).mockResolvedValueOnce([{ id: "devops", version: "v1.0.0", salesClosed: false }])
      .mockResolvedValue("denied");
    window.history.replaceState(null, "", "/console/?service=devops");
    render(app());
    const nav = within(await screen.findByRole("navigation", { name: "DevOps" }));
    expect(nav.getByRole("link", { name: "返回控制台" })).toBeTruthy();
    expect(nav.queryByRole("button")).toBeNull();
  });

  it("restores a shared project tab only after authorization and never borrows another session's project", async () => {
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(identity("USER", []));
    vi.mocked(controlPlaneInventory).mockResolvedValue([{ id: "devops", version: "v1.0.0", salesClosed: false }]);
    const scope = { tenantId: "company" };
    const read = vi.fn(async (path: string) => {
      if (path.endsWith("/projects")) return Response.json({ scope, items: [
        { id: "orders", name: "Orders" }, { id: "sales", name: "Sales" }
      ] });
      if (path.endsWith("/pipelines")) return Response.json({ scope, items: [] });
      if (path.endsWith("/projects/sales/workspace")) return Response.json({
        scope, projectId: "sales", viewerId: route.user, actions: ["devops.requirement.read"]
      });
      if (path.endsWith("/projects/sales/requirements")) return Response.json({ scope, projectId: "sales", items: [] });
      throw new Error(path);
    });
    vi.stubGlobal("fetch", read);
    const address = "/console/?service=devops&tab=requirements";
    window.history.replaceState(null, "", address);
    const page = render(<StrictMode>{app()}</StrictMode>);
    const sales = await screen.findByRole("button", { name: "进入项目 Sales" });
    expect(read.mock.calls.filter(([url]) => url.endsWith("/projects"))).toHaveLength(1);
    expect(read.mock.calls.some(([url]) => url.includes("/projects/"))).toBe(false);
    fireEvent.click(sales);
    const reads = () => read.mock.calls.map(([url]) => url.split("/projects/")[1]).filter(Boolean).sort();
    await waitFor(() => expect(reads()).toEqual(["sales/requirements", "sales/workspace"]));
    expect(window.location.pathname + window.location.search).toBe(address);
    page.unmount();
    route.id = "another";
    render(app());
    await screen.findByRole("button", { name: "进入项目 Sales" });
    expect(reads()).toEqual(["sales/requirements", "sales/workspace"]);
    expect(read.mock.calls.filter(([url]) => url.endsWith("/projects"))).toHaveLength(2);
    expect(read.mock.calls.some(([url]) => url.endsWith("/pipelines") || url.endsWith("/source-connections"))).toBe(false);
    expect(document.querySelector("[data-project-list] [data-shape=number]")).toBeNull();
  });

  it("keeps a visible project navigable when the optional pipeline directory is denied", async () => {
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(identity("USER", []));
    vi.mocked(controlPlaneInventory).mockResolvedValue([{ id: "devops", version: "v1.0.0", salesClosed: false }]);
    const scope = { tenantId: "company" };
    const read = vi.fn(async (path: string) => {
      if (path.endsWith("/projects")) return Response.json({ scope, items: [{ id: "sales", name: "Sales" }] });
      if (path.endsWith("/pipelines")) return new Response(null, { status: 403 });
      if (path.endsWith("/projects/sales/workspace")) return Response.json({ scope, projectId: "sales", viewerId: route.user, actions: [] });
      throw new Error(path);
    });
    vi.stubGlobal("fetch", read);
    window.history.replaceState(null, "", "/console/?service=devops&tab=projects");
    render(app());
    expect((await screen.findByText("无查看权限")).closest("[data-project-id]")?.getAttribute("data-project-id")).toBe("sales");
    expect(document.querySelector("[data-retry-directory=pipelines]")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "进入项目 Sales" }));
    await screen.findByRole("button", { name: "我的项目权限" });
    expect(document.querySelector("[data-action=delivery-workspace]")).toBeNull();
    expect(read.mock.calls.some(([path]) => path.endsWith("/source-connections"))).toBe(false);
  });

  it("keeps only DevOps in the product sidebar and changes project pages without changing the selected project", async () => {
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(identity("USER", []));
    vi.mocked(controlPlaneInventory).mockResolvedValue([{ id: "devops", version: "v1.0.0", salesClosed: false }]);
    const read = vi.fn(async (path: string) => {
      const scope = { tenantId: "company" };
      if (path.endsWith("/projects")) return Response.json({ scope, items: [
        { id: "empty", name: "Empty" }, { id: "orders", name: "Orders" }, { id: "sales", name: "Sales" }
      ] });
      if (path.endsWith("/source-connections")) return Response.json({ scope, items: [] });
      if (path.endsWith("/pipelines")) return Response.json({ scope, items: [
        { id: "dispatch", name: "Dispatch", projectId: "sales" }, { id: "pack", name: "Packing", projectId: "orders" }
      ] });
      if (path.endsWith("/projects/sales/workspace"))
        return Response.json({ scope, projectId: "sales", viewerId: route.user, actions: [] });
      if (path.endsWith("/projects/sales/requirements") || path.endsWith("/projects/sales/repository-bindings"))
        return Response.json({ scope, projectId: "sales", items: [] });
      if (path.endsWith("/projects/sales/release-review"))
        return Response.json({ projectId: "sales", version: 0, mode: "PREVIEW", status: "NONE" });
      throw new Error(path);
    });
    vi.stubGlobal("fetch", read);
    window.history.replaceState(null, "", "/console/?service=devops");
    const page = render(app());
    const sidebar = within(await screen.findByRole("navigation", { name: "DevOps 导航" }));
    await screen.findByRole("heading", { name: "待我处理" });
    expect(document.querySelector("select[name=project],select[name=pipeline],[data-pipeline-shortcut]")).toBeNull();
    expect(screen.queryByText("创建流水线")).toBeNull();
    expect(screen.queryByText("当前没有待处理的事项")).toBeNull();
    expect(sidebar.getByRole("link", { name: "返回控制台" }).getAttribute("href")).toBe("/console/");
    expect(sidebar.queryByText(/访问管理|我的权限|个人安全|产品目录/)).toBeNull();
    expect(sidebar.getByRole("button", { name: "工作台" }).getAttribute("aria-current")).toBe("page");
    expect(sidebar.queryByText("我的审批")).toBeNull();
    expect(screen.getByRole("button", { name: "我的审批" })).toBeTruthy();
    expect(document.querySelectorAll("[data-section=requirements]")).toHaveLength(1);
    fireEvent.click(sidebar.getByRole("button", { name: "项目管理" }));
    fireEvent.click(sidebar.getByRole("button", { name: "项目列表" }));
    expect(window.location.search).toBe("?service=devops&tab=projects");
    page.rerender(app());
    expect(document.querySelectorAll("[data-project-id]")).toHaveLength(3);
    expect(screen.queryByRole("searchbox")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "搜索项目名称或 ID" }));
    const projectSearch = screen.getByRole("searchbox");
    expect(document.activeElement).toBe(projectSearch);
    fireEvent.change(projectSearch, { target: { value: "no-match" } });
    expect(screen.queryByLabelText("每页条数")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "重置查询" }));
    expect(document.activeElement).toBe(projectSearch);
    expect(screen.getByLabelText("每页条数")).toBeTruthy();
    fireEvent.change(projectSearch, { target: { value: "sale" } });
    expect(document.querySelectorAll("[data-project-id]")).toHaveLength(1);
    await waitFor(() => expect(document.querySelector('[data-directory="pipelines"][data-state="ready"]')).toBeTruthy());
    const calls = read.mock.calls.length;
    const filter = screen.getByRole("button", { name: "筛选" });
    fireEvent.keyDown(filter, { key: "Enter" });
    fireEvent.click(screen.getByRole("menuitemradio", { name: "无流水线" }));
    expect(document.querySelectorAll("[data-project-id]")).toHaveLength(0);
    fireEvent.keyDown(filter, { key: "Enter" });
    fireEvent.click(screen.getByRole("menuitemradio", { name: "有流水线" }));
    expect((projectSearch as HTMLInputElement).value).toBe("sale");
    expect(document.querySelectorAll("[data-project-id]")).toHaveLength(1);
    expect(read.mock.calls).toHaveLength(calls);
    fireEvent.click(screen.getByRole("button", { name: "进入项目 Sales" }));
    await waitFor(() => expect(document.querySelector('[data-project-page="project-desk"]')).toBeTruthy());
    expect(window.location.search).toBe("?service=devops&tab=project-desk");
    expect(screen.getByRole("button", { name: "返回项目管理" })).toBeTruthy();
    expect(document.querySelector("select[name=pipeline]")).toBeNull();
    fireEvent.click(await screen.findByRole("button", { name: "交付工作台" }));
    expect(document.querySelector<HTMLSelectElement>("select[name=project]")?.value).toBe("sales");
    expect(Array.from(document.querySelectorAll<HTMLOptionElement>('select[name=pipeline] option'), option => option.value))
      .toEqual(["", "dispatch"]);
    expect(read.mock.calls.filter(([path]) => path.includes("/projects/")).map(([path]) => path.split("/").pop())).toEqual(["workspace"]);
    expect(screen.getByRole("button", { name: "返回项目概览" })).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "我的审批" }));
    await waitFor(() => expect(document.querySelector("[data-review-status=NONE]")).toBeTruthy());
    expect(read.mock.calls.filter(([path]) => path.endsWith("/projects/sales/release-review"))).toHaveLength(1);
    fireEvent.click(document.querySelector("[data-review-status] [data-action=back]")!);
    expect(document.activeElement).toBe(screen.getByRole("button", { name: "我的审批" }));
    fireEvent.click(sidebar.getByRole("button", { name: "需求管理" }));
    fireEvent.click(sidebar.getByRole("button", { name: "全部需求" }));
    await waitFor(() => expect(read.mock.calls.some(([path]) => path.endsWith("/projects/sales/requirements"))).toBe(true));
    expect(document.querySelector("[data-current-module]")?.getAttribute("data-current-module")).toBe("requirements");
    const previous = window.history.state;
    const previousURL = window.location.href;
    expect(window.location.search).toBe("?service=devops&tab=requirements");
    fireEvent.click(sidebar.getByRole("button", { name: "代码仓库" }));
    fireEvent.click(sidebar.getByRole("button", { name: "项目仓库" }));
    await waitFor(() => expect(read.mock.calls.some(([path]) => path.endsWith("/projects/sales/repository-bindings"))).toBe(true));
    expect(sidebar.getByRole("button", { name: "项目仓库" }).getAttribute("aria-current")).toBe("page");
    expect(window.location.search).toBe("?service=devops&tab=project-repositories");
    window.history.replaceState(previous, "", previousURL);
    fireEvent(window, new PopStateEvent("popstate", { state: previous }));
    page.rerender(app());
    await waitFor(() => expect(read.mock.calls.filter(([path]) => path.endsWith("/sales/requirements"))).toHaveLength(2));
    expect(sidebar.getByRole("button", { name: "全部需求" }).getAttribute("aria-current")).toBe("page");
    expect(read.mock.calls.filter(([path]) => path.endsWith("/projects"))).toHaveLength(1);
    fireEvent.click(sidebar.getByRole("button", { name: "我的工作" }));
    fireEvent.click(sidebar.getByRole("button", { name: "工作台" }));
    expect(window.location.search).toBe("?service=devops");
    expect(document.querySelector("select[name=project]")).toBeNull();
    expect(document.querySelector("[data-recent=project-repositories]")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "我的审批" }));
    expect(screen.getByRole("heading", { name: /选择项目 · 我的审批/ })).toBeTruthy();
    expect(read.mock.calls.filter(([path]) => path.endsWith("/release-review"))).toHaveLength(1);
    fireEvent.click(document.querySelector("[data-page-header] [data-refresh]")!);
    expect(document.querySelector("[data-filter-toggle=project-pipelines]:disabled")).toBeTruthy();
    expect(document.querySelector("[data-enter-project]")).toBeNull();
    await waitFor(() => expect(document.querySelector("[data-filter-toggle=project-pipelines]:enabled")).toBeTruthy());
    fireEvent.click(screen.getByRole("button", { name: "返回我的工作" }));
    expect(document.querySelector("[data-my-work]")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: /打开账号菜单/ }));
    expect(screen.getByRole("menuitem", { name: /我的权限/ }).getAttribute("href")).toBe("/console/?view=grants");
    expect(screen.getByRole("menuitem", { name: /个人安全/ })).toBeTruthy();
    expect(screen.queryByRole("menuitem", { name: /账号与权限/ })).toBeNull();
    route.id = "two";
    vi.mocked(controlPlaneInventory).mockResolvedValue("denied");
    page.rerender(app());
    await screen.findByText("当前身份无法访问此页面");
    expect(document.querySelector("[data-action=requirements]")).toBeNull();
    expect(document.querySelector("[data-my-work],[data-recent]")).toBeNull();
    expect(menu().queryByText("返回控制台")).toBeNull();
  });

  it("gives a user only personal tools and installed products, and discards them on session change", async () => {
    vi.spyOn(httpAccountRepository, "currentIdentity").mockResolvedValue(identity("USER", []));
    vi.mocked(controlPlaneInventory).mockResolvedValueOnce([{ id: "devops", version: "v1.0.0", salesClosed: false }]);
    const page = render(app());
    await screen.findByRole("heading", { name: "我的账号", level: 2 });
    expect(await menu().findByText("DevOps")).toBeTruthy();
    expect(menu().getByText("我的账号")).toBeTruthy();
    expect(menu().getByText("产品与服务")).toBeTruthy();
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
    expect(menu().queryByText("产品与服务")).toBeNull();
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
