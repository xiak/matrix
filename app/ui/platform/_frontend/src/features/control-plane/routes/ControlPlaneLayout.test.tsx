import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { LocaleProvider } from "@/i18n/LocaleProvider";
import type { NotificationSubscription, SubscriptionCenter } from "@/features/auth/domain/notifications";
import type { AccountIdentity, ActionCapability, IamAction } from "@/features/auth/domain/accounts";
import { httpAccountRepository, httpFederationRepository, personalNotifications } from "@/features/auth/repositories/httpIamRepository";
import * as enterprises from "@/features/enterprise/repositories/httpEnterprise";
import { HttpProblem } from "@/infrastructure/http/jsonRequest";
import { httpAuditRepository, queryPlatformAudit } from "@/features/audit/repositories/httpAuditRepository";
import { httpControlPlaneRepository } from "../repositories/httpControlPlaneRepository";
import { controlPlaneInventory } from "../repositories/installedProducts";
import ControlPlaneLayout from "./ControlPlaneLayout";

const route = vi.hoisted(() => ({ user: "admin", id: "one", restoringRole: false, exit: vi.fn(), expire: vi.fn(), take: vi.fn() }));
vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
  usePathname: () => window.location.pathname,
  useSearchParams: () => new URLSearchParams(window.location.search)
}));
vi.mock("@/features/auth/application/SessionProvider", () => ({
  useSessionCredential: () => route.id,
  useSession: () => ({
    current: { session: { id: route.id, organizationId: "company", principalId: route.user }, loginName: route.user },
    phase: "authenticated", sessionRevision: route.id, logout: route.exit, takeRestoredIdentity: route.take,
    expire: route.expire, isCurrentSession: (id: string, revision: string) => route.id === id && route.id === revision
  })
}));
vi.mock("@/features/auth/application/RoleSessionProvider", () => ({
  useRoleSession: () => ({ mode: route.restoringRole ? "BLOCKED" : "USER", supported: false }),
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
afterEach(() => { cleanup(); vi.restoreAllMocks(); vi.clearAllMocks(); vi.unstubAllGlobals(); });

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
      await screen.findByRole("button", { name: "打开产品与服务" });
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
    expect(panel.getByRole("button", { name: /已加入用户组.*已读/ }).getAttribute("aria-disabled")).toBe("true");
    fireEvent.keyDown(document.body, { key: "Escape" });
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

  it("paginates unread messages and updates both the list and the bell on an explicit single read", async () => {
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
    const message = await screen.findByRole("button", { name: /已加入用户组.*标为已读/ });
    expect(list).toHaveBeenCalledWith("one", expect.anything(), { status: "UNREAD" }, 10, "cursor1");
    fireEvent.click(message);
    expect(await screen.findByText("暂无未读消息")).toBeTruthy();
    expect(read).toHaveBeenCalledExactlyOnceWith("one", { id: joined.id }, expect.anything());
    expect(screen.getByRole("button", { name: "打开消息中心，0 条未读消息" }).hasAttribute("data-unread")).toBe(false);
    expect(screen.queryByText("第 2 页")).toBeNull();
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
