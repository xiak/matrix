import { renderConsole, navigation, snapshot } from "./consoleShellFixture";
import { act, fireEvent, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import type { AccountRepository } from "@/features/auth/repositories/iamRepository";
import { previewAccountRepository, previewCredential, previewIamRepository } from "@/features/auth/repositories/previewIamRepository";
import type { ServiceInstallation } from "../domain/resources";
import { previewExperienceSnapshot } from "../repositories/previewExperienceSnapshot";

describe("ConsolePageNavigation", () => {
  it("owns account-setting navigation in the IAM sidebar and renders only the selected responsibility", async () => {
    const { user, commitRoute } = await renderConsole({
      section: "access",
      view: "settings",
      experience: previewExperienceSnapshot,
      accountRepository: previewAccountRepository,
      iamRepository: previewIamRepository
    });

    const branch = screen.getByRole("button", { name: "用户设置" });
    expect(branch.getAttribute("aria-expanded")).toBe("true");
    let sections = screen.getByRole("navigation", { name: "账号设置分区" });
    expect(within(sections).getAllByRole("link").map((link) => link.textContent)).toEqual(["登录与账号", "本人安全", "账号安全策略"]);
    expect(within(sections).getByRole("link", { name: "本人安全" }).getAttribute("aria-current")).toBe("page");
    expect(await screen.findByRole("heading", { name: "本人安全" })).toBeTruthy();
    expect(screen.queryByRole("heading", { name: "主账号别名" })).toBeNull();

    await user.click(branch);
    expect(branch.getAttribute("aria-expanded")).toBe("false");
    expect(screen.queryByRole("navigation", { name: "账号设置分区" })).toBeNull();
    await user.click(branch);
    sections = screen.getByRole("navigation", { name: "账号设置分区" });

    act(() => commitRoute("/console/access/settings/?section=account-security"));
    await waitFor(() => expect(within(sections).getByRole("link", { name: "账号安全策略" }).getAttribute("aria-current")).toBe("page"));
    expect(await screen.findByRole("heading", { name: "账号安全策略" })).toBeTruthy();
    expect(screen.queryByRole("heading", { name: "本人安全" })).toBeNull();

    act(() => commitRoute("/console/access/settings/?section=sign-in"));
    await waitFor(() => expect(within(sections).getByRole("link", { name: "登录与账号" }).getAttribute("aria-current")).toBe("page"));
    expect(await screen.findByRole("heading", { name: "主账号别名" })).toBeTruthy();
    expect(screen.queryByRole("heading", { name: "账号安全策略" })).toBeNull();
  });

  it("opens each IAM summary with precisely the users counted, including password changes among enabled users", async () => {
    const sample = await previewAccountRepository.listUsers(previewCredential);
    const items = sample.items.slice(0, 3).map((entry, index) => ({
      ...entry, user: { ...entry.user, status: index === 2 ? "DISABLED" as const : "ACTIVE" as const, mustChangePassword: index === 0 },
      policyAttachments: index === 0 ? [] : entry.policyAttachments
    }));
    expect(items).toHaveLength(3);
    const repository = { ...previewAccountRepository, workspace: undefined, listUsers: vi.fn().mockResolvedValue({ items, nextAfter: null }) };
    const { user, commitRoute } = await renderConsole({ section: "access", accountRepository: repository, iamRepository: previewIamRepository });
    navigation.push.mockImplementation(commitRoute);
    for (const [query, expected] of [
      ["state=all", items], ["state=enabled", items.slice(0, 2)], ["state=passwordChangeRequired", items.slice(0, 1)],
      ["association=no-direct", items.filter((entry) => !entry.policyAttachments.length)]
    ] as const) {
      const href = "/console/access/users/?" + query;
      await waitFor(() => expect(document.querySelector(`a[href="${href}"]`)).toBeTruthy());
      const link = document.querySelector<HTMLAnchorElement>(`a[href="${href}"]`)!;
      expect(link.querySelector("strong")?.textContent).toBe(String(expected.length));
      await user.click(link);
      const table = await screen.findByRole("table", { name: "租户用户列表" });
      expect(within(table).getAllByRole("row")).toHaveLength(expected.length + 1);
      for (const entry of expected) expect(within(table).getByText(entry.user.loginName, { exact: true })).toBeTruthy();
      act(() => commitRoute("/console/access/"));
    }
  });

  it("takes ready and in-progress totals to different installation records", async () => {
    const makeInstallation = (id: string, phase: "READY" | "PROVISIONING"): ServiceInstallation => ({
      id, name: id, offeringId: "postgresql-18", engineVersion: "18", quotaEntitlementId: "quota-primary", regionId: "local-primary",
      phase, operation: { id: "op-" + id, kind: "PROVISION", phase, safeFailureCode: null, observedAt: "2026-11-02T08:00:00Z" },
      endpoint: null, credentialReference: null, resourceVersion: 1, createdAt: "2026-11-02T08:00:00Z"
    });
    const load = vi.fn().mockResolvedValue({ ...snapshot, installations: [makeInstallation("db-online", "READY"), makeInstallation("db-starting", "PROVISIONING")] });
    const { user, commitRoute } = await renderConsole({ load });
    navigation.push.mockImplementation(commitRoute);
    for (const [scope, name] of [["ready", "db-online"], ["processing", "db-starting"]] as const) {
      const href = "/console/installations/?scope=" + scope;
      await waitFor(() => expect(document.querySelector(`a[href="${href}"]`)).toBeTruthy());
      await user.click(document.querySelector<HTMLAnchorElement>(`a[href="${href}"]`)!);
      const row = (await screen.findByText(name, { exact: true })).closest("tr")!;
      expect(row.closest("tbody")?.rows).toHaveLength(1);
      expect(screen.getByRole("button", { name: /移除筛选/ })).toBeTruthy();
      act(() => commitRoute("/console/"));
    }
  });

  it.each([
    { section: "applications", table: "当前身份可见的应用目录" },
    { section: "installations", table: "服务实例列表" },
    { section: "devops", table: "流水线运行列表" }
  ] as const)("keeps $section data readable as labelled records on compact tables", async ({ section, table }) => {
    const installation = {
      id: "pg-test", name: "订单主库", offeringId: "postgresql-18", engineVersion: "18",
      quotaEntitlementId: "quota-primary", regionId: "local-primary", phase: "READY" as const,
      endpoint: "pg-test.service.local:5432", credentialReference: null,
      resourceVersion: 1,
      operation: { id: "operation-test", kind: "PROVISION" as const, phase: "READY" as const, safeFailureCode: null, observedAt: "2026-08-26T12:00:00Z" },
      createdAt: "2026-08-26T12:00:00Z"
    };
    await renderConsole({
      section,
      experience: previewExperienceSnapshot,
      load: vi.fn().mockResolvedValue({ ...snapshot, installations: [installation] })
    });
    const dataTable = await screen.findByRole("table", { name: table });
    expect(dataTable.getAttribute("data-mobile-layout")).toBe("grid");
    expect(dataTable.querySelector("tbody td[data-label]")).not.toBeNull();
    const header = within(dataTable).getAllByRole("columnheader");
    expect(dataTable.querySelectorAll("thead")).toHaveLength(1);
    const records = dataTable.querySelectorAll("tbody tr");
    expect(records.length).toBeGreaterThan(0);
    for (const row of records) expect(row.querySelectorAll("td")).toHaveLength(header.length);
  });

  it("shows product permission onboarding only in the isolated preview navigation", async () => {
    await renderConsole({
      accountRepository: previewAccountRepository,
      experience: previewExperienceSnapshot,
      iamRepository: previewIamRepository,
      section: "access",
      view: "users"
    });
    const menu = await screen.findByRole("navigation", { name: "控制台导航" });
    expect(within(menu).getByRole("link", { name: "产品权限接入" }).getAttribute("href")).toBe("/console/access/authorization-profiles/");
  });

  it("keeps product permission onboarding out of LIVE navigation", async () => {
    const liveRepository: AccountRepository = { ...previewAccountRepository, workspace: undefined };
    await renderConsole({
      accountRepository: liveRepository,
      iamRepository: previewIamRepository,
      section: "access",
      view: "users"
    });
    const menu = await screen.findByRole("navigation", { name: "控制台导航" });
    expect(within(menu).queryByRole("link", { name: "产品权限接入" })).toBeNull();
  });

  it("rechecks LIVE IAM permissions in the existing Session without reloading the page or logging in again", async () => {
    const currentIdentity = vi.fn(previewAccountRepository.currentIdentity);
    const login = vi.fn(previewIamRepository.login);
    const liveRepository: AccountRepository = { ...previewAccountRepository, workspace: undefined, currentIdentity };
    const { user } = await renderConsole({
      accountRepository: liveRepository,
      iamRepository: { ...previewIamRepository, login },
      section: "access",
      view: "users"
    });
    await screen.findByRole("table", { name: "租户用户列表" });
    expect(currentIdentity).toHaveBeenCalledTimes(1);
    expect(login).toHaveBeenCalledTimes(1);

    await user.click(await screen.findByRole("button", { name: "重新检查权限" }));

    await waitFor(() => expect(currentIdentity).toHaveBeenCalledTimes(2));
    expect(login).toHaveBeenCalledTimes(1);
    expect(screen.getByRole("table", { name: "租户用户列表" })).toBeTruthy();
  });

  it("exposes implemented LIVE security workspaces without exposing preview-only IAM pages", async () => {
    const liveRepository: AccountRepository = {
      ...previewAccountRepository,
      workspace: undefined,
      accessKeys: {} as NonNullable<AccountRepository["accessKeys"]>,
      accessAnalysis: {} as NonNullable<AccountRepository["accessAnalysis"]>,
      securityReports: {} as NonNullable<AccountRepository["securityReports"]>
    };
    await renderConsole({
      accountRepository: liveRepository,
      iamRepository: previewIamRepository,
      section: "access",
      view: "users"
    });

    const menu = await screen.findByRole("navigation", { name: "控制台导航" });
    expect(within(menu).getByRole("link", { name: "访问密钥" }).getAttribute("href")).toBe("/console/access/keys/");
    expect(within(menu).getByRole("link", { name: "访问分析" }).getAttribute("href")).toBe("/console/access/access-analysis/");
    expect(within(menu).getByRole("link", { name: "安全报告" }).getAttribute("href")).toBe("/console/access/security-reports/");
    expect(within(menu).queryByRole("link", { name: "角色 SSO" })).toBeNull();
    expect(within(menu).queryByRole("link", { name: "用户 SSO" })).toBeNull();
    expect(within(menu).queryByRole("link", { name: "跨账号协作" })).toBeNull();
    expect(within(menu).queryByRole("link", { name: "产品权限接入" })).toBeNull();
  });

  it("projects a pending IAM query into the correct content-area workflow", async () => {
    let release!: () => void;
    const heldRoute = { href: "/console/access/create-policy/?method=json", ready: false, promise: new Promise<void>(resolve => { release = resolve; }) };
    const { user } = await renderConsole({
      accountRepository: previewAccountRepository,
      experience: previewExperienceSnapshot,
      heldRoute,
      iamRepository: previewIamRepository,
      section: "access",
      view: "policies"
    });
    const policies = await screen.findByRole("table", { name: "策略" });
    await user.click(screen.getByRole("button", { name: "新建自定义策略" }));
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(screen.getByRole("heading", { name: "选择创建策略方式" })).toBeTruthy();
    await user.click(screen.getByRole("button", { name: /^按策略语法创建/ }));

    expect(screen.getByRole("heading", { level: 1, name: "新建策略" })).toBeTruthy();
    const jsonTab = screen.getByRole("tab", { name: "JSON 编辑" });
    expect(jsonTab.getAttribute("aria-selected")).toBe("true");
    const editor = screen.getByRole("textbox", { name: "策略内容" });
    expect(editor.closest("[inert]")).toBeTruthy();
    expect(policies.isConnected).toBe(false);

    await act(async () => { heldRoute.ready = true; release(); });
    await waitFor(() => expect(editor.closest("[inert]")).toBeNull());
    expect(editor.isConnected).toBe(true);
    expect(screen.getByRole("tab", { name: "JSON 编辑" }).getAttribute("aria-selected")).toBe("true");
  });

  it("bounds keyboard resizing without scrolling the page", async () => {
    await renderConsole({ openWorkspace: true });
    const separator = await screen.findByRole("separator", { name: "调整上下文面板宽度" });
    for (const [key, value] of [
      ["ArrowLeft", "3"], ["ArrowLeft", "3"], ["ArrowRight", "2"],
      ["Home", "1"], ["ArrowRight", "1"], ["End", "3"]
    ]) {
      expect(fireEvent.keyDown(separator, { key })).toBe(false);
      expect(separator.getAttribute("aria-valuenow")).toBe(value);
    }
    expect(fireEvent.keyDown(separator, { key: "Tab" })).toBe(true);
  });

  it("contains compact navigation focus and restores the menu trigger", async () => {
    const { user } = await renderConsole();
    const trigger = await screen.findByRole("button", { name: "打开产品导航" });

    await user.click(trigger);

    const dialog = screen.getByRole("dialog", { name: "产品导航" });
    const close = within(dialog).getByRole("button", { name: "关闭导航" });
    const links = within(dialog).getAllByRole("link");
    await waitFor(() => expect(document.activeElement).toBe(close));

    await user.keyboard("{Shift>}{Tab}{/Shift}");
    expect(document.activeElement).toBe(links[links.length - 1]);
    await user.keyboard("{Tab}");
    expect(document.activeElement).toBe(close);

    await user.keyboard("{Escape}");
    await waitFor(() => expect(document.activeElement).toBe(trigger));
    expect(screen.queryByRole("dialog", { name: "产品导航" })).toBeNull();
  });

  it("keeps inline navigation usable and returns to a closed drawer after a resize", async () => {
    let notifyResize: () => void;
    vi.stubGlobal("ResizeObserver", class {
      constructor(notify: () => void) { notifyResize = notify; }
      observe() {}
      disconnect() {}
    });
    const { user } = await renderConsole();
    const trigger = await screen.findByRole("button", { name: "打开产品导航" });
    const panel = document.getElementById(trigger.getAttribute("aria-controls")!)!;
    function resize(position: "static" | "fixed") {
      act(() => { panel.style.position = position; notifyResize(); });
    }

    resize("fixed");
    expect(panel.hasAttribute("inert")).toBe(true);
    await user.click(trigger);
    expect(panel.hasAttribute("inert")).toBe(false);
    resize("static");
    expect(panel.hasAttribute("inert")).toBe(false);
    expect(panel.hasAttribute("aria-modal")).toBe(false);
    expect(within(panel).getAllByRole("link").length).toBeGreaterThan(0);
    resize("fixed");
    expect(panel.hasAttribute("inert")).toBe(true);
    expect(trigger.getAttribute("aria-expanded")).toBe("false");
  });

  it("moves focus into the workspace and returns it after Escape", async () => {
    const { user } = await renderConsole({ section: "installations" });
    const trigger = await screen.findByRole("button", { name: "安装服务" });

    await user.click(trigger);

    const workspace = document.getElementById("console-workspace");
    expect(workspace).toBeTruthy();
    const close = within(workspace as HTMLElement).getByRole("button", { name: "关闭上下文面板" });
    await waitFor(() => expect(document.activeElement).toBe(close));
    await user.keyboard("{Escape}");

    await waitFor(() => expect(document.activeElement).toBe(trigger));
    expect(trigger.getAttribute("aria-expanded")).toBe("false");
  });
});
