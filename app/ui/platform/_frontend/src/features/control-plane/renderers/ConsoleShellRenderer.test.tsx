import { renderConsole as renderPage, navigation, snapshot, liveServiceDirectory } from "./consoleShellFixture";
import { ConsoleHeader } from "./ConsoleHeader";
import { act, fireEvent, screen, waitFor, within } from "@testing-library/react";
import type { ComponentProps } from "react";
import { describe, expect, it, vi } from "vitest";
import type { AccountRepository } from "@/features/auth/repositories/iamRepository";
import { previewAccountRepository, previewIamRepository } from "@/features/auth/repositories/previewIamRepository";
import { HttpProblem } from "@/infrastructure/http/jsonRequest";
import { writePreviewServiceActivation } from "../application/previewServiceActivation";
import type { ControlPlaneSnapshot } from "../domain/resources";
import { previewExperienceSnapshot } from "../repositories/previewExperienceSnapshot";

const contentRender = vi.hoisted(() => vi.fn());
const accountMenuRender = vi.hoisted(() => vi.fn());

vi.mock("./AccountMenu", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./AccountMenu")>();
  return { ...actual, AccountMenu: (props: ComponentProps<typeof actual.AccountMenu>) => { accountMenuRender(); return <actual.AccountMenu {...props} />; } };
});
vi.mock("./ConsoleContentRenderer", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./ConsoleContentRenderer")>();
  return {
    ConsoleContentRenderer: (props: ComponentProps<typeof actual.ConsoleContentRenderer>) => {
      // Assert the page boundary is not invalidated. Descendants such as Next
      // links may legitimately commit their own local prefetch/focus updates.
      contentRender();
      return <actual.ConsoleContentRenderer {...props} />;
    }
  };
});

const renderConsole = (options?: Parameters<typeof renderPage>[0]) => renderPage(options, { header: ConsoleHeader });

describe("ConsoleShellRenderer", () => {
  it.each([
    { href: "/console/regions/", service: /区域与节点/, title: "区域与节点", reads: 1, marker: { role: "text", name: "本机主区域" } },
    { href: "/console/applications/", service: /应用托管/, title: "应用服务", reads: 0, marker: { role: "table", name: "当前身份可见的应用目录" } },
    { href: "/console/products/postgresql/", service: /云数据库 PostgreSQL/, title: "产品概览", reads: 1, marker: { role: "heading", name: "云数据库 PostgreSQL" } },
    { href: "/console/logs/", service: /日志服务/, title: "日志概览", reads: 0, marker: { role: "text", name: "Matrix · Log Service" } },
    { href: "/console/devops/", service: /研发效能 DevOps/, title: "交付总览", reads: 0, marker: { role: "heading", name: "最近流水线" } },
    { href: "/console/observability/", service: /云监控/, title: "监控总览", reads: 0, marker: { role: "heading", name: "服务健康" } }
  ] as const)("opens the $title service frame immediately while its route bundle is pending", async ({ href, marker, reads, service, title: expectedTitle }) => {
    if (href.includes("/products/")) writePreviewServiceActivation(localStorage, {
      accountId: previewExperienceSnapshot.organization.id, serviceKey: "postgresql", termsVersion: "mock-v1",
      acceptedBy: "principal-test", acceptedAt: "2026-10-12T01:00:00.000Z", enabledAt: "2026-10-12T01:00:00.000Z"
    });
    let release!: () => void;
    const heldRoute = { href, ready: false, promise: new Promise<void>(resolve => { release = resolve; }) };
    const { user, repository } = await renderConsole({ section: "resources", experience: previewExperienceSnapshot, heldRoute });
    const oldResource = await screen.findByRole("link", { name: "订单主库" });
    const header = screen.getByLabelText("全局导航");
    const title = screen.getByRole("heading", { level: 1 });
    const menu = screen.getByRole("navigation", { name: "控制台导航" });

    if (href === "/console/regions/") {
      await user.click(screen.getByRole("button", { name: /打开账号菜单/ }));
      fireEvent.click(screen.getByRole("menuitem", { name: service }));
    } else {
      await user.click(screen.getByRole("button", { name: "打开产品与服务" }));
      fireEvent.click(within(screen.getByRole("dialog", { name: "云产品入口" })).getByRole("link", { name: service }));
    }

    expect(screen.queryByRole("dialog", { name: "云产品入口" })).toBeNull();
    expect(screen.getByRole("heading", { level: 1, name: expectedTitle })).toBe(title);
    expect(title).toBe(document.activeElement);
    expect(screen.getByRole("navigation", { name: "控制台导航" })).toBe(menu);
    expect(screen.queryByRole("link", { name: "订单主库" })).toBeNull();
    if (reads === 0) expect(oldResource.isConnected).toBe(false);
    else expect(!oldResource.isConnected || oldResource.closest("[hidden]")).toBeTruthy();
    if (href.includes("/products/")) await screen.findByText(/对应后端能力仍是待独立验收的候选/);
    const findDestination = () => marker.role === "table"
      ? screen.findByRole("table", { name: marker.name })
      : marker.role === "heading"
        ? screen.findByRole("heading", { level: 2, name: marker.name })
        : screen.findByText(marker.name);
    const destination = await findDestination();
    if (reads === 0) expect(destination.closest("[inert]")).toBeTruthy();
    expect(destination.closest("[hidden]")).toBeNull();
    expect(screen.queryByText(`正在打开${expectedTitle}…`)).toBeNull();
    accountMenuRender.mockClear();
    expect(accountMenuRender).not.toHaveBeenCalled();
    expect(screen.getByLabelText("全局导航")).toBe(header);
    expect(repository.load).toHaveBeenCalledTimes(reads);

    await act(async () => { heldRoute.ready = true; release(); });
    expect(screen.getByRole("heading", { level: 1, name: expectedTitle })).toBe(title);
    const committedDestination = await findDestination();
    await waitFor(() => expect(committedDestination.closest("[inert]")).toBeNull());
    expect(title).toBe(document.activeElement);
    expect(committedDestination.isConnected).toBe(true);
    expect(screen.queryByRole("progressbar")).toBeNull();
    expect(screen.getByLabelText("全局导航")).toBe(header);
    expect(repository.load).toHaveBeenCalledTimes(reads);
  });

  it("keeps the cloud overview identity while its route and region data are pending", async () => {
    let resolveSnapshot!: (value: ControlPlaneSnapshot) => void;
    let releaseRoute!: () => void;
    const load = vi.fn(() => new Promise<ControlPlaneSnapshot>((resolve) => { resolveSnapshot = resolve; }));
    const heldRoute = { href: "/console/", ready: false, promise: new Promise<void>((resolve) => { releaseRoute = resolve; }) };
    const { user, repository } = await renderConsole({ section: "resources", experience: previewExperienceSnapshot, heldRoute, load });
    const oldResource = await screen.findByRole("link", { name: "订单主库" });

    await user.click(screen.getByRole("link", { name: "Matrix Cloud 控制台首页" }));
    await waitFor(() => expect(load).toHaveBeenCalledTimes(1));

    expect(screen.getByRole("heading", { level: 1, name: "控制台总览" })).toBeTruthy();
    expect(screen.getByRole("heading", { level: 2, name: "欢迎使用 Matrix Cloud" })).toBeTruthy();
    expect(screen.queryByRole("heading", { name: "最近服务实例" })).toBeNull();
    expect(oldResource.isConnected).toBe(false);
    expect(repository.load).toHaveBeenCalledWith("renderer-test-memory-only-session", ["regions"]);

    await act(async () => resolveSnapshot(snapshot));
    expect(await screen.findByText("常用产品")).toBeTruthy();

    await act(async () => { heldRoute.ready = true; releaseRoute(); });
    await waitFor(() => expect(screen.getByRole("heading", { level: 2, name: "欢迎使用 Matrix Cloud" }).closest("[inert]")).toBeNull());
    expect(repository.load).toHaveBeenCalledTimes(1);
  });

  it("renders a cached IAM destination immediately and reserves loading feedback for its data regions", async () => {
    let release!: () => void;
    const heldRoute = { href: "/console/access/groups/", ready: false, promise: new Promise<void>(resolve => { release = resolve; }) };
    const accountRepository: AccountRepository = {
      ...previewAccountRepository,
      currentIdentity: vi.fn(previewAccountRepository.currentIdentity),
      listUsers: vi.fn(previewAccountRepository.listUsers),
      listGroups: vi.fn(previewAccountRepository.listGroups)
    };
    const { user } = await renderConsole({
      accountRepository,
      experience: previewExperienceSnapshot,
      heldRoute,
      iamRepository: previewIamRepository,
      section: "access",
      view: "users"
    });
    const users = await screen.findByRole("table", { name: "租户用户列表" });
    const menu = screen.getByRole("navigation", { name: "控制台导航" });

    await user.click(within(menu).getByRole("link", { name: "用户组" }));

    const title = screen.getByRole("heading", { level: 1, name: "用户组" });
    const progress = screen.getByRole("progressbar", { name: "正在打开用户组…" });
    expect(screen.getAllByRole("progressbar")).toEqual([progress]);
    expect(within(screen.getByLabelText("全局导航")).queryByRole("progressbar")).toBeNull();
    expect(within(title.closest("header")!).getByRole("progressbar")).toBe(progress);
    expect(users.isConnected).toBe(false);
    expect(screen.queryByText("正在打开用户组…")).toBeNull();
    const groups = await screen.findByRole("table", { name: "用户组" });
    expect(groups.closest("[inert]")).toBeTruthy();
    expect(groups.closest("[hidden]")).toBeNull();
    expect(accountRepository.currentIdentity).toHaveBeenCalledTimes(1);

    await act(async () => { heldRoute.ready = true; release(); });
    await waitFor(() => expect(groups.closest("[inert]")).toBeNull());
    expect(groups.isConnected).toBe(true);
    expect(screen.queryByRole("progressbar")).toBeNull();
    expect(accountRepository.currentIdentity).toHaveBeenCalledTimes(1);
  });

  it("projects preview-owned service content immediately when navigation starts from IAM", async () => {
    let releaseRoute!: () => void;
    const load = vi.fn().mockResolvedValue(snapshot);
    const heldRoute = { href: "/console/logs/", ready: false, promise: new Promise<void>((resolve) => { releaseRoute = resolve; }) };
    const { user } = await renderConsole({
      accountRepository: previewAccountRepository,
      experience: previewExperienceSnapshot,
      heldRoute,
      iamRepository: previewIamRepository,
      load,
      section: "access",
      view: "users"
    });
    const users = await screen.findByRole("table", { name: "租户用户列表" });
    contentRender.mockClear();

    await user.click(screen.getByRole("button", { name: "打开产品与服务" }));
    expect(load).not.toHaveBeenCalled();
    expect(contentRender).not.toHaveBeenCalled();
    fireEvent.click(within(screen.getByRole("dialog", { name: "云产品入口" })).getByRole("link", { name: /日志服务/ }));
    expect(load).not.toHaveBeenCalled();

    expect(screen.getByRole("heading", { level: 1, name: "日志概览" })).toBeTruthy();
    expect(screen.getByText("Matrix · Log Service").closest("[inert]")).toBeTruthy();
    expect(users.isConnected).toBe(false);

    await act(async () => { heldRoute.ready = true; releaseRoute(); });
    await waitFor(() => expect(screen.getByText("Matrix · Log Service").closest("[inert]")).toBeNull());
    expect(load).not.toHaveBeenCalled();
  });

  it("keeps the product homepage structure stable while destination data is still pending", async () => {
    writePreviewServiceActivation(localStorage, {
      accountId: previewExperienceSnapshot.organization.id, serviceKey: "postgresql", termsVersion: "mock-v1",
      acceptedBy: "principal-admin", acceptedAt: "2026-10-12T01:00:00.000Z", enabledAt: "2026-10-12T01:00:00.000Z"
    });
    let resolveSnapshot!: (value: ControlPlaneSnapshot) => void;
    let releaseRoute!: () => void;
    const load = vi.fn(() => new Promise<ControlPlaneSnapshot>((resolve) => { resolveSnapshot = resolve; }));
    const heldRoute = { href: "/console/products/postgresql/", ready: false, promise: new Promise<void>((resolve) => { releaseRoute = resolve; }) };
    const { user } = await renderConsole({
      accountRepository: previewAccountRepository,
      experience: previewExperienceSnapshot,
      heldRoute,
      iamRepository: previewIamRepository,
      load,
      section: "access",
      view: "users"
    });
    const users = await screen.findByRole("table", { name: "租户用户列表" });

    await user.click(screen.getByRole("button", { name: "打开产品与服务" }));
    expect(load).not.toHaveBeenCalled();
    fireEvent.click(within(screen.getByRole("dialog", { name: "云产品入口" })).getByRole("link", { name: /云数据库 PostgreSQL/ }));
    await waitFor(() => expect(load).toHaveBeenCalledTimes(1));

    expect(screen.getByRole("heading", { level: 1, name: "产品概览" })).toBeTruthy();
    expect(screen.getByRole("heading", { level: 2, name: "云数据库 PostgreSQL" })).toBeTruthy();
    expect(!users.isConnected || users.closest("[hidden]")).toBeTruthy();
    expect(load).toHaveBeenCalledTimes(1);

    await act(async () => resolveSnapshot(snapshot));
    await act(async () => { heldRoute.ready = true; releaseRoute(); });
    expect(await screen.findByRole("heading", { level: 2, name: "云数据库 PostgreSQL" })).toBeTruthy();
    expect(await screen.findByRole("link", { name: /进入实例/ })).toBeTruthy();
    expect(screen.getByRole("heading", { level: 1, name: "产品概览" })).toBeTruthy();
    expect(load).toHaveBeenCalledTimes(1);
  });

  it("projects the first-use gate immediately during held service navigation without loading resources", async () => {
    let releaseRoute!: () => void;
    const heldRoute = { href: "/console/products/postgresql/", ready: false, promise: new Promise<void>((resolve) => { releaseRoute = resolve; }) };
    const { user, repository } = await renderConsole({
      accountRepository: previewAccountRepository, experience: previewExperienceSnapshot, heldRoute,
      iamRepository: previewIamRepository, section: "access", view: "users"
    });
    const users = await screen.findByRole("table", { name: "租户用户列表" });
    await user.click(screen.getByRole("button", { name: "打开产品与服务" }));
    fireEvent.click(within(screen.getByRole("dialog", { name: "云产品入口" })).getByRole("link", { name: /云数据库 PostgreSQL/ }));
    expect(screen.getByRole("heading", { level: 1, name: "产品概览" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "同意并开通 · MOCK" })).toBeTruthy();
    expect(!users.isConnected || users.closest("[hidden]")).toBeTruthy();
    expect(repository.load).not.toHaveBeenCalled();
    await act(async () => { heldRoute.ready = true; releaseRoute(); });
    expect(screen.getByRole("button", { name: "同意并开通 · MOCK" })).toBeTruthy();
    expect(repository.load).not.toHaveBeenCalled();
  });

  it("reaches a LIVE product from the Header's lazy backend directory while activation authority remains denied", async () => {
    const listServiceDefinitions = vi.fn().mockResolvedValue(liveServiceDirectory(false));
    const activateService = vi.fn();
    const { user, repository } = await renderConsole({
      section: "overview", listServiceDefinitions,
      getServiceActivation: vi.fn().mockRejectedValue(new HttpProblem(404, "NOT_FOUND")), activateService,
      heldRoute: { href: "/console/products/postgresql/", ready: true, promise: Promise.resolve() }
    });
    expect(listServiceDefinitions).not.toHaveBeenCalled();
    await user.click(screen.getByRole("button", { name: "打开产品与服务" }));
    const entry = await screen.findByRole("link", { name: /PostgreSQL.*由 Matrix/ });
    expect(entry.getAttribute("href")).toBe("/console/products/postgresql/");
    expect(listServiceDefinitions).toHaveBeenCalledExactlyOnceWith("renderer-test-memory-only-session");
    expect(within(screen.getByRole("dialog")).queryByRole("link", { name: /云数据库 MySQL/ })).toBeNull();
    expect(within(screen.getByRole("dialog")).queryByRole("link", { name: /访问管理 IAM|审计服务|区域与节点/ })).toBeNull();
    await user.click(entry);
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(await screen.findByText(/当前身份没有开通资格/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "开通服务" })).toBeNull();
    expect(repository.load).toHaveBeenCalledTimes(1);
    expect(activateService).not.toHaveBeenCalled();
  });

  it("retains the real header, navigation and title while first-load data is pending and after it arrives", async () => {
    let resolve!: (value: ControlPlaneSnapshot) => void;
    const load = vi.fn(() => new Promise<ControlPlaneSnapshot>(done => { resolve = done; }));
    await renderConsole({ section: "installations", load });
    const header = screen.getByLabelText("全局导航");
    const title = screen.getByRole("heading", { name: "服务实例" });
    const menu = screen.getByRole("navigation", { name: "控制台导航" });
    expect(screen.queryByRole("table")).toBeNull();
    expect(screen.queryByRole("button", { name: "安装服务" })).toBeNull();
    expect(screen.getByRole("button", { name: /打开账号菜单/ })).toBeTruthy();
    expect(screen.getByRole("status").textContent).toContain("服务实例");
    await act(async () => resolve(snapshot));
    expect(screen.getByLabelText("全局导航")).toBe(header);
    expect(screen.getByRole("navigation", { name: "控制台导航" })).toBe(menu);
    expect(screen.getByRole("heading", { name: "服务实例" })).toBe(title);
    expect(screen.getByRole("button", { name: "安装服务" })).toBeTruthy();
    expect(screen.queryByRole("status")).toBeNull();
  });

  it("shows one localized service name and starts its sidebar with useful navigation", async () => {
    const { user } = await renderConsole({ section: "applications", experience: previewExperienceSnapshot });
    const navigation = await screen.findByRole("navigation", { name: "控制台导航" });
    const sidebar = navigation.parentElement!;
    expect(within(sidebar).getAllByText("应用托管")).toHaveLength(1);
    expect(within(sidebar).queryByText("Application hosting")).toBeNull();
    expect(within(navigation).queryByText("服务导航")).toBeNull();
    expect(within(navigation).getByRole("link", { name: /^应用/ }).getAttribute("aria-current")).toBe("page");

    await user.click(screen.getByRole("button", { name: "打开账号菜单，当前用户 admin" }));
    await user.click(screen.getByRole("radio", { name: "English" }));
    expect(within(sidebar).getAllByText("Application hosting")).toHaveLength(1);
    expect(within(sidebar).queryByText("应用托管")).toBeNull();
    expect(within(navigation).queryByText("Service navigation")).toBeNull();
    expect(within(navigation).getByRole("link", { name: /^Applications/ }).getAttribute("href")).toMatch(/^\/console\/applications\/?$/);
  });

  it("isolates header interactions from service rendering while still applying region and locale changes", async () => {
    const { user } = await renderConsole({ section: "resources", experience: previewExperienceSnapshot });
    await screen.findByRole("heading", { level: 1, name: "资源中心" });
    contentRender.mockClear();

    for (const trigger of [/打开消息中心/, /打开账号菜单/, /选择区域范围/]) {
      await user.click(screen.getByRole("button", { name: trigger }));
      expect(screen.getByRole("dialog")).toBeTruthy();
      await user.keyboard("{Escape}");
    }
    await user.click(screen.getByRole("button", { name: "打开产品与服务" }));
    expect(screen.getByRole("main").closest("[inert]")).not.toBeNull();
    await user.click(within(screen.getByRole("dialog", { name: "云产品入口" })).getByRole("button", { name: "关闭产品与服务" }));
    await user.click(screen.getByRole("combobox", { name: "搜索产品、资源和页面" }));
    await user.keyboard("{Escape}");
    expect(contentRender).not.toHaveBeenCalled();

    await user.click(screen.getByRole("button", { name: /选择区域范围/ }));
    await user.click(screen.getByRole("option", { name: /上海私有云 B 区/ }));
    expect(screen.queryByRole("link", { name: "订单主库" })).toBeNull();
    expect(screen.getByRole("link", { name: "edge-worker-01" })).toBeTruthy();
    expect(contentRender).toHaveBeenCalled();
    contentRender.mockClear();

    await user.click(screen.getByRole("button", { name: /打开账号菜单/ }));
    await user.click(screen.getByRole("radio", { name: "English" }));
    expect(screen.getByRole("heading", { level: 1 }).textContent).toBe("Resource center");
    expect(contentRender).toHaveBeenCalled();
  });

  it("opens the full-screen directory without a dimming stage while retaining compact-panel dismissal", async () => {
    const { user } = await renderConsole({ experience: previewExperienceSnapshot });
    const trigger = await screen.findByRole("button", { name: "打开产品与服务" });
    const workspace = screen.getByRole("main");

    fireEvent.click(trigger);

    const directory = screen.getByRole("dialog", { name: "云产品入口" });
    expect(screen.queryByRole("button", { name: "关闭全局浮层", hidden: true })).toBeNull();
    expect(workspace.closest("[inert]")).not.toBeNull();
    expect(screen.getByRole("button", { name: /打开账号菜单/ }).closest("[inert]")).not.toBeNull();
    expect(document.activeElement).toBe(within(directory).getByRole("searchbox"));

    await user.click(trigger);
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(workspace.closest("[inert]")).toBeNull();
    expect(document.activeElement).toBe(trigger);

    await user.click(screen.getByRole("button", { name: /选择区域范围/ }));
    expect(screen.getByRole("dialog", { name: "切换区域" })).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "关闭全局浮层" }));
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  it("uses one service directory and a single header entry for messages and running work", async () => {
    const { user } = await renderConsole({ experience: previewExperienceSnapshot });
    const local = await screen.findByRole("navigation", { name: "控制台导航" });
    expect(within(local).queryByRole("link", { name: /产品与服务/ })).toBeNull();
    const tools = screen.getByLabelText("全局工具");
    expect(within(tools).queryByRole("link", { name: /操作与任务/ })).toBeNull();
    await user.click(screen.getByRole("button", { name: "全部产品" }));
    expect(screen.getAllByRole("dialog", { name: "云产品入口" })).toHaveLength(1);
    await user.click(within(screen.getByRole("dialog", { name: "云产品入口" })).getByRole("button", { name: "关闭产品与服务" }));
    expect(screen.getByRole("heading", { level: 1 }).textContent).toBe("控制台总览");
    await user.click(screen.getByRole("button", { name: "打开消息中心，7 条未读消息" }));
    const inbox = screen.getByRole("dialog", { name: "消息中心" });
    expect(within(inbox).getByRole("link", { name: /1 个任务进行中/ }).getAttribute("href")).toMatch(/\/console\/operations\/?\?state=RUNNING$/);
    expect(within(inbox).getByRole("link", { name: "查看全部消息" }).getAttribute("href")).toMatch(/\/console\/messages\/?$/);
  });

  it("localizes shell navigation and routes translated global-search pages without reloading resources", async () => {
    const load = vi.fn().mockResolvedValue(snapshot);
    const { user } = await renderConsole({ experience: previewExperienceSnapshot, load });
    await user.click(screen.getByRole("button", { name: "打开账号菜单，当前用户 admin" }));
    await user.click(screen.getByRole("radio", { name: "English" }));
    expect(screen.getByRole("heading", { level: 1 }).textContent).toBe("Dashboard");
    expect(within(screen.getByRole("navigation", { name: "Console navigation" })).getByRole("link", { name: /^Message center/ })).toBeTruthy();
    expect(screen.getByRole("button", { name: "Open message center, 7 unread messages" })).toBeTruthy();
    await user.keyboard("{Escape}");
    const input = screen.getByRole("combobox", { name: "Search products, resources and pages" });
    await user.type(input, "resource center");
    await user.click(screen.getByRole("option", { name: /Resource center/ }));
    expect(navigation.push).toHaveBeenCalledWith("/console/resources/", { scroll: false });
    expect(load).toHaveBeenCalledTimes(1);
    await user.click(input);
    expect(screen.getByRole("listbox", { name: "Search results" })).toBeTruthy();
    await user.type(input, "compute node");
    const nodeResult = screen.getByRole("option", { name: /edge-worker-01/ });
    expect(nodeResult.textContent).toContain("Compute node");
    await user.click(nodeResult);
    expect(navigation.push).toHaveBeenLastCalledWith("/console/regions/", { scroll: false });
    expect(load).toHaveBeenCalledTimes(1);
  });

  it("keeps an installation draft and its accessible ID guidance while switching languages", async () => {
    const load = vi.fn().mockResolvedValue(snapshot);
    const { user } = await renderConsole({ section: "installations", load, openWorkspace: true });
    const id = await screen.findByLabelText("实例 ID") as HTMLInputElement;
    await user.clear(id);
    await user.type(id, "pg-theme-review");
    const name = screen.getByLabelText("显示名称") as HTMLInputElement;
    await user.clear(name);
    await user.type(name, "Theme review DB");
    await user.click(screen.getByRole("button", { name: "打开账号菜单，当前用户 admin" }));
    await user.click(screen.getByRole("radio", { name: "English" }));
    await user.keyboard("{Escape}");
    expect((screen.getByLabelText("Instance ID") as HTMLInputElement).value).toBe("pg-theme-review");
    expect((screen.getByLabelText("Display name") as HTMLInputElement).value).toBe("Theme review DB");
    expect(document.getElementById(id.getAttribute("aria-describedby")!)?.textContent).toContain("2–63 characters");
    expect((screen.getByRole("button", { name: "Submit installation" }) as HTMLButtonElement).disabled).toBe(false);
    expect(load).toHaveBeenCalledTimes(4);
  });

  it("uses localized capacity and validates quota quantities after a language change", async () => {
    const { user } = await renderConsole({ section: "quotas", openWorkspace: true });
    const count = await screen.findByLabelText("实例数量") as HTMLInputElement;
    fireEvent.change(count, { target: { value: "2" } });
    await user.click(screen.getByRole("button", { name: "打开账号菜单，当前用户 admin" }));
    await user.click(screen.getByRole("radio", { name: "English" }));
    await user.keyboard("{Escape}");
    expect((screen.getByLabelText("Instance count") as HTMLInputElement).value).toBe("2");
    expect(screen.getByText("0.5 vCPU · 1,024 MiB · 10 GiB")).toBeTruthy();
    const submit = screen.getByRole("button", { name: "Confirm quota activation" }) as HTMLButtonElement;
    for (const value of ["0", "9", "1.5"]) {
      fireEvent.change(count, { target: { value } });
      expect(submit.disabled).toBe(true);
    }
    fireEvent.change(count, { target: { value: "8" } });
    expect(submit.disabled).toBe(false);
  });

  it("formats region dates in the selected locale and distinguishes missing and invalid observations", async () => {
    const load = vi.fn().mockResolvedValue({ ...snapshot, regions: [
      snapshot.regions[0],
      { ...snapshot.regions[0], id: "uninspected", displayName: "Uninspected region", inspectedAt: null },
      { ...snapshot.regions[0], id: "unknown", displayName: "Unknown observation", inspectedAt: "not-a-date" }
    ] });
    const { user, view } = await renderConsole({ section: "regions", load });
    await user.click(screen.getByRole("button", { name: "打开账号菜单，当前用户 admin" }));
    await user.click(screen.getByRole("radio", { name: "English" }));
    await user.keyboard("{Escape}");
    expect(view.container.textContent).toContain("4 vCPU · 8,192 MiB · 100 GiB");
    expect(view.container.textContent).toContain("Aug 26, 2026");
    expect(view.container.textContent).toContain("UTC");
    expect(view.container.textContent).toContain("Not inspected");
    expect(view.container.textContent).toContain("Unknown time");
    expect(view.container.textContent).not.toContain("Invalid Date");
    expect(load).toHaveBeenCalledTimes(1);
  });

  it("uses the narrow rail only for favorites and synchronizes directory stars", async () => {
    const { user } = await renderConsole({ section: "logs", experience: previewExperienceSnapshot });
    await screen.findByRole("heading", { name: "日志概览", level: 1 });
    const rail = screen.getByRole("navigation", { name: "收藏的服务" });
    expect(within(rail).getAllByRole("link")).toHaveLength(1);
    const local = screen.getByRole("navigation", { name: "控制台导航" });
    expect(within(local).getByRole("link", { name: /检索分析/ }).getAttribute("href")).toMatch(/^\/console\/logs\/search\/?$/);
    expect(within(local).queryByRole("link", { name: /流水线/ })).toBeNull();
    await user.click(screen.getByRole("button", { name: "添加收藏的服务" }));
    const dialog = screen.getByRole("dialog", { name: "云产品入口" });
    await user.click(within(dialog).getByRole("button", { name: "收藏 日志服务" }));
    expect(within(rail).getByRole("link", { name: "日志服务" }).getAttribute("aria-current")).toBe("page");
    expect(rail.closest("[inert]")).not.toBeNull();
    await user.click(within(dialog).getByRole("button", { name: "取消收藏 日志服务" }));
    expect(within(rail).queryByRole("link", { name: "日志服务" })).toBeNull();
    await user.click(within(dialog).getByRole("button", { name: "关闭产品与服务" }));
    expect(rail.closest("[inert]")).toBeNull();
    expect(screen.getByRole("heading", { level: 1 }).textContent).toBe("日志概览");
  });

  it("shows failed revocation without claiming logout or revealing the upstream error", async () => {
    const logout = vi.fn().mockRejectedValue(new Error("private upstream diagnostic"));
    const { user, view } = await renderConsole({ logout });
    await user.click(await screen.findByRole("button", { name: /打开账号菜单/ }));
    await user.click(screen.getByRole("menuitem", { name: "注销并撤销 IAM 会话" }));

    expect((await screen.findByRole("alert")).textContent).toContain("会话仍保留");
    expect(screen.queryByRole("dialog", { name: "账号菜单" })).toBeNull();
    expect(screen.getByRole("heading", { level: 1 }).textContent).toBe("控制台总览");
    expect(navigation.replace).not.toHaveBeenCalled();
    expect(view.container.textContent).not.toContain("private upstream diagnostic");
    expect(view.container.textContent).not.toContain("renderer-test-memory-only-session");
  });

  it("expires the exact current User after a protected resource read returns 401", async () => {
    const load = vi.fn().mockRejectedValue(new HttpProblem(401, "SESSION_REVOKED"));
    const logout = vi.fn().mockResolvedValue(undefined);
    await renderConsole({ load, logout });
    await screen.findByRole("button", { name: "登录控制台" });
    expect(load).toHaveBeenCalledWith("renderer-test-memory-only-session", expect.any(Array));
    expect(logout).not.toHaveBeenCalled();
    expect(navigation.replace).not.toHaveBeenCalled();
  });

  it("keeps logout reachable while resources are still loading and disables duplicate revocation", async () => {
    const load = vi.fn(() => new Promise<ControlPlaneSnapshot>(() => {}));
    let confirmRevocation!: () => void;
    const logout = vi.fn(() => new Promise<void>((resolve) => { confirmRevocation = resolve; }));
    const { user } = await renderConsole({ load, logout });
    await user.click(screen.getByRole("button", { name: /打开账号菜单/ }));
    const exit = screen.getByRole("menuitem", { name: "注销并撤销 IAM 会话" });

    await user.click(exit);
    expect(exit.isConnected).toBe(false);
    await user.click(screen.getByRole("button", { name: /打开账号菜单/ }));
    const pendingExit = screen.getByRole("menuitem", { name: "注销并撤销 IAM 会话" });
    expect((pendingExit as HTMLButtonElement).disabled).toBe(true);
    await user.click(pendingExit);
    expect(logout).toHaveBeenCalledTimes(1);
    expect(navigation.replace).not.toHaveBeenCalled();

    await act(async () => confirmRevocation());
    expect(navigation.replace).toHaveBeenCalledWith("/");
  });

  it("supports global search and keyboard navigation in preview mode", async () => {
    const { user } = await renderConsole({ experience: previewExperienceSnapshot });
    expect((await screen.findByRole("heading", { level: 1 })).textContent).toBe("控制台总览");
    expect(screen.getByRole("heading", { name: "常用产品" })).toBeTruthy();
    expect(screen.getByRole("heading", { name: "待处理事项" })).toBeTruthy();
    expect(screen.getByRole("heading", { name: "最近资源" })).toBeTruthy();
    expect(screen.queryByRole("button", { name: /项目|资源范围/ })).toBeNull();

    const search = screen.getByRole("combobox", { name: "搜索产品、资源和页面" });
    await user.click(search);
    await user.type(search, "支付");
    expect(screen.getByRole("option", { name: /支付服务/ })).toBeTruthy();
    await user.keyboard("{Enter}");
    expect(navigation.push).toHaveBeenCalledWith("/console/observability/", { scroll: false });
  });

  it("owns principal identity and logout in one global account menu", async () => {
    const { user } = await renderConsole();
    const account = await screen.findByRole("button", { name: "打开账号菜单，当前用户 admin" });

    expect(screen.queryByRole("button", { name: "注销并撤销 IAM 会话" })).toBeNull();
    await user.click(account);

    const menu = screen.getByRole("dialog", { name: "账号菜单" });
    expect(menu.textContent).toContain("admin");
    expect(menu.textContent).not.toContain("principal-test");
    await user.click(screen.getByRole("button", { name: "查看用户 ID · admin" }));
    expect(screen.getByRole("dialog", { name: "admin" }).textContent).toContain("principal-test");
    await user.keyboard("{Escape}");
    expect(menu.textContent).not.toContain("principal-test");
    expect(menu.textContent).toContain("organization-test");
    expect(screen.getAllByRole("menuitem", { name: "注销并撤销 IAM 会话" })).toHaveLength(1);
    expect(screen.getByRole("menuitem", { name: /账号与权限/ }).getAttribute("href")).toBe("/console/access/");
    expect(screen.getByRole("menuitem", { name: /审计服务/ }).getAttribute("href")).toBe("/console/audit/");
    expect(screen.getByRole("menuitem", { name: /区域与节点/ }).getAttribute("href")).toBe("/console/regions/");

    await user.keyboard("{Escape}");
    expect(screen.queryByRole("dialog", { name: "账号菜单" })).toBeNull();
    expect(document.activeElement).toBe(account);
  });

  it("keeps exactly one global panel open across product, search, account and scope controls", async () => {
    const { user } = await renderConsole({ experience: previewExperienceSnapshot });
    await user.click(await screen.findByRole("button", { name: "打开产品与服务" }));
    expect(screen.getByRole("dialog", { name: "云产品入口" })).toBeTruthy();
    await user.keyboard("{Meta>}k{/Meta}");
    expect(screen.getByRole("dialog", { name: "云产品入口" })).toBeTruthy();
    expect(screen.queryByRole("listbox", { name: "搜索结果" })).toBeNull();
    await user.click(within(screen.getByRole("dialog", { name: "云产品入口" })).getByRole("button", { name: "关闭产品与服务" }));
    await user.keyboard("{Meta>}k{/Meta}");
    expect(screen.queryByRole("dialog", { name: "云产品入口" })).toBeNull();
    expect(screen.getByRole("listbox", { name: "搜索结果" })).toBeTruthy();
    await user.click(screen.getByRole("button", { name: /打开账号菜单/ }));
    expect(screen.queryByRole("listbox")).toBeNull();
    expect(screen.getByRole("dialog", { name: "账号菜单" })).toBeTruthy();
    await user.click(screen.getByRole("button", { name: /选择区域范围/ }));
    expect(screen.queryByRole("dialog", { name: "账号菜单" })).toBeNull();
    expect(screen.getByRole("dialog", { name: "切换区域" })).toBeTruthy();
    await user.keyboard("{Control>}k{/Control}");
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(screen.getByRole("listbox", { name: "搜索结果" })).toBeTruthy();
    expect(screen.getAllByRole("link", { name: "Matrix Cloud 控制台首页" })).toHaveLength(1);
  });

  it("filters resources by region without a global project selector", async () => {
    const { user } = await renderConsole({ section: "resources", experience: previewExperienceSnapshot });
    await screen.findByRole("heading", { level: 1, name: "资源中心" });
    expect(screen.queryByRole("button", { name: /项目|资源范围/ })).toBeNull();
    await user.click(screen.getByRole("button", { name: /选择区域范围/ }));
    await user.click(screen.getByRole("option", { name: /上海私有云 B 区/ }));

    expect(screen.getByRole("link", { name: "edge-worker-01" })).toBeTruthy();
    expect(screen.getByRole("link", { name: "Matrix 开发库" })).toBeTruthy();
    expect(screen.queryByRole("link", { name: "订单主库" })).toBeNull();

    const regionTrigger = screen.getByRole("button", { name: /选择区域范围，当前 上海私有云 B 区/ });
    await user.click(regionTrigger);
    expect(screen.getByRole("option", { name: /上海私有云 B 区/ }).getAttribute("aria-selected")).toBe("true");
    await user.click(screen.getByRole("button", { name: "打开产品与服务" }));
    expect(screen.queryByRole("dialog", { name: "切换区域" })).toBeNull();
    expect(screen.getByRole("dialog", { name: "云产品入口" })).toBeTruthy();
  });
});
