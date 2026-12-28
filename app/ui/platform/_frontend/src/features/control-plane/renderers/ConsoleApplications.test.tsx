import { renderConsole, navigation, liveApplicationReadSnapshot, liveApplicationDirectoryPage } from "./consoleShellFixture";
import { act, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { HttpProblem } from "@/infrastructure/http/jsonRequest";
import type { ApplicationDirectoryPage, ApplicationReadSnapshot } from "../domain/application";
import { previewExperienceSnapshot } from "../repositories/previewExperienceSnapshot";

describe("ConsoleApplications", () => {
  it("labels the application preview as a local fixture rather than a server or authorization result", async () => {
    const { user } = await renderConsole({ section: "applications", experience: previewExperienceSnapshot });

    expect(screen.getByRole("heading", { level: 2, name: "应用目录" })).toBeTruthy();
    expect(screen.getByText("隔离 MOCK")).toBeTruthy();
    expect(screen.getByText(/仅展示样例应用.*不代表实际访问权限/)).toBeTruthy();
    expect(screen.getByText(/样例仅含一个窗口.*每个窗口重新鉴权/)).toBeTruthy();
    const help = screen.getByText("目录与权限说明");
    await user.click(help);
    expect(help.closest("details")?.open).toBe(true);
    expect(screen.getByText(/本地样例.*模拟权限检查.*不会请求真实服务或生成安全游标/)).toBeTruthy();
    expect(screen.getByRole("table", { name: "当前身份可见的应用目录" })).toBeTruthy();
    expect(screen.getByRole("link", { name: /结算 API/ }).getAttribute("href")).toContain("resource=app-checkout-api");
    expect(screen.queryByRole("searchbox")).toBeNull();
  });

  it("does not misrepresent an unavailable LIVE Application directory as a successful empty list", async () => {
    await renderConsole({ section: "applications" });

    expect(screen.getByRole("heading", { level: 2, name: "应用目录" })).toBeTruthy();
    expect(await screen.findByRole("heading", { level: 3, name: "暂时不可用" })).toBeTruthy();
    expect(screen.getByText(/不会展示旧数据或体验 MOCK/)).toBeTruthy();
    const table = screen.getByRole("table", { name: "当前身份可见的应用目录" });
    expect(within(table).getAllByRole("columnheader")).toHaveLength(4);
    expect(within(table).queryByRole("cell")).toBeNull();
    expect(screen.queryByRole("searchbox", { name: "搜索资源" })).toBeNull();
    expect(screen.queryByText("结算 API")).toBeNull();
  });

  it("keeps the LIVE Application directory frame and fixed table labels stable while data is pending", async () => {
    const listApplications = vi.fn(() => new Promise<ApplicationDirectoryPage>(() => {}));
    await renderConsole({ section: "applications", listApplications });

    expect(screen.getByRole("heading", { level: 1, name: "应用服务" })).toBeTruthy();
    expect(screen.getByRole("heading", { level: 2, name: "应用目录" })).toBeTruthy();
    const table = screen.getByRole("table", { name: "当前身份可见的应用目录" });
    expect(table.getAttribute("aria-busy")).toBe("true");
    expect(within(table).getByRole("columnheader", { name: "应用" })).toBeTruthy();
    expect(within(table).getByRole("columnheader", { name: "资源版本" })).toBeTruthy();
    expect(within(table).getByRole("status").textContent).toContain("正在读取当前授权窗口");
    expect(screen.getByText(/每个窗口最多扫描 50 个候选/)).toBeTruthy();
    expect(screen.queryByRole("searchbox")).toBeNull();
  });

  it("offers local page sizes without sending a limit or inventing totals in the LIVE Application directory", async () => {
    const listApplications = vi.fn().mockResolvedValue(liveApplicationDirectoryPage);
    const { user } = await renderConsole({ section: "applications", listApplications });

    const resourceLink = await screen.findByRole("link", { name: "live-checkout" });
    const table = screen.getByRole("table", { name: "当前身份可见的应用目录" });
    expect(resourceLink.getAttribute("href")).toBe("/console/applications/?resource=app-live-checkout");
    expect(within(table).getByText("app-live-checkout")).toBeTruthy();
    expect(within(table).getByText("v7")).toBeTruthy();
    expect(screen.getByText("第 1 个授权窗口")).toBeTruthy();
    expect(screen.getByText(/不包含总数、页大小或权限/)).toBeTruthy();
    expect(screen.queryByRole("searchbox")).toBeNull();
    const size = screen.getByRole("combobox", { name: "每页条数" });
    expect(size.textContent).toBe("10");
    await user.click(size);
    await user.click(screen.getByRole("option", { name: "50" }));
    expect(size.textContent).toBe("50");
    expect(listApplications).toHaveBeenCalledOnce();
    expect(listApplications).toHaveBeenCalledWith("renderer-test-memory-only-session", undefined);
  });

  it("paginates inside each authorized window and rechecks the boundary for a full 50-row page", async () => {
    const directory = (start: number, count: number, nextAfter: string | null): ApplicationDirectoryPage => ({
      items: Array.from({ length: count }, (_, i) => {
        const { application } = liveApplicationReadSnapshot;
        const name = "service-" + String(start + i).padStart(3, "0");
        return { ...application, metadata: { ...application.metadata, id: "app-" + name, name } };
      }), nextAfter
    });
    const first = directory(1, 50, "pc1.first-window");
    const second = directory(51, 50, "pc1.second-window");
    const tail = directory(101, 29, null);
    const listApplications = vi.fn().mockResolvedValueOnce(first).mockResolvedValueOnce(second)
      .mockResolvedValueOnce(tail).mockResolvedValueOnce(second);
    const { user } = await renderConsole({ section: "applications", listApplications });
    const rows = () => within(screen.getByRole("table")).getAllByRole("link").map(item => item.textContent);
    const click = async (name: string) => user.click(screen.getByRole("button", { name }));
    await screen.findByRole("link", { name: "service-001" });
    expect(rows()).toHaveLength(10);
    await click("下一页");
    expect(rows()[0]).toBe("service-011");
    await user.click(screen.getByRole("combobox", { name: "每页条数" }));
    await user.click(screen.getByRole("option", { name: "50" }));
    expect(rows()).toHaveLength(50);
    expect(rows()[0]).toBe("service-001");
    expect(listApplications).toHaveBeenCalledOnce();
    await click("下一个授权窗口");
    await screen.findByRole("link", { name: "service-051" });
    expect(rows()).toHaveLength(50);
    await click("下一个授权窗口");
    await screen.findByRole("link", { name: "service-129" });
    expect(rows()).toHaveLength(29);
    await click("上一个授权窗口");
    await screen.findByRole("link", { name: "service-051" });
    expect(listApplications.mock.calls.map(([, cursor]) => cursor)).toEqual([undefined, first.nextAfter, second.nextAfter, first.nextAfter]);
  });

  it("continues through an empty authorized window and re-authorizes previous windows", async () => {
    const nextAfter = "pc1.Next_window-123";
    const emptyWindow: ApplicationDirectoryPage = { items: [], nextAfter };
    const listApplications = vi.fn()
      .mockResolvedValueOnce(emptyWindow)
      .mockResolvedValueOnce(liveApplicationDirectoryPage)
      .mockResolvedValueOnce(emptyWindow);
    const { user } = await renderConsole({ section: "applications", listApplications });

    expect(await screen.findByText("当前窗口没有可见应用")).toBeTruthy();
    const table = screen.getByRole("table", { name: "当前身份可见的应用目录" });
    expect(within(table).getAllByRole("columnheader")).toHaveLength(4);
    expect(within(table).queryByRole("cell")).toBeNull();
    await user.click(screen.getByRole("button", { name: "下一个授权窗口" }));
    expect(await screen.findByRole("link", { name: "live-checkout" })).toBeTruthy();
    expect(listApplications).toHaveBeenNthCalledWith(2, "renderer-test-memory-only-session", nextAfter);

    await user.click(screen.getByRole("button", { name: "上一个授权窗口" }));
    expect(await screen.findByText("当前窗口没有可见应用")).toBeTruthy();
    expect(screen.getByRole("table", { name: "当前身份可见的应用目录" })).toBe(table);
    expect(within(table).queryByRole("cell")).toBeNull();
    expect(listApplications).toHaveBeenNthCalledWith(3, "renderer-test-memory-only-session", undefined);
  });

  it("discards Application cursor and tenant history when the authenticated reader changes", async () => {
    const nextAfter = "pc1.First_identity_next";
    const listApplications = vi.fn()
      .mockResolvedValueOnce({ items: [], nextAfter } satisfies ApplicationDirectoryPage)
      .mockResolvedValueOnce(liveApplicationDirectoryPage);
    const { user, repository, replaceRepository } = await renderConsole({ section: "applications", listApplications });

    await user.click(await screen.findByRole("button", { name: "下一个授权窗口" }));
    expect(await screen.findByRole("link", { name: "live-checkout" })).toBeTruthy();
    expect(screen.getByText("第 2 个授权窗口")).toBeTruthy();

    const secondIdentityPage: ApplicationDirectoryPage = {
      items: [{
        ...liveApplicationReadSnapshot.application,
        metadata: {
          ...liveApplicationReadSnapshot.application.metadata,
          id: "app-second-identity",
          name: "second-identity",
          scope: { kind: "TENANT", tenantId: "organization-second" }
        }
      }],
      nextAfter: null
    };
    const secondList = vi.fn().mockResolvedValue(secondIdentityPage);
    act(() => replaceRepository({ ...repository, listApplications: secondList }));

    expect(await screen.findByRole("link", { name: "second-identity" })).toBeTruthy();
    expect(screen.getByText("第 1 个授权窗口")).toBeTruthy();
    expect(secondList).toHaveBeenCalledTimes(1);
    expect(secondList).toHaveBeenCalledWith("renderer-test-memory-only-session", undefined);
  });

  it("does not leak MOCK rows when the LIVE Application directory is forbidden", async () => {
    const listApplications = vi.fn().mockRejectedValue(new HttpProblem(403, "PERMISSION_DENIED"));
    await renderConsole({ section: "applications", listApplications });

    expect(await screen.findByRole("heading", { level: 3, name: "无权列出" })).toBeTruthy();
    expect(screen.getByText(/不会确认目录中是否存在资源.*不会回退到体验 MOCK/)).toBeTruthy();
    expect(screen.queryByText("结算 API")).toBeNull();
    expect(screen.queryByRole("table", { name: "当前身份可见的应用目录" })).toBeNull();
  });

  it("keeps a LIVE Application frame stable while the exact product read is pending", async () => {
    navigation.query = "resource=app-live-checkout";
    let resolveRead!: (value: ApplicationReadSnapshot) => void;
    const readApplication = vi.fn(() => new Promise<ApplicationReadSnapshot>((resolve) => { resolveRead = resolve; }));
    await renderConsole({ section: "applications", readApplication });

    expect(screen.getByRole("heading", { level: 1, name: "应用服务" })).toBeTruthy();
    expect(screen.getByRole("heading", { level: 2, name: "应用详情" })).toBeTruthy();
    expect(screen.getByRole("link", { name: "返回应用" })).toBeTruthy();
    expect(screen.getByText("app-live-checkout")).toBeTruthy();
    expect(screen.getByRole("status").textContent).toContain("正在读取这个应用");
    expect(screen.queryByText("organization-test")).toBeNull();
    expect(screen.queryByRole("dialog")).toBeNull();

    await act(async () => resolveRead(liveApplicationReadSnapshot));

    expect(screen.getByRole("heading", { level: 2, name: "live-checkout" })).toBeTruthy();
    expect(screen.getByText("organization-test")).toBeTruthy();
    expect(screen.getByText('"7"')).toBeTruthy();
    expect(screen.queryByRole("heading", { name: "部署与版本" })).toBeNull();
    expect(screen.queryByRole("button", { name: "管理标签" })).toBeNull();
    expect(readApplication).toHaveBeenCalledWith("renderer-test-memory-only-session", "app-live-checkout");
  });

  it("hides exact Application data from the previous authenticated reader before re-reading", async () => {
    navigation.query = "resource=app-live-checkout";
    const readApplication = vi.fn().mockResolvedValue(liveApplicationReadSnapshot);
    const { repository, replaceRepository } = await renderConsole({ section: "applications", readApplication });

    expect(await screen.findByRole("heading", { level: 2, name: "live-checkout" })).toBeTruthy();
    expect(screen.getByText("organization-test")).toBeTruthy();

    let resolveSecond!: (value: ApplicationReadSnapshot) => void;
    const secondRead = vi.fn(() => new Promise<ApplicationReadSnapshot>((resolve) => { resolveSecond = resolve; }));
    act(() => replaceRepository({ ...repository, readApplication: secondRead }));

    expect(screen.getByRole("heading", { level: 2, name: "应用详情" })).toBeTruthy();
    expect(screen.getByRole("status").textContent).toContain("正在读取这个应用");
    expect(screen.queryByText("organization-test")).toBeNull();
    expect(screen.queryByText('"7"')).toBeNull();
    expect(secondRead).toHaveBeenCalledWith("renderer-test-memory-only-session", "app-live-checkout");

    await act(async () => resolveSecond({
      etag: '"8"',
      application: {
        ...liveApplicationReadSnapshot.application,
        metadata: {
          ...liveApplicationReadSnapshot.application.metadata,
          name: "second-reader",
          scope: { kind: "TENANT", tenantId: "organization-second" },
          resourceVersion: 8
        }
      }
    }));

    expect(screen.getByRole("heading", { level: 2, name: "second-reader" })).toBeTruthy();
    expect(screen.getByText("organization-second")).toBeTruthy();
    expect(screen.getByText('"8"')).toBeTruthy();
  });

  it("does not leak LIVE Application metadata or management actions after a forbidden read", async () => {
    navigation.query = "resource=app-live-checkout";
    const readApplication = vi.fn().mockRejectedValue(new HttpProblem(403, "APPLICATION_READ_FORBIDDEN"));
    await renderConsole({ section: "applications", readApplication });

    expect(await screen.findByText(/页面不确认目标是否存在/)).toBeTruthy();
    expect(screen.getByRole("heading", { level: 2, name: "应用详情" })).toBeTruthy();
    expect(screen.getByText("app-live-checkout")).toBeTruthy();
    expect(screen.queryByText("live-checkout")).toBeNull();
    expect(screen.queryByText("organization-test")).toBeNull();
    expect(screen.queryByRole("heading", { name: "部署与版本" })).toBeNull();
    expect(screen.queryByRole("button", { name: "管理标签" })).toBeNull();
  });

  it("retries the same LIVE Application locator after an unavailable exact read", async () => {
    navigation.query = "resource=app-live-checkout";
    const readApplication = vi.fn()
      .mockRejectedValueOnce(new HttpProblem(503, "AUTHORIZATION_UNAVAILABLE"))
      .mockResolvedValueOnce(liveApplicationReadSnapshot);
    const { user } = await renderConsole({ section: "applications", readApplication });

    expect(await screen.findByText(/不会沿用旧数据或开放管理操作/)).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "重新读取" }));

    expect(await screen.findByRole("heading", { level: 2, name: "live-checkout" })).toBe(document.activeElement);
    expect(readApplication).toHaveBeenCalledTimes(2);
    expect(readApplication.mock.calls.every(([, id]) => id === "app-live-checkout")).toBe(true);
  });

  it("rejects an invalid LIVE Application locator locally without making a product request", async () => {
    navigation.query = "resource=app%2Fcheckout";
    const readApplication = vi.fn();
    await renderConsole({ section: "applications", readApplication });

    expect(await screen.findByText(/浏览器没有发起网络请求/)).toBeTruthy();
    expect(screen.getByText("app/checkout")).toBeTruthy();
    expect(readApplication).not.toHaveBeenCalled();
  });

  it("renders an application resource and its product-owned tag snapshot in the content area", async () => {
    navigation.query = "resource=app-checkout-api";
    await renderConsole({ section: "applications", experience: previewExperienceSnapshot });

    expect(screen.getByRole("heading", { level: 1, name: "应用服务" })).toBeTruthy();
    expect(screen.getByRole("heading", { level: 2, name: "结算 API" })).toBeTruthy();
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(screen.getByRole("link", { name: "返回应用" }).getAttribute("href")).toBe("/console/applications/");
    expect(screen.getByText("Application · paas.matrix.xiak.com/v1")).toBeTruthy();
    expect(screen.getByText("org-xiak")).toBeTruthy();
    expect(screen.getByText(/权限服务只决定当前身份能否读取/)).toBeTruthy();
    expect(screen.getByText("体验 MOCK 读取状态 · 读取成功")).toBeTruthy();
    const tags = screen.getByRole("table", { name: "应用资源标签" });
    expect(within(tags).getByText("environment")).toBeTruthy();
    expect(within(tags).getByText("production")).toBeTruthy();
    expect(within(tags).getByText("resource.tag/environment")).toBeTruthy();
    expect(within(tags).getAllByText("未由 Profile 声明")).toHaveLength(2);
    expect(screen.getByText('"app-checkout-api:tags:7"')).toBeTruthy();
    expect(screen.getByText(/策略编辑器不会修改资源标签/)).toBeTruthy();
    expect(screen.getByRole("button", { name: "管理标签" })).toBeTruthy();
    expect(screen.getByRole("heading", { name: "部署与版本" })).toBeTruthy();
    expect(screen.getByRole("table", { name: "部署组件状态" })).toBeTruthy();
    const revisions = screen.getAllByText("revision-checkout-v2-8-0");
    expect(revisions).toHaveLength(2);
    expect(revisions.map((value) => value.closest("dd")?.previousElementSibling?.textContent)).toEqual(["期望修订", "已观察修订"]);
    expect(screen.getByText('"17"')).toBeTruthy();
    expect(screen.getByRole("button", { name: "更新部署" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "更多部署操作" })).toBeTruthy();
  });

  it("keeps the application frame stable and hides unverified data for forbidden and unavailable exact reads", async () => {
    navigation.query = "resource=app-checkout-api";
    const { user } = await renderConsole({ section: "applications", experience: previewExperienceSnapshot });

    const disclosure = screen.getByText("体验 MOCK 读取状态 · 读取成功");
    await user.click(disclosure);
    const scenario = screen.getByRole("combobox", { name: "模拟返回结果" });
    await user.click(scenario);
    await user.click(screen.getByRole("option", { name: "403 · 不确认资源是否存在" }));

    expect(screen.getByRole("heading", { level: 1, name: "应用服务" })).toBeTruthy();
    expect(screen.getByRole("heading", { level: 2, name: "应用详情" })).toBeTruthy();
    expect(screen.getByRole("link", { name: "返回应用" })).toBeTruthy();
    expect(screen.getByText(/页面不确认目标是否存在/)).toBeTruthy();
    expect(screen.queryByText("org-xiak")).toBeNull();
    expect(screen.queryByRole("heading", { name: "部署与版本" })).toBeNull();
    expect(screen.queryByRole("button", { name: "管理标签" })).toBeNull();
    expect(screen.queryByRole("dialog")).toBeNull();

    expect(disclosure.closest("details")?.open).toBe(true);
    expect(screen.getByRole("combobox", { name: "模拟返回结果" })).toBe(scenario);
    await user.click(scenario);
    await user.click(screen.getByRole("option", { name: "503 · 身份服务不可用" }));
    expect(screen.getByText(/页面不会沿用旧数据或开放管理操作/)).toBeTruthy();
    expect(screen.getByRole("button", { name: "重新读取" })).toBeTruthy();
    expect(screen.queryByRole("heading", { name: "部署与版本" })).toBeNull();

    await user.click(screen.getByRole("button", { name: "重新读取" }));
    expect(screen.getByRole("heading", { level: 2, name: "结算 API" })).toBeTruthy();
    expect(screen.getByRole("heading", { name: "部署与版本" })).toBeTruthy();
  });

  it("reviews a deployment update and returns an accepted Operation instead of claiming completion", async () => {
    navigation.query = "resource=app-checkout-api";
    const { user } = await renderConsole({ section: "applications", experience: previewExperienceSnapshot });

    await user.click(screen.getByRole("button", { name: "更新部署" }));
    expect(screen.getByRole("heading", { name: "更新部署" })).toBe(document.activeElement);
    expect(screen.queryByRole("dialog")).toBeNull();
    await user.click(screen.getByRole("combobox", { name: "期望副本" }));
    await user.click(screen.getByRole("option", { name: "3" }));
    await user.click(screen.getByRole("button", { name: "审阅变更" }));

    expect(screen.getByRole("heading", { name: "审阅部署更新" })).toBe(document.activeElement);
    expect(screen.getByText("paas.deployment.update")).toBeTruthy();
    expect(screen.getByText("PUT /v1/deployments/deployment-checkout-production")).toBeTruthy();
    expect(screen.getByText('If-Match: "17"')).toBeTruthy();
    expect(screen.getByText(/revision-checkout-v2-9-0 · 3 个副本/)).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "模拟提交" }));

    const outcome = screen.getByRole("region", { name: "最近一次模拟操作" });
    expect(within(outcome).getByText("operation-preview-deployment-checkout-production-7")).toBeTruthy();
    expect(within(outcome).getByText("UPDATE")).toBeTruthy();
    expect(within(outcome).getByText("202")).toBeTruthy();
    expect(within(outcome).getByText(/principal-lin · AccessKey MOCK-pipeline-key/)).toBeTruthy();
    expect(screen.getByText(/只表示期望状态与 Operation 已持久化/)).toBeTruthy();
    expect(screen.getByText(/部署尚未完成/)).toBeTruthy();
  });

  it("models stop and rollback as distinct reviewed product requests", async () => {
    navigation.query = "resource=app-checkout-api";
    const { user } = await renderConsole({ section: "applications", experience: previewExperienceSnapshot });

    await user.click(screen.getByRole("button", { name: "更多部署操作" }));
    await user.click(screen.getByRole("menuitem", { name: "停止应用" }));
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(screen.getByRole("heading", { name: "审阅停止应用" })).toBe(document.activeElement);
    expect(screen.getByText("paas.deployment.stop")).toBeTruthy();
    expect(screen.getByText("PUT /v1/deployments/deployment-checkout-production")).toBeTruthy();
    expect(screen.getByText(/其他期望字段保持不变/)).toBeTruthy();
    await user.click(screen.getByText("体验其他服务响应"));
    await user.click(screen.getByRole("combobox", { name: "下一次模拟响应" }));
    await user.click(screen.getByRole("option", { name: "412 · 资源版本已变化" }));
    await user.click(screen.getByRole("button", { name: "模拟提交" }));
    expect(screen.getByRole("heading", { name: "停止应用" })).toBe(document.activeElement);
    expect(screen.queryByRole("combobox", { name: "已接受 generation" })).toBeNull();
    await user.click(screen.getByRole("button", { name: "审阅变更" }));
    expect(screen.getByText('If-Match: "18"')).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "取消" }));

    const more = screen.getByRole("button", { name: "更多部署操作" });
    await waitFor(() => expect(more).toBe(document.activeElement));
    await user.click(more);
    await user.click(screen.getByRole("menuitem", { name: "回滚版本" }));
    expect(screen.getByRole("heading", { name: "选择回滚来源" })).toBe(document.activeElement);
    expect(screen.queryByRole("option", { name: /generation 4/ })).toBeNull();
    await user.click(screen.getByRole("button", { name: "审阅变更" }));
    expect(screen.getByText("paas.deployment.rollback")).toBeTruthy();
    expect(screen.getByText("POST /v1/deployments/deployment-checkout-production/rollback")).toBeTruthy();
    expect(screen.getByText(/generation 5 · revision-checkout-v2-7-3/)).toBeTruthy();
  });

  it("reloads a changed Deployment before review and preserves one request identity after an interrupted response", async () => {
    navigation.query = "resource=app-checkout-api";
    const { user } = await renderConsole({ section: "applications", experience: previewExperienceSnapshot });

    await user.click(screen.getByRole("button", { name: "更新部署" }));
    await user.click(screen.getByRole("combobox", { name: "期望副本" }));
    await user.click(screen.getByRole("option", { name: "3" }));
    await user.click(screen.getByRole("button", { name: "审阅变更" }));
    await user.click(screen.getByText("体验其他服务响应"));
    await user.click(screen.getByRole("combobox", { name: "下一次模拟响应" }));
    await user.click(screen.getByRole("option", { name: "412 · 资源版本已变化" }));
    await user.click(screen.getByRole("button", { name: "模拟提交" }));

    expect(screen.getByRole("heading", { name: "更新部署" })).toBe(document.activeElement);
    expect(screen.getByText(/最新 ETag 为 "18"/)).toBeTruthy();
    expect(screen.queryByRole("region", { name: "最近一次模拟操作" })).toBeNull();
    await user.click(screen.getByRole("button", { name: "审阅变更" }));
    expect(screen.getByText('If-Match: "18"')).toBeTruthy();
    const firstRequestId = screen.getAllByText(/^mock-deployment-/)[0]?.textContent;
    expect(firstRequestId).toBeTruthy();

    await user.click(screen.getByText("体验其他服务响应"));
    await user.click(screen.getByRole("combobox", { name: "下一次模拟响应" }));
    await user.click(screen.getByRole("option", { name: "响应中断 · 结果未知" }));
    await user.click(screen.getByRole("button", { name: "模拟提交" }));
    expect(screen.getByText(/不要创建新意图/)).toBeTruthy();
    expect(screen.getAllByText(firstRequestId!)).toHaveLength(1);
    await user.click(screen.getByRole("button", { name: "安全重试同一意图" }));
    const recovered = screen.getByRole("region", { name: "最近一次模拟操作" });
    expect(within(recovered).getByText(firstRequestId!)).toBeTruthy();
    expect(within(recovered).getByText("200")).toBeTruthy();
    expect(within(recovered).getByText("已完成")).toBeTruthy();
    expect(screen.getByText(/不是新的提交/)).toBeTruthy();
  });

  it("does not offer a blind deployment retry for an idempotency mismatch or an active operation", async () => {
    navigation.query = "resource=app-checkout-api";
    const { user } = await renderConsole({ section: "applications", experience: previewExperienceSnapshot });
    await user.click(screen.getByRole("button", { name: "更新部署" }));
    await user.click(screen.getByRole("combobox", { name: "期望副本" }));
    await user.click(screen.getByRole("option", { name: "3" }));
    await user.click(screen.getByRole("button", { name: "审阅变更" }));
    await user.click(screen.getByText("体验其他服务响应"));
    await user.click(screen.getByRole("combobox", { name: "下一次模拟响应" }));
    await user.click(screen.getByRole("option", { name: "409 · 请求意图冲突" }));
    await user.click(screen.getByRole("button", { name: "模拟提交" }));
    expect(screen.getByText(/不要重试/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: /重试同一意图/ })).toBeNull();
    expect(screen.getByRole("button", { name: "返回修改" })).toBeTruthy();
  });

  it("reviews one permission-sensitive application tag change before applying it to the MOCK snapshot", async () => {
    navigation.query = "resource=app-checkout-api";
    const { user } = await renderConsole({ section: "applications", experience: previewExperienceSnapshot });

    await user.click(screen.getByRole("button", { name: "管理标签" }));
    expect(screen.getByRole("heading", { name: "管理资源标签" })).toBe(document.activeElement);
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(screen.getByText("1 个标签键 / 次")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "添加标签" })).toBeNull();

    await user.type(screen.getByLabelText("标签键", { exact: true }), "environment");
    await user.type(screen.getByLabelText("标签值", { exact: true }), "staging");
    await user.click(screen.getByRole("button", { name: "审阅变更" }));

    expect(screen.getByRole("heading", { name: "审阅标签变更" })).toBe(document.activeElement);
    expect(screen.getByText(/后续请求会使用新标签重新判定权限/)).toBeTruthy();
    expect(screen.getByText(/当前浏览器会话中的 MOCK 快照/)).toBeTruthy();
    expect(screen.getByText("production")).toBeTruthy();
    expect(screen.getByText("staging")).toBeTruthy();
    expect(screen.getByText('"app-checkout-api:tags:7"')).toBeTruthy();
    expect(screen.getByText("paas.application-label.set")).toBeTruthy();
    expect(screen.getByText('If-Match: "app-checkout-api:tags:7"')).toBeTruthy();

    await user.click(screen.getByRole("button", { name: "模拟应用" }));
    const tags = screen.getByRole("table", { name: "应用资源标签" });
    expect(within(tags).getByText("staging")).toBeTruthy();
    expect(within(tags).queryByText("production")).toBeNull();
    expect(screen.getAllByText('"app-checkout-api:tags:8"')).toHaveLength(2);
    expect(screen.getByText(/真实资源未改变/)).toBeTruthy();
    const outcome = screen.getByRole("region", { name: "最近一次模拟操作" });
    expect(within(outcome).getByText("operation-preview-app-checkout-api-tags-8")).toBeTruthy();
    expect(within(outcome).getByText("paas.application-label.set")).toBeTruthy();
    expect(within(outcome).getByText("principal-admin")).toBeTruthy();
    expect(within(outcome).getByText(/返回的 ETag 替换旧版本/)).toBeTruthy();
    expect(screen.getByRole("button", { name: "管理标签" })).toBe(document.activeElement);
  });

  it("deletes exactly one application tag and rejects invalid tag keys without advancing", async () => {
    navigation.query = "resource=app-checkout-api";
    const { user } = await renderConsole({ section: "applications", experience: previewExperienceSnapshot });

    await user.click(screen.getByRole("button", { name: "管理标签" }));
    const key = screen.getByLabelText("标签键", { exact: true });
    await user.type(key, "Environment");
    await user.type(screen.getByLabelText("标签值", { exact: true }), "staging");
    await user.click(screen.getByRole("button", { name: "审阅变更" }));
    expect(screen.getByText("请输入符合规则的标签键。")).toBeTruthy();
    await waitFor(() => expect(key).toBe(document.activeElement));
    expect(screen.queryByRole("heading", { name: "审阅标签变更" })).toBeNull();

    await user.click(screen.getByRole("radio", { name: "删除标签" }));
    await user.click(screen.getByRole("combobox", { name: "选择要删除的标签" }));
    await user.click(screen.getByRole("option", { name: "team = commerce" }));
    await user.click(screen.getByRole("button", { name: "审阅变更" }));
    expect(screen.getByRole("heading", { name: "审阅标签变更" })).toBeTruthy();
    expect(screen.getByText("commerce")).toBeTruthy();
    expect(screen.getByText("删除", { selector: "strong" })).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "模拟应用" }));

    const tags = screen.getByRole("table", { name: "应用资源标签" });
    expect(within(tags).queryByText("team")).toBeNull();
    expect(within(tags).queryByText("commerce")).toBeNull();
    expect(within(tags).getByText("environment")).toBeTruthy();
    expect(screen.getAllByText('"app-checkout-api:tags:8"')).toHaveLength(2);
    expect(within(screen.getByRole("region", { name: "最近一次模拟操作" })).getByText("paas.application-label.delete")).toBeTruthy();
  });

  it("reloads a changed application tag snapshot before allowing a version-conflict retry", async () => {
    navigation.query = "resource=app-checkout-api";
    const { user } = await renderConsole({ section: "applications", experience: previewExperienceSnapshot });

    await user.click(screen.getByRole("button", { name: "管理标签" }));
    await user.type(screen.getByLabelText("标签键", { exact: true }), "environment");
    await user.type(screen.getByLabelText("标签值", { exact: true }), "staging");
    await user.click(screen.getByRole("button", { name: "审阅变更" }));
    await user.click(screen.getByText("体验其他服务响应"));
    await user.click(screen.getByRole("combobox", { name: "下一次模拟响应" }));
    await user.click(screen.getByRole("option", { name: "412 · 资源版本已变化" }));
    await user.click(screen.getByRole("button", { name: "模拟应用" }));

    expect(screen.getByText(/系统已重新读取最新标签和 ETag/)).toBeTruthy();
    expect(screen.getByText("external-preview")).toBeTruthy();
    expect(screen.getByText('If-Match: "app-checkout-api:tags:8"')).toBeTruthy();
    expect(screen.queryByRole("region", { name: "最近一次模拟操作" })).toBeNull();
    await user.click(screen.getByRole("button", { name: "基于新版本重新提交" }));

    const outcome = screen.getByRole("region", { name: "最近一次模拟操作" });
    expect(within(outcome).getByText('"app-checkout-api:tags:9"')).toBeTruthy();
    expect(within(screen.getByRole("table", { name: "应用资源标签" })).getByText("staging")).toBeTruthy();
  });

  it("safely replays the same application tag intent after an interrupted response", async () => {
    navigation.query = "resource=app-checkout-api";
    const { user } = await renderConsole({ section: "applications", experience: previewExperienceSnapshot });

    await user.click(screen.getByRole("button", { name: "管理标签" }));
    await user.type(screen.getByLabelText("标签键", { exact: true }), "environment");
    await user.type(screen.getByLabelText("标签值", { exact: true }), "staging");
    await user.click(screen.getByRole("button", { name: "审阅变更" }));
    await user.click(screen.getByText("体验其他服务响应"));
    await user.click(screen.getByRole("combobox", { name: "下一次模拟响应" }));
    await user.click(screen.getByRole("option", { name: "响应中断 · 结果未知" }));
    await user.click(screen.getByRole("button", { name: "模拟应用" }));

    expect(screen.getByText(/不要创建新的变更/)).toBeTruthy();
    expect(screen.getByText('If-Match: "app-checkout-api:tags:7"')).toBeTruthy();
    expect(screen.queryByRole("region", { name: "最近一次模拟操作" })).toBeNull();
    await user.click(screen.getByRole("button", { name: "安全重试同一意图" }));

    expect(screen.getByRole("region", { name: "最近一次模拟操作" })).toBeTruthy();
    expect(screen.getAllByText('"app-checkout-api:tags:8"')).toHaveLength(2);
  });

  it("does not offer a blind retry for rejected application tag outcomes", async () => {
    navigation.query = "resource=app-checkout-api";
    const { user } = await renderConsole({ section: "applications", experience: previewExperienceSnapshot });

    await user.click(screen.getByRole("button", { name: "管理标签" }));
    await user.type(screen.getByLabelText("标签键", { exact: true }), "environment");
    await user.type(screen.getByLabelText("标签值", { exact: true }), "staging");
    await user.click(screen.getByRole("button", { name: "审阅变更" }));
    await user.click(screen.getByText("体验其他服务响应"));
    await user.click(screen.getByRole("combobox", { name: "下一次模拟响应" }));
    await user.click(screen.getByRole("option", { name: "409 · 请求意图冲突" }));
    await user.click(screen.getByRole("button", { name: "模拟应用" }));

    expect(screen.getByText(/原请求标识已经绑定到另一项意图/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: /重试|重新提交/ })).toBeNull();
    expect(screen.getByRole("button", { name: "返回修改" })).toBeTruthy();
  });

  it("does not invent an application resource for an unknown query identifier", async () => {
    navigation.query = "resource=missing";
    await renderConsole({ section: "applications", experience: previewExperienceSnapshot });
    expect(screen.getByText("未找到应用资源")).toBeTruthy();
    expect(screen.queryByRole("table", { name: "应用资源标签" })).toBeNull();
  });

  it("retains entity search parameters through sign-in without accepting a query redirect", async () => {
    navigation.query = "resource=app-live-checkout&returnTo=https%3A%2F%2Foutside.invalid";
    const readApplication = vi.fn().mockResolvedValue(liveApplicationReadSnapshot);
    const { loginDestination } = await renderConsole({ section: "applications", readApplication });
    expect(await screen.findByRole("heading", { name: "live-checkout" })).toBeTruthy();
    expect(readApplication).toHaveBeenCalledWith("renderer-test-memory-only-session", "app-live-checkout");
    expect(loginDestination).toBeUndefined();
    expect(navigation.push).not.toHaveBeenCalled();
  });
});
