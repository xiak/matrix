import { renderConsole, navigation, snapshot, liveServiceDefinition, liveServiceDirectory } from "./consoleShellFixture";
import { managedServiceProducts } from "../domain/managedServiceProduct";
import { act, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { previewAccountRepository, previewCredential, previewIamRepository } from "@/features/auth/repositories/previewIamRepository";
import { HttpProblem } from "@/infrastructure/http/jsonRequest";
import { previewServiceActivationStorageKey, writePreviewServiceActivation } from "../application/previewServiceActivation";
import type { ControlPlaneSnapshot, ServiceInstallation } from "../domain/resources";
import type { ControlPlaneRepository } from "../repositories/controlPlaneRepository";
import { previewExperienceSnapshot } from "../repositories/previewExperienceSnapshot";

const liveServiceActivation = {
  service: {
    id: liveServiceDefinition.id,
    revision: liveServiceDefinition.revision,
    contentDigest: liveServiceDefinition.contentDigest
  },
  resourceVersion: 1,
  activatedAt: "2026-10-12T11:00:00.123456Z"
};

describe("ConsoleManagedServices", () => {
  it("does not present the MOCK service-instance directory as an account-wide or IAM-filtered result", async () => {
    const installation = (id: string, name: string) => ({
      id, name, offeringId: "postgresql-18", engineVersion: "18",
      quotaEntitlementId: "quota-primary", regionId: "local-primary", phase: "READY" as const,
      endpoint: `${id}.service.local:5432`, credentialReference: null,
      resourceVersion: 1,
      operation: { id: `operation-${id}`, kind: "PROVISION" as const, phase: "READY" as const, safeFailureCode: null, observedAt: "2026-08-26T12:00:00Z" },
      createdAt: "2026-08-26T12:00:00Z"
    });
    await renderConsole({
      section: "installations",
      experience: previewExperienceSnapshot,
      load: vi.fn().mockResolvedValue({ ...snapshot, installations: [installation("pg-one", "订单主库"), installation("pg-two", "分析副本")] })
    });

    expect(await screen.findByText("当前已加载 2")).toBeTruthy();
    expect(screen.getByText(/本地 fixture，未经过 IAM 实例级授权过滤/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: /批量授权/ })).toBeNull();
  });

  it("keeps product-catalog fixtures distinct from IAM-filtered visibility", async () => {
    await renderConsole({ section: "catalog", experience: previewExperienceSnapshot });

    expect(await screen.findByText(/当前已加载 1 项体验数据/)).toBeTruthy();
    const catalog = screen.getByRole("table", { name: "产品目录" });
    const postgres = within(catalog).getByRole("row", { name: /PostgreSQL 18/ });
    expect(within(postgres).getByRole("heading", { name: "PostgreSQL 18" })).toBeTruthy();
    expect(within(postgres).getByRole("link", { name: "查看规格 · PostgreSQL 18" }).getAttribute("href")).toBe("/console/products/postgresql/specifications/");
    expect(within(postgres).getByRole("link", { name: "进入 PostgreSQL 18 服务" }).getAttribute("href")).toBe("/console/products/postgresql/");
    expect(screen.queryByRole("button", { name: /批量授权/ })).toBeNull();
  });

  it("opens only the selected product's published specifications from the platform catalog", async () => {
    const postgres = snapshot.offerings[0]!;
    const mysql = { ...postgres, id: "mysql-8.4", service: { ...postgres.service, id: "mysql" }, displayName: "MySQL 8.4", engineVersion: "8.4" };
    const getServiceActivation = vi.fn();
    const { user, repository, commitRoute } = await renderConsole({
      section: "catalog", getServiceActivation, load: vi.fn().mockResolvedValue({ offerings: [mysql, postgres] })
    });
    navigation.push.mockImplementation(commitRoute);
    expect(screen.getByRole("heading", { level: 1, name: "产品目录" })).toBeTruthy();
    expect(screen.getByRole("link", { name: "托管服务" }).getAttribute("href")).toBe("/console/catalog/");
    expect(screen.getByText("托管服务", { selector: "strong" })).toBeTruthy();
    expect(await screen.findByRole("heading", { name: "MySQL 8.4" })).toBeTruthy();
    await user.click(screen.getByRole("link", { name: "查看规格 · PostgreSQL 18" }));

    const table = await screen.findByRole("table", { name: "PostgreSQL 18 产品规格" });
    expect(screen.getByRole("heading", { level: 1, name: "产品规格" })).toBeTruthy();
    expect(screen.getByText("云数据库 PostgreSQL", { selector: "strong" })).toBeTruthy();
    expect(within(table).getByRole("row", { name: /开发型.*0.5 vCPU.*1 GiB.*10 GiB/ })).toBeTruthy();
    expect(screen.queryByText("MySQL 8.4")).toBeNull();
    const menu = screen.getByRole("navigation", { name: "控制台导航" });
    expect(within(menu).getByRole("link", { name: "产品规格" }).getAttribute("aria-current")).toBe("page");
    expect(within(menu).getAllByRole("link").every(link => link.getAttribute("href")?.startsWith("/console/products/postgresql/"))).toBe(true);
    expect(getServiceActivation).not.toHaveBeenCalled();
    expect(repository.load).toHaveBeenCalledTimes(1);
    expect(repository.load).toHaveBeenCalledWith("renderer-test-memory-only-session", ["offerings"]);
  });

  it("shows an empty product specification page when only other products are visible", async () => {
    const { repository } = await renderConsole({ section: "catalog", view: "specifications", product: "mysql" });
    expect(await screen.findByRole("heading", { name: "当前产品暂无可见规格" })).toBeTruthy();
    expect(screen.queryByText("PostgreSQL 18")).toBeNull();
    expect(repository.load).toHaveBeenCalledWith("renderer-test-memory-only-session", ["offerings"]);
  });

  it("distinguishes a successful empty product catalog from an unavailable service", async () => {
    await renderConsole({ section: "catalog", load: vi.fn().mockResolvedValue({ ...snapshot, offerings: [] }) });

    expect(await screen.findByText(/产品服务成功返回了空目录/)).toBeTruthy();
    expect(screen.getByText(/当前已加载 0 项/)).toBeTruthy();
    expect(screen.queryByText("服务目录不可用")).toBeNull();
    expect(screen.queryByRole("link", { name: /^进入 .* 服务$/ })).toBeNull();
  });

  it("uses the cached catalog while navigating between managed-service directories", async () => {
    let release!: () => void;
    const heldRoute = { href: "/console/catalog/", ready: false, promise: new Promise<void>(resolve => { release = resolve; }) };
    const { user, repository } = await renderConsole({ section: "installations", experience: previewExperienceSnapshot, heldRoute });
    const menu = screen.getByRole("navigation", { name: "控制台导航" });

    await user.click(within(menu).getByRole("link", { name: /^产品目录/ }));

    expect(screen.getByRole("heading", { level: 1, name: "产品目录" })).toBeTruthy();
    const product = screen.getByRole("heading", { level: 2, name: "PostgreSQL 18" });
    expect(product.closest("[inert]")).toBeTruthy();
    expect(product.closest("[hidden]")).toBeNull();
    expect(screen.queryByText("正在打开产品目录…")).toBeNull();
    expect(repository.load).toHaveBeenCalledTimes(4);

    await act(async () => { heldRoute.ready = true; release(); });
    await waitFor(() => expect(product.closest("[inert]")).toBeNull());
    expect(product.isConnected).toBe(true);
    expect(repository.load).toHaveBeenCalledTimes(4);
  });

  it.each(managedServiceProducts.map(({ id }) => id))("requires explicit account-level MOCK enablement for the %s workspace", async (product) => {
    const { user, repository } = await renderConsole({ section: "catalog", product, experience: previewExperienceSnapshot });
    const enable = await screen.findByRole("button", { name: "同意并开通 · MOCK" });
    expect((enable as HTMLButtonElement).disabled).toBe(true);
    expect(screen.queryByRole("link", { name: /进入实例/ })).toBeNull();
    expect(screen.queryByRole("button", { name: "激活配额" })).toBeNull();
    expect(repository.load).not.toHaveBeenCalled();
    await user.click(screen.getByRole("checkbox", { name: /我已阅读开通说明/ }));
    await user.click(enable);
    expect(await screen.findByRole("link", { name: /进入实例/ })).toBeTruthy();
    const metrics = within(screen.getByRole("region", { name: "产品资源状态" }));
    expect(metrics.getByRole("link", { name: /^可用配额 ·/ }).getAttribute("href")).toBe(`/console/products/${product}/quotas/?scope=available`);
    expect(metrics.getByRole("link", { name: /^就绪实例 ·/ }).getAttribute("href")).toBe(`/console/products/${product}/instances/?scope=ready`);
    expect(repository.load).toHaveBeenCalledTimes(1);
    expect(repository.activateQuota).not.toHaveBeenCalled();
    expect(repository.createInstallation).not.toHaveBeenCalled();
    expect(repository.bindServiceRole).toBeUndefined();
    expect(localStorage.getItem(previewServiceActivationStorageKey)).toContain('"serviceKey":"' + product + '"');
  });

  it("keeps a late resource failure out of the reset first-use flow", async () => {
    let rejectLoad!: (reason: Error) => void;
    const load = vi.fn<ControlPlaneRepository["load"]>(() => new Promise((_resolve, reject) => { rejectLoad = reject; }));
    const { user } = await renderConsole({ section: "catalog", product: "postgresql", experience: previewExperienceSnapshot, load });
    expect(load).not.toHaveBeenCalled();
    await user.click(screen.getByRole("checkbox", { name: /我已阅读开通说明/ }));
    await user.click(screen.getByRole("button", { name: "同意并开通 · MOCK" }));
    await waitFor(() => expect(load).toHaveBeenCalledTimes(1));
    await user.click(screen.getByText("开通场景与重置"));
    await user.click(screen.getByRole("button", { name: "重置此服务开通" }));
    await act(async () => { rejectLoad(new HttpProblem(503, "RESOURCE_UNAVAILABLE")); });
    expect(screen.getByRole("button", { name: "同意并开通 · MOCK" })).toBeTruthy();
    expect(screen.queryByRole("alert")).toBeNull();
    expect(screen.queryByRole("link", { name: /进入实例/ })).toBeNull();
    expect((screen.getByRole("checkbox", { name: /我已阅读开通说明/ }) as HTMLInputElement).checked).toBe(false);
  });

  it("shows resource failures only inside the opened product without reversing activation", async () => {
    const load = vi.fn<ControlPlaneRepository["load"]>().mockRejectedValue(new HttpProblem(503, "RESOURCE_UNAVAILABLE"));
    const { user } = await renderConsole({ section: "catalog", product: "postgresql", experience: previewExperienceSnapshot, load });
    expect(load).not.toHaveBeenCalled();
    expect(screen.queryByRole("alert")).toBeNull();
    await user.click(screen.getByRole("checkbox", { name: /我已阅读开通说明/ }));
    await user.click(screen.getByRole("button", { name: "同意并开通 · MOCK" }));
    expect(await screen.findByRole("heading", { name: "暂时无法读取" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "重试读取" })).toBeTruthy();
    expect(localStorage.getItem(previewServiceActivationStorageKey)).toContain('"serviceKey":"postgresql"');
    expect(screen.queryByRole("button", { name: "重试开通 · MOCK" })).toBeNull();
    await user.click(screen.getByText("开通场景与重置"));
    await user.click(screen.getByRole("button", { name: "重置此服务开通" }));
    expect(screen.getByRole("button", { name: "同意并开通 · MOCK" })).toBeTruthy();
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("presents a managed-service denial as a permission state without a blind retry or stale product data", async () => {
    const load = vi.fn<ControlPlaneRepository["load"]>().mockRejectedValue(
      new HttpProblem(403, "managedservice.authorization.forbidden", "request-product-forbidden")
    );
    const { user } = await renderConsole({ section: "catalog", load });

    expect(await screen.findByRole("heading", { name: "当前身份无权读取" })).toBeTruthy();
    expect(screen.getByText(/联系账号管理员核对授权，授权后重新检查权限/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "重试读取" })).toBeNull();
    expect(screen.queryByRole("heading", { name: "PostgreSQL 18" })).toBeNull();
    expect(screen.getByRole("link", { name: "进入访问管理" }).getAttribute("href")).toBe("/console/access/");

    await user.click(screen.getByRole("button", { name: "复制诊断信息" }));
    expect(await navigator.clipboard.readText()).toBe(JSON.stringify({
      requestId: "request-product-forbidden",
      status: 403,
      code: "managedservice.authorization.forbidden"
    }, null, 2));
  });

  it("distinguishes a missing managed-service route from denial and service activation", async () => {
    const load = vi.fn<ControlPlaneRepository["load"]>().mockRejectedValue(
      new HttpProblem(404, "managedservice.route.notfound", "request-route-missing")
    );
    await renderConsole({ section: "regions", load });

    expect(await screen.findByRole("heading", { name: "当前功能不可用" })).toBeTruthy();
    expect(screen.getByText(/不代表服务未开通或当前身份被拒绝/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "重试读取" })).toBeNull();
    expect(screen.queryByRole("link", { name: "进入访问管理" })).toBeNull();
  });

  it("retries only a temporary managed-service read and replaces the failure with authoritative content", async () => {
    const load = vi.fn<ControlPlaneRepository["load"]>()
      .mockRejectedValueOnce(new HttpProblem(503, "managedservice.temporarily-unavailable", "request-product-retry"))
      .mockImplementation(async (_credential, resources) => Object.fromEntries(resources.map((resource) => [resource, snapshot[resource]])));
    const { user } = await renderConsole({ section: "catalog", load });

    expect(await screen.findByRole("heading", { name: "暂时无法读取" })).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "重试读取" }));

    expect(await screen.findByRole("heading", { name: "PostgreSQL 18" })).toBeTruthy();
    expect(screen.queryByRole("heading", { name: "暂时无法读取" })).toBeNull();
    expect(load).toHaveBeenCalledTimes(2);
  });

  it("guards product subroutes and keeps enablement separate from IAM grants and resource authority", async () => {
    const { user, repository } = await renderConsole({
      section: "installations", product: "postgresql", experience: previewExperienceSnapshot,
      accountRepository: previewAccountRepository, iamRepository: previewIamRepository
    });
    const before = await previewAccountRepository.workspace!.read(previewCredential);
    expect(await screen.findByRole("button", { name: "同意并开通 · MOCK" })).toBeTruthy();
    expect(screen.queryByRole("heading", { name: "组织服务实例" })).toBeNull();
    expect(screen.queryByRole("button", { name: "安装服务" })).toBeNull();
    expect(repository.load).not.toHaveBeenCalled();
    await user.click(screen.getByText("开通场景与重置"));
    await user.click(screen.getByRole("combobox", { name: "身份与权限场景" }));
    await user.click(screen.getByRole("option", { name: "子用户 · 仅获开通授权" }));
    await user.click(screen.getByRole("checkbox", { name: /我已阅读开通说明/ }));
    await user.click(screen.getByRole("button", { name: "同意并开通 · MOCK" }));
    expect(await screen.findByText(/尚未获得资源操作权限/)).toBeTruthy();
    expect(screen.queryByRole("heading", { name: "组织服务实例" })).toBeNull();
    expect(screen.queryByRole("button", { name: "安装服务" })).toBeNull();
    expect(await previewAccountRepository.workspace!.read(previewCredential)).toEqual(before);
    expect(repository.load).not.toHaveBeenCalled();
    expect(repository.activateQuota).not.toHaveBeenCalled();
    expect(repository.createInstallation).not.toHaveBeenCalled();

    await user.click(screen.getByRole("combobox", { name: "身份与权限场景" }));
    await user.click(screen.getByRole("option", { name: "子用户 · 仅获资源权限" }));
    expect(await screen.findByRole("heading", { name: "组织服务实例" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "安装服务" })).toBeTruthy();
    expect(repository.load).toHaveBeenCalled();
    await user.click(screen.getByRole("button", { name: "重置此服务开通" }));
    expect(await screen.findByText(/当前身份没有开通资格/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "安装服务" })).toBeNull();
  });

  it.each(managedServiceProducts.map(({ id }) => id))("routes each catalog row using the backend %s service reference", async (serviceId) => {
    await renderConsole({ section: "catalog", load: vi.fn().mockResolvedValue({ ...snapshot, offerings: [{
      ...snapshot.offerings[0]!, service: { ...snapshot.offerings[0]!.service, id: serviceId }
    }] }) });
    expect((await screen.findByRole("link", { name: "进入 PostgreSQL 18 服务" })).getAttribute("href")).toBe(`/console/products/${serviceId}/`);
  });

  it("reaches the LIVE first-use gate from the catalog before admitting product data", async () => {
    const listServiceDefinitions = vi.fn().mockResolvedValue(liveServiceDirectory(true));
    const getServiceActivation = vi.fn().mockRejectedValue(new HttpProblem(404, "NOT_FOUND"));
    const activateService = vi.fn().mockResolvedValue(liveServiceActivation);
    const { user, repository } = await renderConsole({ section: "catalog", listServiceDefinitions, getServiceActivation, activateService,
      heldRoute: { href: "/console/products/postgresql/", ready: true, promise: Promise.resolve() }
    });
    const entry = await screen.findByRole("link", { name: "进入 PostgreSQL 18 服务" });
    expect(entry.getAttribute("href")).toBe("/console/products/postgresql/");
    expect(listServiceDefinitions).not.toHaveBeenCalled();
    expect(repository.load).toHaveBeenCalledTimes(1);
    await user.click(entry);
    expect(await screen.findByRole("button", { name: "开通服务" })).toBeTruthy();
    expect(repository.load).toHaveBeenCalledTimes(1);
    expect(getServiceActivation).toHaveBeenCalledWith("renderer-test-memory-only-session", "postgresql");
    await user.click(screen.getByRole("button", { name: "开通服务" }));
    expect(await screen.findByRole("link", { name: /进入实例/ })).toBeTruthy();
    expect(activateService).toHaveBeenCalledWith("renderer-test-memory-only-session", liveServiceActivation.service, expect.stringMatching(/^ui-service-activation-/));
    expect(repository.load).toHaveBeenCalledTimes(2);
  });

  it("uses the LIVE directory capability for direct permission-only activation and ignores browser MOCK consent", async () => {
    writePreviewServiceActivation(localStorage, {
      accountId: "organization-test", serviceKey: "postgresql", termsVersion: "mock-v1", acceptedBy: "principal-test",
      acceptedAt: "2026-10-12T01:00:00.000Z", enabledAt: "2026-10-12T01:00:00.000Z"
    });
    const listServiceDefinitions = vi.fn().mockResolvedValue(liveServiceDirectory(true));
    const getServiceActivation = vi.fn().mockRejectedValue(new HttpProblem(404, "NOT_FOUND"));
    const activateService = vi.fn().mockResolvedValue(liveServiceActivation);
    const { user, repository } = await renderConsole({
      section: "catalog", product: "postgresql", listServiceDefinitions, getServiceActivation, activateService
    });

    expect(await screen.findByRole("button", { name: "开通服务" })).toBeTruthy();
    expect(screen.queryByRole("button", { name: "同意并开通 · MOCK" })).toBeNull();
    expect(screen.queryByRole("checkbox")).toBeNull();
    expect(screen.getByText(/不会创建服务角色/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "激活配额" })).toBeNull();
    expect(screen.queryByText("开通场景与重置")).toBeNull();
    expect(repository.activateQuota).not.toHaveBeenCalled();
    expect(repository.load).not.toHaveBeenCalled();
    await user.click(screen.getByRole("button", { name: "开通服务" }));
    expect(await screen.findByRole("link", { name: /进入实例/ })).toBeTruthy();
    expect(activateService).toHaveBeenCalledWith(
      "renderer-test-memory-only-session",
      liveServiceActivation.service,
      expect.stringMatching(/^ui-service-activation-/)
    );
    expect(repository.load).toHaveBeenCalledTimes(1);
  });

  it.each(["gitea", "zot"] as const)("opens an active %s workspace from its service reference without reactivating or provisioning", async (product) => {
    const definition = { ...liveServiceDefinition, id: product, displayName: product, revision: 2, contentDigest: "sha256:" + "a".repeat(64) };
    const service = { id: product, revision: definition.revision, contentDigest: definition.contentDigest };
    const listServiceDefinitions = vi.fn().mockResolvedValue({ ...liveServiceDirectory(true), services: [liveServiceDefinition, definition] });
    const getServiceActivation = vi.fn().mockResolvedValue({ ...liveServiceActivation, service });
    const { repository } = await renderConsole({ section: "catalog", product, listServiceDefinitions, getServiceActivation, activateService: vi.fn() });
    expect((await screen.findByRole("link", { name: /进入实例/ })).getAttribute("href")).toBe(`/console/products/${product}/instances/`);
    expect(repository.activateService).not.toHaveBeenCalled();
    expect(repository.createInstallation).not.toHaveBeenCalled();
  });

  it("keeps activation denied when the exact LIVE capability is unavailable", async () => {
    const { repository } = await renderConsole({
      section: "catalog",
      product: "postgresql",
      listServiceDefinitions: vi.fn().mockResolvedValue(liveServiceDirectory(false)),
      getServiceActivation: vi.fn().mockRejectedValue(new HttpProblem(404, "NOT_FOUND"))
    });
    expect(await screen.findByText(/当前身份没有开通资格/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "开通服务" })).toBeNull();
    expect(repository.load).not.toHaveBeenCalled();
  });

  it("does not block an independently authorized resource page when activation reads are forbidden", async () => {
    const { repository } = await renderConsole({
      section: "catalog",
      product: "postgresql",
      listServiceDefinitions: vi.fn().mockResolvedValue(liveServiceDirectory(false)),
      getServiceActivation: vi.fn().mockRejectedValue(new HttpProblem(403, "PERMISSION_DENIED"))
    });
    expect(await screen.findByRole("link", { name: /进入实例/ })).toBeTruthy();
    expect(repository.load).toHaveBeenCalledTimes(1);
    expect(screen.queryByRole("button", { name: "开通服务" })).toBeNull();
  });

  describe("quota recovery in the original window", () => {
    it.each([false, true])("rereads authoritative quota data after UNKNOWN with read failure=%s and never resubmits activation", async failRead => {
      let serverCommitted = false; let originalRequest = "";
      const recoveredQuota = { ...snapshot.entitlements[0]!, id: "quota-recovered", reservedCount: 0, consumedCount: 0 };
      const activateQuota = vi.fn<ControlPlaneRepository["activateQuota"]>(async (_credential, _command, requestId) => {
        serverCommitted = true; originalRequest = requestId;
        throw new HttpProblem(503, "SYNTHETIC_LOST_RESPONSE");
      });
      const load = vi.fn<ControlPlaneRepository["load"]>(async (_credential, resources) => {
        if (failRead && resources.length === 1 && resources[0] === "entitlements") throw new HttpProblem(503, "SYNTHETIC_READ_FAILURE");
        return { ...snapshot, entitlements: serverCommitted ? [recoveredQuota] : [] };
      });
      const listCommandResults = vi.fn<NonNullable<ControlPlaneRepository["listCommandResults"]>>(async () => [{
        idempotencyKey: originalRequest, commandType: "QUOTA_ACTIVATE", inputDigest: `sha256:${"d".repeat(64)}`,
        state: "SUCCEEDED", target: { kind: "QUOTA_ENTITLEMENT", id: recoveredQuota.id }, operation: null, bindingId: null,
        completedAt: new Date().toISOString()
      }]);
      const { user } = await renderConsole({ section: "quotas", openWorkspace: true, activateQuota, listCommandResults, load });
      const confirm = screen.getByRole("button", { name: "确认激活配额" });
      await user.click(confirm);
      await waitFor(() => expect((confirm as HTMLButtonElement).disabled).toBe(true));
      await user.click(screen.getByRole("button", { name: "检查原请求结果" }));
      await screen.findByText(/服务端已确认匹配的原操作成功/);
      await waitFor(() => expect(screen.queryByRole("button", { name: "确认激活配额" })).toBeNull());
      expect(!confirm.isConnected || confirm.closest("[inert]")).toBeTruthy();
      expect(activateQuota).toHaveBeenCalledTimes(1);
      expect(listCommandResults).toHaveBeenCalledWith("renderer-test-memory-only-session", "QUOTA_ACTIVATE");
      expect(load).toHaveBeenLastCalledWith("renderer-test-memory-only-session", ["entitlements"]);
      if (failRead) {
        expect(await screen.findByText("托管服务控制面暂时不可用，未展示任何模拟资源。")).toBeTruthy();
        expect(screen.queryByText("尚未激活服务配额")).toBeNull();
        expect(screen.getByRole("main").textContent).not.toContain("已激活1");
      } else {
        await waitFor(() => expect(screen.getByRole("main").textContent).toContain("已激活1"));
        expect(screen.getByRole("main").textContent).toContain("使用中0");
        expect(screen.getByRole("main").textContent).toContain("可用1");
        expect(screen.queryByText("尚未激活服务配额")).toBeNull();
      }
      expect(navigation.replace).not.toHaveBeenCalled();
    });
  });

  it("uses a valid native installation ID pattern with the same admitted IDs as the form", async () => {
    const { user } = await renderConsole({ section: "installations", openWorkspace: true });
    const input = await screen.findByLabelText("实例 ID") as HTMLInputElement;
    const nativePattern = new RegExp(`^(?:${input.pattern})$`, "v");
    const submit = screen.getByRole("button", { name: "提交安装任务" }) as HTMLButtonElement;

    for (const id of ["pg-primary", "pg_primary", "pg.primary", "pg01"]) {
      await user.clear(input);
      await user.type(input, id);
      expect(nativePattern.test(id)).toBe(true);
      expect(submit.disabled).toBe(false);
    }
    for (const id of ["x", "Pg-primary", "pg/primary", "pg primary", "pg-"]) {
      await user.clear(input);
      await user.type(input, id);
      expect(nativePattern.test(id)).toBe(false);
      expect(submit.disabled).toBe(true);
    }
  });

  it.each(["kibana", "logstash"] as const)("requires a current Elasticsearch observation for connected %s", async (product) => {
    const offeringId = `${product}-8.19`;
    const dependency: ServiceInstallation = {
      id: "es-ready", name: "业务搜索", offeringId: "elasticsearch-8.19", engineVersion: "8.19.23",
      regionId: "local-primary", quotaEntitlementId: "quota-es", phase: "READY", resourceVersion: 3,
      endpoint: "http://127.0.0.1:29200", credentialReference: "credential-es", createdAt: "2026-11-02T00:00:00Z",
      operation: { id: "operation-es", kind: "PROVISION", phase: "READY", safeFailureCode: null, observedAt: "2026-11-02T00:00:00Z" }
    };
    let current: ControlPlaneSnapshot = { ...snapshot,
      offerings: [{ ...snapshot.offerings[0]!, id: offeringId, service: { ...snapshot.offerings[0]!.service, id: product },
        displayName: product, engineFamily: product, engineVersion: "8.19.23" }],
      entitlements: [{ ...snapshot.entitlements[0]!, offeringId }],
      installations: [dependency,
        { ...dependency, id: "es-wrong-region", name: "其他区域", regionId: "other-region" },
        { ...dependency, id: "es-wrong-version", name: "其他版本", engineVersion: "8.19.22" },
        { ...dependency, id: "es-not-ready", name: "尚未就绪", phase: "PENDING" },
        { ...dependency, id: "mysql-not-es", name: "其他产品", offeringId: "mysql-8.4" }]
    };
    const createInstallation = vi.fn<ControlPlaneRepository["createInstallation"]>(async (_credential, command) => ({
      ...dependency, ...command, engineVersion: "8.19.23", phase: "PENDING", endpoint: null, credentialReference: null,
      operation: { ...dependency.operation, id: "operation-k", phase: "PENDING" }
    }));
    const { user } = await renderConsole({ section: "installations", openWorkspace: true,
      load: vi.fn(async () => structuredClone(current)), createInstallation });
    const submit = screen.getByRole("button", { name: "提交安装任务" }) as HTMLButtonElement;
    if (product === "logstash") {
      expect(submit.disabled).toBe(false);
      expect(screen.queryByRole("combobox", { name: "Elasticsearch 实例" })).toBeNull();
      await user.click(screen.getByRole("combobox", { name: "日志输出目标" }));
      await user.click(screen.getByRole("option", { name: "受管 Elasticsearch" }));
    }
    expect(submit.disabled).toBe(true);
    expect(screen.getByText(/连接需要目标实例的使用权限/)).toBeTruthy();
    await user.click(screen.getByRole("combobox", { name: "Elasticsearch 实例" }));
    expect(within(screen.getByRole("listbox")).getAllByRole("option")).toHaveLength(1);
    await user.click(screen.getByRole("option", { name: "业务搜索 · es-ready" }));
    expect(submit.disabled).toBe(false);
    current = { ...current, installations: current.installations.map((item) => item.id === dependency.id ? { ...item, resourceVersion: 4 } : item) };
    await user.click(screen.getByRole("button", { name: "刷新可用实例" }));
    expect(await screen.findByText("所选实例已变化或不再匹配，请刷新列表并重新选择。")).toBeTruthy();
    expect(submit.disabled).toBe(true);
    await user.click(submit);
    expect(createInstallation).not.toHaveBeenCalled();
    await user.click(screen.getByRole("combobox", { name: "Elasticsearch 实例" }));
    await user.click(screen.getByRole("option", { name: "业务搜索 · es-ready" }));
    await user.click(submit);
    await waitFor(() => expect(createInstallation).toHaveBeenCalledWith("renderer-test-memory-only-session", {
      id: "service-primary", name: "service-primary", offeringId, quotaEntitlementId: "quota-primary",
      regionId: "local-primary", elasticsearch: { installationId: "es-ready", resourceVersion: 4 }
    }, expect.stringMatching(/^ui-install-/)));
    const created = await screen.findByRole("row", { name: /service-primary/ });
    expect(within(created).getByText("排队中")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "提交安装任务" })).toBeNull();
  });

  it("explains how to obtain an eligible Elasticsearch when the Kibana dependency list is empty", async () => {
    await renderConsole({ section: "installations", openWorkspace: true, load: vi.fn().mockResolvedValue({ ...snapshot,
      offerings: [{ ...snapshot.offerings[0]!, id: "kibana-8.19", engineVersion: "8.19.23" }],
      entitlements: [{ ...snapshot.entitlements[0]!, offeringId: "kibana-8.19" }]
    }) });
    expect(screen.getByText("没有匹配的 Elasticsearch。请先安装同版本、同区域的实例，确认拥有查看和使用权限，再刷新列表。")).toBeTruthy();
    expect((screen.getByRole("button", { name: "提交安装任务" }) as HTMLButtonElement).disabled).toBe(true);
  });

  it("shows the instance list first and opens setup only through the named installation action", async () => {
    const { user } = await renderConsole({ section: "installations" });
    const install = await screen.findByRole("button", { name: "安装服务" });
    const workspace = document.getElementById("console-workspace");
    expect(install.getAttribute("aria-expanded")).toBe("false");
    expect(screen.queryByRole("button", { name: "提交安装任务" })).toBeNull();
    expect(workspace?.querySelector("form")).toBeNull();

    await user.click(install);
    const collapse = await screen.findByRole("button", { name: "收起安装配置" });
    expect(collapse.getAttribute("aria-expanded")).toBe("true");
    expect(screen.getByRole("button", { name: "提交安装任务" })).toBeTruthy();
    const name = screen.getByLabelText("显示名称") as HTMLInputElement;
    await user.clear(name);
    await user.type(name, "复核中的数据库");

    await user.click(collapse);

    expect(install.getAttribute("aria-expanded")).toBe("false");
    expect(screen.queryByRole("button", { name: "提交安装任务" })).toBeNull();
    expect(workspace?.querySelector("form")).toBeTruthy();

    await user.click(install);
    expect((screen.getByLabelText("显示名称") as HTMLInputElement).value).toBe("复核中的数据库");
  });
});
