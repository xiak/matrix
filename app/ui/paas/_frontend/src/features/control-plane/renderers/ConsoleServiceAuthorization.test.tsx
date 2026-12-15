import { renderConsole, snapshot, liveServiceRoleTemplate } from "./consoleShellFixture";
import { act, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import type { ServiceLinkedRoleRelation, WorkloadRoleBinding } from "@/features/auth/domain/serviceAuthorization";
import { HttpProblem } from "@/infrastructure/http/jsonRequest";
import type { ServiceInstallation } from "../domain/resources";
import type { ControlPlaneRepository } from "../repositories/controlPlaneRepository";
import { previewExperienceSnapshot } from "../repositories/previewExperienceSnapshot";

const liveServiceRoleRelation: ServiceLinkedRoleRelation = {
  role: {
    id: "role-managedservice-reader",
    accountId: "organization-test",
    name: "ManagedServiceInstallationReader",
    description: "Read one installation.",
    tags: [],
    management: "SERVICE_LINKED",
    status: "ACTIVE",
    maxSessionDurationSeconds: 900,
    resourceVersion: 1,
    currentTrustVersionId: "trust-v1",
    createdAt: "2026-08-26T12:00:00Z",
    updatedAt: "2026-08-26T12:00:00Z"
  },
  template: {
    id: liveServiceRoleTemplate.id,
    version: liveServiceRoleTemplate.version,
    contentDigest: liveServiceRoleTemplate.contentDigest
  },
  servicePrincipal: {
    installationId: "installation-paas",
    principalId: "service-paas",
    purpose: "PAAS"
  },
  permissionCeiling: liveServiceRoleTemplate.spec.policyVersion
};

function liveServiceRoleBinding(installationId: string): WorkloadRoleBinding {
  return {
    id: `binding-${installationId}`,
    accountId: "organization-test",
    roleId: liveServiceRoleRelation.role.id,
    template: liveServiceRoleRelation.template,
    workload: { kind: "SERVICE_INSTALLATION", id: installationId },
    status: "ACTIVE",
    resourceVersion: 1,
    createdAt: "2026-08-26T12:00:00Z",
    updatedAt: "2026-08-26T12:00:00Z",
    revokedAt: null
  };
}

describe("ConsoleServiceAuthorization", () => {
  it("starts the isolated service-authorization review from the exact product resource", async () => {
    const installation = {
      id: "pg-test", name: "订单主库", offeringId: "postgresql-18", engineVersion: "18",
      quotaEntitlementId: "quota-primary", regionId: "local-primary", phase: "READY" as const,
      endpoint: "pg-test.service.local:5432", credentialReference: null,
      resourceVersion: 1,
      operation: { id: "operation-test", kind: "PROVISION" as const, phase: "READY" as const, safeFailureCode: null, observedAt: "2026-08-26T12:00:00Z" },
      createdAt: "2026-08-26T12:00:00Z"
    };
    const { user } = await renderConsole({
      section: "installations",
      experience: previewExperienceSnapshot,
      load: vi.fn().mockResolvedValue({ ...snapshot, installations: [installation] })
    });

    const instance = await screen.findByRole("button", { name: "订单主库" });
    await user.click(instance);
    expect(screen.getByRole("heading", { name: "订单主库" })).toBeTruthy();
    expect(screen.getByRole("heading", { name: "服务授权链" })).toBeTruthy();
    expect(screen.getByText("账号未授权")).toBeTruthy();
    expect(screen.getByText("实例未绑定")).toBeTruthy();
    expect(screen.getByText("运行时未观测")).toBeTruthy();

    await user.click(screen.getByRole("button", { name: "审阅服务授权" }));
    expect(screen.getByRole("heading", { name: "审阅服务授权 · 订单主库" })).toBe(document.activeElement);
    expect(screen.getByText("这是产品侧发起授权的信息流预览。实例、账号与权限范围来自当前 MOCK 视图，模板与服务主体仍是示例，最终授权写入尚未接入；不会读取或写入 IAM，也不会产生授权成功状态。")).toBeTruthy();
    expect(screen.getByText("SERVICE_INSTALLATION:pg-test")).toBeTruthy();
    expect(screen.queryByRole("dialog")).toBeNull();

    await user.click(screen.getByRole("button", { name: "下一步" }));
    await waitFor(() => expect(screen.getByRole("heading", { level: 3, name: "核对模板权限上限" })).toBe(document.activeElement));
    expect(screen.getByText("managedservice.service-installation.read")).toBeTruthy();
    expect(screen.getByText(/当前权威范围内全部/)).toBeTruthy();
    expect(screen.queryByText("pg-test")).toBeNull();
    await user.click(screen.getByRole("button", { name: "下一步" }));
    await waitFor(() => expect(screen.getByRole("heading", { level: 3, name: "确认客户同意与撤销边界" })).toBe(document.activeElement));
    const authorize = screen.getByRole("button", { name: "模拟授权服务" }) as HTMLButtonElement;
    expect(authorize.disabled).toBe(false);
    await user.click(authorize);
    expect(screen.getByRole("heading", { name: "订单主库" })).toBeTruthy();
    expect(screen.getByText("账号已授权 · MOCK")).toBeTruthy();
    expect(screen.getByText("当前实例已绑定 · MOCK")).toBeTruthy();
    expect(screen.getByText(/不会调用 IAM、创建角色、写入后端或签发临时凭据/)).toBeTruthy();
    const unbind = screen.getByRole("button", { name: "解除实例授权" });
    expect(unbind).toBe(document.activeElement);

    await user.click(unbind);
    expect(screen.getByRole("heading", { name: "解除实例授权 · 订单主库" })).toBe(document.activeElement);
    expect(screen.getByText("preview.workload-role-binding.pg-test")).toBeTruthy();
    expect(screen.getByText("当前 MOCK 已知 0 个")).toBeTruthy();
    expect(screen.getByText(/账号级 ServiceLinkedRoleAccess 继续有效/)).toBeTruthy();
    expect(screen.getByText(/不承诺立即终止既有会话/)).toBeTruthy();
    expect(screen.queryByRole("dialog")).toBeNull();

    await user.click(screen.getByRole("button", { name: "保留实例授权" }));
    expect(screen.getByRole("button", { name: "解除实例授权" })).toBe(document.activeElement);
    await user.click(screen.getByRole("button", { name: "解除实例授权" }));
    await user.click(screen.getByRole("button", { name: "模拟解除授权" }));
    expect(screen.getByRole("heading", { name: "订单主库" })).toBeTruthy();
    expect(screen.getByText("账号已授权 · MOCK")).toBeTruthy();
    expect(screen.getByText(/已在当前浏览器会话中模拟解除这个实例的精确 binding/)).toBeTruthy();
    expect(screen.getByRole("button", { name: "绑定当前实例" })).toBe(document.activeElement);
  });

  it("keeps one frozen intent for unknown results and rereads changed authorization state", async () => {
    const installation = {
      id: "pg-test", name: "订单主库", offeringId: "postgresql-18", engineVersion: "18",
      quotaEntitlementId: "quota-primary", regionId: "local-primary", phase: "READY" as const,
      endpoint: "pg-test.service.local:5432", credentialReference: null,
      resourceVersion: 1,
      operation: { id: "operation-test", kind: "PROVISION" as const, phase: "READY" as const, safeFailureCode: null, observedAt: "2026-08-26T12:00:00Z" },
      createdAt: "2026-08-26T12:00:00Z"
    };
    const { user } = await renderConsole({
      section: "installations",
      experience: previewExperienceSnapshot,
      load: vi.fn().mockResolvedValue({ ...snapshot, installations: [installation] })
    });

    await user.click(await screen.findByRole("button", { name: "订单主库" }));
    await user.click(screen.getByRole("button", { name: "审阅服务授权" }));
    await user.click(screen.getByRole("button", { name: "下一步" }));
    await user.click(screen.getByRole("button", { name: "下一步" }));
    await user.click(screen.getByRole("combobox", { name: "模拟返回结果" }));
    expect(screen.getByRole("option", { name: /IDEMPOTENCY_CONFLICT/ })).toBeTruthy();
    expect(screen.getByRole("option", { name: /401/ })).toBeTruthy();
    expect(screen.getByRole("option", { name: /400 \/ 415/ })).toBeTruthy();
    await user.click(screen.getByRole("option", { name: /结果未知/ }));
    await user.click(screen.getByRole("button", { name: "模拟授权服务" }));

    expect(screen.getByText("提交结果未知")).toBeTruthy();
    expect(screen.getByText("preview-service-role-bind-pg-test")).toBeTruthy();
    expect(screen.getByText(/不能宣称成功，也不能创建新意图/)).toBeTruthy();
    expect(screen.queryByText("账号已授权 · MOCK")).toBeNull();
    await user.click(screen.getByRole("button", { name: "使用同一请求原样重试" }));
    expect(screen.getByText("账号已授权 · MOCK")).toBeTruthy();
    expect(screen.getByText("当前实例已绑定 · MOCK")).toBeTruthy();

    await user.click(screen.getByRole("button", { name: "解除实例授权" }));
    await user.click(screen.getByRole("combobox", { name: "模拟返回结果" }));
    await user.click(screen.getByRole("option", { name: /SERVICE_ROLE_CONFLICT/ }));
    await user.click(screen.getByRole("button", { name: "模拟解除授权" }));
    expect(screen.getByText("真实授权状态已变化")).toBeTruthy();
    expect(screen.getByText("preview-service-role-unbind-pg-test")).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "返回并重新读取授权状态" }));
    expect(screen.getByText("当前实例已绑定 · MOCK")).toBeTruthy();
    expect(screen.getByRole("button", { name: "解除实例授权" })).toBe(document.activeElement);
  });

  it("keeps one MOCK account relation while binding and unbinding exact resources independently", async () => {
    const installation = (id: string, name: string) => ({
      id, name, offeringId: "postgresql-18", engineVersion: "18",
      quotaEntitlementId: "quota-primary", regionId: "local-primary", phase: "READY" as const,
      endpoint: `${id}.service.local:5432`, credentialReference: null,
      resourceVersion: 1,
      operation: { id: `operation-${id}`, kind: "PROVISION" as const, phase: "READY" as const, safeFailureCode: null, observedAt: "2026-08-26T12:00:00Z" },
      createdAt: "2026-08-26T12:00:00Z"
    });
    const { user } = await renderConsole({
      section: "installations",
      experience: previewExperienceSnapshot,
      load: vi.fn().mockResolvedValue({ ...snapshot, installations: [installation("pg-one", "订单主库"), installation("pg-two", "分析副本")] })
    });
    const authorizeCurrent = async (entryLabel: string) => {
      await user.click(screen.getByRole("button", { name: entryLabel }));
      await user.click(screen.getByRole("button", { name: /审阅服务授权|绑定当前实例/ }));
      await user.click(screen.getByRole("button", { name: "下一步" }));
      await user.click(screen.getByRole("button", { name: "下一步" }));
      await user.click(screen.getByRole("button", { name: "模拟授权服务" }));
    };

    await authorizeCurrent("订单主库");
    await user.click(screen.getByRole("button", { name: "返回服务实例" }));
    await user.click(screen.getByRole("button", { name: "分析副本" }));
    expect(screen.getByText("账号已授权 · MOCK")).toBeTruthy();
    expect(screen.getAllByText("实例未绑定").length).toBeGreaterThan(0);
    await user.click(screen.getByRole("button", { name: "绑定当前实例" }));
    await user.click(screen.getByRole("button", { name: "下一步" }));
    await user.click(screen.getByRole("button", { name: "下一步" }));
    await user.click(screen.getByRole("button", { name: "模拟授权服务" }));
    await user.click(screen.getByRole("button", { name: "返回服务实例" }));

    await user.click(screen.getByRole("button", { name: "订单主库" }));
    await user.click(screen.getByRole("button", { name: "解除实例授权" }));
    expect(screen.getByText("当前 MOCK 已知 1 个")).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "模拟解除授权" }));
    expect(screen.getByText("账号已授权 · MOCK")).toBeTruthy();
    expect(screen.getAllByText("实例未绑定").length).toBeGreaterThan(0);
    await user.click(screen.getByRole("button", { name: "返回服务实例" }));
    await user.click(screen.getByRole("button", { name: "分析副本" }));
    expect(screen.getByText("当前实例已绑定 · MOCK")).toBeTruthy();
  });

  it("re-authorizes the exact live instance before presenting directory data as details", async () => {
    const summary = {
      id: "pg-exact-read", name: "精确读取库", offeringId: "postgresql-18", engineVersion: "18",
      quotaEntitlementId: "quota-primary", regionId: "summary-region", phase: "FAILED" as const,
      endpoint: "must-not-leak-summary.service.local:5432", credentialReference: "must-not-leak-summary-credential",
      resourceVersion: 2,
      operation: { id: "must-not-leak-summary-operation", kind: "PROVISION" as const, phase: "FAILED" as const, safeFailureCode: "SUMMARY_ONLY", observedAt: "2026-08-26T12:00:00Z" },
      createdAt: "2026-08-26T12:00:00Z"
    };
    const detail = {
      ...summary,
      regionId: "local-primary",
      phase: "READY" as const,
      endpoint: "pg-exact-read.service.local:5432",
      credentialReference: null,
      resourceVersion: 3,
      operation: { id: "operation-exact-read", kind: "PROVISION" as const, phase: "READY" as const, safeFailureCode: null, observedAt: "2026-08-26T12:00:04Z" }
    };
    let finishRead!: (value: typeof detail) => void;
    const getInstallation = vi.fn(() => new Promise<typeof detail>((resolve) => { finishRead = resolve; }));
    const inspectServiceAuthorization = vi.fn().mockResolvedValue({ template: liveServiceRoleTemplate, relation: null, binding: null });
    const { user } = await renderConsole({
      section: "installations",
      load: vi.fn().mockResolvedValue({ ...snapshot, installations: [summary] }),
      getInstallation,
      inspectServiceAuthorization
    });

    await user.click(await screen.findByRole("button", { name: "精确读取库" }));

    expect(screen.getByRole("heading", { name: "精确读取库" })).toBeTruthy();
    expect(screen.getByRole("status").textContent).toBe("正在重新鉴权并读取这个准确实例");
    expect(getInstallation).toHaveBeenCalledWith("renderer-test-memory-only-session", "pg-exact-read");
    expect(inspectServiceAuthorization).not.toHaveBeenCalled();
    expect(screen.queryByText("must-not-leak-summary.service.local:5432")).toBeNull();
    expect(screen.queryByText("must-not-leak-summary-operation")).toBeNull();
    expect(screen.queryByText("失败")).toBeNull();
    expect(screen.queryByRole("button", { name: /审阅并授权服务|解除实例授权/ })).toBeNull();

    finishRead(detail);

    expect(await screen.findByText("pg-exact-read.service.local:5432")).toBeTruthy();
    expect(screen.getByText("operation-exact-read")).toBeTruthy();
    expect(screen.queryByText("must-not-leak-summary.service.local:5432")).toBeNull();
    expect(screen.queryByText("must-not-leak-summary-operation")).toBeNull();
    await waitFor(() => expect(inspectServiceAuthorization).toHaveBeenCalledWith(
      "renderer-test-memory-only-session",
      "organization-test",
      "pg-exact-read"
    ));
  });

  it.each(["ready", "revoked"] as const)("refreshes the open instance through a fresh authorized read after polling advances it: %s", async (outcome) => {
    let poll!: () => void;
    const schedule = window.setTimeout.bind(window);
    vi.spyOn(window, "setTimeout").mockImplementation((handler, delay, ...args) => {
      if (delay === 4_000 && typeof handler === "function") {
        poll = () => { handler(...args); };
        return schedule(() => {}, 60_000) as unknown as ReturnType<typeof globalThis.setTimeout>;
      }
      return schedule(handler, delay, ...args) as unknown as ReturnType<typeof globalThis.setTimeout>;
    });
    const pending: ServiceInstallation = {
      id: "logstash-progress", name: "日志安装进度", offeringId: "logstash-8.19", engineVersion: "8.19.23",
      quotaEntitlementId: "quota-logstash", regionId: "local-primary", phase: "PROVISIONING",
      endpoint: null, credentialReference: null, resourceVersion: 2, createdAt: "2026-11-02T08:00:00Z",
      operation: { id: "operation-logstash", kind: "PROVISION", phase: "PROVISIONING", safeFailureCode: null, observedAt: "2026-11-02T08:00:00Z" }
    };
    const listed: ServiceInstallation = { ...pending, phase: "READY", resourceVersion: 3, endpoint: "summary-only.service.local:8080", operation: { ...pending.operation, phase: "READY" } };
    const detail = { ...listed, endpoint: "authorized-detail.service.local:8080" };
    let current = pending;
    const getInstallation = vi.fn<ControlPlaneRepository["getInstallation"]>()
      .mockResolvedValueOnce(pending)
      .mockImplementationOnce(async () => { current = listed; return listed; });
    if (outcome === "revoked") getInstallation.mockRejectedValue(new HttpProblem(403, "PERMISSION_REVOKED"));
    else getInstallation.mockResolvedValue(detail);
    const { user } = await renderConsole({
      section: "installations", getInstallation,
      load: vi.fn(async () => ({ ...snapshot, installations: [current] }))
    });
    await user.click(screen.getByRole("button", { name: "日志安装进度" }));
    await act(async () => { await Promise.resolve(); });
    expect(screen.getAllByText("安装中").length).toBeGreaterThan(0);
    await act(async () => { poll(); });
    expect(screen.getByRole("heading", { name: "日志安装进度" })).toBeTruthy();
    expect(screen.queryByText("summary-only.service.local:8080")).toBeNull();
    if (outcome === "revoked") {
      expect(screen.getByText("详情不可用")).toBeTruthy();
      expect(screen.queryByText("authorized-detail.service.local:8080")).toBeNull();
    } else {
      expect(screen.getByText("authorized-detail.service.local:8080")).toBeTruthy();
      expect(screen.queryByText("安装中")).toBeNull();
    }
    expect(getInstallation.mock.calls.every(([credential, id]) => credential === "renderer-test-memory-only-session" && id === pending.id)).toBe(true);
  });

  it("reviews installation termination in the content region and keeps the submit control stable", async () => {
    const installation: ServiceInstallation = {
      id: "pg-termination-review",
      name: "待终止数据库",
      offeringId: "postgresql-18",
      engineVersion: "18",
      quotaEntitlementId: "quota-primary",
      regionId: "local-primary",
      phase: "READY",
      endpoint: "pg-termination-review.service.local:5432",
      credentialReference: "credential-pg-termination-review",
      resourceVersion: 4,
      createdAt: "2026-08-26T12:00:00Z",
      operation: {
        id: "operation-provision-termination-review",
        kind: "PROVISION",
        phase: "READY",
        safeFailureCode: null,
        observedAt: "2026-08-26T12:00:04Z"
      }
    };
    const accepted: ServiceInstallation = {
      ...installation,
      phase: "TERMINATION_PENDING",
      resourceVersion: 5,
      operation: {
        id: "operation-terminate-review",
        kind: "TERMINATE",
        phase: "PENDING",
        safeFailureCode: null,
        observedAt: "2026-08-26T12:04:00Z"
      }
    };
    let current = installation;
    let acceptTermination!: (value: ServiceInstallation) => void;
    const terminateInstallation = vi.fn(() => new Promise<ServiceInstallation>((resolve) => {
      acceptTermination = (value) => { current = value; resolve(value); };
    }));
    const { user } = await renderConsole({
      section: "installations",
      load: vi.fn(async () => ({ ...snapshot, installations: [current] })),
      getInstallation: vi.fn(async () => current),
      terminateInstallation
    });

    await user.click(await screen.findByRole("button", { name: installation.name }));
    await user.click(await screen.findByRole("button", { name: "审阅终止实例" }));

    expect(screen.queryByRole("dialog")).toBeNull();
    expect(screen.getByRole("heading", { level: 2, name: `终止实例 · ${installation.name}` })).toBeTruthy();
    expect(screen.getByText("确认后平台将异步物理删除这个实例的容器、网络、持久化数据和托管凭据；只有终止完成后才归还配额。已接受请求不等于已经删除完成。")).toBeTruthy();
    const submit = screen.getByRole("button", { name: "确认终止实例" }) as HTMLButtonElement;
    expect(submit.disabled).toBe(true);
    await user.type(screen.getByRole("textbox", { name: "输入实例 ID 以确认" }), installation.id);
    expect(submit.disabled).toBe(false);
    await user.click(submit);

    const submitting = screen.getByRole("button", { name: "正在提交终止请求" }) as HTMLButtonElement;
    expect(submitting.disabled).toBe(true);
    expect(terminateInstallation).toHaveBeenCalledWith(
      "renderer-test-memory-only-session",
      installation.id,
      expect.stringMatching(/^ui-installation-termination-/)
    );

    acceptTermination(accepted);
    expect((await screen.findAllByText("等待终止")).length).toBeGreaterThan(0);
    expect(await screen.findByText(/正在异步清理运行时、网络、数据与凭据/)).toBeTruthy();
  });

  it("confirms an unknown termination through the original public key and independently rereads the instance", async () => {
    const installation: ServiceInstallation = {
      id: "pg-termination-unknown",
      name: "终止结果待确认库",
      offeringId: "postgresql-18",
      engineVersion: "18",
      quotaEntitlementId: "quota-primary",
      regionId: "local-primary",
      phase: "READY",
      endpoint: "pg-termination-unknown.service.local:5432",
      credentialReference: "credential-pg-termination-unknown",
      resourceVersion: 3,
      createdAt: "2026-08-26T12:00:00Z",
      operation: {
        id: "operation-provision-termination-unknown",
        kind: "PROVISION",
        phase: "READY",
        safeFailureCode: null,
        observedAt: "2026-08-26T12:00:04Z"
      }
    };
    const accepted: ServiceInstallation = {
      ...installation,
      phase: "TERMINATION_PENDING",
      resourceVersion: 4,
      operation: {
        id: "operation-terminate-unknown",
        kind: "TERMINATE",
        phase: "PENDING",
        safeFailureCode: null,
        observedAt: "2026-08-26T12:04:00Z"
      }
    };
    const terminateInstallation = vi.fn()
      .mockRejectedValueOnce(new Error("connection ended before a response was observed"));
    const listCommandResults = vi.fn<NonNullable<ControlPlaneRepository["listCommandResults"]>>(async () => [{
      idempotencyKey: terminateInstallation.mock.calls[0]![2], commandType: "INSTALLATION_TERMINATE", inputDigest: `sha256:${"a".repeat(64)}`,
      state: "IN_PROGRESS", target: { kind: "SERVICE_INSTALLATION", id: installation.id }, operation: accepted.operation, bindingId: null, completedAt: null
    }]);
    const getInstallation = vi.fn().mockResolvedValueOnce(installation).mockResolvedValue(accepted);
    const { user } = await renderConsole({
      section: "installations",
      load: vi.fn().mockResolvedValue({ ...snapshot, installations: [installation] }),
      terminateInstallation,
      getInstallation,
      listCommandResults
    });

    await user.click(await screen.findByRole("button", { name: installation.name }));
    await user.click(await screen.findByRole("button", { name: "审阅终止实例" }));
    await user.type(screen.getByRole("textbox", { name: "输入实例 ID 以确认" }), installation.id);
    await user.click(screen.getByRole("button", { name: "确认终止实例" }));

    expect(await screen.findByText(/服务端结果尚未确认/)).toBeTruthy();
    const firstRequestId = terminateInstallation.mock.calls[0]![2];
    await user.click(screen.getByRole("button", { name: "返回实例并保留原请求" }));
    expect(await screen.findByRole("button", { name: "继续处理未确认终止" })).toBeTruthy();
    expect(screen.getByText(new RegExp(firstRequestId))).toBeTruthy();

    await user.click(screen.getByRole("button", { name: "继续处理未确认终止" }));
    await user.click(screen.getByRole("button", { name: "检查原请求结果" }));
    expect(terminateInstallation).toHaveBeenCalledTimes(1);
    expect(listCommandResults).toHaveBeenCalledWith("renderer-test-memory-only-session", "INSTALLATION_TERMINATE");
    await waitFor(() => expect(getInstallation).toHaveBeenCalledTimes(2));
    expect((await screen.findAllByText("等待终止")).length).toBeGreaterThan(0);
  });

  it("keeps a denied live instance read local and retries only the same locator", async () => {
    const installation = {
      id: "pg-denied-read", name: "受限数据库", offeringId: "postgresql-18", engineVersion: "18",
      quotaEntitlementId: "quota-primary", regionId: "local-primary", phase: "READY" as const,
      endpoint: "must-not-leak.service.local:5432", credentialReference: null,
      resourceVersion: 1,
      operation: { id: "operation-denied-read", kind: "PROVISION" as const, phase: "READY" as const, safeFailureCode: null, observedAt: "2026-08-26T12:00:00Z" },
      createdAt: "2026-08-26T12:00:00Z"
    };
    const getInstallation = vi.fn()
      .mockRejectedValueOnce(new HttpProblem(403, "INSTALLATION_READ_FORBIDDEN"))
      .mockResolvedValueOnce(installation);
    const inspectServiceAuthorization = vi.fn();
    const { user } = await renderConsole({
      section: "installations",
      load: vi.fn().mockResolvedValue({ ...snapshot, installations: [installation] }),
      getInstallation,
      inspectServiceAuthorization
    });

    await user.click(await screen.findByRole("button", { name: "受限数据库" }));

    expect(await screen.findByText(/目录中曾出现该实例，并不代表详情读取仍被允许/)).toBeTruthy();
    expect(screen.getByText("详情不可用")).toBeTruthy();
    expect(screen.queryByText("运行中")).toBeNull();
    expect(screen.queryByText("must-not-leak.service.local:5432")).toBeNull();
    expect(inspectServiceAuthorization).not.toHaveBeenCalled();

    await user.click(screen.getByRole("button", { name: "重新读取实例" }));

    expect(await screen.findByText("must-not-leak.service.local:5432")).toBeTruthy();
    expect(getInstallation).toHaveBeenCalledTimes(2);
    expect(getInstallation.mock.calls.every(([, id]) => id === "pg-denied-read")).toBe(true);
  });

  it("keeps live instance chrome stable while only its service-authorization region loads", async () => {
    const installation = {
      id: "pg-test", name: "订单主库", offeringId: "postgresql-18", engineVersion: "18",
      quotaEntitlementId: "quota-primary", regionId: "local-primary", phase: "READY" as const,
      endpoint: "pg-test.service.local:5432", credentialReference: null,
      resourceVersion: 1,
      operation: { id: "operation-test", kind: "PROVISION" as const, phase: "READY" as const, safeFailureCode: null, observedAt: "2026-08-26T12:00:00Z" },
      createdAt: "2026-08-26T12:00:00Z"
    };
    let finishInspection!: (value: Awaited<ReturnType<NonNullable<ControlPlaneRepository["inspectServiceAuthorization"]>>>) => void;
    const inspectServiceAuthorization = vi.fn(() => new Promise<Awaited<ReturnType<NonNullable<ControlPlaneRepository["inspectServiceAuthorization"]>>>>((resolve) => {
      finishInspection = resolve;
    }));
    const { user } = await renderConsole({
      section: "installations",
      load: vi.fn().mockResolvedValue({ ...snapshot, installations: [installation] }),
      inspectServiceAuthorization
    });

    await user.click(await screen.findByRole("button", { name: "订单主库" }));
    expect(screen.getByRole("heading", { name: "订单主库" })).toBeTruthy();
    expect(screen.getByText("pg-test.service.local:5432")).toBeTruthy();
    expect(screen.getByRole("heading", { name: "服务访问授权" })).toBeTruthy();
    expect(screen.getByText("正在核对")).toBeTruthy();
    expect(screen.queryByText("授权服务（等待发布）")).toBeNull();
    await waitFor(() => expect(inspectServiceAuthorization).toHaveBeenCalledTimes(1));

    finishInspection({
      template: {
        id: "managedservice.installation-reader", version: 2, contentDigest: `sha256:${"c".repeat(64)}`, status: "ACTIVE",
        spec: {
          product: "managedservice", servicePurpose: "PAAS", roleName: "ManagedServiceInstallationReader",
          roleDescription: "Read one installation.", maxSessionDurationSeconds: 900,
          policyVersion: { policyId: "system.managedservice-installation-reader", versionId: "version-v1", contentDigest: `sha256:${"b".repeat(64)}` },
          workloads: [{ resourceKind: "SERVICE_INSTALLATION", bindAction: "managedservice.service-installation.service-role.bind", unbindAction: "managedservice.service-installation.service-role.unbind" }]
        }
      },
      relation: null,
      binding: null
    });

    expect(await screen.findByText("待授权")).toBeTruthy();
    expect(screen.getAllByText("待显式授权")).toHaveLength(2);
    expect((screen.getByRole("button", { name: "审阅并授权服务" }) as HTMLButtonElement).disabled).toBe(false);
    expect(inspectServiceAuthorization).toHaveBeenCalledWith("renderer-test-memory-only-session", "organization-test", "pg-test");
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  it("renders an active account relation separately from an unbound live instance", async () => {
    const { user } = await renderConsole({
      section: "installations",
      load: vi.fn().mockResolvedValue({ ...snapshot, installations: [{
        id: "pg-unbound", name: "审计只读库", offeringId: "postgresql-18", engineVersion: "18",
        quotaEntitlementId: "quota-primary", regionId: "local-primary", phase: "READY" as const,
        endpoint: "pg-unbound.service.local:5432", credentialReference: null,
        resourceVersion: 1,
        operation: { id: "operation-unbound", kind: "PROVISION" as const, phase: "READY" as const, safeFailureCode: null, observedAt: "2026-08-26T12:00:00Z" },
        createdAt: "2026-08-26T12:00:00Z"
      }] }),
      inspectServiceAuthorization: vi.fn().mockResolvedValue({
        template: {
          id: "managedservice.installation-reader", version: 2, contentDigest: `sha256:${"c".repeat(64)}`, status: "ACTIVE",
          spec: {
            product: "managedservice", servicePurpose: "PAAS", roleName: "ManagedServiceInstallationReader",
            roleDescription: "Read one installation.", maxSessionDurationSeconds: 900,
            policyVersion: { policyId: "system.managedservice-installation-reader", versionId: "version-v1", contentDigest: `sha256:${"b".repeat(64)}` },
            workloads: [{ resourceKind: "SERVICE_INSTALLATION", bindAction: "managedservice.service-installation.service-role.bind", unbindAction: "managedservice.service-installation.service-role.unbind" }]
          }
        },
        relation: {
          role: {
            id: "role-managedservice-reader", accountId: "organization-test", name: "ManagedServiceInstallationReader",
            description: "Read one installation.", tags: [], management: "SERVICE_LINKED", status: "ACTIVE",
            maxSessionDurationSeconds: 900, resourceVersion: 1, currentTrustVersionId: "trust-v1",
            createdAt: "2026-08-26T12:00:00Z", updatedAt: "2026-08-26T12:00:00Z"
          },
          template: { id: "managedservice.installation-reader", version: 2, contentDigest: `sha256:${"c".repeat(64)}` },
          servicePrincipal: { installationId: "installation-paas", principalId: "service-paas", purpose: "PAAS" },
          permissionCeiling: { policyId: "system.managedservice-installation-reader", versionId: "version-v1", contentDigest: `sha256:${"b".repeat(64)}` }
        },
        binding: null
      })
    });

    await user.click(await screen.findByRole("button", { name: "审计只读库" }));
    expect(await screen.findByText("账号关系有效")).toBeTruthy();
    expect(screen.getAllByText("实例未绑定").length).toBeGreaterThan(0);
    expect(screen.queryByText("当前实例已绑定")).toBeNull();
  });

  it("reviews and binds one live service installation through the product endpoint", async () => {
    const installationId = "pg-live-bind";
    const binding = liveServiceRoleBinding(installationId);
    const inspectServiceAuthorization = vi.fn()
      .mockResolvedValueOnce({ template: liveServiceRoleTemplate, relation: null, binding: null })
      .mockResolvedValue({ template: liveServiceRoleTemplate, relation: liveServiceRoleRelation, binding });
    const bindServiceRole = vi.fn().mockResolvedValue({
      kind: "ServiceRoleBindingReceipt",
      serviceInstallationId: installationId,
      bindingId: binding.id,
      roleId: binding.roleId,
      template: binding.template,
      status: "ACTIVE",
      resourceVersion: 1,
      createdAt: binding.createdAt
    });
    const { user } = await renderConsole({
      section: "installations",
      load: vi.fn().mockResolvedValue({ ...snapshot, installations: [{
        id: installationId, name: "订单主库", offeringId: "postgresql-18", engineVersion: "18",
        quotaEntitlementId: "quota-primary", regionId: "local-primary", phase: "READY" as const,
        endpoint: "pg-live-bind.service.local:5432", credentialReference: null,
        resourceVersion: 1,
        operation: { id: "operation-live-bind", kind: "PROVISION" as const, phase: "READY" as const, safeFailureCode: null, observedAt: "2026-08-26T12:00:00Z" },
        createdAt: "2026-08-26T12:00:00Z"
      }] }),
      inspectServiceAuthorization,
      bindServiceRole
    });

    await user.click(await screen.findByRole("button", { name: "订单主库" }));
    await user.click(await screen.findByRole("button", { name: "审阅并授权服务" }));

    expect(screen.queryByRole("dialog")).toBeNull();
    expect(screen.getByRole("heading", { name: "确认服务访问授权" })).toBeTruthy();
    expect(screen.getByText(`${liveServiceRoleTemplate.id}@v2`)).toBeTruthy();
    expect(screen.getByText(installationId)).toBeTruthy();

    await user.click(screen.getByRole("button", { name: "确认授权" }));
    await waitFor(() => expect(bindServiceRole).toHaveBeenCalledTimes(1));
    const firstCall = bindServiceRole.mock.calls[0];
    expect(firstCall).toBeDefined();
    const [credential, actualInstallationId, command] = firstCall!;
    expect(credential).toBe("renderer-test-memory-only-session");
    expect(actualInstallationId).toBe(installationId);
    expect(command.template).toEqual(liveServiceRoleRelation.template);
    expect(command.requestId).toMatch(/^ui-service-role-bind-/);
    expect(await screen.findByText("当前实例已绑定")).toBeTruthy();
    expect(inspectServiceAuthorization).toHaveBeenCalledTimes(2);
  });

  it("confirms an unknown live authorization by public key without another bind", async () => {
    const installationId = "pg-live-unknown";
    const bindServiceRole = vi.fn()
      .mockRejectedValueOnce(new Error("connection ended before a response was observed"));
    const listCommandResults = vi.fn<NonNullable<ControlPlaneRepository["listCommandResults"]>>(async () => [{
      idempotencyKey: bindServiceRole.mock.calls[0]![2].requestId, commandType: "SERVICE_ROLE_BIND", inputDigest: `sha256:${"b".repeat(64)}`,
      state: "SUCCEEDED", target: { kind: "SERVICE_INSTALLATION", id: installationId }, operation: null, bindingId: `binding-${installationId}`, completedAt: "2026-10-13T12:00:00Z"
    }]);
    const { user } = await renderConsole({
      section: "installations",
      load: vi.fn().mockResolvedValue({ ...snapshot, installations: [{
        id: installationId, name: "结果待确认库", offeringId: "postgresql-18", engineVersion: "18",
        quotaEntitlementId: "quota-primary", regionId: "local-primary", phase: "READY" as const,
        endpoint: "pg-live-unknown.service.local:5432", credentialReference: null,
        resourceVersion: 1,
        operation: { id: "operation-live-unknown", kind: "PROVISION" as const, phase: "READY" as const, safeFailureCode: null, observedAt: "2026-08-26T12:00:00Z" },
        createdAt: "2026-08-26T12:00:00Z"
      }] }),
      inspectServiceAuthorization: vi.fn().mockResolvedValue({ template: liveServiceRoleTemplate, relation: null, binding: null }),
      bindServiceRole,
      listCommandResults
    });

    await user.click(await screen.findByRole("button", { name: "结果待确认库" }));
    await user.click(await screen.findByRole("button", { name: "审阅并授权服务" }));
    await user.click(screen.getByRole("button", { name: "确认授权" }));

    expect(await screen.findByText(/服务端结果尚未确认/)).toBeTruthy();
    const firstCommand = bindServiceRole.mock.calls[0]![2];
    await user.click(screen.getAllByRole("button", { name: "更多操作" })[0]!);
    await user.click(screen.getByRole("menuitem", { name: "恢复原操作" }));
    const summary = JSON.parse((screen.getByLabelText("只读恢复摘要") as HTMLTextAreaElement).value);
    expect(summary.requestId).toBe(firstCommand.requestId);
    expect(summary.owner).toEqual({ accountId: "organization-test", actorKind: "USER", actorId: "principal-test" });
    expect(summary.payload.template).toEqual({ id: "managedservice.installation-reader", version: 2, contentDigest: liveServiceRoleTemplate.contentDigest });
    await user.click(screen.getByRole("button", { name: "关闭恢复原操作" }));
    await user.click(screen.getByRole("button", { name: "返回实例并保留原请求" }));
    expect(await screen.findByRole("button", { name: "继续处理未确认请求" })).toBeTruthy();
    expect(screen.getByText(new RegExp(firstCommand.requestId))).toBeTruthy();

    await user.click(screen.getByRole("button", { name: "继续处理未确认请求" }));
    await user.click(screen.getByRole("button", { name: "检查原请求结果" }));
    expect(await screen.findByText(/服务端已确认匹配的原操作成功/)).toBeTruthy();
    expect(bindServiceRole).toHaveBeenCalledTimes(1);
    expect(listCommandResults).toHaveBeenCalledWith("renderer-test-memory-only-session", "SERVICE_ROLE_BIND");
  });

  it("reviews and revokes only the selected live service binding", async () => {
    const installationId = "pg-live-unbind";
    const binding = liveServiceRoleBinding(installationId);
    const inspectServiceAuthorization = vi.fn()
      .mockResolvedValueOnce({ template: liveServiceRoleTemplate, relation: liveServiceRoleRelation, binding })
      .mockResolvedValue({ template: liveServiceRoleTemplate, relation: liveServiceRoleRelation, binding: null });
    const unbindServiceRole = vi.fn().mockResolvedValue({
      kind: "ServiceRoleUnbindingReceipt",
      serviceInstallationId: installationId,
      bindingId: binding.id,
      roleId: binding.roleId,
      template: binding.template,
      status: "REVOKED",
      resourceVersion: 2,
      createdAt: binding.createdAt,
      revokedAt: "2026-08-26T13:00:00Z"
    });
    const { user } = await renderConsole({
      section: "installations",
      load: vi.fn().mockResolvedValue({ ...snapshot, installations: [{
        id: installationId, name: "待解绑库", offeringId: "postgresql-18", engineVersion: "18",
        quotaEntitlementId: "quota-primary", regionId: "local-primary", phase: "READY" as const,
        endpoint: "pg-live-unbind.service.local:5432", credentialReference: null,
        resourceVersion: 1,
        operation: { id: "operation-live-unbind", kind: "PROVISION" as const, phase: "READY" as const, safeFailureCode: null, observedAt: "2026-08-26T12:00:00Z" },
        createdAt: "2026-08-26T12:00:00Z"
      }] }),
      inspectServiceAuthorization,
      unbindServiceRole
    });

    await user.click(await screen.findByRole("button", { name: "待解绑库" }));
    await user.click(await screen.findByRole("button", { name: "审阅解除实例授权" }));
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(screen.getByRole("heading", { name: "确认解除实例授权" })).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "确认解除授权" }));

    await waitFor(() => expect(unbindServiceRole).toHaveBeenCalledTimes(1));
    const firstCall = unbindServiceRole.mock.calls[0];
    expect(firstCall).toBeDefined();
    const [credential, actualInstallationId, command] = firstCall!;
    expect(credential).toBe("renderer-test-memory-only-session");
    expect(actualInstallationId).toBe(installationId);
    expect(command).toEqual({
      bindingId: binding.id,
      resourceVersion: 1,
      expectedTemplate: liveServiceRoleRelation.template,
      requestId: expect.stringMatching(/^ui-service-role-unbind-/)
    });
    expect((await screen.findAllByText("实例未绑定")).length).toBeGreaterThan(0);
    expect(screen.getByText("账号关系有效")).toBeTruthy();
  });
});
