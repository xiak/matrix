import { renderConsole as renderPage, navigation, snapshot, liveServiceDirectory, liveApplicationDirectoryPage, liveServiceRoleTemplate } from "./consoleShellFixture";
import { ConsoleHeader } from "./ConsoleHeader";
import { act, fireEvent, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import type { IamRepository } from "@/features/auth/repositories/iamRepository";
import { HttpProblem } from "@/infrastructure/http/jsonRequest";
import { AUDIT_API_VERSION } from "@/features/audit/domain/audit";
import type { ServiceInstallation } from "../domain/resources";
import type { ControlPlaneRepository } from "../repositories/controlPlaneRepository";
import { AuditWorkspace } from "@/features/audit/renderers/AuditWorkspace";

const renderConsole = (options: Parameters<typeof renderPage>[0]) =>
  renderPage(options, { header: ConsoleHeader, auditWorkspace: AuditWorkspace });

describe("ConsoleShellRenderer", () => {
  describe("role exit from a business route", () => {
    function selfService(overrides: Partial<NonNullable<IamRepository["roleSelfService"]>> = {}): NonNullable<IamRepository["roleSelfService"]> {
      const role = {
        roleId: "role-support-reader", accountId: "organization-test", name: "Signed UI Support Reader", status: "ACTIVE" as const,
        maxSessionDurationSeconds: 3600, resourceVersion: 4,
        capability: { action: "iam.role.assume" as const, resource: { kind: "ROLE" as const, id: "role-support-reader" }, available: true as const, restrictionReason: null }
      };
      const active = {
        id: "role-session-reader", accountId: role.accountId, roleId: role.roleId, sourceUserId: "principal-test", status: "ACTIVE" as const,
        issuedAt: new Date(Date.now() - 30_000).toISOString(), expiresAt: new Date(Date.now() + 3_600_000).toISOString(), revokedAt: null
      };
      const revoked = { ...active, status: "REVOKED" as const, revokedAt: new Date().toISOString() };
      return {
        listAssumable: vi.fn(async () => ({ accountId: role.accountId, sourceUserId: active.sourceUserId, items: [role], nextAfter: null })),
        assume: vi.fn(async () => ({ outcome: "APPLIED" as const, session: active, credential: "synthetic-role-bearer" })),
        readByRequest: vi.fn(async () => active), revokeByRequest: vi.fn(async () => revoked),
        currentIdentity: vi.fn(async () => ({ session: active, account: { id: role.accountId, displayName: "Xiak" }, role: { id: role.roleId, name: role.name }, sourceUser: { id: active.sourceUserId, loginName: "admin", displayName: "Source member" } })),
        logout: vi.fn(async () => revoked), revalidateSource: vi.fn(async () => undefined), ...overrides
      };
    }

    async function enterAudit(service: NonNullable<IamRepository["roleSelfService"]>, roleStatus: 401 | 403 = 403) {
      const fetchAudit = vi.fn(async (path: RequestInfo | URL, init?: RequestInit) => {
        if (String(path) !== "/api/audit/v1/records:query") throw new Error("Unexpected test API request");
        const role = new Headers(init?.headers).get("Authorization") === "Bearer synthetic-role-bearer";
        return new Response(JSON.stringify(role
          ? { code: roleStatus === 401 ? "SESSION_EXPIRED" : "PERMISSION_DENIED" }
          : { apiVersion: AUDIT_API_VERSION, kind: "AuditRecordPage", tenantId: "organization-test", records: [] }), {
          status: role ? roleStatus : 200,
          headers: { "Content-Type": "application/json" }
        });
      });
      vi.stubGlobal("fetch", fetchAudit);
      const sourceLogout = vi.fn(async () => undefined);
      const result = await renderConsole({ section: "access", view: "role-access", roleSelfService: service, logout: sourceLogout });
      await result.user.click(await screen.findByRole("button", { name: "审阅并承担 Signed UI Support Reader" }));
      await result.user.click(screen.getByRole("button", { name: "承担角色" }));
      await screen.findByRole("heading", { name: "当前角色身份" });
      await act(async () => result.commitRoute("/console/audit/"));
      if (roleStatus === 401) await screen.findByRole("button", { name: "验证并返回用户模式" });
      else await screen.findByText("当前身份没有 audit.record.read 或 audit.integrity.verify 权限。");
      navigation.push.mockClear(); navigation.replace.mockClear();
      return { ...result, fetchAudit, sourceLogout };
    }

    it("keeps the verified Role credential across product-directory navigation to Applications", async () => {
      const service = selfService();
      const listServiceDefinitions = vi.fn().mockResolvedValue(liveServiceDirectory(false));
      const listApplications = vi.fn(async (credential: string) => {
        expect(credential).toBe("synthetic-role-bearer");
        return liveApplicationDirectoryPage;
      });
      const result = await renderConsole({
        section: "access",
        view: "role-access",
        roleSelfService: service,
        listServiceDefinitions,
        listApplications
      });
      await result.user.click(await screen.findByRole("button", { name: "审阅并承担 Signed UI Support Reader" }));
      await result.user.click(screen.getByRole("button", { name: "承担角色" }));
      await screen.findByRole("heading", { name: "当前角色身份" });

      await result.user.click(screen.getByRole("button", { name: "打开产品与服务" }));
      const directory = screen.getByRole("dialog", { name: "云产品入口" });
      const applications = within(directory).getByRole("link", { name: /应用托管/ });
      expect(applications.getAttribute("href")).toBe("/console/applications/");
      await result.user.click(applications);

      expect(navigation.push).toHaveBeenCalledWith("/console/applications/", { scroll: false });
      expect(screen.queryByRole("dialog", { name: "云产品入口" })).toBeNull();
      await act(async () => result.commitRoute("/console/applications/"));
      expect(await screen.findByRole("table", { name: "当前身份可见的应用目录" })).toBeTruthy();
      expect(listApplications).toHaveBeenCalledWith("synthetic-role-bearer", undefined);
      expect(listServiceDefinitions).toHaveBeenCalledWith("synthetic-role-bearer");
      expect(service.assume).toHaveBeenCalledTimes(1);
    });

    it("keeps Role instance reads usable without probing User-only service authorization", async () => {
      const service = selfService();
      const installation: ServiceInstallation = {
        id: "mysql-role-reader", name: "角色可读数据库", offeringId: "mysql-8.4", engineVersion: "8.4",
        quotaEntitlementId: "quota-primary", regionId: "local-primary", phase: "READY",
        endpoint: "mysql-role-reader.service.local:3306", credentialReference: null, resourceVersion: 3,
        operation: { id: "operation-role-reader", kind: "PROVISION", phase: "READY", safeFailureCode: null, observedAt: "2026-08-26T12:00:04Z" },
        createdAt: "2026-08-26T12:00:00Z"
      };
      const getInstallation = vi.fn().mockResolvedValue(installation);
      const inspectServiceAuthorization = vi.fn(async (credential: string) => {
        if (credential === "synthetic-role-bearer") throw new HttpProblem(401, "iam.authentication.failed");
        return { template: liveServiceRoleTemplate, relation: null, binding: null };
      });
      const result = await renderConsole({
        section: "access", view: "role-access", roleSelfService: service,
        load: vi.fn().mockResolvedValue({ ...snapshot, installations: [installation] }),
        getInstallation, inspectServiceAuthorization
      });
      await result.user.click(await screen.findByRole("button", { name: "审阅并承担 Signed UI Support Reader" }));
      await result.user.click(screen.getByRole("button", { name: "承担角色" }));
      await screen.findByRole("heading", { name: "当前角色身份" });
      await act(async () => result.commitRoute("/console/installations/"));
      await result.user.click(await screen.findByRole("button", { name: installation.name }));

      expect(await screen.findByText(/服务访问授权需在用户身份下查看/)).toBeTruthy();
      expect(screen.getByText(installation.endpoint!)).toBeTruthy();
      expect(getInstallation).toHaveBeenCalledWith("synthetic-role-bearer", installation.id);
      expect(getInstallation.mock.calls.every(([credential]) => credential === "synthetic-role-bearer")).toBe(true);
      expect(inspectServiceAuthorization).not.toHaveBeenCalled();
      expect(service.revalidateSource).not.toHaveBeenCalled();
      expect(screen.queryByRole("button", { name: "验证并返回用户模式" })).toBeNull();

      await result.user.click(screen.getByRole("button", { name: /打开账号菜单/ }));
      await result.user.click(screen.getByRole("menuitem", { name: "结束当前角色会话" }));
      await waitFor(() => expect(service.revalidateSource).toHaveBeenCalledTimes(1));
      await result.user.click(await screen.findByRole("button", { name: installation.name }));
      await waitFor(() => expect(inspectServiceAuthorization).toHaveBeenCalledWith(
        "renderer-test-memory-only-session", "organization-test", installation.id
      ));
      expect(service.assume).toHaveBeenCalledTimes(1);
    });

    it("blocks a rejected Role bearer and restores the User only after explicit source validation", async () => {
      let restoreSource!: () => void;
      const service = selfService({ revalidateSource: vi.fn(() => new Promise<void>(resolve => { restoreSource = resolve; })) });
      const { user, fetchAudit, sourceLogout } = await enterAudit(service, 401);
      expect(fetchAudit).toHaveBeenCalledTimes(1);
      expect(new Headers(fetchAudit.mock.calls[0]![1]?.headers).get("Authorization")).toBe("Bearer synthetic-role-bearer");
      expect(service.assume).toHaveBeenCalledTimes(1);
      expect(service.revalidateSource).not.toHaveBeenCalled();
      expect(sourceLogout).not.toHaveBeenCalled();

      await user.click(screen.getByRole("button", { name: "验证并返回用户模式" }));
      expect(service.revalidateSource).toHaveBeenCalledWith("renderer-test-memory-only-session", "organization-test", "principal-test");
      expect(fetchAudit).toHaveBeenCalledTimes(1);
      await act(async () => restoreSource());

      await waitFor(() => expect(fetchAudit).toHaveBeenCalledTimes(2));
      expect(new Headers(fetchAudit.mock.calls[1]![1]?.headers).get("Authorization")).toBe("Bearer renderer-test-memory-only-session");
      expect(service.assume).toHaveBeenCalledTimes(1);
      expect(navigation.push).not.toHaveBeenCalled();
      expect(navigation.replace).not.toHaveBeenCalled();
      expect(sourceLogout).not.toHaveBeenCalled();
    });

    it("blocks a Role after a protected product read returns 401 without probing as the source User", async () => {
      let restoreSource!: () => void;
      const service = selfService({ revalidateSource: vi.fn(() => new Promise<void>(resolve => { restoreSource = resolve; })) });
      const load = vi.fn<ControlPlaneRepository["load"]>(async (credential) => {
        if (credential === "synthetic-role-bearer") throw new HttpProblem(401, "ROLE_POLICY_CHANGED");
        return snapshot;
      });
      const result = await renderConsole({ section: "access", view: "role-access", roleSelfService: service, load });
      await result.user.click(await screen.findByRole("button", { name: "审阅并承担 Signed UI Support Reader" }));
      await result.user.click(screen.getByRole("button", { name: "承担角色" }));
      await screen.findByRole("heading", { name: "当前角色身份" });
      await act(async () => result.commitRoute("/console/regions/"));

      await screen.findByRole("button", { name: "验证并返回用户模式" });
      expect(load).toHaveBeenCalledTimes(1);
      expect(load.mock.calls[0]![0]).toBe("synthetic-role-bearer");
      expect(service.assume).toHaveBeenCalledTimes(1);
      await result.user.click(screen.getByRole("button", { name: "验证并返回用户模式" }));
      expect(load).toHaveBeenCalledTimes(1);
      await act(async () => restoreSource());

      await waitFor(() => expect(load.mock.calls.some(([credential]) => credential === "renderer-test-memory-only-session")).toBe(true));
      expect(await screen.findByRole("heading", { level: 1, name: "区域与节点" })).toBeTruthy();
      expect(service.assume).toHaveBeenCalledTimes(1);
      expect(navigation.push).not.toHaveBeenCalled();
      expect(navigation.replace).not.toHaveBeenCalled();
    });

    it("ignores a late 401 from a retired Role after the source User has been revalidated", async () => {
      let rejectRoleRead!: (reason: unknown) => void;
      const service = selfService();
      const load = vi.fn<ControlPlaneRepository["load"]>((credential) => credential === "synthetic-role-bearer"
        ? new Promise((_resolve, reject) => { rejectRoleRead = reject; })
        : Promise.resolve(snapshot));
      const result = await renderConsole({ section: "access", view: "role-access", roleSelfService: service, load });
      await result.user.click(await screen.findByRole("button", { name: "审阅并承担 Signed UI Support Reader" }));
      await result.user.click(screen.getByRole("button", { name: "承担角色" }));
      await screen.findByRole("heading", { name: "当前角色身份" });
      await act(async () => result.commitRoute("/console/regions/"));
      await waitFor(() => expect(load.mock.calls.some(([credential]) => credential === "synthetic-role-bearer")).toBe(true));

      await result.user.click(screen.getByRole("button", { name: /打开账号菜单/ }));
      await result.user.click(screen.getByRole("menuitem", { name: "结束当前角色会话" }));
      await waitFor(() => expect(load.mock.calls.some(([credential]) => credential === "renderer-test-memory-only-session")).toBe(true));
      expect(await screen.findByRole("heading", { level: 1, name: "区域与节点" })).toBeTruthy();
      await act(async () => rejectRoleRead(new HttpProblem(401, "STALE_ROLE_POLICY")));

      expect(screen.queryByRole("button", { name: "验证并返回用户模式" })).toBeNull();
      expect(screen.getByRole("heading", { level: 1, name: "区域与节点" })).toBeTruthy();
      await result.user.click(screen.getByRole("button", { name: /打开账号菜单/ }));
      expect(within(screen.getByRole("dialog", { name: "账号菜单" })).getByText("admin", { exact: true })).toBeTruthy();
      expect(service.assume).toHaveBeenCalledTimes(1);
    });

    it("restores the same Audit route with the User bearer only after source validation", async () => {
      let restoreSource!: () => void;
      const service = selfService({ revalidateSource: vi.fn(() => new Promise<void>(resolve => { restoreSource = resolve; })) });
      const { user, fetchAudit, sourceLogout } = await enterAudit(service);
      await user.click(screen.getByRole("button", { name: /打开账号菜单/ }));
      await user.click(screen.getByRole("menuitem", { name: "结束当前角色会话" }));
      await screen.findByText("来源用户仍需重新验证");
      const restore = screen.getByRole("button", { name: "重新验证来源用户" });
      expect((restore as HTMLButtonElement).disabled).toBe(true);
      expect(screen.queryByText(/IAM 会话已失效/)).toBeNull();
      expect(fetchAudit).toHaveBeenCalledTimes(1);
      await user.click(restore);
      expect(service.revalidateSource).toHaveBeenCalledTimes(1);
      await act(async () => restoreSource());
      await waitFor(() => expect(fetchAudit).toHaveBeenCalledTimes(2));
      expect(new Headers(fetchAudit.mock.calls[1]![1]?.headers).get("Authorization")).toBe("Bearer renderer-test-memory-only-session");
      expect(await screen.findByRole("heading", { level: 1, name: "审计记录" })).toBeTruthy();
      await waitFor(() => expect(screen.queryByText("无法读取审计记录")).toBeNull());
      expect(screen.queryByText(/IAM 会话已失效/)).toBeNull();
      expect(screen.queryByText("Signed UI Support Reader")).toBeNull();
      await user.click(screen.getByRole("button", { name: /打开账号菜单/ }));
      expect(within(screen.getByRole("dialog", { name: "账号菜单" })).getByText("admin", { exact: true })).toBeTruthy();
      expect(navigation.push).not.toHaveBeenCalled(); expect(navigation.replace).not.toHaveBeenCalled();
      expect(sourceLogout).not.toHaveBeenCalled();
    });

    it("drops Role-owned Audit filters when exit and source validation settle immediately", async () => {
      const { user, fetchAudit } = await enterAudit(selfService());
      await user.click(screen.getByRole("button", { name: "查询条件" }));
      // Prepare the fixed criterion; this case owns query/Role-exit semantics.
      fireEvent.change(screen.getByLabelText("操作者 ID", { exact: true }), { target: { value: "role-owned-filter" } });
      await user.click(screen.getByRole("button", { name: "查询" }));
      await waitFor(() => expect(fetchAudit).toHaveBeenCalledTimes(2));
      expect(JSON.parse(String(fetchAudit.mock.calls[1]![1]?.body)).actor).toEqual({ type: "USER", id: "role-owned-filter" });
      await user.click(screen.getByRole("button", { name: /打开账号菜单/ }));
      await user.click(screen.getByRole("menuitem", { name: "结束当前角色会话" }));
      await waitFor(() => expect(fetchAudit.mock.calls.some(([, init]) => new Headers(init?.headers).get("Authorization") === "Bearer renderer-test-memory-only-session")).toBe(true));
      const sourceReads = fetchAudit.mock.calls.filter(([, init]) => new Headers(init?.headers).get("Authorization") === "Bearer renderer-test-memory-only-session");
      expect(JSON.parse(String(sourceReads[0]![1]?.body)).actor).toBeUndefined();
      expect(JSON.parse(String(sourceReads[0]![1]?.body)).cursor).toBeUndefined();
      expect(await screen.findByRole("heading", { level: 1, name: "审计记录" })).toBeTruthy();
      expect(screen.queryByText(/IAM 会话已失效/)).toBeNull();
    });

    it.each(["source-unavailable", "logout-unknown"] as const)("keeps %s in the role recovery surface without navigation or source logout", async (failure) => {
      const service = selfService(failure === "source-unavailable"
        ? { revalidateSource: vi.fn(async () => { throw new HttpProblem(503, "IAM_UNAVAILABLE"); }) }
        : { logout: vi.fn(async () => { throw new Error("Synthetic lost logout response"); }) });
      const { user, fetchAudit, sourceLogout } = await enterAudit(service);
      await user.click(screen.getByRole("button", { name: /打开账号菜单/ }));
      await user.click(screen.getByRole("menuitem", { name: "结束当前角色会话" }));
      expect(await screen.findByText(failure === "source-unavailable" ? "来源用户仍需重新验证" : "角色退出结果尚未确认")).toBeTruthy();
      await waitFor(() => expect((screen.getByRole("button", { name: failure === "source-unavailable" ? "重新验证来源用户" : "重试同一退出" }) as HTMLButtonElement).disabled).toBe(false));
      expect(fetchAudit).toHaveBeenCalledTimes(1);
      expect(screen.queryByText(/IAM 会话已失效/)).toBeNull();
      expect(navigation.push).not.toHaveBeenCalled(); expect(navigation.replace).not.toHaveBeenCalled();
      expect(sourceLogout).not.toHaveBeenCalled();
      expect(service.logout).toHaveBeenCalledTimes(1);
    });
  });
});
