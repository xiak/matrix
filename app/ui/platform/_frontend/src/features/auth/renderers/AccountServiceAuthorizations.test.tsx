import { act, cleanup, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ContentPage } from "@ui/xiak";
import { LocaleProvider, localeStorageKey } from "@/i18n/LocaleProvider";
import { HttpProblem } from "@/infrastructure/http/jsonRequest";
import type {
  ServiceLinkedRoleAccessLoad,
  ServiceLinkedRoleClient,
  ServiceLinkedRoleDirectoryLoad,
  ServiceRoleTemplateClient,
  ServiceRoleTemplateLoad
} from "../application/AccountAccessProvider";
import type {
  ServiceLinkedRoleAccess,
  ServiceLinkedRoleDirectory,
  ServiceRoleTemplateDirectory
} from "../domain/serviceAuthorization";
import { AccountServiceAuthorizations } from "./AccountServiceAuthorizations";

const digest = (character: string) => `sha256:${character.repeat(64)}`;
const templateReference = { id: "managedservice.installation-reader", version: 1, contentDigest: digest("c") };
const relation = {
  role: {
    id: "role-managedservice-reader",
    accountId: "account-xiak",
    name: "ManagedServiceInstallationReader",
    description: "Allows the managed service to inspect one consented installation.",
    tags: [],
    management: "SERVICE_LINKED" as const,
    status: "ACTIVE" as const,
    maxSessionDurationSeconds: 900,
    resourceVersion: 1,
    currentTrustVersionId: "trust-managedservice-v1",
    createdAt: "2026-09-29T09:00:00Z",
    updatedAt: "2026-09-29T09:00:00Z"
  },
  template: templateReference,
  servicePrincipal: {
    installationId: "installation-managedservice",
    principalId: "service-managedservice",
    purpose: "PAAS" as const
  },
  permissionCeiling: {
    policyId: "system.managedservice-installation-reader",
    versionId: "version-managedservice-installation-reader-v1",
    contentDigest: digest("b")
  }
};

const directory: ServiceLinkedRoleDirectory = {
  accountId: "account-xiak",
  items: [{ relation, bindingCount: 2, activeBindingCount: 1 }],
  nextAfter: null
};

const access: ServiceLinkedRoleAccess = {
  relation,
  bindings: [
    {
      id: "binding-active",
      accountId: "account-xiak",
      roleId: relation.role.id,
      template: templateReference,
      workload: { kind: "SERVICE_INSTALLATION", id: "installation-1" },
      status: "ACTIVE",
      resourceVersion: 1,
      createdAt: "2026-09-29T09:30:00Z",
      updatedAt: "2026-09-29T09:30:00Z",
      revokedAt: null
    },
    {
      id: "binding-revoked",
      accountId: "account-xiak",
      roleId: relation.role.id,
      template: templateReference,
      workload: { kind: "SERVICE_INSTALLATION", id: "installation-old" },
      status: "REVOKED",
      resourceVersion: 2,
      createdAt: "2026-09-28T09:30:00Z",
      updatedAt: "2026-09-29T08:30:00Z",
      revokedAt: "2026-09-29T08:30:00Z"
    }
  ],
  nextAfter: null
};

const templates: ServiceRoleTemplateDirectory = { items: [{
  ...templateReference,
  spec: {
    product: "managedservice",
    servicePurpose: "PAAS",
    roleName: "ManagedServiceInstallationReader",
    roleDescription: "Allows inspection of one consented installation.",
    policyVersion: relation.permissionCeiling,
    workloads: [{
      resourceKind: "SERVICE_INSTALLATION",
      bindAction: "managedservice.service-installation.service-role.bind",
      unbindAction: "managedservice.service-installation.service-role.unbind"
    }],
    maxSessionDurationSeconds: 900
  },
  status: "ACTIVE"
}] };
const deploymentObserver = {
  id: "paas.deployment-delivery-observer", version: 1, contentDigest: digest("a"), status: "ACTIVE" as const,
  spec: {
    product: "paas", servicePurpose: "PAAS" as const, roleName: "PaaSDeploymentDeliveryObserver", maxSessionDurationSeconds: 60,
    roleDescription: "Observes delivery for one delegated deployment.",
    policyVersion: { policyId: "system.paas-deployment-delivery-observer", versionId: "version-deployment-observer-v1", contentDigest: digest("f") },
    workloads: [{ resourceKind: "DEPLOYMENT", bindAction: "paas.deployment.delivery.bind", unbindAction: "paas.deployment.delivery.unbind" }]
  }
};
const deploymentTemplate = { id: deploymentObserver.id, version: 1, contentDigest: deploymentObserver.contentDigest };
const deploymentRelation = {
  role: { ...relation.role, id: "role-deployment-observer", name: deploymentObserver.spec.roleName,
    description: deploymentObserver.spec.roleDescription, maxSessionDurationSeconds: 60 },
  template: deploymentTemplate, permissionCeiling: deploymentObserver.spec.policyVersion,
  servicePrincipal: { installationId: "installation-paas", principalId: "service-paas", purpose: "PAAS" as const }
};
const deploymentBinding = { ...access.bindings[0]!, roleId: deploymentRelation.role.id, template: deploymentTemplate,
  workload: { kind: "DEPLOYMENT", id: "freight-live" } };
function deploymentDirectory(): ServiceLinkedRoleClient {
  return {
    accountId: directory.accountId, sessionRevision: 4,
    list: vi.fn().mockResolvedValue({ status: "ready", directory: { ...directory,
      items: [{ relation: deploymentRelation, bindingCount: 1, activeBindingCount: 1 }] } }),
    read: vi.fn().mockResolvedValue({ status: "ready", access: { relation: deploymentRelation, bindings: [deploymentBinding], nextAfter: null } })
  };
}
const expiredSession = {
  session: { id: "rs1.observed", roleId: deploymentRelation.role.id, accountId: directory.accountId, status: "ACTIVE",
    sourceServicePrincipalId: "service-paas", issuedAt: "2026-09-29T09:32:00Z", expiresAt: "2026-09-29T09:33:00Z", revokedAt: null },
  source: { type: "SERVICE_ACCOUNT", servicePrincipal: deploymentRelation.servicePrincipal },
  lifecycle: "EXPIRED", revokeCapability: { available: false }
};
const sessionPage = { roleId: deploymentRelation.role.id, accountId: directory.accountId,
  observedAt: "2026-09-29T10:00:00Z", items: [expiredSession], nextAfter: null };
const sessionFilter = { exactKind: "sourceServicePrincipal", exactId: "service-paas", sourceType: "SERVICE_ACCOUNT", lifecycle: "ALL" };

const templatesWithRetired: ServiceRoleTemplateDirectory = { items: [...templates.items, {
  ...templateReference,
  id: "audit.export-reviewer",
  version: 2,
  contentDigest: digest("d"),
  spec: {
    product: "audit",
    servicePurpose: "AUDIT",
    roleName: "AuditExportReviewer",
    roleDescription: "Reviews an immutable audit export snapshot.",
    policyVersion: { policyId: "system.audit-export-reviewer", versionId: "version-audit-export-reviewer-v2", contentDigest: digest("e") },
    workloads: [{ resourceKind: "AUDIT_EXPORT", bindAction: "audit.export.bind-service-role", unbindAction: "audit.export.unbind-service-role" }],
    maxSessionDurationSeconds: 900
  },
  status: "RETIRED"
}] };

afterEach(() => { cleanup(); localStorage.removeItem(localeStorageKey); });

describe("AccountServiceAuthorizations", () => {
  it("keeps stable page chrome while loading and presents current-account relations before platform templates", async () => {
    let resolve!: (value: ServiceLinkedRoleDirectoryLoad) => void;
    const relations: ServiceLinkedRoleClient = {
      accountId: "account-xiak",
      sessionRevision: 1,
      list: vi.fn().mockImplementation(() => new Promise((done) => { resolve = done; })),
      read: vi.fn()
    };
    const templateClient: ServiceRoleTemplateClient = { sessionRevision: 1, load: vi.fn().mockResolvedValue({ status: "ready", directory: templates }) };
    render(<LocaleProvider><AccountServiceAuthorizations relations={relations} templates={templateClient} /></LocaleProvider>);

    expect(screen.getByRole("heading", { name: "服务授权" })).toBeTruthy();
    const responsibility = screen.getByRole("region", { name: "服务授权职责边界" });
    expect(within(responsibility).getByText("产品团队定义能力")).toBeTruthy();
    expect(within(responsibility).getByText("IAM 平台校验并发布")).toBeTruthy();
    expect(within(responsibility).getByText("租户管理员消费目录")).toBeTruthy();
    expect(within(responsibility).queryByRole("button")).toBeNull();
    expect(screen.getByRole("tab", { name: "当前账号授权", selected: true })).toBeTruthy();
    expect(screen.getByText("正在读取当前账号的服务授权")).toBeTruthy();
    expect(templateClient.load).not.toHaveBeenCalled();

    const table = screen.getByRole("table", { name: "当前账号服务授权关系" });
    expect(within(table).getByRole("columnheader", { name: "服务身份" })).toBeTruthy();
    expect(table.querySelectorAll("tbody tr")).toHaveLength(4);
    await act(async () => { resolve({ status: "ready", directory }); });
    expect(await within(table).findByText("1 个有效 / 2 个历史绑定")).toBeTruthy();
    expect(screen.getByRole("table", { name: "当前账号服务授权关系" })).toBe(table);
    expect(within(table).getByText(relation.role.name)).toBeTruthy();
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(screen.queryByRole("button", { name: /授权|解绑|撤销|承担/ })).toBeNull();
  });

  it("hides a previous relation directory immediately when the live client is replaced", async () => {
    const first: ServiceLinkedRoleClient = {
      accountId: "account-xiak",
      sessionRevision: 1,
      list: vi.fn().mockResolvedValue({ status: "ready", directory }),
      read: vi.fn()
    };
    let resolveReplacement!: (value: ServiceLinkedRoleDirectoryLoad) => void;
    const replacement: ServiceLinkedRoleClient = {
      accountId: "account-xiak",
      sessionRevision: 1,
      list: vi.fn().mockImplementation(() => new Promise((done) => { resolveReplacement = done; })),
      read: vi.fn()
    };
    const view = render(<LocaleProvider><AccountServiceAuthorizations relations={first} templates={null} /></LocaleProvider>);
    expect(await screen.findByRole("button", { name: relation.role.name })).toBeTruthy();

    view.rerender(<LocaleProvider><AccountServiceAuthorizations relations={replacement} templates={null} /></LocaleProvider>);
    expect(screen.getByRole("heading", { name: "服务授权" })).toBeTruthy();
    expect(screen.getByText("正在读取当前账号的服务授权")).toBeTruthy();
    expect(screen.queryByRole("button", { name: relation.role.name })).toBeNull();

    resolveReplacement({ status: "forbidden" });
    expect(await screen.findByText("无权查看当前账号服务授权")).toBeTruthy();
    expect(screen.queryByRole("button", { name: relation.role.name })).toBeNull();
  });

  it("binds template rows and an open template detail to the exact live client", async () => {
    const first: ServiceRoleTemplateClient = { sessionRevision: 1, load: vi.fn().mockResolvedValue({ status: "ready", directory: templates }) };
    let resolveReplacement!: (value: ServiceRoleTemplateLoad) => void;
    const replacementDirectory: ServiceRoleTemplateDirectory = { items: [{
      ...templates.items[0]!,
      id: "managedservice.replacement-reader",
      spec: { ...templates.items[0]!.spec, roleName: "ManagedServiceReplacementReader" }
    }] };
    const replacement: ServiceRoleTemplateClient = {
      sessionRevision: 1,
      load: vi.fn().mockImplementation(() => new Promise((done) => { resolveReplacement = done; }))
    };
    const user = userEvent.setup();
    const view = render(<LocaleProvider><AccountServiceAuthorizations relations={null} templates={first} /></LocaleProvider>);
    expect(await screen.findByRole("button", { name: templateReference.id })).toBeTruthy();
    await user.click(screen.getByRole("button", { name: templateReference.id }));
    expect(screen.getByRole("heading", { name: `服务授权模板 · ${templateReference.id}` })).toBeTruthy();

    view.rerender(<LocaleProvider><AccountServiceAuthorizations relations={null} templates={replacement} /></LocaleProvider>);
    expect(screen.queryByRole("heading", { name: `服务授权模板 · ${templateReference.id}` })).toBeNull();
    expect(screen.getByRole("heading", { name: "服务授权" })).toBeTruthy();
    expect(screen.getAllByText("正在读取服务授权模板").length).toBeGreaterThan(0);
    expect(screen.queryByRole("button", { name: templateReference.id })).toBeNull();

    resolveReplacement({ status: "ready", directory: replacementDirectory });
    expect(await screen.findByRole("button", { name: "managedservice.replacement-reader" })).toBeTruthy();
    expect(screen.queryByRole("button", { name: templateReference.id })).toBeNull();
  });

  it("opens backend-confirmed binding history in content and preserves revoked records", async () => {
    const relations: ServiceLinkedRoleClient = {
      accountId: "account-xiak",
      sessionRevision: 1,
      list: vi.fn().mockResolvedValue({ status: "ready", directory }),
      read: vi.fn().mockResolvedValue({ status: "ready", access } satisfies ServiceLinkedRoleAccessLoad)
    };
    const user = userEvent.setup();
    render(<LocaleProvider><AccountServiceAuthorizations relations={relations} templates={null} /></LocaleProvider>);

    await user.click(await screen.findByRole("button", { name: relation.role.name }));
    expect(await screen.findByRole("heading", { name: relation.role.name })).toBeTruthy();
    const table = screen.getByRole("table", { name: "服务授权资源绑定历史" });
    expect(within(table).getByText("有效")).toBeTruthy();
    expect(within(table).getByText("已撤销")).toBeTruthy();
    expect(within(table).getByText("installation-old")).toBeTruthy();
    const chain = screen.getByRole("heading", { name: "服务授权链" }).closest("section")!;
    expect(within(chain).getByText("运行时使用")).toBeTruthy();
    expect(within(chain).getByText("运行时未观测")).toBeTruthy();
    expect(screen.getByText("上限不是对任意资源的自动授权", { exact: false })).toBeTruthy();
    expect(screen.getByText("有效绑定只表示该业务资源已同意关联此服务角色", { exact: false })).toBeTruthy();
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  it.each(["zh-CN", "en"])("shows only the linked service's session history on demand in %s", async (locale) => {
    localStorage.setItem(localeStorageKey, locale);
    const english = locale === "en";
    const user = userEvent.setup();
    const relations = deploymentDirectory();
    const listSessions = vi.fn().mockResolvedValueOnce(sessionPage).mockRejectedValueOnce(new HttpProblem(403, "iam.authorization.denied"));
    render(<LocaleProvider><AccountServiceAuthorizations relations={relations} templates={null}
      sessions={{ accountId: relations.accountId, sessionRevision: 4, listSessions }} /></LocaleProvider>);
    await user.click(await screen.findByRole("button", { name: deploymentRelation.role.name }));
    expect(await screen.findByText("freight-live")).toBeTruthy();
    expect(screen.getByText("DEPLOYMENT")).toBeTruthy();
    const title = english ? "Role sessions" : "角色会话";
    const trigger = screen.getByRole("button", { name: title, expanded: false });
    expect(listSessions).not.toHaveBeenCalled();
    trigger.focus();
    await user.keyboard("{Enter}");
    const table = await screen.findByRole("table", { name: title });
    expect(listSessions).toHaveBeenCalledExactlyOnceWith(deploymentRelation.role.id, sessionFilter, undefined);
    expect(within(table).getByText("rs1.observed")).toBeTruthy();
    expect(within(table).getByText(english ? "Expired" : "已到期")).toBeTruthy();
    // Compact rows expose a disclosure, never an operation on the linked role session.
    expect([...table.querySelectorAll("button")].filter(button => !button.hasAttribute("aria-controls"))).toHaveLength(0);
    const region = screen.getByRole("group", { name: title });
    await user.click(within(region).getByRole("button", { name: english ? "Refresh" : "刷新" }));
    expect(await within(region).findByText(english ? "This identity cannot read role sessions" : "当前身份不能读取角色会话")).toBeTruthy();
    expect(screen.queryByText("rs1.observed")).toBeNull();
    expect(screen.getByText("freight-live")).toBeTruthy();
    expect(relations.read).toHaveBeenCalledTimes(1);
    expect(listSessions).toHaveBeenCalledTimes(2);
  });

  it("keeps opaque session cursors across empty windows and rejects a different installation on continuation", async () => {
    const user = userEvent.setup();
    const relations = deploymentDirectory();
    const listSessions = vi.fn().mockResolvedValueOnce({ ...sessionPage, items: [], nextAfter: "ic1.first" })
      .mockResolvedValueOnce({ ...sessionPage, nextAfter: "ic1.second" })
      .mockResolvedValueOnce({ ...sessionPage, items: [{ ...expiredSession, session: { ...expiredSession.session, id: "rs1.wrong-source" },
        source: { ...expiredSession.source, servicePrincipal: { ...deploymentRelation.servicePrincipal, installationId: "another" } } }] });
    render(<LocaleProvider><AccountServiceAuthorizations relations={relations} templates={null}
      sessions={{ accountId: relations.accountId, sessionRevision: 4, listSessions }} /></LocaleProvider>);
    await user.click(await screen.findByRole("button", { name: deploymentRelation.role.name }));
    await user.click(await screen.findByRole("button", { name: "角色会话" }));
    const region = within(screen.getByRole("group", { name: "角色会话" }));
    expect(await region.findByText("当前扫描窗口没有匹配会话")).toBeTruthy();
    await user.click(region.getByRole("button", { name: "下一页" }));
    expect(await region.findByText("rs1.observed")).toBeTruthy();
    expect(listSessions).toHaveBeenLastCalledWith(deploymentRelation.role.id, sessionFilter, "ic1.first");
    await user.click(region.getByRole("button", { name: "下一页" }));
    expect(listSessions).toHaveBeenLastCalledWith(deploymentRelation.role.id, sessionFilter, "ic1.second");
    expect(region.queryByRole("table")).toBeNull();
    expect(region.queryByText("rs1.observed")).toBeNull();
    expect(region.queryByText("rs1.wrong-source")).toBeNull();
  });

  it("discards late linked sessions after collapse and hides session access across account or revision changes", async () => {
    const user = userEvent.setup();
    const relations = deploymentDirectory();
    let finish!: (value: typeof sessionPage) => void;
    const listSessions = vi.fn().mockImplementationOnce(() => new Promise((resolve) => { finish = resolve; })).mockResolvedValue(sessionPage);
    const view = (accountId: string, sessionRevision: number) => <LocaleProvider><AccountServiceAuthorizations
      relations={relations} templates={null} sessions={{ accountId, sessionRevision, listSessions }} /></LocaleProvider>;
    const { rerender } = render(view(relations.accountId, 4));
    await user.click(await screen.findByRole("button", { name: deploymentRelation.role.name }));
    const trigger = await screen.findByRole("button", { name: "角色会话" });
    await user.click(trigger);
    await user.click(trigger);
    await act(async () => finish(sessionPage));
    expect(screen.queryByText("rs1.observed")).toBeNull();
    await user.click(trigger);
    expect(await screen.findByText("rs1.observed")).toBeTruthy();
    for (const changed of [view("different", 4), view(relations.accountId, 5)]) {
      rerender(changed);
      expect(screen.queryByRole("button", { name: "角色会话" })).toBeNull();
      expect(screen.queryByText("rs1.observed")).toBeNull();
    }
    expect(listSessions).toHaveBeenCalledTimes(2);
  });

  it("keeps an unconfirmed exact service authorization distinct from a missing route", async () => {
    const relations: ServiceLinkedRoleClient = {
      accountId: "account-xiak",
      sessionRevision: 1,
      list: vi.fn().mockResolvedValue({ status: "ready", directory }),
      read: vi.fn().mockResolvedValue({ status: "notFound" } satisfies ServiceLinkedRoleAccessLoad)
    };
    const user = userEvent.setup();
    render(<LocaleProvider><AccountServiceAuthorizations relations={relations} templates={null} /></LocaleProvider>);

    await user.click(await screen.findByRole("button", { name: relation.role.name }));
    expect(await screen.findByText("无法确认指定服务授权")).toBeTruthy();
    expect(screen.getByText(/这不代表账号尚未开通服务/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "重试读取" })).toBeNull();
  });

  it("loads the platform template directory only after the user changes section", async () => {
    const relations: ServiceLinkedRoleClient = {
      accountId: "account-xiak",
      sessionRevision: 1,
      list: vi.fn().mockResolvedValue({ status: "ready", directory }),
      read: vi.fn()
    };
    let resolveTemplates!: (value: ServiceRoleTemplateLoad) => void;
    const templateClient: ServiceRoleTemplateClient = { sessionRevision: 1, load: vi.fn(() => new Promise<ServiceRoleTemplateLoad>((resolve) => { resolveTemplates = resolve; })) };
    const user = userEvent.setup();
    render(<LocaleProvider><AccountServiceAuthorizations relations={relations} templates={templateClient} /></LocaleProvider>);
    await screen.findByRole("table", { name: "当前账号服务授权关系" });
    expect(templateClient.load).not.toHaveBeenCalled();

    await user.click(screen.getByRole("tab", { name: "平台模板" }));
    const table = screen.getByRole("table", { name: "服务授权模板目录" });
    expect(templateClient.load).toHaveBeenCalledTimes(1);
    expect(within(table).getByRole("columnheader", { name: "模板" })).toBeTruthy();
    expect(table.querySelectorAll("tbody tr")).toHaveLength(4);
    await act(async () => { resolveTemplates({ status: "ready", directory: templatesWithRetired }); });
    await within(table).findByText("ManagedServiceInstallationReader");
    expect(screen.getByRole("table", { name: "服务授权模板目录" })).toBe(table);
    expect(within(table).getByText("ManagedServiceInstallationReader")).toBeTruthy();
    expect(within(table).getByText("AuditExportReviewer")).toBeTruthy();
    expect(within(table).getAllByText("非账号授权状态")).toHaveLength(2);
    expect(screen.getByText("显示 2 / 2 个模板")).toBeTruthy();

    expect(screen.queryByRole("dialog")).toBeNull();
  });

  it("moves to platform templates when the active relation source is revoked", async () => {
    const relations: ServiceLinkedRoleClient = {
      accountId: "account-xiak",
      sessionRevision: 1,
      list: vi.fn().mockResolvedValue({ status: "ready", directory }),
      read: vi.fn()
    };
    const templateClient: ServiceRoleTemplateClient = { sessionRevision: 1, load: vi.fn().mockResolvedValue({ status: "ready", directory: templates }) };
    const view = render(<LocaleProvider><AccountServiceAuthorizations relations={relations} templates={templateClient} /></LocaleProvider>);
    await screen.findByRole("table", { name: "当前账号服务授权关系" });

    view.rerender(<LocaleProvider><AccountServiceAuthorizations relations={null} templates={templateClient} /></LocaleProvider>);

    expect(screen.getByRole("tab", { name: "平台模板", selected: true })).toBeTruthy();
    expect(await screen.findByRole("table", { name: "服务授权模板目录" })).toBeTruthy();
    expect(templateClient.load).toHaveBeenCalledTimes(1);
  });

  it("moves to current-account authorizations when the active template source is revoked", async () => {
    const relations: ServiceLinkedRoleClient = {
      accountId: "account-xiak",
      sessionRevision: 1,
      list: vi.fn().mockResolvedValue({ status: "ready", directory }),
      read: vi.fn()
    };
    const templateClient: ServiceRoleTemplateClient = { sessionRevision: 1, load: vi.fn().mockResolvedValue({ status: "ready", directory: templates }) };
    const view = render(<LocaleProvider><AccountServiceAuthorizations relations={null} templates={templateClient} /></LocaleProvider>);
    await screen.findByRole("table", { name: "服务授权模板目录" });

    view.rerender(<LocaleProvider><AccountServiceAuthorizations relations={relations} templates={null} /></LocaleProvider>);

    expect(screen.getByRole("tab", { name: "当前账号授权", selected: true })).toBeTruthy();
    expect(await screen.findByRole("table", { name: "当前账号服务授权关系" })).toBeTruthy();
    expect(relations.list).toHaveBeenCalledTimes(1);
  });

  it("searches a complete template snapshot and resets an empty result without reloading it", async () => {
    const templateClient: ServiceRoleTemplateClient = { sessionRevision: 1, load: vi.fn().mockResolvedValue({ status: "ready", directory: templatesWithRetired }) };
    const user = userEvent.setup();
    render(<LocaleProvider><AccountServiceAuthorizations relations={null} templates={templateClient} /></LocaleProvider>);
    await screen.findByRole("table", { name: "服务授权模板目录" });
    const search = screen.getByRole("searchbox", { name: "搜索模板、产品、角色或工作负载类型" });
    await user.type(search, "AuditExportReviewer");
    expect(within(screen.getByRole("table", { name: "服务授权模板目录" })).queryByText("ManagedServiceInstallationReader")).toBeNull();
    expect(screen.getByText("显示 1 / 2 个模板")).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "清空搜索" }));
    await user.type(search, "missing-template");
    expect(screen.getByRole("heading", { name: "没有匹配的服务授权模板" })).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "重置查询" }));
    expect(screen.getByRole("table", { name: "服务授权模板目录" })).toBeTruthy();
    expect(templateClient.load).toHaveBeenCalledTimes(1);
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  it("distinguishes the DevOps pool observer from managed service consent and filters its template locally", async () => {
    const observer = {
      id: "devops.executor-pool-observer", version: 1, contentDigest: digest("d"), status: "ACTIVE" as const,
      spec: {
        product: "devops", servicePurpose: "DEVOPS" as const, roleName: "DevOpsPoolObserver", maxSessionDurationSeconds: 60,
        roleDescription: "Reads one delegated executor pool.",
        policyVersion: { policyId: "system.devops-pool-observer", versionId: "version-observer-v1", contentDigest: digest("e") },
        workloads: [{ resourceKind: "DEVOPS_EXECUTOR_POOL", bindAction: "devops.executor-pool.service-role.bind",
          unbindAction: "devops.executor-pool.service-role.unbind" }]
      }
    };
    const listing = { ...relation, template: { id: observer.id, version: 1, contentDigest: observer.contentDigest },
      role: { ...relation.role, id: "role-observer", name: observer.spec.roleName, maxSessionDurationSeconds: 60 },
      servicePrincipal: { ...relation.servicePrincipal, purpose: "DEVOPS", principalId: "service-devops" },
      permissionCeiling: observer.spec.policyVersion };
    const relations: ServiceLinkedRoleClient = { accountId: directory.accountId, sessionRevision: 1, read: vi.fn(),
      list: vi.fn().mockResolvedValue({ status: "ready", directory: { ...directory,
        items: [{ relation: listing, bindingCount: 1, activeBindingCount: 1 }] } }) };
    const load = vi.fn().mockResolvedValue({ status: "ready", directory: { items: [observer, ...templates.items] } });
    const user = userEvent.setup();
    render(<LocaleProvider><AccountServiceAuthorizations relations={relations} templates={{ sessionRevision: 1, load }} /></LocaleProvider>);
    const roles = await screen.findByRole("table", { name: "当前账号服务授权关系" });
    expect(within(roles).getByText("DevOps 服务")).toBeTruthy();
    await user.click(screen.getByRole("tab", { name: "平台模板" }));
    const table = await screen.findByRole("table", { name: "服务授权模板目录" });
    expect(within(table).getByText("ManagedServiceInstallationReader")).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "筛选" }));
    await user.click(screen.getByRole("combobox", { name: "服务用途" }));
    await user.click(screen.getByRole("option", { name: "DevOps 服务" }));
    await user.keyboard("{Escape}");
    expect(within(table).queryByText("ManagedServiceInstallationReader")).toBeNull();
    await user.click(within(table).getByRole("button", { name: observer.id }));
    expect(screen.getByText("1 min")).toBeTruthy();
    expect(screen.getByText(observer.spec.workloads[0]!.bindAction)).toBeTruthy();
    expect(screen.getByText(observer.spec.workloads[0]!.unbindAction)).toBeTruthy();
    expect(load).toHaveBeenCalledTimes(1);
    expect(relations.read).not.toHaveBeenCalled();
  });

  it.each(["zh-CN", "en"])("distinguishes the PaaS delivery template from installation access in %s", async (locale) => {
    localStorage.setItem(localeStorageKey, locale);
    const load = vi.fn().mockResolvedValue({ status: "ready", directory: { items: [...templates.items, deploymentObserver] } });
    const user = userEvent.setup();
    render(<LocaleProvider><AccountServiceAuthorizations relations={null} templates={{ sessionRevision: 1, load }} /></LocaleProvider>);
    const table = await screen.findByRole("table", { name: locale === "en" ? "Service authorization template directory" : "服务授权模板目录" });
    expect(within(table).getByText(deploymentObserver.spec.roleName)).toBeTruthy();
    await user.type(screen.getByRole("searchbox"), "DEPLOYMENT");
    expect(within(table).queryByText("ManagedServiceInstallationReader")).toBeNull();
    await user.click(within(table).getByRole("button", { name: deploymentObserver.id }));
    expect(screen.getByText(locale === "en" ? "PaaS service" : "PaaS 服务", { selector: "dd" })).toBeTruthy();
    expect(screen.getByText("1 min")).toBeTruthy();
    expect(screen.getByText("DEPLOYMENT", { selector: 'section[aria-labelledby="service-role-workloads"] td *' })).toBeTruthy();
    expect(screen.getByText("paas.deployment.delivery.bind")).toBeTruthy();
    expect(screen.getByText("paas.deployment.delivery.unbind")).toBeTruthy();
    expect(screen.getByText(deploymentObserver.spec.policyVersion.policyId, { selector: 'section[aria-labelledby="service-role-policy-version"] dd code' })).toBeTruthy();
    expect(load).toHaveBeenCalledTimes(1);
  });

  it("filters retired templates independently of account consent and restores the snapshot when cleared", async () => {
    const templateClient: ServiceRoleTemplateClient = { sessionRevision: 1, load: vi.fn().mockResolvedValue({ status: "ready", directory: templatesWithRetired }) };
    const user = userEvent.setup();
    render(<LocaleProvider><AccountServiceAuthorizations relations={null} templates={templateClient} /></LocaleProvider>);
    await screen.findByRole("table", { name: "服务授权模板目录" });
    await user.click(screen.getByRole("button", { name: "筛选" }));
    await user.click(screen.getByRole("combobox", { name: "模板状态" }));
    await user.click(screen.getByRole("option", { name: "已停止新授权" }));
    expect(within(screen.getByRole("table", { name: "服务授权模板目录" })).queryByText("ManagedServiceInstallationReader")).toBeNull();
    await user.click(screen.getByRole("button", { name: "移除筛选：模板状态: 已停止新授权" }));
    const table = screen.getByRole("table", { name: "服务授权模板目录" });
    expect(within(table).getByText("ManagedServiceInstallationReader")).toBeTruthy();
    expect(within(table).getAllByText("非账号授权状态")).toHaveLength(2);
    expect(templateClient.load).toHaveBeenCalledTimes(1);
  });

  it("opens a read-only template chain without treating it as account consent, binding or runtime use", async () => {
    const templateClient: ServiceRoleTemplateClient = { sessionRevision: 1, load: vi.fn().mockResolvedValue({ status: "ready", directory: templatesWithRetired }) };
    const user = userEvent.setup();
    render(<LocaleProvider><AccountServiceAuthorizations relations={null} templates={templateClient} /></LocaleProvider>);
    await screen.findByRole("table", { name: "服务授权模板目录" });
    await user.click(screen.getByRole("button", { name: templateReference.id }));
    const chain = screen.getByRole("heading", { name: "服务授权链" }).closest("section")!;
    expect(within(chain).getByText("平台模板")).toBeTruthy();
    expect(within(chain).getByText("账号同意")).toBeTruthy();
    expect(within(chain).getByText("资源绑定")).toBeTruthy();
    expect(within(chain).getByText("运行时使用")).toBeTruthy();
    expect(within(chain).getAllByText("在账号授权中单独确认")).toHaveLength(2);
    expect(within(chain).getByText("在运行边界中单独观察")).toBeTruthy();
    expect(screen.queryByRole("button", { name: /授权|撤销/ })).toBeNull();
  });

  function pagedTemplateSnapshot(): ServiceRoleTemplateDirectory {
    const base = templates.items[0]!;
    return { items: Array.from({ length: 25 }, (_, index) => ({
      ...base,
      id: `managedservice.template-${index}`,
      spec: { ...base.spec, roleName: `ManagedServiceRole${index}` }
    })) };
  }

  it("bounds a complete platform template snapshot with shared pagination", async () => {
    const manyTemplates = pagedTemplateSnapshot();
    const templateClient: ServiceRoleTemplateClient = { sessionRevision: 1, load: vi.fn().mockResolvedValue({ status: "ready", directory: manyTemplates }) };
    const user = userEvent.setup();
    render(<LocaleProvider><AccountServiceAuthorizations relations={null} templates={templateClient} /></LocaleProvider>);

    let table = await screen.findByRole("table", { name: "服务授权模板目录" });
    expect(within(table).getAllByRole("row")).toHaveLength(11);
    expect(within(table).getByRole("button", { name: "managedservice.template-0" })).toBeTruthy();
    expect(within(table).queryByRole("button", { name: "managedservice.template-10" })).toBeNull();
    expect(screen.getByText("第 1 / 3 页")).toBeTruthy();

    await user.click(screen.getByRole("button", { name: "下一页" }));
    table = screen.getByRole("table", { name: "服务授权模板目录" });
    expect(within(table).getByRole("button", { name: "managedservice.template-10" })).toBeTruthy();
    expect(within(table).queryByRole("button", { name: "managedservice.template-0" })).toBeNull();
  });

  it("restores a filtered page and its trigger through the shared header without reloading templates", async () => {
    const client: ServiceRoleTemplateClient = { sessionRevision: 1, load: vi.fn().mockResolvedValue({ status: "ready", directory: pagedTemplateSnapshot() }) };
    const user = userEvent.setup();
    render(<LocaleProvider><ContentPage>
      <ContentPage.Header title="服务授权" navigationFocusKey="/console/access/service-authorizations/" />
      <ContentPage.Body><AccountServiceAuthorizations relations={null} templates={client} /></ContentPage.Body>
    </ContentPage></LocaleProvider>);
    await screen.findByRole("button", { name: "managedservice.template-0" });
    await user.type(screen.getByRole("searchbox"), "template-1");
    await user.click(screen.getByRole("button", { name: "下一页" }));
    const name = "managedservice.template-19";
    await user.click(screen.getByRole("button", { name }));
    expect(screen.getByRole("heading", { level: 1, name: `服务授权模板 · ${name}` })).toBe(document.activeElement);
    expect(screen.queryByRole("searchbox")).toBeNull();
    await user.click(screen.getByRole("button", { name: "返回列表" }));
    expect(screen.getByDisplayValue("template-1")).toBeTruthy();
    expect(screen.getByText("第 2 / 2 页")).toBeTruthy();
    expect(screen.getByRole("button", { name })).toBe(document.activeElement);
    expect(client.load).toHaveBeenCalledTimes(1);
  });

  it("keeps the cursor window when leaving a binding history", async () => {
    const client: ServiceLinkedRoleClient = {
      accountId: relation.role.accountId, sessionRevision: 1,
      list: vi.fn().mockResolvedValueOnce({ status: "ready", directory: { ...directory, items: [], nextAfter: "cursor" } })
        .mockResolvedValueOnce({ status: "ready", directory }),
      read: vi.fn().mockResolvedValue({ status: "ready", access })
    };
    const user = userEvent.setup();
    render(<LocaleProvider><AccountServiceAuthorizations relations={client} templates={null} /></LocaleProvider>);
    await screen.findByText("当前账号暂无服务授权");
    await user.click(screen.getByRole("button", { name: "下一页" }));
    await user.click(await screen.findByRole("button", { name: relation.role.name }));
    await screen.findByRole("table", { name: "服务授权资源绑定历史" });
    await user.click(screen.getByRole("button", { name: "返回列表" }));
    expect(screen.getByRole("button", { name: relation.role.name })).toBe(document.activeElement);
    expect(screen.getByText("第 2 页")).toBeTruthy();
    expect(client.list).toHaveBeenCalledTimes(2);
  });

  it("returns template search from a later snapshot page to the first filtered page", async () => {
    const templateClient: ServiceRoleTemplateClient = { sessionRevision: 1, load: vi.fn().mockResolvedValue({ status: "ready", directory: pagedTemplateSnapshot() }) };
    const user = userEvent.setup();
    render(<LocaleProvider><AccountServiceAuthorizations relations={null} templates={templateClient} /></LocaleProvider>);
    await screen.findByRole("table", { name: "服务授权模板目录" });
    await user.click(screen.getByRole("button", { name: "下一页" }));
    await user.type(screen.getByRole("searchbox", { name: "搜索模板、产品、角色或工作负载类型" }), "template-24");
    const table = screen.getByRole("table", { name: "服务授权模板目录" });
    expect(within(table).getByRole("button", { name: "managedservice.template-24" })).toBeTruthy();
    expect(screen.getByText("第 1 / 1 页")).toBeTruthy();
    expect(templateClient.load).toHaveBeenCalledTimes(1);
  });

  it("localizes relation authorization failure without offering a blind retry", async () => {
    const relations: ServiceLinkedRoleClient = {
      accountId: "account-xiak",
      sessionRevision: 1,
      list: vi.fn().mockResolvedValue({ status: "forbidden" }),
      read: vi.fn()
    };
    render(<LocaleProvider><AccountServiceAuthorizations relations={relations} templates={null} /></LocaleProvider>);

    expect(await screen.findByText("无权查看当前账号服务授权")).toBeTruthy();
    expect(screen.queryByText(/MOCK/)).toBeNull();
    expect(screen.queryByRole("button", { name: /重试/ })).toBeNull();
    expect(relations.list).toHaveBeenCalledOnce();
  });

  it("retries only a temporary relation-directory failure", async () => {
    const relations: ServiceLinkedRoleClient = {
      accountId: "account-xiak",
      sessionRevision: 1,
      list: vi.fn()
        .mockResolvedValueOnce({ status: "unavailable" })
        .mockResolvedValueOnce({ status: "ready", directory: { accountId: "account-xiak", items: [], nextAfter: null } }),
      read: vi.fn()
    };
    const user = userEvent.setup();
    render(<LocaleProvider><AccountServiceAuthorizations relations={relations} templates={null} /></LocaleProvider>);

    expect(await screen.findByText("暂时无法读取服务授权")).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "重试读取" }));
    expect(await screen.findByText("当前账号暂无服务授权")).toBeTruthy();
    expect(relations.list).toHaveBeenCalledTimes(2);
  });
});
