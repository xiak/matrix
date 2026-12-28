import { cleanup, render, screen, waitFor } from "@testing-library/react";
import { createContext, createRef, Suspense, useContext, useImperativeHandle, useState, type ComponentProps } from "react";
import userEvent from "@testing-library/user-event";
import { LocaleProvider } from "@/i18n/LocaleProvider";
import { afterEach, expect, vi } from "vitest";
import { SessionProvider } from "@/features/auth/application/SessionProvider";
import type { AccountRepository, IamRepository } from "@/features/auth/repositories/iamRepository";
import type { ServiceRoleTemplate } from "@/features/auth/domain/serviceAuthorization";
import { HttpProblem } from "@/infrastructure/http/jsonRequest";
import { useConsoleUiStore } from "../application/consoleUiStore";
import type { ControlPlaneSnapshot } from "../domain/resources";
import type { ExperienceSnapshot } from "../domain/experience";
import type { ApplicationDirectoryPage, ApplicationReadSnapshot } from "../domain/application";
import { consoleRouteHref, type ControlPlaneRouteSelection, type ConsoleSection, type ServiceView } from "../domain/selection";
import type { ControlPlaneRepository } from "../repositories/controlPlaneRepository";
import { ConsoleShellRenderer } from "./ConsoleShellRenderer";
import { parseControlPlanePathname } from "../routes/parseControlPlaneRoute";

const navigation = vi.hoisted(() => ({ push: vi.fn(), replace: vi.fn(), query: "" }));

export { navigation };

// Committing a query in Next also updates consumers below memoized boundaries.
const SearchQuery = createContext<string | null>(null);
vi.mock("next/navigation", () => ({ useRouter: () => navigation, useSearchParams: () => new URLSearchParams(useContext(SearchQuery) ?? navigation.query) }));
vi.mock("next/link", () => ({
  default: ({ onNavigate, onClick, href, children, replace, scroll, ...props }: ComponentProps<"a"> & { replace?: boolean; scroll?: boolean; onNavigate?(event: { preventDefault(): void }): void }) => <a {...props} href={href} data-replace={replace} data-scroll={scroll} onClick={event => {
    onClick?.(event);
    if (event.defaultPrevented) return;
    event.preventDefault();
    if (event.ctrlKey || event.metaKey || event.shiftKey || event.altKey || props.target === "_blank" || props.download !== undefined) return;
    onNavigate?.({ preventDefault() {} });
  }}>{children}</a>
}));

export const snapshot: ControlPlaneSnapshot = {
  offerings: [{
    id: "postgresql-18",
    service: { id: "postgresql", revision: 1, contentDigest: `sha256:${"1".repeat(64)}` },
    displayName: "PostgreSQL 18",
    description: "Managed PostgreSQL",
    engineFamily: "postgresql",
    engineVersion: "18",
    state: "AVAILABLE",
    quotaShapes: [{
      id: "pg-small",
      displayName: "开发型",
      cpuMillicores: 500,
      memoryMiB: 1024,
      storageGiB: 10
    }]
  }],
  regions: [{
    id: "local-primary",
    displayName: "本机主区域",
    profile: "LOCAL_MACHINE",
    state: "READY",
    inspectedAt: "2026-08-26T12:00:00Z",
    capacity: { cpuMillicores: 4000, memoryMiB: 8192, storageGiB: 100 }
  }],
  entitlements: [{
    id: "quota-primary",
    offeringId: "postgresql-18",
    quotaShapeId: "pg-small",
    purchasedCount: 1,
    reservedCount: 0,
    consumedCount: 0,
    resourceVersion: 1,
    activatedAt: "2026-08-26T12:00:00Z"
  }],
  installations: []
};

export const liveServiceDefinition = {
  id: "postgresql",
  displayName: "PostgreSQL",
  description: "由 Matrix 管理的关系数据库服务。",
  revision: 1,
  contentDigest: `sha256:${"1".repeat(64)}`,
  activationPrerequisite: "PERMISSION_ONLY" as const,
  state: "AVAILABLE" as const
};

export function liveServiceDirectory(available: boolean) {
  return {
    services: [liveServiceDefinition],
    activationCapability: {
      action: "managedservice.service-activation.activate" as const,
      resource: { kind: "SERVICE_ACTIVATION" as const, id: "collection" as const },
      available,
      ...(available ? {} : { restrictionReason: "AUTHORITY_REQUIRED" as const })
    }
  };
}

export const liveApplicationReadSnapshot: ApplicationReadSnapshot = {
  etag: '"7"',
  application: {
    apiVersion: "paas.matrix.xiak.com/v1",
    kind: "Application",
    metadata: {
      id: "app-live-checkout",
      name: "live-checkout",
      scope: { kind: "TENANT", tenantId: "organization-test" },
      labels: { environment: "production" },
      resourceVersion: 7,
      createdAt: "2026-09-08T08:00:00Z",
      updatedAt: "2026-09-08T09:00:00Z"
    }
  }
};

export const liveApplicationDirectoryPage: ApplicationDirectoryPage = {
  items: [liveApplicationReadSnapshot.application],
  nextAfter: null
};

export const liveServiceRoleTemplate: ServiceRoleTemplate = {
  id: "managedservice.installation-reader",
  version: 2,
  contentDigest: `sha256:${"c".repeat(64)}`,
  status: "ACTIVE",
  spec: {
    product: "managedservice",
    servicePurpose: "PAAS",
    roleName: "ManagedServiceInstallationReader",
    roleDescription: "Read one installation.",
    maxSessionDurationSeconds: 900,
    policyVersion: {
      policyId: "system.managedservice-installation-reader",
      versionId: "version-v1",
      contentDigest: `sha256:${"b".repeat(64)}`
    },
    workloads: [{
      resourceKind: "SERVICE_INSTALLATION",
      bindAction: "managedservice.service-installation.service-role.bind",
      unbindAction: "managedservice.service-installation.service-role.unbind"
    }]
  }
};

// Page tests exercise the real session, route and data providers without
// starting the independent header menus and keyboard listeners.
function PageOnlyHeader() { return null; }

// Any test that enters Audit must mount its real workspace and credential flow.
function UnexpectedAuditWorkspace(): never {
  throw new Error("Mount AuditWorkspace for an audit route");
}

export async function renderConsole({
  section = "overview",
  experience,
  openWorkspace = false,
  load = vi.fn().mockResolvedValue(snapshot),
  getInstallation,
  terminateInstallation,
  inspectServiceAuthorization,
  readApplication,
  listApplications,
  bindServiceRole,
  unbindServiceRole,
  listServiceDefinitions,
  getServiceActivation,
  activateService,
  activateQuota,
  createInstallation,
  listCommandResults,
  logout = vi.fn().mockResolvedValue(undefined),
  accountRepository,
  iamRepository,
  roleSelfService,
  product,
  view: initialView,
  heldRoute
}: {
  section?: ConsoleSection;
  view?: ServiceView;
  product?: ControlPlaneRouteSelection["product"];
  experience?: ExperienceSnapshot;
  openWorkspace?: boolean;
  load?: ControlPlaneRepository["load"];
  getInstallation?: ControlPlaneRepository["getInstallation"];
  terminateInstallation?: ControlPlaneRepository["terminateInstallation"];
  inspectServiceAuthorization?: ControlPlaneRepository["inspectServiceAuthorization"];
  readApplication?: ControlPlaneRepository["readApplication"];
  listApplications?: ControlPlaneRepository["listApplications"];
  bindServiceRole?: ControlPlaneRepository["bindServiceRole"];
  unbindServiceRole?: ControlPlaneRepository["unbindServiceRole"];
  listServiceDefinitions?: ControlPlaneRepository["listServiceDefinitions"];
  getServiceActivation?: ControlPlaneRepository["getServiceActivation"];
  activateService?: ControlPlaneRepository["activateService"];
  activateQuota?: ControlPlaneRepository["activateQuota"];
  createInstallation?: ControlPlaneRepository["createInstallation"];
  listCommandResults?: ControlPlaneRepository["listCommandResults"];
  logout?: IamRepository["logout"];
  accountRepository?: AccountRepository;
  iamRepository?: IamRepository;
  roleSelfService?: IamRepository["roleSelfService"];
  heldRoute?: { href: string; ready: boolean; promise: Promise<void> };
} = {}, {
  header = PageOnlyHeader,
  auditWorkspace = UnexpectedAuditWorkspace
}: Partial<Pick<ComponentProps<typeof ConsoleShellRenderer>, "header" | "auditWorkspace">> = {}) {
  const loadedInstallations = new Map<string, ControlPlaneSnapshot["installations"][number]>();
  const trackedLoad = vi.fn<ControlPlaneRepository["load"]>(async (...args) => {
    const result = await load(...args);
    for (const installation of result.installations ?? []) loadedInstallations.set(installation.id, installation);
    return result;
  });
  const repository: ControlPlaneRepository = {
    load: trackedLoad,
    getInstallation: getInstallation ?? vi.fn(async (_credential, installationId) => {
      const installation = loadedInstallations.get(installationId);
      if (!installation) throw new HttpProblem(404, "INSTALLATION_NOT_FOUND");
      return installation;
    }),
    terminateInstallation,
    activateQuota: activateQuota ?? vi.fn(),
    createInstallation: createInstallation ?? vi.fn(),
    readApplication,
    listApplications,
    inspectServiceAuthorization,
    bindServiceRole,
    unbindServiceRole,
    listServiceDefinitions,
    getServiceActivation,
    activateService,
    listCommandResults
  };
  const iam: IamRepository = iamRepository ?? {
    async login() {
      return {
        outcome: "AUTHENTICATED",
        credential: "renderer-test-memory-only-session",
        mustChangePassword: false,
        session: {
          id: "session-test",
          organizationId: "organization-test",
          principalId: "principal-test",
          status: "ACTIVE",
          issuedAt: "2026-08-26T12:00:00Z",
          expiresAt: "2099-08-26T20:00:00Z"
        }
      };
    },
    async changePassword() {},
    logout,
    roleSelfService
  };
  const user = userEvent.setup({ delay: null });
  const controls = createRef<{
    replaceRepository(next: ControlPlaneRepository): void;
    setHref(href: string): void;
  }>();
  function RoutedPage() {
    const [activeRepository, setActiveRepository] = useState(repository);
    const [href, setHref] = useState(consoleRouteHref({ section, view: initialView, product }));
    useImperativeHandle(controls, () => ({ replaceRepository: setActiveRepository, setHref }), []);
    if (heldRoute && href === heldRoute.href && !heldRoute.ready) throw heldRoute.promise;
    return <SearchQuery.Provider value={navigation.query}><ConsoleShellRenderer auditWorkspace={auditWorkspace} header={header} accountRepository={accountRepository} experience={experience} repository={activeRepository} selection={parseControlPlanePathname(new URL(href, "https://matrix.invalid").pathname)} /></SearchQuery.Provider>;
  }
  const view = render(
    <LocaleProvider><SessionProvider repository={iam}>
      <Suspense fallback={<p>Route bundle loading</p>}><RoutedPage /></Suspense>
    </SessionProvider></LocaleProvider>
  );
  await user.type(screen.getByLabelText("密码", { exact: true }), "renderer-test-password");
  await user.click(screen.getByRole("button", { name: "登录控制台" }));
  // The protected route stays mounted while its session becomes authenticated.
  if (!controls.current) throw new Error("Console route did not mount");
  const { replaceRepository, setHref } = controls.current;
  function commitRoute(target: string) {
    navigation.query = new URL(target, "https://matrix.invalid").search.slice(1);
    setHref(target);
  }
  if (heldRoute) navigation.push.mockImplementation(commitRoute);
  if (!product && ["overview", "catalog", "quotas", "installations", "regions"].includes(section)) {
    await waitFor(() => expect(load).toHaveBeenCalled());
  }
  if (openWorkspace) await user.click(await screen.findByRole("button", { name: section === "quotas" ? "激活配额" : section === "installations" ? "安装服务" : "查看平台状态" }));
  const loginDestination = navigation.replace.mock.calls.at(-1)?.[0];
  navigation.replace.mockClear();
  return { user, view, repository, replaceRepository, commitRoute, loginDestination };
}

afterEach(() => {
  cleanup();
  localStorage.clear();
  useConsoleUiStore.setState({ sidebarOverlayOpen: false, workspaceOpen: false });
  vi.clearAllMocks();
  vi.unstubAllGlobals();
  navigation.push.mockReset();
  navigation.replace.mockReset();
  vi.useRealTimers();
  navigation.query = "";
});
