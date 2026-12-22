"use client";

import {
  Fragment,
  Suspense,
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ComponentProps,
  type ComponentType,
  type KeyboardEvent as ReactKeyboardEvent,
  type PointerEvent as ReactPointerEvent
} from "react";
import { ConsoleLink as Link, DirectoryQueryProvider, replaceDirectoryQuery } from "../routes/ConsoleNavigation";
import { useRouter, useSearchParams } from "next/navigation";
import { useTranslations } from "next-intl";
import {
  Activity,
  Bell,
  Boxes,
  Building2,
  ChartNoAxesCombined,
  ChevronRight,
  CircleGauge,
  Clock3,
  Database,
  FileText,
  Star,
  Gauge,
  GitBranch,
  KeyRound,
  Network,
  LayoutDashboard,
  MapPin,
  Menu,
  PackageSearch,
  PackagePlus,
  PanelRightClose,
  RefreshCcw,
  ScrollText,
  ServerCog,
  Settings2,
  ShieldCheck,
  Users,
  Workflow,
  X
} from "lucide-react";
import { useSession } from "@/features/auth/application/SessionProvider";
import { accountSettingsSection, accountSettingsSections, defaultAccountSettingsSection, type AccountSettingsSection } from "@/features/auth/domain/accounts";
import { useEffectiveCredential, useRoleSession } from "@/features/auth/application/RoleSessionProvider";
import { LiveRoleSelfService } from "@/features/auth/renderers/LiveRoleSelfService";
import { AccountAccessProvider, useAccountAccess, useAccountCapabilities } from "@/features/auth/application/AccountAccessProvider";
import { LoginRenderer } from "@/features/auth/renderers/LoginRenderer";
import type { AccountRepository } from "@/features/auth/repositories/iamRepository";
import {
  App,
  Alert,
  Button,
  ContentPage,
  Layout,
  Sider,
  PageSkeleton,
  Progress,
  ReadBoundary,
  useLeaveConfirmation,
  type PageCommand
} from "@ui/xiak";
import { ControlPlaneProvider, useControlPlane } from "../application/ControlPlaneProvider";
import { useConsoleUiStore } from "../application/consoleUiStore";
import { useLiveServiceActivation } from "../application/liveServiceActivation";
import { usePreviewServiceActivation } from "../application/previewServiceActivation";
import type { ExperienceSnapshot } from "../domain/experience";
import { managedServiceProduct } from "../domain/managedServiceProduct";
import { serviceWorkspaceMayLoad } from "../domain/serviceActivation";
import { consoleRouteHref, productWorkspaceFor, type ControlPlaneRouteSelection } from "../domain/selection";
import type { ControlPlaneRepository } from "../repositories/controlPlaneRepository";
import { httpControlPlaneRepository } from "../repositories/httpControlPlaneRepository";
import type {
  ConsoleNavigationItemScene,
  ConsoleWorkspaceScene,
  NavigationIconKind
} from "../scenes/consoleScene";
import type { ConsoleHeaderProps } from "./ConsoleHeader";
import { ConsoleContentLoadingRenderer } from "./ConsoleContentLoadingRenderer";
import { ConsoleContentRenderer } from "./ConsoleContentRenderer";
import { ManagedProductActivation } from "./ManagedProductActivation";
import { ConsoleWorkspaceRenderer } from "./ConsoleWorkspaceRenderer";
import { ManagedServiceCommandNotice, ManagedServicePageActions } from "./ManagedServiceCommandNotice";
import styles from "./ConsoleShellRenderer.module.css";
import { managedProductIcons, useServiceDirectory } from "./ServiceDirectory";
import type { WorkspaceId } from "../scenes/serviceDirectory";
import { parseControlPlanePathname } from "../routes/parseControlPlaneRoute";
import { ConsoleNavigationProvider, useConsoleNavigation } from "../routes/ConsoleNavigation";
import { buildConsoleFrame } from "../scenes/buildConsoleScene";

const contextIcons = {
  console: LayoutDashboard,
  "managed-services": Boxes,
  regions: MapPin,
  applications: Boxes,
  ...managedProductIcons,
  devops: GitBranch,
  monitoring: ChartNoAxesCombined,
  logs: FileText,
  audit: ScrollText,
  iam: ShieldCheck
} satisfies Record<WorkspaceId | "console" | "managed-services", typeof Database>;

const navigationIcons = {
  policy: FileText,
  sso: Network,
  key: KeyRound,
  sessions: Clock3,
  users: Users,
  settings: Settings2,
  tenants: Building2,
  overview: LayoutDashboard,
  messages: Bell,
  resources: Boxes,
  operations: Activity,
  catalog: PackageSearch,
  quota: Gauge,
  installation: ServerCog,
  region: MapPin,
  pipeline: Workflow,
  observability: ChartNoAxesCombined,
  audit: ScrollText,
  access: ShieldCheck
} satisfies Record<NavigationIconKind, typeof Database>;

function ShellFrame({ children }: { children: React.ReactNode }) {
  return (
    <App.Frame className={styles.shellContainer}>
      <App.Background />
      <App.Layers><App.Layer>{children}</App.Layer></App.Layers>
    </App.Frame>
  );
}

function ConsoleReadFailure({ failure, loading, onRetry }: {
  failure: NonNullable<ReturnType<typeof useControlPlane>["error"]>;
  loading: boolean;
  onRetry(): Promise<void>;
}) {
  const t = useTranslations("Console");
  const read = useTranslations("AccountReadBoundary");
  const status = failure.kind;
  const diagnostic = failure.problem ? {
    code: failure.problem.code,
    requestId: failure.problem.requestId,
    status: failure.problem.status
  } : undefined;
  const action = status === "forbidden" ? <Button asChild variant="secondary"><Link href="/console/access/">{t("openAccess")}</Link></Button> : undefined;
  return <ReadBoundary status={status} loading={null}
    failure={{ title: read(`titles.${status}`), description: `${t(`errors.${status}`)}${status === "forbidden" ? ` ${read("forbiddenRecovery")}` : ""}`, action }}
    labels={{ retry: read("retry"), copyDiagnostic: read("copyDiagnostic"), copied: read("copied"), copyFailed: read("copyFailed") }}
    diagnostic={diagnostic} retryDisabled={loading} onRetry={status === "unavailable" ? () => { void onRetry(); } : undefined} />;
}

// Header state must not invalidate the service page, its forms or sidebars.
// Only these overlay boundaries subscribe to the header's open/closed state.
function HeaderBackdrop() {
  const t = useTranslations("Console");
  const panel = useConsoleUiStore((state) => state.headerPanel);
  const setPanel = useConsoleUiStore((state) => state.setHeaderPanel);
  if (!panel || panel === "products") return null;
  return <button tabIndex={-1} aria-label={t("closeOverlay")} className={styles.globalBackdrop} onClick={() => setPanel(null)} type="button" />;
}

function ServiceLayout({ children }: { children: React.ReactNode }) {
  const catalogOpen = useConsoleUiStore((state) => state.headerPanel === "products");
  return <Layout inert={catalogOpen}>{children}</Layout>;
}

const settingsSectionMessages = {
  "sign-in": "settingsSignIn",
  "personal-security": "settingsPersonalSecurity",
  "account-security": "settingsAccountSecurity"
} as const satisfies Record<AccountSettingsSection, "settingsSignIn" | "settingsPersonalSecurity" | "settingsAccountSecurity">;

function SettingsNavigationFallback({ item, onAccepted }: { item: ConsoleNavigationItemScene; onAccepted(): void }) {
  const navigationText = useTranslations("ServiceNavigation");
  return <Link aria-current={item.selected ? "page" : undefined} aria-description={navigationText("items.settings.hint")} className={styles.contextItem} data-selected={item.selected ? "true" : undefined} href={`/console/access/settings/?section=${defaultAccountSettingsSection}`} onAccepted={onAccepted} title={navigationText("items.settings.hint")}>
    <span className={styles.contextIcon}><Settings2 aria-hidden="true" /></span><span className={styles.contextLabel}>{navigationText("items.settings.label")}</span>
  </Link>;
}

function SettingsNavigationBranch({ item, onAccepted, pendingHref }: { item: ConsoleNavigationItemScene; onAccepted(): void; pendingHref: string | null }) {
  const query = useSearchParams();
  const navigationText = useTranslations("ServiceNavigation");
  const accountText = useTranslations("AccountAccess");
  const [expanded, setExpanded] = useState(item.selected);
  const requested = item.selected
    ? pendingHref ? new URL(pendingHref, "https://matrix.invalid").searchParams.get("section") : query.get("section")
    : null;
  const selectedSection = accountSettingsSection(requested);
  return <div className={styles.settingsBranch} data-active={item.selected ? "true" : undefined}>
    <button aria-controls="iam-settings-navigation" aria-expanded={expanded} className={`${styles.contextItem} ${styles.contextItemButton}`} data-branch-active={item.selected ? "true" : undefined} onClick={() => setExpanded((current) => !current)} title={navigationText("items.settings.hint")} type="button">
      <span className={styles.contextIcon}><Settings2 aria-hidden="true" /></span><span className={styles.contextLabel}>{navigationText("items.settings.label")}</span><ChevronRight aria-hidden="true" className={styles.settingsChevron} />
    </button>
    {expanded ? <nav aria-label={accountText("settingsNavigation")} className={styles.settingsChildren} id="iam-settings-navigation">
      {accountSettingsSections.map((section) => {
        const active = item.selected && selectedSection === section;
        const label = accountText(settingsSectionMessages[section]);
        return <Link aria-current={active ? "page" : undefined} className={styles.settingsChild} data-selected={active ? "true" : undefined} href={`/console/access/settings/?section=${section}`} key={section} onAccepted={onAccepted} title={label}>{label}</Link>;
      })}
    </nav> : null}
  </div>;
}

type WorkspaceSize = "compact" | "medium" | "wide";

// Route-level identity is known before feature data or heading contributions
// arrive. Keep query subscriptions here rather than rerendering the shell.
function ConsolePageHeader({ selection, pendingHref, title, ...props }: Omit<ComponentProps<typeof ContentPage.Header>, "back"> & { selection: ControlPlaneRouteSelection; pendingHref: string | null }) {
  const query = useSearchParams();
  const { navigate } = useConsoleNavigation();
  const navigationText = useTranslations("ServiceNavigation");
  const w = useTranslations("IamWorkspace");
  const workflowParents = { "create-user": "users", "create-group": "groups", "create-policy": "policies", "policy-language": "policies", "create-role": "roles" } as const;
  const view = selection.view;
  const id = pendingHref ? new URL(pendingHref, "https://matrix.invalid").searchParams.get("id") : query.get("id");
  const parent = selection.section !== "access" || !view ? null : view in workflowParents ? workflowParents[view as keyof typeof workflowParents] : id && ["users", "groups", "policies", "roles"].includes(view) ? view : null;
  return <ContentPage.Header {...props} title={title} back={parent ? { label: w("back"), parentLabel: navigationText(`items.${parent}.label`), disabled: Boolean(pendingHref), onClick: () => navigate(`/console/access/${parent}/`) } : undefined} />;
}

const workspaceActions = {
  "quota-order": { icon: PackagePlus, primary: true },
  "installation-order": { icon: ServerCog, primary: true },
  "platform-status": { icon: Activity, primary: false }
} satisfies Record<NonNullable<ConsoleWorkspaceScene>["kind"], {
  icon: typeof Activity;
  primary: boolean;
}>;

const focusableControlSelector = [
  "a[href]",
  "button:not([disabled])",
  "input:not([disabled])",
  "select:not([disabled])",
  "textarea:not([disabled])",
  '[tabindex="0"]:not([role="separator"])'
].join(",");

function loopOverlayFocus(
  event: ReactKeyboardEvent<HTMLElement>,
  container: HTMLElement | null
) {
  if (event.key !== "Tab" || !container) return;
  const controls = Array.from(
    container.querySelectorAll<HTMLElement>(focusableControlSelector)
  ).filter((control) => control.getAttribute("aria-hidden") !== "true");
  const first = controls[0];
  const last = controls[controls.length - 1];
  if (!first || !last) return;
  if (event.shiftKey && document.activeElement === first) {
    event.preventDefault();
    last.focus();
  } else if (!event.shiftKey && document.activeElement === last) {
    event.preventDefault();
    first.focus();
  }
}

type ProductActivationController = ReturnType<typeof usePreviewServiceActivation> | ReturnType<typeof useLiveServiceActivation>;

function ConsoleShell({ activation, activationAccountId, auditWorkspace, experience, header: Header }: {
  activation: ProductActivationController;
  activationAccountId?: string;
  experience?: ExperienceSnapshot;
} & Pick<ConsoleShellProps, "auditWorkspace" | "header">) {
  const t = useTranslations("Console");
  const collection = useTranslations("Collection");
  const authErrors = useTranslations("Auth.errors");
  const accountMessages = useTranslations("AccountMenu");
  const accountText = useTranslations("AccountAccess");
  const dashboard = useTranslations("Dashboard");
  const directory = useTranslations("ServiceDirectory");
  const navigationText = useTranslations("ServiceNavigation");
  const iamWorkspaceText = useTranslations("IamWorkspace");
  const roleWorkspaceText = useTranslations("RoleWorkspace");
  const profilePublishingText = useTranslations("AuthorizationProfilePublishingPreview");
  const services = useServiceDirectory();
  const navigation = useConsoleNavigation();
  const favorites = useConsoleUiStore((state) => state.favoriteServices);
  const router = useRouter();
  const requestLeave = useLeaveConfirmation();
  const session = useSession();
  const roleSession = useRoleSession();
  const controlPlane = useControlPlane();
  const projectScene = controlPlane.projectScene;
  const prepareControlPlane = controlPlane.prepare;
  const accountAccess = useAccountAccess();
  const accountCapabilities = useAccountCapabilities();
  const scene = controlPlane.scene;
  const pendingSelection = navigation.pendingSelection;
  const staticFrame = useMemo(() => buildConsoleFrame(navigation.selection, experience), [navigation.selection, experience]);
  const destinationFrame = useMemo(() => pendingSelection ? buildConsoleFrame(pendingSelection, experience) : null, [pendingSelection, experience]);
  const committedFrame = scene ?? staticFrame;
  const frame = destinationFrame ?? committedFrame;
  const pendingScene = useMemo(
    () => pendingSelection ? projectScene(pendingSelection) : null,
    [pendingSelection, projectScene]
  );
  const pendingContent = pendingScene?.content ?? null;
  const content = pendingContent ?? scene?.content;
  const contentTransitionPending = Boolean(pendingSelection && !pendingContent);
  const contentTransitionKey = pendingSelection ? consoleRouteHref(pendingSelection) : navigation.currentHref;
  const sidebarPanel = useRef<HTMLDivElement>(null);
  const sidebarTrigger = useRef<HTMLButtonElement>(null);
  const sidebarCloseButton = useRef<HTMLButtonElement>(null);
  const [sidebarIsDrawer, setSidebarIsDrawer] = useState(false);
  const workspacePanel = useRef<HTMLElement>(null);
  const workspaceTrigger = useRef<{ focus(): void }>(null);
  const workspaceCloseButton = useRef<HTMLButtonElement>(null);
  const workspaceFocusRequested = useRef(false);
  const handledWorkspaceRequest = useRef<string | null>(null);
  const sidebarOverlayOpen = useConsoleUiStore((state) => state.sidebarOverlayOpen);
  const workspaceOpen = useConsoleUiStore((state) => state.workspaceOpen);
  const openSidebar = useConsoleUiStore((state) => state.openSidebar);
  const closeSidebar = useConsoleUiStore((state) => state.closeSidebar);
  const toggleWorkspace = useConsoleUiStore((state) => state.toggleWorkspace);
  const closeWorkspace = useConsoleUiStore((state) => state.closeWorkspace);
  const [workspaceSize, setWorkspaceSize] = useState<WorkspaceSize>("medium");
  const [activatedWorkspaceKey, setActivatedWorkspaceKey] = useState<string | null>(null);
  const [regionId, setRegionId] = useState("all");
  const setHeaderPanel = useConsoleUiStore((state) => state.setHeaderPanel);
  const principal = session.current;
  const dataOwnerKey = roleSession.mode === "ROLE"
    ? `ROLE:${roleSession.identity?.session.id ?? "unverified"}`
    : `USER:${principal?.session.id ?? "none"}:${session.sessionRevision}`;
  const selection = pendingSelection ?? navigation.selection;
  const product = productWorkspaceFor(selection);
  const productReady = !product || Boolean(activationAccountId && serviceWorkspaceMayLoad(
    activation.state,
    activation.access,
    { accountId: activationAccountId, serviceKey: product }
  ));
  const organizationId = committedFrame.scope?.organization.id;
  const effectiveOrganizationId = organizationId ?? principal?.session.organizationId;
  const organizationName = committedFrame.scope?.organization.name;
  const headerIdentity = useMemo(() => roleSession.identity ? ({
    accountType: accountMessages("role"),
    loginName: roleSession.identity.role.name,
    principalId: roleSession.identity.role.id,
    tenant: { id: roleSession.identity.account.id, name: roleSession.identity.account.displayName }
  }) : ({
    accountType: accountMessages(principal?.loginName.includes("@") ? "child" : "primary"),
    loginName: principal?.loginName ?? t("user"),
    principalId: principal?.session.principalId ?? "IAM session",
    tenant: { id: effectiveOrganizationId, name: organizationName ?? principal?.session.organizationId ?? t("unspecifiedTenant") }
  }), [principal, effectiveOrganizationId, organizationName, accountMessages, roleSession.identity, t]);
  const headerScope = useMemo(() => ({ regionId, onRegionChange: (next: string) => {
    setRegionId(next);
    replaceDirectoryQuery({ region: next === "all" ? null : next });
  } }), [regionId]);
  useEffect(() => () => useConsoleUiStore.getState().resetSessionUi(), []);

  const closeSidebarAndRestoreFocus = useCallback(() => {
    closeSidebar();
    if (sidebarOverlayOpen) sidebarTrigger.current?.focus({ preventScroll: true });
  }, [closeSidebar, sidebarOverlayOpen]);

  const closeWorkspaceAndRestoreFocus = useCallback(() => {
    closeWorkspace();
    window.setTimeout(() => workspaceTrigger.current?.focus(), 0);
  }, [closeWorkspace]);

  const workspaceKey = scene?.workspace ? `${scene.section}:${scene.workspace.kind}` : null;
  useEffect(() => { closeWorkspace(); }, [workspaceKey, closeWorkspace, productReady]);

  const command = controlPlane.managedServiceCommand;
  useEffect(() => {
    if (!command || handledWorkspaceRequest.current === command.intent.requestId) return;
    const submitted = command.intent.kind === "CREATE_INSTALLATION" && !command.restored &&
      (command.phase === "completed" || command.phase === "unknown");
    const recoveredQuota = command.intent.kind === "ACTIVATE_QUOTA" && command.result?.state === "SUCCEEDED";
    if (!submitted && !recoveredQuota) return;
    handledWorkspaceRequest.current = command.intent.requestId;
    if (workspaceOpen && scene?.workspace?.kind === (submitted ? "installation-order" : "quota-order")) closeWorkspaceAndRestoreFocus();
  }, [closeWorkspaceAndRestoreFocus, command, scene?.workspace?.kind, workspaceOpen]);

  useEffect(() => {
    if (!navigation.pendingHref) return;
    closeSidebar();
    closeWorkspace();
  }, [navigation.pendingHref, closeSidebar, closeWorkspace]);

  // Static product discovery never starts a business-data read. The accepted
  // destination owns preparation, including favorites, search and direct links.
  useEffect(() => {
    if (!pendingSelection || pendingSelection.section === "access") return;
    void prepareControlPlane(pendingSelection);
  }, [pendingSelection, prepareControlPlane]);

  useEffect(() => {
    const panel = sidebarPanel.current;
    if (!panel?.parentElement || typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(() => {
      const isDrawer = getComputedStyle(panel).position === "fixed";
      setSidebarIsDrawer(isDrawer);
      if (!isDrawer && useConsoleUiStore.getState().sidebarOverlayOpen) closeSidebar();
    });
    observer.observe(panel.parentElement);
    return () => observer.disconnect();
  }, [closeSidebar]);

  useEffect(() => {
    if (sidebarOverlayOpen) sidebarCloseButton.current?.focus({ preventScroll: true });
  }, [sidebarOverlayOpen]);

  useEffect(() => {
    if (!workspaceOpen || !workspaceFocusRequested.current) return;
    workspaceFocusRequested.current = false;
    workspaceCloseButton.current?.focus();
  }, [workspaceOpen]);

  useEffect(() => {
    const dismiss = (event: KeyboardEvent) => {
      if (event.key !== "Escape") return;
      const headerPanel = useConsoleUiStore.getState().headerPanel;
      if (headerPanel === "products") return;
      if (headerPanel) {
        setHeaderPanel(null);
        return;
      }
      if (sidebarOverlayOpen) {
        closeSidebarAndRestoreFocus();
        return;
      }
      if (workspaceOpen) closeWorkspaceAndRestoreFocus();
    };
    window.addEventListener("keydown", dismiss);
    return () => window.removeEventListener("keydown", dismiss);
  }, [setHeaderPanel, closeSidebarAndRestoreFocus, closeWorkspaceAndRestoreFocus, sidebarOverlayOpen, workspaceOpen]);

  const sessionLogout = session.logout;
  const logout = useCallback(async () => {
    if (roleSession.mode === "ROLE") {
      await roleSession.exitRole();
      setHeaderPanel(null);
      return;
    }
    if (await sessionLogout()) {
      router.replace("/");
      return;
    }
    setHeaderPanel(null);
  }, [roleSession, sessionLogout, router, setHeaderPanel]);
  const headerLogout = useCallback(() => { setHeaderPanel(null); requestLeave(logout); }, [setHeaderPanel, requestLeave, logout]);

  const roleBlocked = roleSession.mode === "BLOCKED";
  const workspaceVisible = !roleBlocked && Boolean(productReady && scene?.workspace && workspaceOpen && !navigation.pendingHref);
  const workspaceMounted = !roleBlocked && Boolean(productReady && scene?.workspace && (workspaceVisible || activatedWorkspaceKey === workspaceKey));
  const workspaceAction = !roleBlocked && productReady && scene?.workspace && !navigation.pendingHref ? workspaceActions[scene.workspace.kind] : null;
  const WorkspaceActionIcon = workspaceAction?.icon;
  const ProductContextIcon = contextIcons[frame.productId];
  const contextName = (id: keyof typeof contextIcons) => id === "console" ? t("consoleName")
    : id === "managed-services" ? t("managedServices") : directory(`services.${id}.name`);
  const productName = contextName(frame.productId);
  const selectedPage = frame.navigation.find((item) => item.selected);
  const localNavigation = frame.navigation.filter((item) => {
    if (frame.section === "access" && roleSession.mode !== "USER") return item.id === "access";
    if (frame.section !== "access" || item.id === "access" || item.id === "sessions" || item.id === "settings") return true;
    if (item.id === "users") return accountCapabilities.canListUsers;
    if (item.id === "groups") return accountCapabilities.hasPreviewWorkspace ? accountCapabilities.canListUsers : accountCapabilities.canListGroups;
    if (item.id === "policies") return accountCapabilities.hasPreviewWorkspace ? accountCapabilities.canListUsers : accountCapabilities.canViewPolicies;
    if (item.id === "roles") return accountCapabilities.hasPreviewWorkspace ? accountCapabilities.canListUsers : accountCapabilities.supportsLiveRoles && accountCapabilities.canListRoles;
    if (item.id === "service-authorizations") return accountCapabilities.hasPreviewWorkspace
      ? accountCapabilities.canListUsers : accountCapabilities.supportsLiveServiceAuthorizations &&
        (accountCapabilities.canListServiceRoleTemplates || accountCapabilities.canListServiceLinkedRoles);
    if (item.id === "keys") return accountCapabilities.hasPreviewWorkspace
      ? accountCapabilities.canListUsers
      : accountCapabilities.supportsLiveAccessKeys && accountCapabilities.canListOwnAccessKeys;
    if (item.id === "access-analysis") return accountCapabilities.hasPreviewWorkspace
      ? accountCapabilities.canListUsers
      : accountCapabilities.supportsLiveAccessAnalysis &&
        (accountCapabilities.canListAccessAnalyzers || accountCapabilities.canCreateAccessAnalyzers);
    if (item.id === "security-reports") return accountCapabilities.hasPreviewWorkspace
      ? accountCapabilities.canListUsers
      : accountCapabilities.supportsLiveSecurityReports;
    if (item.id === "authorization-profiles") return accountCapabilities.hasPreviewWorkspace && accountCapabilities.canListUsers;
    if (item.id === "tenants") return accountCapabilities.canReadAccounts;
    return accountCapabilities.hasPreviewWorkspace && accountCapabilities.canListUsers;
  });
  const accessTitles = { "create-user": accountText("createUserTitle"), "create-group": iamWorkspaceText("createGroup"), "create-policy": iamWorkspaceText("createPolicy"), "policy-language": iamWorkspaceText("policyLanguagePreview"), "create-role": iamWorkspaceText("createRole"), "service-authorizations": roleWorkspaceText("serviceAuthorization"), "role-access": accountText("roleAccessTitle"), "authorization-profiles": profilePublishingText("workspaceTitle"), tenants: accountText("tenantAccounts") };
  const accessView = frame.section === "access" ? pendingSelection?.view ?? navigation.selection.view : undefined;
  const pageTitle = accessView && accessView in accessTitles ? accessTitles[accessView as keyof typeof accessTitles] : selectedPage ? navigationText(`items.${selectedPage.messageKey}.label`) : frame.section === "overview" ? dashboard("title") : t(`pages.${frame.section}.title`);
  const workspaceCommand: PageCommand | undefined = workspaceAction && WorkspaceActionIcon ? {
    id: "workspace", label: t(`workspaceActions.${scene!.workspace!.kind}.${workspaceVisible ? "expanded" : "collapsed"}`),
    icon: workspaceVisible ? <PanelRightClose aria-hidden="true" /> : <WorkspaceActionIcon aria-hidden="true" />,
    disabled: Boolean(pendingSelection), controls: "console-workspace", expanded: workspaceVisible,
    onSelect: toggleWorkspaceWithFocus, variant: workspaceVisible || !workspaceAction.primary ? "secondary" : "primary"
  } : undefined;
  const managedServicePage = !roleBlocked && productReady && !pendingSelection && selection.view !== "specifications" && ["catalog", "quotas", "installations"].includes(frame.section);
  const recheckPermissions = frame.section === "access" && !frame.preview && roleSession.mode === "USER" && accessView !== "sessions" && accessView !== "role-access" ? {
    id: "refresh-iam-permissions",
    label: accountText(accountAccess.loading ? "refreshingPermissions" : "refreshPermissions"),
    icon: <RefreshCcw aria-hidden="true" />,
    disabled: Boolean(pendingSelection) || accountAccess.loading,
    onSelect: accountAccess.reload
  } : undefined;
  const headerCommands = recheckPermissions ? undefined
    : managedServicePage ? <ManagedServicePageActions key={`${dataOwnerKey}:${navigation.currentHref}`} focusRef={workspaceTrigger} primary={workspaceCommand} />
    : workspaceAction ? <ContentPage.Commands label={collection("pageActions")} focusRef={workspaceTrigger} primary={workspaceCommand} /> : undefined;
  const loadingLabel = pendingSelection || !scene ? t("openingPage", { name: pageTitle }) : t("refreshingPage");
  const contentLoading = <ConsoleContentLoadingRenderer experience={Boolean(experience)} label={loadingLabel} selection={pendingSelection ?? navigation.selection} />;
  const pageContent = content ? <Suspense fallback={contentLoading}><DirectoryQueryProvider pendingHref={pendingContent ? navigation.pendingHref : null} regions={frame.scope?.regions} selectRegion={setRegionId}>
    <ConsoleContentRenderer accountId={activationAccountId} auditWorkspace={auditWorkspace} pendingHref={pendingContent ? navigation.pendingHref : null} preview={frame.preview} scene={content} scope={{ regionId }} />
  </DirectoryQueryProvider></Suspense> : !controlPlane.error ? contentLoading : null;
  const resourceContent = <Fragment key={dataOwnerKey}>
    {controlPlane.error && !(content?.kind === "installations" && controlPlane.error.kind === "unavailable")
      ? <ConsoleReadFailure failure={controlPlane.error} loading={controlPlane.loading} onRetry={controlPlane.reload} /> : pageContent}
  </Fragment>;

  function resizeWorkspace(event: ReactPointerEvent<HTMLDivElement>) {
    event.preventDefault();
    const rem = Number.parseFloat(getComputedStyle(document.documentElement).fontSize);
    const update = (pointer: PointerEvent) => {
      const width = (window.innerWidth - pointer.clientX) / rem;
      setWorkspaceSize(width < 20.625 ? "compact" : width > 28.125 ? "wide" : "medium");
    };
    const finish = () => {
      window.removeEventListener("pointermove", update);
      window.removeEventListener("pointerup", finish);
    };
    window.addEventListener("pointermove", update);
    window.addEventListener("pointerup", finish);
  }

  function toggleWorkspaceWithFocus() {
    if (workspaceVisible) {
      closeWorkspaceAndRestoreFocus();
      return;
    }
    workspaceFocusRequested.current = true;
    setActivatedWorkspaceKey(workspaceKey);
    toggleWorkspace();
  }

  function handleSidebarKeyDown(event: ReactKeyboardEvent<HTMLDivElement>) {
    if (!sidebarOverlayOpen) return;
    if (event.key === "Escape") {
      event.preventDefault();
      event.stopPropagation();
      closeSidebarAndRestoreFocus();
      return;
    }
    loopOverlayFocus(event, sidebarPanel.current);
  }

  function handleWorkspaceKeyDown(event: ReactKeyboardEvent<HTMLElement>) {
    if (event.key === "Escape") {
      event.preventDefault();
      event.stopPropagation();
      closeWorkspaceAndRestoreFocus();
      return;
    }
    if (workspacePanel.current && getComputedStyle(workspacePanel.current).position === "fixed") {
      loopOverlayFocus(event, workspacePanel.current);
    }
  }

  return (
    <ShellFrame>
      <App>
        <App.Base className={styles.shellBase} data-sidebar-overlay-open={sidebarOverlayOpen ? "true" : "false"} data-workspace-overlay-open={workspaceVisible ? "true" : "false"}>
          <Header
            identity={headerIdentity}
            onLogout={headerLogout}
            revoking={session.phase === "revoking" || roleSession.busy === "exit" || roleSession.busy === "restore" || roleSession.mode === "BLOCKED"}
            roleAccessHref={frame.preview || roleSession.supported ? "/console/access/role-access/" : undefined}
            roleSessionActive={roleSession.mode !== "USER"}
            scene={committedFrame}
            readServiceDefinitions={controlPlane.readServiceDefinitions}
            scope={headerScope}
          />

          <HeaderBackdrop />

          <ServiceLayout>
            <Sider className={styles.sider}>
              <Sider.RailMenu data-surface="shell" aria-label={frame.preview ? navigationText("favorites") : t("productNavigation")} className={styles.rail}>
                <div className={styles.railHeader}>
                  <Link aria-current={frame.section === "overview" ? "page" : undefined} aria-label={t("dashboardHome")} className={styles.railHome} href="/console/" onAccepted={closeSidebarAndRestoreFocus} title={t("dashboardHome")}><LayoutDashboard aria-hidden="true" /></Link>
                </div>
                <div className={styles.railItems}>
                  {frame.preview ? favorites.flatMap((id) => services.filter((service) => service.id === id)).map((service) => {
                    const Icon = contextIcons[service.id];
                    const selected = service.id === frame.productId;
                    return <Link aria-current={selected ? "page" : undefined} aria-label={service.label} className={styles.railItem} data-selected={selected ? "true" : undefined} href={service.href} key={service.id} onAccepted={() => { closeSidebarAndRestoreFocus(); useConsoleUiStore.getState().visitService(service.id); }} title={service.label}><Icon aria-hidden="true" /><span className={styles.railTooltip}>{service.label}</span></Link>;
                  }) : frame.rail.map((item) => {
                    const Icon = contextIcons[item.id];
                    const label = contextName(item.id);
                    return (
                      <Link aria-current={item.selected ? (item.href === consoleRouteHref(selection) ? "page" : "location") : undefined} aria-label={label} className={styles.railItem} data-selected={item.selected ? "true" : undefined} href={item.href} key={item.id} onAccepted={closeSidebarAndRestoreFocus} title={label}>
                        <Icon aria-hidden="true" /><span className={styles.railTooltip}>{label}</span>
                      </Link>
                    );
                  })}
                  {frame.preview ? <button aria-label={navigationText("addFavorite")} className={styles.railItem} onClick={() => setHeaderPanel("products")} title={navigationText("addFavorite")} type="button"><Star aria-hidden="true" /><span className={styles.railTooltip}>{navigationText("addFavorite")}</span></button> : null}
                </div>
              </Sider.RailMenu>

              <Sider.ContextMenu
                aria-label={sidebarOverlayOpen ? t("productNavigation") : undefined}
                aria-modal={sidebarOverlayOpen ? true : undefined}
                className={styles.contextMenu}
                id="console-product-navigation"
                inert={sidebarIsDrawer && !sidebarOverlayOpen}
                onKeyDown={handleSidebarKeyDown}
                ref={sidebarPanel}
                role={sidebarOverlayOpen ? "dialog" : undefined}
              >
                <div className={styles.contextSlide}>
                  <div className={styles.contextHeader}>
                    <span className={styles.contextProductIcon}><ProductContextIcon aria-hidden="true" /></span>
                    <strong title={productName}>{productName}</strong>
                    <Button aria-label={t("closeNavigation")} className={styles.contextCloseButton} onClick={closeSidebarAndRestoreFocus} ref={sidebarCloseButton} iconOnly size="small" variant="ghost"><X aria-hidden="true" /></Button>
                  </div>
                  <nav aria-label={t("navigation")} className={styles.contextNavigation}>
                    {localNavigation.map((item, index) => {
                      const Icon = navigationIcons[item.icon];
                      return (
                        <Fragment key={item.id}>
                          {item.group && item.group !== localNavigation[index - 1]?.group ? <p>{iamWorkspaceText(item.group)}</p> : null}
                          {item.id === "settings" ? <Suspense fallback={<SettingsNavigationFallback item={item} onAccepted={closeSidebarAndRestoreFocus} />}>
                            <SettingsNavigationBranch item={item} key={item.selected ? "selected" : "idle"} onAccepted={closeSidebarAndRestoreFocus} pendingHref={navigation.pendingHref} />
                          </Suspense> : <Link aria-current={item.selected ? "page" : undefined} aria-description={navigationText(`items.${item.messageKey}.hint`)} className={styles.contextItem} data-selected={item.selected ? "true" : undefined} href={item.href} onAccepted={closeSidebarAndRestoreFocus} title={navigationText(`items.${item.messageKey}.hint`)}>
                            <span className={styles.contextIcon}><Icon aria-hidden="true" /></span><span className={styles.contextLabel}>{navigationText(`items.${item.messageKey}.label`)}</span>{typeof item.count === "number" ? <em>{item.count}</em> : null}
                          </Link>}
                        </Fragment>
                      );
                    })}
                  </nav>
                  <div className={styles.contextCallout}>
                    <CircleGauge aria-hidden="true" />
                    <div><strong>{frame.preview ? t("previewEnvironment") : t("localDeployment")}</strong><span>{frame.preview ? t("previewDescription") : t("deploymentDescription")}</span></div>
                  </div>
                </div>
              </Sider.ContextMenu>
              <Sider.ResizeHandle />
            </Sider>

            <button aria-hidden="true" aria-label={t("closeNavigation")} className={styles.overlayBackdrop} onClick={closeSidebarAndRestoreFocus} tabIndex={-1} type="button" />

            <Layout.Content>
              <ContentPage parentLabel={pageTitle} utility={recheckPermissions} pending={Boolean(pendingSelection)} data-navigating={pendingSelection ? "true" : undefined}>
                <Suspense fallback={<ContentPage.Header title={pageTitle} />}><ConsolePageHeader title={pageTitle} selection={pendingSelection ?? navigation.selection} pendingHref={navigation.pendingHref} navigationFocusKey={navigation.navigationFocusKey} className={styles.pageHeader}
                  leading={<Button aria-controls="console-product-navigation" aria-expanded={sidebarOverlayOpen} aria-label={t("openNavigation")} className={styles.mobileMenuButton} onClick={openSidebar} ref={sidebarTrigger} iconOnly size="small" variant="ghost"><Menu aria-hidden="true" /></Button>}
                  trailing={headerCommands}
                  progress={pendingSelection || controlPlane.loading && frame.section !== "access" ? <Progress aria-label={loadingLabel} className={styles.navigationProgress} /> : null} /></Suspense>
                <ContentPage.Body inactive={Boolean(pendingSelection)} transitionKey={contentTransitionKey}>
                  {contentTransitionPending && pendingSelection ? <div className={styles.pageCanvas}><ConsoleContentLoadingRenderer experience={Boolean(experience)} label={loadingLabel} selection={pendingSelection} /></div> : <div aria-busy={controlPlane.loading && frame.section !== "access"} className={styles.pageCanvas}>
                    {session.error ? <Alert className={styles.feedback} status="danger">{authErrors(session.error)}</Alert> : null}
                    {managedServicePage && !workspaceVisible ? <ManagedServiceCommandNotice installations={content?.kind === "installations" ? content.installations : undefined} offeringId={navigation.selection.product && managedServiceProduct(navigation.selection.product).offeringId} /> : null}
                    {roleBlocked ? <LiveRoleSelfService /> : product ? <ManagedProductActivation account={{ id: activationAccountId ?? "", name: frame.scope?.organization.name }} activation={activation} preview={frame.preview} product={product}>
                      {resourceContent}
                    </ManagedProductActivation> : resourceContent}
                  </div>}
                </ContentPage.Body>
              </ContentPage>
            </Layout.Content>

            <button aria-hidden="true" aria-label={t("closeWorkspace")} className={styles.workspaceBackdrop} onClick={closeWorkspaceAndRestoreFocus} tabIndex={-1} type="button" />
            <Layout.Workspace inert={!workspaceVisible} aria-hidden={!workspaceVisible} className={styles.workspacePane} data-size={workspaceSize} data-visible={workspaceVisible ? "true" : "false"} id="console-workspace" onKeyDown={handleWorkspaceKeyDown} ref={workspacePanel}>
              <div
                aria-label={t("resizeWorkspace")}
                aria-orientation="vertical"
                aria-valuemax={3}
                aria-valuemin={1}
                aria-valuenow={workspaceSize === "compact" ? 1 : workspaceSize === "wide" ? 3 : 2}
                className={styles.workspaceResizeHandle}
                onKeyDown={(event) => {
                  if (!["ArrowLeft", "ArrowRight", "Home", "End"].includes(event.key)) return;
                  event.preventDefault();
                  if (event.key === "ArrowLeft") setWorkspaceSize(workspaceSize === "compact" ? "medium" : "wide");
                  if (event.key === "ArrowRight") setWorkspaceSize(workspaceSize === "wide" ? "medium" : "compact");
                  if (event.key === "Home") setWorkspaceSize("compact");
                  if (event.key === "End") setWorkspaceSize("wide");
                }}
                onPointerDown={resizeWorkspace}
                role="separator"
                tabIndex={0}
              />
              <Button aria-label={t("closeWorkspace")} className={styles.workspaceCloseButton} onClick={closeWorkspaceAndRestoreFocus} ref={workspaceCloseButton} iconOnly size="small" variant="ghost"><X aria-hidden="true" /></Button>
              {workspaceMounted && scene?.workspace ? <ConsoleWorkspaceRenderer key={dataOwnerKey} scene={scene.workspace} showCommandRecovery={workspaceVisible} /> : null}
            </Layout.Workspace>
          </ServiceLayout>
        </App.Base>
      </App>
    </ShellFrame>
  );
}

function ConsoleSignIn({ returnTo }: { returnTo: string }) {
  const query = useSearchParams().toString();
  return <LoginRenderer returnTo={returnTo + (query ? "?" + query : "")} />;
}

type ConsoleShellProps = {
  accountRepository?: AccountRepository;
  experience?: ExperienceSnapshot;
  auditWorkspace: ComponentProps<typeof ConsoleContentRenderer>["auditWorkspace"];
  header: ComponentType<ConsoleHeaderProps>;
  repository?: ControlPlaneRepository;
  selection: ControlPlaneRouteSelection;
};

function ConsoleProviders({ accountRepository, auditWorkspace, experience, header, repository, selection }: ConsoleShellProps) {
  const navigation = useConsoleNavigation();
  const session = useSession();
  const roleSession = useRoleSession();
  const credential = useEffectiveCredential();
  const product = productWorkspaceFor(navigation.pendingSelection ?? selection);
  const activationAccountId = roleSession.identity?.account.id ?? experience?.organization.id ?? session.current?.session.organizationId;
  const previewActivation = usePreviewServiceActivation({
    accountId: activationAccountId,
    actorId: roleSession.mode === "ROLE" ? roleSession.identity?.role.id : roleSession.mode === "USER" ? session.current?.session.principalId : undefined,
    preview: Boolean(experience),
    serviceKey: product
  });
  const effectiveRepository = repository ?? httpControlPlaneRepository;
  const liveActivation = useLiveServiceActivation({
    accountId: activationAccountId,
    active: !experience && Boolean(product),
    credential: credential ?? undefined,
    repository: effectiveRepository,
    serviceKey: product
  });
  const activation: ProductActivationController = experience ? previewActivation : liveActivation;
  const ready = Boolean(product && activationAccountId && serviceWorkspaceMayLoad(
    activation.state,
    activation.access,
    { accountId: activationAccountId, serviceKey: product }
  ));
  const productAccess = useMemo(() => product ? { product, ready } : null, [product, ready]);
  return <AccountAccessProvider usersFirst={selection.view === "users"} active={roleSession.mode === "USER" && selection.section === "access" && selection.view !== "sessions" && selection.view !== "role-access"} repository={accountRepository}>
    <ControlPlaneProvider experience={experience} productAccess={productAccess} repository={effectiveRepository} selection={selection}>
      <ConsoleShell activation={activation} activationAccountId={activationAccountId} auditWorkspace={auditWorkspace} experience={experience} header={header} />
    </ControlPlaneProvider>
  </AccountAccessProvider>;
}

export function ConsoleShellRenderer(props: ConsoleShellProps) {
  const session = useSession();
  const t = useTranslations("Auth");
  const returnTo = consoleRouteHref(props.selection);
  if (!session.current || (session.phase !== "authenticated" && session.phase !== "revoking")) return <Suspense fallback={<ShellFrame><PageSkeleton label={t("welcome")} layout="access" /></ShellFrame>}><ConsoleSignIn returnTo={returnTo} /></Suspense>;
  return (
    <ConsoleNavigationProvider currentHref={returnTo} selection={props.selection} parsePathname={parseControlPlanePathname}>
      <ConsoleProviders {...props} />
    </ConsoleNavigationProvider>
  );
}
