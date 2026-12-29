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
  type PointerEvent as ReactPointerEvent
} from "react";
import { ConsoleLink as Link, DirectoryQueryProvider, replaceDirectoryQuery } from "../routes/ConsoleNavigation";
import { useRouter, useSearchParams } from "next/navigation";
import { useMessages, useTranslations } from "next-intl";
import { devOpsMenu } from "@/features/devops/renderers/devOpsMenu";
import {
  Activity,
  Bell,
  Boxes,
  Building2,
  ChartNoAxesCombined,
  Clock3,
  Database,
  FileText,
  Gauge,
  GitBranch,
  KeyRound,
  Network,
  LayoutDashboard,
  MapPin,
  PackageSearch,
  PackagePlus,
  PanelRightClose,
  RefreshCw,
  ScrollText,
  ServerCog,
  Settings2,
  ShieldCheck,
  Users,
  Workflow,
  X
} from "lucide-react";
import { useSession } from "@/features/auth/application/SessionProvider";
import { useEffectiveCredential, useRoleSession } from "@/features/auth/application/RoleSessionProvider";
import { LiveRoleSelfService } from "@/features/auth/renderers/LiveRoleSelfService";
import { AccountAccessProvider, useAccountAccess, useAccountCapabilities } from "@/features/auth/application/AccountAccessProvider";
import { LoginRenderer, SessionRestoreRetry } from "@/features/auth/renderers/LoginRenderer";
import type { AccountRepository } from "@/features/auth/repositories/iamRepository";
import {
  Alert,
  Button,
  ContentPage,
  Layout,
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
  ConsoleWorkspaceScene,
  NavigationIconKind
} from "../scenes/consoleScene";
import type { ConsoleHeaderProps } from "./ConsoleHeader";
import { ConsoleContentLoadingRenderer } from "./ConsoleContentLoadingRenderer";
import { ConsoleContentRenderer } from "./ConsoleContentRenderer";
import { ManagedProductActivation } from "./ManagedProductActivation";
import { ConsoleWorkspaceRenderer } from "./ConsoleWorkspaceRenderer";
import { ManagedServiceCommandNotice, ManagedServicePageActions } from "./ManagedServiceCommandNotice";
import { ConsoleFrame, PendingConsoleFrame, type FrameHeader, type FrameLink } from "./ConsoleFrame";
import styles from "./ConsoleShellRenderer.module.css";
import { managedProductIcons } from "./ProductMenu";
import { useServiceDirectory } from "./ServiceDirectory";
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

type WorkspaceSize = "compact" | "medium" | "wide";

const workspaceActions = {
  "quota-order": { icon: PackagePlus, primary: true },
  "installation-order": { icon: ServerCog, primary: true },
  "platform-status": { icon: Activity, primary: false }
} satisfies Record<NonNullable<ConsoleWorkspaceScene>["kind"], {
  icon: typeof Activity;
  primary: boolean;
}>;
type ProductActivationController = ReturnType<typeof usePreviewServiceActivation> | ReturnType<typeof useLiveServiceActivation>;

function ConsoleShell({ activation, activationAccountId, auditWorkspace, experience, header: Header, scoped }: {
  activation: ProductActivationController;
  activationAccountId?: string;
  experience?: ExperienceSnapshot;
} & Pick<ConsoleShellProps, "auditWorkspace" | "header" | "scoped">) {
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
  const workspaceTrigger = useRef<{ focus(): void }>(null);
  const workspaceCloseButton = useRef<HTMLButtonElement>(null);
  const workspaceFocusRequested = useRef(false);
  const handledWorkspaceRequest = useRef<string | null>(null);
  const workspaceOpen = useConsoleUiStore((state) => state.workspaceOpen);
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
    closeWorkspace();
  }, [navigation.pendingHref, closeWorkspace]);

  // Static product discovery never starts a business-data read. The accepted
  // destination owns preparation, including favorites, search and direct links.
  useEffect(() => {
    if (scoped || !pendingSelection || pendingSelection.section === "access") return;
    void prepareControlPlane(pendingSelection, "pending");
  }, [pendingSelection, prepareControlPlane, scoped]);

  useEffect(() => {
    if (!workspaceOpen || !workspaceFocusRequested.current) return;
    workspaceFocusRequested.current = false;
    workspaceCloseButton.current?.focus();
  }, [workspaceOpen]);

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
  const commandWorkspace = !roleBlocked && productReady ? (pendingSelection ? pendingScene : scene)?.workspace : null;
  const workspaceAction = commandWorkspace ? workspaceActions[commandWorkspace.kind] : null;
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
  const workspacePresentation: Pick<PageCommand, "label" | "icon" | "variant"> | undefined = commandWorkspace && workspaceAction && WorkspaceActionIcon ? {
    label: t(`workspaceActions.${commandWorkspace.kind}.${workspaceVisible ? "expanded" : "collapsed"}`),
    icon: workspaceVisible ? <PanelRightClose aria-hidden="true" /> : <WorkspaceActionIcon aria-hidden="true" />,
    variant: workspaceVisible || !workspaceAction.primary ? "secondary" : "primary"
  } : undefined;
  const workspaceCommand: PageCommand | undefined = !pendingSelection && workspacePresentation ? {
    ...workspacePresentation, id: "workspace", controls: "console-workspace", expanded: workspaceVisible,
    onSelect: toggleWorkspaceWithFocus
  } : undefined;
  const managedServicePage = !roleBlocked && productReady && selection.view !== "specifications" && ["catalog", "quotas", "installations"].includes(frame.section);
  const recheckPermissions = frame.section === "access" && !frame.preview && roleSession.mode === "USER" && accessView !== "sessions" && accessView !== "role-access" ? {
    id: "refresh-iam-permissions",
    label: accountText(accountAccess.loading ? "refreshingPermissions" : "refreshPermissions"),
    icon: <RefreshCw aria-hidden="true" />,
    disabled: Boolean(pendingSelection) || accountAccess.loading,
    onSelect: accountAccess.reload
  } : undefined;
  const headerCommands = recheckPermissions ? undefined
    : pendingSelection ? <ContentPage.Commands label={collection("pageActions")} preparingPrimary={workspacePresentation} />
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

  const rail: FrameLink[] = frame.preview
    ? favorites.flatMap((id) => services.filter((service) => service.id === id)).map((service) => ({
      ...service, icon: contextIcons[service.id], selected: service.id === frame.productId,
      visit: () => useConsoleUiStore.getState().visitService(service.id)
    }))
    : frame.rail.map((item) => ({ ...item, icon: contextIcons[item.id], label: contextName(item.id) }));
  const items = localNavigation.map((item) => ({
    ...item, icon: navigationIcons[item.icon], group: item.group && iamWorkspaceText(item.group),
    label: navigationText(`items.${item.messageKey}.label`), hint: navigationText(`items.${item.messageKey}.hint`)
  }));
  const productMenu = Boolean(scoped && (selection.product || frame.section === "devops" || frame.section === "applications"));
  const messages = useMessages();
  const preparingMenu = productMenu && frame.section === "devops" && !roleBlocked && !controlPlane.error
    ? devOpsMenu(messages, selection.view ?? "overview", false) : undefined;
  const links = scoped && !productMenu ? [...items, ...scoped.rail.filter(link => !items.some(item => item.href === link.href))] : items;
  return <ConsoleFrame home={scoped?.home ?? "/console/"} atHome={frame.section === "overview"} preview={frame.preview}
    productMenu={productMenu} preparingMenu={preparingMenu} rail={scoped?.rail ?? rail} productIcon={ProductContextIcon} productName={productName} items={links} pageTitle={pageTitle}
    utility={recheckPermissions} actions={headerCommands} transitionKey={contentTransitionKey}
    workspaceVisible={workspaceVisible} onDismissWorkspace={closeWorkspaceAndRestoreFocus}
    header={scoped?.header ?? <Header
            identity={headerIdentity}
            onLogout={headerLogout}
            revoking={session.phase === "revoking" || roleSession.busy === "exit" || roleSession.busy === "restore" || roleSession.mode === "BLOCKED"}
            roleAccessHref={frame.preview || roleSession.supported ? "/console/access/role-access/" : undefined}
            roleSessionActive={roleSession.mode !== "USER"}
            scene={committedFrame}
            readServiceDefinitions={controlPlane.readServiceDefinitions}
            scope={headerScope}
          />}
    workspace={
            <Layout.Workspace inert={!workspaceVisible} aria-hidden={!workspaceVisible} className={styles.workspacePane} data-size={workspaceSize} data-visible={workspaceVisible ? "true" : "false"} id="console-workspace">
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
    }>
                  {contentTransitionPending && pendingSelection ? <div className={styles.pageCanvas}><ConsoleContentLoadingRenderer experience={Boolean(experience)} label={loadingLabel} selection={pendingSelection} /></div> : <div aria-busy={controlPlane.loading && frame.section !== "access"} className={styles.pageCanvas}>
                    {session.error ? <Alert className={styles.feedback} status="danger">{authErrors(session.error)}</Alert> : null}
                    {managedServicePage && !workspaceVisible ? <ManagedServiceCommandNotice installations={content?.kind === "installations" ? content.installations : undefined} offeringId={navigation.selection.product && managedServiceProduct(navigation.selection.product).offeringId} /> : null}
                    {roleBlocked ? <LiveRoleSelfService /> : product ? <ManagedProductActivation account={{ id: activationAccountId ?? "", name: frame.scope?.organization.name }} activation={activation} preview={frame.preview} product={product}>
                      {resourceContent}
                    </ManagedProductActivation> : resourceContent}
                  </div>}
  </ConsoleFrame>;
}

function ConsoleSignIn({ returnTo, selection }: { returnTo: string; selection: ControlPlaneRouteSelection }) {
  const params = useSearchParams();
  const session = useSession();
  const t = useTranslations("Auth");
  if (session.phase === "restoring" || session.phase === "restoration-failed") {
    return <PendingConsoleFrame preview selection={selection} query={params} label={t("restoringSession")}>
      {session.phase === "restoration-failed" && <SessionRestoreRetry />}
    </PendingConsoleFrame>;
  }
  const query = params.toString();
  return <LoginRenderer returnTo={returnTo + (query ? "?" + query : "")} />;
}

type ConsoleShellProps = {
  accountRepository?: AccountRepository;
  experience?: ExperienceSnapshot;
  auditWorkspace: ComponentProps<typeof ConsoleContentRenderer>["auditWorkspace"];
  header: ComponentType<ConsoleHeaderProps>;
  scoped?: { home: string; header: FrameHeader; rail: FrameLink[] };
  repository?: ControlPlaneRepository;
  selection: ControlPlaneRouteSelection;
};

export function ConsoleProviders({ accountRepository, auditWorkspace, experience, header, repository, selection, scoped }: ConsoleShellProps) {
  const navigation = useConsoleNavigation();
  const session = useSession();
  const roleSession = useRoleSession();
  const credential = useEffectiveCredential();
  const product = productWorkspaceFor(scoped ? selection : navigation.pendingSelection ?? selection);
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
      <ConsoleShell scoped={scoped} activation={activation} activationAccountId={activationAccountId} auditWorkspace={auditWorkspace} experience={experience} header={header} />
    </ControlPlaneProvider>
  </AccountAccessProvider>;
}

export function ConsoleShellRenderer(props: ConsoleShellProps) {
  const session = useSession();
  const t = useTranslations("Auth");
  const returnTo = consoleRouteHref(props.selection);
  if (!session.current || (session.phase !== "authenticated" && session.phase !== "revoking")) return <Suspense fallback={<PendingConsoleFrame preview selection={props.selection} label={t("restoringSession")} />}><ConsoleSignIn selection={props.selection} returnTo={returnTo} /></Suspense>;
  return (
    <ConsoleNavigationProvider currentHref={returnTo} selection={props.selection} parsePathname={parseControlPlanePathname}>
      <ConsoleProviders {...props} />
    </ConsoleNavigationProvider>
  );
}
