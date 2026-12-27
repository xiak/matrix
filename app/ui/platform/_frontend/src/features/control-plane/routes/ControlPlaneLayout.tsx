"use client";

import { Suspense, useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import { usePathname, useRouter, useSearchParams } from "next/navigation";
import { useTranslations } from "next-intl";
import {
  Activity, Boxes, Building2, ClipboardList, Database, FileText, Gauge, GitBranch, Group, KeyRound,
  LayoutDashboard, Mail, MapPin, Monitor, PackageCheck, RefreshCcw, ShieldCheck, Users, Network, Layers3, Workflow, type LucideIcon
} from "lucide-react";
import { Alert, Button, EmptyState, PageSkeleton, useLeaveConfirmation } from "@ui/xiak";
import { AuditWorkspace } from "@/features/audit/renderers/AuditWorkspace";
import { httpAuditRepository, queryPlatformAudit } from "@/features/audit/repositories/httpAuditRepository";
import { AccountAccessProvider } from "@/features/auth/application/AccountAccessProvider";
import { useEffectiveCredential, useRoleSession } from "@/features/auth/application/RoleSessionProvider";
import { useSession } from "@/features/auth/application/SessionProvider";
import { accountAccessViews, type AccountAccessView, type AccountIdentity } from "@/features/auth/domain/accounts";
import { LivePersonalSecuritySettings } from "@/features/auth/renderers/LivePersonalSecuritySettings";
import { OwnSessionsPage } from "@/features/auth/renderers/OwnSessionsPage";
import { LiveRoleSelfService } from "@/features/auth/renderers/LiveRoleSelfService";
import { TenantFederation } from "@/features/auth/renderers/AccessIdentity";
import { LoginRenderer } from "@/features/auth/renderers/LoginRenderer";
import { companiesHref, Enterprises } from "@/features/enterprise/renderers/Enterprises";
import { OrganizationWorkspace } from "@/features/enterprise/renderers/OrganizationWorkspace";
import { requestJSON } from "@/infrastructure/http/jsonRequest";
import { PersonalNotificationsProvider } from "../application/PersonalNotifications";
import { useConsoleAccess, useConsoleRead } from "../application/useConsoleAccess";
import type { ConsoleAccess } from "../domain/consoleAccess";
import { managedServiceProducts } from "../domain/managedServiceProduct";
import type { ControlPlaneRouteSelection } from "../domain/selection";
import type { ControlPlaneRepository } from "../repositories/controlPlaneRepository";
import { AccessContent } from "../renderers/AccessContent";
import { ConsoleFrame, ShellFrame, type FrameLink, type RenderConsolePage } from "../renderers/ConsoleFrame";
import { ConsoleOverview, type ConsoleProduct } from "../renderers/ConsoleOverview";
import { InstalledServices, useInstalledServices } from "../renderers/InstalledServices";
import { PersonalInbox } from "../renderers/PersonalInbox";
import { ScopeHeader } from "../renderers/ScopeHeader";
import { ConsoleLink, ConsoleNavigationProvider, DirectoryQueryProvider, useConsoleNavigation } from "./ConsoleNavigation";
import { parseControlPlanePathname } from "./parseControlPlaneRoute";

// Only the combined entry point supplies product routes and their API clients.
export type CombinedProducts = {
  repository: ControlPlaneRepository;
  href(selection: ControlPlaneRouteSelection): string;
  render(selection: ControlPlaneRouteSelection, frame: { header: ReactNode; rail: FrameLink[]; home: string }): ReactNode;
};

const home = "/console/";
const listHref = "/console/?view=products";
const auditPath = "/console/audit/";
const creationView: Partial<Record<AccountAccessView, AccountAccessView>> = {
  users: "create-user", groups: "create-group", roles: "create-role", policies: "create-policy"
};
const accessHref = (view: AccountAccessView) => view === "overview" ? "/console/access/" : "/console/access/" + view + "/";
const menuIcons = {
  users: Users, groups: Group, roles: ShieldCheck, policies: FileText, "service-authorizations": Workflow,
  providers: Building2, "user-sso": KeyRound,
  keys: KeyRound, "access-analysis": Activity, "security-reports": ClipboardList, sessions: Monitor,
  settings: ShieldCheck, "role-access": KeyRound
} satisfies Partial<Record<AccountAccessView, LucideIcon>>;

async function readiness() {
  const value = await requestJSON<Record<string, unknown>>("/api/platform/ready");
  if (value.kind !== "Readiness" || value.apiVersion !== "installation.matrix.xiak.com/v1" ||
    typeof value.releaseId !== "string" || !value.releaseId || typeof value.checkedAt !== "string" ||
    !Number.isFinite(Date.parse(value.checkedAt)) || typeof value.state !== "string") throw new Error("INVALID_READINESS");
  return { ready: value.state === "READY", releaseId: value.releaseId, checkedAt: value.checkedAt };
}

type WorkspaceProps = {
  combined?: CombinedProducts;
  access?: ConsoleAccess;
  identity?: AccountIdentity;
  platform: boolean;
  refresh(): void;
};

function Workspace({ combined, access, identity, platform, refresh }: WorkspaceProps) {
  const t = useTranslations("ConsoleScope");
  const p = useTranslations("Platform");
  const enterpriseText = useTranslations("Enterprise");
  const navigationText = useTranslations("ServiceNavigation");
  const directory = useTranslations("ServiceDirectory");
  const notifications = useTranslations("Notifications");
  const leave = useLeaveConfirmation();
  const role = useRoleSession();
  const session = useSession();
  const query = useSearchParams();
  const navigation = useConsoleNavigation();
  const { section, view, product } = navigation.selection;
  const iamView = accountAccessViews.find((v) => view === v) ?? "overview";
  const account = role.identity?.account ?? identity?.account;
  const tenant = account?.id;
  const owner = Boolean(access?.owner);
  const director = Boolean(access?.directory);
  const roleMode = role.mode !== "USER";
  const requested = section === "overview" ? query.get("view") : null;
  const requestedService = section === "overview" ? query.get("service") : null;
  const atHome = section === "overview" && !requestedService && !requested;
  // A direct IAM or application visit needs only the installed product rail.
  // Resolve additional navigation when its page or menu is actually opened.
  const catalogPage = atHome || requested === "products" || Boolean(product) ||
    section === "catalog" || section === "quotas" || section === "installations";
  const [browsed, setBrowsed] = useState(catalogPage);
  const [accountOpened, setAccountOpened] = useState(false);
  const showCatalog = catalogPage || browsed;
  const showAudit = platform || showCatalog || accountOpened || section === "audit";
  const detailId = requested === "products" ? query.get("item") : null;
  const page = requested === "status" && platform ? "status" : requested === "products" ? "products"
    : requested === "grants" && !platform && !owner && !roleMode ? "grants" : "home";
  const readAudit = useCallback(async (credential: string) => {
    if (!tenant) throw new Error("MISSING_ACCOUNT");
    return platform ? queryPlatformAudit(credential, { pageSize: 20 }) :
      httpAuditRepository.query(credential, { pageSize: 1 }, tenant);
  }, [platform, tenant]);
  const audit = useConsoleRead(readAudit, Boolean(tenant) && role.mode !== "BLOCKED" && showAudit);
  const health = useConsoleRead(readiness, platform);
  const inventory = useInstalledServices(role.mode !== "BLOCKED", combined ? "products" : "services");
  const services = Array.isArray(inventory.state) ? inventory.state : [];
  const readDefinitions = useCallback(async (credential: string) => {
    if (!combined?.repository.listServiceDefinitions) throw new Error("NO_SERVICE_DIRECTORY");
    return combined.repository.listServiceDefinitions(credential);
  }, [combined]);
  const definitions = useConsoleRead(readDefinitions, Boolean(combined && tenant && !platform && role.mode !== "BLOCKED" && showCatalog));
  const readRegions = useCallback(async (credential: string) =>
    (await combined!.repository.load(credential, ["regions"])).regions ?? [], [combined]);
  const regions = useConsoleRead(readRegions, Boolean(combined && platform));
  const managed = definitions.value?.services ?? [];
  const readInstances = useCallback(async (credential: string) =>
    (await combined!.repository.load(credential, ["installations"])).installations ?? [], [combined]);
  const instances = useConsoleRead(readInstances, Boolean(combined && atHome && !platform && managed.length));
  const loading = !inventory.state || definitions.loading || (section === "regions" && regions.loading);
  const inventoryError = inventory.state === "unavailable" || definitions.error === "unavailable";
  const inventoryMessage = loading ? p("loading") : inventoryError ? p("unavailable") : inventory.state === "denied"
    ? p("denied") : inventory.paused ? p("changing") : t(platform ? "noneInstalled" : owner ? "noProducts" : "noResources");
  const catalog = inventory.paused ? [...services, ...inventory.paused].sort((a, b) => a.id.localeCompare(b.id)) : services;
  const products: ConsoleProduct[] = catalog.map((service) => {
    const id = service.id;
    const paused = inventory.paused?.includes(service);
    const known = id === "application-paas" || id === "devops" || id === "gitea" || id === "zot";
    const registration = managedServiceProducts.find((entry) => entry.id === id);
    const label = known ? p(`products.${id}`) : registration ? directory(`services.${registration.id}.name`) : id;
    const details = listHref + "&item=" + encodeURIComponent(id);
    const destination = id === "devops" ? combined?.href({ section: "devops" }) ?? "/console/?service=devops"
      : id === "application-paas" && combined ? combined.href({ section: "applications" }) : details;
    return { id, label, icon: id === "devops" ? GitBranch : Boxes, hint: service.version, version: service.version,
      status: paused ? "CHANGING" : service.health === "UNAVAILABLE" || service.health === "DEGRADED" ? service.health : service.salesClosed ? "CLOSED" : undefined,
      href: platform || paused || service.health === "UNAVAILABLE" ? details : destination,
      selected: requestedService === id || detailId === id || section === id || section === "applications" && id === "application-paas" };
  });
  if (combined) for (const service of managed) {
    const entry = managedServiceProducts.find(({ id }) => id === service.id);
    if (!entry || products.some(({ id }) => id === entry.id)) continue;
    products.push({ id: entry.id, label: service.displayName, version: "r" + service.revision, icon: Database,
      offeringId: entry.offeringId, selected: product === entry.id,
      href: platform || service.state !== "AVAILABLE" ? listHref + "&item=" + encodeURIComponent(service.id) : combined.href({ section: "catalog", product: entry.id }),
      status: service.state === "AVAILABLE" ? undefined : "UNAVAILABLE" });
  }
  const productNavigation = platform ? products : products.filter((item) => item.status !== "UNAVAILABLE");
  const detail = products.find((entry) => entry.id === detailId);
  const instanceRows = instances.value?.slice().sort((a, b) => b.createdAt.localeCompare(a.createdAt)).flatMap((row) => {
    const registered = productNavigation.find((entry) => entry.offeringId === row.offeringId);
    return registered ? [{ id: row.id, name: row.name, product: registered.label, href: registered.href + "instances/", state: row.phase }] : [];
  });
  const title = t(platform ? "platformHome" : director ? "enterpriseHome" : owner ? "accountHome" : "memberHome");
  const start: FrameLink = { id: "home", label: title, icon: LayoutDashboard, href: home, selected: atHome };
  const auditHref = audit.value ? auditPath : undefined;
  const auditItem: FrameLink = { id: "audit", label: t(platform ? "platformLog" : "audit"), icon: ClipboardList, href: auditPath, selected: section === "audit" };
  const productList: FrameLink = { id: "products", label: t(platform ? "installed" : "catalog"), icon: PackageCheck, href: listHref, selected: page === "products" && (platform || !detail) };
  const companies: FrameLink = { id: "enterprises", label: t("companies"), icon: Building2, href: companiesHref, selected: requested === "enterprises" };
  const organization: FrameLink = { id: "organization", label: t("organization"), icon: Network, href: "/console/?view=organization", selected: requested === "organization" };
  const tenants: FrameLink = { id: "tenants", label: t("tenants"), icon: Layers3, href: accessHref("tenants"), selected: section === "access" && iamView === "tenants" };
  const status: FrameLink = { id: "status", label: t("statusPage"), icon: Activity, href: "/console/?view=status", selected: page === "status" };
  const grants: FrameLink = { id: "grants", label: t("grants"), icon: KeyRound, href: "/console/?view=grants", selected: page === "grants" };
  const accessItem: FrameLink = { id: "access", label: t("access"), icon: ShieldCheck, href: accessHref("overview"), selected: section === "access" };
  const userLinks: FrameLink[] = [];
  for (const [id, icon] of Object.entries(menuIcons)) {
    const key = id as AccountAccessView;
    if (platform || !access?.views.has(key) || (id === "role-access" && !role.supported)) continue;
    userLinks.push({ id, icon, href: accessHref(key),
      settings: id === "settings" ? ["personal-security", ...(access.signIn ? ["sign-in" as const] : []),
        ...(access.accountSettings ? ["account-security" as const] : [])] : undefined,
      selected: section === "access" && (view === id || view !== undefined && view === creationView[key]),
      label: id === "settings" ? owner ? p("settings") : t("personal") : p(id as keyof typeof menuIcons) });
  }
  const manageAccount = owner || userLinks.some(({ id }) => !["sessions", "settings", "role-access", "keys"].includes(id));
  const team = userLinks.filter(({ id }) => ["users", "groups", "roles", "policies"].includes(id));
  const self = userLinks.filter(({ id }) => id === "sessions" || id === "settings");
  const business: FrameLink[] = [];
  const hasManaged = productNavigation.some(item => item.offeringId);
  if (combined && hasManaged) {
    for (const [key, icon] of [["catalog", Boxes], ["quotas", Gauge], ["installations", Database]] as const) {
      business.push({ id: key, label: navigationText(`items.${key}.label`), href: combined.href({ section: key }), icon });
    }
  } else if (products.length) business.push(productList);
  const adminLinks = [companies, tenants, productList, status];
  if (combined && regions.value?.length) adminLinks.push({ id: "regions", icon: MapPin, href: combined.href({ section: "regions" }), label: t("regions"), selected: section === "regions" });
  const basics = platform ? adminLinks : roleMode ? [] : director ? [organization, ...team.filter(item => item.id === "groups" || item.id === "users"), accessItem, grants] : owner ? [accessItem] : [grants, ...self, ...(manageAccount ? [accessItem] : [])];
  const actions = platform ? [...adminLinks] : owner ? [...team, ...(!team.length ? self : [])] : [...basics];
  if (auditHref) { basics.push(auditItem); actions.push(auditItem); }
  if (director) userLinks.unshift(organization);
  const iam = !platform && section === "access" && !roleMode && manageAccount;
  const items = iam ? [start, { ...accessItem, label: t("accessHome"), selected: !view }, ...userLinks]
    : platform ? [start, ...basics] : [start, ...business, ...productNavigation, ...basics];
  const rail = platform ? basics.filter(item => item.id !== "status") : [...productNavigation, ...basics.filter(item => item.id !== "sessions")];
  const accountName = account?.displayName ?? tenant ?? "";
  const roleLabel = roleMode ? t("role") : t(platform ? "admin" : director ? "director" : owner ? "owner" : "member");
  const directoryLinks: FrameLink[] = roleMode ? basics : [...basics, {
    id: "messages", label: notifications("title"), icon: Mail, href: "/console/messages/"
  }];
  const header = <ScopeHeader platform={platform}
    onBrowse={(menu) => menu === "products" ? setBrowsed(true) : setAccountOpened(true)}
    home={home} manageAccount={manageAccount} auditHref={auditHref} links={directoryLinks} products={productNavigation} empty={inventoryMessage}
    identity={{ loginName: role.identity?.role.name ?? session.current?.loginName ?? "", accountType: roleLabel,
      federation: roleMode ? undefined : identity?.federation,
      principalId: role.identity?.role.id ?? identity?.user.id ?? "", tenant: platform ? { name: t("platform") } : { name: accountName, id: tenant } }} />;
  const allowedView = platform ? iamView === "tenants" : Boolean(access?.views.has(iamView) &&
    (iamView !== "overview" || manageAccount) && (iamView !== "role-access" || role.supported) && (iamView !== "settings" ||
      (query.get("section") !== "account-security" || access.accountSettings) &&
      (query.get("section") !== "sign-in" || access.signIn)));
  const personal = platform && section === "access" && (iamView === "sessions" ||
    iamView === "settings" && (!query.has("section") || query.get("section") === "personal-security"));
  const directoryActive = iamView !== "sessions" && iamView !== "role-access";
  // Only a direct entry can consume the just-verified identity. Subsequent
  // directory mounts and refreshes must observe changes in IAM capabilities.
  const credential = useEffectiveCredential();
  const firstDirectory = useRef(section === "access" && allowedView && directoryActive && !roleMode
    ? { credential, identity } : null);
  const takeInitialIdentity = useCallback((expected: string) => {
    const first = firstDirectory.current;
    firstDirectory.current = null;
    return first?.credential === expected ? first.identity : undefined;
  }, []);
  const selected = items.find((entry) => entry.selected);
  const pageTitle = section === "messages" ? notifications("title") :
    platform && requested === "enterprises" && access?.provision && query.get("action") === "create" ? enterpriseText("open") :
    platform && requested === "enterprises" && access?.provision && query.get("action") === "add" ? enterpriseText("addTenant") :
    personal ? (iamView === "sessions" ? p("sessions") : t("personal")) : detail ? detail.label : !platform && requestedService === "devops" ? p("products.devops") : selected?.label ??
    (section === "audit" ? auditItem.label : page === "products" ? productList.label : title);
  const retry = () => { inventory.reload(); definitions.retry(); };
  const productPage = !["overview", "access", "audit", "messages"].includes(section);
  const admitted = platform ? section === "regions" && Boolean(regions.value?.length)
    : product ? productNavigation.some(item => item.id === product && item.offeringId)
    : section === "applications" ? productNavigation.some(item => item.id === "application-paas")
    : section === "devops" ? productNavigation.some(item => item.id === "devops")
    : business.some((link) => link.id === section);
  if (combined && productPage && admitted && role.mode !== "BLOCKED")
    return combined.render(navigation.selection, { header, rail, home });

  const blocked = <EmptyState title={t("restricted")} description={t("restrictedHint")} action={<Button asChild variant="secondary"><ConsoleLink href={home}>{t("back")}</ConsoleLink></Button>} />;
  const waiting = <PageSkeleton label={t("loading")} layout="access" />;
  const currentProduct = productNavigation.find(item => item.id === requestedService);
  const shortcut = platform ? status : owner ? products.length ? productList : accessItem : !roleMode ? grants : null;
  const refreshAction = section === "access" && !roleMode && !platform ? <Button iconOnly size="small" variant="ghost" aria-label={t("refresh")} onClick={() => leave(refresh)}><RefreshCcw /></Button> : null;
  const focus = requested === "organization" && !requestedService && !roleMode && director;
  const frame: RenderConsolePage = (content, railOnly = false) => <ConsoleFrame header={header} home={home} atHome={atHome} rail={rail}
    railOnly={railOnly} continuous={Boolean(railOnly || platform && requested === "enterprises" && !requestedService)}
    items={items} pageTitle={pageTitle}
    productName={t(platform ? "platform" : iam ? "access" : "console")}
    productIcon={iam ? ShieldCheck : LayoutDashboard}
    transitionKey={navigation.currentHref} progress={navigation.pendingHref ? t("loading") : undefined}
    actions={atHome && shortcut ? <Button asChild variant="secondary" size="small"><ConsoleLink href={shortcut.href}><shortcut.icon aria-hidden="true" />{platform ? t("viewStatus") : shortcut.label}</ConsoleLink></Button> : refreshAction}>
    {session.error === "logoutUnavailable" && <Alert status="danger">{p("logoutFailed")}</Alert>}
    {content}
  </ConsoleFrame>;
  if (focus && identity && access)
    return <OrganizationWorkspace accountId={identity.account.id} actorId={identity.user.id} views={access.views} frame={frame} />;
  return frame(role.mode === "BLOCKED" ? <LiveRoleSelfService /> :
      section === "messages" ? roleMode ? blocked : <PersonalInbox subscriptions={query.get("tab") === "subscriptions"} /> :
      productPage ? loading ? waiting : blocked :
      section === "audit" ? audit.loading ? waiting : auditHref ? <AuditWorkspace platform={platform} tenantId={tenant} /> : blocked :
      personal ? iamView === "sessions" ? <OwnSessionsPage /> : <LivePersonalSecuritySettings /> :
      section === "access" && (iamView === "providers" || iamView === "user-sso") ?
        allowedView && !roleMode && owner && identity && !identity.federation ?
          <TenantFederation key={JSON.stringify([iamView, query.get("provider")])} view={iamView} identity={identity}
            initialProvider={iamView === "user-sso" ? query.get("provider") : null}
            onConfigure={id => navigation.navigate(accessHref("user-sso") + "?provider=" + encodeURIComponent(id))} />
          : blocked :
      section === "access" ? allowedView ? <AccountAccessProvider key={platform && query.get("action") === "create" ? "create" : "directory"}
        directoryScope={platform ? "platform" : "account"}
        active={directoryActive} takeInitialIdentity={takeInitialIdentity} usersFirst={iamView === "users"}>
        <DirectoryQueryProvider><AccessContent view={iamView} /></DirectoryQueryProvider>
      </AccountAccessProvider> : blocked :
      requestedService ? loading ? waiting : currentProduct?.status === "CHANGING" ?
        <Alert status="warning">{p("changing")} <Button onClick={inventory.reload}>{t("refresh")}</Button></Alert> :
        !platform && currentProduct?.id === "devops" && !combined ?
        <InstalledServices tenant={tenant} view={view ?? requested ?? undefined} /> : blocked :
      requested === "enterprises" && platform ? <Enterprises id={query.get("id")} action={query.get("action")} canCreate={!!access?.provision} /> :
      requested && page === "home" ? blocked :
      detailId && !detail ? loading ? waiting : blocked :
      <ConsoleOverview page={page} platform={platform} detail={detail} products={products} inventoryMessage={inventoryMessage}
        pending={loading} changing={inventory.paused !== undefined} inventoryError={inventoryError} retry={retry} accountName={accountName} identity={identity}
        actions={actions} listHref={listHref} auditHref={auditHref} audit={audit.value} health={health.value}
        instances={instanceRows} instancesHref={business.find(item => item.id === "installations")?.href} />);
}

function VerifiedConsole({ combined }: { combined?: CombinedProducts }) {
  const session = useSession();
  const role = useRoleSession();
  const router = useRouter();
  const t = useTranslations("ConsoleScope");
  const p = useTranslations("Platform");
  const authority = useConsoleAccess(role.mode === "USER");
  const { takeRestoredIdentity } = session;
  useEffect(() => {
    if (role.mode === "ROLE") takeRestoredIdentity?.(null);
  }, [role.mode, takeRestoredIdentity]);
  const query = useSearchParams();
  const inbox = useConsoleNavigation().selection.section === "messages";
  const { identity, access } = authority.value ?? {};
  const platform = Boolean(access?.platform);
  if (authority.loading) return <ShellFrame><PageSkeleton label={t("loading")} layout="access" /></ShellFrame>;
  if (authority.error) return <ShellFrame><EmptyState title={t("identityUnavailable")} description={t("identityHint")} action={<>
    <Button variant="secondary" onClick={authority.retry}>{p("retry")}</Button>
    <Button variant="ghost" onClick={async () => { if (await session.logout()) router.replace("/"); }}>{p("logout")}</Button>
  </>} /></ShellFrame>;
  return <PersonalNotificationsProvider active={role.mode === "USER" && session.phase === "authenticated"}
    category={inbox ? query.get("category") : null}
    page={!inbox ? undefined : query.get("tab") === "subscriptions" ? "subscriptions" :
      query.get("read") === "unread" ? "unread" : query.get("read") === "read" ? "read" : "all"}>
    <Workspace key={platform ? "platform" : "account"} platform={platform} combined={combined} identity={identity} access={access} refresh={authority.retry} />
  </PersonalNotificationsProvider>;
}

function PlatformRoute({ combined }: { combined?: CombinedProducts }) {
  const session = useSession();
  const role = useRoleSession();
  const pathname = usePathname();
  const query = useSearchParams();
  const href = pathname + (query.size ? "?" + query.toString() : "");
  if (!session.current || (session.phase !== "authenticated" && session.phase !== "revoking")) return <LoginRenderer returnTo={href} />;
  const selection = parseControlPlanePathname(pathname);
  const actor = role.mode === "ROLE" ? role.identity?.session.id : session.current.session.id;
  // Changing inbox filters only replaces rows. Keep focus on the control
  // that changed the query, including after the read filter is cleared.
  const workspace = selection.section === "messages"
    ? pathname + (query.get("tab") === "subscriptions" ? "?tab=subscriptions" : "") : href;
  return <ConsoleNavigationProvider currentHref={workspace} selection={selection} parsePathname={parseControlPlanePathname}>
    <VerifiedConsole key={JSON.stringify([role.mode, actor, session.sessionRevision])} combined={combined} />
  </ConsoleNavigationProvider>;
}

export default function ControlPlaneLayout({ children, combined }: { children: ReactNode; combined?: CombinedProducts }) {
  const t = useTranslations("Auth");
  return <Suspense fallback={<p role="status">{t("restoringSession")}</p>}><PlatformRoute combined={combined} />{children}</Suspense>;
}
