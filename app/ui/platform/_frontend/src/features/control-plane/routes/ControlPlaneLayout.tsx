"use client";

import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from "react";
import dynamic from "next/dynamic";
import { usePathname, useRouter, useSearchParams } from "next/navigation";
import { useMessages, useTranslations } from "next-intl";
import {
  Activity, AppWindow, ArrowLeftRight, BadgeCheck, Boxes, Building2, ClipboardList, Database, FileCheck2, FileText,
  Gauge, GitBranch, IdCard, KeyRound, Layers3, LayoutDashboard, Mail, MapPin, Monitor, Network, PackageCheck,
  RefreshCw, Settings2, ShieldCheck, UserRound, UsersRound, Workflow, type LucideIcon
} from "lucide-react";
import { Alert, Button, EmptyState, useLeaveConfirmation, RegionSpinner, TableHistoryProvider } from "@ui/xiak";
import { AuditWorkspace, useAuditVisit } from "@/features/audit/renderers/AuditWorkspace";
import { httpAuditRepository, queryPlatformAudit } from "@/features/audit/repositories/httpAuditRepository";
import { AccountAccessProvider } from "@/features/auth/application/AccountAccessProvider";
import { useEffectiveCredential, useRoleSession } from "@/features/auth/application/RoleSessionProvider";
import { useSession } from "@/features/auth/application/SessionProvider";
import { accountAccessViews, type AccountAccessView, type AccountIdentity } from "@/features/auth/domain/accounts";
import { accountAccessTitle, hasAccountCommandHeading } from "@/features/auth/renderers/AccountAccessRenderer";
import { useUserVisit } from "@/features/auth/renderers/AccountUserDirectory";
import { useKeyOwnerVisit } from "@/features/auth/renderers/AccessKeyOwnerDirectory";
import { LivePersonalSecuritySettings } from "@/features/auth/renderers/LivePersonalSecuritySettings";
import { useTenantVisit } from "@/features/auth/renderers/LiveAccountTenants";
import { OwnSessionsPage } from "@/features/auth/renderers/OwnSessionsPage";
import { LiveRoleSelfService } from "@/features/auth/renderers/LiveRoleSelfService";
import { TenantFederation } from "@/features/auth/renderers/AccessIdentity";
import { LoginRenderer, SessionRestoreRetry } from "@/features/auth/renderers/LoginRenderer";
import { companiesHref, Enterprises } from "@/features/enterprise/renderers/Enterprises";
import { devOpsMenu } from "@/features/devops/renderers/devOpsMenu";
import { OrganizationWorkspace } from "@/features/enterprise/renderers/OrganizationWorkspace";
import { requestJSON, subscribePlatformInvalidation } from "@/infrastructure/http/jsonRequest";
import { useConsoleAccess, useConsoleRead } from "../application/useConsoleAccess";
import { PersonalNotificationsProvider } from "../application/PersonalNotifications";
import type { ConsoleAccess } from "../domain/consoleAccess";
import { managedServiceProducts } from "../domain/managedServiceProduct";
import { consoleSections, type ControlPlaneRouteSelection } from "../domain/selection";
import type { ControlPlaneRepository } from "../repositories/controlPlaneRepository";
import { AccessContent } from "../renderers/AccessContent";
import { ConsoleFrame, PendingConsoleFrame, PersistentConsoleFrame, type FrameHeader, type FrameLink, type PortalNavigation } from "../renderers/ConsoleFrame";
import { ConsoleOverview, type ConsoleProduct } from "../renderers/ConsoleOverview";
import { InstalledServices, useInstalledServices } from "../renderers/InstalledServices";
import { PersonalInbox } from "../renderers/PersonalInbox";
import { ScopeHeader } from "../renderers/ScopeHeader";
import { managedProductIcons } from "../renderers/ProductMenu";
import { ConsoleLink, ConsoleNavigationProvider, DirectoryQueryProvider, useConsoleRoute } from "./ConsoleNavigation";
import { parseControlPlanePathname } from "./parseControlPlaneRoute";

// Only the combined entry point supplies product routes and their API clients.
export type CombinedProducts = {
  installedWorkspaces: readonly { installedId: string; href: string; sections: readonly ControlPlaneRouteSelection["section"][] }[];
  repository: ControlPlaneRepository;
  href(selection: ControlPlaneRouteSelection): string;
  render(selection: ControlPlaneRouteSelection, frame: PortalNavigation): ReactNode;
};

const home = "/console/";
const listHref = "/console/?view=products";
const auditPath = "/console/audit/";
const creationView: Partial<Record<AccountAccessView, AccountAccessView>> = {
  users: "create-user", groups: "create-group", roles: "create-role", policies: "create-policy"
};
const accessHref = (view: AccountAccessView) => view === "overview" ? "/console/access/" : "/console/access/" + view + "/";
// These are capabilities in the account workspace. Membership and ordering
// are independent of which page, dialog or child view is currently open.
type AccountMenuGroup = "management" | "security" | "personal";
const accountMenu = [
  ["users", UserRound, "management"], ["groups", UsersRound, "management"],
  ["roles", IdCard, "management"], ["policies", FileText, "management"],
  ["service-authorizations", Workflow, "management"], ["providers", Building2, "management"],
  ["user-sso", KeyRound, "management"], ["keys", KeyRound, "security"],
  ["access-analysis", Activity, "security"], ["security-reports", FileCheck2, "security"],
  ["sessions", Monitor, "personal"], ["settings", Settings2, "personal"], ["role-access", ArrowLeftRight, "personal"]
] as const satisfies readonly [AccountAccessView, LucideIcon, AccountMenuGroup][];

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
  rechecking: boolean;
  refresh(): void;
};

function Workspace({ combined, access, identity, platform, rechecking, refresh }: WorkspaceProps) {
  const t = useTranslations("ConsoleScope");
  const p = useTranslations("Platform");
  const enterpriseText = useTranslations("Enterprise");
  const messages = useMessages();
  const navigationText = useTranslations("ServiceNavigation");
  const directory = useTranslations("ServiceDirectory");
  const leave = useLeaveConfirmation();
  const role = useRoleSession();
  const session = useSession();
  const query = useSearchParams();
  const navigation = useConsoleRoute();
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
  const catalogPage = atHome || requested === "products" || Boolean(product) || consoleSections[section] === "directory";
  // Opening the directory after a direct account visit may add authorized
  // products but must never put an already interactive menu back into loading.
  const [catalogVisit, setCatalogVisit] = useState<"initial" | "idle" | "opened">(catalogPage ? "initial" : "idle");
  if (catalogPage && catalogVisit === "idle") setCatalogVisit("opened");
  const [accountOpened, setAccountOpened] = useState(false);
  const [organizationUnavailable, setOrganizationUnavailable] = useState(false);
  const showCatalog = catalogPage || catalogVisit !== "idle";
  const inAudit = section === "audit";
  const showAudit = platform || showCatalog || accountOpened || inAudit;
  const detailId = requested === "products" ? query.get("item") : null;
  const page = requested === "status" && platform ? "status" : requested === "products" ? "products"
    : requested === "grants" && !platform && !owner && !roleMode ? "grants" : "home";
  const auditVisit = useAuditVisit(inAudit);
  const readAudit = useCallback(async (credential: string) => {
    if (!tenant) throw new Error("MISSING_ACCOUNT");
    const request = inAudit ? auditVisit.request : { pageSize: platform ? 20 : 1 };
    return platform ? queryPlatformAudit(credential, request) :
      httpAuditRepository.query(credential, request, tenant);
  }, [auditVisit, inAudit, platform, tenant]);
  const audit = useConsoleRead(readAudit, Boolean(tenant) && role.mode !== "BLOCKED" && showAudit);
  // A failed overview probe also invalidates the previous directory view.
  // The history never grants navigation or access to the record detail.
  useLayoutEffect(() => { if (audit.error) auditVisit.forget(); }, [audit.error, auditVisit]);
  const [auditLinkAccount, setAuditLinkAccount] = useState<string>();
  const checkedAccount = audit.value ? tenant : undefined;
  if (!audit.loading && auditLinkAccount !== checkedAccount) setAuditLinkAccount(checkedAccount);
  const health = useConsoleRead(readiness, platform, "retain");
  // A return to the catalog revalidates both sources of the same menu.
  // Keep the last observation of this identity on read-only portal pages.
  // Product entry, detail and activation must wait for the current read.
  const combinedPage = consoleSections[section] !== "portal";
  const catalogRefresh = combinedPage || requestedService || detailId ? "clear" : "retain";
  const inventory = useInstalledServices(role.mode !== "BLOCKED", combined ? "products" : "services", catalogRefresh);
  const services = Array.isArray(inventory.state) ? inventory.state : [];
  const readDefinitions = useCallback(async (credential: string) => {
    if (!combined?.repository.listServiceDefinitions) throw new Error("NO_SERVICE_DIRECTORY");
    return combined.repository.listServiceDefinitions(credential);
  }, [combined]);
  const definitions = useConsoleRead(readDefinitions, Boolean(combined && tenant && !platform && role.mode !== "BLOCKED" && showCatalog), catalogRefresh);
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
    const workspace = combined?.installedWorkspaces.find(entry => entry.installedId === id);
    const destination = workspace?.href ?? (id === "devops" ? "/console/?service=devops" : details);
    return { id, label, icon: id === "devops" ? GitBranch : id === "application-paas" ? AppWindow : Boxes, hint: service.version, version: service.version,
      status: paused ? "CHANGING" : service.health === "UNAVAILABLE" || service.health === "DEGRADED" ? service.health : service.salesClosed ? "CLOSED" : undefined,
      href: platform || paused || service.health === "UNAVAILABLE" ? details : destination,
      selected: requestedService === id || detailId === id || workspace?.sections.includes(section) };
  });
  if (combined) for (const service of managed) {
    const entry = managedServiceProducts.find(({ id }) => id === service.id);
    if (!entry || products.some(({ id }) => id === entry.id)) continue;
    products.push({ id: entry.id, label: service.displayName, version: "r" + service.revision, icon: managedProductIcons[entry.id],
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
  const auditHref = audit.value || (audit.loading && tenant && auditLinkAccount === tenant) ? auditPath : undefined;
  const auditItem: FrameLink = { id: "audit", label: t(platform ? "platformLog" : "audit"), icon: ClipboardList, href: auditPath, selected: section === "audit" };
  const productList: FrameLink = { id: "products", label: t(platform ? "installed" : "catalog"), icon: PackageCheck, href: listHref, selected: page === "products" && (platform || !detail) };
  const companies: FrameLink = { id: "enterprises", label: t("companies"), icon: Building2, href: companiesHref, selected: requested === "enterprises" };
  const organization: FrameLink = { id: "organization", label: t("organization"), icon: Network, href: "/console/?view=organization", selected: requested === "organization" };
  const tenants: FrameLink = { id: "tenants", label: t("tenants"), icon: Layers3, href: accessHref("tenants"), selected: section === "access" && iamView === "tenants" };
  const status: FrameLink = { id: "status", label: t("statusPage"), icon: Activity, href: "/console/?view=status", selected: page === "status" };
  const grants: FrameLink = { id: "grants", label: t("grants"), icon: BadgeCheck, href: "/console/?view=grants", selected: page === "grants" };
  const accessItem: FrameLink = { id: "access", label: t("access"), icon: ShieldCheck, href: accessHref("overview"), selected: section === "access" && iamView === "overview" };
  const groups: Record<AccountMenuGroup, FrameLink[]> = { management: [], security: [], personal: [] };
  for (const [id, icon, group] of accountMenu) {
    if (platform || roleMode || !access?.views.has(id) || (id === "role-access" && !role.supported)) continue;
    groups[group].push({ id, icon, href: accessHref(id),
      settings: id === "settings" ? ["personal-security", ...(access.signIn ? ["sign-in" as const] : []),
        ...(access.accountSettings ? ["account-security" as const] : [])] : undefined,
      selected: section === "access" && (view === id || view !== undefined && view === creationView[id]),
      label: id === "settings" ? owner ? p("settings") : t("personal") : p(id) });
  }
  const manageAccount = owner || groups.management.length > 0 || groups.security.some(({ id }) => id !== "keys");
  const team = groups.management.filter(({ id }) => ["users", "groups", "roles", "policies"].includes(id));
  const self = groups.personal.filter(({ id }) => id !== "role-access");
  const business: FrameLink[] = [];
  const hasManaged = productNavigation.some(item => item.offeringId);
  if (combined && hasManaged) {
    for (const [key, icon] of [["catalog", Boxes], ["quotas", Gauge], ["installations", Database]] as const) {
      business.push({ id: key, label: navigationText(`items.${key}.label`), href: combined.href({ section: key }), icon, selected: !product && key === section });
    }
  } else if (products.length) business.push(productList);
  const adminLinks = [companies, tenants, productList, status];
  if (combined && regions.value?.length) adminLinks.push({ id: "regions", icon: MapPin, href: combined.href({ section: "regions" }), label: t("regions"), selected: section === "regions" });
  const basics = platform ? adminLinks : roleMode ? [] : director ? [organization, ...team.filter(item => item.id === "groups" || item.id === "users"), accessItem, grants] : owner ? [accessItem] : [grants, ...self, ...(manageAccount ? [accessItem] : [])];
  const actions = platform ? [...adminLinks] : owner ? [...team, ...(!team.length ? self : []), ...(!products.length ? [accessItem] : [])] : [...basics];
  if (auditHref) { basics.push(auditItem); actions.push(auditItem); }
  // The authorized product group precedes the personal links. Publish that
  // part of the menu as a unit so an unresolved group cannot displace already
  // clickable rows. The home link, banner and page do not wait for this read.
  const preparingGroups = !platform && role.mode !== "BLOCKED" && !requestedService &&
    (!inventory.state || catalogVisit === "initial" && definitions.initial);
  const rail = platform ? basics.filter(item => item.id !== "status") : [...productNavigation, ...basics.filter(item => item.id !== "sessions")];
  // Group only authorized links. Empty sections never produce a label.
  const items: FrameLink[] = [start];
  function group(label: string, links: FrameLink[]) {
    items.push(...links.map(link => ({ ...link, group: label })));
  }
  if (platform) {
    group(t("enterprisesAndTenants"), [companies, tenants]);
    group(t("operations"), basics.filter(link => link !== companies && link !== tenants));
  } else {
    group(t("products"), [...business, ...productNavigation]);
    if (!roleMode) {
      if (!manageAccount) {
        groups.personal = [...self];
        groups.security = [];
      }
      if (!owner) groups.personal.unshift(grants);
      if (manageAccount || director) groups.management.unshift(accessItem);
      if (director) groups.management.unshift(organization);
    }
    if (auditHref) groups.security.push(auditItem);
    const labels = { management: t(director ? "organizationAccess" : "identityAccess"), security: t("accountSecurity"), personal: t("self") };
    const order: AccountMenuGroup[] = director || owner ? ["management", "security", "personal"] : ["personal", "management", "security"];
    for (const key of order) group(labels[key], groups[key]);
  }
  const accountName = account?.displayName ?? tenant ?? "";
  const inbox: FrameLink = { id: "messages", label: messages.Notifications.title, icon: Mail, href: "/console/messages/" };
  const directoryLinks = roleMode ? basics : [...basics, inbox];
  const roleLabel = roleMode ? t("role") : t(platform ? "admin" : director ? "director" : owner ? "owner" : "member");
  const header: FrameHeader = (current, menu, toolsRef) => <ScopeHeader current={current} menu={menu} toolsRef={toolsRef} platform={platform}
    onBrowse={(menu) => menu === "products" ? setCatalogVisit(current => current === "idle" ? "opened" : current) : setAccountOpened(true)}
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
  const keyOwnerVisit = useKeyOwnerVisit(section === "access" && iamView === "keys" && !query.has("id"));
  const tenantVisit = useTenantVisit(platform && section === "access" && iamView === "tenants" &&
    !query.has("id") && query.get("action") !== "create");
  const userVisit = useUserVisit(section === "access" && iamView === "users" &&
    !query.has("id") && !query.has("state") && !query.has("association"));
  // These verified menu capabilities only inform the shape of the loading
  // state. The directory authorizes and binds its own actions after its read.
  const prepareCreate = iamView === "tenants" ? access?.provision :
    iamView === "users" ? access?.views.has("create-user") :
    iamView === "groups" ? access?.views.has("create-group") :
    iamView === "roles" ? access?.views.has("create-role") :
    iamView === "policies" && access?.views.has("create-policy");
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
  const pageTitle = section === "messages" ? messages.Notifications.title :
    inAudit && !platform && (audit.loading || audit.value || audit.error === "unavailable") ? messages.AuditService.title :
    platform && requested === "enterprises" && !requestedService && query.get("id") ? enterpriseText("details") :
    platform && requested === "enterprises" && !requestedService && access?.provision && query.get("action") === "create" ? enterpriseText("open") :
    personal ? (iamView === "sessions" ? messages.OwnSessions.title : t("personal")) :
    section === "access" && iamView === "tenants" && access?.provision && query.get("action") === "create" ? messages.AccountAccess.openTenant :
    section === "access" && (allowedView || hasAccountCommandHeading(iamView)) && iamView !== "settings" ? accountAccessTitle(iamView, messages) :
    detail ? detail.label : !platform && requestedService === "devops" ? p("products.devops") : selected?.label ??
    (inAudit ? auditItem.label : section === "access" ? accessItem.label : page === "products" ? productList.label : title);
  const retry = () => { inventory.reload(); if (combined && !platform) definitions.retry(); };
  // A product takes the shared menu slot only after matching its registered
  // workspace to the current identity's verified inventory or offering.
  const productId = product ?? combined?.installedWorkspaces.find(entry => entry.sections.includes(section))?.installedId;
  const admitted = platform ? section === "regions" && Boolean(regions.value?.length)
    : productId ? productNavigation.some(item => item.id === productId && (!product || item.offeringId))
    : business.some(link => link.id === section);
  if (combined && combinedPage && admitted && role.mode !== "BLOCKED")
    return combined.render(navigation.selection, { header, rail, home, items, productId,
      preparingMenu: productId === "devops" ? devOpsMenu(messages, query.get("tab") ?? view ?? "overview", false) : undefined });
  if (combined && combinedPage && loading && role.mode !== "BLOCKED")
    return <PendingConsoleFrame header={header()} selection={navigation.selection} query={query} label={t("loading")} />;

  const blocked = <EmptyState title={t("restricted")} description={t("restrictedHint")} action={<Button asChild variant="secondary"><ConsoleLink href={home}>{t("back")}</ConsoleLink></Button>} />;
  const waiting = <RegionSpinner label={t("loading")} />;
  const currentProduct = productNavigation.find(item => item.id === requestedService);
  const standaloneDevOps = !platform && !combined && role.mode !== "BLOCKED" && currentProduct?.id === "devops";
  // A public route label belongs to the banner even while its authorized
  // shortcut is absent. This must never add a link to the navigation.
  const routeModule = section === "messages" && !roleMode ? inbox
    : inAudit ? auditItem
    : selected?.id === "access" ? { ...accessItem, label: pageTitle }
    : page === "products" && !requestedService && !detailId ? productList
    : section === "access" && !selected ? hasAccountCommandHeading(iamView) ? accessItem : { ...accessItem, label: pageTitle }
    : combinedPage && !selected ? start
    : !platform && requestedService === "devops" && !currentProduct ? { id: "devops", icon: GitBranch, label: pageTitle, href: navigation.currentHref }
    : undefined;
  const refreshAction = section === "access" && !roleMode && !platform ? {
    id: "refresh-iam-permissions", icon: <RefreshCw aria-hidden="true" />, label: t("refresh"), onSelect: () => leave(refresh)
  } : undefined;
  const focus = requested === "organization" && !requestedService && !roleMode && director;
  const frame = (content: ReactNode, railOnly = false) => <ConsoleFrame header={header} home={home} atHome={atHome} rail={rail}
    railOnly={railOnly} continuous={Boolean(railOnly || inAudit ||
      !requestedService && (platform && requested === "enterprises" || page === "status" || page === "products" && !detail || page === "grants"))}
    productId={standaloneDevOps ? currentProduct.id : undefined} items={standaloneDevOps ? [currentProduct] : items} preparingGroups={preparingGroups}
    preparingMenu={standaloneDevOps && currentProduct.status !== "CHANGING"
      ? devOpsMenu(messages, query.get("tab") ?? view ?? requested ?? "overview", true) : undefined}
    module={routeModule} pageTitle={pageTitle} rechecking={rechecking}
    productName={standaloneDevOps ? currentProduct.label : t(platform ? "platform" : "console")}
    productIcon={standaloneDevOps ? currentProduct.icon : LayoutDashboard}
    transitionKey={navigation.currentHref}
    utility={refreshAction}>
    {session.error === "logoutUnavailable" && <Alert status="danger">{p("logoutFailed")}</Alert>}
    {content}
  </ConsoleFrame>;
  // The editor changes the sidebar and keeps the same header.
  if (focus && identity && access)
    return frame(<OrganizationWorkspace accountId={identity.account.id} actorId={identity.user.id}
      views={access.views} onUnavailableChange={setOrganizationUnavailable} />, !organizationUnavailable);
  return frame(role.mode === "BLOCKED" ? <LiveRoleSelfService /> :
      section === "messages" ? roleMode ? blocked : <PersonalInbox subscriptions={query.get("tab") === "subscriptions"} /> :
      combinedPage ? loading ? waiting : blocked :
      inAudit ? audit.loading || audit.value || audit.error === "unavailable" ?
        <AuditWorkspace visit={auditVisit} resuming={audit.initial} onDenied={audit.deny} waitingForPage={audit.loading} platform={platform} tenantId={tenant} initialPage={audit.value}
          retryInitial={audit.error === "unavailable" ? audit.retry : undefined} /> : blocked :
      personal ? iamView === "sessions" ? <OwnSessionsPage /> : <LivePersonalSecuritySettings /> :
      section === "access" && (iamView === "providers" || iamView === "user-sso") ?
        allowedView && !roleMode && owner && identity && !identity.federation ?
          <TenantFederation key={JSON.stringify([iamView, query.get("provider")])} view={iamView} identity={identity}
            initialProvider={iamView === "user-sso" ? query.get("provider") : null}
            onConfigure={id => navigation.navigate(accessHref("user-sso") + "?provider=" + encodeURIComponent(id))} />
          : blocked :
      section === "access" ? allowedView ? <AccountAccessProvider key={platform && query.get("action") === "create" ? "create" : "directory"}
        directoryScope={platform ? "platform" : "account"}
        initialAccountAfter={tenantVisit.position?.cursors[tenantVisit.position.index]}
        initialUserAfter={userVisit.position?.anchors.at(-1) || keyOwnerVisit.position?.anchors.at(-1) || undefined}
        verifiedIdentity={identity}
        active={directoryActive} takeInitialIdentity={takeInitialIdentity} usersFirst={iamView === "users"}>
        <DirectoryQueryProvider><AccessContent view={iamView} prepareCreate={prepareCreate} /></DirectoryQueryProvider>
      </AccountAccessProvider> : blocked :
      requestedService ? loading ? waiting : currentProduct?.status === "CHANGING" ?
        <Alert status="warning">{p("changing")} <Button onClick={inventory.reload}>{t("refresh")}</Button></Alert> :
        standaloneDevOps ?
        <InstalledServices tenant={tenant} view={view ?? requested ?? undefined} /> : blocked :
      requested === "enterprises" && platform ? <Enterprises id={query.get("id")} action={query.get("action")}
        canCreate={!!access?.provision} /> :
      requested && page === "home" ? blocked :
      detailId && !detail ? loading ? waiting : blocked :
      <ConsoleOverview page={page} platform={platform} detail={detail} products={products} inventoryMessage={inventoryMessage}
        pending={loading} refreshing={inventory.refreshing} inventoryError={inventoryError} inventoryDenied={inventory.state === "denied"} retry={retry} accountName={accountName} identity={identity}
        actions={actions} listHref={listHref} auditHref={auditHref} audit={audit} health={health}
        instances={instanceRows} instancesHref={business.find(item => item.id === "installations")?.href} />);
}

function VerifiedConsole({ combined, selection, href }: { combined?: CombinedProducts; selection: ControlPlaneRouteSelection; href: string }) {
  const session = useSession();
  const role = useRoleSession();
  const router = useRouter();
  const query = useSearchParams();
  const t = useTranslations("ConsoleScope");
  const p = useTranslations("Platform");
  const [refreshHref, setRefreshHref] = useState<string>();
  const directory = selection.section === "access" && !query.has("id") &&
    ["users", "policies", "groups", "roles", "sessions"].includes(selection.view ?? "");
  const authority = useConsoleAccess(role.mode === "USER", directory && refreshHref === href ? "retain" : "clear");
  const { takeRestoredIdentity } = session;
  useEffect(() => {
    if (role.mode === "ROLE") takeRestoredIdentity?.(null);
  }, [role.mode, takeRestoredIdentity]);
  const inbox = selection.section === "messages";
  const { identity, access } = authority.value ?? {};
  const platform = Boolean(access?.platform);
  if (role.restoringRole || (authority.loading && !authority.value)) return <PendingConsoleFrame selection={selection} query={query} label={t("loading")} />;
  if (authority.error) return <PendingConsoleFrame selection={selection} query={query} label={t("loading")}><EmptyState title={t("identityUnavailable")} description={t("identityHint")} action={<>
    <Button variant="secondary" onClick={authority.retry}>{p("retry")}</Button>
    <Button variant="ghost" onClick={async () => { if (await session.logout()) router.replace("/"); }}>{p("logout")}</Button>
  </>} /></PendingConsoleFrame>;
  // An in-product selection belongs to the mounted workspace. Its history
  // must not remount the application and repeat the installation/ACL reads.
  const ownsProductTab = selection.section === "devops" || selection.section === "overview" && query.get("service") === "devops";
  let workspace = inbox ? href.split("?")[0] + (query.get("tab") === "subscriptions" ? "?tab=subscriptions" : "") : href;
  if (ownsProductTab && query.has("tab")) {
    const base = new URL(href, "https://matrix.invalid");
    base.searchParams.delete("tab");
    workspace = base.pathname + base.search;
  }
  // Workspace selects the authorized renderer. An outgoing product cannot
  // construct the portal or a different product from the pending URL.
  return <ConsoleNavigationProvider clientRoutes currentHref={workspace} selection={selection}>
    <PersonalNotificationsProvider active={role.mode === "USER" && session.phase === "authenticated"}
      category={inbox ? query.get("category") : null}
      page={!inbox ? undefined : query.get("tab") === "subscriptions" ? "subscriptions" :
        query.get("read") === "unread" ? "unread" : query.get("read") === "read" ? "read" : "all"}>
      <TableHistoryProvider scope={identity ?? role.identity} subscribe={subscribePlatformInvalidation}>
        <Workspace key={platform ? "platform" : "account"} platform={platform} combined={combined} identity={identity} access={access}
          rechecking={authority.loading} refresh={() => { setRefreshHref(href); authority.retry(); }} />
      </TableHistoryProvider>
    </PersonalNotificationsProvider>
  </ConsoleNavigationProvider>;
}

function PlatformRoute({ combined }: { combined?: CombinedProducts }) {
  const session = useSession();
  const role = useRoleSession();
  const pathname = usePathname();
  const params = useSearchParams();
  const auth = useTranslations("Auth");
  const selection = useMemo(() => parseControlPlanePathname(pathname), [pathname]);
  if (session.phase === "restoring" || session.phase === "restoration-failed") {
    return <PendingConsoleFrame selection={selection} query={params} label={auth("restoringSession")}>
      {session.phase === "restoration-failed" && <SessionRestoreRetry />}
    </PendingConsoleFrame>;
  }
  const query = params.toString();
  const href = pathname + (query ? "?" + query : "");
  if (!session.current || (session.phase !== "authenticated" && session.phase !== "revoking")) return <LoginRenderer returnTo={href} />;
  const actor = role.mode === "ROLE" ? role.identity?.session.id : session.current.session.id;
  const { organizationId, principalId } = session.current.session;
  return <VerifiedConsole key={JSON.stringify([role.mode, actor, organizationId, principalId, session.sessionRevision])}
    combined={combined} href={href} selection={selection} />;
}

function StaticConsoleFrame() {
  const t = useTranslations("Auth");
  const selection = parseControlPlanePathname(usePathname());
  const query = typeof window === "undefined" ? undefined : new URLSearchParams(window.location.search);
  return <PendingConsoleFrame selection={selection} query={query} label={t("restoringSession")} />;
}

// The server cannot observe the tab's session, locale or sidebar preference.
// Keep the static frame until the browser takes over, including under streaming
// dev SSR. The route is already bundled, so no extra chunk is requested.
const BrowserConsole = dynamic(() => Promise.resolve(PlatformRoute), { ssr: false, loading: StaticConsoleFrame });

export default function ControlPlaneLayout({ children, combined }: { children: ReactNode; combined?: CombinedProducts }) {
  const session = useSession();
  const host = session.phase === "restoring" || session.phase === "restoration-failed" ||
    Boolean(session.current && (session.phase === "authenticated" || session.phase === "revoking"));
  const consoleRoute = <BrowserConsole combined={combined} />;
  return <>{host ? <PersistentConsoleFrame>{consoleRoute}</PersistentConsoleFrame> : consoleRoute}{children}</>;
}
