"use client";

import { Fragment, Suspense, memo, useCallback, useEffect, useRef, useState, type ComponentProps, type ReactNode } from "react";
import { useSearchParams } from "next/navigation";
import { useMessages, useTranslations, type Messages } from "next-intl";
import { ChevronLeft, ChevronRight, LayoutDashboard, Menu, Settings2, Star, X, type LucideIcon } from "lucide-react";
import { App, Button, ContentLoader, ContentPage, Drawer, Layout, Sider, Skeleton, useLeaveConfirmation, type SiderMenu } from "@ui/xiak";
import { accountAccessViews, accountSettingsSection, accountSettingsSections, defaultAccountSettingsSection, type AccountSettingsSection } from "@/features/auth/domain/accounts";
import { accountAccessTitle, hasAccountCommandHeading } from "@/features/auth/renderers/AccountAccessRenderer";
import { localeMessages, localeStorageKey } from "@/i18n/LocaleProvider";
import { useConsoleUiStore } from "../application/consoleUiStore";
import type { ControlPlaneRouteSelection } from "../domain/selection";
import { ConsoleLink as Link, ConsoleNavigationProvider, useConsoleNavigation } from "../routes/ConsoleNavigation";
import { parseControlPlanePathname } from "../routes/parseControlPlaneRoute";
import { ConsoleHeaderHost, PendingConsoleHeader, usePersistentHeader } from "./ConsoleHeaderBar";
import styles from "./ConsoleShellRenderer.module.css";

export type FrameLink = {
  id: string;
  href: string;
  label: string;
  hint?: string;
  icon: LucideIcon;
  selected?: boolean;
  count?: number;
  group?: string;
  settings?: AccountSettingsSection[];
  visit?(): void;
};

export type ModuleMenu = { "aria-expanded": boolean; "aria-controls": string; "aria-label": string; onClick(): void };
export type FrameHeader = (current?: FrameLink, menu?: ModuleMenu, toolsRef?: (node: HTMLDivElement | null) => void) => ReactNode;
export type PortalNavigation = {
  home: string;
  header: FrameHeader;
  rail: FrameLink[];
  items: FrameLink[];
  productId?: string;
  preparingMenu?: SiderMenu;
};

export function ShellFrame({ children }: { children: React.ReactNode }) {
  return (
    <App.Frame className={styles.shellContainer}>
      <App.Background />
      <App.Layers><App.Layer>{children}</App.Layer></App.Layers>
    </App.Frame>
  );
}

export function PersistentConsoleFrame({ children }: { children: ReactNode }) {
  return <ShellFrame><App><App.Base className={styles.host}>
    <ConsoleHeaderHost>{children}</ConsoleHeaderHost>
  </App.Base></App></ShellFrame>;
}

// Only the full-page catalog owns the workspace. Compact menus are non-modal.
function ServiceLayout({ children }: { children: React.ReactNode }) {
  const catalogOpen = useConsoleUiStore((state) => state.headerPanel === "catalog");
  return <Layout inert={catalogOpen}>{children}</Layout>;
}

const settingsSectionMessages = {
  "sign-in": "settingsSignIn",
  "personal-security": "settingsPersonalSecurity",
  "account-security": "settingsAccountSecurity"
} as const satisfies Record<AccountSettingsSection, "settingsSignIn" | "settingsPersonalSecurity" | "settingsAccountSecurity">;

function SettingsNavigationFallback({ item, onAccepted, compact }: { item: FrameLink; onAccepted(): void; compact: boolean }) {
  const navigationText = useTranslations("ServiceNavigation");
  return <Link aria-current={item.selected ? "page" : undefined} aria-description={navigationText("items.settings.hint")} className={styles.contextItem} data-selected={item.selected ? "true" : undefined} href={`/console/access/settings/?section=${defaultAccountSettingsSection}`} onAccepted={onAccepted} title={compact ? undefined : navigationText("items.settings.hint")}>
    <span className={styles.contextIcon}><Settings2 aria-hidden="true" /></span><span className={styles.contextLabel}>{navigationText("items.settings.label")}</span>
  </Link>;
}

function SettingsNavigationBranch({ item, highlighted, onAccepted, selectedSection, compact }: {
  item: FrameLink; highlighted?: boolean; onAccepted(): void; selectedSection?: AccountSettingsSection; compact: boolean;
}) {
  const query = useSearchParams();
  const navigationText = useTranslations("ServiceNavigation");
  const accountText = useTranslations("AccountAccess");
  const [expanded, setExpanded] = useState(Boolean(item.selected));
  const [wasSelected, setWasSelected] = useState(item.selected);
  if (item.selected !== wasSelected) {
    setWasSelected(item.selected);
    // A deep link reveals its destination. Leaving it must not collapse a
    // branch the user opened or replace the focused disclosure button.
    if (item.selected) setExpanded(true);
  }
  // The standalone preview router only provides a pathname.
  const sectionInView = selectedSection ?? accountSettingsSection(query.get("section"));
  const label = navigationText("items.settings.label");
  const icon = <><span className={styles.contextIcon}><Settings2 aria-hidden="true" /></span><span className={styles.contextLabel}>{label}</span></>;
  const links = (item.settings ?? accountSettingsSections).map(section => {
    const active = item.selected && sectionInView === section;
    const text = accountText(settingsSectionMessages[section]);
    return <Link aria-current={active ? "page" : undefined} className={styles.settingsChild} data-selected={highlighted && sectionInView === section ? "true" : undefined}
      href={`/console/access/settings/?section=${section}`} key={section} onAccepted={onAccepted} title={text}>{text}</Link>;
  });
  const buttonClass = styles.contextItem + " " + styles.contextItemButton;
  if (compact) return <Sider.Flyout label={label} trigger={
    <button className={buttonClass} data-selected={highlighted || undefined} type="button">{icon}</button>
  }>{links}</Sider.Flyout>;
  return <div className={styles.settingsBranch} data-active={highlighted ? "true" : undefined}>
    <button aria-controls="iam-settings-navigation" aria-expanded={expanded} className={buttonClass} data-branch-active={highlighted ? "true" : undefined} onClick={() => setExpanded(current => !current)} title={navigationText("items.settings.hint")} type="button">
      {icon}<ChevronRight aria-hidden="true" className={styles.settingsChevron} />
    </button>
    {expanded ? <nav aria-label={accountText("settingsNavigation")} className={styles.settingsChildren} id="iam-settings-navigation">{links}</nav> : null}
  </div>;
}

const workflowParents = { "create-user": "users", "create-group": "groups", "create-policy": "policies", "policy-language": "policies", "create-role": "roles" } as const;

function accessParent({ section, view }: ControlPlaneRouteSelection, detail: boolean) {
  if (section !== "access" || !view) return null;
  if (view in workflowParents) return workflowParents[view as keyof typeof workflowParents];
  return detail && ["users", "groups", "policies", "roles", "tenants"].includes(view) ? view : null;
}

// Route-level identity is known before feature data or heading contributions
// arrive. Keep query subscriptions here rather than rerendering the shell.
function ConsolePageHeader({ selection, pendingHref, title, ...props }: Omit<ComponentProps<typeof ContentPage.Header>, "back"> & { selection: ControlPlaneRouteSelection; pendingHref: string | null }) {
  const query = useSearchParams();
  const { navigate, pendingSelection } = useConsoleNavigation();
  const w = useTranslations("IamWorkspace");
  const scope = useTranslations("ConsoleScope");
  const params = pendingSelection && pendingHref ? new URL(pendingHref, "https://matrix.invalid").searchParams : query;
  const parent = accessParent(selection, Boolean(params.get("id")) || selection.view === "tenants" && params.get("action") === "create");
  if (selection.section === "overview" && params.get("view") === "organization" && !params.get("service")) {
    return <ContentPage.Header {...props} title={title} back={{ label: scope("returnEnterpriseHome"), disabled: Boolean(pendingHref), onClick: () => navigate("/console/") }} />;
  }
  if (selection.section === "overview" && params.get("view") === "products" && params.get("item") && !params.get("service")) {
    return <ContentPage.Header {...props} title={title} back={{ label: w("back"), disabled: Boolean(pendingHref), onClick: () => navigate("/console/?view=products") }} />;
  }
  return <ContentPage.Header {...props} title={title} back={parent ? { label: w("back"), disabled: Boolean(pendingHref), onClick: () => navigate(`/console/access/${parent}/`) } : undefined} />;
}

const collapsePreference = "matrix.navigation.collapsed";

function readCollapsePreference() {
  try { return sessionStorage.getItem(collapsePreference) === "1"; } catch { return false; }
}

// The static export has one /console/index.html for all query views. Resolve
// its layout before the first paint, without waiting for a Next.js bundle.
// Only known public labels are populated. No identity or permissions
// are persisted, and query values are never copied into the document.
const prepareStaticFrame = `(()=>{
  const s=document.currentScript, f=s?.closest("[data-prerender]");
  if(!f)return;
  const q=new URLSearchParams(location.search);
  let english=false;
  try{english=localStorage.getItem("${localeStorageKey}")==="en"}catch{}
  const d=JSON.parse(english?s.dataset.en:s.dataset.zh);
  if(english){
    document.documentElement.lang="en";
    const h=f.closest("[data-app-base]")||f;
    const label=h.querySelector("[data-header-label]"), lang=h.querySelector("[data-header-language]");
    if(label)label.textContent=d.products;
    const notifications=h.querySelector("[data-notification-label]");
    if(notifications)notifications.textContent=d.notifications;
    if(lang)lang.textContent="English";
  }
  const view=d.overview&&!q.get("service")?q.get("view"):null;
  const org=view==="organization", company=view==="enterprises", detail=!!q.get("id");
  const create=q.get("action")==="create", add=company&&detail&&q.get("action")==="add";
  if(org){f.removeAttribute("data-single");f.dataset.railOnly="true"}
  if(org||company)f.dataset.continuous="true";
  const product=view==="products"&&!!q.get("item");
  const showBack=org||product||company&&(detail||create)||!d.overview&&(detail||d.createTenant&&create);
  const title=org?d.organization:company?(add?d.add:detail?d.details:create?d.open:d.companies)
    :view==="status"?d.status:view==="grants"?d.grants:d.createTenant&&create?d.createTenant:d.title;
  const heading=f.querySelector("h1"), parent=f.querySelector("[data-page-parent]");
  if(showBack)parent?.closest("header")?.removeAttribute("hidden");
  if(heading&&title){heading.textContent=title;heading.title=title}
  if(parent&&d.parent)parent.textContent=org?d.returnHome:product?d.back:add?d.returnDetails:d.parent;
  try{if(f.hasAttribute("data-single")&&sessionStorage.getItem("${collapsePreference}")==="1")f.dataset.collapsed="true"}catch{}
})()`;

type PendingFrameProps = {
  selection: ControlPlaneRouteSelection;
  query?: Pick<URLSearchParams, "get">;
  label: string;
  preview?: boolean;
  header?: ReactNode;
  children?: ReactNode;
};

function routeLabels(selection: ControlPlaneRouteSelection, messages: Messages, preview?: boolean) {
  const { section, view, product } = selection;
  const { ConsoleScope: scope, Enterprise: enterprise, ServiceNavigation: navigation } = messages;
  const products = messages.ServiceDirectory.title;
  if (section === "overview" && !preview) return {
    products, overview: true, title: "", parent: enterprise.returnList, back: messages.IamWorkspace.back,
    returnHome: scope.returnEnterpriseHome, returnDetails: enterprise.returnDetails,
    organization: scope.organization, companies: scope.companies, status: scope.statusPage, grants: scope.grants,
    open: enterprise.open, details: enterprise.details, add: enterprise.addTenant
  };
  if (section === "access") {
    const parent = accessParent(selection, true);
    return {
      products, title: accountAccessTitle(accountAccessViews.find(id => id === view) ?? "overview", messages),
      parent: parent && messages.IamWorkspace.back,
      createTenant: view === "tenants" ? messages.AccountAccess.openTenant : undefined
    };
  }
  const productKey = section === "installations" ? "product-instances" : section === "quotas" ? "product-quotas"
    : view === "specifications" ? "specifications" : "product-overview";
  // Audit scope and home depend on the verified actor.
  return { products, title: section === "audit" || section === "overview" ? "" : navigation.items[product ? productKey : view ?? section].label };
}

export function PendingConsoleFrame({ selection, query, label, preview, header, children }: PendingFrameProps) {
  const messages = useMessages();
  const persistent = usePersistentHeader();
  const labels = routeLabels(selection, messages, preview);
  const requested = labels.overview && !query?.get("service") ? query?.get("view") : null;
  const organization = requested === "organization";
  const product = requested === "products" && Boolean(query?.get("item"));
  const companies = requested === "enterprises";
  const detail = Boolean(query?.get("id"));
  const create = query?.get("action") === "create";
  const add = companies && detail && query?.get("action") === "add";
  const title = organization ? labels.organization : companies ? (add ? labels.add : detail ? labels.details : create ? labels.open : labels.companies)
    : requested === "status" ? labels.status : requested === "grants" ? labels.grants
    : labels.createTenant && create ? labels.createTenant : labels.title;
  const workflow = accessParent(selection, false);
  const optionalBack = !query && Boolean(labels.parent && !workflow);
  const showBack = !query || workflow || (labels.overview ? organization || product || companies && (detail || create) : detail || labels.createTenant && create);
  const parentLabel = organization ? labels.returnHome : product ? labels.back : add ? labels.returnDetails : labels.parent;
  const back = showBack && parentLabel ? { label: parentLabel, disabled: true, onClick: () => {} } : undefined;
  const frame = <ConsoleFrame header={header ?? (persistent ? null : <PendingConsoleHeader />)} home="/console/" atHome={false} rail={[]} items={[]}
    productName="" productIcon={LayoutDashboard} pageTitle={title ?? ""} transitionKey="" preview={preview}
    railOnly={organization} continuous={organization || companies} restoring={{ back, initial: !query, optionalBack,
      banner: !preview && !(selection.section === "access" && hasAccountCommandHeading(selection.view)) }}>
    {!query && typeof window === "undefined" && <script data-zh={JSON.stringify(labels)} data-en={JSON.stringify({ ...routeLabels(selection, localeMessages.en, preview), notifications: localeMessages.en.Notifications.label })}
      dangerouslySetInnerHTML={{ __html: prepareStaticFrame }} />}
    {children ? <div className={styles.waitingMessage}>{children}</div> :
      <ContentLoader label={label} />}
  </ConsoleFrame>;
  return header ? frame : <ConsoleNavigationProvider currentHref="/console/" selection={selection} parsePathname={parseControlPlanePathname}>{frame}</ConsoleNavigationProvider>;
}

// Keep the icon and label of unaffected entries out of a selection update.
const NavigationLink = memo(function NavigationLink({ href, hint, label, icon: Icon, count, selected, highlighted, compact, closeSidebar }:
  Pick<FrameLink, "href" | "hint" | "label" | "icon" | "count" | "selected"> & {
    highlighted?: boolean; compact: boolean; closeSidebar(): void;
  }) {
  return <Link aria-current={selected ? "page" : undefined} aria-description={hint} className={styles.contextItem}
    data-selected={highlighted ? "true" : undefined} href={href} onAccepted={closeSidebar} title={compact ? undefined : hint}>
    <span className={styles.contextIcon}><Icon aria-hidden="true" /></span><span className={styles.contextLabel}>{label}</span>
    {typeof count === "number" ? <em>{count}</em> : null}
  </Link>;
});

// Product reads rebuild the projection array. Compare only the visible
// fields consumed by this menu so unrelated metrics do not repaint its links.
const NavigationItems = memo(function NavigationItems({ items, closeSidebar, selectedSection, compact, home, workspace, preparingGroups, pendingHref }: {
  items: FrameLink[]; compact: boolean; closeSidebar(): void; selectedSection?: AccountSettingsSection;
  pendingHref?: string | null;
  home?: string; workspace?: SiderMenu | null; preparingGroups?: boolean;
}) {
  const t = useTranslations("Console");
  const leave = useLeaveConfirmation();
  // Only transfer visual focus to an existing authorized row. aria-current
  // follows the committed page, even when a visit is interrupted.
  const target = pendingHref ? items.find(item => item.href === pendingHref) : undefined;
  const pending = !workspace || workspace.items.some(item => item.routeId && item.routeId === target?.id) ? target : undefined;
  return <nav aria-label={workspace?.label ?? t("navigation")} className={styles.contextNavigation} data-product-menu={home ? "true" : undefined}
    aria-busy={preparingGroups || undefined}
    onScroll={event => {
      // Fixed labels escape the scrolling column. Match its offset without
      // rerendering or reading layout for every individual icon.
      const menu = event.currentTarget;
      menu.style.setProperty("--console-menu-scroll", -menu.scrollTop + "px");
    }}>
    {home && <Link href={home} onAccepted={closeSidebar} className={styles.contextItem + " " + styles.returnHome} data-action="return-console">
      <span className={styles.contextIcon}><ChevronLeft aria-hidden="true" /></span>
      <span className={styles.contextLabel}>{t("returnHome")}</span>
    </Link>}
    {workspace ? workspace.items.map((item, index) => {
      const route = item.routeId && items.find(link => link.id === item.routeId);
      const highlighted = pending ? route === pending : item.selected;
      const Icon = item.icon;
      const content = <><span className={styles.contextIcon}><Icon aria-hidden="true" /></span>
        <span className={styles.contextLabel}>{item.label}</span></>;
      const select = () => item.selected && !item.nested ? closeSidebar() : leave(() => { closeSidebar(); item.onSelect(); });
      return <Fragment key={item.id}>
        {item.group && item.group !== workspace.items[index - 1]?.group && <p>{item.group}</p>}
        {route ? <Link href={route.href} aria-current={item.selected ? "page" : undefined} className={styles.contextItem}
          data-selected={highlighted || undefined} onAccepted={closeSidebar}
          onNavigate={route.selected && (!item.selected || item.nested) ? event => { event.preventDefault(); select(); } : undefined}>
          {content}
        </Link> : <button type="button" ref={item.ref} data-action={item.id} className={styles.contextItem + " " + styles.contextItemButton}
          disabled={item.pending || item.disabled} aria-busy={item.pending || undefined}
          aria-current={item.selected ? "page" : undefined} aria-haspopup={item.dialog ? "dialog" : undefined}
          data-selected={highlighted || undefined} onClick={select}>{content}</button>}
      </Fragment>;
    }) : (preparingGroups ? items.slice(0, 1) : items).map((item, index) => {
      const highlighted = pending ? item === pending : item.selected;
      return (
        <Fragment key={item.id}>
          {item.group && item.group !== items[index - 1]?.group ? <p>{item.group}</p> : null}
          {item.id === "settings" && item.settings?.length !== 1 ? <Suspense fallback={<SettingsNavigationFallback compact={compact} item={item} onAccepted={closeSidebar} />}>
            <SettingsNavigationBranch compact={compact} item={item} highlighted={highlighted} onAccepted={closeSidebar} selectedSection={selectedSection} />
          </Suspense> : <NavigationLink label={item.label} href={item.href} hint={item.hint} icon={item.icon}
            count={item.count} selected={item.selected} highlighted={highlighted}
            compact={compact} closeSidebar={closeSidebar} />}
        </Fragment>
      );
    })}
    {preparingGroups && <Sider.LoadingMenu />}
  </nav>;
}, (a, b) => a.pendingHref === b.pendingHref && a.preparingGroups === b.preparingGroups && a.home === b.home && a.workspace === b.workspace && a.compact === b.compact && a.closeSidebar === b.closeSidebar && a.selectedSection === b.selectedSection &&
  a.items.length === b.items.length && a.items.every((item, i) => {
    const other = b.items[i];
    return other && item.id === other.id && item.icon === other.icon && item.href === other.href &&
      item.selected === other.selected && item.label === other.label && item.hint === other.hint &&
      item.group === other.group && item.count === other.count && item.settings?.join() === other.settings?.join();
  }));

// A visit owns the publishing callback. A late update or cleanup from an
// outgoing product cannot change the new menu, even after an A → B → A visit.
type MenuState = { owner: { productId?: string }; current: SiderMenu | null; visible?: Set<string> };
function useProductMenu(productId?: string) {
  const [{ owner, current, visible }, setMenu] = useState<MenuState>(() => ({ owner: { productId }, current: null }));
  if (productId !== owner.productId) setMenu({ owner: { productId }, current: null });
  const publish = useCallback((menu: SiderMenu | null) => {
    setMenu(previous => {
      if (owner !== previous.owner || previous.current === menu) return previous;
      // Across child pages remember only occupied rows while checks run.
      const visible = menu && !menu.items.some(item => item.pending)
        ? new Set(menu.items.map(item => item.id)) : previous.visible;
      return { owner, current: menu, visible };
    });
  }, [owner]);
  return { current, visible, publish: productId ? publish : null };
}

function visibleMenu(menu?: SiderMenu, previous?: Set<string>) {
  if (!menu || !previous || !menu.items.some(item => item.pending && !previous.has(item.id))) return menu;
  return { ...menu, items: menu.items.filter(item => !item.pending || previous.has(item.id)) };
}

type ConsoleFrameProps = {
  header: ReactNode | FrameHeader;
  module?: FrameLink;
  home: string;
  atHome: boolean;
  preview?: boolean;
  rail: FrameLink[];
  productName: string;
  productIcon: LucideIcon;
  items: FrameLink[];
  productId?: string;
  preparingMenu?: SiderMenu;
  preparingGroups?: boolean;
  railOnly?: boolean;
  continuous?: boolean;
  pageTitle: string;
  restoring?: { back?: ComponentProps<typeof ContentPage.Header>["back"]; initial: boolean; optionalBack: boolean; banner: boolean };
  actions?: ReactNode;
  utility?: ComponentProps<typeof ContentPage>["utility"];
  rechecking?: boolean;
  transitionKey: string;
  workspaceVisible?: boolean;
  workspace?: ReactNode;
  onDismissWorkspace?(): void;
  children: ReactNode;
};

export function ConsoleFrame({ header, module, home, atHome, preview, rail, productIcon: ProductContextIcon, restoring,
  productName, items, productId, preparingMenu, preparingGroups, railOnly, continuous, pageTitle, actions, utility, rechecking, transitionKey, workspaceVisible, workspace, onDismissWorkspace, children }: ConsoleFrameProps) {
  const t = useTranslations("Console");
  const navigationText = useTranslations("ServiceNavigation");
  const navigation = useConsoleNavigation();
  const { pendingSelection } = navigation;
  const persistent = usePersistentHeader();
  // Resolve both surfaces from the same authorized links, including direct
  // visits and history navigation. A detail can own a different page heading.
  const accountText = useTranslations("AccountAccess");
  const productMenu = Boolean(productId);
  const { current: contribution, visible, publish } = useProductMenu(productId);
  const workspaceMenu = visibleMenu(productMenu && !pendingSelection && contribution ? contribution : preparingMenu, visible);
  const page = workspaceMenu?.items.find(item => item.selected);
  const selected = module ?? (page ? { ...page, href: navigation.currentHref } : items.find(item => item.selected));
  const location = pendingSelection ? navigation.pendingHref : persistent ? navigation.currentHref : undefined;
  const selectedSection = location && selected?.id === "settings" && selected.settings?.length !== 1
    ? accountSettingsSection(new URL(location, "https://matrix.invalid").searchParams.get("section"))
    : undefined;
  const current = selected && selectedSection && (selected.settings ?? accountSettingsSections).includes(selectedSection)
    ? { ...selected, label: accountText(settingsSectionMessages[selectedSection]) } : selected;
  const moduleTitle = typeof header === "function" ? current?.label : undefined;
  // The selected product page is known before its lazy workspace mounts.
  // Use that label for both surfaces until a more specific heading takes over.
  const routeTitle = moduleTitle && (page || selectedSection) ? moduleTitle : pageTitle;
  // When the context already contains every shortcut, one navigation region
  // is sufficient. Keep the focused editor, favorites and cross-product rail.
  const single = !railOnly && !preview && (productMenu || rail.every(link => items.some(item => item.href === link.href)));
  const [collapsed, setCollapsed] = useState(readCollapsePreference);
  function collapse(next: boolean) {
    setCollapsed(next);
    try {
      if (next) sessionStorage.setItem(collapsePreference, "1");
      else sessionStorage.removeItem(collapsePreference);
    } catch { /* Keep this frame usable without storage. */ }
  }
  const sidebarPanel = useRef<HTMLDivElement>(null);
  const [sidebarIsDrawer, setSidebarIsDrawer] = useState(false);
  const [moduleTools, setModuleTools] = useState<HTMLDivElement | null>(null);
  const compact = single && collapsed && !sidebarIsDrawer;
  const sidebarOverlayOpen = useConsoleUiStore((state) => state.sidebarOverlayOpen);
  const openSidebar = useConsoleUiStore((state) => state.openSidebar);
  const closeSidebar = useConsoleUiStore((state) => state.closeSidebar);
  const setHeaderPanel = useConsoleUiStore((state) => state.setHeaderPanel);
  useEffect(() => () => useConsoleUiStore.getState().resetSessionUi(), []);

  useEffect(() => {
    if (navigation.pendingHref) closeSidebar();
  }, [navigation.pendingHref, closeSidebar]);

  useEffect(() => {
    const panel = sidebarPanel.current;
    if (!panel?.parentElement || typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(() => {
      const isDrawer = getComputedStyle(panel).position === "fixed";
      setSidebarIsDrawer(isDrawer);
      if (!isDrawer && useConsoleUiStore.getState().sidebarOverlayOpen) closeSidebar();
    });
    observer.observe(panel.closest("aside") ?? panel.parentElement);
    return () => observer.disconnect();
  }, [closeSidebar, railOnly, single]);

  useEffect(() => {
    if (!workspaceVisible || sidebarIsDrawer) return;
    const dismiss = (event: KeyboardEvent) => {
      if (event.key !== "Escape" || event.defaultPrevented || event.isComposing || useConsoleUiStore.getState().headerPanel) return;
      onDismissWorkspace?.();
    };
    window.addEventListener("keydown", dismiss);
    return () => window.removeEventListener("keydown", dismiss);
  }, [onDismissWorkspace, sidebarIsDrawer, workspaceVisible]);

  const menu = { "aria-controls": "console-product-navigation", "aria-expanded": sidebarOverlayOpen, "aria-label": t("openNavigation"), onClick: openSidebar };
  const body = <div className={styles.shellBase} data-single={single || undefined} data-collapsed={single && collapsed || undefined}
    data-console-pending={restoring ? "true" : undefined} data-prerender={restoring?.initial || undefined}
    data-rail-only={railOnly || undefined} data-continuous={continuous || undefined} data-sidebar-overlay-open={sidebarOverlayOpen ? "true" : "false"}>
    {typeof header === "function" ? header(current, !railOnly && sidebarIsDrawer ? menu : undefined, setModuleTools) : header}

    <ServiceLayout>
      <Sider className={styles.sider} inert={Boolean(restoring)} aria-hidden={restoring ? true : undefined}>
        {restoring && <Sider.RailMenu data-surface="shell" className={styles.rail}>
          <div className={styles.railHeader}><Skeleton animated={false} shape="icon" /></div>
          <div className={styles.railItems}>{[0, 1, 2, 3].map(index => <div key={index} className={styles.railItem}>
            <Skeleton animated={false} shape="icon" />
          </div>)}</div>
        </Sider.RailMenu>}
        {!restoring && !single && <Sider.RailMenu data-surface="shell" aria-label={preview ? navigationText("favorites") : t("productNavigation")} className={styles.rail}>
          <div className={styles.railHeader}>
            <Link aria-current={atHome ? "page" : undefined} aria-label={t("dashboardHome")} className={styles.railHome} href={home} onAccepted={closeSidebar} title={t("dashboardHome")}><LayoutDashboard aria-hidden="true" /></Link>
          </div>
          <div className={styles.railItems}>
            {rail.map(({ id, selected, label, href, icon: Icon, visit }) =>
              <Link aria-current={selected ? (href === transitionKey ? "page" : "location") : undefined} aria-label={label}
                className={styles.railItem} data-selected={selected ? "true" : undefined} href={href} key={id}
                onAccepted={() => { closeSidebar(); visit?.(); }} title={label}>
                <Icon aria-hidden="true" /><span className={styles.railTooltip}>{label}</span>
              </Link>)}
            {preview ? <button aria-label={navigationText("addFavorite")} className={styles.railItem} onClick={() => setHeaderPanel("catalog")} title={navigationText("addFavorite")} type="button"><Star aria-hidden="true" /><span className={styles.railTooltip}>{navigationText("addFavorite")}</span></button> : null}
          </div>
        </Sider.RailMenu>}

        {restoring ? <Sider.ContextMenu className={styles.contextMenu}>
          <div className={styles.contextHeader}><Skeleton animated={false} shape="icon" />
            <Skeleton animated={false} className={styles.placeholderText} /></div>
          <Sider.LoadingMenu className={styles.contextNavigation} />
        </Sider.ContextMenu> : !railOnly && <>
          <Drawer side="start" active={sidebarOverlayOpen} label={t("productNavigation")} onDismiss={closeSidebar}>
            <Sider.ContextMenu
              className={styles.contextMenu} data-product={productMenu || undefined} data-product-id={productId}
              id="console-product-navigation"
              inert={sidebarIsDrawer && !sidebarOverlayOpen}
              ref={sidebarPanel}
            >
              <div className={styles.contextHeader}>
                <span className={styles.contextProductIcon}><ProductContextIcon aria-hidden="true" /></span>
                <strong title={productName}>{productName}</strong>
                <Button aria-label={t("closeNavigation")} className={styles.contextCloseButton} onClick={closeSidebar} iconOnly size="small" variant="ghost"><X aria-hidden="true" /></Button>
              </div>
              <NavigationItems items={items} compact={compact} closeSidebar={closeSidebar} selectedSection={selectedSection} pendingHref={navigation.pendingHref}
                home={productMenu ? home : undefined} workspace={workspaceMenu} preparingGroups={preparingGroups} />
              {single && <Sider.Toggle className={styles.collapseButton} controls="console-product-navigation"
                collapsed={collapsed} label={t(collapsed ? "expandNavigation" : "collapseNavigation")} onChange={collapse} />}
            </Sider.ContextMenu>
          </Drawer>
          {!single && <Sider.ResizeHandle />}
        </>}
      </Sider>

      <Layout.Content>
        <ContentPage utility={utility} rechecking={rechecking} pending={Boolean(pendingSelection)}
          inert={Boolean(navigation.pendingHref && !pendingSelection) || undefined}
          aria-busy={navigation.pendingHref ? true : undefined} data-navigating={navigation.pendingHref ? "true" : undefined}>
          {restoring ? <ContentPage.Header className={styles.pageHeader} title={pageTitle} back={restoring.back} hidden={restoring.optionalBack}
            moduleTitle={restoring.banner && !restoring.back ? pageTitle : undefined}
            leading={preview && <span className={styles.mobileMenuButton} aria-hidden="true"><Menu /></span>} /> :
          <Suspense fallback={<ContentPage.Header className={styles.pageHeader} title={routeTitle} moduleTitle={moduleTitle} />}><ConsolePageHeader title={routeTitle} moduleTitle={moduleTitle} selection={pendingSelection ?? navigation.selection} pendingHref={navigation.pendingHref} navigationFocusKey={navigation.navigationFocusKey} className={styles.pageHeader}
            leading={typeof header !== "function" && !railOnly && <Button {...menu} title={t("openNavigation")} className={styles.mobileMenuButton}
              iconOnly size="small" variant="ghost"><Menu aria-hidden="true" /></Button>} moduleTools={moduleTools}
            trailing={actions} /></Suspense>}
          <ContentPage.Body className={continuous ? styles.workspaceBody : undefined} inactive={Boolean(pendingSelection)} transitionKey={restoring ? undefined : transitionKey}>
            <Sider.MenuContext.Provider value={publish}>{children}</Sider.MenuContext.Provider>
          </ContentPage.Body>
        </ContentPage>
      </Layout.Content>

      {workspace && <Drawer active={sidebarIsDrawer && Boolean(workspaceVisible)} label={pageTitle} onDismiss={() => onDismissWorkspace?.()}>
        {workspace}
      </Drawer>}
    </ServiceLayout>
  </div>;
  return persistent ? body : <ShellFrame><App><App.Base>{body}</App.Base></App></ShellFrame>;
}
