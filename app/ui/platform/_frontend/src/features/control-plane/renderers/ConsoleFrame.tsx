"use client";

import { Fragment, Suspense, useCallback, useEffect, useRef, useState, type ComponentProps, type ReactNode, type KeyboardEvent as ReactKeyboardEvent } from "react";
import { useSearchParams } from "next/navigation";
import { useTranslations } from "next-intl";
import { ChevronRight, LayoutDashboard, Menu, Settings2, Star, X, type LucideIcon } from "lucide-react";
import { App, Button, ContentPage, Layout, Progress, Sider } from "@ui/xiak";
import { accountSettingsSection, accountSettingsSections, defaultAccountSettingsSection, type AccountSettingsSection } from "@/features/auth/domain/accounts";
import { useConsoleUiStore } from "../application/consoleUiStore";
import type { ControlPlaneRouteSelection } from "../domain/selection";
import { ConsoleLink as Link, useConsoleNavigation } from "../routes/ConsoleNavigation";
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

export function ShellFrame({ children }: { children: React.ReactNode }) {
  return (
    <App.Frame className={styles.shellContainer}>
      <App.Background />
      <App.Layers><App.Layer>{children}</App.Layer></App.Layers>
    </App.Frame>
  );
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

function SettingsNavigationFallback({ item, onAccepted }: { item: FrameLink; onAccepted(): void }) {
  const navigationText = useTranslations("ServiceNavigation");
  return <Link aria-current={item.selected ? "page" : undefined} aria-description={navigationText("items.settings.hint")} className={styles.contextItem} data-selected={item.selected ? "true" : undefined} href={`/console/access/settings/?section=${defaultAccountSettingsSection}`} onAccepted={onAccepted} title={navigationText("items.settings.hint")}>
    <span className={styles.contextIcon}><Settings2 aria-hidden="true" /></span><span className={styles.contextLabel}>{navigationText("items.settings.label")}</span>
  </Link>;
}

function SettingsNavigationBranch({ item, onAccepted, pendingHref }: { item: FrameLink; onAccepted(): void; pendingHref: string | null }) {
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
      {(item.settings ?? accountSettingsSections).map((section) => {
        const active = item.selected && selectedSection === section;
        const label = accountText(settingsSectionMessages[section]);
        return <Link aria-current={active ? "page" : undefined} className={styles.settingsChild} data-selected={active ? "true" : undefined} href={`/console/access/settings/?section=${section}`} key={section} onAccepted={onAccepted} title={label}>{label}</Link>;
      })}
    </nav> : null}
  </div>;
}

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


const focusableControlSelector = [
  "a[href]",
  "button:not([disabled])",
  "input:not([disabled])",
  "select:not([disabled])",
  "textarea:not([disabled])",
  '[tabindex="0"]:not([role="separator"])'
].join(",");

export function loopOverlayFocus(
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

export type RenderConsolePage = (content: ReactNode, navigation?: (close: () => void) => ReactNode) => ReactNode;

type ConsoleFrameProps = {
  header: ReactNode;
  home: string;
  atHome: boolean;
  preview?: boolean;
  rail: FrameLink[];
  productName: string;
  productIcon: LucideIcon;
  items: FrameLink[];
  contextNavigation?: (close: () => void) => ReactNode;
  continuous?: boolean;
  pageTitle: string;
  actions?: ReactNode;
  utility?: ComponentProps<typeof ContentPage>["utility"];
  progress?: string;
  transitionKey: string;
  workspaceVisible?: boolean;
  workspace?: ReactNode;
  onDismissWorkspace?(): void;
  children: ReactNode;
};

export function ConsoleFrame({ header, home, atHome, preview, rail, productIcon: ProductContextIcon,
  productName, items, contextNavigation, continuous, pageTitle, actions, utility, progress, transitionKey, workspaceVisible, workspace, onDismissWorkspace, children }: ConsoleFrameProps) {
  const t = useTranslations("Console");
  const navigationText = useTranslations("ServiceNavigation");
  const navigation = useConsoleNavigation();
  const { pendingSelection } = navigation;
  const sidebarPanel = useRef<HTMLDivElement>(null);
  const [sidebarTrigger, setSidebarTrigger] = useState<HTMLButtonElement | null>(null);
  const sidebarCloseButton = useRef<HTMLButtonElement>(null);
  const [sidebarIsDrawer, setSidebarIsDrawer] = useState(false);
  const sidebarOverlayOpen = useConsoleUiStore((state) => state.sidebarOverlayOpen);
  const openSidebar = useConsoleUiStore((state) => state.openSidebar);
  const closeSidebar = useConsoleUiStore((state) => state.closeSidebar);
  const setHeaderPanel = useConsoleUiStore((state) => state.setHeaderPanel);
  useEffect(() => () => useConsoleUiStore.getState().resetSessionUi(), []);

  const closeSidebarAndRestoreFocus = useCallback(() => {
    closeSidebar();
    if (sidebarOverlayOpen) sidebarTrigger?.focus({ preventScroll: true });
  }, [closeSidebar, sidebarOverlayOpen, sidebarTrigger]);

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
    observer.observe(panel.parentElement);
    return () => observer.disconnect();
  }, [closeSidebar]);

  useEffect(() => {
    if (sidebarOverlayOpen) sidebarCloseButton.current?.focus({ preventScroll: true });
  }, [sidebarOverlayOpen]);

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
      if (workspaceVisible) onDismissWorkspace?.();
    };
    window.addEventListener("keydown", dismiss);
    return () => window.removeEventListener("keydown", dismiss);
  }, [setHeaderPanel, closeSidebarAndRestoreFocus, onDismissWorkspace, sidebarOverlayOpen, workspaceVisible]);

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

  return (
    <ShellFrame>
      <App>
        <App.Base className={styles.shellBase} data-continuous={continuous || undefined} data-sidebar-overlay-open={sidebarOverlayOpen ? "true" : "false"} data-workspace-overlay-open={workspaceVisible ? "true" : "false"}>
          {header}
          <HeaderBackdrop />

          <ServiceLayout>
            <Sider className={styles.sider}>
              <Sider.RailMenu data-surface="shell" aria-label={preview ? navigationText("favorites") : t("productNavigation")} className={styles.rail}>
                <div className={styles.railHeader}>
                  <Link aria-current={atHome ? "page" : undefined} aria-label={t("dashboardHome")} className={styles.railHome} href={home} onAccepted={closeSidebarAndRestoreFocus} title={t("dashboardHome")}><LayoutDashboard aria-hidden="true" /></Link>
                </div>
                <div className={styles.railItems}>
                  {rail.map(({ id, selected, label, href, icon: Icon, visit }) =>
                    <Link aria-current={selected ? (href === transitionKey ? "page" : "location") : undefined} aria-label={label}
                      className={styles.railItem} data-selected={selected ? "true" : undefined} href={href} key={id}
                      onAccepted={() => { closeSidebarAndRestoreFocus(); visit?.(); }} title={label}>
                      <Icon aria-hidden="true" /><span className={styles.railTooltip}>{label}</span>
                    </Link>)}
                  {preview ? <button aria-label={navigationText("addFavorite")} className={styles.railItem} onClick={() => setHeaderPanel("products")} title={navigationText("addFavorite")} type="button"><Star aria-hidden="true" /><span className={styles.railTooltip}>{navigationText("addFavorite")}</span></button> : null}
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
                  {contextNavigation ? contextNavigation(closeSidebarAndRestoreFocus) : <nav aria-label={t("navigation")} className={styles.contextNavigation}>
                    {items.map((item, index) => {
                      const Icon = item.icon;
                      return (
                        <Fragment key={item.id}>
                          {item.group && item.group !== items[index - 1]?.group ? <p>{item.group}</p> : null}
                          {item.id === "settings" && item.settings?.length !== 1 ? <Suspense fallback={<SettingsNavigationFallback item={item} onAccepted={closeSidebarAndRestoreFocus} />}>
                            <SettingsNavigationBranch item={item} key={item.selected ? "selected" : "idle"} onAccepted={closeSidebarAndRestoreFocus} pendingHref={navigation.pendingHref} />
                          </Suspense> : <Link aria-current={item.selected ? "page" : undefined} aria-description={item.hint} className={styles.contextItem} data-selected={item.selected ? "true" : undefined} href={item.href} onAccepted={closeSidebarAndRestoreFocus} title={item.hint}>
                            <span className={styles.contextIcon}><Icon aria-hidden="true" /></span><span className={styles.contextLabel}>{item.label}</span>{typeof item.count === "number" ? <em>{item.count}</em> : null}
                          </Link>}
                        </Fragment>
                      );
                    })}
                  </nav>}
                </div>
              </Sider.ContextMenu>
              <Sider.ResizeHandle />
            </Sider>

            <button aria-hidden="true" aria-label={t("closeNavigation")} className={styles.overlayBackdrop} onClick={closeSidebarAndRestoreFocus} tabIndex={-1} type="button" />

            <Layout.Content>
              <ContentPage parentLabel={pageTitle} utility={utility} pending={Boolean(pendingSelection)} data-navigating={pendingSelection ? "true" : undefined}>
                <Suspense fallback={<ContentPage.Header title={pageTitle} />}><ConsolePageHeader title={pageTitle} selection={pendingSelection ?? navigation.selection} pendingHref={navigation.pendingHref} navigationFocusKey={navigation.navigationFocusKey} className={styles.pageHeader}
                  leading={<Button aria-controls="console-product-navigation" aria-expanded={sidebarOverlayOpen} aria-label={t("openNavigation")} className={styles.mobileMenuButton} onClick={openSidebar} ref={setSidebarTrigger} iconOnly size="small" variant="ghost"><Menu aria-hidden="true" /></Button>}
                  trailing={actions}
                  progress={progress ? <Progress aria-label={progress} className={styles.navigationProgress} /> : null} /></Suspense>
                <ContentPage.Body className={continuous ? styles.workspaceBody : undefined} inactive={Boolean(pendingSelection)} transitionKey={transitionKey}>
                  {children}
                </ContentPage.Body>
              </ContentPage>
            </Layout.Content>

            {workspace}
          </ServiceLayout>
        </App.Base>
      </App>
    </ShellFrame>
  );
}
