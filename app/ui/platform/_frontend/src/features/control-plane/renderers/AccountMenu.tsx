"use client";

import { ConsoleLink as Link } from "../routes/ConsoleNavigation";
import { useTranslations } from "next-intl";
import { AppearanceControls } from "@/preferences/AppearanceControls";
import { PanelSections, UserReference } from "@ui/xiak";
import {
  useEffect,
  useRef,
  useState,
  type KeyboardEvent as ReactKeyboardEvent
} from "react";
import { ChevronRight, ClipboardList, LogOut, MapPin, Monitor, Repeat2, ShieldCheck } from "lucide-react";
import { HeaderPopover } from "./HeaderPopover";
import styles from "./AccountMenu.module.css";

export type AccountIdentity = Readonly<{
  accountType: string;
  federation?: { protocol: "OIDC" | "SAML"; providerId: string };
  loginName: string;
  principalId: string;
  tenant: Readonly<{
    id?: string;
    name: string;
  }>;
}>;

type AccountMenuProps = Readonly<{
  identity: AccountIdentity;
  showIdentity?: boolean;
  platform?: boolean;
  accessHref?: string | null;
  onLogout(): void;
  onOpenChange(open: boolean): void;
  open: boolean;
  revoking: boolean;
  roleAccessHref?: string;
  administration?: readonly { id: "audit" | "regions"; href: string }[];
  roleSessionActive?: boolean;
}>;

const accountMenuId = "global-account-menu";

export function AccountMenu({ identity, showIdentity, platform, administration = [], accessHref = "/console/access/", onLogout, onOpenChange, open, revoking, roleAccessHref, roleSessionActive = false }: AccountMenuProps) {
  const t = useTranslations("AccountMenu");
  const directory = useTranslations("ServiceDirectory");
  const scope = useTranslations("ConsoleScope");
  const context = platform ? scope("scopeLabel") : t("tenant");
  const platformText = useTranslations("Platform");
  const links = [
    ...(platform ? [
      { href: "/console/access/settings/?section=personal-security", label: scope("personal"), hint: t("personalHint"), Icon: ShieldCheck },
      { href: "/console/access/sessions/", label: platformText("sessions"), hint: t("sessionsHint"), Icon: Monitor }
    ] : []),
    ...(accessHref ? [{ href: accessHref, label: t("access"), hint: t("accessHint"), Icon: ShieldCheck }] : []),
    ...(roleAccessHref ? [{ href: roleAccessHref, label: t("roleAccess"), hint: t("roleAccessHint"), Icon: Repeat2 }] : []),
    ...administration.map(({ id, href }) => ({
      href, label: directory(`services.${id}.name`), hint: directory(`services.${id}.description`),
      Icon: id === "audit" ? ClipboardList : MapPin
    }))
  ];
  const logoutIndex = links.length;
  const trigger = useRef<HTMLButtonElement>(null);
  const items = useRef<Array<HTMLAnchorElement | HTMLButtonElement | null>>([]);
  const [activeItem, setActiveItem] = useState(0);

  useEffect(() => {
    if (open) items.current[activeItem]?.focus();
  }, [activeItem, open]);

  function focusItem(index: number) {
    setActiveItem(index);
    items.current[index]?.focus();
  }

  function closeAndRestoreFocus() {
    onOpenChange(false);
    trigger.current?.focus();
  }

  function handlePanelKeyDown(event: ReactKeyboardEvent<HTMLElement>) {
    if (event.key !== "Escape") return;
    event.preventDefault();
    event.stopPropagation();
    closeAndRestoreFocus();
  }

  function handleMenuKeyDown(event: ReactKeyboardEvent<HTMLDivElement>) {
    const availableItems = Array.from({ length: links.length + (revoking ? 0 : 1) }, (_, index) => index);
    if (availableItems.length === 0) return;
    const currentPosition = Math.max(0, availableItems.indexOf(activeItem));
    let nextPosition: number | undefined;

    if (event.key === "ArrowDown") nextPosition = (currentPosition + 1) % availableItems.length;
    if (event.key === "ArrowUp") nextPosition = (currentPosition - 1 + availableItems.length) % availableItems.length;
    if (event.key === "Home") nextPosition = 0;
    if (event.key === "End") nextPosition = availableItems.length - 1;
    if (nextPosition === undefined) return;

    event.preventDefault();
    focusItem(availableItems[nextPosition] ?? 0);
  }

  const initial = identity.loginName.slice(0, 1).toUpperCase();

  return (
    <div className={styles.root}>
      <button
        aria-controls={open ? accountMenuId : undefined}
        aria-expanded={open}
        aria-haspopup="dialog"
        aria-label={t(open ? "close" : "open", { name: identity.loginName })}
        className={styles.trigger} data-identity={showIdentity || undefined}
        onClick={() => {
          if (!open) setActiveItem(0);
          onOpenChange(!open);
        }}
        ref={trigger}
        title={t("account", { name: identity.loginName })}
        type="button"
      >
        {showIdentity && <span className={styles.summary}><strong>{identity.loginName}</strong><span>{identity.accountType}</span></span>}
        <span aria-hidden="true" className={styles.avatar}>{initial}</span>
      </button>

      {open ? (
        <HeaderPopover
          align="end"
          id={accountMenuId}
          label={t("title")}
          onKeyDown={handlePanelKeyDown}
          size="compact"
        >
          <PanelSections>
            <PanelSections.Section aria-label={t("signedIn")} role="group">
              <header className={styles.header}>
                <span aria-hidden="true" className={styles.panelAvatar}>{initial}</span>
                <div className={styles.identity}>
                  {!roleSessionActive && identity.principalId ?
                    <UserReference userId={identity.principalId} username={identity.loginName} /> :
                    <>
                      <strong title={identity.loginName}>{identity.loginName}</strong>
                      {identity.principalId && <span title={identity.principalId}>{identity.principalId}</span>}
                    </>}
                </div>
              </header>
            </PanelSections.Section>

            <PanelSections.Section aria-label={context} role="group">
              <dl className={styles.metadata}>
                <div>
                  <dt>{context}</dt>
                  <dd>
                    <strong title={identity.tenant.name}>{identity.tenant.name}</strong>
                    {identity.tenant.id && identity.tenant.id !== identity.tenant.name ? (
                      <span title={identity.tenant.id}>{identity.tenant.id}</span>
                    ) : null}
                  </dd>
                </div>
                <div><dt>{t("type")}</dt><dd>{identity.accountType}</dd></div>
                {identity.federation && <div><dt>{t("signInMethod")}</dt><dd>
                  <strong>SSO · {identity.federation.protocol}</strong>
                  <span title={identity.federation.providerId}>{identity.federation.providerId}</span>
                </dd></div>}
              </dl>
            </PanelSections.Section>

            <PanelSections.Section><AppearanceControls variant="panel" /></PanelSections.Section>
            <PanelSections aria-label={t("actions")} onKeyDown={handleMenuKeyDown} role="menu">
              {links.length > 0 && <PanelSections.Section role="none">
                {links.map(({ href, label, hint, Icon }, index) => <Link
                  key={href}
                  aria-label={`${label} ${hint}`}
                  className={styles.menuItem}
                  href={href}
                  onAccepted={() => onOpenChange(false)}
                  ref={(node) => { items.current[index] = node; }}
                  role="menuitem"
                  tabIndex={activeItem === index ? 0 : -1}
                  title={hint}
                >
                  <Icon aria-hidden="true" className={styles.menuIcon} />
                  <span>{label}</span>
                  <ChevronRight aria-hidden="true" className={styles.chevron} />
                </Link>)}
              </PanelSections.Section>}
              <PanelSections.Section role="none">
                <button
                  aria-label={t(roleSessionActive ? "exitRoleLabel" : "logoutLabel")}
                  className={`${styles.menuItem} ${styles.dangerItem}`}
                  disabled={revoking}
                  onClick={onLogout}
                  ref={(node) => { items.current[logoutIndex] = node; }}
                  role="menuitem"
                  tabIndex={activeItem === logoutIndex ? 0 : -1}
                  title={t(roleSessionActive ? "exitRoleHint" : identity.federation ? "ssoLogoutHint" : "logoutHint")}
                  type="button"
                >
                  <LogOut aria-hidden="true" className={styles.menuIcon} />
                  <span>{t(roleSessionActive ? revoking ? "exitingRole" : "exitRole" : revoking ? "loggingOut" : "logout")}</span>
                </button>
              </PanelSections.Section>
            </PanelSections>
          </PanelSections>
        </HeaderPopover>
      ) : null}
    </div>
  );
}
