"use client";

import { useRef, useEffect, type Ref } from "react";
import { useRouter } from "next/navigation";
import { useTranslations } from "next-intl";
import { Building2, ShieldCheck, X } from "lucide-react";
import { Button, useLeaveConfirmation } from "@ui/xiak";
import { useRoleSession } from "@/features/auth/application/RoleSessionProvider";
import { useSession } from "@/features/auth/application/SessionProvider";
import { useConsoleUiStore } from "../application/consoleUiStore";
import { ConsoleLink } from "../routes/ConsoleNavigation";
import { AccountMenu, type AccountIdentity } from "./AccountMenu";
import { ConsoleHeaderContent } from "./ConsoleHeaderBar";
import type { FrameLink, ModuleMenu } from "./ConsoleFrame";
import { ProductMenu } from "./ProductMenu";
import styles from "./ConsoleHeader.module.css";

type Props = {
  current?: FrameLink;
  menu?: ModuleMenu;
  toolsRef?: Ref<HTMLDivElement>;
  identity: AccountIdentity;
  home: string;
  platform: boolean;
  manageAccount: boolean;
  auditHref?: string;
  links: FrameLink[];
  products: FrameLink[];
  empty: string;
  onBrowse(menu: "products" | "account"): void;
};

function MenuContents({ links, products, empty, close, navigate }: Pick<Props, "links" | "products" | "empty"> & {
  close(): void;
  navigate(): void;
}) {
  const t = useTranslations("ConsoleScope");
  const directory = useTranslations("ServiceDirectory");
  const button = useRef<HTMLButtonElement>(null);
  useEffect(() => { button.current?.focus(); }, []);
  function entry({ id, icon: Icon, href, label, hint }: FrameLink) {
    return <ConsoleLink key={id} href={href} onAccepted={navigate} className={styles.entry}>
      <Icon aria-hidden="true" /><span>{label}{hint && <small>{hint}</small>}</span>
    </ConsoleLink>;
  }
  return <div className={styles.directory}>
    <div><strong>{t("essentials")}</strong><Button ref={button} iconOnly size="small" variant="ghost" aria-label={directory("close")} onClick={close}><X /></Button></div>
    {links.map(entry)}
    <div><strong>{t("products")}</strong></div>
    {products.length ? products.map(entry) : <p role="status">{empty}</p>}
  </div>;
}

export function ScopeHeader({ current, menu, toolsRef, identity, home, platform, manageAccount, auditHref, links, products, empty, onBrowse }: Props) {
  const t = useTranslations("ConsoleScope");
  const session = useSession();
  const role = useRoleSession();
  const router = useRouter();
  const leave = useLeaveConfirmation();
  const active = useConsoleUiStore((state) => state.headerPanel);
  const setActive = useConsoleUiStore((state) => state.setHeaderPanel);
  const open = active === "products";
  function toggle(menu: "products" | "account", show: boolean) {
    if (show) onBrowse(menu);
    setActive(show ? menu : null);
  }
  const logout = () => {
    setActive(null);
    leave(async () => {
      if (role.mode === "ROLE") await role.exitRole();
      else if (await session.logout()) router.replace("/");
    });
  };
  const scope = platform ? t("platform") : identity.tenant.name;
  const product = !platform && products.find(item => item.selected);
  const Icon = current?.icon ?? (platform ? ShieldCheck : Building2);
  const Module = menu ? "button" : "div";
  return <ConsoleHeaderContent notifications={role.mode === "USER"} home={home} scope={<>
    <Module className={styles.module} data-current-module={current?.id} type={menu ? "button" : undefined} {...menu}>
      <Icon aria-hidden="true" />
      {product && product.label !== current?.label && <span className={styles.productName}>{product.label}</span>}
      <strong title={current?.label ?? scope}>{current?.label ?? scope}</strong>
      {current && scope && scope !== current.label && <span className={styles.scopeName} title={scope}>{scope}</span>}
    </Module>
    <div ref={toolsRef} className={styles.slot} />
  </>} products={
    <ProductMenu open={open} compact onOpenChange={(show) => toggle("products", show)}>
      {(close, accepted) => <MenuContents links={links} products={products} empty={empty} close={close} navigate={accepted} />}
    </ProductMenu>
  } account={
    <AccountMenu identity={identity} platform={platform} open={active === "account"} onOpenChange={(show) => toggle("account", show)}
      grantsHref={links.find(link => link.id === "grants")?.href}
      personal={role.mode === "USER" && !platform}
      accessHref={role.mode === "USER" && !platform && manageAccount ? "/console/access/" : null}
      roleAccessHref={role.supported && !platform ? "/console/access/role-access/" : undefined}
      administration={auditHref && !platform ? [{ id: "audit", href: auditHref }] : []}
      roleSessionActive={role.mode !== "USER"} onLogout={logout} revoking={session.phase === "revoking" || role.busy === "exit" || role.mode === "BLOCKED"} />
  } />;
}
