"use client";

import { useRef, useEffect } from "react";
import { useRouter } from "next/navigation";
import { useTranslations } from "next-intl";
import { Building2, ShieldCheck, X } from "lucide-react";
import { Button, useLeaveConfirmation } from "@ui/xiak";
import { useRoleSession } from "@/features/auth/application/RoleSessionProvider";
import { useSession } from "@/features/auth/application/SessionProvider";
import { useConsoleUiStore } from "../application/consoleUiStore";
import { ConsoleLink } from "../routes/ConsoleNavigation";
import { AccountMenu, type AccountIdentity } from "./AccountMenu";
import { ConsoleBrand, ConsoleHeaderBar } from "./ConsoleHeaderBar";
import type { FrameLink } from "./ConsoleFrame";
import { PersonalNotificationCenter } from "./NotificationCenter";
import { ProductMenu } from "./ProductMenu";
import styles from "./ConsoleHeader.module.css";

type Props = {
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

export function ScopeHeader({ identity, home, platform, manageAccount, auditHref, links, products, empty, onBrowse }: Props) {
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
  const left = <div className={styles.navigation}>
    <ConsoleBrand home={home} inactive={open} />
    <ProductMenu open={open} compact onOpenChange={(show) => toggle("products", show)}>
      {(close, accepted) => <MenuContents links={links} products={products} empty={empty} close={close} navigate={accepted} />}
    </ProductMenu>
    <div className={styles.scope} inert={open}>
      {platform ? <div className={styles.organization}><ShieldCheck aria-hidden="true" /><strong>{t("platform")}</strong></div> :
        <div className={styles.organization}><Building2 aria-hidden="true" /><strong title={identity.tenant.name}>{identity.tenant.name}</strong></div>}
    </div>
  </div>;
  return <ConsoleHeaderBar navigation={left} inactive={open} tools={<>
    {role.mode === "USER" && <PersonalNotificationCenter open={active === "notifications"}
      onOpenChange={show => setActive(show ? "notifications" : null)} />}
    <AccountMenu identity={identity} platform={platform} showIdentity open={active === "account"} onOpenChange={(show) => toggle("account", show)}
      accessHref={role.mode === "USER" && !platform && manageAccount ? "/console/access/" : null}
      roleAccessHref={role.supported && !platform ? "/console/access/role-access/" : undefined}
      administration={auditHref && !platform ? [{ id: "audit", href: auditHref }] : []}
      roleSessionActive={role.mode !== "USER"} onLogout={logout} revoking={session.phase === "revoking" || role.busy === "exit" || role.mode === "BLOCKED"} />
  </>} />;
}
