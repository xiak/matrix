"use client";

import { lazy, Suspense, useEffect, useState, type ReactNode } from "react";
import { usePathname, useRouter, useSearchParams } from "next/navigation";
import { useTranslations } from "next-intl";
import { ClipboardList, LayoutDashboard, ShieldCheck } from "lucide-react";
import { Alert, App, Brand, Button, useLeaveConfirmation } from "@ui/xiak";
import { AppearanceControls } from "@/preferences/AppearanceControls";
import { AuditWorkspace } from "@/features/audit/renderers/AuditWorkspace";
import { AccountAccessProvider } from "@/features/auth/application/AccountAccessProvider";
import { useEffectiveCredential, useExpireEffectiveCredential, useRoleSession } from "@/features/auth/application/RoleSessionProvider";
import { useSession } from "@/features/auth/application/SessionProvider";
import { accountAccessViews, type AccountAccessView } from "@/features/auth/domain/accounts";
import { LiveRoleSelfService } from "@/features/auth/renderers/LiveRoleSelfService";
import { LoginRenderer } from "@/features/auth/renderers/LoginRenderer";
import { AccessContent } from "../renderers/AccessContent";
import { controlPlaneInventory, type ServiceListState } from "../repositories/installedProducts";
import { ConsoleLink, ConsoleNavigationProvider, DirectoryQueryProvider } from "./ConsoleNavigation";
import styles from "./ControlPlaneLayout.module.css";

const navigation = [
  ["home", "/console/", LayoutDashboard],
  ["access", "/console/access/", ShieldCheck],
  ["audit", "/console/audit/", ClipboardList]
] as const;

const PipelineConsole = lazy(() => import("@/features/devops/renderers/PipelineConsole"));

function Inventory({ tenant, retry }: { tenant?: string; retry(): void }) {
  const t = useTranslations("Platform");
  const [opened, setOpened] = useState(false);
  const credential = useEffectiveCredential();
  const expire = useExpireEffectiveCredential();
  const [state, setState] = useState<ServiceListState>();
  useEffect(() => {
    if (!credential) return;
    const controller = new AbortController();
    const timeout = setTimeout(() => { controller.abort(); setState("unavailable"); }, 10000);
    void controlPlaneInventory(credential, controller.signal).then((next) => {
      if (controller.signal.aborted) return;
      clearTimeout(timeout);
      if (next === "expired") expire(credential);
      else setState(next);
    });
    return () => { clearTimeout(timeout); controller.abort(); };
  }, [credential, expire]);
  return <section className={styles.inventory}>
    <h2>{t("serviceTitle")}</h2>
    {Array.isArray(state) ? <ul aria-label={t("serviceTitle")}>
      {state.map((service) => <li key={service.id}>
        <strong>{service.id}</strong> {service.version} · {t(service.salesClosed ? "salesClosed" : "salesOpen")}
        {service.id === "devops" && tenant && <Button variant="ghost" aria-expanded={opened} onClick={() => setOpened(!opened)}>{t("pipelineConsole")}</Button>}
      </li>)}
    </ul> : <p role="status">{t(!state ? "loading" : state === "empty" ? "noProducts" : state === "denied" ? "denied" : "unavailable")}</p>}
    {state === "unavailable" && <Button onClick={retry}>{t("retry")}</Button>}
    {opened && tenant && credential && Array.isArray(state) && state.some((service) => service.id === "devops") &&
      <Suspense fallback={<p role="status">{t("loading")}</p>}><PipelineConsole tenant={tenant} credential={credential} /></Suspense>}
  </section>;
}

type Section = "overview" | "access" | "audit";

function PlatformWorkspace({ section, view }: { section: Section; view: AccountAccessView }) {
  const t = useTranslations("Platform");
  const session = useSession();
  const role = useRoleSession();
  const router = useRouter();
  const leave = useLeaveConfirmation();
  const [attempt, setAttempt] = useState(0);
  const organization = role.identity?.account.id ?? session.current?.session.organizationId;
  const principal = role.identity?.role.name ?? session.current?.loginName;
  const signOut = () => leave(async () => {
    if (role.mode === "ROLE") await role.exitRole();
    else if (await session.logout()) router.replace("/");
  });
  const showAccess = section === "access" && role.mode === "USER";
  const owner = role.mode === "ROLE" ? role.identity?.session.id : session.current?.session.id;

  return <App.Frame><App.Background /><App.Layers><App.Layer>
    <header className={styles.header}>
      <Brand />
      <nav aria-label={t("nav")} className={styles.navigation}>
        {navigation.map(([label, href, Icon]) => <ConsoleLink key={href} href={href} aria-current={(label === "home" ? "overview" : label) === section ? "page" : undefined}>
          <Icon aria-hidden="true" />{t(label)}
        </ConsoleLink>)}
      </nav>
      <AppearanceControls />
      {role.mode !== "BLOCKED" && <Button variant="ghost" onClick={signOut} disabled={session.phase === "revoking"}>{t(role.mode === "ROLE" ? "exitRole" : "logout")}</Button>}
    </header>
    <main className={styles.main} key={JSON.stringify([role.mode, owner, organization, session.sessionRevision])}>
      {session.error === "logoutUnavailable" && <Alert status="warning">{t("logoutFailed")}</Alert>}
      {role.mode === "BLOCKED" ? <LiveRoleSelfService /> : <>
        <h1>{t(section === "overview" ? "title" : section)}</h1>
        <dl className={styles.identity}><div><dt>{t("organization")}</dt><dd>{role.identity?.account.displayName ?? organization}</dd></div>
          <div><dt>{t("identity")}</dt><dd>{principal}</dd></div></dl>
        {section === "overview" ? <Inventory key={attempt} tenant={organization} retry={() => setAttempt((n) => n + 1)} />
          : section === "audit" ? <AuditWorkspace tenantId={organization} />
          : <div className={styles.access}>
            {showAccess && <nav className={styles.directory} aria-label={t("access")}>
              <ConsoleLink href="/console/access/" aria-current={view === "overview" ? "page" : undefined}>{t("home")}</ConsoleLink>
              {accountAccessViews.map((item) => {
                if (item === "create-user" || item === "create-group" || item === "create-role" || item === "create-policy") return null;
                return <ConsoleLink key={item} href={`/console/access/${item}/`} aria-current={view === item ? "page" : undefined}>{t(item)}</ConsoleLink>;
              })}
            </nav>}
            <div className={styles.content}>
              <AccountAccessProvider active={showAccess && view !== "sessions" && view !== "role-access"}>
                <DirectoryQueryProvider><AccessContent view={view} /></DirectoryQueryProvider>
              </AccountAccessProvider>
            </div>
          </div>}
      </>}
    </main>
  </App.Layer></App.Layers></App.Frame>;
}

function platformPathname(pathname: string) {
  const [, , segment, child] = pathname.split("/");
  const section: Section = segment === "access" || segment === "audit" ? segment : "overview";
  const view = section === "access" ? accountAccessViews.find((item) => item === child) : undefined;
  return { section, view };
}

function PlatformRoute() {
  const session = useSession();
  const pathname = usePathname();
  const query = useSearchParams().toString();
  if (!session.current || (session.phase !== "authenticated" && session.phase !== "revoking")) {
    return <LoginRenderer returnTo={pathname + (query ? "?" + query : "")} />;
  }
  const selection = platformPathname(pathname);
  return <ConsoleNavigationProvider currentHref={pathname} selection={selection} parsePathname={platformPathname}>
    <PlatformWorkspace section={selection.section} view={selection.view ?? "overview"} />
  </ConsoleNavigationProvider>;
}

export default function ControlPlaneLayout({ children }: { children: ReactNode }) {
  const t = useTranslations("Auth");
  return <Suspense fallback={<p role="status">{t("restoringSession")}</p>}><PlatformRoute />{children}</Suspense>;
}
