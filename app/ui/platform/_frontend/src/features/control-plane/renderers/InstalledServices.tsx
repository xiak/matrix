"use client";

import { lazy, Suspense, useContext, useEffect, useLayoutEffect, useState } from "react";
import { useTranslations } from "next-intl";
import { Alert, Button, Card, Sider } from "@ui/xiak";
import { useEffectiveCredential, useExpireEffectiveCredential, useRoleSession } from "@/features/auth/application/RoleSessionProvider";
import { useSession } from "@/features/auth/application/SessionProvider";
import type { DeliveryRoutes } from "@/features/devops/repositories/delivery";
import { controlPlaneInventory, type ServiceListState } from "../repositories/installedProducts";
import { useConsoleNavigation } from "../routes/ConsoleNavigation";
import styles from "./ConsoleOverview.module.css";

const DevOpsWorkspace = lazy(() => import("@/features/devops/renderers/DevOpsWorkspace"));

export function useInstalledServices(active: boolean, source: "services" | "products", refresh: "clear" | "retain" = "clear") {
  const credential = useEffectiveCredential();
  const expire = useExpireEffectiveCredential();
  const [attempt, retry] = useState(0);
  const [result, setResult] = useState<{ credential: string; attempt: number; source: string; state: ServiceListState }>();
  useEffect(() => {
    if (!active || !credential) return;
    const controller = new AbortController();
    // Keep the committed view during a handoff. Stop on errors or after a
    // minute so an interrupted change cannot keep an idle session alive.
    const until = Date.now() + 60000;
    let timer: ReturnType<typeof setTimeout>;
    const read = async () => {
      timer = setTimeout(() => {
        controller.abort();
        setResult({ credential, attempt, source, state: "unavailable" });
      }, 10000);
      const state = await controlPlaneInventory(credential, controller.signal, source);
      if (controller.signal.aborted) return;
      clearTimeout(timer);
      if (state === "expired") {
        setResult(undefined);
        expire(credential);
        return;
      }
      setResult({ credential, attempt, source, state });
      if (typeof state === "object" && !Array.isArray(state) && Date.now() < until) {
        timer = setTimeout(read, 3000);
      }
    };
    void read();
    return () => { clearTimeout(timer); controller.abort(); };
  }, [active, attempt, credential, expire, source]);
  const current = active && credential && result?.credential === credential && result.source === source && (result.attempt === attempt || refresh === "retain") ? result.state : undefined;
  const changing = typeof current === "object" && !Array.isArray(current);
  return { state: changing ? current.active : current, paused: changing ? current.paused : undefined,
    refreshing: Boolean(current && result?.attempt !== attempt), credential, reload: () => retry((n) => n + 1) };
}

export function InstalledServices({ tenant, combined, view }: { view?: string; tenant?: string; combined?: DeliveryRoutes }) {
  const t = useTranslations("Platform");
  const role = useRoleSession();
  const session = useSession();
  const sessionId = role.mode === "ROLE" ? role.identity?.session.id : session.current?.session.id;
  const { navigate } = useConsoleNavigation();
  const { state, paused, credential, reload } = useInstalledServices(true, combined ? "products" : "services");
  const services = Array.isArray(state) ? state : [];
  const product = services.find((s) => s.id === "devops");
  const hosting = services.find((s) => s.id === "application-paas" && s.health !== "UNAVAILABLE");
  const ready = product && product.health !== "UNAVAILABLE" && tenant && credential;
  const changing = paused?.some(entry => entry.id === "devops");
  const publishMenu = useContext(Sider.MenuContext);
  const unavailable = Boolean(state && (changing || !ready));
  useLayoutEffect(() => {
    if (!publishMenu || !unavailable) return;
    publishMenu({ label: t("products.devops"), items: [] });
    return () => publishMenu(null);
  }, [publishMenu, unavailable, t]);
  return <section className={styles.inventory}>
    {product?.health === "DEGRADED" && <Alert status="warning">{t("degraded")}</Alert>}
    {changing ? <Alert status="warning">{t("changing")}</Alert> :
      product?.health === "UNAVAILABLE" ? <Alert status="warning">{t("unavailable")}</Alert> :
      ready ?
      <Suspense fallback={<Card.Loading label={t("loading")} />}>
        <DevOpsWorkspace sessionId={sessionId} routes={combined} view={view === "environments" || view === "pipelines" ? view : "overview"}
          changeView={combined ? undefined : (tab) => navigate("/console/?service=devops" + (tab === "overview" ? "" : "&view=" + tab))}
          tenant={tenant} credential={credential} version={product.version} salesClosed={product.salesClosed}
          subjectId={role.mode === "ROLE" ? role.identity?.role.id : session.current?.session.principalId}
          git={services.some((s) => s.id === "gitea")} zot={services.some((s) => s.id === "zot")}
          hosting={Boolean(hosting)} canProvision={Boolean(hosting && !hosting.salesClosed)} />
      </Suspense> :
      !state ? <Card.Loading label={t("loading")} /> :
      <p role="status">{t(state === "denied" ? "denied" : state === "unavailable" ? "unavailable" :
        "notInstalled")}</p>}
    {(state === "unavailable" || product?.health === "UNAVAILABLE" || changing) &&
      <Button onClick={reload}>{t("retry")}</Button>}
  </section>;
}
