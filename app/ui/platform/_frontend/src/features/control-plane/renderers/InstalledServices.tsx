"use client";

import { lazy, Suspense, useEffect, useState } from "react";
import { useTranslations } from "next-intl";
import { ArrowLeft } from "lucide-react";
import { Alert, Button } from "@ui/xiak";
import { useEffectiveCredential, useExpireEffectiveCredential } from "@/features/auth/application/RoleSessionProvider";
import type { DeliveryRoutes } from "@/features/devops/repositories/delivery";
import { controlPlaneInventory, type ServiceListState } from "../repositories/installedProducts";
import { useConsoleNavigation } from "../routes/ConsoleNavigation";
import styles from "./ConsoleOverview.module.css";

const DevOpsWorkspace = lazy(() => import("@/features/devops/renderers/DevOpsWorkspace"));

export function useInstalledServices(active: boolean, source: "services" | "products") {
  const credential = useEffectiveCredential();
  const expire = useExpireEffectiveCredential();
  const [attempt, retry] = useState(0);
  const [result, setResult] = useState<{ credential: string; attempt: number; state: ServiceListState }>();
  useEffect(() => {
    if (!active || !credential) return;
    const controller = new AbortController();
    const timeout = setTimeout(() => {
      controller.abort();
      setResult({ credential, attempt, state: "unavailable" });
    }, 10000);
    void controlPlaneInventory(credential, controller.signal, source).then((state) => {
      if (controller.signal.aborted) return;
      clearTimeout(timeout);
      if (state === "expired") expire(credential);
      else setResult({ credential, attempt, state });
    });
    return () => { clearTimeout(timeout); controller.abort(); };
  }, [active, attempt, credential, expire, source]);
  const state = active && credential && result?.credential === credential && result.attempt === attempt ? result.state : undefined;
  return { state, credential, reload: () => retry((n) => n + 1) };
}

export function InstalledServices({ tenant, combined, view }: { view?: string; tenant?: string; combined?: DeliveryRoutes }) {
  const t = useTranslations("Platform");
  const { navigate } = useConsoleNavigation();
  const { state, credential, reload } = useInstalledServices(true, combined ? "products" : "services");
  const services = Array.isArray(state) ? state : [];
  const product = services.find((s) => s.id === "devops");
  const hosting = services.find((s) => s.id === "application-paas" && s.health !== "UNAVAILABLE");
  return <section className={styles.inventory}>
    {!combined && <Button variant="ghost" onClick={() => navigate("/console/")}>
      <ArrowLeft aria-hidden />{t("backProducts")}</Button>}
    {product?.health === "DEGRADED" && <Alert status="warning">{t("degraded")}</Alert>}
    {product?.health === "UNAVAILABLE" ? <Alert status="warning">{t("unavailable")}</Alert> :
      tenant && credential && product ?
      <Suspense fallback={<p role="status">{t("loading")}</p>}>
        <DevOpsWorkspace routes={combined} view={view === "environments" || view === "pipelines" ? view : "overview"}
          changeView={combined ? undefined : (tab) => navigate("/console/?service=devops" + (tab === "overview" ? "" : "&view=" + tab))}
          tenant={tenant} credential={credential} version={product.version} salesClosed={product.salesClosed}
          git={services.some((s) => s.id === "gitea")} zot={services.some((s) => s.id === "zot")}
          hosting={Boolean(hosting)} canProvision={Boolean(hosting && !hosting.salesClosed)} />
      </Suspense> :
      <p role="status">{t(!state ? "loading" : state === "denied" ? "denied" : state === "unavailable" ? "unavailable" :
        "notInstalled")}</p>}
    {(state === "unavailable" || product?.health === "UNAVAILABLE") && <Button onClick={reload}>{t("retry")}</Button>}
  </section>;
}
