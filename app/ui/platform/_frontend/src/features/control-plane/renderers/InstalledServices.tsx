"use client";

import { lazy, Suspense, useEffect, useState } from "react";
import { useTranslations } from "next-intl";
import { ArrowLeft, ArrowRight, Boxes, Database, GitBranch, Layers3, Server } from "lucide-react";
import { Alert, Badge, Button, Typography } from "@ui/xiak";
import { useEffectiveCredential, useExpireEffectiveCredential } from "@/features/auth/application/RoleSessionProvider";
import type { DeliveryRoutes } from "@/features/devops/repositories/delivery";
import { controlPlaneInventory, type ServiceListState } from "../repositories/installedProducts";
import { useConsoleNavigation } from "../routes/ConsoleNavigation";
import styles from "../routes/ControlPlaneLayout.module.css";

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

export function InstalledServices({ tenant, workspace, combined, view }: { view?: string; tenant?: string; workspace: boolean; combined?: DeliveryRoutes }) {
  const t = useTranslations("Platform");
  const { navigate } = useConsoleNavigation();
  const { state, credential, reload } = useInstalledServices(true, combined ? "products" : "services");
  const services = Array.isArray(state) ? state : [];
  const product = services.find((s) => s.id === "devops");
  const hosting = services.find((s) => s.id === "application-paas" && s.health !== "UNAVAILABLE");
  return <section className={styles.inventory}>
    {workspace && !combined && <Button variant="ghost" onClick={() => navigate("/console/")}>
      <ArrowLeft aria-hidden />{t("backProducts")}</Button>}
    {workspace && product?.health === "DEGRADED" && <Alert status="warning">{t("degraded")}</Alert>}
    {workspace && product?.health === "UNAVAILABLE" ? <Alert status="warning">{t("unavailable")}</Alert> :
      workspace && tenant && credential && product ?
      <Suspense fallback={<p role="status">{t("loading")}</p>}>
        <DevOpsWorkspace routes={combined} view={view === "environments" || view === "pipelines" ? view : "overview"}
          changeView={combined ? undefined : (tab) => navigate("/console/?service=devops" + (tab === "overview" ? "" : "&view=" + tab))}
          tenant={tenant} credential={credential} version={product.version} salesClosed={product.salesClosed}
          git={services.some((s) => s.id === "gitea")} zot={services.some((s) => s.id === "zot")}
          hosting={Boolean(hosting)} canProvision={Boolean(hosting && !hosting.salesClosed)} />
      </Suspense> :
      !workspace && services.length ? <>
        <h2>{t("serviceTitle")}</h2>
        <ul className={styles.products} aria-label={t("serviceTitle")}>
          {services.map((service) => {
            const id = service.id;
            const Icon = id === "devops" ? Layers3 : id === "application-paas" ? Server : id === "gitea" ? GitBranch : id === "zot" ? Boxes : Database;
            const known = id === "devops" || id === "gitea" || id === "zot" || id === "application-paas";
            return <li key={id}>
              <div><Icon aria-hidden /><strong>{known ? t(`products.${id}`) : id}</strong></div>
              <Typography.Text tone="muted">{known && <code>{id}</code>} {service.version}</Typography.Text>
              <Badge status={service.salesClosed ? "warning" : "success"}>{t(service.salesClosed ? "salesClosed" : "salesOpen")}</Badge>
              {id === "devops" && tenant && <Button onClick={() => navigate("/console/?service=devops")}>
                {t("pipelineConsole")}<ArrowRight aria-hidden /></Button>}
            </li>;
          })}
        </ul>
      </> : <p role="status">{t(!state ? "loading" : state === "denied" ? "denied" : state === "unavailable" ? "unavailable" :
        workspace ? "notInstalled" : "noProducts")}</p>}
    {(state === "unavailable" || product?.health === "UNAVAILABLE") && <Button onClick={reload}>{t("retry")}</Button>}
  </section>;
}
