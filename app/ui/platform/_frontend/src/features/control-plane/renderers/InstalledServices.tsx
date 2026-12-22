"use client";

import { lazy, Suspense, useEffect, useState } from "react";
import { useTranslations } from "next-intl";
import { ArrowLeft, ArrowRight, Boxes, Database, GitBranch, Layers3, Server } from "lucide-react";
import { Badge, Button, Typography } from "@ui/xiak";
import { useEffectiveCredential, useExpireEffectiveCredential } from "@/features/auth/application/RoleSessionProvider";
import { controlPlaneInventory, type ServiceListState } from "../repositories/installedProducts";
import { useConsoleNavigation } from "../routes/ConsoleNavigation";
import styles from "../routes/ControlPlaneLayout.module.css";

const DevOpsWorkspace = lazy(() => import("@/features/devops/renderers/DevOpsWorkspace"));

export function useInstalledServices(active: boolean) {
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
    void controlPlaneInventory(credential, controller.signal).then((state) => {
      if (controller.signal.aborted) return;
      clearTimeout(timeout);
      if (state === "expired") expire(credential);
      else setResult({ credential, attempt, state });
    });
    return () => { clearTimeout(timeout); controller.abort(); };
  }, [active, attempt, credential, expire]);
  const state = active && credential && result?.credential === credential && result.attempt === attempt ? result.state : undefined;
  return { state, credential, reload: () => retry((n) => n + 1) };
}

export function InstalledServices({ tenant, workspace, combined = false }: { tenant?: string; workspace: boolean; combined?: boolean }) {
  const t = useTranslations("Platform");
  const { navigate } = useConsoleNavigation();
  const { state, credential, reload } = useInstalledServices(true);
  const services = Array.isArray(state) ? state : [];
  const product = services.find((s) => s.id === "devops");
  const hosting = services.find((s) => s.id === "application-paas");
  return <section className={styles.inventory}>
    {workspace && !combined && <Button variant="ghost" onClick={() => navigate("/console/")}>
      <ArrowLeft aria-hidden />{t("backProducts")}</Button>}
    {workspace && tenant && credential && product ?
      <Suspense fallback={<p role="status">{t("loading")}</p>}>
        <DevOpsWorkspace tenant={tenant} credential={credential} version={product.version} salesClosed={product.salesClosed}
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
    {state === "unavailable" && <Button onClick={reload}>{t("retry")}</Button>}
  </section>;
}
