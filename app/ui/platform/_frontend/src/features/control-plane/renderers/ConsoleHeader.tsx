"use client";

import { ConsoleLink as Link } from "../routes/ConsoleNavigation";
import { memo, useMemo } from "react";
import { useTranslations } from "next-intl";
import { consoleRouteHref } from "../domain/selection";
import { Brand, Layout, Progress } from "@ui/xiak";
import type { ServiceDefinitionDirectory } from "../domain/serviceActivation";
import type { ConsoleScene } from "../scenes/consoleScene";
import { AccountMenu, type AccountIdentity } from "./AccountMenu";
import { GlobalSearch } from "./GlobalSearch";
import { NotificationCenter } from "./NotificationCenter";
import { administration } from "../scenes/serviceDirectory";
import { ProductLauncher } from "./ProductLauncher";
import { RegionSwitcher } from "./ScopeSwitcher";
import { useInstalledServices } from "./InstalledServices";
import { useServiceDirectory } from "./ServiceDirectory";
import { useLiveServiceDefinitionDirectory } from "../application/liveServiceActivation";
import { useConsoleUiStore, type HeaderPanel } from "../application/consoleUiStore";
import styles from "./ConsoleHeader.module.css";

export type ConsoleHeaderProps = Readonly<{
  scene: Pick<ConsoleScene, "preview" | "search" | "scope" | "activeOperationCount" | "messages">;
  scope: Readonly<{
    regionId: string;
    onRegionChange(value: string): void;
  }>;
  readServiceDefinitions?(): Promise<ServiceDefinitionDirectory>;
  identity: AccountIdentity;
  onLogout(): void;
  revoking: boolean;
  roleAccessHref?: string;
  roleSessionActive?: boolean;
}>;

export function ConsoleBrand({ inactive = false }: { inactive?: boolean }) {
  const t = useTranslations("Console");
  return (
    <Link aria-label={t("brandHome")} title={t("brandHome")} className={styles.brand} inert={inactive} href="/console/">
      <Brand className={styles.brandSymbol} decorative variant="symbol" />
    </Link>
  );
}

function HeaderProgress({ directoryPending }: { directoryPending: boolean }) {
  const directory = useTranslations("ServiceDirectory");
  return directoryPending ? <Progress className={styles.headerProgress} aria-label={directory("live.loading")} /> : null;
}

function HeaderNavigation({ open, onOpenChange, preview, readServiceDefinitions }: {
  open: boolean;
  onOpenChange(open: boolean): void;
  preview: boolean;
  readServiceDefinitions?: ConsoleHeaderProps["readServiceDefinitions"];
}) {
  const { state } = useInstalledServices(open && !preview, "products");
  const devops = Array.isArray(state) && state.some((service) => service.id === "devops");
  const directory = useLiveServiceDefinitionDirectory(open && !preview, readServiceDefinitions);
  return <>
    <div className={styles.navigation}>
      <ConsoleBrand inactive={open} />
      <ProductLauncher onOpenChange={onOpenChange} open={open} live={preview ? undefined : { ...directory, devops }} />
    </div>
    <HeaderProgress directoryPending={directory.status === "checking"} />
  </>;
}

export const ConsoleHeader = memo(function ConsoleHeader({ scene, readServiceDefinitions, scope, identity, onLogout, revoking, roleAccessHref, roleSessionActive }: ConsoleHeaderProps) {
  const t = useTranslations("Console");
  const navigation = useTranslations("ServiceNavigation");
  const resourceKinds = useTranslations("GlobalSearch.resourceKinds");
  const services = useServiceDirectory();
  const activePanel = useConsoleUiStore((state) => state.headerPanel);
  const onPanelChange = useConsoleUiStore((state) => state.setHeaderPanel);
  const visitService = useConsoleUiStore((state) => state.visitService);
  const searchResults = useMemo(() => [
    ...services.map((service) => ({ ...service, id: `service-${service.id}`, category: "product" as const })),
    ...(["messages", "resources", "operations"] as const).map((section) => ({ id: `page-${section}`, label: navigation(`items.${section}.label`), description: navigation(`items.${section}.hint`), href: consoleRouteHref({ section }), category: "page" as const, icon: "foundation" as const })),
    ...scene.search.map((item) => ({ ...item, description: `${resourceKinds(item.resourceKind)} · ${item.description}`, keywords: [...(item.keywords ?? []), resourceKinds(item.resourceKind)] }))
  ], [services, navigation, resourceKinds, scene.search]);
  const catalogOpen = activePanel === "products";
  const openPanel = (panel: HeaderPanel) => (open: boolean) => {
    if (catalogOpen && panel !== "products") return;
    onPanelChange(open ? panel : null);
  };

  return (
    <Layout.Header data-surface="shell" aria-label={t("globalNavigation")} className={styles.header}>
      <HeaderNavigation onOpenChange={openPanel("products")} open={catalogOpen} preview={scene.preview} readServiceDefinitions={readServiceDefinitions} />

      {scene.preview ? <GlobalSearch inactive={catalogOpen} onChoose={(id) => { const service = services.find((item) => `service-${item.id}` === id); if (service) visitService(service.id); }} onOpenChange={openPanel("search")} open={activePanel === "search"} results={searchResults} /> : null}

      <div className={styles.utilities} inert={catalogOpen}>
        {scene.preview && scene.scope ? <RegionSwitcher {...scope} onOpenChange={openPanel("region")} open={activePanel === "region"} scope={scene.scope} /> : null}
        {scene.preview ? <span className={styles.previewChip} title={t("previewHint")}><span aria-hidden="true" />MOCK<span className={styles.previewLabel}>{t("preview")}</span></span> : null}
        <div aria-label={t("globalTools")} className={styles.tools}>
          {scene.preview ? <NotificationCenter activeOperationCount={scene.activeOperationCount} messages={scene.messages} onOpenChange={openPanel("notifications")} open={activePanel === "notifications"} /> : null}
          <AccountMenu administration={administration.filter((item) => item.id !== "iam")} accessHref={roleSessionActive ? null : "/console/access/"} identity={identity} onLogout={onLogout} onOpenChange={openPanel("account")} open={activePanel === "account"} revoking={revoking} roleAccessHref={roleAccessHref} roleSessionActive={roleSessionActive} />
        </div>
      </div>
    </Layout.Header>
  );
});
