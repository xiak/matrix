import { accountAccessViews } from "@/features/auth/domain/accounts";
import type { ManagedServiceProductId } from "./managedServiceProduct";

// Register each top-level area once, with the renderer that owns it. Child
// views, actions and filters inherit that owner without any menu exceptions.
export const consoleSections = {
  overview: "portal",
  messages: "portal",
  audit: "portal",
  access: "portal",
  resources: "product",
  applications: "product",
  operations: "product",
  catalog: "directory",
  quotas: "directory",
  installations: "directory",
  regions: "directory",
  devops: "product",
  observability: "product",
  logs: "product"
} as const;
export type ConsoleSection = keyof typeof consoleSections;

export type ControlPlaneRouteSelection = {
  section: ConsoleSection;
  view?: ServiceView;
  product?: ManagedServiceProductId;
};

// The same route contract drives static export and service-local navigation.
export const serviceViews = {
  access: accountAccessViews,
  devops: ["pipelines", "environments"],
  observability: ["health", "alerts"],
  logs: ["search", "topics", "collection"]
} as const;
export type ServiceView = typeof serviceViews[keyof typeof serviceViews][number] | "specifications";

// Published specifications use the same authorized offerings as the catalog.
// Only operational product pages require the account's activation state.
export function productWorkspaceFor(selection: ControlPlaneRouteSelection) {
  return selection.section === "catalog" && selection.view === "specifications" ? undefined : selection.product;
}

export function hrefInRegion(href: string, regionId?: string): string {
  if (!regionId || regionId === "all") return href;
  const url = new URL(href, "https://matrix.invalid");
  url.searchParams.set("region", regionId);
  return url.pathname + url.search + url.hash;
}

export function consoleRouteHref({ section, view, product }: ControlPlaneRouteSelection): string {
  if (product) {
    const page = section === "installations" ? "instances/" : section === "quotas" ? "quotas/" : view === "specifications" ? "specifications/" : "";
    return `/console/products/${product}/${page}`;
  }
  return section === "overview" ? "/console/" : `/console/${section}/${view ? `${view}/` : ""}`;
}
