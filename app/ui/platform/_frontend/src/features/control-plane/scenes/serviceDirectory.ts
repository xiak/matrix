import { managedServiceProducts, type ManagedServiceProductId } from "../domain/managedServiceProduct";
import type { ConsoleSection, ControlPlaneRouteSelection, ServiceView } from "../domain/selection";
import type { ConsoleNavigationItemScene, ExperienceIconKind, NavigationIconKind } from "./consoleScene";

// Categories help discovery; only services with an owned workspace are entries.
// Features such as pipelines, alerts and log topics stay inside their service.
export const serviceCategories = ["applications", "databases", "analytics", "middleware", "delivery", "security", "management"] as const;
export type ServiceCategory = typeof serviceCategories[number];

export const serviceDirectory = [
  { id: "applications", installedId: "application-paas", discovery: "application", category: "applications", group: "hosting", icon: "paas", href: "/console/applications/", sections: ["applications"] },
  ...managedServiceProducts.map(({ id, category, group, icon }) => ({
    id, category, group, icon, discovery: "managed" as const,
    href: `/console/products/${id}/`, sections: [] as const
  })),
  { id: "devops", installedId: "devops", discovery: "installed", category: "delivery", group: "delivery", icon: "devops", href: "/console/devops/", sections: ["devops"] },
  { id: "monitoring", discovery: "preview", category: "management", group: "monitoring", icon: "observability", href: "/console/observability/", sections: ["observability"] },
  { id: "logs", discovery: "preview", category: "management", group: "logData", icon: "observability", href: "/console/logs/", sections: ["logs"] },
] as const satisfies ReadonlyArray<{ id: string; category: ServiceCategory; group: string; icon: ExperienceIconKind; href: string; sections: readonly ConsoleSection[] } &
  ({ discovery: "application" | "installed"; installedId: string } | { discovery: "managed" | "preview" })>;

// The combined entry owns these product URLs. The standalone control plane
// can read the same installation inventory without shipping tenant routes.
export const installedWorkspaces = serviceDirectory.filter(entry => "installedId" in entry);

// Console administration has routes and navigation, but cannot be activated,
// counted, searched or favorited as tenant products.
export const administration = [
  { id: "regions", href: "/console/regions/", sections: ["regions"], icon: "foundation" },
  { id: "audit", href: "/console/audit/", sections: ["audit"], icon: "security" },
  { id: "iam", href: "/console/access/", sections: ["access"], icon: "security" }
] as const;
export const consoleDestinations = [...administration, ...serviceDirectory] as const;
export type WorkspaceId = typeof consoleDestinations[number]["id"];
export type ServiceId = typeof serviceDirectory[number]["id"];
export type ServiceDirectoryItem = typeof serviceDirectory[number] & {
  label: string;
  description: string;
  categoryLabel: string;
  groupLabel: string;
  keywords: readonly string[];
};

type ServicePage = { id: string; section: ConsoleSection; view?: ServiceView; product?: ManagedServiceProductId; icon: NavigationIconKind; group?: ConsoleNavigationItemScene["group"] };

function managedProductPages(product: ManagedServiceProductId) {
  return [
    { id: "product-overview", section: "catalog", product, icon: "overview" },
    { id: "specifications", section: "catalog", product, view: "specifications", icon: "catalog" },
    { id: "product-instances", section: "installations", product, icon: "installation" },
    { id: "product-quotas", section: "quotas", product, icon: "quota" }
  ] as const;
}

export const serviceNavigation = {
  regions: [{ id: "regions", section: "regions", icon: "region" }],
  applications: [{ id: "applications", section: "applications", icon: "resources" }],
  ...Object.fromEntries(managedServiceProducts.map(({ id }) => [id, managedProductPages(id)])) as Record<ManagedServiceProductId, ReturnType<typeof managedProductPages>>,
  devops: [
    { id: "devops", section: "devops", icon: "overview" },
    { id: "pipelines", section: "devops", view: "pipelines", icon: "pipeline" },
    { id: "environments", section: "devops", view: "environments", icon: "resources" }
  ],
  monitoring: [
    { id: "observability", section: "observability", icon: "overview" },
    { id: "health", section: "observability", view: "health", icon: "observability" },
    { id: "alerts", section: "observability", view: "alerts", icon: "operations" }
  ],
  logs: [
    { id: "logs", section: "logs", icon: "overview" },
    { id: "search", section: "logs", view: "search", icon: "catalog" },
    { id: "topics", section: "logs", view: "topics", icon: "resources" },
    { id: "collection", section: "logs", view: "collection", icon: "operations" }
  ],
  audit: [{ id: "audit", section: "audit", icon: "audit" }],
  iam: [
    { id: "access", section: "access", icon: "overview" },
    { id: "users", section: "access", view: "users", icon: "users", group: "identity" },
    { id: "groups", section: "access", view: "groups", icon: "users", group: "identity" },
    { id: "federations", section: "access", view: "federations", icon: "tenants", group: "identity" },
    { id: "policies", section: "access", view: "policies", icon: "policy", group: "authorization" },
    { id: "policy-configuration", section: "access", view: "policy-configuration", icon: "policy", group: "authorization" },
    { id: "access-diagnosis", section: "access", view: "access-diagnosis", icon: "access", group: "authorization" },
    { id: "roles", section: "access", view: "roles", icon: "access", group: "authorization" },
    { id: "service-authorizations", section: "access", view: "service-authorizations", icon: "access", group: "authorization" },
    { id: "providers", section: "access", view: "providers", icon: "sso", group: "identityProviders" },
    { id: "user-sso", section: "access", view: "user-sso", icon: "sso", group: "identityProviders" },
    { id: "keys", section: "access", view: "keys", icon: "key", group: "security" },
    { id: "sessions", section: "access", view: "sessions", icon: "sessions", group: "security" },
    { id: "access-analysis", section: "access", view: "access-analysis", icon: "audit", group: "security" },
    { id: "security-reports", section: "access", view: "security-reports", icon: "audit", group: "security" },
    { id: "settings", section: "access", view: "settings", icon: "settings", group: "security" },
    { id: "authorization-profiles", section: "access", view: "authorization-profiles", icon: "catalog", group: "administration" },
    { id: "tenants", section: "access", view: "tenants", icon: "tenants", group: "administration" }
  ]
} as const satisfies Record<WorkspaceId, readonly ServicePage[]>;
export type ServicePageId = typeof serviceNavigation[WorkspaceId][number]["id"];

export function serviceForSelection(selection: ControlPlaneRouteSelection) {
  if (selection.product) return serviceDirectory.find((service) => service.id === selection.product);
  return consoleDestinations.find((service) => (service.sections as readonly ConsoleSection[]).includes(selection.section));
}

export function matchesService(service: ServiceDirectoryItem, query: string): boolean {
  const normalize = (value: string) => value.normalize("NFKC").toLowerCase();
  const words = normalize(query).trim().split(/\s+/).filter(Boolean);
  const text = normalize([service.label, service.description, service.categoryLabel, service.groupLabel, ...service.keywords].join(" "));
  return words.every((word) => text.includes(word));
}
