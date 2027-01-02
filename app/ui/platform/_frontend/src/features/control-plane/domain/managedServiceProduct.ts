import type { ElasticsearchReference } from "./resources";

// One UI registration supplies static routes, discovery and product presentation.
export const managedServiceProducts = [
  { id: "postgresql", offeringId: "postgresql-18", category: "databases", group: "relational", icon: "paas", glyph: "database" },
  { id: "mysql", offeringId: "mysql-8.4", category: "databases", group: "relational", icon: "paas", glyph: "table" },
  { id: "elasticsearch", offeringId: "elasticsearch-8.19", category: "analytics", group: "searchAnalytics", icon: "observability", glyph: "search" },
  { id: "rabbitmq", offeringId: "rabbitmq-4.1", category: "middleware", group: "messageQueue", icon: "paas", glyph: "messages" },
  { id: "logstash", offeringId: "logstash-8.19", category: "analytics", group: "logData", icon: "observability", glyph: "logs" },
  { id: "kibana", offeringId: "kibana-8.19", connectionHint: "kibanaLoginHint", category: "analytics", group: "searchAnalytics", icon: "observability", glyph: "chart" },
  { id: "redis", offeringId: "redis-8.2", connectionHint: "redisConnectionHint", category: "databases", group: "cache", icon: "paas", glyph: "cache" },
  { id: "gitea", offeringId: "gitea-1.27", connectionHint: "giteaAccessHint", category: "delivery", group: "delivery", icon: "devops", glyph: "repository" },
  { id: "zot", offeringId: "zot-2.1", connectionHint: "zotAccessHint", category: "delivery", group: "delivery", icon: "devops", glyph: "registry" },
  { id: "keycloak", offeringId: "keycloak-26.8", connectionHint: "keycloakLoginHint", category: "security", group: "identity", icon: "security", glyph: "identity" }
] as const;

export type ManagedServiceProductId = typeof managedServiceProducts[number]["id"];

export function isManagedServiceProductId(value: string): value is ManagedServiceProductId {
  return managedServiceProducts.some((product) => product.id === value);
}

export function managedServiceProduct(id: ManagedServiceProductId) {
  return managedServiceProducts.find((product) => product.id === id)!;
}

// A frozen dependency contains only an exact resource identity and observation.
// Reading or selecting it is not evidence of permission to use it.
export function validElasticsearchReference(value: unknown, installationId: string): value is ElasticsearchReference {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const wire = value as Record<string, unknown>;
  return Object.keys(wire).length === 2 && typeof wire.installationId === "string" &&
    /^[a-z0-9][a-z0-9._-]{0,61}[a-z0-9]$/.test(wire.installationId) && wire.installationId !== installationId &&
    typeof wire.resourceVersion === "number" && Number.isSafeInteger(wire.resourceVersion) && wire.resourceVersion > 0;
}

// File output is the default for Logstash. An explicit target must remain
// pinned even when the product list is refreshed or a command is replayed.
export function validInstallationDependency(offeringId: unknown, value: unknown, installationId: string): boolean {
  if (value === undefined) return offeringId !== "kibana-8.19";
  return (offeringId === "kibana-8.19" || offeringId === "logstash-8.19") &&
    validElasticsearchReference(value, installationId);
}
