import { HttpProblem, requestJSON } from "@/infrastructure/http/jsonRequest";

export type InstalledService = { id: string; version: string; salesClosed: boolean; health?: "READY" | "DEGRADED" | "UNAVAILABLE" };
export type ServiceListState = InstalledService[] | "empty" | "denied" | "unavailable" | "expired" |
  { active: InstalledService[]; paused: InstalledService[] };

function entries(value: unknown): InstalledService[] | undefined {
  if (!Array.isArray(value) || value.length > 128) return;
  const services: InstalledService[] = [];
  let previous = "";
  for (const entry of value) {
    if (!entry || typeof entry !== "object" || Object.keys(entry).length !== 3 ||
        typeof entry.id !== "string" || !/^[a-z][a-z0-9-]{1,61}[a-z0-9]$/.test(entry.id) ||
        entry.id <= previous || typeof entry.version !== "string" ||
        !/^v(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-[a-zA-Z0-9][a-zA-Z0-9.-]{0,63})?$/.test(entry.version) ||
        typeof entry.salesClosed !== "boolean") return;
    services.push({ id: entry.id, version: entry.version, salesClosed: entry.salesClosed });
    previous = entry.id;
  }
  return services;
}

const runtime = ({ id }: InstalledService) => id === "application-paas" || id === "devops" ? id : "managed";

// Installation metadata cannot supply external routes or executable UI.
export async function controlPlaneInventory(credential: string, signal: AbortSignal, source: "services" | "products" = "services"): Promise<ServiceListState> {
  try {
    const value = await requestJSON<unknown>("/api/platform/v1/installed-products", {
      signal, headers: { Authorization: `Bearer ${credential}` }
    });
    if (!value || typeof value !== "object" ||
        !("apiVersion" in value) || value.apiVersion !== "installation.matrix.xiak.com/v1" ||
        !("kind" in value) || value.kind !== "InstalledProductList" ||
        !("releaseId" in value) || typeof value.releaseId !== "string" || !value.releaseId ||
        !("releaseVersion" in value) || typeof value.releaseVersion !== "string" || !value.releaseVersion ||
        !("observedAt" in value) || typeof value.observedAt !== "string" || !Number.isFinite(Date.parse(value.observedAt)) ||
        !("products" in value) || !Array.isArray(value.products)) return "unavailable";
    if (source === "products") {
      if ("pausedServices" in value) return "unavailable";
      const declared: InstalledService[] = [];
      let prior = "";
      for (const item of value.products) {
        if (!item || typeof item !== "object" || Object.keys(item).some((key) =>
            !["id","routeKey","state","version","observedAt","reason"].includes(key)) ||
            typeof item.id !== "string" || item.id <= prior ||
            !(item.id === "DEVOPS" && item.routeKey === "devops" || item.id === "APPLICATION_PAAS" && item.routeKey === "paas") ||
            typeof item.version !== "string" || !/^v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-[\da-zA-Z][\da-zA-Z.-]{0,63})?$/.test(item.version) ||
            typeof item.observedAt !== "string" || !Number.isFinite(Date.parse(item.observedAt)) ||
            Date.parse(item.observedAt) > Date.parse(value.observedAt) ||
            !["READY","DEGRADED","UNAVAILABLE"].includes(item.state) ||
            (item.state === "READY" ? item.reason !== undefined :
              !["DEPENDENCY_UNAVAILABLE","OBSERVATION_STALE"].includes(item.reason))) return "unavailable";
        declared.push({ id: item.id === "DEVOPS" ? "devops" : "application-paas",
          version: item.version, salesClosed: false, health: item.state });
        prior = item.id;
      }
      return declared.length ? declared : "empty";
    }
    if (value.products.length !== 0) return "unavailable";
    const services = entries("services" in value ? value.services : []);
    if (!services) return "unavailable";
    if ("pausedServices" in value) {
      const paused = entries(value.pausedServices);
      if (!paused || paused.length + services.length > 128) return "unavailable";
      const scope = paused[0] && runtime(paused[0]);
      if (scope && (paused.some(item => runtime(item) !== scope) ||
          services.some(item => runtime(item) === scope))) return "unavailable";
      return { active: services, paused };
    }
    return services.length ? services : "empty";
  } catch (error) {
    if (error instanceof HttpProblem && error.status === 401) return "expired";
    if (error instanceof HttpProblem && error.status === 403) return "denied";
    return "unavailable";
  }
}
