import { HttpProblem, requestJSON } from "@/infrastructure/http/jsonRequest";

type Service = { id: string; version: string; salesClosed: boolean };
export type ServiceListState = Service[] | "empty" | "denied" | "unavailable" | "expired";

// Installation metadata cannot supply external routes or executable UI.
export async function controlPlaneInventory(credential: string, signal: AbortSignal): Promise<ServiceListState> {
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
        !("products" in value) || !Array.isArray(value.products) || value.products.length !== 0) return "unavailable";
    if (!("services" in value)) return "empty";
    if (!Array.isArray(value.services) || value.services.length > 128) return "unavailable";
    const services: Service[] = [];
    let previous = "";
    for (const entry of value.services) {
      if (!entry || typeof entry !== "object" || Object.keys(entry).length !== 3 ||
          typeof entry.id !== "string" || !/^[a-z][a-z0-9-]{1,61}[a-z0-9]$/.test(entry.id) ||
          entry.id <= previous || typeof entry.version !== "string" ||
          !/^v(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-[a-zA-Z0-9][a-zA-Z0-9.-]{0,63})?$/.test(entry.version) ||
          typeof entry.salesClosed !== "boolean") return "unavailable";
      services.push({ id: entry.id, version: entry.version, salesClosed: entry.salesClosed });
      previous = entry.id;
    }
    return services.length ? services : "empty";
  } catch (error) {
    if (error instanceof HttpProblem && error.status === 401) return "expired";
    if (error instanceof HttpProblem && error.status === 403) return "denied";
    return "unavailable";
  }
}
