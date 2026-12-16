import { HttpProblem, requestJSON } from "@/infrastructure/http/jsonRequest";

export type ServiceListState = "empty" | "denied" | "unavailable" | "expired";

// This client is compiled only for a release with no product modules. Even a
// well-formed inventory for a different release must not supply browser routes.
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
    return "empty";
  } catch (error) {
    if (error instanceof HttpProblem && error.status === 401) return "expired";
    if (error instanceof HttpProblem && error.status === 403) return "denied";
    return "unavailable";
  }
}
