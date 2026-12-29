import { HttpProblem, requestJSONResponse } from "@/infrastructure/http/jsonRequest";
import { pipelineID, type DeliveryRoutes } from "./delivery";
import { namePattern, type RepositoryBindingSpec, type ResourceChoice } from "./provisioning";
import { isUTCInstant } from "./releaseImpact";

const reasons = {
  PENDING: ["CONFIGURATION_CHANGED", "CONNECTION_NOT_READY"],
  READY: ["OBSERVED"],
  UNAVAILABLE: ["REPOSITORY_UNAVAILABLE", "IDENTITY_MISMATCH", "FETCH_PERMISSION_DENIED", "REPORT_PERMISSION_DENIED"]
} as const;
type Health = keyof typeof reasons;
type Scope = { tenantId: string };
export type RepositoryBinding = {
  apiVersion: "devops.matrix.xiak.com/v1"; kind: "RepositoryBinding"; projectId: string;
  metadata: { scope: Scope; id: string; name: string; resourceVersion: number; createdAt: string; updatedAt: string };
  spec: RepositoryBindingSpec;
  contentDigest: string;
  status: { health: Health; reason: (typeof reasons)[Health][number]; observedAt: string };
};
export type RepositoryCandidates = {
  scope: Scope; projectId: string; sourceConnectionId: string; sourceConnectionVersion: number;
  observedAt: string; page: number; hasMore: boolean; items: RepositoryBindingSpec[];
};
type Page<T> = { scope: Scope; projectId: string; items: T[]; nextAfter?: string };

const name = new RegExp("^" + namePattern + "$");
const segment = /^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,126}[A-Za-z0-9])?$/;
const id = (value: string) => typeof value === "string" && pipelineID.test(value);
function reject(): never { throw new Error("INVALID_REPOSITORY_BINDING"); }

function stamp(value: string) {
  if (!isUTCInstant(value) || value.length > 27) reject();
  // Compare the complete UTC microsecond value, including omitted trailing zeroes.
  return value.slice(0, 19) + value.slice(20, -1).padEnd(6, "0");
}

function validSpec(spec: RepositoryBindingSpec) {
  const branch = spec?.trustedDefaultBranch;
  const path = spec?.repositoryPath;
  return id(spec?.sourceConnectionId) && id(spec.externalRepositoryId) && typeof path === "string" &&
    !path.includes("..") && path.split("/").length === 2 && path.split("/").every(part => segment.test(part)) &&
    typeof branch === "string" && /^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$/.test(branch) &&
    !branch.includes("..") && !branch.endsWith(".") &&
    branch.split("/").every(part => part && !part.startsWith(".") && !part.endsWith(".lock"));
}

function sameSpec(a: RepositoryBindingSpec, b: RepositoryBindingSpec) {
  return a.sourceConnectionId === b.sourceConnectionId && a.externalRepositoryId === b.externalRepositoryId &&
    a.repositoryPath === b.repositoryPath && a.trustedDefaultBranch === b.trustedDefaultBranch;
}

function matches(page: RepositoryCandidates, tenant: string, project: string, source: string, number: number) {
  return page?.scope?.tenantId === tenant && page.projectId === project && page.sourceConnectionId === source &&
    page.page === number && Number.isSafeInteger(page.sourceConnectionVersion) && page.sourceConnectionVersion > 0 &&
    typeof page.hasMore === "boolean" && !(page.hasMore && number >= 10000) && !!stamp(page.observedAt) &&
    Array.isArray(page.items) && page.items.length <= 8 && page.items.every((item, index) =>
      validSpec(item) && item.sourceConnectionId === source &&
      page.items.findIndex(other => other.externalRepositoryId === item.externalRepositoryId ||
        other.repositoryPath === item.repositoryPath) === index);
}

function validBinding(item: RepositoryBinding, tenant: string, project: string) {
  const meta = item?.metadata;
  const spec = item?.spec;
  const status = item?.status;
  return item?.apiVersion === "devops.matrix.xiak.com/v1" && item.kind === "RepositoryBinding" &&
    item.projectId === project && meta?.scope?.tenantId === tenant && id(meta.id) &&
    typeof meta.name === "string" && name.test(meta.name) && Number.isSafeInteger(meta.resourceVersion) && meta.resourceVersion > 0 &&
    typeof item.contentDigest === "string" && /^sha256:[0-9a-f]{64}$/.test(item.contentDigest) &&
    validSpec(spec) &&
    typeof status?.health === "string" && Object.hasOwn(reasons, status.health) &&
    reasons[status.health].some(reason => reason === status.reason) &&
    stamp(meta.createdAt) <= stamp(status.observedAt) && stamp(status.observedAt) <= stamp(meta.updatedAt);
}

function sameBinding(a: RepositoryBinding, b: RepositoryBinding) {
  return a.metadata.id === b.metadata.id && a.metadata.resourceVersion === b.metadata.resourceVersion &&
    a.metadata.name === b.metadata.name && a.metadata.createdAt === b.metadata.createdAt &&
    a.metadata.updatedAt === b.metadata.updatedAt && a.contentDigest === b.contentDigest &&
    sameSpec(a.spec, b.spec) &&
    a.status.health === b.status.health && a.status.reason === b.status.reason && a.status.observedAt === b.status.observedAt;
}

export function repositoryBindingsClient(routes: DeliveryRoutes, tenant: string, project: string, credential: string) {
  const headers = { Authorization: "Bearer " + credential };
  async function directory<T>(kind: "repository-bindings" | "source-connections", after: string | undefined,
    signal: AbortSignal, verifiedId: (item: T) => string) {
    if (!tenant || !credential || !id(project) || (after !== undefined && !id(after))) reject();
    const path = routes.devops + "projects/" + encodeURIComponent(project) + "/" + kind;
    const { body, status } = await requestJSONResponse<Page<T>>(path + (after ? "?after=" + encodeURIComponent(after) : ""),
      { method: "GET", headers, signal });
    if (status !== 200 || body?.scope?.tenantId !== tenant || body.projectId !== project ||
        !Array.isArray(body.items) || body.items.length > 24) reject();
    let previous = after ?? "";
    for (const item of body.items) {
      const current = verifiedId(item);
      if (current <= previous) reject();
      previous = current;
    }
    if (body.nextAfter !== undefined && (!body.items.length || body.nextAfter !== previous)) reject();
    return body;
  }
  return {
    list(after: string | undefined, signal: AbortSignal) {
      return directory<RepositoryBinding>("repository-bindings", after, signal, item =>
        validBinding(item, tenant, project) ? item.metadata.id : reject());
    },
    sources(after: string | undefined, signal: AbortSignal) {
      return directory<ResourceChoice>("source-connections", after, signal, item => {
        if (!id(item?.id) || typeof item.name !== "string" || !name.test(item.name) || Object.keys(item).length !== 2) reject();
        return item.id;
      });
    },
    async discover(source: string, number: number, signal: AbortSignal) {
      if (!credential || !tenant || !id(project) || !id(source) || !Number.isSafeInteger(number) || number < 1 || number > 10000) reject();
      const path = routes.devops + "projects/" + encodeURIComponent(project) + "/source-connections/" +
        encodeURIComponent(source) + "/repositories?page=" + number;
      const { body, status } = await requestJSONResponse<RepositoryCandidates>(path, { method: "GET", headers, signal });
      if (status !== 200 || !matches(body, tenant, project, source, number)) reject();
      return body;
    },
    async add(page: RepositoryCandidates, spec: RepositoryBindingSpec, binding: string, key: string, signal: AbortSignal) {
      if (!credential || !tenant || !id(project) || !key || !name.test(binding) || !validSpec(spec) ||
          !matches(page, tenant, project, spec.sourceConnectionId, page.page) ||
          !page.items.some(item => sameSpec(item, spec))) reject();
      const { sourceConnectionId, externalRepositoryId, repositoryPath, trustedDefaultBranch } = spec;
      const { body, status } = await requestJSONResponse<RepositoryBinding>(routes.devops + "repository-bindings", {
        method: "POST", signal, headers: { ...headers, "Idempotency-Key": key, "Content-Type": "application/json" },
        body: JSON.stringify({ projectId: project, id: binding, name: binding, sourceConnectionVersion: page.sourceConnectionVersion,
          spec: { sourceConnectionId, externalRepositoryId, repositoryPath, trustedDefaultBranch } })
      });
      if (status !== 201 || !validBinding(body, tenant, project) || body.metadata.id !== binding ||
          body.metadata.name !== binding || !sameSpec(body.spec, spec)) reject();
    },
    async recheck(item: RepositoryBinding, key: string, signal: AbortSignal) {
      if (!tenant || !credential || !id(project) || !key || !validBinding(item, tenant, project)) reject();
      const path = routes.devops + "repository-bindings/" + encodeURIComponent(item.metadata.id) + "/recheck";
      const { body, status } = await requestJSONResponse<RepositoryBinding>(path, {
        method: "POST", signal, headers: { ...headers, "If-Match": '"' + item.metadata.resourceVersion + '"', "Idempotency-Key": key }
      });
      // Acceptance echoes the submitted revision. Only a later list read can supply a new observation.
      if (status !== 202 || !validBinding(body, tenant, project) || !sameBinding(body, item)) {
        throw new HttpProblem(409, "REPOSITORY_BINDING_CHANGED");
      }
    }
  };
}
