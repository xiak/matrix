import { HttpProblem, requestJSONResponse } from "@/infrastructure/http/jsonRequest";
import { pipelineID, type DeliveryRoutes } from "./delivery";
import { namePattern, sameBindingSpec, validBindingSpec, validRepositoryPath, type RepositoryBindingSpec, type ResourceChoice } from "./provisioning";
import { isUTCInstant } from "./releaseImpact";

const reasons = {
  PENDING: ["CONFIGURATION_CHANGED", "CONNECTION_NOT_READY"],
  READY: ["OBSERVED"],
  UNAVAILABLE: ["REPOSITORY_UNAVAILABLE", "IDENTITY_MISMATCH", "FETCH_PERMISSION_DENIED", "REPORT_PERMISSION_DENIED"]
} as const;
type Health = keyof typeof reasons;
type Scope = { tenantId: string };
export type RepositorySource = ResourceChoice & { provider: "GITLAB" | "GIT"; personal?: true };
type RepositoryConnection = { id: string; source?: RepositorySource; repositories: number; ready: number; unavailable: number };
type RepositoryAddress = { endpointOrigin: string; repositoryPath: string; provider: RepositorySource["provider"] };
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
export type GitLabAccess = "TEAM" | "PERSONAL" | "PAUSED";
type GitLabSettings = { fetchCredentialRef: string; gitLabAccess?: Exclude<GitLabAccess, "TEAM">; gitLabOAuthRef?: string };
export type GitLabSource = GitLabSettings & { connectionId: string; endpointOrigin: string };
export type GitLabAction = { action: "STATUS" | "AUTHORIZE" | "DISCONNECT" } | { action: "EXCHANGE"; state: string; code: string };
export type GitLabAccount = { status: "UNLINKED" | "REVOKE_UNCONFIRMED" } |
  { status: "LINKED"; userId: string; username: string; expiresAt: number } |
  { status: "AUTHORIZE"; clientId: string; redirectUri: string; state: string; challenge: string };
export type ConnectionReceipt = {
  apiVersion: string; kind: string; metadata: RepositoryBinding["metadata"];
  spec: GitLabSettings & { adapterId: string; endpointOrigin: string };
  status: { health: string; reason: string; observedAt: string };
};
export type GitLabWeb = { repositoryBindingId: string; bindingDigest: string; repositoryPath: string; origin: string; intranetHTTP?: true };
type DirectoryAccess = { discover: boolean; address: boolean; recheck: string[] };
type Page<T> = { sourceConnectionId?: string; access?: DirectoryAccess; gitLab?: GitLabWeb[]; scope: Scope; projectId: string; items: T[]; nextAfter?: string };

const name = new RegExp("^" + namePattern + "$");
const id = (value: string) => typeof value === "string" && pipelineID.test(value);
function reject(): never { throw new Error("INVALID_REPOSITORY_BINDING"); }

export function validGitLabOrigin(value: string) {
  if (value.length > 512 || !/^https:\/\/[a-z0-9.-]+(?::[1-9]\d{0,4})?$/.test(value)) return false;
  try {
    const { hostname, host } = new URL(value);
    return ("https://" + host === value || "https://" + host + ":443" === value) &&
      hostname !== "localhost" && !hostname.endsWith(".localhost") && hostname.length <= 253 &&
      hostname.split(".").every(part => name.test(part));
  } catch { return false; }
}

// Only construct provider-owned routes. Task text, webhook URLs, credential
// references and transport endpoints are never used for browser navigation.
export type GitLabTarget = { kind: "repository" } | { kind: "mr"; iid: number } |
  { kind: "commit"; sha: string } | { kind: "branch"; ref: string };

export function gitLabURL(site: GitLabWeb | undefined, binding: string, target: GitLabTarget) {
  if (!site || !id(binding) || site.repositoryBindingId !== binding || !validRepositoryPath(site.repositoryPath) ||
    typeof site.bindingDigest !== "string" || !/^sha256:[0-9a-f]{64}$/.test(site.bindingDigest) ||
    typeof site.origin !== "string") return;
  const http = site.intranetHTTP === true;
  if (site.intranetHTTP !== undefined && !http || http && (!site.origin.startsWith("http://") ||
      typeof window === "undefined" || window.location.protocol !== "http:")) return;
  if (!validGitLabOrigin(http ? "https://" + site.origin.slice(7) : site.origin)) return;
  const base = site.origin + "/" + site.repositoryPath;
  switch (target.kind) {
    case "repository": return base;
    case "mr": return Number.isSafeInteger(target.iid) && target.iid > 0 ? base + "/-/merge_requests/" + target.iid : undefined;
    case "commit": return /^[0-9a-f]{40}$/.test(target.sha) ? base + "/-/commit/" + target.sha : undefined;
    case "branch": return /^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$/.test(target.ref) && !target.ref.includes("..") &&
      target.ref.split("/").every(part => part && !part.startsWith(".") && !part.endsWith(".lock"))
      ? base + "/-/tree/" + target.ref : undefined;
  }
}

// Treat a pasted URL as an identifier only. Never resolve its host or send it
// to a service. Compare against links this project can already display.
export function gitLabMR(value: string) {
  const text = value.trim();
  if (text.length > 820) return;
  const match = /^(https?:\/\/[^/?#\\]+)\/([^?#\\]+)\/-\/merge_requests\/([1-9]\d{0,15})\/?$/i.exec(text);
  if (!match?.[1] || !match[2] || !match[3] || !validRepositoryPath(match[2])) return;
  const origin = match[1].toLowerCase();
  const iid = Number(match[3]);
  if (!validGitLabOrigin(origin.replace(/^http:/, "https:")) || !Number.isSafeInteger(iid)) return;
  return { iid, href: origin + text.slice(match[1].length).replace(/\/$/, "") };
}

export async function matchGitLabMR(client: Pick<ReturnType<typeof repositoryBindingsClient>, "list">,
  mr: NonNullable<ReturnType<typeof gitLabMR>>, scope: string | undefined, signal: AbortSignal) {
  let after: string | undefined;
  let match: GitLabWeb | undefined;
  do {
    const page = await client.list(after, signal);
    signal.throwIfAborted();
    for (const site of page.gitLab ?? []) {
      const binding = site.repositoryBindingId;
      if (scope && scope !== binding || gitLabURL(site, binding, { kind: "mr", iid: mr.iid }) !== mr.href) continue;
      if (match) return "ambiguous";
      match = site;
    }
    if (scope && page.items.some(item => item.metadata.id === scope)) break;
    after = page.nextAfter;
  } while (after);
  return match ?? "unmatched";
}

// Split the original text before URL normalization can silently remove a
// path component. Never forward userinfo, query strings or fragments.
export function repositoryAddress(value: string, provider: RepositorySource["provider"]): RepositoryAddress | undefined {
  const parts = /^(https:\/\/[^/?#\\]+)\/([^?#\\]+)$/i.exec(value.trim());
  if (!parts?.[1] || !parts[2]) return;
  const origin = parts[1].toLowerCase();
  if (!validGitLabOrigin(origin)) return;
  const endpointOrigin = origin.replace(/:443$/, "");
  const repositoryPath = parts[2].replace(/\/$/, "").replace(/\.git$/, "");
  if (!validRepositoryPath(repositoryPath) ||
    provider === "GIT" && repositoryPath.split("/").length !== 2) return;
  return { endpointOrigin, repositoryPath, provider };
}

export function validGitLabRef(ref: string) {
  return id(ref) && !/^glpat-/i.test(ref);
}

function stamp(value: string) {
  if (!isUTCInstant(value) || value.length > 27) reject();
  // Compare the complete UTC microsecond value, including omitted trailing zeroes.
  return value.slice(0, 19) + value.slice(20, -1).padEnd(6, "0");
}

function matches(page: RepositoryCandidates, tenant: string, project: string, source: string, number: number) {
  return page?.scope?.tenantId === tenant && page.projectId === project && page.sourceConnectionId === source &&
    page.page === number && Number.isSafeInteger(page.sourceConnectionVersion) && page.sourceConnectionVersion > 0 &&
    typeof page.hasMore === "boolean" && !(page.hasMore && number >= 10000) && !!stamp(page.observedAt) &&
    Array.isArray(page.items) && page.items.length <= 8 && page.items.every((item, index) =>
      validBindingSpec(item) && item.sourceConnectionId === source &&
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
    validBindingSpec(spec) &&
    typeof status?.health === "string" && Object.hasOwn(reasons, status.health) &&
    reasons[status.health].some(reason => reason === status.reason) &&
    stamp(meta.createdAt) <= stamp(status.observedAt) && stamp(status.observedAt) <= stamp(meta.updatedAt);
}

function sameBinding(a: RepositoryBinding, b: RepositoryBinding) {
  return a.metadata.id === b.metadata.id && a.metadata.resourceVersion === b.metadata.resourceVersion &&
    a.metadata.name === b.metadata.name && a.metadata.createdAt === b.metadata.createdAt &&
    a.metadata.updatedAt === b.metadata.updatedAt && a.contentDigest === b.contentDigest &&
    sameBindingSpec(a.spec, b.spec) &&
    a.status.health === b.status.health && a.status.reason === b.status.reason && a.status.observedAt === b.status.observedAt;
}

const sourceReasons: Record<string, string[]> = {
  PENDING: ["CONFIGURATION_CHANGED"], READY: ["OBSERVED"],
  UNAVAILABLE: ["SECRET_UNAVAILABLE", "PROVIDER_UNAVAILABLE", "PROVIDER_UNSUPPORTED", "CREDENTIAL_REJECTED"]
};

function validSettings(s: GitLabSettings) {
  return validGitLabRef(s.fetchCredentialRef) &&
    (s.gitLabAccess === undefined || s.gitLabAccess === "PERSONAL" || s.gitLabAccess === "PAUSED") &&
    (s.gitLabOAuthRef === undefined ? s.gitLabAccess !== "PERSONAL" :
      validGitLabRef(s.gitLabOAuthRef) && s.fetchCredentialRef !== s.gitLabOAuthRef);
}

function verifiedSource(body: ConnectionReceipt, tenant: string, source: string) {
  const m = body?.metadata, s = body?.spec, health = body?.status;
  if (body?.apiVersion !== "devops.matrix.xiak.com/v1" || body.kind !== "SourceConnection" ||
    m?.scope?.tenantId !== tenant || m.id !== source || !name.test(m.name) || typeof m.name !== "string" ||
    !Number.isSafeInteger(m.resourceVersion) || m.resourceVersion < 1 ||
    s?.adapterId !== "source-adapter-gitlab-v1" || !validGitLabOrigin(s.endpointOrigin) || !validSettings(s) ||
    Object.keys(s).some(k => !["adapterId", "endpointOrigin", "fetchCredentialRef", "gitLabAccess", "gitLabOAuthRef"].includes(k)) ||
    !Object.hasOwn(sourceReasons, health?.health) || !sourceReasons[health.health]?.includes(health.reason) ||
    stamp(m.createdAt) > stamp(health.observedAt) || stamp(health.observedAt) > stamp(m.updatedAt)) reject();
  return body;
}

function sameSourceSpec(a: ConnectionReceipt["spec"], b: ConnectionReceipt["spec"]) {
  return a.endpointOrigin === b.endpointOrigin && a.adapterId === b.adapterId && a.fetchCredentialRef === b.fetchCredentialRef &&
    a.gitLabAccess === b.gitLabAccess && a.gitLabOAuthRef === b.gitLabOAuthRef;
}

function checkedAccount(account: GitLabAccount, action: GitLabAction["action"]) {
  switch (account?.status) {
    case "UNLINKED":
    case "REVOKE_UNCONFIRMED":
      if ((action === "DISCONNECT" || (action === "STATUS" && account.status === "UNLINKED")) &&
        Object.keys(account).length === 1) return account;
      break;
    case "LINKED":
      if ((action === "STATUS" || action === "EXCHANGE") && Object.keys(account).length === 4 &&
        typeof account.userId === "string" && /^[1-9]\d{0,18}$/.test(account.userId) &&
        typeof account.username === "string" && /^[\w.-]{1,255}$/.test(account.username) &&
        Number.isSafeInteger(account.expiresAt) && account.expiresAt > 0 && account.expiresAt <= 253402300799) return account;
      break;
    case "AUTHORIZE":
      if (action === "AUTHORIZE" && Object.keys(account).length === 5 && location.protocol === "https:" &&
        account.redirectUri === location.origin + "/console/gitlab-return/" &&
        typeof account.clientId === "string" && /^[\w-]{20,256}$/.test(account.clientId) &&
        typeof account.state === "string" && /^[a-f0-9]{64}$/.test(account.state) &&
        typeof account.challenge === "string" && /^[\w-]{43}$/.test(account.challenge)) return account;
  }
  return reject();
}

function sourceLabel(item: RepositorySource) {
  if (!id(item?.id) || typeof item.name !== "string" || !name.test(item.name) ||
      (item.provider !== "GIT" && item.provider !== "GITLAB") ||
      (item.personal !== undefined && (item.personal !== true || item.provider !== "GITLAB")) ||
      Object.keys(item).length !== (item.personal ? 4 : 3)) reject();
  return item.id;
}

export function repositoryBindingsClient(routes: DeliveryRoutes, tenant: string, project: string, credential: string) {
  const headers = { Authorization: "Bearer " + credential };
  function sourcePath(source: string) {
    if (!credential || !tenant || !id(project) || !id(source)) reject();
    return routes.devops + "source-connections/" + encodeURIComponent(source);
  }
  async function gitLabConnection(source: string, signal: AbortSignal) {
    const { status, body } = await requestJSONResponse<ConnectionReceipt>(sourcePath(source), { method: "GET", signal, headers });
    if (status !== 200) reject();
    return verifiedSource(body, tenant, source);
  }
  async function directory<T>(kind: "repository-bindings" | "source-connections" | "repository-connections", after: string | undefined,
    signal: AbortSignal, verifiedId: (item: T) => string, { origin, sourceId }: { origin?: string; sourceId?: string } = {}) {
    if (!tenant || !credential || !id(project) || (after !== undefined && !id(after))) reject();
    const path = routes.devops + "projects/" + encodeURIComponent(project) + "/" + kind;
    const params = new URLSearchParams();
    if (after) params.set("after", after);
    if (origin !== undefined) {
      if (kind !== "source-connections" || !validGitLabOrigin(origin)) reject();
      params.set("origin", origin);
    }
    if (sourceId !== undefined) {
      if (kind !== "repository-bindings" || !id(sourceId)) reject();
      params.set("sourceConnectionId", sourceId);
    }
    const { body, status } = await requestJSONResponse<Page<T>>(path + (params.size ? "?" + params : ""), { method: "GET", headers, signal });
    if (status !== 200 || body?.scope?.tenantId !== tenant || body.projectId !== project ||
        body.sourceConnectionId !== sourceId || !Array.isArray(body.items) || body.items.length > 24) reject();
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
    async list(after: string | undefined, signal: AbortSignal, sourceId?: string) {
      const page = await directory<RepositoryBinding>("repository-bindings", after, signal, item =>
        validBinding(item, tenant, project) && (!sourceId || item.spec.sourceConnectionId === sourceId)
          ? item.metadata.id : reject(), { sourceId });
      const access = page.access;
      if (!access || typeof access.discover !== "boolean" || typeof access.address !== "boolean" ||
        access.address && !access.discover || !Array.isArray(access.recheck) || access.recheck.length > page.items.length ||
        new Set(access.recheck).size !== access.recheck.length ||
        access.recheck.some(id => !page.items.some(b => b.metadata.id === id))) delete page.access;
      if (page.gitLab !== undefined && (!Array.isArray(page.gitLab) || page.gitLab.length > page.items.length ||
        new Set(page.gitLab.map(s => s?.repositoryBindingId)).size !== page.gitLab.length ||
        page.gitLab.some(site => !page.items.some(b => b.status.health === "READY" && site?.repositoryBindingId === b.metadata.id &&
          site.bindingDigest === b.contentDigest && site.repositoryPath === b.spec.repositoryPath)))) delete page.gitLab;
      return page;
    },
    sources(after: string | undefined, signal: AbortSignal, origin?: string) {
      return directory<RepositorySource>("source-connections", after, signal, sourceLabel, { origin });
    },
    connections(after: string | undefined, signal: AbortSignal) {
      return directory<RepositoryConnection>("repository-connections", after, signal, item => {
        if (!id(item?.id) || ![item.repositories, item.ready, item.unavailable].every(n => Number.isSafeInteger(n) && n >= 0) ||
            item.ready + item.unavailable > item.repositories || Object.keys(item).length !== (item.source ? 5 : 4) ||
            (item.source === undefined ? !item.repositories : sourceLabel(item.source) !== item.id)) reject();
        return item.id;
      });
    },
    gitLabConnection,
    async creationAccess(source: string, signal: AbortSignal) {
      if (!tenant || !credential || !id(project) || !name.test(source)) reject();
      const path = routes.devops + "projects/" + encodeURIComponent(project) + "/source-connections/" +
        encodeURIComponent(source) + "/creation-access";
      const { status, body } = await requestJSONResponse<{
        scope: Scope; projectId: string; sourceConnectionId: string; canCreate: boolean;
      }>(path, { method: "GET", headers, signal });
      if (status !== 200 || body?.scope?.tenantId !== tenant || body.projectId !== project ||
        body.sourceConnectionId !== source || body.canCreate !== true) reject();
      return source;
    },
    async configureGitLab(current: ConnectionReceipt, replace: GitLabSettings | undefined, key: string, signal: AbortSignal) {
      const source = current.metadata.id;
      verifiedSource(current, tenant, source);
      const original = current.spec;
      const spec = replace ? { adapterId: original.adapterId, endpointOrigin: original.endpointOrigin, ...replace } : original;
      if (!key || !validSettings(spec) || original.gitLabOAuthRef && original.gitLabOAuthRef !== spec.gitLabOAuthRef ||
        replace && sameSourceSpec(spec, original) || spec.endpointOrigin !== original.endpointOrigin || spec.adapterId !== original.adapterId) reject();
      const version = current.metadata.resourceVersion;
      const { status, body } = await requestJSONResponse<ConnectionReceipt>(sourcePath(source) + (replace ? "" : "/recheck"), {
        method: replace ? "PUT" : "POST", signal,
        headers: { ...headers, "If-Match": '"' + version + '"', "Idempotency-Key": key,
          ...(replace ? { "Content-Type": "application/json" } : {}) },
        body: replace ? JSON.stringify({ spec }) : undefined
      });
      verifiedSource(body, tenant, source);
      if (status !== (replace ? 200 : 202) || !sameSourceSpec(body.spec, spec) ||
        body.metadata.resourceVersion !== version + (replace ? 1 : 0) || body.metadata.name !== current.metadata.name ||
        body.metadata.createdAt !== current.metadata.createdAt || replace && body.status.health !== "PENDING") reject();
      const next = await gitLabConnection(source, signal);
      if (next.metadata.resourceVersion < body.metadata.resourceVersion || !sameSourceSpec(next.spec, spec) ||
        next.metadata.name !== current.metadata.name || next.metadata.createdAt !== current.metadata.createdAt) reject();
      return next;
    },
    async gitLabAccount(connection: ConnectionReceipt | { id: string; endpointOrigin: string }, command: GitLabAction, signal: AbortSignal) {
      // Address-based onboarding never needs to fetch connection settings.
      const direct = "endpointOrigin" in connection;
      const source = direct ? connection.id : connection.metadata.id;
      const origin = direct ? connection.endpointOrigin : connection.spec.endpointOrigin;
      if (!tenant || !credential || !id(project) || !id(source) || !validGitLabOrigin(origin)) reject();
      if (direct) {
        if (command.action === "DISCONNECT") reject();
      } else {
        verifiedSource(connection, tenant, source);
        if (!connection.spec.gitLabOAuthRef || command.action !== "DISCONNECT" && connection.spec.gitLabAccess !== "PERSONAL") reject();
      }
      const path = routes.devops + "projects/" + encodeURIComponent(project) + "/source-connections/" +
        encodeURIComponent(source) + "/gitlab-account";
      const { status, body } = await requestJSONResponse<{ scope: Scope; projectId: string; sourceConnectionId: string;
        endpointOrigin: string; account: GitLabAccount }>(path, {
        method: "POST", signal, headers: { ...headers, "Content-Type": "application/json" }, body: JSON.stringify(command)
      });
      if (status !== 200 || body?.scope?.tenantId !== tenant || body.projectId !== project ||
        body.sourceConnectionId !== source || !validGitLabOrigin(body.endpointOrigin) ||
        body.endpointOrigin.replace(/:443$/, "") !== origin.replace(/:443$/, "") || Object.keys(body).length !== 5) reject();
      return checkedAccount(body.account, command.action);
    },
    async connectGitLab({ connectionId, endpointOrigin, fetchCredentialRef, gitLabAccess, gitLabOAuthRef }: GitLabSource, key: string, signal: AbortSignal) {
      if (!tenant || !credential || !id(project) || !key || !name.test(connectionId) || !validGitLabOrigin(endpointOrigin) ||
          !validSettings({ fetchCredentialRef, gitLabAccess, gitLabOAuthRef })) reject();
      const spec = { adapterId: "source-adapter-gitlab-v1", endpointOrigin, fetchCredentialRef, gitLabAccess, gitLabOAuthRef };
      const { body, status } = await requestJSONResponse<ConnectionReceipt>(routes.devops + "source-connections", {
        method: "POST", signal, headers: { ...headers, "Idempotency-Key": key, "Content-Type": "application/json" },
        body: JSON.stringify({ id: connectionId, name: connectionId, spec })
      });
      verifiedSource(body, tenant, connectionId);
      const meta = body?.metadata;
      if (status !== 201 || body?.apiVersion !== "devops.matrix.xiak.com/v1" || body.kind !== "SourceConnection" ||
          meta?.scope?.tenantId !== tenant || meta.id !== connectionId || meta.name !== connectionId || meta.resourceVersion !== 1 ||
          !sameSourceSpec(body.spec, spec) ||
          body.status?.health !== "PENDING" || body.status.reason !== "CONFIGURATION_CHANGED" ||
          stamp(meta.createdAt) !== stamp(meta.updatedAt) || stamp(meta.createdAt) !== stamp(body.status.observedAt)) reject();
    },
    async resolve(source: string, address: RepositoryAddress, signal: AbortSignal) {
      if (!credential || !tenant || !id(project) || !id(source) || !validGitLabOrigin(address.endpointOrigin) ||
        !validRepositoryPath(address.repositoryPath)) reject();
      const path = routes.devops + "projects/" + encodeURIComponent(project) + "/source-connections/" +
        encodeURIComponent(source) + "/repositories";
      const { body, status } = await requestJSONResponse<RepositoryCandidates>(path, {
        method: "POST", headers: { ...headers, "Content-Type": "application/json" }, signal, body: JSON.stringify(address)
      });
      if (status !== 200 || !matches(body, tenant, project, source, 1) || body.hasMore ||
        body.items.length !== 1 || body.items[0]?.repositoryPath !== address.repositoryPath) reject();
      return { page: body, spec: body.items[0] };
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
      if (!credential || !tenant || !id(project) || !key || !name.test(binding) || !validBindingSpec(spec) ||
          !matches(page, tenant, project, spec.sourceConnectionId, page.page) ||
          !page.items.some(item => sameBindingSpec(item, spec))) reject();
      const { sourceConnectionId, externalRepositoryId, repositoryPath, trustedDefaultBranch } = spec;
      const { body, status } = await requestJSONResponse<RepositoryBinding>(routes.devops + "repository-bindings", {
        method: "POST", signal, headers: { ...headers, "Idempotency-Key": key, "Content-Type": "application/json" },
        body: JSON.stringify({ projectId: project, id: binding, name: binding, sourceConnectionVersion: page.sourceConnectionVersion,
          spec: { sourceConnectionId, externalRepositoryId, repositoryPath, trustedDefaultBranch } })
      });
      if (status !== 201 || !validBinding(body, tenant, project) || body.metadata.id !== binding ||
          body.metadata.name !== binding || !sameBindingSpec(body.spec, spec)) reject();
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
