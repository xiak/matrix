import { HttpProblem, requestJSON, requestJSONResponse, requestToken } from "@/infrastructure/http/jsonRequest";
import { type DeliveryRoutes, deliveryClient, pipelineID, type Timeline, checkSlot, type BuildCommand, type SlotStatus } from "./delivery";
import { isUTCInstant } from "./releaseImpact";

export type Location = { applicationId: string; deploymentId: string; component: string; generation: number; resourceVersion: number };
export type RepositoryBindingSpec = {
  sourceConnectionId: string; externalRepositoryId: string; repositoryPath: string; trustedDefaultBranch: string;
};
export type Slot = {
  digest: string; online: boolean; lastSeen: string; assignment?: { pipelineId: string; command: BuildCommand };
  profile: {
    id: string; scope: { tenantId: string }; registryPin: string; repository: string;
    source: { adapterId: string; endpointOrigin: string; webhookSecretRef: string; fetchCredentialRef: string; reportCredentialRef: string };
    binding: RepositoryBindingSpec;
    target?: Location;
  };
};
export type ResourceChoice = { id: string; name: string; projectId?: string };
export const projectNamePattern = /^[\p{L}\p{N}](?:[\p{L}\p{M}\p{N} ._-]{0,61}[\p{L}\p{M}\p{N}])?$/u;
type ProjectRecord = { apiVersion: string; kind: string; metadata: Resource["metadata"] & { name: string } };
export type WorkReview = { title?: string; version: number; digest: string; expiresAt: string };
export type WorkChange = {
  startedAt: string; latestRunId?: string;
  pipelineId: string; changeNumber: number; runId: string; checkState: "FAILED" | "SUCCEEDED"; updatedAt: string;
};
const releaseStates = ["WAITING_APPROVAL", "APPROVED", "BLOCKED", "RELEASING", "FAILED", "SUCCEEDED", "REJECTED", "CANCELLED", "EXPIRED"] as const;
type WorkRelease = { title?: string; version: number; state: typeof releaseStates[number] };
const taskStates = ["TODO", "BRANCH_PENDING", "DEVELOPING", "MR_PENDING", "IN_REVIEW", "VERIFY", "AVAILABLE", "RETURNED"] as const;
export type WorkTarget = {
  id: string; state: typeof taskStates[number]; mergeRequest?: number; testVersion?: number;
  workflowState?: "PENDING" | "RUNNING" | "SUCCEEDED" | "FAILED"; instanceId?: string; nodeId?: string;
};
export type WorkTask = WorkTarget & { title: string; updatedAt: string };

export function validWorkTarget(item: WorkTarget) {
  if (!item || typeof item.id !== "string" || !/^task-[a-f0-9]{32}$/.test(item.id) || !taskStates.includes(item.state)) return false;
  const { state, mergeRequest, testVersion, workflowState: flow, instanceId: instance, nodeId: node } = item;
  if (state === "IN_REVIEW") {
    if (!valid(mergeRequest ?? 0) || testVersion !== undefined) return false;
    if (flow === "PENDING") return instance === undefined && node === undefined;
    if (typeof instance !== "string" || !/^instance-[a-f0-9]{64}$/.test(instance)) return false;
    if (flow === "SUCCEEDED") return node === undefined;
    return (flow === "RUNNING" || flow === "FAILED") && (node === undefined ? flow === "RUNNING" : id(node));
  }
  if (flow !== undefined || instance !== undefined || node !== undefined) return false;
  if (state === "AVAILABLE") return valid(mergeRequest ?? 0) && testVersion === undefined;
  if (state === "VERIFY" || state === "RETURNED") return valid(mergeRequest ?? 0) &&
    testVersion !== undefined && valid(testVersion) && testVersion < 64 && (testVersion % 2 === 1) === (state === "VERIFY");
  return mergeRequest === undefined && testVersion === undefined;
}

type PersonalWork = { projectId: string; tasks?: WorkTask[]; review?: WorkReview; replays: WorkChange[]; release?: WorkRelease };
type WorkPage = {
  scope: { tenantId: string }; subjectId: string; observedAt: string; items: PersonalWork[]; nextAfter?: string;
};

// Preserve sub-millisecond precision and the ledger's run ID tie-breaker.
function workInstant(value: string) {
  if (!isUTCInstant(value) || value.length > 30) conflict();
  return value.slice(0, 19) + value.slice(20, -1).padEnd(9, "0");
}

export function replayOrder(row: WorkChange) {
  return workInstant(row.startedAt) + row.runId;
}

// Project names come from the authorized directory, personal items only from the
// current session's index. Never expose a partial index if a later page fails.
export async function personalWork(routes: DeliveryRoutes, tenant: string, credential: string, principal: string,
  projects: ResourceChoice[], signal: AbortSignal) {
  const directory = new Map(projects.map(p => [p.id, p]));
  const entries: { project: ResourceChoice; summary: PersonalWork }[] = [];
  const runs = new Set<string>();
  const title = (v?: string) => v === undefined || typeof v === "string" && v.trim() && v.length <= 240;
  let after = "";
  for (;;) {
    const { status, body } = await requestJSONResponse<WorkPage>(routes.devops + "my-work" +
      (after ? "?after=" + encodeURIComponent(after) : ""), { headers: { Authorization: "Bearer " + credential }, signal });
    if (status !== 200 || !body || body.scope?.tenantId !== tenant || body.subjectId !== principal ||
        !isUTCInstant(body.observedAt) || !Array.isArray(body.items) || body.items.length > 8) conflict();
    for (const summary of body.items) {
      const project = directory.get(summary?.projectId);
      if (!project || project.id <= after || !Array.isArray(summary.replays) || summary.replays.length > 20) conflict();
      const { review, release } = summary;
      if (review !== undefined && (!review || !title(review.title) || !valid(review.version) ||
          typeof review.digest !== "string" || !digest.test(review.digest) || !isUTCInstant(review.expiresAt))) conflict();
      if (release !== undefined && (!release || review || !title(release.title) || !valid(release.version) ||
          !releaseStates.includes(release.state))) conflict();
      if (summary.tasks !== undefined) {
        const ids = new Set<string>();
        if (!Array.isArray(summary.tasks) || !summary.tasks.length || summary.tasks.length > 20) conflict();
        for (const item of summary.tasks) {
          if (!validWorkTarget(item) || ids.has(item.id) || !isUTCInstant(item.updatedAt) ||
              typeof item.title !== "string" || !item.title || item.title !== item.title.trim() ||
              /[\p{Cc}]/u.test(item.title) || [...item.title].length > 120) conflict();
          ids.add(item.id);
        }
      }
      if (!release && !review && !summary.replays.length && !summary.tasks) conflict();
      const latest = new Map<string, WorkChange>();
      let previous: string | undefined;
      for (const row of summary.replays) {
        if (!row || !id(row.pipelineId) || !valid(row.changeNumber) || workInstant(row.updatedAt) < workInstant(row.startedAt) ||
            typeof row.runId !== "string" || !/^pipeline-run-[a-f0-9]{48}$/.test(row.runId) || runs.has(row.runId) ||
            row.checkState !== "FAILED" && row.checkState !== "SUCCEEDED") conflict();
        const order = replayOrder(row);
        if (previous && previous <= order) conflict();
        previous = order;
        if (row.latestRunId === undefined) latest.set(row.runId, row);
        else {
          const target = latest.get(row.latestRunId);
          if (!target || target.pipelineId !== row.pipelineId || target.changeNumber !== row.changeNumber) conflict();
        }
        runs.add(row.runId);
      }
      entries.push({ project, summary });
      after = project.id;
    }
    if (body.nextAfter === undefined) return entries;
    if (body.items.length !== 8 || body.nextAfter !== after || entries.length >= directory.size) conflict();
  }
}
export const projectActions = {
  RequirementRead: "devops.requirement.read",
  RequirementEdit: "devops.requirement.edit",
  RequirementReview: "devops.requirement.review",
  RequirementAccept: "devops.requirement.accept",
  IntegrationTest: "devops.integration.test",
  ReleaseEdit: "devops.release.edit",
  ReleaseActivate: "devops.release.activate",
  ReleaseStart: "devops.release.start",
  ReleaseReview: "devops.release.review",
  ReleaseExecute: "devops.release.execute",
  ReleaseRollback: "devops.release.rollback",
  DistributionRead: "devops.distribution.read",
  RiskRead: "devops.risk.read",
  RiskHandle: "devops.risk.handle",
  RiskReview: "devops.risk.review",
} as const;
export type ProjectAction = typeof projectActions[keyof typeof projectActions];
type Workspace = { scope: { tenantId: string }; projectId: string; viewerId: string; actions: ProjectAction[] };

export async function projectWorkspace(routes: DeliveryRoutes, tenant: string, credential: string, principal: string | undefined,
  project: string, signal: AbortSignal) {
  if (!tenant || !credential || !principal || !pipelineID.test(project)) conflict();
  const { status, body } = await requestJSONResponse<Workspace>(routes.devops + "projects/" + project + "/workspace",
    { headers: { Authorization: "Bearer " + credential }, signal });
  const known = Object.values(projectActions);
  if (status !== 200 || body?.scope?.tenantId !== tenant || body.projectId !== project || body.viewerId !== principal ||
    !Array.isArray(body.actions) || body.actions.length > known.length || body.actions.some(a => !known.includes(a)) ||
    new Set(body.actions).size !== body.actions.length) conflict();
  return new Set(body.actions);
}

export type Directory = { projects: ResourceChoice[]; connections: ResourceChoice[]; pipelines: ResourceChoice[] };
type Page = { scope: { tenantId: string }; items: ResourceChoice[]; nextAfter?: string };

export type Setup = { project: string; binding: string; pipeline: string; entry: string; deploy: boolean };
export type Stage = "establish" | "registering" | "resources" | "observe" | "activate" | "hook";
type Resource = {
  metadata: { id: string; scope: { tenantId: string }; resourceVersion: number };
  projectId?: string; spec?: Record<string, string>; status?: { health: string };
  draft?: { spec: Record<string, string> }; activeRevision?: { contentDigest: string };
};
const digest = /^sha256:[0-9a-f]{64}$/;
const id = (value: string) => typeof value === "string" && pipelineID.test(value);
const valid = (n: number) => Number.isSafeInteger(n) && n > 0;
const segment = /^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,126}[A-Za-z0-9])?$/;
const managedOrigin = /^https:\/\/git-[23]\d{4}-[a-f0-9]{48}\.managed\.matrix\.invalid:13306$/;
export const namePattern = "[a-z0-9](?:[a-z0-9\\-]{0,61}[a-z0-9])?";
export const entryPattern = "\\.(/cmd/[a-zA-Z0-9][a-zA-Z0-9_\\-]{0,62})?";
function conflict(): never { throw new HttpProblem(409, "SETUP_CHANGED"); }

export function validRepositoryPath(path: string) {
  return typeof path === "string" && path.length <= 257 && !path.includes("..") &&
    path.includes("/") && path.split("/").every(part => segment.test(part));
}

export function validBindingSpec(spec: RepositoryBindingSpec) {
  const branch = spec?.trustedDefaultBranch;
  return id(spec?.sourceConnectionId) && id(spec.externalRepositoryId) && validRepositoryPath(spec.repositoryPath) &&
    typeof branch === "string" && /^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$/.test(branch) &&
    !branch.includes("..") && !branch.endsWith(".") &&
    branch.split("/").every(part => part && !part.startsWith(".") && !part.endsWith(".lock"));
}

export function sameBindingSpec(a: RepositoryBindingSpec, b: RepositoryBindingSpec) {
  return a.sourceConnectionId === b.sourceConnectionId && a.externalRepositoryId === b.externalRepositoryId &&
    a.repositoryPath === b.repositoryPath && a.trustedDefaultBranch === b.trustedDefaultBranch;
}

// Only managed executors use this wire contract. Project repository IDs remain opaque.
export function validManagedSource(source: Slot["profile"]["source"]) {
  if (source?.adapterId !== "source-adapter-gitea-v1" || typeof source.endpointOrigin !== "string" ||
      !managedOrigin.test(source.endpointOrigin) || Object.keys(source).length !== 5) return false;
  const refs = [source.webhookSecretRef, source.fetchCredentialRef, source.reportCredentialRef];
  return refs.every(id) && new Set(refs).size === refs.length;
}

export function validManagedBinding(spec: RepositoryBindingSpec, connection: string) {
  return validBindingSpec(spec) && spec.repositoryPath.split("/").length === 2 && spec.sourceConnectionId === connection &&
    /^[1-9][0-9]{0,17}$/.test(spec.externalRepositoryId) && Object.keys(spec).length === 4;
}

export function validExecutorSource(profile: Slot["profile"], tenant: string, connection: string) {
  return id(profile?.id) && profile.scope?.tenantId === tenant && validManagedSource(profile.source) &&
    validManagedBinding(profile.binding, connection);
}

export async function pause(signal: AbortSignal) {
  await new Promise<void>((resolve, reject) => {
    signal.throwIfAborted();
    const stop = () => { clearTimeout(timer); reject(signal.reason); };
    const timer = setTimeout(() => { signal.removeEventListener("abort", stop); resolve(); }, 1400);
    signal.addEventListener("abort", stop, { once: true });
  });
}

export function setupClient(tenant: string, credential: string, signal: AbortSignal, routes: DeliveryRoutes) {
  const api = routes.devops;
  const headers = { Authorization: "Bearer " + credential };
  const read = <T,>(route: string) => requestJSON<T>(api + route, { headers, signal });
  function verifyProject(record: ProjectRecord, project: string): ResourceChoice {
    const metadata = record?.metadata;
    if (record?.apiVersion !== "devops.matrix.xiak.com/v1" || record.kind !== "DevOpsProject" ||
        metadata?.scope?.tenantId !== tenant || metadata.id !== project || !valid(metadata.resourceVersion) ||
        typeof metadata.name !== "string" || !projectNamePattern.test(metadata.name)) conflict();
    return { id: project, name: metadata.name };
  }
  const post = <T,>(route: string, body?: unknown, version?: number) =>
    requestJSON<T>(api + route, { method: "POST", signal, headers: { ...headers,
      "Idempotency-Key": requestToken("console-"),
      ...(body ? { "Content-Type": "application/json" } : {}), ...(version ? { "If-Match": '"' + version + '"' } : {})
    }, body: body ? JSON.stringify(body) : undefined });

  // Re-read after an interrupted setup. Never mutate an existing binding or
  // redirect a working pipeline merely because the chosen name already exists.
  async function ensure(kind: string, key: string, payload: { projectId?: string; spec?: Record<string, string>; draft?: Record<string, string> }) {
    const route = kind + "/" + key;
    let item: Resource;
    try { item = await read<Resource>(route); }
    catch (e) {
      if (!(e instanceof HttpProblem) || e.status !== 404) throw e;
      item = await post<Resource>(kind, { id: key, name: key, ...payload });
    }
    const verify = (value: Resource) => {
      const spec = value.spec ?? value.draft?.spec;
      if (value.metadata.scope.tenantId !== tenant || value.metadata.id !== key || !valid(value.metadata.resourceVersion) ||
          value.projectId !== payload.projectId || Object.entries(payload.spec ?? payload.draft ?? {}).some(([k,v]) => spec?.[k] !== v)) conflict();
    };
    verify(item);
    return { item, async ready() {
      for (let i = 0; i < 55; i++) {
        const observed = await read<Resource>(route);
        verify(observed);
        if (observed.status?.health === "READY") return;
        await pause(signal);
      }
      throw new HttpProblem(503, "SOURCE_NOT_READY");
    } };
  }

  async function assign(pipeline: string, command: BuildCommand) {
    if (!id(pipeline) || !tenant) conflict();
    const result = await post<SlotStatus>("pipelines/" + pipeline + "/executor", command);
    checkSlot(result, command.revisionDigest);
    if (Object.entries(command).some(([k, v]) => result.command[k as keyof BuildCommand] !== v)) conflict();
    return result;
  }

  return {
    async resources(collection: "projects" | "pipelines" | "source-connections") {
      const entries: ResourceChoice[] = [];
      let after = "";
      do {
        const page: Page = await read<Page>(collection + (after ? "?after=" + encodeURIComponent(after) : ""));
        if (page?.scope?.tenantId !== tenant || !Array.isArray(page.items) || page.items.length > 24) conflict();
        for (const item of page.items) {
          if (!id(item.id) || item.id <= after || typeof item.name !== "string" || !item.name.trim() ||
              (collection === "pipelines" ? !id(item.projectId ?? "") : item.projectId !== undefined)) conflict();
          entries.push(item);
          after = item.id;
        }
        if (page.nextAfter === undefined) return entries;
        if (!page.items.length || page.nextAfter !== after) conflict();
      } while (!signal.aborted);
      throw signal.reason;
    },
    // Exact read grants do not imply permission to list or create projects.
    async projectById(project: string): Promise<ResourceChoice> {
      if (!tenant || !credential || !id(project)) conflict();
      const { status, body } = await requestJSONResponse<ProjectRecord>(api + "projects/" + project, { method: "GET", headers, signal });
      if (status !== 200) conflict();
      return verifyProject(body, project);
    },
    async createProject(project: string, name: string, key: string) {
      if (!tenant || !credential || !id(project) || !projectNamePattern.test(name)) conflict();
      const { status, body } = await requestJSONResponse<ProjectRecord>(api + "projects", {
        method: "POST", signal, headers: { ...headers, "Content-Type": "application/json", "Idempotency-Key": key },
        body: JSON.stringify({ id: project, name })
      });
      if (status !== 201 || verifyProject(body, project).name !== name) conflict();
    },
    async pool(source: string) {
      if (!tenant || !id(source)) conflict();
      const result = await read<Slot[]>("source-connections/" + source + "/executors");
      if (!Array.isArray(result) || result.length > 64) conflict();
      const seen = new Set<string>();
      for (const item of result) {
        const p = item?.profile;
        if (!validExecutorSource(p, tenant, source) || seen.has(p.id)) conflict();
        seen.add(p.id);
        const target = p.target;
        if (typeof item.online !== "boolean" ||
          !digest.test(item.digest) || !digest.test(p.registryPin) || !/^team\/[a-z0-9]+([._-][a-z0-9]+)*$/.test(p.repository) ||
          !Number.isFinite(Date.parse(item.lastSeen)) ||
          (item.assignment && !id(item.assignment.pipelineId)) ||
          (target && (![target.applicationId,target.deploymentId,target.component].every(id) || !valid(target.generation) || !valid(target.resourceVersion)))) conflict();
      }
      return result;
    },
    async toggle(timeline: Timeline) {
      const slot = timeline.executor;
      if (!slot) conflict();
      checkSlot(slot, timeline.revisionDigest);
      return assign(timeline.pipelineId, { ...slot.command, paused: !slot.command.paused, expectedVersion: slot.version });
    },
    async create(data: Setup, executor: Slot, stage: (s: Stage) => void) {
      const p = executor.profile;
      const sourceId = p.binding?.sourceConnectionId;
      const target = p.target;
      if (!executor.online || !validExecutorSource(p, tenant, sourceId) || !id(data.project) ||
          ![data.pipeline, data.binding].every((k) => new RegExp("^" + namePattern + "$").test(k)) ||
          !new RegExp("^" + entryPattern + "$").test(data.entry) || (executor.assignment && executor.assignment.pipelineId !== data.pipeline)) conflict();
      stage("resources");
      if (data.deploy) {
        if (!target || !id(target.deploymentId)) conflict();
        const live = await requestJSON<Resource & { generation: number; status: { phase: string; observedGeneration: number } }>(
          routes.hosting + "deployments/" + target.deploymentId, { headers, signal });
        if (live.metadata.id !== target.deploymentId || live.metadata.scope.tenantId !== tenant || live.metadata.resourceVersion !== target.resourceVersion ||
            live.generation !== target.generation || live.status.phase !== "READY" || live.status.observedGeneration !== target.generation) conflict();
      }
      await ensure("projects", data.project, {});
      const source = await ensure("source-connections", sourceId, { spec: p.source });
      const binding = await ensure("repository-bindings", data.binding, { projectId: data.project, spec: p.binding });
      stage("observe");
      await Promise.all([source.ready(),binding.ready()]);
      stage("activate");
      const { item } = await ensure("pipelines", data.pipeline, { projectId: data.project, draft: { repositoryBindingId: data.binding,
        triggerPolicy: "CHANGE", verificationProfile: "GO_1_26_OFFLINE_V1", dependencyEgress: "NONE", reporterPolicy: "CHANGE_CHECK_V1" } });
      const pipeline = item.activeRevision ? item : (await post<{ pipeline: Resource }>("pipelines/" + data.pipeline + "/activate", undefined, item.metadata.resourceVersion)).pipeline;
      const revision = pipeline.activeRevision?.contentDigest;
      if (!revision || !digest.test(revision) || pipeline.metadata.id !== data.pipeline || pipeline.metadata.scope.tenantId !== tenant ||
        pipeline.projectId !== data.project || pipeline.draft?.spec.repositoryBindingId !== data.binding) conflict();
      const assigned = await assign(data.pipeline, { executorId: p.id, profileDigest: executor.digest, revisionDigest: revision,
        package: data.entry === "." ? "" : data.entry, deploy: data.deploy, paused: false, expectedVersion: 0 });
      stage("hook");
      for (let i = 0; i < 42; i++) {
        const timeline = await deliveryClient(tenant, credential, routes).timeline(data.pipeline, data.project, signal);
        if (timeline.executor?.version !== assigned.version || timeline.executor.id !== p.id || timeline.revisionDigest !== revision) conflict();
        if (timeline.executor.ready) return timeline;
        await pause(signal);
      }
      throw new HttpProblem(503, "EXECUTOR_NOT_READY");
    }
  };
}
