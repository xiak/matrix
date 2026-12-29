import { HttpProblem, requestJSONResponse, requestToken } from "@/infrastructure/http/jsonRequest";
import { fileLimit, goChecks as tasks, previewWaves, scriptIds, type CheckID, type FileSet, type PreviewNode, type SourceID } from "../domain/verificationPreview";
import { pipelineID, type DeliveryRoutes } from "./delivery";
import { matchesDefinition, matchesSourceLimits, validCheckout, type CatalogTask, type CheckoutStep, type ScriptTask, type sourceLimits } from "./taskCatalog";

const fixed = "GO_1_26_OFFLINE_V1";
const dag = "GO_1_26_OFFLINE_DAG_V1";
export const orders = ["parallel", "testFirst", "vetFirst"] as const;
export type Order = typeof orders[number];
export type Graph = { mergeCandidate?: true; nodes: { task: { id: SourceID; version: 1 }; needs: SourceID[] }[] };
type FileParameters = { fileSet: FileSet; maxFileKiB: number };
type ScriptNode = {
  nodeId: Exclude<CheckID, SourceID>; task: Pick<ScriptTask, "id" | "version">;
  script: FileParameters & { scriptDigest: string }; needs: CheckID[];
};
type PreviewGraph = { mergeCandidate?: true; nodes: (ScriptNode | {
  task: Graph["nodes"][number]["task"]; needs: CheckID[];
})[] };
export type ResolvedTask =
  | { task: Extract<CatalogTask, { input: "CHANGE" }>; inputFrom: "RUN_CHANGE"; parameters: { mode: CheckoutStep["mode"] } }
  | { task: Extract<CatalogTask, { execution: "FIXED_PIPELINE" }>; inputFrom: "CHECKOUT"; parameters: Record<string, never> }
  | { nodeId: ScriptNode["nodeId"]; task: ScriptTask; inputFrom: "CHECKOUT"; parameters: FileParameters };
type Plan = {
  checkout: CheckoutStep; resolvedTasks: ResolvedTask[];
  scope: { tenantId: string }; projectId: string; graph: PreviewGraph; waves: CheckID[][]; previewOnly?: true;
  toolchainImageDigest: string; planDigest: string; limits: typeof sourceLimits;
};
type Draft = {
  repositoryBindingId: string; verificationProfile: typeof fixed | typeof dag;
  triggerPolicy: "CHANGE"; dependencyEgress: "NONE"; reporterPolicy: "CHANGE_CHECK_V1"; verificationGraph?: Graph;
};
type Pipeline = {
  apiVersion: string; kind: "Pipeline"; projectId: string;
  metadata: { scope: { tenantId: string }; id: string; resourceVersion: number };
  draft: { contentDigest: string; spec: Draft };
  activeRevision?: { id: string; revision: number; contentDigest: string };
};
type Activation = {
  apiVersion: string; kind: "PipelineActivation"; pipeline: Pipeline;
  revision: NonNullable<Pipeline["activeRevision"]> & {
    apiVersion: string; kind: "PipelineRevision"; scope: { tenantId: string }; projectId: string; pipelineId: string;
    spec: Draft & {
      repositoryBindingDigest: string; executorProfile: string; toolchainImageDigest: string;
      steps: { kind: string; ordinal: number }[]; limits: typeof sourceLimits;
    };
  };
};
export type GraphTarget = Pipeline & { order?: Order };
export type Context = { tenant: string; project: string; routes: DeliveryRoutes; credential: string };

function graph(order: Order, trial = false): Graph {
  return { mergeCandidate: trial ? true : undefined, nodes: tasks.map(id => ({
    task: { id, version: 1 },
    needs: order === "testFirst" && id === "GO_VET" ? ["GO_TEST"] :
      order === "vetFirst" && id === "GO_TEST" ? ["GO_VET"] : []
  })) };
}

export type Waves = [["GO_TEST", "GO_VET"]] | [["GO_TEST"], ["GO_VET"]] | [["GO_VET"], ["GO_TEST"]];
export function stages(order: Order): Waves {
  return order === "parallel" ? [[...tasks]] : order === "testFirst" ? [["GO_TEST"], ["GO_VET"]] : [["GO_VET"], ["GO_TEST"]];
}

export function goNodes(order: Order): PreviewNode[] {
  return graph(order).nodes.map(({ task, needs }) => ({ id: task.id, needs }));
}

// A task and its version are mandatory on each line. Dependencies refer to
// unique task IDs. Only the catalog-backed grammar can enter a request.
export function graphText(order: Order | PreviewNode[]) {
  const nodes = Array.isArray(order) ? order : goNodes(order);
  return nodes.map(({ id, needs }) => id + "@1" + (needs.length ? " <- " + needs[0] : "")).join("\n");
}
export function parseGraph(text: string) {
  if (text.length > 160) return;
  const lines = text.trim().split(/\r?\n/).map(line => line.trim().replace(/[ \t]*<-[ \t]*/g, " <- ")).sort();
  return orders.find(order => graphText(order) === lines.join("\n"));
}

const digest = (value: string) => typeof value === "string" && /^sha256:[0-9a-f]{64}$/.test(value);
const id = (value: string) => typeof value === "string" && pipelineID.test(value);
const valid = (value: number) => Number.isSafeInteger(value) && value > 0;
function invalid(): never { throw new Error("INVALID_VERIFICATION_GRAPH"); }
function matchesGraph(value: PreviewGraph | undefined, expected: PreviewGraph) {
  return Array.isArray(value?.nodes) && value.mergeCandidate === expected.mergeCandidate &&
    Object.keys(value).length === (expected.mergeCandidate ? 2 : 1) && value.nodes.length === expected.nodes.length &&
    expected.nodes.every((want, i) => {
      const node = value.nodes[i];
      if (node?.task?.id !== want.task.id || node.task.version !== want.task.version || Object.keys(node.task).length !== 2 ||
          !Array.isArray(node.needs) || node.needs.length !== want.needs.length ||
          !want.needs.every((id, pos) => node.needs[pos] === id)) return false;
      if (!("script" in want)) return Object.keys(node).length === 2;
      return "script" in node && Object.keys(node).length === 4 && node.nodeId === want.nodeId &&
        node.script?.scriptDigest === want.script.scriptDigest && Object.keys(node.script).length === 3 &&
        node.script.fileSet === want.script.fileSet && node.script.maxFileKiB === want.script.maxFileKiB;
    });
}
function sameGraph(value: Graph | undefined, order: Order, trial = value?.mergeCandidate === true) {
  return matchesGraph(value, graph(order, trial));
}
export function graphOrder(value: Graph | undefined) {
  const order = orders.find(item => sameGraph(value, item));
  if (!order) invalid();
  return order;
}

function headers(context: Context) {
  if (!context.tenant || !id(context.project) || !context.credential) invalid();
  return { Authorization: "Bearer " + context.credential };
}

// Resolution order is fixed. Execution order comes from waves, and never
// changes the fact that both Go tasks consume the same checkout.
function matchesResolution(plan: Plan, catalog: readonly CatalogTask[]) {
  return Array.isArray(plan.resolvedTasks) && plan.resolvedTasks.length === plan.graph.nodes.length + 1 &&
    plan.resolvedTasks.every((entry, index) => {
      if (!entry || !entry.parameters || typeof entry.parameters !== "object" || Array.isArray(entry.parameters)) return false;
      const source = plan.graph.nodes[index - 1];
      if (source && "script" in source) {
        return "nodeId" in entry && Object.keys(entry).length === 4 && source.nodeId === entry.nodeId &&
          matchesDefinition(entry.task, source.task.id, catalog) &&
          entry.inputFrom === "CHECKOUT" && Object.keys(entry.parameters).length === 2 &&
          entry.parameters.fileSet === source.script.fileSet && entry.parameters.maxFileKiB === source.script.maxFileKiB;
      }
      if (Object.keys(entry).length !== 3 || !matchesDefinition(entry.task, source?.task.id ?? "CHECKOUT", catalog) ||
          "nodeId" in entry) return false;
      if (index === 0) return entry.inputFrom === "RUN_CHANGE" && entry.parameters.mode === plan.checkout.mode &&
        Object.keys(entry.parameters).length === 1;
      return entry.inputFrom === "CHECKOUT" && Object.keys(entry.parameters).length === 0 &&
        entry.task.toolchainDigest === plan.toolchainImageDigest;
    });
}

// Script instances are confined to this read-only request. Draft, activation
// and historical graphs still accept only the two fixed Go checks.
function scriptGraph(instances: PreviewNode[], catalog: readonly CatalogTask[], trial: boolean): PreviewGraph {
  const task = catalog.find(t => t.id === "SOURCE_FILE_SIZE");
  if (!task || instances.length <= tasks.length) invalid();
  const nodes = instances.map((node): PreviewGraph["nodes"][number] => {
    if (!node.parameters) {
      if (!tasks.includes(node.id)) invalid();
      return { task: { id: node.id, version: 1 }, needs: node.needs };
    }
    const { fileSet, maxFileKiB } = node.parameters;
    const limit = fileLimit(maxFileKiB, task.script);
    if (!limit || !scriptIds.includes(node.id) || !task.script.fileSets.includes(fileSet)) invalid();
    return { nodeId: node.id, task: { id: task.id, version: task.version }, needs: node.needs,
      script: { scriptDigest: task.script.scriptDigest, fileSet, maxFileKiB: limit } };
  });
  return { mergeCandidate: trial ? true : undefined, nodes };
}

export async function previewGraph(context: Context, order: Order | PreviewNode[], catalog: readonly CatalogTask[], signal: AbortSignal, trial = false) {
  const waves = Array.isArray(order) ? previewWaves(order) : stages(order);
  if (!waves) invalid();
  const expected = Array.isArray(order) ? scriptGraph(order, catalog, trial) : graph(order, trial);
  const path = context.routes.devops + "projects/" + encodeURIComponent(context.project) + "/verification-plan";
  const { body, status } = await requestJSONResponse<Plan>(path, {
    method: "POST", signal, headers: { ...headers(context), "Content-Type": "application/json" },
    body: JSON.stringify(expected)
  });
  if (status !== 200 || body?.scope?.tenantId !== context.tenant || body.projectId !== context.project || !digest(body.planDigest)) invalid();
  if (!validCheckout(body.checkout) || body.checkout.mode !== (trial ? "MERGE_CANDIDATE" : "HEAD") ||
      body.previewOnly !== (Array.isArray(order) ? true : undefined) || !matchesGraph(body.graph, expected) ||
      JSON.stringify(body.waves) !== JSON.stringify(waves) ||
      !matchesSourceLimits(body.limits) || !matchesResolution(body, catalog)) {
    throw new HttpProblem(409, "TASK_DEFINITION_CHANGED");
  }
  return body;
}

function target(context: Context, pipeline: string, response: { status: number; body: Pipeline; headers: Headers },
  expected: 200 | 201 = 200): GraphTarget {
  const { body, status } = response;
  const spec = body?.draft?.spec;
  const active = body?.activeRevision;
  const meta = body?.metadata;
  const etag = response.headers.get("ETag");
  if (status !== expected || body?.kind !== "Pipeline" || body.apiVersion !== "devops.matrix.xiak.com/v1" ||
      body.projectId !== context.project || meta?.id !== pipeline || meta.scope?.tenantId !== context.tenant ||
      !valid(meta.resourceVersion) || (etag !== null && etag !== '"' + meta.resourceVersion + '"') ||
      !digest(body.draft?.contentDigest) || !id(spec?.repositoryBindingId) || spec.triggerPolicy !== "CHANGE" ||
      Object.keys(spec).length !== (spec.verificationProfile === dag ? 6 : 5) ||
      spec.dependencyEgress !== "NONE" || spec.reporterPolicy !== "CHANGE_CHECK_V1" ||
      (active !== undefined && (!active || !id(active.id) || !/^pipeline-revision-[a-f0-9]{48}$/.test(active.id) || !valid(active.revision) || !digest(active.contentDigest)))) invalid();
  if (spec.verificationProfile === fixed && spec.verificationGraph === undefined) return { ...body, order: undefined };
  if (spec.verificationProfile !== dag) invalid();
  return { ...body, order: graphOrder(spec.verificationGraph) };
}

export async function readGraph(context: Context, pipeline: string, signal: AbortSignal) {
  if (!id(pipeline)) invalid();
  const path = context.routes.devops + "pipelines/" + encodeURIComponent(pipeline);
  return target(context, pipeline, await requestJSONResponse<Pipeline>(path, { signal, headers: headers(context) }));
}

function matches(previous: GraphTarget, next: GraphTarget, order: Order | undefined, trial: boolean) {
  const a = previous.activeRevision, b = next.activeRevision;
  return next.metadata.resourceVersion === previous.metadata.resourceVersion + 1 &&
    next.draft.spec.repositoryBindingId === previous.draft.spec.repositoryBindingId && next.order === order &&
    !!next.draft.spec.verificationGraph?.mergeCandidate === trial &&
    previous.draft.contentDigest !== next.draft.contentDigest && a?.id === b?.id &&
    a?.revision === b?.revision && a?.contentDigest === b?.contentDigest;
}

export async function saveGraph(context: Context, previous: GraphTarget, order: Order | undefined, signal: AbortSignal, trial = false) {
  const { id: pipeline, resourceVersion } = previous.metadata;
  if (!id(pipeline) || previous.projectId !== context.project || previous.metadata.scope.tenantId !== context.tenant ||
      (!order && trial) || (previous.order === order && !!previous.draft.spec.verificationGraph?.mergeCandidate === trial) ||
      !valid(resourceVersion)) invalid();
  const draft: Draft = {
    repositoryBindingId: previous.draft.spec.repositoryBindingId, triggerPolicy: "CHANGE", reporterPolicy: "CHANGE_CHECK_V1",
    dependencyEgress: "NONE", verificationProfile: order ? dag : fixed, verificationGraph: order && graph(order, trial)
  };
  const path = context.routes.devops + "pipelines/" + encodeURIComponent(pipeline) + "/draft";
  const saved = target(context, pipeline, await requestJSONResponse<Pipeline>(path, {
    method: "PUT", signal, body: JSON.stringify({ draft }),
    headers: { ...headers(context), "Content-Type": "application/json", "Idempotency-Key": requestToken("console-"),
      "If-Match": '"' + resourceVersion + '"' }
  }));
  if (!matches(previous, saved, order, trial)) throw new HttpProblem(409, "GRAPH_CHANGED");
  const current = await readGraph(context, pipeline, signal);
  if (!matches(previous, current, order, trial) || current.draft.contentDigest !== saved.draft.contentDigest) {
    throw new HttpProblem(409, "GRAPH_CHANGED");
  }
  return current;
}

function activatedDraft(before: GraphTarget, after: GraphTarget, revision: Activation["revision"]) {
  const active = after.activeRevision;
  return after.metadata.resourceVersion === before.metadata.resourceVersion + 1 &&
    after.draft.contentDigest === before.draft.contentDigest && after.order === before.order &&
    after.draft.spec.verificationGraph?.mergeCandidate === before.draft.spec.verificationGraph?.mergeCandidate &&
    after.draft.spec.repositoryBindingId === before.draft.spec.repositoryBindingId &&
    active?.revision === (before.activeRevision?.revision ?? 0) + 1 &&
    active.id !== before.activeRevision?.id && active.contentDigest !== before.activeRevision?.contentDigest &&
    active.id === revision.id && active.revision === revision.revision && active.contentDigest === revision.contentDigest;
}

export async function activateGraph(context: Context, previous: GraphTarget, toolchain: string, signal: AbortSignal) {
  const { id: pipeline, resourceVersion, scope } = previous.metadata;
  if (!id(pipeline) || !valid(resourceVersion) || scope.tenantId !== context.tenant ||
      previous.projectId !== context.project || !digest(toolchain)) invalid();
  const path = context.routes.devops + "pipelines/" + encodeURIComponent(pipeline) + "/activate";
  const response = await requestJSONResponse<Activation>(path, {
    method: "POST", signal, headers: { ...headers(context), "Idempotency-Key": requestToken("console-"),
      "If-Match": '"' + resourceVersion + '"' }
  });
  const body = response.body;
  const revision = body?.revision;
  const spec = revision?.spec;
  if (body?.apiVersion !== previous.apiVersion || body.kind !== "PipelineActivation" ||
      revision?.apiVersion !== previous.apiVersion || revision.kind !== "PipelineRevision" ||
      revision.scope?.tenantId !== context.tenant || revision.projectId !== context.project || revision.pipelineId !== pipeline ||
      spec?.repositoryBindingId !== previous.draft.spec.repositoryBindingId || !digest(spec.repositoryBindingDigest) ||
      spec.verificationProfile !== previous.draft.spec.verificationProfile ||
      (previous.order ? !sameGraph(spec.verificationGraph, previous.order, !!previous.draft.spec.verificationGraph?.mergeCandidate) : spec.verificationGraph !== undefined) ||
      spec.triggerPolicy !== "CHANGE" || spec.reporterPolicy !== "CHANGE_CHECK_V1" || spec.dependencyEgress !== "NONE" ||
      spec.executorProfile !== "MATRIX_NATIVE_ISOLATED_V1" || spec.toolchainImageDigest !== toolchain ||
      !matchesSourceLimits(spec.limits) || !Array.isArray(spec.steps) || spec.steps.length !== tasks.length ||
      !tasks.every((task, i) => spec.steps[i]?.kind === task && spec.steps[i].ordinal === i + 1)) invalid();
  const written = target(context, pipeline, { ...response, body: body.pipeline }, 201);
  if (!activatedDraft(previous, written, revision)) invalid();
  const current = await readGraph(context, pipeline, signal);
  if (!activatedDraft(previous, current, revision)) throw new HttpProblem(409, "GRAPH_CHANGED");
  return current;
}
