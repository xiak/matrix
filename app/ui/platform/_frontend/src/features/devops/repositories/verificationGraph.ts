import { HttpProblem, requestJSONResponse, requestToken } from "@/infrastructure/http/jsonRequest";
import { fileLimit, goChecks as tasks, previewWaves, scriptIds, type CheckID, type FileSet, type PreviewNode, type SourceID } from "../domain/verificationPreview";
import { pipelineID, type DeliveryRoutes } from "./delivery";
import { matchesDefinition, matchesSourceLimits, validCheckout, type CatalogTask, type CheckoutStep, type ScriptTask, type sourceLimits } from "./taskCatalog";

const fixed = "GO_1_26_OFFLINE_V1";
const dag = "GO_1_26_OFFLINE_DAG_V1";
export const orders = ["parallel", "testFirst", "vetFirst"] as const;
export type Order = typeof orders[number];
type GoNode = { task: { id: SourceID; version: 1 }; needs: CheckID[] };
type FileParameters = { fileSet: FileSet; maxFileKiB: number };
type ScriptNode = {
  nodeId: Exclude<CheckID, SourceID>; task: Pick<ScriptTask, "id" | "version">;
  script: FileParameters & { scriptDigest: string }; needs: CheckID[];
};
export type Graph = { mergeCandidate?: true; nodes: (ScriptNode | GoNode)[] };
export function nodeKey(node: Graph["nodes"][number]) {
  return "nodeId" in node ? node.nodeId : node.task.id;
}
export type ResolvedTask =
  | { task: Extract<CatalogTask, { input: "CHANGE" }>; inputFrom: "RUN_CHANGE"; parameters: { mode: CheckoutStep["mode"] } }
  | { task: Extract<CatalogTask, { execution: "FIXED_PIPELINE" }>; inputFrom: "CHECKOUT"; parameters: Record<string, never> }
  | { nodeId: ScriptNode["nodeId"]; task: ScriptTask; inputFrom: "CHECKOUT"; parameters: FileParameters };
type Plan = {
  checkout: CheckoutStep; resolvedTasks: ResolvedTask[];
  scope: { tenantId: string }; projectId: string; graph: Graph; waves: CheckID[][];
  toolchainImageDigest: string; planDigest: string; limits: typeof sourceLimits;
};
export function validSourceDirectory(value: unknown): value is string {
  return typeof value === "string" && value.length <= 128 &&
    /^([A-Za-z0-9][A-Za-z0-9_-]{0,47}\/){0,7}[A-Za-z0-9][A-Za-z0-9_-]{0,47}$/.test(value);
}

type Draft = {
  sourceDirectory?: string;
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
export type GraphTarget = Pipeline & { order?: Order | "custom" };
export type Context = { tenant: string; project: string; routes: DeliveryRoutes; credential: string };

function graph(order: Order, trial = false): { mergeCandidate?: true; nodes: GoNode[] } {
  return { ...(trial && { mergeCandidate: true as const }), nodes: tasks.map(id => ({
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
function matchesGraph(value: Graph | undefined, expected: Graph) {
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
export function sameGraph(value?: Graph, expected?: Graph) {
  return expected ? matchesGraph(value, expected) : value === undefined;
}

// Decode a saved or frozen graph using only its pinned instances. Reading a
// past run must not resolve its script from today's project catalog.
export function inspectGraph(value: Graph) {
  if (!value || !Array.isArray(value.nodes) || value.nodes.length < 2 || value.nodes.length > 6 ||
      (value.mergeCandidate !== undefined && value.mergeCandidate !== true) ||
      Object.keys(value).length !== (value.mergeCandidate ? 2 : 1)) invalid();
  let scriptDigest: string | undefined;
  const nodes = value.nodes.map((node): PreviewNode => {
    if (!node || !Array.isArray(node.needs) || node.task?.version !== 1 || Object.keys(node.task).length !== 2) invalid();
    const needs = node.needs;
    if ("nodeId" in node) {
      const spec = node.script;
      if (Object.keys(node).length !== 4 || node.task.id !== "SOURCE_FILE_SIZE" || !scriptIds.includes(node.nodeId) ||
          !spec || Object.keys(spec).length !== 3 || !digest(spec.scriptDigest) ||
          (scriptDigest !== undefined && scriptDigest !== spec.scriptDigest) ||
          (spec.fileSet !== "ALL" && spec.fileSet !== "GO") || !Number.isSafeInteger(spec.maxFileKiB) ||
          spec.maxFileKiB < 1 || spec.maxFileKiB > 524288) invalid();
      scriptDigest = spec.scriptDigest;
      return { id: node.nodeId, needs, parameters: { fileSet: spec.fileSet, maxFileKiB: String(spec.maxFileKiB) } };
    }
    if (!tasks.includes(node.task.id) || Object.keys(node).length !== 2) invalid();
    return { id: node.task.id, needs };
  });
  const waves = previewWaves(nodes);
  if (!waves) invalid();
  const order = scriptDigest ? "custom" as const : orders.find(item => matchesGraph(value, graph(item, value.mergeCandidate)));
  if (!order) invalid();
  return { nodes, waves, order, scriptDigest };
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

function scriptGraph(instances: PreviewNode[], catalog: readonly CatalogTask[], trial: boolean): Graph {
  const task = catalog.find(t => t.id === "SOURCE_FILE_SIZE");
  if (!task || instances.length <= tasks.length) invalid();
  const nodes = instances.map((node): Graph["nodes"][number] => {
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
  return { ...(trial && { mergeCandidate: true as const }), nodes };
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
      "previewOnly" in body || !matchesGraph(body.graph, expected) ||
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
      (spec.sourceDirectory !== undefined && (!validSourceDirectory(spec.sourceDirectory) || spec.verificationGraph?.mergeCandidate)) ||
      Object.keys(spec).length !== (spec.verificationProfile === dag ? 6 : 5) + (spec.sourceDirectory ? 1 : 0) ||
      spec.dependencyEgress !== "NONE" || spec.reporterPolicy !== "CHANGE_CHECK_V1" ||
      (active !== undefined && (!active || !id(active.id) || !/^pipeline-revision-[a-f0-9]{48}$/.test(active.id) || !valid(active.revision) || !digest(active.contentDigest)))) invalid();
  if (spec.verificationProfile === fixed && spec.verificationGraph === undefined) return { ...body, order: undefined };
  if (spec.verificationProfile !== dag || !spec.verificationGraph) invalid();
  return { ...body, order: inspectGraph(spec.verificationGraph).order };
}

export async function readGraph(context: Context, pipeline: string, signal: AbortSignal) {
  if (!id(pipeline)) invalid();
  const path = context.routes.devops + "pipelines/" + encodeURIComponent(pipeline);
  return target(context, pipeline, await requestJSONResponse<Pipeline>(path, { signal, headers: headers(context) }));
}

function matches(previous: GraphTarget, next: GraphTarget, expected?: Graph) {
  const a = previous.activeRevision, b = next.activeRevision;
  return next.metadata.resourceVersion === previous.metadata.resourceVersion + 1 &&
    next.draft.spec.repositoryBindingId === previous.draft.spec.repositoryBindingId &&
    next.draft.spec.sourceDirectory === previous.draft.spec.sourceDirectory &&
    sameGraph(next.draft.spec.verificationGraph, expected) &&
    previous.draft.contentDigest !== next.draft.contentDigest && a?.id === b?.id &&
    a?.revision === b?.revision && a?.contentDigest === b?.contentDigest;
}

export async function saveGraph(context: Context, previous: GraphTarget, expected: Graph | undefined, signal: AbortSignal) {
  const { id: pipeline, resourceVersion } = previous.metadata;
  if (!id(pipeline) || previous.projectId !== context.project || previous.metadata.scope.tenantId !== context.tenant ||
      sameGraph(previous.draft.spec.verificationGraph, expected) || !valid(resourceVersion)) invalid();
  if (expected) inspectGraph(expected);
  const { sourceDirectory } = previous.draft.spec;
  if (sourceDirectory !== undefined && (!validSourceDirectory(sourceDirectory) || expected?.mergeCandidate)) invalid();
  const draft: Draft = {
    sourceDirectory,
    repositoryBindingId: previous.draft.spec.repositoryBindingId, triggerPolicy: "CHANGE", reporterPolicy: "CHANGE_CHECK_V1",
    dependencyEgress: "NONE", verificationProfile: expected ? dag : fixed, verificationGraph: expected
  };
  const path = context.routes.devops + "pipelines/" + encodeURIComponent(pipeline) + "/draft";
  const saved = target(context, pipeline, await requestJSONResponse<Pipeline>(path, {
    method: "PUT", signal, body: JSON.stringify({ draft }),
    headers: { ...headers(context), "Content-Type": "application/json", "Idempotency-Key": requestToken("console-"),
      "If-Match": '"' + resourceVersion + '"' }
  }));
  if (!matches(previous, saved, expected)) throw new HttpProblem(409, "GRAPH_CHANGED");
  const current = await readGraph(context, pipeline, signal);
  if (!matches(previous, current, expected) || current.draft.contentDigest !== saved.draft.contentDigest) {
    throw new HttpProblem(409, "GRAPH_CHANGED");
  }
  return current;
}

function activatedDraft(before: GraphTarget, after: GraphTarget, revision: Activation["revision"]) {
  const active = after.activeRevision;
  return after.metadata.resourceVersion === before.metadata.resourceVersion + 1 &&
    after.draft.contentDigest === before.draft.contentDigest &&
    sameGraph(after.draft.spec.verificationGraph, before.draft.spec.verificationGraph) &&
    after.draft.spec.repositoryBindingId === before.draft.spec.repositoryBindingId &&
    after.draft.spec.sourceDirectory === before.draft.spec.sourceDirectory &&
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
      spec.sourceDirectory !== previous.draft.spec.sourceDirectory ||
      !sameGraph(spec.verificationGraph, previous.draft.spec.verificationGraph) ||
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
