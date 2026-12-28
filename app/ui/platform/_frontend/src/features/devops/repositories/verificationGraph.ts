import { HttpProblem, requestJSONResponse, requestToken } from "@/infrastructure/http/jsonRequest";
import { pipelineID, type DeliveryRoutes } from "./delivery";
import { sourceLimits } from "./taskCatalog";

const fixed = "GO_1_26_OFFLINE_V1";
const dag = "GO_1_26_OFFLINE_DAG_V1";
export const orders = ["parallel", "testFirst", "vetFirst"] as const;
export type Order = typeof orders[number];
type SourceID = "GO_TEST" | "GO_VET";
const tasks: SourceID[] = ["GO_TEST", "GO_VET"];
type Graph = { nodes: { task: { id: SourceID; version: 1 }; needs: SourceID[] }[] };
type Plan = {
  scope: { tenantId: string }; projectId: string; graph: Graph; waves: SourceID[][];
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
export type GraphTarget = Pipeline & { order?: Order };
export type Context = { tenant: string; project: string; routes: DeliveryRoutes; credential: string };

function graph(order: Order): Graph {
  return { nodes: tasks.map(id => ({
    task: { id, version: 1 },
    needs: order === "testFirst" && id === "GO_VET" ? ["GO_TEST"] :
      order === "vetFirst" && id === "GO_TEST" ? ["GO_VET"] : []
  })) };
}

export function stages(order: Order): SourceID[][] {
  return order === "parallel" ? [tasks] : order === "testFirst" ? [["GO_TEST"], ["GO_VET"]] : [["GO_VET"], ["GO_TEST"]];
}

// A task and its version are mandatory on each line. Dependencies refer to
// unique task IDs. Only the catalog-backed grammar can enter a request.
export function graphText(order: Order) {
  return graph(order).nodes.map(({ task, needs }) =>
    task.id + "@" + task.version + (needs.length ? " <- " + needs[0] : "")).join("\n");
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
function sameGraph(value: Graph | undefined, order: Order) {
  return Array.isArray(value?.nodes) && Object.keys(value).length === 1 && value.nodes.length === 2 &&
    graph(order).nodes.every(({ task, needs }, i) => {
      const node = value.nodes[i];
      return node?.task?.id === task.id && node.task.version === 1 && Object.keys(node).length === 2 &&
        Object.keys(node.task).length === 2 && Array.isArray(node.needs) &&
        node.needs.length === needs.length && node.needs[0] === needs[0];
    });
}
function headers(context: Context) {
  if (!context.tenant || !id(context.project) || !context.credential) invalid();
  return { Authorization: "Bearer " + context.credential };
}

export async function previewGraph(context: Context, order: Order, toolchain: string, signal: AbortSignal) {
  const path = context.routes.devops + "projects/" + encodeURIComponent(context.project) + "/verification-plan";
  const { body, status } = await requestJSONResponse<Plan>(path, {
    method: "POST", signal, headers: { ...headers(context), "Content-Type": "application/json" },
    body: JSON.stringify(graph(order))
  });
  if (status !== 200 || body?.scope?.tenantId !== context.tenant || body.projectId !== context.project ||
      !sameGraph(body.graph, order) || !digest(body.planDigest) || !digest(toolchain) || body.toolchainImageDigest !== toolchain ||
      JSON.stringify(body.waves) !== JSON.stringify(stages(order)) ||
      !body.limits || Object.keys(body.limits).length !== Object.keys(sourceLimits).length ||
      !Object.entries(sourceLimits).every(([k,v]) => body.limits[k as keyof typeof sourceLimits] === v)) invalid();
  return body;
}

function target(context: Context, pipeline: string, response: { status: number; body: Pipeline; headers: Headers }): GraphTarget {
  const { body, status } = response;
  const spec = body?.draft?.spec;
  const active = body?.activeRevision;
  const meta = body?.metadata;
  const etag = response.headers.get("ETag");
  if (status !== 200 || body?.kind !== "Pipeline" || body.apiVersion !== "devops.matrix.xiak.com/v1" ||
      body.projectId !== context.project || meta?.id !== pipeline || meta.scope?.tenantId !== context.tenant ||
      !valid(meta.resourceVersion) || (etag !== null && etag !== '"' + meta.resourceVersion + '"') ||
      !digest(body.draft?.contentDigest) || !id(spec?.repositoryBindingId) || spec.triggerPolicy !== "CHANGE" ||
      Object.keys(spec).length !== (spec.verificationProfile === dag ? 6 : 5) ||
      spec.dependencyEgress !== "NONE" || spec.reporterPolicy !== "CHANGE_CHECK_V1" ||
      (active !== undefined && (!active || !id(active.id) || !/^pipeline-revision-[a-f0-9]{48}$/.test(active.id) || !valid(active.revision) || !digest(active.contentDigest)))) invalid();
  if (spec.verificationProfile === fixed && spec.verificationGraph === undefined) return { ...body, order: undefined };
  const order = orders.find(item => sameGraph(spec.verificationGraph, item));
  if (spec.verificationProfile !== dag || !order) invalid();
  return { ...body, order };
}

export async function readGraph(context: Context, pipeline: string, signal: AbortSignal) {
  if (!id(pipeline)) invalid();
  const path = context.routes.devops + "pipelines/" + encodeURIComponent(pipeline);
  return target(context, pipeline, await requestJSONResponse<Pipeline>(path, { signal, headers: headers(context) }));
}

function matches(previous: GraphTarget, next: GraphTarget, order?: Order) {
  const a = previous.activeRevision, b = next.activeRevision;
  return next.metadata.resourceVersion === previous.metadata.resourceVersion + 1 &&
    next.draft.spec.repositoryBindingId === previous.draft.spec.repositoryBindingId && next.order === order &&
    previous.draft.contentDigest !== next.draft.contentDigest && a?.id === b?.id &&
    a?.revision === b?.revision && a?.contentDigest === b?.contentDigest;
}

export async function saveGraph(context: Context, previous: GraphTarget, order: Order | undefined, signal: AbortSignal) {
  const { id: pipeline, resourceVersion } = previous.metadata;
  if (!id(pipeline) || previous.projectId !== context.project || previous.metadata.scope.tenantId !== context.tenant ||
      previous.order === order || !valid(resourceVersion)) invalid();
  const draft: Draft = {
    repositoryBindingId: previous.draft.spec.repositoryBindingId, triggerPolicy: "CHANGE", reporterPolicy: "CHANGE_CHECK_V1",
    dependencyEgress: "NONE", verificationProfile: order ? dag : fixed, verificationGraph: order && graph(order)
  };
  const path = context.routes.devops + "pipelines/" + encodeURIComponent(pipeline) + "/draft";
  const saved = target(context, pipeline, await requestJSONResponse<Pipeline>(path, {
    method: "PUT", signal, body: JSON.stringify({ draft }),
    headers: { ...headers(context), "Content-Type": "application/json", "Idempotency-Key": requestToken("console-"),
      "If-Match": '"' + resourceVersion + '"' }
  }));
  if (!matches(previous, saved, order)) throw new HttpProblem(409, "GRAPH_CHANGED");
  const current = await readGraph(context, pipeline, signal);
  if (!matches(previous, current, order) || current.draft.contentDigest !== saved.draft.contentDigest) {
    throw new HttpProblem(409, "GRAPH_CHANGED");
  }
  return current;
}
