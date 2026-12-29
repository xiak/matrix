import { requestJSON, requestJSONResponse, requestToken } from "@/infrastructure/http/jsonRequest";
import {
  activationIssue, coordinate, kinds, planNodes, sameGraph, templateName, validPlanNodes, validTemplateId,
  type Graph, type TemplateOrigin, type TemplateRef
} from "../domain/releaseGraph";
import { planStatuses, validCheckResult, validPlan, type PlanStatus, type ReleasePlan } from "../domain/releasePlan";
import { samePin, validName, validPin, validReason, type TeamPin } from "../domain/teamTask";
import { checkHandoff, phases, pipelineID, type ApplicationDelivery, type DeliveryRoutes } from "./delivery";

const states = ["EMPTY", "DRAFT", "ARMED", "WAITING_APPROVAL", "APPROVED", "BLOCKED", "REJECTED",
  "EXPIRED", "RELEASING", "SUCCEEDED", "FAILED", "CANCELLED"] as const;
const progress = ["WAITING", "SUCCEEDED", "SKIPPED", "BLOCKED", "REJECTED", "RUNNING", "FAILED"] as const;
const candidatePhases = ["NONE", ...phases] as const;
export type Candidate = {
  pipelineId: string; repository: string; runId?: string; mergeCommit?: string; manifestDigest?: string;
  phase: typeof candidatePhases[number]; attempt?: number; applicationId?: string; deploymentId?: string; generation?: number;
  component?: string; resourceVersion?: number; handoff?: ApplicationDelivery;
};
export const participantRoles = ["author", "activatedBy", "startedBy", "approvedBy"] as const;
export type PlanNodeResult = TeamPin & {
  nodeId: string; name: string; minimumPipelines: number; status: "PASSED" | "BLOCKED"; failedIds: string[]; inputDigest: string;
};
export type ReleaseFlow = {
  projectId: string; version: number; state: typeof states[number]; graph?: Graph;
  template?: TemplateOrigin;
  author?: string; activatedBy?: string; startedBy?: string; approvedBy?: string;
  actors?: { id: string; username: string }[];
  reason?: string; digest?: string; expiresAt?: string;
  plan?: ReleasePlan; planStatus?: PlanStatus; planChecks?: PlanNodeResult[];
  candidates: Candidate[]; steps: { nodeId: string; state: typeof progress[number] }[];
};
export type Command =
  | { action: "SAVE"; graph: Graph; template?: TemplateRef }
  | { action: "ACTIVATE" | "DEACTIVATE" | "RESET" }
  | { action: "REPIN"; teamTasks: TeamPin[]; reason: string }
  | { action: "START"; inputs: { pipelineId: string; runId: string }[]; plan?: ReleasePlan }
  | { action: "RELEASE"; digest: string }
  | { action: "APPROVE" | "REJECT" | "CANCEL"; digest: string; reason: string };

function reject(): never { throw new Error("INVALID_RELEASE_FLOW"); }
const id = (value: unknown) => typeof value === "string" && pipelineID.test(value);
const digest = (value: unknown) => typeof value === "string" && /^sha256:[a-f0-9]{64}$/.test(value);
const line = (value: unknown) => typeof value === "string" && !!value.trim() && !/\p{Cc}/u.test(value);
const exactPin = (p: TeamPin) => validPin(p) && Object.keys(p).length === 3;
function checkGraph(graph: Graph) {
  const { nodes, edges, planRequired } = graph;
  if (planRequired !== undefined && planRequired !== true) reject();
  if (!Array.isArray(nodes) || !nodes.length || nodes.length > 16 || !Array.isArray(edges) || edges.length > 32) reject();
  const ids = new Set<string>();
  for (const node of nodes) {
    if (!node || typeof node.id !== "string" || !/^[A-Za-z][A-Za-z0-9_-]{0,31}$/.test(node.id) || ids.has(node.id) ||
      !kinds.includes(node.kind) || node.x !== coordinate(node.x) || node.y !== coordinate(node.y) ||
      (node.task !== undefined && (!exactPin(node.task) ||
        Object.keys(node).some(key => !["id", "kind", "x", "y", "task"].includes(key)))) ||
      (node.pipelineId !== undefined && (node.kind !== "VERIFY" || !id(node.pipelineId))) ||
      (node.kind === "CONDITION" ? node.condition !== "HAS_RETRY" && node.condition !== "ALL_FIRST_PASS" :
        node.condition !== undefined)) reject();
    ids.add(node.id);
  }
  if (!validPlanNodes(graph)) reject();
  const ports = new Set<string>();
  for (const { from, to, on } of edges) {
    const port = from + ":" + (on ?? "");
    if (ports.has(port) || !ids.has(from) || !ids.has(to) || from === to ||
      (nodes.find((n) => n.id === from)?.kind === "CONDITION" ? on !== "TRUE" && on !== "FALSE" : on !== undefined)) reject();
    ports.add(port);
  }
}

// Both template saves and release drafts cross this boundary. Do not carry
// unrecognised node configuration from a reader into a command.
export function checkTemplateGraph(graph: Graph) {
  checkGraph(graph);
  const extra = (item: object, fields: string[]) => Object.keys(item).some(key => !fields.includes(key));
  if (activationIssue(graph) || extra(graph, ["nodes", "edges", "planRequired"]) ||
    graph.nodes.some(n => extra(n, ["id", "kind", "x", "y", "pipelineId", "condition", "task"])) ||
    graph.edges.some(e => extra(e, ["from", "to", "on"]))) reject();
}

function checkSelection(ref: TemplateRef, graph: Graph, saved: boolean) {
  if (!ref || !validTemplateId(ref.templateId) || !Number.isSafeInteger(ref.version) || ref.version < 1 ||
      !digest(ref.contentDigest) || Object.keys(ref).length !== (saved ? 4 : 3) ||
      (saved && !("name" in ref && typeof ref.name === "string" && templateName(ref.name)))) reject();
  checkTemplateGraph(graph);
}

function memberPipelines(graph?: Graph) {
  return new Set(graph?.nodes.flatMap((node) => node.pipelineId ? [node.pipelineId] : []));
}

// Frozen evidence is bound to the graph and its ordered plan, never to today's catalog.
function checkPlanNodes(flow: ReleaseFlow, graph: Graph, frozen: boolean, pipelineCount: number) {
  const nodes = planNodes(graph);
  const results = flow.planChecks;
  if (!nodes.length || !frozen) {
    if (results !== undefined) reject();
    if (nodes.length && (flow.steps.length !== graph.nodes.length ||
        nodes.some(n => flow.steps.find(s => s.nodeId === n.id)?.state !== "WAITING"))) reject();
    return;
  }
  if (!flow.plan || !Array.isArray(results) || results.length !== nodes.length || flow.steps.length !== graph.nodes.length) reject();
  const included = new Set(flow.plan.requirements.map(row => row.id));
  const steps = new Map(flow.steps.map(s => [s.nodeId, s.state]));
  let blocked = false;
  nodes.forEach((node, i) => {
    const row = results[i];
    if (!row || row.nodeId !== node.id || !samePin(row, node.task) || !validName(row.name) ||
        !Number.isSafeInteger(row.minimumPipelines) || row.minimumPipelines < 1 || row.minimumPipelines > pipelineCount ||
        !digest(row.inputDigest) || row.inputDigest !== results[0]?.inputDigest || !validCheckResult(row, included) ||
        steps.get(node.id) !== (row.status === "PASSED" ? "SUCCEEDED" : "BLOCKED")) reject();
    blocked ||= row.status === "BLOCKED";
  });
  if ((blocked && flow.state !== "BLOCKED") || graph.nodes.some(node => node.kind === "VERIFY" ?
    steps.get(node.id) !== "SUCCEEDED" : blocked && node.kind !== "PLAN_CHECK" && steps.get(node.id) !== "SKIPPED")) reject();
}

function validate(flow: ReleaseFlow, project: string) {
  const { graph, candidates, steps, version, state } = flow;
  if (flow.projectId !== project || !Number.isSafeInteger(version) || version < 0 || !states.includes(state) ||
      (state === "EMPTY") !== (version === 0) || !Array.isArray(candidates) || !Array.isArray(steps) ||
      participantRoles.some((role) => flow[role] !== undefined && !id(flow[role])) ||
      (flow.reason !== undefined && !line(flow.reason)) ||
      (flow.expiresAt !== undefined && (!line(flow.expiresAt) || !Number.isFinite(Date.parse(flow.expiresAt)))) ||
      (flow.digest !== undefined && !digest(flow.digest))) reject();
  if (flow.actors !== undefined) {
    const remaining = new Set(participantRoles.map((role) => flow[role]));
    if (!Array.isArray(flow.actors) || !flow.actors.length || flow.actors.length > participantRoles.length) reject();
    for (const actor of flow.actors) {
      if (!actor || !id(actor.id) || !remaining.delete(actor.id) ||
          typeof actor.username !== "string" || !/^[a-z][a-z0-9._-]{2,63}$/.test(actor.username)) reject();
    }
  }
  if (graph?.planRequired && state !== "EMPTY" && state !== "DRAFT" && state !== "ARMED") {
    if (!flow.plan || !validPlan(flow.plan) || !flow.planStatus || !planStatuses.includes(flow.planStatus)) reject();
  } else if (flow.plan !== undefined || flow.planStatus !== undefined) reject();
  if (state === "EMPTY") {
    if (graph !== undefined || flow.template !== undefined || flow.planChecks !== undefined || candidates.length || steps.length || flow.digest ||
        participantRoles.some((role) => flow[role])) reject();
    return flow;
  }
  if (!graph) reject();
  if (flow.template !== undefined) checkSelection(flow.template, graph, true);
  else checkGraph(graph);
  const active = state !== "DRAFT";
  const frozen = active && state !== "ARMED";
  const sources = memberPipelines(graph);
  if (active && !flow.template && activationIssue(graph) || frozen !== !!flow.digest ||
      new Set(steps.map((s) => s.nodeId)).size !== steps.length ||
      steps.some((s) => !progress.includes(s.state) || !graph.nodes.some((n) => n.id === s.nodeId)) ||
      new Set(candidates.map((c) => c.pipelineId)).size !== candidates.length ||
      (frozen && candidates.length !== sources.size)) reject();
  checkPlanNodes(flow, graph, frozen, sources.size);
  for (const c of candidates) {
    if (!sources.has(c.pipelineId) || !candidatePhases.includes(c.phase) || !line(c.repository) ||
        (frozen && (c.phase === "BUILT" || c.phase === "PUBLISHING")) ||
        [c.applicationId, c.deploymentId, c.runId, c.component].some((v) => v !== undefined && !id(v)) ||
        [c.attempt, c.generation, c.resourceVersion].some((v) => v !== undefined && (!Number.isSafeInteger(v) || v < 1)) ||
        (c.mergeCommit !== undefined && (!line(c.mergeCommit) || !/^[a-f0-9]{40}([a-f0-9]{24})?$/.test(c.mergeCommit))) ||
        (c.manifestDigest !== undefined && !digest(c.manifestDigest)) ||
        ((frozen || c.phase === "PUBLISHED") && (!c.runId || !c.manifestDigest || !c.mergeCommit || !c.attempt))) reject();
    if (c.handoff !== undefined) {
      const { applicationId, deploymentId, component, generation, resourceVersion } = c;
      if (!c.handoff || c.phase === "NONE" || !applicationId || !deploymentId || !component ||
          !generation || !resourceVersion || !c.manifestDigest || !c.runId || !c.mergeCommit) reject();
      checkHandoff(c.phase, c.handoff, { applicationId, deploymentId, component, generation, resourceVersion });
    }
  }
  return flow;
}

export async function releaseFlow(routes: DeliveryRoutes, project: string, credential: string, signal: AbortSignal,
  change?: { expectedVersion: number } & Command, current?: ReleaseFlow) {
  if (!id(project) || !credential) reject();
  let expectedGraph: Graph | undefined;
  if (change?.action === "SAVE") {
    if (change.template !== undefined) checkSelection(change.template, change.graph, false);
    else checkGraph(change.graph);
    if (change.graph.nodes.some(n => n.task)) expectedGraph = change.graph;
  }
  if (change?.action === "REPIN") {
    const { teamTasks, reason } = change;
    if (current?.state !== "ARMED" || !current.graph || current.projectId !== project || current.version !== change.expectedVersion ||
        !validReason(reason) || !Array.isArray(teamTasks) || !teamTasks.every(exactPin)) reject();
    const nodes = planNodes(current.graph);
    if (teamTasks.length !== nodes.length || !nodes.some((n, i) => teamTasks[i]!.version > n.task.version) ||
        nodes.some(({ task }, i) => task.id !== teamTasks[i]!.id ||
          teamTasks[i]!.version <= task.version && !samePin(task, teamTasks[i]))) reject();
    let index = 0;
    expectedGraph = { ...current.graph, nodes: current.graph.nodes.map(n => n.task ? { ...n, task: teamTasks[index++]! } : n) };
  } else if (change && change.action !== "SAVE" && current?.graph?.nodes.some(n => n.task)) expectedGraph = current.graph;
  if (change?.action === "START" && change.plan !== undefined && !validPlan(change.plan)) reject();
  const result = await requestJSON<ReleaseFlow>(routes.devops + "projects/" + project + "/release-flow", {
    signal, method: change ? "POST" : "GET",
    headers: { Authorization: "Bearer " + credential, ...(change ? {
      "Content-Type": "application/json", "Idempotency-Key": requestToken("console-")
    } : {}) },
    body: change ? JSON.stringify(change) : undefined
  });
  const flow = validate(result, project);
  if (change && expectedGraph && (!flow.graph || !sameGraph(flow.graph, expectedGraph) || flow.version !== change.expectedVersion + 1)) reject();
  if (change?.action === "REPIN" && (flow.state !== "ARMED" || flow.template || flow.author !== current?.author ||
      !flow.activatedBy || flow.reason !== change.reason)) reject();
  if (change?.action === "SAVE") {
    const selected = change.template;
    if (flow.graph?.planRequired !== change.graph.planRequired || flow.template?.templateId !== selected?.templateId ||
        flow.template?.version !== selected?.version || flow.template?.contentDigest !== selected?.contentDigest ||
        (selected && (flow.version !== change.expectedVersion + 1 || flow.state !== "DRAFT" ||
          !flow.graph || !sameGraph(flow.graph, change.graph)))) reject();
  }
  if (change?.action === "START") {
    const saved = flow.plan;
    const plan = change.plan;
    if (plan ? !saved || plan.release !== saved.release || plan.opensAt !== saved.opensAt ||
        plan.closesAt !== saved.closesAt || plan.requirements.length !== saved.requirements.length ||
        plan.requirements.some((row, i) => saved.requirements[i]?.id !== row.id || saved.requirements[i]?.version !== row.version)
      : saved !== undefined) reject();
  }
  if (change && (change.action === "APPROVE" || change.action === "REJECT") &&
      (flow.digest !== change.digest || flow.version !== change.expectedVersion + 1 ||
        (change.action === "APPROVE" ? flow.state !== "APPROVED" || !flow.approvedBy :
          flow.state !== "REJECTED" || flow.approvedBy !== undefined))) reject();
  return flow;
}

export const releaseActions = ["edit", "activate", "start", "review", "execute", "cancel", "reset", "rollback"] as const;
export type ReleasePermissions = {
  projectId: string; version: number; mode: "PREVIEW" | "ENFORCED"; pipelineCount: number;
  currentAction: "devops.pipeline.activate" | "devops.project.create"; currentGranted: boolean;
  permissions: { action: `devops.release.${typeof releaseActions[number]}`; granted: boolean }[];
};

const unavailableReviews = ["NONE", "SELF", "DENIED", "CLOSED", "EXPIRED", "BLOCKED"] as const;
export type ReviewBatch = ReleaseFlow & { state: "WAITING_APPROVAL"; digest: string; expiresAt: string };
export type ReviewLink = Pick<ReviewBatch, "projectId" | "version" | "digest" | "expiresAt">;
export type ReleaseReview = Pick<ReleasePermissions, "projectId" | "version" | "mode"> & (
  | { status: "READY"; flow: ReviewBatch }
  | { status: typeof unavailableReviews[number]; flow?: never }
);

export async function releaseReview(routes: DeliveryRoutes, project: string, credential: string, signal: AbortSignal) {
  if (!id(project) || !credential) reject();
  const { body, status } = await requestJSONResponse<ReleaseReview>(
    routes.devops + "projects/" + project + "/release-review",
    { signal, method: "GET", headers: { Authorization: "Bearer " + credential } }
  );
  if (status !== 200 || !body || body.projectId !== project || !Number.isSafeInteger(body.version) || body.version < 0 ||
      (body.mode !== "PREVIEW" && body.mode !== "ENFORCED")) reject();
  if (body.status !== "READY") {
    if (!unavailableReviews.includes(body.status) || Object.keys(body).length !== 4) reject();
    return body;
  }
  if (Object.keys(body).length !== 5 || !body.flow) reject();
  const flow = validate(body.flow, project);
  if (flow.version !== body.version || !isReviewBatch(flow)) reject();
  return body;
}

export function isReviewBatch(flow: ReleaseFlow): flow is ReviewBatch {
  return flow.state === "WAITING_APPROVAL" && !!flow.digest && !!flow.expiresAt &&
    (!flow.plan || flow.planStatus === "UPCOMING" || flow.planStatus === "OPEN") &&
    /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)$/.test(flow.expiresAt) &&
    !!flow.author && !!flow.activatedBy && !!flow.startedBy && flow.approvedBy === undefined &&
    flow.candidates.every((c) => c.phase === "PUBLISHED" && !!c.applicationId && !!c.deploymentId && !!c.generation);
}

export async function releasePermissions(routes: DeliveryRoutes, saved: ReleaseFlow, credential: string, signal: AbortSignal) {
  if (!id(saved.projectId) || !credential) reject();
  const { body, status } = await requestJSONResponse<ReleasePermissions>(
    routes.devops + "projects/" + saved.projectId + "/release-permissions",
    { signal, method: "GET", headers: { Authorization: "Bearer " + credential } }
  );
  if (status !== 200 || !body || Object.keys(body).length !== 7 || (body.mode !== "PREVIEW" && body.mode !== "ENFORCED") ||
      body.projectId !== saved.projectId || !Number.isSafeInteger(body.version) || body.version < 0 ||
      !Number.isSafeInteger(body.pipelineCount) || body.pipelineCount < 0 || typeof body.currentGranted !== "boolean" ||
      body.currentAction !== (body.pipelineCount ? "devops.pipeline.activate" : "devops.project.create") ||
      !Array.isArray(body.permissions) || body.permissions.length !== releaseActions.length ||
      body.permissions.some((entry, index) => !entry || Object.keys(entry).length !== 2 ||
        entry.action !== "devops.release." + releaseActions[index] || typeof entry.granted !== "boolean")) reject();
  if (body.version !== saved.version) return "changed";
  if (body.pipelineCount !== memberPipelines(saved.graph).size) reject();
  return body;
}

export async function enforceReleasePermissions(routes: DeliveryRoutes, saved: ReleaseFlow, credential: string,
  signal: AbortSignal, confirmProjectId: string, key: string) {
  const { projectId, version, state } = saved;
  if (!id(projectId) || confirmProjectId !== projectId || !credential || !key ||
      (state !== "EMPTY" && state !== "DRAFT") || !Number.isSafeInteger(version) || version < 0) reject();
  const { body, status } = await requestJSONResponse<Pick<ReleasePermissions, "projectId" | "version" | "mode">>(
    routes.devops + "projects/" + projectId + "/release-permissions", {
      signal, method: "POST",
      headers: { Authorization: "Bearer " + credential, "Content-Type": "application/json", "Idempotency-Key": key },
      body: JSON.stringify({ action: "ENFORCE", expectedVersion: version, confirmProjectId })
    }
  );
  // Enforcing project permissions does not change the saved graph or its version.
  if (status !== 200 || !body || Object.keys(body).length !== 3 || body.projectId !== projectId ||
      body.version !== version || body.mode !== "ENFORCED") reject();
  return body.mode;
}
