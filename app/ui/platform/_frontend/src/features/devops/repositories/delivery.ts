import { validRequirementId, validText } from "../domain/requirement";
import { HttpProblem, requestJSON, requestJSONResponse } from "@/infrastructure/http/jsonRequest";
import { checkLogPage, followRunLog, followsLogPosition, logFilter, type LogHistory, type LogNode, type LogPage, type LogPair, type LogPosition } from "./runLogStream";

export const pipelineID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const run = /^pipeline-run-[a-f0-9]{48}$/;
export const commit = /^[a-f0-9]{40}([a-f0-9]{24})?$/;
const digest = /^sha256:[a-f0-9]{64}$/;

type Destination = {
  scope: { tenantId: string }; projectId: string; pipelineId: string; repository: string;
  package?: string; revisionDigest: string; registryPin?: string;
};
type Candidate = { trialDigest?: string; inputDigest?: string; runId: string; changeNumber: number; headCommit: string; mergeCommit: string; revisionDigest: string };
type BuildResult = { sourceDigest: string; binaryDigest: string; manifestDigest: string; toolchain: string };
export type Artifact = {
  id: string; manifestDigest: string; input: {
    inputDigest?: string; runId: string; mergeCommit: string; destination: Destination; sourceDigest?: string; toolchain?: string;
  };
};
export type BuildCommand = {
  executorId: string; profileDigest: string; revisionDigest: string; package: string;
  deploy: boolean; paused: boolean; expectedVersion: number;
};
export type SlotStatus = {
  id: string; version: number; online: boolean; ready: boolean; lastSeen: string; command: BuildCommand;
};
export function checkSlot(slot: SlotStatus, revision: string) {
  const c = slot.command;
  if (!valid(pipelineID,slot.id) || slot.id !== c.executorId || !positive(slot.version) || c.expectedVersion !== slot.version - 1 ||
    !digest.test(c.profileDigest) || c.revisionDigest !== revision || !digest.test(revision) ||
    typeof c.package !== "string" || (c.package !== "" && !/^\.\/cmd\/[a-zA-Z0-9][\w-]{0,62}$/.test(c.package)) ||
    ![c.paused, c.deploy, slot.online, slot.ready].every((v) => typeof v === "boolean") ||
    (slot.ready && (!slot.online || c.paused)) || !Number.isFinite(Date.parse(slot.lastSeen))) reject();
}

export type Timeline = {
  deploymentHeld?: boolean;
  flows: ChangeFlow[];
  executor?: SlotStatus;
  projectId: string;
  pipelineId: string;
  revisionDigest: string;
  enrollment?: { destination: Destination; target?: { applicationId: string; deploymentId: string; component: string; generation: number; resourceVersion: number } };
  checks: { runId: string; state: typeof states[number]; changeNumber: number; headCommit: string; updatedAt: string }[];
  rollbackRequest?: { runId: string; version: number; artifactId: string; deploymentId: string; generation: number; previousRevisionId: string };
  deliveries: Delivery[];
  artifacts: Artifact[];
};

export const states = ["QUEUED", "FETCHING", "VERIFYING", "REPORTING", "SUCCEEDED", "FAILED", "CANCELLED", "RECONCILING", "MANUAL_INTERVENTION"] as const;
export const phases = ["PENDING", "BUILDING", "BUILT", "PUBLISHING", "BUILD_FAILED", "PUBLISH_FAILED", "SUPERSEDED", "PUBLISHED",
  "DEPLOYING", "DEPLOYED", "DEPLOY_FAILED", "ROLLING_BACK", "ROLLED_BACK", "ROLLBACK_FAILED"] as const;
type DeliveryPhase = typeof phases[number];
type Delivery = { version: number; candidate: Candidate; attempt: number; observedAt: string } & (
  | { phase: "BUILT"; build: BuildResult; artifact?: never; handoff?: never }
  | { phase: Exclude<DeliveryPhase, "BUILT">; build?: never; artifact?: Artifact; handoff?: ApplicationDelivery }
);
type Target = NonNullable<Timeline["enrollment"]>["target"];
export const stages = ["CHECK", "MERGE", "BUILD", "PUBLISH", "DEPLOY", "ROLLBACK"] as const;
const stageStates = ["WAITING", "RUNNING", "SUCCEEDED", "FAILED", "CANCELLED", "BLOCKED", "SKIPPED"] as const;
const reasons = ["CHECK_FAILED", "CHECK_CANCELLED", "MANUAL_INTERVENTION", "REPLAY_ONLY", "REVISION_CHANGED",
  "NOT_ENROLLED", "AWAITING_MERGE", "EXECUTOR_PAUSED", "EXECUTOR_OFFLINE", "EXECUTOR_NOT_READY", "BUILD_FAILED",
  "PUBLISH_FAILED", "SUPERSEDED", "DEPLOY_FAILED", "ROLLBACK_REQUESTED", "ROLLBACK_FAILED", "JOINT_RELEASE_PENDING",
  "PUBLICATION_AUTHORIZATION_REQUIRED"] as const;
export type ChangeFlow = {
  runId: string; changeNumber: number; headCommit: string; revisionDigest: string;
  checkState: typeof states[number]; startedAt: string; updatedAt: string; completedAt?: string;
  replayOfRunId?: string; reason?: typeof reasons[number];
  stages: { key: typeof stages[number]; state: typeof stageStates[number] }[];
  history: { version: number; phase: Exclude<typeof phases[number], "PENDING">; attempt: number; observedAt: string; handoff?: ApplicationDelivery }[];
};
const valid = (pattern: RegExp, input: unknown) => typeof input === "string" && pattern.test(input);
const positive = (n: number) => Number.isSafeInteger(n) && n > 0;
function reject(): never { throw new Error("INVALID_DELIVERY_TIMELINE"); }

const timestamp = (value: string) => valid(/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)$/, value) &&
  Number.isFinite(Date.parse(value));

export function checkHandoff(phase: DeliveryPhase, h: ApplicationDelivery | undefined, target?: Target) {
  const hosting = ["DEPLOYING", "DEPLOYED", "DEPLOY_FAILED", "ROLLING_BACK", "ROLLED_BACK", "ROLLBACK_FAILED"].includes(phase);
  const rollback = ["ROLLING_BACK", "ROLLED_BACK", "ROLLBACK_FAILED"].includes(phase);
  if (hosting !== Boolean(h)) reject();
  if (h) {
    if (!target || !positive(h.sourceGeneration) || h.sourceGeneration < target.generation || !positive(h.generation) ||
        h.generation !== h.sourceGeneration + (rollback ? 2 : 1) || !positive(h.expectedResourceVersion) ||
        h.expectedResourceVersion < target.resourceVersion || !valid(pipelineID, h.previousRevisionId)) reject();
    if (["DEPLOYING", "ROLLING_BACK"].includes(phase)) {
      if (h.operationId !== undefined || h.applicationRevisionId !== undefined || h.observedResourceVersion !== undefined) reject();
    } else if (!valid(pipelineID, h.operationId) || !valid(pipelineID, h.applicationRevisionId) ||
        !positive(h.observedResourceVersion ?? 0) || (h.observedResourceVersion ?? 0) <= h.expectedResourceVersion ||
        rollback !== (h.applicationRevisionId === h.previousRevisionId)) reject();
  }
  return hosting;
}

export function sameHandoff(a?: ApplicationDelivery, b?: ApplicationDelivery) {
  return a === b || Boolean(a && b && a.sourceGeneration === b.sourceGeneration && a.generation === b.generation &&
    a.expectedResourceVersion === b.expectedResourceVersion && a.previousRevisionId === b.previousRevisionId &&
    a.operationId === b.operationId && a.applicationRevisionId === b.applicationRevisionId &&
    a.observedResourceVersion === b.observedResourceVersion);
}

function checkFlow(flow: ChangeFlow, item?: Delivery, target?: Target) {
  const { runId, stages: steps, history, reason, replayOfRunId } = flow;
  if (!states.includes(flow.checkState) || !valid(digest, flow.revisionDigest) ||
      !timestamp(flow.startedAt) || !timestamp(flow.updatedAt) || (flow.completedAt !== undefined && !timestamp(flow.completedAt)) ||
      (reason !== undefined && !reasons.includes(reason)) ||
      (replayOfRunId !== undefined && (!valid(run, replayOfRunId) || replayOfRunId === runId)) ||
      !Array.isArray(steps) || steps.length !== stages.length ||
      steps.some((step, index) => step.key !== stages[index] || !stageStates.includes(step.state)) ||
      !Array.isArray(history) || history.length > 13 || history.length !== (item?.version ?? 0)) reject();

  if ((reason === "PUBLICATION_AUTHORIZATION_REQUIRED") !== (item?.phase === "BUILT")) reject();
  if (item?.phase === "PUBLISHING" && reason !== undefined) reject();
  if ((item?.phase === "BUILT" || item?.phase === "PUBLISHING") && steps.some(({ key, state }) =>
    (key === "BUILD" && state !== "SUCCEEDED") || (key === "PUBLISH" && state !== (item.phase === "BUILT" ? "BLOCKED" : "RUNNING")) ||
    ((key === "DEPLOY" || key === "ROLLBACK") && !["SKIPPED", "WAITING", "BLOCKED"].includes(state)))) reject();
  if (item) {
    const { candidate } = item;
    const last = history.at(-1);
    if (!sameHandoff(last?.handoff, item.handoff) || replayOfRunId || flow.checkState !== "SUCCEEDED" || candidate.headCommit !== flow.headCommit ||
        candidate.changeNumber !== flow.changeNumber || candidate.revisionDigest !== flow.revisionDigest ||
        (last ? last.phase !== item.phase || last.attempt !== item.attempt || last.observedAt !== item.observedAt :
          item.phase !== "PENDING" || item.attempt !== 0)) reject();
  }
  let deployed: ApplicationDelivery | undefined;
  for (const [index, event] of history.entries()) {
    checkHandoff(event.phase, event.handoff, target);
    const previous = history[index - 1];
    if ("build" in event || (event.phase === "BUILT" && (previous?.phase !== "BUILDING" || previous.attempt !== event.attempt)) ||
        (event.phase === "PUBLISHING" && (previous?.phase !== "BUILDING" && previous?.phase !== "BUILT" || previous.attempt !== event.attempt)) ||
        (event.phase === "PUBLISHED" && (previous?.phase !== "PUBLISHING" || previous.attempt !== event.attempt))) reject();
    if (event.phase === "DEPLOYED" || event.phase === "DEPLOY_FAILED") deployed = event.handoff;
    if (event.phase.startsWith("ROLL") && (!deployed || event.handoff?.sourceGeneration !== deployed.sourceGeneration ||
        event.handoff.previousRevisionId !== deployed.previousRevisionId || event.handoff.expectedResourceVersion !== deployed.observedResourceVersion)) reject();
    if (event.version !== index + 1 || phases.indexOf(event.phase) <= 0 || !positive(event.attempt) ||
        event.attempt > 3 || !timestamp(event.observedAt)) reject();
  }
}

export function checkTarget(target?: Target) {
  if (target !== undefined && (!target || !positive(target.generation) || !positive(target.resourceVersion) ||
      ![target.applicationId, target.deploymentId, target.component].every((id) => valid(pipelineID, id)))) reject();
}

export function validRepository(repository: string) {
  return valid(/^team\/[a-z0-9]+([._-][a-z0-9]+)*$/, repository) && repository.length <= 128;
}

function validDestination(d: Destination, tenant: string, project: string, pipeline: string) {
  return d.scope.tenantId === tenant && d.projectId === project && d.pipelineId === pipeline &&
    valid(digest, d.revisionDigest) && (d.registryPin === undefined || valid(digest, d.registryPin)) &&
    validRepository(d.repository);
}

function validArtifact(artifact: Artifact, tenant: string, project: string, pipeline: string) {
  return valid(/^artifact-[0-9a-f]{64}$/, artifact.id) && valid(digest, artifact.manifestDigest) &&
    valid(run, artifact.input.runId) && valid(commit, artifact.input.mergeCommit) &&
    validDestination(artifact.input.destination, tenant, project, pipeline);
}

function checkDelivery(item: Delivery, tenant: string, project: string, pipeline: string, revision: string, target?: Target) {
  const c = item.candidate;
  const hosting = checkHandoff(item.phase, item.handoff, target);
  const build = item.build;
  if (c.trialDigest !== undefined && (!valid(digest, c.trialDigest) ||
      (build && build.sourceDigest !== c.trialDigest) ||
      (item.artifact && item.artifact.input?.sourceDigest !== c.trialDigest))) reject();
  if (item.phase === "BUILT") {
    if (!build || Object.keys(build).length !== 4 ||
        ![build.sourceDigest, build.binaryDigest, build.manifestDigest, build.toolchain].every((value) => valid(digest, value))) reject();
  } else if (build !== undefined) reject();
  if (!phases.includes(item.phase) || !Number.isSafeInteger(item.attempt) || item.attempt < 0 || item.attempt > 3 ||
      !valid(run, c.runId) || c.revisionDigest !== revision || !positive(c.changeNumber) ||
      !valid(commit, c.headCommit) || !valid(commit, c.mergeCommit) || !timestamp(item.observedAt) ||
      (item.phase === "PUBLISHED" || hosting) !== Boolean(item.artifact) || (item.artifact &&
      (!validArtifact(item.artifact, tenant, project, pipeline) || item.artifact.input.runId !== c.runId ||
       item.artifact.input.mergeCommit !== c.mergeCommit || item.artifact.input.destination.revisionDigest !== c.revisionDigest))) reject();
}

export type ProjectChange = Pick<ChangeFlow, "runId" | "changeNumber" | "headCommit" | "revisionDigest" | "checkState" |
  "startedAt" | "updatedAt" | "replayOfRunId"> & { pipelineId: string; repositoryBindingId: string; inputDigest: string };
export function isOriginalCheck(source: ProjectChange, replay: ProjectChange) {
  return !source.replayOfRunId && source.runId === replay.replayOfRunId &&
    source.pipelineId === replay.pipelineId && source.repositoryBindingId === replay.repositoryBindingId &&
    source.inputDigest === replay.inputDigest && source.revisionDigest === replay.revisionDigest &&
    source.changeNumber === replay.changeNumber && source.headCommit === replay.headCommit &&
    ["SUCCEEDED", "FAILED", "CANCELLED", "MANUAL_INTERVENTION"].includes(source.checkState);
}

export type ChangeReference = Pick<ProjectChange, "pipelineId" | "runId" | "inputDigest">;
export function validReference(ref: ChangeReference) {
  return !!ref && valid(pipelineID, ref.pipelineId) && valid(run, ref.runId) && valid(digest, ref.inputDigest);
}
export type ChangeFilters = { repositoryBindingId?: string; gitLab?: { binding: string; digest: string }; q: string; status: ChangeFlow["checkState"] | ""; pipelineId: string };
type ChangeScope = { scope: { tenantId: string }; projectId: string };
export type ChangePage = ChangeScope & { changeNumber?: number; bindingDigest?: string; items: ProjectChange[]; nextAfter?: string };
export const checkReasons = {
  QUEUED: ["EVENT_ADMITTED"], FETCHING: [], VERIFYING: [], REPORTING: [],
  SUCCEEDED: ["COMPLETED"], FAILED: ["SOURCE_UNAVAILABLE", "COMMIT_MISMATCH", "EXECUTOR_UNAVAILABLE",
    "VERIFICATION_FAILED", "DEADLINE_EXCEEDED", "REPORT_UNAVAILABLE", "REPORT_CONFLICT"],
  CANCELLED: ["CANCELLED"], RECONCILING: ["EXTERNAL_EFFECT_UNCERTAIN"], MANUAL_INTERVENTION: ["RECONCILIATION_EXHAUSTED"]
} as const satisfies Record<ChangeFlow["checkState"], readonly string[]>;

export type CheckIssue = {
  stage: "RECEIVE" | "FETCH" | "VERIFY" | "REPORT";
  reason: typeof checkReasons["FAILED" | "RECONCILING" | "MANUAL_INTERVENTION" | "CANCELLED"][number];
  mergeConflict?: true;
};

// A negative verification may be reported successfully and settle at REPORT.
// The stage alone never identifies the failure.
export function needsCheckIssue(state: ChangeFlow["checkState"]) {
  return ["FAILED", "CANCELLED", "RECONCILING", "MANUAL_INTERVENTION"].includes(state);
}
export function validCheckIssue(state: ChangeFlow["checkState"], issue?: CheckIssue) {
  if (issue === undefined) return !needsCheckIssue(state);
  if (!issue || !Object.hasOwn(checkReasons, state) || !(checkReasons[state] as readonly string[]).includes(issue.reason)) return false;
  const { stage, reason, mergeConflict } = issue;
  if (mergeConflict !== undefined && !(mergeConflict === true && stage === "FETCH" && reason === "SOURCE_UNAVAILABLE")) return false;
  switch (reason) {
    case "SOURCE_UNAVAILABLE": case "COMMIT_MISMATCH": return stage === "FETCH";
    case "EXECUTOR_UNAVAILABLE": return stage === "VERIFY";
    case "VERIFICATION_FAILED": return stage === "VERIFY" || stage === "REPORT";
    case "DEADLINE_EXCEEDED": case "CANCELLED": return ["RECEIVE", "FETCH", "VERIFY", "REPORT"].includes(stage);
    case "REPORT_CONFLICT": case "REPORT_UNAVAILABLE": case "EXTERNAL_EFFECT_UNCERTAIN": case "RECONCILIATION_EXHAUSTED":
      return stage === "REPORT";
    default: return false;
  }
}

export type TaskPointer = { id: string; nodeId: string; instanceId: string };
function instanceTask(value: Pick<TaskPointer, "id" | "instanceId">) {
  return !!value && valid(/^task-[a-f0-9]{32}$/, value.id) && valid(/^instance-[a-f0-9]{64}$/, value.instanceId);
}
export function validTaskPointer(value: TaskPointer) {
  return instanceTask(value) && valid(pipelineID, value.nodeId);
}
export type WorkflowTask = Pick<TaskPointer, "id" | "instanceId"> & {
  title: string;
  requirement?: { id: string; title: string; version: number; latestVersion: number };
};
type RunTask = WorkflowTask & { nodeId: string };
export function validWorkflowTask(task: WorkflowTask) {
  return instanceTask(task) && typeof task.title === "string" && !!task.title.trim() && [...task.title].length <= 120;
}
export function validAssignment(assigned: NonNullable<WorkflowTask["requirement"]>) {
  return !!assigned && validRequirementId(assigned.id) && validText("title", assigned.title) &&
    positive(assigned.version) && positive(assigned.latestVersion) && assigned.latestVersion >= assigned.version;
}
type RunWorkflow = Pick<TaskPointer, "instanceId" | "nodeId"> & {
  runId: string; inputDigest: string; repositoryBindingDigest: string;
};
export type ChangeEvidence = ChangeScope & { workflow?: RunWorkflow; task?: RunTask; issue?: CheckIssue; gitLab?: import("./repositoryBindings").GitLabWeb } & Pick<ProjectChange, "pipelineId" | "repositoryBindingId" | "inputDigest"> &
  { flow: ChangeFlow; delivery?: Delivery; target?: Target };

// GitLab shorthand is exact. Keep "MR #..." as the existing free-text search.
export function exactMR(text: string) {
  const digits = /^(?:(?:mr\s*)?!|#)(\d+)$/i.exec(text.trim())?.[1];
  if (!digits) return;
  const n = Number(digits);
  return n > 0 && Number.isSafeInteger(n) && String(n) === digits ? n : null;
}

export const looksLikeAddress = (value: string) => /[\/\\@?&=]|^https?:/i.test(value.trim());
export const validSearch = (q: string) => /^[\x20-\x7e]{0,96}$/.test(q) && !looksLikeAddress(q) && exactMR(q) !== null;

export function validMRScope(filters: ChangeFilters) {
  const link = filters.gitLab;
  return link === undefined || (!!link && valid(pipelineID, link.binding) && valid(digest, link.digest) &&
    (filters.repositoryBindingId === undefined || filters.repositoryBindingId === link.binding) &&
    !!exactMR(filters.q));
}
export const validCursor = (value: string) => valid(/^pipeline-run-[a-f0-9]{48}\.[a-f0-9]{64}$/, value);

// Keep fractional seconds when the source uses microsecond timestamps.
function instant(value: string) {
  const subsecond = value.match(/\.(\d+)/)?.[1] ?? "";
  return Math.floor(Date.parse(value) / 1000) + ":" + subsecond.replace(/0+$/, "");
}

function checkChange(row: ProjectChange) {
  if (!validReference(row) || !valid(pipelineID, row.repositoryBindingId) ||
      !positive(row.changeNumber) || !valid(commit, row.headCommit) || !valid(digest, row.revisionDigest) ||
      !states.includes(row.checkState) || !timestamp(row.startedAt) || !timestamp(row.updatedAt) ||
      (row.replayOfRunId !== undefined && (!valid(run, row.replayOfRunId) || row.replayOfRunId === row.runId))) reject();
}

// Check and delivery windows are independent. Only immutable run IDs join them.
function checkFlows({ flows, checks, deliveries, rollbackRequest, enrollment, artifacts }: Timeline) {
  if (!Array.isArray(flows) || flows.length > 48) reject();
  const byCheck = new Map(checks.map((check) => [check.runId, check]));
  const byDelivery = new Map(deliveries.map((item) => [item.candidate.runId, item]));
  if (artifacts.some((artifact) => {
    const phase = byDelivery.get(artifact.input.runId)?.phase;
    return phase === "BUILT" || phase === "PUBLISHING";
  })) reject();
  if (checks.length !== byCheck.size || deliveries.length !== byDelivery.size ||
      (rollbackRequest && rollbackRequest.runId !== deliveries[0]?.candidate.runId)) reject();
  for (const flow of flows) {
    const { runId } = flow;
    const check = byCheck.get(runId);
    const item = byDelivery.get(runId);
    if ((!check && !item) || (check && (check.headCommit !== flow.headCommit || check.changeNumber !== flow.changeNumber ||
        check.state !== flow.checkState))) reject();
    checkFlow(flow, item, enrollment?.target);
    byCheck.delete(runId);
    byDelivery.delete(runId);
  }
  if (byCheck.size || byDelivery.size) reject();
}

// The installed shell selects a fixed gateway at build time. Browser input and
// inventory metadata can never supply a URL for the user credential.
export type DeliveryRoutes =
  | { devops: "/api/platform/devops/v1/"; hosting: "/api/platform/paas/v1/" }
  | { devops: "/api/devops/v1/"; hosting: "/api/paas/v1/" };
export const installedRoutes: DeliveryRoutes = { devops: "/api/platform/devops/v1/", hosting: "/api/platform/paas/v1/" };

export type TimingReference = Pick<ChangeEvidence, "scope" | "projectId" | "pipelineId" | "inputDigest" | "issue"> & {
  flow: Pick<ChangeFlow, "runId" | "changeNumber" | "checkState" | "startedAt" | "completedAt" | "revisionDigest"> & Partial<Pick<ChangeFlow, "headCommit">>;
};
export type WorkbenchRun = Pick<ChangeEvidence, "scope" | "projectId" | "pipelineId" | "flow">;
export function changeResource(routes: DeliveryRoutes, e: TimingReference, resource: "timing"): string;
export function changeResource(routes: DeliveryRoutes, e: ChangeEvidence, resource: "supply-chain" | "sbom"): string;
export function changeResource(routes: DeliveryRoutes, e: TimingReference | ChangeEvidence, resource: "supply-chain" | "sbom" | "timing") {
  if (!e.scope.tenantId || !pipelineID.test(e.projectId) || (resource !== "timing" && (!("delivery" in e) || !e.delivery?.artifact)) ||
      !validReference({ pipelineId: e.pipelineId, runId: e.flow.runId, inputDigest: e.inputDigest })) {
    throw new Error("INVALID_CHANGE_REFERENCE");
  }
  return routes.devops + "projects/" + e.projectId + "/changes/" + e.flow.runId + "/" + resource +
    "?pipelineId=" + encodeURIComponent(e.pipelineId);
}

export async function readNodeLog(routes: DeliveryRoutes, credential: string, runId: string, node: LogNode,
  previous: LogPosition | undefined, signal: AbortSignal) {
  if (!valid(run, runId)) reject();
  if (previous && (previous.nodeId !== node.nodeId || previous.attempt !== node.attempt || previous.step.kind !== node.task)) reject();
  const cursor = previous?.sequence ?? 0;
  const { body, status } = await requestJSONResponse<LogPage>(
    routes.devops + "runs/" + runId + "/logs?afterSequence=" + cursor + logFilter(node),
    { signal, headers: { Authorization: "Bearer " + credential } });
  if (status !== 200) reject();
  checkLogPage(body, runId, cursor, node);
  const first = body.chunks[0];
  if (previous ? !body.truncated && (!first || !followsLogPosition(previous, first)) :
      first && first.nodeSequence !== 1) reject();
  const last = body.chunks.at(-1);
  return {
    content: body.chunks.map(chunk => chunk.content).join(""),
    expired: body.truncated,
    next: body.hasMore && last ? { sequence: last.sequence, nodeSequence: last.nodeSequence, step: last.step, nodeId: last.nodeId, attempt: last.attempt } : undefined
  };
}

export function deliveryClient(tenant: string, credential: string, routes: DeliveryRoutes) {
  const read = <T,>(resource: string, signal: AbortSignal) =>
    requestJSON<T>(routes.devops + resource, { signal, headers: { Authorization: "Bearer " + credential } });
  async function readChange(project: string, pipelineId: string, runId: string, signal: AbortSignal, replayId?: string) {
    if (!tenant || !valid(pipelineID, project) || !valid(pipelineID, pipelineId) || !valid(run, runId) ||
        (replayId !== undefined && !valid(run, replayId))) reject();
    const path = replayId ? replayId + "/original" : runId;
    const detail = await read<ChangeEvidence>("projects/" + project + "/changes/" + path +
      "?pipelineId=" + encodeURIComponent(pipelineId), signal);
    const { flow, delivery, target, inputDigest } = detail;
    if (detail.scope.tenantId !== tenant || detail.projectId !== project || detail.pipelineId !== pipelineId ||
        flow.runId !== runId) reject();
    checkChange({ ...flow, pipelineId, repositoryBindingId: detail.repositoryBindingId, inputDigest });
    checkTarget(target);
    if (delivery !== undefined) {
      checkDelivery(delivery, tenant, project, pipelineId, flow.revisionDigest, target);
      if (delivery.candidate.runId !== runId || delivery.candidate.inputDigest !== inputDigest ||
          (delivery.artifact && delivery.artifact.input.inputDigest !== inputDigest)) reject();
    }
    checkFlow(flow, delivery, target);
    if (detail.issue !== undefined && !validCheckIssue(flow.checkState, detail.issue)) reject();
    const task = detail.task;
    if (task !== undefined && (flow.replayOfRunId || !validWorkflowTask(task) || !valid(pipelineID, task.nodeId))) delete detail.task;
    const parent = detail.workflow;
    if (parent !== undefined && (!parent || flow.replayOfRunId || Object.keys(parent).length !== 5 ||
        parent.runId !== flow.runId || parent.inputDigest !== inputDigest || !valid(digest, parent.repositoryBindingDigest) ||
        !valid(/^instance-[a-f0-9]{64}$/, parent.instanceId) || !valid(/^[a-zA-Z][a-zA-Z0-9_-]{0,31}$/, parent.nodeId) ||
        detail.task && (parent.nodeId !== detail.task.nodeId || parent.instanceId !== detail.task.instanceId))) delete detail.workflow;
    const assigned = detail.task?.requirement;
    if (detail.task && assigned !== undefined && !validAssignment(assigned)) delete detail.task.requirement;
    if (detail.gitLab && (detail.gitLab.repositoryBindingId !== detail.repositoryBindingId ||
        typeof detail.gitLab.repositoryPath !== "string")) delete detail.gitLab;
    return detail;
  }
  // Workbench summaries omit the input digest. Resolve it against the same
  // immutable source before requesting the admitted graph, even for a live run.
  function matchesRun(flow: ChangeFlow, row: Pick<ChangeFlow, "headCommit" | "changeNumber" | "revisionDigest" | "replayOfRunId" | "startedAt">) {
    return flow.headCommit === row.headCommit && flow.changeNumber === row.changeNumber &&
      flow.revisionDigest === row.revisionDigest && flow.replayOfRunId === row.replayOfRunId &&
      instant(row.startedAt) === instant(flow.startedAt);
  }
  async function runEvidence(row: WorkbenchRun, signal: AbortSignal) {
    if (row.scope.tenantId !== tenant) reject();
    const detail = await readChange(row.projectId, row.pipelineId, row.flow.runId, signal);
    if (!matchesRun(detail.flow, row.flow)) reject();
    return detail;
  }
  return {
    async timeline(id: string, project: string, signal: AbortSignal) {
      if (!tenant || !pipelineID.test(id) || !pipelineID.test(project)) reject();
      const result = await read<Timeline>("pipelines/" + id + "/delivery?view=workbench", signal);
      const hasRevision = (result.revisionDigest === "" || valid(digest, result.revisionDigest));
      if (result.pipelineId !== id || result.projectId !== project || !hasRevision ||
          (result.deploymentHeld !== undefined && typeof result.deploymentHeld !== "boolean") ||
          [result.checks, result.artifacts, result.deliveries].some((rows) => !Array.isArray(rows) || rows.length > 24)) reject();
      if (result.enrollment && (!validDestination(result.enrollment.destination, tenant, project, id) || result.enrollment.destination.revisionDigest !== result.revisionDigest)) reject();
      if (result.executor) {
        checkSlot(result.executor, result.revisionDigest);
        if (!result.enrollment || result.executor.command.deploy !== Boolean(result.enrollment.target) ||
            result.executor.command.package !== (result.enrollment.destination.package ?? "")) reject();
      }
      for (const check of result.checks) {
        if (!states.includes(check.state) || !positive(check.changeNumber) || !valid(commit, check.headCommit) ||
            !valid(run, check.runId) || !Number.isFinite(Date.parse(check.updatedAt))) reject();
      }
      if (!result.artifacts.every((a) => validArtifact(a, tenant, project, id))) reject();
      const target = result.enrollment?.target;
      checkTarget(target);
      for (const item of result.deliveries) {
        if (!result.enrollment || (item.artifact &&
            item.artifact.input.destination.repository !== result.enrollment.destination.repository)) reject();
        checkDelivery(item, tenant, project, id, result.revisionDigest, target);
      }
      checkFlows(result);
      return result;
    },
    async changes(project: string, filters: ChangeFilters, after: string | undefined, signal: AbortSignal) {
      const { pipelineId, status, gitLab } = filters;
      const repositoryBindingId = gitLab?.binding ?? filters.repositoryBindingId;
      const q = filters.q.trim();
      const number = exactMR(q);
      if (!tenant || !valid(pipelineID, project) || (pipelineId && !valid(pipelineID, pipelineId)) ||
          (repositoryBindingId !== undefined && !valid(pipelineID, repositoryBindingId)) ||
          (after !== undefined && !validCursor(after)) || !validSearch(filters.q) || !validMRScope(filters) || (status && !states.includes(status))) reject();
      const query = new URLSearchParams();
      if (after) query.set("after", after);
      if (pipelineId) query.set("pipelineId", pipelineId);
      if (repositoryBindingId) query.set("repositoryBindingId", repositoryBindingId);
      if (gitLab) query.set("bindingDigest", gitLab.digest);
      if (number) query.set("changeNumber", String(number));
      else if (q) query.set("q", q);
      if (status) query.set("status", status);
      const page = await read<ChangePage>("projects/" + project + "/changes" + (query.size ? "?" + query : ""), signal);
      if (page.changeNumber !== number || page.bindingDigest !== gitLab?.digest) reject();
      if (page.scope.tenantId !== tenant || page.projectId !== project || !Array.isArray(page.items) || page.items.length > 20 ||
          (page.nextAfter !== undefined && (!validCursor(page.nextAfter) || page.nextAfter === after || !page.items.length))) reject();
      const seen = new Set<string>();
      for (const row of page.items) {
        checkChange(row);
        if (seen.has(row.runId) || (number && row.changeNumber !== number) || (repositoryBindingId && row.repositoryBindingId !== repositoryBindingId) ||
            (pipelineId && pipelineId !== row.pipelineId) || (status && status !== row.checkState)) reject();
        seen.add(row.runId);
      }
      return page;
    },
    async change(project: string, row: ProjectChange | ChangeReference, signal: AbortSignal) {
      if (!validReference(row)) reject();
      if ("repositoryBindingId" in row) checkChange(row);
      const detail = await readChange(project, row.pipelineId, row.runId, signal);
      if (detail.inputDigest !== row.inputDigest || ("repositoryBindingId" in row &&
          (detail.repositoryBindingId !== row.repositoryBindingId || !matchesRun(detail.flow, row)))) reject();
      return detail;
    },
    async originalChange(project: string, replay: ProjectChange, signal: AbortSignal) {
      checkChange(replay);
      if (!replay.replayOfRunId) reject();
      const detail = await readChange(project, replay.pipelineId, replay.replayOfRunId, signal, replay.runId);
      const { flow, pipelineId, repositoryBindingId, inputDigest } = detail;
      if (!isOriginalCheck({ ...flow, pipelineId, repositoryBindingId, inputDigest }, replay) ||
          !flow.completedAt || Date.parse(flow.completedAt) > Date.parse(replay.startedAt)) reject();
      return detail;
    },
    async taskEvidence(project: string, row: Omit<ProjectChange, "updatedAt" | "checkState">, signal: AbortSignal) {
      if (!validReference(row)) reject();
      const detail = await readChange(project, row.pipelineId, row.runId, signal);
      if (detail.inputDigest !== row.inputDigest || detail.repositoryBindingId !== row.repositoryBindingId ||
          !matchesRun(detail.flow, row)) throw new HttpProblem(409, "TASK_CHECK_CHANGED");
      return detail;
    },
    runEvidence,
    async runIssue(row: WorkbenchRun, signal: AbortSignal) {
      const detail = await runEvidence(row, signal);
      const { flow } = row;
      if (detail.flow.checkState !== flow.checkState || instant(detail.flow.updatedAt) !== instant(flow.updatedAt) ||
          (detail.flow.completedAt && instant(detail.flow.completedAt)) !== (flow.completedAt && instant(flow.completedAt))) {
        throw new HttpProblem(409, "CHECK_CHANGED");
      }
      if (!detail.issue) reject();
      return detail.issue;
    },
    async releaseEvidence(project: string, member: { pipelineId: string; runId?: string; mergeCommit?: string; manifestDigest?: string },
      signal: AbortSignal) {
      if (!member.runId || !member.mergeCommit || !member.manifestDigest) reject();
      const detail = await readChange(project, member.pipelineId, member.runId, signal);
      // The source repository and OCI destination are distinct. Match the
      // pinned run, merge commit and artifact, never the pipeline's latest MR.
      if (detail.delivery?.candidate.mergeCommit !== member.mergeCommit ||
          detail.delivery.artifact?.manifestDigest !== member.manifestDigest) throw new HttpProblem(409, "RELEASE_MEMBER_CHANGED");
      return detail;
    },
    log: {
      async page(runId: string, cursor: number, signal: AbortSignal, prior?: LogHistory) {
        if (!run.test(runId) || !Number.isSafeInteger(cursor) || cursor < 0) reject();
        const page = await read<LogPage>(
          "runs/" + runId + "/logs?afterSequence=" + cursor, signal);
        const { history } = checkLogPage(page, runId, cursor, undefined, prior);
        return { chunks: page.chunks, history,
          next: page.hasMore ? page.nextSequence : null, truncated: page.truncated };
      },
      follow(runId: string, cursor: number, locale: string, signal: AbortSignal, receive: (pair: LogPair) => void,
        node?: LogNode, history?: LogHistory) {
        if (!tenant || !valid(run, runId)) reject();
        return followRunLog({ prefix: routes.devops, credential, runId, cursor, locale, signal, receive, states, node, history });
      }
    }
  };
}
export type ApplicationDelivery = {
  generation: number; sourceGeneration: number; previousRevisionId: string; expectedResourceVersion: number;
  operationId?: string; applicationRevisionId?: string; observedResourceVersion?: number;
};
