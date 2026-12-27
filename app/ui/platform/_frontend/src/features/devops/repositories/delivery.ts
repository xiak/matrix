import { requestJSON } from "@/infrastructure/http/jsonRequest";

export const pipelineID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const run = /^pipeline-run-[a-f0-9]{48}$/;
const commit = /^[a-f0-9]{40}([a-f0-9]{24})?$/;
const digest = /^sha256:[a-f0-9]{64}$/;

type Destination = { scope: { tenantId: string }; projectId: string; pipelineId: string; repository: string; package?: string; revisionDigest: string };
type Candidate = { runId: string; changeNumber: number; headCommit: string; mergeCommit: string; revisionDigest: string };
export type Artifact = {
  id: string; manifestDigest: string; input: { runId: string; mergeCommit: string; destination: Destination };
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
  deliveries: { version: number; candidate: Candidate; phase: typeof phases[number]; attempt: number; observedAt: string; artifact?: Artifact; handoff?: ApplicationDelivery }[];
  artifacts: Artifact[];
};

const states = ["QUEUED", "FETCHING", "VERIFYING", "REPORTING", "SUCCEEDED", "FAILED", "CANCELLED", "RECONCILING", "MANUAL_INTERVENTION"] as const;
export const phases = ["PENDING", "BUILDING", "PUBLISHING", "BUILD_FAILED", "PUBLISH_FAILED", "SUPERSEDED", "PUBLISHED",
  "DEPLOYING", "DEPLOYED", "DEPLOY_FAILED", "ROLLING_BACK", "ROLLED_BACK", "ROLLBACK_FAILED"] as const;
type DeliveryPhase = typeof phases[number];
type Target = NonNullable<Timeline["enrollment"]>["target"];
const stages = ["CHECK", "MERGE", "BUILD", "PUBLISH", "DEPLOY", "ROLLBACK"] as const;
const stageStates = ["WAITING", "RUNNING", "SUCCEEDED", "FAILED", "CANCELLED", "BLOCKED", "SKIPPED"] as const;
const reasons = ["CHECK_FAILED", "CHECK_CANCELLED", "MANUAL_INTERVENTION", "REPLAY_ONLY", "REVISION_CHANGED",
  "NOT_ENROLLED", "AWAITING_MERGE", "EXECUTOR_PAUSED", "EXECUTOR_OFFLINE", "EXECUTOR_NOT_READY", "BUILD_FAILED",
  "PUBLISH_FAILED", "SUPERSEDED", "DEPLOY_FAILED", "ROLLBACK_REQUESTED", "ROLLBACK_FAILED", "JOINT_RELEASE_PENDING"] as const;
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

function checkHandoff(phase: DeliveryPhase, h: ApplicationDelivery | undefined, target?: Target) {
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

function sameHandoff(a?: ApplicationDelivery, b?: ApplicationDelivery) {
  return a === b || Boolean(a && b && a.sourceGeneration === b.sourceGeneration && a.generation === b.generation &&
    a.expectedResourceVersion === b.expectedResourceVersion && a.previousRevisionId === b.previousRevisionId &&
    a.operationId === b.operationId && a.applicationRevisionId === b.applicationRevisionId &&
    a.observedResourceVersion === b.observedResourceVersion);
}

// Check and delivery windows are independent. Only immutable run IDs join them.
function checkFlows({ flows, checks, deliveries, rollbackRequest, enrollment }: Timeline) {
  if (!Array.isArray(flows) || flows.length > 48) reject();
  const byCheck = new Map(checks.map((check) => [check.runId, check]));
  const byDelivery = new Map(deliveries.map((item) => [item.candidate.runId, item]));
  if (checks.length !== byCheck.size || deliveries.length !== byDelivery.size ||
      (rollbackRequest && rollbackRequest.runId !== deliveries[0]?.candidate.runId)) reject();
  for (const flow of flows) {
    const { runId, stages: steps, history, reason, replayOfRunId } = flow;
    const check = byCheck.get(runId);
    const item = byDelivery.get(runId);
    if ((!check && !item) || !states.includes(flow.checkState) || !valid(digest, flow.revisionDigest) ||
        !timestamp(flow.startedAt) || !timestamp(flow.updatedAt) || (flow.completedAt !== undefined && !timestamp(flow.completedAt)) ||
        (reason !== undefined && !reasons.includes(reason)) ||
        (replayOfRunId !== undefined && (!valid(run, replayOfRunId) || replayOfRunId === runId)) ||
        !Array.isArray(steps) || steps.length !== stages.length ||
        steps.some((step, index) => step.key !== stages[index] || !stageStates.includes(step.state)) ||
        !Array.isArray(history) || history.length > 13 || history.length !== (item?.version ?? 0)) reject();
    if (check && (check.headCommit !== flow.headCommit || check.changeNumber !== flow.changeNumber || check.state !== flow.checkState)) reject();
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
      checkHandoff(event.phase, event.handoff, enrollment?.target);
      if (event.phase === "DEPLOYED" || event.phase === "DEPLOY_FAILED") deployed = event.handoff;
      if (event.phase.startsWith("ROLL") && (!deployed || event.handoff?.sourceGeneration !== deployed.sourceGeneration ||
          event.handoff.previousRevisionId !== deployed.previousRevisionId || event.handoff.expectedResourceVersion !== deployed.observedResourceVersion)) reject();
      if (event.version !== index + 1 || phases.indexOf(event.phase) <= 0 || !positive(event.attempt) ||
          event.attempt > 3 || !timestamp(event.observedAt)) reject();
    }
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

export function deliveryClient(tenant: string, credential: string, routes: DeliveryRoutes) {
  const read = <T,>(resource: string, signal: AbortSignal) =>
    requestJSON<T>(routes.devops + resource, { signal, headers: { Authorization: "Bearer " + credential } });
  return {
    async timeline(id: string, project: string, signal: AbortSignal) {
      if (!tenant || !pipelineID.test(id) || !pipelineID.test(project)) reject();
      const result = await read<Timeline>("pipelines/" + id + "/delivery?view=workbench", signal);
      const authorized = (d: Destination) => d.scope.tenantId === tenant && d.projectId === result.projectId && d.pipelineId === id &&
        valid(digest, d.revisionDigest) && valid(/^team\/[a-z0-9]+([._-][a-z0-9]+)*$/, d.repository) && d.repository.length <= 128;
      const hasRevision = (result.revisionDigest === "" || valid(digest, result.revisionDigest));
      if (result.pipelineId !== id || result.projectId !== project || !hasRevision ||
          (result.deploymentHeld !== undefined && typeof result.deploymentHeld !== "boolean") ||
          [result.checks, result.artifacts, result.deliveries].some((rows) => !Array.isArray(rows) || rows.length > 24)) reject();
      if (result.enrollment && (!authorized(result.enrollment.destination) || result.enrollment.destination.revisionDigest !== result.revisionDigest)) reject();
      if (result.executor) {
        checkSlot(result.executor, result.revisionDigest);
        if (!result.enrollment || result.executor.command.deploy !== Boolean(result.enrollment.target) ||
            result.executor.command.package !== (result.enrollment.destination.package ?? "")) reject();
      }
      for (const check of result.checks) {
        if (!states.includes(check.state) || !positive(check.changeNumber) || !valid(commit, check.headCommit) ||
            !valid(run, check.runId) || !Number.isFinite(Date.parse(check.updatedAt))) reject();
      }
      const accepted = (artifact: Artifact) => valid(/^artifact-[0-9a-f]{64}$/, artifact.id) && valid(digest, artifact.manifestDigest) &&
        valid(run, artifact.input.runId) && valid(commit, artifact.input.mergeCommit) && authorized(artifact.input.destination);
      if (!result.artifacts.every(accepted)) reject();
      const target = result.enrollment?.target;
      if (target && (!positive(target.generation) || !positive(target.resourceVersion) ||
          ![target.applicationId, target.deploymentId, target.component].every((id) => valid(pipelineID, id)))) reject();
      for (const item of result.deliveries) {
        const c = item.candidate;
        const hosting = checkHandoff(item.phase, item.handoff, target);
        if (!result.enrollment || !phases.includes(item.phase) || !Number.isSafeInteger(item.attempt) || item.attempt < 0 || item.attempt > 3 ||
            !valid(run, c.runId) || c.revisionDigest !== result.revisionDigest || !positive(c.changeNumber) ||
            !valid(commit, c.headCommit) || !valid(commit, c.mergeCommit) || !Number.isFinite(Date.parse(item.observedAt)) ||
            (item.phase === "PUBLISHED" || hosting) !== Boolean(item.artifact) || (item.artifact && (!accepted(item.artifact) ||
              item.artifact.input.runId !== c.runId || item.artifact.input.mergeCommit !== c.mergeCommit ||
              item.artifact.input.destination.revisionDigest !== c.revisionDigest ||
              item.artifact.input.destination.repository !== result.enrollment.destination.repository))) reject();
      }
      checkFlows(result);
      return result;
    },
    async log(runId: string, cursor: number, signal: AbortSignal) {
      if (!run.test(runId) || !Number.isSafeInteger(cursor) || cursor < 0) reject();
      const page = await read<{ runId: string; afterSequence: number; nextSequence: number; chunks: { content: string; sequence: number }[]; hasMore: boolean; truncated: boolean }>(
        "runs/" + runId + "/logs?afterSequence=" + cursor, signal);
      if (page.runId !== runId || page.afterSequence !== cursor || !Number.isSafeInteger(page.nextSequence) ||
          page.nextSequence < cursor || (page.hasMore && page.nextSequence === cursor) ||
          !Array.isArray(page.chunks) || typeof page.truncated !== "boolean" || typeof page.hasMore !== "boolean" ||
          page.chunks.some((chunk) => !positive(chunk.sequence) || chunk.sequence <= cursor || chunk.sequence > page.nextSequence ||
            typeof chunk.content !== "string")) reject();
      return { content: page.chunks.map((chunk) => chunk.content).join(""), next: page.hasMore ? page.nextSequence : null, truncated: page.truncated };
    }
  };
}
type ApplicationDelivery = {
  generation: number; sourceGeneration: number; previousRevisionId: string; expectedResourceVersion: number;
  operationId?: string; applicationRevisionId?: string; observedResourceVersion?: number;
};
