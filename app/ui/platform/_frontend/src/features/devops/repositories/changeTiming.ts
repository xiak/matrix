import { HttpProblem, requestJSONResponse } from "@/infrastructure/http/jsonRequest";
import { changeResource, type ChangeEvidence, type ChangeFlow, type DeliveryRoutes, type TimingReference } from "./delivery";
import { validCheckout, type CheckoutStep } from "./taskCatalog";
import { isUTCInstant } from "./releaseImpact";
import { isCheck, isScript, type CheckID, type ScriptID } from "../domain/verificationPreview";
import { inspectGraph, nodeKey, validSourceDirectory, type Graph } from "./verificationGraph";

const stages = ["FETCH", "VERIFY", "REPORT"] as const;
type Span = { startedAt: string; completedAt?: string; elapsedUs?: number };
type Result = "PASSED" | "FAILED" | "CANCELLED";
type NodeTiming = { reservedAt: string; settledAt?: string; elapsedUs?: number };
export type NodeReceipt = {
  task: Graph["nodes"][number]["task"]; nodeId?: ScriptID;
  planDigest: string; toolchainImageDigest: string; sourceArchiveDigest: string; contentDigest: string;
};
type ResultStep = {
  ordinal: 1 | 2 | 4; kind: NodeReceipt["task"]["id"]; nodeId?: ScriptID; conclusion: Result | "NOT_RUN";
};
export function stepID(step: ResultStep): CheckID {
  if (step.kind === "SOURCE_FILE_SIZE") {
    if (step.ordinal !== 4 || !step.nodeId || !isScript(step.nodeId)) invalid();
    return step.nodeId;
  }
  if (step.nodeId !== undefined || !((step.ordinal === 1 && step.kind === "GO_TEST") ||
    (step.ordinal === 2 && step.kind === "GO_VET"))) invalid();
  return step.kind;
}
type Verification = { waves?: CheckID[][]; conclusion: Result; steps: ResultStep[] };
type Snapshot = {
  headCommit: string; trustedBaseCommit: string; mergeBase?: string;
  archiveDigest: string; archiveBytes: number; expandedBytes: number; pathCount: number;
};
type Task = Span & {
  stage: typeof stages[number]; attempt: number; reclaimed: boolean;
  verification?: Verification; checkout?: CheckoutStep; snapshot?: Snapshot;
  nodeStates?: Partial<Record<CheckID, "RESERVED" | Result>>;
  reportConfirmed?: true;
  nodeTimings?: Partial<Record<CheckID, NodeTiming>>;
  nodeReceipts?: Partial<Record<CheckID, NodeReceipt>>;
};
export type ChangeTiming = Span & Pick<ChangeEvidence, "scope" | "projectId" | "pipelineId" | "inputDigest"> &
  Pick<ChangeFlow, "runId" | "checkState"> & {
    sourceDirectory?: string;
    execution?: { revision: number; revisionDigest: string; checkout: CheckoutStep; graph: Graph };
    coverage: "COMPLETE" | "PARTIAL" | "OPEN" | "MISSING";
    firstClaimUs?: number; taskUs?: number; gapUs?: number; tasks: Task[];
  };

function invalid(): never { throw new Error("INVALID_CHANGE_TIMING"); }
const duration = (value?: number): value is number => value !== undefined && Number.isSafeInteger(value) && value >= 0;
const digest = (value: string) => typeof value === "string" && /^sha256:[0-9a-f]{64}$/.test(value);

// The detail can include a zone offset. Keep all six database digits when comparing instants.
function micros(value: string) {
  const fraction = value.match(/\.(\d+)/)?.[1] ?? "";
  if (/[1-9]/.test(fraction.slice(6))) invalid();
  return BigInt(Math.floor(Date.parse(value) / 1000)) * 1_000_000n + BigInt(fraction.slice(0, 6).padEnd(6, "0"));
}

export function checkSpan({ startedAt, completedAt, elapsedUs }: Span) {
  if (!isUTCInstant(startedAt)) invalid();
  const start = micros(startedAt);
  if (completedAt === undefined && elapsedUs === undefined) return { start };
  if (!completedAt || !isUTCInstant(completedAt) || !duration(elapsedUs)) invalid();
  const end = micros(completedAt);
  if (end - start !== BigInt(elapsedUs)) invalid();
  return { start, end };
}

function validSnapshot({ checkout, snapshot }: Task, head?: string) {
  if (!validCheckout(checkout) || !snapshot) return false;
  const commit = (value?: string) => typeof value === "string" && /^(?!0+$)(?:[a-f0-9]{40}|[a-f0-9]{64})$/.test(value);
  const trial = checkout.mode === "MERGE_CANDIDATE";
  return Object.keys(snapshot).length === (trial ? 7 : 6) &&
    commit(snapshot.headCommit) && (head === undefined || snapshot.headCommit === head) &&
    commit(snapshot.trustedBaseCommit) && snapshot.trustedBaseCommit.length === snapshot.headCommit.length &&
    (trial ? commit(snapshot.mergeBase) && snapshot.mergeBase?.length === snapshot.headCommit.length : snapshot.mergeBase === undefined) &&
    digest(snapshot.archiveDigest) &&
    Number.isSafeInteger(snapshot.archiveBytes) && snapshot.archiveBytes > 0 && snapshot.archiveBytes <= 64 * 1024 * 1024 &&
    Number.isSafeInteger(snapshot.expandedBytes) && snapshot.expandedBytes >= 0 && snapshot.expandedBytes <= 512 * 1024 * 1024 &&
    Number.isSafeInteger(snapshot.pathCount) && snapshot.pathCount >= 0 && snapshot.pathCount <= 20000;
}

function validVerification(value: Verification, next: Task | undefined, check: ChangeFlow["checkState"], graph?: Graph) {
  if (!value || !Array.isArray(value.steps) || value.steps.length !== (graph?.nodes.length ?? 2) ||
      !["PASSED", "FAILED", "CANCELLED"].includes(value.conclusion) || next?.stage === "VERIFY" ||
      (check === "SUCCEEDED" && value.conclusion !== "PASSED") || (next && value.conclusion === "CANCELLED")) return false;
  const { waves, steps } = value;
  if (graph) {
    if (!waves || value.conclusion === "CANCELLED") return false;
    const passed = new Set(steps.filter(step => step.conclusion === "PASSED").map(stepID));
    if ((value.conclusion === "PASSED") !== (passed.size === steps.length)) return false;
    return graph.nodes.every((node, index) => {
      const step = steps[index]!;
      if (stepID(step) !== nodeKey(node)) return false;
      return node.needs.every(key => passed.has(key))
        ? step.conclusion === "PASSED" || step.conclusion === "FAILED" : step.conclusion === "NOT_RUN";
    });
  }
  const test = steps[0]!, vet = steps[1]!;
  if (stepID(test) !== "GO_TEST" || stepID(vet) !== "GO_VET") return false;
  const sequential = (first: string, second: string) => first === "PASSED" ? second === value.conclusion :
    first === value.conclusion && second === "NOT_RUN";
  if (waves === undefined) return sequential(test.conclusion, vet.conclusion);
  if (value.conclusion === "CANCELLED" || !Array.isArray(waves) || !waves.every(Array.isArray)) return false;
  if (waves.length === 1 && waves[0]?.length === 2 && waves[0][0] === "GO_TEST" && waves[0][1] === "GO_VET") {
    return [test, vet].every(step => step.conclusion === "PASSED" || step.conclusion === "FAILED") &&
      (value.conclusion === "PASSED") === (test.conclusion === "PASSED" && vet.conclusion === "PASSED");
  }
  if (waves.length !== 2 || waves[0]?.length !== 1 || waves[1]?.length !== 1) return false;
  return (waves[0][0] === "GO_TEST" && waves[1][0] === "GO_VET" && sequential(test.conclusion, vet.conclusion)) ||
    (waves[0][0] === "GO_VET" && waves[1][0] === "GO_TEST" && sequential(vet.conclusion, test.conclusion));
}

function checkNodeTimings({ stage, nodeTimings: nodes, verification }: Task, start: bigint, end?: bigint, graph?: Graph) {
  if (nodes === undefined) return;
  if (!nodes || stage !== "VERIFY" || !Object.keys(nodes).length || (verification && !verification.waves)) invalid();
  for (const [kind, node] of Object.entries(nodes)) {
    if (!isCheck(kind) || (!graph && isScript(kind)) || !node ||
        Object.keys(node).some(key => !["reservedAt", "settledAt", "elapsedUs"].includes(key))) invalid();
    const times = checkSpan({ startedAt: node.reservedAt, completedAt: node.settledAt, elapsedUs: node.elapsedUs });
    if (times.start < start || (end !== undefined && (times.end ?? times.start) > end)) invalid();
    if (verification && (times.end === undefined || verification.steps.some(step => stepID(step) === kind && step.conclusion === "NOT_RUN"))) invalid();
  }
  if (!graph && verification?.waves?.length === 2) {
    const [before, after] = verification.waves;
    const first = nodes[before![0]!], second = nodes[after![0]!];
    if (first && second && (!first.settledAt || micros(first.settledAt) > micros(second.reservedAt))) invalid();
  }
}

function checkReceipts(tasks: Task[], graph: Graph) {
  const seen = new Set<string>();
  let toolchain: string | undefined;
  let archive = tasks.find(task => task.snapshot)?.snapshot?.archiveDigest;
  for (const { stage, nodeReceipts, nodeStates, nodeTimings } of tasks) {
    if (nodeReceipts === undefined) continue;
    if (stage !== "VERIFY" || !nodeReceipts || !Object.keys(nodeReceipts).length) invalid();
    // Plan encoding may change between attempts. Source and toolchain belong to the entire run.
    let plan: string | undefined;
    for (const [id, receipt] of Object.entries(nodeReceipts)) {
      const frozen = graph.nodes.find(node => nodeKey(node) === id)?.task;
      if (!isCheck(id) || !frozen || !receipt || Object.keys(receipt).length !== (isScript(id) ? 6 : 5) ||
          receipt.nodeId !== (isScript(id) ? id : undefined) || receipt.task?.id !== frozen.id ||
          receipt.task.version !== frozen.version || Object.keys(receipt.task).length !== 2) invalid();
      const state = nodeStates?.[id], clock = nodeTimings?.[id];
      if ((state !== "PASSED" && state !== "FAILED") || (clock && !clock.settledAt) ||
          !digest(receipt.planDigest) || !digest(receipt.toolchainImageDigest) ||
          !digest(receipt.sourceArchiveDigest) || !digest(receipt.contentDigest) || seen.has(receipt.contentDigest)) invalid();
      plan ??= receipt.planDigest;
      toolchain ??= receipt.toolchainImageDigest;
      archive ??= receipt.sourceArchiveDigest;
      if (plan !== receipt.planDigest || toolchain !== receipt.toolchainImageDigest ||
          archive !== receipt.sourceArchiveDigest) invalid();
      seen.add(receipt.contentDigest);
    }
  }
}

function checkExecution(data: ChangeTiming, revisionDigest: string) {
  const { execution, tasks } = data;
  if (execution === undefined) {
    if (tasks.some(task => task.nodeStates !== undefined || task.nodeReceipts !== undefined)) invalid();
    return;
  }
  if (!execution || Object.keys(execution).length !== 4 || !Number.isSafeInteger(execution.revision) || execution.revision < 1 ||
      execution.revisionDigest !== revisionDigest || !digest(revisionDigest) ||
      !validCheckout(execution.checkout) || execution.checkout.mode !== (execution.graph?.mergeCandidate ? "MERGE_CANDIDATE" : "HEAD")) invalid();
  const { nodes, waves } = inspectGraph(execution.graph);
  const known = new Set(nodes.map(node => node.id));
  if (tasks.some(task => task.nodeReceipts !== undefined)) checkReceipts(tasks, execution.graph);
  for (const { stage, nodeStates: states, nodeTimings: clocks, checkout, verification, nodeReceipts } of tasks) {
    if (checkout && checkout.mode !== execution.checkout.mode) invalid();
    if (states !== undefined) {
      if (stage !== "VERIFY" || !states || !Object.keys(states).length) invalid();
      for (const [key, state] of Object.entries(states)) {
        if (!isCheck(key) || !known.has(key) || !["RESERVED", "PASSED", "FAILED", "CANCELLED"].includes(state)) invalid();
      }
    }
    if (clocks && Object.keys(clocks).some(key => !isCheck(key) || !known.has(key))) invalid();
    if (verification && (JSON.stringify(verification.waves) !== JSON.stringify(waves) ||
        verification.steps.some(step => states?.[stepID(step)] !== (step.conclusion === "NOT_RUN" ? undefined : step.conclusion)))) invalid();
    for (const { id, needs } of nodes) {
      const clock = clocks?.[id], state = states?.[id];
      if (clock && (!state || (clock.settledAt === undefined) !== (state === "RESERVED"))) invalid();
      if (!state) continue;
      if (isScript(id) && (!clock || !!nodeReceipts?.[id] !== (state === "PASSED" || state === "FAILED"))) invalid();
      // Waves describe readiness, not barriers. Only direct parents must be settled.
      for (const key of needs) {
        const settled = clocks?.[key]?.settledAt;
        if (states?.[key] !== "PASSED" || (settled && clock && micros(settled) > micros(clock.reservedAt))) invalid();
      }
    }
  }
}

export type CheckSnapshot = Pick<ChangeTiming, "coverage" | "firstClaimUs" | "taskUs"> & {
  attempts: number; retriedAttempts: number; reclaimedAttempts: number;
};

export async function changeTiming(routes: DeliveryRoutes, credential: string, detail: TimingReference, signal: AbortSignal, expected?: CheckSnapshot) {
  const { status, body: data } = await requestJSONResponse<ChangeTiming>(changeResource(routes, detail, "timing"),
    { signal, headers: { Authorization: "Bearer " + credential } });
  if (status !== 200) invalid();
  const { flow } = detail;
  if (data.scope?.tenantId !== detail.scope.tenantId || data.projectId !== detail.projectId ||
      data.pipelineId !== detail.pipelineId || data.runId !== flow.runId || data.inputDigest !== detail.inputDigest ||
      data.checkState !== flow.checkState || !isUTCInstant(data.startedAt) || micros(data.startedAt) !== micros(flow.startedAt) ||
      (data.completedAt === undefined ? flow.completedAt !== undefined :
        !flow.completedAt || !isUTCInstant(data.completedAt) || micros(data.completedAt) !== micros(flow.completedAt))) {
    throw new HttpProblem(409, "CHANGE_TIMING_CHANGED");
  }
  const { tasks, coverage, firstClaimUs, taskUs, gapUs } = data;
  const { start, end } = checkSpan(data);
  const closed = ["SUCCEEDED", "FAILED", "CANCELLED", "MANUAL_INTERVENTION"].includes(flow.checkState);
  if (!Array.isArray(tasks) || tasks.length > 300 || closed !== (end !== undefined)) invalid();
  const allowedCoverage = !closed ? ["OPEN"] : tasks.length ? ["COMPLETE", "PARTIAL"] : ["MISSING"];
  if (!allowedCoverage.includes(coverage)) invalid();

  let last = start;
  let total = 0;
  let priorStage = -1;
  let priorAttempt = 0;
  for (const [index, task] of tasks.entries()) {
    const { stage, attempt, reclaimed } = task;
    const current = stages.indexOf(stage);
    const times = checkSpan(task);
    if ((task.checkout !== undefined || task.snapshot !== undefined) &&
        (stage !== "FETCH" || times.end === undefined || tasks[index + 1]?.stage === "FETCH" ||
          !validSnapshot(task, flow.headCommit))) invalid();
    if (task.verification !== undefined && (stage !== "VERIFY" || times.end === undefined ||
        !validVerification(task.verification, tasks[index + 1], data.checkState, data.execution?.graph))) invalid();
    if (task.reportConfirmed !== undefined &&
        (task.reportConfirmed !== true || stage !== "REPORT" || times.end === undefined || index !== tasks.length - 1)) invalid();
    checkNodeTimings(task, times.start, times.end ?? end, data.execution?.graph);
    if (current < 0 || current < priorStage || !Number.isInteger(attempt) || attempt < 1 || attempt > 100 ||
        (current === priorStage && attempt <= priorAttempt) || typeof reclaimed !== "boolean" || times.start < last ||
        (end !== undefined && (times.end ?? times.start) > end) ||
        (times.end === undefined && index !== tasks.length - 1)) invalid();
    if (coverage === "COMPLETE") {
      const consecutive = current === priorStage ? attempt === priorAttempt + 1 :
        current === priorStage + 1 && attempt === 1;
      if (!consecutive || reclaimed || times.end === undefined || !duration(task.elapsedUs)) invalid();
      total += task.elapsedUs;
    }
    last = times.end ?? times.start;
    priorStage = current;
    priorAttempt = attempt;
  }
  if (data.sourceDirectory !== undefined && (!validSourceDirectory(data.sourceDirectory) ||
      data.execution?.graph.mergeCandidate || tasks.some(task => task.checkout?.mode === "MERGE_CANDIDATE"))) invalid();
  checkExecution(data, flow.revisionDigest);
  const first = tasks[0];
  if (first?.stage === "FETCH" && first.attempt === 1) {
    if (!duration(firstClaimUs) || BigInt(firstClaimUs) !== micros(first.startedAt) - start) invalid();
  } else if (firstClaimUs !== undefined) invalid();
  if (coverage === "COMPLETE") {
    if (last !== end || !duration(firstClaimUs) || !duration(taskUs) || !duration(gapUs) || total !== taskUs ||
        firstClaimUs + taskUs + gapUs !== data.elapsedUs) invalid();
  } else if (taskUs !== undefined || gapUs !== undefined) invalid();
  if (expected && (expected.coverage !== coverage || expected.firstClaimUs !== firstClaimUs ||
      expected.taskUs !== taskUs || expected.attempts !== tasks.length ||
      expected.retriedAttempts !== tasks.filter(t => t.attempt > 1).length ||
      expected.reclaimedAttempts !== tasks.filter(t => t.reclaimed).length)) {
    throw new HttpProblem(409, "CHANGE_TIMING_CHANGED");
  }
  return data;
}
