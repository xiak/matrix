import { HttpProblem, requestJSONResponse } from "@/infrastructure/http/jsonRequest";
import { changeResource, type ChangeEvidence, type ChangeFlow, type DeliveryRoutes } from "./delivery";
import { isUTCInstant } from "./releaseImpact";

const stages = ["FETCH", "VERIFY", "REPORT"] as const;
type Span = { startedAt: string; completedAt?: string; elapsedUs?: number };
type Task = Span & { stage: typeof stages[number]; attempt: number; reclaimed: boolean };
export type ChangeTiming = Span & Pick<ChangeEvidence, "scope" | "projectId" | "pipelineId" | "inputDigest"> &
  Pick<ChangeFlow, "runId" | "checkState"> & {
    coverage: "COMPLETE" | "PARTIAL" | "OPEN" | "MISSING";
    firstClaimUs?: number; taskUs?: number; gapUs?: number; tasks: Task[];
  };

function invalid(): never { throw new Error("INVALID_CHANGE_TIMING"); }
const duration = (value?: number): value is number => value !== undefined && Number.isSafeInteger(value) && value >= 0;

// The detail can include a zone offset. Keep all six database digits when comparing instants.
function micros(value: string) {
  const fraction = value.match(/\.(\d+)/)?.[1] ?? "";
  if (/[1-9]/.test(fraction.slice(6))) invalid();
  return BigInt(Math.floor(Date.parse(value) / 1000)) * 1_000_000n + BigInt(fraction.slice(0, 6).padEnd(6, "0"));
}

function span({ startedAt, completedAt, elapsedUs }: Span) {
  if (!isUTCInstant(startedAt)) invalid();
  const start = micros(startedAt);
  if (completedAt === undefined && elapsedUs === undefined) return { start };
  if (!completedAt || !isUTCInstant(completedAt) || !duration(elapsedUs)) invalid();
  const end = micros(completedAt);
  if (end - start !== BigInt(elapsedUs)) invalid();
  return { start, end };
}

export async function changeTiming(routes: DeliveryRoutes, credential: string, detail: ChangeEvidence, signal: AbortSignal) {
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
  const { start, end } = span(data);
  const closed = ["SUCCEEDED", "FAILED", "CANCELLED", "MANUAL_INTERVENTION"].includes(flow.checkState);
  if (!Array.isArray(tasks) || tasks.length > 300 || closed !== (end !== undefined)) invalid();
  const expected = !closed ? ["OPEN"] : tasks.length ? ["COMPLETE", "PARTIAL"] : ["MISSING"];
  if (!expected.includes(coverage)) invalid();

  let last = start;
  let total = 0;
  let priorStage = -1;
  let priorAttempt = 0;
  for (const [index, task] of tasks.entries()) {
    const { stage, attempt, reclaimed } = task;
    const current = stages.indexOf(stage);
    const times = span(task);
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
  const first = tasks[0];
  if (first?.stage === "FETCH" && first.attempt === 1) {
    if (!duration(firstClaimUs) || BigInt(firstClaimUs) !== micros(first.startedAt) - start) invalid();
  } else if (firstClaimUs !== undefined) invalid();
  if (coverage === "COMPLETE") {
    if (last !== end || !duration(firstClaimUs) || !duration(taskUs) || !duration(gapUs) || total !== taskUs ||
        firstClaimUs + taskUs + gapUs !== data.elapsedUs) invalid();
  } else if (taskUs !== undefined || gapUs !== undefined) invalid();
  return data;
}
