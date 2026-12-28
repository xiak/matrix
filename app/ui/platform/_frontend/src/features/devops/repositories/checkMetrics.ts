import { requestJSONResponse } from "@/infrastructure/http/jsonRequest";
import { pipelineID, states, validReference, type DeliveryRoutes, type ProjectChange } from "./delivery";
import { checkSpan, type ChangeTiming, type CheckSnapshot } from "./changeTiming";
import { isUTCInstant } from "./releaseImpact";

export type CheckWindow = { from: string; until: string; pipelineId?: string };
export type CheckSample = Omit<ProjectChange, "updatedAt" | "headCommit" | "replayOfRunId"> &
  CheckSnapshot & Pick<ChangeTiming, "completedAt" | "elapsedUs"> & { replay: boolean; reason?: string };
type Band = { samples: number; p50Us?: number; p95Us?: number; p99Us?: number };
type Summary = {
  succeeded: number; failed: number; cancelled: number; manual: number; open: number;
  replays: number; complete: number; partial: number; missing: number;
  attempts: number; retriedAttempts: number; reclaimedAttempts: number;
  elapsed: Band; firstClaim: Band; tasks: Band;
};
export type CheckMetrics = {
  scope: { tenantId: string }; projectId: string; window: CheckWindow; observedAt: string; items: CheckSample[];
} & ({ status: "READY"; summary: Summary; evidenceDigest: string } |
  { status: "LIMIT"; summary?: never; evidenceDigest?: never });

const reasons = {
  QUEUED: ["EVENT_ADMITTED"], FETCHING: [], VERIFYING: [], REPORTING: [],
  SUCCEEDED: ["COMPLETED"], FAILED: ["SOURCE_UNAVAILABLE", "COMMIT_MISMATCH", "EXECUTOR_UNAVAILABLE",
    "VERIFICATION_FAILED", "DEADLINE_EXCEEDED", "REPORT_UNAVAILABLE", "REPORT_CONFLICT"],
  CANCELLED: ["CANCELLED"], RECONCILING: ["EXTERNAL_EFFECT_UNCERTAIN"], MANUAL_INTERVENTION: ["RECONCILIATION_EXHAUSTED"]
} satisfies Record<CheckSample["checkState"], string[]>;

function invalid(): never { throw new Error("INVALID_CHECK_METRICS"); }
const id = (s: unknown) => typeof s === "string" && pipelineID.test(s);
const digest = (s: unknown) => typeof s === "string" && /^sha256:[a-f0-9]{64}$/.test(s);
const count = (value: number, max: number) => Number.isSafeInteger(value) && value >= 0 && value <= max;
const second = (s: string) => isUTCInstant(s) && s.length === 20 && !s.startsWith("0000");

export function validWindow({ from, until, pipelineId }: CheckWindow) {
  return second(from) && second(until) && from !== "0001-01-01T00:00:00Z" && from < until &&
    Date.parse(until) - Date.parse(from) <= 31 * 86400000 && (pipelineId === undefined || id(pipelineId));
}

function checkSample(row: CheckSample) {
  if (!validReference(row) || !id(row.repositoryBindingId) || !digest(row.revisionDigest) ||
      !states.includes(row.checkState) || !Number.isSafeInteger(row.changeNumber) || row.changeNumber < 1 ||
      typeof row.replay !== "boolean" || !count(row.attempts, 300) || !count(row.retriedAttempts, row.attempts) ||
      !count(row.reclaimedAttempts, row.attempts)) invalid();
  const allowed: string[] = reasons[row.checkState];
  if (allowed.length ? !allowed.includes(row.reason ?? "") : row.reason !== undefined) invalid();
  const { start, end } = checkSpan(row);
  const closed = ["SUCCEEDED", "FAILED", "CANCELLED", "MANUAL_INTERVENTION"].includes(row.checkState);
  if (closed !== (end !== undefined) ||
      (row.firstClaimUs !== undefined && (!row.attempts || !count(row.firstClaimUs, row.elapsedUs ?? Number.MAX_SAFE_INTEGER)))) invalid();
  if (row.coverage === "COMPLETE") {
    if (!closed || row.reclaimedAttempts || row.firstClaimUs === undefined || row.taskUs === undefined ||
        !count(row.taskUs, row.elapsedUs! - row.firstClaimUs) || row.retriedAttempts >= row.attempts) invalid();
  } else if (row.taskUs !== undefined || row.coverage !== (!closed ? "OPEN" : row.attempts ? "PARTIAL" : "MISSING")) invalid();
  return start;
}

function checkBand(band: Band, values: (number | undefined)[]) {
  const ordered = values.filter(v => v !== undefined).sort((a, b) => a - b);
  const rank = (p: number) => ordered[Math.ceil(ordered.length * p / 100) - 1];
  if (band.samples !== ordered.length || band.p50Us !== rank(50) || band.p95Us !== rank(95) || band.p99Us !== rank(99)) invalid();
}

function checkSummary(s: Summary, rows: CheckSample[]) {
  const state = (v: CheckSample["checkState"]) => rows.filter(r => r.checkState === v).length;
  const coverage = (v: CheckSample["coverage"]) => rows.filter(r => r.coverage === v).length;
  const total = (key: "attempts" | "retriedAttempts" | "reclaimedAttempts") => rows.reduce((n, row) => n + row[key], 0);
  if (s.succeeded !== state("SUCCEEDED") || s.failed !== state("FAILED") || s.cancelled !== state("CANCELLED") ||
      s.manual !== state("MANUAL_INTERVENTION") || s.open !== coverage("OPEN") || s.complete !== coverage("COMPLETE") ||
      s.partial !== coverage("PARTIAL") || s.missing !== coverage("MISSING") || s.replays !== rows.filter(r => r.replay).length ||
      s.attempts !== total("attempts") || s.retriedAttempts !== total("retriedAttempts") || s.reclaimedAttempts !== total("reclaimedAttempts")) invalid();
  checkBand(s.elapsed, rows.map(r => r.elapsedUs));
  checkBand(s.firstClaim, rows.map(r => r.firstClaimUs));
  checkBand(s.tasks, rows.map(r => r.taskUs));
}

export async function checkMetrics(routes: DeliveryRoutes, credential: string, tenant: string, project: string,
  window: CheckWindow, signal: AbortSignal) {
  if (!id(project) || !tenant || !validWindow(window)) invalid();
  const params = new URLSearchParams({ from: window.from, until: window.until });
  if (window.pipelineId) params.set("pipelineId", window.pipelineId);
  const { status, body: report } = await requestJSONResponse<CheckMetrics>(
    routes.devops + "projects/" + project + "/check-metrics?" + params, { signal, headers: { Authorization: "Bearer " + credential } });
  if (status !== 200 || report.scope?.tenantId !== tenant || report.projectId !== project || !isUTCInstant(report.observedAt) ||
      report.window?.from !== window.from || report.window.until !== window.until || report.window.pipelineId !== window.pipelineId ||
      !Array.isArray(report.items) || report.items.length > 64) invalid();
  if (report.status === "LIMIT") {
    if (report.items.length || report.summary !== undefined || report.evidenceDigest !== undefined) invalid();
    return report;
  }
  if (report.status !== "READY" || !digest(report.evidenceDigest)) invalid();
  const from = BigInt(Date.parse(window.from)) * 1000n;
  let previous = BigInt(Date.parse(window.until)) * 1000n;
  const seen = new Set<string>();
  for (const [i, row] of report.items.entries()) {
    const start = checkSample(row);
    if (seen.has(row.runId) || (window.pipelineId && window.pipelineId !== row.pipelineId) ||
        start < from || start > previous || (start === previous && (!i || row.runId >= report.items[i - 1]!.runId))) invalid();
    previous = start;
    seen.add(row.runId);
  }
  checkSummary(report.summary, report.items);
  return report;
}
