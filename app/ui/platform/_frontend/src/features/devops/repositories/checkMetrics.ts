import { requestJSONResponse } from "@/infrastructure/http/jsonRequest";
import { pipelineID, states, validReference, type ChangeFlow, type DeliveryRoutes, type ProjectChange } from "./delivery";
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
  verifySamples(window, report.items, report.summary);
  return report;
}

function verifySamples(window: CheckWindow, items: CheckSample[], summary: Summary) {
  const from = BigInt(Date.parse(window.from)) * 1000n;
  let previous = BigInt(Date.parse(window.until)) * 1000n;
  const seen = new Set<string>();
  for (const [i, row] of items.entries()) {
    const start = checkSample(row);
    if (seen.has(row.runId) || (window.pipelineId && window.pipelineId !== row.pipelineId) ||
        start < from || start > previous || (start === previous && (!i || row.runId >= items[i - 1]!.runId))) invalid();
    previous = start;
    seen.add(row.runId);
  }
  checkSummary(summary, items);
}

type DeliveryStep = Pick<ChangeFlow["history"][number], "version" | "phase" | "attempt" | "observedAt"> & {
  receivedAt: string; processedAt: string; sourceDigest: string;
};
type DeliverySummary = {
  tracked: number; published: number; deployed: number; deployFailed: number; rolledBack: number; rollbackFailed: number;
  mergeWait: Band; timeToPublish: Band; timeToDeploy: Band; timeToRollback: Band;
};
export type HistoryItem = {
  projectId: string; eventId: string; version: number; receivedAt: string; processedAt: string; check: CheckSample;
  delivery?: { mergeCommit: string; mergeReceivedAt: string; pushReceivedAt: string; artifactId?: string; steps: DeliveryStep[] };
};
type Progress = {
  expected: number; indexed: number; conflicts: number; lastProcessedAt?: string;
  deliveryExpected: number; deliveryIndexed: number; deliveryConflicts: number;
  through?: { startedAt: string; runId: string };
};
export type DeliveryIndicators = {
  passed: number; failed: number; retried: number; deployed: number; deployFailed: number;
  rolledBack: number; rollbackFailed: number; checkToDeploy: Band;
};
type DeliveryTrend = { overall: DeliveryIndicators; days: { date: string; outcomes: DeliveryIndicators }[] };

// These are also the drill-down predicates. A rollback retains the preceding deployment outcome.
export function deliveryOutcome({ check, delivery }: HistoryItem) {
  const step = (phase: Phase) => delivery?.steps.find(s => s.phase === phase);
  const deployed = step("DEPLOYED");
  const passed = !check.replay && check.checkState === "SUCCEEDED";
  const failed = !check.replay && check.checkState === "FAILED";
  return {
    date: check.startedAt.slice(0, 10), passed, failed, retried: (passed || failed) && check.retriedAttempts > 0,
    deployed: !!deployed, deployFailed: !!step("DEPLOY_FAILED"),
    rolledBack: !!step("ROLLED_BACK"), rollbackFailed: !!step("ROLLBACK_FAILED"),
    span: deployed ? elapsed(instant(check.startedAt), instant(deployed.observedAt)) : undefined
  };
}

function checkTrend(trend: DeliveryTrend, items: HistoryItem[]) {
  const rows = items.map(deliveryOutcome);
  function verify(outcomes: DeliveryIndicators, samples: typeof rows) {
    for (const key of ["passed", "failed", "retried", "deployed", "deployFailed", "rolledBack", "rollbackFailed"] as const) {
      if (outcomes?.[key] !== samples.filter(row => row[key]).length) invalid();
    }
    checkBand(outcomes.checkToDeploy, samples.map(row => row.span));
  }
  const dates = [...new Set(rows.map(row => row.date))].sort();
  if (!trend || !Array.isArray(trend.days) || trend.days.length !== dates.length) invalid();
  verify(trend.overall, rows);
  for (const [i, bucket] of trend.days.entries()) {
    if (bucket?.date !== dates[i]) invalid();
    verify(bucket.outcomes, rows.filter(row => row.date === bucket.date));
  }
}

export type DeliveryRisk = {
  kind: "STALLED" | "CHECK_FAILURES" | "SLOW_DELIVERY" | "DELIVERY_FAILURE";
  state: "ACTIVE" | "VERIFYING" | "CLEARED";
  runIds: string[];
  stepVersion?: number;
};
type RiskReview = { policyVersion: 1; items: DeliveryRisk[] };
type Observation = { run: string; time: bigint; duration: bigint; failed: boolean };

// Verify the exact order, baseline, and recovery witnesses before allowing drill-down.
function episodes(samples: Observation[], kind: "SLOW_DELIVERY" | "CHECK_FAILURES"): DeliveryRisk[] {
  const count = kind === "SLOW_DELIVERY" ? 3 : 0;
  samples.sort((a, b) => Number(a.time - b.time) || (a.run < b.run ? -1 : 1));
  const items: DeliveryRisk[] = [];
  for (let i = count; i + 1 < samples.length; i++) {
    const median = count && samples.slice(i - count, i).map(p => p.duration).sort((a, b) => Number(a - b))[1]!;
    const breach = (p: Observation) => typeof median === "bigint" ?
      p.duration - median >= 300_000_000n && p.duration * 2n >= median * 3n : p.failed;
    if (!breach(samples[i]!) || !breach(samples[i + 1]!)) continue;
    const runIds = samples.slice(i - count, i + 2).map(p => p.run);
    let normal = 0;
    i++;
    while (normal < 2 && i + 1 < samples.length) {
      const next = samples[++i]!;
      runIds.push(next.run);
      normal = breach(next) ? 0 : normal + 1;
    }
    items.push({ kind, runIds, state: normal === 2 ? "CLEARED" : normal ? "VERIFYING" : "ACTIVE" });
  }
  return items;
}

export function reviewRisks(rows: HistoryItem[], observedAt: string): RiskReview {
  const items: DeliveryRisk[] = [];
  const groups = new Map<string, { checks: Observation[]; deployments: Observation[] }>();
  for (const { projectId, check, delivery } of rows) {
    if (check.replay || !["SUCCEEDED", "FAILED"].includes(check.checkState)) continue;
    const key = JSON.stringify([projectId, check.pipelineId, check.repositoryBindingId]);
    const series = groups.get(key) ?? { checks: [], deployments: [] };
    groups.set(key, series);
    const run = check.runId;
    series.checks.push({ run, time: instant(check.completedAt!), failed: check.checkState === "FAILED", duration: 0n });
    if (!delivery) continue;
    const { steps } = delivery;
    for (const [i, step] of steps.entries()) {
      if (step.phase === "DEPLOYED") {
        const time = instant(step.observedAt);
        series.deployments.push({ run, time, failed: false, duration: time - instant(check.startedAt) });
      }
      if (!["BUILDING", "PUBLISHING", "DEPLOYING", "ROLLING_BACK"].includes(step.phase)) continue;
      const next = steps[i + 1];
      if (instant(next?.receivedAt ?? observedAt) - instant(step.receivedAt) >= 1_800_000_000n)
        items.push({ kind: "STALLED", state: next ? "CLEARED" : "ACTIVE", stepVersion: step.version, runIds: [run] });
    }
    const failed = steps.find(s => s.phase === "DEPLOY_FAILED" || s.phase === "ROLLBACK_FAILED");
    const last = steps.at(-1)!.phase;
    if (failed) items.push({ kind: "DELIVERY_FAILURE", stepVersion: failed.version, runIds: [run],
      state: last === "ROLLED_BACK" ? "CLEARED" : last === "ROLLING_BACK" ? "VERIFYING" : "ACTIVE" });
  }
  for (const { checks, deployments } of groups.values()) {
    items.push(...episodes(checks, "CHECK_FAILURES"), ...episodes(deployments, "SLOW_DELIVERY"));
  }
  return { policyVersion: 1, items };
}

function checkRisks(review: RiskReview, rows: HistoryItem[], observedAt: string) {
  if (review?.policyVersion !== 1 || !Array.isArray(review.items)) invalid();
  const expected = reviewRisks(rows, observedAt).items;
  if (review.items.length !== expected.length) invalid();
  for (const [i, item] of expected.entries()) {
    const risk = review.items[i];
    if (risk?.kind !== item.kind || risk.state !== item.state || risk.stepVersion !== item.stepVersion ||
        !Array.isArray(risk.runIds) || risk.runIds.length !== item.runIds.length ||
        item.runIds.some((run, j) => run !== risk.runIds[j])) invalid();
  }
}

type HistoryResponse = {
  scope: { tenantId: string }; window: CheckWindow; observedAt: string; projectIds: string[]; items: HistoryItem[];
} & ({ status: "READY"; progress: Progress; summary: Summary; deliverySummary: DeliverySummary; trend: DeliveryTrend; risks: RiskReview; evidenceDigest: string } |
  { status: "GAP"; progress: Progress; summary?: never; deliverySummary?: never; trend?: never; risks?: never; evidenceDigest?: never } |
  { status: "LIMIT"; progress?: never; summary?: never; deliverySummary?: never; trend?: never; risks?: never; evidenceDigest?: never });

const instant = (startedAt: string) => checkSpan({ startedAt }).start;
type Phase = DeliveryStep["phase"];
const successors: Record<Phase | "PENDING", Phase[]> = {
  PENDING: ["BUILDING"],
  BUILDING: ["BUILDING", "BUILT", "PUBLISHING", "BUILD_FAILED", "SUPERSEDED"],
  BUILT: ["PUBLISHING"],
  BUILD_FAILED: ["BUILDING"],
  SUPERSEDED: [],
  PUBLISHING: ["BUILDING", "PUBLISH_FAILED", "PUBLISHED"],
  PUBLISH_FAILED: ["BUILDING"],
  PUBLISHED: ["DEPLOYING"],
  DEPLOYING: ["DEPLOYED", "DEPLOY_FAILED"],
  DEPLOYED: ["ROLLING_BACK"],
  DEPLOY_FAILED: ["ROLLING_BACK"],
  ROLLING_BACK: ["ROLLED_BACK", "ROLLBACK_FAILED"],
  ROLLED_BACK: [],
  ROLLBACK_FAILED: []
};

function elapsed(from: bigint, until: bigint) {
  const us = Number(until - from);
  if (!count(us, Number.MAX_SAFE_INTEGER)) invalid();
  return us;
}

function checkDelivery(d: NonNullable<HistoryItem["delivery"]>, completed: bigint, observed: bigint) {
  const merge = instant(d.mergeReceivedAt);
  const push = instant(d.pushReceivedAt);
  if (merge < completed || push < completed || typeof d.mergeCommit !== "string" || !/^[0-9a-f]{40}$/.test(d.mergeCommit) ||
      !Array.isArray(d.steps) || !d.steps.length || d.steps.length > 13) invalid();
  // Event reception is the evidence boundary. Neither event supplies the actual merge time.
  const ready = merge > push ? merge : push;
  const times: Partial<Record<Phase, bigint>> = {};
  let previous: Phase | "PENDING" = "PENDING";
  let attempt = 0;
  let last = ready;
  let latest = ready;
  for (const [i, step] of d.steps.entries()) {
    const at = instant(step.observedAt);
    const received = instant(step.receivedAt);
    const processed = instant(step.processedAt);
    if (step.phase === "BUILDING") attempt++;
    if (step.version !== i + 1 || !successors[previous].includes(step.phase) || step.attempt !== attempt || attempt > 3 ||
        (previous === "PUBLISHING" && times.BUILT !== undefined && step.phase !== "PUBLISHED") ||
        at < last || at > received || received > processed || processed > observed || !digest(step.sourceDigest)) invalid();
    last = at;
    previous = step.phase;
    times[step.phase] = at;
    if (processed > latest) latest = processed;
  }
  if (times.PUBLISHED === undefined ? d.artifactId !== undefined :
    typeof d.artifactId !== "string" || !/^artifact-[0-9a-f]{64}$/.test(d.artifactId)) invalid();
  return {
    latest, mergeWait: elapsed(completed, ready),
    timeToPublish: times.PUBLISHED === undefined ? undefined : elapsed(ready, times.PUBLISHED),
    timeToDeploy: times.DEPLOYED === undefined ? undefined : elapsed(times.PUBLISHED!, times.DEPLOYED),
    timeToRollback: times.ROLLED_BACK === undefined ? undefined : elapsed(times.ROLLING_BACK!, times.ROLLED_BACK),
    deployFailed: times.DEPLOY_FAILED !== undefined,
    rollbackFailed: times.ROLLBACK_FAILED !== undefined
  };
}

function checkDeliverySummary(s: DeliverySummary, rows: ReturnType<typeof checkDelivery>[]) {
  if (!s || s.tracked !== rows.length || s.published !== rows.filter(r => r.timeToPublish !== undefined).length ||
      s.deployed !== rows.filter(r => r.timeToDeploy !== undefined).length || s.rolledBack !== rows.filter(r => r.timeToRollback !== undefined).length ||
      s.deployFailed !== rows.filter(r => r.deployFailed).length || s.rollbackFailed !== rows.filter(r => r.rollbackFailed).length) invalid();
  for (const key of ["mergeWait", "timeToPublish", "timeToDeploy", "timeToRollback"] as const) checkBand(s[key], rows.map(r => r[key]));
}

export async function checkHistory(routes: DeliveryRoutes, credential: string, tenant: string,
  projects: string[], window: CheckWindow, signal: AbortSignal) {
  if (!tenant || !validWindow(window) || window.pipelineId !== undefined || !projects.length ||
      projects.length > 8 || !projects.every(id) || new Set(projects).size !== projects.length) invalid();
  const expected = [...projects].sort();
  const params = new URLSearchParams({ from: window.from, until: window.until });
  expected.forEach(project => params.append("projectId", project));
  const { status, body: report } = await requestJSONResponse<HistoryResponse>(
    routes.devops + "check-history?" + params, { signal, headers: { Authorization: "Bearer " + credential } });
  if (status !== 200 || report.scope?.tenantId !== tenant || !isUTCInstant(report.observedAt) ||
      report.window?.from !== window.from || report.window.until !== window.until || report.window.pipelineId !== undefined ||
      !Array.isArray(report.projectIds) || report.projectIds.length !== expected.length ||
      report.projectIds.some((p, i) => p !== expected[i]) || !Array.isArray(report.items) || report.items.length > 64) invalid();
  if (report.status !== "READY" && (report.items.length || report.summary !== undefined ||
      report.deliverySummary !== undefined || report.trend !== undefined || report.risks !== undefined || report.evidenceDigest !== undefined)) invalid();
  if (report.status === "LIMIT") {
    if (report.progress !== undefined) invalid();
    return { ...report, items: [] as CheckSample[] };
  }
  const p = report.progress;
  const observed = instant(report.observedAt);
  if (!p || !count(p.expected, 64) || !count(p.indexed, p.expected) || !count(p.conflicts, p.expected - p.indexed) ||
      !count(p.deliveryExpected, p.expected * 13) || !count(p.deliveryIndexed, p.deliveryExpected) ||
      !count(p.deliveryConflicts, p.deliveryExpected - p.deliveryIndexed) ||
      (p.indexed > 0) !== (p.lastProcessedAt !== undefined) || (p.lastProcessedAt !== undefined && instant(p.lastProcessedAt) > observed) ||
      (p.through !== undefined && (!p.indexed || !/^pipeline-run-[a-f0-9]{48}$/.test(p.through.runId) ||
        instant(p.through.startedAt) < instant(window.from) || instant(p.through.startedAt) >= instant(window.until)))) invalid();
  if (report.status === "GAP") {
    if (p.indexed === p.expected) invalid();
    return { ...report, items: [] as CheckSample[] };
  }
  if (report.status !== "READY" || !digest(report.evidenceDigest) || p.indexed !== p.expected ||
      p.deliveryExpected !== p.deliveryIndexed || p.expected !== report.items.length || p.through?.runId !== report.items[0]?.check.runId ||
      p.through?.startedAt !== report.items[0]?.check.startedAt || report.summary.open) invalid();
  const items = report.items.map(r => r.check);
  verifySamples(window, items, report.summary);
  const receipts = new Map<string, HistoryItem>();
  const events = new Set<string>();
  const deliveries: ReturnType<typeof checkDelivery>[] = [];
  let steps = 0;
  let latest: bigint | undefined;
  for (const r of report.items) {
    const received = instant(r.receivedAt);
    const processed = instant(r.processedAt);
    if (!expected.includes(r.projectId) || !/^audit-[a-f0-9]{64}$/.test(r.eventId) || events.has(r.eventId) ||
        !Number.isSafeInteger(r.version) || r.version < 1 || !r.check.completedAt ||
        received !== instant(r.check.completedAt) || processed < received || processed > observed) invalid();
    events.add(r.eventId);
    receipts.set(r.check.runId, r);
    if (latest === undefined || processed > latest) latest = processed;
    if (r.delivery !== undefined) {
      if (!r.delivery || r.check.checkState !== "SUCCEEDED" || r.check.replay) invalid();
      const delivery = checkDelivery(r.delivery, received, observed);
      deliveries.push(delivery);
      steps += r.delivery.steps.length;
      if (delivery.latest > latest) latest = delivery.latest;
    }
  }
  if (steps !== p.deliveryExpected || (latest !== undefined && latest !== instant(p.lastProcessedAt!))) invalid();
  checkDeliverySummary(report.deliverySummary, deliveries);
  checkTrend(report.trend, report.items);
  checkRisks(report.risks, report.items, report.observedAt);
  return { ...report, items, receipts };
}

export type CheckHistory = Awaited<ReturnType<typeof checkHistory>>;
