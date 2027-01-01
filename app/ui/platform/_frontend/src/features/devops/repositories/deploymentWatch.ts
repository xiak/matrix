import { HttpProblem } from "@/infrastructure/http/jsonRequest";
import { deliveryClient, pipelineID, type DeliveryRoutes, type Timeline } from "./delivery";
import { registrationClient } from "./registration";
import { deploymentImpact, isUTCInstant } from "./releaseImpact";

type Incident = {
  id: string; generation: number; severity: "WARNING" | "CRITICAL"; reason: "INSTANCE" | "DEPLOYMENT" | "PRESSURE" | "PROBE";
  openedAt: string; lastSeenAt: string; recoveredAt?: string;
};
type Observation = {
  operationId?: string; state: "UNKNOWN" | "ALERT" | "VERIFYING" | "STABLE"; checkedAt: string;
  sampledAt?: string; previousHealthyAt?: string; validUntil?: string; alert?: Incident;
};
type Impact = Awaited<ReturnType<typeof deploymentImpact>>;
const time = Date.parse;

function observation({ target, health }: Impact) {
  const v = target.watch as Observation;
  if (!v || !isUTCInstant(v.checkedAt) || !["UNKNOWN", "ALERT", "VERIFYING", "STABLE"].includes(v.state) ||
      v.operationId !== undefined && (typeof v.operationId !== "string" || !pipelineID.test(v.operationId))) invalid();
  const a = v.alert;
  if (a !== undefined && (!a || typeof a.id !== "string" || !/^sha256:[a-f0-9]{64}$/.test(a.id) ||
      !["INSTANCE", "DEPLOYMENT", "PRESSURE", "PROBE"].includes(a.reason) || !["WARNING", "CRITICAL"].includes(a.severity) ||
      !Number.isSafeInteger(a.generation) || a.generation < 1 || a.generation > target.generation ||
      !isUTCInstant(a.openedAt) || !isUTCInstant(a.lastSeenAt) || time(a.openedAt) > time(a.lastSeenAt) ||
      time(a.lastSeenAt) > time(v.checkedAt) || a.recoveredAt !== undefined && (!isUTCInstant(a.recoveredAt) ||
        time(a.recoveredAt) <= time(a.lastSeenAt) || time(a.recoveredAt) > time(v.checkedAt)))) invalid();
  if (v.state === "UNKNOWN") {
    if (v.sampledAt !== undefined || v.validUntil !== undefined || v.previousHealthyAt !== undefined) invalid();
    return v;
  }
  if (!v.sampledAt || !isUTCInstant(v.sampledAt) || !v.validUntil || !isUTCInstant(v.validUntil) ||
      time(v.sampledAt) > time(v.checkedAt) || time(v.checkedAt) >= time(v.validUntil) ||
      v.state === "ALERT" && (!a || a.recoveredAt || a.lastSeenAt !== v.sampledAt) ||
      v.state !== "ALERT" && (health !== "HEALTHY" || !target.runtimeVerified) ||
      v.state !== "STABLE" && v.previousHealthyAt !== undefined ||
      v.state === "STABLE" && (!v.previousHealthyAt || !isUTCInstant(v.previousHealthyAt) ||
        time(v.previousHealthyAt) >= time(v.sampledAt) || a && (!a.recoveredAt || time(a.recoveredAt) > time(v.sampledAt)))) invalid();
  return v;
}
function invalid(): never { throw new Error("INVALID_DEPLOYMENT_WATCH"); }

function assess(timeline: Timeline, item: Timeline["deliveries"][number], impact: Impact, v: Observation, expired: boolean) {
  const { target, component } = impact;
  const h = item.handoff!;
  if (item.phase === "ROLLBACK_FAILED") return "ROLLBACK_FAILED";
  if (item.phase === "DEPLOYING" || item.phase === "ROLLING_BACK") return item.phase;
  if (!component || target.desiredState !== "RUNNING" || target.generation !== h.generation ||
      target.resourceVersion !== h.observedResourceVersion || target.revisionId !== h.applicationRevisionId ||
      v.operationId !== h.operationId || !item.artifact ||
      (item.phase === "ROLLED_BACK" ? target.revisionId !== h.previousRevisionId : component.artifactDigest !== item.artifact.manifestDigest)) return "DRIFT";
  // The authorization is retained for audit after a terminal rollback receipt.
  if (timeline.rollbackRequest && item.phase !== "ROLLED_BACK") return "QUEUED";
  if (expired || v.state === "UNKNOWN") return "UNKNOWN";
  if (v.state === "ALERT") return "ALERT";
  if (item.phase === "DEPLOY_FAILED") return "DEPLOY_FAILED";
  if (!v.previousHealthyAt || time(v.previousHealthyAt) <= time(item.observedAt)) return "VERIFYING";
  return item.phase === "ROLLED_BACK" ? "RECOVERED" : "HEALTHY";
}

export function watchClient(routes: DeliveryRoutes, tenant: string, credential: string, project: string, pipeline: string) {
  const api = deliveryClient(tenant, credential, routes);
  async function read(signal: AbortSignal) {
    const timeline = await api.timeline(pipeline, project, signal);
    const target = timeline.enrollment?.target;
    const item = timeline.deliveries.find(row => row.handoff);
    if (!target || !item?.handoff) return null;
    signal.throwIfAborted();
    const start = performance.now();
    const impact = await deploymentImpact(routes, tenant, credential, target, signal);
    const v = observation(impact);
    // Bound the lifetime by the hosting clock, including time in flight.
    const deadline = v.validUntil ? start + time(v.validUntil) - time(v.checkedAt) : undefined;
    const expired = deadline !== undefined && deadline <= performance.now();
    const state = assess(timeline, item, impact, v, expired);
    const rollback = state === "ALERT" && item === timeline.deliveries[0] && timeline.executor?.online &&
      !timeline.executor.command.paused && (item.phase === "DEPLOYED" || item.phase === "DEPLOY_FAILED") ?
      JSON.stringify([tenant, project, pipeline, timeline.revisionDigest, item.candidate.runId, item.version, item.artifact?.id,
        target.applicationId, target.component, target.deploymentId, item.handoff.generation, item.handoff.observedResourceVersion,
        item.handoff.operationId, item.handoff.previousRevisionId, item.handoff.applicationRevisionId, v.alert?.id, v.alert?.reason, v.alert?.severity]) : undefined;
    return { timeline, item, impact, observation: v, state, rollback, deadline: expired ? undefined : deadline } as const;
  }
  return {
    read,
    async rollback(expected: string, signal: AbortSignal) {
      const current = await read(signal);
      signal.throwIfAborted();
      if (!expected || current?.rollback !== expected) throw new HttpProblem(409, "ROLLBACK_TARGET_CHANGED");
      await registrationClient(tenant, credential, signal, routes).rollback(current.timeline, current.item.candidate.runId);
    }
  };
}
export type WatchResult = NonNullable<Awaited<ReturnType<ReturnType<typeof watchClient>["read"]>>>;
