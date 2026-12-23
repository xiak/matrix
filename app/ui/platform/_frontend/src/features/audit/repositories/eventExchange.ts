import { requestJSON } from "@/infrastructure/http/jsonRequest";
import type { AuditResult } from "../domain/audit";

export type Producer = "PAAS" | "DEVOPS";
export type Entry = { action: string; result: AuditResult; outcome?: string; reason?: string; occurredAt: string; requestId: string; decisionId?: string; resourceId?: string; operationId?: string };
export type Timeline = { tenantId: string; kind: string; entries: Entry[]; nextCursor?: string };
const states = ["UNREGISTERED", "REGISTERED", "VERIFIED", "PREVIEWED", "APPROVED", "ACTIVE", "PAUSED", "REVOKED", "QUARANTINED"] as const;
const deliveryStates = ["UNKNOWN", "PENDING", "CONFIRMED", "QUARANTINED", "DEAD"] as const;
const replayStates = ["RUNNING", "COMPLETE", "CANCELLED", "EXPIRED", "INVALIDATED"] as const;
const failures = ["RECEIPT_MISSING", "RETRY_EXHAUSTED", "CONTENT_MISMATCH", "TRANSPORT_UNAVAILABLE", "RECEIVER_UNAVAILABLE"] as const;
export const subscriptionName = /^[a-z][a-z0-9-]{0,31}$/;
export type Subscription = {
  subscription: string; subscriptions: string[]; transport: "postgres" | "jetstream"; ratePerSecond: number;
  canReplay: boolean; jetStreamEnabled: boolean;
  replay?: { id: string; revision: number; state: typeof replayStates[number]; selected: number; completed: number; digest?: string };
  tenantId: string; producer: Producer; source?: string; state: typeof states[number]; revision: number;
  canApprove: boolean; canOperate: boolean; eventType?: string; subjectPrefix?: string; destination?: string; more: boolean;
  deliveries: { id: string; state: typeof deliveryStates[number]; receipt?: string; attempts: number;
    failure?: typeof failures[number]; retryAt?: string; redrive?: "REQUESTED" | "APPROVED"; canApproveRedrive: boolean; canRedrive: boolean;
    event: { subject: string; type: string; source: string; data: { outcome?: string; result: string } } }[];
};

function body(credential: string, payload: unknown) {
  return { method: "POST", headers: { Authorization: "Bearer " + credential, "Content-Type": "application/json" }, body: JSON.stringify(payload) };
}

export async function timeline(credential: string, tenantId: string, cursor?: string) {
  const page = await requestJSON<Timeline>("/api/audit/v1/timeline:query", body(credential, { pageSize: 20, cursor }));
  if (page?.tenantId !== tenantId || page.kind !== "AuditTimelinePage" || !Array.isArray(page.entries) || page.entries.length > 20 ||
    (page.nextCursor !== undefined && !/^t1\.[\w-]{48}$/.test(page.nextCursor)) ||
    page.entries.some((e) => !e || !Number.isFinite(Date.parse(e.occurredAt)) || !e.requestId || !(
      (e.action === "iam.authorization.decided" && e.result === "DENIED" && e.decisionId && !e.resourceId) ||
      (e.action === "managedservice.service-installation.created" && e.result === "ACCEPTED" && e.operationId && e.resourceId) ||
      (e.action === "managedservice.service-installation.ready" && e.result === "SUCCEEDED" && e.resourceId && !e.operationId) ||
      (e.action === "devops.pipeline-run.completed" && e.result === "SUCCEEDED" && e.resourceId && e.outcome && e.reason)
    ))) throw new Error("INVALID_TIMELINE");
  return page;
}

export async function exchange(credential: string, tenantId: string, producer: Producer, subscription: string, request: object) {
  const result = await requestJSON<Subscription>("/api/audit/v1/exchange:execute", body(credential, { ...request, producer, subscription }));
  if (result?.tenantId !== tenantId || result.producer !== producer || !states.includes(result.state) || !Number.isSafeInteger(result.revision) ||
    result.subscription !== subscription || !subscriptionName.test(subscription) || !Array.isArray(result.subscriptions) ||
    result.subscriptions.length > 16 || result.subscriptions.some(name => typeof name !== "string" || !subscriptionName.test(name)) ||
    !["postgres", "jetstream"].includes(result.transport) || !Number.isInteger(result.ratePerSecond) || result.ratePerSecond < 1 || result.ratePerSecond > 100 ||
    typeof result.canReplay !== "boolean" || typeof result.jetStreamEnabled !== "boolean" ||
    (result.replay && (!result.canReplay || !result.replay.id || !replayStates.includes(result.replay.state) ||
      !Number.isInteger(result.replay.completed) || !Number.isInteger(result.replay.selected) ||
      result.replay.completed < 0 || result.replay.selected > 1000 || result.replay.completed > result.replay.selected ||
      (result.replay.state === "COMPLETE" && (result.replay.selected !== result.replay.completed || !result.replay.digest?.match(/^[a-f0-9]{64}$/))))) ||
    typeof result.canApprove !== "boolean" || typeof result.canOperate !== "boolean" ||
    (result.destination && result.destination !== "timeline.v1") || !Array.isArray(result.deliveries) || result.deliveries.length > 25 ||
    result.deliveries.some((entry) => !entry?.id || !deliveryStates.includes(entry.state) || entry.event?.source !== result.source || entry.event?.type !== result.eventType ||
      !Number.isInteger(entry.attempts) || entry.attempts < 0 || typeof entry.canRedrive !== "boolean" || typeof entry.canApproveRedrive !== "boolean" ||
      (entry.failure && !failures.includes(entry.failure)) || (entry.redrive && !["REQUESTED", "APPROVED"].includes(entry.redrive)) ||
      (entry.state === "CONFIRMED") !== !!entry.receipt)) throw new Error("INVALID_SUBSCRIPTION");
  return result;
}
