import { requestJSON } from "@/infrastructure/http/jsonRequest";
import type { AuditResult } from "../domain/audit";

export type Producer = "PAAS" | "DEVOPS";
export type Entry = { action: string; result: AuditResult; outcome?: string; reason?: string; occurredAt: string; requestId: string; decisionId?: string; resourceId?: string; operationId?: string };
export type Timeline = { sitesEnabled?: boolean; tenantId: string; kind: string; entries: Entry[]; nextCursor?: string };
const states = ["UNREGISTERED", "REGISTERED", "VERIFIED", "PREVIEWED", "APPROVED", "ACTIVE", "PAUSED", "REVOKED", "QUARANTINED"] as const;
const deliveryStates = ["UNKNOWN", "PENDING", "CONFIRMED", "QUARANTINED", "DEAD"] as const;
const replayStates = ["RUNNING", "COMPLETE", "CANCELLED", "EXPIRED", "INVALIDATED"] as const;
const failures = ["RECEIPT_MISSING", "RETRY_EXHAUSTED", "CONTENT_MISMATCH", "TRANSPORT_UNAVAILABLE", "RECEIVER_UNAVAILABLE"] as const;
export const subscriptionName = /^[a-z][a-z0-9-]{0,31}$/;
export type DeliveryRoute = { id: string; epoch: number; digest: string; durable: boolean };

function validRoute(route: DeliveryRoute) {
  return typeof route?.id === "string" && subscriptionName.test(route.id) &&
    typeof route.durable === "boolean" && Number.isSafeInteger(route.epoch) && route.epoch > 0 &&
    typeof route.digest === "string" && /^[0-9a-f]{64}$/.test(route.digest);
}

export type Subscription = {
  subscription: string; subscriptions: string[]; route?: DeliveryRoute; routes: DeliveryRoute[]; eventTypes: { type: string; label: string }[]; ratePerSecond: number;
  canReplay: boolean;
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

export async function timeline(credential: string, tenantId: string, pageSize: number, cursor?: string) {
  const page = await requestJSON<Timeline>("/api/audit/v1/timeline:query", body(credential, { pageSize, cursor }));
  if (page?.tenantId !== tenantId || page.kind !== "AuditTimelinePage" || !Array.isArray(page.entries) || page.entries.length > pageSize ||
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
    !Array.isArray(result.eventTypes) || result.eventTypes.length > 64 ||
    result.eventTypes.some(item => typeof item?.type !== "string" || !/^[a-z][a-z0-9.-]{0,127}$/.test(item.type) ||
      typeof item.label !== "string" || !/^[a-z][A-Za-z0-9]{0,31}$/.test(item.label)) ||
    new Set(result.eventTypes.map(item => item.type)).size !== result.eventTypes.length ||
    !Array.isArray(result.routes) || result.routes.length > 16 || result.routes.some(route => !validRoute(route)) ||
    new Set(result.routes.map(route => route.id)).size !== result.routes.length ||
    (result.route !== undefined && !validRoute(result.route)) ||
    (!!result.eventType && !result.route && !["QUARANTINED", "REVOKED"].includes(result.state)) ||
    !Number.isInteger(result.ratePerSecond) || result.ratePerSecond < 1 || result.ratePerSecond > 100 ||
    typeof result.canReplay !== "boolean" ||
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

const siteStates = ["REGISTERED", "REQUESTED", "ACTIVE", "REVOKED"] as const;
const coverage = ["UNSEEN", "OBSERVING", "PARTIAL", "CATCHING_UP", "UNAVAILABLE", "STALE", "GAP"] as const;
export type SiteStatus = {
  tenantId: string; source: string; name: string; revision: number; epoch: number;
  state: typeof siteStates[number]; coverage: typeof coverage[number]; certificateFingerprint: string;
  position: number; receipt?: string; verified: boolean; lastContact?: string;
  canRequest: boolean; canApprove: boolean; canRevoke: boolean;
  recent: { sequence: number; occurredAt: string; receivedAt: string; requestId: string; method: string; status: number }[];
};
export type SiteCommand = "status" | "request" | "approve" | "revoke" | "verify";
export async function siteCommand(credential: string, tenantId: string, name: string, command: SiteCommand, prior?: SiteStatus) {
  const read = command === "status" || command === "verify";
  const result = await requestJSON<SiteStatus>("/api/audit/v1/sites:execute", body(credential,
    read ? { name, command } : { name, command, revision: prior?.revision, requestId: crypto.randomUUID() }));
  const validID = /^[0-9a-f]{32}$/;
  const validHash = /^[0-9a-f]{64}$/;
  if (!result || result.tenantId !== tenantId || result.name !== name || !validID.test(result.source) ||
    (prior && result.source !== prior.source) || !siteStates.includes(result.state) || !coverage.includes(result.coverage) ||
    !Number.isSafeInteger(result.revision) || result.revision < 1 || !Number.isSafeInteger(result.epoch) || result.epoch < 0 ||
    !Number.isSafeInteger(result.position) || result.position < 0 || (result.position > 0 ? !validHash.test(result.receipt ?? "") : !!result.receipt) ||
    (result.certificateFingerprint !== "" && !validHash.test(result.certificateFingerprint)) || (result.lastContact && !Number.isFinite(Date.parse(result.lastContact))) ||
    [result.canRequest, result.canApprove, result.canRevoke].some(v => typeof v !== "boolean") ||
    result.verified !== (command === "verify") || !Array.isArray(result.recent) || result.recent.length !== Math.min(12, result.position) ||
    result.recent.some((item, i) => !item || item.sequence !== result.position - i || !validID.test(item.requestId) ||
      !Number.isFinite(Date.parse(item.occurredAt)) || !Number.isFinite(Date.parse(item.receivedAt)) ||
      !Number.isInteger(item.status) || item.status < 100 || item.status > 599 ||
      !["GET", "HEAD", "PUT", "POST", "PATCH", "DELETE", "OPTIONS"].includes(item.method))) throw new Error("INVALID_SITE_STATUS");
  return result;
}
