import { requestJSON } from "@/infrastructure/http/jsonRequest";
import type { AuditResult } from "../domain/audit";

export type Producer = "PAAS" | "DEVOPS";
export type Entry = { action: string; result: AuditResult; outcome?: string; reason?: string; occurredAt: string; requestId: string; decisionId?: string; resourceId?: string; operationId?: string };
export type Timeline = { tenantId: string; kind: string; entries: Entry[]; nextCursor?: string };
const states = ["UNREGISTERED", "REGISTERED", "VERIFIED", "PREVIEWED", "APPROVED", "ACTIVE", "PAUSED", "REVOKED", "QUARANTINED"] as const;
const deliveryStates = ["UNKNOWN", "PENDING", "CONFIRMED", "QUARANTINED"] as const;
export type Subscription = {
  tenantId: string; producer: Producer; source?: string; state: typeof states[number]; revision: number;
  canApprove: boolean; canOperate: boolean; eventType?: string; subjectPrefix?: string; destination?: string; more: boolean;
  deliveries: { id: string; state: typeof deliveryStates[number]; receipt?: string; event: { subject: string; type: string; source: string; data: { outcome?: string; result: string } } }[];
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

export async function exchange(credential: string, tenantId: string, producer: Producer, request: object) {
  const result = await requestJSON<Subscription>("/api/audit/v1/exchange:execute", body(credential, { producer, ...request }));
  if (result?.tenantId !== tenantId || result.producer !== producer || !states.includes(result.state) || !Number.isSafeInteger(result.revision) ||
    typeof result.canApprove !== "boolean" || typeof result.canOperate !== "boolean" ||
    (result.destination && result.destination !== "timeline.v1") || !Array.isArray(result.deliveries) || result.deliveries.length > 25 ||
    result.deliveries.some((entry) => !entry?.id || !deliveryStates.includes(entry.state) || entry.event?.source !== result.source || entry.event?.type !== result.eventType ||
      (entry.state === "CONFIRMED") !== !!entry.receipt)) throw new Error("INVALID_SUBSCRIPTION");
  return result;
}
