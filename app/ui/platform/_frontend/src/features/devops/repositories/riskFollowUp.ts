import { requestJSONResponse } from "@/infrastructure/http/jsonRequest";
import { validWindow, type CheckHistory, type CheckWindow, type DeliveryRisk } from "./checkMetrics";
import { pipelineID, type DeliveryRoutes } from "./delivery";
import { isUTCInstant } from "./releaseImpact";

type Ready = Extract<CheckHistory, { status: "READY" }>;
export type RiskAction = "CLAIM" | "REPORT" | "RELEASE" | "RETURN" | "VERIFY" | "REASSIGN";
export type RiskIntent = { action: RiskAction; reason: string; expectedVersion: number; key: string; actor: string };
type Event = {
  version: number; action: RiskAction; actor: string; reason: string; recordedAt: string;
  window: CheckWindow; evidenceDigest: string; risk: DeliveryRisk;
};
type FollowUp = {
  scope: { tenantId: string }; projectId: string; viewerId: string; observedAt: string; evidenceDigest: string; risk: DeliveryRisk;
  state: "UNCLAIMED" | "OWNED" | "SUBMITTED" | "VERIFIED"; owner?: string; events: Event[]; actions: RiskAction[];
  appliedVersion?: number;
};

export function validRiskReason(reason: string) {
  return typeof reason === "string" && !!reason && reason.trim() === reason && [...reason].length <= 240 &&
    !/[\p{Cc}\u2028-\u202e\u2066-\u2069]/u.test(reason);
}

function invalid(): never { throw new Error("INVALID_RISK_FOLLOW_UP"); }

function matches(value: DeliveryRisk, risk: DeliveryRisk, min: number) {
  return value?.kind === risk.kind && value.stepVersion === risk.stepVersion && Array.isArray(value.runIds) &&
    value.runIds.length >= min && value.runIds.length <= risk.runIds.length &&
    value.runIds.every((id, i) => id === risk.runIds[i]) && ["ACTIVE", "VERIFYING", "CLEARED"].includes(value.state);
}

function validate(body: FollowUp, report: Ready, risk: DeliveryRisk, actor?: string, intent?: RiskIntent) {
  if (body.scope?.tenantId !== report.scope.tenantId || body.projectId !== report.projectIds[0] ||
    typeof body.viewerId !== "string" || !pipelineID.test(body.viewerId) || actor && actor !== body.viewerId ||
    body.evidenceDigest !== report.evidenceDigest || !isUTCInstant(body.observedAt) ||
    !matches(body.risk, risk, risk.runIds.length) || body.risk.state !== risk.state ||
    !Array.isArray(body.actions) || new Set(body.actions).size !== body.actions.length ||
    !Array.isArray(body.events) || body.events.length > 128) invalid();

  let owner: string | undefined;
  let state: FollowUp["state"] = "UNCLAIMED";
  let min = risk.kind === "SLOW_DELIVERY" ? 5 : risk.kind === "CHECK_FAILURES" ? 2 : 1;
  let last = -Infinity;
  let cleared = false;
  const possible = (id: string, signal: string): RiskAction[] => {
    if (state === "UNCLAIMED") return ["CLAIM"];
    if (state === "OWNED") return id === owner ? ["REPORT", "RELEASE"] : ["REASSIGN"];
    if (state === "SUBMITTED" && id !== owner) return signal === "CLEARED" ? ["VERIFY", "RETURN"] : ["RETURN"];
    return [];
  };
  for (const [i, event] of body.events.entries()) {
    if (event.version !== i + 1 || typeof event.actor !== "string" || !pipelineID.test(event.actor) ||
      !validRiskReason(event.reason) || !isUTCInstant(event.recordedAt) || Date.parse(event.recordedAt) < last ||
      Date.parse(event.recordedAt) > Date.parse(body.observedAt) || !validWindow(event.window) || event.window.pipelineId !== undefined ||
      !/^sha256:[a-f0-9]{64}$/.test(event.evidenceDigest) || !matches(event.risk, risk, min) ||
      !possible(event.actor, event.risk.state).includes(event.action) || cleared && event.risk.state !== "CLEARED") invalid();
    min = event.risk.runIds.length;
    cleared = event.risk.state === "CLEARED";
    if (cleared && (min !== risk.runIds.length || risk.state !== "CLEARED")) invalid();
    last = Date.parse(event.recordedAt);
    switch (event.action) {
      case "CLAIM": state = "OWNED"; owner = event.actor; break;
      case "REPORT": state = "SUBMITTED"; break;
      case "RETURN": state = "OWNED"; break;
      case "VERIFY": state = "VERIFIED"; break;
      default: state = "UNCLAIMED"; owner = undefined;
    }
  }
  if (body.state !== state || body.owner !== owner || body.actions.some(a =>
    body.events.length === 128 || !possible(body.viewerId, risk.state).includes(a)) ||
    body.appliedVersion !== (intent ? intent.expectedVersion + 1 : undefined)) invalid();
  if (intent) {
    const e = body.events[intent.expectedVersion];
    if (!e || e.actor !== intent.actor || e.action !== intent.action || e.reason !== intent.reason ||
      e.evidenceDigest !== report.evidenceDigest || e.window.from !== report.window.from || e.window.until !== report.window.until ||
      e.risk.state !== risk.state || e.risk.runIds.length !== risk.runIds.length) invalid();
  }
  return body;
}

export function riskFollowUp(routes: DeliveryRoutes, credential: string, subjectId: string | undefined, report: Ready, risk: DeliveryRisk) {
  if (report.projectIds.length !== 1 || !report.risks.items.includes(risk)) invalid();
  const params = new URLSearchParams({
    from: report.window.from, until: report.window.until, evidenceDigest: report.evidenceDigest,
    kind: risk.kind, runId: risk.runIds[0]!, stepVersion: String(risk.stepVersion ?? 0)
  });
  const path = routes.devops + "projects/" + report.projectIds[0] + "/risk-follow-ups?" + params;
  const headers = { Authorization: "Bearer " + credential };
  return async (signal: AbortSignal, intent?: RiskIntent) => {
    const { status, body } = await requestJSONResponse<FollowUp>(path, !intent ? { signal, headers } : {
      signal, method: "POST", headers: { ...headers, "Content-Type": "application/json", "Idempotency-Key": intent.key },
      body: JSON.stringify({ action: intent.action, expectedVersion: intent.expectedVersion, reason: intent.reason })
    });
    if (status !== 200) invalid();
    return validate(body, report, risk, subjectId, intent);
  };
}
