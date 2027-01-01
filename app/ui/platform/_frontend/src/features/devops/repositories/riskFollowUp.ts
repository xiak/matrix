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

type RiskWork = {
  task: "CLAIM" | "HANDLE" | "RETURNED" | "REVIEW" | "VERIFY" | "INTERVENE";
  evidenceWindow?: CheckWindow;
  since: string; dueAt: string; urgency: "NORMAL" | "DUE_SOON" | "OVERDUE";
  version: number; pipelineId: string; repositoryBindingId: string; risk: DeliveryRisk;
};
export type RiskReminder = RiskWork & { reminderId: string; read: boolean };
export type RegisterEntry = RiskWork & {
  task: Exclude<RiskWork["task"], "INTERVENE">; evidenceDigest: string; owner?: string;
};
type RiskList<T> = {
  scope: { tenantId: string }; viewerId: string; projectId: string; observedAt: string;
  window: CheckWindow; items: T[]; priorIncomplete?: boolean;
};
export type RiskInbox = RiskList<RiskReminder>;
export type RiskRegister = RiskList<RegisterEntry>;

// Preserve sub-millisecond precision at both policy boundaries. UTC input
// is validated before comparing the fixed-width fractional seconds.
function instant(value: string) {
  if (!isUTCInstant(value) || value.length > 30) invalid();
  return value.slice(0, 19) + "." + value.slice(20, -1).padEnd(9, "0");
}

function validDeadline(item: RiskWork, observedAt: string) {
  const since = instant(item.since), due = instant(item.dueAt), observed = instant(observedAt);
  const minutes = item.task === "CLAIM" ? 30 : item.task === "VERIFY" || item.task === "REVIEW" ? 60 : 240;
  if (since > observed || since.slice(19) !== due.slice(19) ||
    Date.parse(item.dueAt) - Date.parse(item.since) !== minutes * 60000) return false;
  const warning = new Date(Date.parse(item.dueAt) - 600000).toISOString().slice(0, 19) + due.slice(19);
  const urgency = observed >= due ? "OVERDUE" : observed >= warning ? "DUE_SOON" : "NORMAL";
  return item.urgency === urgency && (item.task !== "INTERVENE" || urgency === "OVERDUE");
}

// Opening an older duty must still resolve to the same decision, actor and
// evidence interval. A later reassignment requires a fresh selection.
export function currentDuty(item: RiskReminder | RegisterEntry, view: FollowUp) {
  if ("evidenceDigest" in item) {
    const last = view.events.at(-1);
    const task = view.state === "UNCLAIMED" ? "CLAIM" : view.state === "OWNED" ?
      last?.action === "RETURN" ? "RETURNED" : "HANDLE" : view.state === "SUBMITTED" ?
        view.risk.state === "CLEARED" ? "VERIFY" : "REVIEW" : undefined;
    return item.version === view.events.length && view.owner === item.owner && task === item.task &&
      item.evidenceDigest === view.evidenceDigest && (!last || instant(last.recordedAt) === instant(item.since)) &&
      validDeadline(item, view.observedAt);
  }
  const last = view.events.at(-1);
  const action: Record<RiskReminder["task"], RiskAction> = {
    HANDLE: "REPORT", RETURNED: "REPORT", CLAIM: "CLAIM", INTERVENE: "REASSIGN", REVIEW: "RETURN", VERIFY: "VERIFY"
  };
  if (view.events.length !== item.version || !view.actions.includes(action[item.task]) ||
    !validDeadline(item, view.observedAt)) return false;
  const source = item.evidenceWindow;
  if (!last) return !!source && item.task === "CLAIM" && view.state === "UNCLAIMED" && view.risk.state !== "CLEARED";
  if (last.recordedAt !== item.since) return false;
  if (!source) return item.task === "INTERVENE";
  const series = item.risk.kind === "SLOW_DELIVERY" || item.risk.kind === "CHECK_FAILURES";
  return source.from === last.window.from && (series ? source.until >= last.window.until : source.until === last.window.until) &&
    (item.task !== "RETURNED" || last.action === "RETURN") && (item.task !== "HANDLE" || last.action === "CLAIM");
}

// Older, run-specific signals reopen the UTC second of admission. The
// returned delivery still contains later receipts for that run.
export function admissionSecond(item: RiskWork) {
  const source = item.evidenceWindow;
  return !!source && (item.risk.kind === "STALLED" || item.risk.kind === "DELIVERY_FAILURE") &&
    Date.parse(source.until) - Date.parse(source.from) === 1000;
}

function validateWork(body: RiskList<RiskWork>, tenant: string, actor: string, project: string, period: CheckWindow, maxVersion: number) {
  if (body.scope?.tenantId !== tenant || body.viewerId !== actor || body.projectId !== project || !isUTCInstant(body.observedAt) ||
    !validWindow(body.window) || body.window.pipelineId !== undefined || body.window.from !== period.from || body.window.until !== period.until ||
    body.priorIncomplete !== undefined && typeof body.priorIncomplete !== "boolean" ||
    !Array.isArray(body.items) || body.items.length > 1024) invalid();
  const earlier = new Set<string>();
  let discoveryStart: string | undefined;
  const before = Date.parse(period.until) - 31 * 86400000;
  const admissions = new Set<string>();
  const deliveries = new Map<string, string>();
  let carried = 0;
  const keys = new Set<string>();
  for (const item of body.items) {
    const { pipelineId, repositoryBindingId, risk, task, version } = item;
    const single = risk.kind === "STALLED" || risk.kind === "DELIVERY_FAILURE";
    const min = risk.kind === "SLOW_DELIVERY" ? 5 : 2;
    if (![pipelineId, repositoryBindingId].every(id => typeof id === "string" && pipelineID.test(id)) ||
      !Number.isInteger(version) || version < 0 || version > maxVersion || !["CLAIM", "HANDLE", "RETURNED", "REVIEW", "VERIFY", "INTERVENE"].includes(task) ||
      !validDeadline(item, body.observedAt) ||
      (task !== "CLAIM" && version === 0) || (task === "REVIEW" || task === "VERIFY") && version < 2 || task === "RETURNED" && version < 3 ||
      !["ACTIVE", "VERIFYING", "CLEARED"].includes(risk.state) || (task === "CLAIM" || task === "REVIEW") && risk.state === "CLEARED" ||
      task === "VERIFY" && risk.state !== "CLEARED" || risk.kind === "STALLED" && risk.state === "VERIFYING" ||
      !Array.isArray(risk.runIds) || risk.runIds.length > 64 || new Set(risk.runIds).size !== risk.runIds.length ||
      !risk.runIds.every(id => typeof id === "string" && /^pipeline-run-[a-f0-9]{48}$/.test(id)) ||
      (single ? risk.runIds.length !== 1 || !Number.isInteger(risk.stepVersion) || risk.stepVersion! < 1 || risk.stepVersion! > 13
        : !["CHECK_FAILURES", "SLOW_DELIVERY"].includes(risk.kind) || risk.stepVersion !== undefined || risk.runIds.length < min)) invalid();
    const source = item.evidenceWindow;
    if (source !== undefined) {
      if (!source || !validWindow(source) || source.pipelineId !== undefined || source.from >= period.from ||
        source.until > period.until) invalid();
      if (version === 0 && Date.parse(source.from) < before) {
        if (!admissionSecond(item) || Date.parse(source.until) > before || Date.parse(item.since) < Date.parse(source.from)) invalid();
        admissions.add(source.from);
        const run = risk.runIds[0]!;
        const admission = JSON.stringify([source.from, pipelineId, repositoryBindingId]);
        if (deliveries.has(run) && deliveries.get(run) !== admission) invalid();
        deliveries.set(run, admission);
        if (admissions.size > 8 || deliveries.size > 64) invalid();
      } else if (version === 0) {
        // Trends require continuous recovery evidence through this cutoff.
        if (source.until !== period.until || (discoveryStart && discoveryStart !== source.from)) invalid();
        discoveryStart = source.from;
      } else {
        if (task === "CLAIM" && version < 2 || ++carried > 64) invalid();
        earlier.add(source.from + "/" + source.until);
        if (earlier.size > 8) invalid();
      }
    }
    const key = [risk.kind, risk.runIds.slice(0, single ? 1 : min).join(","), risk.stepVersion].join("/");
    if (keys.has(key)) invalid();
    keys.add(key);
  }
  if (body.items.length - carried > 960) invalid();
}

export function validateInbox(body: RiskInbox, tenant: string, actor: string, project: string, period: CheckWindow, read?: string) {
  validateWork(body, tenant, actor, project, period, 127);
  const seen = new Set<string>();
  for (const { reminderId, read } of body.items) {
    if (typeof reminderId !== "string" || !/^sha256:[a-f0-9]{64}$/.test(reminderId) || seen.has(reminderId) ||
      typeof read !== "boolean") invalid();
    seen.add(reminderId);
  }
  if (read && !body.items.some(item => item.reminderId === read && item.read)) invalid();
  return body;
}

export function validateRegister(body: RiskRegister, tenant: string, viewer: string, project: string, period: CheckWindow) {
  validateWork(body, tenant, viewer, project, period, 128);
  const digests = new Map<string, string>();
  const lanes = new Map<string, string>();
  for (const item of body.items) {
    const { owner, version, task, evidenceDigest, risk, pipelineId, repositoryBindingId } = item;
    if (!["CLAIM", "HANDLE", "RETURNED", "REVIEW", "VERIFY"].includes(task) ||
      (task === "CLAIM" ? owner !== undefined || version === 1 : typeof owner !== "string" || !pipelineID.test(owner)) ||
      "reminderId" in item || "read" in item || "events" in item || "reason" in item || "actions" in item ||
      typeof evidenceDigest !== "string" || !/^sha256:[a-f0-9]{64}$/.test(evidenceDigest)) invalid();
    const source = item.evidenceWindow ?? period;
    const key = source.from + "/" + source.until;
    if (digests.has(key) && digests.get(key) !== evidenceDigest) invalid();
    digests.set(key, evidenceDigest);
    for (const id of risk.runIds) {
      const lane = pipelineId + "/" + repositoryBindingId;
      if (lanes.has(id) && lanes.get(id) !== lane) invalid();
      lanes.set(id, lane);
    }
  }
  return body;
}

export async function riskRegister(routes: DeliveryRoutes, credential: string, tenant: string, viewer: string, project: string,
  period: CheckWindow, signal: AbortSignal) {
  if (!pipelineID.test(project) || !pipelineID.test(viewer) || !tenant || !validWindow(period) || period.pipelineId !== undefined) invalid();
  const params = new URLSearchParams({ from: period.from, until: period.until });
  const { status, body } = await requestJSONResponse<RiskRegister>(routes.devops + "projects/" + project + "/risk-register?" + params,
    { signal, headers: { Authorization: "Bearer " + credential } });
  if (status !== 200) invalid();
  return validateRegister(body, tenant, viewer, project, period);
}

export async function riskInbox(routes: DeliveryRoutes, credential: string, tenant: string, actor: string,
  project: string, period: CheckWindow, signal: AbortSignal, read?: string) {
  if (!pipelineID.test(project) || !pipelineID.test(actor) || !tenant || !validWindow(period) || period.pipelineId !== undefined ||
    read !== undefined && !/^sha256:[a-f0-9]{64}$/.test(read)) invalid();
  const params = new URLSearchParams({ from: period.from, until: period.until });
  const path = routes.devops + "projects/" + project + "/risk-inbox?" + params;
  const headers = { Authorization: "Bearer " + credential };
  const { status, body } = await requestJSONResponse<RiskInbox>(path, !read ? { signal, headers } : {
    signal, method: "POST", headers: { ...headers, "Content-Type": "application/json", "Idempotency-Key": read },
    body: JSON.stringify({ reminderId: read })
  });
  if (status !== 200) invalid();
  return validateInbox(body, tenant, actor, project, period, read);
}

export type RiskSubscription = { number: number; projectId?: string };
export type RiskSubscriptions = {
  scope: { tenantId: string }; viewerId: string; revision: number; items: RiskSubscription[];
};
export type SubscriptionEdit = { previous: RiskSubscriptions; key: string; change: { subscribe: string } | { unsubscribe: number } };
export const maxRiskProjects = 8;

export function validateSubscriptions(value: RiskSubscriptions, tenant: string, viewer: string, edit?: SubscriptionEdit) {
  if (value.scope?.tenantId !== tenant || value.viewerId !== viewer || !Number.isSafeInteger(value.revision) || value.revision < 0 ||
    !Array.isArray(value.items) || value.items.length > maxRiskProjects) invalid();
  const ids = new Set<string>();
  let last = 0;
  for (const { number, projectId } of value.items) {
    if (!Number.isSafeInteger(number) || number <= last || number > value.revision) invalid();
    last = number;
    if (projectId === undefined) continue;
    if (typeof projectId !== "string" || !pipelineID.test(projectId) || ids.has(projectId)) invalid();
    ids.add(projectId);
  }
  if (edit) {
    const { previous, change } = edit;
    if (value.revision !== previous.revision + 1) invalid();
    const expected = "subscribe" in change ? [...previous.items, { number: value.revision, projectId: change.subscribe }]
      : previous.items.filter(item => item.number !== change.unsubscribe);
    if (expected.length !== value.items.length || expected.some((item, i) => {
      const actual = value.items[i]!;
      return item.number !== actual.number || item.projectId !== undefined && actual.projectId !== undefined &&
        item.projectId !== actual.projectId;
    }) || "subscribe" in change && value.items.at(-1)?.projectId !== change.subscribe) invalid();
  }
  return value;
}

export async function riskSubscriptions(routes: DeliveryRoutes, credential: string, tenant: string, viewer: string,
  signal: AbortSignal, edit?: SubscriptionEdit) {
  const headers = { Authorization: "Bearer " + credential };
  const { status, body } = await requestJSONResponse<RiskSubscriptions>(routes.devops + "risk-subscriptions", !edit ? { signal, headers } : {
    signal, method: "POST", headers: { ...headers, "Content-Type": "application/json", "Idempotency-Key": edit.key },
    body: JSON.stringify({ expectedRevision: edit.previous.revision, ...edit.change })
  });
  if (status !== 200) invalid();
  return validateSubscriptions(body, tenant, viewer, edit);
}
