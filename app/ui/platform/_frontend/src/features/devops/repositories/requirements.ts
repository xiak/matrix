import { validPlan, type ReleasePlan } from "../domain/releasePlan";
import { requestJSONResponse } from "@/infrastructure/http/jsonRequest";
import {
  decisions, outcome, planTime, risks, validRequirementId, validText, type Decision, type RequirementState
} from "../domain/requirement";
import { commit, pipelineID, states, validReference, type ChangeReference, type DeliveryRoutes, type ProjectChange } from "./delivery";
import { sameRevision, validJiraView, validRevision, type JiraCommand, type JiraRevision, type JiraView } from "./jira";
import { isUTCInstant } from "./releaseImpact";
import { validLimits, type PlanPolicy } from "./planPolicy";

export type RequirementSummary = {
  taskStartVersion?: number;
  id: string; title: string; release: string; plannedAt: string; state: RequirementState; version: number; updatedAt: string;
};
export type RequirementContent = Pick<RequirementSummary, "title" | "release" | "plannedAt"> & {
  jira?: JiraRevision; design: string; criteria: string; risk: typeof risks[number]; changes: ChangeReference[];
};
type ProjectScope = { scope: { tenantId: string }; projectId: string };
export type TaskGate = {
  requirementVersion: number; status: "READY" | "BLOCKED" | "STALE"; digest: string;
  total: number; merged: number; untested: number; pending: number; returned: number; passed: number; openDefects: number;
};
const deploymentStates = ["PENDING", "FAILED", "SUPERSEDED", "ROLLBACK_PENDING", "ROLLED_BACK", "ROLLBACK_FAILED", "UNVERIFIED", "DEPLOYED"] as const;
type DeploymentCheck = ChangeReference & {
  status: typeof deploymentStates[number];
  receipt?: { runId: string; version: number; operationId: string; manifestDigest: string };
};
export type RequirementDelivery = {
  requirementVersion: number; status: "READY" | "BLOCKED" | "ACCEPTED"; items: DeploymentCheck[]; digest?: string;
};
export type Requirement = ProjectScope & RequirementSummary & RequirementContent & {
  taskGate?: TaskGate; deliveryCheck?: RequirementDelivery;
  owner: string; actor: string; action: Decision | "SAVE"; reason?: string; actors?: { id: string; username: string }[];
};
export type RequirementPage = ProjectScope & { items: RequirementSummary[]; nextAfter?: string };
type ReleaseSchedule = {
  release: string; firstPlannedAt: string; lastPlannedAt: string; total: number; reviewed: number; accepted: number;
};
type ReleaseSchedules = ProjectScope & { items: ReleaseSchedule[]; nextAfter?: string };
const batchStates = ["WAITING_APPROVAL", "BLOCKED", "CANCELLED", "APPROVED", "REJECTED", "RELEASING"] as const;
export type ReleaseProgress = ProjectScope & {
  release: string; observedAt: string; status: "EMPTY" | "LIMIT" | "IN_PROGRESS" | "READY" | "CONFLICT" | "ACCEPTED";
  members: (RequirementSummary & { changes: ChangeReference[]; taskGate?: TaskGate; deliveryCheck?: RequirementDelivery })[];
  batch?: { version: number; recordedAt: string; state: typeof batchStates[number]; archived: boolean; matches: boolean;
    digest: string; plan: ReleasePlan; approvedBy?: string };
  acceptanceDigest?: string;
};
const releaseCursor = (value: string) => typeof value === "string" && /^[A-Za-z0-9_-]{2,342}\.[0-9a-f]{64}$/.test(value);
const integrationStates = ["CHECKED", "MERGED", "CHECK_INCOMPLETE", "REPLAY", "CONFIG_CHANGED", "HEAD_CHANGED",
  "BASE_CHANGED", "NOT_MERGEABLE", "CLOSED", "REVIEW_REQUIRED", "UNVERIFIED", "MERGE_UNCONFIRMED"] as const;
type IntegrationItem = ChangeReference & Pick<ProjectChange, "repositoryBindingId" | "changeNumber" | "headCommit" | "checkState"> & {
  baseCommit: string; status: typeof integrationStates[number];
  currentHead?: string; currentBase?: string; mergeable?: boolean; mergeCommit?: string;
  mergeTrial?: { status: "PREPARED"; mergeBase: string; archiveDigest: string } | { status: "CONFLICT" | "UNAVAILABLE" };
};
export type AdmissionAction = "SUBMIT" | "APPROVE" | "RETURN" | "CANCEL";
type OriginStatus = "PASSED" | "MISSING" | "MISMATCH";
type OriginState = OriginStatus | "NOT_STARTED" | "INVALIDATED" | "EXPIRED" | "LEGACY";
type OriginItem = ChangeReference & { itemOrdinal: number } & (
  { status: "PASSED"; reason: "VERIFIED"; mode: "GRAPH" | "SEQUENTIAL"; verificationAttempt: number;
    signedResults: number; revisionDigest: string; archiveDigest: string; buildDigest: string; checkDigest: string; evidenceDigest: string } |
  { status: "MISSING"; reason: "NO_SOURCE" | "NO_BUILD" | "NO_REPORT" | "NO_SIGNATURE" } |
  { status: "MISMATCH"; reason: "MISMATCH" }
);
type OriginReport = {
  checker: "MATRIX_EXECUTION_ORIGIN"; checkerVersion: 1; policy: "SIGNED_SOURCE"; policyVersion: 1;
  entry: number; basisDigest: string; issuedAt: string; expiresAt: string;
  status: OriginStatus; reportDigest: string; items: OriginItem[];
};
type AdmissionReceipt = ProjectScope & {
  requirementId: string; requirementVersion: number; release: string;
  version: number; entry: number; basisDigest: string; requestedBy: string; submittedAt: string; expiresAt: string;
  actor: string; action: AdmissionAction; reason: string; recordedAt: string;
} & (
  { definitionVersion: 1; provenanceDigest?: never; provenanceStatus?: never } |
  { definitionVersion: 2; provenanceDigest: string; provenanceStatus: OriginStatus }
);
const admissions = ["READY", "BLOCKED", "PROVENANCE_BLOCKED", "WAITING_EXTERNAL", "WAITING_REVIEW", "APPROVED", "RETURNED",
  "CANCELLED", "EXPIRED", "CHANGED", "PARTIAL", "MERGED"] as const;
type Admission = {
  status: typeof admissions[number];
  basisDigest: string; canSubmit: boolean; last?: AdmissionReceipt;
};
type GateState = "MERGED" | "PARTIAL" | "REVIEW_NEEDED" | "BLOCKED" | "PASSED" | "WAITING_EXTERNAL" | "WAITING_PROVENANCE";
export type IntegrationNode = { id: string; kindVersion: 1; needs: string[] } & (
  { kind: "REQUIREMENT_REVIEW"; state: RequirementState } |
  { kind: "RUN_RESULT"; state: IntegrationItem["checkState"]; itemOrdinal: number } |
  { kind: "SOURCE_CHECK"; state: IntegrationItem["status"]; itemOrdinal: number } |
  { kind: "EXECUTION_ORIGIN"; state: OriginState } |
  { kind: "SUBMISSION_GATE" | "APPROVAL_GATE"; state: GateState } |
  { kind: "HUMAN_ADMISSION"; state: Admission["status"] | "NOT_STARTED" }
);
export type IntegrationReview = ProjectScope & {
  requirementId: string; version: number; observedAt: string;
  status: "BLOCKED" | "CHECKED" | "PARTIAL" | "MERGED"; items: IntegrationItem[]; admission?: Admission;
  provenance?: OriginReport;
  workflow: { definitionId: "requirement-integration"; definitionVersion: 2; definitionDigest: string; nodes: IntegrationNode[] };
};
type ReleaseMember = Pick<RequirementSummary, "id" | "title" | "version" | "state"> & {
  runIds: string[]; admission?: Admission["status"]; basisDigest?: string; decisionVersion?: number;
};
type JointCheck = {
  hostRunId: string; digest: string; attempt: number; requestedAt: string; completedAt?: string;
  status: "QUEUED" | "RUNNING" | "UNAVAILABLE" | "UNSUPPORTED" | "PASSED" | "FAILED";
  archiveDigest?: string; receiptDigest?: string; test?: "PASSED" | "FAILED"; vet?: "PASSED" | "FAILED" | "NOT_RUN";
};
type Reconciliation = {
  status: "MATCHED" | "REMAINING" | "BLOCKED"; reason?: "SOURCE" | "ADMISSION" | "JOINT"; prior?: JointCheck;
  items: { runId: string; status: "MATCHED" | "DIFFERENT" | "MOVED" | "UNVERIFIED" | "BLOCKED" | "REMAINING"; archiveDigest?: string }[];
};
export type ReleaseIntegration = ProjectScope & {
  release: string; observedAt: string; policy: Pick<PlanPolicy, "version" | "digest" | "limits">;
  status: "LIMIT" | "EMPTY" | "READY" | "BLOCKED" | "PARTIAL" | "MERGED"; digest?: string;
  joint?: JointCheck; reconciliation?: Reconciliation; members: ReleaseMember[]; items: IntegrationItem[]; conflicts: { firstRunId: string; secondRunId: string }[];
};
export type RequirementCommand = { expectedVersion: number } & (
  | ({ action: "SAVE" } & RequirementContent)
  | { action: Decision; reason: string; taskDigest?: string; deliveryDigest?: string }
);
const cursor = /^[a-z0-9][a-z0-9-]{0,47}\.[a-f0-9]{64}$/;
const positive = (n: number) => Number.isSafeInteger(n) && n > 0;
const principal = (id: string) => typeof id === "string" && pipelineID.test(id);
function reject(): never { throw new Error("INVALID_PROJECT_REQUIREMENT"); }

function checkSummary(row: RequirementSummary) {
  if (!row || !validRequirementId(row.id) || !positive(row.version) ||
      (row.taskStartVersion !== undefined && (!positive(row.taskStartVersion) ||
        row.taskStartVersion >= row.version || row.version - row.taskStartVersion > 5)) ||
      typeof row.state !== "string" || !Object.hasOwn(decisions, row.state) ||
      !validText("title", row.title) || !validText("release", row.release) ||
      typeof row.plannedAt !== "string" || planTime(row.plannedAt.slice(0, -1)) !== row.plannedAt ||
      typeof row.updatedAt !== "string" || planTime(row.updatedAt.slice(0, -1)) !== row.updatedAt) reject();
}
function checkContent(value: RequirementContent) {
  if (value.jira !== undefined && !validRevision(value.jira)) reject();
  if (!validText("design", value.design) || !validText("criteria", value.criteria) || !risks.includes(value.risk)) reject();
  checkChanges(value.changes);
}
function checkChanges(changes: ChangeReference[]) {
  if (!Array.isArray(changes) || changes.length > 8 ||
      changes.some((ref) => !validReference(ref) || Object.keys(ref).length !== 3) ||
      new Set(changes.map((ref) => ref.pipelineId)).size !== changes.length ||
      new Set(changes.map((ref) => ref.runId)).size !== changes.length) reject();
}

const remoteCommit = (s: unknown) => typeof s === "string" && /^[a-f0-9]{40}$/.test(s);
function checkIntegrationItem(row: IntegrationItem, ref?: ChangeReference) {
  if (!validReference(row) || (ref && (row.pipelineId !== ref.pipelineId || row.runId !== ref.runId || row.inputDigest !== ref.inputDigest)) ||
      typeof row.repositoryBindingId !== "string" || !pipelineID.test(row.repositoryBindingId) || !positive(row.changeNumber) ||
      typeof row.headCommit !== "string" || !commit.test(row.headCommit) ||
      typeof row.baseCommit !== "string" || !commit.test(row.baseCommit) ||
      !states.includes(row.checkState) || !integrationStates.includes(row.status)) reject();
  const trial = row.mergeTrial;
  if (trial !== undefined) {
    if (!trial) reject();
    if (trial.status === "PREPARED") {
      if (Object.keys(trial).length !== 3 || typeof trial.mergeBase !== "string" || !commit.test(trial.mergeBase) ||
          /^0+$/.test(trial.mergeBase) || trial.mergeBase.length !== row.headCommit.length ||
          trial.mergeBase.length !== row.baseCommit.length || !digest(trial.archiveDigest) ||
          row.checkState === "QUEUED" || row.checkState === "FETCHING") reject();
    } else if ((trial.status !== "CONFLICT" && trial.status !== "UNAVAILABLE") ||
        Object.keys(trial).length !== 1 || row.checkState !== "FAILED") reject();
  }
  const live = row.currentHead !== undefined || row.currentBase !== undefined;
  if ((live && (!remoteCommit(row.currentHead) || !remoteCommit(row.currentBase))) ||
      (row.mergeable !== undefined && (!live || typeof row.mergeable !== "boolean"))) reject();
  if (row.status === "CHECK_INCOMPLETE" && row.checkState === "SUCCEEDED") reject();
  if (row.status === "MERGED") {
    if (row.checkState !== "SUCCEEDED" || !remoteCommit(row.mergeCommit) || live) reject();
  } else if (row.mergeCommit !== undefined) reject();
  // A signed push can invalidate a check even after the branch returns to its old commit.
  if ((row.status === "CHECKED" || row.status === "REVIEW_REQUIRED") && (row.checkState !== "SUCCEEDED" || row.currentHead !== row.headCommit ||
      row.currentBase !== row.baseCommit || row.mergeable !== true)) reject();
}

const digest = (s: string) => typeof s === "string" && /^sha256:[a-f0-9]{64}$/.test(s);
// Compare the fractional UTC part too. A PostgreSQL timestamp can differ
// from the deadline by less than the millisecond retained by Date.parse.
function instant(value: string) {
  const fraction = value.slice(19, -1).replace(/^\./, "");
  if (fraction.length > 9) reject();
  return value.slice(0, 19) + fraction.padEnd(9, "0");
}
function checkReceipt(item: Requirement, d: AdmissionReceipt) {
  if (d?.scope?.tenantId !== item.scope.tenantId || d.projectId !== item.projectId || d.requirementId !== item.id ||
      d.requirementVersion !== item.version || d.release !== item.release ||
      !positive(d.version) || !positive(d.entry) || !principal(d.actor) || !principal(d.requestedBy) ||
      !digest(d.basisDigest) || !validText("reason", d.reason) || !isUTCInstant(d.recordedAt) ||
      !isUTCInstant(d.submittedAt) || !isUTCInstant(d.expiresAt) ||
      Date.parse(d.expiresAt) - Date.parse(d.submittedAt) !== 86400000 ||
      instant(d.expiresAt).slice(19) !== instant(d.submittedAt).slice(19) ||
      instant(d.recordedAt) < instant(d.submittedAt) || instant(d.recordedAt) >= instant(d.expiresAt)) reject();
  if (d.definitionVersion === 1) {
    if ("provenanceDigest" in d || "provenanceStatus" in d) reject();
  } else if (d.definitionVersion !== 2 || !digest(d.provenanceDigest) ||
      !["PASSED", "MISSING", "MISMATCH"].includes(d.provenanceStatus) ||
      (d.provenanceStatus !== "PASSED" && (d.action === "APPROVE" || d.version === d.entry + 2))) reject();
  const self = d.actor === d.requestedBy;
  switch (d.action) {
    case "SUBMIT":
      if (!self || d.version !== d.entry || d.recordedAt !== d.submittedAt) reject();
      break;
    case "APPROVE": case "RETURN":
      if (self || d.actor === item.owner || d.version !== d.entry + 1) reject();
      break;
    case "CANCEL":
      if (!self || ![1, 2].includes(d.version - d.entry)) reject();
      break;
    default: reject();
  }
}

// The signed evidence is frozen on submission. Later remote observations and
// child runs must not replace the inputs of that admission entry.
function checkOrigin(report: IntegrationReview): OriginState {
  const { admission, provenance: proof, items, observedAt } = report;
  const last = admission?.last;
  if (last?.definitionVersion === 2) {
    if (!proof || Object.keys(proof).length !== 11 || proof.checker !== "MATRIX_EXECUTION_ORIGIN" ||
        proof.checkerVersion !== 1 || proof.policy !== "SIGNED_SOURCE" || proof.policyVersion !== 1 ||
        proof.entry !== last.entry || proof.basisDigest !== last.basisDigest || proof.issuedAt !== last.submittedAt ||
        proof.expiresAt !== last.expiresAt || proof.status !== last.provenanceStatus || proof.reportDigest !== last.provenanceDigest ||
        !Array.isArray(proof.items) || proof.items.length !== items.length) reject();
    let overall: OriginStatus = "PASSED";
    for (const [i, row] of proof.items.entries()) {
      const ref = items[i]!;
      if (!row || row.itemOrdinal !== i + 1 || row.pipelineId !== ref.pipelineId ||
          row.runId !== ref.runId || row.inputDigest !== ref.inputDigest) reject();
      const size = Object.keys(row).length;
      if (row.status === "PASSED") {
        if (size !== 14 || row.reason !== "VERIFIED" || !digest(row.revisionDigest) || !digest(row.archiveDigest) ||
            !digest(row.buildDigest) || !digest(row.checkDigest) || !digest(row.evidenceDigest) ||
            !positive(row.verificationAttempt) || row.verificationAttempt > 100 ||
            (row.mode === "SEQUENTIAL" ? row.signedResults !== 1 :
              row.mode !== "GRAPH" || !Number.isInteger(row.signedResults) || row.signedResults < 2 || row.signedResults > 6)) reject();
      } else if (row.status === "MISSING") {
        if (size !== 6 || !["NO_SOURCE", "NO_BUILD", "NO_REPORT", "NO_SIGNATURE"].includes(row.reason)) reject();
        if (overall !== "MISMATCH") overall = "MISSING";
      } else if (row.status === "MISMATCH" && size === 6 && row.reason === "MISMATCH") overall = "MISMATCH";
      else reject();
    }
    if (proof.status !== overall) reject();
  } else if ("provenance" in report) reject();
  if (!last) return "NOT_STARTED";
  if (last.action === "CANCEL" || last.action === "RETURN") return "INVALIDATED";
  if (instant(observedAt) >= instant(last.expiresAt)) return "EXPIRED";
  return last.definitionVersion === 1 ? "LEGACY" : last.provenanceStatus;
}

// The two gates describe the same material at this observation. Neither is a grant.
function checkWorkflow(item: Requirement, report: IntegrationReview, eligible: boolean) {
  const { workflow, items, status, admission } = report;
  if (!workflow || workflow.definitionId !== "requirement-integration" || workflow.definitionVersion !== 2 ||
      !digest(workflow.definitionDigest) || Object.keys(workflow).length !== 4 || !Array.isArray(workflow.nodes) ||
      workflow.nodes.length !== 5 + 2 * items.length) reject();
  let index = 0;
  function check(id: string, kind: IntegrationNode["kind"], state: IntegrationNode["state"], needs: string[], ordinal?: number) {
    const node = workflow.nodes[index++];
    if (!node || node.id !== id || node.kind !== kind || node.kindVersion !== 1 || node.state !== state ||
        !Array.isArray(node.needs) || node.needs.length !== needs.length || node.needs.some((v, i) => v !== needs[i]) ||
        (ordinal === undefined ? "itemOrdinal" in node : !("itemOrdinal" in node) || node.itemOrdinal !== ordinal) ||
        Object.keys(node).length !== (ordinal === undefined ? 5 : 6)) reject();
  }
  check("review", "REQUIREMENT_REVIEW", item.state, []);
  const inputs = ["review"];
  items.forEach((row, i) => {
    const n = i + 1;
    check("run-" + n, "RUN_RESULT", row.checkState, [], n);
    check("source-" + n, "SOURCE_CHECK", row.status, ["run-" + n], n);
    inputs.push("source-" + n);
  });
  const common = status === "MERGED" || status === "PARTIAL" ? status :
    item.state !== "REVIEWED" ? "REVIEW_NEEDED" : !eligible ? "BLOCKED" : undefined;
  check("submit", "SUBMISSION_GATE", common ?? "PASSED", inputs);
  const origin = checkOrigin(report);
  check("origin", "EXECUTION_ORIGIN", origin, ["submit"]);
  const approval = origin === "NOT_STARTED" || origin === "INVALIDATED" || origin === "EXPIRED" ? "WAITING_PROVENANCE" :
    origin === "MISSING" || origin === "MISMATCH" ? "BLOCKED" : status === "CHECKED" ? "PASSED" : "WAITING_EXTERNAL";
  check("approve", "APPROVAL_GATE", common ?? approval, [...inputs, "origin"]);
  check("admission", "HUMAN_ADMISSION", admission?.status ?? "NOT_STARTED", ["submit", "approve"]);
}

// Check the admission against the same observation, never the browser clock.
function checkAdmission(item: Requirement, report: IntegrationReview, eligible: boolean) {
  const stage = report.admission;
  if (item.state !== "REVIEWED") {
    if (stage !== undefined) reject();
    return;
  }
  if (!stage || !digest(stage.basisDigest)) reject();
  const { last } = stage;
  if (last !== undefined) {
    checkReceipt(item, last);
    if (instant(last.recordedAt) > instant(report.observedAt)) reject();
  }
  let expected: Admission["status"];
  if (report.status === "MERGED" || report.status === "PARTIAL") expected = report.status;
  else if (!last) expected = eligible ? "READY" : "BLOCKED";
  else if (last.action === "CANCEL") expected = "CANCELLED";
  else if (last.action === "RETURN") expected = "RETURNED";
  else if (instant(report.observedAt) >= instant(last.expiresAt)) expected = "EXPIRED";
  else if (last.basisDigest !== stage.basisDigest ||
    report.items.some(row => ["HEAD_CHANGED", "BASE_CHANGED", "CONFIG_CHANGED", "CLOSED"].includes(row.status))) expected = "CHANGED";
  else if (!eligible) expected = "BLOCKED";
  else if (last.definitionVersion === 2 && last.provenanceStatus !== "PASSED") expected = "PROVENANCE_BLOCKED";
  else if (report.status !== "CHECKED") expected = "WAITING_EXTERNAL";
  else expected = last.action === "SUBMIT" ? "WAITING_REVIEW" : "APPROVED";
  if (stage.status !== expected ||
      stage.canSubmit !== (eligible && ["READY", "CANCELLED", "RETURNED", "EXPIRED"].includes(expected))) reject();
}

export function admissionActions(item: Requirement, stage: Admission, actor: string): AdmissionAction[] {
  if (!principal(actor)) return [];
  if (stage.canSubmit) return ["SUBMIT"];
  const { last, status } = stage;
  if (!last || ["EXPIRED", "PARTIAL", "MERGED"].includes(status)) return [];
  if (last.requestedBy === actor && (last.action === "SUBMIT" || last.action === "APPROVE")) return ["CANCEL"];
  if (actor === item.owner || last.action !== "SUBMIT") return [];
  return status === "WAITING_REVIEW" ? ["APPROVE", "RETURN"] : ["RETURN"];
}

function checkMember(member: ReleaseMember, rows: IntegrationItem[]) {
  const { admission, basisDigest, decisionVersion } = member;
  if (member.state !== "REVIEWED" || !rows.length) {
    if (admission !== undefined || basisDigest !== undefined || decisionVersion !== undefined) reject();
    return;
  }
  if (!admission || !admissions.includes(admission) || !basisDigest || !digest(basisDigest) ||
      (decisionVersion !== undefined && !positive(decisionVersion))) reject();
  const merged = rows.filter(r => r.status === "MERGED").length;
  if (merged) {
    if (admission !== (merged === rows.length ? "MERGED" : "PARTIAL")) reject();
    return;
  }
  const eligible = rows.every(r => r.status === "CHECKED" || r.status === "REVIEW_REQUIRED");
  const checked = rows.every(r => r.status === "CHECKED");
  if (!decisionVersion) {
    if (admission !== (eligible ? "READY" : "BLOCKED")) reject();
  } else if (admission === "MERGED" || admission === "PARTIAL" || admission === "READY" ||
      (admission === "APPROVED" && (!checked || decisionVersion < 2)) ||
      (admission === "WAITING_REVIEW" && !checked) || (admission === "WAITING_EXTERNAL" && (!eligible || checked)) ||
      (admission === "BLOCKED" && eligible) || (admission === "PROVENANCE_BLOCKED" && !eligible) ||
      (["CANCELLED", "RETURNED"].includes(admission) && decisionVersion < 2)) reject();
}

function checkRelease(report: ReleaseIntegration, reconcile?: string) {
  if (reconcile === undefined ? report.reconciliation !== undefined :
    report.digest !== reconcile || !report.reconciliation || (report.status !== "PARTIAL" && report.status !== "MERGED")) reject();
  const { policy, members, items, conflicts, status } = report;
  if (!isUTCInstant(report.observedAt) || !policy || (!positive(policy.version) && policy.version !== 0) ||
      !digest(policy.digest) || !validLimits(policy.limits) ||
      (!policy.version && (policy.limits.maxRequirements !== 20 || policy.limits.maxWindowMinutes !== 1440)) ||
      !Array.isArray(members) || members.length > policy.limits.maxRequirements ||
      !Array.isArray(items) || items.length > 8 || !Array.isArray(conflicts) || conflicts.length > 28) reject();
  if (status === "LIMIT" || status === "EMPTY") {
    if (members.length || items.length || conflicts.length || report.digest !== undefined || report.joint !== undefined) reject();
    return;
  }
  if (!members.length || !report.digest || !digest(report.digest)) reject();
  // Rows are ordered by first appearance across the whole version, never by page or MR number.
  const seen = new Map<string, IntegrationItem>();
  let previous = "";
  for (const m of members) {
    if (!m || !validRequirementId(m.id) || m.id <= previous || !positive(m.version) || !validText("title", m.title) ||
        typeof m.state !== "string" || !Object.hasOwn(decisions, m.state) ||
        !Array.isArray(m.runIds) || m.runIds.length > 8) reject();
    previous = m.id;
    const rows = m.runIds.map(run => {
      const existing = seen.get(run);
      if (existing) return existing;
      const row = items[seen.size];
      if (!row || row.runId !== run) reject();
      checkIntegrationItem(row);
      seen.set(run, row);
      return row;
    });
    if (new Set(rows.map(r => r.pipelineId)).size !== rows.length) reject();
    checkMember(m, rows);
  }
  if (seen.size !== items.length) reject();
  let order = -1;
  for (const pair of conflicts) {
    const a = items.findIndex(r => r.runId === pair.firstRunId);
    const b = items.findIndex(r => r.runId === pair.secondRunId);
    const index = b * items.length + a;
    if (a < 0 || b <= a || index <= order || items[a]!.status === "MERGED" || items[b]!.status === "MERGED") reject();
    order = index;
  }
  const merged = items.filter(row => row.status === "MERGED").length;
  const ready = !conflicts.length && members.every(m => m.admission === "APPROVED") &&
    items.every(row => row.status === "CHECKED" && row.mergeTrial?.status === "PREPARED");
  const expected = merged ? (merged === items.length && members.every(m => m.runIds.length) ? "MERGED" : "PARTIAL") :
    ready ? "READY" : "BLOCKED";
  if (status !== expected) reject();
  if (report.joint !== undefined) {
    if (status !== "READY" || !report.joint || report.joint.digest !== report.digest) reject();
    checkJoint(report, report.joint);
  }
  if (report.reconciliation) checkReconciliation(report, report.reconciliation);
}

function checkReconciliation(report: ReleaseIntegration, result: Reconciliation) {
  const { items, prior, status, reason } = result;
  if (!Array.isArray(items) || items.length !== report.items.length) reject();
  let sourceBlocked = false;
  for (const [index, row] of report.items.entries()) {
    const proof = items[index];
    if (!proof || proof.runId !== row.runId) reject();
    const prepared = row.mergeTrial?.status === "PREPARED" && row.mergeTrial;
    if (proof.status === "MATCHED" || proof.status === "DIFFERENT") {
      if (row.status !== "MERGED" || !prepared || !proof.archiveDigest || !digest(proof.archiveDigest) ||
          (proof.archiveDigest === prepared.archiveDigest) !== (proof.status === "MATCHED")) reject();
    } else {
      if (proof.archiveDigest !== undefined) reject();
      if (proof.status === "REMAINING") {
        if (row.status !== "CHECKED" || !prepared) reject();
      } else if (proof.status !== "BLOCKED" &&
          (!(proof.status === "UNVERIFIED" || proof.status === "MOVED") || row.status !== "MERGED" || !prepared)) reject();
    }
    if (proof.status !== "MATCHED" && proof.status !== "REMAINING") sourceBlocked = true;
  }
  if (status === "BLOCKED") {
    if (prior !== undefined || (sourceBlocked ? reason !== "SOURCE" :
      !(reason === "ADMISSION" || (reason === "JOINT" && items.length >= 2)))) reject();
    return;
  }
  if (sourceBlocked || reason !== undefined || status !== (report.status === "MERGED" ? "MATCHED" : "REMAINING") ||
      report.conflicts.length || report.members.some(m => !m.decisionVersion || m.decisionVersion < 2 ||
        !m.admission || !["APPROVED", "MERGED", "PARTIAL"].includes(m.admission))) reject();
  // A pre-merge receipt belongs to the original batch. It can never be a current attempt.
  if (items.length === 1) {
    if (prior !== undefined) reject();
  } else {
    if (!prior || prior.status !== "PASSED" || !digest(prior.digest) || prior.digest === report.digest) reject();
    checkJoint(report, prior);
  }
}

function distinctHosts({ items }: ReleaseIntegration) {
  return items.length >= 2 &&
    new Set(items.map(r => r.repositoryBindingId)).size === items.length &&
    new Set(items.map(r => r.pipelineId)).size === items.length;
}

export function canTestRelease(report: ReleaseIntegration) {
  return report.status === "READY" && distinctHosts(report) && report.joint?.status !== "QUEUED" && report.joint?.status !== "RUNNING";
}

function checkJoint(report: ReleaseIntegration, j: JointCheck) {
  if (!distinctHosts(report) || !positive(j.attempt) ||
      !report.items.some(r => r.runId === j.hostRunId) || !isUTCInstant(j.requestedAt) ||
      instant(j.requestedAt) > instant(report.observedAt) ||
      (j.archiveDigest !== undefined && !digest(j.archiveDigest))) reject();
  const live = j.status === "QUEUED" || j.status === "RUNNING";
  if (live ? j.completedAt !== undefined :
      !j.completedAt || !isUTCInstant(j.completedAt) || instant(j.completedAt) < instant(j.requestedAt) ||
        instant(j.completedAt) > instant(report.observedAt)) reject();
  if (j.status === "PASSED" || j.status === "FAILED") {
    const passed = j.test === "PASSED" && j.vet === "PASSED";
    const failed = (j.test === "FAILED" && j.vet === "NOT_RUN") || (j.test === "PASSED" && j.vet === "FAILED");
    if (!j.archiveDigest || !j.receiptDigest || !digest(j.receiptDigest) || !(j.status === "PASSED" ? passed : failed)) reject();
  } else if ((!live && j.status !== "UNSUPPORTED" && j.status !== "UNAVAILABLE") ||
      j.test !== undefined || j.vet !== undefined || j.receiptDigest !== undefined ||
      (j.status !== "RUNNING" && j.status !== "UNAVAILABLE" && j.archiveDigest !== undefined)) reject();
}

export type DutyChannel = "NORMAL" | "HOTFIX";
const dutyActions = ["REQUEST", "ASSIGN", "ACCEPT", "WITHDRAW", "CANCEL", "END"] as const;
export type DutyAction = typeof dutyActions[number];
type DutyTerm = { user: string; assignedBy?: string; requestVersion: number; basisDigest: string; expiresAt: string };
type Lane = ProjectScope & { release: string; channel: DutyChannel; version: number };
export type DutyDecision = Lane & {
  action: DutyAction; actor: string; recordedAt: string; reason: string; active?: DutyTerm; pending?: DutyTerm;
};
export type DutyView = Lane & {
  observedAt: string; coverage: "CURRENT" | "EMPTY" | "LIMIT"; basisDigest?: string;
  activeStatus: "VACANT" | "ACTIVE" | "CHANGED" | "EXPIRED";
  pendingStatus: "NONE" | "REQUESTED" | "ASSIGNED" | "CHANGED" | "EXPIRED";
  members: Pick<RequirementSummary, "id" | "version" | "title" | "state">[];
  decision?: DutyDecision; actors?: Requirement["actors"];
};
export type SourceBaseline = Lane & {
  digest: string; previousDigest?: string; actor: string; reason: string; dutyVersion: number;
  sourceConnectionIds: string[]; report: ReleaseIntegration;
};
export type BaselineView = SourceBaseline | (Lane & { version: 0; report?: never; digest?: never });

function checkBaseline(b: BaselineView) {
  if (!b.report) {
    if (b.version !== 0 || Object.keys(b).some(k => !["scope", "projectId", "release", "channel", "version"].includes(k))) reject();
    return;
  }
  const r = b.report;
  if (!positive(b.version) || !positive(b.dutyVersion) || !principal(b.actor) || !validText("reason", b.reason) ||
      !digest(b.digest) || (b.version === 1 ? b.previousDigest !== undefined :
        !b.previousDigest || !digest(b.previousDigest) || b.previousDigest === b.digest) ||
      r.scope?.tenantId !== b.scope.tenantId || r.projectId !== b.projectId || r.release !== b.release ||
      r.status !== "MERGED" || r.reconciliation?.status !== "MATCHED") reject();
  checkRelease(r, r.digest);
  if (!Array.isArray(b.sourceConnectionIds) || b.sourceConnectionIds.length !== r.items.length || !b.sourceConnectionIds.every(principal)) reject();
}

export function maySeal(report: ReleaseIntegration, view: BaselineView, duty: DutyView, actor: string) {
  return report.status === "MERGED" && report.reconciliation?.status === "MATCHED" && report.digest !== view.report?.digest &&
    view.release === report.release && duty.release === report.release && view.channel === duty.channel &&
    duty.activeStatus === "ACTIVE" && duty.decision?.active?.user === actor &&
    duty.members.length === report.members.length && duty.members.every((m, i) => {
      const r = report.members[i]!;
      return m.id === r.id && m.version === r.version && m.state === r.state && m.title === r.title;
    });
}

export function sameBaseline(a: SourceBaseline, b?: BaselineView) {
  return !!b?.report && b.digest === a.digest && b.previousDigest === a.previousDigest && b.version === a.version &&
    b.actor === a.actor && b.reason === a.reason && b.dutyVersion === a.dutyVersion && b.report.observedAt === a.report.observedAt &&
    b.sourceConnectionIds.every((id, i) => a.sourceConnectionIds[i] === id) && sameSnapshot(a.report, b.report);
}

function sameSnapshot(r: ReleaseIntegration, next: ReleaseIntegration) {
  return next.digest === r.digest && next.policy.digest === r.policy.digest && next.policy.version === r.policy.version &&
    next.members.length === r.members.length && next.members.every((m, i) => {
      const selected = r.members[i]!;
      return m.id === selected.id && m.version === selected.version && m.title === selected.title && m.state === selected.state &&
        m.admission === selected.admission &&
        m.decisionVersion === selected.decisionVersion && m.basisDigest === selected.basisDigest &&
        m.runIds.length === selected.runIds.length && m.runIds.every((id, j) => id === selected.runIds[j]);
    }) && next.items.length === r.items.length && next.items.every((row, i) => {
      const orig = r.items[i]!;
      return row.pipelineId === orig.pipelineId && row.runId === orig.runId && row.inputDigest === orig.inputDigest &&
        row.repositoryBindingId === orig.repositoryBindingId && row.changeNumber === orig.changeNumber &&
        row.headCommit === orig.headCommit && row.baseCommit === orig.baseCommit && row.mergeCommit === orig.mergeCommit &&
        next.reconciliation?.items[i]?.archiveDigest === r.reconciliation?.items[i]?.archiveDigest;
    }) && r.reconciliation?.prior?.receiptDigest === next.reconciliation?.prior?.receiptDigest;
}

function sameTerm(a?: DutyTerm, b?: DutyTerm) {
  return a?.user === b?.user && a?.assignedBy === b?.assignedBy && a?.expiresAt === b?.expiresAt &&
    a?.basisDigest === b?.basisDigest && a?.requestVersion === b?.requestVersion;
}
export function sameDuty(d: DutyDecision, saved?: DutyDecision) {
  return !!saved && d.version === saved.version && d.actor === saved.actor && d.action === saved.action &&
    d.reason === saved.reason && d.recordedAt === saved.recordedAt && d.release === saved.release && d.channel === saved.channel &&
    sameTerm(d.active, saved.active) && sameTerm(d.pending, saved.pending);
}
function expiry(s?: string): s is string {
  return !!s && s.length === 20 && isUTCInstant(s) && planTime(s.slice(0, 19)) === s;
}
function checkDutyDecision(d: DutyDecision, lane: Lane) {
  if (!d || d.scope?.tenantId !== lane.scope.tenantId || d.projectId !== lane.projectId ||
      d.release !== lane.release || d.channel !== lane.channel || d.version !== lane.version || !positive(d.version) ||
      !dutyActions.includes(d.action) || !principal(d.actor) || !isUTCInstant(d.recordedAt) || !validText("reason", d.reason)) reject();
  for (const term of [d.active, d.pending]) {
    if (term === undefined) continue;
    if (!term || !principal(term.user) || !digest(term.basisDigest) || !positive(term.requestVersion) ||
        term.requestVersion > d.version || !expiry(term.expiresAt) || instant(term.expiresAt) <= instant(d.recordedAt) ||
        (term.assignedBy !== undefined && (!principal(term.assignedBy) || term.assignedBy === term.user))) reject();
  }
  const { active, pending } = d;
  if (active && (!active.assignedBy || active.requestVersion + 2 > d.version ||
      (pending && pending.requestVersion <= active.requestVersion + 1))) reject();
  switch (d.action) {
    case "REQUEST":
      if (!pending || pending.user !== d.actor || pending.assignedBy || pending.requestVersion !== d.version) reject();
      break;
    case "ASSIGN":
      if (!pending || pending.assignedBy !== d.actor || pending.requestVersion >= d.version) reject();
      break;
    case "ACCEPT":
      if (!active || active.user !== d.actor || pending) reject();
      break;
    case "END": if (active || (pending && pending.requestVersion >= d.version)) reject(); break;
    default: if (pending) reject();
  }
}

function checkDuty(view: DutyView) {
  const { members, decision, basisDigest, observedAt, version } = view;
  if (!isUTCInstant(observedAt) || !Array.isArray(members) || members.length > 20 ||
      (view.coverage === "CURRENT" ? !members.length || !basisDigest || !digest(basisDigest) :
        !["EMPTY", "LIMIT"].includes(view.coverage) || !!members.length || basisDigest !== undefined)) reject();
  let last = "";
  for (const m of members) {
    if (!m || !validRequirementId(m.id) || m.id <= last || !positive(m.version) ||
        !validText("title", m.title) || typeof m.state !== "string" || !Object.hasOwn(decisions, m.state)) reject();
    last = m.id;
  }
  if (version === 0) {
    if (decision !== undefined) reject();
  } else {
    if (!decision) reject();
    checkDutyDecision(decision, view);
    if (instant(decision.recordedAt) > instant(observedAt)) reject();
  }
  const a = decision?.active, p = decision?.pending;
  const status = (term: DutyTerm | undefined, empty: string, valid: string) => !term ? empty :
    instant(term.expiresAt) <= instant(observedAt) ? "EXPIRED" : term.basisDigest !== basisDigest ? "CHANGED" : valid;
  if (view.activeStatus !== status(a, "VACANT", "ACTIVE") ||
      view.pendingStatus !== status(p, "NONE", p?.assignedBy ? "ASSIGNED" : "REQUESTED")) reject();
  const ids = new Set([decision?.actor, a?.user, a?.assignedBy, p?.user, p?.assignedBy]);
  if (view.actors !== undefined && (!Array.isArray(view.actors) || !view.actors.length || view.actors.length > 4 ||
      view.actors.some(x => !x || !principal(x.id) || !ids.delete(x.id) ||
        typeof x.username !== "string" || !/^[a-z][a-z0-9._-]{2,63}$/.test(x.username)))) reject();
}

export function dutyOptions(view: DutyView, actor: string, closed: boolean) {
  const actions: DutyAction[] = [];
  if (!principal(actor)) return actions;
  const mine = view.decision?.pending?.user === actor;
  const pending = !["NONE", "EXPIRED"].includes(view.pendingStatus);
  if (!closed && view.coverage === "CURRENT") {
    if (!pending) actions.push("REQUEST");
    if (!mine && view.pendingStatus === "REQUESTED") actions.push("ASSIGN");
    if (mine && view.pendingStatus === "ASSIGNED") actions.push("ACCEPT");
  }
  if (pending) actions.push(mine ? "WITHDRAW" : "CANCEL");
  if (["ACTIVE", "CHANGED"].includes(view.activeStatus)) actions.push("END");
  return actions;
}

export function requirementsClient(tenant: string, project: string, credential: string, routes: DeliveryRoutes) {
  const projectRoot = routes.devops + "projects/" + project;
  const root = projectRoot + "/requirements";
  const headers = { Authorization: "Bearer " + credential };
  function checkProject() {
    if (!tenant || !credential || typeof project !== "string" || !pipelineID.test(project)) reject();
  }
  function scoped(value: ProjectScope) {
    return value?.scope?.tenantId === tenant && value.projectId === project;
  }
  function verifyGate(item: RequirementSummary, gate: TaskGate) {
    const accepted = item.state === "ACCEPTED";
    if (!gate || !digest(gate.digest) || !positive(gate.requirementVersion) ||
        gate.requirementVersion !== item.version - Number(accepted) ||
        !["DRAFT", "REVIEWED", "DEFECT", "ACCEPTED"].includes(item.state) ||
        (accepted && gate.status !== "READY")) reject();
    const { total, merged, pending, passed, returned, untested, openDefects } = gate;
    const counts = [total, merged, pending, passed, returned, untested, openDefects];
    const tested = untested + pending + passed + returned;
    if (counts.some(n => !Number.isSafeInteger(n) || n < 0) || merged > total ||
        tested > merged || merged - tested > openDefects || openDefects > total - passed ||
        gate.status !== (!total ? "STALE" : passed === total ? "READY" : "BLOCKED")) reject();
  }
  function verifyDelivery(item: RequirementSummary & { changes: ChangeReference[] }, check: RequirementDelivery) {
    const accepted = item.state === "ACCEPTED";
    if (!check || (!accepted && item.state !== "REVIEWED") || !positive(check.requirementVersion) ||
        check.requirementVersion !== item.version - Number(accepted) || !item.changes.length ||
        !Array.isArray(check.items) || check.items.length !== item.changes.length) reject();
    let complete = true;
    check.items.forEach((row, i) => {
      const link = item.changes[i]!;
      if (!row || row.pipelineId !== link.pipelineId || row.runId !== link.runId ||
          row.inputDigest !== link.inputDigest || !deploymentStates.includes(row.status)) reject();
      const receipt = row.receipt;
      if (row.status === "DEPLOYED") {
        if (!receipt || receipt.runId !== link.runId || !positive(receipt.version) ||
            !principal(receipt.operationId) || !digest(receipt.manifestDigest)) reject();
      } else {
        if (receipt !== undefined || accepted) reject();
        complete = false;
      }
    });
    if (check.status !== (accepted ? "ACCEPTED" : complete ? "READY" : "BLOCKED") ||
        (complete ? !digest(check.digest ?? "") : check.digest !== undefined)) reject();
  }
  function verifyProgress(value: ReleaseProgress, release: string) {
    if (!scoped(value) || value.release !== release || !isUTCInstant(value.observedAt) ||
        !Array.isArray(value.members) || value.members.length > 20) reject();
    const { members, batch, status, acceptanceDigest } = value;
    if (!members.length) {
      if ((status !== "LIMIT" && status !== "EMPTY") || batch !== undefined || acceptanceDigest !== undefined) reject();
      return;
    }
    let last = "", conflict = false;
    const runs = new Map<string, ChangeReference>();
    const services = new Map<string, DeploymentCheck>();
    for (const row of members) {
      checkSummary(row);
      checkChanges(row.changes);
      if (row.id <= last || row.release !== release || row.taskStartVersion !== undefined && !row.changes.length) reject();
      last = row.id;
      if (row.taskGate !== undefined) verifyGate(row, row.taskGate);
      if ((row.state === "ACCEPTED" || row.state === "REVIEWED" && row.changes.length > 0) !== (row.deliveryCheck !== undefined)) reject();
      if (row.deliveryCheck !== undefined) verifyDelivery(row, row.deliveryCheck);
      for (const ref of row.changes) {
        const prior = runs.get(ref.runId);
        if (prior && (prior.inputDigest !== ref.inputDigest || prior.pipelineId !== ref.pipelineId)) reject();
        runs.set(ref.runId, ref);
      }
      for (const item of row.deliveryCheck?.items ?? []) {
        const prior = services.get(item.pipelineId);
        const a = prior?.receipt, b = item.receipt;
        if (prior && (prior.runId !== item.runId || a && b &&
            (a.version !== b.version || a.operationId !== b.operationId || a.manifestDigest !== b.manifestDigest))) conflict = true;
        if (!prior || b) services.set(item.pipelineId, item);
      }
    }
    const expected = conflict ? "CONFLICT" : members.every(m => m.state === "ACCEPTED") ? "ACCEPTED" :
      members.every(m => m.state === "ACCEPTED" || m.deliveryCheck?.status === "READY" &&
        (!m.taskGate || m.taskGate.status === "READY")) ? "READY" : "IN_PROGRESS";
    if (runs.size > 8 || expected !== status || (expected === "ACCEPTED" ? !digest(acceptanceDigest ?? "") : acceptanceDigest !== undefined)) reject();
    if (batch === undefined) return;
    if (!batch || !positive(batch.version) || !isUTCInstant(batch.recordedAt) || !batchStates.includes(batch.state) ||
        typeof batch.matches !== "boolean" || typeof batch.archived !== "boolean" || !digest(batch.digest) ||
        !validPlan(batch.plan) || batch.plan.release !== release || (batch.approvedBy !== undefined && !principal(batch.approvedBy)) ||
        (["APPROVED", "RELEASING"].includes(batch.state) && !batch.approvedBy)) reject();
    const frozen = batch.plan.requirements;
    if (batch.matches && (conflict || frozen.length !== members.length || members.some((row, i) =>
      !["REVIEWED", "ACCEPTED"].includes(row.state) || row.id !== frozen[i]?.id ||
      row.version - Number(row.state === "ACCEPTED") !== frozen[i]?.version ||
      Date.parse(row.plannedAt) < Date.parse(batch.plan.opensAt) || Date.parse(row.plannedAt) >= Date.parse(batch.plan.closesAt)))) reject();
  }
  function detail(item: Requirement, id: string, version?: number) {
    if (!scoped(item) || item.id !== id || (version !== undefined && version !== item.version)) reject();
    checkSummary(item);
    checkContent(item);
    if (item.taskStartVersion !== undefined && !item.changes.length) reject();
    if (item.taskGate !== undefined) verifyGate(item, item.taskGate);
    if (item.deliveryCheck !== undefined) verifyDelivery(item, item.deliveryCheck);
    if (item.state === "ACCEPTED" && !item.deliveryCheck) reject();
    if (!principal(item.owner) || !principal(item.actor) || typeof item.action !== "string" ||
        !Object.hasOwn(outcome, item.action) || outcome[item.action] !== item.state ||
        (item.action === "SAVE" ? item.reason !== undefined || item.owner !== item.actor :
          !validText("reason", item.reason ?? "") || (item.action !== "DEFER" && item.actor === item.owner)) ||
        (item.action === "ACCEPT" && !item.changes.length)) reject();
    if (item.actors !== undefined) {
      const allowed = new Set([item.owner, item.actor]);
      if (!Array.isArray(item.actors) || item.actors.length > allowed.size ||
          item.actors.some((actor) => !actor || !allowed.delete(actor.id) || typeof actor.username !== "string" ||
            !/^[a-z][a-z0-9._-]{2,63}$/.test(actor.username))) reject();
    }
    return item;
  }

  return {
    async jira(command: JiraCommand, signal: AbortSignal) {
      checkProject();
      const { status, body } = await requestJSONResponse<JiraView>(projectRoot + "/jira", {
        method: "POST", signal, headers: { ...headers, "Content-Type": "application/json" }, body: JSON.stringify(command)
      });
      if (status !== 200 || !scoped(body) || !validJiraView(body, command)) reject();
      return body;
    },
    async releasePlans(after: string | undefined, signal: AbortSignal) {
      checkProject();
      if (after !== undefined && !releaseCursor(after)) reject();
      const { body, status } = await requestJSONResponse<ReleaseSchedules>(
        projectRoot + "/release-plans" + (after ? "?after=" + after : ""), { method: "GET", headers, signal });
      if (status !== 200 || !scoped(body) || !Array.isArray(body.items) || body.items.length > 20 ||
          body.nextAfter !== undefined && (!releaseCursor(body.nextAfter) || body.nextAfter === after || body.items.length !== 20)) reject();
      const seen = new Set<string>();
      for (const item of body.items) {
        if (!item || !validText("release", item.release) || seen.has(item.release) || !positive(item.total) ||
            ![item.accepted, item.reviewed].every(n => Number.isSafeInteger(n) && n >= 0) || item.accepted + item.reviewed > item.total ||
            !isUTCInstant(item.firstPlannedAt) || !isUTCInstant(item.lastPlannedAt) ||
            Date.parse(item.firstPlannedAt) > Date.parse(item.lastPlannedAt)) reject();
        seen.add(item.release);
      }
      return body;
    },
    async releaseProgress(release: string, signal: AbortSignal) {
      checkProject();
      if (!validText("release", release)) reject();
      const { body, status } = await requestJSONResponse<ReleaseProgress>(
        projectRoot + "/release-progress?" + new URLSearchParams({ release }), { method: "GET", headers, signal });
      if (status !== 200) reject();
      verifyProgress(body, release);
      return body;
    },
    async list(after: string | undefined, linked: ChangeReference | undefined, signal: AbortSignal, release?: string) {
      checkProject();
      const params = new URLSearchParams();
      if (release !== undefined) {
        if (!validText("release", release)) reject();
        params.set("release", release);
      }
      if (after !== undefined) {
        if (!cursor.test(after)) reject();
        params.set("after", after);
      }
      if (linked) {
        if (!validReference(linked)) reject();
        params.set("pipelineId", linked.pipelineId);
        params.set("runId", linked.runId);
      }
      const { body, status } = await requestJSONResponse<RequirementPage>(root + (params.size ? "?" + params : ""),
        { method: "GET", headers, signal });
      if (status !== 200 || !scoped(body) || !Array.isArray(body.items) || body.items.length > 20 ||
          (body.nextAfter !== undefined && (typeof body.nextAfter !== "string" || !cursor.test(body.nextAfter) ||
            body.nextAfter === after || !body.items.length))) reject();
      let last = "";
      for (const item of body.items) {
        checkSummary(item);
        if (item.id <= last || (release !== undefined && item.release !== release)) reject();
        last = item.id;
      }
      return body;
    },
    async get(id: string, version: number | undefined, signal: AbortSignal) {
      checkProject();
      if (!validRequirementId(id) || (version !== undefined && !positive(version))) reject();
      const { body, status } = await requestJSONResponse<Requirement>(
        root + "/" + id + (version === undefined ? "" : "?version=" + version), { method: "GET", headers, signal });
      if (status !== 200) reject();
      if (version !== undefined && body?.state !== "ACCEPTED" && body?.deliveryCheck !== undefined) reject();
      return detail(body, id, version);
    },
    async duty(release: string, channel: DutyChannel, version: number | undefined, signal: AbortSignal) {
      checkProject();
      if (!validText("release", release) || !["NORMAL", "HOTFIX"].includes(channel) ||
          (version !== undefined && !positive(version))) reject();
      const q = new URLSearchParams({ release, channel });
      if (version !== undefined) q.set("version", String(version));
      const { body, status } = await requestJSONResponse<DutyView>(projectRoot + "/release-duty?" + q, { method: "GET", headers, signal });
      if (status !== 200 || !scoped(body) || body.release !== release || body.channel !== channel ||
          (version !== undefined && (body.version !== version || body.decision?.recordedAt !== body.observedAt))) reject();
      checkDuty(body);
      return body;
    },
    async decideDuty(view: DutyView, actor: string, action: DutyAction, reason: string, expiresAt: string | undefined,
      key: string, signal: AbortSignal) {
      checkProject();
      checkDuty(view);
      if (!scoped(view) || !key || !dutyOptions(view, actor, false).includes(action) || !validText("reason", reason) ||
          (action === "REQUEST" ? !expiry(expiresAt) || instant(expiresAt) <= instant(view.observedAt) : expiresAt !== undefined)) reject();
      const basisDigest = ["REQUEST", "ASSIGN", "ACCEPT"].includes(action) ? view.basisDigest : undefined;
      const { body, status } = await requestJSONResponse<DutyDecision>(projectRoot + "/release-duty", {
        method: "POST", signal, headers: { ...headers, "Content-Type": "application/json", "Idempotency-Key": key },
        body: JSON.stringify({ release: view.release, channel: view.channel, action, expectedVersion: view.version, reason, basisDigest, expiresAt })
      });
      checkDutyDecision(body, { ...view, version: view.version + 1 });
      if (status !== 200 || body.actor !== actor || body.action !== action || body.reason !== reason ||
          instant(body.recordedAt) < instant(view.observedAt)) reject();
      const live = (term?: DutyTerm) => term && instant(term.expiresAt) > instant(body.recordedAt) ? term : undefined;
      const prior = live(view.decision?.pending);
      if (action === "REQUEST") {
        if (body.pending?.expiresAt !== expiresAt || body.pending?.basisDigest !== basisDigest) reject();
      } else if (action === "END") {
        if (!live(view.decision?.active) || !sameTerm(body.pending, prior)) reject();
      } else if (!prior || (action === "ASSIGN" && !sameTerm(body.pending, { ...prior, assignedBy: actor })) ||
          (action === "ACCEPT" && !sameTerm(body.active, prior))) reject();
      if (action !== "ACCEPT" && action !== "END" && !sameTerm(body.active, live(view.decision?.active))) reject();
      return body;
    },
    async baseline(release: string, channel: DutyChannel, version: number | undefined, signal: AbortSignal) {
      checkProject();
      if (!validText("release", release) || !["NORMAL", "HOTFIX"].includes(channel) ||
          (version !== undefined && !positive(version))) reject();
      const q = new URLSearchParams({ release, channel });
      if (version !== undefined) q.set("version", String(version));
      const { body, status } = await requestJSONResponse<BaselineView>(projectRoot + "/release-baseline?" + q,
        { method: "GET", headers, signal });
      if (status !== 200 || !scoped(body) || body.release !== release || body.channel !== channel ||
          (version !== undefined && body.version !== version)) reject();
      checkBaseline(body);
      return body;
    },
    async seal(report: ReleaseIntegration, view: BaselineView, duty: DutyView, actor: string, reason: string,
      key: string, signal: AbortSignal) {
      checkProject();
      checkRelease(report, report.digest);
      checkBaseline(view);
      checkDuty(duty);
      if (!scoped(report) || !scoped(view) || !scoped(duty) || !validText("release", report.release) ||
          !validText("reason", reason) || !key || !principal(actor) || !["NORMAL", "HOTFIX"].includes(view.channel) ||
          !maySeal(report, view, duty, actor)) reject();
      const { body, status } = await requestJSONResponse<SourceBaseline>(projectRoot + "/release-baseline", {
        method: "POST", signal, headers: { ...headers, "Content-Type": "application/json", "Idempotency-Key": key },
        body: JSON.stringify({ release: report.release, channel: view.channel, expectedVersion: view.version, dutyVersion: duty.version,
          reason, reportDigest: report.digest, jointReceiptDigest: report.reconciliation?.prior?.receiptDigest ?? "" })
      });
      if (status !== 200 || !scoped(body) || body.release !== report.release || body.channel !== view.channel ||
          body.version !== view.version + 1 || body.previousDigest !== view.digest || body.dutyVersion !== duty.version ||
          body.actor !== actor || body.reason !== reason) reject();
      checkBaseline(body);
      if (!sameSnapshot(report, body.report) || instant(body.report.observedAt) < instant(report.observedAt)) reject();
      return body;
    },
    async startJoint(report: ReleaseIntegration, hostRunId: string, key: string, signal: AbortSignal) {
      checkProject();
      checkRelease(report);
      const expectedAttempt = report.joint?.attempt ?? 0;
      if (!scoped(report) || !validText("release", report.release) || !key || !canTestRelease(report) ||
          !report.items.some(r => r.runId === hostRunId)) reject();
      const { body, status } = await requestJSONResponse<ReleaseIntegration>(projectRoot + "/release-integration", {
        method: "POST", signal, headers: { ...headers, "Content-Type": "application/json", "Idempotency-Key": key },
        body: JSON.stringify({ release: report.release, digest: report.digest, hostRunId, expectedAttempt })
      });
      if (status !== 200 || !scoped(body) || body.release !== report.release || body.digest !== report.digest ||
          body.joint?.attempt !== expectedAttempt + 1 || body.joint.hostRunId !== hostRunId) reject();
      checkRelease(body);
      if (body.items.length !== report.items.length || body.items.some((entry, i) => {
        const original = report.items[i]!;
        return entry.runId !== original.runId || entry.pipelineId !== original.pipelineId ||
          entry.repositoryBindingId !== original.repositoryBindingId || entry.inputDigest !== original.inputDigest ||
          entry.mergeTrial?.status !== "PREPARED" || original.mergeTrial?.status !== "PREPARED" ||
          entry.mergeTrial.archiveDigest !== original.mergeTrial.archiveDigest;
      })) reject();
      return body;
    },
    async releaseIntegration(release: string, signal: AbortSignal, reconcile?: string) {
      checkProject();
      if (!validText("release", release) || (reconcile !== undefined && !digest(reconcile))) reject();
      const query = new URLSearchParams({ release });
      if (reconcile) query.set("reconcile", reconcile);
      const { body, status } = await requestJSONResponse<ReleaseIntegration>(
        projectRoot + "/release-integration?" + query, { method: "GET", headers, signal });
      if (status !== 200 || !scoped(body) || body.release !== release) reject();
      checkRelease(body, reconcile);
      return body;
    },
    async integration(item: Requirement, signal: AbortSignal) {
      checkProject();
      detail(item, item.id);
      if (!item.changes.length) reject();
      const { body, status } = await requestJSONResponse<IntegrationReview>(
        root + "/" + item.id + "/integration?version=" + item.version, { method: "GET", headers, signal });
      if (status !== 200 || !scoped(body) || body.requirementId !== item.id || body.version !== item.version ||
          !isUTCInstant(body.observedAt) || !Array.isArray(body.items) || body.items.length !== item.changes.length) reject();
      item.changes.forEach((ref, i) => checkIntegrationItem(body.items[i]!, ref));
      const merged = body.items.filter((row) => row.status === "MERGED").length;
      const expected = merged === body.items.length ? "MERGED" : merged ? "PARTIAL" :
        item.state === "REVIEWED" && body.items.every((row) => row.status === "CHECKED") ? "CHECKED" : "BLOCKED";
      if (body.status !== expected) reject();
      const eligible = body.items.every(row => row.status === "CHECKED" || row.status === "REVIEW_REQUIRED");
      checkAdmission(item, body, eligible);
      checkWorkflow(item, body, eligible);
      return body;
    },
    async decideIntegration(item: Requirement, stage: Admission, actor: string, action: AdmissionAction,
      reason: string, key: string, signal: AbortSignal) {
      checkProject();
      detail(item, item.id);
      if (!key || !item.changes.length || item.state !== "REVIEWED" || !validText("reason", reason) ||
          !admissionActions(item, stage, actor).includes(action)) reject();
      const { last } = stage;
      const expectedVersion = last?.version ?? 0;
      const basisDigest = action === "SUBMIT" ? stage.basisDigest : last?.basisDigest;
      const provenanceDigest = action === "APPROVE" ? last?.provenanceDigest : undefined;
      const { body, status } = await requestJSONResponse<AdmissionReceipt>(root + "/" + item.id + "/integration", {
        method: "POST", signal, headers: { ...headers, "Content-Type": "application/json", "Idempotency-Key": key },
        body: JSON.stringify({ action, expectedVersion, basisDigest, requirementVersion: item.version, reason, provenanceDigest })
      });
      checkReceipt(item, body);
      if (status !== 200 || body.version !== expectedVersion + 1 || body.actor !== actor || body.action !== action ||
          body.reason !== reason || body.basisDigest !== basisDigest ||
          (action === "SUBMIT" ? body.definitionVersion !== 2 :
            !last || body.definitionVersion !== last.definitionVersion || body.provenanceDigest !== last.provenanceDigest ||
            body.provenanceStatus !== last.provenanceStatus || body.entry !== last.entry || body.requestedBy !== last.requestedBy ||
            body.submittedAt !== last.submittedAt || body.expiresAt !== last.expiresAt)) reject();
      return body;
    },
    async submit(id: string, command: RequirementCommand, key: string, signal: AbortSignal, observed?: RequirementDelivery) {
      checkProject();
      if (!validRequirementId(id) || !key || !Number.isSafeInteger(command.expectedVersion) || command.expectedVersion < 0) reject();
      if (command.action === "SAVE") {
        checkContent(command);
        if (!validText("title", command.title) || !validText("release", command.release) ||
            planTime(command.plannedAt.slice(0, -1)) !== command.plannedAt) reject();
      } else if (!positive(command.expectedVersion) || !validText("reason", command.reason)) reject();
      if (command.action === "ACCEPT") {
        if (!observed || observed.status !== "READY" || observed.requirementVersion !== command.expectedVersion ||
            !digest(command.deliveryDigest ?? "") || observed.digest !== command.deliveryDigest) reject();
      } else if ("deliveryDigest" in command) reject();
      if ("taskDigest" in command && (command.action !== "ACCEPT" || !digest(command.taskDigest ?? ""))) reject();
      const { status, body } = await requestJSONResponse<Requirement>(root + "/" + id, {
        method: "POST", signal, headers: { ...headers, "Content-Type": "application/json", "Idempotency-Key": key },
        body: JSON.stringify(command)
      });
      if (status !== 200 || body.action !== command.action) reject();
      const item = detail(body, id, command.expectedVersion + 1);
      if (command.action === "ACCEPT") {
        const check = item.deliveryCheck;
        if (!observed || !check || check.digest !== command.deliveryDigest || item.taskGate?.digest !== command.taskDigest ||
            check.items.length !== observed.items.length || check.items.some((row, i) => {
              const prior = observed.items[i];
              return !prior || prior.pipelineId !== row.pipelineId || prior.runId !== row.runId ||
                prior.inputDigest !== row.inputDigest || prior.receipt?.version !== row.receipt?.version ||
                prior.receipt?.operationId !== row.receipt?.operationId || prior.receipt?.manifestDigest !== row.receipt?.manifestDigest;
            })) reject();
      }
      if (command.action === "SAVE" ? !sameRevision(item.jira, command.jira) || item.changes.length !== command.changes.length ||
          command.changes.some((ref) => !item.changes.some((c) => c.pipelineId === ref.pipelineId &&
            c.runId === ref.runId && c.inputDigest === ref.inputDigest)) : item.reason !== command.reason) reject();
      return item;
    }
  };
}
