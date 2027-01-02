import { HttpProblem, requestJSONResponse } from "@/infrastructure/http/jsonRequest";
import { workflowFrame, type WorkflowTrace } from "../domain/workflowExecution";
import { draftIssue, activationIssue, samePipelinePin, validPipelinePin } from "../domain/workflowModel";
import { validRequirementId, validText } from "../domain/requirement";
import { pipelineID, states, validCheckIssue, type CheckIssue, type DeliveryRoutes, type TimingReference } from "./delivery";
import { isUTCInstant } from "./releaseImpact";

const phases = ["TODO", "BRANCH_PENDING", "DEVELOPING", "MR_PENDING", "IN_REVIEW"] as const;
const steps = ["WAITING", "READY", "RUNNING", "SUCCEEDED", "FAILED", "CANCELLED", "SKIPPED", "BLOCKED"] as const;
const outcomes = ["PENDING", "RUNNING", "SUCCEEDED", "FAILED"] as const;
const blocks = ["CHANGE_SUPERSEDED", "WORKFLOW_CHANGED", "REVISION_CHANGED", "SALES_CLOSED"] as const;
type Attention = {
  nodeId: string; name: string; count: number;
} & ({ state: "FAILED" | "CANCELLED"; issue: CheckIssue; reason?: never } |
  { state: "BLOCKED"; reason: typeof blocks[number]; issue?: never });
const instanceID = /^instance-[a-f0-9]{64}$/;
const mrStates = ["DRAFT", "OPEN", "DRAFT_UNKNOWN", "CLOSED", "MERGED", "HEAD_CHANGED"] as const;
const mrBlockers = ["CONFLICT", "REBASE", "APPROVAL", "CHANGES_REQUESTED", "DISCUSSIONS", "CI_RUNNING",
  "CI_REQUIRED", "STATUS_CHECKS", "SECURITY", "DEPENDENCY", "ISSUE_LINK", "TITLE", "LOCKED", "SCHEDULE", "SOURCE"] as const;
const mrChecks = [...mrBlockers, "DRAFT", "UNKNOWN", "CHECKING", "NO_BLOCK_REPORTED"] as const;
type ReviewTarget = Pick<Task, "id" | "bindingId" | "bindingDigest" | "sourceDigest" | "workflowDigest" | "mergeRequest" | "headCommit">;
type ReviewStatus = ReviewTarget & Pick<TaskPage, "scope" | "projectId" | "ownerId"> & {
  state: typeof mrStates[number]; mergeCheck?: typeof mrChecks[number]; checkedAt: string;
};
function validMergeCheck({ state, mergeCheck }: ReviewStatus) {
  if (state === "DRAFT_UNKNOWN") return mergeCheck === "UNKNOWN";
  if (state !== "OPEN" && state !== "DRAFT") return mergeCheck === undefined;
  if (!mergeCheck || !mrChecks.includes(mergeCheck)) return false;
  return state === "OPEN" ? mergeCheck !== "DRAFT"
    : mergeCheck === "DRAFT" || mrBlockers.some(code => code === mergeCheck);
}

export type WorkflowVerdict = { workflowState: typeof outcomes[number]; instanceId?: string; attention?: Attention };

function checkVerdict({ workflowState, instanceId, attention }: WorkflowVerdict, instances: Set<string>) {
  if (workflowState === "PENDING") {
    if (instanceId !== undefined) invalid();
  } else {
    if (typeof instanceId !== "string" || !instanceID.test(instanceId) || instances.has(instanceId)) invalid();
    instances.add(instanceId);
  }
  if (!outcomes.includes(workflowState)) invalid();
  if (attention === undefined) {
    if (workflowState === "FAILED") invalid();
    return;
  }
  if (workflowState !== "FAILED" && workflowState !== "RUNNING" || !attention || !identifier(attention.nodeId) ||
    !text(attention.name) || [...attention.name].length > 64 || !Number.isInteger(attention.count) ||
    attention.count < 1 || attention.count > (workflowState === "RUNNING" ? 31 : 32)) invalid();
  if (attention.state === "BLOCKED") {
    if (attention.issue !== undefined || !blocks.includes(attention.reason)) invalid();
  } else if (attention.state !== "FAILED" && attention.state !== "CANCELLED" ||
    attention.reason !== undefined || !validCheckIssue(attention.state, attention.issue)) invalid();
}

type Observation = Pick<TimingReference["flow"], "checkState" | "startedAt" | "completedAt" | "revisionDigest"> &
  { inputDigest: string; issue?: CheckIssue };
export type TaskReplay = Observation & { runId: string; replayOfRunId: string };
type Check = {
  nodeId: string; name: string; pipelineId: string; state: typeof steps[number]; reason?: typeof blocks[number]; runId?: string;
  check?: Observation; replays?: TaskReplay[]; replayVersion?: number;
};
export type Iteration = { id: string; title: string; startDate: string; endDate: string };
type Plan = {
  version: number; iterations: Iteration[];
  requirements: { requirementId: string; requirementVersion: number; iterationId: string }[];
};
export type PlanCommand = { expectedPlanVersion: number } & (
  { action: "CREATE_ITERATION"; title: string; startDate: string; endDate: string } |
  { action: "SCHEDULE"; requirementId: string; requirementVersion: number; iterationId?: string });
type PlanReceipt = { scope: { tenantId: string }; projectId: string; actorId: string; version: number };
type RequirementLink = { requirementId?: string; requirementVersion?: number };
export const severities = ["MAJOR", "BLOCKER", "MINOR"] as const;
export type Severity = typeof severities[number];
const progress = ["OPEN", "FIXING", "READY", "RETEST", "EVIDENCE", "CLOSED", "STALE"] as const;
type Repair = { id: string; round: number; previousTaskId: string; returnVersion: number; failedMR: number;
  failedHead: string; failedCommit: string; reporterId: string; severity: Severity; note: string };
type Defect = { id: string; round: number; severity: Severity; status: typeof progress[number];
  taskId?: string; ownerId?: string; mergeRequest?: number };
const testStates = ["DEFECT", "AVAILABLE", "PENDING", "PASSED", "RETURNED", "STALE"] as const;
export type TestCommand = {
  severity?: Severity;
  action: "REQUEST" | "RETURN" | "PASS"; id: string; requirementId: string; requirementVersion: number;
  mergeCommit: string; reviewerId: string; note: string; expectedVersion: number;
};
type TestEvent = TestCommand & { actorId: string; recordedAt: string };
type TestReceipt = { scope: { tenantId: string }; projectId: string; event: TestEvent };
export type Task = RequirementLink & {
  requirementTitle?: string; latestRequirementVersion?: number;
  assignedBy?: string; repair?: Repair; defect?: Defect;
  testStatus?: typeof testStates[number]; testReviewerId?: string; testUpdatedAt?: string;
  tests?: { current: boolean; criteria: string; events: TestEvent[] };
  merge?: { mergeRequest: number; headCommit: string; mergeCommit: string; mergedAt: string };
  id: string; title: string; state: typeof phases[number]; version: number; updatedAt: string;
  tenantId: string; projectId: string; ownerId: string; sourceConnectionId: string; externalRepositoryId: string;
  repositoryPath: string; targetBranch: string; sourceBranch: string; bindingId: string; bindingDigest: string;
  sourceDigest: string; workflowId: string; workflowDigest: string; mergeRequest?: number; headCommit?: string;
  baseCommit?: string; instanceId?: string; workflowState?: typeof outcomes[number]; runs?: Check[]; workflowTrace?: WorkflowTrace;
};
export type TaskCommand = { action: "CREATE"; title: string; assigneeId?: string; expectedPlanVersion?: number;
  fixFor?: string; returnVersion?: number; failedCommit?: string } & RequirementLink |
  { action: "START"; id: string; expectedVersion: 1 } | { action: "SUBMIT"; id: string; expectedVersion: 3 };
type TaskActor = { id: string; username: string };
export type TaskPage = {
  actors?: TaskActor[];
  gitLab?: import("./repositoryBindings").GitLabWeb;
  testing?: true; reviewerIds?: string[];
  scope: { tenantId: string }; projectId: string; ownerId: string; repositoryPath: string; targetBranch: string;
  workflowName: string; plan: Plan; canPlan: boolean; canDevelop: boolean; canRequestTest: boolean; assigneeIds: string[]; items: Task[];
};
type WorkPreview = {
  actors?: TaskActor[];
  gitLab?: TaskPage["gitLab"];
  canPlan: boolean; todo: number; developing: number; inReview: number; merged: number; passed: number; items: Task[];
};
type TaskOverview = Pick<TaskPage, "scope" | "projectId" | "ownerId"> & { work?: WorkPreview; pendingTests?: number };

function invalid(): never { throw new HttpProblem(409, "TASK_IDENTITY_MISMATCH"); }
const idPattern = /^task-[a-f0-9]{32}$/;
const hash = (s: string) => typeof s === "string" && /^sha256:[a-f0-9]{64}$/.test(s);
const sha = (s?: string) => typeof s === "string" && /^[a-f0-9]{40}$/.test(s) && !/^0+$/.test(s);
const text = (s: string) => typeof s === "string" && !!s && s === s.trim() && !/[\p{Cc}]/u.test(s);
const identifier = (s: string) => text(s) && pipelineID.test(s);
const positive = (n?: number) => Number.isSafeInteger(n) && (n ?? 0) > 0;

// Resolve display names only for identities independently present on this read.
// In particular an overview has no assignee picker or test history.
export function participantIds(view: TaskPage | WorkPreview) {
  const ids = new Set<string>();
  for (const item of view.items) {
    ids.add(item.ownerId);
    if (!("assigneeIds" in view)) continue;
    if (item.assignedBy) ids.add(item.assignedBy);
    if (item.testReviewerId) ids.add(item.testReviewerId);
    if (item.repair) ids.add(item.repair.reporterId);
    for (const event of item.tests?.events ?? []) {
      ids.add(event.actorId);
      ids.add(event.reviewerId);
    }
  }
  if ("assigneeIds" in view) {
    if (view.canDevelop) for (const id of view.assigneeIds) ids.add(id);
    if (view.canRequestTest) for (const id of view.reviewerIds ?? []) ids.add(id);
  }
  return ids;
}

function checkActors(view: TaskPage | WorkPreview) {
  const actors = view.actors;
  if (actors === undefined) return;
  const allowed = participantIds(view);
  const seen = new Set<string>();
  // Optional identity evidence must never break the underlying authorized task.
  if (!Array.isArray(actors) || actors.length > 256 || actors.some(actor => {
    if (!actor || !allowed.delete(actor.id) || typeof actor.username !== "string" ||
      !/^[a-z][a-z0-9._-]{2,63}$/.test(actor.username) || seen.has(actor.username)) return true;
    seen.add(actor.username);
    return false;
  })) delete view.actors;
}

export function plannedIteration(page: TaskPage, link?: RequirementLink) {
  const item = page.plan.requirements.find(r => r.requirementId === link?.requirementId && r.requirementVersion === link.requirementVersion);
  return page.plan.iterations.find(i => i.id === item?.iterationId);
}
function validDate(s: string) {
  return typeof s === "string" && /^\d{4}-\d\d-\d\d$/.test(s) && Number.isFinite(Date.parse(s)) &&
    new Date(s).toISOString().slice(0, 10) === s;
}
function checkPlan({ ownerId, assigneeIds: ids, canPlan, plan }: TaskPage) {
  if (typeof canPlan !== "boolean" || !Array.isArray(ids) || ids[0] !== ownerId || ids.length > (canPlan ? 256 : 1) ||
    !ids.every(id => text(id) && [...id].length <= 128) || new Set(ids).size !== ids.length ||
    !plan || !Number.isSafeInteger(plan.version) || plan.version > 4096 ||
    !Array.isArray(plan.iterations) || plan.iterations.length > 64 || !Array.isArray(plan.requirements) ||
    plan.requirements.length > 500 || plan.version < plan.iterations.length + plan.requirements.length) invalid();
  const seen = new Set<string>();
  for (const i of plan.iterations) {
    if (!i || !/^iteration-[a-f0-9]{32}$/.test(i.id) || seen.has(i.id) || !text(i.title) || [...i.title].length > 64 ||
      !validDate(i.startDate) || !validDate(i.endDate) || i.endDate < i.startDate) invalid();
    seen.add(i.id);
  }
  const scheduled = new Set<string>();
  for (const r of plan.requirements) {
    if (!r || !validRequirementId(r.requirementId) || scheduled.has(r.requirementId) || !positive(r.requirementVersion) ||
      !seen.has(r.iterationId)) invalid();
    scheduled.add(r.requirementId);
  }
}

// Go emits UTC timestamps with up to nine fractional digits. Compare the
// whole recorded instant, including events in the same millisecond.
function journalTime(s: string) {
  if (!isUTCInstant(s) || s.length > 30) invalid();
  return s.slice(0, 19) + s.slice(20, -1).padEnd(9, "0");
}

function checkTrace(task: Task, runs: Check[]) {
  const trace = task.workflowTrace;
  if (!trace || !positive(trace.version) || draftIssue(trace.graph) || activationIssue(trace.graph) ||
    !Array.isArray(trace.events) || trace.events.length > 2 * runs.length) invalid();
  const { start, graph, events } = trace;
  const trigger = start?.trigger;
  if (!start || !trigger || Object.keys(trigger).length !== 9 || !positive(start.revision) ||
    start.revision <= trace.version || start.revision > 2 * trace.version ||
    start.id !== task.instanceId || start.workflowId !== task.workflowId || start.digest !== task.workflowDigest ||
    trigger.scope?.tenantId !== task.tenantId || trigger.projectId !== task.projectId ||
    trigger.sourceConnectionId !== task.sourceConnectionId || trigger.externalRepositoryId !== task.externalRepositoryId ||
    trigger.repositoryBindingId !== task.bindingId || trigger.repositoryBindingDigest !== task.bindingDigest ||
    trigger.sourceBranch !== task.sourceBranch || trigger.targetBranch !== task.targetBranch ||
    trigger.change?.action !== "UPDATED" || trigger.change.number !== task.mergeRequest ||
    trigger.change.headCommit !== task.headCommit || trigger.change.trustedBaseCommit !== task.baseCommit ||
    !start.targets || typeof start.targets !== "object" || Array.isArray(start.targets)) invalid();
  const referenced = new Set<string>();
  const remaining = new Map(runs.map(r => [r.nodeId, r]));
  for (const node of graph.nodes) {
    if (node.kind === "JOIN") continue;
    const run = remaining.get(node.id);
    if (node.kind !== "PIPELINE" || node.mode !== "INVOKE" || !node.pipelineId || !run ||
      run.name !== node.name || run.pipelineId !== node.pipelineId || !Object.hasOwn(start.targets, node.pipelineId)) invalid();
    const pin = start.targets[node.pipelineId]!;
    if (!validPipelinePin(pin) || node.pipelineRevision && !samePipelinePin(node.pipelineRevision, pin) ||
        run.check && run.check.revisionDigest !== pin.contentDigest) invalid();
    referenced.add(node.pipelineId);
    remaining.delete(node.id);
  }
  if (remaining.size || referenced.size !== Object.keys(start.targets).length) invalid();
  let previous = journalTime(start.at);
  for (const e of events) {
    if (!e || typeof e.nodeId !== "string") invalid();
    const time = journalTime(e.recordedAt);
    if (time < previous) invalid();
    previous = time;
  }
  const latest = workflowFrame(trace);
  if (!latest || latest.state !== task.workflowState) invalid();
  for (const r of runs) {
    const step = latest.steps.get(r.nodeId);
    if (step?.state !== r.state || step.reason !== r.reason || step.runId !== r.runId ||
        step.inputDigest !== r.check?.inputDigest) invalid();
  }
}

function checkObservation(id: string, c: Observation, seen: Set<string>) {
  if (typeof id !== "string" || !/^pipeline-run-[a-f0-9]{48}$/.test(id) || seen.has(id) ||
      !hash(c.inputDigest) || !hash(c.revisionDigest) || !states.includes(c.checkState) || !validCheckIssue(c.checkState, c.issue)) invalid();
  const started = journalTime(c.startedAt);
  const closed = ["SUCCEEDED", "FAILED", "CANCELLED", "MANUAL_INTERVENTION"].includes(c.checkState);
  if (closed !== (c.completedAt !== undefined) || c.completedAt !== undefined && journalTime(c.completedAt) < started) invalid();
  seen.add(id);
  return started;
}

function checkReplays(source: string, original: Observation, rows: TaskReplay[], seen: Set<string>) {
  if (!original.completedAt || !Array.isArray(rows) || !rows.length || rows.length > 3) invalid();
  const completed = journalTime(original.completedAt);
  let prior: string | undefined;
  for (const row of rows) {
    if (!row || row.replayOfRunId !== source || row.inputDigest !== original.inputDigest ||
        row.revisionDigest !== original.revisionDigest) invalid();
    const started = checkObservation(row.runId, row, seen);
    const position = started + row.runId;
    if (started <= completed || prior !== undefined && position >= prior) invalid();
    prior = position;
  }
}

function checkRuns(task: Task, detail: boolean, testing: boolean) {
  const { workflowState, instanceId, runs } = task;
  if (!detail || task.state !== "IN_REVIEW" || workflowState === "PENDING") {
    if (task.workflowTrace !== undefined || instanceId !== undefined || runs !== undefined ||
      (detail && task.state === "IN_REVIEW" ? workflowState !== "PENDING" : workflowState !== undefined)) invalid();
    return;
  }
  if (!instanceId || !instanceID.test(instanceId) || !workflowState || !outcomes.includes(workflowState) ||
    !Array.isArray(runs) || !runs.length || runs.length > 32 || new Set(runs.map(r => r.nodeId)).size !== runs.length) invalid();
  const seen = new Set<string>();
  for (const r of runs) {
    if (!identifier(r.nodeId) || !text(r.name) || [...r.name].length > 64 || !identifier(r.pipelineId) || !steps.includes(r.state) ||
        (r.state === "BLOCKED" ? !r.reason || !blocks.includes(r.reason) : r.reason !== undefined)) invalid();
    if (["RUNNING", "SUCCEEDED", "FAILED", "CANCELLED"].includes(r.state)) {
      if (!r.runId || !r.check || r.state !== "RUNNING" && r.check.checkState !== r.state) invalid();
      checkObservation(r.runId, r.check, seen);
      if (r.replayVersion !== undefined && (testing || task.merge || !positive(r.replayVersion) ||
        !r.check.completedAt || r.state !== r.check.checkState)) invalid();
      if (r.replays !== undefined) {
        if (testing) invalid();
        checkReplays(r.runId, r.check, r.replays, seen);
      }
    } else if (r.runId !== undefined || r.check !== undefined || r.replays !== undefined || r.replayVersion !== undefined) invalid();
  }
  checkTrace(task, runs);
}

type ReplayReceipt = {
  apiVersion: string; kind: string; id: string; scope: TaskPage["scope"]; projectId: string; pipelineId: string;
  inputDigest: string; createdAt: string; updatedAt: string;
  replay: { sourceRunId: string; commandId: string; requestedBy: { kind: string; id: string } };
  input: { repositoryBindingId: string; repositoryBindingDigest: string; pipelineRevisionId: string; pipelineRevisionDigest: string;
    change: { number: number; action: string; headCommit: string; trustedBaseCommit: string } };
  status: { state: string; stage: string; reason: string; resourceVersion: number; observedAt: string;
    completedAt?: string; cancellationRequestedAt?: string };
};

// A replay receipt is evidence of a new queue entry, never of a new
// workflow outcome. Display its current status only from an authorized read.
function acceptedReplay(r: ReplayReceipt, task: Task, run: Check, actor: string) {
  const pin = task.workflowTrace?.start.targets[run.pipelineId];
  const change = r?.input?.change;
  return r?.apiVersion === "devops.matrix.xiak.com/v1" && r.kind === "PipelineRun" &&
    typeof r.id === "string" && /^pipeline-run-[a-f0-9]{48}$/.test(r.id) && !task.runs?.some(n => n.runId === r.id) &&
    r.scope?.tenantId === task.tenantId && r.projectId === task.projectId && r.pipelineId === run.pipelineId &&
    r.replay?.sourceRunId === run.runId && /^operation-[a-f0-9]{64}$/.test(r.replay.commandId) &&
    r.replay.requestedBy?.kind === "USER" && r.replay.requestedBy.id === actor &&
    !!run.check?.completedAt && r.inputDigest === run.check.inputDigest && !!pin &&
    r.input?.pipelineRevisionId === pin.id && r.input.pipelineRevisionDigest === pin.contentDigest &&
    r.input.repositoryBindingId === task.bindingId && r.input.repositoryBindingDigest === task.bindingDigest &&
    change?.action === "UPDATED" && change.number === task.mergeRequest && change.headCommit === task.headCommit &&
    change.trustedBaseCommit === task.baseCommit && r.status?.state === "QUEUED" && r.status.stage === "RECEIVE" &&
    r.status.resourceVersion === 1 && r.status.reason === "EVENT_ADMITTED" && r.status.completedAt === undefined &&
    r.status.cancellationRequestedAt === undefined && r.createdAt === r.updatedAt && r.createdAt === r.status.observedAt &&
    journalTime(r.createdAt) > journalTime(run.check.completedAt);
}

export function validTestNote(value: string) {
  return typeof value === "string" && value.length > 0 && value === value.trim() && [...value].length <= 600 &&
    !/[\p{Cc}\u2028\u2029\u202a-\u202e\u2066-\u2069]/u.test(value.replaceAll("\n", ""));
}

function checkDefect(task: Task, receipt: boolean, detail: boolean) {
  const { repair: fix, defect, testStatus: status, testReviewerId: tester } = task;
  if (fix !== undefined && (!fix || !task.requirementId || !idPattern.test(fix.id) || fix.id === task.id ||
    !idPattern.test(fix.previousTaskId) || fix.previousTaskId === task.id || !positive(fix.round) || fix.round > 64 ||
    (fix.round === 1) !== (fix.previousTaskId === fix.id) || !positive(fix.returnVersion) || fix.returnVersion > 64 ||
    fix.returnVersion % 2 || !positive(fix.failedMR) || fix.failedMR === task.mergeRequest ||
    !sha(fix.failedHead) || !sha(fix.failedCommit) || [fix.failedHead, fix.failedCommit].some(s => s === task.headCommit || s === task.merge?.mergeCommit) ||
    (receipt || detail ? !validTestNote(fix.note) : fix.note !== "") || !severities.includes(fix.severity) || !text(fix.reporterId) ||
    [task.ownerId, task.assignedBy].includes(fix.reporterId) || tester && tester !== fix.reporterId)) invalid();
  if (receipt) {
    if (defect !== undefined) invalid();
    return;
  }
  if (defect === undefined) {
    if (fix || status === "DEFECT" || task.tests?.events.at(-1)?.severity) invalid();
    return;
  }
  if (!defect || !task.requirementId || defect.id !== (fix?.id ?? task.id) || !severities.includes(defect.severity) ||
    !progress.includes(defect.status) || !Number.isInteger(defect.round) || defect.round < (fix?.round ?? 0) || defect.round > 64 ||
    (defect.taskId === undefined ? defect.ownerId !== undefined || defect.mergeRequest !== undefined :
      !idPattern.test(defect.taskId) || !text(defect.ownerId ?? "") || defect.mergeRequest !== undefined && !positive(defect.mergeRequest))) invalid();
  if (defect.round === (fix?.round ?? 0)) {
    const expected = status ? { AVAILABLE: "READY", PENDING: "RETEST", RETURNED: "EVIDENCE", DEFECT: "OPEN",
      PASSED: "CLOSED", STALE: "STALE" }[status] : defect.status === "STALE" ? "STALE" : "FIXING";
    const severity = task.tests?.events.at(-1)?.severity ?? (status === "DEFECT" || status === "STALE" ? undefined : fix?.severity);
    if (defect.taskId !== task.id || defect.ownerId !== task.ownerId || defect.mergeRequest !== task.mergeRequest ||
      defect.status !== expected || severity && severity !== defect.severity) invalid();
  } else if (defect.taskId === task.id || status !== "DEFECT" && status !== "STALE" ||
    (status === "STALE") !== (defect.status === "STALE")) invalid();
  if (!fix && (status !== "DEFECT" && status !== "STALE" || !tester || detail && !task.tests?.events.at(-1)?.severity)) invalid();
}

function checkTesting(task: Task, detail: boolean, reviewer?: string) {
  const { tests, testStatus: status, testReviewerId: who, testUpdatedAt: at } = task;
  if (!task.merge || !task.requirementId) {
    if (reviewer || tests !== undefined || status !== undefined || who !== undefined || at !== undefined) invalid();
    return;
  }
  if (!status || !testStates.includes(status) || reviewer && reviewer !== who ||
    (who === undefined ? at !== undefined || status !== "AVAILABLE" && status !== "STALE" :
      !text(who) || who === task.ownerId || who === task.assignedBy || status === "AVAILABLE" || !at || !isUTCInstant(at))) invalid();
  if (!detail) {
    if (tests !== undefined) invalid();
    return;
  }
  if (!tests || typeof tests.current !== "boolean" || !tests.criteria || typeof tests.criteria !== "string" ||
    !Array.isArray(tests.events) || tests.events.length > 64) invalid();
  let last: TestEvent | undefined;
  for (const [i, e] of tests.events.entries()) {
    if (!e || e.expectedVersion !== i || e.id !== task.id || e.requirementId !== task.requirementId ||
      e.requirementVersion !== task.requirementVersion || e.mergeCommit !== task.merge.mergeCommit ||
      !text(e.reviewerId) || e.reviewerId === task.ownerId || e.reviewerId === task.assignedBy ||
      !isUTCInstant(e.recordedAt) || last && Date.parse(e.recordedAt) < Date.parse(last.recordedAt) ||
      !validTestNote(e.note) || e.severity !== undefined && (e.action !== "RETURN" || !severities.includes(e.severity))) invalid();
    if (e.action === "REQUEST") {
      if (last?.severity || last && last.action !== "RETURN" || e.actorId !== task.ownerId) invalid();
    } else if (!["RETURN", "PASS"].includes(e.action) || last?.action !== "REQUEST" ||
      last.reviewerId !== e.reviewerId || e.actorId !== e.reviewerId) invalid();
    last = e;
  }
  const expected = !tests.current ? "STALE" : !last ? "AVAILABLE" :
    last.action === "REQUEST" ? "PENDING" : last.action === "PASS" ? "PASSED" : last.severity ? "DEFECT" : "RETURNED";
  if (status !== expected || last?.reviewerId !== who || last?.recordedAt !== at) invalid();
}

// A binding and MR identify candidates only. Never surface an unrelated attempt,
// or a row that changed owner, head, or binding between the two authorized reads.
export async function taskForCheck(api: Pick<ReturnType<typeof developmentTasks>, "read">, signal: AbortSignal,
  check: { repositoryBindingId: string; changeNumber: number; pipelineId: string; runId: string; checkState: string },
  mergeCommit?: string) {
  const list = await api.read(signal);
  const candidates = list.items.filter(t => t.bindingId === check.repositoryBindingId && t.mergeRequest === check.changeNumber);
  if (signal.aborted || candidates.length !== 1) return;
  const match = candidates[0]!;
  const page = await api.read(signal, match.id);
  const task = page.items[0]!;
  if (page.ownerId !== list.ownerId || task.ownerId !== match.ownerId || task.version !== match.version ||
      task.mergeRequest !== match.mergeRequest || task.headCommit !== match.headCommit ||
      task.bindingId !== match.bindingId || task.bindingDigest !== match.bindingDigest || task.sourceDigest !== match.sourceDigest ||
      task.workflowDigest !== match.workflowDigest || task.workflowId !== match.workflowId ||
      mergeCommit && task.merge && task.merge.mergeCommit !== mergeCommit ||
      !task.runs?.some(r => r.runId === check.runId && r.pipelineId === check.pipelineId && r.state === check.checkState)) return;
  return { page, task };
}

export function developmentTasks(tenant: string, project: string, owner: string | undefined, credential: string, routes: DeliveryRoutes) {
  const root = routes.devops + "projects/" + project + "/development-tasks";
  const tests = routes.devops + "projects/" + project + "/test-requests";
  function validate(d: Task, detail: boolean, viewer: string | undefined, assignees: string[], testing = false, receipt = false) {
    if (!d || d.tenantId !== tenant || d.projectId !== project || !text(d.ownerId) || !testing && d.ownerId !== viewer && (!viewer || d.assignedBy !== viewer || !assignees.includes(d.ownerId)) ||
        d.assignedBy !== undefined && (!text(d.assignedBy) || d.assignedBy === d.ownerId) ||
        !idPattern.test(d.id) || !text(d.title) || [...d.title].length > 120 || !isUTCInstant(d.updatedAt) ||
        !positive(d.version) || d.state !== phases[d.version - 1] || d.version > phases.length ||
        !identifier(d.bindingId) || !identifier(d.sourceConnectionId) || !/^[1-9]\d{0,17}$/.test(d.externalRepositoryId) ||
        !text(d.repositoryPath) || !text(d.targetBranch) || d.sourceBranch !== "feat/devops-candidates/" + d.id ||
        d.targetBranch === d.sourceBranch || !/^flow-[a-f0-9]{32}$/.test(d.workflowId) ||
        !hash(d.workflowDigest) || !hash(d.bindingDigest) || !hash(d.sourceDigest) ||
        (d.requirementId === undefined ? d.requirementVersion !== undefined : !validRequirementId(d.requirementId) || !positive(d.requirementVersion)) ||
        (d.version >= 2 ? !sha(d.baseCommit) : d.baseCommit !== undefined) ||
        (d.version >= 4 ? !sha(d.headCommit) || d.headCommit === d.baseCommit : d.headCommit !== undefined) ||
        (d.version === 5 ? !positive(d.mergeRequest) : d.mergeRequest !== undefined)) invalid();
    if (receipt || !d.requirementId) {
      if (d.requirementTitle !== undefined || d.latestRequirementVersion !== undefined) invalid();
    } else if (!d.requirementTitle || !validText("title", d.requirementTitle) || !positive(d.latestRequirementVersion) ||
      d.latestRequirementVersion! < d.requirementVersion!) invalid();
    if (d.merge !== undefined && (!d.merge || d.state !== "IN_REVIEW" || d.merge.mergeRequest !== d.mergeRequest ||
      d.merge.headCommit !== d.headCommit || !sha(d.merge.mergeCommit) || d.merge.mergeCommit === d.baseCommit ||
      !isUTCInstant(d.merge.mergedAt) || detail && d.workflowState !== "SUCCEEDED")) invalid();
    checkRuns(d, detail, testing);
    checkTesting(d, detail, testing ? viewer : undefined);
    checkDefect(d, receipt, detail);
  }
  function headers() {
    if (!tenant || !credential || !identifier(project)) invalid();
    return { Authorization: "Bearer " + credential };
  }
  return {
    async overview(signal: AbortSignal) {
      const { body, status } = await requestJSONResponse<TaskOverview>(root + "?view=overview", { signal, headers: headers() });
      if (status !== 200 || !owner || body?.scope?.tenantId !== tenant || body.projectId !== project || body.ownerId !== owner) invalid();
      const { work, pendingTests } = body;
      const count = (n: number) => Number.isSafeInteger(n) && n >= 0;
      if (pendingTests !== undefined && (!work || !count(pendingTests) || pendingTests > 25600)) invalid();
      if (work === undefined) return body;
      if (!work || typeof work.canPlan !== "boolean" || !Array.isArray(work.items) ||
        ![work.todo, work.developing, work.inReview, work.merged, work.passed].every(count) ||
        work.todo + work.developing + work.inReview + work.merged > 200 || work.passed > work.merged ||
        work.items.length !== Math.min(10, work.todo + work.developing + work.inReview)) invalid();
      const remaining = { ...work };
      const seen = new Set<string>();
      const first = work.items[0];
      for (const row of work.items) {
        validate(row, false, owner, work.canPlan && row ? [row.ownerId] : []);
        const bucket = row.state === "TODO" ? "todo" : row.state === "IN_REVIEW" ? "inReview" : "developing";
        if (!first || row.merge || seen.has(row.id) || --remaining[bucket] < 0 || row.bindingId !== first.bindingId ||
          row.bindingDigest !== first.bindingDigest || row.sourceDigest !== first.sourceDigest || row.workflowId !== first.workflowId ||
          row.workflowDigest !== first.workflowDigest || row.repositoryPath !== first.repositoryPath || row.targetBranch !== first.targetBranch ||
          row.externalRepositoryId !== first.externalRepositoryId || row.sourceConnectionId !== first.sourceConnectionId) invalid();
        seen.add(row.id);
      }
      if (work.gitLab && (!first || work.gitLab.repositoryBindingId !== first.bindingId ||
        work.gitLab.bindingDigest !== first.bindingDigest || work.gitLab.repositoryPath !== first.repositoryPath)) delete work.gitLab;
      // Ignore data shaped like picker grants on the owner-only preview.
      if ("assigneeIds" in work || "reviewerIds" in work) invalid();
      checkActors(work);
      return body;
    },
    async workflowStates(signal: AbortSignal, page: Pick<TaskPage, "scope" | "projectId" | "ownerId" | "testing" | "items">, ids: string[]) {
      type Verdict = WorkflowVerdict & Required<Pick<Task, "id" | "bindingId" | "bindingDigest" | "workflowDigest" | "headCommit" | "mergeRequest">>;
      type Summary = Pick<TaskPage, "scope" | "projectId" | "ownerId"> & { items: Verdict[] };
      const states = new Map<string, WorkflowVerdict>();
      const instances = new Set<string>();
      if (page.testing || page.scope.tenantId !== tenant || page.projectId !== project || owner && page.ownerId !== owner ||
        ids.length > 200 || new Set(ids).size !== ids.length) invalid();
      const open = new Map(page.items.filter(d => d.state === "IN_REVIEW" && !d.merge).map(d => [d.id, d]));
      if (ids.some(id => !idPattern.test(id) || !open.has(id))) invalid();
      for (let i = 0; i < ids.length; i += 10) {
        const batch = ids.slice(i, i + 10);
        const { body, status } = await requestJSONResponse<Summary>(root + "?checks=" + batch.join(","), {
          signal, method: "GET", headers: headers()
        });
        if (status !== 200 || body?.scope?.tenantId !== tenant || body.projectId !== project || body.ownerId !== page.ownerId ||
          !Array.isArray(body.items) || body.items.length > batch.length) invalid();
        for (const row of body.items) {
          const task = open.get(row?.id);
          if (!task || !batch.includes(row.id) || states.has(row.id) || row.bindingId !== task.bindingId ||
            row.bindingDigest !== task.bindingDigest || row.workflowDigest !== task.workflowDigest ||
            row.headCommit !== task.headCommit || row.mergeRequest !== task.mergeRequest) invalid();
          checkVerdict(row, instances);
          states.set(row.id, { instanceId: row.instanceId, workflowState: row.workflowState, attention: row.attention });
        }
      }
      return states;
    },
    async review(signal: AbortSignal, viewer: string, row: ReviewTarget) {
      if (!text(viewer) || owner && owner !== viewer || !idPattern.test(row.id) || !identifier(row.bindingId) ||
        !hash(row.bindingDigest) || !hash(row.sourceDigest) || !hash(row.workflowDigest) ||
        !positive(row.mergeRequest) || !sha(row.headCommit)) invalid();
      const { status, body } = await requestJSONResponse<ReviewStatus>(root + "?review=" + row.id, {
        signal, method: "GET", headers: headers()
      });
      if (status !== 200 || body?.scope?.tenantId !== tenant || body.projectId !== project || body.ownerId !== viewer ||
        body.id !== row.id || body.bindingId !== row.bindingId || body.bindingDigest !== row.bindingDigest ||
        body.sourceDigest !== row.sourceDigest || body.workflowDigest !== row.workflowDigest ||
        body.mergeRequest !== row.mergeRequest || body.headCommit !== row.headCommit ||
        !mrStates.includes(body.state) || !validMergeCheck(body) || !isUTCInstant(body.checkedAt)) invalid();
      return { state: body.state, mergeCheck: body.mergeCheck, checkedAt: body.checkedAt };
    },
    async read(signal: AbortSignal, id?: string, testing = false) {
      if (id !== undefined && !idPattern.test(id)) invalid();
      const { body, status } = await requestJSONResponse<TaskPage>((testing ? tests : root) + (id ? "?id=" + id : ""), {
        signal, method: "GET", headers: headers()
      });
      if (status !== 200 || body?.scope?.tenantId !== tenant || body.projectId !== project || !text(body.ownerId) ||
        owner && body.ownerId !== owner || !text(body.workflowName) || !text(body.repositoryPath) || !text(body.targetBranch) ||
        !Array.isArray(body.items) || body.testing !== (testing || undefined) || body.items.length > (testing ? 25600 : 200) || id && body.items.length !== 1 ||
        new Set(body.items.map(d => d.id)).size !== body.items.length) invalid();
      checkPlan(body);
      // Unknown or inconsistent hints cannot open a write path. The test
      // queue has its own reviewer authorization, independent of development.
      const confirmed = !testing && typeof body.canDevelop === "boolean" && typeof body.canRequestTest === "boolean" &&
        (!body.canDevelop || body.canRequestTest);
      if (!confirmed) {
        body.canDevelop = false;
        body.canRequestTest = false;
      }
      for (const d of body.items) {
        validate(d, !!id, body.ownerId, body.assigneeIds, testing);
        if (id && d.id !== id || d.repositoryPath !== body.repositoryPath ||
          d.targetBranch !== body.targetBranch) invalid();
      }
      if (body.gitLab && body.items.some(row => row.bindingId !== body.gitLab!.repositoryBindingId ||
        row.bindingDigest !== body.gitLab!.bindingDigest || row.repositoryPath !== body.gitLab!.repositoryPath)) delete body.gitLab;
      const ids = body.reviewerIds;
      if (ids !== undefined) {
        const row = body.items[0];
        if (testing || !id || !row || row.ownerId !== body.ownerId || !["AVAILABLE", "RETURNED"].includes(row.testStatus ?? "") ||
          !Array.isArray(ids) || ids.length > 255 || new Set(ids).size !== ids.length ||
          ids.some(v => !text(v) || [...v].length > 128 || v === row.ownerId || v === row.assignedBy || row.repair && v !== row.repair.reporterId)) invalid();
      }
      if (!body.canRequestTest) delete body.reviewerIds;
      checkActors(body);
      return body;
    },
    async rerun(signal: AbortSignal, task: Task, source: string, viewer: string, key: string) {
      const run = task.runs?.find(r => r.runId === source);
      if (!run?.replayVersion || !run.check?.completedAt || task.merge || !viewer || owner && owner !== viewer ||
        task.tenantId !== tenant || task.projectId !== project || !/^pipeline-run-[a-f0-9]{48}$/.test(source)) invalid();
      // A dialog may stay open while a task, grant or active binding changes.
      // Refresh its scope before using the source version the user confirmed.
      const fresh = await this.read(signal, task.id);
      const row = fresh.items[0]!;
      const current = row.runs?.find(r => r.nodeId === run.nodeId && r.runId === source);
      if (fresh.ownerId !== viewer || row.ownerId !== task.ownerId || row.instanceId !== task.instanceId ||
        row.workflowDigest !== task.workflowDigest || row.sourceDigest !== task.sourceDigest || row.bindingDigest !== task.bindingDigest ||
        row.bindingId !== task.bindingId || row.mergeRequest !== task.mergeRequest || row.headCommit !== task.headCommit ||
        row.baseCommit !== task.baseCommit || current?.pipelineId !== run.pipelineId || current.replayVersion !== run.replayVersion ||
        current.check?.inputDigest !== run.check.inputDigest || current.check.revisionDigest !== run.check.revisionDigest ||
        current.check.startedAt !== run.check.startedAt || current.check.completedAt !== run.check.completedAt ||
        current.check.checkState !== run.check.checkState) invalid();
      signal.throwIfAborted();
      const result = await requestJSONResponse<ReplayReceipt>(routes.devops + "runs/" + source + "/replay", {
        method: "POST", signal, headers: { ...headers(), "If-Match": '"' + run.replayVersion + '"', "Idempotency-Key": key }
      });
      if (result.status !== 201 || !acceptedReplay(result.body, task, run, viewer)) invalid();
      return result.body.id;
    },
    async test(signal: AbortSignal, cmd: TestCommand, key: string, actorId: string) {
      const { body, status } = await requestJSONResponse<TestReceipt>(tests, {
        signal, method: "POST", body: JSON.stringify(cmd), headers: { ...headers(),
          "Content-Type": "application/json", "Idempotency-Key": key }
      });
      const event = body?.event;
      if (status !== 200 || body?.scope?.tenantId !== tenant || body.projectId !== project || event?.actorId !== actorId ||
        owner && actorId !== owner || !isUTCInstant(event.recordedAt) || event.severity !== cmd.severity ||
        (Object.keys(cmd) as (keyof TestCommand)[]).some(k => event[k] !== cmd[k])) invalid();
    },
    async plan(signal: AbortSignal, cmd: PlanCommand, key: string, actorId: string) {
      const { body, status } = await requestJSONResponse<PlanReceipt>(root, {
        signal, method: "POST", body: JSON.stringify(cmd), headers: { ...headers(),
          "Content-Type": "application/json", "Idempotency-Key": key }
      });
      if (status !== 200 || body?.scope?.tenantId !== tenant || body.projectId !== project || body.actorId !== actorId ||
        owner && body.actorId !== owner || body.version !== cmd.expectedPlanVersion + 1) invalid();
    },
    async change(signal: AbortSignal, cmd: TaskCommand, key: string, viewer = owner) {
      const { body, status } = await requestJSONResponse<Task>(root, {
        signal, method: "POST", body: JSON.stringify(cmd), headers: { ...headers(),
          "Content-Type": "application/json", "Idempotency-Key": key }
      });
      if (status !== 200) invalid();
      const assigned = cmd.action === "CREATE" ? cmd.assigneeId : undefined;
      validate(body, false, viewer, assigned ? [assigned] : [], false, true);
      if (cmd.action === "CREATE" && (body.repair?.previousTaskId !== cmd.fixFor ||
        body.repair?.returnVersion !== cmd.returnVersion || body.repair?.failedCommit !== cmd.failedCommit)) invalid();
      if (body.merge || viewer !== undefined && body.ownerId !== (assigned ?? viewer) ||
        cmd.action === "CREATE" && body.assignedBy !== (assigned ? viewer : undefined)) invalid();
      if (cmd.action === "CREATE" ? body.version !== 1 || body.title !== cmd.title ||
          body.requirementId !== cmd.requirementId || body.requirementVersion !== cmd.requirementVersion :
        body.id !== cmd.id || body.version !== cmd.expectedVersion + 2) invalid();
      return body;
    }
  };
}
