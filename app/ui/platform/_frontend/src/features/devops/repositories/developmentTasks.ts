import { HttpProblem, requestJSONResponse } from "@/infrastructure/http/jsonRequest";
import { validRequirementId } from "../domain/requirement";
import { pipelineID, type DeliveryRoutes } from "./delivery";
import { isUTCInstant } from "./releaseImpact";

const phases = ["TODO", "BRANCH_PENDING", "DEVELOPING", "MR_PENDING", "IN_REVIEW"] as const;
const steps = ["WAITING", "READY", "RUNNING", "SUCCEEDED", "FAILED", "CANCELLED", "SKIPPED", "BLOCKED"] as const;
const outcomes = ["PENDING", "RUNNING", "SUCCEEDED", "FAILED"] as const;
type Check = { nodeId: string; pipelineId: string; state: typeof steps[number]; runId?: string };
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
const testStates = ["AVAILABLE", "PENDING", "PASSED", "RETURNED", "STALE"] as const;
export type TestCommand = {
  action: "REQUEST" | "RETURN" | "PASS"; id: string; requirementId: string; requirementVersion: number;
  mergeCommit: string; reviewerId: string; note: string; expectedVersion: number;
};
type TestEvent = TestCommand & { actorId: string; recordedAt: string };
type TestReceipt = { scope: { tenantId: string }; projectId: string; event: TestEvent };
export type Task = RequirementLink & {
  assignedBy?: string;
  testStatus?: typeof testStates[number]; testReviewerId?: string; testUpdatedAt?: string;
  tests?: { current: boolean; criteria: string; events: TestEvent[] };
  merge?: { mergeRequest: number; headCommit: string; mergeCommit: string; mergedAt: string };
  id: string; title: string; state: typeof phases[number]; version: number; updatedAt: string;
  tenantId: string; projectId: string; ownerId: string; sourceConnectionId: string; externalRepositoryId: string;
  repositoryPath: string; targetBranch: string; sourceBranch: string; bindingId: string; bindingDigest: string;
  sourceDigest: string; workflowId: string; workflowDigest: string; mergeRequest?: number; headCommit?: string;
  baseCommit?: string; instanceId?: string; workflowState?: typeof outcomes[number]; runs?: Check[];
};
export type TaskCommand = { action: "CREATE"; title: string; assigneeId?: string; expectedPlanVersion?: number } & RequirementLink |
  { action: "START"; id: string; expectedVersion: 1 } | { action: "SUBMIT"; id: string; expectedVersion: 3 };
export type TaskPage = {
  testing?: true; reviewerIds?: string[];
  scope: { tenantId: string }; projectId: string; ownerId: string; repositoryPath: string; targetBranch: string;
  workflowName: string; plan: Plan; canPlan: boolean; assigneeIds: string[]; items: Task[];
};
function invalid(): never { throw new HttpProblem(409, "TASK_IDENTITY_MISMATCH"); }
const idPattern = /^task-[a-f0-9]{32}$/;
const hash = (s: string) => typeof s === "string" && /^sha256:[a-f0-9]{64}$/.test(s);
const sha = (s?: string) => typeof s === "string" && /^[a-f0-9]{40}$/.test(s) && !/^0+$/.test(s);
const text = (s: string) => typeof s === "string" && !!s && s === s.trim() && !/[\p{Cc}]/u.test(s);
const identifier = (s: string) => text(s) && pipelineID.test(s);
const positive = (n?: number) => Number.isSafeInteger(n) && (n ?? 0) > 0;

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

function checkRuns(task: Task, detail: boolean) {
  const { workflowState, instanceId, runs } = task;
  if (!detail || task.state !== "IN_REVIEW" || workflowState === "PENDING") {
    if (instanceId !== undefined || runs !== undefined ||
      (detail && task.state === "IN_REVIEW" ? workflowState !== "PENDING" : workflowState !== undefined)) invalid();
    return;
  }
  if (!instanceId || !/^instance-[a-f0-9]{64}$/.test(instanceId) || !workflowState || !outcomes.includes(workflowState) ||
    !Array.isArray(runs) || !runs.length || runs.length > 32 || new Set(runs.map(r => r.nodeId)).size !== runs.length) invalid();
  const seen = new Set<string>();
  for (const r of runs) {
    if (!identifier(r.nodeId) || !identifier(r.pipelineId) || !steps.includes(r.state)) invalid();
    if (["RUNNING", "SUCCEEDED", "FAILED", "CANCELLED"].includes(r.state)) {
      if (!r.runId || !/^pipeline-run-[a-f0-9]{48}$/.test(r.runId) || seen.has(r.runId)) invalid();
      seen.add(r.runId);
    } else if (r.runId !== undefined) invalid();
  }
  if ((workflowState === "SUCCEEDED") !== runs.every(r => r.state === "SUCCEEDED") ||
      (workflowState === "RUNNING") !== runs.some(r => ["READY", "RUNNING", "WAITING"].includes(r.state))) invalid();
}

export function validTestNote(value: string) {
  return typeof value === "string" && value.length > 0 && value === value.trim() && [...value].length <= 600 &&
    !/[\p{Cc}\u2028\u2029\u202a-\u202e\u2066-\u2069]/u.test(value.replaceAll("\n", ""));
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
      !validTestNote(e.note)) invalid();
    if (e.action === "REQUEST") {
      if (last && last.action !== "RETURN" || e.actorId !== task.ownerId) invalid();
    } else if (!["RETURN", "PASS"].includes(e.action) || last?.action !== "REQUEST" ||
      last.reviewerId !== e.reviewerId || e.actorId !== e.reviewerId) invalid();
    last = e;
  }
  const expected = !tests.current ? "STALE" : !last ? "AVAILABLE" :
    last.action === "REQUEST" ? "PENDING" : last.action === "PASS" ? "PASSED" : "RETURNED";
  if (status !== expected || last?.reviewerId !== who || last?.recordedAt !== at) invalid();
}

export function developmentTasks(tenant: string, project: string, owner: string | undefined, credential: string, routes: DeliveryRoutes) {
  const root = routes.devops + "projects/" + project + "/development-tasks";
  const tests = routes.devops + "projects/" + project + "/test-requests";
  function validate(d: Task, detail: boolean, viewer: string | undefined, assignees: string[], testing = false) {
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
    if (d.merge !== undefined && (!d.merge || d.state !== "IN_REVIEW" || d.merge.mergeRequest !== d.mergeRequest ||
      d.merge.headCommit !== d.headCommit || !sha(d.merge.mergeCommit) || d.merge.mergeCommit === d.baseCommit ||
      !isUTCInstant(d.merge.mergedAt) || detail && d.workflowState !== "SUCCEEDED")) invalid();
    checkRuns(d, detail);
    checkTesting(d, detail, testing ? viewer : undefined);
  }
  function headers() {
    if (!tenant || !credential || !identifier(project)) invalid();
    return { Authorization: "Bearer " + credential };
  }
  return {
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
      for (const d of body.items) {
        validate(d, !!id, body.ownerId, body.assigneeIds, testing);
        if (id && d.id !== id || d.repositoryPath !== body.repositoryPath ||
          d.targetBranch !== body.targetBranch) invalid();
      }
      const ids = body.reviewerIds;
      if (ids !== undefined) {
        const row = body.items[0];
        if (testing || !id || !row || row.ownerId !== body.ownerId || !["AVAILABLE", "RETURNED"].includes(row.testStatus ?? "") ||
          !Array.isArray(ids) || ids.length > 255 || new Set(ids).size !== ids.length ||
          ids.some(v => !text(v) || [...v].length > 128 || v === row.ownerId || v === row.assignedBy)) invalid();
      }
      return body;
    },
    async test(signal: AbortSignal, cmd: TestCommand, key: string, actorId: string) {
      const { body, status } = await requestJSONResponse<TestReceipt>(tests, {
        signal, method: "POST", body: JSON.stringify(cmd), headers: { ...headers(),
          "Content-Type": "application/json", "Idempotency-Key": key }
      });
      const event = body?.event;
      if (status !== 200 || body?.scope?.tenantId !== tenant || body.projectId !== project || event?.actorId !== actorId ||
        owner && actorId !== owner || !isUTCInstant(event.recordedAt) ||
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
      validate(body, false, viewer, assigned ? [assigned] : []);
      if (body.merge || viewer !== undefined && body.ownerId !== (assigned ?? viewer) ||
        cmd.action === "CREATE" && body.assignedBy !== (assigned ? viewer : undefined)) invalid();
      if (cmd.action === "CREATE" ? body.version !== 1 || body.title !== cmd.title ||
          body.requirementId !== cmd.requirementId || body.requirementVersion !== cmd.requirementVersion :
        body.id !== cmd.id || body.version !== cmd.expectedVersion + 2) invalid();
      return body;
    }
  };
}
