import { HttpProblem, requestJSONResponse } from "@/infrastructure/http/jsonRequest";
import { validRequirementId } from "../domain/requirement";
import { pipelineID, type DeliveryRoutes } from "./delivery";
import { isUTCInstant } from "./releaseImpact";

const phases = ["TODO", "BRANCH_PENDING", "DEVELOPING", "MR_PENDING", "IN_REVIEW"] as const;
const steps = ["WAITING", "READY", "RUNNING", "SUCCEEDED", "FAILED", "CANCELLED", "SKIPPED", "BLOCKED"] as const;
const outcomes = ["PENDING", "RUNNING", "SUCCEEDED", "FAILED"] as const;
type Check = { nodeId: string; pipelineId: string; state: typeof steps[number]; runId?: string };
type RequirementLink = { requirementId?: string; requirementVersion?: number };
export type Task = RequirementLink & {
  id: string; title: string; state: typeof phases[number]; version: number; updatedAt: string;
  tenantId: string; projectId: string; ownerId: string; sourceConnectionId: string; externalRepositoryId: string;
  repositoryPath: string; targetBranch: string; sourceBranch: string; bindingId: string; bindingDigest: string;
  sourceDigest: string; workflowId: string; workflowDigest: string; mergeRequest?: number; headCommit?: string;
  baseCommit?: string; instanceId?: string; workflowState?: typeof outcomes[number]; runs?: Check[];
};
export type TaskCommand = { action: "CREATE"; title: string } & RequirementLink |
  { action: "START"; id: string; expectedVersion: 1 } | { action: "SUBMIT"; id: string; expectedVersion: 3 };
export type TaskPage = {
  scope: { tenantId: string }; projectId: string; ownerId: string; repositoryPath: string; targetBranch: string;
  workflowName: string; items: Task[];
};
function invalid(): never { throw new HttpProblem(409, "TASK_IDENTITY_MISMATCH"); }
const idPattern = /^task-[a-f0-9]{32}$/;
const hash = (s: string) => typeof s === "string" && /^sha256:[a-f0-9]{64}$/.test(s);
const sha = (s?: string) => typeof s === "string" && /^[a-f0-9]{40}$/.test(s) && !/^0+$/.test(s);
const text = (s: string) => typeof s === "string" && !!s && s === s.trim() && !/[\p{Cc}]/u.test(s);
const identifier = (s: string) => text(s) && pipelineID.test(s);
const positive = (n?: number) => Number.isSafeInteger(n) && (n ?? 0) > 0;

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

export function developmentTasks(tenant: string, project: string, owner: string | undefined, credential: string, routes: DeliveryRoutes) {
  const root = routes.devops + "projects/" + project + "/development-tasks";
  function validate(d: Task, detail: boolean) {
    if (!d || d.tenantId !== tenant || d.projectId !== project || !text(d.ownerId) || owner && d.ownerId !== owner ||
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
    checkRuns(d, detail);
  }
  function headers() {
    if (!tenant || !credential || !identifier(project)) invalid();
    return { Authorization: "Bearer " + credential };
  }
  return {
    async read(signal: AbortSignal, id?: string) {
      if (id !== undefined && !idPattern.test(id)) invalid();
      const { body, status } = await requestJSONResponse<TaskPage>(root + (id ? "?id=" + id : ""), {
        signal, method: "GET", headers: headers()
      });
      if (status !== 200 || body?.scope?.tenantId !== tenant || body.projectId !== project || !text(body.ownerId) ||
        owner && body.ownerId !== owner || !text(body.workflowName) || !text(body.repositoryPath) || !text(body.targetBranch) ||
        !Array.isArray(body.items) || body.items.length > 100 || id && body.items.length !== 1 ||
        new Set(body.items.map(d => d.id)).size !== body.items.length) invalid();
      for (const d of body.items) {
        validate(d, !!id);
        if (id && d.id !== id || d.ownerId !== body.ownerId || d.repositoryPath !== body.repositoryPath ||
          d.targetBranch !== body.targetBranch) invalid();
      }
      return body;
    },
    async change(signal: AbortSignal, cmd: TaskCommand, key: string) {
      const { body, status } = await requestJSONResponse<Task>(root, {
        signal, method: "POST", body: JSON.stringify(cmd), headers: { ...headers(),
          "Content-Type": "application/json", "Idempotency-Key": key }
      });
      if (status !== 200) invalid();
      validate(body, false);
      if (cmd.action === "CREATE" ? body.version !== 1 || body.title !== cmd.title ||
          body.requirementId !== cmd.requirementId || body.requirementVersion !== cmd.requirementVersion :
        body.id !== cmd.id || body.version !== cmd.expectedVersion + 2) invalid();
      return body;
    }
  };
}
