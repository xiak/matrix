import { requestJSONResponse } from "@/infrastructure/http/jsonRequest";
import { validRequirementId, validText } from "../domain/requirement";
import { validCheckResult, wholeSecond } from "../domain/releasePlan";
import { teamPin, validPin, type TeamPin } from "../domain/teamTask";
import { pipelineID, type DeliveryRoutes } from "./delivery";
import { validLimits, type PlanPolicy } from "./planPolicy";
import { planTaskIds, type PlanTaskId } from "./taskCatalog";

type Task = { id: PlanTaskId; version: 1; definitionDigest?: never } | TeamPin;
type PlanWindow = { release: string; opensAt: string; closesAt: string };
export type PlanCheck = PlanWindow & {
  scope: { tenantId: string }; projectId: string;
  policy: Pick<PlanPolicy, "version" | "digest" | "limits">;
  status: "PASSED" | "BLOCKED" | "EMPTY" | "LIMIT";
  requirements: { id: string; version: number }[];
  checks: (Task & { status: "PASSED" | "BLOCKED"; failedIds: string[] })[];
  taskBlockers?: string[];
  inputDigest?: string;
};

const digest = (value: unknown) => typeof value === "string" && /^sha256:[a-f0-9]{64}$/.test(value);
function invalid(): never { throw new Error("INVALID_PLAN_CHECK"); }

function verified(result: PlanCheck, tasks: Task[]) {
  const { policy, requirements, status, checks } = result;
  if (!policy || !Number.isSafeInteger(policy.version) || policy.version < 0 || !digest(policy.digest) ||
      !validLimits(policy.limits) || !Array.isArray(requirements) || !Array.isArray(checks)) return false;
  if (status === "EMPTY" || status === "LIMIT") {
    return !requirements.length && !checks.length && result.inputDigest === undefined && result.taskBlockers === undefined;
  }
  if (!requirements.length || requirements.length > policy.limits.maxRequirements ||
      Date.parse(result.closesAt) - Date.parse(result.opensAt) > policy.limits.maxWindowMinutes * 60000 ||
      !digest(result.inputDigest) || checks.length !== tasks.length) return false;
  const included = new Set<string>();
  let last = "";
  for (const item of requirements) {
    if (!item || !validRequirementId(item.id) || item.id <= last || !Number.isSafeInteger(item.version) || item.version < 1) return false;
    included.add(item.id);
    last = item.id;
  }
  const blockers = result.taskBlockers;
  if (blockers !== undefined && (!Array.isArray(blockers) || !blockers.length ||
      blockers.some((id, i) => !included.has(id) || (blockers[i - 1] ?? "") >= id))) return false;
  let blocked = !!blockers?.length;
  for (const [index, check] of checks.entries()) {
    if (!check || check.id !== tasks[index]?.id || check.version !== tasks[index]?.version ||
        check.definitionDigest !== tasks[index]?.definitionDigest || !validCheckResult(check, included)) return false;
    blocked ||= check.status === "BLOCKED";
  }
  return status === (blocked ? "BLOCKED" : "PASSED");
}

// Only a real launch enforces the current time and maximum window. A read may return LIMIT.
export async function checkPlan(routes: DeliveryRoutes, tenant: string, project: string, credential: string,
  input: PlanWindow, selection: PlanTaskId[], signal: AbortSignal, team: TeamPin[] = []) {
  const { release, opensAt, closesAt } = input;
  if (!tenant || !credential || !pipelineID.test(project) || !validText("release", release) ||
      !wholeSecond(opensAt) || !wholeSecond(closesAt) || opensAt >= closesAt ||
      !selection.length && !team.length || team.length > 4 || !team.every(validPin) ||
      new Set(team.map(t => t.id)).size !== team.length || selection.length > planTaskIds.length || new Set(selection).size !== selection.length ||
      !selection.every(id => planTaskIds.includes(id))) invalid();
  const tasks: Task[] = selection.map(id => ({ id, version: 1 }));
  const path = routes.devops + "projects/" + encodeURIComponent(project) + "/plan-check";
  const { body, status } = await requestJSONResponse<PlanCheck>(path, {
    method: "POST", signal, headers: { Authorization: "Bearer " + credential, "Content-Type": "application/json" },
    body: JSON.stringify({ release, opensAt, closesAt, tasks, ...(team.length ? {
      teamTasks: team.map(teamPin)
    } : {}) })
  });
  if (status !== 200 || body?.scope?.tenantId !== tenant || body.projectId !== project ||
      body.release !== release || body.opensAt !== opensAt || body.closesAt !== closesAt || !verified(body, [...tasks, ...team])) invalid();
  return body;
}
