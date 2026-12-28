import { requestJSONResponse } from "@/infrastructure/http/jsonRequest";
import { pipelineID, type DeliveryRoutes } from "./delivery";

export const planTaskIds = ["PLAN_REVIEW", "PLAN_WINDOW", "PLAN_CHANGES"] as const;
export type PlanTaskId = typeof planTaskIds[number];
const taskIds = ["GO_TEST", "GO_VET", ...planTaskIds] as const;
export const sourceLimits = {
  stepTimeoutSeconds: 600, runTimeoutSeconds: 1200, cpuMillis: 2000, memoryBytes: 2147483648,
  writableBytes: 2147483648, processLimit: 256, maxLogBytes: 8388608
} as const;
export type CatalogTask = {
  version: 1; provider: "MATRIX"; network: "NONE"; requiredActions: string[];
} & ({
  id: "GO_TEST" | "GO_VET"; input: "SOURCE_SNAPSHOT"; output: "TEST_RESULT" | "VET_RESULT";
  execution: "FIXED_PIPELINE"; toolchainDigest: string; limits: typeof sourceLimits;
} | {
  id: PlanTaskId; input: "RELEASE_PLAN"; output: "REQUIREMENT_BLOCKERS"; execution: "READ_ONLY";
});
type Catalog = { scope: { tenantId: string }; projectId: string; items: CatalogTask[] };

export function matchesSourceLimits(limits: typeof sourceLimits) {
  return !!limits && Object.keys(limits).length === Object.keys(sourceLimits).length &&
    Object.entries(sourceLimits).every(([key, value]) => limits[key as keyof typeof sourceLimits] === value);
}

function registered(task: CatalogTask, index: number) {
  if (!task || task.id !== taskIds[index] || task.provider !== "MATRIX" || task.version !== 1 ||
      task.network !== "NONE" || !Array.isArray(task.requiredActions)) return false;
  const actions = task.requiredActions;
  if (task.id === "GO_TEST" || task.id === "GO_VET") {
    return task.input === "SOURCE_SNAPSHOT" && task.execution === "FIXED_PIPELINE" &&
      task.output === (task.id === "GO_TEST" ? "TEST_RESULT" : "VET_RESULT") &&
      actions.length === 1 && actions[0] === "devops.pipeline.activate" &&
      typeof task.toolchainDigest === "string" && /^sha256:[a-f0-9]{64}$/.test(task.toolchainDigest) &&
      matchesSourceLimits(task.limits);
  }
  return task.input === "RELEASE_PLAN" && task.execution === "READ_ONLY" && task.output === "REQUIREMENT_BLOCKERS" &&
    actions.length === 2 && actions[0] === "devops.project.read" && actions[1] === "devops.requirement.read" &&
    !("limits" in task) && !("toolchainDigest" in task);
}

export async function taskCatalog(routes: DeliveryRoutes, tenant: string, project: string, credential: string, signal: AbortSignal) {
  if (!tenant || !credential || !pipelineID.test(project)) throw new Error("INVALID_PROJECT");
  const path = routes.devops + "projects/" + encodeURIComponent(project) + "/task-catalog";
  const { body, status } = await requestJSONResponse<Catalog>(path, {
    method: "GET", signal, headers: { Authorization: "Bearer " + credential }
  });
  if (status !== 200 || body?.scope?.tenantId !== tenant || body.projectId !== project ||
      !Array.isArray(body.items) || body.items.length !== taskIds.length || !body.items.every(registered) ||
      body.items.some(task => task.input === "SOURCE_SNAPSHOT" &&
        body.items.some(other => other.input === task.input && other.toolchainDigest !== task.toolchainDigest))) {
    throw new Error("INVALID_TASK_CATALOG");
  }
  return body.items;
}
