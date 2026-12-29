import { requestJSONResponse } from "@/infrastructure/http/jsonRequest";
import { pipelineID, type DeliveryRoutes } from "./delivery";

export const planTaskIds = ["PLAN_REVIEW", "PLAN_WINDOW", "PLAN_CHANGES"] as const;
export type PlanTaskId = typeof planTaskIds[number];
export type CheckoutStep = { id: "CHECKOUT"; version: 1; mode: "HEAD" | "MERGE_CANDIDATE" };
export function validCheckout(step: CheckoutStep | undefined): step is CheckoutStep {
  return step?.id === "CHECKOUT" && step.version === 1 && Object.keys(step).length === 3 &&
    (step.mode === "HEAD" || step.mode === "MERGE_CANDIDATE");
}
const taskIds = ["CHECKOUT", "GO_TEST", "GO_VET", ...planTaskIds] as const;
export const sourceLimits = {
  stepTimeoutSeconds: 600, runTimeoutSeconds: 1200, cpuMillis: 2000, memoryBytes: 2147483648,
  writableBytes: 2147483648, processLimit: 256, maxLogBytes: 8388608
} as const;
export type CatalogTask = {
  version: 1; provider: "MATRIX"; requiredActions: string[]; definitionDigest: string;
} & ({
  id: "CHECKOUT"; input: "CHANGE"; output: "SOURCE_SNAPSHOT"; execution: "FETCH"; network: "SOURCE_CONNECTION";
  modes: ["HEAD", "MERGE_CANDIDATE"]; timeoutSeconds: 120;
} | {
  network: "NONE";
  id: "GO_TEST" | "GO_VET"; input: "SOURCE_SNAPSHOT"; output: "TEST_RESULT" | "VET_RESULT";
  execution: "FIXED_PIPELINE"; toolchainDigest: string; limits: typeof sourceLimits;
} | {
  network: "NONE";
  id: PlanTaskId; input: "RELEASE_PLAN"; output: "REQUIREMENT_BLOCKERS"; execution: "READ_ONLY";
});
type Catalog = { scope: { tenantId: string }; projectId: string; items: CatalogTask[] };

export function matchesSourceLimits(limits: typeof sourceLimits) {
  return !!limits && Object.keys(limits).length === Object.keys(sourceLimits).length &&
    Object.entries(sourceLimits).every(([key, value]) => limits[key as keyof typeof sourceLimits] === value);
}

function registered(task: CatalogTask, index: number) {
  if (!task || task.id !== taskIds[index] || task.provider !== "MATRIX" || task.version !== 1 ||
      typeof task.definitionDigest !== "string" || !/^sha256:[a-f0-9]{64}$/.test(task.definitionDigest) ||
      !Array.isArray(task.requiredActions)) return false;
  const actions = task.requiredActions;
  if (task.id === "CHECKOUT") {
    return task.input === "CHANGE" && task.output === "SOURCE_SNAPSHOT" && task.execution === "FETCH" &&
      task.network === "SOURCE_CONNECTION" && task.timeoutSeconds === 120 &&
      Array.isArray(task.modes) && task.modes.length === 2 && task.modes[0] === "HEAD" && task.modes[1] === "MERGE_CANDIDATE" &&
      actions.length === 1 && actions[0] === "devops.pipeline.activate" && Object.keys(task).length === 11;
  }
  if (task.network !== "NONE" || "modes" in task || "timeoutSeconds" in task) return false;
  if (task.id === "GO_TEST" || task.id === "GO_VET") {
    return task.input === "SOURCE_SNAPSHOT" && task.execution === "FIXED_PIPELINE" &&
      task.output === (task.id === "GO_TEST" ? "TEST_RESULT" : "VET_RESULT") &&
      actions.length === 1 && actions[0] === "devops.pipeline.activate" &&
      typeof task.toolchainDigest === "string" && /^sha256:[a-f0-9]{64}$/.test(task.toolchainDigest) &&
      matchesSourceLimits(task.limits) && Object.keys(task).length === 11;
  }
  return task.input === "RELEASE_PLAN" && task.execution === "READ_ONLY" && task.output === "REQUIREMENT_BLOCKERS" &&
    actions.length === 2 && actions[0] === "devops.project.read" && actions[1] === "devops.requirement.read" &&
    Object.keys(task).length === 9;
}

// The fixed catalog schema checks ports and capabilities. Compare the two
// variable digests to the catalog the user actually opened, not a later read.
export function matchesDefinition(task: CatalogTask, index: number, catalog: readonly CatalogTask[]) {
  const current = catalog[index];
  return registered(task, index) && task.id === current?.id && task.version === current.version &&
    task.definitionDigest === current.definitionDigest && (task.input !== "SOURCE_SNAPSHOT" ||
      (current.input === "SOURCE_SNAPSHOT" && task.toolchainDigest === current.toolchainDigest));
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
