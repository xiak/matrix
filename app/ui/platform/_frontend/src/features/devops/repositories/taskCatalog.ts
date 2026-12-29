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
type Definition = {
  version: 1; provider: "MATRIX"; requiredActions: string[]; definitionDigest: string;
};
type OfflineTask = Definition & {
  input: "SOURCE_SNAPSHOT"; network: "NONE"; toolchainDigest: string; limits: typeof sourceLimits;
};
export type ScriptTask = OfflineTask & {
  id: "SOURCE_FILE_SIZE"; output: "FILE_SIZE_RESULT"; execution: "REVIEWED_SCRIPT";
  script: {
    interpreter: "/bin/sh"; scriptDigest: string; fileSets: ["ALL", "GO"];
    minKiB: 1; maxKiB: 524288; availability: "PREVIEW_ONLY";
  };
};
export type CatalogTask = ScriptTask | (OfflineTask & {
  id: "GO_TEST" | "GO_VET"; output: "TEST_RESULT" | "VET_RESULT"; execution: "FIXED_PIPELINE";
}) | (Definition & ({
  id: "CHECKOUT"; input: "CHANGE"; output: "SOURCE_SNAPSHOT"; execution: "FETCH"; network: "SOURCE_CONNECTION";
  modes: ["HEAD", "MERGE_CANDIDATE"]; timeoutSeconds: 120;
} | {
  network: "NONE";
  id: PlanTaskId; input: "RELEASE_PLAN"; output: "REQUIREMENT_BLOCKERS"; execution: "READ_ONLY";
}));
type Catalog = { scope: { tenantId: string }; projectId: string; items: CatalogTask[]; scriptTasks?: ScriptTask[] };
const digest = (s: string) => typeof s === "string" && /^sha256:[a-f0-9]{64}$/.test(s);

export function matchesSourceLimits(limits: typeof sourceLimits) {
  return !!limits && Object.keys(limits).length === Object.keys(sourceLimits).length &&
    Object.entries(sourceLimits).every(([key, value]) => limits[key as keyof typeof sourceLimits] === value);
}

function registered(task: CatalogTask, id: CatalogTask["id"]) {
  if (!task || task.id !== id ||
      task.provider !== "MATRIX" || task.version !== 1 || !digest(task.definitionDigest) ||
      !Array.isArray(task.requiredActions)) return false;
  const actions = task.requiredActions;
  if (task.id === "CHECKOUT") {
    return task.input === "CHANGE" && task.output === "SOURCE_SNAPSHOT" && task.execution === "FETCH" &&
      task.network === "SOURCE_CONNECTION" && task.timeoutSeconds === 120 &&
      Array.isArray(task.modes) && task.modes.length === 2 && task.modes[0] === "HEAD" && task.modes[1] === "MERGE_CANDIDATE" &&
      actions.length === 1 && actions[0] === "devops.pipeline.activate" && Object.keys(task).length === 11;
  }
  if (task.network !== "NONE" || "modes" in task || "timeoutSeconds" in task) return false;
  if (task.id === "GO_TEST" || task.id === "GO_VET" || task.id === "SOURCE_FILE_SIZE") {
    if (task.input !== "SOURCE_SNAPSHOT" || actions.length !== 1 || actions[0] !== "devops.pipeline.activate" ||
        !digest(task.toolchainDigest) || !matchesSourceLimits(task.limits)) return false;
    if (task.id !== "SOURCE_FILE_SIZE") return task.execution === "FIXED_PIPELINE" &&
      task.output === (task.id === "GO_TEST" ? "TEST_RESULT" : "VET_RESULT") && Object.keys(task).length === 11;
    const spec = task.script;
    return task.execution === "REVIEWED_SCRIPT" && task.output === "FILE_SIZE_RESULT" && Object.keys(task).length === 12 &&
      spec?.interpreter === "/bin/sh" && spec.availability === "PREVIEW_ONLY" && digest(spec.scriptDigest) &&
      Array.isArray(spec.fileSets) && spec.fileSets.length === 2 && spec.fileSets[0] === "ALL" && spec.fileSets[1] === "GO" &&
      spec.minKiB === 1 && spec.maxKiB === 524288 && Object.keys(spec).length === 6;
  }
  return task.input === "RELEASE_PLAN" && task.execution === "READ_ONLY" && task.output === "REQUIREMENT_BLOCKERS" &&
    actions.length === 2 && actions[0] === "devops.project.read" && actions[1] === "devops.requirement.read" &&
    Object.keys(task).length === 9;
}

// Compare the pinned digests to the catalog the user actually opened.
export function matchesDefinition(task: CatalogTask, id: CatalogTask["id"], catalog: readonly CatalogTask[]) {
  const current = catalog.find(item => item.id === id);
  return !!current && registered(task, id) && task.version === current.version &&
    task.definitionDigest === current.definitionDigest && (task.id !== "SOURCE_FILE_SIZE" ||
      (current.id === task.id && task.script.scriptDigest === current.script.scriptDigest)) && (task.input !== "SOURCE_SNAPSHOT" ||
      (current.input === "SOURCE_SNAPSHOT" && task.toolchainDigest === current.toolchainDigest));
}

export async function taskCatalog(routes: DeliveryRoutes, tenant: string, project: string, credential: string, signal: AbortSignal) {
  if (!tenant || !credential || !pipelineID.test(project)) throw new Error("INVALID_PROJECT");
  const path = routes.devops + "projects/" + encodeURIComponent(project) + "/task-catalog";
  const { body, status } = await requestJSONResponse<Catalog>(path, {
    method: "GET", signal, headers: { Authorization: "Bearer " + credential }
  });
  if (status !== 200 || body?.scope?.tenantId !== tenant || body.projectId !== project ||
      !Array.isArray(body.items) || body.items.length !== taskIds.length ||
      (body.scriptTasks !== undefined && (!Array.isArray(body.scriptTasks) || body.scriptTasks.length > 1))) {
    throw new Error("INVALID_TASK_CATALOG");
  }
  const tasks = [...body.items, ...(body.scriptTasks ?? [])];
  if (!tasks.every((task, index) => registered(task, taskIds[index] ?? "SOURCE_FILE_SIZE"))) {
    throw new Error("INVALID_TASK_CATALOG");
  }
  const image = tasks.find(task => task.input === "SOURCE_SNAPSHOT")?.toolchainDigest;
  if (tasks.some(task => task.input === "SOURCE_SNAPSHOT" && task.toolchainDigest !== image)) throw new Error("INVALID_TASK_CATALOG");
  return tasks;
}
