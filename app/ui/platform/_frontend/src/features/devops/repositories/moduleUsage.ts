import { HttpProblem, requestJSONResponse } from "@/infrastructure/http/jsonRequest";
import { checkTarget, pipelineID, type ChangeEvidence, type DeliveryRoutes } from "./delivery";
import { deploymentImpact, isUTCInstant } from "./releaseImpact";
import { validInventory, type Inventory } from "./supplyChain";

export type Publication = {
  artifactId: string; pipelineId: string; runId: string; manifestDigest: string;
  mergeCommit: string; recordedAt: string; target?: ChangeEvidence["target"];
} & ({ inventoryStatus: "VERIFIED"; inventory: Inventory } | { inventoryStatus: "MISSING"; inventory?: never });
type Page = {
  scope: { tenantId: string }; projectId: string; observedAt: string; items: Publication[]; nextAfter?: string;
};
type Selection = { project: string; after?: string };
const artifact = /^artifact-[0-9a-f]{64}$/;

function validRow(row: Publication) {
  if (!row || typeof row.pipelineId !== "string" || !pipelineID.test(row.pipelineId) ||
      typeof row.artifactId !== "string" || typeof row.runId !== "string" || typeof row.manifestDigest !== "string" ||
      typeof row.mergeCommit !== "string" || !artifact.test(row.artifactId) ||
      !/^pipeline-run-[a-f0-9]{48}$/.test(row.runId) || !/^sha256:[a-f0-9]{64}$/.test(row.manifestDigest) ||
      !/^[a-f0-9]{40}$/.test(row.mergeCommit) || !isUTCInstant(row.recordedAt)) return false;
  checkTarget(row.target);
  if (row.inventoryStatus !== "VERIFIED") return row.inventoryStatus === "MISSING" && row.inventory === undefined;
  return validInventory(row.inventory);
}

async function page(routes: DeliveryRoutes, tenant: string, credential: string, { project, after }: Selection, signal: AbortSignal) {
  if (!tenant || !pipelineID.test(project) || after !== undefined && !artifact.test(after)) throw new Error("INVALID_SCOPE");
  const url = routes.devops + "projects/" + project + "/go-module-usage" + (after ? "?after=" + after : "");
  const { body, status } = await requestJSONResponse<Page>(url,
    { method: "GET", signal, redirect: "error", headers: { Authorization: "Bearer " + credential } });
  if (status !== 200 || body?.scope?.tenantId !== tenant || body.projectId !== project || !isUTCInstant(body.observedAt) ||
      !Array.isArray(body.items) || body.items.length > 8 || !body.items.every(validRow) ||
      new Set(body.items.map(row => row.runId)).size !== body.items.length ||
      new Set(body.items.map(row => row.artifactId)).size !== body.items.length ||
      body.items.some(row => row.artifactId === after) ||
      body.nextAfter !== undefined && (body.items.length !== 8 || body.nextAfter !== body.items.at(-1)?.artifactId)) {
    throw new Error("INVALID_MODULE_USAGE");
  }
  return body;
}

type Target = NonNullable<Publication["target"]>;
type Observation = { status: "matched" | "different" | "unknown"; at: string; generation: number; digest?: string } |
  { status: "unchecked" | "unbound" | "denied" | "unavailable" };
type Probe = Awaited<ReturnType<typeof deploymentImpact>> | "denied" | "unavailable";
const key = (t: Target) => t.applicationId + "/" + t.deploymentId;

function observe(row: Publication, probes: Map<string, Probe>): Observation {
  if (!row.target) return { status: "unbound" };
  const result = probes.get(key(row.target));
  if (!result || typeof result === "string") return { status: result ?? "unchecked" };
  const { target, canCompareArtifact } = result;
  const component = target.components.find(c => c.name === row.target?.component);
  const digest = canCompareArtifact && target.runtimeVerified === true ? component?.artifactDigest : undefined;
  return { at: target.observedAt, generation: target.generation, digest,
    status: !digest ? "unknown" : digest === row.manifestDigest ? "matched" : "different" };
}

// One exact observation per deployment, including when revisions or components
// share it. Re-read both scopes after hosting I/O so a revoked grant cannot
// leave either previous totals or a partially updated comparison on screen.
export async function moduleUsage(routes: DeliveryRoutes, tenant: string, credential: string,
  selections: Selection[], verify: boolean, signal: AbortSignal) {
  const read = () => Promise.all(selections.map(selection => page(routes, tenant, credential, selection, signal)));
  let pages = await read();
  const probes = new Map<string, Probe>();
  if (verify) {
    const targets = new Map<string, Target>();
    for (const row of pages.flatMap(p => p.items)) if (row.target) targets.set(key(row.target), row.target);
    const queue = [...targets.values()];
    async function worker() {
      for (let target = queue.pop(); target; target = queue.pop()) {
        signal.throwIfAborted();
        try {
          probes.set(key(target), await deploymentImpact(routes, tenant, credential, target, signal));
        } catch (error) {
          if (signal.aborted || error instanceof HttpProblem && error.status === 401) throw error;
          probes.set(key(target), error instanceof HttpProblem && [403, 404].includes(error.status) ? "denied" : "unavailable");
        }
      }
    }
    await Promise.all([worker(), worker(), worker()]);
    const current = await read();
    if (current.some((p, i) => JSON.stringify(p.items) !== JSON.stringify(pages[i]?.items) || p.nextAfter !== pages[i]?.nextAfter)) {
      throw new HttpProblem(409, "MODULE_SCOPE_CHANGED");
    }
    pages = current;
  }
  const inventoryByDigest = new Map<string, string>();
  return pages.map(p => ({ ...p, items: p.items.map(row => {
    if (row.inventory) {
      const inv = JSON.stringify(row.inventory);
      const previous = inventoryByDigest.get(row.manifestDigest);
      if (previous && inv !== previous) throw new Error("CONFLICTING_INVENTORY");
      inventoryByDigest.set(row.manifestDigest, inv);
    }
    return { ...row, observation: observe(row, probes) };
  }) }));
}
