import { HttpProblem, requestJSONResponse } from "@/infrastructure/http/jsonRequest";
import { pipelineID, sameHandoff, type DeliveryRoutes } from "./delivery";
import { releaseFlow, type Candidate, type ReleaseFlow } from "./releaseFlow";

export const deploymentPhases = ["PENDING", "PLACING", "APPLYING", "READY", "DEGRADED", "FAILED", "STOPPING", "STOPPED"] as const;

type DeploymentImpact = {
  tenantId: string; applicationId: string; deploymentId: string; resourceVersion: number; generation: number;
  revisionId: string; placementPolicyId: string; phase: typeof deploymentPhases[number]; desiredState: "RUNNING" | "STOPPED";
  health: "HEALTHY" | "UNHEALTHY" | "UNKNOWN"; observedAt: string; observedGeneration: number; observedRevisionId?: string;
  runtimeVerified?: boolean;
  watch?: unknown;
  components: { name: string; replicas: number; artifactDigest: string; configurationRevisionIds: string[] }[];
  digest: string;
};

const id = (s: unknown) => typeof s === "string" && pipelineID.test(s);
const digest = (s: unknown) => typeof s === "string" && /^sha256:[a-f0-9]{64}$/.test(s);
const positive = (n: number) => Number.isSafeInteger(n) && n > 0;
export function isUTCInstant(value: string) {
  return typeof value === "string" && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/.test(value) &&
    Number.isFinite(Date.parse(value)) && new Date(value).toISOString().slice(0, 19) === value.slice(0, 19);
}

type DeploymentReference = { applicationId: string; deploymentId: string; component: string };

function validate(d: DeploymentImpact, tenant: string, candidate: DeploymentReference) {
  if (d.tenantId !== tenant || d.applicationId !== candidate.applicationId || d.deploymentId !== candidate.deploymentId ||
      !positive(d.resourceVersion) || !positive(d.generation) || !id(d.revisionId) || !id(d.placementPolicyId) ||
      !deploymentPhases.includes(d.phase) || !["RUNNING", "STOPPED"].includes(d.desiredState) ||
      !["HEALTHY", "UNHEALTHY", "UNKNOWN"].includes(d.health) || !isUTCInstant(d.observedAt) ||
      (d.runtimeVerified !== undefined && typeof d.runtimeVerified !== "boolean") ||
      !Number.isSafeInteger(d.observedGeneration) || d.observedGeneration < 0 ||
      (d.observedRevisionId !== undefined && !id(d.observedRevisionId)) || !digest(d.digest) ||
      !Array.isArray(d.components) || !d.components.length || new Set(d.components.map(c => c.name)).size !== d.components.length ||
      d.components.some(c => !id(c.name) || !positive(c.replicas) || !digest(c.artifactDigest) ||
        !Array.isArray(c.configurationRevisionIds) || !c.configurationRevisionIds.every(id))) {
    throw new Error("INVALID_DEPLOYMENT_IMPACT");
  }
}

const fields = ["pipelineId", "repository", "runId", "attempt", "mergeCommit", "manifestDigest",
  "applicationId", "deploymentId", "component", "generation", "resourceVersion", "phase"] as const;

// Before a batch is frozen its sources can change without a graph version bump.
function sameBatch(previous: ReleaseFlow, current: ReleaseFlow) {
  return current.version === previous.version && current.digest === previous.digest && current.state === previous.state &&
    current.candidates.length === previous.candidates.length && previous.candidates.every(row => {
      const next = current.candidates.find(c => c.pipelineId === row.pipelineId);
      return next && fields.every(key => next[key] === row[key]) && sameHandoff(row.handoff, next.handoff);
    });
}

function compare(c: Candidate, d: DeploymentImpact, artifact?: string) {
  const h = c.handoff;
  if (c.phase === "DEPLOYING" || c.phase === "ROLLING_BACK" || c.phase.endsWith("_FAILED")) return "unverified";
  if (c.phase === "DEPLOYED" || c.phase === "ROLLED_BACK") {
    if (!h) return "unverified";
    if (h.sourceGeneration !== c.generation || d.generation !== h.generation ||
        d.resourceVersion !== h.observedResourceVersion || d.revisionId !== h.applicationRevisionId || !artifact) return "different";
    if (c.phase === "ROLLED_BACK") return d.revisionId === h.previousRevisionId ? "rolledBack" : "different";
    return h.expectedResourceVersion === c.resourceVersion && artifact === c.manifestDigest ? "deployed" : "different";
  }
  return artifact && d.generation === c.generation && d.resourceVersion === c.resourceVersion ? "original" : "different";
}

export async function releaseImpact(routes: DeliveryRoutes, tenant: string, credential: string,
  flow: ReleaseFlow, pipeline: string, signal: AbortSignal, onFlowDenied: (status: number) => void) {
  const current = await releaseFlow(routes, flow.projectId, credential, signal).catch(error => {
    if (!signal.aborted && error instanceof HttpProblem && [403, 404].includes(error.status)) onFlowDenied(error.status);
    throw error;
  });
  signal.throwIfAborted();
  const c = current.candidates.find(row => row.pipelineId === pipeline);
  if (!tenant || !sameBatch(flow, current) || !c?.deploymentId || !c.applicationId || !c.component ||
      !c.generation || !c.resourceVersion) throw new HttpProblem(409, "RELEASE_TARGET_CHANGED");

  const result = await deploymentImpact(routes, tenant, credential,
    { applicationId: c.applicationId, deploymentId: c.deploymentId, component: c.component }, signal);
  return { ...result, comparison: compare(c, result.target, result.component?.artifactDigest) } as const;
}

export async function deploymentImpact(routes: DeliveryRoutes, tenant: string, credential: string,
  c: DeploymentReference, signal: AbortSignal) {
  if (!tenant || ![c.applicationId, c.deploymentId, c.component].every(id)) throw new Error("INVALID_DEPLOYMENT_TARGET");
  const { body, status } = await requestJSONResponse<DeploymentImpact>(
    routes.hosting + "deployments/" + c.deploymentId + "/release-impact",
    { method: "GET", signal, headers: { Authorization: "Bearer " + credential } }
  );
  if (status !== 200) throw new Error("INVALID_DEPLOYMENT_IMPACT");
  validate(body, tenant, c);
  const component = body.components.find(item => item.name === c.component);
  const observed = body.desiredState === "RUNNING" && body.observedGeneration === body.generation &&
    body.observedRevisionId === body.revisionId;
  // Older hosting releases supplied only probe health. An explicit negative observation takes precedence.
  const canCompareArtifact = observed && (body.phase === "READY" || body.phase === "DEGRADED") &&
    (body.runtimeVerified ?? (body.health !== "UNKNOWN"));
  const health = body.health === "HEALTHY" && (body.phase !== "READY" || !canCompareArtifact) ? "UNKNOWN" : body.health;
  return { target: body, component, health, canCompareArtifact } as const;
}
