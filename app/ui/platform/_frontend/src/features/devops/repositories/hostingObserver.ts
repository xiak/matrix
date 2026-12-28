import { HttpProblem, requestJSONResponse } from "@/infrastructure/http/jsonRequest";
import { pipelineID, type DeliveryRoutes } from "./delivery";
import { deploymentPhases, isUTCInstant } from "./releaseImpact";

type Template = { id: "paas.deployment-delivery-observer"; version: 1 | 2; contentDigest: string };
type Observation = {
  generation: number; resourceVersion: number; observedGeneration: number;
  phase: typeof deploymentPhases[number]; revisionId: string; observedRevisionId?: string;
  checkedAt: string; decisionId: string;
};
export type HostingGrant = {
  deploymentId: string; generation: number; resourceVersion: number;
  installationId: string; sourcePrincipalId: "service-devops"; template: Template;
  status: "UNBOUND" | "ACTIVE" | "EXPIRED" | "INCOMPLETE" | "REVOKED";
  projectId?: string; bindingId?: string; expiresAt?: string; observation?: Observation;
};

export type HostingOperation = { grant: HostingGrant } & (
  | { action: "BIND"; expiresAt: string; key: string }
  | { action: "REVOKE"; key: string }
  | { action: "CHECK" }
);

const id = (s: unknown) => typeof s === "string" && pipelineID.test(s);
const positive = (n: number) => Number.isSafeInteger(n) && n > 0;
const seconds = (s?: string) => !!s && s.length === 20 && isUTCInstant(s);
const changed = () => new HttpProblem(409, "HOSTING_GRANT_CHANGED");

export function validExpiry(value: string, now: number) {
  const delay = Date.parse(value) - now;
  return seconds(value) && delay > 0 && delay <= 86400000;
}

function validate(g: HostingGrant, deployment: string, checking: boolean) {
  const assigned = g.status === "ACTIVE" || g.status === "EXPIRED";
  const o = g.observation;
  if (g.deploymentId !== deployment || !positive(g.generation) || !positive(g.resourceVersion) ||
      !id(g.installationId) || g.sourcePrincipalId !== "service-devops" ||
      g.template?.id !== "paas.deployment-delivery-observer" || ![1, 2].includes(g.template.version) ||
      typeof g.template.contentDigest !== "string" || !/^sha256:[0-9a-f]{64}$/.test(g.template.contentDigest) ||
      !["UNBOUND", "ACTIVE", "EXPIRED", "INCOMPLETE", "REVOKED"].includes(g.status) ||
      (g.status === "UNBOUND" ? g.bindingId !== undefined : typeof g.bindingId !== "string" || !/^wrb-[0-9a-f]{64}$/.test(g.bindingId)) ||
      (assigned ? !id(g.projectId) || !seconds(g.expiresAt) : g.projectId !== undefined || g.expiresAt !== undefined) ||
      (checking ? g.status !== "ACTIVE" || !o || o.generation !== g.generation || o.resourceVersion !== g.resourceVersion ||
        !Number.isSafeInteger(o.observedGeneration) || o.observedGeneration < 0 || !deploymentPhases.includes(o.phase) ||
        !id(o.revisionId) || (o.observedRevisionId !== undefined && !id(o.observedRevisionId)) ||
        !isUTCInstant(o.checkedAt) || !id(o.decisionId) : o !== undefined)) {
    throw new Error("INVALID_HOSTING_GRANT");
  }
}

function command(op: HostingOperation, projectId: string, salesClosed: boolean) {
  const { grant, action } = op;
  if (action === "BIND") {
    if (salesClosed || grant.status !== "UNBOUND" || !validExpiry(op.expiresAt, Date.now())) throw changed();
    const { id, version, contentDigest } = grant.template;
    return { action, template: { id, version, contentDigest }, projectId, expiresAt: op.expiresAt,
      generation: grant.generation, resourceVersion: grant.resourceVersion };
  }
  if (!grant.bindingId || (grant.status !== "INCOMPLETE" && grant.projectId !== projectId)) throw changed();
  if (action === "CHECK") {
    if (grant.status !== "ACTIVE" || !grant.expiresAt || Date.parse(grant.expiresAt) <= Date.now()) throw changed();
    return { action, bindingId: grant.bindingId, projectId };
  }
  if (!["ACTIVE", "EXPIRED", "INCOMPLETE"].includes(grant.status)) throw changed();
  return { action, bindingId: grant.bindingId };
}

// Hosting owns the live version. Never use the pipeline's registration snapshot for a new grant.
export async function hostingObserver(routes: DeliveryRoutes, credential: string, project: string, deployment: string,
  salesClosed: boolean, signal: AbortSignal, op?: HostingOperation): Promise<HostingGrant> {
  if (!id(project) || !id(deployment) || !credential) throw changed();
  const path = routes.hosting + "deployments/" + deployment + "/delivery-observer";
  const headers = { Authorization: "Bearer " + credential };
  const request = async (write?: HostingOperation) => {
    const { status, body } = await requestJSONResponse<HostingGrant>(path, write ? {
      method: "POST", signal, body: JSON.stringify(command(write, project, salesClosed)),
      headers: { ...headers, "Content-Type": "application/json", ...(write.action === "CHECK" ? {} : { "Idempotency-Key": write.key }) }
    } : { method: "GET", signal, headers });
    signal.throwIfAborted();
    if (status !== 200) throw new Error("INVALID_HOSTING_RESPONSE");
    validate(body, deployment, write?.action === "CHECK");
    if (op && body.installationId !== op.grant.installationId) throw changed();
    return body;
  };
  if (!op) return request();
  if (op.grant.deploymentId !== deployment) throw changed();
  const result = await request(op);
  if (op.action === "REVOKE") {
    if (result.status !== "REVOKED" || result.bindingId !== op.grant.bindingId) throw changed();
    const current = await request();
    if (current.status !== "UNBOUND") throw changed();
    return current;
  }
  const matches = (value: HostingGrant) => value.status === "ACTIVE" && value.projectId === project &&
    value.template.version === op.grant.template.version && value.template.contentDigest === op.grant.template.contentDigest &&
    value.expiresAt === (op.action === "BIND" ? op.expiresAt : op.grant.expiresAt);
  if (!matches(result)) throw changed();
  if (op.action === "CHECK") {
    if (result.bindingId !== op.grant.bindingId) throw changed();
    return result;
  }
  const current = await request();
  if (!matches(current) || current.bindingId !== result.bindingId) throw changed();
  return current;
}
