import { HttpProblem, requestJSONResponse } from "@/infrastructure/http/jsonRequest";
import { pipelineID, type DeliveryRoutes, type Timeline } from "./delivery";
import { validExpiry } from "./hostingObserver";
import { isUTCInstant } from "./releaseImpact";

export type Purpose = "release" | "rollback";
type Version = { generation: number; resourceVersion: number; revisionId: string };
type Source = { sourceGeneration: number; sourceRevisionId: string };
export type PermitScope = Version & {
  projectId: string; pipelineId: string; applicationId: string; component: string;
  repository: string; registryPin: string; expiresAt: string;
} & Partial<Source>;
export type Permit = Version & {
  purpose: Uppercase<Purpose>; deploymentId: string; installationId: string; sourcePrincipalId: "service-devops";
  template: { id: string; version: 1; contentDigest: string };
  status: "UNBOUND" | "ACTIVE" | "EXPIRED" | "INCOMPLETE" | "STALE" | "REVOKED";
  bindingId?: string; scope?: PermitScope;
};
export type PermitCommand = { action: "BIND"; template: Permit["template"]; scope: PermitScope } |
  { action: "REVOKE"; bindingId: string };

const changed = () => new HttpProblem(409, "HOSTING_PERMISSION_CHANGED");
const positive = (n: number) => Number.isSafeInteger(n) && n > 0;
const valid = (s: string, pattern = pipelineID) => typeof s === "string" && pattern.test(s);
const digest = /^sha256:[0-9a-f]{64}$/;
const versioned = (v: Version) => positive(v.generation) && positive(v.resourceVersion) && valid(v.revisionId);

export function sameVersion(a: Version, b: Version) {
  return a.generation === b.generation && a.resourceVersion === b.resourceVersion && a.revisionId === b.revisionId;
}

export function validScope(s: PermitScope, purpose: Purpose) {
  if (!s || !versioned(s) || ![s.projectId, s.pipelineId, s.applicationId, s.component].every(id => valid(id)) ||
      !valid(s.registryPin, digest) || !valid(s.repository, /^team\/[a-z0-9]+([._-][a-z0-9]+)*$/) || s.repository.length > 128 ||
      !isUTCInstant(s.expiresAt) || s.expiresAt.length !== 20) return false;
  if (purpose === "release") return Object.keys(s).length === 10;
  return Object.keys(s).length === 12 && positive(s.sourceGeneration ?? 0) &&
    s.sourceGeneration === s.generation - 1 && valid(s.sourceRevisionId ?? "") && s.sourceRevisionId !== s.revisionId;
}

function validate(p: Permit, purpose: Purpose, deployment: string) {
  const scoped = ["ACTIVE", "EXPIRED", "STALE"].includes(p.status);
  if (p.purpose !== purpose.toUpperCase() || p.deploymentId !== deployment || !versioned(p) ||
      !valid(p.installationId) || p.sourcePrincipalId !== "service-devops" ||
      p.template?.id !== "paas.deployment-delivery-" + purpose || p.template.version !== 1 ||
      !valid(p.template.contentDigest, digest) || Object.keys(p.template).length !== 3 ||
      !["UNBOUND", "ACTIVE", "EXPIRED", "STALE", "REVOKED", "INCOMPLETE"].includes(p.status) ||
      (p.status === "UNBOUND" ? p.bindingId !== undefined : !valid(p.bindingId ?? "", /^wrb-[a-f0-9]{64}$/)) ||
      (scoped ? !p.scope || !validScope(p.scope, purpose) : p.scope !== undefined) ||
      Object.keys(p).length !== (scoped ? 11 : p.status === "UNBOUND" ? 9 : 10)) {
    throw new Error("INVALID_HOSTING_PERMISSION");
  }
}

// Only the terminal deployment receipt for this exact hosted revision proves the rollback source.
function rollbackSource(timeline: Timeline, current: Version) {
  let source: Source | undefined;
  for (const { phase, handoff, artifact } of timeline.deliveries) {
    if ((phase !== "DEPLOYED" && phase !== "DEPLOY_FAILED") || !handoff ||
        handoff.generation !== current.generation || handoff.observedResourceVersion !== current.resourceVersion ||
        handoff.applicationRevisionId !== current.revisionId) continue;
    const pin = artifact?.input.destination.registryPin;
    if (pin && pin !== timeline.enrollment?.destination.registryPin) return;
    if (source && (source.sourceGeneration !== handoff.sourceGeneration ||
        source.sourceRevisionId !== handoff.previousRevisionId)) return;
    source = { sourceGeneration: handoff.sourceGeneration, sourceRevisionId: handoff.previousRevisionId };
  }
  return source;
}

export function proposedScope(timeline: Timeline, grant: Permit, expiresAt: string): PermitScope | undefined {
  const { target, destination } = timeline.enrollment ?? {};
  if (!target || target.deploymentId !== grant.deploymentId || !destination?.registryPin) return;
  const source = grant.purpose === "ROLLBACK" ? rollbackSource(timeline, grant) : undefined;
  if (grant.purpose === "ROLLBACK" && !source) return;
  return {
    projectId: timeline.projectId, pipelineId: timeline.pipelineId, applicationId: target.applicationId,
    component: target.component, repository: destination.repository, registryPin: destination.registryPin,
    generation: grant.generation, resourceVersion: grant.resourceVersion, revisionId: grant.revisionId, expiresAt, ...source
  };
}

export function samePath(timeline: Timeline, scope: PermitScope) {
  return scope.projectId === timeline.projectId && scope.pipelineId === timeline.pipelineId;
}

export function canRevoke(timeline: Timeline, grant: Permit) {
  return grant.status === "INCOMPLETE" || !!grant.scope && samePath(timeline, grant.scope);
}

export function sameScope(actual: PermitScope | undefined, expected: PermitScope) {
  return !!actual && Object.keys(actual).length === Object.keys(expected).length &&
    (Object.keys(expected) as (keyof PermitScope)[]).every(key => actual[key] === expected[key]);
}

export function matchesPermit(timeline: Timeline, purpose: Purpose, grant: Permit, now: number):
  grant is Permit & { status: "ACTIVE"; bindingId: string; scope: PermitScope } {
  const { scope } = grant;
  return grant.status === "ACTIVE" && grant.purpose === purpose.toUpperCase() && !!grant.bindingId && !!scope &&
    validScope(scope, purpose) && Date.parse(scope.expiresAt) > now && sameVersion(grant, scope) &&
    sameScope(proposedScope(timeline, grant, scope.expiresAt), scope);
}

export async function hostingPermission(routes: DeliveryRoutes, credential: string, timeline: Timeline,
  purpose: Purpose, signal: AbortSignal, write?: { grant: Permit; command: PermitCommand; key: string; salesClosed: boolean }) {
  const deployment = timeline.enrollment?.target?.deploymentId;
  if (!credential || !deployment || !valid(deployment)) throw changed();
  const path = routes.hosting + "deployments/" + deployment + "/delivery-" + purpose;
  const headers = { Authorization: "Bearer " + credential };
  const request = async (post = false) => {
    signal.throwIfAborted();
    const { body, status } = await requestJSONResponse<Permit>(path, post && write ? {
      method: "POST", signal, body: JSON.stringify(write.command),
      headers: { ...headers, "Content-Type": "application/json", "Idempotency-Key": write.key }
    } : { method: "GET", signal, headers });
    signal.throwIfAborted();
    if (status !== 200) throw new Error("INVALID_HOSTING_RESPONSE");
    validate(body, purpose, deployment);
    if (write && body.installationId !== write.grant.installationId) throw changed();
    return body;
  };
  if (!write) return request();
  const { grant, command } = write;
  validate(grant, purpose, deployment);
  if (command.action === "BIND") {
    const { scope, template } = command;
    if (write.salesClosed || grant.status !== "UNBOUND" || template.id !== grant.template.id ||
        template.version !== grant.template.version || template.contentDigest !== grant.template.contentDigest ||
        !validScope(scope, purpose) || !validExpiry(scope.expiresAt, Date.now()) ||
        !sameScope(proposedScope(timeline, grant, scope.expiresAt), scope)) throw changed();
  } else if (!canRevoke(timeline, grant) || command.bindingId !== grant.bindingId) throw changed();

  const receipt = await request(true);
  if (command.action === "REVOKE") {
    if (receipt.status !== "REVOKED" || receipt.bindingId !== command.bindingId) throw changed();
    const current = await request();
    if (current.status !== "UNBOUND") throw changed();
    return current;
  }
  const matches = (p: Permit) => p.status === "ACTIVE" && sameVersion(p, command.scope) &&
    p.template.contentDigest === command.template.contentDigest && sameScope(p.scope, command.scope);
  if (!matches(receipt)) throw changed();
  const current = await request();
  if (!matches(current) || current.bindingId !== receipt.bindingId) throw changed();
  return current;
}
