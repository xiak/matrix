import { requestJSONResponse } from "@/infrastructure/http/jsonRequest";
import { validText } from "../domain/requirement";
import { pipelineID, type DeliveryRoutes } from "./delivery";
import { isUTCInstant } from "./releaseImpact";

export type PlanLimits = { maxRequirements: number; maxWindowMinutes: number };
export type PlanPolicy = {
  scope: { tenantId: string }; projectId: string; version: number; digest: string;
  source: "PLATFORM" | "PROJECT"; limits: PlanLimits; platformLimits: PlanLimits;
  activatedAt?: string; reason?: string; restoredFrom?: number;
};

export function sameLimits(a: PlanLimits, b: PlanLimits) {
  return a.maxRequirements === b.maxRequirements && a.maxWindowMinutes === b.maxWindowMinutes;
}

const version = (n: number) => Number.isSafeInteger(n) && n >= 0;
const positive = (n: number, max: number) => Number.isSafeInteger(n) && n > 0 && n <= max;
export function validLimits(limits: PlanLimits) {
  return limits && positive(limits.maxRequirements, 20) && positive(limits.maxWindowMinutes, 1440);
}
function reject(): never { throw new Error("INVALID_PLAN_POLICY"); }

export function planPolicyClient(routes: DeliveryRoutes, tenant: string, project: string, credential: string) {
  const path = routes.devops + "projects/" + project + "/plan-policy";
  const headers = { Authorization: "Bearer " + credential };
  function validate({ body, status }: { body: PlanPolicy; status: number }, requested?: number) {
    if (status !== 200 || body?.scope?.tenantId !== tenant || body.projectId !== project ||
        !version(body.version) || (requested !== undefined && body.version !== requested) ||
        typeof body.digest !== "string" || !/^sha256:[a-f0-9]{64}$/.test(body.digest) ||
        body.platformLimits?.maxRequirements !== 20 || body.platformLimits.maxWindowMinutes !== 1440 ||
        !validLimits(body.limits)) reject();
    if (body.version === 0) {
      if (body.source !== "PLATFORM" || !sameLimits(body.limits, body.platformLimits) ||
          body.activatedAt !== undefined || body.reason !== undefined || body.restoredFrom !== undefined) reject();
    } else if (body.source !== "PROJECT" || !isUTCInstant(body.activatedAt ?? "") ||
        !validText("reason", body.reason ?? "") || (body.restoredFrom !== undefined &&
        (!version(body.restoredFrom) || body.restoredFrom >= body.version - 1))) reject();
    return body;
  }
  return {
    async read(signal: AbortSignal, revision?: number) {
      if (!tenant || !credential || !pipelineID.test(project) || (revision !== undefined && !version(revision))) reject();
      const target = revision === undefined ? path : path + "?version=" + revision;
      return validate(await requestJSONResponse<PlanPolicy>(target, { signal, method: "GET", headers }), revision);
    },
    async save(current: PlanPolicy, limits: PlanLimits, restoreVersion: number | undefined,
      reason: string, key: string, signal: AbortSignal) {
      if (!tenant || !credential || !pipelineID.test(project) || !key || !validText("reason", reason) ||
          !validLimits(limits) || sameLimits(current.limits, limits) ||
          (restoreVersion !== undefined && (!version(restoreVersion) || restoreVersion >= current.version))) reject();
      const command = {
        expectedVersion: current.version, expectedDigest: current.digest, reason,
        ...(restoreVersion === undefined ? { action: "ACTIVATE", limits } : { action: "RESTORE", restoreVersion })
      };
      const saved = validate(await requestJSONResponse<PlanPolicy>(path, {
        signal, method: "POST", headers: { ...headers, "Content-Type": "application/json", "Idempotency-Key": key },
        body: JSON.stringify(command)
      }), current.version + 1);
      if (!sameLimits(saved.limits, limits) || saved.reason !== reason || saved.restoredFrom !== restoreVersion) reject();
      return saved;
    }
  };
}
