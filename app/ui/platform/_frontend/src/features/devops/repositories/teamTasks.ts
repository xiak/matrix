import { requestJSONResponse } from "@/infrastructure/http/jsonRequest";
import { validText } from "../domain/requirement";
import { pipelineID, type DeliveryRoutes } from "./delivery";
import { isUTCInstant } from "./releaseImpact";

export type TeamPin = { id: string; version: number; definitionDigest: string };
type Version = TeamPin & { minimumPipelines: number; author: string; state: "PENDING" | "ACTIVE" | "REJECTED" | "REVOKED" };
type Decision = "APPROVE" | "REJECT" | "REVOKE";
export type TeamTask = {
  scope: { tenantId: string }; projectId: string; name: string; id: string; revision: number;
  latest: Version; active?: Version; action: "SUBMIT" | Decision; actor: string; reason: string; recordedAt: string;
};
export type TeamCommand = { expectedRevision: number; reason: string } & (
  { action: "SUBMIT"; id?: string; name?: string; minimumPipelines: number } |
  { action: Decision; id: string; definitionDigest: string }
);

const validId = (x: unknown) => typeof x === "string" && /^team-[0-9a-f]{32}$/.test(x);
const digest = (x: unknown) => typeof x === "string" && /^sha256:[0-9a-f]{64}$/.test(x);
const user = (x: unknown) => typeof x === "string" && pipelineID.test(x);
const printable = (s: string) => !/[\u2028\u2029\u202a-\u202e\u2066-\u2069]/u.test(s);
export const validName = (s: string) => validText("release", s) && printable(s);
export const validReason = (s: string) => validText("reason", s) && printable(s);
const positive = (n: number) => Number.isSafeInteger(n) && n > 0;
const minimum = (n: number) => positive(n) && n <= 8;
export const validPin = (p: TeamPin) => !!p && validId(p.id) && positive(p.version) && digest(p.definitionDigest);
function invalid(): never { throw new Error("INVALID_TEAM_TASK"); }

function validSnapshot(t: TeamTask, tenant: string, project: string) {
  if (!t || t.scope?.tenantId !== tenant || t.projectId !== project || !validId(t.id) ||
      !validName(t.name) || !validReason(t.reason) || !positive(t.revision) || !user(t.actor) || !isUTCInstant(t.recordedAt)) return false;
  const { latest, active } = t;
  const valid = (v: Version) => validPin(v) && v.id === t.id && v.version <= t.revision && minimum(v.minimumPipelines) && user(v.author);
  if (!valid(latest) || active !== undefined && (!valid(active) || active.state !== "ACTIVE" || active.version > latest.version ||
      active.version === latest.version && (latest.state !== "ACTIVE" || active.definitionDigest !== latest.definitionDigest ||
        active.minimumPipelines !== latest.minimumPipelines || active.author !== latest.author))) return false;
  switch (t.action) {
    case "SUBMIT": return latest.state === "PENDING" && latest.author === t.actor;
    case "APPROVE": return latest.state === "ACTIVE" && latest.author !== t.actor && active?.version === latest.version;
    case "REJECT": return latest.state === "REJECTED" && latest.author !== t.actor;
    case "REVOKE": return !active && ["PENDING", "REJECTED", "REVOKED"].includes(latest.state);
    default: return false;
  }
}

export function teamClient(routes: DeliveryRoutes, tenant: string, project: string, credential: string) {
  const path = routes.devops + "projects/" + encodeURIComponent(project) + "/team-tasks";
  const headers = { Authorization: "Bearer " + credential };
  const ready = () => !!tenant && !!credential && pipelineID.test(project);
  return {
    async list(signal: AbortSignal) {
      if (!ready()) invalid();
      type List = { scope: { tenantId: string }; projectId: string; items: TeamTask[] };
      const { status, body } = await requestJSONResponse<List>(path, { method: "GET", headers, signal });
      if (status !== 200 || body?.scope?.tenantId !== tenant || body.projectId !== project ||
          !Array.isArray(body.items) || body.items.length > 16 || !body.items.every((t, i) =>
            validSnapshot(t, tenant, project) && (!i || t.id > body.items[i - 1]!.id))) invalid();
      return body.items;
    },
    async history(current: TeamTask, revision: number, signal: AbortSignal) {
      if (!ready() || !validSnapshot(current, tenant, project) || !positive(revision) || revision >= current.revision) invalid();
      const { status, body } = await requestJSONResponse<TeamTask>(path + "?id=" + current.id + "&revision=" + revision,
        { method: "GET", headers, signal });
      if (status !== 200 || !validSnapshot(body, tenant, project) || body.id !== current.id ||
          body.name !== current.name || body.revision !== revision) invalid();
      return body;
    },
    async save(cmd: TeamCommand, current: TeamTask | undefined, key: string, signal: AbortSignal) {
      if (!ready() || !key || !validReason(cmd.reason) || current && !validSnapshot(current, tenant, project) ||
          cmd.expectedRevision !== (current?.revision ?? 0) || cmd.id !== current?.id) invalid();
      if (cmd.action === "SUBMIT") {
        if (!minimum(cmd.minimumPipelines) || current?.latest.state === "PENDING" ||
            (current ? cmd.name !== undefined : !cmd.name || !validName(cmd.name))) invalid();
      } else if (!current || !digest(cmd.definitionDigest) || (cmd.action === "REVOKE"
        ? current.active?.definitionDigest !== cmd.definitionDigest
        : current.latest.state !== "PENDING" || current.latest.definitionDigest !== cmd.definitionDigest)) invalid();
      const { status, body } = await requestJSONResponse<TeamTask>(path, {
        signal, method: "POST", headers: { ...headers, "Content-Type": "application/json", "Idempotency-Key": key },
        body: JSON.stringify(cmd)
      });
      if (status !== 200 || !validSnapshot(body, tenant, project) || body.action !== cmd.action || body.reason !== cmd.reason ||
          body.revision !== cmd.expectedRevision + 1 || current && (body.id !== current.id || body.name !== current.name)) invalid();
      if (cmd.action === "SUBMIT") {
        if (!current && body.name !== cmd.name || body.latest.version !== (current?.latest.version ?? 0) + 1 ||
            body.latest.minimumPipelines !== cmd.minimumPipelines) invalid();
      } else if (body.latest.definitionDigest !== current?.latest.definitionDigest) invalid();
      if (cmd.action !== "APPROVE" && cmd.action !== "REVOKE" && body.active?.definitionDigest !== current?.active?.definitionDigest) invalid();
      return body;
    }
  };
}
