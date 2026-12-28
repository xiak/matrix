import { requestJSONResponse } from "@/infrastructure/http/jsonRequest";
import {
  decisions, outcome, planTime, risks, validRequirementId, validText, type Decision, type RequirementState
} from "../domain/requirement";
import { commit, pipelineID, states, validReference, type ChangeReference, type DeliveryRoutes, type ProjectChange } from "./delivery";
import { isUTCInstant } from "./releaseImpact";

export type RequirementSummary = {
  id: string; title: string; release: string; plannedAt: string; state: RequirementState; version: number; updatedAt: string;
};
export type RequirementContent = Pick<RequirementSummary, "title" | "release" | "plannedAt"> & {
  design: string; criteria: string; risk: typeof risks[number]; changes: ChangeReference[];
};
type ProjectScope = { scope: { tenantId: string }; projectId: string };
export type Requirement = ProjectScope & RequirementSummary & RequirementContent & {
  owner: string; actor: string; action: Decision | "SAVE"; reason?: string; actors?: { id: string; username: string }[];
};
export type RequirementPage = ProjectScope & { items: RequirementSummary[]; nextAfter?: string };
const integrationStates = ["CHECKED", "MERGED", "CHECK_INCOMPLETE", "REPLAY", "CONFIG_CHANGED", "HEAD_CHANGED",
  "BASE_CHANGED", "NOT_MERGEABLE", "CLOSED", "REVIEW_REQUIRED", "UNVERIFIED", "MERGE_UNCONFIRMED"] as const;
type IntegrationItem = ChangeReference & Pick<ProjectChange, "repositoryBindingId" | "changeNumber" | "headCommit" | "checkState"> & {
  baseCommit: string; status: typeof integrationStates[number];
  currentHead?: string; currentBase?: string; mergeable?: boolean; mergeCommit?: string;
};
export type IntegrationReview = ProjectScope & {
  requirementId: string; version: number; observedAt: string;
  status: "BLOCKED" | "CHECKED" | "PARTIAL" | "MERGED"; items: IntegrationItem[];
};
export type RequirementCommand = { expectedVersion: number } & (
  | ({ action: "SAVE" } & RequirementContent)
  | { action: Decision; reason: string }
);
const cursor = /^[a-z0-9][a-z0-9-]{0,47}\.[a-f0-9]{64}$/;
const positive = (n: number) => Number.isSafeInteger(n) && n > 0;
const principal = (id: string) => typeof id === "string" && pipelineID.test(id);
function reject(): never { throw new Error("INVALID_PROJECT_REQUIREMENT"); }

function checkSummary(row: RequirementSummary) {
  if (!row || !validRequirementId(row.id) || !positive(row.version) ||
      typeof row.state !== "string" || !Object.hasOwn(decisions, row.state) ||
      !validText("title", row.title) || !validText("release", row.release) ||
      typeof row.plannedAt !== "string" || planTime(row.plannedAt.slice(0, -1)) !== row.plannedAt ||
      typeof row.updatedAt !== "string" || planTime(row.updatedAt.slice(0, -1)) !== row.updatedAt) reject();
}
function checkContent(value: RequirementContent) {
  if (!validText("design", value.design) || !validText("criteria", value.criteria) || !risks.includes(value.risk) ||
      !Array.isArray(value.changes) || value.changes.length > 8 ||
      value.changes.some((ref) => !validReference(ref) || Object.keys(ref).length !== 3) ||
      new Set(value.changes.map((ref) => ref.pipelineId)).size !== value.changes.length) reject();
}

const remoteCommit = (s: unknown) => typeof s === "string" && /^[a-f0-9]{40}$/.test(s);
function checkIntegrationItem(row: IntegrationItem, ref: ChangeReference) {
  if (!row || row.pipelineId !== ref.pipelineId || row.runId !== ref.runId || row.inputDigest !== ref.inputDigest ||
      typeof row.repositoryBindingId !== "string" || !pipelineID.test(row.repositoryBindingId) || !positive(row.changeNumber) ||
      typeof row.headCommit !== "string" || !commit.test(row.headCommit) ||
      typeof row.baseCommit !== "string" || !commit.test(row.baseCommit) ||
      !states.includes(row.checkState) || !integrationStates.includes(row.status)) reject();
  const live = row.currentHead !== undefined || row.currentBase !== undefined;
  if ((live && (!remoteCommit(row.currentHead) || !remoteCommit(row.currentBase))) ||
      (row.mergeable !== undefined && (!live || typeof row.mergeable !== "boolean"))) reject();
  if (row.status === "MERGED") {
    if (row.checkState !== "SUCCEEDED" || !remoteCommit(row.mergeCommit) || live) reject();
  } else if (row.mergeCommit !== undefined) reject();
  // A signed push can invalidate a check even after the branch returns to its old commit.
  if (row.status === "CHECKED" && (row.checkState !== "SUCCEEDED" || row.currentHead !== row.headCommit ||
      row.currentBase !== row.baseCommit || row.mergeable !== true)) reject();
}

export function requirementsClient(tenant: string, project: string, credential: string, routes: DeliveryRoutes) {
  const root = routes.devops + "projects/" + project + "/requirements";
  const headers = { Authorization: "Bearer " + credential };
  function checkProject() {
    if (!tenant || !credential || typeof project !== "string" || !pipelineID.test(project)) reject();
  }
  function scoped(value: ProjectScope) {
    return value?.scope?.tenantId === tenant && value.projectId === project;
  }
  function detail(item: Requirement, id: string, version?: number) {
    if (!scoped(item) || item.id !== id || (version !== undefined && version !== item.version)) reject();
    checkSummary(item);
    checkContent(item);
    if (!principal(item.owner) || !principal(item.actor) || typeof item.action !== "string" ||
        !Object.hasOwn(outcome, item.action) || outcome[item.action] !== item.state ||
        (item.action === "SAVE" ? item.reason !== undefined || item.owner !== item.actor :
          !validText("reason", item.reason ?? "") || (item.action !== "DEFER" && item.actor === item.owner)) ||
        (item.action === "ACCEPT" && !item.changes.length)) reject();
    if (item.actors !== undefined) {
      const allowed = new Set([item.owner, item.actor]);
      if (!Array.isArray(item.actors) || item.actors.length > allowed.size ||
          item.actors.some((actor) => !actor || !allowed.delete(actor.id) || typeof actor.username !== "string" ||
            !/^[a-z][a-z0-9._-]{2,63}$/.test(actor.username))) reject();
    }
    return item;
  }

  return {
    async list(after: string | undefined, linked: ChangeReference | undefined, signal: AbortSignal, release?: string) {
      checkProject();
      const params = new URLSearchParams();
      if (release !== undefined) {
        if (!validText("release", release)) reject();
        params.set("release", release);
      }
      if (after !== undefined) {
        if (!cursor.test(after)) reject();
        params.set("after", after);
      }
      if (linked) {
        if (!validReference(linked)) reject();
        params.set("pipelineId", linked.pipelineId);
        params.set("runId", linked.runId);
      }
      const { body, status } = await requestJSONResponse<RequirementPage>(root + (params.size ? "?" + params : ""),
        { method: "GET", headers, signal });
      if (status !== 200 || !scoped(body) || !Array.isArray(body.items) || body.items.length > 20 ||
          (body.nextAfter !== undefined && (typeof body.nextAfter !== "string" || !cursor.test(body.nextAfter) ||
            body.nextAfter === after || !body.items.length))) reject();
      let last = "";
      for (const item of body.items) {
        checkSummary(item);
        if (item.id <= last || (release !== undefined && item.release !== release)) reject();
        last = item.id;
      }
      return body;
    },
    async get(id: string, version: number | undefined, signal: AbortSignal) {
      checkProject();
      if (!validRequirementId(id) || (version !== undefined && !positive(version))) reject();
      const { body, status } = await requestJSONResponse<Requirement>(
        root + "/" + id + (version === undefined ? "" : "?version=" + version), { method: "GET", headers, signal });
      if (status !== 200) reject();
      return detail(body, id, version);
    },
    async integration(item: Requirement, signal: AbortSignal) {
      checkProject();
      detail(item, item.id);
      if (!item.changes.length) reject();
      const { body, status } = await requestJSONResponse<IntegrationReview>(
        root + "/" + item.id + "/integration?version=" + item.version, { method: "GET", headers, signal });
      if (status !== 200 || !scoped(body) || body.requirementId !== item.id || body.version !== item.version ||
          !isUTCInstant(body.observedAt) || !Array.isArray(body.items) || body.items.length !== item.changes.length) reject();
      item.changes.forEach((ref, i) => checkIntegrationItem(body.items[i]!, ref));
      const merged = body.items.filter((row) => row.status === "MERGED").length;
      const expected = merged === body.items.length ? "MERGED" : merged ? "PARTIAL" :
        item.state === "REVIEWED" && body.items.every((row) => row.status === "CHECKED") ? "CHECKED" : "BLOCKED";
      if (body.status !== expected) reject();
      return body;
    },
    async submit(id: string, command: RequirementCommand, key: string, signal: AbortSignal) {
      checkProject();
      if (!validRequirementId(id) || !key || !Number.isSafeInteger(command.expectedVersion) || command.expectedVersion < 0) reject();
      if (command.action === "SAVE") {
        checkContent(command);
        if (!validText("title", command.title) || !validText("release", command.release) ||
            planTime(command.plannedAt.slice(0, -1)) !== command.plannedAt) reject();
      } else if (!positive(command.expectedVersion) || !validText("reason", command.reason)) reject();
      const { status, body } = await requestJSONResponse<Requirement>(root + "/" + id, {
        method: "POST", signal, headers: { ...headers, "Content-Type": "application/json", "Idempotency-Key": key },
        body: JSON.stringify(command)
      });
      if (status !== 200 || body.action !== command.action) reject();
      const item = detail(body, id, command.expectedVersion + 1);
      if (command.action === "SAVE" ? item.changes.length !== command.changes.length ||
          command.changes.some((ref) => !item.changes.some((c) => c.pipelineId === ref.pipelineId &&
            c.runId === ref.runId && c.inputDigest === ref.inputDigest)) : item.reason !== command.reason) reject();
      return item;
    }
  };
}
