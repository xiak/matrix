import { HttpProblem, requestJSONResponse } from "@/infrastructure/http/jsonRequest";
import { activationIssue, type Graph } from "../domain/releaseGraph";
import { pipelineID, type DeliveryRoutes } from "./delivery";
import { checkGraph } from "./releaseFlow";
import { isUTCInstant } from "./releaseImpact";

type Scope = { scope: { tenantId: string }; projectId: string };
export type TemplateSummary = { templateId: string; name: string; version: number; digest: string; savedAt: string };
export type ReleaseTemplate = Scope & TemplateSummary & { graph: Graph };
export type TemplateSave = { name: string; graph: Graph } & (
  { templateId?: never; expectedVersion: 0 } | { templateId: string; expectedVersion: number }
);

const validId = (id: string) => typeof id === "string" && /^tpl-[a-f0-9]{32}$/.test(id);
const versioned = (v: number) => Number.isSafeInteger(v) && v > 0;
function invalid(): never { throw new Error("INVALID_RELEASE_TEMPLATE"); }
function changed(): never { throw new HttpProblem(409, "RELEASE_TEMPLATE_CHANGED"); }

export function templateName(name: string) {
  return typeof name === "string" && !!name && name === name.trim() && Array.from(name).length <= 64 &&
    !/[\p{Cc}\p{Bidi_Control}\p{Cs}]/u.test(name);
}

function checkSummary(value: TemplateSummary) {
  if (!value || !validId(value.templateId) || !templateName(value.name) || !versioned(value.version) ||
    typeof value.digest !== "string" || !/^sha256:[0-9a-f]{64}$/.test(value.digest) ||
    !isUTCInstant(value.savedAt) || value.savedAt.length > 27) invalid();
}

// Templates cross a second write boundary when loaded into a release draft.
// Do not carry unrecognised node configuration from a reader into a command.
function checkTemplateGraph(graph: Graph) {
  checkGraph(graph);
  const extra = (item: object, fields: string[]) => Object.keys(item).some(key => !fields.includes(key));
  if (activationIssue(graph) || extra(graph, ["nodes", "edges", "planRequired"]) ||
    graph.nodes.some(n => extra(n, ["id", "kind", "x", "y", "pipelineId", "condition"])) ||
    graph.edges.some(e => extra(e, ["from", "to", "on"]))) invalid();
}

export function sameGraph(a: Graph, b: Graph) {
  return a.planRequired === b.planRequired && a.nodes.length === b.nodes.length && a.edges.length === b.edges.length &&
    a.nodes.every(n => b.nodes.some(m => n.id === m.id && n.kind === m.kind && n.x === m.x && n.y === m.y &&
      n.pipelineId === m.pipelineId && n.condition === m.condition)) &&
    a.edges.every(e => b.edges.some(f => e.from === f.from && e.to === f.to && e.on === f.on));
}

export function releaseTemplates(tenant: string, project: string, credential: string, routes: DeliveryRoutes) {
  const root = routes.devops + "projects/" + project + "/release-templates";
  async function request<T extends Scope>(signal: AbortSignal, query = "", save?: { payload: TemplateSave; key: string }) {
    if (!tenant || !credential || !pipelineID.test(project)) invalid();
    const { body, status } = await requestJSONResponse<T>(root + query, {
      signal, method: save ? "POST" : "GET",
      headers: { Authorization: "Bearer " + credential, ...(save ? {
        "Content-Type": "application/json", "Idempotency-Key": save.key
      } : {}) },
      ...(save && { body: JSON.stringify(save.payload) })
    });
    if (status !== 200 || body?.scope?.tenantId !== tenant || body.projectId !== project) invalid();
    return body;
  }
  return {
    async list(signal: AbortSignal) {
      const { items } = await request<Scope & { items: TemplateSummary[] }>(signal);
      if (!Array.isArray(items) || items.length > 16) invalid();
      const names = new Set<string>();
      items.forEach((row, index) => {
        checkSummary(row);
        if (names.has(row.name) || (index && row.templateId <= items[index - 1]!.templateId) || "graph" in row) invalid();
        names.add(row.name);
      });
      return items;
    },
    async read(latest: TemplateSummary, version: number, signal: AbortSignal) {
      checkSummary(latest);
      if (!versioned(version) || version > latest.version) invalid();
      const result = await request<ReleaseTemplate>(signal, "?templateId=" + latest.templateId + "&version=" + version);
      checkSummary(result);
      checkTemplateGraph(result.graph);
      if (result.templateId !== latest.templateId || result.version !== version || result.name !== latest.name ||
        (version === latest.version && (result.digest !== latest.digest || result.savedAt !== latest.savedAt))) changed();
      return result;
    },
    async save(payload: TemplateSave, key: string, signal: AbortSignal) {
      if (!key || !templateName(payload.name) || (payload.templateId === undefined ?
        payload.expectedVersion !== 0 : !validId(payload.templateId) || !versioned(payload.expectedVersion))) invalid();
      checkTemplateGraph(payload.graph);
      const result = await request<ReleaseTemplate>(signal, "", { payload, key });
      checkSummary(result);
      checkTemplateGraph(result.graph);
      if (result.name !== payload.name || result.version !== payload.expectedVersion + 1 ||
        (payload.templateId && result.templateId !== payload.templateId) || !sameGraph(result.graph, payload.graph)) changed();
      return result;
    }
  };
}
