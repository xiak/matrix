import { HttpProblem, requestJSONResponse } from "@/infrastructure/http/jsonRequest";
import { sameGraph, templateName, validTemplateId, type Graph } from "../domain/releaseGraph";
import { pipelineID, type DeliveryRoutes } from "./delivery";
import { checkTemplateGraph } from "./releaseFlow";
import { isUTCInstant } from "./releaseImpact";

type Scope = { scope: { tenantId: string }; projectId: string };
export type TemplateSummary = { templateId: string; name: string; version: number; digest: string; savedAt: string };
export type ReleaseTemplate = Scope & TemplateSummary & { graph: Graph };
export type TemplateSave = { name: string; graph: Graph } & (
  { templateId?: never; expectedVersion: 0 } | { templateId: string; expectedVersion: number }
);

const versioned = (v: number) => Number.isSafeInteger(v) && v > 0;
function invalid(): never { throw new Error("INVALID_RELEASE_TEMPLATE"); }
function changed(): never { throw new HttpProblem(409, "RELEASE_TEMPLATE_CHANGED"); }

function checkSummary(value: TemplateSummary) {
  if (!value || !validTemplateId(value.templateId) || !templateName(value.name) || !versioned(value.version) ||
    typeof value.digest !== "string" || !/^sha256:[0-9a-f]{64}$/.test(value.digest) ||
    !isUTCInstant(value.savedAt) || value.savedAt.length > 27) invalid();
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
        payload.expectedVersion !== 0 : !validTemplateId(payload.templateId) || !versioned(payload.expectedVersion))) invalid();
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
