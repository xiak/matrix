import { HttpProblem, requestJSONResponse } from "@/infrastructure/http/jsonRequest";
import { validText } from "../domain/requirement";
import { deliveryClient, pipelineID, validReference, validRepository,
  type Artifact, type ChangeReference, type DeliveryRoutes } from "./delivery";
import { isUTCInstant } from "./releaseImpact";

type Scope = { scope: { tenantId: string }; projectId: string; pipelineId: string };
export type ReleaseFields = { tag: string; title: string; notes: string; prerelease: boolean };
export type ReleaseSource = ChangeReference & {
  artifactId: string; manifestDigest: string; mergeCommit: string; repository: string;
};
export type ReleaseSummary = Omit<ReleaseFields, "notes"> & {
  state: "DRAFT" | "PUBLISHED"; version: number; updatedAt: string; manifestDigest: string;
};
export type ReleaseIntent =
  | { action: "SAVE"; source: ReleaseSource; draft?: SoftwareRelease; fields: ReleaseFields }
  | { action: "PUBLISH"; draft: SoftwareRelease };
type Page = Scope & { items: ReleaseSummary[]; nextAfter?: string };
export type SoftwareRelease = Scope & ReleaseSummary & ReleaseSource & {
  notes: string; inventoryStatus: "VERIFIED" | "MISSING"; author: string; actor: string;
  actors?: { id: string; username: string }[];
};

export function validTag(value: string) {
  return typeof value === "string" && /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(value) &&
    !value.includes("..") && !value.endsWith(".");
}
const digest = (s: string) => typeof s === "string" && /^sha256:[a-f0-9]{64}$/.test(s);
const id = (s: string) => typeof s === "string" && pipelineID.test(s);
const cursor = (s: string) => typeof s === "string" && validTag(s.slice(0, -65)) && /^\.[a-f0-9]{64}$/.test(s.slice(-65));
function invalid(): never { throw new Error("INVALID_SOFTWARE_RELEASE"); }
function changed(): never { throw new HttpProblem(409, "SOFTWARE_RELEASE_CHANGED"); }

function validSource(source: ReleaseSource) {
  return validReference(source) && digest(source.manifestDigest) &&
    typeof source.artifactId === "string" && /^artifact-[a-f0-9]{64}$/.test(source.artifactId) &&
    typeof source.mergeCommit === "string" && /^[a-f0-9]{40}$/.test(source.mergeCommit) && validRepository(source.repository);
}

export function releaseSource(artifact: Artifact): ReleaseSource | undefined {
  const { runId, inputDigest, mergeCommit, destination } = artifact.input;
  const source = { runId, inputDigest: inputDigest ?? "", mergeCommit, pipelineId: destination.pipelineId,
    repository: destination.repository, manifestDigest: artifact.manifestDigest, artifactId: artifact.id };
  return validSource(source) ? source : undefined;
}

function sameSource(a: ReleaseSource, b: ReleaseSource) {
  return a.pipelineId === b.pipelineId && a.runId === b.runId && a.inputDigest === b.inputDigest &&
    a.artifactId === b.artifactId && a.manifestDigest === b.manifestDigest && a.repository === b.repository &&
    a.mergeCommit === b.mergeCommit;
}
function checkSummary(value: ReleaseSummary) {
  if (!value || !validTag(value.tag) || !validText("title", value.title) || typeof value.prerelease !== "boolean" ||
      (value.state !== "DRAFT" && value.state !== "PUBLISHED") || !Number.isSafeInteger(value.version) ||
      value.version < 1 || !isUTCInstant(value.updatedAt) || !digest(value.manifestDigest)) invalid();
}

export function softwareReleasesClient(tenant: string, project: string, pipeline: string, credential: string, routes: DeliveryRoutes) {
  const root = routes.devops + "projects/" + project + "/pipelines/" + pipeline + "/releases";
  const headers = { Authorization: "Bearer " + credential };
  const delivery = deliveryClient(tenant, credential, routes);
  function ready() {
    if (!tenant || !credential || !id(project) || !id(pipeline)) invalid();
  }
  function scoped(value: Scope) {
    return value?.scope?.tenantId === tenant && value.projectId === project && value.pipelineId === pipeline;
  }
  function checkDetail(value: SoftwareRelease, tag: string) {
    if (!scoped(value) || value.tag !== tag || !validSource(value) || !validText("design", value.notes) ||
        !["MISSING", "VERIFIED"].includes(value.inventoryStatus) || !id(value.author) || !id(value.actor)) invalid();
    checkSummary(value);
    const subjects = new Set([value.author, value.actor]);
    if (value.actors !== undefined && (!Array.isArray(value.actors) || value.actors.length > subjects.size ||
        value.actors.some(person => !person || !subjects.delete(person.id) || typeof person.username !== "string" ||
          !/^[a-z][a-z0-9._-]{2,63}$/.test(person.username)))) invalid();
  }
  return {
    async list(after: string | undefined, signal: AbortSignal) {
      ready();
      if (after !== undefined && !cursor(after)) invalid();
      const { body, status } = await requestJSONResponse<Page>(root + (after ? "?after=" + encodeURIComponent(after) : ""),
        { method: "GET", headers, signal });
      if (status !== 200 || !scoped(body) || !Array.isArray(body.items) || body.items.length > 20 ||
          (body.nextAfter !== undefined && (!cursor(body.nextAfter) || body.nextAfter === after || !body.items.length))) invalid();
      body.items.forEach(checkSummary);
      if (new Set(body.items.map(item => item.tag)).size !== body.items.length) invalid();
      return body;
    },
    async get(tag: string, signal: AbortSignal, summary?: ReleaseSummary) {
      ready();
      if (!validTag(tag)) invalid();
      const { status, body } = await requestJSONResponse<SoftwareRelease>(root + "/" + tag, { method: "GET", headers, signal });
      if (status !== 200) invalid();
      checkDetail(body, tag);
      if (summary && (summary.tag !== tag || summary.manifestDigest !== body.manifestDigest ||
          body.version < summary.version || (summary.state === "PUBLISHED" && body.state !== "PUBLISHED") ||
          (body.version === summary.version && (body.state !== summary.state || body.title !== summary.title ||
            body.prerelease !== summary.prerelease)))) changed();
      return body;
    },
    async assets(signal: AbortSignal) {
      ready();
      const result = await delivery.timeline(pipeline, project, signal);
      return result.artifacts.map(releaseSource).filter(source => source !== undefined);
    },
    async evidence(item: SoftwareRelease, signal: AbortSignal) {
      ready();
      checkDetail(item, item.tag);
      const { runId, inputDigest, pipelineId } = item;
      const evidence = await delivery.change(project, { runId, inputDigest, pipelineId }, signal);
      const asset = evidence.delivery?.artifact && releaseSource(evidence.delivery.artifact);
      if (!asset || !sameSource(asset, item)) changed();
      return evidence;
    },
    async submit(intent: ReleaseIntent, key: string, signal: AbortSignal) {
      ready();
      const { draft, action } = intent;
      const source = action === "SAVE" ? intent.source : intent.draft;
      const fields = action === "SAVE" ? intent.fields : intent.draft;
      if (!key || !validSource(source) || source.pipelineId !== pipeline) invalid();
      if (draft) {
        checkDetail(draft, draft.tag);
        if (draft.state !== "DRAFT" || !sameSource(source, draft) || draft.tag !== fields.tag) invalid();
      }
      if (!fields || !validTag(fields.tag) || !validText("title", fields.title) || !validText("design", fields.notes) ||
          typeof fields.prerelease !== "boolean") invalid();
      const { tag, title, notes, prerelease } = fields;
      const { manifestDigest, runId, inputDigest } = source;
      const expectedVersion = draft?.version ?? 0;
      const command = action === "SAVE" ? { action, expectedVersion, title, notes, prerelease, runId, inputDigest, manifestDigest } :
        { action, expectedVersion, manifestDigest };
      const { status, body } = await requestJSONResponse<SoftwareRelease>(root + "/" + tag, {
        method: "POST", signal, headers: { ...headers, "Content-Type": "application/json", "Idempotency-Key": key },
        body: JSON.stringify(command)
      });
      if (status !== 200) invalid();
      checkDetail(body, tag);
      if (body.version !== expectedVersion + 1 || body.state !== (action === "SAVE" ? "DRAFT" : "PUBLISHED") ||
          body.title !== title || body.notes !== notes || body.prerelease !== prerelease || !sameSource(body, source)) changed();
      return body;
    }
  };
}
