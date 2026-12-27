import { HttpProblem, requestJSONResponse, requestPlatform } from "@/infrastructure/http/jsonRequest";
import { pipelineID, validReference, type ChangeEvidence, type DeliveryRoutes } from "./delivery";
import { isUTCInstant } from "./releaseImpact";

type Module = { path: string; version: string };
type Inventory = {
  binaryDigest: string; goVersion: string; module: string;
  modules: (Module & { replacement?: Module; local?: true })[];
};
export type SupplyChain = {
  scope: { tenantId: string }; projectId: string; pipelineId: string; runId: string; inputDigest: string;
  artifactId: string; manifestDigest: string; mergeCommit: string; sourceDigest: string; toolchain: string;
  revisionDigest: string; signerDigest: string; recordedAt: string; checkState: "SUCCEEDED";
} & (
  | { inventoryStatus: "VERIFIED"; inventory: Inventory; sbomDigest: string }
  | { inventoryStatus: "MISSING"; inventory?: never; sbomDigest?: never }
);

const digest = (value: unknown) => typeof value === "string" && /^sha256:[0-9a-f]{64}$/.test(value);
const token = (value: unknown, limit: number) => typeof value === "string" && value.length <= limit &&
  /^[!-~]+$/.test(value);
const modulePath = (path: string) => token(path, 256) && !/[\\:]/.test(path) &&
  path.split("/").every(part => part !== "" && part !== "." && part !== "..");
const validModule = (m: Module) => !!m && modulePath(m.path) && token(m.version, 96);
function validInventory(i: Inventory) {
  return !!i && digest(i.binaryDigest) && typeof i.goVersion === "string" && /^go1\.26\.\d+$/.test(i.goVersion) &&
    modulePath(i.module) && Array.isArray(i.modules) && i.modules.length <= 256 &&
    i.modules.every(m => validModule(m) && (m.local === undefined || m.local === true) &&
      (m.replacement === undefined || (!m.local && validModule(m.replacement))));
}

function path(routes: DeliveryRoutes, e: ChangeEvidence, resource: "supply-chain" | "sbom") {
  if (!e.scope.tenantId || !pipelineID.test(e.projectId) || !e.delivery?.artifact ||
    !validReference({ pipelineId: e.pipelineId, runId: e.flow.runId, inputDigest: e.inputDigest })) {
    throw new Error("INVALID_CHANGE_REFERENCE");
  }
  return routes.devops + "projects/" + e.projectId + "/changes/" + e.flow.runId + "/" + resource +
    "?pipelineId=" + encodeURIComponent(e.pipelineId);
}

// Only a publication of this exact merge and immutable input can describe this run.
function checkPublication(s: SupplyChain, e: ChangeEvidence) {
  const a = e.delivery?.artifact;
  if (!a || s.scope?.tenantId !== e.scope.tenantId || s.projectId !== e.projectId || s.pipelineId !== e.pipelineId ||
      s.runId !== e.flow.runId || s.inputDigest !== e.inputDigest || s.revisionDigest !== e.flow.revisionDigest ||
      s.checkState !== "SUCCEEDED" || s.checkState !== e.flow.checkState || s.artifactId !== a.id ||
      s.manifestDigest !== a.manifestDigest || s.mergeCommit !== a.input.mergeCommit || !/^[0-9a-f]{40}$/.test(s.mergeCommit) ||
      s.sourceDigest !== a.input.sourceDigest || s.toolchain !== a.input.toolchain ||
      ![s.sourceDigest, s.toolchain, s.signerDigest].every(digest) || !isUTCInstant(s.recordedAt)) {
    throw new HttpProblem(409, "SUPPLY_CHAIN_CHANGED");
  }
}

export async function supplyChain(routes: DeliveryRoutes, credential: string, e: ChangeEvidence, signal: AbortSignal) {
  const { status, body } = await requestJSONResponse<SupplyChain>(path(routes, e, "supply-chain"),
    { method: "GET", signal, redirect: "error", headers: { Authorization: "Bearer " + credential } });
  if (status !== 200) throw new Error("INVALID_PUBLICATION");
  checkPublication(body, e);
  if (body.inventoryStatus === "VERIFIED" ? !validInventory(body.inventory) || !digest(body.sbomDigest) :
    body.inventoryStatus !== "MISSING" || body.inventory !== undefined || body.sbomDigest !== undefined) {
    throw new Error("INVALID_INVENTORY");
  }
  return body;
}

const mimeType = "application/vnd.cyclonedx+json";
const limit = 512 * 1024;

// Bound the decoded stream even if Content-Length is absent or describes compressed bytes.
async function readDocument(response: Response) {
  if (!response.body || response.headers.get("content-type")?.split(";")[0]?.trim().toLowerCase() !== mimeType ||
      Number(response.headers.get("content-length")) > limit) {
    await response.body?.cancel();
    throw new Error("INVALID_SBOM_RESPONSE");
  }
  const reader = response.body.getReader();
  const bytes = new Uint8Array(limit);
  let size = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) return bytes.slice(0, size);
      if (size + value.byteLength > limit) {
        await reader.cancel();
        throw new Error("SBOM_TOO_LARGE");
      }
      bytes.set(value, size);
      size += value.byteLength;
    }
  } finally { reader.releaseLock(); }
}

export async function verifiedSBOM(routes: DeliveryRoutes, credential: string, e: ChangeEvidence,
  publication: SupplyChain, signal: AbortSignal) {
  checkPublication(publication, e);
  if (publication.inventoryStatus !== "VERIFIED" || !digest(publication.sbomDigest)) throw new Error("NO_SBOM");
  const response = await requestPlatform(path(routes, e, "sbom"), {
    method: "GET", signal, cache: "no-store", redirect: "error",
    headers: { Authorization: "Bearer " + credential, Accept: mimeType }
  });
  if (response.status !== 200) throw new HttpProblem(response.status, "SBOM_UNAVAILABLE");
  const bytes = await readDocument(response);
  signal.throwIfAborted();
  const sha = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  if ("sha256:" + Array.from(sha, b => b.toString(16).padStart(2, "0")).join("") !== publication.sbomDigest) {
    throw new HttpProblem(409, "SBOM_CHANGED");
  }
  const document = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  const component = document?.metadata?.component;
  if (document?.bomFormat !== "CycloneDX" || document.specVersion !== "1.6" || document.version !== 1 ||
      component?.type !== "container" || component.name !== publication.artifactId ||
      component.version !== publication.manifestDigest) throw new HttpProblem(409, "SBOM_CHANGED");
  return new Blob([bytes], { type: mimeType });
}
