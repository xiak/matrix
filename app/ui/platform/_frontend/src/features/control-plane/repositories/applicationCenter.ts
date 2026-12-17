import { requestJSON, requestToken } from "@/infrastructure/http/jsonRequest";

type Node = {
  key: string; source: "NEW" | "REUSE" | "CUSTOMER"; version: string; owner: string;
  purpose: string; offering?: string; quantity?: number; resource?: string; expectedVersion?: number;
  contract?: string; workloadKey?: string; hosting?: { application: string; deployment: string };
};
type Design = {
  project: string; system: string; environment: string; revision: number; region: string;
  nodes: Node[]; links: { from: string; to: string; kind: string; input?: string }[];
};
type Binding = {
  id: string; node: string; target: { unit: string; input: string }; bindingVersion: number;
  state: string; resource: string;
};
export type Assessment = {
  design: Design; digest: string; batches: string[][]; recordable: boolean; blockers: string[];
  purchase: string[]; reuse: string[]; customer: string[];
};
export type Change = { unit: string; version: string; artifact: string; revision: string };
type Delivery = { operation?: string; result?: string; resourceVersion?: number };
export type Rollout = {
  id: string; state: string; digest: string; version: number; regression: string[];
  steps: (Change & { batch: number; deployment: string; generation: number; previousVersion: string;
    previousRevision: string; previousArtifact: string; apply: Delivery; restore: Delivery })[];
};
export type Environment = {
  rollout?: Rollout;
  design: Design; bindings: Binding[];
  live: {
    account: string;
    instances: Record<string, { id: string; ready: boolean; version: number }>;
    deployments: Record<string, { revision: string; generation: number; phase: string; health: string }>;
  };
};
export type System = { observedAt: string; environments: Environment[] };

const prefix = "/api/managed-services/v1/application-center/";
const id = /^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}$/;
export function applicationCenter(credential: string, account: string, signal: AbortSignal) {
  const headers = { Authorization: `Bearer ${credential}` };
  function post<T>(path: string, body: string, write = false) {
    return requestJSON<T>(prefix + path, { method: "POST", signal, body,
      headers: { ...headers, "Content-Type": "application/json",
        ...(write ? { "Idempotency-Key": requestToken("center-") } : {}) }
    });
  }
  return {
    async plan(raw: string) {
      const result = await post<Assessment & { snapshot: { account: string } }>("preflight", raw);
      if (result.snapshot.account !== account || !Array.isArray(result.batches) ||
        !result.batches.every((batch) => Array.isArray(batch) && batch.every((key) => typeof key === "string")) ||
        !/^sha256:[a-f0-9]{64}$/.test(result.digest)) throw new Error("invalid assessment");
      return result;
    },
    async load(project: string, system: string) {
      if (!id.test(project) || !id.test(system)) throw new Error("invalid name");
      const result = await requestJSON<System>(`${prefix}systems/${project}/${system}`, { headers, signal });
      if (!Array.isArray(result.environments) || !result.environments.length ||
        !result.environments.every((entry) => entry.live.account === account &&
          entry.design.project === project && entry.design.system === system &&
          Array.isArray(entry.design.nodes) && Array.isArray(entry.design.links) &&
          Array.isArray(entry.bindings))) throw new Error("unexpected scope");
      return result;
    },
    async preview(design: Design, changes: Change[]) {
      const { project, system, environment, revision } = design;
      const proposal = { project, system, environment, revision, changes };
      const preview = await post<Rollout>("rollouts/preview", JSON.stringify(proposal));
      if (preview.state !== "PREVIEW" || !/^sha256:[a-f0-9]{64}$/.test(preview.digest) ||
        preview.steps.length !== changes.length || !preview.steps.every(step => changes.some(c =>
          c.unit === step.unit && c.artifact === step.artifact && c.revision === step.revision && c.version === step.version))) {
        throw new Error("invalid selection");
      }
      return { preview, proposal };
    },
    async deploy(design: Design, start: Rollout, changes?: Change[], recover = false) {
      const { project, system, environment, revision } = design;
      let current = start;
      if (changes) current = await post<Rollout>("rollouts", JSON.stringify({
        proposal: { project, system, environment, revision, changes }, digest: start.digest
      }), true);
      for (let n = 0; n < 180 && (recover || ["RUNNING", "RECOVERING"].includes(current.state)); n++) {
        signal.throwIfAborted();
        const next = await post<Rollout>("rollouts/advance", JSON.stringify({
          project, system, environment, id: current.id, version: current.version, recover
        }), true);
        if (next.id !== current.id || next.digest !== current.digest) throw new Error("rollout changed");
        recover = false;
        if (next.version === current.version) await new Promise(resolve => setTimeout(resolve, 1200));
        current = next;
      }
    },
    save: (plan: Assessment) => post("revisions", JSON.stringify({ design: plan.design, expectedDigest: plan.digest }), true),
    bind: (design: Design, unit: string, input: string, resource: string, version: number) =>
      post("bindings", JSON.stringify({ target: { project: design.project, system: design.system,
        environment: design.environment, revision: design.revision, unit, input }, resource, version }), true),
    release: (design: Design, binding: Binding) =>
      post("releases", JSON.stringify({ project: design.project, system: design.system, id: binding.id,
        expectedVersion: binding.bindingVersion }), true)
  };
}
