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
export type Environment = {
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
    save: (plan: Assessment) => post("revisions", JSON.stringify({ design: plan.design, expectedDigest: plan.digest }), true),
    bind: (design: Design, unit: string, input: string, resource: string, version: number) =>
      post("bindings", JSON.stringify({ target: { project: design.project, system: design.system,
        environment: design.environment, revision: design.revision, unit, input }, resource, version }), true),
    release: (design: Design, binding: Binding) =>
      post("releases", JSON.stringify({ project: design.project, system: design.system, id: binding.id,
        expectedVersion: binding.bindingVersion }), true)
  };
}
