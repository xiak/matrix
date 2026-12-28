import { requestJSON, requestToken } from "@/infrastructure/http/jsonRequest";

type Node = {
  key: string; source: "NEW" | "REUSE" | "CUSTOMER"; version: string; owner: string;
  purpose: string; offering?: string; quantity?: number; resource?: string; expectedVersion?: number;
  contract?: string; workloadKey?: string; hosting?: { application: string; deployment: string; revision: string; generation: number };
};
type Design = {
  project: string; system: string; environment: string; revision: number; region: string;
  nodes: Node[]; links: { from: string; to: string; kind: string; input?: string }[];
};
type Binding = {
  id: string; node: string; target: { unit: string; input: string }; bindingVersion: number;
  state: string; resource: string; version: number;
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

type Preview = { preview: Rollout; proposal: Pick<Design, "project" | "system" | "environment" | "revision"> & { changes: Change[] } };
const phases = ["PENDING", "PLACING", "APPLYING", "READY", "DEGRADED", "FAILED", "STOPPING", "STOPPED"] as const;
export type RolloutImpact = Pick<Design, "project" | "system" | "environment" | "region" | "revision"> & {
  account: string; previewDigest: string; digest: string; observedAt: string;
  deploy: string[]; regression: string[]; observe: string[]; unknown: string[];
  targets: { unit: string; application: string; deployment: string; revision: string; generation: number;
    resourceVersion: number; phase: typeof phases[number]; health: "HEALTHY" | "UNHEALTHY" | "UNKNOWN";
    observedAt: string; digest: string }[];
  bindings: { unit: string; input: string; node: string; resource: string; version: number; bindingVersion: number }[];
};

const prefix = "/api/managed-services/v1/application-center/";
const id = /^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}$/;
export function applicationCenter(credential: string, account: string, signal: AbortSignal) {
  const headers = { Authorization: `Bearer ${credential}` };
  function post<T>(path: string, body: string, write = false, requestSignal = signal) {
    return requestJSON<T>(prefix + path, { method: "POST", signal: requestSignal, body,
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
    async impact(environment: Environment, review: Preview) {
      const { proposal, preview } = review;
      const result = await post<RolloutImpact>("rollouts/impact", JSON.stringify({ proposal, digest: preview.digest }),
        false, AbortSignal.any([signal, AbortSignal.timeout(15000)]));
      checkImpact(result, environment, account, preview);
      return result;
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

const positive = (n: number) => Number.isSafeInteger(n) && n > 0;
const digest = (value: string) => typeof value === "string" && /^sha256:[a-f0-9]{64}$/.test(value);
const utc = (value: string) => typeof value === "string" &&
  /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/.test(value) &&
  Number.isFinite(Date.parse(value)) && new Date(value).toISOString().slice(0, 19) === value.slice(0, 19);
function invalidImpact(): never { throw new Error("INVALID_ROLLOUT_IMPACT"); }

function checkImpact(result: RolloutImpact, { design, live, bindings }: Environment, account: string, preview: Rollout) {
  const { deploy, regression, observe, unknown, targets } = result;
  if (result.account !== account || result.account !== live.account || result.project !== design.project ||
      result.system !== design.system || result.environment !== design.environment || result.region !== design.region ||
      !positive(result.revision) || result.revision !== design.revision || result.previewDigest !== preview.digest ||
      !digest(result.digest) || !utc(result.observedAt) ||
      ![deploy, regression, observe, unknown, targets, result.bindings].every(Array.isArray)) invalidImpact();

  // Unknown is a qualifier on an existing unit, never a fourth set of deployment targets.
  const nodes = new Map(design.nodes.map(n => [n.key, n]));
  const units = [...deploy, ...regression, ...observe];
  const scope = new Set(units);
  const tests = new Set(preview.regression.filter(unit => !deploy.includes(unit)));
  if (!deploy.length || nodes.size !== design.nodes.length || scope.size !== units.length ||
      units.some(unit => !nodes.has(unit) || typeof unit !== "string" || !id.test(unit)) ||
      new Set(unknown).size !== unknown.length || unknown.some(unit => !scope.has(unit)) ||
      deploy.length !== preview.steps.length || deploy.some(unit => !preview.steps.some(step => step.unit === unit)) ||
      regression.length !== tests.size || regression.some(unit => !tests.has(unit))) invalidImpact();

  const upstream = new Set([...deploy, ...regression]);
  for (const unit of upstream) {
    for (const link of design.links) if (link.to === unit) upstream.add(link.from);
  }
  if (scope.size !== upstream.size || observe.some(unit => !upstream.has(unit))) invalidImpact();
  const hosted = new Set(units.filter(unit => nodes.get(unit)?.hosting));
  for (const row of targets) {
    const hosting = nodes.get(row.unit)?.hosting;
    const step = preview.steps.find(s => s.unit === row.unit);
    if (!hosted.delete(row.unit) || !hosting || row.application !== hosting.application ||
        row.deployment !== hosting.deployment || row.revision !== hosting.revision || row.generation !== hosting.generation ||
        (step && (step.deployment !== row.deployment || step.previousRevision !== row.revision || step.generation !== row.generation)) ||
        !positive(row.generation) || !positive(row.resourceVersion) || !phases.includes(row.phase) ||
        !["HEALTHY", "UNHEALTHY", "UNKNOWN"].includes(row.health) || !digest(row.digest) || !utc(row.observedAt) ||
        (row.health === "HEALTHY" && row.phase !== "READY") ||
        (row.health === "UNKNOWN") !== unknown.includes(row.unit)) invalidImpact();
  }
  if (hosted.size) invalidImpact();
  const active = bindings.filter(b => b.state === "ACTIVE" && scope.has(b.target.unit) &&
    ["NEW", "REUSE"].includes(nodes.get(b.node)?.source ?? ""));
  const inputs = design.links.filter(link => link.kind === "BINDS" && scope.has(link.to) &&
    ["NEW", "REUSE"].includes(nodes.get(link.from)?.source ?? ""));
  if (inputs.length !== result.bindings.length) invalidImpact();
  const seen = new Set<string>();
  for (const row of result.bindings) {
    const match = active.find(b => b.target.unit === row.unit && b.target.input === row.input && b.node === row.node);
    if (!match || seen.has(match.id) || !positive(row.version) || !positive(row.bindingVersion) ||
        match.version !== row.version || match.bindingVersion !== row.bindingVersion || match.resource !== row.resource ||
        !inputs.some(link => link.input === row.input &&
          link.from === row.node && link.to === row.unit)) invalidImpact();
    seen.add(match.id);
  }
  if (active.length !== seen.size || units.some(unit => !nodes.get(unit)?.hosting &&
      !active.some(binding => binding.node === unit) && !unknown.includes(unit))) invalidImpact();
}
