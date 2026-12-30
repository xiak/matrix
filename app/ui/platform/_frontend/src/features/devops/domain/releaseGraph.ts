import { samePin, type TeamPin } from "./teamTask";

export const kinds = ["VERIFY", "PLAN_CHECK", "INVENTORY_CHECK", "CONDITION", "APPROVAL", "STOP", "RELEASE"] as const;
export const releaseNodeLimit = 17;
export const inventoryPolicies = ["REQUIRE_INVENTORY_V1", "NO_LOCAL_REPLACEMENTS_V1"] as const;
export type InventoryPolicy = typeof inventoryPolicies[number];
export type Kind = typeof kinds[number];
export type Branch = "TRUE" | "FALSE";
export type ReleaseNode = {
  id: string; kind: Kind; x: number; y: number; pipelineId?: string; condition?: "HAS_RETRY" | "ALL_FIRST_PASS";
  task?: TeamPin; inventoryPolicy?: InventoryPolicy;
};
export type Edge = { from: string; to: string; on?: Branch };
export type Graph = { nodes: ReleaseNode[]; edges: Edge[]; planRequired?: true };
export const isRoot = (kind: Kind) => kind === "VERIFY" || kind === "PLAN_CHECK" || kind === "INVENTORY_CHECK";
export const planNodes = (graph: Graph) => graph.nodes.filter(
  (node): node is ReleaseNode & { task: TeamPin } => node.kind === "PLAN_CHECK" && !!node.task
);
export type TemplateRef = { templateId: string; version: number; contentDigest: string };
export type TemplateOrigin = TemplateRef & { name: string };
export const validTemplateId = (id: string) => typeof id === "string" && /^tpl-[a-f0-9]{32}$/.test(id);

export function templateName(name: string) {
  return typeof name === "string" && !!name && name === name.trim() && Array.from(name).length <= 64 &&
    !/[\p{Cc}\p{Bidi_Control}\p{Cs}]/u.test(name);
}

// A selected revision includes the layout, the plan requirement and both ordered arrays.
export function sameGraph(a: Graph, b: Graph) {
  return a.planRequired === b.planRequired && a.nodes.length === b.nodes.length && a.edges.length === b.edges.length &&
    a.nodes.every((n, i) => {
      const m = b.nodes[i]!;
      return n.id === m.id && n.kind === m.kind && n.x === m.x && n.y === m.y &&
        n.pipelineId === m.pipelineId && n.condition === m.condition && n.inventoryPolicy === m.inventoryPolicy && samePin(n.task, m.task);
    }) && a.edges.every((e, i) => {
      const f = b.edges[i]!;
      return e.from === f.from && e.to === f.to && e.on === f.on;
    });
}

export const coordinate = (value: number) => Math.max(0, Math.min(4096, Math.round(value)));

export function outputs(node: ReleaseNode): (Branch | undefined)[] {
  if (node.kind === "CONDITION") return ["TRUE", "FALSE"];
  return isRoot(node.kind) || node.kind === "APPROVAL" ? [undefined] : [];
}

export function targets(graph: Graph, source: ReleaseNode, on?: Branch) {
  const previous = graph.edges.find((edge) => edge.from === source.id && edge.on !== on);
  return graph.nodes.filter(({ id, kind }) => {
    if (isRoot(source.kind)) return kind === "CONDITION" || kind === "APPROVAL";
    if (source.kind === "APPROVAL") return kind === "RELEASE";
    return source.kind === "CONDITION" && (kind === "APPROVAL" || kind === "STOP") && id !== previous?.to;
  });
}

export function connect(graph: Graph, from: string, to: string, on?: Branch): Graph {
  const source = graph.nodes.find((n) => n.id === from);
  if (!source || !outputs(source).includes(on) || (to && !targets(graph, source, on).some((n) => n.id === to))) return graph;
  const edges = graph.edges.filter((edge) => edge.from !== from || edge.on !== on);
  if (to) edges.push({ from, to, ...(on ? { on } : {}) });
  return { ...graph, edges };
}

export function validPlanNodes(graph: Graph) {
  const tasks = planNodes(graph);
  return (!tasks.length || graph.planRequired) && tasks.length <= 4 &&
    new Set(tasks.map(n => n.task.id)).size === tasks.length &&
    graph.nodes.every(n => n.kind === "PLAN_CHECK" ? !!n.task : n.task === undefined);
}

export function validInventoryNodes(graph: Graph) {
  return graph.nodes.filter(n => n.kind === "INVENTORY_CHECK").length <= 1 &&
    graph.nodes.every(n => n.kind === "INVENTORY_CHECK" ?
      !!n.inventoryPolicy && inventoryPolicies.includes(n.inventoryPolicy) &&
      n.pipelineId === undefined && n.condition === undefined && n.task === undefined :
      n.inventoryPolicy === undefined);
}

// Drafts can be disconnected. Activation requires every check to meet at the
// same gate and every path to release to pass through a human decision.
export function activationIssue(graph: Graph) {
  const nodes = (kind: Kind) => graph.nodes.filter((n) => n.kind === kind);
  const checks = nodes("VERIFY");
  if (!validPlanNodes(graph)) return "taskBindings";
  if (!validInventoryNodes(graph)) return "inventoryBindings";
  if (checks.length < 2 || checks.length > 8) return "checkCount";
  if (checks.some((n) => !n.pipelineId) || new Set(checks.map((n) => n.pipelineId)).size !== checks.length) return "bindings";
  if (nodes("CONDITION").length > 1 || !nodes("APPROVAL").length || nodes("RELEASE").length !== 1) return "gates";
  const join = nodes("CONDITION")[0] ?? nodes("APPROVAL")[0]!;
  for (const n of graph.nodes) {
    const out = graph.edges.filter((e) => e.from === n.id);
    if (isRoot(n.kind)) {
      if (out.length !== 1 || out[0]?.to !== join.id) return "join";
    } else if (!graph.edges.some((e) => e.to === n.id)) return "disconnected";
    if (outputs(n).length !== out.length || out.some((e) =>
      !outputs(n).includes(e.on) || !targets(graph, n, e.on).some((target) => target.id === e.to))) return "connections";
  }
}
