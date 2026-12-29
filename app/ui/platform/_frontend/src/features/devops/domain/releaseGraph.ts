export const kinds = ["VERIFY", "CONDITION", "APPROVAL", "STOP", "RELEASE"] as const;
export type Kind = typeof kinds[number];
export type Branch = "TRUE" | "FALSE";
export type ReleaseNode = {
  id: string; kind: Kind; x: number; y: number; pipelineId?: string; condition?: "HAS_RETRY" | "ALL_FIRST_PASS";
};
export type Edge = { from: string; to: string; on?: Branch };
export type Graph = { nodes: ReleaseNode[]; edges: Edge[]; planRequired?: true };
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
        n.pipelineId === m.pipelineId && n.condition === m.condition;
    }) && a.edges.every((e, i) => {
      const f = b.edges[i]!;
      return e.from === f.from && e.to === f.to && e.on === f.on;
    });
}

export const coordinate = (value: number) => Math.max(0, Math.min(4096, Math.round(value)));

export function outputs(node: ReleaseNode): (Branch | undefined)[] {
  if (node.kind === "CONDITION") return ["TRUE", "FALSE"];
  return node.kind === "VERIFY" || node.kind === "APPROVAL" ? [undefined] : [];
}

export function targets(graph: Graph, source: ReleaseNode, on?: Branch) {
  const previous = graph.edges.find((edge) => edge.from === source.id && edge.on !== on);
  return graph.nodes.filter(({ id, kind }) => {
    if (source.kind === "VERIFY") return kind === "CONDITION" || kind === "APPROVAL";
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

// Drafts can be disconnected. Activation requires every check to meet at the
// same gate and every path to release to pass through a human decision.
export function activationIssue(graph: Graph) {
  const nodes = (kind: Kind) => graph.nodes.filter((n) => n.kind === kind);
  const checks = nodes("VERIFY");
  if (checks.length < 2 || checks.length > 8) return "checkCount";
  if (checks.some((n) => !n.pipelineId) || new Set(checks.map((n) => n.pipelineId)).size !== checks.length) return "bindings";
  if (nodes("CONDITION").length > 1 || !nodes("APPROVAL").length || nodes("RELEASE").length !== 1) return "gates";
  const join = nodes("CONDITION")[0] ?? nodes("APPROVAL")[0]!;
  for (const n of graph.nodes) {
    const out = graph.edges.filter((e) => e.from === n.id);
    if (n.kind === "VERIFY") {
      if (out.length !== 1 || out[0]?.to !== join.id) return "join";
    } else if (!graph.edges.some((e) => e.to === n.id)) return "disconnected";
    if (outputs(n).length !== out.length || out.some((e) =>
      !outputs(n).includes(e.on) || !targets(graph, n, e.on).some((target) => target.id === e.to))) return "connections";
  }
}
