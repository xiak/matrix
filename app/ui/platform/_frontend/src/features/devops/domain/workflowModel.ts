import { templateName } from "./releaseGraph";

export const subjects = ["CHANGE", "REQUIREMENT", "RELEASE"] as const;
export const nodeKinds = ["PIPELINE", "CODE_REVIEW", "APPROVAL", "SECURITY_CHECK", "SOURCE_CHECK", "EXECUTION_ORIGIN",
  "JOINT_TEST", "JOIN", "JIRA_SYNC", "JIRA_TRANSITION", "SHADOW_BRANCH"] as const;
export type Subject = typeof subjects[number];
export type NodeKind = typeof nodeKinds[number];
export const nodeCodes: Record<NodeKind, string> = {
  JIRA_SYNC: "WF-001", JIRA_TRANSITION: "WF-002", SHADOW_BRANCH: "WF-003", SOURCE_CHECK: "WF-004",
  PIPELINE: "WF-005", JOINT_TEST: "WF-006", CODE_REVIEW: "WF-007", SECURITY_CHECK: "WF-008",
  EXECUTION_ORIGIN: "WF-009", APPROVAL: "WF-010", JOIN: "WF-011"
};
export const groups = [
  { name: "INTEGRATION", kinds: ["JIRA_SYNC", "JIRA_TRANSITION"] },
  { name: "SOURCE", kinds: ["SHADOW_BRANCH", "SOURCE_CHECK"] },
  { name: "EXECUTION", kinds: ["PIPELINE", "JOINT_TEST"] },
  { name: "GATE", kinds: ["CODE_REVIEW", "SECURITY_CHECK", "EXECUTION_ORIGIN", "APPROVAL"] },
  { name: "CONTROL", kinds: ["JOIN"] }
] as const;
export type PipelinePin = { id: string; revision: number; contentDigest: string };
export type InvocationTarget = { pipelineId: string; name: string; pipelineRevision: PipelinePin };

export function validPipelinePin(p: PipelinePin) {
  return !!p && Object.keys(p).length === 3 && typeof p.id === "string" && /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(p.id) &&
    Number.isSafeInteger(p.revision) && p.revision > 0 && typeof p.contentDigest === "string" && /^sha256:[0-9a-f]{64}$/.test(p.contentDigest);
}
export function samePipelinePin(a?: PipelinePin, b?: PipelinePin) {
  return a?.id === b?.id && a?.revision === b?.revision && a?.contentDigest === b?.contentDigest;
}
export const eventNode = (kind: NodeKind) => ["JIRA_SYNC", "JIRA_TRANSITION", "PIPELINE", "JOIN"].includes(kind);

export type Parameters =
  | { kind: "PIPELINE"; mode: "OBSERVE" | "INVOKE"; pipelineId?: string; pipelineRevision?: PipelinePin }
  // Keep rejected edits verbatim in the draft. Only valid integers cross the API boundary.
  | { kind: "CODE_REVIEW"; minimumReviews: number | string }
  | { kind: "APPROVAL"; timeoutHours: number | string }
  | { kind: "SECURITY_CHECK"; reportType: "STATIC_ANALYSIS" | "DEPENDENCY_RISK" }
  | { kind: "JIRA_SYNC"; direction: "PULL" | "PUSH" }
  | { kind: "JIRA_TRANSITION"; targetStatus: string }
  | { kind: "SHADOW_BRANCH"; base: "TARGET" | "SOURCE" }
  | { kind: "SOURCE_CHECK" | "EXECUTION_ORIGIN" | "JOINT_TEST" | "JOIN" };
export type WorkflowLayout = { position?: { x: number; y: number }; width?: number; height?: number };
type WorkflowElement = { id: string; name: string; layout?: WorkflowLayout };
export type WorkflowNode = WorkflowElement & { stageId: string; kindVersion: 1; needs: string[] } & Parameters;
export type WorkflowGraph = { stages: WorkflowElement[]; nodes: WorkflowNode[] };
export type Definition = { name: string; subject: Subject; graph: WorkflowGraph };

const identifier = (value: string) => typeof value === "string" && /^[a-zA-Z][a-zA-Z0-9_-]{0,31}$/.test(value);
export const validName = (name: string) => typeof name === "string" && templateName(name) && !/[\u2028\u2029]/u.test(name);
const validCount = (value: number | string, max: number) => typeof value === "number" && Number.isSafeInteger(value) && value >= 1 && value <= max;

export function defaultParameters(kind: NodeKind): Parameters {
  switch (kind) {
    case "PIPELINE": return { kind, mode: "OBSERVE" };
    case "CODE_REVIEW": return { kind, minimumReviews: 1 };
    case "APPROVAL": return { kind, timeoutHours: 24 };
    case "SECURITY_CHECK": return { kind, reportType: "STATIC_ANALYSIS" };
    case "JIRA_SYNC": return { kind, direction: "PULL" };
    case "JIRA_TRANSITION": return { kind, targetStatus: "" };
    case "SHADOW_BRANCH": return { kind, base: "TARGET" };
    default: return { kind };
  }
}

export function nextId(prefix: "s" | "n", rows: { id: string }[]) {
  let i = 1;
  while (rows.some(item => item.id === prefix + i)) i++;
  return prefix + i;
}

export const maxExtent = 16384;
export const maxOffset = 100000;
function validLayout(layout?: WorkflowLayout) {
  if (layout === undefined) return true;
  if (!layout || typeof layout !== "object" || !Object.keys(layout).length) return false;
  return Object.entries(layout).every(([key, v]) => {
    if (key === "width" || key === "height") return typeof v === "number" && validCount(v, maxExtent);
    return key === "position" && v && typeof v === "object" && Object.keys(v).length === 2 &&
      [v.x, v.y].every(n => Number.isSafeInteger(n) && Math.abs(n) <= maxOffset);
  });
}

export function withLayout<T extends WorkflowElement>(item: T, layout: WorkflowLayout): T {
  const next = { ...item };
  if (layout.position || layout.width || layout.height) next.layout = layout;
  else delete next.layout;
  return next;
}

export function autoPosition<T extends WorkflowElement>(item: T): T {
  if (!item.layout?.position) return item;
  const layout = { ...item.layout };
  delete layout.position;
  return withLayout(item, layout);
}

function validParameters(node: WorkflowNode) {
  const pinned = node.kind === "PIPELINE" && node.pipelineRevision !== undefined;
  if (pinned && (node.mode !== "INVOKE" || !node.pipelineId || !validPipelinePin(node.pipelineRevision!))) return false;
  const fields = Object.keys(node).length - Number(node.layout !== undefined) - Number(pinned);
  switch (node.kind) {
    case "PIPELINE":
      return (node.mode === "OBSERVE" || node.mode === "INVOKE") &&
        (node.pipelineId === undefined ? fields === 7 : fields === 8 &&
          typeof node.pipelineId === "string" && /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(node.pipelineId));
    case "CODE_REVIEW": return fields === 7 && validCount(node.minimumReviews, 8);
    case "APPROVAL": return fields === 7 && validCount(node.timeoutHours, 168);
    case "SECURITY_CHECK": return fields === 7 &&
      (node.reportType === "STATIC_ANALYSIS" || node.reportType === "DEPENDENCY_RISK");
    case "JIRA_SYNC": return fields === 7 && (node.direction === "PULL" || node.direction === "PUSH");
    case "JIRA_TRANSITION": return fields === 7 && validName(node.targetStatus);
    case "SHADOW_BRANCH": return fields === 7 && (node.base === "TARGET" || node.base === "SOURCE");
    default: return nodeKinds.includes(node.kind) && fields === 6;
  }
}

// Across-stage edges are explicit. Neighbouring columns never imply a dependency.
export function draftIssue(graph: WorkflowGraph) {
  if (!graph || Object.keys(graph).length !== 2 || !Array.isArray(graph.stages) || !validCount(graph.stages.length, 12) ||
      !Array.isArray(graph.nodes) || graph.nodes.length > 48) return "size";
  const stages = new Map<string, number>();
  const names = new Set<string>();
  for (const [i, stage] of graph.stages.entries()) {
    if (!stage || Object.keys(stage).length !== (stage.layout === undefined ? 2 : 3) ||
        !validLayout(stage.layout) || !identifier(stage.id) || stages.has(stage.id)) return "invalid";
    if (!validName(stage.name)) return "names";
    if (names.has(stage.name)) return "stageUnique";
    stages.set(stage.id, i);
    names.add(stage.name);
  }
  const pinned = new Map<string, PipelinePin>();
  const positions = new Map<string, number>();
  let total = 0;
  for (const node of graph.nodes) {
    if (!node || !identifier(node.id) || positions.has(node.id) || node.kindVersion !== 1 || !stages.has(node.stageId)) return "invalid";
    if (!validName(node.name)) return "names";
    if (!validLayout(node.layout) || !validParameters(node)) return "parameters";
    if (node.kind === "PIPELINE" && node.pipelineRevision && node.pipelineId) {
      if (pinned.has(node.pipelineId) && !samePipelinePin(pinned.get(node.pipelineId), node.pipelineRevision)) return "parameters";
      pinned.set(node.pipelineId, node.pipelineRevision);
    }
    if (!Array.isArray(node.needs) || node.needs.length > 8 || new Set(node.needs).size !== node.needs.length) return "dependencies";
    positions.set(node.id, stages.get(node.stageId)!);
    total += node.needs.length;
  }
  if (total > 128 || graph.nodes.some(node => node.needs.some(id =>
    !positions.has(id) || positions.get(id)! >= positions.get(node.id)!))) return "dependencies";
}

export function activationIssue(graph: WorkflowGraph) {
  if (graph.stages.some(stage => !graph.nodes.some(node => node.stageId === stage.id))) return "emptyStage";
  if (graph.nodes.some(node => node.kind === "JOIN" && node.needs.length < 2)) return "joinInputs";
  if (graph.nodes.some(node => node.stageId !== graph.stages[0]!.id && !node.needs.length)) return "connect";
  const used = new Set(graph.nodes.flatMap(node => node.needs));
  if (graph.nodes.filter(node => !used.has(node.id)).length !== 1) return "terminal";
}

export function connectionIssue({ stages, nodes }: WorkflowGraph, from: WorkflowNode, to: WorkflowNode) {
  if (stages.findIndex(s => s.id === from.stageId) >= stages.findIndex(s => s.id === to.stageId)) return "edgeOrder";
  if (to.needs.includes(from.id)) return "edgeExists";
  if (to.needs.length >= 8 || nodes.reduce((sum, n) => sum + n.needs.length, 0) >= 128) return "edgeLimit";
}

function sameLayout(a?: WorkflowLayout, b?: WorkflowLayout) {
  return a?.position?.x === b?.position?.x && a?.position?.y === b?.position?.y &&
    a?.width === b?.width && a?.height === b?.height;
}

export function sameDefinition(a: WorkflowGraph, b: WorkflowGraph) {
  return a.stages.length === b.stages.length && a.nodes.length === b.nodes.length &&
    a.stages.every((s, i) => s.id === b.stages[i]?.id && s.name === b.stages[i]?.name && sameLayout(s.layout, b.stages[i]?.layout)) &&
    a.nodes.every((node, i) => {
      const other = b.nodes[i]!;
      return Object.keys(node).length === Object.keys(other).length && Object.entries(node).every(([key, value]) =>
        key === "needs" ? node.needs.length === other.needs.length && node.needs.every((id, j) => id === other.needs[j])
          : key === "pipelineRevision" ? node.kind === "PIPELINE" && other.kind === "PIPELINE" && samePipelinePin(node.pipelineRevision, other.pipelineRevision)
          : key === "layout" ? sameLayout(node.layout, other.layout) : value === other[key as keyof WorkflowNode]);
    });
}

// Compare stable graph IDs. A new stage at the beginning must not make
// every following stage look moved. Explicit inputs alone define edges.
export type WorkflowDifference = {
  id: string; element: "stage" | "node"; change: "added" | "removed" | "edited";
  fields: ("name" | "order" | "layout" | "stage" | "kind" | "needs" | "parameters")[];
};

function sameParameters(a: WorkflowNode, b: WorkflowNode) {
  switch (a.kind) {
    case "PIPELINE": return b.kind === a.kind && a.mode === b.mode && a.pipelineId === b.pipelineId &&
      samePipelinePin(a.pipelineRevision, b.pipelineRevision);
    case "JIRA_SYNC": return b.kind === a.kind && a.direction === b.direction;
    case "JIRA_TRANSITION": return b.kind === a.kind && a.targetStatus === b.targetStatus;
    case "SHADOW_BRANCH": return b.kind === a.kind && a.base === b.base;
    case "CODE_REVIEW": return b.kind === a.kind && a.minimumReviews === b.minimumReviews;
    case "SECURITY_CHECK": return b.kind === a.kind && a.reportType === b.reportType;
    case "APPROVAL": return b.kind === a.kind && a.timeoutHours === b.timeoutHours;
    default: return a.kind === b.kind;
  }
}

export function workflowDifferences(before: WorkflowGraph, after: WorkflowGraph): WorkflowDifference[] {
  const changes: WorkflowDifference[] = [];
  function compare(element: WorkflowDifference["element"], left: WorkflowElement[], right: WorkflowElement[]) {
    const old = new Map(left.map(item => [item.id, item]));
    const next = new Map(right.map(item => [item.id, item]));
    const order = left.filter(item => next.has(item.id));
    let index = 0;
    for (const b of right) {
      const a = old.get(b.id);
      if (!a) {
        changes.push({ id: b.id, element, change: "added", fields: [] });
        continue;
      }
      const fields: WorkflowDifference["fields"] = [];
      if (a.name !== b.name) fields.push("name");
      if (order[index++]?.id !== b.id) fields.push("order");
      if (!sameLayout(a.layout, b.layout)) fields.push("layout");
      if (element === "node") {
        const from = a as WorkflowNode;
        const to = b as WorkflowNode;
        if (from.stageId !== to.stageId) fields.push("stage");
        if (from.kind !== to.kind || from.kindVersion !== to.kindVersion) fields.push("kind");
        if (!sameParameters(from, to)) fields.push("parameters");
        if (from.needs.length !== to.needs.length || from.needs.some((id, i) => id !== to.needs[i])) fields.push("needs");
      }
      if (fields.length) changes.push({ id: b.id, element, change: "edited", fields });
    }
    for (const { id } of left) {
      if (!next.has(id)) changes.push({ id, element, change: "removed", fields: [] });
    }
  }
  compare("node", before.nodes, after.nodes);
  compare("stage", before.stages, after.stages);
  return changes;
}

export const presets = ["blank", "daily", "release", "hotfix"] as const;
export type Preset = typeof presets[number];
type StageKey = "start" | "sync" | "branch" | "checks" | "join" | "decision" | "finish";
const examples: Record<Preset, { subject: Subject; stages: [StageKey, ...NodeKind[]][] }> = {
  blank: { subject: "REQUIREMENT", stages: [["start"]] },
  daily: { subject: "REQUIREMENT", stages: [["start", "SOURCE_CHECK"], ["checks", "PIPELINE", "CODE_REVIEW"], ["join", "JOIN"]] },
  release: { subject: "RELEASE", stages: [
    ["sync", "JIRA_SYNC"], ["branch", "SHADOW_BRANCH"], ["checks", "PIPELINE", "CODE_REVIEW"],
    ["join", "JOIN"], ["decision", "APPROVAL"], ["finish", "JIRA_TRANSITION"]
  ] },
  hotfix: { subject: "CHANGE", stages: [["checks", "PIPELINE", "EXECUTION_ORIGIN"], ["decision", "APPROVAL"]] }
};

// Only the examples wire successive stages together. Edits never add implicit edges.
export function example(preset: Preset, label: (key: `stage.${StageKey}` | `preset.${Preset}` | `kind.${NodeKind}` | "acceptance") => string): Definition {
  const { subject, stages } = examples[preset];
  const graph: WorkflowGraph = { stages: [], nodes: [] };
  let needs: string[] = [];
  for (const [key, ...types] of stages) {
    const stageId = nextId("s", graph.stages);
    graph.stages.push({ id: stageId, name: label(`stage.${key}`) });
    const previous = needs;
    needs = types.map(kind => {
      const id = nextId("n", graph.nodes);
      const params = defaultParameters(kind);
      if (params.kind === "JIRA_TRANSITION") params.targetStatus = label("acceptance");
      if (params.kind === "APPROVAL" && preset === "hotfix") params.timeoutHours = 2;
      graph.nodes.push({ id, stageId, name: label(`kind.${kind}`), kindVersion: 1, needs: [...previous], ...params });
      return id;
    });
  }
  return { name: preset === "blank" ? "" : label(`preset.${preset}`), subject, graph };
}

export function canReorder(graph: WorkflowGraph, stages: WorkflowGraph["stages"]) {
  const stage = new Map(stages.map((s, i) => [s.id, i]));
  const index = new Map(graph.nodes.map(n => [n.id, stage.get(n.stageId)!]));
  return graph.nodes.every(n => n.needs.every(id => index.get(id)! < index.get(n.id)!));
}

// The inspector and canvas apply exactly the same rule to both ends of every edge.
export function relocateNode(graph: WorkflowGraph, id: string, stageId: string) {
  if (!graph.stages.some(s => s.id === stageId) || !graph.nodes.some(n => n.id === id)) return;
  const next = { stages: graph.stages, nodes: graph.nodes.map(n => n.id === id ? autoPosition({ ...n, stageId }) : n) };
  return canReorder(next, next.stages) ? next : undefined;
}
