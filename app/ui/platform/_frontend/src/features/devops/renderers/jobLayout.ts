import type { WorkflowEdgeJSON, WorkflowJSON } from "@flowgram.ai/free-layout-editor";

export type JobDependency = { id: string; after: string[] };
export type JobLane = { lane: number; bend: number };
type Layout = { columns: { jobs: JobDependency[] }[]; dense: boolean; detailed?: boolean };

const regularStride = 236;
const compactRunStride = 170;

// Budget 85% of the column pitch (card and connector) for legibility.
// A narrower panel gets the same dependencies in the grouped task list.
export function runGraphDensity(width: number, columns: number) {
  if (width < 680 || width < columns * compactRunStride * .85) return "list";
  return width < columns * regularStride * .85 ? "compact" : "regular";
}

// Each edge keeps its real endpoints. Only dependencies spanning intervening
// columns use lanes outside the cards, with shorter spans nearest the rows.
export function jobLayout({ columns, dense, detailed }: Layout): WorkflowJSON {
  const nodes: WorkflowJSON["nodes"] = [];
  const edges: WorkflowEdgeJSON[] = [];
  const rows = Math.max(...columns.map(c => c.jobs.length));
  const firstRow = 38;
  const stride = dense ? (detailed ? compactRunStride : 157) : regularStride;
  const spacing = detailed ? 132 : 50;
  const labels = columns.map((_, column) => ({ x: column * stride, y: 0 }));
  const parents = new Set(columns.flatMap(c => c.jobs.flatMap(j => j.after)));
  const cells = new Map<string, { column: number; row: number }>();
  const bridges: { edge: WorkflowEdgeJSON; span: number; offset: number }[] = [];
  for (const [column, group] of columns.entries()) {
    const position = labels[column]!;
    nodes.push({ type: "label", id: "column-" + column, meta: { position } });
    for (const [index, job] of group.jobs.entries()) {
      const row = index + (rows - group.jobs.length) / 2;
      cells.set(job.id, { column, row });
      const type = !job.after.length ? "start" : parents.has(job.id) ? "work" : "end";
      nodes.push({ id: job.id, type, meta: { position: { x: position.x, y: firstRow + row * spacing } } });
      for (const parent of job.after) {
        const edge = { sourceNodeID: parent, targetNodeID: job.id };
        edges.push(edge);
        const source = cells.get(parent)!;
        const span = column - source.column;
        if (span > 1) bridges.push({ edge, span, offset: source.row + row - (rows - 1) });
      }
    }
  }
  let above = 0, below = 0;
  const bottom = firstRow + (rows - 1) * spacing + (detailed ? 112 : 38);
  const laneSpacing = 10;
  for (const { edge, offset } of bridges.sort((a, b) => a.span - b.span)) {
    const top = offset < 0 || (offset === 0 && above <= below);
    const track = top ? above++ : below++;
    const gap = 14 + track * laneSpacing;
    edge.data = {
      lane: top ? firstRow - gap : bottom + gap,
      bend: Math.max(7, (dense ? 10 : 16) - 2 * track)
    } satisfies JobLane;
  }
  // Reserve headroom for upper lanes so fitting and zooming keep labels clear.
  if (above) for (const label of labels) label.y -= above * laneSpacing + 4;
  return { nodes, edges };
}
