import type { WorkflowEdgeJSON, WorkflowJSON } from "@flowgram.ai/free-layout-editor";

export type JobDependency = { id: string; after: string[] };
export type JobLane = { lane: number; bend: number; lead?: number } |
  { lane?: undefined; bend?: undefined; lead: number };
export type Size = { width: number; height: number };
type StageFrame = Size & { cards: (Size & { top: number })[] };
type Layout = { columns: { jobs: JobDependency[]; frame?: StageFrame }[]; dense: boolean; detailed?: boolean; modeling?: boolean };

const regularStride = 236;
const compactRunStride = 170;
// An editor card has room for its port labels, two parameter rows and the action strip.
// Keep the port axis fixed as cards collapse or expand.
const stageGap = 26;
const stagePadding = 16;
const defaultCardWidth = 224;

// A stage encloses its widest card. Round up to avoid subpixel port alignment
// and cap unbounded names so that one field cannot consume the whole viewport.
export function modelCardWidth(required: number) {
  return Math.min(360, Math.max(defaultCardWidth, Math.ceil(required / 8) * 8));
}
const modelRow = 182;
const singleRowHeight = 114;

export function stageWidth(card = defaultCardWidth) {
  return card + 2 * stagePadding;
}

// Anchor the top left corner. Growing a card pushes only lower siblings
// down, and a stage can never be smaller than the cards it contains.
export function modelFrame(required: number, requested: Size | undefined,
  jobs: { twoRows?: boolean; requested?: Size }[]): StageFrame {
  const minWidth = modelCardWidth(required);
  let top = 54;
  const cards = jobs.map(job => {
    const minHeight = singleRowHeight + (job.twoRows ? 28 : 0);
    const width = Math.max(minWidth, job.requested?.width ?? 0);
    const height = Math.max(minHeight, job.requested?.height ?? 0);
    const card = { top, width, height };
    top += modelRow + height - minHeight;
    return card;
  });
  const last = cards.at(-1);
  const bottom = last ? last.top + last.height : 54 + singleRowHeight;
  return {
    cards, width: Math.max(stageWidth(Math.max(minWidth, ...cards.map(c => c.width))), requested?.width ?? 0),
    height: Math.max(bottom + 24, requested?.height ?? 0)
  };
}

// Budget 85% of the column pitch (card and connector) for legibility.
// A narrower panel gets the same dependencies in the grouped task list.
export function runGraphDensity(width: number, columns: number) {
  if (width < 680 || width < columns * compactRunStride * .85) return "list";
  return width < columns * regularStride * .85 ? "compact" : "regular";
}

// Each edge keeps its real endpoints. Only dependencies spanning intervening
// columns use lanes outside the cards, with shorter spans nearest the rows.
export function jobLayout({ columns, dense, detailed, modeling }: Layout): WorkflowJSON {
  const nodes: WorkflowJSON["nodes"] = [];
  const edges: WorkflowEdgeJSON[] = [];
  const rows = Math.max(...columns.map(c => c.jobs.length));
  const frames = modeling ? columns.map(c => c.frame ?? modelFrame(0, undefined, c.jobs.map(() => ({})))) : [];
  const firstRow = 38;
  const stride = dense ? (detailed ? compactRunStride : 157) : regularStride;
  const spacing = detailed ? 132 : 50;
  // The SDK positions from the top centre. Keep the left edge of the first
  // stage fixed when its content grows, and move later stages by the delta.
  let left = -defaultCardWidth / 2 - stagePadding;
  const labels = columns.map((group, column) => {
    if (!modeling) return { x: column * stride, y: 0 };
    const { width } = frames[column]!;
    const x = left + width / 2;
    left += width + stageGap;
    return { x, y: (rows - Math.max(1, group.jobs.length)) * modelRow / 2 };
  });
  const parents = new Set(columns.flatMap(c => c.jobs.flatMap(j => j.after)));
  const cells = new Map<string, { column: number; row: number; lead: number }>();
  const bridges: { edge: WorkflowEdgeJSON; span: number; offset: number }[] = [];
  for (const [column, group] of columns.entries()) {
    const position = labels[column]!;
    const frame = frames[column];
    nodes.push({
      type: "label", id: "column-" + column, meta: { position },
      ...(frame && { data: { width: frame.width, height: frame.height } })
    });
    for (const [index, job] of group.jobs.entries()) {
      const row = index + (rows - group.jobs.length) / 2;
      const card = frame?.cards[index];
      // A line leaving a narrow card must clear its widest sibling before turning.
      const lead = card && frame ? frame.width - stageWidth(card.width) : 0;
      cells.set(job.id, { column, row, lead });
      const type = !job.after.length ? "start" : parents.has(job.id) ? "work" : "end";
      const x = position.x - lead / 2;
      const y = card ? position.y + card.top : firstRow + row * spacing;
      nodes.push({ id: job.id, type, meta: { position: { x, y } } });
      for (const parent of job.after) {
        const source = cells.get(parent)!;
        const edge: WorkflowEdgeJSON = { sourceNodeID: parent, targetNodeID: job.id };
        if (source.lead) edge.data = { lead: source.lead };
        edges.push(edge);
        const span = column - source.column;
        if (span > 1) bridges.push({ edge, span, offset: source.row + row - (rows - 1) });
      }
    }
  }
  let above = 0, below = 0;
  const bottom = modeling ? Math.max(...frames.map((f, i) => labels[i]!.y + f.height)) :
    firstRow + (rows - 1) * spacing + (detailed ? 112 : 38);
  const laneSpacing = 10;
  for (const { edge, offset } of bridges.sort((a, b) => a.span - b.span)) {
    const top = offset < 0 || (offset === 0 && above <= below);
    const track = top ? above++ : below++;
    const gap = 14 + track * laneSpacing;
    edge.data = {
      ...edge.data, lane: top ? (modeling ? 0 : firstRow) - gap : bottom + gap,
      bend: Math.max(7, (dense ? 10 : 16) - 2 * track)
    } satisfies JobLane;
  }
  // Reserve headroom for upper lanes so fitting and zooming keep labels clear.
  if (!modeling && above) for (const label of labels) label.y -= above * laneSpacing + 4;
  return { nodes, edges };
}

export function modelingBounds(layout: WorkflowJSON) {
  const tracks = layout.edges.flatMap(e => typeof e.data?.lane === "number" ? [e.data.lane] : []);
  const labels = layout.nodes.filter(n => n.type === "label");
  const left = Math.min(...labels.map(n => n.meta!.position!.x - n.data!.width / 2));
  const top = Math.min(0, ...tracks);
  const right = Math.max(...labels.map(n => n.meta!.position!.x + n.data!.width / 2));
  const bottom = Math.max(...labels.map(n => n.meta!.position!.y + n.data!.height), ...tracks);
  return { left, top, width: right - left, height: bottom - top };
}


// Reserve space in screen pixels for the floating toolbar and zoom controls.
// The SDK clamps zoom after centering, so its floor must admit this exact scale.
export function modelingFit(bounds: Size, viewport: Size) {
  const zoom = Math.min(1, Math.max(1, viewport.width - 40) / bounds.width,
    Math.max(1, viewport.height - 120) / bounds.height);
  return { zoom, minZoom: Math.min(.45, zoom) };
}
