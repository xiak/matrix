"use client";

import { createContext, useCallback, useContext, useId, useLayoutEffect, useRef, useState, type ReactNode, type RefObject } from "react";
import { createRoot, type Root } from "react-dom/client";
import { LayoutGrid, Minus, Plus, Scan } from "lucide-react";
import { useTranslations } from "next-intl";
import { EditorRenderer, FlowRendererKey, FreeLayoutEditorProvider, ProtectWheelArea, Rectangle, WorkflowNodeRenderer, useClientContext,
  usePlaygroundTools, type IPoint, type WorkflowLineEntity, type WorkflowLineRenderContribution,
  type WorkflowNodeProps, type WorkflowNodeRegistry } from "@flowgram.ai/free-layout-editor";
import { LINE_PADDING } from "@flowgram.ai/free-lines-plugin";
import "@flowgram.ai/free-layout-editor/index.css";
import { Button } from "@ui/xiak";
import { jobLayout, modelFrame, modelingBounds, modelingFit, type JobDependency, type JobLane, type Placements, type Size } from "./jobLayout";
import { useStageDrag, type StageDrag } from "./useStageDrag";
import styles from "./PipelineRun.module.css";

type Job = JobDependency & { state: string; content: ReactNode; wire?: string; twoRows?: boolean; requested?: Size; frame?: Size };
export type TextWidth = (text: string, size?: number) => number;
type Column = {
  name: string; stageId?: string; heading?: ReactNode; jobs: Job[];
  measure?(text: TextWidth): number; requested?: Size; frame?: ReturnType<typeof modelFrame>;
};
export type Camera = { scrollX: number; scrollY: number; zoom: number };
type Diagram = {
  columns: Column[]; dense: boolean; hidden: boolean; detailed?: boolean; directTo?: string; graphLabel?: string;
  modeling?: RefObject<Camera | undefined>; panHint?: string;
  placements?: Placements; stageDrag?: StageDrag;
};
type GraphProps = Diagram & { labels: { graph: string; zoom: string; out: string; reset: string; in: string; fit: string } };
type View = GraphProps & { byId: Map<string, Job> };
const Graph = createContext<View | null>(null);

// Include predecessors and descendants, without pulling in unrelated siblings.
export function trace(jobs: JobDependency[], focus: string) {
  const path = new Set([focus]);
  for (const job of jobs) if (job.after.some(id => path.has(id))) path.add(job.id);
  const upstream = new Set([focus]);
  for (const job of [...jobs].reverse()) {
    if (upstream.has(job.id)) for (const parent of job.after) { upstream.add(parent); path.add(parent); }
  }
  return path;
}

const registry: WorkflowNodeRegistry[] = [
  { type: "label", meta: { defaultPorts: [], selectable: false } },
  { type: "start", meta: { defaultPorts: [{ type: "output" }] } },
  { type: "work", meta: { defaultPorts: [{ type: "input" }, { type: "output" }] } },
  { type: "end", meta: { defaultPorts: [{ type: "input" }] } }
];

// Stay in FlowGram coordinates so the path, hit area and arrow zoom together.
class CrossColumnLine implements WorkflowLineRenderContribution {
  static type = "cross-column";
  path = "";
  bounds = new Rectangle();
  private points: IPoint[] = [];
  constructor(readonly entity: WorkflowLineEntity) {}

  update({ fromPos, toPos }: { fromPos: IPoint; toPos: IPoint }) {
    const { lane, bend, lead = 0 }: JobLane = this.entity.lineData;
    const { shrink } = this.entity.uiState;
    const x1 = fromPos.x + shrink, x2 = toPos.x - shrink;
    const y1 = fromPos.y, y2 = toPos.y;
    const left = LINE_PADDING, right = x2 - x1 + LINE_PADDING;
    const start = x1 + lead;
    if (lane === undefined) {
      const top = Math.min(y1, y2);
      const a = y1 - top + LINE_PADDING, b = y2 - top + LINE_PADDING;
      const mid = (left + lead + right) / 2;
      this.bounds = new Rectangle(x1, top, x2 - x1, Math.abs(y2 - y1));
      this.path = `M ${left} ${a} H ${left + lead} C ${mid} ${a} ${mid} ${b} ${right} ${b}`;
      this.points = [fromPos, { x: start, y: y1 }, toPos];
      return;
    }
    const top = Math.min(y1, y2, lane);
    this.bounds = new Rectangle(x1, top, x2 - x1, Math.max(y1, y2, lane) - top);
    this.points = [
      { x: x1, y: y1 }, { x: start + bend, y: y1 }, { x: start + bend, y: lane },
      { x: x2 - bend, y: lane }, { x: x2 - bend, y: y2 }, { x: x2, y: y2 }
    ];
    const turn = left + lead + bend;
    const a = y1 - top + LINE_PADDING, b = y2 - top + LINE_PADDING, rail = lane - top + LINE_PADDING;
    const r = lane < y1 ? -6 : 6;
    this.path = `M ${left} ${a} H ${left + lead} Q ${turn} ${a} ${turn} ${a + r} V ${rail - r}` +
      ` Q ${turn} ${rail} ${turn + 6} ${rail} H ${right - bend - 6}` +
      ` Q ${right - bend} ${rail} ${right - bend} ${rail - r} V ${b + r}` +
      ` Q ${right - bend} ${b} ${right} ${b}`;
  }

  calcDistance({ x, y }: IPoint) {
    let distance = Infinity;
    for (let i = 1; i < this.points.length; i++) {
      const a = this.points[i - 1]!, b = this.points[i]!;
      const dx = Math.max(0, Math.min(a.x, b.x) - x, x - Math.max(a.x, b.x));
      const dy = Math.max(0, Math.min(a.y, b.y) - y, y - Math.max(a.y, b.y));
      distance = Math.min(distance, Math.hypot(dx, dy));
    }
    return distance;
  }
}

// Every dependency enters from the left. A short stem joins the tip to
// the curve even when the last dash ends before the input.
function JobArrow({ id, pos, hide }: { id: string; pos: { x: number; y: number }; hide?: boolean }) {
  if (hide) return null;
  return <path transform={`translate(${pos.x} ${pos.y})`} fill={`url(#${id})`}
    d="M-4 -.7 H-2.5 V-3 L3 0 -2.5 3 V.7 H-4 Z" />;
}

// FlowGram owns the outer frame and does not forward DOM attributes. Let it
// measure a content-sized frame around the live width of this stage.
function modelContent(content: ReactNode, frame?: Size) {
  if (!frame) return content;
  return <div className={styles.modelContent} data-frame-height={frame.height} ref={el => {
    el?.style.setProperty("--model-width", frame.width + "px");
    el?.style.setProperty("--model-height", frame.height + "px");
  }}>
    {content}
  </div>;
}

function GraphNode({ node }: WorkflowNodeProps) {
  const { columns, byId, hidden } = useContext(Graph)!;
  const job = byId.get(node.id);
  if (!job) {
    const column = columns[Number(node.id.slice(7))];
    return column && <WorkflowNodeRenderer className={styles.columnLabel} node={node}>
      {modelContent(column.heading ?? <><strong>{column.name}</strong><span>{column.jobs.length}</span></>,
        column.frame)}
    </WorkflowNodeRenderer>;
  }
  return <WorkflowNodeRenderer node={node} className={styles.jobFrame} portClassName={styles.pin}>
    {!hidden && modelContent(job.content, job.frame)}
  </WorkflowNodeRenderer>;
}

function JobCanvas({ fitted, bounds, layout }: {
  fitted: boolean; bounds?: Rectangle; layout?: ReturnType<typeof jobLayout>;
}) {
  const ctx = useClientContext();
  const { byId, hidden, labels, directTo, modeling, panHint, stageDrag } = useContext(Graph)!;
  const { zoom, zoomin, zoomout } = usePlaygroundTools({ minZoom: .45, maxZoom: 1.6 });
  const [active, focus] = useState("");
  const graph = useRef<HTMLDivElement>(null);
  const { start, nudge, moving, swallow: swallowRef } = useStageDrag(graph, layout, stageDrag);
  const arranging = useRef(false);
  const instructions = useId();
  const grab = useRef<{ id: number; left: number; top: number }>(undefined);
  const pan = useCallback((dx: number, dy: number) => {
    const config = ctx.playground.config;
    const { scrollX, scrollY } = config.scrollData;
    void config.scroll({ scrollX: scrollX + dx, scrollY: scrollY + dy }, false);
  }, [ctx]);
  const reveal = useCallback((target: Element) => {
    const host = graph.current;
    if (!host) return;
    const screen = host.getBoundingClientRect(), box = target.getBoundingClientRect();
    const dx = Math.min(0, box.left - screen.left - 20) || Math.max(0, box.right - screen.right + 20);
    const dy = Math.min(0, box.top - screen.top - 60) || Math.max(0, box.bottom - screen.bottom + 56);
    if (dx || dy) pan(dx, dy);
  }, [pan]);
  // Move the live entities, keeping folded cards, input focus and the current
  // camera. Replacing the graph here would discard all three on every rename.
  useLayoutEffect(() => {
    if (!layout || !fitted || moving.current) return;
    for (const { id, meta } of layout.nodes) {
      const node = ctx.document.getNode(id);
      if (node && meta?.position && (node.transform.position.x !== meta.position.x ||
          node.transform.position.y !== meta.position.y)) {
        node.transform.position = meta.position;
      }
    }
    const routes = new Map(layout.edges.map(e => [e.sourceNodeID + "/" + e.targetNodeID, e.data]));
    for (const line of ctx.document.linesManager.getAllLines()) {
      const route = routes.get(line.info.from + "/" + line.info.to);
      if (line.lineData?.lane !== route?.lane || line.lineData?.lead !== route?.lead) {
        line.lineData = route;
        line.fireRender();
      }
    }
  }, [ctx, layout, fitted, moving]);
  useLayoutEffect(() => {
    if (!modeling || !directTo || !fitted) return;
    const item = graph.current?.querySelector('[data-job="' + directTo + '"]');
    if (item) reveal(item);
  }, [modeling, directTo, fitted, reveal]);
  useLayoutEffect(() => {
    if (modeling) {
      const config = ctx.playground.config;
      // Opening the inspector changes width, not the viewport origin.
      const size = new ResizeObserver(() => ctx.playground.resize(undefined, false));
      size.observe(graph.current!);
      return () => {
        size.disconnect();
        // A discarded initial render has no user pan to restore.
        if (fitted) modeling.current = { ...config.scrollData, zoom: config.zoom };
      };
    }
    const resize = ctx.playground.onResize(() => { void ctx.tools.fitView(false); });
    return () => resize.dispose();
  }, [ctx, modeling, fitted]);
  const fit = useCallback(() => {
    if (!bounds) return void ctx.tools.fitView(false);
    const config = ctx.playground.config;
    const { zoom, minZoom } = modelingFit(bounds, config.getViewport(false));
    config.updateConfig({ minZoom });
    void config.scrollToView({ bounds, zoom, scrollToCenter: true, easing: false });
  }, [bounds, ctx]);
  useLayoutEffect(() => {
    if (!arranging.current) return;
    arranging.current = false;
    fit();
  }, [fit]);
  useLayoutEffect(() => {
    const path = active && !directTo ? trace([...byId.values()], active) : null;
    function mark() {
      for (const line of ctx.document.linesManager.getAllLines()) {
        const { from, to } = line.info;
        if (!from || !to) continue;
        const target = byId.get(to);
        if (!target) continue;
        // Give each input one arrowhead. A later, idle edge must not cover
        // the highlighted path at a merge.
        const incoming = path?.has(to) ? target.after.find(id => path.has(id)) : undefined;
        const wire = byId.get(from)?.wire;
        line.updateUIState(wire ? {
          hideArrow: true, lockedColor: wire, strokeWidth: directTo === to ? 2.6 : 1.8
        } : {
          hideArrow: (incoming ?? target.after[0]) !== from,
          className: target.state === "blocked" ? styles.inactive : undefined,
          lockedColor: directTo === to || (path?.has(from) && path.has(to)) ? "var(--xiak-color-accent-text)" :
            target.state === "blocked" ? "var(--xiak-color-border-control)" : ""
        });
      }
    }
    mark();
    const loaded = ctx.document.onLoaded(mark);
    return () => loaded.dispose();
  }, [ctx, active, byId, directTo]);
  function point(target: EventTarget | null) {
    if (directTo || modeling) return;
    focus(target instanceof Element ? target.closest<HTMLElement>("[data-job]")?.dataset.job ?? "" : "");
  }
  return <div ref={graph} className={styles.graph} role="region" aria-label={labels.graph} aria-busy={!fitted} data-job-diagram={hidden ? undefined : ""}
    tabIndex={modeling ? 0 : undefined} aria-describedby={panHint ? instructions : undefined}
    onDragStartCapture={modeling ? e => {
      // The SDK's default HTML draggable wraps everything, including fields.
      // Only the two title handles below may initiate a node drag.
      if (!(e.target as Element).closest("input,textarea")) e.preventDefault();
      e.stopPropagation();
    } : undefined}
    onClickCapture={modeling ? e => {
      if (swallowRef.current && e.detail) { e.stopPropagation(); swallowRef.current = false; }
    } : undefined}
    onFocusCapture={modeling ? e => {
      const item = e.target.closest("[data-job],[data-stage-header]");
      if (item && e.target.matches(":focus-visible")) reveal(item);
    } : undefined}
    onPointerDownCapture={modeling ? e => {
      if (start(e)) return;
      // React menu portals bubble through this component even though they are outside the canvas.
      if (!e.isPrimary || e.button !== 0 || !e.currentTarget.contains(e.target as Node) ||
          (e.target as Element).closest("button,input,select,label,[data-job],[data-stage-header]")) return;
      e.stopPropagation();
      e.currentTarget.focus({ preventScroll: true });
      e.currentTarget.setPointerCapture(e.pointerId);
      const { scrollX, scrollY } = ctx.playground.config.scrollData;
      grab.current = { id: e.pointerId, left: e.clientX + scrollX, top: e.clientY + scrollY };
    } : undefined}
    onPointerMoveCapture={modeling ? e => {
      const origin = grab.current;
      if (origin?.id !== e.pointerId) return;
      e.stopPropagation();
      void ctx.playground.config.scroll({ scrollX: origin.left - e.clientX, scrollY: origin.top - e.clientY }, false);
    } : undefined}
    onLostPointerCapture={modeling ? () => { grab.current = undefined; } : undefined}
    onKeyDownCapture={modeling ? e => {
      nudge(e);
      if (e.target !== e.currentTarget) return;
      const step = { ArrowUp: [0, -100], ArrowDown: [0, 100], ArrowLeft: [-120, 0], ArrowRight: [120, 0] }[e.key];
      if (!step) return;
      e.preventDefault();
      e.stopPropagation();
      pan(step[0]!, step[1]!);
    } : undefined}
    onPointerOver={e => point(e.target)} onPointerLeave={() => focus("")}
    onFocus={e => point(e.target)} onBlur={e => point(e.relatedTarget)}>
    {panHint && <span hidden id={instructions}>{panHint}</span>}
    <div className={styles.world}><EditorRenderer /></div>
    <div className={styles.zoom} role="group" aria-label={labels.zoom}>
      <Button variant="ghost" size="small" aria-label={labels.out} disabled={zoom <= ctx.playground.config.config.minZoom} onClick={() => zoomout(false)}><Minus /></Button>
      <Button variant="ghost" size="small" aria-label={labels.reset} onClick={() => ctx.playground.config.updateZoom(1, false)}>
        {Math.round(zoom * 100)}%
      </Button>
      <Button variant="ghost" size="small" aria-label={labels.in} disabled={zoom >= 1.6} onClick={() => zoomin(false)}><Plus /></Button>
      <Button variant="ghost" size="small" aria-label={labels.fit} title={labels.fit} onClick={fit}><Scan /></Button>
      {stageDrag && <Button variant="ghost" size="small" data-action="arrange-model" title={stageDrag.arrangeLabel}
        aria-label={stageDrag.arrangeLabel} onClick={() => { arranging.current = true; stageDrag.arrange(); }}><LayoutGrid /></Button>}
    </div>
  </div>;
}

function RunCanvas(props: GraphProps) {
  const layout = props.modeling ? jobLayout({ ...props, modeling: true }) : undefined;
  const [initialData] = useState(() => layout ?? jobLayout({ ...props, modeling: false }));
  const b = layout && modelingBounds(layout);
  const bounds = b && new Rectangle(b.left, b.top, b.width, b.height);
  const [fitted, setFitted] = useState(false);
  const byId = new Map(props.columns.flatMap(c => c.jobs).map(job => [job.id, job]));
  return <Graph.Provider value={{ ...props, byId }}>
    <FreeLayoutEditorProvider initialData={initialData} readonly enableReadonlyNodeDragging={!!props.modeling}
      playground={{ autoFocus: false, autoResize: !props.modeling }}
      background={false} nodeEngine={{ enable: false }} scroll={{ disableScrollBar: true }}
      nodeRegistries={registry}
      materials={{ renderDefaultNode: GraphNode, components: { [FlowRendererKey.ARROW_RENDERER]: JobArrow } }}
      setLineRenderType={(_, line) => line.lineData?.lane !== undefined || line.lineData?.lead ? CrossColumnLine.type : undefined}
      onBind={({ bind }) => {
        // Let the enclosing page or dialog scroll past a tall read-only run.
        if (props.detailed) bind(ProtectWheelArea).toConstantValue(() => true);
      }}
      onInit={ctx => {
        ctx.document.linesManager.registerContribution(CrossColumnLine);
        ctx.document.linesManager.setDefaultUIState(props.modeling ? { shrink: 0, strokeWidth: 1.8, strokeWidthSelected: 2.6 } :
          { shrink: 8, strokeWidth: 1.4, strokeWidthSelected: 1.4 });
      }}
      onAllLayersRendered={async ctx => {
        if (bounds && props.modeling) {
          const config = ctx.playground.config;
          const view = config.getViewport(false);
          // Editing starts at 1:1, aligned to the first stage. Preserve pan across topology edits.
          // Restoring a displaced first stage must not move the camera by the
          // same amount and make the user's saved placement appear to vanish.
          const base = props.placements?.size ?
            modelingBounds(jobLayout({ ...props, modeling: true, placements: undefined })) :
            { left: bounds.x, top: bounds.y, width: bounds.width, height: bounds.height };
          await config.scroll(props.modeling.current ?? {
            zoom: 1, scrollX: base.left - Math.max(28, (view.width - base.width) / 2),
            scrollY: base.top - Math.max(72, (view.height - base.height) / 2)
          }, false);
        } else await ctx.tools.fitView(false);
        setFitted(true);
      }}>
      <JobCanvas fitted={fitted} bounds={bounds} layout={layout} />
    </FreeLayoutEditorProvider>
  </Graph.Provider>;
}

function measureLabels(ctx: CanvasRenderingContext2D, family: string): TextWidth {
  // Position changes do not change typography. Bound this per-canvas cache
  // so typing a long sequence of different titles cannot grow it forever.
  const widths = new Map<string, number>();
  return (value, size = 12) => {
    const key = size + "/" + value;
    const known = widths.get(key);
    if (known !== undefined) return known;
    ctx.font = (size === 13 ? "500 " : "400 ") + size + "px " + family;
    const width = ctx.measureText(value).width;
    if (widths.size >= 256) widths.clear();
    widths.set(key, width);
    return width;
  };
}

function sizeColumns(columns: Column[], text: TextWidth) {
  return columns.map(c => {
    const frame = modelFrame(c.measure?.(text) ?? 0, c.requested, c.jobs);
    return { ...c, frame, jobs: c.jobs.map((job, i) => ({ ...job, frame: frame.cards[i] })) };
  });
}

// Isolate the SDK's imperative service registrations from React StrictMode replays.
export function PipelineJobGraph(props: Diagram) {
  const t = useTranslations("PipelineRuns");
  const viewport = useRef<HTMLDivElement>(null);
  const renderer = useRef<Root | null>(null);
  const metrics = useRef<TextWidth | null>(null);
  useLayoutEffect(() => {
    const host = document.createElement("div");
    viewport.current!.appendChild(host);
    const root = createRoot(host);
    renderer.current = root;
    return () => {
      renderer.current = null;
      host.remove();
      queueMicrotask(() => root.unmount());
    };
  }, []);
  useLayoutEffect(() => {
    const labels = { graph: props.graphLabel ?? t("graph"), zoom: t("zoom"), out: t("zoomOut"), reset: t("zoomReset"), in: t("zoomIn"), fit: t("fit") };
    let columns = props.columns;
    if (props.modeling) {
      if (!metrics.current) {
        const host = viewport.current!;
        const ctx = host.ownerDocument.createElement("canvas").getContext("2d");
        if (ctx) metrics.current = measureLabels(ctx, getComputedStyle(host).fontFamily);
      }
      if (metrics.current) columns = sizeColumns(columns, metrics.current);
    }
    renderer.current?.render(<RunCanvas {...props} columns={columns} labels={labels} />);
  });
  return <div className={styles.diagram} data-dense={props.dense} data-detailed={props.detailed}
    data-modeling={!!props.modeling} inert={props.hidden} ref={viewport} />;
}
