"use client";

import { createContext, useContext, useLayoutEffect, useRef, useState, type ReactNode } from "react";
import { createRoot, type Root } from "react-dom/client";
import { Minus, Plus, Scan } from "lucide-react";
import { useTranslations } from "next-intl";
import { EditorRenderer, FlowRendererKey, FreeLayoutEditorProvider, ProtectWheelArea, Rectangle, WorkflowNodeRenderer, useClientContext,
  usePlaygroundTools, type IPoint, type WorkflowLineEntity, type WorkflowLineRenderContribution,
  type WorkflowNodeProps, type WorkflowNodeRegistry } from "@flowgram.ai/free-layout-editor";
import { LINE_PADDING } from "@flowgram.ai/free-lines-plugin";
import "@flowgram.ai/free-layout-editor/index.css";
import { Button } from "@ui/xiak";
import { jobLayout, type JobDependency, type JobLane } from "./jobLayout";
import styles from "./PipelineRun.module.css";

type Job = JobDependency & { state: string; content: ReactNode };
type Column = { name: string; jobs: Job[] };
type Diagram = { columns: Column[]; dense: boolean; hidden: boolean; detailed?: boolean; directTo?: string };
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
    const { lane, bend }: JobLane = this.entity.lineData;
    const { shrink } = this.entity.uiState;
    const x1 = fromPos.x + shrink, x2 = toPos.x - shrink;
    const y1 = fromPos.y, y2 = toPos.y;
    const top = Math.min(y1, y2, lane);
    this.bounds = new Rectangle(x1, top, x2 - x1, Math.max(y1, y2, lane) - top);
    this.points = [
      { x: x1, y: y1 }, { x: x1 + bend, y: y1 }, { x: x1 + bend, y: lane },
      { x: x2 - bend, y: lane }, { x: x2 - bend, y: y2 }, { x: x2, y: y2 }
    ];
    const left = LINE_PADDING, right = x2 - x1 + LINE_PADDING;
    const a = y1 - top + LINE_PADDING, b = y2 - top + LINE_PADDING, rail = lane - top + LINE_PADDING;
    const r = lane < y1 ? -6 : 6;
    this.path = `M ${left} ${a} Q ${left + bend} ${a} ${left + bend} ${a + r} V ${rail - r}` +
      ` Q ${left + bend} ${rail} ${left + bend + 6} ${rail} H ${right - bend - 6}` +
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

function GraphNode({ node }: WorkflowNodeProps) {
  const { columns, byId, hidden } = useContext(Graph)!;
  const job = byId.get(node.id);
  if (!job) {
    const column = columns[Number(node.id.slice(7))];
    return column && <WorkflowNodeRenderer className={styles.columnLabel} node={node}>
      <strong>{column.name}</strong><span>{column.jobs.length}</span>
    </WorkflowNodeRenderer>;
  }
  return <WorkflowNodeRenderer node={node} className={styles.jobFrame} portClassName={styles.pin}>
    {!hidden && job.content}
  </WorkflowNodeRenderer>;
}

function JobCanvas({ fitted }: { fitted: boolean }) {
  const ctx = useClientContext();
  const { byId, hidden, labels, directTo } = useContext(Graph)!;
  const { zoom, zoomin, zoomout } = usePlaygroundTools({ minZoom: .45, maxZoom: 1.6 });
  const [active, focus] = useState("");
  useLayoutEffect(() => {
    const resize = ctx.playground.onResize(() => { void ctx.tools.fitView(false); });
    return () => resize.dispose();
  }, [ctx]);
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
        line.updateUIState({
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
    if (directTo) return;
    focus(target instanceof Element ? target.closest<HTMLElement>("[data-job]")?.dataset.job ?? "" : "");
  }
  return <div className={styles.graph} role="region" aria-label={labels.graph} aria-busy={!fitted} data-job-diagram={hidden ? undefined : ""}
    onPointerOver={e => point(e.target)} onPointerLeave={() => focus("")}
    onFocus={e => point(e.target)} onBlur={e => point(e.relatedTarget)}>
    <div className={styles.world}><EditorRenderer /></div>
    <div className={styles.zoom} role="group" aria-label={labels.zoom}>
      <Button variant="ghost" size="small" aria-label={labels.out} disabled={zoom <= .45} onClick={() => zoomout(false)}><Minus /></Button>
      <Button variant="ghost" size="small" aria-label={labels.reset} onClick={() => ctx.playground.config.updateZoom(1, false)}>
        {Math.round(zoom * 100)}%
      </Button>
      <Button variant="ghost" size="small" aria-label={labels.in} disabled={zoom >= 1.6} onClick={() => zoomin(false)}><Plus /></Button>
      <Button variant="ghost" size="small" aria-label={labels.fit} title={labels.fit} onClick={() => void ctx.tools.fitView(false)}><Scan /></Button>
    </div>
  </div>;
}

function RunCanvas(props: GraphProps) {
  const [initialData] = useState(() => jobLayout(props));
  const [fitted, setFitted] = useState(false);
  const byId = new Map(props.columns.flatMap(c => c.jobs).map(job => [job.id, job]));
  return <Graph.Provider value={{ ...props, byId }}>
    <FreeLayoutEditorProvider initialData={initialData} readonly playground={{ autoFocus: false }}
      background={false} nodeEngine={{ enable: false }} scroll={{ disableScrollBar: true }}
      nodeRegistries={registry}
      materials={{ renderDefaultNode: GraphNode, components: { [FlowRendererKey.ARROW_RENDERER]: JobArrow } }}
      setLineRenderType={(_, line) => line.lineData?.lane !== undefined ? CrossColumnLine.type : undefined}
      onBind={({ bind }) => {
        // Let the enclosing page or dialog scroll past a tall read-only run.
        if (props.detailed) bind(ProtectWheelArea).toConstantValue(() => true);
      }}
      onInit={ctx => {
        ctx.document.linesManager.registerContribution(CrossColumnLine);
        ctx.document.linesManager.setDefaultUIState({ shrink: 8, strokeWidth: 1.4, strokeWidthSelected: 1.4 });
      }}
      onAllLayersRendered={async ctx => {
        await ctx.tools.fitView(false);
        setFitted(true);
      }}>
      <JobCanvas fitted={fitted} />
    </FreeLayoutEditorProvider>
  </Graph.Provider>;
}

// Isolate the SDK's imperative service registrations from React StrictMode replays.
export function PipelineJobGraph(props: Diagram) {
  const t = useTranslations("PipelineRuns");
  const viewport = useRef<HTMLDivElement>(null);
  const renderer = useRef<Root | null>(null);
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
    const labels = { graph: t("graph"), zoom: t("zoom"), out: t("zoomOut"), reset: t("zoomReset"), in: t("zoomIn"), fit: t("fit") };
    renderer.current?.render(<RunCanvas {...props} labels={labels} />);
  });
  return <div className={styles.diagram} data-dense={props.dense} data-detailed={props.detailed} inert={props.hidden} ref={viewport} />;
}
