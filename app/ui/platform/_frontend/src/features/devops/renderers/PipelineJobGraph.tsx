"use client";

import { createContext, useContext, useLayoutEffect, useRef, useState, type ReactNode } from "react";
import { createRoot, type Root } from "react-dom/client";
import { Minus, Plus, Scan } from "lucide-react";
import { useTranslations } from "next-intl";
import { EditorRenderer, FlowRendererKey, FreeLayoutEditorProvider, WorkflowNodeRenderer, useClientContext, usePlaygroundTools,
  type WorkflowJSON, type WorkflowNodeProps, type WorkflowNodeRegistry } from "@flowgram.ai/free-layout-editor";
import "@flowgram.ai/free-layout-editor/index.css";
import { Button } from "@ui/xiak";
import styles from "./PipelineRun.module.css";

type Job = { id: string; after: string[]; state: string; content: ReactNode };
type Column = { name: string; jobs: Job[] };
type Diagram = { columns: Column[]; dense: boolean; hidden: boolean; detailed?: boolean };
type GraphProps = Diagram & { labels: { graph: string; zoom: string; out: string; reset: string; in: string; fit: string } };
type View = GraphProps & { byId: Map<string, Job> };
const Graph = createContext<View | null>(null);

// Include predecessors and descendants, without pulling in unrelated siblings.
export function trace(jobs: Pick<Job, "id" | "after">[], focus: string) {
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

function jobLayout({ columns, dense, detailed }: Diagram): WorkflowJSON {
  const nodes: NonNullable<WorkflowJSON["nodes"]> = [];
  const edges: NonNullable<WorkflowJSON["edges"]> = [];
  const height = Math.max(...columns.map(c => c.jobs.length));
  const spacing = detailed ? 132 : 50;
  const parents = new Set(columns.flatMap(c => c.jobs.flatMap(j => j.after)));
  for (const [i, col] of columns.entries()) {
    const x = i * (dense ? 157 : 236);
    nodes.push({ type: "label", id: "column-" + i, meta: { position: { x, y: 0 } } });
    for (const [row, job] of col.jobs.entries()) {
      const type = !job.after.length ? "start" : parents.has(job.id) ? "work" : "end";
      nodes.push({ id: job.id, type, meta: { position: { x, y: 38 + (row + (height - col.jobs.length) / 2) * spacing } } });
      for (const parent of job.after) edges.push({ sourceNodeID: parent, targetNodeID: job.id });
    }
  }
  return { nodes, edges };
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
  const { byId, hidden, labels } = useContext(Graph)!;
  const { zoom, zoomin, zoomout } = usePlaygroundTools({ minZoom: .45, maxZoom: 1.6 });
  const [active, focus] = useState("");
  useLayoutEffect(() => {
    const resize = ctx.playground.onResize(() => { void ctx.tools.fitView(false); });
    return () => resize.dispose();
  }, [ctx]);
  useLayoutEffect(() => {
    const path = active ? trace([...byId.values()], active) : null;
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
          lockedColor: path?.has(from) && path.has(to) ? "var(--xiak-color-accent-text)" :
            target.state === "blocked" ? "var(--xiak-color-border-control)" : ""
        });
      }
    }
    mark();
    const loaded = ctx.document.onLoaded(mark);
    return () => loaded.dispose();
  }, [ctx, active, byId]);
  function point(target: EventTarget | null) {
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
      onInit={ctx => ctx.document.linesManager.setDefaultUIState({ shrink: 8, strokeWidth: 1.4, strokeWidthSelected: 1.4 })}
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
