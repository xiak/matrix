"use client";

import { createContext, useContext, useLayoutEffect, useRef, useState } from "react";
import { createRoot, type Root } from "react-dom/client";
import { CircleCheck, CircleDashed, CircleMinus, CircleX, LoaderCircle, Minus, Plus, Scan } from "lucide-react";
import { EditorRenderer, FlowRendererKey, FreeLayoutEditorProvider, WorkflowNodeRenderer, useClientContext, usePlaygroundTools,
  type WorkflowJSON, type WorkflowNodeProps, type WorkflowNodeRegistry } from "@flowgram.ai/free-layout-editor";
import "@flowgram.ai/free-layout-editor/index.css";
import { Button } from "@ui/xiak";
import { shortTime, statusName, trace, type Column, type Job, type Outcome } from "./pipelineRunExample";
import styles from "./PipelineRunPreview.module.css";

export function Mark({ state }: { state: Outcome }) {
  const Icon = { passed: CircleCheck, active: LoaderCircle, waiting: CircleDashed, blocked: CircleMinus, failed: CircleX }[state];
  return <Icon data-mark={state} aria-label={statusName[state]} />;
}

type GraphProps = { columns: Column[]; dense: boolean; hidden: boolean; open(job: Job): void };
type View = GraphProps & { byId: Map<string, Job> };
const Graph = createContext<View | null>(null);

export function JobButton({ job, onOpen }: { job: Job; onOpen(job: Job): void }) {
  const elapsed = job.state === "blocked" || job.state === "waiting" ? "—" : shortTime(job.seconds);
  const title = [job.name, statusName[job.state], elapsed].join(" · ");
  return <Button className={styles.job} variant="ghost" data-job={job.id} data-status-key={job.state}
    title={title} aria-label={title} onClick={() => onOpen(job)}>
    <Mark state={job.state} /><span>{job.name}</span><small>{elapsed}</small>
  </Button>;
}

const registry: WorkflowNodeRegistry[] = [
  { type: "label", meta: { defaultPorts: [], selectable: false } },
  { type: "start", meta: { defaultPorts: [{ type: "output" }] } },
  { type: "work", meta: { defaultPorts: [{ type: "input" }, { type: "output" }] } },
  { type: "end", meta: { defaultPorts: [{ type: "input" }] } }
];

function jobLayout(columns: Column[], dense: boolean): WorkflowJSON {
  const nodes: NonNullable<WorkflowJSON["nodes"]> = [];
  const edges: NonNullable<WorkflowJSON["edges"]> = [];
  const height = Math.max(...columns.map(c => c.jobs.length));
  const parents = new Set(columns.flatMap(c => c.jobs.flatMap(j => j.after)));
  for (const [i, col] of columns.entries()) {
    const x = i * (dense ? 157 : 236);
    nodes.push({ type: "label", id: "column-" + i, meta: { position: { x, y: 0 } } });
    for (const [row, job] of col.jobs.entries()) {
      const type = !job.after.length ? "start" : parents.has(job.id) ? "work" : "end";
      nodes.push({ id: job.id, type, meta: { position: { x, y: 38 + row * 50 + (height - col.jobs.length) * 25 } } });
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
  const { columns, byId, open, hidden } = useContext(Graph)!;
  const job = byId.get(node.id);
  if (!job) {
    const column = columns[Number(node.id.slice(7))];
    return column && <WorkflowNodeRenderer className={styles.columnLabel} node={node}>
      <strong>{column.name}</strong><span>{column.jobs.length}</span>
    </WorkflowNodeRenderer>;
  }
  return <WorkflowNodeRenderer node={node} className={styles.jobFrame} portClassName={styles.pin}>
    {!hidden && <JobButton job={job} onOpen={open} />}
  </WorkflowNodeRenderer>;
}

function JobCanvas({ fitted }: { fitted: boolean }) {
  const ctx = useClientContext();
  const { byId, hidden } = useContext(Graph)!;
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
  return <div className={styles.graph} role="region" aria-label="任务依赖图" aria-busy={!fitted} data-job-diagram={hidden ? undefined : ""}
    onPointerOver={e => point(e.target)} onPointerLeave={() => focus("")}
    onFocus={e => point(e.target)} onBlur={e => point(e.relatedTarget)}>
    <div className={styles.world}><EditorRenderer /></div>
    <div className={styles.zoom} role="group" aria-label="图形缩放">
      <Button variant="ghost" size="small" aria-label="缩小" disabled={zoom <= .45} onClick={() => zoomout(false)}><Minus /></Button>
      <Button variant="ghost" size="small" aria-label="原始大小" onClick={() => ctx.playground.config.updateZoom(1, false)}>
        {Math.round(zoom * 100)}%
      </Button>
      <Button variant="ghost" size="small" aria-label="放大" disabled={zoom >= 1.6} onClick={() => zoomin(false)}><Plus /></Button>
      <Button variant="ghost" size="small" aria-label="适应窗口" title="适应窗口" onClick={() => void ctx.tools.fitView(false)}><Scan /></Button>
    </div>
  </div>;
}

function RunCanvas(props: GraphProps) {
  const [initialData] = useState(() => jobLayout(props.columns, props.dense));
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
export function PipelineJobGraph(props: GraphProps) {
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
  useLayoutEffect(() => { renderer.current?.render(<RunCanvas {...props} />); });
  return <div className={styles.diagram} data-dense={props.dense} inert={props.hidden} ref={viewport} />;
}
