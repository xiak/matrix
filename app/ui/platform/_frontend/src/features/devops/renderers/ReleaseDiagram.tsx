"use client";

import { createContext, useContext, useLayoutEffect, useRef, useState, type ReactNode } from "react";
import { createRoot, type Root } from "react-dom/client";
import { useTranslations } from "next-intl";
import { Hand, Minus, Plus, Scan } from "lucide-react";
import {
  EditorCursorState, EditorRenderer, FreeLayoutEditorProvider, WorkflowDragService, WorkflowNodeRenderer,
  useClientContext, usePlaygroundTools, type FreeLayoutPluginContext, type WorkflowJSON,
  type WorkflowNodeProps, type WorkflowNodeRegistry, type WorkflowPort, type WorkflowPortEntity
} from "@flowgram.ai/free-layout-editor";
import "@flowgram.ai/free-layout-editor/index.css";
import { Button } from "@ui/xiak";
import { connect, coordinate, isRoot, kinds, outputs, targets, type Branch, type Graph, type Kind } from "../domain/releaseGraph";
import styles from "./ReleaseComposer.module.css";

type Props = {
  graph: Graph;
  editable: boolean;
  reveal?: { id: string };
  selected?: string;
  skipped: Set<string>;
  renderNode(id: string): ReactNode;
  onPort(id: string, branch?: Branch): void;
  onChange(graph: Graph): void;
  onSelect(id: string): void;
  onDrop(kind: Kind, position: { x: number; y: number }): void;
};

type Contents = Props & { t: ReturnType<typeof useTranslations<"ReleaseFlow">> };
const Diagram = createContext<Contents | null>(null);
const nodeKey = (id: string) => "mx-" + id;
const localId = (key: string) => key.slice(3);
const branchOf = (port: string | number | undefined) => port === "TRUE" || port === "FALSE" ? port : undefined;

// FlowGram owns the viewport and gestures. Only the release graph may define
// a connection or persist a position. Never round-trip editor JSON to the API.
const stretch = 1.18;
function documentData(graph: Graph): WorkflowJSON {
  return {
    nodes: graph.nodes.map(({ id, kind, x, y }) => ({
      id: nodeKey(id), type: kind, meta: { position: { x: x * stretch, y } }
    })),
    edges: graph.edges.map(({ from, to, on }) => ({
      sourceNodeID: nodeKey(from), targetNodeID: nodeKey(to), sourcePortID: on
    }))
  };
}

const registries: WorkflowNodeRegistry[] = kinds.map(kind => {
  const ports: WorkflowPort[] = isRoot(kind) ? [] : [{ type: "input" }];
  for (const on of outputs({ id: kind, kind, x: 0, y: 0 })) {
    ports.push(on ? { type: "output", portID: on, location: "right",
      locationConfig: { right: 0, top: on === "TRUE" ? "27%" : "73%" } } : { type: "output" });
  }
  return { type: kind, meta: { defaultPorts: ports, copyDisable: true, deleteDisable: true } };
});

function Card({ node }: WorkflowNodeProps) {
  const props = useContext(Diagram)!;
  const id = localId(node.id);
  return <WorkflowNodeRenderer node={node} className={styles.cardFrame}
    portClassName={styles.pin} portPrimaryColor="var(--xiak-color-accent-text)"
    portSecondaryColor="var(--xiak-color-border-control)" portBackgroundColor="var(--xiak-color-bg-popover)"
    onPortClick={(port) => {
      if (!props.editable) return;
      if (port.portType === "output") props.onPort(id, branchOf(port.portID));
      else props.onSelect(id);
    }}>
    {props.renderNode(id)}
  </WorkflowNodeRenderer>;
}

function canConnect(graph: Graph, from: WorkflowPortEntity, to: WorkflowPortEntity) {
  const source = graph.nodes.find(n => n.id === localId(from.node.id));
  const branch = branchOf(from.portID);
  return !!source && outputs(source).includes(branch) &&
    targets(graph, source, branch).some(node => node.id === localId(to.node.id));
}

function fit(ctx: FreeLayoutPluginContext, focus?: string) {
  if (ctx.document.disposed || !ctx.document.getAllNodes().length) return;
  const config = ctx.playground.config;
  const target = focus && ctx.document.getNode(nodeKey(focus));
  if (target && config.getViewport(false).width < 640) {
    void config.scrollToView({ entities: [target], zoom: 1, easing: false, scrollToCenter: true });
  } else {
    void ctx.tools.fitView(false);
  }
}

function DiagramView() {
  const props = useContext(Diagram)!;
  const { graph, editable, reveal, selected, skipped } = props;
  const ctx = useClientContext();
  const { t } = props;
  const { zoom, zoomin, zoomout, cursorState, setCursorState } = usePlaygroundTools({ minZoom: .2, maxZoom: 1.6 });
  const grab = cursorState === EditorCursorState.GRAB;
  const previous = useRef(graph);

  useLayoutEffect(() => {
    const before = previous.current;
    previous.current = graph;
    if (before === graph || ctx.document.disposed) return;
    ctx.operation.fromJSON(documentData(graph));
    if (before.nodes.length !== graph.nodes.length || before.nodes.some((n, i) => n.id !== graph.nodes[i]?.id)) {
      const frame = requestAnimationFrame(() => fit(ctx, selected));
      return () => cancelAnimationFrame(frame);
    }
  }, [ctx, graph, selected]);

  useLayoutEffect(() => {
    if (!editable) return;
    const drag = ctx.get(WorkflowDragService).onNodesDrag(event => {
      if (event.type !== "onDragEnd") return;
      const nodes = graph.nodes.map(node => {
        const entity = event.nodes.find(item => item.id === nodeKey(node.id));
        if (!entity) return node;
        const position = entity.transform.transform.position;
        const x = coordinate(position.x / stretch), y = coordinate(position.y);
        if (x === node.x && y === node.y) return node;
        return { ...node, x, y };
      });
      if (nodes.some((n, i) => n !== graph.nodes[i])) props.onChange({ ...graph, nodes });
    });
    const links = ctx.document.onContentChange(event => {
      if (event.type !== "ADD_LINE" || !("info" in event.entity)) return;
      const { from, to, fromPort } = event.entity.info;
      if (!from || !to) return;
      const source = localId(from), target = localId(to), branch = branchOf(fromPort);
      if (graph.edges.some(edge => edge.from === source && edge.to === target && edge.on === branch)) return;
      const next = connect(graph, source, target, branch);
      if (next !== graph) props.onChange(next);
    });
    return () => { drag.dispose(); links.dispose(); };
  }, [ctx, editable, graph, props]);

  useLayoutEffect(() => {
    function highlight() {
      for (const line of ctx.document.linesManager.getAllLines()) {
        const { from, to } = line.info;
        if (!from || !to) continue;
        line.highlightColor = skipped.has(localId(to)) ? "var(--xiak-color-border-control)" :
          selected && (nodeKey(selected) === from || nodeKey(selected) === to) ? "var(--xiak-color-accent-text)" : "";
      }
    }
    highlight();
    const listener = ctx.document.onLoaded(highlight);
    return () => listener.dispose();
  }, [ctx, graph, selected, skipped]);

  useLayoutEffect(() => {
    if (!reveal) return;
    const target = ctx.document.getNode(nodeKey(reveal.id));
    if (target) void ctx.playground.config.scrollToView({ entities: [target], easing: false });
  }, [ctx, reveal]);

  const active = useRef(selected);
  useLayoutEffect(() => { active.current = selected; }, [selected]);
  useLayoutEffect(() => {
    // Fit after FlowGram has measured the resized viewport, including inspector toggles.
    const listener = ctx.playground.onResize(() => fit(ctx, active.current));
    return () => listener.dispose();
  }, [ctx]);

  return <div className={styles.viewport} data-canvas="flowgram" role="region" aria-label={t("canvas")}
    onDragOver={e => {
      if (editable && e.dataTransfer.types.includes("application/x-matrix-flow-node")) e.preventDefault();
    }} onDrop={e => {
      e.preventDefault();
      const kind = e.dataTransfer.getData("application/x-matrix-flow-node") as Kind;
      if (!editable || !kinds.includes(kind)) return;
      const point = ctx.playground.config.getPosFromMouseEvent(e);
      props.onDrop(kind, { x: point.x / stretch, y: point.y - 39 });
    }}>
    <div className={styles.plane}><EditorRenderer /></div>
    <div className={styles.zoom} role="group" aria-label={t("canvas")}>
      <Button size="small" variant="ghost" title={t("pan")} aria-label={t("pan")} aria-pressed={grab}
        onClick={() => setCursorState(grab ? EditorCursorState.SELECT : EditorCursorState.GRAB)}><Hand aria-hidden /></Button>
      <Button size="small" variant="ghost" title={t("out")} aria-label={t("out")} disabled={zoom <= .2}
        onClick={() => zoomout(false)}><Minus aria-hidden /></Button>
      <Button size="small" variant="ghost" title={t("original")} onClick={() => ctx.playground.config.updateZoom(1, false)}>
        {Math.round(zoom * 100)}%
      </Button>
      <Button size="small" variant="ghost" title={t("in")} aria-label={t("in")} disabled={zoom >= 1.6}
        onClick={() => zoomin(false)}><Plus aria-hidden /></Button>
      <Button size="small" variant="ghost" title={t("fit")} aria-label={t("fit")} onClick={() => fit(ctx)}><Scan aria-hidden /></Button>
    </div>
  </div>;
}

function FlowEditor(props: Contents) {
  const current = useRef(props);
  useLayoutEffect(() => { current.current = props; });
  const [initialData] = useState(() => documentData(props.graph));
  return <Diagram.Provider value={props}>
    <FreeLayoutEditorProvider initialData={initialData} readonly={!props.editable}
      playground={{ autoFocus: false }} background={false} nodeEngine={{ enable: false }}
      scroll={{ disableScrollBar: true }} nodeRegistries={registries}
      materials={{ renderDefaultNode: Card }} onAllLayersRendered={ctx => fit(ctx, current.current.selected)}
      canDeleteNode={() => false} canDeleteLine={() => false}
      canAddLine={(_, from, to) => current.current.editable && canConnect(current.current.graph, from, to)}
      setLineClassName={(_, line) => line.info.to && current.current.skipped.has(localId(line.info.to)) ? styles.skipped : undefined}>
      <DiagramView />
    </FreeLayoutEditorProvider>
  </Diagram.Provider>;
}

// The SDK registers its renderer services while rendering the provider. Isolate
// that imperative lifecycle so React StrictMode in the shell can't register twice.
export default function ReleaseDiagram(props: Props) {
  const t = useTranslations("ReleaseFlow");
  const element = useRef<HTMLDivElement>(null);
  const renderer = useRef<Root | null>(null);
  useLayoutEffect(() => {
    const host = document.createElement("div");
    element.current!.appendChild(host);
    const root = createRoot(host);
    renderer.current = root;
    return () => {
      renderer.current = null;
      host.remove();
      queueMicrotask(() => root.unmount());
    };
  }, []);
  useLayoutEffect(() => { renderer.current?.render(<FlowEditor {...props} t={t} />); });
  return <div ref={element} />;
}
