import { useLayoutEffect, useRef, type KeyboardEvent, type PointerEvent, type RefObject } from "react";
import { useClientContext, WorkflowDragService, WorkflowSelectService, type WorkflowJSON } from "@flowgram.ai/free-layout-editor";
import { placement, stageAt, type Point } from "./jobLayout";

export type StageDrag = {
  allowed(node: string, stage: string): boolean;
  place(key: string, point: Point, target?: string): void;
  arrange(): void;
  arrangeLabel: string;
};

type Handle = { id: string; key: string; stage: string; node?: string };

function handleAt(layout: WorkflowJSON, target: EventTarget): Handle | undefined {
  if (!(target instanceof Element)) return;
  // A stage owns its entire tinted frame, except its controls and the cards
  // rendered above it. Only the canvas outside frames starts a pan.
  const el = target.closest<HTMLElement>("button,[data-stage-header]");
  if (!el) return;
  const node = el.dataset.modelNode;
  const stageId = el.dataset.modelStage ?? el.dataset.stageHeader;
  if (!node && !stageId) return;
  const item = layout.nodes.find(n => node ? n.id === "job-" + node :
    n.type === "label" && n.data?.stage === stageId);
  if (!item) return;
  const stage = item.data!.stage as string;
  return { id: item.id, key: node ? item.id : "stage-" + stage, node, stage };
}

// FlowGram owns the pointer lifecycle, group transforms, zoom, edge scrolling
// and line updates. Commit a single change to the model when the drag ends.
export function useStageDrag(host: RefObject<HTMLDivElement | null>, layout?: WorkflowJSON, actions?: StageDrag) {
  const ctx = useClientContext();
  const moving = useRef<Handle | undefined>(undefined);
  const swallow = useRef(false);
  const enabled = !!actions;
  const latest = useRef({ layout, actions });
  useLayoutEffect(() => { latest.current = { layout, actions }; });
  useLayoutEffect(() => {
    if (!enabled) return;
    const service = ctx.get(WorkflowDragService);
    let cancel: (() => void) | undefined;
    let highlight: HTMLElement | null = null;
    const abort = () => cancel?.();
    const escape = (event: globalThis.KeyboardEvent) => {
      if (event.key === "Escape" && moving.current) {
        event.preventDefault();
        event.stopPropagation();
        abort();
      }
    };
    const subscription = service.onNodesDrag(event => {
      const handle = moving.current;
      const { layout: drawing, actions: edit } = latest.current;
      if (!handle || !drawing || !edit) return;
      const { dragEvent, nodes, startPositions } = event;
      if (event.type === "onDragStart") {
        // FlowGram has captured the group in event.nodes. The temporary
        // selection must not leave a marquee over the next pointer target.
        if (!handle.node) ctx.get(WorkflowSelectService).clear();
        cancel = () => {
          cancel = undefined;
          event.dragger.stop(dragEvent.clientX, dragEvent.clientY);
        };
        return;
      }
      const delta = { x: nodes[0]!.transform.position.x - startPositions[0]!.x,
        y: nodes[0]!.transform.position.y - startPositions[0]!.y };
      const active = Math.hypot(delta.x, delta.y) * dragEvent.scale >= 4;
      const container = host.current;
      const destination = handle.node && active && stageAt(drawing, ctx.playground.config.getPosFromMouseEvent(dragEvent));
      const target = destination && destination !== handle.stage ? destination : undefined;
      if (event.type === "onDragging") {
        if (active && !swallow.current) {
          swallow.current = true;
          container?.setAttribute("data-moving", handle.key);
          // A free drag can reverse an edge. Use FlowGram curves until the
          // drop determines whether column routing is still appropriate.
          const ids = new Set(nodes.map(n => n.id));
          for (const line of ctx.document.linesManager.getAllLines()) {
            if (line.lineData && (ids.has(line.info.from!) || ids.has(line.info.to!))) {
              line.lineData = undefined;
              line.fireRender();
            }
          }
        }
        if (highlight?.dataset.stageHeader !== target) {
          highlight?.removeAttribute("data-drop");
          highlight = target ? container?.querySelector<HTMLElement>('[data-stage-header="' + target + '"]') ?? null : null;
          if (highlight) highlight.dataset.drop = edit.allowed(handle.node!, target!) ? "accept" : "reject";
        }
        return;
      }
      const bounds = container?.getBoundingClientRect();
      const accept = active && cancel && bounds && dragEvent.clientX >= bounds.left && dragEvent.clientX < bounds.right &&
        dragEvent.clientY >= bounds.top && dragEvent.clientY < bounds.bottom;
      cancel = undefined;
      moving.current = undefined;
      highlight?.removeAttribute("data-drop");
      highlight = null;
      container?.removeAttribute("data-moving");
      if (!accept || target) {
        for (const [i, node] of nodes.entries()) node.transform.position = startPositions[i]!;
        for (const line of ctx.document.linesManager.getAllLines()) {
          const edge = drawing.edges.find(e => e.sourceNodeID === line.info.from && e.targetNodeID === line.info.to);
          if (edge?.data && !line.lineData) { line.lineData = edge.data; line.fireRender(); }
        }
      }
      if (accept) edit.place(handle.key, placement(drawing, handle.id, delta), target);
    });
    window.addEventListener("keydown", escape, true);
    window.addEventListener("blur", abort);
    window.addEventListener("pointercancel", abort);
    return () => {
      abort();
      subscription.dispose();
      window.removeEventListener("keydown", escape, true);
      window.removeEventListener("blur", abort);
      window.removeEventListener("pointercancel", abort);
    };
  }, [ctx, enabled, host]);

  function start(event: PointerEvent<HTMLDivElement>) {
    swallow.current = false;
    if (!layout || !actions || !event.isPrimary || event.button !== 0 || !event.currentTarget.contains(event.target as Node)) return false;
    const handle = handleAt(layout, event.target);
    if (!handle) return false;
    const service = ctx.get(WorkflowDragService);
    if (service.isDragging) return false;
    const entities = layout.nodes.filter(n => n.id === handle.id || (!handle.node && n.data?.stage === handle.stage))
      .map(n => ctx.document.getNode(n.id)).filter(n => !!n);
    if (!entities.length) return false;
    event.stopPropagation();
    ctx.get(WorkflowSelectService).selection = entities;
    moving.current = handle;
    void service.startDragSelectedNodes(event.nativeEvent);
    return true;
  }
  function nudge(event: KeyboardEvent<HTMLDivElement>) {
    if (!layout || !actions || !event.altKey || moving.current) return;
    const handle = handleAt(layout, event.target);
    const delta = { ArrowUp: { x: 0, y: -8 }, ArrowDown: { x: 0, y: 8 },
      ArrowLeft: { x: -8, y: 0 }, ArrowRight: { x: 8, y: 0 } }[event.key];
    if (!handle || !delta) return;
    event.stopPropagation();
    event.preventDefault();
    actions.place(handle.key, placement(layout, handle.id, delta));
  }
  return { start, nudge, moving, swallow };
}
