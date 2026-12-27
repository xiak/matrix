"use client";

import { useId, useLayoutEffect, useRef, useState, type PointerEvent } from "react";
import { useTranslations } from "next-intl";
import { Ban, CheckCircle2, ChevronRight, CircleDashed, CircleStop, CircleX, GitBranch, GitPullRequest,
  LayoutGrid, LoaderCircle, Minus, Plus, Rocket, SkipForward, Trash2, UserCheck } from "lucide-react";
import { Button, FormField, NativeSelect } from "@ui/xiak";
import { connect, coordinate, kinds, outputs, targets, type Branch, type Graph, type Kind, type ReleaseNode } from "../domain/releaseGraph";
import type { ResourceChoice } from "../repositories/provisioning";
import type { ReleaseFlow } from "../repositories/releaseFlow";
import styles from "./ReleaseComposer.module.css";

const icons = { VERIFY: GitPullRequest, CONDITION: GitBranch, APPROVAL: UserCheck, STOP: CircleStop, RELEASE: Rocket };
const statusIcons = { WAITING: CircleDashed, SUCCEEDED: CheckCircle2, SKIPPED: SkipForward,
  RUNNING: LoaderCircle, REJECTED: Ban, FAILED: CircleX, BLOCKED: CircleStop };
const width = 166, height = 58;
const nodeFormat = "application/x-matrix-flow-node";
type Link = { from: string; on?: Branch };
type Point = { x: number; y: number };
type Drag = { id: string; start: Point; origin: Point; pointer: number };

export function template(pipelines: ResourceChoice[], branch: boolean): Graph {
  const x = branch ? 472 : 282;
  const checks = ["verify1", "verify2"].map((id, i): ReleaseNode => ({
    id, kind: "VERIFY", x: 24, y: 49 + i * 124, pipelineId: pipelines[i]?.id
  }));
  const graph: Graph = {
    nodes: [...checks, { id: "review", kind: "APPROVAL", x, y: branch ? 173 : 111 },
      { id: "release", kind: "RELEASE", x: x + 228, y: branch ? 173 : 111 }],
    edges: [...checks.map(({ id }) => ({ from: id, to: branch ? "retry" : "review" })),
      { from: "review", to: "release" }]
  };
  if (branch) {
    graph.nodes.push({ id: "retry", kind: "CONDITION", condition: "HAS_RETRY", x: 244, y: 111 },
      { id: "stop", kind: "STOP", x, y: 49 });
    graph.edges.push({ from: "retry", to: "stop", on: "TRUE" }, { from: "retry", to: "review", on: "FALSE" });
  }
  return graph;
}

// Present the same graph as a vertical flow on a phone. Never write the
// projected coordinates to a draft, including after editing links here.
function vertical(graph: Graph) {
  const nodes: ReleaseNode[] = [];
  let y = 20;
  for (const row of [["VERIFY"], ["CONDITION"], ["STOP", "APPROVAL"], ["RELEASE"]]) {
    const group = graph.nodes.filter((n) => row.includes(n.kind));
    if (!group.length) continue;
    if (row.includes("STOP")) {
      const yes = graph.edges.find((e) => e.on === "TRUE")?.to;
      group.sort((a, b) => Number(b.id === yes) - Number(a.id === yes));
    }
    const pair = group.length === 2;
    group.forEach((node, i) => {
      nodes.push({ ...node, x: pair ? 12 + i * 180 : 102, y });
      if (!pair) y += height + 45;
    });
    if (pair) y += height + 45;
  }
  return { ...graph, nodes };
}

function route(graph: Graph, { from, on }: Link, end: Point, column: boolean) {
  const source = graph.nodes.find((node) => node.id === from)!;
  if (column) {
    const x = source.x + width / 2 + (on ? on === "TRUE" ? -38 : 38 : 0);
    const y = source.y + height;
    if (source.kind === "VERIFY" && graph.nodes.filter((n) => n.kind === "VERIFY").length > 2) {
      return `M ${source.x} ${source.y + height / 2} H 60 V ${end.y + 14} Q 60 ${end.y + 32} 78 ${end.y + 32} H ${end.x - width / 2 - 3}`;
    }
    return `M ${x} ${y} C ${x} ${y + 26} ${end.x} ${end.y - 24} ${end.x} ${end.y}`;
  }
  const x = source.x + width, y = source.y + height / 2 + (on ? on === "TRUE" ? -14 : 14 : 0);
  const dx = Math.max(32, Math.abs(end.x - x) / 2);
  return `M ${x} ${y} C ${x + dx} ${y} ${end.x - dx} ${end.y} ${end.x} ${end.y}`;
}

function freePosition(graph: Graph): Point {
  for (let index = 0; index < 100; index++) {
    const x = 24 + (index % 3) * 220, y = 49 + Math.floor(index / 3) * 100;
    if (graph.nodes.every((node) => Math.abs(node.x - x) > width + 22 || Math.abs(node.y - y) > height + 8)) return { x, y };
  }
  return { x: 24, y: 49 };
}

type CanvasProps = {
  graph: Graph; steps: ReleaseFlow["steps"]; state: ReleaseFlow["state"]; pipelines: ResourceChoice[];
  editable: boolean; onChange: (next: Graph) => void;
};

export function ReleaseCanvas({ graph, steps, state: batchState, pipelines, editable, onChange }: CanvasProps) {
  const t = useTranslations("ReleaseFlow");
  const kindName = (kind: Kind) => t(kind === "RELEASE" ? "RELEASE_NODE" : kind);
  const id = useId();
  const [selected, select] = useState(() => {
    const relevant = graph.nodes.find((n) =>
      (batchState === "WAITING_APPROVAL" && n.kind === "APPROVAL" &&
        steps.some((step) => step.nodeId === n.id && step.state === "WAITING")) ||
      (["APPROVED", "RELEASING", "FAILED", "SUCCEEDED"].includes(batchState) && n.kind === "RELEASE"));
    return relevant?.id ?? graph.nodes[0]?.id;
  });
  const [wire, setWire] = useState<Link>();
  const [preview, setPreview] = useState<Point>();
  const [zoom, setZoom] = useState<number>();
  const drag = useRef<Drag | undefined>(undefined);
  const surface = useRef<SVGGElement>(null);
  const viewport = useRef<HTMLDivElement>(null);
  const [available, setAvailable] = useState(0);
  const [free, setFree] = useState(false);
  useLayoutEffect(() => {
    const el = viewport.current;
    if (!el || typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(() => setAvailable(el.clientWidth));
    observer.observe(el);
    return () => observer.disconnect();
  }, []);
  const narrow = available > 0 && available < 695;
  const column = narrow && !free;
  const display = column ? vertical(graph) : graph;
  const scale = column ? Math.min(1.15, available / 370) : zoom ?? (available && !narrow ? Math.min(1, available / 910) : 1);
  const node = graph.nodes.find((n) => n.id === selected) ?? graph.nodes[0];
  const source = graph.nodes.find((n) => n.id === wire?.from);
  const options = source ? targets(graph, source, wire?.on) : [];
  const sizeX = column ? 370 : Math.max(710, ...display.nodes.map((n) => n.x + width + 44));
  const sizeY = Math.max(280, ...display.nodes.map((n) => n.y + height + 42));
  const titleOf = (n: ReleaseNode) => {
    const peers = graph.nodes.filter((other) => other.kind === n.kind);
    const index = peers.findIndex((other) => other.id === n.id);
    return kindName(n.kind) + (peers.length > 1 ? " " + (index + 1) : "");
  };
  const detailOf = (n: ReleaseNode) => {
    if (n.kind === "VERIFY") return n.pipelineId
      ? pipelines.find((p) => p.id === n.pipelineId)?.name ?? n.pipelineId : t("choose");
    return n.condition ? t(n.condition) : "";
  };
  const label = (n: ReleaseNode) => [titleOf(n), detailOf(n)].filter(Boolean).join(" · ");
  function progress(n: ReleaseNode) {
    const status = steps.find((s) => s.nodeId === n.id)?.state;
    // A release gated by an outstanding review is expected to be blocked.
    if (n.kind === "RELEASE" && batchState === "WAITING_APPROVAL" && status === "BLOCKED") {
      return { tone: "WAITING" as const, text: t("awaitReview") };
    }
    return status && { tone: status, text: t(`step.${status}`) };
  }
  const point = (event: { clientX: number; clientY: number }) => {
    const matrix = surface.current!.getScreenCTM()!.inverse();
    return new DOMPoint(event.clientX, event.clientY).matrixTransform(matrix);
  };
  function reveal(next: string) {
    select(next);
    requestAnimationFrame(() => {
      const buttons = viewport.current?.querySelectorAll<HTMLButtonElement>("[data-node-id]");
      Array.from(buttons ?? []).find((el) => el.dataset.nodeId === next)?.scrollIntoView?.({ block: "nearest", inline: "nearest" });
    });
  }
  function add(kind: Kind, position = freePosition(graph)) {
    if (!editable || !kinds.includes(kind) || graph.nodes.length >= 16) return;
    let i = 1;
    while (graph.nodes.some((n) => n.id === kind.toLowerCase() + i)) i++;
    const next: ReleaseNode = { id: kind.toLowerCase() + i, kind, x: coordinate(position.x), y: coordinate(position.y) };
    if (kind === "CONDITION") next.condition = "HAS_RETRY";
    setWire(undefined);
    onChange({ ...graph, nodes: [...graph.nodes, next] });
    reveal(next.id);
  }
  function update(key: string, patch: Partial<ReleaseNode>) {
    if (editable) onChange({ ...graph, nodes: graph.nodes.map((n) => n.id === key ? { ...n, ...patch } : n) });
  }
  function choose(key: string) {
    if (wire && editable) {
      if (options.some((n) => n.id === key)) onChange(connect(graph, wire.from, key, wire.on));
      setWire(undefined);
    }
    select(key);
  }
  function move(e: PointerEvent<SVGSVGElement>) {
    if (!editable) return;
    const moving = drag.current;
    if (wire && e.buttons === 1) setPreview(point(e));
    if (!moving || e.pointerId !== moving.pointer) return;
    const at = point(e);
    const dx = at.x - moving.start.x, dy = at.y - moving.start.y;
    if (Math.abs(dx) + Math.abs(dy) < 3) return;
    update(moving.id, { x: coordinate(moving.origin.x + dx), y: coordinate(moving.origin.y + dy) });
  }
  function finish(e: PointerEvent<SVGSVGElement>) {
    drag.current = undefined;
    setPreview(undefined);
    if (wire && preview) {
      const at = point(e);
      const target = display.nodes.find((n) => options.some((o) => o.id === n.id) && at.x >= n.x && at.x <= n.x + width && at.y >= n.y && at.y <= n.y + height);
      if (target) choose(target.id);
    }
  }
  function cancel() {
    drag.current = undefined;
    setPreview(undefined);
    setWire(undefined);
  }
  const selectedState = node && progress(node);
  return <div className={styles.editor} onKeyDown={(e) => { if (e.key === "Escape") cancel(); }}>
    <div className={styles.canvasColumn}>
      <div className={styles.palette}>
        {editable && <div className={styles.kinds} role="group" aria-label={t("nodes")}>
          {kinds.map((kind) => {
            const Icon = icons[kind];
            return <Button key={kind} data-add={kind} size="small" variant="ghost" draggable={!column}
              disabled={graph.nodes.length >= 16} onDragStart={(e) => {
                e.dataTransfer.setData(nodeFormat, kind);
                e.dataTransfer.effectAllowed = "copy";
              }} onClick={() => add(kind)}><Icon aria-hidden />{kindName(kind)}</Button>;
          })}
        </div>}
        <div className={styles.zoom}>
          {narrow && <Button size="small" variant="ghost" onClick={() => { cancel(); setFree(!free); setZoom(1); }}>
            <LayoutGrid aria-hidden />{t(column ? "free" : "vertical")}</Button>}
          {!column && <>
            <Button size="small" variant="ghost" aria-label={t("out")} disabled={scale <= .2}
              onClick={() => setZoom(Math.max(.2, scale - .1))}><Minus aria-hidden /></Button>
            <Button size="small" variant="ghost" title={t("original")} onClick={() => setZoom(1)}>{Math.round(scale * 100)}%</Button>
            <Button size="small" variant="ghost" aria-label={t("in")} disabled={scale >= 1.5}
              onClick={() => setZoom(Math.min(1.5, scale + .1))}><Plus aria-hidden /></Button>
            <Button size="small" variant="ghost" aria-label={t("fit")} title={t("fit")} onClick={() => {
              const el = viewport.current!;
              setZoom(Math.min(1, el.clientWidth / sizeX, el.clientHeight / sizeY));
              el.scrollTop = el.scrollLeft = 0;
            }}><LayoutGrid aria-hidden /></Button>
          </>}
        </div>
      </div>
      <div ref={viewport} className={styles.viewport} data-column={column} tabIndex={0} role="region" aria-label={t("canvas")}>
        <svg className={styles.surface} data-canvas="" width={column ? available : Math.ceil(sizeX * scale)} height={Math.ceil(sizeY * scale)}
          onPointerMove={move} onPointerUp={finish} onPointerCancel={cancel}
          onDragOver={(e) => { if (editable && !column && e.dataTransfer.types.includes(nodeFormat)) e.preventDefault(); }}
          onDrop={(e) => {
            e.preventDefault();
            if (column) return;
            const at = point(e);
            add(e.dataTransfer.getData(nodeFormat) as Kind, { x: at.x - width / 2, y: at.y - height / 2 });
          }}>
          <defs>
            <marker id={id} markerWidth="6" markerHeight="6" refX="5" refY="3" orient="auto">
              <path d="M0,0 L6,3 L0,6Z" fill="context-stroke" />
            </marker>
          </defs>
          <g ref={surface} transform={`translate(${!column && editable ? 0 : Math.max(0, (available - sizeX * scale) / 2)},0) scale(${scale})`}>
            {graph.edges.map((edge) => {
              const to = display.nodes.find((n) => n.id === edge.to)!;
              return <path key={edge.from + ":" + edge.on} className={styles.edge} data-from={edge.from} data-to={edge.to} data-on={edge.on}
                data-highlight={node?.id === edge.from || node?.id === edge.to} markerEnd={`url(#${id})`}
                d={route(display, edge, column ? { x: to.x + width / 2, y: to.y - 3 } : { x: to.x - 3, y: to.y + height / 2 }, column)} />;
            })}
            {preview && source && wire && <path className={styles.edge} data-highlight="true" strokeDasharray="5 4" d={route(display, wire, preview, column)} />}
            {display.nodes.map((n) => {
              const state = !editable && progress(n);
              const Icon = state ? statusIcons[state.tone] : icons[n.kind];
              const name = label(n) + (state ? " · " + state.text : "");
              const detail = n.kind === "VERIFY" || n.kind === "CONDITION" ? detailOf(n) :
                state ? state.text : t(`description.${n.kind}`);
              return <g key={n.id} transform={`translate(${n.x},${n.y})`}>
                <foreignObject width={width} height={height}>
                  <Button variant="ghost" className={styles.node} data-node-id={n.id} data-kind={n.kind}
                    data-eligible={options.some((o) => o.id === n.id)} data-editable={editable && !column} aria-pressed={node?.id === n.id}
                    aria-label={name} title={name} onClick={() => choose(n.id)}
                    onPointerDown={(e) => {
                      if (!editable || column || wire || e.button !== 0 || !e.isPrimary) return;
                      select(n.id);
                      drag.current = { id: n.id, pointer: e.pointerId, start: point(e), origin: n };
                      e.currentTarget.setPointerCapture(e.pointerId);
                    }}
                    onKeyDown={(e) => {
                      if (!editable || column || !e.key.startsWith("Arrow")) return;
                      e.preventDefault();
                      const delta = e.shiftKey ? 1 : 8;
                      update(n.id, {
                        x: coordinate(n.x + (e.key === "ArrowLeft" ? -delta : e.key === "ArrowRight" ? delta : 0)),
                        y: coordinate(n.y + (e.key === "ArrowUp" ? -delta : e.key === "ArrowDown" ? delta : 0))
                      });
                    }}>
                    <Icon aria-hidden data-progress={state ? state.tone : undefined} />
                    <span><strong>{titleOf(n)}</strong><span>{detail}</span></span>
                  </Button>
                </foreignObject>
                {outputs(n).map((on) => {
                  const active = n.id === wire?.from && wire?.on === on;
                  const title = t("connect") + " · " + label(n) + (on ? " · " + t(on) : "");
                  return <foreignObject key={on ?? "port"} x={column ? width / 2 - (on ? on === "TRUE" ? 54 : -22 : 14) : width - 11}
                    y={column ? height - 12 : height / 2 - 14 + (on ? on === "TRUE" ? -15 : 15 : 0)} width={36} height={28}>
                    {editable ? <Button variant="ghost" className={styles.port} data-port={n.id} data-on={on}
                      aria-pressed={active} aria-label={title} title={title}
                      onPointerDown={(e) => {
                        if (e.button !== 0 || !e.isPrimary) return;
                        e.currentTarget.setPointerCapture(e.pointerId);
                        select(n.id);
                        setWire(active ? undefined : { from: n.id, on });
                      }} onClick={(e) => {
                        if (e.detail === 0) {
                          select(n.id);
                          setWire(active ? undefined : { from: n.id, on });
                        }
                      }}>{on ? t(on) : <Plus aria-hidden />}</Button> : on && <span className={styles.branch}>{t(on)}</span>}
                  </foreignObject>;
                })}
              </g>;
            })}
          </g>
        </svg>
      </div>
      {editable && <div className={styles.tip} role="status">{wire ?
        <>{t(options.length ? "chooseTarget" : "noTarget")} <Button size="small" variant="ghost" onClick={cancel}>{t("cancelLink")}</Button></> :
        t(column ? "mobileTip" : "editTip")}</div>}
    </div>
    <section className={styles.inspector} aria-label={t("properties")}>
      <strong>{t("properties")}</strong>
      {node ? <>
        <FormField label={t("selected")}><NativeSelect name="selected-node" value={node.id}
          onChange={(e) => { cancel(); reveal(e.currentTarget.value); }}>
          {graph.nodes.map((n) => <option key={n.id} value={n.id}>{label(n)}</option>)}
        </NativeSelect></FormField>
        {editable && node.kind === "VERIFY" && <FormField label={t("pipeline")}>
          <NativeSelect name="node-pipeline" value={node.pipelineId ?? ""} onChange={(e) =>
            update(node.id, { pipelineId: e.currentTarget.value || undefined })}>
            <option value="">{t("choose")}</option>
            {node.pipelineId && !pipelines.some((p) => p.id === node.pipelineId) &&
              <option value={node.pipelineId} disabled>{t("unavailablePipeline")}</option>}
            {pipelines.map((p) => <option value={p.id} key={p.id} disabled={graph.nodes.some((n) => n !== node && n.pipelineId === p.id)}>
              {p.name}{p.name !== p.id ? " · " + p.id : ""}
            </option>)}
          </NativeSelect></FormField>}
        {editable && node.kind === "CONDITION" && <FormField label={t("condition")}>
          <NativeSelect name="node-condition" value={node.condition}
            onChange={(e) => update(node.id, { condition: e.currentTarget.value as ReleaseNode["condition"] })}>
            <option value="HAS_RETRY">{t("HAS_RETRY")}</option>
            <option value="ALL_FIRST_PASS">{t("ALL_FIRST_PASS")}</option>
          </NativeSelect></FormField>}
        {!editable && <div className={styles.info}>
          <strong>{detailOf(node) || titleOf(node)}</strong>
          {selectedState && <span data-progress={selectedState.tone}>{selectedState.text}</span>}
        </div>}
        <p>{t(`hint.${node.kind}`)}</p>
        {outputs(node).map((on) => {
          const next = graph.edges.find((edge) => edge.from === node.id && edge.on === on)?.to;
          const candidates = targets(graph, node, on);
          const target = graph.nodes.find((n) => n.id === next);
          const title = t(on === "TRUE" ? "yesPath" : on === "FALSE" ? "noPath" : "next");
          return editable ? <FormField key={title} label={title}>
            <NativeSelect name={on ? "next-" + on : "next-node"} value={next ?? ""} onChange={(e) => {
              cancel();
              onChange(connect(graph, node.id, e.currentTarget.value, on));
            }}>
              <option value="">{t("notLinked")}</option>
              {target && !candidates.some((n) => n.id === next) && <option value={next} disabled>{label(target)}</option>}
              {candidates.map((other) => <option key={other.id} value={other.id}>{label(other)}</option>)}
            </NativeSelect></FormField> : <div key={title} className={styles.destination}>
              <span>{title}</span>
              {target ? <Button variant="ghost" onClick={() => reveal(target.id)}>
                <span>{label(target)}</span><ChevronRight aria-hidden />
              </Button> : t("notLinked")}
            </div>;
        })}
        {editable && <Button size="small" variant="ghost" className={styles.remove} data-action="remove-node" onClick={() => {
          cancel();
          const nodes = graph.nodes.filter((n) => n !== node);
          onChange({ ...graph, nodes, edges: graph.edges.filter((e) => e.from !== node.id && e.to !== node.id) });
          select(nodes[0]?.id);
        }}><Trash2 aria-hidden />{t("remove")}</Button>}
      </> : <p>{t("none")}</p>}
    </section>
  </div>;
}
