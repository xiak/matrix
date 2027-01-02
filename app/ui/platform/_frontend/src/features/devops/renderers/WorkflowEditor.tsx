"use client";

import { lazy, memo, Suspense, useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type KeyboardEvent, type ReactNode, type MouseEvent, type PointerEvent } from "react";
import { useTranslations } from "next-intl";
import { ArrowDown, ArrowLeft, ArrowRight, ArrowUp, Blocks, ChevronDown, ChevronRight, LayoutTemplate, Library, List, Network, Plus, Redo2, Trash2, Undo2, X } from "lucide-react";
import { ActionMenu, Button, Checkbox, ChoiceGroup, CreateButton, Dialog, FormField, Input, Spinner, type ActionMenuItem } from "@ui/xiak";
import { autoPosition, canReorder, connectionIssue, defaultParameters, maxExtent, maxOffset, nextId, nodeCodes, nodeKinds, relocateNode, sameDefinition, validName, withLayout, type NodeKind, type WorkflowGraph, type WorkflowLayout, type WorkflowNode } from "../domain/workflowModel";
import type { InvocationTarget } from "../domain/workflowModel";
import type { Point, Size } from "./jobLayout";
import type { Camera, TextWidth } from "./PipelineJobGraph";
import type { ResourceChoice } from "../repositories/provisioning";
import { ModelChoice, NodeActions, NodeIcon, NodeLibrary, ParametersForm, pipelineChoices, type CanvasPoint } from "./WorkflowNodes";
import styles from "./WorkflowModels.module.css";
import run from "./PipelineRun.module.css";

const Diagram = lazy(() => import("./PipelineJobGraph").then(m => ({ default: m.PipelineJobGraph })));
const CardParameters = memo(ParametersForm);
type Stage = WorkflowGraph["stages"][number];
type Add = { stage: string; after?: WorkflowNode; point?: CanvasPoint };
type Selection = { stage: string; node?: string };
type Snapshot = { graph: WorkflowGraph; choice: Selection };
type EditHistory = { applied: WorkflowGraph; past: Snapshot[]; future: Snapshot[] };
type Commands = {
  label: string; actions: ActionMenuItem[]; add(): void; full: boolean;
  input: string; output: string; linking: boolean; eligible?: boolean; begin(): void; connect(): void;
};
type LinkMessage = ReturnType<typeof connectionIssue> | "fromOutput" | "edgeAdded" | "size" | "dropConflict";

function contextKey(event: KeyboardEvent) {
  return event.key === "ContextMenu" || (event.shiftKey && event.key === "F10");
}

function menuPoint(e: MouseEvent | KeyboardEvent, trigger: HTMLElement): CanvasPoint {
  if ("clientX" in e) return { x: e.clientX, y: e.clientY, trigger };
  // The focused canvas or a partially visible card can extend past the viewport.
  const rect = trigger.getBoundingClientRect();
  return {
    x: Math.max(8, Math.min(window.innerWidth - 8, rect.left + Math.min(16, rect.width / 2))),
    y: Math.max(8, Math.min(window.innerHeight - 8, rect.bottom)),
    trigger
  };
}

const portType: Record<NodeKind, string> = {
  JIRA_SYNC: "issue", JIRA_TRANSITION: "issue", SHADOW_BRANCH: "source", SOURCE_CHECK: "source",
  PIPELINE: "run", JOINT_TEST: "run", CODE_REVIEW: "review", APPROVAL: "review", SECURITY_CHECK: "report",
  EXECUTION_ORIGIN: "report", JOIN: "report"
};

// Use the rendered scale at pointer-down. Screen coordinates remain stable
// when the SDK moves other stages or the pointer leaves the corner.
function ResizeGrip({ stage, node, label, hint, value, change }: {
  stage?: string; node?: string; label: string; hint: string; value?: Size; change(value?: Size, preview?: boolean): void;
}) {
  const drag = useRef<{ pointer: number; x: number; y: number; scale: number; size: Size; original?: Size }>(undefined);
  function dimensions(element: HTMLElement) {
    const box = element.closest<HTMLElement>("[data-frame-height]")!;
    return { scale: box.getBoundingClientRect().width / box.offsetWidth,
      size: { width: box.offsetWidth, height: Number(box.dataset.frameHeight) } };
  }
  function cancel(button: HTMLButtonElement) {
    const start = drag.current;
    if (!start) return;
    drag.current = undefined;
    if (button.hasPointerCapture(start.pointer)) button.releasePointerCapture(start.pointer);
    change(start.original);
  }
  function pointer(e: PointerEvent<HTMLButtonElement>, finish: boolean) {
    const start = drag.current;
    if (!start || e.pointerId !== start.pointer) return;
    e.stopPropagation();
    if (finish) drag.current = undefined;
    const dx = Math.round((e.clientX - start.x) / start.scale);
    const dy = Math.round((e.clientY - start.y) / start.scale);
    change(!dx && !dy ? start.original : {
      width: dx ? start.size.width + dx : start.original?.width ?? 0,
      height: dy ? start.size.height + dy : start.original?.height ?? 0
    }, !finish);
  }
  return <Button variant="ghost" size="small" iconOnly className={styles.resizeGrip}
    data-resize-stage={stage} data-resize-node={node} aria-label={label} title={hint}
    onPointerDown={e => {
      if (e.button !== 0 || !e.isPrimary) return;
      const metrics = dimensions(e.currentTarget);
      if (!(metrics.scale > 0)) return;
      e.preventDefault();
      e.stopPropagation();
      e.currentTarget.focus({ preventScroll: true });
      e.currentTarget.setPointerCapture(e.pointerId);
      drag.current = { ...metrics, pointer: e.pointerId, x: e.clientX, y: e.clientY, original: value };
    }}
    onPointerMove={e => pointer(e, false)} onPointerUp={e => pointer(e, true)}
    onPointerCancel={e => cancel(e.currentTarget)} onLostPointerCapture={e => cancel(e.currentTarget)}
    onKeyDown={e => {
      if (e.key === "Escape" && drag.current) {
        e.preventDefault();
        e.stopPropagation();
        cancel(e.currentTarget);
        return;
      }
      if (drag.current) return;
      const delta = e.shiftKey ? 32 : 8;
      const dx = e.key === "ArrowRight" ? delta : e.key === "ArrowLeft" ? -delta : 0;
      const dy = e.key === "ArrowDown" ? delta : e.key === "ArrowUp" ? -delta : 0;
      if (!dx && !dy && e.key !== "Home") return;
      e.preventDefault();
      e.stopPropagation();
      const { size } = dimensions(e.currentTarget);
      change(e.key === "Home" ? undefined : {
        width: dx ? size.width + dx : value?.width ?? 0,
        height: dy ? size.height + dy : value?.height ?? 0
      });
    }}
    onClick={e => { if (!e.detail) change(); }} onDoubleClick={() => change()}>
    <svg viewBox="0 0 12 12" aria-hidden><path d="M2 10 10 2M7 10 10 7" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" /></svg>
  </Button>;
}

function NodeCard({ grip, node, selected, select, commands, kind, label, summary, t, inline, pipelines, change, incoming, membership }: {
  grip?: ReactNode; node: WorkflowNode; selected: boolean; select(): void; commands?: Commands; kind: string; label: string; summary: string;
  t: ReturnType<typeof useTranslations<"WorkflowModels">>; inline: boolean; pipelines: ReturnType<typeof pipelineChoices>;
  change(node: WorkflowNode): void; incoming?: string; membership?: string;
}) {
  const [folded, fold] = useState(false);
  const number = <span className={styles.code} title={membership ? kind + " · " + membership : kind}>
    <NodeIcon kind={node.kind} />{nodeCodes[node.kind]}{membership && <span className={styles.membership}>· {membership}</span>}
  </span>;
  return <div className={styles.node} data-job={"job-" + node.id} data-selected={selected} data-folded={folded}>
    {commands && <>
      <Button variant="ghost" className={styles.port} title={commands.input} aria-label={commands.input}
        data-input={node.id} data-wire={incoming} data-connectable={commands.eligible} onClick={commands.connect}><span /></Button>
      <Button variant="ghost" className={styles.port} title={commands.output} aria-label={commands.output}
        data-output={node.id} data-wire={portType[node.kind]} aria-pressed={commands.linking} onClick={commands.begin}><span /></Button>
    </>}
    <div className={styles.nodeTitle}>
      {inline && <Button variant="ghost" iconOnly size="small" data-fold-node={node.id}
        aria-label={t(folded ? "expand" : "fold") + " · " + label} aria-expanded={!folded}
        onClick={() => fold(!folded)}>{folded ? <ChevronRight /> : <ChevronDown />}</Button>}
      <Button className={styles.pick} variant="ghost" title={label} aria-label={label || kind} aria-pressed={selected}
        data-model-node={node.id} onClick={select}>
        {!inline && <NodeIcon kind={node.kind} />}<span>{node.name || kind}</span>
      </Button>
    </div>
    {inline ? <>
      <div className={styles.io}>
        <span title={t(`inputs.${node.kind}`)}>{node.needs.length ? t("connection") + " · " + node.needs.length : t("input")}</span>
        <span title={t(`outputs.${node.kind}`)}>{t(`outputs.${node.kind}`)}</span>
      </div>
      {!folded && <div className={styles.inline} data-node-summary={node.id} title={summary}>
        {["JOIN", "SOURCE_CHECK", "JOINT_TEST", "EXECUTION_ORIGIN"].includes(node.kind)
          ? <span>{node.kind === "JOIN" ? summary : t(`use.${node.kind}`)}</span>
          : <CardParameters inline t={t} node={node} disabled={!commands} change={change} pipelines={pipelines} />}
      </div>}
    </> : <span className={styles.summary} title={summary} data-node-summary={node.id}>{summary}</span>}
    {(commands || inline) && <div className={styles.nodeTools}>
      {inline && number}
      {commands && <>
        <Button variant="ghost" iconOnly size="small" disabled={commands.full} onClick={commands.add}
          data-node-after={node.id} title={commands.actions[1]!.label} aria-label={commands.actions[1]!.label}><Plus /></Button>
        <ActionMenu label={commands.label} iconOnly size="small" actions={commands.actions} />
      </>}
    </div>}
    {!folded && grip}
  </div>;
}

function move<T>(list: T[], from: number, to: number) {
  const next = list.slice();
  next.splice(to, 0, ...next.splice(from, 1));
  return next;
}

export function WorkflowEditor({ graph, editable, onChange: apply, pipelines, targets = [], busy, leave, templates }: {
  targets?: InvocationTarget[]; graph: WorkflowGraph; editable: boolean; onChange(graph: WorkflowGraph): void; pipelines: ResourceChoice[];
  busy: boolean; leave(): void; templates?: () => void;
}) {
  const t = useTranslations("WorkflowModels");
  const choices = useMemo(() => pipelineChoices(pipelines), [pipelines]);
  const { stages, nodes } = graph;
  const [choice, select] = useState<Selection>({ stage: stages[0]!.id, node: nodes[0]?.id });
  const selected = nodes.find(n => n.id === choice.node);
  const current = stages.find(s => s.id === (selected?.stageId ?? choice.stage)) ?? stages[0]!;
  const index = stages.indexOf(current);
  const [pending, showLibrary] = useState<Add>();
  const [menu, showMenu] = useState<{ node: string; point: CanvasPoint }>();
  const menuNode = nodes.find(n => n.id === menu?.node);
  const [removal, remove] = useState<WorkflowNode>();
  const [list, toggle] = useState(false);
  const [inspecting, inspect] = useState(false);
  const camera = useRef<Camera>(undefined);
  // Only explicit positions are shared. Unplaced elements follow the normal
  // column layout. Pan, zoom and an in-progress resize stay local to the viewer.
  const placements = useMemo(() => {
    const result = new Map<string, Point>();
    for (const s of stages) if (s.layout?.position) result.set("stage-" + s.id, s.layout.position);
    for (const n of nodes) if (n.layout?.position) result.set("job-" + n.id, n.layout.position);
    return result;
  }, [stages, nodes]);
  function changeLayout(key: string, change: (prior: WorkflowLayout) => WorkflowLayout) {
    if (!editable) return;
    const apply = <T extends Stage>(item: T) => withLayout(item, change(item.layout ?? {}));
    if (key.startsWith("stage-")) onChange({ stages: stages.map(s => "stage-" + s.id === key ? apply(s) : s), nodes });
    else onChange({ stages, nodes: nodes.map(n => "job-" + n.id === key ? apply(n) : n) });
  }
  const [link, start] = useState<string>();
  const [notice, announce] = useState<LinkMessage>();
  const source = editable ? nodes.find(n => n.id === link) : undefined;
  const drag = useRef<{ id: number; node: WorkflowNode; x: number; y: number; moved: boolean }>(undefined);
  const wire = useRef<SVGPathElement>(null);
  function cancelLink() {
    drag.current = undefined;
    wire.current?.removeAttribute("d");
    start(undefined);
    announce(undefined);
  }
  function changeStage(id: string, target: string) {
    cancelLink();
    const next = relocateNode(graph, id, target);
    if (!next) return announce("dropConflict");
    onChange(next);
    select({ stage: target, node: id });
  }
  function place(key: string, point: Point, target?: string) {
    if (target) return changeStage(key.slice(4), target);
    if (link || notice || drag.current) cancelLink();
    const offset = (n: number) => Math.max(-maxOffset, Math.min(maxOffset, Math.round(n)));
    changeLayout(key, layout => ({ ...layout, position: { x: offset(point.x), y: offset(point.y) } }));
  }
  const [resizing, previewSize] = useState<{ key: string; size?: Size }>();
  function requested(key: string, layout?: WorkflowLayout) {
    if (resizing?.key === key) return resizing.size;
    if (layout?.width || layout?.height) return { width: layout.width ?? 0, height: layout.height ?? 0 };
  }
  function size(key: string, value?: Size, preview?: boolean) {
    const extent = (n: number) => Math.max(0, Math.min(maxExtent, Math.round(n)));
    const width = extent(value?.width ?? 0), height = extent(value?.height ?? 0);
    if (preview) return previewSize({ key, size: { width, height } });
    previewSize(undefined);
    changeLayout(key, ({ position }) => ({
      ...(position && { position }), ...(width && { width }), ...(height && { height })
    }));
  }
  function grip(item: Stage, label: string, stage: boolean) {
    if (grouped || !editable) return;
    const { id } = item;
    const key = (stage ? "stage-" : "job-") + id;
    return <ResizeGrip stage={stage ? id : undefined} node={stage ? undefined : id}
      label={t(stage ? "resizeStage" : "resizeNode") + " · " + label}
      hint={t("resizeHint")} value={requested(key, item.layout)} change={(value, preview) => size(key, value, preview)} />;
  }
  const [width, resize] = useState(0);
  const surface = useRef<HTMLDivElement>(null);
  const layout = useRef<HTMLDivElement>(null);
  const name = useRef<HTMLInputElement>(null);
  const dropClick = useRef(false);
  const focus = useRef(false);
  const focusName = (next: Selection) => { focus.current = true; inspect(true); select(next); };
  useEffect(() => {
    if (!focus.current) return;
    focus.current = false;
    name.current?.focus();
    name.current?.select();
  }, [choice]);
  useEffect(() => {
    const element = layout.current!;
    if (typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(() => resize(element.clientWidth));
    observer.observe(element);
    return () => observer.disconnect();
  }, []);
  // Each discrete gesture contributes one immutable graph. A saved revision,
  // another model or a refreshed definition has a new graph identity.
  const [history, record] = useState<EditHistory>();
  const typing = useRef<Element | null>(null);
  const { past, future } = history?.applied === graph ? history : { past: [], future: [] };
  function onChange(next: WorkflowGraph) {
    if (!editable || sameDefinition(graph, next)) return;
    const input = document.activeElement;
    const field = input instanceof HTMLInputElement && ["text", "number"].includes(input.type) ? input : null;
    const merge = field && field === typing.current && past.length > 0;
    typing.current = field;
    record({ applied: next, past: merge ? past : [...past.slice(-39), { graph, choice }], future: [] });
    apply(next);
  }
  function restore(redo: boolean) {
    if (!editable || busy || pending || menu || removal || drag.current || resizing) return;
    const item = (redo ? future : past).at(-1);
    if (!item) return;
    typing.current = null;
    cancelLink();
    // The diagram can remount after a structural edit. Keep the next shortcut
    // on the persistent surface when the focused control is about to disappear.
    const active = document.activeElement;
    if (!active?.closest("[data-action=undo-edit],[data-action=redo-edit]") ||
        (redo ? future : past).length === 1) surface.current?.focus({ preventScroll: true });
    const from = { graph, choice };
    record({ applied: item.graph, past: redo ? [...past, from] : past.slice(0, -1),
      future: redo ? future.slice(0, -1) : [...future, from] });
    select(item.choice);
    apply(item.graph);
  }
  const undoTools = editable && <div className={styles.history} role="group" aria-label={t("editHistory")}>
    <Button data-action="undo-edit" size="small" iconOnly variant="ghost" aria-label={t("undo")} title={t("undo") + " (Ctrl/⌘ Z)"}
      aria-keyshortcuts="Control+Z Meta+Z" disabled={!past.length} onClick={() => restore(false)}><Undo2 aria-hidden /></Button>
    <Button data-action="redo-edit" size="small" iconOnly variant="ghost" aria-label={t("redo")} title={t("redo") + " (Ctrl/⌘ Shift Z)"}
      aria-keyshortcuts="Control+Y Control+Shift+Z Meta+Shift+Z" disabled={!future.length} onClick={() => restore(true)}><Redo2 aria-hidden /></Button>
  </div>;
  const compact = width < 680;
  const grouped = compact || list;
  function closeInspector() {
    inspect(false);
    const button = selected ? "[data-model-node=" + selected.id + "]" : "[data-model-stage=" + current.id + "]";
    (surface.current?.querySelector<HTMLElement>(button) ?? surface.current)?.focus({ preventScroll: true });
  }
  const edgeCount = nodes.reduce((sum, node) => sum + node.needs.length, 0);
  const stageFull = stages.length === 12;
  const full = nodes.length === 48;
  function stageAfter() {
    let i = stages.length + 1;
    while (stages.some(s => s.name === t("stageName") + " " + i)) i++;
    return { id: nextId("s", stages), name: t("stageName") + " " + i };
  }
  function addStage() {
    if (stageFull) return;
    cancelLink();
    const added = stageAfter();
    onChange({ stages: [...stages, added], nodes });
    focusName({ stage: added.id });
  }
  function add(kind: NodeKind, shared?: InvocationTarget) {
    if (!pending || !editable || full) return;
    cancelLink();
    const { after, stage } = pending;
    const target = stages.find(s => s.id === stage) ?? stageAfter();
    const added: WorkflowNode = { id: nextId("n", nodes), name: t(`kind.${kind}`), stageId: target.id, kindVersion: 1,
      needs: after ? [after.id] : [], ...(shared ? { kind: "PIPELINE", name: shared.name, mode: "INVOKE",
        pipelineId: shared.pipelineId, pipelineRevision: shared.pipelineRevision } : defaultParameters(kind)) };
    onChange({ stages: stage ? stages : [...stages, target], nodes: [...nodes, added] });
    showLibrary(undefined);
    focusName({ stage: target.id, node: added.id });
  }
  function update(node: WorkflowNode) {
    cancelLink();
    onChange({ stages, nodes: nodes.map(n => n.id === node.id ? node : n) });
  }
  // An unchanged card can keep its controls when another item moves. Dispatch
  // edits against the latest graph so they never restore an earlier layout.
  const updateRef = useRef(update);
  useLayoutEffect(() => { updateRef.current = update; });
  const changeParameter = useCallback((node: WorkflowNode) => updateRef.current(node), []);
  function connect(from: WorkflowNode | undefined, to: WorkflowNode) {
    cancelLink();
    if (!from) return announce("fromOutput");
    const issue = connectionIssue(graph, from, to);
    if (issue) return announce(issue);
    update({ ...to, needs: [...to.needs, from.id] });
    select({ stage: to.stageId, node: to.id });
    inspect(true);
    announce("edgeAdded");
  }
  // The SDK owns pan and zoom. Only the temporary drag line uses viewport coordinates.
  function beginDrag(e: PointerEvent<HTMLDivElement>) {
    dropClick.current = false;
    if (!editable || !e.isPrimary || e.button !== 0 || grouped) return;
    const port = (e.target as Element).closest<HTMLElement>("[data-output]");
    const node = nodes.find(n => n.id === port?.dataset.output);
    if (!port || !node) return;
    e.stopPropagation();
    port.focus({ preventScroll: true });
    port.setPointerCapture(e.pointerId);
    const rect = port.getBoundingClientRect();
    drag.current = { id: e.pointerId, node, x: rect.left + rect.width / 2, y: rect.top + rect.height / 2, moved: false };
  }
  function dragLine(e: PointerEvent<HTMLDivElement>) {
    const d = drag.current;
    if (!d || d.id !== e.pointerId) return;
    e.stopPropagation();
    if (!d.moved) {
      if (Math.hypot(e.clientX - d.x, e.clientY - d.y) < 6) return;
      d.moved = true;
      announce(undefined);
      start(d.node.id);
    }
    const box = e.currentTarget.getBoundingClientRect();
    const x = d.x - box.left, y = d.y - box.top;
    const tx = e.clientX - box.left, ty = e.clientY - box.top;
    const bend = Math.max(30, (tx - x) / 2);
    wire.current?.setAttribute("d", `M${x} ${y} C${x + bend} ${y},${tx - bend} ${ty},${tx} ${ty}`);
  }
  function drop(e: PointerEvent<HTMLDivElement>) {
    const d = drag.current;
    if (!d || d.id !== e.pointerId) return;
    if (!d.moved) { drag.current = undefined; return; }
    e.stopPropagation();
    dropClick.current = true;
    cancelLink();
    const hit = document.elementFromPoint(e.clientX, e.clientY);
    if (!hit || !editable || !e.currentTarget.contains(hit)) return;
    const target = hit.closest<HTMLElement>("[data-input]");
    const node = nodes.find(n => n.id === target?.dataset.input);
    if (node) connect(d.node, node);
    else if (!hit.closest("button,[data-job],[data-stage-header],svg")) {
      const menu = commands(d.node, stages.findIndex(s => s.id === d.node.stageId));
      if (!menu.full) menu.add();
      else announce(edgeCount >= 128 ? "edgeLimit" : "size");
    }
  }
  function duplicate(node: WorkflowNode) {
    cancelLink();
    const copy = { ...node, id: nextId("n", nodes), name: Array.from(node.name).slice(0, 53).join("") + " · " + t("duplicateName") };
    onChange({ stages, nodes: [...nodes, autoPosition(copy)] });
    focusName({ stage: copy.stageId, node: copy.id });
  }
  function erase(node: WorkflowNode) {
    cancelLink();
    remove(undefined);
    onChange({ stages, nodes: nodes.filter(n => n !== node).map(n => ({ ...n, needs: n.needs.filter(id => id !== node.id) })) });
    focusName({ stage: node.stageId });
  }
  function commands(n: WorkflowNode, i: number, point?: CanvasPoint): Commands {
    const next = stages[i + 1];
    const disabled = full || (!next && stageFull) || edgeCount >= 128;
    const addNext = () => showLibrary({ stage: next?.id ?? "", after: n, point });
    return {
      input: t("input") + " · " + label(n), output: t("output") + " · " + label(n), linking: source === n,
      eligible: source && !connectionIssue(graph, source, n),
      begin() { cancelLink(); if (source !== n) start(n.id); },
      connect() { connect(source, n); },
      label: t("actions") + " · " + n.name, add: addNext, full: disabled,
      actions: [
        { id: "configure", label: t("configure"), onSelect: () => focusName({ stage: n.stageId, node: n.id }) },
        { id: "after", label: t("successor"), disabled, onSelect: addNext },
        { id: "duplicate", label: t("duplicate"), disabled: full || edgeCount + n.needs.length > 128, onSelect: () => duplicate(n) },
        { id: "remove", label: t("deleteNode"), danger: true, onSelect: () => remove(n) }
      ]
    };
  }
  // Size the fields for their labels and choices rather than for the user's
  // current entry. Typing a status or selecting another mode must not move the graph.
  function cardWidth(node: WorkflowNode, text: TextWidth) {
    const input = node.needs.length ? t("connection") + " · " + node.needs.length : t("input");
    const title = 40 + text(node.name || t(`kind.${node.kind}`), 13);
    const ports = 34 + text(input) + text(t(`outputs.${node.kind}`));
    // 26px card insets, two 24px step buttons and room between label and value.
    const choice = (label: string, ...values: string[]) =>
      84 + text(label) + Math.max(84, ...values.map(v => text(v, 13)));
    let field = 0;
    switch (node.kind) {
      case "PIPELINE": field = Math.max(choice(t("shortMode"), t("observe"), t("invoke")),
        choice(t("pipelineLabel"), t("auto"))); break;
      case "JIRA_SYNC": field = choice(t("shortSync"), t("option.PULL"), t("option.PUSH")); break;
      case "SHADOW_BRANCH": field = choice(t("shortBase"), t("option.TARGET"), t("option.SOURCE")); break;
      case "SECURITY_CHECK": field = choice(t("report"), t("option.STATIC_ANALYSIS"), t("option.DEPENDENCY_RISK")); break;
      case "JIRA_TRANSITION": field = 44 + text(t("targetStatus")) + 124; break;
      case "APPROVAL": field = choice(t("hours")); break;
      case "CODE_REVIEW": field = choice(t("people")); break;
    }
    return Math.max(title, ports, field);
  }
  function heading(stage: Stage, position: number) {
    const step = t("stageStep", { index: position + 1 });
    return <div className={styles.stage} data-stage-header={stage.id}>
      <Button size="small" variant="ghost" aria-pressed={!selected && stage === current} title={stage.name}
        data-model-stage={stage.id} onClick={() => focusName({ stage: stage.id })}>
        <strong>{!grouped && stage.name && step !== stage.name && <>{step} · </>}{stage.name || step}</strong></Button>
      {editable && <Button iconOnly variant="ghost" size="small" data-add-node={stage.id} disabled={full}
        aria-label={t("newNode") + " · " + stage.name} title={t("newNode")} onClick={() => showLibrary({ stage: stage.id })}><Plus /></Button>}
      {grip(stage, stage.name || step, true)}
    </div>;
  }
  const label = (n: WorkflowNode) => n.name + (nodes.some(other => other.id !== n.id && other.name === n.name) ? " · " + n.id : "");
  function summary(n: WorkflowNode) {
    switch (n.kind) {
      case "PIPELINE": {
        const mode = t(n.mode === "OBSERVE" ? "observe" : "invoke");
        const pipeline = choices.find(p => p.id === n.pipelineId);
        const identity = pipeline?.marker ?? pipeline?.name ?? n.pipelineId;
        return identity ? identity + " · " + mode : mode;
      }
      case "CODE_REVIEW": return typeof n.minimumReviews === "number" ? t("atLeast", { count: n.minimumReviews }) : t("countRange", { max: 8 });
      case "APPROVAL": return typeof n.timeoutHours === "number" ? t("wait", { count: n.timeoutHours }) : t("countRange", { max: 168 });
      case "JIRA_SYNC": return t(`option.${n.direction}`);
      case "JIRA_TRANSITION": return n.targetStatus.trim() || t("unconfigured");
      case "SHADOW_BRANCH": return t(`option.${n.base}`);
      case "SECURITY_CHECK": return t(`option.${n.reportType}`);
      case "JOIN": return t("joinCount", { count: n.needs.length });
      default: return t(`outputs.${n.kind}`);
    }
  }
  const columns = stages.map((s, i) => {
    const stageNodes = nodes.filter(n => n.stageId === s.id);
    const measure = (text: TextWidth) => Math.max(
      text(t("stageStep", { index: i + 1 }) + " · " + s.name, 14) + 28,
      ...stageNodes.map(n => cardWidth(n, text))
    );
    return { name: s.name, stageId: s.id, measure, requested: requested("stage-" + s.id, s.layout), heading: heading(s, i), jobs: stageNodes.map(n => ({
      requested: requested("job-" + n.id, n.layout), twoRows: n.kind === "PIPELINE",
      id: "job-" + n.id, state: "defined", after: n.needs.map(id => "job-" + id),
      wire: "var(--wire-" + portType[n.kind] + ")",
      content: <NodeCard grip={grip(n, label(n), false)} node={n} selected={menuNode ? menuNode === n : (grouped || inspecting) && selected === n} kind={t(`kind.${n.kind}`)} label={label(n)} summary={summary(n)}
        t={t} inline={!grouped} pipelines={choices} change={changeParameter} incoming={n.needs.length ? portType[nodes.find(p => p.id === n.needs[0])!.kind] : undefined}
        membership={placements.has("job-" + n.id) ? s.name : undefined}
        select={() => focusName({ stage: s.id, node: n.id })} commands={editable ? commands(n, i) : undefined} />
    })) };
  });
  // The SDK takes initial topology once. Label and parameter edits keep the zoom and selection.
  const topology = JSON.stringify([stages.map(s => s.id), nodes.map(n => [n.id, n.needs])]);
  function context(e: MouseEvent | KeyboardEvent) {
    const target = e.target as HTMLElement;
    if (!editable || !surface.current?.contains(target) || target.closest("[data-action=undo-edit],[data-action=redo-edit],input,textarea,select,[contenteditable],[role=combobox],[data-step-for]")) return;
    const card = target.closest<HTMLElement>("[data-job]");
    const node = card?.querySelector<HTMLElement>("[data-model-node]");
    const stage = target.closest<HTMLElement>("[data-stage-header]")?.dataset.stageHeader;
    if (!node && (full || !stage && target.closest("button"))) return;
    e.preventDefault();
    e.stopPropagation();
    cancelLink();
    const trigger = target.closest<HTMLElement>("button") ?? node ?? (target.tabIndex >= 0 ? target : surface.current);
    trigger.focus({ preventScroll: true });
    const point = menuPoint(e, trigger);
    if (node) showMenu({ node: node.dataset.modelNode!, point });
    else showLibrary({ stage: stage ?? current.id, point });
  }
  const prior = stages.slice(0, index);
  const siblings = nodes.filter(n => n.stageId === current.id);
  const allowed = (id: string, stage: string) => !!relocateNode(graph, id, stage);
  const destination = pending && (stages.find(s => s.id === pending.stage)?.name ?? stageAfter().name);
  const newNode = () => showLibrary({ stage: current.id });
  const tools = [
    { id: "model-library", label: t("library"), Icon: Library, disabled: busy, onSelect: leave },
    ...(editable ? [{ id: "node-library", label: t("nodes"), Icon: Blocks, disabled: full, onSelect: newNode }] : []),
    ...(templates ? [{ id: "model-templates", label: t("templates"), Icon: LayoutTemplate, disabled: busy, onSelect: templates }] : [])
  ];

  return <section data-model-editor className={styles.editor} onBlurCapture={() => { typing.current = null; }}
    onKeyDownCapture={e => {
      if (editable && (e.ctrlKey || e.metaKey) && !e.altKey && !e.nativeEvent.isComposing &&
          !pending && !menu && !removal && e.target instanceof HTMLElement && e.currentTarget.contains(e.target) &&
          !e.target.closest("input, textarea, select, [contenteditable], [role=combobox], [role=dialog], [role=menu]")) {
        const key = e.key.toLowerCase();
        if (key === "z" || key === "y" && !e.shiftKey) {
          e.preventDefault();
          e.stopPropagation();
          if (!e.repeat) restore(key === "y" || e.shiftKey);
          return;
        }
      }
      if (e.key === "Escape" && !pending && !removal && (source || drag.current)) {
        dropClick.current = !!drag.current;
        cancelLink();
      }
    }}>
    <div className={styles.toolbar} data-floating={!grouped}>
      <div className={styles.toolTitle}>
        <div className={styles.collapsed}>
          <ActionMenu iconOnly label={t("tools")} disabled={busy} size="small" actions={tools} />
        </div>
        <strong>{t("canvas")}</strong><small>{t("design")}</small>
        {grouped && undoTools}
      </div>
      {!compact && <Button variant="ghost" size="small" data-action="toggle-layout" onClick={() => toggle(!list)}>
        {list ? <Network /> : <List />}{t(list ? "canvas" : "list")}</Button>}
      {editable && <>
        <CreateButton data-action="add-stage" variant="secondary" label={t("addStage")} disabled={stageFull} onClick={addStage} />
        <CreateButton data-action="new-node" variant="secondary" label={t("newNode")} disabled={full}
          aria-haspopup="dialog" onClick={newNode} />
      </>}
    </div>
    <div className={styles.layout} ref={layout} data-inspecting={inspecting} data-grouped={grouped}>
      <div className={styles.rail} role="group" aria-label={t("tools")}>
        {tools.map(({ id, label, Icon, disabled, onSelect }) => <Button variant="ghost" key={id} data-action={id}
          disabled={disabled} title={label} onClick={onSelect}><Icon aria-hidden />
          {id === "model-library" ? t("shortLibrary") : id === "model-templates" ? t("shortTemplates") : label}
        </Button>)}
      </div>
      <div className={styles.surface} ref={surface} role="region" aria-label={t("canvas")} tabIndex={0}
        data-connecting={!!source} onPointerDownCapture={beginDrag} onPointerMoveCapture={dragLine}
        onPointerUpCapture={drop} onPointerCancelCapture={cancelLink}
        onClickCapture={e => { if (dropClick.current && e.detail) { dropClick.current = false; e.stopPropagation(); } }}
        onContextMenuCapture={context} onKeyDownCapture={e => { if (contextKey(e)) context(e); }}>
        {!grouped && undoTools}
        {editable && <div role="status" className={styles.linkInfo}>
          {source ? <>{source.name} · {t("toInput")} <Button size="small" variant="ghost" onClick={cancelLink}>{t("cancel")}</Button></> :
            notice ? t(notice) : null}
        </div>}
        {!grouped && editable && <svg className={styles.wire} aria-hidden><path ref={wire} /></svg>}
        {grouped ? <div className={styles.list}>{columns.map((column, i) => <section key={stages[i]!.id}>
          {column.heading}
          {column.jobs.map(job => <div key={job.id}>{job.content}
            {!!job.after.length && <p><span>{t("needs")} · </span>
              {job.after.map(id => label(nodes.find(n => "job-" + n.id === id)!)).join("、")}</p>}
          </div>)}
          {!column.jobs.length && <small>{t("emptyColumn")}</small>}
          {i < stages.length - 1 && <ChevronRight className={styles.arrow} aria-hidden />}
        </section>)}</div> : <div className={styles.viewport}>
          <div className={run.root} data-columns={stages.length}>
            <Suspense fallback={<Spinner />}><Diagram key={topology} graphLabel={t("canvas")} columns={columns}
              modeling={camera} placements={placements} panHint={t(editable ? "dragHint" : "hand")}
              stageDrag={editable ? { allowed, place, arrangeLabel: t("arrange"),
                arrange() { cancelLink(); onChange({ stages: stages.map(autoPosition), nodes: nodes.map(autoPosition) }); } } : undefined}
              directTo={inspecting && selected ? "job-" + selected.id : undefined}
              detailed dense={false} hidden={false} /></Suspense>
          </div>
        </div>}
      </div>
      {(grouped || inspecting) && <aside className={styles.inspector} aria-label={t("configure")}
        onKeyDown={e => { if (e.key === "Escape" && !grouped && !e.nativeEvent.isComposing) closeInspector(); }}>
        <div className={styles.heading}><strong>{selected ? t("configure") : t("editStage")}</strong>
          {selected && <Button size="small" variant="ghost" onClick={() => focusName({ stage: current.id })}>{t("editStage")}</Button>}
          {!grouped && <Button size="small" variant="ghost" iconOnly aria-label={t("close")} data-action="close-inspector"
            onClick={closeInspector}><X /></Button>}
        </div>
        {!selected ? <>
          <FormField label={t("stageName")} error={validName(current.name) ? undefined : t("names")}>
            <Input name="stage-name" ref={name} required value={current.name} title={current.name} invalid={!validName(current.name)} disabled={!editable}
            onChange={e => onChange({ nodes, stages: stages.map(s => s === current ? { ...s, name: e.currentTarget.value } : s) })} /></FormField>
          {editable && <div className={styles.actions}>
            {([-1, 1] as const).map(by => {
              const next = stages[index + by] && move(stages, index, index + by);
              return <Button key={by} size="small" variant="secondary" disabled={!next || !canReorder(graph, next)}
                onClick={() => { if (next) onChange({ stages: next.map(autoPosition), nodes: nodes.map(autoPosition) }); }}>
                {by < 0 ? <ArrowLeft /> : <ArrowRight />}{t(by < 0 ? "earlier" : "later")}</Button>;
            })}
            <Button size="small" variant="ghost" iconOnly disabled={!!siblings.length || stages.length <= 1}
              title={t("deleteStage")} aria-label={t("deleteStage")} onClick={() => {
                const next = stages.filter(s => s !== current);
                onChange({ stages: next, nodes });
                focusName({ stage: next[Math.max(0, index - 1)]!.id });
              }}><Trash2 /></Button>
          </div>}
          <small>{t("orderHint")}</small>
        </> : <>
          <FormField label={t("nodeName")} error={validName(selected.name) ? undefined : t("names")}>
            <Input name="node-name" required ref={name} disabled={!editable} value={selected.name} title={selected.name} invalid={!validName(selected.name)}
            onChange={e => update({ ...selected, name: e.currentTarget.value })} /></FormField>
          <ModelChoice t={t} label={t("nodeType")} name="node-kind" disabled={!editable} value={selected.kind}
            options={nodeKinds.map(k => ({ value: k, label: t(`kind.${k}`), description: nodeCodes[k] }))}
            change={value => {
              const kind = value as NodeKind;
              const { id, needs, stageId, kindVersion } = selected;
              update({ id, needs, stageId, kindVersion, ...(selected.layout && { layout: selected.layout }), ...defaultParameters(kind),
                name: selected.name === t(`kind.${selected.kind}`) ? t(`kind.${kind}`) : selected.name });
            }} />
          <small>{t(`use.${selected.kind}`)}<br />{t(`inputs.${selected.kind}`)} → {t(`outputs.${selected.kind}`)}</small>
          <ParametersForm t={t} node={selected} pipelines={choices} disabled={!editable} change={update} />
          <ModelChoice t={t} name="node-stage" label={t("stageName")} disabled={!editable} value={current.id}
            options={stages.map((s, i) => ({ value: s.id, label: (i + 1) + " · " + s.name, disabled: !allowed(selected.id, s.id) }))}
            change={stageId => changeStage(selected.id, stageId)} />
          {index > 0 && <ChoiceGroup className={styles.needs} legend={t("needs") + " · " + selected.needs.length + " / 8"}>
            {prior.map(stage => {
              const inputs = nodes.filter(n => n.stageId === stage.id);
              return !!inputs.length && <div key={stage.id} className={styles.stageNeeds}><small>{stage.name}</small>
                {inputs.map(n => {
                  const checked = selected.needs.includes(n.id);
                  return <Checkbox key={n.id} name="node-needs" value={n.id} checked={checked}
                    disabled={!editable || !checked && (selected.needs.length === 8 || edgeCount === 128)}
                    onChange={() => update({ ...selected, needs: checked ? selected.needs.filter(id => id !== n.id) : [...selected.needs, n.id] })}>
                    {label(n)}</Checkbox>;
                })}
              </div>;
            })}
          </ChoiceGroup>}
          {editable && <div className={styles.actions}>
            {([-1, 1] as const).map(by => {
              const other = siblings[siblings.indexOf(selected) + by];
              return <Button size="small" iconOnly variant="ghost" key={by} disabled={!other}
                aria-label={t(by < 0 ? "moveUp" : "moveDown")} onClick={() => {
                  if (!other) return;
                  onChange({ stages, nodes: move(nodes, nodes.indexOf(selected), nodes.indexOf(other))
                    .map(n => n === selected || n === other ? autoPosition(n) : n) });
                }}>
                {by < 0 ? <ArrowUp /> : <ArrowDown />}</Button>;
            })}
            <Button size="small" variant="ghost" onClick={() => remove(selected)}><Trash2 />{t("deleteNode")}</Button>
          </div>}
        </>}
      </aside>}
    </div>
    {menu && menuNode && editable && <NodeActions point={menu.point} close={() => showMenu(undefined)}
      commands={commands(menuNode, stages.findIndex(s => s.id === menuNode.stageId), menu.point)} />}
    {pending && editable && <NodeLibrary targets={targets} point={pending.point} destination={[pending.after?.name, destination].filter(Boolean).join(" → ")}
      close={() => showLibrary(undefined)} choose={add} />}
    {removal && editable && <Dialog open title={t("deleteNode")} closeLabel={t("close")} onClose={() => remove(undefined)}
      footer={<><Button variant="secondary" onClick={() => remove(undefined)}>{t("cancel")}</Button>
        <Button variant="danger" data-confirm="delete-node" onClick={() => erase(removal)}>{t("deleteNode")}</Button></>}>
      <strong>{removal.name}</strong><p>{t("removeHint")}</p>
    </Dialog>}
  </section>;
}
