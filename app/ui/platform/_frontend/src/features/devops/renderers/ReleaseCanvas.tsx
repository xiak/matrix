"use client";

import { lazy, Suspense, useLayoutEffect, useMemo, useRef, useState } from "react";
import { useTranslations } from "next-intl";
import { Ban, CalendarCheck2, CheckCircle2, ChevronRight, CircleDashed, CircleStop, CircleX, GitBranch, GitPullRequest,
  LayoutGrid, ListTree, LoaderCircle, PackageCheck, PanelRight, Plus, Rocket, SkipForward, SlidersHorizontal, Trash2, UserCheck, Workflow } from "lucide-react";
import { Button, FormField, NativeSelect } from "@ui/xiak";
import {
  connect, coordinate, inventoryPolicies, isRoot, kinds, outputs, planNodes, releaseNodeLimit, targets,
  type Branch, type Graph, type InventoryPolicy, type Kind, type ReleaseNode
} from "../domain/releaseGraph";
import { samePin, type TeamPin } from "../domain/teamTask";
import { ChooseTask, TaskProof, type PlanTasks } from "./ReleasePlanTasks";
import type { ResourceChoice } from "../repositories/provisioning";
import type { ReleaseFlow } from "../repositories/releaseFlow";
import styles from "./ReleaseComposer.module.css";

const icons = { VERIFY: GitPullRequest, PLAN_CHECK: CalendarCheck2, INVENTORY_CHECK: PackageCheck,
  CONDITION: GitBranch, APPROVAL: UserCheck, STOP: CircleStop, RELEASE: Rocket };
const statusIcons = { WAITING: CircleDashed, SUCCEEDED: CheckCircle2, SKIPPED: SkipForward,
  RUNNING: LoaderCircle, REJECTED: Ban, FAILED: CircleX, BLOCKED: CircleStop };
const ReleaseDiagram = lazy(() => import("./ReleaseDiagram"));
const nodeFormat = "application/x-matrix-flow-node";
type Link = { from: string; on?: Branch };
type Point = { x: number; y: number };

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

const columns: Kind[][] = [kinds.filter(isRoot), ["CONDITION"], ["STOP", "APPROVAL"], ["RELEASE"]];

// API-created flows may have no layout. Keep the frozen graph intact, and
// always respect a saved placement, including individual nodes at the origin.
export function canvasLayout(graph: Graph): Graph {
  if (graph.nodes.length < 2 || graph.nodes.some(n => n.x !== 0 || n.y !== 0)) return graph;
  const groups = columns.map(kinds => kinds.flatMap(kind => graph.nodes.filter(n => n.kind === kind)))
    .filter(group => group.length);
  const height = Math.max(...groups.map(group => group.length));
  const positions = new Map<string, Point>();
  groups.forEach((group, column) => group.forEach((node, row) => {
    const y = 49 + (height - group.length) * 62 + row * 124;
    positions.set(node.id, { x: 24 + column * 228, y });
  }));
  return { ...graph, nodes: graph.nodes.map(n => ({ ...n, ...positions.get(n.id) })) };
}

function freePosition(graph: Graph, kind: Kind): Point {
  const free = (x: number, y: number) =>
    graph.nodes.every((node) => Math.abs(node.x - x) > 184 || Math.abs(node.y - y) > 88);
  if (isRoot(kind)) {
    const x = graph.nodes.find((node) => isRoot(node.kind))?.x ?? 24;
    for (let y = 49; y < 4096; y += 124) if (free(x, y)) return { x, y };
  }
  for (let index = 0; index < 100; index++) {
    const x = 24 + (index % 3) * 220, y = 49 + Math.floor(index / 3) * 100;
    if (free(x, y)) return { x, y };
  }
  return { x: 24, y: 49 };
}

type CanvasProps = {
  graph: Graph; steps: ReleaseFlow["steps"]; state: ReleaseFlow["state"]; pipelines: ResourceChoice[];
  tasks: PlanTasks; results?: ReleaseFlow["planChecks"];
  editable: boolean; onChange: (next: Graph) => void;
};

// The execution view and the editor describe the same review gate.
export function stepProgress(node: ReleaseNode, state: ReleaseFlow["state"], steps: ReleaseFlow["steps"]) {
  const status = steps.find(s => s.nodeId === node.id)?.state;
  return node.kind === "RELEASE" && state === "WAITING_APPROVAL" && status === "BLOCKED" ? "AWAITING_REVIEW" : status;
}

export function ReleaseCanvas({ graph: saved, steps, state: batchState, pipelines, tasks, results, editable, onChange }: CanvasProps) {
  const t = useTranslations("ReleaseFlow");
  const kindName = (kind: Kind) => t(kind === "RELEASE" ? "RELEASE_NODE" : kind);
  const graph = useMemo(() => canvasLayout(saved), [saved]);
  const [selected, select] = useState(() => {
    const relevant = graph.nodes.find((n) =>
      (batchState === "WAITING_APPROVAL" && n.kind === "APPROVAL" &&
        steps.some((step) => step.nodeId === n.id && step.state === "WAITING")) ||
      (["APPROVED", "RELEASING", "FAILED", "SUCCEEDED"].includes(batchState) && n.kind === "RELEASE"));
    return relevant?.id ?? graph.nodes[0]?.id;
  });
  const [wire, setWire] = useState<Link>();
  const [picker, pick] = useState<{ position: Point; replace?: string }>();
  const canAdd = (kind: Kind) => graph.nodes.length < releaseNodeLimit &&
    (kind !== "PLAN_CHECK" || (graph.planRequired && planNodes(graph).length < 4)) &&
    (kind !== "INVENTORY_CHECK" || !graph.nodes.some(n => n.kind === kind));
  const [focus, setFocus] = useState<{ id: string }>();
  const [free, setFree] = useState(false);
  const [toolsOpen, setToolsOpen] = useState(false);
  const [inspecting, setInspecting] = useState(true);
  const [narrow, setNarrow] = useState<boolean>();
  const canvas = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    const element = canvas.current!;
    function measure() { setNarrow(element.clientWidth < 640); }
    measure();
    if (typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(measure);
    observer.observe(element);
    return () => observer.disconnect();
  }, []);
  const column = narrow === true && !free;
  const panel = narrow || inspecting;
  const node = graph.nodes.find((n) => n.id === selected) ?? graph.nodes[0];
  const source = graph.nodes.find((n) => n.id === wire?.from);
  const options = source ? targets(graph, source, wire?.on) : [];
  const titleOf = (n: ReleaseNode) => {
    const peers = graph.nodes.filter((other) => other.kind === n.kind);
    const index = peers.findIndex((other) => other.id === n.id);
    return kindName(n.kind) + (peers.length > 1 ? " " + (index + 1) : "");
  };
  const detailOf = (n: ReleaseNode) => {
    if (n.task) {
      const task = results?.find(row => row.nodeId === n.id) ?? tasks.active?.find(a => a.id === n.task?.id);
      return (task?.name ?? n.task.id.slice(0, 11)) + " · v" + n.task.version;
    }
    if (n.inventoryPolicy) return t(`inventory.${n.inventoryPolicy}`);
    if (n.kind === "VERIFY") return n.pipelineId
      ? pipelines.find((p) => p.id === n.pipelineId)?.name ?? n.pipelineId : t("choose");
    return n.condition ? t(n.condition) : "";
  };
  const label = (n: ReleaseNode) => [titleOf(n), detailOf(n)].filter(Boolean).join(" · ");
  function progress(n: ReleaseNode) {
    const status = stepProgress(n, batchState, steps);
    if (status === "AWAITING_REVIEW") {
      return { tone: "WAITING" as const, text: t("awaitReview") };
    }
    return status && { tone: status, text: t(`step.${status}`) };
  }
  function reveal(next: string) {
    select(next);
    setFocus({ id: next });
    if (column) requestAnimationFrame(() => {
      const target = Array.from(canvas.current?.querySelectorAll<HTMLButtonElement>("[data-node-id]") ?? [])
        .find(el => el.dataset.nodeId === next);
      target?.scrollIntoView?.({ block: "nearest", inline: "nearest" });
    });
  }
  function chooseTask(position: Point, replace?: string) {
    if (!editable || (!replace && !canAdd("PLAN_CHECK"))) return;
    setWire(undefined);
    tasks.setChoosing(true);
    tasks.refresh();
    pick({ position, replace });
  }
  function closePicker() {
    tasks.setChoosing(false);
    pick(undefined);
  }
  function add(kind: Kind, position = freePosition(graph, kind), task?: TeamPin) {
    if (!editable || !kinds.includes(kind) || !canAdd(kind)) return;
    if (kind === "PLAN_CHECK" && !task) return chooseTask(position);
    let i = 1;
    while (graph.nodes.some((n) => n.id === kind.toLowerCase() + i)) i++;
    const next: ReleaseNode = { id: kind.toLowerCase() + i, kind, x: coordinate(position.x), y: coordinate(position.y) };
    if (kind === "CONDITION") next.condition = "HAS_RETRY";
    if (kind === "INVENTORY_CHECK") next.inventoryPolicy = "REQUIRE_INVENTORY_V1";
    if (task) next.task = task;
    setWire(undefined);
    setToolsOpen(false);
    setInspecting(true);
    const added = { ...graph, nodes: [...graph.nodes, next] };
    const join = graph.nodes.find(n => n.kind === "CONDITION") ?? graph.nodes.find(n => n.kind === "APPROVAL");
    onChange((task || next.inventoryPolicy) && join ? connect(added, next.id, join.id) : added);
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
  function cancel() { setWire(undefined); }
  function beginLink(from: string, on?: Branch) {
    if (!editable) return;
    select(from);
    setWire(wire?.from === from && wire.on === on ? undefined : { from, on });
  }

  function renderNode(id: string) {
    const n = graph.nodes.find(item => item.id === id);
    if (!n) return null;
    const status = !editable && progress(n);
    const Icon = icons[n.kind], StateIcon = status && statusIcons[status.tone];
    const name = label(n) + (status ? " · " + status.text : "");
    const bound = n.pipelineId || n.task;
    const hint = bound ? kindName(n.kind) : isRoot(n.kind) || n.kind === "CONDITION" ? detailOf(n)
      : status ? status.text : t(`description.${n.kind}`);
    return <div className={styles.tile} data-kind={n.kind} data-skipped={status && status.tone === "SKIPPED" || undefined}>
      <Button variant="ghost" className={styles.node} data-node-id={n.id} data-kind={n.kind}
        data-eligible={options.some(o => o.id === n.id)} data-editable={editable && !column} aria-pressed={node?.id === n.id}
        aria-label={name} title={name} onClick={() => choose(n.id)}
        onKeyDown={event => {
          if (!editable || column || !event.key.startsWith("Arrow")) return;
          event.preventDefault();
          event.stopPropagation();
          const delta = event.shiftKey ? 1 : 8;
          update(n.id, {
            x: coordinate(n.x + (event.key === "ArrowLeft" ? -delta : event.key === "ArrowRight" ? delta : 0)),
            y: coordinate(n.y + (event.key === "ArrowUp" ? -delta : event.key === "ArrowDown" ? delta : 0))
          });
        }}>
        <span className={styles.symbol}><Icon aria-hidden /></span>
        <span className={styles.nodeText}><strong>{bound ? detailOf(n) : titleOf(n)}</strong><span>{hint}</span></span>
        {status && StateIcon && <StateIcon className={styles.nodeState} aria-hidden data-progress={status.tone} />}
      </Button>
      {outputs(n).map(on => {
        const edge = graph.edges.find(e => e.from === n.id && e.on === on);
        const title = t("connect") + " · " + label(n) + (on ? " · " + t(on) : "");
        return <span key={on ?? "out"} className={styles.connector} data-on={on} data-from={edge?.from} data-to={edge?.to}>
          {editable ? <Button variant="ghost" className={styles.port} data-port={n.id} data-on={on}
            aria-pressed={n.id === wire?.from && wire.on === on} aria-label={title} title={title}
            onClick={e => { e.stopPropagation(); beginLink(n.id, on); }}>
            {on ? t(on) : <Plus aria-hidden />}
          </Button> : on && <span className={styles.branch}>{t(on)}</span>}
        </span>;
      })}
    </div>;
  }

  const selectedState = node && progress(node);
  const pinned = node?.task && (results ?? tasks.active)?.find(a => samePin(a, node.task));
  const skipped = new Set(steps.filter(step => step.state === "SKIPPED").map(step => step.nodeId));
  return <div className={styles.editor} data-panel={panel} onKeyDown={e => {
    if (e.key === "Escape") { cancel(); setToolsOpen(false); }
  }}>
    <div className={styles.canvasColumn} ref={canvas}>
      <div className={styles.palette}>
        {narrow && editable && <Button size="small" variant="ghost" aria-expanded={toolsOpen}
          onClick={() => setToolsOpen(!toolsOpen)}><Plus aria-hidden />{t("nodes")}</Button>}
        {editable && <div className={styles.kinds} hidden={narrow && !toolsOpen} role="group" aria-label={t("nodes")}>
          {kinds.map(kind => {
            const Icon = icons[kind];
            const disabled = !canAdd(kind);
            return <Button key={kind} data-add={kind} size="small" variant="ghost" draggable={!column && !disabled}
              disabled={disabled} title={kind === "PLAN_CHECK" ? t("tasks.gate") : undefined} onDragStart={e => {
                e.dataTransfer.setData(nodeFormat, kind);
                e.dataTransfer.effectAllowed = "copy";
              }} onClick={() => add(kind)}><Icon aria-hidden />{kindName(kind)}</Button>;
          })}
        </div>}
        {!editable && <span className={styles.legend}><Workflow aria-hidden />{t("canvas")}<span>{graph.nodes.length}</span></span>}
        {narrow ? <Button size="small" variant="ghost" onClick={() => { cancel(); setFree(!free); setToolsOpen(false); }}>
          {column ? <LayoutGrid aria-hidden /> : <ListTree aria-hidden />}{t(column ? "free" : "vertical")}</Button> :
          <Button size="small" variant="ghost" iconOnly aria-label={t("properties")} title={t("properties")} aria-expanded={inspecting}
            onClick={() => setInspecting(!inspecting)}><PanelRight aria-hidden /></Button>}
      </div>
      {column ? <div role="region" aria-label={t("canvas")} className={styles.compact} data-canvas="vertical">
        {columns.flat().map(kind => {
          const group = graph.nodes.filter(n => n.kind === kind);
          return group.length > 0 && <div className={styles.stack} key={kind}>
            {group.map(n => <div key={n.id}>{renderNode(n.id)}</div>)}
          </div>;
        })}
      </div> : narrow !== undefined && <Suspense fallback={<div className={styles.viewport} aria-busy="true" />}>
        <ReleaseDiagram key={String(editable)} graph={graph} editable={editable} renderNode={renderNode} onChange={onChange}
          onSelect={choose} onDrop={add} reveal={focus} selected={node?.id} onPort={beginLink} skipped={skipped} />
      </Suspense>}
      {editable && <div className={styles.tip} role="status">{wire ?
        <>{t(options.length ? "chooseTarget" : "noTarget")} <Button size="small" variant="ghost" onClick={cancel}>{t("cancelLink")}</Button></> :
        t(column ? "mobileTip" : "editTip")}</div>}
    </div>
    {panel && <section className={styles.inspector} aria-label={t("properties")}>
      <strong className={styles.panelTitle}>
        <SlidersHorizontal aria-hidden />{t("properties")}
        {selectedState && <span data-progress={selectedState.tone}>{selectedState.text}</span>}
      </strong>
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
        {node.inventoryPolicy && (editable ? <FormField label={t("inventory.policy")}>
          <NativeSelect name="inventory-policy" value={node.inventoryPolicy}
            onChange={e => update(node.id, { inventoryPolicy: e.currentTarget.value as InventoryPolicy })}>
            {inventoryPolicies.map(policy => <option key={policy} value={policy}>{t(`inventory.${policy}`)}</option>)}
          </NativeSelect>
        </FormField> : <strong>{t(`inventory.${node.inventoryPolicy}`)}</strong>)}
        {node.task && <div className={styles.pinnedTask}>
          {pinned && <><strong><bdi>{pinned.name}</bdi> · v{pinned.version}</strong>
            <span>{t("tasks.limit", { count: pinned.minimumPipelines })}</span></>}
          <TaskProof pin={node.task} />
          {editable && <Button size="small" variant="secondary" data-action="replace-plan-task"
            onClick={() => chooseTask(node, node.id)}>{t("tasks.replace")}</Button>}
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
    </section>}
    {picker && editable && <ChooseTask tasks={tasks} graph={graph} replace={picker.replace} close={closePicker}
      choose={pin => {
        closePicker();
        if (picker.replace) update(picker.replace, { task: pin });
        else if (canAdd("PLAN_CHECK")) add("PLAN_CHECK", picker.position, pin);
      }} />}
  </div>;
}
