"use client";

import { lazy, Suspense, useCallback, useEffect, useId, useLayoutEffect, useRef, useState, type ComponentProps } from "react";
import { useTranslations } from "next-intl";
import { ArrowRight, CheckCheck, ChevronRight, FileCode2, FlaskConical, ScanSearch } from "lucide-react";
import { Alert, Badge, Button, Card, CreateButton, PageHeader, TableToolbar, Dialog, FormField, NativeSelect, Switch, TextArea } from "@ui/xiak";
import { TaskDetail } from "./TaskDetail";
import { ScriptChecks } from "./ScriptChecks";
import { addScript, fileLimit, previewWaves, type PreviewNode } from "../domain/verificationPreview";
import { VerificationPath } from "./VerificationPath";
import { HttpProblem } from "@/infrastructure/http/jsonRequest";
import type { ResourceChoice } from "../repositories/provisioning";
import type { CatalogTask } from "../repositories/taskCatalog";
import {
  activateGraph, goNodes, graphText, inspectGraph, orders, parseGraph, previewGraph, readGraph, sameGraph, saveGraph, stages,
  type Context, type Graph, type GraphTarget, type Order, type ResolvedTask
} from "../repositories/verificationGraph";
import { useProjectRead } from "./useProjectRead";
import styles from "./VerificationGraph.module.css";

const JobGraph = lazy(() => import("./PipelineJobGraph").then(m => ({ default: m.PipelineJobGraph })));

type Props = {
  withScript?: boolean;
  context: Context; project: ResourceChoice; pipelines: ResourceChoice[]; catalog: CatalogTask[]; salesClosed: boolean;
  onBack(): void; onExpired(): void;
};
type Failure = "denied" | "missing" | "changed" | "uncertain";
const actions = {
  "save-graph": { title: "saveTitle", label: "save" },
  "restore-fixed": { title: "restoreTitle", label: "restore" },
  "activate-graph": { title: "activateTitle", label: "activate" }
} as const;
type Action = keyof typeof actions;

export default function VerificationGraph({ project, pipelines, onBack, ...props }: Props) {
  const t = useTranslations("VerificationGraph");
  const market = useTranslations("TaskMarket");
  const [selection, select] = useState("");
  const [reload, bump] = useState(0);
  const [saving, busy] = useState(false);
  const [dirty, changed] = useState(false);
  const [leave, ask] = useState<() => void>();
  const pipeline = pipelines.find(p => p.id === selection && p.projectId === project.id);
  const { tenant, project: projectId, routes, credential } = props.context;
  const id = pipeline?.id;
  const script = props.catalog.find(task => task.id === "SOURCE_FILE_SIZE");
  const read = useCallback(async (signal: AbortSignal) => {
    const saved = await readGraph({ tenant, project: projectId, routes, credential }, id!, signal);
    if (saved.draft.spec.verificationGraph?.nodes.some(node =>
      "script" in node && node.script.scriptDigest !== script?.script.scriptDigest)) {
      throw new HttpProblem(409, "TASK_DEFINITION_CHANGED");
    }
    return saved;
  }, [tenant, projectId, routes, credential, id, script]);
  const result = useProjectRead(id ? read : undefined, props.onExpired, undefined, 0, reload);
  function navigate(action: () => void) {
    if (saving) return;
    if (dirty) ask(() => action);
    else action();
  }
  function reset(next: string) {
    changed(false);
    select(next);
    bump(n => n + 1);
  }
  return <section className={styles.workspace} aria-label={t("title")} data-verification-graph={project.id}>
    <PageHeader title={t("title")} context={project.name} scrollKey="verification-graph" focus
      back={{ label: market("back"), disabled: saving, onClick: () => navigate(onBack) }} />
    <TableToolbar variant="plain" controls={<label>{t("pipeline")}
      <NativeSelect name="graph-pipeline" value={id ?? ""} disabled={saving}
        onChange={e => { const next = e.currentTarget.value; navigate(() => reset(next)); }}>
        <option value="">{t("sandbox")}</option>
        {pipelines.map(item => <option key={item.id} value={item.id}>
          {item.name === item.id ? item.id : item.name + " · " + item.id}
        </option>)}
      </NativeSelect>
    </label>} tools={<Button data-action="reload-graph" variant="secondary" disabled={saving || (!!id && !result)}
      onClick={() => navigate(() => reset(id ?? ""))}>{t(id ? "reload" : "reset")}</Button>} />
    {selection && !pipeline ? <Alert status="warning"><span role="alert">{t("missing")}</span></Alert> :
      id && !result ? <Card.Loading label={t("loading")} /> :
        result?.error ? <Alert status="warning"><span role="alert">{t(result.error)}</span></Alert> :
          <Editor key={JSON.stringify([id, reload])} {...props} initial={result?.data} saving={saving} busy={busy}
            withScript={props.withScript && reload === 0} changed={changed} />}
    {leave && <Dialog open title={t("discard")} closeLabel={t("cancel")} onClose={() => ask(undefined)}
      footer={<>
        <Button variant="secondary" onClick={() => ask(undefined)}>{t("cancel")}</Button>
        <Button data-confirm="discard-graph" onClick={() => { ask(undefined); leave(); }}>{t("discardAction")}</Button>
      </>}>{t("discardHint")}</Dialog>}
  </section>;
}

type EditorProps = Omit<Props, "project" | "pipelines" | "onBack"> & {
  initial?: GraphTarget; changed(value: boolean): void; saving: boolean; busy(pending: boolean): void;
};
function Editor({ context, initial, onExpired, catalog, salesClosed, changed, saving, busy, withScript }: EditorProps) {
  const t = useTranslations("VerificationGraph");
  const scriptText = useTranslations("TaskMarket.script");
  const script = catalog.find(task => task.id === "SOURCE_FILE_SIZE");
  const add = useRef<HTMLButtonElement>(null);
  const [instances, setInstances] = useState<PreviewNode[] | undefined>(() =>
    initial?.order === "custom" ? inspectGraph(initial.draft.spec.verificationGraph!).nodes :
    withScript && script ? addScript(goNodes("parallel"), "script-1") : undefined);
  const toolchain = catalog.find(task => task.input === "SOURCE_SNAPSHOT")!.toolchainDigest;
  const [target, update] = useState(initial);
  const saved = target?.draft.spec.verificationGraph;
  const directory = target?.draft.spec.sourceDirectory;
  const scope = directory && <p className={styles.hint} data-source-directory={directory}>
    {t("sourceDirectory")} <code>{directory}</code>
  </p>;
  const savedTrial = !!saved?.mergeCandidate;
  const savedNodes = target?.order === "custom" ? inspectGraph(saved!).nodes : undefined;
  const savedText = graphText(target?.order && target.order !== "custom" ? target.order : "parallel");
  const [trial, setTrial] = useState(savedTrial);
  const [activated, markActivated] = useState(false);
  const [text, setText] = useState(savedText);
  const order = parseGraph(text);
  const [failure, fail] = useState<Failure>();
  const [action, confirm] = useState<Action>();
  const [request, submit] = useState<(signal: AbortSignal) => ReturnType<typeof previewGraph>>();
  const plan = useProjectRead(request, onExpired, result => {
    if (result.error === "denied" || result.error === "missing") {
      changed(false);
      fail(result.error);
    }
  });
  const pending = !!request && !plan;
  const locked = pending || saving;
  const canPreview = !!order && !locked && (!instances || (script && previewWaves(instances) &&
    instances.every(node => !node.parameters || fileLimit(node.parameters.maxFileKiB, script.script))));
  const write = useRef<AbortController | null>(null);
  const field = useId();
  const readOnly = salesClosed;
  const canSave = !!(order && plan?.data && target && !sameGraph(plan.data.graph, saved) && !readOnly);
  const canRestore = !!(target?.order && !readOnly);
  const unchanged = instances || savedNodes ? JSON.stringify(instances) === JSON.stringify(savedNodes) :
    target?.order ? order === target.order : text === savedText && !request;
  const canActivate = !!target && !readOnly && !activated && savedTrial === trial && unchanged && !plan?.error;
  const nextOrder = action === "restore-fixed" ? "fixed" : instances ? "custom" : order;
  const allowed = { "save-graph": canSave, "restore-fixed": canRestore, "activate-graph": canActivate };
  useEffect(() => () => {
    write.current?.abort();
    changed(false);
    busy(false);
  }, [busy, changed]);
  function change(next: string, candidate = trial, scripts: PreviewNode[] | null = instances ?? null) {
    setTrial(candidate);
    setText(next);
    submit(undefined);
    changed(candidate !== savedTrial || (scripts || savedNodes ? JSON.stringify(scripts ?? undefined) !== JSON.stringify(savedNodes) : next !== savedText));
  }
  function editNodes(nodes: PreviewNode[]) {
    const hasScript = nodes.some(node => node.parameters);
    setInstances(hasScript ? nodes : undefined);
    if (hasScript) {
      change(text, trial, nodes);
      return;
    }
    change(graphText(nodes), trial, null);
    requestAnimationFrame(() => add.current?.focus());
  }
  async function save() {
    if (!target || !action || write.current || locked || !allowed[action]) return;
    const controller = new AbortController();
    const { signal } = controller;
    write.current = controller;
    busy(true);
    changed(false);
    confirm(undefined);
    const timer = setTimeout(() => {
      controller.abort();
      fail("uncertain");
      busy(false);
    }, 30000);
    try {
      const next = action === "activate-graph"
        ? await activateGraph(context, target, toolchain, signal)
        : await saveGraph(context, target, action === "save-graph" ? plan!.data!.graph : undefined, signal);
      if (signal.aborted) return;
      update(next);
      setTrial(!!next.draft.spec.verificationGraph?.mergeCandidate);
      markActivated(action === "activate-graph");
      if (next.order !== "custom") {
        setInstances(undefined);
        setText(graphText(next.order ?? "parallel"));
      }
      if (!next.order) submit(undefined);
    } catch (error) {
      if (signal.aborted) return;
      const status = error instanceof HttpProblem ? error.status : 0;
      fail(status === 401 || status === 403 ? "denied" : status === 404 ? "missing" :
        status === 409 || status === 412 ? "changed" : "uncertain");
      if (status === 401) onExpired();
    } finally {
      clearTimeout(timer);
      if (!signal.aborted) busy(false);
      write.current = null;
    }
  }
  if (failure) return <Alert status="warning"><span role="alert" data-graph-error={failure}>{t(failure)}</span></Alert>;
  return <div className={styles.editor}>
    {target ? <div className={styles.line} data-graph-version={target.metadata.resourceVersion}>
      <strong>{t("draft")} v{target.metadata.resourceVersion}</strong>
      <Badge status="info">{t(target.order ?? "fixed")}</Badge>
      <span className={styles.hint}>{t(savedTrial ? "trial" : "head")}</span>
      <span className={styles.hint}>{t("active")} · {target.activeRevision ? "v" + target.activeRevision.revision : t("inactive")}</span>
      {activated ? <span className={styles.hint} role="status" data-graph-activated={target.activeRevision?.revision}>{t("activated")}</span> :
        target !== initial && <span className={styles.hint} role="status" data-graph-saved={target.metadata.resourceVersion}>{t("saved")}</span>}
      {!readOnly && !activated && <Button data-action="activate-graph" size="small" variant="secondary"
        disabled={!canActivate || locked} aria-haspopup="dialog" onClick={() => confirm("activate-graph")}>
        {t("activate")}
      </Button>}
    </div> : <p className={styles.hint}>{t("try")}</p>}
    {scope}
    {target && !target.order && !instances && <p className={styles.hint}>{t("fixedHint")}</p>}
    <div>
      <Switch name="merge-candidate" checked={trial} disabled={locked || !!directory}
        onChange={event => change(text, event.currentTarget.checked)}>{t("verifyTrial")}</Switch>
      <p className={styles.hint}>{t(trial ? "trialHint" : "headHint")}</p>
    </div>
    {instances && script ? <ScriptChecks nodes={instances} task={script} locked={locked} onChange={editNodes} /> : <>
      <div className={styles.line} role="group" aria-label={t("dependency")}>
        {orders.map(item => <Button key={item} variant="secondary" size="small" aria-pressed={order === item}
          data-graph-order={item} disabled={locked} onClick={() => change(graphText(item))}>{t(item)}</Button>)}
        {script && <CreateButton ref={add} data-action="add-script" variant="secondary" label={scriptText("add")}
          disabled={locked || !order} onClick={() => order && editNodes(addScript(goNodes(order), "script-1"))} />}
      </div>
      {order && <Drawing order={order} trial={trial} />}
      <details className={styles.text}>
        <summary>{t("edit")}</summary>
        <FormField label={t("dependency")} id={field} hint={order ? t("syntax") : undefined}>
          <TextArea name="graph-text" required id={field} disabled={locked} rows={2} maxLength={160} spellCheck={false}
            aria-invalid={!order} aria-describedby={!order ? field + "-error" : undefined}
            value={text} onChange={e => change(e.currentTarget.value)} />
        </FormField>
      </details>
      {!order && <FormField.Feedback id={field} error={t("invalid")} />}
    </>}
    <div className={styles.line}>
      <Button variant={plan?.data ? "secondary" : "primary"} data-action="preview-graph" disabled={!canPreview}
        loading={pending} onClick={() => canPreview && order && submit(() => (signal: AbortSignal) =>
          previewGraph(context, instances ?? order, catalog, signal, trial))}>
        {t("preview")}
      </Button>
      {target && !readOnly && <Button data-action="save-graph" disabled={!canSave || locked} aria-haspopup="dialog"
        onClick={() => confirm("save-graph")}>{t("save")}</Button>}
      {canRestore && <Button data-action="restore-fixed" variant="secondary" disabled={locked} aria-haspopup="dialog"
        onClick={() => confirm("restore-fixed")}>{t("restore")}</Button>}
    </div>
    {saving && <span role="status">{t("saving")}</span>}
    {plan?.error && <Alert status="warning"><span role="alert" data-graph-error={plan.error === "changed" ? "definition" : plan.error}>
      {t(plan.error === "changed" ? "definition" : plan.error)}
    </span></Alert>}
    {plan?.data && <div className={styles.report} data-graph-plan="ready" data-script-plan={instances ? "true" : undefined}>
      <div className={styles.line} role="status">
        <Badge status="success">{instances ? scriptText("compiled") : t("compiled")}</Badge>
        <span className={styles.hint} data-graph-source={trial ? "TRIAL" : "HEAD"} data-checkout-mode={plan.data.checkout.mode}>
          {plan.data.checkout.id}@{plan.data.checkout.version} · {t(trial ? "trial" : "head")}
        </span>
        {!instances && <span className={styles.hint}>{plan.data.waves.map(group => group.join(" + ")).join(" → ")}</span>}
      </div>
      {!instances && <p className={styles.hint}>{t("sharedSource")}</p>}
      <Schedule plan={plan.data} />
      <details className={styles.proof}>
        <summary>{t("proof")}</summary>
        <dl>
          <dt>{t("digest")}</dt><dd><code>{plan.data.planDigest}</code></dd>
          <dt>{t("image")}</dt><dd><code>{plan.data.toolchainImageDigest}</code></dd>
        </dl>
      </details>
    </div>}
    <p className={styles.hint}>{t("boundary")}</p>
    {action && target && <Dialog open title={t(actions[action].title)}
      closeLabel={t("cancel")} onClose={() => confirm(undefined)}
      footer={<>
        <Button variant="secondary" onClick={() => confirm(undefined)}>{t("cancel")}</Button>
        <Button data-confirm={action} disabled={!allowed[action] || locked}
          onClick={() => void save()}>{t(actions[action].label)}</Button>
      </>}>
      <div className={styles.editor}>
        <strong><bdi>{target.metadata.id}</bdi> · v{target.metadata.resourceVersion}</strong>
        {scope}
        {action === "save-graph" && trial !== savedTrial ?
          <span>{t(savedTrial ? "trial" : "head")} → {t(trial ? "trial" : "head")}</span> :
          <span>{t(action !== "restore-fixed" && trial ? "trial" : "head")}</span>}
        {action === "activate-graph" ? <>
          <span>{t("binding")} · <bdi>{target.draft.spec.repositoryBindingId}</bdi></span>
          <span>{t("active")} · {target.activeRevision ? "v" + target.activeRevision.revision : t("inactive")} → v{(target.activeRevision?.revision ?? 0) + 1}</span>
          {target.order === "custom" ? <ScriptSummary graph={saved!} /> :
            <span>{t(target.order ?? "fixed")} · <code>{stages(target.order ?? "testFirst").map(wave =>
              wave.map(id => id + "@1").join(" + ")).join(" → ")}</code></span>}
          <details>
            <summary>{t("image")}</summary>
            <code>{toolchain}</code>
          </details>
          <p>{t("activateHint")}</p>
        </> : <>
          {nextOrder && <span>{nextOrder !== target.order && <>{t(target.order ?? "fixed")} → </>}{t(nextOrder)}</span>}
          {action === "save-graph" && instances && plan?.data && <ScriptSummary graph={plan.data.graph} />}
          <p>{t("confirmHint")}</p>
        </>}
      </div>
    </Dialog>}
  </div>;
}

function ScriptSummary({ graph }: { graph: Graph }) {
  const t = useTranslations("TaskMarket");
  const { nodes, waves, scriptDigest } = inspectGraph(graph);
  return <div className={styles.summary} data-graph-confirmation="">
    {waves.flat().map(id => {
      const n = nodes.find(item => item.id === id)!;
      return <div key={id} data-confirm-node={id}>
        <strong>{id} · {t(`names.${n.parameters ? "SOURCE_FILE_SIZE" : n.id}`)} v1</strong>
        {n.parameters && <span>{t(`script.${n.parameters.fileSet}`)} · {n.parameters.maxFileKiB} KiB</span>}
        <span>{t("script.needs")} · {n.needs.join(" + ") || "CHECKOUT"}</span>
      </div>;
    })}
    <details><summary>{t("script.digest")}</summary><code>{scriptDigest}</code></details>
  </div>;
}

function Schedule({ plan }: { plan: Awaited<ReturnType<typeof previewGraph>> }) {
  const t = useTranslations("TaskMarket");
  const [diagram, show] = useState(false);
  const scripted = plan.graph.nodes.some(n => "script" in n);
  const rows = plan.resolvedTasks.map((entry, index) => ({
    entry, id: "nodeId" in entry ? entry.nodeId : entry.task.id,
    needs: plan.graph.nodes[index - 1]?.needs
  }));
  const waves = [["CHECKOUT"], ...plan.waves].map(group => group.map(id => rows.find(row => row.id === id)!));
  return <>
    {scripted && <>
      <div className={styles.line}>
        <code data-plan-waves="">{plan.waves.map(group => group.join(" + ")).join(" → ")}</code>
        <Button size="small" variant="secondary" data-action="show-preview-graph" aria-expanded={diagram}
          onClick={() => show(!diagram)}>{t(diagram ? "script.hideGraph" : "script.showGraph")}</Button>
      </div>
      {diagram && <Dependencies columns={waves.map((wave, index) => ({
        name: index ? t("script.wave", { count: index }) : t("names.CHECKOUT"),
        jobs: wave.map(({ id, needs, entry }) => ({
          id, state: "", after: !needs ? [] : needs.length ? needs : ["CHECKOUT"],
          content: <>
            <strong>{id}</strong>
            {"nodeId" in entry && <small>{entry.parameters.fileSet} · {entry.parameters.maxFileKiB} KiB</small>}
          </>
        }))
      }))} />}
    </>}
    <div>{waves.flat().map(({ id, entry, needs }) =>
      <ResolvedDefinition key={id} entry={entry} needs={scripted ? needs : undefined} />)}</div>
  </>;
}

function Dependencies({ columns }: Pick<ComponentProps<typeof JobGraph>, "columns">) {
  const t = useTranslations("TaskMarket.script");
  const host = useRef<HTMLDivElement>(null);
  const [selected, select] = useState("");
  const target = columns.flatMap(c => c.jobs).find(job => job.id === selected) ?? columns.at(-1)!.jobs[0]!;
  const summary = useId();
  const [wide, setWide] = useState(false);
  useLayoutEffect(() => {
    if (typeof ResizeObserver === "undefined") return;
    const element = host.current!;
    const measure = () => setWide(element.clientWidth >= Math.max(680, columns.length * 140));
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(element);
    return () => observer.disconnect();
  }, [columns.length]);
  return <div ref={host} className={styles.dependencies}>
    {wide ? <Suspense fallback={<p role="status">{t("loadingGraph")}</p>}>
      <JobGraph dense={false} hidden={false} directTo={target.id} columns={columns.map(column => ({
        name: column.name,
        jobs: column.jobs.map(job => ({
          ...job,
          content: job.after.length ? <Button variant="ghost" size="small" className={styles.diagramNode}
            data-job={job.id} aria-controls={summary} aria-pressed={target.id === job.id}
            onClick={() => select(job.id)}>{job.content}</Button> :
            <div className={styles.diagramNode} data-job={job.id}>{job.content}</div>
        }))
      }))} />
      <output id={summary} data-selected-needs={target.id}>
        <strong>{target.id}</strong> · {t("needs")} · <code>{target.after.join(" + ")}</code>
      </output>
    </Suspense> : <div className={styles.compactGraph} data-compact-graph="">
      {columns.map(column => <section key={column.name}>
        <strong>{column.name}</strong>
        {column.jobs.map(job => <div key={job.id}>
          <div className={styles.diagramNode} data-job={job.id}>{job.content}</div>
          {job.after.length > 0 && <span className={styles.hint}>{t("needs")} · {job.after.join(" + ")}</span>}
        </div>)}
      </section>)}
    </div>}
  </div>;
}

function ResolvedDefinition({ entry, needs }: { entry: ResolvedTask; needs?: string[] }) {
  const t = useTranslations("TaskMarket");
  const { task } = entry;
  return <details className={styles.resolved} data-resolved-task={task.id} data-task-version={task.version}
    data-input-from={entry.inputFrom} data-resolved-node={"nodeId" in entry ? entry.nodeId : task.id}>
    <summary>
      <ChevronRight size={16} aria-hidden />
      <strong>{"nodeId" in entry ? entry.nodeId + " · " : ""}{t(`names.${task.id}`)}</strong>
      <code>{task.id}@{task.version}</code>
      <span>{t(task.input)} <ArrowRight size={14} aria-label={t("output")} /> {t(task.output)}</span>
    </summary>
    {needs && <p className={styles.predecessors}>{t("script.needs")} · <code data-resolved-needs="">
      {needs.length ? needs.join(" + ") : "CHECKOUT"}
    </code></p>}
    <TaskDetail resolved={entry} />
  </details>;
}

function Drawing({ order, trial }: { order: Order; trial: boolean }) {
  const t = useTranslations("VerificationGraph");
  const task = useTranslations("TaskMarket");
  return <VerificationPath order={order} start={
    <div className={styles.node} data-checkout-mode={trial ? "MERGE_CANDIDATE" : "HEAD"}>
      <FileCode2 size={19} aria-hidden />
      <div><strong>{task(trial ? "MERGE_CANDIDATE" : "HEAD")}</strong><code>CHECKOUT@1</code></div>
    </div>
  } end={<span className={styles.endpoint}><CheckCheck size={18} aria-hidden />{t("gate")}</span>}>
    {id => {
      const Icon = id === "GO_TEST" ? FlaskConical : ScanSearch;
      return <div className={styles.node} data-graph-task={id}>
        <Icon size={19} aria-hidden />
        <div><strong>{task(`names.${id}`)}</strong><code>{id}@1</code></div>
      </div>;
    }}
  </VerificationPath>;
}
