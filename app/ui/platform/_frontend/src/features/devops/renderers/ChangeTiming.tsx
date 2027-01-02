"use client";

import { lazy, Suspense, useCallback, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { useTranslations } from "next-intl";
import { List, Network, SquareTerminal } from "lucide-react";
import { RefreshButton, Badge, Button, Dialog, Spinner, Table } from "@ui/xiak";
import { deliveryClient, readNodeLog, type TimingReference, type WorkbenchRun, type DeliveryRoutes } from "../repositories/delivery";
import { logID, logNode, type LogNode, type LogPosition } from "../repositories/runLogStream";
import { changeTiming, stepID, type ChangeTiming, type CheckSnapshot, type NodeReceipt } from "../repositories/changeTiming";
import { isScript, type CheckID } from "../domain/verificationPreview";
import { inspectGraph } from "../repositories/verificationGraph";
import { runGraphDensity } from "./jobLayout";
import { VerificationPath } from "./VerificationPath";
import { moveSelection } from "./DeliveryWorkbench";
import { CheckIssueNotice } from "./DeliveryWorkbench";
import { useProjectRead } from "./useProjectRead";
import styles from "./ChangeTiming.module.css";

const NodeLogPanel = lazy(() => import("./RunLogDialog").then(m => ({ default: m.NodeLogPanel })));
const JobGraph = lazy(() => import("./PipelineJobGraph").then(m => ({ default: m.PipelineJobGraph })));

export const duration = (us: number) => {
  if (us < 1000) return us + " µs";
  if (us < 1_000_000) return us / 1000 + " ms";
  const minutes = Math.floor(us / 60_000_000);
  const seconds = (us % 60_000_000) / 1_000_000;
  return (minutes ? minutes + " min " : "") + seconds + " s";
};

function TimeRange({ startedAt, completedAt }: Pick<ChangeTiming, "startedAt" | "completedAt">) {
  return <div className={styles.range}>
    <time dateTime={startedAt}>{startedAt.slice(0, -1).replace("T", " ")} UTC</time>
    {completedAt && <time dateTime={completedAt}>– {completedAt.slice(0, -1).replace("T", " ")} UTC</time>}
  </div>;
}

const resultTones = { RESERVED: "info", PASSED: "success", FAILED: "danger", CANCELLED: "warning", NOT_RUN: "neutral" } as const;

function CheckoutResult({ task }: { task: ChangeTiming["tasks"][number] }) {
  const t = useTranslations("ChangeTiming");
  const market = useTranslations("TaskMarket");
  const { checkout, snapshot } = task;
  if (!checkout || !snapshot) return <p>{t(task.completedAt ? "missingSnapshot" : "pendingSnapshot")}</p>;
  return <div data-checkout-receipt={checkout.mode}>
    <div className={styles.line}><strong>{market(checkout.mode)}</strong><code>{checkout.id}@{checkout.version}</code></div>
    <dl className={styles.steps}>
      {(["headCommit", "trustedBaseCommit", "mergeBase", "archiveDigest"] as const).map(key => {
        const value = snapshot[key];
        return value && <div key={key} className={styles.line}>
          <dt>{t(key)}</dt><dd><Table.Identifier value={value} /></dd>
        </div>;
      })}
    </dl>
    <dl className={styles.totals}>
      <div><dt>{t("archiveBytes")}</dt><dd>{snapshot.archiveBytes} B</dd></div>
      <div><dt>{t("expandedBytes")}</dt><dd>{snapshot.expandedBytes} B</dd></div>
      <div><dt>{t("pathCount")}</dt><dd>{snapshot.pathCount}</dd></div>
    </dl>
  </div>;
}

type Layout = ReturnType<typeof inspectGraph>;
type Attempt = ChangeTiming["tasks"][number];
type Access = { routes: DeliveryRoutes; credential: string; onExpired(): void };
type Selection = { node: LogNode; mode: "graph" | "page" | "record" };
function hasOutput(task: Attempt, id: CheckID) {
  const state = task.nodeStates?.[id];
  return state === "PASSED" || state === "FAILED" || state === "RESERVED";
}

function NodeOutput({ routes, credential, onExpired, runId, node }: Access & { runId: string; node: LogNode }) {
  const t = useTranslations("ChangeTiming.output");
  const region = useRef<HTMLDivElement>(null);
  const [cursor, advance] = useState<LogPosition>();
  const [revision, retry] = useState(0);
  const read = useCallback((signal: AbortSignal) => readNodeLog(routes, credential, runId, node, cursor, signal),
    [routes, credential, runId, node, cursor]);
  const result = useProjectRead(read, onExpired, undefined, 0, revision);
  const page = result?.data;
  function navigate(next?: LogPosition) {
    region.current?.focus({ preventScroll: true });
    if (next) advance(next);
    else retry(value => value + 1);
  }
  return <div ref={region} tabIndex={-1} className={styles.output} data-node-log={result?.error ?? (!page ? "loading" :
    page.expired ? "expired" : page.content ? "ready" : "empty")} aria-busy={!result}>
    {!result ? <p role="status"><Spinner /> {t("loading")}</p> : !page ? <>
      <p role="alert">{t(result.error === "unavailable" ? "unavailable" : "denied")}</p>
      {result.error === "unavailable" && <Button variant="secondary" size="small" data-action="retry-node-log"
        onClick={() => navigate()}>{t("retry")}</Button>}
    </> : !page.content ? <p role="status">{t(page.expired ? "expired" : "empty")}</p> : <>
      <pre tabIndex={0} aria-label={t("label")}>{page.content}</pre>
      {page.next && <Button variant="secondary" size="small" data-action="next-node-log"
        onClick={() => navigate(page.next)}>{t("next")}</Button>}
    </>}
  </div>;
}

function ReceiptDetails({ receipt }: { receipt: NodeReceipt }) {
  const t = useTranslations("ChangeTiming");
  const [open, expand] = useState(false);
  const { task } = receipt;
  return <dd className={styles.receipt}>
    <details data-node-receipt={receipt.nodeId ?? task.id} data-task-version={task.version} onToggle={event => expand(event.currentTarget.open)}>
      <summary>{t("nodeReceipt")} <code>{receipt.nodeId && receipt.nodeId + " · "}{task.id}@{task.version}</code></summary>
      {open && <dl className={styles.steps}>
        {(["planDigest", "toolchainImageDigest", "sourceArchiveDigest", "contentDigest"] as const).map(key =>
          <div key={key} className={styles.line} data-receipt-digest={key}>
            <dt>{t(key)}</dt><dd><Table.Identifier value={receipt[key]} /></dd>
          </div>)}
      </dl>}
    </details>
  </dd>;
}

function VerificationResults({ task, layout, output }: {
  task: Attempt; layout?: Layout; output(node: LogNode, reserved: boolean): ReactNode;
}) {
  const t = useTranslations("ChangeTiming");
  const name = useTranslations("TaskMarket.names");
  const { verification: receipt, nodeTimings } = task;
  const market = useTranslations("TaskMarket");
  const dependency = receipt?.waves && (layout?.order === "custom" ? "custom" : receipt.waves.length === 1 ? "independent" : "sequential");
  const order: CheckID[] = layout?.waves.flat() ?? receipt?.waves?.flat() ?? ["GO_TEST", "GO_VET"];
  return <>
    {!receipt && <p>{t(task.nodeReceipts ? "partialReceipts" : task.completedAt ? "missingSteps" : "pendingSteps")}</p>}
    {dependency && <p data-check-dependency={dependency}>{dependency === "custom" ? market("script.shared") : t(dependency)}</p>}
    {(receipt || nodeTimings || task.nodeStates) && <dl className={styles.steps} aria-label={t("steps")} data-verification-result={receipt?.conclusion}>
      {order.map(kind => {
        const step = receipt?.steps.find(item => stepID(item) === kind);
        const spec = layout?.nodes.find(n => n.id === kind);
        const node = nodeTimings?.[kind];
        const proof = task.nodeReceipts?.[kind];
        const state = step?.conclusion ?? task.nodeStates?.[kind];
        if (!state && !node) return null;
        return <div className={styles.line} key={kind} data-check-step={step && kind} data-result={step?.conclusion}
          data-node-record={kind} tabIndex={-1}>
          <dt>{isScript(kind) ? <><bdi>{kind}</bdi> · {name("SOURCE_FILE_SIZE")}</> : name(kind)}</dt>
          {state && <dd><Badge status={resultTones[state]}>{t(`result.${state}`)}</Badge></dd>}
          {spec && layout?.order === "custom" && <dd className={styles.interval}>
            {spec.parameters && <span>{market(`script.${spec.parameters.fileSet}`)} · {spec.parameters.maxFileKiB} KiB</span>}
            <span>{market("script.needs")} · {spec.needs.join(" + ") || "CHECKOUT"}</span>
          </dd>}
          {node ? <dd className={styles.interval} data-node-timing={kind}>
            <span>{node.elapsedUs === undefined ? t(task.completedAt ? "unconfirmed" : "awaitingNode") :
              <>{t("nodeSpan")} <strong>{duration(node.elapsedUs)}</strong></>}</span>
            <TimeRange startedAt={node.reservedAt} completedAt={node.settledAt} />
          </dd> : (dependency || state) && state !== "NOT_RUN" && <dd className={styles.interval}>{t("missingNodeTime")}</dd>}
          {proof && <ReceiptDetails receipt={proof} />}
          {hasOutput(task, kind) && output(logNode(kind, task.attempt), state === "RESERVED")}
        </div>;
      })}
    </dl>}
  </>;
}

function RunGraph({ execution, layout, tasks, show, selected, follow, embedded, reportLabel, returned }: {
  reportLabel: string; returned?: Attempt;
  execution: NonNullable<ChangeTiming["execution"]>; layout: Layout; tasks: Attempt[];
  embedded?: boolean;
  show(task: Attempt, id?: CheckID): void;
  selected?: LogNode; follow(node: LogNode, button: HTMLButtonElement): void;
}) {
  const t = useTranslations("ChangeTiming");
  const market = useTranslations("TaskMarket");
  const graph = useTranslations("VerificationGraph");
  const runs = useTranslations("PipelineRuns");
  const host = useRef<HTMLElement>(null);
  const [density, setDensity] = useState<ReturnType<typeof runGraphDensity>>("list");
  const wide = density !== "list";
  const [list, setList] = useState(false);
  const { nodes, waves, order } = layout;
  const columnCount = waves.length + 2;
  useLayoutEffect(() => {
    if (!embedded || typeof ResizeObserver === "undefined") return;
    const element = host.current!;
    const measure = () => setDensity(runGraphDensity(element.clientWidth, columnCount));
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(element);
    return () => observer.disconnect();
  }, [embedded, columnCount]);
  const latest = (stage: Attempt["stage"]) => tasks.filter(item => item.stage === stage).at(-1);
  const fetch = latest("FETCH"), verify = latest("VERIFY"), report = latest("REPORT");
  const status = (item: Attempt | undefined, confirmed: boolean) =>
    confirmed ? "CONFIRMED" : !item ? "UNRECORDED" : item.completedAt ? "UNCONFIRMED" : "PENDING";
  function card(id: CheckID | "CHECKOUT" | "REPORT", label: string, item: Attempt | undefined,
    state: keyof typeof resultTones | ReturnType<typeof status> | "RETURNED", us?: number) {
    const tones = { ...resultTones, RETURNED: "neutral", CONFIRMED: "success", UNRECORDED: "neutral", UNCONFIRMED: "warning", PENDING: "info" } as const;
    const content = <>
      <strong>{label}</strong>
      <Badge status={tones[state]}>{t(`result.${state}`)}</Badge>
      {item && <span className={styles.measure}>{t("attempt", { attempt: item.attempt })}
        {us !== undefined && <> <span>{duration(us)}</span></>}</span>}
    </>;
    const check = id === "CHECKOUT" || id === "REPORT" ? undefined : id;
    const node = item && check && hasOutput(item, check) ? logNode(check, item.attempt) : undefined;
    return item ? <button type="button" className={styles.job} data-run-node={id} data-node-state={state} data-job={id}
      aria-expanded={node && !!selected && logID(selected) === id && selected.attempt === node.attempt}
      onClick={event => node ? follow(node, event.currentTarget) : show(item, check)}>{content}</button> :
      <div className={styles.job} data-run-node={id} data-node-state={state} data-job={id}>{content}</div>;
  }
  const start = card("CHECKOUT", market(execution.checkout.mode), fetch, status(fetch, !!fetch?.snapshot), fetch?.elapsedUs);
  const end = card("REPORT", reportLabel, report, returned ? "RETURNED" : status(report, !!report?.reportConfirmed), report?.elapsedUs);
  const checked = (id: CheckID) =>
    verify?.verification?.steps.find(step => stepID(step) === id)?.conclusion ?? verify?.nodeStates?.[id];
  function check(id: CheckID) {
    const result = checked(id);
    const label = isScript(id) ? id + " · " + market("names.SOURCE_FILE_SIZE") : market(`names.${id}`);
    return card(id, label, result ? verify : undefined, result ?? "UNRECORDED", verify?.nodeTimings?.[id]?.elapsedUs);
  }
  const leaves = nodes.filter(n => !nodes.some(other => other.needs.includes(n.id))).map(n => n.id);
  const columns = [
    { name: t("stage.FETCH"), jobs: [{ id: "CHECKOUT", state: "", after: [], content: start }] },
    ...waves.map((wave, index) => ({
      name: t("stage.VERIFY") + (waves.length > 1 ? " " + (index + 1) : ""),
      jobs: wave.map(id => {
        const needs = nodes.find(n => n.id === id)!.needs;
        return { id, state: checked(id) === "NOT_RUN" ? "blocked" : "",
          after: needs.length ? needs : ["CHECKOUT"], content: check(id) };
      })
    })),
    { name: reportLabel, jobs: [{ id: "REPORT", state: "", after: leaves, content: end }] }
  ];
  const direct = selected && nodes.find(n => n.id === logID(selected));
  return <section ref={host} className={styles.graph} data-run-graph={order} data-graph-revision={execution.revision}
    data-run-rows={wide && !list ? Math.max(...waves.map(group => group.length)) : undefined}>
    <div className={styles.line}>
      <h3>{t("graph")} · {graph(order)}</h3>
      <span className={styles.revision}>{t("revision")} {execution.revision}</span>
      {wide && <Button size="small" variant="ghost" data-action="toggle-list" aria-pressed={list} onClick={() => setList(!list)}>
        {list ? <Network aria-hidden /> : <List aria-hidden />}{runs(list ? "graph" : "tasks")}
      </Button>}
    </div>
    <div onKeyDown={event => moveSelection(event, "focus")}>
      {wide && !list ? <Suspense fallback={<div className={styles.loadingGraph} role="status">{t("loading")}</div>}>
        <JobGraph key={execution.revisionDigest + density} detailed dense={density === "compact"} hidden={false}
          columns={columns} directTo={order === "custom" ? direct?.id : undefined} />
      </Suspense> : order === "custom" ? <div className={styles.compact} data-graph-layout={order}>
        {columns.map(column => <div key={column.name}>
          <strong>{column.name}</strong>
          {column.jobs.map(job => <div key={job.id}>
            {job.content}
            {job.after.length > 0 && <p data-run-needs={job.id}>{market("script.needs")} · {job.after.join(" + ")}</p>}
          </div>)}
        </div>)}
      </div> : <VerificationPath order={order} start={start} end={end}>{check}</VerificationPath>}
    </div>
    {wide && !list && order === "custom" && direct &&
      <p data-run-needs={direct.id}><strong>{direct.id}</strong> · {market("script.needs")} · {direct.needs.join(" + ") || "CHECKOUT"}</p>}
    {layout.scriptDigest && <div className={styles.script} data-frozen-script="">
      <span>{market("script.digest")}</span><Table.Identifier value={layout.scriptDigest} />
    </div>}
    <p>{t("graphHint")}</p>
  </section>;
}

export function TimingSummary({ timing, issue, embedded, reportTo, ...access }: Access & {
  issue?: TimingReference["issue"];
  timing: ChangeTiming; embedded?: boolean; reportTo?: "WORKFLOW";
}) {
  const t = useTranslations("ChangeTiming");
  const workflow = reportTo === "WORKFLOW";
  const reportLabel = t(workflow ? "workflowReport" : "stage.REPORT");
  const { coverage, tasks, firstClaimUs, elapsedUs, taskUs, gapUs } = timing;
  const layout = useMemo(() => timing.execution && inspectGraph(timing.execution.graph), [timing.execution]);
  const last = tasks.at(-1);
  // Never point at a previous, unrelated attempt when the tail is missing.
  const focus = coverage !== "COMPLETE" || !issue ? undefined :
    issue.reason === "VERIFICATION_FAILED" && last?.stage === "REPORT"
      ? tasks.at(-2)?.verification?.conclusion === "FAILED" ? tasks.at(-2) : undefined
      : last?.stage === issue.stage ? last : undefined;
  const returned = workflow && last?.stage === "REPORT" && last.completedAt &&
    (timing.checkState === "SUCCEEDED" || timing.checkState === "FAILED") ? last : undefined;
  const panel = useRef<HTMLDivElement>(null);
  const records = useRef<HTMLOListElement>(null);
  const [selected, select] = useState<Selection>();
  const trigger = useRef<HTMLButtonElement>(null);
  const name = useTranslations("TaskMarket.names");
  function toggle(node: LogNode, mode: Selection["mode"], button: HTMLButtonElement) {
    trigger.current = button;
    select(current => current?.mode === mode && logID(current.node) === logID(node) &&
      current.node.attempt === node.attempt ? undefined : { node, mode });
  }
  function closeLog() {
    // A resize can replace the graph button while its stream stays open.
    const button = trigger.current?.isConnected ? trigger.current :
      panel.current?.querySelector<HTMLButtonElement>('button[data-run-node][aria-expanded="true"]');
    select(undefined);
    button?.focus({ preventScroll: true });
    button?.scrollIntoView?.({ block: "nearest", inline: "nearest" });
  }
  function follow(node: LogNode) {
    return <Suspense fallback={<p role="status"><Spinner /> {t("output.loading")}</p>}>
      <NodeLogPanel reader={deliveryClient(timing.scope.tenantId, access.credential, access.routes).log.follow}
        runId={timing.runId} node={node} onExpired={access.onExpired}
        close={closeLog} />
    </Suspense>;
  }
  function output(node: LogNode, reserved: boolean) {
    const mode = reserved ? "record" : "page";
    const active = selected?.mode === mode && selected.node.attempt === node.attempt && logID(selected.node) === logID(node);
    const label = t(active ? "output.hide" : reserved ? "output.follow" : "output.show");
    return <dd className={styles.logs}>
      <Button variant="ghost" size="small" data-action={reserved ? "follow-node-log" : "read-node-log"} aria-expanded={active}
        aria-label={[label, node.nodeId, name(node.task), t("attempt", { attempt: node.attempt })].filter(Boolean).join(" · ")}
        onClick={event => toggle(node, mode, event.currentTarget)}>
        <SquareTerminal aria-hidden />{label}
      </Button>
      {active && (reserved ? follow(selected.node) : <NodeOutput {...access} runId={timing.runId} node={selected.node} />)}
    </dd>;
  }
  function show(task: Attempt, id?: CheckID) {
    const entry = records.current?.querySelector<HTMLDetailsElement>(
      `[data-timing-stage="${task.stage}"][data-attempt="${task.attempt}"] > details`);
    if (!entry) return;
    select(undefined);
    entry.open = true;
    const node = id && entry.querySelector<HTMLElement>(`[data-node-record="${id}"]`);
    const target = node || entry.querySelector("summary");
    target?.focus({ preventScroll: true });
    target?.scrollIntoView?.({ block: "nearest" });
  }
  const span = <section>
      <div className={styles.line}>
        <h3>{t(workflow ? "workflowSpan" : "span")}{elapsedUs !== undefined && <strong> · {duration(elapsedUs)}</strong>}</h3>
        <Badge status={coverage === "OPEN" ? "info" : coverage === "COMPLETE" ? "neutral" : "warning"}>
          {t(`coverage.${coverage}`)}
        </Badge>
      </div>
      <TimeRange {...timing} />
      {timing.sourceDirectory && <p data-source-directory={timing.sourceDirectory}>
        {t("sourceDirectory")} <code>{timing.sourceDirectory}</code>
      </p>}
      {firstClaimUs !== undefined && <dl className={styles.totals}>
        <div><dt>{t("first")}</dt><dd>{duration(firstClaimUs)}</dd></div>
        {taskUs !== undefined && <div><dt>{t("tasks")}</dt><dd>{duration(taskUs)}</dd></div>}
        {gapUs !== undefined && <div><dt>{t("gaps")}</dt><dd>{duration(gapUs)}</dd></div>}
      </dl>}
      <p>{workflow && coverage === "COMPLETE" ? t("workflowNote") : t(`note.${coverage}`)}</p>
    </section>;
  return <div ref={panel} className={styles.panel} data-embedded={embedded}>
    {!embedded && span}
    {timing.execution && layout && <RunGraph layout={layout} execution={timing.execution} tasks={tasks} show={show} embedded={embedded}
      reportLabel={reportLabel} returned={returned}
      selected={selected?.mode === "graph" ? selected.node : undefined}
      follow={(node, button) => toggle(node, "graph", button)} />}
    {selected?.mode === "graph" && follow(selected.node)}
    {embedded && span}
    {tasks.length > 0 && <section>
      <h3>{t("attempts", { count: tasks.length })}</h3>
      <p>{t("scope")}</p>
      <ol ref={records}>{tasks.map(task => <li data-timing-stage={task.stage} data-attempt={task.attempt}
        key={task.stage + task.attempt}>
        <details open={task === focus || undefined} onToggle={event => {
          if (!event.currentTarget.open && task.stage === "VERIFY") {
            select(current => current && current.mode !== "graph" && current.node.attempt === task.attempt ? undefined : current);
          }
        }}>
          <summary>
            <span className={styles.line}>
              <span>{task.stage === "REPORT" ? reportLabel : t(`stage.${task.stage}`)} · {t("attempt", { attempt: task.attempt })}
                {task.reclaimed && <> <Badge status="warning">{t("reclaimed")}</Badge></>}</span>
              <strong>{task.elapsedUs === undefined ? t("unfinished") : duration(task.elapsedUs)}</strong>
            </span>
          </summary>
          <TimeRange {...task} />
          {task.stage === "FETCH" && <CheckoutResult task={task} />}
          {task.stage === "VERIFY" && <VerificationResults task={task} output={output}
            layout={layout} />}
          {task.stage === "REPORT" && <p>{workflow
            ? t(task === returned ? "workflowReturned" : "workflowUnconfirmed")
            : t(task.reportConfirmed ? "reportConfirmed" : "noReportReceipt")}</p>}
          {task.reclaimed && <p>{t("recovery")}</p>}
        </details>
      </li>)}</ol>
    </section>}
  </div>;
}

export function ChangeTimingDialog({ routes, credential, evidence, expected, onExpired, close, invalidate }: {
  routes: DeliveryRoutes; credential: string; evidence: TimingReference | WorkbenchRun; expected?: CheckSnapshot; onExpired(): void; close(): void;
  invalidate(error: "denied" | "changed" | "missing"): void;
}) {
  const t = useTranslations("ChangeTiming");
  const [revision, refresh] = useState(0);
  const read = useCallback(async (signal: AbortSignal) => {
    const detail = "inputDigest" in evidence ? evidence :
      await deliveryClient(evidence.scope.tenantId, credential, routes).runEvidence(evidence, signal);
    signal.throwIfAborted();
    return changeTiming(routes, credential, detail, signal, expected);
  }, [routes, credential, evidence, expected]);
  const result = useProjectRead(read, onExpired, ({ error }) => {
    if (error && error !== "unavailable") invalidate(error);
  }, 0, revision);
  const timing = result?.data;
  const issue = "inputDigest" in evidence ? evidence.issue : undefined;
  return <div className={styles.dialog} data-has-graph={!!timing?.execution}><Dialog open onClose={close} title={t("title")} closeLabel={t("close")}
    headerActions={<RefreshButton data-action="refresh-timing" label={t("refresh")}
      refreshing={!result} onClick={() => refresh(v => v + 1)} />}>
    <div data-change-timing={result?.error ?? (timing ? "ready" : "loading")} data-coverage={timing?.coverage}
      className={styles.panel} aria-busy={!result}>
      <div><strong>MR #{evidence.flow.changeNumber}</strong> · {evidence.pipelineId}</div>
      {timing && issue && <CheckIssueNotice issue={issue} />}
      {timing ? <TimingSummary timing={timing} issue={issue} routes={routes} credential={credential} onExpired={onExpired} /> : result?.error ? <p role="alert">{t(result.error)}</p> :
        <p role="status">{t("loading")}</p>}
    </div>
  </Dialog></div>;
}
