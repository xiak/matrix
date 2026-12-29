"use client";

import { useCallback, useRef, useState, type ReactNode } from "react";
import { useTranslations } from "next-intl";
import { RefreshCw, SquareTerminal } from "lucide-react";
import { Badge, Button, Dialog, Spinner, Table } from "@ui/xiak";
import { readNodeLog, type TimingReference, type DeliveryRoutes } from "../repositories/delivery";
import type { LogNode, LogPosition } from "../repositories/runLogStream";
import { changeTiming, type ChangeTiming, type CheckSnapshot } from "../repositories/changeTiming";
import { graphOrder, type SourceID } from "../repositories/verificationGraph";
import { VerificationPath } from "./VerificationPath";
import { moveSelection } from "./DeliveryWorkbench";
import { useProjectRead } from "./useProjectRead";
import styles from "./ChangeTiming.module.css";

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

type Attempt = ChangeTiming["tasks"][number];
type Access = { routes: DeliveryRoutes; credential: string; onExpired(): void };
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

function VerificationResults({ task, vetFirst, output }: {
  task: Attempt; vetFirst: boolean; output(node: LogNode): ReactNode;
}) {
  const t = useTranslations("ChangeTiming");
  const name = useTranslations("TaskMarket.names");
  const { verification: receipt, nodeTimings } = task;
  const dependency = receipt?.waves && (receipt.waves.length === 1 ? "independent" : "sequential");
  const kinds = ["GO_TEST", "GO_VET"] as const;
  const order = vetFirst || receipt?.waves?.[0][0] === "GO_VET" ? [...kinds].reverse() : kinds;
  return <>
    {!receipt && <p>{t(task.completedAt ? "missingSteps" : "pendingSteps")}</p>}
    {dependency && <p data-check-dependency={dependency}>{t(dependency)}</p>}
    {(receipt || nodeTimings || task.nodeStates) && <dl className={styles.steps} aria-label={t("steps")} data-verification-result={receipt?.conclusion}>
      {order.map(kind => {
        const step = receipt?.steps.find(item => item.kind === kind);
        const node = nodeTimings?.[kind];
        const state = step?.conclusion ?? task.nodeStates?.[kind];
        if (!state && !node) return null;
        return <div className={styles.line} key={kind} data-check-step={step?.kind} data-result={step?.conclusion}
          data-node-record={kind} tabIndex={-1}>
          <dt>{name(kind)}</dt>
          {state && <dd><Badge status={resultTones[state]}>{t(`result.${state}`)}</Badge></dd>}
          {node ? <dd className={styles.interval} data-node-timing={kind}>
            <span>{node.elapsedUs === undefined ? t(task.completedAt ? "unconfirmed" : "awaitingNode") :
              <>{t("nodeSpan")} <strong>{duration(node.elapsedUs)}</strong></>}</span>
            <TimeRange startedAt={node.reservedAt} completedAt={node.settledAt} />
          </dd> : (dependency || state) && state !== "NOT_RUN" && <dd className={styles.interval}>{t("missingNodeTime")}</dd>}
          {(task.nodeStates?.[kind] === "PASSED" || task.nodeStates?.[kind] === "FAILED") &&
            output({ task: kind, attempt: task.attempt })}
        </div>;
      })}
    </dl>}
  </>;
}

function RunGraph({ execution, tasks, show }: {
  execution: NonNullable<ChangeTiming["execution"]>; tasks: Attempt[];
  show(task: Attempt, id?: SourceID): void;
}) {
  const t = useTranslations("ChangeTiming");
  const market = useTranslations("TaskMarket");
  const graph = useTranslations("VerificationGraph");
  const order = graphOrder(execution.graph);
  const latest = (stage: Attempt["stage"]) => tasks.filter(item => item.stage === stage).at(-1);
  const fetch = latest("FETCH"), verify = latest("VERIFY"), report = latest("REPORT");
  const status = (item: Attempt | undefined, confirmed: boolean) =>
    confirmed ? "CONFIRMED" : !item ? "UNRECORDED" : item.completedAt ? "UNCONFIRMED" : "PENDING";
  function card(id: SourceID | "CHECKOUT" | "REPORT", label: string, item: Attempt | undefined,
    state: keyof typeof resultTones | ReturnType<typeof status>, us?: number) {
    const tones = { ...resultTones, CONFIRMED: "success", UNRECORDED: "neutral", UNCONFIRMED: "warning", PENDING: "info" } as const;
    const content = <>
      <strong>{label}</strong>
      <Badge status={tones[state]}>{t(`result.${state}`)}</Badge>
      {item && <span className={styles.measure}>{t("attempt", { attempt: item.attempt })}
        {us !== undefined && <> <span>{duration(us)}</span></>}</span>}
    </>;
    return item ? <button type="button" className={styles.job} data-run-node={id} data-node-state={state}
      onClick={() => show(item, id === "CHECKOUT" || id === "REPORT" ? undefined : id)}>{content}</button> :
      <div className={styles.job} data-run-node={id} data-node-state={state}>{content}</div>;
  }
  return <section className={styles.graph} data-run-graph={order} data-graph-revision={execution.revision}>
    <div className={styles.line}>
      <h3>{t("graph")} · {graph(order)}</h3>
      <span className={styles.revision}>{t("revision")} {execution.revision}</span>
    </div>
    <div onKeyDown={event => moveSelection(event, "focus")}>
      <VerificationPath order={order}
        start={card("CHECKOUT", market(execution.checkout.mode), fetch, status(fetch, !!fetch?.snapshot), fetch?.elapsedUs)}
        end={card("REPORT", t("stage.REPORT"), report, status(report, !!report?.reportConfirmed), report?.elapsedUs)}>
        {id => {
          const result = verify?.verification?.steps.find(step => step.kind === id)?.conclusion ?? verify?.nodeStates?.[id];
          return card(id, market(`names.${id}`), result ? verify : undefined, result ?? "UNRECORDED", verify?.nodeTimings?.[id]?.elapsedUs);
        }}
      </VerificationPath>
    </div>
    <p>{t("graphHint")}</p>
  </section>;
}

function Summary({ timing, ...access }: Access & { timing: ChangeTiming }) {
  const t = useTranslations("ChangeTiming");
  const { coverage, tasks, firstClaimUs, elapsedUs, taskUs, gapUs } = timing;
  const records = useRef<HTMLOListElement>(null);
  const [selected, select] = useState<LogNode>();
  const name = useTranslations("TaskMarket.names");
  function output(node: LogNode) {
    const active = selected?.attempt === node.attempt && selected.task === node.task;
    return <dd className={styles.logs}>
      <Button variant="ghost" size="small" data-action="read-node-log" aria-expanded={active}
        aria-label={[t(active ? "output.hide" : "output.show"), name(node.task), t("attempt", { attempt: node.attempt })].join(" · ")}
        onClick={() => select(active ? undefined : node)}>
        <SquareTerminal aria-hidden />{t(active ? "output.hide" : "output.show")}
      </Button>
      {active && <NodeOutput {...access} runId={timing.runId} node={selected} />}
    </dd>;
  }
  function show(task: Attempt, id?: SourceID) {
    const entry = records.current?.querySelector<HTMLDetailsElement>(
      `[data-timing-stage="${task.stage}"][data-attempt="${task.attempt}"] > details`);
    if (!entry) return;
    if (task.attempt !== selected?.attempt || id !== selected?.task) select(undefined);
    entry.open = true;
    const node = id && entry.querySelector<HTMLElement>(`[data-node-record="${id}"]`);
    const target = node || entry.querySelector("summary");
    target?.focus({ preventScroll: true });
    target?.scrollIntoView?.({ block: "nearest" });
  }
  return <>
    <section>
      <div className={styles.line}>
        <h3>{t("span")}{elapsedUs !== undefined && <strong> · {duration(elapsedUs)}</strong>}</h3>
        <Badge status={coverage === "OPEN" ? "info" : coverage === "COMPLETE" ? "neutral" : "warning"}>
          {t(`coverage.${coverage}`)}
        </Badge>
      </div>
      <TimeRange {...timing} />
      {firstClaimUs !== undefined && <dl className={styles.totals}>
        <div><dt>{t("first")}</dt><dd>{duration(firstClaimUs)}</dd></div>
        {taskUs !== undefined && <div><dt>{t("tasks")}</dt><dd>{duration(taskUs)}</dd></div>}
        {gapUs !== undefined && <div><dt>{t("gaps")}</dt><dd>{duration(gapUs)}</dd></div>}
      </dl>}
      <p>{t(`note.${coverage}`)}</p>
    </section>
    {timing.execution && <RunGraph execution={timing.execution} tasks={tasks} show={show} />}
    {tasks.length > 0 && <section>
      <h3>{t("attempts", { count: tasks.length })}</h3>
      <p>{t("scope")}</p>
      <ol ref={records}>{tasks.map(task => <li data-timing-stage={task.stage} data-attempt={task.attempt}
        key={task.stage + task.attempt}>
        <details onToggle={event => {
          if (!event.currentTarget.open && task.stage === "VERIFY") {
            select(current => current?.attempt === task.attempt ? undefined : current);
          }
        }}>
          <summary>
            <span className={styles.line}>
              <span>{t(`stage.${task.stage}`)} · {t("attempt", { attempt: task.attempt })}
                {task.reclaimed && <> <Badge status="warning">{t("reclaimed")}</Badge></>}</span>
              <strong>{task.elapsedUs === undefined ? t("unfinished") : duration(task.elapsedUs)}</strong>
            </span>
          </summary>
          <TimeRange {...task} />
          {task.stage === "FETCH" && <CheckoutResult task={task} />}
          {task.stage === "VERIFY" && <VerificationResults task={task} output={output}
            vetFirst={!!timing.execution && graphOrder(timing.execution.graph) === "vetFirst"} />}
          {task.stage === "REPORT" && <p>{t(task.reportConfirmed ? "reportConfirmed" : "noReportReceipt")}</p>}
          {task.reclaimed && <p>{t("recovery")}</p>}
        </details>
      </li>)}</ol>
    </section>}
  </>;
}

export function ChangeTimingDialog({ routes, credential, evidence, expected, onExpired, close, invalidate }: {
  routes: DeliveryRoutes; credential: string; evidence: TimingReference; expected?: CheckSnapshot; onExpired(): void; close(): void;
  invalidate(error: "denied" | "changed" | "missing"): void;
}) {
  const t = useTranslations("ChangeTiming");
  const [revision, refresh] = useState(0);
  const read = useCallback((signal: AbortSignal) => changeTiming(routes, credential, evidence, signal, expected),
    [routes, credential, evidence, expected]);
  const result = useProjectRead(read, onExpired, ({ error }) => {
    if (error && error !== "unavailable") invalidate(error);
  }, 0, revision);
  const timing = result?.data;
  return <div className={styles.dialog} data-has-graph={!!timing?.execution}><Dialog open onClose={close} title={t("title")} closeLabel={t("close")}
    headerActions={<Button variant="ghost" iconOnly data-action="refresh-timing" aria-label={t("refresh")} title={t("refresh")}
      aria-disabled={!result} onClick={() => { if (result) refresh(v => v + 1); }}>
      {result ? <RefreshCw aria-hidden /> : <Spinner />}
    </Button>}>
    <div data-change-timing={result?.error ?? (timing ? "ready" : "loading")} data-coverage={timing?.coverage}
      className={styles.panel} aria-busy={!result}>
      <div><strong>MR #{evidence.flow.changeNumber}</strong> · {evidence.pipelineId}</div>
      {timing ? <Summary timing={timing} routes={routes} credential={credential} onExpired={onExpired} /> : result?.error ? <p role="alert">{t(result.error)}</p> :
        <p role="status">{t("loading")}</p>}
    </div>
  </Dialog></div>;
}
