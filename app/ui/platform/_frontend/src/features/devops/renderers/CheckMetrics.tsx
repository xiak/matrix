"use client";

import { useMemo, useState } from "react";
import { useTranslations } from "next-intl";
import { Alert, Button, Checkbox, ChoiceGroup, Dialog, FormField, Spinner } from "@ui/xiak";
import { checkHistory, checkMetrics, validWindow, type CheckHistory, type CheckMetrics, type CheckSample, type HistoryItem } from "../repositories/checkMetrics";
import type { DeliveryRoutes } from "../repositories/delivery";
import { ChangeTimingDialog, duration } from "./ChangeTiming";
import { Outcome, runMarkers } from "./DeliveryWorkbench";
import { useProjectRead } from "./useProjectRead";
import styles from "./CheckMetrics.module.css";

type Ready = Extract<CheckMetrics | CheckHistory, { status: "READY" }>;
type Props = {
  tenant: string; routes: DeliveryRoutes; credential: string; close(): void; onExpired(): void;
} & ({ project: string; pipelineId: string; anchor?: string; projects?: never } |
  { projects: { id: string; name: string }[]; project?: never; pipelineId?: never; anchor?: never });

function defaultWindow(anchor?: string) {
  const day = 86400000;
  const until = (Math.floor((anchor ? Date.parse(anchor) : Date.now()) / day) + 1) * day;
  const local = (stamp: number) => new Date(stamp).toISOString().slice(0, 16);
  return { from: local(until - 7 * day), until: local(until) };
}

const utc = (value: string) => value + (value.length === 16 ? ":00Z" : "Z");
const stamp = (value: string, precise = false) => <time dateTime={value}>{value.slice(0, precise ? -1 : 19).replace("T", " ")} UTC</time>;
const time = (value?: number) => value === undefined ? "—" : duration(value);
const spans = ["elapsed", "firstClaim", "tasks"] as const;
const outcomes = ["succeeded", "failed", "cancelled", "manual", "open", "replays"] as const;
const coverage = ["complete", "partial", "missing"] as const;
const counts = ["attempts", "retriedAttempts", "reclaimedAttempts"] as const;

const deliveryCounts = ["tracked", "published", "deployed", "deployFailed", "rolledBack", "rollbackFailed"] as const;
const deliverySpans = ["mergeWait", "timeToPublish", "timeToDeploy", "timeToRollback"] as const;
type HistoryReady = Extract<CheckHistory, { status: "READY" }>;

function Distribution({ label, band, metric, delivery }: {
  label: string; band: Ready["summary"]["elapsed"]; metric?: typeof spans[number]; delivery?: typeof deliverySpans[number];
}) {
  const t = useTranslations("CheckMetrics");
  return <div className={styles.band} data-check-duration={metric} data-delivery-duration={delivery} data-samples={band.samples}>
    <div><strong>{label}</strong><p>{t("samples", { count: band.samples })}</p></div>
    <dl>
      <div><dt>P50</dt><dd>{time(band.p50Us)}</dd></div>
      <div><dt>P95</dt><dd>{time(band.p95Us)}</dd></div>
      <div><dt>P99</dt><dd>{time(band.p99Us)}</dd></div>
    </dl>
  </div>;
}

function DeliverySummary({ summary }: { summary: HistoryReady["deliverySummary"] }) {
  const t = useTranslations("CheckMetrics");
  return <section data-delivery-summary="">
    <h3>{t("deliveryTitle")}</h3>
    <p>{t(summary.tracked ? "deliveryRule" : "unknown")}</p>
    <dl className={styles.outcomes}>
      {deliveryCounts.map(k => <div key={k}><dt>{t(k)}</dt><dd data-delivery-count={k}>{summary[k]}</dd></div>)}
    </dl>
    <details data-delivery-durations="">
      <summary><strong>{t("deliveryDurations")}</strong></summary>
      <p>{t("deliveryRank")}</p>
      {deliverySpans.map(k => <Distribution key={k} delivery={k} label={t(k)} band={summary[k]} />)}
    </details>
  </section>;
}

function DeliveryHistory({ item }: { item: HistoryItem }) {
  const t = useTranslations("CheckMetrics");
  const pipeline = useTranslations("PipelineConsole");
  const { check, delivery } = item;
  if (!delivery) return <p data-delivery-unknown="">{t("unknown")}</p>;
  return <section data-history-delivery={check.runId}>
    <strong>{t("deliveryTitle")}</strong>
    <dl className={styles.ids}>
      <div><dt>{t("mergeCommit")}</dt><dd>{delivery.mergeCommit}</dd></div>
      <div><dt>{t("mergeReceivedAt")}</dt><dd>{stamp(delivery.mergeReceivedAt, true)}</dd></div>
      <div><dt>{t("pushReceivedAt")}</dt><dd>{stamp(delivery.pushReceivedAt, true)}</dd></div>
      {delivery.artifactId && <div><dt>{t("artifactId")}</dt><dd>{delivery.artifactId}</dd></div>}
    </dl>
    <ol className={styles.steps} aria-label={t("deliverySteps")}>
      {delivery.steps.map(step => <li key={step.version} data-delivery-step={step.version} data-phase={step.phase} data-attempt={step.attempt}>
        <details>
          <summary>
            <strong>v{step.version}<span>{pipeline("attemptNumber", { count: step.attempt })}</span></strong>
            <span>{t("stepObserved")} {stamp(step.observedAt, true)}</span>
            <Outcome value={step.phase} />
          </summary>
          <dl className={styles.ids}>
            <div><dt>{t("stepReceived")}</dt><dd>{stamp(step.receivedAt, true)}</dd></div>
            <div><dt>{t("processed")}</dt><dd>{stamp(step.processedAt, true)}</dd></div>
            <div><dt>{t("sourceDigest")}</dt><dd>{step.sourceDigest}</dd></div>
          </dl>
        </details>
      </li>)}
    </ol>
  </section>;
}

export function CheckEntry({ row, marker, source, inspect, outcome, children }: {
  row: CheckSample; marker?: string; source?: HistoryItem; outcome?: string; children?: React.ReactNode; inspect(row: CheckSample): void;
}) {
  const t = useTranslations("CheckMetrics");
  const timing = useTranslations("ChangeTiming");
  const pipeline = useTranslations("PipelineConsole");
  const last = source?.delivery?.steps.at(-1);
  const [expanded, expand] = useState(false);
  return <details data-check-sample={row.runId} data-history-project={source?.projectId}
    onToggle={source ? event => {
      if (event.currentTarget === event.target) expand(event.currentTarget.open);
    } : undefined}>
    <summary>
      <span>
        <strong>{source && source.projectId + " · "}MR #{row.changeNumber} · {row.pipelineId}</strong>{row.replay && " · " + t("replay")}
        {marker && <> <code title={row.runId} data-workflow-run={row.runId}>{marker}</code></>}
        {outcome && <small className={styles.phase}>{outcome}</small>}
        {last && <small className={styles.phase} data-last-delivery={last.phase}>{t("deliveryTitle")} · {pipeline(last.phase)}</small>}
      </span>
      <span>{stamp(row.startedAt)} · {time(row.elapsedUs)}</span>
      <Outcome value={row.checkState} />
    </summary>
    <div className={styles.detail}>
      <div className={styles.head}>
        <strong>{timing(`coverage.${row.coverage}`)}</strong>
        <Button data-action="sample-timing" onClick={() => inspect(row)}>{timing("title")}</Button>
      </div>
      <dl className={styles.coverage}>
        {counts.map(k => <div key={k}><dt>{t(k)}</dt><dd>{row[k]}</dd></div>)}
      </dl>
      <dl className={styles.ids}>
        {source && <>
          <div><dt>{t("event")}</dt><dd>{source.eventId}</dd></div>
          <div><dt>{t("runVersion")}</dt><dd>{source.version}</dd></div>
          <div><dt>{t("received")}</dt><dd>{stamp(source.receivedAt, true)}</dd></div>
          <div><dt>{t("processed")}</dt><dd>{stamp(source.processedAt, true)}</dd></div>
        </>}
        {row.reason && <div><dt>{t("reason")}</dt><dd>{row.reason}</dd></div>}
        {(["runId", "repositoryBindingId", "revisionDigest", "inputDigest"] as const).map(k =>
          <div key={k}><dt>{t(k)}</dt><dd>{row[k]}</dd></div>)}
      </dl>
      {expanded && children}
      {expanded && source && <DeliveryHistory item={source} />}
    </div>
  </details>;
}

function Snapshot({ report, inspect }: { report: Ready; inspect(row: CheckSample): void }) {
  const t = useTranslations("CheckMetrics");
  const { summary, items } = report;
  const markers = runMarkers(items, row => {
    const project = "receipts" in report ? report.receipts.get(row.runId)?.projectId : report.projectId;
    return [project, row.pipelineId, row.changeNumber].join("/");
  });
  return <>
    <div className={styles.head}>
      <h3>{t("checks", { count: items.length })}</h3>
      <p>{t("asOf")} {stamp(report.observedAt)}</p>
    </div>
    {items.length === 0 ? <p role="status">{t("empty")}</p> : <>
      <dl className={styles.outcomes}>
        {outcomes.map(k => <div key={k}><dt>{t(k)}</dt><dd>{summary[k]}</dd></div>)}
      </dl>
      <section>
        <h3>{t("distributions")}</h3>
        <p>{t("rank")}</p>
        {spans.map(k => <Distribution key={k} metric={k} label={t(k)} band={summary[k]} />)}
        <p>{t("spans")}</p>
      </section>
      <section>
        <h3>{t("evidence")}</h3>
        <dl className={styles.coverage}>
          {[...coverage, ...counts].map(k => <div key={k}><dt>{t(k)}</dt><dd>{summary[k]}</dd></div>)}
        </dl>
        <p>{t("attemptRule")}</p>
      </section>
      {"deliverySummary" in report && <DeliverySummary summary={report.deliverySummary} />}
      <section>
        <h3>{t("runs")}</h3>
        {items.map(row => <CheckEntry key={row.runId} row={row} marker={markers.get(row.runId)} inspect={inspect}
          source={"receipts" in report ? report.receipts.get(row.runId) : undefined} />)}
      </section>
    </>}
    <details className={styles.digest}><summary>{t("digest")}</summary><code>{report.evidenceDigest}</code></details>
  </>;
}

export function HistoryProgress({ report }: { report: Exclude<CheckHistory, { status: "LIMIT" }> }) {
  const t = useTranslations("CheckMetrics");
  const { expected, indexed, through, conflicts, lastProcessedAt, deliveryExpected, deliveryIndexed, deliveryConflicts } = report.progress;
  const missing = expected - indexed - conflicts;
  const missingSteps = deliveryExpected - deliveryIndexed - deliveryConflicts;
  const pending = [missing && t("pending", { count: missing }), missingSteps && t("stepsPending", { count: missingSteps })]
    .filter(Boolean).join(" · ");
  const issues = [conflicts && t("conflicts", { count: conflicts }), deliveryConflicts && t("stepsConflict", { count: deliveryConflicts })]
    .filter(Boolean).join(" · ");
  return <section data-history-progress={indexed} role="status">
    <div className={styles.head}>
      <strong>{t("indexed")} {indexed} / {expected}</strong>
      <strong data-delivery-progress={deliveryIndexed}>{t("deliveryProgress")} {deliveryIndexed} / {deliveryExpected}</strong>
      {lastProcessedAt && <p>{t("processed")} {stamp(lastProcessedAt, true)}</p>}
    </div>
    {report.status === "GAP" && <>
      {pending && <p>{pending}</p>}
      {issues && <Alert status="warning">{issues}<br />{t("resolve")}</Alert>}
      <p>{t("gap")}</p>
    </>}
    {through && <details className={styles.digest}>
      <summary>{t("through")} {stamp(through.startedAt)}</summary>
      <code>{through.runId}</code>
      <p>{t("position")}</p>
    </details>}
  </section>;
}

export function CheckMetricsDialog({ project, projects, tenant, routes, pipelineId, credential, anchor, close, onExpired }: Props) {
  const t = useTranslations("CheckMetrics");
  const changes = useTranslations("ProjectChanges");
  const [draft, edit] = useState(() => defaultWindow(anchor));
  const [chosen, choose] = useState(() => projects && projects.length <= 8 ? projects.map(p => p.id) : []);
  const [query, submit] = useState<typeof draft | undefined>(projects ? undefined : draft);
  const [selected, inspect] = useState<CheckSample>();
  const [stale, invalidate] = useState<"denied" | "missing" | "changed">();
  const valid = validWindow({ from: utc(draft.from), until: utc(draft.until), pipelineId: pipelineId || undefined });
  const request = useMemo(() => {
    if (!query) return;
    const window = { from: utc(query.from), until: utc(query.until), pipelineId: pipelineId || undefined };
    return projects ? (signal: AbortSignal) => checkHistory(routes, credential, tenant, chosen, window, signal)
      : (signal: AbortSignal) => checkMetrics(routes, credential, tenant, project, window, signal);
  }, [routes, credential, tenant, project, projects, chosen, pipelineId, query]);
  const result = useProjectRead<CheckHistory | CheckMetrics>(request, onExpired);
  const report = result?.data;
  const loading = !!request && !result;
  const error = result?.error ?? stale;
  const evidence = useMemo(() => {
    if (!selected || report?.status !== "READY" || !report.items.includes(selected)) return;
    const projectId = "receipts" in report ? report.receipts.get(selected.runId)?.projectId : report.projectId;
    if (projectId) return { scope: report.scope, projectId, pipelineId: selected.pipelineId, inputDigest: selected.inputDigest, flow: selected };
  }, [selected, report]);
  const state = error ?? report?.status ?? (loading ? "loading" : "editing");
  const canRead = valid && !loading && (!projects || chosen.length > 0);

  return <div className={styles.dialog}>
    <Dialog open onClose={close} title={projects ? t("history") : changes("metrics")} closeLabel={t("close")}>
      <div className={styles.panel} data-check-metrics={projects ? undefined : state} data-check-history={projects ? state : undefined}>
        {projects ? <p>{t("historyScope")}</p> : <div>
          <strong>{project} · {pipelineId || changes("allPipelines")}</strong>
          <p>{t("scope")}</p>
        </div>}
        <form onSubmit={event => {
          event.preventDefault();
          if (!canRead) return;
          invalidate(undefined);
          submit({ ...draft });
        }}>
          {projects && <ChoiceGroup className={styles.projects} layout="grid" legend={t("projects") + " · " + chosen.length + " / 8"}>
            {projects.map(p => <Checkbox key={p.id} name="history-project" value={p.id} checked={chosen.includes(p.id)}
              description={p.id !== p.name && p.id} disabled={chosen.length === 8 && !chosen.includes(p.id)} onChange={event => {
                submit(undefined);
                invalidate(undefined);
                choose(event.currentTarget.checked ? [...chosen, p.id] : chosen.filter(id => id !== p.id));
              }}>{p.name}</Checkbox>)}
          </ChoiceGroup>}
          <FormField.Group columns={2}>
            {(["from", "until"] as const).map(k => <FormField.DateTime label={t(k)} key={k}
              error={!valid && k === (!draft.from ? "from" : "until") && t("invalid")}
              name={"metrics-" + k} required value={draft[k]} onChange={event => {
                submit(undefined);
                invalidate(undefined);
                edit({ ...draft, [k]: event.currentTarget.value });
              }} />)}
          </FormField.Group>
          <Button type="submit" data-action={projects ? "run-history" : "refresh-check-metrics"} disabled={!canRead}>{t(projects ? "query" : "read")}</Button>
        </form>
        {!valid ? null : error ? <Alert status="warning">{t(error)}</Alert> :
          loading ? <p role="status"><Spinner /> {t("loading")}</p> :
            report?.status === "LIMIT" ? <Alert status="warning">{t(projects ? "historyLimit" : "limit")}</Alert> :
              report && <>
                {"progress" in report && <HistoryProgress report={report} />}
                {report.status === "READY" && <Snapshot report={report} inspect={inspect} />}
              </>}
      </div>
      {evidence && <ChangeTimingDialog routes={routes} credential={credential} evidence={evidence} expected={selected}
        onExpired={onExpired} close={() => inspect(undefined)} invalidate={failure => {
          inspect(undefined);
          submit(undefined);
          invalidate(failure);
        }} />}
    </Dialog>
  </div>;
}
