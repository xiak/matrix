"use client";

import { useMemo, useState } from "react";
import { useTranslations } from "next-intl";
import { Alert, Button, Dialog, FormField, Input, Spinner } from "@ui/xiak";
import { checkHistory, checkMetrics, validWindow, type CheckHistory, type CheckMetrics, type CheckSample } from "../repositories/checkMetrics";
import type { DeliveryRoutes } from "../repositories/delivery";
import { ChangeTimingDialog, duration } from "./ChangeTiming";
import { Outcome } from "./DeliveryWorkbench";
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
const stamp = (value: string) => <time dateTime={value}>{value.slice(0, 19).replace("T", " ")} UTC</time>;
const time = (value?: number) => value === undefined ? "—" : duration(value);
const spans = ["elapsed", "firstClaim", "tasks"] as const;
const outcomes = ["succeeded", "failed", "cancelled", "manual", "open", "replays"] as const;
const coverage = ["complete", "partial", "missing"] as const;
const counts = ["attempts", "retriedAttempts", "reclaimedAttempts"] as const;

function Snapshot({ report, inspect }: { report: Ready; inspect(row: CheckSample): void }) {
  const t = useTranslations("CheckMetrics");
  const timing = useTranslations("ChangeTiming");
  const { summary, items } = report;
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
        {spans.map(k => <div className={styles.band} key={k} data-check-duration={k} data-samples={summary[k].samples}>
          <div><strong>{t(k)}</strong><p>{t("samples", { count: summary[k].samples })}</p></div>
          <dl>
            <div><dt>P50</dt><dd>{time(summary[k].p50Us)}</dd></div>
            <div><dt>P95</dt><dd>{time(summary[k].p95Us)}</dd></div>
            <div><dt>P99</dt><dd>{time(summary[k].p99Us)}</dd></div>
          </dl>
        </div>)}
        <p>{t("spans")}</p>
      </section>
      <section>
        <h3>{t("evidence")}</h3>
        <dl className={styles.coverage}>
          {[...coverage, ...counts].map(k => <div key={k}><dt>{t(k)}</dt><dd>{summary[k]}</dd></div>)}
        </dl>
        <p>{t("attemptRule")}</p>
      </section>
      <section>
        <h3>{t("runs")}</h3>
        {items.map(row => {
          const source = "receipts" in report ? report.receipts.get(row.runId) : undefined;
          return <details key={row.runId} data-check-sample={row.runId} data-history-project={source?.projectId}>
          <summary>
            <span><strong>{source && source.projectId + " · "}MR #{row.changeNumber} · {row.pipelineId}</strong>{row.replay && " · " + t("replay")}</span>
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
                <div><dt>{t("received")}</dt><dd>{stamp(source.receivedAt)}</dd></div>
                <div><dt>{t("processed")}</dt><dd>{stamp(source.processedAt)}</dd></div>
              </>}
              {row.reason && <div><dt>{t("reason")}</dt><dd>{row.reason}</dd></div>}
              {(["runId", "repositoryBindingId", "revisionDigest", "inputDigest"] as const).map(k =>
                <div key={k}><dt>{t(k)}</dt><dd>{row[k]}</dd></div>)}
            </dl>
          </div>
        </details>;
        })}
      </section>
    </>}
    <details className={styles.digest}><summary>{t("digest")}</summary><code>{report.evidenceDigest}</code></details>
  </>;
}

function HistoryProgress({ report }: { report: Exclude<CheckHistory, { status: "LIMIT" }> }) {
  const t = useTranslations("CheckMetrics");
  const { expected, indexed, through, conflicts, lastProcessedAt } = report.progress;
  return <section data-history-progress={indexed} role="status">
    <div className={styles.head}>
      <strong>{t("indexed")} {indexed} / {expected}</strong>
      {lastProcessedAt && <p>{t("processed")} {stamp(lastProcessedAt)}</p>}
    </div>
    {report.status === "GAP" && <>
      <p>{t("pending", { count: expected - indexed - conflicts })}</p>
      {conflicts > 0 && <Alert status="warning">{t("conflicts", { count: conflicts })}</Alert>}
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
          {projects && <fieldset className={styles.projects}>
            <legend>{t("projects")} · {chosen.length} / 8</legend>
            <div>
              {projects.map(p => <label key={p.id}>
                <input name="history-project" type="checkbox" value={p.id} checked={chosen.includes(p.id)}
                  disabled={chosen.length === 8 && !chosen.includes(p.id)} onChange={event => {
                    submit(undefined);
                    invalidate(undefined);
                    choose(event.currentTarget.checked ? [...chosen, p.id] : chosen.filter(id => id !== p.id));
                  }} />
                <span>{p.name}{p.id !== p.name && <small>{p.id}</small>}</span>
              </label>)}
            </div>
          </fieldset>}
          {(["from", "until"] as const).map(k => <FormField label={t(k)} key={k}>
            <Input name={"metrics-" + k} type="datetime-local" step="1" required value={draft[k]} onChange={event => {
              submit(undefined);
              invalidate(undefined);
              edit({ ...draft, [k]: event.currentTarget.value });
            }} />
          </FormField>)}
          <Button type="submit" data-action={projects ? "run-history" : "refresh-check-metrics"} disabled={!canRead}>{t(projects ? "query" : "read")}</Button>
        </form>
        {!valid ? <p role="alert">{t("invalid")}</p> : error ? <Alert status="warning">{t(error)}</Alert> :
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
