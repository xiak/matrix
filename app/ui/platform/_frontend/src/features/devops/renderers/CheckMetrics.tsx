"use client";

import { useMemo, useState } from "react";
import { useTranslations } from "next-intl";
import { Alert, Button, Dialog, FormField, Input, Spinner } from "@ui/xiak";
import { checkMetrics, validWindow, type CheckMetrics, type CheckSample } from "../repositories/checkMetrics";
import type { DeliveryRoutes } from "../repositories/delivery";
import { ChangeTimingDialog, duration } from "./ChangeTiming";
import { Outcome } from "./DeliveryWorkbench";
import { useProjectRead } from "./useProjectRead";
import styles from "./CheckMetrics.module.css";

type Ready = Extract<CheckMetrics, { status: "READY" }>;
type Props = {
  project: string; tenant: string; routes: DeliveryRoutes; pipelineId: string; anchor?: string;
  credential: string; close(): void; onExpired(): void;
};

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
        {items.map(row => <details key={row.runId} data-check-sample={row.runId}>
          <summary>
            <span><strong>MR #{row.changeNumber} · {row.pipelineId}</strong>{row.replay && " · " + t("replay")}</span>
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
              {row.reason && <div><dt>{t("reason")}</dt><dd>{row.reason}</dd></div>}
              {(["runId", "repositoryBindingId", "revisionDigest", "inputDigest"] as const).map(k =>
                <div key={k}><dt>{t(k)}</dt><dd>{row[k]}</dd></div>)}
            </dl>
          </div>
        </details>)}
      </section>
    </>}
    <details className={styles.digest}><summary>{t("digest")}</summary><code>{report.evidenceDigest}</code></details>
  </>;
}

export function CheckMetricsDialog({ project, tenant, routes, pipelineId, credential, anchor, close, onExpired }: Props) {
  const t = useTranslations("CheckMetrics");
  const changes = useTranslations("ProjectChanges");
  const [draft, edit] = useState(() => defaultWindow(anchor));
  const [query, submit] = useState<typeof draft | undefined>(draft);
  const [selected, inspect] = useState<CheckSample>();
  const [stale, invalidate] = useState<"denied" | "missing" | "changed">();
  const valid = validWindow({ from: utc(draft.from), until: utc(draft.until), pipelineId: pipelineId || undefined });
  const request = useMemo(() => {
    if (!query) return;
    const window = { from: utc(query.from), until: utc(query.until), pipelineId: pipelineId || undefined };
    return (signal: AbortSignal) => checkMetrics(routes, credential, tenant, project, window, signal);
  }, [routes, credential, tenant, project, pipelineId, query]);
  const result = useProjectRead(request, onExpired);
  const report = result?.data;
  const loading = !!request && !result;
  const error = result?.error ?? stale;
  const evidence = useMemo(() => selected && report?.items.includes(selected) ? {
    scope: report.scope, projectId: project, pipelineId: selected.pipelineId, inputDigest: selected.inputDigest, flow: selected
  } : undefined, [selected, report, project]);

  return <div className={styles.dialog}>
    <Dialog open onClose={close} title={changes("metrics")} closeLabel={t("close")}>
      <div className={styles.panel} data-check-metrics={error ?? report?.status ?? (loading ? "loading" : "editing")}>
        <div>
          <strong>{project} · {pipelineId || changes("allPipelines")}</strong>
          <p>{t("scope")}</p>
        </div>
        <form onSubmit={event => {
          event.preventDefault();
          if (!valid || loading) return;
          invalidate(undefined);
          submit({ ...draft });
        }}>
          {(["from", "until"] as const).map(k => <FormField label={t(k)} key={k}>
            <Input name={"metrics-" + k} type="datetime-local" step="1" required value={draft[k]} onChange={event => {
              submit(undefined);
              invalidate(undefined);
              edit({ ...draft, [k]: event.currentTarget.value });
            }} />
          </FormField>)}
          <Button type="submit" data-action="refresh-check-metrics" disabled={!valid || loading}>{t("read")}</Button>
        </form>
        {!valid ? <p role="alert">{t("invalid")}</p> : error ? <Alert status="warning">{t(error)}</Alert> :
          loading ? <p role="status"><Spinner /> {t("loading")}</p> :
            report?.status === "LIMIT" ? <Alert status="warning">{t("limit")}</Alert> :
              report && <Snapshot report={report} inspect={inspect} />}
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
