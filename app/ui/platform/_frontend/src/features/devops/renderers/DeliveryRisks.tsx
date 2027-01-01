"use client";

import { lazy, Suspense, useMemo, useState } from "react";
import { useTranslations } from "next-intl";
import { RefreshCw } from "lucide-react";
import { Badge, Button, Spinner } from "@ui/xiak";
import { deliveryOutcome, type CheckHistory, type CheckSample, type DeliveryRisk, type HistoryItem } from "../repositories/checkMetrics";
import { developmentTasks, taskForCheck } from "../repositories/developmentTasks";
import type { DeliveryRoutes } from "../repositories/delivery";
import { CheckEntry } from "./CheckMetrics";
import { UtcTimestamp } from "./DirectoryTable";
import { useProjectRead } from "./useProjectRead";
import history from "./CheckMetrics.module.css";
import styles from "./DeliveryInsights.module.css";

const TaskDetails = lazy(() => import("./DevelopmentTasks").then(m => ({ default: m.TaskDetails })));
type Props = {
  report: Extract<CheckHistory, { status: "READY" }>; routes: DeliveryRoutes; credential: string; subjectId?: string;
  markers: Map<string, string>; inspect(row: CheckSample): void; onExpired(): void; reread(): void; span(us?: number): string;
};

function RelatedTask({ source, session }: { source: HistoryItem; session: Props }) {
  const t = useTranslations("DeliveryRisks");
  const [open, show] = useState(false);
  const { report, credential, subjectId, routes, onExpired } = session;
  const tenant = report.scope.tenantId;
  const read = useMemo(() => !open ? undefined : (signal: AbortSignal) => taskForCheck(
    developmentTasks(tenant, source.projectId, subjectId, credential, routes), signal, source.check, source.delivery?.mergeCommit
  ), [open, source, tenant, credential, subjectId, routes]);
  const response = useProjectRead(read, onExpired);
  return <div className={styles.task}>
    <Button size="small" variant="secondary" aria-expanded={open} data-action="inspect-risk-task"
      onClick={() => show(!open)}>{t(open ? "closeTask" : "task")}</Button>
    {open && (!response ? <Spinner /> : !response.data ?
      <p role="status" data-task-unavailable="">{t(response.error === "unavailable" ? "retry" : "noTask")}</p> :
      <Suspense fallback={<Spinner />}><TaskDetails {...response.data}>
        <h3><bdi>{response.data.task.title}</bdi></h3>
      </TaskDetails></Suspense>)}
  </div>;
}

function trigger(risk: DeliveryRisk, rows: HistoryItem[]) {
  if (risk.kind === "SLOW_DELIVERY") return rows[4]!.delivery!.steps.find(s => s.phase === "DEPLOYED")!.observedAt;
  if (risk.kind === "CHECK_FAILURES") return rows[1]!.check.completedAt!;
  const step = rows[0]!.delivery!.steps[risk.stepVersion! - 1]!;
  return risk.kind === "STALLED" ? new Date(Date.parse(step.receivedAt) + 1800000).toISOString() : step.receivedAt;
}

const rank = { ACTIVE: 0, VERIFYING: 1, CLEARED: 2 };
export function DeliveryRisks(props: Props) {
  const t = useTranslations("DeliveryRisks");
  const { report, reread } = props;
  const [closed, filter] = useState(false);
  const all = report.risks.items;
  const cleared = all.filter(r => r.state === "CLEARED").length;
  const rows = all.filter(r => (r.state === "CLEARED") === closed).map(risk => {
    const evidence = risk.runIds.map(id => report.receipts.get(id)!);
    return { risk, evidence, at: trigger(risk, evidence) };
  }).sort((a, b) => rank[a.risk.state] - rank[b.risk.state] || Date.parse(b.at) - Date.parse(a.at));
  return <section data-risk-review={report.risks.policyVersion} className={history.panel} aria-label={t("title")}>
    <div className={styles.toolbar}>
      <div className={styles.periods} role="group" aria-label={t("state")}>
        <Button size="small" variant="ghost" data-risk-filter="open" aria-pressed={!closed}
          onClick={() => filter(false)}>{t("open", { count: all.length - cleared })}</Button>
        <Button size="small" variant="ghost" data-risk-filter="cleared" aria-pressed={closed}
          onClick={() => filter(true)}>{t("closed", { count: cleared })}</Button>
      </div>
      <Button size="small" variant="secondary" data-action="recheck-risks" onClick={reread}>
        <RefreshCw aria-hidden />{t("recheck")}
      </Button>
    </div>
    <p>{t("scope")}</p>
    {!rows.length && <p role="status">{t(closed ? "noneClosed" : "none")}</p>}
    <div>{rows.map(({ risk, evidence, at }) => <RiskRow key={[risk.kind, risk.runIds[0], risk.stepVersion].join("/")}
      risk={risk} rows={evidence} at={at} session={props} />)}</div>
    <details data-risk-policy="">
      <summary><strong>{t("policy", { version: report.risks.policyVersion })}</strong></summary>
      <div className={history.detail}><p>{t("group")}</p>
        {(["CHECK_FAILURES", "SLOW_DELIVERY", "STALLED", "DELIVERY_FAILURE"] as const).map(k =>
          <p key={k}><strong>{t(k)}</strong> · {t(`rules.${k}`)}</p>)}
      </div>
    </details>
  </section>;
}

function RiskRow({ risk, rows, at, session }: { risk: DeliveryRisk; rows: HistoryItem[]; at: string; session: Props }) {
  const t = useTranslations("DeliveryRisks");
  const phase = useTranslations("PipelineConsole");
  const [open, expand] = useState(false);
  const { span, markers, inspect } = session;
  const { kind, state, stepVersion } = risk;
  const { check, delivery } = rows[0]!;
  const slow = kind === "SLOW_DELIVERY";
  const base = slow ? rows.slice(0, 3).map(r => deliveryOutcome(r).span!).sort((a, b) => a - b)[1]! : undefined;
  const latest = delivery?.steps.at(-1);
  const stage = kind === "DELIVERY_FAILURE" && latest?.phase === "ROLLBACK_FAILED" ?
    latest : stepVersion && delivery?.steps[stepVersion - 1];
  const cleared = state === "CLEARED";
  return <details data-risk-kind={kind} data-risk-state={state} className={styles.risk}
    onToggle={e => { if (e.target === e.currentTarget) expand(e.currentTarget.open); }}>
    <summary>
      <span><strong>{t(kind)}</strong><small className={history.phase}>
        <bdi>{check.pipelineId}</bdi> · <bdi>{check.repositoryBindingId}</bdi>
      </small></span>
      <span className={styles.signal}>{stage ? <>MR #{check.changeNumber} · {phase(stage.phase)} · v{stage.version}</> :
        slow ? t("baseline", { time: span(base), value: span(deliveryOutcome(rows[4]!).span) }) : t("failed", { count: rows.filter(r => r.check.checkState === "FAILED").length })}</span>
      <UtcTimestamp value={at} precision="minute" />
      <Badge status={cleared ? "success" : state === "VERIFYING" ? "info" : "warning"}>{t(state)}</Badge>
    </summary>
    {open && <div className={history.detail}>
      <p>{t(`rules.${kind}`)}</p>
      <div className={styles.advice}>{state === "VERIFYING" ? t(kind === "DELIVERY_FAILURE" ? "rollingBack" : "confirm") :
        cleared ? t(kind === "STALLED" ? "resumed" : kind === "DELIVERY_FAILURE" ? "rolledBack" : "normal") :
        t(`actions.${kind}`)}</div>
      <h3>{t("proof", { count: rows.length })}</h3>
      <div>{rows.map((source, i) => <CheckEntry key={source.check.runId} row={source.check}
        marker={markers.get(source.check.runId)} source={source} inspect={inspect}
        outcome={slow ? t(i < 3 ? "reference" : "actual", { time: span(deliveryOutcome(source).span) }) : undefined}>
        <RelatedTask source={source} session={session} />
      </CheckEntry>)}</div>
    </div>}
  </details>;
}
