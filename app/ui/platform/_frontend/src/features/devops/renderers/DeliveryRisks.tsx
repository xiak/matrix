"use client";

import { lazy, Suspense, useEffect, useMemo, useRef, useState } from "react";
import { useTranslations } from "next-intl";
import { RefreshCw } from "lucide-react";
import { Badge, Button, FormField, Spinner, TextArea } from "@ui/xiak";
import { requestToken } from "@/infrastructure/http/jsonRequest";
import { currentDuty, riskFollowUp, validRiskReason, type RiskAction, type RiskIntent } from "../repositories/riskFollowUp";
import { deliveryOutcome, type CheckHistory, type CheckSample, type DeliveryRisk, type HistoryItem } from "../repositories/checkMetrics";
import { developmentTasks, taskForCheck } from "../repositories/developmentTasks";
import type { DeliveryRoutes } from "../repositories/delivery";
import type { RiskTarget } from "./RiskInbox";
import { CheckEntry } from "./CheckMetrics";
import { UtcTimestamp } from "./DirectoryTable";
import { useProjectRead } from "./useProjectRead";
import history from "./CheckMetrics.module.css";
import styles from "./DeliveryInsights.module.css";

const TaskDetails = lazy(() => import("./DevelopmentTasks").then(m => ({ default: m.TaskDetails })));
type Props = {
  target?: RiskTarget; onHandled?(): void;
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

function FollowUp({ risk, session, selected }: { risk: DeliveryRisk; session: Props; selected: boolean }) {
  const t = useTranslations("DeliveryRisks.follow");
  const signalName = useTranslations("DeliveryRisks");
  const team = useTranslations("RiskRegister");
  const { routes, credential, subjectId, report, onExpired, reread } = session;
  const load = useMemo(() => riskFollowUp(routes, credential, subjectId, report, risk), [routes, credential, subjectId, report, risk]);
  const [operation, start] = useState<{ source: typeof load; intent?: RiskIntent } | undefined>(() => selected ? { source: load } : undefined);
  const [reason, edit] = useState("");
  const intent = operation?.source === load ? operation.intent : undefined;
  const read = useMemo(() => {
    if (!operation || operation.source !== load) return;
    return async (signal: AbortSignal) => {
      if (intent) await load(signal, intent);
      const view = await load(signal);
      if (intent) {
        const receipt = view.events[intent.expectedVersion];
        if (view.viewerId !== intent.actor || receipt?.action !== intent.action || receipt.actor !== intent.actor ||
          receipt.reason !== intent.reason || receipt.evidenceDigest !== report.evidenceDigest) throw new Error("RISK_WRITE_UNCONFIRMED");
      }
      return view;
    };
  }, [load, operation, intent, report.evidenceDigest]);
  const response = useProjectRead(read, onExpired, result => {
    if (intent || result.error) session.onHandled?.();
  });
  const view = response?.data;
  const note = reason.trim();
  function submit(action: RiskAction) {
    if (!view || !view.actions.includes(action) || !validRiskReason(note)) return;
    start({ source: load, intent: { actor: view.viewerId, action, expectedVersion: view.events.length, reason: note, key: requestToken("console-") } });
    edit("");
  }
  if (!read) return <div className={styles.task}><Button size="small" variant="secondary" data-action="risk-follow"
    onClick={() => start({ source: load })}>{t("open")}</Button></div>;
  if (!response) return <span role="status"><Spinner /> {t(intent ? "saving" : "loading")}</span>;
  if (!view) return <div className={styles.toolbar} data-risk-error={response.error}>
    <span role="status">{t(response.error === "unavailable" && intent ? "uncertain" : response.error)}</span>
    {response.error === "unavailable" && intent && <Button size="small" data-action="retry-follow"
      onClick={() => start({ source: load, intent })}>{t("retry")}</Button>}
    <Button size="small" variant="secondary" onClick={reread}>{signalName("recheck")}</Button>
  </div>;
  const duty = selected && !intent ? session.target?.item : undefined;
  const intervention = duty?.task === "INTERVENE" ? duty : undefined;
  const actionable = !duty || (!("evidenceDigest" in duty) && !intervention && !duty.evidenceWindow) || currentDuty(duty, view);
  if (!actionable && duty && "evidenceDigest" in duty) return <div className={styles.toolbar} data-risk-changed="">
    <span role="status">{team("changed")}</span><Button variant="secondary" size="small" onClick={reread}>{team("back")}</Button>
  </div>;
  return <section className={styles.follow} data-risk-follow={view.state} aria-label={t("open")}>
    <div className={styles.toolbar}>
      <strong>{t("open")}</strong>
      <Badge status={view.state === "VERIFIED" ? "success" : "info"}>{t(view.state)}</Badge>
      {view.owner && <span>{t("owner")} <bdi>{view.owner}</bdi></span>}
      <Button size="small" variant="ghost" data-action="refresh-follow"
        onClick={() => { edit(""); start({ source: load }); }}><RefreshCw aria-hidden />{t("refresh")}</Button>
    </div>
    {actionable ? intervention && <p>{t("intervention")} <UtcTimestamp value={intervention.dueAt} /></p> :
      <div className={styles.toolbar}><span role="status">{signalName("reminderChanged")}</span>
        <Button variant="secondary" size="small" onClick={reread}>{signalName("recheck")}</Button></div>}
    {intent && <span role="status">{t("saved", { version: intent.expectedVersion + 1 })}</span>}
    {view.events.length > 0 && <ol>{view.events.map(e => <li key={e.version} data-risk-event={e.action}>
      <div><strong>{t(`past.${e.action}`)}</strong><bdi>{e.actor}</bdi><UtcTimestamp value={e.recordedAt} />
        <small>v{e.version} · {signalName(e.risk.state)}</small></div>
      <bdi>{e.reason}</bdi>
    </li>)}</ol>}
    {view.state === "SUBMITTED" && <p>{t(risk.state === "CLEARED" ? "independent" : "awaiting")}</p>}
    {actionable && view.actions.length > 0 && <>
      <FormField label={t("reason")}><TextArea name="risk-reason" rows={2} required value={reason}
        onChange={e => edit(e.currentTarget.value)} placeholder={t("hint")} /></FormField>
      {reason && !validRiskReason(note) && <span role="alert">{t("invalid")}</span>}
      <div className={styles.toolbar}>
        {view.actions.map(action => <Button key={action} data-risk-action={action} size="small"
          variant={action === "RELEASE" || action === "RETURN" || action === "REASSIGN" ? "secondary" : "primary"}
          disabled={!validRiskReason(note)} onClick={() => submit(action)}>{t(`act.${action}`)}</Button>)}
      </div>
    </>}
    {!view.actions.length && (view.state === "OWNED" || view.state === "UNCLAIMED") && <p>{t("readOnly")}</p>}
  </section>;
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
  const team = useTranslations("RiskRegister");
  const { report, reread } = props;
  const all = report.risks.items;
  const target = props.target?.item;
  const match = target && all.find(r => r.kind === target.risk.kind && r.state === target.risk.state &&
    r.stepVersion === target.risk.stepVersion && r.runIds.length === target.risk.runIds.length &&
    r.runIds.every((id, i) => id === target.risk.runIds[i]) &&
    report.receipts.get(r.runIds[0]!)?.check.pipelineId === target.pipelineId &&
    report.receipts.get(r.runIds[0]!)?.check.repositoryBindingId === target.repositoryBindingId);
  const [closed, filter] = useState(match?.state === "CLEARED");
  if (target && "evidenceDigest" in target) {
    if (!match || target.evidenceDigest !== report.evidenceDigest) return <p role="status" data-risk-changed="">{team("changed")}</p>;
    const rows = match.runIds.map(id => report.receipts.get(id)!);
    return <section data-risk-review={report.risks.policyVersion} className={history.panel} aria-label={t("title")}>
      <RiskRow selected risk={match} rows={rows} at={trigger(match, rows)} session={props} />
    </section>;
  }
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
    {target && !match && <p role="status" data-risk-changed="">{t("reminderChanged")}</p>}
    <p>{t("scope")}</p>
    {!rows.length && <p role="status">{t(closed ? "noneClosed" : "none")}</p>}
    <div>{rows.map(({ risk, evidence, at }) => <RiskRow key={[risk.kind, risk.runIds[0], risk.stepVersion].join("/")}
      selected={match === risk} risk={risk} rows={evidence} at={at} session={props} />)}</div>
    <details data-risk-policy="">
      <summary><strong>{t("policy", { version: report.risks.policyVersion })}</strong></summary>
      <div className={history.detail}><p>{t("group")}</p>
        {(["CHECK_FAILURES", "SLOW_DELIVERY", "STALLED", "DELIVERY_FAILURE"] as const).map(k =>
          <p key={k}><strong>{t(k)}</strong> · {t(`rules.${k}`)}</p>)}
      </div>
    </details>
  </section>;
}

function RiskRow({ risk, rows, at, session, selected }: { selected: boolean; risk: DeliveryRisk; rows: HistoryItem[]; at: string; session: Props }) {
  const t = useTranslations("DeliveryRisks");
  const phase = useTranslations("PipelineConsole");
  const [open, expand] = useState(selected);
  const row = useRef<HTMLDetailsElement>(null);
  useEffect(() => {
    if (!selected || !row.current) return;
    row.current.open = true;
    row.current.querySelector("summary")?.focus();
  }, [selected]);
  const { span, markers, inspect } = session;
  const { kind, state, stepVersion } = risk;
  const { check, delivery } = rows[0]!;
  const slow = kind === "SLOW_DELIVERY";
  const base = slow ? rows.slice(0, 3).map(r => deliveryOutcome(r).span!).sort((a, b) => a - b)[1]! : undefined;
  const latest = delivery?.steps.at(-1);
  const stage = kind === "DELIVERY_FAILURE" && latest?.phase === "ROLLBACK_FAILED" ?
    latest : stepVersion && delivery?.steps[stepVersion - 1];
  const cleared = state === "CLEARED";
  return <details ref={row} data-risk-kind={kind} data-risk-state={state} className={styles.risk}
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
      <FollowUp risk={risk} session={session} selected={selected} />
      <h3>{t("proof", { count: rows.length })}</h3>
      <div>{rows.map((source, i) => <CheckEntry key={source.check.runId} row={source.check}
        marker={markers.get(source.check.runId)} source={source} inspect={inspect}
        outcome={slow ? t(i < 3 ? "reference" : "actual", { time: span(deliveryOutcome(source).span) }) : undefined}>
        <RelatedTask source={source} session={session} />
      </CheckEntry>)}</div>
    </div>}
  </details>;
}
