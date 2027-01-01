"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import { useTranslations } from "next-intl";
import { ChartNoAxesCombined, ChevronRight, CircleCheck, Clock3, Rocket, RotateCcw } from "lucide-react";
import { Alert, Badge, Button, EmptyState, FormField, NativeSelect, PageHeader, Spinner } from "@ui/xiak";
import { checkHistory, deliveryOutcome, validWindow, type CheckHistory, type CheckSample, type DeliveryIndicators } from "../repositories/checkMetrics";
import type { DeliveryRoutes } from "../repositories/delivery";
import type { ResourceChoice } from "../repositories/provisioning";
import { recentWeek, RiskAlerts, RiskNotice, type RiskTarget, type useRiskInbox } from "./RiskInbox";
import { DeliveryRisks } from "./DeliveryRisks";
import { admissionSecond, riskRegister, type RegisterEntry, type RiskRegister } from "../repositories/riskFollowUp";
import { CheckEntry, HistoryProgress } from "./CheckMetrics";
import { ChangeTimingDialog, duration } from "./ChangeTiming";
import { runMarkers } from "./DeliveryWorkbench";
import { useProjectRead } from "./useProjectRead";
import { UtcTimestamp } from "./DirectoryTable";
import desk from "./ProjectRequirements.module.css";
import history from "./CheckMetrics.module.css";
import styles from "./DeliveryInsights.module.css";

type Props = {
  entry?: "risks" | "register" | "overview";
  routes: DeliveryRoutes; tenant: string; credential: string; subjectId?: string; project: ResourceChoice;
  inbox?: ReturnType<typeof useRiskInbox>; target?: RiskTarget;
  backLabel: string; onBack(): void; onExpired(): void;
};
type Ready = Extract<CheckHistory, { status: "READY" }>;
const metrics = ["checks", "deployments", "cycle", "rollbacks"] as const;
type Metric = typeof metrics[number];
const icons = [CircleCheck, Rocket, Clock3, RotateCcw];
const dayMs = 86400000;
const date = (value: number) => new Date(value).toISOString().slice(0, 10);
function recent(days: number) {
  const end = (Math.floor(Date.now() / dayMs) + 1) * dayMs;
  return { from: date(end - days * dayMs) + "T00:00", until: date(end) + "T00:00" };
}
const utc = (v: string) => v + (v.length === 16 ? ":00Z" : "Z");

const reminderWindow = (to: RiskTarget) => ({ from: to.period.from.slice(0, 19), until: to.period.until.slice(0, 19) });
const reminderPeriod = (to?: RiskTarget) => to?.item.evidenceWindow ? "prior" as const : 7;

export default function DeliveryInsights(props: Props) {
  const { project, routes, tenant, credential, onExpired } = props;
  const t = useTranslations("DeliveryInsights");
  const m = useTranslations("CheckMetrics");
  const r = useTranslations("DeliveryRisks");
  const [target, focusRisk] = useState(props.target);
  const [tab, switchTo] = useState<"overview" | "risks" | "register">(props.target ? "risks" : props.entry ?? "overview");
  const risks = tab === "risks", register = tab === "register";
  const fromRegister = !!target && "evidenceDigest" in target.item;
  const team = useTranslations("RiskRegister");
  const [filters, filter] = useState(allWork);
  const viewer = props.subjectId;
  const registerTab = useRef<HTMLButtonElement>(null);
  const root = useRef<HTMLElement>(null);
  const [period, choose] = useState<number | "prior">(() => reminderPeriod(props.target));
  const [draft, edit] = useState(() => props.target ? reminderWindow(props.target) : recent(7));
  const [query, request] = useState<typeof draft | undefined>(draft);
  const [revision, refresh] = useState(0);
  const [error, invalidate] = useState<"denied" | "missing" | "changed">();
  const valid = validWindow({ from: utc(draft.from), until: utc(draft.until) });
  const read = useMemo(() => !register && query && !error ? (signal: AbortSignal) =>
    checkHistory(routes, credential, tenant, [project.id], { from: utc(query.from), until: utc(query.until) }, signal)
    : undefined, [register, query, error, routes, credential, tenant, project.id]);
  const result = useProjectRead(read, onExpired, undefined, 0, revision);
  const list = useMemo(() => register && viewer ? (signal: AbortSignal) =>
    riskRegister(routes, credential, tenant, viewer, project.id, recentWeek(), signal) : undefined,
    [register, viewer, routes, credential, tenant, project.id]);
  const ledger = useProjectRead(list, onExpired, undefined, 0, revision);
  const report = result?.data;
  const failure = result?.error ?? error;
  const loading = !!read && !result;
  useEffect(() => {
    root.current?.focus();
    const revisit = () => { if (!document.hidden) refresh(n => n + 1); };
    document.addEventListener("visibilitychange", revisit);
    return () => document.removeEventListener("visibilitychange", revisit);
  }, []);
  function openTab(next: typeof tab) {
    if (fromRegister || next === "register") submit(7);
    switchTo(next);
  }
  function returnToRegister() {
    openTab("register");
    registerTab.current?.focus();
  }
  function visit(to: RiskTarget) {
    switchTo("risks");
    focusRisk(to);
    invalidate(undefined);
    choose(reminderPeriod(to));
    const window = reminderWindow(to);
    edit(window);
    request(window);
    refresh(n => n + 1);
  }
  function submit(days: number | "prior") {
    if (days !== "prior") focusRisk(undefined);
    const window = days && days !== "prior" ? recent(days) : draft;
    invalidate(undefined);
    choose(days);
    edit(window);
    request(window);
    refresh(n => n + 1);
  }
  function changePeriod(days: number) {
    focusRisk(undefined);
    if (days) return submit(days);
    choose(0);
    request(undefined);
    invalidate(undefined);
  }
  return <section className={desk.workspace} ref={root} tabIndex={-1} aria-label={t("title")}
    data-delivery-insights={register ? ledger?.error ?? (ledger?.data ? "READY" : "loading") : failure ?? report?.status ?? (loading ? "loading" : "editing")}>
    <PageHeader title={t("title")} context={project.name}
      back={fromRegister ? { label: team("back"), onClick: returnToRegister } : { label: props.backLabel, onClick: props.onBack }}
      refresh={register ? { action: "refresh-register", label: m("read"), refreshing: !ledger, onClick: () => refresh(n => n + 1) } :
        query ? { action: "refresh-insights", label: m("read"), refreshing: loading, onClick: fromRegister ? () => { invalidate(undefined); refresh(n => n + 1); } : () => submit(period) } : undefined} />
    <div className={styles.tabs} role="group" aria-label={t("title")}>
      <Button size="small" variant="ghost" data-insights-view="overview" aria-pressed={tab === "overview"}
        onClick={() => openTab("overview")}>{r("overview")}</Button>
      <Button size="small" variant="ghost" data-insights-view="risks" aria-pressed={risks}
        onClick={() => openTab("risks")}>{r("title")}
        {report?.status === "READY" && report.items.length > 0 && <span data-open-risks="">
          {report.risks.items.filter(row => row.state !== "CLEARED").length}
        </span>}
      </Button>
      {viewer && <Button ref={registerTab} size="small" variant="ghost" data-insights-view="register" aria-pressed={register}
        onClick={() => openTab("register")}>{team("title")}</Button>}
    </div>
    {register ? !ledger ? <Spinner /> : !ledger.data ? <Alert status="warning">{m(ledger.error)}</Alert> :
      <ProjectRegister data={ledger.data} filters={filters} filter={filter} visit={visit} /> : <>
    {props.inbox && !fromRegister && (risks ? <RiskAlerts inbox={props.inbox} current={project.id} visit={visit} /> : <RiskNotice inbox={props.inbox} />)}
    <div className={styles.toolbar}>
      {fromRegister ? <strong>{team("detail")}</strong> : <div className={styles.periods} role="group" aria-label={t("window")}>
        {[1, 7, 14, 30, 0].map(n => <Button key={n} size="small" variant="ghost" data-period={n} aria-pressed={period === n}
          onClick={() => changePeriod(n)}>
          {!n ? t("custom") : n === 1 ? t("today") : t("last", { days: n })}
        </Button>)}
      </div>}
      {period === "prior" ? <span data-prior-window="">
        {target && admissionSecond(target.item)
          ? <>{r("admission")} <UtcTimestamp value={utc(draft.from)} /> · {r("laterReceipts")}</>
          : <>{r("priorWindow")} <UtcTimestamp value={utc(draft.from)} /> – <UtcTimestamp value={utc(draft.until)} /></>}
      </span> : period > 0 && <span>{draft.from.slice(0, 10)} – {date(Date.parse(utc(draft.until)) - dayMs)} UTC</span>}
      {report && <span>{m("asOf")} <UtcTimestamp value={report.observedAt} /></span>}
    </div>
    {!period && <form className={styles.custom} onSubmit={e => { e.preventDefault(); if (valid) submit(0); }}>
      <FormField.Group columns={2}>
        {(["from", "until"] as const).map(k => <FormField.DateTime key={k} name={"insights-" + k} required label={m(k)}
          value={draft[k]} error={!valid && k === (!draft.from ? "from" : "until") && m("invalid")}
          onChange={e => { edit({ ...draft, [k]: e.currentTarget.value }); request(undefined); invalidate(undefined); }} />)}
      </FormField.Group>
      <Button disabled={!valid || loading} type="submit" data-action="query-insights">{m("query")}</Button>
    </form>}
    {failure ? <Alert status="warning">{m(failure)}</Alert> :
      loading ? <Spinner /> : report?.status === "LIMIT" ? <Alert status="warning">{t("limit")}</Alert> :
      report?.status === "GAP" ? <div className={history.panel}><HistoryProgress report={report} /></div> :
      report?.status === "READY" ? <Dashboard report={report} {...props} target={target} risks={risks} reread={fromRegister ? returnToRegister : () => submit(period)} invalidate={invalidate} /> : null}
    </>}
  </section>;
}

const allWork = { task: "", owner: "", overdue: false };
const steps = ["CLAIM", "HANDLE", "RETURNED", "REVIEW", "VERIFY"] as const;

function ProjectRegister({ data, filters, filter, visit }: {
  data: RiskRegister; filters: typeof allWork; filter(value: typeof allWork): void; visit(value: RiskTarget): void;
}) {
  const t = useTranslations("RiskRegister");
  const i = useTranslations("RiskInbox");
  const owners = [...new Set(data.items.flatMap(row => row.owner ? [row.owner] : []))].sort();
  const owner = filters.owner;
  const overdue = data.items.filter(row => row.urgency === "OVERDUE").length;
  const markers = runMarkers(data.items.map(row => ({ pipeline: row.pipelineId, runId: row.risk.runIds[0]! })), row => row.pipeline);
  const rows = data.items.filter(row => (!owner || row.owner === owner) && (!filters.task || row.task === filters.task) &&
    (!filters.overdue || row.urgency === "OVERDUE")).sort((a, b) => Date.parse(a.dueAt) - Date.parse(b.dueAt) ||
      a.pipelineId.localeCompare(b.pipelineId) || a.risk.runIds[0]!.localeCompare(b.risk.runIds[0]!) ||
      a.risk.kind.localeCompare(b.risk.kind) || (a.risk.stepVersion ?? 0) - (b.risk.stepVersion ?? 0));
  return <section data-risk-register="" className={styles.register} aria-label={t("title")}>
    <div className={styles.toolbar}>
      <NativeSelect name="register-task" aria-label={t("stage")} value={filters.task}
        onChange={e => filter({ ...filters, task: e.currentTarget.value })}>
        <option value="">{t("all")}</option>
        {steps.map(task => <option value={task} key={task}>{t(task)} · {data.items.filter(row => row.task === task).length}</option>)}
      </NativeSelect>
      <NativeSelect name="register-owner" aria-label={t("owner")} value={owner}
        onChange={e => filter({ ...filters, owner: e.currentTarget.value })}>
        <option value="">{t("owners")}</option>
        {owner && !owners.includes(owner) && <option value={owner} disabled>{t("noOwnerMatch")}</option>}
        {owners.map(id => <option key={id} value={id}>{id}</option>)}
      </NativeSelect>
      <Button size="small" variant="ghost" data-action="register-overdue" aria-pressed={filters.overdue}
        onClick={() => filter({ ...filters, overdue: !filters.overdue })}>{i("overdueFilter", { count: overdue })}</Button>
      {(filters.task || owner || filters.overdue) && <Button size="small" variant="ghost" data-action="register-reset"
        onClick={() => filter(allWork)}>{t("reset")}</Button>}
      <span role="status">{t("scope", { count: rows.length, total: data.items.length })} · <UtcTimestamp value={data.observedAt} precision="minute" /></span>
    </div>
    {data.priorIncomplete && <Alert role="alert" status="warning">{t("partial")}</Alert>}
    {rows.length > 0 ? <div>
      <div className={styles.workHead} aria-hidden><span>{t("risk")}</span><span>{t("stage")}</span>
        <span>{t("owner")}</span><span>{t("deadline")}</span></div>
      {rows.map(row => <RegisterRow key={[row.risk.kind, row.risk.runIds[0], row.risk.stepVersion].join("/")} row={row}
        marker={markers.get(row.risk.runIds[0]!)} open={() => visit({ project: data.projectId, period: row.evidenceWindow ?? data.window, item: row })} />)}
    </div> : !data.priorIncomplete && <p role="status">{t(data.items.length ? "noMatch" : "empty")}</p>}
  </section>;
}

function RegisterRow({ row, marker, open }: { row: RegisterEntry; marker?: string; open(): void }) {
  const t = useTranslations("RiskRegister");
  const r = useTranslations("DeliveryRisks");
  const i = useTranslations("RiskInbox");
  const run = row.risk.runIds[0]!;
  return <Button size="small" variant="ghost" className={styles.workRow} data-register-task={row.task} onClick={open}>
    <span className={styles.workName}>
      <span><strong>{r(row.risk.kind)}</strong>{row.evidenceWindow && <Badge status="neutral">{t("prior")}</Badge>}</span>
      <bdi title={run}>{row.pipelineId} · {row.repositoryBindingId} · {marker ?? "…" + run.slice(-8)}
        {row.risk.stepVersion ? " · v" + row.risk.stepVersion : ""}</bdi>
    </span>
    <span className={styles.workStage}><Badge status={row.task === "VERIFY" ? "success" : row.task === "CLAIM" ? "neutral" : "info"}>
      {t(row.task)}</Badge><span>{r(row.risk.state)}</span></span>
    <bdi className={styles.workOwner}>{row.owner ?? t("vacant")}</bdi>
    <span className={styles.workTime}>
      {row.urgency === "NORMAL" ? i("NORMAL") : <Badge status={row.urgency === "OVERDUE" ? "danger" : "warning"}>{i(row.urgency)}</Badge>}
      <UtcTimestamp value={row.dueAt} precision="minute" />
    </span>
    <ChevronRight aria-hidden />
  </Button>;
}

function span(us?: number) {
  if (us === undefined) return "—";
  if (us < 1_000_000) return duration(us);
  const minutes = Math.floor(us / 60_000_000);
  if (minutes >= 60) return Math.floor(minutes / 60) + " h " + minutes % 60 + " min";
  if (minutes) return minutes + " min " + Math.floor(us / 1_000_000) % 60 + " s";
  return +(us / 1_000_000).toFixed(2) + " s";
}

function measure(o: DeliveryIndicators, metric: Metric) {
  const [ok, failed] = metric === "checks" ? [o.passed, o.failed] :
    metric === "rollbacks" ? [o.rolledBack, o.rollbackFailed] : [o.deployed, o.deployFailed];
  const total = ok + failed;
  const hits = metric === "deployments" ? failed : ok;
  if (metric === "cycle") return { label: span(o.checkToDeploy.p50Us), value: o.checkToDeploy.p50Us, hits: ok, total: ok };
  const value = total ? hits / total : undefined;
  return { label: value === undefined ? "—" : +(100 * value).toFixed(1) + "%", value, hits, total };
}

function Trend({ report, metric, day, pick }: { report: Ready; metric: Metric; day?: string; pick(date?: string): void }) {
  const t = useTranslations("DeliveryInsights");
  const chart = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (chart.current) chart.current.scrollLeft = chart.current.scrollWidth;
  }, [metric, report]);
  const start = Date.parse(report.window.from.slice(0, 10) + "T00:00:00Z");
  const days = Array.from({ length: Math.ceil((Date.parse(report.window.until) - start) / dayMs) }, (_, i) => {
    const key = date(start + i * dayMs);
    const sample = report.trend.days.find(d => d.date === key);
    return { key, result: sample && measure(sample.outcomes, metric) };
  });
  const max = metric === "cycle" ? Math.max(1, ...days.map(d => d.result?.value ?? 0)) : 1;
  return <div ref={chart} className={styles.chart} data-chart={metric} role="group" aria-label={t("trend")}>
    {days.map(({ key, result }) => {
      const value = result?.value;
      const h = value === undefined ? 0 : 100 * value / max;
      const label = key + " · " + (result && value !== undefined ? result.label + " · " + (metric === "cycle" ? t("cycleCount", { count: result.total }) : result.hits + " / " + result.total) : t("noSample"));
      return <Button key={key} variant="ghost" title={label} aria-label={label} aria-pressed={day === key}
        data-day={key} disabled={value === undefined} onClick={() => pick(key === day ? undefined : key)}>
        <span>{result?.label ?? "—"}</span>
        <svg viewBox="0 0 32 100" preserveAspectRatio="none" aria-hidden>
          {value !== undefined && <rect width="32" rx="3" y={100 - Math.max(2, h)} height={Math.max(2, h)} />}
        </svg>
        <time dateTime={key}>{key.slice(5).replace("-", "/")}</time>
      </Button>;
    })}
  </div>;
}

function Dashboard({ report, target, inbox, routes, credential, subjectId, risks, reread, onExpired, invalidate }: Props & {
  report: Ready; risks: boolean; reread(): void; invalidate(failure: "missing" | "denied" | "changed"): void;
}) {
  const t = useTranslations("DeliveryInsights");
  const m = useTranslations("CheckMetrics");
  const [metric, show] = useState<Metric>("checks");
  const [day, pick] = useState<string>();
  const [filter, narrow] = useState(report.trend.overall.passed + report.trend.overall.failed ? "base" : "all");
  const [pipeline, select] = useState("");
  const [selected, inspect] = useState<CheckSample>();
  const source = selected && report.receipts.get(selected.runId);
  const evidence = useMemo(() => source && ({
    projectId: source.projectId, pipelineId: source.check.pipelineId, scope: report.scope, inputDigest: source.check.inputDigest, flow: source.check
  }), [report, source]);
  const { overall } = report.trend;
  const rows = report.items.map(check => {
    const receipt = report.receipts.get(check.runId)!;
    return { check, receipt, outcome: deliveryOutcome(receipt) };
  });
  const markers = runMarkers(report.items, row => [row.pipelineId, row.changeNumber].join("/"));
  const pipelines = [...new Set(report.items.map(row => row.pipelineId))].sort();
  const scoped = rows.filter(({ outcome, check }) => (!day || day === outcome.date) && (!pipeline || check.pipelineId === pipeline));
  const matches = scoped.filter(({ outcome: o }) =>
    filter === "all" || (filter === "issues" ? o.failed || o.deployFailed || o.rollbackFailed :
    filter === "excluded" ? !o.passed && !o.failed : filter === "retried" ? o.retried :
    metric === "cycle" ? o.deployed : metric === "checks" ? o.passed || o.failed :
    metric === "deployments" ? o.deployed || o.deployFailed : o.rolledBack || o.rollbackFailed));
  const excluded = report.items.length - overall.passed - overall.failed;
  const d = report.deliverySummary;
  const bands = [
    [m("elapsed"), report.summary.elapsed], [m("mergeWait"), d.mergeWait], [m("timeToPublish"), d.timeToPublish],
    [m("timeToDeploy"), d.timeToDeploy], [m("timeToRollback"), d.timeToRollback]
  ] as const;
  return <div className={styles.dashboard}>
    {risks ? <DeliveryRisks target={target} onHandled={inbox?.refresh} {...{ report, routes, credential, subjectId, markers, inspect, onExpired, reread, span }} /> :
      !report.items.length ? <EmptyState compact icon={<ChartNoAxesCombined />} title={m("empty")} /> : <>
      <div className={styles.metrics} role="group" aria-label={t("measures")}>
        {metrics.map((key, index) => {
          const Icon = icons[index]!;
          const { label, hits, total } = measure(overall, key);
          return <Button variant="ghost" key={key} data-metric={key} aria-pressed={key === metric}
            onClick={() => { show(key); pick(undefined); narrow("base"); select(""); }}>
            <span><Icon aria-hidden />{t(key)}</span>
            <strong>{label}</strong>
            <small>{key === "cycle" ? t("cycleCount", { count: total }) : t(`${key}Count`, { hits, total })}</small>
          </Button>;
        })}
      </div>
      <div className={styles.plots}>
        <section>
          <h3>{t(metric)} · {t("trend")}</h3>
          <Trend report={report} day={day} metric={metric} pick={date => { pick(date); narrow("base"); select(""); }} />
          <p>{t("cohort")}</p>
        </section>
        <section>
          <h3>{t("timing")}</h3>
          <div className={styles.bands}>
            <div><span>{t("stage")}</span><span>{t("sample")}</span><span>P50</span><span>P95</span></div>
            {bands.map(([label, b]) => <div key={label}><span>{label}</span><span>{b.samples}</span>
              <span title={b.p50Us === undefined ? undefined : duration(b.p50Us)}>{span(b.p50Us)}</span>
              <span title={b.p95Us === undefined ? undefined : duration(b.p95Us)}>{span(b.p95Us)}</span>
            </div>)}
          </div>
        </section>
      </div>
      <div className={styles.toolbar}>
        <h3 aria-live="polite">{t("records", { count: matches.length })}</h3>
        {day && <Button variant="secondary" size="small" data-action="clear-day" onClick={() => pick(undefined)}
          aria-label={t("clearDay")}>{day} ×</Button>}
        <NativeSelect name="insight-filter" value={filter} aria-label={t("filter")} onChange={e => narrow(e.currentTarget.value)}>
          <option value="base">{t(metric)}</option>
          <option value="issues">{t("issues")}</option>
          <option value="retried">{t("retried", { count: scoped.filter(r => r.outcome.retried).length })}</option>
          <option value="excluded">{t("excluded", { count: scoped.filter(r => !r.outcome.passed && !r.outcome.failed).length })}</option>
          <option value="all">{t("all")}</option>
        </NativeSelect>
        <NativeSelect name="insight-pipeline" value={pipeline} aria-label={t("pipeline")} onChange={e => select(e.currentTarget.value)}>
          <option value="">{t("pipelines")}</option>
          {pipelines.map(id => <option key={id} value={id}>{id}</option>)}
        </NativeSelect>
      </div>
      <div className={history.panel} data-insight-records="">
        {!matches.length && <p role="status">{t("noMatch")}</p>}
        <div>{matches.map(({ check, receipt, outcome }) =>
          <CheckEntry key={check.runId} row={check} source={receipt} inspect={inspect} marker={markers.get(check.runId)}
            outcome={outcome.deployFailed && (outcome.rolledBack || outcome.rollbackFailed) ? t("beforeRollback") :
              outcome.span !== undefined ? t("cycleValue", { time: span(outcome.span) }) : undefined} />)}</div>
      </div>
    </>}
    <div className={history.panel}>
      <details data-insight-scope="">
        <summary><strong>{t("basis")}</strong>{m("checks", { count: report.items.length })}</summary>
        <div className={history.detail}>
          <p>{t("definition")}</p>
          <p>{t("coverage", { excluded, noDelivery: report.items.length - d.tracked })}</p>
          <p>{t("clock")}</p>
          <HistoryProgress report={report} />
          <div className={history.digest}>{m("digest")} <code>{report.evidenceDigest}</code></div>
        </div>
      </details>
    </div>
    {evidence && <ChangeTimingDialog routes={routes} credential={credential} evidence={evidence} expected={selected}
      onExpired={onExpired} close={() => inspect(undefined)} invalidate={invalidate} />}
  </div>;
}
