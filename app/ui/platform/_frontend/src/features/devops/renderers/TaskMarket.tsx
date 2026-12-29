"use client";

import { useCallback, useEffect, useId, useRef, useState } from "react";
import { useTranslations } from "next-intl";
import { CalendarClock, ChevronRight, FileCode2, FileCheck2, FlaskConical, Link2, ScanSearch } from "lucide-react";
import { Alert, Badge, Button, Card, Checkbox, ContentPage, Dialog, FormField, Input, NativeSelect } from "@ui/xiak";
import { limits, planTime, validText } from "../domain/requirement";
import { checkPlan, type PlanCheck } from "../repositories/planCheck";
import type { DeliveryRoutes } from "../repositories/delivery";
import type { ResourceChoice } from "../repositories/provisioning";
import { planTaskIds, taskCatalog, type CatalogTask, type PlanTaskId } from "../repositories/taskCatalog";
import { useProjectRead } from "./useProjectRead";
import VerificationGraph from "./VerificationGraph";
import styles from "./TaskMarket.module.css";

type Props = {
  pipelines: ResourceChoice[]; salesClosed: boolean;
  routes: DeliveryRoutes; tenant: string; credential: string; project: ResourceChoice;
  onBack(): void; onExpired(): void;
};
const icons = { CHECKOUT: FileCode2, GO_TEST: FlaskConical, GO_VET: ScanSearch, PLAN_REVIEW: FileCheck2, PLAN_WINDOW: CalendarClock, PLAN_CHANGES: Link2 };
const inputs = ["CHANGE", "SOURCE_SNAPSHOT", "RELEASE_PLAN"] as const;

export default function TaskMarket({ routes, tenant, project, credential, onBack, onExpired, pipelines, salesClosed }: Props) {
  const t = useTranslations("TaskMarket");
  const [filter, setFilter] = useState("ALL");
  const checkout = useRef<HTMLButtonElement>(null);
  const [view, show] = useState<"market" | "graph" | "returned" | "checkout">("market");
  const trigger = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    if (view === "returned") trigger.current?.focus();
    if (view === "checkout") checkout.current?.focus();
  }, [view]);
  const [revision, reload] = useState(0);
  const [selected, select] = useState<CatalogTask["id"]>();
  const read = useCallback((signal: AbortSignal) => taskCatalog(routes, tenant, project.id, credential, signal),
    [routes, tenant, project.id, credential]);
  const result = useProjectRead(read, onExpired, undefined, 0, revision);
  const detail = result?.data?.find(task => task.id === selected);
  const source = result?.data?.find(task => task.input === "SOURCE_SNAPSHOT");
  if (view === "graph" && source) return <VerificationGraph project={project} pipelines={pipelines} salesClosed={salesClosed}
    toolchain={source.toolchainDigest} context={{ tenant, project: project.id, routes, credential }}
    onBack={() => { show(selected === "CHECKOUT" ? "checkout" : "returned"); select(undefined); }} onExpired={onExpired} />;
  return <section className={styles.workspace} aria-label={t("title")} data-task-market={project.id}>
    <ContentPage.Heading title={t("title")} scrollKey="task-market" focus={view === "market"}
      back={{ action: "back", label: t("back"), placement: "above", onClick: onBack }}
      refresh={{ action: "refresh-task-market", label: t("refresh"), refreshing: !result,
        onClick: () => { select(undefined); reload(n => n + 1); } }} />
    <div className={styles.toolbar}>
      <div className={styles.line}>
        <strong><bdi>{project.name}</bdi>{project.name !== project.id && <> · <bdi>{project.id}</bdi></>}</strong>
        {result?.data && <Badge status="info">{t("official")}</Badge>}
      </div>
      <label>{t("input")}
        <NativeSelect name="task-input" value={filter} disabled={!result?.data}
          onChange={e => setFilter(e.currentTarget.value)}>
          <option value="ALL">{t("ALL")}</option>
          {inputs.map(input => <option key={input} value={input}>{t(input)}</option>)}
        </NativeSelect>
      </label>
    </div>
    {!result ? <Card.Loading label={t("loading")} /> : result.error ?
      <Alert status="warning"><span role="alert">{t(result.error === "denied" || result.error === "missing" ? "denied" : "unavailable")}</span></Alert> :
      inputs.filter(input => filter === "ALL" || filter === input).map(input =>
        <section key={input} className={styles.group} aria-label={t(input)}>
          <div className={styles.line}>
            <h3>{t(input)}</h3>
            <span className={styles.hint}>{t(input === "CHANGE" ? "FETCH" : input === "SOURCE_SNAPSHOT" ? "FIXED_PIPELINE" : "READ_ONLY")}</span>
            {input === "SOURCE_SNAPSHOT" && <Button ref={trigger} data-action="verification-graph"
              size="small" variant="secondary" onClick={() => show("graph")}>{t("arrange")}</Button>}
          </div>
          <div className={styles.grid}>
            {result.data.filter(task => task.input === input).map(task => {
              const Icon = icons[task.id];
              return <Button key={task.id} variant="secondary" className={styles.task} aria-haspopup="dialog"
                ref={task.id === "CHECKOUT" ? checkout : undefined} data-task-id={task.id} data-task-version={task.version} onClick={() => select(task.id)}>
                <span className={styles.icon}><Icon size={20} aria-hidden /></span>
                <span className={styles.copy}>
                  <span className={styles.line}><strong>{t(`names.${task.id}`)}</strong><Badge>v{task.version}</Badge></span>
                  <span className={styles.hint}>{t(`summary.${task.id}`)}</span>
                </span>
                <ChevronRight aria-hidden />
              </Button>;
            })}
          </div>
        </section>)}
    {detail && <TaskDialog task={detail} project={project} routes={routes} tenant={tenant} credential={credential}
      onExpired={onExpired} onArrange={() => show("graph")} onClose={() => select(undefined)} />}
  </section>;
}

type Context = Omit<Props, "onBack" | "pipelines" | "salesClosed">;
function TaskDialog({ task, onClose, onArrange, ...context }: Context & { task: CatalogTask; onClose(): void; onArrange(): void }) {
  const t = useTranslations("TaskMarket");
  const [checking, setChecking] = useState(false);
  const trigger = useRef<HTMLButtonElement>(null);
  const wasChecking = useRef(false);
  const form = useId();
  const [request, submit] = useState<(signal: AbortSignal) => Promise<PlanCheck>>();
  const result = useProjectRead(request, context.onExpired);
  const [release, setRelease] = useState("");
  const [from, setFrom] = useState("");
  const [until, setUntil] = useState("");
  const [selected, select] = useState<PlanTaskId[]>(task.input === "RELEASE_PLAN" ? [task.id] : []);
  const releaseField = useRef<HTMLInputElement>(null);
  const report = useRef<HTMLDivElement>(null);
  const r = useTranslations("Requirements");
  const plan = useTranslations("ReleasePlan");
  const valid = validText("release", release);
  const opensAt = planTime(from.replace(/\.0+$/, ""));
  const closesAt = planTime(until.replace(/\.0+$/, ""));
  const inOrder = opensAt?.length === 20 && closesAt?.length === 20 && opensAt < closesAt;
  const pending = !!request && !result;
  const ready = valid && inOrder && !!selected.length && !pending;
  useEffect(() => {
    if (checking) releaseField.current?.focus();
    else if (wasChecking.current) trigger.current?.focus();
    wasChecking.current = checking;
  }, [checking]);
  useEffect(() => {
    if (!result || !report.current) return;
    report.current.focus({ preventScroll: true });
    report.current.scrollIntoView?.({ block: "start" });
  }, [result]);
  return <Dialog open title={checking ? t("planCheck") : t(`names.${task.id}`)} closeLabel={t("close")} onClose={onClose}
    footer={task.id === "CHECKOUT" ? <Button data-action="arrange-checkout" onClick={onArrange}>{t("arrange")}</Button> :
      task.input === "RELEASE_PLAN" && (checking ? <>
      <Button variant="secondary" data-action="task-details" onClick={() => { submit(undefined); setChecking(false); }}>
        {t("taskDetails")}
      </Button>
      <Button type="submit" form={form} data-action="run-plan-check" disabled={!ready} loading={pending}>
        {t(pending ? "checking" : result ? "checkAgain" : "runCheck")}
      </Button>
    </> : <Button ref={trigger} data-action="plan-check" onClick={() => setChecking(true)}>{t("planCheck")}</Button>)}>
    {!checking ? <TaskDetail task={task} /> :
      <form id={form} className={styles.detail} data-plan-form={context.project.id} onChange={() => submit(undefined)}
        onSubmit={event => {
          event.preventDefault();
          if (!ready || !opensAt || !closesAt) return;
          const tasks = planTaskIds.filter(id => selected.includes(id));
          submit(() => (signal: AbortSignal) => checkPlan(context.routes, context.tenant, context.project.id, context.credential,
            { release, opensAt, closesAt }, tasks, signal));
        }}>
        <strong><bdi>{context.project.name}</bdi>{context.project.name !== context.project.id && <> · <bdi>{context.project.id}</bdi></>}</strong>
        <FormField label={r("release")} error={release && !valid && r("textError", { count: limits.release })}>
          <Input name="plan-release" ref={releaseField} autoComplete="off" required placeholder={plan("placeholder")}
            invalid={!!release && !valid} value={release} onChange={e => setRelease(e.currentTarget.value)} />
        </FormField>
        <div className={styles.window}>
          <FormField label={plan("opensAt")}>
            <Input name="plan-opens-at" type="datetime-local" step="1" required min="2000-01-01T00:00:00" max="9999-12-31T23:59:59"
              value={from} onChange={e => setFrom(e.currentTarget.value)} />
          </FormField>
          <FormField label={plan("closesAt")}>
            <Input name="plan-closes-at" type="datetime-local" step="1" required min="2000-01-01T00:00:00" max="9999-12-31T23:59:59"
              value={until} onChange={e => setUntil(e.currentTarget.value)} />
          </FormField>
        </div>
        {from && until && !inOrder && <Alert status="warning"><span role="alert">{t("invalidTime")}</span></Alert>}
        <fieldset className={styles.selection}>
          <legend>{t("choose")}</legend>
          {planTaskIds.map(id => <Checkbox key={id} name="check-task" value={id} checked={selected.includes(id)}
            onChange={e => select(e.currentTarget.checked ? [...selected, id] : selected.filter(value => value !== id))}>
            <span>{t(`names.${id}`)} <span className={styles.hint}>{t(`summary.${id}`)}</span></span>
          </Checkbox>)}
        </fieldset>
        <p className={styles.hint}>{t("planHint")}</p>
        {result && <div ref={report} tabIndex={-1} className={styles.report}>
          {result.data ? <PlanReport data={result.data} /> : <Alert status="warning">
            <span role="alert">{t(result.error === "denied" || result.error === "missing" ? "checkDenied" : "checkUnavailable")}</span>
          </Alert>}
        </div>}
      </form>}
  </Dialog>;
}

function PlanReport({ data }: { data: PlanCheck }) {
  const t = useTranslations("TaskMarket");
  const { status, policy, requirements, checks } = data;
  return <section data-plan-check={status} className={styles.outcome}>
    <div className={styles.line} role="status">
      <Badge status={status === "PASSED" ? "success" : "warning"}>{t(status)}</Badge>
      {checks.length > 0 && <span>{t("coverage", { count: checks.length, total: planTaskIds.length })}</span>}
    </div>
    <p className={styles.hint} data-check-policy={policy.version}>{t("policy", {
      version: policy.version, count: policy.limits.maxRequirements, minutes: policy.limits.maxWindowMinutes
    })}</p>
    {checks.map(check => <div key={check.id} data-check-task={check.id} data-check-status={check.status} className={styles.check}>
      <div className={styles.line}>
        <strong>{t(`names.${check.id}`)} · v{check.version}</strong>
        <Badge status={check.status === "PASSED" ? "success" : "warning"}>{t(check.status === "PASSED" ? "passed" : "failed")}</Badge>
      </div>
      {check.failedIds.length > 0 && <div className={styles.line}>
        <span className={styles.hint}>{t("blockers")}</span>
        {check.failedIds.map(id => <code key={id} data-failed-id={id}>{id}</code>)}
      </div>}
    </div>)}
    {requirements.length > 0 && <div className={styles.line}>
      <strong>{t("versions")}</strong>
      {requirements.map(item => <code key={item.id} data-check-requirement={item.id}>{item.id} · v{item.version}</code>)}
    </div>}
    {data.inputDigest && <div><span className={styles.hint}>{t("digest")}</span><code>{data.inputDigest}</code></div>}
    <p className={styles.hint}>{t("scope")}</p>
  </section>;
}

function TaskDetail({ task }: { task: CatalogTask }) {
  const t = useTranslations("TaskMarket");
  return <div className={styles.detail} data-task-detail={task.id}>
    <div className={styles.line}>
      <Badge status="info">{t("official")}</Badge><code>{task.id}</code><Badge>v{task.version}</Badge>
    </div>
    <p>{t(`summary.${task.id}`)}</p>
    <dl className={styles.facts}>
      <div><dt>{t("input")}</dt><dd>{t(task.input)}</dd></div>
      <div><dt>{t("output")}</dt><dd>{t(task.output)}</dd></div>
      <div><dt>{t("execution")}</dt><dd>{t(task.execution)} · {t(task.network === "SOURCE_CONNECTION" ? "connection" : "offline")}</dd></div>
      <div><dt>{t("permissions")}</dt><dd>{task.requiredActions.map(action => <code key={action}>{action}</code>)}</dd></div>
    </dl>
    {task.input === "CHANGE" ? <>
      <p className={styles.hint}>{t("checkoutHint")}</p>
      <dl className={styles.facts}>
        {task.modes.map(mode => <div key={mode}><dt>{t(mode)}</dt><dd>{t(`modes.${mode}`)}</dd></div>)}
        <div><dt>{t("timeout")}</dt><dd>{t("checkoutTimeout", { seconds: task.timeoutSeconds })}</dd></div>
      </dl>
    </> : task.input === "SOURCE_SNAPSHOT" ? <>
      <p className={styles.hint}>{t("pipelineHint")}</p>
      <dl className={styles.facts}>
        <div><dt>{t("timeout")}</dt><dd>{t("timeouts", {
          seconds: task.limits.stepTimeoutSeconds, total: task.limits.runTimeoutSeconds
        })}</dd></div>
        <div><dt>{t("resources")}</dt><dd>{t("compute", {
          count: task.limits.cpuMillis / 1000, limit: task.limits.processLimit
        })}</dd></div>
        <div><dt>{t("memory")}</dt><dd>{task.limits.memoryBytes / 2 ** 30} GiB</dd></div>
        <div><dt>{t("writable")}</dt><dd>{task.limits.writableBytes / 2 ** 30} GiB</dd></div>
        <div><dt>{t("logs")}</dt><dd>{task.limits.maxLogBytes / 2 ** 20} MiB</dd></div>
        <div><dt>{t("toolchain")}</dt><dd><code>{task.toolchainDigest}</code></dd></div>
      </dl>
    </> : <p className={styles.hint}>{t("planHint")}</p>}
  </div>;
}
