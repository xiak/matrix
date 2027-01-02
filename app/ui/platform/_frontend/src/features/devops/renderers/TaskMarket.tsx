"use client";

import { useCallback, useEffect, useId, useRef, useState } from "react";
import { useTranslations } from "next-intl";
import { CalendarClock, ChevronRight, FileCode2, FileCheck2, FileSearch, FlaskConical, Link2, ScanSearch } from "lucide-react";
import { Alert, Badge, Button, Card, Checkbox, ChoiceGroup, PageHeader, Dialog, EmptyState, ExpandableFilters, FormField, Input } from "@ui/xiak";
import { useDirectorySearch } from "./DirectoryTable";
import { useTableToolbarLabels } from "@/i18n/useTableToolbarLabels";
import { limits, planTime, validText } from "../domain/requirement";
import { checkPlan, type PlanCheck } from "../repositories/planCheck";
import type { DeliveryRoutes } from "../repositories/delivery";
import type { ResourceChoice } from "../repositories/provisioning";
import { planTaskIds, taskCatalog, type CatalogTask, type PlanTaskId } from "../repositories/taskCatalog";
import { useProjectRead } from "./useProjectRead";
import VerificationGraph from "./VerificationGraph";
import { TeamTasks } from "./TeamTasks";
import type { TeamTask } from "../repositories/teamTasks";
import { TaskDetail } from "./TaskDetail";
import type { InvocationTarget } from "../domain/workflowModel";
import { NodeMarket } from "./WorkflowNodes";
import styles from "./TaskMarket.module.css";

type Props = {
  nodesOnly?: boolean; canModel?: boolean;
  pipelines: ResourceChoice[]; salesClosed: boolean; subjectId?: string;
  routes: DeliveryRoutes; tenant: string; credential: string; project: ResourceChoice;
  backLabel: string; onBack(): void; onExpired(): void; onModel?(target?: InvocationTarget): void;
};
const icons = {
  CHECKOUT: FileCode2, GO_TEST: FlaskConical, GO_VET: ScanSearch, SOURCE_FILE_SIZE: FileSearch,
  PLAN_REVIEW: FileCheck2, PLAN_WINDOW: CalendarClock, PLAN_CHANGES: Link2
};
const inputs = ["CHANGE", "SOURCE_SNAPSHOT", "RELEASE_PLAN"] as const;

export default function TaskMarket({ nodesOnly, canModel, routes, tenant, project, credential, backLabel, onBack, onExpired, pipelines, salesClosed, subjectId, onModel }: Props) {
  const t = useTranslations("TaskMarket");
  const models = useTranslations("WorkflowModels");
  const [nodes, browseNodes] = useState(!!nodesOnly);
  const marketButton = useRef<HTMLButtonElement>(null);
  const toolbar = useTableToolbarLabels();
  const [filter, setFilter] = useState("ALL");
  const { search, matches, empty } = useDirectorySearch("task-search", t("search"));
  const checkout = useRef<HTMLButtonElement>(null);
  const scriptButton = useRef<HTMLButtonElement>(null);
  const [view, show] = useState<"market" | "graph" | "returned" | "checkout" | "script" | "team" | "teamBack">("market");
  const teamButton = useRef<HTMLButtonElement>(null);
  const trigger = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    if (view === "returned") trigger.current?.focus();
    if (view === "checkout") checkout.current?.focus();
    if (view === "script") scriptButton.current?.focus();
    if (view === "teamBack") teamButton.current?.focus();
  }, [view]);
  const [refresh, reload] = useState({ n: 0, search: false, filters: false });
  const [selected, select] = useState<CatalogTask["id"]>();
  const read = useCallback((signal: AbortSignal) => taskCatalog(routes, tenant, project.id, credential, signal),
    [routes, tenant, project.id, credential]);
  const result = useProjectRead(nodesOnly ? undefined : read, onExpired, undefined, 0, refresh.n);
  const tools = result ? { search: !!search.value || (result.data?.length ?? 0) > 1, filters: !!result.data } : refresh;
  const detail = result?.data?.find(task => task.id === selected);
  const visible = result?.data?.filter(task => (filter === "ALL" || task.input === filter)
    && matches(task.id, t(`names.${task.id}`))) ?? [];
  const hasScript = result?.data?.some(task => task.execution === "REVIEWED_SCRIPT");
  if (nodes && onModel) return <NodeMarket subjectId={subjectId} salesClosed={salesClosed} canModel={!!canModel && !salesClosed} backLabel={nodesOnly ? backLabel : undefined} {...{ routes, tenant, project, credential, onExpired, onModel }}
    onBack={() => { if (nodesOnly) return onBack(); browseNodes(false); requestAnimationFrame(() => marketButton.current?.focus()); }} />;
  if (view === "team") return <TeamTasks {...{ routes, tenant, credential, project, subjectId, salesClosed, onExpired }}
    onBack={() => show("teamBack")}
    renderCheck={(team, onClose, onStale) => <TaskDialog {...{ routes, tenant, credential, project, onExpired, team, onClose, onStale }} />} />;
  if (view === "graph" && result?.data) return <VerificationGraph project={project} pipelines={pipelines} salesClosed={salesClosed}
    catalog={result.data} context={{ tenant, project: project.id, routes, credential }} withScript={selected === "SOURCE_FILE_SIZE"}
    onBack={() => {
      show(selected === "CHECKOUT" ? "checkout" : selected === "SOURCE_FILE_SIZE" ? "script" : "returned");
      select(undefined);
    }} onExpired={onExpired} />;
  return <section className={styles.workspace} aria-label={t("title")} data-task-market={project.id}>
    <PageHeader title={t("title")} context={<><bdi title={project.name}>{project.name}</bdi>
      {result?.data && <Badge className={styles.official} status="info">{t("official")}</Badge>}</>} scrollKey="task-market" focus={view === "market"}
      search={tools.search ? { ...search, disabled: !result } : undefined}
      filters={tools.filters && <ExpandableFilters label={toolbar.filters} filter={{
        id: "input", label: t("input"), value: filter, defaultValue: "ALL", onChange: setFilter, disabled: !result,
        options: [{ value: "ALL", label: t("ALL") }, ...inputs.map(input => ({ value: input, label: t(input) }))]
      }} />}
      back={{ label: backLabel, onClick: onBack }}
      actions={onModel && <Button ref={marketButton} variant="secondary" data-action="workflow-node-market"
        onClick={() => browseNodes(true)}>{models("market")}</Button>}
      refresh={{ action: "refresh-task-market", label: t("refresh"), refreshing: !result,
        onClick: () => { select(undefined); reload({ ...tools, n: refresh.n + 1 }); } }} />
    {!result ? <Card.Loading label={t("loading")} /> : result.error ?
      <Alert status="warning"><span role="alert">{t(result.error === "denied" || result.error === "missing" ? "denied" : "unavailable")}</span></Alert> :
      search.value.trim() && !visible.length ? <EmptyState compact {...empty} /> :
      inputs.filter(input => (filter === "ALL" || filter === input) &&
        (!search.value.trim() || visible.some(task => task.input === input))).map(input =>
        <section key={input} className={styles.group} aria-label={t(input)}>
          <div className={styles.line}>
            <h3>{t(input)}</h3>
            <span className={styles.hint}>{t(input === "CHANGE" ? "FETCH" : input === "RELEASE_PLAN" ? "READ_ONLY" :
              hasScript ? "script.sourceChecks" : "FIXED_PIPELINE")}</span>
            {input === "RELEASE_PLAN" && <Button ref={teamButton} data-action="team-tasks"
              size="small" variant="secondary" onClick={() => show("team")}>{t("team.title")}</Button>}
            {input === "SOURCE_SNAPSHOT" && <Button ref={trigger} data-action="verification-graph"
              size="small" variant="secondary" onClick={() => show("graph")}>{t("arrange")}</Button>}
          </div>
          <div className={styles.grid}>
            {visible.filter(task => task.input === input).map(task => {
              const Icon = icons[task.id];
              return <Button key={task.id} variant="secondary" className={styles.task} aria-haspopup="dialog"
                ref={task.id === "CHECKOUT" ? checkout : task.id === "SOURCE_FILE_SIZE" ? scriptButton : undefined}
                data-task-id={task.id} data-task-version={task.version} onClick={() => select(task.id)}>
                <span className={styles.icon}><Icon size={20} aria-hidden /></span>
                <span className={styles.copy}>
                  <span className={styles.line}><strong>{t(`names.${task.id}`)}</strong><Badge>v{task.version}</Badge>
                    {task.execution === "REVIEWED_SCRIPT" && <Badge status="info">{t("script.reviewed")}</Badge>}
                  </span>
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

type Context = Omit<Props, "backLabel" | "onBack" | "pipelines" | "salesClosed">;
function TaskDialog({ task, team, onClose, onArrange, onStale, ...context }: Context & { onClose(): void } & (
  { task: CatalogTask; team?: never; onArrange(): void; onStale?: never } |
  { team: TeamTask[]; task?: never; onStale(issue: "denied" | "changed"): void; onArrange?: never }
)) {
  const t = useTranslations("TaskMarket");
  const [checking, setChecking] = useState(!!team);
  const trigger = useRef<HTMLButtonElement>(null);
  const wasChecking = useRef(false);
  const form = useId();
  const [request, submit] = useState<(signal: AbortSignal) => Promise<PlanCheck>>();
  const result = useProjectRead(request, context.onExpired, ({ error }) => {
    if (error === "changed" || error === "denied" || error === "missing") onStale?.(error === "missing" ? "denied" : error);
  });
  const [release, setRelease] = useState("");
  const [from, setFrom] = useState("");
  const [until, setUntil] = useState("");
  const [selected, select] = useState<PlanTaskId[]>(task?.input === "RELEASE_PLAN" ? [task.id] : []);
  const [chosen, pick] = useState<string[]>(team?.length === 1 ? [team[0]!.id] : []);
  const releaseField = useRef<HTMLInputElement>(null);
  const report = useRef<HTMLDivElement>(null);
  const r = useTranslations("Requirements");
  const plan = useTranslations("ReleasePlan");
  const valid = validText("release", release);
  const opensAt = planTime(from.replace(/\.0+$/, ""));
  const closesAt = planTime(until.replace(/\.0+$/, ""));
  const inOrder = opensAt?.length === 20 && closesAt?.length === 20 && opensAt < closesAt;
  const pending = !!request && !result;
  const ready = valid && inOrder && (!!selected.length || !!chosen.length) && !pending;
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
  return <Dialog open title={checking || !task ? t("planCheck") : t(`names.${task.id}`)} closeLabel={t("close")} onClose={onClose}
    footer={task?.id === "CHECKOUT" ? <Button data-action="arrange-checkout" onClick={onArrange}>{t("arrange")}</Button> :
      task?.id === "SOURCE_FILE_SIZE" ? <Button data-action="arrange-script" onClick={onArrange}>{t("script.arrange")}</Button> :
      (team || task?.input === "RELEASE_PLAN") && (checking ? <>
      {team ? <Button variant="secondary" onClick={onClose}>{t("close")}</Button> :
      <Button variant="secondary" data-action="task-details" onClick={() => { submit(undefined); setChecking(false); }}>
        {t("taskDetails")}
      </Button>}
      <Button type="submit" form={form} data-action="run-plan-check" disabled={!ready} loading={pending}>
        {t(pending ? "checking" : result ? "checkAgain" : "runCheck")}
      </Button>
    </> : <Button ref={trigger} data-action="plan-check" onClick={() => setChecking(true)}>{t("planCheck")}</Button>)}>
    {!checking && task ? <TaskDetail task={task} /> :
      <form id={form} className={styles.detail} data-plan-form={context.project.id} onChange={() => submit(undefined)}
        onSubmit={event => {
          event.preventDefault();
          if (!ready || !opensAt || !closesAt) return;
          const tasks = planTaskIds.filter(id => selected.includes(id));
          submit(() => (signal: AbortSignal) => checkPlan(context.routes, context.tenant, context.project.id, context.credential,
            { release, opensAt, closesAt }, tasks, signal, team?.filter(row => chosen.includes(row.id)).map(row => row.active!)));
        }}>
        <FormField.Section title={<><bdi>{context.project.name}</bdi>{context.project.name !== context.project.id && <> · <bdi>{context.project.id}</bdi></>}</>}>
          <FormField label={r("release")} error={release && !valid && r("textError", { count: limits.release })}>
            <Input name="plan-release" ref={releaseField} autoComplete="off" required placeholder={plan("placeholder")}
              value={release} onChange={e => setRelease(e.currentTarget.value)} />
          </FormField>
          <FormField.Group columns={2}>
            <FormField.DateTime label={plan("opensAt")} name="plan-opens-at" required min="2000-01-01T00:00:00" max="9999-12-31T23:59:59"
              error={from && opensAt?.length !== 20 && t("invalidTime")} value={from} onChange={e => setFrom(e.currentTarget.value)} />
            <FormField.DateTime label={plan("closesAt")} name="plan-closes-at" required min="2000-01-01T00:00:00" max="9999-12-31T23:59:59"
              error={until && (closesAt?.length !== 20 ? t("invalidTime") : opensAt?.length === 20 && !inOrder && t("windowOrder"))}
              value={until} onChange={e => setUntil(e.currentTarget.value)} />
          </FormField.Group>
        </FormField.Section>
        <div className={styles.planChecks}>
          {team && <span className={styles.hint}>{t("team.selection")}</span>}
          {team && <ChoiceGroup legend={t("team.choose")}>
            {team.map(row => <Checkbox key={row.id} name="check-team-task" value={row.id} checked={chosen.includes(row.id)}
              description={t("team.inUse", { version: row.active!.version, count: row.active!.minimumPipelines })}
              disabled={!chosen.includes(row.id) && chosen.length >= 4}
              onChange={e => pick(e.currentTarget.checked ? [...chosen, row.id] : chosen.filter(value => value !== row.id))}>
              <bdi>{row.name}</bdi>
            </Checkbox>)}
          </ChoiceGroup>}
          <ChoiceGroup legend={t(team ? "team.official" : "choose")}>
            {planTaskIds.map(id => <Checkbox key={id} name="check-task" value={id} checked={selected.includes(id)}
              description={t(`summary.${id}`)}
              onChange={e => select(e.currentTarget.checked ? [...selected, id] : selected.filter(value => value !== id))}>
              {t(`names.${id}`)}
            </Checkbox>)}
          </ChoiceGroup>
        </div>
        <p className={styles.hint}>{t("planHint")}</p>
        {result && <div ref={report} tabIndex={-1} className={styles.report}>
          {result.data ? <PlanReport data={result.data} team={team} /> : <Alert status="warning">
            <span role="alert">{t(result.error === "denied" || result.error === "missing" ? "checkDenied" : "checkUnavailable")}</span>
          </Alert>}
        </div>}
      </form>}
  </Dialog>;
}

function PlanReport({ data, team }: { data: PlanCheck; team?: TeamTask[] }) {
  const t = useTranslations("TaskMarket");
  const { status, policy, requirements, checks } = data;
  return <section data-plan-check={status} className={styles.outcome}>
    <div className={styles.line} role="status">
      <Badge status={status === "PASSED" ? "success" : "warning"}>{t(status)}</Badge>
      {checks.length > 0 && <span>{team ? t("team.coverage", { count: checks.length }) : t("coverage", { count: checks.length, total: planTaskIds.length })}</span>}
    </div>
    <p className={styles.hint} data-check-policy={policy.version}>{t("policy", {
      version: policy.version, count: policy.limits.maxRequirements, minutes: policy.limits.maxWindowMinutes
    })}</p>
    {data.taskBlockers && <Alert status="warning"><div className={styles.line}>
      <span>{t("taskBlockers")}</span>
      {data.taskBlockers.map(id => <code key={id} data-task-blocker={id}>{id}</code>)}
    </div></Alert>}
    {checks.map(check => <div key={check.id} data-check-task={check.id} data-check-status={check.status} className={styles.check}>
      <div className={styles.line}>
        <strong><bdi>{check.definitionDigest ? team?.find(row => row.id === check.id)?.name : t(`names.${check.id as PlanTaskId}`)}</bdi> · v{check.version}</strong>
        <Badge status={check.status === "PASSED" ? "success" : "warning"}>{t(check.status === "PASSED" ? "passed" : "failed")}</Badge>
      </div>
      {check.definitionDigest && <details><summary>{t("definitionDigest")}</summary><code>{check.definitionDigest}</code></details>}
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
