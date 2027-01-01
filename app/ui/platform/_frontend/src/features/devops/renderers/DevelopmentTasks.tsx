"use client";

import { useEffect, useEffectEvent, useMemo, useRef, useState } from "react";
import { useTranslations } from "next-intl";
import { ArrowRight, GitBranch, GitPullRequest, ListChecks, Workflow } from "lucide-react";
import { Alert, Badge, Button, Checkbox, CreateButton, FormField, Input, PageHeader, Select, Spinner, Table, TextArea, useCursorPagination } from "@ui/xiak";
import { HttpProblem, requestToken } from "@/infrastructure/http/jsonRequest";
import type { taskPage } from "./devOpsMenu";
import type { DeliveryRoutes } from "../repositories/delivery";
import type { ResourceChoice } from "../repositories/provisioning";
import { severities, type Severity, developmentTasks, plannedIteration, validTestNote, type TestCommand, type PlanCommand, type Task, type TaskCommand, type TaskPage } from "../repositories/developmentTasks";
import { requirementsClient, type RequirementSummary } from "../repositories/requirements";
import { DirectoryTable, UtcTimestamp, useDirectorySearch } from "./DirectoryTable";
import { useProjectRead } from "./useProjectRead";
import styles from "./DevelopmentTasks.module.css";

type Props = {
  view?: ReturnType<typeof taskPage>;
  onRun?(pipelineId: string, runId: string): void;
  testing?: boolean;
  requirement?: RequirementSummary;
  routes: DeliveryRoutes; tenant: string; credential: string; project: ResourceChoice; subjectId?: string;
  salesClosed: boolean; backLabel: string; onBack(): void; onExpired(): void;
};
type Failure = "denied" | "changed" | "unavailable" | "unchanged";
function tone(state: string) {
  if (state === "SUCCEEDED" || state === "MERGED") return "success";
  if (["FAILED", "BLOCKED"].includes(state)) return "danger";
  if (["CANCELLED", "MR_PENDING", "BRANCH_PENDING"].includes(state)) return "warning";
  if (["RUNNING", "DEVELOPING", "IN_REVIEW"].includes(state)) return "info";
  return "neutral";
}

export default function DevelopmentTasks(props: Props) {
  const { project, tenant, subjectId, credential, routes, onExpired, salesClosed } = props;
  const t = useTranslations("DevelopmentTasks");
  const c = useTranslations("Collection");
  const qa = useTranslations("TaskTesting");
  const { testing = false } = props;
  const desk = useTranslations("ProjectWorkspace");
  const { view } = props;
  const progress = view === "project-progress";
  const instances = view === "workflow-runs";
  const iterations = view === "iterations";
  const pageTitle = view && view !== "task-management" && view !== "test-management" ? desk(`pages.${view}`) : testing ? qa("title") : t("title");
  const [queue, filterQueue] = useState(view === "defects" ? "openOnly" : "");
  const [owner, selectOwner] = useState("");
  const api = useMemo(() => developmentTasks(tenant, project.id, subjectId, credential, routes),
    [tenant, project.id, subjectId, credential, routes]);
  const [selection, open] = useState<string>();
  const [revision, refresh] = useState(0);
  const [problem, fail] = useState<Failure>();
  const [busy, setBusy] = useState(false);
  const [title, name] = useState("");
  const [linked, associate] = useState<RequirementSummary>();
  const link = props.requirement ?? linked;
  const [assignee, assign] = useState("");
  const [filter, filterBy] = useState("");
  const [notice, announce] = useState<"iterationSaved" | "scheduled" | "tested">();
  const [anchor, remember] = useState<string>();
  const origin = useRef<HTMLButtonElement>(null);
  const write = useRef<AbortController>(undefined);
  const retry = useRef<{ body: string; key: string }>(undefined);
  const creating = selection === "new";
  const scheduling = selection === "plan";
  const id = creating || scheduling ? undefined : selection;
  const load = useMemo(() => (signal: AbortSignal) => api.read(signal, id, testing), [api, id, testing]);
  const first = useProjectRead(load, onExpired, undefined, 0, revision);
  const [update, publish] = useState<{ source: typeof first; value: NonNullable<typeof first> }>();
  const result = first && update?.source === first ? update.value : first;
  const expire = useEffectEvent(onExpired);
  useEffect(() => {
    const initial = first?.data?.items[0];
    if (!id || !initial || initial.merge || !["PENDING", "RUNNING", "SUCCEEDED"].includes(initial.workflowState ?? "")) return;
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout>;
    async function follow() {
      try {
        const data = await load(AbortSignal.any([controller.signal, AbortSignal.timeout(15000)]));
        if (controller.signal.aborted) return;
        const current = data.items[0];
        if (!current || current.headCommit !== initial?.headCommit || current.mergeRequest !== initial?.mergeRequest ||
          current.baseCommit !== initial?.baseCommit || current.workflowId !== initial?.workflowId ||
          current.repair?.previousTaskId !== initial?.repair?.previousTaskId || current.repair?.id !== initial?.repair?.id ||
          current.ownerId !== initial?.ownerId || current.requirementId !== initial?.requirementId ||
          current.requirementVersion !== initial?.requirementVersion || current.workflowDigest !== initial?.workflowDigest || current.sourceDigest !== initial?.sourceDigest ||
          current.bindingDigest !== initial?.bindingDigest || initial?.instanceId && current.instanceId !== initial.instanceId) {
          publish({ source: first, value: { error: "changed" } }); return;
        }
        publish({ source: first, value: { data } });
        if (!current.merge && ["PENDING", "RUNNING", "SUCCEEDED"].includes(current.workflowState ?? "")) {
          timer = setTimeout(follow, current.workflowState === "SUCCEEDED" ? 15000 : 5000);
        }
      } catch (e) {
        if (controller.signal.aborted) return;
        const status = e instanceof HttpProblem ? e.status : 0;
        publish({ source: first, value: { error: status === 401 || status === 403 ? "denied" :
          status === 409 ? "changed" : "unavailable" } });
        if (status === 401) expire();
      }
    }
    timer = setTimeout(follow, 5000);
    return () => { clearTimeout(timer); controller.abort(); };
  }, [first, id, load]);
  const { paginate, reset } = useCursorPagination({ index: 0, first() {} });
  const { search, matches, empty } = useDirectorySearch("task-search", t("search"), reset);
  const error = problem ?? result?.error;
  const page = error === "denied" || error === "changed" ? undefined : result?.data;
  const task = id && page ? page.items[0] : undefined;
  useEffect(() => () => { write.current?.abort(); write.current = undefined; }, [api]);
  useEffect(() => {
    if (!selection && result?.data && anchor) origin.current?.focus({ preventScroll: true });
  }, [selection, result, anchor]);

  function navigate(to?: string) {
    if (write.current) return;
    if (selection && !to) remember(selection);
    name(""); associate(undefined); assign(""); announce(undefined); fail(undefined);
    retry.current = undefined;
    open(to);
    refresh(v => v + 1);
  }
  async function change(cmd: TaskCommand | PlanCommand | TestCommand) {
    if (write.current || salesClosed || !page) return;
    const controller = new AbortController();
    write.current = controller;
    const body = JSON.stringify(cmd);
    if (retry.current?.body !== body) retry.current = { body, key: requestToken("console-") };
    setBusy(true); fail(undefined); announce(undefined);
    const deadline = setTimeout(() => controller.abort(), 30000);
    try {
      if ("mergeCommit" in cmd) {
        await api.test(controller.signal, cmd, retry.current.key, page.ownerId);
        if (write.current !== controller || controller.signal.aborted) return;
        retry.current = undefined;
        announce("tested");
        refresh(v => v + 1);
        return;
      }
      if (cmd.action === "CREATE_ITERATION" || cmd.action === "SCHEDULE") {
        await api.plan(controller.signal, cmd, retry.current.key, page.ownerId);
        if (write.current !== controller || controller.signal.aborted) return;
        retry.current = undefined;
        announce(cmd.action === "CREATE_ITERATION" ? "iterationSaved" : "scheduled");
        if (cmd.action === "SCHEDULE") { remember("plan"); open(undefined); filterBy(cmd.iterationId ?? "backlog"); search.onChange(""); reset(); }
        refresh(v => v + 1);
        return;
      }
      const next = await api.change(controller.signal, cmd, retry.current.key, page.ownerId);
      if (write.current !== controller || controller.signal.aborted) return;
      retry.current = undefined;
      if (creating) { search.onChange(""); filterBy(""); reset(); }
      refresh(v => v + 1);
      open(next.id);
    } catch (e) {
      if (write.current !== controller) return;
      const status = e instanceof HttpProblem ? e.status : 0;
      fail(status === 401 || status === 403 ? "denied" :
        status === 412 && cmd.action === "SUBMIT" ? "unchanged" : status === 409 ? "changed" : "unavailable");
      if (status === 401) onExpired();
    } finally {
      clearTimeout(deadline);
      if (write.current === controller) { setBusy(false); write.current = undefined; }
    }
  }
  const columns = Table.columns({
    name: { label: t("task"), shape: "identity", compact: "main" },
    requirement: { label: t("requirement"), shape: "text" },
    iteration: { label: t("iteration"), shape: "text" },
    assignee: { label: t("owner"), shape: "text" },
    mr: { label: t("mr"), shape: "text" },
    status: { label: t("state"), shape: "status", compact: "status" },
    updated: { label: t("updated"), shape: "date" }
  });
  const warning = error && <Alert status="warning"><span role="alert">{testing && error === "denied" ? qa("denied") : t(error)}</span></Alert>;
  const action = task && task.defect?.status !== "STALE" && task.ownerId === page?.ownerId && task.version < 5 ? task.version < 3 ? "start" : "submit" : undefined;
  const scheduled = page?.plan.requirements.find(r => r.requirementId === link?.id);
  const stale = !!scheduled && !sameContent(link, scheduled.requirementVersion);
  const placement = stale ? undefined : page?.plan.iterations.find(i => i.id === scheduled?.iterationId);
  const valid = !stale && title.trim() && [...title.trim()].length <= 120;
  const rows = page?.items.filter(row => (view !== "my-tasks" || row.ownerId === page.ownerId) && (!instances || row.state === "IN_REVIEW") && (!props.requirement ||
    row.requirementId === props.requirement.id && sameContent(props.requirement, row.requirementVersion))) ?? [];
  const defects = new Map<string, Task>();
  for (const row of rows) {
    const issue = row.defect;
    if (issue && (!defects.has(issue.id) || issue.taskId === row.id)) defects.set(issue.id, row);
  }
  const currentDefects = [...defects.values()].filter(row => row.defect?.status !== "STALE");
  const closedCount = currentDefects.filter(row => row.defect?.status === "CLOSED").length;
  const byDefect = queue === "openOnly" || queue === "closedOnly";
  const filtered = byDefect ? currentDefects.filter(row => (row.defect?.status === "CLOSED") === (queue === "closedOnly"))
    : rows.filter(row => !queue || row.testStatus === queue);
  const assigned = [...new Set(rows.map(row => row.ownerId))].sort();
  const matchesOwner = (row: Task) => !progress || !owner || row.ownerId === owner;
  const current = filtered.filter(row => matchesOwner(row) && (!filter || page && filter === (plannedIteration(page, row)?.id ?? "backlog")) &&
    matches(row.title, row.id, row.defect?.id ?? "", row.ownerId, row.sourceBranch, row.requirementId ?? "", row.workflowId,
      row.mergeRequest ? "!" + row.mergeRequest : ""));
  const count = (state: Task["testStatus"]) => rows.filter(row => row.testStatus === state).length;
  return <section data-development-tasks={project.id} data-testing={testing || undefined} className={styles.page} aria-label={pageTitle}>
    <PageHeader title={creating ? t("new") : scheduling ? t("plan") : task?.title ?? pageTitle} context={props.requirement?.title ?? project.name} focus
      scrollKey={selection ?? (testing ? "test-management" : "task-management")}
      back={{ label: selection ? testing ? qa("back") : t("back") : props.backLabel, disabled: busy, onClick: () => selection ? navigate() : props.onBack() }}
      search={!selection && page ? search : undefined}
      refresh={!creating || error ? { action: "refresh-tasks", label: t("refresh"), disabled: busy, refreshing: !result,
        onClick: () => { fail(undefined); refresh(v => v + 1); } } : undefined}
      actions={!testing && !salesClosed && page && (!selection ?
        <>
          {!instances && page.canPlan && <Button ref={anchor === "plan" ? origin : undefined} data-action="plan-iteration" variant="secondary" onClick={() => navigate("plan")}>{t("plan")}</Button>}
          {!instances && !iterations && !progress && <CreateButton ref={anchor === "new" ? origin : undefined} data-action="create-task" label={t("new")} onClick={() => navigate("new")} />}</> :
        creating ? <Button type="submit" form="new-development-task" disabled={!valid || busy} loading={busy}>{t("save")}</Button> :
        task && action && <Button data-action={action === "start" ? "start-development" : "submit-mr"} disabled={busy} loading={busy}
          onClick={() => void change(action === "start" ? { action: "START", id: task.id, expectedVersion: 1 } :
            { action: "SUBMIT", id: task.id, expectedVersion: 3 })}>
          {action === "start" ? <GitBranch aria-hidden /> : <GitPullRequest aria-hidden />}
          {t(task.version % 2 ? action : "retry")}</Button>)} />
    {salesClosed && <Alert status="warning">{t("closed")}</Alert>}
    {page && notice && <span className={styles.inline} role="status">{notice === "tested" ? qa("submitted") : t(notice)}</span>}
    {page && !selection && (testing || props.requirement || defects.size > 0 || !!queue) && rows.length > 0 && <div className={styles.inline}>
      {(testing || !!defects.size || !!queue) && <div className={styles.filter}><Select name="test-filter" aria-label={t("state")} value={queue}
        options={[{ value: "", label: qa(testing ? "all" : "allTasks") },
          { value: "openOnly", label: qa("openOnly") }, { value: "closedOnly", label: qa("closedOnly") },
          ...(["PENDING", "RETURNED", "PASSED", "STALE"] as const)
          .map(value => ({ value, label: qa(testLabels[value]) }))]}
        onValueChange={v => { filterQueue(v); reset(); }} /></div>}
      <span data-test-summary>{qa("total", { pending: count("PENDING"), returned: count("RETURNED"), passed: count("PASSED") })}</span>
      {!!currentDefects.length && <span data-defect-summary>{qa("defectTotal", { open: currentDefects.length - closedCount, closed: closedCount })}</span>}
    </div>}
    {page && !selection && iterations && <IterationSchedule page={page} rows={rows} filter={filter}
      select={value => { filterBy(value); reset(); }} />}
    {page && !selection && progress && <div className={styles.inline}>
      <div className={styles.filter}><Select name="owner-filter" aria-label={t("owner")} value={owner}
        options={[{ value: "", label: desk("allOwners") }, ...assigned.map(value => ({ value, label: value }))]}
        onValueChange={value => { selectOwner(value); reset(); }} /></div>
      <span data-progress-counts="">{desk("progress", { total: current.length, merged: current.filter(row => row.merge).length,
        tested: current.filter(row => row.testStatus === "PASSED").length, returned: current.filter(row => row.testStatus === "RETURNED").length })}</span>
      <span>{desk("visible")}</span>
    </div>}
    {!testing && !iterations && page && !selection && page.plan.iterations.length > 0 && <div className={styles.filter}>
      <Select name="iteration-filter" aria-label={t("iteration")} value={filter}
        options={[{ value: "", label: t("all") }, { value: "backlog", label: t("backlog") },
          ...page.plan.iterations.map(i => ({ value: i.id, label: i.title, description: i.startDate + " – " + i.endDate }))]}
        onValueChange={v => { filterBy(v); reset(); }} />
    </div>}
    {page && !selection && instances && <p className={styles.inline}>{desk("verifyRun")}</p>}
    {!selection ? <DirectoryTable aria-label={pageTitle} columns={columns}
      page={paginate(current)}
      loading={!result} error={warning}
      empty={search.value.trim() || queue || filter || owner ? empty : { title: instances ? desk("noRuns") : testing ? qa("empty") : t("empty"), icon: <ListChecks aria-hidden />,
        description: testing ? qa("hint") : t("hint") }}>
      {row => <Table.Row key={row.id} data-development-task={row.id} className={styles.row}
        detailLabel={c("rowDetails", { name: row.title })}
        onClick={event => { if (!(event.target as HTMLElement).closest("button, details")) navigate(row.id); }}>
        <td {...columns.cell("name")}><Table.PrimaryAction ref={anchor === row.id ? origin : undefined}
          onClick={() => navigate(row.id)}>{row.title}</Table.PrimaryAction>
          {instances && <Table.Identifier value={row.workflowId} />}</td>
        <td {...columns.cell("requirement")}>{row.requirementId ?? "—"}</td>
        <td {...columns.cell("iteration")}>{page && plannedIteration(page, row)?.title || t("backlog")}</td>
        <td {...columns.cell("assignee")}><bdi>{row.ownerId}</bdi></td>
        <td {...columns.cell("mr")}>{row.mergeRequest ? "!" + row.mergeRequest : "—"}</td>
        <td {...columns.cell("status")}>{row.defect && (byDefect || row.testStatus === "DEFECT" || row.repair && row.testStatus !== "STALE") ?
          <DefectBadge defect={row.defect} /> : row.testStatus && row.testStatus !== "AVAILABLE" ?
          <TestBadge status={row.testStatus} /> :
          <Badge status={tone(row.merge ? "MERGED" : row.state)}>{t(row.merge ? "MERGED" : row.state)}</Badge>}</td>
        <td {...columns.cell("updated")}><UtcTimestamp value={row.testUpdatedAt ?? row.merge?.mergedAt ?? row.updatedAt} precision="minute" /></td>
      </Table.Row>}
    </DirectoryTable> : <>
      {warning}
      {!result && <Spinner />}
      {scheduling && page?.canPlan && !salesClosed && <div className={styles.fields}>
        {!props.requirement && <RequirementChoice {...props} busy={busy} value={link} pick={associate} />}
        <PlanEditor key={JSON.stringify([link?.id, page.plan.version])} page={page} link={link} busy={busy} change={change} />
      </div>}
      {creating && page && !salesClosed && <form id="new-development-task" className={styles.fields}
        onSubmit={e => { e.preventDefault(); if (valid) void change({ action: "CREATE", title: title.trim(),
          ...(assignee && assignee !== page.ownerId && { assigneeId: assignee }),
          ...(link && { requirementId: link.id, requirementVersion: link.version, expectedPlanVersion: page.plan.version }) }); }}>
        <FormField label={t("task")}><Input required name="task-title" autoComplete="off" value={title} maxLength={120}
          disabled={busy} placeholder={t("placeholder")} onChange={e => name(e.currentTarget.value)} /></FormField>
        {!props.requirement && <RequirementChoice {...props} busy={busy} value={link} pick={associate} />}
        {link && <span role="status">{stale ? t("stale") : placement?.title ?? t("backlog")}</span>}
        <FormField label={t("owner")}><Select name="task-owner" value={assignee || page.ownerId}
          disabled={busy || page.assigneeIds.length === 1} options={page.assigneeIds.map(id => ({ value: id, label: id }))}
          onValueChange={assign} /></FormField>
        <Context page={page} />
      </form>}
      {task && page && <TaskDetails onRun={props.onRun} key={task.id} page={page} task={task}>
        {task.defect && <DefectDetails task={task} page={page} busy={busy} closed={salesClosed} change={change} visit={navigate} />}
        {task.tests && <TestReview key={task.tests.events.length} page={page}
          task={task} busy={busy} closed={salesClosed} change={change} />}
      </TaskDetails>}
    </>}
  </section>;
}

function IterationSchedule({ page, rows, filter, select }: {
  page: TaskPage; rows: Task[]; filter: string; select(value: string): void;
}) {
  const t = useTranslations("DevelopmentTasks");
  const d = useTranslations("ProjectWorkspace");
  const periods = [...page.plan.iterations].sort((a, b) => a.startDate.localeCompare(b.startDate) || a.id.localeCompare(b.id));
  const start = periods[0] ? Date.parse(periods[0].startDate) : 0;
  const day = 86400000;
  const duration = Math.max(...periods.map(p => Date.parse(p.endDate))) + day - start;
  const offset = (date: string) => (Date.parse(date) - start) * 1000 / duration;
  const counts = new Map<string, number>();
  for (const row of rows) {
    const id = plannedIteration(page, row)?.id ?? "backlog";
    counts.set(id, (counts.get(id) ?? 0) + 1);
  }
  return <section className={styles.schedule} aria-label={d("pages.iterations")}>
    <div className={styles.inline}>
      <Button size="small" variant="ghost" aria-pressed={!filter} onClick={() => select("")}>{t("all")}</Button>
      <Button size="small" variant="ghost" aria-pressed={filter === "backlog"} onClick={() => select("backlog")}>
        {t("backlog")} · {counts.get("backlog") ?? 0}</Button>
      {d("visible")}
    </div>
    {!periods.length && <span>{d("noIterations")}</span>}
    {periods.map(p => <button key={p.id} type="button" aria-pressed={filter === p.id} data-period={p.id}
      onClick={() => select(p.id === filter ? "" : p.id)}>
      <strong>{p.title}</strong><span>{p.startDate} – {p.endDate}</span>
      <svg aria-hidden="true" viewBox="0 0 1000 12" preserveAspectRatio="none">
        <rect x={offset(p.startDate)} width={offset(p.endDate) - offset(p.startDate) + day * 1000 / duration} height="12" rx="6" />
      </svg>
      <span>{d("iterationCount", { requirements: page.plan.requirements.filter(r => r.iterationId === p.id).length, tasks: counts.get(p.id) ?? 0 })}</span>
    </button>)}
  </section>;
}

function RequirementChoice({ routes, tenant, credential, project, value, busy, pick, onExpired }: Props & {
  value?: RequirementSummary; busy: boolean; pick(value?: RequirementSummary): void;
}) {
  const t = useTranslations("DevelopmentTasks");
  const [after, cursor] = useState<string>();
  const load = useMemo(() => (signal: AbortSignal) =>
    requirementsClient(tenant, project.id, credential, routes).list(after, undefined, signal),
    [tenant, project.id, credential, routes, after]);
  const response = useProjectRead(load, onExpired);
  return <div className={styles.choice}>
    <FormField id="task-requirement" label={t("requirement")}>
      <Select id="task-requirement" name="task-requirement" value={value?.id ?? ""} disabled={!response?.data || busy}
        options={[{ value: "", label: t("none") }, ...(response?.data?.items ?? []).map(item => ({
          value: item.id, label: item.title, description: item.id + " · v" + item.version,
          disabled: item.state === "ACCEPTED" || item.state === "DEFERRED"
        }))]} onValueChange={id => pick(response?.data?.items.find(item => item.id === id))} />
    </FormField>
    {after && <Button variant="ghost" size="small" disabled={busy} onClick={() => { pick(); cursor(undefined); }}>{t("first")}</Button>}
    {response?.data?.nextAfter && <Button variant="ghost" size="small" disabled={busy}
      onClick={() => { pick(); cursor(response.data.nextAfter); }}>{t("more")}</Button>}
    {response?.error && <small role="alert">{t(response.error)}</small>}
  </div>;
}

function Context({ page }: { page: TaskPage }) {
  const t = useTranslations("DevelopmentTasks");
  return <div className={styles.inline}>
    <GitBranch aria-hidden /><bdi title={t("repo")}>{page.repositoryPath}</bdi><ArrowRight aria-hidden /><bdi title={t("target")}>{page.targetBranch}</bdi>
    <Workflow aria-hidden /><span title={t("flow")}>{page.workflowName}</span>
  </div>;
}

export function TaskDetails({ task, page, children, onRun }: { task: Task; page: TaskPage; children: React.ReactNode; onRun?: Props["onRun"] }) {
  const desk = useTranslations("ProjectWorkspace");
  const t = useTranslations("DevelopmentTasks");
  return <div data-task-detail={task.id} className={styles.detail}>
    <div className={styles.inline}><Badge status={tone(task.merge ? "MERGED" : task.state)}>{t(task.merge ? "MERGED" : task.state)}</Badge>
      <span>{t("owner")} · <bdi>{task.ownerId}</bdi></span>
      {task.assignedBy && <span>{t("assignedBy")} · <bdi>{task.assignedBy}</bdi></span>}
      <span>{plannedIteration(page, task)?.title ?? t("backlog")}</span>
      <Table.Identifier value={task.id} />
      {task.requirementId && <span>{t("requirement")} · {task.requirementId} v{task.requirementVersion}</span>}
      <UtcTimestamp value={task.merge?.mergedAt ?? task.updatedAt} precision="minute" /></div>
    <Context page={page} />
    {children}
    {task.version > 1 && <div className={styles.block}>
      <h3>{t("branch")}</h3>
      <div className={styles.inline}><code dir="ltr">{task.sourceBranch}</code><ArrowRight aria-hidden />
        <bdi>{task.targetBranch}</bdi></div>
      {task.mergeRequest && task.headCommit && <div className={styles.inline}>
        <GitPullRequest aria-hidden />{t("mr")} !{task.mergeRequest}
        <span>{t("commit")}</span><Table.Identifier value={task.headCommit} /></div>}
      {task.merge && <div data-task-merge={task.merge.mergeCommit} className={styles.inline}>
        <strong>{t("mergeCommit")}</strong><Table.Identifier value={task.merge.mergeCommit} />
      </div>}
      {task.version < 5 && <small>{t(task.version === 3 ? "development" : "pending")}</small>}
    </div>}
    {task.workflowState && <div className={styles.block} data-task-workflow={task.workflowState}>
      <div className={styles.inline}><h3>{t("flow")}</h3><Badge status={tone(task.workflowState)}>{t(task.workflowState)}</Badge>
        {task.instanceId && <Table.Identifier value={task.instanceId} />}</div>
      <span role="status">{t(task.merge ? "confirmed" : task.workflowState === "PENDING" ? "waiting" : task.workflowState === "RUNNING" ? "running" :
        task.workflowState === "SUCCEEDED" ? "success" : "error")}</span>
      {task.runs && <ol aria-label={t("run")}>{task.runs.map(run => <li key={run.nodeId} data-task-node={run.nodeId}>
        <strong>{run.nodeId}</strong><bdi>{run.pipelineId}</bdi>
        <Badge status={tone(run.state)}>{t(run.state)}</Badge>
        {run.runId && <Table.Identifier value={run.runId} />}
        {run.runId && onRun && <Button size="small" variant="ghost" data-task-log={run.nodeId}
          onClick={() => onRun(run.pipelineId, run.runId!)}>{desk("openLog")}</Button>}
      </li>)}</ol>}
    </div>}
  </div>;
}
// The first delivery links can preserve a tested scope across a new review.
function sameContent(link: RequirementSummary | undefined, version?: number) {
  if (!link || !version) return false;
  const reviewed = link.state === "ACCEPTED" ? link.version - 1 : link.version;
  if (link.state !== "DRAFT" && link.state !== "REVIEWED" && link.state !== "ACCEPTED") return version === link.version;
  const first = link.taskStartVersion ?? (link.state === "DRAFT" ? reviewed : reviewed - 1);
  return version >= first && version <= reviewed;
}

function PlanEditor({ page, link, busy, change }: { page: TaskPage; link?: RequirementSummary; busy: boolean;
  change(cmd: PlanCommand): void }) {
  const t = useTranslations("DevelopmentTasks");
  const [draft, edit] = useState(false);
  const [title, name] = useState("");
  const [start, from] = useState("");
  const [end, to] = useState("");
  const existing = page.plan.requirements.find(r => r.requirementId === link?.id);
  const current = existing?.iterationId ?? "";
  const [iteration, choose] = useState(current);
  const stale = existing && !sameContent(link, existing.requirementVersion);
  const creating = draft || !page.plan.iterations.length;
  const expectedPlanVersion = page.plan.version;
  const invalid = !title.trim() || !start || !end || end < start || end >= String(Number(start.slice(0, 4)) + 1).padStart(4, "0") + start.slice(4);
  if (creating) return <form className={styles.fields} data-iteration-editor="" onSubmit={e => {
    e.preventDefault();
    if (!invalid) change({ action: "CREATE_ITERATION", expectedPlanVersion, title: title.trim(), startDate: start, endDate: end });
  }}>
    <FormField label={t("iterationName")}><Input autoComplete="off" required name="iteration-title" value={title} maxLength={64}
      disabled={busy} onChange={e => name(e.target.value)} /></FormField>
    <div className={styles.dates}>
      <FormField label={t("startDate")}><Input required name="iteration-start" type="date" value={start}
        disabled={busy} onChange={e => from(e.target.value)} /></FormField>
      <FormField label={t("endDate")}><Input required name="iteration-end" type="date" value={end} min={start}
        disabled={busy} onChange={e => to(e.target.value)} /></FormField>
    </div>
    {start && end && title.trim() && invalid && <small role="alert">{t("dates")}</small>}
    <div className={styles.inline}>
      <Button type="submit" data-action="save-iteration" loading={busy} disabled={busy || invalid}>{t("createIteration")}</Button>
      {draft && <Button type="button" variant="ghost" disabled={busy} onClick={() => edit(false)}>{t("cancel")}</Button>}
    </div>
  </form>;
  return <div className={styles.fields}>
    <FormField label={t("iteration")}>
      <Select name="planned-iteration" value={iteration} disabled={busy}
        options={[{ value: "", label: t("backlog") }, ...page.plan.iterations.map(i => ({
          value: i.id, label: i.title, description: i.startDate + " – " + i.endDate
        }))]} onValueChange={choose} />
    </FormField>
    {stale && <span role="status">{t("stale")}</span>}
    <div className={styles.inline}>
      <Button data-action="schedule-requirement" loading={busy} disabled={busy || !link || !stale && current === iteration}
        onClick={() => link && change({ action: "SCHEDULE", expectedPlanVersion, requirementId: link.id,
          requirementVersion: link.version, ...(iteration && { iterationId: iteration }) })}>{t("savePlan")}</Button>
      <Button data-action="create-iteration" variant="ghost" disabled={busy} onClick={() => edit(true)}>{t("createIteration")}</Button>
    </div>
  </div>;
}

const testLabels = { DEFECT: "failed", AVAILABLE: "available", PENDING: "pending", RETURNED: "returned", PASSED: "passed", STALE: "stale" } as const;
function TestBadge({ status }: { status: keyof typeof testLabels }) {
  const t = useTranslations("TaskTesting");
  const color = { DEFECT: "danger", AVAILABLE: "neutral", PENDING: "info", RETURNED: "danger", PASSED: "success", STALE: "warning" } as const;
  return <Badge status={color[status]}>{t(testLabels[status])}</Badge>;
}

function DefectBadge({ defect }: { defect: NonNullable<Task["defect"]> }) {
  const t = useTranslations("TaskTesting");
  const state = defect.status;
  return <Badge status={state === "CLOSED" ? "success" : state === "OPEN" ? "danger" :
    state === "STALE" || state === "EVIDENCE" ? "warning" : "info"}>{t(state)}</Badge>;
}

function DefectDetails({ page, task, busy, closed, change, visit }: {
  page: TaskPage; task: Task; busy: boolean; closed: boolean;
  change(cmd: TaskCommand): void; visit(id: string): void;
}) {
  const t = useTranslations("TaskTesting");
  const { defect, repair, merge, tests, requirementId, requirementVersion } = task;
  const [name, edit] = useState(() => repair ? task.title :
    [...(t("prefix") + " · " + task.title)].slice(0, 120).join("").trim());
  const [owner, assign] = useState(task.ownerId);
  if (!defect) return null;
  const current = defect.taskId === task.id;
  const failure = tests?.events.at(-1);
  const canFix = !closed && !page.testing && current && defect.status === "OPEN" && task.testStatus === "DEFECT";
  const people = page.assigneeIds.filter(id => id !== task.testReviewerId);
  const valid = !!name.trim() && [...name.trim()].length <= 120 && people.includes(owner);
  return <section data-defect={defect.id} data-defect-status={defect.status} className={styles.block}>
    <div className={styles.inline}><h3>{t("defect")}</h3><Table.Identifier value={defect.id} />
      <Badge status={defect.severity === "BLOCKER" ? "danger" : "warning"}>{t(defect.severity)}</Badge>
      <DefectBadge defect={defect} />
      {defect.round > 0 && <span>{t("round", { round: defect.round })}</span>}
      {defect.round > 0 && defect.mergeRequest && <span>{t("repairMR", { mr: defect.mergeRequest })}</span>}
      {!current && defect.taskId && <Button variant="ghost" size="small" data-action="open-repair" disabled={busy}
        onClick={() => visit(defect.taskId!)}>{t("viewFix")}<ArrowRight aria-hidden /></Button>}
    </div>
    {failure?.severity && <div className={styles.note} data-defect-report>{failure.note}</div>}
    {repair && <>
      <div className={styles.inline}>
        <span>{t("repairFrom")} · MR !{repair.failedMR}</span>
        <Table.Identifier value={repair.failedCommit} />
        <span>{t("reported", { name: repair.reporterId })}</span>
      </div>
      {failure?.severity ? <details><summary>{t("reported", { name: repair.reporterId })}</summary>
        <div className={styles.note}>{repair.note}</div></details> : <div className={styles.note}>{repair.note}</div>}
    </>}
    {defect.status === "CLOSED" && <small>{t("resolved")}</small>}
    {canFix && (defect.round >= 64 ? <small>{t("noFix")}</small> :
      <form className={styles.fields} onSubmit={e => {
        e.preventDefault();
        if (!busy && valid && merge && tests && requirementId && requirementVersion) change({
          action: "CREATE", title: name.trim(), requirementId, requirementVersion, expectedPlanVersion: page.plan.version,
          ...(owner !== page.ownerId && { assigneeId: owner }), fixFor: task.id,
          returnVersion: tests.events.length, failedCommit: merge.mergeCommit
        });
      }}>
        <small>{t("newCommit")}</small>
        <div className={styles.dates}>
          <FormField label={t("fixTitle")}><Input name="repair-title" value={name} required maxLength={120}
            disabled={busy} onChange={e => edit(e.currentTarget.value)} /></FormField>
          <FormField label={t("fixOwner")}><Select name="repair-owner" value={owner}
            disabled={busy || people.length === 1} options={people.map(id => ({ value: id, label: id }))} onValueChange={assign} /></FormField>
        </div>
        <div><Button type="submit" data-action="create-repair" loading={busy} disabled={busy || !valid}>{t("createFix")}</Button></div>
      </form>)}
  </section>;
}

function TestReview({ page, task, busy, closed, change }: {
  page: TaskPage; task: Task; busy: boolean; closed: boolean; change(cmd: TestCommand): void;
}) {
  const t = useTranslations("TaskTesting");
  const [note, edit] = useState("");
  const [report, file] = useState(false);
  const [severity, level] = useState<Severity>("MAJOR");
  const [reviewer, assign] = useState(page.reviewerIds?.[0] ?? "");
  const { tests, testStatus: status, requirementId, requirementVersion, merge } = task;
  if (!tests || !status || !merge || !requirementId || !requirementVersion) return null;
  const request = !page.testing && task.ownerId === page.ownerId && (status === "AVAILABLE" || status === "RETURNED");
  const decide = page.testing && status === "PENDING" && page.ownerId === task.testReviewerId;
  const allowed = !closed && (request || decide);
  const valid = !busy && validTestNote(note.trim()) && (decide || reviewer !== "");
  function send(action: TestCommand["action"]) {
    if (!valid || !requirementId || !requirementVersion || !merge || !tests) return;
    change({ action, ...(action === "RETURN" && report ? { severity } : {}), id: task.id, requirementId, requirementVersion, mergeCommit: merge.mergeCommit,
      expectedVersion: tests.events.length, reviewerId: decide ? page.ownerId : reviewer, note: note.trim() });
  }
  const history = tests.events.map(e => <li key={e.expectedVersion} data-test-event={e.action}>
    <div className={styles.inline}><strong>{t(e.severity ? "file" : e.action)}</strong><bdi>{e.actorId}</bdi>
      {e.action === "REQUEST" && <><ArrowRight aria-hidden /><bdi>{e.reviewerId}</bdi></>}
      <UtcTimestamp value={e.recordedAt} precision="minute" /></div>
    {!e.severity && <div className={styles.note}>{e.note}</div>}
  </li>);
  return <section className={styles.block} data-task-testing={status} aria-label={t("heading")}>
    <div className={styles.inline}><h3>{t("heading")}</h3><TestBadge status={status} />
      {task.testReviewerId && <span>{t("assigned", { reviewer: task.testReviewerId })}</span>}</div>
    <div className={styles.inline}>{task.mergeRequest && <span>MR !{task.mergeRequest}</span>}
      <span>{t("candidate")}</span><Table.Identifier value={merge.mergeCommit} /></div>
    <div className={styles.note}><strong>{t("criteria")}</strong>{tests.criteria}</div>
    {history.length > 2 && <details><summary>{t("history")}</summary><ol>{history.slice(0, -2)}</ol></details>}
    {history.length > 0 && <ol>{history.slice(-2)}</ol>}
    {status !== "DEFECT" && <small>{t(status === "STALE" ? "expired" : status === "RETURNED" ? "retest" : "boundary")}</small>}
    {allowed && (tests.events.length >= 64 ? <span role="status">{t("limit")}</span> :
      request && !page.reviewerIds?.length ? <span role="status">{t("noReviewer")}</span> :
      <div className={styles.fields}>
        {request && <FormField label={t("reviewer")}><Select name="test-reviewer" value={reviewer}
          disabled={busy} options={(page.reviewerIds ?? []).map(id => ({ value: id, label: id }))} onValueChange={assign} /></FormField>}
        {decide && <Checkbox checked={report} disabled={busy} name="report-defect"
          onChange={e => file(e.currentTarget.checked)}><span>{t("codeChange")}</span></Checkbox>}
        {report && <FormField label={t("severity")}><Select name="defect-severity" value={severity} disabled={busy}
          options={severities.map(value => ({ value, label: t(value) }))} onValueChange={v => level(v as Severity)} /></FormField>}
        {report && <small>{t("fileHint")}</small>}
        <FormField label={t(request ? "scope" : "evidence")}><TextArea name="test-note" rows={3} value={note}
          required maxLength={600} disabled={busy} onChange={event => edit(event.currentTarget.value)}
          placeholder={t(request ? "scopeHint" : "noteHint")} /></FormField>
        <div className={styles.inline}>
          {request ? <Button data-action="request-testing" disabled={!valid} onClick={() => send("REQUEST")}>
            {t(status === "RETURNED" ? "again" : task.repair ? "recheck" : "request")}</Button> : <>
            {!report && <Button data-action="pass-testing" disabled={!valid} onClick={() => send("PASS")}>{t("pass")}</Button>}
            <Button data-action="return-testing" variant={report ? "primary" : "secondary"} disabled={!valid}
              onClick={() => send("RETURN")}>{t(report ? "fileDefect" : "reject")}</Button>
          </>}
        </div>
      </div>)}
  </section>;
}
