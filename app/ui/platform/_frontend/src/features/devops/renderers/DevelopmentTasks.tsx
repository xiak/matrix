"use client";

import { useEffect, useEffectEvent, useMemo, useRef, useState } from "react";
import { useTranslations } from "next-intl";
import { ArrowRight, GitBranch, GitPullRequest, ListChecks, Workflow } from "lucide-react";
import { Alert, Badge, Button, CreateButton, FormField, Input, PageHeader, Select, Spinner, Table, useCursorPagination } from "@ui/xiak";
import { HttpProblem, requestToken } from "@/infrastructure/http/jsonRequest";
import type { DeliveryRoutes } from "../repositories/delivery";
import type { ResourceChoice } from "../repositories/provisioning";
import { developmentTasks, type Task, type TaskCommand, type TaskPage } from "../repositories/developmentTasks";
import { requirementsClient, type RequirementSummary } from "../repositories/requirements";
import { DirectoryTable, UtcTimestamp, useDirectorySearch } from "./DirectoryTable";
import { useProjectRead } from "./useProjectRead";
import styles from "./DevelopmentTasks.module.css";

type Props = {
  routes: DeliveryRoutes; tenant: string; credential: string; project: ResourceChoice; subjectId?: string;
  salesClosed: boolean; backLabel: string; onBack(): void; onExpired(): void;
};
type Failure = "denied" | "changed" | "unavailable" | "unchanged";
function tone(state: string) {
  if (state === "SUCCEEDED") return "success";
  if (["FAILED", "BLOCKED"].includes(state)) return "danger";
  if (["CANCELLED", "MR_PENDING", "BRANCH_PENDING"].includes(state)) return "warning";
  if (["RUNNING", "DEVELOPING", "IN_REVIEW"].includes(state)) return "info";
  return "neutral";
}

export default function DevelopmentTasks(props: Props) {
  const { project, tenant, subjectId, credential, routes, onExpired, salesClosed } = props;
  const t = useTranslations("DevelopmentTasks");
  const c = useTranslations("Collection");
  const api = useMemo(() => developmentTasks(tenant, project.id, subjectId, credential, routes),
    [tenant, project.id, subjectId, credential, routes]);
  const [selection, open] = useState<string>();
  const [revision, refresh] = useState(0);
  const [problem, fail] = useState<Failure>();
  const [busy, setBusy] = useState(false);
  const [title, name] = useState("");
  const [link, associate] = useState<RequirementSummary>();
  const [anchor, remember] = useState<string>();
  const origin = useRef<HTMLButtonElement>(null);
  const write = useRef<AbortController>(undefined);
  const retry = useRef<{ body: string; key: string }>(undefined);
  const creating = selection === "new";
  const id = creating ? undefined : selection;
  const load = useMemo(() => (signal: AbortSignal) => api.read(signal, id), [api, id]);
  const first = useProjectRead(load, onExpired, undefined, 0, revision);
  const [update, publish] = useState<{ source: typeof first; value: NonNullable<typeof first> }>();
  const result = first && update?.source === first ? update.value : first;
  const expire = useEffectEvent(onExpired);
  useEffect(() => {
    const initial = first?.data?.items[0];
    if (!id || !initial || !["PENDING", "RUNNING"].includes(initial.workflowState ?? "")) return;
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout>;
    async function follow() {
      try {
        const data = await load(AbortSignal.any([controller.signal, AbortSignal.timeout(15000)]));
        if (controller.signal.aborted) return;
        const current = data.items[0];
        if (!current || current.headCommit !== initial?.headCommit || current.mergeRequest !== initial?.mergeRequest ||
          current.workflowDigest !== initial?.workflowDigest || current.sourceDigest !== initial?.sourceDigest ||
          current.bindingDigest !== initial?.bindingDigest || initial?.instanceId && current.instanceId !== initial.instanceId) {
          publish({ source: first, value: { error: "changed" } }); return;
        }
        publish({ source: first, value: { data } });
        if (["PENDING", "RUNNING"].includes(current.workflowState ?? "")) timer = setTimeout(follow, 5000);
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
    name(""); associate(undefined); fail(undefined);
    retry.current = undefined;
    open(to);
    refresh(v => v + 1);
  }
  async function change(cmd: TaskCommand) {
    if (write.current || salesClosed || !page) return;
    const controller = new AbortController();
    write.current = controller;
    const body = JSON.stringify(cmd);
    if (retry.current?.body !== body) retry.current = { body, key: requestToken("console-") };
    setBusy(true); fail(undefined);
    const deadline = setTimeout(() => controller.abort(), 30000);
    try {
      const next = await api.change(controller.signal, cmd, retry.current.key);
      if (write.current !== controller || controller.signal.aborted) return;
      retry.current = undefined;
      if (creating) { search.onChange(""); reset(); }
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
    repo: { label: t("repo"), shape: "text" },
    mr: { label: t("mr"), shape: "text" },
    status: { label: t("state"), shape: "status", compact: "status" },
    updated: { label: t("updated"), shape: "date" }
  });
  const warning = error && <Alert status="warning"><span role="alert">{t(error)}</span></Alert>;
  const action = task && task.version < 5 ? task.version < 3 ? "start" : "submit" : undefined;
  const valid = title.trim() && [...title.trim()].length <= 120;
  return <section data-development-tasks={project.id} className={styles.page} aria-label={t("title")}>
    <PageHeader title={creating ? t("new") : task?.title ?? t("title")} context={project.name} focus
      scrollKey={selection ?? "task-management"}
      back={{ label: selection ? t("back") : props.backLabel, disabled: busy, onClick: () => selection ? navigate() : props.onBack() }}
      search={!selection && page ? search : undefined}
      refresh={!creating || error ? { action: "refresh-tasks", label: t("refresh"), disabled: busy, refreshing: !result,
        onClick: () => { fail(undefined); refresh(v => v + 1); } } : undefined}
      actions={!salesClosed && page && (!selection ?
        <CreateButton ref={anchor === "new" ? origin : undefined} data-action="create-task" label={t("new")} onClick={() => navigate("new")} /> :
        creating ? <Button type="submit" form="new-development-task" disabled={!valid || busy} loading={busy}>{t("save")}</Button> :
        task && action && <Button data-action={action === "start" ? "start-development" : "submit-mr"} disabled={busy} loading={busy}
          onClick={() => void change(action === "start" ? { action: "START", id: task.id, expectedVersion: 1 } :
            { action: "SUBMIT", id: task.id, expectedVersion: 3 })}>
          {action === "start" ? <GitBranch aria-hidden /> : <GitPullRequest aria-hidden />}
          {t(task.version % 2 ? action : "retry")}</Button>)} />
    {salesClosed && <Alert status="warning">{t("closed")}</Alert>}
    {!selection ? <DirectoryTable aria-label={t("title")} columns={columns}
      page={paginate(page?.items.filter(row => matches(row.title, row.id, row.sourceBranch, row.requirementId ?? "",
        row.mergeRequest ? "!" + row.mergeRequest : "")) ?? [])}
      loading={!result} error={warning}
      empty={search.value.trim() ? empty : { title: t("empty"), icon: <ListChecks aria-hidden />, description: t("hint") }}>
      {row => <Table.Row key={row.id} data-development-task={row.id} className={styles.row}
        detailLabel={c("rowDetails", { name: row.title })}
        onClick={event => { if (!(event.target as HTMLElement).closest("button")) navigate(row.id); }}>
        <td {...columns.cell("name")}><Table.PrimaryAction ref={anchor === row.id ? origin : undefined}
          onClick={() => navigate(row.id)}>{row.title}</Table.PrimaryAction></td>
        <td {...columns.cell("requirement")}>{row.requirementId ?? "—"}</td>
        <td {...columns.cell("repo")}><bdi>{row.repositoryPath}</bdi></td>
        <td {...columns.cell("mr")}>{row.mergeRequest ? "!" + row.mergeRequest : "—"}</td>
        <td {...columns.cell("status")}><Badge status={tone(row.state)}>{t(row.state)}</Badge></td>
        <td {...columns.cell("updated")}><UtcTimestamp value={row.updatedAt} precision="minute" /></td>
      </Table.Row>}
    </DirectoryTable> : <>
      {warning}
      {!result && <Spinner />}
      {creating && page && !salesClosed && <form id="new-development-task" className={styles.fields}
        onSubmit={e => { e.preventDefault(); if (valid) void change({ action: "CREATE", title: title.trim(),
          ...(link && { requirementId: link.id, requirementVersion: link.version }) }); }}>
        <FormField label={t("task")}><Input required name="task-title" autoComplete="off" value={title} maxLength={120}
          disabled={busy} placeholder={t("placeholder")} onChange={e => name(e.currentTarget.value)} /></FormField>
        <RequirementChoice {...props} busy={busy} value={link} pick={associate} />
        <Context page={page} />
      </form>}
      {task && page && <TaskDetails key={task.id} page={page} task={task} />}
    </>}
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
    <Workflow aria-hidden /><span title={t("flow")}>{page.workflowName}</span><span>{page.ownerId}</span>
  </div>;
}

function TaskDetails({ task, page }: { task: Task; page: TaskPage }) {
  const t = useTranslations("DevelopmentTasks");
  return <div data-task-detail={task.id} className={styles.detail}>
    <div className={styles.inline}><Badge status={tone(task.state)}>{t(task.state)}</Badge>
      <Table.Identifier value={task.id} />
      {task.requirementId && <span>{t("requirement")} · {task.requirementId} v{task.requirementVersion}</span>}
      <UtcTimestamp value={task.updatedAt} precision="minute" /></div>
    <Context page={page} />
    {task.version > 1 && <div className={styles.block}>
      <h3>{t("branch")}</h3>
      <div className={styles.inline}><code dir="ltr">{task.sourceBranch}</code><ArrowRight aria-hidden />
        <bdi>{task.targetBranch}</bdi></div>
      {task.mergeRequest && task.headCommit && <div className={styles.inline}>
        <GitPullRequest aria-hidden />{t("mr")} !{task.mergeRequest}
        <span>{t("commit")}</span><Table.Identifier value={task.headCommit} /></div>}
      {task.version < 5 && <small>{t(task.version === 3 ? "development" : "pending")}</small>}
    </div>}
    {task.workflowState && <div className={styles.block} data-task-workflow={task.workflowState}>
      <div className={styles.inline}><h3>{t("flow")}</h3><Badge status={tone(task.workflowState)}>{t(task.workflowState)}</Badge>
        {task.instanceId && <Table.Identifier value={task.instanceId} />}</div>
      <span role="status">{t(task.workflowState === "PENDING" ? "waiting" : task.workflowState === "RUNNING" ? "running" :
        task.workflowState === "SUCCEEDED" ? "success" : "error")}</span>
      {task.runs && <ol aria-label={t("run")}>{task.runs.map(run => <li key={run.nodeId} data-task-node={run.nodeId}>
        <strong>{run.nodeId}</strong><bdi>{run.pipelineId}</bdi>
        <Badge status={tone(run.state)}>{t(run.state)}</Badge>
        {run.runId && <Table.Identifier value={run.runId} />}
      </li>)}</ol>}
    </div>}
  </div>;
}
