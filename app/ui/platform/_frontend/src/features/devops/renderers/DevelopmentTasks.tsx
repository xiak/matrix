"use client";

import { useEffect, useEffectEvent, useMemo, useRef, useState } from "react";
import { useTranslations } from "next-intl";
import { ArrowRight, GitBranch, GitPullRequest, ListChecks, RefreshCw, RotateCcw, SquareTerminal, Workflow } from "lucide-react";
import { Alert, Badge, Button, Checkbox, CreateButton, Dialog, FormField, Input, PageHeader, Select, Spinner, Table, TextArea, UserReference, useCursorPagination } from "@ui/xiak";
import { HttpProblem, requestToken } from "@/infrastructure/http/jsonRequest";
import type { TaskFromWorkflow } from "../repositories/workflowModels";
import type { TaskMR, TaskOrigin } from "./changeNavigation";
import type { taskPage } from "./devOpsMenu";
import { deliveryClient, exactMR, type DeliveryRoutes, type TimingReference } from "../repositories/delivery";
import type { ResourceChoice, WorkTarget } from "../repositories/provisioning";
import { severities, type Severity, developmentTasks, participantIds, plannedIteration, validTestNote, type TestCommand, type PlanCommand, type Task, type TaskCommand, type TaskPage, type TaskReplay, type WorkflowVerdict } from "../repositories/developmentTasks";
import { requirementsClient, type RequirementSummary } from "../repositories/requirements";
import { gitLabMR, gitLabURL } from "../repositories/repositoryBindings";
import { GitLabLink } from "./GitLabLink";
import { TaskWorkflow, type Playback } from "./TaskWorkflow";
import { extendsTrace } from "../domain/workflowExecution";
import { TaskRequirement } from "./RequirementDetails";
import { CheckIssueNotice, Outcome, RunArchive, runMarkers } from "./DeliveryWorkbench";
import { ChangeTimingDialog } from "./ChangeTiming";
import { DirectoryTable, UtcTimestamp, useDirectorySearch } from "./DirectoryTable";
import { useProjectRead } from "./useProjectRead";
import styles from "./DevelopmentTasks.module.css";

export type DeskTask = { row: Task; instance?: string; node?: string };

type Props = {
  fromInbox?: WorkTarget;
  fromDesk?: DeskTask;
  view?: ReturnType<typeof taskPage>;
  resumeTask?: string;
  resumeMR?: TaskMR;
  onMR?(taskId: string, mr: TaskMR): void;
  fromWorkflow?: TaskFromWorkflow;
  fromRun?: TaskOrigin & { runId: string; pipelineId: string };
  clearResume?(): void;
  onRun?(pipelineId: string, runId: string, taskId: string): void;
  testing?: boolean;
  requirement?: RequirementSummary;
  routes: DeliveryRoutes; tenant: string; credential: string; project: ResourceChoice; subjectId?: string;
  salesClosed: boolean; backLabel: string; onBack(): void; onExpired(): void;
};
type Failure = "denied" | "changed" | "unavailable" | "unchanged";
function followTask(task: Task) {
  return !task.merge && (["PENDING", "RUNNING", "SUCCEEDED"].includes(task.workflowState ?? "") ||
    task.runs?.some(run => run.replays?.some(replay => !replay.completedAt)));
}
function tone(state: string) {
  if (state === "SUCCEEDED" || state === "MERGED") return "success";
  if (["FAILED", "BLOCKED"].includes(state)) return "danger";
  if (["CANCELLED", "MR_PENDING", "BRANCH_PENDING"].includes(state)) return "warning";
  if (["RUNNING", "DEVELOPING", "IN_REVIEW"].includes(state)) return "info";
  return "neutral";
}

const mrAddress = (value: string) => /^(?:[a-z][\w+.-]*:)?\/\//i.test(value.trim()) || value.includes("/-/merge_requests/");

export default function DevelopmentTasks(props: Props) {
  const { project, tenant, subjectId, credential, routes, onExpired, salesClosed } = props;
  const t = useTranslations("DevelopmentTasks");
  const changes = useTranslations("ProjectChanges");
  const c = useTranslations("Collection");
  const qa = useTranslations("TaskTesting");
  const { testing = false } = props;
  const desk = useTranslations("ProjectWorkspace");
  const { view } = props;
  const progress = view === "project-progress";
  const instances = view === "workflow-runs";
  const iterations = view === "iterations";
  const overview = iterations || progress || instances;
  const [condition, filterCheck] = useState<CheckFilter>("all");
  const locate = useRef<{ row?: Task; node?: string; instance?: string } | undefined>(props.fromDesk?.node ? props.fromDesk :
    props.fromInbox?.nodeId ? { node: props.fromInbox.nodeId, instance: props.fromInbox.instanceId } : undefined);
  const pageTitle = view && view !== "task-management" && view !== "test-management" ? desk(`pages.${view}`) : testing ? qa("title") : t("title");
  const [queue, filterQueue] = useState(view === "defects" ? "openOnly" : "");
  const [owner, selectOwner] = useState("");
  const api = useMemo(() => developmentTasks(tenant, project.id, subjectId, credential, routes),
    [tenant, project.id, subjectId, credential, routes]);
  const [selection, open] = useState(props.resumeTask);
  const [receipt, received] = useState<{ api: typeof api; instance: string; source: string; id: string }>();
  const [cursor, play] = useState<Playback | undefined>(() => {
    if (props.fromInbox?.nodeId && props.fromInbox.instanceId) return { instance: props.fromInbox.instanceId, node: props.fromInbox.nodeId };
    if (props.fromWorkflow) return { instance: props.fromWorkflow.row.instanceId, node: props.fromWorkflow.node };
    if (props.fromRun) return { instance: props.fromRun.instanceId, node: props.fromRun.nodeId };
    if (props.fromDesk?.node && props.fromDesk.instance) return { instance: props.fromDesk.instance, node: props.fromDesk.node };
  });
  const [revision, refresh] = useState(0);
  const [reading, show] = useState<{ kind: "requirement"; taskId: string } | { kind: "log"; pipelineId: string; runId: string }>();
  const returnTarget = useRef<string>(props.resumeMR ? '[data-action="task-mr-checks"]' : undefined);
  const workspace = useRef<HTMLElement>(null);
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
  const restoreFiltered = useRef(false);
  const write = useRef<AbortController>(undefined);
  const retry = useRef<{ body: string; key: string }>(undefined);
  const creating = selection === "new";
  const scheduling = selection === "plan";
  const id = creating || scheduling ? undefined : selection;
  const from = props.requirement;
  const { fromRun, fromWorkflow, fromDesk, fromInbox, resumeMR } = props;
  const inspecting = !!fromRun || !!fromWorkflow;
  const returnToSource = !!fromDesk && id === fromDesk.row.id || !!fromInbox && id === fromInbox.id;
  const submitted = notice === "tested";
  const load = useMemo(() => async (signal: AbortSignal) => {
    const data = await api.read(signal, id, testing);
    const row = data.items[0];
    // Keep the original assignment and frozen source when opening a card.
    // A fresh task may have advanced. Never reuse an earlier MR or instance.
    if (id && resumeMR && (row?.id !== id || row.bindingId !== resumeMR.binding ||
        row.bindingDigest !== resumeMR.digest || row.mergeRequest !== resumeMR.number ||
        !gitLabURL(data.gitLab, row.bindingId, { kind: "mr", iid: resumeMR.number }))) {
      throw new HttpProblem(409, "TASK_CONTEXT_CHANGED");
    }
    if (fromInbox && id === fromInbox.id) {
      const source = fromInbox;
      const round = source.testVersion ?? (source.state === "AVAILABLE" ? 0 : undefined);
      if (!row || row.id !== id || (testing ? row.testReviewerId : row.ownerId) !== data.ownerId ||
          source.mergeRequest && source.mergeRequest !== row.mergeRequest || source.instanceId && source.instanceId !== row.instanceId ||
          source.nodeId && !row.runs?.some(run => run.nodeId === source.nodeId && ["FAILED", "CANCELLED", "BLOCKED"].includes(run.state)) ||
          !submitted && round !== undefined &&
            (row.tests?.events.length !== round || row.testStatus !== (testing ? "PENDING" : source.state))) {
        throw new HttpProblem(409, "TASK_CONTEXT_CHANGED");
      }
    }
    if (fromDesk && id === fromDesk.row.id) {
      const source = fromDesk.row;
      if (!row || row.ownerId !== source.ownerId || row.assignedBy !== source.assignedBy ||
        row.bindingId !== source.bindingId || row.bindingDigest !== source.bindingDigest || row.sourceDigest !== source.sourceDigest ||
        row.workflowId !== source.workflowId || row.workflowDigest !== source.workflowDigest || row.version < source.version ||
        row.requirementId !== source.requirementId || row.requirementVersion !== source.requirementVersion ||
        source.baseCommit && source.baseCommit !== row.baseCommit || source.headCommit && source.headCommit !== row.headCommit ||
        source.mergeRequest && row.mergeRequest !== source.mergeRequest || fromDesk.instance && row.instanceId !== fromDesk.instance ||
        fromDesk.node && !row.runs?.some(r => r.nodeId === fromDesk.node && ["BLOCKED", "FAILED", "CANCELLED"].includes(r.state))) {
        throw new HttpProblem(409, "TASK_CONTEXT_CHANGED");
      }
    }
    if (fromWorkflow) {
      const { row: source, task, trace, node } = fromWorkflow;
      if (!row || row.id !== task.id || row.title !== task.title || row.instanceId !== task.instanceId ||
          row.instanceId !== source.instanceId || row.bindingId !== source.repositoryBindingId ||
          row.bindingDigest !== source.repositoryBindingDigest || row.mergeRequest !== source.mergeRequest ||
          row.headCommit !== source.headCommit || row.baseCommit !== source.trustedBaseCommit ||
          row.requirementId !== task.requirement?.id || row.requirementVersion !== task.requirement?.version ||
          row.requirementTitle !== task.requirement?.title || !trace.graph.nodes.some(n => n.id === node) ||
          !extendsTrace(trace, row.workflowTrace)) {
        throw new HttpProblem(409, "TASK_CONTEXT_CHANGED");
      }
    }
    if (fromRun && (row?.id !== fromRun.id || !row.workflowTrace || row.instanceId !== fromRun.instanceId ||
        !row.runs?.some(run => run.nodeId === fromRun.nodeId && run.pipelineId === fromRun.pipelineId &&
          run.runId === fromRun.runId && run.check?.inputDigest === fromRun.inputDigest))) {
      throw new HttpProblem(409, "TASK_INVOCATION_CHANGED");
    }
    if (id && from && (!row || row.requirementId !== from.id || !sameContent(from, row.requirementVersion))) {
      throw new HttpProblem(409, "TASK_REQUIREMENT_CHANGED");
    }
    return data;
  }, [api, id, testing, from, fromRun, fromWorkflow, fromDesk, fromInbox, resumeMR, submitted]);
  const first = useProjectRead(load, onExpired, undefined, 0, revision);
  const [update, publish] = useState<{ source: typeof first; value: NonNullable<typeof first> }>();
  const result = first && update?.source === first ? update.value : first;
  const expire = useEffectEvent(onExpired);
  const observed = useEffectEvent(() => result?.data?.items[0]?.workflowTrace);
  useEffect(() => {
    const initial = first?.data?.items[0];
    if (reading || problem === "denied" || problem === "changed" || !id || !initial || !followTask(initial)) return;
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
          current.bindingDigest !== initial?.bindingDigest || !extendsTrace(observed(), current.workflowTrace)) {
          publish({ source: first, value: { error: "changed" } }); return;
        }
        publish({ source: first, value: { data } });
        if (followTask(current)) {
          timer = setTimeout(follow, current.workflowState === "PENDING" || current.workflowState === "RUNNING" ? 5000 : 15000);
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
  }, [first, id, load, problem, reading]);
  const { paginate, reset } = useCursorPagination({ index: 0, first() {} });
  const { search: query, matches, empty } = useDirectorySearch("task-search", t("search"), reset,
    resumeMR?.filter ? "!" + resumeMR.number : "");
  // Keep a pasted link bound to the authorized repository revision, even when the list refreshes.
  const [mrLink, bind] = useState<TaskMR | null | undefined>(resumeMR?.filter === "link" ? resumeMR : undefined);
  const error = problem ?? result?.error;
  const page = error === "denied" || error === "changed" ? undefined : result?.data;
  const site = page?.gitLab;
  const search = { ...query, onChange(value: string) {
    // Allow ordinary branch fragments, but never search task text for a pasted address.
    if (mrAddress(value)) {
      const mr = gitLabMR(value);
      if (site && mr && gitLabURL(site, site.repositoryBindingId, { kind: "mr", iid: mr.iid }) === mr.href) {
        bind({ binding: site.repositoryBindingId, digest: site.bindingDigest, number: mr.iid, filter: "link" });
        query.onChange("!" + mr.iid);
      } else {
        bind(null);
        query.onChange("");
      }
      return;
    }
    bind(undefined);
    query.onChange(value);
  } };
  const number = exactMR(search.value);
  const invalidLink = mrLink !== undefined && (!mrLink || site?.repositoryBindingId !== mrLink.binding ||
    site.bindingDigest !== mrLink.digest || !gitLabURL(site, mrLink.binding, { kind: "mr", iid: mrLink.number }));
  const names = useMemo(() => participantNames(t, page, page?.ownerId), [t, page]);
  const canDevelop = !inspecting && !salesClosed && page?.canDevelop;
  const task = id && page ? page.items[0] : undefined;
  useEffect(() => () => { write.current?.abort(); write.current = undefined; }, [api]);
  useEffect(() => {
    if (reading || !result) return;
    if (locate.current && selection) {
      const { row, node, instance } = locate.current;
      locate.current = undefined;
      const current = result.data?.items[0];
      if (current?.id === selection && current.instanceId === instance &&
        (!row || current.id === row.id && current.headCommit === row.headCommit && current.workflowDigest === row.workflowDigest &&
        current.bindingDigest === row.bindingDigest && current.mergeRequest === row.mergeRequest) &&
        current.runs?.some(r => r.nodeId === node && ["BLOCKED", "FAILED", "CANCELLED"].includes(r.state))) {
        const target = Array.from(workspace.current?.querySelectorAll<HTMLElement>("[data-task-node]") ?? [])
          .find(el => el.dataset.taskNode === node);
        target?.focus();
      }
    } else if (returnTarget.current) {
      workspace.current?.querySelector<HTMLButtonElement>(returnTarget.current)?.focus();
      returnTarget.current = undefined;
    } else if (!selection && result.data && anchor) origin.current?.focus({ preventScroll: true });
  }, [selection, result, anchor, reading]);

  function backFromRead() {
    if (reading?.kind === "requirement") returnTarget.current = '[data-task-requirement-link="' + reading.taskId + '"]';
    if (reading?.kind === "log") returnTarget.current = '[data-log-target="' + reading.runId + '"]';
    show(undefined); refresh(v => v + 1);
  }
  function denied() {
    show(undefined); fail("denied");
  }
  function requirementLink(row: Task) {
    return <RequirementLink task={row} busy={busy} view={() => show({ kind: "requirement", taskId: row.id })} />;
  }

  function navigate(to?: string) {
    if (write.current) return;
    play(undefined);
    received(undefined);
    if (!to) locate.current = undefined;
    if (selection && !to) {
      remember(selection);
      restoreFiltered.current = overview && condition !== "all";
    }
    name(""); associate(undefined); assign(""); announce(undefined); fail(undefined);
    retry.current = undefined;
    if (props.resumeTask) props.clearResume?.();
    open(to);
    refresh(v => v + 1);
  }
  async function change(cmd: TaskCommand | PlanCommand | TestCommand) {
    if (write.current || inspecting || salesClosed || !page) return;
    if ("mergeCommit" in cmd ? (cmd.action === "REQUEST" ? !page.canRequestTest : !testing) : !canDevelop) return;
    if ((cmd.action === "CREATE_ITERATION" || cmd.action === "SCHEDULE") && !page.canPlan) return;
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
    requirement: { label: t("requirementIteration"), shape: "identity" },
    assignee: { label: t("owner"), shape: "text" },
    mr: { label: t("mr"), shape: "text", compact: "summary" },
    status: { label: t("state"), shape: "status", compact: "status" },
    updated: { label: t("updated"), shape: "date" }
  });
  const warning = error && <Alert status="warning"><span role="alert">{testing && error === "denied" ? qa("denied") : t(error)}</span></Alert>;
  const action = task && task.defect?.status !== "STALE" && task.ownerId === page?.ownerId && task.version < 5 ? task.version < 3 ? "start" : "submit" : undefined;
  const scheduled = page?.plan.requirements.find(r => r.requirementId === link?.id);
  const stale = !!scheduled && !sameContent(link, scheduled.requirementVersion);
  const placement = stale ? undefined : page?.plan.iterations.find(i => i.id === scheduled?.iterationId);
  const valid = !stale && (!assignee || page?.assigneeIds.includes(assignee)) && title.trim() && [...title.trim()].length <= 120;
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
  // Overview counts cover the authorized selection before pagination. A search
  // or a page turn must not refetch it. Ordinary task lists read one page only.
  const listing = !reading && !selection && !testing;
  const scope = listing && overview ? openRequests(rows) : "";
  const summary = useWorkflowStates(api, page, scope, onExpired);
  const checking = !!scope && !summary;
  const current = filtered.filter(row => matchesOwner(row) && (!filter || page && filter === (plannedIteration(page, row)?.id ?? "backlog")) &&
    !invalidLink && (number !== undefined ? row.mergeRequest === number :
      matches(row.title, row.id, row.defect?.id ?? "", row.ownerId, names.get(row.ownerId)?.label ?? "", row.sourceBranch, row.requirementId ?? "", row.requirementTitle ?? "", row.workflowId, summary?.data?.get(row.id)?.instanceId ?? "",
        row.mergeRequest ? "!" + row.mergeRequest : "")));
  const selected = overview && condition !== "all" ? current.filter(row =>
    !checking && category(row, summary?.data) === condition) : current;
  const visible = paginate(selected);
  const slice = listing && !overview && !byDefect ? openRequests(visible.rows) : "";
  const limited = useWorkflowStates(api, page, slice, onExpired);
  const states = overview ? summary?.data : limited?.data;
  useEffect(() => {
    if (selection || reading || !result || checking || !restoreFiltered.current) return;
    restoreFiltered.current = false;
    const active = document.activeElement;
    if (active === document.body || active?.matches("h1,h2")) {
      const fallback = workspace.current?.querySelector<HTMLButtonElement>('[data-flow-filter][aria-pressed="true"]');
      (origin.current ?? fallback)?.focus({ preventScroll: true });
    }
  }, [result, checking, selection, reading]);
  const count = (state: Task["testStatus"]) => rows.filter(row => row.testStatus === state).length;
  const showLog: NonNullable<Props["onRun"]> = (pipelineId, runId, taskId) => {
    // A rerun must match its source as well as the requested run. Keep
    // that context in TaskLog instead of opening the general log search.
    const original = task?.runs?.some(r => r.runId === runId && r.pipelineId === pipelineId);
    if (original && !cursor && props.onRun && (!overview || condition === "all")) props.onRun(pipelineId, runId, taskId);
    else show({ kind: "log", pipelineId, runId });
  };
  const listBack = inspecting || returnToSource ? props.backLabel : testing ? qa("back") : overview ? t("returnView", { page: pageTitle }) : t("back");
  const linkedTask = reading?.kind === "requirement" && page?.items.find(row => row.id === reading.taskId);
  if (linkedTask && linkedTask.requirementId && linkedTask.requirementTitle && linkedTask.requirementVersion && linkedTask.latestRequirementVersion) {
    return <TaskRequirement tenant={tenant} project={project.id} credential={credential} routes={routes}
      link={{ id: linkedTask.requirementId, title: linkedTask.requirementTitle, version: linkedTask.requirementVersion,
        latest: linkedTask.latestRequirementVersion }} onExpired={onExpired} onDenied={denied}
      backLabel={task ? t("returnTask") : listBack} onBack={backFromRead} />;
  }
  if (task && reading?.kind === "log") {
    return <TaskLog task={task} runId={reading.runId} pipelineId={reading.pipelineId}
      credential={credential} routes={routes} onExpired={onExpired} onDenied={denied} onBack={backFromRead} />;
  }
  return <section ref={workspace} data-development-tasks={project.id} data-testing={testing || undefined} className={styles.page} aria-label={pageTitle}
    onPasteCapture={event => {
      if (event.target !== search.focusRef.current) return;
      const value = event.clipboardData.getData("text/plain");
      if (mrAddress(value)) {
        event.preventDefault();
        search.onChange(value);
      }
    }}>
    <PageHeader title={creating ? t("new") : scheduling ? t("plan") : task?.title ?? pageTitle} context={error === "denied" ? project.name : props.requirement?.title ?? project.name} focus
      scrollKey={selection ?? (testing ? "test-management" : "task-management")}
      back={{ label: selection ? listBack : props.backLabel, disabled: busy, onClick: () => selection && !inspecting && !returnToSource ? navigate() : props.onBack() }}
      search={!selection && page ? { ...search, invalid: invalidLink || number === null, placeholder: t("searchHint") } : undefined}
      refresh={!creating || error ? { action: "refresh-tasks", label: t("refresh"), disabled: busy, refreshing: !result,
        onClick: () => { fail(undefined); refresh(v => v + 1); } } : undefined}
      actions={canDevelop && page && (!selection ?
        <>
          {!instances && page.canPlan && <Button ref={anchor === "plan" ? origin : undefined} data-action="plan-iteration" variant="secondary" onClick={() => navigate("plan")}>{t(iterations ? "editSchedule" : "plan")}</Button>}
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
    {page && !selection && iterations && <IterationSchedule page={page} rows={rows} filter={filter} states={states}
      select={value => { filterBy(value); reset(); }} />}
    {page && !selection && !testing && !iterations && (progress || page.plan.iterations.length > 0) && <div className={styles.inline}>
      {progress && <div className={styles.filter}><PeopleSelect name="owner-filter" value={owner} names={names} ids={assigned} all={desk("allOwners")}
        select={value => { selectOwner(value); reset(); }} /></div>}
      {page.plan.iterations.length > 0 && <div className={styles.filter}>
        <Select name="iteration-filter" aria-label={t("iteration")} value={filter}
          options={[{ value: "", label: t("anyIteration") }, { value: "backlog", label: t("backlog") },
            ...page.plan.iterations.map(i => ({ value: i.id, label: i.title, description: i.startDate + " – " + i.endDate }))]}
          onValueChange={v => { filterBy(v); reset(); }} />
      </div>}
      {progress && <><span data-progress-counts="">{desk("progress", { total: current.length, merged: current.filter(row => row.merge).length,
        tested: current.filter(row => row.testStatus === "PASSED").length, returned: current.filter(row => row.testStatus === "RETURNED").length })}</span>
        <span>{desk("visible")}</span></>}
    </div>}
    {overview && page && !selection && (scope || condition !== "all") && <WorkflowFilters rows={current} checking={checking}
      states={states} condition={condition} select={value => { filterCheck(value); reset(); }} />}
    {overview && summary?.error && <Alert status="warning"><span role="alert">{t("checksUnavailable")}</span></Alert>}
    {!selection ? <DirectoryTable className={styles.table} aria-label={pageTitle} columns={columns}
      page={visible}
      loading={!result || checking && condition !== "all"} error={warning}
      empty={invalidLink || search.value.trim() || queue || filter || owner || overview && condition !== "all" ? { ...empty,
        title: invalidLink ? t("invalidMRLink") : number === null ? changes("invalidNumber") : empty.title,
        action: <Button size="small" variant="secondary" onClick={() => {
          search.onChange(""); filterQueue(""); selectOwner(""); filterBy(""); filterCheck("all"); reset();
        }}>{c("resetQuery")}</Button> } : { title: instances ? desk("noRuns") : testing ? qa("empty") : t("empty"), icon: <ListChecks aria-hidden />,
        description: testing ? qa("hint") : t(canDevelop ? "hint" : "readHint") }}>
      {row => <Table.Row key={row.id} data-development-task={row.id} className={styles.row}
        detailLabel={c("rowDetails", { name: row.title })}
        onClick={event => { if (!(event.target as HTMLElement).closest("a, button, details")) navigate(row.id); }}>
        <td {...columns.cell("name")}><Table.PrimaryAction ref={anchor === row.id ? origin : undefined}
          onClick={() => navigate(row.id)}>{row.title}</Table.PrimaryAction>
          {instances && <InstanceNumber value={states?.get(row.id)?.instanceId} />}</td>
        <td {...columns.cell("requirement")}>
          {row.requirementId ? requirementLink(row) : "—"}
          <span className={styles.iteration}>{page && plannedIteration(page, row)?.title || t("backlog")}</span>
        </td>
        <td {...columns.cell("assignee")}><Participant id={row.ownerId} names={names} label={t("owner")} /></td>
        <td {...columns.cell("mr")}>{row.mergeRequest ? <span className={styles.verdict}>
          <GitLabLink site={page?.gitLab} binding={row.bindingId} target={{ kind: "mr", iid: row.mergeRequest }}>!{row.mergeRequest}</GitLabLink>
          <Verdict value={states?.get(row.id)} unknown={!!summary && !row.merge && !states?.has(row.id)}
            inspect={(node, instance) => { locate.current = { row, node, instance }; navigate(row.id); }} />
        </span> : <Table.Compact fallback="—">{page && plannedIteration(page, row)?.title || t("backlog")}</Table.Compact>}</td>
        <td {...columns.cell("status")}>{row.defect && (byDefect || row.testStatus === "DEFECT" || row.repair && row.testStatus !== "STALE") ?
          <DefectBadge defect={row.defect} /> : row.testStatus && row.testStatus !== "AVAILABLE" ?
          <TestBadge status={row.testStatus} /> :
          <Badge status={tone(row.merge ? "MERGED" : row.state)}>{t(row.merge ? "MERGED" : row.state)}</Badge>}</td>
        <td {...columns.cell("updated")}><UtcTimestamp value={row.testUpdatedAt ?? row.merge?.mergedAt ?? row.updatedAt} precision="minute" /></td>
      </Table.Row>}
    </DirectoryTable> : <>
      {warning}
      {!result && <Spinner />}
      {page && !salesClosed && (scheduling && (!canDevelop || !page.canPlan) || creating && !canDevelop) &&
        <Alert status="warning">{t("noWrite")}</Alert>}
      {scheduling && page?.canPlan && canDevelop && <div className={styles.fields}>
        {!props.requirement && <RequirementChoice {...props} busy={busy} value={link} pick={associate} />}
        <PlanEditor key={JSON.stringify([link?.id, page.plan.version])} page={page} link={link} busy={busy} change={change} />
      </div>}
      {creating && page && canDevelop && <form id="new-development-task" className={styles.fields}
        onSubmit={e => { e.preventDefault(); if (valid) void change({ action: "CREATE", title: title.trim(),
          ...(assignee && assignee !== page.ownerId && { assigneeId: assignee }),
          ...(link && { requirementId: link.id, requirementVersion: link.version, expectedPlanVersion: page.plan.version }) }); }}>
        <FormField label={t("task")}><Input required name="task-title" autoComplete="off" value={title} maxLength={120}
          disabled={busy} placeholder={t("placeholder")} onChange={e => name(e.currentTarget.value)} /></FormField>
        {!props.requirement && <RequirementChoice {...props} busy={busy} value={link} pick={associate} />}
        {link && <span role="status">{stale ? t("stale") : placement?.title ?? t("backlog")}</span>}
        <FormField label={t("owner")}><PeopleSelect name="task-owner" value={assignee || page.ownerId}
          disabled={busy || page.assigneeIds.length === 1} ids={page.assigneeIds} names={names} select={assign} /></FormField>
        <Context page={page} />
      </form>}
      {task && page && <TaskDetails key={task.id} playback={{ cursor, play }} page={page} task={task} linked={requirementLink(task)}
        review={task.mergeRequest && gitLabURL(page.gitLab, task.bindingId, { kind: "mr", iid: task.mergeRequest }) && <>
          {props.onMR && <Button size="small" variant="ghost" data-action="task-mr-checks" disabled={busy}
            onClick={() => props.onMR?.(task.id, { binding: task.bindingId, digest: task.bindingDigest, number: task.mergeRequest!,
              filter: number === task.mergeRequest ? mrLink ? "link" : "number" : undefined })}>
            <ListChecks aria-hidden />{t("mrChecks")}</Button>}
          {!page.testing && !task.merge && <TaskMRStatus api={api} task={task} viewer={page.ownerId} onExpired={onExpired} invalidate={fail} />}
        </>}
        rerun={!salesClosed && !testing && !inspecting && !busy && task.instanceId && !task.merge ? {
          api, onExpired, invalidate: fail,
          receipt: receipt?.api === api && receipt.instance === task.instanceId ? receipt : undefined,
          accepted(source, id) {
            received({ api, source, id, instance: task.instanceId! });
            returnTarget.current = '[data-replay-receipt="' + id + '"]';
            refresh(v => v + 1);
          }
        } : undefined}
        onRun={busy ? undefined : showLog}
        inspect={{ routes, credential, onExpired, invalidate: error => fail(error === "denied" ? "denied" : "changed") }}>
        {task.defect && <DefectDetails task={task} page={page} busy={busy} closed={!canDevelop} change={change} visit={inspecting ? undefined : navigate} />}
        {task.tests && <TestReview key={task.tests.events.length} page={page}
          task={task} busy={busy} closed={salesClosed || inspecting} change={change} />}
      </TaskDetails>}
    </>}
  </section>;
}

function IterationSchedule({ page, rows, filter, select, states }: {
  page: TaskPage; rows: Task[]; states?: Verdicts; filter: string; select(value: string): void;
}) {
  const t = useTranslations("DevelopmentTasks");
  const d = useTranslations("ProjectWorkspace");
  const periods = [...page.plan.iterations].sort((a, b) => a.startDate.localeCompare(b.startDate) || a.id.localeCompare(b.id));
  const start = periods[0] ? Date.parse(periods[0].startDate) : 0;
  const day = 86400000;
  const duration = Math.max(...periods.map(p => Date.parse(p.endDate))) + day - start;
  const offset = (date: string) => (Date.parse(date) - start) * 1000 / duration;
  const counts = new Map<string, number>();
  const interruptions = new Map<string, number>();
  for (const row of rows) {
    const id = plannedIteration(page, row)?.id ?? "backlog";
    counts.set(id, (counts.get(id) ?? 0) + 1);
    if (states?.get(row.id)?.attention) interruptions.set(id, (interruptions.get(id) ?? 0) + 1);
  }
  function issues(id: string) {
    const count = interruptions.get(id);
    return count && <span className={styles.interrupted} data-period-issues={id}>{t("periodIssues", { count })}</span>;
  }
  return <section className={styles.schedule} aria-label={d("pages.iterations")}>
    <div className={styles.inline}>
      <Button size="small" variant="ghost" aria-pressed={!filter} onClick={() => select("")}>{t("anyIteration")}</Button>
      <Button size="small" variant="ghost" aria-pressed={filter === "backlog"} onClick={() => select("backlog")}>
        {t("backlog")} · {counts.get("backlog") ?? 0} {issues("backlog")}</Button>
      {d("visible")}
    </div>
    {!periods.length && <span>{d("noIterations")}</span>}
    {periods.map(p => <button key={p.id} type="button" aria-pressed={filter === p.id} data-period={p.id}
      onClick={() => select(p.id === filter ? "" : p.id)}>
      <strong>{p.title} {issues(p.id)}</strong><span>{p.startDate} – {p.endDate}</span>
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

function useWorkflowStates(api: ReturnType<typeof developmentTasks>, page: TaskPage | undefined, checks: string, onExpired: () => void) {
  const readStates = useMemo(() => page && checks
    ? (signal: AbortSignal) => api.workflowStates(signal, page, checks.split(",")) : undefined, [api, page, checks]);
  return useProjectRead(readStates, onExpired, undefined, 180);
}

type Verdicts = ReadonlyMap<string, WorkflowVerdict>;
const conditions = ["all", "attention", "waiting", "passed", "unknown"] as const;
type CheckFilter = typeof conditions[number];

function openRequests(rows: readonly Task[]) {
  return rows.filter(row => row.state === "IN_REVIEW" && !row.merge).map(row => row.id).join(",");
}

function category(row: Task, states?: Verdicts) {
  if (row.state !== "IN_REVIEW" || row.merge) return;
  const value = states?.get(row.id);
  if (!value) return "unknown";
  if (value.attention) return "attention";
  return value.workflowState === "SUCCEEDED" ? "passed" : "waiting";
}

function WorkflowFilters({ rows, condition, select, states, checking }: {
  rows: Task[]; condition: CheckFilter; select(filter: CheckFilter): void; states?: Verdicts; checking: boolean;
}) {
  const t = useTranslations("DevelopmentTasks");
  const counts = { all: rows.length, attention: 0, waiting: 0, passed: 0, unknown: 0 };
  for (const row of rows) {
    const key = category(row, states);
    if (key) counts[key]++;
  }
  return <div className={styles.conditions} role="group" aria-label={t("checksLabel")} aria-busy={checking}>
    {conditions.map(key => (key !== "unknown" || !checking && counts.unknown > 0 || condition === key) &&
      <Button key={key} size="small" variant="ghost" aria-pressed={condition === key}
        data-flow-filter={key} disabled={checking && key !== "all"} onClick={() => select(key)}>
        {t(`checks.${key}`)}
        <span data-check-count={checking && key !== "all" ? undefined : counts[key]}
          className={key === "attention" && counts[key] ? styles.interrupted : undefined}>
          {checking && key !== "all" ? "…" : counts[key]}
        </span>
      </Button>)}
  </div>;
}

function InstanceNumber({ value }: { value?: string }) {
  return value && <div data-task-instance={value}><Table.Identifier value={value} /></div>;
}

export function Verdict({ value, unknown, inspect }: { value?: WorkflowVerdict; unknown: boolean; inspect(node: string, instance: string): void }) {
  const t = useTranslations("DevelopmentTasks");
  const issue = useTranslations("CheckIssue");
  if (!value) return unknown && <span className={styles.iteration}>{t("checks.unknown")}</span>;
  const { attention, workflowState, instanceId } = value;
  const reason = !attention ? "" : attention.state === "BLOCKED" ? t("BLOCKED") :
    issue(`title.${attention.issue.mergeConflict ? "MERGE_CONFLICT" : attention.issue.reason}`);
  return <>
    <span data-task-check-state={workflowState}><Badge status={tone(workflowState)}>{t(`verdict.${workflowState}`)}</Badge></span>
    {attention && instanceId && <button type="button" className={styles.reason} data-task-attention={attention.nodeId}
      aria-label={t("inspectIssue", { name: attention.name, reason, count: attention.count })}
      onClick={() => inspect(attention.nodeId, instanceId)}>
      {reason}{attention.count > 1 && " +" + (attention.count - 1)}<ArrowRight aria-hidden />
    </button>}
  </>;
}

type Person = { label: string; description?: string };
type Names = ReadonlyMap<string, Person>;

export function participantNames(t: ReturnType<typeof useTranslations<"DevelopmentTasks">>,
  view: Parameters<typeof participantIds>[0] | undefined, viewer?: string) {
  const names = new Map<string, Person>();
  if (!view) return names;
  const ids = participantIds(view);
  const verified = new Map(view.actors?.map(person => [person.id, person.username]));
  const grouped = new Map<string, string[]>();
  for (const id of ids) {
    const username = verified.get(id);
    if (id === viewer) names.set(id, { label: username ? t("myAccount", { name: username }) : t("me") });
    else if (username) names.set(id, { label: username });
    else if (/^principal-[a-f0-9]{32}$/.test(id)) {
      const tail = id.slice(-8);
      if (!grouped.has(tail)) grouped.set(tail, []);
      grouped.get(tail)!.push(id);
    } else names.set(id, { label: id });
  }
  // Keep even a long shared suffix distinguishable in a narrow picker.
  for (const [tail, group] of grouped) {
    group.sort().forEach((id, i) => names.set(id, {
      label: t("member", { id: group.length === 1 ? tail : (i + 1) + "·…" + tail.slice(-5) }), description: id
    }));
  }
  return names;
}

export function Participant({ id, names, label }: { id: string; names: Names; label: string }) {
  return <UserReference wrap label={label} userId={id} username={names.get(id)?.label ?? id} />;
}

function PeopleSelect({ name, ids, names, value, all, disabled, select }: {
  name: string; ids: string[]; names: Names; value: string; all?: string; disabled?: boolean; select(value: string): void;
}) {
  const t = useTranslations("DevelopmentTasks");
  const c = useTranslations("Collection");
  const options = ids.map(id => ({ value: id, ...(names.get(id) ?? { label: id }) }));
  if (all) options.unshift({ value: "", label: all, description: undefined });
  return <Select name={name} value={value} options={options} disabled={disabled}
    aria-label={all ? t("owner") : undefined} onValueChange={select}
    filter={ids.length > 5 ? { label: t("findMember"), name: name + "-search",
      clear: c("clearSearch"), empty: c("noMatchingItems") } : undefined} />;
}

function Context({ page }: { page: TaskPage }) {
  const t = useTranslations("DevelopmentTasks");
  return <div className={styles.inline}>
    <GitBranch aria-hidden /><GitLabLink site={page.gitLab} binding={page.items[0]?.bindingId ?? ""} target={{ kind: "repository" }}>
      <bdi title={t("repo")}>{page.repositoryPath}</bdi>
    </GitLabLink><ArrowRight aria-hidden /><bdi title={t("target")}>{page.targetBranch}</bdi>
    <Workflow aria-hidden /><span title={t("flow")}>{page.workflowName}</span>
  </div>;
}

function RequirementLink({ task, view, busy }: { task: Task; view?(): void; busy?: boolean }) {
  const t = useTranslations("DevelopmentTasks");
  const { requirementId, requirementTitle, requirementVersion, latestRequirementVersion } = task;
  if (!requirementId || !requirementVersion || !latestRequirementVersion) return null;
  const label = <><bdi>{requirementTitle}</bdi> <span>v{requirementVersion}</span></>;
  return <span className={styles.requirement}>
    {view ? <Table.PrimaryAction data-task-requirement-link={task.id} disabled={busy}
      title={requirementId + " · " + requirementTitle + " v" + requirementVersion} onClick={view}>{label}</Table.PrimaryAction> : label}
    {latestRequirementVersion > requirementVersion && <small>{t("newVersion", { version: latestRequirementVersion })}</small>}
  </span>;
}

function TaskLog({ task, runId, pipelineId, routes, credential, onBack, onExpired, onDenied }: {
  task: Task; runId: string; pipelineId: string; onDenied(): void;
} & Pick<Props, "routes" | "credential" | "onBack" | "onExpired">) {
  const t = useTranslations("DevelopmentTasks");
  const desk = useTranslations("ProjectWorkspace");
  const messages = useTranslations("Requirements");
  const timing = useTranslations("ChangeTiming");
  const [inspecting, inspect] = useState(false);
  const [invalid, invalidate] = useState<"changed" | "missing">();
  const client = useMemo(() => deliveryClient(task.tenantId, credential, routes), [task.tenantId, credential, routes]);
  const [revision, reload] = useState(0);
  const read = useMemo(() => async (signal: AbortSignal) => {
    const source = task.runs?.find(r => r.pipelineId === pipelineId &&
      (r.runId === runId || r.replays?.some(row => row.runId === runId)));
    const rerun = source?.replays?.find(row => row.runId === runId);
    const check = rerun ?? source?.check;
    if (!check || !task.headCommit || !task.mergeRequest) throw new HttpProblem(409, "TASK_CHECK_CHANGED");
    return client.taskEvidence(task.projectId, { runId, pipelineId, inputDigest: check.inputDigest, replayOfRunId: rerun?.replayOfRunId,
      repositoryBindingId: task.bindingId, changeNumber: task.mergeRequest, headCommit: task.headCommit,
      revisionDigest: check.revisionDigest, startedAt: check.startedAt }, signal);
  }, [client, task, pipelineId, runId]);
  const result = useProjectRead(read, onExpired, ({ error }) => {
    if (error === "denied") onDenied();
  }, 0, revision);
  const value = result?.data;
  return <section className={styles.page} data-task-log-page={runId}>
    <PageHeader title={desk("pages.logs")} context={value?.flow.replayOfRunId ? t("manualReplay") + " · " + task.title : task.title} focus
      back={{ action: "back-task", label: t("returnTask"), onClick: onBack }}
      refresh={{ action: "reload-log", label: t("refresh"), refreshing: !result,
        onClick: () => { inspect(false); invalidate(undefined); reload(v => v + 1); } }} />
    {invalid ? <Alert role="alert" status="warning">{timing(invalid)}</Alert> : !result ? <Spinner /> : value ?
      <RunArchive evidence={value} fromTask readLog={client.log} onExpired={onExpired}
        timingAction={<Button data-action="change-timing" size="small" variant="secondary" aria-haspopup="dialog"
          onClick={() => inspect(true)}>{timing("title")}</Button>}>
        {inspecting && <ChangeTimingDialog routes={routes} credential={credential} onExpired={onExpired}
          evidence={value} close={() => inspect(false)} invalidate={error => {
            inspect(false);
            if (error === "denied") onDenied();
            else invalidate(error);
          }} />}
      </RunArchive> : <Alert role="alert" status="warning">{messages(result.error ?? "unavailable")}</Alert>}
  </section>;
}

// Workflow polling refreshes task objects. Only a new source identity or a
// deliberate refresh should contact GitLab again.
function TaskMRStatus({ api, task, viewer, onExpired, invalidate }: {
  api: ReturnType<typeof developmentTasks>; task: Task; viewer: string; onExpired(): void;
  invalidate(error: "denied" | "changed"): void;
}) {
  const t = useTranslations("DevelopmentTasks.review");
  const [revision, refresh] = useState(0);
  const { id, bindingId, bindingDigest, sourceDigest, workflowDigest, mergeRequest, headCommit } = task;
  const read = useMemo(() => (signal: AbortSignal) => api.review(signal, viewer, {
    id, bindingId, bindingDigest, sourceDigest, workflowDigest, mergeRequest, headCommit
  }), [api, viewer, id, bindingId, bindingDigest, sourceDigest, workflowDigest, mergeRequest, headCommit]);
  const result = useProjectRead(read, onExpired, ({ error }) => {
    if (error === "denied" || error === "changed") invalidate(error);
  }, 0, revision);
  const status = result?.data;
  return <div className={styles.review} data-task-review={status?.state ?? (result ? "unavailable" : "loading")}>
    <span className={styles.inline} role="status">
      {status ? <>
        <Badge status={status.state === "HEAD_CHANGED" ? "warning" : status.state === "OPEN" ? "info" : "neutral"}>
          {t(status.state)}
        </Badge>
        {status.mergeCheck && <span data-merge-check={status.mergeCheck}>{t(`check.${status.mergeCheck}`)}</span>}
      </> : <small>{t(result ? "unavailable" : "loading")}</small>}
    </span>
    <span className={styles.observed}>
      {status && <small>{t("observed")} <UtcTimestamp value={status.checkedAt} precision="minute" /></small>}
      <Button data-action="refresh-mr" size="small" variant="ghost" title={t("refresh")} aria-label={t("refresh")}
        disabled={!result} onClick={() => refresh(v => v + 1)}><RefreshCw aria-hidden size={14} /></Button>
    </span>
  </div>;
}

function ManualReplays({ rows, node, open }: { rows: TaskReplay[]; node: string; open?: (runId: string) => void }) {
  const t = useTranslations("DevelopmentTasks");
  const desk = useTranslations("ProjectWorkspace");
  const issue = useTranslations("CheckIssue.title");
  const markers = runMarkers(rows, row => row.replayOfRunId);
  return <div className={styles.manual} data-task-replays={node}>
    <div className={styles.inline}><strong>{t("recentReplays")}</strong><small>{t("replayHint")}</small></div>
    <ol aria-label={t("recentReplays")}>
      {rows.map(({ runId, checkState, startedAt, issue: stop }) => {
        const marker = markers.get(runId) ?? "…" + runId.slice(-8);
        return <li key={runId} data-task-replay={runId}>
          <Outcome value={checkState} />
          <code title={runId} dir="ltr">{marker}</code>
          <UtcTimestamp value={startedAt} />
          {stop && <span>{issue(stop.mergeConflict ? "MERGE_CONFLICT" : stop.reason)}</span>}
          {open && <Button size="small" variant="ghost" data-log-target={runId} data-replay-log={runId} title={desk("openLog")}
            aria-label={[desk("openLog"), t("manualReplay"), node, marker].join(" · ")}
            onClick={() => open(runId)}><SquareTerminal aria-hidden />{t("replayLog")}</Button>}
        </li>;
      })}
    </ol>
  </div>;
}

type RerunActions = {
  api: ReturnType<typeof developmentTasks>;
  receipt?: { source: string; id: string };
  onExpired(): void;
  invalidate(reason: "denied" | "changed"): void;
  accepted(source: string, id: string): void;
};

function RerunCheck({ actions, task, source, viewer }: {
  actions: RerunActions; task: Task; source: string; viewer: string;
}) {
  const t = useTranslations("DevelopmentTasks.rerun");
  const { api } = actions;
  const [open, show] = useState(false);
  const [busy, sending] = useState(false);
  const [uncertain, warn] = useState(false);
  const write = useRef<AbortController>(undefined);
  const key = useRef<string>(undefined);
  useEffect(() => () => { write.current?.abort(); write.current = undefined; }, [api]);
  const run = task.runs!.find(r => r.runId === source)!;
  const pin = task.workflowTrace!.start.targets[run.pipelineId]!;
  async function confirm() {
    if (write.current) return;
    key.current ??= requestToken("console-");
    const controller = new AbortController();
    write.current = controller;
    sending(true);
    try {
      const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(20000)]);
      const id = await api.rerun(signal, task, source, viewer, key.current);
      if (controller.signal.aborted) return;
      key.current = undefined;
      show(false);
      actions.accepted(source, id);
    } catch (e) {
      if (controller.signal.aborted) return;
      const status = e instanceof HttpProblem ? e.status : 0;
      if (status === 401 || status === 403) {
        actions.invalidate("denied");
        if (status === 401) actions.onExpired();
      } else if ([404, 409, 412, 428].includes(status)) {
        actions.invalidate("changed");
      } else {
        // The server may already have created this run. Only an explicit
        // retry may resubmit the same intent, even after dismissing the dialog.
        warn(true);
      }
    } finally {
      if (write.current === controller) { write.current = undefined; sending(false); }
    }
  }
  return <>
    <Button variant="ghost" size="small" data-rerun-check={source} aria-haspopup="dialog"
      aria-label={[t("action"), run.name, run.nodeId].join(" · ")} onClick={() => show(true)}>
      <RotateCcw aria-hidden />{t("action")}
    </Button>
    {open && <Dialog open busy={busy} title={t("title")} closeLabel={t("cancel")} onClose={() => show(false)}
      footer={<><Button data-cancel-rerun="" variant="secondary" disabled={busy} onClick={() => show(false)}>{t("cancel")}</Button>
        <Button data-confirm="rerun-check" loading={busy} disabled={busy} onClick={() => void confirm()}>
          {t(uncertain ? "retry" : "confirm")}
        </Button></>}>
      <div className={styles.rerun} data-rerun-confirm={source}>
        <strong><bdi>{run.name}</bdi> · <bdi>{run.nodeId}</bdi></strong>
        <span><bdi>{task.repositoryPath}</bdi> · MR !{task.mergeRequest}</span>
        <code dir="ltr">{task.headCommit}</code>
        <span><bdi>{run.pipelineId}</bdi> · v{pin.revision}</span>
        <span className={styles.inline}>{t("original")} <Table.Identifier value={source} /></span>
        <p>{t("impact")}</p>
        {uncertain && <Alert status="warning"><span role="alert">{t("uncertain")}</span></Alert>}
      </div>
    </Dialog>}
  </>;
}

export function TaskDetails({ task, page, children, onRun, inspect, linked, playback, review, rerun }: {
  rerun?: RerunActions;
  review?: React.ReactNode;
  playback?: { cursor?: Playback; play(next?: Playback): void };
  linked?: React.ReactNode;
  task: Task; page: TaskPage; children: React.ReactNode; onRun?: Props["onRun"];
  inspect?: Pick<React.ComponentProps<typeof ChangeTimingDialog>, "routes" | "credential" | "onExpired" | "invalidate">;
}) {
  const [evidence, select] = useState<TimingReference>();
  const current = evidence && task.runs?.find(r => r.runId === evidence.flow.runId && r.pipelineId === evidence.pipelineId);
  const show = evidence && current?.check && current.check.inputDigest === evidence.inputDigest &&
    current.check.checkState === evidence.flow.checkState && current.check.revisionDigest === evidence.flow.revisionDigest &&
    current.check.completedAt === evidence.flow.completedAt && current.check.startedAt === evidence.flow.startedAt &&
    task.mergeRequest === evidence.flow.changeNumber && task.headCommit === evidence.flow.headCommit;
  const issue = useTranslations("CheckIssue");
  const desk = useTranslations("ProjectWorkspace");
  const t = useTranslations("DevelopmentTasks");
  const names = participantNames(t, page, page.ownerId);
  const trace = task.workflowTrace;
  const cursor = trace && playback?.cursor;
  const replay = trace && cursor && cursor.instance === trace.start.id && trace.graph.nodes.some(n => n.id === cursor.node) &&
    (cursor.through === undefined || cursor.through < trace.events.length) ? cursor : undefined;
  const runs = !replay ? task.runs : replay.through === undefined ? task.runs?.filter(run => run.nodeId === replay.node) : undefined;
  return <div data-task-detail={task.id} className={styles.detail}>
    <div className={styles.inline}><Badge status={tone(task.merge ? "MERGED" : task.state)}>{t(task.merge ? "MERGED" : task.state)}</Badge>
      <span className={styles.person}>{t("owner")}<Participant label={t("owner")} names={names} id={task.ownerId} /></span>
      {task.assignedBy && <span className={styles.person}>{t("assignedBy")}<Participant label={t("assignedBy")} names={names} id={task.assignedBy} /></span>}
      <span>{plannedIteration(page, task)?.title ?? t("backlog")}</span>
      <Table.Identifier value={task.id} />
      {task.requirementId && <span>{t("requirement")} · {linked ?? <RequirementLink task={task} />}</span>}
      <UtcTimestamp value={task.merge?.mergedAt ?? task.updatedAt} precision="minute" /></div>
    <Context page={page} />
    {children}
    {task.workflowState && <div className={styles.block} data-task-workflow={task.workflowState}>
      <div className={styles.inline}><h3>{t("flow")}</h3>
        {!replay && <Badge status={tone(task.workflowState)}>{t(task.workflowState)}</Badge>}
        {task.instanceId && <Table.Identifier value={task.instanceId} />}
        {trace && playback && <Button variant="secondary" size="small" data-action="workflow-playback" aria-expanded={!!replay}
          onClick={() => playback.play(replay ? undefined : { instance: trace.start.id,
            node: trace.events.find(e => e.reason || e.outcome === "FAILED" || e.outcome === "CANCELLED")?.nodeId ??
              trace.events.at(-1)?.nodeId ?? trace.graph.nodes.find(n => !n.needs.length)!.id })}>
          <Workflow aria-hidden />{replay ? t("playback.hide") : t("playback.open", { version: trace.version })}
        </Button>}</div>
      {task.mergeRequest && task.headCommit && <div className={styles.inline}>
        <GitPullRequest aria-hidden /><GitLabLink site={page.gitLab} binding={task.bindingId} target={{ kind: "mr", iid: task.mergeRequest }}>
          {t("mr")} !{task.mergeRequest}
        </GitLabLink>
        <GitLabLink site={page.gitLab} binding={task.bindingId} target={{ kind: "commit", sha: task.headCommit }}>{t("commit")}</GitLabLink>
        <Table.Identifier value={task.headCommit} />
        {!replay && review}</div>}
      {trace && replay && playback && <TaskWorkflow trace={trace} cursor={replay} change={playback.play} site={page.gitLab} />}
      {!replay && (task.merge || task.workflowState === "PENDING" || task.workflowState === "RUNNING") &&
        <span role="status">{t(task.merge ? "confirmed" : task.workflowState === "PENDING" ? "waiting" : "running")}</span>}
      {runs && runs.length > 0 && <ol aria-label={t("run")}>{runs.map(run => {
        const { nodeId, pipelineId, runId, check } = run;
        const waiting = run.state === "RUNNING" && check?.completedAt && check.checkState !== "MANUAL_INTERVENTION";
        return <li key={nodeId} tabIndex={-1} data-task-node={nodeId}>
          <div className={styles.runLine}>
            <div className={styles.runName}>
              <strong>{run.name}</strong>
              {check ? <Outcome value={check.checkState} /> : <Badge status={tone(run.state)}>{t(run.state)}</Badge>}
              {waiting && <small>{issue("acknowledgment")}</small>}
            </div>
            <div className={styles.runMeta}>
              <bdi>{nodeId}</bdi> · <bdi>{pipelineId}</bdi>
              {runId && <Table.Identifier value={runId} />}
            </div>
            {runId && <div className={styles.runActions}>
              {check && inspect && <Button size="small" variant="secondary" data-task-check={nodeId} aria-haspopup="dialog"
                aria-label={[issue("inspect"), run.name, nodeId].join(" · ")}
                onClick={() => select({ scope: page.scope, projectId: page.projectId, pipelineId, inputDigest: check.inputDigest,
                  issue: check.issue, flow: { runId, headCommit: task.headCommit, changeNumber: task.mergeRequest!,
                    checkState: check.checkState, revisionDigest: check.revisionDigest, startedAt: check.startedAt, completedAt: check.completedAt } })}>
                {issue("inspect")}</Button>}
              {onRun && <Button size="small" variant="ghost" data-task-log={nodeId} data-log-target={runId}
                aria-label={[desk("openLog"), run.name, nodeId].join(" · ")}
                onClick={() => onRun(pipelineId, runId, task.id)}>{desk("openLog")}</Button>}
              {!replay && rerun && run.replayVersion && <RerunCheck key={runId + ":" + run.replayVersion}
                actions={rerun} task={task} source={runId} viewer={page.ownerId} />}
            </div>}
          </div>
          {check?.issue && <CheckIssueNotice issue={check.issue} />}
          {!replay && runId && run.replayVersion && rerun?.receipt?.source === runId &&
            <div className={styles.inline} role="status" tabIndex={-1} data-replay-receipt={rerun.receipt.id}>
              <strong>{t("rerun.submitted")}</strong> <Table.Identifier value={rerun.receipt.id} />
              {!run.replays?.some(row => row.runId === rerun.receipt!.id) && <small>{t("rerun.notVisible")}</small>}
            </div>}
          {!replay && run.replays && <ManualReplays rows={run.replays} node={nodeId}
            open={onRun && (id => onRun(pipelineId, id, task.id))} />}
          {run.reason && <small data-task-blocked={run.reason}>{issue(`blocked.${run.reason}`)}</small>}
        </li>;
      })}</ol>}
      {show && inspect && runs?.includes(current!) && <ChangeTimingDialog {...inspect} evidence={evidence} close={() => select(undefined)} />}
    </div>}
    {task.version > 1 && <div className={styles.block}>
      <h3>{t("branch")}</h3>
      <div className={styles.inline}><GitLabLink site={task.merge || task.version < 3 ? undefined : page.gitLab} binding={task.bindingId}
          target={{ kind: "branch", ref: task.sourceBranch }}><code dir="ltr">{task.sourceBranch}</code></GitLabLink><ArrowRight aria-hidden />
        <bdi>{task.targetBranch}</bdi></div>
      {task.merge && <div data-task-merge={task.merge.mergeCommit} className={styles.inline}>
        <GitLabLink site={page.gitLab} binding={task.bindingId} target={{ kind: "commit", sha: task.merge.mergeCommit }}>
          <strong>{t("mergeCommit")}</strong>
        </GitLabLink><Table.Identifier value={task.merge.mergeCommit} />
      </div>}
      {task.version < 5 && <small>{t(task.version === 3 ? "development" : "pending")}</small>}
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
  change(cmd: TaskCommand): void; visit?(id: string): void;
}) {
  const t = useTranslations("TaskTesting");
  const names = participantNames(useTranslations("DevelopmentTasks"), page, page.ownerId);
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
      {visit && !current && defect.taskId && <Button variant="ghost" size="small" data-action="open-repair" disabled={busy}
        onClick={() => visit(defect.taskId!)}>{t("viewFix")}<ArrowRight aria-hidden /></Button>}
    </div>
    {failure?.severity && <div className={styles.note} data-defect-report>{failure.note}</div>}
    {repair && <>
      <div className={styles.inline}>
        <span>{t("repairFrom")} · MR !{repair.failedMR}</span>
        <Table.Identifier value={repair.failedCommit} />
        <span>{t("reported", { name: names.get(repair.reporterId)?.label ?? repair.reporterId })}</span>
      </div>
      {failure?.severity ? <details><summary>{t("reported", { name: names.get(repair.reporterId)?.label ?? repair.reporterId })}</summary>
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
          <FormField label={t("fixOwner")}><PeopleSelect name="repair-owner" value={owner}
            disabled={busy || people.length === 1} ids={people} names={names} select={assign} /></FormField>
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
  const names = participantNames(useTranslations("DevelopmentTasks"), page, page.ownerId);
  const [reviewer, assign] = useState(page.reviewerIds?.[0] ?? "");
  const { tests, testStatus: status, requirementId, requirementVersion, merge } = task;
  if (!tests || !status || !merge || !requirementId || !requirementVersion) return null;
  const request = page.canRequestTest && !page.testing && task.ownerId === page.ownerId && (status === "AVAILABLE" || status === "RETURNED");
  const decide = page.testing && status === "PENDING" && page.ownerId === task.testReviewerId;
  const allowed = !closed && (request || decide);
  const valid = !busy && validTestNote(note.trim()) && (decide || page.reviewerIds?.includes(reviewer));
  function send(action: TestCommand["action"]) {
    if (!valid || !requirementId || !requirementVersion || !merge || !tests) return;
    change({ action, ...(action === "RETURN" && report ? { severity } : {}), id: task.id, requirementId, requirementVersion, mergeCommit: merge.mergeCommit,
      expectedVersion: tests.events.length, reviewerId: decide ? page.ownerId : reviewer, note: note.trim() });
  }
  const history = tests.events.map(e => <li key={e.expectedVersion} data-test-event={e.action}>
    <div className={styles.inline}><strong>{t(e.severity ? "file" : e.action)}</strong><Participant id={e.actorId} label={t(e.action)} names={names} />
      {e.action === "REQUEST" && <><ArrowRight aria-hidden /><Participant id={e.reviewerId} label={t("reviewer")} names={names} /></>}
      <UtcTimestamp value={e.recordedAt} precision="minute" /></div>
    {!e.severity && <div className={styles.note}>{e.note}</div>}
  </li>);
  return <section className={styles.block} data-task-testing={status} aria-label={t("heading")}>
    <div className={styles.inline}><h3>{t("heading")}</h3><TestBadge status={status} />
      {task.testReviewerId && <span>{t("assigned", { reviewer: names.get(task.testReviewerId)?.label ?? task.testReviewerId })}</span>}</div>
    <div className={styles.inline}>{task.mergeRequest && <span>MR !{task.mergeRequest}</span>}
      <span>{t("candidate")}</span><Table.Identifier value={merge.mergeCommit} /></div>
    <div className={styles.note}><strong>{t("criteria")}</strong>{tests.criteria}</div>
    {history.length > 2 && <details><summary>{t("history")}</summary><ol>{history.slice(0, -2)}</ol></details>}
    {history.length > 0 && <ol>{history.slice(-2)}</ol>}
    {status !== "DEFECT" && <small>{t(status === "STALE" ? "expired" : status === "RETURNED" ? "retest" : "boundary")}</small>}
    {allowed && (tests.events.length >= 64 ? <span role="status">{t("limit")}</span> :
      request && !page.reviewerIds?.length ? <span role="status">{t("noReviewer")}</span> :
      <div className={styles.fields}>
        {request && <FormField label={t("reviewer")}><PeopleSelect name="test-reviewer" value={reviewer}
          disabled={busy} ids={page.reviewerIds ?? []} names={names} select={assign} /></FormField>}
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
