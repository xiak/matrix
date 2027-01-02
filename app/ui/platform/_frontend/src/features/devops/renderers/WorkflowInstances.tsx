"use client";

import { lazy, Suspense, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useTranslations } from "next-intl";
import { GitPullRequest, History, ListChecks, Network, Workflow } from "lucide-react";
import { Alert, Badge, Button, PageHeader, Spinner, Table, useCursorPagination } from "@ui/xiak";
import { deliveryClient, type DeliveryRoutes, type ProjectChange } from "../repositories/delivery";
import { workflowModels, type SharedInvocation, type TaskFromWorkflow, type WorkflowExecution, type WorkflowModel } from "../repositories/workflowModels";
import type { ResourceChoice } from "../repositories/provisioning";
import { DirectoryTable, UtcTimestamp, useDirectorySearch } from "./DirectoryTable";
import { runMarkers } from "./DeliveryWorkbench";
import { GitLabLink } from "./GitLabLink";
import { TaskWorkflow, type Playback } from "./TaskWorkflow";
import { useProjectRead } from "./useProjectRead";
import styles from "./DevelopmentTasks.module.css";

const DevelopmentTasks = lazy(() => import("./DevelopmentTasks"));
const Evidence = lazy(() => import("./WorkflowRun").then(m => ({ default: m.PipelineEvidence })));
type Access = {
  routes: DeliveryRoutes; project: ResourceChoice; credential: string; tenant: string; onExpired(): void;
};
type Detail = Awaited<ReturnType<ReturnType<typeof workflowModels>["instance"]>> & { focus?: string };
type Props = Access & {
  subjectId?: string; salesClosed?: boolean;
  fromInvocation?: SharedInvocation; fromCheck?: ProjectChange; activation?: WorkflowModel; onTasks?(): void; backLabel: string; onBack(): void;
};

function Result({ state }: Pick<WorkflowExecution, "state">) {
  const t = useTranslations("DevelopmentTasks");
  return <Badge status={state === "FAILED" ? "danger" : state === "SUCCEEDED" ? "success" : "info"}>{t(state)}</Badge>;
}

// CI is a separately authorized read. A historical cursor never shows later
// output, even if the child run completed before the parent accepted it.
function ChildRun({ access, row, runId, inputDigest, pipelineId, pipelineDigest, outcome }: {
  access: Access; row: WorkflowExecution; runId: string; inputDigest: string; pipelineId: string; pipelineDigest: string;
  outcome?: Detail["trace"]["events"][number]["outcome"];
}) {
  const t = useTranslations("WorkflowInstances");
  const [open, show] = useState(false);
  const observation = useMemo(() => ({
    pipelineId, runId, inputDigest, pipelineDigest, outcome, repositoryBindingId: row.repositoryBindingId!,
    headCommit: row.headCommit!, baseCommit: row.trustedBaseCommit!, changeNumber: row.mergeRequest!
  }), [pipelineId, runId, inputDigest, pipelineDigest, row, outcome]);
  return <div className={styles.block}>
    <div className={styles.inline}>
      <Button size="small" variant="secondary" data-action="instance-pipeline" aria-expanded={open}
        onClick={() => show(!open)}><Network aria-hidden />{t(open ? "hide" : "inspect")}</Button>
    </div>
    {open && <Suspense fallback={<Spinner />}>
      <Evidence {...access} project={access.project.id} name={pipelineId} observation={observation} />
    </Suspense>}
  </div>;
}

function Instance({ detail, access, inspect, restore }: {
  detail: Detail; access: Access; inspect(source: TaskFromWorkflow): void; restore?: React.RefObject<HTMLButtonElement | null>;
}) {
  const t = useTranslations("WorkflowInstances");
  const { row, trace, site, task } = detail;
  const [cursor, move] = useState<Playback>(() => ({
    instance: row.instanceId, node: detail.focus ?? trace.events.at(-1)?.nodeId ?? trace.graph.nodes.find(n => !n.needs.length)!.id
  }));
  return <article className={styles.detail} data-instance-detail={row.instanceId}>
    <div className={styles.inline}>
      <Result state={row.state} />
      <span>{t(row.origin)}</span>
      {row.repositoryBindingId && <>
        <GitLabLink binding={row.repositoryBindingId} site={site} target={{ kind: "mr", iid: row.mergeRequest! }}>!{row.mergeRequest}</GitLabLink>
        <GitLabLink binding={row.repositoryBindingId} site={site} target={{ kind: "commit", sha: row.headCommit! }}>
          <code title={row.headCommit}>{row.headCommit!.slice(0, 10)}</code>
        </GitLabLink>
      </>}
      <UtcTimestamp value={row.startedAt} />
      {t("instance")} <Table.Identifier value={row.instanceId} />
    </div>
    {task && cursor.through === undefined && <div className={styles.inline}>
      <ListChecks aria-hidden /><span>{t("task")}</span>
      <Table.PrimaryAction ref={restore} data-action="open-instance-task"
        onClick={() => inspect({ row, trace, task, node: cursor.node })}>{task.title}</Table.PrimaryAction>
      {task.requirement && <span className={styles.requirement}>{t("requirement", {
        title: task.requirement.title, version: task.requirement.version
      })}</span>}
    </div>}
    <TaskWorkflow trace={trace} cursor={cursor} change={move} site={site}
      execution={{ jira: row.origin === "JIRA", run: (pipelineId, runId, inputDigest) =>
        <ChildRun key={runId} access={access} row={row} pipelineId={pipelineId} runId={runId}
          outcome={trace.events.find(e => e.runId === runId && e.kind === "PIPELINE_COMPLETED")?.outcome}
          inputDigest={inputDigest} pipelineDigest={trace.start.targets[pipelineId]!.contentDigest} /> }} />
  </article>;
}

export default function WorkflowInstances({ subjectId, salesClosed, fromInvocation, fromCheck, activation, onTasks, backLabel, onBack, ...access }: Props) {
  const t = useTranslations("WorkflowInstances");
  const task = useTranslations("DevelopmentTasks");
  const c = useTranslations("Collection");
  const { project, tenant, credential, routes, onExpired } = access;
  const api = useMemo(() => workflowModels(tenant, project.id, credential, routes), [tenant, project.id, credential, routes]);
  const [selected, select] = useState<WorkflowExecution>();
  const [reload, refresh] = useState(0);
  const { paginate, reset } = useCursorPagination({ index: 0, first() {} });
  const { search, matches, empty } = useDirectorySearch("instance-search", t("search"), reset);
  const list = useCallback((signal: AbortSignal) => api.history(signal, activation), [api, activation]);
  const inspecting = !!(selected || fromCheck || fromInvocation);
  const retrieve = useMemo(() => {
    if (fromInvocation) return (signal: AbortSignal) => api.sharedInstance(signal, fromInvocation);
    if (!fromCheck) return selected && ((signal: AbortSignal) => api.instance(signal, selected, activation));
    // Recheck the exact change on every visit, refresh and browser restore.
    // A replay may only point here through the authorized original check.
    const client = deliveryClient(tenant, credential, routes);
    return async (signal: AbortSignal) => {
      const check = await (fromCheck.replayOfRunId ? client.originalChange(project.id, fromCheck, signal)
        : client.change(project.id, fromCheck, signal));
      return api.callingInstance(signal, check);
    };
  }, [api, selected, activation, fromCheck, fromInvocation, tenant, credential, routes, project.id]);
  const directory = useProjectRead(!inspecting ? list : undefined, onExpired, undefined, 0, reload);
  // Suspend the caller while inspecting a task. A return always re-reads
  // the original entry (including any change or market authorization).
  const [visit, setVisit] = useState<{ request: typeof retrieve; subjectId?: string } & (
    { task: TaskFromWorkflow } | { resume: Playback }
  )>();
  const current = visit && visit.request === retrieve && visit.subjectId === subjectId ? visit : undefined;
  const reading = current && "task" in current ? current.task : undefined;
  const detail = useProjectRead<Detail>(reading ? undefined : retrieve, onExpired, undefined, 0, reload);
  const resume = current && "resume" in current && current.resume.instance === detail?.data?.row.instanceId &&
    detail.data.trace.graph.nodes.some(n => n.id === current.resume.node) ? current.resume : undefined;
  const taskLink = useRef<HTMLButtonElement>(null);
  const result = inspecting ? detail : directory;
  const header = useRef<HTMLElement>(null);
  const anchor = useRef<string | undefined>(undefined);
  const origin = useRef<HTMLButtonElement>(null);
  const loading = !result;
  useEffect(() => {
    if (!loading) {
      const target = taskLink.current ?? origin.current ?? header.current;
      target?.focus({ preventScroll: true });
      target?.scrollIntoView?.({ block: "nearest" });
    }
  }, [selected, loading]);
  function open(row: WorkflowExecution) {
    setVisit(undefined);
    anchor.current = row.instanceId;
    select(row);
  }
  if (reading) return <Suspense fallback={<Spinner />}>
    <DevelopmentTasks {...access} subjectId={subjectId} salesClosed={!!salesClosed} fromWorkflow={reading}
      resumeTask={reading.task.id} backLabel={t("returnInstance")} onBack={() => {
        setVisit({ request: retrieve, subjectId, resume: { instance: reading.row.instanceId, node: reading.node } });
        refresh(n => n + 1);
      }} />
  </Suspense>;
  const title = activation ? activation.name + " · v" + activation.version : t("title");
  const rows = directory?.data ?? [];
  const markers = runMarkers(rows.map(row => ({ runId: row.instanceId })), () => "history");
  const columns = Table.columns({
    name: { label: t("flow"), shape: "identity", compact: "main" },
    origin: { label: t("origin"), shape: "text", compact: "summary" },
    state: { label: t("state"), shape: "status", compact: "status" },
    events: { label: t("events"), shape: "number" },
    started: { label: t("time"), shape: "date" }
  });
  const filtered = rows.filter(row => matches(row.name, row.instanceId, row.workflowId, markers.get(row.instanceId) ?? "",
    "v" + row.version, t(row.origin), task(row.state), row.headCommit ?? "", row.mergeRequest ? "!" + row.mergeRequest : ""));
  const error = result?.error && <Alert status="warning"><span role="alert">{t(result.error)}</span></Alert>;
  return <section className={styles.page} aria-label={title} data-workflow-instances={project.id}>
    <PageHeader ref={header} title={detail?.data ? detail.data.row.name + " · v" + detail.data.row.version : inspecting ? t("detail") : title}
      context={project.name} back={{ label: selected ? t("back") : backLabel, onClick: () => selected ? select(undefined) : onBack() }}
      search={!inspecting && (rows.length || search.value) ? { ...search, disabled: loading } : undefined}
      refresh={{ action: "refresh-instances", label: task("refresh"), disabled: loading, refreshing: loading,
        onClick: () => { if (selected && detail?.error) select(undefined); refresh(n => n + 1); } }}
      actions={!inspecting && onTasks && <Button variant="secondary" data-action="instances-by-task" onClick={onTasks}>
        <History aria-hidden />{t("tasks")}</Button>} />
    {inspecting ? error || (detail?.data ? <Instance
      detail={resume ? { ...detail.data, focus: resume.node } : detail.data} access={access}
      restore={resume ? taskLink : undefined} inspect={source => setVisit({ request: retrieve, subjectId, task: source })} /> : <Spinner />) :
      <DirectoryTable aria-label={t("title")} columns={columns} loading={loading} error={error}
        page={paginate(filtered)} note={t("window")} empty={search.value.trim() ? empty :
          { title: t("empty"), description: t("hint"), icon: <Workflow aria-hidden /> }}>
        {row => {
          const marker = markers.get(row.instanceId) ?? "…" + row.instanceId.slice(-8);
          const label = row.name + " · v" + row.version + " · " + marker;
          return <Table.Row key={row.instanceId} data-workflow-instance={row.instanceId} className={styles.row}
            detailLabel={c("rowDetails", { name: label })}
            onClick={event => { if (!(event.target as HTMLElement).closest("button")) open(row); }}>
            <td {...columns.cell("name")}>
              <Table.PrimaryAction ref={anchor.current === row.instanceId ? origin : undefined}
                aria-label={label} data-action="open-instance" onClick={() => open(row)}>{row.name}</Table.PrimaryAction>
              <div className={styles.inline}><span>v{row.version}</span><code title={row.instanceId}>{marker}</code></div>
            </td>
            <td {...columns.cell("origin")}><div className={styles.inline}>
              {row.origin === "MERGE_REQUEST" && <GitPullRequest aria-hidden />}{t(row.origin)}
              {row.mergeRequest && <bdi>!{row.mergeRequest}</bdi>}
            </div></td>
            <td {...columns.cell("state")}><Result state={row.state} /></td>
            <td {...columns.cell("events")}>{row.eventCount}</td>
            <td {...columns.cell("started")}><UtcTimestamp value={row.startedAt} /></td>
          </Table.Row>;
        }}
      </DirectoryTable>}
  </section>;
}
