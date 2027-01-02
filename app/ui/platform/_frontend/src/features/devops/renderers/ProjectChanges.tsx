"use client";

import { lazy, Suspense, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { useLocale, useTranslations } from "next-intl";
import { ChartNoAxesCombined, GitPullRequest, X } from "lucide-react";
import { Alert, Button, CreateButton, EmptyState, ExpandableFilters, FormField, NativeSelect, PageHeader, Spinner, Table, TablePagination, TableToolbar } from "@ui/xiak";
import { useTableToolbarLabels } from "@/i18n/useTableToolbarLabels";
import { GitLabLink } from "./GitLabLink";
import { gitLabMR, matchGitLabMR, repositoryBindingsClient } from "../repositories/repositoryBindings";
import { SupplyChainDialog } from "./SupplyChain";
import { CheckMetricsDialog } from "./CheckMetrics";
import { ChangeTimingDialog } from "./ChangeTiming";
import { useProjectRead } from "./useProjectRead";
import {
  deliveryClient, exactMR, isOriginalCheck, looksLikeAddress, states, validSearch, type ChangeEvidence, type ChangeFilters, type ChangePage,
  type DeliveryRoutes, type ProjectChange
} from "../repositories/delivery";
import type { Directory } from "../repositories/provisioning";
import { releaseSource, type ReleaseSource } from "../repositories/softwareReleases";
import { type changePage, emptyFilters, projectChanges, type ChangeLocation, type Visit } from "./changeNavigation";
import { moveSelection, Outcome, RunDetails, RunArchive, runMarkers } from "./DeliveryWorkbench";
import styles from "./DeliveryWorkbench.module.css";

type Props = {
  view?: ReturnType<typeof changePage>;
  routes: DeliveryRoutes; tenant: string; credential: string; directory: Directory;
  location: ChangeLocation; visit: Visit; backLabel: string; onBack(): void; onExpired(): void; onRelated(row: ProjectChange): void;
  onCreateRelease?(source: ReleaseSource): void;
  subjectId?: string; salesClosed?: boolean; fromWork?: boolean; fromTask?: boolean; fromTaskMR?: boolean;
  restoreRelated?(button: HTMLButtonElement, runId: string): void;
  restorePipeline?(button: HTMLButtonElement, runId: string): void;
};
type Client = ReturnType<typeof deliveryClient>;
const WorkflowInstances = lazy(() => import("./WorkflowInstances"));
const DevelopmentTasks = lazy(() => import("./DevelopmentTasks"));

export default function ProjectChanges(props: Props) {
  const { location, directory, view, visit, routes, credential, subjectId, tenant, salesClosed, onExpired } = props;
  const { selection } = location;
  const task = selection?.task;
  const fromRun = useMemo(() => selection?.task && ({ ...selection.task, runId: selection.runId,
    pipelineId: selection.pipelineId }), [selection]);
  const project = directory.projects.find(p => p.id === location.project);
  const labels = useTranslations("PipelineConsole");
  const workspace = useTranslations("ProjectWorkspace");
  const restoreRef = useRef<string>(undefined);
  useLayoutEffect(() => {
    if (task) restoreRef.current = selection.runId;
  }, [task, selection]);
  if (project && task && fromRun && !props.fromTask && (!view || ["quality", "pipeline-runs", "project-changes"].includes(view))) {
    const { pipelineId, runId, stage, replay } = selection;
    return <Suspense fallback={<Spinner />}>
      <DevelopmentTasks key={runId + task.id} project={project} routes={routes} tenant={tenant} credential={credential}
        subjectId={subjectId} salesClosed={!!salesClosed} resumeTask={task.id} fromRun={fromRun}
        backLabel={labels("returnTo", { page: workspace(`pages.${view ?? "project-changes"}`) })}
        onExpired={onExpired} onBack={() => visit({ ...location, selection: { pipelineId, runId, stage, replay } }, true)} />
    </Suspense>;
  }
  return <ChangeList {...props} restoreRef={restoreRef} />;
}

function ChangeList({ restoreRef, subjectId, salesClosed, restorePipeline, restoreRelated, view, routes, tenant, credential, directory, location, visit, backLabel, onBack, onExpired, onRelated, onCreateRelease, fromWork, fromTask, fromTaskMR }: Props & { restoreRef: { current?: string } }) {
  const t = useTranslations("ProjectChanges");
  const workspace = useTranslations("ProjectWorkspace");
  const title = fromTaskMR ? t("taskMRTitle", { mr: location.filters.q })
    : view && view !== "project-changes" ? workspace(`pages.${view}`) : t("title");
  const labels = useTranslations("PipelineConsole");
  const toolbar = useTableToolbarLabels();
  const locale = useLocale();
  const { project, cursors, selection, filters } = location;
  const { q, pipelineId, status, repositoryBindingId, gitLab } = filters;
  const scoped = gitLab?.binding ?? repositoryBindingId;
  const clearScope = (fromTaskMR ? t("clearTaskMR", { mr: q }) : t("clearRepository")) + " · " + scoped;
  const taskLog = !!fromTask && view === "logs" && !!q && !!pipelineId &&
    selection?.runId === q && selection.pipelineId === pipelineId;
  const replay = selection?.replay;
  const focused = !!replay || taskLog || fromWork && !!q && !!pipelineId && (!selection || q === selection.runId && pipelineId === selection.pipelineId);
  const after = cursors.at(-1);
  const [revision, reload] = useState(0);
  const [metrics, setMetrics] = useState(false);
  const [cursorReset, setCursorReset] = useState(false);
  const client = useMemo(() => deliveryClient(tenant, credential, routes), [tenant, credential, routes]);
  // Keep the pasted address out of navigation state. A lookup belongs only
  // to this location and session, and hides the previous record immediately.
  const [lookup, setLookup] = useState<{ at: ChangeLocation; client: Client; mr: ReturnType<typeof gitLabMR> }>();
  const pending = lookup?.at === location && lookup.client === client ? lookup : undefined;
  const mr = pending?.mr;
  const resolve = useMemo(() => mr ? (signal: AbortSignal) =>
    matchGitLabMR(repositoryBindingsClient(routes, tenant, project, credential), mr, repositoryBindingId, signal) : undefined,
  [mr, routes, tenant, project, credential, repositoryBindingId]);
  const match = useProjectRead(resolve, onExpired, ({ data }) => {
    if (!mr || !data || typeof data === "string") return;
    setLookup(undefined);
    visit({ ...location, filters: { ...filters, q: "!" + mr.iid, gitLab: { binding: data.repositoryBindingId, digest: data.bindingDigest } },
      cursors: [], selection: undefined });
  }, 0, revision);
  const request = useMemo(() => pending || !validSearch(q) ? undefined : (signal: AbortSignal) =>
    client.changes(project, { q, pipelineId, status, repositoryBindingId, gitLab }, after, signal),
  [client, project, q, pipelineId, status, repositoryBindingId, gitLab, after, pending]);
  const result = useProjectRead<ChangePage>(request, onExpired, ({ data, error }) => {
    if (error) setMetrics(false);
    if (error === "changed" && after) {
      setCursorReset(true);
      visit({ ...location, cursors: [] });
    } else if (error === "denied") {
      visit({ ...location, selection: null });
    } else if (data && selection === undefined) {
      const first = data.items[0];
      visit({ ...location, selection: first ? { pipelineId: first.pipelineId, runId: first.runId } : null });
    }
  }, q && !focused ? 200 : 0, revision);
  useEffect(() => {
    const refresh = () => reload((value) => value + 1);
    const visible = () => { if (!document.hidden) refresh(); };
    window.addEventListener("popstate", refresh);
    window.addEventListener("focus", refresh);
    document.addEventListener("visibilitychange", visible);
    return () => {
      window.removeEventListener("popstate", refresh);
      window.removeEventListener("focus", refresh);
      document.removeEventListener("visibilitychange", visible);
    };
  }, []);
  const page = result?.data;
  const rows = page?.items ?? [];
  // Reuse the selected replay as the anchor even if the original is outside
  // this page. A history entry alone cannot establish either entitlement.
  const selected = selection && rows.find(row => row.pipelineId === selection.pipelineId &&
    (replay ? row.runId === replay.runId && row.replayOfRunId === selection.runId : row.runId === selection.runId));
  const original = selected?.replayOfRunId && rows.find(row => isOriginalCheck(row, selected));
  const markers = runMarkers(selected?.replayOfRunId && !original ?
    [...rows, { ...selected, runId: selected.replayOfRunId }] : rows, row => row.pipelineId + "/" + row.changeNumber);
  const search = useRef<HTMLInputElement | HTMLButtonElement>(null);
  const list = useRef<HTMLOListElement>(null);
  const restoreWorkflowRef = useRef<string>(undefined);
  useLayoutEffect(() => {
    if (selection?.workflow) restoreWorkflowRef.current = selection.runId;
  }, [selection]);
  useLayoutEffect(() => {
    const container = list.current;
    const active = container?.querySelector('[aria-pressed="true"]');
    if (!container || !active) return;
    if (!selected?.replayOfRunId && restoreRef.current && selected?.runId === restoreRef.current && active instanceof HTMLElement) {
      restoreRef.current = undefined;
      active.focus({ preventScroll: true });
    }
    const reveal = () => {
      const bounds = container.getBoundingClientRect();
      const row = active.getBoundingClientRect();
      if (row.height > bounds.height || row.top < bounds.top) container.scrollTop += row.top - bounds.top;
      else if (row.bottom > bounds.bottom) container.scrollTop += row.bottom - bounds.bottom;
    };
    reveal();
    if (typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(reveal);
    observer.observe(container);
    observer.observe(active);
    return () => observer.disconnect();
  }, [selected, restoreRef, selection?.workflow]);
  const change = (next: Partial<ChangeFilters>) => {
    setCursorReset(false);
    setLookup(undefined);
    if (next.q !== undefined && looksLikeAddress(next.q)) {
      setLookup({ at: location, client, mr: gitLabMR(next.q) });
      return;
    }
    visit({ ...location, filters: { ...filters, ...next, gitLab: next.q === undefined ? gitLab : undefined },
      cursors: [], selection: next.q && exactMR(next.q) ? undefined : selection ?? null });
  };
  const select = (row: ProjectChange, push: boolean) => {
    if (selected !== row) visit({ ...location, selection: { runId: row.runId, pipelineId: row.pipelineId } }, push);
  };
  const openOriginal = () => {
    if (!selected?.replayOfRunId || replay) return;
    if (original) return select(original, true);
    visit({ ...location, selection: { pipelineId: selected.pipelineId, runId: selected.replayOfRunId,
      stage: "CHECK", replay: { runId: selected.runId, stage: selection?.stage } } }, true);
  };
  const back = selection && replay ? { label: t("backToRerun"), onClick: () => {
    restoreRef.current = replay.runId;
    visit({ ...location, selection: { pipelineId: selection.pipelineId, runId: replay.runId, stage: replay.stage } }, true);
  } } : { label: focused && !taskLog ? labels("backToWork") : backLabel, onClick: onBack };
  const refresh = () => { setCursorReset(false); reload((value) => value + 1); };
  const browse = (next: string[]) => {
    setCursorReset(false);
    visit({ ...location, cursors: next }, true);
  };
  const pipelineOptions = useMemo(() => [{ value: "", label: t("allPipelines") }, ...directory.pipelines
    .filter(p => p.projectId === project).map(p => ({ value: p.id, label: p.name === p.id ? p.id : p.name + " · " + p.id }))],
  [directory.pipelines, project, t]);
  const lookupError = !mr ? t("invalidLink") : match?.error ? labels(match.error) :
    typeof match?.data === "string" ? t(match.data) : undefined;
  const message = pending ? lookupError : exactMR(q) === null ? t("invalidNumber") : !validSearch(q) ? t("invalidSearch") : undefined;
  const filtered = Boolean(q || pipelineId || status || repositoryBindingId);
  const owner = directory.projects.find(p => p.id === project);
  if (selection?.workflow && owner && (!view || ["project-changes", "quality", "pipeline-runs", "logs"].includes(view))) {
    if (!result) return <Spinner />;
    if (selected && (!selected.replayOfRunId || replay)) return <Suspense fallback={<Spinner />}>
      <WorkflowInstances subjectId={subjectId} salesClosed={salesClosed} key={selection.runId} project={owner} routes={routes} tenant={tenant} credential={credential}
        onExpired={onExpired} fromCheck={selected} backLabel={labels("returnTo", { page: replay ? t("originalTitle") : title })}
        onBack={() => visit({ ...location, selection: { ...selection, workflow: undefined } }, true)} />
    </Suspense>;
  }
  return <section className={styles.project} data-project-changes={project} data-focused={focused || undefined} aria-label={title} data-change-view={view}
    onPasteCapture={event => {
      if (event.target !== search.current) return;
      const value = event.clipboardData.getData("text/plain");
      if (!looksLikeAddress(value)) return;
      // Inspect before the ordinary free-text input truncates at 96 characters.
      event.preventDefault();
      change({ q: value });
    }}>
    <PageHeader title={replay ? t("originalTitle") : title} back={back}
      context={focused && <bdi>{directory.projects.find(item => item.id === project)?.name} · {selection?.pipelineId ?? pipelineId}</bdi>}
      search={focused || fromTaskMR ? undefined : { name: "flow-search", label: t("search"), placeholder: t("placeholder"),
        labels: toolbar, focusRef: search, value: pending ? mr ? "!" + mr.iid : "" : q,
        maxLength: 96, invalid: !!message, "aria-describedby": message ? "flow-search-error" : undefined,
        onChange: value => change({ q: value }) }}
      filters={!focused && <ExpandableFilters key={project} label={toolbar.filters} applyLabel={toolbar.applyFilters}
        clearLabel={toolbar.clearFilters} onApply={values => change({ pipelineId: values.pipelineId, status: values.status as ChangeFilters["status"] })}
        fields={[
          { id: "pipelineId", label: labels("pipeline"), value: pipelineId, defaultValue: "",
            disabled: pipelineOptions.length === 1 && !pipelineId, options: pipelineOptions },
          { id: "status", label: t("checkStatus"), value: status, defaultValue: "",
            options: [{ value: "", label: t("allChecks") }, ...states.map(state => ({ value: state, label: labels(state) }))] }
        ]} />}
      refresh={{ action: "refresh-changes", label: labels("refresh"), onClick: refresh, refreshing: !message && !result, disabled: !!message }}
      actions={taskLog || replay ? undefined : focused ? <Button variant="ghost" data-action="all-changes"
        onClick={() => visit({ ...projectChanges(project), selection }, true)}>{t("allChanges")}</Button>
        : <Button className={styles.metrics} variant="ghost" disabled={!page} data-action="check-metrics" onClick={() => setMetrics(true)}
          title={t("metrics")} aria-label={t("metrics")}><ChartNoAxesCombined aria-hidden /><span>{t("metrics")}</span></Button>} />
    <div className={styles.board}>
      {!focused && <TableToolbar variant="plain" className={styles.queryBar}
        controls={<><NativeSelect name="project" aria-label={labels("project")} value={project} title={project}
          onChange={event => visit(projectChanges(event.currentTarget.value), true)}>
          {directory.projects.map(p => <option value={p.id} key={p.id}>{p.name}{p.name === p.id ? "" : " · " + p.id}</option>)}
        </NativeSelect>
        {scoped && !pending && <Button variant="ghost" size="small" data-action="clear-repository"
          className={styles.scope} title={clearScope} aria-label={clearScope}
          onClick={() => visit({ ...location, filters: { ...filters, repositoryBindingId: undefined, gitLab: undefined, q: gitLab ? "" : q }, cursors: [], selection: undefined }, true)}>
          <span>{fromTaskMR ? q : t("scopeRepository")}</span><bdi>{scoped}</bdi><X aria-hidden />
        </Button>}</>} />}
      {fromTaskMR && !pending && result?.data && <p className={styles.reason} data-task-mr-scope>{t("taskMRScope")}</p>}
      {cursorReset && <p role="status" className={styles.reason}>{t("resetPage")}</p>}
      {message ? <div data-mr-error={pending ? "link" : "query"}>
        <FormField.Feedback id="flow-search" error={message} />
        {pending && <Button variant="ghost" size="small" onClick={() => {
          change({ q: "" }); search.current?.focus();
        }}>{toolbar.clearSearch}</Button>}
      </div> :
        pending ? <div role="status" className={styles.wait}><Spinner />{t("matching")}</div> :
        result?.error ? <Alert status="warning">{result.error === "changed" ? t("changed") : labels(result.error)}</Alert> :
        !page ? <div role="status" className={styles.wait}><Spinner />{t("read")}</div> :
        !rows.length && !after ? <EmptyState compact title={filtered ? labels("noMatches") : labels("noRuns")}
          action={!focused && filtered && <Button variant="ghost" onClick={() => {
            change(emptyFilters); search.current?.focus();
          }}>{toolbar.resetQuery}</Button>}
          icon={<GitPullRequest />} description={filtered ? t("noMatches") : t("noRuns")} /> :
        <div className={focused ? undefined : styles.split} data-work-evidence={focused && !taskLog && selected ? selection?.runId : undefined}>
          {!focused && <div className={styles.selector}>
            <ol ref={list} className={styles.runs} aria-label={labels("changes")}
              onKeyDown={(event) => moveSelection(event, (index) => { if (rows[index]) select(rows[index], false); })}>
              {rows.map((row, i) => <li key={row.runId}>
                <Button variant="ghost" className={styles.row} data-run-id={row.runId} data-pipeline-id={row.pipelineId}
                  aria-pressed={selected === row} tabIndex={selected === row || (!selected && !i) ? 0 : -1}
                  onClick={() => select(row, true)}>
                  <span><strong><GitPullRequest aria-hidden />MR {gitLab ? "!" : "#"}{row.changeNumber}</strong>
                    <span className={styles.check}>{t(row.replayOfRunId ? "rerun" : "check")} <Outcome value={row.checkState} /></span></span>
                  <span className={styles.binding}>{scoped ? row.pipelineId : row.repositoryBindingId}
                    <code title={row.runId} data-workflow-run={row.runId}>{markers.get(row.runId) ?? "…" + row.runId.slice(-8)}</code></span>
                  <span>{scoped ? <code>{row.headCommit.slice(0, 8)}</code> : row.pipelineId}
                    <time dateTime={row.startedAt} title={new Date(row.startedAt).toLocaleString(locale)}>{new Date(row.startedAt).toLocaleString(locale,
                      { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" })}</time></span>
                </Button>
              </li>)}
            </ol>
            <TablePagination mode="cursor" labels={{ summary: t("page", { page: cursors.length + 1 }), previous: t("previous"), next: t("next") }}
              previous={after ? () => browse(cursors.slice(0, -1)) : undefined}
              next={page.nextAfter ? () => browse([...cursors, page.nextAfter!]) : undefined} />
          </div>}
          {selected && selection ? <Evidence view={view} fromTask={taskLog} key={selection.runId} anchor={selected}
            restoreWorkflowRef={restoreWorkflowRef} marker={markers.get(selection.runId)} location={location} visit={visit} restoreRef={restoreRef} restorePipeline={restorePipeline} restoreRelated={restoreRelated}
            openOriginal={!replay && selected.replayOfRunId ? openOriginal : undefined}
            listed={directory.pipelines.some(p => p.projectId === project && p.id === selected.pipelineId)} onCreateRelease={onCreateRelease}
            onExpired={onExpired} client={client} onRelated={onRelated} routes={routes} credential={credential} /> :
            <EmptyState compact title={t("unselected")} description={t("choose")} />}
        </div>}
    </div>
    {metrics && <CheckMetricsDialog key={project + "/" + pipelineId} project={project} tenant={tenant}
      pipelineId={pipelineId} routes={routes} credential={credential} anchor={rows[0]?.startedAt}
      close={() => setMetrics(false)} onExpired={onExpired} />}
  </section>;
}

function Evidence({ view, restoreWorkflowRef, restorePipeline, restoreRelated, fromTask, openOriginal, anchor, restoreRef, marker, location, visit, client, onExpired, onRelated, onCreateRelease, routes, credential, listed }:
  Pick<Props, "view" | "restorePipeline" | "restoreRelated" | "fromTask" | "location" | "visit" | "onExpired" | "onRelated" | "onCreateRelease" | "routes" | "credential"> &
  { anchor: ProjectChange; restoreWorkflowRef: { current?: string }; restoreRef: { current?: string }; marker?: string; openOriginal?(): void; client: Client; listed: boolean }) {
  const t = useTranslations("PipelineConsole");
  const changes = useTranslations("ProjectChanges");
  const desk = useTranslations("ProjectWorkspace");
  const chain = useTranslations("SupplyChain");
  const releases = useTranslations("SoftwareReleases");
  const timing = useTranslations("ChangeTiming");
  const [open, setOpen] = useState<"timing" | "supply">();
  const [revision, reload] = useState(0);
  const [timingError, setTimingError] = useState<"denied" | "changed" | "missing">();
  const retry = useRef<HTMLButtonElement>(null);
  useEffect(() => { if (timingError) retry.current?.focus(); }, [timingError]);
  const [invalid, invalidate] = useState<"denied" | "changed" | "missing">();
  const { project, selection } = location;
  const original = !!selection?.replay;
  const request = useMemo(() => (signal: AbortSignal) => original ? client.originalChange(project, anchor, signal) :
    client.change(project, anchor, signal), [client, project, anchor, original]);
  const result = useProjectRead<ChangeEvidence>(request, onExpired, undefined, 0, revision);
  if (!result) return <div className={styles.wait} role="status"><Spinner />{t("loading")}</div>;
  if (!result.data) return <Alert status="warning">{result.error === "changed" ? changes("changed") : t(result.error)}</Alert>;
  if (timingError) return <Alert status="warning" role="alert">
    {timing(timingError)}{" "}
    <Button ref={retry} data-action="reload-change" size="small" variant="secondary" onClick={() => {
      setTimingError(undefined); reload(value => value + 1);
    }}>{timing("reload")}</Button>
  </Alert>;
  const asset = result.data.delivery?.artifact;
  const source = asset && releaseSource(asset);
  const { flow, gitLab, task, pipelineId, repositoryBindingId, inputDigest } = result.data;
  const row = { ...flow, pipelineId, repositoryBindingId, inputDigest };
  const restoreAction = (button: HTMLButtonElement | null) => {
    if (button && restoreRef.current === flow.runId) {
      restoreRef.current = undefined;
      button.focus({ preventScroll: true });
    }
  };
  const mr = <GitLabLink site={gitLab} binding={row.repositoryBindingId} target={{ kind: "mr", iid: flow.changeNumber }}>!{flow.changeNumber}</GitLabLink>;
  const commit = gitLab && <GitLabLink site={gitLab} binding={row.repositoryBindingId} target={{ kind: "commit", sha: flow.headCommit }}>
    <code>{flow.headCommit.slice(0, 8)}</code>
  </GitLabLink>;
  const timingAction = <Button data-action="change-timing" size="small" variant="secondary" aria-haspopup="dialog"
    onClick={() => setOpen("timing")}>{timing("title")}</Button>;
  const timingDialog = open === "timing" && <ChangeTimingDialog routes={routes} credential={credential} evidence={result.data}
    onExpired={onExpired} close={() => setOpen(undefined)} invalidate={error => {
      setOpen(undefined); setTimingError(error);
    }} />;
  const parent = result.data.workflow && selection && <Table.PrimaryAction data-action="open-run-workflow"
    ref={button => {
      if (button && restoreWorkflowRef.current === flow.runId) {
        restoreWorkflowRef.current = undefined;
        button.focus({ preventScroll: true });
        button.scrollIntoView?.({ block: "nearest" });
      }
    }}
    onClick={() => visit({ ...location, selection: { ...selection, workflow: true } }, true)}>{changes("runWorkflow")}</Table.PrimaryAction>;
  if (view === "logs") return <RunArchive evidence={result.data} fromTask={fromTask}
    readLog={client.log} onExpired={onExpired} timingAction={<>{parent}{timingAction}</>}>{timingDialog}</RunArchive>;
  const supply = view === "artifacts" || view === "security";
  return <div className={styles.runContent}>
    {!invalid && !supply && (view === "pipeline-runs" || gitLab || task || parent || openOriginal) &&
      <div className={styles.sourceRow} data-pipeline-run={view === "pipeline-runs" ? flow.runId : undefined}>
        {view === "pipeline-runs" ? <>
          <span><bdi>{row.pipelineId}</bdi> · {mr} {commit}</span>
          <Table.Identifier value={flow.runId} />
        </> : gitLab && <span><bdi>{gitLab.repositoryPath}</bdi> · {mr} · {commit}</span>}
        {openOriginal && <Table.PrimaryAction ref={restoreAction} data-action="original-check" onClick={openOriginal}>{changes("original")}</Table.PrimaryAction>}
        {parent}
        {task && <span className={styles.linkedTask}><span>{changes("runTask")}</span><Table.PrimaryAction ref={original ? restoreAction : undefined} data-action="open-run-task"
          onClick={() => visit({ ...location, selection: { ...selection, pipelineId, runId: flow.runId, stage: selection?.stage,
            task: { id: task.id, nodeId: task.nodeId, instanceId: task.instanceId, inputDigest: row.inputDigest } } }, true)}>
          {task.title}
        </Table.PrimaryAction></span>}
      </div>}
    {invalid ? <Alert status="warning">{chain(invalid)}</Alert> : supply ?
      <section data-artifact-run={flow.runId}>
        <p><bdi>{row.pipelineId}</bdi> · {mr} · <bdi>{flow.runId}</bdi> {commit}</p>
        {asset ? <>
          <p><strong>{asset.input.destination.repository}</strong></p>
          <p className={styles.reason}><code>{asset.manifestDigest}</code></p>
          {view === "security" && <p>{desk("evidenceScope")}</p>}
          <Button data-action="supply-chain" size="small" variant="secondary" aria-haspopup="dialog"
            onClick={() => setOpen("supply")}>{chain("title")}</Button>
          {view === "artifacts" && source && listed && onCreateRelease && <CreateButton data-action="create-release"
            label={releases("create")} onClick={() => onCreateRelease(source)} />}
        </> : <p>{desk("noArtifact")}</p>}
      </section> : <RunDetails marker={marker} pending={false} readLog={client.log} onExpired={onExpired}
        review={{ evidence: result.data, gitLabScope: !!location.filters.gitLab,
          stage: selection?.stage ?? (view === "quality" ? "CHECK" : undefined), restoreRelated, related: () => onRelated(row),
          changeActions: <>
            {timingAction}
            {asset && <Button data-action="supply-chain" size="small" variant="secondary" aria-haspopup="dialog"
              onClick={() => setOpen("supply")}>{chain("title")}</Button>}
            {source && listed && onCreateRelease && <CreateButton data-action="create-release" variant="secondary"
              label={releases("create")} onClick={() => onCreateRelease(source)} />}
          </>,
          choose: (stage) => visit({ ...location, selection: { ...selection, pipelineId, runId: flow.runId, stage } }),
          restorePipeline, openPipeline: listed ? () => visit({ ...location, mode: "pipeline",
            pipelineFrom: view === "quality" || view === "pipeline-runs" ? view : "project-changes" }, true) : undefined }} />}
    {open === "supply" && <SupplyChainDialog routes={routes} credential={credential} evidence={result.data}
      onExpired={onExpired} close={() => setOpen(undefined)} invalidate={invalidate} />}
    {timingDialog}
  </div>;
}
