"use client";

import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { useLocale, useTranslations } from "next-intl";
import { ChartNoAxesCombined, GitPullRequest, ListRestart, RefreshCw } from "lucide-react";
import { Alert, Button, ContentPage, EmptyState, NativeSelect, SearchInput, Spinner, TablePagination } from "@ui/xiak";
import { SupplyChainDialog } from "./SupplyChain";
import { CheckMetricsDialog } from "./CheckMetrics";
import { ChangeTimingDialog } from "./ChangeTiming";
import { useProjectRead } from "./useProjectRead";
import {
  deliveryClient, states, validSearch, type ChangeEvidence, type ChangeFilters, type ChangePage,
  type DeliveryRoutes, type ProjectChange
} from "../repositories/delivery";
import type { Directory } from "../repositories/provisioning";
import { releaseSource, type ReleaseSource } from "../repositories/softwareReleases";
import { emptyFilters, projectChanges, type ChangeLocation, type Visit } from "./changeNavigation";
import { moveSelection, Outcome, RunDetails } from "./DeliveryWorkbench";
import styles from "./DeliveryWorkbench.module.css";

type Props = {
  routes: DeliveryRoutes; tenant: string; credential: string; directory: Directory;
  location: ChangeLocation; visit: Visit; onBack(): void; onExpired(): void; onRelated(row: ProjectChange): void;
  onCreateRelease?(source: ReleaseSource): void;
  fromWork?: boolean;
};
type Client = ReturnType<typeof deliveryClient>;
export default function ProjectChanges({ routes, tenant, credential, directory, location, visit, onBack, onExpired, onRelated, onCreateRelease, fromWork }: Props) {
  const t = useTranslations("ProjectChanges");
  const labels = useTranslations("PipelineConsole");
  const locale = useLocale();
  const { project, cursors, selection, filters } = location;
  const { q, pipelineId, status } = filters;
  const focused = fromWork && !!q && !!pipelineId && (!selection || q === selection.runId && pipelineId === selection.pipelineId);
  const after = cursors.at(-1);
  const [revision, reload] = useState(0);
  const [metrics, setMetrics] = useState(false);
  const [cursorReset, setCursorReset] = useState(false);
  const client = useMemo(() => deliveryClient(tenant, credential, routes), [tenant, credential, routes]);
  const request = useMemo(() => (signal: AbortSignal) =>
    client.changes(project, { q, pipelineId, status }, after, signal),
  [client, project, q, pipelineId, status, after]);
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
  const selected = rows.find((row) => row.runId === selection?.runId && row.pipelineId === selection.pipelineId);
  const list = useRef<HTMLOListElement>(null);
  useLayoutEffect(() => {
    const container = list.current;
    const active = container?.querySelector('[aria-pressed="true"]');
    if (!container || !active) return;
    const bounds = container.getBoundingClientRect();
    const row = active.getBoundingClientRect();
    if (row.height > bounds.height || row.top < bounds.top) container.scrollTop += row.top - bounds.top;
    else if (row.bottom > bounds.bottom) container.scrollTop += row.bottom - bounds.bottom;
  }, [selected]);
  const change = (next: Partial<ChangeFilters>) => {
    setCursorReset(false);
    visit({ ...location, filters: { ...filters, ...next }, cursors: [], selection: selection ?? null });
  };
  const select = (row: ProjectChange, push: boolean) => {
    if (selected !== row) visit({ ...location, selection: { runId: row.runId, pipelineId: row.pipelineId } }, push);
  };
  const refresh = () => { setCursorReset(false); reload((value) => value + 1); };
  const browse = (next: string[]) => {
    setCursorReset(false);
    visit({ ...location, cursors: next }, true);
  };
  const invalid = !validSearch(q);
  const filtered = Boolean(q || pipelineId || status);
  return <section className={styles.project} data-project-changes={project} aria-label={t("title")}>
    <div className={styles.projectHeading} data-focused={focused || undefined}>
      <ContentPage.ReturnLink action="back" label={focused ? labels("backToWork") : t("back")} onClick={onBack} />
      <h2>{focused ? <>{directory.projects.find(item => item.id === project)?.name} · {pipelineId}</> : t("title")}</h2>
      {!focused && <NativeSelect name="project" aria-label={labels("project")} value={project} title={project}
        onChange={(e) => visit(projectChanges(e.currentTarget.value), true)}>
        {directory.projects.map((p) => <option value={p.id} key={p.id}>{p.name}{p.name === p.id ? "" : " · " + p.id}</option>)}
      </NativeSelect>}
      <div className={styles.projectActions}>
        {focused ? <Button variant="ghost" data-action="all-changes"
          onClick={() => visit({ ...projectChanges(project), selection }, true)}>{t("allChanges")}</Button>
          : <Button variant="ghost" disabled={!page} data-action="check-metrics" onClick={() => setMetrics(true)}
            title={t("metrics")} aria-label={t("metrics")}><ChartNoAxesCombined aria-hidden /><span>{t("metrics")}</span></Button>}
        <Button iconOnly data-action="refresh-changes" variant="ghost" onClick={refresh} disabled={!result || invalid}
          aria-label={labels("refresh")} title={labels("refresh")}><RefreshCw aria-hidden /></Button>
      </div>
    </div>
    <div className={styles.board}>
      {!focused && <div className={styles.filters}>
        <SearchInput name="flow-search" aria-label={t("search")} title={t("search")} placeholder={t("placeholder")} value={q}
          autoComplete="off" maxLength={96} aria-invalid={invalid}
          onChange={(event) => change({ q: event.currentTarget.value })}
          clearAction={{ label: labels("clearSearch"), onClear: () => change({ q: "" }) }} />
        <NativeSelect name="flow-pipeline" disabled={!directory.pipelines.some(p => p.projectId === project)} aria-label={labels("pipeline")} value={pipelineId}
          onChange={(e) => change({ pipelineId: e.currentTarget.value })}>
          <option value="">{t("allPipelines")}</option>
          {directory.pipelines.filter((p) => p.projectId === project).map((p) =>
            <option key={p.id} value={p.id}>{p.name}{p.name === p.id ? "" : " · " + p.id}</option>)}
        </NativeSelect>
        <NativeSelect name="flow-status" value={status} aria-label={t("checkStatus")}
          onChange={(e) => change({ status: e.currentTarget.value as ChangeFilters["status"] })}>
          <option value="">{t("allChecks")}</option>
          {states.map((state) => <option key={state} value={state}>{labels(state)}</option>)}
        </NativeSelect>
        <Button variant="ghost" disabled={!filtered} onClick={() => change(emptyFilters)}
          aria-label={labels("resetFilters")} title={labels("resetFilters")}>
          <ListRestart aria-hidden /><span>{labels("resetFilters")}</span>
        </Button>
      </div>}
      {cursorReset && <p role="status" className={styles.reason}>{t("resetPage")}</p>}
      {invalid ? <p role="alert" className={styles.reason}>{t("invalidSearch")}</p> :
        result?.error ? <Alert status="warning">{result.error === "changed" ? t("changed") : labels(result.error)}</Alert> :
        !page ? <div role="status" className={styles.wait}><Spinner />{t("read")}</div> :
        !rows.length && !after ? <EmptyState compact title={filtered ? labels("noMatches") : labels("noRuns")}
          icon={<GitPullRequest />} description={filtered ? t("noMatches") : t("noRuns")} /> :
        <div className={focused ? undefined : styles.split} data-work-evidence={focused && selected ? selected.runId : undefined}>
          {!focused && <div className={styles.selector}>
            <ol ref={list} className={styles.runs} aria-label={labels("changes")}
              onKeyDown={(event) => moveSelection(event, (index) => { if (rows[index]) select(rows[index], false); })}>
              {rows.map((row, i) => <li key={row.runId}>
                <Button variant="ghost" className={styles.row} data-run-id={row.runId} data-pipeline-id={row.pipelineId}
                  aria-pressed={selected === row} tabIndex={selected === row || (!selected && !i) ? 0 : -1}
                  onClick={() => select(row, true)}>
                  <span><strong><GitPullRequest aria-hidden />MR #{row.changeNumber}</strong>
                    <span className={styles.check}>{t("check")} <Outcome value={row.checkState} /></span></span>
                  <span className={styles.binding}>{row.repositoryBindingId}
                    <code title={row.runId}>…{row.runId.slice(-8)}</code></span>
                  <span>{row.pipelineId}
                    <time dateTime={row.startedAt} title={new Date(row.startedAt).toLocaleString(locale)}>{new Date(row.startedAt).toLocaleString(locale,
                      { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" })}</time></span>
                </Button>
              </li>)}
            </ol>
            <TablePagination mode="cursor" labels={{ summary: t("page", { page: cursors.length + 1 }), previous: t("previous"), next: t("next") }}
              previous={after ? () => browse(cursors.slice(0, -1)) : undefined}
              next={page.nextAfter ? () => browse([...cursors, page.nextAfter!]) : undefined} />
          </div>}
          {selected ? <Evidence key={selected.runId} row={selected} location={location} visit={visit}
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

function Evidence({ row, location, visit, client, onExpired, onRelated, onCreateRelease, routes, credential, listed }:
  Pick<Props, "location" | "visit" | "onExpired" | "onRelated" | "onCreateRelease" | "routes" | "credential"> &
  { row: ProjectChange; client: Client; listed: boolean }) {
  const t = useTranslations("PipelineConsole");
  const changes = useTranslations("ProjectChanges");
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
  const request = useMemo(() => (signal: AbortSignal) => client.change(project, row, signal), [client, project, row]);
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
  return <>
    {invalid ? <Alert status="warning">{chain(invalid)}</Alert> :
      <RunDetails pending={false} readLog={client.log} onExpired={onExpired}
        review={{ evidence: result.data, stage: selection?.stage, related: () => onRelated(row),
          changeActions: <>
            <Button data-action="change-timing" size="small" variant="secondary" aria-haspopup="dialog"
              onClick={() => setOpen("timing")}>{timing("title")}</Button>
            {asset && <Button data-action="supply-chain" size="small" variant="secondary" aria-haspopup="dialog"
              onClick={() => setOpen("supply")}>{chain("title")}</Button>}
            {source && listed && onCreateRelease && <Button data-action="create-release" size="small" variant="secondary"
              onClick={() => onCreateRelease(source)}>{releases("create")}</Button>}
          </>,
          choose: (stage) => visit({ ...location, selection: { pipelineId: row.pipelineId, runId: row.runId, stage } }),
          openPipeline: listed ? () => visit({ ...location, mode: "pipeline" }, true) : undefined }} />}
    {open === "supply" && <SupplyChainDialog routes={routes} credential={credential} evidence={result.data}
      onExpired={onExpired} close={() => setOpen(undefined)} invalidate={invalidate} />}
    {open === "timing" && <ChangeTimingDialog routes={routes} credential={credential} evidence={result.data}
      onExpired={onExpired} close={() => setOpen(undefined)} invalidate={error => {
        setOpen(undefined); setTimingError(error);
      }} />}
  </>;
}
