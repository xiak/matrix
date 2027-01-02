"use client";

import { lazy, Suspense, useEffect, useEffectEvent, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { createPortal } from "react-dom";
import { useLocale, useTranslations } from "next-intl";
import { Boxes, ChevronDown, ChevronRight, GitBranch, Server } from "lucide-react";
import { RefreshIcon, RefreshButton, NativeSelect, Alert, Badge, Button, Card, CreateButton, DelayedSpinner, EmptyState, ExpandableFilters, FormField, LoadingNotice, PageHeader, TableToolbar, Typography } from "@ui/xiak";
import { useExpireEffectiveCredential } from "@/features/auth/application/RoleSessionProvider";
import { HttpProblem } from "@/infrastructure/http/jsonRequest";
import { type DeliveryRoutes, deliveryClient, pipelineID, type Timeline, type WorkbenchRun } from "../repositories/delivery";
import type { ChangeSelection } from "./changeNavigation";
import { useDirectorySearch } from "./DirectoryTable";
import { PipelineSetup } from "./PipelineSetup";
import { registrationClient } from "../repositories/registration";
import { setupClient, pause, type Directory, type Location } from "../repositories/provisioning";
import styles from "./PipelineConsole.module.css";

// The project and pipeline pickers belong to the same render. Only the
// selected pipeline's details and applicable grants depend on a timeline.
const DeliveryWorkbench = lazy(() => import("./DeliveryWorkbench").then(m => ({ default: m.DeliveryWorkbench })));
const ChangeTimingDialog = lazy(() => import("./ChangeTiming").then(m => ({ default: m.ChangeTimingDialog })));
const HostingObserver = lazy(() => import("./HostingObserver").then(m => ({ default: m.HostingObserver })));
const HostingPermissions = lazy(() => import("./HostingPermissions").then(m => ({ default: m.HostingPermissions })));
const DeliveryDelegation = lazy(() => import("./ExecutorDelegation").then(m => ({ default: m.DeliveryDelegation })));
const PairedGrants = lazy(() => import("./ExecutorDelegation").then(m => ({ default: m.PairedGrants })));
const RouteHosting = lazy(() => import("./ExecutorDelegation").then(m => ({ default: m.RouteHosting })));

type Props = {
  commandSlot?: HTMLDivElement | null; sample?: ReactNode;
  restoring?: boolean;
  pipelinesPending?: boolean;
  initialPipeline?: string; onPipeline?(pipelineId: string): void;
  view?: "overview" | "pipelines" | "environments"; routes: DeliveryRoutes; tenant: string; credential: string; directory: Directory; project: string; canCreate: boolean;
  hosting: boolean; canProvision: boolean; salesClosed: boolean;
} & (
  | { entry: ChangeSelection; entryBack: { label: string; onClick(): void }; onCreated?: never }
  | { entry?: never; entryBack?: never; onCreated(value: Timeline): void }
);

export default function PipelineConsole(props: Props) {
  return <Workspace key={JSON.stringify([props.tenant, props.credential, props.routes.devops, props.project])} {...props} />;
}

type Notice = "changed" | "denied" | "unavailable" | "invalid" | "missing";

function Workspace({ view = "overview", commandSlot, sample, restoring, pipelinesPending, routes, tenant, credential, directory, project, canCreate, hosting, canProvision, salesClosed, onCreated, entry, entryBack, initialPipeline, onPipeline }: Props) {
  const t = useTranslations("PipelineConsole");
  const locale = useLocale();
  const expire = useExpireEffectiveCredential();
  const client = useMemo(() => deliveryClient(tenant, credential, routes), [tenant, credential, routes]);
  const readIssue = useMemo(() => entry && ((flow: WorkbenchRun["flow"], signal: AbortSignal) =>
    client.runIssue({ scope: { tenantId: tenant }, projectId: project, pipelineId: entry.pipelineId, flow }, signal)),
  [client, tenant, project, entry]);
  const [creating, setCreating] = useState<"create" | "manage">();
  const createButton = useRef<HTMLButtonElement>(null);
  const manageButton = useRef<HTMLButtonElement>(null);
  const openedFrom = useRef<typeof creating>(undefined);
  useLayoutEffect(() => {
    if (!creating && openedFrom.current) {
      (openedFrom.current === "manage" ? manageButton : createButton).current?.focus();
    }
    openedFrom.current = creating;
  }, [creating]);
  const [query, choose] = useState(entry?.pipelineId ?? initialPipeline ?? "");
  function setQuery(pipeline: string) { choose(pipeline); onPipeline?.(pipeline); }
  const [result, setResult] = useState<Timeline>();
  const [inspection, inspect] = useState<WorkbenchRun>();
  const [notice, setNotice] = useState<Notice>();
  const [expanded, setExpanded] = useState<boolean>();
  const [operation, setOperation] = useState<"read" | "write" | undefined>();
  const pending = !!operation;
  const active = useRef<AbortController | null>(null);
  useEffect(() => () => active.current?.abort(), []);
  useLayoutEffect(() => { if (restoring) active.current?.abort(); }, [restoring]);
  // A directory refresh keeps inert list rows, never an active operation or
  // a result from the previous permission check.
  if (restoring && (query || pending || creating || notice || result)) {
    choose("");
    setOperation(undefined);
    setCreating(undefined);
    setNotice(undefined);
    setResult(undefined);
    setExpanded(undefined);
  }
  const openEntry = useEffectEvent((pipeline: string) => { void load(pipeline); });
  useEffect(() => { if (entry && !restoring && !pipelinesPending) openEntry(entry.pipelineId); }, [entry, restoring, pipelinesPending]);
  const date = (value: string) => new Date(value).toLocaleString(locale, { dateStyle: "medium", timeStyle: "medium" });
  function clear() {
    active.current?.abort();
    inspect(undefined);
    setOperation(undefined);
    setExpanded(undefined);
    setResult(undefined);
    setNotice(undefined);
  }
  async function load(selected = query) {
    if (!pipelineID.test(selected) || !directory.pipelines.some((p) => p.id === selected && p.projectId === project)) { clear(); setNotice("invalid"); return; }
    active.current?.abort();
    const request = new AbortController();
    active.current = request;
    const timeout = setTimeout(() => {
      request.abort();
      if (active.current === request) { clear(); setNotice("unavailable"); }
    }, 15000);
    setOperation("read");
    setNotice(undefined);
    if (result?.pipelineId !== selected) { setResult(undefined); setExpanded(undefined); }
    if (entry) inspect(undefined);
    try {
      const page = await client.timeline(selected, project, request.signal);
      if (!request.signal.aborted) setResult(page);
    } catch (e) {
      if (request.signal.aborted) return;
      setResult(undefined);
      const status = e instanceof HttpProblem ? e.status : 0;
      if (status === 401) expire(credential);
      setNotice(status === 401 || status === 403 ? "denied" : status === 404 ? "missing" : "unavailable");
    } finally {
      clearTimeout(timeout);
      if (active.current === request && !request.signal.aborted) setOperation(undefined);
    }
  }
  async function toggle() {
    if (!result?.executor || pending) return;
    active.current?.abort();
    const request = new AbortController();
    active.current = request;
    const timeout = setTimeout(() => {
      request.abort();
      if (active.current === request) { clear(); setNotice("unavailable"); }
    }, 15000);
    setNotice(undefined);
    setOperation("write");
    try {
      const executor = await setupClient(tenant, credential, request.signal, routes).toggle(result);
      if (request.signal.aborted) return;
      // Only the workbench can project a changed executor onto pending stages.
      const updated = result.flows.length
        ? await client.timeline(result.pipelineId, project, request.signal)
        : { ...result, executor };
      if (!request.signal.aborted) setResult(updated);
    } catch (error) {
      if (request.signal.aborted) return;
      setResult(undefined);
      const status = error instanceof HttpProblem ? error.status : 0;
      if (status === 401) expire(credential);
      setNotice(status === 401 || status === 403 ? "denied" : status === 409 ? "changed" : "unavailable");
    } finally {
      clearTimeout(timeout);
      if (active.current === request && !request.signal.aborted) setOperation(undefined);
    }
  }
  async function restore(runId: string) {
    if (!result || pending || result.deliveries[0]?.candidate.runId !== runId) return;
    active.current?.abort();
    const request = new AbortController();
    active.current = request;
    const { signal } = request;
    setNotice(undefined);
    setOperation("write");
    const timeout = setTimeout(() => {
      request.abort();
      if (active.current === request) { clear(); setNotice("unavailable"); }
    }, 150000);
    try {
      const receipt = await registrationClient(tenant, credential, signal, routes).rollback(result, runId);
      if (!signal.aborted) setResult({ ...result, rollbackRequest: receipt });
      for (let i = 0; i < 78; i++) {
        await pause(signal);
        const page = await client.timeline(result.pipelineId, project, signal);
        if (signal.aborted) return;
        setResult(page);
        if (page.deliveries[0]?.candidate.runId !== receipt.runId ||
            ["ROLLED_BACK","ROLLBACK_FAILED"].includes(page.deliveries[0].phase)) break;
      }
    } catch (error) {
      if (signal.aborted) return;
      setResult(undefined);
      const status = error instanceof HttpProblem ? error.status : 0;
      if (status === 401) expire(credential);
      setNotice(status === 401 || status === 403 ? "denied" : status === 409 ? "changed" : "unavailable");
    } finally {
      clearTimeout(timeout);
      if (active.current === request && !signal.aborted) setOperation(undefined);
    }
  }
  if (creating) return <PipelineSetup routes={routes} project={project} connections={directory.connections}
    projectName={directory.projects.find(item => item.id === project)?.name ?? project}
    backLabel={t("returnTo", { page: t(view === "overview" ? "projectWorkspace" : `views.${view}`) })}
    hosting={hosting} canProvision={canProvision} salesClosed={salesClosed} manage={creating === "manage"}
    tenant={tenant} credential={credential} onClose={() => setCreating(undefined)}
    onReady={(value) => { onCreated?.(value); setQuery(value.pipelineId); setCreating(undefined); setResult(value); }} />;
  const pipelines = directory.pipelines.filter((p) => p.projectId === project);
  const environments = view === "environments";
  const slot = result?.executor;
  const showConfig = expanded ?? (!slot?.ready || !result?.flows.length);
  const commands = <>
    <Button type="button" ref={manageButton} size="small" variant="ghost" disabled={restoring || !directory.connections.length}
      aria-label={t("manage")} title={t("manage")} data-compact-action={view === "pipelines" || undefined}
      onClick={() => { clear(); setCreating("manage"); }}>
      {view === "pipelines" ? <><Server aria-hidden /><span>{t("manage")}</span></> :
        <><span className={styles.full}>{t("manage")}</span><span className={styles.compact}>{t("poolShort")}</span></>}
    </Button>
    {!environments && <CreateButton ref={createButton} label={t("create")} disabled={restoring || !canCreate || !directory.connections.length}
      onClick={() => { clear(); setCreating("create"); }} />}
  </>;
  const hint = (environments || !pipelinesPending) && <Typography.Text tone="muted">{t(environments ? "environmentHint" :
    pipelines.length ? "scope" : canCreate ? "firstPipeline" : "noPipeline")}</Typography.Text>;
  return <Card variant="plain" className={styles.panel} aria-label={t("title")} aria-busy={pending || !!restoring}>
    {entry ? <PageHeader title={pipelines.find(item => item.id === entry.pipelineId)?.name ?? entry.pipelineId}
      back={entryBack} context={<bdi>{directory.projects.find(item => item.id === project)?.name} · {entry.pipelineId}</bdi>}
      actions={<RefreshButton label={t("refresh")} refreshing={operation === "read"} disabled={pending}
        onClick={() => void load(entry.pipelineId)} />} /> : view === "overview" ? <div className={styles.header}>
      {pipelines.length > 0 ? <form className={styles.lookup} onSubmit={(e) => { e.preventDefault(); if (!pending && !restoring) void load(); }}>
        <FormField label={t("pipeline")}><NativeSelect className={styles.select} name="pipeline" required disabled={restoring} value={query}
          onChange={(e) => { clear(); setQuery(e.currentTarget.value); }}>
          <option value="">{t("pickPipeline")}</option>
          {pipelines.map((item) =>
            <option key={item.id} value={item.id}>{item.name}{item.name !== item.id ? " · " + item.id : ""}</option>)}
        </NativeSelect></FormField>
        {result ? <RefreshButton type="submit" label={t("refresh")} refreshing={operation === "read"} disabled={pending || restoring || !query} /> :
          <Button variant="secondary" type="submit" disabled={pending || restoring || !query}>
            <ChevronRight aria-hidden />{t("open")}
          </Button>}
      </form> :
        <div><Typography.Title as="h2" level={3}>{t("title")}</Typography.Title>{hint}</div>}
      <div className={styles.actions}>{commands}</div>
    </div> : <>
      {commandSlot === undefined ? <PageHeader title={t(`views.${view}`)} actions={commands} />
        : commandSlot && createPortal(commands, commandSlot)}
      {(hint || sample) && (environments ? !hosting : !pipelines.length) &&
        <TableToolbar variant="plain" controls={hint} tools={sample} />}
    </>}
    {environments && hosting && !restoring && <DeploymentTargets hint={hint} routes={routes} tenant={tenant} credential={credential} />}
    {view === "overview" && !query && !restoring && !pipelinesPending && pipelines.length > 0 &&
      <div className={styles.shortcuts} role="group" aria-label={t("quickAccess")}>
        {pipelines.slice(0, 3).map(item => <Button key={item.id} variant="secondary" data-pipeline-shortcut={item.id}
          disabled={pending} onClick={() => { setQuery(item.id); void load(item.id); }}>
          <GitBranch aria-hidden />
          <span>{item.name}{item.id !== item.name && <code>{item.id}</code>}</span>
          <ChevronRight aria-hidden />
        </Button>)}
      </div>}
    {view === "pipelines" && pipelines.length > 0 &&
      <PipelineDirectory pipelines={pipelines} hint={hint} sample={sample}>{item => {
        const selected = result?.pipelineId === item.id;
        const busy = operation === "read" && query === item.id;
        return <Button key={item.id} variant="ghost" block className={styles.pipelineRow} data-pipeline-row={item.id}
          aria-current={selected || undefined} aria-description={t(selected ? "refresh" : "open")}
          aria-busy={busy || undefined} aria-disabled={pending || undefined} disabled={restoring || pipelinesPending}
          onClick={() => {
            if (pending) return;
            setQuery(item.id);
            void load(item.id);
          }}>
          <GitBranch aria-hidden />
          <span><strong>{item.name}</strong>{item.id !== item.name && <> <code>{item.id}</code></>}</span>
          {selected ? <RefreshIcon /> : busy ? <DelayedSpinner fallback={<ChevronRight aria-hidden />} /> : <ChevronRight aria-hidden />}
        </Button>;
      }}</PipelineDirectory>}
    {pending && (result ? <LoadingNotice label={t("loading")} /> : <Card.Loading label={t("loading")} />)}
    {notice && <Alert status="warning">{t(notice)}</Alert>}
    {result && <Suspense fallback={<Card.Loading label={t("loading")} />}>
      {!entry && <div className={styles.context}>
        <strong>{result.projectId} / {result.pipelineId}</strong>
        {result.deploymentHeld ? <Badge status="info">{t("JOINT_RELEASE_PENDING")}</Badge> :
          result.deliveries[0]?.phase !== "BUILT" && result.deliveries[0]?.phase !== "PUBLISHING" && (!slot || slot.ready) &&
            <Badge status={result.enrollment ? "success" : "neutral"}>{result.enrollment ? t("enabled") : t("disabled")}</Badge>}
        {result.enrollment?.target && <div className={styles.hostingActions}
          key={JSON.stringify([result.pipelineId, result.revisionDigest, result.enrollment.target])}>
          <HostingObserver routes={routes} tenant={tenant} credential={credential} project={project} target={result.enrollment.target}
            pending={pending} salesClosed={salesClosed} />
          <HostingPermissions key={JSON.stringify([result.enrollment.destination, result.deliveries.map(d => [d.phase, d.handoff])])}
            routes={routes} tenant={tenant} credential={credential} timeline={result} pending={pending} salesClosed={salesClosed} />
          {slot && <RouteHosting key={JSON.stringify([slot.id, slot.version, slot.command.profileDigest, result.enrollment])}
            routes={routes} tenant={tenant} credential={credential} timeline={result} pending={pending} salesClosed={salesClosed} />}
          {slot && <PairedGrants key={JSON.stringify([slot.id, slot.version, slot.command.profileDigest,
            result.enrollment, result.deliveries.map(d => [d.phase, d.handoff])])} kind="hosting"
            routes={routes} tenant={tenant} credential={credential} timeline={result} pending={pending} salesClosed={salesClosed} />}
        </div>}
        {slot && <section className={styles.executor} aria-label={t("executor")}>
          <Button variant="ghost" size="small" aria-expanded={showConfig} onClick={() => setExpanded(!showConfig)}>
            <span title={slot.id}>{slot.id}</span><ChevronDown aria-hidden />
          </Button>
          <Badge status={slot.ready ? "success" : "warning"}>{slot.command.paused ? t("paused") : !slot.online ? t("offline") : slot.ready ? t("ready") : t("connecting")}</Badge>
          <DeliveryDelegation routes={routes} tenant={tenant} credential={credential} timeline={result} pending={pending} salesClosed={salesClosed} />
          <Button size="small" variant="secondary" disabled={pending || (slot.command.paused && !slot.online)}
            aria-label={slot.command.paused ? t("resume") : t("pause")} onClick={() => void toggle()}>
            <span className={styles.full}>{slot.command.paused ? t("resume") : t("pause")}</span>
            <span className={styles.compact}>{slot.command.paused ? t("resumeShort") : t("pauseShort")}</span>
          </Button>
        </section>}
      </div>}
      {!entry && slot && result.enrollment && showConfig && <div className={styles.config}>
        <div className={styles.binding}><code>go build {slot.command.package || "."}</code><span>→ Zot · {result.enrollment.destination.repository}</span>
          {result.enrollment.target && <span>→ {result.enrollment.target.applicationId} / {result.enrollment.target.deploymentId} / {result.enrollment.target.component}</span>}
          <time dateTime={slot.lastSeen}>{t("heartbeat")} {date(slot.lastSeen)}</time></div>
        <div>{t("pipelineRevision")} · <code>{result.revisionDigest}</code></div>
        <Typography.Text tone="muted">{slot.command.paused ? t("pauseHint") : slot.ready ? t("nextMR") : t("refreshHint")}</Typography.Text>
      </div>}
      <DeliveryWorkbench key={result.pipelineId} timeline={result} pending={pending}
        entry={entry} readIssue={readIssue}
        inspectRun={flow => inspect({ scope: { tenantId: tenant }, projectId: project, pipelineId: result.pipelineId, flow })}
        onRollback={restore} readLog={client.log} onExpired={() => { clear(); expire(credential); }} />
      {inspection && !pending && result.flows.includes(inspection.flow) && <Suspense fallback={null}>
        <ChangeTimingDialog routes={routes} credential={credential} evidence={inspection} close={() => inspect(undefined)}
          onExpired={() => { clear(); expire(credential); }} invalidate={error => { clear(); setNotice(error); }} />
      </Suspense>}
      {!entry && <><h3><Boxes aria-hidden />{t("artifacts")}</h3>
      {!result.artifacts.length && <p>{t("noArtifact")}</p>}
      {result.artifacts.map((version) => <details key={version.id}>
        <summary><strong>{version.input.destination.repository}</strong> · <code>{version.manifestDigest.slice(0, 23)}</code></summary>
        <dl className={styles.properties}>
          <dt>{t("digest")}</dt><dd>{version.manifestDigest}</dd>
          <dt>{t("merge")}</dt><dd>{version.input.mergeCommit}</dd>
          <dt>{t("run")}</dt><dd>{version.input.runId}</dd>
          <dt>{t("version")}</dt><dd>{version.id}</dd>
        </dl>
      </details>)}</>}
    </Suspense>}
  </Card>;
}

// Keep directory keystrokes out of the active run graph and the log stream.
function PipelineDirectory({ pipelines, hint, sample, children }: {
  pipelines: Directory["pipelines"]; hint: ReactNode; sample: ReactNode;
  children(item: Directory["pipelines"][number]): ReactNode;
}) {
  const t = useTranslations("PipelineConsole");
  const { search, matches, empty } = useDirectorySearch("pipeline-search", t("searchPipelines"));
  const visible = pipelines.filter(item => matches(item.name, item.id));
  return <>
    <TableToolbar variant="plain" status={hint} tools={sample}
      expandableSearch={pipelines.length > 1 || search.value ? search : undefined} />
    {visible.length ? <div className={styles.directory} role="group" aria-label={t("views.pipelines")}>
      {visible.map(children)}
    </div> : <EmptyState compact {...empty} />}
  </>;
}

function DeploymentTargets({ routes, tenant, credential, hint }: Pick<Props, "routes" | "tenant" | "credential"> & { hint: ReactNode }) {
  const t = useTranslations("PipelineConsole");
  const expire = useExpireEffectiveCredential();
  const [targets, setTargets] = useState<Location[]>();
  const { search, matches, empty } = useDirectorySearch("target-search", t("searchTargets"));
  const collection = useTranslations("Collection");
  const [application, selectApplication] = useState("");
  const applications = useMemo(() => [...new Set(targets?.map(item => item.applicationId))], [targets]);
  const filter = applications.length > 1 && applications.includes(application) ? application : "";
  const [problem, setProblem] = useState<Notice>();
  useEffect(() => {
    const controller = new AbortController();
    const timer = setTimeout(() => { controller.abort(); setProblem("unavailable"); }, 30000);
    void registrationClient(tenant, credential, controller.signal, routes).targets().then((values) => {
      if (!controller.signal.aborted) setTargets(values);
    }).catch((error) => {
      if (controller.signal.aborted) return;
      if (error instanceof HttpProblem && error.status === 401) expire(credential);
      setProblem(error instanceof HttpProblem && [401, 403].includes(error.status) ? "denied" : "unavailable");
    }).finally(() => clearTimeout(timer));
    return () => { clearTimeout(timer); controller.abort(); };
  }, [credential, expire, routes, tenant]);
  const visible = targets?.filter(item => (!filter || item.applicationId === filter) && matches(item.applicationId, item.deploymentId, item.component));
  return <>
    <TableToolbar variant="plain" status={hint} expandableSearch={(targets?.length ?? 0) > 1 ? search : undefined}
      pageActions={applications.length > 1 && <ExpandableFilters label={collection("filters")} filter={{
        id: "application", label: t("applicationId"), value: filter, defaultValue: "", onChange: selectApplication,
        options: [{ value: "", label: t("allApplications") }, ...applications.map(value => ({ value, label: value }))]
      }} />} />
    {problem ? <Alert status="warning">{t(problem)}</Alert> :
      !targets ? <Card.Loading label={t("loadingWorkspace")} /> :
      !targets.length ? <p>{t("noTargets")}</p> : !visible?.length ? <EmptyState compact {...empty} /> :
      <section aria-label={t("hosting")}>
        {visible.map((item) => <div className={styles.route} key={item.deploymentId + "/" + item.component}>
          <strong>{item.applicationId}</strong>
          <code>{item.deploymentId} / {item.component}</code>
          <Badge status="success">{t("generation")} {item.generation}</Badge>
        </div>)}
      </section>}
  </>;
}
