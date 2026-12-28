"use client";

import { lazy, Suspense, useEffect, useEffectEvent, useLayoutEffect, useRef, useState } from "react";
import { useTranslations } from "next-intl";
import { Boxes, ClipboardCheck, FileText, GitBranch, GitPullRequest, Plus, RefreshCw, Server, SlidersHorizontal, Tag, Workflow } from "lucide-react";
import { NativeSelect, ContentPage, Card, useTableHistory, Alert, Badge, Button, FormField, Input, Typography } from "@ui/xiak";
import { useExpireEffectiveCredential } from "@/features/auth/application/RoleSessionProvider";
import { HttpProblem } from "@/infrastructure/http/jsonRequest";
import { namePattern, setupClient, type Directory } from "../repositories/provisioning";
import { type ChangeReference, type DeliveryRoutes, installedRoutes } from "../repositories/delivery";
import type { ReviewLink } from "../repositories/releaseFlow";
import type { ReleaseSource } from "../repositories/softwareReleases";
import PipelineConsole from "./PipelineConsole";
import { projectChanges, useChangeNavigation } from "./changeNavigation";
import styles from "./PipelineConsole.module.css";

const ReleaseComposer = lazy(() => import("./ReleaseComposer"));
const ProjectReview = lazy(() => import("./ReleaseComposer").then((module) => ({ default: module.ProjectReview })));
const ProjectChanges = lazy(() => import("./ProjectChanges"));
const ProjectRequirements = lazy(() => import("./ProjectRequirements"));
const PlanPolicyDialog = lazy(() => import("./PlanPolicy"));
const SoftwareReleases = lazy(() => import("./SoftwareReleases"));
type View = "overview" | "pipelines" | "environments";
type WorkspaceProps = {
  back?: { label: string; parentLabel: string; onClick(): void };
  sessionId?: string; subjectId?: string;
  view?: View; changeView?: (view: View) => void;
  routes?: DeliveryRoutes; tenant: string; credential: string; version: string; salesClosed: boolean;
  git: boolean; zot: boolean; hosting: boolean; canProvision: boolean;
};

const pipelinesSlot = Symbol("project pipelines");
type Labels = Pick<Directory, "projects" | "pipelines">;
const optional = ["source-connections", "pipelines"] as const;
type OptionalDirectory = typeof optional[number];
type Collection = "projects" | OptionalDirectory;
type ReadState = "loading" | "ready" | Failure;
const loading = { "source-connections": "loading", pipelines: "loading" } as const;

function labels(directory: Directory): Labels {
  return {
    projects: directory.projects.map(({ id, name }) => ({ id, name })),
    pipelines: directory.pipelines.map(({ id, name, projectId }) => ({ id, name, projectId }))
  };
}

function stop(requests: Map<Collection, AbortController>) {
  for (const controller of requests.values()) controller.abort();
  requests.clear();
}

type Failure = "denied" | "unavailable" | "changed";
const failure = (error: unknown): Failure => error instanceof HttpProblem
  ? error.status === 401 || error.status === 403 ? "denied" : error.status === 409 ? "changed" : "unavailable"
  : "unavailable";

export default function DevOpsWorkspace(props: WorkspaceProps) {
  return <Workspace key={JSON.stringify([props.tenant, props.credential, props.sessionId, props.subjectId, props.routes?.devops, props.routes?.hosting, props.version])} {...props} />;
}

function Workspace({ view = "overview", changeView, back, routes = installedRoutes, tenant, credential, version, salesClosed, git, zot, hosting, canProvision, sessionId, subjectId }: WorkspaceProps) {
  const t = useTranslations("PipelineConsole");
  const changes = useTranslations("ProjectChanges");
  const requirements = useTranslations("Requirements");
  const policy = useTranslations("PlanPolicy");
  const [policyProject, showPolicy] = useState<string>();
  const releases = useTranslations("SoftwareReleases");
  const [distribution, setDistribution] = useState<{ project: string; source?: ReleaseSource }>();
  const [picked, remember] = useState<{ project: string; pipelineId: string }>();
  const [planning, setPlanning] = useState<{ project: string; linked?: ChangeReference }>();
  const { location, visit } = useChangeNavigation(sessionId && JSON.stringify([tenant, sessionId, routes.devops]));
  const composer = useTranslations("ReleaseFlow");
  const [releasePage, setReleasePage] = useState<"compose" | "review" | ReviewLink>();
  const reviewTrigger = useRef<HTMLButtonElement>(null);
  const requirementsTrigger = useRef<HTMLButtonElement>(null);
  const focusAfterBack = useRef<"review" | "requirements" | undefined>(undefined);
  useEffect(() => {
    if (!releasePage && !planning && focusAfterBack.current) {
      (focusAfterBack.current === "review" ? reviewTrigger : requirementsTrigger).current?.focus();
      focusAfterBack.current = undefined;
    }
  }, [releasePage, planning]);
  const expire = useExpireEffectiveCredential();
  const history = useTableHistory<string, Labels>(
    pipelinesSlot, true, JSON.stringify([tenant, sessionId, subjectId, routes.devops, version]));
  const [verified, setDirectory] = useState<Directory>();
  const [preview, setPreview] = useState(history.display);
  const [refreshing, setRefreshing] = useState(false);
  const [problem, setProblem] = useState<Failure>();
  const [status, setStatus] = useState<Record<OptionalDirectory, ReadState>>(loading);
  const [currentProject, setProject] = useState(history.position);
  const project = location?.project ?? currentProject ?? "";
  const [adding, setAdding] = useState(false);
  const [name, setName] = useState("");
  const [opening, setOpening] = useState(false);
  const action = useRef<AbortController | null>(null);
  const pending = useRef(new Map<Collection, AbortController>());

  function clearSelection() {
    remember(undefined);
    setDistribution(undefined);
    setPlanning(undefined);
    showPolicy(undefined);
    setReleasePage(undefined);
    setAdding(false);
    setName("");
    focusAfterBack.current = undefined;
  }
  function invalidate(error: Failure) {
    stop(pending.current);
    action.current?.abort();
    clearSelection();
    visit(undefined);
    setProject(undefined);
    history.forget();
    setPreview(undefined);
    setDirectory(undefined);
    setRefreshing(false);
    setProblem(error);
  }

  // Separate deadlines and ownership. An optional read may outlive a project
  // editor, but may never replace it or settle a later read of the same list.
  function read(kind: Collection) {
    const requests = pending.current;
    requests.get(kind)?.abort();
    const controller = new AbortController();
    const { signal } = controller;
    requests.set(kind, controller);
    const fail = (error: unknown) => {
      if (signal.aborted) return;
      requests.delete(kind);
      controller.abort();
      if (error instanceof HttpProblem && error.status === 401) {
        invalidate("denied");
        expire(credential);
      } else if (kind === "projects") {
        invalidate(failure(error));
      } else {
        if (kind === "pipelines") { remember(undefined); setPreview(undefined); }
        setStatus(previous => ({ ...previous, [kind]: failure(error) }));
      }
    };
    const deadline = setTimeout(() => fail(undefined), 30000);
    signal.addEventListener("abort", () => clearTimeout(deadline), { once: true });
    void setupClient(tenant, credential, signal, routes).resources(kind).then(items => {
      if (signal.aborted) return;
      clearTimeout(deadline);
      requests.delete(kind);
      if (kind === "projects") {
        setProject(previous => previous === undefined ? items[0]?.id :
          items.some(p => p.id === previous) ? previous : "");
        setDirectory({ projects: items, connections: [], pipelines: [] });
        setRefreshing(false);
        for (const key of optional) read(key);
      } else {
        const key = kind === "pipelines" ? "pipelines" : "connections";
        if (key === "pipelines") setPreview(undefined);
        setDirectory(current => current && { ...current, [key]: items });
        setStatus(previous => ({ ...previous, [kind]: "ready" }));
      }
    }, fail);
  }
  const start = useEffectEvent(() => read("projects"));
  useEffect(() => {
    const requests = pending.current;
    start();
    return () => { stop(requests); action.current?.abort(); };
  }, []);

  function retry(kind: OptionalDirectory) {
    setStatus(previous => ({ ...previous, [kind]: "loading" }));
    read(kind);
  }
  function refresh(nextProject?: string) {
    stop(pending.current);
    clearSelection();
    setRefreshing(!!verified);
    setPreview(verified && !nextProject ? labels(verified) : undefined);
    if (nextProject) { history.forget(); setProject(nextProject); }
    setDirectory(undefined);
    setStatus(loading);
    setProblem(undefined);
    read("projects");
  }
  const open = async () => {
    if (salesClosed || refreshing || action.current || !name) return;
    const controller = new AbortController();
    action.current = controller;
    setOpening(true);
    setProblem(undefined);
    const timer = setTimeout(() => { controller.abort(); setProblem("unavailable"); }, 30000);
    controller.signal.addEventListener("abort", () => clearTimeout(timer), { once: true });
    try {
      await setupClient(tenant, credential, controller.signal, routes).openProject(name);
      if (controller.signal.aborted) return;
      if (location) visit(undefined);
      refresh(name);
    } catch (err) {
      if (controller.signal.aborted) return;
      if (err instanceof HttpProblem && [401, 403].includes(err.status)) {
        invalidate("denied");
        if (err.status === 401) expire(credential);
      } else setProblem(failure(err));
    } finally { clearTimeout(timer); action.current = null; setOpening(false); }
  };
  const pipelinesReady = status.pipelines === "ready";
  const connectionsReady = status["source-connections"] === "ready";
  useLayoutEffect(() => {
    if (problem || (status.pipelines !== "loading" && !pipelinesReady)) history.forget();
    else if (verified && pipelinesReady) history.remember(project, labels(verified));
  }, [history, status.pipelines, pipelinesReady, problem, project, verified]);

  // Only the pipeline list may restore cached labels. Never supply the
  // labels to a picker, editor or a restored run as an authorized choice.
  const saved = !problem && !location && view === "pipelines" && status.pipelines === "loading" ? preview : undefined;
  const directory = saved ? { projects: verified?.projects ?? saved.projects, connections: verified?.connections ?? [],
    pipelines: saved.pipelines } : verified;
  const active = Boolean(directory?.projects.length);
  const locked = opening || !verified;
  const selected = verified?.projects.find((p) => p.id === project);
  const pipeline = picked?.project === project ? picked.pipelineId : location?.selection?.pipelineId;
  const removed = !!pipeline && pipelinesReady && !verified?.pipelines.some(p => p.projectId === project && p.id === pipeline);
  function selectProject(id: string) {
    if (location) visit(undefined);
    clearSelection();
    setPreview(undefined);
    setProject(id);
    for (const kind of optional) if (pending.current.has(kind)) read(kind);
  }
  if (distribution?.project === project && selected && verified && pipelinesReady && view !== "environments") {
    return <Suspense fallback={<Card.Loading label={t("loadingWorkspace")} />}>
      <SoftwareReleases key={project} routes={routes} tenant={tenant} project={selected} credential={credential}
        pipelines={verified.pipelines.filter(p => p.projectId === project)} initialPipeline={pipeline}
        source={distribution.source} salesClosed={salesClosed} onExpired={() => expire(credential)}
        onPipeline={(pipelineId) => remember({ project, pipelineId })} onBack={() => setDistribution(undefined)} />
    </Suspense>;
  }
  if (planning?.project === project && selected && view !== "environments") {
    return <Suspense fallback={<Card.Loading label={t("loadingWorkspace")} />}>
      <ProjectRequirements key={project} project={selected} routes={routes} tenant={tenant} credential={credential}
        subjectId={subjectId} salesClosed={salesClosed} linked={planning.linked}
        onBack={() => { if (!location) focusAfterBack.current = "requirements"; setPlanning(undefined); }}
        onExpired={() => expire(credential)} />
    </Suspense>;
  }
  if (location && verified && view !== "environments" && (!selected || location.mode === "changes")) {
    const back = () => { if (selected) setProject(selected.id); visit(undefined, true); };
    if (!selected) return <><Button onClick={back}>{changes("back")}</Button><Alert status="warning">{t("denied")}</Alert></>;
    return <Suspense fallback={<Card.Loading label={t("loadingWorkspace")} />}>
      <ProjectChanges key={project} routes={routes} tenant={tenant} credential={credential} directory={verified}
        onCreateRelease={salesClosed || !pipelinesReady ? undefined : source => setDistribution({ project, source })}
        onRelated={({ pipelineId, runId, inputDigest }) => setPlanning({ project, linked: { pipelineId, runId, inputDigest } })}
        location={location} visit={visit} onBack={back} onExpired={() => expire(credential)} />
    </Suspense>;
  }
  if (releasePage && verified && selected && view !== "environments" && (releasePage === "review" || pipelinesReady)) {
    return <Suspense fallback={<Card.Loading label={t("loadingWorkspace")} />}>
      {releasePage === "review" ?
        <ProjectReview key={project} project={selected} routes={routes} credential={credential} salesClosed={salesClosed}
          onExpired={expire} onBack={() => { focusAfterBack.current = "review"; setReleasePage(undefined); }}
          onCompose={pipelinesReady ? setReleasePage : undefined} /> :
        <ReleaseComposer key={project} routes={routes} credential={credential} project={selected} tenant={tenant}
          pipelines={verified.pipelines.filter((p) => p.projectId === project)} salesClosed={salesClosed}
          reviewLink={releasePage === "compose" ? undefined : releasePage}
          onExpired={expire} onBack={() => setReleasePage(releasePage === "compose" ? undefined : "review")} />}
    </Suspense>;
  }
  const connected = connectionsReady && Boolean(verified?.connections.length);
  const linked = routes.devops !== installedRoutes.devops;
  const products = [[GitBranch, "Gitea", git, linked], [Boxes, "Zot", zot, linked], [Server, t("hosting"), hosting, false]] as const;
  const resources = <Card.Facts layout="summary" className={styles.resources}>
      {products.map(([Icon, name, present, connection]) => {
        const available = connection ? connected : present;
        return <div key={name}>
          <dt><Icon aria-hidden />{name}</dt>
          <dd><Badge status={available ? "success" : "neutral"}>
            {t(connection ? !connectionsReady ? "unconfirmed" : connected ? "connected" : "notConnected" : present ? "installed" : "notInstalled")}</Badge></dd>
        </div>;
      })}
    </Card.Facts>;
  return <div className={styles.workspace} data-project-directory={verified ? "ready" : problem ?? "loading"}>
    <ContentPage.Heading title={changeView ? "DevOps" : t(`views.${view}`)} back={back} actions={<div className={styles.productActions}>
      <span title={version}>{version}</span>
      <Button variant="ghost" iconOnly aria-label={t("reloadResources")} title={t("reloadResources")}
        loading={refreshing && "rotate"} disabled={opening || refreshing || (!verified && !problem)} onClick={() => refresh()}><RefreshCw aria-hidden /></Button>
    </div>} />
    {changeView && active && <nav className={styles.tabs} aria-label={t("workspaceNav")}>
      {(["overview", "pipelines", "environments"] as const).map((tab) => <Button type="button"
        key={tab} variant="ghost" aria-current={view === tab ? "page" : undefined}
        onClick={() => { if (location) { setProject(project); visit(undefined); } changeView(tab); }}>{t(`views.${tab}`)}</Button>)}
    </nav>}
    {directory && active && view !== "environments" && <div className={styles.masthead}>
      <div className={styles.project}>
        <FormField label={t("project")}><NativeSelect className={styles.select} name="project" value={project}
          disabled={locked} onChange={(event) => selectProject(event.currentTarget.value)}>
          {!project && <option value="" disabled>{t("pickProject")}</option>}
          {directory.projects.map((item) => <option key={item.id} value={item.id}>{item.name}{item.name !== item.id ? " · " + item.id : ""}</option>)}
        </NativeSelect></FormField>
        <div className={styles.line}>
          {pipelinesReady && selected && <Typography.Text tone="muted">{t("pipelineCount", { count: directory.pipelines.filter((item) => item.projectId === project).length })}</Typography.Text>}
          {!salesClosed && <Button variant="ghost" disabled={locked} aria-expanded={adding} aria-label={t("addProject")}
            title={t("addProject")} onClick={() => setAdding(!adding)}>
            <Plus aria-hidden /><span>{t("addProject")}</span></Button>}
        </div>
      </div>
      {project && <div className={styles.projectActions}>
        <Button ref={requirementsTrigger} data-action="requirements" size="small" variant="secondary"
          disabled={locked} onClick={() => setPlanning({ project })}>
          <FileText aria-hidden />{requirements("title")}</Button>
        <Button data-action="project-changes" size="small" variant="secondary" disabled={locked}
          onClick={() => visit(location ? { ...location, mode: "changes" } : projectChanges(project), true)}>
          <GitPullRequest aria-hidden />{changes("title")}</Button>
        <Button data-action="software-releases" size="small" variant="secondary" disabled={locked || !pipelinesReady}
          onClick={() => setDistribution({ project })}><Tag aria-hidden />{releases("heading")}</Button>
        <Button data-action="compose" size="small" variant="secondary" disabled={locked || !pipelinesReady}
          onClick={() => setReleasePage("compose")}><Workflow aria-hidden />{composer("title")}</Button>
        <Button ref={reviewTrigger} data-action="project-review" size="small" variant="secondary"
          disabled={locked} onClick={() => setReleasePage("review")}>
          <ClipboardCheck aria-hidden />{composer("review.title")}</Button>
        <Button data-action="plan-policy" size="small" variant="secondary" aria-haspopup="dialog"
          disabled={locked} onClick={() => showPolicy(project)}>
          <SlidersHorizontal aria-hidden />{policy("title")}</Button>
      </div>}
    </div>}
    {selected && policyProject === selected.id && view !== "environments" && <Suspense fallback={<Card.Loading label={policy("loading")} />}>
      <PlanPolicyDialog key={selected.id} project={selected} routes={routes} tenant={tenant} credential={credential}
        salesClosed={salesClosed} onExpired={() => { invalidate("denied"); expire(credential); }}
        onClose={() => showPolicy(undefined)} />
    </Suspense>}
    {!active && resources}
    {salesClosed && <Alert status="warning">{t("closed")}</Alert>}
    {problem && <Alert status="warning">{t(problem)}</Alert>}
    {!problem && !directory && <Card.Loading label={t("loadingWorkspace")} />}
    {directory && <>
      {verified && (!active || (adding && view !== "environments")) && !salesClosed && <form className={styles.activation} onSubmit={(e) => { e.preventDefault(); void open(); }}>
        <Typography.Title as="h3" level={3}>{t(active ? "addProject" : "activateProduct")}</Typography.Title>
        <Typography.Text tone="muted">{t(active ? "nameHint" : "activateHint")}</Typography.Text>
        <div className={styles.lookup}>
          <FormField label={t("projectName")}><Input name="project-name" pattern={namePattern} maxLength={63} autoComplete="off"
            value={name} placeholder="commerce" required disabled={locked} onChange={(e) => setName(e.currentTarget.value)} /></FormField>
          <Button type="submit" disabled={!name || refreshing} loading={opening}>{t(active ? "createProject" : "openProduct")}</Button>
        </div>
      </form>}
      {verified && optional.map(kind => {
        const state = status[kind];
        const label = t(kind === "pipelines" ? "pipeline" : "connection");
        if (state === "ready") return <span hidden key={kind} data-directory={kind} data-state={state} />;
        if (state === "loading") return <Typography.Text key={kind} data-directory={kind} data-state={state} tone="muted" role="status">
          {t("readingDirectory", { label })}</Typography.Text>;
        return <Alert key={kind} status="warning" data-directory={kind} data-state={state}>
          <div className={styles.line}><span>{label} · {t(state === "unavailable" ? "directoryUnavailable" : state)}</span>
            <Button size="small" variant="secondary" data-retry-directory={kind} disabled={opening}
              aria-label={t("retryDirectory", { label })} onClick={() => retry(kind)}>{t("retryRead")}</Button>
          </div>
        </Alert>;
      })}
      {verified && active && connectionsReady && !connected && <Typography.Text tone="muted">{t("noProjectConnection")}</Typography.Text>}
      {removed && <Alert status="warning">{t("missing")}</Alert>}
      {active && project && <PipelineConsole restoring={!verified} pipelinesPending={!pipelinesReady}
        view={view} routes={routes} key={JSON.stringify([view, project, location?.selection?.runId])} tenant={tenant} credential={credential} project={project}
        initialPipeline={removed || !pipelinesReady ? undefined : pipeline} onPipeline={(pipelineId) => remember({ project, pipelineId })}
        entry={pipelinesReady && !removed && location?.mode === "pipeline" && view !== "environments" ? location.selection ?? undefined : undefined}
        directory={directory} canCreate={!!verified && connected && (linked || git && zot) && !salesClosed && pipelinesReady} salesClosed={salesClosed} hosting={hosting} canProvision={canProvision}
        onCreated={(item) => {
          setDirectory(current => current && !current.pipelines.some(p => p.id === item.pipelineId)
            ? { ...current, pipelines: [...current.pipelines, { name: item.pipelineId, id: item.pipelineId, projectId: item.projectId }] } : current);
        }} />}
    </>}
    {active && view !== "pipelines" && resources}
  </div>;
}
