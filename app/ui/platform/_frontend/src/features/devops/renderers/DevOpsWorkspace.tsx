"use client";

import { lazy, Suspense, useEffect, useLayoutEffect, useRef, useState } from "react";
import { useTranslations } from "next-intl";
import { Boxes, ClipboardCheck, FileText, GitBranch, GitPullRequest, Plus, RefreshCw, Server, Tag, Workflow } from "lucide-react";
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

type Failure = "denied" | "unavailable" | "changed";
const failure = (error: unknown): Failure => error instanceof HttpProblem
  ? error.status === 401 || error.status === 403 ? "denied" : error.status === 409 ? "changed" : "unavailable"
  : "unavailable";

export default function DevOpsWorkspace(props: WorkspaceProps) {
  return <Workspace key={JSON.stringify([props.tenant, props.credential, props.sessionId, props.subjectId, props.routes?.devops])} {...props} />;
}

function Workspace({ view = "overview", changeView, back, routes = installedRoutes, tenant, credential, version, salesClosed, git, zot, hosting, canProvision, sessionId, subjectId }: WorkspaceProps) {
  const t = useTranslations("PipelineConsole");
  const changes = useTranslations("ProjectChanges");
  const requirements = useTranslations("Requirements");
  const releases = useTranslations("SoftwareReleases");
  const [distribution, setDistribution] = useState<{ project: string; source?: ReleaseSource }>();
  const [picked, remember] = useState<{ project: string; pipelineId: string }>();
  const [planning, setPlanning] = useState<{ project: string; linked?: ChangeReference }>();
  const { location, visit } = useChangeNavigation(sessionId && JSON.stringify([tenant, sessionId, routes.devops]));
  const composer = useTranslations("ReleaseFlow");
  const [releasePage, setReleasePage] = useState<"compose" | "review" | ReviewLink>();
  const reviewTrigger = useRef<HTMLButtonElement>(null);
  const restoreReviewFocus = useRef(false);
  useEffect(() => {
    if (!releasePage && restoreReviewFocus.current) {
      restoreReviewFocus.current = false;
      reviewTrigger.current?.focus();
    }
  }, [releasePage]);
  const expire = useExpireEffectiveCredential();
  const history = useTableHistory<string, Pick<Directory, "projects" | "pipelines">>(
    pipelinesSlot, true, JSON.stringify([tenant, sessionId, subjectId, routes.devops, version]));
  const [verified, setDirectory] = useState<Directory>();
  const [refreshing, setRefreshing] = useState(false);
  const [problem, setProblem] = useState<Failure>();
  const [partial, setPartial] = useState<{ connections?: Failure; pipelines?: Failure }>({});
  const [currentProject, setProject] = useState(history.position ?? "");
  const project = location?.project ?? currentProject;
  const [adding, setAdding] = useState(false);
  const [name, setName] = useState("");
  const [attempt, setAttempt] = useState(0);
  const [opening, setOpening] = useState(false);
  const action = useRef<AbortController | null>(null);
  useEffect(() => {
    const controller = new AbortController();
    const { signal } = controller;
    const client = setupClient(tenant, credential, signal, routes);
    const deadline = setTimeout(() => { controller.abort(); setDirectory(undefined); setRefreshing(false); setProblem("unavailable"); }, 30000);
    async function read() {
      try {
        const projects = await client.resources("projects");
        const [pools, pipelines] = await Promise.allSettled([
          client.resources("source-connections"), client.resources("pipelines")
        ]);
        if (signal.aborted) return;
        for (const response of [pools, pipelines]) {
          if (response.status === "rejected" && response.reason instanceof HttpProblem && response.reason.status === 401) {
            expire(credential);
            setDirectory(undefined);
            setProblem("denied");
            return;
          }
        }
        setPartial({ connections: pools.status === "rejected" ? failure(pools.reason) : undefined,
          pipelines: pipelines.status === "rejected" ? failure(pipelines.reason) : undefined });
        setProject((id) => projects.some((item) => item.id === id) ? id : projects[0]?.id ?? "");
        setDirectory({ projects, connections: pools.status === "fulfilled" ? pools.value : [],
          pipelines: pipelines.status === "fulfilled" ? pipelines.value : [] });
      } catch (err) {
        if (signal.aborted) return;
        if (err instanceof HttpProblem && err.status === 401) expire(credential);
        setDirectory(undefined);
        setProblem(failure(err));
      } finally {
        clearTimeout(deadline);
        if (!signal.aborted) setRefreshing(false);
      }
    }
    void read();
    return () => { clearTimeout(deadline); controller.abort(); action.current?.abort(); };
  }, [routes, tenant, credential, expire, attempt]);

  const refresh = () => {
    setRefreshing(!!verified);
    setProblem(undefined);
    setAttempt((n) => n + 1);
  };
  const open = async () => {
    if (salesClosed || refreshing || action.current || !name) return;
    const controller = new AbortController();
    action.current = controller;
    setOpening(true);
    setProblem(undefined);
    const timer = setTimeout(() => controller.abort(), 30000);
    try {
      await setupClient(tenant, credential, controller.signal, routes).openProject(name);
      if (controller.signal.aborted) return;
      if (location) visit(undefined);
      setProject(name);
      setAdding(false);
      setName("");
      history.forget();
      setDirectory(undefined);
      setAttempt((n) => n + 1);
    } catch (err) {
      if (err instanceof HttpProblem && err.status === 401) expire(credential);
      if (err instanceof HttpProblem && [401, 403].includes(err.status)) setDirectory(undefined);
      setProblem(failure(err));
    } finally { clearTimeout(timer); action.current = null; setOpening(false); }
  };
  useLayoutEffect(() => {
    if (problem || partial.pipelines || partial.connections) history.forget();
    else if (verified && !refreshing) history.remember(project, {
      projects: verified.projects.map(({ id, name }) => ({ id, name })),
      pipelines: verified.pipelines.map(({ id, name, projectId }) => ({ id, name, projectId }))
    });
  }, [history, partial, problem, project, refreshing, verified]);
  const saved = !problem && !verified && !location && view === "pipelines" ? history.display : undefined;
  const directory = verified ?? (saved ? { ...saved, connections: [] } : undefined);
  const active = Boolean(directory?.projects.length);
  const locked = opening || refreshing || !verified;
  const selected = verified?.projects.find((p) => p.id === project);
  const pipeline = picked?.project === project ? picked.pipelineId : location?.selection?.pipelineId;
  const removed = !!pipeline && !!verified && !verified.pipelines.some(p => p.projectId === project && p.id === pipeline);
  if (distribution?.project === project && selected && directory && view !== "environments") {
    return <Suspense fallback={<Card.Loading label={t("loadingWorkspace")} />}>
      <SoftwareReleases key={project} routes={routes} tenant={tenant} project={selected} credential={credential}
        pipelines={directory.pipelines.filter(p => p.projectId === project)} initialPipeline={pipeline}
        source={distribution.source} salesClosed={salesClosed} onExpired={() => expire(credential)}
        onPipeline={(pipelineId) => remember({ project, pipelineId })} onBack={() => setDistribution(undefined)} />
    </Suspense>;
  }
  if (planning?.project === project && selected && view !== "environments") {
    return <Suspense fallback={<Card.Loading label={t("loadingWorkspace")} />}>
      <ProjectRequirements key={project} project={selected} routes={routes} tenant={tenant} credential={credential}
        subjectId={subjectId} salesClosed={salesClosed} linked={planning.linked}
        onBack={() => setPlanning(undefined)} onExpired={() => expire(credential)} />
    </Suspense>;
  }
  if (location && verified && view !== "environments" && (!selected || location.mode === "changes")) {
    const back = () => { if (selected) setProject(selected.id); visit(undefined, true); };
    if (!selected) return <><Button onClick={back}>{changes("back")}</Button><Alert status="warning">{t("denied")}</Alert></>;
    return <Suspense fallback={<Card.Loading label={t("loadingWorkspace")} />}>
      <ProjectChanges key={project} routes={routes} tenant={tenant} credential={credential} directory={verified}
        onCreateRelease={salesClosed ? undefined : source => setDistribution({ project, source })}
        onRelated={({ pipelineId, runId, inputDigest }) => setPlanning({ project, linked: { pipelineId, runId, inputDigest } })}
        location={location} visit={visit} onBack={back} onExpired={() => expire(credential)} />
    </Suspense>;
  }
  if (releasePage && directory && selected && view !== "environments") {
    return <Suspense fallback={<Card.Loading label={t("loadingWorkspace")} />}>
      {releasePage === "review" ?
        <ProjectReview key={project} project={selected} routes={routes} credential={credential} salesClosed={salesClosed}
          onExpired={expire} onBack={() => { restoreReviewFocus.current = true; setReleasePage(undefined); }}
          onCompose={partial.pipelines ? undefined : setReleasePage} /> :
        <ReleaseComposer key={project} routes={routes} credential={credential} project={selected} tenant={tenant}
          pipelines={directory.pipelines.filter((p) => p.projectId === project)} salesClosed={salesClosed}
          reviewLink={releasePage === "compose" ? undefined : releasePage}
          onExpired={expire} onBack={() => setReleasePage(releasePage === "compose" ? undefined : "review")} />}
    </Suspense>;
  }
  const connected = Boolean(directory?.connections.length);
  const linked = routes.devops !== installedRoutes.devops;
  const products = [[GitBranch, "Gitea", git, linked], [Boxes, "Zot", zot, linked], [Server, t("hosting"), hosting, false]] as const;
  const resources = <Card.Facts layout="summary" className={styles.resources}>
      {products.map(([Icon, name, present, connection]) => {
        const available = connection ? connected : present;
        return <div key={name}>
          <dt><Icon aria-hidden />{name}</dt>
          <dd><Badge status={available ? "success" : "neutral"}>
            {t(connection ? connected ? "connected" : "notConnected" : present ? "installed" : "notInstalled")}</Badge></dd>
        </div>;
      })}
    </Card.Facts>;
  return <div className={styles.workspace}>
    <ContentPage.Heading title={changeView ? "DevOps" : t(`views.${view}`)} back={back} actions={<div className={styles.productActions}>
      <span title={version}>{version}</span>
      <Button variant="ghost" iconOnly aria-label={t("reloadResources")} title={t("reloadResources")}
        loading={refreshing && "rotate"} disabled={opening || refreshing || (!verified && !problem)} onClick={refresh}><RefreshCw aria-hidden /></Button>
    </div>} />
    {changeView && active && <nav className={styles.tabs} aria-label={t("workspaceNav")}>
      {(["overview", "pipelines", "environments"] as const).map((tab) => <Button type="button"
        key={tab} variant="ghost" aria-current={view === tab ? "page" : undefined}
        onClick={() => { if (location) { setProject(project); visit(undefined); } changeView(tab); }}>{t(`views.${tab}`)}</Button>)}
    </nav>}
    {directory && active && view !== "environments" && <div className={styles.masthead}>
      <div className={styles.project}>
        <FormField label={t("project")}><NativeSelect className={styles.select} name="project" value={project}
          disabled={locked} onChange={(event) => { if (location) visit(undefined); setProject(event.currentTarget.value); }}>
          {directory.projects.map((item) => <option key={item.id} value={item.id}>{item.name}{item.name !== item.id ? " · " + item.id : ""}</option>)}
        </NativeSelect></FormField>
        <div className={styles.line}>
          <Typography.Text tone="muted">{t("pipelineCount", { count: directory.pipelines.filter((item) => item.projectId === project).length })}</Typography.Text>
          {!salesClosed && <Button variant="ghost" disabled={locked} aria-expanded={adding} aria-label={t("addProject")}
            title={t("addProject")} onClick={() => setAdding(!adding)}>
            <Plus aria-hidden /><span>{t("addProject")}</span></Button>}
        </div>
      </div>
      {project && <div className={styles.projectActions}>
        <Button data-action="requirements" size="small" variant="secondary"
          disabled={locked} onClick={() => setPlanning({ project })}>
          <FileText aria-hidden />{requirements("title")}</Button>
        <Button data-action="project-changes" size="small" variant="secondary" disabled={locked}
          onClick={() => visit(location ? { ...location, mode: "changes" } : projectChanges(project), true)}>
          <GitPullRequest aria-hidden />{changes("title")}</Button>
        <Button data-action="software-releases" size="small" variant="secondary" disabled={locked || !!partial.pipelines}
          onClick={() => setDistribution({ project })}><Tag aria-hidden />{releases("heading")}</Button>
        <Button data-action="compose" size="small" variant="secondary" disabled={locked || !!partial.pipelines}
          onClick={() => setReleasePage("compose")}><Workflow aria-hidden />{composer("title")}</Button>
        <Button ref={reviewTrigger} data-action="project-review" size="small" variant="secondary"
          disabled={locked} onClick={() => setReleasePage("review")}>
          <ClipboardCheck aria-hidden />{composer("review.title")}</Button>
      </div>}
    </div>}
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
      {partial.connections && <Alert status="warning">{t("connection")} · {t(partial.connections)}</Alert>}
      {partial.pipelines && <Alert status="warning">{t("pipeline")} · {t(partial.pipelines)}</Alert>}
      {verified && active && !partial.connections && !directory.connections.length && <Alert status="warning">{t("noSlots")}</Alert>}
      {active && <PipelineConsole restoring={!!saved || refreshing} view={view} routes={routes} key={JSON.stringify([view, project, location?.selection?.runId, removed, partial.pipelines, partial.connections])} tenant={tenant} credential={credential} project={project}
        initialPipeline={removed ? undefined : pipeline} onPipeline={(pipelineId) => remember({ project, pipelineId })}
        entry={location?.mode === "pipeline" && view !== "environments" ? location.selection ?? undefined : undefined}
        directory={directory} canCreate={!!verified && (linked ? connected : git && zot) && !salesClosed && !partial.pipelines} salesClosed={salesClosed} hosting={hosting} canProvision={canProvision}
        onCreated={(item) => {
          if (verified && !directory.pipelines.some((p) => p.id === item.pipelineId)) setDirectory({ ...directory,
            pipelines: [...directory.pipelines, { name: item.pipelineId, id: item.pipelineId, projectId: item.projectId }] });
        }} />}
    </>}
    {active && view !== "pipelines" && resources}
  </div>;
}
