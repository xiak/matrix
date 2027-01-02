"use client";

import type { InvocationTarget } from "../domain/workflowModel";
import { Fragment, lazy, Suspense, useCallback, useContext, useEffect, useEffectEvent, useLayoutEffect, useMemo, useRef, useState } from "react";
import { useMessages, useTranslations } from "next-intl";
import { ArrowLeftRight, Boxes, ClipboardCheck, FolderKanban, FolderPlus, GitBranch, Server, X } from "lucide-react";
import { NativeSelect, ContentPage, Card, useTableHistory, Alert, Badge, Button, CreateButton, Dialog, FormField, Input, Sider, LoadingNotice,
  ExpandableFilters, PageHeader, Table, defaultTablePageSize, Typography } from "@ui/xiak";
import { DirectoryTable } from "./DirectoryTable";
import { useTableToolbarLabels } from "@/i18n/useTableToolbarLabels";
import { useExpireEffectiveCredential } from "@/features/auth/application/RoleSessionProvider";
import { HttpProblem } from "@/infrastructure/http/jsonRequest";
import { useProjectRead } from "./useProjectRead";
import { projectActions, projectWorkspace, validWorkTarget, setupClient, type Directory, type ResourceChoice } from "../repositories/provisioning";
import { type DeliveryRoutes, installedRoutes, pipelineID } from "../repositories/delivery";
import type { ReviewLink } from "../repositories/releaseFlow";
import type { ReleaseSource } from "../repositories/softwareReleases";
import PipelineConsole from "./PipelineConsole";
import ProjectCreation from "./ProjectCreation";
import { deskPage, taskPage, devOpsMenu, type DevOpsView } from "./devOpsMenu";
import { RiskAlerts, RiskNotice, useRiskInbox, type RiskTarget } from "./RiskInbox";
import { MyWork, type VisitRecord, type WorkView } from "./MyWork";
import { DevOpsWorkspaceLoading } from "./DevOpsWorkspaceLoading";
import { changePage, projectChanges, sameTaskMR, useChangeNavigation, validTaskMR } from "./changeNavigation";
import styles from "./PipelineConsole.module.css";

const ProjectDesk = lazy(() => import("./ProjectDesk"));
const DeliveryInsights = lazy(() => import("./DeliveryInsights"));
const DeploymentWatch = lazy(() => import("./DeploymentWatch"));
const ReleasePlans = lazy(() => import("./ReleasePlans"));
const ReleaseComposer = lazy(() => import("./ReleaseComposer"));
const WorkflowInstances = lazy(() => import("./WorkflowInstances"));
const WorkflowModels = lazy(() => import("./WorkflowModels"));
const ProjectReview = lazy(() => import("./ReleaseComposer").then((module) => ({ default: module.ProjectReview })));
const ProjectChanges = lazy(() => import("./ProjectChanges"));
const DevelopmentTasks = lazy(() => import("./DevelopmentTasks"));
const ProjectRequirements = lazy(() => import("./ProjectRequirements"));
const ProjectRepositories = lazy(() => import("./ProjectRepositories"));
const ModuleUsage = lazy(() => import("./ModuleUsage"));
const TaskMarket = lazy(() => import("./TaskMarket"));
const PlanPolicyDialog = lazy(() => import("./PlanPolicy"));
const SoftwareReleases = lazy(() => import("./SoftwareReleases"));
const interactivePreview = process.env.NODE_ENV === "development" && process.env.NEXT_PUBLIC_MATRIX_DEVOPS_RUN_PREVIEW === "1";
const RunExample = interactivePreview ? lazy(() => import("./PipelineRunPreview")) : null;
type WorkspaceProps = {
  sessionId?: string; subjectId?: string; matrixLogin?: string;
  view?: DevOpsView; changeView?: (view: DevOpsView) => void;
  routes?: DeliveryRoutes; tenant: string; credential: string; version: string; salesClosed: boolean;
  git: boolean; zot: boolean; hosting: boolean; canProvision: boolean;
};

const pipelinesSlot = Symbol("project pipelines");
const recentSlot = Symbol("devops navigation");
const initialProjectList = { query: "", pipelines: "", index: 1, size: defaultTablePageSize };
type Labels = Pick<Directory, "projects" | "pipelines">;
const optional = ["source-connections", "pipelines"] as const;
type OptionalDirectory = typeof optional[number];
type Collection = "projects" | OptionalDirectory;
type ReadState = "idle" | "loading" | "ready" | Failure;
type DirectAccess = "prompt" | "loading" | "ready" | "denied" | "unavailable";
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

function Workspace({ view = "overview", changeView, routes = installedRoutes, tenant, credential, version, salesClosed, git, zot, hosting, canProvision, sessionId, subjectId, matrixLogin }: WorkspaceProps) {
  const publishMenu = useContext(Sider.MenuContext);
  const messages = useMessages();
  const t = useTranslations("PipelineConsole");
  const changes = useTranslations("ProjectChanges");
  const taskLabels = useTranslations("DevelopmentTasks");
  const deskLabels = useTranslations("ProjectWorkspace");
  const usage = useTranslations("ModuleUsage");
  const tasks = useTranslations("TaskMarket");
  const policy = useTranslations("PlanPolicy");
  const pages = useMemo(() => publishMenu ? new Set(devOpsMenu(messages, "", false).items
    .filter(item => !item.routeId).map(item => item.id)) : undefined, [messages, publishMenu]);
  const { position, location, visit, write } = useChangeNavigation(sessionId && JSON.stringify([tenant, sessionId, routes.devops]),
    pages, () => leavePage());
  const [distribution, setDistribution] = useState<{ project: string; source: ReleaseSource }>();
  const [picked, remember] = useState<{ project: string; pipelineId: string }>();
  const planning = useMemo(() => {
    const selected = location?.selection;
    if (!selected?.relatedInput || location?.mode !== "changes") return;
    return { project: location.project, linked: { pipelineId: selected.pipelineId, runId: selected.runId,
      inputDigest: selected.relatedInput, replayId: selected.replay?.runId } };
  }, [location]);
  const composer = useTranslations("ReleaseFlow");
  const [reviewPage, setReleasePage] = useState<"review" | "joint" | "work-release" | ReviewLink>();
  const releasePage = reviewPage ?? (position.tab === "compose" ? "compose" : undefined);
  const [expectedReview, setExpectedReview] = useState<ReviewLink>();
  const reviewTrigger = useRef<HTMLButtonElement>(null);
  const testingTrigger = useRef<HTMLButtonElement>(null);
  const developmentTrigger = useRef<HTMLButtonElement>(null);
  const requirementsTrigger = useRef<HTMLButtonElement>(null);
  const repositoriesTrigger = useRef<HTMLButtonElement>(null);
  const usageTrigger = useRef<HTMLButtonElement>(null);
  const marketTrigger = useRef<HTMLButtonElement>(null);
  const focusAfterBack = useRef<"review" | "requirements" | "development" | "testing" | "repositories" | "market" | "usage" | undefined>(undefined);
  useEffect(() => {
    if (!releasePage && !planning && (!position.tab || position.tab === "projects") && focusAfterBack.current) {
      const triggers = { review: reviewTrigger, development: developmentTrigger, testing: testingTrigger, requirements: requirementsTrigger, repositories: repositoriesTrigger, market: marketTrigger, usage: usageTrigger };
      const trigger = triggers[focusAfterBack.current].current;
      if (trigger?.closest("[inert]")) projectSelect.current?.focus();
      else trigger?.focus();
      focusAfterBack.current = undefined;
    }
  }, [releasePage, planning, position.tab]);
  const expire = useExpireEffectiveCredential();
  const partition = JSON.stringify([tenant, sessionId, subjectId, routes.devops, version]);
  const history = useTableHistory<string, Labels>(pipelinesSlot, true, partition);
  const visits = useTableHistory<VisitRecord[]>(recentSlot, true, partition);
  const [verified, setDirectory] = useState<Directory>();
  // Browser-only samples never enter the authorized directory, history or project picker.
  const [examples, setExamples] = useState<ResourceChoice[]>([]);
  const [direct, setDirect] = useState<DirectAccess>();
  const [lookup, setLookup] = useState("");
  const [switching, setSwitching] = useState(false);
  const projectInput = useRef<HTMLInputElement>(null);
  const projectSelect = useRef<HTMLSelectElement>(null);
  const [commandSlot, setCommandSlot] = useState<HTMLDivElement | null>(null);
  useLayoutEffect(() => {
    if (switching || direct === "denied" || direct === "unavailable") projectInput.current?.focus();
    else if (direct === "ready") projectSelect.current?.focus();
  }, [direct, switching]);
  const [preview, setPreview] = useState(history.display);
  const [refreshing, setRefreshing] = useState(false);
  const [keepProjectFilter, setKeepProjectFilter] = useState(false);
  const [problem, setProblem] = useState<Failure>();
  const [status, setStatus] = useState<Record<OptionalDirectory, ReadState>>(loading);
  const [currentProject, setProject] = useState(history.position);
  const project = location?.project ?? position.project ?? currentProject ?? "";
  const pipelineEntry = location?.mode === "pipeline" ? location.selection : undefined;
  const relatedReturn = useRef<string>(undefined);
  useLayoutEffect(() => {
    if (planning) relatedReturn.current = planning.linked.runId;
    else if (location?.selection?.runId !== relatedReturn.current) relatedReturn.current = undefined;
  }, [planning, location]);
  const restoreRelated = useCallback((button: HTMLButtonElement, runId: string) => {
    if (relatedReturn.current !== runId) return;
    relatedReturn.current = undefined;
    button.focus();
  }, []);
  const pipelineReturn = useRef<string>(undefined);
  useLayoutEffect(() => {
    if (pipelineEntry) pipelineReturn.current = pipelineEntry.runId;
    else if (!location || pipelineReturn.current !== location.selection?.runId) pipelineReturn.current = undefined;
  }, [pipelineEntry, location]);
  const restorePipeline = useCallback((button: HTMLButtonElement, runId: string) => {
    if (pipelineReturn.current !== runId) return;
    pipelineReturn.current = undefined;
    button.focus();
  }, []);
  const restoreAdd = useRef(false);
  const [addTrigger, setAddTrigger] = useState<HTMLButtonElement | null>(null);
  useEffect(() => {
    if (!restoreAdd.current || !addTrigger?.isConnected) return;
    restoreAdd.current = false;
    addTrigger.focus({ preventScroll: true });
  }, [addTrigger]);
  const [projectList, setProjectList] = useState(initialProjectList);
  const projectSearchRef = useRef<HTMLInputElement | HTMLButtonElement>(null);
  const projectSearch = {
    name: "project-search", label: t("searchProjects"), labels: useTableToolbarLabels(), focusRef: projectSearchRef,
    value: projectList.query, onChange: (query: string) => setProjectList(current => ({ ...current, query, index: 1 }))
  };
  const resetProjectSearch = () => {
    setProjectList(current => ({ ...initialProjectList, size: current.size }));
    projectSearchRef.current?.focus({ preventScroll: true });
  };
  const [starter, setStarter] = useState<{ project: string; target: InvocationTarget }>();
  const consumeStarter = useCallback(() => setStarter(undefined), []);
  const [adding, setAdding] = useState(false);
  const projectHome = !!position.home && (refreshing || !!verified?.projects.some(p => p.id === project));
  const managing = position.tab === "projects" && !projectHome;
  const [showExample, showRun] = useState(() => !!RunExample && typeof window !== "undefined" &&
    new URLSearchParams(window.location.search).has("diagram"));
  const returningFromRun = useRef(false);
  const closeRun = () => {
    returningFromRun.current = true;
    showRun(false);
  };
  const restoreRunTrigger = useCallback((button: HTMLButtonElement | null) => {
    if (button && returningFromRun.current) {
      returningFromRun.current = false;
      button.focus();
    }
  }, []);
  const [chooseReview, setChooseReview] = useState(false);
  const tab = position.tab;
  const desk = deskPage(tab);
  const taskView = taskPage(tab);
  const evidence = changePage(tab);
  // Browser history carries only a navigation hint. Reopen through the
  // original task or QA read path with the current tenant and viewer.
  const taskOrigin = position.project === project && position.task && taskPage(position.task.tab) &&
    typeof position.task.id === "string" && /^task-[a-f0-9]{32}$/.test(position.task.id) &&
    (position.task.mr === undefined ? typeof position.task.run === "string" && /^pipeline-run-[a-f0-9]{48}$/.test(position.task.run)
      : position.task.run === undefined && validTaskMR(position.task.mr))
    ? position.task : undefined;
  const inboxTask = position.project === project && position.inbox && validWorkTarget(position.inbox) &&
    taskView === (position.inbox.state === "VERIFY" ? "test-management" : "my-tasks") ? position.inbox : undefined;
  const insight = tab === "alerts" || tab === "risk-register" || tab === "delivery-insights";
  const needsProject = verified ? !position.project && verified.projects.length > 1 || !verified.projects.some(p => p.id === project) : refreshing;
  const planningPage = tab === "requirements" || tab === "jira" || tab === "release-calendar" || tab === "release-plans" ||
    !!planning && planning.project === project;
  const authoring = !!verified && !needsProject && (planningPage ||
    !salesClosed && (tab === "compose" || tab === "node-market" || tab === "task-market"));
  const [grantRevision, refreshGrants] = useState(0);
  const readGrants = useMemo(() => authoring && subjectId && project
    ? (signal: AbortSignal) => projectWorkspace(routes, tenant, credential, subjectId, project, signal) : undefined,
  [authoring, routes, tenant, credential, subjectId, project]);
  const grants = useProjectRead(readGrants, () => { invalidate("denied"); expire(credential); }, undefined, 0, grantRevision);
  const canModel = !!grants?.data?.has(projectActions.ReleaseEdit);
  const mayActivate = !!grants?.data?.has(projectActions.ReleaseActivate);
  const destination = chooseReview ? "project-review" : tab && tab !== "projects" && needsProject ? tab : undefined;
  const [recent, setRecent] = useState<VisitRecord[]>(visits.position ?? []);
  const [workView, setWorkView] = useState<WorkView>({});
  useLayoutEffect(() => {
    if (!verified || direct) return;
    visits.remember(recent.filter(entry => verified.projects.some(p => p.id === entry.project)));
  }, [direct, recent, verified, visits]);
  const [opening, setOpening] = useState(false);
  const pending = useRef(new Map<Collection, AbortController>());
  // A planning deep link can share the pipelines URL. History may change the
  // visible page while the project read is pending.
  const deliveryPage = tab === "projects" ? projectHome : !tab && !pipelineEntry && view !== "overview";
  const deliveryVisible = useRef(deliveryPage);
  useLayoutEffect(() => { deliveryVisible.current = deliveryPage; }, [deliveryPage]);

  const [reminder, targetRisk] = useState<RiskTarget>();
  const inbox = useRiskInbox(routes, tenant, direct ? undefined : subjectId, credential, verified?.projects,
    () => { invalidate("denied"); expire(credential); });

  function clearSelection() {
    targetRisk(undefined);
    setExpectedReview(undefined);
    setChooseReview(false);
    remember(undefined);
    setDistribution(undefined);
    setReleasePage(undefined);
    setAdding(false);
    focusAfterBack.current = undefined;
  }
  function invalidate(error?: Failure) {
    setStarter(undefined);
    setExamples([]);
    setProjectList(initialProjectList);
    stop(pending.current);
    clearSelection();
    visits.forget();
    setRecent([]);
    setWorkView({});
    write(managing ? { tab: "projects" } : {}, false);
    setProject(undefined);
    setDirect(undefined);
    setLookup("");
    setSwitching(false);
    history.forget();
    setPreview(undefined);
    setDirectory(undefined);
    setRefreshing(false);
    setProblem(error);
  }

  // Separate deadlines and ownership. An optional read may outlive a project
  // editor, but may never replace it or settle a later read of the same list.
  function read(kind: Collection, exactId?: string) {
    const requests = pending.current;
    requests.get(kind)?.abort();
    const controller = new AbortController();
    const { signal } = controller;
    requests.set(kind, controller);
    const fail = (error: unknown) => {
      if (signal.aborted) return;
      requests.delete(kind);
      controller.abort();
      const code = error instanceof HttpProblem ? error.status : 0;
      if (code === 401) {
        invalidate("denied");
        expire(credential);
      } else if (kind === "projects" && (exactId || code === 403)) {
        invalidate();
        setDirect(!exactId ? "prompt" : code === 403 || code === 404 ? "denied" : "unavailable");
      } else if (kind === "projects") {
        invalidate(failure(error));
      } else {
        if (kind === "pipelines") { remember(undefined); setPreview(undefined); }
        setStatus(previous => ({ ...previous, [kind]: failure(error) }));
      }
    };
    const deadline = setTimeout(() => fail(undefined), 30000);
    signal.addEventListener("abort", () => clearTimeout(deadline), { once: true });
    const client = setupClient(tenant, credential, signal, routes);
    const result = exactId ? client.projectById(exactId).then(item => [item]) : client.resources(kind);
    void result.then(items => {
      if (signal.aborted) return;
      clearTimeout(deadline);
      requests.delete(kind);
      if (kind === "projects") {
        if (exactId) {
          setDirect("ready");
          setLookup("");
          setProject(exactId);
          setDirectory({ projects: items, connections: [], pipelines: [] });
          setStatus({ "source-connections": "idle", pipelines: "idle" });
          return;
        }
        setProject(previous => previous === undefined ? items[0]?.id :
          items.some(p => p.id === previous) ? previous : "");
        setDirectory({ projects: items, connections: [], pipelines: [] });
        setRefreshing(false);
        // Keep cached rows disabled until the live directory replaces them.
        // An intermediate idle render would discard the rows during refresh.
        if (!publishMenu || deliveryVisible.current) {
          for (const key of optional) read(key);
        } else setStatus({ "source-connections": "idle", pipelines: "idle" });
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
    // A replaced visit (including a replayed mount) must never start an
    // additional directory read before the surviving view takes ownership.
    let current = true;
    queueMicrotask(() => { if (current) start(); });
    return () => { current = false; stop(requests); };
  }, []);

  function retry(kind: OptionalDirectory) {
    setStatus(previous => ({ ...previous, [kind]: "loading" }));
    read(kind);
  }
  const showDelivery = !!verified && !direct && deliveryPage;
  const usesPipelines = managing || destination === "project-review" || !!location || !!evidence || !!distribution ||
    !!releasePage || tab === "deployment-watch" || tab === "software-releases" || tab === "release-plans" || tab === "task-market";
  const needPipelines = !!verified && !direct && (showDelivery || usesPipelines);
  const loadOptional = useEffectEvent((kind: OptionalDirectory) => {
    if (!pending.current.has(kind)) retry(kind);
  });
  useEffect(() => {
    if (showDelivery && status["source-connections"] === "idle") loadOptional("source-connections");
    if (needPipelines && status.pipelines === "idle") loadOptional("pipelines");
  }, [needPipelines, showDelivery, status]);
  function readById(id: string) {
    if (!direct || direct === "loading" || !pipelineID.test(id)) return;
    invalidate();
    setLookup(id);
    setDirect("loading");
    read("projects", id);
  }
  function refresh() {
    setKeepProjectFilter(!!showProjectFilter);
    setExamples([]);
    setDirect(undefined);
    setLookup("");
    setSwitching(false);
    stop(pending.current);
    if (!destination) clearSelection();
    setRefreshing(!!verified);
    setPreview(verified ? labels(verified) : undefined);
    setDirectory(undefined);
    setStatus(loading);
    setProblem(undefined);
    read("projects");
  }
  const pipelinesReady = status.pipelines === "ready";
  const showCounts = managing || !!destination && usesPipelines;
  const countedPipelines = pipelinesReady && showCounts ? verified?.pipelines : undefined;
  const pipelineCounts = useMemo(() => {
    if (!countedPipelines) return;
    const counts = new Map<string, number>();
    for (const item of countedPipelines) {
      if (item.projectId) counts.set(item.projectId, (counts.get(item.projectId) ?? 0) + 1);
    }
    return counts;
  }, [countedPipelines]);
  const readingPipelines = needPipelines && (status.pipelines === "idle" || status.pipelines === "loading");
  const showProjectFilter = showCounts && (refreshing || readingPipelines ? keepProjectFilter : pipelineCounts && verified && (projectList.pipelines ||
    (pipelineCounts.size && pipelineCounts.size < verified.projects.length + (managing ? examples.length : 0))));
  const projectFilters = showProjectFilter ?
    <ExpandableFilters label={projectSearch.labels.filters} filter={{
      id: "project-pipelines", label: t("views.pipelines"), value: projectList.pipelines, defaultValue: "", disabled: !pipelinesReady,
      options: [{ value: "", label: t("allProjects") }, { value: "with", label: t("withPipelines") },
        { value: "without", label: t("withoutPipelines") }],
      onChange: pipelines => setProjectList(current => ({ ...current, pipelines, index: 1 }))
    }} /> : undefined;
  const canLoadPipelines = pipelinesReady || !direct && status.pipelines === "idle";
  const connectionsReady = status["source-connections"] === "ready";
  useLayoutEffect(() => {
    if (direct || problem) history.forget();
    else if (verified) history.remember(project, pipelinesReady ? labels(verified) : undefined);
  }, [history, direct, pipelinesReady, problem, project, verified]);

  // Only the pipeline list may restore cached labels. Never supply the
  // labels to a picker, editor or a restored run as an authorized choice.
  const saved = !problem && !location && view === "pipelines" && status.pipelines === "loading" ? preview : undefined;
  // Keep the environment command slot mounted without carrying forward any authorized choices.
  const checkingEnvironment = refreshing && view === "environments" && !tab;
  const directory = saved ? { projects: verified?.projects ?? saved.projects, connections: verified?.connections ?? [],
    pipelines: saved.pipelines } : verified ?? (checkingEnvironment ? { projects: [], connections: [], pipelines: [] } : undefined);
  const active = Boolean(directory?.projects.length);
  const locked = opening || !verified;
  const selected = verified?.projects.find((p) => p.id === project);
  const pipeline = picked?.project === project ? picked.pipelineId : location?.selection?.pipelineId;
  const removed = !!pipeline && pipelinesReady && !verified?.pipelines.some(p => p.projectId === project && p.id === pipeline);
  function selectProject(id: string) {
    if (location || projectHome || position.project) write(projectHome ? { tab: "projects", home: true, project: id } : {}, false);
    clearSelection();
    setPreview(undefined);
    setProject(id);
    for (const kind of optional) if (pending.current.has(kind)) read(kind);
  }
  const personal = !!publishMenu && view === "overview" && !projectHome && !location;
  const currentPage = managing ? "projects" : distribution?.project === project ? "software-releases"
    : planning?.project === project ? "requirements" : pipelineEntry ? "pipeline-runs" : location?.mode === "changes" ? evidence ?? "project-changes"
    : releasePage ? releasePage === "review" ? "overview" : "compose" : tab ?? (projectHome ? "projects" : view);

  // A sidebar selection is a peer visit. Keep the verified project and the
  // pipeline selection, but do not reopen a previous editor on the way back.
  const leavePage = useCallback(() => {
    targetRisk(undefined);
    showRun(false);
    setProjectList(initialProjectList);
    if (location) setProject(project);
    setChooseReview(false);
    setExpectedReview(undefined);
    setDistribution(undefined);
    setReleasePage(undefined);
    setSwitching(false);
    setAdding(false);
    focusAfterBack.current = undefined;
  }, [location, project]);
  const remembered = position.project === project ? position.repositorySource : undefined;
  const repositorySource = remembered && typeof remembered.id === "string" && pipelineID.test(remembered.id) &&
    Array.isArray(remembered.pages) && remembered.pages.every((cursor, i, all) =>
      typeof cursor === "string" && pipelineID.test(cursor) && (!i || cursor > all[i - 1]!)) ? remembered : undefined;
  const fromRepositories = position.project === project && position.fromRepositories === true;
  const viaDesk = position.fromDesk && position.project === project && tab !== "project-desk";
  const fromDirectory = tab === "project-desk" && position.deskOrigin === "projects";
  const backLabel = viaDesk ? deskLabels("returnDesk") : fromDirectory ? t("backToProjects")
    : projectHome || !publishMenu ? t("backToProjectWorkspace")
    : view === "overview" ? t("backToWork") : t("returnTo", { page: t(`views.${view}`) });
  const backToParent = () => write(viaDesk ? { tab: "project-desk", project, deskOrigin: position.deskOrigin }
    : fromDirectory ? { tab: "projects" } : projectHome ? { tab: "projects", project, home: true } : {});
  const openPage = useCallback((page: string, id?: string, fromDesk = false) => {
    if (!verified || opening) return;
    if (!id && verified.projects.length > 1) {
      leavePage();
      if (page === "project-review") setChooseReview(true);
      else write({ tab: page });
      return;
    }
    const target = id ?? verified.projects[0]?.id;
    if (!target || !verified.projects.some(item => item.id === target)) return;
    if ((page === "software-releases" || page === "deployment-watch") && !canLoadPipelines) return;
    if (page !== "plan-policy" || destination) leavePage();
    setProject(target);
    if (page === "project-review") { setReleasePage("review"); return; }
    if (page === "work-release") {
      setReleasePage("work-release");
      write({ tab: "compose", project: target }, true);
      return;
    }
    // Revalidate every destination. Only navigation ids survive a workspace visit.
    setRecent(previous => [{ project: target, page },
      ...previous.filter(item => item.project !== target || item.page !== page)].slice(0, 4));
    if (page === "plan-policy") {
      write({ ...(!destination ? position : {}), project: target, policy: true }, true, location);
    } else {
      const change = changePage(page) ? page === tab && location?.project === target && location.mode === "changes" ?
        location : projectChanges(target) : undefined;
      write({ tab: page, project: target, home: projectHome,
        ...(fromDesk ? { fromDesk, deskOrigin: position.deskOrigin } : {}) }, true, change);
    }
  }, [destination, leavePage, location, tab, opening, canLoadPipelines, verified, write, position, projectHome]);
  const projectPending = !verified && !direct && !problem;
  const menu = useMemo(() => {
    const page = position.policy ? "plan-policy" : destination && destination !== "project-review" ? destination : currentPage;
    return devOpsMenu(messages, page, !!changeView, {
      view: id => ({
        nested: currentPage === id && (!!releasePage || !!destination || adding),
        onSelect() {
          // A different route replaces this workspace. Closing the detail
          // first would highlight its parent for one frame before the switch.
          if (changeView && id !== view) return changeView(id);
          leavePage();
          write({});
        }
      }),
      projects: {
        nested: projectHome || adding,
        onSelect() { leavePage(); write({ tab: "projects" }); }
      },
      project(id) {
        if (!projectPending && (!active || (!project && !personal))) return;
        const pick = !!destination || personal && (managing || currentPage === "overview" && !releasePage);
        const needsPipelines = id === "software-releases" || id === "deployment-watch";
        return {
          ref: id === "test-management" ? testingTrigger : id === "task-management" ? developmentTrigger : id === "requirements" ? requirementsTrigger : id === "project-repositories" ? repositoriesTrigger
            : id === "module-usage" ? usageTrigger : id === "task-market" ? marketTrigger : undefined,
          pending: projectPending || needsPipelines && status.pipelines === "loading",
          disabled: locked || (!pick && !selected) || needsPipelines && !canLoadPipelines,
          onSelect: () => openPage(id, pick ? undefined : project)
        };
      }
    });
  }, [messages, currentPage, changeView, leavePage, view, managing, active, project, locked, selected, projectPending,
    status.pipelines, canLoadPipelines, destination, personal, projectHome, adding, releasePage, openPage, position.policy, write]);
  useLayoutEffect(() => {
    if (!publishMenu) return;
    publishMenu(menu);
    return () => publishMenu(null);
  }, [publishMenu, menu]);

  const policyDialog = selected && !destination && (position.policy || tab === "plan-policy") && <Suspense fallback={<Card.Loading label={policy("loading")} />}>
    <PlanPolicyDialog key={selected.id} project={selected} routes={routes} tenant={tenant} credential={credential}
      salesClosed={salesClosed} onExpired={() => { invalidate("denied"); expire(credential); }}
      onClose={() => position.policy && position.tab ? write({ ...position, policy: false }, true, location) : backToParent()} />
  </Suspense>;
  function detailPage() {
    if (pipelineEntry && location && verified) {
      const page = pipelineEntry.replay ? changes("originalTitle") : deskLabels(`pages.${location.pipelineFrom ?? "project-changes"}`);
      const back = { label: t("returnTo", { page }), onClick: () => visit({ ...location, mode: "changes", pipelineFrom: undefined }, true) };
      const found = verified.pipelines.some(item => item.projectId === project && item.id === pipelineEntry.pipelineId);
      if (!selected || !pipelinesReady || !found) return <>
        <PageHeader title={deskLabels("pages.pipeline-runs")} back={back} />
        {!selected || pipelinesReady ? <Alert status="warning">{t(selected ? "missing" : "denied")}</Alert>
          : status.pipelines === "idle" || status.pipelines === "loading" ? <Card.Loading label={t("loadingWorkspace")} />
          : <Alert status="warning"><div className={styles.line}>{t(status.pipelines === "unavailable" ? "directoryUnavailable" : status.pipelines)}
            <Button variant="secondary" data-retry-directory="pipelines" onClick={() => retry("pipelines")}>{t("retryRead")}</Button>
          </div></Alert>}
      </>;
      return <PipelineConsole key={pipelineEntry.runId} routes={routes} tenant={tenant} credential={credential}
        directory={verified} project={project} entry={pipelineEntry} entryBack={back}
        canCreate={false} canProvision={false} hosting={false} salesClosed={salesClosed} />;
    }
    if (destination) return;
    if (desk && selected) return <Suspense fallback={<Card.Loading label={t("loadingWorkspace")} />}>
      <ProjectDesk key={JSON.stringify([partition, project, desk])} page={desk} subjectId={subjectId} project={selected}
        tenant={tenant} routes={routes} credential={credential} matrixLogin={matrixLogin} salesClosed={salesClosed} hosting={hosting}
        resumeConnection={repositorySource}
        openRepositories={(id, pages) => write({ tab: "project-repositories", project, home: projectHome,
          repositorySource: { id, pages }, fromRepositories })}
        open={id => openPage(id, project, desk === "project-desk")}
        openDelivery={status.pipelines === "denied" ? undefined : () =>
          write({ tab: "projects", home: true, project, fromDesk: true, deskOrigin: position.deskOrigin })}
        backLabel={desk === "connections" && fromRepositories ? changes("backToRepositories") : backLabel}
        onBack={desk === "connections" && fromRepositories ? () => openPage("project-repositories", project) : backToParent}
        onExpired={() => expire(credential)} />
    </Suspense>;
    if ((tab === "software-releases" || distribution?.project === project) && selected && verified && pipelinesReady) {
      return <Suspense fallback={<Card.Loading label={t("loadingWorkspace")} />}>
        <SoftwareReleases key={project} backLabel={backLabel} routes={routes} tenant={tenant} project={selected} credential={credential}
          pipelines={verified.pipelines.filter(p => p.projectId === project)} initialPipeline={pipeline}
          source={distribution?.source} salesClosed={salesClosed} onExpired={() => expire(credential)}
          onPipeline={(pipelineId) => remember({ project, pipelineId })} onBack={() => distribution ? setDistribution(undefined) : backToParent()} />
      </Suspense>;
    }
    if (tab === "module-usage" && verified && selected) {
      return <Suspense fallback={<Card.Loading label={usage("loading")} />}>
        <ModuleUsage key={project} backLabel={backLabel} project={selected} projects={verified.projects} routes={routes} tenant={tenant} credential={credential}
          onExpired={() => { invalidate("denied"); expire(credential); }}
          onBack={() => { focusAfterBack.current = "usage"; backToParent(); }} />
      </Suspense>;
    }
    if ((tab === "task-market" || tab === "node-market") && selected) {
      return <Suspense fallback={<Card.Loading label={tasks("loading")} />}>
        <TaskMarket canModel={canModel} nodesOnly={tab === "node-market"} key={project + "/" + tab} subjectId={subjectId} backLabel={backLabel} project={selected} routes={routes} tenant={tenant} credential={credential}
          onModel={target => {
            if (target && !canModel) return;
            setStarter(target ? { project: selected.id, target } : undefined);
            openPage("compose", selected.id);
          }}
          pipelines={verified && pipelinesReady ? verified.pipelines.filter(p => p.projectId === project) : []} salesClosed={salesClosed}
          onExpired={() => { invalidate("denied"); expire(credential); }}
          onBack={() => { focusAfterBack.current = "market"; backToParent(); }} />
      </Suspense>;
    }
    if (insight && selected && verified) {
      return <Suspense fallback={<Card.Loading label={t("loadingWorkspace")} />}>
        <DeliveryInsights entry={tab === "alerts" ? "risks" : tab === "risk-register" ? "register" : "overview"}
          key={JSON.stringify([partition, selected.id, tab])} project={selected}
          inbox={inbox} target={reminder?.project === selected.id ? reminder : undefined} subjectId={subjectId} routes={routes} tenant={tenant}
          credential={credential} backLabel={backLabel} onBack={backToParent}
          onExpired={() => { invalidate("denied"); expire(credential); }} />
      </Suspense>;
    }
    if (tab === "deployment-watch" && selected && verified && pipelinesReady) {
      return <Suspense fallback={<Card.Loading label={t("loadingWorkspace")} />}>
        <DeploymentWatch key={JSON.stringify([partition, selected.id])} project={selected} routes={routes} tenant={tenant}
          credential={credential} backLabel={backLabel} salesClosed={salesClosed} initialPipeline={pipeline}
          pipelines={verified.pipelines.filter(p => p.projectId === selected.id)}
          onExpired={() => { invalidate("denied"); expire(credential); }} onBack={backToParent} />
      </Suspense>;
    }
    if (tab === "release-plans" && selected) {
      return <Suspense fallback={<Card.Loading label={t("loadingWorkspace")} />}>
        <ReleasePlans grants={grants?.data} onRefreshGrants={() => refreshGrants(n => n + 1)} key={JSON.stringify([partition, selected.id])} project={selected} subjectId={subjectId}
          routes={routes} tenant={tenant} credential={credential} backLabel={backLabel} salesClosed={salesClosed}
          pipelines={verified && pipelinesReady ? verified.pipelines.filter(p => p.projectId === selected.id) : undefined}
          onExpired={() => { invalidate("denied"); expire(credential); }} onBack={backToParent} />
      </Suspense>;
    }
    if (taskView === "workflow-runs" && selected && !(position.byTask === true && position.project === project) && taskOrigin?.tab !== taskView) {
      return <Suspense fallback={<Card.Loading label={t("loadingWorkspace")} />}>
        <WorkflowInstances subjectId={subjectId} salesClosed={salesClosed} key={JSON.stringify([partition, project])} project={selected} routes={routes} tenant={tenant} credential={credential}
          onExpired={() => { invalidate("denied"); expire(credential); }}
          backLabel={backLabel} onBack={backToParent}
          onTasks={() => write({ tab: taskView, project, home: projectHome, byTask: true }, true)} />
      </Suspense>;
    }
    if (taskView && selected) {
      return <Suspense fallback={<Card.Loading label={t("loadingWorkspace")} />}>
        <DevelopmentTasks view={taskView} fromInbox={inboxTask} resumeTask={inboxTask?.id ?? (taskOrigin?.tab === taskView ? taskOrigin.id : undefined)}
          resumeMR={!inboxTask && taskOrigin?.tab === taskView ? taskOrigin.mr : undefined}
          onMR={inboxTask ? undefined : (id, mr) => {
            const target = projectChanges(project);
            const task = { tab: taskView, id, mr };
            write({ tab: taskView, project, home: projectHome, task }, false);
            write({ tab: "project-changes", project, home: projectHome, task }, true, { ...target,
              filters: { ...target.filters, q: "!" + mr.number, gitLab: { binding: mr.binding, digest: mr.digest } } });
          }}
          clearResume={() => write({ tab: taskView, project, home: projectHome, byTask: taskView === "workflow-runs" }, false)}
          onRun={inboxTask ? undefined : (pipelineId, runId, taskId) => {
          const target = projectChanges(project);
          const task = { tab: taskView, id: taskId, run: runId };
          write({ tab: taskView, project, home: projectHome, task }, false);
          write({ tab: "logs", project, home: projectHome, task }, true, { ...target, filters: { ...target.filters, pipelineId, q: runId },
            selection: { pipelineId, runId, stage: "CHECK" } });
        }} testing={tab === "test-management" || tab === "defects"} key={JSON.stringify([partition, selected.id, tab, inboxTask?.id])} project={selected} subjectId={subjectId}
          routes={routes} tenant={tenant} credential={credential} salesClosed={salesClosed}
          backLabel={taskView === "workflow-runs" ? messages.WorkflowInstances.back : backLabel}
          onExpired={() => { invalidate("denied"); expire(credential); }}
          onBack={() => {
            if (taskView === "workflow-runs") return write({ tab: taskView, project, home: projectHome }, false);
            if (!inboxTask) focusAfterBack.current = tab === "test-management" ? "testing" : "development";
            backToParent();
          }} />
      </Suspense>;
    }
    if (tab === "project-repositories" && selected) {
      return <Suspense fallback={<Card.Loading label={t("loadingWorkspace")} />}>
        <ProjectRepositories key={project + "/" + (repositorySource?.id ?? "")} sourceId={repositorySource?.id} onChanges={repositoryBindingId => {
            const target = projectChanges(project);
            write({ tab: "project-changes", project, home: projectHome, repositorySource, fromRepositories }, true,
              { ...target, filters: { ...target.filters, repositoryBindingId } });
          }} onConnections={() => write({ tab: "connections", project, home: projectHome, fromRepositories: true })}
          matrixLogin={matrixLogin} backLabel={repositorySource ? t("returnTo", { page: deskLabels("pages.connections") }) : backLabel} project={selected} routes={routes} tenant={tenant} credential={credential}
          salesClosed={salesClosed} onExpired={() => { invalidate("denied"); expire(credential); }}
          onBack={() => {
            if (repositorySource) write({ tab: "connections", project, home: projectHome, repositorySource, fromRepositories });
            else { focusAfterBack.current = "repositories"; backToParent(); }
          }} />
      </Suspense>;
    }
    if ((tab === "requirements" || tab === "release-calendar" || tab === "jira" || planning?.project === project) && selected) {
      return <Suspense fallback={<Card.Loading label={t("loadingWorkspace")} />}>
        <ProjectRequirements calendar={tab === "release-calendar"} jiraAccess={tab === "jira"} key={project + "/" + tab + "/" + (planning?.linked.runId ?? "")}
          backLabel={planning ? t("returnTo", { page: location?.selection?.replay ? changes("originalTitle") :
            deskLabels(`pages.${evidence ?? "project-changes"}`) }) : backLabel} project={selected} routes={routes} tenant={tenant} credential={credential}
          subjectId={subjectId} salesClosed={salesClosed} linked={planning?.linked}
          grants={grants?.data} onRefreshGrants={() => refreshGrants(n => n + 1)}
          onBack={() => {
            if (planning && location?.selection) {
              visit({ ...location, selection: { ...location.selection, relatedInput: undefined } }, true);
            } else { focusAfterBack.current = "requirements"; backToParent(); }
          }}
          onExpired={() => expire(credential)} />
      </Suspense>;
    }
    if ((location && (!selected || location.mode === "changes") || evidence) && verified) {
      const repository = evidence === "project-changes" && location?.filters.repositoryBindingId;
      const fromTask = taskOrigin && location && (evidence === "project-changes" && sameTaskMR(taskOrigin.mr, location.filters) ||
        evidence === "logs" && taskOrigin.run && location.selection?.runId === taskOrigin.run &&
        location.filters.q === taskOrigin.run) ? taskOrigin : undefined;
      const back = () => {
        if (selected) setProject(selected.id);
        if (selected && fromTask) write({ tab: fromTask.tab, project, home: projectHome, task: fromTask });
        else if (selected && repository) write({ tab: "project-repositories", project, home: projectHome, repositorySource, fromRepositories });
        else visit(undefined, true);
      };
      if (!selected) return <>
        <PageHeader title={changes("title")} back={{ label: backLabel, onClick: back }} />
        <Alert status="warning">{t("denied")}</Alert>
      </>;
      return <Suspense fallback={<Card.Loading label={t("loadingWorkspace")} />}>
        <ProjectChanges view={evidence} key={project + "/" + evidence} subjectId={subjectId} salesClosed={salesClosed}
          backLabel={fromTask ? taskLabels("returnTask") : repository ? changes("backToRepositories") : backLabel} routes={routes} tenant={tenant} credential={credential} directory={verified}
          fromTask={!!fromTask?.run} fromTaskMR={!!fromTask?.mr} fromWork={location?.fromWork} restorePipeline={restorePipeline}
          onCreateRelease={salesClosed || !pipelinesReady ? undefined : source => setDistribution({ project, source })}
          restoreRelated={restoreRelated} onRelated={({ pipelineId, runId, inputDigest }) => {
            if (location?.selection && location.selection.runId === runId && location.selection.pipelineId === pipelineId) {
              visit({ ...location, selection: { ...location.selection, relatedInput: inputDigest } }, true);
            }
          }}
          location={location ?? projectChanges(project)} visit={visit} onBack={back} onExpired={() => expire(credential)} />
      </Suspense>;
    }
    if (releasePage && verified && selected) {
      if (RunExample && selected.id === "checkout" && showExample && typeof releasePage === "string" && releasePage !== "review") {
        return <Suspense fallback={<Card.Loading label={t("loadingWorkspace")} />}>
          <RunExample backLabel={t("returnTo", { page: composer("title") })} onBack={closeRun} />
        </Suspense>;
      }
      const models = messages.WorkflowModels;
      if (releasePage === "compose") return <Suspense fallback={<Card.Loading label={t("loadingWorkspace")} />}>
        <WorkflowModels subjectId={subjectId} canModel={canModel} mayActivate={mayActivate} starter={starter?.project === selected.id && canModel ? starter.target : undefined}
          onStarted={consumeStarter} key={project} project={selected} tenant={tenant} credential={credential} routes={routes}
          pipelines={pipelinesReady ? verified.pipelines.filter(p => p.projectId === project) : []}
          salesClosed={salesClosed} onExpired={() => { invalidate("denied"); expire(credential); }}
          onRefreshAccess={() => {
            refreshGrants(n => n + 1);
            if (!direct && !pending.current.has("pipelines")) retry("pipelines");
          }}
          onJoint={pipelinesReady ? () => setReleasePage("joint") : undefined} onBack={backToParent} backLabel={backLabel} />
      </Suspense>;
      if (releasePage !== "review" && !pipelinesReady) return;
      return <Suspense fallback={<Card.Loading label={t("loadingWorkspace")} />}>
        {releasePage === "review" ?
          <ProjectReview key={project} backLabel={backLabel} project={selected} routes={routes} credential={credential} salesClosed={salesClosed} expected={expectedReview}
            onExpired={expire} onBack={() => { focusAfterBack.current = "review"; setReleasePage(undefined); }}
            onCompose={pipelinesReady ? setReleasePage : undefined} /> :
          <ReleaseComposer key={project} backLabel={releasePage === "joint" ? models.back : backLabel} subjectId={subjectId} routes={routes} credential={credential} project={selected} tenant={tenant}
            example={RunExample && selected.id === "checkout" && typeof releasePage === "string" && <Button variant="ghost"
              ref={restoreRunTrigger} size="small" data-action="workflow-example" onClick={() => showRun(true)}>多仓样例</Button>}
            pipelines={verified.pipelines.filter((p) => p.projectId === project)} salesClosed={salesClosed}
            reviewLink={typeof releasePage === "string" ? undefined : releasePage}
            onExpired={expire} onBack={() => {
              setReleasePage(typeof releasePage === "string" ? undefined : "review");
              if (releasePage === "work-release") backToParent();
            }} />}
      </Suspense>;
    }
  }
  const detail = detailPage();
  if (detail) {
    const title = menu.items.find(item => item.selected)?.label;
    return <>
      {publishMenu && title && ["overview", "compose", "requirements", "project-changes"].includes(currentPage) &&
        <ContentPage.Heading title={title} scrollKey={currentPage} />}
      {!insight && <RiskNotice inbox={inbox} />}
      {detail}{policyDialog}
    </>;
  }
  const connected = connectionsReady && Boolean(verified?.connections.length);
  const sampleAvailable = view === "pipelines" && currentPage === "pipelines" && selected?.id === "checkout";
  if (RunExample && sampleAvailable && showExample) {
    return <Suspense fallback={<Card.Loading label={t("loadingWorkspace")} />}>
      <RunExample backLabel={t("returnTo", { page: t("views.pipelines") })} onBack={closeRun} />
    </Suspense>;
  }
  const linked = routes.devops !== installedRoutes.devops;
  const resources = <Card.Facts layout="summary" className={styles.resources}>
    {linked ? <>
      <div><dt><GitBranch aria-hidden />{t("sourceAccess")}</dt>
        <dd><Badge status={connected ? "success" : "neutral"}>{connectionsReady
          ? t("visibleConnections", { count: verified?.connections.length ?? 0 }) : t("unconfirmed")}</Badge></dd></div>
      <div><dt><Boxes aria-hidden />{t("artifactRegistry")}</dt>
        <dd><Badge status="neutral">{t("pipelineDestination")}</Badge></dd></div>
    </> : ([[GitBranch, "Gitea", git], [Boxes, "Zot", zot]] as const).map(([Icon, name, present]) =>
      <div key={name}><dt><Icon aria-hidden />{name}</dt>
        <dd><Badge status={present ? "success" : "neutral"}>{t(present ? "installed" : "notInstalled")}</Badge></dd></div>)}
    <div><dt><Server aria-hidden />{t("hosting")}</dt>
      <dd><Badge status={hosting ? "success" : "neutral"}>{t(hosting ? "installed" : "notInstalled")}</Badge></dd></div>
  </Card.Facts>;
  const recheck = direct === "ready" && selected;
  const reloadLabel = t(recheck ? "recheckProject" : "reloadResources");
  const projectState = verified ? "ready" : direct === "prompt" ? "denied" : direct ?? problem ?? "loading";
  const work = personal && !managing;
  const readingResources = refreshing || direct === "loading" || readingPipelines ||
    (showDelivery && (status["source-connections"] === "idle" || status["source-connections"] === "loading"));
  if (publishMenu && projectPending && !refreshing && (!directory || tab) && !projectHome) {
    return <DevOpsWorkspaceLoading view={view} />;
  }
  const review = <Button ref={reviewTrigger} data-action="project-review" variant="secondary" disabled={locked || !selected}
    data-compact-action="" aria-label={composer("review.title")} title={composer("review.title")}
    size="small" onClick={() => { setExpectedReview(undefined); setReleasePage("review"); }}>
    <ClipboardCheck aria-hidden /><span>{composer("review.title")}</span>
  </Button>;
  function projectEntry(id: string) {
    if (publishMenu && subjectId) {
      write({ tab: "project-desk", project: id, deskOrigin: managing ? "projects" : "work" });
    } else write({ tab: "projects", home: true, project: id });
  }
  function enter(id: string) {
    if (!verified?.projects.some(item => item.id === id) || locked) return;
    selectProject(id);
    projectEntry(id);
    setSwitching(false);
  }
  if (work && !active && !problem && !refreshing) return <div className={styles.workspace} data-project-directory={projectState}>
    <ContentPage.Heading title={t("myWork")} />
    {direct || verified ? <div className={styles.line}>
      <Typography.Text tone="muted">{t(direct ? "directHint" : "activateHint")}</Typography.Text>
      <Button variant="secondary" onClick={() => write({ tab: "projects" })}>{t(direct ? "openById" : "manageProjects")}</Button>
    </div> : <Card.Loading label={t("loadingWorkspace")} />}
  </div>;
  if (!destination && verified && (distribution || tab === "deployment-watch" || tab === "software-releases" || releasePage === "joint" || releasePage === "work-release") && !pipelinesReady) {
    return <div className={styles.workspace} data-project-directory="ready">
      <PageHeader title={menu.items.find(item => item.selected)?.label ?? t("projectWorkspace")}
        back={{ label: releasePage === "joint" ? messages.WorkflowModels.back : backLabel, onClick: () => {
          if (releasePage === "joint") setReleasePage(undefined);
          else { leavePage(); backToParent(); }
        } }} />
      {status.pipelines === "idle" || status.pipelines === "loading" ? <Card.Loading label={t("loadingWorkspace")} />
        : <Alert status="warning"><div className={styles.line}>{t(status.pipelines === "unavailable" ? "directoryUnavailable" : status.pipelines)}
          <Button variant="secondary" data-retry-directory="pipelines" onClick={() => retry("pipelines")}>{t("retryRead")}</Button>
        </div></Alert>}
    </div>;
  }
  if ((work || destination) && ((verified && active) || refreshing)) {
    const label = destination === "project-review" ? composer("review.title") : menu.items.find(item => item.id === destination)?.label;
    return <div className={styles.workspace} data-project-directory={projectState}>
      <ContentPage.Heading key={destination} title={label && destination !== "project-review" ? label : t("myWork")} focus
        scrollKey={label ? "choose-" + destination : "my-work"} />
      {salesClosed && <Alert status="warning">{t("closed")}</Alert>}
      {!destination && <RiskAlerts inbox={inbox} visit={to => {
        if (locked) return;
        openPage("delivery-insights", to.project);
        targetRisk(to);
      }} />}
      {destination && label ? <>
        <PageHeader title={t("chooseFor", { label })} search={projectSearch} filters={projectFilters}
          refresh={{ label: reloadLabel, refreshing: readingResources, onClick: refresh }}
          back={{ label: chooseReview ? t("backToWork") : backLabel, onClick: () => chooseReview ? setChooseReview(false) : backToParent() }} />
        {verified ? <ProjectDirectory list={projectList} update={setProjectList} resetSearch={resetProjectSearch} directory={verified} project=""
          pipelines={showCounts ? { counts: pipelineCounts, denied: status.pipelines === "denied" } : undefined}
          disabled={locked || (destination === "software-releases" || destination === "deployment-watch") && !canLoadPipelines}
          enter={id => openPage(destination, id)} /> : <Card.Loading label={t("loadingWorkspace")} />}
      </> : <MyWork projects={verified?.projects ?? []} refreshing={refreshing} subjectId={direct ? undefined : subjectId} closed={salesClosed} reviewRef={reviewTrigger}
        tenant={tenant} credential={credential} routes={routes} onExpired={() => { invalidate("denied"); expire(credential); }}
        refresh={refresh}
        view={workView} setView={setWorkView}
        menu={menu.items} recent={recent} openDirectory={() => write({ tab: "projects" })} openProject={enter} openPage={openPage}
        openTask={(id, target) => {
          if (!verified?.projects.some(item => item.id === id) || opening) return;
          leavePage();
          setProject(id);
          write({ tab: target.state === "VERIFY" ? "test-management" : "my-tasks", project: id, inbox: target });
        }}
        openReview={(id, batch) => {
          openPage("project-review", id);
          if (id && batch) setExpectedReview({ projectId: id, version: batch.version, digest: batch.digest, expiresAt: batch.expiresAt });
        }} openChange={(id, row) => {
          const target = projectChanges(id);
          visit({ ...target, fromWork: true, filters: { ...target.filters, pipelineId: row.pipelineId, q: row.runId },
            selection: { pipelineId: row.pipelineId, runId: row.runId, stage: "CHECK" } }, true);
        }} />}
      {policyDialog}
    </div>;
  }
  function closeCreation() {
    if (!active) { write({}); return; }
    restoreAdd.current = true;
    setAdding(false);
  }
  if (verified && !direct && !salesClosed && (!active || adding)) {
    const origin = managing ? t("manageProjects") : projectHome ? t("projectWorkspace") : t(`views.${view}`);
    const backLabel = active ? managing ? t("backToProjects") : t("returnTo", { page: origin })
      : managing && personal ? t("backToWork") : undefined;
    return <div className={styles.workspace} data-project-directory={projectState}>
      <ContentPage.Heading title={origin} scrollKey="create-project" />
      <ProjectCreation backLabel={backLabel} tenant={tenant} credential={credential} routes={routes}
        projects={examples.length ? [...examples, ...verified.projects] : verified.projects}
        onPreview={interactivePreview && active ? item => {
          leavePage();
          write({ tab: "projects" }, false);
          setExamples(previous => [item, ...previous]);
        } : undefined}
        busy={opening} setBusy={setOpening} onClose={closeCreation}
        onExpired={() => { invalidate("denied"); expire(credential); }}
        onCreated={item => {
          selectProject(item.id);
          setDirectory(current => current && { ...current, projects: [item, ...current.projects] });
          if (managing) projectEntry(item.id);
        }} />
    </div>;
  }
  const projectAction = direct ? <Button variant="ghost" iconOnly={!managing} data-action="switch-project-id" aria-expanded={switching}
    aria-label={t("switchProject")} title={t("switchProject")} onClick={() => { setLookup(""); setSwitching(!switching); }}>
    <ArrowLeftRight aria-hidden />{managing && t("switchProject")}
  </Button> : !salesClosed && (managing
    ? <CreateButton ref={setAddTrigger} label={t("addProject")} disabled={locked} onClick={() => setAdding(true)} />
    : <Button variant="ghost" iconOnly ref={setAddTrigger} disabled={locked} aria-label={t("addProject")}
      title={t("addProject")} onClick={() => setAdding(true)}><FolderPlus aria-hidden /></Button>);
  const pageView = projectHome ? "overview" : view;
  const projectPicker = !managing && ((directory && active) || (projectHome && refreshing)) && pageView !== "environments" &&
    <div className={styles.project} data-page-picker={projectHome || pageView === "pipelines" || undefined}>
    <NativeSelect aria-label={t("project")} ref={projectSelect} className={styles.projectSelect} name="project" value={project} title={project}
      disabled={locked} onChange={(event) => selectProject(event.currentTarget.value)}>
      {!directory ? <option value={project} disabled>{t("loadingWorkspace")}</option> :
        !project && <option value="" disabled>{t("pickProject")}</option>}
      {directory?.projects.map((item) => <option key={item.id} value={item.id}>{item.name}{item.name !== item.id ? " · " + item.id : ""}</option>)}
    </NativeSelect>
    {pipelinesReady && selected && directory && <Typography.Text tone="muted">{t("pipelineCount", { count: directory.pipelines.filter((item) => item.projectId === project).length })}</Typography.Text>}
    {projectAction}
  </div>;
  const sample = RunExample && sampleAvailable && <Button ref={restoreRunTrigger} variant="ghost" data-action="run-example" onClick={() => showRun(true)}>
    <GitBranch aria-hidden />多仓流水线 · 交互样例
  </Button>;
  return <div className={styles.workspace} data-project-directory={projectState} data-project-home={projectHome || undefined}>
    <RiskNotice inbox={inbox} />
    <PageHeader title={t(managing ? "manageProjects" : projectHome ? "projectWorkspace" : work ? "myWork" : `views.${view}`)}
      scrollKey={managing ? "devops-projects" : projectHome ? "project-home" : pageView} focus={managing}
      back={projectHome ? viaDesk ? { label: backLabel, onClick: backToParent } :
        { label: t("backToProjects"), onClick: () => write({ tab: "projects" }) } : undefined}
      context={!managing && pageView === "environments" ? version : projectPicker}
      search={managing && ((verified && active) || refreshing) ? projectSearch : undefined}
      filters={managing && (active || refreshing) && projectFilters}
      refresh={{ label: reloadLabel, action: recheck ? "recheck-project" : undefined, refreshing: readingResources,
        disabled: opening || projectState === "loading", onClick: () => recheck ? readById(recheck.id) : refresh() }}
      actions={<>
        {(direct === "ready" || direct === "loading") && <Button variant="ghost" iconOnly data-action="leave-project"
          aria-label={t("leaveProject")} title={t("leaveProject")} onClick={() => { invalidate(); setDirect("prompt"); }}>
          <X aria-hidden />
        </Button>}
        {managing && ((verified && active) || refreshing) && projectAction}
        {!managing && publishMenu && (projectHome || direct) && (selected || (projectHome && refreshing)) && review}
        {!managing && pageView !== "overview" && <div className={styles.commands} ref={setCommandSlot} />}
      </>} />
    {direct && (!verified || switching) && <form className={styles.activation} data-project-lookup={direct}
      onSubmit={event => { event.preventDefault(); readById(lookup); }}>
      <Typography.Title as="h3" level={3}>{t("openById")}</Typography.Title>
      <Typography.Text tone="muted">{t("directHint")}</Typography.Text>
      <div className={styles.lookup}>
        <FormField label={t("projectId")}><Input ref={projectInput} name="project-id" autoComplete="off" placeholder={t("enterId")}
          autoCapitalize="none" spellCheck={false} required maxLength={128} disabled={direct === "loading"}
          invalid={!!lookup && !pipelineID.test(lookup)} aria-describedby={lookup && !pipelineID.test(lookup) ? "project-lookup-error" : undefined}
          value={lookup} onChange={e => setLookup(e.currentTarget.value)} /></FormField>
        <Button data-action="open-project-by-id" type="submit" loading={direct === "loading"}
          disabled={!pipelineID.test(lookup)}>{t("openProject")}</Button>
      </div>
      {lookup && !pipelineID.test(lookup) && <FormField.Feedback id="project-lookup" error={t("projectIdHint")} />}
      {(direct === "denied" || direct === "unavailable") && <Alert status="warning">
        <span role="alert">{t(direct === "denied" ? "projectNotAccessible" : "projectUnverified")}</span>
      </Alert>}
    </form>}
    {!publishMenu && projectPicker && project && <div className={styles.projectActions}>
      {review}
      {menu.items.filter(item => !item.routeId && item.id !== "projects").map(({ id, icon: Icon, label, ref, disabled, dialog, onSelect }) =>
        <Button key={id} ref={ref} data-action={id} size="small" variant="secondary" aria-haspopup={dialog ? "dialog" : undefined}
          disabled={disabled} onClick={onSelect}><Icon aria-hidden />{label}</Button>)}
    </div>}
    {policyDialog}
    {!active && !refreshing && resources}
    {salesClosed && <Alert status="warning">{t("closed")}</Alert>}
    {problem && <Alert status="warning">{t(problem)}</Alert>}
    {!direct && !problem && !directory && <Card.Loading label={t("loadingWorkspace")} />}
    {directory && <>
      {recheck && optional.some(kind => status[kind] === "idle") && <div className={styles.line}>
        {optional.map(kind => status[kind] === "idle" && <Button key={kind} variant="ghost" size="small"
          data-directory={kind} data-state="idle" data-retry-directory={kind} onClick={() => retry(kind)}>
          {t(kind === "pipelines" ? "loadPipelines" : "loadConnections")}
        </Button>)}
      </div>}
      {verified && optional.map(kind => {
        const state = status[kind];
        if (state === "idle" || managing && state === "denied") return null;
        const label = t(kind === "pipelines" ? "pipeline" : "connection");
        if (state === "ready") return <span hidden key={kind} data-directory={kind} data-state={state} />;
        if (state === "loading") return <Fragment key={kind}>
          <span hidden data-directory={kind} data-state={state} />
          <LoadingNotice label={t("readingDirectory", { label })} />
        </Fragment>;
        return <Alert key={kind} status="warning" data-directory={kind} data-state={state}>
          <div className={styles.line}><span>{label} · {t(state === "unavailable" ? "directoryUnavailable" : state)}</span>
            <Button size="small" variant="secondary" data-retry-directory={kind} disabled={opening}
              aria-label={t("retryDirectory", { label })} onClick={() => retry(kind)}>{t("retryRead")}</Button>
          </div>
        </Alert>;
      })}
      {!managing && verified && active && connectionsReady && !connected && <Typography.Text tone="muted">{t("noProjectConnection")}</Typography.Text>}
      {removed && <Alert status="warning">{t("missing")}</Alert>}
      {managing && verified && active && <ProjectDirectory list={projectList} update={setProjectList} resetSearch={resetProjectSearch} directory={verified} project={project}
        pipelines={{ counts: pipelineCounts, denied: status.pipelines === "denied" }} disabled={locked} examples={examples} enter={enter} />}
      {!managing && (active || checkingEnvironment) && project && <PipelineConsole restoring={!verified} pipelinesPending={!pipelinesReady}
        view={pageView} commandSlot={commandSlot} sample={sample}
        routes={routes} key={JSON.stringify([view, project])} tenant={tenant} credential={credential} project={project}
        initialPipeline={removed || !pipelinesReady ? undefined : pipeline} onPipeline={(pipelineId) => remember({ project, pipelineId })}
        directory={directory} canCreate={!!verified && connected && (linked || git && zot) && !salesClosed && pipelinesReady} salesClosed={salesClosed} hosting={hosting} canProvision={canProvision}
        onCreated={(item) => {
          setDirectory(current => current && !current.pipelines.some(p => p.id === item.pipelineId)
            ? { ...current, pipelines: [...current.pipelines, { name: item.pipelineId, id: item.pipelineId, projectId: item.projectId }] } : current);
        }} />}
    </>}
    {!managing && active && (projectHome || view !== "pipelines") && resources}
  </div>;
}

function ProjectDirectory({ list, update, resetSearch, directory, project, pipelines, disabled, enter, examples = [] }: {
  pipelines?: { counts?: ReadonlyMap<string, number>; denied: boolean };
  directory: Directory; project: string; disabled: boolean; enter(id: string): void;
  list: typeof initialProjectList; update(list: typeof initialProjectList): void; resetSearch(): void;
  examples?: ResourceChoice[];
}) {
  const t = useTranslations("PipelineConsole");
  const collection = useTranslations("Collection");
  const { query, index, size } = list;
  const counts = pipelines?.counts;
  const [example, inspect] = useState<ResourceChoice>();
  const term = query.trim().toLowerCase();
  const matches = [...examples, ...directory.projects].filter(item =>
    (!counts || !list.pipelines || counts.has(item.id) === (list.pipelines === "with")) &&
    (!term || item.name.toLowerCase().includes(term) || item.id.toLowerCase().includes(term)));
  const pages = Math.max(1, Math.ceil(matches.length / size));
  const page = Math.min(index, pages);
  const identity = {
    name: { label: t("projectName"), shape: "text", compact: "main" },
    id: { label: t("projectId"), shape: "text", compact: "summary" }
  } as const;
  const delivery = Table.columns({ ...identity, pipelines: { label: t("views.pipelines"), shape: "number", compact: "value" } });
  const columns = pipelines ? delivery : Table.columns(identity);
  return <>
    <DirectoryTable data-project-list className={styles.projectTable} aria-label={t("manageProjects")} columns={columns}
      empty={{ icon: <FolderKanban />, title: collection("noMatchingItems"), action: (term || list.pipelines) && <Button size="small" variant="secondary"
        onClick={resetSearch}>{collection("resetQuery")}</Button> }}
      page={{
        rows: matches.slice((page - 1) * size, page * size), summary: t("projectTotal", { count: matches.length }),
        controls: { page, pages, pageSize: size, onPageChange: index => update({ ...list, index }),
          onPageSizeChange: size => update({ ...list, size, index: 1 }) }
      }}>
      {item => {
        const local = examples.includes(item);
        const open = () => local ? inspect(item) : enter(item.id);
        return <Table.Row key={item.id} data-project-id={item.id} onClick={event => {
          if (!disabled && !(event.target as Element).closest("button") && window.getSelection()?.isCollapsed !== false) open();
        }}>
          <td {...columns.cell("name")}><div className={styles.directoryProject}>
            <Table.PrimaryAction data-enter-project={local ? undefined : item.id} disabled={disabled}
              aria-haspopup={local ? "dialog" : undefined} aria-description={item.id}
              aria-label={local ? t("localExample") + " · " + item.name : t("enterNamedProject", { name: item.name })}
              onClick={open}><FolderKanban aria-hidden /><bdi>{item.name}</bdi></Table.PrimaryAction>
            {local && <Badge status="neutral">{t("localExample")}</Badge>}
            {item.id === project && <Badge status="info">{t("currentProject")}</Badge>}
          </div></td>
          <td {...columns.cell("id")}><bdi>{item.id}</bdi></td>
          {pipelines && <td {...delivery.cell("pipelines")}>
            {local || counts ? t("pipelineCount", { count: local ? 0 : counts?.get(item.id) ?? 0 }) :
              t(pipelines.denied ? "noPipelineRead" : "unconfirmed")}
          </td>}
        </Table.Row>;
      }}
    </DirectoryTable>
    {interactivePreview && example && <Dialog open title={t("localExample")} closeLabel={t("closeProjectForm")} onClose={() => inspect(undefined)}>
      <div className={styles.projectForm}>
        <Card.Facts>
          <div><dt>{t("projectName")}</dt><dd><bdi>{example.name}</bdi></dd></div>
          <div><dt>{t("projectId")}</dt><dd><bdi>{example.id}</bdi></dd></div>
        </Card.Facts>
        <Typography.Text tone="muted">{t("localExampleHint")}</Typography.Text>
      </div>
    </Dialog>}
  </>;
}
