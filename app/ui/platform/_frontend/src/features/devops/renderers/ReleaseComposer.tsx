"use client";

import { useCallback, useEffect, useId, useRef, useState, type ReactNode, type RefObject } from "react";
import { useLocale, useTranslations } from "next-intl";
import { CheckCircle2, ClipboardCheck, GitBranch, LayoutTemplate, ListChecks, LockKeyhole, ShieldCheck, Workflow } from "lucide-react";
import { RefreshButton, Alert, Badge, Button, Dialog, EmptyState, FormActions, FormField, Input, PageHeader, Skeleton, Spinner, Switch, UserReference } from "@ui/xiak";
import { HttpProblem, requestToken } from "@/infrastructure/http/jsonRequest";
import { activationIssue, sameGraph, type Graph, type TemplateOrigin } from "../domain/releaseGraph";
import { planStatusAt, type ReleasePlan } from "../domain/releasePlan";
import type { DeliveryRoutes } from "../repositories/delivery";
import type { ResourceChoice } from "../repositories/provisioning";
import {
  enforceReleasePermissions, isReviewBatch, participantRoles, releaseActions, releaseFlow, releasePermissions, releaseReview,
  type Command, type ReleaseFlow, type ReleasePermissions, type ReleaseReview, type ReviewBatch, type ReviewLink
} from "../repositories/releaseFlow";
import { ReleaseCanvas, template } from "./ReleaseCanvas";
import ReleaseTemplates from "./ReleaseTemplates";
import { DevelopmentScope, ReleaseRun } from "./WorkflowRun";
import { InventoryEvidence } from "./ReleaseInventory";
import { ReleaseImpact } from "./ReleaseImpact";
import { FrozenPlan, PlanStart, usePlanStatus } from "./ReleasePlan";
import { RepinTasks, TaskSelection, TaskWarning, usePlanTasks } from "./ReleasePlanTasks";
import styles from "./ReleaseComposer.module.css";

type Props = {
  project: ResourceChoice; pipelines: ResourceChoice[]; credential: string; routes: DeliveryRoutes;
  salesClosed: boolean; backLabel?: string; onBack: () => void; onExpired: (credential: string) => void;
};
type EnforcementIntent = { version: number; key: string };
type Failure = "expired" | "denied" | "changed" | "invalid" | "unavailable";
type Decision = Exclude<Command["action"], "SAVE" | "REPIN">;
type Intent = Decision | "back" | "reload" | "parallel" | "conditional";

function commands(flow: ReleaseFlow): Decision[] {
  switch (flow.state) {
    case "EMPTY": return [];
    case "DRAFT": return ["ACTIVATE"];
    case "ARMED": return ["DEACTIVATE", "START"];
    case "WAITING_APPROVAL": return ["CANCEL", "REJECT", "APPROVE"];
    case "APPROVED": return ["CANCEL", "RELEASE"];
    case "RELEASING": return [];
    default: return ["RESET"];
  }
}

function command(flow: ReleaseFlow, action: Decision, reason: string, plan?: ReleasePlan): Command {
  switch (action) {
    case "START": return { action, inputs: flow.candidates.map(({ pipelineId, runId }) => ({ pipelineId, runId: runId! })),
      ...(plan && { plan }) };
    case "APPROVE": case "CANCEL": case "REJECT": return { action, digest: flow.digest!, reason };
    case "RELEASE": return { action, digest: flow.digest! };
    default: return { action };
  }
}

function useReleaseEntry(load: () => Promise<void>, request: RefObject<AbortController | undefined>,
  header: RefObject<HTMLElement | null>) {
  useEffect(() => {
    let active = true;
    header.current?.focus();
    // Do not issue a second read when Strict Mode immediately remounts the page.
    queueMicrotask(() => { if (active) void load(); });
    return () => {
      active = false;
      request.current?.abort();
      request.current = undefined;
    };
  }, [load, request, header]);
}

function expired(flow: ReleaseFlow) {
  return flow.state === "WAITING_APPROVAL" && !!flow.expiresAt && Date.parse(flow.expiresAt) <= Date.now();
}

function useApprovalDeadline(deadline: string | undefined, onExpire: () => void) {
  useEffect(() => {
    if (!deadline) return;
    let timer: ReturnType<typeof setTimeout>;
    const end = Date.parse(deadline);
    function schedule() {
      const remaining = end - Date.now();
      if (remaining <= 0) onExpire();
      else timer = setTimeout(schedule, Math.min(remaining, 2147483647));
    }
    schedule();
    return () => clearTimeout(timer);
  }, [deadline, onExpire]);
}

export default function ReleaseComposer({ plannedRelease, project, tenant, pipelines, credential, routes, salesClosed, backLabel, onBack, onExpired, reviewLink, subjectId, example }:
  Props & { plannedRelease?: string; tenant: string; reviewLink?: ReviewLink; subjectId?: string; example?: ReactNode }) {
  const t = useTranslations("ReleaseFlow");
  const runs = useTranslations("PipelineRuns");
  const library = useTranslations("ReleaseTemplates");
  const [browsing, browse] = useState(false);
  const [loaded, setLoaded] = useState<TemplateOrigin | "custom">();
  const returnFocus = useRef(false);
  const libraryButton = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    if (browsing || !returnFocus.current) return;
    returnFocus.current = false;
    libraryButton.current?.focus();
  }, [browsing]);
  const [view, setView] = useState<"run" | "design" | "development">("run");
  const planText = useTranslations("ReleasePlan");
  const plans = useTranslations("ReleasePlans");
  const [flow, setFlow] = useState<ReleaseFlow>();
  const planStatus = usePlanStatus(flow);
  const [draft, setDraft] = useState<Graph>();
  const [intent, setIntent] = useState<Intent | "REPIN">();
  const [operation, setOperation] = useState<"read" | "write" | undefined>("read");
  const pending = !!operation;
  const [problem, setProblem] = useState<Failure>();
  const [saved, setSaved] = useState(false);
  const [permissionsOpen, setPermissionsOpen] = useState(false);
  const [impactPipeline, setImpactPipeline] = useState<string>();
  const [enforcement, setEnforcement] = useState<EnforcementIntent>();
  const request = useRef<AbortController | undefined>(undefined);
  const header = useRef<HTMLElement>(null);
  const expireApproval = useCallback(() => {
    setIntent(undefined);
    setProblem((last) => last === "changed" || last === "unavailable" ? last : "expired");
  }, []);
  useApprovalDeadline(!pending && flow?.state === "WAITING_APPROVAL" ? flow.expiresAt : undefined, expireApproval);
  const deny = useCallback((status: number) => {
    browse(false);
    setLoaded(undefined);
    setImpactPipeline(undefined);
    setEnforcement(undefined);
    setPermissionsOpen(false);
    setFlow(undefined);
    setDraft(undefined);
    setSaved(false);
    setProblem("denied");
    if (status === 401) onExpired(credential);
  }, [credential, onExpired]);
  const sync = useCallback(async (change?: Command & { expectedVersion: number }, origin?: TemplateOrigin, current?: ReleaseFlow) => {
    if (request.current) return;
    setImpactPipeline(undefined);
    const controller = new AbortController();
    request.current = controller;
    const timeout = setTimeout(() => {
      controller.abort();
      request.current = undefined;
      setPermissionsOpen(false);
      if (reviewLink) setFlow(undefined);
      setProblem("unavailable");
      setOperation(undefined);
    }, 30000);
    controller.signal.addEventListener("abort", () => clearTimeout(timeout), { once: true });
    try {
      const result = await releaseFlow(routes, project.id, credential, controller.signal, change, current);
      if (controller.signal.aborted) return;
      if (change && (result.template?.name !== origin?.name || result.template?.templateId !== origin?.templateId ||
          result.template?.version !== origin?.version || result.template?.contentDigest !== origin?.contentDigest)) {
        throw new HttpProblem(409, "RELEASE_TEMPLATE_CHANGED");
      }
      // A link from My reviews belongs to one frozen batch, never the project's next batch.
      if (reviewLink && (!change || result.state === "WAITING_APPROVAL") &&
          (!isReviewBatch(result) || result.projectId !== reviewLink.projectId ||
          result.version !== reviewLink.version || result.digest !== reviewLink.digest ||
          Date.parse(result.expiresAt) !== Date.parse(reviewLink.expiresAt))) {
        setFlow(undefined);
        setPermissionsOpen(false);
        setProblem("changed");
        return;
      }
      setEnforcement((last) => last?.version === result.version ? last : undefined);
      setFlow(result);
      setDraft(undefined);
      setLoaded(undefined);
      setSaved(change?.action === "SAVE");
      setProblem(expired(result) ? "expired" : undefined);
    } catch (error) {
      if (controller.signal.aborted) return;
      const status = error instanceof HttpProblem ? error.status : 0;
      if (status === 401 || status === 403 || status === 404) {
        deny(status);
      } else {
        setPermissionsOpen(false);
        if (reviewLink) setFlow(undefined);
        setProblem(status === 409 ? "changed" : status === 400 || status === 422 ? "invalid" : "unavailable");
      }
    } finally {
      clearTimeout(timeout);
      if (!controller.signal.aborted) {
        request.current = undefined;
        setOperation(undefined);
      }
    }
  }, [credential, deny, project.id, reviewLink, routes]);

  useReleaseEntry(sync, request, header);

  const editing = flow?.state === "EMPTY" || flow?.state === "DRAFT";
  const impact = flow?.candidates.find(c => c.pipelineId === impactPipeline);
  const graph = draft ?? flow?.graph ?? template(pipelines, false);
  const selected = loaded === "custom" ? undefined : loaded;
  const locked = pending || problem === "changed" || problem === "unavailable";
  const development = view === "development";
  const canvas = !development && (view === "design" || !flow?.digest);
  const editable = editing && !salesClosed;
  const pinned = graph.nodes.some(n => n.task);
  const canRepin = flow?.state === "ARMED" && pinned && !salesClosed && !reviewLink;
  const tasks = usePlanTasks(!browsing && !development && !locked && (editable || canRepin) ? graph : undefined,
    { tenant, project: project.id, routes, credential, onExpired: () => deny(401) });
  const issue = activationIssue(graph) ?? (graph.nodes.some((n) => n.pipelineId && !pipelines.some((p) => p.id === n.pipelineId))
    ? "bindings" : undefined);
  const sources = graph.nodes.filter((n) => n.kind === "VERIFY");
  const ready = flow?.candidates.length === sources.length && flow.candidates.every((c) => c.phase === "PUBLISHED");
  const canPause = flow?.candidates.every((c) => ["NONE", "DEPLOYED", "ROLLED_BACK", "SUPERSEDED"].includes(c.phase));
  const allowed = (action: Decision, status = planStatus) => {
    if (locked || !flow || (salesClosed && !["CANCEL", "RESET", "DEACTIVATE"].includes(action))) return false;
    if ((action === "APPROVE" || action === "REJECT") &&
        (problem === "expired" || subjectId && [flow.author, flow.activatedBy, flow.startedBy].includes(subjectId))) return false;
    if (plannedRelease && action === "START" && !flow.graph?.planRequired) return false;
    if (flow.plan && action === "RELEASE") return status === "OPEN";
    if (flow.plan && (action === "APPROVE" || action === "REJECT")) return status === "OPEN" || status === "UPCOMING";
    if (action === "ACTIVATE") return flow.state === "DRAFT" && !draft && !issue && !tasks.issue;
    if (action === "START") return ready && !tasks.issue;
    if (action === "DEACTIVATE") return canPause;
    return true;
  };
  function edit(next: Graph) {
    if (locked || !editable) return;
    if (sameGraph(next, graph)) return;
    setLoaded(loaded || flow?.template ? "custom" : undefined);
    setDraft(next);
    setSaved(false);
    setProblem(undefined);
  }
  function run(action: Intent | "SAVE", reason = "", plan?: ReleasePlan) {
    setIntent(undefined);
    if (action === "back") return onBack();
    if (action === "parallel" || action === "conditional") {
      return edit({ ...graph, ...template(pipelines, action === "conditional") });
    }
    if (action === "reload") {
      setOperation("read");
      setSaved(false);
      void sync();
    } else if (flow && !locked) {
      if (action === "SAVE" && (!editable || tasks.problem)) return;
      if (action !== "SAVE" && !allowed(action, planStatusAt(flow, Date.now()))) return;
      if (action === "START" && (!!flow.graph?.planRequired !== !!plan || plannedRelease && plan?.release !== plannedRelease)) return;
      if ((action === "APPROVE" || action === "REJECT") && expired(flow)) return expireApproval();
      setOperation("write");
      setSaved(false);
      const body: Command = action === "SAVE" ? { action, graph, ...(selected && { template: {
        templateId: selected.templateId, version: selected.version, contentDigest: selected.contentDigest
      } }) } : command(flow, action, reason, plan);
      void sync({ ...body, expectedVersion: flow.version }, action === "SAVE" ? selected : flow.template, flow);
    }
  }
  const replace = (action: "back" | "reload" | "parallel" | "conditional") =>
    draft || (flow?.graph && (action === "parallel" || action === "conditional")) ? setIntent(action) : run(action);
  function dismissIntent() {
    if (intent === "reload") setPermissionsOpen(false);
    setIntent(undefined);
  }
  const tone = flow?.state === "SUCCEEDED" || flow?.state === "APPROVED" ? "success" :
    flow && ["BLOCKED", "FAILED", "REJECTED", "EXPIRED"].includes(flow.state) ? "danger" : editing ? "neutral" : "info";
  if (plannedRelease && flow?.digest && flow.plan?.release !== plannedRelease) return <>
    <PageHeader title={t("title")} context={project.name} back={{ label: backLabel ?? t("back"), onClick: onBack }} />
    <Alert status="warning">{plans("otherBatch")}</Alert>
  </>;
  if (browsing) return <ReleaseTemplates key={JSON.stringify([tenant, project.id, routes.devops])}
    project={project} tenant={tenant} pipelines={pipelines} routes={routes} credential={credential}
    current={draft ?? flow?.graph} salesClosed={salesClosed} onExpired={() => deny(401)}
    back={() => { returnFocus.current = true; browse(false); }}
    apply={editable && !locked && !reviewLink ? item => {
      setDraft(item.graph);
      setSaved(false);
      setProblem(undefined);
      setLoaded({ templateId: item.templateId, name: item.name, version: item.version, contentDigest: item.digest });
      setView("design");
      returnFocus.current = true;
      browse(false);
    } : undefined} />;
  const templateButton = <Button ref={libraryButton} variant="ghost" size="small" data-action="workflow-templates"
    disabled={pending} onClick={() => browse(true)}><LayoutTemplate aria-hidden />{library("title")}</Button>;
  return <section className={styles.composer} data-release-state={flow?.state} aria-label={t("title")} aria-busy={pending}>
    <PageHeader ref={header} className={styles.header} title={t("title")}
      back={{ label: reviewLink ? t("review.back") : backLabel ?? t("back"), disabled: pending && !!flow, onClick: () => replace("back") }}
      context={<><bdi>{project.name}</bdi>{plannedRelease && <bdi>{plannedRelease}</bdi>}
        {flow && !development && <Badge status={tone}>{t(`state.${flow.state}`)}{flow.version > 0 && ` · v${flow.version}`}</Badge>}
      </>}
      refresh={{ action: "refresh", label: t("refresh"), disabled: pending, refreshing: operation === "read", onClick: () => replace("reload") }}
      actions={!development && <>
        {saved && <span role="status"><CheckCircle2 aria-hidden />{t("saved")}</span>}
        {draft && <span>{t("unsaved")}</span>}
        {flow && <Button variant="ghost" size="small" data-compact-action="" data-action="preview-permissions" aria-haspopup="dialog"
          title={t("preview.title")} aria-label={t("preview.title")}
          disabled={pending} onClick={() => setPermissionsOpen(true)}><ShieldCheck aria-hidden /><span>{t("preview.title")}</span></Button>}
        {flow && permissionsOpen && !intent && <PermissionPreview flow={flow} project={project} credential={credential}
          routes={routes} pending={pending} dirty={!!draft} editable={editable && !locked}
          retryKey={enforcement?.version === flow.version ? enforcement.key : undefined} onIntent={setEnforcement}
          header={header} onDenied={deny} onReload={() => replace("reload")} onClose={() => setPermissionsOpen(false)} />}
        {editable && <Button size="small" variant="secondary" data-action="SAVE"
          disabled={locked || !!tasks.problem || !graph.nodes.length || (!!flow?.graph && !draft)} onClick={() => run("SAVE")}>{t("SAVE")}</Button>}
        {flow && commands(flow).map((action) => <Button key={action} size="small" data-action={action} disabled={!allowed(action)}
          variant={action === "REJECT" ? "danger" : ["CANCEL", "DEACTIVATE"].includes(action) ? "secondary" : "primary"}
          onClick={() => setIntent(action)}>{t(action)}</Button>)}
      </>} />
    {salesClosed && <Alert status="warning">{t("closed")}</Alert>}
    {problem && <Alert status="warning">{t(problem === "expired" ? "review.EXPIRED.description" :
      reviewLink && problem === "changed" ? "review.staleLink" : problem)}</Alert>}
    {!flow && !pending && !reviewLink && <div className={styles.line}>{templateButton}</div>}
    {flow && <>
      <div className={styles.runViews} role="group" aria-label={runs("views")}>
        <strong>{development ? runs("title") : canvas ? runs("design") : runs("run")}
          {canvas && selected && <span data-loaded-template={selected.version}> · <bdi>{selected.name}</bdi> v{selected.version}</span>}
          {canvas && loaded === "custom" && <span data-custom-draft> · {library("custom")}</span>}
        </strong>
        {flow.digest && (development || canvas) && <Button variant="ghost" size="small" data-action="workflow-run"
          onClick={() => setView("run")}><GitBranch aria-hidden />{library("toRun")}</Button>}
        {!development && <Button variant="ghost" size="small" data-action="development-run"
          onClick={() => setView("development")}><ListChecks aria-hidden />{flow.digest ? library("progress") : runs("byRequirement")}</Button>}
        {!canvas && <Button variant="ghost" size="small" data-action="workflow-design" onClick={() => setView("design")}>
          <Workflow aria-hidden />{editable ? runs("design") : library("inspect")}
        </Button>}
        {templateButton}
        {!draft && example}
      </div>
      {!development && !draft && flow.template && <TemplateSource origin={flow.template} />}
      {!development && <>{editing ? <div className={styles.templates}>
        {editable && <div className={styles.line}>
          <span>{t("templates")}</span>
          <Button size="small" variant="secondary" data-template="parallel" disabled={locked} onClick={() => replace("parallel")}>
            <Workflow aria-hidden />{t("parallel")}</Button>
          <Button size="small" variant="secondary" data-template="conditional" disabled={locked} onClick={() => replace("conditional")}>
            <GitBranch aria-hidden />{t("conditional")}</Button>
          <Switch name="plan-required" checked={!!graph.planRequired} disabled={locked || pinned}
            onChange={(e) => edit(e.currentTarget.checked ? { ...graph, planRequired: true } :
              { nodes: graph.nodes, edges: graph.edges })}>{planText("title")}</Switch>
        </div>}
        <span role="status">{issue ? t(issue) : pinned ? t("tasks.locked") : t(flow.state === "EMPTY" || draft ? "saveFirst" : "ready")}</span>
      </div> : <p role="status">{flow.inventoryCheck?.status === "BLOCKED" ?
        t(flow.planChecks?.some(row => row.status === "BLOCKED") ? "inventory.bothBlocked" : "inventory.blocked") :
        flow.planChecks?.some(row => row.status === "BLOCKED") ? t("tasks.blocked") :
        flow.state === "ARMED" && ready ? tasks.issue ? t("tasks.checking") : graph.planRequired ? planText("armed") : t("readyBatch") :
          t(`guidance.${flow.state}`)}</p>}
      {!locked && (canRepin || editable && tasks.issue) && <div className={styles.line}>
        <TaskWarning tasks={tasks} armed={canRepin} />
        {canRepin && <Button size="small" variant="secondary" data-action="REPIN" aria-haspopup="dialog"
          onClick={() => { tasks.refresh(); setIntent("REPIN"); }}>{t("tasks.compare")}</Button>}
      </div>}
      {plannedRelease && !graph.planRequired && <Alert status="warning">{plans("requirePlan")}</Alert>}
      {graph.planRequired && (editing || (flow.state === "ARMED" && !ready)) && <p>{planText("required")}</p>}
      {flow.plan && planStatus && <FrozenPlan plan={flow.plan} status={planStatus} state={flow.state} />}
      </>}
      <div inert={locked || undefined}>
        {canvas && <ReleaseCanvas key={flow.version} graph={graph} state={flow.state} editable={editable} tasks={tasks} results={flow.planChecks}
          onChange={edit} pipelines={pipelines} steps={flow.steps} />}
        {!canvas && pending && <Spinner />}
        {!locked && development && <DevelopmentScope key={flow.version} flow={flow}
          tenant={tenant} pipelines={pipelines} routes={routes} credential={credential} onExpired={() => deny(401)} />}
        {!locked && view === "run" && flow.digest && <ReleaseRun key={flow.version + flow.digest} flow={flow}
          tenant={tenant} pipelines={pipelines} routes={routes} credential={credential} onExpired={() => deny(401)} />}
      </div>
      {!development && !editing && <Batch flow={flow} onInspect={locked ? undefined : setImpactPipeline} />}
      {impact && !locked && <ReleaseImpact flow={flow} candidate={impact} tenant={tenant} routes={routes}
        credential={credential} onDenied={deny} close={() => setImpactPipeline(undefined)} />}
    </>}
    {intent === "REPIN" ? canRepin && !locked && <RepinTasks graph={graph} tasks={tasks} project={project.name}
      header={header} close={dismissIntent} confirm={(teamTasks, reason) => {
        if (!tasks.update || request.current) return;
        dismissIntent();
        setOperation("write");
        void sync({ action: "REPIN", expectedVersion: flow.version, teamTasks, reason }, undefined, flow);
      }} /> : intent === "START" && flow?.graph?.planRequired ?
      allowed("START") && <PlanStart plannedRelease={plannedRelease} project={project.id} tenant={tenant} routes={routes} credential={credential}
        header={header} dismiss={dismissIntent} onExpired={() => { dismissIntent(); deny(401); }}
        confirm={(plan) => run("START", "", plan)}><Impact flow={flow} tasks={tasks} /></PlanStart> :
      intent && <ActionConfirmation intent={intent} flow={flow} header={header}
      tasks={tasks} disabled={(intent === "RELEASE" || intent === "ACTIVATE") && !allowed(intent)}
      onClose={dismissIntent} onConfirm={(reason) => run(intent, reason)} />}
  </section>;
}

function ActionConfirmation({ intent, flow, header, disabled, tasks, onClose, onConfirm }: {
  tasks?: ReturnType<typeof usePlanTasks>;
  intent: Intent; flow?: ReleaseFlow; header: RefObject<HTMLElement | null>; disabled?: boolean;
  onClose(): void; onConfirm(reason: string): void;
}) {
  const t = useTranslations("ReleaseFlow");
  const [reason, setReason] = useState("");
  const note = intent === "APPROVE" || intent === "REJECT" || intent === "CANCEL";
  const showImpact = note || intent === "START" || intent === "RELEASE";
  const invalidNote = !reason.trim() || Array.from(reason.trim()).length > 240 || /\p{Cc}/u.test(reason.trim());
  return <Dialog open title={t(intent)} closeLabel={t("dismiss")} onClose={onClose}
      fallbackFocusRef={header} size={showImpact ? "wide" : "default"}
      footer={<>
        <Button variant="secondary" onClick={onClose}>{t("dismiss")}</Button>
        <Button variant={intent === "CANCEL" || intent === "REJECT" ? "danger" : "primary"}
          data-confirm={intent} disabled={disabled || (note && invalidNote)} onClick={() => onConfirm(reason.trim())}>
          {intent === "parallel" || intent === "conditional" ? t("useTemplate") : intent === "back" ? t("discard") : t(intent)}
        </Button>
      </>}>
      <p className={styles.explanation}>{t(`confirmHint.${intent}`)}</p>
      {note && <FormField label={t("reason")} hint={t("reasonHint")} error={reason && invalidNote && t("reasonHint")}>
        <Input name="release-reason" autoComplete="off" value={reason} required onChange={(e) => setReason(e.currentTarget.value)} />
      </FormField>}
      {flow && showImpact && <Impact flow={flow} />}
      {flow?.template && intent === "ACTIVATE" && <TemplateSource origin={flow.template} />}
      {flow?.graph && intent === "ACTIVATE" && <TaskSelection graph={flow.graph} tasks={tasks} />}
    </Dialog>;
}

type ReviewDecision = "APPROVE" | "REJECT";
type ReviewView = ReleaseReview | "loading" | "submitting" | "accessLost" | "unavailable" | "unknown" |
  "changed" | "EXPIRED" | "APPROVED" | "REJECTED";

export function ProjectReview({ project, routes, credential, salesClosed, onExpired, backLabel, onBack, onCompose, expected }:
  Omit<Props, "pipelines"> & { onCompose?: (link: ReviewLink) => void; expected?: ReviewLink }) {
  const t = useTranslations("ReleaseFlow");
  const [view, setView] = useState<ReviewView>("loading");
  const [decision, setDecision] = useState<ReviewDecision>();
  const header = useRef<HTMLElement>(null);
  const request = useRef<AbortController | undefined>(undefined);
  const task = typeof view === "object" ? view : undefined;
  const status = typeof view === "string" ? view : salesClosed && view.status === "READY" ? "CLOSED" : view.status;
  const batch = status === "READY" ? task?.flow : undefined;
  const planStatus = usePlanStatus(batch);
  const pending = status === "loading" || status === "submitting";
  const expire = useCallback(() => {
    setDecision(undefined);
    setView("EXPIRED");
  }, []);
  useApprovalDeadline(batch?.expiresAt, expire);

  const sync = useCallback(async (submission?: { batch: ReviewBatch; action: ReviewDecision; reason: string }) => {
    if (request.current) return;
    const controller = new AbortController();
    request.current = controller;
    const { signal } = controller;
    const failure = submission ? "unknown" : "unavailable";
    const timer = setTimeout(() => {
      controller.abort();
      request.current = undefined;
      setView(failure);
    }, 30000);
    signal.addEventListener("abort", () => clearTimeout(timer), { once: true });
    const read = () => releaseReview(routes, project.id, credential, signal);
    async function resolveReview(): Promise<ReviewView> {
      try {
        if (submission) {
          const { batch, action, reason } = submission;
          await releaseFlow(routes, project.id, credential, signal,
            { ...command(batch, action, reason), expectedVersion: batch.version }, batch);
          return action === "APPROVE" ? "APPROVED" : "REJECTED";
        }
        const result = await read();
        if (expected && result.flow && (result.flow.projectId !== expected.projectId || result.flow.version !== expected.version ||
            result.flow.digest !== expected.digest || Date.parse(result.flow.expiresAt) !== Date.parse(expected.expiresAt))) return "changed";
        return result.flow && expired(result.flow) ? "EXPIRED" : result;
      } catch (error) {
        if (signal.aborted || !(error instanceof HttpProblem) || error.status !== 409) throw error;
        // Reconcile once, never replay a decision or substitute a new actionable batch.
        const latest = await read();
        return latest.status === "READY" ? "changed" : latest;
      }
    }
    try {
      const result = await resolveReview();
      if (!signal.aborted) setView(result);
    } catch (error) {
      if (signal.aborted) return;
      const code = error instanceof HttpProblem ? error.status : 0;
      setView([401, 403, 404].includes(code) ? "accessLost" : code === 409 ? "changed" : failure);
      if (code === 401) onExpired(credential);
    } finally {
      clearTimeout(timer);
      if (!signal.aborted) request.current = undefined;
    }
  }, [routes, project.id, credential, onExpired, expected]);

  useReleaseEntry(sync, request, header);

  function refresh() {
    if (request.current) return;
    setDecision(undefined);
    setView("loading");
    void sync();
  }
  function confirm(reason: string) {
    if (!batch || !decision || request.current || salesClosed || batch.projectId !== project.id) return;
    if (expired(batch) || planStatusAt(batch, Date.now()) === "EXPIRED") return expire();
    setDecision(undefined);
    setView("submitting");
    void sync({ batch, action: decision, reason });
  }

  return <section className={styles.composer} data-review-status={status} data-review-mode={task?.mode}
    aria-label={t("review.title")} aria-busy={pending}>
    <PageHeader ref={header} title={t("review.title")} context={project.name}
      back={{ label: backLabel ?? t("back"), onClick: onBack, disabled: status === "submitting" }}
      refresh={{ action: "refresh-review", label: t("refresh"), refreshing: status === "loading", disabled: pending, onClick: refresh }}
      actions={batch && onCompose && <Button variant="ghost" data-action="review-compose"
        onClick={() => expired(batch) ? expire() : onCompose({ projectId: batch.projectId, version: batch.version,
          digest: batch.digest, expiresAt: batch.expiresAt })}><Workflow aria-hidden />{t("review.compose")}</Button>} />
    {batch && task && <>
      {batch.plan && planStatus && <FrozenPlan plan={batch.plan} status={planStatus} state={batch.state} checks={batch.planChecks} />}
      <InventoryEvidence flow={batch} />
      <Batch flow={batch} reviewMode={task.mode} />
      <FormActions layout="inline" hint={t("review.hint")}>
        {(["REJECT", "APPROVE"] as const).map((action) => <Button key={action} data-action={action}
          aria-haspopup="dialog" variant={action === "REJECT" ? "secondary" : "primary"}
          onClick={() => expired(batch) ? expire() : setDecision(action)}>{t(action)}</Button>)}
      </FormActions>
      {decision && <ActionConfirmation intent={decision} flow={batch} header={header}
        onClose={() => setDecision(undefined)} onConfirm={confirm} />}
    </>}
    {status !== "READY" && <div role="status" className={styles.reviewResult}>
      {status === "loading" || status === "submitting" ? <span className={styles.line}><Spinner />{t(`review.${status}`)}</span> :
        <EmptyState compact title={t(`review.${status}.title`)} description={t(`review.${status}.description`)}
          icon={status === "APPROVED" || status === "REJECTED" ? <CheckCircle2 /> : <ClipboardCheck />} />}
    </div>}
  </section>;
}

type PermissionView = ReleasePermissions | "loading" | "changed" | "unavailable" | "unknown" | "applied";

function PermissionPreview({ flow, project, credential, routes, pending, dirty, editable, retryKey, onIntent, header, onDenied, onReload, onClose }:
  Pick<Props, "project" | "credential" | "routes"> & {
    flow: ReleaseFlow; pending: boolean; dirty: boolean; editable: boolean; header: RefObject<HTMLElement | null>;
    retryKey?: string; onIntent(intent: EnforcementIntent | undefined): void;
    onDenied(status: number): void; onReload(): void; onClose(): void;
  }) {
  const t = useTranslations("ReleaseFlow.preview");
  const [preview, setPreview] = useState<PermissionView>("loading");
  const [confirmation, setConfirmation] = useState<string>();
  const [posting, setPosting] = useState(false);
  const request = useRef<AbortController | undefined>(undefined);
  const [enforced, setEnforced] = useState(false);
  const input = useRef<HTMLInputElement>(null);
  const trigger = useRef<HTMLButtonElement>(null);
  const refresh = useRef<HTMLButtonElement>(null);
  const id = useId();

  const query = useCallback((submission?: { confirmProjectId: string; key: string }) => {
    if (request.current || pending) return;
    const controller = new AbortController();
    const { signal } = controller;
    request.current = controller;
    const failure = () => enforced ? "applied" : submission ? "unknown" : "unavailable";
    const timeout = setTimeout(() => {
      controller.abort();
      request.current = undefined;
      setPosting(false);
      setConfirmation(undefined);
      setPreview(failure());
    }, 30000);
    signal.addEventListener("abort", () => clearTimeout(timeout), { once: true });
    const operation = submission
      ? enforceReleasePermissions(routes, flow, credential, signal, submission.confirmProjectId, submission.key)
      : releasePermissions(routes, flow, credential, signal);
    return operation.then((result) => {
      if (signal.aborted) return;
      if (result === "ENFORCED") {
        onIntent(undefined);
        setEnforced(true);
        setPosting(false);
        setConfirmation(undefined);
        setPreview("loading");
        return;
      }
      if (result !== "changed" && result.mode === "ENFORCED") {
        setEnforced(true);
        onIntent(undefined);
      }
      // A failed or stale read cannot undo an acknowledged switch.
      setPreview(result !== "changed" && enforced && result.mode === "PREVIEW" ? "applied" : result);
    }, (error: unknown) => {
      if (signal.aborted) return;
      setPosting(false);
      setConfirmation(undefined);
      const status = error instanceof HttpProblem ? error.status : 0;
      if (status === 401 || status === 403) onDenied(status);
      else if (status === 409) {
        onIntent(undefined);
        setPreview("changed");
      } else setPreview(failure());
    }).finally(() => {
      clearTimeout(timeout);
      if (request.current === controller) request.current = undefined;
    });
  }, [credential, enforced, flow, onDenied, onIntent, pending, routes]);

  useEffect(() => {
    if (preview === "loading") void query();
  }, [preview, query]);
  useEffect(() => () => {
    request.current?.abort();
    request.current = undefined;
  }, []);

  const loading = pending || preview === "loading";
  const result = !loading && typeof preview === "object" ? preview : undefined;
  const mode = enforced ? "ENFORCED" : result?.mode;
  const eligible = editable && !dirty && mode === "PREVIEW" && result?.currentGranted &&
    result.permissions.some((entry) => entry.action === "devops.release.activate" && entry.granted);
  const confirming = !!eligible && confirmation !== undefined;
  const canSubmit = confirming && !posting && confirmation === flow.projectId && confirmation === project.id;
  useEffect(() => {
    if (confirming) input.current?.focus();
    else if (document.activeElement === document.body) (trigger.current ?? refresh.current)?.focus();
  }, [confirming]);
  function submit() {
    if (!canSubmit || request.current) return;
    // A retry after a lost response uses the same key and requires a fresh confirmation.
    const key = retryKey ?? requestToken("console-");
    onIntent({ version: flow.version, key });
    setPosting(true);
    void query({ confirmProjectId: confirmation, key });
  }
  function dismiss() {
    if (posting) return;
    if (confirming) setConfirmation(undefined);
    else onClose();
  }

  const grant = (value?: boolean) => <dd>
    {value === undefined ? <Skeleton /> : value ? <><CheckCircle2 aria-hidden />{t("granted")}</>
      : <><LockKeyhole aria-hidden />{t("notGranted")}</>}
  </dd>;
  const original = <section>
    <h3>{t(mode === "ENFORCED" ? "previous" : "current")}</h3>
    <dl><div data-current-action={result?.currentAction} data-granted={result?.currentGranted}>
      <dt>{!result ? <Skeleton /> : result.currentAction === "devops.pipeline.activate"
        ? t("pipelines", { count: result.pipelineCount }) : t("create")}</dt>
      {grant(result?.currentGranted)}
    </div></dl>
  </section>;
  return <div className={styles.permissionDialog} onKeyDownCapture={(event) => {
    if (event.key !== "Escape" || (!confirming && !posting) || event.nativeEvent.isComposing) return;
    event.preventDefault();
    event.stopPropagation();
    if (!event.repeat) dismiss();
  }}>
    <Dialog open title={t(confirming ? "confirmTitle" : "title")} closeLabel={t(confirming ? "cancelSwitch" : "close")}
      headerActions={!confirming && (loading || preview !== "changed") && <RefreshButton ref={refresh} data-action="refresh-permissions"
        label={t("refresh")} refreshing={loading} disabled={posting} onClick={() => setPreview("loading")} />}
      onClose={dismiss} busy={posting} fallbackFocusRef={header} footer={confirming ? <>
        <Button variant="secondary" disabled={posting} onClick={dismiss}>{t("back")}</Button>
        <Button variant="danger" data-confirm="enforce-permissions" loading={posting} disabled={!canSubmit}
          onClick={submit}>{t("confirm")}</Button>
      </> : eligible ? <Button ref={trigger} data-action="enforce-permissions"
        onClick={() => setConfirmation("")}>{t("enforce")}</Button> : undefined}>
      <div className={styles.preview} data-release-permissions={posting ? "saving" : confirming ? "confirm" : loading ? "loading" : result ? "ready" : preview}
        data-permission-mode={mode} aria-busy={loading || posting}>
        <div className={styles.info}>
          <div>
            <div className={styles.permissionMode}>
              <strong>{project.name}</strong>
              {mode && <Badge status={mode === "ENFORCED" ? "info" : "neutral"}>{t(mode)}</Badge>}
            </div>
            <p>{flow.version ? t("saved", { version: flow.version }) : t("empty")}</p>
          </div>
        </div>
        {confirming ? <>
          <Alert status="warning">{t("impact")}</Alert>
          <p>{t("prepare")}</p>
          <div className={styles.projectId}>{t("projectId")} <code>{project.id}</code></div>
          <FormField id={id} label={t("typeId")} hint={t("exact")}
            error={confirmation && confirmation !== project.id && !project.id.startsWith(confirmation) && t("exact")}>
            <Input ref={input} id={id} name="confirm-project-id" required value={confirmation} disabled={posting}
              autoCapitalize="none" autoCorrect="off" spellCheck={false} autoComplete="off"
              onChange={(event) => setConfirmation(event.currentTarget.value)} />
          </FormField>
        </> : !loading && preview === "changed" ? <>
          <p role="alert">{t("changed")}</p>
          <Button variant="secondary" size="small" data-action="reload-flow" onClick={() => { setPreview("loading"); onReload(); }}>{t("reload")}</Button>
        </> : !loading && typeof preview === "string" ? <p role="alert">{t(preview)}</p> : <>
          {mode !== "ENFORCED" && original}
          <section>
            <h3>{t("mine")}</h3>
            {mode ? <p>{t(mode === "ENFORCED" ? "enforcedScope" : "scope")}</p> : <Skeleton />}
            <dl>{releaseActions.map((action, index) => {
              const entry = result?.permissions[index];
              return <div key={action} data-permission={entry?.action} data-granted={entry?.granted}>
                <dt>{t(action)}</dt>{grant(entry?.granted)}
              </div>;
            })}</dl>
          </section>
          {mode === "ENFORCED" && original}
          {mode === "PREVIEW" && dirty && <p role="status">{t("dirty")}</p>}
        </>}
      </div>
    </Dialog>
  </div>;
}

function TemplateSource({ origin }: { origin: TemplateOrigin }) {
  const t = useTranslations("ReleaseTemplates");
  return <details className={styles.proof} data-template-origin={origin.version}>
    <summary>{t("origin")} · <bdi>{origin.name}</bdi> v{origin.version}</summary>
    <dl>
      <div><dt>{t("identifier")}</dt><dd><code>{origin.templateId}</code></dd></div>
      <div><dt>{t("contentDigest")}</dt><dd><code>{origin.contentDigest}</code></dd></div>
    </dl>
  </details>;
}

function Impact({ flow, tasks }: { flow: ReleaseFlow; tasks?: ReturnType<typeof usePlanTasks> }) {
  const t = useTranslations("ReleaseFlow");
  const status = usePlanStatus(flow);
  return <section className={styles.impact} aria-label={t("scope")}>
    {flow.template && <TemplateSource origin={flow.template} />}
    {flow.plan && status && <FrozenPlan plan={flow.plan} status={status} state={flow.state} checks={flow.planChecks} />}
    <InventoryEvidence flow={flow} />
    {flow.state === "ARMED" && flow.graph && <TaskSelection graph={flow.graph} tasks={tasks} />}
    <strong>{t("scope")} · {flow.candidates.length}</strong>
    {flow.candidates.map((item) => <div key={item.pipelineId} className={styles.impactRow}>
      <strong>{item.repository}</strong>
      <span>{t("target")} · {[item.applicationId, item.deploymentId].filter(Boolean).join(" / ") || t("unspecified")}</span>
      {item.manifestDigest && <details>
        <summary>{t("manifestDigest")} · {item.manifestDigest.slice(7, 15)}…{item.manifestDigest.slice(-6)}</summary>
        <code>{item.manifestDigest}</code>
      </details>}
    </div>)}
    {flow.digest && <div className={styles.digest}>{t("digest")} · <code>{flow.digest}</code></div>}
  </section>;
}

function Batch({ flow, reviewMode, onInspect }: {
  flow: ReleaseFlow; reviewMode?: ReleaseReview["mode"]; onInspect?(pipeline: string): void;
}) {
  const t = useTranslations("ReleaseFlow");
  const impact = useTranslations("ReleaseImpact");
  const phase = useTranslations("PipelineConsole");
  const locale = useLocale();
  return <section className={styles.batch} aria-label={t("batch")}>
    <div className={reviewMode ? styles.reviewScope : styles.line}>
      {reviewMode ? <>
        <Badge status="info">{t("state.WAITING_APPROVAL")} · v{flow.version}</Badge>
        <strong>{t("review.scope", { count: flow.candidates.length })}</strong>
        <span>{t(`review.${reviewMode}`)}</span>
      </> : <><ListChecks aria-hidden /><strong>{t(flow.digest ? "frozen" : "batch")}</strong></>}
      {flow.expiresAt && ["WAITING_APPROVAL", "APPROVED"].includes(flow.state) &&
        <span>{t("expires")} <time dateTime={flow.expiresAt}>{flow.plan ?
          new Date(flow.expiresAt).toISOString().slice(0, 19).replace("T", " ") + " UTC" :
          new Date(flow.expiresAt).toLocaleString(locale)}</time></span>}
    </div>
    {reviewMode && flow.template && <TemplateSource origin={flow.template} />}
    {participantRoles.some((role) => flow[role]) && <div className={styles.people}>
      {participantRoles.map((role) => {
        const userId = flow[role];
        if (!userId) return null;
        const username = flow.actors?.find((actor) => actor.id === userId)?.username;
        return <div key={role}><span>{t(role)}</span>
          <UserReference label={t(role)} username={username} userId={userId} />
        </div>;
      })}
    </div>}
    {flow.reason && <p className={styles.reason}><span>{t("reason")}</span><bdi>{flow.reason}</bdi></p>}
    {flow.digest && <details><summary>{t("digest")} · {flow.digest.slice(0, 19)}…</summary><code>{flow.digest}</code></details>}
    {!flow.candidates.length && <p>{t("waiting")}</p>}
    {flow.candidates.map((c) => <details key={c.pipelineId} data-pipeline-id={c.pipelineId}>
      <summary><span className={styles.candidate}>
        <strong>{c.repository}</strong>
        <span>{reviewMode && <span>{phase("pipeline")} · </span>}{c.pipelineId}</span>
        <span>{reviewMode && <span>{t("target")} · </span>}{[c.applicationId, c.deploymentId].filter(Boolean).join(" / ") || "—"}</span>
        <Badge status={c.phase.endsWith("FAILED") ? "danger" : ["PUBLISHED", "DEPLOYED"].includes(c.phase) ? "success" : "neutral"}>
          {c.phase === "NONE" ? t("waiting") : c.phase === "PUBLISHED" && flow.state === "WAITING_APPROVAL"
            ? t("review.artifactReady") : phase(c.phase)}</Badge>
      </span></summary>
      <dl>{reviewMode && <div className={styles.reviewPipeline}><dt>{phase("pipeline")}</dt><dd>{c.pipelineId}</dd></div>}
        {(["runId", "mergeCommit", "manifestDigest", "attempt", "generation"] as const).map((key) =>
        c[key] !== undefined && <div key={key}><dt>{t(key)}</dt><dd>{c[key]}</dd></div>)}</dl>
      {onInspect && c.applicationId && c.deploymentId && c.generation && c.component && c.resourceVersion &&
        <Button className={styles.inspect} size="small" variant="secondary" data-action="release-impact"
          aria-haspopup="dialog" aria-label={impact("open", { name: c.repository })}
          onClick={() => onInspect(c.pipelineId)}>{impact("title")}</Button>}
    </details>)}
  </section>;
}
