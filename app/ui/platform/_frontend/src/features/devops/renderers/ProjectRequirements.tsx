"use client";

import { lazy, Suspense, useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { useTranslations } from "next-intl";
import { ChevronLeft, ChevronRight, FileText, GitPullRequest, Pencil } from "lucide-react";
import {
  Alert, Badge, Button, ContentPage, CreateButton, Dialog, EmptyState, FormActions, FormField, Input, PageHeader, Spinner, Table,
  type CursorPosition
} from "@ui/xiak";
import { HttpProblem, requestToken } from "@/infrastructure/http/jsonRequest";
import { decisions, validText, type Decision } from "../domain/requirement";
import { deliveryClient, type DeliveryRoutes, type ChangeReference } from "../repositories/delivery";
import { projectActions, type ProjectAction, type ResourceChoice } from "../repositories/provisioning";
import {
  requirementsClient, type Requirement, type RequirementCommand, type RequirementPage, type RequirementDelivery
} from "../repositories/requirements";
import { DirectoryFooter, DirectoryTable, UtcTimestamp, useDirectoryPagination } from "./DirectoryTable";
import { ChangeDetails, Details, State, TaskRequirement } from "./RequirementDetails";
import { IntegrationReviewDialog } from "./IntegrationReviewDialog";
import { ReleaseDutyDialog } from "./ReleaseDutyDialog";
import { ReleaseIntegrationDialog } from "./ReleaseIntegrationDialog";
import { JiraAccess } from "./JiraAccess";
import { RequirementEditor } from "./RequirementEditor";
import { ScheduleTools, VersionCalendar, type ScheduleView } from "./VersionCalendar";
import { ReleaseBaseline } from "./ReleaseBaseline";
import { PipelineEvidence, WorkflowTrace } from "./WorkflowRun";
import { WorkflowVerification } from "./WorkflowVerification";
import { useProjectRead, type ProjectReadResult } from "./useProjectRead";
import styles from "./ProjectRequirements.module.css";

const DevelopmentTasks = lazy(() => import("./DevelopmentTasks"));

type RelatedRun = ChangeReference & { replayId?: string };
type Props = {
  calendar?: boolean; jiraAccess?: boolean;
  grants?: ReadonlySet<ProjectAction>; onRefreshGrants?(): void;
  entry?: Selection & { release: string };
  routes: DeliveryRoutes; tenant: string; credential: string; project: ResourceChoice; linked?: RelatedRun;
  subjectId?: string; salesClosed: boolean; backLabel?: string; onBack(): void; onExpired(): void;
};
type Selection = { id: string; version?: number; latest: number };
type Client = ReturnType<typeof requirementsClient>;
type Source = {
  grants?: ReadonlySet<ProjectAction>; onRefreshGrants?(): void;
  delivery: ReturnType<typeof deliveryClient>; project: string; onExpired(): void; onDenied(): void;
  routes: DeliveryRoutes; tenant: string; credential: string;
};

function mayChange(source: Source, action: RequirementCommand["action"]) {
  const permission = action === "SAVE" || action === "DEFER" ? projectActions.RequirementEdit :
    action === "APPROVE" || action === "RETURN" ? projectActions.RequirementReview : projectActions.RequirementAccept;
  return !!source.grants?.has(permission);
}

export function TaskGateSummary({ gate, accepted, missingChanges, alongsideDelivery }: {
  gate: NonNullable<Requirement["taskGate"]>; accepted?: boolean; missingChanges?: boolean; alongsideDelivery?: boolean;
}) {
  const t = useTranslations("Requirements.tasks");
  const stale = gate.status === "STALE";
  const ready = gate.status === "READY";
  const reasons = [
    ["unmerged", gate.total - gate.merged], ["untested", gate.untested],
    ["pending", gate.pending], ["returned", gate.returned]
  ] as const;
  return <section data-task-gate={gate.status} className={styles.taskGate} aria-label={t("title")}>
    <div className={styles.row}>
      <strong>{t(accepted ? "snapshot" : "title")}</strong>
      <Badge status={ready ? "success" : "warning"}>{t(gate.status)}</Badge>
      {!stale && <>
        <span>{t("merged", { count: gate.merged, total: gate.total })}</span>
        <span>{t("passed", { count: gate.passed, total: gate.total })}</span>
        <span data-open-defects={gate.openDefects}>{t("defects", { count: gate.openDefects })}</span>
      </>}
    </div>
    {stale ? <p>{t("relink")}</p> : ready ?
      !alongsideDelivery && <p>{accepted ? t("sealed", { version: gate.requirementVersion }) : t(missingChanges ? "link" : "sign")}</p> :
      <div className={styles.row}>
        {reasons.map(([key, count]) => count > 0 && <span key={key}>{t(key, { count })}</span>)}
        {gate.openDefects > 0 && <span>{t("retest")}</span>}
      </div>}
  </section>;
}

export default function ProjectRequirements({ entry, grants, onRefreshGrants, calendar, jiraAccess, routes, tenant, credential, project, subjectId, salesClosed, linked, backLabel, onBack, onExpired }: Props) {
  const t = useTranslations("Requirements");
  const [selection, open] = useState<Selection | "new" | undefined>(entry);
  const [assigned, showAssigned] = useState(false);
  const returnToAssignment = useRef(false);
  const [jira, showJira] = useState(false);
  const [pages, browse] = useState<string[]>([]);
  const [position, remember] = useState<CursorPosition>();
  const [view, update] = useState<ScheduleView>({ calendar });
  const [revision, reload] = useState(0);
  const [denied, deny] = useState(false);
  const header = useRef<HTMLElement>(null);
  const client = useMemo(() => requirementsClient(tenant, project.id, credential, routes), [tenant, project.id, credential, routes]);
  const delivery = useMemo(() => deliveryClient(tenant, credential, routes), [tenant, credential, routes]);
  const onDenied = useCallback(() => { deny(true); showAssigned(false); open(undefined); browse([]); remember(undefined); update({}); }, []);
  const source = { delivery, project: project.id, onExpired, onDenied, routes, credential, tenant, grants, onRefreshGrants };
  const manageTeam = mayChange(source, "SAVE") && !!grants?.has(projectActions.ReleaseActivate);
  const after = pages.at(-1);
  const read = useMemo(() => selection || denied || entry || jiraAccess ? undefined :
    (signal: AbortSignal) => client.list(after, linked, signal, view.release), [selection, denied, entry, jiraAccess, client, after, linked, view.release]);
  const result = useProjectRead<RequirementPage>(read, onExpired, ({ error }) => {
    if (error === "denied") onDenied();
  }, 0, revision);
  // The query above contains only revisions that explicitly include this
  // run. Resolve the task through the admitted check, never by MR or commit.
  const assignment = useMemo(() => !linked || !result?.data ? undefined : async (signal: AbortSignal) => {
    const check = await delivery.change(project.id, { pipelineId: linked.pipelineId, inputDigest: linked.inputDigest,
      runId: linked.replayId ?? linked.runId }, signal);
    const { flow, pipelineId, inputDigest, repositoryBindingId } = check;
    if (linked.replayId && flow.replayOfRunId !== linked.runId) throw new HttpProblem(409, "ORIGINAL_CHECK_CHANGED");
    const origin = flow.replayOfRunId ? await delivery.originalChange(project.id,
      { ...flow, pipelineId, inputDigest, repositoryBindingId }, signal) : check;
    const task = origin.task;
    return task?.requirement ? { title: task.title, link: task.requirement, runId: origin.flow.runId } : null;
  }, [linked, result, delivery, project.id]);
  const origin = useProjectRead(assignment, onExpired);
  useEffect(() => {
    if (!selection && !assigned) header.current?.focus({ preventScroll: true });
  }, [selection, denied, assigned]);
  useEffect(() => {
    if (!linked || selection || assigned) return;
    const refresh = () => reload(value => value + 1);
    window.addEventListener("focus", refresh);
    return () => window.removeEventListener("focus", refresh);
  }, [linked, selection, assigned]);

  if (assigned && origin?.data) return <TaskRequirement tenant={tenant} project={project.id} credential={credential}
    routes={routes} link={{ ...origin.data.link, latest: origin.data.link.latestVersion }}
    backLabel={t("backRelated")} onExpired={onExpired} onDenied={onDenied}
    onBack={() => { returnToAssignment.current = true; showAssigned(false); reload(value => value + 1); }} />;

  if (jiraAccess) return <section ref={header} tabIndex={-1} className={styles.workspace} data-jira-project={project.id}>
    <PageHeader title={t("jira.title")} context={project.name} back={{ label: backLabel ?? t("back"), onClick: onBack }} />
    <JiraAccess embedded manageTeam={manageTeam} key={project.id} client={client} salesClosed={salesClosed} subject={subjectId}
      expired={onExpired} close={onBack} />
  </section>;

  return <section ref={header} tabIndex={-1} data-project-requirements={project.id}
    aria-label={t(linked ? "related" : "title")} className={styles.workspace}>
    {!selection && <PageHeader title={t(linked ? "related" : "title")} context={project.name}
      back={{ label: backLabel ?? t("back"), onClick: onBack }}
      refresh={entry ? undefined : { action: "refresh-requirements", label: t("refresh"), refreshing: !!read && !result,
        onClick: () => { deny(false); onRefreshGrants?.(); reload(revision + 1); } }}
      actions={!entry && !denied && !linked && <>
        <Button variant="secondary" data-action="jira-access" aria-haspopup="dialog" onClick={() => showJira(true)}>{t("jira.title")}</Button>
        {!salesClosed && mayChange(source, "SAVE") && <CreateButton data-action="new-requirement" label={t("new")} onClick={() => open("new")} />}
      </>} />}
    {jira && !selection && !denied && <JiraAccess manageTeam={manageTeam} key={project.id} client={client} salesClosed={salesClosed} subject={subjectId}
      expired={onExpired} close={() => showJira(false)} />}
    {!selection && linked && !denied && <>
      <div className={`${styles.row} ${styles.linked}`}><GitPullRequest aria-hidden /><bdi>{linked.pipelineId}</bdi>
        <Table.Identifier value={linked.runId} /></div>
      {assignment && (!origin ? <Spinner /> : origin.error ? <Alert role="alert" status="warning">{t("assignmentUnavailable")}</Alert> :
        origin.data && <section className={styles.taskGate} data-assignment-run={origin.data.runId}>
          <div className={styles.row}>
            <strong>{t(origin.data.runId === linked.runId ? "assignedRequirement" : "originalRequirement")}</strong>
            <Table.PrimaryAction data-action="assigned-requirement" ref={button => {
              if (button && returnToAssignment.current) { returnToAssignment.current = false; button.focus(); }
            }} onClick={() => showAssigned(true)}>
              {origin.data.link.title} · v{origin.data.link.version}
            </Table.PrimaryAction>
            {origin.data.link.latestVersion > origin.data.link.version && <Badge>{t("latestRevision", { version: origin.data.link.latestVersion })}</Badge>}
          </div>
          <p>{t("sourceTask", { title: origin.data.title })}</p>
          {origin.data.runId !== linked.runId && <div className={styles.row}>
            <span>{t("originalRun")}</span><Table.Identifier value={origin.data.runId} />
          </div>}
        </section>)}
    </>}
    {denied ? <Alert status="warning" role="alert">{t("denied")}</Alert> :
      !selection ? <Directory salesClosed={salesClosed} subjectId={subjectId} client={client} source={source} linked={linked} result={result} pages={pages}
        initial={position} remember={remember} browse={browse} open={open} view={view} update={update} search={(release) => {
          update({ calendar: view.calendar, release });
          browse([]);
          reload(revision + 1);
        }} /> :
        <RecordPage project={project} key={JSON.stringify(selection)} client={client} source={source} selection={selection}
          salesClosed={salesClosed} subjectId={subjectId} returnLabel={entry && backLabel} fromRelease={entry?.release}
          open={next => entry && !next ? onBack() : open(next)} />}
  </section>;
}

function Directory({ client, source, linked, result, pages, browse, initial, remember, open, view, update, search, subjectId, salesClosed }: {
  initial?: CursorPosition; remember(position: CursorPosition): void;
  subjectId?: string; salesClosed: boolean;
  client: Client; source: Source; linked?: ChangeReference; result: ProjectReadResult<RequirementPage> | undefined; pages: string[];
  view: ScheduleView; update(view: ScheduleView): void; search(release?: string): void;
  browse(pages: string[]): void; open(selection: Selection): void;
}) {
  const t = useTranslations("Requirements");
  const collection = useTranslations("Collection");
  const [inspecting, inspect] = useState(false);
  const [duty, showDuty] = useState(false);
  const [baseline, showBaseline] = useState(false);
  const { paginate, reset, pageSize, offsets } = useDirectoryPagination({
    cursors: pages, browse, initial, next: result?.data?.nextAfter,
    onChange: () => update({ calendar: view.calendar, release: view.release })
  });
  useLayoutEffect(() => { remember({ pageSize, offsets }); }, [remember, pageSize, offsets]);
  const visible = paginate(result?.data?.items ?? []);
  const columns = Table.columns({
    requirement: { label: t("requirement"), shape: "identity", compact: "main" },
    release: { label: t("release"), shape: "text", compact: "summary" },
    planned: { label: t("plannedAt"), shape: "date" },
    state: { label: t("state"), shape: "status", compact: "status" },
    updated: { label: t("updatedAt"), shape: "date" }
  });
  const error = result?.error && <Alert status="warning">{t(result.error)}</Alert>;
  if (linked && !view.release && !pages.length && result?.data && !result.data.items.length) {
    return <p data-included-requirements="0">{t("noRelated")}</p>;
  }
  const empty = { icon: <FileText />, title: t(view.release ? "noRelease" : "empty") };
  return <>
    {linked && result?.data && <strong>{t("includedRequirements")}</strong>}
    <ScheduleTools view={view} update={update} search={release => { reset(); search(release); }}
      baseline={!linked && result?.data ? () => showBaseline(true) : undefined}
      duty={!linked && result?.data ? () => showDuty(true) : undefined}
      inspect={!linked && result?.data ? () => inspect(true) : undefined} />
    {baseline && !linked && view.release && <ReleaseBaseline client={client} release={view.release}
      onExpired={source.onExpired} onDenied={source.onDenied} onClose={() => showBaseline(false)} />}
    {duty && !linked && view.release && <ReleaseDutyDialog client={client} release={view.release}
      subjectId={subjectId} salesClosed={salesClosed} onExpired={source.onExpired} onDenied={source.onDenied}
      onClose={() => showDuty(false)} />}
    {inspecting && !linked && view.release && <ReleaseIntegrationDialog canTest={!!source.grants?.has(projectActions.IntegrationTest)} subjectId={subjectId} client={client} release={view.release} salesClosed={salesClosed}
      workflow={report => <WorkflowTrace key={report.digest} {...source} members={report.items} />}
      onExpired={source.onExpired} onDenied={source.onDenied} onClose={() => inspect(false)}
      openMember={({ id, version }) => open({ id, version, latest: version })} />}
    {view.calendar ? <ContentPage.Directory>
      {error || (!result ? <Spinner /> : visible.rows.length ? <VersionCalendar items={visible.rows}
        view={view} update={update} paginated={!!visible.controls.previous || !!visible.controls.next}
        state={value => <State value={value} />} open={({ id, version }) => open({ id, latest: version })} /> :
        <EmptyState compact {...empty} />)}
      <DirectoryFooter page={visible} loading={!result} />
    </ContentPage.Directory> :
      <DirectoryTable aria-label={t("title")} className={styles.table} columns={columns}
        page={visible} loading={!result} empty={empty} error={error}>
        {row => <Table.Row key={row.id} data-requirement-id={row.id} detailLabel={collection("rowDetails", { name: row.title })}>
          <td {...columns.cell("requirement")}>
            <Table.PrimaryAction data-action="open-requirement" onClick={() => open({ id: row.id, latest: row.version })}>
              {row.title}
            </Table.PrimaryAction>
            <small data-row-extra><bdi>{row.id}</bdi> · v{row.version}</small>
          </td>
          <td {...columns.cell("release")}><bdi>{row.release}</bdi></td>
          <td {...columns.cell("planned")}><UtcTimestamp precision="minute" value={row.plannedAt} /></td>
          <td {...columns.cell("state")}><State value={row.state} /></td>
          <td {...columns.cell("updated")}><UtcTimestamp precision="minute" value={row.updatedAt} /></td>
        </Table.Row>}
      </DirectoryTable>}
  </>;
}

function DeliverySummary({ check }: { check: RequirementDelivery }) {
  const t = useTranslations("Requirements.delivery");
  const sealed = check.status === "ACCEPTED";
  const count = check.items.filter(row => row.status === "DEPLOYED").length;
  return <section data-delivery-check={check.status} className={styles.taskGate} aria-label={t(sealed ? "snapshot" : "title")}>
    <div className={styles.row}>
      <strong>{t(sealed ? "snapshot" : "title")}</strong>
      <Badge status={check.status === "BLOCKED" ? "warning" : "success"}>
        {t(check.status, { count, total: check.items.length })}
      </Badge>
      {check.digest && <span className={styles.row}>{t("digest")}<Table.Identifier value={check.digest} /></span>}
    </div>
    {sealed && <p>{t("sealed", { version: check.requirementVersion })}</p>}
    <ul className={styles.deployments}>
      {check.items.map(row => <li key={row.runId} data-deployment-status={row.status}>
        <div className={styles.row}>
          <bdi>{row.pipelineId}</bdi>
          <Table.Identifier value={row.runId} />
          {!row.receipt && <span>{t(row.status)}</span>}
        </div>
        {row.receipt && <details data-deployment-receipt="">
          <summary>{t("receipt", { version: row.receipt.version })}</summary>
          <div className={styles.row}>{t("operation")}<Table.Identifier value={row.receipt.operationId} /></div>
          <div className={styles.row}>{t("manifest")}<Table.Identifier value={row.receipt.manifestDigest} /></div>
        </details>}
      </li>)}
    </ul>
  </section>;
}

function RecordPage({ client, source, selection, salesClosed, subjectId, open, project, returnLabel, fromRelease }: {
  returnLabel?: string; fromRelease?: string;
  project: ResourceChoice;
  client: Client; source: Source; selection: Selection | "new"; salesClosed: boolean; subjectId?: string;
  open(selection?: Selection): void;
}) {
  const t = useTranslations("Requirements");
  const read = useMemo(() => async (signal: AbortSignal) => {
    if (selection === "new") return null;
    const current = await client.get(selection.id, selection.version, signal);
    if (fromRelease && !selection.version && current.release !== fromRelease) throw new HttpProblem(409, "REQUIREMENT_MOVED");
    return current;
  }, [selection, client, fromRelease]);
  const [revision, reload] = useState(0);
  const result = useProjectRead(read, source.onExpired, ({ error }) => {
    if (error === "denied") source.onDenied();
  }, 0, revision);
  const [receipt, setReceipt] = useState<Requirement>();
  const [tasks, showTasks] = useState(false);
  const taskText = useTranslations("DevelopmentTasks");
  const item = receipt ?? result?.data;
  const canAccept = item?.deliveryCheck?.status === "READY" && (!item.taskGate || item.taskGate.status === "READY");
  const history = selection !== "new" && selection.version !== undefined;
  const [editing, edit] = useState(selection === "new");
  const [evidence, inspect] = useState<ChangeReference>();
  const [reviewing, review] = useState(false);
  const [confirmation, decide] = useState<{ action: Decision; grants: Source["grants"] }>();
  const decision = confirmation?.grants === source.grants ? confirmation?.action : undefined;
  const [busy, pending] = useState(false);
  const [problem, fail] = useState<"changed" | "createConflict" | "jiraConflict" | "unknown" | "invalid">();
  const draftId = useRef<string>(undefined);
  const key = useRef<{ intent: string; token: string }>(undefined);
  const request = useRef<AbortController>(undefined);
  const header = useRef<HTMLElement>(null);
  useEffect(() => () => request.current?.abort(), []);
  useEffect(() => { header.current?.focus(); }, [editing, evidence, receipt, problem]);

  async function submit(command: RequirementCommand) {
    if (salesClosed || history || !mayChange(source, command.action) || request.current || problem === "changed" ||
        command.expectedVersion !== (item?.version ?? 0) || (!item && selection !== "new")) return;
    if (command.action === "SAVE") {
      if (!editing || item?.state === "ACCEPTED") return;
    } else if (!item || !(decisions[item.state] as readonly Decision[]).includes(command.action) ||
        (command.action !== "DEFER" && subjectId === item.owner) || (command.action === "ACCEPT" && (!canAccept || problem))) return;
    if (command.action === "ACCEPT") command = { ...command, deliveryDigest: item?.deliveryCheck?.digest,
      ...(item?.taskGate && { taskDigest: item.taskGate.digest }) };
    const controller = new AbortController();
    request.current = controller;
    // Keep the same resource for retries, including an unconfirmed first save.
    const id = item?.id ?? (draftId.current ??= requestToken("req-"));
    const intent = JSON.stringify([id, command]);
    if (key.current?.intent !== intent) key.current = { intent, token: requestToken("console-") };
    const timer = setTimeout(() => {
      controller.abort();
      request.current = undefined;
      pending(false);
      fail("unknown");
    }, 30000);
    controller.signal.addEventListener("abort", () => clearTimeout(timer), { once: true });
    pending(true);
    fail(undefined);
    decide(undefined);
    try {
      const saved = await client.submit(id, command, key.current.token, controller.signal,
        command.action === "ACCEPT" ? item?.deliveryCheck : undefined);
      if (controller.signal.aborted) return;
      key.current = undefined;
      edit(false);
      setReceipt(saved);
    } catch (error) {
      if (controller.signal.aborted) return;
      const code = error instanceof HttpProblem ? error.status : 0;
      if (code === 403 || code === 401 || code === 404) {
        source.onDenied();
        if (code === 401) source.onExpired();
      } else if (code === 409) {
        fail(item ? "changed" : command.action === "SAVE" && command.jira ? "jiraConflict" : "createConflict");
      } else fail(code === 400 || code === 422 ? "invalid" : "unknown");
    } finally {
      clearTimeout(timer);
      if (!controller.signal.aborted) { request.current = undefined; pending(false); }
    }
  }

  function refresh() {
    if (busy) return;
    source.onRefreshGrants?.();
    if (item && (selection === "new" || history)) return open({ id: item.id, latest: item.version });
    fail(undefined);
    setReceipt(undefined);
    edit(false);
    reload(revision + 1);
  }
  const canEdit = !salesClosed && !history && mayChange(source, "SAVE");
  const editable = editing && canEdit;
  const permitted = item && !history && !salesClosed ? decisions[item.state].filter(action => mayChange(source, action)) : [];
  const latest = history ? selection.latest : item?.version;
  if (item && tasks) return <Suspense fallback={<Spinner />}>
    <DevelopmentTasks project={project} credential={source.credential} tenant={source.tenant} routes={source.routes}
      subjectId={subjectId} requirement={item} salesClosed={salesClosed || item.state === "ACCEPTED" || item.state === "DEFERRED"}
      onExpired={source.onExpired} backLabel={taskText("backRequirement")}
      onBack={() => { showTasks(false); refresh(); }} />
  </Suspense>;
  if (item && evidence) return <ChangeDetails source={source} reference={evidence} onBack={() => inspect(undefined)} />;
  return <article className={styles.record} data-requirement-state={item?.state} data-requirement-version={item?.version}
    data-history={history || undefined}>
    <PageHeader ref={header} title={t(editable ? item ? "edit" : "new" : "details")}
      back={{ action: fromRelease ? "back-progress" : "back", label: returnLabel ?? t("returnList"), disabled: busy, onClick: () => open() }}
      context={item && <><State value={item.state} /><span>{item.id} · v{item.version}</span></>}
      refresh={!history && (!editable || (item && problem)) && (item || selection !== "new") ? {
        action: "refresh-requirement", label: t("refresh"), refreshing: !result && !item, disabled: busy, onClick: refresh
      } : undefined}
      actions={(!editable || (item && problem)) && <>
        {item && !history && !editing && !problem &&
          <Button size="small" variant="ghost" data-action="requirement-tasks" disabled={busy}
            onClick={() => showTasks(true)}>{taskText("related")}</Button>}
        {item && latest && <>
          <Button size="small" disabled={busy || item.version <= 1} variant="ghost" data-action="previous-version"
            aria-label={t("previous")} title={t("previous")}
            onClick={() => open({ id: item.id, version: item.version - 1, latest })}>
            <ChevronLeft aria-hidden /><span className={styles.toolLabel}>{t("previous")}</span></Button>
          <Button size="small" variant="ghost" data-action="next-version" disabled={busy || item.version >= latest}
            aria-label={t("next")} title={t("next")}
            onClick={() => open({ id: item.id, version: item.version + 1, latest })}>
            <span className={styles.toolLabel}>{t("next")}</span><ChevronRight aria-hidden /></Button>
        </>}
        {history && <Button size="small" variant="ghost" data-action="refresh-requirement" disabled={busy || !result}
          onClick={refresh}>{t("latest")}</Button>}
        {item && canEdit && !editing && !problem && item.state !== "ACCEPTED" &&
          <Button data-action="edit-requirement" variant="secondary" size="small" disabled={busy}
            aria-label={t("edit")} title={t("edit")} onClick={() => edit(true)}>
            <Pencil aria-hidden /><span className={styles.editLabel}>{t("edit")}</span></Button>}
      </>} />
    {history && <p role="status">{t("history")}</p>}
    {result?.error && <Alert status="warning">{t(result.error)}</Alert>}
    {problem && <Alert status="warning">{t(problem)}</Alert>}
    {!result && !editable && <Spinner />}
    {editable ? <RequirementEditor client={client} subject={subjectId} source={source} item={item ?? undefined} busy={busy} stale={problem === "changed"}
      onCancel={() => {
        if (!item) return open();
        edit(false);
        if (problem === "invalid") fail(undefined);
      }}
      onSave={content => void submit({ action: "SAVE", expectedVersion: item?.version ?? 0, ...content })} /> :
      item && <>
        {!problem && (item.taskGate || item.deliveryCheck) && <div>
          {item.taskGate && <TaskGateSummary gate={item.taskGate} accepted={item.state === "ACCEPTED"}
            missingChanges={!item.changes.length} alongsideDelivery={!!item.deliveryCheck} />}
          {item.deliveryCheck && <DeliverySummary check={item.deliveryCheck} />}
        </div>}
        {!history && item.state === "REVIEWED" && item.changes.length > 0 && !item.deliveryCheck && !problem &&
          <p>{t("delivery.refresh")}</p>}
        {item.changes.length > 0 && !problem && !busy && !reviewing && !decision &&
          <WorkflowTrace key={item.version} {...source} members={item.changes} />}
        <Details item={item} busy={busy} inspect={inspect}
          check={!history && !problem && item.changes.length ? () => review(true) : undefined} />
        {reviewing && <IntegrationReviewDialog grants={source.grants} client={client} item={item} onExpired={source.onExpired}
          subjectId={subjectId} salesClosed={salesClosed}
          run={(row, ordinal) => <PipelineEvidence key={row.runId} {...source} observation={row} name={row.pipelineId}
            verification={!history && item.state === "REVIEWED" ? original =>
              <WorkflowVerification {...source} original={original} item={item} row={row} ordinal={ordinal}
                readOnly={salesClosed || !subjectId || !source.grants?.has(projectActions.IntegrationTest)} /> : undefined} />}
          onDenied={source.onDenied} onClose={(stale) => { review(false); if (stale) fail("changed"); }}
          onReload={() => { review(false); refresh(); }} />}
        {permitted.length > 0 && <FormActions layout="inline"
          hint={subjectId === item.owner && permitted.some(action => action !== "DEFER") ? t("separation") : t(`hint.${item.state}`)}>
          {[...permitted].reverse().map((action) => <Button key={action} data-action={action} aria-haspopup="dialog"
            variant={action === "APPROVE" || action === "ACCEPT" ? "primary" : "secondary"}
            disabled={busy || problem === "changed" || (action !== "DEFER" && subjectId === item.owner) ||
              (action === "ACCEPT" && (!canAccept || !!problem))} onClick={() => decide({ action, grants: source.grants })}>{t(action)}</Button>)}
        </FormActions>}
        {decision && permitted.includes(decision) && <DecisionPrompt action={decision} item={item} close={() => decide(undefined)}
          onConfirm={(reason) => void submit({ action: decision, expectedVersion: item.version, reason })} />}
      </>}
  </article>;
}

function DecisionPrompt({ action, item, close, onConfirm }: {
  action: Decision; item: Requirement; close(): void; onConfirm(reason: string): void;
}) {
  const t = useTranslations("Requirements");
  const [reason, setReason] = useState("");
  return <Dialog open title={t(action)} closeLabel={t("cancel")} onClose={close}
    footer={<><Button variant="secondary" onClick={close}>{t("cancel")}</Button>
      <Button data-confirm={action} disabled={!validText("reason", reason)}
        variant={action === "REPORT_DEFECT" || action === "RETURN" ? "danger" : "primary"}
        onClick={() => onConfirm(reason)}>{t(action)}</Button></>}>
    <div className={styles.picker}>
      <strong>{item.title} · {item.id} · v{item.version}</strong>
      <p>{t(`confirm.${action}`)}</p>
      {action === "ACCEPT" && item.deliveryCheck && <DeliverySummary check={item.deliveryCheck} />}
      <FormField label={t("reason")} id="requirement-reason" hint={t("reasonHint")}
        error={!!reason && !validText("reason", reason) && t("reasonHint")}>
        <Input id="requirement-reason" name="requirement-reason" value={reason} autoComplete="off" required
          onChange={(e) => setReason(e.currentTarget.value)} />
      </FormField>
    </div>
  </Dialog>;
}
