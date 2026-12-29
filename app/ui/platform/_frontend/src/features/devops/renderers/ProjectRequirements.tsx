"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useTranslations } from "next-intl";
import { ChevronLeft, ChevronRight, FileText, GitMerge, GitPullRequest, Pencil, Plus, RefreshCw } from "lucide-react";
import {
  Alert, Badge, Button, ContentPage, Dialog, EmptyState, FormField, Input, Spinner, Table, TablePagination, Typography, UserReference
} from "@ui/xiak";
import { HttpProblem, requestToken } from "@/infrastructure/http/jsonRequest";
import { decisions, validText, type Decision, type RequirementState } from "../domain/requirement";
import { deliveryClient, type DeliveryRoutes, type ChangeReference } from "../repositories/delivery";
import type { ResourceChoice } from "../repositories/provisioning";
import {
  requirementsClient, type Requirement, type RequirementCommand, type RequirementPage
} from "../repositories/requirements";
import { RunDetails } from "./DeliveryWorkbench";
import { IntegrationReviewDialog } from "./IntegrationReviewDialog";
import { ReleaseDutyDialog } from "./ReleaseDutyDialog";
import { ReleaseIntegrationDialog } from "./ReleaseIntegrationDialog";
import { RequirementEditor } from "./RequirementEditor";
import { ScheduleTools, VersionCalendar, type ScheduleView } from "./VersionCalendar";
import { ReleaseBaseline } from "./ReleaseBaseline";
import { useProjectRead } from "./useProjectRead";
import styles from "./ProjectRequirements.module.css";

type Props = {
  routes: DeliveryRoutes; tenant: string; credential: string; project: ResourceChoice; linked?: ChangeReference;
  subjectId?: string; salesClosed: boolean; onBack(): void; onExpired(): void;
};
type Selection = { id: string; version?: number; latest: number };
type Client = ReturnType<typeof requirementsClient>;
type Source = {
  delivery: ReturnType<typeof deliveryClient>; project: string; onExpired(): void; onDenied(): void;
};

function Stamp({ value }: { value: string }) {
  return <time dateTime={value} title={value}>{value.slice(0, 16).replace("T", " ")} UTC</time>;
}
function State({ value }: { value: RequirementState }) {
  const t = useTranslations("Requirements");
  const tone = value === "ACCEPTED" ? "success" : value === "REVIEWED" ? "info" :
    value === "DEFECT" ? "danger" : value === "RETURNED" ? "warning" : "neutral";
  return <Badge status={tone}>{t(value)}</Badge>;
}

export default function ProjectRequirements({ routes, tenant, credential, project, subjectId, salesClosed, linked, onBack, onExpired }: Props) {
  const t = useTranslations("Requirements");
  const [selection, open] = useState<Selection | "new">();
  const [pages, browse] = useState<string[]>([]);
  const [view, update] = useState<ScheduleView>({});
  const [revision, reload] = useState(0);
  const [denied, deny] = useState(false);
  const header = useRef<HTMLElement>(null);
  const client = useMemo(() => requirementsClient(tenant, project.id, credential, routes), [tenant, project.id, credential, routes]);
  const delivery = useMemo(() => deliveryClient(tenant, credential, routes), [tenant, credential, routes]);
  const onDenied = useCallback(() => { deny(true); open(undefined); browse([]); update({}); }, []);
  const source = { delivery, project: project.id, onExpired, onDenied };
  useEffect(() => { header.current?.focus(); }, [selection, denied]);

  return <section ref={header} tabIndex={-1} data-project-requirements={project.id}
    aria-label={t("title")} className={styles.workspace}>
    {!selection && <header className={`${styles.header} ${styles.directoryHeader}`}>
      <div className={styles.row}>
        <ContentPage.ReturnLink action="back" label={t(linked ? "backChanges" : "back")} onClick={onBack} />
        <Typography.Title level={3} as="h2">{t("title")}</Typography.Title>
        <span>{project.name}</span>
      </div>
      <div className={styles.row}>
        <Button variant="ghost" iconOnly data-action="refresh-requirements" title={t("refresh")} aria-label={t("refresh")}
          onClick={() => { deny(false); reload(revision + 1); }}><RefreshCw aria-hidden /></Button>
        {!denied && !salesClosed && !linked && <Button data-action="new-requirement" onClick={() => open("new")}>
          <Plus aria-hidden />{t("new")}</Button>}
      </div>
    </header>}
    {denied ? <Alert status="warning">{t("denied")}</Alert> :
      !selection ? <Directory salesClosed={salesClosed} subjectId={subjectId} client={client} source={source} linked={linked} revision={revision} pages={pages}
        browse={browse} open={open} view={view} update={update} search={(release) => {
          update({ calendar: view.calendar, release });
          browse([]);
          reload(revision + 1);
        }} /> :
        <RecordPage key={JSON.stringify(selection)} client={client} source={source} selection={selection}
          salesClosed={salesClosed} subjectId={subjectId} open={open} />}
  </section>;
}

function Directory({ client, source, linked, revision, pages, browse, open, view, update, search, subjectId, salesClosed }: {
  subjectId?: string; salesClosed: boolean;
  client: Client; source: Source; linked?: ChangeReference; revision: number; pages: string[];
  view: ScheduleView; update(view: ScheduleView): void; search(release?: string): void;
  browse(pages: string[]): void; open(selection: Selection): void;
}) {
  const t = useTranslations("Requirements");
  const labels = useTranslations("ProjectChanges");
  const after = pages.at(-1);
  const [inspecting, inspect] = useState(false);
  const [duty, showDuty] = useState(false);
  const [baseline, showBaseline] = useState(false);
  const read = useMemo(() => (signal: AbortSignal) => client.list(after, linked, signal, view.release),
    [client, after, linked, view.release]);
  const result = useProjectRead<RequirementPage>(read, source.onExpired, ({ error }) => {
    if (error === "denied") source.onDenied();
  }, 0, revision);
  const items = result?.data?.items;
  const next = result?.data?.nextAfter;
  function turn(cursors: string[]) {
    update({ calendar: view.calendar, release: view.release });
    browse(cursors);
  }
  return <>
    {linked && <div className={`${styles.row} ${styles.linked}`}><GitPullRequest aria-hidden />{t("related")} · {linked.pipelineId} ·
      <Table.Identifier value={linked.runId} /></div>}
    <ScheduleTools view={view} update={update} search={search}
      baseline={!linked && result?.data ? () => showBaseline(true) : undefined}
      duty={!linked && result?.data ? () => showDuty(true) : undefined}
      inspect={!linked && result?.data ? () => inspect(true) : undefined} />
    {baseline && !linked && view.release && <ReleaseBaseline client={client} release={view.release}
      onExpired={source.onExpired} onDenied={source.onDenied} onClose={() => showBaseline(false)} />}
    {duty && !linked && view.release && <ReleaseDutyDialog client={client} release={view.release}
      subjectId={subjectId} salesClosed={salesClosed} onExpired={source.onExpired} onDenied={source.onDenied}
      onClose={() => showDuty(false)} />}
    {inspecting && !linked && view.release && <ReleaseIntegrationDialog subjectId={subjectId} client={client} release={view.release} salesClosed={salesClosed}
      onExpired={source.onExpired} onDenied={source.onDenied} onClose={() => inspect(false)}
      openMember={({ id, version }) => open({ id, version, latest: version })} />}
    {result?.error && <Alert status="warning">{t(result.error)}</Alert>}
    <div>
      {view.calendar ? !result ? <Spinner /> : items?.length ? <VersionCalendar items={items}
        view={view} update={update} paginated={!!after || !!next} state={(value) => <State value={value} />}
        open={({ id, version }) => open({ id, latest: version })} /> : null :
        <Table aria-label={t("title")} className={styles.table} aria-busy={!result}>
        <Table.Head labels={[t("requirement"), t("release"), t("plannedAt"), t("state"), t("updatedAt")]} />
        <tbody>
          {!result && <Table.LoadingRows columns={["identity", "text", "date", "status", "date"]} labels={[t("requirement"), t("release"), t("plannedAt"), t("state"), t("updatedAt")]} />}
          {items?.map((row) => <tr key={row.id} data-requirement-id={row.id}>
            <td><Table.PrimaryAction data-action="open-requirement" onClick={() => open({ id: row.id, latest: row.version })}>
              {row.title}</Table.PrimaryAction><small>{row.id} · v{row.version}</small>
              <small className={styles.narrow}>{row.release}<Stamp value={row.plannedAt} /></small></td>
            <td>{row.release}</td><td><Stamp value={row.plannedAt} /></td>
            <td><State value={row.state} /></td><td><Stamp value={row.updatedAt} /></td>
          </tr>)}
        </tbody>
      </Table>}
      {items?.length === 0 && <EmptyState compact icon={<FileText />} title={t(view.release ? "noRelease" : linked ? "noRelated" : "empty")} />}
      <TablePagination mode="cursor" labels={{ summary: labels("page", { page: pages.length + 1 }), previous: labels("previous"), next: labels("next") }}
        previous={after && result ? () => turn(pages.slice(0, -1)) : undefined}
        next={next ? () => turn([...pages, next!]) : undefined} />
    </div>
  </>;
}

function RecordPage({ client, source, selection, salesClosed, subjectId, open }: {
  client: Client; source: Source; selection: Selection | "new"; salesClosed: boolean; subjectId?: string;
  open(selection?: Selection): void;
}) {
  const t = useTranslations("Requirements");
  const read = useMemo(() => async (signal: AbortSignal) => selection === "new" ? null :
    client.get(selection.id, selection.version, signal), [selection, client]);
  const [revision, reload] = useState(0);
  const result = useProjectRead(read, source.onExpired, ({ error }) => {
    if (error === "denied") source.onDenied();
  }, 0, revision);
  const [receipt, setReceipt] = useState<Requirement>();
  const item = receipt ?? result?.data;
  const history = selection !== "new" && selection.version !== undefined;
  const [editing, edit] = useState(selection === "new");
  const [evidence, inspect] = useState<ChangeReference>();
  const [reviewing, review] = useState(false);
  const [decision, decide] = useState<Decision>();
  const [busy, pending] = useState(false);
  const [problem, fail] = useState<"changed" | "createConflict" | "unknown" | "invalid">();
  const draftId = useRef<string>(undefined);
  const key = useRef<{ intent: string; token: string }>(undefined);
  const request = useRef<AbortController>(undefined);
  const header = useRef<HTMLElement>(null);
  useEffect(() => () => request.current?.abort(), []);
  useEffect(() => { header.current?.focus(); }, [editing, evidence, receipt, problem]);

  async function submit(command: RequirementCommand) {
    if (salesClosed || history || request.current || problem === "changed" ||
        command.expectedVersion !== (item?.version ?? 0) || (!item && selection !== "new")) return;
    if (command.action === "SAVE") {
      if (!editing || item?.state === "ACCEPTED") return;
    } else if (!item || !(decisions[item.state] as readonly Decision[]).includes(command.action) ||
        (command.action !== "DEFER" && subjectId === item.owner) || (command.action === "ACCEPT" && !item.changes.length)) return;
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
      const saved = await client.submit(id, command, key.current.token, controller.signal);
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
        fail(item ? "changed" : "createConflict");
      } else fail(code === 400 || code === 422 ? "invalid" : "unknown");
    } finally {
      clearTimeout(timer);
      if (!controller.signal.aborted) { request.current = undefined; pending(false); }
    }
  }

  function refresh() {
    if (busy) return;
    if (item && (selection === "new" || history)) return open({ id: item.id, latest: item.version });
    fail(undefined);
    setReceipt(undefined);
    edit(false);
    reload(revision + 1);
  }
  const editable = editing && !salesClosed && !history;
  const latest = history ? selection.latest : item?.version;
  if (item && evidence) return <ChangeDetails source={source} reference={evidence} onBack={() => inspect(undefined)} />;
  return <article className={styles.record} data-requirement-state={item?.state} data-requirement-version={item?.version}
    data-history={history || undefined}>
    <header className={styles.header} ref={header} tabIndex={-1}>
      <div className={styles.row}>
        <ContentPage.ReturnLink action="back" label={t("returnList")} disabled={busy} onClick={() => open()} />
        <Typography.Title level={3} as="h2">{t(editable ? item ? "edit" : "new" : "details")}</Typography.Title>
        {item && <><State value={item.state} /><span>{item.id} · v{item.version}</span></>}
      </div>
      {(!editable || (item && problem)) && <div className={styles.row}>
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
        {(item || selection !== "new") && <Button size="small" variant="ghost" data-action="refresh-requirement" disabled={busy}
          aria-label={t(history ? "latest" : "refresh")} title={t(history ? "latest" : "refresh")}
          onClick={refresh}><RefreshCw aria-hidden /><span className={history ? undefined : styles.toolLabel}>
            {t(history ? "latest" : "refresh")}</span></Button>}
        {item && !history && !salesClosed && !editing && !problem && item.state !== "ACCEPTED" &&
          <Button data-action="edit-requirement" variant="secondary" size="small" disabled={busy}
            aria-label={t("edit")} title={t("edit")} onClick={() => edit(true)}>
            <Pencil aria-hidden /><span className={styles.editLabel}>{t("edit")}</span></Button>}
      </div>}
    </header>
    {history && <p role="status">{t("history")}</p>}
    {result?.error && <Alert status="warning">{t(result.error)}</Alert>}
    {problem && <Alert status="warning">{t(problem)}</Alert>}
    {!result && !editable && <Spinner />}
    {editable ? <RequirementEditor source={source} item={item ?? undefined} busy={busy} stale={problem === "changed"}
      onCancel={() => {
        if (!item) return open();
        edit(false);
        if (problem === "invalid") fail(undefined);
      }}
      onSave={content => void submit({ action: "SAVE", expectedVersion: item?.version ?? 0, ...content })} /> :
      item && <>
        <Details item={item} busy={busy} inspect={inspect}
          check={!history && !problem && item.changes.length ? () => review(true) : undefined} />
        {reviewing && <IntegrationReviewDialog client={client} item={item} onExpired={source.onExpired}
          subjectId={subjectId} salesClosed={salesClosed}
          onDenied={source.onDenied} onClose={(stale) => { review(false); if (stale) fail("changed"); }}
          onReload={() => { review(false); refresh(); }} />}
        {!history && !salesClosed && <div className={styles.footer}>
          <p>{subjectId === item.owner && decisions[item.state].length ? t("separation") : t(`hint.${item.state}`)}</p>
          <div className={styles.row}>
            {decisions[item.state].map((action) => <Button key={action} data-action={action} aria-haspopup="dialog"
              variant={action === "APPROVE" || action === "ACCEPT" ? "primary" : "secondary"}
              disabled={busy || problem === "changed" || (action !== "DEFER" && subjectId === item.owner) ||
                (action === "ACCEPT" && !item.changes.length)} onClick={() => decide(action)}>{t(action)}</Button>)}
          </div>
        </div>}
        {decision && !salesClosed && !history && <DecisionPrompt action={decision} item={item} close={() => decide(undefined)}
          onConfirm={(reason) => void submit({ action: decision, expectedVersion: item.version, reason })} />}
      </>}
  </article>;
}

function Details({ item, busy, inspect, check }: {
  item: Requirement; busy: boolean; inspect(ref: ChangeReference): void; check?(): void;
}) {
  const t = useTranslations("Requirements");
  return <div className={styles.split}>
    <section className={styles.content}>
      <Typography.Title level={2} as="h3">{item.title}</Typography.Title>
      <section><h4>{t("design")}</h4><p>{item.design}</p></section>
      <section><h4>{t("criteria")}</h4><p>{item.criteria}</p></section>
      <section>
        <div className={styles.header}>
          <h4>{t("changes")} · {item.changes.length}</h4>
          {check && <Button variant="secondary" size="small" data-action="integration-review" aria-haspopup="dialog"
            disabled={busy} onClick={check}><GitMerge aria-hidden />{t("integration.title")}</Button>}
        </div>
        {!item.changes.length && <p>{t("noChanges")}</p>}
        {item.changes.map((ref) => <div key={ref.runId} className={styles.reference}
          data-run-id={ref.runId} data-pipeline-id={ref.pipelineId}>
          <GitPullRequest aria-hidden />
          <div><strong>{ref.pipelineId}</strong>
            <details><summary>{t("trace")} · …{ref.runId.slice(-10)}</summary>
              <code>{ref.runId}</code><code>{ref.inputDigest}</code></details>
          </div>
          <Button variant="secondary" size="small" data-action="change-evidence" disabled={busy}
            onClick={() => inspect(ref)}>{t("evidence")}</Button>
        </div>)}
      </section>
    </section>
    <aside className={styles.meta}>
      <h4>{t("plan")}</h4>
      <dl>
        <div><dt>{t("release")}</dt><dd>{item.release}</dd></div>
        <div><dt>{t("planDate")}</dt><dd><Stamp value={item.plannedAt} /></dd></div>
        <div><dt>{t("risk")}</dt><dd><Badge status={item.risk === "HIGH" ? "danger" : item.risk === "MEDIUM" ? "warning" : "neutral"}>
          {t(item.risk)}</Badge></dd></div>
        <div><dt>{t("owner")}</dt><dd><UserReference label={t("owner")} userId={item.owner}
          username={item.actors?.find((person) => person.id === item.owner)?.username} /></dd></div>
      </dl>
      <h4>{t("revision")}</h4>
      <dl>
        <div><dt>{t("operation")}</dt><dd>{t(item.action)}</dd></div>
        <div><dt>{t("actor")}</dt><dd><UserReference label={t("actor")} userId={item.actor}
          username={item.actors?.find((person) => person.id === item.actor)?.username} /></dd></div>
        <div><dt>{t("updatedAt")}</dt><dd><Stamp value={item.updatedAt} /></dd></div>
      </dl>
      {item.reason && <p>{item.reason}</p>}
    </aside>
  </div>;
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
      <FormField label={t("reason")} id="requirement-reason" hint={t("reasonHint")}>
        <Input id="requirement-reason" name="requirement-reason" value={reason} autoComplete="off" required
          invalid={!!reason && !validText("reason", reason)} onChange={(e) => setReason(e.currentTarget.value)} />
      </FormField>
    </div>
  </Dialog>;
}

function ChangeDetails({ source, reference, onBack }: { source: Source; reference: ChangeReference; onBack(): void }) {
  const t = useTranslations("Requirements");
  const back = useRef<HTMLButtonElement>(null);
  useEffect(() => { back.current?.focus(); }, []);
  const { delivery, project } = source;
  const request = useMemo(() => (signal: AbortSignal) => delivery.change(project, reference, signal), [delivery, project, reference]);
  const result = useProjectRead(request, source.onExpired, ({ error }) => {
    if (error === "denied") source.onDenied();
  });
  return <>
    <div className={styles.row}><ContentPage.ReturnLink ref={back} action="back-evidence" label={t("returnDetails")} onClick={onBack} />
      <strong>{reference.pipelineId}</strong></div>
    {!result ? <Spinner /> : result.data ?
      <RunDetails pending={false} readLog={delivery.log} onExpired={source.onExpired} review={{ evidence: result.data }} /> :
      <Alert status="warning">{t(result.error)}</Alert>}
  </>;
}
