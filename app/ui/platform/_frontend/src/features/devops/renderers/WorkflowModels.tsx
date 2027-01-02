"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import { useTranslations } from "next-intl";
import { ChevronLeft, ChevronRight, Columns2, Copy, FastForward, FilePlus2, GitBranch, Layers, Workflow } from "lucide-react";
import { Alert, Badge, Button, CreateButton, Dialog, FormField, Input, PageHeader, Spinner, Table, useCursorPagination } from "@ui/xiak";
import { HttpProblem, requestToken } from "@/infrastructure/http/jsonRequest";
import { activationIssue, draftIssue, samePipelinePin, type InvocationTarget, example, presets, sameDefinition, subjects, validName, type Definition, type Preset } from "../domain/workflowModel";
import type { DeliveryRoutes } from "../repositories/delivery";
import type { ResourceChoice } from "../repositories/provisioning";
import { workflowModels, type ModelIntent, type ModelSummary, type WorkflowModel } from "../repositories/workflowModels";
import { DirectoryTable, UtcTimestamp, useDirectorySearch } from "./DirectoryTable";
import { useProjectRead } from "./useProjectRead";
import { WorkflowEditor } from "./WorkflowEditor";
import WorkflowInstances from "./WorkflowInstances";
import { WorkflowComparison } from "./WorkflowComparison";
import { ModelChoice } from "./WorkflowNodes";
import styles from "./WorkflowModels.module.css";

type Props = {
  project: ResourceChoice; credential: string; tenant: string; routes: DeliveryRoutes; salesClosed: boolean;
  subjectId?: string; canModel: boolean; mayActivate: boolean; starter?: InvocationTarget; onStarted?(): void;
  pipelines: ResourceChoice[]; backLabel: string; onBack(): void; onJoint?(): void; onRefreshAccess(): void; onExpired(): void;
};
type Selection = { latest: ModelSummary; revision: number };
type Prompt = "new" | "discard" | "activate" | "fromTemplate";
type Failure = "invalid" | "changed" | "denied" | "uncertain";
const icons = { blank: FilePlus2, daily: GitBranch, release: Layers, hotfix: FastForward };

export default function WorkflowModels({ subjectId, canModel, mayActivate, starter, onStarted, project, tenant, routes, credential, pipelines, salesClosed, onExpired, backLabel, onBack, onJoint, onRefreshAccess }: Props) {
  const t = useTranslations("WorkflowModels");
  const c = useTranslations("Collection");
  const api = useMemo(() => workflowModels(tenant, project.id, credential, routes), [tenant, project.id, credential, routes]);
  const { paginate, reset } = useCursorPagination({ index: 0, first() {} });
  const { search, matches, empty } = useDirectorySearch("model-search", t("search"), reset);
  const [selected, select] = useState<Selection>();
  const [draft, edit] = useState<Definition | undefined>(() => starter && canModel && !salesClosed ? {
    name: starter.name, subject: "CHANGE", graph: {
      stages: [{ id: "s1", name: t("kind.PIPELINE") }],
      nodes: [{ id: "n1", stageId: "s1", name: starter.name, kind: "PIPELINE", kindVersion: 1, needs: [],
        mode: "INVOKE", pipelineId: starter.pipelineId, pipelineRevision: starter.pipelineRevision }]
    }
  } : undefined);
  useEffect(() => { if (starter) onStarted?.(); }, [starter, onStarted]);
  const [receipt, accept] = useState<WorkflowModel>();
  const [prompt, ask] = useState<Prompt>();
  const [replacement, replace] = useState<Preset>();
  const [failure, fail] = useState<Failure>();
  const [busy, submitting] = useState(false);
  const [history, openHistory] = useState(false);
  const historyTrigger = useRef<HTMLButtonElement>(null);
  const returningFromHistory = useRef(false);
  const instances = useTranslations("WorkflowInstances");
  const [comparing, compare] = useState(false);
  const compareButton = useRef<HTMLButtonElement>(null);
  const returning = useRef(false);
  const [restricted, restrict] = useState(false);
  const [reload, refresh] = useState(0);
  const [previousTools, retainTools] = useState({ search: false, create: false });
  const header = useRef<HTMLElement>(null);
  const origin = useRef<HTMLButtonElement>(null);
  const [anchor, remember] = useState<string>();
  const write = useRef<AbortController>(undefined);
  const retry = useRef<{ signature: string; key: string }>(undefined);
  useEffect(() => () => write.current?.abort(), []);
  const directory = !selected && !draft;
  const [retryCatalog, reloadCatalog] = useState(0);
  const catalog = useProjectRead(!directory ? api.catalog : undefined, onExpired, undefined, 0, retryCatalog);
  const list = useProjectRead(directory && !failure ? api.list : undefined, onExpired, undefined, 0, reload);
  const read = useMemo(() => selected && !receipt ?
    (signal: AbortSignal) => api.read(selected.latest, selected.revision, signal) : undefined,
    [api, selected, receipt]);
  const result = useProjectRead(read, onExpired, undefined, 0, reload);
  const current = receipt ?? result?.data;
  const value = draft ?? current;
  const historical = !!selected && selected.revision !== selected.latest.revision;
  const ready = !historical && !salesClosed && !busy && !!catalog?.data;
  const editable = canModel && ready;
  const dirty = !!draft && (!current || !sameDefinition(draft.graph, current.graph));
  const invalid = value && (draftIssue(value.graph) ?? (!validName(value.name) ? "names" : undefined));
  const incomplete = !invalid && value ? activationIssue(value.graph) : undefined;
  const problem = failure ?? list?.error ?? result?.error;
  const waiting = !problem && (directory ? !list : !value);
  const full = list?.data?.length === 16;
  const creatable = canModel && !salesClosed && !!list?.data && !full;
  const tools = directory && waiting ? previousTools : { search: !!search.value || (list?.data?.length ?? 0) > 1, create: creatable };
  const obsolete = catalog?.data && value?.graph.nodes.some(node => node.kind === "PIPELINE" && node.pipelineRevision &&
    !catalog.data!.pipelines.some(row => row.pipelineId === node.pipelineId && samePipelinePin(node.pipelineRevision, row.pipelineRevision)));
  const canSave = editable && !obsolete && dirty && !invalid && failure !== "changed";
  const canActivate = mayActivate && ready && !obsolete && !dirty && !!current && current.active?.version !== current.version && !incomplete &&
    (!problem || problem === "uncertain");
  const locating = directory && waiting;
  useEffect(() => {
    if (locating) return;
    const target = directory && origin.current ? origin.current : header.current;
    target?.focus({ preventScroll: true });
    target?.scrollIntoView?.({ block: "nearest" });
  }, [directory, locating, selected?.latest.id]);

  useEffect(() => {
    if (!history && returningFromHistory.current && !waiting) {
      returningFromHistory.current = false;
      (historyTrigger.current ?? header.current)?.focus({ preventScroll: true });
    }
    if (!comparing && returning.current && !waiting) {
      returning.current = false;
      (compareButton.current ?? header.current)?.focus({ preventScroll: true });
    }
  }, [comparing, history, waiting]);

  function navigate(item?: ModelSummary, revision = item?.revision, keepCanvas = false) {
    compare(false);
    openHistory(false);
    restrict(false);
    replace(undefined);
    retry.current = undefined;
    ask(undefined);
    edit(undefined);
    fail(undefined);
    accept(undefined);
    select(item && revision ? { latest: item, revision } : undefined);
    if (!keepCanvas) refresh(n => n + 1);
    if (item) remember(item.id);
  }
  function create(preset?: Preset) {
    const source = value;
    navigate();
    if (preset) edit(example(preset, t));
    else if (source) edit({ name: "", subject: source.subject, graph: source.graph });
  }
  function leave() {
    if (comparing) {
      returning.current = true;
      if (restricted && selected) navigate(selected.latest, selected.revision);
      else compare(false);
    } else if (directory) onBack();
    else if (dirty) ask("discard");
    else navigate();
  }
  async function submit(intent: ModelIntent) {
    if (write.current || (intent.action === "SAVE" ? !canSave : !canActivate)) return;
    ask(undefined);
    const signature = JSON.stringify(intent);
    if (retry.current?.signature !== signature) retry.current = { signature, key: requestToken("console-") };
    const controller = new AbortController();
    write.current = controller;
    submitting(true);
    const timeout = setTimeout(() => {
      controller.abort();
      write.current = undefined;
      submitting(false);
      fail("uncertain");
    }, 30000);
    controller.signal.addEventListener("abort", () => clearTimeout(timeout), { once: true });
    try {
      const saved = await api.write(intent, retry.current.key, controller.signal);
      if (controller.signal.aborted) return;
      navigate(saved, saved.revision, true);
      accept(saved);
    } catch (error) {
      if (controller.signal.aborted) return;
      const status = error instanceof HttpProblem ? error.status : 0;
      if (status === 401 || status === 403 || status === 404 || error instanceof HttpProblem && error.code === "WORKFLOW_MODEL_MISMATCH") {
        navigate();
        remember(undefined);
        fail("denied");
        if (status === 401) onExpired();
      } else if (status === 409) {
        retry.current = undefined;
        fail(current ? "changed" : "invalid");
      } else fail(status === 400 || status === 422 ? "invalid" : "uncertain");
    } finally {
      clearTimeout(timeout);
      if (!controller.signal.aborted) {
        write.current = undefined;
        submitting(false);
      }
    }
  }

  if (history && current?.action === "ACTIVATE") {
    return <WorkflowInstances subjectId={subjectId} salesClosed={salesClosed} project={project} tenant={tenant} credential={credential} routes={routes} activation={current}
      backLabel={instances("definition")} onExpired={onExpired}
      onBack={() => { returningFromHistory.current = true; openHistory(false); }} />;
  }

  const columns = Table.columns({
    name: { label: t("name"), shape: "identity", compact: "main" },
    subject: { label: t("subject"), shape: "text" },
    version: { label: t("savedVersion"), shape: "number" },
    active: { label: t("active"), shape: "status", compact: "status" },
    recorded: { label: t("recorded"), shape: "date" }
  });
  const error = problem && <Alert status="warning"><span role="alert">{t(problem)}</span></Alert>;
  return <section data-workflow-models={project.id} className={styles.page} aria-label={t("title")}>
    <PageHeader ref={header} title={directory ? t("library") : current?.name ?? t(selected ? "details" : "new")}
      context={project.name} back={{ label: comparing ? t("diff.back") : directory ? backLabel : t("back"), disabled: busy, onClick: leave }}
      refresh={directory ? { action: "refresh-models", label: t("refresh"), disabled: waiting, refreshing: waiting,
        onClick: () => { retainTools(tools); reset(); remember(undefined); onRefreshAccess(); navigate(); } } : undefined}
      search={directory && tools.search ? { ...search, disabled: waiting } : undefined}
      actions={directory ? <>
        {onJoint && <Button variant="secondary" data-action="joint-release" onClick={onJoint}>{t("joint")}</Button>}
        {canModel && tools.create && <CreateButton data-action="new-model" label={t("new")} disabled={!creatable}
          aria-haspopup="dialog" onClick={() => ask("new")} />}
      </> : value && !comparing && !salesClosed && <>
        {canModel && current && <Button variant="secondary" disabled={busy} data-action="copy-model" onClick={() => create()}>
          <Copy aria-hidden />{t("copy")}</Button>}
        {canModel && !historical && <Button data-action="save-model" disabled={!canSave}
          onClick={() => void submit({ action: "SAVE", current, definition: value })}>{t("save")}</Button>}
        {mayActivate && current && !historical && <Button data-action="activate-model" variant={canActivate ? "primary" : "secondary"}
          disabled={!canActivate} onClick={() => ask("activate")}>{t("activate")}</Button>}
      </>} />
    {directory ? <DirectoryTable aria-label={t("library")} columns={columns} page={paginate(list?.data?.filter(item =>
      matches(item.name, item.id, t(`subjects.${item.subject}`))) ?? [])} loading={waiting} error={error} note={t(full ? "full" : "scope")}
      empty={search.value.trim() ? empty : { title: t("empty"), icon: <Workflow aria-hidden />, description: t(creatable ? "start" : "visibility") }}>
      {row => <Table.Row key={row.id} data-model-id={row.id} className={styles.row}
        detailLabel={c("rowDetails", { name: row.name })}
        onClick={event => { if (!(event.target as HTMLElement).closest("button")) navigate(row); }}>
        <td {...columns.cell("name")}><Table.PrimaryAction ref={row.id === anchor ? origin : undefined}
          data-action="open-model" onClick={() => navigate(row)}>{row.name}</Table.PrimaryAction></td>
        <td {...columns.cell("subject")}>{t(`subjects.${row.subject}`)}</td>
        <td {...columns.cell("version")}>v{row.version}</td>
        <td {...columns.cell("active")}><Badge status={row.active ? "success" : "neutral"}>
          {row.active ? "v" + row.active.version : t("inactive")}</Badge></td>
        <td {...columns.cell("recorded")}><UtcTimestamp value={row.recordedAt} precision="minute" /></td>
      </Table.Row>}
    </DirectoryTable> : <>
      {error}
      {obsolete && !historical && <Alert status="warning">{t("pinUnavailable")} <Button size="small" variant="secondary"
        onClick={() => reloadCatalog(n => n + 1)}>{t("refresh")}</Button></Alert>}
      {catalog?.error && <Alert status="warning">{t("catalogError")} <Button size="small" variant="secondary"
        data-action="retry-node-types" onClick={() => reloadCatalog(i => i + 1)}>{t("refresh")}</Button></Alert>}
      {waiting && <Spinner />}
      {comparing && current && <WorkflowComparison api={api} selected={current}
        draft={dirty ? draft?.graph : undefined} onBack={leave} onExpired={onExpired} onRestricted={() => restrict(true)} />}
      {current && selected && !comparing && <div className={styles.versions}>
        <Button size="small" variant="secondary" iconOnly title={t("previous")} aria-label={t("previous")}
          data-action="previous-revision" disabled={dirty || busy || current.revision <= 1}
          onClick={() => navigate(selected.latest, current.revision - 1)}><ChevronLeft aria-hidden /></Button>
        <strong>{t(current.action)} · v{current.version}</strong>
        <Button size="small" variant="secondary" iconOnly title={t("next")} aria-label={t("next")}
          data-action="next-revision" disabled={dirty || busy || !historical}
          onClick={() => navigate(selected.latest, current.revision + 1)}><ChevronRight aria-hidden /></Button>
        <span>{t(`subjects.${current.subject}`)}</span>
        {historical && <Badge status="neutral">{t("historical")}</Badge>}
        {current.active && current.action !== "ACTIVATE" && <Badge status="success">{t("active")} · v{current.active.version}</Badge>}
        {(dirty || current.version > 1) && <Button ref={compareButton} data-action="compare-workflow" size="small"
          variant="secondary" disabled={busy} onClick={() => compare(true)}>
          <Columns2 aria-hidden />{t(dirty ? "diff.review" : "diff.title")}
        </Button>}
        {current.action === "ACTIVATE" && !dirty && <Button ref={historyTrigger} size="small" variant="secondary"
          data-action="version-instances" disabled={busy} onClick={() => openHistory(true)}>
          <Workflow aria-hidden />{instances("records")}
        </Button>}
        <details className={styles.record}><summary>{t("record")} · {current.revision}</summary>
          <UtcTimestamp value={current.recordedAt} /> · <Table.Identifier value={current.actorId} />
          <code>{current.id}</code><code>{current.digest}</code>
        </details>
      </div>}
      {value && !restricted && <div className={styles.editorShell} hidden={comparing}>
        {!current && <div className={styles.fields}>
          <FormField.Group columns={2}>
            <FormField label={t("name")} error={value.name && !validName(value.name) && t("names")}>
              <Input name="model-name" required value={value.name} autoComplete="off"
              placeholder={t("placeholder")} title={value.name} disabled={!editable} onChange={e => {
                if (failure === "invalid") fail(undefined);
                edit({ ...value, name: e.currentTarget.value });
              }} /></FormField>
            <ModelChoice label={t("subject")} t={t} name="model-subject" value={value.subject} disabled={!editable}
              options={subjects.map(s => ({ value: s, label: t(`subjects.${s}`) }))}
              change={subject => edit({ ...value, subject: subject as Definition["subject"] })} />
          </FormField.Group>
        </div>}
        <WorkflowEditor targets={catalog?.data?.pipelines} key={reload} graph={value.graph} editable={editable} busy={busy} leave={leave}
          templates={!canModel || salesClosed ? undefined : () => ask("fromTemplate")}
          pipelines={pipelines} onChange={graph => edit({ name: value.name, subject: value.subject, graph })} />
        <div className={styles.notes} role="status">
          {dirty && <Badge status="warning">{t("unsaved")}</Badge>}
          {receipt && !dirty && <Badge status="success">{t(receipt.action)}</Badge>}
          {invalid && (value.name || draftIssue(value.graph)) ? <span>{t(invalid)}</span> :
            incomplete && !historical ? <span>{t(incomplete)}</span> : null}
          <span>{t("scope")}</span>
        </div>
      </div>}
    </>}
    {prompt && <Dialog open title={t(prompt)} closeLabel={t("close")} onClose={() => { ask(undefined); replace(undefined); }} fallbackFocusRef={header}
      footer={(prompt === "discard" || prompt === "activate") && <>
        <Button variant="secondary" onClick={() => { ask(undefined); replace(undefined); }}>{t("cancel")}</Button>
        <Button data-confirm={prompt + "-model"} variant={prompt === "discard" ? "danger" : "primary"}
          disabled={prompt === "activate" && !canActivate} onClick={() => {
            if (prompt === "discard") { if (replacement) create(replacement); else navigate(); }
            else if (current) void submit({ action: "ACTIVATE", current });
          }}>{t(prompt)}</Button>
      </>}>
      {prompt === "new" || prompt === "fromTemplate" ? <div className={styles.presets}>{presets.map(preset => {
        if (preset === "blank" && prompt === "fromTemplate") return null;
        const Icon = icons[preset];
        return <Button key={preset} data-model-preset={preset} variant="ghost" onClick={() => {
          if (dirty) { replace(preset); ask("discard"); }
          else create(preset);
        }}>
          <Icon aria-hidden /><span><strong>{t(`preset.${preset}`)}</strong><small>{t(`scenario.${preset}`)}</small></span>
        </Button>;
      })}</div> : prompt === "discard" ? <p>{t(replacement ? "replaceHint" : "discardHint")}</p> :
        <><strong>{current?.name} · v{current?.version}</strong><p>{t("activateHint")}</p></>}
    </Dialog>}
  </section>;
}
