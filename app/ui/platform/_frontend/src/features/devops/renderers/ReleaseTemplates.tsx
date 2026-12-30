"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useTranslations } from "next-intl";
import { ChevronLeft, ChevronRight, Copy, Pencil, Workflow } from "lucide-react";
import { Alert, Button, Checkbox, CreateButton, Dialog, FormField, Input, PageHeader, Spinner, Table, useCursorPagination } from "@ui/xiak";
import { HttpProblem, requestToken } from "@/infrastructure/http/jsonRequest";
import { activationIssue, sameGraph, templateName, type Graph } from "../domain/releaseGraph";
import type { DeliveryRoutes } from "../repositories/delivery";
import type { ResourceChoice } from "../repositories/provisioning";
import {
  releaseTemplates, type ReleaseTemplate, type TemplateSave, type TemplateSummary
} from "../repositories/releaseTemplates";
import { DirectoryTable, UtcTimestamp, useDirectorySearch } from "./DirectoryTable";
import { ReleaseCanvas, template } from "./ReleaseCanvas";
import { TaskSelection, TaskWarning, usePlanTasks } from "./ReleasePlanTasks";
import { useProjectRead } from "./useProjectRead";
import styles from "./ReleaseComposer.module.css";

type Props = {
  routes: DeliveryRoutes; tenant: string; project: ResourceChoice; credential: string; pipelines: ResourceChoice[];
  current?: Graph; salesClosed: boolean; back(): void; onExpired(): void; apply?(item: ReleaseTemplate): void;
};
type Selection = { latest: TemplateSummary; version: number };
type Edit = { name: string; graph: Graph; original?: ReleaseTemplate };
type Intent = "save-template" | "apply-template" | "discard-template";
type Failure = "invalid" | "denied" | "changed" | "unavailable";

export default function ReleaseTemplates({ tenant, project, pipelines, credential, routes, current, salesClosed, back, onExpired, apply }: Props) {
  const t = useTranslations("ReleaseTemplates");
  const flow = useTranslations("ReleaseFlow");
  const plan = useTranslations("ReleasePlan");
  const collection = useTranslations("Collection");
  const api = useMemo(() => releaseTemplates(tenant, project.id, credential, routes), [tenant, project.id, credential, routes]);
  const [selected, select] = useState<Selection>();
  const [edit, setEdit] = useState<Edit>();
  const [intent, confirm] = useState<Intent>();
  const [revision, refresh] = useState(0);
  const [failure, fail] = useState<Failure>();
  const [saving, busy] = useState(false);
  const [saved, show] = useState<ReleaseTemplate>();
  const header = useRef<HTMLElement>(null);
  const write = useRef<AbortController>(undefined);
  const retry = useRef<{ intent: string; key: string }>(undefined);
  useEffect(() => () => { write.current?.abort(); }, []);
  const { paginate, reset } = useCursorPagination({ index: 0, first() {} });
  const { search, matches, empty } = useDirectorySearch("template-search", t("search"), reset);
  const directory = !selected && !edit;
  const list = useProjectRead(directory && !failure ? api.list : undefined, onExpired, undefined, 0, revision);
  const read = useMemo(() => selected && !edit && !saved ?
    (signal: AbortSignal) => api.read(selected.latest, selected.version, signal) : undefined, [api, selected, edit, saved]);
  const result = useProjectRead(read, onExpired, undefined, 0, revision);
  const detail = saved ?? result?.data;
  const latest = selected?.latest;
  const graph = edit?.graph ?? detail?.graph;
  const tasks = usePlanTasks(!salesClosed ? edit?.graph : undefined, { tenant, project: project.id, routes, credential, onExpired });
  const issue = graph && (activationIssue(graph) ?? (graph.nodes.some(n =>
    n.pipelineId && !pipelines.some(p => p.id === n.pipelineId && p.projectId === project.id)) ? "bindings" : undefined));
  const unchanged = edit?.original && sameGraph(edit.original.graph, edit.graph);
  const canSave = edit && !salesClosed && !issue && !tasks.issue && !unchanged && templateName(edit.name) && !saving;
  const canApply = detail && !edit && apply && !issue && !salesClosed;
  const problem = failure ?? list?.error ?? result?.error;
  const full = list?.data?.length === 16;
  const reload = () => {
    fail(undefined);
    show(undefined);
    refresh(n => n + 1);
  };
  const open = (item?: TemplateSummary, version = item?.version) => {
    retry.current = undefined;
    setEdit(undefined);
    select(item && version ? { latest: item, version } : undefined);
    reload();
  };
  const leave = () => {
    if (directory) return back();
    if (edit) return confirm("discard-template");
    open();
  };
  const navigate = useCallback(() => {
    header.current?.focus({ preventScroll: true });
    header.current?.scrollIntoView?.({ block: "nearest" });
  }, []);
  useEffect(navigate, [navigate, directory, !!edit, selected?.latest.templateId]);

  // A template edit never writes to the project's draft or the running batch.
  async function submit() {
    confirm(undefined);
    if (intent === "apply-template" && canApply) return apply(detail);
    if (intent === "discard-template") return open();
    if (intent !== "save-template" || !canSave || write.current) return;
    const { original, name, graph } = edit;
    const payload: TemplateSave = original ? { name, graph, templateId: original.templateId, expectedVersion: original.version } :
      { name, graph, expectedVersion: 0 };
    const identity = JSON.stringify(payload);
    if (retry.current?.intent !== identity) retry.current = { intent: identity, key: requestToken("console-") };
    const controller = new AbortController();
    write.current = controller;
    busy(true);
    fail(undefined);
    const timer = setTimeout(() => {
      controller.abort();
      write.current = undefined;
      busy(false);
      fail("unavailable");
    }, 30000);
    controller.signal.addEventListener("abort", () => clearTimeout(timer), { once: true });
    try {
      const item = await api.save(payload, retry.current.key, controller.signal);
      if (controller.signal.aborted) return;
      search.onChange("");
      open(item);
      show(item);
    } catch (error) {
      if (controller.signal.aborted) return;
      const status = error instanceof HttpProblem ? error.status : 0;
      if (status === 401 || status === 403 || status === 404 || status === 409) {
        retry.current = undefined;
        setEdit(undefined);
        show(undefined);
        select(undefined);
        fail(status === 409 ? "changed" : "denied");
        if (status === 401) onExpired();
      } else fail(status === 400 ? "invalid" : "unavailable");
    } finally {
      clearTimeout(timer);
      if (!controller.signal.aborted) {
        write.current = undefined;
        busy(false);
      }
    }
  }

  const columns = Table.columns({
    name: { label: t("name"), shape: "identity", compact: "main" },
    version: { label: t("version"), shape: "number", compact: "status" },
    updated: { label: t("time"), shape: "date" }
  });
  const error = problem && <Alert status="warning"><span role="alert">{t(problem)}</span></Alert>;
  const waiting = !failure && (directory ? !list : !edit && !detail && !result);
  return <section className={styles.composer} data-workflow-templates={project.id} aria-label={t("title")}>
    <PageHeader ref={header} title={edit ? t(edit.original ? "edit" : "new") : t("title")}
      context={project.name} back={{ label: directory ? t("back") : t("return"), disabled: saving, onClick: leave }}
      search={directory && (waiting || search.value || (list?.data?.length ?? 0) > 1) ? search : undefined}
      refresh={edit ? undefined : { action: "refresh-templates", label: t("refresh"), refreshing: waiting,
        onClick: () => { if (directory) reset(); reload(); } }}
      actions={!salesClosed && (directory ? !problem && !full && <>
        {current && <Button variant="ghost" data-compact-action="" data-action="copy-workflow" disabled={waiting}
          aria-label={t("copy")} title={t("copy")} onClick={() => setEdit({ graph: current, name: "" })}>
          <Copy aria-hidden /><span>{t("copy")}</span></Button>}
        <CreateButton data-action="create-template" label={t("new")} disabled={waiting}
          onClick={() => setEdit({ graph: template(pipelines, false), name: "" })} />
      </> : edit ? <Button data-action="save-template" disabled={!canSave}
        onClick={() => confirm("save-template")}>{t(edit.original ? "append" : "save")}</Button> :
        (detail || waiting) && <>
          {selected?.version === latest?.version && <Button variant="secondary" data-action="edit-template" disabled={!detail}
            onClick={() => { if (!detail) return; show(undefined); setEdit({ name: detail.name, graph: detail.graph, original: detail }); }}>
            <Pencil aria-hidden />{t("edit")}</Button>}
          {apply && <Button data-action="apply-template" disabled={!canApply}
            onClick={() => confirm("apply-template")}>{t("apply")}</Button>}
        </>)} />
    {directory ? <DirectoryTable aria-label={t("title")} columns={columns} className={styles.templateTable}
      page={paginate(list?.data?.filter(item => matches(item.name)) ?? [])} loading={waiting} note={t(full ? "full" : "scope")} error={error}
      empty={search.value.trim() ? empty : { title: t("empty"), description: t("scope"), icon: <Workflow /> }}>
      {row => <Table.Row key={row.templateId} data-template-id={row.templateId}
        detailLabel={collection("rowDetails", { name: row.name })}>
        <td {...columns.cell("name")}><Table.PrimaryAction data-action="open-template"
          onClick={() => open(row)}>{row.name}</Table.PrimaryAction></td>
        <td {...columns.cell("version")}>v{row.version}</td>
        <td {...columns.cell("updated")}><UtcTimestamp value={row.savedAt} /></td>
      </Table.Row>}
    </DirectoryTable> : <>
      {error}
      {waiting && <Spinner />}
      {edit ? <div className={styles.templateEdit}>
        {edit.original ? <strong>{edit.name} · v{edit.original.version}</strong> :
          <FormField width="medium" label={t("name")} hint={edit.name && !templateName(edit.name) ? t("invalidName") : undefined}>
            <Input name="template-name" value={edit.name} autoComplete="off" disabled={saving} required
              placeholder={t("placeholder")} onChange={e => setEdit({ ...edit, name: e.currentTarget.value })} />
          </FormField>}
        <Checkbox name="template-plan-required" checked={!!edit.graph.planRequired} disabled={saving || edit.graph.nodes.some(n => n.task)}
          onChange={e => setEdit({ ...edit, graph: e.currentTarget.checked ? { ...edit.graph, planRequired: true } :
            { nodes: edit.graph.nodes, edges: edit.graph.edges } })}>{plan("title")}</Checkbox>
        <p role="status">{issue ? flow(issue) : edit.graph.nodes.some(n => n.task) ? flow("tasks.locked") : t("separate")}</p>
        <TaskWarning tasks={tasks} />
      </div> : detail && latest && <>
        <div className={styles.line} data-template-version={detail.version}>
          <strong><bdi>{detail.name}</bdi></strong>
          <Button iconOnly size="small" variant="ghost" data-action="older-template" aria-label={t("older")}
            title={t("older")} disabled={detail.version === 1} onClick={() => open(latest, detail.version - 1)}><ChevronLeft aria-hidden /></Button>
          <strong>v{detail.version}</strong>
          <Button iconOnly size="small" variant="ghost" data-action="newer-template" aria-label={t("newer")}
            title={t("newer")} disabled={detail.version === latest.version} onClick={() => open(latest, detail.version + 1)}><ChevronRight aria-hidden /></Button>
          <UtcTimestamp value={detail.savedAt} />
          {detail.graph.planRequired && <span>{plan("title")}</span>}
          {saved && <span role="status">{t("saved")}</span>}
        </div>
        {issue ? <Alert status="warning">{flow(issue)}</Alert> : !apply && !salesClosed && <p>{t("frozen")}</p>}
      </>}
      {graph && <div inert={saving || undefined}><ReleaseCanvas key={edit ? "edit" : detail?.version}
        graph={graph} pipelines={pipelines} state="DRAFT" steps={[]} tasks={tasks} editable={!!edit && !salesClosed && !saving}
        onChange={next => { if (edit && !saving) setEdit({ ...edit, graph: next }); }} /></div>}
      {detail && !edit && <details className={styles.proof}><summary>{t("evidence")}</summary>
        <code>{detail.templateId}</code><br /><code>{detail.digest}</code></details>}
    </>}
    {intent && <Dialog open title={t(intent)} closeLabel={flow("dismiss")} onClose={() => confirm(undefined)}
      fallbackFocusRef={header} footer={<>
        <Button variant="secondary" onClick={() => confirm(undefined)}>{flow("dismiss")}</Button>
        <Button data-confirm={intent} variant={intent === "discard-template" ? "danger" : "primary"}
          onClick={() => void submit()}>{t(intent)}</Button>
      </>}>
      <strong><bdi>{edit?.name || detail?.name}</bdi>{intent !== "discard-template" &&
        (edit ? " · v" + ((edit.original?.version ?? 0) + 1) : " · v" + detail?.version)}</strong>
      <p>{t(intent === "save-template" ? "separate" : intent === "discard-template" ? "discardHint" : "applyHint")}</p>
      {intent !== "discard-template" && graph && <p>{project.name} · {graph.nodes.flatMap(n =>
        n.pipelineId ? [n.pipelineId] : []).join(", ")}{graph.planRequired && " · " + plan("title")}</p>}
      {intent !== "discard-template" && graph && <TaskSelection graph={graph} tasks={tasks} />}
    </Dialog>}
  </section>;
}
