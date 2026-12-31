"use client";

import { useMemo, useState } from "react";
import { useTranslations } from "next-intl";
import { GitPullRequest, X } from "lucide-react";
import {
  Alert, Button, Checkbox, CreateButton, Dialog, FormField, Input, NativeSelect, Spinner, TablePagination, TableToolbar, TextArea, Wizard
} from "@ui/xiak";
import { useTableToolbarLabels } from "@/i18n/useTableToolbarLabels";
import { limits, planTime, risks, validText } from "../domain/requirement";
import { validSearch, type ChangeReference, type deliveryClient } from "../repositories/delivery";
import { JiraAccess } from "./JiraAccess";
import type { JiraIssue } from "../repositories/jira";
import type { Requirement, RequirementContent, requirementsClient } from "../repositories/requirements";
import { runMarkers } from "./DeliveryWorkbench";
import { useProjectRead } from "./useProjectRead";
import styles from "./ProjectRequirements.module.css";

type Source = {
  delivery: ReturnType<typeof deliveryClient>; project: string; onExpired(): void; onDenied(): void;
};
const shortRun = (ref: ChangeReference, marker?: string) => ref.pipelineId + " · " + (marker ?? "…" + ref.runId.slice(-10));

function ChangePicker({ source, selected, onApply, onCancel }: {
  source: Source; selected: ChangeReference[]; onApply(refs: ChangeReference[]): void; onCancel(): void;
}) {
  const t = useTranslations("Requirements");
  const labels = useTranslations("ProjectChanges");
  const toolbar = useTableToolbarLabels();
  const { delivery, project } = source;
  const [picked, pick] = useState(selected);
  const [search, setSearch] = useState("");
  const [query, setQuery] = useState("");
  const [pages, browse] = useState<string[]>([]);
  const [revision, reload] = useState(0);
  const after = pages.at(-1);
  const read = useMemo(() => (signal: AbortSignal) =>
    delivery.changes(project, { q: query, status: "", pipelineId: "" }, after, signal), [delivery, project, query, after]);
  const result = useProjectRead(read, source.onExpired, ({ error }) => {
    if (error === "denied") source.onDenied();
  }, 0, revision);
  const page = result?.data;
  const markers = runMarkers(page?.items ?? [], row => row.pipelineId + "/" + row.changeNumber);
  const remove = (id: string) => pick(picked.filter((ref) => ref.runId !== id));
  return <Dialog open size="wide" title={t("choose")} closeLabel={t("cancel")} onClose={onCancel}
    footer={<><Button variant="secondary" onClick={onCancel}>{t("cancel")}</Button>
      <Button data-action="apply-changes" disabled={!page} onClick={() => onApply(picked)}>
        {t("apply", { count: picked.length })}</Button></>}>
    <div className={styles.picker}>
      <p>{t("chooseHint")}</p>
      <TableToolbar variant="plain" labels={toolbar}
        search={{ name: "requirement-search", label: t("find"), value: search, onChange: setSearch, invalid: !validSearch(search),
          "aria-describedby": !validSearch(search) ? "run-search-error" : undefined,
          submit: { label: t("search"), action: "search-changes", applied: query, onSubmit: value => {
            setQuery(value); browse([]); reload(n => n + 1);
          } } }} />
      {!validSearch(search) && <FormField.Feedback id="run-search" error={t("searchFormat")} />}
      {!!picked.length && <div className={styles.row}>{picked.map((ref) =>
        <Button key={ref.runId} size="small" variant="secondary" title={ref.runId}
          aria-label={t("remove") + " " + shortRun(ref, markers.get(ref.runId))} onClick={() => remove(ref.runId)}>
          {shortRun(ref, markers.get(ref.runId))} <X aria-hidden /></Button>)}</div>}
      {!result ? <Spinner /> : !page ? <Alert status="warning">{t(result.error!)}</Alert> :
        !page.items.length ? <p role="status">{t("noRuns")}</p> : <ul className={styles.choices}>
          {page.items.map(({ pipelineId, runId, changeNumber, repositoryBindingId, headCommit, inputDigest }) => {
            const prior = picked.find((ref) => ref.pipelineId === pipelineId);
            const checked = prior?.runId === runId && prior.inputDigest === inputDigest;
            return <li key={runId} data-run-id={runId} data-pipeline-id={pipelineId}>
              <Checkbox checked={checked} disabled={!checked && (!!prior || picked.length >= 8)}
                description={<>{repositoryBindingId} · {headCommit.slice(0, 10)} ·{" "}
                  <span title={runId} data-workflow-run={runId}>{markers.get(runId) ?? "…" + runId.slice(-10)}</span></>}
                onChange={() => checked ? remove(runId) : pick([...picked, { pipelineId, runId, inputDigest }])}>
                <strong>MR #{changeNumber} · {pipelineId}</strong>
              </Checkbox>
            </li>;
          })}
        </ul>}
      <TablePagination mode="cursor" labels={{ summary: labels("page", { page: pages.length + 1 }), previous: labels("previous"), next: labels("next") }}
        previous={after ? () => browse(pages.slice(0, -1)) : undefined}
        next={page?.nextAfter ? () => browse([...pages, page.nextAfter!]) : undefined} />
    </div>
  </Dialog>;
}

export function RequirementEditor({ client, subject, source, item, busy, stale, onSave, onCancel }: {
  client: ReturnType<typeof requirementsClient>; subject?: string;
  source: Source; item?: Requirement; busy: boolean; stale: boolean;
  onSave(content: RequirementContent): void; onCancel(): void;
}) {
  const t = useTranslations("Requirements");
  const formText = useTranslations("Collection");
  const [fields, setFields] = useState({
    title: item?.title ?? "", release: item?.release ?? "", design: item?.design ?? "", criteria: item?.criteria ?? ""
  });
  const [risk, setRisk] = useState<RequirementContent["risk"]>(item?.risk ?? "LOW");
  const original = item?.plannedAt.slice(0, 19);
  const [plan, setPlan] = useState(original ?? "");
  const plannedAt = original && plan === original ? item?.plannedAt : planTime(plan);
  const [changes, setChanges] = useState(item?.changes ?? []);
  const [picker, showPicker] = useState(false);
  const [checked, check] = useState(false);
  const [importing, showJira] = useState(false);
  const [ticket, setTicket] = useState<JiraIssue>();
  function field(key: keyof typeof fields) {
    const Control = key === "design" || key === "criteria" ? TextArea : Input;
    const invalid = checked && !validText(key, fields[key]);
    const label = t(key === "title" ? "name" : key);
    return <FormField label={label} id={"requirement-" + key}
      error={invalid && (fields[key] ? t("textError", { count: limits[key] }) : formText("fieldRequired", { label }))}>
      <Control id={"requirement-" + key} name={key} value={fields[key]} required
        onChange={(e) => {
          if (key === "title" || (key === "design" && ticket?.description)) setTicket(undefined);
          setFields({ ...fields, [key]: e.currentTarget.value });
        }} />
    </FormField>;
  }
  return <>
    <Wizard.Page title={t(item ? "edit" : "new")} busy={busy} hint={t("draftHint")} actions={<>
      <Button variant="secondary" disabled={busy} data-action="cancel-edit" onClick={onCancel}>{t("cancel")}</Button>
      <Button type="submit" data-action="SAVE" loading={busy} disabled={stale}>{t("SAVE")}</Button>
    </>} onSubmit={form => {
      if (busy || stale || picker || importing) return;
      check(true);
      const invalid = (["title", "release", "plannedAt", "design", "criteria"] as const)
        .find(key => key === "plannedAt" ? !plannedAt : !validText(key, fields[key]));
      if (invalid) form.querySelector<HTMLElement>(`[name="${invalid}"]`)?.focus();
      else if (plannedAt) onSave({ ...fields, plannedAt, risk, changes, ...(ticket && { jira: ticket.revision }) });
    }}>
      <fieldset className={styles.formGrid} disabled={busy || stale}>
        <div className={styles.row}>
          <Button variant="secondary" data-action="jira-import" aria-haspopup="dialog" onClick={() => showJira(true)}>{t("jira.import")}</Button>
          {ticket ? <><strong>{ticket.revision.key} · {ticket.revision.status}</strong>
            <Button variant="ghost" onClick={() => setTicket(undefined)}>{t("jira.unlink")}</Button></> :
            item?.jira && <span>{t("jira.previous")}</span>}
        </div>
        {field("title")}
        <FormField.Group columns={3}>
          {field("release")}
          <FormField.DateTime id="plannedAt" name="plannedAt" label={t("plannedAt")} value={plan} required
            error={checked && !plannedAt && (plan ? t("timeError") : formText("fieldRequired", { label: t("plannedAt") }))}
            onChange={(e) => setPlan(e.currentTarget.value)} />
          <FormField label={t("risk")} id="risk">
            <NativeSelect id="risk" name="risk" value={risk} required onChange={(e) => setRisk(e.currentTarget.value as typeof risk)}>
              {risks.map((level) => <option key={level} value={level}>{t(level)}</option>)}
            </NativeSelect>
          </FormField>
        </FormField.Group>
        {field("design")}
        {field("criteria")}
        <FormField.Section divided title={t("changes") + " · " + changes.length + "/8"} actions={
          <CreateButton variant="secondary" data-action="choose-changes" aria-haspopup="dialog"
            label={t("choose")} onClick={() => showPicker(true)} />
        }>
          {changes.length > 0 && <div>{changes.map((ref) => <div key={ref.runId} className={styles.reference}>
            <GitPullRequest aria-hidden /><span title={ref.runId}>{shortRun(ref)}</span>
            <Button size="small" variant="ghost" aria-label={t("remove") + " " + shortRun(ref)}
              onClick={() => setChanges(changes.filter((r) => r !== ref))}>{t("remove")}</Button>
          </div>)}</div>}
        </FormField.Section>
      </fieldset>
    </Wizard.Page>
    {importing && <JiraAccess client={client} subject={subject} close={() => showJira(false)} expired={source.onExpired}
      apply={issue => {
        setTicket(issue);
        setFields({ ...fields, title: issue.summary, design: issue.description });
        showJira(false);
      }} />}
    {picker && <ChangePicker source={source} selected={changes} onCancel={() => showPicker(false)}
      onApply={(refs) => { setChanges(refs); showPicker(false); }} />}
  </>;
}
