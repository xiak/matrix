"use client";

import { useMemo, useState } from "react";
import { useTranslations } from "next-intl";
import { GitPullRequest, Plus, X } from "lucide-react";
import {
  Alert, Button, Checkbox, Dialog, FormField, Input, NativeSelect, Spinner, TablePagination, TextArea
} from "@ui/xiak";
import { limits, planTime, risks, validRequirementId, validText } from "../domain/requirement";
import { validSearch, type ChangeReference, type deliveryClient } from "../repositories/delivery";
import type { Requirement, RequirementContent } from "../repositories/requirements";
import { useProjectRead } from "./useProjectRead";
import styles from "./ProjectRequirements.module.css";

type Source = {
  delivery: ReturnType<typeof deliveryClient>; project: string; onExpired(): void; onDenied(): void;
};
const shortRun = (ref: ChangeReference) => ref.pipelineId + " · …" + ref.runId.slice(-10);

function ChangePicker({ source, selected, onApply, onCancel }: {
  source: Source; selected: ChangeReference[]; onApply(refs: ChangeReference[]): void; onCancel(): void;
}) {
  const t = useTranslations("Requirements");
  const labels = useTranslations("ProjectChanges");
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
  const remove = (id: string) => pick(picked.filter((ref) => ref.runId !== id));
  return <Dialog open size="wide" title={t("choose")} closeLabel={t("cancel")} onClose={onCancel}
    footer={<><Button variant="secondary" onClick={onCancel}>{t("cancel")}</Button>
      <Button data-action="apply-changes" disabled={!page} onClick={() => onApply(picked)}>
        {t("apply", { count: picked.length })}</Button></>}>
    <div className={styles.picker}>
      <p>{t("chooseHint")}</p>
      <div className={styles.row}>
        <Input type="search" aria-label={t("find")} name="requirement-search" value={search} placeholder={t("find")}
          invalid={!validSearch(search)} onChange={(e) => setSearch(e.currentTarget.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter" && !e.nativeEvent.isComposing) {
              e.preventDefault();
              if (validSearch(search)) { setQuery(search); browse([]); reload(revision + 1); }
            }
          }} />
        <Button variant="secondary" disabled={!validSearch(search)} data-action="search-changes"
          onClick={() => { setQuery(search); browse([]); reload(revision + 1); }}>{t("search")}</Button>
      </div>
      {!validSearch(search) && <Alert status="warning">{t("searchFormat")}</Alert>}
      {!!picked.length && <div className={styles.row}>{picked.map((ref) =>
        <Button key={ref.runId} size="small" variant="secondary" title={ref.runId}
          aria-label={t("remove") + " " + shortRun(ref)} onClick={() => remove(ref.runId)}>
          {shortRun(ref)} <X aria-hidden /></Button>)}</div>}
      {!result ? <Spinner /> : !page ? <Alert status="warning">{t(result.error!)}</Alert> :
        !page.items.length ? <p role="status">{t("noRuns")}</p> : <ul className={styles.choices}>
          {page.items.map(({ pipelineId, runId, changeNumber, repositoryBindingId, headCommit, inputDigest }) => {
            const prior = picked.find((ref) => ref.pipelineId === pipelineId);
            const checked = prior?.runId === runId && prior.inputDigest === inputDigest;
            return <li key={runId} data-run-id={runId} data-pipeline-id={pipelineId}>
              <Checkbox checked={checked} disabled={!checked && (!!prior || picked.length >= 8)}
                onChange={() => checked ? remove(runId) : pick([...picked, { pipelineId, runId, inputDigest }])}>
                <strong>MR #{changeNumber} · {pipelineId}</strong>
                <small>{repositoryBindingId} · {headCommit.slice(0, 10)} · …{runId.slice(-10)}</small>
              </Checkbox>
            </li>;
          })}
        </ul>}
      <TablePagination mode="cursor" summary={labels("page", { page: pages.length + 1 })}
        previous={{ label: labels("previous"), disabled: !after, onClick: () => browse(pages.slice(0, -1)) }}
        next={{ label: labels("next"), disabled: !page?.nextAfter,
          onClick: () => { if (page?.nextAfter) browse([...pages, page.nextAfter]); } }} />
    </div>
  </Dialog>;
}

export function RequirementEditor({ source, item, busy, stale, onSave, onCancel }: {
  source: Source; item?: Requirement; busy: boolean; stale: boolean;
  onSave(id: string, content: RequirementContent): void; onCancel(): void;
}) {
  const t = useTranslations("Requirements");
  const [id, setId] = useState(item?.id ?? "");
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
  const valid = validRequirementId(id) && !!plannedAt &&
    (Object.keys(fields) as (keyof typeof fields)[]).every((key) => validText(key, fields[key]));
  function field(key: keyof typeof fields) {
    const Control = key === "design" || key === "criteria" ? TextArea : Input;
    const invalid = checked && !validText(key, fields[key]);
    return <FormField label={t(key === "title" ? "name" : key)} id={"requirement-" + key}
      error={invalid ? t("textError", { count: limits[key] }) : undefined}>
      <Control id={"requirement-" + key} name={key} value={fields[key]} required invalid={invalid}
        onChange={(e) => setFields({ ...fields, [key]: e.currentTarget.value })} />
    </FormField>;
  }
  return <>
    <form noValidate className={styles.form} onSubmit={(event) => {
      event.preventDefault();
      check(true);
      if (valid && plannedAt && !busy && !stale && !picker) onSave(id, { ...fields, plannedAt, risk, changes });
    }}>
      <fieldset className={styles.formGrid} disabled={busy || stale}>
        <FormField label={t("id")} id="requirement-id" hint={t("idHint")} replaceHintOnError
          error={checked && !validRequirementId(id) ? t("idError") : undefined}>
          <Input id="requirement-id" name="requirement-id" value={id} required readOnly={!!item}
            invalid={checked && !validRequirementId(id)} onChange={(e) => setId(e.currentTarget.value)} />
        </FormField>
        {field("title")}
        {field("release")}
        <FormField id="plannedAt" label={t("plannedAt")} error={checked && !plannedAt ? t("timeError") : undefined}>
          <Input id="plannedAt" type="datetime-local" step="1" name="plannedAt" value={plan} required
            invalid={checked && !plannedAt} onChange={(e) => setPlan(e.currentTarget.value)} />
        </FormField>
        <FormField label={t("risk")} id="risk">
          <NativeSelect id="risk" name="risk" value={risk} required onChange={(e) => setRisk(e.currentTarget.value as typeof risk)}>
            {risks.map((level) => <option key={level} value={level}>{t(level)}</option>)}
          </NativeSelect>
        </FormField>
        <div className={styles.wide}>{field("design")}</div>
        <div className={styles.wide}>{field("criteria")}</div>
        <section className={styles.wide}>
          <div className={styles.row}><strong>{t("changes")} · {changes.length}/8</strong>
            <Button size="small" variant="secondary" data-action="choose-changes" aria-haspopup="dialog"
              onClick={() => showPicker(true)}><Plus aria-hidden />{t("choose")}</Button>
          </div>
          {changes.map((ref) => <div key={ref.runId} className={styles.reference}>
            <GitPullRequest aria-hidden /><span title={ref.runId}>{shortRun(ref)}</span>
            <Button size="small" variant="ghost" aria-label={t("remove") + " " + shortRun(ref)}
              onClick={() => setChanges(changes.filter((r) => r !== ref))}>{t("remove")}</Button>
          </div>)}
        </section>
      </fieldset>
      <div className={styles.footer}>
        <p>{t("draftHint")}</p>
        <div className={styles.row}>
          <Button variant="secondary" disabled={busy} data-action="cancel-edit" onClick={onCancel}>{t("cancel")}</Button>
          <Button type="submit" data-action="SAVE" disabled={busy || stale}>{busy && <Spinner />}{t("SAVE")}</Button>
        </div>
      </div>
    </form>
    {picker && <ChangePicker source={source} selected={changes} onCancel={() => showPicker(false)}
      onApply={(refs) => { setChanges(refs); showPicker(false); }} />}
  </>;
}
