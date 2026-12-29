"use client";

import { Fragment, useCallback, useEffect, useId, useRef, useState } from "react";
import { useTranslations } from "next-intl";
import { ArrowRight, CheckCheck, FileCode2, FlaskConical, ScanSearch } from "lucide-react";
import { Alert, Badge, Button, Card, Checkbox, ContentPage, Dialog, FormField, NativeSelect, TextArea } from "@ui/xiak";
import { HttpProblem } from "@/infrastructure/http/jsonRequest";
import type { ResourceChoice } from "../repositories/provisioning";
import {
  activateGraph, graphText, orders, parseGraph, previewGraph, readGraph, saveGraph, stages,
  type Context, type GraphTarget, type Order
} from "../repositories/verificationGraph";
import { useProjectRead } from "./useProjectRead";
import styles from "./VerificationGraph.module.css";

type Props = {
  context: Context; project: ResourceChoice; pipelines: ResourceChoice[]; toolchain: string; salesClosed: boolean;
  onBack(): void; onExpired(): void;
};
type Failure = "denied" | "missing" | "changed" | "uncertain";
const actions = {
  "save-graph": { title: "saveTitle", label: "save" },
  "restore-fixed": { title: "restoreTitle", label: "restore" },
  "activate-graph": { title: "activateTitle", label: "activate" }
} as const;
type Action = keyof typeof actions;

export default function VerificationGraph({ project, pipelines, onBack, ...props }: Props) {
  const t = useTranslations("VerificationGraph");
  const [selection, select] = useState("");
  const [reload, bump] = useState(0);
  const [saving, busy] = useState(false);
  const [dirty, changed] = useState(false);
  const [leave, ask] = useState<() => void>();
  const pipeline = pipelines.find(p => p.id === selection && p.projectId === project.id);
  const { tenant, project: projectId, routes, credential } = props.context;
  const id = pipeline?.id;
  const read = useCallback((signal: AbortSignal) => readGraph({ tenant, project: projectId, routes, credential }, id!, signal),
    [tenant, projectId, routes, credential, id]);
  const result = useProjectRead(id ? read : undefined, props.onExpired, undefined, 0, reload);
  function navigate(action: () => void) {
    if (saving) return;
    if (dirty) ask(() => action);
    else action();
  }
  function reset(next: string) {
    changed(false);
    select(next);
    bump(n => n + 1);
  }
  return <section className={styles.workspace} aria-label={t("title")} data-verification-graph={project.id}>
    <ContentPage.Heading title={t("title")} scrollKey="verification-graph" focus
      back={{ action: "back", label: t("back"), placement: "above", onClick: () => navigate(onBack) }} />
    <div className={styles.toolbar}>
      <strong><bdi>{project.name}</bdi>{project.name !== project.id && <> · <bdi>{project.id}</bdi></>}</strong>
      <div className={styles.line}>
        <label>{t("pipeline")}
          <NativeSelect name="graph-pipeline" value={id ?? ""} disabled={saving}
            onChange={e => { const next = e.currentTarget.value; navigate(() => reset(next)); }}>
            <option value="">{t("sandbox")}</option>
            {pipelines.map(item => <option key={item.id} value={item.id}>
              {item.name === item.id ? item.id : item.name + " · " + item.id}
            </option>)}
          </NativeSelect>
        </label>
        <Button data-action="reload-graph" variant="secondary" size="small" disabled={saving || (!!id && !result)}
          onClick={() => navigate(() => reset(id ?? ""))}>{t(id ? "reload" : "reset")}</Button>
      </div>
    </div>
    {selection && !pipeline ? <Alert status="warning"><span role="alert">{t("missing")}</span></Alert> :
      id && !result ? <Card.Loading label={t("loading")} /> :
        result?.error ? <Alert status="warning"><span role="alert">{t(result.error)}</span></Alert> :
          <Editor key={JSON.stringify([id, reload])} {...props} initial={result?.data} saving={saving} busy={busy}
            changed={changed} />}
    {leave && <Dialog open title={t("discard")} closeLabel={t("cancel")} onClose={() => ask(undefined)}
      footer={<>
        <Button variant="secondary" onClick={() => ask(undefined)}>{t("cancel")}</Button>
        <Button data-confirm="discard-graph" onClick={() => { ask(undefined); leave(); }}>{t("discardAction")}</Button>
      </>}>{t("discardHint")}</Dialog>}
  </section>;
}

type EditorProps = Omit<Props, "project" | "pipelines" | "onBack"> & {
  initial?: GraphTarget; changed(value: boolean): void; saving: boolean; busy(pending: boolean): void;
};
function Editor({ context, initial, onExpired, toolchain, salesClosed, changed, saving, busy }: EditorProps) {
  const t = useTranslations("VerificationGraph");
  const [target, update] = useState(initial);
  const savedTrial = !!target?.draft.spec.verificationGraph?.mergeCandidate;
  const [trial, setTrial] = useState(savedTrial);
  const [activated, markActivated] = useState(false);
  const [text, setText] = useState(graphText(initial?.order ?? "parallel"));
  const order = parseGraph(text);
  const [failure, fail] = useState<Failure>();
  const [action, confirm] = useState<Action>();
  const [request, submit] = useState<(signal: AbortSignal) => ReturnType<typeof previewGraph>>();
  const plan = useProjectRead(request, onExpired, result => {
    if (result.error === "denied" || result.error === "missing") {
      changed(false);
      fail(result.error);
    }
  });
  const pending = !!request && !plan;
  const locked = pending || saving;
  const write = useRef<AbortController | null>(null);
  const field = useId();
  const canSave = !!(order && plan?.data && target && (target.order !== order || savedTrial !== trial) && !salesClosed);
  const canRestore = !!(target?.order && !salesClosed);
  const canActivate = !!target && !salesClosed && !activated && savedTrial === trial &&
    (target.order ? order === target.order : text === graphText("parallel") && !request);
  const allowed = { "save-graph": canSave, "restore-fixed": canRestore, "activate-graph": canActivate };
  useEffect(() => () => {
    write.current?.abort();
    changed(false);
    busy(false);
  }, [busy, changed]);
  function change(next: string, candidate = trial) {
    setTrial(candidate);
    setText(next);
    submit(undefined);
    changed(candidate !== savedTrial || next !== graphText(target?.order ?? "parallel"));
  }
  async function save() {
    if (!target || !action || write.current || locked || !allowed[action]) return;
    const controller = new AbortController();
    const { signal } = controller;
    write.current = controller;
    busy(true);
    changed(false);
    confirm(undefined);
    const timer = setTimeout(() => {
      controller.abort();
      fail("uncertain");
      busy(false);
    }, 30000);
    try {
      const next = action === "activate-graph"
        ? await activateGraph(context, target, toolchain, signal)
        : await saveGraph(context, target, action === "save-graph" ? order : undefined, signal, action === "save-graph" && trial);
      if (signal.aborted) return;
      update(next);
      setTrial(!!next.draft.spec.verificationGraph?.mergeCandidate);
      markActivated(action === "activate-graph");
      setText(graphText(next.order ?? "parallel"));
      if (!next.order) submit(undefined);
    } catch (error) {
      if (signal.aborted) return;
      const status = error instanceof HttpProblem ? error.status : 0;
      fail(status === 401 || status === 403 ? "denied" : status === 404 ? "missing" :
        status === 409 || status === 412 ? "changed" : "uncertain");
      if (status === 401) onExpired();
    } finally {
      clearTimeout(timer);
      if (!signal.aborted) busy(false);
      write.current = null;
    }
  }
  if (failure) return <Alert status="warning"><span role="alert" data-graph-error={failure}>{t(failure)}</span></Alert>;
  return <div className={styles.editor}>
    {target ? <div className={styles.line} data-graph-version={target.metadata.resourceVersion}>
      <strong>{t("draft")} v{target.metadata.resourceVersion}</strong>
      <Badge status="info">{t(target.order ?? "fixed")}</Badge>
      <span>{t(savedTrial ? "trial" : "head")}</span>
      <span>{t("active")} · {target.activeRevision ? "v" + target.activeRevision.revision : t("inactive")}</span>
      {activated ? <span role="status" data-graph-activated={target.activeRevision?.revision}>{t("activated")}</span> :
        target !== initial && <span role="status" data-graph-saved={target.metadata.resourceVersion}>{t("saved")}</span>}
      {!salesClosed && !activated && <Button data-action="activate-graph" size="small" variant="secondary"
        disabled={!canActivate || locked} aria-haspopup="dialog" onClick={() => confirm("activate-graph")}>
        {t("activate")}
      </Button>}
    </div> : <p className={styles.hint}>{t("try")}</p>}
    {target && !target.order && <p className={styles.hint}>{t("fixedHint")}</p>}
    <div>
      <Checkbox name="merge-candidate" checked={trial} disabled={locked}
        onChange={event => change(text, event.currentTarget.checked)}>{t("verifyTrial")}</Checkbox>
      <p className={styles.hint}>{t(trial ? "trialHint" : "headHint")}</p>
    </div>
    <div className={styles.line} role="group" aria-label={t("dependency")}>
      {orders.map(item => <Button key={item} variant="secondary" size="small" aria-pressed={order === item}
        data-graph-order={item} disabled={locked} onClick={() => change(graphText(item))}>{t(item)}</Button>)}
    </div>
    {order ? <Drawing order={order} trial={trial} /> : <Alert status="warning"><span role="alert">{t("invalid")}</span></Alert>}
    <details className={styles.text}>
      <summary>{t("edit")}</summary>
      <FormField label={t("dependency")} id={field} hint={t("syntax")}>
        <TextArea name="graph-text" id={field} disabled={locked} rows={2} maxLength={160} spellCheck={false}
          value={text} aria-invalid={!order} onChange={e => change(e.currentTarget.value)} />
      </FormField>
    </details>
    <div className={styles.line}>
      <Button variant={plan?.data ? "secondary" : "primary"} data-action="preview-graph" disabled={!order || locked}
        loading={pending} onClick={() => order && submit(() => (signal: AbortSignal) => previewGraph(context, order, toolchain, signal, trial))}>
        {t("preview")}
      </Button>
      {target && !salesClosed && <Button data-action="save-graph" disabled={!canSave || locked} aria-haspopup="dialog"
        onClick={() => confirm("save-graph")}>{t("save")}</Button>}
      {canRestore && <Button data-action="restore-fixed" variant="secondary" disabled={locked} aria-haspopup="dialog"
        onClick={() => confirm("restore-fixed")}>{t("restore")}</Button>}
    </div>
    {saving && <span role="status">{t("saving")}</span>}
    {plan?.error && <Alert status="warning"><span role="alert">{t(plan.error)}</span></Alert>}
    {plan?.data && <div className={styles.report} data-graph-plan="ready">
      <div className={styles.line} role="status">
        <Badge status="success">{t("compiled")}</Badge>
        <span data-graph-source={trial ? "TRIAL" : "HEAD"} data-checkout-mode={plan.data.checkout.mode}>
          {plan.data.checkout.id}@{plan.data.checkout.version} · {t(trial ? "trial" : "head")}
        </span>
        <span>{plan.data.waves.map(group => group.join(" + ")).join(" → ")}</span>
      </div>
      <details>
        <summary>{t("proof")}</summary>
        <dl>
          <dt>{t("digest")}</dt><dd><code>{plan.data.planDigest}</code></dd>
          <dt>{t("image")}</dt><dd><code>{plan.data.toolchainImageDigest}</code></dd>
        </dl>
      </details>
    </div>}
    <p className={styles.hint}>{t("boundary")}</p>
    {action && target && <Dialog open title={t(actions[action].title)}
      closeLabel={t("cancel")} onClose={() => confirm(undefined)}
      footer={<>
        <Button variant="secondary" onClick={() => confirm(undefined)}>{t("cancel")}</Button>
        <Button data-confirm={action} disabled={!allowed[action] || locked}
          onClick={() => void save()}>{t(actions[action].label)}</Button>
      </>}>
      <div className={styles.editor}>
        <strong><bdi>{target.metadata.id}</bdi> · v{target.metadata.resourceVersion}</strong>
        {action === "save-graph" && target.order === order ?
          <span>{t(savedTrial ? "trial" : "head")} → {t(trial ? "trial" : "head")}</span> :
          <span>{t(action !== "restore-fixed" && trial ? "trial" : "head")}</span>}
        {action === "activate-graph" ? <>
          <span>{t("binding")} · <bdi>{target.draft.spec.repositoryBindingId}</bdi></span>
          <span>{t("active")} · {target.activeRevision ? "v" + target.activeRevision.revision : t("inactive")} → v{(target.activeRevision?.revision ?? 0) + 1}</span>
          <span>{t(target.order ?? "fixed")} · <code>{stages(target.order ?? "testFirst").map(wave =>
            wave.map(id => id + "@1").join(" + ")).join(" → ")}</code></span>
          <details>
            <summary>{t("image")}</summary>
            <code>{toolchain}</code>
          </details>
          <p>{t("activateHint")}</p>
        </> : <>
          <span>{t(target.order ?? "fixed")}{(target.order !== order || action === "restore-fixed") &&
            <> → {t(action === "save-graph" && order ? order : "fixed")}</>}</span>
          <p>{t("confirmHint")}</p>
        </>}
      </div>
    </Dialog>}
  </div>;
}

function Drawing({ order, trial }: { order: Order; trial: boolean }) {
  const t = useTranslations("VerificationGraph");
  const task = useTranslations("TaskMarket");
  const waves = stages(order);
  return <div className={styles.drawing} role="group" aria-label={t(order)} data-graph-layout={order}>
    <div className={styles.node} data-checkout-mode={trial ? "MERGE_CANDIDATE" : "HEAD"}>
      <FileCode2 size={19} aria-hidden />
      <div><strong>{task(trial ? "MERGE_CANDIDATE" : "HEAD")}</strong><code>CHECKOUT@1</code></div>
    </div>
    {waves.map((wave, index) => <Fragment key={index}>
      <ArrowRight className={styles.arrow} size={18} aria-hidden />
      <div className={styles.wave} data-graph-wave={index + 1}>
        {wave.map(id => {
          const Icon = id === "GO_TEST" ? FlaskConical : ScanSearch;
          return <div key={id} className={styles.node} data-graph-task={id}>
            <Icon size={19} aria-hidden />
            <div><strong>{task(`names.${id}`)}</strong><code>{id}@1</code></div>
          </div>;
        })}
      </div>
    </Fragment>)}
    <ArrowRight className={styles.arrow} size={18} aria-hidden />
    <span className={styles.endpoint}><CheckCheck size={18} aria-hidden />{t("gate")}</span>
  </div>;
}
