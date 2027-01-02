import { Fragment, type ReactNode, type RefObject, useEffect, useId, useMemo, useRef, useState } from "react";
import { useTranslations } from "next-intl";
import { ArrowRight, ChevronDown, ChevronRight, GitMerge, GitPullRequest, Network } from "lucide-react";
import { RefreshButton, Alert, Badge, Button, Dialog, FormField, Input, Skeleton, Table, UserReference } from "@ui/xiak";
import { HttpProblem, requestToken } from "@/infrastructure/http/jsonRequest";
import { projectActions, type ProjectAction } from "../repositories/provisioning";
import { validText } from "../domain/requirement";
import { admissionActions, type AdmissionAction, type IntegrationNode, type IntegrationReview, type Requirement, type requirementsClient } from "../repositories/requirements";
import { useProjectRead } from "./useProjectRead";
import styles from "./ProjectRequirements.module.css";

type Props = {
  grants?: ReadonlySet<ProjectAction>; item: Requirement; client: ReturnType<typeof requirementsClient>; subjectId?: string; salesClosed: boolean;
  run(row: IntegrationReview["items"][number], ordinal: number): ReactNode;
  onExpired(): void; onDenied(): void; onClose(stale: boolean): void; onReload(): void;
};

export function IntegrationReviewDialog({ grants, item, client, run, subjectId, salesClosed, onExpired, onDenied, onClose, onReload }: Props) {
  const t = useTranslations("Requirements.integration");
  const labels = useTranslations("Requirements");
  const panel = useRef<HTMLDetailsElement>(null);
  const [revision, refresh] = useState(0);
  const [action, choose] = useState<AdmissionAction>();
  const [problem, fail] = useState<"changed" | "unknown">();
  const [saved, acknowledge] = useState<NonNullable<IntegrationReview["admission"]>["last"]>();
  const [busy, pending] = useState(false);
  const request = useRef<AbortController>(undefined);
  const key = useRef<{ intent: string; token: string }>(undefined);
  useEffect(() => () => request.current?.abort(), []);
  const read = useMemo(() => async (signal: AbortSignal) => {
    const view = await client.integration(item, signal);
    if (saved) {
      const last = view.admission?.last;
      if (!last || last.version !== saved.version || last.entry !== saved.entry || last.basisDigest !== saved.basisDigest ||
          last.definitionVersion !== saved.definitionVersion || last.provenanceDigest !== saved.provenanceDigest ||
          last.provenanceStatus !== saved.provenanceStatus || last.submittedAt !== saved.submittedAt || last.expiresAt !== saved.expiresAt ||
          last.action !== saved.action || last.actor !== saved.actor || last.recordedAt !== saved.recordedAt ||
          last.requestedBy !== saved.requestedBy || last.reason !== saved.reason) throw new Error("ADMISSION_CHANGED");
    }
    return view;
  }, [client, item, saved]);
  const result = useProjectRead(read, onExpired, ({ error }) => {
    if (error === "denied") onDenied();
  }, 0, revision);
  const stale = result?.error === "changed" || problem === "changed";
  const report = !problem ? result?.data : undefined;
  const origin = report?.workflow.nodes.find(n => n.kind === "EXECUTION_ORIGIN");
  const stage = report?.admission;
  const last = stage?.last;
  const active = stage && ["WAITING_EXTERNAL", "WAITING_REVIEW", "PROVENANCE_BLOCKED", "APPROVED"].includes(stage.status);
  const shownTime = active ? last?.expiresAt : last?.recordedAt;
  const awaitingReview = report?.status === "BLOCKED" && item.state === "REVIEWED" &&
    report.items.every(row => row.status === "CHECKED" || row.status === "REVIEW_REQUIRED");
  const available = !salesClosed && subjectId && stage ? admissionActions(item, stage, subjectId).filter(value =>
    grants?.has(value === "SUBMIT" || value === "CANCEL" ? projectActions.RequirementEdit : projectActions.RequirementReview)) : [];
  async function submit(reason: string) {
    if (!stage || !subjectId || !action || !available.includes(action) || request.current) return;
    const intent = JSON.stringify([item.version, stage.last?.version, stage.basisDigest, stage.last?.provenanceDigest, action, reason]);
    if (key.current?.intent !== intent) key.current = { intent, token: requestToken("console-") };
    const controller = new AbortController();
    request.current = controller;
    pending(true);
    const timer = setTimeout(() => {
      controller.abort();
      request.current = undefined;
      pending(false);
      choose(undefined);
      fail("unknown");
    }, 30000);
    controller.signal.addEventListener("abort", () => clearTimeout(timer), { once: true });
    try {
      const receipt = await client.decideIntegration(item, stage, subjectId, action, reason, key.current.token, controller.signal);
      if (controller.signal.aborted) return;
      key.current = undefined;
      acknowledge(receipt);
    } catch (error) {
      if (controller.signal.aborted) return;
      const code = error instanceof HttpProblem ? error.status : 0;
      if (code === 401 || code === 403 || code === 404) {
        onDenied();
        if (code === 401) onExpired();
      } else fail(code === 409 ? "changed" : "unknown");
    } finally {
      clearTimeout(timer);
      if (!controller.signal.aborted) {
        request.current = undefined;
        pending(false);
        choose(undefined);
      }
    }
  }
  const merged = report?.items.filter((row) => row.status === "MERGED").length ?? 0;
  return <Dialog open busy={busy} size="wide" title={t("title")} closeLabel={t("close")} onClose={() => onClose(stale)}
    headerActions={!stale && <RefreshButton data-action="refresh-integration" label={labels("refresh")}
      refreshing={!result} disabled={busy || !!action} onClick={() => {
        acknowledge(undefined);
        fail(undefined);
        refresh(revision + 1);
      }} />}
    footer={<div className={styles.integrationTools}>
      {stale ? <Button data-action="reload-requirement" onClick={onReload}>{t("reload")}</Button> :
        <span>{t(stage && !salesClosed ? "boundary" : "readOnly")}</span>}
    </div>}>
    <div className={styles.integration} aria-busy={!result}>
      <div className={styles.header}>
        <strong>{item.title} · v{item.version}</strong>
        {report && <time dateTime={report.observedAt} title={report.observedAt}>
          <span>{t("asOf")} </span>{report.observedAt.slice(0, 19).replace("T", " ")} UTC
        </time>}
      </div>
      {!result ? <>
        <div role="status" className={styles.summary}>{t("loading")}</div>
        <div aria-hidden>{item.changes.map(({ pipelineId }) => <div key={pipelineId} className={styles.pendingRow}>
          <span className={styles.changeName}><GitPullRequest aria-hidden /><strong>{pipelineId}</strong></span>
          <Skeleton className={styles.mr} /><div className={styles.finding}><Skeleton /></div>
        </div>)}</div>
      </> : report ? <>
        <div role="status" className={styles.summary} data-integration-status={report.status}>
          <Badge status={report.status === "MERGED" ? "success" : report.status === "BLOCKED" ? "warning" : "info"}>
            {awaitingReview ? t("pendingReview") : t(`overall.${report.status}`)}
          </Badge>
          <strong>{t("count", { count: merged, total: report.items.length })}</strong>
          {report.status === "PARTIAL" && <span>{t("remaining", { count: report.items.length - merged })}</span>}
          {report.status === "BLOCKED" && item.state !== "REVIEWED" &&
            <span>{t("reviewNeeded", { state: labels(item.state) })}</span>}
        </div>
        <AdmissionWorkflow report={report} run={run} showOrigin={report.provenance ? () => {
          if (!panel.current) return;
          panel.current.open = true;
          panel.current.querySelector("summary")?.focus();
        } : undefined} />
        {stage && <section className={styles.admission} data-integration-admission={stage.status}>
          <div className={styles.header}>
            <div className={styles.summary} role="status">
              <strong>{t("admission")}</strong>
              <Badge status={stage.status === "APPROVED" || stage.status === "MERGED" ? "success" :
                ["BLOCKED", "CHANGED", "EXPIRED", "PROVENANCE_BLOCKED"].includes(stage.status) ? "warning" : "info"}>
                {t(`stage.${stage.status}`)}
              </Badge>
              <span>{item.release}</span>
              {last && <strong>{t("origin.entry", { number: last.entry })}</strong>}
            </div>
            {!!available.length && <div className={styles.row}>{available.map(a =>
              <Button key={a} size="small" variant={a === "SUBMIT" || a === "APPROVE" ? "primary" : "secondary"}
                data-admission-action={a} aria-haspopup="dialog" onClick={() => choose(a)}>{t(`action.${a}`)}</Button>)}</div>}
          </div>
          {origin && <OriginReport key={last?.entry} report={report} node={origin} panel={panel} />}
          {last && shownTime && <div className={styles.summary} data-admission-entry={last.entry}>
            <div className={styles.person}>
              <span>{t("requestedBy")}</span>
              <UserReference label={t("requestedBy")} userId={last.requestedBy}
                username={item.actors?.find(person => person.id === last.requestedBy)?.username} />
            </div>
            {last.actor !== last.requestedBy && <div className={styles.person}>
              <span>{labels("actor")}</span>
              <UserReference label={labels("actor")} userId={last.actor}
                username={item.actors?.find(person => person.id === last.actor)?.username} />
            </div>}
            <time dateTime={shownTime}>{t(active ? "expires" : "recorded")} {shownTime.slice(0, 19).replace("T", " ")} UTC</time>
            <div className={styles.memo}>
              {!active && <span>{t("history")} · </span>}{t(`receipt.${last.action}`)} · {last.reason}
            </div>
          </div>}
          {action && available.includes(action) && <AdmissionPrompt item={item} report={report} action={action} busy={busy} close={() => choose(undefined)}
            confirm={reason => void submit(reason)} />}
        </section>}
        <div>{report.items.map((row) => <IntegrationRow key={row.pipelineId} row={row} />)}</div>
      </> : <Alert status="warning">{stale ? t("changed") : problem ? t("unknown") :
        saved && result.error === "unavailable" ? t("readBack") : labels(result.error!)}</Alert>}
    </div>
  </Dialog>;
}

function point(node: IntegrationNode) {
  return { "data-admission-node": node.id, "data-kind": node.kind, "data-state": node.state };
}

function OriginReport({ report, node, panel }: {
  report: IntegrationReview;
  node: Extract<IntegrationNode, { kind: "EXECUTION_ORIGIN" }>;
  panel: RefObject<HTMLDetailsElement | null>;
}) {
  const t = useTranslations("Requirements.integration.origin");
  const proof = report.provenance;
  const last = report.admission?.last;
  if (!proof) return last?.definitionVersion === 1
    ? <p className={styles.summary} data-provenance-entry={last.entry}>{t("legacy")}</p> : null;
  const historical = node.state === "EXPIRED" || node.state === "INVALIDATED" ||
    proof.basisDigest !== report.admission?.basisDigest || report.admission.status === "CHANGED";
  const blocked = proof.items.filter(row => row.status !== "PASSED").length;
  return <div className={styles.provenance} data-provenance-status={proof.status} data-provenance-entry={proof.entry}>
    <details ref={panel} data-provenance-report="">
      <summary className={styles.summary}>
        <ChevronRight aria-hidden /><strong>{t("title")}</strong>
        <Badge status={historical ? "neutral" : blocked ? "warning" : "success"}>
          {t(`state.${historical && node.state === "PASSED" ? "HISTORICAL" : node.state}`)}
        </Badge>
        {blocked > 0 && <span>{t("blocked", { count: blocked })}</span>}
      </summary>
      <p>{historical ? t("history") : t("scope")}</p>
      <div className={styles.summary}>
        <code>{proof.checker} v{proof.checkerVersion} · {proof.policy} v{proof.policyVersion}</code>
        <time dateTime={proof.issuedAt} title={proof.issuedAt}>{t("issued")} {proof.issuedAt.slice(0, 19).replace("T", " ")} UTC</time>
        <time dateTime={proof.expiresAt} title={proof.expiresAt}>{t("expires")} {proof.expiresAt.slice(0, 19).replace("T", " ")} UTC</time>
      </div>
      <div className={styles.summary}>{t("basisDigest")}<Table.Identifier value={proof.basisDigest} /></div>
      {proof.items.map((row, i) => <details key={row.runId} data-provenance-item={row.itemOrdinal}
        data-provenance-reason={row.reason} className={styles.proofRow}>
        <summary className={styles.summary}>
          <ChevronRight aria-hidden />
          <strong><bdi>{row.pipelineId}</bdi> · MR #{report.items[i]!.changeNumber}</strong>
          <span data-outcome={row.status}>{t(`reason.${row.reason}`)}</span>
        </summary>
        <dl className={styles.proofFields}>
          <dt>{t("runId")}</dt><dd><Table.Identifier value={row.runId} /></dd>
          <dt>{t("inputDigest")}</dt><dd><Table.Identifier value={row.inputDigest} /></dd>
          {row.status === "PASSED" && <>
            <dt>{t("mode")}</dt><dd>{t(row.mode)} · {t("attempt", { attempt: row.verificationAttempt })}</dd>
            <dt>{t("results")}</dt><dd>{row.signedResults}</dd>
            {(["revisionDigest", "archiveDigest", "buildDigest", "checkDigest", "evidenceDigest"] as const).map(key =>
              <Fragment key={key}><dt>{t(key)}</dt><dd data-provenance-digest={key}><Table.Identifier value={row[key]} /></dd></Fragment>)}
          </>}
        </dl>
      </details>)}
    </details>
    <div className={styles.summary} data-provenance-digest="reportDigest">
      {t("reportDigest")}<Table.Identifier value={proof.reportDigest} />
    </div>
  </div>;
}

type WorkflowProps = { report: IntegrationReview; run: Props["run"]; showOrigin?: () => void };

function AdmissionWorkflow({ report, run, showOrigin }: WorkflowProps) {
  const t = useTranslations("Requirements.integration.workflow");
  const [open, toggle] = useState(false);
  const id = useId();
  return <div>
    <Button variant="ghost" size="small" data-action="admission-workflow" aria-controls={id}
      aria-expanded={open} onClick={() => toggle(!open)}>
      <Network aria-hidden />{t("title")}{open ? <ChevronDown aria-hidden /> : <ChevronRight aria-hidden />}
    </Button>
    <div id={id}>{open && <AdmissionDiagram report={report} run={run} showOrigin={showOrigin} />}</div>
  </div>;
}

function AdmissionDiagram({ report, run, showOrigin }: WorkflowProps) {
  const { workflow, admission, items } = report;
  const { nodes } = workflow;
  const t = useTranslations("Requirements.integration.workflow");
  const labels = useTranslations("Requirements");
  const review = useTranslations("Requirements.integration");
  const pipeline = useTranslations("PipelineConsole");
  const [selection, select] = useState<number>();
  const pane = useId();
  const reviewStep = nodes[0]!;
  const decision = nodes[nodes.length - 1]!;
  function status(node: IntegrationNode) {
    switch (node.kind) {
      case "REQUIREMENT_REVIEW": return labels(node.state);
      case "RUN_RESULT": return pipeline(node.state);
      case "SOURCE_CHECK": return node.state === "CHECK_INCOMPLETE" ? t("pending") : review(`item.${node.state}`);
      case "EXECUTION_ORIGIN": return review(`origin.state.${node.state}`);
      case "HUMAN_ADMISSION": return node.state === "NOT_STARTED" ? t("unstarted") : review(`stage.${node.state}`);
      case "SUBMISSION_GATE": case "APPROVAL_GATE": return t(`condition.${node.state}`);
    }
  }
  return <section className={styles.workflow} data-admission-workflow={workflow.definitionId}
    data-definition-version={workflow.definitionVersion} aria-label={t("title")}>
    <div className={styles.diagram}>
      <div {...point(reviewStep)} className={styles.node}>
        <strong>{t("review")} · v{report.version}</strong><span>{status(reviewStep)}</span>
      </div>
      {items.map((row, i) => {
        const result = nodes[2 * i + 1]!;
        const source = nodes[2 * i + 2]!;
        const { pipelineId, changeNumber } = row;
        const label = pipelineId.length > 24 ? pipelineId.slice(0, 10) + "…" + pipelineId.slice(-7) : pipelineId;
        return <Fragment key={row.runId}>
          <div className={styles.route}>
            <button type="button" {...point(result)} className={styles.node} aria-expanded={i === selection}
              aria-label={`${pipelineId} · MR #${changeNumber} · ${status(result)}`} title={pipelineId}
              aria-controls={pane + i} onClick={() => select(i === selection ? undefined : i)}>
              <strong><bdi>{label}</bdi> <span>MR #{changeNumber}</span></strong>
              <span>{status(result)} <ChevronDown aria-hidden /></span>
            </button>
            <ArrowRight aria-hidden />
            <div {...point(source)} className={styles.node}>
              <strong>{t("source")}</strong>
              <span>{status(source)}</span>
            </div>
          </div>
          <div id={pane + i} className={styles.runPanel} hidden={selection !== i}>{selection === i && run(row, i + 1)}</div>
        </Fragment>;
      })}
      <span className={styles.join} aria-hidden><ArrowRight /></span>
      <div className={styles.gates}>
        {nodes.slice(-4, -1).map(node => {
          if (node.kind === "EXECUTION_ORIGIN" && showOrigin) return <button key={node.id} type="button"
            {...point(node)} className={styles.node} onClick={showOrigin}>
            <strong>{review("origin.title")}</strong>
            <span>{status(node)}<ChevronRight aria-hidden /></span>
          </button>;
          return <div key={node.id} {...point(node)} className={styles.node}>
            <strong>{node.kind === "EXECUTION_ORIGIN" ? review("origin.title") :
              t(node.kind === "SUBMISSION_GATE" ? "submit" : "approve")}</strong>
            <span>{status(node)}</span>
          </div>;
        })}
      </div>
      <span className={styles.join} aria-hidden><ArrowRight /></span>
      <div {...point(decision)} className={styles.node}>
        <strong>{t("decision")}</strong>
        <span>{status(decision)}</span>
      </div>
    </div>
    <p>{t(report.status === "MERGED" || report.status === "PARTIAL" ? "record" : "hint")}</p>
    <details className={styles.receipt}>
      <summary>{t("basis")} · v{workflow.definitionVersion}</summary>
      {t("definition")}<code>{workflow.definitionDigest}</code>
      {admission && <>{t("current")}<code>{admission.basisDigest}</code></>}
      {admission?.last && <>{t("previous")}<code>{admission.last.basisDigest}</code></>}
    </details>
  </section>;
}

function AdmissionPrompt({ item, report, action, busy, close, confirm }: {
  item: Requirement; report: IntegrationReview; action: AdmissionAction; busy: boolean; close(): void; confirm(reason: string): void;
}) {
  const labels = useTranslations("Requirements");
  const t = useTranslations("Requirements.integration");
  const [reason, edit] = useState("");
  return <Dialog open title={t(`action.${action}`)} busy={busy} closeLabel={labels("cancel")} onClose={close}
    footer={<><Button variant="secondary" disabled={busy} onClick={close}>{labels("cancel")}</Button>
      <Button data-admission-confirm={action} disabled={busy || !validText("reason", reason)}
        variant={action === "CANCEL" || action === "RETURN" ? "danger" : "primary"}
        onClick={() => confirm(reason)}>{t(`action.${action}`)}</Button></>}>
    <div className={styles.picker}>
      <strong>{item.release} · {item.title} · v{item.version}</strong>
      {action !== "SUBMIT" && report.admission?.last && <div className={styles.summary}>
        <strong>{t("origin.entry", { number: report.admission.last.entry })}</strong>
        {report.provenance ? <>{t("origin.reportDigest")}<Table.Identifier value={report.provenance.reportDigest} /></> :
          t("origin.legacy")}
      </div>}
      <p>{t(`confirm.${action}`)}</p>
      <FormField label={labels("reason")} id="admission-reason" hint={labels("reasonHint")}
        error={!!reason && !validText("reason", reason) && labels("reasonHint")}>
        <Input id="admission-reason" name="admission-reason" autoComplete="off" required disabled={busy} value={reason}
          onChange={e => edit(e.currentTarget.value)} />
      </FormField>
    </div>
  </Dialog>;
}

export function IntegrationRow({ row, noTrial, marker }: { row: IntegrationReview["items"][number]; noTrial?: string; marker?: string }) {
  const t = useTranslations("Requirements.integration");
  const pipeline = useTranslations("PipelineConsole");
  const labels = useTranslations("ProjectChanges");
  const merged = row.status === "MERGED";
  const Icon = merged ? GitMerge : GitPullRequest;
  return <details className={styles.integrationRow} data-integration-pipeline={row.pipelineId} data-integration-run={row.runId}
    data-integration-item={row.status} data-integration-mergeable={row.mergeable}>
    <summary>
      <span className={styles.changeName}><Icon aria-hidden /><strong title={row.pipelineId}>{row.pipelineId}</strong></span>
      <span className={styles.mr}>MR #{row.changeNumber}{marker && <span className={styles.runMarker} title={row.runId}>{marker}</span>}</span>
      <span className={styles.finding}>
        {row.status === "CHECK_INCOMPLETE"
          ? <Badge status={row.checkState === "FAILED" ? "danger" : "warning"}>{pipeline(row.checkState)}</Badge>
          : <Badge status={merged ? "success" : row.status === "CHECKED" ? "info" : "warning"}>{t(`item.${row.status}`)}</Badge>}
        {row.mergeTrial && <span data-merge-trial={row.mergeTrial.status}>{t(`trial.${row.mergeTrial.status}`)}</span>}
        {!row.mergeTrial && noTrial && <span data-merge-trial="NONE">{noTrial}</span>}
        {row.mergeCommit && <code>{row.mergeCommit.slice(0, 8)}</code>}
        {row.mergeable === false && <span>{t("noAutoMerge")}</span>}
      </span>
      <ChevronRight aria-hidden />
    </summary>
    <dl>
      <dt>{pipeline("pipeline")}</dt><dd>{row.pipelineId}</dd>
      <dt>{labels("checkStatus")}</dt><dd>{pipeline(row.checkState)}</dd>
      <dt>{labels("binding")}</dt><dd>{row.repositoryBindingId}</dd>
      <dt>{t("head")}</dt><dd><code>{row.headCommit}</code></dd>
      <dt>{t("base")}</dt><dd><code>{row.baseCommit}</code></dd>
      {row.mergeTrial?.status === "PREPARED" && <>
        <dt>{t("ancestor")}</dt><dd><code>{row.mergeTrial.mergeBase}</code></dd>
        <dt>{t("archive")}</dt><dd><code>{row.mergeTrial.archiveDigest}</code></dd>
      </>}
      {row.currentHead && <>
        <dt>{t("currentHead")}</dt><dd><code>{row.currentHead}</code></dd>
        <dt>{t("currentBase")}</dt><dd><code>{row.currentBase}</code></dd>
      </>}
      {row.mergeCommit && <><dt>{pipeline("merge")}</dt><dd><code>{row.mergeCommit}</code></dd></>}
      <dt>{pipeline("run")}</dt><dd><code>{row.runId}</code></dd>
      <dt>{labels("input")}</dt><dd><code>{row.inputDigest}</code></dd>
    </dl>
  </details>;
}
