import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { useTranslations } from "next-intl";
import { RefreshCw } from "lucide-react";
import { Alert, Badge, Button, DelayedSpinner, Dialog, NativeSelect, Table } from "@ui/xiak";
import { HttpProblem, requestToken } from "@/infrastructure/http/jsonRequest";
import { canTestRelease, type ReleaseIntegration, type requirementsClient } from "../repositories/requirements";
import { IntegrationRow } from "./IntegrationReviewDialog";
import { workflowRunMarkers } from "./WorkflowRun";
import { ReleaseBaseline } from "./ReleaseBaseline";
import { useProjectRead } from "./useProjectRead";
import styles from "./ProjectRequirements.module.css";

type Member = ReleaseIntegration["members"][number];
type Props = {
  workflow(report: ReleaseIntegration): ReactNode;
  release: string; subjectId?: string; salesClosed: boolean; client: ReturnType<typeof requirementsClient>; openMember(member: Member): void;
  onExpired(): void; onDenied(): void; onClose(): void;
};

export function ReleaseIntegrationDialog({ release, client, subjectId, salesClosed, openMember, workflow, onExpired, onDenied, onClose }: Props) {
  const t = useTranslations("Requirements.releaseIntegration");
  const r = useTranslations("Requirements");
  const [revision, refresh] = useState(0);
  const [comparison, compare] = useState<string>();
  const read = useMemo(() => (signal: AbortSignal) => client.releaseIntegration(release, signal, comparison),
    [client, release, comparison]);
  const result = useProjectRead(read, onExpired, ({ error }) => {
    if (error === "denied") onDenied();
  }, 0, revision);
  const [response, show] = useState<ReleaseIntegration | "unknown" | "changed">();
  const [busy, pending] = useState(false);
  const [confirm, ask] = useState(false);
  const [sealing, openBaseline] = useState(false);
  const request = useRef<AbortController>(undefined);
  const key = useRef<{ intent: string; token: string }>(undefined);
  useEffect(() => () => request.current?.abort(), []);
  const report = typeof response === "string" ? undefined : response ?? result?.data;
  function reload(digest?: string) {
    if (!result || busy || confirm) return;
    show(undefined);
    compare(digest);
    refresh(revision + 1);
  }
  async function submit(host: string) {
    if (!report || salesClosed || !confirm || request.current || !canTestRelease(report)) return;
    const intent = JSON.stringify([release, report.digest, host, report.joint?.attempt]);
    if (key.current?.intent !== intent) key.current = { intent, token: requestToken("console-") };
    const controller = new AbortController();
    request.current = controller;
    pending(true);
    const timer = setTimeout(() => {
      controller.abort();
      request.current = undefined;
      pending(false);
      ask(false);
      show("unknown");
    }, 30000);
    controller.signal.addEventListener("abort", () => clearTimeout(timer), { once: true });
    try {
      const next = await client.startJoint(report, host, key.current.token, controller.signal);
      if (controller.signal.aborted) return;
      key.current = undefined;
      show(next);
    } catch (error) {
      if (controller.signal.aborted) return;
      const code = error instanceof HttpProblem ? error.status : 0;
      if (code === 401 || code === 403 || code === 404) {
        onDenied();
        if (code === 401) onExpired();
      } else show(code === 409 ? "changed" : "unknown");
    } finally {
      clearTimeout(timer);
      if (!controller.signal.aborted) {
        request.current = undefined;
        pending(false);
        ask(false);
      }
    }
  }
  const failure = typeof response === "string" ? response : result?.error;
  return <Dialog open size="wide" title={t("title")} closeLabel={t("close")} onClose={() => { if (!busy) { if (confirm) ask(false); else onClose(); } }}
    footer={<div className={styles.integrationTools}>
      <span>{t("boundary")}</span>
      <Button data-action="refresh-release-integration" variant="secondary" aria-disabled={!result || busy || confirm}
        title={r("refresh")} aria-label={r("refresh")} onClick={() => reload()}>
        {result ? <RefreshCw aria-hidden /> : <DelayedSpinner fallback={<RefreshCw aria-hidden />} />}
        <span className={styles.refreshLabel}>{r("refresh")}</span></Button>
    </div>}>
    <div className={styles.integration} aria-busy={!result || busy} data-release-integration={report?.status ?? failure ?? "loading"}>
      <div className={styles.header}>
        <div className={styles.row}>
          <strong>{release}</strong>
          {report && <time dateTime={report.observedAt} title={report.observedAt}>
            {r("integration.asOf")} {report.observedAt.slice(0, 19).replace("T", " ")} UTC
          </time>}
        </div>
        <div className={styles.row}>
          {report?.status === "MERGED" && report.reconciliation?.status === "MATCHED" &&
            <Button data-action="release-baseline" onClick={() => openBaseline(true)}>{r("baseline.title")}</Button>}
          {((!result && comparison) || report?.status === "PARTIAL" || report?.status === "MERGED") &&
            <Button variant="secondary" data-action="reconcile-release" aria-disabled={!result} title={t("compare.scope")}
              onClick={() => reload(report?.digest)}>{t("compare.action")}</Button>}
        </div>
      </div>
      {result && report && report.items.length > 0 && !busy && !confirm && !sealing && workflow(report)}
      {!result ? <div role="status" className={styles.summary}>{t(comparison ? "compare.loading" : "loading")}</div> :
        report ? <Overview report={report} openMember={openMember} salesClosed={salesClosed} busy={busy}
          confirm={confirm} ask={ask} submit={submit} /> :
          <Alert status="warning">{failure === "changed" ? t("changed") :
            failure === "unknown" ? t("joint.unknown") : r(failure!)}</Alert>}
    </div>
    {sealing && report && <ReleaseBaseline client={client} release={release} report={report}
      subjectId={salesClosed ? undefined : subjectId} onDenied={onDenied} onExpired={onExpired}
      onClose={changed => { openBaseline(false); if (changed) reload(); }} />}
  </Dialog>;
}

type OverviewProps = Pick<Props, "openMember" | "salesClosed"> & {
  report: ReleaseIntegration; busy: boolean; confirm: boolean; ask(confirm: boolean): void; submit(host: string): void;
};

function Overview(props: OverviewProps) {
  const { report, openMember, busy, confirm } = props;
  const t = useTranslations("Requirements.releaseIntegration");
  const r = useTranslations("Requirements");
  const { members, items, conflicts, status, policy } = report;
  const markers = workflowRunMarkers(items);
  const changes = new Map(items.map(row => [row.runId,
    [row.pipelineId, "MR #" + row.changeNumber, markers.get(row.runId)].filter(Boolean).join(" · ")]));
  if (status === "EMPTY") return <div role="status">{t("empty")}</div>;
  if (status === "LIMIT") return <Alert status="warning">{t("limit", { count: policy.limits.maxRequirements })}</Alert>;
  return <>
    <div role="status" className={styles.summary}>
      <Badge status={status === "READY" ? "success" : status === "MERGED" ? "info" : "warning"}>{t(status)}</Badge>
      <strong>{t("counts", { count: members.length, total: items.length })}</strong>
    </div>
    {report.reconciliation && <Comparison result={report.reconciliation} changes={changes} />}
    {(report.joint || (!props.salesClosed && canTestRelease(report))) && <JointPanel {...props} changes={changes} />}
    {!!conflicts.length && <Alert status="warning">
      <strong>{t("conflict")}</strong>
      {conflicts.map(({ firstRunId, secondRunId }) => <div key={firstRunId + secondRunId} data-branch-conflict>
        {changes.get(firstRunId)} + {changes.get(secondRunId)}
      </div>)}
    </Alert>}
    <section aria-label={t("members")}>
      {members.map(m => <div key={m.id} className={styles.member} data-integration-member={m.id}>
        <div>
          <Table.PrimaryAction data-action="open-member-version" disabled={busy || confirm} onClick={() => openMember(m)}>
            {m.title} · v{m.version}</Table.PrimaryAction>
          <div className={styles.summary}>{m.id}{m.runIds.map(id => <span key={id}>{changes.get(id)}</span>)}</div>
        </div>
        <div className={styles.summary}>
          <span>{r(m.state)}</span>
          {m.admission && <Badge status={m.admission === "APPROVED" ? "success" :
            m.admission === "PROVENANCE_BLOCKED" ? "warning" : "neutral"}>
            {r(`integration.stage.${m.admission}`)}</Badge>}
          {!m.runIds.length && <span>{t("unlinked")}</span>}
        </div>
      </div>)}
    </section>
    {!!items.length && <section aria-label={t("runs")}>
      {items.map(row => <IntegrationRow key={row.runId} row={row} marker={markers.get(row.runId)} noTrial={t("noTrial")} />)}
    </section>}
    <details className={styles.receipt}>
      <summary>{t("digest")} · {t("policy")} v{policy.version}</summary>
      <div>{t("digest")} <code>{report.digest}</code></div>
      <div>{t("policy")} <code>{policy.digest}</code></div>
      {members.map(m => m.basisDigest && <div key={m.id}>{m.id} · {t("basis")}
        {m.decisionVersion && ` · ${t("decision")} v${m.decisionVersion}`} <code>{m.basisDigest}</code></div>)}
    </details>
  </>;
}

function Comparison({ result, changes }: { result: NonNullable<ReleaseIntegration["reconciliation"]>; changes: Map<string, string> }) {
  const t = useTranslations("Requirements.releaseIntegration.compare");
  const j = useTranslations("Requirements.releaseIntegration.joint");
  const { status, reason, prior } = result;
  return <section className={styles.admission} data-reconciliation={status} aria-label={t("action")}>
    <div className={styles.summary} role="status">
      <Badge status={status === "BLOCKED" ? "warning" : status === "MATCHED" ? "success" : "info"}>{t(status)}</Badge>
      {reason && <span>{t(reason)}</span>}
    </div>
    {result.items.map(item => <div key={item.runId} className={styles.comparison}
      data-merge-comparison={item.status} data-comparison-run={item.runId}>
      <strong>{changes.get(item.runId)}</strong>
      <span>{t(`row.${item.status}`)}</span>
      {item.archiveDigest && <details className={styles.receipt}>
        <summary>{t("archive")}</summary><code>{item.archiveDigest}</code>
      </details>}
    </div>)}
    {prior && <details className={styles.receipt} data-prior-joint={prior.attempt}>
      <summary>{t("prior")} · {changes.get(prior.hostRunId)} · {j("attempt", { attempt: prior.attempt })}</summary>
      <div>{j("completed")} · <time dateTime={prior.completedAt}>{prior.completedAt?.slice(0, 19).replace("T", " ")} UTC</time></div>
      <div>{t("basis")} <code>{prior.digest}</code></div>
      <div>{j("workspace")} <code>{prior.archiveDigest}</code></div>
      <div>{j("receipt")} <code>{prior.receiptDigest}</code></div>
    </details>}
  </section>;
}

function JointPanel({ report, busy, confirm, salesClosed, ask, submit, changes }: OverviewProps & { changes: Map<string, string> }) {
  const t = useTranslations("Requirements.releaseIntegration.joint");
  const [host, select] = useState(report.joint?.hostRunId ?? "");
  const j = report.joint;
  const running = j?.status === "RUNNING" || j?.status === "QUEUED";
  return <section className={styles.admission} data-joint-check={j?.status ?? "NONE"} aria-label={t("title")}>
    <div className={styles.summary} role="status">
      <strong>{t("title")}</strong>
      {j && <>
        <Badge status={running ? "info" : j.status === "PASSED" ? "success" : "warning"}>{t(j.status)}</Badge>
        <span>{t("attempt", { attempt: j.attempt })} · {changes.get(j.hostRunId)}</span>
      </>}
    </div>
    {j && <details className={styles.receipt}>
      <summary>{j.test && j.vet ? `go test · ${t(j.test)} / go vet · ${t(j.vet)}` : t("details")}</summary>
      <div>{t("requested")} · <time dateTime={j.requestedAt}>{j.requestedAt.slice(0, 19).replace("T", " ")} UTC</time></div>
      {j.completedAt && <div>{t("completed")} · <time dateTime={j.completedAt}>{j.completedAt.slice(0, 19).replace("T", " ")} UTC</time></div>}
      {j.archiveDigest && <div>{t("workspace")} <code>{j.archiveDigest}</code></div>}
      {j.receiptDigest && <div>{t("receipt")} <code>{j.receiptDigest}</code></div>}
    </details>}
    {running && <span>{t("pending")}</span>}
    {!salesClosed && canTestRelease(report) && <>
      <div className={styles.jointHost}>
        <label htmlFor="joint-host">{t("host")}</label>
        <NativeSelect id="joint-host" name="joint-host" value={host} disabled={busy || confirm}
          onChange={(event) => select(event.currentTarget.value)}>
          <option value="" disabled>{t("select")}</option>
          {[...changes].map(([value, label]) => <option value={value} key={value}>{label}</option>)}
        </NativeSelect>
        {!confirm && <Button data-action="prepare-joint" variant="secondary" disabled={!host} onClick={() => ask(true)}>
          {j ? t("repeat") : t("start")}</Button>}
      </div>
      {confirm && <>
        <Alert status="warning">{t("confirm", { count: changes.size, host: changes.get(host)! })}</Alert>
        <div className={styles.row}>
          <Button variant="secondary" disabled={busy} data-action="cancel-joint" onClick={() => ask(false)}>{t("cancel")}</Button>
          <Button disabled={busy} data-action="start-joint" onClick={() => submit(host)}>{busy ? t("submitting") : t("submit")}</Button>
        </div>
      </>}
    </>}
  </section>;
}
