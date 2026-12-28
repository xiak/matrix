import { useMemo, useState } from "react";
import { useTranslations } from "next-intl";
import { ChevronRight, GitMerge, GitPullRequest, RefreshCw } from "lucide-react";
import { Alert, Badge, Button, DelayedSpinner, Dialog, Skeleton } from "@ui/xiak";
import type { IntegrationReview, Requirement, requirementsClient } from "../repositories/requirements";
import { useProjectRead } from "./useProjectRead";
import styles from "./ProjectRequirements.module.css";

type Props = {
  item: Requirement; client: ReturnType<typeof requirementsClient>;
  onExpired(): void; onDenied(): void; onClose(stale: boolean): void; onReload(): void;
};

export function IntegrationReviewDialog({ item, client, onExpired, onDenied, onClose, onReload }: Props) {
  const t = useTranslations("Requirements.integration");
  const labels = useTranslations("Requirements");
  const [revision, refresh] = useState(0);
  const read = useMemo(() => (signal: AbortSignal) => client.integration(item, signal), [client, item]);
  const result = useProjectRead(read, onExpired, ({ error }) => {
    if (error === "denied") onDenied();
  }, 0, revision);
  const stale = result?.error === "changed";
  const report = result?.data;
  const merged = report?.items.filter((row) => row.status === "MERGED").length ?? 0;
  return <Dialog open size="wide" title={t("title")} closeLabel={t("close")} onClose={() => onClose(stale)}
    footer={<div className={styles.integrationTools}>
      {!stale && <span>{t("readOnly")}</span>}
      {stale ? <Button data-action="reload-requirement" onClick={onReload}>{t("reload")}</Button> :
        <Button data-action="refresh-integration" variant="secondary" aria-disabled={!result}
          title={labels("refresh")} aria-label={labels("refresh")} onClick={() => { if (result) refresh(revision + 1); }}>
          {result ? <RefreshCw aria-hidden /> : <DelayedSpinner fallback={<RefreshCw aria-hidden />} />}
          <span className={styles.refreshLabel}>{labels("refresh")}</span></Button>}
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
            {t(`overall.${report.status}`)}
          </Badge>
          <strong>{t("count", { count: merged, total: report.items.length })}</strong>
          {report.status === "PARTIAL" && <span>{t("remaining", { count: report.items.length - merged })}</span>}
          {report.status === "BLOCKED" && item.state !== "REVIEWED" &&
            <span>{t("reviewNeeded", { state: labels(item.state) })}</span>}
        </div>
        <div>{report.items.map((row) => <IntegrationRow key={row.pipelineId} row={row} />)}</div>
      </> : <Alert status="warning">{stale ? t("changed") : labels(result.error!)}</Alert>}
    </div>
  </Dialog>;
}

function IntegrationRow({ row }: { row: IntegrationReview["items"][number] }) {
  const t = useTranslations("Requirements.integration");
  const pipeline = useTranslations("PipelineConsole");
  const labels = useTranslations("ProjectChanges");
  const merged = row.status === "MERGED";
  const Icon = merged ? GitMerge : GitPullRequest;
  return <details className={styles.integrationRow} data-integration-pipeline={row.pipelineId} data-integration-run={row.runId}
    data-integration-item={row.status} data-integration-mergeable={row.mergeable}>
    <summary>
      <span className={styles.changeName}><Icon aria-hidden /><strong title={row.pipelineId}>{row.pipelineId}</strong></span>
      <span className={styles.mr}>MR #{row.changeNumber}</span>
      <span className={styles.finding}>
        <Badge status={merged ? "success" : row.status === "CHECKED" ? "info" : "warning"}>{t(`item.${row.status}`)}</Badge>
        {row.status === "CHECK_INCOMPLETE" && <span>{pipeline(row.checkState)}</span>}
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
