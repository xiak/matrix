import { useMemo, useState } from "react";
import { useTranslations } from "next-intl";
import { RefreshCw } from "lucide-react";
import { Alert, Badge, Button, DelayedSpinner, Dialog, Table } from "@ui/xiak";
import type { ReleaseIntegration, requirementsClient } from "../repositories/requirements";
import { IntegrationRow } from "./IntegrationReviewDialog";
import { useProjectRead } from "./useProjectRead";
import styles from "./ProjectRequirements.module.css";

type Member = ReleaseIntegration["members"][number];
type Props = {
  release: string; client: ReturnType<typeof requirementsClient>; openMember(member: Member): void;
  onExpired(): void; onDenied(): void; onClose(): void;
};

export function ReleaseIntegrationDialog({ release, client, openMember, onExpired, onDenied, onClose }: Props) {
  const t = useTranslations("Requirements.releaseIntegration");
  const r = useTranslations("Requirements");
  const [revision, refresh] = useState(0);
  const read = useMemo(() => (signal: AbortSignal) => client.releaseIntegration(release, signal), [client, release]);
  const result = useProjectRead(read, onExpired, ({ error }) => {
    if (error === "denied") onDenied();
  }, 0, revision);
  const report = result?.data;
  return <Dialog open size="wide" title={t("title")} closeLabel={t("close")} onClose={onClose}
    footer={<div className={styles.integrationTools}>
      <span>{t("boundary")}</span>
      <Button data-action="refresh-release-integration" variant="secondary" aria-disabled={!result}
        title={r("refresh")} aria-label={r("refresh")} onClick={() => { if (result) refresh(revision + 1); }}>
        {result ? <RefreshCw aria-hidden /> : <DelayedSpinner fallback={<RefreshCw aria-hidden />} />}
        <span className={styles.refreshLabel}>{r("refresh")}</span></Button>
    </div>}>
    <div className={styles.integration} aria-busy={!result} data-release-integration={report?.status ?? result?.error ?? "loading"}>
      <div className={styles.header}>
        <strong>{release}</strong>
        {report && <time dateTime={report.observedAt} title={report.observedAt}>
          {r("integration.asOf")} {report.observedAt.slice(0, 19).replace("T", " ")} UTC
        </time>}
      </div>
      {!result ? <div role="status" className={styles.summary}>{t("loading")}</div> :
        report ? <Overview report={report} openMember={openMember} /> :
          <Alert status="warning">{result.error === "changed" ? t("changed") : r(result.error!)}</Alert>}
    </div>
  </Dialog>;
}

function Overview({ report, openMember }: { report: ReleaseIntegration; openMember(member: Member): void }) {
  const t = useTranslations("Requirements.releaseIntegration");
  const r = useTranslations("Requirements");
  const { members, items, conflicts, status, policy } = report;
  const changes = new Map(items.map(row => [row.runId, `${row.pipelineId} · MR #${row.changeNumber}`]));
  if (status === "EMPTY") return <div role="status">{t("empty")}</div>;
  if (status === "LIMIT") return <Alert status="warning">{t("limit", { count: policy.limits.maxRequirements })}</Alert>;
  return <>
    <div role="status" className={styles.summary}>
      <Badge status={status === "READY" ? "success" : status === "MERGED" ? "info" : "warning"}>{t(status)}</Badge>
      <strong>{t("counts", { count: members.length, total: items.length })}</strong>
    </div>
    {!!conflicts.length && <Alert status="warning">
      <strong>{t("conflict")}</strong>
      {conflicts.map(({ firstRunId, secondRunId }) => <div key={firstRunId + secondRunId} data-branch-conflict>
        {changes.get(firstRunId)} + {changes.get(secondRunId)}
      </div>)}
    </Alert>}
    <section aria-label={t("members")}>
      {members.map(m => <div key={m.id} className={styles.member} data-integration-member={m.id}>
        <div>
          <Table.PrimaryAction data-action="open-member-version" onClick={() => openMember(m)}>
            {m.title} · v{m.version}</Table.PrimaryAction>
          <div className={styles.summary}>{m.id}{m.runIds.map(id => <span key={id}>{changes.get(id)}</span>)}</div>
        </div>
        <div className={styles.summary}>
          <span>{r(m.state)}</span>
          {m.admission && <Badge status={m.admission === "APPROVED" ? "success" : "neutral"}>
            {r(`integration.stage.${m.admission}`)}</Badge>}
          {!m.runIds.length && <span>{t("unlinked")}</span>}
        </div>
      </div>)}
    </section>
    {!!items.length && <section aria-label={t("runs")}>
      {items.map(row => <IntegrationRow key={row.runId} row={row} noTrial={t("noTrial")} />)}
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
