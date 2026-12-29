"use client";

import { useCallback, useState } from "react";
import { useTranslations } from "next-intl";
import { RefreshCw } from "lucide-react";
import { Badge, Button, Dialog, Spinner, Table } from "@ui/xiak";
import type { DeliveryRoutes } from "../repositories/delivery";
import type { Candidate, ReleaseFlow } from "../repositories/releaseFlow";
import { releaseImpact } from "../repositories/releaseImpact";
import { useProjectRead } from "./useProjectRead";
import styles from "./ReleaseComposer.module.css";

type Snapshot = Awaited<ReturnType<typeof releaseImpact>>;

export function ReleaseImpact({ flow, candidate, tenant, routes, credential, close, onDenied }: {
  flow: ReleaseFlow; candidate: Candidate; tenant: string; routes: DeliveryRoutes; credential: string;
  close(): void; onDenied(status: number): void;
}) {
  const t = useTranslations("ReleaseImpact");
  const [revision, setRevision] = useState(0);
  const read = useCallback((signal: AbortSignal) =>
    releaseImpact(routes, tenant, credential, flow, candidate.pipelineId, signal, onDenied),
  [routes, tenant, credential, flow, candidate.pipelineId, onDenied]);
  const result = useProjectRead(read, () => onDenied(401), undefined, 0, revision);
  return <div className={styles.impactDialog}><Dialog open title={t("title")} closeLabel={t("close")} onClose={close}>
    <div className={styles.preview} data-release-impact={candidate.pipelineId}
      data-impact-status={result?.error ?? (result ? "ready" : "loading")} aria-busy={!result}>
      <div className={styles.info}>
        <div>
          <strong>{candidate.applicationId} / {candidate.deploymentId}</strong>
          <p>{t("component")} · {candidate.component}</p>
        </div>
        <Button size="small" variant="ghost" data-action="refresh-impact" aria-disabled={!result}
          aria-label={t("refresh")} title={t("refresh")} onClick={() => result && setRevision(v => v + 1)}>
          {result ? <RefreshCw aria-hidden /> : <Spinner />}<span>{t("refresh")}</span>
        </Button>
      </div>
      {!result ? <p role="status">{t("loading")}</p> : result.error ? <p role="alert">{t(result.error)}</p> :
        <ImpactDetails snapshot={result.data} candidate={candidate} />}
    </div>
  </Dialog></div>;
}

function ImpactDetails({ snapshot, candidate }: { snapshot: Snapshot; candidate: Candidate }) {
  const { target, component, comparison, health } = snapshot;
  const t = useTranslations("ReleaseImpact");
  const deploymentPhase = useTranslations("DeploymentPhase");
  const receipt = candidate.phase === "DEPLOYED" || candidate.phase === "ROLLED_BACK" ? candidate.handoff : undefined;
  const baseline = receipt?.generation ?? candidate.generation;
  const resource = receipt?.observedResourceVersion ?? candidate.resourceVersion;
  const evidence = [
    ["revision", target.revisionId], ["observed", target.observedRevisionId], ["placement", target.placementPolicyId],
    ["candidate", candidate.manifestDigest], ["artifact", component?.artifactDigest],
    ["config", component?.configurationRevisionIds.join(", ")], ["digest", target.digest]
  ] as const;
  return <>
    <section className={styles.check} data-impact-comparison={comparison}>
      <div className={styles.line} role="status">
        <Badge status={comparison === "different" || comparison === "unverified" ? "warning" : "info"}>{t(comparison)}</Badge>
        <span>{deploymentPhase(target.phase)}</span>
        <Badge data-impact-health={health} status={health === "HEALTHY" ? "success" : health === "UNHEALTHY" ? "danger" : "neutral"}>
          {t(health)}
        </Badge>
      </div>
      <Table variant="comparison" className={styles.versions} aria-label={t("compare")}>
        <Table.Head labels={[t("metric"), t(receipt ? "receipt" : "baseline"), t("current")]} />
        <tbody>
          <tr><th scope="row">{t("generation")}</th><td>{baseline}</td><td>{target.generation}</td></tr>
          <tr><th scope="row">{t("resource")}</th><td>{resource}</td><td>{target.resourceVersion}</td></tr>
        </tbody>
      </Table>
      <p>{t("time")} · <time dateTime={target.observedAt}>{target.observedAt.slice(0, 19).replace("T", " ")} UTC</time></p>
    </section>
    <section className={styles.bounds} data-impact-scope="unknown">
      <h3>{t("direct")}</h3>
      <p>{component ? t("replicas", { name: component.name, count: component.replicas }) : t("absent")}</p>
      <p>{t("unknown")}</p>
    </section>
    <details className={styles.proof}>
      <summary>{t("evidence")}</summary>
      <dl>{evidence.map(([key, value]) => value && <div key={key}><dt>{t(key)}</dt><dd><code>{value}</code></dd></div>)}</dl>
    </details>
    <p>{t("note")}</p>
  </>;
}
