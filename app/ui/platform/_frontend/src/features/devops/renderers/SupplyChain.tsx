"use client";

import { useCallback, useState } from "react";
import { useTranslations } from "next-intl";
import { Download, RefreshCw } from "lucide-react";
import { Badge, Button, Dialog, Spinner, Table } from "@ui/xiak";
import type { ChangeEvidence, DeliveryRoutes } from "../repositories/delivery";
import { deploymentImpact } from "../repositories/releaseImpact";
import { supplyChain, verifiedSBOM, type SupplyChain } from "../repositories/supplyChain";
import { useProjectRead } from "./useProjectRead";
import styles from "./SupplyChain.module.css";

type Context = { routes: DeliveryRoutes; credential: string; evidence: ChangeEvidence; onExpired(): void };
type Invalid = "changed" | "denied" | "missing";

export function SupplyChainDialog({ routes, credential, evidence, onExpired, close, invalidate }: Context & {
  close(): void; invalidate(reason?: Invalid): void;
}) {
  const t = useTranslations("SupplyChain");
  const [revision, setRevision] = useState(0);
  const [rejected, setRejected] = useState<Invalid>();
  const read = useCallback((signal: AbortSignal) => supplyChain(routes, credential, evidence, signal),
    [routes, credential, evidence]);
  const result = useProjectRead(read, onExpired, ({ error }) => {
    if (error !== "unavailable") invalidate(error);
  }, 0, revision);
  const failure = rejected ?? result?.error;
  const publication = failure ? undefined : result?.data;
  return <div className={styles.dialog}><Dialog open title={t("title")} closeLabel={t("close")} onClose={close}>
    <div className={styles.panel} data-supply-chain={failure ?? (publication ? "ready" : "loading")}
      data-inventory-status={publication?.inventoryStatus} aria-busy={!result}>
      <div className={styles.line}>
        <div>
          <strong>MR #{evidence.flow.changeNumber}</strong> · {evidence.pipelineId}
          {publication && <p><span className={styles.recorded}>{t("recorded")} · </span><time dateTime={publication.recordedAt} title={t("recorded")}>
            {publication.recordedAt.slice(0, 19).replace("T", " ")} UTC</time></p>}
        </div>
        <Button variant="ghost" iconOnly aria-disabled={!result} data-action="refresh-supply-chain"
          title={t("refresh")} aria-label={t("refresh")} onClick={() => {
            if (result) { setRejected(undefined); setRevision(v => v + 1); }
          }}>{result ? <RefreshCw aria-hidden /> : <Spinner />}</Button>
      </div>
      {failure ? <p role="alert">{t(failure)}</p> : !publication ? <p role="status">{t("loading")}</p> : <>
        <section>
          <dl className={styles.checks}>
            <div><dt>{t("mr")}</dt><dd><Badge status="success">{t("passed")}</Badge></dd></div>
            <div><dt>{t("mainline")}</dt><dd><Badge status="info">{t("signed")}</Badge></dd></div>
            <div><dt>{t("vulnerabilities")}</dt><dd>{t("notConnected")}</dd></div>
            <div><dt>{t("licenses")}</dt><dd>{t("notConnected")}</dd></div>
          </dl>
          <p>{t("scope")}</p>
        </section>
        <section>
          <div className={styles.line}>
            <h3>{t("inventory")}</h3>
            {publication.inventoryStatus === "VERIFIED" && <DownloadButton routes={routes} credential={credential}
              evidence={evidence} publication={publication} onExpired={onExpired}
              reject={reason => { setRejected(reason); invalidate(reason); }} />}
          </div>
          {publication.inventoryStatus === "MISSING" ? <p>{t("noInventory")}</p> :
            <Modules inventory={publication.inventory} />}
        </section>
        {evidence.target && <Target routes={routes} credential={credential} evidence={evidence}
          target={evidence.target} onExpired={onExpired} manifest={publication.manifestDigest} />}
        <Trace publication={publication} />
      </>}
    </div>
  </Dialog></div>;
}

function Modules({ inventory }: { inventory: NonNullable<SupplyChain["inventory"]> }) {
  const t = useTranslations("SupplyChain");
  return <>
    <p>{t("mainModule")} · {inventory.goVersion}<br /><code>{inventory.module}</code></p>
    {inventory.modules.length === 0 ? <p>{t("noExternal")}</p> :
      <details className={styles.modules}>
        <summary>{t("external", { count: inventory.modules.length })}</summary>
        <Table className={styles.table} aria-label={t("inventory")}>
          <Table.Head labels={[t("module"), t("version")]} />
          <tbody>{inventory.modules.map((m, i) =>
            <tr key={i}>
              <td><code>{m.path}</code>
                {m.local && <p>{t("local")}</p>}
                {m.replacement && <p>{t("replacement")} · <code>{m.replacement.path}</code></p>}
              </td>
              <td><code>{m.version}</code>
                {m.replacement && <p>{t("replacement")} · <code>{m.replacement.version}</code></p>}
              </td>
            </tr>)}</tbody>
        </Table>
      </details>}
  </>;
}

function Trace({ publication: s }: { publication: SupplyChain }) {
  const t = useTranslations("SupplyChain");
  const fields = [
    ["artifact", s.artifactId], ["manifest", s.manifestDigest], ["merge", s.mergeCommit], ["source", s.sourceDigest],
    ["input", s.inputDigest], ["revision", s.revisionDigest], ["toolchain", s.toolchain], ["signer", s.signerDigest],
    ["binary", s.inventory?.binaryDigest], ["sbom", s.sbomDigest]
  ] as const;
  return <details className={styles.trace}>
    <summary>{t("trace")}</summary>
    <dl>{fields.map(([key, value]) => value && <div key={key}><dt>{t(key)}</dt><dd><code>{value}</code></dd></div>)}</dl>
  </details>;
}

type DownloadProps = Context & { publication: SupplyChain; reject(error: Invalid): void };
function DownloadButton(props: DownloadProps) {
  const t = useTranslations("SupplyChain");
  const [state, setState] = useState<"idle" | "busy" | "error" | "saved">("idle");
  return <div className={styles.download}>
    <Button variant="secondary" size="small" data-action="download-sbom" aria-disabled={state === "busy"}
      onClick={() => { if (state !== "busy") setState("busy"); }}>
      {state === "busy" ? <Spinner /> : <Download aria-hidden />}{t("download")}
    </Button>
    {state === "busy" && <SBOMRequest {...props} done={setState} />}
    {state === "error" && <p role="alert">{t("downloadFailed")}</p>}
    {state === "saved" && <p role="status">{t("saved")}</p>}
  </div>;
}

function SBOMRequest({ routes, credential, evidence, publication, onExpired, reject, done }: DownloadProps & {
  done(state: "saved" | "error"): void;
}) {
  const request = useCallback((signal: AbortSignal) => verifiedSBOM(routes, credential, evidence, publication, signal),
    [routes, credential, evidence, publication]);
  useProjectRead(request, onExpired, ({ data, error }) => {
    if (error) {
      if (error === "unavailable") done("error");
      else reject(error);
      return;
    }
    const url = URL.createObjectURL(data);
    try {
      const link = document.createElement("a");
      link.href = url;
      link.download = publication.artifactId + ".cdx.json";
      link.click();
      done("saved");
    } finally { setTimeout(() => URL.revokeObjectURL(url), 1000); }
  });
  return null;
}

type TargetProps = Context & { target: NonNullable<ChangeEvidence["target"]>; manifest: string };
function Target(props: TargetProps) {
  const t = useTranslations("SupplyChain");
  const [revision, setRevision] = useState(0);
  return <section>
    <div className={styles.line}><h3>{t("target")}</h3>
      <Button variant="ghost" size="small" data-action="check-deployment"
        onClick={() => setRevision(n => n + 1)}>{t(revision ? "recheck" : "compare")}</Button>
    </div>
    <p>{props.target.applicationId} / {props.target.deploymentId} · {props.target.component}</p>
    {revision > 0 && <Observation {...props} revision={revision} />}
  </section>;
}

function Observation({ routes, credential, target, evidence, manifest, onExpired, revision }: TargetProps & { revision: number }) {
  const t = useTranslations("SupplyChain");
  const impact = useTranslations("ReleaseImpact");
  const phase = useTranslations("DeploymentPhase");
  const read = useCallback((signal: AbortSignal) =>
    deploymentImpact(routes, evidence.scope.tenantId, credential, target, signal), [routes, evidence, credential, target]);
  const result = useProjectRead(read, onExpired, undefined, 0, revision);
  if (!result) return <p role="status" data-supply-deployment="loading">{t("readingTarget")}</p>;
  if (result.error) return <p role="alert" data-supply-deployment={result.error === "denied" ? "denied" : "unavailable"}>
    {result.error === "changed" ? t("retryTarget") : impact(result.error)}
  </p>;
  const { target: snapshot, component, observed, health } = result.data;
  const state = !component || !observed || health === "UNKNOWN" || !["READY", "DEGRADED"].includes(snapshot.phase) ? "unknown" :
    component.artifactDigest === manifest ? "matched" : "different";
  return <div className={styles.observation} data-supply-deployment={state} role="status">
    <div className={styles.line}>
      <strong>{t(state)}</strong>
      <span>{phase(snapshot.phase)} · {impact(health)}</span>
    </div>
    <p>{t("single")} · <time dateTime={snapshot.observedAt}>{snapshot.observedAt.slice(0, 19).replace("T", " ")} UTC</time></p>
    {component && <div>{t("desired")} <Table.Identifier value={component.artifactDigest} /></div>}
  </div>;
}
