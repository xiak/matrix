"use client";

import { useTranslations } from "next-intl";
import { Badge } from "@ui/xiak";
import type { Graph } from "../domain/releaseGraph";
import type { ReleaseFlow } from "../repositories/releaseFlow";
import styles from "./ReleaseComposer.module.css";

// The rule is visible before START. Only the frozen batch can supply a verdict.
export function InventoryRule({ graph }: { graph: Graph }) {
  const t = useTranslations("ReleaseFlow");
  const policy = graph.nodes.find(n => n.kind === "INVENTORY_CHECK")?.inventoryPolicy;
  return policy && <div className={styles.pinnedTask} data-inventory-policy={policy}>
    <strong>{t("INVENTORY_CHECK")} · {t(`inventory.${policy}`)}</strong>
    <span>{t("hint.INVENTORY_CHECK")}</span>
  </div>;
}

export function InventoryEvidence({ flow }: { flow: ReleaseFlow }) {
  const t = useTranslations("ReleaseFlow");
  const check = flow.inventoryCheck;
  if (!check) return null;
  return <section className={styles.pinnedTask} data-inventory-check={check.nodeId}
    data-inventory-policy={check.policy} data-inventory-status={check.status}>
    <div className={styles.line}>
      <strong>{t("INVENTORY_CHECK")} · {t(`inventory.${check.policy}`)}</strong>
      <Badge status={check.status === "BLOCKED" ? "warning" : "success"}>{t(`tasks.${check.status}`)}</Badge>
    </div>
    <span>{t("inventory.scope")}</span>
    <ul className={styles.inventory}>
      {check.items.map((item, index) => <li key={item.pipelineId} data-inventory-pipeline={item.pipelineId}
        data-inventory-reason={item.reason} data-inventory-status={item.status}>
        <div className={styles.line}>
          <strong><bdi>{flow.candidates[index]!.repository}</bdi></strong>
          <bdi>{item.pipelineId}</bdi>
          <Badge status={item.status === "BLOCKED" ? "warning" : "success"}>{t(`inventory.${item.reason}`)}</Badge>
          {item.localReplacements !== undefined && <span>{t("inventory.count", { count: item.localReplacements })}</span>}
        </div>
        <details className={styles.proof}>
          <summary>{t("inventory.receipt")}</summary>
          <dl>
            <div><dt>{t("runId")}</dt><dd><code>{item.runId}</code></dd></div>
            <div><dt>{t("manifestDigest")}</dt><dd><code>{item.manifestDigest}</code></dd></div>
            <div><dt>{t("inventory.signature")}</dt><dd><code data-inventory-signature="">{item.signatureDigest}</code></dd></div>
          </dl>
        </details>
      </li>)}
    </ul>
  </section>;
}
