"use client";

import { useId } from "react";
import { useTranslations } from "next-intl";
import { Alert, Badge, Card } from "@ui/xiak";
import styles from "./AccountAccessRenderer.module.css";

type GovernanceStage = "directory" | "attach" | "inherit" | "authorize" | "move" | "exceptions";

/**
 * Read-only IAM-EXT-08 concept projection. It models no organization node,
 * membership or guardrail resource until a fixed IAM contract exists.
 */
export function OrganizationGovernancePreview() {
  const t = useTranslations("AccountAccess.organizationGovernance");
  const titleId = useId();
  const stages: GovernanceStage[] = ["directory", "attach", "inherit", "authorize", "move", "exceptions"];

  return <section aria-labelledby={titleId} className={styles.identitySections}>
    <Card variant="plain">
      <Card.Header description={t("description")}>
        <h2 id={titleId} className={styles.stepTitle}>{t("title")}</h2>
      </Card.Header>
      <Card.Body stacked>
        <Card.Facts layout="summary" className={styles.identityFacts}>
          <div><dt>{t("directoryState")}</dt><dd><Badge status="warning">{t("notConnected")}</Badge></dd></div>
          <div><dt>{t("guardrailState")}</dt><dd>{t("noAuthoritativeSource")}</dd></div>
          <div><dt>{t("evaluationState")}</dt><dd>{t("notEvaluated")}</dd></div>
        </Card.Facts>
        <p className={styles.identityNote}>{t("boundary")}</p>
        <Alert status="warning">{t("upperBound")}</Alert>
      </Card.Body>
    </Card>
    <Card variant="plain">
      <Card.Header><h3 className={styles.stepTitle}>{t("mustDefine")}</h3></Card.Header>
      <ol className={styles.identitySteps}>
        {stages.map((stage) => <li key={stage}>
          <strong>{t(`stages.${stage}.title`)}</strong>
          <p>{t(`stages.${stage}.detail`)}</p>
        </li>)}
      </ol>
    </Card>
  </section>;
}
