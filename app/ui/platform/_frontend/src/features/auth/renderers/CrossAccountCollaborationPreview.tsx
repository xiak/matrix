"use client";

import { useId } from "react";
import { useTranslations } from "next-intl";
import { Badge, Card } from "@ui/xiak";
import styles from "./AccountAccessRenderer.module.css";

type CollaborationStep = "invite" | "accept" | "trust" | "authorize" | "session" | "revoke";

/**
 * Read-only concept projection for IAM-EXT-06. It deliberately owns no
 * invitation, trust, session or revocation state until IAM publishes a fixed
 * cross-account contract.
 */
export function CrossAccountCollaborationPreview({ accountId }: { accountId: string }) {
  const t = useTranslations("IamWorkspace.crossAccountCollaboration");
  const titleId = useId();
  const steps: CollaborationStep[] = ["invite", "accept", "trust", "authorize", "session", "revoke"];

  return <section aria-labelledby={titleId} className={styles.identitySections}>
    <Card variant="plain">
      <Card.Header description={t("description")}>
        <h2 id={titleId} className={styles.stepTitle}>{t("title")}</h2>
      </Card.Header>
      <Card.Body stacked>
        <Card.Facts layout="summary" className={styles.identityFacts}>
          <div><dt>{t("resourceOwner")}</dt><dd><code>{accountId}</code></dd></div>
          <div><dt>{t("state")}</dt><dd><Badge status="warning">{t("notConnected")}</Badge></dd></div>
          <div><dt>{t("prerequisite")}</dt><dd>{t("twoAccounts")}</dd></div>
        </Card.Facts>
        <p className={styles.identityNote}>{t("boundary")}</p>
      </Card.Body>
    </Card>
    <section aria-labelledby={`${titleId}-modes`}>
      <Card variant="plain">
        <Card.Header description={t("modes.description")}>
          <h3 id={`${titleId}-modes`} className={styles.stepTitle}>{t("modes.title")}</h3>
        </Card.Header>
        <Card.Body stacked>
          <Card.Comparison>
            {(["role", "resource"] as const).map((mode) => <article key={mode} aria-labelledby={`${titleId}-${mode}`}>
              <header>
                <strong id={`${titleId}-${mode}`}>{t(`modes.${mode}.title`)}</strong>
                <Badge status="neutral">{t(`modes.${mode}.status`)}</Badge>
                <p>{t(`modes.${mode}.description`)}</p>
              </header>
              <dl>
                <div><dt>{t("modes.surface")}</dt><dd>{t(`modes.${mode}.surface`)}</dd></div>
                <div><dt>{t("modes.identity")}</dt><dd>{t(`modes.${mode}.identity`)}</dd></div>
                <div><dt>{t("modes.authorization")}</dt><dd>{t(`modes.${mode}.authorization`)}</dd></div>
              </dl>
            </article>)}
          </Card.Comparison>
          <p className={styles.identityNote}>{t("modes.resourceBoundary")}</p>
        </Card.Body>
      </Card>
    </section>
    <Card variant="plain">
      <Card.Header description={t("roleJourneyHint")}>
        <h3 className={styles.stepTitle}>{t("roleJourney")}</h3>
      </Card.Header>
      <Card.Body stacked>
        <ol className={styles.identitySteps}>
          {steps.map((step) => <li key={step}>
            <strong>{t(`steps.${step}.title`)}</strong>
            <p>{t(`steps.${step}.detail`)}</p>
          </li>)}
        </ol>
        <p className={styles.identityNote}>{t("revocationBoundary")}</p>
      </Card.Body>
    </Card>
  </section>;
}
