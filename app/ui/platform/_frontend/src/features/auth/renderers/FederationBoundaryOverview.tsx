"use client";

import { useId } from "react";
import { useTranslations } from "next-intl";
import { Badge, Card } from "@ui/xiak";
import styles from "./AccountAccessRenderer.module.css";

export type FederationBoundaryFocus = "user" | "role";

const modes = ["provider", "user", "role"] as const;

export function FederationBoundaryOverview({ current }: { current: FederationBoundaryFocus }) {
  const t = useTranslations("IamWorkspace.federationBoundary");
  const titleId = useId();

  return <section aria-labelledby={titleId}>
    <Card variant="plain">
      <Card.Header description={t("hint")}><h2 className={styles.stepTitle} id={titleId}>{t("title")}</h2></Card.Header>
      <Card.Comparison>
        {modes.map((mode) => {
          const headingId = `${titleId}-${mode}`;
          const selected = current === mode;
          return <article aria-current={selected ? "step" : undefined} aria-labelledby={headingId} key={mode}>
            <header>
              <strong id={headingId}>{t(`modes.${mode}.title`)}</strong>
              {selected && <Badge status="info">{t("current")}</Badge>}
              <p>{t(`modes.${mode}.description`)}</p>
            </header>
            <dl>
              <div><dt>{t("input")}</dt><dd>{t(`modes.${mode}.input`)}</dd></div>
              <div><dt>{t("result")}</dt><dd>{t(`modes.${mode}.result`)}</dd></div>
              <div><dt>{t("authorization")}</dt><dd>{t(`modes.${mode}.authorization`)}</dd></div>
            </dl>
          </article>;
        })}
      </Card.Comparison>
    </Card>
  </section>;
}
