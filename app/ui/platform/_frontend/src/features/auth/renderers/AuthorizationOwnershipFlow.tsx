"use client";

import { useId, type ComponentProps, type ReactNode } from "react";
import { useTranslations } from "next-intl";
import { Badge } from "@ui/xiak";
import styles from "./AuthorizationOwnershipFlow.module.css";

export type AuthorizationOwnershipStep = {
  id: string;
  badge: string;
  title: string;
  hint: string;
  status?: ComponentProps<typeof Badge>["status"];
};

/**
 * Shared ownership boundary for product declarations, IAM publication and
 * tenant consumption. It deliberately renders no command on its own.
 */
export function AuthorizationOwnershipFlow({ title, hint, steps, heading: Heading = "h3", summary, children }: {
  title: string;
  hint: string;
  steps: AuthorizationOwnershipStep[];
  heading?: "h3" | "h4";
  summary?: ReactNode;
  children?: ReactNode;
}) {
  const titleId = useId();

  return <section aria-labelledby={titleId} className={styles.root}>
    <div className={styles.heading}>
      <div className={styles.title}>
        <Heading id={titleId}>{title}</Heading>
        {summary}
      </div>
      <p>{hint}</p>
    </div>
    <ol className={styles.stages} data-columns={steps.length >= 4 ? 4 : 3}>
      {steps.map((step, index) => <li key={step.id}>
        <span className={styles.index} aria-hidden="true">{String(index + 1).padStart(2, "0")}</span>
        <div className={styles.copy}>
          <strong>{step.title}</strong>
          <small>{step.hint}</small>
        </div>
        <Badge status={step.status ?? "neutral"}>{step.badge}</Badge>
      </li>)}
    </ol>
    {children}
  </section>;
}

export function ServiceAuthorizationResponsibility() {
  const t = useTranslations("ServiceAuthorizationPreview.directory.responsibility");
  const owners = ["product", "iam", "tenant"] as const;
  return <AuthorizationOwnershipFlow
    title={t("title")}
    hint={t("hint")}
    steps={owners.map((owner) => ({
      id: owner,
      badge: t(`${owner}.state`),
      title: t(`${owner}.title`),
      hint: t(`${owner}.hint`)
    }))}
  />;
}
