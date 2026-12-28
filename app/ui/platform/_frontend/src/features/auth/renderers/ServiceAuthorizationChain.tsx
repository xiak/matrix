"use client";

import { useTranslations } from "next-intl";
import { AuthorizationOwnershipFlow } from "./AuthorizationOwnershipFlow";

type BoundaryState = {
  label: string;
  tone?: "neutral" | "success" | "warning" | "danger";
};

/**
 * Shared information boundary for public-cloud service authorization.
 * A template, an account relation, an exact workload binding, and runtime use
 * are separate facts; callers supply observed labels only and this component
 * never derives a later state from an earlier one.
 */
export function ServiceAuthorizationChain({ template, account, binding, runtime }: {
  template: BoundaryState;
  account: BoundaryState;
  binding: BoundaryState;
  runtime: BoundaryState;
}) {
  const t = useTranslations("ServiceAuthorizationChain");
  const stages = [
    { id: "template", state: template },
    { id: "account", state: account },
    { id: "binding", state: binding },
    { id: "runtime", state: runtime }
  ] as const;

  return <AuthorizationOwnershipFlow title={t("title")} hint={t("hint")}
    steps={stages.map(({ id, state }) => ({
      id, title: t(`${id}.title`), hint: t(`${id}.hint`), badge: state.label, status: state.tone ?? "neutral"
    }))} />;
}
