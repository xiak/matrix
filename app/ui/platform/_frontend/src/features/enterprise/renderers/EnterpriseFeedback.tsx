import { useTranslations } from "next-intl";
import { Alert, Button, EmptyState, PageSkeleton } from "@ui/xiak";
import type { useEnterpriseCommand } from "../application/useEnterpriseCommand";

export function ReadState({ query }: { query: { loading: boolean; error?: "denied" | "unavailable"; retry(): void } }) {
  const t = useTranslations("Enterprise");
  return query.loading ? <PageSkeleton label={t("loading")} layout="access" /> :
    <EmptyState title={t(query.error === "denied" ? "denied" : "unavailable")}
      action={<Button variant="secondary" onClick={query.retry}>{t("reload")}</Button>} />;
}

export function CommandFeedback({ command, refresh }: { command: ReturnType<typeof useEnterpriseCommand>; refresh(): void }) {
  const t = useTranslations("Enterprise");
  if (!command.failure) return null;
  const { reason, requestId } = command.failure;
  return <Alert status={reason === "uncertain" ? "warning" : "danger"}>
    {t(reason)} {reason === "uncertain" && <code>{requestId}</code>}{" "}
    {command.blocked && <Button size="small" variant="secondary" onClick={refresh}>{t("checkState")}</Button>}
  </Alert>;
}
