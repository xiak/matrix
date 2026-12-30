import { useTranslations } from "next-intl";
import { FormField } from "@ui/xiak";
import { planTime } from "../domain/requirement";
import { validExpiry } from "../repositories/hostingObserver";

export function UTC({ at }: { at: string }) {
  return <time dateTime={at} title={at}>{at.slice(0, 10)} <span>{at.slice(11, 19)} UTC</span></time>;
}

export function proposedExpiry(retry?: string) {
  const now = Date.now();
  return retry && validExpiry(retry, now) ? retry.slice(0, 19) : new Date(now + 3600000).toISOString().slice(0, 19);
}

export const expiryUTC = (until: string) => planTime(until.replace(/\.0+$/, "")) ?? "";

export function HostingExpiry({ name, until, onChange, invalid, disabled }: {
  name: string; until: string; onChange: (value: string) => void; invalid: boolean; disabled: boolean;
}) {
  const t = useTranslations("PipelineConsole.hostingObserver");
  return <FormField.DateTime label={t("until")} hint={t("expiryHint")} error={invalid && t("expiryError")}
    name={name} required value={until} disabled={disabled} onChange={event => onChange(event.target.value)} />;
}
