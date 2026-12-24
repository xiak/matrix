"use client";

import { useState } from "react";
import { Building2, Check, Copy, Plus } from "lucide-react";
import { useTranslations } from "next-intl";
import { Button, Progress } from "@ui/xiak";
import { ConsoleLink as Link } from "@/features/control-plane/routes/ConsoleNavigation";
import type { Enterprise } from "../domain/enterprise";
import styles from "./Enterprise.module.css";

export function TenantUsage({ value }: { value: Enterprise }) {
  const t = useTranslations("Enterprise");
  return <div className={styles.usage}>
    <Progress aria-label={t("used")} value={value.accountCount} max={value.accountLimit} />
    <span>{value.accountCount} <span>/ {value.accountLimit}</span></span>
  </div>;
}

export function Identifier({ value, label }: { value: string; label: string }) {
  const t = useTranslations("Enterprise");
  const [copy, setCopy] = useState<"copied" | "copyError">();
  const caption = copy ? t(copy) : t("copy", { label });
  return <span className={styles.identifier}>
    <span title={value}>{value}</span>
    <Button iconOnly variant="ghost" size="small" aria-label={caption} title={caption} onBlur={() => setCopy(undefined)}
      onClick={async () => {
        try { await navigator.clipboard.writeText(value); setCopy("copied"); }
        catch { setCopy("copyError"); }
      }}>{copy === "copied" ? <Check /> : <Copy />}</Button>
    {copy === "copyError" && <small role="status">{caption}</small>}
  </span>;
}

export function CompanyName({ name, id, tenant = false }: { name: string; id: string; tenant?: boolean }) {
  const t = useTranslations("Enterprise");
  return <div className={styles.company}>
    <div className={styles.brand}><Building2 aria-hidden="true" /></div>
    <div><h2>{name}</h2><Identifier value={id} label={t(tenant ? "tenantId" : "id")} /></div>
  </div>;
}

export function OpenCompany() {
  const t = useTranslations("Enterprise");
  return <Button asChild><Link href="/console/?view=enterprises&action=create"><Plus aria-hidden="true" />{t("open")}</Link></Button>;
}

export function NoEnterprises({ canCreate, small = false }: { canCreate: boolean; small?: boolean }) {
  const t = useTranslations("Enterprise");
  return <div className={styles.blank} data-small={small}>
    <svg aria-hidden="true" viewBox="0 0 144 94" fill="none" className={styles.city}>
      <ellipse cx="72" cy="83" rx="68" ry="6" fill="var(--xiak-color-bg-panel-hover)" />
      <circle cx="71" cy="45" r="42" fill="var(--xiak-color-accent-haze)" opacity=".58" />
      <g stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" opacity=".5">
        <path d="M12 82h120M108 21h8m-4-4v8M15 34h5m-2.5-2.5v5M32 11h3" />
        <circle cx="126" cy="49" r="2.5" />
      </g>
      <g stroke="currentColor" strokeWidth="1.8" strokeLinejoin="round" strokeLinecap="round">
        <path d="M25 82V47q0-3 3-3h25v38zM84 37h23q3 0 3 3v42H84z" fill="var(--xiak-color-bg-panel)" />
        <path d="M47 82V24q0-3 3-3h35q3 0 3 3v58z" fill="var(--xiak-color-accent-haze)" />
        <path d="M56 32h4m6 0h4m6 0h4M56 42h4m6 0h4m6 0h4M56 52h4m6 0h4m6 0h4M33 54h6m-6 9h6m-6 9h6M96 46h6m-6 9h6" strokeWidth="3" />
        <path d="M61 82V66h14v16" fill="var(--xiak-color-bg-panel)" />
      </g>
      <circle cx="108" cy="71" r="15" fill="var(--xiak-color-accent-primary)" stroke="var(--xiak-color-bg-panel)" strokeWidth="3"/>
      <path d="M102 71h12m-6-6v12" stroke="var(--xiak-color-text-on-accent)" strokeWidth="2.2" strokeLinecap="round" />
    </svg>
    <h3>{t("empty")}</h3>
    {!small && <p>{t(canCreate ? "emptyHint" : "readOnlyHint")}</p>}
    {canCreate && <OpenCompany />}
  </div>;
}
