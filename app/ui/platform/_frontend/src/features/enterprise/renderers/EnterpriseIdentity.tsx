"use client";

import { useState } from "react";
import { Building2, Check, Copy, Plus } from "lucide-react";
import { useTranslations } from "next-intl";
import { Button, EmptyState, Progress } from "@ui/xiak";
import { ConsoleLink as Link } from "@/features/control-plane/routes/ConsoleNavigation";
import type { Enterprise } from "../domain/enterprise";
import styles from "./Enterprise.module.css";

export function TenantUsage({ value }: { value: Pick<Enterprise, "accountCount" | "accountLimit"> }) {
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
  return <Button asChild size="small"><Link href="/console/?view=enterprises&action=create" aria-label={t("open")} title={t("open")}><Plus aria-hidden="true" /><span>{t("open")}</span></Link></Button>;
}

export function NoEnterprises({ canCreate, small = false }: { canCreate: boolean; small?: boolean }) {
  const t = useTranslations("Enterprise");
  return <EmptyState title={t("empty")} compact={small} page={!small}
    description={small ? undefined : t(canCreate ? "emptyHint" : "readOnlyHint")}
    action={small && canCreate && <OpenCompany />}
    illustration={<svg aria-hidden="true" viewBox="0 0 180 120" fill="none">
      <circle cx="89" cy="65" r="51" fill="currentColor" opacity=".05" />
      <ellipse cx="89" cy="98" rx="73" ry="5" fill="currentColor" opacity=".09" />
      <path d="M26 96V67h16V54h31v42zm74-40 13-16h17v29h14v12h9v15h-53Z" fill="currentColor" opacity=".08" />
      <g stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round">
        <path d="M25 96h130M27 49h13m-10 4h6m92-22h9m-7 4h3M46 26v8m-4-4h8m96 17v7m-3.5-3.5h7" opacity=".42"/>
        <circle cx="20" cy="73" r="2" opacity=".4"/>
        <g fill="var(--xiak-color-bg-panel)" strokeOpacity=".4">
          <path d="m100 57 19-6 16 6v39h-35z"/>
          <path d="M60 96V36l32-11 17 8v63Z"/>
          <path d="M39 96V63l13-5 12 4v34Z"/>
        </g>
        <g fill="currentColor" stroke="none">
          <path d="M39 96V63l13-5v38Zm25 0V62l-4-1.5V36l32-11v71zm45-39 10-6v45h-10z" opacity=".12"/>
          <path d="m52 58 12 4v34H52Zm40-33 17 8v63H92Zm27 26 16 6v39h-16Z" opacity=".32"/>
          <path d="M69 96V83l14-1v14" opacity=".5"/>
        </g>
        <path d="M67 46v4m8-6v4m8-6v4M67 58v4m8-6v4m8-6v4M67 70v4m8-6v4m8-6v4M45 69v4m0 5v4m0 5v4" strokeWidth="3" opacity=".72"/>
        <path d="M98 41v5m5-2v5m-5 4v5m5-2v5m-5 4v5m5-2v5m21-4v4m6-1v4" strokeWidth="2" opacity=".45"/>
        {canCreate && <>
          <circle cx="124" cy="89" r="17" fill="var(--xiak-color-accent-primary)" stroke="var(--xiak-color-bg-panel)" strokeWidth="3.5" />
          <path d="M118 89h12m-6-6v12" stroke="var(--xiak-color-text-on-accent)" strokeWidth="2.7"/>
        </>}
      </g>
    </svg>} />;
}
