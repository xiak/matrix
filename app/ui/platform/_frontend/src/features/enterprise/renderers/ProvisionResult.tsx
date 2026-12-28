"use client";

import { useEffect, useRef } from "react";
import { useTranslations } from "next-intl";
import { Button, Card } from "@ui/xiak";
import { ConsoleLink as Link } from "@/features/control-plane/routes/ConsoleNavigation";
import type { EnterpriseDetail } from "../domain/enterprise";
import { Identifier } from "./EnterpriseIdentity";
import styles from "./Enterprise.module.css";

function SuccessIllustration() {
  return <svg viewBox="0 0 160 160" className={styles.successArt} aria-hidden="true" fill="none">
    <ellipse cx="80" cy="141" rx="62" ry="7" fill="var(--xiak-color-bg-panel-hover)" />
    <circle cx="79" cy="79" r="62" fill="var(--xiak-color-status-success-bg)" opacity=".72" />
    <g transform="rotate(-11 76 76)">
      <rect x="38" y="30" width="76" height="98" rx="9" fill="var(--xiak-color-bg-panel)" stroke="var(--xiak-color-border-subtle)" strokeWidth="1.5" />
      <rect x="50" y="45" width="27" height="8" rx="3" fill="var(--xiak-color-status-success)" opacity=".55" />
      <path d="M53 67h44M53 80h34M53 93h24" stroke="var(--xiak-color-border-subtle)" strokeWidth="5" strokeLinecap="round" />
    </g>
    <circle cx="106" cy="104" r="34" fill="var(--xiak-color-status-success)" stroke="var(--xiak-color-bg-panel)" strokeWidth="5" />
    <path d="m91 104 10 10 20-21" stroke="var(--xiak-color-bg-panel)" strokeLinecap="round" strokeLinejoin="round" strokeWidth="6" />
    <g fill="var(--xiak-color-status-success)">
      <path d="m126 22 2.5 8.5L137 33l-8.5 2.5L126 44l-2.5-8.5L115 33l8.5-2.5zM19 85l2 6 6 2-6 2-2 6-2-6-6-2 6-2z" />
      <circle cx="143" cy="66" r="3" /><circle cx="33" cy="120" r="2.5" /><circle cx="25" cy="35" r="2" />
    </g>
  </svg>;
}

// Show only the acknowledged tenant and sign-in names. The create command and
// its passwords have no place in this result or in navigation history.
export function ProvisionResult({ result, tenantId, administrator }: {
  result: EnterpriseDetail; tenantId: string; administrator?: string;
}) {
  const t = useTranslations("Enterprise");
  const title = useRef<HTMLHeadingElement>(null);
  useEffect(() => { title.current?.focus(); }, []);
  const tenant = result.accounts.find(item => item.id === tenantId)!;
  const enterprise = result.enterprise;
  return <Card variant="plain" className={styles.surface}>
    <div className={styles.result}>
      <SuccessIllustration />
      <div className={styles.resultContent}>
        <h2 ref={title} tabIndex={-1}>{t(administrator ? "companyCreated" : "tenantCreated")}</h2>
        <p>{t(administrator ? "companyReady" : "tenantReady", { company: enterprise.displayName, tenant: tenant.displayName })}</p>
        <dl className={styles.logins}>
          <div><dt>{t("rootLogin")}</dt><dd><Identifier label={t("rootLogin")} value={tenant.rootIdentity.loginName} /></dd></div>
          {administrator && <div><dt>{t("adminLogin")}</dt><dd><Identifier label={t("adminLogin")} value={administrator + "@" + tenant.id} /></dd></div>}
        </dl>
        <p className={styles.note}>{t(administrator ? "signIn" : "signInOwner")}</p>
        <div className={styles.actions}>
          <Button asChild><Link href={"/console/?view=enterprises&id=" + encodeURIComponent(enterprise.id)} replace>{t("viewCompany")}</Link></Button>
          <Button asChild variant="secondary"><Link href="/console/?view=enterprises" replace>{t("returnList")}</Link></Button>
        </div>
      </div>
    </div>
  </Card>;
}
