"use client";

import { type FormEvent, type ReactNode, useId, useState } from "react";
import { useTranslations } from "next-intl";
import { Alert, Badge, Button, Card, Typography } from "@ui/xiak";
import { useAccountAccess } from "../application/AccountAccessProvider";
import type { CapabilityRestriction } from "../domain/accounts";
import type { AccountTenantScene } from "../scenes/accountAccessScene";
import { checkNewPassword } from "../domain/passwordEntry";
import { usePasswordRequirements } from "../application/usePasswordRequirements";
import { NewPasswordField } from "./NewPasswordField";
import { WorkspaceDetail } from "./AccessWorkspaceUi";
import { AccountIdentifier } from "./AccountOverview";
import styles from "./AccountAccessRenderer.module.css";

export function TenantIdentityFacts({ account, affiliation }: { account: AccountTenantScene; affiliation?: ReactNode }) {
  const t = useTranslations("AccountAccess");
  return <Card.Facts className={styles.tenantFacts} layout="summary" aria-label={t("tenantIdentity")}>
    <div><dt>{t("accountId")}</dt><dd><AccountIdentifier label={t("accountId")} value={account.id} /></dd></div>
    <div><dt>{t("primaryLogin")}</dt><dd>{account.rootLoginName}</dd></div>
    <div><dt>{t("status")}</dt><dd><Badge status={account.enabled ? "success" : "neutral"}>{t(account.enabled ? "tenantActive" : "tenantDisabled")}</Badge></dd></div>
    <div><dt>{t("alias")}</dt><dd>{account.loginAlias ?? t("aliasUnset")}</dd></div>
    <div><dt>{t("rootIdentityId")}</dt><dd><AccountIdentifier label={t("rootIdentityId")} value={account.rootPrincipalId} /></dd></div>
    {/* The enterprise lookup follows the verified tenant read. Keep existing facts in place. */}
    {affiliation}
  </Card.Facts>;
}

export function TenantLifecycleSection({ children }: { children: ReactNode }) {
  const t = useTranslations("AccountAccess");
  return <section className={styles.identitySection}>
    <Typography.Title as="h2" level={3}>{t("tenantLifecycle")}</Typography.Title>
    <p className={styles.note}>{t("tenantLifecycleHint")}</p>
    {children}
  </section>;
}

export function AccountTenantWorkspace({ account, onBack }: { account: AccountTenantScene; onBack(): void }) {
  const t = useTranslations("AccountAccess");
  const access = useAccountAccess();
  const passwordId = useId();
  const [confirmation, setConfirmation] = useState<"status" | "recovery" | null>(null);
  const policy = usePasswordRequirements(confirmation === "recovery" ? "root-recovery" : null, account.id);
  const [password, setPassword] = useState("");
  const disabled = access.busy || access.loading;
  const restriction = (reason: CapabilityRestriction | null) => t(`restrictions.${reason ?? "AUTHORITY_REQUIRED"}`);

  function cancel() {
    setConfirmation(null);
    setPassword("");
  }

  async function recover(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (disabled || !checkNewPassword(password, policy.rules).valid) return;
    const initialPassword = password;
    setPassword("");
    if (await access.execute({
      kind: "recover-root-credentials",
      accountId: account.id,
      initialPassword,
      resourceVersion: account.resourceVersion
    })) cancel();
  }

  return <WorkspaceDetail title={account.name} onBack={onBack}>
    <TenantIdentityFacts account={account} />
    <TenantLifecycleSection>
      <div className={styles.actions}>
        <Button disabled={disabled || !account.canSetStatus} title={!account.canSetStatus ? restriction(account.statusRestrictionReason) : undefined}
          onClick={() => { setConfirmation("status"); setPassword(""); }} variant="secondary">
          {t(account.enabled ? "disableTenant" : "enableTenant")}
        </Button>
        <Button disabled={disabled || !account.canRecoverRoot} title={!account.canRecoverRoot ? restriction(account.recoveryRestrictionReason) : undefined}
          onClick={() => { setConfirmation("recovery"); setPassword(""); }} variant="secondary">
          {t("recoverRoot")}
        </Button>
      </div>
      {!account.canSetStatus ? <p className={styles.note}>{t("tenantStatusRestriction")}: {restriction(account.statusRestrictionReason)}</p> : null}
      {!account.canRecoverRoot ? <p className={styles.note}>{t("tenantRecoveryRestriction")}: {restriction(account.recoveryRestrictionReason)}</p> : null}
    </TenantLifecycleSection>

    {confirmation === "status" ? <Alert status={account.enabled ? "warning" : "info"}>
      <div className={styles.confirmation}>
        <p>{t(account.enabled ? "disableTenantHint" : "enableTenantHint")}</p>
        <div className={styles.actions}>
          <Button disabled={disabled || !account.canSetStatus} onClick={async () => {
            if (await access.execute({ kind: "set-account-status", accountId: account.id, status: account.enabled ? "DISABLED" : "ACTIVE", resourceVersion: account.resourceVersion })) cancel();
          }} variant={account.enabled ? "danger" : "primary"}>{t(account.enabled ? "confirmDisableTenant" : "confirmEnableTenant")}</Button>
          <Button disabled={disabled} onClick={cancel} variant="ghost">{t("cancel")}</Button>
        </div>
      </div>
    </Alert> : null}

    {confirmation === "recovery" ? <form aria-label={t("recoverRoot")} className={styles.form} onSubmit={recover}>
      <p className={styles.note}>{t("recoverRootHint")}</p>
      <NewPasswordField id={passwordId} label={t("initialPassword")} policy={policy}
        disabled={disabled} value={password} onChange={setPassword} />
      <div className={styles.actions}>
        <Button disabled={disabled || !checkNewPassword(password, policy.rules).valid} type="submit" variant="danger">{t("confirmRecoverRoot")}</Button>
        <Button disabled={disabled} onClick={cancel} variant="ghost">{t("cancel")}</Button>
      </div>
    </form> : null}
  </WorkspaceDetail>;
}
