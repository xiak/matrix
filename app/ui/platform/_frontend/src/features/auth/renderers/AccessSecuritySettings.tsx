"use client";
import { useTranslations } from "next-intl";
import { Alert, Badge } from "@ui/xiak";
import type { AccessWorkspace } from "../domain/accessWorkspace";
import type { AccountSettingsSection } from "../domain/accounts";
import { MfaSecurityPreview } from "./MfaPreviewExperience";
import { AccountSecuritySettingsPreview } from "./AccountSecuritySettingsPreview";
import { PasswordRulesPreview } from "./PasswordRulesPreview";
import { SessionIdleSettingsPreview } from "./SessionIdleSettingsPreview";
import { PasskeyConceptPreview } from "./PasskeyConceptPreview";
import { AccountAccessKeyNetworkPreview } from "./AccessKeyNetworkPreview";
import securityStyles from "./MfaPreviewExperience.module.css";

export function AccessSecuritySettings({ onOpenPersonalSecurity, section, workspace }: { onOpenPersonalSecurity(): void; section: Exclude<AccountSettingsSection, "sign-in">; workspace: AccessWorkspace }) {
  const t = useTranslations("AccountAccess");
  const mfa = useTranslations("MfaPreview");
  const personal = section === "personal-security";
  const title = t(personal ? "settingsPersonalSecurity" : "settingsAccountSecurity");
  const hint = t(personal ? "settingsPersonalSecurityHint" : "settingsAccountSecurityHint");

  return <section aria-labelledby="security-settings-workspace-title" className={securityStyles.securityRoot} id={`preview-${section}`} tabIndex={-1}>
    <div className={securityStyles.sectionHeading}>
      <div>
        <h2 id="security-settings-workspace-title">{title}</h2>
        <span>{hint}</span>
      </div>
      <Badge status="warning">MOCK</Badge>
    </div>
    <Alert>{mfa("mockBoundary")}</Alert>
    <div className={securityStyles.securityTabContent}>
      {personal ? <><MfaSecurityPreview workspace={workspace} /><PasskeyConceptPreview /></>
        : <><AccountSecuritySettingsPreview onOpenPersonalSecurity={onOpenPersonalSecurity} workspace={workspace} /><AccountAccessKeyNetworkPreview workspace={workspace} /><PasswordRulesPreview accountId={workspace.accountId} /><SessionIdleSettingsPreview /></>}
    </div>
  </section>;
}
