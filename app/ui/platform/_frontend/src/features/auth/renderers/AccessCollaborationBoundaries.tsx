"use client";

import { useTranslations } from "next-intl";
import { Badge, Tabs } from "@ui/xiak";
import { CrossAccountCollaborationPreview } from "./CrossAccountCollaborationPreview";
import { OrganizationGovernancePreview } from "./OrganizationGovernancePreview";
import styles from "./AccountAccessRenderer.module.css";

// The tabs explain IAM boundaries. They do not hold invitation, trust or policy state.
export function AccessCollaborationBoundaries({ accountId }: { accountId: string }) {
  const t = useTranslations("IamWorkspace.collaborationBoundaries");
  const crossAccount = useTranslations("IamWorkspace.crossAccountCollaboration");
  const organization = useTranslations("AccountAccess.organizationGovernance");

  return <div className={styles.identitySections}>
    <div className={styles.identityNotice}>
      <h2 className={styles.stepTitle}>{t("title")}</h2>
      <Badge status="neutral">{t("deferred")}</Badge>
      <span>{t("boundary")}</span>
    </div>
    <Tabs.Root defaultValue="cross-account">
      <Tabs.List variant="underline" className={styles.collaborationTabs} aria-label={t("sections")}>
        <Tabs.Trigger value="cross-account">{crossAccount("tab")}</Tabs.Trigger>
        <Tabs.Trigger value="organization">{organization("tab")}</Tabs.Trigger>
      </Tabs.List>
      <Tabs.Content value="cross-account"><CrossAccountCollaborationPreview accountId={accountId} /></Tabs.Content>
      <Tabs.Content value="organization"><OrganizationGovernancePreview /></Tabs.Content>
    </Tabs.Root>
  </div>;
}
