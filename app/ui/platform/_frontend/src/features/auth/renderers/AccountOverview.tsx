"use client";

import { useEffect, useRef, useState } from "react";
import { ConsoleLink } from "@/features/control-plane/routes/ConsoleNavigation";
import { useFormatter, useTranslations } from "next-intl";
import { ArrowRight, Check, Copy, KeyRound, Plus, ShieldCheck, UserCheck, Users } from "lucide-react";
import { Alert, Badge, Button, Card, ContentPage, Statistic, Table, Typography } from "@ui/xiak";
import type { AccountAccessView } from "../domain/accounts";
import type { AccountAccessScene } from "../scenes/accountAccessScene";
import { useAccountAccess } from "../application/AccountAccessProvider";
import { useSession } from "../application/SessionProvider";
import { RelationshipLink, WorkspaceCollection, WorkspaceDetail, WorkspaceTime } from "./AccessWorkspaceUi";
import { AccessReportPreview, AccessReports } from "./AccessReports";
import { UserBoundarySummary } from "./PermissionBoundary";
import { policyUsageCounts } from "../domain/accessWorkspace";
import { policyDocumentDiagnostics } from "../domain/policyDocument";
import styles from "./AccountAccessRenderer.module.css";
import { AccountDirectoryReadFailure } from "./AccountReadBoundary";

// Only non-secret account identifiers may be passed to this control.
export function AccountIdentifier({ value, label }: { value: string; label: string }) {
  const t = useTranslations("AccountAccess");
  const [copied, setCopied] = useState<string | null>(null);
  const [failed, setFailed] = useState(false);
  return <div className={styles.identifier}>
    <Table.Identifier value={value} />
    <Button aria-label={t(copied === value ? "copiedIdentifier" : "copyIdentifier", { name: label })} iconOnly size="small" variant="ghost" onClick={async () => {
      try { await navigator.clipboard.writeText(value); setCopied(value); setFailed(false); }
      catch { setCopied(null); setFailed(true); }
    }}>{copied === value ? <Check aria-hidden="true" /> : <Copy aria-hidden="true" />}</Button>
    <span className={styles.copyFeedback} role="status">{failed ? t("copyFailed") : copied === value ? t("copied") : ""}</span>
  </div>;
}

function AccountIdentityCard({ scene }: { scene: AccountAccessScene }) {
  const t = useTranslations("AccountAccess");
  const w = useTranslations("IamWorkspace");
  const b = useTranslations("UserBoundary");
  return <Card>
    <Card.Header><Typography.Title as="h2" level={3}>{t("accountIdentity")}</Typography.Title><Badge status="info">{scene.isRoot ? t("primary") : t("child")}</Badge></Card.Header>
    <Card.Body className={styles.detail}>
      <div className={styles.accountName}><span className={styles.accountAvatar}><ShieldCheck aria-hidden="true" /></span><div><strong>{scene.accountName}</strong><small>{t("ownership")}</small></div></div>
      <Card.Facts>
        <div><dt>{t("signedIn")}</dt><dd>{scene.identityLabel}</dd></div>
        <div><dt>{t("currentLoginName")}</dt><dd>{scene.currentLoginName}</dd></div>
        <div><dt>{t("accountId")}</dt><dd><AccountIdentifier label={t("accountId")} value={scene.accountId} /></dd></div>
        <div><dt>{t("policySources")}</dt><dd>{scene.isRoot ? t("resourceOwner") : scene.identityAttachments.map((attachment) =>
          `${attachment.label} · ${attachment.source === "group" ? w("inheritedFrom", { name: attachment.groupId! }) : w("directPolicies")}`
        ).join(" · ") || t("noGrantLabel")}</dd></div>
        <div><dt>{b("title")}</dt><dd><UserBoundarySummary boundary={scene.permissionBoundary} /></dd></div>
      </Card.Facts>
    </Card.Body>
  </Card>;
}

export function AccountOverview({ scene, onNavigate }: { scene: AccountAccessScene; onNavigate(view: AccountAccessView, id?: string): void }) {
  const t = useTranslations("AccountAccess");
  const format = useFormatter();
  const w = useTranslations("IamWorkspace");
  const access = useAccountAccess();
  const session = useSession();
  const workspace = access.workspace;
  const [showEvents, setShowEvents] = useState(false);
  const [reportKind, setReportKind] = useState<"credentials" | "security" | null>(null);
  const reportTrigger = useRef<HTMLButtonElement>(null);
  const restoreReportFocus = useRef(false);
  const pending = scene.users.filter((user) => user.state === "passwordChangeRequired").length;
  const withoutDirectPolicies = scene.users.filter((user) => user.attachments.length === 0).length;
  const reviewPolicies = workspace?.policies.filter((policy) => {
    const document = policy.versions.find((version) => version.id === policy.defaultVersion)?.document;
    return document && policyDocumentDiagnostics(document).some((entry) => entry.severity === "security-warning");
  }) ?? [];
  const active = scene.users.filter((user) => user.enabled).length;
  const open = (view: AccountAccessView, id?: string) => ({ preventDefault }: { preventDefault(): void }) => { preventDefault(); onNavigate(view, id); };
  useEffect(() => {
    if (!reportKind && restoreReportFocus.current) {
      restoreReportFocus.current = false;
      reportTrigger.current?.focus({ preventScroll: true });
    }
  }, [reportKind]);
if (showEvents && workspace) return <WorkspaceDetail title={w("sensitiveOperations")} onBack={() => setShowEvents(false)}><p className={styles.note}>{w("eventHistoryHint")}</p><WorkspaceCollection embedded title={w("sensitiveOperations")} description={w("eventHistoryHint")} items={workspace.events.map((event) => ({ ...event, name: w(`events.${event.action}`) }))} keywords={(event) => event.target} compact={["main", "summary", "value"]} columns={[w("event"), w("target"), w("time")]} row={(event) => <><td>{event.name}</td><td>{event.target}</td><td><WorkspaceTime value={event.at} /></td></>} /></WorkspaceDetail>;
  if (reportKind && workspace) return <AccessReportPreview kind={reportKind} workspace={workspace} scene={scene} currentSession={session.current?.session} onBack={() => { restoreReportFocus.current = true; setReportKind(null); }} />;
  return <div className={styles.accessOverview + " " + styles.stack}>
    {workspace && scene.canListUsers ? <Statistic.Group label={t("userSummary")}>{([
      ["/console/access/users/?state=all", "subusers", scene.directoryFailures?.users ? null : scene.users.length],
      ["/console/access/groups/", "groups", workspace.groups.length],
      ["/console/access/policies/?kind=custom", "customPolicyCount", workspace.policies.filter((policy) => policy.kind === "custom").length],
      ["/console/access/roles/", "roles", workspace.roles.length]
    ] as const).map(([href, label, count]) => <Statistic key={href} label={w(label)} value={count === null ? "—" : format.number(count)} link={count === null ? undefined : <ConsoleLink href={href} />} />)}</Statistic.Group> : null}
    <div className={styles.overviewGrid}>
      <div className={styles.stack}>
        <div className={styles.overviewToolbar}>
          <div><Typography.Title as="h2" level={3}>{t("overviewSummary")}</Typography.Title><p className={styles.note}>{t("accountWide")}</p></div>
          <div className={styles.actions}>
            {scene.canCreateUsers ? <Button disabled={access.busy || access.loading} onClick={() => onNavigate("create-user")}><Plus aria-hidden="true" />{t("createUser")}</Button> : null}
            <ContentPage.ActionSlot />
          </div>
        </div>
        {scene.directoryFailures?.users ? <Card><Card.Body><AccountDirectoryReadFailure kind="users" /></Card.Body></Card> : scene.canListUsers ? <>
          {!workspace ? <Statistic.Group label={t("userSummary")}>
            <Statistic label={t("totalUsers")} value={format.number(scene.users.length)} icon={<Users />} link={<ConsoleLink href="/console/access/users/?state=all" />} />
            <Statistic label={t("enabledUsers")} value={format.number(active)} icon={<UserCheck />} status="success" link={<ConsoleLink href="/console/access/users/?state=enabled" />} />
            <Statistic label={t("usersWithoutDirectPolicies")} value={format.number(withoutDirectPolicies)} icon={<ShieldCheck />} link={<ConsoleLink href="/console/access/users/?association=no-direct" />} />
            <Statistic label={t("pendingPasswords")} value={format.number(pending)} icon={<KeyRound />} status={pending ? "warning" : "neutral"} link={<ConsoleLink href="/console/access/users/?state=passwordChangeRequired" />} />
          </Statistic.Group> : null}
          {!scene.directoryComplete ? <Alert status="info">{t("partialSummary")}</Alert> : null}
          {workspace ? <Card><Card.Header><Typography.Title as="h2" level={3}>{w("sensitiveOperations")}</Typography.Title><Button variant="ghost" size="small" onClick={() => setShowEvents(true)}>{w("viewAllEvents")}<ArrowRight aria-hidden="true" /></Button></Card.Header><Table compact={["main", "summary", "value"]} className={styles.compactTable} aria-label={w("sensitiveOperations")}><thead><Table.Row header><th scope="col">{w("event")}</th><th scope="col">{w("target")}</th><th scope="col">{w("time")}</th></Table.Row></thead><tbody>{workspace.events.slice(0, 5).map((event) => <Table.Row key={event.id}><td>{w(`events.${event.action}`)}</td><td>{event.target}</td><td><WorkspaceTime value={event.at} /></td></Table.Row>)}</tbody></Table></Card> : null}
          {workspace ? <AccessReports workspace={workspace} scene={scene} currentSession={session.current?.session} onNavigate={onNavigate} onOpenReport={setReportKind} reportTriggerRef={reportTrigger} /> : null}
        </> : <Alert>{t("ownAccountHint")}</Alert>}
        <Card>
          <Card.Header><Typography.Title as="h2" level={3}>{t("permissionPrinciples")}</Typography.Title><Button asChild size="small" variant="ghost"><ConsoleLink href={workspace ? "/console/access/roles/" : "/console/access/policies/"} onNavigate={open(workspace ? "roles" : "policies")}>{t(workspace ? "viewRoles" : "viewPolicies")}<ArrowRight aria-hidden="true" /></ConsoleLink></Button></Card.Header>
          <Card.Body><p className={styles.note}>{t("defaultDenyHint")}</p></Card.Body>
        </Card>
        {workspace ? <Card>
          <Card.Header><Typography.Title as="h2" level={3}>{w("highPolicies")}</Typography.Title></Card.Header>
          <Card.Body><p className={styles.note}>{w("highPoliciesHint")}</p></Card.Body>
          <Table compact={["main", "value"]} className={styles.compactTable} aria-label={w("highPolicies")}>
            <thead><Table.Row header><th scope="col">{w("name")}</th><th scope="col">{w("associations")}</th></Table.Row></thead>
            <tbody>{reviewPolicies.map((policy) => <Table.Row key={policy.id}><td><Table.PrimaryAction asChild><ConsoleLink href={`/console/access/policies/?id=${encodeURIComponent(policy.id)}`} onNavigate={open("policies", policy.id)}>{policy.name}</ConsoleLink></Table.PrimaryAction></td><td><RelationshipLink view="policies" id={policy.id} tab="usage" label={policy.name + " · " + w("associations") + " · " + policyUsageCounts(workspace, policy.id).total}>{policyUsageCounts(workspace, policy.id).total}</RelationshipLink></td></Table.Row>)}</tbody>
          </Table>
        </Card> : null}
      </div>
      <aside className={styles.stack}>
        <AccountIdentityCard scene={scene} />
        <Card>
          <Card.Header><Typography.Title as="h2" level={3}>{t("subuserSignIn")}</Typography.Title><Button asChild size="small" variant="ghost"><ConsoleLink href="/console/access/settings/" onNavigate={open("settings")}>{t("settings")}<ArrowRight aria-hidden="true" /></ConsoleLink></Button></Card.Header>
          <Card.Body className={styles.detail}>
            <p className={styles.note}>{t("subuserSignInHint")}</p>
            <div><p className={styles.fieldCaption}>{t("idLogin")}</p><AccountIdentifier label={t("idLogin")} value={`username@${scene.accountId}`} /></div>
            {scene.loginAlias ? <div><p className={styles.fieldCaption}>{t("aliasLogin")}</p><AccountIdentifier label={t("aliasLogin")} value={`username@${scene.loginAlias}`} /></div> : <p className={styles.note}>{t("aliasPending")}</p>}
          </Card.Body>
        </Card>
      </aside>
    </div>
  </div>;
}
