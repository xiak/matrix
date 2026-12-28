"use client";

import { type ReactNode, useEffect, useId, useLayoutEffect, useRef, useState } from "react";
import { useTranslations } from "next-intl";
import { Download, FilePlus2 } from "lucide-react";
import { Alert, HelpDisclosure, Badge, Button, Card, ContentPage, FormField, Input, UserReference, Table, Tabs, Typography } from "@ui/xiak";
import { HttpProblem, requestToken } from "@/infrastructure/http/jsonRequest";
import type { SecurityReportClient } from "../application/AccountAccessProvider";
import { accountSecurityReportLimits, type AccountSecurityReport, type AccountSecurityReportAccess, type AccountSecurityReportCreation } from "../domain/securityReports";
import { findActionCapability } from "../scenes/accountAccessScene";
import { WorkspaceCollection, WorkspaceTime } from "./AccessWorkspaceUi";
import { AccessKeyCredentialStateBadge } from "./AccessCredentials";
import styles from "./AccountAccessRenderer.module.css";

type Operation = "create" | "read" | "download";
type ReportFailure = { operation: Operation; kind: "expired" | "forbidden" | "notFound" | "routeUnavailable" | "conflict" | "invalid" | "unavailable" };
type SecurityReportCreateIntent = {
  client: SecurityReportClient;
  requestId: string;
  phase: "submitting" | "unknown";
};
type LiveSecurityReportGenerationProps = {
  authorizationPending: boolean;
  blockedIntent: SecurityReportCreateIntent | null;
  client: SecurityReportClient;
  currentIntent: SecurityReportCreateIntent | null;
  onBegin(): string | null;
  onResolved(client: SecurityReportClient, requestId: string): void;
  onUnknown(client: SecurityReportClient, requestId: string): void;
};

function reportFailure(operation: Operation, failure: unknown): ReportFailure {
  if (failure instanceof HttpProblem) {
    if (failure.status === 401) return { operation, kind: "expired" };
    if (failure.status === 403) return { operation, kind: "forbidden" };
    if (failure.status === 404) return { operation, kind: failure.code === "iam.route.notfound" ? "routeUnavailable" : "notFound" };
    if (failure.status === 409) return { operation, kind: "conflict" };
    if (failure.status === 400 || failure.status === 422) return { operation, kind: "invalid" };
  }
  if (failure instanceof Error && failure.message === "INVALID_IAM_RESPONSE") return { operation, kind: "invalid" };
  return { operation, kind: "unavailable" };
}

function saveSecurityReport(bytes: Uint8Array, filename: string) {
  const fileBytes = Uint8Array.from(bytes);
  const url = URL.createObjectURL(new Blob([fileBytes.buffer], { type: "text/csv;charset=utf-8" }));
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  anchor.click();
  URL.revokeObjectURL(url);
}

function SecurityReportDocument({ report, actions }: { report: AccountSecurityReport; actions: ReactNode }) {
  const t = useTranslations("IamWorkspace.securityReportPreview");
  const live = useTranslations("IamWorkspace.securityReportLive");
  const workspace = useTranslations("IamWorkspace");
  const tabs = useRef<HTMLDivElement>(null);
  const [section, setSection] = useState("overview");
  function showRows(target: "users" | "accessKeys") {
    setSection(target);
    requestAnimationFrame(() => tabs.current?.querySelector<HTMLElement>('[role="tab"][aria-selected="true"]')?.focus());
  }
  const users = report.users.map((user) => ({ ...user, name: user.displayName }));
  const usernames = new Map(users.map((user) => [user.id, user.loginName]));
  const accessKeys = report.accessKeys.map((key) => ({ ...key, name: key.id }));
  return <Tabs.Root value={section} onValueChange={setSection}>
    <Card variant="plain"><Tabs.Bar actions={actions}><Tabs.List variant="underline" className={styles.reportTabs} ref={tabs} aria-label={t("reportSections")}>
      <Tabs.Trigger value="overview">{t("overviewTab")}</Tabs.Trigger>
      <Tabs.Trigger value="users">{t("usersTab", { count: report.users.length })}</Tabs.Trigger>
      <Tabs.Trigger value="accessKeys">{t("accessKeysTab", { count: report.accessKeys.length })}</Tabs.Trigger>
    </Tabs.List></Tabs.Bar></Card>
    <Tabs.Content className={styles.reportSections} value="overview">
      <Card variant="plain" className={styles.reportSection}>
        <Card.Header description={t("scopeHint")} actions={<Badge status="success">{live("verifiedSnapshot")}</Badge>}><Typography.Title as="h2" level={3}>{t("scopeTitle")}</Typography.Title></Card.Header>
        <Card.Body className={styles.securityReportBody}>
          <Card.Facts layout="summary" className={styles.securityReportSummary} aria-label={t("limitsTitle")}>
            <div><dt>{t("users")}</dt><dd><Table.PrimaryAction type="button" className={styles.reportCount} aria-label={t("usersTab", { count: report.metadata.userCount })} onClick={() => showRows("users")}>{report.metadata.userCount}</Table.PrimaryAction> / {accountSecurityReportLimits.users}</dd></div>
            <div><dt>{t("accessKeys")}</dt><dd><Table.PrimaryAction type="button" className={styles.reportCount} aria-label={t("accessKeysTab", { count: report.metadata.accessKeyCount })} onClick={() => showRows("accessKeys")}>{report.metadata.accessKeyCount}</Table.PrimaryAction> / {accountSecurityReportLimits.accessKeys}</dd></div>
            <div><dt>{t("rows")}</dt><dd>{report.metadata.rowCount} / {accountSecurityReportLimits.rows}</dd></div>
            <div><dt>{t("content")}</dt><dd>{report.metadata.csvBytes.toLocaleString()} B</dd></div>
          </Card.Facts>
          <Alert status="info">{live("integrityVerified")}</Alert>
          <dl className={styles.activityEvidence} aria-label={live("integrityTitle")}>
            <div><dt>{live("documentDigest")}</dt><dd><code>{report.metadata.documentDigest}</code></dd></div>
            <div><dt>{live("csvDigest")}</dt><dd><code>{report.metadata.csvContentDigest}</code></dd></div>
          </dl>
        </Card.Body>
      </Card>
      <Card variant="plain" className={styles.reportSection}>
        <Card.Header description={t("evidenceHint")}><Typography.Title as="h2" level={3}>{t("evidenceTitle")}</Typography.Title></Card.Header>
        <Card.Body className={styles.securityReportBody}>
          <ul className={styles.securityChecks}>
            {report.coverage.map((coverage) => <li key={coverage.source}><div className={styles.securityCheckCopy}><div className={styles.securityCheckHeading}><strong>{t(`coverageSources.${coverage.source}.title`)}</strong><Badge status={coverage.state === "COMPLETE" ? "success" : "neutral"}>{t(`coverage.${coverage.state}`)}</Badge></div><p>{t(`coverageSources.${coverage.source}.hint`)}</p></div></li>)}
          </ul>
        </Card.Body>
      </Card>
    </Tabs.Content>
    <Tabs.Content value="users">
      <WorkspaceCollection embedded title={t("userEvidenceTitle")} description={t("userEvidenceHint")} items={users}
        compact={["main", "status", "detail", "detail", "detail"]} columns={[t("user"), t("status"), t("rootIdentity"), t("mfa"), t("passwordLogin")]}
        keywords={(user) => `${user.loginName} ${user.displayName} ${user.status} ${user.mfa.enrollmentState} ${user.lastPasswordLogin.state}`}
        row={(user) => <><td><strong>{user.displayName}</strong><small><UserReference userId={user.id} username={user.loginName} /></small></td><td><Badge status={user.status === "ACTIVE" ? "success" : "neutral"}>{t(`states.${user.status}`)}</Badge>{user.mustChangePassword ? <small>{t("mustChangePassword")}</small> : null}</td><td>{user.root ? <Badge status="info">{t("root")}</Badge> : t("member")}</td><td><span>{t(`mfaStates.${user.mfa.enrollmentState}`)}</span><small>{t("resourceVersion", { version: user.resourceVersion })}</small></td><td><Badge status={user.lastPasswordLogin.state === "OBSERVED" ? "success" : user.lastPasswordLogin.state === "UNKNOWN" ? "warning" : "neutral"}>{t(`observations.${user.lastPasswordLogin.state}`)}</Badge>{user.lastPasswordLogin.observedAt ? <small><WorkspaceTime value={user.lastPasswordLogin.observedAt} /></small> : null}</td></>}
        footerNote={t("userEvidenceHint")} />
    </Tabs.Content>
    <Tabs.Content value="accessKeys">
      <WorkspaceCollection embedded title={t("keyEvidenceTitle")} description={t("keyEvidenceHint")} items={accessKeys}
        compact={["main", "summary", "status", "detail", "detail", "detail"]} columns={[t("accessKey"), t("owner"), workspace("keyCredentialState"), workspace("keyManagementState"), t("network"), t("authorizationObservation")]}
        keywords={(key) => `${key.id} ${key.userId} ${key.credentialState ?? "LEGACY_UNRECORDED"} ${key.status} ${key.networkRestrictions.allowedSourceCidrs.join(" ")} ${key.lastAuthorization?.product ?? ""} ${key.lastAuthorization?.action ?? ""}`}
        row={(key) => <><td><code>{key.id}</code><small>{t("resourceVersion", { version: key.resourceVersion })} · <WorkspaceTime value={key.createdAt} /></small></td><td><UserReference userId={key.userId} username={usernames.get(key.userId)} /></td><td><AccessKeyCredentialStateBadge value={key.credentialState} /></td><td><Badge status={key.credentialState === "CURRENT" && key.status === "ENABLED" ? "success" : "neutral"}>{t(`keyStates.${key.status}`)}</Badge></td><td>{key.networkRestrictions.allowedSourceCidrs.length ? key.networkRestrictions.allowedSourceCidrs.map((cidr) => <code key={cidr}>{cidr}</code>) : t("allNetworks")}</td><td><Badge status={key.lastAuthorization ? key.lastAuthorization.allowed ? "success" : "warning" : "neutral"}>{key.lastAuthorization ? t(key.lastAuthorization.allowed ? "allowed" : "denied") : t("observations.NOT_OBSERVED_IN_RETAINED_IAM_STATE")}</Badge>{key.lastAuthorization ? <><small>{key.lastAuthorization.product} · <code>{key.lastAuthorization.action}</code></small><small>{t("sourceIp")} · <code>{key.lastAuthorization.sourceIp}</code></small><small><WorkspaceTime value={key.lastAuthorization.evaluatedAt} /></small></> : null}</td></>}
        footerNote={t("keyEvidenceHint")} />
    </Tabs.Content>
  </Tabs.Root>;
}

export function LiveSecurityReport({ authorizationPending = false, client }: { authorizationPending?: boolean; client: SecurityReportClient }) {
  const [binding, setBinding] = useState(() => ({ client, generation: 0 }));
  const [intent, setIntent] = useState<SecurityReportCreateIntent | null>(null);
  let current = binding;
  if (binding.client !== client) {
    current = { client, generation: binding.client.continuityIdentity === client.continuityIdentity
      ? binding.generation : binding.generation + 1 };
    setBinding(current);
  }
  let retainedIntent = intent;
  if (intent && intent.client !== client && intent.client.continuityIdentity === client.continuityIdentity) {
    retainedIntent = { ...intent, client };
    setIntent(retainedIntent);
  }
  const currentIntent = retainedIntent?.client === client ? retainedIntent : null;
  const blockedIntent = retainedIntent && retainedIntent.client !== client ? retainedIntent : null;
  const begin = () => {
    if (intent) {
      if (intent.client !== client) return null;
      setIntent({ ...intent, phase: "submitting" });
      return intent.requestId;
    }
    const requestId = requestToken("ui-security-report-");
    setIntent({ client, requestId, phase: "submitting" });
    return requestId;
  };
  const resolve = (source: SecurityReportClient, requestId: string) => setIntent((pending) =>
    pending?.client.continuityIdentity === source.continuityIdentity && pending.requestId === requestId ? null : pending);
  const markUnknown = (source: SecurityReportClient, requestId: string) => setIntent((pending) =>
    pending?.client.continuityIdentity === source.continuityIdentity && pending.requestId === requestId ? { ...pending, phase: "unknown" } : pending);
  return <LiveSecurityReportGeneration key={current.generation} authorizationPending={authorizationPending} blockedIntent={blockedIntent} client={client} currentIntent={currentIntent}
    onBegin={begin} onResolved={resolve} onUnknown={markUnknown} />;
}

function LiveSecurityReportGeneration({ authorizationPending, blockedIntent, client, currentIntent, onBegin, onResolved, onUnknown }: LiveSecurityReportGenerationProps) {
  const t = useTranslations("IamWorkspace.securityReportLive");
  const preview = useTranslations("IamWorkspace.securityReportPreview");
  const inputId = useId();
  const mounted = useRef(true);
  const [openedAt] = useState(() => Date.now());
  const [knownReportId, setKnownReportId] = useState("");
  const [creation, setCreation] = useState<AccountSecurityReportCreation | null>(null);
  const [reportAccess, setReportAccess] = useState<AccountSecurityReportAccess | null>(null);
  const [reportAuthorityClient, setReportAuthorityClient] = useState<SecurityReportClient | null>(null);
  const currentReportId = useRef<string | null>(null);
  const report = reportAccess?.report ?? null;
  const exactAuthorityPending = Boolean(reportAccess && reportAuthorityClient !== client);
  const writeBlocked = authorizationPending || exactAuthorityPending;
  const [busyState, setBusyState] = useState<{ client: SecurityReportClient; operation: Operation } | null>(null);
  const busy = busyState?.client === client ? busyState.operation : null;
  const setBusy = (operation: Operation | null) => setBusyState((current) => operation ? { client, operation } : current?.client === client ? null : current);
  const [failure, setFailure] = useState<ReportFailure | null>(null);
  const [downloaded, setDownloaded] = useState(false);
  const currentClient = useRef<SecurityReportClient | null>(client);

  useEffect(() => {
    mounted.current = true;
    return () => { mounted.current = false; };
  }, []);
  useLayoutEffect(() => {
    currentClient.current = client;
    return () => { if (currentClient.current === client) currentClient.current = null; };
  }, [client]);
  const ownsClient = () => mounted.current && currentClient.current === client;
  useEffect(() => { currentReportId.current = report?.metadata.id ?? null; }, [report?.metadata.id]);
  useEffect(() => {
    const reportId = currentReportId.current;
    if (!reportId || reportAuthorityClient === client) return;
    let active = true;
    void client.read(reportId).then((result) => {
      if (!active) return;
      setFailure(null);
      setReportAccess(result);
      setReportAuthorityClient(client);
    }).catch((error) => {
      if (!active) return;
      setFailure(reportFailure("read", error));
    });
    return () => { active = false; };
  }, [client, reportAuthorityClient]);

  const clearSensitiveProjection = () => {
    setKnownReportId("");
    setCreation(null);
    setReportAccess(null);
    setReportAuthorityClient(null);
    setDownloaded(false);
  };

  const read = async (reportId: string, preserveCreation = false) => {
    setBusy("read"); setFailure(null); setDownloaded(false);
    if (!preserveCreation) setCreation(null);
    setReportAccess(null);
    try {
      const result = await client.read(reportId);
      if (!ownsClient()) return;
      setKnownReportId(result.report.metadata.id);
      setReportAccess(result);
      setReportAuthorityClient(client);
    } catch (error) {
      if (ownsClient()) {
        const next = reportFailure("read", error);
        if (next.kind === "expired") clearSensitiveProjection();
        setFailure(next);
      }
    }
    finally { if (ownsClient()) setBusy(null); }
  };

  const generate = async () => {
    if (writeBlocked || !client.canCreate || creation || busy || blockedIntent) return;
    const retrying = Boolean(currentIntent);
    const requestId = onBegin();
    if (!requestId) return;
    setBusy("create"); setFailure(null); setDownloaded(false); setReportAccess(null);
    try {
      const created = await client.create({ formatVersion: 2, requestId });
      if (!ownsClient()) { onUnknown(client, requestId); return; }
      onResolved(client, requestId);
      setCreation(created);
      setKnownReportId(created.metadata.id);
      setBusy(null);
      await read(created.metadata.id, true);
    } catch (error) {
      if (!ownsClient()) { onUnknown(client, requestId); return; }
      const next = reportFailure("create", error);
      if (retrying || next.kind === "unavailable") onUnknown(client, requestId);
      else onResolved(client, requestId);
      if (ownsClient()) {
        if (next.kind === "expired") clearSensitiveProjection();
        setFailure(next);
        setBusy(null);
      }
    }
  };

  const download = async () => {
    if (writeBlocked || !report || !reportAccess || busy ||
        findActionCapability(reportAccess.capabilities, "iam.security-report.download", "SECURITY_REPORT", report.metadata.id)?.available !== true) return;
    setBusy("download"); setFailure(null); setDownloaded(false);
    try {
      const result = await client.download(report.metadata.id);
      if (!ownsClient()) return;
      saveSecurityReport(result.bytes, result.filename);
      setDownloaded(true);
    } catch (error) {
      if (ownsClient()) {
        const next = reportFailure("download", error);
        if (next.kind === "expired") clearSensitiveProjection();
        setFailure(next);
      }
    }
    finally { if (ownsClient()) setBusy(null); }
  };

  const expired = report ? openedAt >= Date.parse(report.metadata.expiresAt) : false;
  const canDownload = Boolean(report && reportAccess &&
    findActionCapability(reportAccess.capabilities, "iam.security-report.download", "SECURITY_REPORT", report.metadata.id)?.available);
  const retryingOriginal = Boolean(currentIntent && !busy);
  const scopeHelp = <HelpDisclosure label={t("scopeTitle")}>
      <p>{t("scopeHint")}</p>
      <Card.Facts layout="summary" className={styles.securityReportSummary} aria-label={t("limitsTitle")}>
        <div><dt>{preview("users")}</dt><dd>≤ {accountSecurityReportLimits.users}</dd></div>
        <div><dt>{preview("accessKeys")}</dt><dd>≤ {accountSecurityReportLimits.accessKeys}</dd></div>
        <div><dt>{preview("rows")}</dt><dd>≤ {accountSecurityReportLimits.rows}</dd></div>
        <div><dt>{preview("content")}</dt><dd>≤ 4 MiB</dd></div>
      </Card.Facts>
      <p>{t("boundary")}</p>
      <p>{preview("noRealtimeConclusion")}</p>
    </HelpDisclosure>;
  const lookup = <Card variant="plain" className={styles.reportSection}>
      <Card.Header description={t("knownReportHint")}><Typography.Title as="h2" level={3}>{t("knownReportTitle")}</Typography.Title></Card.Header>
      <Card.Body>
        <form className={styles.reportLookup} onSubmit={(event) => { event.preventDefault(); const target = knownReportId.trim(); if (target && !authorizationPending && !busy) void read(target); }}>
          <FormField id={inputId} label={t("reportId")} hint={t("reportIdHint")}><Input id={inputId} autoComplete="off" maxLength={128} onChange={(event) => setKnownReportId(event.target.value)} pattern="[A-Za-z0-9][A-Za-z0-9._:-]{0,127}" required value={knownReportId} /></FormField>
          <Button disabled={Boolean(authorizationPending || busy || !knownReportId.trim())} type="submit" variant="secondary">{t("read")}</Button>
        </form>
      </Card.Body>
    </Card>;
  const receipt = creation ? <Card variant="plain" className={styles.reportSection}>
      <Card.Header description={t("createdHint")} actions={<Badge status="success">{t(`outcomes.${creation.outcome}`)}</Badge>}><Typography.Title as="h2" level={3}>{t("createdTitle")}</Typography.Title></Card.Header>
      <Card.Body className={styles.detail}><Card.Facts layout="columns">
        <div><dt>{t("reportId")}</dt><dd><code>{creation.metadata.id}</code></dd></div>
        <div><dt>{preview("observedAt")}</dt><dd><WorkspaceTime value={creation.metadata.observedAt} /></dd></div>
        <div><dt>{preview("expiresAt")}</dt><dd><WorkspaceTime value={creation.metadata.expiresAt} /></dd></div>
        <div><dt>{preview("rows")}</dt><dd>{creation.metadata.rowCount}</dd></div>
      </Card.Facts></Card.Body>
    </Card> : null;
  return <div className={styles.reportSections}>
    <ContentPage.Heading title={t("title")} scrollKey={`security-report-live:${client.accountId}:${client.sessionRevision}`} actions={<ContentPage.Commands label={t("pageActions")} primary={{ id: "generate", label: t(retryingOriginal ? "retryOriginal" : "generate"), icon: <FilePlus2 aria-hidden="true" />, disabled: Boolean(writeBlocked || !client.canCreate || creation || busy || blockedIntent), disabledReason: !client.canCreate ? t("createDenied") : creation ? t("singleIntent") : blockedIntent ? t("foreignIntentReason") : undefined, onSelect: () => void generate() }} />} />
    {retryingOriginal && currentIntent ? <Alert status="warning">{t("uncertainIntent", { id: currentIntent.requestId })}</Alert> : null}
    {blockedIntent ? <Alert status="warning">{t("foreignIntent", { id: blockedIntent.requestId })}</Alert> : null}
    {failure ? <Alert status="danger"><strong>{t("errorTitle", { operation: t(`operations.${failure.operation}`) })}</strong><p>{t(`errors.${failure.kind}`)}</p></Alert> : null}
    {downloaded ? <Alert status="success">{t("downloaded")}</Alert> : null}
    {!report && <>{scopeHelp}{lookup}{receipt}</>}
    {busy === "read" ? <Card variant="plain" className={styles.reportSection}><Card.Loading label={t("loadingReport")} rows={4} /></Card> : null}
    {report && <ContentPage.Detail information={{
      title: preview("detailTitle"), content: <><Badge status={expired ? "warning" : "success"}>{t(expired ? "expired" : "readable")}</Badge><Card.Facts>
          <div><dt>{t("reportId")}</dt><dd><Table.Identifier value={report.metadata.id} /></dd></div>
          <div><dt>{preview("account")}</dt><dd><Table.Identifier value={report.metadata.accountId} /></dd></div>
          <div><dt>{preview("observedAt")}</dt><dd><WorkspaceTime value={report.metadata.observedAt} /></dd></div>
          <div><dt>{preview("expiresAt")}</dt><dd><WorkspaceTime value={report.metadata.expiresAt} /></dd></div>
          <div><dt>{preview("settingsVersion")}</dt><dd>v{report.accountSecuritySettingsVersion}</dd></div>
          <div><dt>{preview("format")}</dt><dd>{preview("formatValue", { version: report.metadata.formatVersion })}</dd></div>
          <div><dt>{t("csvBytes")}</dt><dd>{report.metadata.csvBytes.toLocaleString()} B</dd></div>
        </Card.Facts></>,
      footer: scopeHelp, related: <>{lookup}{receipt}</>
    }}>
      {expired && <Alert status="warning">{t("expiredHint")}</Alert>}
      {!canDownload && <Alert status="info">{t("downloadDenied")}</Alert>}
      <SecurityReportDocument report={report} actions={canDownload ? <Button disabled={Boolean(writeBlocked || busy || expired)} onClick={() => void download()} variant="secondary"><Download aria-hidden="true" />{busy === "download" ? t("downloading") : t("download")}</Button> : null} />
    </ContentPage.Detail>}
  </div>;
}
