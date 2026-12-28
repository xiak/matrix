"use client";

import { useEffect, useId, useState } from "react";
import { useFormatter, useTranslations } from "next-intl";
import { LogOut, ShieldCheck, UserRound } from "lucide-react";
import { Alert, HelpDisclosure, Badge, Button, Card, ContentPage, FormField, Select, Typography } from "@ui/xiak";
import { RoleChoice, RoleExitConfirmation, useRoleNavigation } from "./RoleSelfService";
import styles from "./RoleSelfService.module.css";

type PreviewRole = Readonly<{
  id: string;
  name: string;
  purpose: "productionLogs" | "releaseObserver";
  maxMinutes: number;
  resourceVersion: number;
}>;

type PreviewRoleSession = Readonly<{
  id: string;
  role: PreviewRole;
  issuedAt: string;
  expiresAt: string;
  requestId: string;
}>;

type PreviewScenario = "success" | "denied" | "conflict" | "uncertain";
type AttemptState = "idle" | "denied" | "conflict" | "uncertain" | "located" | "revoked";

const roles: readonly PreviewRole[] = [
  { id: "role-log-reviewer", name: "AssumeLogReviewRole", purpose: "productionLogs", maxMinutes: 60, resourceVersion: 4 },
  { id: "role-release-observer", name: "ReleaseObserverRole", purpose: "releaseObserver", maxMinutes: 30, resourceVersion: 2 }
];

const sourceUser = { id: "principal-qiao", loginName: "qiao", displayName: "乔发布工程师" } as const;
const account = { id: "org-xiak", name: "Xiak 科技" } as const;

export function RoleSelfServicePreview() {
  const t = useTranslations("RoleSelfService");
  const collection = useTranslations("Collection");
  const format = useFormatter();
  const durationId = useId();
  const scenarioId = useId();
  const [selected, setSelected] = useState<PreviewRole | null>(null);
  const [duration, setDuration] = useState("30");
  const [scenario, setScenario] = useState<PreviewScenario>("success");
  const [attemptState, setAttemptState] = useState<AttemptState>("idle");
  const [intentNumber, setIntentNumber] = useState(1);
  const [catalogRevision, setCatalogRevision] = useState(0);
  const [activeSession, setActiveSession] = useState<PreviewRoleSession | null>(null);
  const [sessionExpired, setSessionExpired] = useState(false);
  const [confirmingExit, setConfirmingExit] = useState(false);

  const requestId = selected ? `ux-assume-${selected.id}-${String(intentNumber).padStart(3, "0")}` : "";
  const attemptLocked = attemptState !== "idle";

  useEffect(() => {
    if (!activeSession) return;
    const deadline = Date.parse(activeSession.expiresAt);
    const checkExpiry = () => {
      if (Date.now() < deadline) return;
      setSessionExpired(true);
      setConfirmingExit(false);
    };
    const timer = window.setTimeout(checkExpiry, Math.max(0, deadline - Date.now()));
    window.addEventListener("focus", checkExpiry);
    document.addEventListener("visibilitychange", checkExpiry);
    return () => {
      window.clearTimeout(timer);
      window.removeEventListener("focus", checkExpiry);
      document.removeEventListener("visibilitychange", checkExpiry);
    };
  }, [activeSession]);

  const { reviewHeading, activeHeading, commands, directoryHeading, reviewButton } = useRoleNavigation(
    selected?.id, !!activeSession, !selected && !activeSession
  );

  const selectRole = (role: PreviewRole) => {
    setSelected(role);
    setDuration(String(Math.min(30, role.maxMinutes)));
    setAttemptState("idle");
    setConfirmingExit(false);
  };

  const assume = () => {
    if (!selected) return;
    if (scenario !== "success") {
      setAttemptState(scenario);
      return;
    }
    const issuedAt = new Date().toISOString();
    const expiresAt = new Date(Date.parse(issuedAt) + Number(duration) * 60_000).toISOString();
    setSessionExpired(false);
    setActiveSession({ id: `MOCK-RS-${selected.id}`, role: selected, issuedAt, expiresAt, requestId });
    setConfirmingExit(false);
  };

  const exit = () => {
    setActiveSession(null);
    setSessionExpired(false);
    setSelected(null);
    setAttemptState("idle");
    setIntentNumber((current) => current + 1);
    setConfirmingExit(false);
  };

  const refreshEligibility = () => {
    setSelected(null);
    setAttemptState("idle");
    setIntentNumber((current) => current + 1);
  };

  const refreshAfterConflict = () => {
    setSelected(null);
    setAttemptState("idle");
    setIntentNumber((current) => current + 1);
    setCatalogRevision((current) => current + 1);
  };

  const startNewIntent = () => {
    setIntentNumber((current) => current + 1);
    setAttemptState("idle");
    setScenario("success");
  };

  const formatTime = (value: string) => format.dateTime(new Date(value), {
    year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", timeZoneName: "short"
  });

  const headingActions = activeSession && !sessionExpired ? <ContentPage.Commands focusRef={commands} label={collection("pageActions")} secondary={[{
    id: "exit-role", label: t("exitRole"), icon: <LogOut aria-hidden="true" />, danger: true,
    onSelect: () => setConfirmingExit(true)
  }]} /> : undefined;

  return <section aria-label={t("title")} className={styles.root}>
    <ContentPage.Heading title={t("title")} scrollKey="role-self-service-preview" actions={headingActions} />
    <div className={styles.previewControls}>
      <div className={styles.previewNotice}><Badge status="info">MOCK</Badge><span>{t("mockBoundary")}</span></div>
      {!activeSession && <div className={styles.scenarioControl}>
        <label htmlFor={scenarioId}>{t("scenario")}</label>
        <Select disabled={attemptLocked} aria-description={t("scenarioHint")} id={scenarioId} value={scenario} options={([
          "success", "denied", "conflict", "uncertain"
        ] as const).map((value) => ({ value, label: t(`scenarios.${value}`) }))} onValueChange={(value) => {
          setScenario(value as PreviewScenario);
          setAttemptState("idle");
        }} />
      </div>}
    </div>

    {!selected && !activeSession ? <Card variant="plain">
      <Card.Header className={styles.actorHeader}>
        <div><Typography.Title as="h2" level={3}>{t("actorTitle")}</Typography.Title><Typography.Text tone="muted">{t("actorHint")}</Typography.Text></div>
        <Badge status="neutral">{t("scenarioActor")}</Badge>
      </Card.Header>
      <Card.Body>
        <Card.Facts layout="summary" className={styles.actorFacts}>
          <div><dt>{t("sourceUser")}</dt><dd><strong>{sourceUser.displayName}</strong><span>{sourceUser.loginName} · {sourceUser.id}</span></dd></div>
          <div><dt>{t("account")}</dt><dd><strong>{account.name}</strong><span>{account.id}</span></dd></div>
          <div><dt>{t("managementAuthority")}</dt><dd><strong>{t("none")}</strong><span>{t("assumeOnly")}</span></dd></div>
        </Card.Facts>
      </Card.Body>
    </Card> : null}

    {activeSession ? <Card variant="plain">
      <Card.Header className={styles.sessionHeader}>
        <div><h2 className={styles.focusHeading} ref={activeHeading} tabIndex={-1}>{t("activeTitle")}</h2><Typography.Text tone="muted">{t(sessionExpired ? "expiredHint" : "activeHint")}</Typography.Text></div>
        <Badge status={sessionExpired ? "neutral" : "success"}>{t(sessionExpired ? "expiredRoleIdentity" : "previewRoleIdentity")}</Badge>
      </Card.Header>
      <Card.Body className={styles.sessionBody}>
        <div className={styles.roleIdentity}><span aria-hidden="true"><ShieldCheck /></span><div><strong>{activeSession.role.name}</strong><small>{activeSession.role.id}</small></div></div>
        <Card.Facts layout="summary" className={styles.sessionFacts}>
          <div><dt>{t("sessionId")}</dt><dd><code>{activeSession.id}</code></dd></div>
          <div><dt>{t("issuedAt")}</dt><dd><time dateTime={activeSession.issuedAt}>{formatTime(activeSession.issuedAt)}</time></dd></div>
          <div><dt>{t("expiresAt")}</dt><dd><time dateTime={activeSession.expiresAt}>{formatTime(activeSession.expiresAt)}</time></dd></div>
          <div><dt>{t("sourceUser")}</dt><dd>{sourceUser.loginName}</dd></div>
        </Card.Facts>
        <Alert status="warning">{t("noCredential")}</Alert>
        {sessionExpired ? <div className={styles.expiredSession}><Alert status="warning">{t("expiredSession")}</Alert><Button onClick={exit} variant="secondary">{t("returnToDiscovery")}</Button></div> : null}
        {confirmingExit ? <RoleExitConfirmation title={t("confirmExitTitle")} description={t("confirmExitHint")}
          cancel={t("cancel")} confirm={t("confirmExit")}
          onConfirm={exit}
          onCancel={() => { setConfirmingExit(false); commands.current?.focus("exit-role"); }}
        /> : null}
      </Card.Body>
    </Card> : !selected ? <div className={styles.discovery}>
      <div className={styles.sectionHeading}><div><h2 className={styles.focusHeading} tabIndex={-1} ref={directoryHeading}>{t("discoveryTitle")}</h2><Typography.Text tone="muted">{t("discoveryHint")}</Typography.Text></div><Badge status="neutral">{t("roleCount", { count: roles.length })}</Badge></div>
      <ul className={styles.roleList}>
        {roles.map((role) => {
          const presented = { ...role, resourceVersion: role.resourceVersion + catalogRevision };
          return <RoleChoice key={role.id} id={role.id} name={role.name} purpose={t(`purposes.${role.purpose}`)}
            status={t("eligible")} maximum={t("maxDuration", { max: role.maxMinutes })}
            version={t("resourceVersion", { version: presented.resourceVersion })} action={t("reviewRole")}
            actionLabel={t("reviewRoleNamed", { name: role.name })} onReview={() => selectRole(presented)} buttonRef={reviewButton(role.id)} />;
        })}
      </ul>
      <HelpDisclosure label={t("sessionPermissionsHelp")}>{t("discoveryBoundary")}</HelpDisclosure>
    </div> : null}

    {selected && !activeSession ? <Card variant="plain">
      <Card.Header><div><h2 className={styles.focusHeading} ref={reviewHeading} tabIndex={-1}>{t("reviewTitle")}</h2><Typography.Text tone="muted">{t("reviewHint")}</Typography.Text></div></Card.Header>
      <Card.Body className={styles.reviewBody}>
        <Card.Facts layout="summary" className={styles.reviewFacts}>
          <div><dt>{t("role")}</dt><dd><strong>{selected.name}</strong><span>{selected.id} · {t("resourceVersion", { version: selected.resourceVersion })}</span></dd></div>
          <div><dt>{t("account")}</dt><dd><strong>{account.name}</strong><span>{account.id}</span></dd></div>
          <div><dt>{t("sourceUser")}</dt><dd><strong>{sourceUser.displayName}</strong><span>{sourceUser.id}</span></dd></div>
        </Card.Facts>
        <FormField id={durationId} label={t("duration")} hint={t("durationHint", { max: selected.maxMinutes })}><Select aria-describedby={`${durationId}-hint`} disabled={attemptState !== "idle"} id={durationId} value={duration} options={[15, 30, 60].filter((minutes) => minutes <= selected.maxMinutes).map((minutes) => ({ value: String(minutes), label: t("minutes", { max: minutes }) }))} onValueChange={setDuration} /></FormField>
        <Alert status="warning">{t("unknownOutcome", { id: requestId })}</Alert>

        {attemptState === "denied" ? <Alert className={styles.attempt} status="danger">
          <div><strong>{t("deniedTitle")}</strong><code>iam.authorization.denied</code><span>{t("deniedHint")}</span></div>
          <Button onClick={refreshEligibility} size="small" variant="secondary">{t("refreshEligibility")}</Button>
        </Alert> : null}

        {attemptState === "conflict" ? <Alert className={styles.attempt} status="warning">
          <div><strong>{t("conflictTitle")}</strong><code>iam.state.conflict</code><span>{t("conflictHint")}</span></div>
          <Button onClick={refreshAfterConflict} size="small" variant="secondary">{t("refreshAfterConflict")}</Button>
        </Alert> : null}

        {attemptState === "uncertain" ? <Alert className={styles.attempt} status="warning">
          <div><strong>{t("uncertainTitle")}</strong><span>{t("uncertainHint", { id: requestId })}</span></div>
          <Button onClick={() => setAttemptState("located")} size="small" variant="secondary">{t("queryOriginal")}</Button>
        </Alert> : null}

        {attemptState === "located" ? <Alert className={styles.attempt} status="warning">
          <div><strong>{t("locatedTitle")}</strong><span>{t("locatedHint", { id: `MOCK-RS-${selected.id}` })}</span><span>{t("credentialUnavailable")}</span></div>
          <Button onClick={() => setAttemptState("revoked")} size="small" variant="danger">{t("revokeOriginal")}</Button>
        </Alert> : null}

        {attemptState === "revoked" ? <Alert className={styles.attempt} status="success">
          <div><strong>{t("revokedTitle")}</strong><span>{t("revokedHint")}</span></div>
          <Button onClick={startNewIntent} size="small" variant="secondary">{t("newIntent")}</Button>
        </Alert> : null}

        {attemptState === "idle" ? <div className={styles.reviewActions}><Button onClick={assume}><UserRound aria-hidden="true" />{t("assumePreview")}</Button><Button onClick={() => setSelected(null)} variant="ghost">{t("cancel")}</Button></div> : null}
      </Card.Body>
    </Card> : null}
  </section>;
}
