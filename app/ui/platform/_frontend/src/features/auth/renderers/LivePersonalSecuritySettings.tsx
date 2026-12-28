"use client";

import { useCallback, useEffect, useId, useRef, useState, type FormEvent } from "react";
import { useFormatter, useTranslations } from "next-intl";
import { KeyRound, Mail, RefreshCcw, Smartphone } from "lucide-react";
import { Alert, HelpDisclosure, Badge, Button, Card, FormField, Input, PasswordInput, Skeleton, Typography } from "@ui/xiak";
import { HttpProblem, requestToken } from "@/infrastructure/http/jsonRequest";
import { NotificationContactPasswordRejected, usePersonalSecurity, type PersonalSecurityClient } from "../application/PersonalSecurityProvider";
import type { AuthenticatorState, NotificationContact, NotificationContactVerification, TOTPEnrollmentStart } from "../domain/personalSecurity";
import { LiveRecoveryCodeRegeneration } from "./LiveRecoveryCodeRegeneration";
import { LiveTOTPManagement } from "./LiveTOTPManagement";
import { AuthenticatorSetupMaterial } from "./AuthenticatorSetupMaterial";
import { LiveNotificationContactReplacement } from "./LiveNotificationContactReplacement";
import { SelfPasswordSettings } from "./PasswordChangeForm";
import styles from "./MfaPreviewExperience.module.css";

type LoadState = "loading" | "ready" | "error";
type FlowError = "load" | "contactStart" | "contactStartAuthentication" | "contactStartUnknown" | "contactInspect"
  | "contactConfirm" | "contactConfirmAuthentication" | "contactConfirmBusy" | "contactConfirmUnknown" | "enrollmentStart" | "enrollmentOutcomeUnknown"
  | "enrollmentInspect" | "enrollmentNotFound" | "enrollmentConfirm" | "cancel" | null;

function localTime(value: string, format: ReturnType<typeof useFormatter>) {
  return format.dateTime(new Date(value), { year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit" });
}

export function LivePersonalSecuritySettings() {
  const client = usePersonalSecurity();
  const scope = client ? `${client.accountId}:${client.userId}:${client.sessionId}:${client.sessionRevision}` : "unavailable";
  return <SessionPersonalSecuritySettings key={scope} client={client} />;
}

function SessionPersonalSecuritySettings({ client }: { client: PersonalSecurityClient | null }) {
  const t = useTranslations("PersonalSecurity");
  const auth = useTranslations("Auth");
  const format = useFormatter();
  const clientRef = useRef(client);
  const clientScope = client ? `${client.accountId}:${client.userId}:${client.sessionId}:${client.sessionRevision}` : null;
  const emailId = useId();
  const contactPasswordId = `${emailId}-password`;
  const contactCodeId = useId();
  const contactCodeRef = useRef<HTMLInputElement>(null);
  const contactPasswordRef = useRef<HTMLInputElement>(null);
  const passwordId = useId();
  const totpCodeId = useId();
  const requestRevision = useRef(0);
  const hasTrustedSecurityState = useRef(false);
  const contactRequest = useRef(requestToken("ui-security-contact-"));
  const contactConfirmRequest = useRef(requestToken("ui-security-contact-confirm-"));
  const enrollmentRequest = useRef(requestToken("ui-totp-enroll-"));
  const enrollmentConfirmRequest = useRef(requestToken("ui-totp-confirm-"));
  const [loadState, setLoadState] = useState<LoadState>(client ? "loading" : "error");
  const [contact, setContact] = useState<NotificationContact | null>(null);
  const [verification, setVerification] = useState<NotificationContactVerification | null>(null);
  const [factor, setFactor] = useState<AuthenticatorState | null>(null);
  const [enrollment, setEnrollment] = useState<TOTPEnrollmentStart | null>(null);
  const [email, setEmail] = useState("");
  const [contactPassword, setContactPassword] = useState("");
  const [contactPasswordIssue, setContactPasswordIssue] = useState(false);
  const [contactStartFrozen, setContactStartFrozen] = useState(false);
  const [contactCode, setContactCode] = useState("");
  const [contactCodeIssue, setContactCodeIssue] = useState<"invalid" | null>(null);
  const [factorPassword, setFactorPassword] = useState("");
  const [totpCode, setTotpCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [contactRefreshing, setContactRefreshing] = useState(false);
  const [error, setError] = useState<FlowError>(null);

  useEffect(() => {
    clientRef.current = client;
  }, [client]);

  const load = useCallback(async () => {
    if (!clientScope) return false;
    const activeClient = clientRef.current;
    if (!activeClient) return false;
    const revision = ++requestRevision.current;
    try {
      const [nextContact, nextFactor] = await Promise.all([activeClient.notificationContact(), activeClient.authenticatorState()]);
      if (revision !== requestRevision.current) return false;
      let nextVerification: NotificationContactVerification | null = null;
      if (nextContact.state === "NONE" && nextContact.pendingVerificationId) {
        nextVerification = await activeClient.notificationVerification(nextContact.pendingVerificationId);
        if (revision !== requestRevision.current) return false;
      }
      setContact(nextContact);
      setVerification(nextVerification?.state === "PENDING" ? nextVerification : null);
      setFactor(nextFactor);
      setError(null);
      setLoadState("ready");
      hasTrustedSecurityState.current = true;
      return true;
    } catch {
      if (revision === requestRevision.current) {
        if (!hasTrustedSecurityState.current) setLoadState("error");
        setError("load");
      }
      return false;
    }
  }, [clientScope]);

  useEffect(() => {
    const timer = window.setTimeout(() => { void load(); }, 0);
    return () => { window.clearTimeout(timer); requestRevision.current += 1; };
  }, [load]);

  async function startContact(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!client) return;
    setBusy(true); setError(null); setContactPasswordIssue(false);
    try {
      const next = await client.startNotificationVerification({ email, password: contactPassword, requestId: contactRequest.current });
      setVerification(next); setContactStartFrozen(false); setContactCode(""); setContactCodeIssue(null);
      contactConfirmRequest.current = requestToken("ui-security-contact-confirm-");
    } catch (failure) {
      if (failure instanceof NotificationContactPasswordRejected) {
        setContactStartFrozen(false); setContactPasswordIssue(true); contactPasswordRef.current?.focus();
      } else if (failure instanceof HttpProblem && failure.status === 401) {
        setContactStartFrozen(false); setError("contactStartAuthentication");
      } else if (!(failure instanceof HttpProblem) || failure.status === 409 || failure.status === 429 || failure.status >= 500) {
        setContactStartFrozen(true); setError("contactStartUnknown");
      } else {
        setContactStartFrozen(false); setError("contactStart");
      }
    }
    finally { setContactPassword(""); setBusy(false); }
  }

  async function confirmContact(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!client || !verification) return;
    setBusy(true); setError(null);
    try {
      const next = await client.confirmNotificationVerification(verification.id, { code: contactCode, requestId: contactConfirmRequest.current });
      setVerification(next); setContactCode(""); setContactCodeIssue(null);
      await load();
    } catch (failure) {
      if (failure instanceof HttpProblem && failure.status === 422 && failure.code === "iam.verification.rejected") {
        setContactCodeIssue("invalid");
      } else if (failure instanceof HttpProblem && failure.status === 401) {
        setError("contactConfirmAuthentication");
      } else if (failure instanceof HttpProblem && failure.status === 429) {
        setError("contactConfirmBusy");
      } else if (!(failure instanceof HttpProblem) || failure.status === 409 || failure.status >= 500) {
        setError("contactConfirmUnknown");
      } else {
        setError("contactConfirm");
      }
      contactCodeRef.current?.focus();
    }
    finally { setContactCode(""); setBusy(false); }
  }

  async function inspectContactVerification() {
    if (!client || !verification) return;
    setContactRefreshing(true); setError(null);
    try {
      const next = await client.notificationVerification(verification.id);
      if (next.state === "PENDING") setVerification(next);
      else await load();
    } catch { setError("contactInspect"); }
    finally { setContactRefreshing(false); }
  }

  async function startEnrollment(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!client || !factor) return;
    setBusy(true); setError(null);
    try {
      const next = await client.startTOTPEnrollment({ requestId: enrollmentRequest.current, password: factorPassword, expectedFactorRevision: factor.factorRevision });
      setEnrollment(next); setFactorPassword(""); setTotpCode("");
      enrollmentConfirmRequest.current = requestToken("ui-totp-confirm-");
    } catch (failure) {
      setError(failure instanceof HttpProblem && [400, 401, 403, 409, 413, 415, 422, 429].includes(failure.status)
        ? "enrollmentStart"
        : "enrollmentOutcomeUnknown");
    }
    finally { setFactorPassword(""); setBusy(false); }
  }

  async function inspectEnrollmentIntent() {
    if (!client?.totpEnrollmentIntent) return;
    setBusy(true); setError(null);
    try {
      const next = await client.totpEnrollmentByRequest(client.totpEnrollmentIntent.requestId);
      setEnrollment({ outcome: "EQUAL_REPLAY", enrollment: next });
    } catch (failure) {
      setError(failure instanceof HttpProblem && failure.status === 404 ? "enrollmentNotFound" : "enrollmentInspect");
    } finally { setBusy(false); }
  }

  async function cancelEnrollment() {
    if (!client || !enrollment) return;
    setBusy(true); setError(null);
    try {
      await client.cancelTOTPEnrollment(enrollment.enrollment.id);
      setEnrollment(null); setTotpCode(""); enrollmentRequest.current = requestToken("ui-totp-enroll-");
      await load();
    } catch { setError("cancel"); }
    finally { setBusy(false); }
  }

  function restartEnrollment() {
    if (client?.totpEnrollmentIntent) client.clearTOTPEnrollmentIntent(client.totpEnrollmentIntent.requestId);
    setEnrollment(null); setTotpCode(""); setError(null);
    enrollmentRequest.current = requestToken("ui-totp-enroll-");
    enrollmentConfirmRequest.current = requestToken("ui-totp-confirm-");
  }

  async function confirmEnrollment(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!client || !enrollment) return;
    setBusy(true); setError(null);
    try {
      await client.confirmTOTPEnrollment(enrollment.enrollment.id, { code: totpCode, requestId: enrollmentConfirmRequest.current });
    } catch { setError("enrollmentConfirm"); setBusy(false); }
  }

  const verified = contact?.state === "VERIFIED";
  const initialEligible = factor?.enrollmentState === "NEVER_BOUND" || factor?.enrollmentState === "REMOVED";
  const deliveryKey = verification ? `delivery.${verification.delivery.state}` as const : null;

  return <section aria-labelledby="live-personal-security" className={styles.securityRoot}>
    <div className={styles.sectionHeading}>
      <div>
        <div className={styles.headingLine}>
          <h2 id="live-personal-security" tabIndex={-1}>{t("title")}</h2>
          <Badge status="success">LIVE</Badge>
        </div>
        <span>{t("hint")}</span>
      </div>
      <HelpDisclosure label={t("personalSettingsHelp")}>{t("boundary")}</HelpDisclosure>
    </div>
    <SelfPasswordSettings />
    {error ? <Alert status="danger">{t(`errors.${error}`)} {error === "load" ? <Button onClick={() => { setLoadState("loading"); setError(null); void load(); }} size="small" variant="ghost"><RefreshCcw aria-hidden="true" />{t("retry")}</Button> : null}</Alert> : null}
    {!client ? <Alert status="warning">{t("unavailable")}</Alert> : null}
    <div className={styles.securityCards}>
      <Card variant="plain">
        <Card.Header description={t("contact.hint")}>
          <Mail className={styles.icon} aria-hidden="true" />
          <Typography.Title as="h3" level={3}>{t("contact.title")}</Typography.Title>
          {loadState === "ready" ? <Badge status={verified ? "success" : verification ? "warning" : "neutral"}>{t(verified ? "contact.verified" : verification ? "contact.pending" : "contact.none")}</Badge> : null}
        </Card.Header>
        <Card.Body className={styles.cardBody}>
          {loadState === "loading" ? <><Skeleton /><Skeleton /></> : null}
          {loadState === "ready" && contact?.state === "VERIFIED" ? <>
            <dl className={styles.facts}><div><dt>{t("contact.address")}</dt><dd>{contact.email}</dd></div><div><dt>{t("contact.verifiedAt")}</dt><dd>{localTime(contact.verifiedAt, format)}</dd></div><div><dt>{t("revision")}</dt><dd>v{contact.resourceVersion}</dd></div></dl>
            {client && factor ? <LiveNotificationContactReplacement client={client} contact={contact} factor={factor} onCommitted={load} /> : null}
          </> : null}
          {loadState === "ready" && contact?.state === "NONE" && !verification ? <form className={styles.form} onSubmit={(event) => void startContact(event)}>
            <HelpDisclosure label={t("contactPurposeHelp")}>{t("contact.firstOnly")}</HelpDisclosure>
            <FormField id={emailId} label={t("contact.address")}><Input autoComplete="email" disabled={contactStartFrozen} id={emailId} inputMode="email" onChange={(event) => { setEmail(event.target.value); contactRequest.current = requestToken("ui-security-contact-"); }} required type="email" value={email} /></FormField>
            <FormField id={contactPasswordId} label={t("currentPassword")} error={contactPasswordIssue ? t("contact.passwordRejected") : undefined}><PasswordInput aria-describedby={contactPasswordIssue ? `${contactPasswordId}-error` : undefined} autoComplete="current-password" capsLockLabel={auth("capsLock")} hideLabel={auth("hidePassword")} id={contactPasswordId} invalid={contactPasswordIssue} onChange={(event) => { setContactPassword(event.target.value); setContactPasswordIssue(false); if (!contactStartFrozen) contactRequest.current = requestToken("ui-security-contact-"); }} ref={contactPasswordRef} required showLabel={auth("showPassword")} value={contactPassword} /></FormField>
            <div className={styles.flowActions}><Button disabled={busy || !email || !contactPassword} type="submit">{busy ? t("saving") : t(contactStartFrozen ? "contact.retryStart" : "contact.send")}</Button></div>
          </form> : null}
          {loadState === "ready" && verification ? <form className={styles.form} onSubmit={(event) => void confirmContact(event)}>
            <Alert status={verification.delivery.state === "FAILED" || verification.delivery.state === "EXPIRED" ? "warning" : "info"}>{t(deliveryKey!)} {t("contact.deliveryMeaning")}</Alert>
            <dl className={styles.facts}><div><dt>{t("contact.address")}</dt><dd>{verification.email}</dd></div><div><dt>{t("contact.expiresAt")}</dt><dd>{localTime(verification.expiresAt, format)}</dd></div><div><dt>{t("contact.attempts")}</dt><dd>{verification.delivery.attempts}</dd></div><div><dt>{t("contact.deliveryUpdatedAt")}</dt><dd>{localTime(verification.delivery.updatedAt, format)}</dd></div></dl>
            <FormField id={contactCodeId} label={t("contact.code")} hint={t("contact.codeHint")} error={contactCodeIssue ? t(`contact.codeErrors.${contactCodeIssue}`) : undefined}><Input aria-describedby={`${contactCodeId}-hint${contactCodeIssue ? ` ${contactCodeId}-error` : ""}`} autoComplete="one-time-code" id={contactCodeId} inputMode="numeric" invalid={Boolean(contactCodeIssue)} maxLength={8} onChange={(event) => { setContactCode(event.target.value.replace(/\D/g, "")); if (contactCodeIssue === "invalid") setContactCodeIssue(null); }} pattern="[0-9]{8}" ref={contactCodeRef} required value={contactCode} /></FormField>
            <div className={styles.flowActions}>
              <Button disabled={busy || contactRefreshing} onClick={() => void inspectContactVerification()} type="button" variant="secondary"><RefreshCcw aria-hidden="true" />{contactRefreshing ? t("contact.refreshingDelivery") : t("contact.refreshDelivery")}</Button>
              <Button disabled={busy || contactRefreshing || contactCode.length !== 8} type="submit">{busy ? t("saving") : t(error === "contactConfirmUnknown" ? "contact.retryConfirm" : "contact.confirm")}</Button>
            </div>
            <p className={styles.boundary}>{t("contact.refreshBoundary")}</p>
          </form> : null}
        </Card.Body>
      </Card>
      <Card variant="plain">
        <Card.Header description={t("factor.hint")}>
          <Smartphone className={styles.icon} aria-hidden="true" />
          <Typography.Title as="h3" level={3}>{t("factor.title")}</Typography.Title>
          {loadState === "ready" && factor ? <Badge status={factor.enrollmentState === "BOUND" ? "success" : factor.enrollmentState === "RECOVERY_REQUIRED" ? "warning" : "neutral"}>{t(`factor.${factor.enrollmentState}`)}</Badge> : null}
        </Card.Header>
        <Card.Body className={styles.cardBody}>
          {loadState === "loading" ? <><Skeleton /><Skeleton /></> : null}
          {loadState === "ready" && factor && client && !enrollment ? <>
            <Card.Facts layout="columns" className={styles.factorFacts}>
              <div><dt>{t("factor.method")}</dt><dd>{t("factor.otpFormat")}</dd></div>
              <div><dt>{t("revision")}</dt><dd>v{factor.factorRevision}</dd></div>
              {factor.factorId && <div><dt>{t("factor.id")}</dt><dd><code>{factor.factorId}</code></dd></div>}
            </Card.Facts>
            {factor.enrollmentState === "REMOVED" ? <Alert status="info">{t("factor.removedHint")}</Alert> : null}
            {initialEligible && !verified ? <Alert status="warning">{t("factor.verifyContactFirst")}</Alert> : null}
            {initialEligible && verified && client.totpEnrollmentIntent ? <div className={styles.form}>
              <Alert status="warning">{t("factor.pendingIntent")}</Alert>
              <dl className={styles.facts}><div><dt>{t("factor.requestId")}</dt><dd><code>{client.totpEnrollmentIntent.requestId}</code></dd></div><div><dt>{t("factor.intentState")}</dt><dd>{t(`factor.intent.${client.totpEnrollmentIntent.state}`)}</dd></div></dl>
              <p className={styles.boundary}>{t("factor.pendingIntentBoundary")}</p>
              <div className={styles.flowActions}><Button disabled={busy} onClick={() => void inspectEnrollmentIntent()} type="button" variant="secondary"><RefreshCcw aria-hidden="true" />{busy ? t("factor.inspecting") : t("factor.inspect")}</Button></div>
            </div> : null}
            {initialEligible && verified && !client.totpEnrollmentIntent ? <form className={styles.form} onSubmit={(event) => void startEnrollment(event)}><Alert>{t("factor.firstOnly")}</Alert><FormField id={passwordId} label={t("currentPassword")}><PasswordInput autoComplete="current-password" capsLockLabel={auth("capsLock")} hideLabel={auth("hidePassword")} id={passwordId} onChange={(event) => { setFactorPassword(event.target.value); enrollmentRequest.current = requestToken("ui-totp-enroll-"); }} required showLabel={auth("showPassword")} value={factorPassword} /></FormField><div className={styles.flowActions}><Button disabled={busy || Boolean(client.totpChangeIntent) || !factorPassword} type="submit"><KeyRound aria-hidden="true" />{busy ? t("saving") : t(factor.enrollmentState === "REMOVED" ? "factor.rebind" : "factor.start")}</Button></div></form> : null}
            {factor.enrollmentState === "BOUND" ? <LiveRecoveryCodeRegeneration key={`${client.sessionId}:${client.sessionRevision}`} factor={factor} /> : null}
            {factor.enrollmentState === "RECOVERY_REQUIRED" ? <Alert status="warning">{t("factor.recoveryUnavailable")}</Alert> : null}
          </> : null}
          {loadState === "ready" && enrollment ? <form className={styles.form} onSubmit={(event) => void confirmEnrollment(event)}>
            <Alert status="warning">{t(enrollment.outcome === "APPLIED" ? "factor.secretWarning" : "factor.replay")}</Alert>
            {enrollment.outcome === "APPLIED" ? <AuthenticatorSetupMaterial provisioning={enrollment.provisioning} /> : null}
            <dl className={styles.facts}><div><dt>{t("factor.enrollmentId")}</dt><dd><code>{enrollment.enrollment.id}</code></dd></div><div><dt>{t("contact.expiresAt")}</dt><dd>{localTime(enrollment.enrollment.expiresAt, format)}</dd></div></dl>
            {enrollment.outcome === "APPLIED" ? <FormField id={totpCodeId} label={t("factor.code")} hint={t("factor.codeHint")}><Input autoComplete="one-time-code" id={totpCodeId} inputMode="numeric" maxLength={6} onChange={(event) => setTotpCode(event.target.value.replace(/\D/g, ""))} pattern="[0-9]{6}" required value={totpCode} /></FormField> : null}
            {enrollment.enrollment.state === "CONFIRMED" ? <Alert status="warning">{t("factor.confirmedElsewhere")}</Alert> : null}
            <div className={styles.flowActions}>
              {enrollment.enrollment.state === "PENDING" ? <Button disabled={busy} onClick={() => void cancelEnrollment()} type="button" variant="ghost">{t("cancel")}</Button> : null}
              {enrollment.enrollment.state === "CANCELLED" || enrollment.enrollment.state === "EXPIRED" ? <Button disabled={busy} onClick={restartEnrollment} type="button" variant="ghost">{t("factor.restart")}</Button> : null}
              {enrollment.outcome === "APPLIED" ? <Button disabled={busy || totpCode.length !== 6} type="submit">{busy ? t("saving") : t("factor.confirm")}</Button> : null}
            </div>
          </form> : null}
        </Card.Body>
      </Card>
      {loadState === "ready" && factor ? <LiveTOTPManagement factor={factor} onCommitted={load} /> : null}
    </div>
  </section>;
}
