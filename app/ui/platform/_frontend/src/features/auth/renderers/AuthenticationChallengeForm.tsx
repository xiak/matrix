"use client";

import { useId, useLayoutEffect, useRef, useState, type FormEvent } from "react";
import { useLocale, useTranslations } from "next-intl";
import { ArrowLeft, ArrowRight, CheckCircle2, ShieldCheck } from "lucide-react";
import { Alert, Button, FormField, Input, PasswordInput } from "@ui/xiak";
import { uxPreviewEnabled } from "@/infrastructure/runtime/uxPreviewMode";
import { useSession } from "../application/SessionProvider";
import { previewTotpCode } from "../domain/accessWorkspace";
import { checkNewPassword } from "../domain/passwordEntry";
import { usePasswordRequirements } from "../application/usePasswordRequirements";
import { NewPasswordField } from "./NewPasswordField";
import { previewPersonalMfaSnapshot } from "../repositories/previewIamRepository";
import styles from "./LoginRenderer.module.css";

export function AuthenticationChallengeForm() {
  const session = useSession();
  const t = useTranslations("Auth");
  const locale = useLocale();
  const inputId = useId();
  const [code, setCode] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const policy = usePasswordRequirements(session.phase === "challenge-password-required" || session.phase === "changing-challenge-password" ? "challenge" : null);
  const [confirmedPassword, setConfirmedPassword] = useState("");
  const [mismatch, setMismatch] = useState(false);
  const [invalidProductBounds, setInvalidProductBounds] = useState(false);
  const challenge = session.challenge;
  const newInput = useRef<HTMLInputElement>(null);
  const heading = useRef<HTMLHeadingElement>(null);
  const focusStage = session.phase === "reauthentication-required" ? "complete" : session.phase === "challenge-password-outcome-unknown" ? "unknown" : session.phase === "challenge-password-required" || session.phase === "changing-challenge-password" ? "password" : challenge ? "code" : "none";
  useLayoutEffect(() => { heading.current?.focus({ preventScroll: true }); }, [focusStage, challenge?.challenge.id]);

  if (session.phase === "challenge-password-outcome-unknown") {
    return <div className={styles.challengeCompletion}>
      <div className={styles.cardHeading}>
        <h1 ref={heading} tabIndex={-1}>{t("challengePasswordUnknownTitle")}</h1>
      </div>
      <Alert role="alert" status="warning">{t("challengePasswordUnknownHint")}</Alert>
      <Button block onClick={session.cancelAuthenticationChallenge} size="large">
        {t("returnToSignIn")}<ArrowRight aria-hidden="true" />
      </Button>
    </div>;
  }

  if (session.phase === "reauthentication-required") {
    return <div className={styles.challengeCompletion}>
      <CheckCircle2 aria-hidden="true" />
      <div className={styles.cardHeading}>
        <h1 ref={heading} tabIndex={-1}>{t(session.reauthenticationReason === "FACTOR_REMOVED" ? "factorRemoved" : session.reauthenticationReason === "FACTOR" ? "enrollmentCompleted" : "challengePasswordChanged")}</h1>
        <p>{t(session.reauthenticationReason === "ENROLLMENT_PASSWORD" ? "enrollmentPasswordReauthenticateHint" :
          session.reauthenticationReason === "FACTOR_REMOVED" ? "factorRemovedReauthenticateHint" : session.reauthenticationReason === "FACTOR" ? "enrollmentReauthenticateHint" : "challengeReauthenticateHint")}</p>
      </div>
      <Button block onClick={session.acknowledgeReauthentication} size="large">
        {t("returnToSignIn")}<ArrowRight aria-hidden="true" />
      </Button>
    </div>;
  }

  if (!challenge) return null;
  const changingPassword = session.phase === "challenge-password-required" || session.phase === "changing-challenge-password";
  const busy = session.phase === "verifying-challenge" || session.phase === "changing-challenge-password";
  const expiresAt = new Intl.DateTimeFormat(locale, { hour: "2-digit", minute: "2-digit" }).format(new Date(challenge.challenge.expiresAt));

  async function verify(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy || code.length !== 6) return;
    await session.verifyAuthenticationChallenge(code);
    setCode("");
  }

  async function savePassword(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    if (!checkNewPassword(newPassword, policy.rules).valid) { setInvalidProductBounds(true); newInput.current?.focus(); return; }
    if (newPassword !== confirmedPassword) {
      setMismatch(true);
      return;
    }
    if (await session.changeChallengePassword(newPassword)) {
      setNewPassword("");
      setConfirmedPassword("");
    }
  }

  return <>
    <div className={styles.cardHeading}>
      <span className={styles.challengeIcon}><ShieldCheck aria-hidden="true" /></span>
      <h1 ref={heading} tabIndex={-1}>{t(changingPassword && challenge.challenge.purpose === "ENROLLMENT" ? "enrollmentPasswordTitle" : changingPassword ? "challengePasswordTitle" : "challengeTitle")}</h1>
      <p>{t(changingPassword && challenge.challenge.purpose === "ENROLLMENT" ? "enrollmentPasswordHint" : changingPassword ? "challengePasswordHint" : "challengeHint", { time: expiresAt })}</p>
    </div>
    <div className={styles.challengeIdentity}>
      <span>{t("signingInAs")}</span>
      <strong>{challenge.loginName}</strong>
    </div>
    <Alert status="warning">{t(changingPassword ? "challengePasswordBoundary" : "challengeBoundary")}</Alert>
    {changingPassword ? <form aria-busy={busy} className={styles.form} onSubmit={savePassword}>
      <NewPasswordField id={`${inputId}-new`} label={t("newPassword")} policy={policy} inputRef={newInput}
        name="newPassword" disabled={busy} value={newPassword} attempted={invalidProductBounds}
        onChange={value => { setNewPassword(value); setMismatch(false); setInvalidProductBounds(false); }} />
      <FormField id={`${inputId}-confirm`} label={t("confirmPassword")}>
        <PasswordInput autoComplete="new-password" capsLockLabel={t("capsLock")} disabled={busy} hideLabel={t("hidePassword")}
          id={`${inputId}-confirm`} onChange={(event) => { setConfirmedPassword(event.target.value); setMismatch(false); }}
          required showLabel={t("showPassword")} value={confirmedPassword} />
      </FormField>
      {mismatch ? <Alert status="danger">{t("errors.passwordMismatch")}</Alert> : null}
      {session.error ? <Alert status="danger">{t(`errors.${session.error}`)}</Alert> : null}
      <Button block disabled={busy || !newPassword || !confirmedPassword} size="large" type="submit" loading={busy}>
        {t(busy ? "changingChallengePassword" : "changeChallengePassword")}
      </Button>
    </form> : <form aria-busy={busy} className={styles.form} onSubmit={verify}>
      <FormField id={inputId} label={t("verificationCode")} hint={t("verificationHint")}>
        <Input autoComplete="one-time-code" controlSize="large" disabled={busy} id={inputId} inputMode="numeric" maxLength={6}
          onChange={(event) => { setCode(event.target.value.replace(/\D/g, "")); session.clearError(); }} pattern="[0-9]{6}" required value={code} />
      </FormField>
      {uxPreviewEnabled ? <p className={styles.previewChallengeHint}>{t("previewChallengeHint", { code: previewTotpCode(previewPersonalMfaSnapshot()) })}</p> : null}
      {session.error ? <Alert status="danger">{t(`errors.${session.error}`)}</Alert> : null}
      <Button block disabled={busy || code.length !== 6} size="large" type="submit" loading={busy}>
        {t(busy ? "verifyingCode" : "verifyCode")}{!busy ? <ArrowRight aria-hidden="true" /> : null}
      </Button>
      <Button block disabled={busy} onClick={session.enterAuthenticatorRecovery} type="button" variant="secondary">
        {t("cannotUseAuthenticator")}
      </Button>
    </form>}
    <Button block disabled={busy} onClick={session.cancelAuthenticationChallenge} variant="ghost">
      <ArrowLeft aria-hidden="true" />{t("returnToSignIn")}
    </Button>
  </>;
}
