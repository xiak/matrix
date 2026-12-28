"use client";

import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { useRouter } from "next/navigation";
import { useTranslations } from "next-intl";
import { ChartNoAxesCombined, Fingerprint, History, GitBranch, Layers3, Users, ShieldCheck } from "lucide-react";
import { Alert, App, Brand, Button, FullPageLoader } from "@ui/xiak";
import { AppearanceControls } from "@/preferences/AppearanceControls";
import { uxPreviewEnabled } from "@/infrastructure/runtime/uxPreviewMode";
import { useSession } from "../application/SessionProvider";
import { AccountLoginForm } from "./AccountLoginForm";
import { AuthenticationChallengeForm } from "./AuthenticationChallengeForm";
import { PasswordChangeForm } from "./PasswordChangeForm";
import { EnrollmentRecoveryCodes } from "./EnrollmentRecoveryCodes";
import { AuthenticatorRecoveryForm, isAuthenticatorRecoveryPhase } from "./AuthenticatorRecoveryForm";
import { PreviewMandatoryEnrollment } from "./PreviewMandatoryEnrollment";
import { FirstEnrollmentForm } from "./FirstEnrollmentForm";
import styles from "./LoginRenderer.module.css";

export function SessionRestoreRetry() {
  const session = useSession();
  const t = useTranslations("Auth");
  return <div className={styles.sessionRetry}>
    <Alert status="warning" role="alert">{t("restoreSessionUnavailable")}</Alert>
    <Button onClick={() => void session.restoreSession()}>{t("retrySessionRestore")}</Button>
  </div>;
}

export function LoginRenderer({ returnTo = "/console/" }: { returnTo?: string }) {
  const [previewEnrollmentOpen, setPreviewEnrollmentOpen] = useState(false);
  const pageRef = useRef<HTMLDivElement>(null);
  const redirectedRevision = useRef<number | null>(null);
  const session = useSession();
  const router = useRouter();
  const t = useTranslations("Auth");
  const challenged = session.phase === "challenge-required" || session.phase === "verifying-challenge"
    || session.phase === "challenge-password-required" || session.phase === "changing-challenge-password"
    || session.phase === "challenge-password-outcome-unknown"
    || session.phase === "reauthentication-required";
  const recovering = isAuthenticatorRecoveryPhase(session.phase);
  const challengeId = session.challenge?.challenge.id;
  useLayoutEffect(() => {
    // The login shell owns its scroll layer. Opening a taller ceremony must
    // not inherit the scrolled position of the shorter sign-in card.
    if (previewEnrollmentOpen || challengeId) pageRef.current?.parentElement?.scrollTo?.(0, 0);
  }, [challengeId, previewEnrollmentOpen]);
  // Protected routes replace this boundary in place. Only the standalone
  // sign-in page stays mounted after a successful login or cookie restore.
  useEffect(() => {
    if (session.phase !== "authenticated" || redirectedRevision.current === session.sessionRevision) return;
    redirectedRevision.current = session.sessionRevision;
    router.replace(returnTo, { scroll: false });
  }, [session.phase, session.sessionRevision, router, returnTo]);

  if (session.phase === "restoring" || session.phase === "authenticated") {
    return <FullPageLoader label={t("restoringSession")} />;
  }
  if (session.phase === "restoration-failed") return <main className={styles.sessionBoundary}><SessionRestoreRetry /></main>;

  return <App.Frame><App.Background /><App.Layers><App.Layer>
    <div className={styles.page} ref={pageRef}>
      <header className={styles.header}>
        <Brand className={styles.mobileBrand} />
        <span className={styles.platformLabel}>{t("platform")}</span>
        <AppearanceControls />
      </header>
      <main className={styles.main}>
        <section aria-labelledby="brand-message" className={styles.brandPanel}>
          <Brand className={styles.signature} variant="signature" />
          <p className={styles.headline} id="brand-message">{t("headline")}<span>{t("headlineAccent")}</span></p>
          <p className={styles.lead}>{t(uxPreviewEnabled ? "lead" : "productionLead")}</p>
          <div className={styles.capabilities}>
            {uxPreviewEnabled ? <>
              <span><Layers3 aria-hidden="true" />{t("infrastructure")}</span>
              <span><GitBranch aria-hidden="true" />{t("delivery")}</span>
              <span><ChartNoAxesCombined aria-hidden="true" />{t("observability")}</span>
            </> : <>
              <span><Fingerprint aria-hidden="true" />{t("identity")}</span>
              <span><Users aria-hidden="true" />{t("access")}</span>
              <span><History aria-hidden="true" />{t("audit")}</span>
            </>}
          </div>
        </section>
        <section aria-label={t("region")} className={styles.loginCard}>
          {session.signInNotice?.kind === "SECURITY_SETTINGS_UPDATED" ? <div className={styles.signInNotice}>
            <Alert status="info" role="status"><strong>{t("securitySettingsSignInTitle")}</strong><p>{t("securitySettingsSignInHint")}</p><p>{t("originalRequestId")} <code>{session.signInNotice.requestId}</code></p></Alert>
          </div> : null}
          {uxPreviewEnabled && previewEnrollmentOpen && session.phase === "anonymous"
            ? <PreviewMandatoryEnrollment onClose={() => setPreviewEnrollmentOpen(false)} />
            : session.phase === "recovery-codes-required" ? <EnrollmentRecoveryCodes />
            : recovering ? <AuthenticatorRecoveryForm />
            : session.phase === "enrollment-required" ? <FirstEnrollmentForm />
            : challenged ? <AuthenticationChallengeForm />
            : session.current ? <PasswordChangeForm />
              : <AccountLoginForm returnTo={returnTo} onPreviewEnrollment={() => setPreviewEnrollmentOpen(true)} />}
          {uxPreviewEnabled ? <p className={styles.securityNote}><ShieldCheck aria-hidden="true" /><span>{t("previewSecurity")}</span></p> : null}
        </section>
      </main>
      <footer className={styles.footer}><span>Matrix Cloud <span aria-hidden="true">/</span> {t("footer")}</span>
        {uxPreviewEnabled ? <span className={styles.environment}><span aria-hidden="true" />{t("previewNote")}</span> : null}
      </footer>
    </div>
  </App.Layer></App.Layers></App.Frame>;
}
