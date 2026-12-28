"use client";

import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode
} from "react";
import { HttpProblem, requestToken } from "@/infrastructure/http/jsonRequest";
import type { AccountIdentity } from "../domain/accounts";
import type {
  AuthenticatorRecovery,
  AuthenticatedSession,
  PendingAuthenticationChallenge,
  PendingAuthenticatorRecovery,
  LoginOutcome,
  SessionPhase
} from "../domain/session";
import type { EnrollmentRecoveryMaterial, FirstEnrollmentProgress } from "../domain/personalSecurity";
import { httpIamRepository } from "../repositories/httpIamRepository";
import type { IamRepository, PasswordRequirementsRequest } from "../repositories/iamRepository";
import { createForegroundSessionTouchReporter } from "./foregroundSessionActivity";
import { OwnSessionsProvider } from "./OwnSessionsProvider";
import { PersonalSecurityProvider } from "./PersonalSecurityProvider";
import { RoleSessionProvider, useEffectiveCredential } from "./RoleSessionProvider";

export type SessionErrorCode = "invalidCredentials" | "invalidLoginFormat" | "tooManyAttempts" | "loginUnavailable" | "federationFailed"
  | "invalidVerificationCode" | "challengeExpired" | "challengeUnavailable"
  | "invalidRecoveryCode" | "recoveryExpired" | "recoveryUnavailable" | "recoveryOutcomeUnknown" | "recoveryNotFound"
  | "invalidCurrentPassword" | "passwordPolicy" | "passwordConflict" | "passwordUnavailable" | "logoutUnavailable"
  | "enrollmentUnavailable" | "enrollmentContactInvalid" | "enrollmentFactorInvalid" | "enrollmentOutcomeUnknown";

export type SessionSignInNotice = {
  kind: "SECURITY_SETTINGS_UPDATED";
  requestId: string;
};

type SessionContextValue = {
  phase: SessionPhase;
  current: AuthenticatedSession | null;
  sessionRevision: number;
  takeRestoredIdentity(credential: string | null): AccountIdentity | undefined;
  challenge: PendingAuthenticationChallenge | null;
  authenticatorRecovery: PendingAuthenticatorRecovery | null;
  enrollmentRecovery: EnrollmentRecoveryMaterial | null;
  firstEnrollment: FirstEnrollmentProgress | null;
  reauthenticationReason: "PASSWORD" | "ENROLLMENT_PASSWORD" | "FACTOR" | "FACTOR_REMOVED" | null;
  signInNotice: SessionSignInNotice | null;
  error: SessionErrorCode | null;
  clearError(): void;
  restoreSession(): Promise<void>;
  startFederation?: (accountId: string, providerId: string) => Promise<void>;
  login(loginName: string, password: string): Promise<LoginOutcome | null>;
  verifyAuthenticationChallenge(code: string): Promise<LoginOutcome | null>;
  enterAuthenticatorRecovery(): boolean;
  startAuthenticatorRecovery(recoveryCode: string): Promise<boolean>;
  confirmAuthenticatorRecovery(code: string): Promise<boolean>;
  inspectAuthenticatorRecovery(): Promise<AuthenticatorRecovery | null>;
  restartAuthenticatorRecovery(): boolean;
  leaveAuthenticatorRecovery(): void;
  changeChallengePassword(newPassword: string): Promise<boolean>;
  startFirstEnrollmentContact(email: string): Promise<boolean>;
  confirmFirstEnrollmentContact(code: string): Promise<boolean>;
  startFirstEnrollmentFactor(): Promise<boolean>;
  confirmFirstEnrollmentFactor(code: string): Promise<boolean>;
  cancelAuthenticationChallenge(): void;
  acknowledgeReauthentication(): void;
  acknowledgeEnrollmentRecovery(): void;
  passwordChange: { identity: string; state: "idle" | "pending" | "outcome-unknown" };
  changePassword(currentPassword: string, newPassword: string, revokeOtherSessions?: boolean): Promise<boolean>;
  logout(): Promise<boolean>;
  isCurrentSession(expectedCredential: string, expectedRevision: number): boolean;
  expire(expectedCredential: string, expectedSessionRevision?: number, notice?: SessionSignInNotice): boolean;
};

type CredentialContextValue = {
  readPasswordRequirements: IamRepository["readPasswordRequirements"];
  credential: string | null;
};

const SessionContext = createContext<SessionContextValue | null>(null);
const CredentialContext = createContext<CredentialContextValue | null>(null);

function authenticationError(error: unknown): SessionErrorCode {
  if (error instanceof HttpProblem && error.status === 401) {
    return "invalidCredentials";
  }
  if (error instanceof HttpProblem && error.status === 422 && error.code === "iam.argument.invalid") {
    return "invalidLoginFormat";
  }
  if (error instanceof HttpProblem && error.status === 429) {
    return "tooManyAttempts";
  }
  return "loginUnavailable";
}

function passwordChangeError(error: unknown): SessionErrorCode {
  if (error instanceof HttpProblem && error.status === 401) {
    return "invalidCurrentPassword";
  }
  if (error instanceof HttpProblem && error.status === 422) {
    return "passwordPolicy";
  }
  if (error instanceof HttpProblem && error.status === 409) {
    return "passwordConflict";
  }
  return "passwordUnavailable";
}

function challengeError(error: unknown): SessionErrorCode {
  if (error instanceof HttpProblem && error.status === 401) return "invalidVerificationCode";
  if (error instanceof HttpProblem && (error.status === 403 || error.status === 409)) return "challengeExpired";
  return "challengeUnavailable";
}

function challengePasswordError(error: unknown): SessionErrorCode {
  if (error instanceof HttpProblem && (error.status === 401 || error.status === 403 || error.status === 409)) {
    return "challengeExpired";
  }
  if (error instanceof HttpProblem && error.status === 422) return "passwordPolicy";
  return "passwordUnavailable";
}

function knownAuthenticationRejection(error: unknown): error is HttpProblem {
  return error instanceof HttpProblem && [400, 401, 403, 409, 413, 415, 422, 429].includes(error.status);
}

function recoveryStartError(error: HttpProblem): SessionErrorCode {
  if (error.status === 401) return "invalidRecoveryCode";
  if (error.status === 403 || error.status === 409) return "recoveryExpired";
  return "recoveryUnavailable";
}

export function SessionProvider({
  children,
  repository = httpIamRepository
}: {
  children: ReactNode;
  repository?: IamRepository;
}) {
  const [phase, setPhase] = useState<SessionPhase>(repository.restoreSession ? "restoring" : "anonymous");
  const [current, setCurrent] = useState<AuthenticatedSession | null>(null);
  const [challenge, setChallenge] = useState<PendingAuthenticationChallenge | null>(null);
  const [authenticatorRecovery, setAuthenticatorRecovery] = useState<PendingAuthenticatorRecovery | null>(null);
  const [enrollmentRecovery, setEnrollmentRecovery] = useState<EnrollmentRecoveryMaterial | null>(null);
  const [firstEnrollment, setFirstEnrollment] = useState<FirstEnrollmentProgress | null>(null);
  const [reauthenticationReason, setReauthenticationReason] = useState<"PASSWORD" | "ENROLLMENT_PASSWORD" | "FACTOR" | "FACTOR_REMOVED" | null>(null);
  const [signInNotice, setSignInNotice] = useState<SessionSignInNotice | null>(null);
  const [credential, setCredential] = useState<string | null>(null);
  const [sessionRevision, setSessionRevision] = useState(0);
  const credentialRef = useRef<string | null>(null);
  const browserChannel = useRef<BroadcastChannel | null>(null);
  const challengeRef = useRef<PendingAuthenticationChallenge | null>(null);
  const authenticatorRecoveryRef = useRef<PendingAuthenticatorRecovery | null>(null);
  const authenticationRevisionRef = useRef(0);
  const restoredIdentity = useRef<{ revision: number; href: string; identity: AccountIdentity; received: number } | null>(null);
  // Single handoff to the initial console mount. A slow role restoration,
  // navigation, logout or different effective credential requires a fresh read.
  const takeRestoredIdentity = useCallback((expected: string | null) => {
    const entry = restoredIdentity.current;
    restoredIdentity.current = null;
    if (entry && expected && expected === credentialRef.current && entry.revision === authenticationRevisionRef.current &&
        entry.href === window.location.href && performance.now() - entry.received < 1000) return entry.identity;
  }, []);
  const firstEnrollmentOperationRef = useRef<number | null>(null);
  const [error, setError] = useState<SessionErrorCode | null>(null);
  const clearError = useCallback(() => { setError(null); }, []);
  const passwordOwner = useMemo(() => ({ repository, sessionRevision, authenticated: credential !== null, identity: requestToken("ui-password-view-") }), [repository, credential, sessionRevision]);
  const currentPasswordOwner = useRef<typeof passwordOwner | null>(passwordOwner);
  useLayoutEffect(() => { currentPasswordOwner.current = passwordOwner; return () => { currentPasswordOwner.current = null; }; }, [passwordOwner]);
  type PasswordAttempt = { owner: typeof passwordOwner; state: "pending" | "outcome-unknown" };
  const passwordAttemptRef = useRef<PasswordAttempt | null>(null);
  const [passwordAttempt, setPasswordAttempt] = useState<PasswordAttempt | null>(null);
  const passwordChange = useMemo(() => ({ identity: passwordOwner.identity,
    state: passwordAttempt?.owner.sessionRevision === passwordOwner.sessionRevision && passwordOwner.authenticated
      ? passwordAttempt.owner === passwordOwner ? passwordAttempt.state : "outcome-unknown" as const : "idle" as const }), [passwordAttempt, passwordOwner]);

  const replaceChallenge = useCallback((next: PendingAuthenticationChallenge | null) => {
    challengeRef.current = next;
    setChallenge(next);
  }, []);

  const replaceAuthenticatorRecovery = useCallback((next: PendingAuthenticatorRecovery | null) => {
    authenticatorRecoveryRef.current = next;
    setAuthenticatorRecovery(next);
  }, []);

  const forget = useCallback((notice: SessionSignInNotice | null = null) => {
    authenticationRevisionRef.current += 1;
    restoredIdentity.current = null;
    firstEnrollmentOperationRef.current = null;
    credentialRef.current = null;
    passwordAttemptRef.current = null;
    setPasswordAttempt(null);
    setCredential(null);
    setCurrent(null);
    replaceChallenge(null);
    replaceAuthenticatorRecovery(null);
    setEnrollmentRecovery(null);
    setFirstEnrollment(null);
    setReauthenticationReason(null);
    setSignInNotice(notice);
    setError(null);
    setPhase("anonymous");
  }, [replaceAuthenticatorRecovery, replaceChallenge]);

  const announceBrowserSession = useCallback((type: "signed-in" | "signed-out", reference: string) => {
    if (!/^mxb1\.s\.[0-9a-f]{64}$/.test(reference)) return;
    try { browserChannel.current?.postMessage({ type, reference }); } catch { /* IAM remains authoritative when tab messaging is unavailable. */ }
  }, []);

  useEffect(() => {
    if (!repository.restoreSession || typeof BroadcastChannel === "undefined") return;
    let channel: BroadcastChannel;
    try { channel = new BroadcastChannel("matrix.browser-session"); } catch { return; }
    browserChannel.current = channel;
    channel.onmessage = ({ data }: MessageEvent<unknown>) => {
      if (!data || typeof data !== "object" || !("reference" in data) || !("type" in data) ||
          typeof data.reference !== "string" || !/^mxb1\.s\.[0-9a-f]{64}$/.test(data.reference)) return;
      const active = credentialRef.current;
      if (!active) return;
      if (data.type === "signed-out" && data.reference === active || data.type === "signed-in" && data.reference !== active) forget();
    };
    return () => { browserChannel.current = null; channel.close(); };
  }, [forget, repository]);

  const restoreSession = useCallback(async () => {
    if (!repository.restoreSession) return;
    forget();
    const revision = authenticationRevisionRef.current;
    setPhase("restoring");
    try {
      const href = window.location.href;
      const restored = await repository.restoreSession(Boolean(repository.federation) || window.location.pathname.startsWith("/console/"));
      if (authenticationRevisionRef.current !== revision) return;
      if (!restored) { setPhase("anonymous"); return; }
      if (restored.identity && !restored.mustChangePassword) {
        restoredIdentity.current = { revision, href, identity: restored.identity, received: performance.now() };
      }
      credentialRef.current = restored.credential;
      setCredential(restored.credential);
      if (restored.identity?.federation) announceBrowserSession("signed-in", restored.credential);
      setCurrent({ loginName: restored.loginName, session: restored.session,
        ...(restored.identity?.federation && { federation: restored.identity.federation }) });
      setSessionRevision(revision);
      setPhase(restored.mustChangePassword ? "password-change-required" : "authenticated");
    } catch {
      if (authenticationRevisionRef.current !== revision) return;
      setPhase("restoration-failed");
    }
  }, [announceBrowserSession, forget, repository]);

  // The first paint is neutral. Schedule the check after mount so React's
  // development effect replay can cancel its first pass before it reaches IAM.
  useEffect(() => {
    if (!repository.restoreSession) return;
    const revision = authenticationRevisionRef.current;
    let disposed = false;
    void Promise.resolve().then(() => {
      if (!disposed && authenticationRevisionRef.current === revision) return restoreSession();
    });
    return () => { disposed = true; authenticationRevisionRef.current += 1; };
  }, [repository, restoreSession]);

  useEffect(() => {
    if (!challenge) return;
    const remaining = Date.parse(challenge.challenge.expiresAt) - Date.now();
    const delay = !Number.isFinite(remaining) || remaining <= 0 ? 0 : Math.min(remaining, 2_147_000_000);
    const timer = window.setTimeout(() => {
      if (challengeRef.current !== challenge) return;
      authenticationRevisionRef.current += 1;
      firstEnrollmentOperationRef.current = null;
      replaceChallenge(null);
      setFirstEnrollment(null);
      if (challenge.challenge.purpose === "RECOVERY") {
        const active = authenticatorRecoveryRef.current;
        if (active) replaceAuthenticatorRecovery({
          loginName: active.loginName,
          requestId: active.requestId,
          state: "MATERIAL_LOST",
          recovery: active.recovery
        });
      }
      setError("challengeExpired");
      setPhase("anonymous");
    }, delay);
    return () => window.clearTimeout(timer);
  }, [challenge, replaceAuthenticatorRecovery, replaceChallenge]);

  const expire = useCallback((expectedCredential: string, expectedSessionRevision?: number, notice?: SessionSignInNotice) => {
    if (credentialRef.current !== expectedCredential ||
        (expectedSessionRevision !== undefined && authenticationRevisionRef.current !== expectedSessionRevision)) return false;
    announceBrowserSession("signed-out", expectedCredential);
    forget(notice ?? null);
    return true;
  }, [announceBrowserSession, forget]);
  const isCurrentSession = useCallback((expectedCredential: string, expectedRevision: number) =>
    credentialRef.current === expectedCredential && authenticationRevisionRef.current === expectedRevision, []);

  useEffect(() => {
    const touchCurrent = repository.sessions?.touchCurrent;
    if (phase !== "authenticated" || !credential || !current || !touchCurrent) return;
    const expectedCredential = credential;
    const expectedRevision = sessionRevision;
    const expectedSession = current.session;
    const reporter = createForegroundSessionTouchReporter({
      expire: () => { expire(expectedCredential, expectedRevision); },
      isCurrent: () => isCurrentSession(expectedCredential, expectedRevision),
      now: () => performance.now(),
      touch: () => touchCurrent(expectedCredential, expectedSession)
    });
    const reportDocumentActivity = (event: Event) => reporter.handle(event, document.visibilityState);
    const reportNavigationActivity = (event: PopStateEvent) => reporter.handle(event, document.visibilityState);
    document.addEventListener("pointerdown", reportDocumentActivity, { capture: true, passive: true });
    document.addEventListener("keydown", reportDocumentActivity, { capture: true });
    window.addEventListener("popstate", reportNavigationActivity, { capture: true, passive: true });
    return () => {
      reporter.dispose();
      document.removeEventListener("pointerdown", reportDocumentActivity, { capture: true });
      document.removeEventListener("keydown", reportDocumentActivity, { capture: true });
      window.removeEventListener("popstate", reportNavigationActivity, { capture: true });
    };
  }, [credential, current, expire, isCurrentSession, phase, repository, sessionRevision]);

  useEffect(() => {
    if (!current) return;
    const remaining = Date.parse(current.session.expiresAt) - Date.now();
    const delay = !Number.isFinite(remaining) || remaining <= 0
      ? 0
      : Math.min(remaining, 2_147_000_000);
    const timer = window.setTimeout(forget, delay);
    return () => window.clearTimeout(timer);
  }, [current, forget]);

  const startFederation = useCallback(async (accountId: string, providerId: string) => {
    if (!repository.federation || phase !== "anonymous" || credentialRef.current) return;
    const revision = ++authenticationRevisionRef.current;
    setPhase("authenticating");
    try {
      const redirect = await repository.federation.start(accountId, providerId);
      if (authenticationRevisionRef.current === revision) window.location.assign(redirect);
    } catch {
      if (authenticationRevisionRef.current !== revision) return;
      setError("federationFailed");
      setPhase("anonymous");
    }
  }, [repository, phase]);

  useEffect(() => {
    function recheck(event: PageTransitionEvent) {
      if (event.persisted) void restoreSession();
    }
    if (!repository.federation) return;
    window.addEventListener("pageshow", recheck);
    return () => window.removeEventListener("pageshow", recheck);
  }, [repository, restoreSession]);

  const login = useCallback(async (loginName: string, password: string) => {
    const authenticationRevision = ++authenticationRevisionRef.current;
    firstEnrollmentOperationRef.current = null;
    replaceChallenge(null);
    setEnrollmentRecovery(null);
    setFirstEnrollment(null);
    setReauthenticationReason(null);
    setPhase("authenticating");
    try {
      const result = await repository.login({ loginName, password });
      if (authenticationRevisionRef.current !== authenticationRevision) return null;
      // Keep the last result visible until this attempt has a result of its own.
      setError(null);
      if (result.outcome === "CHALLENGE_REQUIRED") {
        credentialRef.current = null;
        setCredential(null);
        setCurrent(null);
        replaceChallenge({ loginName, challenge: result.challenge, challengeCredential: result.challengeCredential });
        if (result.challenge.purpose === "ENROLLMENT") {
          if (result.challenge.nextStep === "PASSWORD_CHANGE") {
            setPhase("challenge-password-required");
          } else {
            setFirstEnrollment({ status: repository.authenticationChallenges?.inspectFirstEnrollment ? "INSPECTING" : "UNAVAILABLE",
              busy: false, state: null, verification: null, provisioning: null, enrollmentId: null });
            setPhase("enrollment-required");
          }
          return "challenge-required";
        }
        const pendingRecovery = authenticatorRecoveryRef.current;
        const unresolvedRecovery = pendingRecovery?.loginName === loginName ? pendingRecovery : null;
        setPhase(result.challenge.nextStep === "PASSWORD_CHANGE"
          ? "challenge-password-required"
          : result.challenge.nextStep === "RECOVER"
            ? unresolvedRecovery ? "recovery-result-required" : "recovery-code-required"
            : unresolvedRecovery?.state === "CONFIRM_OUTCOME_UNKNOWN"
              ? "challenge-required"
              : unresolvedRecovery ? "recovery-result-required" : "challenge-required");
        return "challenge-required";
      }
      replaceChallenge(null);
      replaceAuthenticatorRecovery(null);
      credentialRef.current = result.credential;
      setCredential(result.credential);
      announceBrowserSession("signed-in", result.credential);
      setCurrent({ loginName, session: result.session });
      setSignInNotice(null);
      setSessionRevision(authenticationRevision);
      const outcome: LoginOutcome = result.mustChangePassword
        ? "password-change-required"
        : "authenticated";
      setPhase(outcome);
      return outcome;
    } catch (loginError) {
      if (authenticationRevisionRef.current !== authenticationRevision) return null;
      credentialRef.current = null;
      setCredential(null);
      setCurrent(null);
      setError(authenticationError(loginError));
      setPhase("anonymous");
      return null;
    }
  }, [announceBrowserSession, replaceAuthenticatorRecovery, replaceChallenge, repository]);

  useEffect(() => {
    if (!challenge || challenge.challenge.purpose !== "ENROLLMENT" || challenge.challenge.nextStep !== "ENROLLMENT" ||
        phase !== "enrollment-required" || firstEnrollment?.status !== "INSPECTING") return;
    const requestChallenge = challenge;
    const authenticationRevision = authenticationRevisionRef.current;
    const inspect = repository.authenticationChallenges?.inspectFirstEnrollment;
    if (!inspect) return;
    // The challenge id is only a reference. The credential remains in memory
    // and is transmitted only in this restricted request body.
    void inspect({ challengeId: challenge.challenge.id, challengeCredential: challenge.challengeCredential })
      .then((state) => {
        if (authenticationRevisionRef.current !== authenticationRevision || challengeRef.current !== requestChallenge) return;
        if (state.challenge.nextStep !== "ENROLLMENT" || state.challenge.expiresAt !== challenge.challenge.expiresAt ||
            !state.notificationContact) throw new Error("INVALID_IAM_RESPONSE");
        setFirstEnrollment({
          status: state.enrollment ? "MATERIAL_LOST" : state.notificationContact.state === "VERIFIED" ? "TOTP_READY" :
            state.notificationContact.pendingVerificationId ? "OUTCOME_UNKNOWN" : "CONTACT_REQUIRED",
          busy: false, state, verification: null, provisioning: null, enrollmentId: state.enrollment?.id ?? null
        });
      })
      .catch(() => {
        if (authenticationRevisionRef.current !== authenticationRevision || challengeRef.current !== requestChallenge) return;
        setFirstEnrollment((value) => value?.status === "INSPECTING" ? { ...value, status: "UNAVAILABLE" } : value);
        setError("enrollmentUnavailable");
      });
  }, [challenge, firstEnrollment?.status, phase, repository]);

  const verifyAuthenticationChallenge = useCallback(async (code: string) => {
    if (!challenge || challenge.challenge.purpose !== "LOGIN" || challenge.challenge.nextStep !== "TOTP" ||
        (phase !== "challenge-required" && phase !== "verifying-challenge") ||
        !repository.authenticationChallenges) return null;
    const requestChallenge = challenge;
    const authenticationRevision = ++authenticationRevisionRef.current;
    setPhase("verifying-challenge");
    setError(null);
    try {
      const result = await repository.authenticationChallenges.verify({
        challengeId: challenge.challenge.id,
        challengeCredential: challenge.challengeCredential,
        code
      });
      if (authenticationRevisionRef.current !== authenticationRevision || challengeRef.current !== requestChallenge) return null;
      if (result.outcome === "CHALLENGE_REQUIRED") {
        if (result.challenge.nextStep !== "PASSWORD_CHANGE") throw new Error("INVALID_IAM_RESPONSE");
        replaceChallenge({ loginName: challenge.loginName, challenge: result.challenge, challengeCredential: result.challengeCredential });
        setPhase("challenge-password-required");
        return "password-change-required";
      }
      replaceChallenge(null);
      replaceAuthenticatorRecovery(null);
      credentialRef.current = result.credential;
      setCredential(result.credential);
      setCurrent({ loginName: challenge.loginName, session: result.session });
      announceBrowserSession("signed-in", result.credential);
      setSignInNotice(null);
      setSessionRevision(authenticationRevision);
      const outcome: LoginOutcome = result.mustChangePassword ? "password-change-required" : "authenticated";
      setPhase(outcome);
      return outcome;
    } catch (verifyError) {
      if (authenticationRevisionRef.current !== authenticationRevision || challengeRef.current !== requestChallenge) return null;
      setError(challengeError(verifyError));
      setPhase("challenge-required");
      return null;
    }
  }, [announceBrowserSession, challenge, phase, replaceAuthenticatorRecovery, replaceChallenge, repository]);

  const enterAuthenticatorRecovery = useCallback(() => {
    if (!challenge || challenge.challenge.purpose !== "LOGIN" || challenge.challenge.nextStep !== "TOTP" ||
        (phase !== "challenge-required" && phase !== "verifying-challenge")) return false;
    authenticationRevisionRef.current += 1;
    setError(null);
    setPhase("recovery-code-required");
    return true;
  }, [challenge, phase]);

  const startAuthenticatorRecovery = useCallback(async (recoveryCode: string) => {
    if (!challenge || challenge.challenge.purpose !== "LOGIN" ||
        (challenge.challenge.nextStep !== "TOTP" && challenge.challenge.nextStep !== "RECOVER") ||
        phase !== "recovery-code-required" || !repository.authenticationChallenges?.startRecovery) return false;
    const sourceChallenge = challenge;
    const requestId = `ui-authenticator-recovery-${crypto.randomUUID()}`;
    const pending: PendingAuthenticatorRecovery = {
      loginName: challenge.loginName,
      requestId,
      state: "START_OUTCOME_UNKNOWN"
    };
    const authenticationRevision = ++authenticationRevisionRef.current;
    replaceAuthenticatorRecovery(pending);
    setPhase("starting-recovery");
    setError(null);
    try {
      const result = await repository.authenticationChallenges.startRecovery({
        challengeId: challenge.challenge.id,
        challengeCredential: challenge.challengeCredential,
        recoveryCode,
        requestId
      });
      if (authenticationRevisionRef.current !== authenticationRevision || challengeRef.current !== sourceChallenge ||
          authenticatorRecoveryRef.current !== pending) return false;
      const nextRecovery: PendingAuthenticatorRecovery = {
        loginName: challenge.loginName,
        requestId,
        state: "STARTED",
        recovery: result.recovery,
        provisioning: result.provisioning
      };
      replaceAuthenticatorRecovery(nextRecovery);
      replaceChallenge({
        loginName: challenge.loginName,
        challenge: result.challenge,
        challengeCredential: result.challengeCredential
      });
      setPhase("recovery-enrollment-required");
      return true;
    } catch (startError) {
      if (authenticationRevisionRef.current !== authenticationRevision || challengeRef.current !== sourceChallenge ||
          authenticatorRecoveryRef.current !== pending) return false;
      if (knownAuthenticationRejection(startError)) {
        replaceAuthenticatorRecovery(null);
        setError(recoveryStartError(startError));
        setPhase("recovery-code-required");
        return false;
      }
      replaceChallenge(null);
      setError("recoveryOutcomeUnknown");
      setPhase("recovery-start-unknown");
      return false;
    }
  }, [challenge, phase, replaceAuthenticatorRecovery, replaceChallenge, repository]);

  const confirmAuthenticatorRecovery = useCallback(async (code: string) => {
    if (!challenge || challenge.challenge.purpose !== "RECOVERY" || challenge.challenge.nextStep !== "ENROLLMENT" ||
        !authenticatorRecovery || authenticatorRecovery.state !== "STARTED" ||
        phase !== "recovery-enrollment-required" || !repository.authenticationChallenges?.confirmRecovery) return false;
    const recoveryChallenge = challenge;
    const pending = authenticatorRecovery;
    const authenticationRevision = ++authenticationRevisionRef.current;
    setPhase("confirming-recovery");
    setError(null);
    try {
      const result = await repository.authenticationChallenges.confirmRecovery({
        challengeId: challenge.challenge.id,
        challengeCredential: challenge.challengeCredential,
        code,
        requestId: `ui-authenticator-recovery-confirm-${crypto.randomUUID()}`,
        recoveryRequestId: authenticatorRecovery.requestId
      });
      if (authenticationRevisionRef.current !== authenticationRevision || challengeRef.current !== recoveryChallenge ||
          authenticatorRecoveryRef.current !== pending) return false;
      replaceChallenge(null);
      replaceAuthenticatorRecovery(null);
      setEnrollmentRecovery({ enrollmentId: result.recovery.id, recoveryCodes: [...result.recoveryCodes] });
      setReauthenticationReason("FACTOR");
      setPhase("recovery-codes-required");
      return true;
    } catch (confirmError) {
      if (authenticationRevisionRef.current !== authenticationRevision || challengeRef.current !== recoveryChallenge ||
          authenticatorRecoveryRef.current !== pending) return false;
      if (knownAuthenticationRejection(confirmError) && confirmError.status === 401) {
        setError("invalidVerificationCode");
        setPhase("recovery-enrollment-required");
        return false;
      }
      if (knownAuthenticationRejection(confirmError)) {
        replaceChallenge(null);
        replaceAuthenticatorRecovery({
          loginName: pending.loginName,
          requestId: pending.requestId,
          state: "MATERIAL_LOST",
          recovery: pending.recovery
        });
        setError(confirmError.status === 403 || confirmError.status === 409 ? "recoveryExpired" : "recoveryUnavailable");
        setPhase("recovery-start-unknown");
        return false;
      }
      replaceChallenge(null);
      replaceAuthenticatorRecovery({
        loginName: pending.loginName,
        requestId: pending.requestId,
        state: "CONFIRM_OUTCOME_UNKNOWN",
        recovery: pending.recovery
      });
      setError("recoveryOutcomeUnknown");
      setPhase("recovery-confirm-unknown");
      return false;
    }
  }, [authenticatorRecovery, challenge, phase, replaceAuthenticatorRecovery, replaceChallenge, repository]);

  const inspectAuthenticatorRecovery = useCallback(async () => {
    if (!challenge || challenge.challenge.purpose !== "LOGIN" ||
        (challenge.challenge.nextStep !== "TOTP" && challenge.challenge.nextStep !== "RECOVER") ||
        !authenticatorRecovery || phase !== "recovery-result-required" || !repository.authenticationChallenges?.inspectRecovery) return null;
    const inspectionChallenge = challenge;
    const pending = authenticatorRecovery;
    const authenticationRevision = ++authenticationRevisionRef.current;
    setPhase("inspecting-recovery");
    setError(null);
    try {
      const result = await repository.authenticationChallenges.inspectRecovery({
        challengeId: challenge.challenge.id,
        challengeCredential: challenge.challengeCredential,
        requestId: authenticatorRecovery.requestId
      });
      if (authenticationRevisionRef.current !== authenticationRevision || challengeRef.current !== inspectionChallenge ||
          authenticatorRecoveryRef.current !== pending) return null;
      if (result.state === "COMPLETED") {
        replaceChallenge(null);
        replaceAuthenticatorRecovery(null);
        setReauthenticationReason("FACTOR");
        setPhase("reauthentication-required");
      } else if (result.state === "STARTED") {
        replaceAuthenticatorRecovery({
          loginName: pending.loginName,
          requestId: pending.requestId,
          state: "MATERIAL_LOST",
          recovery: result
        });
        setPhase("recovery-start-unknown");
      } else {
        replaceAuthenticatorRecovery({
          loginName: pending.loginName,
          requestId: pending.requestId,
          state: "MATERIAL_LOST",
          recovery: result
        });
        setError("recoveryExpired");
        setPhase("recovery-code-required");
      }
      return result;
    } catch (inspectError) {
      if (authenticationRevisionRef.current !== authenticationRevision || challengeRef.current !== inspectionChallenge ||
          authenticatorRecoveryRef.current !== pending) return null;
      if (inspectError instanceof HttpProblem && inspectError.status === 404) {
        replaceAuthenticatorRecovery({ ...pending, state: "NOT_FOUND" });
        setError("recoveryNotFound");
        setPhase("recovery-start-unknown");
      } else {
        setError("recoveryUnavailable");
        setPhase("recovery-result-required");
      }
      return null;
    }
  }, [authenticatorRecovery, challenge, phase, replaceAuthenticatorRecovery, replaceChallenge, repository]);

  const restartAuthenticatorRecovery = useCallback(() => {
    if (!challenge || challenge.challenge.purpose !== "LOGIN" ||
        (challenge.challenge.nextStep !== "TOTP" && challenge.challenge.nextStep !== "RECOVER")) {
      return false;
    }
    authenticationRevisionRef.current += 1;
    setError(null);
    setPhase("recovery-code-required");
    return true;
  }, [challenge]);

  const leaveAuthenticatorRecovery = useCallback(() => {
    authenticationRevisionRef.current += 1;
    const pending = authenticatorRecoveryRef.current;
    if (pending?.state === "STARTED") {
      replaceAuthenticatorRecovery({
        loginName: pending.loginName,
        requestId: pending.requestId,
        state: "MATERIAL_LOST",
        recovery: pending.recovery
      });
    }
    replaceChallenge(null);
    setError(null);
    setPhase("anonymous");
  }, [replaceAuthenticatorRecovery, replaceChallenge]);

  const changeChallengePassword = useCallback(async (newPassword: string) => {
    if (!challenge || (challenge.challenge.purpose !== "LOGIN" && challenge.challenge.purpose !== "ENROLLMENT") ||
        challenge.challenge.nextStep !== "PASSWORD_CHANGE" ||
        (phase !== "challenge-password-required" && phase !== "changing-challenge-password") ||
        !repository.authenticationChallenges) return false;
    const requestChallenge = challenge;
    const authenticationRevision = ++authenticationRevisionRef.current;
    setPhase("changing-challenge-password");
    setError(null);
    try {
      await repository.authenticationChallenges.changePassword({
        challengeId: challenge.challenge.id,
        challengeCredential: challenge.challengeCredential,
        newPassword
      });
      if (authenticationRevisionRef.current !== authenticationRevision || challengeRef.current !== requestChallenge) return false;
      replaceChallenge(null);
      credentialRef.current = null;
      setCredential(null);
      setCurrent(null);
      setFirstEnrollment(null);
      setReauthenticationReason(requestChallenge.challenge.purpose === "ENROLLMENT" ? "ENROLLMENT_PASSWORD" : "PASSWORD");
      setPhase("reauthentication-required");
      return true;
    } catch (changeError) {
      if (authenticationRevisionRef.current !== authenticationRevision || challengeRef.current !== requestChallenge) return false;
      const knownError = challengePasswordError(changeError);
      if (knownError === "passwordPolicy") {
        setError(knownError);
        setPhase("challenge-password-required");
      } else if (knownError === "challengeExpired") {
        replaceChallenge(null);
        setError(knownError);
        setPhase("anonymous");
      } else {
        // A missing or malformed response cannot prove the write did not commit.
        // The old challenge must never offer another password command.
        replaceChallenge(null);
        setError(null);
        setPhase("challenge-password-outcome-unknown");
      }
      return false;
    }
  }, [challenge, phase, replaceChallenge, repository]);

  const startFirstEnrollmentContact = useCallback(async (email: string) => {
    const start = repository.authenticationChallenges?.startFirstContact;
    if (!challenge || challenge.challenge.purpose !== "ENROLLMENT" || challenge.challenge.nextStep !== "ENROLLMENT" ||
        phase !== "enrollment-required" || firstEnrollment?.status !== "CONTACT_REQUIRED" ||
        firstEnrollment.state?.notificationContact?.state !== "NONE" || !start || firstEnrollmentOperationRef.current !== null) return false;
    const revision = ++authenticationRevisionRef.current;
    firstEnrollmentOperationRef.current = revision;
    const source = challenge;
    const requestId = `ui-first-contact-${crypto.randomUUID()}`;
    setFirstEnrollment({ ...firstEnrollment, busy: true });
    setError(null);
    try {
      const verification = await start({ challengeId: challenge.challenge.id, challengeCredential: challenge.challengeCredential, email, requestId });
      if (authenticationRevisionRef.current !== revision || challengeRef.current !== source) return false;
      if (verification.accountId !== firstEnrollment.state.notificationContact.accountId ||
          verification.userId !== firstEnrollment.state.notificationContact.userId) throw new Error("INVALID_IAM_RESPONSE");
      setFirstEnrollment({ ...firstEnrollment, status: "CONTACT_PENDING", busy: false, verification });
      return true;
    } catch (failure) {
      if (authenticationRevisionRef.current !== revision || challengeRef.current !== source) return false;
      const invalidInput = failure instanceof HttpProblem && (failure.status === 400 || failure.status === 422);
      const noLongerEligible = failure instanceof HttpProblem && [401, 403, 409].includes(failure.status);
      setFirstEnrollment({ ...firstEnrollment, status: invalidInput ? "CONTACT_REQUIRED" : noLongerEligible ? "UNAVAILABLE" : "OUTCOME_UNKNOWN", busy: false });
      setError(invalidInput ? "enrollmentContactInvalid" : noLongerEligible ? "enrollmentUnavailable" : "enrollmentOutcomeUnknown");
      return false;
    } finally { if (firstEnrollmentOperationRef.current === revision) firstEnrollmentOperationRef.current = null; }
  }, [challenge, firstEnrollment, phase, repository]);

  const confirmFirstEnrollmentContact = useCallback(async (code: string) => {
    const confirm = repository.authenticationChallenges?.confirmFirstContact;
    const inspect = repository.authenticationChallenges?.inspectFirstEnrollment;
    if (!challenge || challenge.challenge.purpose !== "ENROLLMENT" || challenge.challenge.nextStep !== "ENROLLMENT" ||
        phase !== "enrollment-required" || firstEnrollment?.status !== "CONTACT_PENDING" || !firstEnrollment.verification ||
        !confirm || !inspect || firstEnrollmentOperationRef.current !== null || !/^[0-9]{8}$/.test(code)) return false;
    const revision = ++authenticationRevisionRef.current;
    firstEnrollmentOperationRef.current = revision;
    const source = challenge;
    setFirstEnrollment({ ...firstEnrollment, busy: true });
    setError(null);
    try {
      const confirmed = await confirm({ challengeId: challenge.challenge.id, challengeCredential: challenge.challengeCredential,
        verificationId: firstEnrollment.verification.id, code, requestId: `ui-first-contact-confirm-${crypto.randomUUID()}` });
      if (confirmed.id !== firstEnrollment.verification.id || confirmed.accountId !== firstEnrollment.verification.accountId ||
          confirmed.userId !== firstEnrollment.verification.userId || confirmed.email !== firstEnrollment.verification.email ||
          confirmed.state !== "VERIFIED") throw new Error("INVALID_IAM_RESPONSE");
      const state = await inspect({ challengeId: challenge.challenge.id, challengeCredential: challenge.challengeCredential });
      if (authenticationRevisionRef.current !== revision || challengeRef.current !== source) return false;
      if (state.challenge.nextStep !== "ENROLLMENT" || state.challenge.expiresAt !== challenge.challenge.expiresAt ||
          state.notificationContact?.state !== "VERIFIED" || state.enrollment ||
          state.notificationContact.accountId !== firstEnrollment.verification.accountId ||
          state.notificationContact.userId !== firstEnrollment.verification.userId ||
          state.notificationContact.email !== firstEnrollment.verification.email) throw new Error("INVALID_IAM_RESPONSE");
      setFirstEnrollment({ ...firstEnrollment, status: "TOTP_READY", busy: false, state, verification: null });
      return true;
    } catch (failure) {
      if (authenticationRevisionRef.current !== revision || challengeRef.current !== source) return false;
      const retryableCode = failure instanceof HttpProblem && (failure.status === 401 || failure.status === 422);
      const noLongerEligible = failure instanceof HttpProblem && (failure.status === 403 || failure.status === 409);
      setFirstEnrollment({ ...firstEnrollment, status: retryableCode ? "CONTACT_PENDING" : noLongerEligible ? "UNAVAILABLE" : "OUTCOME_UNKNOWN", busy: false });
      setError(retryableCode ? "enrollmentContactInvalid" : noLongerEligible ? "enrollmentUnavailable" : "enrollmentOutcomeUnknown");
      return false;
    } finally { if (firstEnrollmentOperationRef.current === revision) firstEnrollmentOperationRef.current = null; }
  }, [challenge, firstEnrollment, phase, repository]);

  const startFirstEnrollmentFactor = useCallback(async () => {
    const start = repository.authenticationChallenges?.startFirstTOTP;
    if (!challenge || challenge.challenge.purpose !== "ENROLLMENT" || challenge.challenge.nextStep !== "ENROLLMENT" ||
        phase !== "enrollment-required" || firstEnrollment?.status !== "TOTP_READY" ||
        firstEnrollment.state?.notificationContact?.state !== "VERIFIED" || !start || firstEnrollmentOperationRef.current !== null) return false;
    const revision = ++authenticationRevisionRef.current;
    firstEnrollmentOperationRef.current = revision;
    const source = challenge;
    setFirstEnrollment({ ...firstEnrollment, busy: true });
    setError(null);
    try {
      const result = await start({ challengeId: challenge.challenge.id, challengeCredential: challenge.challengeCredential,
        requestId: `ui-first-factor-${crypto.randomUUID()}` });
      if (authenticationRevisionRef.current !== revision || challengeRef.current !== source) return false;
      if (result.outcome === "EQUAL_REPLAY") {
        setFirstEnrollment({ ...firstEnrollment, status: "MATERIAL_LOST", busy: false, enrollmentId: result.enrollment.id });
        return false;
      }
      if (Date.parse(result.enrollment.expiresAt) > Date.parse(challenge.challenge.expiresAt) || result.enrollment.state !== "PENDING") throw new Error("INVALID_IAM_RESPONSE");
      setFirstEnrollment({ ...firstEnrollment, status: "TOTP_PENDING", busy: false, provisioning: result.provisioning,
        enrollmentId: result.enrollment.id });
      return true;
    } catch (failure) {
      if (authenticationRevisionRef.current !== revision || challengeRef.current !== source) return false;
      const noLongerEligible = failure instanceof HttpProblem && [401, 403, 409].includes(failure.status);
      setFirstEnrollment({ ...firstEnrollment, status: noLongerEligible ? "UNAVAILABLE" : "OUTCOME_UNKNOWN", busy: false });
      setError(noLongerEligible ? "enrollmentUnavailable" : "enrollmentOutcomeUnknown");
      return false;
    } finally { if (firstEnrollmentOperationRef.current === revision) firstEnrollmentOperationRef.current = null; }
  }, [challenge, firstEnrollment, phase, repository]);

  const confirmFirstEnrollmentFactor = useCallback(async (code: string) => {
    const confirm = repository.authenticationChallenges?.confirmFirstTOTP;
    if (!challenge || challenge.challenge.purpose !== "ENROLLMENT" || challenge.challenge.nextStep !== "ENROLLMENT" ||
        phase !== "enrollment-required" || firstEnrollment?.status !== "TOTP_PENDING" ||
        !firstEnrollment.provisioning || !firstEnrollment.enrollmentId || !confirm ||
        firstEnrollmentOperationRef.current !== null || !/^[0-9]{6}$/.test(code)) return false;
    const revision = ++authenticationRevisionRef.current;
    firstEnrollmentOperationRef.current = revision;
    const source = challenge;
    setFirstEnrollment({ ...firstEnrollment, busy: true });
    setError(null);
    try {
      const result = await confirm({ challengeId: challenge.challenge.id, challengeCredential: challenge.challengeCredential,
        enrollmentId: firstEnrollment.enrollmentId, code, requestId: `ui-first-factor-confirm-${crypto.randomUUID()}` });
      if (authenticationRevisionRef.current !== revision || challengeRef.current !== source) return false;
      if (result.enrollment.id !== firstEnrollment.enrollmentId || result.recoveryCodes.length !== 10 ||
          new Set(result.recoveryCodes).size !== 10) throw new Error("INVALID_IAM_RESPONSE");
      replaceChallenge(null);
      setFirstEnrollment(null);
      setEnrollmentRecovery({ enrollmentId: result.enrollment.id, recoveryCodes: [...result.recoveryCodes] });
      setReauthenticationReason("FACTOR");
      setPhase("recovery-codes-required");
      return true;
    } catch (failure) {
      if (authenticationRevisionRef.current !== revision || challengeRef.current !== source) return false;
      const retryableCode = failure instanceof HttpProblem && failure.status === 401;
      const noLongerEligible = failure instanceof HttpProblem && (failure.status === 403 || failure.status === 409);
      setFirstEnrollment({ ...firstEnrollment, status: retryableCode ? "TOTP_PENDING" : noLongerEligible ? "UNAVAILABLE" : "OUTCOME_UNKNOWN", busy: false });
      setError(retryableCode ? "enrollmentFactorInvalid" : noLongerEligible ? "enrollmentUnavailable" : "enrollmentOutcomeUnknown");
      return false;
    } finally { if (firstEnrollmentOperationRef.current === revision) firstEnrollmentOperationRef.current = null; }
  }, [challenge, firstEnrollment, phase, replaceChallenge, repository]);

  const cancelAuthenticationChallenge = useCallback(() => {
    authenticationRevisionRef.current += 1;
    firstEnrollmentOperationRef.current = null;
    replaceChallenge(null);
    setFirstEnrollment(null);
    setError(null);
    setPhase("anonymous");
  }, [replaceChallenge]);

  const acknowledgeReauthentication = useCallback(() => {
    authenticationRevisionRef.current += 1;
    replaceAuthenticatorRecovery(null);
    setError(null);
    setPhase("anonymous");
  }, [replaceAuthenticatorRecovery]);

  const completeEnrollment = useCallback((expectedCredential: string, enrollmentId: string, recoveryCodes: string[]) => {
    if (credentialRef.current !== expectedCredential || recoveryCodes.length !== 10 || new Set(recoveryCodes).size !== 10) return false;
    authenticationRevisionRef.current += 1;
    credentialRef.current = null;
    setCredential(null);
    setCurrent(null);
    replaceChallenge(null);
    setError(null);
    setEnrollmentRecovery({ enrollmentId, recoveryCodes: [...recoveryCodes] });
    setReauthenticationReason("FACTOR");
    setPhase("recovery-codes-required");
    return true;
  }, [replaceChallenge]);

  const acknowledgeEnrollmentRecovery = useCallback(() => {
    authenticationRevisionRef.current += 1;
    setEnrollmentRecovery(null);
    setError(null);
    setPhase("reauthentication-required");
  }, []);

  const completeAuthenticatorRemoval = useCallback((expectedCredential: string) => {
    if (credentialRef.current !== expectedCredential) return false;
    authenticationRevisionRef.current += 1;
    credentialRef.current = null;
    setCredential(null);
    setCurrent(null);
    replaceChallenge(null);
    setEnrollmentRecovery(null);
    setError(null);
    setReauthenticationReason("FACTOR_REMOVED");
    setPhase("reauthentication-required");
    return true;
  }, [replaceChallenge]);

  const changePassword = useCallback(async (
    currentPassword: string,
    newPassword: string,
    revokeOtherSessions = true
  ) => {
    if (!credential || !current || credentialRef.current !== credential || currentPasswordOwner.current !== passwordOwner ||
        (phase !== "password-change-required" && phase !== "authenticated") || typeof revokeOtherSessions !== "boolean" ||
        passwordAttemptRef.current?.owner.sessionRevision === passwordOwner.sessionRevision) {
      return false;
    }
    const required = phase === "password-change-required";
    const authenticationRevision = authenticationRevisionRef.current;
    const attempt: PasswordAttempt = { owner: passwordOwner, state: "pending" };
    passwordAttemptRef.current = attempt; setPasswordAttempt(attempt);
    const ownsReply = () => currentPasswordOwner.current === passwordOwner && passwordAttemptRef.current === attempt &&
      authenticationRevisionRef.current === authenticationRevision && credentialRef.current === credential;
    if (required) setPhase("changing-password");
    setError(null);
    try {
      await repository.changePassword(credential, { currentPassword, newPassword, revokeOtherSessions: required || revokeOtherSessions });
      if (!ownsReply()) return false;
      passwordAttemptRef.current = null; setPasswordAttempt(null);
      if (required) setPhase("authenticated");
      return true;
    } catch (changeError) {
      if (!ownsReply()) return false;
      if (knownAuthenticationRejection(changeError)) { passwordAttemptRef.current = null; setPasswordAttempt(null); }
      else {
        const unknown: PasswordAttempt = { owner: passwordOwner, state: "outcome-unknown" };
        passwordAttemptRef.current = unknown; setPasswordAttempt(unknown);
      }
      setError(passwordChangeError(changeError));
      if (required) setPhase("password-change-required");
      return false;
    }
  }, [credential, current, passwordOwner, phase, repository]);

  const logout = useCallback(async () => {
    if (!credential) {
      forget();
      return true;
    }
    const expectedRevision = authenticationRevisionRef.current;
    const owns = () => isCurrentSession(credential, expectedRevision);
    setPhase("revoking");
    setError(null);
    try {
      if (current?.federation) {
        if (!repository.federation) throw new Error("FEDERATION_UNAVAILABLE");
        const destination = await repository.federation.logout(credential);
        if (!owns()) return false;
        announceBrowserSession("signed-out", credential);
        forget();
        window.location.replace(destination ?? "/console/?sso=local-logout");
        return false;
      }
      await repository.logout(credential);
      if (!owns()) return false;
      announceBrowserSession("signed-out", credential);
      forget();
      return true;
    } catch (logoutError) {
      if (!owns()) return false;
      if (logoutError instanceof HttpProblem && logoutError.status === 401) {
        announceBrowserSession("signed-out", credential);
        forget();
        return true;
      }
      setError("logoutUnavailable");
      setPhase(
        phase === "password-change-required" || phase === "changing-password"
          ? "password-change-required"
          : "authenticated"
      );
      return false;
    }
  }, [announceBrowserSession, credential, current, forget, isCurrentSession, phase, repository]);

  const sessionValue = useMemo<SessionContextValue>(() => ({
    phase,
    current,
    sessionRevision,
    takeRestoredIdentity,
    challenge,
    authenticatorRecovery,
    enrollmentRecovery,
    firstEnrollment,
    reauthenticationReason,
    signInNotice,
    error,
    clearError,
    restoreSession,
    startFederation: repository.federation ? startFederation : undefined,
    login,
    verifyAuthenticationChallenge,
    enterAuthenticatorRecovery,
    startAuthenticatorRecovery,
    confirmAuthenticatorRecovery,
    inspectAuthenticatorRecovery,
    restartAuthenticatorRecovery,
    leaveAuthenticatorRecovery,
    changeChallengePassword,
    startFirstEnrollmentContact,
    confirmFirstEnrollmentContact,
    startFirstEnrollmentFactor,
    confirmFirstEnrollmentFactor,
    cancelAuthenticationChallenge,
    acknowledgeReauthentication,
    acknowledgeEnrollmentRecovery,
    passwordChange,
    changePassword,
    logout,
    isCurrentSession,
    expire
  }), [acknowledgeEnrollmentRecovery, acknowledgeReauthentication, authenticatorRecovery, cancelAuthenticationChallenge, challenge, changeChallengePassword, changePassword, clearError, restoreSession, repository, startFederation, takeRestoredIdentity, confirmAuthenticatorRecovery, confirmFirstEnrollmentContact, confirmFirstEnrollmentFactor, current, enrollmentRecovery, firstEnrollment, reauthenticationReason, signInNotice, enterAuthenticatorRecovery, error, expire, inspectAuthenticatorRecovery, isCurrentSession, leaveAuthenticatorRecovery, login, logout, passwordChange, phase, sessionRevision, restartAuthenticatorRecovery, startAuthenticatorRecovery, startFirstEnrollmentContact, startFirstEnrollmentFactor, verifyAuthenticationChallenge]);
  const credentialValue = useMemo(() => ({
    credential, readPasswordRequirements: repository.readPasswordRequirements, sessionRevision
  }), [credential, repository, sessionRevision]);

  return (
    <CredentialContext.Provider value={credentialValue}>
      <SessionContext.Provider value={sessionValue}>
        <PersonalSecurityProvider repository={repository} credential={credential} current={current} sessionRevision={sessionRevision} isCurrentSession={isCurrentSession} expire={expire} completeEnrollment={completeEnrollment} completeRemoval={completeAuthenticatorRemoval}>
          <OwnSessionsProvider restoring={phase === "restoring"} repository={repository} credential={credential} current={current} expire={expire}>
            <RoleSessionProvider current={current} expireSource={expire} repository={repository} sourceCredential={credential}>
              {children}
            </RoleSessionProvider>
          </OwnSessionsProvider>
        </PersonalSecurityProvider>
      </SessionContext.Provider>
    </CredentialContext.Provider>
  );
}

export function useSession(): SessionContextValue {
  const value = useContext(SessionContext);
  if (!value) throw new Error("useSession must be used inside SessionProvider");
  return value;
}

// Session and challenge credentials stay in the provider. A rule read never
// accepts a password or a login name, even from a caller in another feature.
export function usePasswordRequirementReader() {
  const session = useContext(SessionContext);
  const source = useContext(CredentialContext);
  const effective = useEffectiveCredential();
  const challenge = session?.challenge;
  return useMemo(() => {
    const read = source?.readPasswordRequirements;
    if (!read) return null;
    return (purpose: PasswordRequirementsRequest["purpose"], targetId: string | undefined, signal: AbortSignal) => {
      if (purpose === "challenge") {
        if (!challenge) return null;
        return read({ purpose, challengeId: challenge.challenge.id, challengeCredential: challenge.challengeCredential }, signal);
      }
      const credential = purpose === "self" ? source.credential : effective;
      if (!credential) return null;
      if (purpose === "root-recovery" || purpose === "user-reset") {
        return targetId ? read({ purpose, credential, targetId }, signal) : null;
      }
      return read({ purpose, credential }, signal);
    };
  }, [challenge, effective, source]);
}

export function useSessionCredential(): string | null {
  const value = useContext(CredentialContext);
  if (!value) throw new Error("useSessionCredential must be used inside SessionProvider");
  return value.credential;
}
