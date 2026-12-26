import { useState } from "react";
import { act, cleanup, fireEvent, render, renderHook, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { HttpProblem } from "@/infrastructure/http/jsonRequest";
import type { LoginResult } from "../domain/session";
import type { EnrollmentChallengeState, RecoveryCodeRegenerationResponse } from "../domain/personalSecurity";
import type { IamRepository, StartAuthenticatorRecoveryCommand } from "../repositories/iamRepository";
import { SessionProvider, useSession } from "./SessionProvider";
import { usePersonalSecurity } from "./PersonalSecurityProvider";

const secretCredential = "must-not-enter-browser-storage-or-dom";

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((promiseResolve, promiseReject) => {
    resolve = promiseResolve;
    reject = promiseReject;
  });
  return { promise, reject, resolve };
}

function Probe() {
  const session = useSession();
  const security = usePersonalSecurity();
  const [returnedCodes, setReturnedCodes] = useState<string[]>([]);
  const [passwordResult, setPasswordResult] = useState<boolean | null>(null);
  return (
    <div>
      <span data-testid="phase">{session.phase}</span>
      <button onClick={() => void session.restoreSession()} type="button">restore</button>
      <span data-testid="principal">{session.current?.loginName ?? "none"}</span>
      <span data-testid="challenge">{session.challenge?.challenge.nextStep ?? "none"}</span>
      <span data-testid="error">{session.error ?? "none"}</span>
      <span data-testid="password-state">{session.passwordChange.state}</span>
      <span data-testid="password-result">{String(passwordResult)}</span>
      <span data-testid="recovery">{session.enrollmentRecovery?.recoveryCodes.join("|") ?? "none"}</span>
      <span data-testid="first-enrollment">{session.firstEnrollment?.status ?? "none"}</span>
      <span data-testid="authenticator-recovery">{session.authenticatorRecovery?.state ?? "none"}</span>
      <span data-testid="reauthentication-reason">{session.reauthenticationReason ?? "none"}</span>
      <span data-testid="sign-in-notice">{session.signInNotice ? `${session.signInNotice.kind}:${session.signInNotice.requestId}` : "none"}</span>
      <span data-testid="code-regeneration">{security?.recoveryCodeRegenerationIntent?.state ?? "none"}</span>
      <span data-testid="returned-codes">{returnedCodes.join("|") || "none"}</span>
      <button onClick={() => void session.login("admin", "password")} type="button">login</button>
      <button onClick={() => void session.login("bravo", "password")} type="button">login-b</button>
      <button
        onClick={() => void session.changePassword("Initial-Admin-Password-49!", "Changed-Admin-Password-73!").then(setPasswordResult)}
        type="button"
      >change</button>
      <button onClick={() => void session.changePassword("Initial-Admin-Password-49!", "Changed-Admin-Password-73!", false).then(setPasswordResult)} type="button">change-retain</button>
      <button onClick={() => void session.logout()} type="button">logout</button>
      <button onClick={() => void session.verifyAuthenticationChallenge("123456")} type="button">verify</button>
      <button onClick={session.enterAuthenticatorRecovery} type="button">enter-recovery</button>
      <button onClick={() => void session.startAuthenticatorRecovery("RECOVERY-ONE")} type="button">start-recovery</button>
      <button onClick={() => void session.confirmAuthenticatorRecovery("654321")} type="button">confirm-recovery</button>
      <button onClick={() => void session.inspectAuthenticatorRecovery()} type="button">inspect-recovery</button>
      <button onClick={session.restartAuthenticatorRecovery} type="button">restart-recovery</button>
      <button onClick={session.leaveAuthenticatorRecovery} type="button">leave-recovery</button>
      <button onClick={() => void session.changeChallengePassword("Changed-Admin-Password-73!")} type="button">challenge-change</button>
      <button onClick={session.acknowledgeReauthentication} type="button">acknowledge</button>
      <button onClick={session.acknowledgeEnrollmentRecovery} type="button">acknowledge-recovery</button>
      {security ? <button onClick={() => void security.confirmTOTPEnrollment("enrollment-one", { requestId: "confirm-one", code: "123456" })} type="button">confirm-enrollment</button> : null}
      {security ? <button onClick={() => void security.startRecoveryCodeRegeneration({ requestId: "regenerate-one", factorId: "factor-one", expectedFactorRevision: 2 })} type="button">start-code-regeneration</button> : null}
      {security ? <button onClick={() => void security.startRecoveryCodeRegeneration({ requestId: "regenerate-two", factorId: "factor-two", expectedFactorRevision: 2 })} type="button">start-code-regeneration-b</button> : null}
      {security ? <button onClick={() => void security.verifyRecoveryCodeStepUp({ requestId: "verify-one", password: "password", code: "123456" })} type="button">verify-code-regeneration</button> : null}
      {security ? <button onClick={() => void security.regenerateRecoveryCodes().catch(() => undefined)} type="button">regenerate-codes</button> : null}
      {security ? <button onClick={() => void security.regenerateRecoveryCodes().then((result) => setReturnedCodes(result.outcome === "APPLIED" ? result.recoveryCodes : [])).catch(() => undefined)} type="button">capture-regenerated-codes</button> : null}
      {security ? <button onClick={() => void security.inspectRecoveryCodeRegeneration()} type="button">inspect-code-regeneration</button> : null}
      {security?.recoveryCodeRegenerationIntent ? <button onClick={() => security.clearRecoveryCodeRegenerationIntent(security.recoveryCodeRegenerationIntent!.requestId)} type="button">clear-code-regeneration</button> : null}
      <button onClick={session.cancelAuthenticationChallenge} type="button">cancel-challenge</button>
      <button onClick={() => session.expire(secretCredential)} type="button">expire</button>
      <button onClick={() => session.expire(secretCredential, session.sessionRevision, { kind: "SECURITY_SETTINGS_UPDATED", requestId: "settings-change-one" })} type="button">expire-after-settings</button>
    </div>
  );
}

function repository({
  mustChangePassword = false,
  logoutFailure = false,
  passwordFailure = false
}: {
  mustChangePassword?: boolean;
  logoutFailure?: boolean;
  passwordFailure?: boolean;
} = {}): IamRepository {
  return {
    async login() {
      return {
        outcome: "AUTHENTICATED",
        credential: secretCredential,
        mustChangePassword,
        session: {
          id: "session-test",
          organizationId: "organization-test",
          principalId: "principal-test",
          status: "ACTIVE",
          issuedAt: "2026-08-26T12:00:00Z",
          expiresAt: "2099-08-26T20:00:00Z"
        }
      };
    },
    async changePassword() {
      if (passwordFailure) throw new Error("unavailable");
    },
    async logout() {
      if (logoutFailure) throw new Error("unavailable");
    }
  };
}

afterEach(() => {
  vi.useRealTimers();
  cleanup();
  localStorage.clear();
  sessionStorage.clear();
});

describe("SessionProvider", () => {
  it("restores a federated user and never falls back to password logout when federation is unavailable", async () => {
    const repo = repository();
    const result = await repo.login({ loginName: "member", password: "synthetic" });
    if (result.outcome !== "AUTHENTICATED") throw new Error("fixture");
    const { principalId: id, organizationId: accountId } = result.session;
    const federation = { protocol: "SAML" as const, providerId: "enterprise" };
    repo.restoreSession = vi.fn(async () => ({ ...result, loginName: "member", identity: {
      federation, identityKind: "USER" as const, capabilities: [], policySources: [],
      account: { id: accountId, displayName: "Company", status: "ACTIVE" as const, resourceVersion: 1,
        loginAlias: null, rootIdentity: { loginName: "owner", principalId: "owner" } },
      user: { id, accountId, loginName: "member", displayName: "Member", status: "ACTIVE" as const, resourceVersion: 1, mustChangePassword: false },
      permissionBoundary: { accountId, userId: id, resourceVersion: 1, policy: null }
    } }));
    repo.logout = vi.fn();
    repo.federation = { start: vi.fn(), logout: vi.fn().mockRejectedValueOnce(new HttpProblem(503, "iam.unavailable"))
      .mockRejectedValueOnce(new HttpProblem(401, "iam.authentication.failed")) };
    const view = renderHook(useSession, { wrapper: ({ children }) => <SessionProvider repository={repo}>{children}</SessionProvider> });
    await waitFor(() => expect(view.result.current.current?.federation).toEqual(federation));
    expect(repo.restoreSession).toHaveBeenCalledWith(true);
    await act(async () => { await view.result.current.logout(); });
    expect(view.result.current.error).toBe("logoutUnavailable");
    expect(view.result.current.phase).toBe("authenticated");
    await act(async () => { await view.result.current.logout(); });
    expect(view.result.current.current).toBeNull();
    expect(repo.federation.logout).toHaveBeenCalledWith(secretCredential);
    expect(repo.logout).not.toHaveBeenCalled();
  });
  it.each(["current", "wrong credential", "navigation", "role", "delayed"])("hands off a restored console identity only once (%s)", async (scenario) => {
    const original = window.location.href;
    const repo = repository();
    const result = await repo.login({ loginName: "owner", password: "synthetic" });
    if (result.outcome !== "AUTHENTICATED") throw new Error("fixture");
    const { principalId: id, organizationId: accountId } = result.session;
    const identity = {
      identityKind: "ROOT_IDENTITY" as const, capabilities: [], policySources: [],
      account: { id: accountId, displayName: "Acme", status: "ACTIVE" as const, resourceVersion: 1,
        loginAlias: null, rootIdentity: { loginName: "owner", principalId: id } },
      user: { id, accountId, loginName: "owner", displayName: "Owner", status: "ACTIVE" as const, resourceVersion: 1, mustChangePassword: false },
      permissionBoundary: { accountId, userId: id, resourceVersion: 1, policy: null }
    };
    repo.restoreSession = vi.fn(async () => ({ ...result, loginName: "owner", identity }));
    window.history.replaceState(null, "", "/console/applications/");
    try {
      const view = renderHook(useSession, { wrapper: ({ children }) => <SessionProvider repository={repo}>{children}</SessionProvider> });
      await waitFor(() => expect(view.result.current.phase).toBe("authenticated"));
      expect(repo.restoreSession).toHaveBeenCalledWith(true);
      const take = view.result.current.takeRestoredIdentity;
      if (scenario === "navigation") window.history.replaceState(null, "", "/console/");
      if (scenario === "delayed") vi.spyOn(performance, "now").mockReturnValueOnce(performance.now() + 2000);
      const expected = scenario === "wrong credential" ? "other" : scenario === "role" ? null : result.credential;
      expect(take(expected)).toBe(scenario === "current" ? identity : undefined);
      expect(take(result.credential)).toBeUndefined();
    } finally {
      vi.restoreAllMocks();
      window.history.replaceState(null, "", original);
    }
  });

  it("synchronizes logout across tabs without letting an old signal discard a different session", async () => {
    const reference = `mxb1.s.${"a".repeat(64)}`;
    const channels: { onmessage: ((event: MessageEvent<unknown>) => void) | null }[] = [];
    const postMessage = vi.fn();
    vi.stubGlobal("BroadcastChannel", class {
      onmessage: ((event: MessageEvent<unknown>) => void) | null = null;
      postMessage = postMessage;
      close() {}
      constructor() { channels.push(this); }
    });
    try {
      const repo = repository();
      const result = await repo.login({ loginName: "admin", password: "synthetic" });
      if (result.outcome !== "AUTHENTICATED") throw new Error("fixture");
      repo.restoreSession = vi.fn(async () => ({ ...result, credential: reference, loginName: "admin" }));
      const view = render(<SessionProvider repository={repo}><Probe /></SessionProvider>);
      await waitFor(() => expect(view.getByTestId("phase").textContent).toBe("authenticated"));
      const channel = channels[0]!;
      await act(async () => channel.onmessage?.(new MessageEvent("message", { data: { type: "signed-out", reference: `mxb1.s.${"b".repeat(64)}` } })));
      expect(view.getByTestId("phase").textContent).toBe("authenticated");
      await act(async () => channel.onmessage?.(new MessageEvent("message", { data: { type: "signed-out", reference } })));
      expect(view.getByTestId("phase").textContent).toBe("anonymous");
      expect(repo.restoreSession).toHaveBeenCalledOnce();
      expect(postMessage).not.toHaveBeenCalled();
      view.unmount();
    } finally { vi.unstubAllGlobals(); }
  });

  it.each(["success", "failure"])("ignores an old logout %s after a newer login", async (outcome) => {
    const pending = deferred<void>();
    const repo = repository(); repo.logout = () => pending.promise;
    const view = render(<SessionProvider repository={repo}><Probe /></SessionProvider>);
    await act(async () => fireEvent.click(view.getByText("login")));
    await act(async () => fireEvent.click(view.getByText("logout")));
    await act(async () => fireEvent.click(view.getByText("login-b")));
    await act(async () => { if (outcome === "success") pending.resolve(); else pending.reject(new HttpProblem(401, "EXPIRED")); });
    expect(view.getByTestId("phase").textContent).toBe("authenticated");
    expect(view.getByTestId("principal").textContent).toBe("bravo");
    expect(view.getByTestId("error").textContent).toBe("none");
  });

  it("retains the server's mandatory password-change restriction when restoring", async () => {
    const repo = repository({ mustChangePassword: true });
    const result = await repo.login({ loginName: "admin", password: "synthetic" });
    if (result.outcome !== "AUTHENTICATED") throw new Error("fixture");
    repo.restoreSession = async () => ({ ...result, loginName: "admin" });
    const view = render(<SessionProvider repository={repo}><Probe /></SessionProvider>);
    await waitFor(() => expect(view.getByTestId("phase").textContent).toBe("password-change-required"));
  });

  it("restores the existing session on mounting without issuing another login or persisting a bearer", async () => {
    const repo = repository();
    const result = await repo.login({ loginName: "qiao", password: "test" });
    if (result.outcome !== "AUTHENTICATED") throw new Error("fixture");
    repo.restoreSession = vi.fn(async () => ({ ...result, loginName: "qiao" }));
    repo.login = vi.fn(repo.login);
    const view = render(<SessionProvider repository={repo}><Probe /></SessionProvider>);
    await waitFor(() => expect(view.getByTestId("phase").textContent).toBe("authenticated"));
    expect(view.getByTestId("principal").textContent).toBe("qiao");
    expect(repo.login).not.toHaveBeenCalled();
    expect(localStorage.length).toBe(0); expect(sessionStorage.length).toBe(0);
  });

  it("keeps a failed restoration distinct from signed out and permits a read-only retry", async () => {
    const repo = repository();
    repo.restoreSession = vi.fn().mockRejectedValueOnce(new HttpProblem(503, "iam.unavailable")).mockResolvedValueOnce(null);
    const view = render(<SessionProvider repository={repo}><Probe /></SessionProvider>);
    await waitFor(() => expect(view.getByTestId("phase").textContent).toBe("restoration-failed"));
    await act(async () => fireEvent.click(view.getByText("restore")));
    expect(view.getByTestId("phase").textContent).toBe("anonymous");
    expect(repo.restoreSession).toHaveBeenCalledTimes(2);
  });

  it("does not let a late restoration replace a newly authenticated identity", async () => {
    const repo = repository();
    const pending = deferred<null>();
    repo.restoreSession = () => pending.promise;
    const view = render(<SessionProvider repository={repo}><Probe /></SessionProvider>);
    expect(view.getByTestId("phase").textContent).toBe("restoring");
    await act(async () => fireEvent.click(view.getByText("login")));
    await act(async () => pending.resolve(null));
    expect(view.getByTestId("phase").textContent).toBe("authenticated");
  });

  it("retains the exact security-settings sign-in reason until a new authenticated Session is established", async () => {
    const view = render(<SessionProvider repository={repository()}><Probe /></SessionProvider>);
    await act(async () => fireEvent.click(view.getByText("login")));
    expect(view.getByTestId("sign-in-notice").textContent).toBe("none");
    await act(async () => fireEvent.click(view.getByText("expire-after-settings")));
    expect(view.getByTestId("phase").textContent).toBe("anonymous");
    expect(view.getByTestId("sign-in-notice").textContent).toBe("SECURITY_SETTINGS_UPDATED:settings-change-one");
    await act(async () => fireEvent.click(view.getByText("login")));
    expect(view.getByTestId("phase").textContent).toBe("authenticated");
    expect(view.getByTestId("sign-in-notice").textContent).toBe("none");
  });

  it.each([true, false])("changes an authenticated User's password with revokeOthers=%s while retaining the current Session", async (revoke) => {
    const iam = repository(); const request = deferred<void>(); iam.changePassword = vi.fn(() => request.promise);
    const view = render(<SessionProvider repository={iam}><Probe /></SessionProvider>);
    await act(async () => fireEvent.click(view.getByText("login")));
    await act(async () => fireEvent.click(view.getByText(revoke ? "change" : "change-retain")));
    expect(view.getByTestId("phase").textContent).toBe("authenticated"); expect(view.getByTestId("password-state").textContent).toBe("pending");
    expect(iam.changePassword).toHaveBeenCalledExactlyOnceWith(secretCredential, { currentPassword: "Initial-Admin-Password-49!", newPassword: "Changed-Admin-Password-73!", revokeOtherSessions: revoke });
    await act(async () => request.resolve());
    expect(view.getByTestId("password-result").textContent).toBe("true"); expect(view.getByTestId("password-state").textContent).toBe("idle");
    expect(view.getByTestId("phase").textContent).toBe("authenticated"); expect(view.getByTestId("principal").textContent).toBe("admin");
    expect(view.container.textContent).not.toContain(secretCredential); expect(localStorage.length + sessionStorage.length).toBe(0);
  });

  it("forces other-session revocation on required first-login replacement even when false is submitted", async () => {
    const iam = repository({ mustChangePassword: true }); iam.changePassword = vi.fn().mockResolvedValue(undefined);
    const view = render(<SessionProvider repository={iam}><Probe /></SessionProvider>); await act(async () => fireEvent.click(view.getByText("login")));
    await act(async () => fireEvent.click(view.getByText("change-retain")));
    expect(iam.changePassword).toHaveBeenCalledExactlyOnceWith(secretCredential, { currentPassword: "Initial-Admin-Password-49!", newPassword: "Changed-Admin-Password-73!", revokeOtherSessions: true });
    expect(view.getByTestId("phase").textContent).toBe("authenticated");
  });

  it.each([401, 409, 422])("never reports a %s daily password rejection as success or forced-first-login", async (status) => {
    const iam = repository(); iam.changePassword = vi.fn().mockRejectedValue(new HttpProblem(status, "PRIVATE"));
    const view = render(<SessionProvider repository={iam}><Probe /></SessionProvider>); await act(async () => fireEvent.click(view.getByText("login")));
    await act(async () => fireEvent.click(view.getByText("change")));
    expect(view.getByTestId("password-result").textContent).toBe("false"); expect(view.getByTestId("password-state").textContent).toBe("idle");
    expect(view.getByTestId("error").textContent).toBe(status === 401 ? "invalidCurrentPassword" : status === 409 ? "passwordConflict" : "passwordPolicy");
    expect(view.getByTestId("phase").textContent).toBe("authenticated"); expect(view.container.textContent).not.toContain("PRIVATE");
  });

  it("blocks duplicate and unknown password requests until a new authenticated owner exists", async () => {
    const iam = repository(); const request = deferred<void>(); iam.changePassword = vi.fn(() => request.promise);
    const view = render(<SessionProvider repository={iam}><Probe /></SessionProvider>); await act(async () => fireEvent.click(view.getByText("login")));
    await act(async () => { fireEvent.click(view.getByText("change")); fireEvent.click(view.getByText("change-retain")); });
    expect(iam.changePassword).toHaveBeenCalledOnce(); await act(async () => request.reject(new Error("response lost")));
    expect(view.getByTestId("password-state").textContent).toBe("outcome-unknown");
    await act(async () => fireEvent.click(view.getByText("change"))); expect(iam.changePassword).toHaveBeenCalledOnce();
    await act(async () => fireEvent.click(view.getByText("login-b")));
    expect(view.getByTestId("password-state").textContent).toBe("idle");
    vi.mocked(iam.changePassword).mockResolvedValueOnce(undefined); await act(async () => fireEvent.click(view.getByText("change")));
    expect(iam.changePassword).toHaveBeenCalledTimes(2); expect(view.getByTestId("password-result").textContent).toBe("true");
  });

  it.each(["Session", "repository"])("discards late password success after the originating %s owner changes", async (owner) => {
    const iam = repository(); const request = deferred<void>(); iam.changePassword = vi.fn(() => request.promise);
    const view = render(<SessionProvider repository={iam}><Probe /></SessionProvider>); await act(async () => fireEvent.click(view.getByText("login")));
    await act(async () => fireEvent.click(view.getByText("change")));
    if (owner === "Session") await act(async () => fireEvent.click(view.getByText("login-b")));
    else view.rerender(<SessionProvider repository={repository()}><Probe /></SessionProvider>);
    await act(async () => request.resolve());
    expect(view.getByTestId("password-result").textContent).toBe("false"); expect(view.getByTestId("error").textContent).toBe("none");
    expect(view.getByTestId("password-state").textContent).toBe(owner === "Session" ? "idle" : "outcome-unknown"); expect(view.getByTestId("phase").textContent).toBe("authenticated");
    expect(view.getByTestId("principal").textContent).toBe(owner === "Session" ? "bravo" : "admin");
    if (owner === "repository") { await act(async () => fireEvent.click(view.getByText("change"))); expect(view.getByTestId("password-state").textContent).toBe("outcome-unknown"); }
  });

  it("ignores an old Session's late password 401 instead of expiring its replacement", async () => {
    const iam = repository(); const request = deferred<void>(); iam.changePassword = vi.fn(() => request.promise);
    const view = render(<SessionProvider repository={iam}><Probe /></SessionProvider>); await act(async () => fireEvent.click(view.getByText("login")));
    await act(async () => fireEvent.click(view.getByText("change"))); await act(async () => fireEvent.click(view.getByText("login-b")));
    await act(async () => request.reject(new HttpProblem(401, "OLD_SESSION")));
    expect(view.getByTestId("principal").textContent).toBe("bravo"); expect(view.getByTestId("phase").textContent).toBe("authenticated");
    expect(view.getByTestId("error").textContent).toBe("none"); expect(view.getByTestId("password-result").textContent).toBe("false");
  });

  it("discards a late first-enrollment observation after its challenge is cancelled", async () => {
    const challenge = { id: "first-challenge", purpose: "ENROLLMENT" as const, nextStep: "ENROLLMENT" as const,
      expiresAt: "2099-09-01T00:05:00Z" };
    const inspection = deferred<EnrollmentChallengeState>();
    const iam = repository();
    iam.login = vi.fn().mockResolvedValue({ outcome: "CHALLENGE_REQUIRED", challenge,
      challengeCredential: "only-restricted-credential" });
    iam.authenticationChallenges = { verify: vi.fn(), changePassword: vi.fn(), inspectFirstEnrollment: vi.fn(() => inspection.promise) };
    const view = render(<SessionProvider repository={iam}><Probe /></SessionProvider>);
    await act(async () => fireEvent.click(view.getByText("login")));
    await waitFor(() => expect(iam.authenticationChallenges!.inspectFirstEnrollment).toHaveBeenCalledOnce());
    expect(view.getByTestId("first-enrollment").textContent).toBe("INSPECTING");
    fireEvent.click(view.getByText("cancel-challenge"));
    await act(async () => inspection.resolve({ challenge, notificationContact: { accountId: "account-one", userId: "user-one",
      state: "NONE", resourceVersion: 0, pendingVerificationId: null } }));
    expect(view.getByTestId("phase").textContent).toBe("anonymous");
    expect(view.getByTestId("first-enrollment").textContent).toBe("none");
    expect(view.container.textContent).not.toContain("only-restricted-credential");
  });
  it("does not let a late 401 from an earlier login expire a new Session that reused the bearer", async () => {
    let originalRevision = 0;
    const EpochProbe = () => {
      const session = useSession();
      return <>
        <span data-testid="epoch-phase">{session.phase}</span>
        <span data-testid="epoch-revision">{session.sessionRevision}</span>
        <button onClick={() => void session.login("admin", "password")}>login-epoch</button>
        <button onClick={() => { originalRevision = session.sessionRevision; }}>capture-epoch</button>
        <button onClick={() => { session.expire(secretCredential, originalRevision); }}>expire-old-epoch</button>
        <button onClick={() => { session.expire(secretCredential, session.sessionRevision); }}>expire-current-epoch</button>
      </>;
    };
    const view = render(<SessionProvider repository={repository()}><EpochProbe /></SessionProvider>);
    await act(async () => fireEvent.click(view.getByText("login-epoch")));
    fireEvent.click(view.getByText("capture-epoch"));
    const firstRevision = view.getByTestId("epoch-revision").textContent;
    await act(async () => fireEvent.click(view.getByText("login-epoch")));
    expect(view.getByTestId("epoch-revision").textContent).not.toBe(firstRevision);
    fireEvent.click(view.getByText("expire-old-epoch"));
    expect(view.getByTestId("epoch-phase").textContent).toBe("authenticated");
    fireEvent.click(view.getByText("expire-current-epoch"));
    expect(view.getByTestId("epoch-phase").textContent).toBe("anonymous");
  });

  it("keeps one-time recovery material visible after IAM revokes the enrollment session", async () => {
    const iam = repository();
    const codes = Array.from({ length: 10 }, (_, index) => `RECOVERY-${index}`);
    iam.personalSecurity = {
      notificationContact: vi.fn(), startNotificationVerification: vi.fn(), notificationVerification: vi.fn(), confirmNotificationVerification: vi.fn(), authenticatorState: vi.fn(), startTOTPEnrollment: vi.fn(), totpEnrollment: vi.fn(), totpEnrollmentByRequest: vi.fn(), cancelTOTPEnrollment: vi.fn(),
      confirmTOTPEnrollment: vi.fn().mockResolvedValue({
        enrollment: { id: "enrollment-one", requestId: "enroll-one", purpose: "INITIAL", factorRevision: 1, state: "CONFIRMED", createdAt: "2026-09-21T01:00:00Z", expiresAt: "2026-09-21T01:05:00Z", completedAt: "2026-09-21T01:04:00Z" },
        nextStep: "REAUTHENTICATE", recoveryCodes: codes
      })
    };
    const screen = render(<SessionProvider repository={iam}><Probe /></SessionProvider>);
    await act(async () => fireEvent.click(screen.getByText("login")));
    await act(async () => fireEvent.click(screen.getByText("confirm-enrollment")));
    expect(screen.getByTestId("phase").textContent).toBe("recovery-codes-required");
    expect(screen.getByTestId("principal").textContent).toBe("none");
    expect(screen.getByTestId("recovery").textContent).toContain("RECOVERY-9");
    expect(screen.container.textContent).not.toContain(secretCredential);
    expect(localStorage.length + sessionStorage.length).toBe(0);
    await act(async () => fireEvent.click(screen.getByText("acknowledge-recovery")));
    expect(screen.getByTestId("phase").textContent).toBe("reauthentication-required");
    expect(screen.getByTestId("recovery").textContent).toBe("none");
  });

  it("clears private identity when the current bearer has expired", async () => {
    const screen = render(<SessionProvider repository={repository()}><Probe /></SessionProvider>);
    await act(async () => fireEvent.click(screen.getByText("login")));
    await act(async () => fireEvent.click(screen.getByText("expire")));
    expect(screen.getByTestId("phase").textContent).toBe("anonymous");
    expect(screen.getByTestId("principal").textContent).toBe("none");
    expect(screen.container.textContent).not.toContain(secretCredential);
  });

  it("reports a trusted foreground interaction without rendering activity state and expires on a current-session 401", async () => {
    const iam = repository();
    const touchCurrent = vi.fn().mockRejectedValue(new HttpProblem(401, "SESSION_EXPIRED"));
    iam.sessions = {
      touchCurrent,
      list: vi.fn(),
      revoke: vi.fn(),
      revokeOthers: vi.fn()
    };
    const addEventListener = vi.spyOn(document, "addEventListener");
    const screen = render(<SessionProvider repository={iam}><Probe /></SessionProvider>);
    await act(async () => fireEvent.click(screen.getByText("login")));
    const registration = addEventListener.mock.calls.find(([type, , options]) =>
      type === "pointerdown" && typeof options === "object" && options !== null && options.capture === true && options.passive === true
    );
    expect(registration).toBeDefined();
    const listener = registration![1] as EventListener;
    await act(async () => {
      listener({ type: "pointerdown", isTrusted: true } as Event);
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(touchCurrent).toHaveBeenCalledExactlyOnceWith(secretCredential, expect.objectContaining({
      id: "session-test",
      organizationId: "organization-test",
      principalId: "principal-test"
    }));
    expect(screen.getByTestId("phase").textContent).toBe("anonymous");
    expect(screen.getByTestId("principal").textContent).toBe("none");
    expect(screen.container.textContent).not.toContain(secretCredential);
  });

  it("keeps first-password input and submission outside ordinary session activity until the change succeeds", async () => {
    const iam = repository({ mustChangePassword: true });
    const replacement = deferred<void>();
    iam.changePassword = vi.fn(() => replacement.promise);
    const touchCurrent = vi.fn().mockRejectedValue(new HttpProblem(401, "SESSION_EXPIRED"));
    iam.sessions = { touchCurrent, list: vi.fn(), revoke: vi.fn(), revokeOthers: vi.fn() };
    const documentListeners = vi.spyOn(document, "addEventListener");
    const windowListeners = vi.spyOn(window, "addEventListener");
    const screen = render(<SessionProvider repository={iam}><Probe /></SessionProvider>);
    const reportTrustedInput = async () => {
      await act(async () => {
        for (const [type, callback, options] of [...documentListeners.mock.calls, ...windowListeners.mock.calls]) {
          if (!["pointerdown", "keydown", "popstate"].includes(type) ||
              typeof options !== "object" || options?.capture !== true || typeof callback !== "function") continue;
          (callback as EventListener)({ type, isTrusted: true, key: "a" } as unknown as Event);
        }
        await Promise.resolve();
      });
    };
    await act(async () => fireEvent.click(screen.getByText("login")));
    await reportTrustedInput();
    expect(touchCurrent).not.toHaveBeenCalled();
    expect(screen.getByTestId("phase").textContent).toBe("password-change-required");

    await act(async () => fireEvent.click(screen.getByText("change")));
    await reportTrustedInput();
    expect(touchCurrent).not.toHaveBeenCalled();
    expect(screen.getByTestId("phase").textContent).toBe("changing-password");
    expect(iam.changePassword).toHaveBeenCalledExactlyOnceWith(secretCredential, {
      currentPassword: "Initial-Admin-Password-49!", newPassword: "Changed-Admin-Password-73!", revokeOtherSessions: true
    });

    await act(async () => replacement.resolve());
    expect(screen.getByTestId("phase").textContent).toBe("authenticated");
    await reportTrustedInput();
    expect(touchCurrent).toHaveBeenCalledTimes(1);
    expect(screen.getByTestId("phase").textContent).toBe("anonymous");
  });

  it("does not expire a new login because an older bearer's request returned late", async () => {
    const iam = repository();
    const initial = iam.login;
    let logins = 0;
    iam.login = async (command) => ({ ...await initial(command), credential: logins++ === 0 ? secretCredential : `${secretCredential}-new` });
    const screen = render(<SessionProvider repository={iam}><Probe /></SessionProvider>);
    await act(async () => fireEvent.click(screen.getByText("login")));
    await act(async () => fireEvent.click(screen.getByText("login")));
    await act(async () => fireEvent.click(screen.getByText("expire")));
    expect(screen.getByTestId("phase").textContent).toBe("authenticated");
    expect(screen.getByTestId("principal").textContent).toBe("admin");
  });

  it("queries an unknown recovery-code regeneration with the fresh Session of the same USER", async () => {
    const iam = repository();
    let loginCount = 0;
    iam.login = vi.fn(async () => {
      loginCount += 1;
      return {
        outcome: "AUTHENTICATED" as const,
        credential: `${secretCredential}-${loginCount}`,
        mustChangePassword: false,
        session: {
          id: `session-${loginCount}`,
          organizationId: "organization-test",
          principalId: "principal-test",
          status: "ACTIVE" as const,
          issuedAt: "2026-08-26T12:00:00Z",
          expiresAt: "2099-08-26T20:00:00Z"
        }
      };
    });
    iam.personalSecurity = {
      notificationContact: vi.fn(), startNotificationVerification: vi.fn(), notificationVerification: vi.fn(), confirmNotificationVerification: vi.fn(), authenticatorState: vi.fn(), startTOTPEnrollment: vi.fn(), totpEnrollment: vi.fn(), totpEnrollmentByRequest: vi.fn(), cancelTOTPEnrollment: vi.fn(), confirmTOTPEnrollment: vi.fn(),
      recoveryCodes: {
        startStepUp: vi.fn().mockResolvedValue({ id: "step-up-one", requestId: "regenerate-one", operation: "RECOVERY_CODES_REGENERATE", expectedFactorRevision: 2, state: "PENDING", createdAt: "2026-09-21T01:00:00Z", expiresAt: "2026-09-21T01:02:00Z", provedAt: null, consumedAt: null }),
        stepUpByRequest: vi.fn(),
        verifyStepUp: vi.fn().mockResolvedValue({ id: "step-up-one", requestId: "regenerate-one", operation: "RECOVERY_CODES_REGENERATE", expectedFactorRevision: 2, state: "PROVED", createdAt: "2026-09-21T01:00:00Z", expiresAt: "2026-09-21T01:02:00Z", provedAt: "2026-09-21T01:00:30Z", consumedAt: null }),
        regenerate: vi.fn().mockRejectedValue(new Error("connection lost after command")),
        regenerationByRequest: vi.fn().mockResolvedValue({ id: "regeneration-one", requestId: "regenerate-one", factorId: "factor-one", factorRevision: 2, createdAt: "2026-09-21T01:00:40Z" })
      }
    };
    const screen = render(<SessionProvider repository={iam}><Probe /></SessionProvider>);

    await act(async () => fireEvent.click(screen.getByText("login")));
    await act(async () => fireEvent.click(screen.getByText("start-code-regeneration")));
    await act(async () => fireEvent.click(screen.getByText("verify-code-regeneration")));
    await act(async () => fireEvent.click(screen.getByText("regenerate-codes")));
    expect(screen.getByTestId("code-regeneration").textContent).toBe("REGENERATION_UNKNOWN");

    await act(async () => fireEvent.click(screen.getByText("login")));
    await waitFor(() => expect(screen.getByTestId("code-regeneration").textContent).toBe("REGENERATION_UNKNOWN"));
    await act(async () => fireEvent.click(screen.getByText("inspect-code-regeneration")));

    expect(iam.personalSecurity.recoveryCodes!.regenerationByRequest).toHaveBeenCalledWith(`${secretCredential}-2`, "regenerate-one");
    expect(screen.getByTestId("code-regeneration").textContent).toBe("COMPLETED");
    expect(screen.container.textContent).not.toContain(secretCredential);
  });
  it.each(["same USER", "different USER"])("never returns a late one-time batch to a new %s Session or overwrites its intent", async (nextIdentity) => {
    const late = deferred<RecoveryCodeRegenerationResponse>();
    const iam = repository();
    let loginCount = 0;
    iam.login = vi.fn(async ({ loginName }) => {
      loginCount += 1;
      return {
        outcome: "AUTHENTICATED" as const,
        credential: nextIdentity === "same USER" ? secretCredential : `${secretCredential}-${loginCount}`,
        mustChangePassword: false,
        session: { id: `session-${loginCount}`, organizationId: "organization-test", principalId: nextIdentity === "same USER" ? "principal-test" : `principal-${loginName}`, status: "ACTIVE" as const, issuedAt: "2026-08-26T12:00:00Z", expiresAt: "2099-08-26T20:00:00Z" }
      };
    });
    iam.personalSecurity = {
      notificationContact: vi.fn(), startNotificationVerification: vi.fn(), notificationVerification: vi.fn(), confirmNotificationVerification: vi.fn(), authenticatorState: vi.fn(), startTOTPEnrollment: vi.fn(), totpEnrollment: vi.fn(), totpEnrollmentByRequest: vi.fn(), cancelTOTPEnrollment: vi.fn(), confirmTOTPEnrollment: vi.fn(),
      recoveryCodes: {
        startStepUp: vi.fn(async (_credential, command) => ({ id: `step-up-${command.requestId}`, requestId: command.requestId, operation: "RECOVERY_CODES_REGENERATE" as const, expectedFactorRevision: 2, state: "PENDING" as const, createdAt: "2026-09-21T01:00:00Z", expiresAt: "2099-09-21T01:02:00Z", provedAt: null, consumedAt: null })),
        stepUpByRequest: vi.fn(),
        verifyStepUp: vi.fn(async (_credential, _stepUpId, command) => ({ id: `step-up-${command.requestId === "verify-one" ? "regenerate-one" : "regenerate-two"}`, requestId: command.requestId === "verify-one" ? "regenerate-one" : "regenerate-two", operation: "RECOVERY_CODES_REGENERATE" as const, expectedFactorRevision: 2, state: "PROVED" as const, createdAt: "2026-09-21T01:00:00Z", expiresAt: "2099-09-21T01:02:00Z", provedAt: "2026-09-21T01:00:30Z", consumedAt: null })),
        regenerate: vi.fn(() => late.promise),
        regenerationByRequest: vi.fn(async () => ({ id: "regeneration-one", requestId: "regenerate-one", factorId: "factor-one", factorRevision: 2, createdAt: "2026-09-21T01:00:40Z" }))
      }
    };
    const screen = render(<SessionProvider repository={iam}><Probe /></SessionProvider>);
    await act(async () => fireEvent.click(screen.getByText("login")));
    await act(async () => fireEvent.click(screen.getByText("start-code-regeneration")));
    await act(async () => fireEvent.click(screen.getByText("verify-code-regeneration")));
    await act(async () => fireEvent.click(screen.getByText("capture-regenerated-codes")));
    expect(screen.getByTestId("code-regeneration").textContent).toBe("REGENERATION_UNKNOWN");

    await act(async () => fireEvent.click(screen.getByText(nextIdentity === "same USER" ? "login" : "login-b")));
    if (nextIdentity === "same USER") {
      await act(async () => fireEvent.click(screen.getByText("inspect-code-regeneration")));
      await act(async () => fireEvent.click(screen.getByText("clear-code-regeneration")));
    }
    await act(async () => fireEvent.click(screen.getByText("start-code-regeneration-b")));
    expect(screen.getByTestId("code-regeneration").textContent).toBe("PENDING");

    await act(async () => {
      late.resolve({ outcome: "APPLIED", regeneration: { id: "regeneration-one", requestId: "regenerate-one", factorId: "factor-one", factorRevision: 2, createdAt: "2026-09-21T01:00:40Z" }, recoveryCodes: Array.from({ length: 10 }, (_, index) => `A-ONLY-CODE-${index}`) });
      await Promise.resolve();
    });
    expect(screen.getByTestId("returned-codes").textContent).toBe("none");
    expect(screen.getByTestId("code-regeneration").textContent).toBe("PENDING");
    expect(screen.container.textContent).not.toContain("A-ONLY-CODE-");
    expect(localStorage.length + sessionStorage.length).toBe(0);
  });
  it("keeps the bearer only in provider memory", async () => {
    const screen = render(<SessionProvider repository={repository()}><Probe /></SessionProvider>);
    await act(async () => fireEvent.click(screen.getByText("login")));
    await waitFor(() => expect(screen.getByTestId("phase").textContent).toBe("authenticated"));
    expect(screen.container.textContent).not.toContain(secretCredential);
    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);
  });

  it("does not forget a session when IAM revocation fails", async () => {
    const screen = render(<SessionProvider repository={repository({ logoutFailure: true })}><Probe /></SessionProvider>);
    await act(async () => fireEvent.click(screen.getByText("login")));
    await waitFor(() => expect(screen.getByTestId("phase").textContent).toBe("authenticated"));
    await act(async () => fireEvent.click(screen.getByText("logout")));
    await waitFor(() => expect(screen.getByTestId("phase").textContent).toBe("authenticated"));
    expect(screen.getByTestId("principal").textContent).toBe("admin");
    expect(screen.getByTestId("error").textContent).toBe("logoutUnavailable");
  });

  it("forgets the session only after IAM confirms revocation", async () => {
    const screen = render(<SessionProvider repository={repository()}><Probe /></SessionProvider>);
    await act(async () => fireEvent.click(screen.getByText("login")));
    await waitFor(() => expect(screen.getByTestId("phase").textContent).toBe("authenticated"));
    await act(async () => fireEvent.click(screen.getByText("logout")));
    await waitFor(() => expect(screen.getByTestId("phase").textContent).toBe("anonymous"));
    expect(screen.getByTestId("principal").textContent).toBe("none");
  });

  it("allows leaving a session already revoked by an administrator", async () => {
    const revokedRepository = repository();
    revokedRepository.logout = async () => { throw new HttpProblem(401, "iam.authentication.failed"); };
    const screen = render(<SessionProvider repository={revokedRepository}><Probe /></SessionProvider>);
    await act(async () => fireEvent.click(screen.getByText("login")));
    await act(async () => fireEvent.click(screen.getByText("logout")));
    await waitFor(() => expect(screen.getByTestId("phase").textContent).toBe("anonymous"));
    expect(screen.getByTestId("principal").textContent).toBe("none");
    expect(screen.getByTestId("error").textContent).toBe("none");
  });

  it("requires a first-login password change before authenticating", async () => {
    const screen = render(
      <SessionProvider repository={repository({ mustChangePassword: true })}>
        <Probe />
      </SessionProvider>
    );
    await act(async () => fireEvent.click(screen.getByText("login")));
    await waitFor(() => expect(screen.getByTestId("phase").textContent).toBe("password-change-required"));
    expect(screen.getByTestId("principal").textContent).toBe("admin");
    expect(screen.container.textContent).not.toContain(secretCredential);
    await act(async () => fireEvent.click(screen.getByText("change")));
    await waitFor(() => expect(screen.getByTestId("phase").textContent).toBe("authenticated"));
  });

  it("keeps a failed first-login password change inside the required scene", async () => {
    const screen = render(
      <SessionProvider repository={repository({ mustChangePassword: true, passwordFailure: true })}>
        <Probe />
      </SessionProvider>
    );
    await act(async () => fireEvent.click(screen.getByText("login")));
    await waitFor(() => expect(screen.getByTestId("phase").textContent).toBe("password-change-required"));
    await act(async () => fireEvent.click(screen.getByText("change")));
    await waitFor(() => expect(screen.getByTestId("phase").textContent).toBe("password-change-required"));
    expect(screen.getByTestId("error").textContent).toBe("passwordUnavailable");
  });

  it("keeps a TOTP challenge sessionless and memory-only until verification succeeds", async () => {
    const challengeCredential = "challenge-secret-must-not-render";
    const iam = repository();
    iam.login = vi.fn().mockResolvedValue({
      outcome: "CHALLENGE_REQUIRED",
      challenge: { id: "challenge-one", purpose: "LOGIN", nextStep: "TOTP", expiresAt: "2099-09-20T01:07:03Z" },
      challengeCredential
    });
    iam.authenticationChallenges = {
      verify: vi.fn().mockResolvedValue({ outcome: "AUTHENTICATED", credential: secretCredential, mustChangePassword: false,
        session: { id: "session-test", organizationId: "organization-test", principalId: "principal-test", status: "ACTIVE", issuedAt: "2026-08-26T12:00:00Z", expiresAt: "2099-08-26T20:00:00Z" } }),
      changePassword: vi.fn()
    };
    const screen = render(<SessionProvider repository={iam}><Probe /></SessionProvider>);
    await act(async () => fireEvent.click(screen.getByText("login")));
    expect(screen.getByTestId("phase").textContent).toBe("challenge-required");
    expect(screen.getByTestId("principal").textContent).toBe("none");
    expect(screen.getByTestId("challenge").textContent).toBe("TOTP");
    expect(screen.container.textContent).not.toContain(challengeCredential);
    expect(localStorage.length + sessionStorage.length).toBe(0);
    await act(async () => fireEvent.click(screen.getByText("verify")));
    expect(iam.authenticationChallenges.verify).toHaveBeenCalledWith({ challengeId: "challenge-one", challengeCredential, code: "123456" });
    expect(screen.getByTestId("phase").textContent).toBe("authenticated");
    expect(screen.getByTestId("principal").textContent).toBe("admin");
  });

  it("uses a separate password challenge and requires a fresh login after the change", async () => {
    const iam = repository();
    iam.login = vi.fn().mockResolvedValue({ outcome: "CHALLENGE_REQUIRED", challenge: { id: "challenge-totp", purpose: "LOGIN", nextStep: "TOTP", expiresAt: "2099-09-20T01:07:03Z" }, challengeCredential: "totp-secret" });
    iam.authenticationChallenges = {
      verify: vi.fn().mockResolvedValue({ outcome: "CHALLENGE_REQUIRED", challenge: { id: "challenge-password", purpose: "LOGIN", nextStep: "PASSWORD_CHANGE", expiresAt: "2099-09-20T01:07:03Z" }, challengeCredential: "password-secret" }),
      changePassword: vi.fn().mockResolvedValue({ nextStep: "REAUTHENTICATE", changedAt: "2026-09-20T01:03:00Z" })
    };
    const screen = render(<SessionProvider repository={iam}><Probe /></SessionProvider>);
    await act(async () => fireEvent.click(screen.getByText("login")));
    await act(async () => fireEvent.click(screen.getByText("verify")));
    expect(screen.getByTestId("phase").textContent).toBe("challenge-password-required");
    expect(screen.getByTestId("challenge").textContent).toBe("PASSWORD_CHANGE");
    expect(screen.getByTestId("principal").textContent).toBe("none");
    await act(async () => fireEvent.click(screen.getByText("challenge-change")));
    expect(iam.authenticationChallenges.changePassword).toHaveBeenCalledWith({ challengeId: "challenge-password", challengeCredential: "password-secret", newPassword: "Changed-Admin-Password-73!" });
    expect(screen.getByTestId("phase").textContent).toBe("reauthentication-required");
    expect(screen.getByTestId("challenge").textContent).toBe("none");
    expect(screen.getByTestId("principal").textContent).toBe("none");
    await act(async () => fireEvent.click(screen.getByText("acknowledge")));
    expect(screen.getByTestId("phase").textContent).toBe("anonymous");
  });

  it("does not resend an old password challenge when its result is unknown", async () => {
    const iam = repository();
    iam.login = vi.fn().mockResolvedValue({ outcome: "CHALLENGE_REQUIRED", challenge: {
      id: "challenge-password", purpose: "LOGIN", nextStep: "PASSWORD_CHANGE", expiresAt: "2099-09-20T01:07:03Z"
    }, challengeCredential: "password-secret" });
    const changePassword = vi.fn().mockRejectedValue(new Error("response lost after submit"));
    iam.authenticationChallenges = { verify: vi.fn(), changePassword };
    const screen = render(<SessionProvider repository={iam}><Probe /></SessionProvider>);
    await act(async () => fireEvent.click(screen.getByText("login")));
    await act(async () => fireEvent.click(screen.getByText("challenge-change")));
    expect(screen.getByTestId("phase").textContent).toBe("challenge-password-outcome-unknown");
    expect(screen.getByTestId("challenge").textContent).toBe("none");
    expect(screen.getByTestId("principal").textContent).toBe("none");
    expect(screen.container.textContent).not.toContain("password-secret");
    await act(async () => fireEvent.click(screen.getByText("challenge-change")));
    expect(changePassword).toHaveBeenCalledTimes(1);
    await act(async () => fireEvent.click(screen.getByText("cancel-challenge")));
    expect(screen.getByTestId("phase").textContent).toBe("anonymous");
  });

  it("keeps only an explicit password-policy rejection editable in the current challenge", async () => {
    const iam = repository();
    iam.login = vi.fn().mockResolvedValue({ outcome: "CHALLENGE_REQUIRED", challenge: {
      id: "challenge-password", purpose: "LOGIN", nextStep: "PASSWORD_CHANGE", expiresAt: "2099-09-20T01:07:03Z"
    }, challengeCredential: "password-secret" });
    const changePassword = vi.fn().mockRejectedValueOnce(new HttpProblem(422, "private-policy-details"))
      .mockResolvedValueOnce({ nextStep: "REAUTHENTICATE", changedAt: "2026-09-20T01:03:00Z" });
    iam.authenticationChallenges = { verify: vi.fn(), changePassword };
    const screen = render(<SessionProvider repository={iam}><Probe /></SessionProvider>);
    await act(async () => fireEvent.click(screen.getByText("login")));
    await act(async () => fireEvent.click(screen.getByText("challenge-change")));
    expect(screen.getByTestId("phase").textContent).toBe("challenge-password-required");
    expect(screen.getByTestId("challenge").textContent).toBe("PASSWORD_CHANGE");
    expect(screen.getByTestId("error").textContent).toBe("passwordPolicy");
    await act(async () => fireEvent.click(screen.getByText("challenge-change")));
    expect(changePassword).toHaveBeenCalledTimes(2);
    expect(screen.getByTestId("phase").textContent).toBe("reauthentication-required");
  });

  it("discards a definitively expired password challenge instead of offering another submit", async () => {
    const iam = repository();
    iam.login = vi.fn().mockResolvedValue({ outcome: "CHALLENGE_REQUIRED", challenge: {
      id: "challenge-password", purpose: "LOGIN", nextStep: "PASSWORD_CHANGE", expiresAt: "2099-09-20T01:07:03Z"
    }, challengeCredential: "password-secret" });
    const changePassword = vi.fn().mockRejectedValue(new HttpProblem(409, "private-expiry-details"));
    iam.authenticationChallenges = { verify: vi.fn(), changePassword };
    const screen = render(<SessionProvider repository={iam}><Probe /></SessionProvider>);
    await act(async () => fireEvent.click(screen.getByText("login")));
    await act(async () => fireEvent.click(screen.getByText("challenge-change")));
    expect(screen.getByTestId("phase").textContent).toBe("anonymous");
    expect(screen.getByTestId("challenge").textContent).toBe("none");
    expect(screen.getByTestId("error").textContent).toBe("challengeExpired");
    await act(async () => fireEvent.click(screen.getByText("challenge-change")));
    expect(changePassword).toHaveBeenCalledTimes(1);
  });

  it("keeps authenticator recovery sessionless through irreversible start, rebind, and one-time codes", async () => {
    const iam = repository();
    iam.login = vi.fn().mockResolvedValue({
      outcome: "CHALLENGE_REQUIRED",
      challenge: { id: "login-challenge", purpose: "LOGIN", nextStep: "TOTP", expiresAt: "2099-09-20T01:07:03Z" },
      challengeCredential: "login-challenge-secret"
    });
    const recoveryCodes = Array.from({ length: 10 }, (_, index) => `NEW-RECOVERY-${index}`);
    const startRecovery = vi.fn(async (command: StartAuthenticatorRecoveryCommand) => ({
      recovery: { id: "recovery-one", requestId: command.requestId, state: "STARTED" as const, createdAt: "2026-09-21T01:00:00Z", expiresAt: "2099-09-20T01:07:03Z" },
      challenge: { id: "recovery-challenge", purpose: "RECOVERY" as const, nextStep: "ENROLLMENT" as const, expiresAt: "2099-09-20T01:07:03Z" },
      challengeCredential: "recovery-challenge-secret",
      provisioning: { seed: "NEW-SEED-MUST-STAY-IN-MEMORY", uri: "otpauth://totp/Matrix:test?secret=NEW-SEED-MUST-STAY-IN-MEMORY" }
    }));
    iam.authenticationChallenges = {
      verify: vi.fn(), changePassword: vi.fn(), inspectRecovery: vi.fn(),
      startRecovery,
      confirmRecovery: vi.fn(async (command) => ({
        recovery: { id: "recovery-one", requestId: command.recoveryRequestId, state: "COMPLETED" as const, createdAt: "2026-09-21T01:00:00Z", expiresAt: "2099-09-20T01:07:03Z", completedAt: "2026-09-21T01:02:00Z" },
        nextStep: "REAUTHENTICATE" as const,
        recoveryCodes
      }))
    };
    const screen = render(<SessionProvider repository={iam}><Probe /></SessionProvider>);
    await act(async () => fireEvent.click(screen.getByText("login")));
    await act(async () => fireEvent.click(screen.getByText("enter-recovery")));
    expect(screen.getByTestId("phase").textContent).toBe("recovery-code-required");
    await act(async () => fireEvent.click(screen.getByText("start-recovery")));
    expect(screen.getByTestId("phase").textContent).toBe("recovery-enrollment-required");
    expect(screen.getByTestId("challenge").textContent).toBe("ENROLLMENT");
    expect(screen.getByTestId("authenticator-recovery").textContent).toBe("STARTED");
    expect(screen.container.textContent).not.toContain("NEW-SEED-MUST-STAY-IN-MEMORY");
    expect(localStorage.length + sessionStorage.length).toBe(0);
    await act(async () => fireEvent.click(screen.getByText("confirm-recovery")));
    expect(screen.getByTestId("phase").textContent).toBe("recovery-codes-required");
    expect(screen.getByTestId("challenge").textContent).toBe("none");
    expect(screen.getByTestId("authenticator-recovery").textContent).toBe("none");
    expect(screen.getByTestId("recovery").textContent).toContain("NEW-RECOVERY-9");
    expect(screen.getByTestId("reauthentication-reason").textContent).toBe("FACTOR");
    await act(async () => fireEvent.click(screen.getByText("acknowledge-recovery")));
    expect(screen.getByTestId("phase").textContent).toBe("reauthentication-required");
    expect(screen.getByTestId("reauthentication-reason").textContent).toBe("FACTOR");
  });

  it("never auto-retries an unknown recovery start and inspects the original request after a fresh login", async () => {
    const iam = repository();
    let logins = 0;
    iam.login = vi.fn(async () => ({
      outcome: "CHALLENGE_REQUIRED" as const,
      challenge: {
        id: logins++ === 0 ? "login-original" : "login-fresh",
        purpose: "LOGIN" as const,
        nextStep: logins === 1 ? "TOTP" as const : "RECOVER" as const,
        expiresAt: "2099-09-20T01:07:03Z"
      },
      challengeCredential: logins === 1 ? "original-secret" : "fresh-secret"
    }));
    const startRecovery = vi.fn().mockRejectedValue(new Error("connection ended after request write"));
    const inspectRecovery = vi.fn(async (command) => ({
      id: "recovery-unknown", requestId: command.requestId, state: "STARTED" as const,
      createdAt: "2026-09-21T01:00:00Z", expiresAt: "2099-09-20T01:07:03Z"
    }));
    iam.authenticationChallenges = { verify: vi.fn(), changePassword: vi.fn(), startRecovery, confirmRecovery: vi.fn(), inspectRecovery };
    const screen = render(<SessionProvider repository={iam}><Probe /></SessionProvider>);
    await act(async () => fireEvent.click(screen.getByText("login")));
    await act(async () => fireEvent.click(screen.getByText("enter-recovery")));
    await act(async () => fireEvent.click(screen.getByText("start-recovery")));
    expect(screen.getByTestId("phase").textContent).toBe("recovery-start-unknown");
    expect(screen.getByTestId("error").textContent).toBe("recoveryOutcomeUnknown");
    expect(startRecovery).toHaveBeenCalledOnce();
    const originalRequestId = startRecovery.mock.calls[0]![0].requestId as string;
    await act(async () => fireEvent.click(screen.getByText("leave-recovery")));
    await act(async () => fireEvent.click(screen.getByText("login")));
    expect(screen.getByTestId("phase").textContent).toBe("recovery-result-required");
    await act(async () => fireEvent.click(screen.getByText("inspect-recovery")));
    expect(inspectRecovery).toHaveBeenCalledWith({ challengeId: "login-fresh", challengeCredential: "fresh-secret", requestId: originalRequestId });
    expect(startRecovery).toHaveBeenCalledOnce();
    expect(screen.getByTestId("phase").textContent).toBe("recovery-start-unknown");
    expect(screen.getByTestId("authenticator-recovery").textContent).toBe("MATERIAL_LOST");
    await act(async () => fireEvent.click(screen.getByText("restart-recovery")));
    expect(screen.getByTestId("phase").textContent).toBe("recovery-code-required");
  });

  it("does not inspect or replay one-time codes after an unknown recovery confirmation", async () => {
    const iam = repository();
    let logins = 0;
    iam.login = vi.fn(async () => ({
      outcome: "CHALLENGE_REQUIRED" as const,
      challenge: { id: `login-${++logins}`, purpose: "LOGIN" as const, nextStep: "TOTP" as const, expiresAt: "2099-09-20T01:07:03Z" },
      challengeCredential: `login-secret-${logins}`
    }));
    const inspectRecovery = vi.fn();
    iam.authenticationChallenges = {
      verify: vi.fn().mockResolvedValue({ outcome: "AUTHENTICATED", credential: secretCredential, mustChangePassword: false,
        session: { id: "session-test", organizationId: "organization-test", principalId: "principal-test", status: "ACTIVE", issuedAt: "2026-08-26T12:00:00Z", expiresAt: "2099-08-26T20:00:00Z" } }),
      changePassword: vi.fn(), inspectRecovery,
      startRecovery: vi.fn(async (command) => ({
        recovery: { id: "recovery-one", requestId: command.requestId, state: "STARTED" as const, createdAt: "2026-09-21T01:00:00Z", expiresAt: "2099-09-20T01:07:03Z" },
        challenge: { id: "recovery-challenge", purpose: "RECOVERY" as const, nextStep: "ENROLLMENT" as const, expiresAt: "2099-09-20T01:07:03Z" },
        challengeCredential: "recovery-secret", provisioning: { seed: "new-seed", uri: "otpauth://new" }
      })),
      confirmRecovery: vi.fn().mockRejectedValue(new Error("connection ended after commit"))
    };
    const screen = render(<SessionProvider repository={iam}><Probe /></SessionProvider>);
    await act(async () => fireEvent.click(screen.getByText("login")));
    await act(async () => fireEvent.click(screen.getByText("enter-recovery")));
    await act(async () => fireEvent.click(screen.getByText("start-recovery")));
    await act(async () => fireEvent.click(screen.getByText("confirm-recovery")));
    expect(screen.getByTestId("phase").textContent).toBe("recovery-confirm-unknown");
    await act(async () => fireEvent.click(screen.getByText("leave-recovery")));
    await act(async () => fireEvent.click(screen.getByText("login")));
    expect(screen.getByTestId("phase").textContent).toBe("challenge-required");
    expect(inspectRecovery).not.toHaveBeenCalled();
    await act(async () => fireEvent.click(screen.getByText("verify")));
    expect(screen.getByTestId("phase").textContent).toBe("authenticated");
    expect(screen.getByTestId("authenticator-recovery").textContent).toBe("none");
  });

  it.each(["STARTED", "EXPIRED"] as const)("inspects the original recovery after a pre-commit confirmation loss resolves to %s", async (recoveryState) => {
    const iam = repository();
    let logins = 0;
    iam.login = vi.fn(async () => ({
      outcome: "CHALLENGE_REQUIRED" as const,
      challenge: {
        id: logins++ === 0 ? "login-original" : "login-after-loss",
        purpose: "LOGIN" as const,
        nextStep: logins === 1 ? "TOTP" as const : "RECOVER" as const,
        expiresAt: "2099-09-20T01:07:03Z"
      },
      challengeCredential: logins === 1 ? "original-secret" : "fresh-secret"
    }));
    const startRecovery = vi.fn(async (command: StartAuthenticatorRecoveryCommand) => ({
      recovery: { id: "recovery-pre-commit", requestId: command.requestId, state: "STARTED" as const, createdAt: "2026-09-21T01:00:00Z", expiresAt: "2099-09-20T01:07:03Z" },
      challenge: { id: "recovery-challenge", purpose: "RECOVERY" as const, nextStep: "ENROLLMENT" as const, expiresAt: "2099-09-20T01:07:03Z" },
      challengeCredential: "recovery-secret", provisioning: { seed: "never-persist", uri: "otpauth://never-persist" }
    }));
    const inspectRecovery = vi.fn(async (command) => ({
      id: "recovery-pre-commit", requestId: command.requestId, state: recoveryState,
      createdAt: "2026-09-21T01:00:00Z", expiresAt: "2099-09-20T01:07:03Z",
      ...(recoveryState === "EXPIRED" ? { completedAt: "2099-09-20T01:07:03Z" } : {})
    }));
    iam.authenticationChallenges = {
      verify: vi.fn(), changePassword: vi.fn(), startRecovery, inspectRecovery,
      confirmRecovery: vi.fn().mockRejectedValue(new Error("connection ended before commit"))
    };
    const screen = render(<SessionProvider repository={iam}><Probe /></SessionProvider>);
    await act(async () => fireEvent.click(screen.getByText("login")));
    await act(async () => fireEvent.click(screen.getByText("enter-recovery")));
    await act(async () => fireEvent.click(screen.getByText("start-recovery")));
    await act(async () => fireEvent.click(screen.getByText("confirm-recovery")));
    expect(screen.getByTestId("phase").textContent).toBe("recovery-confirm-unknown");
    const originalRequestId = startRecovery.mock.calls[0]![0].requestId as string;

    await act(async () => fireEvent.click(screen.getByText("leave-recovery")));
    await act(async () => fireEvent.click(screen.getByText("login")));
    expect(screen.getByTestId("phase").textContent).toBe("recovery-result-required");
    await act(async () => fireEvent.click(screen.getByText("inspect-recovery")));
    expect(inspectRecovery).toHaveBeenCalledWith({ challengeId: "login-after-loss", challengeCredential: "fresh-secret", requestId: originalRequestId });
    expect(screen.getByTestId("phase").textContent).toBe(recoveryState === "STARTED" ? "recovery-start-unknown" : "recovery-code-required");
    expect(screen.getByTestId("recovery").textContent).toBe("none");
    expect(startRecovery).toHaveBeenCalledOnce();
    expect(iam.authenticationChallenges.confirmRecovery).toHaveBeenCalledOnce();

    if (recoveryState === "STARTED") {
      await act(async () => fireEvent.click(screen.getByText("restart-recovery")));
      expect(screen.getByTestId("phase").textContent).toBe("recovery-code-required");
      expect(startRecovery).toHaveBeenCalledOnce();
    }
  });

  it("does not let one login name's unresolved recovery alter another identity's challenge", async () => {
    const iam = repository();
    iam.login = vi.fn(async ({ loginName }) => ({
      outcome: "CHALLENGE_REQUIRED" as const,
      challenge: { id: `challenge-${loginName}`, purpose: "LOGIN" as const, nextStep: "TOTP" as const, expiresAt: "2099-09-20T01:07:03Z" },
      challengeCredential: `secret-${loginName}`
    }));
    const inspectRecovery = vi.fn();
    iam.authenticationChallenges = {
      verify: vi.fn().mockResolvedValue({ outcome: "AUTHENTICATED", credential: `${secretCredential}-bravo`, mustChangePassword: false,
        session: { id: "session-bravo", organizationId: "organization-test", principalId: "principal-bravo", status: "ACTIVE", issuedAt: "2026-08-26T12:00:00Z", expiresAt: "2099-08-26T20:00:00Z" } }),
      changePassword: vi.fn(), inspectRecovery,
      startRecovery: vi.fn().mockRejectedValue(new Error("connection ended after request write")),
      confirmRecovery: vi.fn()
    };
    const screen = render(<SessionProvider repository={iam}><Probe /></SessionProvider>);
    await act(async () => fireEvent.click(screen.getByText("login")));
    await act(async () => fireEvent.click(screen.getByText("enter-recovery")));
    await act(async () => fireEvent.click(screen.getByText("start-recovery")));
    expect(screen.getByTestId("phase").textContent).toBe("recovery-start-unknown");
    await act(async () => fireEvent.click(screen.getByText("leave-recovery")));

    await act(async () => fireEvent.click(screen.getByText("login-b")));
    expect(screen.getByTestId("phase").textContent).toBe("challenge-required");
    expect(inspectRecovery).not.toHaveBeenCalled();
    await act(async () => fireEvent.click(screen.getByText("verify")));
    expect(screen.getByTestId("phase").textContent).toBe("authenticated");
    expect(screen.getByTestId("principal").textContent).toBe("bravo");
    expect(screen.getByTestId("authenticator-recovery").textContent).toBe("none");
  });

  it("does not turn a rejected challenge into a session", async () => {
    const iam = repository();
    iam.login = vi.fn().mockResolvedValue({ outcome: "CHALLENGE_REQUIRED", challenge: { id: "challenge-one", purpose: "LOGIN", nextStep: "TOTP", expiresAt: "2099-09-20T01:07:03Z" }, challengeCredential: "challenge-secret" });
    iam.authenticationChallenges = { verify: vi.fn().mockRejectedValue(new HttpProblem(401, "private")), changePassword: vi.fn() };
    const screen = render(<SessionProvider repository={iam}><Probe /></SessionProvider>);
    await act(async () => fireEvent.click(screen.getByText("login")));
    await act(async () => fireEvent.click(screen.getByText("verify")));
    expect(screen.getByTestId("phase").textContent).toBe("challenge-required");
    expect(screen.getByTestId("principal").textContent).toBe("none");
    expect(screen.getByTestId("error").textContent).toBe("invalidVerificationCode");
  });

  it.each(["success", "failure"] as const)("discards a late verify %s after cancellation and a newer login", async (result) => {
    const lateVerify = deferred<LoginResult>();
    const iam = repository();
    iam.login = vi.fn(async ({ loginName }) => loginName === "admin" ? {
      outcome: "CHALLENGE_REQUIRED" as const,
      challenge: { id: "challenge-a", purpose: "LOGIN" as const, nextStep: "TOTP" as const, expiresAt: "2099-09-20T01:07:03Z" },
      challengeCredential: "challenge-a-secret"
    } : {
      outcome: "AUTHENTICATED" as const,
      credential: `${secretCredential}-bravo`,
      mustChangePassword: false,
      session: { id: "session-bravo", organizationId: "organization-test", principalId: "principal-bravo", status: "ACTIVE" as const,
        issuedAt: "2026-08-26T12:00:00Z", expiresAt: "2099-08-26T20:00:00Z" }
    });
    iam.authenticationChallenges = { verify: vi.fn(() => lateVerify.promise), changePassword: vi.fn() };
    const screen = render(<SessionProvider repository={iam}><Probe /></SessionProvider>);
    await act(async () => fireEvent.click(screen.getByText("login")));
    await act(async () => fireEvent.click(screen.getByText("verify")));
    expect(screen.getByTestId("phase").textContent).toBe("verifying-challenge");
    await act(async () => fireEvent.click(screen.getByText("cancel-challenge")));
    await act(async () => fireEvent.click(screen.getByText("login-b")));
    expect(screen.getByTestId("principal").textContent).toBe("bravo");

    await act(async () => {
      if (result === "success") lateVerify.resolve({
        outcome: "AUTHENTICATED", credential: secretCredential, mustChangePassword: false,
        session: { id: "session-a", organizationId: "organization-test", principalId: "principal-a", status: "ACTIVE",
          issuedAt: "2026-08-26T12:00:00Z", expiresAt: "2099-08-26T20:00:00Z" }
      });
      else lateVerify.reject(new HttpProblem(401, "late-private-error"));
      await Promise.resolve();
    });
    expect(screen.getByTestId("phase").textContent).toBe("authenticated");
    expect(screen.getByTestId("principal").textContent).toBe("bravo");
    expect(screen.getByTestId("error").textContent).toBe("none");
  });

  it("discards a late verify result after the challenge expires and a newer login succeeds", async () => {
    vi.useFakeTimers({ now: new Date("2026-09-21T00:00:00Z") });
    const lateVerify = deferred<LoginResult>();
    const iam = repository();
    iam.login = vi.fn(async ({ loginName }) => loginName === "admin" ? {
      outcome: "CHALLENGE_REQUIRED" as const,
      challenge: { id: "challenge-expiring", purpose: "LOGIN" as const, nextStep: "TOTP" as const, expiresAt: "2026-09-21T00:00:01Z" },
      challengeCredential: "challenge-expiring-secret"
    } : {
      outcome: "AUTHENTICATED" as const,
      credential: `${secretCredential}-bravo`, mustChangePassword: false,
      session: { id: "session-bravo", organizationId: "organization-test", principalId: "principal-bravo", status: "ACTIVE" as const,
        issuedAt: "2026-08-26T12:00:00Z", expiresAt: "2099-08-26T20:00:00Z" }
    });
    iam.authenticationChallenges = { verify: vi.fn(() => lateVerify.promise), changePassword: vi.fn() };
    const screen = render(<SessionProvider repository={iam}><Probe /></SessionProvider>);
    await act(async () => fireEvent.click(screen.getByText("login")));
    await act(async () => fireEvent.click(screen.getByText("verify")));
    await act(async () => vi.advanceTimersByTime(1_001));
    expect(screen.getByTestId("phase").textContent).toBe("anonymous");
    expect(screen.getByTestId("error").textContent).toBe("challengeExpired");
    await act(async () => fireEvent.click(screen.getByText("login-b")));
    await act(async () => {
      lateVerify.resolve({
        outcome: "AUTHENTICATED", credential: secretCredential, mustChangePassword: false,
        session: { id: "session-a", organizationId: "organization-test", principalId: "principal-a", status: "ACTIVE",
          issuedAt: "2026-08-26T12:00:00Z", expiresAt: "2099-08-26T20:00:00Z" }
      });
      await Promise.resolve();
    });
    expect(screen.getByTestId("phase").textContent).toBe("authenticated");
    expect(screen.getByTestId("principal").textContent).toBe("bravo");
    expect(screen.getByTestId("error").textContent).toBe("none");
  });

  it.each(["success", "failure"] as const)("discards a late challenge-password %s after cancellation and a newer login", async (result) => {
    const latePassword = deferred<{ nextStep: "REAUTHENTICATE"; changedAt: string }>();
    const iam = repository();
    iam.login = vi.fn(async ({ loginName }) => loginName === "admin" ? {
      outcome: "CHALLENGE_REQUIRED" as const,
      challenge: { id: "challenge-a", purpose: "LOGIN" as const, nextStep: "TOTP" as const, expiresAt: "2099-09-20T01:07:03Z" },
      challengeCredential: "challenge-a-secret"
    } : {
      outcome: "AUTHENTICATED" as const,
      credential: `${secretCredential}-bravo`, mustChangePassword: false,
      session: { id: "session-bravo", organizationId: "organization-test", principalId: "principal-bravo", status: "ACTIVE" as const,
        issuedAt: "2026-08-26T12:00:00Z", expiresAt: "2099-08-26T20:00:00Z" }
    });
    iam.authenticationChallenges = {
      verify: vi.fn().mockResolvedValue({ outcome: "CHALLENGE_REQUIRED", challenge: {
        id: "challenge-password", purpose: "LOGIN", nextStep: "PASSWORD_CHANGE", expiresAt: "2099-09-20T01:07:03Z"
      }, challengeCredential: "challenge-password-secret" }),
      changePassword: vi.fn(() => latePassword.promise)
    };
    const screen = render(<SessionProvider repository={iam}><Probe /></SessionProvider>);
    await act(async () => fireEvent.click(screen.getByText("login")));
    await act(async () => fireEvent.click(screen.getByText("verify")));
    await act(async () => fireEvent.click(screen.getByText("challenge-change")));
    expect(screen.getByTestId("phase").textContent).toBe("changing-challenge-password");
    await act(async () => fireEvent.click(screen.getByText("cancel-challenge")));
    await act(async () => fireEvent.click(screen.getByText("login-b")));

    await act(async () => {
      if (result === "success") latePassword.resolve({ nextStep: "REAUTHENTICATE", changedAt: "2026-09-21T00:00:00Z" });
      else latePassword.reject(new HttpProblem(409, "late-private-error"));
      await Promise.resolve();
    });
    expect(screen.getByTestId("phase").textContent).toBe("authenticated");
    expect(screen.getByTestId("principal").textContent).toBe("bravo");
    expect(screen.getByTestId("challenge").textContent).toBe("none");
    expect(screen.getByTestId("error").textContent).toBe("none");
  });
});
