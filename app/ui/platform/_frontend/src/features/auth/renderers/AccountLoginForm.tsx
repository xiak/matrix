"use client";

import { useEffect, useRef, useState, type FormEvent } from "react";
import * as Popper from "@radix-ui/react-popper";
import { useRouter } from "next/navigation";
import { useTranslations } from "next-intl";
import { ArrowRight, CircleHelp } from "lucide-react";
import { Button, FormField, Alert, Input, PasswordInput, Tabs } from "@ui/xiak";
import { useSession } from "../application/SessionProvider";
import { validProviderId } from "../domain/accounts";
import { uxPreviewEnabled } from "@/infrastructure/runtime/uxPreviewMode";
import { preparePreviewPersonalMfaDemo } from "../repositories/previewIamRepository";
import styles from "./LoginRenderer.module.css";

function LoginNameHelp() {
  const t = useTranslations("Auth");
  const container = useRef<HTMLDivElement>(null);
  const [open, setOpen] = useState<"hover" | "focus" | "pinned" | null>(null);
  useEffect(() => {
    if (!open) return;
    function dismiss(event: PointerEvent) {
      if (!container.current?.contains(event.target as Node)) setOpen(null);
    }
    function escape(event: KeyboardEvent) {
      if (event.key === "Escape") setOpen(null);
    }
    document.addEventListener("pointerdown", dismiss);
    document.addEventListener("keydown", escape);
    return () => {
      document.removeEventListener("pointerdown", dismiss);
      document.removeEventListener("keydown", escape);
    };
  }, [open]);

  return <div ref={container} className={styles.formatHelp}
    onPointerEnter={(event) => { if (event.pointerType === "mouse") setOpen((state) => state ?? "hover"); }}
    onPointerLeave={() => setOpen((state) => state === "hover" ? null : state)}
    onBlur={() => setOpen(null)}>
    <Popper.Root>
      <Popper.Anchor asChild>
        <Button size="small" variant="ghost" aria-label={t("formatHelp")} aria-expanded={Boolean(open)}
          aria-controls="login-name-hint" aria-describedby="login-name-hint" onFocus={() => setOpen((state) => state ?? "focus")}
          onClick={() => setOpen((state) => state === "pinned" ? null : "pinned")}>
          <CircleHelp aria-hidden="true" /><span>{t("formatHelp")}</span>
        </Button>
      </Popper.Anchor>
      <Popper.Content side="top" align="end" collisionPadding={10} className={styles.formatPopover}
        id="login-name-hint" role="tooltip" hidden={!open} onMouseDown={(event) => event.preventDefault()}>
        <div className={styles.formatBody}>
          <code><span>developer</span>@<span>acme</span></code>
          <p>{t("childUserHelp", { user: "developer" })}</p>
          <p>{t("childAccountHelp", { account: "acme" })}</p>
          <p>{t("childEmailHelp")}</p>
        </div>
      </Popper.Content>
    </Popper.Root>
  </div>;
}

export function AccountLoginForm({ returnTo, onPreviewEnrollment }: { returnTo: string; onPreviewEnrollment?: () => void }) {
  const router = useRouter();
  const session = useSession();
  const t = useTranslations("Auth");
  const [callback, setCallback] = useState(() => {
    if (!session.startFederation) return null;
    if (returnTo === "/console/?sso=failed") return "failed";
    if (returnTo === "/console/?sso=local-logout") return "localLogout";
    return returnTo === "/console/?sso=logout" ? "logout" : null;
  });
  const [mode, setMode] = useState<"primary" | "subaccount" | "federated">(callback ? "federated" : "primary");
  const [loginName, setLoginName] = useState(callback ? "" : "admin");
  const [accountId, setAccountId] = useState("");
  const [providerId, setProviderId] = useState("");
  const validAccount = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(accountId);
  const validProvider = validProviderId(providerId);
  useEffect(() => {
    if (callback && window.location.pathname === "/console/" && window.location.search === returnTo.slice("/console/".length)) {
      window.history.replaceState(window.history.state, "", "/console/");
    }
  }, [callback, returnTo]);
  const [password, setPassword] = useState("");
  const [formError, setFormError] = useState<"primaryIdentifier" | "childIdentifier" | null>(null);
  const [submission, setSubmission] = useState<"login" | "preview" | "mfa" | null>(null);
  const nameInput = useRef<HTMLInputElement>(null);
  const passwordInput = useRef<HTMLInputElement>(null);
  const busy = session.phase === "authenticating";
  const error = formError ?? session.error ?? (callback === "failed" ? "federationFailed" : null);
  const invalidCredentials = error === "invalidCredentials";
  const wrongMode = (mode === "subaccount") !== loginName.includes("@");
  const invalidName = (Boolean(formError) && wrongMode) || error === "invalidLoginFormat";
  const nameDescription = [invalidName || invalidCredentials ? "login-error" : null, mode === "subaccount" ? "login-name-hint" : null]
    .filter(Boolean).join(" ") || undefined;
  useEffect(() => {
    if (busy || document.activeElement !== document.body) return;
    if (invalidName) nameInput.current?.focus({ preventScroll: true });
    else if (invalidCredentials) passwordInput.current?.focus({ preventScroll: true });
  }, [busy, invalidName, invalidCredentials]);

  function changeMode(next: string) {
    if ((next !== "primary" && next !== "subaccount" && next !== "federated") || busy) return;
    setCallback(null);
    setMode(next);
    setLoginName("");
    setPassword("");
    setFormError(null);
    session.clearError();
  }

  async function submitLogin(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    if (wrongMode) {
      setFormError(mode === "subaccount" ? "childIdentifier" : "primaryIdentifier");
      nameInput.current?.focus();
      return;
    }
    setSubmission("login");
    const outcome = await session.login(loginName.trim(), password);
    setFormError(null);
    setPassword("");
    setSubmission(null);
    if (outcome === "authenticated") router.replace(returnTo, { scroll: false });
  }

  async function enterPreview() {
    if (busy) return;
    setPassword("");
    setSubmission("preview");
    const outcome = await session.login("preview-admin", "experience-only");
    setFormError(null);
    setSubmission(null);
    if (outcome === "authenticated") router.replace(returnTo, { scroll: false });
  }

  async function enterMfaPreview() {
    if (busy) return;
    preparePreviewPersonalMfaDemo();
    setPassword("");
    setSubmission("mfa");
    const outcome = await session.login("preview-admin", "experience-only");
    setFormError(null);
    setSubmission(null);
    if (outcome === "authenticated") router.replace(returnTo, { scroll: false });
  }

  return <>
    <div className={`${styles.cardHeading} ${styles.loginHeading}`}>
      <h1>{t("welcome")}</h1>
      <p aria-hidden={error ? true : undefined} role={callback && !error ? "status" : undefined}>
        {callback === "logout" || callback === "localLogout" ? t(`sso.${callback}`) :
          mode === "federated" ? t("sso.hint") : t("welcomeHint")}
      </p>
      {error ? <Alert className={styles.loginError} id="login-error" status="danger">{t(`errors.${error}`)}</Alert> : null}
    </div>
    <Tabs.Root value={mode} onValueChange={changeMode}>
      <Tabs.List aria-label={t("mode")} className={session.startFederation ? styles.signInMethods : undefined}>
        <Tabs.Trigger disabled={busy} value="primary">{t("primary")}</Tabs.Trigger>
        <Tabs.Trigger disabled={busy} value="subaccount">{t("subaccount")}</Tabs.Trigger>
        {session.startFederation && <Tabs.Trigger disabled={busy} value="federated">{t("sso.label")}</Tabs.Trigger>}
      </Tabs.List>
      <Tabs.Content value={mode}>
        {mode === "federated" ? <form aria-busy={busy} aria-describedby={error ? "login-error" : undefined}
          className={styles.form} id="sso-form" onSubmit={event => {
            event.preventDefault();
            if (busy || !validProvider || !validAccount) return;
            void session.startFederation?.(accountId, providerId);
          }}>
          <FormField id="sso-account" label={t("sso.account")}>
            <Input autoCapitalize="none" autoComplete="off" id="sso-account" controlSize="large"
              disabled={busy} maxLength={128} required spellCheck={false} invalid={!!accountId && !validAccount}
              placeholder={t("sso.accountExample")} name="accountId" value={accountId} onChange={e => setAccountId(e.target.value)} />
          </FormField>
          <FormField id="sso-provider" label={t("sso.provider")}>
            <Input autoCapitalize="none" autoComplete="off" id="sso-provider" controlSize="large"
              disabled={busy} maxLength={63} required spellCheck={false} invalid={!!providerId && !validProvider}
              placeholder={t("sso.providerExample")} name="providerId" value={providerId} onChange={e => setProviderId(e.target.value)} />
          </FormField>
          <Button block disabled={busy || !validAccount || !validProvider} loading={busy} size="large" type="submit">
            {t(busy ? "sso.redirecting" : "sso.continue")}{!busy && <ArrowRight aria-hidden />}
          </Button>
        </form> : <form aria-busy={busy} aria-describedby={error ? "login-error" : undefined} className={styles.form} id="login-form" onSubmit={submitLogin}>
          <FormField id="login-name" label={t(mode === "primary" ? "loginName" : "childLoginName")}
            labelAction={mode === "subaccount" ? <LoginNameHelp /> : null}>
            <Input ref={nameInput} controlSize="large" aria-describedby={nameDescription} invalid={invalidName}
              autoCapitalize="none" autoComplete="username" disabled={busy} id="login-name"
              maxLength={mode === "primary" ? 64 : 193} name="loginName"
              onChange={(event) => setLoginName(event.target.value)}
              placeholder={t(mode === "primary" ? "loginPlaceholder" : "childPlaceholder")}
              required spellCheck={false} type="text" value={loginName} />
          </FormField>
          <div className={styles.loginPassword}>
            <FormField id="login-password" label={t("password")}>
              <PasswordInput ref={passwordInput} controlSize="large" autoComplete="current-password" capsLockLabel={t("capsLock")}
                disabled={busy} hideLabel={t("hidePassword")} id="login-password" key={mode}
                aria-describedby={invalidCredentials ? "login-error" : undefined} maxLength={128} name="password"
                onChange={(event) => setPassword(event.target.value)}
                placeholder={t("passwordPlaceholder")} required showLabel={t("showPassword")} value={password} />
            </FormField>
          </div>
          <Button block disabled={busy || !loginName.trim() || !password} size="large" type="submit" loading={busy && submission === "login"}>
            {t(busy && submission === "login" ? "signingIn" : "signIn")}{!busy ? <ArrowRight aria-hidden="true" /> : null}
          </Button>
        </form>}
      </Tabs.Content>
    </Tabs.Root>
    {uxPreviewEnabled ? <div className={styles.previewEntry}>
      <div className={styles.previewHeading}><strong>{t("previewTitle")}</strong><span>MOCK</span></div>
      <p>{t("previewDescription")}</p>
      <Button block disabled={busy} onClick={() => void enterPreview()} variant="secondary" loading={busy && submission === "preview"}>
        {t(busy && submission === "preview" ? "previewPending" : "previewAction")}<ArrowRight aria-hidden="true" />
      </Button>
      <Button block disabled={busy} onClick={() => void enterMfaPreview()} variant="ghost" loading={busy && submission === "mfa"}>
        {t("previewMfaAction")}
      </Button>
      {onPreviewEnrollment ? <Button block disabled={busy} onClick={onPreviewEnrollment} variant="ghost">
        {t("previewEnrollmentAction")}
      </Button> : null}
    </div> : null}
  </>;
}
