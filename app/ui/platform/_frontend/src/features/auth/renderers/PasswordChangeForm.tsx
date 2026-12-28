"use client";

import { useId, useLayoutEffect, useRef, useState, type FormEvent } from "react";
import { useTranslations } from "next-intl";
import { ArrowRight, KeyRound } from "lucide-react";
import { Button, Card, Checkbox, FormField, Alert, PasswordInput, Typography, UnsavedChangesProvider } from "@ui/xiak";
import { useSession } from "../application/SessionProvider";
import { useRoleSession } from "../application/RoleSessionProvider";
import { checkNewPassword } from "../domain/passwordEntry";
import { usePasswordRequirements } from "../application/usePasswordRequirements";
import { NewPasswordField } from "./NewPasswordField";
import { useAccessDraft } from "./useAccessDraft";
import styles from "./LoginRenderer.module.css";
import securityStyles from "./MfaPreviewExperience.module.css";

export function PasswordChangeForm() {
  const session = useSession();
  return <UnsavedChangesProvider><PasswordChangeFields key={session.passwordChange.identity} mode="required" /></UnsavedChangesProvider>;
}

export function SelfPasswordSettings() {
  const session = useSession();
  const role = useRoleSession();
  if (!session.current || (session.phase !== "authenticated" && session.phase !== "revoking") || role.mode !== "USER") return null;
  return <SessionPasswordSettings key={session.passwordChange.identity} />;
}

function SessionPasswordSettings() {
  const t = useTranslations("SelfPassword");
  const session = useSession();
  const [editing, setEditing] = useState(false);
  const wasEditing = useRef(false);
  const trigger = useRef<HTMLButtonElement>(null);
  useLayoutEffect(() => { if (wasEditing.current && !editing) trigger.current?.focus(); wasEditing.current = editing; }, [editing]);
  const unknown = session.passwordChange.state === "outcome-unknown";
  return <Card variant="plain" className={securityStyles.password}>
    <Card.Header description={t("identity", { name: session.current?.loginName ?? "" })} actions={!editing &&
      <Button ref={trigger} onClick={() => { session.clearError(); setEditing(true); }} type="button" variant="secondary">
        {t(unknown ? "viewUnconfirmed" : "edit")}
      </Button>}>
      <KeyRound aria-hidden="true" className={securityStyles.icon} />
      <Typography.Title as="h3" level={3}>{t(editing ? "edit" : "title")}</Typography.Title>
    </Card.Header>
    {editing ? <PasswordChangeFields mode="self-service" onClose={() => setEditing(false)} /> :
      unknown && <Alert role="alert" status="warning">{t("unknown")}</Alert>}
  </Card>;
}

function PasswordChangeFields(props: { mode: "required" } | { mode: "self-service"; onClose(): void }) {
  const session = useSession();
  const t = useTranslations("Auth");
  const self = useTranslations("SelfPassword");
  const id = useId();
  const form = useRef<HTMLFormElement>(null);
  const heading = useRef<HTMLHeadingElement>(null);
  const currentInput = useRef<HTMLInputElement>(null);
  const newInput = useRef<HTMLInputElement>(null);
  const confirmInput = useRef<HTMLInputElement>(null);
  const finishAction = useRef<HTMLButtonElement>(null);
  const alive = useRef(true);
  const focusRejected = useRef(false);
  useLayoutEffect(() => {
    alive.current = true;
    if (heading.current) heading.current.focus({ preventScroll: true });
    else if (currentInput.current?.disabled) form.current?.focus();
    else currentInput.current?.focus();
    return () => { alive.current = false; };
  }, []);
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const policy = usePasswordRequirements("self");
  const [confirmedPassword, setConfirmedPassword] = useState("");
  const [revokeOtherSessions, setRevokeOtherSessions] = useState(true);
  const [completed, setCompleted] = useState(false);
  useLayoutEffect(() => { if (completed) finishAction.current?.focus(); }, [completed]);
  const [mismatch, setMismatch] = useState(false);
  const [invalidProductBounds, setInvalidProductBounds] = useState(false);
  const busy = session.passwordChange.state === "pending" || session.phase === "revoking";
  const unknown = session.passwordChange.state === "outcome-unknown";
  const required = props.mode === "required";
  const fieldIssue = mismatch ? "passwordMismatch" : null;
  const error = invalidProductBounds || (!required && fieldIssue) ? null : fieldIssue ?? session.error;
  const leave = useAccessDraft({ dirty: !completed && Boolean(currentPassword || newPassword || confirmedPassword), busy, title: self("leaveTitle"), description: self("leaveHint"), form });
  useLayoutEffect(() => { if (focusRejected.current && !busy && !unknown) { focusRejected.current = false; currentInput.current?.focus(); } }, [busy, unknown]);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy || unknown || completed) return;
    setMismatch(false);
    if (!checkNewPassword(newPassword, policy.rules).valid) { setInvalidProductBounds(true); newInput.current?.focus(); return; }
    if (newPassword !== confirmedPassword) { setMismatch(true); confirmInput.current?.focus(); return; }
    const accepted = await session.changePassword(currentPassword, newPassword, required || revokeOtherSessions);
    if (!alive.current) return;
    setCurrentPassword(""); setNewPassword(""); setConfirmedPassword("");
    if (!accepted) focusRejected.current = true;
    else if (!required) setCompleted(true);
  }

  if (completed && props.mode === "self-service") return <><Card.Body><Alert role="status" aria-label={self("result")} status="success">{self("success")}</Alert></Card.Body><Card.Footer><Button type="button" ref={finishAction} onClick={props.onClose}>{self("done")}</Button></Card.Footer></>;
  const title = required ? <div className={styles.cardHeading}>
      <p className={styles.eyebrow}>{t("firstLogin", { name: session.current?.loginName ?? "" })}</p>
      <h1 ref={heading} tabIndex={-1}>{t("changeTitle")}</h1><p>{t("changeHint")}</p>
    </div> : null;
  const fields = <>
      {unknown ? <Alert role="alert" status="warning">{self("unknown")}</Alert> : null}
      <FormField id={`${id}-current`} label={required ? t("currentPassword") : self("currentPassword")}>
        <PasswordInput controlSize={required ? "large" : undefined} autoComplete="current-password" capsLockLabel={t("capsLock")} disabled={busy || unknown}
          hideLabel={t("hidePassword")} id={`${id}-current`} name="currentPassword" ref={currentInput}
          onChange={(event) => setCurrentPassword(event.target.value)} required showLabel={t("showPassword")} value={currentPassword} />
      </FormField>
      <NewPasswordField id={`${id}-new`} label={t("newPassword")} policy={policy} inputRef={newInput}
        name="newPassword" disabled={busy || unknown} large={required} value={newPassword} attempted={invalidProductBounds}
        onChange={value => { setNewPassword(value); setMismatch(false); setInvalidProductBounds(false); }} />
      <FormField id={`${id}-confirm`} label={t("confirmPassword")} hint={required ? undefined : self("confirmHint")}
        replaceHintOnError={!required} error={!required && mismatch ? t("errors.passwordMismatch") : undefined}>
        <PasswordInput controlSize={required ? "large" : undefined}
          aria-describedby={required ? undefined : mismatch ? `${id}-confirm-error` : `${id}-confirm-hint`} autoComplete="new-password" capsLockLabel={t("capsLock")} disabled={busy || unknown}
          hideLabel={t("hidePassword")} id={`${id}-confirm`} invalid={mismatch} ref={confirmInput}
          name="confirmedPassword" onChange={(event) => { setConfirmedPassword(event.target.value); setMismatch(false); }}
          required showLabel={t("showPassword")} value={confirmedPassword} />
      </FormField>
      {required ? <Alert>{self("requiredPolicy")}</Alert> : <fieldset className={securityStyles.ruleFields}><legend>{self("sessionPolicy")}</legend><Checkbox checked={revokeOtherSessions} disabled={busy || unknown} onChange={(event) => setRevokeOtherSessions(event.target.checked)}>{self("revokeOthers")}</Checkbox><Typography.Text tone="muted">{self("retainHint")}</Typography.Text></fieldset>}
      {error && (!unknown || error === "logoutUnavailable") ? <Alert status="danger">{t(`errors.${error}`)}</Alert> : null}
  </>;
  const actions = <>
      <Button block={required} disabled={busy || unknown || !currentPassword || !newPassword || !confirmedPassword} size={required ? "large" : undefined} type="submit" loading={busy}>
        <ArrowRight aria-hidden="true" />{busy ? t("savingPassword") : required ? t("savePassword") : self("save")}
      </Button>
      {props.mode === "self-service" ? <Button disabled={busy} onClick={() => leave(props.onClose)} type="button" variant="ghost">{self("cancel")}</Button> : null}
      {required || unknown ? <Button block={required} disabled={busy} onClick={() => void session.logout()} type="button" variant="ghost">{session.phase === "revoking" ? t("exitingSession") : unknown ? self("signInAgain") : t("exitSession")}</Button> : null}
  </>;
  return <>
    {title}
    <form ref={form} tabIndex={required ? undefined : -1} aria-label={required ? t("changeTitle") : self("edit")} aria-busy={busy} className={required ? styles.form : securityStyles.passwordForm} id="password-change-form" onSubmit={submit}>
      {required ? <>{fields}{actions}</> : <>
        <Typography.Text tone="muted">{self("hint")}</Typography.Text>
        {fields}
        <div className={securityStyles.actions}>{actions}</div>
      </>}
    </form>
  </>;
}
