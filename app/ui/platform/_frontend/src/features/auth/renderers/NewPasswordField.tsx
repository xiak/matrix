"use client";

import { useState, type Ref } from "react";
import { useTranslations } from "next-intl";
import { FormField, PasswordInput } from "@ui/xiak";
import type { PasswordPolicy } from "../application/usePasswordRequirements";
import { checkNewPassword } from "../domain/passwordEntry";

type Props = {
  policy: PasswordPolicy;
  id: string;
  label: string;
  value: string;
  onChange(value: string): void;
  differentFrom?: string;
  inputRef?: Ref<HTMLInputElement>;
  placeholder?: string;
  name?: string;
  autoFocus?: boolean;
  disabled?: boolean;
  large?: boolean;
  attempted?: boolean;
  error?: string;
};

export function NewPasswordField({ policy, id, label, value, onChange, differentFrom, inputRef,
  placeholder, name, autoFocus, disabled, large, attempted, error }: Props) {
  const auth = useTranslations("Auth");
  const t = useTranslations("NewPassword");
  const [touched, setTouched] = useState(false);
  const { minimumLength: min, maximumLength: max } = policy.rules;
  const { length, checks } = checkNewPassword(value, policy.rules, differentFrom);
  const items = checks.map(check => ({ ...check, label: t(check.key, { min, max }) }));
  const failed = items.find(item => !item.met);
  const issue = error ?? ((touched || attempted) && failed ? value ? failed.label : t("required") : undefined);
  const hint = name === "newPassword" ? t("hint", { min, max }) : t("initialHint", { min, max });
  return <FormField id={id} label={label} hint={hint} error={issue} replaceHintOnError>
    <PasswordInput id={id} name={name} ref={inputRef} disabled={disabled} autoFocus={autoFocus}
      required value={value} autoComplete="new-password" placeholder={placeholder} controlSize={large ? "large" : undefined}
      invalid={Boolean(issue)} aria-describedby={id + (issue ? "-error" : "-hint")}
      onChange={event => onChange(event.target.value)}
      onBlur={() => { if (value) setTouched(true); }}
      showLabel={auth("showPassword")} hideLabel={auth("hidePassword")} capsLockLabel={auth("capsLock")}
      guidance={{ title: t("title"), counter: length + " / " + max, items, metLabel: t("met"),
        pendingLabel: t("pending"), notice: policy.status === "ready" ? undefined : t(policy.status) }} />
  </FormField>;
}
