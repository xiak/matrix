"use client";

import { useRef, useState, type FormEvent } from "react";
import { useTranslations } from "next-intl";
import { Building2, Landmark, LockKeyhole, ShieldCheck, UserRound } from "lucide-react";
import { Button, FormField, Input, PasswordInput, Wizard } from "@ui/xiak";
import { useAccessDraft } from "@/features/auth/renderers/useAccessDraft";
import { useConsoleNavigation } from "@/features/control-plane/routes/ConsoleNavigation";
import { useEnterpriseCommand } from "../application/useEnterpriseCommand";
import { type Enterprise, type EnterpriseDetail, validName, validId, validLimit, validLogin, validPassword } from "../domain/enterprise";
import { addTenant, openEnterprise } from "../repositories/httpEnterprise";
import { ProvisionResult } from "./ProvisionResult";
import { CommandFeedback } from "./EnterpriseFeedback";
import styles from "./Enterprise.module.css";

const list = "/console/?view=enterprises";
const initial = {
  displayName: "", id: "", accountLimit: "1", tenantName: "", tenantId: "", rootName: "", rootLogin: "",
  rootPassword: "", adminName: "", adminLogin: "", adminPassword: ""
};
const steps = {
  company: ["displayName", "id", "accountLimit"],
  tenant: ["tenantName", "tenantId", "rootName", "rootLogin", "rootPassword"],
  administrator: ["adminName", "adminLogin", "adminPassword"],
  review: []
} as const;
type Field = keyof typeof initial;
type Step = keyof typeof steps;

export function ProvisionEnterprise({ enterprise }: { enterprise?: Enterprise }) {
  const t = useTranslations("Enterprise");
  const auth = useTranslations("Auth");
  const iam = useTranslations("AccountAccess");
  const navigation = useConsoleNavigation();
  const form = useRef<HTMLFormElement>(null);
  const [draft, setDraft] = useState(initial);
  const [index, setIndex] = useState(0);
  const [attempted, setAttempted] = useState(false);
  const [created, setCreated] = useState<EnterpriseDetail>();
  const command = useEnterpriseCommand();
  const order: Step[] = enterprise ? ["tenant", "review"] : ["company", "tenant", "administrator", "review"];
  const step = order[index]!;
  const title = t(enterprise ? "addTenant" : "open");
  const back = enterprise ? list + "&id=" + encodeURIComponent(enterprise.id) : list;
  const dirty = !created && !command.blocked && (Object.keys(initial) as Field[]).some(k => initial[k] !== draft[k]);
  useAccessDraft({ dirty, busy: command.busy, title: t("leave"), description: t("discard"), form });

  if (created) return <ProvisionResult result={created} tenantId={draft.tenantId.trim()}
    administrator={enterprise ? undefined : draft.adminLogin.trim()} />;

  function error(field: Field) {
    const raw = draft[field];
    const value = raw.trim();
    switch (field) {
      case "id": case "tenantId": return validId(value) ? undefined : t("idRule");
      case "accountLimit": return /^\d+$/.test(value) && validLimit(Number(value)) ? undefined : t("limitRule", { used: 1 });
      case "adminLogin": case "rootLogin":
        if (field === "adminLogin" && value && value === draft.rootLogin.trim()) return t("differentLogin");
        return validLogin(value) ? undefined : iam("loginHint");
      case "adminPassword": case "rootPassword":
        if (field === "adminPassword" && raw && raw === draft.rootPassword) return t("differentPassword");
        return validPassword(raw) ? undefined : t("passwordRule");
      default: return validName(value) ? undefined : t("nameRule");
    }
  }
  function input(field: Field) {
    const id = "provision-" + field;
    const feedback = attempted ? error(field) : undefined;
    const secret = field === "adminPassword" || field === "rootPassword";
    const hint = secret ? t("passwordRule") :
      field === "accountLimit" ? t("limitHelp") : field === "id" ? t("idHint") :
      field === "tenantId" ? t("tenantIdHint") : field === "adminLogin" ? t("adminHint", { id: draft.tenantId.trim() }) :
      field === "rootLogin" ? iam("primaryLoginHint") : "\u00a0";
    const placeholder = secret ? t("passwordSample") : field === "accountLimit" ? "1" : field === "id" ? t("idSample") :
      field === "displayName" ? t("nameSample") : field === "tenantId" ? t("tenantIdSample") :
      field === "tenantName" ? t("tenantSample") : field.endsWith("Name") ? t("personSample") : t("loginSample");
    const props = { id, placeholder, required: true, value: draft[field], "aria-invalid": !!feedback,
      "aria-describedby": id + (feedback ? "-error" : "-hint"),
      onChange: (event: React.ChangeEvent<HTMLInputElement>) => setDraft({ ...draft, [field]: event.target.value }) };
    return <div key={field} className={secret ? styles.wide : undefined}>
      <FormField id={id} label={t(field)} hint={hint} error={feedback} replaceHintOnError>
        {secret ? <PasswordInput {...props} autoComplete="new-password" showLabel={auth("showPassword")}
          hideLabel={auth("hidePassword")} capsLockLabel={auth("capsLock")} /> :
          <Input {...props} autoComplete="off" spellCheck={false}
            inputMode={field === "accountLimit" ? "numeric" : undefined} maxLength={field === "accountLimit" ? 5 : 256} />}
      </FormField>
    </div>;
  }
  function changeStep(next: number) {
    if (command.busy || command.blocked) return;
    setAttempted(false);
    command.clear();
    setIndex(next);
  }
  async function submit(event: FormEvent) {
    event.preventDefault();
    if (created || command.busy || command.blocked) return;
    const invalid = steps[step].find(field => error(field));
    if (invalid) {
      setAttempted(true);
      form.current?.querySelector<HTMLInputElement>("#provision-" + invalid)?.focus();
      return;
    }
    if (step !== "review") { changeStep(index + 1); return; }
    const account = { id: draft.tenantId.trim(), displayName: draft.tenantName.trim(), rootLoginName: draft.rootLogin.trim(),
      rootDisplayName: draft.rootName.trim(), initialPassword: draft.rootPassword };
    const result = await command.submit((credential, requestId) => enterprise ? addTenant(credential, enterprise, account, requestId) :
      openEnterprise(credential, { id: draft.id.trim(), displayName: draft.displayName.trim(), accountLimit: Number(draft.accountLimit), account,
        administrator: { loginName: draft.adminLogin.trim(), displayName: draft.adminName.trim(), initialPassword: draft.adminPassword }
      }, requestId));
    setDraft({ ...draft, adminPassword: "", rootPassword: "" });
    if (result) setCreated(result);
    else setIndex(order.indexOf("tenant"));
  }
  const review = <dl className={styles.facts}>
    <div><dt>{t("company")}</dt><dd>{enterprise?.displayName ?? draft.displayName.trim()} · {enterprise?.id ?? draft.id.trim()}</dd></div>
    <div><dt>{t("accountLimit")}</dt><dd>{enterprise?.accountLimit ?? draft.accountLimit}</dd></div>
    <div><dt>{t(enterprise ? "extra" : "tenant")}</dt><dd>{draft.tenantName.trim()} · {draft.tenantId.trim()}</dd></div>
    <div><dt>{t("rootLogin")}</dt><dd>{draft.rootName.trim()} · <code>{draft.rootLogin.trim()}</code></dd></div>
    {!enterprise && <div><dt>{t("administrator")}</dt><dd>{draft.adminName.trim()} · <code>{draft.adminLogin.trim()}@{draft.tenantId.trim()}</code></dd></div>}
  </dl>;
  const preview = [
    { icon: Building2, name: enterprise?.displayName ?? draft.displayName, label: t("company"), text: enterprise?.id ?? draft.id },
    { icon: Landmark, name: draft.tenantName, label: t("tenantName"), text: draft.tenantId },
    { icon: UserRound, name: draft.rootName, label: t("root"), text: draft.rootLogin || t("ownerHint") },
    ...enterprise ? [] : [{ icon: ShieldCheck, name: draft.adminName, label: t("administrator"),
      text: draft.adminLogin ? draft.adminLogin + "@" + draft.tenantId : t("directorHint") }]
  ];
  return <Wizard className={styles.wizard} label={title} steps={order.map(id => ({ id, label: t(enterprise && id === "tenant" ? "extra" : id) }))} currentStep={index}
    title={t(step === "company" ? "companyTitle" : step === "administrator" ? "adminTitle" : step === "review" ? "review" : enterprise ? "extraTitle" : "firstTitle")}
    formRef={form} description={step === "tenant" ? (enterprise ? t("extraHint", { name: enterprise.displayName }) : t("firstHint")) :
      t(step === "company" ? "companyHint" : step === "administrator" ? "administratorHint" : "reviewHint")}
    busy={command.busy} onStepChange={command.blocked ? undefined : changeStep} onSubmit={submit}
    hint={<><LockKeyhole aria-hidden="true" />{t("secretHint")}</>}
    actions={<>
      <Button variant="ghost" disabled={command.busy} onClick={() => navigation.navigate(back)}>{iam("cancel")}</Button>
      {index > 0 && !command.blocked && <Button variant="secondary" disabled={command.busy} onClick={() => changeStep(index - 1)}>{t("previous")}</Button>}
      {!command.blocked && <Button type="submit" loading={command.busy}>{step === "review" ? title : t("next")}</Button>}
    </>}>
    <div className={styles.stack}>
      <CommandFeedback command={command} refresh={() => navigation.navigate(back, { replace: true })} />
      {step === "review" || command.blocked ? review : <div className={styles.onboarding}>
        <div className={styles.fields}>{steps[step].map(input)}</div>
        <aside className={styles.preview} aria-label={t("preview")}>
          <h3>{t("preview")}</h3>
          {preview.map(({ icon: Icon, name, label, text }) => <div key={label} className={styles.previewItem}>
            <Icon aria-hidden="true" /><div><strong>{name.trim() || label}</strong>
              <small>{text.trim() || t("pendingName")}</small></div>
          </div>)}
        </aside>
      </div>}
    </div>
  </Wizard>;
}
