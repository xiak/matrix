"use client";

import { useId, useRef, useState } from "react";
import { useTranslations } from "next-intl";
import { Plus, RefreshCw } from "lucide-react";
import { Alert, Badge, Card, Button, LoadingFeedback, Checkbox, ContentPage, Dialog, EmptyState, FormField, Input, NativeSelect, Table, Tabs, UserReference } from "@ui/xiak";
import { useTenantFederation } from "../application/useTenantFederation";
import { validFederationSubject, type AccountIdentity, type FederationBinding, type FederationProvider } from "../domain/accounts";
import { FederationBoundaryOverview, type FederationBoundaryFocus } from "./FederationBoundaryOverview";
import { useAccessDraft } from "./useAccessDraft";
import styles from "./AccountAccessRenderer.module.css";

const roleSteps = ["provider", "assertion", "mapping", "trust", "permission", "session"] as const;
const userSteps = ["provider", "mapping", "session", "authorization"] as const;
const roleRequirements = ["protocol", "mapping", "trust", "recovery", "audit"] as const;
const userRequirements = ["installation", "trust", "identity", "recovery", "audit"] as const;

// Both paths are informational. Only IAM can establish trust, map identities or issue sessions.
export function AccessFederationWorkspace({ current, accountId }: { current: FederationBoundaryFocus; accountId: string }) {
  const id = useId();
  const boundary = useTranslations("IamWorkspace.federationBoundary");
  const role = useTranslations("IamWorkspace.roleSsoJourney");
  const user = useTranslations("IamWorkspace.userSsoConcept");
  const rolePath = current === "role";
  const steps = rolePath
    ? roleSteps.map((step) => ({
      id: step, title: role(`steps.${step}.title`), detail: role(`steps.${step}.detail`),
      state: step === "session" ? role("states.notIssued") : null
    }))
    : userSteps.map((step) => ({
      id: step, title: user(`journey.${step}.title`), detail: user(`journey.${step}.detail`),
      state: step === "session" || step === "authorization" ? user(`journey.${step}.state`) : null
    }));
  const requirements = rolePath
    ? roleRequirements.map((key) => ({ id: key, title: role(`readiness.${key}.title`), detail: role(`readiness.${key}.detail`) }))
    : userRequirements.map((key) => ({ id: key, title: user(`readiness.${key}.title`), detail: user(`readiness.${key}.detail`) }));

  return <div className={styles.identitySections}>
    <div className={styles.identityNotice}>
      <Badge status="warning">{boundary("state")}</Badge>
      <span>{boundary("boundary")}</span>
    </div>
    <section aria-labelledby={`${id}-journey`}>
      <Card variant="plain">
        <Card.Header description={rolePath ? role("journeyHint") : user("journeyHint")} actions={<Badge status="neutral">{accountId}</Badge>}>
          <h2 className={styles.stepTitle} id={`${id}-journey`}>{rolePath ? role("journeyTitle") : user("journeyTitle")}</h2>
        </Card.Header>
        <ol className={styles.identitySteps}>
          {steps.map((step) => <li key={step.id}>
            <div className={styles.identityStepTitle}>
              <strong>{step.title}</strong>
              {step.state && <Badge status="neutral">{step.state}</Badge>}
            </div>
            <p>{step.detail}</p>
          </li>)}
        </ol>
      </Card>
    </section>
    <section aria-labelledby={`${id}-readiness`}>
      <Card variant="plain">
        <Card.Header description={rolePath ? role("readinessHint") : user("readinessHint")} actions={<Badge status="neutral">{rolePath ? role("states.notReady") : user("notReady")}</Badge>}>
          <h2 className={styles.stepTitle} id={`${id}-readiness`}>{rolePath ? role("readinessTitle") : user("readinessTitle")}</h2>
        </Card.Header>
        <ol className={styles.identitySteps}>
          {requirements.map((item) => <li key={item.id}><strong>{item.title}</strong><p>{item.detail}</p></li>)}
        </ol>
      </Card>
    </section>
    <FederationBoundaryOverview current={current} />
  </div>;
}

type Settings = ReturnType<typeof useTenantFederation>;
type Directory = NonNullable<Settings["directory"]>;

export function TenantFederation({ identity, view, initialProvider, onConfigure }: {
  identity: AccountIdentity;
  view: "providers" | "user-sso";
  initialProvider: string | null;
  onConfigure(providerId: string): void;
}) {
  const t = useTranslations("TenantFederation");
  const edit = view === "user-sso";
  const settings = useTenantFederation(identity, edit);
  const { issue, directory, reload } = settings;
  const [selected, choose] = useState(initialProvider);
  const provider = selected === null ? directory?.providers[0] : directory?.providers.find(p => p.providerId === selected);
  const content = issue ? <EmptyState title={t(`issues.${issue}`)} action={<Button variant="secondary" onClick={reload}>{t("reload")}</Button>} /> :
    !directory ? <LoadingFeedback label={t("loading")} /> :
    !provider && directory.providers.length > 0 ? <EmptyState title={t("unregistered")}
      action={<Button variant="secondary" onClick={() => choose(null)}>{t("chooseAvailable")}</Button>} /> :
    !provider ? <EmptyState title={t("empty")} description={t("emptyHint")} /> :
    edit ? <UserFederation key={JSON.stringify([provider.providerId, provider.version])} accountId={identity.account.id}
      provider={provider} directory={directory} choose={choose} settings={settings} /> :
    <div className={styles.stack}>
      <p className={styles.note}>{t("registeredHint")}</p>
      <Table aria-label={t("registered")} mobileLayout="stack" className={styles.compactTable}>
        <thead><tr>{(["source", "protocol", "status", "count", "actions"] as const).map(key =>
          <th scope="col" key={key}>{t(key)}</th>)}</tr></thead>
        <tbody>{directory.providers.map(item => <tr key={item.providerId}>
          <td><strong>{item.displayName}</strong><div className={styles.note}>{item.providerId}</div></td>
          <td data-label={t("protocol")}>{item.protocol}</td>
          <td data-label={t("status")}><Badge status={item.enabled ? "success" : "neutral"}>{t(item.enabled ? "enabled" : "disabled")}</Badge></td>
          <td data-label={t("count")}>{item.bindings.length}</td>
          <td><Button size="small" variant="ghost" aria-label={t("configureName", { name: item.displayName })}
            onClick={() => onConfigure(item.providerId)}>{t("configure")}</Button></td>
        </tr>)}</tbody>
      </Table>
    </div>;
  return <section className={styles.stack}>
    <ContentPage.Heading title={t(edit ? "settings" : "sources")} scrollKey={view}
      actions={!edit && <Button variant="ghost" aria-label={t("reload")} iconOnly disabled={!directory} onClick={reload}><RefreshCw aria-hidden /></Button>} />
    {edit ? content : <Tabs.Root defaultValue="providers">
      <Tabs.Bar actions={<ContentPage.ActionSlot />}><Tabs.List variant="underline" aria-label={t("sources")}>
        <Tabs.Trigger value="providers">{t("registered")}</Tabs.Trigger>
        <Tabs.Trigger value="roles">{t("rolePreview")}</Tabs.Trigger>
      </Tabs.List></Tabs.Bar>
      <Tabs.Content value="providers">{content}</Tabs.Content>
      <Tabs.Content value="roles"><AccessFederationWorkspace current="role" accountId={identity.account.id} /></Tabs.Content>
    </Tabs.Root>}
  </section>;
}

function UserFederation({ provider, directory, settings, accountId, choose }: {
  provider: FederationProvider; directory: Directory; settings: Settings; accountId: string; choose(id: string): void;
}) {
  const t = useTranslations("TenantFederation");
  const { saving, saved, save, reload } = settings;
  const [enabled, setEnabled] = useState(provider.enabled);
  const [bindings, setBindings] = useState(provider.bindings);
  const [dialog, setDialog] = useState<"add" | "confirm" | null>(null);
  const [subject, setSubject] = useState("");
  const [userId, setUserId] = useState("");
  const section = useRef<HTMLElement>(null);
  const memberNames = new Map(directory.members.map(m => [m.id, m.loginName]));
  const same = (list: FederationBinding[], entry: FederationBinding) =>
    list.some(b => b.subject === entry.subject && b.userId === entry.userId);
  const added = bindings.filter(binding => !same(provider.bindings, binding));
  const removed = provider.bindings.filter(binding => !same(bindings, binding));
  const dirty = enabled !== provider.enabled || !!added.length || !!removed.length;
  const leave = useAccessDraft({ dirty: dirty || !!subject || !!userId, busy: saving, title: t("discard"),
    description: t("discardHint"), form: section });
  const available = directory.members.filter(member => !bindings.some(b => b.userId === member.id));
  const invalid = bindings.some(b => !memberNames.has(b.userId));
  const warning = enabled && (!bindings.length ? "requireBinding" : invalid ? "removeInvalid" : null);
  const subjectIssue = !subject ? null : !validFederationSubject(subject) ? "invalidSubject"
    : bindings.some(binding => binding.subject === subject) ? "duplicate" : null;
  function close() {
    setDialog(null);
    setSubject("");
    setUserId("");
  }
  return <section ref={section} tabIndex={-1} className={styles.stack}>
    <div className={styles.federationControls}>
      <FormField label={t("source")} id="sso-source">
        <NativeSelect name="providerId" id="sso-source" disabled={saving} value={provider.providerId}
          onChange={event => { const id = event.target.value; leave(() => choose(id)); }}>
          {directory.providers.map(p => <option key={p.providerId} value={p.providerId}>{p.displayName} · {p.protocol} · {p.providerId}</option>)}
        </NativeSelect>
      </FormField>
      <Checkbox checked={enabled} disabled={saving} onChange={event => setEnabled(event.target.checked)}>{t("enable")}</Checkbox>
      <Button iconOnly variant="ghost" aria-label={t("reload")} disabled={saving} onClick={() => leave(reload)}><RefreshCw aria-hidden /></Button>
    </div>
    <div className={styles.federationMeta}>
      <span>{t("account")} <strong>{accountId}</strong></span>
      <span>{t("providerCode")} <strong>{provider.providerId}</strong></span>
      <span>{t("issuer")} <code>{provider.issuer}</code></span>
    </div>
    <div className={styles.securityCheckHeading}>
      <h2 className={styles.stepTitle}>{t("bindings", { count: bindings.length })}</h2>
      <Button variant="secondary" disabled={saving || bindings.length >= 100 || !available.length}
        onClick={() => setDialog("add")}><Plus aria-hidden />{t("add")}</Button>
    </div>
    <p className={styles.note}>{t("bindingHint")}</p>
    {warning && <Alert status="warning">{t(warning)}</Alert>}
    {saved && !dirty && <Alert status="success" role="status">{t("saved")}</Alert>}
    <Table aria-label={t("bindingTable")} mobileLayout="stack" className={styles.compactTable}>
      <thead><tr><th scope="col">{t("subject")}</th><th scope="col">{t("member")}</th><th scope="col">{t("actions")}</th></tr></thead>
      <tbody>{bindings.map(binding => <tr key={binding.subject}>
        <td data-label={t("subject")}><code>{binding.subject}</code></td>
        <td data-label={t("member")}>{!memberNames.has(binding.userId) && <Badge status="warning">{t("inactive")}</Badge>}
          <UserReference userId={binding.userId} username={memberNames.get(binding.userId)} label={t("member")} /></td>
        <td><Button variant="ghost" size="small" disabled={saving} aria-label={t("removeName", { name: memberNames.get(binding.userId) ?? binding.userId })}
          onClick={() => setBindings(bindings.filter(item => item !== binding))}>{t("remove")}</Button></td>
      </tr>)}
      {!bindings.length && <tr><td colSpan={3}>{t(directory.members.length ? "noBindings" : "noMembers")}</td></tr>}</tbody>
    </Table>
    <div className={styles.actions}>
      <Button disabled={saving || !dirty || !!warning} onClick={() => setDialog("confirm")}>{t("save")}</Button>
      <Button variant="ghost" disabled={saving || !dirty} onClick={() => { setEnabled(provider.enabled); setBindings(provider.bindings); }}>{t("reset")}</Button>
    </div>
    {dialog === "add" && <Dialog open title={t("add")} closeLabel={t("cancel")} onClose={close}
      footer={<><Button variant="ghost" onClick={close}>{t("cancel")}</Button>
        <Button type="submit" form="add-sso-binding" disabled={!subject || !!subjectIssue || !userId}>{t("addToList")}</Button></>}>
      <form id="add-sso-binding" className={styles.form} onSubmit={e => {
        e.preventDefault();
        if (!subject || subjectIssue || !available.some(user => user.id === userId)) return;
        setBindings([...bindings, { subject, userId }]);
        close();
      }}>
        <FormField id="sso-subject" label={t("subject")} hint={t(provider.protocol === "OIDC" ? "oidcHint" : "samlHint")}
          error={subjectIssue && t(subjectIssue)}>
          <Input id="sso-subject" name="subject" autoComplete="off" spellCheck={false} autoCapitalize="none"
            value={subject} required invalid={!!subjectIssue} onChange={event => setSubject(event.target.value)} />
        </FormField>
        <FormField id="sso-member" label={t("member")}>
          <NativeSelect id="sso-member" name="userId" value={userId} required onChange={e => setUserId(e.target.value)}>
            <option value="" disabled>{t("selectMember")}</option>
            {available.map(m => <option key={m.id} value={m.id}>{m.loginName} · {m.displayName}</option>)}
          </NativeSelect>
        </FormField>
      </form>
    </Dialog>}
    {dialog === "confirm" && <Dialog open title={t("confirm")} closeLabel={t("cancel")} busy={saving} onClose={close}
      footer={<><Button variant="ghost" disabled={saving} onClick={close}>{t("cancel")}</Button>
        <Button variant={!enabled && provider.enabled ? "danger" : "primary"} disabled={saving || !!warning} loading={saving}
          onClick={() => void save(provider, enabled, bindings)}>{t("apply")}</Button></>}>
      <div className={styles.stack}>
        <strong>{accountId} · {provider.displayName} ({provider.providerId})</strong>
        <p>{t("summary", { status: t(enabled ? "enabled" : "disabled"), added: added.length, removed: removed.length, count: bindings.length })}</p>
        {provider.enabled && !enabled && <Alert status="warning">{t("disableHint")}</Alert>}
        {[...removed, ...added].map(b => <div className={styles.federationMeta} key={JSON.stringify([b.userId, b.subject])}>
          <strong>{t(added.includes(b) ? "add" : "remove")}</strong>
          <code>{b.subject}</code><span>→ {memberNames.get(b.userId) ?? b.userId}</span>
        </div>)}
      </div>
    </Dialog>}
  </section>;
}
