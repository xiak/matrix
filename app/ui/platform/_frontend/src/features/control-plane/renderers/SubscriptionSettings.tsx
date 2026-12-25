import { useState } from "react";
import { useTranslations } from "next-intl";
import { BellRing, RefreshCcw, Rocket } from "lucide-react";
import { Alert, Badge, Button, Checkbox, Dialog, RadioGroup, RegionSpinner, SearchInput, Table } from "@ui/xiak";
import { useEffectiveCredential } from "@/features/auth/application/RoleSessionProvider";
import { useSession } from "@/features/auth/application/SessionProvider";
import {
  notificationChannels, notificationLevels, subscriptionIssue, subscriptionSelectionLimit, subscriptionTopics,
  type NotificationSubscription, type SubscriptionCenter
} from "@/features/auth/domain/notifications";
import { useNotificationSubscriptions } from "../application/useNotificationSubscriptions";
import styles from "./SubscriptionSettings.module.css";

function SubscriptionFields({ center, rule, change, disabled }: {
  center: SubscriptionCenter; rule: NotificationSubscription;
  change(values: Partial<NotificationSubscription>): void; disabled: boolean;
}) {
  const t = useTranslations("Notifications.settings");
  const severity = useTranslations("Notifications.severities");
  const [query, setQuery] = useState("");
  const text = query.trim().toLowerCase();
  const resources = center.resources.filter(resource =>
    !text || resource.displayName.toLowerCase().includes(text) || resource.id.toLowerCase().includes(text));
  const ids = rule.resourceIds;
  const atLimit = ids.length >= subscriptionSelectionLimit;

  return <div className={styles.form}>
    <div className={styles.section}>
      <RadioGroup label={t("scope")} value={rule.scope} disabled={disabled}
        options={[{ value: "ALL", label: t("all") }, { value: "SELECTED", label: t("selected") }]}
        onValueChange={scope => change({ scope })} />
      {rule.scope === "ALL" ? <p>{t("allHint")}</p> :
        !center.resources.length ? <p role="status">{t("noResources")}</p> : <>
        <div className={styles.search}>
          <SearchInput aria-label={t("search")} placeholder={t("search")} disabled={disabled} value={query}
            clearAction={query ? { label: t("clear"), onClear: () => setQuery("") } : undefined}
            onChange={event => setQuery(event.target.value)} />
          <span aria-live="polite">{t("count", { count: ids.length, max: subscriptionSelectionLimit })}</span>
        </div>
        <div className={styles.resources} role="group" aria-label={t("available")} data-size={center.resources.length}>
          {resources.map(({ id, displayName }) => {
            const checked = ids.includes(id);
            return <Checkbox key={id} checked={checked} disabled={disabled || (!checked && atLimit)}
              onChange={() => change({ resourceIds: checked ? ids.filter(item => item !== id) : [...ids, id] })}>
              <bdi>{displayName}</bdi> <small><bdi>{id}</bdi></small>
            </Checkbox>;
          })}
          {!resources.length && <p role="status">{t("noMatch")}</p>}
        </div>
        <p>{t(atLimit ? "limit" : "selectHint", { max: subscriptionSelectionLimit })}</p>
      </>}
    </div>
    <div className={styles.section}>
      <RadioGroup label={t("level")} disabled={disabled} value={rule.minimumLevel}
        options={notificationLevels.map(value => ({ value, label: severity(value) }))}
        onValueChange={minimumLevel => change({ minimumLevel })} />
      <p>{t(`levels.${rule.topic}.${rule.minimumLevel}`)}</p>
    </div>
    <fieldset className={styles.section} disabled={disabled}>
      <legend>{t("channels")}</legend>
      <div className={styles.channels}>
        {notificationChannels.map(channel => <Checkbox key={channel}
          disabled={channel === "EMAIL" && !center.emailAvailable} checked={rule.channels.includes(channel)}
          onChange={event => change({ channels: event.target.checked
            ? [...rule.channels, channel] : rule.channels.filter(item => item !== channel) })}>
          {t(channel)}
        </Checkbox>)}
      </div>
      <p>{t(!rule.channels.length ? "selectChannel" : center.emailAvailable ? "verified" : "noEmail")}</p>
    </fieldset>
  </div>;
}

export function SubscriptionSettings() {
  const credential = useEffectiveCredential();
  const { phase, sessionRevision } = useSession();
  return credential && phase === "authenticated" ?
    <SettingsSession key={sessionRevision} credential={credential} /> : null;
}

function SettingsSession({ credential }: { credential: string }) {
  const t = useTranslations("Notifications.settings");
  const { center, busy, error, retry, saved, load, save, clearFeedback } = useNotificationSubscriptions(credential);
  const [draft, setDraft] = useState<NotificationSubscription>();
  const current = center?.items.find(item => item.topic === draft?.topic);
  const rule = draft && draft.scope === "ALL" ? { ...draft, resourceIds: [] } : draft;
  function edit(item: NotificationSubscription, enabled: boolean) {
    if (!center || busy) return;
    const channels = item.channels.filter(channel => channel === "INBOX" || center.emailAvailable);
    clearFeedback();
    setDraft({ ...item, enabled, resourceIds: enabled ? item.resourceIds : [],
      channels: !enabled ? [] : !item.enabled && !channels.length ? ["INBOX"] : channels });
  }
  function close() {
    if (busy) return;
    setDraft(undefined);
    if (retry) void load();
    else clearFeedback();
  }
  async function submit() {
    if (rule && await save(rule)) setDraft(undefined);
  }
  const refresh = () => { setDraft(undefined); void load(); };
  const labels = [t("topic"), t("rule"), t("actions")];

  return <section className={styles.settings} aria-label={t("title")}>
    <div className={styles.intro}>
      <p className={saved ? styles.success : undefined} role="status">{t(saved ?? "hint")}</p>
      <Button size="small" iconOnly variant="ghost" disabled={busy} aria-label={t("refresh")} title={t("refresh")} onClick={refresh}>
        <RefreshCcw aria-hidden="true" />
      </Button>
    </div>
    {!center && error ? <Alert status="warning" role="alert">
      {t(`errors.${error}`)} <Button size="small" variant="ghost" onClick={refresh}>{t("reload")}</Button>
    </Alert> : <Table className={styles.table} aria-label={t("title")} aria-busy={busy && !draft}>
      <Table.Head labels={labels} />
      {center ? <tbody>{subscriptionTopics.map(topic => {
        const item = center.items.find(row => row.topic === topic)!;
        const Icon = topic === "RESOURCE_ALERT" ? BellRing : Rocket;
        const name = t(topic);
        const restricted = item.scope === "SELECTED" && !item.resourceIds.length;
        const single = item.resourceIds.length === 1 ? center.resources.find(resource => resource.id === item.resourceIds[0]) : undefined;
        return <tr key={topic} data-subscription-topic={topic}>
          <td><div className={styles.identity}><Icon aria-hidden="true" />
            <div><strong>{name}</strong>
              <Badge status={item.enabled ? "success" : "neutral"}>{t(item.enabled ? "enabled" : "disabled")}</Badge>
            </div>
          </div></td>
          <td>{item.enabled ? <div className={styles.summary}>
            {single ? <bdi title={single.displayName + " · " + single.id}>{single.displayName}</bdi> :
              <span>{item.scope === "ALL" ? t("all") : restricted ? t("noScope") : t("selectedCount", { count: item.resourceIds.length })}</span>}
            <span>{t(`threshold.${item.minimumLevel}`)}</span>
            <span>{item.channels.map(channel => t(channel === "EMAIL" && !center.emailAvailable ? "emailPaused" : channel)).join(t("separator"))}</span>
          </div> : <span className={styles.hint}>{t(`about.${topic}`)}</span>}</td>
          <td><div className={styles.actions}>
            <Button size="small" variant="secondary" aria-label={t(item.enabled ? "editTopic" : "subscribeTopic", { name })}
              disabled={busy} onClick={() => edit(item, true)}>{t(item.enabled ? "edit" : "subscribe")}</Button>
            {item.enabled && <Button size="small" variant="ghost" aria-label={t("unsubscribeTopic", { name })}
              disabled={busy} onClick={() => edit(item, false)}>{t("unsubscribe")}</Button>}
          </div></td>
        </tr>;
      })}</tbody> : <tbody><tr><td colSpan={3}><RegionSpinner label={t("loading")} /></td></tr></tbody>}
    </Table>}
    {center && current && rule && draft && <Dialog open closeLabel={t("close")} onClose={close} busy={busy}
      title={t(!rule.enabled ? "unsubscribeTopic" : current.enabled ? "editTopic" : "subscribeTopic", { name: t(rule.topic) })}
      footer={<>
        <Button variant="ghost" disabled={busy} onClick={close}>{t(retry ? "reload" : "cancel")}</Button>
        <Button variant={rule.enabled ? "primary" : "danger"} disabled={busy || !!subscriptionIssue(rule, center)}
          loading={busy} onClick={() => void submit()}>
          {t(retry ? "retry" : !rule.enabled ? "confirmStop" : current.enabled ? "save" : "confirmStart")}
        </Button>
      </>}>
      {error && <Alert role="alert" status="warning">{t(`errors.${error}`)}</Alert>}
      {rule.enabled ? <SubscriptionFields center={center} rule={rule} disabled={!!busy || !!retry}
        change={values => { clearFeedback(); setDraft({ ...draft, ...values }); }} /> :
        <p className={styles.confirm}>{t("stopHint", { name: t(rule.topic) })}</p>}
    </Dialog>}
  </section>;
}
