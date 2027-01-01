"use client";

import { useCallback, useEffect, useEffectEvent, useMemo, useState } from "react";
import { useTranslations } from "next-intl";
import { Bell, BellOff, Check, ChevronDown, ChevronRight } from "lucide-react";
import { Badge, Button, NativeSelect, RefreshButton } from "@ui/xiak";
import { HttpProblem, requestToken } from "@/infrastructure/http/jsonRequest";
import type { DeliveryRoutes } from "../repositories/delivery";
import type { CheckWindow } from "../repositories/checkMetrics";
import { admissionSecond, maxRiskProjects, riskInbox, riskSubscriptions, type RegisterEntry, type RiskInbox, type RiskReminder, type SubscriptionEdit } from "../repositories/riskFollowUp";
import type { ResourceChoice } from "../repositories/provisioning";
import { UtcTimestamp } from "./DirectoryTable";
import { useProjectRead, type ProjectReadResult } from "./useProjectRead";
import styles from "./DeliveryInsights.module.css";

export type RiskTarget = { project: string; item: RiskReminder | RegisterEntry; period: CheckWindow };
type Queue = ProjectReadResult<RiskInbox>;
type Results = Map<number, Queue>;
type Poll = { owner?: object; edit?: SubscriptionEdit; mark?: { number: number; id: string }; paused?: Results };

export function recentWeek() {
  const day = 86400000;
  const end = (Math.floor(Date.now() / day) + 1) * day;
  const date = (n: number) => new Date(n).toISOString().replace(".000Z", "Z");
  return { from: date(end - 7 * day), until: date(end) };
}

export function useRiskInbox(routes: DeliveryRoutes, tenant: string, subject: string | undefined,
  credential: string, projects: ResourceChoice[] | undefined, onExpired: () => void) {
  const [visible, show] = useState(() => typeof document !== "undefined" && !document.hidden);
  const [poll, request] = useState<Poll>({});
  const refresh = useCallback(() => request({}), []);
  const directory = projects && JSON.stringify(projects.map(p => p.id));
  const owner = useMemo(() => directory && subject && visible ? { routes, tenant, subject, credential,
    visibleIds: new Set<string>(JSON.parse(directory)) } : undefined, [routes, tenant, subject, credential, directory, visible]);
  const attempt = poll.owner === owner ? poll : undefined;
  const load = useMemo(() => owner && ((signal: AbortSignal) =>
    riskSubscriptions(owner.routes, owner.credential, owner.tenant, owner.subject, signal, poll.owner === owner ? poll.edit : undefined)), [owner, poll]);
  const response = useProjectRead(load, onExpired);
  const list = response?.data;
  const [batch, replace] = useState<{ list: typeof list; results: Results }>();
  const results = batch?.list === list ? batch?.results : undefined;
  const expire = useEffectEvent(onExpired);

  // Limit simultaneous history replays. Each project publishes independently.
  // Never keep one viewer's rows while the subscription list is being rechecked.
  useEffect(() => {
    if (!owner || !list || !list.items.length) return;
    const { routes, credential, tenant, subject, visibleIds } = owner;
    const controller = new AbortController();
    const week = recentWeek();
    const pending = [...list.items];
    const completed: Results = new Map();
    async function processNext() {
      while (!controller.signal.aborted && pending.length) {
        const { number, projectId } = pending.shift()!;
        let result: Queue;
        const paused = attempt?.paused?.get(number);
        if (!projectId || !visibleIds.has(projectId)) result = { error: "missing" };
        else if (paused) result = paused;
        else {
          const read = attempt?.mark?.number === number ? attempt.mark.id : undefined;
          const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(15000)]);
          try {
            const data = await riskInbox(routes, credential, tenant, subject,
              projectId, week, signal, read);
            result = signal.aborted ? { error: "unavailable" } : { data };
          } catch (error) {
            if (controller.signal.aborted) return;
            const status = error instanceof HttpProblem ? error.status : 0;
            if (status === 401) {
              controller.abort();
              replace(undefined);
              expire();
              return;
            }
            result = { error: status === 403 ? "denied" : status === 404 ? "missing" : status === 409 ? "changed" : "unavailable" };
          }
        }
        if (controller.signal.aborted) return;
        completed.set(number, result);
        replace({ list, results: new Map(completed) });
      }
    }
    const timer = setTimeout(() => { void processNext(); void processNext(); });
    return () => { clearTimeout(timer); controller.abort(); };
  }, [owner, list, attempt]);
  useEffect(() => {
    function visibility() {
      show(!document.hidden);
      refresh();
    }
    document.addEventListener("visibilitychange", visibility);
    return () => document.removeEventListener("visibilitychange", visibility);
  }, [refresh]);
  const busy = !response || !!list && (results?.size ?? 0) < list.items.length;
  useEffect(() => {
    if (!owner || busy || response?.error === "denied" || response?.error === "missing") return;
    const paused = new Map([...results ?? []].filter(([, q]) => q.error === "denied" || q.error === "missing"));
    const timer = setTimeout(() => request({ owner, paused }), 120000);
    return () => clearTimeout(timer);
  }, [owner, busy, response, results]);

  function change(intent: SubscriptionEdit["change"]) {
    if (!owner || !list || "subscribe" in intent && !owner.visibleIds.has(intent.subscribe)) return;
    request({ owner, edit: { previous: list, change: intent, key: requestToken("console-") } });
  }
  function mark(number: number, id: string) {
    if (owner && results?.get(number)?.data?.items.some(x => x.reminderId === id && !x.read)) {
      request({ owner, mark: { number, id } });
    }
  }
  const groups = list?.items.map(({ number, projectId }) => ({
    number, project: projects?.find(p => p.id === projectId), queue: results?.get(number)
  })) ?? [];
  const unread = groups.reduce((count, { queue }) => count + (queue?.data?.items.filter(x => !x.read).length ?? 0), 0);
  return { available: !!owner, groups, change, ready: !!list, error: response?.error, editing: !!attempt?.edit, busy, refresh, mark, unread };
}

type Inbox = ReturnType<typeof useRiskInbox>;

export function RiskAlerts({ inbox, current, visit }: {
  inbox: Inbox; current?: string; visit(to: RiskTarget): void;
}) {
  const t = useTranslations("RiskInbox");
  const r = useTranslations("DeliveryRisks");
  const [collapsed, fold] = useState(false);
  const [unreadOnly, filter] = useState(false);
  const [selection, choose] = useState(0);
  const [overdueOnly, showOverdue] = useState(false);
  const { change, ready, busy, error, mark, refresh } = inbox;
  if (!inbox.available) return null;
  if (!ready) return error || current ? <div className={styles.subscribe} data-subscriptions={error ?? "loading"}>
    <span role="status">{!error ? t("loading") : error === "changed" ? t("conflict") :
      error === "denied" ? t("denied") : t("subscriptionFailure")}</span>
    {error && <RefreshButton data-action="refresh-inbox" label={t("refresh")} onClick={refresh} />}
  </div> : null;
  const choices = inbox.groups.filter(g => !current || current === g.project?.id);
  if (current && !choices.length) return <div className={styles.subscribe}>
    <Button size="small" variant="secondary" data-action="watch-risks" disabled={inbox.groups.length >= maxRiskProjects}
      onClick={() => change({ subscribe: current })}><Bell aria-hidden />{t("watch")}</Button>
    <span>{inbox.groups.length >= maxRiskProjects ? t("limit") : t("scope")}</span>
  </div>;
  if (!choices.length) return null;
  const selected = choices.length === 1 ? choices[0] : choices.find(g => g.number === selection);
  const groups = selected ? [selected] : choices;
  const label = ({ project, number }: Inbox["groups"][number]) => !project ? t("hidden", { number }) :
    choices.some(g => g.project?.name === project.name && g.number !== number) ? project.name + " · " + project.id : project.name;
  const rows = groups.flatMap(g => g.queue?.data?.items.map(item => ({ ...g, item })) ?? [])
    .sort((a, b) => urgency[a.item.urgency] - urgency[b.item.urgency] ||
      Number(a.item.read) - Number(b.item.read) || Date.parse(a.item.dueAt) - Date.parse(b.item.dueAt) ||
      priority[a.item.task] - priority[b.item.task]);
  const unread = rows.filter(row => !row.item.read).length;
  const overdue = rows.filter(row => row.item.urgency === "OVERDUE").length;
  const visible = rows.filter(({ item }) => (!unreadOnly || !item.read) && (!overdueOnly || item.urgency === "OVERDUE"));
  const failures = groups.filter(g => g.queue?.error).length;
  const incomplete = groups.some(g => g.queue?.data?.priorIncomplete);
  const loading = groups.some(g => !g.queue);
  const state = loading ? "loading" : failures ? groups.length > 1 ? "partial" : groups[0]!.queue?.error : "ready";
  return <section className={styles.inbox} data-risk-inbox={state} aria-label={t("title")}>
    <div className={styles.subscribe}>
      <Button size="small" variant="ghost" data-action="toggle-inbox" aria-expanded={!collapsed} onClick={() => fold(!collapsed)}>
        {collapsed ? <ChevronRight aria-hidden /> : <ChevronDown aria-hidden />}{t("title")}
      </Button>
      {choices.length > 1 ? <NativeSelect name="risk-project" aria-label={t("filter")} value={selected?.number ?? 0}
        onChange={e => choose(Number(e.currentTarget.value))}>
        <option value={0}>{t("all", { count: choices.length })}</option>
        {choices.map(group => <option key={group.number} value={group.number} data-subscription={group.number}
          data-subscription-status={group.queue?.error ?? (group.queue ? "ready" : "loading")}>
          {label(group)} · {group.queue?.error ? t(group.queue.error) : group.queue?.data ?
            t("pending", { unread: group.queue.data.items.filter(i => !i.read).length }) : t("loading")}
        </option>)}
      </NativeSelect> : selected && <bdi data-subscription={selected.number}
        data-subscription-status={state}>{label(selected)}</bdi>}
      <span role="status">{loading ? t("loading") : selected?.queue?.error ? t(selected.queue.error) :
        failures ? t("partial", { count: failures, total: groups.length, unread }) : t("summary", { count: rows.length, unread })}</span>
      {!collapsed && (!!overdue || overdueOnly) && <Button variant="ghost" size="small" data-action="overdue-risks"
        aria-pressed={overdueOnly} onClick={() => showOverdue(!overdueOnly)}>{t("overdueFilter", { count: overdue })}</Button>}
      {(!!rows.length || unreadOnly) && !collapsed && <Button variant="ghost" size="small" data-action="unread-risks"
        aria-pressed={unreadOnly} onClick={() => filter(!unreadOnly)}>{t("unread")}</Button>}
      {selected && !collapsed && <Button size="small" variant="ghost" data-action="unwatch-risks"
        aria-label={t("stopFor", { project: label(selected) })} onClick={() => {
          choose(0);
          change({ unsubscribe: selected.number });
        }}><BellOff aria-hidden />{t("stop")}</Button>}
      <RefreshButton data-action="refresh-inbox" label={t("refresh")} refreshing={busy} onClick={refresh} />
    </div>
    {incomplete && <div className={styles.subscribe} role="status" data-risk-incomplete="">{t("priorIncomplete")}</div>}
    {!collapsed && <>
      <div className={styles.queue} data-scroll={visible.length > 4 || undefined}>
        {visible.map(group => {
          const { item, project, number, queue } = group;
          if (!project || !queue?.data) return null;
          const period = item.evidenceWindow ?? queue.data.window;
          const priorClaim = !!item.evidenceWindow && item.version === 0;
          const title = project.name + " · " + project.id;
          return <div key={number + item.reminderId} data-reminder={item.task} data-prior-claim={priorClaim || undefined} data-prior={item.evidenceWindow && "true"} data-urgency={item.urgency} data-read={String(item.read)} data-risk-project={project.id}>
            <Button variant="ghost" data-action="visit-risk" onClick={() => visit({ project: project.id, item, period })}>
              <Badge status={item.read ? "neutral" : item.task === "RETURNED" ? "danger" : "info"}>{t(priorClaim ? admissionSecond(item) ? "deliveryClaim" : "priorClaim" : item.task)}</Badge>
              {item.evidenceWindow && !priorClaim && <Badge status="neutral">{t("prior")}</Badge>}
              {groups.length > 1 && <bdi title={title}>{label(group)}</bdi>}
              <span>{r(item.risk.kind)} · {r(item.risk.state)}</span>
              <bdi title={item.risk.runIds[0]}>{item.pipelineId} · {item.repositoryBindingId} · …{item.risk.runIds[0]!.slice(-8)}
                {item.risk.stepVersion && " · v" + item.risk.stepVersion}</bdi>
              <span className={styles.deadline}>
                {item.urgency === "NORMAL" ? t("NORMAL") :
                  <Badge status={item.urgency === "OVERDUE" ? "danger" : "warning"}>{t(item.urgency)}</Badge>}
                <UtcTimestamp value={item.dueAt} precision="minute" />
              </span>
              <ChevronRight aria-hidden />
            </Button>
            {item.read ? <span>{t("read")}</span> : <Button variant="ghost" size="small" data-action="read-risk"
              aria-label={t("markFor", { name: title + " · " + item.pipelineId + " · " + r(item.risk.kind),
                run: item.risk.runIds[0]! + (item.risk.stepVersion ? " · v" + item.risk.stepVersion : "") })}
              onClick={() => mark(number, item.reminderId)}><Check aria-hidden />{t("mark")}</Button>}
          </div>;
        })}
        {(unreadOnly || overdueOnly) && !visible.length && !loading && !failures && !incomplete &&
          <span role="status">{t(overdueOnly ? unreadOnly ? "noUnreadOverdue" : "noOverdue" : "caughtUp")}</span>}
      </div>
      <div className={styles.subscribe}><span>{t("interval")}</span>
        <details className={styles.deadlinePolicy} data-risk-deadline-policy="">
          <summary>{t("policy")}</summary>
          <p>{t("windows")}</p>
          <p>{t("expiry")}</p>
          <p>{t("priorHelp")}</p>
        </details>
      </div>
    </>}
  </section>;
}

const urgency = { OVERDUE: 0, DUE_SOON: 1, NORMAL: 2 };
const priority = { INTERVENE: 0, RETURNED: 0, HANDLE: 1, VERIFY: 2, REVIEW: 3, CLAIM: 4 };

export function RiskNotice({ inbox }: { inbox: Inbox }) {
  const t = useTranslations("RiskInbox");
  return inbox.unread > 0 && <div className={styles.subscribe} role="status" data-risk-notice="">
    <Bell aria-hidden />{t("notice", { unread: inbox.unread })}
  </div>;
}
