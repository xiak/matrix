"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import { useTranslations } from "next-intl";
import { Bell, BellOff, Check, ChevronDown, ChevronRight } from "lucide-react";
import { Badge, Button, RefreshButton } from "@ui/xiak";
import type { DeliveryRoutes } from "../repositories/delivery";
import type { CheckWindow } from "../repositories/checkMetrics";
import { riskInbox, type RiskReminder } from "../repositories/riskFollowUp";
import type { ResourceChoice } from "../repositories/provisioning";
import { useProjectRead } from "./useProjectRead";
import styles from "./DeliveryInsights.module.css";

export type RiskTarget = { project: string; item: RiskReminder; period: CheckWindow };

function preference(key: string) {
  try { return key ? window.localStorage.getItem(key) : null; } catch { return null; }
}

// Only the chosen project id is a browser preference. Neither permissions,
// personal reminders nor read receipts are restored from local storage.
export function useRiskInbox(routes: DeliveryRoutes, tenant: string, subject: string | undefined,
  credential: string, projects: ResourceChoice[] | undefined, onExpired: () => void) {
  const key = subject ? JSON.stringify(["matrix.devops.risk", routes.devops, tenant, subject]) : "";
  const [selected, select] = useState(() => preference(key));
  const [temporary, warn] = useState(false);
  const [visible, show] = useState(() => typeof document !== "undefined" && !document.hidden);
  const [poll, request] = useState<{ read?: string }>({});
  const refresh = useCallback(() => request({}), []);
  const project = projects?.find(p => p.id === selected);
  const id = project?.id;
  const load = useMemo(() => {
    if (!id || !subject || !visible) return;
    return async (signal: AbortSignal) => {
      const day = 86400000;
      const end = (Math.floor(Date.now() / day) + 1) * day;
      const date = (n: number) => new Date(n).toISOString().replace(".000Z", "Z");
      const period = { from: date(end - 7 * day), until: date(end) };
      return riskInbox(routes, credential, tenant, subject, id, period, signal, poll.read);
    };
  }, [id, subject, visible, routes, credential, tenant, poll]);
  const response = useProjectRead(load, onExpired);
  useEffect(() => {
    function visibility() {
      show(!document.hidden);
      refresh();
    }
    function sync(e: StorageEvent) {
      if (!e.key || e.key === key) {
        select(preference(key));
        warn(false);
        refresh();
      }
    }
    document.addEventListener("visibilitychange", visibility);
    window.addEventListener("storage", sync);
    return () => {
      document.removeEventListener("visibilitychange", visibility);
      window.removeEventListener("storage", sync);
    };
  }, [key, refresh]);
  useEffect(() => {
    if (!response || response.error === "denied" || response.error === "missing") return;
    const timer = setTimeout(refresh, 120000);
    return () => clearTimeout(timer);
  }, [response, refresh]);
  function watch(next: string | null) {
    if (!key || next && !projects?.some(p => p.id === next)) return;
    try {
      if (next) window.localStorage.setItem(key, next);
      else window.localStorage.removeItem(key);
      warn(false);
    } catch { warn(true); }
    select(next);
    refresh();
  }
  const data = response?.data;
  function mark(read: string) {
    if (data?.items.some(x => x.reminderId === read && !x.read)) request({ read });
  }
  return { available: !!key, watch, temporary, project, data, error: response?.error, refresh, mark,
    unread: data?.items.filter(x => !x.read).length ?? 0 };
}

type Inbox = ReturnType<typeof useRiskInbox>;

export function RiskAlerts({ inbox, current, visit }: {
  inbox: Inbox; current?: string; visit(to: RiskTarget): void;
}) {
  const t = useTranslations("RiskInbox");
  const r = useTranslations("DeliveryRisks");
  const [collapsed, fold] = useState(false);
  const [unreadOnly, filter] = useState(false);
  const { project, unread, data, error, watch, refresh, mark } = inbox;
  if (!inbox.available) return null;
  if (current && current !== project?.id) return <div className={styles.subscribe}>
    <Button size="small" variant="secondary" data-action="watch-risks" onClick={() => watch(current)}>
      <Bell aria-hidden />{t(project ? "switch" : "watch")}
    </Button>
    <span>{project && t("watching", { project: project.name })} {t("scope")}</span>
  </div>;
  if (!project) return null;
  const rows = data?.items.filter(row => !unreadOnly || !row.read).sort((a, b) =>
    Number(a.read) - Number(b.read) || priority[a.task] - priority[b.task]);
  return <section className={styles.inbox} data-risk-inbox={error ?? (data ? "ready" : "loading")} aria-label={t("title")}>
    <div className={styles.subscribe}>
      <Button size="small" variant="ghost" data-action="toggle-inbox" aria-expanded={!collapsed} onClick={() => fold(!collapsed)}>
        {collapsed ? <ChevronRight aria-hidden /> : <ChevronDown aria-hidden />}{t("title")}
      </Button><bdi>{project.name}</bdi>
      <span role="status">{error ? t(error) : data ? t("summary", { count: data.items.length, unread }) : t("loading")}</span>
      <RefreshButton data-action="refresh-inbox" label={t("refresh")} refreshing={!data && !error} onClick={refresh} />
    </div>
    {!collapsed && <div className={styles.subscribe}>
      <Button size="small" variant="ghost" data-action="unwatch-risks" onClick={() => watch(null)}>
        <BellOff aria-hidden />{t("stop")}
      </Button>
      {data && data.items.length > 0 && <Button variant="ghost" size="small" data-action="unread-risks"
        aria-pressed={unreadOnly} onClick={() => filter(!unreadOnly)}>{t("unread")}</Button>}
      <span>{t("interval")} {inbox.temporary && t("temporary")}</span>
    </div>}
    {!collapsed && rows && data && <div className={styles.queue} data-scroll={rows.length > 4 || undefined}>
      {rows.map(item => <div key={item.reminderId} data-reminder={item.task} data-read={String(item.read)}>
        <Button variant="ghost" data-action="visit-risk" onClick={() => visit({ project: project.id, item, period: data.window })}>
          <Badge status={item.read ? "neutral" : item.task === "RETURNED" ? "danger" : "info"}>{t(item.task)}</Badge>
          <span>{r(item.risk.kind)} · {r(item.risk.state)}</span>
          <bdi title={item.risk.runIds[0]}>{item.pipelineId} · {item.repositoryBindingId} · …{item.risk.runIds[0]!.slice(-8)}
            {item.risk.stepVersion && " · v" + item.risk.stepVersion}</bdi>
          <ChevronRight aria-hidden />
        </Button>
        {item.read ? <span>{t("read")}</span> : <Button variant="ghost" size="small" data-action="read-risk"
          aria-label={t("markFor", { name: item.pipelineId + " · " + r(item.risk.kind), run: item.risk.runIds[0]! + (item.risk.stepVersion ? " · v" + item.risk.stepVersion : "") })} onClick={() => mark(item.reminderId)}>
          <Check aria-hidden />{t("mark")}
        </Button>}
      </div>)}
      {unreadOnly && !rows.length && <span role="status">{t("caughtUp")}</span>}
    </div>}
  </section>;
}

const priority = { RETURNED: 0, HANDLE: 1, VERIFY: 2, REVIEW: 3, CLAIM: 4 };

export function RiskNotice({ inbox }: { inbox: Inbox }) {
  const t = useTranslations("RiskInbox");
  return inbox.unread > 0 && <div className={styles.subscribe} role="status" data-risk-notice="">
    <Bell aria-hidden />{t("notice", { unread: inbox.unread })}
  </div>;
}
