"use client";

import { useEffect, useRef, useState, type ReactNode } from "react";
import { Activity, ArrowRight, Bell, BellOff, CheckCheck, CircleAlert, Inbox, Rocket, TriangleAlert, UserRoundMinus, UserRoundPlus, X } from "lucide-react";
import { useFormatter, useTranslations } from "next-intl";
import { Badge, Button, DelayedSpinner, RegionSpinner } from "@ui/xiak";
import { usePersonalNotifications } from "../application/PersonalNotifications";
import { ConsoleLink } from "../routes/ConsoleNavigation";
import { HeaderPopover } from "./HeaderPopover";
import headerToolStyles from "./HeaderTool.module.css";
import styles from "./NotificationCenter.module.css";

type NotificationCenterProps = Readonly<{
  count?: number;
  pending?: boolean;
  children?: ReactNode;
  onOpenChange(open: boolean): void;
  open: boolean;
}>;

const panelId = "global-notification-center";

export function NotificationCenter({ count, pending = false, children, onOpenChange, open }: NotificationCenterProps) {
  const t = useTranslations("Notifications");
  const unread = count !== undefined && count > 0;
  const waiting = open && pending;
  const expanded = open && !waiting;
  // Allow Escape and outside clicks to cancel even before the panel is ready.
  const root = useRef<HTMLDivElement>(null);
  const trigger = useRef<HTMLButtonElement>(null);
  function closeAndRestoreFocus() {
    onOpenChange(false);
    trigger.current?.focus({ preventScroll: true });
  }
  useEffect(() => {
    if (!open) return;
    function dismiss(event: Event) {
      if (event.target instanceof Node && !root.current?.contains(event.target)) onOpenChange(false);
    }
    function escape(event: KeyboardEvent) {
      if (event.key !== "Escape" || event.defaultPrevented) return;
      event.preventDefault();
      event.stopPropagation();
      onOpenChange(false);
      trigger.current?.focus({ preventScroll: true });
    }
    document.addEventListener("pointerdown", dismiss, true);
    document.addEventListener("focusin", dismiss);
    document.addEventListener("keydown", escape);
    return () => {
      document.removeEventListener("pointerdown", dismiss, true);
      document.removeEventListener("focusin", dismiss);
      document.removeEventListener("keydown", escape);
    };
  }, [open, onOpenChange]);
  useEffect(() => {
    if (!expanded) return;
    const panel = root.current?.querySelector('[role="dialog"]');
    const initial = panel?.querySelector<HTMLElement>('[role="tab"][aria-selected="true"]') ??
      panel?.querySelector<HTMLElement>('a[href],button:not(:disabled)');
    initial?.focus({ preventScroll: true });
  }, [expanded, root]);

  return (
    <div className={styles.root} ref={root}>
      <button
        id="global-notifications-trigger"
        aria-busy={waiting || undefined}
        aria-controls={expanded ? panelId : undefined}
        aria-expanded={expanded}
        aria-haspopup="dialog"
        aria-label={waiting ? t("loading") : count === undefined ? t(open ? "closePanel" : "openPanel") : t(open ? "close" : "open", { count })}
        className={`${headerToolStyles.iconButton} ${styles.trigger}`}
        data-unread={unread || undefined}
        onClick={() => onOpenChange(!open)}
        ref={trigger}
        title={t("title")}
        type="button"
      >
        <span aria-hidden="true" className={styles.symbol}>
          {waiting ? <DelayedSpinner fallback={<Bell className={styles.bell} />} /> : <Bell className={styles.bell} />}
        </span>
        <span className={styles.caption} aria-hidden="true">
          <span data-notification-label="">{t("label")}</span>
          <span className={styles.count}>{unread && <>·{count > 99 ? "99+" : count}</>}</span>
        </span>
      </button>

      {expanded ? (
        <HeaderPopover align="end" id={panelId} label={t("title")} size={children ? "medium" : "compact"}>
          {children ?? <>
            <header className={styles.header}>
              <strong>{t("title")}</strong>
              <Button aria-label={t("closePanel")} iconOnly size="small" variant="ghost" onClick={closeAndRestoreFocus}><X /></Button>
            </header>
            <div className={styles.unavailable}><BellOff aria-hidden="true" /><span>{t("personalOnly")}</span></div>
          </>}
        </HeaderPopover>
      ) : null}
    </div>
  );
}

function ReadAll() {
  const t = useTranslations("Notifications");
  const feed = usePersonalNotifications();
  return <Button size="small" variant="ghost" aria-label={t("markAllRead")} title={t("markAllRead")} disabled={!feed?.list?.unreadCount || feed.writing}
    onClick={() => feed?.markRead()}><CheckCheck aria-hidden="true" /><span>{t("markAllRead")}</span></Button>;
}

const messageIcons = {
  GROUP_JOINED: UserRoundPlus, GROUP_LEFT: UserRoundMinus, PLATFORM: Bell,
  RESOURCE_WARNING: TriangleAlert, RESOURCE_CRITICAL: CircleAlert, RESOURCE_RECOVERED: Activity,
  DEPLOYMENT_SUCCEEDED: Rocket, DEPLOYMENT_FAILED: CircleAlert
};

function NotificationRows() {
  const feed = usePersonalNotifications();
  const t = useTranslations("Notifications");
  const format = useFormatter();
  const [expanded, setExpanded] = useState<string>();
  if (!feed || feed.failed) return <div className={styles.unavailable} role="status">
    <BellOff aria-hidden="true" /><span>{t("loadFailed")}</span>
    {feed && <Button variant="secondary" size="small" onClick={feed.refresh}>{t("retry")}</Button>}
  </div>;
  if (!feed.list) return <RegionSpinner label={t("loading")} />;
  const items = feed.list.items.slice(0, 5);
  return <>
    {feed.writeFailed && <div role="alert" className={styles.error}>{t("writeFailed")}</div>}
    {!items.length ? <div className={styles.empty} role="status"><Inbox aria-hidden="true" />
      <span>{t("noMessages")}</span>
    </div> : <ul className={styles.messages} aria-label={t("messageList")}>
      {items.map(item => {
        const Icon = messageIcons[item.type];
        const title = t(`events.${item.type}`);
        const id = "resourceId" in item ? item.resourceId : "groupId" in item ? item.groupId : undefined;
        const level = "level" in item ? item.level : undefined;
        const tone = level === "CRITICAL" ? "danger" : level === "WARNING" ? "warning" : "success";
        const truncated = id && id.length > 26;
        const full = expanded === item.id;
        const when = format.dateTime(new Date(item.createdAt), {
          month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit"
        });
        return <li key={item.id} data-notification-id={item.id} data-level={level} data-read={Boolean(item.readAt)}>
          <button className={styles.message} type="button" aria-disabled={Boolean(item.readAt && !truncated) || feed.writing}
            aria-expanded={truncated ? full : undefined}
            aria-label={t(item.readAt ? "readLabel" : "markRead", { title, id: level ? t(`severities.${level}`) + " " + id : id ?? t("categories.platform"), time: when })}
            onClick={() => {
              if (truncated && !feed.writing) setExpanded(full ? undefined : item.id);
              if (item.readAt || feed.writing) return;
              feed.markRead(item.id);
            }}>
            <span className={styles.icon}><Icon aria-hidden="true" /></span>
            <strong>{title}{level && <Badge status={tone}>{t(`severities.${level}`)}</Badge>}</strong>
            {id && <span className={styles.group} title={id}>{t(level ? "resourceId" : "groupId")} <bdi>{truncated && !full ? id.slice(0, 12) + "…" + id.slice(-6) : id}</bdi></span>}
            <time dateTime={item.createdAt} title={item.createdAt}>{when}</time>
            <span className={styles.indicator} aria-hidden="true" />
          </button>
        </li>;
      })}
    </ul>}
  </>;
}

export function PersonalNotificationCenter({ open, onOpenChange }: Pick<NotificationCenterProps, "open" | "onOpenChange">) {
  const t = useTranslations("Notifications");
  const feed = usePersonalNotifications();
  const close = () => {
    feed?.start();
    onOpenChange(false);
  };
  return <NotificationCenter count={feed?.count} pending={!!feed && !feed.list && !feed.failed} open={open} onOpenChange={onOpenChange}>
    {feed && <div className={styles.preview} data-notification-inbox="preview">
      <header className={styles.header}>
        <strong>{t("title")}</strong>
        {feed.count !== undefined && <ConsoleLink href="/console/messages/?read=unread" onAccepted={close}>{t("count", { count: feed.count })}</ConsoleLink>}
        <ReadAll />
      </header>
      <NotificationRows />
      <ConsoleLink className={styles.all} href="/console/messages/" onAccepted={close}>{t("viewAll")}<ArrowRight aria-hidden="true" /></ConsoleLink>
    </div>}
  </NotificationCenter>;
}
