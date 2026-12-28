"use client";

import { useEffect, useEffectEvent, useLayoutEffect, useRef } from "react";
import { ArrowLeft, ChevronDown, ChevronRight, ChevronUp, X } from "lucide-react";
import { useFormatter, useTranslations } from "next-intl";
import { Badge, Button, Dialog, Table } from "@ui/xiak";
import { messageCategory, type PersonalNotification } from "@/features/auth/domain/notifications";
import type { MessageReader } from "../application/PersonalNotifications";
import styles from "./NotificationDetails.module.css";

function sameObject(item: PersonalNotification, other: PersonalNotification) {
  if ("resourceId" in item) return "resourceId" in other && other.resourceId === item.resourceId;
  return "groupId" in item && "groupId" in other && other.groupId === item.groupId;
}

// Wait for the committed article to get a paint opportunity. A hidden tab,
// a superseded selection or a drawer closed before paint does not count.
function useReadReceipt(reader: MessageReader, item: PersonalNotification) {
  const acknowledge = useEffectEvent((id: string) => {
    if (item.id === id && !reader.failed && !reader.pending) reader.acknowledge();
  });
  const unread = !item.readAt && !reader.acknowledged.has(item.id);
  useEffect(() => {
    if (!unread || reader.pending || reader.failed) return;
    let frame: number;
    const schedule = () => {
      window.cancelAnimationFrame(frame);
      if (!document.hidden) frame = window.requestAnimationFrame(() => {
        frame = window.requestAnimationFrame(() => { if (!document.hidden) acknowledge(item.id); });
      });
    };
    schedule();
    document.addEventListener("visibilitychange", schedule);
    return () => {
      window.cancelAnimationFrame(frame);
      document.removeEventListener("visibilitychange", schedule);
    };
  }, [item.id, reader.failed, reader.pending, unread]);
}

export function NotificationDetails({ reader, preview = false }: { reader: MessageReader; preview?: boolean }) {
  const t = useTranslations("Notifications");
  const format = useFormatter();
  const { snapshot: { items }, index, select, close } = reader;
  const item = items[index]!;
  const category = messageCategory(item.type);
  const title = t(`events.${item.type}`);
  const level = "level" in item ? item.level : undefined;
  const resource = "resourceId" in item ? item.resourceId : undefined;
  const group = "groupId" in item ? item.groupId : undefined;
  const related = items.map((other, i) => ({ other, i }))
    .filter(({ other }) => other.id !== item.id && sameObject(item, other)).slice(0, 3);
  const article = useRef<HTMLElement>(null);
  const pane = useRef<HTMLElement>(null);
  const name = t("detail.title");
  const closeLabel = t("detail.close");
  useReadReceipt(reader, item);

  useLayoutEffect(() => {
    const body = article.current?.parentElement;
    if (body) body.scrollTop = 0;
    const panel = pane.current;
    if (!panel) return;
    const page = panel.closest<HTMLElement>("[data-page-scroll]");
    if (page) {
      if (getComputedStyle(panel).position === "static") page.scrollTop = 0;
      else {
        const offset = panel.getBoundingClientRect().top - page.getBoundingClientRect().top;
        if (offset < 0) page.scrollTop += offset;
      }
    }
    if (!panel.contains(document.activeElement)) panel.focus({ preventScroll: true });
  }, [item.id]);

  useEffect(() => {
    if (preview) return;
    function dismiss(event: KeyboardEvent) {
      if (event.key !== "Escape" || event.defaultPrevented || document.querySelector('[role="dialog"],dialog[open],[role="listbox"]')) return;
      event.preventDefault();
      close();
    }
    document.addEventListener("keydown", dismiss);
    return () => document.removeEventListener("keydown", dismiss);
  }, [close, preview]);

  const navigation = <>
    <span className={styles.position}>{index + 1} / {items.length}</span>
    <Button iconOnly variant="ghost" size="small" aria-label={t("detail.previous")} title={t("detail.previous")}
      disabled={!index} onClick={() => select(index - 1)}><ChevronUp /></Button>
    <Button iconOnly variant="ghost" size="small" aria-label={t("detail.next")} title={t("detail.next")}
      disabled={index + 1 >= items.length} onClick={() => select(index + 1)}><ChevronDown /></Button>
  </>;
  const content = <article className={styles.article} ref={article} key={item.id} data-message-detail={item.id}>
    <div className={styles.title}>
      <h3>{resource && <bdi>{resource} </bdi>}{title}</h3>
      {level && <Badge status={level === "CRITICAL" ? "danger" : level === "WARNING" ? "warning" : "success"}>
        {t(`severities.${level}`)}
      </Badge>}
    </div>
    <div className={styles.metadata}>
      <span>{!category ? t("categories.platform") : category === "ACCOUNT_ACCESS" ?
        t("directory.ACCOUNT_ACCESS") : t(`settings.${category}`)}</span>
      <time dateTime={item.createdAt}>{format.dateTime(new Date(item.createdAt),
        { year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23" })} UTC</time>
    </div>
    {group && group.length > 20 ? <>
      <p>{t(item.type === "GROUP_JOINED" ? "detail.joined" : "detail.left")}</p>
      <div className={styles.group}><span>{t("groupId")}</span><Table.Identifier value={group} /></div>
    </> : <p>{t(`detail.body.${item.type}`, { id: group ?? "" })}</p>}
    {item.type !== "PLATFORM" && <p className={styles.advice}>{t(`detail.advice.${item.type}`)}</p>}
    {reader.failed && <div role="alert" className={styles.error}>{t("detail.failed")}
      <Button size="small" variant="ghost" onClick={reader.acknowledge}>{t("retry")}</Button>
    </div>}
    {!!related.length && <section className={styles.related}>
      <h4>{t(resource ? "detail.resource" : "detail.group")}</h4>
      {related.map(({ other, i }) => <button type="button" key={other.id} onClick={() => select(i)}
        data-unread={!other.readAt && !reader.acknowledged.has(other.id) || undefined}>
        <span>{t(`events.${other.type}`)}</span>
        <time dateTime={other.createdAt} title={other.createdAt}>{format.dateTime(new Date(other.createdAt),
          { month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23" })}</time>
      </button>)}
    </section>}
    <details className={styles.technical}>
      <summary><ChevronRight aria-hidden="true" />{t("detail.messageId")}</summary>
      <code>{item.id}</code>
    </details>
  </article>;

  if (preview) return <Dialog open placement="end" title={name} closeLabel={closeLabel} onClose={close}
    headerActions={navigation}>{content}</Dialog>;
  return <aside aria-label={name} ref={pane} className={styles.reader} tabIndex={-1}>
    <div className={styles.tools}>
      <Button className={styles.back} variant="ghost" size="small" onClick={close}><ArrowLeft />{t("detail.back")}</Button>
      <h2>{name}</h2>
      {navigation}
      <Button className={styles.close} iconOnly size="small" variant="ghost" aria-label={closeLabel}
        title={closeLabel + " · Esc"} onClick={close}><X /></Button>
    </div>
    <div className={styles.scroll} aria-live="polite" aria-atomic="true">{content}</div>
  </aside>;
}
