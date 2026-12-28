"use client";

import { memo, useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { ArrowLeft, CheckCheck, ChevronRight, Inbox, RefreshCw, Settings2 } from "lucide-react";
import { useFormatter, useTranslations } from "next-intl";
import {
  Button, ContentPage, defaultTablePageSize, RegionSpinner, SearchInput, Select, Table, TablePagination
} from "@ui/xiak";
import {
  messageCategory, notificationCategories, notificationGroups,
  type NotificationCategory, type NotificationFilter, type NotificationEvent, type PersonalNotification, type PersonalNotificationList
} from "@/features/auth/domain/notifications";
import { usePersonalInbox } from "../application/PersonalNotifications";
import { replaceDirectoryQuery } from "../routes/ConsoleNavigation";
import { NotificationDetails } from "./NotificationDetails";
import { SubscriptionSettings } from "./SubscriptionSettings";
import styles from "./PersonalInbox.module.css";

const emptyFilter: NotificationFilter = {};
type Selection = NotificationCategory | NotificationEvent;

function selectCategory(value: string) {
  replaceDirectoryQuery({ category: value || null });
}

function useCategories(count?: number, counts?: PersonalNotificationList["unreadByType"]) {
  const t = useTranslations("Notifications");
  const groups = notificationGroups.map(key => {
    const title = key === "ACCOUNT_ACCESS" ? t("directory.ACCOUNT_ACCESS") : t(`settings.${key}`);
    const children = notificationCategories[key].map(type => {
      const title = t(`events.${type}`);
      const label = type === "GROUP_JOINED" || type === "GROUP_LEFT" || type === "RESOURCE_RECOVERED" || type === "RESOURCE_CRITICAL"
        ? t(`directory.${type}`) : title;
      return { key: type, label, title, count: counts?.[type] };
    });
    const unread = counts && children.reduce((sum, child) => sum + counts[child.key], 0);
    return { key, label: title, count: unread, children };
  });
  return [{ key: "", label: t("directory.all"), count, children: [] }, ...groups] as const;
}

type Categories = ReturnType<typeof useCategories>;

function CategoriesMenu({ groups, selected }: { groups: Categories; selected?: Selection }) {
  const t = useTranslations("Notifications");
  const [search, setSearch] = useState("");
  const [closed, setClosed] = useState<string[]>(() => selected === "GROUP_LEFT" || selected === "GROUP_JOINED" ? [] : ["ACCOUNT_ACCESS"]);
  const needle = search.trim().toLowerCase();
  const matches = (name: string) => name.toLowerCase().includes(needle);
  const visible = groups.map(group => matches(group.label) ? group : {
    ...group, children: group.children.filter(item => matches(item.label) || matches(item.title))
  }).filter(group => !group.key || matches(group.label) || group.children.length > 0);

  function choice(key: string, label: string, count?: number, parent?: string) {
    return <button type="button" className={styles.choice} aria-label={label} aria-pressed={key === (selected ?? "")}
      title={count ? t("count", { count }) : undefined} onClick={() => {
        if (parent && closed.includes(parent)) setClosed(closed.filter(id => id !== parent));
        selectCategory(key);
      }}>
      {!key && <Inbox aria-hidden="true" />}
      <span>{label}</span>
      {!!count && <span aria-hidden="true" className={styles.count}>{count > 99 ? "99+" : count}</span>}
    </button>;
  }

  return <nav className={styles.categories} aria-label={t("categoryLabel")}>
    <SearchInput aria-label={t("directory.searchCategories")} placeholder={t("directory.searchCategories")}
      clearAction={search ? { label: t("clearSearch"), onClear: () => setSearch("") } : undefined}
      value={search} onChange={event => setSearch(event.currentTarget.value)} />
    <div className={styles.branches}>
      {visible.map(group => {
        const expanded = !!needle || !closed.includes(group.key);
        const selectedChild = group.children.some(child => child.key === selected);
        return <div key={group.key} className={styles.branch}>
          <div className={styles.item} data-contains-current={!expanded && selectedChild || undefined}>
            {group.key && <button className={styles.toggle} type="button" aria-expanded={expanded}
              aria-label={t(expanded ? "directory.collapse" : "directory.expand", { name: group.label })}
              disabled={!!needle} onClick={() => setClosed(current => expanded ?
                [...current, group.key] : current.filter(key => key !== group.key))}>
              <ChevronRight aria-hidden="true" />
            </button>}
            {choice(group.key, group.label, group.count)}
          </div>
          {expanded && group.children.map(child => <div key={child.key} className={styles.item} data-child="">
            {choice(child.key, child.label, child.count, group.key)}
          </div>)}
        </div>;
      })}
      {needle && visible.length === 1 && <p role="status">{t("directory.noCategories")}</p>}
    </div>
  </nav>;
}

const MessageRow = memo(function MessageRow({ item, index, selected, read, open }: {
  item: PersonalNotification; index: number; selected: boolean; read: boolean; open(index: number): void;
}) {
  const t = useTranslations("Notifications");
  const format = useFormatter();
  const group = messageCategory(item.type);
  const title = t(`events.${item.type}`);
  const object = "resourceId" in item ? item.resourceId : "groupId" in item ? item.groupId : undefined;
  const level = "level" in item ? item.level : undefined;
  const category = !group ? t("categories.platform") :
    group === "ACCOUNT_ACCESS" ? t("directory.ACCOUNT_ACCESS") : t(`settings.${group}`);
  const timestamp = new Date(item.createdAt);
  const date = format.dateTime(timestamp, { year: "numeric", month: "2-digit", day: "2-digit" });
  const time = format.dateTime(timestamp, { hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23" });
  const label = t(read ? "readLabel" : "unreadLabel", {
    title, id: level ? t(`severities.${level}`) + " " + object : object ?? category, time: date + " " + time
  });
  return <tr data-notification-id={item.id} data-level={level} data-read={read} data-selected={selected || undefined}>
    <td>
      <div className={styles.identity}>
        <Table.PrimaryAction className={styles.subject} aria-label={label} aria-expanded={selected}
          onClick={() => open(index)}>
          <span>{title}</span>
          {object && object.length <= 20 && <bdi>{object}</bdi>}
        </Table.PrimaryAction>
        {object && object.length > 20 && <Table.Identifier value={object} />}
      </div>
    </td>
    <td>{category}</td>
    <td>{level ? <span className={styles.severity}>{t(`severities.${level}`)}</span> : "—"}</td>
    <td><time title={item.createdAt} dateTime={item.createdAt}>{date} <span>{time}</span></time></td>
  </tr>;
});

function InboxDirectory() {
  const feed = usePersonalInbox();
  const t = useTranslations("Notifications");
  const collection = useTranslations("Collection");
  const filter = feed?.filter ?? emptyFilter;
  const selected = filter.type ?? filter.category;
  const groups = useCategories(feed?.count, feed?.unreadByType);
  const reader = feed?.reader;
  const list = reader?.snapshot ?? feed?.list;
  const loading = !list && !feed?.failed;
  const [draft, setDraft] = useState(filter.q ?? "");
  const [entry, setEntry] = useState(feed?.entry);
  if (feed?.entry !== entry) {
    setEntry(feed?.entry);
    setDraft("");
  }
  const [composing, setComposing] = useState(false);
  const pending = draft.trim() !== (filter.q ?? "");
  const search = feed?.search;
  useEffect(() => {
    if (!search || !pending || composing) return;
    const timer = window.setTimeout(() => search(draft.trim()), draft.trim() ? 250 : 0);
    return () => window.clearTimeout(timer);
  }, [search, pending, composing, draft]);
  const scoped = !!(selected || filter.q || filter.status);
  const matches = Math.max(0, (list?.filteredUnreadCount ?? 0) - (reader?.acknowledged.size ?? 0));
  const disabled = !!feed?.writing || pending || composing;
  const markLabel = !scoped ? t("markAllRead") : matches ? t("directory.mark", { count: matches }) : t("directory.markNone");
  const table = useRef<HTMLDivElement>(null);
  const origin = useRef<{ scroll: number; index: number; id: string; filter: NotificationFilter } | null>(null);
  const open = useCallback((index: number) => {
    if (reader) { reader.select(index); return; }
    const item = list?.items[index];
    if (!feed || !item || pending || composing) return;
    const page = table.current?.closest<HTMLElement>("[data-page-scroll]");
    origin.current = { scroll: page?.scrollTop ?? 0, index, id: item.id, filter };
    feed.openMessage(index);
  }, [composing, feed, filter, list, pending, reader]);
  const reading = !!reader;
  useLayoutEffect(() => {
    const saved = origin.current;
    if (!saved || !table.current) return;
    const viewport = table.current.closest<HTMLElement>("[data-page-scroll]");
    if (reading) return;
    if (saved.filter !== filter) { origin.current = null; return; }
    if (!list) return;
    if (viewport) viewport.scrollTop = saved.scroll;
    if (feed?.writing) return;
    origin.current = null;
    const rows = table.current.querySelectorAll<HTMLButtonElement>("tbody button[aria-expanded]");
    const index = list.items.findIndex(item => item.id === saved.id);
    (rows[index < 0 ? Math.min(saved.index, rows.length - 1) : index] ?? table.current).focus({ preventScroll: true });
  }, [reading, feed?.writing, filter, list]);
  const reset = () => {
    setDraft("");
    search?.("");
    replaceDirectoryQuery({ category: null, read: null });
  };
  const empty = feed?.failed ? <div className={styles.feedback} role="status">
    <span>{t("loadFailed")}</span><Button variant="secondary" size="small" onClick={feed.refresh}>{t("retry")}</Button>
  </div> : loading ? <RegionSpinner label={t("loading")} /> :
    !list?.items.length && <div className={styles.feedback} role="status">
      <Inbox aria-hidden="true" />
      <span>{t(!scoped ? "noMessages" : !selected && !filter.q && filter.status === "UNREAD" ? "noUnread" : "empty")}</span>
      {scoped && <Button variant="ghost" size="small" onClick={reset}>{collection("clearFilters")}</Button>}
    </div>;
  return <div className={styles.directory}>
    <CategoriesMenu key={feed?.entry} groups={groups} selected={selected} />
    <div className={styles.results}>
      <div className={styles.toolbar}>
        <Select className={styles.compactCategory} aria-label={t("categoryLabel")} value={selected ?? ""}
          options={groups.flatMap(group => [group, ...group.children].map(item => ({
            value: item.key, label: item.label + (item.count ? " · " + item.count : ""), indented: item !== group
          })))} onValueChange={selectCategory} />
        <Select className={styles.status} aria-label={t("readFilter")} value={filter.status?.toLowerCase() ?? "all"}
          options={[{ value: "all", label: t("directory.allStates") }, { value: "unread", label: t("unread") }, { value: "read", label: t("read") }]}
          onValueChange={value => replaceDirectoryQuery({ read: value === "all" ? null : value })} />
        <SearchInput className={styles.search} aria-label={t("search")} placeholder={t("directory.search")} value={draft}
          onCompositionStart={() => setComposing(true)} onCompositionEnd={() => setComposing(false)}
          onKeyDown={event => { if (event.key === "Enter" && !event.nativeEvent.isComposing) search?.(draft.trim()); }}
          onChange={event => setDraft([...event.currentTarget.value.replace(/\p{Cc}/gu, "")].slice(0, 128).join(""))}
          clearAction={draft ? { label: t("clearSearch"), onClear: () => { setDraft(""); search?.(""); } } : undefined} />
        <div className={styles.messageActions}>
          <Button className={styles.mark} size="small" variant="ghost" disabled={!matches || disabled} aria-label={markLabel}
            title={scoped && matches ? t("directory.markHint", { count: matches }) : markLabel} onClick={() => feed?.markAllRead()}>
            <CheckCheck aria-hidden="true" /><span>{markLabel}</span>
          </Button>
          <ContentPage.ActionSlot />
        </div>
      </div>
      {!reader && feed?.writeFailed && <div className={styles.error} role="alert">{t("writeFailed")}</div>}
      <div className={styles.reading} data-reading={reading || undefined}>
        <Table viewportRef={table} className={styles.table} aria-label={t("messageList")} aria-busy={loading}>
          <Table.Head labels={[t("directory.subject"), t("categoryLabel"), t("directory.level"), t("directory.received")]} />
          <tbody>{list?.items.map((item, index) =>
            <MessageRow item={item} key={item.id} index={index} selected={reader?.index === index}
              read={!!item.readAt || !!reader?.acknowledged.has(item.id)} open={open} />
          )}</tbody>
        </Table>
        {reader && <NotificationDetails reader={reader} />}
      </div>
      {empty}
    </div>
    <Table.Footer className={styles.footer}
      note={reader && filter.status === "UNREAD" && reader.acknowledged.size ? t("detail.untilClose") : undefined}>
      <TablePagination mode="cursor" disabled={!list || disabled}
        pageSize={feed?.pageSize ?? defaultTablePageSize} onPageSizeChange={size => feed?.onPageSizeChange(size)}
        previous={feed?.previous} next={feed?.next}
        labels={{ pageSize: collection("pageSize"), previous: t("previous"), next: t("next"),
          summary: list ? t("directory.summary", { page: feed?.page ?? 1, total: list.totalCount }) : "" }} />
    </Table.Footer>
  </div>;
}

export function PersonalInbox({ subscriptions }: { subscriptions: boolean }) {
  const t = useTranslations("Notifications");
  const feed = usePersonalInbox();
  const Icon = subscriptions ? ArrowLeft : Settings2;
  const action = subscriptions ? t("directory.back") : t("settings.title");
  return <section data-notification-inbox="page" className={styles.inbox}>
    <ContentPage.Heading title={subscriptions ? t("settings.title") : t("title")} actions={<>
      {!subscriptions && <Button aria-label={t("refresh")} title={t("refresh")} size="small" iconOnly variant="ghost"
        disabled={!feed || feed.writing} onClick={feed?.refresh}><RefreshCw /></Button>}
      <Button className={styles.settings} size="small" variant="ghost" aria-label={action} title={action}
        onClick={() => replaceDirectoryQuery({ tab: subscriptions ? null : "subscriptions" })}>
        <Icon aria-hidden="true" /><span>{action}</span>
      </Button>
    </>} />
    {subscriptions ? <SubscriptionSettings /> : <InboxDirectory />}
  </section>;
}
