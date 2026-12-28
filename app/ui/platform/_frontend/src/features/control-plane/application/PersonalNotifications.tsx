"use client";

import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { useEffectiveCredential, useExpireEffectiveCredential } from "@/features/auth/application/RoleSessionProvider";
import { useMessages } from "next-intl";
import { defaultTablePageSize } from "@ui/xiak";
import { notificationFilter, type NotificationFilter, type PersonalNotificationList } from "@/features/auth/domain/notifications";
import { personalNotifications } from "@/features/auth/repositories/httpIamRepository";
import { HttpProblem } from "@/infrastructure/http/jsonRequest";
import { useConsoleUiStore } from "./consoleUiStore";

type Page = "all" | "read" | "unread" | "subscriptions";
export type MessageReader = {
  snapshot: PersonalNotificationList;
  index: number;
  acknowledged: ReadonlySet<string>;
  select(index: number): void;
  close(): void;
  acknowledge(): void;
  pending: boolean;
  failed: boolean;
};
type Feed = {
  count?: number;
  list?: PersonalNotificationList;
  failed?: boolean;
  writing: boolean;
  writeFailed: boolean;
  refresh(): void;
  markAllRead(): void;
  openMessage(index: number): void;
  reader?: MessageReader;
};
type Inbox = Feed & {
  filter: NotificationFilter;
  entry: number;
  page: number;
  pageSize: number;
  unreadByType?: PersonalNotificationList["unreadByType"];
  previous?: () => void;
  next?: () => void;
  onPageSizeChange(size: number): void;
  search(keyword: string): void;
};

type Preview = Feed & { start(): void };
const PersonalNotifications = createContext<Preview | null>(null);
const PersonalInbox = createContext<Inbox | null>(null);
export const usePersonalNotifications = () => useContext(PersonalNotifications);
export const usePersonalInbox = () => useContext(PersonalInbox);

// One watch per verified session. A filtered page must never narrow the
// bell's preview or lend its read-all boundary to a different predicate.
export function PersonalNotificationsProvider({ active, page, category = null, children }: {
  active: boolean; page?: Page; category?: string | null; children: ReactNode;
}) {
  const credential = useEffectiveCredential();
  const expire = useExpireEffectiveCredential();
  const open = useConsoleUiStore(state => state.headerPanel === "notifications");
  const titles = useMessages().Notifications.events;
  const browsing = !!page && page !== "subscriptions";
  const [entry, setEntry] = useState(0);
  const [keyword, search] = useState("");
  if (!page && keyword) search("");
  const [pageSize, changeSize] = useState(defaultTablePageSize);
  const filter = useMemo(() => browsing ? notificationFilter(category, page, keyword, titles) : {},
    [browsing, page, category, keyword, titles]);
  const [position, setPosition] = useState<{ filter: NotificationFilter; cursors: string[] }>({ filter, cursors: [] });
  if (position.filter !== filter) setPosition({ filter, cursors: [] });
  const cursors = position.filter === filter ? position.cursors : [];
  const after = cursors.at(-1);
  const view = browsing || open;
  const size = browsing ? pageSize : defaultTablePageSize;
  const query = useMemo(() => active && credential ? { credential, view, filter, size, after } : null,
    [active, credential, view, filter, size, after]);
  const [result, setResult] = useState<{
    query: NonNullable<typeof query>; count?: number; list?: PersonalNotificationList; failed?: boolean;
  }>();
  const [write, setWrite] = useState<"idle" | "pending" | { failedId?: string }>("idle");
  const [revision, setRevision] = useState(0);
  const refresh = useCallback(() => setRevision(n => n + 1), []);
  const reading = useRef<AbortController | null>(null);
  const writing = useRef<AbortController | null>(null);
  const polling = useRef(false);
  const current = query && result?.query === query ? result : undefined;
  const list = current?.list;

  // Keep the opened page stable even if the unread query no longer returns the
  // selected receipt. Counts and the underlying page still refresh normally.
  const [opened, setOpened] = useState<{
    credential: string; position: typeof position; snapshot: PersonalNotificationList;
    index: number; fromBell: boolean; acknowledged: ReadonlySet<string>;
  }>();
  const selected = opened && opened.credential === query?.credential && opened.position === position &&
    !current?.failed ? opened : undefined;
  if (opened && !selected) setOpened(undefined);

  // Only back up once the reader closes and the current cursor has no rows.
  if (after && list && !list.items.length && !selected) {
    setPosition({ filter, cursors: list.totalCount ? cursors.slice(0, -1) : [] });
  }

  useEffect(() => () => { writing.current?.abort(); writing.current = null; }, [credential, active]);

  useEffect(() => {
    if (!query || writing.current || document.hidden) return;
    const { credential, view, filter, size, after } = query;
    const controller = new AbortController();
    reading.current = controller;
    const signal = (ms: number) => AbortSignal.any([controller.signal, AbortSignal.timeout(ms)]);
    let timer: number;
    let backoff = 1000;
    function failure(error: unknown) {
      if (!query || controller.signal.aborted) return;
      setResult({ query, failed: true });
      setWrite(state => state === "pending" ? "idle" : state);
      const status = error instanceof HttpProblem ? error.status : 0;
      if (status === 401) expire(credential);
      if (error instanceof Error && error.message === "INVALID_IAM_RESPONSE") return;
      if (status >= 400 && status < 500 && status !== 408 && status !== 429) return;
      timer = window.setTimeout(load, backoff);
      backoff = Math.min(30000, backoff * 2);
    }

    // A single visible tab owns one outstanding watch. A changed summary
    // invalidates the current list, never its read-all boundary in isolation.
    async function watch(snapshot: Pick<PersonalNotificationList, "through" | "unreadCount">) {
      if (!query || controller.signal.aborted) return;
      try {
        const started = Date.now();
        const next = polling.current ? await personalNotifications.summary(credential, signal(12000)) :
          await personalNotifications.watch(credential, snapshot, signal(20000));
        if (controller.signal.aborted) return;
        backoff = 1000;
        const changed = next.through !== snapshot.through || next.unreadCount !== snapshot.unreadCount;
        if (changed && view) { void load(); return; }
        if (changed) setResult({ query, count: next.unreadCount });
        // Guard against a proxy replying immediately to an unchanged watch.
        const wait = polling.current ? 10000 : Math.max(0, 500 - (Date.now() - started));
        timer = window.setTimeout(() => void watch(next), wait);
      } catch (error) {
        if (controller.signal.aborted) return;
        if (!polling.current && error instanceof HttpProblem && (error.status === 404 || error.status === 405)) {
          polling.current = true;
          timer = window.setTimeout(() => void watch(snapshot), 10000);
        } else failure(error);
      }
    }

    async function load() {
      if (!query || controller.signal.aborted) return;
      try {
        const data = view ? await personalNotifications.list(credential, signal(12000), filter, size, after) : undefined;
        const summary = data ?? await personalNotifications.summary(credential, signal(12000));
        if (controller.signal.aborted) return;
        setResult({ query, count: summary.unreadCount, list: data });
        setWrite(state => state === "pending" ? "idle" : state);
        timer = window.setTimeout(() => void watch(summary), polling.current ? 10000 : 0);
      } catch (error) { failure(error); }
    }
    void Promise.resolve().then(load);
    return () => {
      controller.abort();
      window.clearTimeout(timer);
      if (reading.current === controller) reading.current = null;
    };
  }, [query, revision, expire]);

  useEffect(() => {
    if (!query) return;
    function sync() {
      if (document.hidden) reading.current?.abort();
      else if (!writing.current) refresh();
    }
    window.addEventListener("focus", sync);
    document.addEventListener("visibilitychange", sync);
    return () => {
      window.removeEventListener("focus", sync);
      document.removeEventListener("visibilitychange", sync);
    };
  }, [query, refresh]);

  const sameSession = result?.query.credential === credential ? result : undefined;
  const scoped = Object.keys(filter).length > 0;
  const separate = open && browsing && (scoped || !!after);
  const preview = useMemo(() => active && credential && separate ? { credential } : null, [active, credential, separate]);
  const [latest, setLatest] = useState<{ preview: NonNullable<typeof preview>; list?: PersonalNotificationList; failed?: boolean }>();
  const through = sameSession?.list?.through;
  const count = sameSession?.count;
  useEffect(() => {
    if (!preview || document.hidden || writing.current) return;
    const controller = new AbortController();
    const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(12000)]);
    const pause = () => { if (document.hidden) controller.abort(); };
    document.addEventListener("visibilitychange", pause);
    void personalNotifications.list(preview.credential, signal, {}, defaultTablePageSize).then(data => {
      if (!controller.signal.aborted) setLatest({ preview, list: data });
    }, error => {
      if (controller.signal.aborted) return;
      if (error instanceof HttpProblem && error.status === 401) expire(preview.credential);
      setLatest({ preview, failed: true });
    });
    return () => {
      document.removeEventListener("visibilitychange", pause);
      controller.abort();
    };
  }, [preview, through, count, revision, expire]);

  async function markRead(snapshot: PersonalNotificationList | undefined, id?: string, scope?: NotificationFilter) {
    if (!query || !snapshot?.filteredUnreadCount || writing.current ||
      (id && !snapshot.items.some(item => item.id === id && !item.readAt))) return;
    const controller = new AbortController();
    writing.current = controller;
    reading.current?.abort();
    reading.current = null;
    setWrite("pending");
    try {
      // Mark the list the user saw, never a newer summary or the wall clock.
      const target = id ? { id } : { through: snapshot.through, ...(scope && { filter: scope }) };
      const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(12000)]);
      const summary = await personalNotifications.read(query.credential, target, signal);
      if (controller.signal.aborted) return;
      setResult({ query, count: summary.unreadCount, list });
      if (id) {
        setOpened(current => current && current.snapshot === snapshot
          ? { ...current, acknowledged: new Set(current.acknowledged).add(id) } : current);
      }
      if (!id && cursors.length) setPosition({ filter, cursors: [] });
    } catch (error) {
      if (controller.signal.aborted) return;
      if (error instanceof HttpProblem && error.status === 401) expire(query.credential);
      setWrite({ failedId: id });
    } finally {
      if (writing.current === controller) {
        writing.current = null;
        refresh();
      }
    }
  }

  function openMessage(snapshot: PersonalNotificationList | undefined, index: number, fromBell: boolean) {
    if (!query || !snapshot?.items[index]) return;
    setWrite(state => state === "pending" ? state : "idle");
    setOpened({ credential: query.credential, position, snapshot, index, fromBell, acknowledged: new Set() });
  }
  const reader: MessageReader | undefined = selected && {
    snapshot: selected.snapshot,
    index: selected.index,
    acknowledged: selected.acknowledged,
    pending: write === "pending",
    failed: typeof write === "object" && write.failedId === selected.snapshot.items[selected.index]?.id,
    acknowledge: () => {
      const item = selected.snapshot.items[selected.index]!;
      if (!item.readAt && !selected.acknowledged.has(item.id)) void markRead(selected.snapshot, item.id);
    },
    select: index => {
      if (!selected.snapshot.items[index] || index === selected.index) return;
      setWrite(state => state === "pending" ? state : "idle");
      setOpened({ ...selected, index });
    },
    close: () => setOpened(undefined)
  };

  const feedback = {
    count, writing: write === "pending", writeFailed: typeof write === "object",
    refresh: () => { setWrite("idle"); refresh(); }
  };
  const next = list?.nextAfter;
  const inbox: Inbox | null = query && browsing ? {
    ...feedback, list, failed: current?.failed, filter, search, unreadByType: sameSession?.list?.unreadByType,
    entry, page: cursors.length + 1, pageSize,
    onPageSizeChange: size => { changeSize(size); setPosition({ filter, cursors: [] }); },
    previous: cursors.length ? () => setPosition({ filter, cursors: cursors.slice(0, -1) }) : undefined,
    next: next ? () => setPosition({ filter, cursors: [...cursors, next] }) : undefined,
    reader: selected?.fromBell ? undefined : reader,
    openMessage: index => openMessage(list, index, false),
    markAllRead: () => {
      setOpened(undefined);
      void markRead(selected && !selected.fromBell ? selected.snapshot : list, undefined, scoped ? filter : undefined);
    }
  } : null;
  const global = !separate ? current : latest?.preview === preview ? latest : undefined;
  const bell: Preview | null = query ? {
    start: () => {
      search("");
      setEntry(value => value + 1);
      setPosition({ filter, cursors: [] });
    },
    ...feedback, list: global?.list, failed: global?.failed,
    reader: selected?.fromBell ? reader : undefined,
    openMessage: index => {
      const latest = global?.list;
      if (latest) openMessage({ ...latest, items: latest.items.slice(0, 5) }, index, true);
    },
    markAllRead: () => void markRead(global?.list)
  } : null;
  return <PersonalNotifications.Provider value={bell}>
    <PersonalInbox.Provider value={inbox}>{children}</PersonalInbox.Provider>
  </PersonalNotifications.Provider>;
}
