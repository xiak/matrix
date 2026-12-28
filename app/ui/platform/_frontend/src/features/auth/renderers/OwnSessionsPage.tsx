"use client";

import { Fragment, useEffect, useLayoutEffect, useRef, useState, type KeyboardEvent } from "react";
import { useFormatter, useTranslations } from "next-intl";
import { ChevronDown, LogOut, RefreshCcw, XCircle } from "lucide-react";
import { Alert, HelpDisclosure, Badge, Button, Card, ContentPage, EmptyState, LoadingNotice, Table, TablePagination, useCursorPagination, useTableHistory, type CursorPosition, Typography, type PageCommandsHandle } from "@ui/xiak";
import { useOwnSessions } from "../application/OwnSessionsProvider";
import { useSession } from "../application/SessionProvider";
import { uxPreviewEnabled } from "@/infrastructure/runtime/uxPreviewMode";
import { SessionExpiryPreview } from "./SessionExpiryPreview";
import styles from "./OwnSessionsPage.module.css";

const sessionList = Symbol("own sessions");

export function OwnSessionsPage() {
  const t = useTranslations("OwnSessions");
  const collection = useTranslations("Collection");
  const format = useFormatter();
  const sessions = useOwnSessions();
  const session = useSession();
  const initiated = useRef(false);
  const [expanded, setExpanded] = useState<string | null>(null);
  const [confirmation, setConfirmation] = useState<{ id: string } | "others" | null>(null);
  const cancelButton = useRef<HTMLButtonElement>(null);
  const pageCommands = useRef<PageCommandsHandle>(null);
  const returnRow = useRef<string | null>(null);

  useLayoutEffect(() => {
    if (!confirmation) return;
    // Let the overflow menu finish restoring its trigger before moving to the confirmation.
    const frame = requestAnimationFrame(() => cancelButton.current?.focus());
    return () => cancelAnimationFrame(frame);
  }, [confirmation]);
  // The session owner already holds the page. A short-lived revision marker
  // permits reuse of that exact window without copying session IDs.
  const history = useTableHistory<CursorPosition & { cursors: Array<string | undefined>; index: number }, number>(sessionList);
  const [checking, setChecking] = useState(true);
  const [cursors, setCursors] = useState<Array<string | undefined>>(history.position?.cursors ?? [undefined]);
  const [cursorIndex, setCursorIndex] = useState(history.position?.index ?? 0);
  const [reading, setReading] = useState<"refresh" | "previous" | "next" | "size">();
  const refreshing = reading === "refresh";

  useEffect(() => {
    if (initiated.current || !sessions.supported) return;
    initiated.current = true;
    void sessions.load(cursors[cursorIndex]).finally(() => setChecking(false));
  }, [cursorIndex, cursors, sessions]);

  const formatTime = (value: string) => format.dateTime(new Date(value), {
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    timeZoneName: "short"
  });
  const columns = Table.columns({
    session: { label: t("sessionId"), shape: "identity" },
    issued: { label: t("issuedAt"), shape: "date", foldAt: "compact" },
    expires: { label: t("expiresAt"), shape: "date", foldAt: "compact" },
    status: { label: t("status"), shape: "status" },
    actions: { label: t("actions"), shape: "action" }
  });

  const read = async (action: NonNullable<typeof reading>, cursor?: string) => {
    setReading(action);
    try { return await sessions.load(cursor); }
    finally { setReading(undefined); }
  };

  const move = async (action: "previous" | "next" | "size") => {
    const nextIndex = action === "size" ? 0 : cursorIndex + (action === "next" ? 1 : -1);
    const cursor = action === "next" ? sessions.page?.nextCursor ?? undefined : cursors[nextIndex];
    if (action === "next" && !cursor) return;
    if (!await read(action, cursor)) return;
    setConfirmation(null);
    if (action === "next") setCursors(current => [...current.slice(0, nextIndex), cursor]);
    setCursorIndex(nextIndex);
  };

  const confirmRevoke = async (targetSessionId: string) => {
    await sessions.revoke(targetSessionId);
    setConfirmation(null);
  };

  const confirmRevokeOthers = async () => {
    await sessions.revokeOthers();
    setConfirmation(null);
  };

  const page = !checking || history.display === sessions.pageRevision ? sessions.page : null;
  const pager = useCursorPagination({
    initial: history.position,
    index: cursorIndex,
    first: () => { void move("size"); },
    previous: () => { void move("previous"); },
    next: page?.nextCursor ? () => { void move("next"); } : undefined,
    onChange: () => { setConfirmation(null); setExpanded(null); }
  });
  const pagination = pager.paginate(page?.items ?? []);
  useLayoutEffect(() => {
    if (!sessions.supported || sessions.error) history.forget();
    else if (page && !checking && !sessions.loading && !reading) {
      history.remember({ index: cursorIndex, cursors, pageSize: pager.pageSize, offsets: pager.offsets }, sessions.pageRevision);
    }
  }, [checking, cursorIndex, cursors, history, page, pager.offsets, pager.pageSize, reading, sessions.error, sessions.loading, sessions.pageRevision, sessions.supported]);
  const currentListed = pagination.rows.some((item) => item.id === page?.currentSessionId);
  const activeCursor = cursors[cursorIndex];
  const busy = checking || sessions.loading || Boolean(sessions.revokingId) || sessions.revokingOthers;
  const initialLoading = (checking || sessions.loading) && !page;
  const unresolved = Boolean(sessions.uncertainTargetId) || sessions.uncertainOthers;
  const hasOtherSessions = Boolean(page && (page.nextCursor || page.items.some((item) => item.id !== page.currentSessionId)));
  function cancelConfirmation() {
    if (!confirmation || sessions.revokingId || sessions.revokingOthers) return;
    if (confirmation === "others") pageCommands.current?.focus("revoke-others");
    else returnRow.current = confirmation.id;
    setConfirmation(null);
  }

  function handleConfirmationKey(event: KeyboardEvent) {
    if (event.key !== "Escape" || event.nativeEvent.isComposing || event.defaultPrevented) return;
    event.preventDefault();
    event.stopPropagation();
    cancelConfirmation();
  }

  const actions = <ContentPage.Commands focusRef={pageCommands} label={collection("pageActions")} moreLabel={collection("moreActions")} primary={{
    id: "refresh", label: t("refresh"), icon: <RefreshCcw aria-hidden="true" />, variant: "secondary",
    refreshing, disabled: busy || !!reading, onSelect: () => { void read("refresh", activeCursor); }
  }} secondary={[{
    id: "revoke-others",
    label: t("endOthers"),
    icon: <LogOut aria-hidden="true" />,
    danger: true,
    disabled: busy || unresolved || !hasOtherSessions,
    disabledReason: unresolved ? t("resolveUncertainFirst") : !hasOtherSessions ? t("noOtherSessions") : undefined,
    onSelect: () => { sessions.clearFeedback(); setConfirmation("others"); }
  }]} />;

  return <section aria-label={t("title")} aria-busy={busy} className={styles.root}>
    <ContentPage.Heading title={t("title")} scrollKey="own-login-sessions" actions={actions} />
    <div className={styles.intro}>
      <div>
        <Typography.Title as="h2" level={3}>{t("activeTitle")}</Typography.Title>
        <Typography.Text tone="muted">{t("description")}</Typography.Text>
      </div>
      <div className={styles.tools}>
        <HelpDisclosure label={t("sessionHelp")}>{t("notDevices")}</HelpDisclosure>
        <ContentPage.ActionSlot />
      </div>
    </div>

    {confirmation === "others" ? <Alert status="warning" className={styles.bulkConfirmation} onKeyDown={handleConfirmationKey}>
      <div><strong>{t("confirmOthersTitle")}</strong><span>{t("confirmOthersHint")}</span></div>
      <div>
        <Button disabled={sessions.revokingOthers} onClick={() => { void confirmRevokeOthers(); }} size="small" variant="danger">{t("confirmOthers")}</Button>
        <Button ref={cancelButton} disabled={sessions.revokingOthers} onClick={cancelConfirmation} size="small" variant="ghost">{t("cancel")}</Button>
      </div>
    </Alert> : null}
    {sessions.error ? <Alert status="danger">{t(`errors.${sessions.error}`)}</Alert> : null}
    {sessions.success ? <Alert status="success">{sessions.success === "others-ended" || sessions.success === "others-replayed"
      ? t(`success.${sessions.success}`, { count: sessions.otherRevokedCount ?? 0 })
      : t(`success.${sessions.success}`)}</Alert> : null}
    {sessions.uncertainOthers ? <Alert status="warning" className={styles.uncertain}>
      <div><strong>{t("uncertainOthersTitle")}</strong><span>{t("uncertainOthers")}</span></div>
      <Button disabled={sessions.revokingOthers} onClick={() => { void sessions.revokeOthers(); }} size="small" variant="secondary">{t("retryOriginal")}</Button>
    </Alert> : null}
    {sessions.uncertainTargetId ? <Alert status="warning" className={styles.uncertain}>
      <div><strong>{t("uncertainTitle")}</strong><span>{t("uncertain")}</span></div>
      <Button disabled={Boolean(sessions.revokingId)} onClick={() => { void sessions.revoke(sessions.uncertainTargetId!); }} size="small" variant="secondary">{t("retryOriginal")}</Button>
    </Alert> : null}

    {!sessions.supported ? <EmptyState title={t("unavailableTitle")} description={t("unavailableDescription")} icon={<XCircle />} /> : null}
    {sessions.supported ? <Card variant="plain">
      {initialLoading ? <LoadingNotice label={t("loading")} /> : null}
      <Table empty={!page && !initialLoading ? <EmptyState title={t("loadTitle")} description={t("loadDescription")} action={<Button onClick={() => { void sessions.load(activeCursor); }} variant="secondary">{t("retryLoad")}</Button>} /> :
          page && !page.items.length ? <EmptyState title={t("empty")} description={t("emptyHint")} /> : null}
        aria-busy={busy} aria-label={t("table")} className={styles.table} mobileLayout="grid">
          {columns.head}
          <tbody inert={checking || undefined}>{page ? pagination.rows.map((item) => {
            const isCurrent = item.id === page.currentSessionId;
            const confirming = confirmation !== "others" && confirmation?.id === item.id;
            const open = expanded === item.id;
            const issued = <time dateTime={item.issuedAt}>{formatTime(item.issuedAt)}</time>;
            const expires = <time dateTime={item.expiresAt}>{formatTime(item.expiresAt)}</time>;
            const details = (open || confirming) && <dl className={styles.details}>
              <div><dt>{t("sessionId")}</dt><dd><code>{item.id}</code></dd></div>
              <div><dt>{t("issuedAt")}</dt><dd>{issued}</dd></div>
              <div><dt>{t("expiresAt")}</dt><dd>{expires}</dd></div>
            </dl>;
            return <Fragment key={item.id}>
              <tr>{confirming ? <td colSpan={columns.count}>
                <div className={styles.confirmation} onKeyDown={handleConfirmationKey} role="group" aria-label={t("confirmTitle")}>
                  <strong>{t("confirmTitle")}</strong>
                  {details}
                  <span>{t("confirmHint")}</span>
                  <div>
                    <Button disabled={sessions.revokingId === item.id} onClick={() => { void confirmRevoke(item.id); }} size="small" variant="danger">{t("confirm")}</Button>
                    <Button ref={cancelButton} disabled={Boolean(sessions.revokingId)} onClick={cancelConfirmation} size="small" variant="ghost">{t("cancel")}</Button>
                  </div>
                </div>
              </td> : <>
                <td {...columns.cell("session")}>
                  <Table.PrimaryAction stacked aria-expanded={open} aria-label={t("sessionId") + " " + item.id}
                    onClick={() => setExpanded(open ? null : item.id)}>
                    <span className={styles.sessionId}>
                      <span><bdi dir="ltr">{item.id}</bdi></span>
                      <ChevronDown aria-hidden="true" />
                    </span>
                    <Table.Compact><small><time dateTime={item.issuedAt}>{format.dateTime(new Date(item.issuedAt), {
                      month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", hourCycle: "h23"
                    })}</time></small></Table.Compact>
                  </Table.PrimaryAction>
                </td>
                <td {...columns.cell("issued")}>{issued}</td>
                <td {...columns.cell("expires")}>{expires}</td>
                <td {...columns.cell("status")}><Badge status={isCurrent ? "success" : "neutral"}>
                  {isCurrent ? <Table.Compact fallback={t("current")}>{t("currentShort")}</Table.Compact> : t("active")}
                </Badge></td>
                <td {...columns.cell("actions")}>{isCurrent
                  ? <Button aria-label={t("exitCurrent")} disabled={session.phase === "revoking"} onClick={() => { void session.logout(); }} size="small" variant="ghost">
                    <Table.Compact fallback={t("exitCurrent")}>{t("exitShort")}</Table.Compact>
                  </Button>
                  : <Button aria-label={t("end")} ref={(button) => {
                    if (button && returnRow.current === item.id) { returnRow.current = null; button.focus(); }
                  }} disabled={busy || unresolved} onClick={() => { sessions.clearFeedback(); setConfirmation({ id: item.id }); }} size="small" variant="ghost">
                    <Table.Compact fallback={t("end")}>{t("endShort")}</Table.Compact>
                  </Button>}</td>
              </>}</tr>
              {open && !confirming && <tr><td colSpan={columns.count}>{details}</td></tr>}
            </Fragment>;
          }) : initialLoading && columns.loadingRows(3)}</tbody>
        </Table>
      {(page || initialLoading) && <Table.Footer note={<div className={styles.footerNotes}>
          {page && <span>{t("observedAt")} <time dateTime={page.observedAt} title={page.observedAt}>{formatTime(page.observedAt)}</time></span>}
          <span>{t("impact")}</span>{pagination.page > 1 && !currentListed ? <span>{t("currentAbsent")}</span> : null}</div>}>
          <TablePagination {...pagination.controls} disabled={busy} loading={initialLoading}
            pendingStep={reading === "refresh" ? undefined : reading}
            labels={{ summary: t("page", { page: pagination.page }), pageSize: collection("pageSize"), previous: t("previous"), next: t("next") }} />
        </Table.Footer>}
    </Card> : null}
    {uxPreviewEnabled ? <SessionExpiryPreview /> : null}
  </section>;
}
