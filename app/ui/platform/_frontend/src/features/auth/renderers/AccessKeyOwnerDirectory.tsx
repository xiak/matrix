"use client";

import { useDeferredValue, useLayoutEffect, useMemo, useState } from "react";
import { useTranslations } from "next-intl";
import { UserRound } from "lucide-react";
import { Badge, Button, Card, ContentPage, EmptyState, HelpDisclosure, UserReference, Table, TablePagination, TableToolbar, useTableHistory, type CursorPosition, Typography } from "@ui/xiak";
import { useTableToolbarLabels } from "@/i18n/useTableToolbarLabels";
import type { AccountAccessScene } from "../scenes/accountAccessScene";
import { useAccountDirectoryPagination } from "./AccountReadBoundary";
import styles from "./AccessCredentials.module.css";

const keyOwners = Symbol("key owners");
export function useKeyOwnerVisit(active: boolean) {
  return useTableHistory<CursorPosition & { anchors: string[]; page: number; query: string }>(keyOwners, active);
}

export function AccessKeyOwnerDirectory({ scene, busy = false, loading = false, onOpen, onReadPage }: {
  scene: AccountAccessScene;
  busy?: boolean;
  loading?: boolean;
  onOpen(userId: string): void;
  onReadPage?(after: string): void;
}) {
  const t = useTranslations("IamWorkspace");
  const account = useTranslations("AccountAccess");
  const toolbarLabels = useTableToolbarLabels();
  const history = useKeyOwnerVisit(scene.canListUsers);
  const [query, setQuery] = useState(history.position?.query ?? "");
  const [page, setPage] = useState(history.position?.page ?? 1);
  const pager = useAccountDirectoryPagination(scene.nextUserPage, onReadPage ? (after) => {
    setQuery(""); onReadPage(after);
  } : undefined, () => setPage(1), history.position);
  const { pageSize } = pager;
  const deferredQuery = useDeferredValue(query);
  const filtering = deferredQuery !== query;
  const words = useMemo(() => deferredQuery.normalize("NFKC").trim().toLowerCase().split(/\s+/).filter(Boolean), [deferredQuery]);
  const filtered = useMemo(() => scene.users.filter((user) => {
    const text = [user.name, user.loginName, user.id, user.qualifiedName].join(" ").normalize("NFKC").toLowerCase();
    return words.every((word) => text.includes(word));
  }), [scene.users, words]);
  const cursorMode = pager.index > 0 || !scene.directoryComplete;
  const pages = Math.max(1, Math.ceil(filtered.length / pageSize));
  const currentPage = Math.min(page, pages);
  const cursor = cursorMode ? pager.paginate(filtered) : null;
  const visible = cursor?.rows ?? filtered.slice((currentPage - 1) * pageSize, currentPage * pageSize);
  const blocked = busy || loading || filtering;
  useLayoutEffect(() => {
    if (!scene.canListUsers || scene.directoryFailures?.users) history.forget();
    else if (!blocked) history.remember({ query, page: currentPage, anchors: pager.anchors, offsets: pager.offsets, pageSize });
  }, [blocked, currentPage, history, pageSize, pager.anchors, pager.offsets, query, scene]);
  const clearSearch = () => { setQuery(""); setPage(1); pager.resetWindow(); };

  return <Card variant="plain">
    <Card.Header description={t("keyUserDirectoryHint")} actions={
      <HelpDisclosure label={t("accessKeyHelp")}>{t("keyBoundary")}</HelpDisclosure>}>
      <Typography.Title as="h2" level={3}>{t("keyUserDirectory")}</Typography.Title>
    </Card.Header>
    <TableToolbar pageActions={<ContentPage.ActionSlot />} labels={toolbarLabels} search={{ label: t("keySearchUsers"), placeholder: t("keySearchUsersPlaceholder"), value: query, onChange: (value) => { setQuery(value); setPage(1); pager.resetWindow(); } }}
      status={words.length ? t("keyUserResults", { shown: filtered.length, loaded: scene.users.length })
        : t("keyLoadedUsers", { count: scene.users.length })} />
    <Table compact={["main", "status"]} empty={!filtered.length && <EmptyState title={t(query ? "keyNoMatchingUsers" : "keyNoUsers")} description={t(query ? "keyNoMatchingUsersHint" : "keyPrimary")}
      action={query ? <Button onClick={clearSearch} variant="secondary">{toolbarLabels.resetQuery}</Button> : undefined} />}
      aria-label={t("keyUserDirectory")} aria-busy={filtering || loading || undefined} mobileLayout="stack" className={styles.ownerDirectoryTable}>
      <thead><Table.Row header><th scope="col">{t("owner")}</th><th scope="col">{t("state")}</th></Table.Row></thead>
      <tbody>{visible.map((user) => <Table.Row key={user.id}>
        <td data-label={t("owner")}><Table.PrimaryAction aria-label={t("keyManageNamed", { name: user.loginName })} className={`${styles.identity} ${styles.identityLink}`} disabled={blocked} onClick={() => onOpen(user.id)}><UserRound aria-hidden="true" /><span><strong>{user.name}</strong><small>{user.loginName}</small></span></Table.PrimaryAction><UserReference iconOnly userId={user.id} username={user.loginName} /></td>
        <td data-label={t("state")}><Badge status={user.enabled ? "success" : "neutral"}>{t(user.enabled ? "enabled" : "disabled")}</Badge></td>
      </Table.Row>)}</tbody>
    </Table>
    <Table.Footer note={t(cursorMode ? "keyUserPageHintPartial" : "keyUserPageHintComplete")}>
      {cursor ? <TablePagination {...cursor.controls} disabled={blocked}
        labels={{ summary: t("cursorPage", { page: cursor.page }), pageSize: t("pageSize"),
          previous: cursor.page === 2 ? account("firstPage") : t("previous"), next: t("next") }} />
        : <TablePagination page={currentPage} pages={pages} pageSize={pageSize} disabled={blocked}
          onPageChange={setPage} onPageSizeChange={pager.onPageSizeChange}
          labels={{ summary: t("page", { page: currentPage, pages }), pageSize: t("pageSize"), previous: t("previous"), next: t("next") }} />}
    </Table.Footer>
  </Card>;
}
