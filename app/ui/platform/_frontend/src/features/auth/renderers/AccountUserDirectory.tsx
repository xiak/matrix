"use client";

import { memo, startTransition, useCallback, useDeferredValue, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { createPortal, flushSync } from "react-dom";
import { useTranslations } from "next-intl";
import { Plus } from "lucide-react";
import { Alert, HelpDisclosure, Table, TableSelectionCell, TableToolbar, TablePagination, defaultTablePageSize, ContentPage, EmptyState, Badge, Button, Card, type PageCommandsHandle, UserReference } from "@ui/xiak";
import { useTableToolbarLabels } from "@/i18n/useTableToolbarLabels";
import { replaceDirectoryQuery, useDirectoryQuery } from "@/features/control-plane/routes/ConsoleNavigation";
import { useAccountAccess } from "../application/AccountAccessProvider";
import type { AccountAccessView } from "../domain/accounts";
import type { AccessWorkspace } from "../domain/accessWorkspace";
import type { AccountAccessScene } from "../scenes/accountAccessScene";
import { AccountLiveUserWorkspace, AccountPrimaryWorkspace, AccountUserAccessMethods, useDirectoryCells, AccountUserWorkspace, type AccountUserDetailTab } from "./AccountUserWorkspace";
import { isUserBatchAssociationAction, UserBatchConfirmationDialog, UserBatchWorkflow, type DirectoryUser } from "./UserBatchOperation";
import { userBatchActions, userBatchDisabledReason, userBatchLimit, type UserBatchAction } from "../domain/userBatch";
import styles from "./AccountAccessRenderer.module.css";
import { AccountDirectoryReadFailure } from "./AccountReadBoundary";
import { RelationshipLink, WorkspaceDelete, WorkspaceDetail } from "./AccessWorkspaceUi";

type DirectoryCellsProps = {
  cells: ReturnType<typeof useDirectoryCells>; user: DirectoryUser; principalId: string; workspace: AccessWorkspace | null;
  grants?: { direct: number; inherited: number };
  onOpen(view: AccountAccessView, id?: string): void;
};

// A pending query changes selection eligibility immediately. Keep the
// identity, access and grant cells stable while only that checkbox changes.
const DirectoryCells = memo(function DirectoryCells({ cells, user, principalId, workspace, grants, onOpen }: DirectoryCellsProps) {
  const { t, w } = cells;
  return <>
    <td><div className={styles.userIdentity}>
      {user.canRead ? <Table.PrimaryAction aria-label={t("viewUser", { name: user.loginName })} onClick={() => onOpen("users", user.id)}>{user.loginName}</Table.PrimaryAction> : <strong>{user.loginName}</strong>}
      {user.name && user.name !== user.loginName ? <span className={styles.userDisplayName}>{user.name}</span> : null}
      <UserReference iconOnly username={user.loginName} userId={user.id} />
    </div></td>
    <td>{cells.child}{user.id === principalId ? <small>{t("signedIn")}</small> : null}</td>
    <td data-label={cells.methods}>{workspace ? <AccountUserAccessMethods user={user} workspace={workspace} directory /> : cells.unreported}</td>
    <td data-label={workspace ? w("policyAssociations") : cells.direct}>{workspace ? <div className={styles.permissionSources}>
      {grants!.direct > 0 ? <RelationshipLink view="users" id={user.id} tab="policies" scope="direct" enabled={user.canRead}>{w("directPolicyCount", { count: grants!.direct })}</RelationshipLink> : null}
      {grants!.inherited > 0 ? <RelationshipLink view="users" id={user.id} tab="policies" scope="inherited" enabled={user.canRead}>{w("groupPolicyCount", { count: grants!.inherited })}</RelationshipLink> : null}
      {!grants!.direct && !grants!.inherited ? w("noPolicyGrants") : null}
    </div> : <div className={styles.roleTags}>{user.attachments.length ? <>
      {user.attachments.slice(0, 2).map((attachment) => <Badge key={attachment.id} status={attachment.policyStatus === "RETIRED" ? "neutral" : undefined}>{attachment.label}</Badge>)}
      {user.attachments.length > 2 ? <RelationshipLink view="users" id={user.id} tab="policies" enabled={user.canRead}>{t("morePolicyAttachments", { count: user.attachments.length - 2 })}</RelationshipLink> : null}
    </> : cells.none}</div>}</td>
    <td>{user.state ? cells.states[user.state] : t("unknown")}</td>
  </>;
});

const AccountUserRow = memo(function AccountUserRow({ checked, disabled, onSelect, ...row }: DirectoryCellsProps & {
  checked: boolean; disabled: boolean;
  onSelect(id: string, checked: boolean): void;
}) {
  const { user, cells: { batch } } = row;
  return <tr data-selected={checked || undefined}>
    <TableSelectionCell label={batch("selectUser", { name: user.loginName })} checked={checked} disabled={disabled} onChange={(next) => onSelect(user.id, next)} />
    <DirectoryCells {...row} />
  </tr>;
});

const AccountOwnerSummary = memo(function AccountOwnerSummary({ scene, onOpen }: { scene: AccountAccessScene; onOpen(): void }) {
  const t = useTranslations("AccountAccess");
  const owner = scene.accountOwner;
  return <section className={styles.accountOwner} aria-label={t("resourceOwner")}>
    <div className={styles.accountOwnerIdentity}>
      <span className={styles.accountOwnerLabel}>{t("resourceOwner")}</span>
      <div className={styles.userIdentity}>
        <Table.PrimaryAction aria-label={t("viewUser", { name: owner.loginName })} onClick={onOpen}>{owner.loginName}</Table.PrimaryAction>
        <UserReference iconOnly username={owner.loginName} userId={owner.id} />
        {owner.name && owner.name !== owner.loginName ? <span className={styles.userDisplayName}>{owner.name}</span> : null}
      </div>
      <small className={styles.userIdentifier}>{scene.accountName} · {scene.accountId}</small>
    </div>
    <div className={styles.accountOwnerMeta}>
      <Badge>{t("primary")}</Badge>
      {owner.isCurrent ? <Badge status="success">{t("signedIn")}</Badge> : null}
      <span>{t("ownerGrantSummary")}</span>
    </div>
  </section>;
});

function PreviewUserDeletionReceipt({ user }: { user: DirectoryUser }) {
  const t = useTranslations("AccountAccess");
  return <Alert status="success" role="status" aria-label={t("userDeletePreviewReceiptTitle")}>
    <strong>{t("userDeletePreviewReceiptTitle")}</strong>
    <p>{t("userDeletePreviewReceiptHint")}</p>
    <dl className={styles.facts}>
      <div><dt>{t("userDeleteReceiptLoginName")}</dt><dd>{user.loginName}</dd></div>
      <div><dt>{t("userDeleteReceiptId")}</dt><dd><code>{user.id}</code></dd></div>
    </dl>
  </Alert>;
}

export function AccountUserDirectory({ scene, entityId, initialDetailTab, onChangeDetailTab, onCreate, onOpen }: { scene: AccountAccessScene; entityId?: string; initialDetailTab?: AccountUserDetailTab; onChangeDetailTab(id: string, tab: AccountUserDetailTab): void; onCreate(): void; onOpen(view: AccountAccessView, id?: string): void }) {
  const cells = useDirectoryCells();
  const { t, w, batch } = cells;
  const collection = useTranslations("Collection");
  const toolbarLabels = useTableToolbarLabels();
  const access = useAccountAccess();
  const workspace = access.workspace;
  const openOwner = useCallback(() => onOpen("users", scene.accountOwner.id), [onOpen, scene.accountOwner.id]);
  const directoryFailed = Boolean(scene.directoryFailures?.users);
  const { userDirectoryView } = access;
  const params = useDirectoryQuery();
  const linked = !entityId && (params?.has("state") || params?.has("association"));
  const [storedQuery, setQuery] = useState(() => userDirectoryView.read().query);
  const [storedState, setState] = useState(() => userDirectoryView.read().state);
  const [storedRole, setRole] = useState(() => userDirectoryView.read().role);
  const requestedState = params?.get("state") ?? "";
  const requestedRole = params?.get("association") ?? "";
  const query = linked ? params?.get("q") ?? "" : storedQuery;
  const state = linked ? ["enabled", "active", "passwordChangeRequired", "disabled"].includes(requestedState) ? requestedState : "all" : storedState;
  const roles = workspace ? ["direct", "ungranted", "inherited"] : ["direct", "no-direct", "platform"];
  const role = linked ? roles.includes(requestedRole) ? requestedRole : "all" : storedRole;
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(defaultTablePageSize);
  const [prepareSize, setPrepareSize] = useState(0);
  const [cursorPage, setCursorPage] = useState(1);
  const [deleting, setDeleting] = useState<DirectoryUser | null>(null);
  const [deleted, setDeleted] = useState<DirectoryUser | null>(null);
  const deletionNavigationStarted = useRef(false);
  const cursorMode = cursorPage > 1 || !scene.directoryComplete;
  const pageSource = !cursorMode && state === "all" && role === "all"
    && scene.canListUsers && !directoryFailed && !entityId ? scene : null;
  // Keep the text control live. A complete local page can apply the latest
  // edit once before paint, without racing a separate render against layout.
  // null means no pending edit. An empty string is a real previous query.
  const frameSearch = Boolean(pageSource) && pageSize > defaultTablePageSize;
  const [heldQuery, setHeldQuery] = useState<string | null>(null);
  useLayoutEffect(() => {
    if (heldQuery === null) return;
    const frame = requestAnimationFrame(() => flushSync(() => setHeldQuery(null)));
    return () => cancelAnimationFrame(frame);
  }, [heldQuery]);
  const deferSearch = !frameSearch && (!scene.directoryComplete || pageSize > defaultTablePageSize);
  const pendingQuery = useDeferredValue(deferSearch ? query : "");
  const deferredQuery = frameSearch ? heldQuery ?? query : deferSearch ? pendingQuery : query;
  const filtering = deferredQuery !== query;
  useEffect(() => { if (!entityId) userDirectoryView.remember({ query, state, role }); }, [userDirectoryView, query, state, role, entityId]);
  const createRef = useRef<HTMLButtonElement>(null);
  const batchActionFocus = useRef<PageCommandsHandle>(null);
  const restoreBatchAction = useRef<string | null>(null);
  const [selection, setSelection] = useState<{ scene: AccountAccessScene; ids: string[] }>({ scene, ids: [] });
  const [batchOperation, setBatchOperation] = useState<{ action: UserBatchAction; users: DirectoryUser[] } | null>(null);
  const checkedIds = useMemo(() => new Set(selection.scene === scene ? selection.ids : []), [scene, selection]);
  const selectUser = useCallback((id: string, checked: boolean) => {
    setSelection((current) => {
      const ids = new Set(current.scene === scene ? current.ids : []);
      if (checked) ids.add(id);
      else ids.delete(id);
      return { scene, ids: [...ids] };
    });
  }, [scene]);
  const clearSelection = () => setSelection((current) =>
    current.scene === scene && !current.ids.length ? current : { scene, ids: [] });
  const closeBatch = () => {
    if (batchOperation && !restoreBatchAction.current) restoreBatchAction.current = batchOperation.action;
    setBatchOperation(null);
  };
  const completeBatch = () => {
    restoreBatchAction.current = "create";
    clearSelection();
  };
  useEffect(() => {
    if (batchOperation || access.loading || access.busy || !restoreBatchAction.current) return;
    const action = restoreBatchAction.current;
    const timer = window.setTimeout(() => {
      batchActionFocus.current?.focus(action);
      restoreBatchAction.current = null;
    }, 0);
    return () => window.clearTimeout(timer);
  }, [access.busy, access.loading, batchOperation]);
  const changeFilter = (change: () => void, changes: Record<string, string | null>) => {
    clearSelection(); setPage(1); change();
    if (linked) replaceDirectoryQuery(changes);
  };
  const changeSearch = (value: string) => changeFilter(() => {
    setHeldQuery(frameSearch && value !== deferredQuery ? deferredQuery : null);
    setQuery(value);
  }, { q: value || null });
  const detail = entityId ? scene.users.find((user) => user.id === entityId) ?? (deleting?.id === entityId ? deleting : undefined) : undefined;
  const words = useMemo(() => deferredQuery.normalize("NFKC").trim().toLowerCase().split(/\s+/).filter(Boolean), [deferredQuery]);
  const associations = useMemo(() => {
    const result = new Map<string, { direct: number; inherited: number }>();
    if (!workspace) return result;
    for (const user of scene.users) result.set(user.id, { direct: new Set(workspace.userPolicies[user.id]).size, inherited: 0 });
    const inherited = new Map<string, Set<string>>();
    for (const group of workspace.groups) for (const userId of group.memberIds) {
      if (!result.has(userId)) continue;
      const policies = inherited.get(userId) ?? new Set<string>();
      for (const policyId of group.policyIds) policies.add(policyId);
      inherited.set(userId, policies);
    }
    for (const [userId, policies] of inherited) result.get(userId)!.inherited = policies.size;
    return result;
  }, [scene.users, workspace]);
  const searching = words.length > 0;
  const childLabel = t("child");
  const searchText = useMemo(() => searching ? scene.users.map((user) =>
    [user.name, user.loginName, user.id, user.qualifiedName, childLabel].join(" ").normalize("NFKC").toLowerCase()
  ) : null, [childLabel, scene.users, searching]);
  const filtered = useMemo(() => {
    if (!searchText && state === "all" && role === "all") return scene.users;
    return scene.users.filter((user, index) => {
      if (state === "enabled" ? !user.enabled : state !== "all" && state !== user.state) return false;
      if (searchText && !words.every((word) => searchText[index]!.includes(word))) return false;
      if (role === "all") return true;
      if (!workspace) {
        if (role === "no-direct") return !user.attachments.length;
        return role === "direct" ? user.attachments.length > 0 : user.attachments.some((attachment) => attachment.scope === "INSTALLATION");
      }
      const grants = associations.get(user.id)!;
      if (role === "ungranted") return !grants.direct && !grants.inherited;
      return role === "direct" ? grants.direct > 0 : grants.inherited > 0;
    });
  }, [associations, role, scene.users, searchText, state, words, workspace]);
  const hasFilters = Boolean(query || state !== "all" || role !== "all");
  const clearFilters = () => changeFilter(() => { setQuery(""); setState("all"); setRole("all"); }, { state: "all", association: null, q: null });
  const pages = Math.max(1, Math.ceil(filtered.length / pageSize));
  const currentPage = Math.min(page, pages);
  const visible = cursorMode ? filtered : filtered.slice((currentPage - 1) * pageSize, currentPage * pageSize);
  // Only a complete, authorized snapshot can reuse rows. Prepare additional
  // rows off-document at interruptible priority on page-size intent. A quick
  // confirmation works even when preparation has not started or finished.
  const firstBody = useMemo(() => pageSource && typeof document !== "undefined" ? document.createElement("tbody") : null, [pageSource]);
  const firstPage = useMemo(() => pageSource?.users.slice(0, pageSize), [pageSource, pageSize]);
  const extraBody = useMemo(() => firstBody && pageSource && pageSource.users.length > defaultTablePageSize
    ? document.createElement("tbody") : null, [firstBody, pageSource]);
  const extraEnd = pageSize === defaultTablePageSize && !searching && currentPage === 1 ? prepareSize : pageSize;
  // Mount the destination off-document before changing the enabled state
  // of the focused paginator. Otherwise disabling it forces a full table layout.
  const otherBody = useMemo(() => firstBody && currentPage > 1 ? document.createElement("tbody") : null, [firstBody, currentPage]);
  const activeBody = firstPage && currentPage === 1 && (!searching || (visible.length === firstPage.length &&
    visible.every((user, index) => user === firstPage[index]))) ? firstBody : otherBody;
  const expandedBody = activeBody === firstBody && pageSize > defaultTablePageSize ? extraBody : null;
  // React owns the rows through the portal. Only the current results belong
  // in the table, including for find-in-page, keyboard and screen readers.
  const attachBody = useCallback((head: HTMLTableSectionElement | null) => {
    if (!head || !activeBody) return;
    head.after(activeBody);
    if (expandedBody) activeBody.after(expandedBody);
    return () => {
      for (const body of [activeBody, expandedBody]) {
        if (!body) continue;
        body.remove();
        for (const item of body.querySelectorAll("details[open]")) item.removeAttribute("open");
      }
    };
  }, [activeBody, expandedBody]);
  const checkedUsers = checkedIds.size ? filtered.filter((user) => checkedIds.has(user.id)) : [];
  const visibleCheckedUsers = checkedIds.size ? visible.filter((user) => checkedIds.has(user.id)) : [];
  const allChecked = visible.length > 0 && visibleCheckedUsers.length === visible.length;
  // Block visible stale rows. A detached page cannot be selected and need
  // not toggle every checkbox. Loading and permissions still apply to both.
  const rowsDisabled = access.busy || access.loading || !access.supportsUserBatch;
  const blocked = rowsDisabled || filtering;
  const atLimit = checkedUsers.length >= userBatchLimit;
  const firstDisabled = rowsDisabled || (filtering && activeBody === firstBody);
  const userRow = useCallback((user: DirectoryUser, disabled: boolean) => <AccountUserRow key={user.id} cells={cells}
    user={user} principalId={scene.currentUserId} workspace={workspace} grants={associations.get(user.id)}
    checked={checkedIds.has(user.id)} disabled={disabled || !checkedIds.has(user.id) && atLimit}
    onSelect={selectUser} onOpen={onOpen} />,
  [associations, atLimit, cells, checkedIds, onOpen, scene.currentUserId, selectUser, workspace]);
  const renderUser = (user: DirectoryUser) => userRow(user, blocked);
  const renderFirstUser = useCallback((user: DirectoryUser) => userRow(user, firstDisabled), [firstDisabled, userRow]);
  const firstPageRows = useMemo(() => firstBody && pageSource &&
    createPortal(pageSource.users.slice(0, defaultTablePageSize).map(renderFirstUser), firstBody), [firstBody, pageSource, renderFirstUser]);
  const extraRows = useMemo(() => extraBody && pageSource && extraEnd > defaultTablePageSize &&
    createPortal(pageSource.users.slice(defaultTablePageSize, extraEnd).map(renderFirstUser), extraBody), [extraBody, extraEnd, pageSource, renderFirstUser]);
  const batchContext = { canListUsers: scene.canListUsers, supported: access.supportsUserBatch, rootId: scene.accountOwner.id, actorId: scene.currentUserId, targets: checkedUsers.map((user) => ({ id: user.id, enabled: user.enabled, canSetStatus: user.canSetStatus, canAttachPolicy: user.canAttachTenantPolicy, canDelete: user.canDelete, protected: user.protected })) };
  if (deleted && deleted.id === entityId) {
    const finishDeletion = () => {
      if (deletionNavigationStarted.current) return;
      deletionNavigationStarted.current = true;
      setDeleted(null);
      onOpen("users");
    };
    return <WorkspaceDetail title={`${t("userDeletePreviewReceiptTitle")} · ${deleted.loginName}`} onBack={finishDeletion} backLabel={t("userDeletePreviewFinish")}>
      <PreviewUserDeletionReceipt user={deleted} />
    </WorkspaceDetail>;
  }
  if (entityId === scene.accountOwner.id) return <AccountPrimaryWorkspace scene={scene} onBack={() => onOpen("users")} onOpen={onOpen} />;
  if (entityId && !workspace) return <AccountLiveUserWorkspace key={entityId} userId={entityId} summary={detail}
    tab={initialDetailTab === "policies" || initialDetailTab === "keys" || initialDetailTab === "security" ? initialDetailTab : undefined}
    onTabChange={(next) => onChangeDetailTab(entityId, next)}
    onBack={() => onOpen("users")} />;
  if (entityId && !detail) return <EmptyState title={w("entityUnavailable")} description={w("entityUnavailableHint")} action={<Button variant="secondary" onClick={() => onOpen("users")}>{w("back")}</Button>} />;
  if (detail && access.workspace) return <><AccountUserWorkspace user={detail} workspace={access.workspace} scene={scene} initialTab={initialDetailTab} onBack={() => onOpen("users")} onOpen={onOpen}
    onDelete={() => { deletionNavigationStarted.current = false; setDeleting(detail); }} />
    {deleting ? <WorkspaceDelete name={deleting.loginName} onClose={() => setDeleting(null)} onConfirm={async () => {
      const result = await access.executeWorkspace({ kind: "delete-user", principalId: deleting.id });
      if (result) setDeleted(deleting);
      return result;
    }} hint={t("userDeletePreviewConfirmHint")} impact={<Alert>{t("userDeletePreviewImpact")}</Alert>} /> : null}
  </>;
  if (batchOperation && isUserBatchAssociationAction(batchOperation.action)) return <div className={styles.userDirectory}><Card><Card.Body>
    <UserBatchWorkflow action={batchOperation.action} users={batchOperation.users} onClose={closeBatch} onCompleted={completeBatch} />
  </Card.Body></Card></div>;
  return <div className={styles.userDirectory}>
    <Card>
      <ContentPage.Heading title={t("usersTitle")} scrollKey="user-directory" actions={<ContentPage.Commands label={collection("pageActions")} primaryRef={createRef} focusRef={batchActionFocus}
        selection={{ label: batch("more"), disabled: blocked || !checkedUsers.length, hint: batch(access.supportsUserBatch ? "selectHint" : "unsupportedHint"),
          selectionLabel: checkedUsers.length ? batch("selected", { count: checkedUsers.length }) : undefined, clearLabel: batch("clear"), onClear: clearSelection,
          actions: userBatchActions.map((action) => { const reason = userBatchDisabledReason(action, batchContext); return { id: action, label: batch(`actions.${action}`), danger: action === "delete", disabledReason: reason ? batch(`reasons.${reason}`) : undefined, onSelect: () => setBatchOperation({ action, users: checkedUsers }) }; }) }}
        primary={scene.canCreateUsers ? { id: "create", label: t("createUser"), icon: <Plus aria-hidden="true" />, disabled: access.busy || access.loading, onSelect: onCreate } : undefined}
      />} />
      <AccountOwnerSummary scene={scene} onOpen={openOwner} />
      <TableToolbar labels={toolbarLabels} search={{ label: t("searchUsers"), placeholder: t("searchUsersPlaceholder"), value: query, onChange: changeSearch }}
        status={directoryFailed ? undefined : [t("userResults", { shown: filtered.length, loaded: scene.users.length }), ...(checkedUsers.length ? [batch("selected", { count: checkedUsers.length })] : [])].join(" · ")} filters={[
          { id: "state", label: t("filterUserState"), value: state, onChange: (value) => changeFilter(() => setState(value), { state: value }), options: [{ value: "all", label: t("allStates") }, { value: "enabled", label: t("enabledUserFilter") }, ...(["active", "passwordChangeRequired", "disabled"] as const).map((value) => ({ value, label: t(`states.${value}`) }))] },
          { id: "role", label: w("filterPolicySource"), value: role, onChange: (value) => changeFilter(() => setRole(value), { association: value }), options: workspace ? [{ value: "all", label: w("allPolicySources") }, { value: "ungranted", label: w("noPolicyGrants") }, { value: "direct", label: w("directPolicies") }, { value: "inherited", label: w("groupPolicyGrants") }] : [{ value: "all", label: w("allPolicySources") }, { value: "no-direct", label: t("noDirectPolicyAttachments") }, { value: "direct", label: w("directPolicies") }, { value: "platform", label: t("platformPolicyAttachments") }] }
        ]} />
      {!workspace || !access.supportsUserBatch ? <HelpDisclosure className={styles.userDirectoryHelp} label={t("userDirectoryHelp")}>
        {!workspace ? <p>{t("directPolicySourcesHint")}</p> : null}
        {!access.supportsUserBatch ? <p>{batch("unsupportedHint")}</p> : null}
      </HelpDisclosure> : null}
      {access.supportsUserBatch && visible.length > userBatchLimit ? <Alert status="warning">{batch("limitHint", { limit: userBatchLimit })}</Alert> : null}
      {firstPageRows}
      {extraRows}
      {otherBody && createPortal(visible.map(renderUser), otherBody)}
      {directoryFailed ? <AccountDirectoryReadFailure kind="users" onRetry={() => { clearSelection(); setCursorPage(1); setPage(1); }} /> : filtered.length ? <Table aria-label={t("userTable")} aria-busy={filtering || undefined} className={styles.userTable} mobileLayout="stack">
          <thead ref={attachBody}><tr><TableSelectionCell header label={batch("selectPage")} checked={allChecked ? true : visibleCheckedUsers.length ? "mixed" : false} disabled={blocked || visible.length > userBatchLimit} onChange={(checked) => setSelection({ scene, ids: checked ? visible.map((user) => user.id) : [] })} /><th scope="col">{t("user")}</th><th scope="col">{t("userType")}</th><th scope="col">{t("accessMethods")}</th><th scope="col">{workspace ? w("policyAssociations") : t("directPolicyAttachments")}</th><th scope="col">{t("status")}</th></tr></thead>
          {!activeBody && <tbody>{visible.map(renderUser)}</tbody>}
        </Table> : <EmptyState title={t(hasFilters ? "noMatchingUsers" : "noUsers")} description={t(hasFilters ? "noMatchingUsersHint" : "noUsersHint")} action={hasFilters ? <Button onClick={clearFilters} variant="secondary">{toolbarLabels.resetQuery}</Button> : undefined} />}
      <Table.Footer note={t("userPageHint")}>
        {directoryFailed ? null : cursorMode ? <TablePagination mode="cursor" disabled={access.busy || access.loading} summary={w("cursorPage", { page: cursorPage })}
          previous={{ label: t("firstPage"), disabled: cursorPage <= 1, onClick: () => { clearSelection(); setCursorPage(1); setPage(1); access.usersPage(""); } }}
          next={{ label: t("nextPage"), disabled: !scene.nextUserPage, onClick: () => { clearSelection(); setCursorPage((current) => current + 1); setPage(1); access.usersPage(scene.nextUserPage!); } }} />
          : <TablePagination page={currentPage} pages={pages} pageSize={pageSize} disabled={access.busy || access.loading}
            onPageSizeFocus={(size) => {
              if (extraBody && activeBody === firstBody && !searching && pageSize === defaultTablePageSize) {
                startTransition(() => setPrepareSize(size));
              }
            }}
            onPageChange={(nextPage) => { clearSelection(); setPage(nextPage); }} onPageSizeChange={(size) => { clearSelection(); setPrepareSize(0); setPageSize(size); setPage(1); }}
            labels={{ summary: w("page", { page: currentPage, pages }), pageSize: w("pageSize"), previous: w("previous"), next: w("next") }} />}
      </Table.Footer>
    </Card>
    {batchOperation && !isUserBatchAssociationAction(batchOperation.action) ? <UserBatchConfirmationDialog action={batchOperation.action} users={batchOperation.users} fallbackFocusRef={createRef} onClose={closeBatch} onCompleted={completeBatch} /> : null}
  </div>;
}
