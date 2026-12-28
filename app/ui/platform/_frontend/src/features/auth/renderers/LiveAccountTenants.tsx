"use client";

import { memo, useCallback, useEffect, useEffectEvent, useId, useLayoutEffect, useRef, useState, type FormEvent, type ReactNode } from "react";
import { useTranslations } from "next-intl";
import { Layers3, Plus } from "lucide-react";
import {
  Alert,
  HelpDisclosure,
  Badge,
  Button,
  Card,
  ContentPage,
  EmptyState,
  LoadingNotice,
  SearchInput,
  Table,
  TablePagination,
  useCursorPagination,
  useTableHistory,
  type CursorPosition,
  type PageCommandsHandle
} from "@ui/xiak";
import { requestToken } from "@/infrastructure/http/jsonRequest";
import {
  accountError,
  type AccountLifecycleClient,
  type AccountLifecycleMutationResult
} from "../application/AccountAccessProvider";
import type { Account, AccountAccess, CreateAccountLifecycleCommand } from "../domain/accounts";
import { checkNewPassword } from "../domain/passwordEntry";
import { usePasswordRequirements } from "../application/usePasswordRequirements";
import { NewPasswordField } from "./NewPasswordField";
import { buildAccountTenantScene, isCustomerTenant, type AccountAccessScene, type AccountTenantScene } from "../scenes/accountAccessScene";
import { TenantIdentityFacts, TenantLifecycleSection } from "./AccountTenantWorkspace";
import { CreateTenantWorkspace } from "./AccountUserDialogs";
import { AccountDirectoryReadFailure } from "./AccountReadBoundary";
import { WorkspaceDetail } from "./AccessWorkspaceUi";
import styles from "./AccountAccessRenderer.module.css";

type MutationNotice = "status" | "recovered" | null;
type Rejected = Extract<AccountLifecycleMutationResult, { status: "rejected" }>["reason"];
type MutationFailure = "unknown" | "blocked" | "refresh" | Rejected | null;

function rejectedFailure(value: MutationFailure): Rejected | null {
  if (value === "expired" || value === "forbidden" || value === "conflict" || value === "invalid" || value === "passwordRejected" || value === "unavailable") return value;
  return null;
}

function accountSummary(account: Account, previous?: AccountTenantScene | null): AccountTenantScene {
  return {
    id: account.id,
    name: account.displayName,
    loginAlias: account.loginAlias,
    rootLoginName: account.rootIdentity.loginName,
    rootPrincipalId: account.rootIdentity.principalId,
    enabled: account.status === "ACTIVE",
    resourceVersion: account.resourceVersion,
    canSetStatus: false,
    statusRestrictionReason: previous?.statusRestrictionReason ?? "AUTHORITY_REQUIRED",
    canRecoverRoot: false,
    recoveryRestrictionReason: previous?.recoveryRestrictionReason ?? "AUTHORITY_REQUIRED"
  };
}

function CreateLiveAccount({ client, onBack, onCreated }: {
  client: AccountLifecycleClient;
  onBack(): void;
  onCreated(): Promise<void> | void;
}) {
  const t = useTranslations("AccountAccess");
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<MutationFailure>(null);
  const [observed, setObserved] = useState<AccountAccess | null>(null);
  const [conflictId, setConflictId] = useState("");
  const rejected = failure === "conflict" ? null : rejectedFailure(failure);

  async function create(input: Omit<CreateAccountLifecycleCommand, "requestId">) {
    if (busy || client.pending || !client.ready || !client.canCreate) return false;
    setBusy(true); setFailure(null); setObserved(null);
    try {
      const result = await client.create({ ...input, requestId: requestToken("ui-account-create-") });
      if (result.status === "applied") return true;
      if (result.status === "conflict") {
        setConflictId(input.id);
        try { setObserved(await client.read(input.id)); }
        catch { setObserved(null); }
      }
      setFailure(result.status === "rejected" ? result.reason : result.status);
      return false;
    } finally { setBusy(false); }
  }

  const feedback = failure === "conflict" ? <Alert status="warning" tabIndex={-1}>
    <div className={styles.confirmation}>
      <strong>{t("tenantMutationConflictTitle")}</strong>
      <p>{t(observed ? "tenantCreateConflictObserved" : "tenantMutationConflictHint", { account: conflictId })}</p>
      {observed && <p>{t("tenantObservedState", { status: t(observed.account.status === "ACTIVE" ? "tenantActive" : "tenantDisabled"), version: observed.account.resourceVersion })}</p>}
    </div>
  </Alert> : rejected ? <Alert status="danger" tabIndex={-1}>{t(`errors.${rejected}`)}</Alert> : null;
  return <CreateTenantWorkspace onClose={onBack} onCreated={onCreated} onCreate={create}
    busy={busy} disabled={!client.ready || !client.canCreate} pending={Boolean(client.pending)} feedback={feedback} />;
}

function LiveAccountDetail({ affiliation, access, client, error, loading, onBack, onRefresh, onUpdated, summary }: {
  affiliation?: (id: string) => ReactNode;
  access: AccountAccess | null;
  client: AccountLifecycleClient;
  error: ReturnType<typeof accountError> | null;
  loading: boolean;
  onBack(): void;
  onRefresh(): Promise<void>;
  onUpdated(account: Account): Promise<boolean>;
  summary: AccountTenantScene | null;
}) {
  const t = useTranslations("AccountAccess");
  const passwordId = useId();
  const exact = access ? buildAccountTenantScene(access) : null;
  const account = exact ?? summary;
  const [confirmation, setConfirmation] = useState<"status" | "recovery" | null>(null);
  const policy = usePasswordRequirements(confirmation === "recovery" ? "root-recovery" : null, exact?.id);
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<MutationFailure>(null);
  const [notice, setNotice] = useState<MutationNotice>(null);
  const pending = client.pending;
  const blocked = Boolean(pending) || !client.ready;
  const rejected = failure === "conflict" ? null : rejectedFailure(failure);
  const restriction = (reason: AccountTenantScene["statusRestrictionReason"]) => t(`restrictions.${reason ?? "AUTHORITY_REQUIRED"}`);

  async function finish(result: AccountLifecycleMutationResult, kind: "status" | "recovered") {
    if (result.status === "applied") {
      setFailure(null); setNotice(null); setConfirmation(null); setPassword("");
      const refreshed = await onUpdated(result.account);
      if (refreshed) setNotice(kind);
      else setFailure("refresh");
      return;
    }
    if (result.status === "conflict") {
      setFailure("conflict"); setNotice(null);
      await onRefresh();
      return;
    }
    if (result.status === "unknown" || result.status === "blocked") {
      setFailure(result.status); setNotice(null);
      return;
    }
    setFailure(result.reason); setNotice(null);
  }

  async function submitStatus() {
    if (!exact || busy || pending) return;
    setBusy(true); setFailure(null); setNotice(null);
    try {
      await finish(await client.setStatus(exact.id, {
        status: exact.enabled ? "DISABLED" : "ACTIVE",
        resourceVersion: exact.resourceVersion,
        requestId: requestToken("ui-account-status-")
      }), "status");
    } finally { setBusy(false); }
  }

  async function recover(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!exact || busy || pending || !checkNewPassword(password, policy.rules).valid) return;
    const initialPassword = password;
    setPassword("");
    setBusy(true); setFailure(null); setNotice(null);
    try {
      await finish(await client.recoverRootCredentials(exact.id, {
        initialPassword,
        resourceVersion: exact.resourceVersion,
        requestId: requestToken("ui-account-recovery-")
      }), "recovered");
    } finally { setBusy(false); }
  }

  return <WorkspaceDetail title={account?.name ?? t("tenantAccounts")} onBack={onBack}>
    {account && <TenantIdentityFacts account={account} affiliation={exact && isCustomerTenant(exact) && affiliation?.(exact.id)} />}
    {loading && !exact ? <Card.Loading label={t("tenantDetailLoading")} rows={2} /> : null}
    {error ? <Alert status="danger"><div className={styles.confirmation}><span>{t(`errors.${error}`)}</span><Button onClick={() => void onRefresh()} size="small" variant="secondary">{t("retryTenantRead")}</Button></div></Alert> : null}
    {failure === "conflict" ? <Alert status="warning"><div className={styles.confirmation}><strong>{t("tenantMutationConflictTitle")}</strong><p>{t("tenantMutationConflictHint", { account: account?.id ?? "—" })}</p>{exact ? <p>{t("tenantObservedState", { status: t(exact.enabled ? "tenantActive" : "tenantDisabled"), version: exact.resourceVersion })}</p> : null}</div></Alert> : null}
    {failure === "refresh" ? <Alert status="warning">{t("tenantMutationRefreshFailed")}</Alert> : null}
    {rejected ? <Alert status="danger">{t(`errors.${rejected}`)}</Alert> : null}
    {notice ? <Alert status="success">{t(notice === "status" ? "tenantStatusUpdated" : "tenantRootRecovered")}</Alert> : null}
    {exact ? <TenantLifecycleSection>
      <div className={styles.actions}>
        <Button disabled={busy || blocked || Boolean(pending) || !exact.canSetStatus} title={!exact.canSetStatus ? restriction(exact.statusRestrictionReason) : undefined} onClick={() => { setConfirmation("status"); setFailure(null); }} variant="secondary">{t(exact.enabled ? "disableTenant" : "enableTenant")}</Button>
        <Button disabled={busy || blocked || Boolean(pending) || !exact.canRecoverRoot} title={!exact.canRecoverRoot ? restriction(exact.recoveryRestrictionReason) : undefined} onClick={() => { setConfirmation("recovery"); setFailure(null); }} variant="secondary">{t("recoverRoot")}</Button>
      </div>
      {!exact.canSetStatus ? <p className={styles.note}>{t("tenantStatusRestriction")}: {restriction(exact.statusRestrictionReason)}</p> : null}
      {!exact.canRecoverRoot ? <p className={styles.note}>{t("tenantRecoveryRestriction")}: {restriction(exact.recoveryRestrictionReason)}</p> : null}
    </TenantLifecycleSection> : null}
    {confirmation === "status" && exact ? <Alert status={exact.enabled ? "warning" : "info"}>
      <div className={styles.confirmation}>
        <p>{t(exact.enabled ? "disableTenantHint" : "enableTenantHint")}</p>
        <div className={styles.actions}>
          <Button disabled={busy || Boolean(pending) || !exact.canSetStatus} onClick={() => void submitStatus()} variant={exact.enabled ? "danger" : "primary"}>{t(exact.enabled ? "confirmDisableTenant" : "confirmEnableTenant")}</Button>
          <Button disabled={busy} onClick={() => setConfirmation(null)} variant="ghost">{t("cancel")}</Button>
        </div>
      </div>
    </Alert> : null}
    {confirmation === "recovery" && exact ? <form aria-label={t("recoverRoot")} className={styles.form} onSubmit={recover}>
      <p className={styles.note}>{t("recoverRootHint")}</p>
      <NewPasswordField id={passwordId} label={t("initialPassword")} policy={policy}
        disabled={busy || Boolean(pending)} value={password} onChange={setPassword} />
      <div className={styles.actions}>
        <Button disabled={busy || Boolean(pending) || !checkNewPassword(password, policy.rules).valid} type="submit" variant="danger">{t("confirmRecoverRoot")}</Button>
        <Button disabled={busy} onClick={() => setConfirmation(null)} type="button" variant="ghost">{t("cancel")}</Button>
      </div>
    </form> : null}
  </WorkspaceDetail>;
}

export function useTenantSearch(onChange: (searching: boolean) => void, initial = "") {
  const t = useTranslations("AccountAccess");
  const collection = useTranslations("Collection");
  const [value, setValue] = useState(initial);
  const input = useRef<HTMLInputElement>(null);
  const term = value.normalize("NFKC").trim().toLowerCase();
  function change(next: string) {
    setValue(next);
    onChange(!!next.trim());
  }
  function clear() {
    change("");
    input.current?.focus();
  }
  return {
    value, active: !!term,
    matches: (tenant: AccountTenantScene) => !term ||
      [tenant.name, tenant.id, tenant.rootLoginName, tenant.loginAlias].some(field => field?.normalize("NFKC").toLowerCase().includes(term)),
    search: <SearchInput ref={input} aria-label={t("searchTenants")} placeholder={t("searchTenants")} title={t("tenantSearchHint")}
      value={value} onChange={event => change(event.target.value)}
      clearAction={value ? { label: collection("clearSearch"), onClear: clear } : undefined} />,
    empty: (more?: () => void) => <EmptyState title={t(more ? "noMatchesInWindow" : "noMatchingTenants")}
      action={<Button variant="secondary" onClick={more ?? clear}>{more ? t("continueSearch") : collection("clearSearch")}</Button>} />
  };
}

type TenantWindow = { accounts: AccountTenantScene[]; nextAfter: string | null };
const tenantList = Symbol("tenant-list");
type TenantPosition = CursorPosition & { search: string; cursors: Array<string | undefined>; index: number };
type TenantSummary = Pick<AccountTenantScene, "id" | "name" | "rootLoginName" | "loginAlias" | "enabled">;

export function useTenantVisit(active: boolean) {
  return useTableHistory<TenantPosition, { rows: TenantSummary[]; page: number; empty: boolean }>(tenantList, active);
}

const TenantRow = memo(function TenantRow({ id, name, rootLoginName, loginAlias, enabled, onOpen, register }: TenantSummary & {
  onOpen(id: string): void;
  register(id: string, node: HTMLButtonElement | null): void;
}) {
  const t = useTranslations("AccountAccess");
  return <Table.Row>
    <td data-label={t("tenant")}>
      <Table.PrimaryAction ref={node => register(id, node)} onClick={() => onOpen(id)}>{name}</Table.PrimaryAction>
      <div className={styles.factMeta}><Table.Identifier value={id} /></div>
    </td>
    <td data-label={t("primaryLogin")}>{rootLoginName}</td>
    <td data-label={t("alias")}>{loginAlias ?? t("aliasUnset")}</td>
    <td data-label={t("status")}><Badge status={enabled ? "success" : "neutral"}>{t(enabled ? "tenantActive" : "tenantDisabled")}</Badge></td>
  </Table.Row>;
});

// Bound automatic cursor reads for sparse searches. The next control continues from the last scanned cursor.
const searchWindowLimit = 5;

type TenantRoute = {
  accountId?: string;
  backToList?(): void;
  affiliation?: (id: string) => ReactNode;
};

function LiveAccountDirectoryGeneration({ client, initialAccounts, initialNextAfter, prepareCreate, accountId, backToList, affiliation }: TenantRoute & {
  client: AccountLifecycleClient;
  initialAccounts?: AccountTenantScene[];
  prepareCreate?: boolean;
  initialNextAfter: string | null;
}) {
  const t = useTranslations("AccountAccess");
  const w = useTranslations("IamWorkspace");
  const collection = useTranslations("Collection");
  const history = useTenantVisit(!accountId);
  const { position } = history;
  const [returning, setReturning] = useState(!!history.display);
  const [pages, setPages] = useState<TenantWindow[] | null>(null);
  const firstPage = { accounts: initialAccounts ?? [], nextAfter: initialNextAfter };
  const currentPages = pages ?? [firstPage];
  const nextAfter = currentPages[currentPages.length - 1]!.nextAfter;
  const accounts = currentPages.length === 1 ? currentPages[0]!.accounts : currentPages.flatMap(page => page.accounts);
  const [cursorStack, setCursorStack] = useState<Array<string | undefined>>(position?.cursors ?? [undefined]);
  const [pageIndex, setPageIndex] = useState(position?.index ?? 0);
  const [reading, setReading] = useState<{ page: number; step?: "previous" | "next" | "size" }>();
  const readingPage = reading?.page ?? null;
  const listRequest = useRef(0);
  const [listError, setListError] = useState<ReturnType<typeof accountError> | null>(null);
  const [selectedId, setSelectedId] = useState<string | null>(accountId ?? null);
  const [selectedSummary, setSelectedSummary] = useState<AccountTenantScene | null>(null);
  const [selectedAccess, setSelectedAccess] = useState<AccountAccess | null>(null);
  const [detailLoading, setDetailLoading] = useState(!!accountId);
  const [detailError, setDetailError] = useState<ReturnType<typeof accountError> | null>(null);
  const [creating, setCreating] = useState(false);
  const createActionFocus = useRef<PageCommandsHandle>(null);
  const accountTriggers = useRef(new Map<string, HTMLButtonElement>());
  const register = useCallback((id: string, node: HTMLButtonElement | null) => {
    if (node) accountTriggers.current.set(id, node);
    else accountTriggers.current.delete(id);
  }, []);
  const openAccount = useCallback((id: string) => {
    setSelectedSummary(null); setSelectedAccess(null); setDetailError(null); setDetailLoading(true); setSelectedId(id);
  }, []);
  const returnToAccount = useRef<string | null>(null);
  useLayoutEffect(() => {
    if (selectedId || !returnToAccount.current) return;
    accountTriggers.current.get(returnToAccount.current)?.focus({ preventScroll: true });
    returnToAccount.current = null;
  }, [selectedId]);
  const previousCreating = useRef(false);
  const detailRequest = useRef(0);
  const lifecycleClient = useRef(client);

  useLayoutEffect(() => {
    lifecycleClient.current = client;
  }, [client]);

  useLayoutEffect(() => {
    const wasCreating = previousCreating.current;
    previousCreating.current = creating;
    if (wasCreating && !creating) createActionFocus.current?.focus("create");
  }, [creating]);

  function updateRow(summary: AccountTenantScene) {
    setPages(current => (current ?? [firstPage]).map(page => ({
      ...page, accounts: page.accounts.map(item => item.id === summary.id ? summary : item)
    })));
  }
  const updateSelectedRow = useEffectEvent(updateRow);

  async function readSelected(accountId = selectedId): Promise<boolean> {
    if (!accountId) return false;
    const request = ++detailRequest.current;
    setDetailLoading(true); setDetailError(null); setSelectedAccess(null);
    try {
      const value = await client.read(accountId);
      if (request !== detailRequest.current) return false;
      const summary = buildAccountTenantScene(value);
      setSelectedAccess(value); setSelectedSummary(summary);
      updateRow(summary);
      return true;
    } catch (failure) {
      if (request !== detailRequest.current) return false;
      setDetailError(accountError(failure));
      return false;
    } finally { if (request === detailRequest.current) setDetailLoading(false); }
  }

  useEffect(() => {
    if (!selectedId) return;
    const request = ++detailRequest.current;
    void lifecycleClient.current.read(selectedId).then((value) => {
      if (request !== detailRequest.current) return;
      const summary = buildAccountTenantScene(value);
      setSelectedAccess(value);
      setSelectedSummary(summary);
      updateSelectedRow(summary);
    }).catch((failure) => {
      if (request !== detailRequest.current) return;
      setDetailError(accountError(failure));
    }).finally(() => {
      if (request === detailRequest.current) setDetailLoading(false);
    });
    return () => { detailRequest.current += 1; };
  }, [client.identity, selectedId]);

  function failList(failure: unknown) {
    const reason = accountError(failure);
    if (reason === "expired" || reason === "forbidden") setPages([{ accounts: [], nextAfter: null }]);
    setListError(reason);
  }

  async function loadPage(after: string | undefined, nextPage: number, step?: "previous" | "next" | "size") {
    const request = ++listRequest.current;
    setReading({ page: nextPage, step }); setListError(null);
    try {
      const page = await client.list(after);
      if (request !== listRequest.current) return;
      setPages([{ accounts: page.items.map(buildAccountTenantScene), nextAfter: page.nextAfter }]);
      setPageIndex(nextPage);
    } catch (failure) {
      if (request === listRequest.current) failList(failure);
    } finally {
      if (request === listRequest.current) setReading(undefined);
    }
  }

  async function updateAfterMutation(account: Account): Promise<boolean> {
    const summary = accountSummary(account, selectedSummary);
    setSelectedSummary(summary); setSelectedAccess(null);
    updateRow(summary);
    return readSelected(account.id);
  }

  async function refreshAfterCreate() {
    setCreating(false);
    await loadPage(cursorStack[pageIndex], pageIndex);
  }

  const pager = useCursorPagination({
    index: pageIndex,
    initial: position,
    first: () => { void loadPage(undefined, 0, "size"); },
    previous: () => { void loadPage(cursorStack[pageIndex - 1], pageIndex - 1, "previous"); },
    next: nextAfter ? () => {
      setCursorStack((current) => [...current.slice(0, pageIndex + 1), nextAfter]);
      void loadPage(nextAfter, pageIndex + 1, "next");
    } : undefined
  });
  const filter = useTenantSearch(searching => {
    setReturning(false);
    pager.reset();
    if (pageIndex > 0) {
      // A new query starts at the first authorized window, including after a remote page change.
      setPageIndex(0);
      setPages([{ accounts: [], nextAfter: null }]);
      void loadPage(undefined, 0);
      return;
    }
    if (readingPage !== null && readingPage > 0) {
      listRequest.current += 1;
      setReading(undefined);
    }
    if (!searching) {
      if (pages && pages.length > 1) setPages(pages.slice(0, 1));
      if (nextAfter) setListError(null);
    }
  }, position?.search);
  const tenants = accounts.filter(account => isCustomerTenant(account) && filter.matches(account));
  const pagination = pager.paginate(tenants);
  const refreshing = !initialAccounts || readingPage !== null;
  const scanAfter = filter.active && nextAfter && currentPages.length < searchWindowLimit &&
    !refreshing && !listError && !creating && !selectedId && tenants.length <= (pagination.offset + 1) * pager.pageSize
    ? nextAfter : null;
  const listLoading = refreshing || !!scanAfter;
  const empty = !tenants.length && !nextAfter && pageIndex === 0 && !listError && !listLoading;
  if (returning && (!listLoading || listError)) setReturning(false);
  const restored = returning && listLoading && !listError ? history.display : undefined;
  const rows = restored?.rows ?? pagination.rows;
  const pending = listLoading && !restored && !rows.length;

  // The visible slice is enough while IAM checks the current cursor. Never
  // keep lifecycle permissions, selected accounts or recovery form fields.
  useLayoutEffect(() => {
    if (listError || detailError) history.forget();
    else if (!listLoading && !selectedId && !creating) history.remember({
      search: filter.value, pageSize: pager.pageSize, offsets: pager.offsets, cursors: cursorStack, index: pageIndex
    }, {
      rows: pagination.rows.map(({ id, name, rootLoginName, loginAlias, enabled }) => ({ id, name, rootLoginName, loginAlias, enabled })),
      page: pagination.page, empty
    });
  }, [creating, cursorStack, detailError, empty, filter.value, history, listError, listLoading, pageIndex, pager.offsets,
    pager.pageSize, pagination.page, pagination.rows, selectedId]);

  // Cursors are independent of the search text. Reuse a pending read as the user types.
  const appendPage = useEffectEvent((page: TenantWindow) => setPages([...currentPages, page]));
  useEffect(() => {
    if (!scanAfter) return;
    let active = true;
    void lifecycleClient.current.list(scanAfter).then(page => {
      if (active) appendPage({ accounts: page.items.map(buildAccountTenantScene), nextAfter: page.nextAfter });
    }).catch(failure => { if (active) failList(failure); });
    return () => { active = false; };
  }, [scanAfter]);

  if (creating) return <CreateLiveAccount client={client} onBack={() => setCreating(false)} onCreated={refreshAfterCreate} />;
  if (selectedId) return <LiveAccountDetail affiliation={affiliation} access={selectedAccess} client={client} error={detailError} loading={detailLoading}
    onBack={() => { if (accountId && backToList) { backToList(); return; } detailRequest.current += 1; returnToAccount.current = selectedId; setSelectedId(null); setSelectedAccess(null); setDetailError(null); }}
    onRefresh={async () => { await readSelected(selectedId); }} onUpdated={updateAfterMutation}
    summary={selectedSummary ?? accounts.find(account => account.id === selectedId) ?? null} />;

  const system = accounts.filter((account) => !isCustomerTenant(account));
  const retryList = listError && <Button onClick={() => void loadPage(cursorStack[pageIndex], pageIndex)}
    size="small" variant="secondary">{t("retryTenantRead")}</Button>;
  const create = !initialAccounts && prepareCreate
    ? <ContentPage.Commands label={collection("pageActions")} preparingPrimary={{ label: t("openTenant"), icon: <Plus aria-hidden="true" /> }} />
    : client.canCreate ? <ContentPage.Commands label={collection("pageActions")} focusRef={createActionFocus} primaryBusy={refreshing}
      primary={{ id: "create", label: t("openTenant"), icon: <Plus aria-hidden="true" />,
      disabled: Boolean(client.pending) || !client.ready, onSelect: () => setCreating(true) }} /> : undefined;
  return <>
    <ContentPage.Heading title={t("tenantAccounts")} scrollKey="live-tenant-directory" actions={create}
      refresh={{ label: collection("refresh"), loading: listLoading || Boolean(client.pending),
        refreshing: !!initialAccounts && readingPage === pageIndex && !listError,
        onClick: () => void loadPage(cursorStack[pageIndex], pageIndex) }} />
    <ContentPage.Directory search={filter.search}>
      {listError && tenants.length > 0 && <Alert status="danger"><div className={styles.confirmation}><span>{t(`errors.${listError}`)}</span>{retryList}</div></Alert>}
      {listLoading && <LoadingNotice label={t("loadingTenants")} />}
      <Table compact={["main", "detail", "detail", "status"]} aria-label={t("tenantTable")} aria-busy={listLoading || undefined} className={styles.tenantTable} mobileLayout="grid"
        empty={!rows.length && !pending && (listError ? <EmptyState title={t(`errors.${listError}`)} action={retryList} /> :
          filter.active ? filter.empty(pagination.controls.next) :
          (restored?.empty ?? empty) ? <EmptyState icon={<Layers3 />} title={t("emptyTenants")} description={!client.canCreate && t("emptyTenantsReadOnly")} /> :
            t("noTenants"))}>
        <Table.Head labels={[t("tenant"), t("primaryLogin"), t("alias"), t("status")]} />
        <tbody inert={!!restored || undefined}>{pending ? <Table.LoadingRows rows={5} columns={["identity", "text", "text", "status"]}
          labels={[t("tenant"), t("primaryLogin"), t("alias"), t("status")]} /> : rows.map(({ id, name, rootLoginName, loginAlias, enabled }) =>
          <TenantRow key={id} id={id} name={name} rootLoginName={rootLoginName} loginAlias={loginAlias} enabled={enabled}
            onOpen={openAccount} register={register} />)}</tbody>
      </Table>
      <Table.Footer note={t("tenantScopeHint")}><TablePagination {...pagination.controls}
        loading={pending} disabled={listLoading} pendingStep={reading?.step}
        labels={{ summary: w("cursorPage", { page: restored?.page ?? pagination.page }), pageSize: w("pageSize"), previous: w("previous"), next: w("next") }} /></Table.Footer>
    </ContentPage.Directory>
    <div className={styles.tenantHelp}>
      <HelpDisclosure label={t("tenantDirectoryHelp")}>{t("tenantLiveBoundary")}</HelpDisclosure>
      {system.length > 0 && <HelpDisclosure label={t("systemAccounts")}>
        {system.map((account) => <div key={account.id}><Table.PrimaryAction ref={node => register(account.id, node)}
          onClick={() => openAccount(account.id)}>{account.name}</Table.PrimaryAction> · {account.id}</div>)}
      </HelpDisclosure>}
    </div>
  </>;
}

export function LiveAccountTenants({ client, scene, onCloseCreate, ...route }: TenantRoute & { client: AccountLifecycleClient; scene?: AccountAccessScene; prepareCreate?: boolean; onCloseCreate?(): void }) {
  const [binding, setBinding] = useState(() => ({ identity: client.identity, generation: 0 }));
  let current = binding;
  if (binding.identity !== client.identity) {
    current = { identity: client.identity, generation: binding.generation + 1 };
    setBinding(current);
  }
  if (onCloseCreate && client.canCreate)
    return <CreateLiveAccount key={current.generation} client={client} onBack={onCloseCreate} onCreated={onCloseCreate} />;
  if (!route.accountId && scene?.directoryFailures?.accounts) return <AccountDirectoryReadFailure kind="accounts" />;
  return <LiveAccountDirectoryGeneration {...route} client={client} initialAccounts={scene?.accounts} initialNextAfter={scene?.nextAccountPage ?? null} key={current.generation} />;
}
