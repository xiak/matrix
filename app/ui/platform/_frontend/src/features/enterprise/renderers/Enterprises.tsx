"use client";

import { memo, useCallback, useLayoutEffect, useMemo, useId, useState, type ReactNode } from "react";
import { useFormatter, useTranslations } from "next-intl";
import { Plus } from "lucide-react";
import { Badge, Button, Card, ContentPage, Dialog, EmptyState, FormField, Input, SearchInput, Table, TablePagination, defaultTablePageSize, useTableHistory, Typography, LoadingNotice, Skeleton } from "@ui/xiak";
import { useConsoleRead } from "@/features/control-plane/application/useConsoleAccess";
import { ConsoleLink as Link, useConsoleNavigation } from "@/features/control-plane/routes/ConsoleNavigation";
import { useEnterpriseCommand } from "../application/useEnterpriseCommand";
import { validLimit, type Enterprise, type EnterpriseDetail } from "../domain/enterprise";
import { accountEnterprise, changeLimit, getEnterprise, listEnterprises } from "../repositories/httpEnterprise";
import { CommandFeedback, ReadState } from "./EnterpriseFeedback";
import { CompanyName, Identifier, NoEnterprises, OpenCompany, TenantUsage } from "./EnterpriseIdentity";
import { ProvisionEnterprise } from "./ProvisionEnterprise";
import styles from "./Enterprise.module.css";

export const companiesHref = "/console/?view=enterprises";
export const companyHref = (id: string) => companiesHref + "&id=" + encodeURIComponent(id);

const enterpriseList = Symbol("enterprise-list");
type EnterpriseListPosition = { search: string; page: number; size: number };
type Summary = Pick<Enterprise, "id" | "displayName" | "homeAccountId" | "accountCount" | "accountLimit" | "createdAt">;
type DirectoryProps = { canCreate: boolean };

// Scalar fields let React skip unchanged rows even when a refresh returns
// a newly decoded array. The usage count can change without a name edit.
const EnterpriseRow = memo(function EnterpriseRow(item: Summary) {
  const t = useTranslations("Enterprise");
  const format = useFormatter();
  const created = new Date(item.createdAt);
  return <Table.Row>
      <td data-label={t("company")}>
        <Link className={styles.link} href={companyHref(item.id)} title={item.displayName}>{item.displayName}</Link>
        <div className={styles.secondary}><Table.Identifier value={item.id} /></div>
      </td>
      <td data-label={t("used")}><TenantUsage value={item} /></td>
      <td data-label={t("home")}><Table.Identifier value={item.homeAccountId} /></td>
      <td data-label={t("since")}><time dateTime={item.createdAt}>
        {format.dateTime(created, { dateStyle: "medium" })}
      </time></td>
    </Table.Row>;
});

export const EnterpriseTable = memo(function EnterpriseTable({ rows, empty }: { rows?: Summary[]; empty?: ReactNode }) {
  const t = useTranslations("Enterprise");
  const labels = [t("company"), t("used"), t("home"), t("since")];
  return <Table compact={["main", "value", "detail", "detail"]} empty={rows?.length === 0 && empty} aria-label={t("list")} aria-busy={!rows || undefined} className={styles.table} data-directory mobileLayout="grid">
    <Table.Head labels={labels} />
    <tbody>{!rows ? <Table.LoadingRows labels={labels} columns={["identity", "number", "text", "date"]} rows={7} /> : rows.map(item => <EnterpriseRow key={item.id} {...item} />)}</tbody>
  </Table>;
});

// The overview and the directory use the same complete read. The overview
// always shows the first six, without changing the directory's own position.
export function useEnterpriseList(view: "directory" | "overview" | null) {
  const query = useConsoleRead(listEnterprises, !!view, "retain");
  const history = useTableHistory<EnterpriseListPosition, Summary[]>(enterpriseList, !!view);
  const { position } = history;
  const summaries = useMemo(() => query.value?.map(({ id, displayName, homeAccountId, accountCount, accountLimit, createdAt }) =>
    ({ id, displayName, homeAccountId, accountCount, accountLimit, createdAt })), [query.value]);
  const source = summaries ?? (query.initial ? history.display : undefined);
  useLayoutEffect(() => {
    if (query.error) history.forget();
    else if (summaries && view === "overview") {
      history.remember(position ?? { search: "", page: 1, size: defaultTablePageSize }, summaries);
    }
  }, [history, position, query.error, summaries, view]);
  return { ...query, value: source, position, remember: history.remember };
}

function EnterpriseDirectory({ canCreate }: DirectoryProps) {
  const t = useTranslations("Enterprise");
  const scope = useTranslations("ConsoleScope");
  const query = useEnterpriseList("directory");
  const { value: source, position, remember } = query;
  const [search, setSearch] = useState(position?.search ?? "");
  const term = search.trim().toLowerCase();
  const rows = useMemo(() => source?.filter(item =>
    [item.id, item.displayName, item.homeAccountId].some(v => v.toLowerCase().includes(term))), [source, term]);
  const [page, setPage] = useState(position?.page ?? 1);
  const [size, setSize] = useState(position?.size ?? defaultTablePageSize);
  const pages = Math.ceil((rows?.length ?? 0) / size);
  const current = Math.min(page, Math.max(1, pages));
  function filter(value: string) { setSearch(value); setPage(1); }
  const visible = useMemo(() => rows?.slice((current - 1) * size, current * size), [rows, current, size]);
  useLayoutEffect(() => {
    if (source && !query.initial) remember({ search, page: current, size }, source);
  }, [remember, query.initial, source, search, current, size]);
  const empty = source?.length === 0;
  const pending = query.loading && !rows;
  return <>
    <ContentPage.Heading title={scope("companies")} scrollKey="enterprise-list"
      refresh={{ label: t("reload"), loading: query.loading, refreshing: query.loading && !query.initial && !!source, onClick: query.retry }}
      actions={canCreate && <OpenCompany />} />
    {query.loading && <LoadingNotice label={t("loading")} />}
    <ContentPage.Directory search={
        <SearchInput aria-label={t("search")} placeholder={t("search")} value={search}
          onChange={event => filter(event.target.value)} clearAction={search ? { label: t("clear"), onClear: () => filter("") } : undefined} />
      }>
      <EnterpriseTable rows={pending ? undefined : visible ?? []}
        empty={query.error ? <EmptyState title={t(query.error)} /> : empty ? <NoEnterprises canCreate={canCreate} /> :
          <EmptyState title={t("noMatch")} action={<Button variant="secondary" onClick={() => filter("")}>{t("clear")}</Button>} />} />
      {!query.error && <Table.Footer>
        <TablePagination loading={pending} page={current} pages={Math.max(1, pages)} pageSize={size} onPageChange={setPage} onPageSizeChange={value => { setSize(value); setPage(1); }}
          labels={{ summary: rows ? t("total", { count: rows.length }) : "", pageSize: t("pageSize"), previous: t("prevPage"), next: t("nextPage") }} />
      </Table.Footer>}
    </ContentPage.Directory>
  </>;
}

function LimitDialog({ enterprise, close, refresh }: { enterprise: Enterprise; close(): void; refresh(): void }) {
  const t = useTranslations("Enterprise");
  const iam = useTranslations("AccountAccess");
  const [draft, setDraft] = useState(String(enterprise.accountLimit));
  const value = Number(draft);
  const invalid = !/^\d+$/.test(draft) || !validLimit(value, enterprise.accountCount);
  const command = useEnterpriseCommand();
  const id = useId();
  return <Dialog open title={t("limitTitle")} closeLabel={iam("cancel")} onClose={close} busy={command.busy}
    footer={<>
      <Button variant="secondary" onClick={close} disabled={command.busy}>{iam("cancel")}</Button>
      <Button form={id} type="submit" loading={command.busy} disabled={invalid || enterprise.accountLimit === value || command.blocked}>{t("save")}</Button>
    </>}>
    <form id={id} className={styles.stack} onSubmit={async event => {
      event.preventDefault();
      if (invalid || enterprise.accountLimit === value) return;
      if (await command.submit((credential, requestId) => changeLimit(credential, enterprise, value, requestId))) refresh();
    }}>
      <p className={styles.note}>{enterprise.displayName} · {t("used")} {enterprise.accountCount} / {enterprise.accountLimit}</p>
      <FormField id={id + "-limit"} label={t("accountLimit")} hint={t("limitRule", { used: enterprise.accountCount })} replaceHintOnError
        error={invalid && t("limitRule", { used: enterprise.accountCount })}>
        <Input id={id + "-limit"} required value={draft} aria-invalid={invalid} maxLength={5} inputMode="numeric"
          disabled={command.busy || command.blocked} onChange={event => setDraft(event.target.value)} />
      </FormField>
      <CommandFeedback command={command} refresh={refresh} />
    </form>
  </Dialog>;
}

export function EnterpriseAccounts({ value, platform }: { value: EnterpriseDetail; platform: boolean }) {
  const t = useTranslations("Enterprise");
  const iam = useTranslations("AccountAccess");
  return <Table compact={platform ? ["main", "summary", "detail", "status"] : ["main", "summary", "status"]} aria-label={t("tenants")} mobileLayout="grid" className={styles.table}>
    <thead><Table.Row header><th>{t("tenantName")}</th><th>{t("tenantId")}</th>{platform && <th>{iam("primaryLogin")}</th>}<th>{iam("status")}</th></Table.Row></thead>
    <tbody>{value.accounts.map(account => <Table.Row key={account.id}>
      <td data-label={t("tenantName")}>{platform ?
        <Link className={styles.link} href={"/console/access/tenants/?id=" + encodeURIComponent(account.id)}>{account.displayName}</Link> : account.displayName}
        {account.id === value.enterprise.homeAccountId && <> <Badge>{t("home")}</Badge></>}</td>
      <td data-label={t("tenantId")}><Table.Identifier value={account.id} /></td>
      {platform && <td data-label={iam("primaryLogin")}>{account.rootIdentity.loginName}</td>}
      <td data-label={iam("status")}><Badge status={account.status === "ACTIVE" ? "success" : "neutral"}>
        {iam(account.status === "ACTIVE" ? "tenantActive" : "tenantDisabled")}</Badge></td>
    </Table.Row>)}</tbody>
  </Table>;
}

function Company({ id, canCreate, adding }: { id: string; canCreate: boolean; adding: boolean }) {
  const t = useTranslations("Enterprise");
  const navigation = useConsoleNavigation();
  const back = { label: t("returnList"), parentLabel: t("list"), onClick: () => navigation.navigate(companiesHref) };
  const format = useFormatter();
  const read = useCallback((credential: string) => getEnterprise(credential, id), [id]);
  const query = useConsoleRead(read, true);
  const [editing, setEditing] = useState(false);
  if (!query.value) return <>
    <ContentPage.Heading title={t(query.loading && adding && canCreate ? "addTenant" : "details")}
      back={query.loading && adding && canCreate ? { label: t("viewCompany"), parentLabel: t("details"), onClick: () => navigation.navigate(companyHref(id)) } : back} />
    <ReadState query={query} />
  </>;
  const { enterprise } = query.value;
  const full = enterprise.accountCount >= enterprise.accountLimit;
  if (adding && canCreate && !full) return <ProvisionEnterprise enterprise={enterprise} />;
  return <>
    <ContentPage.Heading title={t("details")} back={back} scrollKey="enterprise-details"
      actions={canCreate && <Button variant="secondary" onClick={() => setEditing(true)}>{t("limitTitle")}</Button>} />
    <Card variant="plain" className={styles.surface}>
      <div className={styles.profile}>
        <CompanyName name={enterprise.displayName} id={enterprise.id} />
        <dl className={styles.metadata}>
          <div><dt>{t("used")}</dt><dd><TenantUsage value={enterprise} /></dd></div>
          <div><dt>{t("since")}</dt><dd>{format.dateTime(new Date(enterprise.createdAt), { dateStyle: "medium" })}</dd></div>
          <div><dt>{t("adminId")}</dt><dd><Identifier label={t("adminId")} value={enterprise.administratorId} /></dd></div>
        </dl>
      </div>
      <Card.Header className={styles.toolbar}>
        <div className={styles.label}><Typography.Title as="h2" level={3}>{t("tenants")}</Typography.Title>
          <span className={styles.total}>{enterprise.accountCount}</span></div>
        {canCreate && (full ? <Button disabled>{t("full")}</Button> :
          <Button asChild><Link href={companyHref(id) + "&action=add"}><Plus aria-hidden="true" />{t("addTenant")}</Link></Button>)}
      </Card.Header>
      <EnterpriseAccounts value={query.value} platform />
    </Card>
    {editing && <LimitDialog enterprise={enterprise} close={() => setEditing(false)} refresh={() => { setEditing(false); query.retry(); }} />}
  </>;
}

export function Enterprises({ id, action, ...directory }: DirectoryProps & { id: string | null; action: string | null }) {
  const { canCreate } = directory;
  if (id) return <Company key={id} id={id} adding={action === "add"} canCreate={canCreate} />;
  return action === "create" && canCreate ? <ProvisionEnterprise /> : <EnterpriseDirectory {...directory} />;
}

export function TenantAffiliation({ id }: { id: string }) {
  const t = useTranslations("Enterprise");
  const read = useCallback((credential: string) => accountEnterprise(credential, id), [id]);
  const query = useConsoleRead(read, true);
  return <div>
    <dt>{t("belongs")}</dt>
    <dd>{query.loading ? <span role="status" aria-label={t("loading")}><Skeleton /></span> : query.error ? <Button size="small" variant="secondary" onClick={query.retry}>{t("reload")}</Button> :
      query.value ? <Link className={styles.link} href={companyHref(query.value.id)}>{query.value.displayName} · {query.value.id}</Link> : t("unbound")}</dd>
  </div>;
}
