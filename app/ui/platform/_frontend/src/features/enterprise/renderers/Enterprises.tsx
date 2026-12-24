"use client";

import { useCallback, useId, useState } from "react";
import { useFormatter, useTranslations } from "next-intl";
import { ArrowLeft, Building2, Plus, RefreshCw } from "lucide-react";
import { Badge, Button, Card, Dialog, EmptyState, FormField, Input, SearchInput, Table, TablePagination, Typography } from "@ui/xiak";
import { useConsoleRead } from "@/features/control-plane/application/useConsoleAccess";
import { ConsoleLink as Link } from "@/features/control-plane/routes/ConsoleNavigation";
import { useEnterpriseCommand } from "../application/useEnterpriseCommand";
import { validLimit, type Enterprise, type EnterpriseDetail } from "../domain/enterprise";
import { accountEnterprise, changeLimit, getEnterprise, listEnterprises } from "../repositories/httpEnterprise";
import { CommandFeedback, ReadState } from "./EnterpriseFeedback";
import { CompanyName, Identifier, NoEnterprises, OpenCompany, TenantUsage } from "./EnterpriseIdentity";
import { ProvisionEnterprise } from "./ProvisionEnterprise";
import styles from "./Enterprise.module.css";

export const companiesHref = "/console/?view=enterprises";
export const companyHref = (id: string) => companiesHref + "&id=" + encodeURIComponent(id);

export function EnterpriseTable({ rows }: { rows: Enterprise[] }) {
  const t = useTranslations("Enterprise");
  const format = useFormatter();
  return <Table aria-label={t("list")} className={styles.table} mobileLayout="grid">
    <thead><tr><th scope="col">{t("company")}</th><th scope="col">{t("used")}</th>
      <th scope="col">{t("home")}</th><th scope="col">{t("since")}</th></tr></thead>
    <tbody>{rows.map(item => <tr key={item.id}>
      <td data-label={t("company")}><div className={styles.label}>
        <div className={styles.tile}><Building2 aria-hidden="true" /></div>
        <div><Link className={styles.link} href={companyHref(item.id)}>{item.displayName}</Link><small>{item.id}</small></div>
      </div></td>
      <td data-label={t("used")}><TenantUsage value={item} /></td>
      <td data-label={t("home")}>{item.homeAccountId}</td>
      <td data-label={t("since")}>{format.dateTime(new Date(item.createdAt), { dateStyle: "medium" })}</td>
    </tr>)}</tbody>
  </Table>;
}

function EnterpriseDirectory({ canCreate }: { canCreate: boolean }) {
  const t = useTranslations("Enterprise");
  const query = useConsoleRead(listEnterprises, true);
  const [search, setSearch] = useState("");
  const term = search.trim().toLowerCase();
  const rows = query.value?.filter(item => [item.id, item.displayName, item.homeAccountId].some(v => v.toLowerCase().includes(term)));
  const [page, setPage] = useState(1);
  const [size, setSize] = useState(20);
  const pages = Math.ceil((rows?.length ?? 0) / size);
  const current = Math.min(page, Math.max(1, pages));
  function filter(value: string) { setSearch(value); setPage(1); }
  if (!rows) return <ReadState query={query} />;
  const populated = !!query.value?.length;
  return <Card className={styles.surface}>
    <Card.Header className={styles.toolbar}>
      <div className={styles.label}><Typography.Title as="h2" level={3}>{t("list")}</Typography.Title>
        {populated && <span className={styles.total}>{query.value!.length}</span>}</div>
      <div className={styles.commands}>
        {populated && <SearchInput aria-label={t("search")} placeholder={t("search")} value={search}
          onChange={event => filter(event.target.value)} clearAction={search ? { label: t("clear"), onClear: () => filter("") } : undefined} />}
        <Button variant="ghost" iconOnly aria-label={t("reload")} title={t("reload")} onClick={query.retry}><RefreshCw /></Button>
        {populated && canCreate && <OpenCompany />}
      </div>
    </Card.Header>
    {!populated ? <NoEnterprises canCreate={canCreate} /> : rows.length ?
      <EnterpriseTable rows={rows.slice((current - 1) * size, current * size)} /> :
      <EmptyState title={t("noMatch")} action={<Button variant="secondary" onClick={() => filter("")}>{t("clear")}</Button>} />}
    {populated && <Table.Footer>
      <TablePagination page={current} pages={pages} pageSize={size} onPageChange={setPage} onPageSizeChange={value => { setSize(value); setPage(1); }}
        labels={{ summary: t("total", { count: rows.length }), pageSize: t("pageSize"), previous: t("prevPage"), next: t("nextPage") }} />
    </Table.Footer>}
  </Card>;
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
  return <Table aria-label={t("tenants")} mobileLayout="grid" className={styles.table}>
    <thead><tr><th>{t("tenantName")}</th><th>{t("tenantId")}</th>{platform && <th>{iam("primaryLogin")}</th>}<th>{iam("status")}</th></tr></thead>
    <tbody>{value.accounts.map(account => <tr key={account.id}>
      <td data-label={t("tenantName")}>{platform ?
        <Link className={styles.link} href={"/console/access/tenants/?id=" + encodeURIComponent(account.id)}>{account.displayName}</Link> : account.displayName}
        {account.id === value.enterprise.homeAccountId && <> <Badge>{t("home")}</Badge></>}</td>
      <td data-label={t("tenantId")}>{account.id}</td>
      {platform && <td data-label={iam("primaryLogin")}>{account.rootIdentity.loginName}</td>}
      <td data-label={iam("status")}><Badge status={account.status === "ACTIVE" ? "success" : "neutral"}>
        {iam(account.status === "ACTIVE" ? "tenantActive" : "tenantDisabled")}</Badge></td>
    </tr>)}</tbody>
  </Table>;
}

function Company({ id, canCreate, adding }: { id: string; canCreate: boolean; adding: boolean }) {
  const t = useTranslations("Enterprise");
  const format = useFormatter();
  const read = useCallback((credential: string) => getEnterprise(credential, id), [id]);
  const query = useConsoleRead(read, true);
  const [editing, setEditing] = useState(false);
  if (!query.value) return <ReadState query={query} />;
  const { enterprise } = query.value;
  const full = enterprise.accountCount >= enterprise.accountLimit;
  if (adding && canCreate && !full) return <ProvisionEnterprise enterprise={enterprise} />;
  return <Card className={styles.surface}>
    <div className={styles.profile}>
      <div className={styles.bar}>
        <div className={styles.label}>
          <Button asChild variant="ghost" iconOnly><Link href={companiesHref} aria-label={t("list")} title={t("list")}><ArrowLeft /></Link></Button>
          <CompanyName name={enterprise.displayName} id={enterprise.id} />
        </div>
        {canCreate && <Button variant="secondary" onClick={() => setEditing(true)}>{t("limitTitle")}</Button>}
      </div>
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
    {editing && <LimitDialog enterprise={enterprise} close={() => setEditing(false)} refresh={() => { setEditing(false); query.retry(); }} />}
  </Card>;
}

export function Enterprises({ id, action, canCreate }: { id: string | null; action: string | null; canCreate: boolean }) {
  if (id) return <Company key={id} id={id} adding={action === "add"} canCreate={canCreate} />;
  return action === "create" && canCreate ? <ProvisionEnterprise /> : <EnterpriseDirectory canCreate={canCreate} />;
}

export function TenantAffiliation({ id }: { id: string }) {
  const t = useTranslations("Enterprise");
  const read = useCallback((credential: string) => accountEnterprise(credential, id), [id]);
  const query = useConsoleRead(read, true);
  return <div className={styles.label}>{t("belongs")}
    {query.loading ? t("loading") : query.error ? <Button size="small" variant="secondary" onClick={query.retry}>{t("reload")}</Button> :
      query.value ? <Link className={styles.link} href={companyHref(query.value.id)}>{query.value.displayName} · {query.value.id}</Link> : t("unbound")}
  </div>;
}
