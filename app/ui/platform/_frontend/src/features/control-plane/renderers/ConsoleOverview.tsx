"use client";

import { memo, useCallback, useEffect, useEffectEvent, useId, useLayoutEffect, useState, type ReactNode } from "react";
import { useFormatter, useTranslations } from "next-intl";
import { Activity, ArrowRight, Boxes, Building2, CheckCircle2, ChevronDown, Database, History, KeyRound, RefreshCw, ShieldCheck, Users, type LucideIcon } from "lucide-react";
import { Alert, Badge, Button, Card, ContentLayout, ContentPage, EmptyState, Statistic, Table, Typography, SearchInput, TablePagination, defaultTablePageSize, useTableHistory } from "@ui/xiak";
import { buildAccountTenantScene, findActionCapability, isCustomerTenant } from "@/features/auth/scenes/accountAccessScene";
import { NoEnterprises } from "@/features/enterprise/renderers/EnterpriseIdentity";
import { EnterpriseTable, useEnterpriseList } from "@/features/enterprise/renderers/Enterprises";
import type { AccountIdentity } from "@/features/auth/domain/accounts";
import type { AuditRecordPage } from "@/features/audit/domain/audit";
import { httpAccountRepository } from "@/features/auth/repositories/httpIamRepository";
import { useConsoleRead } from "../application/useConsoleAccess";
import { ConsoleLink as Link, useConsoleNavigation } from "../routes/ConsoleNavigation";
import type { InstallationPhase } from "../domain/resources";
import type { FrameLink } from "./ConsoleFrame";
import styles from "./ConsoleOverview.module.css";

export type ConsoleProduct = FrameLink & { version: string; status?: "DEGRADED" | "UNAVAILABLE" | "CHANGING" | "CLOSED"; offeringId?: string };
type Health = { checkedAt: string; releaseId: string; ready: boolean };
type OverviewProps = {
  platform: boolean;
  accountName: string;
  identity?: AccountIdentity;
  products: ConsoleProduct[];
  detail?: ConsoleProduct;
  inventoryMessage: string;
  pending: boolean;
  refreshing?: boolean;
  inventoryError: boolean;
  retry(): void;
  health: { value?: Health; loading: boolean; error?: string; retry(): void };
  inventoryDenied: boolean;
  audit: { value?: AuditRecordPage; error?: string; loading: boolean; retry(): void };
  actions: FrameLink[];
  listHref: string;
  auditHref?: string;
  page: "home" | "products" | "status" | "grants";
  instances?: { id: string; name: string; product: string; href: string; state: InstallationPhase }[];
  instancesHref?: string;
};

async function accounts(credential: string) {
  const { items, nextAfter } = await httpAccountRepository.listAccounts(credential);
  return { items: items.map(buildAccountTenantScene).filter(isCustomerTenant), nextAfter };
}
const Metric = memo(function Metric({ label, value, hint, icon: Icon, href, linkTitle, retry, loading, loadingHint }: {
  label: string; value: ReactNode; hint?: string; loading?: boolean; loadingHint?: boolean; icon: LucideIcon; href?: string; linkTitle?: string; retry?(): void;
}) {
  const t = useTranslations("ConsoleScope");
  return <Statistic loading={loading} loadingHint={loadingHint} icon={<Icon />} label={label} value={value} hint={hint} status={retry ? "warning" : "info"}
    hintAction={retry && <Button size="small" variant="ghost" aria-label={t("retryMetric", { label })} onClick={retry}>
      <RefreshCw aria-hidden="true" />{t("readRetry")}
    </Button>}
    link={href ? <Link href={href} title={linkTitle} /> : undefined} />;
});

function Panel({ label, sub, href, children, icon: Icon }: { label: string; sub?: string; href?: string; children: ReactNode; icon?: LucideIcon }) {
  const t = useTranslations("ConsoleScope");
  return <Card variant="plain">
    <Card.Header>
      <div className={styles.heading}>{Icon && <Icon aria-hidden="true" />}<div>
        <Typography.Title as="h2" level={3}>{label}</Typography.Title>
        {sub && <Typography.Text tone="muted">{sub}</Typography.Text>}
      </div></div>
      {href && <Link className={styles.link} href={href}>{t("all")}<ArrowRight aria-hidden="true" /></Link>}
    </Card.Header>
    {children}
  </Card>;
}

function Note({ children }: { children: ReactNode }) {
  return <div className={styles.note}>{children}</div>;
}

function ProductStatus({ status }: Pick<ConsoleProduct, "status">) {
  const t = useTranslations("ConsoleScope");
  return <Badge status={status ? "warning" : "success"}>{t(status ?? "visible")}</Badge>;
}

function ControlPlaneStatus({ health, status, timestamp }: { health?: Health; status: string; timestamp?: string }) {
  const t = useTranslations("ConsoleScope");
  const [expanded, setExpanded] = useState(false);
  const facts = useId();
  return <section className={styles.observation} aria-label={health ? t("control") : undefined}>
    <div className={styles.statusHeading}>
      <Typography.Title as="h2" level={3}>{t("control")}</Typography.Title>
      <Badge status={health ? health.ready ? "success" : "warning" : "neutral"}>{status}</Badge>
      {health && <Button size="small" variant="ghost" className={styles.statusToggle} aria-controls={facts}
        aria-expanded={expanded} onClick={() => setExpanded(value => !value)}>
        {t("statusDetails")}<ChevronDown aria-hidden="true" />
      </Button>}
    </div>
    {health && <Card.Facts id={facts} className={styles.statusFacts}>
      <div><dt>{t("release")}</dt><dd>{health.releaseId}</dd></div>
      <div><dt>{t("observed")}</dt><dd><time dateTime={health.checkedAt}>{timestamp}</time></dd></div>
    </Card.Facts>}
  </section>;
}

const productDirectory = Symbol("installed-products");
const statusDirectory = Symbol("platform-status");

function ProductList({ platform, products, pending, inventoryError, inventoryDenied, inventoryMessage, retry, page, tools, onReturn }:
  Pick<OverviewProps, "platform" | "products" | "pending" | "inventoryError" | "inventoryDenied" | "inventoryMessage" | "retry" | "page"> & { tools?: ReactNode; onReturn(): void }) {
  const t = useTranslations("ConsoleScope");
  const collection = useTranslations("Collection");
  const p = useTranslations("Platform");
  // The shell already owns the installed inventory. Keep only the two
  // independent viewing positions, never a second product/permission list.
  const history = useTableHistory<{ search: string; page: number; size: number }>(
    page === "status" ? statusDirectory : productDirectory, page !== "home");
  const [search, setSearch] = useState(history.position?.search ?? "");
  const [index, setIndex] = useState(history.position?.page ?? 1);
  const [size, setSize] = useState(history.position?.size ?? defaultTablePageSize);
  function filter(value: string) { setSearch(value); setIndex(1); }
  const term = search.trim().toLowerCase();
  const rows = term ? products.filter(item => [item.label, item.id].some(value => value.toLowerCase().includes(term))) : products;
  const pages = Math.max(1, Math.ceil(rows.length / size));
  const current = Math.min(index, pages);
  const home = page === "home";
  const visible = home ? rows : rows.slice((current - 1) * size, current * size);
  const loading = pending && !products.length;
  const unknown = !products.length && (inventoryError || inventoryDenied);
  const revalidate = useEffectEvent(() => { if (!pending && !unknown) onReturn(); });
  useEffect(() => {
    if (!history.position) return;
    let current = true;
    queueMicrotask(() => { if (current) revalidate(); });
    return () => { current = false; };
  }, [history]);
  useLayoutEffect(() => {
    if (unknown) history.forget();
    else if (!pending) history.remember({ search, page: current, size });
  }, [history, unknown, pending, search, current, size]);
  const labels = [t("product"), t("version"), t("status")];
  const table = <Table compact={["main", "summary", "status"]} aria-label={t(platform ? "installed" : "available")} aria-busy={pending || undefined}
    className={styles.summaryTable} mobileLayout="grid"
    empty={!loading && !rows.length && (products.length ? <EmptyState title={collection("noMatchingItems")}
      action={<Button variant="secondary" onClick={() => filter("")}>{collection("clearSearch")}</Button>} /> :
      <EmptyState title={inventoryError ? t("inventoryPending") : inventoryMessage}
        description={platform && !unknown && page === "products" ? t("installedHelp") : undefined}
        action={home && inventoryError && <Button variant="secondary" size="small" onClick={retry}>{p("retry")}</Button>} />)}>
    <Table.Head labels={labels} />
    <tbody>{loading ? <Table.LoadingRows labels={labels} columns={["identity", "text", "status"]} rows={3} /> :
      visible.map(({ id, href, label, version, status }) => <Table.Row key={id}>
        <td data-label={t("product")}><Link href={href} className={styles.link}>{label}</Link><small>{id}</small></td>
        <td data-label={t("version")}><Table.Identifier value={version} /></td>
        <td data-label={t("status")}><ProductStatus status={status} /></td>
      </Table.Row>)}</tbody>
  </Table>;
  if (home) return table;
  return <ContentPage.Directory tools={tools} search={
    <SearchInput aria-label={t("searchProducts")} placeholder={t("searchProducts")} value={search}
      onChange={event => filter(event.target.value)} clearAction={search ? { label: collection("clearSearch"), onClear: () => filter("") } : undefined} />
  }>
    {table}
    <Table.Footer>
      <TablePagination loading={loading} disabled={unknown} page={current} pages={pages} pageSize={size}
        onPageChange={setIndex} onPageSizeChange={value => { setSize(value); setIndex(1); }}
        labels={{ summary: unknown ? "" : t("productTotal", { count: rows.length }), pageSize: collection("pageSize"),
          previous: collection("previous"), next: collection("next") }} />
    </Table.Footer>
  </ContentPage.Directory>;
}

export function ConsoleOverview({ platform, identity, products, inventoryMessage, pending, refreshing, inventoryError, retry,
  page, detail, actions, accountName, listHref, health: healthRead, inventoryDenied, audit, auditHref, instances, instancesHref }: OverviewProps) {
  const navigation = useConsoleNavigation();
  const health = healthRead.value;
  const t = useTranslations("ConsoleScope");
  const p = useTranslations("Platform");
  const format = useFormatter();
  const phases = useTranslations("ManagedService.installationPhases");
  const owner = identity?.identityKind === "ROOT_IDENTITY";
  const home = page === "home";
  const accountDirectory = useConsoleRead(accounts, home && platform);
  const companies = useEnterpriseList(home && platform ? "overview" : null);
  const readUsers = useCallback(async (credential: string) => {
    const result = await httpAccountRepository.listUsers(credential);
    if (result.items.some(({ user }) => user.accountId !== identity?.account.id || user.id === identity.account.rootIdentity.principalId))
      throw new Error("INVALID_IAM_TENANT");
    return result;
  }, [identity]);
  const members = useConsoleRead(readUsers, home && !platform && actions.some(item => item.id === "users"));
  const tenants = accountDirectory.value;
  const directory = platform ? tenants : members.value;
  const count = directory ? format.number(directory.items.length) + (directory.nextAfter ? "+" : "") : "–";
  const active = tenants?.items.filter((account) => account.enabled).length;
  const canCreate = platform && identity && findActionCapability(identity.capabilities, "iam.account.create", "ACCOUNT", "collection")?.available;
  const productCount = pending || inventoryError || inventoryDenied && !products.length ? "–" : format.number(platform ? products.length : products.filter(item => item.status !== "UNAVAILABLE").length);
  const action = (id: string) => actions.find((item) => item.id === id)?.href;
  const date = (time: string) => format.dateTime(new Date(time), { dateStyle: "medium", timeStyle: "short" });
  const productTitle = t(platform ? "installed" : "available");
  const statusText = health ? t(health.ready ? "healthy" : "degraded") : "–";
  const sources = identity?.policySources.filter(({ attachment }) => attachment.scope === "TENANT") ?? [];
  const productContext = platform ? t("productRelease", { version: health?.releaseId ?? "–" }) : accountName;
  const catalogTitle = t(platform ? "installed" : "catalog");
  const refreshLabel = t(page === "status" ? "refreshStatus" : "refreshInventory");
  const [manual, setManual] = useState(false);
  function reloadDirectory() {
    if (page === "status" && !healthRead.loading) healthRead.retry();
    if (!refreshing) retry();
  }
  const refresh = { label: refreshLabel, loading: pending || refreshing || page === "status" && healthRead.loading,
    refreshing: manual && (refreshing || page === "status" && healthRead.loading && !!health),
    onClick: () => { setManual(true); reloadDirectory(); } };
  const tools = page === "products" && productContext && <Typography.Text className={styles.productContext} tone="muted">{productContext}</Typography.Text>;
  const productTable = <ProductList key={page} page={page} platform={platform} products={products} pending={pending} retry={retry} onReturn={reloadDirectory}
    inventoryDenied={inventoryDenied} inventoryError={inventoryError} inventoryMessage={inventoryMessage} tools={tools} />;
  if (detail) return <>
    <ContentPage.Heading title={detail.label} scrollKey="product-detail"
      back={{ label: t("returnProducts", { name: catalogTitle }), onClick: () => navigation.navigate(listHref) }} />
    <Card.Facts layout="summary">
      <div><dt>{t("product")}</dt><dd>{detail.id}</dd></div>
      <div><dt>{t("version")}</dt><dd>{detail.version}</dd></div>
      <div><dt>{t("status")}</dt><dd><ProductStatus status={detail.status} /></dd></div>
      <div><dt>{t("scopeLabel")}</dt><dd>{platform ? t("platform") : accountName}</dd></div>
    </Card.Facts>
    {detail.status === "CHANGING" && <p role="status">{p("changing")} <Button variant="secondary" onClick={retry}>{p("retry")}</Button></p>}
  </>;
  if (page === "products" || page === "status") return <>
    <ContentPage.Heading title={page === "status" ? t("statusPage") : catalogTitle} scrollKey={page} refresh={refresh} />
    {page === "status" && <ControlPlaneStatus health={health} timestamp={health && date(health.checkedAt)}
      status={health ? statusText : healthRead.loading ? t("loading") : t(healthRead.error === "denied" ? "statusDenied" : "statusUnavailable")} />}
    {productTable}
  </>;
  if (page === "grants") return <ContentPage.Directory tools={<Typography.Text tone="muted">{accountName}</Typography.Text>}>
    <Table compact={["main", "value"]} aria-label={t("grants")} className={styles.summaryTable} mobileLayout="grid" empty={!sources.length && t("noPolicies")}>
      <Table.Head labels={[t("policy"), t("source")]} />
      <tbody>{sources.map(({ attachment, kind }) => <Table.Row key={attachment.id}>
        <td data-label={t("policy")}>{attachment.policyId}</td><td data-label={t("source")}>{t(kind === "GROUP" ? "group" : "direct")}</td>
      </Table.Row>)}</tbody>
    </Table>
    <p className={styles.help}>{t("grantsHint")}</p>
  </ContentPage.Directory>;
  const companyList = <Panel label={t("companies")} href={action("enterprises")}>
    <EnterpriseTable rows={companies.value?.slice(0, 6) ?? (companies.loading ? undefined : [])}
      empty={companies.error ? <Note>{t("readFailed")} <Button variant="secondary" size="small" onClick={companies.retry}>{p("retry")}</Button></Note> :
        <NoEnterprises small canCreate={!!canCreate} />} />
  </Panel>;
  const recentEvents = audit.value?.records.filter(({ event }) => event.action !== "audit.platform-records.read");
  const recent = <Panel label={t("recent")} icon={History} href={auditHref}>
    {recentEvents?.length ? <div className={styles.entries}>{recentEvents.slice(0, 4).map(({ event }) =>
      <Link key={event.eventId} href={auditHref!}><span>{event.action}<small>{date(event.occurredAt)}</small></span></Link>)}</div> :
      audit.error === "unavailable" ? <Note>{t("auditUnavailable")}
        <Button size="small" variant="secondary" onClick={audit.retry}>{p("retry")}</Button></Note> :
        audit.loading ? <Card.Loading label={t("loading")} rows={4} /> : <Note>{t(audit.value ? "noActivity" : "noAudit")}</Note>}
  </Panel>;
  const resources = instances?.length ? <Panel label={t(owner ? "recentInstances" : "resources")} sub={accountName} href={instancesHref}>
    <Table compact={["main", "summary", "status"]} aria-label={t("resources")} className={styles.summaryTable} mobileLayout="grid">
      <thead><Table.Row header><th>{t("instance")}</th><th>{t("product")}</th><th>{t("status")}</th></Table.Row></thead>
      <tbody>{instances.slice(0, 6).map(({ id, name, product, href, state }) =>
        <Table.Row key={id}><td data-label={t("instance")}><Link href={href} className={styles.link}>{name}</Link></td><td data-label={t("product")}>{product}</td><td data-label={t("status")}>{phases(state)}</td></Table.Row>)}</tbody>
    </Table>
  </Panel> : <Panel label={productTitle} sub={productContext}>{productTable}</Panel>;
  const quick = <Panel label={t(owner || action("organization") ? "team" : "self")} icon={ShieldCheck}>
    <div className={styles.entries}>{actions.map(({ id, icon: Icon, href, label }) =>
      <Link href={href} key={id}><Icon aria-hidden="true" />{label}<ArrowRight aria-hidden="true" /></Link>)}</div>
  </Panel>;
  return <div className={styles.stack}>
    <Statistic.Group label={t("summary")}>
      {platform && <Metric label={t("companies")} loading={companies.loading && !companies.value} value={companies.value ? format.number(companies.value.length) : "–"} icon={Building2} href={action("enterprises")} hint={t("companyHint")} />}
      <Metric label={productTitle} loading={pending && !products.length} value={productCount} icon={Boxes} href={listHref} retry={platform && inventoryError ? retry : undefined} hint={t(platform ? "installedHint" : "authorized")} />
      {platform ? <>
        <Metric label={t("tenants")} loading={accountDirectory.loading} loadingHint={accountDirectory.loading} value={count} icon={CheckCircle2} href={action("tenants")}
          retry={accountDirectory.error === "unavailable" ? accountDirectory.retry : undefined} hint={accountDirectory.loading ? t("loading") : active === undefined ? t("readFailed") : t("activeHint", { count: active })} />
        <Metric label={t("control")} loading={healthRead.loading && !health} loadingHint={healthRead.loading && !health} value={statusText} icon={Activity} href={action("status")} linkTitle={t("viewStatus")}
          retry={healthRead.error === "unavailable" ? healthRead.retry : undefined} hint={healthRead.error ? t(healthRead.error === "denied" ? "statusDenied" : "statusUnavailable") : health ? date(health.checkedAt) : t("loading")} />
      </> : <>
        {instances && <Metric label={t("instances")} value={format.number(instances.length)} href={instancesHref} icon={Database} hint={t("authorized")} />}
        {action("users") && <Metric label={t("members")} loading={members.loading} value={count} href={action("users")} icon={Users} retry={members.error === "unavailable" ? members.retry : undefined} hint={t("memberHint")} />}
        {!owner && identity && <Metric label={t("grants")} value={format.number(sources.length)} href={action("grants")} icon={KeyRound} hint={t("sourceCount")} />}
      </>}
    </Statistic.Group>
    {members.error === "denied" && <Alert status="warning">{t("membersUnavailable")}</Alert>}
    <ContentLayout>
      <ContentLayout.Main>{platform ? companyList : resources}</ContentLayout.Main>
      <ContentLayout.Aside>{platform ? recent : quick}</ContentLayout.Aside>
    </ContentLayout>
  </div>;
}
