"use client";

import { useCallback, type ReactNode } from "react";
import { useFormatter, useTranslations } from "next-intl";
import { Activity, ArrowRight, Boxes, Building2, CheckCircle2, Database, History, KeyRound, ShieldCheck, Users, type LucideIcon } from "lucide-react";
import { Alert, Badge, Button, Card, ContentLayout, Statistic, Table, Typography } from "@ui/xiak";
import { buildAccountTenantScene, findActionCapability, isCustomerTenant } from "@/features/auth/scenes/accountAccessScene";
import { NoEnterprises } from "@/features/enterprise/renderers/EnterpriseIdentity";
import { EnterpriseTable } from "@/features/enterprise/renderers/Enterprises";
import { listEnterprises } from "@/features/enterprise/repositories/httpEnterprise";
import type { AccountIdentity } from "@/features/auth/domain/accounts";
import type { AuditRecordPage } from "@/features/audit/domain/audit";
import { httpAccountRepository } from "@/features/auth/repositories/httpIamRepository";
import { useConsoleRead } from "../application/useConsoleAccess";
import { ConsoleLink as Link } from "../routes/ConsoleNavigation";
import type { InstallationPhase } from "../domain/resources";
import type { FrameLink } from "./ConsoleFrame";
import styles from "./ConsoleOverview.module.css";

export type ConsoleProduct = FrameLink & { version: string; status?: "DEGRADED" | "UNAVAILABLE" | "CLOSED" | "CHANGING"; offeringId?: string };
type Health = { checkedAt: string; releaseId: string; ready: boolean };
type OverviewProps = {
  platform: boolean;
  accountName: string;
  identity?: AccountIdentity;
  products: ConsoleProduct[];
  detail?: ConsoleProduct;
  inventoryMessage: string;
  changing?: boolean;
  pending: boolean;
  inventoryError: boolean;
  retry(): void;
  health?: Health;
  audit?: AuditRecordPage;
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
function Metric({ label, value, hint, icon: Icon, href }: { label: string; value: ReactNode; hint?: string; icon: LucideIcon; href?: string }) {
  return <Statistic icon={<Icon />} label={label} value={value} hint={hint} status="info" link={href ? <Link href={href} /> : undefined} />;
}

function Panel({ label, sub, href, children, icon: Icon }: { label: string; sub?: string; href?: string; children: ReactNode; icon?: LucideIcon }) {
  const t = useTranslations("ConsoleScope");
  return <Card>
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

export function ConsoleOverview({ platform, identity, products, inventoryMessage, pending, changing, inventoryError, retry,
  page, detail, actions, accountName, listHref, health, audit, auditHref, instances, instancesHref }: OverviewProps) {
  const t = useTranslations("ConsoleScope");
  const p = useTranslations("Platform");
  const format = useFormatter();
  const phases = useTranslations("ManagedService.installationPhases");
  const owner = identity?.identityKind === "ROOT_IDENTITY";
  const home = page === "home";
  const accountDirectory = useConsoleRead(accounts, home && platform);
  const companies = useConsoleRead(listEnterprises, home && platform);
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
  const productCount = pending || inventoryError || (changing && !products.length) ? "–" : format.number(platform ? products.length : products.filter(item => item.status !== "UNAVAILABLE" && item.status !== "CHANGING").length);
  const action = (id: string) => actions.find((item) => item.id === id)?.href;
  const date = (time: string) => format.dateTime(new Date(time), { dateStyle: "medium", timeStyle: "short" });
  const timestamp = health ? date(health.checkedAt) : undefined;
  const productTitle = t(platform ? "installed" : "available");
  const statusText = health ? t(health.ready ? "healthy" : "degraded") : "–";
  const sources = identity?.policySources.filter(({ attachment }) => attachment.scope === "TENANT") ?? [];
  const productList = <Panel label={productTitle} sub={platform ? health?.releaseId : accountName}>
    {products.length ? <Table aria-label={productTitle} className={styles.summaryTable}>
      <thead><tr><th>{t("product")}</th><th>{t("version")}</th><th>{t("status")}</th></tr></thead>
      <tbody>{products.map(({ id, href, label, version, status }) => <tr key={id}>
        <td data-label={t("product")}><Link href={href} className={styles.link}>{label}</Link><small>{id}</small></td>
        <td data-label={t("version")}>{version}</td><td data-label={t("status")}><Badge status={status ? "warning" : "success"}>{t(status ?? "visible")}</Badge></td>
      </tr>)}</tbody>
    </Table> : <Note>{inventoryMessage}</Note>}
    {changing && <Card.Body>{products.length > 0 && <span role="status">{p("changing")} </span>}<Button variant="secondary" size="small" onClick={retry}>{t("refresh")}</Button></Card.Body>}
    {inventoryError && <Card.Body><Button variant="secondary" size="small" onClick={retry}>{p("retry")}</Button></Card.Body>}
  </Panel>;
  if (detail) return <Panel label={detail.label} sub={detail.id} icon={detail.icon} href={listHref}>
    <Card.Body><dl className={styles.facts}>
      <div><dt>{t("version")}</dt><dd>{detail.version}</dd></div>
      <div><dt>{t("status")}</dt><dd>{t(detail.status ?? "visible")}</dd></div>
      <div><dt>{t("scopeLabel")}</dt><dd>{platform ? t("platform") : accountName}</dd></div>
    </dl>{detail.status === "CHANGING" && <p role="status">{p("changing")} <Button variant="secondary" size="small" onClick={retry}>{t("refresh")}</Button></p>}</Card.Body>
  </Panel>;
  if (page === "products") return productList;
  if (page === "status") return <div className={styles.stack}>
    <Panel label={t("statusPage")} icon={Activity}>
      <Card.Body><dl className={styles.facts}>
        <div><dt>{t("control")}</dt><dd>{statusText}</dd></div>
        <div><dt>{t("release")}</dt><dd>{health?.releaseId ?? "–"}</dd></div>
        <div><dt>{t("observed")}</dt><dd>{timestamp ?? "–"}</dd></div>
      </dl></Card.Body>
    </Panel>{productList}</div>;
  if (page === "grants") return <Panel label={t("grants")} sub={accountName} icon={KeyRound}>
    {sources.length ? <Table aria-label={t("grants")} className={styles.summaryTable}>
      <thead><tr><th>{t("policy")}</th><th>{t("source")}</th></tr></thead>
      <tbody>{sources.map(({ attachment, kind }) => <tr key={attachment.id}>
        <td data-label={t("policy")}>{attachment.policyId}</td><td data-label={t("source")}>{t(kind === "GROUP" ? "group" : "direct")}</td>
      </tr>)}</tbody>
    </Table> : <Note>{t("noPolicies")}</Note>}
    <Card.Body><Typography.Text tone="muted">{t("grantsHint")}</Typography.Text></Card.Body>
  </Panel>;
  const companyList = <Panel label={t("companies")} sub={t("companyHint")} href={action("enterprises")}>
    {companies.error ? <Note>{t("readFailed")} <Button variant="secondary" size="small" onClick={companies.retry}>{p("retry")}</Button></Note> :
      companies.loading ? <Note>{t("loading")}</Note> : !companies.value?.length ? <NoEnterprises small canCreate={!!canCreate} /> :
        <EnterpriseTable rows={companies.value.slice(0, 6)} />}
  </Panel>;
  const recentEvents = audit?.records.filter(({ event }) => event.action !== "audit.platform-records.read");
  const recent = <Panel label={t("recent")} sub={t("platform")} icon={History} href={auditHref}>
    {recentEvents?.length ? <div className={styles.entries}>{recentEvents.slice(0, 4).map(({ event }) =>
      <Link key={event.eventId} href={auditHref!}><span>{event.action}<small>{date(event.occurredAt)}</small></span></Link>)}</div> :
      <Note>{audit ? t("noActivity") : t("noAudit")}</Note>}
  </Panel>;
  const resources = instances?.length ? <Panel label={t(owner ? "recentInstances" : "resources")} sub={accountName} href={instancesHref}>
    <Table aria-label={t("resources")} className={styles.summaryTable}>
      <thead><tr><th>{t("instance")}</th><th>{t("product")}</th><th>{t("status")}</th></tr></thead>
      <tbody>{instances.slice(0, 6).map(({ id, name, product, href, state }) =>
        <tr key={id}><td data-label={t("instance")}><Link href={href} className={styles.link}>{name}</Link></td><td data-label={t("product")}>{product}</td><td data-label={t("status")}>{phases(state)}</td></tr>)}</tbody>
    </Table>
  </Panel> : productList;
  const quick = <Panel label={t(owner || action("organization") ? "team" : "self")} sub={accountName} icon={ShieldCheck}>
    <div className={styles.entries}>{actions.map(({ id, icon: Icon, href, label }) =>
      <Link href={href} key={id}><Icon aria-hidden="true" />{label}<ArrowRight aria-hidden="true" /></Link>)}</div>
  </Panel>;
  return <div className={styles.stack}>
    <section className={styles.metrics} aria-label={t("summary")}>
      {platform && <Metric label={t("companies")} value={companies.value ? format.number(companies.value.length) : "–"} icon={Building2} href={action("enterprises")} hint={t("companyHint")} />}
      <Metric label={productTitle} value={productCount} icon={Boxes} href={listHref} hint={t(platform ? "installedHint" : "authorized")} />
      {platform ? <>
        <Metric label={t("tenants")} value={count} icon={CheckCircle2} href={action("tenants")} hint={active === undefined ? t("readFailed") : t("activeHint", { count: active })} />
        <Metric label={t("control")} value={statusText} icon={Activity} href={action("status")} hint={timestamp} />
      </> : <>
        {instances && <Metric label={t("instances")} value={format.number(instances.length)} href={instancesHref} icon={Database} hint={t("authorized")} />}
        {action("users") && <Metric label={t("members")} value={count} href={action("users")} icon={Users} hint={t("memberHint")} />}
        {!owner && identity && <Metric label={t("grants")} value={format.number(sources.length)} href={action("grants")} icon={KeyRound} hint={t("sourceCount")} />}
      </>}
    </section>
    {members.error && <Alert status="warning">{t("membersUnavailable")}</Alert>}
    <ContentLayout>
      <ContentLayout.Main>{platform ? companyList : resources}</ContentLayout.Main>
      <ContentLayout.Aside>{platform ? recent : quick}</ContentLayout.Aside>
    </ContentLayout>
  </div>;
}
