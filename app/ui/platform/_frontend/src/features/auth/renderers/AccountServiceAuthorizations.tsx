"use client";

import { useCallback, useDeferredValue, useEffect, useId, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { ChevronDown, ChevronRight, RefreshCw } from "lucide-react";
import { useTranslations } from "next-intl";
import { Alert, HelpDisclosure, Badge, Button, Card, ContentPage, defaultTablePageSize, EmptyState, LoadingNotice, Table, TablePagination, TableSkeleton, TableToolbar, Tabs } from "@ui/xiak";
import { useTableToolbarLabels } from "@/i18n/useTableToolbarLabels";
import {
  accountError, type RoleAccessClient, type ServiceLinkedRoleAccessLoad, type ServiceLinkedRoleClient,
  type ServiceLinkedRoleDirectoryLoad, type ServiceRoleTemplateClient, type ServiceRoleTemplateLoad
} from "../application/AccountAccessProvider";
import type { RoleSessionDirectory } from "../domain/roles";
import { serviceRoleTemplatePurposes } from "../domain/serviceAuthorization";
import type { ServiceLinkedRoleAccess, ServiceLinkedRoleDirectory, ServiceLinkedRoleListing, ServiceLinkedRoleRelation, ServiceRoleTemplate } from "../domain/serviceAuthorization";
import { WorkspaceDetail, WorkspaceTime } from "./AccessWorkspaceUi";
import { AccountReadBoundary } from "./AccountReadBoundary";
import { ServiceAuthorizationChain } from "./ServiceAuthorizationChain";
import { ServiceAuthorizationResponsibility } from "./AuthorizationOwnershipFlow";
import styles from "./AccountAccessRenderer.module.css";

type FailureStatus = "forbidden" | "notFound" | "routeUnavailable" | "unavailable" | "expired";
type RelationState = { status: "loading" } | ServiceLinkedRoleDirectoryLoad;
type TemplateState = { status: "loading" } | ServiceRoleTemplateLoad;
type RelationDirectoryResult = {
  client: ServiceLinkedRoleClient;
  state: RelationState;
  pages: ServiceLinkedRoleDirectory[];
  pageIndex: number;
};
type TemplateResult = { client: ServiceRoleTemplateClient; state: TemplateState };
type PagingState<Client> = { client: Client; busy: boolean; failure: FailureStatus | null };
type Selection =
  | { kind: "relation"; client: ServiceLinkedRoleClient; roleId: string; roleName: string }
  | { kind: "template"; client: ServiceRoleTemplateClient; template: ServiceRoleTemplate };

const loadingRelationState: RelationState = { status: "loading" };
const loadingTemplateState: TemplateState = { status: "loading" };

function loadingRelationResult(client: ServiceLinkedRoleClient): RelationDirectoryResult {
  return { client, state: loadingRelationState, pages: [], pageIndex: 0 };
}

function durationLabel(seconds: number): string {
  if (seconds % 3600 === 0) return `${seconds / 3600} h`;
  return `${seconds / 60} min`;
}

function sameRelation(left: ServiceLinkedRoleRelation, right: ServiceLinkedRoleRelation): boolean {
  return left.role.id === right.role.id && left.role.resourceVersion === right.role.resourceVersion && left.role.updatedAt === right.role.updatedAt &&
    left.template.id === right.template.id && left.template.version === right.template.version && left.template.contentDigest === right.template.contentDigest &&
    left.servicePrincipal.installationId === right.servicePrincipal.installationId && left.servicePrincipal.principalId === right.servicePrincipal.principalId &&
    left.servicePrincipal.purpose === right.servicePrincipal.purpose && left.permissionCeiling.policyId === right.permissionCeiling.policyId &&
    left.permissionCeiling.versionId === right.permissionCeiling.versionId && left.permissionCeiling.contentDigest === right.permissionCeiling.contentDigest;
}

function CursorFooter({ page, previous, next, hasNext, busy, note }: {
  page: number;
  previous(): void;
  next(): void;
  hasNext: boolean;
  busy: boolean;
  note: string;
}) {
  const t = useTranslations("ServiceAuthorizationDirectory");
  return <Table.Footer note={note}><TablePagination mode="cursor" disabled={busy} summary={t("page", { page })}
    previous={{ label: t("previous"), disabled: page === 1, onClick: previous }}
    next={{ label: t("next"), disabled: !hasNext, onClick: next }} /></Table.Footer>;
}

function ServiceAuthorizationReadBoundary({ children, loading, retry, scope, status }: {
  children?: ReactNode;
  loading: ReactNode;
  retry(): void;
  scope: "relations" | "templates";
  status: "loading" | "ready" | FailureStatus;
}) {
  const t = useTranslations("ServiceAuthorizationDirectory");
  return <AccountReadBoundary status={status} loading={loading} onRetry={retry}
    failure={status !== "loading" && status !== "ready" ? {
      title: t(`errors.${scope}.${status}.title`), description: t(`errors.${scope}.${status}.description`)
    } : undefined}>{children}</AccountReadBoundary>;
}

function RelationDirectory({ client, onOpen }: {
  client: ServiceLinkedRoleClient;
  onOpen(listing: ServiceLinkedRoleListing, trigger: HTMLButtonElement): void;
}) {
  const t = useTranslations("ServiceAuthorizationDirectory");
  const [result, setResult] = useState<RelationDirectoryResult>(() => loadingRelationResult(client));
  const visibleResult = result.client === client ? result : loadingRelationResult(client);
  const { state, pages, pageIndex } = visibleResult;
  const [pagingState, setPagingState] = useState<PagingState<ServiceLinkedRoleClient>>(() => ({ client, busy: false, failure: null }));
  const paging = pagingState.client === client && pagingState.busy;
  const pageFailure = pagingState.client === client ? pagingState.failure : null;
  const request = useRef(0);
  const pagingRequest = useRef<ServiceLinkedRoleClient | null>(null);

  const load = useCallback(() => {
    const revision = ++request.current;
    pagingRequest.current = null;
    setResult(loadingRelationResult(client));
    setPagingState({ client, busy: false, failure: null });
    client.list().then((result) => {
      if (request.current !== revision) return;
      setResult({ client, state: result, pages: result.status === "ready" ? [result.directory] : [], pageIndex: 0 });
    });
  }, [client]);

  useEffect(() => {
    const revision = ++request.current;
    client.list().then((result) => {
      if (request.current !== revision) return;
      setResult({ client, state: result, pages: result.status === "ready" ? [result.directory] : [], pageIndex: 0 });
    });
    return () => { request.current += 1; };
  }, [client]);

  const current = pages[pageIndex] ?? (state.status === "ready" ? state.directory : null);
  const nextPage = async () => {
    if (!current || pagingRequest.current === client || !current.nextAfter) return;
    if (pages[pageIndex + 1]) {
      setResult((value) => value.client === client ? { ...value, pageIndex: value.pageIndex + 1 } : value);
      setPagingState({ client, busy: false, failure: null });
      return;
    }
    pagingRequest.current = client;
    setPagingState({ client, busy: true, failure: null });
    const revision = request.current;
    const next = await client.list(current.nextAfter);
    if (request.current !== revision) return;
    if (next.status === "ready") {
      const known = new Set(pages.flatMap((page) => page.items.map((item) => item.relation.role.id)));
      if (next.directory.items.some((item) => known.has(item.relation.role.id))) setPagingState({ client, busy: false, failure: "unavailable" });
      else {
        setResult((value) => value.client === client ? { ...value, pages: [...value.pages, next.directory], pageIndex: value.pageIndex + 1 } : value);
        setPagingState({ client, busy: false, failure: null });
      }
    } else setPagingState({ client, busy: false, failure: next.status });
    pagingRequest.current = null;
  };

  return <section className={styles.stack} aria-labelledby="service-linked-role-directory-title">
    <div className={styles.sectionHeading}>
      <div><h3 className={styles.detailTitle} id="service-linked-role-directory-title">{t("relations.title")}</h3><p className={styles.note}>{t("relations.hint")}</p></div>
      <Badge>{t("readOnly")}</Badge>
    </div>
    <HelpDisclosure label={t("relationshipsHelp")}>{t("relations.boundary")}</HelpDisclosure>
    {state.status === "loading" || current ? <>
      {state.status === "loading" ? <LoadingNotice label={t("relations.loading")} /> : null}
      {state.status === "loading" || current?.items.length ? <Table aria-label={t("relations.tableLabel")} aria-busy={state.status === "loading" || paging || undefined} mobileLayout="stack">
        <thead><tr><th scope="col">{t("fields.service")}</th><th scope="col">{t("fields.role")}</th><th scope="col">{t("fields.bindings")}</th><th scope="col">{t("fields.stateAndTime")}</th></tr></thead>
        <tbody>{state.status === "loading" ? <Table.LoadingRows columns={4} rows={4} /> : current!.items.map((item) => <tr key={item.relation.role.id}>
          <td data-label={t("fields.service")}><strong>{t(`purposes.${item.relation.servicePrincipal.purpose}`)}</strong><small><code>{item.relation.servicePrincipal.installationId}</code></small><small><code>{item.relation.servicePrincipal.principalId}</code></small></td>
          <td data-label={t("fields.role")}><Table.PrimaryAction onClick={(event) => onOpen(item, event.currentTarget)}>{item.relation.role.name}</Table.PrimaryAction><small><code>{item.relation.role.id}</code></small><small>{item.relation.role.description}</small></td>
          <td data-label={t("fields.bindings")}><strong>{t("relations.bindingCount", { active: item.activeBindingCount, total: item.bindingCount })}</strong><small><code>{item.relation.template.id} @v{item.relation.template.version}</code></small></td>
          <td data-label={t("fields.stateAndTime")}><Badge status={item.relation.role.status === "ACTIVE" ? "success" : "neutral"}>{t(`states.${item.relation.role.status}`)}</Badge><small><WorkspaceTime value={item.relation.role.updatedAt} /></small></td>
        </tr>)}</tbody>
      </Table> : <EmptyState title={t("relations.emptyTitle")} description={t("relations.emptyDescription")} />}
      <CursorFooter page={pageIndex + 1} hasNext={Boolean(current?.nextAfter || pages[pageIndex + 1])} busy={state.status === "loading" || paging} previous={() => {
        setResult((value) => value.client === client ? { ...value, pageIndex: Math.max(0, value.pageIndex - 1) } : value);
        setPagingState({ client, busy: false, failure: null });
      }} next={nextPage}
        note={state.status === "loading" ? "" : current!.nextAfter ? t("relations.more") : t("relations.complete", { count: current!.items.length })} />
      {pageFailure ? <Alert status="warning">{t(`errors.relations.${pageFailure}.description`)}</Alert> : null}
    </> : <ServiceAuthorizationReadBoundary status={state.status} retry={load} scope="relations" loading={null} />}
  </section>;
}

function TemplateDetail({ template, onBack }: { template: ServiceRoleTemplate; onBack(): void }) {
  const t = useTranslations("ServiceRoleTemplateDirectory");
  return <WorkspaceDetail title={`${t("detailTitle")} · ${template.id}`} onBack={onBack} information={{
      title: t("detailTitle"), content: <><div><Badge status={template.status === "ACTIVE" ? "success" : "neutral"}>{t(`states.${template.status}`)}</Badge> <Badge>{t(`purposes.${template.spec.servicePurpose}`)}</Badge></div>
      <Card.Facts>
        <div><dt>{t("fields.templateId")}</dt><dd><Table.Identifier value={template.id} /></dd></div>
        <div><dt>{t("fields.templateVersion")}</dt><dd>v{template.version}</dd></div>
        <div><dt>{t("fields.product")}</dt><dd><code>{template.spec.product}</code></dd></div>
        <div><dt>{t("fields.servicePurpose")}</dt><dd>{t(`purposes.${template.spec.servicePurpose}`)} <small><code>{template.spec.servicePurpose}</code></small></dd></div>
        <div><dt>{t("fields.roleName")}</dt><dd><Table.Identifier value={template.spec.roleName} /></dd></div>
        <div><dt>{t("fields.roleDescription")}</dt><dd>{template.spec.roleDescription || "—"}</dd></div>
        <div><dt>{t("fields.maxSession")}</dt><dd>{durationLabel(template.spec.maxSessionDurationSeconds)}</dd></div>
      </Card.Facts></>,
      footer: <HelpDisclosure label={t("templateHelp")}>{t("activeIsNotConsent")}</HelpDisclosure>
    }}>
    <Card><Card.Body className={styles.stack}>
      <ServiceAuthorizationChain
        template={{ label: t(`states.${template.status}`), tone: template.status === "ACTIVE" ? "success" : "neutral" }}
        account={{ label: t("accountReadSeparately") }}
        binding={{ label: t("accountReadSeparately") }}
        runtime={{ label: t("runtimeReadSeparately") }}
      />
      <section className={styles.stack} aria-labelledby="service-role-workloads">
        <div><h3 className={styles.detailTitle} id="service-role-workloads">{t("workloadTitle")}</h3><p className={styles.note}>{t("workloadHint")}</p></div>
        <Table aria-label={t("workloadTable")} mobileLayout="stack">
          <thead><tr><th scope="col">{t("fields.workloadKinds")}</th><th scope="col">{t("fields.bindAction")}</th><th scope="col">{t("fields.unbindAction")}</th></tr></thead>
          <tbody>{template.spec.workloads.map((workload) => <tr key={workload.resourceKind}>
            <td data-label={t("fields.workloadKinds")}><Badge>{workload.resourceKind}</Badge></td>
            <td data-label={t("fields.bindAction")}><code>{workload.bindAction}</code></td>
            <td data-label={t("fields.unbindAction")}><code>{workload.unbindAction}</code></td>
          </tr>)}</tbody>
        </Table>
      </section>
      <section className={styles.stack} aria-labelledby="service-role-policy-version">
        <div><h3 className={styles.detailTitle} id="service-role-policy-version">{t("policySnapshotTitle")}</h3><p className={styles.note}>{t("policySnapshotHint")}</p></div>
        <dl className={styles.facts}>
          <div><dt>{t("fields.policyId")}</dt><dd><code>{template.spec.policyVersion.policyId}</code></dd></div>
          <div><dt>{t("fields.policyVersionId")}</dt><dd><code>{template.spec.policyVersion.versionId}</code></dd></div>
          <div><dt>{t("fields.policyDigest")}</dt><dd><code>{template.spec.policyVersion.contentDigest}</code></dd></div>
          <div><dt>{t("fields.templateDigest")}</dt><dd><code>{template.contentDigest}</code></dd></div>
        </dl>
      </section>
      <Alert status="warning">{t("accountReadHint")}</Alert>
    </Card.Body></Card>
  </WorkspaceDetail>;
}

function TemplateDirectory({ client, onOpen }: { client: ServiceRoleTemplateClient; onOpen(template: ServiceRoleTemplate, trigger: HTMLButtonElement): void }) {
  const t = useTranslations("ServiceRoleTemplateDirectory");
  const w = useTranslations("IamWorkspace");
  const toolbarLabels = useTableToolbarLabels();
  const [result, setResult] = useState<TemplateResult>(() => ({ client, state: loadingTemplateState }));
  const state = result.client === client ? result.state : loadingTemplateState;
  const [query, setQuery] = useState("");
  const deferredQuery = useDeferredValue(query);
  const [purpose, setPurpose] = useState<"all" | ServiceRoleTemplate["spec"]["servicePurpose"]>("all");
  const [status, setStatus] = useState<"all" | ServiceRoleTemplate["status"]>("all");
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(10);
  const request = useRef(0);
  const retry = useCallback(() => {
    const revision = ++request.current;
    setResult({ client, state: loadingTemplateState });
    client.load().then((next) => { if (request.current === revision) setResult({ client, state: next }); });
  }, [client]);
  useEffect(() => {
    const revision = ++request.current;
    client.load().then((next) => { if (request.current === revision) setResult({ client, state: next }); });
    return () => { request.current += 1; };
  }, [client]);
  const filtered = useMemo(() => {
    if (state.status !== "ready") return [];
    const needle = deferredQuery.trim().toLocaleLowerCase();
    return state.directory.items.filter((template) => {
      if (purpose !== "all" && template.spec.servicePurpose !== purpose) return false;
      if (status !== "all" && template.status !== status) return false;
      if (!needle) return true;
      return [template.id, template.spec.product, template.spec.roleName, template.spec.roleDescription,
        template.spec.policyVersion.policyId, ...template.spec.workloads.map((workload) => workload.resourceKind)]
        .some((value) => value.toLocaleLowerCase().includes(needle));
    });
  }, [deferredQuery, purpose, state, status]);
  const pages = Math.max(1, Math.ceil(filtered.length / pageSize));
  const currentPage = Math.min(page, pages);
  const visible = filtered.slice((currentPage - 1) * pageSize, currentPage * pageSize);
  const resetQuery = () => { setQuery(""); setPurpose("all"); setStatus("all"); setPage(1); };

  return <section className={styles.stack} aria-labelledby="service-role-template-directory-title">
    <div><h3 className={styles.detailTitle} id="service-role-template-directory-title">{t("title")}</h3><p className={styles.note}>{t("directoryHint")}</p></div>
    <HelpDisclosure label={t("templateHelp")}>{t("boundary")}</HelpDisclosure>
    <TableToolbar labels={toolbarLabels}
      search={{ label: t("search"), value: query, onChange: (value) => { setQuery(value); setPage(1); } }}
      filters={[
        { id: "purpose", label: t("purposeFilter"), value: purpose, defaultValue: "all", onChange: (value) => { setPurpose(value as typeof purpose); setPage(1); }, options: [{ value: "all", label: t("allPurposes") }, ...serviceRoleTemplatePurposes.map((value) => ({ value, label: t(`purposes.${value}`) }))] },
        { id: "status", label: t("stateFilter"), value: status, defaultValue: "all", onChange: (value) => { setStatus(value as typeof status); setPage(1); }, options: [{ value: "all", label: t("allStates") }, ...(["ACTIVE", "RETIRED"] as const).map((value) => ({ value, label: t(`states.${value}`) }))] }
      ]}
      status={state.status === "ready" ? query !== deferredQuery ? t("filtering") : t("resultCount", { count: filtered.length, total: state.directory.items.length }) : undefined} />
    {state.status === "loading" || state.status === "ready" ? <>
      {state.status === "loading" ? <LoadingNotice label={t("loading")} /> : null}
      {state.status === "loading" || filtered.length ? <Table aria-label={t("tableLabel")} aria-busy={state.status === "loading" || query !== deferredQuery || undefined} mobileLayout="stack">
        <thead><tr><th scope="col">{t("fields.template")}</th><th scope="col">{t("fields.roleName")}</th><th scope="col">{t("fields.workloadKinds")}</th><th scope="col">{t("fields.policySnapshot")}</th><th scope="col">{t("fields.templateState")}</th></tr></thead>
        <tbody>{state.status === "loading" ? <Table.LoadingRows columns={5} rows={4} /> : visible.map((template) => <tr key={template.id}>
          <td data-label={t("fields.template")}><Table.PrimaryAction onClick={(event) => onOpen(template, event.currentTarget)}>{template.id}</Table.PrimaryAction><small>v{template.version} · <code>{template.spec.product}</code></small></td>
          <td data-label={t("fields.roleName")}><code>{template.spec.roleName}</code><small>{template.spec.roleDescription}</small></td>
          <td data-label={t("fields.workloadKinds")}><div className={styles.roleTags}>{template.spec.workloads.map((workload) => <Badge key={workload.resourceKind}>{workload.resourceKind}</Badge>)}</div></td>
          <td data-label={t("fields.policySnapshot")}><code>{template.spec.policyVersion.policyId}</code><small>{template.spec.policyVersion.versionId}</small></td>
          <td data-label={t("fields.templateState")}><Badge status={template.status === "ACTIVE" ? "success" : "neutral"}>{t(`states.${template.status}`)}</Badge><small>{t("notAccountState")}</small></td>
        </tr>)}</tbody>
      </Table> : <EmptyState title={state.directory.items.length ? t("noMatchesTitle") : t("emptyTitle")} description={state.directory.items.length ? t("noMatchesDescription") : t("emptyDescription")}
        action={state.directory.items.length ? <Button variant="secondary" onClick={resetQuery}>{toolbarLabels.resetQuery}</Button> : undefined} />}
      {state.status === "loading" || filtered.length ? <Table.Footer note={t("footerNote")}><TablePagination page={currentPage} pages={pages} pageSize={pageSize} disabled={state.status === "loading" || query !== deferredQuery}
        onPageChange={setPage} onPageSizeChange={(size) => { setPageSize(size); setPage(1); }}
        labels={{ summary: w("page", { page: currentPage, pages }), pageSize: w("pageSize"), previous: w("previous"), next: w("next") }} /></Table.Footer> : null}
    </> : <ServiceAuthorizationReadBoundary status={state.status} retry={retry} scope="templates" loading={null} />}
  </section>;
}

type SessionReader = RoleAccessClient["listSessions"];
type SessionResult = { reader: SessionReader } & (
  { status: "ready"; directory: RoleSessionDirectory } |
  { status: "loading" | "expired" | "forbidden" | "unavailable"; directory?: never }
);

function LinkedRoleSessions({ relation, read }: { relation: ServiceLinkedRoleRelation; read: SessionReader }) {
  const t = useTranslations("RoleWorkspace");
  const a = useTranslations("AccountAccess");
  const s = useTranslations("ServiceAuthorizationDirectory");
  const w = useTranslations("IamWorkspace");
  const panelId = useId();
  const [result, setResult] = useState<SessionResult>();
  const [page, setPage] = useState(1);
  const [size, setSize] = useState(defaultTablePageSize);
  const request = useRef(0);
  const current = result?.reader === read ? result : undefined;
  const directory = current?.directory;
  const { role, servicePrincipal: source } = relation;
  const Chevron = current ? ChevronDown : ChevronRight;

  // The linked role is not a customer role. IAM checks session access independently
  // and this view never requests sessions for another principal or an individual user.
  async function load(after?: string) {
    const revision = ++request.current;
    setResult({ reader: read, status: "loading" });
    try {
      const next = await read(role.id, {
        exactKind: "sourceServicePrincipal", exactId: source.principalId, sourceType: "SERVICE_ACCOUNT", lifecycle: "ALL"
      }, after);
      if (revision !== request.current) return;
      const previous = after ? directory?.items ?? [] : [];
      if (next.accountId !== role.accountId || next.roleId !== role.id ||
          next.items.some(({ session, source: origin }) => session.accountId !== role.accountId || session.roleId !== role.id ||
            session.sourceServicePrincipalId !== source.principalId || origin.type !== "SERVICE_ACCOUNT" ||
            origin.servicePrincipal.principalId !== source.principalId || origin.servicePrincipal.purpose !== source.purpose ||
            origin.servicePrincipal.installationId !== source.installationId) ||
          (previous.length && next.items[0] && next.items[0].session.id <= previous.at(-1)!.session.id)) throw new Error("INVALID_IAM_RESPONSE");
      if (!after) setPage(1);
      else if (next.items.length) setPage(Math.floor(previous.length / size) + 1);
      setResult({ reader: read, status: "ready", directory: { ...next, items: [...previous, ...next.items] } });
    } catch (error) {
      if (revision !== request.current) return;
      const status = accountError(error);
      setResult({ reader: read, status: status === "forbidden" || status === "expired" ? status : "unavailable" });
    }
  }

  const items = directory?.items ?? [];
  const moreRows = page * size < items.length;
  const busy = current?.status === "loading";
  return <div className={styles.stack} role="group" aria-label={t("liveSessions")}>
    <div className={styles.actionHeader}>
      <Button variant="ghost" data-action="linked-role-sessions" aria-expanded={!!current} aria-controls={panelId}
        onClick={() => { if (current) { request.current++; setResult(undefined); } else void load(); }}>
        <Chevron aria-hidden />{t("liveSessions")}
      </Button>
      {current && current.status !== "forbidden" && current.status !== "expired" &&
        <Button variant="ghost" iconOnly aria-label={a("refresh")} title={a("refresh")} data-action="refresh-linked-role-sessions"
          disabled={busy} onClick={() => void load()}><RefreshCw aria-hidden /></Button>}
    </div>
    <div id={panelId} hidden={!current} aria-busy={busy} className={styles.stack}>
      {current && <>
        <p className={styles.note}>{s("detail.sessionsHint", { source: source.principalId })}</p>
        <AccountReadBoundary status={current.status} loading={<TableSkeleton label={t("loadingSessions")} rows={3} />}
          failure={current.status === "forbidden" ? { title: t("liveSessionsUnavailable"), description: t("liveSessionsUnavailableHint") } : undefined}>
          {items.length ? <Table aria-label={t("liveSessions")} mobileLayout="stack">
            <Table.Head labels={[t("sessionId"), t("sessionStatus"), t("issued"), t("expires")]} />
            <tbody>{items.slice((page - 1) * size, page * size).map(({ session, lifecycle }) => <tr key={session.id}>
              <td data-label={t("sessionId")}><Table.Identifier value={session.id} /></td>
              <td data-label={t("sessionStatus")}><Badge status="neutral">{t(`liveLifecycle.${lifecycle}`)}</Badge></td>
              <td data-label={t("issued")}><WorkspaceTime value={session.issuedAt} /></td>
              <td data-label={t("expires")}><WorkspaceTime value={session.expiresAt} /></td>
            </tr>)}</tbody>
          </Table> : <EmptyState title={directory?.nextAfter ? t("emptySessionWindow") : t("noSessions")}
            description={directory?.nextAfter ? t("emptySessionWindowHint") : undefined} />}
          {(items.length > defaultTablePageSize || directory?.nextAfter) && <Table.Footer>
            <TablePagination mode="cursor" summary={s("page", { page })}
              sizing={{ pageSize: size, label: w("pageSize"), onPageSizeChange: value => { setSize(value); setPage(1); } }}
              previous={{ label: w("previous"), disabled: page === 1, onClick: () => setPage(page - 1) }}
              next={{ label: w("next"), disabled: !moreRows && !directory?.nextAfter,
                onClick: () => { if (moreRows) setPage(page + 1); else if (directory?.nextAfter) void load(directory.nextAfter); } }} />
          </Table.Footer>}
        </AccountReadBoundary>
      </>}
    </div>
  </div>;
}

function RelationDetail({ client, roleId, initialName, readSessions, onBack }: {
  client: ServiceLinkedRoleClient; roleId: string; initialName: string; readSessions?: SessionReader; onBack(): void;
}) {
  const t = useTranslations("ServiceAuthorizationDirectory");
  const [state, setState] = useState<{ status: "loading" } | ServiceLinkedRoleAccessLoad>({ status: "loading" });
  const [pages, setPages] = useState<Array<{ status: "ready"; access: ServiceLinkedRoleAccess }>>([]);
  const [pageIndex, setPageIndex] = useState(0);
  const [paging, setPaging] = useState(false);
  const [pageFailure, setPageFailure] = useState<FailureStatus | null>(null);
  const request = useRef(0);
  const pagingRequest = useRef(false);
  const load = useCallback(() => {
    const revision = ++request.current;
    setState({ status: "loading" }); setPages([]); setPageIndex(0); setPageFailure(null);
    client.read(roleId).then((result) => {
      if (request.current !== revision) return;
      setState(result);
      if (result.status === "ready") setPages([result]);
    });
  }, [client, roleId]);
  useEffect(() => {
    const revision = ++request.current;
    client.read(roleId).then((result) => {
      if (request.current !== revision) return;
      setState(result);
      if (result.status === "ready") setPages([result]);
    });
    return () => { request.current += 1; };
  }, [client, roleId]);
  const current = pages[pageIndex]?.access ?? (state.status === "ready" ? state.access : null);
  const nextPage = async () => {
    if (!current || pagingRequest.current || !current.nextAfter) return;
    if (pages[pageIndex + 1]) { setPageIndex((value) => value + 1); setPageFailure(null); return; }
    pagingRequest.current = true;
    setPaging(true); setPageFailure(null);
    const revision = request.current;
    const result = await client.read(roleId, current.nextAfter);
    if (request.current !== revision) return;
    if (result.status === "ready") {
      const relation = pages[0]?.access.relation;
      const known = new Set(pages.flatMap((page) => page.access.bindings.map((binding) => binding.id)));
      if (!relation || !sameRelation(result.access.relation, relation) || result.access.bindings.some((binding) => known.has(binding.id))) setPageFailure("unavailable");
      else { setPages((value) => [...value, result]); setPageIndex((value) => value + 1); }
    } else setPageFailure(result.status);
    pagingRequest.current = false;
    setPaging(false);
  };

  const relation = current?.relation;
  return <WorkspaceDetail title={relation?.role.name ?? initialName} onBack={onBack} information={relation ? {
    title: t("fields.role"), content: <><div><Badge status={relation.role.status === "ACTIVE" ? "success" : "neutral"}>{t(`states.${relation.role.status}`)}</Badge> <Badge>SERVICE_LINKED</Badge></div>
      <Card.Facts>
          <div><dt>{t("fields.role")}</dt><dd><code>{relation.role.name}</code><small>{relation.role.description}</small></dd></div>
          <div><dt>{t("fields.roleId")}</dt><dd><Table.Identifier value={relation.role.id} /></dd></div>
          <div><dt>{t("fields.targetAccount")}</dt><dd><Table.Identifier value={relation.role.accountId} /></dd></div>
          <div><dt>{t("fields.servicePrincipal")}</dt><dd><Table.Identifier value={relation.servicePrincipal.principalId} /><small>{relation.servicePrincipal.installationId} · {t(`purposes.${relation.servicePrincipal.purpose}`)}</small></dd></div>
          <div><dt>{t("fields.maxSession")}</dt><dd>{durationLabel(relation.role.maxSessionDurationSeconds)}</dd></div>
          <div><dt>{t("fields.resourceVersion")}</dt><dd>v{relation.role.resourceVersion}</dd></div>
        </Card.Facts></>,
    footer: <HelpDisclosure label={t("linkedRoleHelp")}>{t("detail.boundary")}</HelpDisclosure>
  } : null}>
    <Card>
      <ServiceAuthorizationReadBoundary status={state.status} retry={load} scope="relations"
        loading={<TableSkeleton label={t("detail.loading")} rows={5} header={false} />}>
      {current && relation ? <Card.Body className={styles.stack}>
        <section className={styles.stack} aria-labelledby="service-linked-role-bindings">
          <div><h3 className={styles.detailTitle} id="service-linked-role-bindings">{t("detail.bindingsTitle")}</h3><p className={styles.note}>{t("detail.bindingsHint")}</p></div>
          {current.bindings.length ? <Table aria-label={t("detail.bindingsTable")} mobileLayout="stack">
            <thead><tr><th scope="col">{t("fields.workload")}</th><th scope="col">{t("fields.bindingState")}</th><th scope="col">{t("fields.binding")}</th><th scope="col">{t("fields.lifecycle")}</th></tr></thead>
            <tbody>{current.bindings.map((binding) => <tr key={binding.id}>
              <td data-label={t("fields.workload")}><strong>{binding.workload.kind}</strong><small><code>{binding.workload.id}</code></small></td>
              <td data-label={t("fields.bindingState")}><Badge status={binding.status === "ACTIVE" ? "success" : "neutral"}>{t(`bindingStates.${binding.status}`)}</Badge></td>
              <td data-label={t("fields.binding")}><code>{binding.id}</code><small>v{binding.resourceVersion} · {binding.template.id} @v{binding.template.version}</small></td>
              <td data-label={t("fields.lifecycle")}><small>{t("detail.created")} <WorkspaceTime value={binding.createdAt} /></small><small>{binding.revokedAt ? <>{t("detail.revoked")} <WorkspaceTime value={binding.revokedAt} /></> : <>{t("detail.updated")} <WorkspaceTime value={binding.updatedAt} /></>}</small></td>
            </tr>)}</tbody>
          </Table> : <EmptyState title={t("detail.emptyBindingsTitle")} description={t("detail.emptyBindingsDescription")} />}
          {(current.nextAfter || pageIndex > 0 || pages[pageIndex + 1]) && <CursorFooter page={pageIndex + 1} hasNext={Boolean(current.nextAfter || pages[pageIndex + 1])} busy={paging} previous={() => { setPageIndex((value) => Math.max(0, value - 1)); setPageFailure(null); }} next={nextPage}
            note={current.nextAfter ? t("detail.moreBindings") : t("detail.completeBindings", { count: current.bindings.length })} />}
          {pageFailure ? <Alert status="warning">{t(`errors.relations.${pageFailure}.description`)}</Alert> : null}
        </section>
        {readSessions && !pageFailure && <LinkedRoleSessions relation={relation} read={readSessions} />}
        <ServiceAuthorizationChain
          template={{ label: t("detail.exactTemplate"), tone: "neutral" }}
          account={{ label: t(`states.${relation.role.status}`), tone: relation.role.status === "ACTIVE" ? "success" : "neutral" }}
          binding={{ label: t("detail.bindingHistory"), tone: current.bindings.some((binding) => binding.status === "ACTIVE") ? "success" : "neutral" }}
          runtime={{ label: t("detail.runtimeNotObserved"), tone: "neutral" }}
        />
        <section className={styles.stack} aria-labelledby="service-linked-role-authority">
          <div><h3 className={styles.detailTitle} id="service-linked-role-authority">{t("detail.authorityTitle")}</h3><p className={styles.note}>{t("detail.authorityHint")}</p></div>
          <dl className={styles.facts}>
            <div><dt>{t("fields.template")}</dt><dd><code>{relation.template.id} @v{relation.template.version}</code></dd></div>
            <div><dt>{t("fields.templateDigest")}</dt><dd><code>{relation.template.contentDigest}</code></dd></div>
            <div><dt>{t("fields.permissionCeiling")}</dt><dd><code>{relation.permissionCeiling.policyId} @ {relation.permissionCeiling.versionId}</code></dd></div>
            <div><dt>{t("fields.policyDigest")}</dt><dd><code>{relation.permissionCeiling.contentDigest}</code></dd></div>
          </dl>
        </section>
        <HelpDisclosure label={t("bindingHelp")}>{t("detail.activeBindingIsNotSession")}</HelpDisclosure>
        <Alert status="warning">{t("detail.noCommands")}</Alert>
      </Card.Body> : null}
      </ServiceAuthorizationReadBoundary>
    </Card>
  </WorkspaceDetail>;
}

export function AccountServiceAuthorizations({ relations, templates, sessions }: {
  relations: ServiceLinkedRoleClient | null;
  templates: ServiceRoleTemplateClient | null;
  sessions?: Pick<RoleAccessClient, "accountId" | "sessionRevision" | "listSessions"> | null;
}) {
  const t = useTranslations("ServiceAuthorizationDirectory");
  const [section, setSection] = useState(relations ? "authorizations" : "templates");
  const activeSection = section === "authorizations" && relations ? "authorizations"
    : section === "templates" && templates ? "templates"
      : relations ? "authorizations" : "templates";
  const [selection, setSelection] = useState<Selection | null>(null);
  const visibleSelection = selection?.kind === "relation"
    ? selection.client === relations ? selection : null
    : selection?.client === templates ? selection : null;
  const returnFocus = useRef<{ client: ServiceLinkedRoleClient | ServiceRoleTemplateClient; element: HTMLButtonElement } | null>(null);
  const previousSelection = useRef<Selection | null>(visibleSelection);
  useLayoutEffect(() => {
    if (previousSelection.current && !visibleSelection) {
      const target = returnFocus.current;
      const currentClient = previousSelection.current.kind === "relation" ? relations : templates;
      if (target?.client === currentClient) target.element.focus({ preventScroll: true });
    }
    previousSelection.current = visibleSelection;
  }, [relations, templates, visibleSelection]);

  if (visibleSelection?.kind === "relation") {
    const { client, roleId, roleName } = visibleSelection;
    const readSessions = sessions && sessions.accountId === client.accountId && sessions.sessionRevision === client.sessionRevision
      ? sessions.listSessions : undefined;
    return <RelationDetail client={client} roleId={roleId} initialName={roleName} readSessions={readSessions} onBack={() => setSelection(null)} />;
  }
  if (visibleSelection?.kind === "template") return <TemplateDetail template={visibleSelection.template} onBack={() => setSelection(null)} />;

  return <Card aria-description={t("hint")}>
    <ContentPage.Heading title={t("title")} scrollKey="service-authorization-directory" focus />
    <div className={styles.policyDirectoryIntro}><p>{t("hint")}</p><p>{t("boundary")}</p></div>
    <ServiceAuthorizationResponsibility />
    <Tabs.Root value={activeSection} onValueChange={setSection}>
      <Tabs.List aria-label={t("sectionsLabel")}>
        {relations ? <Tabs.Trigger value="authorizations">{t("sections.authorizations")}</Tabs.Trigger> : null}
        {templates ? <Tabs.Trigger value="templates">{t("sections.templates")}</Tabs.Trigger> : null}
      </Tabs.List>
      {relations ? <Tabs.Content className={styles.stack} value="authorizations">{activeSection === "authorizations" ? <RelationDirectory client={relations} onOpen={(listing, trigger) => {
        returnFocus.current = { client: relations, element: trigger };
        setSelection({ kind: "relation", client: relations, roleId: listing.relation.role.id, roleName: listing.relation.role.name });
      }} /> : null}</Tabs.Content> : null}
      {templates ? <Tabs.Content className={styles.stack} value="templates">{activeSection === "templates" ? <TemplateDirectory client={templates} onOpen={(template, trigger) => {
        returnFocus.current = { client: templates, element: trigger };
        setSelection({ kind: "template", client: templates, template });
      }} /> : null}</Tabs.Content> : null}
    </Tabs.Root>
  </Card>;
}
