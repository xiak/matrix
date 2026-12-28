"use client";

import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { ArrowLeft, ChevronDown } from "lucide-react";
import { useTranslations } from "next-intl";
import { Alert, Badge, Button, Card, ContentPage, EmptyState, LoadingNotice, Table, TablePagination, TableToolbar, useTableHistory } from "@ui/xiak";
import { useTableToolbarLabels } from "@/i18n/useTableToolbarLabels";
import { useAccountAccess, type AuthorizationProfileClient, type AuthorizationProfileLoad } from "../application/AccountAccessProvider";
import {
  admittedAuthorizationSubjects,
  admittedAuthorizationUserAuthenticationMethods,
  authorizationResourceShapeKind,
  type AuthorizationAuthorityScope,
  type AuthorizationProfileAction,
  type AuthorizationProfileEntry,
  type AuthorizationSubjectType,
  type AuthorizationUserAuthenticationMethod
} from "../domain/accounts";
import { AuthorizationActionTable } from "./AuthorizationActionTable";
import { AuthorizationOwnershipFlow } from "./AuthorizationOwnershipFlow";
import { AuthorizationProfilePublishingPreview } from "./AuthorizationProfilePublishingPreview";
import styles from "./AccountAccessRenderer.module.css";

type CatalogState = { status: "loading" } | AuthorizationProfileLoad;
type CatalogResult = {
  client: AuthorizationProfileClient;
  state: CatalogState;
};
type CatalogSurface = "tenant" | "platform-preview";
const loadingCatalogState: CatalogState = { status: "loading" };

function scopeStatus(scope: AuthorizationProfileAction["scope"]): "success" | "warning" | "neutral" {
  if (scope === "TENANT") return "success";
  if (scope === "INSTALLATION") return "warning";
  return "neutral";
}

export function AccountAuthorizationProfileCatalog({ surface = "tenant" }: { surface?: CatalogSurface } = {}) {
  const t = useTranslations("AuthorizationProfileCatalog");
  const publishing = useTranslations("AuthorizationProfilePublishingPreview");
  const client = useAccountAccess().authorizationProfiles;
  if (!client) return <EmptyState title={t("notConnected")} description={t("notConnectedHint")} />;
  if (surface === "platform-preview" && !client.preview) return <EmptyState title={publishing("workspaceUnavailable")} description={publishing("workspaceUnavailableHint")} />;
  const catalog = <AuthorizationProfileCatalog key={`${client.accountId}:${client.preview ? "preview" : "live"}:${surface}`} client={client} surface={surface} />;
  return surface === "platform-preview" ? <Card variant="plain">{catalog}</Card> : catalog;
}

export function AuthorizationProfilePublishingWorkspace() {
  const t = useTranslations("AuthorizationProfilePublishingPreview");
  return <div className={styles.stack}>
    <ContentPage.Heading title={t("workspaceTitle")} scrollKey="authorization-profile-publishing" />
    <AccountAuthorizationProfileCatalog surface="platform-preview" />
  </div>;
}

const profileSlot = Symbol("authorization products");
function AuthorizationProfileCatalog({ client, surface }: { client: AuthorizationProfileClient; surface: CatalogSurface }) {
  const t = useTranslations("AuthorizationProfileCatalog");
  const toolbarLabels = useTableToolbarLabels();
  const publishingEnabled = surface === "platform-preview";
  const [result, setResult] = useState<CatalogResult>(() => ({ client, state: loadingCatalogState }));
  const state: CatalogState = result.client === client ? result.state : loadingCatalogState;
  const history = useTableHistory<{ query: string; service: string; scope: "all" | AuthorizationAuthorityScope;
    page: number; size: number }>(profileSlot, true, surface);
  const [query, setQuery] = useState(history.position?.query ?? "");
  const [productServiceFilter, setProductServiceFilter] = useState(history.position?.service ?? "all");
  const [productScopeFilter, setProductScopeFilter] = useState<"all" | AuthorizationAuthorityScope>(history.position?.scope ?? "all");
  const [actionQuery, setActionQuery] = useState("");
  const [scopeFilter, setScopeFilter] = useState<"all" | AuthorizationAuthorityScope>("all");
  const [subjectFilter, setSubjectFilter] = useState<"all" | AuthorizationSubjectType>("all");
  const [credentialFilter, setCredentialFilter] = useState<"all" | AuthorizationUserAuthenticationMethod>("all");
  const [productPage, setProductPage] = useState(history.position?.page ?? 1);
  const [productPageSize, setProductPageSize] = useState(history.position?.size ?? 10);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(10);
  const [selection, setSelection] = useState<{ client: AuthorizationProfileClient; product: string | null }>(() => ({ client, product: null }));
  const selectedProduct = selection.client === client ? selection.product : null;
  const [publishingPreviewOwner, setPublishingPreviewOwner] = useState<AuthorizationProfileClient | null>(null);
  const publishingPreview = publishingPreviewOwner === client;
  const selectedHeading = useRef<HTMLHeadingElement>(null);
  const publishingTrigger = useRef<HTMLButtonElement>(null);
  const restorePublishingFocus = useRef(false);
  const returnProduct = useRef<{ client: AuthorizationProfileClient; product: string } | null>(null);
  const productButtons = useRef(new Map<string, HTMLButtonElement>());
  const request = useRef(0);

  const load = useCallback(() => {
    const current = ++request.current;
    setResult({ client, state: loadingCatalogState });
    void client.load().then((next) => { if (current === request.current) setResult({ client, state: next }); });
  }, [client]);

  useEffect(() => {
    const current = ++request.current;
    void client.load().then((next) => { if (current === request.current) setResult({ client, state: next }); });
    return () => { request.current += 1; };
  }, [client]);
  useLayoutEffect(() => {
    if (publishingPreview || !restorePublishingFocus.current) return;
    restorePublishingFocus.current = false;
    publishingTrigger.current?.focus();
    publishingTrigger.current?.scrollIntoView?.({ block: "nearest", inline: "nearest" });
  }, [publishingPreview]);
  const entries = useMemo(() => state.status === "ready" ? state.directory.items : [], [state]);
  const selected = useMemo(() => entries.find((entry) => entry.profile.product === selectedProduct) ?? null, [entries, selectedProduct]);
  useLayoutEffect(() => {
    if (!selected) return;
    selectedHeading.current?.focus({ preventScroll: true });
    selectedHeading.current?.scrollIntoView?.({ block: "start", inline: "nearest" });
  }, [selected]);
  useLayoutEffect(() => {
    if (state.status !== "ready" || selected || !returnProduct.current) return;
    const target = returnProduct.current;
    returnProduct.current = null;
    if (target.client === client) productButtons.current.get(target.product)?.focus();
  }, [client, selected, state.status]);
  const filteredEntries = useMemo(() => {
    const words = query.normalize("NFKC").trim().toLowerCase().split(/\s+/).filter(Boolean);
    return entries.filter((entry) => {
      if (productServiceFilter !== "all" && entry.profile.callingService !== productServiceFilter) return false;
      if (productScopeFilter !== "all" && !entry.profile.actions.some((action) => action.scope === productScopeFilter)) return false;
      const value = [entry.profile.product, entry.profile.callingService, ...entry.profile.actions.map((action) => action.action)].join(" ").toLowerCase();
      return words.every((word) => value.includes(word));
    });
  }, [entries, productScopeFilter, productServiceFilter, query]);
  const callingServices = useMemo(() => [...new Set(entries.map((entry) => entry.profile.callingService))].sort((left, right) => left.localeCompare(right)), [entries]);

  const filteredActions = useMemo(() => {
    if (!selected) return [];
    const words = actionQuery.normalize("NFKC").trim().toLowerCase().split(/\s+/).filter(Boolean);
    return selected.profile.actions.filter((action) => {
      const subjects = admittedAuthorizationSubjects(action);
      const credentials = admittedAuthorizationUserAuthenticationMethods(action);
      if (scopeFilter !== "all" && action.scope !== scopeFilter) return false;
      if (subjectFilter !== "all" && !subjects.includes(subjectFilter)) return false;
      if (credentialFilter !== "all" && !credentials.includes(credentialFilter)) return false;
      if (!words.length) return true;
      const value = [
        action.action, action.resourceKind, action.scope, t(`scopes.${action.scope}`), action.resultResourceKind,
        ...subjects.flatMap((subject) => [subject, t(`subjects.${subject}`)]),
        ...credentials.flatMap((method) => [method, t(`credentials.${method}`)]),
        ...action.resourceShapes.map((shape) => t(`shapes.${authorizationResourceShapeKind(shape)}`)),
        ...(action.conditions ?? []).flatMap((condition) => [
          condition.key, t(`conditionSources.${condition.source}`), t(`conditionValueTypes.${condition.valueType}`)
        ])
      ].join(" ").normalize("NFKC").toLowerCase();
      return words.every((word) => value.includes(word));
    });
  }, [actionQuery, credentialFilter, scopeFilter, selected, subjectFilter, t]);

  const productPages = Math.max(1, Math.ceil(filteredEntries.length / productPageSize));
  const currentProductPage = Math.min(productPage, productPages);
  useLayoutEffect(() => {
    if (state.status === "ready") history.remember({ query, service: productServiceFilter, scope: productScopeFilter,
      page: currentProductPage, size: productPageSize });
    else if (state.status !== "loading") history.forget();
  }, [currentProductPage, history, productPageSize, productScopeFilter, productServiceFilter, query, state.status]);
  const visibleProducts = filteredEntries.slice((currentProductPage - 1) * productPageSize, currentProductPage * productPageSize);
  const pages = Math.max(1, Math.ceil(filteredActions.length / pageSize));
  const currentPage = Math.min(page, pages);
  const visibleActions = filteredActions.slice((currentPage - 1) * pageSize, currentPage * pageSize);
  const resetActions = () => {
    setActionQuery("");
    setScopeFilter("all");
    setSubjectFilter("all");
    setCredentialFilter("all");
    setPage(1);
  };
  const open = (entry: AuthorizationProfileEntry) => {
    returnProduct.current = { client, product: entry.profile.product };
    resetActions();
    setSelection({ client, product: entry.profile.product });
  };
  const back = () => setSelection({ client, product: null });
  const closePublishingPreview = () => { restorePublishingFocus.current = true; setPublishingPreviewOwner(null); };

  if (selected && publishingPreview) return <AuthorizationProfilePublishingPreview entry={selected} onClose={closePublishingPreview} />;

  if (selected) return <section aria-label={t("productDetail", { product: selected.profile.product })} className={styles.catalogDetailSection}>
    <div className={styles.productHeading}>
      <div className={styles.catalogDetailHeading}>
        <Button variant="ghost" size="small" onClick={back}><ArrowLeft aria-hidden="true" />{t("back")}</Button>
        <h2 ref={selectedHeading} tabIndex={-1}>{selected.profile.product}</h2>
        {client.preview ? <Badge status="warning">{t("mock")}</Badge> : null}
      </div>
      {publishingEnabled && <Button ref={publishingTrigger} variant="secondary" onClick={() => setPublishingPreviewOwner(client)}>{t("previewPublishing")}</Button>}
    </div>
    <aside className={styles.declarationSummary} aria-label={t("declarationMetadata")}>
      <Card.Facts layout="columns" className={styles.declarationFacts}>
        <div><dt>{t("callingService")}</dt><dd>{selected.profile.callingService}</dd></div>
        <div><dt>{t("revision")}</dt><dd>{selected.profile.revision}</dd></div>
        <div><dt>{t("actions")}</dt><dd>{selected.profile.actions.length}</dd></div>
      </Card.Facts>
      <details className={styles.declarationDigest}>
        <summary>{t("digest")}<ChevronDown aria-hidden="true" /></summary>
        <code>{selected.contentDigest}</code>
      </details>
    </aside>
    {selected.profile.actions.some((action) => action.scope !== "TENANT") ? <Alert status="warning">{t("platformScopeHint")}</Alert> : null}
    <Card variant="plain">
    <TableToolbar labels={toolbarLabels}
      search={{ label: t("searchActions"), placeholder: t("searchActionsPlaceholder"), value: actionQuery, onChange: (value) => { setActionQuery(value); setPage(1); } }}
      filters={[
        { id: "scope", label: t("scopeFilter"), value: scopeFilter, options: [
          { value: "all", label: t("allScopes") },
          { value: "TENANT", label: t("scopes.TENANT") },
          { value: "INSTALLATION", label: t("scopes.INSTALLATION") },
          { value: "INSTALLATION_PROBE", label: t("scopes.INSTALLATION_PROBE") }
        ], onChange: (value) => { setScopeFilter(value as "all" | AuthorizationAuthorityScope); setPage(1); } },
        { id: "subject", label: t("subjectFilter"), value: subjectFilter, options: [
          { value: "all", label: t("allSubjects") },
          { value: "USER", label: t("subjects.USER") },
          { value: "ROLE", label: t("subjects.ROLE") },
          { value: "SERVICE_ACCOUNT", label: t("subjects.SERVICE_ACCOUNT") }
        ], onChange: (value) => { setSubjectFilter(value as "all" | AuthorizationSubjectType); setPage(1); } },
        { id: "credential", label: t("credentialFilter"), value: credentialFilter, options: [
          { value: "all", label: t("allCredentials") },
          { value: "LOGIN_SESSION", label: t("credentials.LOGIN_SESSION") },
          { value: "ACCESS_KEY", label: t("credentials.ACCESS_KEY") }
        ], onChange: (value) => { setCredentialFilter(value as "all" | AuthorizationUserAuthenticationMethod); setPage(1); } }
      ]}
      status={filteredActions.length === selected.profile.actions.length
        ? t("actionCount", { count: filteredActions.length })
        : t("actionMatches", { shown: filteredActions.length, total: selected.profile.actions.length })} />
    <AuthorizationActionTable actions={visibleActions} label={t("actionTable", { product: selected.profile.product })} />
      {!visibleActions.length && <EmptyState title={t("noActions")} description={t("noActionsHint")} action={<Button variant="secondary" onClick={resetActions}>{toolbarLabels.resetQuery}</Button>} />}
    {selected.profile.actions.length > 10 ? <Table.Footer><TablePagination page={currentPage} pages={pages} pageSize={pageSize} onPageChange={setPage} onPageSizeChange={(size) => { setPageSize(size); setPage(1); }} labels={{ summary: t("page", { page: currentPage, pages }), pageSize: t("pageSize"), previous: t("previous"), next: t("next") }} /></Table.Footer> : null}
    </Card>
    <details className={styles.trustDocuments} open={publishingEnabled || undefined}>
      <summary>{t("declarationInformation")}</summary>
      <p className={styles.note}>{t("detailHint")}</p>
      <p className={styles.note}>{t("admissionHint")}</p>
      <AuthorizationOwnershipFlow
        title={t("responsibility.title")}
        hint={t("responsibility.hint")}
        steps={(["product", "iam", "tenant"] as const).map((owner) => ({
          id: owner,
          badge: t(`responsibility.${owner}.badge`),
          title: t(`responsibility.${owner}.title`),
          hint: t(`responsibility.${owner}.hint`),
          status: owner === "product" ? "info" as const : owner === "iam" ? "warning" as const : "success" as const
        }))}
      />
    </details>
  </section>;

  const resetProducts = () => {
    setQuery("");
    setProductServiceFilter("all");
    setProductScopeFilter("all");
    setProductPage(1);
  };

  return <section aria-label={t("title")} className={styles.catalogSection}>
    <CatalogNotice preview={client.preview} publishingPreview={publishingEnabled} />
    <TableToolbar labels={toolbarLabels}
      search={{ label: t("searchProducts"), placeholder: t("searchProductsPlaceholder"), value: query, onChange: (value) => { setQuery(value); setProductPage(1); } }}
      filters={[
        { id: "calling-service", label: t("callingService"), value: productServiceFilter, defaultValue: "all", onChange: (value) => { setProductServiceFilter(value); setProductPage(1); }, options: [
          { value: "all", label: t("allCallingServices") },
          ...callingServices.map((value) => ({ value, label: value }))
        ] },
        { id: "scope", label: t("scopeFilter"), value: productScopeFilter, defaultValue: "all", onChange: (value) => { setProductScopeFilter(value as "all" | AuthorizationAuthorityScope); setProductPage(1); }, options: [
          { value: "all", label: t("allScopes") },
          { value: "TENANT", label: t("scopes.TENANT") },
          { value: "INSTALLATION", label: t("scopes.INSTALLATION") },
          { value: "INSTALLATION_PROBE", label: t("scopes.INSTALLATION_PROBE") }
        ] }
      ]}
      status={state.status === "ready" ? t("productCount", { count: filteredEntries.length }) : undefined} />
    {state.status === "loading" ? <LoadingNotice label={t("loading")} /> : null}
    {state.status !== "ready" && state.status !== "loading" ? <>
      <Alert status={state.status === "forbidden" ? "warning" : "danger"}>{t(`errors.${state.status}`)}</Alert>
      {state.status !== "expired" ? <div><Button variant="secondary" onClick={() => load()}>{t("retry")}</Button></div> : null}
    </> : null}
    {state.status === "loading" || state.status === "ready" ? <Table compact={["main", "value", "detail", "detail"]} aria-label={t("table")} aria-busy={state.status === "loading" || undefined} mobileLayout="stack" className={styles.catalogProductTable}>
      <Table.Head labels={[t("product"), t("actions"), t("scope"), t("callingService")]} />
      <tbody>{state.status === "loading" ? <Table.LoadingRows columns={["identity", "number", "text", "text"]} labels={[t("product"), t("actions"), t("scope"), t("callingService")]} rows={4} /> : visibleProducts.map((entry) => {
        const scopes = [...new Set(entry.profile.actions.map((action) => action.scope))];
        return <Table.Row key={entry.profile.product}>
          <td data-label={t("product")}><Table.PrimaryAction
            ref={(node) => {
              if (node) productButtons.current.set(entry.profile.product, node);
              else productButtons.current.delete(entry.profile.product);
            }}
            onClick={() => open(entry)}
          >{entry.profile.product}</Table.PrimaryAction></td>
          <td data-label={t("actions")}>{entry.profile.actions.length}</td>
          <td data-label={t("scope")}><div className={styles.catalogBadges}>{scopes.map((scope) => <Badge status={scopeStatus(scope)} key={scope}>{t(`scopes.${scope}`)}</Badge>)}</div></td>
          <td data-label={t("callingService")}>{entry.profile.callingService}</td>
        </Table.Row>;
      })}</tbody>
    </Table> : null}
    {state.status === "ready" && !visibleProducts.length ? <EmptyState title={t("noProducts")} description={t("noProductsHint")} action={<Button variant="secondary" onClick={resetProducts}>{toolbarLabels.resetQuery}</Button>} /> : null}
    {state.status === "loading" || state.status === "ready" ? <Table.Footer><TablePagination page={currentProductPage} pages={productPages} pageSize={productPageSize} disabled={state.status === "loading"} onPageChange={setProductPage} onPageSizeChange={(size) => { setProductPageSize(size); setProductPage(1); }} labels={{ summary: t("page", { page: currentProductPage, pages: productPages }), pageSize: t("pageSize"), previous: t("previous"), next: t("next") }} /></Table.Footer> : null}
  </section>;
}

function CatalogNotice({ preview, publishingPreview }: { preview: boolean; publishingPreview: boolean }) {
  const t = useTranslations("AuthorizationProfileCatalog");
  const publishing = useTranslations("AuthorizationProfilePublishingPreview");
  if (!preview) return <p className={styles.catalogGuide}>{t("notice")}</p>;
  return <div className={styles.previewNotice}>
    <Badge status="warning">{t("mock")}</Badge>
    <span>{publishingPreview ? publishing("workspaceBoundary") : t("mockNotice")}</span>
  </div>;
}
