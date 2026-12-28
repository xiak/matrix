"use client";

import { Suspense, useEffect, useLayoutEffect, useId, useMemo, useRef, useState, type ReactNode } from "react";
import { ConsoleLink as Link } from "../routes/ConsoleNavigation";
import { useFormatter, useTranslations } from "next-intl";
import { useSearchParams } from "next/navigation";
import {
  ArrowLeft,
  ArrowRight,
  CheckCircle2,
  ChevronDown,
  CloudCog,
  Database,
  Server,
} from "lucide-react";
import { Alert, HelpDisclosure, Table, TablePagination, useCursorPagination, type CursorPosition, useTableHistory, TableToolbar, EmptyState, Badge, Button, Card, FormField, LoadingFeedback, Progress, Select, Skeleton, ContentLayout, ContentPage, Typography, LoadingNotice } from "@ui/xiak";
import { useTableToolbarLabels } from "@/i18n/useTableToolbarLabels";
import type {
  AlertScene,
  ConsoleContentScene,
  OperationScene,
  UnifiedResourceScene
} from "../scenes/consoleScene";
import { CommonServiceLinks } from "./ServiceDirectory";
import { useConsoleUiStore } from "../application/consoleUiStore";
import styles from "./ExperienceContentRenderer.module.css";
import { ConsoleMetrics } from "./ConsoleMetrics";
import { isHealthyResource } from "../domain/experience";
import { hrefInRegion } from "../domain/selection";
import { replaceDirectoryQuery, useDirectoryQuery, DirectoryScope } from "../routes/ConsoleNavigation";
import { useConsoleFormat } from "./useConsoleFormat";
import { ApplicationTagManagement } from "./ApplicationTagManagement";
import { ApplicationDeploymentManagement } from "./ApplicationDeploymentManagement";
import { useControlPlane } from "../application/ControlPlaneProvider";
import type {
  ApplicationDirectoryLoad,
  ApplicationDirectoryPage,
  ApplicationReadLoad,
  ApplicationReadSnapshot
} from "../domain/application";

export type ResourceScope = {
  regionId: string;
};

function inRegion(resource: UnifiedResourceScene, scope?: ResourceScope) {
  return !scope || scope.regionId === "all" || resource.regionId === scope.regionId || resource.regionId === "all";
}

function ResourceTable({ resources, scope, compact = false, empty }: {
  empty?: ReactNode;
  resources: UnifiedResourceScene[];
  scope?: ResourceScope;
  compact?: boolean;
}) {
  const t = useTranslations("CloudExperience");
  const scopeMessages = useTranslations("RegionScope");
  const resourceKinds = useTranslations("GlobalSearch.resourceKinds");
  const collection = useTranslations("Collection");
  const format = useConsoleFormat();
  const scoped = resources.filter((resource) => inRegion(resource, scope));
  return (
    <Table compact={compact ? ["main", "detail", "summary", "status", "detail"] : ["main", "detail", "detail", "summary", "status", "detail"]} aria-label={t("resourceTable")} mobileLayout="grid" empty={!scoped.length &&
      (empty ?? <EmptyState title={scopeMessages("emptyTitle")} description={scopeMessages("emptyHint")} />)}>
      <thead>
          <Table.Row header>
            <th scope="col">{t("resource")}</th><th scope="col">{t("product")}</th>{compact ? null : <th scope="col">{t("project")}</th>}<th scope="col">{t("region")}</th><th scope="col">{t("state")}</th><th scope="col">{t("updated")}</th>
          </Table.Row>
        </thead>
        <tbody>
          {scoped.map((resource) => (
            <Table.Row key={resource.id} detailLabel={collection("rowDetails", { name: resource.name })}>
              <td><Link className={styles.resourceLink} href={resource.href}>{resource.name}</Link><small><span data-fold-at="compact">{resource.id} · </span>{resourceKinds(resource.kind)}</small></td>
              <td data-label={t("product")}>{resource.productName}<Table.Compact><small>{resource.id}</small></Table.Compact></td>
              {compact ? null : <td data-label={t("project")}>{resource.projectName}</td>}
              <td data-label={t("region")}>{resource.regionId === "all" ? t("globalRegion") : resource.regionName}</td>
              <td data-label={t("state")}><Badge status={resource.status}>{t(`resourceStates.${resource.state}`)}</Badge></td>
              <td data-label={t("updated")}>{format.timestamp(resource.updatedAt)}</td>
            </Table.Row>
          ))}
        </tbody>
      </Table>
  );
}

function OperationSummary({ operation }: { operation: OperationScene }) {
  const t = useTranslations("CloudExperience");
  const format = useConsoleFormat();
  return (
    <div className={styles.operationMain}>
      <div className={styles.operationHeading}>
        <div><strong>{operation.action}</strong><span>{operation.target}</span></div>
        <Badge status={operation.status}>{t(`operationStates.${operation.state}`)}</Badge>
      </div>
      {operation.status === "info" ? <Progress aria-label={t("progressLabel", { name: operation.action })} max={100} value={operation.progress} /> : null}
      <div className={styles.operationMeta}>
        <span>{operation.productName}</span><span>{t(`subjectTypes.${operation.actor.type}`)} · {operation.actor.id}</span><span>{format.timestamp(operation.startedAt)}</span>
      </div>
    </div>
  );
}

function OperationCredential({ operation }: { operation: OperationScene }) {
  const t = useTranslations("CloudExperience");
  if (operation.actor.accessKeyId) return <>{t("accessKeyCredential")} · <Typography.Code>{operation.actor.accessKeyId}</Typography.Code></>;
  if (operation.actor.roleSession) return <>{t("roleSessionCredential")} · <Typography.Code>{operation.actor.roleSession.sessionId}</Typography.Code></>;
  return <>{t("credentialNotRecorded")}</>;
}

function OperationSessionSource({ operation }: { operation: OperationScene }) {
  const t = useTranslations("CloudExperience");
  const session = operation.actor.roleSession;
  if (!session) return null;
  if (session.sourceUserId) return <>{t("subjectTypes.USER")} · <Typography.Code>{session.sourceUserId}</Typography.Code></>;
  if (session.sourceServicePrincipalId) return <>{t("subjectTypes.SERVICE_ACCOUNT")} · <Typography.Code>{session.sourceServicePrincipalId}</Typography.Code></>;
  return null;
}

function OperationList({ operations, compact = false }: { operations: OperationScene[]; compact?: boolean }) {
  const t = useTranslations("CloudExperience");
  const format = useConsoleFormat();
  if (operations.length === 0) {
    return <EmptyState title={t("operationsEmpty")} description={t("operationsEmptyHint")} />;
  }
  return (
    <div className={styles.operationList}>
      {operations.map((operation) => compact ? (
        <article className={styles.operationRow} key={operation.id}>
          <OperationSummary operation={operation} />
        </article>
      ) : (
        <details className={styles.operationRow} key={operation.id}>
          <summary aria-label={t("operationSummary", { name: `${operation.action} · ${operation.target} · ${t(`operationStates.${operation.state}`)}` })} className={styles.operationSummary}>
            <OperationSummary operation={operation} />
            <span className={styles.operationDetailCue}>{t("details")}<ChevronDown aria-hidden="true" /></span>
          </summary>
          <div className={styles.operationDetails}>
            <Alert status={operation.status === "danger" ? "danger" : operation.status === "success" ? "success" : "info"}>{t(`guidance.${operation.state}`)}</Alert>
            <Card.Facts layout="summary">
              <div><dt>{t("operationId")}</dt><dd><Typography.Code>{operation.id}</Typography.Code></dd></div>
              <div><dt>{t("progress")}</dt><dd>{format.number(operation.progress / 100, { style: "percent" })}</dd></div>
              <div><dt>{t("actor")}</dt><dd>{t(`subjectTypes.${operation.actor.type}`)} · <Typography.Code>{operation.actor.id}</Typography.Code></dd></div>
              <div><dt>{t("credentialAttribution")}</dt><dd><OperationCredential operation={operation} /></dd></div>
              {operation.actor.roleSession ? <div><dt>{t("sessionSource")}</dt><dd><OperationSessionSource operation={operation} /></dd></div> : null}
              <div><dt>{t("owningProduct")}</dt><dd>{operation.productName}</dd></div>
              <div><dt>{t("target")}</dt><dd>{operation.target}</dd></div>
              <div><dt>{t("started")}</dt><dd>{format.timestamp(operation.startedAt)}</dd></div>
            </Card.Facts>
          </div>
        </details>
      ))}
    </div>
  );
}

function AlertList({ alerts }: { alerts: AlertScene[] }) {
  const t = useTranslations("Notifications");
  const states = useTranslations("CloudExperience.alertStates");
  const format = useFormatter();
  if (alerts.length === 0) {
    return <EmptyState compact icon={<CheckCircle2 />} title={t("noAlerts")} />;
  }
  return (
    <div className={styles.alertList}>
      {alerts.map((alert) => (
        <article className={styles.alertRow} key={alert.id}>
          <div>
            <strong>{alert.title}</strong>
            <span>{alert.serviceName} · {alert.owner}</span>
            <span><span data-firing={alert.state === "FIRING"}>{states(alert.state)}</span> · <time dateTime={alert.startedAt}>{format.dateTime(new Date(alert.startedAt), { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", timeZoneName: "short" })}</time></span>
          </div>
          <Badge status={alert.status}>{t(`severities.${alert.severity}`)}</Badge>
        </article>
      ))}
    </div>
  );
}

function CloudOverview({ scene, scope }: {
  scene: Extract<ConsoleContentScene, { kind: "cloud-overview" }>;
  scope?: ResourceScope;
}) {
  const directory = useTranslations("ServiceDirectory");
  const t = useTranslations("CloudExperience");
  const setHeaderPanel = useConsoleUiStore((state) => state.setHeaderPanel);
  const ready = scene.regionCount > 0 && scene.readyRegions === scene.regionCount;
  const resources = scene.resources.filter((item) => inRegion(item, scope));
  const metrics = scope && scope.regionId !== "all" ? scene.metrics.map((metric) => {
    if (!metric.href) return metric;
    if (metric.id === "all-resources") return { ...metric, value: resources.length, detailCount: new Set(resources.map((item) => item.projectId).filter((id) => id !== "all")).size, href: hrefInRegion(metric.href, scope.regionId) };
    if (metric.id === "healthy-resources") return { ...metric, value: resources.filter(isHealthyResource).length, href: hrefInRegion(metric.href, scope.regionId) };
    return metric;
  }) : scene.metrics;
  return (
    <div className={styles.pageStack}>
      <ContentLayout.Intro title={t("welcome")} eyebrow={t("welcomeEyebrow")}
        description={<>{t("runningSummary", { count: scene.metrics.find((item) => item.id === "active-operations")?.value ?? 0 })} {t("pendingSummary", { count: scene.metrics.find((item) => item.id === "active-alerts")?.value ?? 0 })}</>}
        actions={<>
          <Button aria-haspopup="dialog" onClick={() => setHeaderPanel("catalog")}>{t("createResources")} <ArrowRight aria-hidden="true" /></Button>
          <Button asChild variant="secondary"><Link href={hrefInRegion("/console/resources/", scope?.regionId)}>{t("viewResources")}</Link></Button>
        </>} />
      <ConsoleMetrics metrics={metrics} />

      <ContentLayout>
        <ContentLayout.Main>
          <Card variant="plain">
            <Card.Header>
              <div><Typography.Title as="h2" level={3}>{directory("common")}</Typography.Title><Typography.Text tone="muted">{directory("commonHint")}</Typography.Text></div>
              <Button aria-haspopup="dialog" onClick={() => setHeaderPanel("catalog")} size="small" variant="ghost">{t("allProducts")} <ArrowRight aria-hidden="true" /></Button>
            </Card.Header>
            <Card.Body><CommonServiceLinks /></Card.Body>
          </Card>
          <Card variant="plain">
            <Card.Header>
              <div><Typography.Title as="h2" level={3}>{t("recentResources")}</Typography.Title><Typography.Text tone="muted">{t("recentResourcesHint")}</Typography.Text></div>
              <Link className={styles.textLink} href={hrefInRegion("/console/resources/", scope?.regionId)}>{t("resourceCenter")} <ArrowRight aria-hidden="true" /></Link>
            </Card.Header>
            <ResourceTable compact resources={resources.slice(0, 5)} />
          </Card>
        </ContentLayout.Main>
        <ContentLayout.Aside>
          <Card variant="plain">
            <Card.Header><div><Typography.Title as="h2" level={3}>{t("attention")}</Typography.Title><Typography.Text tone="muted">{t("attentionHint")}</Typography.Text></div></Card.Header>
            <Card.Body className={styles.attentionBody}>
              <AlertList alerts={scene.alerts} />
              <div className={styles.asideDivider} />
              <OperationList compact operations={scene.operations} />
            </Card.Body>
          </Card>
          <Card variant="plain" className={styles.readinessCard}>
            <Card.Body>
              <div className={styles.readinessTop}><span className={styles.readinessIcon}><CloudCog aria-hidden="true" /></span><Badge status={ready ? "success" : "warning"}>{t(ready ? "platformReady" : "platformAttention")}</Badge></div>
              <Typography.Title as="h3" level={3}><Link className={styles.resourceLink} href="/console/regions/">{t("regionCount", { count: scene.regionCount })}</Link></Typography.Title>
              <p><Link className={styles.textLink} href="/console/regions/?scope=ready">{t("regionsReadyHint", { count: scene.readyRegions })}</Link></p>
              <Link className={styles.textLink} href="/console/regions/">{t("viewRegionState")} <ArrowRight aria-hidden="true" /></Link>
            </Card.Body>
          </Card>
        </ContentLayout.Aside>
      </ContentLayout>
    </div>
  );
}

const resourcesSlot = Symbol("resource directory");
const operationsSlot = Symbol("operation directory");

function ResourceDirectory({ scene, scope }: {
  scene: Extract<ConsoleContentScene, { kind: "resources" }>;
  scope?: ResourceScope;
}) {
  const collection = useTranslations("Collection");
  const searchRef = useRef<HTMLInputElement>(null);
  const toolbarLabels = useTableToolbarLabels();
  const t = useTranslations("CloudExperience");
  const resourceKinds = useTranslations("GlobalSearch.resourceKinds");
  const history = useTableHistory<string>(resourcesSlot, scene.directory !== "applications", JSON.stringify([scene.directory, scope?.regionId]));
  const [query, setQuery] = useState(history.position ?? "");
  useLayoutEffect(() => history.remember(query), [history, query]);
  const healthy = useDirectoryQuery()?.get("scope") === "healthy" && scene.directory === "all";
  const metric = useTranslations("ConsoleMetrics.items");
  const resources = useMemo(() => {
    const normalized = query.trim().toLowerCase();
    return scene.resources.filter((item) => inRegion(item, scope) && (!healthy || isHealthyResource(item)) && (!normalized || [item.name, item.id, item.kind, resourceKinds(item.kind), t(`resourceStates.${item.state}`), item.productName, item.projectName, item.regionName]
      .some((value) => value.toLowerCase().includes(normalized))));
  }, [query, scene.resources, resourceKinds, t, scope, healthy]);
  if (scene.directory === "applications") return <PreviewApplicationDirectory page={{ items: scene.readSnapshots.map((snapshot) => snapshot.application), nextAfter: null }} />;
  return (
    <Card variant="plain">
      <TableToolbar labels={toolbarLabels} searchRef={searchRef} search={{ label: t("searchResources"), placeholder: t("resourcesPlaceholder"), value: query, onChange: setQuery }} status={t("resultCount", { count: resources.length })} />
      <DirectoryScope label={healthy ? metric("healthy-resources.label") : undefined}>
        <ResourceTable resources={resources} empty={query.trim() ? <EmptyState title={collection("noMatchingItems")}
          action={<Button variant="secondary" onClick={() => { setQuery(""); searchRef.current?.focus(); }}>{toolbarLabels.clearSearch}</Button>} /> :
          healthy ? collection("noMatchingItems") : undefined} />
      </DirectoryScope>
    </Card>
  );
}

type ApplicationReadOutcome = "ready" | "forbidden" | "unavailable";
type ApplicationReadView = ApplicationReadLoad | { status: "loading" };

const applicationReadOutcomes: ApplicationReadOutcome[] = ["ready", "forbidden", "unavailable"];
const applicationReadFactKeys = ["scope", "resourceVersion", "etag", "labels", "createdAt", "updatedAt"] as const;
const applicationReadFailureMessages = {
  invalid: "applicationRead.messages.invalid",
  expired: "applicationRead.messages.expired",
  forbidden: "applicationRead.messages.forbidden",
  notFound: "applicationRead.messages.notFound",
  unavailable: "applicationRead.messages.unavailable"
} as const;

function applicationReadBadge(status: ApplicationReadView["status"]) {
  if (status === "ready") return "success" as const;
  if (status === "loading") return "info" as const;
  if (status === "forbidden") return "danger" as const;
  return "warning" as const;
}

function ApplicationReadPanel({ resourceId, load, previewControls, onRetry, children }: {
  resourceId: string;
  load: ApplicationReadView;
  previewControls?: ReactNode;
  children?: ReactNode;
  onRetry?(): void;
}) {
  const t = useTranslations("CloudExperience");
  const format = useConsoleFormat();
  const heading = useRef<HTMLHeadingElement>(null);
  function focusTitle() {
    const title = heading.current;
    title?.focus({ preventScroll: true });
    title?.scrollIntoView?.({ block: "nearest", inline: "nearest" });
  }
  const snapshot: ApplicationReadSnapshot | undefined = load.status === "ready" ? load.snapshot : undefined;
  const application = snapshot?.application;
  const metadata = application?.metadata;
  const labelCount = Object.keys(metadata?.labels ?? {}).length;
  let body: ReactNode;
  if (load.status === "ready") {
    const readyMetadata = load.snapshot.application.metadata;
    body = <>
      <Card.Facts layout={children ? "rows" : "summary"}>
        <div><dt>{t("applicationRead.scope")}</dt><dd>{readyMetadata.scope.kind} · <code>{readyMetadata.scope.tenantId}</code></dd></div>
        <div><dt>{t("applicationRead.resourceVersion")}</dt><dd>{readyMetadata.resourceVersion}</dd></div>
        <div><dt>{t("applicationRead.etag")}</dt><dd><Table.Identifier value={load.snapshot.etag} /></dd></div>
        <div><dt>{t("applicationRead.labels")}</dt><dd>{t("applicationRead.labelCount", { count: labelCount })}</dd></div>
        <div><dt>{t("applicationRead.createdAt")}</dt><dd>{format.timestamp(readyMetadata.createdAt)}</dd></div>
        <div><dt>{t("applicationRead.updatedAt")}</dt><dd>{format.timestamp(readyMetadata.updatedAt)}</dd></div>
      </Card.Facts>
      <HelpDisclosure label={t("resourceAccessHelp")}>{t("applicationRead.boundary")}</HelpDisclosure>
    </>;
  } else if (load.status === "loading") {
    body = <div className={styles.applicationReadLoading}>
      <LoadingFeedback label={t("applicationRead.loading")}>
        <Card.Facts layout="summary" aria-hidden="true">
          {applicationReadFactKeys.map((key) => <div key={key}><dt>{t(`applicationRead.${key}`)}</dt><dd><Skeleton /></dd></div>)}
        </Card.Facts>
      </LoadingFeedback>
    </div>;
  } else {
    body = <div className={styles.applicationReadState}>
      <Alert status={load.status === "forbidden" ? "danger" : load.status === "notFound" ? "info" : "warning"}>{t(applicationReadFailureMessages[load.status])}</Alert>
      {load.status === "unavailable" && onRetry ? <Button type="button" variant="secondary" onClick={() => {
        focusTitle();
        onRetry();
      }}>{t("applicationRead.retry")}</Button> : null}
    </div>;
  }
  useEffect(focusTitle, [resourceId]);
  const information = <div className={styles.applicationReadBody}>{body}</div>;
  return <>
    <div className={styles.resourceIdentity}>
      <Button asChild size="small" variant="ghost" iconOnly>
        <Link href="/console/applications/" aria-label={t("backToApplications")} title={t("backToApplications")}><ArrowLeft aria-hidden="true" /></Link>
      </Button>
      <div>
        <div className={styles.identityLine}>
          <h2 id="application-resource-detail-title" ref={heading} tabIndex={-1}>{metadata?.name ?? t("applicationRead.title")}</h2>
          <Badge status={applicationReadBadge(load.status)}>{t(`applicationRead.states.${load.status}`)}</Badge>
        </div>
        <div className={styles.identityMeta}>
          <code>{resourceId}</code>
          <span>{application ? `${application.kind} · ${application.apiVersion}` : t(previewControls ? "applicationRead.previewEyebrow" : "applicationRead.liveEyebrow")}</span>
        </div>
      </div>
      {previewControls}
    </div>
    {children && load.status === "ready"
      ? <ContentPage.Detail information={{ title: t("applicationRead.title"), content: information }}>{children}</ContentPage.Detail>
      : information}
  </>;
}

function ApplicationResourceDetail({ resource, readSnapshot, tagSnapshot, deploymentSnapshot }: {
  resource: UnifiedResourceScene;
  readSnapshot: Extract<ConsoleContentScene, { kind: "resources"; directory: "applications" }>["readSnapshots"][number] | undefined;
  tagSnapshot: Extract<ConsoleContentScene, { kind: "resources"; directory: "applications" }>["tagSnapshots"][number] | undefined;
  deploymentSnapshot: Extract<ConsoleContentScene, { kind: "resources"; directory: "applications" }>["deploymentSnapshots"][number] | undefined;
}) {
  const t = useTranslations("CloudExperience");
  const scenarioId = useId();
  const [outcome, setOutcome] = useState<ApplicationReadOutcome>("ready");
  const effectiveOutcome: ApplicationReadOutcome = outcome === "ready" && !readSnapshot ? "unavailable" : outcome;
  const load: ApplicationReadView = effectiveOutcome === "ready" && readSnapshot
    ? { status: "ready", snapshot: readSnapshot }
    : { status: effectiveOutcome === "forbidden" ? "forbidden" : "unavailable" };
  const readable = load.status === "ready";
  return <section aria-labelledby="application-resource-detail-title" className={styles.resourceDetail}>
    <ApplicationReadPanel resourceId={resource.id} load={load} onRetry={readSnapshot ? () => setOutcome("ready") : undefined} previewControls={
      <HelpDisclosure className={styles.applicationScenario} label={`${t("applicationRead.tryOutcomes")} · ${t(`applicationRead.states.${effectiveOutcome}`)}`}>
        <FormField id={scenarioId} label={t("applicationRead.scenarioLabel")} hint={t("applicationRead.scenarioHint")}>
          <Select id={scenarioId} value={outcome} options={applicationReadOutcomes.map((value) => ({ value, label: t(`applicationRead.options.${value}`) }))} onValueChange={(value) => setOutcome(value as ApplicationReadOutcome)} />
        </FormField>
      </HelpDisclosure>}>
      {readable ? <>
        <ApplicationDeploymentManagement key={`${resource.id}:${deploymentSnapshot?.deployment.resourceVersion ?? "unavailable"}`} resource={resource} initialSnapshot={deploymentSnapshot} />
        <ApplicationTagManagement key={`${resource.id}:${tagSnapshot?.etag ?? "unavailable"}`} resource={resource} initialSnapshot={tagSnapshot} />
      </> : null}
    </ApplicationReadPanel>
  </section>;
}

function LiveApplicationResourceDetail({ resourceId }: { resourceId: string }) {
  const { readApplication } = useControlPlane();
  const [retryRevision, setRetryRevision] = useState(0);
  const [result, setResult] = useState<{
    reader: typeof readApplication;
    resourceId: string;
    retryRevision: number;
    load: ApplicationReadView;
  }>(() => ({ reader: readApplication, resourceId, retryRevision: -1, load: { status: "loading" } }));
  const load: ApplicationReadView = result.reader === readApplication && result.resourceId === resourceId && result.retryRevision === retryRevision
    ? result.load
    : { status: "loading" };
  const revision = useRef(0);
  useEffect(() => {
    let active = true;
    const current = ++revision.current;
    void readApplication(resourceId).then((next) => {
      if (active && revision.current === current) setResult({ reader: readApplication, resourceId, retryRevision, load: next });
    });
    return () => { active = false; };
  }, [readApplication, resourceId, retryRevision]);

  function retry() {
    setRetryRevision((value) => value + 1);
  }

  return <section aria-labelledby="application-resource-detail-title" className={styles.resourceDetail}>
    <ApplicationReadPanel resourceId={resourceId} load={load} onRetry={retry} />
  </section>;
}

type ApplicationDirectoryView = ApplicationDirectoryLoad | { status: "loading" };
type ApplicationDirectoryReader = ReturnType<typeof useControlPlane>["listApplications"];
type ApplicationDirectoryNavigation = {
  reader: ApplicationDirectoryReader;
  cursors: Array<string | undefined>;
  pageIndex: number;
  refreshRevision: number;
};

function initialApplicationDirectoryNavigation(reader: ApplicationDirectoryReader): ApplicationDirectoryNavigation {
  return { reader, cursors: [undefined], pageIndex: 0, refreshRevision: 0 };
}

const applicationDirectoryFailureMessages = {
  invalidCursor: "applicationDirectory.messages.invalidCursor",
  expired: "applicationDirectory.messages.expired",
  forbidden: "applicationDirectory.messages.forbidden",
  unavailable: "applicationDirectory.messages.unavailable"
} as const;

const applicationSlot = Symbol("applications");
const previewSlot = Symbol("preview applications");
type ApplicationPosition = Pick<ApplicationDirectoryNavigation, "pageIndex" | "cursors"> & CursorPosition;
function applicationRows(items: ApplicationDirectoryPage["items"]) {
  return items.map(({ metadata: { id, name, resourceVersion, updatedAt, labels } }) =>
    ({ id, name, resourceVersion, updatedAt, labelCount: Object.keys(labels ?? {}).length }));
}
type ApplicationRows = ReturnType<typeof applicationRows>;
function useApplicationVisit(active: boolean) {
  return useTableHistory<ApplicationPosition, ApplicationRows>(applicationSlot, active);
}

function ApplicationDirectoryTable({ items, empty, restoring }: { items?: ApplicationRows; empty?: ReactNode; restoring?: boolean }) {
  const t = useTranslations("CloudExperience");
  const format = useConsoleFormat();
  const labels = [t("applicationDirectory.columns.application"), t("applicationDirectory.columns.version"),
    t("applicationDirectory.columns.labels"), t("applicationDirectory.columns.updated")];
  return <Table compact={["main", "value", "detail", "detail"]} empty={items?.length === 0 && empty} aria-busy={!items || restoring || undefined} aria-label={t("applicationDirectory.table")} mobileLayout="grid">
    {!items && <caption className={styles.readCaption}><LoadingNotice label={t("applicationDirectory.loading")} /></caption>}
    <Table.Head labels={labels} />
    <tbody inert={restoring || undefined}>{!items ? <Table.LoadingRows columns={["identity", "number", "number", "date"]} rows={4} labels={labels} /> : items.map((metadata) => {
      return <Table.Row key={metadata.id}>
        <td data-label={t("applicationDirectory.columns.application")}><Table.PrimaryAction asChild><Link href={`/console/applications/?resource=${encodeURIComponent(metadata.id)}`}>{metadata.name}</Link></Table.PrimaryAction><small><code>{metadata.id}</code></small></td>
        <td data-label={t("applicationDirectory.columns.version")}>v{metadata.resourceVersion}</td>
        <td data-label={t("applicationDirectory.columns.labels")}>{t("applicationRead.labelCount", { count: metadata.labelCount })}</td>
        <td data-label={t("applicationDirectory.columns.updated")}>{format.timestamp(metadata.updatedAt)}</td>
      </Table.Row>;
    })}</tbody>
  </Table>;
}

function PreviewApplicationDirectory({ page }: { page: ApplicationDirectoryPage }) {
  const collection = useTranslations("Collection");
  const visit = useTableHistory<CursorPosition>(previewSlot);
  const pager = useCursorPagination({ index: 0, first() {}, initial: visit.position });
  const pagination = pager.paginate(page.items);
  useLayoutEffect(() => visit.remember({ pageSize: pager.pageSize, offsets: pager.offsets }), [pager.offsets, pager.pageSize, visit]);
  const t = useTranslations("CloudExperience");
  return <Card variant="plain" aria-labelledby="application-directory-title">
    <Card.Header description={t("applicationDirectory.previewHint")}
      actions={<HelpDisclosure label={t("applicationDirectory.help")}>{t("applicationDirectory.previewBoundary")}</HelpDisclosure>}>
      <Typography.Title as="h2" id="application-directory-title" level={3}>{t("applicationDirectory.title")}</Typography.Title>
      <Badge status="info">{t("applicationDirectory.previewBadge")}</Badge>
    </Card.Header>
    <Card.Body>
      <ApplicationDirectoryTable items={applicationRows(pagination.rows)}
        empty={<EmptyState title={t("applicationDirectory.emptyTitle")} description={t("applicationDirectory.previewEmptyHint")} />} />
    </Card.Body>
    <Table.Footer note={t("applicationDirectory.previewCursorBoundary")}><TablePagination {...pagination.controls}
      labels={{ summary: pagination.last ? collection("page", { page: pagination.page }) : t("applicationDirectory.previewWindow"),
        pageSize: collection("pageSize"), previous: collection("previous"), next: collection("next") }} /></Table.Footer>
  </Card>;
}

function LiveApplicationDirectory({ load, pageIndex, cursors, history, restoring, onPrevious, onNext, onRetry, onRestart }: {
  cursors: ApplicationPosition["cursors"];
  history: ReturnType<typeof useApplicationVisit>;
  restoring: boolean;
  load: ApplicationDirectoryView;
  pageIndex: number;
  onPrevious(): void;
  onNext(cursor: string): void;
  onRetry(): void;
  onRestart(): void;
}) {
  const t = useTranslations("CloudExperience");
  const ready = load.status === "ready" ? load.page : null;
  const collection = useTranslations("Collection");
  const pager = useCursorPagination({
    initial: history.position,
    index: pageIndex, previous: onPrevious, first: onRestart,
    next: ready?.nextAfter ? () => onNext(ready.nextAfter!) : undefined
  });
  const saved = restoring && load.status === "loading" ? history.display : undefined;
  const pagination = pager.paginate(ready ? applicationRows(ready.items) : saved ?? []);
  useLayoutEffect(() => {
    if (ready) history.remember({ cursors, pageIndex, offsets: pager.offsets, pageSize: pager.pageSize }, applicationRows(ready.items));
    else if (load.status !== "loading") history.forget();
  }, [cursors, history, load.status, pageIndex, pager.offsets, pager.pageSize, ready]);
  const status = saved ? "success" : load.status === "loading" ? "info" : load.status === "ready" ? "success" : load.status === "forbidden" ? "danger" : "warning";
  const badge = saved || load.status === "ready" ? "ready" : load.status;
  let content: ReactNode;
  if (load.status === "loading") {
    content = <ApplicationDirectoryTable items={saved ? pagination.rows : undefined} restoring={!!saved}
      empty={<EmptyState title={t("applicationDirectory.emptyTitle")} description={t("applicationDirectory.emptyHint")} />} />;
  } else if (load.status === "ready") {
    content = <ApplicationDirectoryTable items={pagination.rows} empty={<EmptyState
      title={t(load.page.nextAfter ? "applicationDirectory.emptyWindowTitle" : "applicationDirectory.emptyTitle")}
      description={t(load.page.nextAfter ? "applicationDirectory.emptyWindowHint" : "applicationDirectory.emptyHint")} />} />;
  } else {
    const feedback = <EmptyState
      title={t(`applicationDirectory.states.${load.status}`)}
      description={t(applicationDirectoryFailureMessages[load.status])}
      action={load.status === "invalidCursor"
        ? <Button type="button" variant="secondary" onClick={onRestart}>{t("applicationDirectory.restart")}</Button>
        : load.status === "unavailable" ? <Button type="button" variant="secondary" onClick={onRetry}>{t("applicationDirectory.retry")}</Button> : undefined}
    />;
    content = load.status === "forbidden" ? feedback : <ApplicationDirectoryTable items={[]} empty={feedback} />;
  }
  return <Card variant="plain" aria-labelledby="application-directory-title">
    <Card.Header description={t("applicationDirectory.liveHint")}
      actions={<HelpDisclosure label={t("applicationDirectory.help")}>{t("applicationDirectory.boundary")}</HelpDisclosure>}>
      <Typography.Title as="h2" id="application-directory-title" level={3}>{t("applicationDirectory.title")}</Typography.Title>
      <Badge status={status}>{t(`applicationDirectory.states.${badge}`)}</Badge>
    </Card.Header>
    <Card.Body>{content}</Card.Body>
    {load.status === "loading" || ready ? <Table.Footer note={<><span>{t("applicationDirectory.window", { page: pageIndex + 1 })}</span> · {t("applicationDirectory.cursorBoundary")}</>}>
      <TablePagination {...pagination.controls} disabled={load.status === "loading"} labels={{
        summary: collection("page", { page: pagination.page }),
        pageSize: collection("pageSize"),
        previous: pagination.offset ? collection("previous") : t("applicationDirectory.previous"),
        next: pagination.offset < pagination.last ? collection("next") : t("applicationDirectory.next")
      }} />
    </Table.Footer> : null}
  </Card>;
}

function LiveApplicationResources({ selectedId }: { selectedId: string | null }) {
  const { listApplications } = useControlPlane();
  const history = useApplicationVisit(!selectedId);
  const [navigation, setNavigation] = useState<ApplicationDirectoryNavigation>(() => ({
    ...initialApplicationDirectoryNavigation(listApplications), ...history.position
  }));
  const activeNavigation = navigation.reader === listApplications ? navigation : initialApplicationDirectoryNavigation(listApplications);
  const { cursors, pageIndex, refreshRevision } = activeNavigation;
  const [result, setResult] = useState<{
    reader: typeof listApplications;
    cursor: string | undefined;
    refreshRevision: number;
    load: ApplicationDirectoryView;
  }>(() => ({ reader: listApplications, cursor: undefined, refreshRevision: -1, load: { status: "loading" } }));
  const requestRevision = useRef(0);
  const completedRequest = useRef<{ reader: typeof listApplications; cursor: string | undefined; refreshRevision: number } | null>(null);
  const directoryTenant = useRef<{ reader: typeof listApplications; tenantId?: string }>({ reader: listApplications });
  const cursor = cursors[pageIndex];
  const load: ApplicationDirectoryView = result.reader === listApplications && result.cursor === cursor && result.refreshRevision === refreshRevision
    ? result.load
    : { status: "loading" };

  useEffect(() => {
    if (selectedId) return;
    const completed = completedRequest.current;
    if (completed?.reader === listApplications && completed.cursor === cursor && completed.refreshRevision === refreshRevision) return;
    if (directoryTenant.current.reader !== listApplications) directoryTenant.current = { reader: listApplications };
    let active = true;
    const revision = ++requestRevision.current;
    void listApplications(cursor).then((next) => {
      if (!active || requestRevision.current !== revision) return;
      let resolved: ApplicationDirectoryView = next;
      if (next.status === "ready" && next.page.items.length > 0) {
        const tenantId = next.page.items[0]!.metadata.scope.tenantId;
        if (directoryTenant.current.tenantId && directoryTenant.current.tenantId !== tenantId) {
          resolved = { status: "unavailable" };
        } else {
          directoryTenant.current = { reader: listApplications, tenantId };
        }
      }
      completedRequest.current = { reader: listApplications, cursor, refreshRevision };
      setResult({ reader: listApplications, cursor, refreshRevision, load: resolved });
    });
    return () => { active = false; };
  }, [cursor, listApplications, refreshRevision, selectedId]);

  if (selectedId) return <LiveApplicationResourceDetail key={selectedId} resourceId={selectedId} />;
  return <LiveApplicationDirectory load={load} pageIndex={pageIndex} cursors={cursors} history={history}
    restoring={result.refreshRevision === -1 && navigation.reader === listApplications && cursors === history.position?.cursors}
    onPrevious={() => setNavigation((current) => {
      const base = current.reader === listApplications ? current : initialApplicationDirectoryNavigation(listApplications);
      return { ...base, pageIndex: Math.max(0, base.pageIndex - 1) };
    })}
    onNext={(next) => setNavigation((current) => {
      const base = current.reader === listApplications ? current : initialApplicationDirectoryNavigation(listApplications);
      return { ...base, cursors: [...base.cursors.slice(0, base.pageIndex + 1), next], pageIndex: base.pageIndex + 1 };
    })}
    onRetry={() => setNavigation((current) => {
      const base = current.reader === listApplications ? current : initialApplicationDirectoryNavigation(listApplications);
      return { ...base, refreshRevision: base.refreshRevision + 1 };
    })}
    onRestart={() => {
      directoryTenant.current = { reader: listApplications };
      const base = navigation.reader === listApplications ? navigation : initialApplicationDirectoryNavigation(listApplications);
      setNavigation({ ...initialApplicationDirectoryNavigation(listApplications), refreshRevision: base.refreshRevision + 1 });
    }} />;
}

function Resources({ scene, scope }: {
  scene: Extract<ConsoleContentScene, { kind: "resources" }>;
  scope?: ResourceScope;
}) {
  const t = useTranslations("CloudExperience");
  const params = useSearchParams();
  const selectedId = scene.directory === "applications" ? params.get("resource") : null;
  if (scene.directory === "applications" && scene.listing === "unavailable") return <LiveApplicationResources selectedId={selectedId} />;
  if (!selectedId || scene.directory !== "applications") return <ResourceDirectory scene={scene} scope={scope} />;
  const selected = scene.resources.find((resource) => resource.id === selectedId);
  if (selected) return <ApplicationResourceDetail key={selected.id} resource={selected} readSnapshot={scene.readSnapshots.find((snapshot) => snapshot.application.metadata.id === selected.id)} tagSnapshot={scene.tagSnapshots.find((snapshot) => snapshot.resourceId === selected.id)} deploymentSnapshot={scene.deploymentSnapshots.find((snapshot) => snapshot.resourceId === selected.id)} />;
  return <Card><Card.Body><EmptyState title={t("resourceNotFound")} description={t("resourceNotFoundHint")} action={<Button asChild variant="secondary"><Link href="/console/applications/">{t("backToApplications")}</Link></Button>} /></Card.Body></Card>;
}

function Operations({ scene }: { scene: Extract<ConsoleContentScene, { kind: "operations" }> }) {
  const t = useTranslations("CloudExperience");
  const toolbarLabels = useTableToolbarLabels();
  const params = useDirectoryQuery();
  const requested = params?.get("state");
  const history = useTableHistory<{ query: string; status: string }>(operationsSlot);
  const [localQuery, setLocalQuery] = useState(history.position?.query ?? "");
  const query = requested ? params?.get("q") ?? "" : localQuery;
  function setQuery(value: string) {
    setLocalQuery(value);
    if (requested) replaceDirectoryQuery({ q: value || null });
  }
  const [localStatus, setLocalStatus] = useState(history.position?.status ?? "all");
  const status = requested && ["RUNNING", "FAILED", "SUCCEEDED", "all"].includes(requested) ? requested : localStatus;
  useLayoutEffect(() => history.remember({ query, status }), [history, query, status]);
  function setStatus(value: string) {
    setLocalStatus(value);
    if (requested) replaceDirectoryQuery({ state: value });
  }
  const operations = useMemo(() => {
    const normalized = query.trim().toLowerCase();
    return scene.operations.filter((operation) => (
      (status === "all" || operation.state === status) &&
      (!normalized || [operation.id, operation.action, operation.target, operation.productName, operation.actor.id, operation.actor.type,
        operation.actor.accessKeyId, operation.actor.roleSession?.sessionId, operation.actor.roleSession?.sourceUserId,
        operation.actor.roleSession?.sourceServicePrincipalId, t(`subjectTypes.${operation.actor.type}`), t(`operationStates.${operation.state}`)]
        .some((value) => value?.toLowerCase().includes(normalized)))
    ));
  }, [query, scene.operations, status, t]);

  return (
    <Card variant="plain">
      <TableToolbar labels={toolbarLabels} search={{ label: t("searchOperations"), placeholder: t("operationsPlaceholder"), value: query, onChange: setQuery }} filters={[{ id: "state", label: t("filterOperationState"), value: status, onChange: setStatus, options: [{ value: "all", label: t("allStates") }, ...(["RUNNING", "FAILED", "SUCCEEDED"] as const).map((state) => ({ value: state, label: t(`operationStates.${state}`) }))] }]} status={t("resultCount", { count: operations.length })} tools={<Link className={styles.textLink} href="/console/operations/?state=RUNNING">{t("runningCount", { count: scene.operations.filter((item) => item.state === "RUNNING").length })}</Link>} />
      <Card.Body>
        {operations.length || scene.operations.length === 0 ? <OperationList operations={operations} /> : <EmptyState title={t("noMatchingOperations")} description={t("noMatchingOperationsHint")} />}
      </Card.Body>
    </Card>
  );
}

function DevOps({ scene }: { scene: Extract<ConsoleContentScene, { kind: "devops" }> }) {
  const t = useTranslations("CloudExperience");
  const format = useConsoleFormat();
  const params = useDirectoryQuery();
  const scope = scene.view === "pipelines" ? params?.get("scope") : undefined;
  const runState = scope === "running" ? "RUNNING" : scope === "succeeded" ? "SUCCEEDED" : undefined;
  const environment = scene.view === "pipelines" ? params?.get("environment") : null;
  const recent = [...scene.pipelines].sort((a, b) => Date.parse(b.triggeredAt) - Date.parse(a.triggeredAt));
  const runs = recent.filter((item) => (!runState || item.state === runState) && (!environment || item.environment === environment));
  const byEnvironment = new Map<string, [typeof recent[number], ...typeof recent]>();
  for (const run of recent) {
    const previous = byEnvironment.get(run.environment);
    if (previous) previous.push(run);
    else byEnvironment.set(run.environment, [run]);
  }
  const environments = Array.from(byEnvironment, ([name, matching]) => {
    const failures = matching.filter((run) => run.state === "FAILED").length;
    const status = failures ? "warning" : matching.some((run) => run.state === "RUNNING") ? "info" : "success";
    return { name, count: matching.length, status, failures, latest: matching[0] } as const;
  });
  const collection = useTranslations("Collection");
  const noRuns = <EmptyState title={t("pipelinesEmpty")} description={t("pipelinesEmptyHint")} />;
  return (
    <div className={styles.pageStack}>
      {!scene.view ? <ConsoleMetrics metrics={scene.metrics} /> : null}
      {scene.view !== "environments" ? <Card variant="plain">
        <Card.Header>
          <div><Typography.Title as="h2" level={3}>{t("recentPipelines")}</Typography.Title><Typography.Text tone="muted">{t("pipelinesHint")}</Typography.Text></div>
          <span className={styles.headerHint}>{t("mockSnapshot")}</span>
        </Card.Header>
        <DirectoryScope label={runState ? t(`operationStates.${runState}`) : undefined}>
        <DirectoryScope label={environment || undefined} parameter="environment">
        <Table compact={["main", "detail", "summary", "status", "detail", "detail"]} aria-label={t("pipelinesTable")} mobileLayout="grid" empty={!runs.length && (runState || environment ? collection("noMatchingItems") : noRuns)}>
              <thead><Table.Row header><th scope="col">{t("pipeline")}</th><th scope="col">{t("code")}</th><th scope="col">{t("environment")}</th><th scope="col">{t("state")}</th><th scope="col">{t("duration")}</th><th scope="col">{t("triggered")}</th></Table.Row></thead>
              <tbody>{runs.map((pipeline) => (
                <Table.Row key={pipeline.id} detailLabel={collection("rowDetails", { name: pipeline.name })}>
                  <td><strong>{pipeline.name}</strong><small data-fold-at="compact">{pipeline.repository}</small></td>
                  <td data-label={t("code")}><strong><Table.Compact fallback={pipeline.branch}>{pipeline.repository}</Table.Compact></strong><small>{pipeline.commit}</small></td>
                  <td data-label={t("environment")}>{pipeline.environment}<Table.Compact> · {pipeline.branch}</Table.Compact></td><td data-label={t("state")}><Badge status={pipeline.status}>{t(`operationStates.${pipeline.state}`)}</Badge></td><td data-label={t("duration")}>{format.duration(pipeline.durationSeconds)}</td><td data-label={t("triggered")}>{format.timestamp(pipeline.triggeredAt)}</td>
                </Table.Row>
              ))}</tbody>
            </Table></DirectoryScope></DirectoryScope>
      </Card> : null}
      {scene.view !== "pipelines" ? <Card variant="plain">
        {!scene.view && <Card.Header><Typography.Title as="h2" level={3}>{t("deliveryEnvironments")}</Typography.Title></Card.Header>}
        <Table compact={["main", "detail", "status", "detail"]} aria-label={t("deliveryEnvironments")} mobileLayout="grid" empty={!environments.length && (scene.view ? noRuns : collection("noMatchingItems"))}>
          <thead><Table.Row header><th scope="col">{t("environment")}</th><th scope="col">{t("latestPipeline")}</th><th scope="col">{t("state")}</th><th scope="col">{t("triggered")}</th></Table.Row></thead>
          <tbody>{environments.map(({ name, count, latest, status, failures }) => (
            <Table.Row key={name}>
              <td><strong>{name}</strong><small><Link className={styles.textLink} href={`/console/devops/pipelines/?environment=${encodeURIComponent(name)}`}>{t("environmentRuns", { count })}</Link></small></td>
              <td data-label={t("latestPipeline")}>{latest.name}</td>
              <td data-label={t("state")}><Badge status={status}>{t(status === "success" ? "stable" : status === "info" ? "deploying" : "needsAttention")}</Badge>
                {failures > 0 && <small>{t("failedRuns", { count: failures })}</small>}
              </td>
              <td data-label={t("triggered")}>{format.timestamp(latest.triggeredAt)}</td>
            </Table.Row>
          ))}</tbody>
        </Table>
      </Card> : null}
    </div>
  );
}

function Trend({ values, label }: { values: number[]; label: string }) {
  if (!values.length) return null;
  const width = 180;
  const height = 48;
  const points = values.map((value, index) => `${(index / Math.max(1, values.length - 1)) * width},${height - (value / 100) * height}`).join(" ");
  return (
    <svg aria-label={label} className={styles.trend} preserveAspectRatio="none" role="img" viewBox={`0 0 ${width} ${height}`}>
      <polygon points={`0,${height} ${points} ${width},${height}`} fill="currentColor" opacity="0.08" />
      <polyline fill="none" points={points} vectorEffect="non-scaling-stroke" />
    </svg>
  );
}

function Observability({ scene }: { scene: Extract<ConsoleContentScene, { kind: "observability" }> }) {
  const t = useTranslations("CloudExperience");
  const format = useFormatter();
  const scope = useDirectoryQuery()?.get("scope");
  const firing = scope === "firing" && scene.view === "alerts";
  const degraded = scope === "degraded" && scene.view === "health";
  const services = degraded ? scene.services.filter((item) => item.state === "DEGRADED" || item.state === "FAILED") : scene.services;
  const metric = useTranslations("ConsoleMetrics.items");
  const displayedAlerts = firing ? scene.alerts.filter((item) => item.state === "FIRING") : scene.alerts;
  const health = <Card variant="plain">
            <Card.Header><div>{scene.view !== "health" && <Typography.Title as="h2" level={3}>{t("serviceHealth")}</Typography.Title>}<Typography.Text tone="muted">{t("serviceHealthHint")}</Typography.Text></div></Card.Header>
            <DirectoryScope label={degraded ? metric("service-health.hint", { count: services.length }) : undefined} empty={!services.length}>
            <Card.Body className={styles.healthList}>
              {scene.services.length === 0 ? <EmptyState title={t("healthEmpty")} description={t("healthEmptyHint")} /> : null}
              {services.map((service) => (
                <article className={styles.healthRow} data-status={service.status} key={service.id}>
                  <div className={styles.healthIdentity}><span className={styles.serviceIcon}><Server aria-hidden="true" /></span><div><strong>{service.name}</strong><span>{service.productName}</span></div></div>
                  <Trend label={t("healthTrend", { name: service.name })} values={service.trend} />
                  <dl className={styles.healthFacts}><div><dt>{t("availability")}</dt><dd>{format.number(service.availability, { style: "percent", maximumFractionDigits: 2 })}</dd></div><div><dt>{t("latency")}</dt><dd>{format.number(service.latencyMs)} ms</dd></div><div><dt>{t("errorRate")}</dt><dd>{format.number(service.errorRate, { style: "percent", maximumFractionDigits: 2 })}</dd></div></dl>
                  <Badge status={service.status}>{t(`resourceStates.${service.state}`)}</Badge>
                </article>
              ))}
            </Card.Body></DirectoryScope>
          </Card>;
  const alerts = <Card variant="plain">
            <Card.Header><div><Typography.Title as="h2" level={3}>{t("currentAlerts")}</Typography.Title><Typography.Text tone="muted">{t("alertsHint")}</Typography.Text></div></Card.Header>
            <DirectoryScope label={firing ? metric("alert-firing.label") : undefined} empty={!displayedAlerts.length}>
              <Card.Body><AlertList alerts={displayedAlerts} /></Card.Body></DirectoryScope>
          </Card>;
  if (scene.view === "health") return health;
  if (scene.view === "alerts") return alerts;
  return <div className={styles.pageStack}>
    <ConsoleMetrics metrics={scene.metrics} />
    <ContentLayout>
      <ContentLayout.Main>{health}</ContentLayout.Main>
      <ContentLayout.Aside>
        {alerts}
        {scene.services.length > 0 ? <Card variant="plain" className={styles.signalCard}><Card.Body><span className={styles.signalIcon}><Database aria-hidden="true" /></span><div><strong>{t("collectionHealthy")}</strong><span>{t("collectionHint")}</span></div><Badge status="success">{t("resourceStates.HEALTHY")}</Badge></Card.Body></Card> : null}
      </ContentLayout.Aside>
    </ContentLayout>
  </div>;
}

export function ExperienceContentRenderer({ scene, scope }: {
  scene: Extract<ConsoleContentScene, { kind: "cloud-overview" | "resources" | "operations" | "devops" | "observability" }>;
  scope?: ResourceScope;
}) {
  if (scene.kind === "cloud-overview") return <CloudOverview scene={scene} scope={scope} />;
  if (scene.kind === "resources") return <Suspense fallback={<ResourceDirectory scene={scene} scope={scope} />}><Resources scene={scene} scope={scope} /></Suspense>;
  if (scene.kind === "operations") return <Operations scene={scene} />;
  if (scene.kind === "devops") return <DevOps scene={scene} />;
  return <Observability scene={scene} />;
}
