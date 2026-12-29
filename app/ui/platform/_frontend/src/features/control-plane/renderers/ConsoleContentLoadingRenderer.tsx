"use client";

import { useTranslations } from "next-intl";
import { Card, Statistic, ContentLayout, LoadingFeedback, Skeleton, TableSkeleton, Typography, CardGridSkeleton, ChartSkeleton, RegionSpinner, type TableCellShape } from "@ui/xiak";
import type { ControlPlaneRouteSelection } from "../domain/selection";
import type { ManagedServiceProductId } from "../domain/managedServiceProduct";
import styles from "./ConsoleContentLoadingRenderer.module.css";

function DataPanel({ description, label, title, rows = 3, labels, columns, chart, count }: {
  description?: string; label?: string; title: string; rows?: number;
  labels?: string[]; columns?: TableCellShape[]; chart?: boolean; count?: boolean;
}) {
  return <Card variant="plain" aria-label={title}>
    <Card.Header>
      <div>
        <Typography.Title as="h2" level={3}>{title}</Typography.Title>
        {description ? <Typography.Text tone="muted">{description}</Typography.Text> : null}
      </div>
      {count && <Skeleton shape="badge" className={styles.count} />}
    </Card.Header>
    {chart && label ? <LoadingFeedback label={label}><div className={styles.plot}><ChartSkeleton /></div></LoadingFeedback>
      : columns ? <TableSkeleton header={false} label={label} rows={rows} columns={columns} labels={labels} />
      : <Card.Loading rows={rows} label={label} />}
  </Card>;
}

function CloudOverviewLoading({ label }: { label: string }) {
  const cloud = useTranslations("CloudExperience");
  const directory = useTranslations("ServiceDirectory");
  return (
    <div className={styles.stack}>
      <ContentLayout.Intro title={cloud("welcome")} eyebrow={cloud("welcomeEyebrow")} />
      <LoadingFeedback label={label}>
        <div aria-hidden="true" className={styles.dashboardPlaceholder}>
          <Statistic.Group label={cloud("welcome")}>
            {Array.from({ length: 4 }, (_, index) => (
              <Card variant="plain" key={index}>
                <Card.Body className={styles.metricPlaceholder}>
                  <Skeleton className={styles.metricLabel} />
                  <Skeleton className={styles.metricValue} />
                  <Skeleton className={styles.metricHint} />
                </Card.Body>
              </Card>
            ))}
          </Statistic.Group>
          <ContentLayout>
            <ContentLayout.Main>
              <DataPanel description={directory("commonHint")} title={directory("common")} />
              <DataPanel description={cloud("recentResourcesHint")} rows={4} title={cloud("recentResources")}
                labels={[cloud("resource"), cloud("product"), cloud("region"), cloud("state"), cloud("updated")]}
                columns={["identity", "text", "text", "status", "date"]} />
            </ContentLayout.Main>
            <ContentLayout.Aside>
              <DataPanel description={cloud("attentionHint")} rows={2} title={cloud("attention")} />
              <Card variant="plain">
                <Card.Body className={styles.readinessPlaceholder}>
                  <Skeleton className={styles.metricLabel} />
                  <Skeleton className={styles.metricValue} />
                  <Skeleton className={styles.metricHint} />
                </Card.Body>
              </Card>
            </ContentLayout.Aside>
          </ContentLayout>
        </div>
      </LoadingFeedback>
    </div>
  );
}

function ManagedProductLoading({ label, product }: { label: string; product: ManagedServiceProductId }) {
  const directory = useTranslations("ServiceDirectory");
  const managed = useTranslations("ManagedService");
  return (
    <div className={styles.stack}>
      <ContentLayout.Intro title={directory(`services.${product}.name`)} eyebrow={managed("managedCloudService")}
        description={directory(`services.${product}.description`)} />
      <DataPanel description={managed("productDataLoadingHint")} label={label} title={managed("productData")} />
    </div>
  );
}

// Route identity and stable page chrome render synchronously. Only the region
// whose rows/cards still depend on a provider uses delayed placeholder paint.
export function ConsoleContentLoadingRenderer({ experience = false, label, selection }: { experience?: boolean; label: string; selection: ControlPlaneRouteSelection }) {
  const managed = useTranslations("ManagedService");
  const cloud = useTranslations("CloudExperience");
  const logs = useTranslations("LogService");
  const audit = useTranslations("AuditService");
  const navigation = useTranslations("ServiceNavigation");
  const { section, view, product } = selection;

  if (product && view === "specifications") return <Card variant="plain">
    <Card.Header>
      <Typography.Title as="h2" level={3}><Skeleton className={styles.offering} /></Typography.Title>
      <Typography.Text tone="muted">{managed("engineVersion")}</Typography.Text>
    </Card.Header>
    <TableSkeleton header={false} label={label} labels={[managed("specificationName"), "CPU", managed("memory"), managed("storage")]}
      columns={["identity", "number", "number", "number"]} />
  </Card>;
  if (product && section === "catalog") return <ManagedProductLoading label={label} product={product} />;

  const instances = {
    labels: [managed("instance"), managed("status"), managed("observed"), managed("region"), managed("endpoint")],
    columns: ["identity", "status", "date", "text", "text"] as TableCellShape[]
  };
  if (section === "installations") {
    return <DataPanel description={managed("installationProgressHint")} label={label} title={managed("organizationInstances")} {...instances} rows={5} count />;
  }
  if (section === "applications") {
    return <DataPanel description={cloud(experience ? "applicationDirectory.previewHint" : "applicationDirectory.liveHint")} label={label} title={cloud("applicationDirectory.title")}
      labels={[cloud("applicationDirectory.columns.application"), cloud("applicationDirectory.columns.version"), cloud("applicationDirectory.columns.labels"), cloud("applicationDirectory.columns.updated")]}
      columns={["identity", "number", "number", "date"]} rows={4} />;
  }
  if (section === "resources") {
    return <DataPanel label={label} title={cloud("resourceTable")}
      labels={[cloud("resource"), cloud("product"), cloud("project"), cloud("region"), cloud("state"), cloud("updated")]}
      columns={["identity", "text", "text", "text", "status", "date"]} rows={5} />;
  }
  if (section === "operations") {
    return <DataPanel label={label} title={navigation("items.operations.label")} />;
  }
  if (section === "messages") {
    return <Card variant="plain" aria-label={navigation("items.messages.label")}><RegionSpinner label={label} /></Card>;
  }
  if (section === "devops") {
    if (view === "environments") return <section aria-label={cloud("deliveryEnvironments")}><TableSkeleton header={false} label={label}
      labels={[cloud("environment"), cloud("latestPipeline"), cloud("state"), cloud("triggered")]} columns={["identity", "text", "status", "date"]} /></section>;
    return <DataPanel description={cloud("pipelinesHint")} label={label} title={cloud("recentPipelines")}
      labels={[cloud("pipeline"), cloud("code"), cloud("environment"), cloud("state"), cloud("duration"), cloud("triggered")]}
      columns={["identity", "identity", "text", "status", "number", "date"]} />;
  }
  if (section === "observability") {
    const alerts = view === "alerts";
    return <DataPanel description={cloud(alerts ? "alertsHint" : "serviceHealthHint")} label={label} title={cloud(alerts ? "currentAlerts" : "serviceHealth")} chart={!alerts} />;
  }
  if (section === "logs") {
    if (view === "topics" || view === "collection") {
      const collection = view === "collection";
      return <DataPanel description={logs(collection ? "collectionHint" : "topicsHint")} label={label} title={logs(collection ? "collectionTitle" : "topicsTitle")}
        labels={[logs("topic"), logs(collection ? "source" : "retention"), logs(collection ? "path" : "stored"), logs(collection ? "nodes" : "region"), logs("status")]}
        columns={["identity", "text", "text", collection ? "number" : "text", "status"]} />;
    }
    if (view === "search") return <Card variant="plain" aria-label={navigation("items.search.label")}><Card.Loading label={label} rows={5} /></Card>;
    return <div className={styles.stack}>
      <ContentLayout.Intro title={logs("overviewTitle")} description={logs("overviewHint")} />
      <DataPanel description={logs("recentHint")} label={label} title={logs("recent")} />
    </div>;
  }
  if (section === "audit") return <DataPanel description={navigation("items.audit.hint")} label={label} title={navigation("items.audit.label")}
    labels={[audit("columns.action"), audit("columns.actor"), audit("columns.target"), audit("columns.result")]}
    columns={["identity", "identity", "identity", "status"]} rows={6} />;
  if (section === "quotas") return <section aria-label={navigation("items.quotas.label")}><CardGridSkeleton label={label} /></section>;
  if (section === "catalog") return <section aria-label={navigation("items.catalog.label")}>
    <div className={styles.catalogHelp}><Skeleton /></div>
    <TableSkeleton header={false} label={label} rows={5}
    labels={[managed("product"), managed("engineVersion"), managed("status"), managed("availableShapes"), managed("catalogActions")]}
    columns={["identity", "text", "status", "number", "action"]} /></section>;
  if (section === "regions") return <section aria-label={navigation("items.regions.label")}><TableSkeleton header={false} label={label} rows={3}
    labels={[managed("region"), managed("status"), managed("capacity"), managed("lastInspection")]}
    columns={["identity", "status", "number", "date"]} /></section>;
  if (section === "overview") return experience ? <CloudOverviewLoading label={label} /> : <DataPanel description={managed("recentHint")} label={label} title={managed("recentInstances")} {...instances} rows={4} />;
  return <Card variant="plain" aria-label={navigation(`items.${view ?? section}.label`)}><RegionSpinner label={label} /></Card>;
}
