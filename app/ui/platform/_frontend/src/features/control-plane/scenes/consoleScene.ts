import type { ApplicationReadSnapshot } from "../domain/application";
import type { ExperienceApplicationDeploymentSnapshot, ExperienceApplicationTagSnapshot, ExperienceResource, ExperienceOperation, ExperiencePipeline, ExperienceServiceHealth } from "../domain/experience";
import type { Region, ServiceInstallation, ServiceOffering } from "../domain/resources";
import type { ConsoleSection, ServiceView } from "../domain/selection";

export type NavigationIconKind =
  | "policy"
  | "sso"
  | "key"
  | "sessions"
  | "users"
  | "settings"
  | "tenants"
  | "overview"
  | "messages"
  | "resources"
  | "operations"
  | "catalog"
  | "quota"
  | "installation"
  | "region"
  | "pipeline"
  | "observability"
  | "audit"
  | "access";
export type ExperienceIconKind = "foundation" | "paas" | "devops" | "observability" | "security";
export type SceneStatus = "neutral" | "info" | "success" | "warning" | "danger";

export type ProductRailItemScene = {
  id: "managed-services" | "audit" | "iam";
  href: string;
  selected: boolean;
};

export type ConsoleNavigationItemScene = {
  id: string;
  messageKey: import("./serviceDirectory").ServicePageId | ConsoleSection;
  href: string;
  icon: NavigationIconKind;
  selected: boolean;
  count?: number;
  group?: "identity" | "authorization" | "identityProviders" | "security" | "administration";
};

export type MetricScene = {
  id: "offerings" | "quota" | "services" | "regions" | "all-resources" | "healthy-resources" | "active-operations" | "active-alerts" | "pipeline-success" | "pipeline-running" | "lead-time" | "deployment-frequency" | "service-health" | "availability" | "alert-firing" | "ingestion";
  value: number;
  href?: string;
  detailCount?: number;
  detailHref?: string;
  status: SceneStatus;
};

export type UnifiedResourceScene = ExperienceResource & { status: SceneStatus };

export type OperationScene = ExperienceOperation & { status: SceneStatus };

export type PipelineScene = ExperiencePipeline & { status: SceneStatus };

export type ServiceHealthScene = ExperienceServiceHealth & { status: SceneStatus };

export type AlertScene = {
  id: string;
  title: string;
  serviceName: string;
  severity: import("../domain/experience").ExperienceAlertSeverity;
  status: SceneStatus;
  state: import("../domain/experience").ExperienceAlert["state"];
  startedAt: string;
  owner: string;
};

export type ConsoleScopeScene = {
  organization: { id: string; name: string };
  regions: Array<{ id: string; name: string }>;
};

export type ConsoleMessageScene = {
  id: string;
  category: "alert" | "operation" | "platform";
  title: string;
  description: string;
  createdAt: string;
  status: SceneStatus;
  result?: "SUCCEEDED" | "FAILED";
  href?: string;
};

export type GlobalSearchResultScene = {
  id: string;
  label: string;
  description: string;
  href: string;
  category: "page" | "product" | "resource";
  icon: ExperienceIconKind;
  keywords?: readonly string[];
};

export type OfferingScene = {
  id: string;
  serviceId: ServiceOffering["service"]["id"];
  name: string;
  description: string;
  engine: string;
  version: string;
  available: boolean;
  shapeCount: number;
  shapeSummary: string;
};

export type EntitlementScene = {
  id: string;
  offeringName: string;
  shapeName: string;
  resources: Region["capacity"] | null;
  purchased: number;
  inUse: number;
  available: number;
  activatedAt: string;
};

export type InstallationScene = {
  id: string;
  name: string;
  offeringId: string;
  engine: string;
  regionName: string;
  phase: ServiceInstallation["phase"];
  status: SceneStatus;
  endpoint: string | null;
  operationId: string;
  operationKind: ServiceInstallation["operation"]["kind"];
  safeFailureCode: string | null;
  resourceVersion: number;
  createdAt: string;
  observedAt: string;
};

export type RegionScene = {
  id: string;
  name: string;
  profile: Region["profile"];
  state: Region["state"];
  status: SceneStatus;
  capacity: Region["capacity"];
  inspectedAt: string | null;
};

export type QuotaOrderOptionScene = {
  offeringId: string;
  offeringName: string;
  shapes: Array<{
    id: string;
    label: string;
    resources: Region["capacity"];
  }>;
};

export type InstallationOrderOptionScene = {
  entitlementId: string;
  offeringId: string;
  engineVersion: string;
  label: string;
  available: number;
};

export type ConsoleContentScene =
  | {
      kind: "overview";
      metrics: MetricScene[];
      recentInstallations: InstallationScene[];
      offering: OfferingScene | null;
    }
  | {
      kind: "cloud-overview";
      regionCount: number;
      readyRegions: number;
      metrics: MetricScene[];
      resources: UnifiedResourceScene[];
      operations: OperationScene[];
      alerts: AlertScene[];
    }
  | { kind: "messages"; messages: ConsoleMessageScene[]; preview: boolean }
  | { kind: "resources"; directory: "all"; resources: UnifiedResourceScene[] }
  | {
      kind: "resources";
      directory: "applications";
      listing: "preview-fixture" | "unavailable";
      resources: UnifiedResourceScene[];
      readSnapshots: ApplicationReadSnapshot[];
      tagSnapshots: ExperienceApplicationTagSnapshot[];
      deploymentSnapshots: ExperienceApplicationDeploymentSnapshot[];
    }
  | { kind: "operations"; operations: OperationScene[] }
  | { kind: "devops"; view?: ServiceView; metrics: MetricScene[]; pipelines: PipelineScene[] }
  | { kind: "observability"; view?: ServiceView; metrics: MetricScene[]; services: ServiceHealthScene[]; alerts: AlertScene[] }
  | {
      kind: "managed-product";
      productId: import("../domain/managedServiceProduct").ManagedServiceProductId;
      offering: OfferingScene | null;
      purchasedQuota: number;
      availableQuota: number;
      instanceCount: number;
      readyInstanceCount: number;
    }
  | { kind: "catalog"; offerings: OfferingScene[] }
  | { kind: "product-specifications"; offerings: Pick<ServiceOffering, "id" | "displayName" | "engineVersion" | "quotaShapes">[] }
  | { kind: "quotas"; entitlements: EntitlementScene[] }
  | { kind: "installations"; installations: InstallationScene[] }
  | { kind: "regions"; regions: RegionScene[] }
  | { kind: "logs"; view?: ServiceView; data: import("../domain/experience").ExperienceLogs | null }
  | { kind: "audit" }
  | { kind: "access"; view: import("@/features/auth/domain/accounts").AccountAccessView };

export type ConsoleWorkspaceScene =
  | {
      kind: "quota-order";
      options: QuotaOrderOptionScene[];
    }
  | {
      kind: "installation-order";
      entitlementOptions: InstallationOrderOptionScene[];
      regionOptions: Array<{ id: string; label: string }>;
      elasticsearchOptions: Array<{ id: string; label: string; resourceVersion: number; engineVersion: string; regionId: string }>;
    }
  | {
      kind: "platform-status";
      readyRegions: number;
      activeOperations: number;
      serviceCount: number;
    }
  | null;

export type ConsoleScene = {
  section: ConsoleSection;
  productId: import("./serviceDirectory").WorkspaceId | "console" | "managed-services";
  preview: boolean;
  scope: ConsoleScopeScene | null;
  search: Array<GlobalSearchResultScene & { resourceKind: import("../domain/experience").ExperienceResource["kind"] }>;
  messages: ConsoleMessageScene[];
  activeOperationCount: number;
  rail: ProductRailItemScene[];
  navigation: ConsoleNavigationItemScene[];
  content: ConsoleContentScene;
  workspace: ConsoleWorkspaceScene;
};

// Route-known presentation is independent of resource readiness. It cannot
// provide rows, totals, mutation options or authorization decisions.
export type ConsoleFrameScene = Omit<ConsoleScene, "content" | "workspace">;
