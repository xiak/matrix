import { describe, expect, it } from "vitest";
import type { ControlPlaneSnapshot } from "../domain/resources";
import { previewExperienceSnapshot } from "../repositories/previewExperienceSnapshot";
import { buildConsoleFrame, buildConsoleScene } from "./buildConsoleScene";
import { consoleDestinations, serviceNavigation } from "./serviceDirectory";
import { consoleRouteHref, type ControlPlaneRouteSelection } from "../domain/selection";

const snapshot: ControlPlaneSnapshot = {
  offerings: [{
    id: "postgresql-18",
    service: { id: "postgresql", revision: 1, contentDigest: `sha256:${"1".repeat(64)}` },
    displayName: "PostgreSQL 18",
    description: "托管关系数据库",
    engineFamily: "PostgreSQL",
    engineVersion: "18",
    state: "AVAILABLE",
    quotaShapes: [{
      id: "development",
      displayName: "开发型",
      cpuMillicores: 1000,
      memoryMiB: 2048,
      storageGiB: 20
    }]
  }],
  regions: [{
    id: "local-primary",
    displayName: "本机主区域",
    profile: "LOCAL_MACHINE",
    state: "READY",
    inspectedAt: "2026-08-26T12:00:00Z",
    capacity: { cpuMillicores: 8000, memoryMiB: 16384, storageGiB: 500 }
  }],
  entitlements: [{
    id: "quota-postgres-dev",
    offeringId: "postgresql-18",
    quotaShapeId: "development",
    purchasedCount: 2,
    reservedCount: 0,
    consumedCount: 1,
    resourceVersion: 1,
    activatedAt: "2026-08-26T12:00:00Z"
  }],
  installations: [{
    id: "postgres-primary",
    name: "Primary database",
    offeringId: "postgresql-18",
    engineVersion: "18",
    quotaEntitlementId: "quota-postgres-dev",
    regionId: "local-primary",
    phase: "READY",
    endpoint: "postgres-primary.local:5432",
    credentialReference: "credential-postgres-primary",
    resourceVersion: 2,
    createdAt: "2026-08-26T12:00:00Z",
    operation: {
      id: "operation-postgres-primary",
      kind: "PROVISION",
      phase: "READY",
      safeFailureCode: null,
      observedAt: "2026-08-26T12:05:00Z"
    }
  }]
};

describe("buildConsoleScene", () => {
  it.each(consoleDestinations)("provides the $id destination frame without inventing data or mutation options", service => {
    const selection: ControlPlaneRouteSelection = serviceNavigation[service.id][0];
    expect(consoleRouteHref(selection)).toBe(service.href);
    const frame = buildConsoleFrame(selection, previewExperienceSnapshot);
    const { content, workspace, ...loadedFrame } = buildConsoleScene(selection.section, snapshot, previewExperienceSnapshot, selection.view, selection.product);
    expect(frame.productId).toBe(service.id);
    expect(frame).toEqual(loadedFrame);
    expect(frame).not.toHaveProperty("content", content);
    expect(frame).not.toHaveProperty("workspace", workspace);
  });

  it("does not turn a live pending read into an empty resource count or authorization result", () => {
    const frame = buildConsoleFrame({ section: "installations" });
    expect(frame.preview).toBe(false);
    expect(frame.navigation.every(item => item.count === undefined)).toBe(true);
    expect(frame).not.toHaveProperty("content");
    expect(frame).not.toHaveProperty("workspace");
  });

  it("switches service-local navigation and keeps features out of the global directory", () => {
    const logs = buildConsoleScene("logs", snapshot, previewExperienceSnapshot, "search");
    expect(logs.navigation.map((item) => item.id)).toEqual(["logs", "search", "topics", "collection"]);
    expect(logs.navigation.filter((item) => item.selected).map((item) => item.id)).toEqual(["search"]);
    expect(logs.content).toMatchObject({ kind: "logs", view: "search", data: { events: previewExperienceSnapshot.logs.events } });
    expect(buildConsoleScene("logs", snapshot).content).toMatchObject({ kind: "logs", data: null });
    const services = buildConsoleScene("installations", snapshot, previewExperienceSnapshot);
    expect(services.productId).toBe("managed-services");
    expect(services.navigation.map((item) => item.id)).toEqual(["catalog", "quotas", "installations"]);
    const monitoring = buildConsoleScene("observability", snapshot, previewExperienceSnapshot, "alerts");
    expect(monitoring.navigation.find((item) => item.selected)?.id).toBe("alerts");
  });

  it("keeps each managed product in its own workspace with its exact offering", () => {
    const productSnapshot: ControlPlaneSnapshot = {
      ...snapshot,
      offerings: [
        ...snapshot.offerings,
        { ...snapshot.offerings[0]!, id: "mysql-8.4", service: { id: "mysql", revision: 1, contentDigest: `sha256:${"2".repeat(64)}` }, displayName: "MySQL 8.4 LTS", engineFamily: "MySQL", engineVersion: "8.4" }
      ],
      entitlements: [
        ...snapshot.entitlements,
        { ...snapshot.entitlements[0]!, id: "quota-mysql", offeringId: "mysql-8.4" }
      ],
      installations: [
        ...snapshot.installations,
        { ...snapshot.installations[0]!, id: "mysql-primary", offeringId: "mysql-8.4", quotaEntitlementId: "quota-mysql", engineVersion: "8.4" }
      ]
    };
    const overview = buildConsoleScene("catalog", productSnapshot, previewExperienceSnapshot, undefined, "mysql");
    expect(overview.productId).toBe("mysql");
    expect(overview.navigation.map((item) => item.href)).toEqual([
      "/console/products/mysql/",
      "/console/products/mysql/specifications/",
      "/console/products/mysql/instances/",
      "/console/products/mysql/quotas/"
    ]);
    expect(overview.content).toMatchObject({
      kind: "managed-product",
      productId: "mysql",
      offering: { id: "mysql-8.4" },
      instanceCount: 1
    });
    const instances = buildConsoleScene("installations", productSnapshot, previewExperienceSnapshot, undefined, "mysql");
    expect(instances.content).toMatchObject({ kind: "installations", installations: [{ id: "mysql-primary" }] });
    for (const experience of [undefined, previewExperienceSnapshot]) {
      const specs = buildConsoleScene("catalog", productSnapshot, experience, "specifications", "mysql");
      expect(specs.content).toMatchObject({ kind: "product-specifications", offerings: [{ id: "mysql-8.4" }] });
      expect(specs.navigation.filter(page => page.selected).map(page => page.href)).toEqual(["/console/products/mysql/specifications/"]);
      expect(buildConsoleFrame({ section: "catalog" }, experience).productId).toBe("managed-services");
      expect(buildConsoleFrame({ section: "regions" }, experience).productId).toBe("regions");
    }
  });

  it("opens application hosting with only application resources", () => {
    const scene = buildConsoleScene("applications", snapshot, previewExperienceSnapshot);
    expect(scene.preview).toBe(true);
    expect(scene.content.kind).toBe("resources");
    if (scene.content.kind === "resources") {
      expect(scene.content.directory).toBe("applications");
      expect(scene.content.resources.map((resource) => resource.id)).toEqual(["app-checkout-api"]);
      expect(scene.content.resources[0]?.kind).toBe("APPLICATION");
      if (scene.content.directory === "applications") {
        expect(scene.content.listing).toBe("preview-fixture");
        expect(scene.content.readSnapshots).toEqual(previewExperienceSnapshot.applicationReadSnapshots);
        expect(scene.content.tagSnapshots).toEqual(previewExperienceSnapshot.applicationTagSnapshots);
        expect(scene.content.deploymentSnapshots).toEqual(previewExperienceSnapshot.applicationDeploymentSnapshots);
      }
    }
    expect(scene.navigation.find((item) => item.id === "applications")?.selected).toBe(true);
    const live = buildConsoleScene("applications", snapshot);
    expect(live.productId).toBe("applications");
    expect(live.navigation.map((item) => item.id)).toEqual(["applications"]);
    expect(live.navigation[0]?.selected).toBe(true);
    expect(live.rail.some((item) => item.selected)).toBe(false);
    expect(live.content).toEqual({ kind: "resources", directory: "applications", listing: "unavailable", resources: [], readSnapshots: [], tagSnapshots: [], deploymentSnapshots: [] });
  });

  it("preserves product-scoped installation reads when catalog enrichment is not authorized", () => {
    const scene = buildConsoleScene("installations", {
      ...snapshot,
      offerings: [],
      installations: [
        ...snapshot.installations,
        { ...snapshot.installations[0]!, id: "mysql-primary", offeringId: "mysql-8.4", engineVersion: "8.4" }
      ]
    }, undefined, undefined, "postgresql");

    expect(scene.content).toMatchObject({
      kind: "installations",
      installations: [{ id: "postgres-primary", offeringId: "postgresql-18", engine: "Managed service 18" }]
    });
  });

  it("projects real resources into the complete console shell", () => {
    const scene = buildConsoleScene("overview", snapshot);
    expect(scene.productId).toBe("console");
    expect(scene.rail.map((item) => item.id)).toEqual(["managed-services", "audit", "iam"]);
    expect(scene.navigation.map((item) => item.id)).toEqual([
      "overview",
      "catalog",
      "quotas",
      "installations",
      "regions"
    ]);
    expect(scene.content.kind).toBe("overview");
    if (scene.content.kind === "overview") {
      expect(scene.content.metrics.find((item) => item.id === "quota")?.value).toBe(1);
      expect(scene.content.recentInstallations[0]?.endpoint).toBe("postgres-primary.local:5432");
    }
    expect(scene.workspace).toMatchObject({ kind: "platform-status", readyRegions: 1 });
  });

  it("keeps instances visible without offering new orders after sales close", () => {
    const closed = { ...snapshot, offerings: snapshot.offerings.map((item) => ({ ...item, state: "UNAVAILABLE" as const })) };
    const scene = buildConsoleScene("installations", closed);
    expect(scene.content).toMatchObject({ kind: "installations", installations: [{ id: snapshot.installations[0]!.id }] });
    expect(scene.workspace).toBeNull();
    expect(buildConsoleScene("quotas", closed).workspace).toBeNull();
    const mixed = { ...closed, offerings: [...closed.offerings, { ...snapshot.offerings[0]!, id: "another" }] };
    expect(buildConsoleScene("installations", mixed).workspace).toMatchObject({ entitlementOptions: [] });
  });

  it("exposes install choices only from available quota and ready regions", () => {
    const scene = buildConsoleScene("installations", snapshot);
    expect(scene.content.kind).toBe("installations");
    if (scene.content.kind === "installations") {
      expect(scene.content.installations[0]?.engine).toBe("PostgreSQL 18");
    }
    expect(scene.workspace).toMatchObject({
      kind: "installation-order",
      entitlementOptions: [{
        entitlementId: "quota-postgres-dev",
        offeringId: "postgresql-18",
        available: 1
      }],
      regionOptions: [{ id: "local-primary", label: "本机主区域" }]
    });
  });

  it("offers only the available Keycloak shape and quota on its dedicated product pages", () => {
    const offering = {
      ...snapshot.offerings[0]!, id: "keycloak-26.8", displayName: "Keycloak",
      service: { ...snapshot.offerings[0]!.service, id: "keycloak" }, engineFamily: "keycloak", engineVersion: "26.8.4",
      quotaShapes: [{ id: "keycloak-small", displayName: "标准型", cpuMillicores: 2000, memoryMiB: 3072, storageGiB: 20 }]
    };
    const catalog = { ...snapshot, offerings: [...snapshot.offerings, offering],
      entitlements: [...snapshot.entitlements, { ...snapshot.entitlements[0]!, id: "quota-keycloak",
        offeringId: offering.id, quotaShapeId: "keycloak-small", consumedCount: 0 }]
    };
    expect(buildConsoleScene("quotas", catalog, undefined, undefined, "keycloak").workspace).toMatchObject({
      kind: "quota-order", options: [{ offeringId: "keycloak-26.8", shapes: [{
        id: "keycloak-small", resources: { cpuMillicores: 2000, memoryMiB: 3072, storageGiB: 20 }
      }] }]
    });
    const scene = buildConsoleScene("installations", catalog, undefined, undefined, "keycloak");
    expect(scene.content).toMatchObject({ kind: "installations", installations: [] });
    expect(scene.workspace).toMatchObject({ kind: "installation-order", entitlementOptions: [
      { entitlementId: "quota-keycloak", offeringId: "keycloak-26.8", engineVersion: "26.8.4", available: 2 }
    ] });
  });

  it("keeps current-account Elasticsearch choices available on the Kibana-only product page", () => {
    const dependency = { ...snapshot.installations[0]!, id: "es-ready", name: "Search", offeringId: "elasticsearch-8.19", engineVersion: "8.19.23" };
    const kibanaSnapshot = { ...snapshot,
      offerings: [{ ...snapshot.offerings[0]!, id: "kibana-8.19", service: { ...snapshot.offerings[0]!.service, id: "kibana" }, engineVersion: "8.19.23" }],
      entitlements: [{ ...snapshot.entitlements[0]!, offeringId: "kibana-8.19" }],
      installations: [dependency, { ...dependency, id: "es-pending", phase: "PENDING" as const }]
    };
    const scene = buildConsoleScene("installations", kibanaSnapshot, undefined, undefined, "kibana");
    expect(scene.content).toMatchObject({ kind: "installations", installations: [] });
    expect(scene.workspace).toMatchObject({ kind: "installation-order",
      entitlementOptions: [{ offeringId: "kibana-8.19", engineVersion: "8.19.23" }],
      elasticsearchOptions: [{ id: "es-ready", label: "Search", resourceVersion: 2, engineVersion: "8.19.23", regionId: "local-primary" }]
    });
  });

  it("builds IAM navigation without reading unrelated PaaS resources", () => {
    const unavailable = new Proxy(snapshot, { get() { throw new Error("PaaS unavailable"); } });
    const scene = buildConsoleScene("access", unavailable, undefined, "groups");
    expect(scene.content).toEqual({ kind: "access", view: "groups" });
    expect(scene.navigation.filter((item) => item.selected).map((item) => item.id)).toEqual(["groups"]);
    expect(scene.navigation.filter((item) => item.group === "identityProviders").map((item) => item.id)).toEqual(["providers", "user-sso"]);
    expect(scene.navigation.filter((item) => item.group === "security").map((item) => item.id)).toEqual(["keys", "sessions", "access-analysis", "security-reports", "settings"]);
    expect(scene.navigation.filter((item) => item.group === "administration").map((item) => item.id)).toEqual(["authorization-profiles", "tenants"]);
    expect(scene.navigation.find((item) => item.id === "federations")?.group).toBe("identity");
    expect(scene.navigation.map((item) => item.id)).not.toContain("installations");
  });

  it("keeps service authorization addressable independently of the ordinary Role directory", () => {
    const unavailable = new Proxy(snapshot, { get() { throw new Error("PaaS unavailable"); } });
    const scene = buildConsoleScene("access", unavailable, undefined, "service-authorizations");

    expect(scene.content).toEqual({ kind: "access", view: "service-authorizations" });
    expect(scene.navigation.filter((item) => item.selected).map((item) => item.id)).toEqual(["service-authorizations"]);
  });


  it("keeps message results and running tasks separate, without fabricating a live inbox", () => {
    const preview = buildConsoleScene("messages", snapshot, previewExperienceSnapshot);
    expect(preview.content.kind).toBe("messages");
    expect(preview.activeOperationCount).toBe(1);
    if (preview.content.kind === "messages") expect(preview.content.messages).toEqual(preview.messages);
    const live = buildConsoleScene("messages", snapshot);
    expect(live.messages).toEqual([]);
    expect(live.content).toEqual({ kind: "messages", messages: [], preview: false });
  });

  it("projects the unified private-cloud experience without changing live contracts", () => {
    const overview = buildConsoleScene("overview", snapshot, previewExperienceSnapshot);
    expect(overview.preview).toBe(true);
    expect(overview.productId).toBe("console");
    expect(overview.scope?.regions).toHaveLength(3);
    expect(overview.search.some((item) => item.label === "支付服务")).toBe(true);
    expect(overview.messages).toHaveLength(7);
    expect(overview.messages.filter((message) => message.category === "alert")).toHaveLength(2);
    expect(overview.messages.filter((message) => message.category === "operation")).toHaveLength(3);
    expect(overview.messages.filter((message) => message.category === "platform")).toHaveLength(2);
    expect(overview.messages.some((message) => message.id.includes("op-1042"))).toBe(false);
    expect(overview.messages.find((message) => message.id.includes("op-1041"))?.createdAt).toBe("2026-09-08T09:09:18Z");
    expect(overview.messages.map((message) => message.createdAt)).toEqual(overview.messages.map((message) => message.createdAt).sort().reverse());
    expect(overview.content.kind).toBe("cloud-overview");

    const devops = buildConsoleScene("devops", snapshot, previewExperienceSnapshot);
    expect(devops.productId).toBe("devops");
    expect(devops.navigation.map((item) => item.id)).toEqual(["devops", "pipelines", "environments"]);
    expect(devops.content.kind).toBe("devops");
    if (devops.content.kind === "devops") {
      expect(devops.content.pipelines).toHaveLength(4);
      expect(devops.content.pipelines.find((item) => item.name === "checkout-api")?.state).toBe("RUNNING");
    }
  });
});
