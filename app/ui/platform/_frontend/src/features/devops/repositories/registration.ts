import { HttpProblem, requestJSON, requestToken } from "@/infrastructure/http/jsonRequest";
import { type DeliveryRoutes, pipelineID, type Timeline } from "./delivery";
import { hostingObserver, type HostingGrant } from "./hostingObserver";
import { hostingPermission, matchesPermit, sameScope, validScope, type Permit, type PermitScope } from "./hostingPermissions";
import {
  namePattern, pause, sameBindingSpec, setupClient, validExecutorSource, validManagedBinding, validManagedSource,
  type Location, type Slot, type Stage
} from "./provisioning";

type Starter = {
  locator: string; digest: string; placementPolicyId: string; secretId: string; secretVersion: string;
  setting: string; configurationDigest: string;
};
export type PoolPolicy = { id: string; parallelism: number; paused: boolean; version: number; nodeIds?: string; minNodes?: number; recycleSeconds?: number };
export type VerificationPurpose = "claim" | "receipt";
const deliveryTemplates = {
  observer: { permission: "devops.delivery-route.discover", versions: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13] },
  heartbeat: { permission: "devops.delivery-route.heartbeat", versions: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12] },
  "build-claim": { permission: "devops.delivery-route.build.claim", versions: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11] },
  "build-receipt": { permission: "devops.delivery-route.build.receipt", versions: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11] },
  "publication-read": { permission: "devops.delivery-route.publication.read", versions: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10] },
  "publication-write": { permission: "devops.delivery-route.publication.write", versions: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10] },
  "hosting-observer": { permission: "devops.delivery-route.hosting.observe", versions: [1, 2, 3, 4, 5, 6, 7, 8, 9] },
  "hosting-release": { permission: "devops.delivery-route.hosting.release", versions: [1, 2, 3, 4, 5, 6, 7, 8] },
  "hosting-rollback": { permission: "devops.delivery-route.hosting.rollback", versions: [1, 2, 3, 4, 5, 6, 7, 8] }
} as const;
export type DeliveryPurpose = keyof typeof deliveryTemplates;
type DeliveryPermission = {
  [P in DeliveryPurpose]: {
    permission: (typeof deliveryTemplates)[P]["permission"];
    template: { id: `devops.delivery-route-${P}`; version: (typeof deliveryTemplates)[P]["versions"][number]; contentDigest: string };
  }
};
export type PoolPurpose = "observer" | "heartbeat" | VerificationPurpose;
const poolVersions = {
  observer: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17],
  heartbeat: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16],
  claim: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
  receipt: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]
} as const;
type DelegationPlan = {
  workloadId: string; sessionSeconds: 60;
} & ({ status: "UNBOUND"; bindingId?: never } | { status: "ACTIVE"; bindingId: string });
type HeartbeatStatus<Extra extends string = never> =
  | { status: "UNBOUND"; state: "UNCONFIGURED" | "INACTIVE"; bindingId?: never; observedAt?: never }
  | { status: "ACTIVE"; state: "PENDING" | "PAUSED" | "BLOCKED" | "UNCONFIGURED" | Extra; bindingId: string; observedAt?: never }
  | { status: "ACTIVE"; state: "CURRENT" | "STALE"; bindingId: string; observedAt: string };
type DeliveryScope = {
  projectId: string; pipelineId: string; revisionDigest: string; assignmentVersion: number; executorId: string;
  profileDigest: string; repositoryBindingId: string; sourceConnectionId: string; package: string;
  repository: string; registryPin: string; target?: NonNullable<Timeline["enrollment"]>["target"];
};
export type DeliveryHeartbeatPlan = DeliveryScope & HeartbeatStatus<"WAITING_POOL"> & DeliveryPermission["heartbeat"] & {
  workloadId: string; sessionSeconds: 60;
};
type WritePurpose = "hosting-release" | "hosting-rollback";
type RouteHostingPlan<P extends "hosting-observer" | WritePurpose> = DeliveryScope & DeliveryPermission[P] & {
  target: NonNullable<DeliveryScope["target"]>; workloadId: string; sessionSeconds: 60;
} & (
  | { status: "UNBOUND"; bindingId?: never; targetBindingId?: never }
  | { status: "INCOMPLETE"; bindingId: string; targetBindingId?: never }
  | ({ status: "ACTIVE"; bindingId: string; targetBindingId: string } &
    (P extends WritePurpose ? { targetScope: PermitScope } : { targetScope?: never }))
);
type RoutePermitPlan = RouteHostingPlan<WritePurpose>;
export type DeliveryGrantPlan = DeliveryHeartbeatPlan | RouteHostingPlan<"hosting-observer"> | RoutePermitPlan |
  (DeliveryScope & DelegationPlan & DeliveryPermission[Exclude<DeliveryPurpose, "heartbeat" | "hosting-observer" | WritePurpose>]);
export function isRoutePermit(plan: GrantPlan): plan is RoutePermitPlan {
  return plan.permission === "devops.delivery-route.hosting.release" || plan.permission === "devops.delivery-route.hosting.rollback";
}
function permitPurpose(plan: RoutePermitPlan) {
  return plan.permission === "devops.delivery-route.hosting.release" ? "release" : "rollback";
}
export type DeliveryObservation = { assignmentVersion: number; paused: boolean; online: boolean; ready: boolean };
export type DeliveryGrantReceipt = { workloadId: string; bindingId: string } & (
  | { status: "REVOKED"; verification?: never }
  | { status: "ACTIVE"; verification: "DENIED" | "UNAVAILABLE" }
  | { status: "ACTIVE"; verification: "VERIFIED"; observation: DeliveryObservation }
);
type PoolDelegationPlan = DelegationPlan & {
  poolId: string;
  permission: "devops.executor-pool.discover";
  template: { id: "devops.executor-pool-observer"; version: typeof poolVersions.observer[number]; contentDigest: string };
};
type VerificationPlan = DelegationPlan & {
  poolId: string;
  permission: `devops.executor-pool.${VerificationPurpose}`;
  template: { id: `devops.executor-pool-${VerificationPurpose}`; version: (typeof poolVersions)[VerificationPurpose][number]; contentDigest: string };
};
export type PoolHeartbeatPlan = HeartbeatStatus & {
  poolId: string; workloadId: string; sessionSeconds: 60; permission: "devops.executor-pool.heartbeat";
  template: { id: "devops.executor-pool-heartbeat"; version: typeof poolVersions.heartbeat[number]; contentDigest: string };
};
export type PoolGrantPlan = PoolDelegationPlan | PoolHeartbeatPlan | VerificationPlan;
export type GrantPlan = PoolGrantPlan | DeliveryGrantPlan;
export type GrantAction = "BIND" | "REVOKE" | "CHECK" | "RESUME";
type GrantReceipt = { workloadId: string; bindingId: string; status: "ACTIVE" | "REVOKED"; verification?: never };
export function allowsGrantAction(plan: GrantPlan, action: GrantAction) {
  switch (action) {
    case "BIND": return plan.status === "UNBOUND" && (!("state" in plan) || plan.state === "INACTIVE");
    case "REVOKE": return plan.status === "ACTIVE" || plan.status === "INCOMPLETE";
    case "CHECK": return plan.status === "ACTIVE" &&
      (plan.permission === "devops.executor-pool.discover" || plan.permission === "devops.delivery-route.discover");
    case "RESUME": return plan.status === "ACTIVE" && "state" in plan && plan.state === "BLOCKED";
  }
}
export type PoolObservation = {
  poolId: string; version: number; parallelism: number; online: boolean; paused: boolean;
  nodes?: { status: "VERIFIED"; selected: number; connected: number; observedAt: string } | { status: "UNAVAILABLE" };
};
export type PoolDelegationReceipt = {
  workloadId: string; bindingId: string;
} & (
  | { status: "REVOKED"; verification: "NOT_APPLICABLE" }
  | { status: "ACTIVE"; verification: "DENIED" | "UNAVAILABLE" }
  | { status: "ACTIVE"; verification: "VERIFIED"; observation: PoolObservation }
);
const nodeStates = ["STANDBY", "READY", "VERIFYING", "BUILDING", "DRAINING", "OFFLINE"] as const;
const powerStates = ["COLD", "STARTING", "RUNNING", "RETIRING", "UNAVAILABLE"] as const;
type PoolNode = { id: string; name: string; state: typeof nodeStates[number]; power?: typeof powerStates[number]; instanceId?: string };
const nodeId = /^pool-[a-f0-9]{24}-[a-f0-9]{64}$/;
const validPolicy = (p: PoolPolicy, nodes?: PoolNode[]) => {
  if (!validName.test(p.id) || !positive(p.version) || !positive(p.parallelism) || typeof p.paused !== "boolean") return false;
  if (p.nodeIds === undefined) return p.minNodes === undefined && p.recycleSeconds === undefined && p.parallelism <= 2;
  const managed = p.recycleSeconds !== undefined;
  if (managed && ![30, 120, 600].includes(p.recycleSeconds!)) return false;
  if (typeof p.nodeIds !== "string" || (p.minNodes === undefined ? !managed : !positive(p.minNodes) || p.minNodes > p.parallelism)) return false;
  const ids = p.nodeIds.split(",");
  return ids.length <= 8 && ids.length >= p.parallelism && ids.every((id, i) => nodeId.test(id) &&
    (!i || id > ids[i - 1]!) && nodes?.some((n) => n.id === id && Boolean(n.power) === managed));
};
export type Catalog = {
  digest: string; online: boolean; canVerifyResume?: boolean; policy: PoolPolicy; members: Slot["profile"][];
  capacity: {
    nodes?: PoolNode[]; artifactRepositories?: string[];
    sourceConnectionId: string; source: Slot["profile"]["source"]; scope: { tenantId: string }; registryPin: string;
    repositories: Slot["profile"]["binding"][]; hosting: boolean; starter?: Starter;
  };
};
export type Registration = {
  executorId: string; repository: string; externalRepositoryId: string; authorizeRepository: boolean;
  selectedTarget?: Location;
  hosting: "none" | "new" | "existing"; applicationId: string; deploymentId: string; component: string;
};
const validName = new RegExp("^" + namePattern + "$");
const digest = /^sha256:[a-f0-9]{64}$/;
const registry = /^team\/[a-z0-9]+([._-][a-z0-9]+)*$/;
const positive = (n: number) => Number.isSafeInteger(n) && n > 0;
export function canVerifyPoolResume(data: Catalog) {
  return data.canVerifyResume === true && data.online === false && data.policy.paused === true && positive(data.policy.version);
}
export function samePoolSettings(a: PoolPolicy, b: PoolPolicy) {
  return a.id === b.id && a.parallelism === b.parallelism && a.nodeIds === b.nodeIds &&
    a.minNodes === b.minNodes && a.recycleSeconds === b.recycleSeconds;
}
function conflict(): never { throw new HttpProblem(409, "SETUP_CHANGED"); }

function checkCatalogSources(data: Catalog, tenant: string, connection: string) {
  const v = data?.capacity;
  if (v?.scope?.tenantId !== tenant || v.sourceConnectionId !== connection || !validManagedSource(v.source) ||
      !Array.isArray(v.repositories) || !v.repositories.length || v.repositories.length > 64 ||
      v.repositories.some(b => !validManagedBinding(b, connection)) ||
      new Set(v.repositories.map(b => b.externalRepositoryId)).size !== v.repositories.length) conflict();
  // Rotation can leave routes registered with earlier credentials or repositories.
  if (!Array.isArray(data.members) || data.members.length > 16 ||
      data.members.some(m => !validExecutorSource(m, tenant, connection) || !validName.test(m.id)) ||
      new Set(data.members.map(m => m.id)).size !== data.members.length) conflict();
  return v;
}

const bindingID = /^wrb-[a-f0-9]{64}$/;
function validHeartbeat(plan: PoolHeartbeatPlan | DeliveryHeartbeatPlan) {
  const timed = plan.state === "CURRENT" || plan.state === "STALE";
  if (timed ? !validObservationTime(plan.observedAt) : plan.observedAt !== undefined) return false;
  if (plan.status === "UNBOUND") return plan.state === "INACTIVE" || plan.state === "UNCONFIGURED";
  return timed || ["UNCONFIGURED", "PENDING", "PAUSED", "BLOCKED"].includes(plan.state) ||
    (plan.permission === "devops.delivery-route.heartbeat" && plan.state === "WAITING_POOL");
}

function checkDeliveryGrant(plan: DeliveryGrantPlan, timeline: Timeline, purpose: DeliveryPurpose) {
  const { executor, enrollment } = timeline;
  if (!executor || !enrollment) conflict();
  const { destination, target } = enrollment;
  const expected = deliveryTemplates[purpose];
  const bound = plan?.status === "ACTIVE" || (purpose.startsWith("hosting-") && plan?.status === "INCOMPLETE");
  if (!plan || typeof plan.workloadId !== "string" || !/^route-[a-f0-9]{64}$/.test(plan.workloadId) ||
      plan.sessionSeconds !== 60 || plan.template?.id !== `devops.delivery-route-${purpose}` ||
      plan.permission !== expected.permission || !expected.versions.some((version) => version === plan.template.version) ||
      typeof plan.template.contentDigest !== "string" || !digest.test(plan.template.contentDigest) ||
      Object.keys(plan.template).length !== 3 ||
      (bound ? typeof plan.bindingId !== "string" || !bindingID.test(plan.bindingId) : plan.status !== "UNBOUND") ||
      ![plan.repositoryBindingId, plan.sourceConnectionId].every((id) => typeof id === "string" && pipelineID.test(id)) ||
      typeof plan.registryPin !== "string" || !digest.test(plan.registryPin) ||
      typeof plan.package !== "string") {
    throw new Error("INVALID_DELIVERY_DELEGATION");
  }
  const fields = 16 + Number(!!target) + Number(bound);
  if (plan.permission === "devops.delivery-route.hosting.observe" || isRoutePermit(plan)) {
    const paired = plan.status === "ACTIVE";
    const pairFields = paired ? 1 + Number(isRoutePermit(plan)) : 0;
    if (!target || !plan.target || Object.keys(plan).length !== fields + pairFields ||
        (paired && (typeof plan.targetBindingId !== "string" || !bindingID.test(plan.targetBindingId) ||
          plan.targetBindingId === plan.bindingId))) throw new Error("INVALID_HOSTING_PAIR");
    if (isRoutePermit(plan) && plan.status === "ACTIVE") {
      const scope = plan.targetScope;
      if (!validScope(scope, permitPurpose(plan)) || scope.projectId !== plan.projectId || scope.pipelineId !== plan.pipelineId ||
          scope.applicationId !== target.applicationId || scope.component !== target.component ||
          scope.repository !== plan.repository || scope.registryPin !== plan.registryPin) conflict();
    }
  } else if (plan.permission === "devops.delivery-route.heartbeat") {
    if (!validHeartbeat(plan) || Object.keys(plan).length !== fields + 1 + Number(plan.observedAt !== undefined)) {
      throw new Error("INVALID_DELIVERY_HEARTBEAT");
    }
  } else if (Object.keys(plan).length !== fields) throw new Error("INVALID_DELIVERY_DELEGATION");
  // A read made after the workspace opened must describe the exact saved assignment.
  if (plan.projectId !== timeline.projectId || plan.pipelineId !== timeline.pipelineId ||
      plan.revisionDigest !== timeline.revisionDigest || plan.executorId !== executor.id ||
      plan.assignmentVersion !== executor.version || plan.profileDigest !== executor.command.profileDigest ||
      plan.package !== executor.command.package || plan.repository !== destination.repository ||
      plan.registryPin !== destination.registryPin || (target ? !plan.target || Object.keys(plan.target).length !== 5 ||
        plan.target.applicationId !== target.applicationId || plan.target.deploymentId !== target.deploymentId ||
        plan.target.component !== target.component || plan.target.generation !== target.generation ||
        plan.target.resourceVersion !== target.resourceVersion : plan.target !== undefined)) conflict();
}

function checkDeliveryReceipt(receipt: DeliveryGrantReceipt, plan: DeliveryGrantPlan, action: GrantAction, paused: boolean) {
  if (receipt?.workloadId !== plan.workloadId || typeof receipt.bindingId !== "string" || !bindingID.test(receipt.bindingId) ||
      (action !== "BIND" && receipt.bindingId !== plan.bindingId) ||
      (action === "REVOKE" ? receipt.status !== "REVOKED" || Object.keys(receipt).length !== 3 :
        receipt.status !== "ACTIVE" || !["VERIFIED", "DENIED", "UNAVAILABLE"].includes(receipt.verification) ||
        Object.keys(receipt).length !== (receipt.verification === "VERIFIED" ? 5 : 4))) throw new Error("INVALID_DELIVERY_RECEIPT");
  if (receipt.verification === "VERIFIED") {
    const snapshot = receipt.observation;
    if (snapshot?.assignmentVersion !== plan.assignmentVersion || Object.keys(snapshot).length !== 4 ||
        snapshot.paused !== paused || typeof snapshot.online !== "boolean" || typeof snapshot.ready !== "boolean" ||
        (snapshot.ready && (!snapshot.online || snapshot.paused))) throw new Error("INVALID_DELIVERY_RECEIPT");
  }
}

function checkGrant(plan: PoolGrantPlan, poolId: string, purpose: PoolPurpose) {
  if (!plan || plan.poolId !== poolId || typeof plan.workloadId !== "string" || !/^pool-[a-f0-9]{64}$/.test(plan.workloadId) ||
      plan.sessionSeconds !== 60 || !plan.template ||
      typeof plan.template.contentDigest !== "string" || !digest.test(plan.template.contentDigest) ||
      Object.keys(plan.template).length !== 3 || (plan.status === "ACTIVE"
        ? typeof plan.bindingId !== "string" || !bindingID.test(plan.bindingId)
        : plan.status !== "UNBOUND")) throw new Error("INVALID_POOL_DELEGATION");
  if (plan.template.id !== `devops.executor-pool-${purpose}` ||
      !poolVersions[purpose].some(version => version === plan.template.version) ||
      plan.permission !== (purpose === "observer" ? "devops.executor-pool.discover" : `devops.executor-pool.${purpose}`)) {
    throw new Error("INVALID_POOL_DELEGATION");
  }
  if (plan.permission !== "devops.executor-pool.heartbeat") {
    if (Object.keys(plan).length !== (plan.status === "ACTIVE" ? 7 : 6)) throw new Error("INVALID_POOL_DELEGATION");
    return;
  }
  if (!validHeartbeat(plan) ||
      Object.keys(plan).length !== 7 + Number(plan.status === "ACTIVE") + Number(plan.observedAt !== undefined)) {
    throw new Error("INVALID_POOL_HEARTBEAT");
  }
}

function validObservationTime(value: string) {
  if (typeof value !== "string" || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|\+00:00)$/.test(value)) return false;
  const observed = new Date(value);
  // Reject calendar overflows (e.g. February 30) normalized by Date.parse.
  return Number.isFinite(observed.getTime()) && observed.toISOString().slice(0, 19) === value.slice(0, 19);
}

function validNodes(nodes: NonNullable<PoolObservation["nodes"]>) {
  if (!nodes) return false;
  if (nodes.status === "UNAVAILABLE") return Object.keys(nodes).length === 1;
  return nodes.status === "VERIFIED" && Object.keys(nodes).length === 4 && positive(nodes.selected) &&
    Number.isSafeInteger(nodes.connected) && nodes.connected >= 0 && nodes.connected <= nodes.selected && validObservationTime(nodes.observedAt);
}

function checkReceipt(receipt: PoolDelegationReceipt, plan: PoolDelegationPlan, action: GrantAction) {
  if (!receipt || receipt.workloadId !== plan.workloadId || typeof receipt.bindingId !== "string" ||
      !bindingID.test(receipt.bindingId) || (action !== "BIND" && receipt.bindingId !== plan.bindingId) ||
      Object.keys(receipt).length !== (receipt.verification === "VERIFIED" ? 5 : 4) ||
      (action === "REVOKE" ? receipt.status !== "REVOKED" || receipt.verification !== "NOT_APPLICABLE" :
        receipt.status !== "ACTIVE" || !["VERIFIED", "DENIED", "UNAVAILABLE"].includes(receipt.verification))) {
    throw new Error("INVALID_POOL_RECEIPT");
  }
  if (receipt.verification === "VERIFIED") {
    const snapshot = receipt.observation;
    if (snapshot?.poolId !== plan.poolId || !positive(snapshot.version) ||
        Object.keys(snapshot).length !== (snapshot.nodes === undefined ? 5 : 6) ||
        (snapshot.nodes !== undefined && !validNodes(snapshot.nodes)) ||
        !positive(snapshot.parallelism) || typeof snapshot.online !== "boolean" || typeof snapshot.paused !== "boolean") {
      throw new Error("INVALID_POOL_RECEIPT");
    }
  }
}

async function fingerprint(body: unknown) {
  const data = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(JSON.stringify(body)));
  return "sha256:" + Array.from(new Uint8Array(data), (n) => n.toString(16).padStart(2, "0")).join("");
}

type Operation = { scope: { tenantId: string }; target: { id: string; kind: string }; action: string; state: string };
type Hosted = { metadata: { id: string; resourceVersion: number; scope: { tenantId: string } } };
type Deployment = Hosted & { generation: number; spec: { applicationRevisionId: string; components: { name: string; replicas: number }[] };
  status: { phase: string; observedGeneration: number; observedApplicationRevisionId: string } };
type Revision = Hosted & { spec: { applicationId: string; components: { name: string }[] } };

export function registrationClient(tenant: string, credential: string, signal: AbortSignal, routes: DeliveryRoutes) {
  const headers = { Authorization: "Bearer " + credential };
  const { devops, hosting } = routes;
  const read = <T,>(url: string) => requestJSON<T>(url, { signal, headers });
  const post = <T,>(url: string, body: unknown, key: string) => requestJSON<T>(url, {
    signal, method: "POST", headers: { ...headers, "Content-Type": "application/json", "Idempotency-Key": key },
    body: JSON.stringify(body)
  });
  const route = (source: string) => {
    if (!tenant || typeof source !== "string" || !pipelineID.test(source)) conflict();
    return devops + "source-connections/" + source + "/";
  };
  const grantPath = (catalog: Catalog, purpose: PoolPurpose) => {
    if (!credential || catalog.capacity.scope.tenantId !== tenant || !validPolicy(catalog.policy, catalog.capacity.nodes)) conflict();
    return route(catalog.capacity.sourceConnectionId) + (purpose === "observer" ? "pool-delegation" : "pool-" + purpose);
  };
  const deliveryGrantPath = (timeline: Timeline, purpose: DeliveryPurpose) => {
    const destination = timeline.enrollment?.destination;
    if (!credential || !tenant || destination?.scope.tenantId !== tenant || !timeline.executor ||
        !pipelineID.test(timeline.pipelineId) || destination.pipelineId !== timeline.pipelineId ||
        destination.projectId !== timeline.projectId || destination.revisionDigest !== timeline.revisionDigest ||
        !destination.registryPin || !digest.test(destination.registryPin) ||
        (purpose.startsWith("hosting-") && !timeline.enrollment?.target?.deploymentId)) conflict();
    return devops + "pipelines/" + timeline.pipelineId + "/delivery-" + (purpose === "observer" ? "delegation" : purpose);
  };

  async function saveGrant(path: string, body: { action: GrantAction; workloadId: string; bindingId?: string }, key: string) {
    const receipt = await post<GrantReceipt>(path, body, key);
    if (receipt?.workloadId !== body.workloadId || typeof receipt.bindingId !== "string" || !bindingID.test(receipt.bindingId) ||
        (body.action !== "BIND" && receipt.bindingId !== body.bindingId) || Object.keys(receipt).length !== 3 ||
        receipt.status !== (body.action === "REVOKE" ? "REVOKED" : "ACTIVE")) throw new Error("INVALID_GRANT_RECEIPT");
    return receipt;
  }

  // PaaS authorizes every command under the interactive user. A retry uses
  // the same request identity and never updates a colliding resource.
  async function create(kind: string, action: string, collection: string, id: string, data: object) {
    const body = { id, name: id, ...data };
    const receipt = await post<Operation>(hosting + collection, body, await fingerprint([tenant, action, body]));
    if (receipt.scope.tenantId !== tenant || receipt.action !== action || receipt.target.id !== id ||
        receipt.target.kind !== kind || (action !== "DEPLOY" && receipt.state !== "SUCCEEDED")) conflict();
  }

  async function launch(c: Registration, s: Starter) {
    const app = c.applicationId;
    if (app.length > 50 || !/^offline\.matrix\.invalid\/[a-z0-9]+([._-][a-z0-9]+)*$/.test(s.locator) || s.locator.length > 128 || !digest.test(s.digest) ||
        !digest.test(s.configurationDigest) || ![s.placementPolicyId, s.secretId, s.secretVersion].every((x) => validName.test(x))) conflict();
    const config = app + "-config";
    const revision = app + "-r1";
    await create("Application", "CREATE_APPLICATION", "applications", app, {});
    await create("Configuration", "CREATE_CONFIGURATION", "configurations", config, { applicationId: app });
    await create("ConfigurationRevision", "CREATE_CONFIGURATION_REVISION", "configuration-revisions", config + "-r1",
      { spec: { configurationId: config, values: { MATRIX_SETTING: s.setting, MATRIX_GENERATION: "1" }, contentDigest: s.configurationDigest } });
    const components = [{ name: c.component, artifact: { kind: "OCI_IMAGE", locator: s.locator, digest: s.digest },
      resources: { cpuMillis: 100, memoryBytes: 33554432 },
      endpoints: [{ name: "ready", port: 8080, protocol: "HTTP", visibility: "PRIVATE" }],
      inputs: [{ name: "settings", kind: "CONFIGURATION", injection: "ENV", required: true },
        { name: "credential", kind: "SECRET", injection: "FILE", required: true }] }];
    await create("ApplicationRevision", "CREATE_APPLICATION_REVISION", "application-revisions", revision,
      { spec: { applicationId: app, revision: "revision-0001", contentDigest: await fingerprint([app, components]), components } });
    await create("Deployment", "DEPLOY", "deployments", c.deploymentId, { spec: { applicationRevisionId: revision,
      placementPolicyId: s.placementPolicyId, desiredState: "RUNNING", components: [{ name: c.component, replicas: 1,
        bindings: [{ name: "settings", configurationRevisionId: config + "-r1" },
          { name: "credential", secretVersion: { secretId: s.secretId, version: s.secretVersion } }] }] } });
  }

  async function target(c: Registration): Promise<Location> {
    for (let i = 0; i < 75; i++) {
      const d = await read<Deployment>(hosting + "deployments/" + c.deploymentId);
      if (d.metadata.id !== c.deploymentId || d.metadata.scope.tenantId !== tenant ||
          !positive(d.metadata.resourceVersion) || !positive(d.generation) || !pipelineID.test(d.spec.applicationRevisionId) ||
          !d.spec.components.some((v) => v.name === c.component && v.replicas > 0) ||
          (c.hosting === "new" && (d.generation !== 1 || d.spec.applicationRevisionId !== c.applicationId + "-r1"))) conflict();
      if (c.hosting === "existing" && (!c.selectedTarget || c.selectedTarget.generation !== d.generation ||
          c.selectedTarget.resourceVersion !== d.metadata.resourceVersion || c.selectedTarget.applicationId !== c.applicationId ||
          c.selectedTarget.deploymentId !== c.deploymentId || c.selectedTarget.component !== c.component)) conflict();
      if (d.status.phase === "READY" && d.generation === d.status.observedGeneration &&
          d.spec.applicationRevisionId === d.status.observedApplicationRevisionId) {
        const r = await read<Revision>(hosting + "application-revisions/" + d.spec.applicationRevisionId);
        if (r.metadata.id !== d.spec.applicationRevisionId || r.metadata.scope.tenantId !== tenant ||
            r.spec.applicationId !== c.applicationId || !r.spec.components.some((v) => v.name === c.component)) conflict();
        return { applicationId: c.applicationId, deploymentId: c.deploymentId, component: c.component,
          generation: d.generation, resourceVersion: d.metadata.resourceVersion };
      }
      if (c.hosting !== "new" || ["STOPPED", "FAILED"].includes(d.status.phase)) conflict();
      await pause(signal);
    }
    throw new HttpProblem(503, "DEPLOYMENT_PENDING");
  }

  return {
    async provision(c: Registration, data: Catalog) {
      const v = checkCatalogSources(data, tenant, data.capacity.sourceConnectionId);
      if (!data.online || !v.hosting || !v.starter ||
          c.hosting !== "new" || ![c.applicationId,c.deploymentId,c.component].every((n) => validName.test(n))) conflict();
      await launch(c, v.starter);
      return target(c);
    },
    async targets() {
      type Page = { scope: { tenantId: string }; items: Deployment[]; nextAfter?: string };
      let after = "";
      const result: Location[] = [];
      do {
        const page: Page = await read<Page>(hosting + "deployments" + (after ? "?after=" + encodeURIComponent(after) : ""));
        if (page.scope.tenantId !== tenant || !Array.isArray(page.items)) conflict();
        for (const d of page.items) {
          const { id, resourceVersion, scope } = d.metadata;
          if (scope.tenantId !== tenant || !pipelineID.test(id) || id <= after || !positive(d.generation) ||
              !positive(resourceVersion) || !pipelineID.test(d.spec.applicationRevisionId)) conflict();
          after = id;
          if (d.status.phase !== "READY" || d.status.observedGeneration !== d.generation ||
              d.spec.applicationRevisionId !== d.status.observedApplicationRevisionId) continue;
          let revision: Revision;
          try { revision = await read<Revision>(hosting + "application-revisions/" + d.spec.applicationRevisionId); }
          catch (error) {
            if (error instanceof HttpProblem && (error.status === 403 || error.status === 404)) continue;
            throw error;
          }
          const { applicationId } = revision.spec;
          if (revision.metadata.id !== d.spec.applicationRevisionId || revision.metadata.scope.tenantId !== tenant ||
              !pipelineID.test(applicationId)) conflict();
          for (const component of d.spec.components) {
            if (component.replicas > 0 && validName.test(component.name) && revision.spec.components.some((v) => v.name === component.name))
              result.push({ applicationId, deploymentId: id, generation: d.generation, resourceVersion, component: component.name });
          }
        }
        if (page.nextAfter === undefined) return result;
        if (!page.items.length || page.nextAfter !== after) conflict();
      } while (!signal.aborted);
      throw signal.reason;
    },
    async catalog(source: string) {
      const result = await read<Catalog>(route(source) + "capacity");
      const v = checkCatalogSources(result, tenant, source);
      const paths = v.artifactRepositories;
      if (paths !== undefined && (!Array.isArray(paths) || !paths.length || paths.length > 64 || new Set(paths).size !== paths.length ||
          paths.some((path) => typeof path !== "string" || !registry.test(path) || path.length > 128))) conflict();
      if (v.nodes !== undefined && (!Array.isArray(v.nodes) || v.nodes.length > 8 ||
          new Set(v.nodes.map((n) => n.id)).size !== v.nodes.length ||
          v.nodes.some((n) => !validName.test(n.name) || !nodeId.test(n.id) || !nodeStates.includes(n.state) ||
            (n.power !== undefined && !powerStates.includes(n.power)) ||
            (n.instanceId !== undefined && (!n.power || !/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/.test(n.instanceId)))))) conflict();
      if (typeof result.online !== "boolean" || (result.canVerifyResume !== undefined && typeof result.canVerifyResume !== "boolean") ||
          !result.policy || (result.policy.version !== 0 && !validPolicy(result.policy, v.nodes)) ||
          !digest.test(result.digest) || !digest.test(v.registryPin)) conflict();
      return result;
    },
    async deliveryGrant(timeline: Timeline, purpose: DeliveryPurpose) {
      const plan = await read<DeliveryGrantPlan>(deliveryGrantPath(timeline, purpose));
      checkDeliveryGrant(plan, timeline, purpose);
      return plan;
    },
    async updateDeliveryGrant(timeline: Timeline, purpose: DeliveryPurpose, plan: DeliveryGrantPlan, action: GrantAction,
      key: string, reviewed?: HostingGrant | Permit) {
      const path = deliveryGrantPath(timeline, purpose);
      checkDeliveryGrant(plan, timeline, purpose);
      if (!key || !timeline.executor || !allowsGrantAction(plan, action)) conflict();
      const command = { action, workloadId: plan.workloadId, expectedVersion: plan.assignmentVersion };
      if (action === "BIND" && isRoutePermit(plan)) {
        const operation = permitPurpose(plan);
        if (!reviewed || !("purpose" in reviewed) || !matchesPermit(timeline, operation, reviewed, Date.now())) conflict();
        const current = await hostingPermission(routes, credential, timeline, operation, signal).catch(error => {
          if (error instanceof HttpProblem && [401, 403, 409].includes(error.status)) throw error;
          throw new HttpProblem(503, "HOSTING_REVIEW_UNAVAILABLE");
        });
        signal.throwIfAborted();
        if (!matchesPermit(timeline, operation, current, Date.now()) || current.installationId !== reviewed.installationId ||
            current.bindingId !== reviewed.bindingId || current.template.contentDigest !== reviewed.template.contentDigest ||
            !sameScope(current.scope, reviewed.scope)) conflict();
        const pair = { ...command, templateDigest: plan.template.contentDigest,
          targetBindingId: current.bindingId, targetScope: current.scope };
        return saveGrant(path, pair, key);
      }
      if (action === "BIND" && plan.permission === "devops.delivery-route.hosting.observe") {
        // The target's consent is a separate authority. Recheck exactly what was reviewed,
        // never substitute a new binding or use the route's registration as live evidence.
        if (!reviewed || "purpose" in reviewed || reviewed.status !== "ACTIVE" || reviewed.projectId !== plan.projectId ||
            reviewed.deploymentId !== plan.target.deploymentId || !reviewed.bindingId || !reviewed.expiresAt ||
            !(Date.parse(reviewed.expiresAt) > Date.now())) conflict();
        const current = await hostingObserver(routes, credential, plan.projectId, plan.target.deploymentId, false, signal)
          .catch(error => {
            if (error instanceof HttpProblem && [401, 403, 409].includes(error.status)) throw error;
            throw new HttpProblem(503, "HOSTING_REVIEW_UNAVAILABLE");
          });
        if (current.status !== "ACTIVE" || current.projectId !== reviewed.projectId ||
            current.installationId !== reviewed.installationId || current.bindingId !== reviewed.bindingId ||
            current.expiresAt !== reviewed.expiresAt || Date.parse(reviewed.expiresAt) <= Date.now() ||
            current.generation !== reviewed.generation || current.resourceVersion !== reviewed.resourceVersion ||
            current.template.version !== reviewed.template.version || current.template.contentDigest !== reviewed.template.contentDigest) conflict();
        const pair = { ...command, templateDigest: plan.template.contentDigest, targetBindingId: reviewed.bindingId };
        return saveGrant(path, pair, key);
      }
      const body = action === "BIND" ? { ...command, templateDigest: plan.template.contentDigest }
        : { ...command, bindingId: plan.bindingId };
      if (purpose !== "observer") return saveGrant(path, body, key);
      const receipt = await post<DeliveryGrantReceipt>(path, body, key);
      checkDeliveryReceipt(receipt, plan, action, timeline.executor.command.paused);
      return receipt;
    },
    async poolGrant(data: Catalog, purpose: PoolPurpose) {
      const plan = await read<PoolGrantPlan>(grantPath(data, purpose));
      checkGrant(plan, data.policy.id, purpose);
      return plan;
    },
    async updateGrant(data: Catalog, purpose: PoolPurpose, plan: PoolGrantPlan, action: GrantAction, key: string) {
      checkGrant(plan, data.policy.id, purpose);
      if (!key || !allowsGrantAction(plan, action)) conflict();
      const body = action === "BIND" ? { action, workloadId: plan.workloadId, templateDigest: plan.template.contentDigest }
        : { action, workloadId: plan.workloadId, bindingId: plan.bindingId };
      const path = grantPath(data, purpose);
      if (plan.permission === "devops.executor-pool.discover") {
        const receipt = await post<PoolDelegationReceipt>(path, body, key);
        checkReceipt(receipt, plan, action);
        return receipt;
      }
      return saveGrant(path, body, key);
    },
    async configure(data: Catalog, policy: PoolPolicy) {
      const current = data.policy;
      if (data.capacity.scope.tenantId !== tenant || !validPolicy(policy, data.capacity.nodes) || policy.version !== current.version + 1 ||
          (current.version && current.id !== policy.id) || (canVerifyPoolResume(data)
            ? policy.paused || !samePoolSettings(current, policy) : !data.online && !policy.paused)) conflict();
      const saved = await post<PoolPolicy>(route(data.capacity.sourceConnectionId) + "pool", policy, await fingerprint(policy));
      if (!samePoolSettings(saved, policy) || saved.paused !== policy.paused || saved.version !== policy.version) conflict();
      return saved;
    },
    async register(c: Registration, data: Catalog, stage: (s: Stage) => void) {
      const v = checkCatalogSources(data, tenant, data.capacity.sourceConnectionId);
      const binding = v.repositories.find((b) => b.externalRepositoryId === c.externalRepositoryId);
      if (!validPolicy(data.policy, v.nodes) || data.policy.paused || !binding || !validName.test(c.executorId) || !registry.test(c.repository) || c.repository.length > 128 ||
          (v.artifactRepositories && !v.artifactRepositories.includes(c.repository)) || !c.authorizeRepository || !data.online || !digest.test(data.digest)) conflict();
      // Check immutable route claims before creating any hosting resources.
      if (data.members.some((m) => m.id !== c.executorId &&
          (m.repository === c.repository || (c.hosting !== "none" && m.target?.deploymentId === c.deploymentId)))) conflict();
      const matchesRoute = (p: Slot["profile"]) => validExecutorSource(p, tenant, v.sourceConnectionId) &&
        p.id === c.executorId && p.registryPin === v.registryPin && p.repository === c.repository &&
        sameBindingSpec(p.binding, binding) && p.source.adapterId === v.source.adapterId &&
        p.source.endpointOrigin === v.source.endpointOrigin && p.source.webhookSecretRef === v.source.webhookSecretRef &&
        p.source.fetchCredentialRef === v.source.fetchCredentialRef && p.source.reportCredentialRef === v.source.reportCredentialRef;
      const previous = data.members.find((m) => m.id === c.executorId);
      if (previous && (!matchesRoute(previous) ||
          (c.hosting === "none" ? !!previous.target : previous.target?.deploymentId !== c.deploymentId ||
            previous.target.applicationId !== c.applicationId || previous.target.component !== c.component))) conflict();
      let location: Location | undefined;
      if (c.hosting !== "none") {
        if (!v.hosting || c.hosting !== "existing" || !c.selectedTarget || !validName.test(c.component) ||
            ![c.applicationId, c.deploymentId].every((v) => pipelineID.test(v))) conflict();
        stage("establish");
        location = await target(c);
      }
      stage("registering");
      const command = { poolId: data.policy.id, poolVersion: data.policy.version, capacityDigest: data.digest, executorId: c.executorId, externalRepositoryId: c.externalRepositoryId,
        authorizeRepository: true, repository: c.repository, target: location };
      const registered = await post<Slot["profile"]>(route(v.sourceConnectionId) + "register", command, requestToken("register-"));
      const same = (p: Slot["profile"]) => matchesRoute(p) &&
        p.target?.deploymentId === location?.deploymentId && p.target?.applicationId === location?.applicationId &&
        p.target?.component === location?.component && p.target?.resourceVersion === location?.resourceVersion && p.target?.generation === location?.generation;
      if (!same(registered)) conflict();
      const client = setupClient(tenant, credential, signal, routes);
      for (let i = 0; i < 32; i++) {
        const values = await client.pool(v.sourceConnectionId);
        const item = values.find((x) => x.profile.id === registered.id);
        if (item && !same(item.profile)) conflict();
        if (item?.online) return item;
        await pause(signal);
      }
      throw new HttpProblem(503, "REGISTRATION_PENDING");
    },
    async rollback(t: Timeline, runId: string) {
      const d = t.deliveries[0];
      const destination = t.enrollment?.target;
      if (!t.executor?.online || t.rollbackRequest || !destination || !d?.handoff || !d.artifact ||
          d.candidate.runId !== runId || !positive(d.version) ||
          !["DEPLOYED","DEPLOY_FAILED"].includes(d.phase) || d.artifact.input.runId !== d.candidate.runId) conflict();
      const body = { runId: d.candidate.runId, version: d.version, artifactId: d.artifact.id, deploymentId: destination.deploymentId,
        generation: d.handoff.generation, previousRevisionId: d.handoff.previousRevisionId };
      const result = await post<typeof body>(devops + "pipelines/" + t.pipelineId + "/delivery/rollback",body,await fingerprint(body));
      if (Object.entries(body).some(([k,value]) => result[k as keyof typeof body] !== value)) conflict();
      return body;
    }
  };
}
