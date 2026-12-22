import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { LocaleProvider } from "@/i18n/LocaleProvider";
import { installedRoutes } from "../repositories/delivery";
import DevOpsWorkspace from "./DevOpsWorkspace";
import PipelineConsole from "./PipelineConsole";

const expire = vi.fn();
vi.mock("@/features/auth/application/RoleSessionProvider", () => ({ useExpireEffectiveCredential: () => expire }));
afterEach(() => { cleanup(); vi.unstubAllGlobals(); vi.clearAllMocks(); });

const body = (id: string) => ({ metadata: { id, scope: { tenantId: "tenant" }, resourceVersion: 1 } });
const missing = () => Response.json({ code: "NOT_FOUND" }, { status: 404 });
const digest = "sha256:" + "a".repeat(64);
const commit = "2".repeat(40);
const runId = "pipeline-run-" + "b".repeat(48);
const observedAt = "2026-12-20T01:02:03Z";
const destination = { scope: { tenantId: "tenant" }, projectId: "sales", pipelineId: "orders", repository: "team/orders", revisionDigest: digest };
const candidate = { runId, headCommit: "e".repeat(40), mergeCommit: commit, changeNumber: 23, revisionDigest: digest };
const artifact = { id: "artifact-" + "e".repeat(64), input: { runId, destination, mergeCommit: commit }, manifestDigest: digest };
const state = {
  pipelineId: "orders", projectId: "sales", revisionDigest: digest, enrollment: { destination },
  checks: [{ runId, state: "SUCCEEDED", headCommit: candidate.headCommit, changeNumber: 23, updatedAt: observedAt }],
  deliveries: [{ candidate, phase: "PUBLISHED", attempt: 2, observedAt, artifact }], artifacts: [artifact]
};
const view = (id = "tenant") => <LocaleProvider><PipelineConsole routes={installedRoutes} tenant={id} credential="browser" directory={{
  projects: [{ id: "sales", name: "Sales" }], connections: [{ id: "source", name: "commerce" }],
  pipelines: ["orders", "dispatch", "another-pipeline"].map((key) => ({ id: key, projectId: "sales", name: key }))
}} project="sales" hosting canProvision canCreate onCreated={() => {}} /></LocaleProvider>;
function load(id = "orders") {
  fireEvent.change(screen.getByRole("combobox"), { target: { value: id } });
  fireEvent.click(screen.getByRole("button", { name: /查看|刷新|View|Refresh/ }));
}

it("correlates the MR with the immutable artifact and renders log output as text", async () => {
  const fetcher = vi.fn().mockResolvedValueOnce(Response.json(state)).mockResolvedValueOnce(Response.json({
    runId, afterSequence: 0, nextSequence: 1, hasMore: false, truncated: false,
    chunks: [{ sequence: 1, content: "<b>private output</b>" }]
  }));
  vi.stubGlobal("fetch", fetcher);
  const page = render(view());
  expect(fetcher).not.toHaveBeenCalled();
  load();
  await screen.findByText(artifact.id);
  expect(fetcher.mock.calls[0]?.[0]).toBe("/api/platform/devops/v1/pipelines/orders/delivery");
  expect(screen.getAllByText("MR #23")).toHaveLength(2);
  fireEvent.click(screen.getByRole("button", { name: /日志|Logs/ }));
  await screen.findByText("<b>private output</b>");
  expect(fetcher.mock.calls[1]?.[0]).toContain(runId + "/logs?afterSequence=0");
  page.rerender(view("other"));
  expect(screen.queryByText(artifact.id)).toBeNull();
  expect(screen.queryByText("<b>private output</b>")).toBeNull();
});

it("blocks paths, foreign receipts and expired sessions without retaining the previous success", async () => {
  const fetcher = vi.fn().mockResolvedValueOnce(Response.json(state))
    .mockResolvedValueOnce(Response.json({ ...state, enrollment: { destination: { ...destination, scope: { tenantId: "foreign" } } } }))
    .mockResolvedValueOnce(Response.json({ detail: "native provider diagnostic" }, { status: 401 }));
  vi.stubGlobal("fetch", fetcher);
  render(view());
  load("../secrets");
  expect(fetcher).not.toHaveBeenCalled();
  load();
  await screen.findByText(artifact.id);
  load();
  await screen.findByText(/无法确认交付|could not be verified/);
  expect(screen.queryByText(artifact.id)).toBeNull();
  load();
  await waitFor(() => expect(expire).toHaveBeenCalledWith("browser"));
  expect(screen.queryByText("native provider diagnostic")).toBeNull();
});

it("shows the observed rollback and removes it if the revision no longer matches", async () => {
  const target = { applicationId: "quotes", deploymentId: "store", component: "web", generation: 1, resourceVersion: 2 };
  const reply = (revision: string) => Response.json({ ...state, enrollment: { destination, target }, deliveries: [{
    ...state.deliveries[0], phase: "ROLLED_BACK", handoff: { generation: 3, sourceGeneration: 1, expectedResourceVersion: 4,
      observedResourceVersion: 6, operationId: "restore-23", previousRevisionId: "revision-1", applicationRevisionId: revision }
  }] });
  vi.stubGlobal("fetch", vi.fn().mockResolvedValueOnce(reply("revision-1")).mockResolvedValueOnce(reply("revision-2")));
  render(view());
  load();
  await screen.findByText("restore-23");
  expect(screen.getByText("quotes / store / web")).toBeTruthy();
  expect(screen.getByText("revision-1")).toBeTruthy();
  load();
  await screen.findByText(/无法确认交付|could not be verified/);
  expect(screen.queryByText("restore-23")).toBeNull();
});

it("ignores a delayed reply after switching the pipeline", async () => {
  let finish!: (value: Response) => void;
  const pending = new Promise<Response>((resolve) => { finish = resolve; });
  vi.stubGlobal("fetch", vi.fn().mockReturnValueOnce(pending).mockResolvedValueOnce(Response.json({
    projectId: "shipping", pipelineId: "dispatch", revisionDigest: "", checks: [], deliveries: [], artifacts: []
  })));
  render(view());
  load();
  load("dispatch");
  await screen.findByText("shipping / dispatch");
  finish(Response.json(state));
  await new Promise((resolve) => setTimeout(resolve, 0));
  expect(screen.getByText("shipping / dispatch")).toBeTruthy();
  expect(screen.queryByText(artifact.id)).toBeNull();
});

const slot = {
  digest, online: true, lastSeen: observedAt,
  profile: {
    id: "node-one", scope: { tenantId: "tenant" }, repository: "team/orders", registryPin: digest,
    source: { adapterId: "source-adapter-gitea-v1", endpointOrigin: "https://git-23001-" + "f".repeat(48) + ".managed.matrix.invalid:13306",
      webhookSecretRef: "hook", fetchCredentialRef: "read", reportCredentialRef: "report" },
    binding: { sourceConnectionId: "source", externalRepositoryId: "1", repositoryPath: "team/orders", trustedDefaultBranch: "main" },
    target: { applicationId: "orders", deploymentId: "prod", component: "web", generation: 1, resourceVersion: 3 }
  }
};
const command = { executorId: "node-one", profileDigest: digest, revisionDigest: digest, package: "./cmd/orders", paused: false, deploy: true, expectedVersion: 0 };
const assigned = { id: "node-one", ready: true, version: 1, command, online: true, lastSeen: observedAt };
const configured = {
  ...state, checks: [], deliveries: [], artifacts: [], executor: assigned,
  enrollment: { destination: { ...destination, package: command.package }, target: slot.profile.target }
};

async function enterSetup() {
  render(view());
  fireEvent.click(screen.getByRole("button", { name: /创建流水线|Create pipeline/ }));
  fireEvent.change(screen.getByRole("combobox", { name: /Gitea/ }), { target: { value: "source" } });
  fireEvent.click(screen.getByRole("button", { name: /查找仓库|Find repositories/ }));
  fireEvent.click(await screen.findByRole("button", { name: /选择仓库|Use repository/ }));
}
it("rejects an executor advertised outside the effective tenant", async () => {
  const f = vi.fn().mockResolvedValueOnce(Response.json([{ ...slot, profile: { ...slot.profile, scope: { tenantId: "another" } } }]));
  vi.stubGlobal("fetch", f);
  render(view());
  fireEvent.click(screen.getByRole("button", { name: /创建流水线|Create pipeline/ }));
  fireEvent.change(screen.getByRole("combobox", { name: /Gitea/ }), { target: { value: "source" } });
  fireEvent.click(screen.getByRole("button", { name: /查找仓库|Find repositories/ }));
  await screen.findByText(/同名资源不匹配|existing resource differs/);
  expect(f).toHaveBeenCalledTimes(1);
  expect(screen.queryByText("team/orders")).toBeNull();
});

it("enables a confirmed revision through the form and drains the selected executor by version", async () => {
  const source = { ...body("source"), spec: slot.profile.source };
  const binding = { ...body("orders-repo"), spec: slot.profile.binding, projectId: "sales" };
  const pipeline = { ...body("orders"), projectId: "sales", draft: { spec: {
    repositoryBindingId: "orders-repo", triggerPolicy: "CHANGE", verificationProfile: "GO_1_26_OFFLINE_V1",
    dependencyEgress: "NONE", reporterPolicy: "CHANGE_CHECK_V1"
  } } };
  const deployment = { metadata: { ...body("prod").metadata, resourceVersion: 3 }, generation: 1, status: { phase: "READY", observedGeneration: 1 } };
  const f = vi.fn();
  for (const result of [[slot], deployment, body("sales"), missing(), source, missing(), binding,
    { ...source, status: { health: "READY" } }, { ...binding, status: { health: "READY" } }, missing(), pipeline,
    { pipeline: { ...pipeline, activeRevision: { contentDigest: digest } } }, assigned, configured,
    { ...assigned, ready: false, version: 2, command: { ...command, expectedVersion: 1, paused: true } }]) {
    f.mockResolvedValueOnce(result instanceof Response ? result : Response.json(result));
  }
  vi.stubGlobal("fetch", f);
  await enterSetup();
  for (const [field, value] of [["new-binding", "orders-repo"], ["new-pipeline", "orders"], ["go-entry", "./cmd/orders"]]) {
    fireEvent.change(document.querySelector('input[name="' + field + '"]')!, { target: { value } });
  }
  fireEvent.click(screen.getByRole("button", { name: /发布后自动部署|Automatically deploy/ }));
  fireEvent.click(screen.getByRole("button", { name: /创建并启用|Create and enable/ }));
  fireEvent.click(await screen.findByRole("button", { name: /暂停执行器|Pause executor/ }));
  await screen.findByRole("button", { name: /恢复执行器|Resume executor/ });
  const posts = f.mock.calls.filter(([, init]) => init.method === "POST");
  expect(posts.map(([url]) => url.split("/").pop())).toEqual(["source-connections", "repository-bindings", "pipelines", "activate", "executor", "executor"]);
  expect(posts[3]![1].headers["If-Match"]).toBe('"1"');
  expect(JSON.parse(posts[4]![1].body)).toEqual(command);
  expect(JSON.parse(posts[5]![1].body)).toEqual({ ...command, expectedVersion: 1, paused: true });
  for (const [, init] of posts) expect(init.headers["Idempotency-Key"]).toBeTruthy();
});

it("needs explicit repository consent and refuses a stale hosting generation before registering", async () => {
  const capacity = { scope: { tenantId: "tenant" }, sourceConnectionId: "source", registryPin: digest,
    repositories: [slot.profile.binding], artifactRepositories: ["team/orders"], hosting: true };
  const stale = { metadata: { id: "prod", scope: { tenantId: "tenant" }, resourceVersion: 4 },
    generation: 3, status: { phase: "READY", observedGeneration: 2, observedApplicationRevisionId: "previous" },
    spec: { applicationRevisionId: "current", components: [{ name: "web", replicas: 1 }] } };
  const requests = vi.fn().mockResolvedValueOnce(Response.json([])).mockResolvedValueOnce(Response.json({ online: true, digest, capacity, policy: { id: "commerce", parallelism: 1, paused: false, version: 2 }, members: [] }))
    .mockResolvedValueOnce(Response.json({ scope: { tenantId: "tenant" }, items: [{ ...stale,
      status: { phase: "READY", observedGeneration: 3, observedApplicationRevisionId: "current" }
    }] })).mockResolvedValueOnce(Response.json({ metadata: { id: "current", scope: { tenantId: "tenant" } },
      spec: { applicationId: "orders", components: [{ name: "web" }] } }))
    .mockResolvedValueOnce(Response.json({ ...stale, metadata: { ...stale.metadata, resourceVersion: 5 } }));
  vi.stubGlobal("fetch", requests);
  render(view());
  const fill = (key: string, value: string) => fireEvent.change(document.querySelector('[name="' + key + '"]')!, { target: { value } });
  fireEvent.click(screen.getByRole("button", { name: /创建流水线|Create pipeline/ }));
  fill("connection","source");
  fireEvent.click(screen.getByRole("button", { name: /查找仓库|Find repositories/ }));
  const confirm = await screen.findByRole("button", { name: /授权并注册|Authorize and register/ });
  fill("executorId","node-one");
  fill("repository","team/orders");
  fireEvent.click(screen.getByRole("radio"));
  expect((confirm as HTMLButtonElement).disabled).toBe(true);
  fireEvent.click(screen.getByRole("checkbox"));
  fireEvent.click(screen.getByRole("button", { name: /关联已有|Link existing/ }));
  fireEvent.click(await screen.findByRole("radio", { name: /orders \/ prod \/ web/ }));
  expect((screen.getByRole("checkbox") as HTMLInputElement).checked).toBe(false);
  fireEvent.click(screen.getByRole("checkbox"));
  fireEvent.click(confirm);
  await screen.findByText(/同名资源不匹配|existing resource differs/);
  expect(requests).toHaveBeenCalledTimes(5);
  for (const [,init] of requests.mock.calls) expect(init.method).not.toBe("POST");
});

it("requires a separate rollback confirmation and discards that confirmation on a query change", async () => {
  const delivery = { ...state.deliveries[0], phase: "DEPLOYED", version: 8, handoff: {
    sourceGeneration: 1, generation: 2, expectedResourceVersion: 3, observedResourceVersion: 5,
    previousRevisionId: "orders-r1", operationId: "deploy-one", applicationRevisionId: "orders-r2"
  } };
  const f = vi.fn().mockResolvedValueOnce(Response.json({ ...configured, deliveries: [delivery], artifacts: [artifact] }));
  vi.stubGlobal("fetch", f);
  render(view());
  load();
  fireEvent.click(await screen.findByRole("button", { name: /回滚部署|Roll back deployment/ }));
  await screen.findByRole("button", { name: /确认回滚|Confirm rollback/ });
  fireEvent.change(screen.getByRole("combobox"), { target: { value: "another-pipeline" } });
  expect(screen.queryByRole("button", { name: /确认回滚|Confirm rollback/ })).toBeNull();
  expect(f).toHaveBeenCalledTimes(1);
});

const shared = {
  online: true, digest, members: [slot.profile],
  capacity: { scope: { tenantId: "tenant" }, sourceConnectionId: "source", registryPin: digest, repositories: [slot.profile.binding], hosting: true },
  policy: { id: "commerce", version: 4, parallelism: 1, paused: false }
};
it("changes the budget and drains a pool without rewriting its registered pipeline", async () => {
  const expected = { ...shared.policy, version: 5, parallelism: 2, paused: true };
  const f = vi.fn();
  for (const response of [[{ ...slot, assignment: { pipelineId: "orders", command } }], shared, expected]) f.mockResolvedValueOnce(Response.json(response));
  vi.stubGlobal("fetch", f);
  render(view());
  fireEvent.click(screen.getByRole("button", { name: /管理执行器池|Manage executor pool/ }));
  fireEvent.change(screen.getByRole("combobox", { name: /Gitea/ }), { target: { value: "source" } });
  fireEvent.click(screen.getByRole("button", { name: /打开执行器池|Open pool/ }));
  await screen.findByText("orders");
  fireEvent.click(screen.getByRole("button", { name: /2 个名额|2 concurrent/ }));
  fireEvent.click(screen.getByRole("button", { name: /暂停整个池|Pause pool/ }));
  fireEvent.click(screen.getByRole("button", { name: /保存执行器池|Save pool/ }));
  await screen.findByText(/执行器池已暂停|Pool paused/);
  expect(f.mock.calls[2]![0]).toBe("/api/platform/devops/v1/source-connections/source/pool");
  expect(JSON.parse(f.mock.calls[2]![1].body)).toEqual(expected);
  expect(f).toHaveBeenCalledTimes(3);
});

it("opens a second authorization without reusing the first pipeline's consent or destination", async () => {
  const f = vi.fn().mockResolvedValueOnce(Response.json([slot])).mockResolvedValueOnce(Response.json(shared));
  vi.stubGlobal("fetch", f);
  render(view());
  fireEvent.click(screen.getByRole("button", { name: /创建流水线|Create pipeline/ }));
  fireEvent.change(screen.getByRole("combobox", { name: /Gitea/ }), { target: { value: "source" } });
  fireEvent.click(screen.getByRole("button", { name: /查找仓库|Find repositories/ }));
  fireEvent.click(await screen.findByRole("button", { name: /向池中添加流水线|Add pipeline to pool/ }));
  expect((await screen.findByRole("checkbox") as HTMLInputElement).checked).toBe(false);
  expect((document.querySelector('input[name="repository"]') as HTMLInputElement).value).toBe("");
  expect((screen.getByRole("button", { name: /授权并注册|Authorize and register/ }) as HTMLButtonElement).disabled).toBe(true);
  expect(f).toHaveBeenCalledTimes(2);
});

it("scales only selected nodes and refreshes observed state without changing membership", async () => {
  const nodes = ["east", "west", "south"].map((name, i) => ({
    id: "pool-" + "a".repeat(24) + "-" + String(i).repeat(64), name, state: "STANDBY"
  }));
  const capacity = { ...shared.capacity, nodes };
  const policy = { ...shared.policy, version: 5, parallelism: 3, minNodes: 2, nodeIds: nodes.map((n) => n.id).join(",") };
  const f = vi.fn();
  for (const value of [[slot], { ...shared, capacity }, policy, {
    ...shared, policy, capacity: { ...capacity, nodes: nodes.map((n, i) => i ? n : { ...n, state: "BUILDING" }) }
  }]) f.mockResolvedValueOnce(Response.json(value));
  vi.stubGlobal("fetch", f);
  render(view());
  fireEvent.click(screen.getByRole("button", { name: /管理执行器池|Manage executor pool/ }));
  fireEvent.change(screen.getByRole("combobox", { name: /Gitea/ }), { target: { value: "source" } });
  fireEvent.click(screen.getByRole("button", { name: /打开执行器池|Open pool/ }));
  const choices = await screen.findAllByRole("checkbox");
  expect(choices).toHaveLength(3);
  for (const c of [...choices].reverse()) fireEvent.click(c);
  fireEvent.click(screen.getByRole("button", { name: /3 个名额|3 concurrent/ }));
  fireEvent.click(screen.getByRole("button", { name: /2 台常驻|2 warm/ }));
  fireEvent.click(screen.getByRole("button", { name: /保存执行器池|Save pool/ }));
  await screen.findByText(/执行器池已启用|Pool enabled/);
  expect(JSON.parse(f.mock.calls[2]![1].body)).toEqual(policy);
  fireEvent.click(screen.getByRole("button", { name: /刷新节点|Refresh nodes/ }));
  await screen.findByText(/构建中|Building/);
  expect(f).toHaveBeenCalledTimes(4);
  fireEvent.click(choices[0]!);
  expect(screen.queryByRole("button", { name: /3 个名额|3 concurrent/ })).toBeNull();
});

it("configures private cloud scale to zero without sending instance or access details", async () => {
  const id = "pool-" + "a".repeat(24) + "-" + "b".repeat(64);
  const nodes = [{ id, name: "east", state: "READY", power: "RUNNING", instanceId: "bcde1345-9051-4404-bd21-851f4c6dd012" }];
  const policy = { ...shared.policy, version: 5, parallelism: 1, recycleSeconds: 30, nodeIds: id };
  const f = vi.fn();
  for (const value of [[slot], { ...shared, capacity: { ...shared.capacity, nodes } }, policy]) f.mockResolvedValueOnce(Response.json(value));
  vi.stubGlobal("fetch", f);
  render(view());
  fireEvent.click(screen.getByRole("button", { name: /管理执行器池|Manage executor pool/ }));
  fireEvent.change(screen.getByRole("combobox", { name: /Gitea/ }), { target: { value: "source" } });
  fireEvent.click(screen.getByRole("button", { name: /打开执行器池|Open pool/ }));
  fireEvent.click(await screen.findByRole("checkbox", { name: /east/ }));
  fireEvent.click(screen.getByRole("button", { name: /30 秒后回收|Reclaim after 30s/ }));
  fireEvent.click(screen.getByRole("button", { name: /空闲时归零|Scale to zero/ }));
  fireEvent.click(screen.getByRole("button", { name: /保存执行器池|Save pool/ }));
  await screen.findByText(/执行器池已启用|Pool enabled/);
  expect(JSON.parse(f.mock.calls[2]![1].body)).toEqual(policy);
});

const product = (closed = false) => <LocaleProvider><DevOpsWorkspace tenant="tenant" credential="browser"
  git zot hosting canProvision salesClosed={closed} version="1.0" /></LocaleProvider>;
const page = (items: unknown[], extra: object = {}) => Response.json({ scope: { tenantId: "tenant" }, items, ...extra });

it("opens a tenant from the signed product workspace and continues in the created project", async () => {
  const f = vi.fn();
  for (const reply of [page([]), page([]), page([]), missing(), Response.json(body("sales")),
    page([{ id: "sales", name: "Sales" }]), page([{ id: "source", name: "commerce" }]), page([])]) f.mockResolvedValueOnce(reply);
  vi.stubGlobal("fetch", f);
  render(product());
  fireEvent.change(await screen.findByRole("textbox"), { target: { value: "sales" } });
  fireEvent.click(screen.getByRole("button", { name: /开通并创建项目|Enable and create project/ }));
  await screen.findByRole("option", { name: /Sales/ });
  const writes = f.mock.calls.filter(([, init]) => init.method === "POST");
  expect(writes).toHaveLength(1);
  expect(writes[0]?.[0]).toBe("/api/platform/devops/v1/projects");
  expect(JSON.parse(writes[0]?.[1].body)).toEqual({ id: "sales", name: "sales" });
  expect(document.querySelector('input[name="pipeline"]')).toBeNull();
});

it("rejects directory pages crossing tenant boundaries and never treats denied discovery as an empty project", async () => {
  const f = vi.fn().mockResolvedValueOnce(page([{ id: "orders", name: "Orders" }], { nextAfter: "orders" }))
    .mockResolvedValueOnce(page([], { scope: { tenantId: "other" } }))
    .mockResolvedValueOnce(Response.json({}, { status: 403 }));
  vi.stubGlobal("fetch", f);
  render(product());
  await screen.findByText(/同名资源不匹配|existing resource differs/);
  expect(f.mock.calls[1]?.[0]).toBe("/api/platform/devops/v1/projects?after=orders");
  fireEvent.click(screen.getByRole("button", { name: /刷新资源|Reload resources/ }));
  await waitFor(() => expect(f).toHaveBeenCalledTimes(3));
  expect(screen.queryByRole("textbox")).toBeNull();
  expect(screen.queryByText("Orders")).toBeNull();
});

it("retains read access while sales are closed and scopes pipelines to the selected project", async () => {
  const f = vi.fn().mockResolvedValueOnce(page([{ id: "billing", name: "Billing" }, { id: "sales", name: "Sales" }]))
    .mockResolvedValueOnce(page([])).mockResolvedValueOnce(page([{ id: "orders", projectId: "sales", name: "Orders" }]));
  vi.stubGlobal("fetch", f);
  render(product(true));
  await screen.findByRole("option", { name: /Billing/ });
  expect(screen.queryByRole("option", { name: /Orders/ })).toBeNull();
  fireEvent.change(document.querySelector('select[name="project"]')!, { target: { value: "sales" } });
  await screen.findByRole("option", { name: /Orders/ });
  expect((screen.getByRole("button", { name: /创建流水线|Create pipeline/ }) as HTMLButtonElement).disabled).toBe(true);
  expect(screen.queryByRole("button", { name: /新建项目|New project/ })).toBeNull();
});

it("uses the combined gateway throughout discovery without constructing a route from the product listing", async () => {
  const f = vi.fn().mockResolvedValueOnce(page([{ id: "orders", name: "Orders" }]))
    .mockResolvedValueOnce(page([{ id: "team", name: "Team" }])).mockResolvedValueOnce(page([]));
  vi.stubGlobal("fetch", f);
  render(<LocaleProvider><DevOpsWorkspace tenant="tenant" credential="browser"
    routes={{ devops: "/api/devops/v1/", hosting: "/api/paas/v1/" }}
    git={false} zot={false} hosting canProvision salesClosed={false} version="1.0" /></LocaleProvider>);
  await screen.findByRole("option", { name: /Orders/ });
  expect(f.mock.calls.map(([url]) => url)).toEqual(["/api/devops/v1/projects", "/api/devops/v1/source-connections", "/api/devops/v1/pipelines"]);
  expect((screen.getByRole("button", { name: /创建流水线|Create pipeline/ }) as HTMLButtonElement).disabled).toBe(false);
});

it("opens a listed pipeline and switches to live hosting targets without retaining the previous artifact", async () => {
  const scope = { tenantId: "tenant" };
  const f = vi.fn().mockResolvedValueOnce(Response.json(state)).mockResolvedValueOnce(page([
    { metadata: { id: "live", scope, resourceVersion: 9 }, generation: 2, spec: {
      applicationRevisionId: "app-v2", components: [{ name: "web", replicas: 1 }, { name: "sleeping", replicas: 0 }]
    }, status: { phase: "READY", observedGeneration: 2, observedApplicationRevisionId: "app-v2" } }
  ])).mockResolvedValueOnce(Response.json({ metadata: { id: "app-v2", scope },
    spec: { applicationId: "orders-app", components: [{ name: "web" }, { name: "sleeping" }] } }));
  vi.stubGlobal("fetch", f);
  const section = (tab: "environments" | "pipelines") => <LocaleProvider><PipelineConsole key={tab} view={tab}
    tenant="tenant" credential="browser" routes={installedRoutes} canProvision canCreate hosting project="sales" onCreated={() => {}}
    directory={{ connections: [], pipelines: [{ name: "Order delivery", id: "orders", projectId: "sales" }], projects: [] }}
  /></LocaleProvider>;
  const screenView = render(section("pipelines"));
  fireEvent.click(screen.getByRole("button", { name: /^查看$|^View$/ }));
  await screen.findByText(artifact.id);
  screenView.rerender(section("environments"));
  await screen.findByText("live / web");
  expect(screen.queryByText(/sleeping/)).toBeNull();
  expect(screen.queryByText(artifact.id)).toBeNull();
  expect(f.mock.calls.map(([url]) => url)).toEqual(["/api/platform/devops/v1/pipelines/orders/delivery",
    "/api/platform/paas/v1/deployments", "/api/platform/paas/v1/application-revisions/app-v2"]);
});
