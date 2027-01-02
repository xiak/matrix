import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { ContentPage, Sider, TableHistoryProvider } from "@ui/xiak";
import { LocaleProvider } from "@/i18n/LocaleProvider";
import { deliveryClient, installedRoutes, readNodeLog } from "../repositories/delivery";
import { moduleUsage } from "../repositories/moduleUsage";
import { checkHistory, checkMetrics, reviewRisks, type HistoryItem } from "../repositories/checkMetrics";
import { changeTiming } from "../repositories/changeTiming";
import { proposedScope } from "../repositories/hostingPermissions";
import ProjectChanges from "./ProjectChanges";
import { supplyChain, verifiedSBOM } from "../repositories/supplyChain";
import { registrationClient } from "../repositories/registration";
import { setupClient } from "../repositories/provisioning";
import { repositoryBindingsClient, type RepositoryBinding } from "../repositories/repositoryBindings";
import { taskCatalog } from "../repositories/taskCatalog";
import { checkPlan } from "../repositories/planCheck";
import { hostingObserver } from "../repositories/hostingObserver";
import DeliveryInsights from "./DeliveryInsights";
import { RiskAlerts, useRiskInbox, type RiskTarget } from "./RiskInbox";
import { validateInbox, validateRegister, validateSubscriptions, type RiskInbox, type RiskRegister } from "../repositories/riskFollowUp";
import DeploymentWatch from "./DeploymentWatch";
import { watchClient } from "../repositories/deploymentWatch";
import DevOpsWorkspace from "./DevOpsWorkspace";
import PipelineConsole from "./PipelineConsole";
import ProjectCreation from "./ProjectCreation";
import ProjectRepositories from "./ProjectRepositories";
import { WorkflowTrace } from "./WorkflowRun";
import { jobLayout, runGraphDensity } from "./jobLayout";

const expire = vi.fn();
vi.mock("@/features/auth/application/RoleSessionProvider", () => ({ useExpireEffectiveCredential: () => expire }));
afterEach(() => { cleanup(); window.history.replaceState(null, ""); vi.unstubAllGlobals(); vi.clearAllMocks(); });

const body = (id: string) => ({ metadata: { id, scope: { tenantId: "tenant" }, resourceVersion: 1 } });
const missing = () => Response.json({ code: "NOT_FOUND" }, { status: 404 });
const digest = "sha256:" + "a".repeat(64);
const commit = "2".repeat(40);
const runId = "pipeline-run-" + "b".repeat(48);
const observedAt = "2026-12-20T01:02:03Z";
const destination = { scope: { tenantId: "tenant" }, projectId: "sales", pipelineId: "orders", repository: "team/orders", revisionDigest: digest };
const candidate = { runId, headCommit: "e".repeat(40), mergeCommit: commit, changeNumber: 23, revisionDigest: digest };
const artifact = { id: "artifact-" + "e".repeat(64), input: { runId, destination, mergeCommit: commit }, manifestDigest: digest };
const receipt = (phase: string, version: number, handoff?: object) => ({ phase, version, attempt: 1, observedAt, handoff });
const published = [receipt("BUILDING", 1), receipt("PUBLISHING", 2), receipt("PUBLISHED", 3)];
const deploying = { sourceGeneration: 1, generation: 2, expectedResourceVersion: 3, previousRevisionId: "revision-1" };
const deployed = { ...deploying, observedResourceVersion: 5, operationId: "deploy-23", applicationRevisionId: "revision-2" };
const deployingHistory = [...published, receipt("DEPLOYING", 4, deploying), receipt("DEPLOYED", 5, deployed)];
const rolling = { ...deploying, generation: 3, expectedResourceVersion: 5 };
const stages = (...statuses: string[]) => ["CHECK", "MERGE", "BUILD", "PUBLISH", "DEPLOY", "ROLLBACK"]
  .map((key, i) => ({ key, state: statuses[i] ?? "SKIPPED" }));
const flow = {
  runId, changeNumber: 23, headCommit: candidate.headCommit, revisionDigest: digest, checkState: "SUCCEEDED",
  startedAt: observedAt, updatedAt: observedAt, completedAt: observedAt,
  stages: stages("SUCCEEDED", "SUCCEEDED", "SUCCEEDED", "SUCCEEDED"), history: published
};
const state = {
  flows: [flow],
  pipelineId: "orders", projectId: "sales", revisionDigest: digest, enrollment: { destination },
  checks: [{ runId, state: "SUCCEEDED", headCommit: candidate.headCommit, changeNumber: 23, updatedAt: observedAt }],
  deliveries: [{ candidate, phase: "PUBLISHED", attempt: 1, version: 3, observedAt, artifact }], artifacts: [artifact]
};
const view = (id = "tenant", salesClosed = false, routes = installedRoutes) => <LocaleProvider><PipelineConsole routes={routes} salesClosed={salesClosed} tenant={id} credential="browser" directory={{
  projects: [{ id: "sales", name: "Sales" }], connections: [{ id: "source", name: "commerce" }],
  pipelines: ["orders", "dispatch", "another-pipeline"].map((key) => ({ id: key, projectId: "sales", name: key }))
}} project="sales" hosting canProvision canCreate onCreated={() => {}} /></LocaleProvider>;
function load(id = "orders") {
  fireEvent.change(screen.getByRole("combobox", { name: /^流水线$|^Pipeline$/ }), { target: { value: id } });
  fireEvent.click(screen.getByRole("button", { name: /查看|刷新|View|Refresh/ }));
}

it("opens a pipeline shortcut from the current project without prefetching runs or showing other projects", async () => {
  const fetcher = vi.fn().mockResolvedValueOnce(Response.json(state));
  vi.stubGlobal("fetch", fetcher);
  render(<LocaleProvider><PipelineConsole tenant="tenant" project="sales" credential="browser" routes={installedRoutes}
    directory={{ projects: [{ id: "sales", name: "Sales" }], connections: [], pipelines: [
      { id: "other", projectId: "other", name: "Foreign" },
      { id: "orders", projectId: "sales", name: "Checkout" }
    ] }} canCreate={false} hosting={false} canProvision={false} salesClosed={false} onCreated={() => {}} /></LocaleProvider>);
  expect(document.querySelector("[data-pipeline-shortcut=other]")).toBeNull();
  expect(fetcher).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: /Checkout/ }));
  await screen.findByRole("region", { name: /运行详情|Run details/ });
  expect(fetcher).toHaveBeenCalledTimes(1);
  expect(fetcher.mock.calls[0]?.[0]).toBe("/api/platform/devops/v1/pipelines/orders/delivery?view=workbench");
  expect(document.querySelector("[data-pipeline-shortcut]")).toBeNull();
});

it("opens the whole pipeline row, keeps focus and refreshes only the selected pipeline", async () => {
  let finish!: (response: Response) => void;
  const fetcher = vi.fn().mockImplementationOnce(() => new Promise<Response>(resolve => { finish = resolve; }))
    .mockResolvedValueOnce(Response.json(state));
  vi.stubGlobal("fetch", fetcher);
  render(<LocaleProvider><PipelineConsole view="pipelines" routes={installedRoutes} tenant="tenant"
    credential="browser" project="sales" directory={{ projects: [], connections: [], pipelines: [
      { name: "Checkout", id: "orders", projectId: "sales" },
      { name: "Checkout", id: "dispatch", projectId: "sales" },
      { name: "Private", id: "internal", projectId: "other" }
    ] }} canCreate={false} hosting={false} canProvision={false} salesClosed={false} onCreated={() => {}} /></LocaleProvider>);
  const list = within(screen.getByRole("group", { name: /流水线|Pipelines/ }));
  expect(list.getAllByRole("button")).toHaveLength(2);
  const toggle = document.querySelector('[data-search-toggle="pipeline-search"]')!;
  fireEvent.click(toggle);
  const field = screen.getByRole("searchbox");
  fireEvent.change(field, { target: { value: "DISPATCH" } });
  expect(list.getAllByRole("button")).toHaveLength(1);
  expect(list.getByRole("button", { name: "Checkout dispatch" })).toBeTruthy();
  fireEvent.click(toggle);
  expect(screen.queryByRole("searchbox")).toBeNull();
  expect(document.activeElement).toBe(toggle);
  const orders = list.getByRole("button", { name: "Checkout orders" });
  const dispatch = list.getByRole("button", { name: "Checkout dispatch" });
  expect(fetcher).not.toHaveBeenCalled();
  orders.focus();
  fireEvent.click(within(orders).getByText("Checkout"));
  expect(orders.getAttribute("aria-busy")).toBe("true");
  fireEvent.click(orders);
  fireEvent.click(dispatch);
  expect(fetcher).toHaveBeenCalledTimes(1);
  await act(async () => finish(Response.json(state)));
  expect(document.activeElement).toBe(orders);
  expect(orders.getAttribute("aria-current")).toBe("true");
  expect(orders.getAttribute("aria-description")).toMatch(/刷新|Refresh/);
  expect(dispatch.hasAttribute("aria-current")).toBe(false);
  const refresh = orders.querySelector("svg:last-child");
  fireEvent.click(orders);
  expect(orders.getAttribute("aria-busy")).toBe("true");
  expect(orders.querySelector("svg:last-child")).toBe(refresh);
  fireEvent.click(orders);
  await waitFor(() => expect(orders.getAttribute("aria-busy")).not.toBe("true"));
  expect(fetcher.mock.calls.map(([url]) => url)).toEqual(Array(2).fill("/api/platform/devops/v1/pipelines/orders/delivery?view=workbench"));
});

it("correlates the MR with the immutable artifact and renders log output as text", async () => {
  const fetcher = vi.fn().mockResolvedValueOnce(Response.json(state)).mockResolvedValueOnce(Response.json({
    ...chunks(0, 1).page, chunks: [{ ...chunks(0, 1).page.chunks[0]!, content: "<b>private output</b>" }]
  }));
  vi.stubGlobal("fetch", fetcher);
  const page = render(view());
  expect(fetcher).not.toHaveBeenCalled();
  load();
  await screen.findByRole("region", { name: /运行详情|Run details/ });
  expect(fetcher.mock.calls[0]?.[0]).toBe("/api/platform/devops/v1/pipelines/orders/delivery?view=workbench");
  const detail = within(screen.getByRole("region", { name: /运行详情|Run details/ }));
  expect(detail.getByText("MR #23")).toBeTruthy();
  expect(detail.getByText(digest, { selector: "[data-step] code" })).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: /日志|Logs/ }));
  await screen.findByText("<b>private output</b>");
  expect(fetcher.mock.calls[1]?.[0]).toContain(runId + "/logs?afterSequence=0");
  page.rerender(view("other"));
  expect(screen.queryByText(artifact.id)).toBeNull();
  expect(screen.queryByText("<b>private output</b>")).toBeNull();
});

const chunks = (afterSequence: number, nextSequence: number, truncated = false) => ({
  type: "PAGE", page: {
    apiVersion: "devops.matrix.xiak.com/v1", kind: "PipelineRunLogPage", runId, readAt: observedAt,
    afterSequence, nextSequence, truncated, hasMore: false,
    chunks: nextSequence === afterSequence ? [] : [{
      sequence: nextSequence, step: { ordinal: 1, kind: "GO_TEST" }, expiresAt: "2027-01-02T00:00:00Z",
      content: "[stdout] **纯文本** <b>trace " + nextSequence + "</b>\n"
    }]
  }
});
const insight = (throughSequence: number) => ({
  type: "INSIGHT", runId, throughSequence, stage: "VERIFY", state: "VERIFYING", observedAt,
  source: "MATRIX", format: "MARKDOWN", markdown: "### 核验 " + throughSequence + "\n\n- **步骤** \x60GO_TEST\x60"
});
const endLog = (nextSequence: number, reason = "COMPLETE") => ({ type: "END", runId, nextSequence, reason });
const line = (obj: unknown) => JSON.stringify(obj) + "\n";
const nodeFrame = (after: number, ...nodes: [1 | 2, number][]) => {
  const frame = chunks(after, after + nodes.length);
  return { ...frame, page: { ...frame.page, chunks: nodes.map(([ordinal, nodeSequence], index) => ({
    ...frame.page.chunks[0]!, sequence: after + index + 1, nodeSequence, attempt: 1,
    step: { ordinal, kind: ordinal === 1 ? "GO_TEST" : "GO_VET" }
  })) } };
};
const stream = (body: BodyInit) => new Response(body, { headers: { "Content-Type": "application/x-ndjson; charset=utf-8" } });
const output = (...frames: unknown[]) => stream(frames.map(line).join(""));
const logAction = (key: string) => document.querySelector<HTMLButtonElement>('[data-action="' + key + '-log"]')!;

it("follows MR output on demand, pairs split UTF-8 frames, and renders only trusted Markdown as inert React nodes", async () => {
  const markdown = insight(1).markdown + "\n\n~~~sh\nsample\n~~~\n\n[help](https://example.invalid) ![image](x)\n\n<div>unsafe</div>";
  const encoded = new TextEncoder().encode(line(chunks(0, 1)) + line({ ...insight(1), markdown }) + line(endLog(1)));
  const fetcher = vi.fn().mockResolvedValueOnce(Response.json(state)).mockResolvedValueOnce(stream(new ReadableStream({
    start(controller) { for (const byte of encoded) controller.enqueue(Uint8Array.of(byte)); controller.close(); }
  })));
  vi.stubGlobal("fetch", fetcher);
  render(view());
  load();
  await screen.findByRole("button", { name: /跟随输出|Follow output/ });
  expect(fetcher).toHaveBeenCalledTimes(1);
  expect(logAction("read").textContent).toMatch(/MR/);
  logAction("follow").focus();
  fireEvent.click(logAction("follow"));
  await waitFor(() => expect(document.querySelector('[data-log-stream="complete"]')).toBeTruthy());
  expect(fetcher.mock.calls[1]?.[0]).toBe("/api/platform/devops/v1/runs/" + runId + "/log-stream?afterSequence=0&lang=zh-CN");
  const raw = document.querySelector('[data-log-sequence="1"][data-log-step="GO_TEST"]')!;
  expect(raw.textContent).toContain("**纯文本** <b>trace 1</b>");
  expect(raw.querySelector("strong,b")).toBeNull();
  const note = document.querySelector('[data-log-insight="MATRIX"][data-through-sequence="1"]')!;
  expect(note.querySelector("h4")?.textContent).toBe("核验 1");
  expect(note.querySelector("li strong")?.textContent).toBe("步骤");
  expect(note.querySelector("li code")?.textContent).toBe("GO_TEST");
  expect(note.querySelector("pre code")?.textContent).toBe("sample");
  expect(note.querySelector("a,img,script,iframe,button")).toBeNull();
  expect(note.textContent).not.toContain("unsafe");
  fireEvent.click(logAction("raw"));
  expect(document.querySelector("[data-log-insight]")).toBe(note);
  expect(raw.querySelector("pre")?.textContent).toBe("[stdout] **纯文本** <b>trace 1</b>\n");
  fireEvent.click(logAction("raw"));
  expect(screen.getByText("核验 1")).toBeTruthy();
  expect(fetcher).toHaveBeenCalledTimes(2);
  fireEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: /^(关闭|Close)$/ }));
  expect(document.querySelector("[data-log-insight]")).toBeNull();
  expect(document.activeElement).toBe(logAction("follow"));
});

it("keeps node positions on reverse completion and uses the run cursor across reconnections", async () => {
  const first = nodeFrame(0, [2, 1], [2, 2]);
  const second = nodeFrame(2, [1, 1], [1, 2]);
  const fetcher = vi.fn().mockResolvedValueOnce(Response.json(state))
    .mockResolvedValueOnce(output(first, insight(2), endLog(2, "CONTINUE")))
    .mockResolvedValueOnce(output(second, insight(4), endLog(4)));
  vi.stubGlobal("fetch", fetcher);
  render(view()); load(); await screen.findByRole("button", { name: /跟随输出|Follow output/ }); fireEvent.click(logAction("follow"));
  await screen.findByText("核验 4");
  expect(fetcher.mock.calls[2]?.[0]).toContain("afterSequence=2&");
  expect(document.querySelector('[data-log-sequence="2"][data-log-step="GO_VET"][data-log-node-sequence="2"]')).toBeTruthy();
  expect(document.querySelector('[data-log-sequence="3"][data-log-step="GO_TEST"][data-log-node-sequence="1"]')
    ?.textContent).toContain("节点内第 1 块");
  expect(document.querySelectorAll("[data-log-sequence]")).toHaveLength(4);
  expect(document.querySelector('[data-log-stream="complete"]')).toBeTruthy();
});

it("retains the last verified node cursor when a later stream returns to a completed node", async () => {
  const fetcher = vi.fn().mockResolvedValueOnce(Response.json(state))
    .mockResolvedValueOnce(output(nodeFrame(0, [2, 1], [1, 1]), insight(2), endLog(2, "CONTINUE")))
    .mockResolvedValueOnce(output(nodeFrame(2, [2, 1]), insight(3), endLog(3)));
  vi.stubGlobal("fetch", fetcher);
  render(view()); load(); await screen.findByRole("button", { name: /跟随输出|Follow output/ }); fireEvent.click(logAction("follow"));
  await waitFor(() => expect(document.querySelector('[data-log-stream="interrupted"]')).toBeTruthy());
  expect(document.querySelectorAll("[data-log-sequence]")).toHaveLength(2);
  expect(document.querySelector('[data-through-sequence="2"]')).toBeTruthy();
});

it("retains only confirmed pairs on interruption, preserves gaps and restarts at the exact cursor", async () => {
  const fetcher = vi.fn().mockResolvedValueOnce(Response.json(state))
    .mockResolvedValueOnce(output(chunks(0, 2, true), insight(2), chunks(2, 3)))
    .mockResolvedValueOnce(output(chunks(2, 3), insight(3), endLog(3, "CONTINUE")))
    .mockResolvedValueOnce(output(chunks(3, 4), insight(4), endLog(4)));
  vi.stubGlobal("fetch", fetcher);
  render(view()); load(); await screen.findByRole("button", { name: /跟随输出|Follow output/ }); fireEvent.click(logAction("follow"));
  await screen.findByText(/部分日志已过期或缺失/);
  expect(document.querySelector('[data-log-sequence="3"]')).toBeNull();
  fireEvent.click(logAction("resume"));
  await screen.findByText("核验 4");
  expect(screen.queryByText("核验 2")).toBeNull();
  expect(document.querySelectorAll("[data-log-sequence]")).toHaveLength(3);
  expect(fetcher.mock.calls[2]?.[0]).toContain("afterSequence=2&");
  expect(fetcher.mock.calls[3]?.[0]).toContain("afterSequence=3&");
  expect(screen.getByText(/部分日志已过期或缺失/)).toBeTruthy();
});

it.each([401, 403, 404, "DENIED"])("clears the output and snapshot after access loss %s", async failure => {
  const fetcher = vi.fn().mockResolvedValueOnce(Response.json(state))
    .mockResolvedValueOnce(output(chunks(0, 1), insight(1), endLog(1, "UNAVAILABLE")))
    .mockResolvedValueOnce(typeof failure === "number" ? new Response(null, { status: failure }) :
      output(chunks(1, 2), insight(2), endLog(2, failure)));
  vi.stubGlobal("fetch", fetcher);
  render(view()); load(); await screen.findByRole("button", { name: /跟随输出|Follow output/ }); fireEvent.click(logAction("follow"));
  await screen.findByText("核验 1");
  fireEvent.click(logAction("resume"));
  await waitFor(() => expect(document.querySelector("[data-log-insight]")).toBeNull());
  expect(document.querySelector("[data-log-sequence]")).toBeNull();
  expect(logAction("resume")).toBeNull();
  expect(expire).toHaveBeenCalledTimes(failure === 401 ? 1 : 0);
});

it("cancels a pending stream on pause or identity change and never invents a line for an empty page", async () => {
  const cancel = vi.fn();
  const pending = () => stream(new ReadableStream({
    start(ctrl) { ctrl.enqueue(new TextEncoder().encode(line(chunks(0, 0)) + line(insight(0)))); }, cancel
  }));
  const fetcher = vi.fn().mockResolvedValueOnce(Response.json(state)).mockResolvedValueOnce(pending()).mockResolvedValueOnce(pending());
  vi.stubGlobal("fetch", fetcher);
  const page = render(view()); load(); await screen.findByRole("button", { name: /跟随输出|Follow output/ }); fireEvent.click(logAction("follow"));
  await screen.findByText("核验 0");
  expect(document.querySelector("[data-log-sequence]")).toBeNull();
  fireEvent.click(logAction("pause"));
  expect(cancel).toHaveBeenCalledTimes(1);
  fireEvent.click(logAction("resume"));
  await waitFor(() => expect(fetcher).toHaveBeenCalledTimes(3));
  page.rerender(view("other"));
  expect(cancel).toHaveBeenCalledTimes(2);
  expect(document.querySelector("[data-log-insight]")).toBeNull();
});

const sample = (task = "GO_TEST", at = observedAt) => ({
  node: { task, attempt: 1 }, throughBytes: 64, content: "[stdout] **live** <b>" + task + "</b>\n",
  observedAt: at, expiresAt: new Date(Date.parse(at) + 12000).toISOString()
});
it("replaces live samples without advancing evidence and clears them on pause, sealing and loss of access", async () => {
  let push!: (...frames: unknown[]) => void;
  const pending = () => stream(new ReadableStream<Uint8Array>({
    start(ctrl) { push = (...frames) => ctrl.enqueue(new TextEncoder().encode(frames.map(line).join(""))); }
  }));
  const fetcher = vi.fn().mockResolvedValueOnce(Response.json(state)).mockImplementation(async () => pending());
  vi.stubGlobal("fetch", fetcher);
  render(view()); load(); await screen.findByRole("button", { name: /跟随输出|Follow output/ }); fireEvent.click(logAction("follow"));
  await waitFor(() => expect(fetcher).toHaveBeenCalledTimes(2));
  const at = new Date().toISOString();
  const first = { type: "PAGE", page: { ...chunks(0, 0).page, readAt: at }, previews: [sample("GO_TEST", at), sample("GO_VET", at)] };
  const note = { ...insight(0), observedAt: at };
  await act(async () => push(first));
  expect(document.querySelector("[data-log-preview]")).toBeNull();
  await act(async () => push(note));
  expect(document.querySelectorAll("[data-log-preview]")).toHaveLength(2);
  const testPanel = document.querySelector("[data-log-preview=GO_TEST]")!;
  const vetPanel = document.querySelector("[data-log-preview=GO_VET]")!;
  fireEvent.click(testPanel.querySelector("[data-action=raw-log]")!);
  expect(testPanel.querySelector("time")).toBeTruthy();
  expect(vetPanel.querySelector("time")).toBeNull();
  expect(fetcher).toHaveBeenCalledTimes(2);
  expect(document.querySelector("[data-log-preview] b")).toBeNull();
  expect(document.querySelector("[data-through-sequence='0']")?.textContent).not.toContain("**live**");
  expect(document.querySelector("[data-log-sequence]")).toBeNull();
  fireEvent.click(logAction("pause"));
  expect(document.querySelector("[data-log-preview]")).toBeNull();
  fireEvent.click(logAction("resume"));
  await waitFor(() => expect(fetcher).toHaveBeenCalledTimes(3));
  expect(fetcher.mock.calls[2]?.[0]).toContain("afterSequence=0&");
  const final = nodeFrame(0, [2, 1]);
  final.page.readAt = at;
  final.page.chunks[0]!.expiresAt = new Date(Date.parse(at) + 3600000).toISOString();
  await act(async () => push(first, note, { ...final, previews: [{ ...sample("GO_TEST", at), throughBytes: 80, content: "[stderr] next\n" }] },
    { ...insight(1), observedAt: at }));
  expect(document.querySelector("[data-log-preview='GO_TEST'] pre")?.textContent).toBe("[stderr] next\n");
  expect(document.querySelector("[data-log-preview='GO_VET']")).toBeNull();
  expect(document.querySelector("[data-log-sequence='1'][data-log-step='GO_VET']")).toBeTruthy();
  await act(async () => push(endLog(1, "DENIED")));
  expect(document.querySelector("[data-log-stream='denied']")).toBeTruthy();
  expect(document.querySelector("[data-log-preview], [data-log-sequence]")).toBeNull();
});

it("keeps overlapping lines in place and shows repeated new lines once per occurrence without restarting the stream", async () => {
  let push!: (value: string) => void;
  const fetcher = vi.fn().mockResolvedValueOnce(Response.json(state)).mockResolvedValueOnce(stream(new ReadableStream({
    start(ctrl) { push = value => ctrl.enqueue(new TextEncoder().encode(value)); }
  })));
  vi.stubGlobal("fetch", fetcher);
  render(view()); load(); await screen.findByRole("button", { name: /跟随输出|Follow output/ }); fireEvent.click(logAction("follow"));
  await waitFor(() => expect(fetcher).toHaveBeenCalledTimes(2));
  const at = new Date().toISOString();
  const emit = (content: string, throughBytes: number) => act(async () => push(
    line({ ...chunks(0, 0), page: { ...chunks(0, 0).page, readAt: at },
      previews: [{ ...sample("GO_TEST", at), content, throughBytes }] }) + line({ ...insight(0), observedAt: at })
  ));
  await emit("[stdout] one\n[stdout] two\n", 64);
  const preview = document.querySelector("[data-log-preview=GO_TEST]")!;
  const log = preview.querySelector("pre")!;
  const second = log.lastElementChild;
  const next = "[stdout] two\n[stderr] three\n[stderr] three\n[stdout] two\n";
  await emit(next, 96);
  expect(log.firstElementChild).toBe(second);
  expect(log.textContent).toBe(next);
  expect(log.children).toHaveLength(4);
  const collapse = preview.querySelector<HTMLButtonElement>("button[aria-expanded]")!;
  fireEvent.click(collapse);
  expect(collapse.getAttribute("aria-expanded")).toBe("false");
  await emit("[stdout] two\n[stdout] four\n", 112);
  fireEvent.click(collapse);
  expect(collapse.getAttribute("aria-expanded")).toBe("true");
  expect(log.textContent).toBe("[stdout] two\n[stdout] four\n");
  expect(fetcher).toHaveBeenCalledTimes(2);
});

it("keeps run history selected while switching from dependencies to another task's logs", async () => {
  vi.stubGlobal("ResizeObserver", class { observe() {} disconnect() {} });
  const { default: PipelineRunPreview } = await import("./PipelineRunPreview");
  render(<LocaleProvider><PipelineRunPreview backLabel="返回流水线" onBack={() => {}} /></LocaleProvider>);
  const commits = screen.getByRole("tab", { name: /关联提交/ });
  fireEvent.keyDown(commits, { key: "Enter" });
  expect(screen.getByRole("tabpanel", { name: /关联提交/ }).textContent).toContain("调整免运费门槛");
  fireEvent.click(screen.getByRole("button", { name: "查看日志" }));
  const task = within(screen.getByRole("dialog"));
  expect(task.getByRole("tab", { name: "任务日志", selected: true })).toBeTruthy();
  fireEvent.keyDown(task.getByRole("tab", { name: "依赖关系" }), { key: "Enter" });
  const related = task.getByRole("tabpanel", { name: "依赖关系" });
  fireEvent.click(within(related).getByRole("button", { name: /编译 AMD64/ }));
  expect(task.getByRole("tabpanel", { name: "任务日志" }).textContent).toContain("编译 AMD64");
  expect(commits.getAttribute("aria-selected")).toBe("true");
});

it("follows a growing feed during the return to latest and stops when the reader scrolls up", async () => {
  vi.stubGlobal("fetch", vi.fn().mockResolvedValueOnce(Response.json(state))
    .mockResolvedValueOnce(output(chunks(0, 1), insight(1), endLog(1))));
  render(view()); load(); await screen.findByRole("button", { name: /跟随输出|Follow output/ }); fireEvent.click(logAction("follow"));
  const feed = (await screen.findByText("核验 1")).closest<HTMLElement>('[role="region"]')!;
  let height = 600;
  Object.defineProperties(feed, { scrollHeight: { get: () => height }, clientHeight: { value: 300 } });
  feed.scrollTo = vi.fn();
  feed.scrollTop = 300;
  fireEvent.scroll(feed);
  feed.scrollTop = 0;
  fireEvent.scroll(feed);

  // Grow the output before the first smooth scroll has reached its target.
  const observations = new Set<() => void>();
  vi.stubGlobal("ResizeObserver", class {
    constructor(private notify: () => void) {}
    observe(el: Element) { if (el === feed || feed.contains(el)) observations.add(this.notify); }
    disconnect() { observations.delete(this.notify); }
  });
  fireEvent.click(screen.getByRole("button", { name: "回到最新输出" }));
  observations.forEach(notify => notify());
  feed.scrollTop = 80;
  fireEvent.scroll(feed);
  height = 900;
  observations.forEach(notify => notify());
  expect(feed.scrollTo).toHaveBeenLastCalledWith(expect.objectContaining({ top: 900 }));
  feed.scrollTop = 40;
  fireEvent.scroll(feed);
  height = 1100;
  observations.forEach(notify => notify());
  expect(feed.scrollTo).toHaveBeenLastCalledWith(expect.objectContaining({ top: 900 }));
});

it("presents a bounded live tail and expands every received line of a disjoint burst without a new read", async () => {
  let send!: (value: string) => void;
  const fetcher = vi.fn().mockResolvedValueOnce(Response.json(state)).mockResolvedValueOnce(stream(new ReadableStream({
    start(ctrl) { send = value => ctrl.enqueue(new TextEncoder().encode(value)); }
  })));
  vi.stubGlobal("fetch", fetcher);
  render(view()); load(); await screen.findByRole("button", { name: /跟随输出|Follow output/ }); fireEvent.click(logAction("follow"));
  await waitFor(() => expect(fetcher).toHaveBeenCalledTimes(2));
  const sendWindow = (start: number) => {
    const at = new Date().toISOString();
    const content = Array.from({ length: 200 }, (_, i) => "[stdout] " + (start + i) + "\n").join("");
    send(line({ type: "PAGE", page: { ...chunks(0, 0).page, readAt: at },
      previews: [{ ...sample("GO_TEST", at), content, throughBytes: start * 16 + content.length }] }) +
      line({ ...insight(0), observedAt: at }));
    return content;
  };
  let latest = "";
  await act(async () => { sendWindow(0); });
  await act(async () => { sendWindow(200); latest = sendWindow(400); });
  const panel = document.querySelector("[data-log-preview=GO_TEST]")!;
  expect(panel.querySelector("pre")!.textContent).toContain("[stdout] 599\n");
  expect(panel.querySelector("pre")!.textContent).not.toContain("[stdout] 400\n");
  fireEvent.click(logAction("raw"));
  expect(panel.querySelector("pre")!.textContent).toBe(latest);
  expect(fetcher).toHaveBeenCalledTimes(2);
  fireEvent.click(logAction("pause"));
  expect(document.querySelector("[data-log-preview]")).toBeNull();
});

it("discards a sample at its deadline while still waiting on the same stream", async () => {
  vi.stubGlobal("fetch", vi.fn().mockResolvedValueOnce(Response.json(state)).mockImplementation(async () => stream(new ReadableStream({
    start(ctrl) {
      const at = new Date().toISOString();
      const brief = { ...sample("GO_TEST", at), expiresAt: new Date(Date.parse(at) + 500).toISOString() };
      ctrl.enqueue(new TextEncoder().encode(line({ type: "PAGE", page: { ...chunks(0, 0).page, readAt: at }, previews: [brief] }) +
        line({ ...insight(0), observedAt: at })));
    }
  }))));
  render(view()); load(); await screen.findByRole("button", { name: /跟随输出|Follow output/ }); fireEvent.click(logAction("follow"));
  await screen.findByTitle(/实时预览 · 已验签/);
  await waitFor(() => expect(document.querySelector("[data-log-preview]")).toBeNull());
  expect(document.querySelector("[data-log-stream='waiting'] [data-through-sequence='0']")).toBeTruthy();
});

it.each([
  line(nodeFrame(0, [1, 1], [2, 1], [1, 1])) + line(insight(3)),
  line({ ...chunks(0, 0), previews: [sample(), sample()] }) + line(insight(0)),
  line({ ...chunks(0, 0), previews: [sample("OTHER")] }) + line(insight(0)),
  line({ ...chunks(0, 0), previews: [sample()] }) + line({ ...insight(0), state: "FAILED" }),
  line({ ...chunks(0, 0), previews: [{ ...sample(), throughBytes: 1 }] }) + line(insight(0)),
  line({ ...chunks(0, 0), previews: [{ ...sample(), content: "[stdout] partial" }] }) + line(insight(0)),
  line({ ...chunks(0, 0), previews: [{ ...sample(), expiresAt: observedAt }] }) + line(insight(0)),
  line({ ...nodeFrame(0, [1, 1]), previews: [sample()] }) + line(insight(1)),
  line(nodeFrame(0, [2, 1], [2, 1])) + line(insight(2)),
  line(nodeFrame(0, [1, 0])) + line(insight(1)),
  line(chunks(0, 2)) + line(insight(2)),
  line(chunks(0, 1)) + line(insight(2)),
  line(chunks(0, 1)) + line({ ...insight(1), source: "runner" }),
  line(chunks(0, 1)) + line({ ...insight(1), runId: "unrelated" }),
  line(chunks(0, 1)) + line({ ...insight(1), format: "HTML" }),
  line(chunks(0, 1)) + line({ ...insight(1), markdown: "重".repeat(2731) }),
  line(chunks(0, 1)) + JSON.stringify(insight(1)),
  "x".repeat(1740801)
])("discards unpaired, out-of-scope or invalid frames %#", async bytes => {
  const receive = vi.fn();
  const fetcher = vi.fn().mockResolvedValueOnce(stream(bytes));
  vi.stubGlobal("fetch", fetcher);
  const client = deliveryClient("tenant", "mxb1.s." + "1".repeat(64), { devops: "/api/devops/v1/", hosting: "/api/paas/v1/" });
  await expect(client.log.follow(runId, 0, "en", new AbortController().signal, receive)).rejects.toThrow();
  expect(fetcher.mock.calls[0]?.[0]).toBe("/api/devops/v1/runs/" + runId + "/log-stream?afterSequence=0&lang=en");
  expect(fetcher.mock.calls[0]?.[1]).toMatchObject({ cache: "no-store", credentials: "same-origin",
    headers: { "Matrix-Browser-Transport": "cookie", Accept: "application/x-ndjson" } });
  expect(receive).not.toHaveBeenCalled();
});

it("stops while hidden and resumes from the confirmed cursor only when still following", async () => {
  const changed = () => document.dispatchEvent(new Event("visibilitychange"));
  const hidden = vi.spyOn(document, "hidden", "get").mockReturnValue(false);
  const fetcher = vi.fn().mockResolvedValueOnce(Response.json(state))
    .mockResolvedValueOnce(output(chunks(0, 0), insight(0), endLog(0, "CONTINUE")))
    .mockResolvedValueOnce(output(chunks(0, 1), insight(1), endLog(1)));
  vi.stubGlobal("fetch", fetcher);
  try {
    render(view()); load(); fireEvent.click(await screen.findByRole("button", { name: /跟随输出|Follow output/ }));
    await screen.findByText("核验 0");
    hidden.mockReturnValue(true);
    act(() => { changed(); });
    await screen.findByText("页面不可见，已暂停");
    expect(fetcher).toHaveBeenCalledTimes(2);
    hidden.mockReturnValue(false);
    act(() => { changed(); });
    await screen.findByText("核验 1");
    expect(fetcher).toHaveBeenCalledTimes(3);
    expect(fetcher.mock.calls[2]?.[0]).toContain("afterSequence=0&");
  } finally {
    hidden.mockRestore();
  }
});

const buildResult = {
  sourceDigest: "sha256:" + "1".repeat(64), binaryDigest: "sha256:" + "2".repeat(64),
  manifestDigest: "sha256:" + "3".repeat(64), toolchain: "sha256:" + "4".repeat(64)
};
const builtDelivery = { candidate: { ...candidate, inputDigest: digest }, phase: "BUILT", attempt: 1, version: 2, observedAt, build: buildResult };
const filterName = /^(筛选|Filters)$/;
function chooseOption(trigger: HTMLElement, label: RegExp) {
  fireEvent.keyDown(trigger, { key: "Enter" });
  fireEvent.click(screen.getByRole("menuitemradio", { name: label }));
}
function chooseFilter(control: HTMLElement, label: RegExp) {
  fireEvent.click(control);
  fireEvent.click(screen.getByRole("option", { name: label }));
}

const builtFlow = { ...flow, reason: "PUBLICATION_AUTHORIZATION_REQUIRED",
  stages: stages("SUCCEEDED", "SUCCEEDED", "SUCCEEDED", "BLOCKED", "WAITING"),
  history: [receipt("BUILDING", 1), receipt("BUILT", 2)] };
const builtTimeline = { ...state, flows: [builtFlow], deliveries: [builtDelivery], artifacts: [] };
const publishingFlow = { ...flow, stages: stages("SUCCEEDED", "SUCCEEDED", "SUCCEEDED", "RUNNING", "WAITING"),
  history: [...builtFlow.history, receipt("PUBLISHING", 3)] };
const publishingDelivery = { candidate: builtDelivery.candidate, phase: "PUBLISHING", attempt: 1, version: 3, observedAt };
const publishingTimeline = { ...state, flows: [publishingFlow], deliveries: [publishingDelivery], artifacts: [] };
const verifiedFlow = { ...flow, history: [...publishingFlow.history, receipt("PUBLISHED", 4)] };
const verifiedTimeline = { ...state, flows: [verifiedFlow], deliveries: [{ ...state.deliveries[0], version: 4 }] };

it.each([installedRoutes, { devops: "/api/devops/v1/", hosting: "/api/paas/v1/" } as const])(
  "shows built evidence at the blocked publication and build stages without claiming publication via $devops", async (routes) => {
    const fetch = vi.fn().mockResolvedValueOnce(Response.json(builtTimeline))
      .mockResolvedValueOnce(Response.json(publishingTimeline)).mockResolvedValueOnce(Response.json(verifiedTimeline));
    vi.stubGlobal("fetch", fetch);
    render(view("tenant", false, routes));
    load();
    const filter = await screen.findByRole("button", { name: filterName });
    expect(document.querySelector('[data-stage=PUBLISH][data-state=BLOCKED]')?.getAttribute("aria-pressed")).toBe("true");
    expect(document.querySelector("[data-publication-authorization=required]")?.textContent).toMatch(/尚未发布|not been published/);
    expect(document.querySelector("[data-phase=BUILT]")?.textContent).toMatch(/构建完成|Build complete/);
    expect(screen.queryByText(/已启用自动发布|已发布|Automatic publication enabled|^Published$/)).toBeNull();
    expect(screen.queryByRole("button", { name: /回滚部署|Roll back deployment/ })).toBeNull();
    chooseOption(filter, /待核验发布授权|Awaiting grant check/);
    fireEvent.click(document.querySelector('[data-search-toggle="flow-search"]')!);
    const search = screen.getByRole("searchbox");
    fireEvent.change(search, { target: { value: buildResult.binaryDigest } });
    for (const stage of ["PUBLISH", "BUILD"]) {
      selectStage(stage);
      const panel = document.querySelector<HTMLElement>(`[data-step=${stage}] [data-build-evidence=BUILT]`)!;
      for (const value of Object.values(buildResult)) expect(within(panel).getByLabelText(value)).toBeTruthy();
      expect(document.querySelector(`[data-step=${stage}]`)?.textContent).not.toMatch(/暂无回执|No receipt/);
    }
    expect(fetch).toHaveBeenCalledTimes(1);
    chooseOption(filter, /全部状态|All statuses/);
    fireEvent.change(search, { target: { value: "" } });
    load();
    await waitFor(() => expect(document.querySelector("[data-publication-verification=pending]")).toBeTruthy());
    expect(document.querySelector("[data-stage=PUBLISH][data-state=RUNNING]")).toBeTruthy();
    expect(document.querySelector("[data-stage=BUILD][data-state=SUCCEEDED]")).toBeTruthy();
    expect(document.querySelector("[data-build-evidence], [data-publication-authorization]")).toBeNull();
    expect(screen.queryByText(/已启用自动发布|已发布|Automatic publication enabled|^Published$/)).toBeNull();
    expect(screen.queryByText(artifact.id)).toBeNull();
    expect(screen.queryByText("team/orders", { selector: "strong" })).toBeNull();
    load();
    await screen.findByText("team/orders", { selector: "strong" });
    expect(document.querySelector("[data-publication-verification]")).toBeNull();
    expect(document.querySelector("[data-build-evidence], [data-publication-authorization]")).toBeNull();
    expect(screen.queryByText(buildResult.binaryDigest)).toBeNull();
  });

it("rejects unverified build evidence, mismatched attempts and premature publication in the workbench", async () => {
  const fetch = vi.fn();
  vi.stubGlobal("fetch", fetch);
  const client = deliveryClient("tenant", "browser", installedRoutes);
  const reject = async (result: object) => {
    fetch.mockResolvedValueOnce(Response.json(result));
    await expect(client.timeline("orders", "sales", new AbortController().signal)).rejects.toThrow("INVALID_DELIVERY_TIMELINE");
  };
  for (const trialDigest of ["invalid", buildResult.binaryDigest]) {
    await reject({ ...builtTimeline, deliveries: [{ ...builtDelivery, candidate: { ...builtDelivery.candidate, trialDigest } }] });
  }
  for (const build of [null, undefined, { ...buildResult, extra: digest },
    ...Object.keys(buildResult).map((key) => ({ ...buildResult, [key]: "sha256:" + "X".repeat(64) }))]) {
    await reject({ ...builtTimeline, deliveries: [{ ...builtDelivery, build }] });
  }
  for (const patch of [{ reason: undefined }, { stages: flow.stages },
    { stages: stages("SUCCEEDED", "SUCCEEDED", "RUNNING", "BLOCKED") },
    { stages: stages("SUCCEEDED", "SUCCEEDED", "SUCCEEDED", "BLOCKED", "SUCCEEDED") },
    { history: [receipt("BUILDING", 1), { ...receipt("BUILT", 2), build: buildResult }] },
    { history: [{ ...receipt("BUILDING", 1), attempt: 2 }, receipt("BUILT", 2)] },
    { history: [receipt("PUBLISHING", 1), receipt("BUILT", 2)] }]) {
    await reject({ ...builtTimeline, flows: [{ ...builtFlow, ...patch }] });
  }
  await reject({ ...builtTimeline, artifacts: [artifact] });
  await reject({ ...builtTimeline, deliveries: [{ ...builtDelivery, artifact }] });
  await reject({ ...state, deliveries: [{ ...state.deliveries[0], build: buildResult }] });
  await reject({ ...state, flows: [{ ...flow, reason: builtFlow.reason }] });
  await reject({ ...publishingTimeline, artifacts: [artifact] });
  await reject({ ...publishingTimeline, deliveries: [{ ...publishingDelivery, artifact }] });
  await reject({ ...publishingTimeline, deliveries: [{ ...publishingDelivery, build: buildResult }] });
  for (const patch of [{ stages: flow.stages }, { reason: builtFlow.reason },
    { stages: stages("SUCCEEDED", "SUCCEEDED", "SUCCEEDED", "RUNNING", "SUCCEEDED") }]) {
    await reject({ ...publishingTimeline, flows: [{ ...publishingFlow, ...patch }] });
  }
  await reject({ ...publishingTimeline, deliveries: [{ ...publishingDelivery, attempt: 2 }],
    flows: [{ ...publishingFlow, history: [...builtFlow.history, { ...receipt("PUBLISHING", 3), attempt: 2 }] }] });
  await reject({ ...verifiedTimeline, deliveries: [{ ...verifiedTimeline.deliveries[0], attempt: 2 }],
    flows: [{ ...verifiedFlow, history: [...publishingFlow.history, { ...receipt("PUBLISHED", 4), attempt: 2 }] }] });
  await reject({ ...state, flows: [{ ...flow, history: [...builtFlow.history, receipt("PUBLISHED", 3)] }] });
});

it("distinguishes published artifacts held for a joint release in the status filter and deployment step", async () => {
  const held = { ...flow, reason: "JOINT_RELEASE_PENDING", stages: stages("SUCCEEDED", "SUCCEEDED", "SUCCEEDED", "SUCCEEDED", "BLOCKED") };
  vi.stubGlobal("fetch", vi.fn().mockResolvedValueOnce(Response.json({ ...state, deploymentHeld: true, flows: [held] })));
  render(view());
  load();
  const filter = await screen.findByRole("button", { name: filterName });
  chooseOption(filter, /待联合发布|Joint release pending/);
  expect(screen.getByRole("button", { name: /MR #23/ })).toBeTruthy();
  expect(screen.getByRole("button", { name: /部署 受阻|Deploy Blocked/ }).getAttribute("aria-pressed")).toBe("true");
  expect(screen.queryByText(/已启用自动发布|Automatic delivery enabled/)).toBeNull();
});

it("keeps the same pipeline visible while refreshing and clears it on loss of access", async () => {
  let finish!: (response: Response) => void;
  const second = new Promise<Response>(resolve => { finish = resolve; });
  const fetcher = vi.fn().mockResolvedValueOnce(Response.json(state)).mockReturnValueOnce(second);
  vi.stubGlobal("fetch", fetcher);
  render(view());
  load();
  const current = await screen.findByRole("region", { name: /运行详情|Run details/ });
  const refresh = screen.getByRole("button", { name: /^刷新$|^Refresh$/ });
  const icon = refresh.querySelector("svg");
  fireEvent.click(refresh);
  expect(refresh.getAttribute("aria-busy")).toBe("true");
  expect(refresh.querySelector("svg")).toBe(icon);
  expect(refresh).toHaveProperty("disabled", true);
  expect(screen.getByRole("region", { name: /运行详情|Run details/ })).toBe(current);
  expect(screen.queryByRole("progressbar")).toBeNull();
  fireEvent.click(refresh);
  expect(fetcher).toHaveBeenCalledTimes(2);
  finish(Response.json({}, { status: 403 }));
  await waitFor(() => expect(current.isConnected).toBe(false));
  expect(screen.queryByRole("button", { name: /^刷新$|^Refresh$/ })).toBeNull();
  expect(screen.getByRole("button", { name: /^查看$|^View$/ })).toHaveProperty("disabled", false);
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
  await screen.findByText("team/orders", { selector: "strong" });
  load();
  await screen.findByText(/无法确认交付|could not be verified/);
  expect(screen.queryByText(artifact.id)).toBeNull();
  load();
  await waitFor(() => expect(expire).toHaveBeenCalledWith("browser"));
  expect(screen.queryByText("native provider diagnostic")).toBeNull();
});

it("shows the observed rollback and removes it if the revision no longer matches", async () => {
  const target = { applicationId: "quotes", deploymentId: "store", component: "web", generation: 1, resourceVersion: 2 };
  const reply = (revision: string) => {
    const handoff = { ...rolling, observedResourceVersion: 6, operationId: "restore-23", applicationRevisionId: revision };
    return Response.json({ ...state, enrollment: { destination, target },
      deliveries: [{ ...state.deliveries[0], phase: "ROLLED_BACK", version: 7, handoff }],
      flows: [{ ...flow, stages: stages(...Array(6).fill("SUCCEEDED")),
        history: [...deployingHistory, receipt("ROLLING_BACK", 6, rolling), receipt("ROLLED_BACK", 7, handoff)] }]
    });
  };
  vi.stubGlobal("fetch", vi.fn().mockResolvedValueOnce(reply("revision-1")).mockResolvedValueOnce(reply("revision-2")));
  render(view());
  load();
  await screen.findByText("restore-23");
  expect(screen.getByText("quotes / store / web")).toBeTruthy();
  expect(screen.getByText("revision-1")).toBeTruthy();
  expect(screen.getByText("2 → 3")).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: /^部署 成功$|^Deploy Success$/ }));
  expect(screen.getByText("deploy-23")).toBeTruthy();
  expect(screen.getByText("revision-2")).toBeTruthy();
  expect(screen.getByText("1 → 2")).toBeTruthy();
  expect(screen.queryByText("restore-23")).toBeNull();
  load();
  await screen.findByText(/无法确认交付|could not be verified/);
  expect(screen.queryByText("restore-23")).toBeNull();
});

it("ignores a delayed reply after switching the pipeline", async () => {
  let finish!: (value: Response) => void;
  const pending = new Promise<Response>((resolve) => { finish = resolve; });
  vi.stubGlobal("fetch", vi.fn().mockReturnValueOnce(pending).mockResolvedValueOnce(Response.json({
    projectId: "sales", pipelineId: "dispatch", revisionDigest: "", flows: [], checks: [], deliveries: [], artifacts: []
  })));
  render(view());
  load();
  load("dispatch");
  await screen.findByText("sales / dispatch");
  finish(Response.json(state));
  await new Promise((resolve) => setTimeout(resolve, 0));
  expect(screen.getByText("sales / dispatch")).toBeTruthy();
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
  ...state, checks: [], deliveries: [], artifacts: [], flows: [], executor: assigned,
  enrollment: { destination: { ...destination, package: command.package }, target: slot.profile.target }
};

const replayId = "pipeline-run-" + "a".repeat(48);
const replay = {
  ...flow, runId: replayId, replayOfRunId: runId, reason: "REPLAY_ONLY", history: [],
  stages: stages("SUCCEEDED", "BLOCKED", "BLOCKED", "BLOCKED", "BLOCKED")
};
// An older delivery can outlive the 24-check window. A replay can share both MR and commit.
const paired = {
  ...configured,
  checks: [{ ...state.checks[0], runId: replayId }],
  deliveries: [{ ...state.deliveries[0], phase: "DEPLOYED", version: 5, handoff: deployed }],
  artifacts: [artifact],
  flows: [replay, { ...flow, stages: stages(...Array(5).fill("SUCCEEDED")), history: deployingHistory }]
};

const rollbackReceipt = { ...rolling, observedResourceVersion: 6, operationId: "restore-23", applicationRevisionId: "revision-1" };
const restored = {
  ...paired, rollbackRequest: { runId, version: 5, artifactId: artifact.id, deploymentId: "prod", generation: 2, previousRevisionId: "revision-1" },
  deliveries: [{ ...paired.deliveries[0], phase: "ROLLED_BACK", version: 7, handoff: rollbackReceipt }],
  flows: [replay, { ...flow, stages: stages(...Array(6).fill("SUCCEEDED")),
    history: [...deployingHistory, receipt("ROLLING_BACK", 6, rolling), receipt("ROLLED_BACK", 7, rollbackReceipt)] }]
};
const alertAt = "2026-12-20T01:02:04Z";
const sampleAt = "2026-12-20T01:02:08Z";
const alert = { id: digest, generation: 2, severity: "CRITICAL", reason: "PROBE", openedAt: alertAt, lastSeenAt: alertAt };
const watch = { state: "ALERT", operationId: "deploy-23", checkedAt: sampleAt, sampledAt: alertAt,
  validUntil: "2026-12-20T01:03:05Z", alert };
const fault = {
  tenantId: "tenant", ...slot.profile.target, resourceVersion: 5, generation: 2, observedGeneration: 2,
  revisionId: "revision-2", observedRevisionId: "revision-2", placementPolicyId: "placement", phase: "READY",
  desiredState: "RUNNING", health: "UNHEALTHY", observedAt, runtimeVerified: true, digest,
  components: [{ name: "web", replicas: 2, artifactDigest: digest, configurationRevisionIds: [] }], watch
};
const stable = { ...fault, resourceVersion: 6, generation: 3, observedGeneration: 3, health: "HEALTHY",
  revisionId: "revision-1", observedRevisionId: "revision-1", watch: { ...watch, operationId: "restore-23",
    state: "STABLE", previousHealthyAt: "2026-12-20T01:02:06Z", sampledAt: sampleAt, alert: { ...alert, recoveredAt: sampleAt } } };
const watchApi = () => watchClient(installedRoutes, "tenant", "browser", "sales", "orders");
const observedWatch = () => watchApi().read(new AbortController().signal);

it("requires two distinct post-rollback passes for the signed revision and drops recovery when access is lost", async () => {
  const reads = vi.fn().mockResolvedValueOnce(Response.json(restored))
    .mockResolvedValueOnce(Response.json({ ...stable, watch: { ...stable.watch, previousHealthyAt: observedAt } }))
    .mockResolvedValueOnce(Response.json(restored)).mockResolvedValueOnce(Response.json(stable))
    .mockResolvedValueOnce(Response.json(restored)).mockResolvedValueOnce(Response.json({}, { status: 403 }));
  vi.stubGlobal("fetch", reads);
  const { container } = render(<LocaleProvider><DeploymentWatch tenant="tenant" credential="browser" routes={installedRoutes}
    project={{ id: "sales", name: "Sales" }} pipelines={[{ id: "orders", name: "Orders" }]} salesClosed={false}
    backLabel="Back" onBack={vi.fn()} onExpired={vi.fn()} /></LocaleProvider>);
  const status = () => container.querySelector("[data-watch-state]")?.getAttribute("data-watch-state");
  const refresh = () => fireEvent.click(container.querySelector('[data-action="refresh-watch"]')!);
  await waitFor(() => expect(status()).toBe("VERIFYING"));
  expect(container.querySelector("[data-watch-passes]")?.textContent).toBe("1 / 2");
  refresh();
  await waitFor(() => expect(status()).toBe("RECOVERED"));
  expect(container.querySelector("[data-watch-passes]")?.textContent).toBe("2 / 2");
  refresh();
  expect(status()).toBeUndefined();
  await waitFor(() => expect(reads).toHaveBeenCalledTimes(6));
  expect(container.textContent).not.toContain("restore-23");
});

it("refuses stale confirmation after a replacement incident even if it concerns the very same deployment", async () => {
  const reads = vi.fn().mockResolvedValueOnce(Response.json(paired)).mockResolvedValueOnce(Response.json(fault))
    .mockResolvedValueOnce(Response.json(paired)).mockResolvedValueOnce(Response.json({
      ...fault, watch: { ...watch, alert: { ...alert, id: "sha256:" + "e".repeat(64) } }
    }));
  vi.stubGlobal("fetch", reads);
  const row = await observedWatch();
  expect(row?.state).toBe("ALERT");
  expect(row?.rollback).toBeTruthy();
  await expect(watchApi().rollback(row!.rollback!, new AbortController().signal)).rejects.toMatchObject({ status: 409 });
  expect(reads.mock.calls.every(([, init]) => init.method !== "POST")).toBe(true);
});

it("requests rollback of only the authorized alert target and keeps an accepted request pending", async () => {
  const command = { runId, version: 5, artifactId: artifact.id, deploymentId: "prod", generation: 2, previousRevisionId: "revision-1" };
  const reads = vi.fn().mockResolvedValueOnce(Response.json(paired)).mockResolvedValueOnce(Response.json(fault))
    .mockResolvedValueOnce(Response.json(paired)).mockResolvedValueOnce(Response.json(fault))
    .mockResolvedValueOnce(Response.json(command)).mockResolvedValueOnce(Response.json({ ...paired, rollbackRequest: command }))
    .mockResolvedValueOnce(Response.json(fault));
  vi.stubGlobal("fetch", reads);
  const { container } = render(<LocaleProvider><DeploymentWatch tenant="tenant" credential="browser" routes={installedRoutes}
    project={{ id: "sales", name: "Sales" }} pipelines={[{ id: "orders", name: "Orders" }]} salesClosed={false}
    backLabel="Back" onBack={vi.fn()} onExpired={vi.fn()} /></LocaleProvider>);
  await waitFor(() => expect(container.querySelector('[data-action="watch-rollback"]')).toBeTruthy());
  fireEvent.click(container.querySelector('[data-action="watch-rollback"]')!);
  expect(reads).toHaveBeenCalledTimes(2);
  fireEvent.click(document.querySelector('[data-confirm="watch-rollback"]')!);
  await waitFor(() => expect(container.querySelector('[data-watch-state="QUEUED"]')).toBeTruthy());
  const posts = reads.mock.calls.filter(([, init]) => init.method === "POST");
  expect(posts).toHaveLength(1);
  expect(posts[0]![0]).toBe(installedRoutes.devops + "pipelines/orders/delivery/rollback");
  expect(JSON.parse(posts[0]![1].body)).toEqual(command);
  expect(posts[0]![1].headers["Idempotency-Key"]).toBeTruthy();
  expect(container.querySelector('[data-action="watch-rollback"]')).toBeNull();
});

it.each([
  { ...fault, resourceVersion: 7 }, { ...fault, revisionId: "replacement" },
  { ...fault, watch: { ...watch, operationId: "deploy-24" } },
  { ...fault, components: [{ ...fault.components[0], artifactDigest: "sha256:" + "f".repeat(64) }] }
])("blocks deployment rollback when the observed target has drifted %#", async changed => {
  vi.stubGlobal("fetch", vi.fn().mockResolvedValueOnce(Response.json(paired)).mockResolvedValueOnce(Response.json(changed)));
  const row = await observedWatch();
  expect(row?.state).toBe("DRIFT");
  expect(row?.rollback).toBeUndefined();
});

it.each([
  { previousHealthyAt: sampleAt }, { validUntil: sampleAt }, { alert }, { alert: { ...alert, generation: 4 } },
  { alert: { ...alert, recoveredAt: observedAt } }, { checkedAt: "not-a-date" }
])("rejects incoherent recovery evidence %#", async changed => {
  vi.stubGlobal("fetch", vi.fn().mockResolvedValueOnce(Response.json(restored))
    .mockResolvedValueOnce(Response.json({ ...stable, watch: { ...stable.watch, ...changed } })));
  await expect(observedWatch()).rejects.toThrow("INVALID_DEPLOYMENT_WATCH");
});

it("keeps the selected immutable run and filters across refresh and isolates a replay of the same commit", async () => {
  const requests = vi.fn().mockResolvedValueOnce(Response.json(paired)).mockResolvedValueOnce(Response.json(paired));
  vi.stubGlobal("fetch", requests);
  render(view());
  load();
  const list = within(await screen.findByRole("list", { name: /代码变更|Changes/ }));
  const inspect = () => within(screen.getByRole("region", { name: /运行详情|Run details/ }));
  const rollback = () => screen.queryByRole("button", { name: /回滚部署|Roll back deployment/ });
  expect(rollback()).toBeNull();
  expect(inspect().queryByText(artifact.id)).toBeNull();
  expect(inspect().queryByText("deploy-23")).toBeNull();
  const [first, second] = list.getAllByRole("button");
  for (const [button, id] of [[first, replayId], [second, runId]] as const) {
    expect(button!.textContent).toContain("…" + id.slice(-8));
    expect(button!.getAttribute("aria-label")).toContain("…" + id.slice(-8));
  }
  expect(inspect().getByText("…" + replayId.slice(-8))).toBeTruthy();
  first!.focus();
  fireEvent.keyDown(first!, { key: "ArrowDown" });
  expect(document.activeElement).toBe(second);
  expect(inspect().getByText("deploy-23")).toBeTruthy();
  expect(rollback()).toBeTruthy();
  fireEvent.click(rollback()!);
  fireEvent.click(first!);
  expect(screen.queryByRole("group", { name: /确认回滚|Confirm rollback/ })).toBeNull();
  fireEvent.click(second!);
  fireEvent.click(document.querySelector('[data-search-toggle="flow-search"]')!);
  const search = screen.getByRole("searchbox");
  const filter = await screen.findByRole("button", { name: filterName });
  fireEvent.change(search, { target: { value: "MR #23" } });
  chooseOption(filter, /已部署|Deployed/);
  expect(list.getAllByRole("button")).toHaveLength(1);
  expect(inspect().getByText("…" + runId.slice(-8))).toBeTruthy();
  const stages = inspect().getByRole("list", { name: /交付阶段|Delivery stages/ });
  const nodes = within(stages).getAllByRole("button");
  expect(nodes).toHaveLength(6);
  fireEvent.keyDown(nodes[4]!, { key: "ArrowLeft" });
  expect(inspect().getByText("team/orders")).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: /^刷新$|^Refresh$/ }));
  await waitFor(() => expect(rollback()).toBeTruthy());
  expect((search as HTMLInputElement).value).toBe("MR #23");
  expect(filter.title).toMatch(/已部署|Deployed/);
  chooseOption(filter, /全部状态|All statuses/);
  expect(inspect().getByText("team/orders")).toBeTruthy();
  fireEvent.change(search, { target: { value: "no match" } });
  expect(screen.getByText(/没有匹配的运行|No matching runs/)).toBeTruthy();
  expect(rollback()).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: /重置查询|Reset query/ }));
  expect(document.activeElement).toBe(search);
  expect(inspect().getByText("deploy-23")).toBeTruthy();
  expect(requests).toHaveBeenCalledTimes(2);
});

it("aborts a run's pending log read when the selection changes and never mixes log pages", async () => {
  let finish!: (response: Response) => void;
  const requests = vi.fn().mockResolvedValueOnce(Response.json(paired))
    .mockResolvedValueOnce(Response.json({ ...chunks(0, 4, true).page, runId: replayId, hasMore: true,
      chunks: ["pa", "ge ", "on", "e"].map((content, i) => ({ ...chunks(0, i + 1).page.chunks[0]!, content })) }))
    .mockReturnValueOnce(new Promise<Response>((resolve) => { finish = resolve; }));
  vi.stubGlobal("fetch", requests);
  render(view());
  load();
  fireEvent.click(await screen.findByRole("button", { name: /日志|Logs/ }));
  await screen.findByText("page one");
  fireEvent.click(screen.getByRole("button", { name: /下一页|Next page/ }));
  expect(requests.mock.calls[2]?.[0]).toContain(replayId + "/logs?afterSequence=4");
  fireEvent.click(screen.getByRole("button", { name: /MR #23.*(已部署|Deployed)/ }));
  expect(requests.mock.calls[2]?.[1].signal.aborted).toBe(true);
  finish(Response.json({ ...chunks(4, 5).page, runId: replayId,
    chunks: [{ ...chunks(4, 5).page.chunks[0]!, content: "late page" }] }));
  await screen.findByText("deploy-23");
  expect(screen.queryByText(/page one|late page/)).toBeNull();
});

it("keeps rollback on the newest delivery only and clears the workbench when refresh loses authorization", async () => {
  const oldId = "pipeline-run-" + "c".repeat(48);
  const prior = { ...deployed, operationId: "previous-deployment" };
  const oldArtifact = { ...artifact, id: "artifact-" + "d".repeat(64), input: { ...artifact.input, runId: oldId } };
  const old = { ...paired.deliveries[0], candidate: { ...candidate, runId: oldId }, handoff: prior, artifact: oldArtifact };
  const f = vi.fn().mockResolvedValueOnce(Response.json({ ...paired, checks: [], deliveries: [...paired.deliveries, old],
    flows: [paired.flows[1], { ...paired.flows[1], runId: oldId, history: [...deployingHistory.slice(0, 4), receipt("DEPLOYED", 5, prior)] }] }))
    .mockResolvedValueOnce(Response.json({ code: "DENIED" }, { status: 403 }));
  vi.stubGlobal("fetch", f);
  render(view());
  load();
  const action = /回滚部署|Roll back deployment/;
  await screen.findByRole("button", { name: action });
  const runs = within(screen.getByRole("list", { name: /代码变更|Changes/ })).getAllByRole("button");
  fireEvent.click(runs[1]!);
  expect(screen.getByText("previous-deployment")).toBeTruthy();
  expect(screen.queryByRole("button", { name: action })).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: /^刷新$|^Refresh$/ }));
  await screen.findByText(/当前身份无权|cannot read/);
  expect(screen.queryByText("previous-deployment")).toBeNull();
  expect(screen.queryByText(artifact.id)).toBeNull();
  expect(f).toHaveBeenCalledTimes(2);
});

it("requires a bounded, complete workbench response on the combined gateway without a machine fallback", async () => {
  const bad = [
    { projectId: "other" }, { deploymentHeld: "true" }, { flows: undefined }, { flows: [] }, { flows: [flow, flow] },
    { flows: Array(49).fill(flow) }, { checks: [...state.checks, ...state.checks] },
    ...[{ changeNumber: 24 }, { reason: "DIAGNOSTIC" }, { revisionDigest: "sha256:" + "9".repeat(64) },
      { checkState: "QUEUED" }, { completedAt: "unknown" }, { history: [] },
      { history: [...published].reverse() }, { stages: [...flow.stages].reverse() }, { stages: stages("UNKNOWN") },
      { history: [receipt("PENDING", 1), ...published.slice(1)] },
      { history: [receipt("BUILDING", 1, deploying), ...published.slice(1)] }
    ].map((patch) => ({ flows: [{ ...flow, ...patch }] }))
  ];
  const f = vi.fn();
  for (const patch of bad) f.mockResolvedValueOnce(Response.json({ ...state, ...patch }));
  f.mockResolvedValueOnce(Response.json({ ...paired, deliveries: [{ ...paired.deliveries[0],
    handoff: { ...deployed, operationId: "unrelated" } }] }));
  f.mockResolvedValueOnce(Response.json(paired));
  vi.stubGlobal("fetch", f);
  const api = deliveryClient("tenant", "browser", { devops: "/api/devops/v1/", hosting: "/api/paas/v1/" });
  const read = () => api.timeline("orders", "sales", new AbortController().signal);
  for (let i = 0; i <= bad.length; i++) await expect(read()).rejects.toThrow("INVALID_DELIVERY_TIMELINE");
  expect((await read()).flows).toEqual(paired.flows);
  expect(f).toHaveBeenCalledTimes(bad.length + 2);
  for (const [path, request] of f.mock.calls) {
    expect(path).toBe("/api/devops/v1/pipelines/orders/delivery?view=workbench");
    expect(request.headers.Authorization).toBe("Bearer browser");
  }
});

async function enterSetup() {
  render(view());
  fireEvent.click(screen.getByRole("button", { name: /创建流水线|Create pipeline/ }));
  fireEvent.change(screen.getByRole("combobox", { name: /Gitea/ }), { target: { value: "source" } });
  fireEvent.click(screen.getByRole("button", { name: /查找仓库|Find repositories/ }));
  fireEvent.click(await screen.findByRole("button", { name: /选择仓库|Use repository/ }));
}
it("returns focus to the originating action after cancelling a pipeline or pool draft", () => {
  const fetcher = vi.fn();
  vi.stubGlobal("fetch", fetcher);
  render(view());
  for (const [name, escape] of [[/创建流水线|Create pipeline/, false], [/管理执行器池|Manage executor pool/, true]] as const) {
    fireEvent.click(screen.getByRole("button", { name }));
    expect(document.activeElement).toBe(screen.getByRole("heading", { name }));
    expect(screen.queryByRole("combobox", { name: /^流水线$|^Pipeline$/ })).toBeNull();
    expect(screen.getByText("Sales")).toBeTruthy();
    if (escape) fireEvent.keyDown(screen.getByRole("heading", { name }), { key: "Escape" });
    else fireEvent.click(screen.getByRole("button", { name: /返回项目工作台|Back to Project workspace/ }));
    expect(document.activeElement).toBe(screen.getByRole("button", { name }));
  }
  expect(fetcher).not.toHaveBeenCalled();
});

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
  const capacity = { scope: { tenantId: "tenant" }, sourceConnectionId: "source", source: slot.profile.source, registryPin: digest,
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
  expect(screen.queryByRole("checkbox")).toBeNull();
  expect(screen.queryByText("orders / prod / web")).toBeNull();
  expect(screen.getByRole("combobox", { name: /Gitea/ })).toHaveProperty("value", "");
  expect(requests).toHaveBeenCalledTimes(5);
  for (const [,init] of requests.mock.calls) expect(init.method).not.toBe("POST");
});

it("requires a separate rollback confirmation and discards that confirmation on a query change", async () => {
  const f = vi.fn().mockResolvedValueOnce(Response.json({ ...paired, flows: [paired.flows[1], replay] }));
  vi.stubGlobal("fetch", f);
  render(view());
  load();
  fireEvent.click(await screen.findByRole("button", { name: /回滚部署|Roll back deployment/ }));
  await screen.findByRole("button", { name: /确认回滚|Confirm rollback/ });
  fireEvent.change(screen.getByRole("combobox", { name: /^流水线$|^Pipeline$/ }), { target: { value: "another-pipeline" } });
  expect(screen.queryByRole("button", { name: /确认回滚|Confirm rollback/ })).toBeNull();
  expect(f).toHaveBeenCalledTimes(1);
});

const shared = {
  online: true, digest, members: [slot.profile],
  capacity: { scope: { tenantId: "tenant" }, sourceConnectionId: "source", source: slot.profile.source,
    registryPin: digest, repositories: [slot.profile.binding], hosting: true },
  policy: { id: "commerce", version: 4, parallelism: 1, paused: false }
};

const registration = {
  executorId: "node-two", repository: "team/payments", externalRepositoryId: "1", authorizeRepository: true,
  hosting: "none" as const, applicationId: "", deploymentId: "", component: ""
};
const registered = { ...slot.profile, id: registration.executorId, repository: registration.repository, target: undefined };
const changed = { status: 409, code: "SETUP_CHANGED" };

async function confirmRegistration(requests: ReturnType<typeof vi.fn>) {
  vi.stubGlobal("fetch", requests);
  render(view());
  fireEvent.click(screen.getByRole("button", { name: /创建流水线|Create pipeline/ }));
  const open = () => {
    fireEvent.change(screen.getByRole("combobox", { name: /Gitea/ }), { target: { value: "source" } });
    fireEvent.click(screen.getByRole("button", { name: /查找仓库|Find repositories/ }));
  };
  open();
  const confirm = await screen.findByRole("button", { name: /授权并注册|Authorize and register/ });
  for (const name of ["executorId", "repository"] as const) {
    fireEvent.change(document.querySelector(`[name="${name}"]`)!, { target: { value: registration[name] } });
  }
  fireEvent.click(screen.getByRole("radio"));
  fireEvent.click(screen.getByRole("checkbox"));
  fireEvent.click(confirm);
  return { open, confirm };
}

const otherSource = { ...registered, source: { ...registered.source, fetchCredentialRef: "replaced" } };
it.each([
  { reason: "registration denied", responses: () => [refused()], denied: true },
  { reason: "read-back denied", responses: () => [Response.json(registered), refused()], denied: true },
  { reason: "wrong receipt", responses: () => [Response.json(otherSource)], denied: false },
  { reason: "wrong executor", responses: () => [Response.json(registered), Response.json([{ ...slot, profile: otherSource }])], denied: false }
])("discards stale consent and requires fresh discovery after registration ($reason)", async ({ responses, denied }) => {
  const replies = responses();
  const requests = vi.fn().mockResolvedValueOnce(Response.json([])).mockResolvedValueOnce(Response.json(shared));
  for (const response of replies) requests.mockResolvedValueOnce(response);
  requests.mockResolvedValueOnce(Response.json([])).mockResolvedValueOnce(Response.json(shared));
  const { open } = await confirmRegistration(requests);
  await screen.findByText(denied ? /当前身份无权|cannot read/ : /同名资源不匹配|existing resource differs/);
  expect(requests).toHaveBeenCalledTimes(2 + replies.length);
  expect(document.querySelector("[name=authorizeRepository], [name=new-pipeline], [data-pool-capacity]")).toBeNull();
  expect(screen.queryByText(/team\/orders/)).toBeNull();
  expect(screen.getByRole("combobox", { name: /Gitea/ })).toHaveProperty("value", "");
  expect(document.activeElement).toBe(screen.getByRole("heading", { name: /创建流水线|Create pipeline/ }));
  open();
  expect(await screen.findByRole("button", { name: /授权并注册|Authorize and register/ })).toHaveProperty("disabled", true);
  expect(screen.getByRole("checkbox")).toHaveProperty("checked", false);
  expect(screen.getByRole("radio")).toHaveProperty("checked", false);
  expect(document.querySelector("[name=executorId]")).toHaveProperty("value", "");
  expect(requests.mock.calls.filter(([, init]) => init.method === "POST")).toHaveLength(1);
});

it.each([401, 403, 404, 409])("clears the earlier executor list when source discovery fails with %i", async status => {
  const requests = vi.fn().mockResolvedValueOnce(Response.json([slot])).mockResolvedValueOnce(refused(status));
  vi.stubGlobal("fetch", requests);
  render(view());
  fireEvent.click(screen.getByRole("button", { name: /创建流水线|Create pipeline/ }));
  fireEvent.change(screen.getByRole("combobox", { name: /Gitea/ }), { target: { value: "source" } });
  const find = screen.getByRole("button", { name: /查找仓库|Find repositories/ });
  fireEvent.click(find);
  await screen.findByRole("button", { name: /选择仓库|Use repository/ });
  fireEvent.click(find);
  await waitFor(() => expect(screen.queryByRole("button", { name: /选择仓库|Use repository/ })).toBeNull());
  expect(expire).toHaveBeenCalledTimes(status === 401 ? 1 : 0);
  expect(requests).toHaveBeenCalledTimes(2);
  expect(screen.getByRole("combobox", { name: /Gitea/ })).toHaveProperty("value", "");
});

it("keeps an interrupted registration available for explicit retry with the same reviewed route", async () => {
  const requests = vi.fn().mockResolvedValueOnce(Response.json([])).mockResolvedValueOnce(Response.json(shared))
    .mockResolvedValueOnce(Response.json(registered)).mockResolvedValueOnce(refused(503))
    .mockResolvedValueOnce(Response.json(registered)).mockResolvedValueOnce(Response.json([{ ...slot, profile: registered }]));
  const { confirm } = await confirmRegistration(requests);
  await screen.findByText(/无法确认交付结果|could not be verified/);
  expect(requests).toHaveBeenCalledTimes(4);
  expect(screen.getByRole("checkbox")).toHaveProperty("checked", true);
  fireEvent.click(confirm);
  await waitFor(() => expect(document.querySelector("[name=new-pipeline]")).toBeTruthy());
  const writes = requests.mock.calls.filter(([, init]) => init.method === "POST");
  expect(writes).toHaveLength(2);
  expect(writes[1]![1].body).toBe(writes[0]![1].body);
  expect(screen.getByText("sales")).toBeTruthy();
});

it("rejects untrusted capabilities before offering any registration in the pipeline wizard", async () => {
  const source = { ...slot.profile.source, adapterId: "unregistered" };
  const requests = vi.fn().mockResolvedValueOnce(Response.json([]))
    .mockResolvedValueOnce(Response.json({ ...shared, capacity: { ...shared.capacity, source } }));
  vi.stubGlobal("fetch", requests);
  render(view());
  fireEvent.click(screen.getByRole("button", { name: /创建流水线|Create pipeline/ }));
  fireEvent.change(document.querySelector('[name="connection"]')!, { target: { value: "source" } });
  fireEvent.click(screen.getByRole("button", { name: /查找仓库|Find repositories/ }));
  await screen.findByText(/同名资源不匹配|existing resource differs/);
  expect(screen.queryByRole("button", { name: /授权并注册|Authorize and register/ })).toBeNull();
  expect(requests).toHaveBeenCalledTimes(2);
});

it("requires explicit managed source identity and unambiguous repository numbers throughout the pool", async () => {
  const signal = new AbortController().signal;
  const client = registrationClient("tenant", "browser", signal, installedRoutes);
  const setup = setupClient("tenant", "browser", signal, installedRoutes);
  const requests = vi.fn();
  vi.stubGlobal("fetch", requests);
  const { source, binding } = slot.profile;
  const invalidSources = [undefined, { ...source, adapterId: "unknown" }, { ...source, endpointOrigin: source.endpointOrigin + "/git" },
    { ...source, webhookSecretRef: source.fetchCredentialRef }, { ...source, reportCredentialRef: "" }, { ...source, extra: "field" }];
  const invalidBindings = [
    ...["0", "01", "1000000000000000000", 1, "1e4"].map(externalRepositoryId => ({ ...binding, externalRepositoryId })),
    { ...binding, sourceConnectionId: "other" }, { ...binding, repositoryPath: "team/../other" },
    { ...binding, repositoryPath: "team/apps/other" }, { ...binding, trustedDefaultBranch: ".hidden" }
  ];
  for (const fields of [...invalidSources.map(source => ({ source })), ...invalidBindings.map(b => ({ repositories: [b] })),
    { repositories: [binding, { ...binding, repositoryPath: "team/other" }] }]) {
    requests.mockResolvedValueOnce(Response.json({ ...shared, capacity: { ...shared.capacity, ...fields } }));
    await expect(client.catalog("source")).rejects.toMatchObject(changed);
  }
  for (const fields of [...invalidSources.map(source => ({ source })), ...invalidBindings.map(binding => ({ binding })),
    { scope: { tenantId: "foreign" } }, { id: slot.profile.id }]) {
    const profile = { ...registered, ...fields };
    requests.mockResolvedValueOnce(Response.json({ ...shared, members: [slot.profile, profile] }))
      .mockResolvedValueOnce(Response.json([slot, { ...slot, profile }]));
    await expect(client.catalog("source")).rejects.toMatchObject(changed);
    await expect(setup.pool("source")).rejects.toMatchObject(changed);
  }
  requests.mockClear();
  const invalid = { ...slot, profile: { ...slot.profile, source: { ...source, adapterId: "unknown" } } };
  await expect(setup.create({ project: "sales", binding: "orders", pipeline: "orders", entry: ".", deploy: false },
    invalid, vi.fn())).rejects.toMatchObject(changed);
  expect(requests).not.toHaveBeenCalled();
});

it("retains independent routes across source rotation and registers the exact 18-digit repository", async () => {
  const client = registrationClient("tenant", "browser", new AbortController().signal, installedRoutes);
  const source = { ...registered.source, fetchCredentialRef: "read-next" };
  const binding = { ...registered.binding, externalRepositoryId: "999999999999999999", repositoryPath: "team/payments" };
  const sibling = { ...binding, externalRepositoryId: "999999999999999998", repositoryPath: "team/invoices" };
  const profile = { ...registered, binding, source };
  const choice = { ...registration, externalRepositoryId: binding.externalRepositoryId };
  const capacity = { ...shared.capacity, source, repositories: [sibling, binding] };
  const requests = vi.fn();
  vi.stubGlobal("fetch", requests);
  for (const members of [[slot.profile], [slot.profile, profile]]) {
    requests.mockResolvedValueOnce(Response.json({ ...shared, capacity, members }))
      .mockResolvedValueOnce(Response.json(profile)).mockResolvedValueOnce(Response.json([slot, { ...slot, profile }]));
    const catalog = await client.catalog("source");
    await expect(client.register(choice, catalog, vi.fn())).resolves.toMatchObject({ profile: { source, binding } });
    expect(JSON.parse(requests.mock.calls[1]![1].body)).toEqual({
      poolId: "commerce", poolVersion: 4, capacityDigest: digest, executorId: choice.executorId,
      authorizeRepository: true, repository: choice.repository, externalRepositoryId: "999999999999999999"
    });
    requests.mockClear();
  }
});

it("binds the selected route to its complete source and repository before registration, on receipt and on read-back", async () => {
  const client = registrationClient("tenant", "browser", new AbortController().signal, installedRoutes);
  const requests = vi.fn();
  vi.stubGlobal("fetch", requests);
  const { source, binding } = registered;
  for (const fields of [
    ...[{ endpointOrigin: source.endpointOrigin.replace("23001", "33001") }, { webhookSecretRef: "hook-next" },
      { fetchCredentialRef: "read-next" }, { reportCredentialRef: "report-next" }].map(f => ({ source: { ...source, ...f } })),
    ...[{ externalRepositoryId: "2" }, { repositoryPath: "team/other" }, { trustedDefaultBranch: "release" }]
      .map(f => ({ binding: { ...binding, ...f } }))
  ]) {
    const profile = { ...registered, ...fields };
    await expect(client.register(registration, { ...shared, members: [profile] }, vi.fn())).rejects.toMatchObject(changed);
    expect(requests).not.toHaveBeenCalled();
    requests.mockResolvedValueOnce(Response.json(profile));
    await expect(client.register(registration, shared, vi.fn())).rejects.toMatchObject(changed);
    expect(requests).toHaveBeenCalledTimes(1);
    requests.mockResolvedValueOnce(Response.json(registered)).mockResolvedValueOnce(Response.json([{ ...slot, profile }]));
    await expect(client.register(registration, shared, vi.fn())).rejects.toMatchObject(changed);
    expect(requests).toHaveBeenCalledTimes(3);
    requests.mockClear();
  }
});

const workloadId = "pool-" + "1".repeat(64);
const bindingId = "wrb-" + "2".repeat(64);

const routePin = "sha256:" + "f".repeat(64);
const routeTimeline = { ...configured, enrollment: {
  ...configured.enrollment, destination: { ...configured.enrollment.destination, registryPin: routePin }
} };
const routeWorkload = "route-" + "1".repeat(64);
const routeGrant = {
  workloadId: routeWorkload, status: "UNBOUND", sessionSeconds: 60, permission: "devops.delivery-route.discover",
  template: { id: "devops.delivery-route-observer", version: 1, contentDigest: digest },
  projectId: "sales", pipelineId: "orders", revisionDigest: digest, assignmentVersion: 1, executorId: "node-one",
  profileDigest: digest, sourceConnectionId: "source", repositoryBindingId: "orders-main", package: command.package,
  repository: "team/orders", registryPin: routePin, target: slot.profile.target
};
const activeRoute = { ...routeGrant, status: "ACTIVE", bindingId };
const routeReceipt = { workloadId: routeWorkload, bindingId, status: "ACTIVE", verification: "VERIFIED",
  observation: { assignmentVersion: 1, paused: false, online: false, ready: false } };
const revokedRoute = { workloadId: routeWorkload, bindingId, status: "REVOKED" };
const routeButton = (action: string, kind = "action") =>
  document.querySelector<HTMLButtonElement>('button[data-delivery-' + kind + '="' + action + '"]')!;
const waitRoute = (status: string) => waitFor(() =>
  expect(document.querySelector('[data-delivery-delegation="' + status + '"]')).toBeTruthy());
const checkRoute = (verification: string) => waitFor(() =>
  expect(document.querySelector('[data-delivery-verification="' + verification + '"]')).toBeTruthy());
function confirmRoute(action: "BIND" | "REVOKE") {
  fireEvent.click(routeButton(action));
  fireEvent.click(routeButton(action, "confirm"));
}
const openRoute = (...replies: (object | number)[]) => openDelivery("delivery-delegation", ...replies);
async function openDelivery(entry: "delivery-delegation" | "delivery-heartbeat" | "delivery-build" | "delivery-publication" |
  "hosting-observer" | "route-hosting", ...replies: (object | number)[]) {
  const f = vi.fn().mockResolvedValueOnce(Response.json(routeTimeline));
  for (const value of replies) f.mockResolvedValueOnce(typeof value === "number"
    ? Response.json({ code: "GRANT_CHANGED", detail: "private detail" }, { status: value }) : Response.json(value));
  vi.stubGlobal("fetch", f);
  load();
  const trigger = await screen.findByRole("button", { name: entry === "route-hosting" ? /后台托管核对|Background checks/ :
    entry === "hosting-observer" ? /托管核对授权|Hosting observation access/ :
    entry === "delivery-build" ? /主干构建授权|Mainline build access/ :
    entry === "delivery-publication" ? /制品发布授权|Publication access/ :
    entry === "delivery-heartbeat" ? /交付就绪续报|Delivery readiness/ : /交付授权|Delivery access/ });
  expect(f).toHaveBeenCalledTimes(1);
  fireEvent.click(trigger);
  return f;
}

const observer = {
  deploymentId: "prod", generation: 2, resourceVersion: 5, installationId: "mxi-1234", sourcePrincipalId: "service-devops",
  status: "UNBOUND", template: { id: "paas.deployment-delivery-observer", version: 1, contentDigest: digest }
} as const;
const observerExpiry = (minutes: number) => new Date(Date.now() + minutes * 60000).toISOString().slice(0, 19) + "Z";
const permitTimeline = { ...paired, enrollment: routeTimeline.enrollment };
const permitPlan = (purpose: "release" | "rollback") => ({
  ...observer, purpose: purpose.toUpperCase(), revisionId: "revision-2",
  template: { id: "paas.deployment-delivery-" + purpose, version: 1 as const, contentDigest: digest }
});
const releasePlan = permitPlan("release");
const rollbackPlan = permitPlan("rollback");
function permitScope(expiresAt: string, rollback = false) {
  return {
    projectId: "sales", pipelineId: "orders", applicationId: "orders", component: "web",
    repository: "team/orders", registryPin: routePin, generation: 2, resourceVersion: 5, revisionId: "revision-2", expiresAt,
    ...(rollback ? { sourceGeneration: 1, sourceRevisionId: "revision-1" } : {})
  };
}
const permitRow = (purpose: string) => document.querySelector<HTMLElement>('[data-hosting-purpose="' + purpose + '"]')!;
const permitButton = (purpose: string, action: string, attr = "action") =>
  permitRow(purpose).querySelector<HTMLButtonElement>('button[data-permit-' + attr + '="' + action + '"]');
const waitPermit = (purpose: string, status: string) => waitFor(() =>
  expect(permitRow(purpose).querySelector('[data-hosting-status="' + status + '"]')).toBeTruthy());
function submitPermit(purpose: string, action: "BIND" | "REVOKE") {
  fireEvent.click(permitButton(purpose, action)!);
  fireEvent.click(permitButton(purpose, action, "confirm")!);
}
async function openPermits(timeline: object, ...replies: (object | number)[]) {
  const f = vi.fn().mockResolvedValueOnce(Response.json(timeline));
  for (const reply of replies) f.mockResolvedValueOnce(typeof reply === "number"
    ? Response.json({ code: "GRANT_CHANGED", detail: "private detail" }, { status: reply }) : Response.json(reply));
  vi.stubGlobal("fetch", f);
  load();
  const trigger = await screen.findByRole("button", { name: /发布与回滚授权|Release and rollback access/ });
  expect(f).toHaveBeenCalledTimes(1);
  fireEvent.click(trigger);
  await waitFor(() => expect(permitButton("release", "REFRESH")?.disabled).toBe(false));
  return f;
}

it.each([installedRoutes, { devops: "/api/devops/v1/", hosting: "/api/paas/v1/" } as const])(
  "keeps single-generation hosting permits independent on $hosting and confirms the exact rollback source", async routes => {
    const end = observerExpiry(90);
    const release = { ...releasePlan, status: "ACTIVE", bindingId, scope: permitScope(end) };
    const rollback = { ...rollbackPlan, status: "ACTIVE", bindingId: "wrb-" + "4".repeat(64), scope: permitScope(end, true) };
    render(view("tenant", false, routes));
    const f = await openPermits({ ...permitTimeline, executor: undefined }, releasePlan, rollbackPlan,
      release, release, rollback, rollback, { ...rollbackPlan, status: "REVOKED", bindingId: rollback.bindingId }, rollbackPlan);
    for (const purpose of ["release", "rollback"]) {
      const input = permitRow(purpose).querySelector<HTMLInputElement>('[name="permit-expires-at"]')!;
      expect(Math.abs(Date.parse(input.value + "Z") - Date.now() - 3600000)).toBeLessThan(5000);
      for (const minutes of [-1, 1441]) {
        fireEvent.change(input, { target: { value: observerExpiry(minutes).slice(0, 19) } });
        expect(permitButton(purpose, "BIND")!.disabled).toBe(true);
      }
      fireEvent.change(input, { target: { value: end.slice(0, 19) } });
      const count = f.mock.calls.length;
      fireEvent.click(permitButton(purpose, "BIND")!);
      const scope = permitRow(purpose);
      for (const value of ["tenant", "sales / orders", "orders / web", "prod", "team/orders", routePin, "revision-2", "service-devops"]) {
        expect(scope.textContent).toContain(value);
      }
      expect(scope.querySelector("time")?.dateTime).toBe(end);
      expect(scope.textContent?.includes("revision-1")).toBe(purpose === "rollback");
      fireEvent.keyDown(permitButton(purpose, "BIND", "confirm")!, { key: "Escape" });
      expect(f.mock.calls.length).toBe(count);
      expect(document.activeElement).toBe(permitButton(purpose, "BIND"));
      submitPermit(purpose, "BIND");
      await waitPermit(purpose, "ACTIVE");
    }
    submitPermit("rollback", "REVOKE");
    await waitPermit("rollback", "UNBOUND");
    await waitPermit("release", "ACTIVE");
    expect(f.mock.calls.slice(1).map(([path, req]) => {
      expect(req.headers.Authorization).toBe("Bearer browser");
      if (req.method === "GET") expect(req.body).toBeUndefined();
      return [path, req.method];
    })).toEqual(["release", "rollback", "release", "release", "rollback", "rollback", "rollback", "rollback"]
      .map((purpose, index) => [routes.hosting + "deployments/prod/delivery-" + purpose, [2, 4, 6].includes(index) ? "POST" : "GET"]));
    const writes = f.mock.calls.filter(([, req]) => req.method === "POST");
    expect(writes.map(([, req]) => JSON.parse(req.body))).toEqual([
      { action: "BIND", template: releasePlan.template, scope: release.scope },
      { action: "BIND", template: rollbackPlan.template, scope: rollback.scope },
      { action: "REVOKE", bindingId: rollback.bindingId }
    ]);
    const keys = writes.map(([, req]) => req.headers["Idempotency-Key"]);
    expect(keys.every(Boolean)).toBe(true);
    expect(new Set(keys).size).toBe(3);
  });

it("requires the exact hosted receipt for rollback permits and accepts a failed deployment with a verified source", async () => {
  const failed = {
    ...permitTimeline,
    deliveries: [{ ...paired.deliveries[0], phase: "DEPLOY_FAILED" }],
    flows: [replay, { ...paired.flows[1], stages: stages("SUCCEEDED", "SUCCEEDED", "SUCCEEDED", "SUCCEEDED", "FAILED"),
      reason: "DEPLOY_FAILED", history: [...deployingHistory.slice(0, 4), receipt("DEPLOY_FAILED", 5, deployed)] }]
  };
  render(view());
  const f = await openPermits(failed, releasePlan, rollbackPlan,
    { ...rollbackPlan, resourceVersion: 6 }, { ...releasePlan, resourceVersion: 6 });
  expect(permitButton("rollback", "BIND")).toBeTruthy();
  fireEvent.click(permitButton("rollback", "REFRESH")!);
  await screen.findByText(/两项授权的部署信息不一致|two records differ/i);
  expect(permitButton("release", "BIND")).toBeNull();
  expect(permitButton("rollback", "BIND")).toBeNull();
  fireEvent.click(permitButton("release", "REFRESH")!);
  await screen.findByText(/未找到唯一匹配|do not identify/);
  expect(permitButton("release", "BIND")).toBeTruthy();
  expect(permitButton("rollback", "BIND")).toBeNull();
  expect(f).toHaveBeenCalledTimes(5);
});

it("never infers a rollback permit source from another revision, generation, or ambiguous history", async () => {
  const end = observerExpiry(30);
  const current = { ...rollbackPlan, purpose: "ROLLBACK" } as const;
  vi.stubGlobal("fetch", vi.fn().mockResolvedValueOnce(Response.json(permitTimeline)));
  const timeline = await deliveryClient("tenant", "browser", installedRoutes).timeline("orders", "sales", new AbortController().signal);
  expect(proposedScope(timeline, current, end)).toEqual(permitScope(end, true));
  for (const changed of [{ generation: 3 }, { revisionId: "another" }, { resourceVersion: 7 }]) {
    expect(proposedScope(timeline, { ...current, ...changed }, end)).toBeUndefined();
  }
  expect(proposedScope({ ...timeline, deliveries: [] }, current, end)).toBeUndefined();
  const conflicting = { ...state.deliveries[0]!, phase: "DEPLOYED", version: 5, handoff: { ...deployed, previousRevisionId: "other" } } as const;
  expect(proposedScope({ ...timeline, deliveries: [...timeline.deliveries, conflicting] }, current, end)).toBeUndefined();
  expect(proposedScope({ ...timeline, enrollment: configured.enrollment }, current, end)).toBeUndefined();
});

it.each([{ projectId: "elsewhere" }, { pipelineId: "private-pipeline" }])(
  "hides and locks other project or pipeline permits even after expiry %j", async other => {
    const scope = { ...permitScope(observerExpiry(-1)), ...other, repository: "team/private" };
    render(view());
    const f = await openPermits(routeTimeline, { ...releasePlan, status: "EXPIRED", bindingId, scope }, rollbackPlan);
    expect(permitButton("release", "REVOKE")).toBeNull();
    expect(permitButton("release", "BIND")).toBeNull();
    expect(permitRow("release").textContent).not.toContain("team/private");
    expect(permitButton("rollback", "BIND")).toBeNull();
    expect(f).toHaveBeenCalledTimes(3);
  });

it("shows the old permit scope for removal only and permits clearing an incomplete grant after sales close", async () => {
  const scope = { ...permitScope(observerExpiry(60)), repository: "team/old", component: "retired", registryPin: digest };
  const incomplete = { ...rollbackPlan, status: "INCOMPLETE", bindingId };
  render(view("tenant", true));
  const f = await openPermits(permitTimeline, { ...releasePlan, status: "ACTIVE", bindingId: "wrb-" + "1".repeat(64), scope },
    incomplete, { ...incomplete, status: "REVOKED" }, rollbackPlan);
  await waitPermit("release", "STALE");
  fireEvent.click(permitButton("release", "REVOKE")!);
  for (const original of ["team/old", "retired", digest]) expect(permitRow("release").textContent).toContain(original);
  fireEvent.keyDown(permitButton("release", "REVOKE", "confirm")!, { key: "Escape" });
  submitPermit("rollback", "REVOKE");
  await waitPermit("rollback", "UNBOUND");
  expect(JSON.parse(f.mock.calls[3]![1].body)).toEqual({ action: "REVOKE", bindingId });
  expect(permitButton("rollback", "BIND")).toBeNull();
  expect(permitButton("release", "REVOKE")).toBeTruthy();
});

it.each([401, 403, 409])("clears outdated hosting permits on %i without resending or reading observer access", async code => {
  render(view());
  const f = await openPermits(permitTimeline, { ...releasePlan, status: "STALE", bindingId, scope: {
    ...permitScope(observerExpiry(45)), revisionId: "original-revision", generation: 1, resourceVersion: 3
  } }, rollbackPlan, code, releasePlan);
  submitPermit("release", "REVOKE");
  await waitFor(() => expect(permitButton("release", "REFRESH")?.disabled).toBe(false));
  expect(permitRow("release").querySelector("[data-hosting-status]")).toBeNull();
  expect(permitRow("release").textContent).not.toContain("original-revision");
  expect(permitRow("release").textContent).not.toContain("private detail");
  expect(permitButton("release", "REVOKE")).toBeNull();
  expect(f).toHaveBeenCalledTimes(4);
  if (code === 401) expect(expire).toHaveBeenCalledWith("browser");
  else {
    fireEvent.click(permitButton("release", "REFRESH")!);
    await waitPermit("release", "UNBOUND");
    expect(f.mock.calls[4]![0]).toBe(installedRoutes.hosting + "deployments/prod/delivery-release");
  }
});

it("reuses a permit key only for an identical confirmed retry and drops an inconsistent authoritative read", async () => {
  const end = observerExpiry(30);
  const current = { ...releasePlan, status: "ACTIVE", bindingId, scope: permitScope(end) };
  render(view());
  const f = await openPermits(permitTimeline, releasePlan, rollbackPlan, 503, releasePlan, current,
    { ...current, bindingId: "wrb-" + "c".repeat(64) }, releasePlan, 409);
  const changeEnd = (expiry: string) => fireEvent.change(permitRow("release").querySelector("input")!, {
    target: { value: expiry.slice(0, 19) }
  });
  changeEnd(end);
  for (let i = 0; i < 3; i++) {
    if (i === 2) changeEnd(observerExpiry(35));
    submitPermit("release", "BIND");
    await waitFor(() => expect(permitButton("release", "REFRESH")?.disabled).toBe(false));
    expect(permitRow("release").querySelector("[data-hosting-status]")).toBeNull();
    expect(permitButton("release", "BIND")).toBeNull();
    if (i < 2) {
      fireEvent.click(permitButton("release", "REFRESH")!);
      await waitPermit("release", "UNBOUND");
    }
  }
  const keys = f.mock.calls.filter(([, req]) => req.method === "POST").map(([, req]) => req.headers["Idempotency-Key"]);
  expect(keys).toHaveLength(3);
  expect(keys[1]).toBe(keys[0]);
  expect(keys[2]).not.toBe(keys[0]);
});

it("rejects malformed or cross-purpose permit replies and never acquires rollback from a release scope", async () => {
  const scope = permitScope(observerExpiry(60));
  const active = { ...releasePlan, status: "ACTIVE", bindingId, scope };
  const invalid = [rollbackPlan, { ...releasePlan, sourcePrincipalId: "another" }, { ...releasePlan, deploymentId: "another" },
    { ...releasePlan, template: rollbackPlan.template }, { ...releasePlan, bindingId }, { ...active, bindingId: undefined },
    { ...active, scope: { ...scope, registryPin: "" } }, { ...active, scope: { ...scope, expiresAt: observedAt + ".000" } },
    { ...active, scope: permitScope(scope.expiresAt, true) }];
  render(view());
  const f = await openPermits(permitTimeline, invalid[0]!, { ...rollbackPlan, status: "ACTIVE", bindingId, scope }, ...invalid.slice(1));
  expect(permitButton("rollback", "REVOKE")).toBeNull();
  expect(permitRow("rollback").querySelector("[data-hosting-status]")).toBeNull();
  for (let i = 0; i < invalid.length; i++) {
    if (i > 0) fireEvent.click(permitButton("release", "REFRESH")!);
    await waitFor(() => expect(permitButton("release", "REFRESH")?.disabled).toBe(false));
    expect(permitRow("release").querySelector("[data-hosting-status]")).toBeNull();
    expect(permitRow("release").querySelector("input")).toBeNull();
  }
  expect(f.mock.calls.slice(1).every(([, req]) => req.method === "GET")).toBe(true);
});

const boundObserver = (expiresAt = observerExpiry(60)) => ({
  ...observer, bindingId, projectId: "sales", expiresAt, status: "ACTIVE" as const
});
const observation = {
  generation: 2, resourceVersion: 5, observedGeneration: 1, revisionId: "revision-2", observedRevisionId: "revision-1",
  phase: "APPLYING", decisionId: "decision-42", checkedAt: "2026-12-21T04:00:31.123456Z"
};
const hostButton = (action: string, attr = "action") =>
  document.querySelector<HTMLButtonElement>('button[data-hosting-' + attr + '="' + action + '"]');
const waitHost = (value: string) => waitFor(() => expect(document.querySelector('[data-hosting-observer="' + value + '"]')).toBeTruthy());
function hostConfirm(action: "BIND" | "REVOKE") {
  fireEvent.click(hostButton(action)!);
  fireEvent.click(hostButton(action, "confirm")!);
}

it.each([installedRoutes, { devops: "/api/devops/v1/", hosting: "/api/paas/v1/" } as const])(
  "authorizes only the live hosting version on $hosting and checks without a write key", async routes => {
    const current = boundObserver(observerExpiry(90));
    const replies = [current, current, { ...current, observation }, { ...observer, status: "REVOKED", bindingId }, observer];
    render(view("tenant", false, routes));
    const f = await openDelivery("hosting-observer", observer, ...replies);
    await waitHost("UNBOUND");
    const endpoint = routes.hosting + "deployments/prod/delivery-observer";
    const expires = document.querySelector<HTMLInputElement>('[name="hosting-expires-at"]')!;
    const d = within(screen.getByRole("dialog"));
    expect(d.getByText(/第 1 代.*3|Gen 1.*3/)).toBeTruthy();
    expect(d.getByText(/第 2 代.*5|Gen 2.*5/)).toBeTruthy();
    for (const minute of [-1, 1500]) {
      fireEvent.change(expires, { target: { value: observerExpiry(minute).slice(0, 19) } });
      expect(hostButton("BIND")!.disabled).toBe(true);
    }
    fireEvent.change(expires, { target: { value: current.expiresAt.slice(0, 19) } });
    fireEvent.click(hostButton("BIND")!);
    expect(d.getByText("service-devops")).toBeTruthy();
    expect(d.getByText("tenant")).toBeTruthy();
    expect(d.getByText("sales")).toBeTruthy();
    fireEvent.keyDown(hostButton("BIND", "confirm")!, { key: "Escape" });
    expect(f.mock.calls).toHaveLength(2);
    expect(document.activeElement).toBe(hostButton("BIND"));
    hostConfirm("BIND");
    await waitHost("ACTIVE");
    const posted = (i: number) => JSON.parse(f.mock.calls[i]![1].body);
    expect(posted(2)).toEqual({ action: "BIND", generation: 2, resourceVersion: 5, template: observer.template,
      expiresAt: current.expiresAt, projectId: "sales" });
    expect(document.querySelector("[data-hosting-observation]")).toBeNull();
    fireEvent.click(hostButton("CHECK")!);
    await screen.findByText("decision-42");
    expect(posted(4)).toEqual({ action: "CHECK", bindingId, projectId: "sales" });
    expect(document.querySelector('[data-hosting-observation] time')?.getAttribute("datetime")).toBe(observation.checkedAt);
    expect(d.getByText("revision-2")).toBeTruthy();
    expect(d.getByText("revision-1")).toBeTruthy();
    fireEvent.click(hostButton("REVOKE")!);
    expect(f.mock.calls).toHaveLength(5);
    fireEvent.click(hostButton("REVOKE", "confirm")!);
    await waitHost("UNBOUND");
    expect(posted(5)).toEqual({ action: "REVOKE", bindingId });
    expect(document.querySelector("[data-hosting-observation]")).toBeNull();
    expect(f.mock.calls.slice(1).map(([path, req]) => {
      expect(path).toBe(endpoint);
      expect(req.headers.Authorization).toBe("Bearer browser");
      if (req.method === "GET") expect(req.body).toBeUndefined();
      return req.method;
    })).toEqual(["GET", "POST", "GET", "POST", "POST", "GET"]);
    const key = (i: number) => f.mock.calls[i]![1].headers["Idempotency-Key"];
    expect(key(2)).toBeTruthy();
    expect(key(5)).toBeTruthy();
    expect(key(2)).not.toBe(key(5));
    for (const i of [1, 3, 4, 6]) expect(key(i)).toBeUndefined();
  }
);

it("reads and removes an installed v1 hosting observer before explicitly consenting to v2", async () => {
  const current = { ...observer, template: { ...observer.template, version: 2, contentDigest: routePin } };
  const old = boundObserver();
  const next = { ...boundObserver(observerExpiry(45)), template: current.template, bindingId: "wrb-" + "3".repeat(64) };
  render(view());
  const f = await openDelivery("hosting-observer", old, { ...old, observation },
    { ...observer, status: "REVOKED", bindingId }, current, next, next);
  await waitHost("ACTIVE");
  fireEvent.click(hostButton("CHECK")!);
  await screen.findByText("decision-42");
  hostConfirm("REVOKE");
  await waitHost("UNBOUND");
  fireEvent.change(document.querySelector('[name="hosting-expires-at"]')!, { target: { value: next.expiresAt.slice(0, 19) } });
  hostConfirm("BIND");
  await waitHost("ACTIVE");
  expect(f.mock.calls.filter(([, req]) => req.method === "POST").map(([, req]) => JSON.parse(req.body))).toEqual([
    { action: "CHECK", bindingId, projectId: "sales" }, { action: "REVOKE", bindingId },
    { action: "BIND", projectId: "sales", template: current.template, generation: 2, resourceVersion: 5, expiresAt: next.expiresAt }
  ]);
});

it("offers hosting observation for an enrolled target without an executor, never for a targetless pipeline", async () => {
  const requests = vi.fn().mockResolvedValueOnce(Response.json(state))
    .mockResolvedValueOnce(Response.json({ ...routeTimeline, executor: undefined }));
  vi.stubGlobal("fetch", requests);
  render(view());
  load();
  await screen.findByRole("region", { name: /运行详情|Run details/ });
  expect(document.querySelector("[data-action=hosting-observer]")).toBeNull();
  expect(document.querySelector("[data-action=route-hosting]")).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: /刷新|Refresh/ }));
  await waitFor(() => expect(document.querySelector("[data-action=hosting-observer]")).toBeTruthy());
  expect(document.querySelector("[data-action=route-hosting]")).toBeNull();
  expect(requests).toHaveBeenCalledTimes(2);
});

it("keeps foreign projects read-only, revokes incomplete or expired bindings and waits for authoritative removal", async () => {
  const foreign = { ...boundObserver(), projectId: "other-project" };
  const incomplete = { ...observer, bindingId, status: "INCOMPLETE" };
  const revoked = { ...observer, bindingId, status: "REVOKED" };
  render(view("tenant", true));
  const f = await openDelivery("hosting-observer", foreign, { ...foreign, status: "EXPIRED" }, incomplete,
    revoked, revoked, boundObserver(observerExpiry(-1)), revoked, observer);
  for (const status of ["ACTIVE", "EXPIRED"]) {
    await waitHost(status);
    expect(screen.getByText(/other-project/)).toBeTruthy();
    expect(hostButton("REVOKE") || hostButton("CHECK") || hostButton("BIND")).toBeNull();
    fireEvent.click(hostButton("REFRESH")!);
  }
  await waitHost("INCOMPLETE");
  expect(hostButton("BIND") || hostButton("CHECK")).toBeNull();
  hostConfirm("REVOKE");
  await waitHost("changed");
  expect(hostButton("BIND")).toBeNull();
  fireEvent.click(hostButton("REFRESH")!);
  await waitHost("EXPIRED");
  expect(hostButton("CHECK")).toBeNull();
  hostConfirm("REVOKE");
  await waitHost("UNBOUND");
  expect(hostButton("BIND")).toBeNull();
  const commands = f.mock.calls.filter(([, req]) => req.method === "POST").map(([, req]) => JSON.parse(req.body));
  expect(commands).toEqual(Array(2).fill({ action: "REVOKE", bindingId }));
});

it.each([401, 403, 409, 503])("clears the previous observation and never retries a rejected %i check", async code => {
  const bound = boundObserver();
  render(view());
  const f = await openDelivery("hosting-observer", bound, { ...bound, observation }, code);
  await waitHost("ACTIVE");
  fireEvent.click(hostButton("CHECK")!);
  await screen.findByText("decision-42");
  fireEvent.click(hostButton("CHECK")!);
  await waitHost(code === 409 ? "changed" : code === 503 ? "unavailable" : "denied");
  expect(screen.queryByText(/decision-42|private detail/)).toBeNull();
  expect(hostButton("CHECK") || hostButton("REVOKE")).toBeNull();
  expect(f).toHaveBeenCalledTimes(4);
  expect(expire).toHaveBeenCalledTimes(code === 401 ? 1 : 0);
});

it("drops observations on expiry without polling and leaves only revocation during a sales freeze", async () => {
  const bound = boundObserver();
  render(view("tenant", true));
  const f = await openDelivery("hosting-observer", bound, { ...bound, observation });
  await waitHost("ACTIVE");
  fireEvent.click(hostButton("CHECK")!);
  await screen.findByText("decision-42");
  const clock = vi.spyOn(Date, "now").mockReturnValue(Date.parse(bound.expiresAt));
  try {
    fireEvent.focus(window);
    await waitHost("EXPIRED");
    expect(hostButton("CHECK")).toBeNull();
    expect(hostButton("REVOKE")).toBeTruthy();
    expect(document.querySelector("[data-hosting-observation]")).toBeNull();
    expect(f).toHaveBeenCalledTimes(3);
  } finally {
    clock.mockRestore();
  }
});

it("ignores late observations after a tenant switch and never reuses them on refresh", async () => {
  const bound = boundObserver();
  const page = render(view());
  const f = await openDelivery("hosting-observer", bound, { ...bound, observation }, bound);
  await waitHost("ACTIVE");
  fireEvent.click(hostButton("CHECK")!);
  await screen.findByText("decision-42");
  fireEvent.click(hostButton("REFRESH")!);
  await waitHost("ACTIVE");
  expect(document.querySelector("[data-hosting-observation]")).toBeNull();
  let finish!: (response: Response) => void;
  f.mockReturnValueOnce(new Promise<Response>(resolve => { finish = resolve; }));
  fireEvent.click(hostButton("CHECK")!);
  page.rerender(view("other"));
  expect(f.mock.calls[4]![1].signal.aborted).toBe(true);
  await act(async () => finish(Response.json({ ...bound, observation })));
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(screen.queryByText("decision-42")).toBeNull();
});

it("reuses a grant key only when the operator reconfirms the same unresolved intent", async () => {
  render(view());
  const f = await openDelivery("hosting-observer", observer, 503, observer, 503, observer, 503);
  await waitHost("UNBOUND");
  for (let i = 0; i < 3; i++) {
    if (i === 2) fireEvent.change(document.querySelector('[name="hosting-expires-at"]')!, { target: { value: observerExpiry(30).slice(0, 19) } });
    hostConfirm("BIND");
    await waitHost("unknown");
    expect(hostButton("BIND")).toBeNull();
    if (i !== 2) {
      fireEvent.click(hostButton("REFRESH")!);
      await waitHost("UNBOUND");
    }
  }
  const keys = f.mock.calls.filter(([, req]) => req.method === "POST").map(([, req]) => req.headers["Idempotency-Key"]);
  expect(keys).toHaveLength(3);
  expect(keys[0]).toBe(keys[1]);
  expect(keys[1]).not.toBe(keys[2]);
});

it("rejects unrelated authorities, malformed bindings and mismatched observations before display", async () => {
  const grant = boundObserver();
  const path = "prod";
  const fetch = vi.fn();
  vi.stubGlobal("fetch", fetch);
  const query = (checking: boolean) => hostingObserver(installedRoutes, "browser", "sales", path, false,
    new AbortController().signal, checking ? { grant, action: "CHECK" } : undefined);
  for (const diff of [{ sourcePrincipalId: "service-other" }, { deploymentId: "other" }, { bindingId: "wrb-bad" },
    { expiresAt: "2026-12-20T00:00:00.0Z" }, { template: { ...observer.template, version: 3 } },
    { status: "UNBOUND" }, { status: "INCOMPLETE" }, { observation }]) {
    fetch.mockResolvedValueOnce(Response.json({ ...grant, ...diff }));
    await expect(query(false)).rejects.toThrow();
  }
  for (const diff of [{ projectId: "mismatch" }, { installationId: "mxi-other" }, { bindingId: "wrb-" + "1".repeat(64) },
    { observation: { ...observation, phase: "HEALTHY" } }, { observation: { ...observation, generation: 1 } },
    { observation: { ...observation, checkedAt: "2026-02-30T00:00:00Z" } }, { observation: undefined }]) {
    fetch.mockResolvedValueOnce(Response.json({ ...grant, observation, ...diff }));
    await expect(query(true)).rejects.toThrow();
  }
});

it.each([installedRoutes, { devops: "/api/devops/v1/", hosting: "/api/paas/v1/" } as const])(
  "scopes delivery access to the exact assignment and distinguishes a grant from a successful read through $devops", async (routes) => {
    render(view("tenant", false, routes));
    const f = await openRoute(routeGrant, { ...routeReceipt, verification: "DENIED", observation: undefined }, routeReceipt,
      { ...routeReceipt, verification: "UNAVAILABLE", observation: undefined }, revokedRoute, routeGrant);
    await waitRoute("UNBOUND");
    const dialog = screen.getByRole("dialog");
    expect(dialog.textContent).toContain("orders / prod / web");
    expect(dialog.textContent).toContain("team/orders");
    expect(dialog.textContent).toContain("60");
    expect(dialog.querySelector("details")?.open).toBe(false);
    expect(dialog.querySelector("details")?.textContent).toContain(routePin);
    expect(routeButton("CHECK")).toBeNull();
    fireEvent.click(routeButton("BIND"));
    expect(f).toHaveBeenCalledTimes(2);
    fireEvent.keyDown(document.activeElement!, { key: "Escape" });
    expect(document.activeElement).toBe(routeButton("BIND"));
    confirmRoute("BIND");
    await waitRoute("ACTIVE");
    await checkRoute("DENIED");
    expect(routeButton("BIND")).toBeNull();
    expect(routeButton("REVOKE")).toBeTruthy();
    fireEvent.click(routeButton("CHECK"));
    await checkRoute("VERIFIED");
    expect(dialog.textContent).toContain("离线");
    expect(dialog.textContent).toContain("未就绪");
    fireEvent.click(routeButton("CHECK"));
    await checkRoute("UNAVAILABLE");
    expect(dialog.textContent).not.toContain("离线");
    fireEvent.click(routeButton("REVOKE"));
    expect(f).toHaveBeenCalledTimes(5);
    fireEvent.click(routeButton("REVOKE", "confirm"));
    await waitRoute("UNBOUND");
    expect(dialog.textContent).not.toContain(bindingId);
    expect(dialog.querySelector("[data-delivery-verification]")).toBeNull();
    expect(f.mock.calls.slice(1).map(([path]) => path)).toEqual(Array(6).fill(routes.devops + "pipelines/orders/delivery-delegation"));
    const commands = f.mock.calls.slice(1).filter(([, init]) => init.method === "POST");
    const expected = { workloadId: routeWorkload, expectedVersion: 1 };
    expect(commands.map(([, init]) => JSON.parse(init.body))).toEqual([
      { ...expected, action: "BIND", templateDigest: digest }, { ...expected, action: "CHECK", bindingId },
      { ...expected, action: "CHECK", bindingId }, { ...expected, action: "REVOKE", bindingId }
    ]);
    const keys = commands.map(([, init]) => init.headers["Idempotency-Key"]);
    expect(keys.every(Boolean)).toBe(true);
    expect(new Set(keys).size).toBe(4);
    for (const [, init] of [f.mock.calls[1]!, f.mock.calls[6]!]) {
      expect(init.body).toBeUndefined();
      expect(init.headers.Authorization).toBe("Bearer browser");
      expect(init.headers["Idempotency-Key"]).toBeUndefined();
    }
  });

it("requires an assigned executor and supports the root package without a deployment target", async () => {
  const unhosted = { ...configured, enrollment: { destination: { ...destination, registryPin: routePin } },
    executor: { ...assigned, command: { ...command, package: "", deploy: false } } };
  const f = vi.fn().mockResolvedValueOnce(Response.json(state)).mockResolvedValueOnce(Response.json(unhosted))
    .mockResolvedValueOnce(Response.json({ ...routeGrant, target: undefined, package: "" }));
  vi.stubGlobal("fetch", f);
  render(view());
  load();
  await screen.findByText("sales / orders");
  expect(document.querySelector("[data-action=delivery-delegation]")).toBeNull();
  expect(document.querySelector("[data-action=delivery-build]")).toBeNull();
  expect(document.querySelector("[data-action=delivery-publication]")).toBeNull();
  load();
  fireEvent.click(await screen.findByRole("button", { name: /交付授权|Delivery access/ }));
  await waitRoute("UNBOUND");
  expect(screen.getByRole("dialog").textContent).toContain("未配置");
  expect(screen.getByRole("dialog").querySelector("code")?.textContent).toBe(".");
  expect(f).toHaveBeenCalledTimes(3);
});

it("permits reading and revoking, never binding a delivery grant after sales close", async () => {
  render(view("tenant", true));
  const f = await openRoute(activeRoute, routeReceipt, revokedRoute, routeGrant);
  await waitRoute("ACTIVE");
  fireEvent.click(routeButton("CHECK"));
  await checkRoute("VERIFIED");
  confirmRoute("REVOKE");
  await waitRoute("UNBOUND");
  expect(routeButton("BIND").disabled).toBe(true);
  fireEvent.click(routeButton("BIND"));
  expect(routeButton("BIND", "confirm")).toBeNull();
  expect(f).toHaveBeenCalledTimes(5);
});

it("rechecks an ambiguous delivery write before replaying only that intent with the same key", async () => {
  render(view());
  const f = await openRoute(routeGrant, 503, routeGrant, routeReceipt, revokedRoute, routeGrant, routeReceipt);
  await waitRoute("UNBOUND");
  confirmRoute("BIND");
  await waitRoute("unknown");
  expect(routeButton("BIND")).toBeNull();
  fireEvent.click(routeButton("REFRESH"));
  await waitRoute("UNBOUND");
  confirmRoute("BIND");
  await checkRoute("VERIFIED");
  confirmRoute("REVOKE");
  await waitRoute("UNBOUND");
  confirmRoute("BIND");
  await checkRoute("VERIFIED");
  const ids = f.mock.calls.filter(([, init]) => init.method === "POST").map(([, init]) => init.headers["Idempotency-Key"]);
  expect(ids[0]).toBe(ids[1]);
  expect(ids[3]).not.toBe(ids[0]);
});

it.each([[401, "denied"], [403, "denied"], [409, "changed"], [503, "unavailable"]] as const)(
  "clears the grant and its verification after a %i recheck", async (code, status) => {
    render(view());
    await openRoute(activeRoute, routeReceipt, code);
    await waitRoute("ACTIVE");
    fireEvent.click(routeButton("CHECK"));
    await checkRoute("VERIFIED");
    fireEvent.click(routeButton("REFRESH"));
    await waitRoute(status);
    const dialog = screen.getByRole("dialog");
    expect(dialog.textContent).not.toContain(routeWorkload);
    expect(dialog.textContent).not.toContain("private detail");
    expect(dialog.querySelector("[data-delivery-verification]")).toBeNull();
    expect(routeButton("REVOKE")).toBeNull();
    expect(expire).toHaveBeenCalledTimes(code === 401 ? 1 : 0);
  });

it("does not switch to a different route after a conflicting check or display a late response in another tenant", async () => {
  const page = render(view());
  const f = await openRoute(activeRoute, 409, { ...activeRoute, repositoryBindingId: "other" });
  await waitRoute("ACTIVE");
  fireEvent.click(routeButton("CHECK"));
  await waitRoute("changed");
  expect(f).toHaveBeenCalledTimes(3);
  fireEvent.click(routeButton("REFRESH"));
  await waitFor(() => expect(f).toHaveBeenCalledTimes(4));
  await waitRoute("changed");
  expect(routeButton("CHECK")).toBeNull();
  let finish!: (value: Response) => void;
  f.mockReturnValueOnce(new Promise<Response>((resolve) => { finish = resolve; }));
  fireEvent.click(routeButton("REFRESH"));
  page.rerender(view("elsewhere"));
  expect(f.mock.calls[4]![1].signal.aborted).toBe(true);
  await act(async () => { finish(Response.json(activeRoute)); });
  expect(screen.queryByRole("dialog")).toBeNull();
});

it("rejects foreign, incomplete or inconsistent delivery routes and refuses unverified observation data", async () => {
  const f = vi.fn();
  vi.stubGlobal("fetch", f);
  const client = registrationClient("tenant", "browser", new AbortController().signal, installedRoutes);
  for (const patch of [
    { template: unbound.template }, { template: { ...routeGrant.template, version: 14 } }, { permission: unbound.permission },
    { workloadId }, { sessionSeconds: 61 }, { bindingId }, { status: "ACTIVE" }, { assignmentVersion: 2 }, { repositoryBindingId: "../" },
    { sourceConnectionId: [] }, { pipelineId: "other" }, { executorId: "other" }, { projectId: "other" }, { revisionDigest: routePin },
    { registryPin: digest }, { profileDigest: routePin }, { package: undefined }, { repository: "team/other" },
    { target: undefined }, { target: { ...routeGrant.target, generation: 2 } }, { target: { ...routeGrant.target, component: "api" } },
    { target: { ...routeGrant.target, resourceVersion: 4 } }, { unexpected: "secret" }
  ]) {
    f.mockResolvedValueOnce(Response.json({ ...routeGrant, ...patch }));
    await expect(client.deliveryGrant(routeTimeline, "observer")).rejects.toThrow();
  }
  f.mockResolvedValueOnce(Response.json({ ...activeRoute, template: { ...routeGrant.template, version: 2 } }));
  const plan = await client.deliveryGrant(routeTimeline, "observer");
  expect(plan.template.version).toBe(2);
  for (const patch of [
    { workloadId }, { bindingId: "wrb-" + "3".repeat(64) }, { status: "REVOKED" }, { verification: "OTHER" },
    { verification: "DENIED" }, { verification: "UNAVAILABLE" }, { observation: undefined }, { observation: verified.observation },
    { observation: { ...routeReceipt.observation, ready: true } }, { observation: { ...routeReceipt.observation, assignmentVersion: 2 } },
    { observation: { ...routeReceipt.observation, paused: true } }, { observation: { ...routeReceipt.observation, online: 1 } }
  ]) {
    f.mockResolvedValueOnce(Response.json({ ...routeReceipt, ...patch }));
    await expect(client.updateDeliveryGrant(routeTimeline, "observer", plan, "CHECK", "key")).rejects.toThrow();
  }
  f.mockResolvedValueOnce(Response.json({ ...revokedRoute, verification: "NOT_APPLICABLE" }));
  await expect(client.updateDeliveryGrant(routeTimeline, "observer", plan, "REVOKE", "key")).rejects.toThrow();
  f.mockClear();
  await expect(client.updateDeliveryGrant(routeTimeline, "observer", plan, "BIND", "key")).rejects.toThrow();
  await expect(client.updateDeliveryGrant(routeTimeline, "observer", plan, "RESUME", "key")).rejects.toThrow();
  await expect(client.deliveryGrant({ ...routeTimeline, pipelineId: "../" }, "observer")).rejects.toThrow();
  expect(f).not.toHaveBeenCalled();
});

const routeHeartbeat = {
  ...routeGrant, state: "INACTIVE", permission: "devops.delivery-route.heartbeat",
  template: { id: "devops.delivery-route-heartbeat", version: 1, contentDigest: "sha256:" + "c".repeat(64) }
};
const routeHeartbeatBound = { workloadId: routeWorkload, bindingId: "wrb-" + "4".repeat(64), status: "ACTIVE" };
const waitingRoute = { ...routeHeartbeat, ...routeHeartbeatBound, state: "WAITING_POOL" };
const signedRoute = { ...waitingRoute, state: "CURRENT", observedAt };
const blockedRoute = { ...waitingRoute, state: "BLOCKED" };
const routeHeartbeatRevoked = { ...routeHeartbeatBound, status: "REVOKED" };
const renewalButton = (action: string, kind = "action") =>
  document.querySelector<HTMLButtonElement>('button[data-delivery-heartbeat-' + kind + '="' + action + '"]')!;
const waitRenewal = (status: string, state?: string) => waitFor(() => {
  const dialog = document.querySelector('[data-delivery-heartbeat="' + status + '"]');
  expect(dialog).toBeTruthy();
  expect(dialog?.querySelector("[data-delivery-heartbeat-state]")?.getAttribute("data-delivery-heartbeat-state")).toBe(state);
});
function renewRoute(action: "BIND" | "RESUME" | "REVOKE") {
  fireEvent.click(renewalButton(action));
  fireEvent.click(renewalButton(action, "confirm"));
}

it.each([installedRoutes, { devops: "/api/devops/v1/", hosting: "/api/paas/v1/" } as const])(
  "reports route readiness only after an explicit grant and readback through $devops", async (routes) => {
    render(view("tenant", false, routes));
    const f = await openDelivery("delivery-heartbeat", routeHeartbeat, routeHeartbeatBound, waitingRoute,
      signedRoute, { ...signedRoute, state: "STALE" }, { ...waitingRoute, state: "PAUSED" }, blockedRoute,
      routeHeartbeatBound, { ...waitingRoute, state: "PENDING" }, routeHeartbeatRevoked, routeHeartbeat, activeRoute);
    await waitRenewal("UNBOUND", "INACTIVE");
    const dialog = screen.getByRole("dialog");
    expect(dialog.textContent).toContain("主干执行须另行授权");
    expect(dialog.textContent).toContain("本机配置交付路径");
    expect(dialog.textContent).toContain("60");
    expect(dialog.querySelector("[data-delivery-action],[data-heartbeat-action],[data-pool-action]")).toBeNull();
    expect(renewalButton("CHECK")).toBeNull();
    fireEvent.click(renewalButton("BIND"));
    expect(f).toHaveBeenCalledTimes(2);
    fireEvent.keyDown(document.activeElement!, { key: "Escape" });
    expect(document.activeElement).toBe(renewalButton("BIND"));
    renewRoute("BIND");
    await waitRenewal("ACTIVE", "WAITING_POOL");
    expect(dialog.textContent).toContain("管理执行器池");
    expect(dialog.querySelector("time")).toBeNull();
    expect(renewalButton("RESUME")).toBeNull();
    for (const state of ["CURRENT", "STALE", "PAUSED", "BLOCKED"]) {
      fireEvent.click(renewalButton("REFRESH"));
      await waitRenewal("ACTIVE", state);
      expect(dialog.querySelector("time")?.dateTime).toBe(["CURRENT", "STALE"].includes(state) ? observedAt : undefined);
      expect(!!renewalButton("RESUME")).toBe(state === "BLOCKED");
      expect(renewalButton("REVOKE")).toBeTruthy();
    }
    fireEvent.click(renewalButton("RESUME"));
    expect(f).toHaveBeenCalledTimes(8);
    fireEvent(dialog, new Event("cancel", { cancelable: true }));
    expect(document.activeElement).toBe(renewalButton("RESUME"));
    renewRoute("RESUME");
    await waitRenewal("ACTIVE", "PENDING");
    expect(dialog.querySelector("time")).toBeNull();
    expect(renewalButton("RESUME")).toBeNull();
    fireEvent.click(renewalButton("REVOKE"));
    expect(f).toHaveBeenCalledTimes(10);
    fireEvent.click(renewalButton("REVOKE", "confirm"));
    await waitRenewal("UNBOUND", "INACTIVE");
    expect(dialog.textContent).not.toContain(routeHeartbeatBound.bindingId);
    const calls = f.mock.calls.slice(1);
    expect(calls.map(([path]) => path)).toEqual(Array(11).fill(routes.devops + "pipelines/orders/delivery-heartbeat"));
    const writes = calls.filter(([, init]) => init.method === "POST");
    const base = { workloadId: routeWorkload, expectedVersion: assigned.version };
    expect(writes.map(([, init]) => JSON.parse(init.body))).toEqual([
      { ...base, action: "BIND", templateDigest: routeHeartbeat.template.contentDigest },
      { ...base, action: "RESUME", bindingId: routeHeartbeatBound.bindingId },
      { ...base, action: "REVOKE", bindingId: routeHeartbeatBound.bindingId }
    ]);
    const keys = writes.map(([, init]) => init.headers["Idempotency-Key"]);
    expect(keys.every(Boolean)).toBe(true);
    expect(new Set(keys).size).toBe(3);
    for (const [, init] of calls.filter(([, init]) => init.method !== "POST")) {
      expect(init.body).toBeUndefined();
      expect(init.headers.Authorization).toBe("Bearer browser");
      expect(init.headers["Idempotency-Key"]).toBeUndefined();
    }
    fireEvent(dialog, new Event("cancel", { cancelable: true }));
    fireEvent.click(document.querySelector("[data-action=delivery-delegation]")!);
    await waitRoute("ACTIVE");
    expect(screen.getByRole("dialog").textContent).toContain(bindingId);
    expect(routeButton("CHECK")).toBeTruthy();
    expect(f.mock.calls.at(-1)![0]).toBe(routes.devops + "pipelines/orders/delivery-delegation");
  });

it("keeps delivery renewal revocable when unconfigured or sales are closed, without allowing bind or resume", async () => {
  render(view("tenant", true));
  const f = await openDelivery("delivery-heartbeat", { ...routeHeartbeat, state: "UNCONFIGURED" },
    routeHeartbeat, blockedRoute, { ...waitingRoute, state: "UNCONFIGURED" }, routeHeartbeatRevoked, routeHeartbeat);
  await waitRenewal("UNBOUND", "UNCONFIGURED");
  expect(renewalButton("BIND")).toBeNull();
  expect(renewalButton("RESUME")).toBeNull();
  fireEvent.click(renewalButton("REFRESH"));
  await waitRenewal("UNBOUND", "INACTIVE");
  expect(renewalButton("BIND").disabled).toBe(true);
  fireEvent.click(renewalButton("REFRESH"));
  await waitRenewal("ACTIVE", "BLOCKED");
  expect(renewalButton("RESUME").disabled).toBe(true);
  fireEvent.click(renewalButton("REFRESH"));
  await waitRenewal("ACTIVE", "UNCONFIGURED");
  expect(renewalButton("RESUME")).toBeNull();
  expect(renewalButton("BIND")).toBeNull();
  renewRoute("REVOKE");
  await waitRenewal("UNBOUND", "INACTIVE");
  expect(f.mock.calls.filter(([, init]) => init.method === "POST")).toHaveLength(1);
});

it("retries the same renewal intent only after a manual read and clears conflicting or denied observations", async () => {
  render(view());
  const f = await openDelivery("delivery-heartbeat", blockedRoute, 503, blockedRoute, routeHeartbeatBound, signedRoute,
    409, signedRoute, 403, signedRoute, routeHeartbeatRevoked, 503);
  await waitRenewal("ACTIVE", "BLOCKED");
  renewRoute("RESUME");
  await waitRenewal("unknown");
  expect(renewalButton("RESUME")).toBeNull();
  fireEvent.click(renewalButton("REFRESH"));
  await waitRenewal("ACTIVE", "BLOCKED");
  renewRoute("RESUME");
  await waitRenewal("ACTIVE", "CURRENT");
  expect(f.mock.calls[2]![1].headers["Idempotency-Key"]).toBe(f.mock.calls[4]![1].headers["Idempotency-Key"]);
  for (const status of ["changed", "denied", "unavailable"]) {
    if (status === "unavailable") renewRoute("REVOKE");
    else fireEvent.click(renewalButton("REFRESH"));
    await waitRenewal(status);
    expect(renewalButton("REVOKE")).toBeNull();
    expect(screen.getByRole("dialog").querySelector("time")).toBeNull();
    expect(document.body.textContent).not.toContain(routeHeartbeatBound.bindingId);
    if (status === "unavailable") break;
    fireEvent.click(renewalButton("REFRESH"));
    await waitRenewal("ACTIVE", "CURRENT");
  }
});

it("does not follow a replacement binding after a successful route grant", async () => {
  render(view());
  const f = await openDelivery("delivery-heartbeat", routeHeartbeat, routeHeartbeatBound, { ...signedRoute, bindingId });
  await waitRenewal("UNBOUND", "INACTIVE");
  renewRoute("BIND");
  await waitRenewal("changed");
  expect(f).toHaveBeenCalledTimes(4);
  expect(screen.getByRole("dialog").querySelector("time")).toBeNull();
  expect(renewalButton("REVOKE")).toBeNull();
});

it("fails closed on mixed purposes, invalid signed states, timestamps, assignments or renewal acknowledgements", async () => {
  const fetch = vi.fn();
  vi.stubGlobal("fetch", fetch);
  const client = registrationClient("tenant", "session", new AbortController().signal, installedRoutes);
  for (const plan of [
    routeGrant, { ...waitingRoute, state: "INACTIVE" }, { ...routeHeartbeat, state: "WAITING_POOL" },
    { ...routeHeartbeat, state: "BLOCKED" }, { ...routeHeartbeat, state: undefined }, { ...waitingRoute, state: "ONLINE" },
    { ...routeHeartbeat, permission: routeGrant.permission }, { ...routeHeartbeat, template: routeGrant.template },
    { ...routeHeartbeat, template: { ...routeHeartbeat.template, version: 13 } }, { ...waitingRoute, observedAt },
    { ...signedRoute, observedAt: undefined }, { ...signedRoute, state: "STALE", observedAt: "2026-02-30T12:34:56Z" },
    { ...signedRoute, observedAt: "2026-12-19T22:01:02-03:00" }, { ...signedRoute, state: "STALE", observedAt: null },
    { ...signedRoute, assignmentVersion: 2 }, { ...signedRoute, target: undefined }, { ...signedRoute, registryPin: digest }
  ]) {
    fetch.mockResolvedValueOnce(Response.json(plan));
    await expect(client.deliveryGrant(routeTimeline, "heartbeat")).rejects.toThrow();
  }
  fetch.mockResolvedValueOnce(Response.json(signedRoute));
  await expect(client.deliveryGrant(routeTimeline, "observer")).rejects.toThrow();
  fetch.mockResolvedValueOnce(Response.json(blockedRoute));
  const saved = await client.deliveryGrant(routeTimeline, "heartbeat");
  fetch.mockClear();
  for (const action of ["BIND", "CHECK"] as const) {
    await expect(client.updateDeliveryGrant(routeTimeline, "heartbeat", saved, action, "key")).rejects.toThrow();
  }
  await expect(client.updateDeliveryGrant(routeTimeline, "observer", saved, "REVOKE", "key")).rejects.toThrow();
  expect(fetch).not.toHaveBeenCalled();
  for (const receipt of [routeHeartbeatRevoked, { ...routeHeartbeatBound, bindingId },
    { ...routeHeartbeatBound, workloadId }, { ...routeHeartbeatBound, verification: "VERIFIED" }]) {
    fetch.mockResolvedValueOnce(Response.json(receipt));
    await expect(client.updateDeliveryGrant(routeTimeline, "heartbeat", saved, "RESUME", "key")).rejects.toThrow();
  }
});

const buildClaim = { ...routeGrant, permission: "devops.delivery-route.build.claim",
  template: { ...routeGrant.template, id: "devops.delivery-route-build-claim" } };
const buildReceipt = { ...routeGrant, permission: "devops.delivery-route.build.receipt",
  template: { id: "devops.delivery-route-build-receipt", version: 1, contentDigest: "sha256:" + "d".repeat(64) } };
const claimed = { workloadId: routeWorkload, bindingId, status: "ACTIVE" };
const reporting = { ...claimed, bindingId: "wrb-" + "9".repeat(64) };
const publicationRead = { ...routeGrant, permission: "devops.delivery-route.publication.read",
  template: { ...routeGrant.template, id: "devops.delivery-route-publication-read" } };
const publicationWrite = { ...routeGrant, permission: "devops.delivery-route.publication.write",
  template: { ...buildReceipt.template, id: "devops.delivery-route-publication-write" } };
function grantControls(prefix: "build" | "publication") {
  const row = (purpose: string) => document.querySelector<HTMLElement>(`[data-${prefix}-purpose=${purpose}]`)!;
  const button = (purpose: string, action: string, kind = "action") =>
    row(purpose).querySelector<HTMLButtonElement>(`button[data-${prefix}-${kind}=${action}]`)!;
  const wait = (purpose: string, status: string) =>
    waitFor(() => expect(row(purpose).querySelector(`[data-${prefix}-status=${status}]`)).toBeTruthy());
  function confirm(purpose: string, action: "BIND" | "REVOKE") {
    fireEvent.click(button(purpose, action));
    fireEvent.click(button(purpose, action, "confirm"));
  }
  return { row, button, wait, confirm };
}
const { row: buildRow, button: buildButton, wait: waitBuild, confirm: confirmBuild } = grantControls("build");

it.each([installedRoutes, { devops: "/api/devops/v1/", hosting: "/api/paas/v1/" } as const])(
  "separates mainline build claims from receipts and rechecks just the changed grant via $devops", async (routes) => {
    render(view("tenant", false, routes));
    const f = await openDelivery("delivery-build", buildClaim, buildReceipt, claimed, { ...buildClaim, ...claimed },
      reporting, { ...buildReceipt, ...reporting }, { ...claimed, status: "REVOKED" }, buildClaim,
      { ...reporting, status: "REVOKED" }, buildReceipt);
    await waitBuild("claim", "UNBOUND");
    await waitBuild("receipt", "UNBOUND");
    const dialog = screen.getByRole("dialog");
    expect(dialog.textContent).toContain("不含制品发布和部署");
    expect(dialog.textContent).toContain("orders / prod / web");
    fireEvent.click(buildButton("claim", "BIND"));
    expect(document.activeElement).toBe(screen.getByRole("button", { name: "取消" }));
    expect(buildButton("receipt", "BIND").disabled).toBe(true);
    fireEvent.keyDown(document.activeElement!, { key: "Escape" });
    expect(document.activeElement).toBe(buildButton("claim", "BIND"));
    expect(f).toHaveBeenCalledTimes(3);
    confirmBuild("claim", "BIND");
    await waitBuild("claim", "ACTIVE");
    await waitBuild("receipt", "UNBOUND");
    confirmBuild("receipt", "BIND");
    await waitBuild("receipt", "ACTIVE");
    expect(buildRow("receipt").textContent).not.toContain(bindingId);
    expect(buildRow("claim").textContent).not.toContain(reporting.bindingId);
    expect(dialog.querySelector("[data-build-action=CHECK],[data-build-action=RESUME]")).toBeNull();
    confirmBuild("claim", "REVOKE");
    await waitBuild("claim", "UNBOUND");
    await waitBuild("receipt", "ACTIVE");
    confirmBuild("receipt", "REVOKE");
    await waitBuild("receipt", "UNBOUND");
    expect(dialog.textContent).not.toContain(reporting.bindingId);
    const calls = f.mock.calls.slice(1);
    const url = routes.devops + "pipelines/orders/delivery-build-";
    expect(calls.map(([path]) => path)).toEqual(["claim", "receipt", "claim", "claim", "receipt", "receipt",
      "claim", "claim", "receipt", "receipt"].map((purpose) => url + purpose));
    const writes = calls.filter(([, init]) => init.method === "POST");
    const base = { workloadId: routeWorkload, expectedVersion: assigned.version };
    expect(writes.map(([, init]) => JSON.parse(init.body))).toEqual([
      { ...base, action: "BIND", templateDigest: buildClaim.template.contentDigest },
      { ...base, action: "BIND", templateDigest: buildReceipt.template.contentDigest },
      { ...base, action: "REVOKE", bindingId }, { ...base, action: "REVOKE", bindingId: reporting.bindingId }
    ]);
    const keys = writes.map(([, init]) => init.headers["Idempotency-Key"]);
    expect(keys.every(Boolean)).toBe(true);
    expect(new Set(keys).size).toBe(4);
  });

it("leaves independent build revocation available on closure and clears a stale or denied grant", async () => {
  render(view("tenant", true));
  const f = await openDelivery("delivery-build", buildClaim, { ...buildReceipt, ...reporting }, 409, 403);
  await waitBuild("receipt", "ACTIVE");
  expect(buildButton("claim", "BIND").disabled).toBe(true);
  confirmBuild("receipt", "REVOKE");
  await within(buildRow("receipt")).findByRole("alert");
  expect(buildRow("receipt").textContent).not.toContain(reporting.bindingId);
  fireEvent.click(buildButton("receipt", "REFRESH"));
  await within(buildRow("receipt")).findByText(/当前身份无法/);
  expect(buildButton("receipt", "REVOKE")).toBeNull();
  expect(f.mock.calls.filter(([, init]) => init.method === "POST")).toHaveLength(1);
});

it.each([{ workloadId: "route-" + "7".repeat(64) }, { bindingId }, { repositoryBindingId: "orders-alt" },
  { sourceConnectionId: "other" }])("rejects inconsistent mainline grants before confirmation %o", async (changed) => {
  render(view());
  const f = await openDelivery("delivery-build", { ...buildClaim, ...claimed }, { ...buildReceipt, ...reporting, ...changed });
  expect((await screen.findByRole("alert")).textContent).toContain("重新核对两项授权");
  expect(screen.getByRole("dialog").querySelector("[data-build-purpose]")).toBeNull();
  expect(f).toHaveBeenCalledTimes(3);
});

it.each([installedRoutes, { devops: "/api/devops/v1/", hosting: "/api/paas/v1/" } as const])(
  "keeps digest verification after write revocation and only rereads the changed publication grant via $devops", async (routes) => {
    const { row, button, wait, confirm } = grantControls("publication");
    render(view("tenant", false, routes));
    const f = await openDelivery("delivery-publication", publicationRead, publicationWrite, claimed, { ...publicationRead, ...claimed },
      reporting, { ...publicationWrite, ...reporting }, { ...reporting, status: "REVOKED" }, publicationWrite,
      { ...publicationRead, ...claimed }, { ...claimed, status: "REVOKED" }, publicationRead);
    await wait("read", "UNBOUND");
    await wait("write", "UNBOUND");
    expect(screen.getByRole("dialog").textContent).toContain("team/orders");
    fireEvent.click(button("write", "BIND"));
    expect(button("read", "BIND").disabled).toBe(true);
    fireEvent.keyDown(document.activeElement!, { key: "Escape" });
    expect(document.activeElement).toBe(button("write", "BIND"));
    expect(f).toHaveBeenCalledTimes(3);
    confirm("read", "BIND");
    await wait("read", "ACTIVE");
    confirm("write", "BIND");
    await wait("write", "ACTIVE");
    expect(row("read").textContent).not.toContain(reporting.bindingId);
    expect(row("write").textContent).not.toContain(bindingId);
    confirm("write", "REVOKE");
    await wait("write", "UNBOUND");
    expect(row("write").textContent).toMatch(/仅可核验已写入的原摘要|Further writes are blocked/);
    expect(row("write").textContent).not.toContain(reporting.bindingId);
    expect(button("read", "REVOKE").disabled).toBe(false);
    fireEvent.click(button("read", "REFRESH"));
    await wait("read", "ACTIVE");
    confirm("read", "REVOKE");
    await wait("read", "UNBOUND");
    expect(document.querySelector("[data-publication-action=CHECK],[data-publication-action=RESUME]")).toBeNull();
    const calls = f.mock.calls.slice(1);
    const url = routes.devops + "pipelines/orders/delivery-publication-";
    expect(calls.map(([path]) => path)).toEqual(["read", "write", "read", "read", "write", "write", "write", "write",
      "read", "read", "read"].map((purpose) => url + purpose));
    const writes = calls.filter(([, init]) => init.method === "POST");
    const base = { workloadId: routeWorkload, expectedVersion: assigned.version };
    expect(writes.map(([, init]) => JSON.parse(init.body))).toEqual([
      { ...base, action: "BIND", templateDigest: publicationRead.template.contentDigest },
      { ...base, action: "BIND", templateDigest: publicationWrite.template.contentDigest },
      { ...base, action: "REVOKE", bindingId: reporting.bindingId }, { ...base, action: "REVOKE", bindingId }
    ]);
    expect(new Set(writes.map(([, init]) => init.headers["Idempotency-Key"]).filter(Boolean)).size).toBe(4);
  });

it("does not claim read-only access when the publication write status is stale or access is lost", async () => {
  const { row, button, wait, confirm } = grantControls("publication");
  render(view("tenant", true));
  const f = await openDelivery("delivery-publication", publicationRead, { ...publicationWrite, ...reporting }, 409, 403);
  await wait("write", "ACTIVE");
  expect(button("read", "BIND").disabled).toBe(true);
  confirm("write", "REVOKE");
  await within(row("write")).findByRole("alert");
  expect(row("write").textContent).not.toContain(reporting.bindingId);
  fireEvent.click(button("write", "REFRESH"));
  await within(row("write")).findByText(/当前身份无法/);
  expect(button("write", "REVOKE")).toBeNull();
  expect(f.mock.calls.filter(([, init]) => init.method === "POST")).toHaveLength(1);
});

it.each([{ bindingId }, { sourceConnectionId: "other" }, { workloadId: "route-" + "0".repeat(64) }])(
  "blocks publication grants for conflicting route identities %o", async (patch) => {
    render(view());
    const f = await openDelivery("delivery-publication", { ...publicationRead, ...claimed }, { ...publicationWrite, ...reporting, ...patch });
    expect((await screen.findByRole("alert")).textContent).toContain("重新核对两项授权");
    expect(document.querySelector("[data-publication-purpose]")).toBeNull();
    expect(f).toHaveBeenCalledTimes(3);
  });

const writePlan = (purpose: "release" | "rollback") => ({
  ...routeGrant, permission: "devops.delivery-route.hosting." + purpose,
  template: { id: "devops.delivery-route-hosting-" + purpose, version: 1, contentDigest: routePin }
});
const routeRelease = writePlan("release");
const routeRollback = writePlan("rollback");
const routePermitRow = (purpose: string) => document.querySelector<HTMLElement>('[data-route-permit="' + purpose + '"]')!;
const writeButton = (purpose: string, action: string, attr = "action") =>
  routePermitRow(purpose).querySelector<HTMLButtonElement>('button[data-pair-' + attr + '="' + action + '"]')!;
const waitWritePair = (purpose: string, status: string, target: string) => waitFor(() => {
  const row = routePermitRow(purpose);
  expect(row.querySelector('[data-route-status="' + status + '"]')).toBeTruthy();
  expect(row.querySelector('[data-route-target="' + target + '"]')).toBeTruthy();
});
function confirmWritePair(purpose: string, action: string) {
  fireEvent.click(writeButton(purpose, action));
  fireEvent.click(writeButton(purpose, action, "confirm"));
}
function writeGrants(end = observerExpiry(30)) {
  const release = { ...releasePlan, bindingId, status: "ACTIVE", scope: permitScope(end) };
  const rollback = { ...rollbackPlan, bindingId: "wrb-" + "3".repeat(64), status: "ACTIVE", scope: permitScope(end, true) };
  const secondId = "wrb-" + "8".repeat(64);
  return {
    release, rollback,
    linkedRelease: { ...routeRelease, status: "ACTIVE", bindingId: routeBinding, targetBindingId: release.bindingId, targetScope: release.scope },
    linkedRollback: { ...routeRollback, status: "ACTIVE", bindingId: secondId, targetBindingId: rollback.bindingId, targetScope: rollback.scope }
  };
}
type GrantReply = object | number;
async function openWritePairs(replies: {
  release: GrantReply[]; rollback: GrantReply[]; releaseTarget?: GrantReply[]; rollbackTarget?: GrantReply[];
}, routes = installedRoutes, timeline: object = permitTimeline) {
  const paths = new Map([
    [routes.devops + "pipelines/orders/delivery-hosting-release", replies.release],
    [routes.devops + "pipelines/orders/delivery-hosting-rollback", replies.rollback],
    [routes.hosting + "deployments/prod/delivery-release", replies.releaseTarget ?? []],
    [routes.hosting + "deployments/prod/delivery-rollback", replies.rollbackTarget ?? []]
  ]);
  const fetcher = vi.fn(async (url: string, init: RequestInit) => {
    const value = paths.get(url)?.shift();
    if (!value) throw new Error("Unexpected grant request " + init.method + " " + url);
    if (value instanceof Promise) return value;
    return typeof value === "number" ? Response.json({ code: "DENIED", detail: "private detail" }, { status: value }) : Response.json(value);
  }).mockResolvedValueOnce(Response.json(timeline));
  vi.stubGlobal("fetch", fetcher);
  load();
  const trigger = await screen.findByRole("button", { name: /托管写入配对|Pair hosting grants/ });
  expect(fetcher).toHaveBeenCalledTimes(1);
  fireEvent.click(trigger);
  return fetcher;
}

it.each([installedRoutes, { devops: "/api/devops/v1/", hosting: "/api/paas/v1/" } as const])(
  "pairs release and rollback independently on $devops with scoped hosting reads and DevOps writes only", async routes => {
    render(view("tenant", false, routes));
    const { release, rollback, linkedRelease, linkedRollback } = writeGrants();
    const f = await openWritePairs({
      release: [routeRelease, pairedReceipt, linkedRelease, unpairedReceipt, routeRelease],
      rollback: [routeRollback, { ...pairedReceipt, bindingId: linkedRollback.bindingId }, linkedRollback],
      releaseTarget: [release, release, release, 403], rollbackTarget: [rollback, rollback, rollback]
    }, routes);
    await waitWritePair("release", "UNBOUND", "ACTIVE");
    await waitWritePair("rollback", "UNBOUND", "ACTIVE");
    for (const purpose of ["release", "rollback"]) {
      const count = f.mock.calls.length;
      fireEvent.click(writeButton(purpose, "BIND"));
      const row = routePermitRow(purpose);
      expect(row.textContent).toContain("prod");
      expect(row.textContent).toContain("team/orders");
      expect(row.textContent).toContain(routePin);
      expect(row.textContent).toContain("revision-2");
      expect(row.textContent?.includes("revision-1")).toBe(purpose === "rollback");
      expect(row.querySelector("time")?.dateTime).toBe(release.scope.expiresAt);
      fireEvent.keyDown(writeButton(purpose, "BIND", "confirm"), { key: "Escape" });
      expect(document.activeElement).toBe(writeButton(purpose, "BIND"));
      expect(f).toHaveBeenCalledTimes(count);
      confirmWritePair(purpose, "BIND");
      await waitWritePair(purpose, "ACTIVE", "ACTIVE");
    }
    confirmWritePair("release", "REVOKE");
    await waitWritePair("release", "UNBOUND", "denied");
    await waitWritePair("rollback", "ACTIVE", "ACTIVE");
    const requests = f.mock.calls.slice(1);
    const writes = requests.filter(([, req]) => req.method === "POST");
    expect(writes.map(([url, req]) => [url, JSON.parse(String(req.body))])).toEqual([
      [routes.devops + "pipelines/orders/delivery-hosting-release", { action: "BIND", workloadId: routeWorkload,
        expectedVersion: 1, templateDigest: routePin, targetBindingId: release.bindingId, targetScope: release.scope }],
      [routes.devops + "pipelines/orders/delivery-hosting-rollback", { action: "BIND", workloadId: routeWorkload,
        expectedVersion: 1, templateDigest: routePin, targetBindingId: rollback.bindingId, targetScope: rollback.scope }],
      [routes.devops + "pipelines/orders/delivery-hosting-release", { action: "REVOKE", workloadId: routeWorkload,
        expectedVersion: 1, bindingId: routeBinding }]
    ]);
    const keys = writes.map(([, req]) => new Headers(req.headers).get("Idempotency-Key"));
    expect(keys.every(Boolean)).toBe(true);
    expect(new Set(keys).size).toBe(3);
    expect(requests).toHaveLength(15);
    for (const [url, req] of requests) {
      expect(new Headers(req.headers).get("Authorization")).toBe("Bearer browser");
      if (url.startsWith(routes.hosting)) {
        expect(req.method).toBe("GET");
        expect(req.body).toBeUndefined();
        expect(new Headers(req.headers).has("Idempotency-Key")).toBe(false);
      }
    }
  });

it("blocks route grants on expired or replaced permits and clears a mismatched DevOps readback", async () => {
  const { release, rollback, linkedRelease } = writeGrants();
  const replacement = { ...release, bindingId: "wrb-" + "a".repeat(64) };
  const changed = { ...release, scope: { ...release.scope, expiresAt: observerExpiry(100) } };
  render(view());
  const f = await openWritePairs({
    release: [routeRelease, routeRelease, routeRelease, routeRelease, pairedReceipt, { ...linkedRelease, targetScope: changed.scope }],
    releaseTarget: [release, replacement, release, changed, release, 403, release, release],
    rollback: [routeRollback], rollbackTarget: [{ ...rollback, scope: { ...rollback.scope, sourceRevisionId: "different" } }]
  });
  await waitWritePair("rollback", "UNBOUND", "STALE");
  expect(writeButton("rollback", "BIND").disabled).toBe(true);
  for (let i = 0; i < 4; i++) {
    if (i) fireEvent.click(writeButton("release", "REFRESH"));
    await waitWritePair("release", "UNBOUND", "ACTIVE");
    confirmWritePair("release", "BIND");
    await waitFor(() => expect(routePermitRow("release").querySelector("[role=alert]")).toBeTruthy());
    expect(routePermitRow("release").querySelector("time")).toBeNull();
    expect(routePermitRow("release").querySelector("[data-route-status]")).toBeNull();
    expect(f.mock.calls.filter(([, req]) => req.method === "POST")).toHaveLength(i === 3 ? 1 : 0);
  }
});

it("keeps route removal available when hosting is denied, the pair is incomplete or sales are closed", async () => {
  render(view("tenant", true));
  const { release, rollback, linkedRelease, linkedRollback } = writeGrants();
  const f = await openWritePairs({
    release: [linkedRelease, unpairedReceipt, routeRelease], releaseTarget: [403, release],
    rollback: [{ ...routeRollback, bindingId: linkedRollback.bindingId, status: "INCOMPLETE" },
      { ...unpairedReceipt, bindingId: linkedRollback.bindingId }, routeRollback], rollbackTarget: [rollback]
  });
  await waitWritePair("release", "ACTIVE", "denied");
  await waitWritePair("rollback", "INCOMPLETE", "INCOMPLETE");
  expect(f).toHaveBeenCalledTimes(4);
  for (const purpose of ["rollback", "release"]) {
    confirmWritePair(purpose, "REVOKE");
    await waitWritePair(purpose, "UNBOUND", "ACTIVE");
    expect(writeButton(purpose, "BIND").disabled).toBe(true);
  }
  expect(f.mock.calls.filter(([, req]) => req.method === "POST").map(([, req]) => JSON.parse(String(req.body)))).toEqual(
    [linkedRollback.bindingId, routeBinding].map(bindingId => ({ action: "REVOKE", bindingId, expectedVersion: 1, workloadId: routeWorkload })));
});

it("blocks confirmation when a permit expires and aborts a pending target read when the tenant changes", async () => {
  const page = render(view());
  const { release } = writeGrants(observerExpiry(90));
  const { rollback } = writeGrants(observerExpiry(20));
  let finish!: (response: Response) => void;
  const pending = new Promise<Response>(resolve => { finish = resolve; });
  const f = await openWritePairs({
    release: [routeRelease], releaseTarget: [release, pending], rollback: [routeRollback], rollbackTarget: [rollback]
  });
  await waitWritePair("release", "UNBOUND", "ACTIVE");
  await waitWritePair("rollback", "UNBOUND", "ACTIVE");
  fireEvent.click(writeButton("rollback", "BIND"));
  const clock = vi.spyOn(Date, "now").mockReturnValue(Date.parse(rollback.scope.expiresAt));
  try {
    fireEvent.focus(window);
    await waitWritePair("rollback", "UNBOUND", "EXPIRED");
    expect(writeButton("rollback", "BIND", "confirm").disabled).toBe(true);
  } finally { clock.mockRestore(); }
  fireEvent.keyDown(writeButton("rollback", "BIND", "confirm"), { key: "Escape" });
  expect(writeButton("release", "BIND").disabled).toBe(false);
  confirmWritePair("release", "BIND");
  page.rerender(view("other"));
  expect(f.mock.calls.at(-1)![1].signal?.aborted).toBe(true);
  await act(async () => finish(Response.json(release)));
  expect(f.mock.calls.some(([, req]) => req.method === "POST")).toBe(false);
  expect(screen.queryByRole("dialog")).toBeNull();
});

it("rejects crossed delivery permits, extra scope, missing scope, and unverifiable route identities before a hosting read", async () => {
  const { linkedRelease, linkedRollback, release, rollback } = writeGrants();
  const f = vi.fn();
  vi.stubGlobal("fetch", f);
  f.mockResolvedValueOnce(Response.json(permitTimeline));
  const signal = new AbortController().signal;
  const timeline = await deliveryClient("tenant", "browser", installedRoutes).timeline("orders", "sales", signal);
  const client = registrationClient("tenant", "browser", signal, installedRoutes);
  for (const response of [
    routeRollback, linkedRollback, { ...linkedRelease, targetScope: undefined }, { ...linkedRelease, targetBindingId: routeBinding },
    { ...routeRelease, targetScope: release.scope }, { ...linkedRelease, status: "INCOMPLETE" },
    { ...linkedRelease, targetScope: rollback.scope }, { ...linkedRelease, targetScope: { ...release.scope, pipelineId: "foreign" } },
    { ...linkedRelease, targetScope: { ...release.scope, registryPin: digest } },
    { ...linkedRelease, targetScope: { ...release.scope, applicationId: "unrelated" } },
    { ...linkedRelease, targetScope: { ...release.scope, repository: "team/other" } }
  ]) {
    f.mockResolvedValueOnce(Response.json(response));
    await expect(client.deliveryGrant(timeline, "hosting-release")).rejects.toThrow();
  }
  f.mockResolvedValueOnce(Response.json(routeRelease));
  const plan = await client.deliveryGrant(timeline, "hosting-release");
  const count = f.mock.calls.length;
  await expect(client.updateDeliveryGrant(timeline, "hosting-release", plan, "BIND", "request")).rejects.toThrow();
  await expect(client.updateDeliveryGrant(timeline, "hosting-release", plan, "CHECK", "request")).rejects.toThrow();
  await expect(client.updateDeliveryGrant(timeline, "hosting-release", plan, "RESUME", "request")).rejects.toThrow();
  expect(f).toHaveBeenCalledTimes(count);
});

it("retries only the same reviewed route permit under the same key and never accepts a swapped hosting binding", async () => {
  const { release, rollback, linkedRollback } = writeGrants();
  const next = { ...release, bindingId: "wrb-" + "a".repeat(64) };
  const replaced = { ...rollback, bindingId: "wrb-" + "b".repeat(64) };
  render(view());
  const f = await openWritePairs({
    release: [routeRelease, 503, routeRelease, 503, routeRelease, 409],
    releaseTarget: [release, release, release, release, next, next],
    rollback: [linkedRollback], rollbackTarget: [replaced]
  });
  await waitWritePair("rollback", "ACTIVE", "changed");
  expect(writeButton("rollback", "REVOKE").disabled).toBe(false);
  for (let i = 0; i < 3; i++) {
    if (i) fireEvent.click(writeButton("release", "REFRESH"));
    await waitWritePair("release", "UNBOUND", "ACTIVE");
    confirmWritePair("release", "BIND");
    await waitFor(() => expect(routePermitRow("release").querySelector("[role=alert]")).toBeTruthy());
    expect(routePermitRow("release").querySelector("time")).toBeNull();
  }
  const keys = f.mock.calls.filter(([, req]) => req.method === "POST").map(([, req]) => new Headers(req.headers).get("Idempotency-Key"));
  expect(keys).toHaveLength(3);
  expect(keys[0]).toBeTruthy();
  expect(keys[0]).toBe(keys[1]);
  expect(keys[2]).not.toBe(keys[1]);
  expect(f.mock.calls.filter(([url]) => url.endsWith("-rollback"))).toHaveLength(2);
});

it("isolates route permit denial and never guesses the rollback source when the timeline lacks a receipt", async () => {
  const { rollback } = writeGrants();
  render(view());
  const f = await openWritePairs({ release: [403], rollback: [routeRollback], rollbackTarget: [rollback] }, installedRoutes, routeTimeline);
  await waitWritePair("rollback", "UNBOUND", "STALE");
  expect(writeButton("rollback", "BIND").disabled).toBe(true);
  expect(writeButton("release", "BIND")).toBeNull();
  expect(routePermitRow("release").textContent).not.toContain("private detail");
  expect(f.mock.calls.filter(([url]) => url.startsWith(installedRoutes.hosting)).map(([url]) => url))
    .toEqual([installedRoutes.hosting + "deployments/prod/delivery-rollback"]);
});

const routeHosting = { ...routeGrant, permission: "devops.delivery-route.hosting.observe",
  template: { id: "devops.delivery-route-hosting-observer", version: 1, contentDigest: routePin } };
const routeBinding = "wrb-" + "7".repeat(64);
const linkedHosting = { ...routeHosting, status: "ACTIVE", bindingId: routeBinding, targetBindingId: bindingId };
const incompleteHosting = { ...routeHosting, status: "INCOMPLETE", bindingId: routeBinding };
const pairedReceipt = { status: "ACTIVE", workloadId: routeWorkload, bindingId: routeBinding };
const unpairedReceipt = { ...pairedReceipt, status: "REVOKED" };
const pairButton = (action: string, kind = "action") =>
  document.querySelector<HTMLButtonElement>('button[data-route-hosting-' + kind + '="' + action + '"]');
const waitPair = (route: string, target?: string) => waitFor(() => {
  const dialog = document.querySelector('[data-route-hosting="' + route + '"]');
  expect(dialog).toBeTruthy();
  if (target) expect(dialog!.querySelector('[data-route-target="' + target + '"]')).toBeTruthy();
});
function pairConfirm(action: "BIND" | "REVOKE") {
  fireEvent.click(pairButton(action)!);
  fireEvent.click(pairButton(action, "confirm")!);
}

it.each([installedRoutes, { devops: "/api/devops/v1/", hosting: "/api/paas/v1/" } as const])(
  "links only the reviewed hosting consent on $devops and revokes DevOps without a PaaS write", async routes => {
    render(view("tenant", false, routes));
    const current = boundObserver();
    const f = await openDelivery("route-hosting", routeHosting, current, current, pairedReceipt, linkedHosting, current,
      unpairedReceipt, routeHosting, current);
    await waitPair("UNBOUND", "ACTIVE");
    const d = within(screen.getByRole("dialog"));
    expect(d.getByText(/第 1 代.*3|Gen 1.*3/)).toBeTruthy();
    expect(d.getByText(/第 2 代.*5|Gen 2.*5/)).toBeTruthy();
    expect(document.querySelector("[data-route-target] time")?.getAttribute("datetime")).toBe(current.expiresAt);
    expect(pairButton("BIND")!.disabled).toBe(false);
    fireEvent.click(pairButton("BIND")!);
    fireEvent.keyDown(pairButton("BIND", "confirm")!, { key: "Escape" });
    expect(document.activeElement).toBe(pairButton("BIND"));
    expect(f).toHaveBeenCalledTimes(3);
    pairConfirm("BIND");
    await waitPair("ACTIVE", "ACTIVE");
    expect(d.getByText(/两侧绑定匹配|The bindings match/)).toBeTruthy();
    expect(pairButton("CHECK")).toBeNull();
    pairConfirm("REVOKE");
    await waitPair("UNBOUND", "ACTIVE");
    const path = routes.devops + "pipelines/orders/delivery-hosting-observer";
    const hosting = routes.hosting + "deployments/prod/delivery-observer";
    expect(f.mock.calls.slice(1).map(([url, req]) => {
      expect(req.headers.Authorization).toBe("Bearer browser");
      if (req.method !== "POST") {
        expect(req.headers["Idempotency-Key"]).toBeUndefined();
        expect(req.body).toBeUndefined();
      }
      return url;
    })).toEqual([path, hosting, hosting, path, path, hosting, path, path, hosting]);
    const writes = f.mock.calls.filter(([, req]) => req.method === "POST");
    expect(writes.map(([url, req]) => [url, JSON.parse(req.body)])).toEqual([
      [path, { action: "BIND", workloadId: routeWorkload, expectedVersion: 1, templateDigest: routePin, targetBindingId: bindingId }],
      [path, { action: "REVOKE", workloadId: routeWorkload, expectedVersion: 1, bindingId: routeBinding }]
    ]);
    const keys = writes.map(([, req]) => req.headers["Idempotency-Key"]);
    expect(keys.every(Boolean)).toBe(true);
    expect(keys[0]).not.toBe(keys[1]);
  });

it.each([
  [403, "denied"], [503, "unavailable"], [observer, "UNBOUND"],
  [{ ...boundObserver(), projectId: "other-project" }, "foreign"],
  [{ ...observer, status: "INCOMPLETE", bindingId }, "INCOMPLETE"],
  [{ ...observer, status: "REVOKED", bindingId }, "REVOKED"],
  [boundObserver(observerExpiry(-1)), "EXPIRED"], [{ ...boundObserver(), status: "EXPIRED" }, "EXPIRED"]
] as const)("never pairs when the hosting side reports %j", async (reply, status) => {
  render(view());
  const f = await openDelivery("route-hosting", routeHosting, reply);
  await waitPair("UNBOUND", status);
  expect(screen.queryByText(/other-project|private detail/)).toBeNull();
  expect(pairButton("BIND")!.disabled).toBe(true);
  expect(pairButton("REVOKE")).toBeNull();
  expect(f).toHaveBeenCalledTimes(3);
});

it("revalidates the target at confirmation and refuses rebinding, drift, expiry and lost access before posting", async () => {
  const current = boundObserver();
  const replies = [{ bindingId: "wrb-" + "5".repeat(64) }, { projectId: "foreign" }, { resourceVersion: 6 },
    { generation: 3 }, { installationId: "mxi-other" }, { expiresAt: observerExpiry(40) },
    { template: { ...observer.template, contentDigest: routePin } }, { template: { ...observer.template, version: 2 } }, { status: "EXPIRED" }];
  render(view());
  const f = await openDelivery("route-hosting", ...replies.flatMap(change => [routeHosting, current, { ...current, ...change }]),
    routeHosting, current, 503, routeHosting, current, 403);
  for (const status of [...replies.map(() => "changed"), "unavailable", "denied"]) {
    await waitPair("UNBOUND", "ACTIVE");
    pairConfirm("BIND");
    await waitPair(status);
    expect(document.querySelector("[data-route-target]")).toBeNull();
    if (status !== "denied") fireEvent.click(pairButton("REFRESH")!);
  }
  expect(f.mock.calls.some(([, req]) => req.method === "POST")).toBe(false);
});

it("stops pairing on expiry while confirming and requires a new review after refresh", async () => {
  const current = boundObserver();
  render(view());
  const f = await openDelivery("route-hosting", routeHosting, current);
  await waitPair("UNBOUND", "ACTIVE");
  fireEvent.click(pairButton("BIND")!);
  const clock = vi.spyOn(Date, "now").mockReturnValue(Date.parse(current.expiresAt));
  try {
    fireEvent.focus(window);
    await waitPair("UNBOUND", "EXPIRED");
    expect(pairButton("BIND", "confirm")!.disabled).toBe(true);
    expect(f).toHaveBeenCalledTimes(3);
  } finally { clock.mockRestore(); }
});

it("does not inspect hosting when the DevOps route is denied or the timeline no longer matches", async () => {
  render(view());
  const f = await openDelivery("route-hosting", 403, { ...routeHosting, assignmentVersion: 2 });
  await waitPair("denied");
  fireEvent.click(pairButton("REFRESH")!);
  await waitPair("changed");
  expect(f).toHaveBeenCalledTimes(3);
  expect(f.mock.calls.every(([url]) => url.startsWith(installedRoutes.devops))).toBe(true);
});

it("cancels a pending confirmation read on tenant change before any delegated write", async () => {
  const current = boundObserver();
  const page = render(view());
  const f = await openDelivery("route-hosting", routeHosting, current);
  await waitPair("UNBOUND", "ACTIVE");
  let finish!: (response: Response) => void;
  f.mockReturnValueOnce(new Promise<Response>(resolve => { finish = resolve; }));
  pairConfirm("BIND");
  page.rerender(view("other"));
  expect(f.mock.calls[3]![1].signal.aborted).toBe(true);
  await act(async () => finish(Response.json(current)));
  expect(f.mock.calls.some(([, req]) => req.method === "POST")).toBe(false);
  expect(screen.queryByRole("dialog")).toBeNull();
});

it("keeps the old route revocable after a PaaS rebind, denied read or sales freeze", async () => {
  render(view("tenant", true));
  const replacement = { ...boundObserver(), bindingId: "wrb-" + "6".repeat(64) };
  const f = await openDelivery("route-hosting", linkedHosting, replacement, linkedHosting, 403,
    unpairedReceipt, routeHosting, replacement);
  await waitPair("ACTIVE", "changed");
  expect(screen.queryByText(/两侧绑定匹配|The bindings match/)).toBeNull();
  fireEvent.click(pairButton("REFRESH")!);
  await waitPair("ACTIVE", "denied");
  expect(document.querySelector("[data-route-target] time")).toBeNull();
  pairConfirm("REVOKE");
  await waitPair("UNBOUND", "ACTIVE");
  expect(pairButton("BIND")!.disabled).toBe(true);
  expect(f.mock.calls.filter(([, req]) => req.method === "POST").map(([, req]) => JSON.parse(req.body)))
    .toEqual([{ action: "REVOKE", workloadId: routeWorkload, bindingId: routeBinding, expectedVersion: 1 }]);
});

it("permits only removal of an incomplete route and does not require a hosting read to do so", async () => {
  render(view());
  const f = await openDelivery("route-hosting", incompleteHosting, unpairedReceipt, routeHosting, 403);
  await waitPair("INCOMPLETE");
  expect(pairButton("BIND") || pairButton("CHECK")).toBeNull();
  expect(f).toHaveBeenCalledTimes(2);
  pairConfirm("REVOKE");
  await waitPair("UNBOUND", "denied");
  expect(JSON.parse(f.mock.calls[2]![1].body)).toEqual({
    action: "REVOKE", bindingId: routeBinding, workloadId: routeWorkload, expectedVersion: 1
  });
});

it("retries only the same reviewed target with its original key and rejects a mismatched successful readback", async () => {
  const first = boundObserver();
  const second = { ...first, bindingId: "wrb-" + "4".repeat(64) };
  render(view());
  const f = await openDelivery("route-hosting", routeHosting, first, first, 503, routeHosting, first, first, 503,
    routeHosting, second, second, pairedReceipt, linkedHosting);
  for (let attempt = 0; attempt < 3; attempt++) {
    await waitPair("UNBOUND", "ACTIVE");
    pairConfirm("BIND");
    if (attempt === 2) break;
    await waitPair("unknown");
    fireEvent.click(pairButton("REFRESH")!);
  }
  await waitPair("changed");
  expect(document.querySelector("[data-route-target]")).toBeNull();
  const keys = f.mock.calls.filter(([, req]) => req.method === "POST").map(([, req]) => req.headers["Idempotency-Key"]);
  expect(keys).toHaveLength(3);
  expect(keys[0]).toBe(keys[1]);
  expect(keys[2]).not.toBe(keys[1]);
});

it("requires an assigned target and strictly separates paired route fields and actions", async () => {
  const fetch = vi.fn();
  vi.stubGlobal("fetch", fetch);
  const client = registrationClient("tenant", "browser", new AbortController().signal, installedRoutes);
  await expect(client.deliveryGrant({ ...routeTimeline, enrollment: { destination: routeTimeline.enrollment.destination } },
    "hosting-observer")).rejects.toThrow();
  expect(fetch).not.toHaveBeenCalled();
  for (const plan of [publicationRead, { ...routeHosting, target: undefined }, { ...routeHosting, bindingId },
    { ...routeHosting, targetBindingId: bindingId }, { ...incompleteHosting, bindingId: undefined },
    { ...incompleteHosting, targetBindingId: bindingId }, { ...linkedHosting, targetBindingId: undefined },
    { ...linkedHosting, targetBindingId: "bad" }, { ...linkedHosting, targetBindingId: routeBinding },
    { ...linkedHosting, target: { ...routeHosting.target, component: "another" } },
    { ...routeHosting, permission: "devops.delivery-route.publication.read" }, { ...routeHosting, state: "CURRENT" }]) {
    fetch.mockResolvedValueOnce(Response.json(plan));
    await expect(client.deliveryGrant(routeTimeline, "hosting-observer")).rejects.toThrow();
  }
});

it.each([
  ["observer", routeGrant, 13], ["heartbeat", routeHeartbeat, 12], ["build-claim", buildClaim, 11], ["build-receipt", buildReceipt, 11],
  ["publication-read", publicationRead, 10], ["publication-write", publicationWrite, 10], ["hosting-observer", routeHosting, 9],
  ["hosting-release", routeRelease, 8], ["hosting-rollback", routeRollback, 8]
] as const)("only accepts supported versions of the %s route template", async (purpose, plan, latest) => {
  const fetch = vi.fn();
  vi.stubGlobal("fetch", fetch);
  const client = registrationClient("tenant", "session", new AbortController().signal, installedRoutes);
  const read = (version: number) => {
    fetch.mockResolvedValueOnce(Response.json({ ...plan, template: { ...plan.template, version } }));
    return client.deliveryGrant(routeTimeline, purpose);
  };
  for (let version = 1; version <= latest; version++) await expect(read(version)).resolves.toMatchObject({ template: { version } });
  for (const version of [0, latest + 1, 1.5]) await expect(read(version)).rejects.toThrow();
});

it("rejects exchanged publication permissions, templates and unexpected verification data", async () => {
  const fetch = vi.fn();
  vi.stubGlobal("fetch", fetch);
  const client = registrationClient("tenant", "session", new AbortController().signal, installedRoutes);
  for (const plan of [publicationRead, { ...publicationWrite, permission: publicationRead.permission },
    { ...publicationWrite, template: publicationRead.template }, { ...publicationWrite, verification: "VERIFIED" },
    { ...publicationWrite, state: "CURRENT" }, { ...publicationWrite, repository: "team/other" }]) {
    fetch.mockResolvedValueOnce(Response.json(plan));
    await expect(client.deliveryGrant(routeTimeline, "publication-write")).rejects.toThrow();
  }
});

it("does not exchange claim and receipt authority or accept unrelated readiness and verification evidence", async () => {
  const fetch = vi.fn();
  vi.stubGlobal("fetch", fetch);
  const client = registrationClient("tenant", "session", new AbortController().signal, installedRoutes);
  for (const plan of [buildReceipt, { ...buildClaim, permission: buildReceipt.permission }, { ...buildClaim, state: "CURRENT" },
    { ...buildClaim, assignmentVersion: 2 }, { ...buildClaim, verification: "VERIFIED" }]) {
    fetch.mockResolvedValueOnce(Response.json(plan));
    await expect(client.deliveryGrant(routeTimeline, "build-claim")).rejects.toThrow();
  }
  fetch.mockResolvedValueOnce(Response.json({ ...buildClaim, ...claimed }));
  const plan = await client.deliveryGrant(routeTimeline, "build-claim");
  fetch.mockClear();
  for (const action of ["CHECK", "RESUME"] as const) {
    await expect(client.updateDeliveryGrant(routeTimeline, "build-claim", plan, action, "key")).rejects.toThrow();
  }
  await expect(client.updateDeliveryGrant(routeTimeline, "build-receipt", plan, "REVOKE", "key")).rejects.toThrow();
  expect(fetch).not.toHaveBeenCalled();
  for (const value of [{ ...reporting, status: "REVOKED" }, { ...revokedRoute, verification: "DENIED" }]) {
    fetch.mockResolvedValueOnce(Response.json(value));
    await expect(client.updateDeliveryGrant(routeTimeline, "build-claim", plan, "REVOKE", "key")).rejects.toThrow();
  }
});

const unbound = { poolId: shared.policy.id, workloadId, sessionSeconds: 60, status: "UNBOUND",
  permission: "devops.executor-pool.discover", template: { id: "devops.executor-pool-observer", version: 1, contentDigest: digest } };
const bound = { ...unbound, status: "ACTIVE", bindingId };
const verified = { workloadId, bindingId, status: "ACTIVE", verification: "VERIFIED",
  observation: { poolId: shared.policy.id, version: 4, parallelism: 1, online: false, paused: true } };
const connectedNodes = { status: "VERIFIED", selected: 3, connected: 2, observedAt: "2026-12-24T08:30:55.123456789Z" };
const withNodes = (nodes: unknown, online = false) => ({ ...verified, observation: { ...verified.observation, online, nodes } });
const revoked = { workloadId, bindingId, status: "REVOKED", verification: "NOT_APPLICABLE" };
const poolButton = (key: string, kind = "action") => document.querySelector<HTMLButtonElement>(`[data-pool-${kind}="${key}"]`)!;
const openDelegation = async () => {
  // The pool name is available before the lazy delegation controls mount.
  await waitFor(() => expect(document.querySelector("[data-action=pool-delegation]")).toBeTruthy());
  fireEvent.click(document.querySelector("[data-action=pool-delegation]")!);
};
const waitPool = (state: string) => waitFor(() =>
  expect(document.querySelector("[data-pool-delegation]")?.getAttribute("data-pool-delegation")).toBe(state));
function changeDelegation(key: "BIND" | "REVOKE") {
  fireEvent.click(poolButton(key));
  fireEvent.click(poolButton(key, "confirm"));
}

async function managePool(...replies: (object | number)[]) {
  const f = vi.fn();
  for (const value of [[], ...replies]) f.mockResolvedValueOnce(typeof value === "number"
    ? Response.json({ code: "POOL_PROBLEM", detail: "private detail" }, { status: value }) : Response.json(value));
  vi.stubGlobal("fetch", f);
  fireEvent.click(screen.getByRole("button", { name: /管理执行器池|Manage executor pool/ }));
  fireEvent.change(screen.getByRole("combobox", { name: /Gitea/ }), { target: { value: "source" } });
  fireEvent.click(screen.getByRole("button", { name: /打开执行器池|Open pool/ }));
  await screen.findByRole("textbox", { name: /执行器池名称|Executor pool name/ });
  expect(f).toHaveBeenCalledTimes(2);
  return f;
}

it.each([installedRoutes, { devops: "/api/devops/v1/", hosting: "/api/paas/v1/" } as const])(
  "delegates only a saved pool after confirmation through $devops, then checks, revokes and creates a new intent", async (routes) => {
    render(view("tenant", false, routes));
    const f = await managePool(shared, unbound, { ...verified, observation: undefined, verification: "DENIED" },
      verified, revoked, unbound, { ...verified, bindingId: "wrb-" + "4".repeat(64) });
    fireEvent.click(screen.getByRole("button", { name: /2 个名额|2 concurrent/ }));
    await openDelegation();
    await waitPool("UNBOUND");
    const dialog = screen.getByRole("dialog");
    expect(dialog.textContent).toContain("60");
    expect(poolButton("CHECK")).toBeNull();
    fireEvent.click(poolButton("BIND"));
    expect(f).toHaveBeenCalledTimes(3);
    fireEvent(dialog, new Event("cancel", { cancelable: true }));
    expect(document.activeElement).toBe(poolButton("BIND"));
    changeDelegation("BIND");
    await waitPool("ACTIVE");
    expect(document.querySelector("[data-verification=DENIED]")).toBeTruthy();
    expect(poolButton("BIND")).toBeNull();
    fireEvent.click(poolButton("CHECK"));
    await waitFor(() => expect(document.querySelector("[data-verification=VERIFIED]")).toBeTruthy());
    expect(dialog.textContent).toContain("离线");
    expect(dialog.textContent).toContain("已暂停");
    expect(dialog.querySelector("[data-node-observation]")).toBeNull();
    fireEvent.click(poolButton("REVOKE"));
    expect(f).toHaveBeenCalledTimes(5);
    fireEvent.click(poolButton("REVOKE", "confirm"));
    await waitPool("UNBOUND");
    expect(dialog.textContent).not.toContain(bindingId);
    changeDelegation("BIND");
    await waitPool("ACTIVE");
    expect(f.mock.calls.map(([path]) => path).slice(2)).toEqual(Array(6).fill(routes.devops + "source-connections/source/pool-delegation"));
    const reads = f.mock.calls.slice(2).filter(([, init]) => !init.method || init.method === "GET");
    expect(reads).toHaveLength(2);
    for (const [, init] of reads) {
      expect(init.body).toBeUndefined();
      expect(init.headers.Authorization).toBe("Bearer browser");
      expect(init.headers["Idempotency-Key"]).toBeUndefined();
    }
    const writes = f.mock.calls.filter(([, init]) => init.method === "POST");
    const bind = { action: "BIND", workloadId, templateDigest: digest };
    expect(writes.map(([, init]) => JSON.parse(init.body))).toEqual([bind, { action: "CHECK", workloadId, bindingId },
      { action: "REVOKE", workloadId, bindingId }, bind]);
    expect(new Set(writes.map(([, init]) => init.headers["Idempotency-Key"])).size).toBe(4);
    fireEvent(dialog, new Event("cancel", { cancelable: true }));
    expect(screen.getByRole("button", { name: /2 个名额|2 concurrent/ }).getAttribute("aria-pressed")).toBe("true");
  });

it.each([2, 3])("binds observer v%i with its exact template digest and recognizes the saved grant", async (version) => {
  render(view());
  const template = { ...unbound.template, version, contentDigest: "sha256:" + "7".repeat(64) };
  const f = await managePool(shared, { ...unbound, template }, verified, { ...bound, template });
  await openDelegation();
  await waitPool("UNBOUND");
  changeDelegation("BIND");
  await waitPool("ACTIVE");
  const bind = f.mock.calls.find(([, init]) => init.method === "POST")![1];
  expect(JSON.parse(bind.body)).toEqual({ action: "BIND", workloadId, templateDigest: template.contentDigest });
  fireEvent.click(poolButton("REFRESH"));
  await waitPool("ACTIVE");
  expect(screen.getByRole("dialog").textContent).toContain(template.contentDigest);
  expect(poolButton("CHECK")).toBeTruthy();
});

it("offers no delegation on a new pool and keeps the release workflow separate", async () => {
  render(view());
  const f = await managePool({ ...shared, policy: { version: 0 } }, { ...shared.policy, version: 1 });
  expect(document.querySelector("[data-action=pool-delegation]")).toBeNull();
  expect(document.querySelector("[data-action=pool-heartbeat]")).toBeNull();
  expect(document.querySelector("[data-action=pool-verification]")).toBeNull();
  fireEvent.change(document.querySelector('[name="poolId"]')!, { target: { value: shared.policy.id } });
  fireEvent.click(screen.getByRole("button", { name: /保存执行器池|Save pool/ }));
  await waitFor(() => expect(document.querySelector("[data-action=pool-delegation]")).toBeTruthy());
  expect(document.querySelector("[data-action=pool-heartbeat]")).toBeTruthy();
  expect(document.querySelector("[data-action=pool-verification]")).toBeTruthy();
  expect(f).toHaveBeenCalledTimes(3);
});

type Purpose = "claim" | "receipt";
const claimPlan = { ...unbound, permission: "devops.executor-pool.claim",
  template: { ...unbound.template, id: "devops.executor-pool-claim" } };
const receiptPlan = { ...unbound, permission: "devops.executor-pool.receipt",
  template: { id: "devops.executor-pool-receipt", version: 1, contentDigest: "sha256:" + "c".repeat(64) } };
const claimGrant = { status: "ACTIVE", workloadId, bindingId };
const receiptGrant = { ...claimGrant, bindingId: "wrb-" + "8".repeat(64) };
const activeClaim = { ...claimPlan, ...claimGrant };
const activeReceipt = { ...receiptPlan, ...receiptGrant };
async function openVerification() {
  // The pool form is usable before its lazy delegation controls have mounted.
  const button = await waitFor(() => {
    const control = document.querySelector<HTMLButtonElement>("[data-action=pool-verification]");
    expect(control).toBeTruthy();
    return control!;
  });
  fireEvent.click(button);
}
const mrRow = (purpose: Purpose) => document.querySelector<HTMLElement>(`[data-pool-purpose=${purpose}]`)!;
const mrButton = (purpose: Purpose, action: string, kind = "action") =>
  mrRow(purpose).querySelector<HTMLButtonElement>(`button[data-pool-${kind}=${action}]`)!;
const waitGrant = (purpose: Purpose, status: string) =>
  waitFor(() => expect(mrRow(purpose).querySelector("[data-pool-status]")?.getAttribute("data-pool-status")).toBe(status));
function confirmGrant(purpose: Purpose, action: "BIND" | "REVOKE") {
  fireEvent.click(mrButton(purpose, action));
  fireEvent.click(mrButton(purpose, action, "confirm"));
}

it.each([installedRoutes, { devops: "/api/devops/v1/", hosting: "/api/paas/v1/" } as const])(
  "independently confirms and re-reads MR claims and receipts through $devops", async (routes) => {
    render(view("tenant", false, routes));
    const f = await managePool(shared, claimPlan, receiptPlan, claimGrant, activeClaim, receiptGrant, activeReceipt,
      { ...claimGrant, status: "REVOKED" }, claimPlan, { ...receiptGrant, status: "REVOKED" }, receiptPlan);
    await openVerification();
    await waitGrant("claim", "UNBOUND");
    await waitGrant("receipt", "UNBOUND");
    const dialog = screen.getByRole("dialog");
    expect(dialog.textContent).toContain("不含发布和部署");
    expect(poolButton("CHECK")).toBeNull();
    fireEvent.click(mrButton("claim", "BIND"));
    expect(document.activeElement).toBe(screen.getByRole("button", { name: "取消" }));
    expect(mrButton("receipt", "BIND").disabled).toBe(true);
    expect(fireEvent.keyDown(document.activeElement!, { key: "Escape" })).toBe(false);
    expect(document.activeElement).toBe(mrButton("claim", "BIND"));
    expect(f).toHaveBeenCalledTimes(4);
    confirmGrant("claim", "BIND");
    await waitGrant("claim", "ACTIVE");
    await waitGrant("receipt", "UNBOUND");
    confirmGrant("receipt", "BIND");
    await waitGrant("receipt", "ACTIVE");
    expect(mrRow("receipt").textContent).not.toContain(bindingId);
    expect(mrRow("claim").textContent).not.toContain(receiptGrant.bindingId);
    confirmGrant("claim", "REVOKE");
    await waitGrant("claim", "UNBOUND");
    expect(dialog.textContent).not.toContain(bindingId);
    await waitGrant("receipt", "ACTIVE");
    confirmGrant("receipt", "REVOKE");
    await waitGrant("receipt", "UNBOUND");
    const calls = f.mock.calls.slice(2);
    expect(calls.map(([path, init]) => [path, init.method ?? "GET"])).toEqual([
      ["claim", "GET"], ["receipt", "GET"], ["claim", "POST"], ["claim", "GET"], ["receipt", "POST"], ["receipt", "GET"],
      ["claim", "POST"], ["claim", "GET"], ["receipt", "POST"], ["receipt", "GET"]
    ].map(([purpose, method]) => [routes.devops + "source-connections/source/pool-" + purpose, method]));
    const keys = new Set<string>();
    for (const [, init] of calls) {
      expect(init.headers.Authorization).toBe("Bearer browser");
      const key = init.headers["Idempotency-Key"];
      if (init.method === "POST") {
        expect(key).toBeTruthy();
        keys.add(key);
      } else {
        expect(key).toBeUndefined();
        expect(init.body).toBeUndefined();
      }
    }
    expect(keys.size).toBe(4);
    expect(calls.filter(([, init]) => init.method === "POST").map(([, init]) => JSON.parse(init.body))).toEqual([
      { action: "BIND", workloadId, templateDigest: digest },
      { action: "BIND", workloadId, templateDigest: receiptPlan.template.contentDigest },
      { action: "REVOKE", workloadId, bindingId }, { action: "REVOKE", workloadId, bindingId: receiptGrant.bindingId }
    ]);
  });

it("permits MR revocation but never a new grant after sales close", async () => {
  render(view("tenant", true));
  const f = await managePool(shared, activeClaim, receiptPlan, { ...claimGrant, status: "REVOKED" }, claimPlan);
  await openVerification();
  await waitGrant("receipt", "UNBOUND");
  expect(mrButton("receipt", "BIND").disabled).toBe(true);
  confirmGrant("claim", "REVOKE");
  await waitGrant("claim", "UNBOUND");
  expect(mrButton("claim", "BIND").disabled).toBe(true);
  expect(f.mock.calls.filter(([, init]) => init.method === "POST")).toHaveLength(1);
});

it("keeps a lost claim intent independent of a receipt grant, across dismissal and re-query", async () => {
  render(view());
  const f = await managePool(shared, claimPlan, receiptPlan, 503, receiptGrant, activeReceipt, claimPlan, activeReceipt,
    claimGrant, activeClaim, { ...claimGrant, status: "REVOKED" }, claimPlan, claimGrant, activeClaim);
  await openVerification();
  await waitGrant("claim", "UNBOUND");
  confirmGrant("claim", "BIND");
  await within(mrRow("claim")).findByRole("alert");
  expect(mrButton("claim", "BIND")).toBeNull();
  confirmGrant("receipt", "BIND");
  await waitGrant("receipt", "ACTIVE");
  fireEvent(screen.getByRole("dialog"), new Event("cancel", { cancelable: true }));
  await openVerification();
  await waitGrant("claim", "UNBOUND");
  expect(mrRow("claim").textContent).toContain("沿用原请求编号");
  confirmGrant("claim", "BIND");
  await waitGrant("claim", "ACTIVE");
  confirmGrant("claim", "REVOKE");
  await waitGrant("claim", "UNBOUND");
  confirmGrant("claim", "BIND");
  await waitGrant("claim", "ACTIVE");
  const keys = f.mock.calls.filter(([, init]) => init.method === "POST").map(([, init]) => init.headers["Idempotency-Key"]);
  expect(keys).toHaveLength(5);
  expect(keys[0]).toBe(keys[2]);
  expect(new Set(keys).size).toBe(4);
});

it("rejects a different purpose, template, workload or binding and discards authorization after conflicts or denial", async () => {
  render(view());
  const invalid = [receiptPlan, { ...claimPlan, template: receiptPlan.template }, { ...activeClaim, state: "CURRENT" },
    { ...claimPlan, template: { ...claimPlan.template, version: 16 } }, { ...claimPlan, sessionSeconds: 90 },
    { ...claimPlan, observedAt }, { ...claimPlan, poolId: "elsewhere" }, { ...claimPlan, bindingId }];
  const f = await managePool(shared, invalid[0]!, activeReceipt, ...invalid.slice(1), claimPlan,
    claimGrant, { ...activeClaim, bindingId: "wrb-" + "f".repeat(64) }, activeClaim, 409, activeClaim, 403, 401);
  await openVerification();
  for (const i of invalid.keys()) {
    if (i) fireEvent.click(mrButton("claim", "REFRESH"));
    await within(mrRow("claim")).findByRole("alert");
    expect(mrButton("claim", "BIND")).toBeNull();
    expect(mrRow("claim").querySelector("[data-pool-status]")).toBeNull();
    await waitGrant("receipt", "ACTIVE");
  }
  fireEvent.click(mrButton("claim", "REFRESH"));
  await waitGrant("claim", "UNBOUND");
  confirmGrant("claim", "BIND");
  await within(mrRow("claim")).findByRole("alert");
  for (const operation of ["REVOKE", "REFRESH"]) {
    fireEvent.click(mrButton("claim", "REFRESH"));
    await waitGrant("claim", "ACTIVE");
    if (operation === "REVOKE") confirmGrant("claim", "REVOKE");
    else fireEvent.click(mrButton("claim", "REFRESH"));
    await within(mrRow("claim")).findByRole("alert");
    expect(mrButton("claim", "REVOKE")).toBeNull();
    expect(mrRow("claim").textContent).not.toContain(bindingId);
    expect(mrRow("claim").textContent).not.toContain("private detail");
    await waitGrant("receipt", "ACTIVE");
  }
  fireEvent.click(mrButton("receipt", "REFRESH"));
  await waitFor(() => expect(expire).toHaveBeenCalledWith("browser"));
  expect(mrRow("receipt").textContent).not.toContain(receiptGrant.bindingId);
  expect(f.mock.calls.filter(([, init]) => init.method === "POST")).toHaveLength(2);
});

it("requires the same workload and separate MR bindings, including after a refresh", async () => {
  render(view());
  const f = await managePool(shared, activeClaim, { ...activeReceipt, workloadId: "pool-" + "a".repeat(64) },
    activeClaim, activeReceipt, { ...activeReceipt, bindingId });
  await openVerification();
  const dialog = screen.getByRole("dialog");
  await within(dialog).findByRole("alert");
  expect(dialog.querySelector("[data-pool-status]")).toBeNull();
  fireEvent.click(poolButton("REFRESH"));
  await waitGrant("receipt", "ACTIVE");
  fireEvent.click(mrButton("receipt", "REFRESH"));
  await within(dialog).findByRole("alert");
  expect(dialog.querySelector("[data-pool-status]")).toBeNull();
  expect(poolButton("REVOKE")).toBeNull();
  expect(f.mock.calls.some(([, init]) => init.method === "POST")).toBe(false);
});

it("never treats an observer receipt or an unsupported receipt template as a verified MR grant", async () => {
  render(view());
  const f = await managePool(shared, activeClaim, { ...receiptPlan, template: { ...receiptPlan.template, version: 16 } },
    receiptPlan, { ...verified, bindingId: receiptGrant.bindingId }, activeReceipt, 503);
  await openVerification();
  await within(mrRow("receipt")).findByRole("alert");
  expect(mrButton("receipt", "BIND")).toBeNull();
  fireEvent.click(mrButton("receipt", "REFRESH"));
  await waitGrant("receipt", "UNBOUND");
  confirmGrant("receipt", "BIND");
  await within(mrRow("receipt")).findByRole("alert");
  expect(mrRow("receipt").querySelector("[data-pool-status]")).toBeNull();
  expect(f).toHaveBeenCalledTimes(6);
  fireEvent.click(mrButton("receipt", "REFRESH"));
  await waitGrant("receipt", "ACTIVE");
  fireEvent.click(mrButton("receipt", "REFRESH"));
  await within(mrRow("receipt")).findByRole("alert");
  expect(mrRow("receipt").textContent).not.toContain(receiptGrant.bindingId);
  await waitGrant("claim", "ACTIVE");
});

it("clears the visible MR grant and cancels outstanding reads on tenant change", async () => {
  const app = render(view());
  const f = await managePool(shared, activeClaim);
  let finish!: (response: Response) => void;
  f.mockReturnValueOnce(new Promise<Response>((resolve) => { finish = resolve; }));
  await openVerification();
  await waitGrant("claim", "ACTIVE");
  const signal = f.mock.calls[3]![1].signal;
  app.rerender(view("other"));
  expect(signal.aborted).toBe(true);
  await act(async () => { finish(Response.json(activeReceipt)); });
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(document.body.textContent).not.toContain(bindingId);
  expect(document.body.textContent).not.toContain(receiptGrant.bindingId);
});

const heartbeatDigest = "sha256:" + "e".repeat(64);
const inactive = { ...unbound, state: "INACTIVE", permission: "devops.executor-pool.heartbeat",
  template: { id: "devops.executor-pool-heartbeat", version: 1, contentDigest: heartbeatDigest } };
const heartbeatGrant = { status: "ACTIVE", workloadId, bindingId: "wrb-" + "4".repeat(64) };
const pending = { ...inactive, ...heartbeatGrant, state: "PENDING" };
const blocked = { ...pending, state: "BLOCKED" };
const recent = { ...pending, state: "CURRENT", observedAt };
const heartbeatRevoked = { ...heartbeatGrant, status: "REVOKED" };

it.each([
  ["observer", unbound, 17], ["heartbeat", inactive, 16], ["claim", claimPlan, 15], ["receipt", receiptPlan, 15]
] as const)("accepts installed and current %s templates within that purpose's version range", async (purpose, plan, latest) => {
  const fetch = vi.fn();
  vi.stubGlobal("fetch", fetch);
  const client = registrationClient("tenant", "session", new AbortController().signal, installedRoutes);
  const read = (version: number) => {
    fetch.mockResolvedValueOnce(Response.json({ ...plan, template: { ...plan.template, version } }));
    return client.poolGrant(shared, purpose);
  };
  for (let version = 1; version <= latest; version++) {
    await expect(read(version)).resolves.toMatchObject({ template: { version, contentDigest: plan.template.contentDigest } });
  }
  for (const version of [0, latest + 1, 1.5]) await expect(read(version)).rejects.toThrow();
});

const openHeartbeat = () => fireEvent.click(document.querySelector("[data-action=pool-heartbeat]")!);
const heartbeatButton = (key: string, kind = "action") => document.querySelector<HTMLButtonElement>(`[data-heartbeat-${kind}="${key}"]`)!;
const waitHeartbeat = (value: string) => waitFor(() => expect(document.querySelector("[data-heartbeat-state]")?.getAttribute("data-heartbeat-state")).toBe(value));
const waitHeartbeatError = (error: string) => waitFor(() => expect(document.querySelector("[data-pool-heartbeat]")?.getAttribute("data-pool-heartbeat")).toBe(error));
function changeHeartbeat(action: "BIND" | "RESUME" | "REVOKE") {
  fireEvent.click(heartbeatButton(action));
  fireEvent.click(heartbeatButton(action, "confirm"));
}

it.each([installedRoutes, { devops: "/api/devops/v1/", hosting: "/api/paas/v1/" } as const])(
  "keeps renewal separate through $devops, confirms mutations and re-reads the actual state", async (routes) => {
    render(view("tenant", false, routes));
    const f = await managePool(shared, { ...inactive, template: { ...inactive.template, version: 2 } }, heartbeatGrant, pending, recent, { ...recent, state: "STALE" },
      { ...pending, state: "PAUSED" }, blocked, heartbeatGrant, pending, heartbeatRevoked, inactive, bound);
    openHeartbeat();
    await waitHeartbeat("INACTIVE");
    const dialog = screen.getByRole("dialog");
    expect(dialog.textContent).toContain("不能领取任务或发布应用");
    expect(dialog.querySelector("[data-pool-action]")).toBeNull();
    expect(heartbeatButton("RESUME")).toBeNull();
    fireEvent.click(heartbeatButton("BIND"));
    expect(f).toHaveBeenCalledTimes(3);
    fireEvent(dialog, new Event("cancel", { cancelable: true }));
    expect(document.activeElement).toBe(heartbeatButton("BIND"));
    changeHeartbeat("BIND");
    await waitHeartbeat("PENDING");
    expect(heartbeatButton("BIND")).toBeNull();
    expect(heartbeatButton("REVOKE")).toBeTruthy();
    expect(dialog.querySelector("time")).toBeNull();
    for (const next of ["CURRENT", "STALE", "PAUSED", "BLOCKED"]) {
      fireEvent.click(heartbeatButton("REFRESH"));
      await waitHeartbeat(next);
      expect(dialog.querySelector("time")?.getAttribute("datetime")).toBe(["CURRENT", "STALE"].includes(next) ? observedAt : undefined);
      expect(!!heartbeatButton("RESUME")).toBe(next === "BLOCKED");
      expect(heartbeatButton("REVOKE")).toBeTruthy();
      expect(dialog.querySelector("[data-capacity]")).toBeNull();
    }
    fireEvent.click(heartbeatButton("RESUME"));
    expect(f).toHaveBeenCalledTimes(9);
    expect(fireEvent.keyDown(screen.getByRole("button", { name: "取消" }), { key: "Escape" })).toBe(false);
    expect(document.activeElement).toBe(heartbeatButton("RESUME"));
    changeHeartbeat("RESUME");
    await waitHeartbeat("PENDING");
    fireEvent.click(heartbeatButton("REVOKE"));
    expect(f).toHaveBeenCalledTimes(11);
    fireEvent.click(heartbeatButton("REVOKE", "confirm"));
    await waitHeartbeat("INACTIVE");
    expect(dialog.textContent).not.toContain(heartbeatGrant.bindingId);
    const calls = f.mock.calls.slice(2);
    expect(calls.map(([path]) => path)).toEqual(Array(11).fill(routes.devops + "source-connections/source/pool-heartbeat"));
    const writes = calls.filter(([, init]) => init.method === "POST").map(([, init]) => init);
    expect(writes.map((init) => JSON.parse(init.body))).toEqual([
      { action: "BIND", workloadId, templateDigest: heartbeatDigest },
      { action: "RESUME", workloadId, bindingId: heartbeatGrant.bindingId },
      { action: "REVOKE", workloadId, bindingId: heartbeatGrant.bindingId }
    ]);
    expect(new Set(writes.map((init) => init.headers["Idempotency-Key"])).size).toBe(3);
    for (const [, init] of calls) {
      expect(init.headers.Authorization).toBe("Bearer browser");
      if (init.method === "POST") expect(init.headers["Idempotency-Key"]).toBeTruthy();
      else { expect(init.body).toBeUndefined(); expect(init.headers["Idempotency-Key"]).toBeUndefined(); }
    }
    fireEvent(dialog, new Event("cancel", { cancelable: true }));
    await openDelegation();
    await waitPool("ACTIVE");
    expect(poolButton("CHECK")).toBeTruthy();
    expect(document.querySelector("[data-pool-heartbeat]")).toBeNull();
  });

it("only offers renewal for configured pools and keeps revocation available when sales close", async () => {
  render(view("tenant", true));
  await managePool(shared, { ...inactive, state: "UNCONFIGURED" }, inactive, blocked, { ...pending, state: "UNCONFIGURED" },
    heartbeatRevoked, { ...inactive, state: "UNCONFIGURED" });
  openHeartbeat();
  await waitHeartbeat("UNCONFIGURED");
  expect(heartbeatButton("BIND")).toBeNull();
  expect(heartbeatButton("REVOKE")).toBeNull();
  fireEvent.click(heartbeatButton("REFRESH"));
  await waitHeartbeat("INACTIVE");
  expect(heartbeatButton("BIND").disabled).toBe(true);
  fireEvent.click(heartbeatButton("REFRESH"));
  await waitHeartbeat("BLOCKED");
  expect(heartbeatButton("RESUME").disabled).toBe(true);
  fireEvent.click(heartbeatButton("REFRESH"));
  await waitHeartbeat("UNCONFIGURED");
  expect(heartbeatButton("RESUME")).toBeNull();
  changeHeartbeat("REVOKE");
  await waitFor(() => expect(document.querySelector("[data-pool-heartbeat=UNBOUND]")).toBeTruthy());
  expect(heartbeatButton("REVOKE")).toBeNull();
});

it("keeps renewal intent on an uncertain resume, and clears the old report on conflict, loss of access and failed confirmation", async () => {
  render(view());
  const f = await managePool(shared, blocked, 503, blocked, heartbeatGrant, recent, 409, recent, 403, recent, heartbeatRevoked, 503);
  openHeartbeat();
  await waitHeartbeat("BLOCKED");
  changeHeartbeat("RESUME");
  await waitHeartbeatError("unknown");
  expect(f).toHaveBeenCalledTimes(4);
  expect(heartbeatButton("RESUME")).toBeNull();
  fireEvent.click(heartbeatButton("REFRESH"));
  await waitHeartbeat("BLOCKED");
  changeHeartbeat("RESUME");
  await waitHeartbeat("CURRENT");
  expect(f.mock.calls[5]![1].headers["Idempotency-Key"]).toBe(f.mock.calls[3]![1].headers["Idempotency-Key"]);
  for (const error of ["changed", "denied", "unavailable"]) {
    expect(screen.getByRole("dialog").querySelector("time")).toBeTruthy();
    changeHeartbeat("REVOKE");
    await waitHeartbeatError(error);
    expect(heartbeatButton("REVOKE")).toBeNull();
    expect(document.querySelector("[data-heartbeat-state]")).toBeNull();
    expect(screen.getByRole("dialog").querySelector("time")).toBeNull();
    expect(document.body.textContent).not.toContain(heartbeatGrant.bindingId);
    if (error !== "unavailable") {
      fireEvent.click(heartbeatButton("REFRESH"));
      await waitHeartbeat("CURRENT");
    }
  }
});

it("does not attribute a concurrent replacement grant's fresh report to the confirmed renewal", async () => {
  render(view());
  const replacement = { ...recent, bindingId: "wrb-" + "5".repeat(64) };
  await managePool(shared, inactive, heartbeatGrant, replacement, replacement);
  openHeartbeat();
  await waitHeartbeat("INACTIVE");
  changeHeartbeat("BIND");
  await waitHeartbeatError("changed");
  expect(document.querySelector("[data-heartbeat-state]")).toBeNull();
  expect(heartbeatButton("REVOKE")).toBeNull();
  fireEvent.click(heartbeatButton("REFRESH"));
  await waitHeartbeat("CURRENT");
  expect(screen.getByRole("dialog").textContent).toContain(replacement.bindingId);
});

it("rejects cross-purpose grants, invalid renewal state combinations, timestamps and mismatched receipts", async () => {
  render(view());
  const invalid = [bound, { ...pending, template: bound.template }, { ...inactive, permission: bound.permission },
    { ...inactive, template: { ...inactive.template, version: 17 } },
    { ...inactive, state: "BLOCKED" }, { ...inactive, bindingId }, { ...pending, bindingId: undefined },
    { ...pending, state: "INACTIVE" }, { ...recent, state: "PAUSED" }, { ...pending, state: "OTHER" },
    { ...recent, observedAt: undefined }, { ...recent, observedAt: "2026-02-30T00:00:00Z" },
    { ...recent, observedAt: "2026-12-20T00:00:00+01:00" }, { ...recent, credential: "private-token" }];
  const f = await managePool(shared, ...invalid, blocked, { ...heartbeatGrant, bindingId }, inactive, verified, recent);
  openHeartbeat();
  for (const [index] of invalid.entries()) {
    if (index) fireEvent.click(heartbeatButton("REFRESH"));
    await waitHeartbeatError("unavailable");
    expect(document.querySelector("[data-heartbeat-state]")).toBeNull();
    expect(heartbeatButton("BIND")).toBeNull();
    expect(heartbeatButton("REVOKE")).toBeNull();
    expect(document.body.textContent).not.toContain("private-token");
  }
  fireEvent.click(heartbeatButton("REFRESH"));
  await waitHeartbeat("BLOCKED");
  changeHeartbeat("RESUME");
  await waitHeartbeatError("unknown");
  fireEvent.click(heartbeatButton("REFRESH"));
  await waitHeartbeat("INACTIVE");
  changeHeartbeat("BIND");
  await waitHeartbeatError("unknown");
  expect(f.mock.calls.filter(([, init]) => init.method === "POST")).toHaveLength(2);
  fireEvent(screen.getByRole("dialog"), new Event("cancel", { cancelable: true }));
  await openDelegation();
  await waitPool("unavailable");
  expect(poolButton("CHECK")).toBeNull();
});

it("discards an in-flight delegation read when the tenant changes", async () => {
  const app = render(view());
  const f = await managePool(shared);
  let finish!: (response: Response) => void;
  f.mockReturnValueOnce(new Promise<Response>((resolve) => { finish = resolve; }));
  await openDelegation();
  await waitPool("loading");
  const signal = f.mock.calls[2]![1].signal;
  app.rerender(view("other"));
  expect(signal.aborted).toBe(true);
  await act(async () => { finish(Response.json(bound)); });
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(document.body.textContent).not.toContain(bindingId);
});

it("requires a fresh plan after a lost response, retains only the same intent key and never retries a POST automatically", async () => {
  render(view());
  const f = await managePool(shared, unbound);
  let late!: (response: Response) => void;
  f.mockReturnValueOnce(new Promise<Response>((resolve) => { late = resolve; }))
    .mockResolvedValueOnce(Response.json(unbound)).mockResolvedValueOnce(Response.json(verified));
  await openDelegation();
  await waitPool("UNBOUND");
  vi.useFakeTimers();
  try {
    changeDelegation("BIND");
    await act(async () => { await vi.advanceTimersByTimeAsync(21000); });
  } finally { vi.useRealTimers(); }
  await waitPool("unknown");
  expect(f).toHaveBeenCalledTimes(4);
  expect(poolButton("BIND")).toBeNull();
  expect(f.mock.calls[3]![1].signal.aborted).toBe(true);
  fireEvent.click(poolButton("REFRESH"));
  await waitPool("UNBOUND");
  expect(f).toHaveBeenCalledTimes(5);
  changeDelegation("BIND");
  await waitPool("ACTIVE");
  const previous = f.mock.calls[3]![1], retried = f.mock.calls[5]![1];
  expect(retried.headers["Idempotency-Key"]).toBeTruthy();
  expect(previous.headers["Idempotency-Key"]).toBe(retried.headers["Idempotency-Key"]);
  expect(previous.body).toBe(retried.body);
  await act(async () => late(Response.json({}, { status: 401 })));
  expect(expire).not.toHaveBeenCalled();
  expect(poolButton("CHECK")).toBeTruthy();
});

it("does not retry a lost revocation against a replacement binding", async () => {
  render(view());
  const next = "wrb-" + "6".repeat(64);
  const f = await managePool(shared, bound, 503, { ...bound, bindingId: next }, { ...revoked, bindingId: next }, unbound);
  await openDelegation();
  await waitPool("ACTIVE");
  changeDelegation("REVOKE");
  await waitPool("unknown");
  fireEvent.click(poolButton("REFRESH"));
  await waitPool("ACTIVE");
  changeDelegation("REVOKE");
  await waitPool("UNBOUND");
  expect(JSON.parse(f.mock.calls[5]![1].body).bindingId).toBe(next);
  expect(f.mock.calls[3]![1].headers["Idempotency-Key"]).not.toBe(f.mock.calls[5]![1].headers["Idempotency-Key"]);
});

it("separates signed capacity freshness from connected nodes, actual zero, unavailable and absent observations", async () => {
  render(view());
  const zero = { ...connectedNodes, connected: 0, observedAt: "2026-12-24T08:31:01+00:00" };
  await managePool(shared, unbound, withNodes(connectedNodes), withNodes(zero, true),
    withNodes({ status: "UNAVAILABLE" }, true), verified, withNodes(connectedNodes), revoked, unbound);
  await openDelegation();
  await waitPool("UNBOUND");
  const dialog = screen.getByRole("dialog");
  const count = () => dialog.querySelector("[data-node-count]")?.textContent;
  const time = () => dialog.querySelector("time")?.getAttribute("datetime");
  changeDelegation("BIND");
  await waitPool("ACTIVE");
  expect(dialog.querySelector("[data-capacity=OFFLINE]")).toBeTruthy();
  expect(dialog.textContent).toContain("45 秒内未收到签名容量上报");
  expect(count()).toContain("2 / 3");
  expect(time()).toBe(connectedNodes.observedAt);
  expect(dialog.querySelector("time")?.textContent).toContain("08:30:55");
  expect(dialog.textContent).toContain("不代表可以领取任务");
  fireEvent.click(poolButton("CHECK"));
  expect(time()).toBeUndefined();
  await waitFor(() => expect(count()).toContain("0 / 3"));
  expect(dialog.querySelector("[data-capacity=ONLINE]")).toBeTruthy();
  expect(time()).toBe(zero.observedAt);
  fireEvent.click(poolButton("CHECK"));
  await waitFor(() => expect(dialog.querySelector("[data-verification=VERIFIED] [data-node-observation=UNAVAILABLE]")).toBeTruthy());
  expect(dialog.querySelector("[data-capacity=ONLINE]")).toBeTruthy();
  expect(count()).toBeUndefined();
  expect(time()).toBeUndefined();
  fireEvent.click(poolButton("CHECK"));
  await waitFor(() => expect(dialog.querySelector("[data-capacity=OFFLINE]")).toBeTruthy());
  expect(dialog.querySelector("[data-node-observation]")).toBeNull();
  fireEvent.click(poolButton("CHECK"));
  await waitFor(() => expect(count()).toContain("2 / 3"));
  changeDelegation("REVOKE");
  await waitPool("UNBOUND");
  expect(dialog.querySelector("[data-node-observation]")).toBeNull();
  expect(time()).toBeUndefined();
});

it("rejects invalid node counts, non-UTC or impossible timestamps, and fields outside the node contract", async () => {
  render(view());
  const invalid = [null, { status: "UNAVAILABLE", connected: 0 }, { ...connectedNodes, status: "UNKNOWN" },
    { ...connectedNodes, selected: 0, connected: 0 }, { ...connectedNodes, selected: 2.5 },
    { ...connectedNodes, connected: -1 }, { ...connectedNodes, connected: 1.5 }, { ...connectedNodes, connected: 4 },
    { ...connectedNodes, observedAt: "2026-02-30T08:30:55Z" }, { ...connectedNodes, observedAt: "2026-12-24T08:30:55+08:00" },
    { ...connectedNodes, observedAt: undefined }, { ...connectedNodes, nodeIds: ["private-node"] }];
  await managePool(shared, ...invalid.flatMap((nodes) => [bound, withNodes(nodes)]));
  await openDelegation();
  for (const [index] of invalid.entries()) {
    if (index) fireEvent.click(poolButton("REFRESH"));
    await waitPool("ACTIVE");
    fireEvent.click(poolButton("CHECK"));
    await waitPool("checkFailed");
    expect(document.querySelector("[data-verification]")).toBeNull();
    expect(document.body.textContent).not.toContain("private-node");
  }
});

it.each([[401, "denied"], [403, "denied"], [409, "changed"], [503, "unavailable"]] as const)(
  "drops old delegated access and observations on a %i refresh", async (code, state) => {
    render(view());
    await managePool(shared, bound, withNodes(connectedNodes), code);
    await openDelegation();
    await waitPool("ACTIVE");
    fireEvent.click(poolButton("CHECK"));
    await waitFor(() => expect(document.querySelector("[data-node-observation=VERIFIED]")).toBeTruthy());
    fireEvent.click(poolButton("REFRESH"));
    await waitPool(state);
    expect(document.querySelector("[data-verification]")).toBeNull();
    expect(document.querySelector("[data-node-observation]")).toBeNull();
    expect(poolButton("CHECK")).toBeNull();
    expect(poolButton("REVOKE")).toBeNull();
    expect(document.body.textContent).not.toContain("private detail");
    expect(document.body.textContent).not.toContain(bindingId);
    expect(expire).toHaveBeenCalledTimes(code === 401 ? 1 : 0);
  });

it("rejects unexpected templates, binding identities and observations, and prevents new consent while sales are closed", async () => {
  render(view("tenant", true));
  const invalid = [{ ...bound, poolId: "wrong" }, { ...bound, permission: "devops.release.execute" },
    { ...bound, sessionSeconds: 61 }, { ...bound, template: { ...bound.template, version: 18 } },
    { ...bound, template: { ...bound.template, version: "2" } },
    { ...bound, template: { ...bound.template, version: 2, contentDigest: "invalid" } },
    { ...bound, bindingId: undefined }, { ...unbound, bindingId }, { ...bound, token: "sensitive" }];
  const f = await managePool(shared, ...invalid, bound, { ...verified, bindingId: "wrb-" + "c".repeat(64) },
    bound, { ...verified, observation: { ...verified.observation, poolId: "another" } },
    bound, { ...verified, verification: "UNAVAILABLE", observation: undefined }, revoked, unbound);
  for (let i = 0; i < invalid.length; i++) {
    await openDelegation();
    await waitPool("unavailable");
    expect(poolButton("BIND")).toBeNull();
    expect(poolButton("CHECK")).toBeNull();
    fireEvent(screen.getByRole("dialog"), new Event("cancel", { cancelable: true }));
  }
  await openDelegation();
  for (let i = 0; i < 2; i++) {
    await waitPool("ACTIVE");
    fireEvent.click(poolButton("CHECK"));
    await waitPool("checkFailed");
    fireEvent.click(poolButton("REFRESH"));
  }
  await waitPool("ACTIVE");
  fireEvent.click(poolButton("CHECK"));
  await waitFor(() => expect(document.querySelector("[data-verification=UNAVAILABLE]")).toBeTruthy());
  changeDelegation("REVOKE");
  await waitPool("UNBOUND");
  expect(poolButton("BIND").disabled).toBe(true);
  expect(f.mock.calls.filter(([, init]) => init.method === "POST")).toHaveLength(4);
});

const resumeNodes = ["east", "west"].map((name, i) => ({
  id: "pool-" + "a".repeat(24) + "-" + String(i).repeat(64), name, state: "READY" as const, power: "RUNNING" as const
}));
const expiredPool = {
  ...shared, online: false, canVerifyResume: true, capacity: { ...shared.capacity, nodes: resumeNodes },
  policy: { ...shared.policy, paused: true, parallelism: 2, nodeIds: resumeNodes.map((n) => n.id).join(","), minNodes: 1, recycleSeconds: 120 }
};
const resumed = { ...expiredPool.policy, paused: false, version: expiredPool.policy.version + 1 };
const togglePool = () => document.querySelector<HTMLButtonElement>("[data-action=toggle-pool-pause]")!;
const savePool = () => document.querySelector<HTMLButtonElement>("[data-action=save-pool]")!;

it.each([true, false])("saves only an expired pool's verified resume, then uses the re-read online=%s", async (online) => {
  render(view());
  const f = await managePool(expiredPool, resumed, { ...expiredPool, policy: resumed, online, canVerifyResume: undefined });
  expect(document.querySelector("[data-verify-resume]")?.textContent).toContain("核验失败时执行器池保持暂停");
  expect(document.querySelector("[data-pool-capacity=OFFLINE]")).toBeTruthy();
  for (const field of screen.getAllByRole("checkbox")) expect(field.matches(":disabled")).toBe(true);
  for (const name of [/1 个名额/, /2 台常驻/, /30 秒后回收/]) {
    expect(screen.getByRole("button", { name }).matches(":disabled")).toBe(true);
  }
  expect(savePool().disabled).toBe(true);
  fireEvent.click(togglePool());
  expect(savePool().disabled).toBe(false);
  fireEvent.click(savePool());
  await waitFor(() => expect(document.querySelector("[data-verify-resume]")).toBeNull());
  await waitFor(() => expect(savePool().closest("fieldset")!.disabled).toBe(false));
  expect(f.mock.calls.slice(-2).map(([url]) => url.split("/").pop())).toEqual(["pool", "capacity"]);
  const writes = f.mock.calls.filter(([, init]) => init.method === "POST");
  expect(writes).toHaveLength(1);
  expect(JSON.parse(writes[0]![1].body)).toEqual(resumed);
  expect(document.querySelector("[data-pool-capacity]")?.getAttribute("data-pool-capacity")).toBe(online ? "ONLINE" : "OFFLINE");
  expect(!!screen.queryByText("执行器池已启用")).toBe(online);
});

it("keeps the pool paused on a denied verified resume and never promotes a failed capacity read to online", async () => {
  render(view());
  await managePool(expiredPool, 403, resumed, 503);
  fireEvent.click(togglePool());
  fireEvent.click(savePool());
  await screen.findByText("当前身份无权读取所请求的记录。");
  expect(togglePool().getAttribute("aria-pressed")).toBe("true");
  expect(savePool().disabled).toBe(true);
  expect(document.querySelector("[data-pool-capacity=OFFLINE]")).toBeTruthy();
  fireEvent.click(togglePool());
  fireEvent.click(savePool());
  await screen.findByText("无法确认交付结果，请刷新后重试。");
  expect(document.querySelector("[data-pool-capacity=OFFLINE]")).toBeTruthy();
  expect(screen.queryByText("执行器池已启用")).toBeNull();
});

it("drops old pool evidence when read access is lost after an accepted resume", async () => {
  render(view());
  const requests = await managePool(expiredPool, resumed, 403);
  fireEvent.click(togglePool());
  fireEvent.click(savePool());
  await screen.findByText(/当前身份无权|cannot read/);
  expect(requests).toHaveBeenCalledTimes(4);
  expect(document.querySelector("[data-pool-capacity], [data-action=pool-delegation], [name=poolId]")).toBeNull();
  expect(screen.getByRole("combobox", { name: /Gitea/ })).toHaveProperty("value", "");
});

it.each([undefined, false])("locks offline resume without explicit permission (%s)", async (canVerifyResume) => {
  render(view());
  const f = await managePool({ ...expiredPool, canVerifyResume });
  expect(document.querySelector("[data-verify-resume]")).toBeNull();
  expect(togglePool().disabled).toBe(true);
  fireEvent.click(togglePool());
  fireEvent.click(savePool());
  expect(f).toHaveBeenCalledTimes(2);
});

it("rejects non-boolean resume hints and prevents other policy changes or an unverified offline resume", async () => {
  const client = registrationClient("tenant", "browser", new AbortController().signal, installedRoutes);
  const f = vi.fn().mockResolvedValueOnce(Response.json({ ...expiredPool, canVerifyResume: "true" }));
  vi.stubGlobal("fetch", f);
  await expect(client.catalog("source")).rejects.toMatchObject({ status: 409 });
  for (const change of [{ parallelism: 1 }, { minNodes: 2 }, { recycleSeconds: 30 }, { id: "another" },
    { nodeIds: resumeNodes[0]!.id, parallelism: 1 }]) {
    await expect(client.configure(expiredPool, { ...resumed, ...change })).rejects.toMatchObject({ status: 409 });
  }
  for (const patch of [{ canVerifyResume: undefined }, { canVerifyResume: false }, { policy: { ...expiredPool.policy, paused: false } }]) {
    await expect(client.configure({ ...expiredPool, ...patch }, resumed)).rejects.toMatchObject({ status: 409 });
  }
  await expect(client.configure({ ...expiredPool, policy: { ...expiredPool.policy, version: 0 } }, { ...resumed, version: 1 }))
    .rejects.toMatchObject({ status: 409 });
  expect(f).toHaveBeenCalledTimes(1);
});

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
  expect(document.querySelector("[data-action=pool-delegation]")).toBeNull();
  expect(document.querySelector("[data-action=pool-heartbeat]")).toBeNull();
  expect(document.querySelector("[data-action=pool-verification]")).toBeNull();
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

const product = (closed = false, subjectId?: string) => <LocaleProvider><DevOpsWorkspace subjectId={subjectId} tenant="tenant" credential="browser" matrixLogin="matrix-member"
  git zot hosting canProvision salesClosed={closed} version="1.0" /></LocaleProvider>;
const page = (items: unknown[], extra: object = {}) => Response.json({ scope: { tenantId: "tenant" }, items, ...extra });

const visibleProjects = () => page([{ id: "sales", name: "Sales" }, { id: "tools", name: "Tools" }]);
const orders = () => page([{ id: "orders", projectId: "sales", name: "Orders" }]);
const projectAction = (name: string) => document.querySelector<HTMLButtonElement>('button[data-action="' + name + '"]')!;
function delayedDirectory() {
  let resolve!: (response: Response) => void;
  const promise = new Promise<Response>(finish => { resolve = finish; });
  return { promise, resolve };
}

const defaultPolicy = {
  scope: { tenantId: "tenant" }, projectId: "sales", version: 0, source: "PLATFORM",
  digest: "sha256:" + "0".repeat(64), limits: { maxRequirements: 20, maxWindowMinutes: 1440 },
  platformLimits: { maxRequirements: 20, maxWindowMinutes: 1440 }
};
const activePolicy = {
  ...defaultPolicy, version: 1, source: "PROJECT", digest: "sha256:" + "a".repeat(64),
  limits: { maxRequirements: 4, maxWindowMinutes: 90 }, reason: "Reduce the review window",
  activatedAt: "2027-01-26T10:25:03.321Z"
};
const restoredPolicy = {
  ...activePolicy, version: 2, digest: "sha256:" + "b".repeat(64), restoredFrom: 0,
  limits: defaultPolicy.limits, reason: "Restore the platform limits"
};
const policyPath = installedRoutes.devops + "projects/sales/plan-policy";
const policyField = (name: string) => document.querySelector<HTMLInputElement>('dialog input[name="policy-' + name + '"]')!;
const policyAction = (name: string) => document.querySelector<HTMLButtonElement>('dialog [data-policy-action="' + name + '"]')!;
const policyConfirm = () => document.querySelector<HTMLButtonElement>("dialog [data-policy-confirm]")!;
const changePolicy = (name: string, value: string) => fireEvent.change(policyField(name), { target: { value } });
const policyReady = (version: number) => waitFor(() => expect(document.querySelector("dialog [data-policy-version]")?.getAttribute("data-policy-version")).toBe(String(version)));
async function policyWorkspace(responses: (Response | Promise<Response>)[], closed = false) {
  const http = vi.fn().mockResolvedValueOnce(visibleProjects()).mockResolvedValueOnce(page([])).mockResolvedValueOnce(page([]));
  for (const response of responses) http.mockResolvedValueOnce(response);
  vi.stubGlobal("fetch", http);
  render(<LocaleProvider><DevOpsWorkspace tenant="tenant" credential="browser" git={false} zot={false}
    hosting={false} canProvision={false} salesClosed={closed} version="1.0" /></LocaleProvider>);
  await screen.findByRole("option", { name: /Sales/ });
  expect(http).toHaveBeenCalledTimes(3);
  projectAction("plan-policy").focus();
  fireEvent.click(projectAction("plan-policy"));
  await waitFor(() => expect(http).toHaveBeenCalledTimes(4));
  expect(http.mock.calls[3]![0]).toBe(policyPath);
  return http;
}

it("reads plan policy on demand without Git, confirms changed limits, then restores v0 by version and verifies both reads", async () => {
  const http = await policyWorkspace([defaultPolicy, activePolicy, activePolicy, defaultPolicy, restoredPolicy, restoredPolicy]
    .map(item => Response.json(item)));
  await policyReady(0);
  expect(document.querySelector('dialog [data-policy-source="PLATFORM"]')).toBeTruthy();
  expect(policyAction("ACTIVATE").disabled).toBe(true);
  expect(policyAction("HISTORY")).toBeNull();
  for (const invalid of ["0", "-1", "21", "2e1", "1.2"]) {
    changePolicy("max-requirements", invalid);
    expect(policyAction("ACTIVATE").disabled).toBe(true);
  }
  changePolicy("max-requirements", "4");
  changePolicy("window-minutes", "1441");
  expect(policyAction("ACTIVATE").disabled).toBe(true);
  changePolicy("window-minutes", "90");
  fireEvent.click(policyAction("ACTIVATE"));
  expect(screen.getByRole("dialog").textContent).toContain("1440 → 90");
  expect(document.activeElement).toBe(policyField("reason"));
  expect(policyConfirm().disabled).toBe(true);
  for (const text of [" reason", "reason ", "a\tb", "𠮷".repeat(241)]) {
    changePolicy("reason", text);
    expect(policyConfirm().disabled).toBe(true);
  }
  changePolicy("reason", activePolicy.reason);
  expect(http).toHaveBeenCalledTimes(4);
  fireEvent.click(policyConfirm());
  await policyReady(1);
  expect(JSON.parse(http.mock.calls[4]![1].body)).toEqual({
    action: "ACTIVATE", expectedVersion: 0, expectedDigest: defaultPolicy.digest, reason: activePolicy.reason, limits: activePolicy.limits
  });
  expect(policyAction("ACTIVATE").disabled).toBe(true);
  for (const invalid of ["1", "2", "-1"]) {
    changePolicy("history-version", invalid);
    expect(policyAction("HISTORY").disabled).toBe(true);
  }
  changePolicy("history-version", "0");
  fireEvent.click(policyAction("HISTORY"));
  await policyReady(0);
  expect(policyField("window-minutes")).toBeNull();
  expect(policyAction("CURRENT")).toBeTruthy();
  fireEvent.click(policyAction("RESTORE"));
  changePolicy("reason", restoredPolicy.reason);
  fireEvent.click(policyConfirm());
  await policyReady(2);
  expect(screen.getByText(/恢复自 v0|Restored from v0/)).toBeTruthy();
  expect(JSON.parse(http.mock.calls[7]![1].body)).toEqual({
    action: "RESTORE", expectedVersion: 1, expectedDigest: activePolicy.digest, reason: restoredPolicy.reason, restoreVersion: 0
  });
  expect(http.mock.calls.slice(3).map(([url, init]) => [url, init.method])).toEqual([
    [policyPath, "GET"], [policyPath, "POST"], [policyPath, "GET"], [policyPath + "?version=0", "GET"],
    [policyPath, "POST"], [policyPath, "GET"]
  ]);
  const keys = http.mock.calls.slice(3).map(([, init]) => init.headers["Idempotency-Key"]).filter(Boolean);
  expect(keys).toHaveLength(2);
  expect(new Set(keys).size).toBe(2);
  for (const [, init] of http.mock.calls.slice(3)) expect(init.headers.Authorization).toBe("Bearer browser");
  fireEvent(screen.getByRole("dialog"), new Event("cancel", { cancelable: true }));
  expect(document.activeElement).toBe(projectAction("plan-policy"));
});

function confirmPlanPolicy() {
  changePolicy("max-requirements", "4");
  changePolicy("window-minutes", "90");
  fireEvent.click(policyAction("ACTIVATE"));
  changePolicy("reason", activePolicy.reason);
  fireEvent.click(policyConfirm());
}

it("re-reads a conflicting plan policy even when only the digest changed and requires a new confirmation", async () => {
  const fresh = { ...defaultPolicy, digest: "sha256:" + "f".repeat(64) };
  const http = await policyWorkspace([Response.json(defaultPolicy), Response.json({}, { status: 409 }),
    Response.json(fresh), Response.json(activePolicy), Response.json(activePolicy)]);
  await policyReady(0);
  confirmPlanPolicy();
  await screen.findByText(/策略已变更|The policy changed/);
  expect(policyConfirm()).toBeNull();
  expect(policyAction("ACTIVATE").disabled).toBe(true);
  expect(http).toHaveBeenCalledTimes(6);
  confirmPlanPolicy();
  await policyReady(1);
  expect(JSON.parse(http.mock.calls[6]![1].body).expectedDigest).toBe(fresh.digest);
  expect(http.mock.calls[6]![1].headers["Idempotency-Key"]).not.toBe(http.mock.calls[4]![1].headers["Idempotency-Key"]);
});

it("does not restore equal plan policy limits", async () => {
  await policyWorkspace([Response.json(restoredPolicy), Response.json(defaultPolicy), Response.json(restoredPolicy)]);
  await policyReady(2);
  changePolicy("history-version", "0");
  fireEvent.click(policyAction("HISTORY"));
  await policyReady(0);
  expect(policyAction("RESTORE").disabled).toBe(true);
  fireEvent.click(policyAction("CURRENT"));
  await policyReady(2);
});

it("is read-only for current and past plan policy limits while sales are closed", async () => {
  const http = await policyWorkspace([Response.json(activePolicy), Response.json(defaultPolicy)], true);
  await policyReady(1);
  expect(policyAction("ACTIVATE")).toBeNull();
  expect(policyField("window-minutes")).toBeNull();
  changePolicy("history-version", "0");
  fireEvent.click(policyAction("HISTORY"));
  await policyReady(0);
  expect(policyAction("RESTORE")).toBeNull();
  expect(http.mock.calls.map(([, init]) => init.method ?? "GET")).toEqual(["GET", "GET", "GET", "GET", "GET"]);
});

it("returns focus on cancel and drops late plan policy history when the dialog closes", async () => {
  const slow = delayedDirectory();
  const http = await policyWorkspace([Response.json(activePolicy), slow.promise, Response.json({ ...defaultPolicy, projectId: "tools" })]);
  await policyReady(1);
  changePolicy("max-requirements", "7");
  fireEvent.click(policyAction("ACTIVATE"));
  changePolicy("reason", "Only a draft");
  const cancel = () => fireEvent(screen.getByRole("dialog"), new Event("cancel", { cancelable: true }));
  cancel();
  expect(document.activeElement).toBe(policyAction("ACTIVATE"));
  expect(policyField("max-requirements").value).toBe("7");
  expect(http).toHaveBeenCalledTimes(4);
  changePolicy("history-version", "0");
  fireEvent.click(policyAction("HISTORY"));
  await waitFor(() => expect(http).toHaveBeenCalledTimes(5));
  expect(screen.queryByText(activePolicy.reason)).toBeNull();
  cancel();
  expect(http.mock.calls[4]![1].signal.aborted).toBe(true);
  fireEvent.change(document.querySelector('select[name="project"]')!, { target: { value: "tools" } });
  fireEvent.click(projectAction("plan-policy"));
  await policyReady(0);
  expect(http.mock.calls[5]![0]).toBe(installedRoutes.devops + "projects/tools/plan-policy");
  await act(async () => slow.resolve(Response.json({}, { status: 401 })));
  expect(expire).not.toHaveBeenCalled();
  expect(policyField("max-requirements").value).toBe("20");
  expect(screen.getByRole("dialog").textContent).not.toContain("sales");
});

it.each([401, 403, 404])("clears plan policy evidence on history access failure %s", async code => {
  await policyWorkspace([Response.json(activePolicy), Response.json({}, { status: code })]);
  await policyReady(1);
  expect(screen.getByText(activePolicy.reason)).toBeTruthy();
  changePolicy("history-version", "0");
  fireEvent.click(policyAction("HISTORY"));
  await waitFor(() => expect(code === 401 ? expire.mock.calls.length : document.querySelector("dialog [role=alert]")).toBeTruthy());
  expect(document.querySelector("[data-policy-version]")).toBeNull();
  expect(screen.queryByText(activePolicy.reason)).toBeNull();
  expect(policyAction("ACTIVATE")).toBeNull();
  expect(policyAction("RESTORE")).toBeNull();
  if (code === 401) {
    expect(expire).toHaveBeenCalledWith("browser");
    expect(projectAction("requirements")).toBeNull();
  }
});

it("rejects unrelated or malformed plan policy evidence and a mismatched write readback", async () => {
  const invalid = [{ ...activePolicy, scope: { tenantId: "other" } }, { ...activePolicy, projectId: "tools" },
    { ...activePolicy, limits: { ...activePolicy.limits, maxWindowMinutes: 1441 } },
    { ...activePolicy, platformLimits: activePolicy.limits }, { ...activePolicy, restoredFrom: 0 },
    { ...defaultPolicy, reason: "stale" }, { ...activePolicy, activatedAt: "2027-02-29T01:00:00Z" },
    { ...activePolicy, digest: "sha256:deadbeef" }];
  const http = await policyWorkspace([...invalid, defaultPolicy, activePolicy, { ...activePolicy, digest: defaultPolicy.digest }]
    .map(row => Response.json(row)));
  for (let index = 0; index < invalid.length; index++) {
    await waitFor(() => expect(document.querySelector("dialog [role=alert]")).toBeTruthy());
    expect(document.querySelector("[data-policy-version]")).toBeNull();
    fireEvent.click(policyAction("REFRESH"));
  }
  await policyReady(0);
  confirmPlanPolicy();
  await screen.findByText(/已收到保存回执|Save acknowledged/);
  expect(document.querySelector("[data-policy-version]")).toBeNull();
  expect(http.mock.calls.filter(([, init]) => init.method === "POST")).toHaveLength(1);
});

it("requires manual refresh on lost plan policy receipt, reuses the intent key and clears controls on write denial", async () => {
  const http = await policyWorkspace([Response.json(defaultPolicy), Response.json({}, { status: 503 }),
    Response.json(defaultPolicy), Response.json({}, { status: 403 })]);
  await policyReady(0);
  confirmPlanPolicy();
  await screen.findByText(/提交结果未知|The result is unknown/);
  expect(http).toHaveBeenCalledTimes(5);
  fireEvent.click(policyAction("REFRESH"));
  await policyReady(0);
  confirmPlanPolicy();
  await screen.findByText(/当前身份无权执行此操作|You lack permission/);
  expect(http.mock.calls[6]![1].headers["Idempotency-Key"]).toBe(http.mock.calls[4]![1].headers["Idempotency-Key"]);
  expect(policyConfirm()).toBeNull();
  expect(document.querySelector("[data-policy-version]")).toBeNull();
});

it("never infers a Git provider or artifact registry binding from a visible source connection", async () => {
  vi.stubGlobal("fetch", vi.fn(async (url: string) => {
    if (url.endsWith("/projects")) return visibleProjects();
    if (url.endsWith("/source-connections")) return page([{ id: "gitlab", name: "GitLab" }]);
    if (url.endsWith("/pipelines")) return orders();
    throw new Error(url);
  }));
  render(<LocaleProvider><DevOpsWorkspace tenant="tenant" credential="browser" git={false} zot={false}
    routes={{ devops: "/api/devops/v1/", hosting: "/api/paas/v1/" }} hosting canProvision salesClosed={false} version="1.0" /></LocaleProvider>);
  expect(await screen.findByText("可见 1 个")).toBeTruthy();
  expect(screen.getByText("按流水线配置")).toBeTruthy();
  expect(screen.queryByText("Zot")).toBeNull();
  expect(screen.queryByText("Gitea")).toBeNull();
});

it.each(["direct", "history"])("reads delivery directories only when returning from requirements to pipelines (%s)", async entry => {
  const projects = delayedDirectory();
  const paths: string[] = [];
  const delivery = () => paths.filter(path => path === "source-connections" || path === "pipelines");
  vi.stubGlobal("fetch", async (url: string) => {
    const path = url.slice(installedRoutes.devops.length);
    paths.push(path);
    if (path === "projects") return projects.promise;
    if (path === "projects/sales/workspace") return Response.json({ scope: { tenantId: "tenant" },
      projectId: "sales", viewerId: "user", actions: ["devops.requirement.read"] });
    if (path === "projects/sales/requirements") return page([], { projectId: "sales" });
    if (path === "pipelines") return orders();
    if (path === "source-connections") return page([]);
    return refused();
  });
  const address = window.location.href;
  const base = "/console/devops/pipelines/";
  const requirements = base + "?tab=requirements";
  window.history.replaceState(null, "", entry === "direct" ? requirements : base);
  try {
    render(<LocaleProvider><Sider.MenuContext.Provider value={vi.fn()}>
      <DevOpsWorkspace view="pipelines" subjectId="user" tenant="tenant" credential="browser" matrixLogin="member"
        git zot hosting canProvision salesClosed={false} version="1.0" />
    </Sider.MenuContext.Provider></LocaleProvider>);
    await waitFor(() => expect(paths).toContain("projects"));
    if (entry === "history") {
      window.history.replaceState(null, "", requirements);
      fireEvent(window, new PopStateEvent("popstate"));
    }
    await act(async () => projects.resolve(page([{ id: "sales", name: "Sales" }])));
    await waitFor(() => expect(paths).toContain("projects/sales/requirements"));
    expect(paths).toContain("projects/sales/workspace");
    expect(delivery()).toEqual([]);
    fireEvent.click(projectAction("back"));
    await waitFor(() => expect(delivery().sort()).toEqual(["pipelines", "source-connections"]));
    await waitFor(() => expect(document.querySelector("[data-directory=pipelines][data-state=ready]")).toBeTruthy());
  } finally {
    window.history.replaceState(null, "", address);
  }
});

it("keeps a focused plan draft while both optional reads settle, then retries only the denied connection", async () => {
  const git = delayedDirectory(), pipelines = delayedDirectory();
  let reads = 0;
  const f = vi.fn(async (url: string) => {
    if (url.endsWith("/projects")) return visibleProjects();
    if (url.endsWith("/source-connections")) return reads++ ? page([{ id: "source", name: "Source" }]) : git.promise;
    if (url.endsWith("/pipelines")) return pipelines.promise;
    if (url.endsWith("/risk-subscriptions")) return refused();
    if (url.endsWith("/projects/sales/workspace")) return Response.json({ scope: { tenantId: "tenant" },
      projectId: "sales", viewerId: "user", actions: ["devops.requirement.read", "devops.requirement.edit"] });
    if (url.endsWith("/projects/sales/requirements")) return page([], { projectId: "sales" });
    throw new Error(url);
  });
  vi.stubGlobal("fetch", f);
  render(product(false, "user"));
  await screen.findByRole("option", { name: /Sales/ });
  expect(projectAction("requirements").disabled).toBe(false);
  expect(projectAction("project-review").disabled).toBe(false);
  expect(projectAction("compose").disabled).toBe(false);
  expect(projectAction("software-releases").disabled).toBe(true);
  fireEvent.click(projectAction("requirements"));
  await waitFor(() => expect(f.mock.calls.some(([url]) => url.endsWith("/projects/sales/requirements"))).toBe(true));
  await waitFor(() => expect(projectAction("new-requirement")).toBeTruthy());
  fireEvent.click(projectAction("new-requirement"));
  const input = document.querySelector<HTMLInputElement>('input[name="title"]')!;
  input.focus();
  fireEvent.change(input, { target: { value: "Plan without Git" } });
  await act(async () => pipelines.resolve(orders()));
  await act(async () => git.resolve(Response.json({}, { status: 403 })));
  expect(document.activeElement).toBe(input);
  expect(input.value).toBe("Plan without Git");
  fireEvent.click(projectAction("cancel-edit"));
  fireEvent.click(projectAction("back"));
  expect(document.activeElement).toBe(projectAction("requirements"));
  expect(projectAction("software-releases").disabled).toBe(false);
  expect(screen.getByRole("button", { name: /创建流水线|Create pipeline/ })).toHaveProperty("disabled", true);
  expect(screen.getByRole("option", { name: /Orders/ })).toBeTruthy();
  const retry = document.querySelector('[data-retry-directory="source-connections"]')!;
  fireEvent.click(retry);
  await waitFor(() => expect(screen.getByRole("button", { name: /创建流水线|Create pipeline/ })).toHaveProperty("disabled", false));
  expect(f.mock.calls.filter(([url]) => !url.endsWith("/requirements")).map(([url]) =>
    url.substring(installedRoutes.devops.length))).toEqual([
      "projects", "source-connections", "pipelines", "risk-subscriptions", "projects/sales/workspace", "source-connections"
    ]);
});

it("times out only the pending directory and rejects a late result after a targeted retry", async () => {
  const delayed = delayedDirectory();
  const f = vi.fn().mockResolvedValueOnce(visibleProjects())
    .mockResolvedValueOnce(page([{ id: "source", name: "Source" }])).mockReturnValueOnce(delayed.promise)
    .mockResolvedValueOnce(orders());
  vi.stubGlobal("fetch", f);
  vi.useFakeTimers();
  try {
    await act(async () => { render(product()); });
    const select = document.querySelector<HTMLSelectElement>('select[name="project"]')!;
    expect(select.disabled).toBe(false);
    expect(screen.getByRole("button", { name: /管理执行器池|Manage executor pool/ })).toHaveProperty("disabled", false);
    await act(async () => { await vi.advanceTimersByTimeAsync(30001); });
    expect(f.mock.calls[2]![1].signal.aborted).toBe(true);
    expect(projectAction("requirements").disabled).toBe(false);
    expect(projectAction("compose").disabled).toBe(false);
    expect(projectAction("software-releases").disabled).toBe(true);
    await act(async () => { fireEvent.click(document.querySelector('[data-retry-directory="pipelines"]')!); });
    expect(select.isConnected).toBe(true);
    expect(screen.getByRole("option", { name: /Orders/ })).toBeTruthy();
    await act(async () => delayed.resolve(Response.json({}, { status: 401 })));
    expect(expire).not.toHaveBeenCalled();
    expect(projectAction("compose").disabled).toBe(false);
    expect(f.mock.calls.map(([url]) => url.substring(installedRoutes.devops.length))).toEqual([
      "projects", "source-connections", "pipelines", "pipelines"
    ]);
  } finally { vi.useRealTimers(); }
});

it("drops a partially loaded workspace and aborts its sibling on optional authentication failure", async () => {
  const a = delayedDirectory(), b = delayedDirectory();
  const f = vi.fn().mockResolvedValueOnce(visibleProjects()).mockReturnValueOnce(a.promise).mockReturnValueOnce(b.promise);
  vi.stubGlobal("fetch", f);
  render(product());
  await screen.findByRole("option", { name: /Sales/ });
  await act(async () => a.resolve(Response.json({}, { status: 401 })));
  expect(expire).toHaveBeenCalledExactlyOnceWith("browser");
  expect(f.mock.calls[2]![1].signal.aborted).toBe(true);
  expect(projectAction("requirements")).toBeNull();
  await act(async () => b.resolve(orders()));
  expect(screen.queryByText(/Sales|Orders/)).toBeNull();
});

it("discards abandoned reads across project changes, manual refresh, account change and unmount", async () => {
  const held = Array.from({ length: 4 }, delayedDirectory);
  const f = vi.fn();
  for (const [n, pending] of held.entries()) {
    if (n !== 1) f.mockResolvedValueOnce(visibleProjects()).mockResolvedValueOnce(page([]));
    f.mockReturnValueOnce(pending.promise);
  }
  vi.stubGlobal("fetch", (url: string, init: RequestInit) => url.endsWith("/risk-subscriptions")
    ? Promise.resolve(Response.json(subscriptionList([], "one"))) : f(url, init));
  const view = (subjectId: string) => <LocaleProvider><DevOpsWorkspace tenant="tenant" credential="browser"
    sessionId="session" subjectId={subjectId} git zot hosting canProvision salesClosed={false} version="1.0" /></LocaleProvider>;
  const ui = render(view("one"));
  await screen.findByRole("option", { name: /Sales/ });
  await waitFor(() => expect(document.querySelector('[data-directory="source-connections"][data-state="ready"]')).toBeTruthy());
  fireEvent.change(document.querySelector('select[name="project"]')!, { target: { value: "tools" } });
  await act(async () => held[0]!.resolve(page([{ id: "old", name: "Old", projectId: "tools" }])));
  expect(screen.queryByRole("option", { name: /Old/ })).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: /刷新资源|Reload resources/ }));
  await screen.findByRole("option", { name: /Tools/ });
  await act(async () => held[1]!.resolve(Response.json({}, { status: 401 })));
  expect(document.querySelector('select[name="project"]')).toHaveProperty("value", "tools");
  ui.rerender(view("two"));
  await screen.findByRole("option", { name: /Sales/ });
  await act(async () => held[2]!.resolve(orders()));
  expect(document.querySelector('select[name="project"]')).toHaveProperty("value", "sales");
  expect(screen.queryByRole("option", { name: /Orders/ })).toBeNull();
  ui.unmount();
  await act(async () => held[3]!.resolve(Response.json({}, { status: 401 })));
  expect(expire).not.toHaveBeenCalled();
  expect(f.mock.calls.filter(([url]) => url.endsWith("/pipelines")).map(([, init]) => init.signal.aborted)).toEqual([true, true, true, true]);
});

it("restores only pipeline labels for the last project, then replaces or drops them after a fresh read", async () => {
  const owner = {};
  const visit = (active: boolean) => <LocaleProvider><TableHistoryProvider scope={owner}>
    {active && <DevOpsWorkspace tenant="tenant" credential="browser" view="pipelines"
      git zot hosting canProvision salesClosed={false} version="1.0" />}
  </TableHistoryProvider></LocaleProvider>;
  const projects = () => page([{ id: "sales", name: "Sales" }, { id: "shipping", name: "Shipping" }]);
  const pipelines = (name: string) => page([{ id: "dispatch", name, projectId: "shipping" },
    { id: "orders", name: "Orders", projectId: "sales" }]);
  let finish!: (response: Response) => void;
  const fetcher = vi.fn().mockResolvedValueOnce(projects()).mockResolvedValueOnce(page([])).mockResolvedValueOnce(pipelines("Dispatch"))
    .mockImplementationOnce(() => new Promise(resolve => { finish = resolve; }))
    .mockResolvedValueOnce(page([])).mockResolvedValueOnce(pipelines("Dispatch V2"))
    .mockResolvedValueOnce(Response.json({ code: "FORBIDDEN" }, { status: 403 }))
    .mockImplementationOnce(() => new Promise(() => {}));
  vi.stubGlobal("fetch", fetcher);
  const ui = render(visit(true));
  fireEvent.change(await screen.findByRole("combobox"), { target: { value: "shipping" } });
  await screen.findByText("Dispatch");
  ui.rerender(visit(false));
  ui.rerender(visit(true));
  const row = screen.getByRole<HTMLButtonElement>("button", { name: "Dispatch dispatch" });
  expect(row.disabled).toBe(true);
  expect(screen.queryByText("Orders")).toBeNull();
  await waitFor(() => expect(fetcher).toHaveBeenCalledTimes(4));
  finish(projects());
  await screen.findByText("Dispatch V2");
  expect(row.isConnected).toBe(true);
  expect(row.disabled).toBe(false);
  ui.rerender(visit(false));
  ui.rerender(visit(true));
  await waitFor(() => expect(screen.queryByText("Dispatch V2")).toBeNull());
  ui.rerender(visit(false));
  ui.rerender(visit(true));
  expect(screen.queryByText("Dispatch V2")).toBeNull();
});

it("holds directory rows in place on refresh, then clears them on project denial", async () => {
  let finish!: (response: Response) => void;
  const f = vi.fn().mockResolvedValueOnce(page([{ id: "sales", name: "Sales" }]))
    .mockResolvedValueOnce(page([])).mockResolvedValueOnce(page([{ id: "orders", name: "Orders", projectId: "sales" }]))
    .mockImplementationOnce(() => new Promise(resolve => { finish = resolve; }));
  vi.stubGlobal("fetch", f);
  render(<LocaleProvider><DevOpsWorkspace tenant="tenant" credential="browser" view="pipelines"
    git zot hosting canProvision salesClosed={false} version="1.0" /></LocaleProvider>);
  const item = await screen.findByText("Orders");
  const refresh = screen.getByRole("button", { name: /刷新资源|Reload resources/ });
  fireEvent.click(refresh);
  expect(refresh.getAttribute("aria-busy")).toBe("true");
  expect(screen.getByText("Orders")).toBe(item);
  expect(screen.getByRole("button", { name: "Orders orders" })).toHaveProperty("disabled", true);
  finish(Response.json({ code: "FORBIDDEN" }, { status: 403 }));
  await waitFor(() => expect(item.isConnected).toBe(false));
  expect(screen.queryByText("Sales")).toBeNull();
  expect(refresh).toHaveProperty("disabled", false);
});

it("opens a tenant from the signed product workspace and continues in the created project", async () => {
  const f = vi.fn();
  const record = projectRecord("sales", "Sales");
  for (const reply of [page([]), page([]), page([]), Response.json(record, { status: 201 }), Response.json(record)]) f.mockResolvedValueOnce(reply);
  vi.stubGlobal("fetch", f);
  render(product());
  fireEvent.change(await screen.findByRole("textbox", { name: /项目名称|Project name/ }), { target: { value: "Sales" } });
  expect(byIdField()).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: /开通并创建项目|Enable and create project/ }));
  await screen.findByRole("option", { name: /Sales/ });
  const writes = f.mock.calls.filter(([, init]) => init.method === "POST");
  expect(writes).toHaveLength(1);
  expect(writes[0]?.[0]).toBe("/api/platform/devops/v1/projects");
  expect(JSON.parse(writes[0]?.[1].body)).toEqual({ id: "sales", name: "Sales" });
  expect(document.querySelector('input[name="pipeline"]')).toBeNull();
});

const byIdField = () => document.querySelector<HTMLInputElement>('input[name="project-id"]')!;
const projectRecord = (id = "sales", name = "sales-service") => ({
  apiVersion: "devops.matrix.xiak.com/v1", kind: "DevOpsProject",
  metadata: { id, name, scope: { tenantId: "tenant" }, resourceVersion: 2,
    createdAt: "2027-01-26T01:02:03Z", updatedAt: "2027-01-26T02:03:04Z" }
});
const refused = (status = 403) => Response.json({ code: status === 404 ? "NOT_FOUND" : "FORBIDDEN" }, { status });

async function newProject(...responses: (Response | Promise<Response>)[]) {
  const fetch = vi.fn();
  for (const reply of [visibleProjects(), page([]), page([]), ...responses]) fetch.mockResolvedValueOnce(reply);
  vi.stubGlobal("fetch", fetch);
  render(product());
  const trigger = await screen.findByRole("button", { name: /新建项目|New project/ });
  trigger.focus();
  fireEvent.click(trigger);
  const form = within(screen.getByRole("form", { name: /新建项目|New project/ }));
  const name = form.getByRole("textbox", { name: /项目名称|Project name/ });
  expect(form.queryByRole("textbox", { name: /项目 ID|Project ID/ })).toBeNull();
  const create = form.getByRole("button", { name: /创建项目|Create project/ });
  return { fetch, trigger, name, create, form };
}

function projectOptions(form: ReturnType<typeof within>) {
  fireEvent.click(form.getByRole("button", { name: /高级设置|Advanced settings/ }));
  const id = form.getByRole("textbox", { name: /项目 ID|Project ID/ });
  return id;
}

it.each(["商城结算", "Sales"])("creates %s by name alone and keeps its automatic ID for an unconfirmed retry", async title => {
  const { fetch, name, create } = await newProject(refused(503), refused(503));
  fireEvent.change(name, { target: { value: title } });
  fireEvent.click(create);
  await screen.findByRole("alert");
  fireEvent.click(create);
  await screen.findByRole("alert");
  const writes = fetch.mock.calls.filter(([, init]) => init.method === "POST");
  expect(writes).toHaveLength(2);
  const request = JSON.parse(writes[0]![1].body);
  expect(request.name).toBe(title);
  expect(request.id).toMatch(/^project-[a-f0-9]+$/);
  expect(writes[1]![1].body).toBe(writes[0]![1].body);
  expect(writes[1]![1].headers["Idempotency-Key"]).toBe(writes[0]![1].headers["Idempotency-Key"]);
});

it("validates project fields independently, rejects visible duplicate IDs and discards the cancelled draft", async () => {
  const { fetch, trigger, name, create, form } = await newProject();
  expect(trigger.isConnected).toBe(false);
  expect(document.querySelector("[data-project-list], select[name=project]")).toBeNull();
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(document.activeElement).toBe(name);
  fireEvent.change(name, { target: { value: "Sales" } });
  expect(create).toHaveProperty("disabled", false);
  const id = projectOptions(form);
  expect(id).toHaveProperty("value", "");
  fireEvent.change(id, { target: { value: "sales" } });
  expect(create).toHaveProperty("disabled", true);
  expect(form.getByRole("alert").textContent).toMatch(/已被使用|already in use/);
  fireEvent.change(id, { target: { value: "orders/api" } });
  expect(create).toHaveProperty("disabled", true);
  fireEvent.change(id, { target: { value: "orders-v2" } });
  for (const value of ["   ", "项".repeat(64), "名\u202e称"]) {
    fireEvent.change(name, { target: { value } });
    expect(create).toHaveProperty("disabled", true);
  }
  fireEvent.change(name, { target: { value: "订单服务" } });
  expect(id).toHaveProperty("value", "orders-v2");
  expect(create).toHaveProperty("disabled", false);
  fireEvent.click(form.getByRole("button", { name: /取消|Cancel/ }));
  const reopen = () => screen.getByRole("button", { name: /新建项目|New project/ });
  expect(document.activeElement).toBe(reopen());
  fireEvent.click(reopen());
  expect(byIdField()).toBeNull();
  fireEvent.keyDown(screen.getByRole("textbox", { name: /项目名称|Project name/ }), { key: "Escape" });
  expect(document.activeElement).toBe(reopen());
  expect(fetch.mock.calls.filter(([, init]) => init.method === "POST")).toHaveLength(0);
});

it("creates by ID once, admits a duplicate display name and retries only the authorized read after creation", async () => {
  const order = projectRecord("sales-old", "Sales");
  const receipt = delayedDirectory();
  const { fetch, name, create, form } = await newProject(receipt.promise, refused(), Response.json(order));
  const id = projectOptions(form);
  fireEvent.change(name, { target: { value: "Sales" } });
  fireEvent.change(id, { target: { value: "sales-old" } });
  fireEvent.click(create);
  fireEvent.submit(create.closest("form")!);
  expect(create).toHaveProperty("disabled", true);
  await act(async () => receipt.resolve(Response.json(order, { status: 201 })));
  expect((await form.findByRole("alert")).textContent).toMatch(/项目已创建|Project created/);
  expect(screen.queryByRole("option", { name: /sales-old/ })).toBeNull();
  fireEvent.click(form.getByRole("button", { name: /重新核对项目|Recheck this project/ }));
  await screen.findByRole("option", { name: "Sales · sales-old" });
  expect(document.querySelector("select[name=project]")).toHaveProperty("value", "sales-old");
  expect(screen.queryByRole("form", { name: /新建项目|New project/ })).toBeNull();
  const writes = fetch.mock.calls.filter(([, init]) => init.method === "POST");
  expect(writes).toHaveLength(1);
  expect(JSON.parse(writes[0]![1].body)).toEqual({ id: "sales-old", name: "Sales" });
  expect(writes[0]![1].headers["Idempotency-Key"]).toBeTruthy();
});

it.each([[403, "FORBIDDEN", /权限|permission/], [403, "READ_ONLY_DEMO", /只读|read-only/],
  [409, "CONFLICT", /占用|taken/], [429, "RESOURCE_EXHAUSTED", /名额|limit/]] as const)(
  "keeps the project draft and current selection after HTTP %s %s", async (status, code, message) => {
  const { fetch, name, create, form } = await newProject(Response.json({ code }, { status }));
  const id = projectOptions(form);
  fireEvent.change(name, { target: { value: "商城结算" } });
  fireEvent.change(id, { target: { value: "checkout" } });
  fireEvent.click(create);
  expect((await form.findByRole("alert")).textContent).toMatch(message);
  expect(form.queryByRole("button", { name: /在本地试建|Preview locally/ })).toBeNull();
  expect(create).toHaveProperty("disabled", code === "READ_ONLY_DEMO");
  expect(name).toHaveProperty("value", "商城结算");
  expect(id).toHaveProperty("value", "checkout");
  fireEvent.click(projectAction("back"));
  expect(document.querySelector("select[name=project]")).toHaveProperty("value", "sales");
  expect(fetch.mock.calls.filter(([, init]) => init.method === "POST")).toHaveLength(1);
});

it.each(["FORBIDDEN", "READ_ONLY_DEMO"])("keeps local preview separate from server creation after %s", async code => {
  const fetch = vi.fn().mockResolvedValueOnce(Response.json({ code }, { status: 403 }));
  vi.stubGlobal("fetch", fetch);
  const preview = vi.fn(), created = vi.fn();
  render(<LocaleProvider><ProjectCreation tenant="tenant" credential="browser" routes={installedRoutes}
    projects={[{ id: "sales", name: "Sales" }]} busy={false} setBusy={vi.fn()} onClose={vi.fn()}
    onExpired={vi.fn()} onPreview={preview} onCreated={created} /></LocaleProvider>);
  fireEvent.change(screen.getByRole("textbox", { name: /项目名称|Project name/ }), { target: { value: "Orders" } });
  fireEvent.click(screen.getByRole("button", { name: /创建项目|Create project/ }));
  await screen.findByRole("alert");
  expect(preview).not.toHaveBeenCalled();
  const action = screen.queryByRole("button", { name: /在本地试建|Preview locally/ });
  if (code === "FORBIDDEN") expect(action).toBeNull();
  else {
    fireEvent.click(action!);
    expect(preview).toHaveBeenCalledWith({ id: "orders", name: "Orders" });
  }
  expect(created).not.toHaveBeenCalled();
  expect(fetch).toHaveBeenCalledTimes(1);
});

it("reuses the same create intent after an uncertain outcome and rejects a different tenant's receipt", async () => {
  const record = projectRecord("checkout", "商城结算");
  const { fetch, name, create, form } = await newProject(
    Response.json({ ...record, metadata: { ...record.metadata, scope: { tenantId: "other" } } }, { status: 201 }),
    Response.json(record, { status: 201 }), Response.json(record));
  const id = projectOptions(form);
  fireEvent.change(name, { target: { value: "商城结算" } });
  fireEvent.change(id, { target: { value: "checkout" } });
  fireEvent.click(create);
  expect((await form.findByRole("alert")).textContent).toMatch(/无法确认|could not be confirmed/);
  expect(screen.queryByRole("option", { name: /checkout/ })).toBeNull();
  fireEvent.click(create);
  await screen.findByRole("option", { name: "商城结算 · checkout" });
  const writes = fetch.mock.calls.filter(([, init]) => init.method === "POST");
  expect(writes).toHaveLength(2);
  expect(writes[1]![1].headers["Idempotency-Key"]).toBe(writes[0]![1].headers["Idempotency-Key"]);
});
function enterProject(id: string) {
  fireEvent.change(byIdField(), { target: { value: id } });
  fireEvent.click(projectAction("open-project-by-id"));
}
async function openByIdPrompt(replies: (Response | Promise<Response>)[], closed = false) {
  const http = vi.fn().mockResolvedValueOnce(refused());
  for (const reply of replies) http.mockResolvedValueOnce(reply);
  vi.stubGlobal("fetch", http);
  render(product(closed));
  await waitFor(() => expect(byIdField()).toBeTruthy());
  expect(projectAction("open-project-by-id").disabled).toBe(true);
  expect(document.querySelector('input[name="project-name"]')).toBeNull();
  return http;
}

const registeredTask = { version: 1, provider: "MATRIX", network: "NONE" };
const sourceTask = { ...registeredTask, input: "SOURCE_SNAPSHOT", execution: "FIXED_PIPELINE",
  requiredActions: ["devops.pipeline.activate"], toolchainDigest: digest,
  limits: { stepTimeoutSeconds: 600, runTimeoutSeconds: 1200, cpuMillis: 2000, memoryBytes: 2147483648,
    writableBytes: 2147483648, processLimit: 256, maxLogBytes: 8388608 } };
const catalogItems = [
  { ...registeredTask, id: "CHECKOUT", input: "CHANGE", execution: "FETCH", network: "SOURCE_CONNECTION", output: "SOURCE_SNAPSHOT",
    modes: ["HEAD", "MERGE_CANDIDATE"], timeoutSeconds: 120, requiredActions: ["devops.pipeline.activate"] },
  { ...sourceTask, id: "GO_TEST", output: "TEST_RESULT" }, { ...sourceTask, id: "GO_VET", output: "VET_RESULT" },
  ...["PLAN_REVIEW", "PLAN_WINDOW", "PLAN_CHANGES"].map(id => ({ ...registeredTask, id, input: "RELEASE_PLAN",
    execution: "READ_ONLY", output: "REQUIREMENT_BLOCKERS", requiredActions: ["devops.project.read", "devops.requirement.read"] }))
].map((task, i) => ({ ...task, definitionDigest: "sha256:" + String(i + 1).repeat(64) }));
const sizeTask = {
  ...sourceTask, id: "SOURCE_FILE_SIZE", output: "FILE_SIZE_RESULT", execution: "REVIEWED_SCRIPT",
  definitionDigest: "sha256:" + "7".repeat(64), script: {
    interpreter: "/bin/sh", scriptDigest: "sha256:563d335264e7d02fb8146fb3553ac46154405daddce3b611db0f3d86a7ceffea",
    fileSets: ["ALL", "GO"], minKiB: 1, maxKiB: 524288, availability: "EXECUTABLE"
  }
};
const catalogPage = (projectId = "sales", scriptTasks?: unknown[]) => page(catalogItems, { projectId, scriptTasks });
const marketTask = (id: string) => document.querySelector<HTMLButtonElement>('button[data-task-id="' + id + '"][data-task-version="1"]')!;
const taskCount = () => document.querySelectorAll("button[data-task-id]").length;
async function visitMarket(replies: (Response | Promise<Response>)[] = [], scripts?: unknown[]) {
  const f = await openByIdPrompt([Response.json(projectRecord()), catalogPage("sales", scripts), ...replies]);
  enterProject("sales");
  await screen.findByRole("option", { name: "sales-service · sales" });
  expect(f).toHaveBeenCalledTimes(2);
  projectAction("task-market").focus();
  fireEvent.click(projectAction("task-market"));
  await waitFor(() => expect(taskCount()).toBe(6 + (scripts?.length ?? 0)));
  expect(f.mock.calls[2]![0]).toBe(installedRoutes.devops + "projects/sales/task-catalog");
  expect(f.mock.calls[2]![1]).toMatchObject({ method: "GET", headers: { Authorization: "Bearer browser" } });
  return f;
}


const sourceGraph = (vetFirst = false) => ({ nodes: [
  { task: { id: "GO_TEST", version: 1 }, needs: vetFirst ? ["GO_VET"] : [] },
  { task: { id: "GO_VET", version: 1 }, needs: [] }
] });
const checkout = { id: "CHECKOUT", version: 1, mode: "HEAD" };
const trialCheckout = { ...checkout, mode: "MERGE_CANDIDATE" };
const sourcePlan = (vetFirst = false, step = checkout) => ({
  checkout: step,
  resolvedTasks: catalogItems.slice(0, 3).map((task, i) => ({
    task, inputFrom: i === 0 ? "RUN_CHANGE" : "CHECKOUT", parameters: i === 0 ? { mode: step.mode } : {}
  })),
  scope: { tenantId: "tenant" }, projectId: "sales", toolchainImageDigest: digest, limits: sourceTask.limits, planDigest: digest,
  graph: sourceGraph(vetFirst), waves: vetFirst ? [["GO_VET"], ["GO_TEST"]] : [["GO_TEST", "GO_VET"]]
});
function sourcePipeline(resourceVersion: number, graph = false) {
  return {
    ...projectRecord(), kind: "Pipeline", projectId: "sales",
    metadata: { ...projectRecord().metadata, id: "dispatch", name: "Dispatch", resourceVersion },
    activeRevision: { id: "pipeline-revision-" + "c".repeat(48), revision: 2, contentDigest: digest },
    draft: {
      spec: { repositoryBindingId: "bound", triggerPolicy: "CHANGE", dependencyEgress: "NONE", reporterPolicy: "CHANGE_CHECK_V1",
        verificationProfile: graph ? "GO_1_26_OFFLINE_DAG_V1" : "GO_1_26_OFFLINE_V1",
        verificationGraph: graph ? sourceGraph() : undefined },
      contentDigest: graph ? "sha256:" + "b".repeat(64) : digest
    }
  };
}

it("edits graph dependencies both ways without Git or a pipeline and previews only on request", async () => {
  const f = await visitMarket([Response.json(sourcePlan(true)), refused()]);
  fireEvent.click(projectAction("verification-graph"));
  const editor = document.querySelector<HTMLTextAreaElement>('[name="graph-text"]')!;
  expect(projectAction("save-graph")).toBeNull();
  fireEvent.click(document.querySelector('[data-graph-order="testFirst"]')!);
  expect(projectAction("activate-graph")).toBeNull();
  expect(editor.value).toBe("GO_TEST@1\nGO_VET@1 <- GO_TEST");
  for (const text of ["GO_TEST@1", "GO_TEST@1\nGO_TEST@1", "GO_TEST@2\nGO_VET@1",
    "GO_VET@1\nGO_TEST@1 <- GO_TEST", "GO_TEST@1 <- GO_VET\nGO_VET@1 <- GO_TEST"]) {
    fireEvent.change(editor, { target: { value: text } });
    expect(projectAction("preview-graph").disabled).toBe(true);
    expect(document.querySelector("[data-graph-layout]")).toBeNull();
  }
  fireEvent.change(editor, { target: { value: "GO_VET@1\nGO_TEST@1<-GO_VET" } });
  expect(document.querySelector('[data-graph-wave="1"] [data-graph-task="GO_VET"]')).toBeTruthy();
  expect(f).toHaveBeenCalledTimes(3);
  fireEvent.click(projectAction("preview-graph"));
  await waitFor(() => expect(document.querySelector("[data-graph-plan=ready]")).toBeTruthy());
  expect(f.mock.calls[3]![0]).toBe(installedRoutes.devops + "projects/sales/verification-plan");
  expect(f.mock.calls[3]![1].method).toBe("POST");
  expect(f.mock.calls[3]![1].headers).not.toHaveProperty("Idempotency-Key");
  expect(JSON.parse(f.mock.calls[3]![1].body)).toEqual(sourceGraph(true));
  const resolved = [...document.querySelectorAll<HTMLDetailsElement>("details[data-resolved-task]")];
  expect(resolved.map(row => [row.dataset.resolvedTask, row.dataset.taskVersion, row.dataset.inputFrom])).toEqual([
    ["CHECKOUT", "1", "RUN_CHANGE"], ["GO_VET", "1", "CHECKOUT"], ["GO_TEST", "1", "CHECKOUT"]
  ]);
  resolved.forEach((row, index) => {
    fireEvent.click(row.querySelector("summary")!);
    const task = catalogItems.find(item => item.id === row.dataset.resolvedTask)!;
    expect(row.querySelector("[data-definition-digest]")?.textContent).toBe(task.definitionDigest);
    expect(row.textContent).toContain("devops.pipeline.activate");
    if (index === 0) expect(row.querySelector("[data-parameter=mode]")?.textContent).toContain("HEAD");
    else {
      expect(row.textContent).toContain("CHECKOUT");
      expect(row.textContent).toContain(digest);
      expect(row.textContent).toContain("8 MiB");
      expect(row.querySelector("[data-parameter]")).toBeNull();
    }
  });
  expect(f).toHaveBeenCalledTimes(4);
  fireEvent.click(document.querySelector('[data-graph-order="parallel"]')!);
  expect(document.querySelector("[data-graph-plan]")).toBeNull();
  fireEvent.click(projectAction("preview-graph"));
  await waitFor(() => expect(document.querySelector("[data-graph-error=denied]")).toBeTruthy());
  expect(document.querySelector("[data-graph-layout]")).toBeNull();
  fireEvent.click(projectAction("back"));
  expect(document.activeElement).toBe(projectAction("verification-graph"));
  expect(f).toHaveBeenCalledTimes(5);
});

it("rejects previews whose project, ordering, tasks or toolchain differ from the local graph", async () => {
  const f = await visitMarket([{ projectId: "other" }, { scope: { tenantId: "other" } }, { waves: sourcePlan(true).waves },
    { checkout: undefined }, { checkout: trialCheckout }, { checkout: { ...checkout, version: 2 } },
    { graph: sourceGraph(true) }, { toolchainImageDigest: "sha256:" + "d".repeat(64) },
    { limits: { ...sourceTask.limits, cpuMillis: 9999 } }].map(changes => Response.json({ ...sourcePlan(), ...changes })));
  fireEvent.click(projectAction("verification-graph"));
  for (let i = 0; i < 9; i++) {
    fireEvent.click(projectAction("preview-graph"));
    const alert = await screen.findByRole("alert");
    expect(alert.getAttribute("data-graph-error")).toBe(i < 2 ? "unavailable" : "definition");
    expect(document.querySelector("[data-graph-plan]")).toBeNull();
  }
  expect(f).toHaveBeenCalledTimes(12);
});

async function openSourceGraph(initial: ReturnType<typeof sourcePipeline>, plan: ReturnType<typeof sourcePlan>, ...replies: Response[]) {
  return openGraphTarget(initial, catalogPage(), Response.json(plan), ...replies);
}

async function openGraphTarget(initial: unknown, catalog: Response, ...replies: Response[]) {
  const f = await openByIdPrompt([Response.json(projectRecord()),
    page([{ id: "dispatch", name: "Dispatch", projectId: "sales" }]), catalog,
    Response.json(initial), ...replies]);
  enterProject("sales");
  await screen.findByRole("option", { name: "sales-service · sales" });
  fireEvent.click(document.querySelector('[data-retry-directory="pipelines"]')!);
  await waitFor(() => expect(document.querySelector('[data-directory="pipelines"][data-state="ready"]')).toBeTruthy());
  fireEvent.click(projectAction("task-market"));
  await waitFor(() => expect(projectAction("verification-graph")).toBeTruthy());
  fireEvent.click(projectAction("verification-graph"));
  fireEvent.change(document.querySelector('[name="graph-pipeline"]')!, { target: { value: "dispatch" } });
  await waitFor(() => expect(document.querySelector('[data-graph-version="3"]')).toBeTruthy());
  expect(projectAction("save-graph").disabled).toBe(true);
  return f;
}

it("chooses a readable run layout from the available panel width and the full number of columns", () => {
  expect(runGraphDensity(1166, 5)).toBe("regular");
  expect(runGraphDensity(930, 5)).toBe("compact");
  expect(runGraphDensity(930, 4)).toBe("regular");
  expect(runGraphDensity(1166, 8)).toBe("compact");
  expect(runGraphDensity(930, 8)).toBe("list");
  expect(runGraphDensity(298, 3)).toBe("list");
});

const selectCheck = (id: string) => fireEvent.click(document.querySelector(`[data-select-node="${id}"]`)!);
const needCheck = (id: string) => fireEvent.click(document.querySelector(`[name="node-needs"][value="${id}"]`)!);
const sizeLimit = () => document.querySelector<HTMLInputElement>('[name="max-file-kib"]')!;
const sizeNode = (nodeId = "script-1", fileSet = "ALL", maxFileKiB = 1024, needs: string[] = []) => ({
  nodeId, task: { id: "SOURCE_FILE_SIZE", version: 1 }, needs,
  script: { scriptDigest: sizeTask.script.scriptDigest, fileSet, maxFileKiB }
});
const resolvedSize = ({ nodeId, script }: ReturnType<typeof sizeNode>) => ({
  nodeId, task: sizeTask, inputFrom: "CHECKOUT", parameters: { fileSet: script.fileSet, maxFileKiB: script.maxFileKiB }
});
const sizePlan = () => ({
  ...sourcePlan(), graph: { nodes: [...sourceGraph().nodes, sizeNode()] },
  resolvedTasks: [...sourcePlan().resolvedTasks, resolvedSize(sizeNode())], waves: [["GO_TEST", "GO_VET", "script-1"]]
});

it("keeps every direct dependency clear of intervening job cards and column headings", () => {
  const job = (id: string, ...after: string[]) => ({ id, after });
  const first = job("CHECKOUT");
  const branches = [
    [first], [job("GO_VET", "CHECKOUT"), job("script-2", "CHECKOUT")],
    [job("script-1", "GO_VET", "script-2")], [job("GO_TEST", "GO_VET", "script-1", "script-2")]
  ];
  const dense = ["GO_VET", "script-4", "script-3", "script-2", "script-1", "GO_TEST"]
    .map((id, i, ids) => [job(id, ...(i ? ids.slice(0, i) : ["CHECKOUT"]))]);
  for (const groups of [branches, [[first], ...dense]]) {
    const { nodes, edges } = jobLayout({ columns: groups.map(jobs => ({ jobs })), dense: false });
    const expected = groups.flat().flatMap(j => j.after.map(from => [from, j.id]));
    expect(edges.map(e => [e.sourceNodeID, e.targetNodeID]).sort()).toEqual(expected.sort());
    const cards = nodes.filter(n => n.type !== "label").map(n => n.meta!.position!);
    const headingBottom = Math.max(...nodes.filter(n => n.type === "label").map(n => n.meta!.position!.y + 24));
    const group = (id: string) => groups.findIndex(jobs => jobs.some(j => j.id === id));
    const tracks = new Set<number>();
    for (const edge of edges) {
      if (group(edge.targetNodeID) === group(edge.sourceNodeID) + 1) continue;
      const y = edge.data.lane;
      expect(y).toBeGreaterThan(headingBottom);
      expect(cards.every(card => y < card.y || y > card.y + 38)).toBe(true);
      expect(tracks.has(y)).toBe(false);
      tracks.add(y);
    }
  }
});

it("previews repeated reviewed checks by instance, keeping their parameters and exact prerequisite sets separate", async () => {
  const first = sizeNode("script-1", "GO", 1, ["GO_VET", "script-2"]);
  const second = sizeNode("script-2", "ALL", 524288);
  const [test, vet] = sourceGraph().nodes;
  const graph = { mergeCandidate: true, nodes: [{ ...test, needs: ["GO_VET", "script-1", "script-2"] }, vet, first, second] };
  const plan = sourcePlan(false, trialCheckout);
  const f = await visitMarket([Response.json({ ...plan, graph,
    resolvedTasks: [...plan.resolvedTasks, resolvedSize(first), resolvedSize(second)],
    waves: [["GO_VET", "script-2"], ["script-1"], ["GO_TEST"]] }), refused()], [sizeTask]);
  fireEvent.click(marketTask(sizeTask.id));
  expect(document.querySelector("[data-script-digest]")?.textContent).toBe(sizeTask.script.scriptDigest);
  expect(document.querySelector("[data-task-detail]")?.textContent).toContain("/bin/sh");
  fireEvent.click(projectAction("arrange-script"));
  expect(document.querySelector("[data-script-node=script-1]")).toBeTruthy();
  expect(document.querySelector("textarea")).toBeNull();
  fireEvent.click(document.querySelector('input[name="merge-candidate"]')!);
  fireEvent.change(document.querySelector('[name="script-scope"]')!, { target: { value: "GO" } });
  fireEvent.change(sizeLimit(), { target: { value: "1" } });
  fireEvent.click(projectAction("add-script"));
  fireEvent.change(sizeLimit(), { target: { value: "524288" } });
  selectCheck("script-1");
  needCheck("script-2");
  needCheck("GO_VET");
  selectCheck("GO_TEST");
  needCheck("script-2");
  needCheck("GO_VET");
  needCheck("script-1");
  expect(f).toHaveBeenCalledTimes(3);
  fireEvent.click(projectAction("preview-graph"));
  await waitFor(() => expect(document.querySelector('[data-graph-plan=ready][data-script-plan=true]')).toBeTruthy());
  const [path, request] = f.mock.calls[3]!;
  expect(path).toBe(installedRoutes.devops + "projects/sales/verification-plan");
  expect(request.method).toBe("POST");
  expect(request.headers).not.toHaveProperty("Idempotency-Key");
  expect(JSON.parse(request.body)).toEqual(graph);
  const details = [...document.querySelectorAll<HTMLElement>("[data-resolved-node]")];
  expect(details.map(row => row.dataset.resolvedNode)).toEqual(["CHECKOUT", "GO_VET", "script-2", "script-1", "GO_TEST"]);
  expect(details[4]?.querySelector("[data-resolved-needs]")?.textContent).toBe("GO_VET + script-1 + script-2");
  let resize!: () => void;
  vi.stubGlobal("ResizeObserver", class {
    constructor(private notify: () => void) {}
    observe(el: Element) { if (el.querySelector("[data-compact-graph]")) resize = this.notify; }
    unobserve() {}
    disconnect() {}
  });
  fireEvent.click(projectAction("show-preview-graph"));
  const compact = document.querySelector("[data-compact-graph]")!;
  expect(compact.querySelectorAll("section")).toHaveLength(4);
  expect(compact.querySelector('[data-job="script-2"]')?.textContent).toContain("524288 KiB");
  expect(compact.querySelector('[data-job="GO_TEST"]')?.parentElement?.textContent).toContain("GO_VET + script-1 + script-2");
  Object.defineProperty(compact.parentElement, "clientWidth", { value: 1280 });
  act(() => resize());
  await act(() => vi.dynamicImportSettled());
  const selectJob = (id: string) => document.querySelector<HTMLButtonElement>(`button[data-job="${id}"]`);
  await waitFor(() => expect(selectJob("GO_TEST")).toBeTruthy());
  expect(document.querySelector("[data-selected-needs=GO_TEST] code")?.textContent).toBe("GO_VET + script-1 + script-2");
  fireEvent.click(selectJob("script-1")!);
  expect(document.querySelector("[data-selected-needs=script-1] code")?.textContent).toBe("GO_VET + script-2");
  fireEvent.click(selectJob("GO_VET")!);
  expect(document.querySelector("[data-selected-needs=GO_VET] code")?.textContent).toBe("CHECKOUT");
  expect(f).toHaveBeenCalledTimes(4);
  fireEvent.click(projectAction("show-preview-graph"));
  for (const [index, value] of ["524288 KiB", "1 KiB"].entries()) {
    const row = details[2 + index]!;
    fireEvent.click(row.querySelector("summary")!);
    expect(row.dataset.inputFrom).toBe("CHECKOUT");
    expect(row.querySelector("[data-parameter=maxFileKiB]")?.textContent).toBe(value);
    expect(row.querySelector("[data-script-digest]")?.textContent).toBe(sizeTask.script.scriptDigest);
    expect(row.querySelector("[data-definition-digest]")?.textContent).toBe(sizeTask.definitionDigest);
  }
  selectCheck("script-2");
  expect(document.querySelector("[data-graph-plan]")).toBeTruthy();
  fireEvent.click(projectAction("remove-script"));
  expect(document.querySelector("[data-graph-plan]")).toBeNull();
  fireEvent.click(projectAction("preview-graph"));
  await waitFor(() => expect(document.querySelector("[data-graph-error=denied]")).toBeTruthy());
  expect(document.querySelector("[data-graph-layout], [data-resolved-node]")).toBeNull();
  fireEvent.click(projectAction("back"));
  expect(document.activeElement).toBe(marketTask(sizeTask.id));
  expect(f).toHaveBeenCalledTimes(5);
});

it("limits the editor to four stable script IDs and rejects invalid values and cycles before sending", async () => {
  const f = await visitMarket([], [sizeTask]);
  fireEvent.click(projectAction("verification-graph"));
  for (let i = 1; i <= 4; i++) fireEvent.click(projectAction("add-script"));
  expect(projectAction("add-script").disabled).toBe(true);
  expect(document.querySelectorAll('[name="node-needs"]')).toHaveLength(5);
  expect(document.querySelector('[name="node-needs"][value="script-4"]')).toBeNull();
  for (const value of ["", "0", "-1", "1.1", "1e3", "524289", " 2", "2;"]) {
    fireEvent.change(sizeLimit(), { target: { value } });
    expect(projectAction("preview-graph").disabled).toBe(true);
  }
  fireEvent.change(sizeLimit(), { target: { value: "20" } });
  needCheck("script-1");
  selectCheck("script-1");
  needCheck("GO_TEST");
  selectCheck("GO_TEST");
  needCheck("script-4");
  expect(document.querySelector("[data-graph-error=cycle]")).toBeTruthy();
  expect(projectAction("preview-graph").disabled).toBe(true);
  selectCheck("script-1");
  fireEvent.click(projectAction("remove-script"));
  expect(document.querySelector("[data-graph-error=cycle]")).toBeNull();
  expect(document.querySelector('[data-select-node="script-1"]')).toBeNull();
  expect(sizeLimit().value).toBe("20");
  expect(projectAction("preview-graph").disabled).toBe(false);
  fireEvent.click(projectAction("add-script"));
  expect(document.querySelector("[data-script-node=script-1]")).toBeTruthy();
  selectCheck("script-4");
  expect(document.querySelector<HTMLInputElement>('[value="script-1"]')?.checked).toBe(false);
  expect(f).toHaveBeenCalledTimes(3);
});

it("requires an exact preview before saving script instances and rejects altered definitions, parameters and schedules", async () => {
  const plan = sizePlan();
  const item = resolvedSize(sizeNode());
  const changed = (partial: object) => ({ resolvedTasks: [...sourcePlan().resolvedTasks, { ...item, ...partial }] });
  const invalid = [
    { previewOnly: true }, { previewOnly: false }, { waves: [["script-1", "GO_TEST", "GO_VET"]] },
    ...[sizeNode("script-3"), sizeNode("script-1", "GO"), sizeNode("script-1", "ALL", 1), { ...sizeNode(), command: "text" },
      { ...sizeNode(), needs: ["GO_VET"] }].map(node => ({ graph: { nodes: [...sourceGraph().nodes, node] } })),
    changed({ nodeId: "script-2" }), changed({ task: { ...sizeTask, definitionDigest: digest } }),
    changed({ task: { ...sizeTask, script: { ...sizeTask.script, scriptDigest: digest } } }),
    changed({ inputFrom: "GO_TEST" }), changed({ parameters: { ...item.parameters, fileSet: "GO" } }),
    changed({ parameters: { ...item.parameters, maxFileKiB: 2 } }), changed({ parameters: { ...item.parameters, extra: true } })
  ];
  const f = await openGraphTarget(sourcePipeline(3, true), catalogPage("sales", [sizeTask]), Response.json(plan),
    ...invalid.map(change => Response.json({ ...plan, ...change })));
  expect(projectAction("activate-graph").disabled).toBe(false);
  fireEvent.click(projectAction("add-script"));
  fireEvent.click(projectAction("preview-graph"));
  await waitFor(() => expect(document.querySelector("[data-graph-plan=ready]")).toBeTruthy());
  expect(projectAction("activate-graph").disabled).toBe(true);
  expect(projectAction("save-graph").disabled).toBe(false);
  for (let i = 0; i < invalid.length; i++) {
    fireEvent.click(projectAction("preview-graph"));
    await waitFor(() => expect(document.querySelector("[data-graph-error=definition]")).toBeTruthy());
    expect(document.querySelector("[data-graph-plan], [data-resolved-task]")).toBeNull();
    expect(projectAction("save-graph").disabled).toBe(true);
    expect(projectAction("activate-graph").disabled).toBe(true);
  }
  needCheck("GO_TEST");
  selectCheck("GO_VET");
  needCheck("GO_TEST");
  selectCheck("script-1");
  fireEvent.click(projectAction("remove-script"));
  expect(document.querySelector("[data-graph-layout=testFirst]")).toBeTruthy();
  expect(projectAction("save-graph").disabled).toBe(true);
  expect(projectAction("activate-graph").disabled).toBe(true);
  expect(f.mock.calls.slice(5).every(([path]) => path.endsWith("/verification-plan"))).toBe(true);
});

it("keeps the six existing tasks when no reviewed scripts are offered", async () => {
  await visitMarket([], []);
  expect(marketTask(sizeTask.id)).toBeNull();
  fireEvent.click(projectAction("verification-graph"));
  expect(projectAction("add-script")).toBeNull();
});

it("invalidates a previously saveable preview when task definitions, sources or parameters no longer match the catalog", async () => {
  const plan = sourcePlan();
  const [fetchSource, test, vet] = plan.resolvedTasks;
  const invalid: unknown[] = [
    undefined, [], [fetchSource, vet, test], [fetchSource, test, test], [...plan.resolvedTasks, vet],
    [{ ...fetchSource, inputFrom: "CHECKOUT" }, test, vet],
    [{ ...fetchSource, parameters: { mode: "MERGE_CANDIDATE" } }, test, vet],
    [{ ...fetchSource, parameters: { mode: "HEAD", ref: "main" } }, test, vet],
    [fetchSource, { ...test, inputFrom: "GO_VET" }, vet],
    ...[null, [], { mode: "HEAD" }, { command: "test" }].map(parameters => [fetchSource, test, { ...vet, parameters }]),
    ...[{ version: 2 }, { definitionDigest: catalogItems[2]!.definitionDigest }, { input: "VET_RESULT" },
      { network: "SOURCE_CONNECTION" }, { requiredActions: [] }, { unexpected: true },
      { limits: { ...sourceTask.limits, stepTimeoutSeconds: 601 } },
      { toolchainDigest: "sha256:" + "b".repeat(64) }].map(change =>
      [fetchSource, { ...test, task: { ...test!.task, ...change } }, vet])
  ];
  const f = await openSourceGraph(sourcePipeline(3), plan,
    ...invalid.map(resolvedTasks => Response.json({ ...plan, resolvedTasks })));
  fireEvent.click(projectAction("preview-graph"));
  await waitFor(() => expect(projectAction("save-graph").disabled).toBe(false));
  for (let index = 0; index < invalid.length; index++) {
    fireEvent.click(projectAction("preview-graph"));
    expect(projectAction("save-graph").disabled).toBe(true);
    await waitFor(() => expect(document.querySelector("[data-graph-error=definition]")).toBeTruthy());
    expect(f).toHaveBeenCalledTimes(7 + index);
    expect(document.querySelector("[data-graph-plan], [data-resolved-task]")).toBeNull();
    expect(projectAction("save-graph").disabled).toBe(true);
  }
  expect(f.mock.calls.slice(5).every(([path]) => path.endsWith("/verification-plan"))).toBe(true);
});

it("requires preview of the exact trial input and rejects a head-only readback with unchanged dependencies", async () => {
  const trial = { ...sourceGraph(), mergeCandidate: true };
  const readback = sourcePipeline(4, true);
  readback.draft.contentDigest = digest;
  const stored = { ...readback, draft: { ...readback.draft, spec: { ...readback.draft.spec, verificationGraph: trial } } };
  const f = await openSourceGraph(sourcePipeline(3, true), { ...sourcePlan(false, trialCheckout), graph: trial }, Response.json(stored), Response.json(readback));
  fireEvent.click(document.querySelector('input[name="merge-candidate"]')!);
  expect(projectAction("activate-graph").disabled).toBe(true);
  expect(projectAction("save-graph").disabled).toBe(true);
  fireEvent.click(projectAction("preview-graph"));
  await waitFor(() => expect(document.querySelector("[data-graph-source=TRIAL]")).toBeTruthy());
  expect(document.querySelector("[data-parameter=mode]")?.textContent).toContain("MERGE_CANDIDATE");
  expect(JSON.parse(f.mock.calls[5]![1].body)).toEqual(trial);
  fireEvent.click(projectAction("save-graph"));
  fireEvent.click(document.querySelector('[data-confirm="save-graph"]')!);
  await waitFor(() => expect(document.querySelector("[data-graph-error]")).toBeTruthy());
  expect(JSON.parse(f.mock.calls[6]![1].body).draft.verificationGraph).toEqual(trial);
  expect(document.querySelector("[data-graph-saved]")).toBeNull();
});

it("keeps GitLab HEAD scope on preview and save and rejects a whole-repository readback", async () => {
  const sourceDirectory = "components/checkout";
  const scoped = (version: number, graph = false) => {
    const pipeline = sourcePipeline(version, graph);
    return { ...pipeline, draft: { ...pipeline.draft, spec: { ...pipeline.draft.spec, sourceDirectory } } };
  };
  const f = await openSourceGraph(scoped(3), sourcePlan(), Response.json(scoped(4, true)), Response.json(sourcePipeline(4, true)));
  expect(document.querySelector("[data-source-directory]")?.textContent).toContain(sourceDirectory);
  expect((document.querySelector('[name="merge-candidate"]') as HTMLInputElement).disabled).toBe(true);
  fireEvent.click(projectAction("preview-graph"));
  await waitFor(() => expect(projectAction("save-graph").disabled).toBe(false));
  fireEvent.click(projectAction("save-graph"));
  expect(document.querySelector("dialog [data-source-directory]")?.textContent).toContain(sourceDirectory);
  fireEvent.click(document.querySelector('[data-confirm="save-graph"]')!);
  await waitFor(() => expect(document.querySelector("[data-graph-error]")).toBeTruthy());
  expect(JSON.parse(f.mock.calls[6]![1].body).draft.sourceDirectory).toBe(sourceDirectory);
  expect(document.querySelector("[data-graph-saved]")).toBeNull();
});

async function editSourceGraph(...replies: Response[]) {
  const f = await openSourceGraph(sourcePipeline(3), sourcePlan(), ...replies);
  fireEvent.click(projectAction("preview-graph"));
  await waitFor(() => expect(projectAction("save-graph").disabled).toBe(false));
  fireEvent.click(projectAction("save-graph"));
  expect(f).toHaveBeenCalledTimes(6);
  fireEvent.click(document.querySelector('[data-confirm="save-graph"]')!);
  return f;
}

it("confirms a draft update and fixed-flow restore with exact versions and readbacks, without activating", async () => {
  const f = await editSourceGraph(...[4,4,5,5].map(n => Response.json(sourcePipeline(n, n === 4))));
  await waitFor(() => expect(document.querySelector('[data-graph-saved="4"]')).toBeTruthy());
  expect(projectAction("save-graph").disabled).toBe(true);
  fireEvent.click(projectAction("restore-fixed"));
  expect(f).toHaveBeenCalledTimes(8);
  fireEvent.click(document.querySelector('[data-confirm="restore-fixed"]')!);
  await waitFor(() => expect(document.querySelector('[data-graph-saved="5"]')).toBeTruthy());
  expect(projectAction("restore-fixed")).toBeNull();
  expect(document.querySelector("[data-graph-plan]")).toBeNull();
  for (const [index, version] of [[6, 3], [8, 4]] as const) {
    const [url, options] = f.mock.calls[index]!;
    expect(url).toBe(installedRoutes.devops + "pipelines/dispatch/draft");
    expect(options.method).toBe("PUT");
    expect(options.headers).toMatchObject({ "If-Match": '"' + version + '"', "Idempotency-Key": expect.any(String) });
    expect(JSON.parse(options.body)).toEqual({ draft: sourcePipeline(version + 1, version === 3).draft.spec });
    expect(f.mock.calls[index + 1]![0]).toBe(installedRoutes.devops + "pipelines/dispatch");
  }
  expect(f).toHaveBeenCalledTimes(10);
});

function sourceActivation(graph: boolean, resourceVersion = 5) {
  const ref = { id: "pipeline-revision-" + "d".repeat(48), revision: 3, contentDigest: "sha256:" + "e".repeat(64) };
  const pipeline = { ...sourcePipeline(resourceVersion, graph), activeRevision: ref };
  return { apiVersion: pipeline.apiVersion, kind: "PipelineActivation", pipeline, revision: {
    ...ref, apiVersion: pipeline.apiVersion, kind: "PipelineRevision", scope: pipeline.metadata.scope,
    projectId: pipeline.projectId, pipelineId: pipeline.metadata.id,
    spec: { ...pipeline.draft.spec, repositoryBindingDigest: digest, toolchainImageDigest: digest,
      executorProfile: "MATRIX_NATIVE_ISOLATED_V1", limits: sourceTask.limits,
      steps: [{ ordinal: 1, kind: "GO_TEST" }, { ordinal: 2, kind: "GO_VET" }] }
  } };
}

const savedDraft = (n: number) => [Response.json(sourcePipeline(n, n === 4)), Response.json(sourcePipeline(n, n === 4))];
const activate = () => fireEvent.click(projectAction("activate-graph"));
const confirmActivation = () => fireEvent.click(document.querySelector('[data-confirm="activate-graph"]')!);

function scriptPipeline(version: number, graph: unknown) {
  const pipeline = sourcePipeline(version, true);
  return { ...pipeline, draft: { ...pipeline.draft, spec: { ...pipeline.draft.spec, verificationGraph: graph } } };
}

it("saves only the compiled instances, verifies the draft and activates it explicitly with both required Go steps", async () => {
  const one = sizeNode("script-1", "GO", 8, ["script-2"]);
  const two = sizeNode("script-2", "ALL", 1024);
  const graph = { nodes: [...sourceGraph().nodes, one, two] };
  const plan = { ...sourcePlan(), graph, waves: [["GO_TEST", "GO_VET", "script-2"], ["script-1"]],
    resolvedTasks: [...sourcePlan().resolvedTasks, resolvedSize(one), resolvedSize(two)] };
  const saved = scriptPipeline(4, graph);
  const response = sourceActivation(true);
  const active = { ...response, pipeline: { ...response.pipeline, draft: saved.draft },
    revision: { ...response.revision, spec: { ...response.revision.spec, verificationGraph: graph } } };
  const f = await openGraphTarget(sourcePipeline(3), catalogPage("sales", [sizeTask]), Response.json(plan),
    Response.json(saved), Response.json(saved), Response.json(active, { status: 201 }), Response.json(active.pipeline));
  fireEvent.click(projectAction("add-script"));
  fireEvent.change(sizeLimit(), { target: { value: "8" } });
  fireEvent.change(document.querySelector('[name="script-scope"]')!, { target: { value: "GO" } });
  fireEvent.click(projectAction("add-script"));
  selectCheck("script-1");
  needCheck("script-2");
  expect(projectAction("save-graph").disabled).toBe(true);
  expect(projectAction("activate-graph").disabled).toBe(true);
  fireEvent.click(projectAction("preview-graph"));
  await waitFor(() => expect(projectAction("save-graph").disabled).toBe(false));
  fireEvent.click(projectAction("save-graph"));
  expect(document.querySelector("[data-confirm-node=script-1]")?.textContent).toContain("8 KiB");
  expect(document.querySelector("[data-confirm-node=script-1]")?.textContent).toContain("script-2");
  expect(f).toHaveBeenCalledTimes(6);
  fireEvent.click(document.querySelector('[data-confirm="save-graph"]')!);
  await waitFor(() => expect(document.querySelector('[data-graph-saved="4"]')).toBeTruthy());
  expect(JSON.parse(f.mock.calls[6]![1].body)).toEqual({ draft: saved.draft.spec });
  expect(f.mock.calls[6]![1].headers).toMatchObject({ "If-Match": '"3"', "Idempotency-Key": expect.any(String) });
  expect(projectAction("activate-graph").disabled).toBe(false);
  expect(projectAction("save-graph").disabled).toBe(true);
  fireEvent.change(sizeLimit(), { target: { value: "9" } });
  expect(projectAction("activate-graph").disabled).toBe(true);
  fireEvent.change(sizeLimit(), { target: { value: "8" } });
  activate();
  expect(document.querySelector("[data-confirm-node=script-2]")?.textContent).toContain("1024 KiB");
  expect(f).toHaveBeenCalledTimes(8);
  confirmActivation();
  await waitFor(() => expect(document.querySelector("[data-graph-activated]")).toBeTruthy());
  expect(f.mock.calls[8]![1].headers).toMatchObject({ "If-Match": '"4"', "Idempotency-Key": expect.any(String) });
  expect(f).toHaveBeenCalledTimes(10);
});

it("reopens a saved script after a removed slot without renumbering or accepting a changed activation graph", async () => {
  const graph = { nodes: [...sourceGraph().nodes, sizeNode("script-3", "GO", 128, ["GO_TEST"])] };
  const pipeline = scriptPipeline(3, graph);
  const forged = sourceActivation(true, 4);
  await openGraphTarget(pipeline, catalogPage("sales", [sizeTask]), Response.json(forged, { status: 201 }));
  expect(document.querySelector('[data-script-node="script-3"]')).toBeTruthy();
  expect(sizeLimit().value).toBe("128");
  expect(document.querySelector<HTMLInputElement>('[name=node-needs][value=GO_TEST]')?.checked).toBe(true);
  expect(document.querySelector('[name=graph-text]')).toBeNull();
  activate();
  confirmActivation();
  await waitFor(() => expect(document.querySelector("[data-graph-error]")).toBeTruthy());
  expect(document.querySelector("[data-graph-activated]")).toBeNull();
});

it.each([true, false])("confirms the exact saved profile and verifies its new revision (graph %s)", async graph => {
  const version = graph ? 4 : 5;
  const receipt = sourceActivation(graph, version + 1);
  const f = await editSourceGraph(...savedDraft(4), ...(graph ? [] : savedDraft(5)),
    Response.json(receipt, { status: 201 }), Response.json(receipt.pipeline));
  await waitFor(() => expect(document.querySelector('[data-graph-saved="4"]')).toBeTruthy());
  fireEvent.click(document.querySelector('[data-graph-order="testFirst"]')!);
  expect(projectAction("activate-graph").disabled).toBe(true);
  fireEvent.click(document.querySelector('[data-graph-order="parallel"]')!);
  if (!graph) {
    fireEvent.click(projectAction("restore-fixed"));
    fireEvent.click(document.querySelector('[data-confirm="restore-fixed"]')!);
    await waitFor(() => expect(document.querySelector('[data-graph-saved="5"]')).toBeTruthy());
  }
  const count = f.mock.calls.length;
  activate();
  const dialog = screen.getByRole("dialog");
  expect(dialog.textContent).toContain("bound");
  expect(dialog.textContent).toContain(graph ? "GO_TEST@1 + GO_VET@1" : "GO_TEST@1 → GO_VET@1");
  expect(f).toHaveBeenCalledTimes(count);
  confirmActivation();
  await waitFor(() => expect(document.querySelector('[data-graph-activated="3"]')).toBeTruthy());
  expect(projectAction("activate-graph")).toBeNull();
  expect(document.querySelector("[data-graph-saved]")).toBeNull();
  const [url, options] = f.mock.calls[count]!;
  expect(url).toBe(installedRoutes.devops + "pipelines/dispatch/activate");
  expect(options.method).toBe("POST");
  expect(options.body).toBeUndefined();
  expect(options.headers).toMatchObject({ "If-Match": '"' + version + '"', "Idempotency-Key": expect.any(String) });
  expect(f.mock.calls[count + 1]![0]).toBe(installedRoutes.devops + "pipelines/dispatch");
  expect(f).toHaveBeenCalledTimes(count + 2);
});

it.each(["forbidden", "conflict", "stale", "graph", "pipeline", "revision", "toolchain", "revoked", "readback", "down"])(
  "clears activation evidence without resubmitting after %s", async reason => {
    const receipt = sourceActivation(true);
    if (reason === "graph") receipt.revision.spec.verificationGraph = sourceGraph(true);
    if (reason === "pipeline") receipt.revision.pipelineId = "other";
    if (reason === "revision") receipt.revision.contentDigest = digest;
    if (reason === "toolchain") receipt.revision.spec.toolchainImageDigest = receipt.revision.contentDigest;
    const status = reason === "forbidden" ? 403 : reason === "conflict" ? 409 : reason === "stale" ? 412 : 201;
    const read = reason === "revoked" ? refused() : reason === "down" ? refused(503) : Response.json(sourcePipeline(5, true));
    const f = await editSourceGraph(...savedDraft(4), status === 201 ? Response.json(receipt, { status }) : refused(status), read);
    await waitFor(() => expect(document.querySelector('[data-graph-saved="4"]')).toBeTruthy());
    activate();
    confirmActivation();
    const failure = ["forbidden", "revoked"].includes(reason) ? "denied" :
      ["conflict", "stale", "readback"].includes(reason) ? "changed" : "uncertain";
    await waitFor(() => expect(document.querySelector("[data-graph-error=" + failure + "]")).toBeTruthy());
    expect(document.querySelector("[data-graph-saved],[data-graph-activated],[data-graph-version],[data-graph-plan]")).toBeNull();
    expect(f.mock.calls.filter(([url]) => url.endsWith("/activate"))).toHaveLength(1);
    expect(f).toHaveBeenCalledTimes(["revoked", "down", "readback"].includes(reason) ? 10 : 9);
  });

it.each([403,409,412,503,200])("withdraws draft and plan after write uncertainty or stale readback %i", async status => {
  const reply = sourcePipeline(4, true);
  const f = await editSourceGraph(...(status === 200 ? [Response.json(reply), Response.json({
    ...reply, activeRevision: { ...reply.activeRevision, revision: 3 }
  })] : [refused(status)]));
  const failure = status === 503 ? "uncertain" : status === 403 ? "denied" : "changed";
  await waitFor(() => expect(document.querySelector("[data-graph-error=" + failure + "]")).toBeTruthy());
  expect(document.querySelector("[data-graph-saved],[data-graph-version],[data-graph-plan]")).toBeNull();
  expect(f.mock.calls.filter(([, init]) => init.method === "PUT")).toHaveLength(1);
  expect(f).toHaveBeenCalledTimes(status === 200 ? 8 : 7);
});

it("opens the required checkout from the change filter without a connection and returns to the same task", async () => {
  const f = await visitMarket();
  chooseOption(await screen.findByRole("button", { name: filterName }), /合并请求|Merge request/);
  expect(taskCount()).toBe(1);
  fireEvent.click(marketTask("CHECKOUT"));
  const details = screen.getByRole("dialog").querySelector("[data-task-detail=CHECKOUT]")!;
  expect(details.textContent).toContain("120");
  expect(details.querySelector("[data-definition-digest]")?.textContent).toBe(catalogItems[0]!.definitionDigest);
  expect(details.textContent).toContain("devops.pipeline.activate");
  expect(projectAction("plan-check")).toBeNull();
  fireEvent.click(projectAction("arrange-checkout"));
  expect(document.querySelector("[data-checkout-mode=HEAD]")?.textContent).toContain("CHECKOUT@1");
  fireEvent.click(projectAction("back"));
  await waitFor(() => expect(document.activeElement).toBe(marketTask("CHECKOUT")));
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(taskCount()).toBe(1);
  expect(f).toHaveBeenCalledTimes(3);
});

it("browses only registered task versions on demand by exact project, with local input filters and focus return", async () => {
  const f = await visitMarket();
  const filter = await screen.findByRole("button", { name: filterName });
  chooseOption(filter, /源码快照|Source snapshot/);
  expect(taskCount()).toBe(2);
  const toggle = document.querySelector('[data-search-toggle="task-search"]')!;
  fireEvent.click(toggle);
  const field = screen.getByRole("searchbox");
  fireEvent.change(field, { target: { value: " go_test " } });
  expect(taskCount()).toBe(1);
  expect(marketTask("GO_TEST")).toBeTruthy();
  fireEvent.change(field, { target: { value: "CHECKOUT" } });
  expect(taskCount()).toBe(0);
  fireEvent.click(screen.getByRole("button", { name: /重置查询|Reset query/ }));
  expect(document.activeElement).toBe(field);
  fireEvent.click(toggle);
  expect(taskCount()).toBe(2);
  for (const id of ["GO_TEST", "GO_VET"]) {
    const button = marketTask(id);
    button.focus();
    fireEvent.click(button);
    const dialog = screen.getByRole("dialog");
    expect(dialog.querySelector("[data-task-detail]")?.getAttribute("data-task-detail")).toBe(id);
    expect(dialog.textContent).toContain("devops.pipeline.activate");
    expect(dialog.textContent).toContain(digest);
    expect(dialog.textContent).toContain("8 MiB");
    expect(projectAction("plan-check")).toBeNull();
    fireEvent(dialog, new Event("cancel", { cancelable: true }));
    expect(document.activeElement).toBe(button);
  }
  chooseOption(filter, /版本计划|Release plan/);
  expect(taskCount()).toBe(3);
  fireEvent.click(marketTask("PLAN_WINDOW"));
  const detail = screen.getByRole("dialog");
  expect(detail.textContent).toContain("devops.requirement.read");
  expect(detail.textContent).not.toContain(digest);
  fireEvent(detail, new Event("cancel", { cancelable: true }));
  chooseOption(filter, /全部类型|All types/);
  expect(taskCount()).toBe(6);
  fireEvent.click(projectAction("back"));
  expect(document.activeElement).toBe(projectAction("task-market"));
  expect(f).toHaveBeenCalledTimes(3);
});

it("clears task market data at refresh, denial and session expiry without background reloads", async () => {
  const pending = delayedDirectory();
  const f = await visitMarket([pending.promise, catalogPage(), refused(401)]);
  fireEvent.click(projectAction("refresh-task-market"));
  expect(document.querySelector("[data-search-toggle=task-search]:disabled")).toBeTruthy();
  expect(document.querySelector("[data-filter-toggle=input]:disabled")).toBeTruthy();
  expect(taskCount()).toBe(0);
  pending.resolve(refused());
  await screen.findByRole("alert");
  expect(document.querySelector("[data-filter-toggle=input]")).toBeNull();
  expect(taskCount()).toBe(0);
  fireEvent.click(projectAction("refresh-task-market"));
  await waitFor(() => expect(taskCount()).toBe(6));
  fireEvent.click(projectAction("refresh-task-market"));
  await waitFor(() => expect(expire).toHaveBeenCalledWith("browser"));
  expect(projectAction("task-market")).toBeNull();
  expect(document.querySelector("[data-task-market]")).toBeNull();
  expect(f).toHaveBeenCalledTimes(6);
});

it("opens the task market with no Git and drops stale reads across project changes in the combined console", async () => {
  const pending = delayedDirectory();
  const f = vi.fn().mockResolvedValueOnce(visibleProjects()).mockResolvedValueOnce(refused()).mockResolvedValueOnce(refused())
    .mockResolvedValueOnce(pending.promise).mockResolvedValueOnce(catalogPage("tools"));
  vi.stubGlobal("fetch", f);
  render(<LocaleProvider><DevOpsWorkspace tenant="tenant" credential="browser" git={false} zot={false} hosting={false}
    canProvision={false} salesClosed version="1.0" routes={{ devops: "/api/devops/v1/", hosting: "/api/paas/v1/" }} /></LocaleProvider>);
  await screen.findByRole("option", { name: /Sales/ });
  fireEvent.click(projectAction("task-market"));
  await waitFor(() => expect(f).toHaveBeenCalledTimes(4));
  fireEvent.click(projectAction("back"));
  expect(f.mock.calls[3]![1].signal.aborted).toBe(true);
  fireEvent.change(document.querySelector("select[name=project]")!, { target: { value: "tools" } });
  fireEvent.click(projectAction("task-market"));
  await waitFor(() => expect(taskCount()).toBe(6));
  await act(async () => { pending.resolve(refused(401)); await pending.promise; });
  expect(document.querySelector("[data-task-market=tools]")).toBeTruthy();
  expect(f.mock.calls[4]![0]).toBe("/api/devops/v1/projects/tools/task-catalog");
  expect(expire).not.toHaveBeenCalled();
});

it("rejects unverified scopes, task substitutions, expanded permissions and unsupported runtime limits", async () => {
  const f = vi.fn();
  vi.stubGlobal("fetch", f);
  for (const invalid of [page(catalogItems, { projectId: "sales", scope: { tenantId: "other" } }), catalogPage("tools"),
    catalogPage("sales", [sizeTask, sizeTask]), catalogPage("sales", [{ ...sizeTask, toolchainDigest: "sha256:" + "e".repeat(64) }]),
    ...[{ fileSets: ["ALL"] }, { interpreter: "/bin/bash" }, { command: "text" }, { minKiB: 0 }, { maxKiB: 524289 },
      { availability: "ENABLED" }, { scriptDigest: undefined }].map(change =>
        catalogPage("sales", [{ ...sizeTask, script: { ...sizeTask.script, ...change } }])),
    page(catalogItems.slice(1), { projectId: "sales" }), page([...catalogItems].reverse(), { projectId: "sales" }),
    ...[{ definitionDigest: undefined }, { network: "ANY" }, { modes: ["HEAD"] }, { timeoutSeconds: 300 }, { ref: "main" }, { limits: sourceTask.limits },
      { output: "VET_RESULT" }, { requiredActions: [] }].map(overrides =>
        page([{ ...catalogItems[0], ...overrides }, ...catalogItems.slice(1)], { projectId: "sales" })),
    ...[{ definitionDigest: "sha256:" + "A".repeat(64) }, { id: "GO_VET" }, { provider: "TEAM" }, { version: 2 }, { execution: "READ_ONLY" }, { output: "VET_RESULT" },
      { requiredActions: ["devops.pipeline.activate", "devops.project.create"] }, { network: "ANY" }, { toolchainDigest: "abc" },
      { limits: { ...sourceTask.limits, memoryBytes: 1 } }].map(overrides =>
        page([catalogItems[0], { ...catalogItems[1], ...overrides }, ...catalogItems.slice(2)], { projectId: "sales" })),
    ...[{ definitionDigest: "abc" }, { toolchainDigest: digest }, { limits: sourceTask.limits }, { requiredActions: ["devops.project.read"] }].map(overrides =>
      page([...catalogItems.slice(0, 5), { ...catalogItems[5], ...overrides }], { projectId: "sales" }))]) {
    f.mockResolvedValueOnce(invalid);
    await expect(taskCatalog(installedRoutes, "tenant", "sales", "browser", new AbortController().signal))
      .rejects.toThrow("INVALID_TASK_CATALOG");
  }
});

const checkWindow = { release: "checkout-二月", opensAt: "2020-02-20T00:00:00Z", closesAt: "2020-02-20T01:15:03Z" };
const taskResult = (id: string, failedIds: string[] = []) => ({ id, version: 1, status: failedIds.length ? "BLOCKED" : "PASSED", failedIds });
const checkScope = { scope: { tenantId: "tenant" }, projectId: "sales", ...checkWindow,
  policy: { version: 3, digest, limits: { maxRequirements: 10, maxWindowMinutes: 90 } } };
const precheck = { ...checkScope, inputDigest: digest, status: "PASSED",
  requirements: [{ id: "free-shipping", version: 2 }, { id: "winter", version: 4 }], checks: [taskResult("PLAN_WINDOW")] };
const checkField = (name: string) => document.querySelector<HTMLInputElement>('input[name="plan-' + name + '"]')!;
const tickTask = (id: string) => document.querySelector<HTMLInputElement>('input[name="check-task"][value="' + id + '"]')!;
const planResult = () => document.querySelector<HTMLElement>("[data-plan-check]");
const runCheck = () => fireEvent.click(projectAction("run-plan-check"));
function fillCheck() {
  fireEvent.change(checkField("release"), { target: { value: checkWindow.release } });
  fireEvent.change(checkField("opens-at"), { target: { value: checkWindow.opensAt.slice(0, 16) } });
  fireEvent.change(checkField("closes-at"), { target: { value: checkWindow.closesAt.slice(0, -1) } });
}
async function visitCheck(replies: (Response | Promise<Response>)[]) {
  const f = await visitMarket(replies);
  fireEvent.click(marketTask("PLAN_WINDOW"));
  fireEvent.click(projectAction("plan-check"));
  expect(document.activeElement).toBe(checkField("release"));
  expect(projectAction("run-plan-check").disabled).toBe(true);
  fillCheck();
  expect(f).toHaveBeenCalledTimes(3);
  return f;
}

const teamId = "team-" + "1".repeat(32);
const proposal = { id: teamId, version: 1, definitionDigest: digest, state: "PENDING", author: "editor", minimumPipelines: 2 };
const submittedTask = { scope: { tenantId: "tenant" }, projectId: "sales", name: "联调", id: teamId, revision: 1, action: "SUBMIT",
  actor: "editor", recordedAt: "2027-01-01T11:30:20.672Z", reason: "运费与包装", latest: proposal };
const activeVersion = { ...proposal, state: "ACTIVE" };
const approvedTask = { ...submittedTask, actor: "checker", revision: 2, latest: activeVersion, active: activeVersion,
  action: "APPROVE", reason: "核实范围" };
const teamPage = (...tasks: unknown[]) => page(tasks, { projectId: "sales" });
const teamCard = () => document.querySelector<HTMLButtonElement>("[data-team-task]")!;
const teamAction = (decision: string, confirm = false) =>
  document.querySelector<HTMLButtonElement>(`button[data-team-${confirm ? "confirm" : "action"}="${decision}"]`)!;
const teamInput = (name: string, value: string) =>
  fireEvent.change(document.querySelector<HTMLInputElement>(`input[name="${name}"]`)!, { target: { value } });

it("combines team task filters with the local keyword without changing the active check set", async () => {
  const otherId = "team-" + "2".repeat(32);
  const pending = { ...submittedTask, id: otherId, name: "预审", latest: { ...proposal, id: otherId } };
  const reads = await visitMarket([teamPage(approvedTask, pending), teamPage(approvedTask)]);
  fireEvent.click(projectAction("team-tasks"));
  await waitFor(() => expect(teamCard()).toBeTruthy());
  const filter = screen.getByRole("button", { name: filterName });
  chooseOption(filter, /待审|Pending/);
  expect(teamCard().dataset.teamTask).toBe(otherId);
  expect(projectAction("check-team-tasks")).toBeTruthy();
  fireEvent.click(document.querySelector('[data-search-toggle="team-task-search"]')!);
  fireEvent.change(screen.getByRole("searchbox"), { target: { value: "联调" } });
  expect(teamCard()).toBeNull();
  chooseOption(filter, /全部状态|All statuses/);
  expect(teamCard().dataset.teamTask).toBe(teamId);
  expect(reads).toHaveBeenCalledTimes(4);
  const add = projectAction("create-team-task");
  expect(add.disabled).toBe(false);
  fireEvent.click(projectAction("refresh-team-tasks"));
  expect(add.disabled).toBe(true);
  fireEvent.click(add);
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(teamCard()).toBeNull();
  expect(document.querySelector("[data-filter-toggle=task-state]:disabled")).toBeTruthy();
  expect((screen.getByRole("searchbox") as HTMLInputElement).disabled).toBe(true);
  await waitFor(() => expect(teamCard()?.dataset.teamTask).toBe(teamId));
  expect(projectAction("create-team-task")).toBe(add);
  expect(add.disabled).toBe(false);
  expect(document.querySelector("[data-filter-toggle=task-state]")).toBeNull();
  expect((screen.getByRole("searchbox") as HTMLInputElement).value).toBe("联调");
  fireEvent.click(screen.getByRole("button", { name: /返回任务市场|Back to task market/ }));
  expect(document.activeElement).toBe(projectAction("team-tasks"));
});

it("submits only project parameters, retries one unknown result with the same key and reads current membership", async () => {
  const f = await visitMarket([teamPage(), Response.json({}, { status: 503 }), Response.json(submittedTask), teamPage(submittedTask)]);
  fireEvent.click(projectAction("team-tasks"));
  await waitFor(() => expect(projectAction("create-team-task")).toBeTruthy());
  fireEvent.click(projectAction("create-team-task"));
  expect(teamAction("SUBMIT", true).disabled).toBe(true);
  teamInput("task-name", "联调");
  teamInput("task-reason", "运费与包装");
  teamInput("minimum-pipelines", "9");
  const minimum = document.querySelector<HTMLInputElement>('[name="minimum-pipelines"]')!;
  expect(minimum.required).toBe(true);
  expect(minimum.getAttribute("aria-invalid")).toBe("true");
  expect(document.getElementById(minimum.getAttribute("aria-describedby")!)?.getAttribute("role")).toBe("alert");
  expect(teamAction("SUBMIT", true).disabled).toBe(true);
  teamInput("minimum-pipelines", "2");
  expect(minimum.hasAttribute("aria-invalid")).toBe(false);
  expect(minimum.hasAttribute("aria-describedby")).toBe(false);
  fireEvent.click(teamAction("SUBMIT", true));
  await screen.findByRole("alert");
  fireEvent.click(teamAction("SUBMIT", true));
  await waitFor(() => expect(teamCard()?.dataset.taskState).toBe("PENDING"));
  expect(projectAction("check-team-tasks")).toBeNull();
  expect(f.mock.calls[3]![0]).toBe(installedRoutes.devops + "projects/sales/team-tasks");
  expect(f.mock.calls).toHaveLength(7);
  const command = f.mock.calls[4]![1]!;
  expect(JSON.parse(String(command.body))).toEqual({ action: "SUBMIT", expectedRevision: 0, minimumPipelines: 2, name: "联调", reason: "运费与包装" });
  expect(new Headers(command.headers).get("Idempotency-Key")).toBeTruthy();
  expect(f.mock.calls[5]![1]).toMatchObject({ headers: command.headers, body: command.body, method: "POST" });
  expect(f.mock.calls[6]![1]!.method).toBe("GET");
});

it("confirms the exact proposal, opens history read-only and clears the directory after a denied withdrawal", async () => {
  const f = await visitMarket([teamPage(submittedTask), Response.json(approvedTask), teamPage(approvedTask),
    Response.json(submittedTask), Response.json({}, { status: 403 })]);
  fireEvent.click(projectAction("team-tasks"));
  await waitFor(() => expect(teamCard()).toBeTruthy());
  fireEvent.click(teamCard());
  fireEvent.click(teamAction("APPROVE"));
  teamInput("task-reason", "核实范围");
  expect(f.mock.calls).toHaveLength(4);
  fireEvent.click(teamAction("APPROVE", true));
  await waitFor(() => expect(teamCard()?.dataset.taskState).toBe("ACTIVE"));
  expect(JSON.parse(String(f.mock.calls[4]![1]!.body))).toEqual({ expectedRevision: 1, id: teamId, action: "APPROVE",
    definitionDigest: digest, reason: "核实范围" });
  fireEvent.click(teamCard());
  fireEvent.click(projectAction("older-team-task"));
  await waitFor(() => expect(projectAction("current-team-task")).toBeTruthy());
  expect(f.mock.calls[6]![0]).toBe(installedRoutes.devops + "projects/sales/team-tasks?id=" + teamId + "&revision=1");
  expect(teamAction("APPROVE") || teamAction("REVOKE")).toBeNull();
  fireEvent.click(projectAction("current-team-task"));
  fireEvent.click(teamAction("REVOKE"));
  teamInput("task-reason", "停用");
  fireEvent.click(teamAction("REVOKE", true));
  await waitFor(() => expect(teamCard()).toBeNull());
  expect(document.querySelector("[data-team-revision]")).toBeNull();
  expect(f.mock.calls).toHaveLength(8);
});

it("pins the active version alongside official checks, rejects a different digest and invalidates a stale plan", async () => {
  const pin = { id: teamId, version: 1, definitionDigest: digest };
  const report = { ...precheck, checks: [taskResult("PLAN_WINDOW"), { ...taskResult(teamId), ...pin }] };
  const pending = { ...approvedTask, actor: "editor", revision: 3, action: "SUBMIT", latest: {
    ...proposal, version: 2, minimumPipelines: 4, definitionDigest: "sha256:" + "3".repeat(64) } };
  const f = await visitMarket([teamPage(pending), Response.json(report),
    Response.json({ ...report, checks: [report.checks[0], { ...report.checks[1], definitionDigest: pending.latest.definitionDigest }] }),
    Response.json({}, { status: 409 }), teamPage()]);
  fireEvent.click(projectAction("team-tasks"));
  await waitFor(() => expect(projectAction("check-team-tasks")).toBeTruthy());
  fireEvent.click(projectAction("check-team-tasks"));
  fillCheck();
  fireEvent.click(tickTask("PLAN_WINDOW"));
  runCheck();
  await waitFor(() => expect(planResult()?.dataset.planCheck).toBe("PASSED"));
  expect(planResult()?.textContent).toContain("联调");
  expect(JSON.parse(String(f.mock.calls[4]![1]!.body))).toEqual({ ...checkWindow, tasks: [{ id: "PLAN_WINDOW", version: 1 }], teamTasks: [pin] });
  runCheck();
  await screen.findByRole("alert");
  expect(planResult()).toBeNull();
  runCheck();
  await waitFor(() => expect(document.querySelector('[name="check-team-task"]')).toBeNull());
  expect(projectAction("run-plan-check")).toBeNull();
  expect(teamCard()).toBeNull();
  expect(screen.getByRole("alert").textContent).toContain("任务已变化");
  expect(f.mock.calls).toHaveLength(7);
  fireEvent.click(projectAction("refresh-team-tasks"));
  await waitFor(() => expect(projectAction("create-team-task")).toBeTruthy());
  expect(projectAction("check-team-tasks")).toBeNull();
  expect(f.mock.calls).toHaveLength(8);
});

it("allows team-only prechecks and removes both the selection and the project list on lost access", async () => {
  const f = await visitMarket([teamPage(approvedTask), Response.json({}, { status: 403 })]);
  fireEvent.click(projectAction("team-tasks"));
  await waitFor(() => expect(projectAction("check-team-tasks")).toBeTruthy());
  fireEvent.click(projectAction("check-team-tasks"));
  fillCheck();
  const checkbox = document.querySelector<HTMLInputElement>('[name="check-team-task"]')!;
  fireEvent.click(checkbox);
  expect(projectAction("run-plan-check").disabled).toBe(true);
  fireEvent.click(checkbox);
  runCheck();
  await screen.findByRole("alert");
  expect(teamCard()).toBeNull();
  expect(projectAction("run-plan-check")).toBeNull();
  expect(f.mock.calls).toHaveLength(5);
  expect(JSON.parse(String(f.mock.calls[4]![1]!.body))).toEqual({ ...checkWindow, tasks: [],
    teamTasks: [{ id: teamId, version: 1, definitionDigest: digest }] });
});

it("never offers a foreign team task or an unapproved version for execution", async () => {
  const f = await visitMarket([teamPage({ ...approvedTask, projectId: "another" }), teamPage({ ...approvedTask, active: proposal })]);
  fireEvent.click(projectAction("team-tasks"));
  await screen.findByRole("alert");
  expect(teamCard()).toBeNull();
  fireEvent.click(projectAction("refresh-team-tasks"));
  await screen.findByRole("alert");
  expect(projectAction("check-team-tasks")).toBeNull();
  expect(f.mock.calls).toHaveLength(5);
});

it("reports unresolved task evidence even when the selected plan predicate passed", async () => {
  await visitCheck([Response.json({ ...precheck, status: "BLOCKED", taskBlockers: ["winter"] })]);
  runCheck();
  await waitFor(() => expect(planResult()?.dataset.planCheck).toBe("BLOCKED"));
  expect(planResult()?.querySelector("[data-task-blocker]")?.textContent).toBe("winter");
  expect(planResult()?.querySelector("[data-check-status]")?.getAttribute("data-check-status")).toBe("PASSED");
});

it("runs only the selected plan checks, returning verified blockers and versions without Git or release commands", async () => {
  const blocked = { ...precheck, status: "BLOCKED",
    checks: [taskResult("PLAN_REVIEW", ["winter"]), taskResult("PLAN_WINDOW"), taskResult("PLAN_CHANGES", ["free-shipping", "winter"])] };
  const f = await visitCheck([Response.json(precheck), Response.json(blocked)]);
  expect(tickTask("PLAN_WINDOW").checked).toBe(true);
  expect(tickTask("PLAN_REVIEW").checked || tickTask("PLAN_CHANGES").checked).toBe(false);
  fireEvent.click(tickTask("PLAN_WINDOW"));
  expect(projectAction("run-plan-check").disabled).toBe(true);
  fireEvent.click(tickTask("PLAN_WINDOW"));
  runCheck();
  await waitFor(() => expect(planResult()?.dataset.planCheck).toBe("PASSED"));
  expect(planResult()?.textContent).toMatch(/1 \/ 3|1 of 3/);
  expect(planResult()?.querySelector("[data-check-policy='3']")).toBeTruthy();
  expect(planResult()?.textContent).toContain("winter · v4");
  expect(planResult()?.textContent).toContain(digest);
  expect(document.querySelectorAll("[data-check-task]")).toHaveLength(1);
  fireEvent.click(tickTask("PLAN_CHANGES"));
  expect(planResult()).toBeNull();
  fireEvent.click(tickTask("PLAN_REVIEW"));
  runCheck();
  await waitFor(() => expect(planResult()?.dataset.planCheck).toBe("BLOCKED"));
  const row = document.querySelector("[data-check-task=PLAN_CHANGES][data-check-status=BLOCKED]")!;
  expect([...row.querySelectorAll("[data-failed-id]")].map(node => node.textContent)).toEqual(["free-shipping", "winter"]);
  expect(document.querySelector("[data-check-task=PLAN_WINDOW][data-check-status=PASSED] [data-failed-id]")).toBeNull();
  expect(f.mock.calls.slice(3).map(([path, init]) => {
    expect(path).toBe(installedRoutes.devops + "projects/sales/plan-check");
    expect(init.method).toBe("POST");
    expect(new Headers(init.headers).has("Idempotency-Key")).toBe(false);
    expect(new Headers(init.headers).get("Authorization")).toBe("Bearer browser");
    return JSON.parse(init.body);
  })).toEqual([["PLAN_WINDOW"], ["PLAN_REVIEW", "PLAN_WINDOW", "PLAN_CHANGES"]].map(ids =>
    ({ ...checkWindow, tasks: ids.map(id => ({ id, version: 1 })) })));
  fireEvent.click(projectAction("task-details"));
  expect(planResult()).toBeNull();
  expect(document.activeElement).toBe(projectAction("plan-check"));
  fireEvent(screen.getByRole("dialog"), new Event("cancel", { cancelable: true }));
  for (const id of ["PLAN_REVIEW", "PLAN_CHANGES"]) {
    fireEvent.click(marketTask(id));
    fireEvent.click(projectAction("plan-check"));
    expect(tickTask(id).checked).toBe(true);
    expect(tickTask("PLAN_WINDOW").checked).toBe(false);
    fireEvent(screen.getByRole("dialog"), new Event("cancel", { cancelable: true }));
  }
  expect(f).toHaveBeenCalledTimes(5);
});

it("accepts historical and over-limit plan windows but never treats an empty or excessive plan as evaluated", async () => {
  const later = "2020-02-21T00:00:01Z";
  const empty = { ...checkScope, status: "EMPTY", requirements: [], checks: [] };
  const f = await visitCheck([Response.json(empty), Response.json({ ...empty, status: "LIMIT", closesAt: later })]);
  for (const release of [" bad", "bad ", "字".repeat(65)]) {
    fireEvent.change(checkField("release"), { target: { value: release } });
    expect(projectAction("run-plan-check").disabled).toBe(true);
  }
  fillCheck();
  for (const value of ["1999-12-31T00:00", checkWindow.opensAt.slice(0, 16), "2020-02-20T00:00:00.123"]) {
    fireEvent.change(checkField("closes-at"), { target: { value } });
    expect(projectAction("run-plan-check").disabled).toBe(true);
  }
  fillCheck();
  runCheck();
  await waitFor(() => expect(planResult()?.dataset.planCheck).toBe("EMPTY"));
  expect(document.querySelector("[data-check-task]")).toBeNull();
  fireEvent.change(checkField("closes-at"), { target: { value: later.slice(0, -1) } });
  expect(planResult()).toBeNull();
  runCheck();
  await waitFor(() => expect(planResult()?.dataset.planCheck).toBe("LIMIT"));
  expect(document.querySelector("[data-check-task]")).toBeNull();
  expect(planResult()?.textContent).not.toContain(digest);
  expect(JSON.parse(f.mock.calls[4]![1].body).closesAt).toBe(later);
});

it("cancels plan checks on edits and dismissal, ignores late results and clears the report on denial", async () => {
  const first = delayedDirectory(), last = delayedDirectory();
  const f = await visitCheck([first.promise, Response.json(precheck), refused(), refused(503), last.promise]);
  runCheck();
  await waitFor(() => expect(f).toHaveBeenCalledTimes(4));
  expect(projectAction("run-plan-check").disabled).toBe(true);
  expect(projectAction("run-plan-check").textContent).toMatch(/预检中|Checking/);
  fireEvent.change(checkField("opens-at"), { target: { value: "2020-02-20T00:01" } });
  expect(f.mock.calls[3]![1].signal.aborted).toBe(true);
  await act(async () => { first.resolve(Response.json(precheck)); await first.promise; });
  expect(planResult()).toBeNull();
  fillCheck();
  runCheck();
  await waitFor(() => {
    expect(planResult()).toBeTruthy();
    expect(screen.getByRole("dialog").contains(document.activeElement)).toBe(true);
    expect(document.activeElement?.contains(planResult())).toBe(true);
  });
  expect(projectAction("run-plan-check").textContent).toMatch(/重新预检|Run again/);
  fireEvent.change(checkField("release"), { target: { value: "changed" } });
  expect(planResult()).toBeNull();
  expect(projectAction("run-plan-check").textContent).toMatch(/开始预检|Run precheck/);
  fillCheck();
  for (const count of [6, 7]) {
    runCheck();
    await screen.findByRole("alert");
    expect(f).toHaveBeenCalledTimes(count);
    expect(screen.getByRole("dialog").textContent).not.toContain("free-shipping");
  }
  runCheck();
  await waitFor(() => expect(f).toHaveBeenCalledTimes(8));
  fireEvent(screen.getByRole("dialog"), new Event("cancel", { cancelable: true }));
  expect(f.mock.calls[7]![1].signal.aborted).toBe(true);
  await act(async () => { last.resolve(Response.json(precheck)); await last.promise; });
  expect(planResult()).toBeNull();
});

it("expires project access on a 401 during a plan check and removes previous requirement evidence", async () => {
  const f = await visitCheck([Response.json(precheck), refused(401)]);
  runCheck();
  await waitFor(() => expect(planResult()?.dataset.planCheck).toBe("PASSED"));
  runCheck();
  expect(planResult()).toBeNull();
  await waitFor(() => expect(expire).toHaveBeenCalledWith("browser"));
  expect(projectAction("task-market")).toBeNull();
  expect(document.querySelector("[data-task-market]")).toBeNull();
  expect(document.body.textContent).not.toContain("free-shipping");
  expect(f).toHaveBeenCalledTimes(5);
});

it("rejects plan checks outside the requested project, selection, policy, UTC window or requirement revisions", async () => {
  const f = vi.fn();
  vi.stubGlobal("fetch", f);
  const read = () => checkPlan({ devops: "/api/devops/v1/", hosting: "/api/paas/v1/" }, "tenant", "sales",
    "browser", checkWindow, ["PLAN_WINDOW"], new AbortController().signal);
  for (const changed of [{ scope: { tenantId: "else" } }, { projectId: "tools" }, { release: "new" },
    { closesAt: checkWindow.opensAt }, { opensAt: checkWindow.closesAt }, { inputDigest: undefined }, { status: "BLOCKED" },
    { status: "LIMIT", checks: [], requirements: [] }, { status: "EMPTY", inputDigest: undefined }, { status: "OTHER" },
    { checks: [] }, { checks: [taskResult("PLAN_REVIEW")] }, { checks: [{ ...taskResult("PLAN_WINDOW"), version: 2 }] },
    { checks: [taskResult("PLAN_WINDOW", ["winter"])] }, { requirements: [] }, { requirements: [...precheck.requirements].reverse() },
    { requirements: [{ id: "a", version: 0 }] }, { requirements: Array(21).fill(precheck.requirements[0]) },
    ...[["outside"], ["winter", "winter"], ["winter", "free-shipping"]].map(ids => ({
      status: "BLOCKED", checks: [taskResult("PLAN_WINDOW", ids)] })),
    ...[{ version: -1 }, { digest: "abc" }, { limits: { maxWindowMinutes: 60, maxRequirements: 10 } },
      { limits: { maxWindowMinutes: 90, maxRequirements: 1 } }, { limits: { maxWindowMinutes: 1441, maxRequirements: 21 } }]
      .map(change => ({ policy: { ...precheck.policy, ...change } }))]) {
    f.mockResolvedValueOnce(Response.json({ ...precheck, ...changed }));
    await expect(read()).rejects.toThrow("INVALID_PLAN_CHECK");
  }
  f.mockResolvedValueOnce(Response.json(precheck));
  expect(await read()).toEqual(precheck);
  expect(f.mock.calls.at(-1)?.[0]).toBe("/api/devops/v1/projects/sales/plan-check");
});

const repositoryPath = installedRoutes.devops + "projects/sales/repository-bindings";
const repoItem = (id = "git:east", connection = "gitea-east"): RepositoryBinding => ({
  apiVersion: "devops.matrix.xiak.com/v1", kind: "RepositoryBinding", projectId: "sales", contentDigest: digest,
  metadata: { ...projectRecord().metadata, id, name: "checkout" },
  spec: { sourceConnectionId: connection, externalRepositoryId: "42", repositoryPath: "shop/checkout", trustedDefaultBranch: "release/q4" },
  status: { health: "PENDING", reason: "CONFIGURATION_CHANGED", observedAt: "2027-01-26T02:03:03.120001Z" }
});
const repoPage = (items: unknown[], extra: object = {}) => page(items, { projectId: "sales",
  access: { discover: true, address: true, recheck: (items as RepositoryBinding[]).flatMap(item => item?.metadata?.id ? [item.metadata.id] : []) },
  ...extra });
const bindingRow = (id = "git:east") => document.querySelector<HTMLTableRowElement>('[data-repository-binding="' + id + '"]');
const repositoryError = () => document.querySelector("[data-project-repositories] [role=alert]");
async function visitRepositories(replies: (Response | Promise<Response>)[], closed = false) {
  const f = await openByIdPrompt([Response.json(projectRecord()), ...replies], closed);
  enterProject("sales");
  await screen.findByRole("option", { name: "sales-service · sales" });
  expect(f).toHaveBeenCalledTimes(2);
  projectAction("project-repositories").focus();
  fireEvent.click(projectAction("project-repositories"));
  await waitFor(() => expect(f).toHaveBeenCalledTimes(3));
  expect(f.mock.calls[2]![0]).toBe(repositoryPath);
  expect(f.mock.calls[2]![1]).toMatchObject({ method: "GET", headers: { Authorization: "Bearer browser" } });
  return f;
}

it("enters a repository's exact change history and drops only the binding filter on clear", async () => {
  const f = await visitRepositories([repoPage([repoItem()]), listPage([]), listPage([])]);
  await waitFor(() => expect(projectAction("repository-changes")).toBeTruthy());
  fireEvent.click(projectAction("repository-changes"));
  await waitFor(() => expect(projectAction("clear-repository")?.textContent).toContain("git:east"));
  const path = installedRoutes.devops + "projects/sales/changes";
  await waitFor(() => expect(f.mock.calls.map(call => call[0])).toContain(path + "?repositoryBindingId=git%3Aeast"));
  fireEvent.click(projectAction("clear-repository"));
  await waitFor(() => expect(f.mock.calls.map(call => call[0])).toContain(path));
  expect(projectAction("clear-repository")).toBeNull();
});

it("keeps opaque project repository IDs outside the managed executor number contract", async () => {
  const item = repoItem();
  item.spec.externalRepositoryId = "org:orders.002";
  vi.stubGlobal("fetch", vi.fn().mockResolvedValueOnce(repoPage([item])));
  const client = repositoryBindingsClient(installedRoutes, "tenant", "sales", "browser");
  const result = await client.list(undefined, new AbortController().signal);
  expect(result.items).toEqual([item]);
});

it("keeps first connection setup reachable from an empty authorized repository list", async () => {
  const f = await visitRepositories([repoPage([], { access: { discover: false, address: false, recheck: [] } }), repoPage([])]);
  await waitFor(() => expect(projectAction("view-connections")).toBeTruthy());
  expect(projectAction("add-repository")).toBeNull();
  fireEvent.click(projectAction("view-connections"));
  await waitFor(() => expect(projectAction("connection-setup")).toBeTruthy());
  fireEvent.click(projectAction("connection-setup"));
  await waitFor(() => expect(document.querySelector("[data-gitlab-connection]")).toBeTruthy());
  expect(document.querySelectorAll("[data-project-page=connections] [data-page-header]")).toHaveLength(1);
  expect(f.mock.calls.map(([, init]) => init?.method ?? "GET")).toEqual(["GET", "GET", "GET", "GET"]);
  expect(f.mock.calls[3]?.[0]).toBe(installedRoutes.devops + "projects/sales/repository-connections");
});

it("returns through one visible source without offering discovery or reusing its grants", async () => {
  const access = { discover: false, address: false, recheck: [] };
  const row = { id: "git:east", repositories: 1, ready: 0, unavailable: 0 };
  const item = repoItem("east", row.id);
  const connections = () => page([row], { projectId: "sales" });
  const f = await visitRepositories([
    repoPage([item], { access }), connections(),
    repoPage([item], { access, sourceConnectionId: row.id }), connections(), repoPage([item], { access })
  ]);
  await waitFor(() => expect(projectAction("view-connections")).toBeTruthy());
  fireEvent.click(projectAction("view-connections"));
  await waitFor(() => expect(projectAction("connection-repositories")).toBeTruthy());
  expect(projectAction("connection-access")).toBeNull();
  expect(projectAction("connection-setup")).toBeNull();
  fireEvent.click(projectAction("connection-repositories"));
  await waitFor(() => expect(bindingRow("east")).toBeTruthy());
  expect(f.mock.calls.at(-1)?.[0]).toBe(repositoryPath + "?sourceConnectionId=git%3Aeast");
  expect(projectAction("view-connections")).toBeNull();
  expect(projectAction("add-repository")).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: /返回.*代码源连接|Back to Source connections/i }));
  await waitFor(() => expect(projectAction("connection-repositories")).toBeTruthy());
  expect(document.activeElement).toBe(projectAction("connection-repositories"));
  fireEvent.click(screen.getByRole("button", { name: /返回代码仓库|Back to repositories/i }));
  await waitFor(() => expect(projectAction("view-connections")).toBeTruthy());
  expect(f.mock.calls.at(-1)?.[0]).toBe(repositoryPath);
  expect(f.mock.calls.every(([, init]) => (init?.method ?? "GET") === "GET")).toBe(true);
});

it("refuses a repository page without the exact requested source and matching rows", async () => {
  const client = repositoryBindingsClient(installedRoutes, "tenant", "sales", "browser");
  const f = vi.fn()
    .mockResolvedValueOnce(repoPage([repoItem()]))
    .mockResolvedValueOnce(repoPage([repoItem()], { sourceConnectionId: "west" }))
    .mockResolvedValueOnce(repoPage([repoItem()], { sourceConnectionId: "gitea-east" }));
  vi.stubGlobal("fetch", f);
  const signal = new AbortController().signal;
  await expect(client.list(undefined, signal, "gitea-east")).rejects.toThrow();
  await expect(client.list(undefined, signal, "west")).rejects.toThrow();
  await expect(client.list(undefined, signal)).rejects.toThrow();
  await expect(client.list(undefined, signal, "../")).rejects.toThrow();
  expect(f).toHaveBeenCalledTimes(3);
});

it("shows team discovery separately from personal URL entry and rechecks only permitted bindings", async () => {
  const items = [repoItem(), repoItem("git:west", "gitea-west")];
  const f = await visitRepositories([
    repoPage(items, { access: { discover: true, address: false, recheck: ["git:west"] } }),
    repoPage(items, { access: { discover: false, address: false, recheck: [] } })
  ]);
  await waitFor(() => expect(bindingRow("git:west")).toBeTruthy());
  expect(projectAction("add-repository")).toBeNull();
  expect(projectAction("browse-repositories")).toBeTruthy();
  expect(bindingRow()?.querySelector("[data-action=recheck-repository]")).toBeNull();
  expect(bindingRow("git:west")?.querySelector("[data-action=recheck-repository]")).toBeTruthy();
  fireEvent.click(projectAction("refresh-repositories"));
  await waitFor(() => expect(projectAction("view-connections")).toBeTruthy());
  expect(projectAction("add-repository")).toBeNull();
  expect(projectAction("browse-repositories")).toBeNull();
  expect(projectAction("recheck-repository")).toBeNull();
  expect(bindingRow("git:west")).toBeTruthy();
  expect(f).toHaveBeenCalledTimes(4);
});

it.each([undefined, { discover: false, address: true, recheck: [] },
  { discover: true, address: true, recheck: ["elsewhere"] },
  { discover: true, address: true, recheck: ["git:east", "git:east"] }
])("keeps only authorized repository data for unconfirmed actions %j", async access => {
  await visitRepositories([repoPage([repoItem()], { access })]);
  await waitFor(() => expect(bindingRow()).toBeTruthy());
  expect(projectAction("add-repository")).toBeNull();
  expect(projectAction("browse-repositories")).toBeNull();
  expect(projectAction("recheck-repository")).toBeNull();
});

it("distinguishes identical repository paths and remote IDs by connection, and only treats a recheck as accepted", async () => {
  const east = repoItem();
  const west = { ...repoItem("git:west", "gitea-west"), status: { ...east.status, health: "UNAVAILABLE", reason: "IDENTITY_MISMATCH" } };
  const updated = { ...east, metadata: { ...east.metadata, resourceVersion: 3 },
    status: { health: "READY", reason: "OBSERVED", observedAt: east.metadata.updatedAt } };
  const f = await visitRepositories([repoPage([east, west]), Response.json(east, { status: 202 }), repoPage([updated, west])]);
  await waitFor(() => expect(bindingRow("git:west")).toBeTruthy());
  expect(screen.getAllByText("shop/checkout")).toHaveLength(2);
  const back = screen.getByRole("button", { name: /返回项目工作台|Back to project workspace/ });
  expect(back.textContent).toMatch(/返回项目工作台|Back to project workspace/);
  expect(back.textContent).not.toContain("DevOps");
  expect(screen.getByRole("heading", { name: /代码仓库|Repositories/, level: 1 })).toBeTruthy();
  expect(bindingRow()?.textContent).toContain("gitea-east");
  expect(bindingRow("git:west")?.textContent).toContain("gitea-west");
  expect(bindingRow("git:west")?.textContent).toMatch(/身份与绑定不符|does not match/);
  expect(bindingRow()?.querySelector("time")?.dateTime).toBe(east.status.observedAt);
  expect(bindingRow()?.textContent).toContain("release/q4");
  fireEvent.click(projectAction("recheck-repository"));
  await waitFor(() => expect(bindingRow()?.querySelector("[data-recheck-state=accepted]")).toBeTruthy());
  expect(f.mock.calls[3]![0]).toBe(installedRoutes.devops + "repository-bindings/git%3Aeast/recheck");
  const request = f.mock.calls[3]![1];
  expect(request).toMatchObject({ method: "POST", headers: { "If-Match": '"2"', Authorization: "Bearer browser",
    "Idempotency-Key": expect.stringMatching(/^console-[0-9a-f]{32}$/) } });
  expect(request.body).toBeUndefined();
  expect(request.headers["Content-Type"]).toBeUndefined();
  expect(bindingRow()?.dataset.health).toBe("PENDING");
  expect(projectAction("recheck-repository").disabled).toBe(true);
  expect(f).toHaveBeenCalledTimes(4);
  fireEvent.click(projectAction("refresh-repositories"));
  await waitFor(() => expect(bindingRow()?.dataset.health).toBe("READY"));
  expect(bindingRow()?.querySelector("[data-recheck-state]")).toBeNull();
  expect(f.mock.calls[4]![0]).toBe(repositoryPath);
  expect(projectAction("back")).toBe(back);
  fireEvent.click(back);
  expect(document.querySelector<HTMLSelectElement>("select[name=project]")?.value).toBe("sales");
  expect(document.activeElement).toBe(projectAction("project-repositories"));
  expect(f).toHaveBeenCalledTimes(5);
});

it("keeps a lost recheck key for that revision only and purges the directory on revocation", async () => {
  const east = repoItem();
  const newer = { ...east, metadata: { ...east.metadata, resourceVersion: 4 } };
  const f = await visitRepositories([repoPage([east]), refused(503), repoPage([east]), Response.json(east, { status: 202 }),
    repoPage([newer]), refused()]);
  for (const status of ["uncertain", "accepted"]) {
    await waitFor(() => expect(bindingRow()).toBeTruthy());
    fireEvent.click(projectAction("recheck-repository"));
    await waitFor(() => expect(document.querySelector('[data-recheck-state="' + status + '"]')).toBeTruthy());
    fireEvent.click(projectAction("refresh-repositories"));
  }
  await waitFor(() => expect(bindingRow()).toBeTruthy());
  fireEvent.click(projectAction("recheck-repository"));
  await waitFor(() => expect(repositoryError()).toBeTruthy());
  const [a, b, c] = f.mock.calls.filter(call => call[1].method === "POST").map(call => call[1].headers);
  expect(a["Idempotency-Key"]).toBe(b["Idempotency-Key"]);
  expect(a["Idempotency-Key"]).not.toBe(c["Idempotency-Key"]);
  expect(c["If-Match"]).toBe('"4"');
  expect(bindingRow()).toBeNull();
  expect(screen.queryByText(east.spec.repositoryPath)).toBeNull();
});

it("paginates a repository window locally without losing an accepted recheck or skipping the next cursor", async () => {
  const items = Array.from({ length: 12 }, (_, i) => repoItem("git:east-" + (10 + i)));
  const f = await visitRepositories([repoPage(items, { nextAfter: "git:east-21" }),
    Response.json(items[0], { status: 202 }), repoPage([]), repoPage(items)]);
  await waitFor(() => expect(bindingRow("git:east-10")).toBeTruthy());
  const next = () => fireEvent.click(screen.getByRole("button", { name: /下一页|Next page/ }));
  const previous = () => fireEvent.click(screen.getByRole("button", { name: /上一页|Previous page/ }));
  fireEvent.click(projectAction("recheck-repository"));
  await waitFor(() => expect(bindingRow("git:east-10")?.querySelector("[data-recheck-state=accepted]")).toBeTruthy());
  next();
  expect(bindingRow("git:east-20")).toBeTruthy();
  expect(bindingRow("git:east-10")).toBeNull();
  previous();
  expect(projectAction("recheck-repository").disabled).toBe(true);
  expect(f).toHaveBeenCalledTimes(4);
  next();
  next();
  await screen.findByText(/暂无可查看的仓库|No visible repositories/);
  expect(f.mock.calls[4]?.[0]).toBe(repositoryPath + "?after=git%3Aeast-21");
  previous();
  await waitFor(() => expect(bindingRow("git:east-20")).toBeTruthy());
  expect(f.mock.calls[5]?.[0]).toBe(repositoryPath);
});

it("discards an invalid cursor without following it automatically and only retries the first page on request", async () => {
  const first = repoItem(), last = repoItem("git:west", "gitea-west");
  const f = await visitRepositories([repoPage([first], { nextAfter: first.metadata.id }), repoPage([last]),
    refused(409), repoPage([])]);
  await waitFor(() => expect(bindingRow()).toBeTruthy());
  fireEvent.click(await screen.findByRole("button", { name: /下一页|Next page/ }));
  await waitFor(() => expect(bindingRow("git:west")).toBeTruthy());
  expect(bindingRow()).toBeNull();
  fireEvent.click(projectAction("refresh-repositories"));
  await waitFor(() => expect(repositoryError()).toBeTruthy());
  expect(bindingRow("git:west")).toBeNull();
  expect(f.mock.calls.slice(3).map(([path]) => path)).toEqual(Array(2).fill(repositoryPath + "?after=git%3Aeast"));
  fireEvent.click(projectAction("refresh-repositories"));
  await screen.findByText(/暂无可查看的仓库|No visible repositories/);
  expect(f.mock.calls[5]![0]).toBe(repositoryPath);
  expect(f).toHaveBeenCalledTimes(6);
});

it("keeps the repository view independent of late optional reads, read-only after sale, and tied to the project", async () => {
  const optional = delayedDirectory(), stale = delayedDirectory();
  const f = vi.fn().mockResolvedValueOnce(visibleProjects()).mockResolvedValueOnce(optional.promise).mockResolvedValueOnce(refused())
    .mockResolvedValueOnce(repoPage([repoItem()])).mockResolvedValueOnce(stale.promise).mockResolvedValueOnce(repoPage([], { projectId: "tools" }));
  vi.stubGlobal("fetch", f);
  render(<LocaleProvider><DevOpsWorkspace tenant="tenant" credential="browser" git={false} zot={false} hosting={false}
    canProvision={false} salesClosed version="1.0" routes={{ devops: "/api/devops/v1/", hosting: "/api/paas/v1/" }} /></LocaleProvider>);
  await screen.findByRole("option", { name: /Sales/ });
  fireEvent.click(projectAction("project-repositories"));
  await waitFor(() => expect(bindingRow()).toBeTruthy());
  await act(async () => { optional.resolve(refused()); await optional.promise; });
  expect(bindingRow()).toBeTruthy();
  expect(projectAction("recheck-repository")).toBeNull();
  fireEvent.click(projectAction("refresh-repositories"));
  await waitFor(() => expect(f).toHaveBeenCalledTimes(5));
  fireEvent.click(projectAction("back"));
  expect(f.mock.calls[4]![1].signal.aborted).toBe(true);
  fireEvent.change(document.querySelector("select[name=project]")!, { target: { value: "tools" } });
  fireEvent.click(projectAction("project-repositories"));
  await screen.findByText(/暂无可查看的仓库|No visible repositories/);
  await act(async () => { stale.resolve(repoPage([repoItem()])); await stale.promise; });
  expect(bindingRow()).toBeNull();
  expect(f.mock.calls.slice(3).map(([path]) => path)).toEqual(["sales", "sales", "tools"]
    .map(name => "/api/devops/v1/projects/" + name + "/repository-bindings"));
});

it("refuses mismatched recheck receipts, clears on 403 and expires a 401 without leaving references", async () => {
  const f = await visitRepositories([repoPage([repoItem()]), Response.json(repoItem("git:other"), { status: 202 }),
    repoPage([repoItem()]), refused(), refused(401)]);
  await waitFor(() => expect(bindingRow()).toBeTruthy());
  fireEvent.click(projectAction("recheck-repository"));
  await waitFor(() => expect(repositoryError()?.textContent).toMatch(/重新核对|first page/));
  expect(bindingRow()).toBeNull();
  fireEvent.click(projectAction("refresh-repositories"));
  await waitFor(() => expect(bindingRow()).toBeTruthy());
  fireEvent.click(projectAction("refresh-repositories"));
  await waitFor(() => expect(repositoryError()).toBeTruthy());
  expect(bindingRow()).toBeNull();
  fireEvent.click(projectAction("refresh-repositories"));
  await waitFor(() => expect(expire).toHaveBeenCalledWith("browser"));
  expect(document.querySelector("[data-project-repositories]")).toBeNull();
  expect(projectAction("project-repositories")).toBeNull();
  expect(f).toHaveBeenCalledTimes(7);
});

const discoveryPage = {
  scope: { tenantId: "tenant" }, projectId: "sales", sourceConnectionId: "gitea-east", sourceConnectionVersion: 7,
  page: 1, hasMore: false, observedAt: "2027-01-26T02:03:03.120001Z",
  items: [repoItem().spec, { ...repoItem().spec, repositoryPath: "shop/shipping", externalRepositoryId: "43" }]
};
const selectedRepositories = () => Array.from(document.querySelectorAll<HTMLInputElement>('input[name="select-repository"]'));
const addedRepository = (index: number) => {
  const spec = discoveryPage.items[index]!;
  const item = repoItem("gitea-east-" + spec.externalRepositoryId);
  return { ...item, metadata: { ...item.metadata, name: item.metadata.id }, spec };
};
async function discoverById() {
  await waitFor(() => expect(projectAction("add-repository")).toBeTruthy());
  fireEvent.click(projectAction("browse-repositories"));
  expect(document.querySelector("[data-project-repositories] table")).toBeNull();
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(document.querySelector('[aria-current="step"]')).toBeTruthy();
  await waitFor(() => expect(projectAction("load-sources")).toBeTruthy());
  fireEvent.click(projectAction("toggle-source"));
  expect(document.activeElement).toBe(document.querySelector('input[name="source-connection-id"]'));
  fireEvent.change(document.querySelector('input[name="source-connection-id"]')!, { target: { value: "gitea-east" } });
  expect(projectAction("manage-gitlab")).toBeTruthy();
  fireEvent.click(projectAction("discover-repositories"));
}

it("discovers repositories by exact source and retries only the unconfirmed binding with the original intent", async () => {
  const first = addedRepository(0), second = addedRepository(1);
  const f = await visitRepositories([repoPage([]), refused(503), Response.json(discoveryPage), Response.json(first, { status: 201 }),
    Response.json({}, { status: 503 }), Response.json(second, { status: 201 }), repoPage([first, second])]);
  await discoverById();
  await waitFor(() => expect(selectedRepositories()).toHaveLength(2));
  expect(f.mock.calls[4]![0]).toBe(installedRoutes.devops + "projects/sales/source-connections/gitea-east/repositories?page=1");
  for (const field of selectedRepositories()) fireEvent.click(field);
  fireEvent.click(projectAction("review-repositories"));
  expect(document.querySelector('input[name="binding-id"]')).toBeNull();
  expect(projectAction("confirm-repositories").disabled).toBe(false);
  fireEvent.click(projectAction("advanced-options"));
  const ids = document.querySelectorAll<HTMLInputElement>('input[name="binding-id"]');
  fireEvent.change(ids[1]!, { target: { value: ids[0]!.value } });
  expect(projectAction("confirm-repositories").disabled).toBe(true);
  fireEvent.change(ids[1]!, { target: { value: second.metadata.id } });
  expect(f).toHaveBeenCalledTimes(5);
  fireEvent.click(projectAction("confirm-repositories"));
  await waitFor(() => expect(document.querySelector('[data-binding-result="uncertain"]')).toBeTruthy());
  expect(document.querySelectorAll('[data-binding-result="added"]')).toHaveLength(1);
  fireEvent.click(projectAction("confirm-repositories"));
  await waitFor(() => expect(document.querySelectorAll('[data-binding-result="added"]')).toHaveLength(2));
  expect(f).toHaveBeenCalledTimes(8);
  for (const [i, item] of [first, second, second].entries()) {
    const [url, options] = f.mock.calls[i + 5]!;
    expect(url).toBe(installedRoutes.devops + "repository-bindings");
    expect(options.method).toBe("POST");
    expect(JSON.parse(options.body)).toEqual({ id: item.metadata.id, name: item.metadata.id, projectId: "sales",
      spec: item.spec, sourceConnectionVersion: 7 });
  }
  const keys = f.mock.calls.slice(5).map(call => call[1].headers["Idempotency-Key"]);
  expect(keys[0]).toBeTruthy();
  expect(keys[0]).not.toBe(keys[1]);
  expect(keys[1]).toBe(keys[2]);
  fireEvent.click(projectAction("finish-repositories"));
  await waitFor(() => expect(bindingRow(second.metadata.id)).toBeTruthy());
  await waitFor(() => expect(document.activeElement).toBe(projectAction("browse-repositories")));
  expect(f).toHaveBeenCalledTimes(9);
  expect(f.mock.calls[8]![0]).toBe(repositoryPath);
});

const sourceDirectoryPath = installedRoutes.devops + "projects/sales/source-connections";
const sourceChoices = () => Array.from(document.querySelectorAll<HTMLInputElement>('input[type="radio"][name="repository-source"]'));
const sourceEast = { id: "gitea-east", name: "east", provider: "GIT" };
const sourceWest = { id: "gitea-west", name: "west", provider: "GIT" };
const teamSource = { id: "team-git", name: "team-git", provider: "GITLAB" };
function expectPickerStep(number: number) {
  const root = document.querySelector("[data-project-repositories]")!;
  expect(root.querySelectorAll("[data-page-header]")).toHaveLength(1);
  expect(root.querySelector("table")).toBeNull();
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(root.querySelector('[role="progressbar"]')?.getAttribute("aria-valuenow")).toBe(String(number));
  expect(root.querySelectorAll('nav [aria-current="step"]')).toHaveLength(1);
}
async function openPicker() {
  await waitFor(() => expect(projectAction("add-repository")?.disabled).toBe(false));
  fireEvent.click(projectAction("browse-repositories"));
  expectPickerStep(1);
  expect(screen.getByRole("heading", { name: /从连接选择仓库|Select from connections/, level: 1 })).toBeTruthy();
  expect(screen.queryByRole("heading", { name: /^(代码仓库|Repositories)$/ })).toBeNull();
}
const gitLabSpec = { adapterId: "source-adapter-gitlab-v1", endpointOrigin: "https://git.example:8443", fetchCredentialRef: "team-api" };
const gitLabConnection = {
  apiVersion: "devops.matrix.xiak.com/v1", kind: "SourceConnection", spec: gitLabSpec,
  metadata: { ...projectRecord("team-git", "team-git").metadata, resourceVersion: 1, updatedAt: "2027-01-26T01:02:03Z" },
  status: { health: "PENDING", reason: "CONFIGURATION_CHANGED", observedAt: "2027-01-26T01:02:03Z" }
};

const setupAccess = { scope: { tenantId: "tenant" }, projectId: "sales", sourceConnectionId: "team-git", canCreate: true };

it("never opens the credentials form with a denied, mismatched, or stale setup decision", async () => {
  const delayed = delayedDirectory();
  const f = await visitRepositories([repoPage([]), repoPage([]), refused(403),
    Response.json({ ...setupAccess, projectId: "another" }),
    Response.json({ ...setupAccess, sourceConnectionId: "other" }), delayed.promise, Response.json(setupAccess)]);
  await openPicker();
  await waitFor(() => expect(f).toHaveBeenCalledTimes(4));
  fireEvent.click(projectAction("connect-gitlab"));
  const field = document.querySelector<HTMLInputElement>('[name="gitlab-id"]')!;
  const setId = (value: string) => fireEvent.change(field, { target: { value } });
  const check = () => fireEvent.click(projectAction("check-connection-access"));
  const credentials = () => document.querySelector<HTMLInputElement>('[name="gitlab-ref"]');
  setId("team-git");
  for (const calls of [5, 6, 7]) {
    check();
    await waitFor(() => expect(f).toHaveBeenCalledTimes(calls));
    await waitFor(() => expect(repositoryError()).toBeTruthy());
    expect(credentials()).toBeNull();
    expect(projectAction("create-gitlab")).toBeNull();
  }
  check();
  await waitFor(() => expect(f).toHaveBeenCalledTimes(8));
  setId("different");
  await act(async () => delayed.resolve(Response.json(setupAccess)));
  expect(credentials()).toBeNull();
  setId("team-git");
  expect(credentials()).toBeNull();
  check();
  await waitFor(() => expect(credentials()).toBeTruthy());
  fireEvent.change(credentials()!, { target: { value: "private-reference" } });
  setId("different");
  expect(credentials()).toBeNull();
  expect(projectAction("create-gitlab")).toBeNull();
  expect(f.mock.calls.slice(4).every(([, init]) => init.method === "GET" && !init.body)).toBe(true);
});

async function openGitLab() {
  await openPicker();
  await waitFor(() => expect(screen.queryByText(/正在读取已授权的连接|Loading authorized connections/)).toBeNull());
  fireEvent.click(projectAction("connect-gitlab"));
  expectPickerStep(1);
  const change = (field: string, value: string) => fireEvent.change(
    document.querySelector<HTMLInputElement>('input[name="gitlab-' + field + '"]')!, { target: { value } });
  change("id", "team-git");
  expect(document.querySelector('[name="gitlab-ref"]')).toBeNull();
  fireEvent.click(projectAction("check-connection-access"));
  await waitFor(() => expect(projectAction("create-gitlab")).toBeTruthy());
  expect(document.activeElement).toBe(document.querySelector('[name="gitlab-origin"]'));
  change("ref", gitLabSpec.fetchCredentialRef);
  for (const invalid of ["http://git.example", "https://git.example/acme/api", "https://name@git.example", "https://localhost"]) {
    change("origin", invalid);
    expect(projectAction("create-gitlab").disabled).toBe(true);
  }
  change("origin", gitLabSpec.endpointOrigin + "/");
  change("ref", "glpat-invalid");
  expect(projectAction("create-gitlab").disabled).toBe(true);
  change("ref", gitLabSpec.fetchCredentialRef);
  expect(projectAction("create-gitlab").disabled).toBe(false);
  fireEvent.click(projectAction("create-gitlab"));
}

it("connects GitLab by reference and binds only the confirmed subgroup repository", async () => {
  const spec = { sourceConnectionId: "team-git", externalRepositoryId: "9007199254740993",
    repositoryPath: "shop/eu/shipping", trustedDefaultBranch: "release/stable" };
  const key = "team-git-" + spec.externalRepositoryId;
  const item = { ...repoItem(key), metadata: { ...repoItem(key).metadata, name: key }, spec };
  const f = await visitRepositories([repoPage([]), repoPage([]), Response.json(setupAccess), refused(503), Response.json(gitLabConnection, { status: 201 }),
    Response.json({ ...discoveryPage, sourceConnectionId: "team-git", items: [spec] }), Response.json(item, { status: 201 })]);
  await openGitLab();
  await waitFor(() => expect(repositoryError()).toBeTruthy());
  expect(f.mock.calls[4]![0]).toBe(sourceDirectoryPath + "/team-git/creation-access");
  expect(f.mock.calls[4]![1].method).toBe("GET");
  expect(f.mock.calls[5]![0]).toBe(installedRoutes.devops + "source-connections");
  expect(JSON.parse(f.mock.calls[5]![1].body)).toEqual({ id: "team-git", name: "team-git", spec: gitLabSpec });
  fireEvent.click(projectAction("create-gitlab"));
  await waitFor(() => expect(projectAction("discover-repositories")?.disabled).toBe(false));
  expectPickerStep(1);
  expect(sourceChoices().map(input => [input.value, input.checked])).toEqual([["team-git", true]]);
  expect(document.querySelector('[name="source-connection-id"]')).toBeNull();
  expect(projectAction("manage-gitlab")).toBeTruthy();
  expect(f.mock.calls[6]![1].headers["Idempotency-Key"]).toBe(f.mock.calls[5]![1].headers["Idempotency-Key"]);
  expect(f).toHaveBeenCalledTimes(7);
  fireEvent.click(projectAction("discover-repositories"));
  await waitFor(() => expect(selectedRepositories()).toHaveLength(1));
  expect(f.mock.calls[7]![0]).toBe(sourceDirectoryPath + "/team-git/repositories?page=1");
  fireEvent.click(selectedRepositories()[0]!);
  fireEvent.click(projectAction("review-repositories"));
  expect(f).toHaveBeenCalledTimes(8);
  expect(f.mock.calls.some(([path, options]) => path.endsWith("/repository-bindings") && options.method === "POST")).toBe(false);
  fireEvent.click(projectAction("confirm-repositories"));
  await waitFor(() => expect(document.querySelector('[data-binding-result="added"]')).toBeTruthy());
  expect(JSON.parse(f.mock.calls[8]![1].body)).toEqual({ id: key, name: key, projectId: "sales", sourceConnectionVersion: 7, spec });
});

it("rejects a different GitLab origin on creation and clears the form on lost permission", async () => {
  const f = await visitRepositories([repoPage([]), repoPage([sourceEast]), Response.json(setupAccess),
    Response.json({ ...gitLabConnection, spec: { ...gitLabSpec, endpointOrigin: "https://different.example" } }, { status: 201 }),
    refused(403)]);
  await openGitLab();
  await waitFor(() => expect(repositoryError()).toBeTruthy());
  expect(projectAction("discover-repositories")).toBeNull();
  fireEvent.click(projectAction("create-gitlab"));
  await waitFor(() => expect(document.querySelector("[data-gitlab-connection]")).toBeNull());
  expect(f).toHaveBeenCalledTimes(7);
  expect(document.body.textContent).not.toContain(gitLabSpec.fetchCredentialRef);
});

const accessButton = async (action: string) => {
  await waitFor(() => expect(projectAction(action)).toBeTruthy());
  fireEvent.click(projectAction(action));
};
const personalGitLab = { ...gitLabConnection, spec: { ...gitLabSpec, gitLabAccess: "PERSONAL", gitLabOAuthRef: "lab-public-app" } };
const gitLabPersonalView = (account: object) => Response.json({
  scope: discoveryPage.scope, projectId: "sales", sourceConnectionId: "team-git", endpointOrigin: gitLabSpec.endpointOrigin, account
});
const urlForRepository = "https://git.example:8443/shop/checkout.git";
const addressInput = () => document.querySelector<HTMLInputElement>('[name="repository-address"]')!;
const personalSource = { ...teamSource, personal: true };
const linkedGitLab = () => gitLabPersonalView({ status: "LINKED", userId: "17", username: "alice", expiresAt: 2020000000 });
const verifiedGitLab = () => Response.json({ ...discoveryPage, sourceConnectionId: teamSource.id,
  items: [repoItem("repo", teamSource.id).spec] });
function connectedGitLab() {
  const item = repoItem("team-git-42", teamSource.id);
  return { ...item, metadata: { ...item.metadata, name: item.metadata.id } };
}

async function enterAddress(url = urlForRepository) {
  await waitFor(() => expect(projectAction("add-repository")?.disabled).toBe(false));
  fireEvent.click(projectAction("add-repository"));
  expectPickerStep(1);
  expect(document.querySelector<HTMLInputElement>('input[name="repository-type"][value="GITLAB"]')!.checked).toBe(true);
  expect(document.querySelector('[name="source-connection-id"],[name="gitlab-ref"]')).toBeNull();
  fireEvent.change(addressInput(), { target: { value: url } });
}

it("connects a GitLab repository from an empty project using just its URL, then returns to the refreshed list", async () => {
  const item = connectedGitLab();
  const f = await visitRepositories([repoPage([]), repoPage([personalSource]), linkedGitLab(), verifiedGitLab(),
    Response.json(item, { status: 201 }), repoPage([item])]);
  await enterAddress();
  expect(f).toHaveBeenCalledTimes(3);
  fireEvent.click(projectAction("connect-repository"));
  await waitFor(() => expect(bindingRow(item.metadata.id)).toBeTruthy());
  expect(f.mock.calls.slice(3).map(([path]) => path)).toEqual([
    sourceDirectoryPath + "?origin=https%3A%2F%2Fgit.example%3A8443",
    sourceDirectoryPath + "/team-git/gitlab-account",
    sourceDirectoryPath + "/team-git/repositories", installedRoutes.devops + "repository-bindings", repositoryPath
  ]);
  expect(JSON.parse(f.mock.calls[5]![1].body)).toEqual({ endpointOrigin: gitLabSpec.endpointOrigin, provider: "GITLAB", repositoryPath: "shop/checkout" });
  expect(JSON.parse(f.mock.calls[6]![1].body)).toEqual({ id: item.metadata.id, name: item.metadata.id, projectId: "sales",
    sourceConnectionVersion: 7, spec: item.spec });
  expect(document.querySelector("[data-repository-address]")).toBeNull();
});

it.each([{ items: [] }, { items: [teamSource] }])("never substitutes a team account for an unavailable personal GitLab connection (%#)", async ({ items }) => {
  const f = await visitRepositories([repoPage([]), repoPage(items)]);
  await enterAddress();
  fireEvent.click(projectAction("connect-repository"));
  await waitFor(() => expect(repositoryError()?.textContent).toMatch(/个人接入|Personal access/));
  expect(addressInput().value).toBe(urlForRepository);
  expect(projectAction("connect-gitlab")).toBeNull();
  expect(f).toHaveBeenCalledTimes(4);
});

it("does not send credentials, a query, traversal or a revision URL to any repository service", async () => {
  const f = await visitRepositories([repoPage([])]);
  await enterAddress();
  for (const url of ["http://untrusted.example/a/repo", "https://user:example@git.example/a/b", urlForRepository + "?access=1",
    urlForRepository + "#test", urlForRepository + "/../another", urlForRepository + "/-/tree/main", "https://git.example/group%2Frepo"]) {
    fireEvent.change(addressInput(), { target: { value: url } });
    fireEvent.click(projectAction("connect-repository"));
    expect(document.activeElement).toBe(addressInput());
  }
  expect(f).toHaveBeenCalledTimes(3);
});

it("offers overlapping repository identities without picking one, invalidates stale choices and rejects a mismatched result", async () => {
  const f = await visitRepositories([repoPage([]), repoPage([sourceEast, personalSource], { nextAfter: teamSource.id }),
    repoPage([{ ...personalSource, id: "team-git-b" }]), repoPage([sourceEast]), Response.json({ ...discoveryPage, items: [discoveryPage.items[1]] })]);
  await enterAddress();
  fireEvent.click(projectAction("connect-repository"));
  await waitFor(() => expect(sourceChoices()).toHaveLength(2));
  expect(projectAction("connect-repository").disabled).toBe(true);
  fireEvent.click(sourceChoices()[0]!);
  fireEvent.click(document.querySelector('input[name="repository-type"][value="GIT"]')!);
  expect(sourceChoices()).toHaveLength(0);
  fireEvent.click(projectAction("connect-repository"));
  await waitFor(() => expect(repositoryError()).toBeTruthy());
  expect(f.mock.calls.at(-1)![0]).toBe(sourceDirectoryPath + "/gitea-east/repositories");
  expect(f).toHaveBeenCalledTimes(7);
});

it("retries only the original unconfirmed repository binding, then drops all evidence on denial", async () => {
  const f = await visitRepositories([repoPage([]), repoPage([personalSource]), linkedGitLab(), verifiedGitLab(), refused(503), refused()]);
  await enterAddress();
  fireEvent.click(projectAction("connect-repository"));
  await waitFor(() => expect(addressInput()?.readOnly).toBe(true));
  expect(projectAction("browse-repositories")).toBeNull();
  fireEvent.click(projectAction("connect-repository"));
  await waitFor(() => expect(addressInput()).toBeNull());
  expect(f.mock.calls[7]![1].headers["Idempotency-Key"]).toBe(f.mock.calls[6]![1].headers["Idempotency-Key"]);
  expect(f.mock.calls[7]![1].body).toBe(f.mock.calls[6]![1].body);
  expect(f).toHaveBeenCalledTimes(8);
  expect(document.body.textContent).not.toContain("shop/checkout");
});

it.each(["existing", "grant", "cancel"])("checks the personal GitLab grant for one repository URL (%s)", async scenario => {
  const state = "d".repeat(64);
  const close = vi.fn();
  let notify!: (code: string) => void;
  vi.stubGlobal("BroadcastChannel", class {
    onmessage?: (message: { data: { state: string; code: string } }) => void;
    close = close;
    constructor() { notify = code => this.onmessage?.({ data: { state, code } }); }
  });
  const linked = { status: "LINKED", userId: "17", username: "alice", expiresAt: 2020000000 };
  const item = connectedGitLab();
  const second = repoItem("team-git-43", teamSource.id);
  second.metadata.name = second.metadata.id;
  second.spec.externalRepositoryId = "43";
  second.spec.repositoryPath = "shop/docs";
  const f = await visitRepositories([repoPage([]), repoPage([personalSource]),
    ...(scenario === "existing" ? [] : [gitLabPersonalView({ status: "UNLINKED" }), gitLabPersonalView({ status: "AUTHORIZE",
      clientId: "public-gitlab-application", state, redirectUri: "https://console.example/console/gitlab-return/", challenge: "a".repeat(43) })]), gitLabPersonalView(linked),
    verifiedGitLab(), Response.json(item, { status: 201 }), repoPage([item]),
    ...(scenario === "grant" ? [repoPage([personalSource]), linkedGitLab(),
      Response.json({ ...discoveryPage, sourceConnectionId: teamSource.id, items: [second.spec] }),
      Response.json(second, { status: 201 }), repoPage([item, second])] : [])]);
  await enterAddress();
  vi.stubGlobal("location", new URL("https://console.example/console/"));
  fireEvent.click(projectAction("connect-repository"));
  if (scenario !== "existing") {
    await waitFor(() => {
      expect(document.querySelector('a[data-action="visit-gitlab"]')).toBeTruthy();
      expect(notify).toBeTypeOf("function");
    });
    expect(f).toHaveBeenCalledTimes(6);
    expect(document.querySelector("[data-gitlab-access] header")?.textContent).toContain("shop/checkout");
    if (scenario === "cancel") {
      fireEvent.click(projectAction("cancel-grant"));
      expect(addressInput().value).toBe(urlForRepository);
      expect(close).toHaveBeenCalled();
      return;
    }
    await act(async () => notify("grant".repeat(8)));
  }
  await waitFor(() => expect(bindingRow(item.metadata.id)).toBeTruthy());
  if (scenario === "grant") {
    await enterAddress("https://git.example:8443/shop/docs.git");
    fireEvent.click(projectAction("connect-repository"));
    await waitFor(() => expect(bindingRow(second.metadata.id)).toBeTruthy());
    expect(bindingRow(item.metadata.id)).toBeTruthy();
    expect(document.querySelector("[data-gitlab-account]")).toBeNull();
  }
  expect(f.mock.calls.filter(([path]) => path.endsWith("/gitlab-account")).map(([, r]) => JSON.parse(r.body).action))
    .toEqual(scenario === "existing" ? ["STATUS"] : ["STATUS", "AUTHORIZE", "EXCHANGE", "STATUS"]);
});

async function accessGitLab(responses: Response[]) {
  const f = await visitRepositories([repoPage([]), repoPage([teamSource]), ...responses]);
  await openPicker();
  await waitFor(() => expect(sourceChoices()).toHaveLength(1));
  fireEvent.click(sourceChoices()[0]!);
  await accessButton("manage-gitlab");
  await waitFor(() => expect(document.querySelector("[data-gitlab-access]")).toBeTruthy());
  expectPickerStep(1);
  return f;
}

it("saves GitLab personal access atomically and verifies the resulting team source before displaying it", async () => {
  const confirmed = { ...personalGitLab, metadata: { ...personalGitLab.metadata, resourceVersion: 2 } };
  const f = await accessGitLab([Response.json(gitLabConnection), Response.json(confirmed), Response.json(confirmed), Response.json(confirmed)]);
  await accessButton("manage-team");
  fireEvent.change(document.querySelector('[name="gitlab-policy"]')!, { target: { value: "PERSONAL" } });
  expect(projectAction("save-team").disabled).toBe(true);
  const app = document.querySelector('[name="gitlab-app"]')!;
  fireEvent.change(app, { target: { value: "team-api" } });
  expect(projectAction("save-team").disabled).toBe(true);
  fireEvent.change(app, { target: { value: "lab-public-app" } });
  await accessButton("save-team");
  expect(f.mock.calls.filter(([, init]) => init.method === "PUT")).toHaveLength(0);
  fireEvent.click(document.querySelector('[data-confirm="SAVE"]')!);
  await waitFor(() => expect(projectAction("grant-status")).toBeTruthy());
  const updates = f.mock.calls.filter(([, init]) => init.method === "PUT");
  expect(updates).toHaveLength(1);
  expect(updates[0]![1].headers["If-Match"]).toBe('"1"');
  expect(updates[0]![1].headers["Idempotency-Key"]).toBeTruthy();
  expect(JSON.parse(updates[0]![1].body)).toEqual({ spec: personalGitLab.spec });
  await accessButton("manage-team");
  expect(document.querySelector<HTMLInputElement>('[name="gitlab-app"]')?.readOnly).toBe(true);
});

it.each(["cancel", "approve"])("shows the signed-in Matrix account separately from GitLab before consent and handles %s", async decision => {
  const state = "c".repeat(64);
  const code = "grant".repeat(8);
  const close = vi.fn();
  let notify: (data: { state: string; code: string }) => void;
  vi.stubGlobal("BroadcastChannel", class {
    onmessage?: (message: { data: { state: string; code: string } }) => void;
    close = close;
    constructor() { notify = data => this.onmessage?.({ data }); }
  });
  const pending = { status: "AUTHORIZE", clientId: "public-gitlab-application", state,
    redirectUri: "https://console.example/console/gitlab-return/", challenge: "a".repeat(43) };
  const f = await accessGitLab([Response.json(personalGitLab), gitLabPersonalView({ status: "UNLINKED" }),
    gitLabPersonalView(pending), gitLabPersonalView({ status: "LINKED", userId: "17", username: "alice", expiresAt: 2020000000 })]);
  vi.stubGlobal("location", new URL("https://console.example/console/"));
  await accessButton("grant-status");
  await accessButton("begin-grant");
  const consent = () => document.querySelector<HTMLElement>('[data-gitlab-account="AUTHORIZE"]');
  await waitFor(() => {
    expect(consent()).toBeTruthy();
    expect(notify).toBeTypeOf("function");
  });
  const panel = consent()!;
  expect(panel.querySelector("[data-matrix-account] strong")?.textContent).toBe("matrix-member");
  expect(panel.querySelector("[data-matrix-account] [aria-hidden]")?.textContent).toBe("M");
  expect(panel.querySelector("[data-gitlab-pending] strong")?.textContent).toBe(new URL(gitLabSpec.endpointOrigin).host);
  expect(panel.textContent).toContain("sales");
  expect(panel.textContent).toContain("team-git");
  expect(panel.textContent).not.toContain("alice");
  expect(panel.textContent).not.toContain(gitLabSpec.fetchCredentialRef);
  expect(panel.textContent).toContain("read_api");
  expect(within(panel).getAllByRole("listitem")).toHaveLength(3);
  const link = within(panel).getByRole("link") as HTMLAnchorElement;
  const url = new URL(link.href);
  expect(url.origin).toBe(gitLabSpec.endpointOrigin);
  expect(url.searchParams.getAll("scope")).toEqual(["read_api"]);
  expect(url.searchParams.get("state")).toBe(state);
  expect(link.target).toBe("_blank");
  expect(link.relList.contains("noreferrer")).toBe(true);
  expect(link.relList.contains("noopener")).toBe(true);
  const commands = () => f.mock.calls.filter(([path]) => String(path).endsWith("/gitlab-account"))
    .map(([, init]) => JSON.parse(init.body));
  act(() => notify({ state: "d".repeat(64), code }));
  expect(commands()).toEqual([{ action: "STATUS" }, { action: "AUTHORIZE" }]);
  if (decision === "cancel") {
    fireEvent.click(projectAction("cancel-grant"));
    expect(consent()).toBeNull();
    expect(commands()).toHaveLength(2);
    expect(document.activeElement).toBe(document.querySelector("[data-gitlab-access]"));
  } else {
    act(() => notify({ state, code }));
    await waitFor(() => expect(document.querySelector("[data-gitlab-linked]")?.textContent).toContain("@alice"));
    expect(document.querySelector("[data-gitlab-linked] [aria-hidden]")?.textContent).toBe("A");
    expect(commands().at(-1)).toEqual({ action: "EXCHANGE", state, code });
    expect(consent()).toBeNull();
  }
  expect(close).toHaveBeenCalled();
});

it("limits GitLab account commands to the selected project and clears the account after revocation", async () => {
  const account = { status: "LINKED", userId: "9007199254740993", username: "member-alice", expiresAt: 2020000000 };
  const f = await accessGitLab([Response.json(personalGitLab), gitLabPersonalView(account), gitLabPersonalView({ status: "REVOKE_UNCONFIRMED" })]);
  await accessButton("grant-status");
  await waitFor(() => expect(document.body.textContent).toContain("@member-alice"));
  await accessButton("disconnect-gitlab");
  fireEvent.click(document.querySelector('[data-confirm="DISCONNECT"]')!);
  await waitFor(() => expect(document.querySelector('[data-gitlab-account="REVOKE_UNCONFIRMED"]')).toBeTruthy());
  expect(document.body.textContent).not.toContain("@member-alice");
  const changes = f.mock.calls.filter(([path]) => String(path).endsWith("/gitlab-account"));
  expect(changes.map(([path]) => path)).toEqual(Array(2).fill(installedRoutes.devops + "projects/sales/source-connections/team-git/gitlab-account"));
  expect(changes.map(([, init]) => JSON.parse(init.body))).toEqual([{ action: "STATUS" }, { action: "DISCONNECT" }]);
});

it("rejects mismatched projects and unrequested secret fields on GitLab account responses", async () => {
  const account = { status: "LINKED", userId: "8", username: "untrusted", expiresAt: 2020000000 };
  await accessGitLab([Response.json(personalGitLab), Response.json({
    scope: discoveryPage.scope, projectId: "wrong", sourceConnectionId: "team-git", endpointOrigin: gitLabSpec.endpointOrigin, account
  }), gitLabPersonalView({ ...account, accessToken: "never-display" }), refused(403)]);
  for (let i = 0; i < 2; i++) {
    await accessButton("grant-status");
    await waitFor(() => expect(projectAction("grant-status")?.disabled).toBe(false));
    expect(document.body.textContent).not.toContain("untrusted");
    expect(document.body.textContent).not.toContain("never-display");
  }
  await accessButton("grant-status");
  await waitFor(() => expect(document.querySelector("[data-gitlab-access]")).toBeNull());
});

it("offers sources to a single project reader without a delivery directory or remote read", async () => {
  const f = await visitRepositories([repoPage([]), repoPage([sourceEast, sourceWest]), Response.json(discoveryPage)]);
  expect(f).toHaveBeenCalledTimes(3);
  await openPicker();
  await waitFor(() => expect(sourceChoices().map(input => input.value)).toEqual([sourceEast.id, sourceWest.id]));
  expect(f.mock.calls[3]![0]).toBe(sourceDirectoryPath);
  expect(f.mock.calls[3]![1]).toMatchObject({ method: "GET", headers: { Authorization: "Bearer browser" } });
  expect(projectAction("discover-repositories").disabled).toBe(true);
  fireEvent.click(screen.getByText(sourceEast.name));
  expect(sourceChoices()[0]?.checked).toBe(true);
  expect(projectAction("manage-gitlab")).toBeNull();
  expect(f).toHaveBeenCalledTimes(4);
  fireEvent.click(projectAction("discover-repositories"));
  await waitFor(() => expect(selectedRepositories()).toHaveLength(2));
  expect(f.mock.calls[4]![0]).toBe(sourceDirectoryPath + "/gitea-east/repositories?page=1");
  expect(f).toHaveBeenCalledTimes(5);
});

it("keeps one repository editor heading in the console and restores the original list page and focus on return", async () => {
  const items = Array.from({ length: 12 }, (_, i) => repoItem("git:east-" + (10 + i)));
  const http = vi.fn().mockResolvedValueOnce(repoPage(items)).mockResolvedValueOnce(repoPage([sourceEast]));
  vi.stubGlobal("fetch", http);
  render(<LocaleProvider><ContentPage>
    <ContentPage.Header title="DevOps" moduleTitle="Repositories" />
    <ContentPage.Body>
      <ProjectRepositories routes={installedRoutes} tenant="tenant" credential="browser" project={{ id: "sales", name: "Sales" }}
        salesClosed={false} backLabel="Back to project" onConnections={vi.fn()} onBack={vi.fn()} onExpired={expire} />
    </ContentPage.Body>
  </ContentPage></LocaleProvider>);
  await waitFor(() => expect(bindingRow("git:east-10")).toBeTruthy());
  fireEvent.click(screen.getByRole("button", { name: /下一页|Next page/ }));
  expect(bindingRow("git:east-20")).toBeTruthy();
  await openPicker();
  await waitFor(() => expect(sourceChoices()).toHaveLength(1));
  expect(screen.getAllByRole("heading", { level: 1 })).toHaveLength(1);
  fireEvent.click(screen.getByRole("button", { name: /返回代码仓库|Back to repositories/ }));
  expect(bindingRow("git:east-20")).toBeTruthy();
  expect(bindingRow("git:east-10")).toBeNull();
  await waitFor(() => expect(document.activeElement).toBe(projectAction("browse-repositories")));
  expect(http).toHaveBeenCalledTimes(2);
});

it("uses the authorized provider for each connection option and revisits selections without issuing writes", async () => {
  const sources = () => repoPage([{ ...sourceEast, name: "gitlab-mirror" }, teamSource]);
  const f = await visitRepositories([repoPage([]), sources(), Response.json(discoveryPage), sources()]);
  await openPicker();
  await waitFor(() => expect(sourceChoices()).toHaveLength(2));
  const [git, gitLab] = sourceChoices();
  expect(git?.getAttribute("data-provider")).toBe("GIT");
  fireEvent.click(screen.getByText(teamSource.name));
  expect(gitLab?.checked).toBe(true);
  expect(projectAction("manage-gitlab")).toBeTruthy();
  fireEvent.click(screen.getByText("gitlab-mirror"));
  expect(git?.checked).toBe(true);
  expect(gitLab?.checked).toBe(false);
  expect(screen.getByText(sourceEast.id)).toBeTruthy();
  expect(projectAction("manage-gitlab")).toBeNull();
  expect(f).toHaveBeenCalledTimes(4);
  fireEvent.submit(git!.form!);
  await waitFor(() => expect(selectedRepositories()).toHaveLength(2));
  expectPickerStep(2);
  fireEvent.click(selectedRepositories()[1]!);
  fireEvent.click(projectAction("review-repositories"));
  expectPickerStep(3);
  expect(screen.getByText(discoveryPage.items[1]!.repositoryPath)).toBeTruthy();
  fireEvent.click(projectAction("edit-selection"));
  expectPickerStep(2);
  expect(selectedRepositories().map(input => input.checked)).toEqual([false, true]);
  expect(f).toHaveBeenCalledTimes(5);
  fireEvent.click(projectAction("change-source"));
  await waitFor(() => expect(sourceChoices()[0]?.checked).toBe(true));
  expectPickerStep(1);
  fireEvent.keyDown(sourceChoices()[0]!, { key: "Escape" });
  await waitFor(() => expect(document.activeElement).toBe(projectAction("browse-repositories")));
  expect(f).toHaveBeenCalledTimes(6);
  expect(f.mock.calls.slice(3).map(([, init]) => init.method)).toEqual(["GET", "GET", "GET"]);
});

it("distinguishes same-name repository connections before selection and cancels without discovery", async () => {
  const f = await visitRepositories([repoPage([repoItem()]), repoPage([
    { ...sourceEast, name: "shared" }, { ...teamSource, name: "shared" }
  ])]);
  await openPicker();
  await waitFor(() => expect(sourceChoices()).toHaveLength(2));
  expect(screen.getByText("shared · gitea-east")).toBeTruthy();
  fireEvent.click(screen.getByText("shared · team-git"));
  expect(screen.getByRole<HTMLInputElement>("radio", { name: /shared · team-git · GitLab/ }).checked).toBe(true);
  expect(projectAction("manage-gitlab")).toBeTruthy();
  fireEvent.click(projectAction("cancel-repositories"));
  await waitFor(() => expect(document.activeElement).toBe(projectAction("browse-repositories")));
  expect(bindingRow()).toBeTruthy();
  expect(f).toHaveBeenCalledTimes(4);
});

it("clears the selected connection while paging sources and restarts only on demand after a stale anchor", async () => {
  const first = () => repoPage([sourceEast], { nextAfter: sourceEast.id });
  const f = await visitRepositories([repoPage([]), first(), repoPage([sourceWest]), first(), refused(409), repoPage([])]);
  await openPicker();
  await waitFor(() => expect(sourceChoices()).toHaveLength(1));
  fireEvent.click(sourceChoices()[0]!);
  fireEvent.click(projectAction("next-sources"));
  expect(sourceChoices()).toHaveLength(0);
  await waitFor(() => expect(sourceChoices()[0]?.value).toBe(sourceWest.id));
  expect(sourceChoices()[0]?.checked).toBe(false);
  expect(projectAction("discover-repositories").disabled).toBe(true);
  fireEvent.click(projectAction("previous-sources"));
  await waitFor(() => expect(sourceChoices()[0]?.value).toBe(sourceEast.id));
  fireEvent.click(projectAction("next-sources"));
  await waitFor(() => expect(projectAction("load-sources")).toBeTruthy());
  expect(sourceChoices()).toHaveLength(0);
  expect(f).toHaveBeenCalledTimes(7);
  fireEvent.click(projectAction("load-sources"));
  await screen.findByText(/没有可选连接|No connections available/);
  expect(f.mock.calls.slice(3).map(([url]) => url)).toEqual(["", "?after=gitea-east", "", "?after=gitea-east", ""]
    .map(cursor => sourceDirectoryPath + cursor));
});

it("ignores a late source page after switching to ID and purges the project on access loss", async () => {
  const slow = delayedDirectory();
  const f = await visitRepositories([repoPage([repoItem()]), slow.promise, refused()]);
  await openPicker();
  await waitFor(() => expect(f).toHaveBeenCalledTimes(4));
  fireEvent.click(projectAction("toggle-source"));
  expect(f.mock.calls[3]![1].signal.aborted).toBe(true);
  await act(async () => { slow.resolve(repoPage([sourceEast])); await slow.promise; });
  expect(sourceChoices()).toHaveLength(0);
  expect(document.querySelector('input[name="source-connection-id"]')).toBeTruthy();
  fireEvent.click(projectAction("toggle-source"));
  await waitFor(() => expect(repositoryError()).toBeTruthy());
  expect(document.querySelector("[data-repository-picker]")).toBeNull();
  expect(bindingRow()).toBeNull();
  expect(f.mock.calls.slice(3).map(([url]) => url)).toEqual([sourceDirectoryPath, sourceDirectoryPath]);
});

it("rejects source pages from another project or tenant, hidden cursors, unknown providers and extra fields", async () => {
  const f = vi.fn();
  vi.stubGlobal("fetch", f);
  const client = repositoryBindingsClient(installedRoutes, "tenant", "sales", "browser");
  const { signal } = new AbortController();
  for (const patch of [
    { projectId: "other" }, { scope: { tenantId: "other" } }, { nextAfter: "not-visible" }, { items: null },
    { items: [sourceWest, sourceEast] }, { items: [sourceEast, sourceEast] }, { items: [{ ...sourceEast, id: "bad/path" }] },
    { items: [{ ...sourceEast, name: 5 }] }, { items: [{ ...sourceEast, projectId: "other" }] },
    { items: [{ id: sourceEast.id, name: sourceEast.name }] }, { items: [{ ...sourceEast, provider: "JIRA" }] },
    { items: [{ ...sourceEast, adapterId: "source-adapter-gitlab-v1" }] }, { items: [{ ...sourceEast, spec: {} }] },
    { items: [], nextAfter: "anchor" }
  ]) {
    f.mockResolvedValueOnce(repoPage([sourceEast], patch));
    await expect(client.sources(undefined, signal)).rejects.toThrow();
  }
  f.mockResolvedValueOnce(repoPage([sourceEast]));
  await expect(client.sources(sourceEast.id, signal)).rejects.toThrow();
});

it("clears the repository selection on pagination and drops the page on a withdrawn grant", async () => {
  const f = await visitRepositories([repoPage([repoItem()]), refused(503), Response.json({ ...discoveryPage, hasMore: true }),
    Response.json({ ...discoveryPage, page: 2, items: [] }), Response.json({}, { status: 403 })]);
  await discoverById();
  await waitFor(() => expect(selectedRepositories()).toHaveLength(2));
  fireEvent.click(selectedRepositories()[0]!);
  fireEvent.click(projectAction("next-repositories"));
  expect(selectedRepositories()).toHaveLength(0);
  await waitFor(() => expect(projectAction("previous-repositories")).toBeTruthy());
  expect(projectAction("review-repositories").disabled).toBe(true);
  fireEvent.click(projectAction("previous-repositories"));
  await waitFor(() => expect(repositoryError()).toBeTruthy());
  expect(bindingRow()).toBeNull();
  expect(document.querySelector("[data-repository-picker]")).toBeNull();
  expect(f.mock.calls.every(call => call[1].method !== "POST")).toBe(true);
});

it("keeps a conflict for manual review without silently replacing any binding", async () => {
  const f = await visitRepositories([repoPage([]), refused(503), Response.json(discoveryPage), Response.json({}, { status: 409 })]);
  await discoverById();
  await waitFor(() => expect(selectedRepositories()).toHaveLength(2));
  fireEvent.click(selectedRepositories()[0]!);
  fireEvent.click(projectAction("review-repositories"));
  fireEvent.click(projectAction("confirm-repositories"));
  await waitFor(() => expect(document.querySelector('[data-binding-result="conflict"]')).toBeTruthy());
  expect(projectAction("confirm-repositories")).toBeNull();
  expect(f).toHaveBeenCalledTimes(6);
});

it("rejects untrusted repository pages and mismatched creation receipts", async () => {
  const f = vi.fn();
  vi.stubGlobal("fetch", f);
  const client = repositoryBindingsClient(installedRoutes, "tenant", "sales", "browser");
  const { signal } = new AbortController();
  const spec = discoveryPage.items[0]!;
  for (const patch of [
    { scope: { tenantId: "other" } }, { projectId: "other" }, { page: 2 }, { sourceConnectionId: "other" },
    { sourceConnectionVersion: 0 }, { sourceConnectionVersion: 1.5 }, { hasMore: 1 }, { observedAt: "yesterday" },
    { items: null }, { items: [spec, spec] }, { items: [spec, { ...spec, externalRepositoryId: "11" }] },
    { items: [spec, { ...spec, repositoryPath: "shop/other" }] }, { items: [{ ...spec, sourceConnectionId: "other" }] },
    { items: [{ ...spec, trustedDefaultBranch: "../" }] }
  ]) {
    f.mockResolvedValueOnce(Response.json({ ...discoveryPage, ...patch }));
    await expect(client.discover("gitea-east", 1, signal)).rejects.toThrow();
  }
  const item = addedRepository(0);
  for (const changed of [{ ...item, projectId: "other" }, { ...item, spec: { ...spec, externalRepositoryId: "different" } },
    { ...item, metadata: { ...item.metadata, id: "different" } }]) {
    f.mockResolvedValueOnce(Response.json(changed, { status: 201 }));
    await expect(client.add(discoveryPage, spec, item.metadata.id, "key", signal)).rejects.toThrow();
  }
});

it("rejects cross-project, malformed and out-of-order repository evidence without consulting pipeline or source catalogs", async () => {
  const item = repoItem(), page = { scope: item.metadata.scope, projectId: "sales", items: [item] };
  const f = vi.fn();
  vi.stubGlobal("fetch", f);
  const client = repositoryBindingsClient(installedRoutes, "tenant", "sales", "browser");
  const { signal } = new AbortController();
  const invalid = [
    { scope: { tenantId: "other" } }, { projectId: "other" }, { items: null }, { nextAfter: "elsewhere" },
    { items: [], nextAfter: "invalid" }, { items: [item, item] }, { items: [repoItem("b"), repoItem("a")] },
    { items: Array.from({ length: 25 }, (_, n) => repoItem("x" + (100 + n))) }
  ];
  for (const patch of [
    { apiVersion: "other" }, { kind: "Pipeline" }, { projectId: "tools" }, { contentDigest: "invalid" },
    { metadata: { ...item.metadata, scope: { tenantId: "other" } } }, { metadata: { ...item.metadata, resourceVersion: 0 } },
    { metadata: { ...item.metadata, id: "../a" } }, { spec: { ...item.spec, sourceConnectionId: "" } },
    { spec: { ...item.spec, repositoryPath: "../checkout" } }, { spec: { ...item.spec, trustedDefaultBranch: "a//b" } },
    { status: { ...item.status, health: "READY" } }, { status: { ...item.status, observedAt: "2027-01-26T02:03:04.000001Z" } }
  ]) {
    f.mockResolvedValueOnce(Response.json({ ...page, items: [{ ...item, ...patch }] }));
    await expect(client.list(undefined, signal)).rejects.toThrow();
  }
  for (const patch of invalid) {
    f.mockResolvedValueOnce(Response.json({ ...page, ...patch }));
    await expect(client.list(undefined, signal)).rejects.toThrow();
  }
  f.mockResolvedValueOnce(Response.json(page));
  await expect(client.list(item.metadata.id, signal)).rejects.toThrow();
  for (const status of [200, 202]) {
    f.mockResolvedValueOnce(Response.json(status === 200 ? item : { ...item, metadata: { ...item.metadata, resourceVersion: 3 } }, { status }));
    await expect(client.recheck(item, "key", signal)).rejects.toThrow();
  }
});

it("opens only the exact project by ID, keeping requirements and policy accessible when neither directory is granted", async () => {
  const f = await openByIdPrompt([Response.json(projectRecord()), refused(), refused(),
    page([], { projectId: "sales" }), Response.json(defaultPolicy)]);
  for (const value of ["..", "a/../../sales", "sales?all", "sales ", "x".repeat(129)]) {
    fireEvent.change(byIdField(), { target: { value } });
    expect(projectAction("open-project-by-id").disabled).toBe(true);
  }
  expect(f).toHaveBeenCalledTimes(1);
  enterProject("sales");
  await screen.findByRole("option", { name: "sales-service · sales" });
  expect(f).toHaveBeenCalledTimes(2);
  expect(f.mock.calls[1]![1]).toMatchObject({ method: "GET", headers: { Authorization: "Bearer browser" } });
  expect(f.mock.calls[1]![1].body).toBeUndefined();
  expect(document.activeElement).toBe(document.querySelector("select[name=project]"));
  expect(screen.queryByRole("button", { name: /新建项目|New project/ })).toBeNull();
  for (const directory of ["source-connections", "pipelines"]) {
    fireEvent.click(document.querySelector('[data-retry-directory="' + directory + '"]')!);
    await waitFor(() => expect(document.querySelector('[data-directory="' + directory + '"][data-state=denied]')).toBeTruthy());
  }
  expect(projectAction("compose").disabled).toBe(false);
  expect(projectAction("software-releases").disabled).toBe(true);
  fireEvent.click(projectAction("requirements"));
  await waitFor(() => expect(document.querySelector("[data-project-requirements]")).toBeTruthy());
  expect(projectAction("new-requirement")).toBeNull();
  fireEvent.click(projectAction("back"));
  fireEvent.click(projectAction("plan-policy"));
  await policyReady(0);
  expect(f.mock.calls.map(([url]) => url.slice(installedRoutes.devops.length))).toEqual([
    "projects", "projects/sales", "source-connections", "pipelines", "projects/sales/requirements", "projects/sales/plan-policy"
  ]);
  expect(f.mock.calls.every(([, init]) => (init.method ?? "GET") === "GET")).toBe(true);
});

it("treats 403 and 404 identically and never creates a missing project on exact read or recheck", async () => {
  const f = await openByIdPrompt([refused(404), Response.json(projectRecord()), refused()]);
  enterProject("sales");
  const message = (await screen.findByText(/无法打开此项目|Unable to open this project/)).textContent!;
  expect(byIdField().value).toBe("");
  enterProject("sales");
  await screen.findByRole("option", { name: "sales-service · sales" });
  fireEvent.click(projectAction("recheck-project"));
  expect(screen.queryByText(/sales-service/)).toBeNull();
  await screen.findByText(message);
  expect(byIdField().value).toBe("");
  expect(projectAction("requirements")).toBeNull();
  expect(projectAction("plan-policy")).toBeNull();
  expect(f.mock.calls.slice(1).map(([url, init]) => [url, init.method])).toEqual(
    Array(3).fill([installedRoutes.devops + "projects/sales", "GET"]));
});

it("rejects inconsistent exact project identity, tenant, kind, name or version before exposing project tools", async () => {
  const record = projectRecord();
  const invalid = [{ ...record, kind: "Pipeline" }, { ...record, apiVersion: "devops.matrix.xiak.com/v2" },
    ...[{ id: "tools" }, { scope: { tenantId: "other" } }, { name: "Not DNS!" }, { name: "" },
      { resourceVersion: 0 }, { resourceVersion: Number.MAX_SAFE_INTEGER + 1 }].map(fields =>
      ({ ...record, metadata: { ...record.metadata, ...fields } }))];
  const f = await openByIdPrompt(invalid.map(item => Response.json(item)));
  for (let index = 0; index < invalid.length; index++) {
    enterProject("sales");
    await waitFor(() => expect(document.querySelector('[data-project-lookup="unavailable"]')).toBeTruthy());
    expect(screen.queryByText(/sales-service/)).toBeNull();
    expect(projectAction("requirements")).toBeNull();
    expect(byIdField().value).toBe("");
  }
  expect(f).toHaveBeenCalledTimes(invalid.length + 1);
});

it("aborts prior directory and project reads when switching ID, leaving and reopening during closed sales", async () => {
  const pipelines = delayedDirectory(), delayed = delayedDirectory();
  const key = "A:b.c_d-4";
  const f = await openByIdPrompt([Response.json(projectRecord()), pipelines.promise,
    Response.json(projectRecord(key, "checkout")), delayed.promise, refused(401)], true);
  enterProject("sales");
  await screen.findByRole("option", { name: "sales-service · sales" });
  fireEvent.click(document.querySelector("[data-retry-directory=pipelines]")!);
  fireEvent.click(projectAction("switch-project-id"));
  expect(document.activeElement).toBe(byIdField());
  enterProject(key);
  await screen.findByRole("option", { name: "checkout · " + key });
  expect(f.mock.calls[2]![1].signal.aborted).toBe(true);
  expect(f.mock.calls[3]![0]).toBe(installedRoutes.devops + "projects/" + key);
  await act(async () => pipelines.resolve(orders()));
  expect(screen.queryByText(/sales-service|Orders/)).toBeNull();
  expect(projectAction("compose").disabled).toBe(false);
  expect(projectAction("software-releases").disabled).toBe(true);
  fireEvent.click(projectAction("recheck-project"));
  expect(projectAction("requirements")).toBeNull();
  fireEvent.click(projectAction("leave-project"));
  expect(f.mock.calls[4]![1].signal.aborted).toBe(true);
  await act(async () => delayed.resolve(Response.json(projectRecord(key, "checkout"))));
  expect(screen.queryByText(/checkout/)).toBeNull();
  expect(byIdField().value).toBe("");
  enterProject(key);
  await waitFor(() => expect(expire).toHaveBeenCalledExactlyOnceWith("browser"));
  expect(byIdField()).toBeNull();
  expect(projectAction("requirements")).toBeNull();
});

it("supports an exact project read through the combined prefix and clears the scoped choice across accounts", async () => {
  const f = vi.fn().mockResolvedValueOnce(refused()).mockResolvedValueOnce(Response.json(projectRecord()))
    .mockResolvedValueOnce(refused()).mockResolvedValueOnce(refused(503));
  vi.stubGlobal("fetch", f);
  const show = (tenant: string) => <LocaleProvider><DevOpsWorkspace tenant={tenant} credential="browser"
    routes={{ devops: "/api/devops/v1/", hosting: "/api/paas/v1/" }} sessionId="session" git={false}
    zot={false} hosting={false} canProvision={false} salesClosed={false} version="1.0" /></LocaleProvider>;
  const ui = render(show("tenant"));
  await waitFor(() => expect(byIdField()).toBeTruthy());
  enterProject("sales");
  await screen.findByRole("option", { name: "sales-service · sales" });
  expect(f.mock.calls[1]![0]).toBe("/api/devops/v1/projects/sales");
  ui.rerender(show("another"));
  await waitFor(() => expect(byIdField()?.value).toBe(""));
  expect(screen.queryByText(/sales-service/)).toBeNull();
  expect(projectAction("plan-policy")).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: /刷新资源|Reload resources/ }));
  await waitFor(() => expect(document.querySelector("[data-project-directory=unavailable]")).toBeTruthy());
  expect(byIdField()).toBeNull();
  expect(f).toHaveBeenCalledTimes(4);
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
  await waitFor(() => expect(byIdField()).toBeTruthy());
  expect(document.querySelector('[name="project-name"]')).toBeNull();
  expect(screen.queryByRole("button", { name: /开通并创建项目|Enable and create project/ })).toBeNull();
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
      applicationRevisionId: "app-v2", components: [{ name: "web", replicas: 1 }, { name: "jobs", replicas: 1 }, { name: "sleeping", replicas: 0 }]
    }, status: { phase: "READY", observedGeneration: 2, observedApplicationRevisionId: "app-v2" } },
    { metadata: { id: "staging", scope, resourceVersion: 3 }, generation: 1, spec: {
      applicationRevisionId: "stock-v1", components: [{ name: "jobs", replicas: 1 }]
    }, status: { phase: "READY", observedGeneration: 1, observedApplicationRevisionId: "stock-v1" } }
  ])).mockResolvedValueOnce(Response.json({ metadata: { id: "app-v2", scope },
    spec: { applicationId: "orders-app", components: [{ name: "web" }, { name: "jobs" }, { name: "sleeping" }] } }))
    .mockResolvedValueOnce(Response.json({ metadata: { id: "stock-v1", scope },
      spec: { applicationId: "stock-app", components: [{ name: "jobs" }] } }));
  vi.stubGlobal("fetch", f);
  const section = (tab: "environments" | "pipelines") => <LocaleProvider><PipelineConsole key={tab} view={tab}
    tenant="tenant" credential="browser" routes={installedRoutes} salesClosed={false} canProvision canCreate hosting project="sales" onCreated={() => {}}
    directory={{ connections: [], pipelines: [{ name: "Order delivery", id: "orders", projectId: "sales" }], projects: [] }}
  /></LocaleProvider>;
  const screenView = render(section("pipelines"));
  fireEvent.click(screen.getByText("Order delivery"));
  await screen.findByText("team/orders", { selector: "strong" });
  screenView.rerender(section("environments"));
  await screen.findByText("live / web");
  expect(screen.queryByText(/sleeping/)).toBeNull();
  expect(screen.queryByText(artifact.id)).toBeNull();
  fireEvent.click(document.querySelector('[data-search-toggle="target-search"]')!);
  const field = screen.getByRole("searchbox");
  fireEvent.change(field, { target: { value: "JOB" } });
  expect(screen.queryByText("live / web")).toBeNull();
  expect(screen.getByText("live / jobs")).toBeTruthy();
  expect(screen.getByText("staging / jobs")).toBeTruthy();
  chooseOption(screen.getByRole("button", { name: filterName }), /orders-app/);
  expect(screen.queryByText("staging / jobs")).toBeNull();
  expect(screen.getByText("live / jobs")).toBeTruthy();
  fireEvent.change(field, { target: { value: "orders-app" } });
  expect(screen.getByText("live / web")).toBeTruthy();
  expect(screen.queryByText(/sleeping/)).toBeNull();
  expect(f.mock.calls.map(([url]) => url)).toEqual(["/api/platform/devops/v1/pipelines/orders/delivery?view=workbench",
    "/api/platform/paas/v1/deployments", "/api/platform/paas/v1/application-revisions/app-v2",
    "/api/platform/paas/v1/application-revisions/stock-v1"]);
});

const archiveRow = {
  pipelineId: "orders", repositoryBindingId: "checkout-bind", inputDigest: digest, runId,
  headCommit: candidate.headCommit, revisionDigest: digest, changeNumber: 23, checkState: "SUCCEEDED" as const,
  startedAt: observedAt, updatedAt: observedAt
};
const retryRow = { ...archiveRow, runId: replayId, replayOfRunId: runId, checkState: "FAILED" as const };
const archive = {
  scope: destination.scope, projectId: "sales", pipelineId: "orders", repositoryBindingId: archiveRow.repositoryBindingId,
  inputDigest: digest, target: slot.profile.target, flow: { ...paired.flows[1], startedAt: "2026-12-20T09:02:03+08:00",
    updatedAt: "2026-12-20T01:15:05Z" },
  delivery: { ...paired.deliveries[0], candidate: { ...candidate, inputDigest: digest },
    artifact: { ...artifact, input: { ...artifact.input, inputDigest: digest } } }
};
const failed = { ...archive, flow: { ...replay, checkState: "FAILED", reason: "CHECK_FAILED", stages: stages("FAILED") },
  delivery: undefined, target: undefined };
const listPage = (items: unknown[], nextAfter?: string) => page(items, { projectId: "sales", nextAfter });
const cursor = runId + "." + "1".repeat(64);
const changes = (sessionId = "same-session") => <LocaleProvider>
  <DevOpsWorkspace tenant="tenant" credential="browser" sessionId={sessionId}
    git zot hosting canProvision salesClosed={false} version="1.0" /></LocaleProvider>;
const changesButton = () => screen.findByRole("button", { name: /项目变更|Project changes/ });
function changesAPI(read: (path: string) => Response | Promise<Response>) {
  const f = vi.fn(async (url: string, options: RequestInit) => {
    expect(options.method ?? "GET").toBe("GET");
    const path = url.replace("/api/platform/devops/v1/", "");
    switch (path) {
      case "projects": return page([{ id: "sales", name: "Sales" }]);
      case "pipelines": return page([{ id: "orders", projectId: "sales", name: "Orders" }]);
      case "source-connections": return page([]);
      default: return read(path);
    }
  });
  vi.stubGlobal("fetch", f);
  return f;
}
const selectedRun = () => document.querySelector("section[data-flow-id]")?.getAttribute("data-flow-id");
const selectStage = (key: string) => fireEvent.click(document.querySelector('button[data-stage="' + key + '"]')!);
const reloadChanges = () => fireEvent.click(document.querySelector('[data-action="refresh-changes"]')!);

const linkedMR = "https://gitlab." + "long-host-label-".repeat(3) + "example.test/shop/checkout/-/merge_requests/23";
const linkedBinding = (id: string) => {
  const record = repoItem(id, "gitlab-team");
  const item = { ...record, status: { health: "READY", reason: "OBSERVED", observedAt: record.metadata.updatedAt } };
  const site = { bindingDigest: digest, repositoryBindingId: id, repositoryPath: item.spec.repositoryPath, origin: new URL(linkedMR).origin };
  return { item, site };
};
function pasteMR(input: HTMLElement, text: string) {
  fireEvent.paste(input, { clipboardData: { getData: () => text } });
}

it("resolves a pasted GitLab MR across authorized pages without storing or forwarding the address", async () => {
  const { item, site } = linkedBinding(archiveRow.repositoryBindingId);
  const calls = changesAPI(path => {
    if (path === "projects/sales/repository-bindings") return repoPage([repoItem("apple")], { nextAfter: "apple" });
    if (path.endsWith("repository-bindings?after=apple")) return repoPage([item], { gitLab: [site] });
    if (path.endsWith("/changes")) return listPage([archiveRow]);
    if (path.includes("/changes?")) {
      const query = new URLSearchParams(path.split("?")[1] ?? "");
      return page([archiveRow], { projectId: "sales", changeNumber: Number(query.get("changeNumber")), bindingDigest: query.get("bindingDigest") ?? undefined });
    }
    return Response.json(archive);
  });
  render(changes());
  fireEvent.click(await changesButton());
  await waitFor(() => expect(selectedRun()).toBe(runId));
  fireEvent.click(document.querySelector('[data-search-toggle="flow-search"]')!);
  const input = screen.getByRole("searchbox") as HTMLInputElement;
  expect(linkedMR.length).toBeGreaterThan(input.maxLength);
  pasteMR(input, linkedMR);
  expect(selectedRun()).toBeUndefined();
  await waitFor(() => expect(selectedRun()).toBe(runId));
  expect(input.value).toBe("!23");
  const run = document.querySelector("[data-run-id]")?.textContent;
  expect(run).toContain(archiveRow.headCommit.slice(0, 8));
  expect(run).not.toContain(archiveRow.repositoryBindingId);
  expect(run).toContain("MR !23");
  await waitFor(() => expect(document.querySelector("[data-flow-id]")?.textContent).toContain("MR !23"));
  expect(document.querySelector("[data-action=clear-repository]")?.textContent).toContain(archiveRow.repositoryBindingId);
  expect(calls.mock.calls.some(([url]) => url.endsWith("?repositoryBindingId=checkout-bind&bindingDigest=" + encodeURIComponent(digest) + "&changeNumber=23"))).toBe(true);
  expect(JSON.stringify(window.history.state)).not.toContain(site.origin);
  fireEvent.change(input, { target: { value: "MR !23" } });
  expect(document.querySelector("[data-action=clear-repository]")).toBeNull();
  await waitFor(() => expect(selectedRun()).toBe(runId));
  expect(calls.mock.calls.some(([url]) => url.endsWith("/changes?changeNumber=23"))).toBe(true);
  expect(document.querySelector("[data-run-id]")?.textContent).toContain("MR #23");
  expect(calls.mock.calls.every(([url]) => !url.includes("gitlab") && !url.includes("/merge_requests/"))).toBe(true);
});

it("rejects malformed, foreign and ambiguous GitLab MR links without a number-only fallback", async () => {
  const east = linkedBinding("a-east"), west = linkedBinding("b-west");
  const calls = changesAPI(path => path.endsWith("/repository-bindings") ?
    repoPage([east.item, west.item], { gitLab: [east.site, west.site] }) :
    path.endsWith("/changes") ? listPage([archiveRow]) : Response.json(archive));
  render(changes());
  fireEvent.click(await changesButton());
  await waitFor(() => expect(selectedRun()).toBe(runId));
  fireEvent.click(document.querySelector('[data-search-toggle="flow-search"]')!);
  const input = screen.getByRole("searchbox");
  const reads = calls.mock.calls.length;
  for (const value of [linkedMR + "?token=private", linkedMR + "#private", linkedMR.replace("gitlab.", "private@gitlab."),
    linkedMR.replace("shop", "other/../shop"), linkedMR + "00000000000000000", "!00023", "#9007199254740992"]) {
    if (value.startsWith("http")) pasteMR(input, value);
    else fireEvent.change(input, { target: { value } });
    expect(document.querySelector("[data-mr-error]")).toBeTruthy();
    expect(selectedRun()).toBeUndefined();
    expect(JSON.stringify(window.history.state)).not.toContain("private");
  }
  expect(calls.mock.calls.length).toBe(reads);
  pasteMR(input, linkedMR.replace("gitlab.", "other."));
  await screen.findByText(/没有可核对的仓库|No verifiable repository/);
  pasteMR(input, linkedMR);
  await screen.findByText(/多个仓库绑定|Multiple bindings/);
  expect(calls.mock.calls.slice(reads).every(([url]) => url.endsWith("/repository-bindings"))).toBe(true);
  expect(document.querySelector("[data-run-id]")).toBeNull();
});

it("discards a late GitLab MR lookup and rejects a wrong MR or binding digest in the page", async () => {
  const { item, site } = linkedBinding(archiveRow.repositoryBindingId);
  let finish!: (value: Response) => void;
  const late = new Promise<Response>(resolve => { finish = resolve; });
  let requests = 0;
  const calls = changesAPI(path => {
    if (path.endsWith("/repository-bindings")) return ++requests === 1 ? late : repoPage([item], { gitLab: [site] });
    if (path.endsWith("/changes")) return listPage([archiveRow]);
    if (path.includes("/changes?")) return page([archiveRow], {
      projectId: "sales", changeNumber: path.includes("changeNumber=24") ? 24 : 23
    });
    return Response.json(archive);
  });
  render(changes());
  fireEvent.click(await changesButton());
  await waitFor(() => expect(selectedRun()).toBe(runId));
  fireEvent.click(document.querySelector('[data-search-toggle="flow-search"]')!);
  const input = screen.getByRole("searchbox") as HTMLInputElement;
  pasteMR(input, linkedMR);
  await waitFor(() => expect(requests).toBe(1));
  fireEvent.change(input, { target: { value: "!24" } });
  await act(async () => finish(repoPage([item], { gitLab: [site] })));
  await screen.findByText(/无法确认交付结果|could not be verified/);
  expect(input.value).toBe("!24");
  expect(document.querySelector("[data-run-id]")).toBeNull();
  pasteMR(input, linkedMR);
  await screen.findByText(/无法确认交付结果|could not be verified/);
  expect(requests).toBe(2);
  expect(document.querySelector("[data-run-id]")).toBeNull();
  expect(calls.mock.calls.filter(([url]) => url.includes("/changes/"))).toHaveLength(1);
});

it("opens the exact archive directly from a task, keeps regular selections on demand, and clears output after revocation", async () => {
  let denied = false;
  const logPath = "runs/" + runId + "/logs?afterSequence=0";
  const fetcher = changesAPI(path => path.startsWith("projects/sales/changes?") ? listPage([archiveRow]) :
    path === logPath ? Response.json(chunks(0, 1).page) :
    denied ? Response.json({}, { status: 403 }) : Response.json(path === timingPath ? timing : timed));
  const back = vi.fn();
  const logView = (q: string, task: boolean) => <LocaleProvider>
    <ProjectChanges view="logs" tenant="tenant" routes={installedRoutes} credential="browser" fromTask={task}
      directory={{ projects: [{ id: "sales", name: "Sales" }], connections: [], pipelines: [{ id: "orders", projectId: "sales", name: "Orders" }] }}
      backLabel="Back to task" onBack={back} onExpired={vi.fn()} onRelated={vi.fn()} visit={vi.fn()}
      location={{ project: "sales", mode: "changes", filters: { q, status: "", pipelineId: "orders" }, cursors: [],
        selection: { pipelineId: "orders", runId } }} />
  </LocaleProvider>;
  const rendered = render(logView(runId, false));
  const logButton = () => document.querySelector("[data-action=read-log]");
  await waitFor(() => expect(logButton()?.getAttribute("aria-expanded")).toBe("false"));
  rendered.rerender(logView("orders", true));
  await waitFor(() => expect(logButton()?.getAttribute("aria-expanded")).toBe("false"));
  expect(fetcher.mock.calls.some(([path]) => path.includes("/logs?"))).toBe(false);
  rendered.rerender(logView(runId, true));
  await waitFor(() => expect(document.querySelector("[data-log-run] pre")?.textContent).toContain("trace 1"));
  expect(document.querySelector("[data-run-id], [name=flow-search]")).toBeNull();
  fireEvent.click(screen.getByText("Back to task"));
  expect(back).toHaveBeenCalledOnce();
  expect(fetcher.mock.calls.some(([path]) => path.endsWith(timingPath))).toBe(false);
  fireEvent.click(document.querySelector("[data-action=change-timing]")!);
  await waitFor(() => expect(document.querySelector("[data-change-timing=ready]")).toBeTruthy());
  denied = true;
  fireEvent.click(document.querySelector("[data-action=refresh-timing]")!);
  await waitFor(() => expect(logButton()).toBeNull());
  expect(document.querySelector("[data-log-run] pre")).toBeNull();
  expect(fetcher.mock.calls.filter(([url]) => url.endsWith(logPath))).toHaveLength(1);
});

it("selects an exact on-page original without a separate lookup and keeps the task off the replay", async () => {
  const task = { id: "task-" + "b".repeat(32), title: "Check threshold", instanceId: "instance-" + "f".repeat(64), nodeId: "verify" };
  changesAPI(path => path === "projects/sales/changes" ? listPage([retryRow, archiveRow]) :
    Response.json({ ...(path.includes(replayId) ? failed : archive), task }));
  render(changes());
  fireEvent.click(await changesButton());
  await waitFor(() => expect(projectAction("original-check")).toBeTruthy());
  expect(projectAction("open-run-task")).toBeNull();
  fireEvent.click(projectAction("original-check"));
  await waitFor(() => expect(projectAction("open-run-task")?.textContent).toBe(task.title));
  expect(projectAction("original-check")).toBeNull();
  expect(document.querySelector("[data-run-id][aria-pressed=true]")?.getAttribute("data-run-id")).toBe(runId);
});

it("follows an off-page original on demand and returns to the same rerun stage without expanding the query", async () => {
  const sourcePath = "projects/sales/changes/" + replayId + "/original?pipelineId=orders";
  const task = { id: "task-" + "b".repeat(32), title: "Off-page task", instanceId: "instance-" + "f".repeat(64), nodeId: "verify" };
  let revoked = false;
  const read = changesAPI(path => {
    if (path === "projects/sales/changes") return listPage([retryRow], cursor);
    if (path === "projects/sales/changes/" + replayId + "?pipelineId=orders") return Response.json(failed);
    if (path === sourcePath) return revoked ? Response.json({}, { status: 403 }) : Response.json({ ...archive, task });
    throw new Error("unexpected request");
  });
  render(changes());
  fireEvent.click(await changesButton());
  await waitFor(() => expect(selectedRun()).toBe(replayId));
  selectStage("BUILD");
  const lookups = () => read.mock.calls.filter(([url]) => url.endsWith(sourcePath));
  expect(lookups()).toHaveLength(0);
  fireEvent.click(projectAction("original-check"));
  expect(selectedRun()).toBeUndefined();
  await waitFor(() => expect(selectedRun()).toBe(runId));
  expect(document.querySelector("[data-run-id]")).toBeNull();
  expect(document.querySelector("[data-stage=CHECK][aria-pressed=true]")).toBeTruthy();
  expect(projectAction("open-run-task")?.textContent).toBe(task.title);
  const back = () => fireEvent.click(screen.getByRole("button", { name: /返回重跑|Back to rerun/ }));
  back();
  expect(projectAction("open-run-task")).toBeNull();
  await waitFor(() => expect(selectedRun()).toBe(replayId));
  expect(document.querySelector("[data-stage=BUILD][aria-pressed=true]")).toBeTruthy();
  expect(document.activeElement).toBe(projectAction("original-check"));
  expect(lookups()).toHaveLength(1);
  fireEvent.click(projectAction("original-check"));
  await waitFor(() => expect(selectedRun()).toBe(runId));
  revoked = true;
  reloadChanges();
  expect(selectedRun()).toBeUndefined();
  expect(screen.queryByText(task.title)).toBeNull();
  await waitFor(() => expect(lookups()).toHaveLength(3));
  expect(document.querySelector("[data-flow-id], [data-action=open-run-task]")).toBeNull();
  back();
  await waitFor(() => expect(selectedRun()).toBe(replayId));
  expect(read.mock.calls.some(([url]) => url.includes("after=") || url.includes("/changes/" + runId))).toBe(false);
});

it("rejects other checks of the same MR, nested reruns, changed inputs and impossible completion times", async () => {
  const source = { ...failed, flow: { ...failed.flow, runId, replayOfRunId: undefined } };
  let body: unknown = source;
  const read = changesAPI(() => Response.json(body));
  const client = deliveryClient("tenant", "browser", installedRoutes);
  const check = () => client.originalChange("sales", retryRow, new AbortController().signal);
  expect((await check()).flow.runId).toBe(runId);
  const other = "pipeline-run-" + "c".repeat(48);
  for (body of [
    { ...source, repositoryBindingId: "other-binding" }, { ...source, inputDigest: "sha256:" + "1".repeat(64) },
    ...[{ runId: other }, { replayOfRunId: other }, { headCommit: "1".repeat(40) }, { changeNumber: 42 },
      { revisionDigest: "sha256:" + "2".repeat(64) }, { completedAt: undefined },
      { completedAt: "2026-12-20T01:02:04Z" }].map(change => ({ ...source, flow: { ...source.flow, ...change } }))
  ]) await expect(check()).rejects.toThrow();
  read.mockClear();
  await expect(client.originalChange("sales", archiveRow, new AbortController().signal)).rejects.toThrow();
  expect(read).not.toHaveBeenCalled();
});

it("shows the exact unpublished result in project changes and clears it on loss of run access", async () => {
  let denied = false;
  const read = changesAPI(path => path === "projects/sales/changes" ? listPage([archiveRow]) :
    denied ? Response.json({}, { status: 403 }) : Response.json({ ...archive, flow: builtFlow, delivery: builtDelivery }));
  render(changes());
  fireEvent.click(await changesButton());
  await waitFor(() => expect(document.querySelector("[data-step=PUBLISH] [data-build-evidence=BUILT]")).toBeTruthy());
  expect(screen.getByLabelText(buildResult.manifestDigest)).toBeTruthy();
  expect(document.querySelector("[data-action=supply-chain],[data-action=download-sbom],[data-action=create-release]")).toBeNull();
  expect(read.mock.calls.some(([url]) => url.includes("/supply-chain"))).toBe(false);
  denied = true;
  reloadChanges();
  await waitFor(() => expect(read.mock.calls.filter(([url]) => url.includes(runId))).toHaveLength(2));
  await waitFor(() => expect(document.querySelector("[data-build-evidence]")).toBeNull());
  expect(screen.queryByLabelText(buildResult.manifestDigest)).toBeNull();
});

const sourceDigest = "sha256:" + "c".repeat(64);
const toolchain = "sha256:" + "d".repeat(64);
const signedChange = { ...archive, delivery: { ...archive.delivery,
  artifact: { ...artifact, input: { ...archive.delivery.artifact.input, sourceDigest, toolchain } } } };
const publication = {
  scope: archive.scope, projectId: archive.projectId, pipelineId: archive.pipelineId, runId, inputDigest: digest,
  artifactId: artifact.id, manifestDigest: artifact.manifestDigest, mergeCommit: commit, sourceDigest, toolchain,
  revisionDigest: digest, signerDigest: "sha256:" + "4".repeat(64), recordedAt: observedAt,
  checkState: "SUCCEEDED", inventoryStatus: "VERIFIED", sbomDigest: digest,
  inventory: { binaryDigest: digest, goVersion: "go1.26.3", module: "example.test/orders", modules: [
    { path: "example.test/money", version: "v1.0.0", local: true },
    { path: "example.test/pack", version: "v2.0.0", replacement: { path: "example.test/box", version: "v2.1.0" } }
  ] }
};
const changePath = "projects/sales/changes/" + runId;
const supplyPath = changePath + "/supply-chain?pipelineId=orders";
const sbomPath = changePath + "/sbom?pipelineId=orders";
const chainButton = (name: string) => document.querySelector<HTMLButtonElement>('button[data-action="' + name + '"]');

const modulePage = (items: unknown[], projectId = "sales", nextAfter?: string) =>
  page(items, { projectId, observedAt, nextAfter });
const moduleTarget = (id: string) => ({ ...archive.target, deploymentId: id });
const moduleArtifact = (n: number, version: string, id: string) => ({
  ...publication, runId: "pipeline-run-" + String(n).repeat(48), artifactId: "artifact-" + String(n).repeat(64),
  manifestDigest: "sha256:" + String(n).repeat(64), target: moduleTarget(id),
  inventory: { ...publication.inventory, modules: [{ path: "example.test/tax", version }] }
});
const hostingView = (id: string, n: number, runtimeVerified?: boolean) => Response.json({
  ...moduleTarget(id), tenantId: "tenant", revisionId: "revision-2", generation: 2, resourceVersion: 5, phase: "READY",
  desiredState: "RUNNING", observedAt, health: "HEALTHY", observedRevisionId: "revision-2", observedGeneration: 2,
  placementPolicyId: "local", digest, runtimeVerified,
  components: [{ name: archive.target.component, replicas: 1, configurationRevisionIds: [], artifactDigest: "sha256:" + String(n).repeat(64) }]
});
const usagePath = "projects/sales/go-module-usage";
const usageStatus = () => document.querySelector("[data-usage-results]")?.getAttribute("data-usage-results");
const filterUsage = (name: string, value: string) => fireEvent.change(document.querySelector('select[name="' + name + '"]')!, { target: { value } });
const builds = () => document.querySelector("[data-build-projects]")?.getAttribute("data-build-projects");
const currentUsage = () => document.querySelector("[data-running-projects]")?.getAttribute("data-running-projects");

it("counts linked versions per visible project and follows an older digest after rollback, independently per deployment", async () => {
  let current = 2, authorized = true, contacts = 0;
  const first = moduleArtifact(1, "v1.0.0", "prod");
  const second = moduleArtifact(2, "v1.2.0", "prod");
  const third = moduleArtifact(3, "v1.0.0", "test");
  const read = vi.fn(async (url: string, req: RequestInit) => {
    expect(req.method ?? "GET").toBe("GET");
    switch (url.replace("/api/platform/devops/v1/", "")) {
      case "projects": return page([{ id: "sales", name: "Shop" }, { id: "shipping", name: "Shop" }]);
      case "source-connections": case "pipelines": return page([]);
      case usagePath: return modulePage([second, first, third]);
      case "projects/shipping/go-module-usage": return authorized ? modulePage([moduleArtifact(4, "v1.0.0", "carrier")], "shipping") :
        Response.json({}, { status: 403 });
      case "/api/platform/paas/v1/deployments/prod/release-impact": contacts++; return hostingView("prod", current, true);
      case "/api/platform/paas/v1/deployments/test/release-impact": return hostingView("test", 3);
      case "/api/platform/paas/v1/deployments/carrier/release-impact": return hostingView("carrier", 4, true);
      default: throw new Error("unexpected request");
    }
  });
  vi.stubGlobal("fetch", read);
  render(changes());
  await waitFor(() => expect(projectAction("module-usage")).toBeTruthy());
  expect(read.mock.calls.some(([url]) => url.includes("go-module-usage"))).toBe(false);
  fireEvent.click(projectAction("module-usage"));
  await waitFor(() => expect(builds()).toBe("1"));
  filterUsage("compare-project", "shipping");
  await waitFor(() => expect(builds()).toBe("2"));
  expect(contacts).toBe(0);
  expect(currentUsage()).toBeUndefined();
  fireEvent.click(projectAction("verify-module-usage"));
  await waitFor(() => expect(currentUsage()).toBe("2"));
  expect(contacts).toBe(1);
  expect(document.querySelectorAll('[data-module-target="unknown"]')).toHaveLength(1);
  chooseOption(screen.getByRole("button", { name: filterName }), /v1\.0\.0/);
  expect(builds()).toBe("2");
  expect(currentUsage()).toBe("1");
  current = 1;
  fireEvent.click(projectAction("verify-module-usage"));
  expect(currentUsage()).toBeUndefined();
  await waitFor(() => expect(currentUsage()).toBe("2"));
  expect(contacts).toBe(2);
  chooseOption(screen.getByRole("button", { name: /^(筛选|Filters) 1$/ }), /v1\.2\.0/);
  expect(builds()).toBe("1");
  expect(currentUsage()).toBe("0");
  authorized = false;
  fireEvent.click(projectAction("refresh-usage"));
  expect(document.querySelector("[data-filter-toggle=module-version]:disabled")).toBeTruthy();
  expect(document.querySelector("[data-module-artifact]")).toBeNull();
  await waitFor(() => expect(document.querySelector("[data-module-usage] [role=alert]")).toBeTruthy());
  expect(document.querySelector("[data-filter-toggle=module-version]")).toBeNull();
  expect(builds()).toBeUndefined();
  expect(currentUsage()).toBeUndefined();
  expect(document.querySelector("[data-module-artifact]")).toBeNull();
  fireEvent.click(projectAction("back"));
  await waitFor(() => expect(document.activeElement).toBe(projectAction("module-usage")));
});

it("attributes a replacement to its effective coordinates without inferring local versions or old inventories", async () => {
  const legacy = { ...moduleArtifact(1, "v1.0.0", "test"), inventory: undefined, inventoryStatus: "MISSING" };
  const calls = changesAPI(path => path === usagePath ? modulePage([publication, legacy]) : Response.json({}, { status: 403 }));
  render(changes());
  await changesButton();
  fireEvent.click(projectAction("module-usage"));
  await waitFor(() => expect(builds()).toBe("1"));
  chooseOption(screen.getByRole("button", { name: filterName }), /v2\.1\.0/);
  expect(screen.getByRole("button", { name: /^(筛选|Filters) 1$/ }).title).toContain("v2.1.0");
  filterUsage("go-module", "example.test/pack");
  expect(builds()).toBe("0");
  filterUsage("go-module", "example.test/money");
  expect(builds()).toBe("0");
  expect(document.querySelector('[data-filter-toggle="module-version"]')).toBeNull();
  expect(calls.mock.calls.filter(([url]) => url.includes("go-module-usage"))).toHaveLength(1);
  fireEvent.click(projectAction("verify-module-usage"));
  await waitFor(() => expect(usageStatus()).toBe("checked"));
  expect(document.querySelector('[data-module-target="denied"]')).toBeTruthy();
  expect(document.querySelector('[data-module-target="unbound"]')).toBeTruthy();
});

it("replaces an authorized page and discards a changed scope after a hosting read", async () => {
  const rows = Array.from({ length: 8 }, (_, n) => moduleArtifact(n + 1, "v1.0.0", "prod"));
  const last = rows.at(-1)!.artifactId;
  let authorized = true;
  changesAPI(path => {
    if (path === usagePath) return modulePage(rows, "sales", last);
    if (path === usagePath + "?after=" + last) return modulePage(authorized ? [publication, moduleArtifact(9, "v2.0.0", "prod")] : []);
    if (path.endsWith("/release-impact")) { authorized = false; return hostingView("prod", 9, true); }
    throw new Error("unexpected request");
  });
  render(changes());
  await changesButton();
  fireEvent.click(projectAction("module-usage"));
  await waitFor(() => expect(document.querySelectorAll("[data-module-artifact]")).toHaveLength(8));
  fireEvent.click(projectAction("older-usage"));
  await waitFor(() => expect(document.querySelectorAll("[data-module-artifact]")).toHaveLength(2));
  fireEvent.click(projectAction("verify-module-usage"));
  await waitFor(() => expect(document.querySelector("[data-module-usage] [role=alert]")).toBeTruthy());
  expect(builds()).toBeUndefined();
  expect(currentUsage()).toBeUndefined();
});

it("rejects mixed tenants, duplicated receipts, contradictory inventories and invalid coordinates", async () => {
  for (const invalid of [() => page([publication], { observedAt, projectId: "sales", scope: { tenantId: "other" } }),
    () => modulePage([publication], "other"), () => modulePage([publication, publication]),
    () => modulePage([{ ...publication, inventoryStatus: "MISSING" }]),
    () => modulePage([{ ...publication, inventory: { ...publication.inventory, modules: [{ path: "example.test/tax", version: "latest" }] } }]),
    () => modulePage([{ ...moduleArtifact(1, "v2.1.0", "prod"), manifestDigest: digest }, publication])]) {
    changesAPI(invalid);
    await expect(moduleUsage(installedRoutes, "tenant", "browser", [{ project: "sales" }], false, new AbortController().signal)).rejects.toThrow();
  }
});

const timingPath = changePath + "/timing?pipelineId=orders";
const finished = "2026-12-20T01:02:05.000001Z";
const timed = { ...archive, flow: { ...archive.flow, completedAt: finished } };
const verify = { stage: "VERIFY", attempt: 1, startedAt: "2026-12-20T01:02:04Z", completedAt: "2026-12-20T01:02:04.850Z",
  elapsedUs: 850000, reclaimed: false };
function stepResult(conclusion: string, test: string, vet: string) {
  return { conclusion, steps: [
    { ordinal: 1, kind: "GO_TEST", conclusion: test },
    { ordinal: 2, kind: "GO_VET", conclusion: vet }
  ] };
}
const passedSteps = stepResult("PASSED", "PASSED", "PASSED");
const sourceReceipt = { headCommit: candidate.headCommit, trustedBaseCommit: "a".repeat(40),
  archiveDigest: sourceDigest, archiveBytes: 542, expandedBytes: 3156, pathCount: 4 };
const timing = {
  scope: archive.scope, projectId: "sales", pipelineId: "orders", inputDigest: digest, runId, checkState: "SUCCEEDED",
  startedAt: observedAt, completedAt: finished, elapsedUs: 2000001, firstClaimUs: 100000, taskUs: 1750000, gapUs: 150001,
  coverage: "COMPLETE", tasks: [
    { stage: "FETCH", attempt: 1, startedAt: "2026-12-20T01:02:03.1Z", completedAt: verify.startedAt, elapsedUs: 900000, reclaimed: false },
    { ...verify, verification: passedSteps }, { stage: "REPORT", attempt: 1, startedAt: finished, completedAt: finished, elapsedUs: 0, reclaimed: false }
  ]
};
const noTasks = { ...timing, coverage: "MISSING", tasks: [], firstClaimUs: undefined, taskUs: undefined, gapUs: undefined };

const week = { from: "2026-12-14T00:00:00Z", until: "2026-12-21T00:00:00Z" };
const reportPath = "projects/sales/check-metrics?" + new URLSearchParams(week);
const checkSample = {
  pipelineId: "orders", repositoryBindingId: "checkout-bind", revisionDigest: digest, inputDigest: digest, runId,
  changeNumber: 23, replay: true, checkState: "SUCCEEDED", reason: "COMPLETED", startedAt: observedAt,
  completedAt: finished, elapsedUs: 2000001, firstClaimUs: 100000, taskUs: 1750000,
  coverage: "COMPLETE", attempts: 3, retriedAttempts: 0, reclaimedAttempts: 0
};
const band = (value: number) => ({ samples: 1, p50Us: value, p95Us: value, p99Us: value });
const summary = {
  succeeded: 1, failed: 0, cancelled: 0, manual: 0, open: 0, replays: 1, complete: 1, missing: 0, partial: 0,
  attempts: 3, retriedAttempts: 0, reclaimedAttempts: 0,
  elapsed: band(2000001), firstClaim: band(100000), tasks: band(1750000)
};
const metricReport = {
  scope: archive.scope, projectId: "sales", window: week, observedAt: finished, evidenceDigest: digest, status: "READY",
  items: [checkSample], summary
};
const reportState = (state: string) => document.querySelector('[data-check-metrics="' + state + '"]');

it("keeps all 64 checks of one MR distinguishable in the collapsed report", async () => {
  const items = Array.from({ length: 64 }, (_, i) => ({
    ...checkSample, runId: "pipeline-run-" + (63 - i).toString(16).padStart(2, "0") + "f".repeat(46)
  }));
  const all = { ...summary, succeeded: 64, complete: 64, replays: 64, attempts: 192,
    elapsed: { ...summary.elapsed, samples: 64 }, firstClaim: { ...summary.firstClaim, samples: 64 },
    tasks: { ...summary.tasks, samples: 64 } };
  const reads = changesAPI(path => path === "projects/sales/changes" ? listPage([archiveRow]) :
    path === reportPath ? Response.json({ ...metricReport, items, summary: all }) : Response.json(timed));
  render(changes());
  fireEvent.click(await changesButton());
  await waitFor(() => expect(chainButton("check-metrics")?.disabled).toBe(false));
  fireEvent.click(chainButton("check-metrics")!);
  await waitFor(() => expect(reportState("READY")).toBeTruthy());
  const labels = items.map(({ runId }) => {
    const entry = document.querySelector(`[data-check-sample="${runId}"]`)!;
    expect(entry.hasAttribute("open")).toBe(false);
    const label = entry.querySelector("summary [data-workflow-run]")!;
    expect(label.getAttribute("title")).toBe(runId);
    return label.textContent;
  });
  expect(new Set(labels).size).toBe(64);
  expect(reads.mock.calls.filter(([url]) => url.includes("/check-metrics"))).toHaveLength(1);
});

it("reads project check metrics only on demand and discards the report when task evidence changes", async () => {
  let stale = false;
  const reads = changesAPI(path => path === "projects/sales/changes" ? listPage([archiveRow]) :
    path === reportPath ? Response.json(metricReport) :
      path === timingPath ? Response.json(stale ? noTasks : timing) : Response.json(timed));
  render(changes());
  fireEvent.click(await changesButton());
  await waitFor(() => expect(chainButton("check-metrics")?.disabled).toBe(false));
  const reports = () => reads.mock.calls.filter(([url]) => url.includes("/check-metrics"));
  expect(reports()).toHaveLength(0);
  fireEvent.click(chainButton("check-metrics")!);
  await waitFor(() => expect(reportState("READY")).toBeTruthy());
  expect(reportState("READY")!.querySelector('[data-check-duration="elapsed"][data-samples="1"]')?.textContent).toContain("2.000001 s");
  expect(reports()).toHaveLength(1);
  fireEvent.click(document.querySelector("[data-check-sample] summary")!);
  fireEvent.click(chainButton("sample-timing")!);
  await waitFor(() => expect(document.querySelector("[data-change-timing=ready]")).toBeTruthy());
  stale = true;
  fireEvent.click(chainButton("refresh-timing")!);
  await waitFor(() => expect(reportState("changed")).toBeTruthy());
  expect(document.querySelector("[data-change-timing], [data-check-sample]")).toBeNull();
  expect(reports()).toHaveLength(1);
  fireEvent.click(chainButton("refresh-check-metrics")!);
  await waitFor(() => expect(reportState("READY")).toBeTruthy());
  const from = document.querySelector("input[name=metrics-from]")!;
  fireEvent.change(from, { target: { value: "2026-10-01T00:00" } });
  expect(reportState("editing")).toBeTruthy();
  expect(document.querySelector("[data-check-sample]")).toBeNull();
  expect(chainButton("refresh-check-metrics")!.disabled).toBe(true);
  expect(reports()).toHaveLength(2);
});

it.each([401, 403, 404, 409, 503])("removes old metrics after HTTP %s without retry", async status => {
  let ok = true;
  const reads = changesAPI(path => path === "projects/sales/changes" ? listPage([archiveRow]) :
    path === reportPath ? ok ? Response.json(metricReport) : Response.json({}, { status }) : Response.json(timed));
  render(changes());
  fireEvent.click(await changesButton());
  await waitFor(() => expect(chainButton("check-metrics")?.disabled).toBe(false));
  fireEvent.click(chainButton("check-metrics")!);
  await waitFor(() => expect(reportState("READY")).toBeTruthy());
  ok = false;
  fireEvent.click(chainButton("refresh-check-metrics")!);
  await waitFor(() => expect(reportState("loading")).toBeNull());
  expect(document.querySelector("[data-check-sample]")).toBeNull();
  expect(reads.mock.calls.filter(([url]) => url.includes("/check-metrics"))).toHaveLength(2);
});

const noDeliveries = {
  tracked: 0, published: 0, deployed: 0, deployFailed: 0, rolledBack: 0, rollbackFailed: 0,
  mergeWait: { samples: 0 }, timeToPublish: { samples: 0 }, timeToDeploy: { samples: 0 }, timeToRollback: { samples: 0 }
};
const noSteps = { deliveryExpected: 0, deliveryIndexed: 0, deliveryConflicts: 0 };
function readHistory(data: unknown, routes = installedRoutes) {
  const fetcher = vi.fn<(url: string) => Promise<Response>>(async () => Response.json(data));
  vi.stubGlobal("fetch", fetcher);
  const result = checkHistory(routes, "browser", "tenant", ["sales", "cart"], week, new AbortController().signal);
  expect(fetcher.mock.calls[0]?.[0]).toBe(routes.devops + "check-history?" + new URLSearchParams(week) + "&projectId=cart&projectId=sales");
  return result;
}

// The check is in the window. Both events and every delivery receipt arrived the next day.
const late = (us: number) => "2026-12-21T01:02:05." + String(us).padStart(6, "0") + "Z";
function historyTrend(passed: number, phases: string[] = []) {
  const overall = { passed, failed: 0, retried: 0, deployed: Number(phases.includes("DEPLOYED")),
    deployFailed: Number(phases.includes("DEPLOY_FAILED")), rolledBack: Number(phases.includes("ROLLED_BACK")),
    rollbackFailed: Number(phases.includes("ROLLBACK_FAILED")),
    checkToDeploy: phases.includes("DEPLOYED") ? band(86_402_000_003 + phases.indexOf("DEPLOYED")) : { samples: 0 } };
  return { overall, days: [{ date: "2026-12-20", outcomes: overall }] };
}
function deliveryReport(phases: string[], totals: Partial<typeof noDeliveries>) {
  let attempt = 0;
  const steps = phases.map((phase, i) => ({
    version: i + 1, phase, attempt: phase === "BUILDING" ? ++attempt : attempt,
    observedAt: late(i + 3), receivedAt: late(i + 4), processedAt: late(i ? i + 5 : 55), sourceDigest
  }));
  const delivery = { mergeCommit: commit, mergeReceivedAt: late(2), pushReceivedAt: late(3),
    artifactId: phases.includes("PUBLISHED") ? artifact.id : undefined, steps };
  const item = { projectId: "sales", eventId: "audit-" + "1".repeat(64), version: 5, receivedAt: finished,
    processedAt: finished, check: { ...checkSample, replay: false }, delivery };
  return {
    scope: archive.scope, window: week, projectIds: ["cart", "sales"], observedAt: late(56), evidenceDigest: digest,
    status: "READY", items: [item], summary: { ...summary, replays: 0 },
    progress: { expected: 1, indexed: 1, conflicts: 0, through: { startedAt: observedAt, runId }, lastProcessedAt: late(55),
      deliveryIndexed: steps.length, deliveryExpected: steps.length, deliveryConflicts: 0 },
    risks: { policyVersion: 1, items: phases.includes("DEPLOY_FAILED") ? [{ kind: "DELIVERY_FAILURE", runIds: [runId],
      stepVersion: phases.indexOf("DEPLOY_FAILED") + 1, state: phases.includes("ROLLED_BACK") ? "CLEARED" : "ACTIVE" }] : [] },
    trend: historyTrend(1, phases), deliverySummary: { ...noDeliveries, tracked: 1, mergeWait: band(86_400_000_002), ...totals }
  };
}

it("counts each run once across retries, later delivery and rollback, accepting only successful duration endpoints", async () => {
  const retry = ["BUILDING", "PUBLISHING", "PUBLISH_FAILED"];
  const full = deliveryReport([...retry, ...retry, "BUILDING", "PUBLISHING", "PUBLISHED", "DEPLOYING", "DEPLOYED", "ROLLING_BACK", "ROLLED_BACK"],
    { published: 1, deployed: 1, rolledBack: 1, timeToPublish: band(8), timeToDeploy: band(2), timeToRollback: band(1) });
  await expect(readHistory(full)).resolves.toMatchObject({ status: "READY", deliverySummary: full.deliverySummary });
  const failed = deliveryReport(["BUILDING", "BUILT", "PUBLISHING", "PUBLISHED", "DEPLOYING", "DEPLOY_FAILED", "ROLLING_BACK", "ROLLBACK_FAILED"],
    { published: 1, deployFailed: 1, rollbackFailed: 1, timeToPublish: band(3) });
  await expect(readHistory(failed)).resolves.toMatchObject({ status: "READY" });
  await expect(readHistory({ ...failed, deliverySummary: { ...failed.deliverySummary, timeToDeploy: band(0) } })).rejects.toThrow();
  await expect(readHistory({ ...full, deliverySummary: { ...full.deliverySummary, deployed: 0 } })).rejects.toThrow();
  for (const phases of [["BUILDING"], ["BUILDING", "BUILD_FAILED", "BUILDING", "SUPERSEDED"],
    ["BUILDING", "BUILDING", "PUBLISHING", "BUILDING", "BUILT"]]) {
    await expect(readHistory(deliveryReport(phases, {}))).resolves.toMatchObject({ status: "READY" });
  }
});

it("reconciles daily delivery insights with all runs, preserving the failure before rollback", async () => {
  const x = deliveryReport(["BUILDING", "PUBLISHING", "PUBLISHED", "DEPLOYING", "DEPLOY_FAILED", "ROLLING_BACK", "ROLLED_BACK"],
    { published: 1, deployFailed: 1, rolledBack: 1, timeToPublish: band(2), timeToRollback: band(1) });
  const day = x.trend.days[0]!;
  const counts = day.outcomes;
  for (const trend of [undefined, { ...x.trend, days: [] }, { ...x.trend, days: [day, day] },
    { ...x.trend, days: [{ ...day, date: "2026-12-21" }] },
    { ...x.trend, days: [{ ...day, outcomes: { ...counts, deployFailed: 0 } }] },
    ...[{ failed: 1 }, { passed: 0 }, { retried: 1 }, { rolledBack: 0 }, { checkToDeploy: band(0) }]
      .map(fields => ({ ...x.trend, overall: { ...counts, ...fields } }))]) {
    await expect(readHistory({ ...x, trend })).rejects.toThrow();
  }
});

const dashboard = (project = "sales") => <LocaleProvider><DeliveryInsights project={{ id: project, name: project }}
  tenant="tenant" credential="browser" routes={installedRoutes} backLabel="Back" onBack={vi.fn()} onExpired={expire} /></LocaleProvider>;
const analyticsState = () => document.querySelector("[data-delivery-insights]")?.getAttribute("data-delivery-insights");
const insightSelectors = (selector: string) => document.querySelector<HTMLElement>(selector)!;
function insightsWindow() {
  fireEvent.click(insightSelectors('[data-period="0"]'));
  for (const k of ["from", "until"] as const)
    fireEvent.change(insightSelectors('[name="insights-' + k + '"]'), { target: { value: week[k].slice(0, 16) } });
  fireEvent.click(insightSelectors('[data-action="query-insights"]'));
}
function insightLimit(url: string) {
  const q = new URL(url, "https://example.invalid").searchParams;
  return Response.json({ status: "LIMIT", items: [], projectIds: q.getAll("projectId"), scope: archive.scope, observedAt: late(56),
    window: { from: q.get("from"), until: q.get("until") } });
}
it("requires every delivery risk to refer to its precise receipt, rule and observation window", async () => {
  const x = deliveryReport(["BUILDING"], {});
  const signal = { kind: "STALLED", state: "ACTIVE", runIds: [runId], stepVersion: 1 };
  const at = { ...x, observedAt: "2026-12-21T01:32:05.000004Z", risks: { policyVersion: 1, items: [signal] } };
  await expect(readHistory(at)).resolves.toMatchObject({ risks: at.risks });
  for (const risks of [undefined, x.risks, { ...at.risks, policyVersion: 2 }, { ...at.risks, items: [signal, signal] },
    ...[{ kind: "DELIVERY_FAILURE" }, { state: "CLEARED" }, { runIds: [] }, { runIds: ["pipeline-run-" + "a".repeat(48)] },
      { stepVersion: 2 }].map(change => ({ policyVersion: 1, items: [{ ...signal, ...change }] }))]) {
    await expect(readHistory({ ...at, risks })).rejects.toThrow();
  }
  await expect(readHistory({ ...at, observedAt: "2026-12-21T01:32:05.000003Z" })).rejects.toThrow();
});

it("reconciles delivery risk baselines and two successive recoveries without mixing bindings or replays", () => {
  const rows = [10, 9, 12, 15, 16, 10, 15, 12, 11].map((minutes, i) => {
    const started = Date.parse(observedAt) + i * 3600000;
    const time = (min: number) => new Date(started + min * 60000).toISOString();
    return { projectId: "sales", check: { ...checkSample, replay: false, runId: String(i),
      startedAt: time(0), completedAt: time(1) }, delivery: { steps: [{ phase: "DEPLOYED", observedAt: time(minutes) }] } };
  }) as unknown as HistoryItem[];
  const until = "2026-12-21T00:00:00Z";
  const slow = { kind: "SLOW_DELIVERY", state: "CLEARED", runIds: rows.map(r => r.check.runId) };
  expect(reviewRisks([...rows].reverse(), until).items).toEqual([slow]);
  expect(reviewRisks(rows.slice(0, 6), until).items[0]?.state).toBe("VERIFYING");
  const failures = rows.slice(0, 5).map(({ check, ...r }) => ({ ...r, delivery: undefined,
    check: { ...check, checkState: "FAILED" as const } }));
  failures[1]!.check.replay = true;
  failures[2]!.check.repositoryBindingId = "separate";
  expect(reviewRisks(failures, until).items).toEqual([{ kind: "CHECK_FAILURES", state: "ACTIVE", runIds: ["0", "3", "4"] }]);
});

const riskSnapshot = () => {
  const ready = deliveryReport(["BUILDING", "PUBLISHING", "PUBLISHED", "DEPLOYING", "DEPLOY_FAILED", "ROLLING_BACK", "ROLLED_BACK"],
    { published: 1, deployFailed: 1, rolledBack: 1, timeToPublish: band(2), timeToRollback: band(1) });
  const risk = ready.risks.items[0]!;
  const basis = { window: ready.window, evidenceDigest: digest, recordedAt: ready.observedAt, risk, actor: "operator" };
  const events = [{ ...basis, action: "CLAIM", reason: "Inspect the failed deploy", version: 1 },
    { ...basis, action: "REPORT", reason: "Reverted", version: 2 }];
  const view = { scope: archive.scope, projectId: "sales", viewerId: "reviewer", evidenceDigest: digest, observedAt: ready.observedAt,
    risk, state: "SUBMITTED", owner: "operator", events, actions: ["VERIFY", "RETURN"] };
  return { ready, basis, view, fetcher: vi.fn<(url: string, init: RequestInit) => Promise<Response>>()
    .mockImplementationOnce(async url => insightLimit(url))
    .mockResolvedValueOnce(Response.json({ ...ready, projectIds: ["sales"] })) };
};

async function openFollowUp(fetcher: ReturnType<typeof riskSnapshot>["fetcher"]) {
  vi.stubGlobal("fetch", fetcher);
  render(dashboard());
  await waitFor(() => expect(analyticsState()).toBe("LIMIT"));
  insightsWindow();
  await waitFor(() => expect(analyticsState()).toBe("READY"));
  fireEvent.click(insightSelectors("[data-insights-view=risks]"));
  fireEvent.click(insightSelectors("[data-risk-filter=cleared]"));
  fireEvent.click(insightSelectors("[data-risk-state=CLEARED] > summary"));
  await waitFor(() => expect(insightSelectors("[data-action=risk-follow]")).toBeTruthy());
  expect(fetcher).toHaveBeenCalledTimes(2);
  fireEvent.click(insightSelectors("[data-action=risk-follow]"));
}

it("retries an uncertain risk review with its original key, confirms the receipt and clears on revoked access", async () => {
  const { view, basis, fetcher } = riskSnapshot();
  const event = { ...basis, version: 3, actor: "reviewer", action: "VERIFY", reason: "Verified recovery" };
  const next = { ...view, state: "VERIFIED", events: [...view.events, event], actions: [] };
  fetcher.mockResolvedValueOnce(Response.json(view)).mockRejectedValueOnce(new Error("offline"))
    .mockResolvedValueOnce(Response.json({ ...next, appliedVersion: 3 })).mockResolvedValueOnce(Response.json(next))
    .mockResolvedValueOnce(Response.json({}, { status: 403 }));
  await openFollowUp(fetcher);
  await waitFor(() => expect(insightSelectors("[data-risk-follow=SUBMITTED]")).toBeTruthy());
  const verify = insightSelectors("[data-risk-action=VERIFY]") as HTMLButtonElement;
  expect(verify.disabled).toBe(true);
  fireEvent.change(insightSelectors("[name=risk-reason]"), { target: { value: "Verified recovery" } });
  fireEvent.click(verify);
  await waitFor(() => expect(insightSelectors("[data-action=retry-follow]")).toBeTruthy());
  expect(insightSelectors("[data-risk-event]")).toBeNull();
  fireEvent.click(insightSelectors("[data-action=retry-follow]"));
  await waitFor(() => expect(insightSelectors("[data-risk-follow=VERIFIED]")).toBeTruthy());
  expect(document.querySelectorAll("[data-risk-event]")).toHaveLength(3);
  const [[path, first], [, retry]] = fetcher.mock.calls.slice(3, 5) as [[string, RequestInit], [string, RequestInit]];
  expect(path).toContain("projects/sales/risk-follow-ups?");
  expect(path).toContain("stepVersion=5");
  expect(first.method).toBe("POST");
  expect(JSON.parse(String(first.body))).toEqual({ action: "VERIFY", expectedVersion: 2, reason: event.reason });
  const key = new Headers(first.headers).get("Idempotency-Key");
  expect(key).toBeTruthy();
  expect(new Headers(retry.headers).get("Idempotency-Key")).toBe(key);
  fireEvent.click(insightSelectors("[data-action=refresh-follow]"));
  await waitFor(() => expect(insightSelectors("[data-risk-error=denied]")).toBeTruthy());
  expect(document.body.textContent).not.toContain("Verified recovery");
});

it.each(["actor", "run", "digest", "recovery", "order"])("rejects mismatched risk follow-up %s before exposing notes", async mismatch => {
  const { view, fetcher } = riskSnapshot();
  if (mismatch === "actor") view.viewerId = view.owner;
  if (mismatch === "run") view.events[0]!.risk = { ...view.risk, runIds: ["pipeline-run-" + "e".repeat(48)] };
  if (mismatch === "digest") view.evidenceDigest = "sha256:" + "0".repeat(64);
  if (mismatch === "recovery") view.risk = { ...view.risk, state: "ACTIVE" };
  if (mismatch === "order") view.events.reverse();
  await openFollowUp(fetcher.mockResolvedValueOnce(Response.json(view)));
  await waitFor(() => expect(insightSelectors("[data-risk-error=unavailable]")).toBeTruthy());
  expect(document.body.textContent).not.toContain("Reverted");
  expect(insightSelectors("[data-risk-action]")).toBeNull();
});

it("opens a verified delivery risk task on demand and clears it on another attempt or loss of access", async () => {
  const ready = deliveryReport(["BUILDING", "PUBLISHING", "PUBLISHED", "DEPLOYING", "DEPLOY_FAILED", "ROLLING_BACK", "ROLLED_BACK"],
    { published: 1, deployFailed: 1, rolledBack: 1, timeToPublish: band(2), timeToRollback: band(1) });
  const id = "task-" + "4".repeat(32);
  const page = { plan: { version: 0, iterations: [], requirements: [] }, canPlan: false, canDevelop: true, canRequestTest: true, assigneeIds: ["user"], scope: archive.scope,
    projectId: "sales", ownerId: "user", repositoryPath: "shop/app", targetBranch: "main", workflowName: "Check changes" };
  const task = { id, sourceConnectionId: "external", externalRepositoryId: "151", sourceDigest: digest, bindingDigest: digest,
    bindingId: checkSample.repositoryBindingId, sourceBranch: "feat/devops-candidates/" + id, tenantId: "tenant", projectId: "sales", ownerId: "user",
    workflowId: "flow-" + "a".repeat(32), workflowDigest: digest, repositoryPath: "shop/app", targetBranch: "main",
    updatedAt: observedAt, title: "Boundary threshold", state: "IN_REVIEW", version: 5, mergeRequest: checkSample.changeNumber,
    baseCommit: "b".repeat(40), headCommit: "c".repeat(40) };
  const detail = (run: string) => Response.json({ ...page, items: [{ ...task, workflowState: "SUCCEEDED", instanceId: "instance-" + "f".repeat(64),
    workflowTrace: { version: 1, start: { id: "instance-" + "f".repeat(64), workflowId: task.workflowId, revision: 2, digest,
      at: observedAt, targets: { [checkSample.pipelineId]: { id: "rev1", revision: 1, contentDigest: digest } },
      trigger: { scope: archive.scope, projectId: task.projectId, sourceConnectionId: task.sourceConnectionId, externalRepositoryId: task.externalRepositoryId,
        repositoryBindingId: task.bindingId, repositoryBindingDigest: digest, sourceBranch: task.sourceBranch, targetBranch: task.targetBranch,
        change: { number: task.mergeRequest, action: "UPDATED", headCommit: task.headCommit, trustedBaseCommit: task.baseCommit } } },
      graph: { stages: [{ id: "s", name: "Tests" }], nodes: [{ id: "unit", name: "Unit tests", stageId: "s", kind: "PIPELINE", kindVersion: 1,
        needs: [], mode: "INVOKE", pipelineId: checkSample.pipelineId }] },
      events: [{ sequence: 1, nodeId: "unit", kind: "PIPELINE_INVOKED", recordedAt: observedAt, runId: run, inputDigest: digest },
        { sequence: 2, nodeId: "unit", kind: "PIPELINE_COMPLETED", recordedAt: observedAt, runId: run, inputDigest: digest, outcome: "SUCCEEDED" }] },
    runs: [{ nodeId: "unit", name: "Unit tests", pipelineId: checkSample.pipelineId, state: "SUCCEEDED", runId: run,
      check: { checkState: "SUCCEEDED", inputDigest: digest, revisionDigest: digest, startedAt: observedAt, completedAt: observedAt } }] }] });
  const fetcher = vi.fn<(url: string, init: RequestInit) => Promise<Response>>()
    .mockImplementationOnce(async url => insightLimit(url))
    .mockResolvedValueOnce(Response.json({ ...ready, projectIds: ["sales"] }))
    .mockResolvedValueOnce(Response.json({ ...page, items: [task] })).mockResolvedValueOnce(detail(runId))
    .mockResolvedValueOnce(Response.json({ ...page, items: [task] })).mockResolvedValueOnce(detail("pipeline-run-" + "4".repeat(48)))
    .mockResolvedValueOnce(Response.json({}, { status: 403 }));
  vi.stubGlobal("fetch", fetcher);
  render(dashboard());
  await waitFor(() => expect(analyticsState()).toBe("LIMIT"));
  insightsWindow();
  await waitFor(() => expect(analyticsState()).toBe("READY"));
  const click = (q: string) => fireEvent.click(insightSelectors(q));
  click("[data-insights-view=risks]");
  expect(insightSelectors("[data-risk-kind]")).toBeNull();
  click("[data-risk-filter=cleared]");
  click("[data-risk-state=CLEARED] > summary");
  await waitFor(() => expect(insightSelectors("[data-check-sample]")).toBeTruthy());
  click("[data-check-sample] > summary");
  await waitFor(() => expect(insightSelectors("[data-action=inspect-risk-task]")).toBeTruthy());
  expect(fetcher).toHaveBeenCalledTimes(2);
  click("[data-action=inspect-risk-task]");
  await waitFor(() => expect(insightSelectors("[data-task-detail]")?.textContent).toContain(task.title));
  click("[data-action=inspect-risk-task]");
  expect(insightSelectors("[data-task-detail]")).toBeNull();
  click("[data-action=inspect-risk-task]");
  await waitFor(() => expect(insightSelectors("[data-task-unavailable]")).toBeTruthy());
  expect(document.body.textContent).not.toContain(task.title);
  click("[data-action=recheck-risks]");
  expect(insightSelectors("[data-risk-review]")).toBeNull();
  await waitFor(() => expect(analyticsState()).toBe("denied"));
  expect(fetcher).toHaveBeenCalledTimes(7);
});

it("opens delivery insights, narrows to exact receipts without refetch and drops the report after a denied refresh", async () => {
  const ready = deliveryReport(["BUILDING", "PUBLISHING", "PUBLISHED", "DEPLOYING", "DEPLOY_FAILED", "ROLLING_BACK", "ROLLED_BACK"],
    { published: 1, deployFailed: 1, rolledBack: 1, timeToPublish: band(2), timeToRollback: band(1) });
  const fetcher = vi.fn<(url: string, init: RequestInit) => Promise<Response>>()
    .mockImplementationOnce(async url => insightLimit(url))
    .mockResolvedValueOnce(Response.json({ ...ready, projectIds: ["sales"] })).mockResolvedValueOnce(Response.json({}, { status: 403 }));
  vi.stubGlobal("fetch", fetcher);
  render(dashboard());
  await waitFor(() => expect(analyticsState()).toBe("LIMIT"));
  expect(insightSelectors("[data-metric]")).toBeNull();
  insightsWindow();
  await waitFor(() => expect(analyticsState()).toBe("READY"));
  expect(fetcher.mock.calls[1]![0]).toBe(installedRoutes.devops + "check-history?" + new URLSearchParams(week) + "&projectId=sales");
  for (const metric of ["deployments", "rollbacks"]) {
    const button = insightSelectors('[data-metric="' + metric + '"]');
    expect(button.textContent).toContain("100%");
    fireEvent.click(button);
    fireEvent.click(insightSelectors('[data-day="2026-12-20"]'));
    expect(insightSelectors("[data-check-sample]").dataset.checkSample).toBe(runId);
  }
  const detail = insightSelectors("[data-check-sample]");
  detail.setAttribute("open", "");
  fireEvent(detail, new Event("toggle"));
  await waitFor(() => expect(detail.querySelectorAll("[data-delivery-step]")).toHaveLength(7));
  expect(detail.querySelector("[data-last-delivery=ROLLED_BACK]")).toBeTruthy();
  expect(fetcher).toHaveBeenCalledTimes(2);
  fireEvent.click(insightSelectors('[data-action="refresh-insights"]'));
  expect(insightSelectors("[data-metric]")).toBeNull();
  await waitFor(() => expect(analyticsState()).toBe("denied"));
  expect(document.body.textContent).not.toContain(digest);
  expect(fetcher.mock.calls.some(([, init]) => init.method && init.method !== "GET")).toBe(false);
});

it("does not revive delivery insights when an old window returns after a new gap or expiry", async () => {
  let finish!: (response: Response) => void;
  const fetcher = vi.fn<(url: string, init: RequestInit) => Promise<Response>>()
    .mockImplementationOnce(() => new Promise<Response>(done => { finish = done; }))
    .mockImplementationOnce(async url => Response.json({ ...await insightLimit(url).json(), status: "GAP",
      progress: { ...noSteps, indexed: 0, expected: 1, conflicts: 0 } }))
    .mockResolvedValueOnce(Response.json({}, { status: 401 }));
  vi.stubGlobal("fetch", fetcher);
  render(dashboard());
  await waitFor(() => expect(fetcher).toHaveBeenCalledTimes(1));
  fireEvent.click(insightSelectors('[data-period="14"]'));
  await waitFor(() => expect(analyticsState()).toBe("GAP"));
  expect(fetcher.mock.calls[0]![1].signal!.aborted).toBe(true);
  await act(async () => finish(insightLimit(fetcher.mock.calls[0]![0])));
  expect(analyticsState()).toBe("GAP");
  expect(insightSelectors("[data-metric]")).toBeNull();
  fireEvent.click(insightSelectors('[data-action="refresh-insights"]'));
  await waitFor(() => expect(expire).toHaveBeenCalledTimes(1));
  expect(analyticsState()).toBe("denied");
  expect(insightSelectors("[data-history-progress]")).toBeNull();
});

it("ranks separate runs of the same MR by receipt clocks and leaves unfinished delivery out of completed spans", async () => {
  const report = deliveryReport(["BUILDING", "PUBLISHING", "PUBLISHED"], { published: 1, timeToPublish: band(2) });
  const row = report.items[0]!;
  const second = { ...row, eventId: "audit-" + "2".repeat(64), check: { ...row.check, runId: "pipeline-run-" + "a".repeat(48) },
    delivery: { ...row.delivery, artifactId: undefined, mergeReceivedAt: late(10),
      steps: [{ ...row.delivery.steps[0], observedAt: late(10), receivedAt: late(13), processedAt: late(40) }] } };
  const both = { ...report, trend: historyTrend(2), items: [row, second], progress: { ...report.progress, expected: 2, indexed: 2, deliveryExpected: 4, deliveryIndexed: 4 },
    summary: { ...report.summary, succeeded: 2, complete: 2, attempts: 6, elapsed: { ...summary.elapsed, samples: 2 },
      firstClaim: { ...summary.firstClaim, samples: 2 }, tasks: { ...summary.tasks, samples: 2 } },
    deliverySummary: { ...report.deliverySummary, tracked: 2, mergeWait: { ...band(86_400_000_009), samples: 2, p50Us: 86_400_000_002 } } };
  await expect(readHistory(both)).resolves.toMatchObject({ status: "READY", deliverySummary: both.deliverySummary });
  await expect(readHistory({ ...both, deliverySummary: { ...both.deliverySummary,
    mergeWait: { ...both.deliverySummary.mergeWait, p50Us: 86_400_000_009 } } })).rejects.toThrow();
});

it("verifies every signed delivery transition and all receipt clocks before exposing the history", async () => {
  const report = deliveryReport(["BUILDING", "PUBLISHING", "PUBLISHED"], { published: 1, timeToPublish: band(2) });
  const { items: [item], progress, deliverySummary } = report;
  const { delivery } = item!;
  const [first, second, third] = delivery.steps;
  const change = (patch: object) => ({ items: [{ ...item, delivery: { ...delivery, ...patch } }] });
  const middle = (patch: object) => change({ steps: [first, { ...second, ...patch }, third] });
  for (const invalid of [
    change({ mergeCommit: "a".repeat(64) }), change({ mergeReceivedAt: observedAt }), change({ pushReceivedAt: observedAt }),
    change({ mergeReceivedAt: late(4) }), change({ artifactId: undefined }), change({ artifactId: "artifact-wrong" }),
    change({ steps: [] }), middle({ version: 1 }), middle({ phase: "PENDING" }), middle({ phase: "DEPLOYING" }),
    middle({ phase: "BUILD_FAILED" }), middle({ attempt: 2 }), middle({ sourceDigest: "unverified" }),
    middle({ observedAt: late(2) }), middle({ receivedAt: late(3) }), middle({ processedAt: late(4) }),
    middle({ processedAt: late(57) }), { items: [{ ...item, check: checkSample }], summary },
    { progress: { ...progress, lastProcessedAt: late(7) } }, { progress: { ...progress, deliveryExpected: 4 } },
    { progress: { ...progress, deliveryIndexed: 2, deliveryExpected: 2 } }, { deliverySummary: undefined },
    { deliverySummary: { ...deliverySummary, mergeWait: band(86_400_000_001) } },
    { deliverySummary: { ...deliverySummary, timeToPublish: band(3) } }
  ]) await expect(readHistory({ ...report, ...invalid })).rejects.toThrow();
  for (const phases of [["BUILD_FAILED"], ["BUILDING", "BUILDING", "BUILDING", "BUILDING"],
    ["BUILDING", "SUPERSEDED", "BUILDING"], ["BUILDING", "BUILT", "PUBLISHING", "PUBLISH_FAILED"]]) {
    await expect(readHistory(deliveryReport(phases, {}))).rejects.toThrow();
  }
  const active = deliveryReport(["BUILDING"], {});
  await expect(readHistory({ ...active, items: [{ ...active.items[0], delivery: { ...active.items[0]!.delivery, artifactId: artifact.id } }] })).rejects.toThrow();
});

it("checks project membership, receipt identity, continuous progress and raw ranks for terminal history", async () => {
  const item = { projectId: "sales", eventId: "audit-" + "1".repeat(64), version: 5, processedAt: finished, receivedAt: finished, check: checkSample };
  const progress = { ...noSteps, expected: 1, indexed: 1, conflicts: 0, through: { startedAt: observedAt, runId }, lastProcessedAt: finished };
  const full = { scope: archive.scope, window: week, observedAt: finished, evidenceDigest: digest, status: "READY",
    projectIds: ["cart", "sales"], items: [item], summary, progress, deliverySummary: noDeliveries, trend: historyTrend(0), risks: { policyVersion: 1, items: [] } };
  await expect(readHistory(full)).resolves.toMatchObject({ items: [checkSample], status: "READY" });
  const gap = { ...full, status: "GAP", items: [], progress: { ...progress, expected: 3, conflicts: 1 }, summary: undefined, deliverySummary: undefined, trend: undefined, risks: undefined, evidenceDigest: undefined };
  await expect(readHistory(gap, { devops: "/api/devops/v1/", hosting: "/api/paas/v1/" })).resolves.toMatchObject({ status: "GAP" });
  const lateProgress = { expected: 1, indexed: 0, conflicts: 0, deliveryExpected: 3, deliveryIndexed: 3, deliveryConflicts: 0 };
  await expect(readHistory({ ...gap, progress: lateProgress })).resolves.toMatchObject({ status: "GAP" });
  const limit = { ...gap, status: "LIMIT", progress: undefined };
  await expect(readHistory(limit)).resolves.toMatchObject({ status: "LIMIT" });
  for (const invalid of [{ projectIds: ["sales"] }, { items: [{ ...item, projectId: "other" }] }, { scope: { tenantId: "other" } },
    { summary: { ...summary, elapsed: band(42) } }, { progress: { ...progress, through: undefined } }, { progress: { ...progress, expected: 2 } },
    { progress: { ...progress, lastProcessedAt: observedAt } }, { items: [{ ...item, processedAt: observedAt }] },
    { items: [{ ...item, receivedAt: "2026-12-20T01:02:05Z" }] }, { items: [{ ...item, eventId: "other" }] },
    { risks: undefined }, { ...gap, risks: full.risks }, { ...limit, risks: full.risks },
    { trend: undefined }, { trend: historyTrend(1) }, { ...gap, trend: full.trend }, { ...limit, trend: full.trend },
    { ...limit, progress }, { ...gap, deliverySummary: noDeliveries }, { ...limit, deliverySummary: noDeliveries },
    { ...gap, progress: { ...lateProgress, deliveryConflicts: 1 } }, { ...gap, progress: { ...lateProgress, deliveryExpected: 14 } },
    { progress: { ...progress, deliveryExpected: undefined } }, { ...gap, items: [item] }, { ...gap, summary }, { ...gap, progress }]) {
    await expect(readHistory({ ...full, ...invalid })).rejects.toThrow();
  }
});

it("binds both metrics routes to the exact scope, checks nearest ranks, and never accepts a truncated report", async () => {
  const read = (data: unknown, window = week, routes = installedRoutes) => {
    const fetcher = vi.fn<(url: string) => Promise<Response>>(async () => Response.json(data));
    vi.stubGlobal("fetch", fetcher);
    const result = checkMetrics(routes, "browser", "tenant", "sales", window, new AbortController().signal);
    expect(fetcher.mock.calls[0]?.[0]).toBe(routes.devops + "projects/sales/check-metrics?" + new URLSearchParams(window));
    return result;
  };
  await expect(read(metricReport)).resolves.toEqual(metricReport);
  const single = { ...week, pipelineId: "orders" };
  const limited = { ...metricReport, status: "LIMIT", window: single, evidenceDigest: undefined, summary: undefined, items: [] };
  await expect(read(limited, single, { devops: "/api/devops/v1/", hosting: "/api/paas/v1/" })).resolves.toMatchObject({ status: "LIMIT" });
  for (const invalid of [{ scope: { tenantId: "foreign" } }, { projectId: "elsewhere" }, { status: "LIMIT" },
    { evidenceDigest: "" }, { window: single }, { items: [checkSample, checkSample] },
    { summary: { ...summary, elapsed: band(2000000) } }, { summary: { ...summary, replays: 0 } },
    ...[{ reason: "CANCELLED" }, { startedAt: week.until }, { elapsedUs: 2000000 }, { taskUs: 2100000 },
      { coverage: "MISSING" }, { reclaimedAttempts: 1 }, { retriedAttempts: -1 }, { replay: 1 },
      { startedAt: "2026-12-20T01:02:03.0000001Z" }].map(fields => ({ items: [{ ...checkSample, ...fields }] }))]) {
    await expect(read({ ...metricReport, ...invalid })).rejects.toThrow();
  }
});

it("only reads MR timing on demand, preserving exact microseconds and changing coverage without reusing totals", async () => {
  let value: unknown = { ...timing, tasks: [{ ...timing.tasks[0], checkout, snapshot: sourceReceipt }, ...timing.tasks.slice(1)] };
  const reads = changesAPI(path => path === "projects/sales/changes" ? listPage([archiveRow]) :
    path === changePath + "?pipelineId=orders" ? Response.json(timed) : path === timingPath ? Response.json(value) : missing());
  render(changes());
  fireEvent.click(await changesButton());
  fireEvent.click(await screen.findByRole("button", { name: /检查耗时|Check timing/ }));
  const panel = (coverage: string) => document.querySelector('[data-change-timing="ready"][data-coverage="' + coverage + '"]');
  await waitFor(() => expect(panel("COMPLETE")).toBeTruthy());
  const count = () => reads.mock.calls.filter(([url]) => url.endsWith(timingPath)).length;
  expect(count()).toBe(1);
  expect(panel("COMPLETE")!.textContent).toContain("2.000001 s");
  expect(panel("COMPLETE")!.textContent).toContain("150.001 ms");
  const fetchTask = panel("COMPLETE")!.querySelector("[data-timing-stage=FETCH]")!;
  fireEvent.click(fetchTask.querySelector("summary")!);
  const receipt = fetchTask.querySelector("[data-checkout-receipt=HEAD]")!;
  const hashes = receipt.querySelectorAll("summary");
  expect(Array.from(hashes, item => item.getAttribute("aria-label"))).toEqual(
    [sourceReceipt.headCommit, sourceReceipt.trustedBaseCommit, sourceReceipt.archiveDigest]);
  fireEvent.click(hashes[2]!);
  expect(hashes[2]!.parentElement?.querySelector(":scope > code")?.textContent).toBe(sourceDigest);
  for (const field of ["CHECKOUT@1", sourceDigest, candidate.headCommit, "542 B", "3156 B"]) expect(receipt.textContent).toContain(field);
  const verification = panel("COMPLETE")!.querySelector<HTMLElement>("[data-timing-stage=VERIFY]")!;
  fireEvent.click(verification.querySelector("summary")!);
  expect(verification.querySelector('[data-check-step=GO_TEST][data-result=PASSED]')?.textContent).toMatch(/Go /);
  expect(verification.querySelector('[data-check-step=GO_VET][data-result=PASSED]')?.textContent).toMatch(/通过|Passed/);
  expect(count()).toBe(1);
  expect(document.querySelector('[data-timing-stage=REPORT][data-attempt="1"]')?.textContent).toContain("0 µs");
  value = { ...noTasks, coverage: "PARTIAL", tasks: [{ ...verify, reclaimed: true }] };
  fireEvent.click(chainButton("refresh-timing")!);
  expect(panel("COMPLETE")).toBeNull();
  await waitFor(() => expect(panel("PARTIAL")).toBeTruthy());
  expect(panel("PARTIAL")!.textContent).toMatch(/已接管|Reclaimed/);
  expect(panel("PARTIAL")!.textContent).not.toContain("150.001 ms");
  expect(panel("PARTIAL")!.querySelector("[data-check-step]")).toBeNull();
  expect(panel("PARTIAL")!.textContent).toMatch(/本次核验没有步骤回执|No step receipt/);
  value = noTasks;
  fireEvent.click(chainButton("refresh-timing")!);
  await waitFor(() => expect(panel("MISSING")).toBeTruthy());
  expect(document.querySelector("[data-timing-stage]")).toBeNull();
  expect(panel("MISSING")!.textContent).not.toContain("0 µs");
  expect(count()).toBe(3);
});

const execution = { revision: 3, revisionDigest: digest, checkout, graph: sourceGraph() };
const graphTiming = {
  ...timing, execution,
  tasks: [
    { ...timing.tasks[0], checkout, snapshot: sourceReceipt },
    { ...verify, verification: { ...passedSteps, waves: sourcePlan().waves }, nodeStates: { GO_TEST: "PASSED", GO_VET: "PASSED" } },
    { ...timing.tasks[2], reportConfirmed: true }
  ]
};
const testProof = { task: { id: "GO_TEST", version: 1 }, planDigest: "sha256:" + "2".repeat(64),
  toolchainImageDigest: toolchain, sourceArchiveDigest: sourceDigest, contentDigest: "sha256:" + "3".repeat(64) };
const vetProof = { ...testProof, task: { id: "GO_VET", version: 1 }, contentDigest: "sha256:" + "4".repeat(64) };
const graphWithReceipts = { ...graphTiming, tasks: [graphTiming.tasks[0],
  { ...graphTiming.tasks[1], nodeReceipts: { GO_TEST: testProof, GO_VET: vetProof } }, graphTiming.tasks[2]] };

it("follows admitted graph nodes to the correct attempt without looking up the active pipeline", async () => {
  const node = { task: "GO_VET", attempt: 2 };
  const reads = changesAPI(path => path === "projects/sales/changes" ? listPage([archiveRow]) :
    path.startsWith("runs/") ? output({ type: "PAGE", page: { ...chunks(0, 0).page, node } },
      { ...insight(0), node }, { ...endLog(0), node }) :
    path === timingPath ? Response.json({ ...graphTiming, coverage: "PARTIAL", taskUs: undefined, gapUs: undefined,
      tasks: [graphTiming.tasks[0], { ...verify, elapsedUs: 0, completedAt: verify.startedAt },
        { ...graphTiming.tasks[1], attempt: 2, reclaimed: true }, graphTiming.tasks[2]] }) : Response.json(timed));
  render(changes());
  fireEvent.click(await changesButton());
  fireEvent.click(await screen.findByRole("button", { name: /检查耗时|Check timing/ }));
  await waitFor(() => expect(document.querySelector("[data-run-graph=parallel][data-graph-revision='3']")).toBeTruthy());
  const buttons = Array.from(document.querySelectorAll<HTMLButtonElement>("button[data-run-node]"));
  expect(buttons.map(node => node.dataset.runNode)).toEqual(["CHECKOUT", "GO_TEST", "GO_VET", "REPORT"]);
  expect(buttons.map(node => node.dataset.nodeState)).toEqual(["CONFIRMED", "PASSED", "PASSED", "CONFIRMED"]);
  buttons[0]!.focus();
  fireEvent.keyDown(buttons[0]!, { key: "End" });
  expect(document.activeElement).toBe(buttons[3]!);
  fireEvent.keyDown(buttons[3]!, { key: "ArrowLeft" });
  expect(document.activeElement).toBe(buttons[2]!);
  expect(document.querySelector("[data-timing-stage] details[open]")).toBeNull();
  expect(reads.mock.calls.some(([url]) => url.includes("log-stream"))).toBe(false);
  fireEvent.click(buttons[2]!);
  await waitFor(() => expect(document.querySelector("[data-attempt='2'][data-node-stream=GO_VET][data-log-stream=complete]")).toBeTruthy());
  expect(document.activeElement).toBe(buttons[2]);
  expect(reads.mock.calls.at(-1)?.[0]).toContain("runs/" + runId + "/log-stream?afterSequence=0&lang=zh-CN&node=GO_VET&attempt=2");
  expect(document.querySelector("[data-attempt='1'] details[open]")).toBeNull();
  fireEvent.click(buttons[3]!);
  expect(document.querySelector("[data-node-stream]")).toBeNull();
  expect(document.activeElement?.matches("[data-timing-stage=REPORT] details[open] summary")).toBe(true);
  expect(reads.mock.calls.filter(([url]) => url.endsWith(timingPath))).toHaveLength(1);
  expect(reads.mock.calls.some(([url]) => url.endsWith("pipelines/orders"))).toBe(false);
});

const outputNode = { task: "GO_TEST", attempt: 1 } as const;
const nodeHead = {
  ...nodeFrame(3, [1, 1], [1, 2], [1, 3], [1, 4]).page, afterSequence: 0, node: outputNode, hasMore: true
};
const nodeTail = { ...nodeFrame(7, [1, 5]).page, node: outputNode };
const nodeLog = (task: string, attempt = 1) => document.querySelector<HTMLButtonElement>(
  `[data-timing-stage=VERIFY][data-attempt="${attempt}"] [data-node-record="${task}"] button[data-action=read-node-log]`)!;

const nodeButton = (task: string) => document.querySelector<HTMLButtonElement>(`button[data-run-node="${task}"]`)!;
const vetNode = { task: "GO_VET", attempt: 1 } as const;
const pendingGraph = {
  ...noTasks, execution, coverage: "OPEN", checkState: "VERIFYING", elapsedUs: undefined, completedAt: undefined,
  firstClaimUs: timing.firstClaimUs,
  tasks: [graphTiming.tasks[0], { ...verify, completedAt: undefined, elapsedUs: undefined,
    nodeStates: { GO_TEST: "RESERVED", GO_VET: "RESERVED" } }]
};
const pendingFlow = { ...flow, stages: stages("RUNNING"), history: [], completedAt: undefined, checkState: "VERIFYING" };
const pendingTimeline = { ...state, checks: [{ ...state.checks[0], state: "VERIFYING" }], flows: [pendingFlow],
  deliveries: [], artifacts: [] };
const pendingDetail = { ...archive, flow: pendingFlow, delivery: undefined };
const nodeURL = (id: string, sequence = 0) =>
  "runs/" + runId + "/log-stream?afterSequence=" + sequence + "&lang=zh-CN&node=" + id + "&attempt=1";

const fileNode = <ID extends string>(nodeId: ID, attempt = 1) => ({ nodeId, task: "SOURCE_FILE_SIZE", attempt } as const);
const fileBlock = (nodeId: string, sequence: number, attempt = 1, nodeSequence = 1) => ({
  ...chunks(0, sequence).page.chunks[0]!, attempt, nodeId, nodeSequence,
  step: { ordinal: 4, kind: "SOURCE_FILE_SIZE" }, content: "[stdout] " + nodeId + "/" + attempt + "\n"
});
const fileEvidence = (nodeId: string, key = "5") => ({ ...testProof, task: sizeNode().task, nodeId,
  contentDigest: "sha256:" + key.repeat(64) });
const scriptExecution = { ...execution, graph: { nodes: [...sourceGraph().nodes, sizeNode(),
  sizeNode("script-2", "GO", 3, ["GO_TEST", "script-1"]), sizeNode("script-4", "ALL", 4, ["GO_VET"])] } };

it("keeps six independent previews and archive batches separate by instance and retry across pages", async () => {
  let push!: (...frames: unknown[]) => void;
  const body = stream(new ReadableStream<Uint8Array>({
    start(controller) { push = (...frames) => controller.enqueue(new TextEncoder().encode(frames.map(line).join(""))); }
  }));
  vi.stubGlobal("fetch", vi.fn().mockResolvedValueOnce(Response.json(state)).mockResolvedValueOnce(body));
  render(view()); load();
  fireEvent.click(await screen.findByRole("button", { name: /跟随输出|Follow output/ }));
  const at = new Date().toISOString();
  const preview = (id: string, attempt = 1) => ({ ...sample("SOURCE_FILE_SIZE", at),
    node: fileNode(id, attempt), content: "[stdout] preview-" + id + "/" + attempt + "\n" });
  const batch = (after: number, blocks: ReturnType<typeof fileBlock>[], previews?: unknown[]) => {
    const seq = blocks.at(-1)?.sequence ?? after;
    // These frames use the live clock. Archive expiry must use that same clock.
    const expiresAt = new Date(Date.parse(at) + 60_000).toISOString();
    const frame = { type: "PAGE", page: { ...chunks(after, seq).page, readAt: at,
      chunks: blocks.map(block => ({ ...block, expiresAt })) }, previews };
    return [frame, { ...insight(seq), observedAt: at }];
  };
  await act(async () => push(...batch(0, [], [sample("GO_TEST", at), sample("GO_VET", at),
    ...[1, 2, 3, 4].map(i => preview("script-" + i))])));
  await waitFor(() => expect(document.querySelectorAll("[data-log-preview]")).toHaveLength(6));
  expect(document.querySelector("[data-log-preview=script-1]")?.textContent).not.toContain("preview-script-2");
  await act(async () => push(...batch(0, [fileBlock("script-2", 1)], [preview("script-1"), preview("script-2", 2)])));
  expect(document.querySelector('[data-log-preview=script-2][data-attempt="2"]')?.textContent).toContain("preview-script-2/2");
  expect(document.querySelector('[data-log-node=script-2][data-attempt="1"]')?.textContent).toContain("script-2/1");
  await act(async () => push(...batch(1, [fileBlock("script-1", 2), fileBlock("script-2", 3, 2)])));
  expect(document.querySelectorAll("[data-log-preview]")).toHaveLength(0);
  const archived = () => [...document.querySelectorAll<HTMLElement>("[data-log-node]")].map(el =>
    [el.dataset.logNode, el.dataset.attempt, el.closest("section")?.querySelector("pre")?.textContent]);
  const expected = [["script-2", "1", "[stdout] script-2/1\n"], ["script-1", "1", "[stdout] script-1/1\n"],
    ["script-2", "2", "[stdout] script-2/2\n"]];
  expect(archived()).toEqual(expected);
  await act(async () => push(...batch(3, [fileBlock("script-1", 4)])));
  await waitFor(() => expect(document.querySelector('[data-log-stream=interrupted]')).toBeTruthy());
  expect(archived()).toEqual(expected);
});

it("retains instance order across manual pages and stream reconnects without capping serial history at 6144", async () => {
  const client = deliveryClient("tenant", "browser", installedRoutes).log;
  const signal = new AbortController().signal;
  const first = { ...chunks(0, 4).page, hasMore: true,
    chunks: [fileBlock("script-1", 1), fileBlock("script-1", 2, 1, 2), fileBlock("script-1", 3, 1, 3), fileBlock("script-2", 4)] };
  const duplicate = { ...chunks(4, 5).page, chunks: [fileBlock("script-1", 5)] };
  const next = { ...duplicate, chunks: [fileBlock("script-1", 5, 2)] };
  vi.stubGlobal("fetch", vi.fn()
    .mockResolvedValueOnce(Response.json(first)).mockResolvedValueOnce(Response.json(duplicate))
    .mockResolvedValueOnce(output({ type: "PAGE", page: duplicate }, insight(5), endLog(5)))
    .mockResolvedValueOnce(Response.json(next))
    .mockResolvedValueOnce(Response.json({ ...chunks(6143, 6144).page, chunks: [fileBlock("script-4", 6144, 1, 1024)] }))
    .mockResolvedValueOnce(Response.json(chunks(6144, 6145).page)));
  const { history } = await client.page(runId, 0, signal);
  await expect(client.page(runId, 4, signal, history)).rejects.toThrow();
  const receive = vi.fn();
  await expect(client.follow(runId, 4, "en", signal, receive, undefined, history)).rejects.toThrow();
  expect(receive).not.toHaveBeenCalled();
  await expect(client.page(runId, 4, signal, history)).resolves.toMatchObject({ chunks: next.chunks });
  await expect(client.page(runId, 6143, signal)).resolves.toMatchObject({ chunks: [{ sequence: 6144 }] });
  await expect(client.page(runId, 6144, signal)).resolves.toMatchObject({ chunks: [{ sequence: 6145 }] });
});

it("matches node identity on every frame and archive chunk, including global and local sequence limits", async () => {
  const selected = fileNode("script-2", 2);
  const block = fileBlock("script-2", 5121, 2);
  const page = { ...chunks(0, 5121).page, node: selected, chunks: [block] };
  const signal = new AbortController().signal;
  const read = (data: unknown) => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValueOnce(Response.json(data)));
    return readNodeLog(installedRoutes, "browser", runId, selected, undefined, signal);
  };
  await expect(read(page)).resolves.toMatchObject({ content: "[stdout] script-2/2\n" });
  for (const change of [{ nodeId: "script-1" }, { attempt: undefined }, { attempt: 1 }, { nodeId: undefined },
    { nodeSequence: undefined }, { step: { kind: "SOURCE_FILE_SIZE", ordinal: 3 } },
    { step: { kind: "GO_TEST", ordinal: 1 } }, { sequence: 5122 }, { sequence: 6145 }, { nodeSequence: 1025 }]) {
    await expect(read({ ...page, nextSequence: "sequence" in change ? change.sequence : 5121,
      chunks: [{ ...block, ...change }] })).rejects.toThrow();
  }
  const other = fileNode("script-1", 2);
  const head = { type: "PAGE", page };
  const note = { ...insight(5121), node: selected };
  const end = { ...endLog(5121), node: selected };
  for (const frames of [
    [{ ...head, page: { ...page, node: other } }, note, end],
    [head, { ...note, node: other }, end], [head, note, { ...end, node: other }],
    [{ ...chunks(0, 0), page: { ...chunks(0, 0).page, node: selected }, previews: [{ ...sample(), node: other }] },
      { ...insight(0), node: selected }, { ...endLog(0), node: selected }]
  ]) {
    const received = vi.fn();
    vi.stubGlobal("fetch", vi.fn().mockResolvedValueOnce(output(...frames)));
    await expect(deliveryClient("tenant", "browser", installedRoutes).log.follow(runId, 0, "en", signal, received, selected))
      .rejects.toThrow();
    expect(received).toHaveBeenCalledTimes(frames[0] === head && frames[1] === note ? 1 : 0);
  }
});

it("checks the frozen instance order, direct parents, task versions and independent completion after failure", async () => {
  const base = { ...timed, flow: { ...timed.flow, checkState: "FAILED" } };
  const read = (body: unknown) => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValueOnce(Response.json(body)));
    return changeTiming(installedRoutes, "browser", base as Parameters<typeof changeTiming>[2], new AbortController().signal);
  };
  const waves = [["GO_TEST", "GO_VET", "script-1"], ["script-2", "script-4"]];
  const steps = [...passedSteps.steps, ...["FAILED", "NOT_RUN", "PASSED"].map((conclusion, pos) => ({
    ordinal: 4, kind: "SOURCE_FILE_SIZE", nodeId: "script-" + [1, 2, 4][pos], conclusion
  }))];
  const verification = { conclusion: "FAILED", steps, waves };
  const nodeStates = { GO_TEST: "PASSED", GO_VET: "PASSED", "script-1": "FAILED", "script-4": "PASSED" };
  const nodeReceipts = { "script-1": fileEvidence("script-1"), "script-4": fileEvidence("script-4", "6") };
  const slow = { reservedAt: verify.startedAt, settledAt: verify.completedAt, elapsedUs: verify.elapsedUs };
  const early = { reservedAt: verify.startedAt, settledAt: verify.startedAt, elapsedUs: 0 };
  const nodeTimings = { GO_TEST: slow, GO_VET: early, "script-1": slow, "script-4": early };
  const data = (patch = {}, execution: unknown = scriptExecution) => ({ ...graphTiming, checkState: "FAILED", execution,
    tasks: [graphTiming.tasks[0], { ...verify, verification, nodeStates, nodeTimings, nodeReceipts, ...patch }, graphTiming.tasks[2]] });
  await expect(read(data())).resolves.toEqual(data());
  const first = steps[2]!;
  for (const patch of [
    { nodeStates: { ...nodeStates, "script-3": "PASSED" } },
    { nodeTimings: { ...nodeTimings, GO_VET: slow } },
    { nodeTimings: { ...nodeTimings, "script-4": undefined } }, { nodeReceipts: undefined },
    { nodeTimings: { ...nodeTimings, "script-2": early } },
    { nodeReceipts: { ...nodeReceipts, "script-1": fileEvidence("script-4") } },
    { nodeReceipts: { ...nodeReceipts, "script-1": fileEvidence("script-1", "6") } },
    { nodeReceipts: { ...nodeReceipts, "script-1": { ...fileEvidence("script-1"), nodeId: undefined } } },
    { nodeReceipts: { ...nodeReceipts, GO_TEST: { ...testProof, nodeId: "GO_TEST" } } },
    { verification: { ...verification, waves: [waves.flat()] } },
    { verification: { ...verification, steps: [...steps.slice(0, 2), steps[3], first, steps[4]] } },
    ...[{ ordinal: 3 }, { nodeId: undefined }, { nodeId: "script-4" }, { kind: "GO_TEST" }].map(change =>
      ({ verification: { ...verification, steps: [...steps.slice(0, 2), { ...first, ...change }, ...steps.slice(3)] } })),
    { verification: { ...verification, steps: steps.map((s, i) => i === 4 ? { ...s, conclusion: "NOT_RUN" } : s) },
      nodeStates: { ...nodeStates, "script-4": undefined }, nodeTimings: undefined, nodeReceipts: undefined },
    { verification: { ...verification, steps: steps.map((s, i) => i === 3 ? { ...s, conclusion: "PASSED" } : s) },
      nodeStates: { ...nodeStates, "script-2": "PASSED" } }
  ]) await expect(read(data(patch))).rejects.toThrow();
  for (const bad of [{ nodeId: "script-8" }, { needs: ["script-2"] }, { command: "ignored" },
    { script: { ...sizeNode().script, maxFileKiB: 0 } }, { task: { id: "SOURCE_FILE_SIZE", version: 2 } },
    { script: { ...sizeNode().script, scriptDigest: digest } }]) {
    const nodes = scriptExecution.graph.nodes.map((n, i) => i === 2 ? { ...n, ...bad } : n);
    await expect(read(data({}, { ...execution, graph: { nodes } }))).rejects.toThrow();
  }
});

it("keeps the exact attempt and instance when changing graph selection and expanding archived evidence", async () => {
  const clock = { reservedAt: verify.startedAt, settledAt: verify.startedAt, elapsedUs: 0 };
  const active = { ...pendingGraph, execution: scriptExecution, tasks: [pendingGraph.tasks[0],
    { ...verify, elapsedUs: 0, completedAt: verify.startedAt, nodeStates: { "script-1": "FAILED" },
      nodeTimings: { "script-1": clock }, nodeReceipts: { "script-1": fileEvidence("script-1") } },
    { ...pendingGraph.tasks[1], attempt: 2, nodeStates: { GO_TEST: "PASSED", GO_VET: "PASSED", "script-1": "PASSED",
      "script-2": "RESERVED", "script-4": "CANCELLED" },
      nodeTimings: { "script-1": clock, "script-2": { reservedAt: verify.startedAt }, "script-4": clock }, nodeReceipts: { "script-1": fileEvidence("script-1", "7") } }] };
  const calls: string[] = [];
  let resume!: (response: Response) => void;
  const late = new Promise<Response>(resolve => { resume = resolve; });
  const reads = changesAPI(path => {
    if (path === "projects/sales/changes") return listPage([{ ...archiveRow, checkState: "VERIFYING" }]);
    if (path === timingPath) return Response.json(active);
    if (!path.startsWith("runs/")) return Response.json(pendingDetail);
    calls.push(path);
    if (path.includes("/logs?")) return Response.json({ ...chunks(0, 3001).page, node: fileNode("script-1"),
      chunks: [fileBlock("script-1", 3001)] });
    if (path.includes("node=script-1")) return late;
    const node = fileNode("script-2", 2);
    return output({ type: "PAGE", page: { ...chunks(0, 4097).page, node, chunks: [fileBlock("script-2", 4097, 2)] } },
      { ...insight(4097), node }, { ...endLog(4097), node });
  });
  render(changes());
  fireEvent.click(await changesButton());
  fireEvent.click(await screen.findByRole("button", { name: /检查耗时|Check timing/ }));
  await waitFor(() => expect(document.querySelector("[data-run-graph=custom]")).toBeTruthy());
  expect(document.querySelector("[data-frozen-script] summary")?.getAttribute("aria-label")).toBe(sizeTask.script.scriptDigest);
  expect(document.querySelector("[data-run-needs=script-2]")?.textContent).toContain("GO_TEST + script-1");
  expect(document.querySelector("[data-run-needs=script-4]")?.textContent).toContain("GO_VET");
  expect(document.querySelector("[data-run-needs=REPORT]")?.textContent).toContain("script-2 + script-4");
  expect(calls).toHaveLength(0);
  fireEvent.click(nodeButton("script-4"));
  expect(calls).toHaveLength(0);
  fireEvent.click(nodeButton("script-1"));
  await waitFor(() => expect(calls).toHaveLength(1));
  const signal = reads.mock.calls.at(-1)![1].signal;
  fireEvent.click(nodeButton("script-2"));
  await waitFor(() => expect(document.querySelector('[data-node-stream="script-2"][data-attempt="2"] [data-log-node="script-2"]')).toBeTruthy());
  expect(signal?.aborted).toBe(true);
  expect(calls).toEqual(["script-1", "script-2"].map(id => nodeURL(id).replace("attempt=1", "attempt=2")));
  await act(async () => resume(refused()));
  expect(document.querySelector("[data-node-stream]")?.textContent).toContain("script-2/2");
  expect(document.querySelector('[data-node-stream="script-1"]')).toBeNull();
  const first = '[data-timing-stage=VERIFY][data-attempt="1"]';
  fireEvent.click(document.querySelector(first + " > details > summary")!);
  fireEvent.click(document.querySelector(first + " [data-node-receipt=script-1] > summary")!);
  await waitFor(() => expect(document.querySelector(first + " [data-receipt-digest=contentDigest] summary")?.getAttribute("aria-label"))
    .toBe(fileEvidence("script-1").contentDigest));
  fireEvent.click(nodeLog("script-1", 1));
  await waitFor(() => expect(document.querySelector("[data-node-log=ready]")?.textContent).toContain("script-1/1"));
  expect(calls.at(-1)).toBe("runs/" + runId + "/logs?afterSequence=0&node=script-1&attempt=1");
  expect(document.querySelector("[data-node-stream]")).toBeNull();
});

it("opens the exact task receipt in an unfinished attempt without loading a catalog, a sibling receipt or logs", async () => {
  const partial = { ...pendingGraph, tasks: [pendingGraph.tasks[0], {
    ...pendingGraph.tasks[1], nodeStates: { GO_VET: "RESERVED", GO_TEST: "FAILED" },
    nodeTimings: { GO_TEST: { reservedAt: verify.startedAt, settledAt: verify.completedAt, elapsedUs: 850000 } },
    nodeReceipts: { GO_TEST: testProof }
  }] };
  const reads = changesAPI(path => path === "projects/sales/changes" ? listPage([{ ...archiveRow, checkState: "VERIFYING" }]) :
    path === timingPath ? Response.json(partial) : path.includes("/logs?") ? Response.json(nodeHead) : Response.json(pendingDetail));
  render(changes());
  fireEvent.click(await changesButton());
  fireEvent.click(await screen.findByRole("button", { name: /检查耗时|Check timing/ }));
  const attempt = "[data-timing-stage=VERIFY][data-attempt='1']";
  const record = () => document.querySelector<HTMLDetailsElement>(attempt + " [data-node-record=GO_TEST] [data-node-receipt=GO_TEST]")!;
  await waitFor(() => expect(record()).toBeTruthy());
  expect(document.querySelector("[data-node-receipt=GO_VET]")).toBeNull();
  expect(nodeButton("GO_TEST").dataset.nodeState).toBe("FAILED");
  const count = reads.mock.calls.length;
  fireEvent.click(document.querySelector(attempt + " > details > summary")!);
  expect(record().open).toBe(false);
  expect(record().textContent).toContain("GO_TEST@1");
  const summary = record().querySelector("summary")!;
  fireEvent.click(summary);
  await waitFor(() => expect(record().querySelectorAll("[data-receipt-digest]")).toHaveLength(4));
  const hashes = Array.from(record().querySelectorAll("[data-receipt-digest] summary"));
  expect(hashes.map(hash => hash.getAttribute("aria-label"))).toEqual([
    testProof.planDigest, toolchain, sourceDigest, testProof.contentDigest
  ]);
  fireEvent.click(hashes[3]!);
  expect(hashes[3]!.parentElement!.querySelector(":scope > code")?.textContent).toBe(testProof.contentDigest);
  expect(reads).toHaveBeenCalledTimes(count);
  fireEvent.click(nodeLog("GO_TEST"));
  await waitFor(() => expect(document.querySelector("[data-node-log=ready]")).toBeTruthy());
  fireEvent.click(summary);
  await waitFor(() => expect(record().querySelector("[data-receipt-digest]")).toBeNull());
  expect(document.querySelector("[data-node-log=ready]")).toBeTruthy();
  expect(reads).toHaveBeenCalledTimes(count + 1);
});

it("distinguishes two runs of the same MR and commit even when their last eight digits match", async () => {
  const otherId = runId.slice(0, -9) + "a" + runId.slice(-8);
  const picks = [archiveRow, { ...archiveRow, runId: otherId }];
  const reads = changesAPI(path => {
    const match = picks.find(pick => path === `projects/sales/changes/${pick.runId}?pipelineId=orders`);
    if (match) return Response.json({ ...pendingDetail, flow: { ...pendingFlow, runId: match.runId } });
    const timing = picks.find(pick => path === `projects/sales/changes/${pick.runId}/timing?pipelineId=orders`);
    return timing ? Response.json({ ...pendingGraph, runId: timing.runId }) : missing();
  });
  render(<LocaleProvider><WorkflowTrace tenant="tenant" project="sales" credential="browser"
    routes={installedRoutes} members={picks} onExpired={vi.fn()} /></LocaleProvider>);
  fireEvent.click(projectAction("show-workflow"));
  const nodes = (stage: string) => Array.from(document.querySelectorAll<HTMLButtonElement>(`[data-workflow-stage=${stage}]`));
  await waitFor(() => expect(nodes("CHECK")).toHaveLength(2));
  const labels = picks.map(item => "…" + item.runId.slice(-9));
  expect(Array.from(document.querySelectorAll("[data-workflow-run]"), el => el.textContent)).toEqual(labels);
  expect(document.querySelector("[data-workflow]")?.textContent).toMatch(/运行 ?2|Runs ?2/);
  for (const [i, pick] of picks.entries()) {
    const check = nodes("CHECK")[i]!;
    expect(check.getAttribute("aria-label")).toContain(labels[i]);
    expect(check.title).toBe(check.getAttribute("aria-label"));
    fireEvent.click(check);
    const panel = document.querySelector("[data-workflow-pipeline]")!;
    expect(panel.querySelector("strong")!.textContent).toContain(labels[i]);
    await waitFor(() => expect(panel.querySelector(`[data-change-timing=ready] summary[aria-label="${pick.runId}"]`)).toBeTruthy());
    expect(reads.mock.calls.at(-1)?.[0]).toContain(`/changes/${pick.runId}/timing?pipelineId=orders`);
    fireEvent.click(nodes("BUILD")[i]!);
    expect(document.querySelector("[data-workflow-receipt=BUILD]")?.textContent).toContain(labels[i]);
  }
  expect(reads).toHaveBeenCalledTimes(4);
});

it("keeps deeply colliding run labels short and distinct when the same version is reordered", async () => {
  const picks = ["b", "a", "c"].map((prefix, i) => ({ ...archiveRow,
    runId: "pipeline-run-" + prefix.repeat(24) + ["1".repeat(12), "2" + "1".repeat(11), "e".repeat(12)][i] +
      (i === 2 ? "1" : "3") + "1".repeat(11) }));
  const reads = changesAPI(path => {
    const pick = picks.find(item => path === `projects/sales/changes/${item.runId}?pipelineId=orders`);
    return pick ? Response.json({ ...pendingDetail, flow: { ...pendingFlow, runId: pick.runId } }) : missing();
  });
  for (const members of [picks, [...picks].reverse()]) {
    const view = render(<LocaleProvider><WorkflowTrace tenant="tenant" project="sales" credential="browser"
      routes={installedRoutes} members={members} onExpired={vi.fn()} /></LocaleProvider>);
    fireEvent.click(projectAction("show-workflow"));
    await waitFor(() => expect(document.querySelectorAll("[data-workflow-run]")).toHaveLength(3));
    for (const [i, pick] of picks.entries()) {
      const row = document.querySelector(`[data-workflow-run="${pick.runId}"]`)!;
      const marker = ["B", "A", "C"][i] + "·…111111";
      expect(row.textContent).toBe(marker);
      expect(row.getAttribute("title")).toBe(pick.runId);
      expect(document.querySelector(`[data-pipeline="${pick.runId}"][data-workflow-stage=CHECK]`)!
        .getAttribute("aria-label")).toContain(marker);
    }
    view.unmount();
  }
  expect(reads).toHaveBeenCalledTimes(6);
});

it("opens one pinned workflow run, changes repositories without leaking the old stream and never resolves the latest branch", async () => {
  let late!: (reply: Response) => void;
  const incoming = new Promise<Response>(resolve => { late = resolve; });
  const picks = [archiveRow, { ...archiveRow, pipelineId: "tax", runId: replayId }];
  const reads = changesAPI(path => {
    if (path === changePath + "?pipelineId=orders") return Response.json(pendingDetail);
    if (path === timingPath) return Response.json(pendingGraph);
    if (path === nodeURL("GO_TEST")) return incoming;
    if (path === "projects/sales/changes/" + replayId + "?pipelineId=tax") {
      return Response.json({ ...pendingDetail, pipelineId: "tax", flow: { ...pendingFlow, runId: replayId } });
    }
    if (path === "projects/sales/changes/" + replayId + "/timing?pipelineId=tax") {
      return Response.json({ ...pendingGraph, pipelineId: "tax", runId: replayId });
    }
    return missing();
  });
  render(<LocaleProvider><WorkflowTrace tenant="tenant" project="sales" credential="browser"
    routes={installedRoutes} members={picks} onExpired={expire} /></LocaleProvider>);
  expect(reads).not.toHaveBeenCalled();
  fireEvent.click(projectAction("show-workflow"));
  const cells = () => Array.from(document.querySelectorAll<HTMLButtonElement>("[data-workflow-stage=CHECK]"));
  await waitFor(() => expect(cells()).toHaveLength(2));
  expect(document.querySelector("[data-workflow-run]")).toBeNull();
  expect(reads).toHaveBeenCalledTimes(2);
  fireEvent.click(cells()[0]!);
  await waitFor(() => expect(nodeButton("GO_TEST")).toBeTruthy());
  fireEvent.click(nodeButton("GO_TEST"));
  await waitFor(() => expect(reads.mock.calls.at(-1)?.[0]).toContain(nodeURL("GO_TEST")));
  const signal = reads.mock.calls.at(-1)![1].signal!;
  fireEvent.click(cells()[1]!);
  expect(signal.aborted).toBe(true);
  expect(document.querySelector("[data-node-stream]")).toBeNull();
  await act(async () => late(Response.json({}, { status: 401 })));
  await waitFor(() => expect(document.querySelector("[data-workflow-pipeline=tax] [data-run-node=GO_TEST]")).toBeTruthy());
  expect(expire).not.toHaveBeenCalled();
  fireEvent.click(document.querySelector("[data-workflow-stage=BUILD]")!);
  expect(document.querySelector("[data-workflow-receipt=BUILD]")).toBeTruthy();
  expect(document.querySelector("[data-run-graph],[data-node-stream]")).toBeNull();
  expect(reads).toHaveBeenCalledTimes(5);
});

it("rejects a release member if either the source commit or the published artifact no longer matches", async () => {
  const reads = changesAPI(() => Response.json(timed));
  const client = deliveryClient("tenant", "browser", installedRoutes);
  const member = { pipelineId: "orders", runId, mergeCommit: commit, manifestDigest: digest };
  const signal = new AbortController().signal;
  await expect(client.releaseEvidence("sales", member, signal)).resolves.toMatchObject({ flow: { runId } });
  for (const changed of [{ mergeCommit: "1".repeat(40) }, { manifestDigest: "sha256:" + "e".repeat(64) }]) {
    await expect(client.releaseEvidence("sales", { ...member, ...changed }, signal)).rejects.toMatchObject({ status: 409 });
  }
  expect(reads.mock.calls.every(([url]) => url.endsWith(changePath + "?pipelineId=orders"))).toBe(true);
});

it("opens a pipeline graph on demand and follows one reserved node at a time, even when the old request responds late", async () => {
  let late!: (response: Response) => void;
  const delayed = new Promise<Response>(resolve => { late = resolve; });
  let vet = 0;
  const reads = changesAPI(path => {
    if (path === "pipelines/orders/delivery?view=workbench") return Response.json(pendingTimeline);
    if (path === changePath + "?pipelineId=orders") return Response.json(pendingDetail);
    if (path === timingPath) return Response.json(pendingGraph);
    if (path === nodeURL("GO_TEST")) return delayed;
    if (path !== nodeURL("GO_VET")) return missing();
    if (vet++) return output({ type: "PAGE", page: { ...nodeFrame(2, [2, 1]).page, afterSequence: 0, node: vetNode } },
      { ...insight(3), node: vetNode }, { ...endLog(3), node: vetNode });
    const at = new Date().toISOString();
    return stream(new ReadableStream({
      start(ctrl) {
        const page = { ...chunks(0, 0).page, readAt: at, node: vetNode };
        ctrl.enqueue(new TextEncoder().encode(line({ type: "PAGE", page, previews: [sample("GO_VET", at)] }) +
          line({ ...insight(0), node: vetNode, observedAt: at })));
      }
    }));
  });
  const ui = render(view());
  load();
  await waitFor(() => expect(chainButton("change-timing")).toBeTruthy());
  expect(reads).toHaveBeenCalledTimes(1);
  fireEvent.click(chainButton("change-timing")!);
  await waitFor(() => expect(nodeButton("GO_TEST")).toBeTruthy());
  expect(reads).toHaveBeenCalledTimes(3);
  fireEvent.click(nodeButton("GO_TEST"));
  await waitFor(() => expect(reads).toHaveBeenCalledTimes(4));
  const first = reads.mock.calls[3]!;
  expect(first[0]).toBe(installedRoutes.devops + nodeURL("GO_TEST"));
  fireEvent.click(nodeButton("GO_VET"));
  expect(first[1].signal?.aborted).toBe(true);
  await waitFor(() => expect(document.querySelector("[data-log-preview=GO_VET] pre")?.textContent).toContain("GO_VET"));
  await act(async () => late(output({ type: "PAGE", page: nodeHead }, { ...insight(7), node: outputNode })));
  expect(document.querySelector("[data-log-sequence], [data-node-stream=GO_TEST]")).toBeNull();
  expect(nodeButton("GO_VET").dataset.nodeState).toBe("RESERVED");
  fireEvent.click(logAction("pause"));
  expect(document.querySelector("[data-log-preview]")).toBeNull();
  expect(reads.mock.calls[4]![1].signal?.aborted).toBe(true);
  fireEvent.click(logAction("resume"));
  await waitFor(() => expect(document.querySelector("[data-node-stream=GO_VET][data-log-stream=complete]")).toBeTruthy());
  expect(reads.mock.calls.slice(4).map(([url]) => url)).toEqual(Array(2).fill(installedRoutes.devops + nodeURL("GO_VET")));
  expect(document.querySelector("[data-log-step=GO_VET][data-log-sequence='3'][data-log-node-sequence='1']")).toBeTruthy();
  expect(nodeButton("GO_VET").dataset.nodeState).toBe("RESERVED");
  fireEvent.click(logAction("close"));
  expect(document.activeElement).toBe(nodeButton("GO_VET"));
  expect(document.querySelector("[data-node-stream]")).toBeNull();
  fireEvent.click(nodeButton("GO_VET"));
  await waitFor(() => expect(document.querySelector("[data-log-step=GO_VET]")).toBeTruthy());
  ui.rerender(view("other"));
  expect(document.querySelector("[data-node-stream], [data-log-step]")).toBeNull();
});

it("scopes archive, preview, insight, end and reconnection to the selected task and attempt", async () => {
  const read = deliveryClient("tenant", "browser", installedRoutes).log.follow;
  const at = new Date().toISOString();
  const page = { type: "PAGE", page: { ...chunks(0, 0).page, node: outputNode, readAt: at } };
  const note = { ...insight(0), observedAt: at, node: outputNode };
  const other = { ...outputNode, attempt: 2 };
  for (const wrong of [undefined, other, vetNode, { ...outputNode, attempt: "1" }]) {
    for (const frames of [
      [{ ...page, page: { ...page.page, node: wrong } }, note],
      [page, { ...note, node: wrong }],
      [{ ...page, previews: [{ ...sample("GO_TEST", at), node: wrong }] }, note]
    ]) {
      const receive = vi.fn();
      vi.stubGlobal("fetch", vi.fn().mockResolvedValue(output(...frames, { ...endLog(0), node: outputNode })));
      await expect(read(runId, 0, "en", new AbortController().signal, receive, outputNode)).rejects.toThrow();
      expect(receive).not.toHaveBeenCalled();
    }
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(output(page, note, { ...endLog(0), node: wrong })));
    await expect(read(runId, 0, "en", new AbortController().signal, vi.fn(), outputNode)).rejects.toThrow();
  }
  const reads = changesAPI(path => {
    if (path === "projects/sales/changes") return listPage([archiveRow]);
    if (path === timingPath) return Response.json(graphTiming);
    if (path === nodeURL("GO_TEST")) return output({ type: "PAGE", page: nodeHead },
      { ...insight(7), node: outputNode }, { ...endLog(7, "CONTINUE"), node: outputNode });
    if (path === nodeURL("GO_TEST", 7)) return output({ type: "PAGE", page: nodeTail },
      { ...insight(8), node: outputNode }, { ...endLog(8, "DENIED"), node: outputNode });
    return Response.json(timed);
  });
  render(changes());
  fireEvent.click(await changesButton());
  fireEvent.click(await screen.findByRole("button", { name: /检查耗时|Check timing/ }));
  await waitFor(() => expect(nodeButton("GO_TEST")).toBeTruthy());
  fireEvent.click(nodeButton("GO_TEST"));
  await waitFor(() => expect(document.querySelector("[data-node-stream=GO_TEST][data-log-stream=denied]")).toBeTruthy());
  expect(document.querySelector("[data-log-sequence], [data-log-preview], [data-log-insight]")).toBeNull();
  expect(reads.mock.calls.at(-1)?.[0]).toBe(installedRoutes.devops + nodeURL("GO_TEST", 7));
  expect(nodeButton("GO_TEST").dataset.nodeState).toBe("PASSED");
});

it("never opens a node stream for a changed source, a cancelled check or a step that did not run", async () => {
  const client = deliveryClient("tenant", "browser", installedRoutes);
  const reads = changesAPI(path => {
    if (path === "projects/sales/changes") return listPage([archiveRow]);
    if (path === timingPath) return Response.json({ ...pendingGraph, tasks: [pendingGraph.tasks[0],
      { ...pendingGraph.tasks[1], nodeStates: { GO_TEST: "CANCELLED" } }] });
    return Response.json(pendingDetail);
  });
  await expect(client.runEvidence({ ...pendingDetail, flow: { ...flow, checkState: "VERIFYING" as const,
    stages: [], history: [], headCommit: commit } }, new AbortController().signal)).rejects.toThrow();
  render(changes());
  fireEvent.click(await changesButton());
  fireEvent.click(await screen.findByRole("button", { name: /检查耗时|Check timing/ }));
  await waitFor(() => expect(nodeButton("GO_TEST")).toBeTruthy());
  fireEvent.click(nodeButton("GO_TEST"));
  expect(nodeButton("GO_VET")).toBeNull();
  expect(document.querySelector("[data-node-stream], [data-action=follow-node-log]")).toBeNull();
  expect(reads.mock.calls.some(([url]) => url.includes("log-stream"))).toBe(false);
});

it("loads only the selected attempt on demand, advances by the run cursor and clears on log refusal", async () => {
  const paths: string[] = [];
  const start = "runs/" + runId + "/logs?afterSequence=";
  const reads = changesAPI(path => {
    if (path === "projects/sales/changes") return listPage([archiveRow]);
    if (path === timingPath) return Response.json({ ...graphTiming, coverage: "PARTIAL", taskUs: undefined, gapUs: undefined,
      tasks: [graphTiming.tasks[0], { ...verify, elapsedUs: 0, completedAt: verify.startedAt, nodeStates: { GO_TEST: "FAILED" } },
        { ...graphTiming.tasks[1], attempt: 2, reclaimed: true }, graphTiming.tasks[2]] });
    if (!path.includes("/logs")) return Response.json(timed);
    paths.push(path);
    if (paths.length === 1) return Response.json(nodeHead);
    if (paths.length === 2) return Response.json(nodeTail);
    return Response.json({ ...nodeHead, node: { task: "GO_VET", attempt: 2 } }, { status: 403 });
  });
  render(changes());
  fireEvent.click(await changesButton());
  fireEvent.click(await screen.findByRole("button", { name: /检查耗时|Check timing/ }));
  await waitFor(() => expect(nodeLog("GO_TEST", 2)).toBeTruthy());
  fireEvent.click(document.querySelector("button[data-run-node=GO_TEST]")!);
  fireEvent.click(document.querySelector("[data-timing-stage=VERIFY][data-attempt='1'] summary")!);
  expect(paths).toEqual([]);
  fireEvent.click(nodeLog("GO_TEST"));
  const log = () => document.querySelector("[data-node-log=ready] pre");
  await waitFor(() => expect(log()?.textContent).toContain("**纯文本** <b>trace 7</b>"));
  expect(log()?.childElementCount).toBe(0);
  fireEvent.click(chainButton("next-node-log")!);
  expect(log()).toBeNull();
  await waitFor(() => expect(log()?.textContent).toContain("trace 8"));
  expect(chainButton("next-node-log")).toBeNull();
  fireEvent.click(nodeLog("GO_VET", 2));
  expect(log()).toBeNull();
  await waitFor(() => expect(document.querySelector("[data-node-log=denied]")).toBeTruthy());
  expect(document.querySelectorAll("[data-node-log]")).toHaveLength(1);
  expect(document.querySelector("[data-run-graph]")).toBeTruthy();
  expect(paths).toEqual([start + "0&node=GO_TEST&attempt=1", start + "7&node=GO_TEST&attempt=1", start + "0&node=GO_VET&attempt=2"]);
  expect(reads.mock.calls.filter(([url]) => url.endsWith(timingPath))).toHaveLength(1);
});

it("aborts a collapsed node and separates expired, empty and unauthorised output from timing evidence", async () => {
  let finish!: (response: Response) => void;
  const pending = new Promise<Response>(resolve => { finish = resolve; });
  const empty = { ...chunks(0, 0).page, node: outputNode };
  const responses = [pending, Response.json({ ...empty, truncated: true }), Response.json(empty), Response.json({}, { status: 404 })];
  const reads = changesAPI(path => path === "projects/sales/changes" ? listPage([archiveRow]) :
    path === timingPath ? Response.json(graphTiming) : path.includes("/logs?") ? responses.shift()! : Response.json(timed));
  render(changes());
  fireEvent.click(await changesButton());
  fireEvent.click(await screen.findByRole("button", { name: /检查耗时|Check timing/ }));
  await waitFor(() => expect(nodeLog("GO_TEST")).toBeTruthy());
  const toggle = () => fireEvent.click(document.querySelector("[data-timing-stage=VERIFY] summary")!);
  toggle();
  fireEvent.click(nodeLog("GO_TEST"));
  const signal = () => reads.mock.calls.find(([url]) => url.includes("/logs?"))?.[1].signal;
  await waitFor(() => expect(signal()?.aborted).toBe(false));
  toggle();
  await waitFor(() => expect(signal()?.aborted).toBe(true));
  toggle();
  for (const state of ["expired", "empty", "missing"]) {
    fireEvent.click(nodeLog("GO_TEST"));
    await waitFor(() => expect(document.querySelector(`[data-node-log="${state}"]`)).toBeTruthy());
    fireEvent.click(nodeLog("GO_TEST"));
  }
  await act(async () => { finish(Response.json(nodeHead)); });
  expect(document.querySelector("[data-node-log]")).toBeNull();
  expect(document.querySelector("[data-run-graph]")).toBeTruthy();
});

it("rejects a whole page, sibling, missing local blocks, another attempt and a reset on continuation", async () => {
  const signal = new AbortController().signal;
  const read = (page: unknown, previous?: typeof next) => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValueOnce(Response.json(page)));
    return readNodeLog(installedRoutes, "browser", runId, outputNode, previous, signal);
  };
  const next = { sequence: 7, nodeSequence: 4, attempt: 1, step: { ordinal: 1, kind: "GO_TEST" } } as const;
  const first = nodeHead.chunks[0]!;
  for (const page of [
    { ...nodeHead, node: undefined }, { ...nodeHead, node: { ...outputNode, attempt: 2 } },
    { ...nodeHead, node: { ...outputNode, task: "GO_VET" } }, { ...nodeHead, truncated: true },
    { ...nodeHead, runId: replayId }, { ...nodeHead, readAt: first.expiresAt },
    { ...nodeHead, chunks: [{ ...first, step: { ordinal: 2, kind: "GO_VET" } }, ...nodeHead.chunks.slice(1)] },
    { ...nodeHead, chunks: [{ ...first, nodeSequence: undefined }, ...nodeHead.chunks.slice(1)] }
  ]) await expect(read(page)).rejects.toThrow();
  await expect(read({ ...nodeTail, chunks: [{ ...nodeTail.chunks[0], nodeSequence: 1 }] }, next)).rejects.toThrow();
  await expect(read({ ...nodeTail, chunks: [], nextSequence: 7 }, next)).rejects.toThrow();
  await expect(read({ ...nodeTail, chunks: [], nextSequence: 7, truncated: true }, next)).resolves.toMatchObject({ expired: true });
  vi.stubGlobal("fetch", vi.fn().mockResolvedValueOnce(Response.json({ ...chunks(0, 0).page, node: outputNode })));
  await expect(deliveryClient("tenant", "browser", installedRoutes).log.page(runId, 0, signal)).rejects.toThrow();
});

it("binds task receipts to frozen versions, settled states, the source and toolchain but allows a new plan encoding on retry", async () => {
  const read = (body: unknown) => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValueOnce(Response.json(body)));
    return changeTiming(installedRoutes, "browser", timed as Parameters<typeof changeTiming>[2], new AbortController().signal);
  };
  const withReceipts = (nodeReceipts: unknown, patch = {}) => ({ ...graphTiming, tasks: [graphTiming.tasks[0],
    { ...graphTiming.tasks[1], nodeReceipts, ...patch }, graphTiming.tasks[2]] });
  await expect(read(graphWithReceipts)).resolves.toEqual(graphWithReceipts);
  const onlyVet = withReceipts({ GO_VET: vetProof });
  await expect(read(onlyVet)).resolves.toEqual(onlyVet);
  const retried = (patch = {}) => ({ ...graphTiming, coverage: "PARTIAL", taskUs: undefined, gapUs: undefined,
    tasks: [timing.tasks[0], { ...verify, completedAt: verify.startedAt, elapsedUs: 0,
      nodeStates: { GO_TEST: "FAILED" }, nodeReceipts: { GO_TEST: { ...testProof, planDigest: digest,
        contentDigest: "sha256:" + "8".repeat(64), ...patch } } },
    { ...graphWithReceipts.tasks[1], attempt: 2 }, graphTiming.tasks[2]] });
  await expect(read(retried())).resolves.toEqual(retried());
  for (const invalid of [
    { ...graphWithReceipts, execution: undefined },
    { ...timing, tasks: [timing.tasks[0], { ...timing.tasks[1], nodeReceipts: { GO_VET: vetProof } }, timing.tasks[2]] },
    { ...graphTiming, tasks: [{ ...graphTiming.tasks[0], nodeReceipts: { GO_TEST: testProof } }, ...graphTiming.tasks.slice(1)] },
    ...[null, {}, [], { UNKNOWN: testProof }, { GO_TEST: null }, { GO_TEST: vetProof },
      { GO_TEST: testProof, GO_VET: { ...vetProof, planDigest: digest } },
      { GO_TEST: testProof, GO_VET: { ...vetProof, contentDigest: testProof.contentDigest } }
    ].map(receipts => withReceipts(receipts)),
    ...[{ unexpected: "data" }, { task: { ...testProof.task, version: 2 } }, { task: { ...testProof.task, extra: true } },
      { planDigest: "old" }, { sourceArchiveDigest: digest }, { toolchainImageDigest: null },
      { contentDigest: digest.toUpperCase() }, { contentDigest: undefined }
    ].map(fields => withReceipts({ GO_TEST: { ...testProof, ...fields } })),
    ...[undefined, "RESERVED", "CANCELLED"].map(state =>
      withReceipts({ GO_TEST: testProof }, { verification: undefined, nodeStates: { GO_TEST: state, GO_VET: "PASSED" } })),
    withReceipts({ GO_TEST: testProof }, { verification: undefined, nodeTimings: { GO_TEST: { reservedAt: verify.startedAt } } }),
    retried({ toolchainImageDigest: digest }), retried({ sourceArchiveDigest: digest }), retried({ contentDigest: vetProof.contentDigest })
  ]) await expect(read(invalid)).rejects.toThrow();
});

it("rejects altered graph identity, missing approvals, reversed dependencies and unsupported node states", async () => {
  const read = (body: unknown) => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValueOnce(Response.json(body)));
    return changeTiming({ devops: "/api/devops/v1/", hosting: "/api/paas/v1/" }, "browser",
      timed as Parameters<typeof changeTiming>[2], new AbortController().signal);
  };
  await expect(read(graphTiming)).resolves.toEqual(graphTiming);
  const pending = { ...verify, nodeStates: { GO_VET: "PASSED", GO_TEST: "RESERVED" },
    nodeTimings: { GO_TEST: { reservedAt: verify.startedAt }, GO_VET: {
      reservedAt: verify.startedAt, settledAt: verify.completedAt, elapsedUs: 850000 } } };
  for (const body of [
    { ...graphTiming, execution: undefined },
    ...[{ checkout: trialCheckout }, { revision: 0 }, { revisionDigest: sourceDigest }, { graph: sourceGraph(true) },
      { graph: null }, { address: "unexpected" }, { graph: { nodes: sourceGraph().nodes.slice(1) } }
    ].map(fields => ({ ...graphTiming, execution: { ...execution, ...fields } })),
    ...[{ reportConfirmed: true }, { nodeStates: { GO_TEST: "PASSED" } }, { nodeStates: { OTHER: "PASSED" } },
      { nodeStates: { GO_TEST: "RESERVED", GO_VET: "PASSED" } }, { nodeStates: { GO_VET: "FAILED", GO_TEST: "PASSED" } },
      { nodeTimings: { GO_TEST: { reservedAt: verify.startedAt } } }
    ].map(fields => ({ ...graphTiming, tasks: [graphTiming.tasks[0], { ...graphTiming.tasks[1], ...fields }, graphTiming.tasks[2]] })),
    { ...graphTiming, execution: { ...execution, graph: sourceGraph(true) }, tasks: [graphTiming.tasks[0], pending, graphTiming.tasks[2]] }
  ]) await expect(read(body)).rejects.toThrow();
});

it.each([401, 403, 404, 409, 503])("clears old timings on %s and only retries the selected detail explicitly", async status => {
  let denied = false;
  const reads = changesAPI(path => path === "projects/sales/changes" ? listPage([archiveRow]) :
    path === timingPath ? denied ? Response.json({}, { status }) : Response.json(graphWithReceipts) : Response.json(timed));
  render(changes());
  fireEvent.click(await changesButton());
  const show = await screen.findByRole("button", { name: /检查耗时|Check timing/ });
  expect(reads.mock.calls.some(([url]) => url.includes("/timing"))).toBe(false);
  fireEvent.click(show);
  await waitFor(() => expect(document.querySelector("[data-timing-stage]")).toBeTruthy());
  expect(document.querySelector("[data-check-step=GO_VET]")).toBeTruthy();
  expect(document.querySelector("[data-run-graph]")).toBeTruthy();
  expect(document.querySelectorAll("[data-node-receipt]")).toHaveLength(2);
  denied = true;
  fireEvent.click(chainButton("refresh-timing")!);
  await screen.findByRole("alert");
  expect(document.querySelector("[data-timing-stage]")).toBeNull();
  expect(document.querySelector("[data-run-graph]")).toBeNull();
  expect(document.querySelector("[data-node-receipt]")).toBeNull();
  if (status === 503) {
    expect(selectedRun()).toBe(runId);
    expect(chainButton("refresh-timing")).toBeTruthy();
  } else {
    expect(selectedRun()).toBeFalsy();
    expect(chainButton("supply-chain")).toBeNull();
    if (status === 409) {
      fireEvent.click(chainButton("reload-change")!);
      await waitFor(() => expect(selectedRun()).toBe(runId));
    }
  }
  expect(document.querySelector("[data-check-step]")).toBeNull();
  expect(reads.mock.calls.filter(([url]) => url.endsWith(timingPath))).toHaveLength(2);
});

it("supports open checks with no artifact, never estimating a running task or fetching again on close", async () => {
  const current = { ...archive, flow: { ...flow, checkState: "VERIFYING", completedAt: undefined, history: [],
    stages: stages("RUNNING") }, delivery: undefined };
  const reads = changesAPI(path => path === "projects/sales/changes" ? listPage([{ ...archiveRow, checkState: "VERIFYING" }]) :
    path === timingPath ? Response.json({ ...noTasks, coverage: "OPEN", completedAt: undefined, elapsedUs: undefined,
      checkState: "VERIFYING", execution: { ...execution, graph: sourceGraph(true) },
      firstClaimUs: timing.firstClaimUs, tasks: [timing.tasks[0],
        { ...verify, completedAt: undefined, elapsedUs: undefined, nodeStates: { GO_VET: "RESERVED" },
          nodeTimings: { GO_VET: { reservedAt: verify.startedAt } } }] }) : Response.json(current));
  render(changes());
  fireEvent.click(await changesButton());
  fireEvent.click(await screen.findByRole("button", { name: /检查耗时|Check timing/ }));
  await waitFor(() => expect(document.querySelector("[data-coverage=OPEN]")).toBeTruthy());
  expect(document.querySelector("[data-timing-stage=VERIFY]")?.textContent).toMatch(/未记录结束时间|End time missing/);
  expect(document.querySelector("[data-timing-stage=VERIFY]")?.textContent).toMatch(/尚未收到步骤回执|Waiting for the step receipt/);
  expect(document.querySelector("[data-run-graph=vetFirst] button[data-run-node=GO_VET][data-node-state=RESERVED]")).toBeTruthy();
  expect(chainButton("read-node-log")).toBeNull();
  expect(document.querySelector("[data-run-node=GO_TEST][data-node-state=UNRECORDED]")?.tagName).toBe("DIV");
  expect(document.querySelector("button[data-run-node=REPORT]")).toBeNull();
  const reservation = document.querySelector("[data-node-timing=GO_VET]")!;
  expect(reservation.textContent).toMatch(/等待终态确认|awaiting settlement/);
  expect(reservation.querySelectorAll("time")).toHaveLength(1);
  expect(reservation.querySelector("strong")).toBeNull();
  expect(document.querySelector("[data-check-step]")).toBeNull();
  expect(chainButton("supply-chain")).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: /关闭检查耗时|Close check timing/ }));
  expect(selectedRun()).toBe(runId);
  expect(reads.mock.calls.filter(([url]) => url.endsWith(timingPath))).toHaveLength(1);
});

it("shows independent checks and vet-first failures without inventing a test result", async () => {
  const failed = { ...timed, flow: { ...timed.flow, history: [], checkState: "FAILED", reason: "CHECK_FAILED", stages: stages("FAILED") },
    delivery: undefined, target: undefined };
  const page = (verification: unknown, nodeTimings?: unknown) => ({ ...timing, checkState: "FAILED",
    tasks: [timing.tasks[0], { ...verify, verification, nodeTimings }, timing.tasks[2]] });
  const parallel = { ...stepResult("FAILED", "FAILED", "PASSED"), waves: [["GO_TEST", "GO_VET"]] };
  const blocked = { ...stepResult("FAILED", "NOT_RUN", "FAILED"), waves: [["GO_VET"], ["GO_TEST"]] };
  const vet = { reservedAt: verify.startedAt, settledAt: "2026-12-20T01:02:04.800123Z", elapsedUs: 800123 };
  const test = { reservedAt: verify.startedAt, settledAt: verify.startedAt, elapsedUs: 0 };
  let value = page(parallel, { GO_VET: vet, GO_TEST: test });
  changesAPI(path => path === "projects/sales/changes" ? listPage([{ ...archiveRow, checkState: "FAILED" }]) :
    path === changePath + "?pipelineId=orders" ? Response.json(failed) : path === timingPath ? Response.json(value) : missing());
  render(changes());
  fireEvent.click(await changesButton());
  fireEvent.click(await screen.findByRole("button", { name: /检查耗时|Check timing/ }));
  const panel = () => document.querySelector("[data-timing-stage=VERIFY]")!;
  await waitFor(() => expect(panel()?.querySelector("[data-check-dependency=independent]")).toBeTruthy());
  expect(panel().querySelector("[data-check-step=GO_VET][data-result=PASSED]")).toBeTruthy();
  expect(panel().querySelector("[data-node-timing=GO_VET] strong")?.textContent).toBe("800.123 ms");
  expect(panel().querySelector("[data-node-timing=GO_TEST] strong")?.textContent).toBe("0 µs");
  expect(panel().querySelector("[data-node-timing=GO_VET] time:last-child")?.getAttribute("datetime")).toBe(vet.settledAt);
  expect(panel().querySelector("summary")?.textContent).toContain("850 ms");
  value = page(blocked);
  fireEvent.click(document.querySelector("[data-action=refresh-timing]")!);
  await waitFor(() => expect(panel()?.querySelector("[data-check-dependency=sequential]")).toBeTruthy());
  expect(panel().querySelector("[data-check-step]")?.getAttribute("data-check-step")).toBe("GO_VET");
  expect(panel().querySelector("[data-check-step=GO_TEST][data-result=NOT_RUN]")).toBeTruthy();
  expect(panel().querySelector("[data-check-step=GO_VET]")?.textContent).toMatch(/未记录节点时间|Node timing not recorded/);
  expect(panel().querySelector("[data-check-step=GO_TEST]")?.textContent).not.toMatch(/未记录节点时间|Node timing not recorded/);
  expect(panel().querySelector("[data-node-timing]")).toBeNull();
  const serial = { ...stepResult("FAILED", "FAILED", "PASSED"), waves: blocked.waves };
  for (const body of [
    page(blocked, { GO_TEST: test }), page(parallel, {}), page(parallel, null), page(serial, { GO_TEST: test, GO_VET: vet }),
    page(stepResult("FAILED", "FAILED", "NOT_RUN"), { GO_TEST: test }),
    ...[{ ...vet, elapsedUs: 800124 }, { ...vet, reservedAt: observedAt, elapsedUs: 1800123 },
      { ...vet, settledAt: finished, elapsedUs: 1000001 }, { ...vet, elapsedUs: undefined },
      { reservedAt: vet.reservedAt }, { ...vet, commandId: runId }].map(GO_VET => page(parallel, { GO_VET })),
    page(parallel, { UNKNOWN: test }), { ...value, tasks: [{ ...timing.tasks[0], nodeTimings: { GO_TEST: test } }, ...value.tasks.slice(1)] }
  ]) {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(Response.json(body)));
    await expect(changeTiming({ devops: "/api/devops/v1/", hosting: "/api/paas/v1/" }, "browser",
      failed as Parameters<typeof changeTiming>[2], new AbortController().signal)).rejects.toThrow();
  }
  for (const waves of [null, [], [["GO_VET"], ["GO_VET"]], [["GO_TEST"], ["GO_VET"]], parallel.waves]) {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(Response.json(page({ ...blocked, waves }))));
    await expect(changeTiming({ devops: "/api/devops/v1/", hosting: "/api/paas/v1/" }, "browser",
      failed as Parameters<typeof changeTiming>[2], new AbortController().signal)).rejects.toThrow();
  }
});

it("accepts a recorded cancellation on either step and rejects a receipt on the wrong attempt", async () => {
  const terminal = { ...timed, flow: { ...timed.flow, checkState: "CANCELLED" } };
  const check = { ...noTasks, coverage: "PARTIAL", checkState: "CANCELLED" };
  const read = async (tasks: unknown[]) => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(Response.json({ ...check, tasks })));
    return changeTiming({ devops: "/api/devops/v1/", hosting: "/api/paas/v1/" }, "browser",
      terminal as Parameters<typeof changeTiming>[2], new AbortController().signal);
  };
  const verification = stepResult("CANCELLED", "CANCELLED", "NOT_RUN");
  const task = { ...verify, reclaimed: true, verification };
  await expect(read([task])).resolves.toMatchObject({ tasks: [task] });
  const vetCancelled = { ...verify, verification: stepResult("CANCELLED", "PASSED", "CANCELLED") };
  await expect(read([vetCancelled])).resolves.toMatchObject({ tasks: [vetCancelled] });
  for (const next of [[task, timing.tasks[2]], [task, { ...verify, attempt: 2, startedAt: finished, completedAt: finished, elapsedUs: 0 }],
    [{ ...task, stage: "FETCH" }], [{ ...task, stage: "REPORT" }]]) await expect(read(next)).rejects.toThrow();
});

it("binds combined and installed timing reads to the exact check and validates task order and breakdown", async () => {
  const combined = { devops: "/api/devops/v1/", hosting: "/api/paas/v1/" } as const;
  const read = async (value: unknown) => {
    const fetcher = vi.fn().mockResolvedValue(Response.json(value));
    vi.stubGlobal("fetch", fetcher);
    const response = changeTiming(combined, "browser", timed as Parameters<typeof changeTiming>[2], new AbortController().signal);
    expect(fetcher.mock.calls[0]?.[0]).toBe(combined.devops + timingPath);
    return response;
  };
  await expect(read(timing)).resolves.toEqual(timing);
  const trial = { ...sourceReceipt, mergeBase: "b".repeat(40) };
  const captured = (receipt: object) => ({ ...timing, tasks: [{ ...timing.tasks[0], ...receipt }, ...timing.tasks.slice(1)] });
  const valid = captured({ checkout: trialCheckout, snapshot: trial });
  await expect(read(valid)).resolves.toEqual(valid);
  for (const entry of [{ checkout }, { snapshot: sourceReceipt }, { checkout, snapshot: trial },
    { checkout: trialCheckout, snapshot: sourceReceipt }, { checkout: { ...checkout, version: 2 }, snapshot: sourceReceipt },
    ...[{ headCommit: "d".repeat(40) }, { trustedBaseCommit: "a".repeat(39) }, { archiveDigest: "none" },
      { pathCount: 20001 }, { expandedBytes: -1 }, { archiveBytes: 0 }, { url: "extra" }].map(fields =>
      ({ checkout, snapshot: { ...sourceReceipt, ...fields } }))]) {
    await expect(read(captured(entry))).rejects.toThrow();
  }
  await expect(read({ ...timing, tasks: [timing.tasks[0], { ...verify, checkout, snapshot: sourceReceipt }, timing.tasks[2]] })).rejects.toThrow();
  const [first, second] = passedSteps.steps;
  for (const verification of [null, {}, { ...passedSteps, steps: [first] }, { ...passedSteps, steps: [second, first] },
    { ...passedSteps, steps: [first, { ...second, ordinal: 1 }] }, { ...passedSteps, steps: [first, { ...second, kind: "BUILD" }] },
    { ...passedSteps, steps: [first, second, first] }, stepResult("PASSED", "FAILED", "NOT_RUN"),
    stepResult("PASSED", "PASSED", "FAILED"), stepResult("FAILED", "PASSED", "FAILED"),
    stepResult("FAILED", "FAILED", "PASSED"), stepResult("CANCELLED", "CANCELLED", "NOT_RUN")]) {
    await expect(read({ ...timing, tasks: [timing.tasks[0], { ...verify, verification }, timing.tasks[2]] })).rejects.toThrow();
  }
  for (const mismatch of [{ scope: { tenantId: "other" } }, { projectId: "other" }, { pipelineId: "returns" }, { runId: replayId },
    { inputDigest: sourceDigest }, { checkState: "FAILED" }, { startedAt: "2026-12-20T01:02:03.000001Z" },
    { completedAt: "2026-12-20T01:02:05.000002Z" }]) {
    await expect(read({ ...timing, ...mismatch })).rejects.toMatchObject({ status: 409 });
  }
  for (const invalid of [{ gapUs: 150000 }, { firstClaimUs: 100001, gapUs: 150000 }, { elapsedUs: 2000000 },
    { taskUs: 1750001, gapUs: 150000 }, { taskUs: undefined }, { firstClaimUs: -1 }, { coverage: "PARTIAL" },
    { coverage: "OPEN" }, { tasks: [] }, { tasks: [...timing.tasks].reverse() }, { tasks: Array(301).fill(verify) },
    ...[{ elapsedUs: 849999 }, { elapsedUs: undefined }, { attempt: 101 }, { stage: "UNKNOWN" },
      { reclaimed: true }, { reclaimed: 0 }, { startedAt: "2026-12-20T01:02:04+00:00" }]
      .map(fields => ({ tasks: [timing.tasks[0], { ...verify, ...fields }, timing.tasks[2]] }))]) {
    await expect(read({ ...timing, ...invalid })).rejects.toThrow();
  }
});

async function openChain(read: (path: string) => Response | Promise<Response>) {
  const calls = changesAPI(path => path === "projects/sales/changes" ? listPage([archiveRow]) :
    path === changePath + "?pipelineId=orders" ? Response.json(signedChange) : read(path));
  render(changes());
  fireEvent.click(await changesButton());
  await waitFor(() => expect(chainButton("supply-chain")).toBeTruthy());
  expect(calls.mock.calls.some(([url]) => url.includes("/supply-chain") || url.includes("/sbom") || url.includes("release-impact"))).toBe(false);
  fireEvent.click(chainButton("supply-chain")!);
  await waitFor(() => expect(document.querySelector('[data-supply-chain="ready"]')).toBeTruthy());
  return calls;
}

it("transfers the selected run's verified artifact to a release draft and returns without writing", async () => {
  const calls = changesAPI(path => path === "projects/sales/changes" ? listPage([archiveRow]) :
    path === changePath + "?pipelineId=orders" ? Response.json(signedChange) : missing());
  render(changes());
  await changesButton();
  expect(chainButton("software-releases")).toBeTruthy();
  fireEvent.click(chainButton("project-changes")!);
  await waitFor(() => expect(chainButton("create-release")).toBeTruthy());
  const count = calls.mock.calls.length;
  fireEvent.click(chainButton("create-release")!);
  await waitFor(() => expect(chainButton("save-release")).toBeTruthy());
  const origin = document.querySelector("[data-release-asset]")!;
  expect(origin.getAttribute("data-release-asset")).toBe(artifact.id);
  expect(origin.textContent).toContain(runId);
  expect(origin.textContent).toContain(artifact.manifestDigest);
  expect(calls).toHaveBeenCalledTimes(count);
  fireEvent.click(chainButton("cancel-release")!);
  await waitFor(() => expect(selectedRun()).toBe(runId));
  expect(calls.mock.calls.some(([url]) => url.includes("/releases") || url.includes("/deployments"))).toBe(false);
});

it("waits for a published receipt before enabling the selected change's supply chain", async () => {
  let published = false;
  const calls = changesAPI(path => path === "projects/sales/changes" ? listPage([archiveRow]) :
    path === supplyPath ? Response.json(publication) : Response.json(published
      ? { ...signedChange, flow: verifiedFlow, delivery: { ...publishingDelivery, phase: "PUBLISHED", version: 4, artifact: signedChange.delivery.artifact } }
      : { ...archive, flow: publishingFlow, delivery: publishingDelivery }));
  render(changes());
  fireEvent.click(await changesButton());
  await waitFor(() => expect(document.querySelector("[data-publication-verification=pending]")).toBeTruthy());
  expect(chainButton("supply-chain")).toBeNull();
  expect(chainButton("download-sbom")).toBeNull();
  published = true;
  reloadChanges();
  await waitFor(() => expect(chainButton("supply-chain")).toBeTruthy());
  expect(document.querySelector("[data-publication-verification]")).toBeNull();
  expect(calls.mock.calls.some(([url]) => url.includes("/supply-chain"))).toBe(false);
  fireEvent.click(chainButton("supply-chain")!);
  await waitFor(() => expect(document.querySelector('[data-supply-chain="ready"]')).toBeTruthy());
  expect(chainButton("download-sbom")).toBeTruthy();
});

it("separates legacy publications from empty module lists and drops the selected evidence on permission loss", async () => {
  let response = Response.json({ ...publication, inventoryStatus: "MISSING", inventory: undefined, sbomDigest: undefined });
  const calls = await openChain(path => path === supplyPath ? response : missing());
  expect(screen.getByText(/未采集清单|No inventory was collected/)).toBeTruthy();
  expect(chainButton("download-sbom")).toBeNull();
  const refresh = chainButton("refresh-supply-chain")!;
  response = Response.json({ ...publication, inventory: { ...publication.inventory, modules: [] } });
  fireEvent.click(refresh);
  await screen.findByText(/没有链接的外部模块|No linked external modules/);
  expect(chainButton("download-sbom")).toBeTruthy();
  expect(screen.getAllByText(/未接入|Not connected/)).toHaveLength(2);
  response = Response.json(publication);
  fireEvent.click(refresh);
  await screen.findByText("example.test/box");
  expect(screen.getByText(/本地替换|Local replacement/)).toBeTruthy();
  response = Response.json({}, { status: 403 });
  fireEvent.click(refresh);
  expect(document.querySelector('[data-supply-chain="loading"]')).toBeTruthy();
  expect(chainButton("download-sbom")).toBeNull();
  await waitFor(() => expect(document.querySelector('[data-supply-chain="denied"]')).toBeTruthy());
  expect(screen.queryByText("example.test/box")).toBeNull();
  expect(selectedRun()).toBeUndefined();
  expect(calls.mock.calls.filter(([url]) => url.includes("/sbom") || url.includes("release-impact"))).toHaveLength(0);
});

it("checks only the selected deployment on request and never presents a stale observation as a live match", async () => {
  const snapshot = { ...archive.target, tenantId: "tenant", revisionId: "revision-2", generation: 2,
    resourceVersion: 5, phase: "READY", desiredState: "RUNNING", observedAt, health: "HEALTHY",
    observedRevisionId: "revision-2", observedGeneration: 2, placementPolicyId: "local", digest,
    components: [{ name: "web", replicas: 1, configurationRevisionIds: [], artifactDigest: digest }] };
  const changed = [{ ...snapshot.components[0], artifactDigest: sourceDigest }];
  const running = { runtimeVerified: true, health: "UNKNOWN" };
  const cases = [
    [{}, "matched", "HEALTHY"],
    [{ observedGeneration: 1 }, "unknown", "UNKNOWN"],
    [{ health: "UNKNOWN" }, "unknown", "UNKNOWN"],
    [{ components: changed }, "different", "HEALTHY"],
    [running, "matched", "UNKNOWN"],
    [{ ...running, components: changed, phase: "DEGRADED" }, "different", "UNKNOWN"],
    [{ runtimeVerified: false, health: "UNHEALTHY" }, "unknown", "UNHEALTHY"],
    [{ runtimeVerified: false }, "unknown", "UNKNOWN"],
    [{ ...running, observedGeneration: 1 }, "unknown", "UNKNOWN"],
    [{ ...running, observedRevisionId: "prior" }, "unknown", "UNKNOWN"],
    [{ ...running, desiredState: "STOPPED" }, "unknown", "UNKNOWN"],
    [{ ...running, phase: "APPLYING" }, "unknown", "UNKNOWN"],
    [{ ...running, components: [{ ...snapshot.components[0], name: "other" }] }, "unknown", "UNKNOWN"],
    [{ runtimeVerified: "true" }, "unavailable"],
    [{ runtimeVerified: null }, "unavailable"],
    [{ runtimeVerified: 1 }, "unavailable"],
    [{ tenantId: "elsewhere" }, "unavailable"],
    [undefined, "denied"]
  ] as const;
  const reads = cases.map(([fields]) =>
    fields ? Response.json({ ...snapshot, ...fields }) : Response.json({}, { status: 403 }));
  const calls = await openChain(path => path === supplyPath ? Response.json(publication) :
    path === "/api/platform/paas/v1/deployments/prod/release-impact" ? reads.shift()! : missing());
  expect(calls.mock.calls.some(([url]) => url.includes("release-impact"))).toBe(false);
  const check = chainButton("check-deployment")!;
  for (const [, expected, health] of cases) {
    fireEvent.click(check);
    expect(document.querySelector('[data-supply-deployment="loading"]')).toBeTruthy();
    await waitFor(() => expect(document.querySelector('[data-supply-deployment="' + expected + '"]')).toBeTruthy());
    const badge = document.querySelector("[data-supply-health]");
    expect(badge?.getAttribute("data-supply-health")).toBe(health);
    if (health === "UNKNOWN") expect(badge?.textContent).toMatch(/健康状态未知|Health unknown/);
  }
  expect(calls.mock.calls.filter(([url]) => url.includes("release-impact"))).toHaveLength(cases.length);
  expect(chainButton("download-sbom")).toBeTruthy();
});

it("rejects a different publication, malformed inventory or unrecognized inventory status", async () => {
  const f = vi.fn().mockResolvedValueOnce(Response.json(signedChange));
  vi.stubGlobal("fetch", f);
  const routes = { devops: "/api/devops/v1/", hosting: "/api/paas/v1/" } as const;
  const signal = new AbortController().signal;
  const detail = await deliveryClient("tenant", "browser", routes).change("sales", archiveRow, signal);
  const inventory = publication.inventory;
  for (const delta of [
    { scope: { tenantId: "other" } }, { projectId: "other" }, { pipelineId: "other" }, { runId: replayId },
    { inputDigest: sourceDigest }, { artifactId: "artifact-" + "d".repeat(64) }, { manifestDigest: sourceDigest },
    { mergeCommit: "a".repeat(40) }, { sourceDigest: digest }, { toolchain: digest }, { revisionDigest: sourceDigest },
    { signerDigest: "bad" }, { recordedAt: "2026-02-31T10:20:00Z" }, { checkState: "FAILED" },
    { inventoryStatus: "MISSING" }, { inventoryStatus: "SKIPPED" }, { sbomDigest: undefined },
    { inventory: { ...inventory, modules: null } }, { inventory: { ...inventory, goVersion: "go1.25.1" } },
    { inventory: { ...inventory, modules: Array(257).fill(inventory.modules[0]) } },
    { inventory: { ...inventory, modules: [{ ...inventory.modules[1], local: true }] } },
    { inventory: { ...inventory, modules: [{ path: "../private", version: "test" }] } },
    { inventory: { ...inventory, modules: [{ path: "x".repeat(257), version: "v1" }] } },
    { inventory: { ...inventory, modules: [{ path: "x", version: "v".repeat(97) }] } }
  ]) {
    f.mockResolvedValueOnce(Response.json({ ...publication, ...delta }));
    await expect(supplyChain(routes, "browser", detail, signal)).rejects.toThrow();
  }
  f.mockResolvedValueOnce(Response.json(publication));
  await expect(supplyChain(routes, "browser", detail, signal)).resolves.toEqual(publication);
  expect(f.mock.calls.at(-1)?.[0]).toBe("/api/devops/v1/" + supplyPath);
});

const cdx = { bomFormat: "CycloneDX", specVersion: "1.6", version: 1,
  metadata: { component: { type: "container", name: artifact.id, version: digest } } };
const cdxBytes = JSON.stringify(cdx, null, 2) + "\n";
const cdxHeaders = { "Content-Type": "application/vnd.cyclonedx+json; charset=utf-8" };
async function sha256(text: string) {
  const sha = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return "sha256:" + Array.from(new Uint8Array(sha), b => b.toString(16).padStart(2, "0")).join("");
}

it("uses exact bytes, content type, bounded length and the CycloneDX container identity for downloads", async () => {
  const f = vi.fn().mockResolvedValueOnce(Response.json(signedChange))
    .mockResolvedValueOnce(Response.json({ ...publication, sbomDigest: await sha256(cdxBytes) }));
  vi.stubGlobal("fetch", f);
  const credential = "mxb1.s." + "b".repeat(64);
  const signal = new AbortController().signal;
  const detail = await deliveryClient("tenant", credential, installedRoutes).change("sales", archiveRow, signal);
  const record = await supplyChain(installedRoutes, credential, detail, signal);
  if (record.inventoryStatus !== "VERIFIED") throw new Error("Expected a verified record");
  const fetchFile = (sbomDigest = record.sbomDigest) =>
    verifiedSBOM(installedRoutes, credential, detail, { ...record, sbomDigest }, signal);
  f.mockResolvedValueOnce(new Response(cdxBytes, { headers: cdxHeaders }));
  const file = await fetchFile();
  expect(file.type).toBe("application/vnd.cyclonedx+json");
  expect(file.size).toBe(cdxBytes.length);
  expect(f.mock.calls.at(-1)?.[0]).toBe("/api/platform/devops/v1/" + sbomPath);
  expect(f.mock.calls.at(-1)?.[1]).toMatchObject({ method: "GET", credentials: "same-origin", cache: "no-store",
    headers: { Authorization: "MatrixSession " + credential, Accept: "application/vnd.cyclonedx+json" } });
  f.mockResolvedValueOnce(new Response(cdxBytes));
  await expect(fetchFile()).rejects.toThrow();
  f.mockResolvedValueOnce(new Response(cdxBytes.trim(), { headers: cdxHeaders }));
  await expect(fetchFile()).rejects.toMatchObject({ status: 409 });
  for (const invalid of [{ ...cdx, bomFormat: "other" }, { ...cdx, specVersion: "1.5" },
    { ...cdx, metadata: { component: { ...cdx.metadata.component, version: sourceDigest } } },
    { ...cdx, metadata: { component: { ...cdx.metadata.component, name: "other" } } }]) {
    const text = JSON.stringify(invalid);
    f.mockResolvedValueOnce(new Response(text, { headers: cdxHeaders }));
    await expect(fetchFile(await sha256(text))).rejects.toMatchObject({ status: 409 });
  }
  const max = cdxBytes.padEnd(512 * 1024);
  f.mockResolvedValueOnce(new Response(max, { headers: cdxHeaders }));
  expect((await fetchFile(await sha256(max))).size).toBe(512 * 1024);
  f.mockResolvedValueOnce(new Response(max + " ", { headers: cdxHeaders }));
  await expect(fetchFile(await sha256(max + " "))).rejects.toThrow();
});

it("cancels a late SBOM on close and removes untrusted details when download bytes change", async () => {
  const createObjectURL = vi.fn();
  vi.stubGlobal("URL", class extends URL { static createObjectURL = createObjectURL; });
  const record = { ...publication, sbomDigest: await sha256(cdxBytes) };
  let resolve!: (response: Response) => void;
  const pending = new Promise<Response>(accept => { resolve = accept; });
  const files = [pending, new Response(cdxBytes.trim(), { headers: cdxHeaders })];
  const calls = await openChain(path => path === supplyPath ? Response.json(record) :
    path === sbomPath ? files.shift()! : missing());
  fireEvent.click(chainButton("download-sbom")!);
  await waitFor(() => expect(calls.mock.calls.at(-1)?.[0]).toContain(sbomPath));
  const first = calls.mock.calls.at(-1)?.[1].signal;
  fireEvent.click(screen.getByRole("button", { name: /关闭质量与供应链|Close quality/ }));
  expect(first?.aborted).toBe(true);
  resolve(new Response(cdxBytes, { headers: cdxHeaders }));
  fireEvent.click(chainButton("supply-chain")!);
  await waitFor(() => expect(chainButton("download-sbom")).toBeTruthy());
  fireEvent.click(chainButton("download-sbom")!);
  await waitFor(() => expect(document.querySelector('[data-supply-chain="changed"]')).toBeTruthy());
  expect(createObjectURL).not.toHaveBeenCalled();
  expect(chainButton("download-sbom")).toBeNull();
  expect(screen.queryByText("example.test/box")).toBeNull();
});

it("keeps pipeline review scoped and returns through the exact original to the off-page rerun stage", async () => {
  const read = changesAPI(path => {
    if (path === "projects/sales/changes") return listPage([retryRow], cursor);
    if (path.endsWith("/" + replayId + "?pipelineId=orders")) return Response.json(failed);
    if (path.endsWith("/" + replayId + "/original?pipelineId=orders")) return Response.json(archive);
    if (path === "pipelines/orders/delivery?view=workbench") return Response.json(paired);
    throw new Error("unexpected request");
  });
  render(changes());
  fireEvent.click(await changesButton());
  await waitFor(() => expect(selectedRun()).toBe(replayId));
  selectStage("BUILD");
  fireEvent.click(projectAction("original-check"));
  await waitFor(() => expect(selectedRun()).toBe(runId));
  selectStage("DEPLOY");
  const start = read.mock.calls.length;
  fireEvent.click(projectAction("open-pipeline"));
  await screen.findByRole("button", { name: /回滚部署|Roll back deployment/ });
  expect(selectedRun()).toBe(runId);
  expect(document.querySelector("[data-stage=DEPLOY][aria-pressed=true]")).toBeTruthy();
  expect(document.querySelector("select[name=pipeline]")).toBeNull();
  expect(screen.queryByRole("button", { name: /管理执行器池|Manage executor pool/ })).toBeNull();
  expect(read.mock.calls.slice(start).map(([url]) => url.split("/v1/")[1])).toEqual(["pipelines/orders/delivery?view=workbench"]);
  fireEvent.click(document.querySelector(`button[data-run-id="${replayId}"]`)!);
  await waitFor(() => expect(selectedRun()).toBe(replayId));
  fireEvent.click(screen.getByRole("button", { name: /刷新|Refresh/ }));
  expect(selectedRun()).toBeUndefined();
  await waitFor(() => expect(selectedRun()).toBe(replayId));
  fireEvent.click(screen.getByRole("button", { name: /返回原检查|Back to Original check/i }));
  await waitFor(() => expect(selectedRun()).toBe(runId));
  expect(document.activeElement).toBe(projectAction("open-pipeline"));
  expect(document.querySelector("[data-stage=DEPLOY][aria-pressed=true]")).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: /返回重跑|Back to rerun/ }));
  await waitFor(() => expect(selectedRun()).toBe(replayId));
  expect(document.querySelector("[data-stage=BUILD][aria-pressed=true]")).toBeTruthy();
  expect(document.activeElement).toBe(projectAction("original-check"));
});

it("reauthorizes the selected pipeline failure and discards denied, changed and late causes", async () => {
  const evidence = { ...failed, issue: { stage: "FETCH", reason: "SOURCE_UNAVAILABLE" } };
  let lookup = () => Promise.resolve(Response.json(evidence));
  const read = changesAPI(path => {
    if (path === "projects/sales/changes") return listPage([retryRow]);
    if (path.endsWith("/" + replayId + "?pipelineId=orders")) return lookup();
    if (path === "pipelines/orders/delivery?view=workbench") return Response.json({
      ...paired, checks: [{ ...paired.checks[0], state: "FAILED" }], flows: [failed.flow, paired.flows[1]] });
    throw new Error("unexpected request");
  });
  render(changes());
  fireEvent.click(await changesButton());
  await waitFor(() => expect(selectedRun()).toBe(replayId));
  const issue = () => document.querySelector("[data-check-issue=SOURCE_UNAVAILABLE]");
  expect(issue()).toBeTruthy();
  fireEvent.click(projectAction("open-pipeline"));
  expect(issue()).toBeNull();
  await waitFor(() => expect(issue()).toBeTruthy());
  expect(read.mock.calls.filter(([url]) => url.includes("/changes/"))).toHaveLength(2);
  expect(JSON.stringify(window.history.state)).not.toContain("SOURCE_UNAVAILABLE");
  const refresh = () => fireEvent.click(screen.getByRole("button", { name: /刷新|Refresh/ }));
  lookup = async () => Response.json({}, { status: 403 });
  refresh();
  expect(issue()).toBeNull();
  await screen.findByText(/当前账号无权查看这次检查|access to the cause/);
  expect(selectedRun()).toBe(replayId);
  lookup = async () => Response.json({ ...evidence, flow: { ...failed.flow, updatedAt: "2026-12-20T01:02:03.000001Z" } });
  refresh();
  await screen.findByText(/记录已变化|record has changed/i);
  expect(issue()).toBeNull();
  let resolve!: (value: Response) => void;
  const waiting = new Promise<Response>(done => { resolve = done; });
  lookup = () => waiting;
  refresh();
  await screen.findByText(/正在核对检查原因|Checking the cause/);
  await waitFor(() => expect(read.mock.calls.filter(([url]) => url.includes("/changes/"))).toHaveLength(5));
  fireEvent.click(document.querySelector(`button[data-run-id="${runId}"]`)!);
  await act(async () => { resolve(Response.json(evidence)); await waiting; });
  expect(selectedRun()).toBe(runId);
  expect(issue()).toBeNull();
  expect(read.mock.calls.some(([url]) => url.includes("/logs"))).toBe(false);
});

it("reads one exact historical run, preserves selection and rechecks the latest pipeline before any rollback", async () => {
  const calls = changesAPI((path) => {
    if (path === "projects/sales/changes") return listPage([retryRow, archiveRow]);
    if (path === "pipelines/orders/delivery?view=workbench") return Response.json(paired);
    if (path.endsWith("/" + replayId + "?pipelineId=orders")) return Response.json(failed);
    if (path.endsWith("/" + runId + "?pipelineId=orders")) return Response.json(archive);
    return missing();
  });
  const root = render(changes());
  fireEvent.click(await changesButton());
  await waitFor(() => expect(selectedRun()).toBe(replayId));
  expect(calls.mock.calls.filter(([url]) => url.includes("/changes/"))).toHaveLength(1);
  expect(document.querySelector('[data-action="supply-chain"]')).toBeNull();
  const list = within(screen.getByRole("list", { name: /代码变更|Changes/ }));
  const [first, second] = list.getAllByRole("button");
  first!.focus();
  fireEvent.keyDown(first!, { key: "End" });
  expect(document.activeElement).toBe(second);
  await waitFor(() => expect(selectedRun()).toBe(runId));
  selectStage("DEPLOY");
  expect(screen.getByText("deploy-23")).toBeTruthy();
  expect(screen.queryByRole("button", { name: /回滚部署|Roll back deployment/ })).toBeNull();
  reloadChanges();
  await screen.findByText("deploy-23");
  expect(JSON.stringify(window.history.state)).not.toContain("browser");
  expect(JSON.stringify(window.history.state)).not.toContain("deploy-23");
  root.unmount();
  render(changes());
  await screen.findByText("deploy-23");
  expect(selectedRun()).toBe(runId);
  fireEvent.click(document.querySelector('[data-action="open-pipeline"]')!);
  await screen.findByRole("button", { name: /回滚部署|Roll back deployment/ });
  expect(selectedRun()).toBe(runId);
  expect(calls.mock.calls.at(-1)?.[0]).toMatch(/pipelines\/orders\/delivery\?view=workbench$/);
});

it("never replaces a filtered or missing selection and discards a stale cursor without scanning the other pipelines", async () => {
  let count = 0;
  const calls = changesAPI((path) => {
    if (path.includes("after=")) return Response.json({}, { status: 409 });
    if (path === "projects/sales/changes") {
      count++;
      return listPage(count === 1 ? [retryRow, archiveRow] : [archiveRow], count === 1 ? cursor : undefined);
    }
    if (path.endsWith("status=SUCCEEDED") || path.endsWith("?q=MR+%2323")) return listPage([archiveRow]);
    return Response.json(failed);
  });
  render(changes());
  fireEvent.click(await changesButton());
  await waitFor(() => expect(selectedRun()).toBe(replayId));
  fireEvent.click(screen.getByRole("button", { name: /下一页|Next page/ }));
  await screen.findByText(/记录已更新|Records changed/);
  await waitFor(() => expect(count).toBe(2));
  expect(selectedRun()).toBeUndefined();
  const reads = calls.mock.calls.length;
  fireEvent.click(screen.getByRole("button", { name: filterName }));
  const panel = within(screen.getByRole("dialog", { name: filterName }));
  chooseFilter(panel.getByRole("combobox", { name: /流水线|Pipeline/ }), /Orders/);
  chooseFilter(panel.getByRole("combobox", { name: /检查状态|Check status/ }), /已通过|Passed/);
  expect(calls.mock.calls.length).toBe(reads);
  fireEvent.click(panel.getByRole("button", { name: /应用筛选|Apply filters/ }));
  await waitFor(() => expect(calls.mock.calls.at(-1)?.[0]).toMatch(/changes\?pipelineId=orders&status=SUCCEEDED$/));
  expect(calls.mock.calls.length).toBe(reads + 1);
  fireEvent.click(document.querySelector('[data-search-toggle="flow-search"]')!);
  fireEvent.change(screen.getByRole("searchbox"), { target: { value: "  MR #23 " } });
  await waitFor(() => expect(calls.mock.calls.at(-1)?.[0]).toMatch(/changes\?pipelineId=orders&q=MR\+%2323&status=SUCCEEDED$/));
  expect(selectedRun()).toBeUndefined();
  expect(calls.mock.calls.filter(([url]) => url.includes("/changes/"))).toHaveLength(1);
  const toggle = screen.getByRole("button", { name: /^(筛选|Filters) 2$/ });
  fireEvent.click(toggle);
  expect(screen.getByRole("combobox", { name: /检查状态|Check status/ }).textContent).toMatch(/已通过|Passed/);
  fireEvent.click(screen.getByRole("button", { name: /清除筛选|Clear filters/ }));
  expect(document.activeElement).toBe(toggle);
  await waitFor(() => expect(calls.mock.calls.at(-1)?.[0]).toMatch(/changes\?q=MR\+%2323$/));
  expect((screen.getByRole("searchbox") as HTMLInputElement).value).toBe("  MR #23 ");
});

it("keeps the list read separate from run and log authority, clears prior evidence and isolates session history", async () => {
  let code = 200;
  const calls = changesAPI((path) => {
    if (path.endsWith("/changes")) return listPage([archiveRow]);
    if (path.startsWith("runs/")) return Response.json({ ...chunks(0, 1).page,
      chunks: [{ ...chunks(0, 1).page.chunks[0]!, content: "restricted step output" }] });
    return Response.json(code === 200 ? archive : {}, { status: code });
  });
  const root = render(changes());
  fireEvent.click(await changesButton());
  await waitFor(() => expect(selectedRun()).toBe(runId));
  expect(calls.mock.calls.some(([url]) => url.includes("/logs"))).toBe(false);
  fireEvent.click(screen.getByRole("button", { name: /日志|Logs/i }));
  await screen.findByText("restricted step output");
  code = 403;
  reloadChanges();
  expect(screen.queryByText("restricted step output")).toBeNull();
  await waitFor(() => expect(calls.mock.calls.filter(([url]) => url.includes("/changes/"))).toHaveLength(2));
  expect(selectedRun()).toBeUndefined();
  expect(document.querySelector('li[data-version]')).toBeNull();
  code = 409;
  reloadChanges();
  await screen.findByText(/记录已变化|The record changed/);
  expect(selectedRun()).toBeUndefined();
  root.rerender(changes("different-session"));
  await changesButton();
  expect(document.querySelector("[data-project-changes]")).toBeNull();
});

it("rejects evidence from another tenant, project, pipeline, source, revision, input, time or run", async () => {
  const client = deliveryClient("tenant", "browser", { devops: "/api/devops/v1/", hosting: "/api/paas/v1/" });
  const bad = "sha256:" + "b".repeat(64);
  const { delivery } = archive;
  const invalid = [
    { scope: { tenantId: "other" } }, { projectId: "other" }, { pipelineId: "other" }, { repositoryBindingId: "other" },
    { inputDigest: bad }, { flow: { ...archive.flow, runId: replayId } }, { flow: { ...archive.flow, revisionDigest: bad } },
    { flow: { ...archive.flow, startedAt: "2026-12-20T01:02:03.000001Z" } },
    { delivery: { ...delivery, candidate: { ...delivery.candidate, inputDigest: bad } } },
    { delivery: { ...delivery, artifact: { ...delivery.artifact, input: { ...delivery.artifact.input, inputDigest: bad } } } },
    { flow: { ...archive.flow, history: published } }, { target: undefined }
  ];
  const read = vi.fn();
  vi.stubGlobal("fetch", read);
  const signal = new AbortController().signal;
  for (const item of invalid) {
    read.mockResolvedValueOnce(Response.json({ ...archive, ...item }));
    await expect(client.change("sales", archiveRow, signal)).rejects.toThrow();
  }
  read.mockResolvedValueOnce(Response.json(archive));
  await expect(client.change("sales", { ...archiveRow, checkState: "REPORTING" }, signal)).resolves.toEqual(archive);
  expect(read.mock.calls[0]?.[0]).toBe("/api/devops/v1/projects/sales/changes/" + runId + "?pipelineId=orders");
  const filters = { q: "", pipelineId: "", status: "" as const };
  for (const invalidPage of [listPage([archiveRow, archiveRow]), listPage([archiveRow], "bad"),
    listPage([{ ...archiveRow, checkState: "DEPLOYED" }]), listPage([{ ...archiveRow, inputDigest: "abc" }]),
    listPage(new Array(21).fill(archiveRow)), page([archiveRow], { projectId: "elsewhere" })]) {
    read.mockResolvedValueOnce(invalidPage);
    await expect(client.changes("sales", filters, undefined, signal)).rejects.toThrow();
  }
  read.mockClear();
  await expect(client.changes("sales", { ...filters, q: "非 ASCII" }, undefined, signal)).rejects.toThrow();
  await expect(client.changes("sales", filters, "../", signal)).rejects.toThrow();
  expect(read).not.toHaveBeenCalled();
});

it("keeps deployment and rollback receipts distinct on a historical run outside the current pipeline window", async () => {
  const handoff = { ...rolling, observedResourceVersion: 6, operationId: "restore-23", applicationRevisionId: "revision-1" };
  const restored = { ...archive, delivery: { ...archive.delivery, phase: "ROLLED_BACK", version: 7, handoff },
    flow: { ...archive.flow, stages: stages(...Array(6).fill("SUCCEEDED")),
      history: [...deployingHistory, receipt("ROLLING_BACK", 6, rolling), receipt("ROLLED_BACK", 7, handoff)] } };
  changesAPI((path) => {
    if (path === "projects/sales/changes") return listPage([archiveRow]);
    if (path === "pipelines/orders/delivery?view=workbench")
      return Response.json({ ...configured, checks: paired.checks, flows: [replay] });
    return Response.json(restored);
  });
  render(changes());
  fireEvent.click(await changesButton());
  await screen.findByText("restore-23");
  expect(screen.getByText("2 → 3")).toBeTruthy();
  selectStage("DEPLOY");
  expect(screen.getByText("1 → 2")).toBeTruthy();
  expect(screen.getByText("deploy-23")).toBeTruthy();
  expect(screen.queryByText("restore-23")).toBeNull();
  fireEvent.click(document.querySelector('[data-action="open-pipeline"]')!);
  await screen.findByText(/请选择一条运行记录|Select a run/);
  expect(selectedRun()).toBeUndefined();
  expect(document.querySelector('button[data-run-id][aria-pressed="true"]')).toBeNull();
  expect(document.querySelector('button[data-run-id][tabindex="0"]')).toBeTruthy();
});

it("drops late evidence after changing runs and clears the list when project read is revoked", async () => {
  let receive!: (response: Response) => void;
  const late = new Promise<Response>((resolve) => { receive = resolve; });
  let denied = false;
  const calls = changesAPI((path) => {
    if (denied) return Response.json({}, { status: 403 });
    if (path.endsWith("/changes")) return listPage([archiveRow, retryRow]);
    return path.includes(replayId) ? Response.json(failed) : late;
  });
  render(changes());
  fireEvent.click(await changesButton());
  await waitFor(() => expect(calls.mock.calls.at(-1)?.[0]).toContain(runId));
  const pending = calls.mock.calls.at(-1)?.[1].signal;
  const replayRow = document.querySelector('[data-run-id="' + replayId + '"]')!;
  expect(replayRow.textContent).toContain("…" + replayId.slice(-8));
  fireEvent.click(replayRow);
  await waitFor(() => expect(selectedRun()).toBe(replayId));
  expect(pending?.aborted).toBe(true);
  expect(document.querySelector("[data-flow-id] [data-workflow-run]")?.textContent).toBe("…" + replayId.slice(-8));
  receive(Response.json(archive));
  await late;
  expect(selectedRun()).toBe(replayId);
  denied = true;
  reloadChanges();
  await waitFor(() => expect(calls.mock.calls.at(-1)?.[0]).toMatch(/\/changes$/));
  await waitFor(() => expect(window.history.state.matrixChanges.location.selection).toBeNull());
  expect(selectedRun()).toBeUndefined();
  expect(document.querySelector("button[data-run-id]")).toBeNull();
  expect(screen.queryByText("checkout-bind")).toBeNull();
});

function registerSample(): RiskRegister {
  const { scope, viewerId, projectId, window, items } = inboxSample();
  const { since, dueAt, urgency, pipelineId, repositoryBindingId, risk } = items[0]!;
  return { scope, viewerId, projectId, window, observedAt: late(56), items: [{ since, dueAt, urgency, pipelineId,
    repositoryBindingId, risk, task: "VERIFY", version: 2, owner: "operator", evidenceDigest: digest }] };
}

it("validates project register identity, ownership, schedule and shared evidence independently of private reminders", () => {
  const sample = registerSample(), item = sample.items[0]!;
  const validate = (value: RiskRegister) => validateRegister(value, "tenant", "reviewer", "sales", week);
  expect(validate(sample)).toBe(sample);
  const other = { ...item, risk: { ...item.risk, stepVersion: 6 } };
  expect(validate({ ...sample, items: [item, other], priorIncomplete: true }).items).toHaveLength(2);
  for (const patch of [{ viewerId: "other" }, { projectId: "other" }, { scope: { tenantId: "other" } },
    { window: { ...week, pipelineId: "orders" } }, { items: [item, item] }, { priorIncomplete: "no" },
    { items: [item, { ...other, evidenceDigest: sourceDigest }] }, { items: [item, { ...other, pipelineId: "tax" }] }]) {
    expect(() => validate({ ...sample, ...patch } as RiskRegister)).toThrow();
  }
  for (const patch of [{ owner: undefined }, { owner: "bad id" }, { task: "INTERVENE" }, { evidenceDigest: "wrong" },
    { urgency: "OVERDUE" }, { dueAt: late(57) }, { version: 1 }, { version: 129 }, { reason: "private" },
    { reminderId: digest }, { read: false }, { events: [] }, { actions: ["VERIFY"] },
    { task: "CLAIM", version: 0, dueAt: late(1).replace("02:05", "32:05"), risk: { ...item.risk, state: "ACTIVE" } }]) {
    expect(() => validate({ ...sample, items: [{ ...item, ...patch }] } as RiskRegister)).toThrow();
  }
});

it("opens the project register on demand, filters locally and removes owners on revoked access", async () => {
  const fetcher = vi.fn().mockImplementationOnce(async (url: string) => insightLimit(url))
    .mockImplementationOnce(async (url: string) => {
      const q = new URL(url, "https://example.invalid").searchParams;
      return Response.json({ ...registerSample(), window: { from: q.get("from"), until: q.get("until") }, priorIncomplete: true });
    }).mockResolvedValueOnce(Response.json({}, { status: 403 }));
  vi.stubGlobal("fetch", fetcher);
  render(<LocaleProvider><DeliveryInsights project={{ id: "sales", name: "sales" }} subjectId="reviewer"
    tenant="tenant" credential="browser" routes={installedRoutes} backLabel="Back" onBack={vi.fn()} onExpired={expire} /></LocaleProvider>);
  await waitFor(() => expect(analyticsState()).toBe("LIMIT"));
  expect(fetcher).toHaveBeenCalledTimes(1);
  fireEvent.click(insightSelectors("[data-insights-view=register]"));
  const row = () => insightSelectors("[data-register-task=VERIFY]");
  await waitFor(() => expect(row()?.textContent).toContain("operator"));
  expect(fetcher.mock.calls[1]![0]).toContain("/projects/sales/risk-register?");
  expect(insightSelectors("[data-risk-register] [role=alert]")).toBeTruthy();
  fireEvent.change(insightSelectors("[name=register-owner]"), { target: { value: "operator" } });
  fireEvent.change(insightSelectors("[name=register-task]"), { target: { value: "HANDLE" } });
  expect(row()).toBeNull();
  fireEvent.click(insightSelectors("[data-action=register-reset]"));
  expect(row()).toBeTruthy();
  fireEvent.click(insightSelectors("[data-action=register-overdue]"));
  expect(row()).toBeNull();
  expect(fetcher).toHaveBeenCalledTimes(2);
  fireEvent.click(insightSelectors("[data-action=refresh-register]"));
  expect(insightSelectors("[data-risk-register]")).toBeNull();
  await waitFor(() => expect(analyticsState()).toBe("denied"));
  expect(document.body.textContent).not.toContain("operator");
  expect(fetcher).toHaveBeenCalledTimes(3);
});

it.each(["current", "owner", "version", "digest"])("rechecks %s evidence before revealing project register details", async change => {
  const { ready, view } = riskSnapshot();
  const since = view.observedAt;
  const dueAt = new Date(Date.parse(since) + 3600000).toISOString().slice(0, 19) + since.slice(19);
  const item = { ...registerSample().items[0]!, since, dueAt, owner: change === "owner" ? "elsewhere" : "operator",
    version: change === "version" ? 3 : 2, evidenceDigest: change === "digest" ? sourceDigest : digest };
  const fetcher = vi.fn().mockResolvedValueOnce(Response.json({ ...ready, projectIds: ["sales"] }))
    .mockResolvedValueOnce(Response.json({ ...view, actions: [] }));
  vi.stubGlobal("fetch", fetcher);
  render(<LocaleProvider><DeliveryInsights project={{ id: "sales", name: "sales" }} subjectId="reviewer"
    target={{ project: "sales", item, period: week }}
    tenant="tenant" credential="browser" routes={installedRoutes} backLabel="Back" onBack={vi.fn()} onExpired={expire} /></LocaleProvider>);
  await waitFor(() => expect(insightSelectors(change === "current" ? "[data-risk-follow=SUBMITTED]" : "[data-risk-changed]")).toBeTruthy());
  expect(document.body.textContent?.includes("Inspect the failed deploy")).toBe(change === "current");
  expect(insightSelectors("[data-risk-action]")).toBeNull();
  expect(fetcher).toHaveBeenCalledTimes(change === "digest" ? 1 : 2);
});

function inboxSample(): RiskInbox {
  return { scope: archive.scope, viewerId: "reviewer", projectId: "sales", window: week, observedAt: late(56), items: [
    { reminderId: digest, pipelineId: "orders", repositoryBindingId: archiveRow.repositoryBindingId, read: false,
      task: "VERIFY", version: 2, since: late(1), dueAt: late(1).replace("T01:", "T02:"), urgency: "NORMAL",
      risk: { kind: "DELIVERY_FAILURE", stepVersion: 5, runIds: [runId], state: "CLEARED" } }
  ] };
}

it("keeps read receipts personal and rejects mixed viewers, obsolete windows and ambiguous reminder evidence", () => {
  const inbox = inboxSample();
  const validate = (value: RiskInbox, marked?: string) => validateInbox(value, "tenant", "reviewer", "sales", week, marked);
  const item = inbox.items[0]!;
  expect(validate(inbox)).toBe(inbox);
  expect(() => validate(inbox, digest)).toThrow();
  for (const patch of [{ viewerId: "other" }, { projectId: "other" }, { scope: { tenantId: "other" } },
    { window: { ...week, from: "2026-12-13T00:00:00Z" } }, { items: [item, { ...item, reminderId: sourceDigest }] }]) {
    expect(() => validate({ ...inbox, ...patch })).toThrow();
  }
  for (const patch of [{ read: "true" }, { task: "CLAIM" }, { task: "HANDLE", version: 0 }, { version: 1 },
    { risk: { ...item.risk, state: "ACTIVE" } }, { risk: { ...item.risk, runIds: [] } }, { reminderId: "abc" }]) {
    expect(() => validate({ ...inbox, items: [{ ...item, ...patch }] } as RiskInbox)).toThrow();
  }
});

function subscriptionList(projects: (string | undefined)[], viewerId = "reviewer", revision = projects.length) {
  return { viewerId, scope: { tenantId: "tenant" }, revision, items: projects.map((projectId, i) => ({ projectId, number: i + 1 })) };
}

it("rejects mixed viewers, duplicate projects, reordered slots and unexpected changes in a subscription receipt", () => {
  const previous = subscriptionList(["sales", "tools"]);
  const change = { key: "key", previous, change: { unsubscribe: 2 } };
  const valid = subscriptionList(["sales"], "reviewer", 3);
  expect(validateSubscriptions(valid, "tenant", "reviewer", change)).toBe(valid);
  for (const body of [previous, subscriptionList(["tools"], "reviewer", 3), subscriptionList([], "reviewer", 3)]) {
    expect(() => validateSubscriptions(body, "tenant", "reviewer", change)).toThrow();
  }
  for (const body of [subscriptionList(["sales", "sales"]), subscriptionList(["tools"], "other"),
    subscriptionList(["bad/id"]), subscriptionList(["sales"], "reviewer", 0), { ...previous, scope: { tenantId: "other" } },
    { ...previous, items: [...previous.items].reverse() }, subscriptionList(Array(9).fill(undefined))]) {
    expect(() => validateSubscriptions(body, "tenant", "reviewer")).toThrow();
  }
});

const inboxAction = (name: string) => fireEvent.click(insightSelectors("[data-action=" + name + "]"));
function alertResponse(url: string, projectId: string, read = false, viewerId = "reviewer") {
  const q = new URL(url, "https://example.invalid").searchParams;
  const sample = inboxSample();
  return Response.json({ ...sample, projectId, viewerId, window: { from: q.get("from"), until: q.get("until") },
    items: [{ ...sample.items[0], read }] });
}

function AlertDesk({ visit = vi.fn(), current, viewer = "reviewer" }: { visit?: (to: RiskTarget) => void; current?: string; viewer?: string }) {
  const inbox = useRiskInbox(installedRoutes, "tenant", viewer, "browser", [
    { id: "sales", name: "Orders" }, { id: "tools", name: "Orders" }
  ], expire);
  return <RiskAlerts inbox={inbox} current={current} visit={visit} />;
}

it("polls visible subscribed projects, acknowledges the selected task and drops it on revoked access", async () => {
  let denied = false;
  let subscribed = false;
  const visit = vi.fn();
  const api = vi.fn(async (url: string, init: RequestInit) => {
    if (url.endsWith("/risk-subscriptions")) {
      if (init.method === "POST") {
        expect(JSON.parse(String(init.body))).toEqual(subscribed ? { expectedRevision: 1, unsubscribe: 1 } : { expectedRevision: 0, subscribe: "sales" });
        subscribed = !subscribed;
      }
      return Response.json(subscriptionList(subscribed ? ["sales"] : [], "reviewer", subscribed ? 1 : init.method === "POST" ? 2 : 0));
    }
    return denied ? Response.json({}, { status: 403 }) : alertResponse(url, "sales", init.method === "POST");
  });
  vi.stubGlobal("fetch", api);
  render(<LocaleProvider><AlertDesk visit={visit} current="sales" /></LocaleProvider>);
  await waitFor(() => expect(insightSelectors("[data-action=watch-risks]")).toBeTruthy());
  expect(api.mock.calls.every(([url]) => url.endsWith("/risk-subscriptions"))).toBe(true);
  inboxAction("watch-risks");
  await waitFor(() => expect(insightSelectors("[data-reminder=VERIFY][data-read=false]")).toBeTruthy());
  inboxAction("read-risk");
  await waitFor(() => expect(insightSelectors("[data-reminder=VERIFY][data-read=true]")).toBeTruthy());
  const mark = api.mock.calls.find(([url, init]) => url.includes("projects/sales/risk-inbox?from=") && init.method === "POST");
  expect(mark?.[1]).toMatchObject({ headers: { "Idempotency-Key": digest }, body: JSON.stringify({ reminderId: digest }) });
  inboxAction("unread-risks");
  expect(insightSelectors("[data-reminder]")).toBeNull();
  inboxAction("unread-risks");
  inboxAction("visit-risk");
  expect(visit).toHaveBeenCalledWith(expect.objectContaining({ project: "sales", item: expect.objectContaining({ read: true }) }));
  const hidden = vi.spyOn(document, "hidden", "get").mockReturnValue(true);
  try {
    fireEvent(document, new Event("visibilitychange"));
    expect(insightSelectors("[data-reminder]")).toBeNull();
    denied = true;
    hidden.mockReturnValue(false);
    fireEvent(document, new Event("visibilitychange"));
    await waitFor(() => expect(insightSelectors("[data-risk-inbox=denied]")).toBeTruthy());
    expect(insightSelectors("[data-reminder]")).toBeNull();
  } finally { hidden.mockRestore(); }
  inboxAction("unwatch-risks");
  await waitFor(() => expect(insightSelectors("[data-action=watch-risks]")).toBeTruthy());
  expect(subscribed).toBe(false);
});

it("restores a personal cross-project queue and retires a concealed project without reading its history", async () => {
  const visit = vi.fn();
  let list = subscriptionList(["tools", undefined, "sales"]);
  const request = vi.fn(async (url: string, init: RequestInit) => {
    if (url.endsWith("risk-subscriptions")) {
      if (init.method === "POST") {
        expect(JSON.parse(String(init.body))).toEqual({ expectedRevision: 3, unsubscribe: 2 });
        list = { ...list, revision: 4, items: list.items.filter(x => x.number !== 2) };
      }
      return Response.json(list);
    }
    if (url.includes("/tools/")) return alertResponse(url, "tools", true);
    if (url.includes("/sales/")) return alertResponse(url, "sales");
    throw new Error("cannot read concealed project");
  });
  vi.stubGlobal("fetch", request);
  render(<LocaleProvider><AlertDesk visit={visit} /></LocaleProvider>);
  await waitFor(() => expect(insightSelectors("[data-risk-inbox=partial]")).toBeTruthy());
  expect(document.querySelectorAll("[data-reminder]")).toHaveLength(2);
  expect(insightSelectors("[data-action=visit-risk]").textContent).toContain("Orders · sales");
  inboxAction("visit-risk");
  expect(visit).toHaveBeenCalledWith(expect.objectContaining({ project: "sales" }));
  expect(insightSelectors("[data-action=unwatch-risks]")).toBeNull();
  const filter = insightSelectors("[name=risk-project]");
  fireEvent.change(filter, { target: { value: "1" } });
  expect(insightSelectors("[data-risk-project=tools]")).toBeTruthy();
  expect(insightSelectors("[data-risk-project=sales]")).toBeNull();
  fireEvent.change(filter, { target: { value: "2" } });
  expect(insightSelectors("[data-reminder]")).toBeNull();
  inboxAction("unwatch-risks");
  await waitFor(() => expect(insightSelectors("[data-risk-inbox=ready]")).toBeTruthy());
  expect(document.querySelectorAll("[data-reminder]")).toHaveLength(2);
  expect(request.mock.calls.filter(([url]) => url.includes("/risk-inbox?"))).toHaveLength(4);
});

it("isolates one unavailable project and ignores delayed rows after an account switch", async () => {
  const late = delayedDirectory();
  let actor = "reviewer";
  const api = vi.fn(async (url: string) => {
    if (url.endsWith("risk-subscriptions")) return Response.json(subscriptionList(actor === "reviewer" ? ["sales", "tools"] : [], actor));
    if (url.includes("/tools/")) return Response.json({}, { status: 409 });
    return late.promise;
  });
  vi.stubGlobal("fetch", api);
  const page = render(<LocaleProvider><AlertDesk /></LocaleProvider>);
  await waitFor(() => expect(insightSelectors("[data-subscription-status=changed]")).toBeTruthy());
  actor = "other";
  page.rerender(<LocaleProvider><AlertDesk viewer={actor} /></LocaleProvider>);
  await act(async () => late.resolve(alertResponse(api.mock.calls.find(([url]) => url.includes("/sales/"))![0], "sales")));
  expect(insightSelectors("[data-reminder]")).toBeNull();
  expect(insightSelectors("[data-subscription]")).toBeNull();
});

it("keeps current tasks visible on a peer project failure and requires refresh after a concurrent subscription edit", async () => {
  const api = vi.fn(async (url: string, init: RequestInit) => {
    if (url.endsWith("risk-subscriptions")) return init.method === "POST" ? Response.json({}, { status: 409 })
      : Response.json(subscriptionList(["sales", "tools"]));
    return url.includes("/tools/") ? Response.json({}, { status: 503 }) : alertResponse(url, "sales");
  });
  vi.stubGlobal("fetch", api);
  render(<LocaleProvider><AlertDesk /></LocaleProvider>);
  await waitFor(() => expect(insightSelectors("[data-risk-inbox=partial]")).toBeTruthy());
  expect(insightSelectors("[data-risk-project=sales]")).toBeTruthy();
  expect(insightSelectors("[data-subscription-status=unavailable]")).toBeTruthy();
  fireEvent.change(insightSelectors("[name=risk-project]"), { target: { value: "1" } });
  inboxAction("unwatch-risks");
  await waitFor(() => expect(insightSelectors("[data-subscriptions=changed]")).toBeTruthy());
  expect(insightSelectors("[data-reminder]")).toBeNull();
  inboxAction("refresh-inbox");
  await waitFor(() => expect(insightSelectors("[data-risk-project=sales]")).toBeTruthy());
  expect(api.mock.calls.filter(([, init]) => init.method === "POST")).toHaveLength(1);
});

it("checks the server's exact warning and overdue instants and only accepts an expired intervention", () => {
  const sample = inboxSample();
  const validate = (patch: Partial<RiskInbox["items"][number]>, observedAt = late(56)) =>
    validateInbox({ ...sample, observedAt, items: [{ ...sample.items[0]!, ...patch }] }, "tenant", "reviewer", "sales", week);
  const since = "2026-12-21T00:02:05.000056Z";
  const before = { since, dueAt: late(56), urgency: "DUE_SOON" } as const;
  expect(validate(before, late(55)).items).toHaveLength(1);
  expect(validate(before, "2026-12-21T00:52:05.000056Z").items).toHaveLength(1);
  expect(() => validate(before, "2026-12-21T00:52:05.000055Z")).toThrow();
  expect(() => validate(before)).toThrow();
  expect(validate({ ...before, urgency: "OVERDUE" }).items).toHaveLength(1);
  expect(() => validate({ since: late(57), dueAt: late(57).replace("T01:", "T02:") })).toThrow();
  expect(() => validate({ dueAt: "2026-02-31T00:00:00Z" })).toThrow();
  expect(() => validate({ dueAt: late(2).replace("T01:", "T02:") })).toThrow();
  const handoff = { task: "INTERVENE", since: "2026-12-20T21:02:05.000056Z", dueAt: late(56), urgency: "OVERDUE" } as const;
  expect(validate(handoff).items).toHaveLength(1);
  expect(() => validate({ ...handoff, urgency: "DUE_SOON" }, late(55))).toThrow();
  expect(() => validate({ ...handoff, version: 0 })).toThrow();
});

it("puts overdue ahead of unread, keeps the project and combines the two filters", async () => {
  const visit = vi.fn();
  vi.stubGlobal("fetch", vi.fn(async (url: string) => {
    if (url.endsWith("risk-subscriptions")) return Response.json(subscriptionList(["sales", "tools"]));
    if (url.includes("/sales/")) return alertResponse(url, "sales");
    const body = await alertResponse(url, "tools", true).json();
    return Response.json({ ...body, items: [{ ...body.items[0], since: "2026-12-20T21:02:05Z", dueAt: late(0),
      urgency: "OVERDUE", task: "INTERVENE", version: 1 }] });
  }));
  render(<LocaleProvider><AlertDesk visit={visit} /></LocaleProvider>);
  await waitFor(() => expect(insightSelectors("[data-risk-inbox=ready]")).toBeTruthy());
  const first = insightSelectors("[data-reminder]");
  expect(first.getAttribute("data-urgency")).toBe("OVERDUE");
  expect(first.getAttribute("data-risk-project")).toBe("tools");
  expect(first.querySelector("time")?.dateTime).toBe(late(0));
  inboxAction("overdue-risks");
  expect(document.querySelectorAll("[data-reminder]")).toHaveLength(1);
  inboxAction("unread-risks");
  expect(insightSelectors("[data-reminder]")).toBeNull();
  inboxAction("unread-risks");
  inboxAction("visit-risk");
  expect(visit).toHaveBeenCalledWith(expect.objectContaining({ project: "tools", item: expect.objectContaining({ task: "INTERVENE" }) }));
  fireEvent.change(insightSelectors("[name=risk-project]"), { target: { value: "1" } });
  expect(insightSelectors("[data-reminder]")).toBeNull();
  inboxAction("overdue-risks");
  expect(insightSelectors("[data-risk-project=sales]")).toBeTruthy();
});

it.each([false, true])("rechecks the owner and version before offering intervention (changed %s)", async changed => {
  const { ready, view } = riskSnapshot();
  const since = view.events[0]!.recordedAt;
  const dueAt = new Date(Date.parse(since) + 4 * 3600000).toISOString().slice(0, 19) + since.slice(19);
  const request = vi.fn().mockResolvedValueOnce(Response.json({ ...ready, projectIds: ["sales"] }))
    .mockResolvedValueOnce(Response.json({ ...view, observedAt: dueAt,
      ...(!changed && { events: view.events.slice(0, 1), state: "OWNED", actions: ["REASSIGN"] }) }));
  vi.stubGlobal("fetch", request);
  render(<LocaleProvider><DeliveryInsights project={{ id: "sales", name: "sales" }} subjectId="reviewer"
    target={{ project: "sales", item: { ...inboxSample().items[0]!, since, dueAt, version: 1, urgency: "OVERDUE", task: "INTERVENE" }, period: week }}
    tenant="tenant" credential="browser" routes={installedRoutes} backLabel="Back" onBack={vi.fn()} onExpired={expire} /></LocaleProvider>);
  await waitFor(() => expect(insightSelectors("[data-risk-follow]")).toBeTruthy());
  if (changed) expect(insightSelectors("[data-risk-action]")).toBeNull();
  else expect(insightSelectors("[data-risk-action=REASSIGN]").hasAttribute("disabled")).toBe(true);
  expect(request).toHaveBeenCalledTimes(2);
});

it("rejects invented prior windows, mismatched discovery cutoffs and malformed coverage", () => {
  const inbox = inboxSample(), item = inbox.items[0]!;
  const source = { from: "2026-12-08T00:00:01Z", until: week.until };
  const valid = (body: RiskInbox) => validateInbox(body, "tenant", "reviewer", "sales", week);
  expect(valid({ ...inbox, items: [{ ...item, evidenceWindow: source }] }).items[0]?.evidenceWindow).toEqual(source);
  for (const evidenceWindow of [week, { ...source, pipelineId: "orders" }, { ...source, until: "2026-12-22T00:00:00Z" },
    { ...source, until: source.from }, { ...source, from: "2026-11-01T00:00:00Z" }]) {
    expect(() => valid({ ...inbox, items: [{ ...item, evidenceWindow }] })).toThrow();
  }
  expect(() => valid({ ...inbox, priorIncomplete: "no" } as unknown as RiskInbox)).toThrow();
  const first: RiskInbox["items"][number] = { ...item, evidenceWindow: source, task: "CLAIM", version: 0,
    risk: { ...item.risk, state: "ACTIVE" }, dueAt: late(1).replace("T01:02", "T01:32") };
  expect(valid({ ...inbox, items: [first] }).items[0]).toEqual(first);
  const other = { ...first, reminderId: sourceDigest, risk: { ...first.risk, stepVersion: 6 } };
  expect(valid({ ...inbox, items: [first, other] }).items).toHaveLength(2);
  expect(() => valid({ ...inbox, items: [first, { ...other, evidenceWindow: { ...source, from: "2026-12-08T00:00:00Z" } }] })).toThrow();
  for (const invalid of [{ version: 1 }, { task: "HANDLE" as const }, { risk: item.risk },
    { evidenceWindow: { ...source, until: week.from } }]) {
    expect(() => valid({ ...inbox, items: [{ ...first, ...invalid }] })).toThrow();
  }
});

it("limits older first claims to exact delivery admissions outside the shared lookback", () => {
  const inbox = inboxSample(), item = inbox.items[0]!;
  const evidenceWindow = { from: "2026-11-19T23:59:59Z", until: "2026-11-20T00:00:00Z" };
  const older: RiskInbox["items"][number] = { ...item, task: "CLAIM", version: 0, evidenceWindow,
    risk: { ...item.risk, state: "ACTIVE" }, dueAt: late(1).replace("T01:02", "T01:32") };
  const valid = (...items: RiskInbox["items"]) => validateInbox({ ...inbox, items }, "tenant", "reviewer", "sales", week);
  expect(valid(older).items[0]).toEqual(older);
  const stall = { ...older, reminderId: sourceDigest, risk: { ...older.risk, kind: "STALLED" as const, stepVersion: 8 } };
  expect(valid(older, stall).items).toHaveLength(2);
  expect(() => valid(older, { ...stall, pipelineId: "another" })).toThrow();
  expect(() => valid(older, { ...stall, evidenceWindow: { from: "2026-11-19T23:59:58Z", until: evidenceWindow.from } })).toThrow();
  for (const window of [{ ...evidenceWindow, from: "2026-11-19T23:59:58Z" },
    { from: "2026-11-20T00:00:00Z", until: "2026-11-20T00:00:01Z" }]) {
    expect(() => valid({ ...older, evidenceWindow: window })).toThrow();
  }
  expect(() => valid({ ...older, risk: { kind: "CHECK_FAILURES", state: "ACTIVE", runIds: [runId, runId.slice(0, -1) + "2"] } })).toThrow();
  const admissions = Array.from({ length: 9 }, (_, i) => ({ ...older, reminderId: "sha256:" + String(i).repeat(64),
    risk: { ...older.risk, runIds: [runId.slice(0, -1) + i] },
    evidenceWindow: { from: "2026-11-18T00:00:0" + i + "Z", until: "2026-11-18T00:00:0" + (i + 1) + "Z" } }));
  expect(valid(...admissions.slice(0, 8)).items).toHaveLength(8);
  expect(() => valid(...admissions)).toThrow();
});

it("distinguishes earlier first claims from recorded work and opens their complete interval", async () => {
  const visit = vi.fn();
  vi.stubGlobal("fetch", vi.fn(async (url: string) => {
    if (url.endsWith("risk-subscriptions")) return Response.json(subscriptionList(["sales"]));
    const data = await alertResponse(url, "sales").json();
    const from = new Date(Date.parse(data.window.from) - 86400000).toISOString().replace(".000Z", "Z");
    const item = data.items[0];
    return Response.json({ ...data, items: [{ ...item, task: "CLAIM", version: 0,
      dueAt: late(1).replace("T01:02", "T01:32"), risk: { ...item.risk, state: "ACTIVE" },
      evidenceWindow: { from, until: data.window.until } }] });
  }));
  render(<LocaleProvider><AlertDesk visit={visit} /></LocaleProvider>);
  await waitFor(() => expect(insightSelectors("[data-prior-claim=true][data-reminder=CLAIM]")).toBeTruthy());
  inboxAction("visit-risk");
  const value = visit.mock.calls[0]![0] as RiskTarget;
  expect(value.period).toEqual(value.item.evidenceWindow);
  expect(Date.parse(value.period.until) - Date.parse(value.period.from)).toBe(8 * 86400000);
});

it.each([false, true])("refreshes ownership before allowing a historical first claim (already taken %s)", async taken => {
  const source = { from: observedAt, until: "2026-12-20T01:02:04Z" };
  const ready = deliveryReport(["BUILDING", "PUBLISHING", "PUBLISHED", "DEPLOYING", "DEPLOY_FAILED"],
    { published: 1, deployFailed: 1, timeToPublish: band(2) });
  const { view } = riskSnapshot();
  const risk = ready.risks.items[0]!;
  const response = { ...view, risk, state: taken ? "OWNED" : "UNCLAIMED", owner: taken ? "operator" : undefined,
    events: taken ? [{ ...view.events[0], risk }] : [], actions: taken ? ["REASSIGN"] : ["CLAIM"] };
  const request = vi.fn().mockResolvedValueOnce(Response.json({ ...ready, window: source, projectIds: ["sales"] }))
    .mockResolvedValueOnce(Response.json(response));
  vi.stubGlobal("fetch", request);
  const item = inboxSample().items[0]!;
  render(<LocaleProvider><DeliveryInsights project={{ id: "sales", name: "sales" }} subjectId="reviewer"
    target={{ project: "sales", item: { ...item, task: "CLAIM", version: 0, evidenceWindow: source,
      dueAt: late(1).replace("T01:02", "T01:32"), risk: { ...item.risk, state: "ACTIVE" } }, period: source }}
    tenant="tenant" credential="browser" routes={installedRoutes} backLabel="Back" onBack={vi.fn()} onExpired={expire} /></LocaleProvider>);
  await waitFor(() => expect(insightSelectors("[data-risk-follow]")).toBeTruthy());
  expect(insightSelectors("[data-risk-follow]").getAttribute("data-risk-follow")).toEqual(response.state);
  expect(insightSelectors("[data-prior-window]").textContent).toContain("01:02:03");
  expect(insightSelectors("[data-prior-window]").textContent).not.toContain("01:02:04");
  expect(!!insightSelectors("[data-risk-action=CLAIM]")).toBe(!taken);
  expect(insightSelectors("[data-risk-action=REASSIGN]")).toBeNull();
  expect(request).toHaveBeenCalledTimes(2);
});

it("opens a prior risk from its source interval and never reports incomplete coverage as caught up", async () => {
  const visit = vi.fn();
  vi.stubGlobal("fetch", vi.fn(async (url: string) => {
    if (url.endsWith("risk-subscriptions")) return Response.json(subscriptionList(["sales"]));
    const data = await alertResponse(url, "sales", true).json();
    const until = data.window.from;
    const from = new Date(Date.parse(until) - 86400000).toISOString().replace(".000Z", "Z");
    return Response.json({ ...data, priorIncomplete: true, items: [{ ...data.items[0], evidenceWindow: { from, until } }] });
  }));
  render(<LocaleProvider><AlertDesk visit={visit} /></LocaleProvider>);
  await waitFor(() => expect(insightSelectors("[data-prior=true]")).toBeTruthy());
  inboxAction("visit-risk");
  const value = visit.mock.calls[0]![0] as RiskTarget;
  expect(value.period).toEqual(value.item.evidenceWindow);
  expect(Date.parse(value.period.until) - Date.parse(value.period.from)).toBe(86400000);
  inboxAction("unread-risks");
  expect(insightSelectors("[data-risk-incomplete]")).toBeTruthy();
  expect(insightSelectors("[data-reminder]")).toBeNull();
  expect(screen.queryByText(/暂无未读提醒|caught up/i)).toBeNull();
});

it.each([false, true])("revalidates the prior risk and preserves exact seconds (stale source %s)", async changed => {
  const { ready, view } = riskSnapshot();
  const source = { ...week, from: "2026-12-13T23:59:43Z" };
  const since = view.observedAt;
  const dueAt = new Date(Date.parse(since) + 3600000).toISOString().slice(0, 19) + since.slice(19);
  const request = vi.fn().mockResolvedValueOnce(Response.json({ ...ready, window: source, projectIds: ["sales"] }))
    .mockResolvedValueOnce(Response.json({ ...view, events: view.events.map(e => ({ ...e, window: changed ? week : source })) }));
  vi.stubGlobal("fetch", request);
  render(<LocaleProvider><DeliveryInsights project={{ id: "sales", name: "sales" }} subjectId="reviewer"
    target={{ project: "sales", item: { ...inboxSample().items[0]!, since, dueAt, evidenceWindow: source }, period: source }}
    tenant="tenant" credential="browser" routes={installedRoutes} backLabel="Back" onBack={vi.fn()} onExpired={expire} /></LocaleProvider>);
  await waitFor(() => expect(insightSelectors("[data-risk-follow=SUBMITTED]")).toBeTruthy());
  expect(insightSelectors("[data-prior-window]").textContent).toContain("23:59:43");
  expect(insightSelectors("[data-period='7']").getAttribute("aria-pressed")).toBe("false");
  expect(!!insightSelectors("[data-risk-action=VERIFY]")).toBe(!changed);
  for (const [url] of request.mock.calls) expect(new URL(url, "https://example.invalid").searchParams.get("from")).toBe(source.from);
});

it("opens the exact cleared alert and reloads its authorized disposition from a personal task", async () => {
  const { ready, view } = riskSnapshot();
  const request = vi.fn().mockResolvedValueOnce(Response.json({ ...ready, projectIds: ["sales"] }))
    .mockResolvedValueOnce(Response.json(view));
  vi.stubGlobal("fetch", request);
  render(<LocaleProvider><DeliveryInsights project={{ id: "sales", name: "sales" }} subjectId="reviewer"
    target={{ project: "sales", item: inboxSample().items[0]!, period: week }}
    tenant="tenant" credential="browser" routes={installedRoutes} backLabel="Back" onBack={vi.fn()} onExpired={expire} /></LocaleProvider>);
  await waitFor(() => expect(insightSelectors("[data-risk-follow=SUBMITTED]")).toBeTruthy());
  expect(insightSelectors("[data-risk-filter=cleared]").getAttribute("aria-pressed")).toBe("true");
  expect(document.activeElement).toBe(insightSelectors("[data-risk-state=CLEARED] > summary"));
  expect(request).toHaveBeenCalledTimes(2);
});

it("discovers account subscriptions from another console and stops replaying history after unsubscribe", async () => {
  let reads = 0;
  let watching = true;
  const request = vi.fn(async (url: string, init: RequestInit) => {
    if (url.endsWith("risk-subscriptions")) {
      if (init.method === "POST") watching = false;
      return Response.json(subscriptionList(watching ? ["sales"] : [], "oncall", watching ? 1 : 2));
    }
    reads++;
    return alertResponse(url, "sales", false, "oncall");
  });
  vi.stubGlobal("fetch", request);
  vi.useFakeTimers();
  const page = render(<LocaleProvider><AlertDesk viewer="oncall" current="sales" /></LocaleProvider>);
  try {
    const tick = async () => {
      await act(() => vi.advanceTimersByTimeAsync(10));
      await act(() => vi.advanceTimersByTimeAsync(10));
    };
    await tick();
    expect(reads).toBe(1);
    expect(insightSelectors("[data-reminder=VERIFY]")).toBeTruthy();
    await act(() => vi.advanceTimersByTimeAsync(120000));
    await tick();
    expect(reads).toBe(2);
    inboxAction("unwatch-risks");
    await tick();
    await act(() => vi.advanceTimersByTimeAsync(125000));
    await tick();
    expect(reads).toBe(2);
    expect(insightSelectors("[data-action=watch-risks]")).toBeTruthy();
    watching = true;
    await act(() => vi.advanceTimersByTimeAsync(120000));
    await tick();
    expect(reads).toBe(3);
    expect(insightSelectors("[data-reminder=VERIFY]")).toBeTruthy();
  } finally {
    page.unmount();
    vi.useRealTimers();
  }
});
