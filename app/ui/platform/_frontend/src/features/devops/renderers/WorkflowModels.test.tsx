import { useRef, useState, type ReactNode } from "react";
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { LocaleProvider } from "@/i18n/LocaleProvider";
import { activationIssue, connectionIssue, draftIssue, example, presets, workflowDifferences, type WorkflowGraph } from "../domain/workflowModel";
import { deliveryClient, installedRoutes, type ProjectChange } from "../repositories/delivery";
import { workflowModels } from "../repositories/workflowModels";
import ProjectChanges from "./ProjectChanges";
import { projectChanges, type ChangeLocation } from "./changeNavigation";
import WorkflowInstances from "./WorkflowInstances";
import WorkflowModels from "./WorkflowModels";
import TaskMarket from "./TaskMarket";
import { jobLayout, modelCardWidth, modelFrame, modelingBounds, modelingFit, placement, stageAt, stageWidth, type Placements } from "./jobLayout";
import { useStageDrag, type StageDrag } from "./useStageDrag";

const sdk = vi.hoisted(() => ({ current: undefined as unknown }));
vi.mock("@flowgram.ai/free-layout-editor", () => ({
  useClientContext: () => sdk.current, WorkflowDragService: "drag", WorkflowSelectService: "selection"
}));

// Isolate editor behavior from the SDK's browser-only viewport and render all real cards.
const canvas = vi.hoisted(() => vi.fn<(move?: StageDrag, placed?: Placements) => void>());
vi.mock("./PipelineJobGraph", () => ({
  PipelineJobGraph: ({ columns, stageDrag, placements }: { stageDrag?: StageDrag; placements?: Placements; columns: {
    heading: ReactNode; requested?: { height: number };
    jobs: { id: string; content: ReactNode; requested?: { height: number } }[];
  }[] }) => {
    canvas(stageDrag, placements);
    return columns.map((c, i) => <div key={i} data-frame-height={c.requested?.height || 192}>
      {c.heading}
      {c.jobs.map(job => <div key={job.id} data-frame-height={job.requested?.height || 114}>{job.content}</div>)}
    </div>);
  }
}));

const project = { id: "shop", name: "Shop" };
const scope = { scope: { tenantId: "tenant" }, projectId: project.id };
const onExpired = vi.fn();
const props = { tenant: "tenant", project, credential: "reader", routes: installedRoutes, salesClosed: false,
  canModel: true, mayActivate: true, onExpired, pipelines: [], onBack: vi.fn(), backLabel: "Projects", onJoint: vi.fn(), onRefreshAccess: vi.fn() };
const root = installedRoutes.devops + "projects/shop/";
const number = (name: string, maximum: number) => ({ name, type: "INTEGER", required: true, minimum: 1, maximum });
const choices = (name: string, ...options: string[]) => ({ name, type: "ENUM", required: true, options });
function descriptor(code: string, category: string, kind: string, ...parameters: object[]) {
  return { code, category, kind, kindVersion: 1, availability: ["JIRA_SYNC", "JIRA_TRANSITION", "PIPELINE", "JOIN"].includes(kind) ? "CONDITIONAL" : "MODELING", parameters };
}
// The wire order, including the pipeline parameters and options, is not a rendering contract.
const catalog = { ...scope, pipelines: [], items: [
  descriptor("WF-011", "CONTROL", "JOIN"),
  descriptor("WF-010", "GATE", "APPROVAL", number("timeoutHours", 168)),
  descriptor("WF-009", "GATE", "EXECUTION_ORIGIN"),
  descriptor("WF-008", "GATE", "SECURITY_CHECK", choices("reportType", "STATIC_ANALYSIS", "DEPENDENCY_RISK")),
  descriptor("WF-007", "GATE", "CODE_REVIEW", number("minimumReviews", 8)),
  descriptor("WF-006", "EXECUTION", "JOINT_TEST"),
  descriptor("WF-005", "EXECUTION", "PIPELINE", { name: "pipelineId", type: "PIPELINE", required: false },
    choices("mode", "INVOKE", "OBSERVE")),
  descriptor("WF-004", "SOURCE", "SOURCE_CHECK"),
  descriptor("WF-003", "SOURCE", "SHADOW_BRANCH", choices("base", "TARGET", "SOURCE")),
  descriptor("WF-002", "INTEGRATION", "JIRA_TRANSITION", { name: "targetStatus", type: "TEXT", required: true, maxLength: 64 }),
  descriptor("WF-001", "INTEGRATION", "JIRA_SYNC", choices("direction", "PULL", "PUSH"))
] };
const id = "flow-" + "a".repeat(32);
const first = { ...scope, id, name: "Media", subject: "RELEASE", revision: 1, version: 1, action: "SAVE",
  digest: "sha256:" + "a".repeat(64), recordedAt: "2026-12-05T00:00:00Z", actorId: "author" };
const active = { ...first, active: { version: 1, digest: first.digest }, revision: 2, action: "ACTIVATE", actorId: "reviewer" };
const graph = example("release", key => key).graph;
const query = (selector: string) => document.querySelector<HTMLInputElement>(selector)!;
const action = (key: string) => query("[data-action=" + key + "]");
const field = (key: string) => query("[name=" + key + "]");
const fill = (key: string, value: string) => fireEvent.change(field(key), { target: { value } });
const click = (key: string) => fireEvent.click(action(key));
const view = () => <LocaleProvider><WorkflowModels {...props} /></LocaleProvider>;
const ready = async (key = "new-node") => waitFor(() => expect(action(key)).toBeTruthy());

function service(models: object[] = [], types: object | number = catalog, replies: (object | number)[] = []) {
  const api = vi.fn(async (url: string, init: RequestInit) => {
    const response = url === root + "workflow-node-types" ? types :
      url === root + "workflow-models" && init.method === "GET" ? { ...scope, items: models } :
        url === root + "task-catalog" ? 403 : replies.shift() ?? 500;
    return typeof response === "number" ? Response.json({ code: "ERROR" }, { status: response }) : Response.json(response);
  });
  vi.stubGlobal("fetch", api);
  return api;
}

afterEach(() => { cleanup(); vi.unstubAllGlobals(); vi.clearAllMocks(); });

const shared = { pipelineId: "checkout-ci", name: "checkout", pipelineRevision: {
  id: "pipeline-revision-" + "a".repeat(48), revision: 3, contentDigest: "sha256:" + "e".repeat(64)
} };

const historyRow = {
  instanceId: "instance-" + "b".repeat(64), workflowId: id, version: 1, revision: 2, digest: first.digest,
  name: first.name, startedAt: "2026-12-06T00:00:00Z", origin: "JIRA", state: "SUCCEEDED", eventCount: 5,
  repositoryBindingId: "cart", repositoryBindingDigest: shared.pipelineRevision.contentDigest,
  mergeRequest: 3801, headCommit: "a".repeat(40), trustedBaseCommit: "b".repeat(40)
} as const;
const jiraGraph: WorkflowGraph = {
  stages: [{ id: "sync", name: "Import" }, { id: "ci", name: "Verify" }, { id: "finish", name: "Finish" }],
  nodes: [
    { id: "a", name: "Pull", stageId: "sync", kind: "JIRA_SYNC", kindVersion: 1, direction: "PULL", needs: [] },
    { id: "b", name: "Check", stageId: "ci", kind: "PIPELINE", kindVersion: 1, mode: "INVOKE", pipelineId: shared.pipelineId,
      pipelineRevision: shared.pipelineRevision, needs: ["a"] },
    { id: "c", name: "Transition", stageId: "finish", kind: "JIRA_TRANSITION", kindVersion: 1, targetStatus: "Reviewed", needs: ["b"] }
  ]
};
const invocation = { runId: "pipeline-run-" + "1".repeat(48), inputDigest: first.digest };
const history = { ...scope, items: [historyRow] };
const historyDetail = { ...history, playback: {
  instanceId: historyRow.instanceId, graph: jiraGraph, targets: { [shared.pipelineId]: shared.pipelineRevision },
  events: [
    { kind: "ISSUE_SYNCED", nodeId: "a" },
    { kind: "PIPELINE_INVOKED", nodeId: "b", ...invocation },
    { kind: "PIPELINE_COMPLETED", nodeId: "b", ...invocation, outcome: "SUCCEEDED" },
    { kind: "TRANSITION_CLAIMED", nodeId: "c" },
    { kind: "ISSUE_TRANSITIONED", nodeId: "c" }
  ].map((event, index) => ({ ...event, sequence: index + 1, recordedAt: "2026-12-06T00:00:0" + (index + 1) + "Z" }))
} };
const historyView = () => <LocaleProvider><WorkflowInstances {...props} onTasks={vi.fn()} /></LocaleProvider>;

it("opens only the exact activation, replays Jira and CI in order and restores both return targets", async () => {
  const activation = { ...active, subject: "REQUIREMENT", graph: jiraGraph };
  const api = service([{ ...active, subject: activation.subject }], catalog, [activation, history, historyDetail, history]);
  render(view());
  await ready("open-model");
  click("open-model");
  await ready("version-instances");
  click("version-instances");
  await ready("open-instance");
  expect(api.mock.calls.at(-1)?.[0]).toBe(root + "workflow-instances?workflowId=" + id + "&revision=2");
  expect(action("instances-by-task")).toBeFalsy();
  click("open-instance");
  await ready("previous-event");
  expect(api.mock.calls.at(-1)?.[0]).toBe(root + "workflow-instances?id=" + historyRow.instanceId);
  expect(query("[data-step-node=c]").dataset.state).toBe("SUCCEEDED");
  click("previous-event");
  expect(query("[data-step-node=c]").dataset.state).toBe("RUNNING");
  click("previous-event");
  expect(query("[data-step-node=c]").dataset.state).toBe("READY");
  expect(action("instance-pipeline")).toBeFalsy();
  click("previous-event");
  expect(query("[data-step-node=b]").dataset.state).toBe("RUNNING");
  click("latest-event");
  fireEvent.click(query("[data-step-node=b]"));
  expect(action("instance-pipeline")).toBeTruthy();
  expect(api.mock.calls.filter(([url]) => url.includes("/changes"))).toHaveLength(0);
  click("back");
  await waitFor(() => expect(document.activeElement).toBe(action("open-instance")));
  click("back");
  await waitFor(() => expect(document.activeElement).toBe(action("version-instances")));
  expect(api.mock.calls.every(([,init]) => init.method === "GET")).toBe(true);
});

const startedAt = "2026-12-06T00:00:02Z", completedAt = "2026-12-06T00:00:03Z";
const change = { ...scope, pipelineId: shared.pipelineId, repositoryBindingId: historyRow.repositoryBindingId,
  inputDigest: invocation.inputDigest, flow: {
    runId: invocation.runId, changeNumber: historyRow.mergeRequest, headCommit: historyRow.headCommit,
    revisionDigest: shared.pipelineRevision.contentDigest, checkState: "SUCCEEDED" as const, history: [],
    stages: ["CHECK", "MERGE", "BUILD", "PUBLISH", "DEPLOY", "ROLLBACK"].map(key => ({
      key, state: key === "CHECK" ? "SUCCEEDED" : "WAITING"
    })), startedAt, completedAt, updatedAt: completedAt
  }
};
const workflow = { ...invocation, instanceId: historyRow.instanceId, nodeId: "b", repositoryBindingDigest: historyRow.repositoryBindingDigest };
const checkRow: ProjectChange = { ...change.flow, ...invocation, repositoryBindingId: change.repositoryBindingId, pipelineId: change.pipelineId };
const checkDetail = { ...change, workflow };

function RunPage({ view }: { view: "logs" | "pipeline-runs" | "project-changes" | "quality" }) {
  const [location, visit] = useState<ChangeLocation>({ ...projectChanges(project.id),
    selection: { runId: invocation.runId, pipelineId: checkRow.pipelineId, stage: "CHECK" } });
  return <ProjectChanges {...props} view={view} directory={{ projects: [project], connections: [], pipelines: [] }}
    location={location} visit={next => { if (next) visit(next); }} onRelated={vi.fn()} />;
}

it.each(["logs", "pipeline-runs", "project-changes", "quality"] as const)("returns from the exact Jira caller to %s without looking up the latest start", async view => {
  const api = service([], catalog, [{ ...scope, items: [checkRow] }, checkDetail, checkDetail, historyDetail, checkDetail]);
  render(<LocaleProvider><RunPage view={view} /></LocaleProvider>);
  await ready("open-run-workflow");
  expect(api.mock.calls).toHaveLength(2);
  if (view === "pipeline-runs") {
    const id = query("[data-pipeline-run] details");
    expect(id.hasAttribute("open")).toBe(false);
    fireEvent.click(query("[data-pipeline-run] summary"));
    expect(id.hasAttribute("open")).toBe(true);
    expect(id.textContent).toContain(invocation.runId);
  }
  click("open-run-workflow");
  await ready("instance-pipeline");
  expect(query("[data-step-node=b]").getAttribute("aria-pressed")).toBe("true");
  expect(query("[data-step-node=c]").getAttribute("aria-pressed")).toBe("false");
  expect(api.mock.calls.at(-1)?.[0]).toBe(root + "workflow-instances?id=" + historyRow.instanceId);
  click("back");
  await waitFor(() => expect(document.activeElement).toBe(action("open-run-workflow")));
  expect(query("[data-instance-detail]")).toBeFalsy();
  const read = root + "changes/" + invocation.runId + "?pipelineId=" + shared.pipelineId;
  expect(api.mock.calls.map(([url]) => url)).toEqual([
    root + "changes", read, read, root + "workflow-instances?id=" + historyRow.instanceId, read
  ]);
  expect(api.mock.calls.every(([, init]) => (init.method ?? "GET") === "GET")).toBe(true);
});

it("drops a previously open caller when the linked check is re-read without workflow access", async () => {
  const api = service([], catalog, [checkDetail, historyDetail, change]);
  render(<LocaleProvider><WorkflowInstances {...props} fromCheck={checkRow} /></LocaleProvider>);
  await ready("instance-pipeline");
  click("refresh-instances");
  expect(query("[data-instance-detail]")).toBeFalsy();
  await screen.findByRole("alert");
  expect(query("[data-step-node]")).toBeFalsy();
  expect(api.mock.calls).toHaveLength(3);
});

it("ignores malformed and contradictory pointers while retaining the authorized check", async () => {
  const wrong = [
    null, { ...workflow, nodeId: "wrong/path" }, { ...workflow, instanceId: historyRow.instanceId + "?" },
    { ...workflow, inputDigest: historyRow.repositoryBindingDigest }, { ...workflow, runId: "pipeline-run-" + "a".repeat(48) },
    { ...workflow, repositoryBindingDigest: "" }, { ...workflow, ticket: "unrelated" }
  ];
  const task = { id: "task-" + "a".repeat(32), nodeId: "other", title: "Another node", instanceId: workflow.instanceId };
  const api = service([], catalog, [...wrong.map(workflow => ({ ...change, workflow })), { ...checkDetail, task }]);
  const client = deliveryClient(props.tenant, props.credential, props.routes);
  for (let n = 0; n <= wrong.length; n++) {
    const evidence = await client.change(project.id, checkRow, new AbortController().signal);
    expect(evidence.workflow).toBeUndefined();
    expect(evidence.flow.runId).toBe(invocation.runId);
  }
  expect(api.mock.calls).toHaveLength(wrong.length + 1);
});

it("verifies the exact node, run, revision and source even when two checks share a merge request", async () => {
  const other = "pipeline-run-" + "a".repeat(48);
  const drift = [
    { items: [{ ...historyRow, mergeRequest: 3802 }] },
    { items: [{ ...historyRow, repositoryBindingId: "other" }] },
    { items: [{ ...historyRow, repositoryBindingDigest: first.digest }] },
    { items: [{ ...historyRow, headCommit: "c".repeat(40) }] },
    { items: [{ ...historyRow, instanceId: "instance-" + "a".repeat(64) }] },
    ...[{ runId: other }, { inputDigest: historyRow.repositoryBindingDigest }].map(diff => ({
      playback: { ...historyDetail.playback, events: historyDetail.playback.events.map(e => e.nodeId === "b" ? { ...e, ...diff } : e) }
    }))
  ];
  service([], catalog, [checkDetail, ...drift.map(v => ({ ...historyDetail, ...v })), historyDetail, historyDetail, historyDetail, 403]);
  const { signal } = new AbortController();
  const api = workflowModels(props.tenant, project.id, props.credential, props.routes);
  const source = await deliveryClient(props.tenant, props.credential, props.routes).change(project.id, checkRow, signal);
  for (let i = 0; i < drift.length; i++) await expect(api.callingInstance(signal, source)).rejects.toMatchObject({ status: 409 });
  await expect(api.callingInstance(signal, { ...source, workflow: { ...workflow, nodeId: "a" } })).rejects.toMatchObject({ status: 409 });
  await expect(api.callingInstance(signal, { ...source, flow: { ...source.flow, revisionDigest: first.digest } })).rejects.toMatchObject({ status: 409 });
  await expect(api.callingInstance(signal, { ...source, flow: { ...source.flow, checkState: "FAILED" } })).rejects.toMatchObject({ status: 409 });
  await expect(api.callingInstance(signal, source)).rejects.toMatchObject({ status: 403 });
});

it("retrieves a run archive on demand only after matching the instance, pipeline revision and MR", async () => {
  const timing = { ...scope, ...invocation, pipelineId: shared.pipelineId, startedAt, completedAt,
    elapsedUs: 1_000_000, tasks: [], coverage: "MISSING", checkState: "SUCCEEDED" };
  const api = service([], catalog, [history, historyDetail, change, timing, 403,
    { ...change, flow: { ...change.flow, revisionDigest: first.digest } }]);
  render(historyView());
  await ready("open-instance");
  click("open-instance");
  await ready("previous-event");
  fireEvent.click(query("[data-step-node=b]"));
  click("instance-pipeline");
  await ready("read-log");
  expect(api.mock.calls).toHaveLength(4);
  click("read-log");
  await screen.findByText("当前身份无权读取所请求的记录。");
  expect(api.mock.calls[4]![0]).toBe(installedRoutes.devops + "runs/" + invocation.runId + "/logs?afterSequence=0");
  click("previous-event");
  expect(action("read-log")).toBeFalsy();
  click("latest-event");
  fireEvent.click(query("[data-step-node=b]"));
  click("instance-pipeline");
  await waitFor(() => expect(query("[data-change-timing=changed]")).toBeTruthy());
  expect(action("read-log")).toBeFalsy();
  expect(api.mock.calls).toHaveLength(6);
});

it("removes instance evidence immediately on recheck and never reuses denied results", async () => {
  const api = service([], catalog, [history, historyDetail, 403, { ...scope, items: [] }]);
  render(historyView());
  await ready("open-instance");
  expect(action("instances-by-task")).toBeTruthy();
  click("open-instance");
  await ready("previous-event");
  click("refresh-instances");
  expect(query("[data-instance-detail]")).toBeFalsy();
  await screen.findByRole("alert");
  expect(screen.queryByText("Reviewed", { exact: false })).toBeNull();
  click("back");
  await waitFor(() => expect(api.mock.calls).toHaveLength(4));
  await waitFor(() => expect(action("refresh-instances").disabled).toBe(false));
  expect(action("open-instance")).toBeFalsy();
});

it("rejects mixed versions, foreign site pins and invalid or over-disclosing Jira receipts", async () => {
  const client = workflowModels("tenant", project.id, "reader", installedRoutes);
  const signal = new AbortController().signal;
  const { events, graph, targets } = historyDetail.playback;
  const replies: object[] = [
    { projectId: "other" },
    { items: [{ ...historyRow, repositoryBindingDigest: first.digest }] },
    { items: [{ ...historyRow, version: 2, revision: 3 }] },
    { gitLab: { repositoryBindingId: "foreign" } },
    ...[
      { instanceId: "instance-" + "d".repeat(64) },
      { graph: { ...graph, nodes: [{ ...graph.nodes[0], direction: "PUSH" }, ...graph.nodes.slice(1)] } },
      { targets: { ...targets, [shared.pipelineId]: { ...shared.pipelineRevision, revision: 7 } } },
      { events: [{ ...events[0], snapshot: { title: "private" } }, ...events.slice(1)] },
      { events: [{ ...events[0], recordedAt: first.recordedAt }, ...events.slice(1)] },
      { events: [events[0], events[1], { ...events[2], runId: "pipeline-run-" + "2".repeat(48) }, ...events.slice(3)] },
      { events: [...events.slice(0, 3), { ...events[3], kind: "ISSUE_TRANSITIONED" }, events[4]] },
      { events: [...events.slice(0, 4), { ...events[4], kind: "TRANSITION_UNCONFIRMED" }] }
    ].map(changes => ({ playback: { ...historyDetail.playback, ...changes } }))
  ];
  service([], catalog, replies.map(changes => ({ ...historyDetail, ...changes })));
  for (let i = 0; i < replies.length; i++) {
    await expect(client.instance(signal, historyRow)).rejects.toMatchObject({ status: 409 });
  }
});

it("supports a standalone Jira instance and keeps an unconfirmed transition blocked without a repository or run", async () => {
  const row = { name: first.name, workflowId: id, instanceId: historyRow.instanceId, startedAt: historyRow.startedAt, version: 1,
    revision: 2, digest: first.digest, origin: "JIRA", state: "FAILED", eventCount: 3 };
  const events = historyDetail.playback.events;
  const ticket = { ...scope, items: [row] };
  service([], catalog, [ticket, { ...ticket, playback: {
    instanceId: row.instanceId, graph: { stages: [jiraGraph.stages[0], jiraGraph.stages[2]], nodes: [
      jiraGraph.nodes[0], { ...jiraGraph.nodes[2], needs: ["a"] }
    ] }, targets: {}, events: [events[0], { ...events[3], sequence: 2 }, { ...events[4], kind: "TRANSITION_UNCONFIRMED", sequence: 3 }]
  } }]);
  render(historyView());
  await ready("open-instance");
  click("open-instance");
  await waitFor(() => expect(query("[data-step-state=BLOCKED]")).toBeTruthy());
  expect(query("[data-gitlab-link]")).toBeFalsy();
  expect(action("instance-pipeline")).toBeFalsy();
  fireEvent.click(query('[data-workflow-step="2"]'));
  expect(query("[data-step-state=RUNNING]")).toBeTruthy();
});

it("keeps shared invocations readable without offering readers a draft or a write", async () => {
  const api = service([], { ...catalog, pipelines: [shared] }, [{ ...scope, target: shared, items: [] }]);
  const market = render(<LocaleProvider><TaskMarket {...props} canModel={false} onModel={vi.fn()} nodesOnly /></LocaleProvider>);
  await waitFor(() => expect(query("[data-shared-pipeline=checkout-ci]")).toBeTruthy());
  fireEvent.click(query("[data-shared-pipeline=checkout-ci]"));
  await waitFor(() => expect(api).toHaveBeenCalledTimes(2));
  expect(query("[data-shared-detail]")).toBeTruthy();
  expect(action("create-with-pipeline")).toBeNull();
  market.unmount();
  render(<LocaleProvider><WorkflowModels {...props} canModel={false} mayActivate={false} starter={shared} /></LocaleProvider>);
  await ready("joint-release");
  expect(action("new-model")).toBeNull();
  expect(action("save-model")).toBeNull();
  expect(api.mock.calls.every(([, init]) => init.method === "GET")).toBe(true);
});

it("uses the exact project revision from a market detail, without starting a run or silently following updates", async () => {
  const api = service([], { ...catalog, pipelines: [shared] }, [{ ...scope, target: shared, items: [] }]);
  const onModel = vi.fn();
  const market = render(<LocaleProvider><TaskMarket {...props} onModel={onModel} nodesOnly /></LocaleProvider>);
  await waitFor(() => expect(query("[data-shared-pipeline=checkout-ci]")).toBeTruthy());
  fireEvent.click(query("[data-shared-pipeline=checkout-ci]"));
  expect(query("[data-shared-detail=checkout-ci]").textContent).toContain("v3");
  await waitFor(() => expect(action("create-with-pipeline").disabled).toBe(false));
  click("create-with-pipeline");
  expect(onModel).toHaveBeenCalledWith(shared);
  market.unmount();
  render(<LocaleProvider><WorkflowModels {...props} starter={shared} /></LocaleProvider>);
  await ready();
  await waitFor(() => expect(action("save-model").disabled).toBe(false));
  expect(api.mock.calls.every(([, init]) => init.method === "GET")).toBe(true);
  click("save-model");
  await waitFor(() => expect(api.mock.calls.some(([, init]) => init.method === "POST")).toBe(true));
  const body = JSON.parse(String(api.mock.calls.find(([, init]) => init.method === "POST")![1].body));
  expect(body.graph.nodes[0]).toMatchObject({ ...shared, mode: "INVOKE", kind: "PIPELINE" });
});

const marketCall = {
  instanceId: historyRow.instanceId, workflowId: id, workflowVersion: 1, nodeId: "b", runId: invocation.runId,
  state: "SUCCEEDED", mergeRequest: historyRow.mergeRequest, headCommit: historyRow.headCommit, startedAt: historyRow.startedAt,
  playback: { workflowName: historyRow.name, nodeName: "Check", inputDigest: invocation.inputDigest,
    repositoryBindingId: historyRow.repositoryBindingId, repositoryBindingDigest: historyRow.repositoryBindingDigest }
} as const;
const recent = { ...scope, target: shared, items: [marketCall] };
const openMarket = async () => {
  render(<LocaleProvider><TaskMarket {...props} canModel={false} nodesOnly onModel={vi.fn()} /></LocaleProvider>);
  await waitFor(() => expect(query("[data-shared-pipeline=checkout-ci]")).toBeTruthy());
  fireEvent.click(query("[data-shared-pipeline=checkout-ci]"));
  await ready("open-invocation");
};

it("opens a shared node at its exact call, not the last Jira step, and returns to the reauthorized row", async () => {
  const other = { ...marketCall, nodeId: "second", runId: "pipeline-run-" + "2" + "1".repeat(47) };
  const rows = { ...recent, items: [other, marketCall] };
  const api = service([], { ...catalog, pipelines: [shared] }, [rows, historyDetail, rows]);
  await openMarket();
  const buttons = () => [...document.querySelectorAll("[data-action=open-invocation]")];
  expect(new Set(buttons().map(b => b.getAttribute("aria-label"))).size).toBe(2);
  expect(buttons()[1]!.closest("[data-invocation]")?.textContent).toContain("Media v1");
  expect(action("create-with-pipeline")).toBeFalsy();
  fireEvent.click(buttons()[1]!);
  await ready("instance-pipeline");
  expect(query("[data-step-node=b]").getAttribute("aria-pressed")).toBe("true");
  expect(query("[data-step-node=c]").getAttribute("aria-pressed")).toBe("false");
  expect(query("[data-shared-detail]")).toBeFalsy();
  click("back");
  await ready("open-invocation");
  await waitFor(() => expect(document.activeElement).toBe(buttons()[1]));
  const calls = root + "workflow-node-types/pipelines/checkout-ci";
  expect(api.mock.calls.map(([url]) => url)).toEqual([
    root + "workflow-node-types", calls, root + "workflow-instances?id=" + historyRow.instanceId, calls
  ]);
  expect(api.mock.calls.every(([, init]) => init.method === "GET")).toBe(true);
});

it("clears a shared caller on revocation and keeps the independently readable call without replay rights", async () => {
  const summary = { ...marketCall, playback: undefined };
  const api = service([], { ...catalog, pipelines: [shared] }, [recent, historyDetail, 403, { ...recent, items: [summary] }]);
  await openMarket();
  click("open-invocation");
  await ready("instance-pipeline");
  click("refresh-instances");
  expect(query("[data-instance-detail]")).toBeFalsy();
  await screen.findByRole("alert");
  expect(action("instance-pipeline")).toBeFalsy();
  click("back");
  await waitFor(() => expect(query("[data-invocation]")).toBeTruthy());
  expect(query("[data-invocation]").textContent).not.toContain("Media");
  expect(action("open-invocation")).toBeFalsy();
  expect(api.mock.calls.filter(([url]) => url.includes("/changes") || url.includes("/logs"))).toHaveLength(0);
});

it("checks the frozen call against its node, event, binding and complete pipeline pin", async () => {
  const read = workflowModels(props.tenant, props.project.id, props.credential, props.routes);
  const signal = new AbortController().signal;
  const changes = [
    { workflowId: "flow-" + "f".repeat(32) }, { workflowVersion: 2 }, { nodeId: "c" },
    { startedAt: "2026-12-06T00:00:01Z" }, { state: "FAILED" as const }, { runId: "pipeline-run-" + "2".repeat(48) },
    { mergeRequest: 12 }, { headCommit: "c".repeat(40) },
    ...[{ workflowName: "Changed" }, { nodeName: "Other" }, { repositoryBindingId: "other" },
      { repositoryBindingDigest: first.digest }, { inputDigest: shared.pipelineRevision.contentDigest }]
      .map(patch => ({ playback: { ...marketCall.playback, ...patch } }))
  ];
  const graph = { ...jiraGraph, nodes: jiraGraph.nodes.map(n => n.id === "b" ? { ...n, pipelineRevision: undefined } : n) };
  const unpinned = { ...historyDetail, playback: { ...historyDetail.playback, graph } };
  const api = service([], catalog, [...changes.map(() => historyDetail), historyDetail, unpinned, historyDetail]);
  const select = (call: Parameters<typeof read.sharedInstance>[1]["call"], target = shared) => read.sharedInstance(signal, { target, call });
  for (const patch of changes) await expect(select({ ...marketCall, ...patch })).rejects.toMatchObject({ status: 409 });
  await expect(select(marketCall, { ...shared, pipelineRevision: { ...shared.pipelineRevision, revision: 4 } })).rejects.toMatchObject({ status: 409 });
  await expect(select(marketCall)).rejects.toMatchObject({ status: 409 });
  expect((await select({ ...marketCall, state: "RUNNING" })).focus).toBe("b");
  await expect(select({ ...marketCall, playback: undefined })).rejects.toMatchObject({ status: 409 });
  expect(api.mock.calls).toHaveLength(changes.length + 3);
});

it("rejects unexpected shared metadata and duplicate instance nodes before offering playback", async () => {
  const read = workflowModels(props.tenant, props.project.id, props.credential, props.routes);
  const bad = [
    [{ ...marketCall, playback: { ...marketCall.playback, issue: "unrequested" } }],
    [{ ...marketCall, playback: { ...marketCall.playback, inputDigest: "other" } }],
    [marketCall, { ...marketCall, runId: "pipeline-run-" + "2".repeat(48) }]
  ];
  service([], catalog, bad.map(items => ({ ...recent, items })));
  for (let i = 0; i < bad.length; i++) await expect(read.invocations(shared, new AbortController().signal)).rejects.toMatchObject({ status: 409 });
});

it("binds visible invocation history to the selected revision and discards other results", async () => {
  const row = { instanceId: "instance-" + "a".repeat(64), workflowId: id, workflowVersion: 1, nodeId: "n1",
    runId: "pipeline-run-" + "b".repeat(48), state: "SUCCEEDED", mergeRequest: 48,
    headCommit: "a".repeat(40), startedAt: "2027-01-02T02:06:18.40398Z" };
  const history = { ...scope, target: shared, items: [row] };
  const api = service([], { ...catalog, pipelines: [shared] }, [history, { ...history, target: {
    ...shared, pipelineRevision: { ...shared.pipelineRevision, revision: 4 }
  } }]);
  const read = workflowModels(props.tenant, props.project.id, props.credential, props.routes);
  const signal = new AbortController().signal;
  expect(await read.invocations(shared, signal)).toEqual([row]);
  await expect(read.invocations(shared, signal)).rejects.toMatchObject({ status: 409 });
  expect(api.mock.calls.map(([url]) => url)).toEqual(Array(2).fill(root + "workflow-node-types/pipelines/checkout-ci"));
});

it("searches shared versions by ID and revision, and adds a pinned node by keyboard", async () => {
  const api = service([], { ...catalog, pipelines: [shared] });
  render(view());
  await ready("new-model");
  click("new-model");
  fireEvent.click(query("[data-model-preset=blank]"));
  await ready();
  fill("model-name", "Checkout");
  click("new-node");
  fill("node-search", "checkout-ci v3");
  expect(query("[data-shared-node=checkout-ci]").getAttribute("aria-selected")).toBe("true");
  fireEvent.keyDown(field("node-search"), { key: "Enter" });
  await ready("unpin-pipeline");
  click("unpin-pipeline");
  expect(action("unpin-pipeline")).toBeNull();
  expect(api.mock.calls.every(([, init]) => init.method === "GET")).toBe(true);
});

it("blocks a draft when the selected revision has disappeared, and rejects a malformed or duplicate offer", async () => {
  service();
  render(<LocaleProvider><WorkflowModels {...props} starter={shared} /></LocaleProvider>);
  await ready();
  await waitFor(() => expect(action("save-model").disabled).toBe(true));
  const api = workflowModels(props.tenant, props.project.id, props.credential, props.routes);
  for (const pipelines of [[shared, shared], [{ ...shared, pipelineRevision: { ...shared.pipelineRevision, contentDigest: "invalid" } }]]) {
    service([], { ...catalog, pipelines });
    await expect(api.catalog(new AbortController().signal)).rejects.toMatchObject({ status: 409 });
  }
});

it("starts without any pipelines, searches the official library and wires successors without dispatching", async () => {
  const api = service();
  render(view());
  await ready("new-model");
  expect(api.mock.calls.map(([url]) => url)).toEqual([root + "workflow-models"]);
  expect(screen.getByText(/新建一个空白流程/)).toBeTruthy();
  click("new-model");
  fireEvent.click(query("[data-model-preset=blank]"));
  await ready();
  expect(action("save-model").disabled).toBe(true);
  fill("model-name", "Demo");
  expect(action("save-model").disabled).toBe(false);
  const stage = query("[data-model-stage=s1]");
  fireEvent.contextMenu(stage);
  expect(document.activeElement).toBe(field("node-search"));
  fill("node-search", "unknown");
  expect(query("[data-model-kind]")).toBeNull();
  fireEvent.keyDown(field("node-search"), { key: "Escape" });
  await waitFor(() => expect(document.activeElement).toBe(stage));
  fireEvent.keyDown(stage, { key: "F10", shiftKey: true });
  fill("node-search", "Jira");
  fireEvent.keyDown(field("node-search"), { key: "ArrowDown" });
  expect(query("[data-model-kind=JIRA_TRANSITION]").getAttribute("aria-selected")).toBe("true");
  fireEvent.keyDown(field("node-search"), { key: "ArrowUp" });
  fireEvent.keyDown(field("node-search"), { key: "Enter" });
  expect(field("jira-direction").value).toBe("PULL");
  fireEvent.click(query("[data-node-after=n1]"));
  fill("node-search", "wf-005");
  fireEvent.keyDown(field("node-search"), { key: "Enter" });
  expect(document.activeElement).toBe(field("node-name"));
  expect(field("node-mode").value).toBe("OBSERVE");
  expect(field("node-pipeline").value).toBe("");
  expect(field("node-needs").checked).toBe(true);
  fireEvent.click(field("node-needs"));
  expect(field("node-needs").checked).toBe(false);
  click("model-templates");
  fireEvent.click(query("[data-model-preset=release]"));
  expect(field("model-name").value).toBe("Demo");
  fireEvent.click(query("[data-confirm=discard-model]"));
  expect(document.querySelectorAll("[data-model-node]")).toHaveLength(7);
  fireEvent.click(query("[data-model-node=n6]"));
  fill("timeout-hours", "12");
  expect(query("[data-node-summary=n6]").textContent).toBe("等待 12 小时");
  fireEvent.click(query("[data-model-node=n7]"));
  fill("target-status", "");
  expect(query("[data-node-summary=n7]").textContent).toBe("待配置");
  expect(action("save-model").disabled).toBe(true);
  expect(api.mock.calls.map(([url]) => url)).toEqual([root + "workflow-models", root + "workflow-node-types"]);
});

function desktopCanvas() {
  vi.stubGlobal("ResizeObserver", class {
    constructor(private readonly resize: () => void) {}
    observe(element: HTMLElement) {
      if (!element.hasAttribute("data-grouped")) return;
      Object.defineProperty(element, "clientWidth", { configurable: true, value: 1200 });
      this.resize();
    }
    disconnect() {}
    unobserve() {}
  });
}

it("repeated stage drags move the same group without leaving a hit-blocking multi-selection", () => {
  const layout = jobLayout({ modeling: true, dense: false, columns: [
    { stageId: "a", jobs: [{ id: "job-a", after: [] }] }, { stageId: "b", jobs: [{ id: "job-b", after: [] }] }
  ] });
  const selection = { selection: [] as string[], clear() { this.selection = []; } };
  const groups: string[][] = [];
  let notify: (e: object) => void;
  const drag = {
    onNodesDrag(fn: typeof notify) { notify = fn; return { dispose() {} }; },
    startDragSelectedNodes() {
      groups.push([...selection.selection]);
      notify({ type: "onDragStart", dragger: { stop() {} } });
      notify({ type: "onDragEnd", nodes: [{ transform: { position: { x: 8, y: 6 } } }],
        startPositions: [{ x: 0, y: 0 }], dragEvent: { scale: 1, clientX: 15, clientY: 15 } });
    }
  };
  sdk.current = { get: (key: string) => key === "drag" ? drag : selection, document: { getNode: (id: string) => id } };
  const place = vi.fn(), pan = vi.fn();
  function Surface() {
    const ref = useRef<HTMLDivElement>(null);
    const { start } = useStageDrag(ref, layout, { allowed: () => true, place, arrange() {}, arrangeLabel: "" });
    return <div ref={ref} data-test-surface onPointerDownCapture={e => { if (!start(e) && e.target === ref.current) pan(); }}>
      <div data-stage-header="a"><button data-model-stage="a">Stage</button><button data-add-node="a">+</button></div>
    </div>;
  }
  render(<Surface />);
  const surface = query("[data-test-surface]");
  surface.getBoundingClientRect = () => new DOMRect(0, 0, 800, 480);
  for (const target of [query("[data-model-stage]"), query("[data-model-stage]"), query("[data-stage-header]"),
    query("[data-add-node]"), surface]) {
    fireEvent.pointerDown(target, { isPrimary: true, button: 0 });
    expect(selection.selection).toHaveLength(0);
  }
  expect(groups).toEqual(Array(3).fill(["column-0", "job-a"]));
  expect(place).toHaveBeenCalledTimes(3);
  expect(pan).toHaveBeenCalledOnce();
});

it("moves across stages only when all upstream and downstream dependencies survive the drop", async () => {
  desktopCanvas();
  const expanded = { ...graph, stages: [...graph.stages.slice(0, 2), { id: "extra", name: "Parallel" }, ...graph.stages.slice(2)] };
  const moved = { ...expanded, nodes: expanded.nodes.map(n => n.id === "n3" ? { ...n, stageId: "extra" } : n) };
  const api = service([first], catalog, [{ ...first, graph: expanded },
    { ...first, graph: moved, digest: "sha256:" + "b".repeat(64), revision: 2, version: 2 }]);
  render(view());
  await ready("open-model");
  click("open-model");
  await waitFor(() => expect(canvas.mock.lastCall?.[0]).toBeTruthy());
  const drag = () => canvas.mock.lastCall![0]!;
  expect(drag().allowed("n3", "s2")).toBe(false);
  expect(drag().allowed("n3", "s4")).toBe(false);
  expect(drag().allowed("n3", "missing")).toBe(false);
  act(() => drag().place("job-n3", { x: 9, y: 88 }, "s2"));
  expect(screen.getByText(/无法移入该阶段/)).toBeTruthy();
  expect(action("save-model").disabled).toBe(true);
  expect(drag().allowed("n3", "extra")).toBe(true);
  act(() => drag().place("job-n3", { x: 9, y: 88 }, "extra"));
  expect(api.mock.calls.every(([, init]) => init.method === "GET")).toBe(true);
  fireEvent.click(query("[data-model-node=n3]"));
  expect(field("node-stage").value).toBe("extra");
  expect(action("save-model").disabled).toBe(false);
  click("save-model");
  await waitFor(() => expect(action("save-model").disabled).toBe(true));
  const requests = api.mock.calls.filter(([, init]) => init.method === "POST");
  expect(requests).toHaveLength(1);
  expect(JSON.parse(String(requests[0]![1].body))).toEqual({
    action: "SAVE", expectedRevision: 1, name: first.name, subject: first.subject, id, graph: moved
  });
});

it("saves position and size together, restores them for another reader and protects the original revision", async () => {
  desktopCanvas();
  const position = { x: -470, y: 42 };
  const arranged: WorkflowGraph = structuredClone(graph);
  arranged.stages[1]!.layout = { position, height: 224 };
  arranged.nodes[1]!.layout = { position: { x: 17, y: 0 }, height: 122 };
  const latest = { ...first, version: 2, revision: 2, digest: "sha256:" + "b".repeat(64) };
  const api = service([first], catalog, [{ ...first, graph }, { ...latest, graph: arranged }]);
  const drag = () => canvas.mock.lastCall![0]!;
  const placed = () => canvas.mock.lastCall![1]!;
  render(view());
  await ready("open-model");
  click("open-model");
  await waitFor(() => expect(query("[data-resize-node=n2]")).toBeTruthy());
  act(() => drag().place("stage-s2", position));
  expect(action("save-model").disabled).toBe(false);
  expect(action("activate-model").disabled).toBe(true);
  act(() => drag().place("job-n2", { x: 16.75, y: 0 }));
  fireEvent.keyDown(query("[data-resize-stage=s2]"), { key: "ArrowDown", shiftKey: true });
  fireEvent.keyDown(query("[data-resize-node=n2]"), { key: "ArrowDown" });
  expect(api.mock.calls.every(([, init]) => init.method === "GET")).toBe(true);
  click("save-model");
  await waitFor(() => expect(action("previous-revision").disabled).toBe(false));
  const posts = api.mock.calls.filter(([, init]) => init.method === "POST");
  expect(posts).toHaveLength(1);
  expect(JSON.parse(String(posts[0]![1].body))).toEqual({
    action: "SAVE", expectedRevision: 1, name: first.name, subject: first.subject, id, graph: arranged
  });
  cleanup();
  const reads = service([latest], catalog, [{ ...latest, graph: arranged }, { ...first, graph }]);
  render(<LocaleProvider><WorkflowModels {...props} credential="another-reader" /></LocaleProvider>);
  await ready("open-model");
  click("open-model");
  await waitFor(() => expect(query("[data-resize-node=n2]")).toBeTruthy());
  expect(placed().get("stage-s2")).toEqual(position);
  expect(placed().get("job-n2")).toEqual({ x: 17, y: 0 });
  expect(query("[data-resize-node=n2]").closest("[data-frame-height]")?.getAttribute("data-frame-height")).toBe("122");
  expect(action("save-model").disabled).toBe(true);
  click("previous-revision");
  await waitFor(() => expect(placed().size).toBe(0));
  expect(canvas.mock.lastCall![0]).toBeUndefined();
  expect(reads.mock.calls.every(([, init]) => init.method === "GET")).toBe(true);
});

it("carries the original layout into a copy and saves an explicit return to automatic placement", async () => {
  desktopCanvas();
  const arranged = structuredClone(graph);
  arranged.stages[0]!.layout = { position: { x: -112, y: 0 }, width: 400 };
  const api = service([first], catalog, [{ ...first, graph: arranged }]);
  render(view());
  await ready("open-model");
  click("open-model");
  await ready("copy-model");
  click("copy-model");
  expect(canvas.mock.lastCall![1]?.get("stage-s1")).toEqual({ x: -112, y: 0 });
  act(() => canvas.mock.lastCall![0]!.arrange());
  fill("model-name", "Copy");
  click("save-model");
  const post = api.mock.calls.find(([, init]) => init.method === "POST");
  const body = JSON.parse(String(post?.[1].body));
  expect(body.graph.stages[0].layout).toEqual({ width: 400 });
  expect(body.expectedRevision).toBe(0);
  expect(arranged.stages[0]!.layout.position).toEqual({ x: -112, y: 0 });
  await screen.findByRole("alert");
});

it("marks a resize as dirty and resets it without changing dependencies", async () => {
  desktopCanvas();
  const api = service([first], catalog, [{ ...first, graph }]);
  render(view());
  await ready("open-model");
  click("open-model");
  await waitFor(() => expect(query("[data-resize-stage=s2]")).toBeTruthy());
  const stage = query("[data-resize-stage=s2]"), node = query("[data-resize-node=n2]");
  const height = (button: Element) => Number(button.closest<HTMLElement>("[data-frame-height]")!.dataset.frameHeight);
  const initial = [height(stage), height(node)];
  fireEvent.keyDown(stage, { key: "ArrowDown", shiftKey: true });
  fireEvent.keyDown(node, { key: "ArrowDown" });
  expect([height(stage), height(node)]).toEqual([initial[0]! + 32, initial[1]! + 8]);
  expect(action("save-model").disabled).toBe(false);
  fireEvent.keyDown(stage, { key: "Home" });
  fireEvent.doubleClick(node);
  expect([height(stage), height(node)]).toEqual(initial);
  fireEvent.click(query("[data-fold-node=n2]"));
  expect(query("[data-resize-node=n2]")).toBeNull();
  fireEvent.click(query("[data-model-node=n2]"));
  expect(field("node-needs").checked).toBe(true);
  expect(action("save-model").disabled).toBe(true);
  expect(api.mock.calls.every(([, init]) => init.method === "GET")).toBe(true);
});

it("edits the same parameters in a desktop card and its inspector without changing unrelated nodes", async () => {
  desktopCanvas();
  const api = service();
  render(view());
  await ready("new-model");
  click("new-model");
  fireEvent.click(query("[data-model-preset=release]"));
  await waitFor(() => expect(field("n1-jira-direction")?.disabled).toBe(false));
  expect(field("node-name")).toBeNull();
  expect(fireEvent.contextMenu(field("n1-jira-direction"))).toBe(true);
  const direction = query("[data-model-field=n1-jira-direction]");
  expect(fireEvent.contextMenu(direction)).toBe(true);
  fireEvent.click(direction);
  expect(field("option-search")).toBeNull();
  fireEvent.click(query("[role=option][data-value=PUSH]"));
  expect(document.activeElement).toBe(direction);
  fireEvent.click(query("[data-step-for=n1-jira-direction][data-step=prev]"));
  expect(field("n1-jira-direction").value).toBe("PULL");
  fireEvent.click(query("[data-step-for=n1-jira-direction][data-step=next]"));
  fill("n6-timeout-hours", "0");
  expect(action("save-model").disabled).toBe(true);
  fill("n6-timeout-hours", "15");
  fireEvent.click(query("[data-fold-node=n6]"));
  expect(field("n6-timeout-hours")).toBeNull();
  expect(query("[data-output=n6]")).toBeTruthy();
  fireEvent.click(query("[data-model-node=n6]"));
  expect(field("timeout-hours").value).toBe("15");
  fill("timeout-hours", "36");
  click("close-inspector");
  expect(document.activeElement).toBe(query("[data-model-node=n6]"));
  fireEvent.click(query("[data-fold-node=n6]"));
  expect(field("n6-timeout-hours").value).toBe("36");
  expect(field("n1-jira-direction").value).toBe("PUSH");
  expect(action("save-model").disabled).toBe(false);
  expect(api.mock.calls.every(([, init]) => init.method === "GET")).toBe(true);
});

it("keeps rejected number text verbatim in both views and only steps inside the declared range", async () => {
  desktopCanvas();
  const api = service();
  render(view());
  await ready("new-model");
  click("new-model");
  fireEvent.click(query("[data-model-preset=release]"));
  await waitFor(() => expect(field("n4-minimum-reviews")?.disabled).toBe(false));
  fireEvent.click(query("[data-model-node=n4]"));
  const step = (name: string, dir: string) => query(`[data-step-for=${name}][data-step=${dir}]`);
  expect(step("minimum-reviews", "prev").disabled).toBe(true);
  for (const invalid of ["0", "-1", "+1", "1e0", "3.0", "9", ""]) {
    fill("n4-minimum-reviews", invalid);
    expect(field("minimum-reviews").value).toBe(invalid);
    expect(field("minimum-reviews").getAttribute("aria-invalid")).toBe("true");
    expect(action("save-model").disabled).toBe(true);
  }
  fill("minimum-reviews", "7");
  fireEvent.keyDown(field("n4-minimum-reviews"), { key: "ArrowUp" });
  expect(field("minimum-reviews").value).toBe("8");
  expect(step("n4-minimum-reviews", "next").disabled).toBe(true);
  fireEvent.click(step("minimum-reviews", "prev"));
  expect(field("n4-minimum-reviews").value).toBe("7");
  fill("n6-timeout-hours", "169");
  expect(action("save-model").disabled).toBe(true);
  fill("n6-timeout-hours", "168");
  expect(step("n6-timeout-hours", "next").disabled).toBe(true);
  expect(action("save-model").disabled).toBe(false);
  expect(api.mock.calls.every(([, init]) => init.method === "GET")).toBe(true);
});

it("searches by full pipeline ID or name and node code without mixing same-name choices or dispatching", async () => {
  desktopCanvas();
  const api = service();
  const pipelines = Array.from({ length: 72 }, (_, i) => ({
    id: "a".repeat(126) + String(i).padStart(2, "0"), name: i < 3 ? "Video" : "Stream " + i
  }));
  render(<LocaleProvider><WorkflowModels {...props} pipelines={pipelines} /></LocaleProvider>);
  await ready("new-model");
  click("new-model");
  fireEvent.click(query("[data-model-preset=release]"));
  const trigger = (name: string) => query("[data-model-field=" + name + "]");
  await waitFor(() => expect(trigger("n3-node-pipeline")?.disabled).toBe(false));
  fireEvent.click(trigger("n3-node-pipeline"));
  expect(document.activeElement).toBe(field("option-search"));
  fill("option-search", "VIDEO");
  expect(document.querySelectorAll("[role=option]")).toHaveLength(3);
  fireEvent.keyDown(field("option-search"), { key: "ArrowDown" });
  fireEvent.keyDown(field("option-search"), { key: "Enter" });
  expect(field("n3-node-pipeline").value).toBe(pipelines[1]!.id);
  const firstMarker = trigger("n3-node-pipeline").textContent;
  fireEvent.click(query("[data-model-node=n3]"));
  fireEvent.click(trigger("node-pipeline"));
  fill("option-search", pipelines[2]!.id);
  expect(query("[role=option]").textContent).toContain(pipelines[2]!.id);
  fireEvent.click(query("[role=option]"));
  expect(field("n3-node-pipeline").value).toBe(pipelines[2]!.id);
  expect(trigger("n3-node-pipeline").textContent).not.toBe(firstMarker);
  const selectedMarker = trigger("n3-node-pipeline").textContent!;
  click("toggle-layout");
  expect(query("[data-node-summary=n3]").textContent).toContain(selectedMarker);
  click("toggle-layout");
  fireEvent.click(trigger("node-kind"));
  fill("option-search", "unknown");
  expect(query("[role=option]")).toBeNull();
  fireEvent.keyDown(field("option-search"), { key: "Escape" });
  expect(document.activeElement).toBe(trigger("node-kind"));
  fireEvent.click(trigger("node-kind"));
  fill("option-search", "wf-002");
  fireEvent.keyDown(field("option-search"), { key: "Enter" });
  expect(field("n3-node-pipeline")).toBeNull();
  const text = "验收".repeat(32);
  fill("target-status", text + "a");
  expect(action("save-model").disabled).toBe(true);
  fill("n3-target-status", text);
  expect(field("target-status").value).toBe(text);
  expect(action("save-model").disabled).toBe(false);
  expect(api.mock.calls.every(([, init]) => init.method === "GET")).toBe(true);
});

it("routes a pointer menu to the clicked node and returns from its successor search to that same node", async () => {
  const api = service();
  render(view());
  await ready("new-model");
  click("new-model");
  fireEvent.click(query("[data-model-preset=daily]"));
  await ready();
  const node = query("[data-model-node=n3]");
  const rightClick = () => fireEvent.contextMenu(node, { clientX: 932, clientY: 628 });
  expect(rightClick()).toBe(false);
  const menu = screen.getByRole("menu");
  expect(menu.contains(document.activeElement)).toBe(true);
  fireEvent.keyDown(menu, { key: "End" });
  expect(document.activeElement).toBe(screen.getByRole("menuitem", { name: "删除节点" }));
  fireEvent.keyDown(document.activeElement!, { key: "Escape" });
  expect(screen.queryByRole("menu")).toBeNull();
  expect(document.activeElement).toBe(node);
  rightClick();
  fireEvent.click(query("[data-node-action=after]"));
  expect(screen.queryByRole("menu")).toBeNull();
  expect(document.activeElement).toBe(field("node-search"));
  fireEvent.keyDown(field("node-search"), { key: "Escape" });
  expect(document.activeElement).toBe(node);
  rightClick();
  fireEvent.click(query("[data-node-action=after]"));
  fill("node-search", "WF-010");
  fireEvent.keyDown(field("node-search"), { key: "Enter" });
  expect(query("[name=node-needs]:checked").value).toBe("n3");
  expect(api.mock.calls.every(([, init]) => init.method === "GET")).toBe(true);
});

it("connects across stages, rejects invalid connections and confirms removal of another node's dependency", async () => {
  service();
  render(view());
  await ready("new-model");
  click("new-model");
  fireEvent.click(query("[data-model-preset=daily]"));
  await ready();
  function connect(a: string, b: string) {
    fireEvent.click(query("[data-output=" + a + "]"));
    fireEvent.click(query("[data-input=" + b + "]"));
  }
  connect("n2", "n3");
  expect(screen.getByText("只能连到更晚的阶段。")).toBeTruthy();
  connect("n4", "n1");
  expect(screen.getByText("只能连到更晚的阶段。")).toBeTruthy();
  fireEvent.click(query("[data-output=n1]"));
  expect(query("[data-input=n4]").dataset.connectable).toBe("true");
  expect(query("[data-input=n3]").dataset.connectable).toBe("false");
  fireEvent.keyDown(query("[data-output=n1]"), { key: "Escape" });
  expect(query("[data-connectable]")).toBeNull();
  connect("n1", "n4");
  const checked = () => [...document.querySelectorAll<HTMLInputElement>("[name=node-needs]:checked")].map(n => n.value);
  expect(checked()).toEqual(["n1", "n2", "n3"]);
  connect("n1", "n4");
  expect(screen.getByText("这两个节点已经直接相连。")).toBeTruthy();
  expect(checked()).toHaveLength(3);
  fireEvent.contextMenu(query("[data-model-node=n1]"));
  fireEvent.click(await screen.findByRole("menuitem", { name: "复制节点" }));
  expect(query("[data-model-node=n5]")).toBeTruthy();
  fireEvent.keyDown(query("[data-model-node=n2]"), { key: "F10", shiftKey: true });
  fireEvent.click(await screen.findByRole("menuitem", { name: "删除节点" }));
  expect(query("[data-model-node=n2]")).toBeTruthy();
  fireEvent.click(query("[data-confirm=delete-node]"));
  expect(query("[data-model-node=n2]")).toBeNull();
  fireEvent.click(query("[data-model-node=n4]"));
  expect(checked()).toEqual(["n1", "n3"]);
});

it("compares immutable versions, skipping an activation of the same graph, and does not allow writes by readers", async () => {
  const digest = "sha256:" + "c".repeat(64);
  const latest = { ...first, version: 2, revision: 3, action: "ACTIVATE", digest, active: { version: 2, digest } };
  const old: WorkflowGraph = { stages: graph.stages.slice(0, -1), nodes: graph.nodes.slice(0, -1) };
  const api = service([latest], 403, [{ ...latest, graph }, { ...scope, basis: "previous", selected: latest, baseline: { ...first, graph: old } }]);
  render(<LocaleProvider><WorkflowModels {...props} canModel={false} mayActivate={false} /></LocaleProvider>);
  await ready("open-model");
  click("open-model");
  await ready("compare-workflow");
  expect(api.mock.calls.every(([path]) => !path.includes("compare="))).toBe(true);
  click("compare-workflow");
  const added = () => query("[data-workflow-element=node-n7]");
  await waitFor(() => expect(added()?.dataset.difference).toBe("added"));
  expect(added().textContent).toContain("acceptance");
  expect(added().textContent).toContain("(n6)");
  expect(query("[data-workflow-element=stage-s6]").dataset.difference).toBe("added");
  const record = query("[data-workflow-comparison] details");
  expect(record.hasAttribute("open")).toBe(false);
  fireEvent.click(record.querySelector("summary")!);
  expect(record.textContent).toContain(first.actorId);
  expect(record.textContent).toContain(first.digest);
  expect(document.querySelectorAll("[data-difference]")).toHaveLength(2);
  expect(api.mock.calls.at(-1)?.[0]).toBe(root + "workflow-models?id=" + id + "&revision=3&compare=previous");
  expect(action("activate-model")).toBeNull();
  expect(action("save-model")).toBeNull();
  fireEvent.keyDown(query("[data-workflow-comparison] h3"), { key: "Escape" });
  await waitFor(() => expect(document.activeElement).toBe(action("compare-workflow")));
  expect(added()).toBeNull();
  expect(api.mock.calls.every(([, init]) => init.method === "GET")).toBe(true);
});

it("reviews the unsaved draft locally without dropping undo state or enabling activation", async () => {
  const api = service([first], catalog, [{ ...first, graph }]);
  render(view());
  await ready("open-model");
  click("open-model");
  await ready();
  expect(action("compare-workflow")).toBeNull();
  fireEvent.click(query("[data-model-node=n7]"));
  fill("target-status", "In Progress");
  const calls = api.mock.calls.length;
  click("compare-workflow");
  const row = query("[data-workflow-comparison=draft] [data-workflow-element=node-n7]");
  expect(row.dataset.difference).toBe("edited");
  expect(row.textContent).toContain("acceptance");
  expect(row.textContent).toContain("In Progress");
  expect(row.textContent).toContain("尚未保存");
  expect(action("activate-model")).toBeNull();
  click("back");
  expect(field("target-status").value).toBe("In Progress");
  expect(action("activate-model").disabled).toBe(true);
  click("undo-edit");
  expect(action("compare-workflow")).toBeNull();
  expect(action("save-model").disabled).toBe(true);
  expect(api.mock.calls).toHaveLength(calls);
});

it("checks the activation in force at the selected save and revalidates the editor after losing historical access", async () => {
  const latest = { ...first, revision: 4, version: 3, active: active.active, digest: "sha256:" + "b".repeat(64) };
  const old = { ...graph, nodes: graph.nodes.map(n => n.kind === "JIRA_TRANSITION" ? { ...n, targetStatus: "Review v1" } : n) };
  const api = service([latest], catalog, [{ ...latest, graph }, 503,
    { ...scope, basis: "active", selected: latest, baseline: { ...active, graph: old } }, 403, 403]);
  render(view());
  await ready("open-model");
  click("open-model");
  await ready("compare-workflow");
  click("compare-workflow");
  await ready("retry-comparison");
  expect(api.mock.calls.at(-1)?.[0]).toMatch(/revision=4&compare=active$/);
  click("retry-comparison");
  const panel = () => query("[data-workflow-comparison]");
  await waitFor(() => expect(panel().textContent).toContain("Review v1"));
  expect(document.activeElement).toBe(panel().querySelector("h3"));
  fireEvent.click(query("[data-diff-basis=previous]"));
  expect(panel().textContent).not.toContain("Review v1");
  await waitFor(() => expect(query("[data-model-editor]")).toBeNull());
  expect(api.mock.calls.at(-1)?.[0]).toMatch(/revision=4&compare=previous$/);
  click("back");
  await screen.findByRole("alert");
  expect(query("[data-model-editor]")).toBeNull();
  expect(action("activate-model")).toBeNull();
  expect(api.mock.calls.at(-1)?.[0]).toMatch(/revision=4$/);
});

it("rejects a changed selected record or a baseline from another version, workflow, project or tenant", async () => {
  const latest = { ...first, revision: 4, version: 3, active: active.active, digest: "sha256:" + "b".repeat(64) };
  const baseline = { ...active, graph };
  const ok = { ...scope, basis: "active", selected: latest, baseline };
  const replies = [
    { ...ok, basis: "previous" }, { ...ok, selected: { ...latest, actorId: "someone" } },
    { ...ok, selected: { ...latest, revision: 5 } }, { ...ok, scope: { tenantId: "another" } },
    ...[{ scope: { tenantId: "other" } }, { projectId: "other" }, { id: "flow-" + "b".repeat(32) },
      { ...first }, { subject: "CHANGE" }, { graph: { ...graph, nodes: [...graph.nodes, graph.nodes[0]] } },
      { digest: "sha256:" + "c".repeat(64), active: { ...active.active, digest: "sha256:" + "c".repeat(64) } }
    ].map(change => ({ ...ok, baseline: { ...baseline, ...change } }))
  ];
  const count = replies.length;
  service([latest], catalog, [{ ...latest, graph }, ...replies]);
  const api = workflowModels("tenant", "shop", "reader", installedRoutes);
  const signal = new AbortController().signal;
  const current = await api.read((await api.list(signal))[0]!, latest.revision, signal);
  for (let i = 0; i < count; i++)
    await expect(api.compare(current, "active", signal)).rejects.toMatchObject({ status: 409 });
});

it("compares node identities, exact dependencies, pinned revisions and layout without inferring new links", () => {
  const original: WorkflowGraph = {
    stages: [{ id: "a", name: "Source" }, { id: "b", name: "Build" }],
    nodes: [
      { id: "x", stageId: "a", name: "Check", kind: "SOURCE_CHECK", kindVersion: 1, needs: [] },
      { id: "y", stageId: "a", name: "Check", kind: "SOURCE_CHECK", kindVersion: 1, needs: [] },
      { id: "z", stageId: "b", name: "Check", kind: "PIPELINE", kindVersion: 1, needs: ["x"], mode: "INVOKE",
        pipelineId: "ci", pipelineRevision: { revision: 1, id: "p1", contentDigest: first.digest } }
    ]
  };
  const copy = structuredClone(original);
  copy.stages.unshift({ id: "s0", name: "Plan" });
  copy.nodes[0]!.layout = { width: 320 };
  const last = copy.nodes[2]!;
  if (last.kind !== "PIPELINE") throw Error("expected check");
  last.needs = ["y"];
  last.pipelineRevision!.contentDigest = "sha256:" + "d".repeat(64);
  expect(workflowDifferences(original, copy)).toEqual([
    { id: "x", element: "node", change: "edited", fields: ["layout"] },
    { id: "z", element: "node", change: "edited", fields: ["parameters", "needs"] },
    { id: "s0", element: "stage", change: "added", fields: [] }
  ]);
  expect(workflowDifferences(copy, original).at(-1)?.change).toBe("removed");
  expect(workflowDifferences(original, structuredClone(original))).toEqual([]);
});

it("returns through the page heading from details and protects unsaved work on the way back", async () => {
  const api = service([first], catalog, [{ ...first, graph }]);
  render(view());
  await ready("open-model");
  click("open-model");
  await ready("copy-model");
  const back = () => screen.getByRole("button", { name: "返回流程库" });
  fireEvent.click(back());
  await ready("open-model");
  await waitFor(() => expect(document.activeElement).toBe(action("open-model")));
  expect(props.onBack).not.toHaveBeenCalled();
  click("new-model");
  fireEvent.click(query("[data-model-preset=blank]"));
  fill("model-name", "Emergency");
  fireEvent.click(back());
  fireEvent.click(screen.getByRole("button", { name: "取消" }));
  expect(field("model-name").value).toBe("Emergency");
  fireEvent.click(back());
  fireEvent.click(query("[data-confirm=discard-model]"));
  await ready("open-model");
  expect(api.mock.calls.every(([, init]) => init.method === "GET")).toBe(true);
  click("back");
  expect(props.onBack).toHaveBeenCalledTimes(1);
});

it("keeps filter and focus, pins separate save and activation commands and only copies historical definitions", async () => {
  const api = service([first, { ...first, id: "flow-" + "b".repeat(32), name: "Tools" }], catalog,
    [{ ...first, graph }, { ...active, graph }, { ...first, graph }]);
  render(view());
  await ready("open-model");
  fireEvent.click(query("[data-search-toggle=model-search]"));
  click("refresh-models");
  expect(field("model-search").disabled).toBe(true);
  expect(action("new-model").disabled).toBe(true);
  await waitFor(() => expect(field("model-search").disabled).toBe(false));
  fill("model-search", "Media");
  fireEvent.click(query("[data-model-id]"));
  await ready();
  expect(action("save-model").disabled).toBe(true);
  click("activate-model");
  expect(api.mock.calls.filter(([, init]) => init.method === "POST")).toHaveLength(0);
  fireEvent.click(query("[data-confirm=activate-model]"));
  await waitFor(() => expect(action("previous-revision").disabled).toBe(false));
  const posts = api.mock.calls.filter(([, init]) => init.method === "POST");
  expect(posts).toHaveLength(1);
  expect(JSON.parse(String(posts[0]![1].body))).toEqual({ action: "ACTIVATE", id, digest: first.digest, expectedRevision: 1 });
  expect(posts[0]![1].headers).toMatchObject({ "Idempotency-Key": expect.any(String) });
  click("previous-revision");
  await ready("copy-model");
  expect(field("node-name").disabled).toBe(true);
  expect(action("activate-model")).toBeNull();
  expect(action("save-model")).toBeNull();
  expect(action("back").title).toBe("返回流程库");
  expect(fireEvent.contextMenu(query("[data-model-node=n1]"))).toBe(true);
  expect(api.mock.calls.filter(([url]) => url.endsWith("?id=" + id + "&revision=1"))).toHaveLength(2);
  click("copy-model");
  expect(field("model-name").value).toBe("");
  expect(field("model-subject").disabled).toBe(false);
  click("model-library");
  fireEvent.click(query("[data-confirm=discard-model]"));
  await ready("open-model");
  expect(field("model-search").value).toBe("Media");
  await waitFor(() => expect(document.activeElement).toBe(action("open-model")));
  expect(api.mock.calls.filter(([url]) => url.endsWith("workflow-node-types"))).toHaveLength(1);
});

it("retries a lost save with the same key, then removes evidence on loss of access", async () => {
  const saved = { ...first, subject: "REQUIREMENT", graph: { stages: [{ id: "s1", name: "准备" }], nodes: [] } };
  const api = service([], catalog, [503, saved, 403]);
  render(view());
  await ready("new-model");
  click("new-model");
  fireEvent.click(query("[data-model-preset=blank]"));
  await ready();
  fill("model-name", saved.name);
  click("save-model");
  await screen.findByRole("alert");
  click("save-model");
  await ready("copy-model");
  const posts = api.mock.calls.filter(([, init]) => init.method === "POST");
  expect(posts).toHaveLength(2);
  expect(posts[0]![1].headers).toMatchObject({ "Idempotency-Key": expect.any(String) });
  expect(posts[1]![1].headers).toEqual(posts[0]![1].headers);
  expect(JSON.parse(String(posts[1]![1].body))).toEqual({ action: "SAVE", expectedRevision: 0,
    name: saved.name, subject: saved.subject, graph: saved.graph });
  expect(action("activate-model").disabled).toBe(true);
  fill("stage-name", "Source");
  click("save-model");
  await waitFor(() => expect(query("[data-model-editor]")).toBeNull());
  expect(document.body.textContent).not.toContain("Media");
});

it.each([503, { ...catalog, items: catalog.items.map(item => item.kind === "PIPELINE" ? { ...item, kindVersion: 2 } : item) }])(
  "leaves saved definitions readable when the node directory cannot be verified", async types => {
    service([first], types, [{ ...first, graph }]);
    render(view());
    await ready("open-model");
    click("open-model");
    await ready("retry-node-types");
    await ready("copy-model");
    expect(field("node-name").disabled).toBe(true);
    expect(action("new-node")).toBeNull();
    expect(action("activate-model").disabled).toBe(true);
  });

it("opens the node market on demand, using the same codes, uses and parameter ranges as the editor", async () => {
  const api = service();
  const onModel = vi.fn();
  render(<LocaleProvider><TaskMarket {...props} onModel={onModel} /></LocaleProvider>);
  expect(api).not.toHaveBeenCalled();
  click("workflow-node-market");
  await waitFor(() => expect(document.querySelectorAll("[data-market-node]")).toHaveLength(11));
  fireEvent.click(query("[data-search-toggle=market-node-search]"));
  fill("market-node-search", "approval");
  expect(query("[data-market-node=APPROVAL]")).toBeTruthy();
  fill("market-node-search", "WF-010");
  expect(document.querySelectorAll("[data-market-node]")).toHaveLength(1);
  fireEvent.click(query("[data-market-node=APPROVAL]"));
  expect(query("[data-node-detail=APPROVAL]").textContent).toContain("1–168");
  click("model-from-node");
  expect(onModel).toHaveBeenCalledOnce();
  expect(api.mock.calls.filter(([url]) => url.endsWith("workflow-node-types"))).toHaveLength(1);
  expect(api.mock.calls.every(([, init]) => init.method === "GET")).toBe(true);
});

it("moves the whole group, hit-tests its full frame and fits a detached node with reverse connections", () => {
  const columns = [
    { stageId: "a", jobs: [{ id: "job-a", after: [] }] },
    { stageId: "b", jobs: [{ id: "job-b", after: ["job-a"] }, { id: "job-c", after: [] }] }
  ];
  const placements = new Map([["stage-b", { x: 300, y: -100 }], ["job-b", { x: -1000, y: -260 }]]);
  const draw = () => jobLayout({ modeling: true, dense: false, columns, placements });
  const before = draw();
  expect(stageAt(before, { x: 550, y: 240 })).toBe("b");
  expect(stageAt(before, { x: 250, y: -120 })).toBeUndefined();
  const delta = { x: -14, y: 52 };
  placements.set("stage-b", placement(before, "column-1", delta));
  const after = draw();
  expect(placement(after, "job-b", { x: 0, y: 0 })).toEqual({ x: -1000, y: -260 });
  const bounds = modelingBounds(after);
  expect(bounds.left).toBe(-714);
  expect(bounds.top).toBe(-308);
  for (const item of after.nodes) {
    const start = before.nodes.find(n => n.id === item.id)!.meta!.position!;
    const { x, y } = item.meta!.position!;
    expect({ x: x - start.x, y: y - start.y }).toEqual(item.data?.stage === "b" ? delta : { x: 0, y: 0 });
  }
  expect(after.edges).toEqual([{ sourceNodeID: "job-a", targetNodeID: "job-b" }]);
});

it("rejects invalid geometry, extraneous fields and responses that lost a requested position", async () => {
  for (const layout of [null, {}, { width: 0 }, { height: 16385 }, { zoom: 2 }, { position: { x: 5 } },
    { position: { x: .5, y: 0 } }, { position: { x: -100001, y: 0 } }, { position: { x: 0, y: 0, extra: true } }]) {
    const wrong = structuredClone(graph);
    Object.assign(wrong.nodes[0]!, { layout });
    expect(draftIssue(wrong)).toBeTruthy();
  }
  const changed = structuredClone(graph);
  changed.nodes[0]!.layout = { position: { x: 0, y: -30 } };
  service([], catalog, [{ ...first, graph }]);
  const client = workflowModels("tenant", project.id, "author", installedRoutes);
  await expect(client.write({ action: "SAVE", definition: { name: first.name, subject: "RELEASE", graph: changed } },
    "request", new AbortController().signal)).rejects.toMatchObject({ code: "WORKFLOW_MODEL_MISMATCH" });
});

it("lets stages grow independently while keeping their children and routing lanes clear", () => {
  const pipeline = { twoRows: true };
  const normal = modelFrame(0, undefined, [pipeline, {}]);
  const tiny = { width: 8, height: 8 };
  expect(modelFrame(0, tiny, [{ ...pipeline, requested: tiny }, { requested: tiny }])).toEqual(normal);
  const first = normal.cards[0]!;
  const size = { width: first.width + 100, height: first.height + 80 };
  const expanded = modelFrame(0, tiny, [{ ...pipeline, requested: size }, {}]);
  expect(expanded.width).toBe(normal.width + 100);
  expect(expanded.height).toBe(normal.height + 80);
  expect(expanded.cards[1]!.top).toBe(normal.cards[1]!.top + 80);
  expect(expanded.cards[1]!.width).toBe(first.width);
  const stage = modelFrame(0, expanded, [pipeline, {}]);
  expect(stage.cards).toEqual(normal.cards);
  const graph = jobLayout({ modeling: true, dense: false, columns: [
    { frame: expanded, jobs: [{ id: "build", after: [] }, { id: "test", after: [] }] },
    { frame: stage, jobs: [{ id: "approve", after: ["test"] }, { id: "audit", after: [] }] },
    { jobs: [{ id: "finish", after: ["test", "approve"] }] }
  ] });
  expect(graph.edges.find(e => e.targetNodeID === "approve")?.data?.lead).toBe(100);
  const bridge = graph.edges.find(e => e.sourceNodeID === "test" && e.targetNodeID === "finish")!;
  expect(bridge.data?.lane).toBeGreaterThan(expanded.height);
  expect(modelingBounds(graph).height).toBeGreaterThan(expanded.height);
});

it("keeps cross-stage dependencies and the first stage anchored when a long label widens one column", () => {
  const layout = (content: number) => jobLayout({
    modeling: true, dense: false, columns: [
      { jobs: [{ id: "source", after: [] }] },
      { frame: modelFrame(content, undefined, [{}]), jobs: [{ id: "review", after: ["source"] }] },
      { jobs: [{ id: "approve", after: ["source", "review"] }] }
    ]
  });
  const narrow = layout(36), wide = layout(310);
  const growth = modelCardWidth(310) - modelCardWidth(36);
  expect(growth).toBeGreaterThan(0);
  expect(modelCardWidth(5000)).toBe(modelCardWidth(1000));
  function x(graph: ReturnType<typeof layout>, id: string) {
    return graph.nodes.find(n => n.id === id)!.meta!.position!.x;
  }
  expect(x(wide, "source")).toBe(x(narrow, "source"));
  expect(x(wide, "approve") - x(narrow, "approve")).toBe(growth);
  expect(x(wide, "review") - x(wide, "source")).toBeGreaterThan((stageWidth() + stageWidth(modelCardWidth(310))) / 2);
  expect(modelingBounds(wide).width - modelingBounds(narrow).width).toBe(growth);
  expect(wide.edges).toEqual(narrow.edges);
});

it.each([
  [6, 2, 692, 696], [12, 4, 692, 440], [1, 48, 418, 440]
])("fits %i stages of up to %i nodes inside the available editor viewport", (stages, rows, width, height) => {
  const columns = Array.from({ length: stages }, (_, i) => ({
    jobs: Array.from({ length: rows }, (_, j) => ({ id: i + "-" + j, after: [] }))
  }));
  const bounds = modelingBounds(jobLayout({ columns, dense: false, modeling: true }));
  const { zoom, minZoom } = modelingFit(bounds, { width, height });
  expect(minZoom).toBeLessThanOrEqual(zoom);
  expect(zoom).toBeGreaterThan(0);
  expect(bounds.width * zoom).toBeLessThanOrEqual(width - 40);
  expect(bounds.height * zoom).toBeLessThanOrEqual(height - 120);
  expect(Math.max(bounds.width * zoom / (width - 40), bounds.height * zoom / (height - 120))).toBeCloseTo(1);
});

it("validates separate draft, graph and activation boundaries", () => {
  for (const preset of presets) {
    const value = example(preset, k => k);
    expect(draftIssue(value.graph)).toBeUndefined();
    expect(activationIssue(value.graph)).toBe(preset === "blank" ? "emptyStage" : undefined);
  }
  const malformed = (fields: object) => ({ ...graph, nodes: [{ ...graph.nodes[0], ...fields }, ...graph.nodes.slice(1)] } as WorkflowGraph);
  expect(draftIssue(malformed({ needs: ["n2"] }))).toBe("dependencies");
  expect(draftIssue(malformed({ targetStatus: "malformed" }))).toBe("parameters");
  expect(draftIssue(malformed({ direction: "PULL", kindVersion: 2 }))).toBeTruthy();
  const last = graph.nodes.at(-1)!;
  expect(connectionIssue(graph, graph.nodes[0]!, { ...last, needs: Array(8).fill("other") })).toBe("edgeLimit");
  expect(activationIssue({ ...graph, nodes: graph.nodes.map(n => n.kind === "JOIN" ? { ...n, needs: ["n3"] } : n) })).toBe("joinInputs");
});

it("rejects another tenant, a catalog with a wrong permanent code, and changed activation evidence", async () => {
  service([], { ...catalog, items: catalog.items.map(item => ({ ...item, code: "WF-001" })) },
    [{ ...first, graph, scope: { tenantId: "other" } }, { ...active, graph: example("daily", k => k).graph }]);
  const api = workflowModels("tenant", "shop", "reader", installedRoutes);
  const signal = new AbortController().signal;
  const latest = { ...first, subject: "RELEASE" as const, action: "SAVE" as const };
  await expect(api.read(latest, 1, signal)).rejects.toMatchObject({ status: 409 });
  await expect(api.catalog(signal)).rejects.toMatchObject({ status: 409 });
  await expect(api.write({ action: "ACTIVATE", current: { ...latest, graph } }, "token", signal)).rejects.toMatchObject({ status: 409 });
});

it("undoes and redoes a gesture, respects field editing and clears redo when the graph diverges", async () => {
  desktopCanvas();
  const api = service();
  render(view());
  await ready("new-model");
  click("new-model");
  fireEvent.click(query("[data-model-preset=release]"));
  await waitFor(() => expect(field("n1-jira-direction")?.disabled).toBe(false));
  const canvas = query("[data-model-editor]");
  expect(action("undo-edit").disabled).toBe(true);
  fireEvent.click(query("[data-step-for=n1-jira-direction][data-step=next]"));
  expect(field("n1-jira-direction").value).toBe("PUSH");
  expect(fireEvent.keyDown(field("n6-timeout-hours"), { key: "z", ctrlKey: true })).toBe(true);
  expect(field("n1-jira-direction").value).toBe("PUSH");
  fireEvent.keyDown(canvas, { key: "z", ctrlKey: true });
  expect(field("n1-jira-direction").value).toBe("PULL");
  fireEvent.keyDown(canvas, { key: "Z", metaKey: true, shiftKey: true });
  expect(field("n1-jira-direction").value).toBe("PUSH");
  click("undo-edit");
  click("add-stage");
  expect(action("redo-edit").disabled).toBe(true);
  expect(query("[data-model-stage=s7]")).toBeTruthy();
  click("undo-edit");
  expect(query("[data-model-stage=s7]")).toBeNull();
  expect(canvas.contains(document.activeElement)).toBe(true);
  fireEvent.keyDown(document.activeElement!, { key: "z", ctrlKey: true, shiftKey: true });
  expect(query("[data-model-stage=s7]")).toBeTruthy();
  expect(api.mock.calls.every(([, init]) => init.method === "GET")).toBe(true);
});
