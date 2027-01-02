import { useState } from "react";
import ProjectChanges from "./ProjectChanges";
import { projectChanges, useChangeNavigation, validTaskMR, type ChangeLocation } from "./changeNavigation";
import { act, cleanup, fireEvent, render, renderHook, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { LocaleProvider } from "@/i18n/LocaleProvider";
import { deliveryClient, installedRoutes, stages, validCheckIssue } from "../repositories/delivery";
import { extendsTrace, workflowFrame, type WorkflowTrace } from "../domain/workflowExecution";
import { gitLabURL } from "../repositories/repositoryBindings";
import { developmentTasks, type Task } from "../repositories/developmentTasks";
import DevelopmentTasks from "./DevelopmentTasks";
import ProjectDesk from "./ProjectDesk";
import WorkflowInstances from "./WorkflowInstances";
import { projectActions } from "../repositories/provisioning";

const id = "task-" + "4".repeat(32);
const digest = "sha256:" + "e".repeat(64);
const props = { tenant: "tenant", project: { id: "shop", name: "Shop" }, credential: "test", routes: installedRoutes,
  subjectId: "user", salesClosed: false, onExpired: vi.fn(), onBack: vi.fn(), backLabel: "Back" };
const page = { plan: { version: 0, iterations: [], requirements: [] }, canPlan: false, canDevelop: true, canRequestTest: true, assigneeIds: ["user"], scope: { tenantId: "tenant" }, projectId: "shop", ownerId: "user", repositoryPath: "shop/app",
  targetBranch: "main", workflowName: "Check changes" };
const draft: Task = { id, sourceConnectionId: "external", externalRepositoryId: "151", sourceDigest: digest, bindingDigest: digest,
  bindingId: "repo", sourceBranch: "feat/devops-candidates/" + id, tenantId: "tenant", projectId: "shop", ownerId: "user",
  workflowId: "flow-" + "a".repeat(32), workflowDigest: digest, repositoryPath: "shop/app", targetBranch: "main",
  updatedAt: "2026-11-10T00:00:00Z", title: "Threshold", state: "TODO", version: 1 };
const started: Task = { ...draft, version: 3, state: "DEVELOPING", baseCommit: "b".repeat(40) };
const mr: Task = { ...started, version: 5, state: "IN_REVIEW", headCommit: "c".repeat(40), mergeRequest: 17 };
const observed = { inputDigest: digest, revisionDigest: digest, startedAt: "2026-11-10T00:00:01Z",
  completedAt: "2026-11-10T00:00:03Z", checkState: "SUCCEEDED" } as const;
const check = { nodeId: "unit", name: "Unit tests", pipelineId: "go", check: observed, runId: "pipeline-run-" + "7".repeat(48), state: "SUCCEEDED" } as const;
const unit = { id: "unit", name: check.name, stageId: "tests", kind: "PIPELINE", kindVersion: 1, mode: "INVOKE", pipelineId: "go", needs: [] } as const;
const pin = { id: "go-5", revision: 5, contentDigest: digest };
const trace: WorkflowTrace = {
  version: 2, graph: { stages: [{ id: "tests", name: "Test stage" }], nodes: [{ ...unit, needs: [] }] },
  start: { id: "instance-" + "f".repeat(64), workflowId: mr.workflowId, revision: 3, digest, at: draft.updatedAt,
    targets: { go: pin }, trigger: { scope: page.scope, projectId: "shop", sourceConnectionId: mr.sourceConnectionId,
      externalRepositoryId: "151", repositoryBindingId: "repo", repositoryBindingDigest: digest, sourceBranch: mr.sourceBranch,
      targetBranch: "main", change: { number: 17, action: "UPDATED", headCommit: mr.headCommit!, trustedBaseCommit: started.baseCommit! } } },
  events: [
    { sequence: 1, nodeId: "unit", recordedAt: observed.startedAt, kind: "PIPELINE_INVOKED", runId: check.runId, inputDigest: digest },
    { sequence: 2, nodeId: "unit", recordedAt: observed.completedAt, kind: "PIPELINE_COMPLETED", runId: check.runId, inputDigest: digest, outcome: "SUCCEEDED" }
  ]
};
const done: Task = { ...mr, instanceId: trace.start.id, workflowTrace: trace, workflowState: "SUCCEEDED", runs: [check] };
const button = (name: string) => document.querySelector<HTMLButtonElement>('[data-action="' + name + '"]');
async function press(name: string) {
  await waitFor(() => expect(button(name)).toBeTruthy());
  fireEvent.click(button(name)!);
}
afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

it.each([
  { canDevelop: false, canRequestTest: false },
  { canDevelop: true, canRequestTest: false },
  { canDevelop: undefined, canRequestTest: undefined }
])("keeps tasks readable without unconfirmed development actions %j", async access => {
  const read = vi.fn(async () => Response.json({ ...page, ...access, items: [draft] }));
  vi.stubGlobal("fetch", read);
  render(<LocaleProvider><DevelopmentTasks {...props} /></LocaleProvider>);
  fireEvent.click(await screen.findByText(draft.title));
  await waitFor(() => expect(document.querySelector("[data-task-detail]")).toBeTruthy());
  expect(button("start-development")).toBeNull();
  expect(button("submit-mr")).toBeNull();
  expect(read).toHaveBeenCalledTimes(2);
});

it("withdraws creation and planning after a grant change without losing visible tasks", async () => {
  let canDevelop = true;
  vi.stubGlobal("fetch", async () => Response.json({ ...page, canDevelop, canPlan: true, items: [draft] }));
  render(<LocaleProvider><DevelopmentTasks {...props} /></LocaleProvider>);
  await screen.findByText(draft.title);
  expect(button("plan-iteration")).toBeTruthy();
  expect(button("create-task")).toBeTruthy();
  canDevelop = false;
  await press("refresh-tasks");
  await screen.findByText(draft.title);
  await waitFor(() => expect(button("create-task")).toBeNull());
  expect(button("plan-iteration")).toBeNull();
});

it("creates a project task, starts the server branch, submits only the expected task revision and reads the result", async () => {
  let current: Task | undefined;
  const commands: object[] = [];
  vi.stubGlobal("fetch", async (path: string, init: RequestInit) => {
    if (path.endsWith("/requirements")) return Response.json({ ...page, items: [] });
    if (init.method === "POST") {
      commands.push(JSON.parse(String(init.body)));
      current = [draft, started, mr][commands.length - 1];
      return Response.json(current);
    }
    if (current === mr && path.endsWith("?id=" + id)) return Response.json({ ...page, items: [done] });
    return Response.json({ ...page, items: current ? [current] : [] });
  });
  render(<LocaleProvider><DevelopmentTasks {...props} /></LocaleProvider>);
  await press("create-task");
  const input = await screen.findByRole("textbox");
  fireEvent.change(input, { target: { value: draft.title } });
  fireEvent.submit(input.closest("form")!);
  await press("start-development");
  await screen.findByText(started.sourceBranch);
  await press("submit-mr");
  await screen.findByText("unit");
  expect(document.querySelector("[data-task-workflow]")?.getAttribute("data-task-workflow")).toBe("SUCCEEDED");
  expect(document.querySelector("[data-task-node]")?.textContent).toContain(check.runId);
  expect(commands).toEqual([{ action: "CREATE", title: draft.title }, { action: "START", id, expectedVersion: 1 },
    { action: "SUBMIT", id, expectedVersion: 3 }]);
});
const stopped = { ...observed, checkState: "FAILED", issue: { stage: "FETCH", reason: "SOURCE_UNAVAILABLE" } } as const;
const failedRun = { ...done, workflowState: "FAILED",
  workflowTrace: { ...trace, events: [trace.events[0], { ...trace.events[1], outcome: "FAILED" }] }, runs: [{ ...check, state: "FAILED", check: stopped }] };
const checkout = {
  scope: page.scope, projectId: page.projectId, pipelineId: check.pipelineId, runId: check.runId,
  inputDigest: digest, startedAt: observed.startedAt, completedAt: observed.completedAt, checkState: "FAILED",
  coverage: "COMPLETE", elapsedUs: 2_000_000, taskUs: 2_000_000, gapUs: 0, firstClaimUs: 0,
  tasks: [1, 2].map(attempt => ({ stage: "FETCH", attempt, startedAt: "2026-11-10T00:00:0" + attempt + "Z",
    completedAt: "2026-11-10T00:00:0" + (attempt + 1) + "Z", elapsedUs: 1_000_000, reclaimed: false }))
};

const attention = { nodeId: check.nodeId, name: check.name, count: 1, state: "FAILED", issue: stopped.issue };
const verdict = { attention, instanceId: done.instanceId, id, bindingId: mr.bindingId, bindingDigest: digest, workflowDigest: digest, mergeRequest: 17,
  headCommit: mr.headCommit, workflowState: "FAILED" };

const overviewOwner = { scope: page.scope, projectId: page.projectId, ownerId: page.ownerId };
const recent = { todo: 0, developing: 0, inReview: 1, merged: 3, passed: 2, canPlan: false, items: [mr] };
it.each([
  { ownerId: "other" }, { scope: { tenantId: "other" } }, { projectId: "other" },
  { work: { ...recent, passed: 4 } }, { work: { ...recent, merged: -1 } }, { work: { ...recent, inReview: 2 } },
  { work: { ...recent, items: [done] } }, { work: { ...recent, inReview: 2, items: [mr, mr] } },
  { work: { ...recent, items: [{ ...mr, assignedBy: "user", ownerId: "other" }] } },
  { work: { ...recent, items: [{ ...mr, projectId: "other" }] } }, { pendingTests: -1 }
])("rejects inconsistent work overview %o", async change => {
  vi.stubGlobal("fetch", async () => Response.json({ ...overviewOwner, work: recent, ...change }));
  const api = developmentTasks("tenant", "shop", "user", "test", installedRoutes);
  await expect(api.overview(new AbortController().signal)).rejects.toMatchObject({ status: 409 });
});

function deskPage(detail: unknown, checks: unknown[] = [verdict]) {
  let allowed = true;
  const nextId = "task-" + "5".repeat(32);
  const todo = { ...draft, ownerId: "peer", assignedBy: "user", id: nextId, title: "Follow up", sourceBranch: "feat/devops-candidates/" + nextId };
  const read = vi.fn(async (path: string) => {
    if (path.endsWith("/workspace")) return Response.json({ scope: page.scope, projectId: "shop", viewerId: "user", actions: [projectActions.RequirementRead] });
    if (path.endsWith("/requirements")) return Response.json({ scope: page.scope, projectId: "shop", items: [] });
    if (path.endsWith("?view=overview")) return allowed ? Response.json({ ...overviewOwner,
      work: { ...recent, gitLab: site, canPlan: true, todo: 1, items: [todo, mr], actors: [{ id: "peer", username: "peer.name" }] } }) : new Response(null, { status: 403 });
    if (path.endsWith("?checks=" + id)) return Response.json({ ...overviewOwner, items: checks });
    if (path.endsWith("?id=" + id)) return Response.json({ ...page, items: [detail] });
    throw new Error(path);
  });
  vi.stubGlobal("fetch", read);
  render(<LocaleProvider><ProjectDesk {...props} page="project-desk" hosting open={vi.fn()} /></LocaleProvider>);
  return { read, revoke() { allowed = false; } };
}

it("prioritizes an interrupted check, opens its exact node and reauthorizes on return", async () => {
  const { read, revoke } = deskPage(failedRun);
  await screen.findByText(mr.title);
  expect(document.querySelector("[data-work-task]")?.getAttribute("data-work-task")).toBe(id);
  expect(screen.getByText("peer.name")).toBeTruthy();
  expect(document.querySelector("[data-count=merged] dd")?.textContent).toBe("3");
  expect(document.querySelector("[data-count=passed] dd")?.textContent).toBe("2");
  expect(document.querySelector("[data-overview=project-progress]")).toBeTruthy();
  const target = document.querySelector<HTMLAnchorElement>("[data-work-task] a[data-gitlab-link=mr]");
  expect(target?.href).toBe("https://git.example.com/shop/app/-/merge_requests/17");
  expect(target?.referrerPolicy || target?.getAttribute("referrerpolicy")).toBe("no-referrer");
  fireEvent.click(document.querySelector("[data-task-attention=unit]")!);
  await waitFor(() => expect(document.activeElement?.getAttribute("data-task-node")).toBe("unit"));
  expect(document.querySelector("[data-workflow-playback]")?.getAttribute("data-state")).toBe("FAILED");
  expect(read.mock.calls.filter(([url]) => url.includes("?id="))).toHaveLength(1);
  fireEvent.click(button("back")!);
  await waitFor(() => expect(document.activeElement?.textContent).toBe(mr.title));
  expect(read.mock.calls.filter(([url]) => url.endsWith("/workspace"))).toHaveLength(2);
  revoke();
  fireEvent.click(document.querySelector("[data-refresh]")!);
  expect(document.querySelector("[data-work-task]")).toBeNull();
  await screen.findByText(/当前账号无权查看此内容|not allowed to view/i);
  expect(document.querySelector("[data-overview]")).toBeNull();
});

it("drops an unverified MR destination without dropping the authorized work item", async () => {
  vi.stubGlobal("fetch", async () => Response.json({ ...overviewOwner, work: { ...recent,
    gitLab: { ...site, bindingDigest: "sha256:" + "0".repeat(64) } } }));
  const api = developmentTasks("tenant", "shop", "user", "test", installedRoutes);
  const { work } = await api.overview(new AbortController().signal);
  expect(work?.items[0]?.id).toBe(id);
  expect(work?.gitLab).toBeUndefined();
});

it("withholds an unavailable run without removing the task or predicting success", async () => {
  deskPage(failedRun, []);
  await screen.findByText(mr.title);
  expect(document.querySelector("[data-task-check-state], [data-task-attention]")).toBeNull();
  expect(document.querySelector("[data-work-task]")?.textContent).toContain("Follow up");
});

it("refuses a different frozen source when drilling down from the work overview", async () => {
  deskPage({ ...failedRun, sourceDigest: "sha256:" + "0".repeat(64) });
  fireEvent.click(await screen.findByText(mr.title));
  await screen.findByRole("alert");
  expect(document.querySelector("[data-task-detail], [data-task-node], [data-task-log]")).toBeNull();
});

it("loads one authorized verdict per open MR on the visible page only, independent of its review state", async () => {
  const items = Array.from({ length: 11 }, (_, index) => {
    const id = "task-" + index.toString(16).padStart(32, "1");
    return { ...mr, id, sourceBranch: "feat/devops-candidates/" + id, mergeRequest: index + 17, title: "Task " + index };
  });
  const paths: string[] = [];
  vi.stubGlobal("fetch", async (path: string) => {
    paths.push(path);
    return Response.json({ ...page, items: path.includes("?checks=") ? [
      { ...verdict, id: items[1]!.id, instanceId: "instance-" + "b".repeat(64), mergeRequest: 18, workflowState: "SUCCEEDED", attention: undefined }, { ...verdict, id: items[0]!.id }
    ] : items });
  });
  render(<LocaleProvider><DevelopmentTasks {...props} /></LocaleProvider>);
  await waitFor(() => expect(document.querySelectorAll("[data-task-check-state]")).toHaveLength(2));
  const rows = document.querySelectorAll("[data-development-task]");
  expect(rows[0]?.querySelector('[data-track="summary"] [data-task-check-state=FAILED]')).toBeTruthy();
  expect(rows[1]?.querySelector("[data-task-check-state=SUCCEEDED]")).toBeTruthy();
  expect(rows[2]?.querySelector("[data-task-check-state]")).toBeNull();
  expect(paths).toEqual([installedRoutes.devops + "projects/shop/development-tasks",
    installedRoutes.devops + "projects/shop/development-tasks?checks=" + items.slice(0, 10).map(r => r.id).join(",")]);
});

it.each([
  { items: [verdict, verdict] }, { ownerId: "elsewhere" }, { projectId: "another" }, { scope: { tenantId: "other" } },
  ...[{ instanceId: undefined }, { instanceId: mr.workflowId }, { workflowState: "PENDING", attention: undefined }, { attention: null }, { attention: undefined }, { workflowState: "SUCCEEDED" }, { workflowState: "PENDING" },
    ...[{ state: "RUNNING" }, { count: 0 }, { count: 33 }, { name: "" }, { nodeId: ":bad" }, { reason: "CHANGE_SUPERSEDED" },
      { issue: { stage: "VERIFY", reason: "SOURCE_UNAVAILABLE" } }, { state: "CANCELLED" }, { state: "BLOCKED", reason: "SALES_CLOSED" }]
      .map(fields => ({ attention: { ...attention, ...fields } })),
    { bindingId: "other" }, { bindingDigest: "changed" }, { workflowDigest: "changed" }, { workflowState: "GREEN" },
    { headCommit: "d".repeat(40) }, { mergeRequest: 18 }, { id: "task-" + "3".repeat(32) }].map(alter => ({ items: [{ ...verdict, ...alter }] }))
])("rejects another identity or invalid verdict on a task list %#", async alter => {
  vi.stubGlobal("fetch", async () => Response.json({ ...page, items: [verdict], ...alter }));
  const api = developmentTasks(props.tenant, props.project.id, props.subjectId, props.credential, installedRoutes);
  await expect(api.workflowStates(new AbortController().signal, { ...page, items: [mr] }, [id])).rejects.toMatchObject({ status: 409 });
});

it("hides a prior verdict when the run grant disappears without losing the task", async () => {
  const api = vi.fn(async (path: string) => Response.json({ ...page, items: path.includes("?checks=") ? [verdict] : [mr] }));
  vi.stubGlobal("fetch", api);
  const renderView = (credential: string) => <LocaleProvider><DevelopmentTasks {...props} credential={credential} /></LocaleProvider>;
  const { rerender } = render(renderView("first"));
  await waitFor(() => expect(document.querySelector("[data-task-check-state=FAILED]")).toBeTruthy());
  api.mockImplementation(async path => Response.json({ ...page, items: path.includes("?checks=") ? [] : [mr] }));
  rerender(renderView("current"));
  expect(document.querySelector("[data-task-check-state]")).toBeNull();
  await waitFor(() => expect(api).toHaveBeenCalledTimes(4));
  expect(screen.getByText(mr.title)).toBeTruthy();
  expect(document.querySelector("[data-task-check-state]")).toBeNull();
});

it("shows the recorded cause and opens only the last matching attempt without fetching logs", async () => {
  const api = vi.fn(async (path: string) => path.includes("/timing?") ? Response.json(checkout) :
    Response.json({ ...page, items: [path.includes("?id=") ? failedRun : mr] }));
  vi.stubGlobal("fetch", api);
  render(<LocaleProvider><DevelopmentTasks {...props} /></LocaleProvider>);
  fireEvent.click(await screen.findByText(mr.title));
  await screen.findByText(check.name);
  expect(document.querySelector("[data-check-issue=SOURCE_UNAVAILABLE]")?.textContent).toMatch(/未能获取源码|Source unavailable/);
  expect(api).toHaveBeenCalledTimes(2);
  fireEvent.click(document.querySelector("[data-task-check=unit]")!);
  await waitFor(() => expect(document.querySelector("[data-change-timing=ready]")).toBeTruthy());
  expect(document.querySelector("[data-attempt='1'] details[open]")).toBeNull();
  expect(document.querySelector("[data-attempt='2'] details[open]")).toBeTruthy();
  expect(api).toHaveBeenCalledTimes(3);
  expect(api.mock.calls[2]![0]).toBe(installedRoutes.devops + "projects/shop/changes/" + check.runId + "/timing?pipelineId=go");
});

it.each(["denied", "missing", "wrong input", "wrong state", "other run"])("drops a task and its advice after %s", async mode => {
  const timing = mode === "denied" || mode === "missing" ? Response.json({}, { status: mode === "denied" ? 403 : 404 }) :
    Response.json({ ...checkout, ...({
      "wrong input": { inputDigest: "sha256:" + "a".repeat(64) }, "wrong state": { checkState: "SUCCEEDED" },
      "other run": { runId: "pipeline-run-" + "a".repeat(48) }
    }[mode]) });
  vi.stubGlobal("fetch", async (path: string) => path.includes("/timing?") ? timing :
    Response.json({ ...page, items: [path.includes("?id=") ? failedRun : mr] }));
  render(<LocaleProvider><DevelopmentTasks {...props} /></LocaleProvider>);
  fireEvent.click(await screen.findByText(mr.title));
  await screen.findByText(check.name);
  fireEvent.click(document.querySelector("[data-task-check=unit]")!);
  await waitFor(() => expect(document.querySelector("[data-task-detail]")).toBeNull());
  expect(document.querySelector("[data-check-issue], [data-change-timing]")).toBeNull();
  expect(document.body.textContent).not.toContain(done.headCommit);
  await screen.findByRole("alert");
});

const parallel: WorkflowTrace = {
  ...trace, graph: {
    stages: [...trace.graph.stages, { id: "gate", name: "Integration" }],
    nodes: [...trace.graph.nodes, { ...unit, id: "second", name: "Sibling", pipelineRevision: pin, needs: [] },
      { id: "join", name: "All checks", kindVersion: 1, kind: "JOIN", stageId: "gate", needs: ["unit", "second"] }]
  },
  events: [trace.events[0]!, { sequence: 2, nodeId: "second", recordedAt: observed.startedAt,
    kind: "INVOCATION_BLOCKED", reason: "REVISION_CHANGED" }]
};
it("keeps an unacknowledged result separate from its workflow stage and a blocked sibling", async () => {
  const inFlight = { ...failedRun, workflowState: "RUNNING", workflowTrace: parallel, runs: [
    { ...check, state: "RUNNING", check: { ...stopped, issue: { ...stopped.issue, mergeConflict: true } } },
    { nodeId: "second", name: "Sibling", pipelineId: "go", state: "BLOCKED", reason: "REVISION_CHANGED" }
  ] };
  vi.stubGlobal("fetch", async (path: string) => Response.json({ ...page, items: [path.includes("?id=") ? inFlight : mr] }));
  render(<LocaleProvider><DevelopmentTasks {...props} /></LocaleProvider>);
  fireEvent.click(await screen.findByText(mr.title));
  await screen.findByText(check.name);
  expect(document.querySelector("[data-task-workflow=RUNNING] [data-check-issue=MERGE_CONFLICT]")).toBeTruthy();
  expect(document.querySelector("[data-task-node=unit]")?.textContent).toMatch(/等待流程接收结果|Waiting for the workflow/);
  expect(document.querySelector("[data-task-node=second] [data-task-blocked=REVISION_CHANGED]")).toBeTruthy();
  expect(document.querySelector("[data-task-check=second]")).toBeNull();
  await press("workflow-playback");
  const join = document.querySelector("[data-step-node=join]")!;
  expect(join.getAttribute("data-state")).toBe("SKIPPED");
  fireEvent.click(join);
  expect(document.querySelectorAll("[data-step-needs]")).toHaveLength(2);
  fireEvent.click(document.querySelector("[data-step-needs=second]")!);
  expect(document.querySelector("[data-task-blocked=REVISION_CHANGED]")).toBeTruthy();
  expect(document.querySelector("[data-task-node=unit]")).toBeNull();
  fireEvent.click(document.querySelector("[data-workflow-step='1']")!);
  expect(join.getAttribute("data-state")).toBe("WAITING");
  expect(document.querySelector("[data-step-node=unit]")?.getAttribute("data-state")).toBe("RUNNING");
  expect(document.querySelector("[data-step-node=second]")?.getAttribute("data-state")).toBe("READY");
  expect(document.querySelector("[data-check-issue], [data-task-blocked], [data-task-log]")).toBeNull();
});

it("cannot turn a reporting problem or missing evidence into a code failure", () => {
  expect(validCheckIssue("FAILED", { stage: "REPORT", reason: "VERIFICATION_FAILED" })).toBe(true);
  expect(validCheckIssue("FAILED", { stage: "REPORT", reason: "REPORT_CONFLICT" })).toBe(true);
  expect(validCheckIssue("FAILED", { stage: "FETCH", reason: "REPORT_CONFLICT" })).toBe(false);
  expect(validCheckIssue("RECONCILING", { stage: "REPORT", reason: "EXTERNAL_EFFECT_UNCERTAIN" })).toBe(true);
  expect(validCheckIssue("MANUAL_INTERVENTION", { stage: "REPORT", reason: "RECONCILIATION_EXHAUSTED" })).toBe(true);
  expect(validCheckIssue("FAILED")).toBe(false);
  expect(validCheckIssue("SUCCEEDED", stopped.issue)).toBe(false);
  expect(validCheckIssue("FAILED", { stage: "FETCH", reason: "COMMIT_MISMATCH", mergeConflict: true })).toBe(false);
});
it.each([{ check: undefined }, { check: { ...stopped, issue: undefined } }, { check: { ...stopped, inputDigest: "" } },
  { check: { ...stopped, completedAt: draft.updatedAt } }, { name: "" }, { reason: "CHANGE_SUPERSEDED" },
  { check: { ...stopped, issue: { reason: "untrusted", stage: "FETCH" } } }])("rejects contradictory child observations %j", async change => {
  const record = { ...failedRun, runs: [{ ...failedRun.runs[0], ...change }] };
  vi.stubGlobal("fetch", async () => Response.json({ ...page, items: [record] }));
  await expect(developmentTasks("tenant", "shop", "user", "test", installedRoutes)
    .read(new AbortController().signal, id)).rejects.toMatchObject({ status: 409 });
});

it("replays the MR from the exact frozen activation without fetching a new graph or showing a future check", async () => {
  const api = vi.fn(async (url: string) => Response.json({ ...page, items: [url.includes("?id=") ? failedRun : mr] }));
  vi.stubGlobal("fetch", api);
  render(<LocaleProvider><DevelopmentTasks {...props} /></LocaleProvider>);
  fireEvent.click(await screen.findByText(mr.title));
  await press("workflow-playback");
  const count = api.mock.calls.length;
  expect(document.querySelector("[data-workflow-playback]")?.getAttribute("data-version")).toBe("2");
  expect(document.querySelector("[data-pipeline-revision]")?.getAttribute("data-pipeline-revision")).toBe("5");
  fireEvent.click(document.querySelector("[data-workflow-step='0']")!);
  expect(document.querySelector("[data-workflow-playback]")?.getAttribute("data-state")).toBe("RUNNING");
  expect(document.querySelector("[data-step-state]")?.getAttribute("data-step-state")).toBe("READY");
  expect(document.querySelector("[data-task-node], [data-task-log], [data-check-issue]")).toBeNull();
  expect(document.body.textContent).not.toContain(check.runId);
  fireEvent.click(document.querySelector("[data-workflow-step='1']")!);
  expect(document.querySelector("[data-step-state]")?.getAttribute("data-step-state")).toBe("RUNNING");
  expect(document.querySelector("[data-task-check], [data-check-issue]")).toBeNull();
  fireEvent.click(document.querySelector("[data-workflow-step='2']")!);
  expect(document.querySelector("[data-workflow-playback]")?.getAttribute("data-state")).toBe("FAILED");
  expect(document.querySelector("[data-task-check=unit]")).toBeTruthy();
  await press("workflow-playback");
  expect(document.querySelector("[data-workflow-playback]")).toBeNull();
  expect(api.mock.calls).toHaveLength(count);
});

it("advances only after both branches succeed and rejects altered or truncated receipts", () => {
  const sibling = { nodeId: "second", runId: "pipeline-run-" + "9".repeat(48) };
  const joined: WorkflowTrace = { ...parallel, events: [trace.events[0]!,
    { ...trace.events[0]!, ...sibling, sequence: 2 }, { ...trace.events[1]!, sequence: 3 },
    { ...trace.events[1]!, ...sibling, sequence: 4 }] };
  const part = { ...joined, events: joined.events.slice(0, 3) };
  expect(workflowFrame(part)?.steps.get("join")?.state).toBe("WAITING");
  expect(workflowFrame(joined)?.steps.get("join")?.state).toBe("SUCCEEDED");
  expect(extendsTrace(part, joined)).toBe(true);
  expect(extendsTrace(joined, part)).toBe(false);
  expect(extendsTrace(part, parallel)).toBe(false);
  expect(extendsTrace(joined, { ...joined, start: { ...joined.start, targets: { go: { ...pin, revision: 6 } } } })).toBe(false);
  expect(extendsTrace(joined, undefined)).toBe(false);
});

it.each([
  { start: { ...trace.start, id: "instance-" + "2".repeat(64) } },
  { start: { ...trace.start, revision: trace.version } },
  { start: { ...trace.start, trigger: { ...trace.start.trigger, sourceBranch: "elsewhere" } } },
  { start: { ...trace.start, trigger: { ...trace.start.trigger, change: { ...trace.start.trigger.change, number: 18 } } } },
  { start: { ...trace.start, targets: { go: { ...pin, contentDigest: "sha256:" + "0".repeat(64) } } } },
  { start: { ...trace.start, targets: { go: pin, other: pin } } },
  { graph: { ...trace.graph, nodes: [{ ...unit, pipelineRevision: { ...pin, revision: 6 } }] } },
  { graph: { ...trace.graph, nodes: [{ ...unit, needs: ["unit"] }] } },
  { events: [] }, { events: [trace.events[0], { ...trace.events[1], nodeId: "join" }] },
  { events: [trace.events[0], { ...trace.events[1], sequence: 3 }] },
  { events: [trace.events[0], { ...trace.events[1], outcome: "FAILED" }] },
  { events: [trace.events[0], { ...trace.events[1], inputDigest: "sha256:" + "7".repeat(64) }] },
  { events: [trace.events[0], { ...trace.events[1], runId: "pipeline-run-" + "2".repeat(48) }] },
  { events: [{ ...trace.events[0], recordedAt: "2026-11-10T00:00:03.000001Z" }, trace.events[1]] }
])("refuses a mismatched workflow source or invalid event history %#", async mismatch => {
  vi.stubGlobal("fetch", async () => Response.json({ ...page, items: [{ ...done, workflowTrace: { ...trace, ...mismatch } }] }));
  await expect(developmentTasks("tenant", "shop", "user", "test", installedRoutes)
    .read(new AbortController().signal, id)).rejects.toMatchObject({ status: 409 });
});

it("clears the previous detail when run access is revoked", async () => {
  let denied = false;
  vi.stubGlobal("fetch", async (path: string) => denied ? Response.json({}, { status: 403 }) :
    Response.json({ ...page, items: [path.includes("?id=") ? done : mr] }));
  render(<LocaleProvider><DevelopmentTasks {...props} /></LocaleProvider>);
  fireEvent.click(await screen.findByText(mr.title));
  await screen.findByText("unit");
  await press("workflow-playback");
  expect(document.querySelector("[data-workflow-playback]")).toBeTruthy();
  denied = true;
  await press("refresh-tasks");
  await screen.findByRole("alert");
  expect(document.querySelector("[data-task-detail]")).toBeNull();
  expect(document.body.textContent).not.toContain(done.headCommit);
});
it.each([{ tenantId: "other" }, { projectId: "other" }, { ownerId: "peer" }, { sourceBranch: "main" },
  { id: "task-" + "f".repeat(32) }, { headCommit: started.baseCommit }, { instanceId: undefined },
  { runs: [check, { ...check, nodeId: "integration" }] }, { runs: [{ ...check, state: "FAILED" }] }
])("rejects inconsistent task evidence %j", async mismatch => {
  vi.stubGlobal("fetch", async () => Response.json({ ...page, items: [{ ...done, ...mismatch }] }));
  const api = developmentTasks("tenant", "shop", "user", "test", installedRoutes);
  await expect(api.read(new AbortController().signal, id)).rejects.toMatchObject({ status: 409 });
});

const iteration = { id: "iteration-" + "c".repeat(32), title: "January", startDate: "2027-01-01", endDate: "2027-01-15" };
const shipping = { requirementId: "shipping", requirementVersion: 1 };
const linked = { ...shipping, requirementTitle: "Free shipping", latestRequirementVersion: 2 };
const scheduled = { version: 2, iterations: [iteration], requirements: [{ ...shipping, iterationId: iteration.id }] };
const flowFilter = (value: string) => document.querySelector<HTMLButtonElement>('[data-flow-filter="' + value + '"]')!;
const visibleTasks = () => Array.from(document.querySelectorAll<HTMLElement>("[data-development-task]"), row => row.dataset.developmentTask);

it.each(["iterations", "project-progress", "workflow-runs"] as const)(
  "finds interrupted MRs on later pages of %s and verifies only the chosen detail", async view => {
    const others = Array.from({ length: 10 }, (_, i) => {
      const id = "task-" + i.toString(16).padStart(32, "1");
      return { ...mr, id, title: "Task " + i, sourceBranch: "feat/devops-candidates/" + id, mergeRequest: i + 18 };
    });
    const list = [...others, { ...mr, ...linked }];
    const paths: string[] = [];
    const approved = others.map(row => ({ ...verdict, id: row.id, instanceId: "instance-" + row.id.slice(5).repeat(2),
      mergeRequest: row.mergeRequest, workflowState: "SUCCEEDED", attention: undefined }));
    vi.stubGlobal("fetch", async (path: string) => {
      paths.push(path);
      const items = path.includes("?id=") ? [{ ...failedRun, ...linked }] : path.endsWith("?checks=" + id) ? [verdict] :
        path.includes("?checks=") ? approved.slice(0, 9) : list;
      return Response.json({ ...page, plan: scheduled, items });
    });
    render(<LocaleProvider><DevelopmentTasks {...props} view={view} /></LocaleProvider>);
    await waitFor(() => expect(flowFilter("attention")?.querySelector("[data-check-count]")?.textContent).toBe("1"));
    expect(flowFilter("passed").textContent).toContain("9");
    expect(flowFilter("unknown").textContent).toContain("1");
    expect(visibleTasks()).not.toContain(id);
    if (view === "iterations") expect(document.querySelector("[data-period-issues]")?.textContent).toContain("1");
    fireEvent.click(flowFilter("unknown"));
    expect(visibleTasks()).toEqual([others[9]!.id]);
    fireEvent.click(flowFilter("attention"));
    expect(visibleTasks()).toEqual([id]);
    if (view === "workflow-runs") {
      expect(document.querySelector("[data-task-instance] summary")?.getAttribute("title")).toBe(done.instanceId);
      expect(document.querySelector("[data-development-task]")?.textContent).not.toContain(mr.workflowId);
    }
    expect(paths).toHaveLength(3);
    const issue = document.querySelector<HTMLButtonElement>("[data-task-attention=unit]")!;
    expect(issue.getAttribute("aria-label")).toContain(check.name);
    fireEvent.click(issue);
    await waitFor(() => expect(document.activeElement?.getAttribute("data-task-node")).toBe("unit"));
    expect(paths[3]).toContain("?id=" + id);
    expect(paths).toHaveLength(4);
    fireEvent.click(button("back")!);
    // The table can mount before the effect that restores keyboard focus.
    await waitFor(() => {
      expect(visibleTasks()).toEqual([id]);
      expect(flowFilter("attention").getAttribute("aria-pressed")).toBe("true");
      expect(document.activeElement?.closest("[data-development-task]")?.getAttribute("data-development-task")).toBe(id);
      expect(document.activeElement?.textContent).toBe(mr.title);
    });
  });

it.each([
  { change: "the user moves focus", denied: false },
  { change: "access is revoked", denied: true }
])("returns to the filtered list when $change while checks are pending", async ({ denied }) => {
  let finish!: (value: Response) => void;
  const pending = new Promise<Response>(resolve => { finish = resolve; });
  const checks = () => Response.json({ ...page, plan: scheduled, items: [verdict] });
  let rereading = false;
  vi.stubGlobal("fetch", async (path: string) => {
    if (path.includes("?checks=")) return rereading ? pending : checks();
    const row = path.includes("?id=") ? failedRun : mr;
    return Response.json({ ...page, plan: scheduled, items: [{ ...row, ...linked }] });
  });
  render(<LocaleProvider><DevelopmentTasks {...props} view="workflow-runs" /></LocaleProvider>);
  await waitFor(() => expect(flowFilter("attention")?.querySelector("[data-check-count]")?.textContent).toBe("1"));
  fireEvent.click(flowFilter("attention"));
  fireEvent.click(document.querySelector("[data-task-attention=unit]")!);
  await waitFor(() => expect(document.activeElement?.getAttribute("data-task-node")).toBe("unit"));
  rereading = true;
  fireEvent.click(button("back")!);
  await waitFor(() => expect(flowFilter("attention")?.disabled).toBe(true));
  expect(visibleTasks()).toEqual([]);
  if (!denied) flowFilter("all").focus();
  await act(async () => finish(denied ? new Response(null, { status: 403 }) : checks()));
  await waitFor(() => expect(flowFilter("attention").disabled).toBe(false));
  expect(flowFilter("attention").getAttribute("aria-pressed")).toBe("true");
  expect(visibleTasks()).toEqual(denied ? [] : [id]);
  if (denied) expect(document.querySelector("[role=alert]")).toBeTruthy();
  expect(document.activeElement).toBe(flowFilter(denied ? "attention" : "all"));
});

it("accepts pending triggers without invented instances and rejects shared identities across task batches", async () => {
  const items = Array.from({ length: 11 }, (_, i) => ({ ...mr, id: "task-" + i.toString(16).padStart(32, "1"), mergeRequest: 17 + i }));
  const pending = { ...verdict, id: items[0]!.id, instanceId: undefined, workflowState: "PENDING", attention: undefined };
  const api = developmentTasks("tenant", "shop", "user", props.credential, installedRoutes);
  const query = (ids: string[]) => api.workflowStates(new AbortController().signal, { ...page, items }, ids);
  vi.stubGlobal("fetch", async () => Response.json({ ...page, items: [pending] }));
  expect((await query([pending.id])).get(pending.id)?.workflowState).toBe("PENDING");
  vi.stubGlobal("fetch", async (path: string) => {
    const row = path.endsWith("checks=" + items[10]!.id) ? items[10]! : items[1]!;
    return Response.json({ ...page, items: [{ ...verdict, id: row.id, mergeRequest: row.mergeRequest }] });
  });
  await expect(query(items.map(row => row.id))).rejects.toMatchObject({ status: 409 });
});

it("counts blocked or cancelled siblings once while the workflow is still running and clears stale results on failed refresh", async () => {
  let fail = false;
  const second = { ...mr, id: "task-" + "7".repeat(32), sourceBranch: "feat/devops-candidates/task-" + "7".repeat(32), mergeRequest: 18 };
  vi.stubGlobal("fetch", async (path: string) => {
    if (!path.includes("?checks=")) return Response.json({ ...page, items: [mr, second] });
    if (fail) return new Response(null, { status: 403 });
    return Response.json({ ...page, items: [
      { ...verdict, workflowState: "RUNNING", attention: { ...attention, count: 2, issue: undefined, state: "BLOCKED", reason: "WORKFLOW_CHANGED" } },
      { ...verdict, id: second.id, instanceId: "instance-" + "b".repeat(64), mergeRequest: 18, attention: { ...attention, state: "CANCELLED", issue: { stage: "FETCH", reason: "CANCELLED" } } }
    ] });
  });
  render(<LocaleProvider><DevelopmentTasks {...props} view="iterations" /></LocaleProvider>);
  await waitFor(() => expect(flowFilter("attention")?.querySelector("[data-check-count]")?.textContent).toBe("2"));
  fireEvent.click(flowFilter("attention"));
  expect(document.querySelector("[data-task-check-state=RUNNING]")).toBeTruthy();
  expect(document.querySelector("[data-task-attention]")?.textContent).toContain("+1");
  expect(visibleTasks()).toEqual([id, second.id]);
  fail = true;
  fireEvent.click(button("refresh-tasks")!);
  await waitFor(() => expect(flowFilter("unknown")?.querySelector("[data-check-count]")?.textContent).toBe("2"));
  expect(document.querySelector("[data-task-attention]")).toBeNull();
  expect(document.querySelector("[role=alert]")).toBeTruthy();
  fireEvent.click(flowFilter("unknown"));
  expect(visibleTasks()).toEqual([id, second.id]);
});

const available = { testStatus: "AVAILABLE" as const };
const merged = { ...done, ...linked, ...available, tests: { current: true, criteria: "Confirm threshold", events: [] }, merge: { mergeRequest: 17, headCommit: mr.headCommit, mergeCommit: "d".repeat(40),
  mergedAt: "2027-01-04T12:00:00Z" } };
it("finds tasks created before the delivery links and both reviews without including older work", async () => {
  const req = { id: "shipping", state: "REVIEWED" as const, title: "Orders", release: "winter",
    plannedAt: draft.updatedAt, updatedAt: draft.updatedAt, version: 5, taskStartVersion: 2 };
  const current = { ...draft, ...linked, requirementVersion: 2, latestRequirementVersion: 5, requirementTitle: "Orders" };
  const previousId = "task-" + "a".repeat(32);
  const older = { ...draft, ...linked, title: "Older", id: previousId, sourceBranch: "feat/devops-candidates/" + previousId };
  vi.stubGlobal("fetch", async () => Response.json({ ...page, items: [current, older] }));
  render(<LocaleProvider><DevelopmentTasks {...props} requirement={req} /></LocaleProvider>);
  await screen.findByText(draft.title);
  expect(screen.queryByText(older.title)).toBeNull();
});

it("filters assignees by login and sends only the selected principal ID", async () => {
  const peer = "principal-" + "a".repeat(32);
  const ids = ["user", peer, "other", "four", "five", "six"];
  const actors = [{ id: "user", username: "lead.su" }, { id: peer, username: "kai.zhou" }];
  const commands: unknown[] = [];
  const read = vi.fn(async (path: string, init: RequestInit) => {
    expect(path).not.toContain("/users");
    if (path.endsWith("/requirements")) return Response.json({ ...page, items: [] });
    if (init.method === "POST") {
      commands.push(JSON.parse(String(init.body)));
      return Response.json({ ...draft, ownerId: peer, assignedBy: "user" });
    }
    return Response.json({ ...page, canPlan: true, assigneeIds: ids, actors,
      items: commands.length ? [{ ...draft, ownerId: peer, assignedBy: "user" }] : [] });
  });
  vi.stubGlobal("fetch", read);
  render(<LocaleProvider><DevelopmentTasks {...props} /></LocaleProvider>);
  await press("create-task");
  const title = await screen.findByRole("textbox");
  fireEvent.change(title, { target: { value: draft.title } });
  const owner = screen.getByRole("combobox", { name: /负责人/ });
  expect(owner?.textContent).toContain("lead.su");
  fireEvent.click(owner!);
  const query = await waitFor(() => {
    const el = document.querySelector("input[name=task-owner-search]");
    expect(el).toBeTruthy();
    return el!;
  });
  const before = read.mock.calls.length;
  fireEvent.change(query, { target: { value: "KAI.ZH" } });
  expect(document.querySelectorAll('[role=option]')).toHaveLength(1);
  expect(document.querySelector('[role=option]')?.getAttribute("data-value")).toBe(peer);
  expect(document.querySelector('[role=option]')?.textContent).toBe("kai.zhou");
  fireEvent.change(query, { target: { value: peer } });
  fireEvent.click(document.querySelector('[role=option]')!);
  expect(owner?.textContent).toBe("kai.zhou");
  expect(read.mock.calls).toHaveLength(before);
  fireEvent.submit(title.closest("form")!);
  await waitFor(() => expect(commands).toEqual([{ action: "CREATE", title: draft.title, assigneeId: peer }]));
  expect(await screen.findByText("kai.zhou")).toBeTruthy();
});

it("refreshes actor labels separately from assignments, and removes them on revocation", async () => {
  const peer = "principal-" + "b".repeat(32);
  let login = "shao.zhou";
  const assisted = { ...draft, ownerId: peer, assignedBy: "user" };
  vi.stubGlobal("fetch", async () => login === "revoked" ? new Response(null, { status: 403 }) :
    Response.json({ ...page, canPlan: true, assigneeIds: ["user", peer], items: [assisted],
      actors: login ? [{ id: peer, username: login }] : undefined }));
  render(<LocaleProvider><DevelopmentTasks {...props} view="project-progress" /></LocaleProvider>);
  fireEvent.click(await screen.findByText(login, { selector: "bdi" }));
  await waitFor(() => expect(screen.getByRole("dialog").textContent).toContain(peer));
  expect(document.querySelector("[data-task-detail]")).toBeNull();
  login = "ling.wu";
  await press("refresh-tasks");
  await screen.findByText(login, { selector: "bdi" });
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(screen.queryByText("shao.zhou")).toBeNull();
  expect(document.querySelector('select[name=owner-filter]')?.textContent).toContain(login);
  login = "";
  await press("refresh-tasks");
  await waitFor(() => expect(document.querySelector("[data-development-task]")?.textContent).toContain("bbbbbbbb"));
  expect(screen.queryByText("ling.wu")).toBeNull();
  login = "revoked";
  await press("refresh-tasks");
  await screen.findByRole("alert");
  expect(document.querySelector("[data-development-task]")).toBeNull();
});

it("distinguishes unverified members sharing 31 trailing characters without inventing a login", async () => {
  const members = ["a", "b"].map(letter => "principal-" + letter + "e".repeat(31));
  vi.stubGlobal("fetch", async (path: string) => Response.json(path.endsWith("/requirements") ? { ...page, items: [] } :
    { ...page, canPlan: true, assigneeIds: ["user", ...members], items: [] }));
  render(<LocaleProvider><DevelopmentTasks {...props} /></LocaleProvider>);
  await press("create-task");
  await screen.findByRole("textbox");
  fireEvent.click(screen.getByRole("combobox", { name: /负责人/ }));
  const labels = (await screen.findAllByRole("option")).filter(o => members.includes(o.dataset.value!))
    .map(o => o.querySelector("span")?.firstChild?.textContent);
  expect(new Set(labels).size).toBe(2);
  expect(labels.every(l => l && l.length < 20)).toBe(true);
});

it.each([
  [{ id: "user", username: "valid" }, { id: "other", username: "injected" }],
  [{ id: "user", username: "first" }, { id: "user", username: "second" }],
  [{ id: "user", username: "user@external.example" }], [{ id: "user", username: 100 }], [null], "forged"
].map(actors => ({ actors })))("drops invalid optional display evidence without losing the task %#", async ({ actors }) => {
  vi.stubGlobal("fetch", async () => Response.json({ ...page, items: [draft], actors, work: { ...recent, actors } }));
  const api = developmentTasks("tenant", "shop", "user", "test", installedRoutes);
  const signal = new AbortController().signal;
  const read = await api.read(signal);
  expect(read.actors).toBeUndefined();
  expect(read.items[0]?.ownerId).toBe("user");
  expect((await api.overview(signal)).work?.actors).toBeUndefined();
});

it("keeps an assignee's task in the same directory and prevents the planner starting their branch", async () => {
  const assisted = { ...draft, ...linked, ownerId: "member", assignedBy: "user" };
  vi.stubGlobal("fetch", async () => Response.json({ ...page, plan: scheduled, canPlan: true,
    assigneeIds: ["user", "member"], items: [assisted] }));
  render(<LocaleProvider><DevelopmentTasks {...props} /></LocaleProvider>);
  fireEvent.click(await screen.findByText(draft.title));
  await waitFor(() => expect(document.querySelector("[data-task-detail]")).toBeTruthy());
  expect(document.querySelector("[data-task-detail]")?.textContent).toContain(iteration.title);
  expect(button("start-development")).toBeNull();
});

it("shows the confirmed merge and workflow together on the original task", async () => {
  vi.stubGlobal("fetch", async (url: string) => Response.json({ ...page, plan: scheduled,
    items: [url.includes("?id=") ? merged : { ...mr, ...linked, ...available, merge: merged.merge }] }));
  render(<LocaleProvider><DevelopmentTasks {...props} /></LocaleProvider>);
  fireEvent.click(await screen.findByText(draft.title));
  await screen.findByText("unit");
  expect(document.querySelector("[data-task-merge]")?.getAttribute("data-task-merge")).toBe(merged.merge.mergeCommit);
  expect(document.querySelector("[data-task-workflow]")?.getAttribute("data-task-workflow")).toBe("SUCCEEDED");
  expect(button("submit-mr")).toBeNull();
});

it.each([{ mergeRequest: 18 }, { headCommit: started.baseCommit }, { mergeCommit: started.baseCommit }, { mergedAt: "later" }])(
  "rejects mismatched merge evidence %j", async mismatch => {
    vi.stubGlobal("fetch", async () => Response.json({ ...page, items: [{ ...merged, merge: { ...merged.merge, ...mismatch } }] }));
    const api = developmentTasks("tenant", "shop", "user", "test", installedRoutes);
    await expect(api.read(new AbortController().signal, id)).rejects.toMatchObject({ status: 409 });
  });

it("rejects an unknown iteration and a plan acknowledgement for a different actor", async () => {
  const api = developmentTasks("tenant", "shop", "user", "test", installedRoutes);
  const signal = new AbortController().signal;
  vi.stubGlobal("fetch", async () => Response.json({ ...page, plan: { ...scheduled, iterations: [] }, items: [draft] }));
  await expect(api.read(signal)).rejects.toMatchObject({ status: 409 });
  vi.stubGlobal("fetch", async () => Response.json({ ...page, version: 3, actorId: "other" }));
  await expect(api.plan(signal, { action: "SCHEDULE", expectedPlanVersion: 2, ...shipping }, "schedule", "user"))
    .rejects.toMatchObject({ status: 409 });
});

const request = { action: "REQUEST", id, ...shipping, mergeCommit: merged.merge.mergeCommit, reviewerId: "qa",
  note: "Check shipping threshold", expectedVersion: 0 } as const;
const sent = { ...request, actorId: "user", recordedAt: "2027-01-04T12:01:00Z" };
const review = { testStatus: "PENDING", testReviewerId: "qa", testUpdatedAt: sent.recordedAt } as const;
const reviewTask = { ...merged, ...review, tests: { ...merged.tests, events: [sent] } };
const queue = { ...page, canDevelop: false, canRequestTest: false, ownerId: "qa", assigneeIds: ["qa"], testing: true };

it("opens the failing task from personal work and goes directly back without reading a project list", async () => {
  const read = vi.fn(async () => Response.json({ ...page, items: [failedRun] }));
  const back = vi.fn();
  vi.stubGlobal("fetch", read);
  render(<LocaleProvider><DevelopmentTasks {...props} onBack={back} view="my-tasks" resumeTask={id}
    fromInbox={{ id, state: "IN_REVIEW", mergeRequest: 17, workflowState: "FAILED", instanceId: trace.start.id, nodeId: "unit" }} /></LocaleProvider>);
  await waitFor(() => expect(document.activeElement?.getAttribute("data-task-node")).toBe("unit"));
  await press("back");
  expect(back).toHaveBeenCalledTimes(1);
  expect(read).toHaveBeenCalledTimes(1);
});

it.each([{ mergeRequest: 18 }, { instanceId: "instance-" + "5".repeat(64) }, { nodeId: "another" }])(
  "discards a personal interruption when the verified detail disagrees %j", async mismatch => {
    vi.stubGlobal("fetch", async () => Response.json({ ...page, items: [failedRun] }));
    render(<LocaleProvider><DevelopmentTasks {...props} resumeTask={id} fromInbox={{
      id, state: "IN_REVIEW", mergeRequest: 17, workflowState: "FAILED", instanceId: trace.start.id, nodeId: "unit", ...mismatch
    }} /></LocaleProvider>);
    await screen.findByRole("alert");
    expect(document.querySelector("[data-task-detail],[data-task-node]")).toBeNull();
  });

it.each([1, 3])("rechecks the exact round before opening a personal verification request %i", async testVersion => {
  const read = vi.fn(async (url: string) => {
    expect(url.endsWith("/test-requests?id=" + id)).toBe(true);
    return Response.json({ ...queue, items: [reviewTask] });
  });
  vi.stubGlobal("fetch", read);
  render(<LocaleProvider><DevelopmentTasks {...props} subjectId="qa" testing resumeTask={id}
    fromInbox={{ id, state: "VERIFY", mergeRequest: 17, testVersion }} /></LocaleProvider>);
  if (testVersion === 1) {
    await waitFor(() => expect(button("pass-testing")).toBeTruthy());
  } else {
    await screen.findByRole("alert");
    expect(button("pass-testing")).toBeNull();
    expect(screen.queryByText(request.note)).toBeNull();
  }
  expect(read).toHaveBeenCalledTimes(1);
});

it("allows a merged task to be sent to QA without a release-start grant", async () => {
  vi.stubGlobal("fetch", async (url: string) => Response.json({ ...page, canDevelop: false, ...(url.includes("?id=") ?
    { reviewerIds: ["qa"], items: [merged] } : { items: [{ ...mr, ...linked, ...available, merge: merged.merge }] }) }));
  render(<LocaleProvider><DevelopmentTasks {...props} /></LocaleProvider>);
  fireEvent.click(await screen.findByText(draft.title));
  await waitFor(() => expect(button("request-testing")).toBeTruthy());
  expect(button("start-development")).toBeNull();
});

it("requests QA from the merged task and follows the same immutable merge after an uncertain write", async () => {
  const keys: string[] = [];
  vi.stubGlobal("fetch", async (url: string, init: RequestInit) => {
    if (init.method === "POST") {
      expect(url.endsWith("/test-requests")).toBe(true);
      expect(JSON.parse(String(init.body))).toEqual(request);
      keys.push(new Headers(init.headers).get("Idempotency-Key")!);
      if (keys.length === 1) return Response.json({}, { status: 503 });
      return Response.json({ ...page, event: sent });
    }
    return Response.json({ ...page, ...(url.includes("?id=") ? keys.length ?
      { items: [reviewTask], actors: [{ id: "qa", username: "qa.chen" }] } :
      { reviewerIds: ["qa"], items: [merged], actors: [{ id: "qa", username: "qa.chen" }] } :
      { items: [{ ...mr, ...linked, ...available, merge: merged.merge }] }) });
  });
  render(<LocaleProvider><DevelopmentTasks {...props} /></LocaleProvider>);
  fireEvent.click(await screen.findByText(draft.title));
  const note = await screen.findByRole("textbox");
  expect(button("request-testing")?.disabled).toBe(true);
  expect(document.querySelector("select[name=test-reviewer]")?.textContent).toBe("qa.chen");
  fireEvent.change(note, { target: { value: request.note } });
  await press("request-testing");
  await screen.findByRole("alert");
  await press("request-testing");
  await waitFor(() => expect(document.querySelector('[data-task-testing="PENDING"]')).toBeTruthy());
  expect(keys[0]).toBeTruthy();
  expect(keys).toEqual([keys[0], keys[0]]);
  expect(document.querySelector("[data-test-event=REQUEST]")?.textContent).toContain("qa.chen");
  expect(button("pass-testing")).toBeNull();
});

it.each(["PASS", "RETURN"])("records an independent %s on the assigned QA page", async action => {
  let saved = false;
  const verdict = { ...request, action, expectedVersion: 1, note: "Checked both cases" };
  const event = { ...verdict, actorId: "qa", recordedAt: "2027-01-04T12:02:00Z" };
  const result = { ...reviewTask, testStatus: action === "PASS" ? "PASSED" : "RETURNED",
    testUpdatedAt: event.recordedAt, tests: { ...merged.tests, events: [sent, event] } };
  vi.stubGlobal("fetch", async (url: string, init: RequestInit) => {
    expect(url.includes("/test-requests")).toBe(true);
    if (init.method === "POST") {
      expect(JSON.parse(String(init.body))).toEqual(verdict);
      saved = true;
      return Response.json({ ...queue, event });
    }
    return Response.json({ ...queue, items: [url.includes("?id=") ? saved ? result : reviewTask :
      { ...mr, ...linked, ...review, merge: merged.merge }] });
  });
  render(<LocaleProvider><DevelopmentTasks {...props} subjectId="qa" testing /></LocaleProvider>);
  fireEvent.click(await screen.findByText(draft.title));
  await screen.findByText(request.note);
  expect(button("create-task")).toBeNull();
  expect(button("request-testing")).toBeNull();
  fireEvent.change(screen.getByRole("textbox"), { target: { value: verdict.note } });
  await press(action === "PASS" ? "pass-testing" : "return-testing");
  await screen.findByText(verdict.note);
  expect(button("pass-testing")).toBeNull();
  expect(button("return-testing")).toBeNull();
});

it.each([{ id: "other" }, { requirementVersion: 2 }, { actorId: "qa" }, { reviewerId: "other" },
  { mergeCommit: started.baseCommit }, { expectedVersion: 2 }, { action: "PASS" }])(
  "rejects QA records detached from the task or assigned tester %j", async mismatch => {
    vi.stubGlobal("fetch", async () => Response.json({ ...queue, items: [{ ...reviewTask,
      tests: { ...merged.tests, events: [{ ...sent, ...mismatch }] } }] }));
    const api = developmentTasks("tenant", "shop", "qa", "test", installedRoutes);
    await expect(api.read(new AbortController().signal, id, true)).rejects.toMatchObject({ status: 409 });
  });

const report = { ...sent, action: "RETURN", severity: "MAJOR", actorId: "qa", expectedVersion: 1,
  note: "Incorrect price at the threshold", recordedAt: "2027-01-04T12:03:00Z" } as const;
const defect = { id, status: "OPEN", severity: "MAJOR", round: 0, taskId: id, ownerId: "user", mergeRequest: 17 } as const;
const failed = { ...reviewTask, testStatus: "DEFECT", testUpdatedAt: report.recordedAt,
  tests: { ...merged.tests, events: [sent, report] }, defect } as const;
const fixId = "task-" + "9".repeat(32);
const repair = { id, round: 1, previousTaskId: id, returnVersion: 2, failedMR: 17, failedHead: mr.headCommit!,
  failedCommit: request.mergeCommit, reporterId: "qa", severity: "MAJOR", note: report.note } as const;
const fixTask = { ...draft, ...shipping, id: fixId, sourceBranch: "feat/devops-candidates/" + fixId, repair };
const active = { ...defect, status: "FIXING", round: 1, taskId: fixId, mergeRequest: undefined };

it("records severity only on a deliberate defect and keeps the failure visible", async () => {
  let saved = false;
  vi.stubGlobal("fetch", async (url: string, init: RequestInit) => {
    if (init.method === "POST") {
      const body = JSON.parse(String(init.body));
      expect({ ...body, actorId: "qa", recordedAt: report.recordedAt }).toEqual(report);
      saved = true;
      return Response.json({ ...queue, event: report });
    }
    return Response.json({ ...queue, items: [url.includes("?id=") ? saved ? failed : reviewTask :
      { ...mr, ...linked, ...review, merge: merged.merge }] });
  });
  render(<LocaleProvider><DevelopmentTasks {...props} subjectId="qa" testing /></LocaleProvider>);
  fireEvent.click(await screen.findByText(draft.title));
  fireEvent.click(await screen.findByRole("checkbox"));
  expect(button("pass-testing")).toBeNull();
  fireEvent.change(screen.getByRole("textbox"), { target: { value: report.note } });
  await press("return-testing");
  await waitFor(() => expect(document.querySelector('[data-defect-status="OPEN"]')).toBeTruthy());
  expect(screen.getByText(report.note)).toBeTruthy();
  expect(button("create-repair")).toBeNull();
});

it("creates exactly the selected repair, disables original retesting and opens the real task actions", async () => {
  let created = false;
  vi.stubGlobal("fetch", async (url: string, init: RequestInit) => {
    if (init.method === "POST") {
      expect(JSON.parse(String(init.body))).toEqual({ action: "CREATE", title: draft.title, ...shipping, expectedPlanVersion: 2,
        fixFor: id, returnVersion: 2, failedCommit: request.mergeCommit });
      created = true;
      return Response.json(fixTask);
    }
    return Response.json({ ...page, plan: scheduled, items: [url.endsWith(fixId) && created ?
      { ...fixTask, ...linked, defect: active } : url.includes("?id=") ? failed : { ...mr, ...linked, ...review,
        merge: merged.merge, testStatus: "DEFECT", testUpdatedAt: report.recordedAt, defect }] });
  });
  render(<LocaleProvider><DevelopmentTasks {...props} /></LocaleProvider>);
  fireEvent.click(await screen.findByText(draft.title));
  const title = await screen.findByRole("textbox");
  expect(button("request-testing")).toBeNull();
  fireEvent.change(title, { target: { value: draft.title } });
  await press("create-repair");
  await waitFor(() => expect(button("start-development")).toBeTruthy());
  expect(document.querySelector('[data-task-detail="' + fixId + '"]')).toBeTruthy();
  expect(screen.getByText(report.note)).toBeTruthy();
  expect(button("create-repair")).toBeNull();
});

it.each([{ defect: undefined }, { defect: { ...defect, status: "CLOSED" } }, { defect: { ...active, taskId: id } },
  { tests: { ...failed.tests, events: [sent, { ...report, severity: "UNKNOWN" }] } },
  { tests: { ...failed.tests, events: [sent, report, { ...sent, expectedVersion: 2, recordedAt: report.recordedAt }] } }])(
  "rejects inconsistent defect evidence %j", async change => {
    vi.stubGlobal("fetch", async () => Response.json({ ...page, items: [{ ...failed, ...change }] }));
    const api = developmentTasks("tenant", "shop", "user", "test", installedRoutes);
    await expect(api.read(new AbortController().signal, id)).rejects.toMatchObject({ status: 409 });
  });

it("refuses to open a repair receipt for a different failed merge", async () => {
  vi.stubGlobal("fetch", async () => Response.json({ ...fixTask, repair: { ...repair, failedCommit: "7".repeat(40) } }));
  const api = developmentTasks("tenant", "shop", "user", "test", installedRoutes);
  await expect(api.change(new AbortController().signal, { action: "CREATE", title: draft.title, ...shipping, expectedPlanVersion: 2,
    fixFor: id, returnVersion: 2, failedCommit: request.mergeCommit }, "key")).rejects.toMatchObject({ status: 409 });
});

it("keeps personal assignments apart from the planner's own queue and reports only visible task outcomes", async () => {
  const delegated = { ...draft, ...linked, ownerId: "member", assignedBy: "user" };
  vi.stubGlobal("fetch", async () => Response.json({ ...page, plan: scheduled, canPlan: true,
    assigneeIds: ["user", "member"], items: [delegated] }));
  const view = render(<LocaleProvider><DevelopmentTasks {...props} view="my-tasks" /></LocaleProvider>);
  await waitFor(() => expect(button("create-task")).toBeTruthy());
  expect(document.querySelector("[data-development-task]")).toBeNull();
  view.rerender(<LocaleProvider><DevelopmentTasks {...props} view="project-progress" /></LocaleProvider>);
  expect(document.querySelector("[data-progress-counts]")?.textContent).toMatch(/1.*0.*0.*0/);
  view.rerender(<LocaleProvider><DevelopmentTasks {...props} view="iterations" /></LocaleProvider>);
  const period = document.querySelector("[data-period]")!;
  expect(period.textContent).toContain(iteration.startDate);
  fireEvent.click(period);
  expect(period.getAttribute("aria-pressed")).toBe("true");
  expect(document.querySelector("[data-development-task]")).toBeTruthy();
});

it("opens the authorized instance from the MR queue and passes its exact run to the log reader", async () => {
  vi.stubGlobal("fetch", async (url: string) => Response.json({ ...page, items: [url.includes("?id=") ? done : mr] }));
  const onRun = vi.fn();
  render(<LocaleProvider><DevelopmentTasks {...props} view="workflow-runs" onRun={onRun} /></LocaleProvider>);
  fireEvent.click(await screen.findByText(draft.title));
  await waitFor(() => expect(document.querySelector("[data-task-log=unit]")).toBeTruthy());
  fireEvent.click(document.querySelector("[data-task-log=unit]")!);
  expect(onRun).toHaveBeenCalledWith(check.pipelineId, check.runId, id);
});

const site = { repositoryBindingId: "repo", bindingDigest: digest, repositoryPath: "shop/app", origin: "https://git.example.com" };

const gitLabReview = { scope: page.scope, projectId: "shop", ownerId: "user", id, bindingId: "repo",
  bindingDigest: digest, sourceDigest: digest, workflowDigest: digest, headCommit: mr.headCommit, mergeRequest: 17,
  checkedAt: "2027-01-02T05:21:00Z", state: "DRAFT", mergeCheck: "DRAFT" };

it("separates provider state from the frozen workflow and discards each previous observation on refresh", async () => {
  let answer = () => Response.json(gitLabReview);
  const read = vi.fn(async () => answer());
  vi.stubGlobal("fetch", async (url: string) => url.endsWith("?review=" + id) ? read() :
    Response.json({ ...page, gitLab: site, items: [done] }));
  render(<LocaleProvider><DevelopmentTasks {...props} resumeTask={id} /></LocaleProvider>);
  const state = () => document.querySelector("[data-task-review]")?.getAttribute("data-task-review");
  await waitFor(() => expect(state()).toBe("DRAFT"));
  expect(read).toHaveBeenCalledTimes(1);
  const check = () => document.querySelector<HTMLElement>("[data-merge-check]")?.dataset.mergeCheck;
  expect(check()).toBe("DRAFT");
  for (const [value, mergeCheck] of [["OPEN", "APPROVAL"], ["DRAFT", "CONFLICT"], ["OPEN", "CI_RUNNING"],
    ["OPEN", "NO_BLOCK_REPORTED"], ["DRAFT_UNKNOWN", "UNKNOWN"], ["CLOSED"], ["HEAD_CHANGED"], ["MERGED"]]) {
    answer = () => Response.json({ ...gitLabReview, state: value, mergeCheck });
    await press("refresh-mr");
    expect(state()).toBe("loading");
    expect(check()).toBeUndefined();
    await waitFor(() => expect(state()).toBe(value));
    expect(check()).toBe(mergeCheck);
    expect(document.querySelector("[data-task-merge]")).toBeNull();
    expect(document.querySelector("[data-task-workflow=SUCCEEDED]")).toBeTruthy();
  }
  answer = () => new Response(null, { status: 503 });
  await press("refresh-mr");
  await waitFor(() => expect(state()).toBe("unavailable"));
  expect(document.querySelector("[data-task-log=unit]")).toBeTruthy();
  answer = () => new Response(null, { status: 403 });
  await press("refresh-mr");
  await waitFor(() => expect(document.querySelector("[data-task-detail]")).toBeNull());
  expect(document.querySelector("[data-gitlab-link]")).toBeNull();
});

it("does not expose a late GitLab review after going back or a current status inside historical playback", async () => {
  let finish!: (response: Response) => void;
  let signal: AbortSignal | undefined;
  const read = vi.fn((req: RequestInit) => {
    signal = req.signal ?? undefined;
    return new Promise<Response>(resolve => { finish = resolve; });
  });
  vi.stubGlobal("fetch", async (url: string, req: RequestInit) => url.endsWith("?review=" + id) ? read(req) :
    Response.json({ ...page, gitLab: site, items: [url.includes("?id=") ? done : mr] }));
  render(<LocaleProvider><DevelopmentTasks {...props} /></LocaleProvider>);
  fireEvent.click(await screen.findByText(draft.title));
  await waitFor(() => expect(read).toHaveBeenCalledTimes(1));
  await act(async () => finish(Response.json(gitLabReview)));
  await waitFor(() => expect(document.querySelector("[data-task-review=DRAFT]")).toBeTruthy());
  await press("workflow-playback");
  expect(document.querySelector("[data-task-review]")).toBeNull();
  await press("workflow-playback");
  await waitFor(() => expect(read).toHaveBeenCalledTimes(2));
  await press("back");
  expect(signal?.aborted).toBe(true);
  await act(async () => finish(Response.json(gitLabReview)));
  await waitFor(() => expect(document.querySelector("[data-development-task]")).toBeTruthy());
  expect(document.querySelector("[data-task-review]")).toBeNull();
});

it("rejects raw provider text, missing evidence and merge checks inconsistent with the MR state", async () => {
  const api = developmentTasks(props.tenant, page.projectId, page.ownerId, props.credential, props.routes);
  for (const [state, mergeCheck] of [["OPEN", "reviewer@example.test"], ["OPEN", "DRAFT"], ["OPEN"],
    ["DRAFT", "NO_BLOCK_REPORTED"], ["DRAFT_UNKNOWN", "NO_BLOCK_REPORTED"], ["OPEN", null],
    ["CLOSED", "CI_RUNNING"], ["HEAD_CHANGED", "APPROVAL"], ["MERGED", "NO_BLOCK_REPORTED"]]) {
    vi.stubGlobal("fetch", async () => Response.json({ ...gitLabReview, state, mergeCheck }));
    await expect(api.review(new AbortController().signal, page.ownerId, done)).rejects.toMatchObject({ status: 409 });
  }
});

it("only presents the current provider hint and never upgrades it to a merge or a Matrix check", async () => {
  let mergeCheck = "APPROVAL";
  vi.stubGlobal("fetch", async (url: string) => url.endsWith("?review=" + id) ?
    Response.json({ ...gitLabReview, state: "OPEN", mergeCheck }) : Response.json({ ...page, gitLab: site, items: [done] }));
  render(<LocaleProvider><DevelopmentTasks {...props} resumeTask={id} /></LocaleProvider>);
  for (const code of ["APPROVAL", "CHANGES_REQUESTED", "DISCUSSIONS", "SECURITY", "CONFLICT", "REBASE", "CI_REQUIRED",
    "CI_RUNNING", "STATUS_CHECKS", "DEPENDENCY", "ISSUE_LINK", "TITLE", "LOCKED", "SCHEDULE", "SOURCE",
    "CHECKING", "UNKNOWN", "NO_BLOCK_REPORTED"]) {
    if (code !== "APPROVAL") {
      mergeCheck = code;
      await press("refresh-mr");
    }
    await waitFor(() => expect(document.querySelector("[data-merge-check=" + code + "]")).toBeTruthy());
    const message = document.querySelector("[data-merge-check]")!.textContent!;
    expect(message).not.toMatch(/DevelopmentTasks|review\.check/);
    expect(message.length).toBeGreaterThan(5);
    expect(document.querySelector("[data-task-merge]")).toBeNull();
    expect(document.querySelector("[data-task-workflow=SUCCEEDED]")).toBeTruthy();
  }
});

it("rejects another viewer, source, workflow, task or MR in a review observation", async () => {
  const api = developmentTasks(props.tenant, page.projectId, page.ownerId, props.credential, props.routes);
  const signal = new AbortController().signal;
  const other = "sha256:" + "d".repeat(64);
  for (const mismatch of [{ scope: { tenantId: "other" } }, { projectId: "other" }, { ownerId: "peer" },
    { id: id.replaceAll("4", "5") }, { bindingId: "other" }, { bindingDigest: other }, { sourceDigest: other },
    { workflowDigest: other }, { mergeRequest: 18 }, { headCommit: started.baseCommit }, { state: "APPROVED" }, { checkedAt: "today" }]) {
    vi.stubGlobal("fetch", async () => Response.json({ ...gitLabReview, ...mismatch }));
    await expect(api.review(signal, page.ownerId, done)).rejects.toMatchObject({ status: 409 });
  }
});

it("finds task MRs by exact number or verified link without matching a branch, longer MR or title", async () => {
  const other = id.replaceAll("4", "6");
  const longer = { ...mr, id: other, title: "Follow !17", mergeRequest: 170, sourceBranch: "feat/devops-candidates/" + other };
  const api = vi.fn(async (url: string) => url.endsWith("?review=" + id) ? Response.json(gitLabReview) :
    Response.json({ ...page, gitLab: site, items: url.includes("?id=") ? [done] : [mr, longer] }));
  vi.stubGlobal("fetch", api);
  const onMR = vi.fn();
  render(<LocaleProvider><DevelopmentTasks {...props} onMR={onMR} /></LocaleProvider>);
  await screen.findByText(draft.title);
  fireEvent.click(document.querySelector("[data-search-toggle=task-search]")!);
  const input = document.querySelector<HTMLInputElement>("[name=task-search]")!;
  const visible = () => Array.from(document.querySelectorAll<HTMLElement>("[data-development-task]"), el => el.dataset.developmentTask);
  const find = (value: string) => fireEvent.change(input, { target: { value } });
  const paste = (value: string) => fireEvent.paste(input, { clipboardData: { getData: () => value } });
  for (const value of ["!17", "#17", "MR !17"]) {
    find(value);
    expect(visible()).toEqual([id]);
  }
  for (const value of ["!1", "!017", "#0", "!9007199254740992"]) {
    find(value);
    expect(visible()).toEqual([]);
  }
  find("feat/devops-candidates/");
  expect(visible()).toHaveLength(2);
  const href = site.origin + "/shop/app/-/merge_requests/17";
  for (const value of [href.replace("/shop/", "/other/"), href.replace("git.", "else."), href + "?token=private",
    href + "#fragment", href.replace("https://", "https://user:private@")]) {
    paste(value);
    expect(visible()).toEqual([]);
    expect(input.value).toBe("");
    expect(document.body.textContent).not.toContain("private");
  }
  paste(href + "/");
  expect(input.value).toBe("!17");
  expect(visible()).toEqual([id]);
  expect(api).toHaveBeenCalledTimes(1);
  fireEvent.click(screen.getByText(draft.title));
  await press("task-mr-checks");
  expect(onMR).toHaveBeenCalledWith(id, { binding: "repo", digest, number: 17, filter: "link" });
});

it("restores the MR check action only for a freshly authorized matching task", async () => {
  const resumeMR = { binding: "repo", digest, number: 17, filter: "link" } as const;
  let status = 200;
  const api = vi.fn(async (url: string) => url.endsWith("?review=" + id) ? Response.json(gitLabReview) :
    status === 403 ? new Response(null, { status }) : Response.json({ ...page, gitLab: status === 200 ? site : undefined, items: [done] }));
  vi.stubGlobal("fetch", api);
  render(<LocaleProvider><DevelopmentTasks {...props} resumeTask={id} resumeMR={resumeMR} onMR={vi.fn()} /></LocaleProvider>);
  await waitFor(() => expect(button("task-mr-checks")).toBe(document.activeElement));
  status = 409;
  await press("refresh-tasks");
  await waitFor(() => expect(document.querySelector("[data-task-detail]")).toBeNull());
  expect(button("task-mr-checks")).toBeNull();
  status = 403;
  await press("refresh-tasks");
  await waitFor(() => expect(api.mock.calls.filter(([url]) => url.endsWith("?id=" + id))).toHaveLength(3));
  expect(document.querySelector("[data-task-detail], [data-gitlab-link]")).toBeNull();
});

it("retains the return to a task only inside the same project and frozen MR scope", () => {
  const { result } = renderHook(() => useChangeNavigation(undefined, undefined, vi.fn()));
  const gitLab = { binding: "repo", digest };
  const task = { id, tab: "task-management", mr: { ...gitLab, number: 17 } };
  const location = projectChanges("shop");
  const filters = { ...location.filters, q: "!17", gitLab };
  expect(validTaskMR({ ...task.mr, number: 1.1 })).toBe(false);
  expect(validTaskMR({ ...task.mr, digest: "untrusted" })).toBe(false);
  for (const change of [{ project: "other" }, { filters: { ...filters, gitLab: undefined } },
    { filters: { ...filters, gitLab: { ...gitLab, binding: "else" } } },
    { filters: { ...filters, gitLab: { ...gitLab, digest: "sha256:" + "f".repeat(64) } } },
    { filters: { ...filters, q: "!170" } }]) {
    act(() => result.current.write({ tab: "project-changes", project: "shop", task }, false, { ...location, filters }));
    act(() => result.current.visit({ ...location, filters, selection: { pipelineId: "go", runId: check.runId } }));
    expect(result.current.position.task).toEqual(task);
    act(() => result.current.visit({ ...location, filters, ...change }));
    expect(result.current.position.task).toBeUndefined();
  }
});

it("opens the actual repository, MR and pinned head without navigating the task row or forwarding a referrer", async () => {
  const api = vi.fn(async (url: string) => url.endsWith("?review=" + id) ? Response.json(gitLabReview) :
    Response.json({ ...page, gitLab: site, items: [url.includes("?id=") ? done : mr] }));
  vi.stubGlobal("fetch", api);
  render(<LocaleProvider><DevelopmentTasks {...props} /></LocaleProvider>);
  const href = (kind: string) => document.querySelector<HTMLAnchorElement>('[data-gitlab-link="' + kind + '"]')!;
  await waitFor(() => expect(href("mr")).toBeTruthy());
  expect(href("mr").href).toBe(site.origin + "/shop/app/-/merge_requests/17");
  expect(href("mr").target).toBe("_blank");
  expect(href("mr").rel).toBe("noopener noreferrer");
  expect(href("mr").getAttribute("referrerpolicy")).toBe("no-referrer");
  href("mr").addEventListener("click", e => e.preventDefault());
  fireEvent.click(href("mr"));
  expect(api).toHaveBeenCalledTimes(1);
  fireEvent.click(screen.getByText(draft.title));
  await screen.findByText("unit");
  expect(href("repository").href).toBe(site.origin + "/shop/app");
  expect(href("commit").href).toBe(site.origin + "/shop/app/-/commit/" + done.headCommit);
  expect(href("branch").href).toBe(site.origin + "/shop/app/-/tree/" + done.sourceBranch);
  await waitFor(() => expect(document.querySelector("[data-task-review=DRAFT]")).toBeTruthy());
  expect(api).toHaveBeenCalledTimes(3);
});

it("restores only an authorized task and drops stale or untrusted destinations on refresh", async () => {
  const api = vi.fn(async (url: string) => {
    expect(url.endsWith("/development-tasks?id=" + id)).toBe(true);
    return Response.json({ ...page, gitLab: { ...site, bindingDigest: "sha256:" + "d".repeat(64) }, items: [done] });
  });
  vi.stubGlobal("fetch", api);
  render(<LocaleProvider><DevelopmentTasks {...props} resumeTask={id} /></LocaleProvider>);
  await screen.findByText("unit");
  expect(document.querySelector("[data-gitlab-link]")).toBeNull();
  expect(document.querySelector("[data-task-review]")).toBeNull();
  for (const origin of ["javascript:alert(1)", "http://git.example", "https://git.example.com@other.example", "https://git.example/path",
    "https://git.example?token=invalid", "https://git.example#ref", "https://localhost", "//git.example"]) {
    expect(gitLabURL({ ...site, origin }, "repo", { kind: "mr", iid: 17 })).toBeUndefined();
  }
  expect(gitLabURL(site, "other", { kind: "repository" })).toBeUndefined();
  expect(gitLabURL({ ...site, repositoryPath: "a/../b" }, "repo", { kind: "repository" })).toBeUndefined();
  expect(gitLabURL(site, "repo", { kind: "branch", ref: "../main" })).toBeUndefined();
  expect(gitLabURL(site, "repo", { kind: "mr", iid: Number.MAX_SAFE_INTEGER + 1 })).toBeUndefined();
  expect(gitLabURL(site, "repo", { kind: "commit", sha: "name" })).toBeUndefined();
});

const original = { id: "shipping", version: 1, title: linked.requirementTitle, state: "DRAFT" as const,
  release: "winter", plannedAt: draft.updatedAt, updatedAt: draft.updatedAt };
const requirement = { ...original, scope: page.scope, projectId: page.projectId, owner: "user", actor: "user",
  action: "SAVE", design: "Rules for first purchase", criteria: "At 50", changes: [], risk: "LOW" };
const linkButton = () => document.querySelector<HTMLButtonElement>("[data-task-requirement-link]");
const linkView = () => document.querySelector("[data-task-requirement]");

it("shows the scoped original requirement on demand and keeps latest separate on return to the task", async () => {
  const paths: string[] = [];
  vi.stubGlobal("fetch", async (path: string) => {
    paths.push(path);
    if (path.includes("/requirements/")) return Response.json(path.endsWith("?version=1") ? requirement :
      { ...requirement, version: 2, title: "Winter offer", criteria: "At 70" });
    return Response.json({ ...page, items: [{ ...draft, ...linked }] });
  });
  render(<LocaleProvider><DevelopmentTasks {...props} /></LocaleProvider>);
  await screen.findByText(linked.requirementTitle);
  expect(paths.some(s => s.includes("/requirements/"))).toBe(false);
  fireEvent.click(linkButton()!);
  await screen.findByText(requirement.criteria);
  expect(paths.at(-1)).toMatch(/requirements\/shipping\?version=1$/);
  expect(linkView()?.querySelector("form")).toBeNull();
  await press("switch-requirement");
  expect(screen.queryByText(requirement.criteria)).toBeNull();
  await screen.findByText("At 70");
  expect(paths.at(-1)).toMatch(/requirements\/shipping$/);
  await press("back-task");
  await waitFor(() => expect(linkButton()).toBeTruthy());
  await waitFor(() => expect(document.activeElement).toBe(linkButton()));
  expect(screen.queryByText("Winter offer")).toBeNull();
  fireEvent.click(screen.getByText(draft.title));
  await waitFor(() => expect(document.querySelector("[data-task-detail]")).toBeTruthy());
  fireEvent.click(linkButton()!);
  await screen.findByText(requirement.criteria);
  await press("back-task");
  await waitFor(() => expect(document.querySelector("[data-task-detail]")).toBeTruthy());
  expect(linkButton()?.textContent).toContain("v1");
});

it.each([undefined, "", "x".repeat(121), " padded "])("rejects a linked task with an invalid revision title %j", async requirementTitle => {
  vi.stubGlobal("fetch", async () => Response.json({ ...page, items: [{ ...draft, ...linked, requirementTitle }] }));
  await expect(developmentTasks("tenant", "shop", "user", "test", installedRoutes)
    .read(new AbortController().signal)).rejects.toMatchObject({ status: 409 });
});

it.each([
  { ...draft, ...linked, latestRequirementVersion: undefined }, { ...draft, ...linked, requirementVersion: 3 },
  { ...draft, latestRequirementVersion: 1 }, { ...draft, requirementTitle: "Orphan title" }
])("refuses inconsistent linked revision metadata %#", async row => {
  vi.stubGlobal("fetch", async () => Response.json({ ...page, items: [row] }));
  await expect(developmentTasks("tenant", "shop", "user", "test", installedRoutes)
    .read(new AbortController().signal)).rejects.toMatchObject({ status: 409 });
});

it.each([403, 404, "another title", "wrong scope", "older head"])("discards invalid or revoked requirement data %s", async failure => {
  vi.stubGlobal("fetch", async (path: string) => {
    if (!path.includes("/requirements/")) return Response.json({ ...page, items: [{ ...draft, ...linked }] });
    if (path.endsWith("?version=1")) return Response.json(failure === "another title" ? { ...requirement, title: "Other" } : requirement);
    if (typeof failure === "number") return new Response(null, { status: failure });
    return Response.json(failure === "wrong scope" ? { ...requirement, version: 2, projectId: "elsewhere" } : requirement);
  });
  render(<LocaleProvider><DevelopmentTasks {...props} /></LocaleProvider>);
  await screen.findByText(linked.requirementTitle);
  fireEvent.click(linkButton()!);
  if (failure !== "another title") {
    await screen.findByText(requirement.criteria);
    await press("switch-requirement");
  }
  await screen.findByRole("alert");
  expect(screen.queryByText(requirement.criteria)).toBeNull();
  if (failure === 403) expect(screen.queryByText(linked.requirementTitle)).toBeNull();
});

const archived = { ...observed, runId: check.runId, changeNumber: 17, headCommit: mr.headCommit!,
  updatedAt: observed.completedAt, history: [], stages: stages.map(key => ({ key, state: "WAITING" })) };
const runEvidence = { scope: page.scope, projectId: page.projectId, pipelineId: check.pipelineId,
  repositoryBindingId: mr.bindingId, inputDigest: digest, flow: archived };
const linkedInvocation = { id, title: done.title, nodeId: check.nodeId, instanceId: trace.start.id };
const changeRow = { ...archived, pipelineId: check.pipelineId, repositoryBindingId: mr.bindingId, inputDigest: digest };
it("keeps task return visible beside a pinned MR without opening search, and clears both binding and MR together", async () => {
  const visit = vi.fn(), onBack = vi.fn();
  const location = projectChanges(page.projectId);
  const filters = { ...location.filters, q: "!17", gitLab: { binding: mr.bindingId, digest } };
  const api = vi.fn(async () => Response.json({ scope: page.scope, projectId: page.projectId, changeNumber: 17, bindingDigest: digest, items: [] }));
  vi.stubGlobal("fetch", api);
  render(<LocaleProvider><ProjectChanges {...props} view="project-changes" location={{ ...location, filters }} fromTaskMR
    directory={{ projects: [props.project], connections: [], pipelines: [] }} onRelated={vi.fn()} visit={visit} onBack={onBack} /></LocaleProvider>);
  await waitFor(() => expect(document.querySelector("[data-task-mr-scope]")).toBeTruthy());
  expect(document.querySelector("[data-expandable-search=flow-search]")).toBeNull();
  expect(button("clear-repository")?.textContent).toContain("!17");
  await press("back");
  expect(onBack).toHaveBeenCalledOnce();
  await press("clear-repository");
  const next = visit.mock.calls.at(-1)![0];
  expect(next.filters.q).toBe("");
  expect(next.filters.gitLab).toBeUndefined();
  expect(next.filters.repositoryBindingId).toBeUndefined();
  expect(next.selection).toBeUndefined();
});

function ChangeHistory() {
  const [location, update] = useState<ChangeLocation>({ ...projectChanges(page.projectId),
    filters: { q: "17", pipelineId: "go", repositoryBindingId: mr.bindingId, status: "SUCCEEDED" } });
  return <ProjectChanges {...props} view="project-changes" location={location}
    directory={{ projects: [props.project], connections: [], pipelines: [] }} onRelated={() => {}}
    visit={next => { if (next) update(next); }} />;
}

function instanceVisit() {
  const row = { instanceId: trace.start.id, workflowId: done.workflowId, name: page.workflowName, version: trace.version,
    revision: trace.start.revision, digest, startedAt: trace.start.at, origin: "MERGE_REQUEST", state: done.workflowState,
    eventCount: trace.events.length, repositoryBindingId: done.bindingId, repositoryBindingDigest: digest,
    mergeRequest: done.mergeRequest, headCommit: done.headCommit, trustedBaseCommit: done.baseCommit };
  const list = { scope: page.scope, projectId: page.projectId, items: [row] };
  const playback = { instanceId: trace.start.id, graph: trace.graph, targets: trace.start.targets, events: trace.events };
  const task = { id, title: done.title, instanceId: trace.start.id };
  const control = { hint: task as unknown, source: done, denied: false };
  const read = vi.fn(async (url: string, init: RequestInit) => {
    if (init.method && init.method !== "GET") throw new Error("unexpected write");
    if (url.endsWith("/workflow-instances")) return Response.json(list);
    if (url.endsWith("/workflow-instances?id=" + row.instanceId)) return Response.json({ ...list, playback, task: control.hint });
    if (url.endsWith("/development-tasks?id=" + id)) return control.denied ? new Response(null, { status: 403 }) :
      Response.json({ ...page, items: [control.source] });
    throw new Error("unexpected read");
  });
  vi.stubGlobal("fetch", read);
  render(<LocaleProvider><WorkflowInstances {...props} /></LocaleProvider>);
  return { read, task, control };
}

it("visits the exact task from the latest instance and rechecks its grants on every return", async () => {
  const { read, control } = instanceVisit();
  await press("open-instance");
  await waitFor(() => expect(button("open-instance-task")?.textContent).toContain(done.title));
  fireEvent.click(document.querySelector("[data-workflow-step='0']")!);
  expect(button("open-instance-task")).toBeNull();
  expect(document.body.textContent).not.toContain(done.title);
  fireEvent.click(document.querySelector("[data-workflow-step='2']")!);
  expect(read.mock.calls.some(([url]) => url.includes("development-tasks"))).toBe(false);
  await press("open-instance-task");
  await waitFor(() => expect(document.querySelector("[data-task-detail] [data-task-check=unit]")).toBeTruthy());
  expect(document.querySelector("[data-instance-detail]")).toBeNull();
  await press("back");
  await waitFor(() => expect(button("open-instance-task")).toBe(document.activeElement));
  control.denied = true;
  await press("open-instance-task");
  await waitFor(() => expect(document.querySelector('[role="alert"]')).toBeTruthy());
  expect(document.querySelector("[data-task-detail],[data-instance-detail]")).toBeNull();
  expect(document.body.textContent).not.toContain(done.title);
  control.hint = undefined;
  await press("back");
  await waitFor(() => expect(document.querySelector("[data-instance-detail]")).toBeTruthy());
  expect(button("open-instance-task")).toBeNull();
  expect(read.mock.calls.filter(([path]) => path.includes("workflow-instances?id="))).toHaveLength(3);
  expect(read.mock.calls.every(([, init]) => !init.method || init.method === "GET")).toBe(true);
});

it("drops cross-instance and invalid assignment hints without losing the workflow graph", async () => {
  const { task, control } = instanceVisit();
  control.hint = { ...task, instanceId: "instance-" + "b".repeat(64) };
  await press("open-instance");
  await waitFor(() => expect(document.querySelector("[data-instance-detail]")).toBeTruthy());
  expect(button("open-instance-task")).toBeNull();
  control.hint = { ...task, requirement: { id: "address", title: "Address", version: 2, latestVersion: 1 } };
  await press("refresh-instances");
  await waitFor(() => expect(document.querySelector("[data-instance-detail]")).toBeTruthy());
  expect(button("open-instance-task")).toBeNull();
});

it.each(["revision", "invocation", "requirement"] as const)("rejects a changed %s before disclosing a linked task", async key => {
  const { task, control } = instanceVisit();
  if (key === "requirement") control.hint = { ...task, requirement: { id: "address", title: "Address", version: 1, latestVersion: 2 } };
  if (key === "revision") control.source = { ...done, workflowTrace: { ...trace, start: { ...trace.start, revision: 4 } } };
  if (key === "invocation") {
    const runId = "pipeline-run-" + "8".repeat(48);
    control.source = { ...done, runs: [{ ...check, runId }], workflowTrace: { ...trace, events: trace.events.map(e => ({ ...e, runId })) } };
  }
  await press("open-instance");
  await press("open-instance-task");
  await waitFor(() => expect(document.querySelector('[role="alert"]')).toBeTruthy());
  expect(document.querySelector("[data-task-detail],[data-instance-detail]")).toBeNull();
  expect(document.body.textContent).not.toContain(done.title);
});

it("opens the invoking node from a change and restores the selected run with fresh grants", async () => {
  const reads: string[] = [];
  let revoked = false;
  vi.stubGlobal("fetch", async (path: string) => {
    reads.push(path);
    if (path.includes("/changes?")) return Response.json({ scope: page.scope, projectId: page.projectId, items: [changeRow] });
    if (path.includes("/changes/")) return Response.json({ ...runEvidence, task: revoked ? undefined : linkedInvocation });
    if (path.endsWith("/development-tasks?id=" + id)) return Response.json({ ...page, items: [done] });
    throw new Error("unexpected read");
  });
  render(<LocaleProvider><ChangeHistory /></LocaleProvider>);
  await press("open-run-task");
  await waitFor(() => expect(document.querySelector("[data-workflow-playback]")).toBeTruthy());
  expect(document.querySelector("[data-task-check=unit]")).toBeTruthy();
  expect(document.querySelector("[data-task-log=unit]")).toBeTruthy();
  revoked = true;
  await press("back");
  const selector = '[data-run-id="' + check.runId + '"][aria-pressed="true"]';
  await waitFor(() => expect(document.querySelector(selector)).toBeTruthy());
  await waitFor(() => expect(reads.filter(p => p.includes("/changes/"))).toHaveLength(2));
  expect(document.activeElement).toBe(document.querySelector(selector));
  expect(button("open-run-task")).toBeNull();
  expect(screen.queryByText(done.title)).toBeNull();
  const lists = reads.filter(p => p.includes("/changes?"));
  expect(lists).toHaveLength(2);
  expect(lists[1]).toBe(lists[0]);
  expect(lists[0]).toContain("repositoryBindingId=repo");
});

it.each([{ nodeId: "other" }, { instanceId: "instance-" + "8".repeat(64) }, { inputDigest: "sha256:" + "2".repeat(64) },
  { runId: "pipeline-run-" + "6".repeat(48) }, { pipelineId: "different" }])("withholds task evidence on a mismatched invocation %j", async mismatch => {
  vi.stubGlobal("fetch", async () => Response.json({ ...page, items: [done] }));
  render(<LocaleProvider><DevelopmentTasks {...props} resumeTask={id}
    fromRun={{ ...linkedInvocation, inputDigest: digest, pipelineId: check.pipelineId, runId: check.runId, ...mismatch }} /></LocaleProvider>);
  await screen.findByRole("alert");
  expect(document.querySelector("[data-task-detail]")).toBeNull();
  expect(screen.queryByText(done.title)).toBeNull();
});

it("rejects a cross-repository list and discards a malformed link without losing a valid change", async () => {
  const read = vi.fn().mockResolvedValueOnce(Response.json({ scope: page.scope, projectId: page.projectId, items: [changeRow] }))
    .mockResolvedValueOnce(Response.json({ ...runEvidence, task: { ...linkedInvocation, id: "bad" } }));
  vi.stubGlobal("fetch", read);
  const api = deliveryClient(props.tenant, props.credential, props.routes);
  const signal = new AbortController().signal;
  await expect(api.changes("shop", { q: "", status: "", pipelineId: "", repositoryBindingId: "rep" }, undefined, signal)).rejects.toBeTruthy();
  expect((await api.change("shop", changeRow, signal)).task).toBeUndefined();
});

const rerun = { ...observed, runId: "pipeline-run-" + "1".repeat(48), replayOfRunId: check.runId,
  startedAt: "2026-11-10T00:00:04.000002Z", completedAt: "2026-11-10T00:00:05Z" };
const earlier = { ...rerun, runId: "pipeline-run-2" + "1".repeat(47), startedAt: "2026-11-10T00:00:04.000001Z" };
const offered = { ...failedRun, runs: [{ ...failedRun.runs[0], replayVersion: 3 }] };
const accepted = {
  apiVersion: "devops.matrix.xiak.com/v1", kind: "PipelineRun", id: rerun.runId, scope: page.scope,
  projectId: mr.projectId, pipelineId: check.pipelineId, inputDigest: digest,
  createdAt: rerun.startedAt, updatedAt: rerun.startedAt,
  input: { repositoryBindingId: mr.bindingId, repositoryBindingDigest: mr.bindingDigest, change: trace.start.trigger.change,
    pipelineRevisionId: pin.id, pipelineRevisionDigest: digest },
  replay: { sourceRunId: check.runId, commandId: "operation-" + "3".repeat(64), requestedBy: { kind: "USER", id: page.ownerId } },
  status: { state: "QUEUED", stage: "RECEIVE", reason: "EVENT_ADMITTED", observedAt: rerun.startedAt, resourceVersion: 1 }
};
const offerButton = () => document.querySelector<HTMLButtonElement>("[data-rerun-check]");
const confirmRerun = () => document.querySelector<HTMLButtonElement>('[data-confirm="rerun-check"]');
const receipt = () => document.querySelector("[data-replay-receipt]");

async function openRerun() {
  render(<LocaleProvider><DevelopmentTasks {...props} /></LocaleProvider>);
  fireEvent.click(await screen.findByText(mr.title));
  await waitFor(() => expect(offerButton()).toBeTruthy());
  fireEvent.click(offerButton()!);
  const dialog = await screen.findByRole("dialog");
  expect(dialog.textContent).toContain(mr.repositoryPath);
  expect(dialog.textContent).toContain("!17");
  expect(dialog.textContent).toContain(mr.headCommit);
  expect(dialog.textContent).toContain("v5");
  expect(dialog.textContent).toContain(check.runId);
}
it("confirms a single original invocation, retries a lost response with the same key and reads the authorized new run", async () => {
  const sent: RequestInit[] = [];
  let reads = 0;
  vi.stubGlobal("fetch", async (path: string, req: RequestInit) => {
    if (req.method === "POST") {
      expect(path).toBe(installedRoutes.devops + "runs/" + check.runId + "/replay");
      sent.push(req);
      if (sent.length === 1) throw new Error("lost response");
      return Response.json(accepted, { status: 201 });
    }
    if (path.includes("?id=")) reads++;
    return Response.json({ ...page, items: [!path.includes("?id=") ? mr : sent.length < 2 ? offered :
      { ...offered, runs: [{ ...offered.runs[0], replays: [rerun] }] }] });
  });
  await openRerun();
  expect(sent).toHaveLength(0);
  const confirm = confirmRerun()!;
  fireEvent.click(confirm);
  fireEvent.click(confirm);
  await screen.findByRole("alert");
  expect(sent).toHaveLength(1);
  expect(reads).toBe(2);
  expect(sent[0]!.body).toBeUndefined();
  const headers = new Headers(sent[0]!.headers);
  expect(headers.get("if-match")).toBe('"3"');
  expect(headers.get("idempotency-key")).toMatch(/^console-[0-9a-f]{32}$/);
  const cancel = document.querySelector<HTMLButtonElement>("[data-cancel-rerun]")!;
  fireEvent.click(cancel);
  await waitFor(() => expect(confirmRerun()).toBeNull());
  fireEvent.click(offerButton()!);
  fireEvent.click(confirmRerun()!);
  await waitFor(() => expect(receipt()?.getAttribute("data-replay-receipt")).toBe(rerun.runId));
  expect(sent).toHaveLength(2);
  expect(new Headers(sent[1]!.headers).get("idempotency-key")).toBe(headers.get("idempotency-key"));
  expect(reads).toBe(4);
  expect(document.querySelector("[data-task-replay]")?.getAttribute("data-task-replay")).toBe(rerun.runId);
  expect(document.querySelector("[data-task-workflow=FAILED]")).toBeTruthy();
  await waitFor(() => expect(document.activeElement).toBe(receipt()));
  await press("workflow-playback");
  expect(receipt()).toBeNull();
  expect(offerButton()).toBeNull();
});

it("only shows the queue receipt if no run read has been granted, with no automatic log read", async () => {
  const paths: string[] = [];
  vi.stubGlobal("fetch", async (path: string, req: RequestInit) => {
    paths.push(path);
    if (req.method === "POST") return Response.json(accepted, { status: 201 });
    return Response.json({ ...page, items: [path.includes("?id=") ? offered : mr] });
  });
  await openRerun();
  fireEvent.click(confirmRerun()!);
  await waitFor(() => expect(receipt()?.textContent).toContain(rerun.runId));
  expect(document.querySelector("[data-task-replay]")).toBeNull();
  expect(document.querySelector("[data-replay-log]")).toBeNull();
  expect(paths.filter(p => p.includes("runs/"))).toEqual([installedRoutes.devops + "runs/" + check.runId + "/replay"]);
});

it.each(["withdrawn", "stale", "changed", "unauthorized", "conflict"])("invalidates the selection after %s before accepting a rerun", async scenario => {
  let looked = false, posts = 0;
  vi.stubGlobal("fetch", async (path: string, req: RequestInit) => {
    if (req.method === "POST") {
      posts++;
      return Response.json({}, { status: scenario === "conflict" ? 412 : 403 });
    }
    if (!path.includes("?id=")) return Response.json({ ...page, items: [mr] });
    const next = looked;
    looked = true;
    if (next && scenario === "withdrawn") return Response.json({ ...page, items: [failedRun] });
    if (next && scenario === "stale") return Response.json({ ...page, items: [{ ...offered,
      runs: [{ ...offered.runs[0], replayVersion: 4 }] }] });
    if (next && scenario === "changed") return Response.json({ ...page, items: [{ ...offered,
      sourceDigest: "sha256:" + "3".repeat(64) }] });
    return Response.json({ ...page, items: [offered] });
  });
  await openRerun();
  fireEvent.click(confirmRerun()!);
  await waitFor(() => expect(document.querySelector("[data-task-detail]")).toBeNull());
  expect(posts).toBe(["conflict", "unauthorized"].includes(scenario) ? 1 : 0);
  expect(offerButton()).toBeNull();
  expect(receipt()).toBeNull();
});

it.each([
  { id: check.runId }, { projectId: "other" }, { pipelineId: "other" },
  { replay: { ...accepted.replay, sourceRunId: earlier.runId } },
  { replay: { ...accepted.replay, requestedBy: { kind: "USER", id: "other" } } },
  { inputDigest: "sha256:" + "3".repeat(64) },
  { input: { ...accepted.input, pipelineRevisionId: "go-6" } },
  { input: { ...accepted.input, change: { ...accepted.input.change, number: 19 } } },
  { status: { ...accepted.status, state: "SUCCEEDED" } },
  { createdAt: observed.completedAt, updatedAt: observed.completedAt, status: { ...accepted.status, observedAt: observed.completedAt } }
])("rejects changed replay receipts %#", async change => {
  const api = developmentTasks("tenant", "shop", "user", "test", installedRoutes);
  vi.stubGlobal("fetch", async (_: string, req: RequestInit) => req.method === "POST" ?
    Response.json({ ...accepted, ...change }, { status: 201 }) : Response.json({ ...page, items: [offered] }));
  const signal = new AbortController().signal;
  const task = (await api.read(signal, id)).items[0]!;
  await expect(api.rerun(signal, task, check.runId, "user", "replay-key")).rejects.toThrow();
});

it.each([0, -1, 1.2, "3", null, 9007199254740992])("rejects invalid replay versions %#", async replayVersion => {
  vi.stubGlobal("fetch", async () => Response.json({ ...page, items: [{ ...offered, runs: [{ ...offered.runs[0], replayVersion }] }] }));
  await expect(developmentTasks("tenant", "shop", "user", "test", installedRoutes)
    .read(new AbortController().signal, id)).rejects.toThrow();
});

const replayedTask = { ...failedRun, runs: [{ ...failedRun.runs[0], replays: [rerun, earlier] }] };
const replayArchive = { ...runEvidence, flow: { ...archived, ...rerun, updatedAt: rerun.completedAt } };

it("opens only the direct rerun log, retains the original failure and excludes manual activity from playback", async () => {
  const reads: string[] = [];
  const onRun = vi.fn();
  vi.stubGlobal("fetch", async (path: string) => {
    if (path.includes("/changes/")) return Response.json(replayArchive);
    if (path.includes("/logs?")) {
      reads.push(path);
      return Response.json({ apiVersion: "devops.matrix.xiak.com/v1", kind: "PipelineRunLogPage", runId: rerun.runId,
        afterSequence: 0, nextSequence: 1, readAt: rerun.completedAt, truncated: false, hasMore: false,
        chunks: [{ sequence: 1, step: { ordinal: 1, kind: "GO_TEST" }, content: "Manual output", expiresAt: "2027-03-03T00:00:00Z" }] });
    }
    if (path.includes("?checks=")) return Response.json({ ...page, items: [] });
    return Response.json({ ...page, items: [path.includes("?id=") ? replayedTask : mr] });
  });
  render(<LocaleProvider><DevelopmentTasks {...props} onRun={onRun} /></LocaleProvider>);
  fireEvent.click(await screen.findByText(mr.title));
  const rows = () => Array.from(document.querySelectorAll<HTMLElement>("[data-task-replay]"));
  await waitFor(() => expect(rows()).toHaveLength(2));
  expect(rows().map(el => el.dataset.taskReplay)).toEqual([rerun.runId, earlier.runId]);
  expect(new Set(rows().map(el => el.querySelector("code")?.textContent)).size).toBe(2);
  expect(new Set(rows().map(el => el.querySelector("button")?.getAttribute("aria-label"))).size).toBe(2);
  expect(document.querySelector("[data-task-workflow=FAILED] [data-check-issue=SOURCE_UNAVAILABLE]")).toBeTruthy();
  await press("workflow-playback");
  expect(rows()).toHaveLength(0);
  await press("workflow-playback");
  fireEvent.click(document.querySelector('[data-replay-log="' + rerun.runId + '"]')!);
  await screen.findByText(/Manual output/);
  expect(onRun).not.toHaveBeenCalled();
  expect(reads).toHaveLength(1);
  expect(reads[0]).toContain("/runs/" + rerun.runId + "/logs?");
  await press("back-task");
  await waitFor(() => expect(document.activeElement?.getAttribute("data-replay-log")).toBe(rerun.runId));
  expect(screen.queryByText(/Manual output/)).toBeNull();
  expect(document.querySelector("[data-task-workflow=FAILED]")).toBeTruthy();
});

it.each([
  { replays: [rerun, rerun] }, { replays: [earlier, rerun] }, { replays: [{ ...rerun, runId: check.runId }] },
  { replays: [{ ...rerun, replayOfRunId: earlier.runId }] }, { replays: [{ ...rerun, revisionDigest: "sha256:" + "a".repeat(64) }] },
  { replays: [{ ...rerun, inputDigest: "sha256:" + "a".repeat(64) }] }, { replays: [{ ...rerun, startedAt: observed.completedAt }] },
  { replays: [{ ...rerun, checkState: "FAILED" }] }, { replays: [{ ...rerun, checkState: "VERIFYING" }] },
  { replays: [rerun], check: { ...observed, completedAt: undefined, checkState: "VERIFYING" }, state: "RUNNING" },
  { replays: [] }, { replays: null }, { replays: [1, 2, 3, 4].map((_, i) => ({ ...rerun, runId: "pipeline-run-" + (5 - i).toString().repeat(48) })) }
])("rejects untrusted task replay evidence %#", async change => {
  vi.stubGlobal("fetch", async () => Response.json({ ...page, items: [{ ...done, runs: [{ ...check, ...change }] }] }));
  await expect(developmentTasks("tenant", "shop", "user", "test", installedRoutes)
    .read(new AbortController().signal, id)).rejects.toMatchObject({ status: 409 });
});

it.each([{ replayOfRunId: undefined }, { replayOfRunId: earlier.runId }, { startedAt: earlier.startedAt }])(
  "checks rerun provenance and sub-millisecond start before loading logs %#", async change => {
    vi.stubGlobal("fetch", async () => Response.json({ ...replayArchive, flow: { ...replayArchive.flow, ...change } }));
    await expect(deliveryClient(props.tenant, props.credential, props.routes)
      .taskEvidence(page.projectId, { ...changeRow, ...rerun }, new AbortController().signal)).rejects.toMatchObject({ status: 409 });
  });

it("opens the original check log from a requirement's task, then restores the same task without another run", async () => {
  const reads: string[] = [];
  vi.stubGlobal("fetch", async (path: string) => {
    if (path.includes("/changes/")) return Response.json(runEvidence);
    if (path.includes("/logs?")) {
      reads.push(path);
      return Response.json({ apiVersion: "devops.matrix.xiak.com/v1", kind: "PipelineRunLogPage", runId: check.runId,
        afterSequence: 0, nextSequence: 1, readAt: observed.completedAt, truncated: false, hasMore: false,
        chunks: [{ sequence: 1, step: { ordinal: 1, kind: "GO_TEST" }, content: "From exact run", expiresAt: "2027-03-03T00:00:00Z" }] });
    }
    if (path.includes("?checks=")) return Response.json({ ...page, items: [] });
    return Response.json({ ...page, items: [{ ...(path.includes("?id=") ? done : mr), ...linked }] });
  });
  render(<LocaleProvider><DevelopmentTasks {...props} requirement={original} /></LocaleProvider>);
  fireEvent.click(await screen.findByText(mr.title));
  await waitFor(() => expect(document.querySelector("[data-task-log]")).toBeTruthy());
  fireEvent.click(document.querySelector("[data-task-log]")!);
  await screen.findByText(/From exact run/);
  expect(button("change-timing")).toBeTruthy();
  expect(reads).toHaveLength(1);
  expect(reads[0]).toContain("/runs/" + check.runId + "/logs?");
  await press("back-task");
  await waitFor(() => {
    const target = document.querySelector("[data-task-log]");
    expect(target).toBeTruthy();
    expect(document.activeElement).toBe(target);
    expect(screen.queryByText(/From exact run/)).toBeNull();
  });
});

it("does not expose another requirement's task after a refresh", async () => {
  vi.stubGlobal("fetch", async (path: string) => Response.json({ ...page,
    items: [{ ...draft, ...linked, requirementId: path.includes("?id=") ? "another" : "shipping" }] }));
  render(<LocaleProvider><DevelopmentTasks {...props} requirement={original} /></LocaleProvider>);
  fireEvent.click(await screen.findByText(draft.title));
  await screen.findByRole("alert");
  expect(document.querySelector("[data-task-detail]")).toBeNull();
});

it.each([{ changeNumber: 21 }, { headCommit: "d".repeat(40) }, { replayOfRunId: "pipeline-run-" + "a".repeat(48) },
  { revisionDigest: "sha256:" + "1".repeat(64) }, { startedAt: draft.updatedAt }, { repositoryBindingId: "unrelated" },
  { inputDigest: "sha256:" + "3".repeat(64) }])("stops before reading logs for a different task check %j", async mismatch => {
  vi.stubGlobal("fetch", async () => Response.json({ ...runEvidence, ...mismatch, flow: { ...archived, ...mismatch } }));
  const client = deliveryClient("tenant", "test", installedRoutes);
  await expect(client.taskEvidence("shop", { runId: check.runId, pipelineId: check.pipelineId, inputDigest: digest,
    headCommit: mr.headCommit!, changeNumber: 17, repositoryBindingId: mr.bindingId, revisionDigest: digest,
    startedAt: observed.startedAt }, new AbortController().signal)).rejects.toMatchObject({ status: 409 });
});
