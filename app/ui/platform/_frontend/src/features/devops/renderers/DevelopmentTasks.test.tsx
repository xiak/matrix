import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { LocaleProvider } from "@/i18n/LocaleProvider";
import { installedRoutes } from "../repositories/delivery";
import { developmentTasks, type Task } from "../repositories/developmentTasks";
import DevelopmentTasks from "./DevelopmentTasks";

const id = "task-" + "4".repeat(32);
const digest = "sha256:" + "e".repeat(64);
const props = { tenant: "tenant", project: { id: "shop", name: "Shop" }, credential: "test", routes: installedRoutes,
  subjectId: "user", salesClosed: false, onExpired: vi.fn(), onBack: vi.fn(), backLabel: "Back" };
const page = { plan: { version: 0, iterations: [], requirements: [] }, canPlan: false, assigneeIds: ["user"], scope: { tenantId: "tenant" }, projectId: "shop", ownerId: "user", repositoryPath: "shop/app",
  targetBranch: "main", workflowName: "Check changes" };
const draft: Task = { id, sourceConnectionId: "external", externalRepositoryId: "151", sourceDigest: digest, bindingDigest: digest,
  bindingId: "repo", sourceBranch: "feat/devops-candidates/" + id, tenantId: "tenant", projectId: "shop", ownerId: "user",
  workflowId: "flow-" + "a".repeat(32), workflowDigest: digest, repositoryPath: "shop/app", targetBranch: "main",
  updatedAt: "2026-11-10T00:00:00Z", title: "Threshold", state: "TODO", version: 1 };
const started: Task = { ...draft, version: 3, state: "DEVELOPING", baseCommit: "b".repeat(40) };
const mr: Task = { ...started, version: 5, state: "IN_REVIEW", headCommit: "c".repeat(40), mergeRequest: 17 };
const check = { nodeId: "unit", pipelineId: "go", runId: "pipeline-run-" + "7".repeat(48), state: "SUCCEEDED" } as const;
const done: Task = { ...mr, instanceId: "instance-" + "f".repeat(64), workflowState: "SUCCEEDED", runs: [check] };
const button = (name: string) => document.querySelector<HTMLButtonElement>('[data-action="' + name + '"]');
async function press(name: string) {
  await waitFor(() => expect(button(name)).toBeTruthy());
  fireEvent.click(button(name)!);
}
afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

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
it("clears the previous detail when run access is revoked", async () => {
  let denied = false;
  vi.stubGlobal("fetch", async (path: string) => denied ? Response.json({}, { status: 403 }) :
    Response.json({ ...page, items: [path.includes("?id=") ? done : mr] }));
  render(<LocaleProvider><DevelopmentTasks {...props} /></LocaleProvider>);
  fireEvent.click(await screen.findByText(mr.title));
  await screen.findByText("unit");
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
const scheduled = { version: 2, iterations: [iteration], requirements: [{ ...shipping, iterationId: iteration.id }] };
const merged = { ...done, ...shipping, merge: { mergeRequest: 17, headCommit: mr.headCommit, mergeCommit: "d".repeat(40),
  mergedAt: "2027-01-04T12:00:00Z" } };
it("keeps an assignee's task in the same directory and prevents the planner starting their branch", async () => {
  const assisted = { ...draft, ...shipping, ownerId: "member", assignedBy: "user" };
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
    items: [url.includes("?id=") ? merged : { ...mr, ...shipping, merge: merged.merge }] }));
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
