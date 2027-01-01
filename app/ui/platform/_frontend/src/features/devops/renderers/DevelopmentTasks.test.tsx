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
const available = { testStatus: "AVAILABLE" as const };
const merged = { ...done, ...shipping, ...available, tests: { current: true, criteria: "Confirm threshold", events: [] }, merge: { mergeRequest: 17, headCommit: mr.headCommit, mergeCommit: "d".repeat(40),
  mergedAt: "2027-01-04T12:00:00Z" } };
it("finds tasks created before the delivery links and both reviews without including older work", async () => {
  const req = { id: "shipping", state: "REVIEWED" as const, title: "Orders", release: "winter",
    plannedAt: draft.updatedAt, updatedAt: draft.updatedAt, version: 5, taskStartVersion: 2 };
  const current = { ...draft, ...shipping, requirementVersion: 2 };
  const previousId = "task-" + "a".repeat(32);
  const older = { ...draft, ...shipping, title: "Older", id: previousId, sourceBranch: "feat/devops-candidates/" + previousId };
  vi.stubGlobal("fetch", async () => Response.json({ ...page, items: [current, older] }));
  render(<LocaleProvider><DevelopmentTasks {...props} requirement={req} /></LocaleProvider>);
  await screen.findByText(draft.title);
  expect(screen.queryByText(older.title)).toBeNull();
});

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
    items: [url.includes("?id=") ? merged : { ...mr, ...shipping, ...available, merge: merged.merge }] }));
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
const queue = { ...page, ownerId: "qa", assigneeIds: ["qa"], testing: true };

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
      { items: [reviewTask] } : { reviewerIds: ["qa"], items: [merged] } :
      { items: [{ ...mr, ...shipping, ...available, merge: merged.merge }] }) });
  });
  render(<LocaleProvider><DevelopmentTasks {...props} /></LocaleProvider>);
  fireEvent.click(await screen.findByText(draft.title));
  const note = await screen.findByRole("textbox");
  expect(button("request-testing")?.disabled).toBe(true);
  fireEvent.change(note, { target: { value: request.note } });
  await press("request-testing");
  await screen.findByRole("alert");
  await press("request-testing");
  await waitFor(() => expect(document.querySelector('[data-task-testing="PENDING"]')).toBeTruthy());
  expect(keys[0]).toBeTruthy();
  expect(keys).toEqual([keys[0], keys[0]]);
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
      { ...mr, ...shipping, ...review, merge: merged.merge }] });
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
      { ...mr, ...shipping, ...review, merge: merged.merge }] });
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
      { ...fixTask, defect: active } : url.includes("?id=") ? failed : { ...mr, ...shipping, ...review,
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
  const delegated = { ...draft, ...shipping, ownerId: "member", assignedBy: "user" };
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
  expect(onRun).toHaveBeenCalledWith(check.pipelineId, check.runId);
});
