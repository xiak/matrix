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
const page = { scope: { tenantId: "tenant" }, projectId: "shop", ownerId: "user", repositoryPath: "shop/app",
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
