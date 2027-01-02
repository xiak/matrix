import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { LocaleProvider } from "@/i18n/LocaleProvider";
import { planTime, validRequirementId, validText } from "../domain/requirement";
import { installedRoutes } from "../repositories/delivery";
import { projectActions, type ProjectAction } from "../repositories/provisioning";
import { requirementsClient } from "../repositories/requirements";
import DevOpsWorkspace from "./DevOpsWorkspace";
import ProjectRequirements from "./ProjectRequirements";
import ReleasePlans from "./ReleasePlans";

const expire = vi.fn();
vi.mock("@/features/auth/application/RoleSessionProvider", () => ({ useExpireEffectiveCredential: () => expire }));
afterEach(() => { cleanup(); window.history.replaceState(null, ""); vi.unstubAllGlobals(); vi.clearAllMocks(); });

const scope = { tenantId: "store" };
const project = { id: "sales", name: "Sales" };
const root = "projects/sales/requirements";
const base = { scope, projectId: project.id };
const row = { id: "freight", version: 1, state: "DRAFT", title: "Free shipping", release: "2027.2",
  updatedAt: "2026-12-27T11:15:23.976545Z", plannedAt: "2027-02-12T11:00:00Z" };
const list = { ...base, items: [row] };
const change = { pipelineId: "shipping", runId: "pipeline-run-" + "a".repeat(48), inputDigest: "sha256:" + "b".repeat(64) };
const changeRow = { ...change, changeNumber: 23, repositoryBindingId: "binding", headCommit: "c".repeat(40),
  revisionDigest: "sha256:" + "a".repeat(64), checkState: "SUCCEEDED", updatedAt: row.updatedAt, startedAt: row.updatedAt };
const catalog = { ...base, items: [changeRow, { ...changeRow, runId: "pipeline-run-" + "d".repeat(48) }] };
const stages = ["CHECK", "MERGE", "BUILD", "PUBLISH", "DEPLOY", "ROLLBACK"].map((key) => ({ key, state: "WAITING" }));
const evidence = { ...base, ...change, repositoryBindingId: "binding", flow: { ...changeRow, history: [], stages } };
const draft = { ...base, ...row, action: "SAVE", actor: "operator", owner: "operator",
  actors: [{ id: "operator", username: "lucy" }], design: "Change shipping rule", criteria: "Test thresholds",
  risk: "MEDIUM", changes: [change] };
const reviewed = { ...draft, version: 2, action: "APPROVE", state: "REVIEWED", reason: "Verified", actor: "reviewer",
  actors: [...draft.actors, { id: "reviewer", username: "anna" }] };
const deployed = { ...change, status: "DEPLOYED" as const, receipt: {
  runId: change.runId, version: 5, operationId: "deploy-shipping", manifestDigest: "sha256:" + "e".repeat(64)
} };
const verifiedDelivery = { requirementVersion: 2, status: "READY" as const, digest: "sha256:" + "3".repeat(64), items: [deployed] };
const readyForAcceptance = { ...reviewed, deliveryCheck: verifiedDelivery };
const accepted = { ...reviewed, version: 3, action: "ACCEPT", state: "ACCEPTED",
  deliveryCheck: { ...verifiedDelivery, status: "ACCEPTED" } };
const defect = { ...reviewed, version: 4, action: "REPORT_DEFECT", state: "DEFECT" };
function service(...items: (number | object)[]) {
  const f = vi.fn();
  for (const item of items) f.mockResolvedValueOnce(typeof item === "number" ?
    Response.json({ code: "DENIED", detail: "internal details" }, { status: item }) : Response.json(item));
  vi.stubGlobal("fetch", f);
  return f;
}
const allGrants = new Set(Object.values(projectActions));
const entry = (subjectId = "reviewer", salesClosed = false, grants: ReadonlySet<ProjectAction> = allGrants) =>
  <LocaleProvider><ProjectRequirements grants={grants} project={project}
  tenant="store" routes={installedRoutes} subjectId={subjectId} credential="session" onBack={() => {}} onExpired={expire}
  salesClosed={salesClosed} /></LocaleProvider>;
const btn = (key: string) => document.querySelector<HTMLButtonElement>(`button[data-action="${key}"]`)!;
const click = (key: string) => fireEvent.click(btn(key));
const fill = (key: string, value: string) => fireEvent.change(document.querySelector(`[name="${key}"]`)!, { target: { value } });
const state = (value: string) => waitFor(() => expect(document.querySelector("[data-requirement-state]")?.getAttribute("data-requirement-state")).toBe(value));
async function select() {
  fireEvent.click(await screen.findByRole("button", { name: row.title }));
}
it("keeps the visible requirement when edit and review access change independently", async () => {
  const read = service(list, draft);
  const view = (actions: ProjectAction[]) => entry("reviewer", false, new Set([projectActions.RequirementRead, ...actions]));
  const ui = render(view([]));
  await screen.findByText(row.title);
  expect(btn("new-requirement")).toBeNull();
  ui.rerender(view([projectActions.RequirementEdit]));
  expect(btn("new-requirement")).toBeTruthy();
  await select();
  await state("DRAFT");
  expect(btn("edit-requirement")).toBeTruthy();
  expect(btn("DEFER")).toBeTruthy();
  expect(btn("RETURN")).toBeNull();
  expect(btn("APPROVE")).toBeNull();
  ui.rerender(view([projectActions.RequirementReview]));
  expect(btn("edit-requirement")).toBeNull();
  expect(btn("DEFER")).toBeNull();
  expect(btn("RETURN")).toBeTruthy();
  click("APPROVE");
  expect(document.querySelector("[data-confirm=APPROVE]")).toBeTruthy();
  ui.rerender(view([]));
  expect(document.querySelector("[data-confirm=APPROVE]")).toBeNull();
  expect(btn("APPROVE")).toBeNull();
  await state("DRAFT");
  ui.rerender(view([projectActions.RequirementReview]));
  expect(btn("APPROVE")).toBeTruthy();
  expect(document.querySelector("[data-confirm=APPROVE]")).toBeNull();
  expect(read).toHaveBeenCalledTimes(2);
});

function decide(action: string) {
  click(action);
  const confirm = document.querySelector<HTMLButtonElement>(`button[data-confirm="${action}"]`)!;
  expect(confirm.disabled).toBe(true);
  fill("requirement-reason", "Verified");
  fireEvent.click(confirm);
}

const personal = { baseUrl: "https://issues.example.test/jira", team: false, managed: false, allowsTransition: false,
  projectKey: "TEST", projectId: "10000", connection: change.inputDigest, version: 3, status: "CONNECTED", key: "user-1", display: "Jira user" };
const revision = { id: "11011", key: "TEST-41", statusId: "1", status: "Open", updatedAt: row.updatedAt,
  projectId: personal.projectId, connection: personal.connection, grant: changeRow.revisionDigest, digest: "sha256:" + "6".repeat(64) };
const ticket = { revision, summary: row.title, description: draft.design };

it("imports only the selected Jira issue, preserves plan fields and saves the reviewed revision", async () => {
  const f = service({ ...base, items: [] }, { ...base, account: personal }, { ...base, issue: ticket }, 409);
  f.mockImplementationOnce((url: string) => Promise.resolve(Response.json({ ...draft, id: url.split("/").at(-1), changes: [], jira: revision })));
  render(entry("operator"));
  await screen.findByText(/项目暂无需求/);
  click("new-requirement");
  for (const [name, value] of Object.entries({
    release: row.release, plannedAt: row.plannedAt.slice(0, 16), criteria: draft.criteria, risk: draft.risk
  })) fill(name, value);
  click("jira-import");
  await screen.findByText(personal.display);
  fill("jira-key", "OTHER-1");
  expect(btn("jira-preview").disabled).toBe(true);
  fill("jira-key", "test-41");
  click("jira-preview");
  await waitFor(() => expect(btn("use-jira")).toBeTruthy());
  expect(f).toHaveBeenCalledTimes(3);
  expect(JSON.parse(f.mock.calls[2]?.[1].body)).toEqual({ team: false, action: "ISSUE", issueKey: revision.key });
  click("use-jira");
  expect(screen.getByDisplayValue(row.title)).toBeTruthy();
  expect(screen.getByDisplayValue(draft.criteria)).toBeTruthy();
  click("SAVE");
  await screen.findByText(/重新导入最新工单/);
  expect(screen.getByDisplayValue(draft.criteria)).toBeTruthy();
  click("SAVE");
  await state("DRAFT");
  expect(f.mock.calls[3]?.[1].headers["Idempotency-Key"]).toBe(f.mock.calls[4]?.[1].headers["Idempotency-Key"]);
  expect(JSON.parse(f.mock.calls[4]?.[1].body)).toMatchObject({ action: "SAVE", jira: revision, release: row.release, design: draft.design });
  expect(document.querySelector('[data-jira-source="TEST-41"]')).toBeTruthy();
});

it.each([[], [projectActions.RequirementEdit], [projectActions.ReleaseActivate]])(
  "opens personal Jira without loading a team account with only partial permissions %j", async (...actions) => {
    const f = service(list, { ...base, account: personal });
    render(entry("reviewer", false, new Set<ProjectAction>([projectActions.RequirementRead, ...actions])));
    await screen.findByText(row.title);
    click("jira-access");
    await screen.findByText(personal.display);
    expect(btn("jira-team")).toBeNull();
    expect(f).toHaveBeenCalledTimes(2);
    expect(JSON.parse(f.mock.calls[1]?.[1].body)).toEqual({ team: false, action: "STATUS" });
  });

it("keeps team changes explicit and never reuses a personal preview after switching or losing access", async () => {
  const team = { ...personal, team: true, allowsTransition: true, version: 7, display: "Automation" };
  const f = service(list, { ...base, account: personal }, { ...base, issue: ticket }, { ...base, account: team },
    { ...base, account: { ...team, status: "PAUSED", version: 8 } }, 403);
  render(entry());
  await screen.findByText(row.title);
  click("jira-access");
  await screen.findByText(personal.display);
  fill("jira-key", revision.key);
  click("jira-preview");
  await screen.findByText(draft.design);
  click("jira-team");
  expect(screen.queryByText(draft.design)).toBeNull();
  await screen.findByText(team.display);
  click("jira-PAUSE");
  expect(f).toHaveBeenCalledTimes(4);
  fireEvent.click(document.querySelector('[data-confirm="jira-PAUSE"]')!);
  await waitFor(() => expect(btn("jira-RESUME")).toBeTruthy());
  expect(JSON.parse(f.mock.calls[4]?.[1].body)).toEqual({ team: true, action: "PAUSE", expectedVersion: team.version });
  click("jira-RESUME");
  fireEvent.click(document.querySelector('[data-confirm="jira-RESUME"]')!);
  await screen.findByText(/无法读取这个连接/);
  expect(screen.queryByText(team.display)).toBeNull();
  expect(document.querySelector("[data-jira-account]")).toBeNull();
  expect(screen.getByText(row.title)).toBeTruthy();
});

it.each(["other-tenant", "other-project", "other-user", "other-key", "team-transitions"])(
  "rejects a Jira reply for %s before the requirement editor can import it", async mismatch => {
    const corrupt = { ...base, issue: ticket,
      ...(mismatch === "other-tenant" && { scope: { tenantId: "other" } }),
      ...(mismatch === "other-project" && { projectId: "other" }),
      ...(mismatch === "other-user" && { issue: { ...ticket, revision: { ...revision, connection: changeRow.revisionDigest } } }),
      ...(mismatch === "other-key" && { issue: { ...ticket, revision: { ...revision, key: "TEST-42" } } }),
      ...(mismatch === "team-transitions" && { transitions: [] }) };
    service(list, { ...base, account: personal }, corrupt);
    render(entry());
    await screen.findByText(row.title);
    click("new-requirement");
    click("jira-import");
    await screen.findByText(personal.display);
    fill("jira-key", revision.key);
    click("jira-preview");
    await screen.findByText(/连接或工单已变化|暂时无法确认 Jira 结果/);
    expect(btn("use-jira")).toBeNull();
    expect(screen.queryByText(draft.design)).toBeNull();
  });

it("keeps one requirement refresh active and accepts another after a failed read", async () => {
  const f = service(list);
  let finish!: (response: Response) => void;
  f.mockImplementationOnce(() => new Promise<Response>(resolve => { finish = resolve; })).mockResolvedValueOnce(Response.json(list));
  render(entry());
  await screen.findByText(row.title);
  const control = btn("refresh-requirements");
  const icon = control.querySelector("svg");
  fireEvent.click(control);
  fireEvent.click(control);
  expect(control.disabled).toBe(true);
  expect(control.getAttribute("aria-busy")).toBe("true");
  expect(btn("refresh-requirements").querySelector("svg")).toBe(icon);
  await waitFor(() => expect(f).toHaveBeenCalledTimes(2));
  finish(Response.json({}, { status: 503 }));
  await waitFor(() => expect(control.disabled).toBe(false));
  fireEvent.click(control);
  await screen.findByText(row.title);
  expect(f).toHaveBeenCalledTimes(3);
  expect(control.hasAttribute("aria-busy")).toBe(false);
});

it.each([installedRoutes, { devops: "/api/devops/v1/", hosting: "/api/paas/v1/" } as const])(
  "reads only the chosen project and exact run on demand via $devops and clears on identity change", async (routes) => {
    const cursor = row.id + "." + "e".repeat(64);
    const f = service({ scope, items: [{ id: "other", name: "Other" }, project] }, { scope, items: [] }, { scope, items: [] },
      { ...list, nextAfter: cursor }, list, list, draft, evidence, 403);
    const permissions = vi.fn(async () => Response.json({ ...base, viewerId: "reviewer",
      actions: [projectActions.RequirementRead, projectActions.RequirementReview] }));
    vi.stubGlobal("fetch", (url: string, options: RequestInit) =>
      url === routes.devops + "risk-subscriptions" ? Response.json({}, { status: 403 }) :
        url === routes.devops + "projects/sales/workspace" ? permissions() : f(url, options));
    const view = (credential: string) => <LocaleProvider><DevOpsWorkspace routes={routes} tenant="store" credential={credential}
      subjectId="reviewer" sessionId="session" version="1" git zot hosting canProvision salesClosed={false} /></LocaleProvider>;
    const page = render(view("token"));
    await screen.findByRole("option", { name: /Sales/ });
    fill("project", "sales");
    expect(f).toHaveBeenCalledTimes(3);
    click("requirements");
    await screen.findByText(row.title);
    expect(f).toHaveBeenCalledTimes(4);
    expect(permissions).toHaveBeenCalledTimes(1);
    expect(btn("new-requirement")).toBeNull();
    expect(f.mock.calls[3]?.[0]).toBe(routes.devops + root);
    expect(f.mock.calls[3]?.[1]).toMatchObject({ method: "GET", cache: "no-store", headers: { Authorization: "Bearer token" } });
    fireEvent.click(screen.getByRole("button", { name: /下一页|Next page/ }));
    await screen.findByText(row.title);
    expect(f.mock.calls[4]?.[0]).toBe(routes.devops + root + "?after=" + cursor);
    fireEvent.click(screen.getByRole("button", { name: /上一页|Previous page/ }));
    await select();
    await state("DRAFT");
    expect(f.mock.calls[6]?.[0]).toBe(routes.devops + root + "/freight");
    expect(f).toHaveBeenCalledTimes(7);
    click("change-evidence");
    await waitFor(() => expect(document.querySelector("[data-flow-id]")?.getAttribute("data-flow-id")).toBe(change.runId));
    expect(f.mock.calls[7]?.[0]).toBe(routes.devops + "projects/sales/changes/" + change.runId + "?pipelineId=shipping");
    click("back-evidence");
    click("APPROVE");
    expect(screen.getByRole("dialog")).toBeTruthy();
    page.rerender(view("another"));
    expect(document.querySelector("dialog[open], [data-project-requirements]")).toBeNull();
    expect(screen.queryByText(draft.design)).toBeNull();
  });

it("asks for linked requirements only on demand and returns to the same project change", async () => {
  const page = { ...catalog, items: [changeRow] };
  const f = service({ scope, items: [project] }, { scope, items: [] }, { scope, items: [] }, page, evidence, list, evidence, page, evidence);
  render(<LocaleProvider><DevOpsWorkspace tenant="store" credential="session" sessionId="session"
    version="1" git zot hosting canProvision salesClosed={false} /></LocaleProvider>);
  await screen.findByRole("option", { name: /Sales/ });
  click("project-changes");
  await waitFor(() => expect(btn("related-requirements")).toBeTruthy());
  expect(f).toHaveBeenCalledTimes(5);
  click("related-requirements");
  await screen.findByText(row.title);
  await waitFor(() => expect(f.mock.calls[6]?.[0]).toContain("/changes/" + change.runId));
  expect(btn("new-requirement")).toBeNull();
  expect(f.mock.calls[5]?.[0]).toBe(installedRoutes.devops + root + "?pipelineId=shipping&runId=" + change.runId);
  const toggle = screen.getByLabelText(change.runId);
  const identifier = toggle.closest("details")!;
  expect(identifier.closest("p")).toBeNull();
  fireEvent.click(toggle);
  expect(identifier.open).toBe(true);
  expect(identifier.textContent).toContain(change.runId);
  fireEvent.click(toggle);
  expect(identifier.open).toBe(false);
  click("back");
  await waitFor(() => expect(document.querySelector("[data-flow-id]")?.getAttribute("data-flow-id")).toBe(change.runId));
  expect(f.mock.calls.filter(([url]) => url.includes("/requirements"))).toHaveLength(1);
  expect(document.activeElement).toBe(btn("related-requirements"));
});

const assignedTask = { id: "task-" + "1".repeat(32), instanceId: "instance-" + "b".repeat(64),
  nodeId: "check", title: "Cover threshold", requirement: { id: row.id, version: 1, latestVersion: 2, title: row.title } };
const withTask = { ...evidence, task: assignedTask, flow: { ...evidence.flow, completedAt: row.updatedAt } };
const rerun = { ...evidence, flow: { ...evidence.flow, runId: "pipeline-run-" + "d".repeat(48), replayOfRunId: change.runId } };
const linkedPage = (linked: typeof change & { replayId?: string }) =>
  <LocaleProvider><ProjectRequirements linked={linked} project={project} routes={installedRoutes} tenant="store"
    credential="session" onBack={() => {}} onExpired={expire} salesClosed={false} /></LocaleProvider>;

it("opens the task's assigned revision read-only without counting it as a delivery change", async () => {
  const empty = { ...list, items: [] };
  const f = service(empty, withTask, { ...draft, changes: [] }, reviewed, empty, withTask, empty, 403);
  render(linkedPage(change));
  await waitFor(() => expect(btn("assigned-requirement")?.textContent).toContain("Free shipping · v1"));
  expect(screen.getByText(/Cover threshold/)).toBeTruthy();
  expect(document.querySelector("[data-included-requirements='0']")).toBeTruthy();
  expect(btn("open-requirement")).toBeNull();
  click("assigned-requirement");
  await screen.findByText(draft.criteria);
  expect(document.querySelector("[data-task-requirement]")?.getAttribute("data-requirement-version")).toBe("1");
  expect(f.mock.calls[2]?.[0]).toMatch(/freight\?version=1$/);
  expect(btn("APPROVE")).toBeNull();
  expect(btn("edit-requirement")).toBeNull();
  click("switch-requirement");
  await waitFor(() => expect(document.querySelector("[data-task-requirement]")?.getAttribute("data-requirement-version")).toBe("2"));
  click("back-task");
  await waitFor(() => expect(btn("assigned-requirement")).toBeTruthy());
  expect(document.activeElement).toBe(btn("assigned-requirement"));
  click("refresh-requirements");
  expect(screen.queryByText(/Cover threshold/)).toBeNull();
  await screen.findByRole("alert");
  expect(btn("assigned-requirement")).toBeNull();
  expect(document.querySelector("[data-included-requirements='0']")).toBeTruthy();
});

it.each([true, false])("resolves task ownership only through the original check for a rerun, original view %s", async original => {
  const ref = original ? { ...change, replayId: rerun.flow.runId } : { ...change, runId: rerun.flow.runId };
  const f = service(list, rerun, withTask);
  render(linkedPage(ref));
  await waitFor(() => expect(btn("assigned-requirement")).toBeTruthy());
  expect(document.querySelector("[data-assignment-run]")?.getAttribute("data-assignment-run")).toBe(change.runId);
  expect(btn("open-requirement")?.textContent).toBe(row.title);
  expect(f.mock.calls[0]?.[0]).toContain("?pipelineId=shipping&runId=" + ref.runId);
  expect(f.mock.calls[2]?.[0]).toContain("/changes/" + rerun.flow.runId + "/original?pipelineId=shipping");
  expect(f).toHaveBeenCalledTimes(3);
});

it.each([403, 404, { ...withTask, flow: { ...withTask.flow, headCommit: "d".repeat(40) } }])(
  "keeps the authorized delivery list without inferring a task from the same MR when original access fails %#", async failure => {
    service(list, { ...rerun, task: assignedTask }, failure);
    render(linkedPage({ ...change, runId: rerun.flow.runId }));
    await screen.findByRole("alert");
    expect(btn("open-requirement")?.textContent).toBe(row.title);
    expect(btn("assigned-requirement")).toBeNull();
    expect(screen.queryByText(/Cover threshold/)).toBeNull();
  });

it("does not disclose a malformed assignment or request check details after losing requirement access", async () => {
  const f = service(list, { ...withTask, task: { ...assignedTask, requirement: { ...assignedTask.requirement, latestVersion: 0 } } }, 403);
  render(linkedPage(change));
  await waitFor(() => expect(f).toHaveBeenCalledTimes(2));
  await waitFor(() => expect(btn("open-requirement")?.textContent).toBe(row.title));
  expect(btn("assigned-requirement")).toBeNull();
  click("refresh-requirements");
  await screen.findByRole("alert");
  expect(f).toHaveBeenCalledTimes(3);
  expect(btn("open-requirement")).toBeNull();
});

it("ignores late assignment responses after a change of run and rechecks access on focus", async () => {
  const f = service(list);
  let late!: (value: Response) => void;
  f.mockImplementationOnce(() => new Promise<Response>(resolve => { late = resolve; }))
    .mockResolvedValueOnce(Response.json(list))
    .mockResolvedValueOnce(Response.json({ ...evidence, flow: { ...evidence.flow, runId: rerun.flow.runId } }))
    .mockResolvedValueOnce(Response.json(list))
    .mockResolvedValueOnce(Response.json({}, { status: 401 }));
  const page = render(linkedPage(change));
  await waitFor(() => expect(f).toHaveBeenCalledTimes(2));
  page.rerender(linkedPage({ ...change, runId: rerun.flow.runId }));
  await waitFor(() => expect(f).toHaveBeenCalledTimes(4));
  late(Response.json(withTask));
  expect(f.mock.calls[1]?.[1].signal.aborted).toBe(true);
  fireEvent.focus(window);
  await waitFor(() => expect(expire).toHaveBeenCalledTimes(1));
  expect(screen.queryByText(/Cover threshold/)).toBeNull();
  expect(btn("assigned-requirement")).toBeNull();
});

it("rejects a substituted original in the navigation hint without fetching its task", async () => {
  const f = service(list, rerun);
  render(linkedPage({ ...change, runId: "pipeline-run-" + "f".repeat(48), replayId: rerun.flow.runId }));
  await screen.findByRole("alert");
  expect(btn("assigned-requirement")).toBeNull();
  expect(f).toHaveBeenCalledTimes(2);
});

it("keeps the same page across the calendar and detail and starts a new release query on page one", async () => {
  const items = Array.from({ length: 12 }, (_, i) => ({
    ...row, id: "feature-" + (10 + i), title: "Feature " + (10 + i)
  }));
  const results = { ...list, items };
  const f = service(results, { ...draft, ...items[10] }, results, results);
  render(entry());
  await screen.findByText("Feature 10");
  expect(screen.queryByText("Feature 20")).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: /下一页|Next page/ }));
  expect(screen.getByText("Feature 20")).toBeTruthy();
  expect(screen.queryByText("Feature 10")).toBeNull();
  expect(f).toHaveBeenCalledTimes(1);
  click("version-calendar");
  click("open-requirement");
  await state("DRAFT");
  expect(f.mock.calls[1]?.[0]).toBe(installedRoutes.devops + root + "/feature-20");
  click("back");
  await screen.findByText("Feature 20");
  click("requirements-list");
  expect(screen.getByText("Feature 20")).toBeTruthy();
  fill("requirement-release", row.release);
  click("filter-release");
  await screen.findByText("Feature 10");
  expect(screen.queryByText("Feature 20")).toBeNull();
  expect(f).toHaveBeenCalledTimes(4);
});

it("clears a release draft locally and removes an applied filter even after erasing the field", async () => {
  const f = service(list, { ...list, items: [] }, list);
  render(entry());
  await screen.findByText(row.title);
  const field = screen.getByRole("searchbox");
  fill("requirement-release", "pending");
  fireEvent.keyDown(field, { key: "Escape" });
  expect(document.activeElement).toBe(field);
  expect(btn("clear-release")).toBeNull();
  expect(f).toHaveBeenCalledTimes(1);

  fill("requirement-release", row.release);
  click("filter-release");
  await waitFor(() => expect(screen.queryByRole("button", { name: /下一页|Next page/ })).toBeNull());
  expect(screen.queryByText(row.title)).toBeNull();
  expect(screen.queryByLabelText(/每页条数|Page size/)).toBeNull();
  fill("requirement-release", "");
  click("clear-release");
  await screen.findByText(row.title);
  expect(f).toHaveBeenCalledTimes(3);
  expect(f.mock.calls[2]?.[0]).toBe(installedRoutes.devops + root);
  expect(document.activeElement).toBe(screen.getByRole("searchbox"));
});

it("shares the exact release filter across list and calendar, and keeps the chosen UTC day after visiting an item", async () => {
  const release = "仓库 + ship/1.4";
  const dated = { ...row, release };
  const march = { ...dated, id: "shipping", title: "Shipping", plannedAt: "2027-03-01T00:00:00Z" };
  const sameRelease = { ...list, items: [dated, march] };
  const f = service(list, sameRelease, { ...draft, ...march }, sameRelease, list);
  render(entry());
  await screen.findByText(row.title);
  fill("requirement-release", release);
  expect(f).toHaveBeenCalledTimes(1);
  click("filter-release");
  await screen.findByText(march.title);
  expect(f.mock.calls[1]?.[0]).toBe(installedRoutes.devops + root + "?" + new URLSearchParams({ release }));
  click("version-calendar");
  expect(document.querySelector("[data-calendar-month]")?.getAttribute("data-calendar-month")).toBe("2027-02");
  expect(btn("previous-month").disabled).toBe(true);
  click("next-month");
  const day = () => document.querySelector<HTMLButtonElement>('[data-calendar-day="2027-03-01"]')!;
  fireEvent.click(day());
  expect(day().getAttribute("aria-pressed")).toBe("true");
  expect(f).toHaveBeenCalledTimes(2);
  click("open-requirement");
  await state("DRAFT");
  expect(f.mock.calls[2]?.[0]).toBe(installedRoutes.devops + root + "/shipping");
  click("back");
  await waitFor(() => expect(day()?.getAttribute("aria-pressed")).toBe("true"));
  expect(f.mock.calls[3]?.[0]).toBe(f.mock.calls[1]?.[0]);
  click("requirements-list");
  expect(screen.getByText(march.title)).toBeTruthy();
  click("clear-release");
  await waitFor(() => expect(screen.queryByText(march.title)).toBeNull());
  expect(f.mock.calls[4]?.[0]).toBe(installedRoutes.devops + root);
  expect(f.mock.calls.every(([, init]) => init.method === "GET")).toBe(true);
});

it("combines exact version, opaque cursor and both change identifiers without mixing releases", async () => {
  const cursor = row.id + "." + "a".repeat(64);
  const client = requirementsClient("store", project.id, "session", installedRoutes);
  const signal = new AbortController().signal;
  const f = service(list, list);
  await expect(client.list(undefined, change, signal, " a")).rejects.toThrow();
  await expect(client.list(undefined, change, signal, "x".repeat(65))).rejects.toThrow();
  await client.list(cursor, change, signal, row.release);
  const params = new URL(f.mock.calls[0]?.[0], "https://matrix.invalid").searchParams;
  expect(Object.fromEntries(params)).toEqual({ after: cursor, pipelineId: change.pipelineId, runId: change.runId, release: row.release });
  await expect(client.list(undefined, undefined, signal, "other")).rejects.toThrow();
  expect(f).toHaveBeenCalledTimes(2);
});

it("keeps calendar results page-scoped and clears details after a denied query", async () => {
  const cursor = row.id + "." + "a".repeat(64);
  const f = service({ ...list, nextAfter: cursor }, 403);
  render(entry());
  await screen.findByText(row.title);
  click("version-calendar");
  expect(screen.getByText(/仅显示当前页排期/)).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: /下一页|Next page/ }));
  await screen.findByText(/无法访问此项目/);
  expect(screen.queryByText(row.title)).toBeNull();
  expect(document.querySelector("[data-calendar-month]")).toBeNull();
  expect(f).toHaveBeenCalledTimes(2);
});

it("does not display evidence with a mismatched input digest", async () => {
  const f = service(list, draft, { ...evidence, inputDigest: "sha256:" + "8".repeat(64) });
  render(entry());
  await select();
  await state("DRAFT");
  click("change-evidence");
  await screen.findByText(/暂时无法读取内容/);
  expect(document.querySelector("[data-flow-id]")).toBeNull();
  expect(f).toHaveBeenCalledTimes(3);
  click("back-evidence");
  await state("DRAFT");
});

it("selects exact change references, excludes other runs of the same pipeline and saves only the chosen input", async () => {
  const other = "pipeline-run-" + "d" + "a".repeat(47);
  const f = service({ ...base, items: [] }, { ...catalog, items: [changeRow, { ...changeRow, runId: other }] });
  f.mockImplementationOnce((url: string) => Promise.resolve(Response.json({ ...draft, id: url.split("/").at(-1) })));
  render(entry("operator"));
  await screen.findByText(/项目暂无需求/);
  click("new-requirement");
  click("SAVE");
  expect(document.activeElement).toBe(document.querySelector('[name="title"]'));
  expect(f).toHaveBeenCalledTimes(1);
  for (const [name, value] of Object.entries({
    title: row.title, release: row.release, plannedAt: row.plannedAt.slice(0, 16),
    design: draft.design, criteria: draft.criteria, risk: draft.risk
  })) fill(name, value);
  click("choose-changes");
  const [first, second] = await screen.findAllByRole("checkbox") as HTMLInputElement[];
  const option = (id: string) => document.querySelector(`[data-run-id="${id}"]`)!.textContent;
  expect(option(change.runId)).not.toBe(option(other));
  fireEvent.click(first!);
  expect(second!.disabled).toBe(true);
  click("apply-changes");
  click("SAVE");
  await state("DRAFT");
  expect(f.mock.calls[2]?.[0]).toMatch(/\/requirements\/req-[a-f0-9]+$/);
  expect(JSON.parse(f.mock.calls[2]?.[1].body)).toEqual({ action: "SAVE", expectedVersion: 0, title: row.title,
    release: row.release, plannedAt: row.plannedAt, design: draft.design, criteria: draft.criteria, risk: draft.risk, changes: [change] });
  expect(btn("APPROVE").disabled).toBe(true);
  expect(btn("RETURN").disabled).toBe(true);
  expect(btn("DEFER").disabled).toBe(false);
  expect(f.mock.calls[2]?.[1].headers["Idempotency-Key"]).toMatch(/^console-[a-f0-9]{32}$/);
});

it.each([409, 503])("keeps the draft and reuses its ID for an explicit retry after HTTP %i", async status => {
  const f = service(list, status);
  f.mockImplementationOnce((url: string) => Promise.resolve(Response.json({ ...draft, id: url.split("/").at(-1), changes: [] })));
  render(entry("operator"));
  await screen.findByText(row.title);
  click("new-requirement");
  for (const [name, value] of Object.entries({
    title: row.title, release: row.release, plannedAt: row.plannedAt.slice(0, 16),
    design: draft.design, criteria: draft.criteria, risk: draft.risk
  })) fill(name, value);
  click("SAVE");
  await screen.findByText(status === 409 ? /已保留填写内容/ : /暂时无法确认/);
  expect(screen.getByDisplayValue(row.title)).toBeTruthy();
  expect(document.querySelector("fieldset:disabled")).toBeNull();
  expect(document.querySelector('[name="requirement-id"]')).toBeNull();
  expect(f).toHaveBeenCalledTimes(2);
  click("SAVE");
  await state("DRAFT");
  expect(f.mock.calls[2]?.[0]).toBe(f.mock.calls[1]?.[0]);
  expect(f.mock.calls[2]?.[1].body).toBe(f.mock.calls[1]?.[1].body);
  expect(f.mock.calls[2]?.[1].headers["Idempotency-Key"]).toBe(f.mock.calls[1]?.[1].headers["Idempotency-Key"]);
});

it.each([["RETURN", "RETURNED"], ["DEFER", "DEFERRED"]])("requires another draft after %s", async (action, next) => {
  const f = service(list, draft, { ...reviewed, action, state: next }, { ...draft, version: 3 });
  render(entry());
  await select();
  await state("DRAFT");
  decide(action!);
  await state(next!);
  expect(btn("APPROVE")).toBeNull();
  click("edit-requirement");
  click("SAVE");
  await state("DRAFT");
  await waitFor(() => expect(document.querySelector("[data-requirement-version='3']")).toBeTruthy());
  expect(JSON.parse(f.mock.calls[3]?.[1].body)).toMatchObject({ action: "SAVE", expectedVersion: 2 });
});

const taskGate = { requirementVersion: 2, status: "READY", total: 2, merged: 2, passed: 2, openDefects: 0,
  pending: 0, untested: 0, returned: 0, digest: changeRow.revisionDigest };

it("keeps business acceptance closed until the outstanding repair passes and pins that exact test snapshot", async () => {
  const blocked = { ...taskGate, status: "BLOCKED", pending: 1, passed: 1, openDefects: 1 };
  const f = service(list, { ...readyForAcceptance, taskGate: blocked }, { ...readyForAcceptance, taskGate }, { ...accepted, taskGate });
  render(entry());
  await select();
  await state("REVIEWED");
  expect(document.querySelector('[data-task-gate="BLOCKED"] [data-open-defects="1"]')).toBeTruthy();
  expect(btn("ACCEPT").disabled).toBe(true);
  click("refresh-requirement");
  await waitFor(() => expect(document.querySelector('[data-task-gate="READY"]')).toBeTruthy());
  decide("ACCEPT");
  await state("ACCEPTED");
  expect(JSON.parse(f.mock.calls[3]?.[1].body)).toEqual({ action: "ACCEPT", expectedVersion: 2,
    taskDigest: taskGate.digest, deliveryDigest: verifiedDelivery.digest, reason: "Verified" });
  expect(document.querySelector('[data-task-gate="READY"]')).toBeTruthy();
});

it("drops a stale green status on conflict and requires linked work on the revised requirement", async () => {
  const stale = { ...taskGate, requirementVersion: 4, status: "STALE", total: 0, merged: 0, passed: 0 };
  service(list, { ...readyForAcceptance, taskGate }, 409, { ...reviewed, version: 4, taskGate: stale });
  render(entry());
  await select();
  await state("REVIEWED");
  decide("ACCEPT");
  await waitFor(() => expect(document.querySelector("[data-task-gate]")).toBeNull());
  expect(btn("ACCEPT").disabled).toBe(true);
  click("refresh-requirement");
  await waitFor(() => expect(document.querySelector('[data-task-gate="STALE"]')).toBeTruthy());
  expect(btn("ACCEPT").disabled).toBe(true);
  expect(btn("requirement-tasks")).toBeTruthy();
});

it("rejects a missing or substituted snapshot in an acceptance receipt", async () => {
  const client = requirementsClient("store", project.id, "session", installedRoutes);
  service(accepted, { ...accepted, taskGate: { ...taskGate, digest: change.inputDigest } });
  for (const key of ["missing", "substituted"]) {
    await expect(client.submit(row.id, { action: "ACCEPT", expectedVersion: 2, reason: "Verified", taskDigest: taskGate.digest, deliveryDigest: verifiedDelivery.digest },
      key, new AbortController().signal, verifiedDelivery)).rejects.toThrow();
  }
});

it("records review, acceptance and a defect on exact versions, with owner and actor names and read-only history", async () => {
  const f = service(list, draft, readyForAcceptance, accepted, defect, accepted, defect, defect);
  render(entry());
  await select();
  await state("DRAFT");
  expect(btn("ACCEPT")).toBeNull();
  decide("APPROVE");
  await state("REVIEWED");
  expect(screen.getByText("anna")).toBeTruthy();
  expect(screen.getByText("lucy")).toBeTruthy();
  decide("ACCEPT");
  await state("ACCEPTED");
  expect(btn("edit-requirement")).toBeNull();
  decide("REPORT_DEFECT");
  await state("DEFECT");
  const writes = f.mock.calls.slice(2, 5).map(([, init]) => init);
  expect(writes.map((init) => JSON.parse(init.body))).toEqual(["APPROVE", "ACCEPT", "REPORT_DEFECT"].map((action, i) =>
    ({ action, expectedVersion: i + 1, reason: "Verified", ...(action === "ACCEPT" && { deliveryDigest: verifiedDelivery.digest }) })));
  expect(new Set(writes.map((init) => init.headers["Idempotency-Key"])).size).toBe(3);
  click("previous-version");
  await state("ACCEPTED");
  expect(btn("REPORT_DEFECT")).toBeNull();
  expect(f.mock.calls[5]?.[0]).toMatch(/freight\?version=3$/);
  click("next-version");
  await state("DEFECT");
  expect(btn("edit-requirement")).toBeNull();
  expect(f.mock.calls[6]?.[0]).toMatch(/freight\?version=4$/);
  click("refresh-requirement");
  await state("DEFECT");
  expect(btn("edit-requirement")).toBeTruthy();
});

it("keeps an outdated edit available to inspect without overwriting the next revision", async () => {
  const f = service(list, draft, 409, reviewed);
  render(entry());
  await select();
  await state("DRAFT");
  click("edit-requirement");
  fill("title", "Local draft");
  click("SAVE");
  await screen.findByText(/版本冲突/);
  expect(screen.getByDisplayValue("Local draft")).toBeTruthy();
  expect(btn("SAVE").disabled).toBe(true);
  click("cancel-edit");
  expect(btn("APPROVE").disabled).toBe(true);
  expect(btn("edit-requirement")).toBeNull();
  click("refresh-requirement");
  await state("REVIEWED");
  expect(f.mock.calls.filter(([, init]) => init.method === "POST")).toHaveLength(1);
});

it("shows the exact deployment blocker even with all tests passed, then confirms the refreshed receipt", async () => {
  const waiting = { ...reviewed, taskGate, deliveryCheck: { requirementVersion: 2, status: "BLOCKED",
    items: [{ ...change, status: "ROLLBACK_PENDING" }] } };
  const f = service(list, waiting, { ...readyForAcceptance, taskGate });
  render(entry());
  await select();
  await state("REVIEWED");
  expect(btn("ACCEPT").disabled).toBe(true);
  expect(screen.getByText("正在等待回滚完成")).toBeTruthy();
  expect(document.querySelector("[data-deployment-status] [data-deployment-receipt]")).toBeNull();
  click("refresh-requirement");
  await waitFor(() => expect(document.querySelector("[data-delivery-check=READY]")).toBeTruthy());
  click("ACCEPT");
  expect(document.querySelector("dialog [data-deployment-status=DEPLOYED] [data-deployment-receipt]")).toBeTruthy();
  expect(f).toHaveBeenCalledTimes(3);
});

it("rejects missing, partial and mismatched delivery snapshots including stale historical overlays", async () => {
  const client = requirementsClient("store", project.id, "session", installedRoutes);
  const bad = [undefined, { ...verifiedDelivery, status: "BLOCKED" }, { ...verifiedDelivery, requirementVersion: 3 },
    { ...accepted.deliveryCheck, items: [] }, { ...accepted.deliveryCheck, digest: "bad" },
    ...[{ inputDigest: verifiedDelivery.digest }, { pipelineId: "another" }, { runId: "bad" }, { status: "UNVERIFIED" },
      { receipt: undefined }, { receipt: { ...deployed.receipt, version: 0 } },
      { receipt: { ...deployed.receipt, runId: "pipeline-run-" + "c".repeat(48) } }]
      .map(patch => ({ ...accepted.deliveryCheck, items: [{ ...deployed, ...patch }] }))];
  service(...bad.map(deliveryCheck => ({ ...accepted, deliveryCheck })), readyForAcceptance);
  const signal = new AbortController().signal;
  for (let i = 0; i < bad.length; i++) await expect(client.get(row.id, 3, signal)).rejects.toThrow();
  await expect(client.get(row.id, 2, signal)).rejects.toThrow();
});

it("rejects a receipt that echoes the submitted digest but changes the operation", async () => {
  const client = requirementsClient("store", project.id, "session", installedRoutes);
  const f = service({ ...accepted, deliveryCheck: { ...accepted.deliveryCheck,
    items: [{ ...deployed, receipt: { ...deployed.receipt, operationId: "other" } }] } });
  const command = { action: "ACCEPT" as const, expectedVersion: 2, reason: "Verified", deliveryDigest: verifiedDelivery.digest };
  await expect(client.submit(row.id, command, "key", new AbortController().signal, verifiedDelivery)).rejects.toThrow();
  expect(f).toHaveBeenCalledTimes(1);
});

it("blocks stale acceptance without advancing versions or claiming a deployment", async () => {
  const f = service(list, readyForAcceptance, 409, { ...reviewed, changes: [] });
  render(entry());
  await select();
  await state("REVIEWED");
  decide("ACCEPT");
  await screen.findByText(/版本冲突/);
  expect(btn("ACCEPT").disabled).toBe(true);
  expect(f).toHaveBeenCalledTimes(3);
  click("refresh-requirement");
  await state("REVIEWED");
  expect(btn("ACCEPT").disabled).toBe(true);
  expect(f.mock.calls.filter(([, init]) => init.method === "POST")).toHaveLength(1);
});

it.each([401, 403])("hides project records and decisions immediately after %i", async (code) => {
  const f = service(list, draft, code);
  render(entry());
  await select();
  await state("DRAFT");
  decide("RETURN");
  await screen.findByText(/无法访问此项目/);
  expect(screen.queryByText("internal details")).toBeNull();
  expect(document.querySelector("dialog[open], [data-requirement-state]")).toBeNull();
  expect(screen.queryByText(draft.design)).toBeNull();
  expect(f).toHaveBeenCalledTimes(3);
  expect(expire).toHaveBeenCalledTimes(code === 401 ? 1 : 0);
});

it("prevents writes after sales close, including a dialog opened before the change", async () => {
  const f = service(list, draft);
  const page = render(entry());
  await select();
  await state("DRAFT");
  click("DEFER");
  page.rerender(entry("reviewer", true));
  expect(document.querySelector("dialog[open]")).toBeNull();
  expect(btn("edit-requirement")).toBeNull();
  expect(btn("DEFER")).toBeNull();
  expect(f).toHaveBeenCalledTimes(2);
});

it("reuses one intent key only for a retry of the same draft", async () => {
  const f = service(list, draft, 503, { ...draft, version: 2, title: "Changed" });
  render(entry("operator"));
  await select();
  await state("DRAFT");
  click("edit-requirement");
  fill("title", "Changed");
  click("SAVE");
  await screen.findByText(/提交结果暂时/);
  click("SAVE");
  await waitFor(() => expect(document.querySelector("[data-requirement-version='2']")).toBeTruthy());
  expect(f.mock.calls[2]?.[1].headers["Idempotency-Key"]).toBe(f.mock.calls[3]?.[1].headers["Idempotency-Key"]);
  expect(JSON.parse(f.mock.calls[3]?.[1].body)).toMatchObject({ title: "Changed", changes: [change], expectedVersion: 1 });
});

const second = { ...change, pipelineId: "tax", runId: "pipeline-run-" + "d".repeat(48) };
const checked = { ...change, status: "CHECKED", repositoryBindingId: "freight-source", changeNumber: 23,
  checkState: "SUCCEEDED", headCommit: "c".repeat(40), currentHead: "c".repeat(40),
  baseCommit: "a".repeat(40), currentBase: "a".repeat(40), mergeable: true };
const merged = { ...second, status: "MERGED", repositoryBindingId: "tax-source", changeNumber: 9,
  checkState: "SUCCEEDED", headCommit: "1".repeat(40), baseCommit: "2".repeat(40), mergeCommit: "3".repeat(40) };
const ready = { status: "READY", basisDigest: "sha256:" + "1".repeat(64), canSubmit: true };
function withWorkflow<T extends { items: { status: string; checkState: string }[]; admission?: {
  status: string; last?: { provenanceStatus?: string; definitionVersion: number }
} }>(
  input: T, submit = "PASSED", approve = submit, review = "REVIEWED"
) {
  const { last, status } = input.admission ?? {};
  const origin = !last ? "NOT_STARTED" : status === "EXPIRED" ? "EXPIRED" :
    status === "CANCELLED" || status === "RETURNED" ? "INVALIDATED" :
      last.definitionVersion === 1 ? "LEGACY" : last.provenanceStatus!;
  const needs = ["review", ...input.items.map((_, i) => "source-" + (i + 1))];
  const nodes = [
    { id: "review", kind: "REQUIREMENT_REVIEW", needs: [], state: review },
    ...input.items.flatMap(({ checkState, status }, i) => [
      { id: "run-" + (i + 1), kind: "RUN_RESULT", needs: [], state: checkState, itemOrdinal: i + 1 },
      { id: "source-" + (i + 1), kind: "SOURCE_CHECK", needs: ["run-" + (i + 1)], state: status, itemOrdinal: i + 1 }
    ]),
    { id: "submit", kind: "SUBMISSION_GATE", needs, state: submit },
    { id: "origin", kind: "EXECUTION_ORIGIN", needs: ["submit"], state: origin },
    { id: "approve", kind: "APPROVAL_GATE", needs: [...needs, "origin"],
      state: submit === "PASSED" && ["NOT_STARTED", "EXPIRED", "INVALIDATED"].includes(origin) ? "WAITING_PROVENANCE" : approve },
    { id: "admission", kind: "HUMAN_ADMISSION", needs: ["submit", "approve"], state: input.admission?.status ?? "NOT_STARTED" }
  ];
  return { ...input, workflow: { definitionId: "requirement-integration", definitionVersion: 2,
    definitionDigest: "sha256:" + (input.items.length === 1 ? "a" : "b").repeat(64),
    nodes: nodes.map(node => ({ ...node, kindVersion: 1 })) } };
}
const matched = withWorkflow({ ...base, requirementId: row.id, version: 2, observedAt: row.updatedAt,
  status: "CHECKED", items: [checked], admission: ready });
const moved = { ...checked, status: "BASE_CHANGED", currentBase: "e".repeat(40), mergeable: false };
const pair = { ...reviewed, changes: [change, second] };
const trial = { status: "PREPARED", mergeBase: "8".repeat(40), archiveDigest: "sha256:" + "7".repeat(64) };
const member = { id: row.id, title: row.title, version: 2, state: "REVIEWED", admission: "APPROVED",
  basisDigest: ready.basisDigest, decisionVersion: 2, runIds: [change.runId] };
const shared = { ...member, id: "reward", title: "Loyalty", runIds: [change.runId, second.runId] };
const releaseReview = { ...base, release: row.release, observedAt: row.updatedAt,
  policy: { version: 0, digest: change.inputDigest, limits: { maxRequirements: 20, maxWindowMinutes: 1440 } },
  status: "READY", digest: change.inputDigest, members: [member, shared], conflicts: [],
  items: [{ ...checked, mergeTrial: trial }, { ...checked, ...second, repositoryBindingId: "tax-source", mergeTrial: trial }] };
const conflict = { firstRunId: change.runId, secondRunId: second.runId };
async function selectVersion() {
  render(entry());
  await screen.findByText(row.title);
  expect(btn("release-integration")).toBeNull();
  fill("requirement-release", row.release);
  click("filter-release");
  await waitFor(() => expect(btn("release-integration")).toBeTruthy());
}
const releaseState = (value: string) => waitFor(() =>
  expect(document.querySelector("[data-release-integration]")?.getAttribute("data-release-integration")).toBe(value));

const queued = { attempt: 1, digest: releaseReview.digest, status: "QUEUED", requestedAt: row.updatedAt, hostRunId: second.runId };
const passed = { ...queued, status: "PASSED", completedAt: row.updatedAt, archiveDigest: trial.archiveDigest,
  receiptDigest: "sha256:" + "6".repeat(64), test: "PASSED", vet: "PASSED" };

const partMerged = { ...releaseReview, status: "PARTIAL", digest: ready.basisDigest,
  members: [member, { ...shared, admission: "PARTIAL" }], items: [releaseReview.items[0], { ...merged, mergeTrial: trial }] };
const remaining = { runId: change.runId, status: "REMAINING" };
const sameTree = { runId: second.runId, status: "MATCHED", archiveDigest: trial.archiveDigest };
const compared = { status: "REMAINING", items: [remaining, sameTree], prior: passed };

it("compares target code only on request and never uses a prior check as the current attempt", async () => {
  const proof = { ...partMerged, reconciliation: compared };
  const f = service(list, list, partMerged, proof, partMerged, { ...partMerged, reconciliation: {
    status: "BLOCKED", reason: "SOURCE", items: [remaining, { runId: second.runId, status: "MOVED" }] } }, 409, partMerged, 403);
  await selectVersion();
  click("release-integration");
  await releaseState("PARTIAL");
  expect(document.querySelector("[data-reconciliation]")).toBeNull();
  expect(f).toHaveBeenCalledTimes(3);
  click("reconcile-release");
  await waitFor(() => expect(document.querySelector("[data-reconciliation=REMAINING]")).toBeTruthy());
  expect(document.querySelector("[data-merge-comparison=MATCHED]")?.textContent).toContain(trial.archiveDigest);
  expect(document.querySelector("[data-prior-joint]")?.textContent).toContain(passed.receiptDigest);
  expect(document.querySelector("[data-joint-check]")).toBeNull();
  expect(btn("prepare-joint")).toBeNull();
  const [url, init] = f.mock.calls[3]!;
  expect(url).toBe(installedRoutes.devops + "projects/sales/release-integration?" +
    new URLSearchParams({ release: row.release, reconcile: partMerged.digest }));
  expect(init.method).toBe("GET");
  click("refresh-release-integration");
  await releaseState("PARTIAL");
  expect(f.mock.calls[4]?.[0]).toBe(f.mock.calls[2]?.[0]);
  expect(document.querySelector("[data-reconciliation]")).toBeNull();
  click("reconcile-release");
  await waitFor(() => expect(document.querySelector("[data-merge-comparison=MOVED]")).toBeTruthy());
  expect(document.body.textContent).not.toContain(passed.receiptDigest);
  click("reconcile-release");
  await releaseState("changed");
  expect(document.querySelector("[data-reconciliation]")).toBeNull();
  expect(btn("reconcile-release")).toBeNull();
  click("refresh-release-integration");
  await releaseState("PARTIAL");
  click("reconcile-release");
  await waitFor(() => expect(document.querySelector("dialog[open]")).toBeNull());
  expect(document.body.textContent).not.toContain(row.title);
  expect(f).toHaveBeenCalledTimes(9);
});

it("rejects unsolicited or inconsistent evidence and requires a passing prior receipt for multiple runs", async () => {
  const invalid = [null, undefined, { ...compared, prior: undefined }, { ...compared, prior: queued },
    { ...compared, prior: { ...passed, digest: partMerged.digest } }, { ...compared, prior: { ...passed, hostRunId: "other" } },
    { ...compared, items: [sameTree, remaining] }, { ...compared, items: [remaining] }, { ...compared, status: "MATCHED" },
    { ...compared, items: [remaining, { ...sameTree, archiveDigest: change.inputDigest }] },
    { ...compared, items: [remaining, { ...sameTree, status: "DIFFERENT" }] },
    { ...compared, items: [remaining, { ...sameTree, status: "MOVED" }] },
    { ...compared, status: "BLOCKED", reason: "ADMISSION" },
    { ...compared, status: "BLOCKED", reason: "SOURCE", prior: undefined }];
  const one = { ...partMerged, status: "MERGED", members: [{ ...member, admission: "MERGED", runIds: [second.runId] }],
    items: [partMerged.items[1]], reconciliation: { status: "MATCHED", items: [sameTree] } };
  service(one, { ...one, digest: trial.archiveDigest }, ...invalid.map(reconciliation => ({ ...partMerged, reconciliation })),
    one, { ...partMerged, reconciliation: { status: "BLOCKED", reason: "JOINT", items: compared.items } });
  const client = requirementsClient("store", project.id, "session", installedRoutes);
  const read = () => client.releaseIntegration(row.release, new AbortController().signal, partMerged.digest);
  await expect(client.releaseIntegration(row.release, new AbortController().signal)).rejects.toThrow();
  await expect(read()).rejects.toThrow();
  for (const proof of invalid) await expect(read(), JSON.stringify(proof)).rejects.toThrow();
  expect((await read()).reconciliation?.status).toBe("MATCHED");
  expect((await read()).reconciliation?.reason).toBe("JOINT");
});

async function openJoint() {
  await selectVersion();
  click("release-integration");
  await releaseState("READY");
  fill("joint-host", second.runId);
  click("prepare-joint");
}
it("submits only the selected host of this complete release, then reads evidence on demand", async () => {
  const f = service(list, list, releaseReview, { ...releaseReview, joint: queued }, { ...releaseReview, joint: passed });
  await openJoint();
  click("cancel-joint");
  expect(f).toHaveBeenCalledTimes(3);
  click("prepare-joint");
  click("start-joint");
  await waitFor(() => expect(document.querySelector("[data-joint-check=QUEUED]")).toBeTruthy());
  expect(btn("prepare-joint")).toBeNull();
  expect(f).toHaveBeenCalledTimes(4);
  const [url, init] = f.mock.calls[3]!;
  expect(url).toBe(installedRoutes.devops + "projects/sales/release-integration");
  expect(init.method).toBe("POST");
  expect(init.headers["Idempotency-Key"]).toBeTruthy();
  expect(JSON.parse(init.body)).toEqual({ release: row.release, digest: releaseReview.digest, expectedAttempt: 0, hostRunId: second.runId });
  click("refresh-release-integration");
  await waitFor(() => expect(document.querySelector("[data-joint-check=PASSED]")?.textContent).toContain(passed.receiptDigest));
  expect(f).toHaveBeenCalledTimes(5);
});

it.each([403, 409, 503])("removes joint results after a rejected or uncertain submission (%s)", async status => {
  const current = { ...releaseReview, joint: passed };
  const f = service(list, list, current, status, current, { ...releaseReview, joint: { ...queued, attempt: 2 } });
  await openJoint();
  click("start-joint");
  await waitFor(() => expect(document.querySelector("[data-joint-check]")).toBeNull());
  expect(document.body.textContent).not.toContain(passed.receiptDigest);
  expect(f).toHaveBeenCalledTimes(4);
  if (status === 403) return;
  await releaseState(status === 409 ? "changed" : "unknown");
  click("refresh-release-integration");
  await releaseState("READY");
  click("prepare-joint");
  click("start-joint");
  await waitFor(() => expect(document.querySelector("[data-joint-check=QUEUED]")).toBeTruthy());
  expect(JSON.parse(f.mock.calls[5]?.[1].body).expectedAttempt).toBe(1);
  expect(f.mock.calls[5]?.[1].headers["Idempotency-Key"]).toBe(f.mock.calls[3]?.[1].headers["Idempotency-Key"]);
});

it("does not show stale hosts, stages or unsigned results as current joint evidence", async () => {
  const invalid = [null, { ...queued, test: "PASSED" }, { ...passed, hostRunId: "other" }, { ...passed, digest: trial.archiveDigest },
    { ...passed, status: "FAILED" }, { ...passed, vet: "NOT_RUN" }, { ...passed, receiptDigest: undefined },
    { ...passed, archiveDigest: null }, { ...passed, completedAt: undefined }, { ...queued, requestedAt: "2099-04-01T00:00:00Z" }];
  service(...invalid.map(joint => ({ ...releaseReview, joint })), { ...releaseReview, joint: passed });
  const client = requirementsClient("store", project.id, "session", installedRoutes);
  for (const example of invalid) {
    await expect(client.releaseIntegration(row.release, new AbortController().signal), JSON.stringify(example)).rejects.toThrow();
  }
  await expect(client.startJoint(releaseReview as Parameters<typeof client.startJoint>[0], change.runId, "test",
    new AbortController().signal)).rejects.toThrow();
});

it("reads the whole version only on request, shares an MR across members and opens its exact historical revision", async () => {
  const f = service(list, { ...list, nextAfter: row.id + "." + "d".repeat(64) }, releaseReview, reviewed);
  await selectVersion();
  click("version-calendar");
  fill("requirement-release", "different");
  expect(btn("release-integration")).toBeNull();
  fill("requirement-release", row.release);
  expect(f).toHaveBeenCalledTimes(2);
  click("release-integration");
  await releaseState("READY");
  expect(document.querySelectorAll("[data-integration-member]")).toHaveLength(2);
  expect(document.querySelectorAll("[data-integration-run]")).toHaveLength(2);
  expect(f.mock.calls[2]?.[0]).toBe(installedRoutes.devops + "projects/sales/release-integration?release=2027.2");
  click("open-member-version");
  await state("REVIEWED");
  expect(document.querySelector("[data-history=true]")).toBeTruthy();
  expect(f.mock.calls[3]?.[0]).toBe(installedRoutes.devops + root + "/freight?version=2");
  expect(f.mock.calls.every(([, options]) => options.method === "GET")).toBe(true);
});

it("matches each version member to its own run when two checks share the pipeline and MR", async () => {
  const checks = [releaseReview.items[0]!, { ...releaseReview.items[0]!, runId: second.runId }];
  const members = [member, { ...shared, runIds: [second.runId] }];
  const reads = service(list, list, { ...releaseReview, members, items: checks });
  await selectVersion();
  click("release-integration");
  await releaseState("READY");
  for (const [index, item] of checks.entries()) {
    const label = "…" + item.runId.slice(-8);
    const ref = document.querySelector(`[data-integration-member="${members[index]!.id}"]`)!;
    expect(ref.textContent).toContain(label);
    const detail = document.querySelector(`[data-integration-run="${item.runId}"]`)!;
    expect(detail.querySelector("summary")!.textContent).toContain(label);
    expect(detail.querySelector("dl")!.textContent).toContain(item.runId);
  }
  expect(reads).toHaveBeenCalledTimes(3);
});

it("distinguishes competing changes and missing trial snapshots, discarding stale and forbidden reports", async () => {
  const blocked = { ...releaseReview, status: "BLOCKED" };
  const f = service(list, list, { ...blocked, conflicts: [conflict] }, { ...blocked, items: [checked, releaseReview.items[1]] }, 409, 403);
  await selectVersion();
  click("release-integration");
  await releaseState("BLOCKED");
  expect(document.querySelector("[data-branch-conflict]")).toBeTruthy();
  click("refresh-release-integration");
  await waitFor(() => expect(document.querySelector('[data-merge-trial="NONE"]')).toBeTruthy());
  expect(document.querySelector("[data-branch-conflict]")).toBeNull();
  click("refresh-release-integration");
  await releaseState("changed");
  expect(document.querySelector("[data-integration-member]")).toBeNull();
  expect(f).toHaveBeenCalledTimes(5);
  click("refresh-release-integration");
  await waitFor(() => expect(document.querySelector("dialog[open]")).toBeNull());
  expect(document.body.textContent).not.toContain(row.title);
  expect(f).toHaveBeenCalledTimes(6);
});

it("accepts bounded empty results, partial or completed merges and preserves distinct runs with identical MR numbers", async () => {
  const empty = { ...releaseReview, members: [], items: [], digest: undefined };
  const one = { ...member, admission: "MERGED" };
  const two = { ...shared, admission: "MERGED" };
  const both = [{ ...merged, ...change }, merged];
  const release = "仓库 + ship/1.4";
  const variants = [{ ...empty, status: "EMPTY" }, { ...empty, status: "LIMIT" }, releaseReview,
    { ...releaseReview, status: "PARTIAL", members: [member, { ...shared, admission: "PARTIAL" }],
      items: [releaseReview.items[0], merged] },
    { ...releaseReview, status: "MERGED", members: [one, two], items: both }];
  const f = service(...variants.map(v => ({ ...v, release })));
  const client = requirementsClient("store", project.id, "session", { devops: "/api/devops/v1/", hosting: "/api/paas/v1/" });
  for (const v of variants) {
    const actual = await client.releaseIntegration(release, new AbortController().signal);
    expect(actual.status).toBe(v.status);
  }
  expect(f.mock.calls[0]?.[0]).toBe("/api/devops/v1/projects/sales/release-integration?" + new URLSearchParams({ release }));
});

it("rejects an inconsistent release even with a favorable summary or a plausible partial page", async () => {
  const { items } = releaseReview;
  const invalid = [{ scope: { tenantId: "other" } }, { projectId: "other" }, { release: "other" }, { digest: "" },
    { status: "LIMIT" }, { status: "MERGED" }, { policy: { ...releaseReview.policy, version: -1 } },
    { members: [shared, member] }, { members: [member] }, { members: [member, member] },
    { members: [{ ...member, state: "DRAFT" }, shared] }, { members: [{ ...member, decisionVersion: 1 }, shared] },
    { members: [{ ...member, runIds: [] }, shared] }, { members: [{ ...member, runIds: [change.runId, change.runId] }, shared] },
    { items: [items[1], items[0]] }, { items: [items[0]] }, { items: [checked, items[1]] },
    { items: [items[0], { ...items[1], mergeable: false }] }, { conflicts: [conflict] },
    { status: "BLOCKED", conflicts: [conflict, conflict] },
    { status: "BLOCKED", conflicts: [{ ...conflict, secondRunId: change.runId }] }];
  service(...invalid.map(x => ({ ...releaseReview, ...x })));
  const client = requirementsClient("store", project.id, "session", installedRoutes);
  for (const v of invalid) {
    await expect(client.releaseIntegration(row.release, new AbortController().signal), JSON.stringify(v)).rejects.toThrow();
  }
});

const partial = withWorkflow({ ...matched, status: "PARTIAL", items: [{ ...moved, mergeTrial: trial }, merged],
  admission: { ...ready, canSubmit: false, status: "PARTIAL" } }, "PARTIAL");
const report = (status: string) => waitFor(() =>
  expect(document.querySelector("[data-integration-status]")?.getAttribute("data-integration-status")).toBe(status));

it.each([installedRoutes, { devops: "/api/devops/v1/", hosting: "/api/paas/v1/" } as const])(
  "checks only the current linked revision on demand via $devops and separates a base change from mergeability", async (routes) => {
    const f = service(list, pair, partial, withWorkflow({ ...partial, status: "MERGED",
      admission: { ...partial.admission, status: "MERGED" }, items: [{ ...merged, ...change }, merged] }, "MERGED"));
    render(<LocaleProvider><ProjectRequirements project={project} tenant="store" routes={routes}
      credential="session" salesClosed onBack={() => {}} onExpired={expire} /></LocaleProvider>);
    await select();
    await state("REVIEWED");
    expect(f).toHaveBeenCalledTimes(2);
    click("integration-review");
    await report("PARTIAL");
    const dialog = screen.getByRole("dialog");
    expect(dialog.textContent).toContain("只需跟进剩余 1 项");
    expect(dialog.querySelector("[data-merge-trial=PREPARED]")).toBeTruthy();
    expect(dialog.textContent).toContain(trial.archiveDigest);
    expect(dialog.textContent).toContain(trial.mergeBase);
    expect(dialog.textContent).toContain("不授予合入或发布权限");
    const first = dialog.querySelector('[data-integration-item="BASE_CHANGED"][data-integration-mergeable=false]')!;
    expect(first.querySelector("summary")?.textContent).toContain("基线已变化");
    expect(first.querySelector("summary")?.textContent).toContain("无法自动合入");
    expect(first.textContent).not.toContain("冲突");
    expect(first.textContent).toContain(moved.currentBase);
    expect(dialog.querySelector('[data-integration-pipeline="tax"]')?.textContent).toContain(merged.mergeCommit);
    expect(f).toHaveBeenCalledTimes(3);
    click("refresh-integration");
    expect(document.querySelector("[data-integration-status]")).toBeNull();
    await report("MERGED");
    expect(dialog.querySelectorAll("[data-integration-item=MERGED]")).toHaveLength(2);
    expect(dialog.textContent).not.toContain(moved.currentBase);
    expect(f).toHaveBeenCalledTimes(4);
    for (const [url, init] of f.mock.calls.slice(2)) {
      expect(url).toBe(routes.devops + root + "/freight/integration?version=2");
      expect(init).toMatchObject({ method: "GET", headers: { Authorization: "Bearer session" }, cache: "no-store" });
      expect(init.body).toBeUndefined();
    }
  });

const requested = { ...base, requirementId: row.id, requirementVersion: 2, release: row.release,
  version: 1, entry: 1, definitionVersion: 1, basisDigest: ready.basisDigest, requestedBy: "operator", actor: "operator",
  action: "SUBMIT", reason: "Scope verifiedDelivery", submittedAt: row.updatedAt, recordedAt: row.updatedAt, expiresAt: "2026-12-28T11:15:23.976545Z" };
const waiting = withWorkflow({ ...matched, admission: { ...ready, status: "WAITING_REVIEW", canSubmit: false, last: requested } });
const approval = { ...requested, version: 2, action: "APPROVE", actor: "reviewer" };
const approved = withWorkflow({ ...matched, admission: { ...waiting.admission, last: approval, status: "APPROVED" } });
const signed = { ...requested, definitionVersion: 2, provenanceStatus: "PASSED", provenanceDigest: "sha256:" + "9".repeat(64) };
const verified = { ...change, itemOrdinal: 1, status: "PASSED", reason: "VERIFIED", mode: "GRAPH",
  revisionDigest: changeRow.revisionDigest, archiveDigest: trial.archiveDigest, buildDigest: "sha256:" + "4".repeat(64),
  checkDigest: "sha256:" + "5".repeat(64), evidenceDigest: "sha256:" + "6".repeat(64), verificationAttempt: 2, signedResults: 6 };
const proof = { checker: "MATRIX_EXECUTION_ORIGIN", checkerVersion: 1, policy: "SIGNED_SOURCE", policyVersion: 1,
  entry: signed.entry, basisDigest: signed.basisDigest, issuedAt: signed.submittedAt, expiresAt: signed.expiresAt,
  status: signed.provenanceStatus, reportDigest: signed.provenanceDigest, items: [verified] };
const signedWaiting = withWorkflow({ ...matched, admission: { ...waiting.admission, last: signed }, provenance: proof });
const unsigned = { ...signed, provenanceStatus: "MISSING" };
const noSignature = { ...change, itemOrdinal: 1, status: "MISSING", reason: "NO_SIGNATURE" };
const missing = withWorkflow({ ...matched, status: "BLOCKED", items: [{ ...checked, status: "REVIEW_REQUIRED" }],
  admission: { ...waiting.admission, status: "PROVENANCE_BLOCKED", last: unsigned },
  provenance: { ...proof, status: "MISSING", items: [noSignature] } }, "PASSED", "BLOCKED");
const admission = (status: string) => waitFor(() => expect(document.querySelector("[data-integration-admission]")
  ?.getAttribute("data-integration-admission")).toBe(status));
const point = (id: string) => document.querySelector<HTMLElement>(`[data-admission-node="${id}"]`)!;
const option = (action: string) => document.querySelector<HTMLButtonElement>(`[data-admission-action="${action}"]`);
async function openAdmission(report: string, subject = "reviewer", closed = false) {
  render(entry(subject, closed));
  await select();
  await state("REVIEWED");
  click("integration-review");
  await admission(report);
}
function confirmAdmission(action: string) {
  fireEvent.click(option(action)!);
  const button = document.querySelector<HTMLButtonElement>(`[data-admission-confirm="${action}"]`)!;
  expect(button.disabled).toBe(true);
  fill("admission-reason", requested.reason);
  fireEvent.click(button);
}

it("submits only the exact reviewed selection and reads the live stage after each receipt", async () => {
  const cancelled = { ...signed, version: 2, action: "CANCEL" };
  const external = withWorkflow({ ...matched, status: "BLOCKED", items: [{ ...checked, status: "REVIEW_REQUIRED" }] },
    "PASSED", "WAITING_EXTERNAL");
  const f = service(list, reviewed, external, signed,
    withWorkflow({ ...external, provenance: proof, admission: { ...signedWaiting.admission, status: "WAITING_EXTERNAL" } },
      "PASSED", "WAITING_EXTERNAL"),
    signedWaiting, cancelled, withWorkflow({ ...matched, provenance: proof, admission: { ...ready, status: "CANCELLED", last: cancelled } }));
  await openAdmission("READY", "operator");
  expect(point("review")).toBeNull();
  click("admission-workflow");
  expect(point("review").dataset.state).toBe("REVIEWED");
  expect(point("source-1").dataset.state).toBe("REVIEW_REQUIRED");
  expect(point("submit").dataset.state).toBe("PASSED");
  expect(point("origin").dataset.state).toBe("NOT_STARTED");
  expect(point("approve").dataset.state).toBe("WAITING_PROVENANCE");
  expect(point("admission").dataset.state).toBe("READY");
  expect(f).toHaveBeenCalledTimes(3);
  expect(option("APPROVE")).toBeNull();
  confirmAdmission("SUBMIT");
  await admission("WAITING_EXTERNAL");
  expect(point("admission")).toBeNull();
  click("admission-workflow");
  expect(point("origin").dataset.state).toBe("PASSED");
  expect(point("approve").dataset.state).toBe("WAITING_EXTERNAL");
  expect(option("APPROVE")).toBeNull();
  click("refresh-integration");
  await admission("WAITING_REVIEW");
  expect(option("APPROVE")).toBeNull();
  expect(option("RETURN")).toBeNull();
  confirmAdmission("CANCEL");
  await admission("CANCELLED");
  click("admission-workflow");
  expect(point("origin").dataset.state).toBe("INVALIDATED");
  expect(point("approve").dataset.state).toBe("WAITING_PROVENANCE");
  expect(option("SUBMIT")).not.toBeNull();
  expect(f).toHaveBeenCalledTimes(8);
  const url = installedRoutes.devops + root + "/freight/integration";
  for (const [i, action, version] of [[3, "SUBMIT", 0], [6, "CANCEL", 1]] as const) {
    const [path, request] = f.mock.calls[i]!;
    expect(path).toBe(url);
    expect(request.method).toBe("POST");
    expect(request.headers["Idempotency-Key"]).toBeTruthy();
    expect(JSON.parse(request.body)).toEqual({ action, requirementVersion: 2, expectedVersion: version,
      basisDigest: ready.basisDigest, reason: requested.reason });
    expect(f.mock.calls[i + 1]![0]).toBe(url + "?version=2");
  }
});

it("requires an independent approval and distinguishes it from a confirmed merge", async () => {
  const f = service(list, reviewed, waiting, approval, approved, withWorkflow({ ...approved, status: "MERGED",
    admission: { ...approved.admission, status: "MERGED" }, items: [{ ...merged, ...change }] }, "MERGED"));
  await openAdmission("WAITING_REVIEW");
  expect(option("CANCEL")).toBeNull();
  expect(option("RETURN")).not.toBeNull();
  click("admission-workflow");
  expect(point("origin").dataset.state).toBe("LEGACY");
  expect(document.querySelector("[data-provenance-report]")).toBeNull();
  confirmAdmission("APPROVE");
  await admission("APPROVED");
  expect(JSON.parse(f.mock.calls[3]![1].body)).not.toHaveProperty("provenanceDigest");
  await report("CHECKED");
  expect(document.querySelector("[data-admission-action]")).toBeNull();
  expect(f).toHaveBeenCalledTimes(5);
  click("refresh-integration");
  await admission("MERGED");
  await report("MERGED");
  click("admission-workflow");
  expect(point("approve").dataset.state).toBe("MERGED");
  expect(option("APPROVE")).toBeNull();
});

it("opens the current origin report without another read and binds v2 approval to its digest", async () => {
  const last = { ...signed, version: 2, action: "APPROVE", actor: "reviewer" };
  const next = withWorkflow({ ...signedWaiting, admission: { ...signedWaiting.admission, status: "APPROVED", last } });
  const f = service(list, reviewed, signedWaiting, last, next);
  await openAdmission("WAITING_REVIEW");
  click("admission-workflow");
  expect(point("approve").dataset.state).toBe("PASSED");
  fireEvent.click(point("origin"));
  const details = document.querySelector<HTMLDetailsElement>("[data-provenance-report]")!;
  expect(details.open).toBe(true);
  expect(document.activeElement).toBe(details.querySelector("summary"));
  expect(details.textContent).toContain("不包含漏洞扫描");
  expect(document.querySelector("[data-provenance-status=PASSED]")?.getAttribute("data-provenance-entry")).toBe("1");
  const repo = details.querySelector("[data-provenance-item='1'][data-provenance-reason=VERIFIED]")!;
  fireEvent.click(repo.querySelector("summary")!);
  expect(repo.textContent).toContain("第 2 次");
  expect(repo.querySelector("[data-provenance-digest=evidenceDigest] summary")?.getAttribute("aria-label")).toBe(verified.evidenceDigest);
  expect(f).toHaveBeenCalledTimes(3);
  confirmAdmission("APPROVE");
  await admission("APPROVED");
  expect(JSON.parse(f.mock.calls[3]![1].body)).toEqual({ action: "APPROVE", requirementVersion: 2,
    expectedVersion: 1, basisDigest: ready.basisDigest, reason: requested.reason, provenanceDigest: signed.provenanceDigest });
  expect(f).toHaveBeenCalledTimes(5);
});

it("blocks unsigned evidence before external review, keeps return available and isolates a new entry", async () => {
  const last = { ...unsigned, version: 2, action: "RETURN", actor: "reviewer" };
  const returned = withWorkflow({ ...missing, admission: { ...ready, status: "RETURNED", last } });
  const resubmitted = { ...signed, version: 3, entry: 3, provenanceDigest: "sha256:" + "8".repeat(64) };
  const again = withWorkflow({ ...signedWaiting, admission: { ...waiting.admission, last: resubmitted },
    provenance: { ...proof, entry: 3, reportDigest: resubmitted.provenanceDigest } });
  const f = service(list, reviewed, missing, last, returned, again, 403);
  await openAdmission("PROVENANCE_BLOCKED");
  click("admission-workflow");
  expect(point("origin").dataset.state).toBe("MISSING");
  expect(point("approve").dataset.state).toBe("BLOCKED");
  expect(option("APPROVE")).toBeNull();
  fireEvent.click(point("origin"));
  const unsignedRow = document.querySelector("[data-provenance-reason=NO_SIGNATURE]")!;
  expect(unsignedRow.textContent).toContain("签名执行池重新核验，并更新关联运行");
  expect(unsignedRow.querySelector("[data-provenance-digest]")).toBeNull();
  confirmAdmission("RETURN");
  await admission("RETURNED");
  expect(JSON.parse(f.mock.calls[3]![1].body)).not.toHaveProperty("provenanceDigest");
  click("admission-workflow");
  expect(point("origin").dataset.state).toBe("INVALIDATED");
  expect(option("APPROVE")).toBeNull();
  click("refresh-integration");
  await admission("WAITING_REVIEW");
  expect(document.querySelector("[data-provenance-entry='3'] [data-provenance-digest=reportDigest] summary")
    ?.getAttribute("aria-label")).toBe(resubmitted.provenanceDigest);
  expect(document.querySelector("[data-provenance-entry='1']")).toBeNull();
  expect(option("APPROVE")).toBeTruthy();
  click("refresh-integration");
  await waitFor(() => expect(document.querySelector("[data-requirement-state], dialog[open]")).toBeNull());
  expect(document.querySelector("[data-provenance-entry]")).toBeNull();
});

it("accepts signed sequential evidence and marks it historical at the exact server deadline", async () => {
  const sequential = { ...signedWaiting, provenance: { ...proof, items: [{ ...verified, mode: "SEQUENTIAL", signedResults: 1 }] } };
  service(list, reviewed, sequential, withWorkflow({ ...sequential, observedAt: signed.expiresAt,
    admission: { ...signedWaiting.admission, status: "EXPIRED", canSubmit: true } }));
  await openAdmission("WAITING_REVIEW");
  expect(document.querySelector("[data-provenance-item]")?.textContent).toContain("顺序执行");
  click("refresh-integration");
  await admission("EXPIRED");
  click("admission-workflow");
  expect(point("origin").dataset.state).toBe("EXPIRED");
  expect(point("approve").dataset.state).toBe("WAITING_PROVENANCE");
  expect(option("APPROVE")).toBeNull();
  expect(document.querySelector("[data-provenance-report]")?.textContent).toContain("仅供回看");
});

it("does not downgrade new submissions or accept a different origin digest on approval or readback", async () => {
  const mismatch = { ...signed, version: 2, action: "APPROVE", actor: "reviewer", provenanceDigest: change.inputDigest };
  const confirmed = { ...mismatch, provenanceDigest: signed.provenanceDigest };
  const altered = withWorkflow({ ...signedWaiting, admission: { ...approved.admission, last: mismatch },
    provenance: { ...proof, reportDigest: mismatch.provenanceDigest } });
  const f = service(list, reviewed, matched, { ...requested, actor: "reviewer", requestedBy: "reviewer" }, signedWaiting, mismatch, signedWaiting, confirmed, altered);
  await openAdmission("READY", "reviewer");
  confirmAdmission("SUBMIT");
  await screen.findByText(/无法确认是否已记录/);
  expect(f).toHaveBeenCalledTimes(4);
  click("refresh-integration");
  await admission("WAITING_REVIEW");
  confirmAdmission("APPROVE");
  await screen.findByText(/无法确认是否已记录/);
  expect(f).toHaveBeenCalledTimes(6);
  click("refresh-integration");
  await admission("WAITING_REVIEW");
  confirmAdmission("APPROVE");
  await screen.findByText(/决定已记录/);
  expect(document.querySelector("[data-integration-admission], [data-provenance-status]")).toBeNull();
  expect(f).toHaveBeenCalledTimes(9);
});

it("rejects crossed entries, fabricated evidence, invalid result counts and unexpected v1 reports", async () => {
  const changes = [{ checker: "other" }, { checkerVersion: 2 }, { policy: "other" }, { policyVersion: 2 },
    { entry: 2 }, { reportDigest: change.inputDigest }, { basisDigest: change.inputDigest }, { status: "MISSING" },
    { issuedAt: signed.expiresAt }, { expiresAt: signed.submittedAt }, { items: [] }, { items: [verified, verified] },
    ...[{ itemOrdinal: 2 }, { pipelineId: "tax" }, { runId: second.runId }, { inputDigest: ready.basisDigest },
      { reason: "NO_SIGNATURE" }, { mode: "SEQUENTIAL" }, { mode: "unknown" }, { verificationAttempt: 0 },
      { verificationAttempt: 101 }, { signedResults: 1 }, { signedResults: 7 }, { signedResults: 2.5 },
      { revisionDigest: "bad" }, { archiveDigest: "" }, { buildDigest: "invalid" }, { checkDigest: "" },
      { evidenceDigest: "sha256:" + "A".repeat(64) }].map(patch => ({ items: [{ ...verified, ...patch }] }))];
  const invalid = [{ ...signedWaiting, provenance: undefined }, { ...waiting, provenance: proof },
    { ...matched, provenance: proof }, { ...waiting, admission: { ...waiting.admission, last: { ...requested, provenanceStatus: "PASSED" } } },
    { ...signedWaiting, provenance: { ...proof, items: [noSignature] } },
    { ...missing, provenance: { ...missing.provenance, items: [{ ...noSignature, evidenceDigest: verified.evidenceDigest }] } },
    { ...missing, admission: { ...missing.admission, status: "WAITING_EXTERNAL" } },
    ...changes.map(patch => ({ ...signedWaiting, provenance: { ...proof, ...patch } }))];
  service(reviewed, ...invalid);
  const client = requirementsClient("store", project.id, "session", installedRoutes);
  const signal = new AbortController().signal;
  const item = await client.get(row.id, undefined, signal);
  for (const i of invalid.keys()) await expect(client.integration(item, signal), String(i)).rejects.toThrow();
});

it("checks each repository in order and prioritizes a mismatch over missing evidence", async () => {
  const mismatch = { ...second, itemOrdinal: 2, status: "MISMATCH", reason: "MISMATCH" };
  const two = withWorkflow({ ...missing, status: "CHECKED", items: releaseReview.items,
    admission: { ...missing.admission, last: { ...unsigned, provenanceStatus: "MISMATCH" } },
    provenance: { ...proof, status: "MISMATCH", items: [noSignature, mismatch] } }, "PASSED", "BLOCKED");
  const client = requirementsClient("store", project.id, "session", installedRoutes);
  const signal = new AbortController().signal;
  service(pair, two, { ...two, provenance: { ...two.provenance, items: [mismatch, noSignature] } },
    { ...two, admission: missing.admission, provenance: { ...two.provenance, status: "MISSING" } });
  const item = await client.get(row.id, undefined, signal);
  expect((await client.integration(item, signal)).provenance?.status).toBe("MISMATCH");
  await expect(client.integration(item, signal)).rejects.toThrow();
  await expect(client.integration(item, signal)).rejects.toThrow();
});

it("accepts an origin block in a release only for a recorded and otherwise eligible request", async () => {
  const blocked = { ...shared, admission: "PROVENANCE_BLOCKED", decisionVersion: 1 };
  const view = { ...releaseReview, status: "BLOCKED", members: [member, blocked] };
  service(view, { ...view, members: [member, { ...blocked, decisionVersion: undefined }] },
    { ...view, items: [checked, { ...moved, ...second }] });
  const client = requirementsClient("store", project.id, "session", installedRoutes);
  const read = () => client.releaseIntegration(row.release, new AbortController().signal);
  expect((await read()).members[1]?.admission).toBe("PROVENANCE_BLOCKED");
  await expect(read()).rejects.toThrow();
  await expect(read()).rejects.toThrow();
});

it("keeps the graph, current inputs and last admission distinct after an evidence change", async () => {
  const next = "sha256:" + "d".repeat(64);
  const f = service(list, reviewed, withWorkflow({ ...waiting, admission: {
    ...waiting.admission, status: "CHANGED", basisDigest: next
  } }));
  await openAdmission("CHANGED");
  click("admission-workflow");
  const graph = document.querySelector("[data-admission-workflow]")!;
  expect(Array.from(graph.querySelectorAll("code"), e => e.textContent)).toEqual([
    waiting.workflow.definitionDigest, next, requested.basisDigest
  ]);
  expect(point("approve").dataset.state).toBe("PASSED");
  expect(point("admission").dataset.state).toBe("CHANGED");
  expect(option("APPROVE")).toBeNull();
  expect(f).toHaveBeenCalledTimes(3);
});

const originalEvidence = { ...evidence, repositoryBindingId: checked.repositoryBindingId,
  flow: { ...evidence.flow, completedAt: row.updatedAt } };
const originalTiming = { ...base, ...change, startedAt: row.updatedAt, completedAt: row.updatedAt,
  elapsedUs: 0, checkState: "SUCCEEDED", coverage: "MISSING", tasks: [] };
const verificationScope = { ...base, requirementId: row.id, requirementVersion: 2, itemOrdinal: 1,
  basisDigest: "sha256:" + "2".repeat(64) };
const initialVerification = { ...verificationScope, ...change, definitionId: "requirement-verification",
  definitionVersion: 1, instanceId: "sha256:" + "f".repeat(64), nodeId: "verify-1", reportTo: "WORKFLOW",
  revisionId: "pipeline-revision-" + "5".repeat(48), revisionDigest: changeRow.revisionDigest,
  changeNumber: checked.changeNumber, headCommit: checked.headCommit, baseCommit: checked.baseCommit,
  repositoryBindingId: checked.repositoryBindingId, entry: 0, eligible: true };
const verificationReceipt = { ...verificationScope, entry: 1, operationId: "operation-" + "e".repeat(64) };
const childRun = { runId: "pipeline-run-" + "c".repeat(48), inputDigest: change.inputDigest, changeNumber: checked.changeNumber,
  revisionDigest: changeRow.revisionDigest, headCommit: checked.headCommit, checkState: "VERIFYING", startedAt: row.updatedAt };
const activeVerification = { ...initialVerification, ...verificationReceipt, eligible: false, child: childRun };
const doneVerification = { ...activeVerification, eligible: true, child: { ...childRun, checkState: "FAILED", completedAt: row.updatedAt } };
const verificationPath = installedRoutes.devops + root + "/freight/verifications";
const latestVerification = verificationPath + "?version=2&item=1";
const verification = () => document.querySelector<HTMLElement>("[data-workflow-verification]")!;
const verifyState = (value: string) => waitFor(() => expect(verification()?.dataset.workflowVerification).toBe(value));
function workflowService(...replies: (number | object)[]) {
  return service(list, reviewed, matched, originalEvidence, originalTiming, ...replies);
}
async function showVerification(closed = false) {
  await openAdmission("READY", "reviewer", closed);
  click("admission-workflow");
  fireEvent.click(point("run-1"));
  await waitFor(() => expect(btn("workflow-verification")).toBeTruthy());
  click("workflow-verification");
}

it("keeps the original MR read-only, confirms separately, and reads back exactly the requested workflow entry", async () => {
  const f = workflowService(initialVerification, verificationReceipt, activeVerification, activeVerification);
  await showVerification();
  await verifyState("ready");
  expect(f.mock.calls.slice(5).map(([url]) => url)).toEqual([latestVerification]);
  expect(f.mock.calls.every(([, init]) => !init.method || init.method === "GET")).toBe(true);
  expect(verification().dataset.entry).toBe("0");
  click("start-verification");
  expect(verification().textContent).toContain(initialVerification.revisionId);
  expect(verification().textContent).toContain(initialVerification.inputDigest);
  expect(verification().textContent).toContain(initialVerification.basisDigest);
  click("cancel-verification");
  expect(document.activeElement).toBe(btn("start-verification"));
  click("start-verification");
  expect(f).toHaveBeenCalledTimes(6);
  click("confirm-verification");
  await waitFor(() => expect(verification()?.dataset.entry).toBe("1"));
  expect(f.mock.calls.slice(6).map(([url]) => url)).toEqual([verificationPath, latestVerification + "&entry=1"]);
  const init = f.mock.calls[6]![1];
  expect(init).toMatchObject({ method: "POST", cache: "no-store", headers: {
    "Idempotency-Key": expect.stringMatching(/^console-/), "Content-Type": "application/json", Authorization: "Bearer session" } });
  expect(JSON.parse(init.body)).toEqual({ requirementVersion: 2, itemOrdinal: 1, expectedEntry: 0,
    basisDigest: verificationScope.basisDigest });
  expect(document.querySelector("[data-child-run]")?.getAttribute("data-child-run")).toBe(childRun.runId);
  expect(btn("start-verification")).toBeNull();
  expect(point("run-1").dataset.state).toBe("SUCCEEDED");
  expect(option("SUBMIT")).toBeTruthy();
  click("latest-verification");
  await verifyState("ready");
  expect(f.mock.calls[8]![0]).toBe(latestVerification);
  expect(btn("start-verification")).toBeNull();
});

it.each(["verification-timing", "start-verification"])("isolates child logs until %s and distinguishes return from success", async action => {
  const task = { attempt: 1, startedAt: row.updatedAt, completedAt: row.updatedAt, elapsedUs: 0, reclaimed: false };
  const result = { ...originalTiming, runId: childRun.runId, checkState: "FAILED", coverage: "PARTIAL",
    execution: { revision: 3, revisionDigest: childRun.revisionDigest, checkout: { id: "CHECKOUT", version: 1, mode: "HEAD" },
      graph: { nodes: ["GO_TEST", "GO_VET"].map(id => ({ task: { id, version: 1 }, needs: [] })) } },
    tasks: [{ ...task, stage: "VERIFY", nodeStates: { GO_TEST: "FAILED", GO_VET: "PASSED" },
      nodeReceipts: { GO_TEST: { task: { id: "GO_TEST", version: 1 }, planDigest: "sha256:" + "2".repeat(64),
        toolchainImageDigest: "sha256:" + "3".repeat(64), sourceArchiveDigest: "sha256:" + "4".repeat(64),
        contentDigest: "sha256:" + "5".repeat(64) } } }, { ...task, stage: "REPORT" }] };
  const f = workflowService(doneVerification, result);
  f.mockImplementationOnce(() => new Promise(() => {}));
  await showVerification();
  await verifyState("ready");
  expect(f).toHaveBeenCalledTimes(6);
  const dialog = verification().closest("dialog")!;
  expect(dialog.dataset.size).toBe("default");
  click("verification-timing");
  expect(dialog.dataset.size).toBe("wide");
  const node = (id: string) => verification().querySelector<HTMLButtonElement>(`[data-run-node=${id}]`)!;
  await waitFor(() => expect(node("REPORT")?.dataset.nodeState).toBe("RETURNED"));
  expect(f.mock.calls[6]![0]).toBe(installedRoutes.devops + "projects/sales/changes/" + childRun.runId + "/timing?pipelineId=shipping");
  expect(verification().textContent).toContain("返回流程");
  expect(verification().textContent).not.toMatch(/仓库已确认|回写结果/);
  expect(node("GO_TEST").dataset.nodeState).toBe("FAILED");
  expect(verification().querySelector("[data-node-record=GO_TEST] [data-node-receipt=GO_TEST]")).toBeTruthy();
  expect(verification().querySelector("[data-node-receipt=GO_VET]")).toBeNull();
  fireEvent.click(node("GO_TEST"));
  await waitFor(() => expect(f).toHaveBeenCalledTimes(8));
  expect(f.mock.calls[7]![0]).toBe(installedRoutes.devops + "runs/" + childRun.runId +
    "/log-stream?afterSequence=0&lang=zh-CN&node=GO_TEST&attempt=1");
  click(action);
  expect(dialog.dataset.size).toBe("default");
  expect(f.mock.calls[7]![1].signal.aborted).toBe(true);
  expect(document.querySelector("[data-node-receipt]")).toBeNull();
  expect(point("run-1").dataset.state).toBe("SUCCEEDED");
  if (action === "start-verification") {
    click("cancel-verification");
    expect(document.activeElement).toBe(btn("start-verification"));
  }
  expect(f).toHaveBeenCalledTimes(8);
});

it("keeps parallel instances in the child attempt separate and returns focus when its log closes", async () => {
  const scripts = [1, 2, 3, 4].map(i => ({
    nodeId: "script-" + i, task: { id: "SOURCE_FILE_SIZE", version: 1 }, needs: i <= 2 ? [] : [i === 3 ? "GO_TEST" : "GO_VET"],
    script: { scriptDigest: "sha256:" + "7".repeat(64), fileSet: "GO", maxFileKiB: 32 }
  }));
  const checks = ["GO_TEST", "GO_VET"].map((id, i) => ({ task: { id, version: 1 }, needs: [scripts[i]!.nodeId] }));
  const clock = { reservedAt: row.updatedAt };
  const result = { ...base, ...change, runId: childRun.runId, startedAt: row.updatedAt, checkState: "VERIFYING", coverage: "OPEN",
    execution: { revision: 3, revisionDigest: childRun.revisionDigest, checkout: { id: "CHECKOUT", version: 1, mode: "HEAD" },
      graph: { nodes: [...checks, ...scripts] } },
    tasks: [{ stage: "VERIFY", attempt: 2, startedAt: row.updatedAt, reclaimed: false,
      nodeStates: { "script-1": "RESERVED", "script-2": "RESERVED" }, nodeTimings: { "script-1": clock, "script-2": clock } }] };
  const f = workflowService(activeVerification, result);
  f.mockImplementation(() => new Promise(() => {}));
  await showVerification();
  await verifyState("ready");
  click("verification-timing");
  const node = (id: string) => verification().querySelector<HTMLButtonElement>(`button[data-run-node="${id}"]`)!;
  await waitFor(() => expect(node("script-1")).toBeTruthy());
  expect(verification().querySelectorAll("[data-run-node]")).toHaveLength(8);
  expect(verification().querySelector("[data-run-needs=script-4]")?.textContent).toContain("GO_VET");
  for (const id of ["script-1", "script-2"]) {
    fireEvent.click(node(id));
    await waitFor(() => expect(f.mock.calls.at(-1)![0]).toBe(installedRoutes.devops + "runs/" + childRun.runId +
      "/log-stream?afterSequence=0&lang=zh-CN&node=" + id + "&attempt=2"));
  }
  expect(f.mock.calls.at(-2)![1].signal.aborted).toBe(true);
  expect(verification().querySelector("[data-node-stream]")?.getAttribute("data-node-stream")).toBe("script-2");
  click("close-log");
  expect(f.mock.calls.at(-1)![1].signal.aborted).toBe(true);
  expect(document.activeElement).toBe(node("script-2"));
  expect(verification().querySelector("[data-node-stream]")).toBeNull();
  click("verification-timing");
  expect(verification().closest("dialog")?.dataset.size).toBe("default");
});

it.each(["CANCELLED", "MANUAL_INTERVENTION"])("does not interpret a %s child as returned even with a closed report span", async checkState => {
  const closed = { ...doneVerification, child: { ...doneVerification.child, checkState } };
  const report = { stage: "REPORT", attempt: 1, startedAt: row.updatedAt, completedAt: row.updatedAt, elapsedUs: 0, reclaimed: false };
  const timing = { ...originalTiming, checkState, runId: childRun.runId, coverage: "PARTIAL", tasks: [report] };
  workflowService(closed, timing, { ...timing, tasks: [{ ...report, reportConfirmed: true }] });
  await showVerification();
  await verifyState("ready");
  click("verification-timing");
  await waitFor(() => expect(verification().querySelector("[data-change-timing=ready]")).toBeTruthy());
  expect(verification().textContent).toContain("尚未核实本次结果已返回流程。");
  expect(verification().textContent).not.toContain("本次核验结果已返回流程。");
  click("verification-timing");
  click("verification-timing");
  await verifyState("changed");
  expect(verification().querySelector("[data-child-run]")).toBeNull();
  expect(btn("start-verification")).toBeNull();
});

it("never offers a start from a historical entry or on a closed subscription", async () => {
  const newest = { ...doneVerification, entry: 2, operationId: "operation-" + "6".repeat(64),
    child: { ...doneVerification.child, runId: "pipeline-run-" + "f".repeat(48) } };
  const f = workflowService(newest, { ...doneVerification, eligible: false }, newest);
  await showVerification(true);
  await verifyState("ready");
  expect(btn("start-verification")).toBeNull();
  click("previous-verification");
  await waitFor(() => expect(verification()?.dataset.entry).toBe("1"));
  expect(f.mock.calls[6]![0]).toBe(latestVerification + "&entry=1");
  expect(btn("start-verification")).toBeNull();
  expect(verification().textContent).not.toContain(newest.child.runId);
  click("latest-verification");
  await waitFor(() => expect(verification()?.dataset.entry).toBe("2"));
  expect(btn("start-verification")).toBeNull();
});

it.each([429, 503])("rechecks an unknown %s by GET and uses the same intent key only after a second confirmation", async code => {
  const f = workflowService(initialVerification, code, initialVerification, 409, doneVerification, 403);
  await showVerification();
  await verifyState("ready");
  click("start-verification");
  click("confirm-verification");
  await verifyState("unknown");
  expect(f).toHaveBeenCalledTimes(7);
  expect(btn("confirm-verification")).toBeNull();
  click("refresh-verification");
  await verifyState("ready");
  expect(f.mock.calls[7]![0]).toBe(latestVerification);
  click("start-verification");
  click("confirm-verification");
  await verifyState("changed");
  expect(f.mock.calls[8]![1].headers["Idempotency-Key"]).toBe(f.mock.calls[6]![1].headers["Idempotency-Key"]);
  expect(btn("start-verification")).toBeNull();
  click("refresh-verification");
  await verifyState("ready");
  expect(verification().textContent).toContain(childRun.runId);
  click("refresh-verification");
  await verifyState("denied");
  expect(document.querySelector("[data-child-run]")).toBeNull();
  expect(btn("start-verification")).toBeNull();
});

it("does not expose a child if the operation on readback differs from the receipt", async () => {
  const f = workflowService(initialVerification, verificationReceipt, { ...activeVerification, operationId: "operation-" + "4".repeat(64) });
  await showVerification();
  await verifyState("ready");
  click("start-verification");
  click("confirm-verification");
  await verifyState("changed");
  expect(btn("verification-timing")).toBeNull();
  expect(f).toHaveBeenCalledTimes(8);
});

it("rejects foreign definitions, identity or snapshots and an invalid or recycled child", async () => {
  const patches = [
    { scope: { tenantId: "other" } }, { projectId: "other" }, { requirementVersion: 3 }, { requirementId: "other" },
    { itemOrdinal: 2 }, { definitionId: "requirement-integration" }, { definitionVersion: 2 }, { nodeId: "verify-2" },
    { basisDigest: "v1" }, { instanceId: "invalid" }, { revisionId: "current" }, { revisionDigest: change.inputDigest },
    { baseCommit: checked.headCommit }, { repositoryBindingId: "other" }, { runId: childRun.runId }, { changeNumber: 42 },
    { reportTo: "REPOSITORY" }, { eligible: "true" }, { entry: 0 }, { operationId: "invalid" }, { child: null },
    ...[{ runId: change.runId }, { inputDigest: ready.basisDigest }, { headCommit: checked.baseCommit },
      { revisionDigest: ready.basisDigest }, { checkState: "SUCCEEDED" }, { completedAt: row.updatedAt },
      { startedAt: "yesterday" }].map(patch => ({ child: { ...childRun, ...patch } }))
  ];
  const f = workflowService(...patches.map(p => ({ ...activeVerification, ...p })));
  await showVerification();
  for (const [index] of patches.entries()) {
    if (index > 0) click("refresh-verification");
    await verifyState("changed");
    expect(btn("verification-timing")).toBeNull();
    expect(btn("start-verification")).toBeNull();
  }
  expect(f).toHaveBeenCalledTimes(patches.length + 5);
});

it("loads only the selected run, drops late evidence and cancels on collapse", async () => {
  const f = service(list, pair, partial);
  let late!: (value: Response) => void;
  f.mockImplementationOnce(() => new Promise<Response>(resolve => { late = resolve; }));
  f.mockResolvedValueOnce(Response.json({ ...evidence, ...second, repositoryBindingId: merged.repositoryBindingId,
    flow: { ...evidence.flow, runId: second.runId, changeNumber: merged.changeNumber,
      headCommit: merged.headCommit, completedAt: row.updatedAt } }));
  f.mockResolvedValueOnce(Response.json({ ...base, ...second, startedAt: row.updatedAt, completedAt: row.updatedAt,
    elapsedUs: 0, checkState: "SUCCEEDED", coverage: "MISSING", tasks: [] }));
  f.mockImplementationOnce(() => new Promise(() => {}));
  await openAdmission("PARTIAL");
  click("admission-workflow");
  expect(point("submit").dataset.state).toBe("PARTIAL");
  expect(point("approve").dataset.state).toBe("PARTIAL");
  expect(f).toHaveBeenCalledTimes(3);
  fireEvent.click(point("run-1"));
  await waitFor(() => expect(f).toHaveBeenCalledTimes(4));
  fireEvent.click(point("run-2"));
  expect(f.mock.calls[3]![1].signal.aborted).toBe(true);
  late(Response.json(evidence));
  await waitFor(() => expect(document.querySelector("[data-workflow-pipeline=tax] [data-change-timing=ready]")).toBeTruthy());
  const path = installedRoutes.devops + "projects/sales/changes/";
  expect(f.mock.calls.slice(3).map(([url]) => url)).toEqual([path + change.runId + "?pipelineId=shipping",
    path + second.runId + "?pipelineId=tax", path + second.runId + "/timing?pipelineId=tax"]);
  fireEvent.click(point("run-1"));
  expect(document.querySelector("[data-workflow-pipeline=tax]")).toBeNull();
  await waitFor(() => expect(f).toHaveBeenCalledTimes(7));
  click("admission-workflow");
  expect(f.mock.calls[6]![1].signal.aborted).toBe(true);
  expect(document.querySelector("[data-workflow-pipeline]")).toBeNull();
});

it.each([{ checkState: "VERIFYING" }, { headCommit: "b".repeat(40) }, { changeNumber: 44 }])(
  "does not update the admission snapshot or read timing for a changed run %j", async patch => {
    const f = service(list, reviewed, matched, { ...evidence, repositoryBindingId: checked.repositoryBindingId,
      flow: { ...evidence.flow, ...patch } });
    await openAdmission("READY");
    click("admission-workflow");
    fireEvent.click(point("run-1"));
    await screen.findByText(/请刷新合入情况/);
    expect(point("run-1").dataset.state).toBe("SUCCEEDED");
    expect(btn("refresh-workflow-pipeline")).toBeNull();
    expect(f).toHaveBeenCalledTimes(4);
  });

it("compares the captured base only, never the current remote or merge base, and clears revoked evidence", async () => {
  const current = withWorkflow({ ...matched, status: "BLOCKED", items: [{ ...moved, mergeTrial: trial }],
    admission: { ...ready, status: "BLOCKED", canSubmit: false } }, "BLOCKED");
  const record = { ...evidence, repositoryBindingId: checked.repositoryBindingId,
    flow: { ...evidence.flow, completedAt: row.updatedAt } };
  const timing = (trustedBaseCommit: string) => ({ ...base, ...change, startedAt: row.updatedAt, completedAt: row.updatedAt,
    elapsedUs: 0, firstClaimUs: 0, checkState: "SUCCEEDED", coverage: "PARTIAL", tasks: [
      { stage: "FETCH", attempt: 1, startedAt: row.updatedAt, completedAt: row.updatedAt, elapsedUs: 0, reclaimed: false,
        checkout: { id: "CHECKOUT", version: 1, mode: "MERGE_CANDIDATE" },
        snapshot: { trustedBaseCommit, headCommit: checked.headCommit, mergeBase: trial.mergeBase,
          pathCount: 1, expandedBytes: 512, archiveBytes: 318, archiveDigest: trial.archiveDigest } }
    ] });
  const f = service(list, reviewed, current, record, timing(moved.baseCommit), record, timing(moved.currentBase), 403);
  await openAdmission("BLOCKED");
  click("admission-workflow");
  fireEvent.click(point("run-1"));
  await waitFor(() => expect(document.querySelector("[data-change-timing=ready]")).toBeTruthy());
  click("refresh-workflow-pipeline");
  await screen.findByText(/请刷新合入情况/);
  expect(document.querySelector("[data-change-timing=ready]")).toBeNull();
  expect(f).toHaveBeenCalledTimes(7);
  click("refresh-integration");
  await screen.findByText(/无法访问此项目/);
  expect(document.querySelector("[data-admission-workflow], [data-workflow-pipeline], [data-integration-status]")).toBeNull();
});

it("rejects an unknown definition, altered dependencies, task identity, scope or gate outcome", async () => {
  const { workflow } = partial;
  const { nodes } = workflow;
  const mutate = (index: number, patch: object) =>
    ({ ...workflow, nodes: nodes.map((node, i) => i === index ? { ...node, ...patch } : node) });
  const variants = [null, undefined, { ...workflow, definitionId: "unknown" }, { ...workflow, definitionVersion: 1 },
    { ...workflow, definitionDigest: "bad" }, { ...workflow, nodes: nodes.slice(1) },
    { ...workflow, nodes: [nodes[1], nodes[0], ...nodes.slice(2)] },
    mutate(0, { state: "DRAFT" }), mutate(0, { itemOrdinal: 1 }), mutate(1, { itemOrdinal: 2 }),
    mutate(1, { kindVersion: 2 }), mutate(1, { kind: "OTHER" }), mutate(1, { state: "FAILED" }),
    mutate(2, { needs: ["run-2"] }), mutate(2, { id: "run-1" }), mutate(3, { parameter: "extra" }),
    mutate(4, { itemOrdinal: undefined }), mutate(5, { needs: ["review", "source-2", "source-1"] }),
    mutate(5, { needs: ["review", "source-1"] }), mutate(6, { state: "PASSED" }),
    mutate(6, { kindVersion: 2 }), mutate(6, { itemOrdinal: 1 }), mutate(6, { needs: [] }),
    mutate(7, { needs: ["review", "source-1", "source-2"] }), mutate(7, { state: "APPROVED" }), mutate(8, { needs: ["submit"] })];
  service(pair, ...variants.map(workflow => ({ ...partial, workflow })));
  const client = requirementsClient("store", project.id, "session", installedRoutes);
  const signal = new AbortController().signal;
  const item = await client.get(row.id, undefined, signal);
  for (let i = 0; i < variants.length; i++) await expect(client.integration(item, signal)).rejects.toThrow();
});

it("allows returning an unavailable check but never self-approval, automatic resubmission or stale confirmation", async () => {
  const f = service(list, reviewed, withWorkflow({ ...waiting, status: "BLOCKED", items: [moved],
    admission: { ...waiting.admission, status: "CHANGED" } }, "BLOCKED"), 409, reviewed);
  await openAdmission("CHANGED");
  expect(option("APPROVE")).toBeNull();
  confirmAdmission("RETURN");
  await waitFor(() => expect(btn("reload-requirement")).not.toBeNull());
  expect(document.querySelector("[data-integration-admission], [data-integration-item]")).toBeNull();
  expect(f).toHaveBeenCalledTimes(4);
  click("reload-requirement");
  await state("REVIEWED");
  expect(f).toHaveBeenCalledTimes(5);
});

it("drops contradictory decisions and waits for explicit refresh after a failed confirmation read", async () => {
  const f = service(list, reviewed, waiting, { ...approval, actor: "other" }, waiting, approval, 503, approved);
  await openAdmission("WAITING_REVIEW");
  confirmAdmission("APPROVE");
  await screen.findByText(/无法确认是否已记录/);
  expect(f).toHaveBeenCalledTimes(4);
  click("refresh-integration");
  await admission("WAITING_REVIEW");
  confirmAdmission("APPROVE");
  await screen.findByText(/决定已记录/);
  expect(document.querySelector("[data-integration-admission]")).toBeNull();
  expect(f.mock.calls[3]![1].headers["Idempotency-Key"]).toBe(f.mock.calls[5]![1].headers["Idempotency-Key"]);
  click("refresh-integration");
  await admission("APPROVED");
});

it.each([401, 403, 404])("clears the entire selection on a %i decision response", async code => {
  service(list, reviewed, waiting, code);
  await openAdmission("WAITING_REVIEW");
  confirmAdmission("APPROVE");
  await waitFor(() => expect(document.querySelector("[data-requirement-state], dialog[open]")).toBeNull());
  expect(expire).toHaveBeenCalledTimes(code === 401 ? 1 : 0);
});

it("does not offer decisions when sales are closed", async () => {
  service(list, reviewed, waiting);
  await openAdmission("WAITING_REVIEW", "reviewer", true);
  expect(document.querySelector("[data-admission-action]")).toBeNull();
});

it("rejects inconsistent actors, scope, versions, approval, lifetime and entry evidence", async () => {
  const cases = [undefined, null, { ...waiting.admission, canSubmit: true }, { ...waiting.admission, status: "APPROVED" },
    ...[{ requestedBy: approval.actor }, { projectId: "other" }, { actor: draft.owner }, { requirementVersion: 1 }, { definitionVersion: 2 },
      { entry: 2 }, { basisDigest: change.inputDigest }, { expiresAt: row.updatedAt }, { release: "wrong" }
    ].map(patch => ({ ...approved.admission, last: { ...approval, ...patch } }))];
  const client = requirementsClient("store", project.id, "session", installedRoutes);
  const signal = new AbortController().signal;
  service(reviewed, ...cases.map(admission => ({ ...approved, admission })));
  const item = await client.get(row.id, undefined, signal);
  for (let i = 0; i < cases.length; i++) await expect(client.integration(item, signal)).rejects.toThrow();
});

it("uses the precise server deadline and labels earlier approval as history when the head moves", async () => {
  service(list, reviewed, { ...approved, observedAt: "2026-12-28T11:15:23.976544Z" },
    withWorkflow({ ...approved, observedAt: requested.expiresAt, admission: { ...approved.admission, status: "EXPIRED", canSubmit: true } }),
    withWorkflow({ ...approved, status: "BLOCKED", admission: { ...approved.admission, status: "CHANGED" },
      items: [{ ...checked, status: "HEAD_CHANGED", currentHead: "f".repeat(40) }] }, "BLOCKED"));
  await openAdmission("APPROVED");
  expect(screen.getByRole("dialog").textContent).toContain("有效期至");
  click("refresh-integration");
  await admission("EXPIRED");
  expect(option("SUBMIT")).not.toBeNull();
  click("refresh-integration");
  await admission("CHANGED");
  expect(screen.getByRole("dialog").textContent).toContain("历史决定 · 已批准");
  expect(screen.getByRole("dialog").textContent).not.toContain("有效期至");
  expect(document.querySelector("[data-admission-action]")).toBeNull();
});

it("shows the actual check state and keeps a conflicting or pending trial out of admission", async () => {
  const blocked = { ...matched, status: "BLOCKED", admission: { ...ready, canSubmit: false, status: "BLOCKED" } };
  const item = { ...checked, status: "CHECK_INCOMPLETE", currentHead: undefined, currentBase: undefined, mergeable: undefined };
  service(list, reviewed,
    withWorkflow({ ...blocked, items: [{ ...item, checkState: "VERIFYING", mergeTrial: trial }] }, "BLOCKED"),
    withWorkflow({ ...blocked, items: [{ ...item, checkState: "FAILED", mergeTrial: { status: "CONFLICT" } }] }, "BLOCKED"));
  render(entry());
  await select();
  await state("REVIEWED");
  click("integration-review");
  await admission("BLOCKED");
  const summary = () => document.querySelector("[data-integration-item] > summary")!.textContent;
  expect(summary()).toContain("检查中");
  expect(summary()).toContain("已生成试合快照");
  expect(option("SUBMIT")).toBeNull();
  click("refresh-integration");
  await waitFor(() => expect(summary()).toContain("试合文件冲突"));
  expect(summary()).toContain("失败");
  expect(summary()).not.toContain("待处理");
  expect(screen.getByRole("dialog").textContent).not.toContain(trial.archiveDigest);
  expect(option("SUBMIT")).toBeNull();
});

it("invalidates a stale review, requires an explicit reload and never checks history or an empty selection", async () => {
  const f = service(list, reviewed, matched, 409, { ...accepted, changes: [change] }, reviewed, { ...defect, changes: [] });
  render(entry());
  await select();
  await state("REVIEWED");
  click("integration-review");
  await report("CHECKED");
  click("refresh-integration");
  await screen.findByText(/重新读取当前版本/);
  expect(btn("refresh-integration")).toBeNull();
  expect(document.querySelector("[data-integration-item]")).toBeNull();
  expect(f).toHaveBeenCalledTimes(4);
  click("reload-requirement");
  await state("ACCEPTED");
  expect(f.mock.calls[4]?.[0]).toBe(installedRoutes.devops + root + "/freight");
  expect(screen.queryByRole("dialog")).toBeNull();
  click("previous-version");
  await state("REVIEWED");
  expect(btn("integration-review")).toBeNull();
  click("refresh-requirement");
  await state("DEFECT");
  expect(btn("integration-review")).toBeNull();
  expect(f).toHaveBeenCalledTimes(7);
});

it.each([401, 403])("clears requirement and merge evidence on %i, even after a successful read", async (code) => {
  service(list, reviewed, matched, code);
  render(entry());
  await select();
  await state("REVIEWED");
  click("integration-review");
  await report("CHECKED");
  click("refresh-integration");
  await screen.findByText(/无法访问此项目/);
  expect(document.querySelector("dialog[open], [data-requirement-state], [data-integration-status]")).toBeNull();
  expect(screen.queryByText(row.title)).toBeNull();
  expect(expire).toHaveBeenCalledTimes(code === 401 ? 1 : 0);
});

it("rejects mixed scope, reordered inputs, invalid commit pairs, fabricated evidence and a misleading summary", async () => {
  const client = requirementsClient("store", project.id, "session", installedRoutes);
  const signal = new AbortController().signal;
  const malformed = [
    { scope: { tenantId: "elsewhere" } }, { projectId: "other" }, { requirementId: "other" }, { version: 1 },
    { observedAt: "2027-02-30T08:20:00Z" }, { items: [merged, moved] }, { items: [moved] }, { status: "MERGED" },
    ...[{ pipelineId: "other" }, { runId: second.runId }, { inputDigest: "sha256:" + "a".repeat(64) }, { changeNumber: 0 },
      { repositoryBindingId: "invalid/" }, { headCommit: "c" }, { baseCommit: "a".repeat(48) }, { checkState: "PASS" },
      { status: "UNKNOWN" }, { mergeable: "false" },
      { status: "CHECK_INCOMPLETE", checkState: "SUCCEEDED" }, { mergeTrial: null }, { mergeTrial: { status: "CONFLICT" } }, { mergeTrial: { ...trial, mergeBase: "bad" } },
      { mergeTrial: { ...trial, archiveDigest: "bad" } }, { currentHead: undefined }, { currentBase: "c".repeat(64) },
      { currentHead: undefined, currentBase: undefined }, { mergeCommit: merged.mergeCommit },
      { status: "CHECKED" }, { ...checked, mergeable: false }, { ...checked, checkState: "FAILED" },
      { ...checked, currentHead: "d".repeat(40) }, { ...checked, currentBase: "b".repeat(40) }
    ].map((patch) => ({ items: [{ ...moved, ...patch }, merged] })),
    ...[{ mergeCommit: undefined }, { mergeCommit: "e".repeat(64) }, { checkState: "QUEUED" },
      { currentHead: merged.headCommit, currentBase: merged.baseCommit }
    ].map((patch) => ({ items: [moved, { ...merged, ...patch }] }))
  ];
  const original = { ...moved, currentHead: undefined, currentBase: undefined, mergeable: undefined,
    headCommit: "c".repeat(64), baseCommit: "b".repeat(64) };
  const f = service(pair, ...malformed.map((patch) => ({ ...partial, ...patch })), { ...partial, items: [original, merged] });
  const item = await client.get(row.id, undefined, signal);
  await expect(client.integration({ ...item, changes: [] }, signal)).rejects.toThrow();
  for (let i = 0; i < malformed.length; i++) await expect(client.integration(item, signal)).rejects.toThrow();
  expect((await client.integration(item, signal)).items[0]?.status).toBe("BASE_CHANGED");
  expect(f).toHaveBeenCalledTimes(malformed.length + 2);
});

it("keeps a draft blocked despite matching checks, and drops aborted evidence on close", async () => {
  const f = service(list, draft, { ...matched, version: 1 },
    withWorkflow({ ...matched, version: 1, admission: undefined, status: "BLOCKED" }, "REVIEW_NEEDED", "REVIEW_NEEDED", "DRAFT"));
  f.mockImplementationOnce(() => new Promise(() => {}));
  render(entry());
  await select();
  await state("DRAFT");
  click("integration-review");
  await screen.findByText(/暂时无法读取内容/);
  expect(document.querySelector("[data-integration-status]")).toBeNull();
  click("refresh-integration");
  await report("BLOCKED");
  expect(screen.getByRole("dialog").textContent).toContain("核对一致");
  click("admission-workflow");
  expect(point("submit").dataset.state).toBe("REVIEW_NEEDED");
  expect(point("approve").dataset.state).toBe("REVIEW_NEEDED");
  expect(point("admission").dataset.state).toBe("NOT_STARTED");
  click("refresh-integration");
  await waitFor(() => expect(f).toHaveBeenCalledTimes(5));
  fireEvent.click(screen.getByLabelText("关闭合入核对"));
  expect(f.mock.calls[4]?.[1].signal.aborted).toBe(true);
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(btn("APPROVE").disabled).toBe(false);
});

it("validates UTC, Unicode, IDs, unique pipelines, evidence scope and response state", async () => {
  expect(validText("title", "𠮷".repeat(120))).toBe(true);
  expect(validText("title", "𠮷".repeat(121))).toBe(false);
  expect(validText("design", "x\ny")).toBe(true);
  expect(validText("release", "x\ny")).toBe(false);
  expect(validText("criteria", "x\t")).toBe(false);
  expect(validRequirementId("-x")).toBe(false);
  expect(validRequirementId("a".repeat(49))).toBe(false);
  expect(planTime("2026-02-29T01:00")).toBeUndefined();
  expect(planTime("2000-02-29T01:00")).toBe("2000-02-29T01:00:00Z");
  const client = requirementsClient("store", "sales", "subject", installedRoutes);
  const signal = new AbortController().signal;
  const bad = [{ scope: { tenantId: "foreign" } }, { projectId: "other" }, { id: "other" }, { owner: "someone" },
    { state: "ACCEPTED" }, { risk: "low" }, { changes: [change, change] }, { reason: "unexpected" }, { version: 0 },
    { actors: [{ id: "elsewhere", username: "alice" }] }, { changes: [{ ...change, inputDigest: "" }] },
    { changes: Array.from({ length: 9 }, (_, i) => ({ ...change, pipelineId: "shipping-" + i })) },
    { ...reviewed, taskGate: { ...taskGate, pending: 1 } },
    { ...reviewed, taskGate: { ...taskGate, digest: "invalid" } },
    { ...accepted, taskGate: { ...taskGate, requirementVersion: 3 } },
    { ...reviewed, taskGate: { ...taskGate, openDefects: 1 } },
    { ...reviewed, taskGate: { ...taskGate, status: "STALE" } },
    { ...accepted, changes: [] }, { ...reviewed, actor: draft.owner, actors: draft.actors }];
  const f = service(...bad.map((patch) => ({ ...draft, ...patch })), draft, { ...list, items: [row, row] });
  await expect(client.list("abc", undefined, signal)).rejects.toThrow();
  await expect(client.get("../x", undefined, signal)).rejects.toThrow();
  for (let i = 0; i < bad.length; i++) await expect(client.get("freight", undefined, signal)).rejects.toThrow();
  await expect(client.get("freight", 2, signal)).rejects.toThrow();
  await expect(client.list(undefined, undefined, signal)).rejects.toThrow();
  expect(f).toHaveBeenCalledTimes(bad.length + 2);
});

const dutyLane = { ...base, channel: "NORMAL", release: row.release };
const dutyTerm = { user: "reviewer", requestVersion: 1, basisDigest: change.inputDigest, expiresAt: "2027-01-04T08:00:00Z" };
const dutyDecision = { ...dutyLane, version: 1, actor: "reviewer", action: "REQUEST", reason: "Coordination",
  recordedAt: row.updatedAt, pending: dutyTerm };
const noDuty = { ...dutyLane, version: 0, coverage: "CURRENT", basisDigest: change.inputDigest, observedAt: row.updatedAt,
  members: [row], activeStatus: "VACANT", pendingStatus: "NONE" };
const requestedDuty = { ...noDuty, version: 1, decision: dutyDecision, pendingStatus: "REQUESTED" };
const dispatched = { ...dutyTerm, assignedBy: "owner" };
const assignment = { ...dutyDecision, version: 2, action: "ASSIGN", actor: "owner", pending: dispatched };
const assignedDuty = { ...requestedDuty, version: 2, pendingStatus: "ASSIGNED", decision: assignment };
const taken = { ...dutyDecision, version: 3, action: "ACCEPT", active: dispatched, pending: undefined };
const liveDuty = { ...noDuty, version: 3, activeStatus: "ACTIVE", decision: taken,
  actors: [{ id: "owner", username: "dispatcher" }, { id: "reviewer", username: "candidate" }] };
const dutyShown = (v: number) => waitFor(() => expect(document.querySelector(`[data-duty-version="${v}"]`)).toBeTruthy());
const dutyAction = (a: string) => document.querySelector<HTMLButtonElement>(`button[data-duty-action=${a}]`);
const dutyConfirm = (a: string) => document.querySelector<HTMLButtonElement>(`button[data-duty-confirm=${a}]`)!;
it("requests duty only for the exact applied release, with a UTC deadline, no actor field and a verified read-back", async () => {
  const f = service(list, list, noDuty, dutyDecision, requestedDuty, { ...noDuty, channel: "HOTFIX", coverage: "EMPTY",
    basisDigest: undefined, members: [] });
  await selectVersion();
  fill("requirement-release", "different");
  expect(btn("release-duty")).toBeNull();
  fill("requirement-release", row.release);
  expect(f).toHaveBeenCalledTimes(2);
  click("release-duty");
  await dutyShown(0);
  expect(f.mock.calls[2]?.[0]).toBe(installedRoutes.devops + "projects/sales/release-duty?release=2027.2&channel=NORMAL");
  fireEvent.click(dutyAction("REQUEST")!);
  fill("duty-reason", dutyDecision.reason);
  fill("duty-until", "2026-01-01T00:00");
  expect(dutyConfirm("REQUEST").disabled).toBe(true);
  fill("duty-until", "2027-01-04T08:00");
  fireEvent.click(dutyConfirm("REQUEST"));
  await dutyShown(1);
  expect(dutyAction("ASSIGN")).toBeNull();
  expect(dutyAction("WITHDRAW")).toBeTruthy();
  const post = f.mock.calls[3]![1];
  expect(post.method).toBe("POST");
  expect(JSON.parse(post.body)).toEqual({ action: "REQUEST", expectedVersion: 0, release: row.release,
    channel: "NORMAL", reason: dutyDecision.reason, expiresAt: dutyTerm.expiresAt, basisDigest: dutyTerm.basisDigest });
  expect(f.mock.calls[4]?.[0]).toBe(f.mock.calls[2]?.[0]);
  fireEvent.click(document.querySelector("[data-duty-channel-action=HOTFIX]")!);
  await waitFor(() => expect(document.querySelector("[data-release-duty=EMPTY]")).toBeTruthy());
  expect(dutyAction("REQUEST")).toBeNull();
  expect(f.mock.calls[5]?.[0]).toContain("channel=HOTFIX");
});

it("only confirms the assigned user and disables decisions on an immutable earlier duty", async () => {
  const f = service(list, list, assignedDuty, taken, liveDuty, assignedDuty, liveDuty);
  await selectVersion();
  click("release-duty");
  await dutyShown(2);
  fireEvent.click(dutyAction("ACCEPT")!);
  fill("duty-reason", taken.reason);
  fireEvent.click(dutyConfirm("ACCEPT"));
  await dutyShown(3);
  expect(document.querySelector("[data-duty-active=ACTIVE]")).toBeTruthy();
  click("previous-duty");
  await dutyShown(2);
  expect(document.querySelector("[data-duty-action]")).toBeNull();
  expect(f.mock.calls[5]?.[0]).toContain("&version=2");
  click("refresh-duty");
  await dutyShown(3);
  expect(dutyAction("END")).toBeTruthy();
});

it("clears a conflicting duty, permits cleanup with changed scope and drops revoked reads without retry", async () => {
  const f = service(list, list, assignedDuty, 409, { ...assignedDuty, pendingStatus: "CHANGED", basisDigest: undefined,
    coverage: "LIMIT", members: [] }, 403);
  await selectVersion();
  click("release-duty");
  await dutyShown(2);
  fireEvent.click(dutyAction("ACCEPT")!);
  fill("duty-reason", taken.reason);
  fireEvent.click(dutyConfirm("ACCEPT"));
  await waitFor(() => expect(document.querySelector("[data-release-duty=changed]")).toBeTruthy());
  expect(document.querySelector("[data-duty-version]")).toBeNull();
  expect(f).toHaveBeenCalledTimes(4);
  click("refresh-duty");
  await dutyShown(2);
  expect(dutyAction("ACCEPT")).toBeNull();
  expect(dutyAction("WITHDRAW")).toBeTruthy();
  click("refresh-duty");
  await waitFor(() => expect(document.querySelector("dialog[open]")).toBeNull());
  expect(document.body.textContent).not.toContain(row.title);
});

it("will not treat another assignment or an unverified post-response as a successful handover", async () => {
  service(list, list, assignedDuty, taken, { ...liveDuty, decision: { ...taken, reason: "another decision" } });
  await selectVersion();
  click("release-duty");
  await dutyShown(2);
  fireEvent.click(dutyAction("ACCEPT")!);
  fill("duty-reason", taken.reason);
  fireEvent.click(dutyConfirm("ACCEPT"));
  await waitFor(() => expect(document.querySelector("[data-release-duty=changed]")).toBeTruthy());
  expect(document.querySelector("[data-duty-active]")).toBeNull();
});

it("rejects mixed lanes, self-assignment, stale or malformed membership, mismatched decision and expired duty marked active", async () => {
  const bad = [{ ...liveDuty, channel: "HOTFIX" }, { ...liveDuty, scope: { tenantId: "elsewhere" } },
    { ...liveDuty, version: 4 }, { ...assignedDuty, decision: { ...assignment, pending: { ...dispatched, user: "owner" } } },
    { ...assignedDuty, members: [row, row] }, { ...liveDuty, actors: [{ id: "wrong", username: "candidate" }] },
    { ...requestedDuty, decision: { ...dutyDecision, actor: "owner" } }, { ...liveDuty, observedAt: dutyTerm.expiresAt },
    { ...liveDuty, basisDigest: "sha256:" + "e".repeat(64) }, { ...noDuty, coverage: "LIMIT" }];
  service(...bad, { ...liveDuty, observedAt: dutyTerm.expiresAt, activeStatus: "EXPIRED" });
  const client = requirementsClient("store", project.id, "session", installedRoutes);
  const read = () => client.duty(row.release, "NORMAL", undefined, new AbortController().signal);
  for (let i = 0; i < bad.length; i++) await expect(read()).rejects.toThrow();
  await expect(read()).resolves.toMatchObject({ activeStatus: "EXPIRED" });
});

const fullMerge = { ...partMerged, status: "MERGED", members: [{ ...member, admission: "MERGED", runIds: [second.runId] }],
  items: [partMerged.items[1]] };
const verifiedMerge = { ...fullMerge, reconciliation: { status: "MATCHED", items: [sameTree] } };
const keeper = { ...liveDuty, members: fullMerge.members };
const noBaseline = { ...dutyLane, version: 0 };
const baseline = { ...dutyLane, version: 1, actor: "reviewer", dutyVersion: keeper.version, reason: "Freeze 2027.2",
  sourceConnectionIds: ["git-a"], digest: passed.receiptDigest, report: verifiedMerge };
const baselinePath = installedRoutes.devops + "projects/sales/release-baseline";
const currentBaseline = baselinePath + "?release=2027.2&channel=NORMAL";
async function inspectMerged() {
  await selectVersion();
  click("release-integration");
  await releaseState("MERGED");
  expect(btn("release-baseline")).toBeNull();
  click("reconcile-release");
  await waitFor(() => expect(btn("release-baseline")).toBeTruthy());
  click("release-baseline");
  await waitFor(() => expect(document.querySelector("[data-baseline-state=current]")).toBeTruthy());
}
function confirmSeal() {
  click("seal-baseline");
  const submit = document.querySelector<HTMLButtonElement>("[data-confirm=seal-baseline]")!;
  expect(submit.disabled).toBe(true);
  fill("baseline-reason", baseline.reason);
  fireEvent.click(submit);
}

it("seals only the verified release with active duty, then reads back the exact revision", async () => {
  const f = service(list, list, fullMerge, verifiedMerge, noBaseline, keeper, baseline, baseline);
  await inspectMerged();
  expect(f).toHaveBeenCalledTimes(6);
  confirmSeal();
  await waitFor(() => expect(document.querySelector("[data-baseline-state=saved]")).toBeTruthy());
  expect(f).toHaveBeenCalledTimes(8);
  expect(f.mock.calls[4]![0]).toBe(currentBaseline);
  const [url, init] = f.mock.calls[6]!;
  expect(url).toBe(baselinePath);
  expect(init.method).toBe("POST");
  expect(new Headers(init.headers).get("Idempotency-Key")).toMatch(/^console-/);
  expect(JSON.parse(init.body)).toEqual({ expectedVersion: 0, release: row.release, channel: "NORMAL", dutyVersion: 3,
    reason: baseline.reason, reportDigest: fullMerge.digest, jointReceiptDigest: "" });
  expect(f.mock.calls[7]![0]).toBe(currentBaseline + "&version=1");
  const proof = document.querySelector("[data-baseline-run]")?.textContent;
  expect(proof).toContain(merged.mergeCommit);
  expect(proof).toContain(trial.archiveDigest);
  expect(btn("seal-baseline")).toBeNull();
});

it("can inspect prior sealed sources without Git or duty reads and rejects a broken chain", async () => {
  const newer = { ...baseline, version: 2, previousDigest: baseline.digest, digest: trial.archiveDigest };
  const f = service(list, list, newer, baseline, newer, { ...baseline, digest: change.inputDigest });
  await selectVersion();
  click("baseline-history");
  await waitFor(() => expect(btn("previous-baseline")).toBeTruthy());
  click("previous-baseline");
  await waitFor(() => expect(document.querySelector("[data-baseline-state=history]")).toBeTruthy());
  expect(btn("seal-baseline")).toBeNull();
  expect(f.mock.calls[3]![0]).toBe(currentBaseline + "&version=1");
  click("refresh-baseline");
  await waitFor(() => expect(btn("previous-baseline")).toBeTruthy());
  click("previous-baseline");
  await waitFor(() => expect(document.querySelector("[data-baseline-state=unavailable]")).toBeTruthy());
  expect(document.querySelector("[data-baseline-run]")).toBeNull();
  expect(f).toHaveBeenCalledTimes(6);
});

it("withholds sealing on a duty change and when already sealed", async () => {
  const f = service(list, list, fullMerge, verifiedMerge, noBaseline, noDuty, baseline);
  await inspectMerged();
  expect(btn("seal-baseline")).toBeNull();
  click("refresh-baseline");
  await waitFor(() => expect(document.querySelector("[data-baseline-version='1']")).toBeTruthy());
  expect(btn("seal-baseline")).toBeNull();
  expect(f).toHaveBeenCalledTimes(7);
});

it.each([409, 503, 403])("never resends an unverified seal after HTTP %d", async code => {
  const f = service(list, list, fullMerge, verifiedMerge, noBaseline, keeper, code);
  await inspectMerged();
  confirmSeal();
  await waitFor(() => expect(code === 403 ? !document.querySelector("[data-baseline-state]") :
    document.querySelector("[data-baseline-state]")?.getAttribute("data-baseline-state") === (code === 409 ? "changed" : "unknown")).toBe(true));
  expect(btn("seal-baseline")).toBeNull();
  expect(f).toHaveBeenCalledTimes(7);
});

it("rejects a changed source connection on read-back and cross-lane history", async () => {
  const f = service(list, list, fullMerge, verifiedMerge, noBaseline, keeper, baseline,
    { ...baseline, sourceConnectionIds: ["other"] }, baseline);
  await inspectMerged();
  confirmSeal();
  await waitFor(() => expect(document.querySelector("[data-baseline-state=unavailable]")).toBeTruthy());
  expect(document.querySelector("[data-baseline-run]")).toBeNull();
  fireEvent.click(document.querySelector("[data-baseline-select=HOTFIX]")!);
  await waitFor(() => expect(document.querySelector("[data-baseline-state=unavailable]")).toBeTruthy());
  expect(f.mock.calls[8]![0]).toBe(currentBaseline.replace("NORMAL", "HOTFIX"));
  expect(document.querySelector("[data-baseline-run]")).toBeNull();
});

const planList = { ...base, items: [{ release: row.release, firstPlannedAt: row.plannedAt, lastPlannedAt: row.plannedAt,
  total: 1, reviewed: 0, accepted: 1 }] };
const planProgress = { ...base, release: row.release, observedAt: row.updatedAt, status: "ACCEPTED",
  acceptanceDigest: "sha256:" + "a".repeat(64), members: [accepted], batch: {
    version: 6, state: "RELEASING", archived: true, matches: true, approvedBy: "ops", recordedAt: row.updatedAt,
    digest: "sha256:" + "2".repeat(64), plan: { release: row.release, opensAt: row.plannedAt, closesAt: "2027-02-12T12:00:00Z",
      requirements: [{ id: row.id, version: 2 }] }
  } };
const workspace = <LocaleProvider><ReleasePlans grants={allGrants} project={project} routes={installedRoutes} tenant="store"
  credential="session" subjectId="reviewer" onExpired={expire} onBack={() => {}} salesClosed={false} /></LocaleProvider>;

it("opens the original acceptance from a plan, rechecks on return and clears the whole snapshot after access loss", async () => {
  const f = service(planList, planProgress, accepted, planProgress, 403, planList);
  render(workspace);
  await waitFor(() => expect(btn("open-plan")).toBeTruthy());
  click("open-plan");
  await waitFor(() => expect(document.querySelector("[data-acceptance-digest]")).toBeTruthy());
  expect(document.querySelector("[data-plan-batch=RELEASING]")).toBeTruthy();
  click("plan-requirement");
  await state("ACCEPTED");
  expect(document.querySelector("[data-deployment-receipt]")).toBeTruthy();
  click("back-progress");
  await waitFor(() => expect(document.querySelector("[data-acceptance-digest]")).toBeTruthy());
  click("refresh-progress");
  expect(document.querySelector("[data-plan-member]")).toBeNull();
  expect(document.querySelector("[data-plan-batch]")).toBeNull();
  await waitFor(() => expect(f).toHaveBeenCalledTimes(5));
  click("back-plans");
  await waitFor(() => expect(document.activeElement).toBe(btn("open-plan")));
  expect(f.mock.calls.every(([, init]) => init.method === "GET")).toBe(true);
});

it("prevents acceptance on a requirement moved while opening a version", async () => {
  service(planList, planProgress, { ...readyForAcceptance, release: "other" });
  render(workspace);
  await waitFor(() => expect(btn("open-plan")).toBeTruthy());
  click("open-plan");
  await waitFor(() => expect(btn("plan-requirement")).toBeTruthy());
  click("plan-requirement");
  await screen.findByText(/存在版本冲突|conflict/i);
  expect(btn("ACCEPT")).toBeNull();
  expect(document.querySelector("[data-delivery-check]")).toBeNull();
});

it("rejects forged release scopes, foreign members, stale frozen revisions and mismatched sign-offs", async () => {
  const client = requirementsClient("store", project.id, "session", installedRoutes);
  const signal = new AbortController().signal;
  const a = planProgress;
  const conflict = { ...accepted, id: "tax", deliveryCheck: { ...accepted.deliveryCheck,
    items: [{ ...deployed, receipt: { ...deployed.receipt, operationId: "later" } }] } };
  const members = [accepted, conflict];
  const failures = [{ ...a, scope: { tenantId: "foreign" } }, { ...a, members: [{ ...accepted, release: "foreign" }] },
    { ...a, members: [] }, { ...a, members: [accepted, accepted] }, { ...a, status: "LIMIT" }, { ...a, acceptanceDigest: undefined },
    { ...a, members: [readyForAcceptance] }, { ...a, members: [{ ...accepted, deliveryCheck: undefined }] },
    { ...a, members, batch: undefined }, { ...a, batch: { ...a.batch, plan: { ...a.batch.plan, requirements: [{ id: row.id, version: 1 }] } } }];
  const name = "March + 1/2";
  const f = service({ ...planList, items: [{ ...planList.items[0], reviewed: 1 }] }, ...failures,
    { ...a, status: "CONFLICT", members, batch: undefined, acceptanceDigest: undefined },
    { ...base, status: "LIMIT", release: name, members: [], observedAt: row.updatedAt });
  await expect(client.releasePlans(undefined, signal)).rejects.toThrow();
  for (let i = 0; i < failures.length; i++) await expect(client.releaseProgress(row.release, signal)).rejects.toThrow();
  expect((await client.releaseProgress(row.release, signal)).status).toBe("CONFLICT");
  expect((await client.releaseProgress(name, signal)).status).toBe("LIMIT");
  expect(f.mock.calls.at(-1)?.[0]).toBe(installedRoutes.devops + "projects/sales/release-progress?release=March+%2B+1%2F2");
});
