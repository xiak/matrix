import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { LocaleProvider } from "@/i18n/LocaleProvider";
import { activationIssue, connect } from "../domain/releaseGraph";
import { installedRoutes } from "../repositories/delivery";
import { releaseFlow } from "../repositories/releaseFlow";
import DevOpsWorkspace from "./DevOpsWorkspace";
import { template } from "./ReleaseCanvas";
import ReleaseComposer from "./ReleaseComposer";

const expire = vi.fn();
vi.mock("@/features/auth/application/RoleSessionProvider", () => ({ useExpireEffectiveCredential: () => expire }));
afterEach(() => { cleanup(); vi.unstubAllGlobals(); vi.clearAllMocks(); });

const project = { id: "shop", name: "Shop" };
const pipelines = ["orders", "tax", "warehouse"].map((id) => ({ id, name: id, projectId: project.id }));
const graph = template(pipelines, true);
const digest = "sha256:" + "a".repeat(64);
const empty = { projectId: project.id, state: "EMPTY", version: 0, candidates: [], steps: [] };
const draft = { ...empty, graph, version: 1, state: "DRAFT", author: "builder" };
const armed = { ...draft, state: "ARMED", version: 2, activatedBy: "operator", candidates: pipelines.slice(0, 2).map(({ id }, i) =>
  ({ pipelineId: id, repository: "team/" + id, phase: "PUBLISHED", runId: "pipeline-run-" + String(i).repeat(48),
    manifestDigest: digest, mergeCommit: "b".repeat(40), attempt: 1 })) };
const approval = { ...armed, version: 3, state: "WAITING_APPROVAL", startedBy: "requester", digest };
const view = (closed = false) => <LocaleProvider><ReleaseComposer project={project} pipelines={pipelines}
  routes={installedRoutes} credential="subject" onBack={() => {}} salesClosed={closed} onExpired={expire} /></LocaleProvider>;
const action = (key: string) => document.querySelector<HTMLButtonElement>(`[data-action="${key}"]`)!;
const choose = (name: string, value: string) => fireEvent.change(document.querySelector(`[name="${name}"]`)!, { target: { value } });
const stage = (state: string) => waitFor(() => expect(document.querySelector("[data-release-state]")?.getAttribute("data-release-state")).toBe(state));
function confirm(key: string, reason?: string) {
  fireEvent.click(action(key));
  const submit = document.querySelector<HTMLButtonElement>(`[data-confirm="${key}"]`)!;
  if (reason) {
    expect(submit.disabled).toBe(true);
    choose("release-reason", reason);
  }
  fireEvent.click(submit);
}
function service(...replies: (object | number)[]) {
  const f = vi.fn();
  for (const value of replies) f.mockResolvedValueOnce(typeof value === "number" ?
    Response.json({ code: "RELEASE_ERROR", detail: "private backend detail" }, { status: value }) : Response.json(value));
  vi.stubGlobal("fetch", f);
  return f;
}

it("requires a single join, distinct checks and an approval on every path to release", () => {
  expect(activationIssue(template(pipelines, false))).toBeUndefined();
  expect(activationIssue(graph)).toBeUndefined();
  expect(activationIssue(template([pipelines[0]!, pipelines[0]!], true))).toBe("bindings");
  expect(activationIssue(connect(graph, "verify1", "review"))).toBe("join");
  expect(activationIssue(connect(graph, "retry", "", "FALSE"))).toBeTruthy();
  expect(connect(graph, "verify1", "release")).toBe(graph);
  expect(connect(graph, "review", "retry")).toBe(graph);
  expect(connect(graph, "retry", "stop", "FALSE")).toBe(graph);
  expect(activationIssue({ ...graph, nodes: graph.nodes.map((n) => n.kind === "APPROVAL" ? { ...n, kind: "STOP" } : n) })).toBeTruthy();
});

it.each([installedRoutes, { devops: "/api/devops/v1/", hosting: "/api/paas/v1/" } as const])(
  "reads only the chosen project on demand via $devops and clears it on identity change", async (routes) => {
    const page = (items: unknown[]) => ({ scope: { tenantId: "tenant" }, items });
    const f = service(page([{ id: "other", name: "Other" }, project]), page([]), page(pipelines), approval, 403);
    const app = (token: string) => <LocaleProvider><DevOpsWorkspace tenant="tenant" credential={token}
      routes={routes} git zot hosting canProvision salesClosed={false} version="1" /></LocaleProvider>;
    const { rerender } = render(app("session"));
    await screen.findByRole("option", { name: /Shop/ });
    expect(f).toHaveBeenCalledTimes(3);
    choose("project", "shop");
    fireEvent.click(action("compose"));
    await stage("WAITING_APPROVAL");
    expect(f.mock.calls[3]?.[0]).toBe(routes.devops + "projects/shop/release-flow");
    expect(f.mock.calls[3]?.[1].headers).toEqual(expect.objectContaining({ Authorization: "Bearer session" }));
    expect(screen.getByText("team/tax")).toBeTruthy();
    rerender(app("other"));
    expect(screen.queryByText("team/tax")).toBeNull();
    await waitFor(() => expect(f).toHaveBeenCalledTimes(5));
  });

it("edits a conditional graph without a mouse and keeps disconnected drafts unarmed", async () => {
  const f = service(empty, draft);
  render(view());
  await stage("EMPTY");
  fireEvent.click(document.querySelector("[data-template=conditional]")!);
  choose("selected-node", "retry");
  choose("node-condition", "ALL_FIRST_PASS");
  fireEvent.click(document.querySelector("[data-add=VERIFY]")!);
  choose("node-pipeline", "warehouse");
  const third = document.querySelector("[data-node-id=verify3]")!;
  fireEvent.keyDown(third, { key: "ArrowRight" });
  choose("next-node", "retry");
  expect(document.querySelector("[data-from=verify3][data-to=retry]")).toBeTruthy();
  choose("next-node", "");
  expect(action("ACTIVATE")).toBeNull();
  fireEvent.click(action("SAVE"));
  await stage("DRAFT");
  const command = JSON.parse(f.mock.calls[1]?.[1].body);
  expect(command).toMatchObject({ action: "SAVE", expectedVersion: 0 });
  expect(command.graph.nodes).toContainEqual(expect.objectContaining({ id: "retry", condition: "ALL_FIRST_PASS" }));
  expect(command.graph.nodes).toContainEqual(expect.objectContaining({ id: "verify3", pipelineId: "warehouse" }));
  expect(command.graph.edges.some((edge: { from: string }) => edge.from === "verify3")).toBe(false);
  fireEvent.click(action("remove-node"));
  expect(action("ACTIVATE").disabled).toBe(true);
  expect(document.querySelector("[data-from=verify1]")).toBeNull();
});

it("pins the batch to exact runs and a reviewed digest, with distinct write keys and minimal bodies", async () => {
  const f = service(draft, armed, approval, { ...approval, version: 4, state: "APPROVED", approvedBy: "reviewer" },
    { ...approval, version: 5, state: "RELEASING", approvedBy: "reviewer" });
  render(view());
  await stage("DRAFT");
  confirm("ACTIVATE");
  await stage("ARMED");
  expect(action("DEACTIVATE").disabled).toBe(true);
  confirm("START");
  await stage("WAITING_APPROVAL");
  confirm("APPROVE", "  Verified  ");
  await stage("APPROVED");
  confirm("RELEASE");
  await stage("RELEASING");
  const writes = f.mock.calls.slice(1).map(([, init]) => init);
  const keys = writes.map((init) => init.headers["Idempotency-Key"]);
  expect(new Set(keys).size).toBe(4);
  expect(keys.every((key) => /^console-[a-f0-9]{32}$/.test(key))).toBe(true);
  expect(writes.map((init) => JSON.parse(init.body))).toEqual([
    { action: "ACTIVATE", expectedVersion: 1 },
    { action: "START", expectedVersion: 2, inputs: armed.candidates.map(({ pipelineId, runId }) => ({ pipelineId, runId })) },
    { action: "APPROVE", expectedVersion: 3, digest, reason: "Verified" },
    { action: "RELEASE", expectedVersion: 4, digest }
  ]);
});

it("shows a review gate without a failed deployment and exposes the exact release scope before submitting", async () => {
  service({ ...approval, steps: graph.nodes.map((node) => ({ nodeId: node.id,
    state: node.kind === "RELEASE" ? "BLOCKED" : node.kind === "STOP" ? "SKIPPED" : "WAITING" })),
    candidates: approval.candidates.map((item) => ({ ...item, applicationId: item.pipelineId + "-app",
      deploymentId: item.pipelineId + "-deploy" })) });
  render(view());
  await stage("WAITING_APPROVAL");
  const release = document.querySelector<HTMLButtonElement>("[data-node-id=release]")!;
  expect(release.getAttribute("aria-label")).toMatch(/等待审批|Awaiting review/);
  expect(release.textContent).not.toMatch(/\brelease\b$/);
  expect(document.querySelector("[data-node-id=stop]")?.getAttribute("aria-label")).toMatch(/已跳过|Skipped/);
  expect(document.querySelector("[name=selected-node]")?.textContent).not.toMatch(/verify1|\bretry\b|\breview\b/);
  fireEvent.click(action("APPROVE"));
  const dialog = document.querySelector("[data-confirm=APPROVE]")!.closest("dialog")!;
  expect(dialog.textContent).toContain("team/orders");
  expect(dialog.textContent).toContain("tax-app / tax-deploy");
  expect(dialog.querySelector("details code")?.textContent).toBe(digest);
  expect(dialog.textContent).not.toContain("warehouse");
});

it("requires reload after conflict and removes evidence after forbidden approval or expired access", async () => {
  const f = service(approval, 409, { ...approval, version: 7 }, 403, 401);
  render(view());
  await stage("WAITING_APPROVAL");
  confirm("REJECT", "Review again");
  await screen.findByText(/版本或候选制品|candidate artifacts changed/);
  expect(action("APPROVE").disabled).toBe(true);
  fireEvent.click(action("refresh"));
  await waitFor(() => expect(action("APPROVE").disabled).toBe(false));
  confirm("APPROVE", "Ready");
  await waitFor(() => expect(screen.queryByText("team/tax")).toBeNull());
  expect(screen.queryByText("private backend detail")).toBeNull();
  expect(JSON.parse(f.mock.calls[3]?.[1].body).expectedVersion).toBe(7);
  fireEvent.click(action("refresh"));
  await waitFor(() => expect(expire).toHaveBeenCalledWith("subject"));
});

it("cannot submit a partially published batch or release after sales close", async () => {
  service({ ...armed, candidates: armed.candidates.slice(0, 1) }, approval);
  const page = render(view());
  await stage("ARMED");
  expect(action("START").disabled).toBe(true);
  page.rerender(view(true));
  fireEvent.click(action("refresh"));
  await stage("WAITING_APPROVAL");
  expect(action("APPROVE").disabled).toBe(true);
  expect(action("CANCEL").disabled).toBe(false);
});

it("rejects mismatched projects, malformed graphs, missing frozen runs and unbound steps", async () => {
  const f = service({ ...approval, projectId: "other" }, { ...draft, graph: { ...graph, edges: [{ from: "x", to: "y" }] } },
    { ...approval, candidates: [] }, { ...approval, digest: undefined }, { ...draft, steps: [{ nodeId: "foreign", state: "SUCCEEDED" }] });
  const read = (project = "shop") => releaseFlow(installedRoutes, project, "session", new AbortController().signal);
  await expect(read("../admin")).rejects.toThrow();
  for (let i = 0; i < 5; i++) await expect(read()).rejects.toThrow("INVALID_RELEASE_FLOW");
  expect(f).toHaveBeenCalledTimes(5);
});
